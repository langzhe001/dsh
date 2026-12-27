// Hark 渠道协议发送(逐渠道第一项,手写对照原版 protocol_hark.rs
// send_and_poll_reply 逻辑,借方法不抄代码):
//   主会话 GET /api/conversations/main?timezone
//   -> 预轮询 GET /api/sync/poll 记基线消息 id
//   -> POST /api/messages/send?cid (idempotencyKey+responseMessageId)
//   -> 轮询 sync/poll frames(snapshot/patches)取新 assistant 回复,
//      稳定 3 轮才算完成。
// cookie 安全路径:只在原生侧解密注入请求头(AccountProfileStoreBridge
// .harkRequest),Dart 永不接触 cookie 真值;vault 只存捕获标记。
// 抗封:发送前 pickAndReserve 选号(冷却停轮/间隔/并发1/粘性),
// markUsed 持预留 token 落盘,错误经 ChannelFlow.recordError 生产者
// 冷却/NeedsAuth/协议变更;代理未接线时配代理账号拒绝发送,
// 绝不直连泄漏出口。TurnOutcome 三态:明确拒绝码=notSubmitted
// (才许 DOM 回退),POST 网络失败=unknown(不重发),成功=submitted。
// 诚实标注:未真机联调,实验性;附件/审批/媒体未接。
import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart' show PlatformException;
import 'dart:math';

import '../executors/member_executors.dart';
import '../gate/account_channel_gate.dart';
import '../registry/account_registry.dart' show MemberKind;
import '../store/account_store.dart';
import '../store/anti_ban_policy.dart';
import '../webview/account_profiles.dart';
import 'channel_adapter.dart';

typedef HarkTransport = Future<(int, String)> Function(
  AccountRecord account, {
  required String method,
  required String path,
  Map<String, String> query,
  String? body,
});

class HarkSendException implements Exception {
  HarkSendException(this.message, {required this.outcome, this.kind = ChannelErrorKind.unknown, this.partialText = ''});
  final String message;
  final TurnOutcome outcome;
  final ChannelErrorKind kind;
  final String partialText;
  @override
  String toString() => 'HarkSendException($outcome,$kind): $message';
}

String _uuid() {
  final r = Random.secure();
  final b = List.generate(16, (_) => r.nextInt(256));
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  final h = b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
  return '${h.substring(0, 8)}-${h.substring(8, 12)}-${h.substring(12, 16)}-${h.substring(16, 20)}-${h.substring(20)}';
}

class _CanonicalLit {
  const _CanonicalLit(this.text);
  final String text;
}

class _Msg {
  _Msg(this.role, this.content, this.streaming);
  String role;
  String content;
  // 三态:true=流式中,false=终态,null=服务端未给标记(靠稳定轮数判定)。
  bool? streaming;
  String pendingDeltas = '';
  bool placeholder = false;
  // delta 占位出身:全文 patch 清 placeholder 后 role 仍可能空,
  // 候选资格不因此丢失(非 user 即本轮 delta 流)。
  bool deltaOrigin = false;
  // final 吸收:显式终态+非空内容后,迟到 delta/全文/streaming 不再改写。
  bool isFinal = false;
  // 角色别名封堵:任一层 sender/author/kind/type 指示 system/
  // tool/function/developer/user 即永久封堵,assistant 标注
  // 不洗白扩展冒充。
  bool roleBlocked = false;
}

/// 占位合并:base 与先到 pending 按最大重叠拼接,不重复不丢字。
/// base='a',pending='ab' -> 'ab';base='ha',pending='ha' -> 'ha';
/// base='',pending='ha' -> 'ha';无重叠 base+pending。
String mergeHarkPlaceholder(String base, String pending) {
  if (pending.isEmpty) return base;
  if (base.isEmpty) return pending;
  if (base == pending) return base;
  // 全量前缀关系才合并:pending 以 base 全文开头(或反之)是
  // 同一文本的长短版,不重复拼。
  if (pending.startsWith(base)) return pending;
  if (base.startsWith(pending)) return base;
  // 指纹全量不短合并:短串包含/短重叠(ha/ah、ab/bc)不合成
  // 不存在的新文本;包含与重叠合并只认足够长的指纹(>=8),
  // 短串一律按 delta 拼接语义 base+pending 如实保留。
  if (base.length >= 8 && pending.contains(base)) return pending;
  if (pending.length >= 8 && base.contains(pending)) return base;
  // 终截合并重复吸:pending 已是 base 的尾段(终态全文已含
  // 该 delta 尾)/base 已是 pending 尾段且长度足够指纹(>=4),
  // 不再 base+pending 把同一文本吸两遍;短串(目的+的)仍拼接。
  if (pending.length >= 4 && base.endsWith(pending)) return base;
  if (base.length >= 4 && pending.endsWith(base)) return pending;
  for (var k = pending.length - 1; k >= 8; k--) {
    if (base.endsWith(pending.substring(0, k))) {
      return base + pending.substring(k);
    }
  }
  return base + pending;
}

abstract final class HarkSender {
  static const _api = '/api';

  /// 纯协议一轮(不含选号):transport 可注入供测试;生产走原生桥。
  static Future<String> sendOnce(
    AccountRecord account,
    String prompt, {
    HarkTransport? transport,
    Duration pollDeadline = const Duration(seconds: 120),
    Duration pollInterval = const Duration(milliseconds: 450),
  }) async {
    ChannelFlow.requireVerifiedSend(account);
    final epoch0 = Zone.current[#accountGateEpoch] as int? ?? AccountChannelGate.epoch;
    var submittedPhase = false;
    void gateStep() {
      if (Zone.current[#accountGateEpoch] == null) return;
      try {
        AccountChannelGate.requireEpoch(AccountChannel.hark, epoch0);
      } on AccountGateClosedException {
        // 门翻转带三态抛:提交前 notSubmitted,提交后 unknown 持久
        // 停号,不绕 persistStop 也不回退重发。
        throw HarkSendException('Hark 发送期间渠道门翻转',
            outcome: submittedPhase ? TurnOutcome.unknown : TurnOutcome.notSubmitted,
            kind: ChannelErrorKind.unknown);
      }
    }
    gateStep();
    final t = transport ?? AccountProfileStoreBridge.harkRequest;
    final tz = (account.timezone == null || account.timezone!.isEmpty) ? 'Asia/Shanghai' : account.timezone!;
    // 1) 主会话
    final (mainStatus, mainBody) = await _get(t, account, '$_api/conversations/main', {'timezone': tz});
    _throwIfAuth(mainStatus, mainBody);
    if (mainStatus < 200 || mainStatus >= 300) {
      throw HarkSendException(
        'Hark 主会话 HTTP $mainStatus',
        outcome: TurnOutcome.notSubmitted,
        kind: ChannelFlow.classifyResponse(mainStatus, mainBody),
      );
    }
    final mainJson = _json(mainBody);
    final mainErr = ChannelFlow.structuredErrorKind(mainJson);
    if (mainErr != null) {
      throw HarkSendException('Hark 主会话错误体', outcome: TurnOutcome.notSubmitted, kind: mainErr);
    }
    final cid = (mainJson['conversationId'] ?? mainJson['id'])?.toString().trim() ?? '';
    if (cid.isEmpty) {
      throw HarkSendException('Hark 主会话缺少 conversationId',
          outcome: TurnOutcome.notSubmitted, kind: ChannelErrorKind.protocolChanged);
    }
    final managerId = _uuid();
    final messages = <String, _Msg>{};
    // 2) 预轮询基线(原版 2 次尝试):基线失败绝不发送——
    // 无基线时旧 assistant 回复会被误认本轮回复(假回复)。
    final seenFrameCounts = <String, int>{};
    var baselineOk = false;
    for (var i = 0; i < 2 && !baselineOk; i++) { gateStep();
      baselineOk = await _poll(t, account, cid, managerId, messages, seenFrameCounts: seenFrameCounts, requireSnapshot: true);
    }
    if (!baselineOk) {
      throw HarkSendException('Hark 预轮询基线失败,未发送防假回复',
          outcome: TurnOutcome.notSubmitted, kind: ChannelErrorKind.network);
    }
    final beforeIds = messages.keys.toSet();
    final beforeText = {for (final e in messages.entries) e.key: e.value.content};
    // 3) 发送(幂等键+响应 id,对照原版)
    final responseId = _uuid();
    final body = jsonEncode({
      'timezone': tz,
      'conversationId': cid,
      'message': prompt,
      'idempotencyKey': _uuid(),
      'responseMessageId': responseId,
    });
    gateStep();
    submittedPhase = true;
    int sendStatus;
    String sendBody;
    try {
      (sendStatus, sendBody) = await t(
        account,
        method: 'POST',
        path: '$_api/messages/send',
        query: {'cid': cid},
        body: body,
      );
    } catch (e) {
      // POST 相 auth 不推断未提交:auth 类只定 kind,只有原生显式
      // PRE_ 相位码才证明未发出;其余一律 unknown 禁重发/DOM 回退。
      final code = e is PlatformException ? e.code : '$e';
      final kind = ChannelFlow.classifyNativeError(code);
      final preOnly = RegExp(r'(^|[^A-Z])PRE_[A-Z0-9_]+').hasMatch(code) &&
          !RegExp(r'(^|[^A-Z])POST_[A-Z0-9_]+').hasMatch(code);
      throw HarkSendException(
        'Hark 发送请求失败: $e',
        outcome: preOnly ? TurnOutcome.notSubmitted : TurnOutcome.unknown,
        kind: kind,
      );
    }
    if (sendStatus < 200 || sendStatus >= 300) {
      // 明确拒绝码=确认未提交(原版 checkpoint(false) 同集);
      // 5xx 可能已受理=unknown。
      final definite = const {400, 401, 403, 404, 422, 429}.contains(sendStatus);
      throw HarkSendException(
        'Hark 发送 HTTP $sendStatus',
        outcome: definite ? TurnOutcome.notSubmitted : TurnOutcome.unknown,
        kind: ChannelFlow.classifyResponse(sendStatus, sendBody),
      );
    }
    // POST 2xx 全分类:裸键验证码/额度/弱 WAF/标量错误体与结构
    // 错误同停,不只认 Map 结构后进轮询当成功续打。
    final sendKind = ChannelFlow.classifyResponse(sendStatus, sendBody);
    if (sendKind != ChannelErrorKind.unknown &&
        sendKind != ChannelErrorKind.network) {
      throw HarkSendException('Hark 发送错误体', outcome: TurnOutcome.unknown, kind: sendKind); // 2xx 错误体可能已受理
    }
    if (_jsonOrNull(sendBody) == null && sendBody.trim().isNotEmpty) {
      throw HarkSendException('Hark 发送 2xx 非 JSON', outcome: TurnOutcome.unknown, kind: ChannelErrorKind.protocolChanged);
    }
    // 4) 轮询回复:新 assistant 消息或基线消息内容变化,稳定 3 轮。
    final deadline = DateTime.now().add(pollDeadline);
    var settled = 0;
    var lastText = '';
    var maxText = '';
    bool? lastStreaming;
    while (DateTime.now().isBefore(deadline)) { gateStep();
      var pollOk = false;
      try {
        pollOk = await _poll(t, account, cid, managerId, messages, submitted: true, seenFrameCounts: seenFrameCounts);
      } on HarkSendException catch (e) {
        // 已提交阶段:auth/429/风控停号如实抛 submitted 落盘冷却,
        // 不得吞掉继续轮询到超时变 network 绕过持久停;仅网络抖动续轮。
        if (e.kind != ChannelErrorKind.network && e.kind != ChannelErrorKind.unknown) {
          // 提交后 PRE/auth 不吞不降:轮询阶段一律 submitted 落盘。
          throw HarkSendException(e.message, outcome: TurnOutcome.submitted, kind: e.kind,
              partialText: e.partialText.isNotEmpty ? e.partialText : _partialText(messages, beforeIds, responseId, beforeText, prompt));
        }
      }
      final (text, streaming) = _replyInfo(messages, beforeIds, beforeText, responseId, prompt);
      // 稳定终态:终态/未知标记稳定 3 轮;streaming=true 标记卡死时
      // 文本稳定 6 轮也收尾,不等到超时把完整回复降 partial。
      final needStable = streaming == false ? 3 : 12; // 流式/未知标记稳定截断不冒充完整,须更长稳定窗
      // 空截/回截单调:文本曾达 max 后变空或回截为其前缀,
      // 不凑稳定不认截断版完整,max 保留作 partial 证据。
      final truncated = maxText.isNotEmpty &&
          text.length < maxText.length &&
          (text.isEmpty || maxText.startsWith(text));
      if (text.length > maxText.length) maxText = text;
      if (!pollOk || truncated) {
        settled = 0; // 畸形/失败/截断轮询不凑 settled
        if (truncated) lastText = maxText;
      } else if (text.isNotEmpty && text == lastText) {
        // streaming 标记翻转重置稳定计数,不跨状态凑轮。
        if (streaming != lastStreaming) settled = 0;
        if (++settled >= needStable) return text;
      } else {
        settled = 0;
        lastText = text;
      }
      lastStreaming = streaming;
      await Future<void>.delayed(pollInterval);
    }
    throw HarkSendException('Hark 回复轮询超时(已提交,不重发)',
        outcome: TurnOutcome.submitted, kind: ChannelErrorKind.network, partialText: maxText.isNotEmpty ? maxText : (lastText.isNotEmpty ? lastText : _partialText(messages, beforeIds, responseId, beforeText, prompt)));
  }

  static Future<(int, String)> _get(HarkTransport t, AccountRecord a, String path, Map<String, String> query) async {
    try {
      return await t(a, method: 'GET', path: path, query: query);
    } on HarkSendException {
      rethrow;
    } on AccountGateClosedException {
      throw HarkSendException('Hark 渠道门关闭', outcome: TurnOutcome.notSubmitted, kind: ChannelErrorKind.unknown);
    } catch (e) {
      // 原生 HARK_NEEDS_AUTH/429 等码不得改写成 network 吞掉停号。
      final kind = ChannelFlow.classifyNativeError(e is PlatformException ? e.code : '$e');
      throw HarkSendException('Hark 请求失败: $e', outcome: TurnOutcome.notSubmitted, kind: kind);
    }
  }

  static void _throwIfAuth(int status, [String body = '']) {
    if (status == 401 || status == 403) {
      // 分类优先:403 带封号/验证码/风控文案按该类停号,不抢先 auth。
      final kind = ChannelFlow.classifyResponse(status, body);
      throw HarkSendException('Hark 登录已过期或被风控拦截',
          outcome: TurnOutcome.notSubmitted,
          kind: kind == ChannelErrorKind.unknown ? ChannelErrorKind.auth : kind);
    }
  }

  static Map<String, dynamic> _json(String body) => _jsonOrNull(body) ?? {};

  static Map<String, dynamic>? _jsonOrNull(String body) {
    try {
      final v = jsonDecode(body);
      return v is Map ? v.cast<String, dynamic>() : null;
    } catch (_) {
      return null;
    }
  }

  /// 一次 sync/poll 并应用 frames;401/403 抛 auth,其余失败返回 false。
  static Future<bool> _poll(
    HarkTransport t,
    AccountRecord a,
    String cid,
    String managerId,
    Map<String, _Msg> messages, {
    bool submitted = false,
    Map<String, int>? seenFrameCounts,
    bool requireSnapshot = false,
  }) async {
    final (int, String) pollResp;
    try {
      pollResp = await _get(t, a, '$_api/sync/poll', {
      'conversationId': cid,
      'manager': managerId,
      'v': '2',
      'mode': 'in_tab',
      'dial': 'initial',
        'first': '1',
      });
    } on HarkSendException catch (e) {
      // 轮询相位定三态:_get 的 notSubmitted 不得在提交后外泄。
      throw HarkSendException(e.message,
          outcome: submitted ? TurnOutcome.submitted : TurnOutcome.notSubmitted, kind: e.kind);
    }
    final (status, body) = pollResp;
    if (status == 401 || status == 403) {
      final kind = ChannelFlow.classifyResponse(status, body);
      throw HarkSendException('Hark 登录已过期或被风控拦截',
          outcome: submitted ? TurnOutcome.submitted : TurnOutcome.notSubmitted,
          kind: kind == ChannelErrorKind.unknown ? ChannelErrorKind.auth : kind);
    }
    if (status < 200 || status >= 300) {
      final kind = ChannelFlow.classifyResponse(status, body);
      if (kind != ChannelErrorKind.network && kind != ChannelErrorKind.unknown) {
        throw HarkSendException('Hark 轮询 HTTP $status',
            outcome: submitted ? TurnOutcome.submitted : TurnOutcome.notSubmitted, kind: kind);
      }
      return false;
    }
    // 基线严格:2xx 但 body 非 JSON 对象/frames 非列表=畸形,
    // 不算基线成功(假基线会把旧回复认成本轮)。空 frames 合法。
    final decoded = _jsonOrNull(body);
    if (decoded == null) {
      if (submitted) throw HarkSendException('Hark 轮询 2xx 非 JSON', outcome: TurnOutcome.submitted, kind: ChannelErrorKind.protocolChanged);
      return false;
    }
    final pollErr = ChannelFlow.structuredErrorKind(decoded);
    if (pollErr != null) {
      throw HarkSendException('Hark 轮询错误体',
          outcome: submitted ? TurnOutcome.submitted : TurnOutcome.notSubmitted, kind: pollErr);
    }
    final frames = decoded['frames'];
    if (frames is! List) return false;
    // 先全量校验再应用:畸形帧不得半应用污染基线后重试重复拼接。
    final parsed = <Map<String, dynamic>>[];
    for (final fr in frames) {
      final v = fr is String ? _jsonOrNull(fr) : (fr is Map ? fr.cast<String, dynamic>() : null);
      if (v == null) return false;
      // frame 严格:未知 type/结构错误不算基线成功。
      final type = v['type'];
      if (type == 'error' || ChannelFlow.structuredErrorKind(v) != null) {
        // 帧级结构化错误统一停号,不当畸形帧吞成 network。
        throw HarkSendException('Hark 帧错误体',
            outcome: submitted ? TurnOutcome.submitted : TurnOutcome.notSubmitted,
            kind: ChannelFlow.structuredErrorKind(v) ?? ChannelErrorKind.protocolChanged);
      }
      if (type == 'snapshot') {
        final data = v['data'] is Map ? (v['data'] as Map).cast<String, dynamic>() : v;
        final msgs = data['messages'];
        if (msgs is List) {
          if (msgs.any((m) => m is! Map || (m['id']?.toString() ?? '').isEmpty || m['role'] is! String)) return false;
        } else if (msgs is Map) {
          // 空 id 复用 map key;非空 id 与 key 不符才算畸形。
          if (msgs.entries.any((e) => e.value is! Map || (e.value as Map)['role'] is! String ||
              (((e.value as Map)['id']?.toString().trim() ?? '').isNotEmpty &&
                  (e.value as Map)['id'].toString().trim() != e.key.toString().trim()))) {
            return false;
          }
        } else {
          return false;
        }
      } else if (type == 'patches') {
        final patches = v['data'] is List ? v['data'] as List : v['patches'];
        if (patches is! List) return false;
        for (final p in patches) {
          if (p is! Map) return false;
          final op = p['op'];
          if (op != 'entry_add' && op != 'message_add' && op != 'message_update') return false;
          final pid = (p['id'] ?? p['messageId'] ?? (p['value'] is Map ? (p['value'] as Map)['id'] : null))?.toString().trim() ?? '';
          if (pid.isEmpty) return false;
          final fields = p['fields'];
          if (fields != null && fields is! Map) return false;
          final f = fields is Map ? fields : p;
          for (final k in ['content', 'text', 'message', 'delta', 'role']) {
            if (f[k] != null && f[k] is! String) return false;
          }
          if (f['isStreaming'] != null && f['isStreaming'] is! bool) return false;
          final val = p['value'] ?? p['message'];
          if (val is Map && val['id'] != null && val['id'].toString().trim().isNotEmpty && val['id'].toString().trim() != pid) return false; // 空 id 复用 patch id
          if (val is Map) {
            for (final k in ['content', 'text', 'message', 'delta', 'role']) {
              if (val[k] != null && val[k] is! String) return false;
            }
            if (val['isStreaming'] != null && val['isStreaming'] is! bool) return false;
          }
        }
      } else {
        throw HarkSendException('Hark 未知帧 type', outcome: submitted ? TurnOutcome.submitted : TurnOutcome.notSubmitted, kind: ChannelErrorKind.protocolChanged);
      }
      parsed.add(v);
    }
    if (requireSnapshot && !parsed.any((v) => v['type'] == 'snapshot')) return false;
    // 单元级重放去重按累计计数:帧表无序重打包(同 patch 拆/并
    // 帧、键序、帧序变化)指纹不变,不双计 delta;合法重复
    // delta(累计表增长)按出现次数放行新增份。应用序严格按
    // 帧表原序(seq):patch/snapshot 不重排——重排会把终态后
    // 迟到 delta 拼进终态全文、或把终态 snapshot 提前吸收
    // 后续 delta,合成假终态/假截断。delta 占位 pending 与
    // snapshot 全文的合并由 _upsert 按到达序处理。
    final units = <Map<String, dynamic>>[];
    for (final v in parsed) {
      if (v['type'] == 'snapshot') {
        final data = v['data'] is Map ? (v['data'] as Map).cast<String, dynamic>() : v;
        final msgs = data['messages'];
        if (msgs is List) {
          for (final m in msgs) {
            if (m is Map) {
              units.add({'type': 'snapshot', 'data': {'messages': [m]}});
            }
          }
        } else if (msgs is Map) {
          for (final e in msgs.entries) {
            // map 形归一为 list 形单消息单元(空 id 填 key),
            // 与 list 形同消息同指纹,不因容器形状双应用。
            final mv = e.value is Map
                ? {...(e.value as Map).cast<String, dynamic>()}
                : <String, dynamic>{};
            if ((mv['id']?.toString().trim() ?? '').isEmpty) mv['id'] = e.key;
            units.add({'type': 'snapshot', 'data': {'messages': [mv]}});
          }
        }
      } else {
        final patches = v['data'] is List ? v['data'] as List : (v['patches'] as List? ?? const []);
        for (final p in patches) {
          units.add({'type': 'patches', 'data': [p]});
        }
      }
    }
    final inThisPoll = <String, int>{};
    for (final u in units) {
      // 部分快照指纹/去重终单调:snapshot 单元不走去重——
      // 部分快照(子集消息/子集字段)与全量快照同消息指纹
      // 碰撞会误杀终态重申;快照 upsert 本身单调(终态吸收/
      // 延伸/陈旧不回滚),重放幂等,每轮照常应用保终态单调。
      // patches/delta 仍按累计计数去重防双拼。
      if (u['type'] == 'snapshot') {
        _applyFrame(u, messages);
        continue;
      }
      final key = _canonicalJson(u);
      final occurrence = (inThisPoll[key] = (inThisPoll[key] ?? 0) + 1);
      if (seenFrameCounts != null && occurrence <= (seenFrameCounts[key] ?? 0)) continue;
      _applyFrame(u, messages);
    }
    if (seenFrameCounts != null) {
      inThisPoll.forEach((k, n) {
        if (n > (seenFrameCounts[k] ?? 0)) seenFrameCounts[k] = n;
      });
    }
    return true;
  }

  /// 单元指纹规范化:键序无关、深层字段全量入指纹。迭代展开
  /// 不递归,深嵌套不栈溢也不以占位符吞掉深层差异(深层不同
  /// 的单元不得同指纹被去重误杀)。整数值 num 归一(1 与 1.0
  /// 同指纹),其余标量 JSON 编码区分类型。
  static String _canonicalJson(Object? root) {
    final out = StringBuffer();
    // 工作栈:(_Lit 字面量) 与待展开值交替压栈,逆序弹出即正序输出。
    final stack = <Object?>[root];
    while (stack.isNotEmpty) {
      final v = stack.removeLast();
      if (v is _CanonicalLit) {
        out.write(v.text);
      } else if (v is Map) {
        final keys = v.keys.map((e) => '$e').toList()..sort();
        stack.add(const _CanonicalLit('}'));
        for (var i = keys.length - 1; i >= 0; i--) {
          stack.add(v[keys[i]]);
          stack.add(_CanonicalLit('${i == 0 ? '' : ','}${jsonEncode(keys[i])}:'));
        }
        stack.add(const _CanonicalLit('{'));
      } else if (v is List) {
        stack.add(const _CanonicalLit(']'));
        for (var i = v.length - 1; i >= 0; i--) {
          stack.add(v[i]);
          if (i > 0) stack.add(const _CanonicalLit(','));
        }
        stack.add(const _CanonicalLit('['));
      } else if (v is num && v.isFinite && v == v.roundToDouble()) {
        out.write(v.toInt());
      } else {
        out.write(jsonEncode(v));
      }
    }
    return out.toString();
  }

  static void _upsert(Map<String, _Msg> messages, String? id, Map<String, dynamic> m, {bool baseSeen = false}) {
    final rawId = m['id']?.toString().trim() ?? '';
    final mid = rawId.isNotEmpty ? rawId : (id ?? '').trim(); // 空 id 复用 key/patch id
    if (mid.isEmpty) return;
    String pickContent() {
      for (final k in ['content', 'text', 'message']) {
        final v = m[k];
        if (v is String && v.isNotEmpty) return v;
      }
      return '';
    }
    final incoming = pickContent();
    final prev = messages[mid];
    final blockedIn = _blockedRoleOf(m);
    final roleIn = blockedIn ?? m['role']?.toString() ?? '';
    if (prev != null && blockedIn != null) prev.roleBlocked = true;
    if (prev != null && prev.isFinal) {
      // final 吸收:迟到 delta/streaming/异文不改写终态,角色仅
      // 占位未定角色时补齐。无序终快照例外:快照/entry 全文
      // 是终态文本的真延伸(前缀+更长)时采纳延伸——增量先
      // 终态、终快照后到不得截断在增量长度;异文/短文仍吸收。
      if (prev.role.isEmpty && roleIn.isNotEmpty) prev.role = roleIn;
      // 重放终重写阻断:终态延伸只认显式终态(isStreaming=false)
      // 快照/entry,流式重放追加不改写已终态文本。
      if (_normRole(roleIn) != 'user' &&
          m['isStreaming'] == false &&
          incoming.length > prev.content.length &&
          incoming.startsWith(prev.content)) {
        prev.content = incoming;
      }
      prev.placeholder = false;
      return;
    }
    if (prev != null && prev.placeholder && incoming.isEmpty && !baseSeen) {
      if (roleIn.isNotEmpty) prev.role = roleIn;
      return;
    }
    if (prev != null && prev.placeholder && incoming.isEmpty && baseSeen) {
      // entry/snapshot 到达即 base 已见:pending 保留为内容,占位解除。
      prev.content = prev.pendingDeltas;
      prev.pendingDeltas = '';
      prev.placeholder = false;
      if (roleIn.isNotEmpty) prev.role = roleIn;
      // final 吸收:占位已终态时 base 的陈旧 streaming=true 不复活;
      // 未终态才采纳 base 标记,无标记保持三态未知/原值。
      if (!prev.isFinal && m['isStreaming'] is bool) {
        prev.streaming = m['isStreaming'] as bool;
        if (prev.streaming == false && prev.content.trim().isNotEmpty) prev.isFinal = true;
      }
      return;
    }
    var content = incoming;
    if (prev != null && prev.pendingDeltas.isNotEmpty) {
      content = mergeHarkPlaceholder(incoming, prev.pendingDeltas);
    } else if (prev != null && prev.streaming == false && prev.content.isNotEmpty &&
        incoming.isNotEmpty && incoming != prev.content && !incoming.startsWith(prev.content)) {
      content = prev.content; // final 单调不被陈旧 snapshot 回滚
    } else if (prev != null && prev.content.length > incoming.length &&
        (prev.content.startsWith(incoming) || incoming.isEmpty)) {
      content = prev.content;
    } else if (prev != null && prev.streaming == true && prev.content.length >= incoming.length &&
        incoming.isNotEmpty && !incoming.startsWith(prev.content)) {
      content = prev.content; // streaming 陈旧 snapshot 不回滚
    }
    final explicitStreaming = m['isStreaming'] is bool ? m['isStreaming'] as bool : null;
    // 完成单调:已 final 且 incoming 未延伸,陈旧 true 不复活。
    final keepFinal = prev != null && prev.streaming == false && prev.content.isNotEmpty &&
        !incoming.startsWith(prev.content);
    final msg = _Msg(
      roleIn.isNotEmpty ? roleIn : (prev?.role ?? ''),
      content,
      // 三态:无标记且无前值保持 null(未知),不冒充终态。
      keepFinal ? false : (explicitStreaming ?? prev?.streaming),
    );
    if (msg.streaming == false && msg.content.trim().isNotEmpty) msg.isFinal = true;
    msg.deltaOrigin = prev?.deltaOrigin ?? false;
    msg.roleBlocked = (prev?.roleBlocked ?? false) || blockedIn != null;
    // pending 已合并进 content;占位在 base 到达后解除。
    messages[mid] = msg;
  }

  static void _applyFrame(Map<String, dynamic> frame, Map<String, _Msg> messages) {
    switch (frame['type']) {
      case 'snapshot':
        final data = frame['data'] is Map ? (frame['data'] as Map).cast<String, dynamic>() : frame;
        final msgs = data['messages'];
        if (msgs is List) {
          for (final m in msgs) {
            if (m is Map) _upsert(messages, null, m.cast<String, dynamic>(), baseSeen: true);
          }
        } else if (msgs is Map) {
          for (final e in msgs.entries) {
            if (e.value is Map) _upsert(messages, e.key.toString(), (e.value as Map).cast<String, dynamic>(), baseSeen: true);
          }
        }
      case 'patches':
        final patches = frame['data'] is List ? frame['data'] as List : (frame['patches'] as List? ?? const []);
        for (final p in patches) {
          if (p is! Map) continue;
          final patch = p.cast<String, dynamic>();
          final id = (patch['id'] ?? patch['messageId'])?.toString().trim();
          switch (patch['op']) {
            case 'entry_add' || 'message_add':
              final v = patch['value'] ?? patch['message'];
              if (v is Map) _upsert(messages, id, v.cast<String, dynamic>(), baseSeen: true);
            case 'message_update':
              final fields = patch['fields'] is Map ? (patch['fields'] as Map).cast<String, dynamic>() : patch;
              var existing = id == null ? null : messages[id];
              // 占位抢空死:isStreaming 单独到达不建空占位抢槽
              // (空占位会挡 entry/候选判定到超时);须带文本/
              // delta/角色才建占位,纯标记等 entry 自带。
              final hasPayload = fields['content'] is String && (fields['content'] as String).isNotEmpty ||
                  fields['text'] is String && (fields['text'] as String).isNotEmpty ||
                  fields['message'] is String && (fields['message'] as String).isNotEmpty ||
                  fields['delta'] is String && (fields['delta'] as String).isNotEmpty ||
                  fields['role'] is String && (fields['role'] as String).isNotEmpty ||
                  fields['sender'] is String && (fields['sender'] as String).isNotEmpty ||
                  fields['author'] is String && (fields['author'] as String).isNotEmpty;
              if (existing == null && id != null && hasPayload) {
                existing = _Msg('', '', null)
                  ..placeholder = true
                  ..deltaOrigin = true;
                messages[id] = existing;
              }
              final blockedField = _blockedRoleOf(fields);
              if (existing != null && blockedField != null) {
                existing.roleBlocked = true;
                existing.role = blockedField;
              }
              if (existing != null && existing.isFinal) {
                // final 吸收:迟到 delta/streaming/异文不改写终态;
                // 全文真延伸(前缀+更长)采纳,防增量终态截断。
                if (existing.role.isEmpty && fields['role'] is String && (fields['role'] as String).isNotEmpty) {
                  existing.role = fields['role'] as String;
                }
                final fc = [fields['content'], fields['text'], fields['message']]
                    .whereType<String>().where((e) => e.isNotEmpty).firstOrNull;
                if (fc != null && fc.length > existing.content.length &&
                    fc.startsWith(existing.content) &&
                    fields['isStreaming'] == false &&
                    _normRole('${fields['role'] ?? ''}') != 'user') {
                  existing.content = fc;
                }
              } else if (existing != null) {
                final c = [fields['content'], fields['text'], fields['message']].whereType<String>().where((e) => e.isNotEmpty).firstOrNull;
                if (c is String && c.isNotEmpty) {
                  if (existing.placeholder) {
                    existing.content = mergeHarkPlaceholder(c, existing.pendingDeltas);
                    existing.pendingDeltas = '';
                    existing.placeholder = false;
                  } else if (c.length >= existing.content.length ||
                      c.startsWith(existing.content)) {
                    existing.content = c;
                  } // 陈旧短全文不回滚
                }
                if (fields['delta'] is String && c == null) {
                  final d = fields['delta'] as String;
                  // 终态 delta 重放去重;流式合法重复 delta 照常拼接。
                  // 基线/终截全文已含该 delta(长指纹尾段或整文
                  // 重放)时不重复吸收同一文本,哪怕 existing
                  // 终态标记未到。
                  final terminalReplay = existing.content.isNotEmpty &&
                      d.isNotEmpty &&
                      ((fields['isStreaming'] == false &&
                              existing.streaming == false &&
                              existing.content.endsWith(d)) ||
                          (d.length >= 8 &&
                              fields['isStreaming'] == false &&
                              existing.content.endsWith(d)) ||
                          (d.length >= 8 && d == existing.content));
                  if (d.isNotEmpty && !terminalReplay) {
                    if (existing.placeholder) {
                      existing.pendingDeltas += d;
                      existing.content += d;
                    } else {
                      existing.content += d;
                    }
                  }
                }
                if (fields['role'] is String && (fields['role'] as String).isNotEmpty) {
                  existing.role = fields['role'] as String;
                }
                if (fields['isStreaming'] is bool) {
                  // 占位期完成标记也记;已终态陈旧 true 不复活。
                  if (!(fields['isStreaming'] == true && existing.streaming == false &&
                      existing.content.isNotEmpty && c == null)) {
                    existing.streaming = fields['isStreaming'] as bool;
                  }
                  // delta-only 占位终态:显式 false+非空即 final,
                  // 不等 entry/role 到达才认(占位标记保留待 base 解除)。
                  if (existing.streaming == false && existing.content.trim().isNotEmpty) {
                    existing.isFinal = true;
                  }
                }
              }
          }
        }
    }
  }

  // 基线指纹全量:新 id 携带基线原文(任意长度全文相等)或
  // 长文包含关系(重放换 id、加前后缀冒充)不认作本轮回复;
  // responseId 直达候选不走此过滤,真回复与基线同文仍可认。
  static String _normRole(String role) =>
      ChannelFlow.foldConfusables(role).trim().toLowerCase();
  // 角色扩展别名:sender/author/actor/kind/type 任一指示非
  // assistant 角色(system/tool/function/developer/user 及其
  // 复合变体 system-message/tool_result)即封堵。嵌套对象同扫:
  // sender:{role:system}/author:{kind:tool}/meta:{role:user}/
  // message:{role:system} 不因 role=assistant 顶层标注洗白;
  // 全角/零宽/同形字角色值(systеm/ｓｙｓｔｅｍ)折叠同判。
  // 深层 kind/type 只在身份键(sender/author 等)之下认,附件/
  // tool_calls 等普通嵌套 type 不误封。嵌套 assistant 认领
  // 不产生资格(资格仍只认顶层 role/delta 占位)。
  static String? _blockedRoleOf(Map<String, dynamic> m) {
    const badRoles = ['system', 'tool', 'function', 'developer', 'user', 'human'];
    const identityKeys = {'role', 'sender', 'author', 'actor', 'origin', 'from', 'participant', 'identity'};
    String? checkValue(Object? v) {
      if (v is! String) return null;
      final toks = ChannelFlow.foldConfusables(v)
          .replaceAllMapped(RegExp(r'([a-z0-9])([A-Z])'),
              (mm) => '${mm[1]} ${mm[2]}')
          .toLowerCase()
          .replaceAll(RegExp(r'[^a-z]+'), ' ')
          .split(' ')
          .toSet();
      for (final bad in badRoles) {
        if (toks.contains(bad)) return bad;
      }
      return null;
    }

    var nodes = 0;
    String? walk(Object? v, int depth, String parentKey, bool top) {
      if (depth > 6 || ++nodes > 512) return null;
      if (v is Map) {
        for (final e in v.entries) {
          final k = ChannelFlow.foldConfusables('${e.key}')
              .trim()
              .toLowerCase();
          final isIdentity = identityKeys.contains(k);
          final isKindType = k == 'kind' || k == 'type' || k == 'name';
          if (isIdentity || (isKindType && (top || identityKeys.contains(parentKey)))) {
            final hit = checkValue(e.value);
            if (hit != null) return hit;
            // 身份键下列表/对象形态(sender:['system']/
            // author:{name:'system'})继续下钻核查。
            if (e.value is Map || e.value is List) {
              final nested = walk(e.value, depth + 1, k, false);
              if (nested != null) return nested;
            }
            continue;
          }
          if (e.value is Map || e.value is List) {
            final nested = walk(e.value, depth + 1, k, false);
            if (nested != null) return nested;
          }
        }
      } else if (v is List) {
        for (final e in v.take(64)) {
          // 身份键下裸字符串列表(sender:['system'])同判。
          if (identityKeys.contains(parentKey)) {
            final hit = checkValue(e);
            if (hit != null) return hit;
          }
          if (e is Map || e is List) {
            final nested = walk(e, depth + 1, parentKey, false);
            if (nested != null) return nested;
          }
        }
      }
      return null;
    }

    return walk(m, 0, '', true);
  }
  // 回声归一:引号/括号/标点包裹的 prompt 原文仍是回声。
  static String _normEcho(String text) {
    var t = ChannelFlow.foldConfusables(text).trim();
    // markdown/引用包裹与角色标签前缀剥离(**prompt**、> prompt、
    // 用户:prompt、You said: prompt 仍是回声)。
    t = t.replaceAll(RegExp(r'^(?:>\s*)+'), '');
    t = t.replaceFirst(
        RegExp(r'^(?:user|human|you said|prompt|用户|提问|问题)\s*[:：]\s*',
            caseSensitive: false),
        '');
    const strip = ' \t\n「『」』【】《》()[]<>"“”。.!！?？:：;；,，*_`#~';
    while (t.isNotEmpty && strip.contains(t[0])) {
      t = t.substring(1).trimLeft();
    }
    while (t.isNotEmpty && strip.contains(t[t.length - 1])) {
      t = t.substring(0, t.length - 1).trimRight();
    }
    return t.replaceAll(RegExp(r'\s+'), ' ').toLowerCase();
  }
  static bool _isEcho(String text, String prompt) {
    if (prompt.trim().isEmpty) return false;
    final t = _normEcho(text);
    final pr = _normEcho(prompt);
    if (pr.isEmpty) return false;
    if (t == pr) return true;
    // 空格/重复/短包裹变体:去空格相等、prompt 重复、prompt
    // 加短前后缀标签(<=12 字)仍是回声,不认作新回复。
    if (t.replaceAll(' ', '') == pr.replaceAll(' ', '')) return true;
    if (t == '$pr $pr' || t == '$pr$pr') return true;
    if (t.contains(pr) && t.length <= pr.length + 12) return true;
    return false;
  }
  static bool _isBaselineLongText(String text, Map<String, String> beforeText) =>
      beforeText.values.any((b) {
        final base = b.trim();
        if (base.isEmpty) return false;
        if (base == text) return true;
        // 基线原文加前后缀换 id 重放:短基线(>=6)包含关系
        // 同样不认,不只认 >=80 长文包含。
        if (base.length >= 6 && text.contains(base)) return true;
        return text.length >= 80 &&
            base.length >= 80 &&
            base.contains(text);
      });

  // 空基线槽只认 responseId 绑定候选:基线空槽被非 responseId
  // 候选填充(claimed)可能是别端/别轮占用冒充,不认;只有
  // 本轮 responseMessageId 的槽填充才是本轮首帧证据。
  static bool _emptyBaseline(String id, Set<String> beforeIds,
          Map<String, String> beforeText, String responseId) =>
      id == responseId &&
      beforeIds.contains(id) &&
      (beforeText[id]?.trim().isEmpty ?? true);

  static String _partialText(Map<String, _Msg> messages, Set<String> beforeIds, String responseId,
      [Map<String, String> beforeText = const {}, String prompt = '']) {
    final d = messages[responseId];
    // direct 占位 partial 同候选门:prompt 回声/基线原文不冒充。
    if (d != null &&
        !d.roleBlocked &&
        const {'assistant', ''}.contains(_normRole(d.role)) &&
        d.content.trim().isNotEmpty &&
        !_isEcho(d.content, prompt) &&
        (!d.placeholder || d.isFinal || d.role == 'assistant' ||
            !_isBaselineLongText(d.content.trim(), beforeText))) {
      return d.content.trim();
    }
    for (final e in messages.entries) {
      if (!e.value.roleBlocked && _normRole(e.value.role) == 'assistant' && e.value.content.trim().isNotEmpty &&
          !_isEcho(e.value.content, prompt) &&
          (!beforeIds.contains(e.key) || _emptyBaseline(e.key, beforeIds, beforeText, responseId)) &&
          !_isBaselineLongText(e.value.content.trim(), beforeText)) {
        return e.value.content.trim();
      }
    }
    return '';
  }

  /// 回复候选+streaming 三态:文本先回,终态判定由调用方按稳定
  /// 轮数做(streaming=true 卡死稳定 6 轮、false/未知稳定 3 轮)。
  static (String, bool?) _replyInfo(
    Map<String, _Msg> messages,
    Set<String> beforeIds,
    Map<String, String> beforeText,
    String responseId, [
    String prompt = '',
  ]) {
    final direct = messages[responseId];
    // 无回声不变式:direct 文本与 prompt 原文相同是用户回声,
    // 哪怕占位/assistant 标注也不认作新回复。
    if (direct != null &&
        !direct.roleBlocked &&
        const {'assistant', ''}.contains(_normRole(direct.role)) &&
        direct.content.trim().isNotEmpty &&
        !_isEcho(direct.content, prompt) &&
        (!direct.placeholder || direct.isFinal ||
            _normRole(direct.role) == 'assistant')) {
      return (direct.content.trim(), direct.streaming);
    }
    // direct 占位未终态不独占(服务器另赋 id 时非直终态可认,
    // 空占位不挡不致死);非直冒充靠下方先见序门约束。
    // 候选按首见序:先见流式候选不被后到终态候选抢占(他端
    // 终态冒充),后到终态仅在延伸先见文本时接替;不取最长。
    (String, bool?)? finalCandidate;
    (String, bool?)? streamingCandidate;
    var finalIdx = 1 << 30, streamingIdx = 1 << 30, idx = 0;
    for (final e in messages.entries) {
      idx++;
      if (e.key == responseId) continue; // direct 占位不独占不参与先见优先
      final m = e.value;
      if (m.content.trim().isEmpty) continue;
      // 基线已有 id 不认(别端续写/空槽 claimed 冒充),空基线槽
      // 只认 responseId 绑定;新 id 携带基线原文(换 id 重放)不认,
      // 不以最长文本冒充本轮。
      if (beforeIds.contains(e.key) && !_emptyBaseline(e.key, beforeIds, beforeText, responseId)) continue;
      if (_isBaselineLongText(m.content.trim(), beforeText)) continue;
      if (_isEcho(m.content, prompt)) continue; // 候选回声不认
      // 候选角色严格:assistant 或无角色 delta 占位;system/
      // tool/user(大小写变体)冒充角色不认。
      final eligible = !m.roleBlocked &&
          (_normRole(m.role) == 'assistant' ||
              ((m.placeholder || m.deltaOrigin) &&
                  _normRole(m.role).isEmpty));
      if (!eligible) continue;
      final cand = (m.content.trim(), m.streaming);
      if (m.streaming == false) {
        if (finalCandidate == null) { finalCandidate = cand; finalIdx = idx; }
      } else {
        if (streamingCandidate == null) { streamingCandidate = cand; streamingIdx = idx; }
      }
    }
    if (finalCandidate != null && streamingCandidate != null &&
        streamingIdx < finalIdx &&
        !finalCandidate.$1.startsWith(streamingCandidate.$1)) {
      return streamingCandidate; // 先见流式优先,后到异文终态不冒充
    }
    if (finalCandidate != null) return finalCandidate;
    if (streamingCandidate != null) return streamingCandidate;
    // direct 占位落候选兜底同门:未终态无角色占位携带基线
    // 原文/prompt 回声不得冒充无回声新回复;真 delta 占位
    // (非基线非回声)仍可认,终态由稳定轮数定。
    if (direct != null &&
        !direct.roleBlocked &&
        const {'assistant', ''}.contains(_normRole(direct.role)) &&
        direct.content.trim().isNotEmpty &&
        !_isEcho(direct.content, prompt) &&
        !_isBaselineLongText(direct.content.trim(), beforeText)) {
      return (direct.content.trim(), direct.streaming);
    }
    return ('', null);
  }

  /// 完整一轮:门/健康/已验证/代理未接线拒绝 -> 抗封选号预留 ->
  /// markUsed 落盘 -> 协议发送 -> 错误生产者落盘停号/冷却。
  static Future<String> sendWithAntiBan(
    AccountStore store,
    String accountId,
    String prompt, {
    HarkTransport? transport,
    int? nowMs,
    AccountReservation? existingReservation,
  }) async {
    AccountChannelGate.require(AccountChannel.hark);
    final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final accounts = await store.list();
    final picked = existingReservation != null
        ? AntiBanPolicy.adoptReservation(accounts, existingReservation, now,
            channel: AccountChannel.hark, accountId: accountId)
        : AntiBanPolicy.pickAndReserve(
            accounts,
            now,
            channel: AccountChannel.hark,
            stickyId: accountId,
            eligibleIds: {accountId},
          );
    if (picked == null) {
      throw HarkSendException('Hark 账号不可用(门关/冷却/忙/间隔/额度/未启用)', outcome: TurnOutcome.notSubmitted);
    }
    final (account, reservation) = picked;
    var gateEpoch = AccountChannelGate.epoch;
    String? phaseToken;
    var phaseSubmitting = false;
    try {
      if (account.authSource != AuthSource.verified || !account.authCookieExact) {
        throw HarkSendException('Hark 登录未经 cookie 核实(用户自证),拒绝协议发送', outcome: TurnOutcome.notSubmitted);
      }
      if (account.hasProxy) {
        throw HarkSendException('代理尚未接线:拒绝直连发送防出口泄漏', outcome: TurnOutcome.notSubmitted);
      }
      final block = ChannelFlow.startBlock(account, now);
      if (block != null) {
        throw HarkSendException('Hark 启动被拦:${block.name}', outcome: TurnOutcome.notSubmitted);
      }
      try {
        phaseToken = await AntiBanPolicy.beginSendPhase(AccountChannel.hark, account.id);
      } catch (_) {
        throw HarkSendException('发送相位占位/落盘失败,未提交拒发', outcome: TurnOutcome.notSubmitted);
      }
      AntiBanPolicy.beginInFlight(reservation.token);
      await store.markUsed(account, now, reservationToken: reservation.token);
      try {
        await AntiBanPolicy.advanceSendPhase(phaseToken, 'submitting');
        phaseSubmitting = true;
      } catch (_) {
        throw HarkSendException('发送相位推进落盘失败,按未知停号不提交', outcome: TurnOutcome.unknown);
      }
      gateEpoch = AccountChannelGate.epoch;
      final result = await runZoned(() => sendOnce(account, prompt, transport: transport), zoneValues: {#accountGateEpoch: gateEpoch});
      if (AccountChannelGate.epoch != gateEpoch) {
        throw HarkSendException('发送期间渠道门翻转,结果按未知已提交停号', outcome: TurnOutcome.unknown, partialText: result);
      }
      await ChannelFlow.invalidateQuotaOrQuarantine(store, account);
      try {
        await AntiBanPolicy.endSendPhase(phaseToken, definite: true);
      } catch (_) {
        throw HarkSendException('回复已得但相位清日志失败,按已提交停号不重发', outcome: TurnOutcome.submitted, partialText: result);
      }
      return result;
    } on HarkSendException catch (e) {
      // 门翻转后未提交结论失效按 unknown 停;错误生产者落盘停号。
      final eff = AccountChannelGate.epoch != gateEpoch && e.outcome == TurnOutcome.notSubmitted
          ? HarkSendException(e.message, outcome: TurnOutcome.unknown, kind: e.kind, partialText: e.partialText)
          : e;
      await ChannelFlow.persistStop(store, account, eff.kind, originalError: eff, outcome: eff.outcome);
      if (phaseToken != null) {
        try { await AntiBanPolicy.endSendPhase(phaseToken, definite: eff.outcome != TurnOutcome.unknown); } catch (_) {}
      }
      throw eff;
    } catch (_) {
      if (phaseToken != null) {
        try { await AntiBanPolicy.endSendPhase(phaseToken, definite: !phaseSubmitting); } catch (_) {}
      }
      rethrow;
    } finally {
      AntiBanPolicy.endInFlight(reservation.token);
      try { await store.clearBusy(account, expectedBusyUntilMs: now + 660000); } catch (_) {}
      if (existingReservation == null) AntiBanPolicy.releaseReservation(reservation.token);
    }
  }
}

/// 注册全部 hark 账号执行器(selectable 唯一就绪事实源)。
/// 未联调实验性:注册不等于已验证可达,发送失败三态如实抛。
void registerHarkExecutors(AccountStore store, List<AccountRecord> accounts) {
  for (final a in accounts) {
    if (a.channel != AccountChannel.hark || a.authSource != AuthSource.verified || !a.authCookieExact || !a.authCookieExact) continue;
    MemberExecutorRegistry.register(
      MemberExecutor(
        id: a.id,
        kind: MemberKind.accountChannel,
        send: (prompt, {reservation}) => HarkSender.sendWithAntiBan(store, a.id, prompt, existingReservation: reservation),
      ),
    );
  }
}
