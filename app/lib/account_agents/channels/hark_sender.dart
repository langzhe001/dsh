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

class _Msg {
  _Msg(this.role, this.content, this.streaming);
  String role;
  String content;
  bool streaming;
  String pendingDeltas = '';
  bool placeholder = false;
}

/// 占位合并:base 与先到 pending 按最大重叠拼接,不重复不丢字。
/// base='a',pending='ab' -> 'ab';base='ha',pending='ha' -> 'ha';
/// base='',pending='ha' -> 'ha';无重叠 base+pending。
String mergeHarkPlaceholder(String base, String pending) {
  if (pending.isEmpty) return base;
  if (base.isEmpty) return pending;
  if (base == pending) return base;
  if (pending.startsWith(base)) return pending;
  if (pending.length > 1 && (base.startsWith(pending) || base.endsWith(pending))) return base;
  if (pending.length >= 3 && base.contains(pending)) return base;
  for (var k = pending.length - 1; k > 0; k--) {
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
    void gateStep() { if (Zone.current[#accountGateEpoch] != null) AccountChannelGate.requireEpoch(AccountChannel.hark, epoch0); }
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
    final seenFrames = <String>{};
    var baselineOk = false;
    for (var i = 0; i < 2 && !baselineOk; i++) { gateStep();
      baselineOk = await _poll(t, account, cid, managerId, messages, seenFrames: seenFrames, requireSnapshot: true);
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
      // 原生 needs-auth 在提交前核查抛出=确认未提交;其余 POST
      // 已发出结果未知按已提交对待,禁止重发/DOM 回退。429 分类保留。
      final kind = ChannelFlow.classifyNativeError(e is PlatformException ? e.code : '$e');
      throw HarkSendException(
        'Hark 发送请求失败: $e',
        outcome: kind == ChannelErrorKind.auth ? TurnOutcome.notSubmitted : TurnOutcome.unknown,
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
    if (_jsonOrNull(sendBody) == null && sendBody.trim().isNotEmpty) {
      throw HarkSendException('Hark 发送 2xx 非 JSON', outcome: TurnOutcome.unknown, kind: ChannelErrorKind.protocolChanged);
    }
    final sendErr = ChannelFlow.structuredErrorKind(_json(sendBody));
    if (sendErr != null) {
      throw HarkSendException('Hark 发送错误体', outcome: TurnOutcome.unknown, kind: sendErr); // 2xx 错误体可能已受理
    }
    // 4) 轮询回复:新 assistant 消息或基线消息内容变化,稳定 3 轮。
    final deadline = DateTime.now().add(pollDeadline);
    var settled = 0;
    var lastText = '';
    while (DateTime.now().isBefore(deadline)) { gateStep();
      var pollOk = false;
      try {
        pollOk = await _poll(t, account, cid, managerId, messages, submitted: true, seenFrames: seenFrames);
      } on HarkSendException catch (e) {
        // 已提交阶段:auth/429/风控停号如实抛 submitted 落盘冷却,
        // 不得吞掉继续轮询到超时变 network 绕过持久停;仅网络抖动续轮。
        if (e.kind != ChannelErrorKind.network && e.kind != ChannelErrorKind.unknown) {
          throw HarkSendException(e.message, outcome: e.outcome, kind: e.kind,
              partialText: e.partialText.isNotEmpty ? e.partialText : _partialText(messages, beforeIds, responseId));
        }
      }
      final text = _replyText(messages, beforeIds, beforeText, responseId);
      if (!pollOk) {
        settled = 0; // 畸形/失败轮询不凑 settled
      } else if (text.isNotEmpty && text == lastText) {
        if (++settled >= 3) return text;
      } else {
        settled = 0;
        lastText = text;
      }
      await Future<void>.delayed(pollInterval);
    }
    throw HarkSendException('Hark 回复轮询超时(已提交,不重发)',
        outcome: TurnOutcome.submitted, kind: ChannelErrorKind.network, partialText: lastText.isNotEmpty ? lastText : _partialText(messages, beforeIds, responseId));
  }

  static Future<(int, String)> _get(HarkTransport t, AccountRecord a, String path, Map<String, String> query) async {
    try {
      return await t(a, method: 'GET', path: path, query: query);
    } on HarkSendException {
      rethrow;
    } on AccountGateClosedException {
      rethrow;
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
    Set<String>? seenFrames,
    bool requireSnapshot = false,
  }) async {
    final (status, body) = await _get(t, a, '$_api/sync/poll', {
      'conversationId': cid,
      'manager': managerId,
      'v': '2',
      'mode': 'in_tab',
      'dial': 'initial',
      'first': '1',
    });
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
          if (msgs.values.any((m) => m is! Map || m['role'] is! String)) return false;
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
          if (val is Map && val['id'] != null && val['id'].toString().trim() != pid) return false;
        }
      } else {
        throw HarkSendException('Hark 未知帧 type', outcome: submitted ? TurnOutcome.submitted : TurnOutcome.notSubmitted, kind: ChannelErrorKind.protocolChanged);
      }
      parsed.add(v);
    }
    if (requireSnapshot && !parsed.any((v) => v['type'] == 'snapshot')) return false;
    for (final v in parsed) {
      // 整帧重放去重(snapshot/patches);帧内合法重复 delta 照常拼接,
      // 不得按单 patch 内容指纹误杀。
      if (seenFrames != null && !seenFrames.add(jsonEncode(v))) continue;
      _applyFrame(v, messages);
    }
    return true;
  }

  static void _upsert(Map<String, _Msg> messages, String? id, Map<String, dynamic> m, {bool baseSeen = false}) {
    final mid = (m['id']?.toString() ?? id ?? '').trim();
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
    final roleIn = m['role']?.toString() ?? '';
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
      if (m['isStreaming'] is bool) prev.streaming = m['isStreaming'] as bool;
      return;
    }
    var content = incoming;
    if (prev != null && prev.pendingDeltas.isNotEmpty) {
      content = mergeHarkPlaceholder(incoming, prev.pendingDeltas);
    } else if (prev != null && !prev.streaming && prev.content.isNotEmpty &&
        incoming.isNotEmpty && incoming != prev.content && !incoming.startsWith(prev.content)) {
      content = prev.content; // final 单调不被陈旧 snapshot 回滚
    } else if (prev != null && prev.content.length > incoming.length &&
        (prev.content.startsWith(incoming) || incoming.isEmpty)) {
      content = prev.content;
    } else if (prev != null && prev.streaming && prev.content.length >= incoming.length &&
        incoming.isNotEmpty && !incoming.startsWith(prev.content)) {
      content = prev.content; // streaming 陈旧 snapshot 不回滚
    }
    final explicitStreaming = m['isStreaming'] is bool ? m['isStreaming'] as bool : null;
    // 完成单调:已 final 且 incoming 未延伸,陈旧 true 不复活。
    final keepFinal = prev != null && !prev.streaming && prev.content.isNotEmpty &&
        !incoming.startsWith(prev.content);
    final msg = _Msg(
      roleIn.isNotEmpty ? roleIn : (prev?.role ?? ''),
      content,
      keepFinal ? false : (explicitStreaming ?? (prev?.streaming ?? false)),
    );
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
              final hasPayload = fields['content'] is String && (fields['content'] as String).isNotEmpty ||
                  fields['text'] is String && (fields['text'] as String).isNotEmpty ||
                  fields['message'] is String && (fields['message'] as String).isNotEmpty ||
                  fields['delta'] is String && (fields['delta'] as String).isNotEmpty ||
                  fields['isStreaming'] is bool;
              if (existing == null && id != null && hasPayload) {
                existing = _Msg('', '', true)..placeholder = true;
                messages[id] = existing;
              }
              if (existing != null) {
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
                  final terminalReplay = fields['isStreaming'] == false &&
                      !existing.streaming && existing.content.isNotEmpty &&
                      existing.content.endsWith(d);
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
                  // 占位期完成标记也记;已 final 陈旧 true 不复活。
                  if (!(fields['isStreaming'] == true && !existing.streaming &&
                      existing.content.isNotEmpty && c == null)) {
                    existing.streaming = fields['isStreaming'] as bool;
                  }
                }
              }
          }
        }
    }
  }

  static String _partialText(Map<String, _Msg> messages, Set<String> beforeIds, String responseId) {
    final d = messages[responseId];
    if (d != null && d.role != 'user' && d.content.trim().isNotEmpty) return d.content.trim();
    for (final e in messages.entries) {
      if (e.value.role == 'assistant' && e.value.content.trim().isNotEmpty &&
          !beforeIds.contains(e.key)) {
        return e.value.content.trim();
      }
    }
    return '';
  }

  static String _replyText(
    Map<String, _Msg> messages,
    Set<String> beforeIds,
    Map<String, String> beforeText,
    String responseId,
  ) {
    // 优先本轮 responseMessageId,其次新 assistant 消息。
    final direct = messages[responseId];
    if (direct != null && direct.role != 'user') {
      // direct 存在即独占(role 未知占位也等 entry,不认别端回复)。
      // 本轮 responseId 已出现只等它,不 fallback 认别的新消息。
      return (!direct.streaming && direct.content.trim().isNotEmpty && (!direct.placeholder || direct.role == 'assistant')) ? direct.content.trim() : '';
    }
    for (final e in messages.entries) {
      final m = e.value;
      if (m.role != 'assistant' || m.placeholder || m.streaming || m.content.trim().isEmpty) continue;
      // 只认基线后新 id(基线消息内容变化可能是别端活动,不认);
      // 内容与旧回复相同不误杀——新 id 本身即本轮证据。
      if (!beforeIds.contains(e.key)) return m.content.trim();
      // 基线占位/streaming 续写:内容较基线变化才认
      if ((beforeText[e.key] ?? '').isEmpty && m.content.trim().isNotEmpty) return m.content.trim();
    }
    return '';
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
      AntiBanPolicy.beginInFlight(reservation.token);
      await store.markUsed(account, now, reservationToken: reservation.token);
      final gateEpoch = AccountChannelGate.epoch;
      final result = await runZoned(() => sendOnce(account, prompt, transport: transport), zoneValues: {#accountGateEpoch: gateEpoch});
      if (AccountChannelGate.epoch != gateEpoch) {
        throw HarkSendException('发送期间渠道门翻转,结果按未知已提交停号', outcome: TurnOutcome.unknown, partialText: result);
      }
      try { await store.invalidateManualQuota(account); } catch (_) {}
      return result;
    } on HarkSendException catch (e) {
      // 错误生产者:auth/banned->NeedsAuth,429/风控->冷却,协议->停用。
      await ChannelFlow.persistStop(store, account, e.kind, originalError: e, outcome: e.outcome);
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
