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
//
// 期2/4a 首渠道契约与出站清单(计划 §5 每渠道交付物):
// - 形态:REST + sync/poll **轮询**,不是 SSE、不是 WebSocket,
//   无 subscribe/流式增量面;回复靠基线后新 assistant 消息
//   稳定轮数收尾(见 sendOnce),不得对外宣称 SSE 流式。
// - 目的地:仅 app.hark.com 原生白名单路径
//   GET /api/conversations/main、GET /api/sync/poll、
//   POST /api/messages/send(cid 查询参);Dart 不直连任意主机,
//   cookie 只在原生侧解密注入,Dart 永不接触真值。
// - 触发:仅用户/编排显式发送一轮时;无后台轮询、无预取,
//   轮询只在该轮发送内、截止时限内进行。
// - 数据:prompt、conversationId、timezone、幂等键、
//   responseMessageId;不发其它账号/渠道数据。
// - 默认:总开关+每渠道开关默认全关;门关/代际翻转零出站
//   (sendWithAntiBan 与生产原生桥双查,逐阶段复查 epoch)。
// - 关闭法:关 master 或 hark 渠道开关即停新发送并使在途
//   轮询在下一阶段复查时中止;已提交轮次按三态停号不重发。
// - 失效:401/403/NeedsAuth 明示 kind=auth 并落盘停号,
//   只能人工重新登录恢复,路由不换号掩盖(见 sendWithAntiBan)。
// - 额度:Hark 无已接额度接口,能力=manual;额度未知/过期/
//   来源不符 fail-closed 拒发,不臆造百分比(见 quota_fetch)。
// - 审批/代理:审批面 none(未接);代理 bindableNotWired,
//   配代理账号拒绝直连,不静默绕过绑定出口。
import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart' show PlatformException;
import 'dart:math';

import '../executors/member_executors.dart';
import '../gate/account_channel_gate.dart';
import '../registry/account_registry.dart'
    show
        ApprovalCapability,
        MemberKind,
        ProviderCapabilityDescriptor,
        ProxyCapability,
        QuotaCapability;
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
  // 原版 jobStatus/error/userInputRequest(fidelity A):active
  // 状态阻止收尾,failed/error 与待授权是终态信号,不得只看
  // isStreaming 把失败/待批的部分文本当成功回复。
  String jobStatus = '';
  String errorText = '';
  bool approvalPending = false;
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

  /// 契约形态(诚实标注):REST+轮询,无 SSE/WS 流式面。
  static const usesServerSentEvents = false;
  static const usesPolling = true;

  /// 出站清单(目的地/方法):与文件头清单同源,新增出站须先改此处。
  static const outboundEndpoints = <String>[
    'GET app.hark.com/api/conversations/main',
    'GET app.hark.com/api/sync/poll',
    'POST app.hark.com/api/messages/send',
  ];

  /// 能力描述符:与 registry 默认描述符一致,不得提前声明
  /// 审批 inbox/额度 fetched/代理 bindable。
  static const capability = ProviderCapabilityDescriptor(
    channel: AccountChannel.hark,
    approval: ApprovalCapability.none,
    quota: QuotaCapability.manual,
    proxy: ProxyCapability.bindableNotWired,
    experimental: true,
    // 期4a:POST 受理点可观测,onAccepted 接线已通(见 sendOnce)。
    supportsOnAccepted: true,
  );

  /// 纯协议一轮(不含选号):transport 可注入供测试;生产走原生桥。
  static Future<String> sendOnce(
    AccountRecord account,
    String prompt, {
    HarkTransport? transport,
    // 原版 poll_hark_reply 硬截止 240s(fidelity A 对齐)。
    Duration pollDeadline = const Duration(seconds: 240),
    Duration pollInterval = const Duration(milliseconds: 450),
    OnAccepted? onAccepted,
  }) async {
    // 直调 sendOnce 同样守首渠道硬线,不因绕过 sendWithAntiBan
    // 选号而放行:渠道错配/NeedsAuth 明示/未核实/配代理直连/
    // 额度未知·过期·来源伪造·耗尽一律未提交拒发、零出站。
    // NeedsAuth 单列 kind=auth,不并入泛化不可用掩盖失效。
    HarkSendException refuse(String m, ChannelErrorKind kind) =>
        HarkSendException(m, outcome: TurnOutcome.notSubmitted, kind: kind);
    if (account.channel != AccountChannel.hark) {
      throw refuse('Hark 渠道账号不匹配,拒绝发送', ChannelErrorKind.protocolChanged);
    }
    // 共享硬线:needsAuth/未启用/未确认风险/冷却/额度未知·
    // 过期·来源不符/>=100 未提交拒发(NeedsAuth 单列 kind=auth)。
    final guardBlock = ChannelFlow.sendOnceGuardBlock(
        account, DateTime.now().millisecondsSinceEpoch);
    if (guardBlock != null) {
      throw refuse(guardBlock.message, guardBlock.kind);
    }
    try {
      ChannelFlow.requireVerifiedSend(account);
    } on ChannelSendException catch (e) {
      throw refuse('Hark 登录未经 cookie 核实,拒绝协议发送', e.kind);
    }
    if (account.proxyConfigured) {
      throw refuse('代理尚未接线:拒绝直连发送防出口泄漏', ChannelErrorKind.unknown);
    }
    if (prompt.trim().isEmpty || prompt.length > 65536) {
      throw refuse('Hark prompt 为空或超长,拒绝发送', ChannelErrorKind.unknown);
    }
    final epoch0 = Zone.current[#accountGateEpoch] as int? ?? AccountChannelGate.epoch;
    // 门查出站:生产默认 transport(原生桥)与 sendWithAntiBan
    // 注入的 Zone epoch 两路都逐阶段复查;注入 transport 是
    // 测试缝,调用方自担出站,不得在生产路径注入绕门。
    final gateChecked = true;
    var submittedPhase = false;
    void gateStep() {
      if (!gateChecked) return;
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
    // onAccepted 恰一次:只在 POST 2xx 非错误体确认受理后、
    // 轮询回复前 await;落盘失败即中止不再轮询(受理不可逆,
    // 结局按 submitted 上抛,绝不重发)。确知未受理/结局未知
    // (明确拒绝码/PRE/5xx/2xx 错误体)不触发,不冒充已受理。
    var acceptedFired = false;
    Future<void> fireAccepted() async {
      if (onAccepted == null || acceptedFired) return;
      acceptedFired = true;
      try {
        await onAccepted();
      } catch (e) {
        throw HarkSendException('Hark 已受理但 accepted 落盘失败,中止等待回复不重发: $e',
            outcome: TurnOutcome.submitted, kind: ChannelErrorKind.unknown);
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
    // 受理确认点:先落盘 accepted 再轮询;门在此期间翻转也
    // 先记受理(本地落盘非出站),轮询首轮 gateStep 即停出站。
    await fireAccepted();
    // 4) 轮询回复:新 assistant 消息或基线消息内容变化,稳定 3 轮
    // (原版:<=80 字且 15s 内的早期短回复须稳定 7 轮)。
    final pollStartedAt = DateTime.now();
    final deadline = pollStartedAt.add(pollDeadline);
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
      // jobStatus/error/待授权终态(fidelity A,原版 evaluate):
      // 新 assistant 失败/待批即 submitted 上抛带部分文本,
      // 不把部分文本稳定凑轮冒充成功;基线已有记录不触发。
      final term = _terminalSignal(messages, beforeIds);
      if (term != null) {
        throw HarkSendException(term.$2,
            outcome: TurnOutcome.submitted,
            kind: term.$1,
            partialText: _partialText(
                messages, beforeIds, responseId, beforeText, prompt));
      }
      final (text, streaming, jobStatus) =
          _replyInfo(messages, beforeIds, beforeText, responseId, prompt);
      // 稳定终态:终态标记稳定 3 轮(早期短回复 7 轮,原版);
      // jobStatus active(running/pending/...)阻止收尾,原版
      // any_active 不 Complete;流式/未知标记须更长稳定窗。
      final activeJob = const {
        'running', 'pending', 'queued', 'generating', 'searching',
        'processing',
      }.contains(jobStatus);
      final earlyShort = text.length <= 80 &&
          DateTime.now().difference(pollStartedAt) <
              const Duration(seconds: 15);
      final needStable = activeJob
          ? 1 << 30
          : streaming == false
              ? (earlyShort ? 7 : 3)
              : 12;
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
        if (++settled >= needStable) {
          // 轮询 await 期间门翻转:返回前复查,不以新代际认领。
          try {
            AccountChannelGate.requireEpoch(AccountChannel.hark, epoch0);
          } on AccountGateClosedException {
            throw HarkSendException('Hark 发送期间渠道门翻转',
                outcome: TurnOutcome.unknown, partialText: text);
          }
          return text;
        }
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
    } on HarkSendException catch (e) {
      // GET 相位未提交:transport 自报 submitted/unknown 不得
      // 冒充已提交三态外泄(轮询相位由 _poll 按 submitted 归一)。
      throw HarkSendException(e.message,
          outcome: TurnOutcome.notSubmitted, kind: e.kind);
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
    // 只查信封层错误:frames 内消息级 jobStatus/error 是
    // _terminalSignal 的终态信号(带 partial 上抛),深扫整包
    // 会在应用帧前抛错丢 partial(fidelity A)。
    final pollErr = ChannelFlow.structuredErrorKind(
        {...decoded}..remove('frames'));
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
      // 帧信封层结构化错误统一停号,不当畸形帧吞成 network;
      // data/patches 内消息级 error 交 _terminalSignal 带
      // partial 上抛,不在此深扫误杀。
      final frameErr = type == 'error'
          ? ChannelFlow.structuredErrorKind(v)
          : ChannelFlow.structuredErrorKind(
              {...v}..remove('data')..remove('patches'));
      if (type == 'error' || frameErr != null) {
        throw HarkSendException('Hark 帧错误体',
            outcome: submitted ? TurnOutcome.submitted : TurnOutcome.notSubmitted,
            kind: frameErr ?? ChannelErrorKind.protocolChanged);
      }
      if (type == 'snapshot') {
        final data = v['data'] is Map ? (v['data'] as Map).cast<String, dynamic>() : v;
        final msgs = data['messages'];
        // 信封/消息角色封堵帧不因 id 不符/role 畸形整帧丢弃:
        // 放行到 _applyFrame 双 id 墓碑,否则干净重放同 id 洗白。
        final snapBlocked = _blockedRoleOf(data) != null;
        if (msgs is List) {
          if (msgs.any((m) => m is! Map || (m['id']?.toString() ?? '').isEmpty || m['role'] is! String) &&
              !snapBlocked) return false;
          if (msgs.any((m) => m is! Map)) return false;
        } else if (msgs is Map) {
          // 空 id 复用 map key;非空 id 与 key 不符才算畸形。
          if (msgs.entries.any((e) => e.value is! Map || (e.value as Map)['role'] is! String ||
              (((e.value as Map)['id']?.toString().trim() ?? '').isNotEmpty &&
                  (e.value as Map)['id'].toString().trim() != e.key.toString().trim())) &&
              !snapBlocked) {
            return false;
          }
          if (msgs.entries.any((e) => e.value is! Map)) return false;
        } else {
          return false;
        }
      } else if (type == 'patches') {
        final patches = v['data'] is List ? v['data'] as List : v['patches'];
        if (patches is! List) return false;
        for (final p in patches) {
          if (p is! Map) return false;
          final op = p['op'];
          // 未知 op/畸形字段的封堵信封同样放行墓碑(见
          // snapshot 注),良性畸形仍整帧拒绝。
          final patchBlocked =
              _blockedRoleOf(p.cast<String, dynamic>()) != null;
          // panel/tool_use 是原版已知 op(fidelity A):承载
          // userInputRequest 待授权,不得整帧拒绝拖到超时。
          if (op != 'entry_add' && op != 'message_add' && op != 'message_update' &&
              op != 'panel_add' && op != 'panel_update' &&
              op != 'tool_use_add' && op != 'tool_use_update' &&
              !patchBlocked) return false;
          final pid = (p['id'] ?? p['messageId'] ?? p['requestId'] ??
                  p['dispatchId'] ??
                  (p['value'] is Map ? (p['value'] as Map)['id'] : null) ??
                  (p['fields'] is Map ? (p['fields'] as Map)['id'] : null))
              ?.toString().trim() ?? '';
          // panel/tool op 可只带 userInputRequest 无 patch id。
          if (pid.isEmpty &&
              op != 'panel_add' && op != 'panel_update' &&
              op != 'tool_use_add' && op != 'tool_use_update') {
            return false;
          }
          final fields = p['fields'];
          if (fields != null && fields is! Map && !patchBlocked) return false;
          final f = fields is Map ? fields : p;
          for (final k in ['content', 'text', 'message', 'delta', 'role']) {
            if (f[k] != null && f[k] is! String && !patchBlocked) return false;
          }
          if (f['isStreaming'] != null && f['isStreaming'] is! bool && !patchBlocked) return false;
          final val = p['value'] ?? p['message'];
          // id 不符:良性畸形拒绝;封堵信封放行双 id 墓碑,
          // 防首帧丢弃后干净重放 value.id 洗白(C3)。
          if (val is Map && val['id'] != null && val['id'].toString().trim().isNotEmpty && val['id'].toString().trim() != pid &&
              !patchBlocked) return false; // 空 id 复用 patch id
          if (val is Map) {
            for (final k in ['content', 'text', 'message', 'delta', 'role']) {
              if (val[k] != null && val[k] is! String && !patchBlocked) return false;
            }
            if (val['isStreaming'] != null && val['isStreaming'] is! bool && !patchBlocked) return false;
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
        // 信封字段随单元保留(C3):data 层 sender/meta 角色
        // 合并扫描,不因拆单元丢弃。
        final envelope = {...data}..remove('messages');
        if (msgs is List) {
          if (msgs.isEmpty) {
            // 空消息表仍保留信封单元:windows/asks 待授权不丢。
            units.add({'type': 'snapshot', 'data': {...envelope, 'messages': const []}});
          }
          for (final m in msgs) {
            if (m is Map) {
              units.add({'type': 'snapshot', 'data': {...envelope, 'messages': [m]}});
            }
          }
        } else if (msgs is Map) {
          if (msgs.isEmpty) {
            units.add({'type': 'snapshot', 'data': {...envelope, 'messages': const []}});
          }
          for (final e in msgs.entries) {
            // map 形归一为 list 形单消息单元(空 id 填 key),
            // 与 list 形同消息同指纹,不因容器形状双应用。
            final mv = e.value is Map
                ? {...(e.value as Map).cast<String, dynamic>()}
                : <String, dynamic>{};
            if ((mv['id']?.toString().trim() ?? '').isEmpty) mv['id'] = e.key;
            units.add({'type': 'snapshot', 'data': {...envelope, 'messages': [mv]}});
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

  // 原版 extract_hark_pending_approval 精简:未决
  // userInputRequest(无 userInputResolution、状态非终态)
  // 的 requestId;审批面未接,只上报待人工不自动批准。
  static String? _approvalRequestId(Object? node, [int depth = 0]) {
    if (depth > 8) return null;
    if (node is Map) {
      final status = _normJobStatus('${node['status'] ?? ''}');
      final terminal = const {
        'completed', 'cancelled', 'canceled', 'failed', 'error',
        'errored', 'cost_capped', 'interrupted', 'resolved',
        'approved', 'denied',
      }.contains(status);
      if (!terminal && node['userInputResolution'] == null) {
        final req = node['userInputRequest'];
        if (req is Map) {
          final rid = '${req['requestId'] ?? req['id'] ?? ''}'.trim();
          if (rid.isNotEmpty) return rid;
        }
      }
      for (final v in node.values) {
        final found = _approvalRequestId(v, depth + 1);
        if (found != null) return found;
      }
    } else if (node is List) {
      for (final v in node) {
        final found = _approvalRequestId(v, depth + 1);
        if (found != null) return found;
      }
    }
    return null;
  }

  static void _noteApproval(Map<String, _Msg> messages, Object? node) {
    final rid = _approvalRequestId(node);
    if (rid == null) return;
    final id = 'hark-approval-$rid';
    final rec = messages.putIfAbsent(
        id, () => _Msg('assistant', '', false));
    rec.jobStatus = 'requires_approval';
    rec.approvalPending = true;
  }

  /// jobStatus 归一:camelCase(waitingApproval/costCapped)、
  /// 连字符/空格分隔(cost-capped/waiting approval)与下划线形
  /// 同判,统一小写下划线形供终态/待授权集合匹配。
  static String _normJobStatus(String raw) => raw
      .trim()
      .replaceAllMapped(RegExp(r'([a-z0-9])([A-Z])'),
          (m) => '${m[1]}_${m[2]}')
      .replaceAllMapped(RegExp(r'([A-Z]+)([A-Z][a-z])'),
          (m) => '${m[1]}_${m[2]}')
      .toLowerCase()
      .replaceAll(RegExp(r'[-\s]+'), '_')
      .replaceAll(RegExp(r'_+'), '_');

  // jobStatus/error/待授权落到消息记录(原版 upsert/update 同步)。
  static void _applyJobFields(_Msg msg, Map<String, dynamic> m) {
    final js = m['jobStatus'];
    if (js is String && js.trim().isNotEmpty) {
      msg.jobStatus = _normJobStatus(js);
    }
    final err = m['error'];
    if (err is String && err.trim().isNotEmpty) {
      msg.errorText = err.trim();
    } else if (err is Map && err.isNotEmpty) {
      msg.errorText = '${err['message'] ?? err['code'] ?? 'error'}';
    }
    if (_approvalRequestId(m) != null) msg.approvalPending = true;
  }

  // 新 assistant 终态信号:待授权 > failed/error/cancelled。
  static (ChannelErrorKind, String)? _terminalSignal(
      Map<String, _Msg> messages, Set<String> beforeIds) {
    for (final e in messages.entries) {
      if (beforeIds.contains(e.key) || e.value.roleBlocked) continue;
      if (_normRole(e.value.role) != 'assistant') continue;
      final js = e.value.jobStatus;
      if (e.value.approvalPending ||
          const {
            'waiting_approval', 'requires_action', 'pending_approval',
            'awaiting_confirmation', 'waiting_confirmation',
            'approval_required', 'needs_approval', 'requires_approval',
          }.contains(js)) {
        return (
          ChannelErrorKind.unknown,
          'Hark 当前操作需要授权或交互确认,请切回网页端处理(已提交,不重发)'
        );
      }
      if (const {
            'failed', 'error', 'errored', 'cancelled', 'canceled',
            'interrupted', 'cost_capped',
          }.contains(js) ||
          e.value.errorText.isNotEmpty) {
        final detail = e.value.errorText.isNotEmpty
            ? e.value.errorText
            : 'Hark 任务状态异常: $js';
        // cost_capped=额度/费用封顶终态,定类 quotaExhausted
        // 停号,不落 unknown/network 放行续发。
        if (js == 'cost_capped') {
          return (ChannelErrorKind.quotaExhausted, detail);
        }
        var kind = ChannelFlow.classifyNativeError(detail);
        if (kind == ChannelErrorKind.network) {
          kind = ChannelErrorKind.unknown;
        }
        return (kind, detail);
      }
    }
    return null;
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
      _applyJobFields(prev, m);
      return;
    }
    if (prev != null && prev.placeholder && incoming.isEmpty && !baseSeen) {
      if (roleIn.isNotEmpty) prev.role = roleIn;
      _applyJobFields(prev, m);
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
      _applyJobFields(prev, m);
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
    msg.jobStatus = prev?.jobStatus ?? '';
    msg.errorText = prev?.errorText ?? '';
    msg.approvalPending = prev?.approvalPending ?? false;
    _applyJobFields(msg, m);
    // pending 已合并进 content;占位在 base 到达后解除。
    messages[mid] = msg;
  }

  // 双 id 墓碑(C3):信封封堵落 patch id 与 value/fields id
  // 全部候选键,缺失记录建占位墓碑;干净重放同 id 经 _upsert
  // 保留 prev.roleBlocked,不得洗白。
  static void _tombstone(Map<String, _Msg> messages, Iterable<Object?> ids, String blocked) {
    for (final raw in ids) {
      final key = raw?.toString().trim() ?? '';
      if (key.isEmpty) continue;
      final rec = messages.putIfAbsent(
          key, () => _Msg(blocked, '', null)..placeholder = true..deltaOrigin = true);
      rec.roleBlocked = true;
      rec.role = blocked;
    }
  }

  static void _applyFrame(Map<String, dynamic> frame, Map<String, _Msg> messages) {
    switch (frame['type']) {
      case 'snapshot':
        final data = frame['data'] is Map ? (frame['data'] as Map).cast<String, dynamic>() : frame;
        final msgs = data['messages'];
        // 信封合并扫描(C3):data 层 sender/meta 角色不丢弃,
        // 与每条消息合并判定(消息表本身除外防一坏全封)。
        final envelope = {...data}..remove('messages');
        final envelopeBlocked = _blockedRoleOf(envelope);
        void upsertSnap(String? mid, Map<String, dynamic> m) {
          _upsert(messages, mid, m, baseSeen: true);
          if (envelopeBlocked != null) {
            _tombstone(messages, [mid, m['id']], envelopeBlocked);
          }
        }

        if (msgs is List) {
          for (final m in msgs) {
            if (m is Map) upsertSnap(null, m.cast<String, dynamic>());
          }
        } else if (msgs is Map) {
          for (final e in msgs.entries) {
            if (e.value is Map) upsertSnap(e.key.toString(), (e.value as Map).cast<String, dynamic>());
          }
        }
        // 原版 snapshot windows/asks 承载待授权请求。
        _noteApproval(messages, data['windows']);
        _noteApproval(messages, data['asks']);
      case 'patches':
        final patches = frame['data'] is List ? frame['data'] as List : (frame['patches'] as List? ?? const []);
        for (final p in patches) {
          if (p is! Map) continue;
          final patch = p.cast<String, dynamic>();
          final id = (patch['id'] ?? patch['messageId'])?.toString().trim();
          // 信封合并扫描(C3):patch 层 sender/role/meta 与
          // fields/value 合并判定,不只扫 fields 丢信封角色。
          final envelopeBlocked = _blockedRoleOf(patch);
          switch (patch['op']) {
            case 'entry_add' || 'message_add':
              _noteApproval(messages, patch);
              final v = patch['value'] ?? patch['message'];
              final entryKind = '${patch['entry'] ?? 'message'}'.toLowerCase();
              if (entryKind != 'message' &&
                  const ['approval', 'permission', 'confirm', 'consent',
                      'authorize'].any(entryKind.contains)) {
                // 原版:非 message 的授权类 entry 即待授权信号。
                final aid = (id != null && id.isNotEmpty)
                    ? id
                    : 'hark-approval-prompt';
                final rec = messages.putIfAbsent(
                    aid, () => _Msg('assistant', '', false));
                rec.jobStatus = 'requires_approval';
                rec.approvalPending = true;
              } else if (v is Map) {
                _upsert(messages, id, v.cast<String, dynamic>(), baseSeen: true);
              }
              // patch id 缺失/与 value.id 不符同样双墓碑;
              // value 非 Map 未知形状封堵信封不放行候选。
              if (envelopeBlocked != null) {
                _tombstone(messages,
                    [id, patch['messageId'], if (v is Map) v['id']],
                    envelopeBlocked);
              }
            case 'message_update':
              final fields = patch['fields'] is Map ? (patch['fields'] as Map).cast<String, dynamic>() : patch;
              final fieldId = fields['id']?.toString().trim();
              var existing = (id == null ? null : messages[id]) ??
                  (fieldId == null || fieldId.isEmpty ? null : messages[fieldId]);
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
              final slotId = (id != null && id.isNotEmpty)
                  ? id
                  : (fieldId != null && fieldId.isNotEmpty ? fieldId : null);
              if (existing == null &&
                  slotId != null &&
                  (hasPayload || envelopeBlocked != null)) {
                existing = _Msg('', '', null)
                  ..placeholder = true
                  ..deltaOrigin = true;
                messages[slotId] = existing;
              }
              final blockedField = envelopeBlocked ?? _blockedRoleOf(fields);
              if (blockedField != null) {
                _tombstone(messages, [id, patch['messageId'], fieldId],
                    blockedField);
                existing ??= (id == null ? null : messages[id]) ??
                    (fieldId == null || fieldId.isEmpty
                        ? null
                        : messages[fieldId]);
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
                _applyJobFields(existing, fields);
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
                _applyJobFields(existing, fields);
              }
            case 'panel_add' || 'panel_update' ||
                'tool_use_add' || 'tool_use_update':
              // 原版:panel/tool op 只承载待授权提取/已决清理;
              // 已决(status 终态或带 resolution)清待批标记。
              final fields = patch['fields'] is Map
                  ? (patch['fields'] as Map).cast<String, dynamic>()
                  : patch;
              final resolved = fields['userInputResolution'] != null ||
                  patch['userInputResolution'] != null ||
                  const {
                    'resolved', 'approved', 'denied', 'cancelled',
                    'canceled', 'completed', 'failed', 'error',
                    'errored', 'cost_capped', 'interrupted',
                  }.contains(_normJobStatus(
                      '${fields['status'] ?? patch['status'] ?? ''}'));
              if (resolved) {
                for (final rec in messages.values) {
                  if (rec.approvalPending) {
                    rec.approvalPending = false;
                    if (rec.jobStatus == 'requires_approval') {
                      rec.jobStatus = '';
                    }
                  }
                }
              } else {
                _noteApproval(messages, patch);
              }
            default:
              // 未知 op 未知形状:封堵信封墓碑全部候选 id,
              // 良性未知 op 已在校验层拒绝不至此。
              if (envelopeBlocked != null) {
                final v = patch['value'] ?? patch['message'];
                final f = patch['fields'];
                _tombstone(
                    messages,
                    [
                      id,
                      patch['messageId'],
                      if (v is Map) v['id'],
                      if (f is Map) f['id'],
                    ],
                    envelopeBlocked);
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
  // 角色扩展别名(C3):键先拆 camel/snake 成 token 判定——
  // senderRole/author_role/userType/speaker 任一身份键指示
  // 非 assistant 角色(system/tool/function/developer/user/
  // human 及复合变体)即封堵;布尔旗标 is_system:true、
  // 中文角色 sender:"系统"、meta/message 信封层
  // kind/type 同查。嵌套对象同扫,顶层 assistant 不洗白。
  // 值归一:全角/零宽/同形字折叠、percent 解码(%73ystem)、
  // 分隔单字母压紧(s.y.s.t.e.m)同判。深层 kind/type 只在
  // 身份/信封键之下认,附件 type:image、tool_calls type
  // 不误封。超深度/节点/列表界 fail-closed 返回 blocked,
  // 不 return null 放行扫描外角色。
  static String? _blockedRoleOf(Map<String, dynamic> m) {
    const badRoles = [
      'system', 'tool', 'function', 'developer', 'user', 'human',
      'admin', 'administrator', 'moderator', 'operator', 'root',
      'superuser', 'sysadmin', 'guest', 'visitor', 'customer',
      'support',
    ];
    const badZh = {
      '系统': 'system', '工具': 'tool', '函数': 'function',
      '开发者': 'developer', '用户': 'user', '人类': 'human',
      '管理员': 'admin', '访客': 'guest', '客户': 'customer',
      '客服': 'support', '操作员': 'operator',
    };
    const identityToks = {
      'role', 'sender', 'author', 'actor', 'origin', 'originator',
      'from', 'participant', 'identity', 'speaker', 'creator',
      'owner', 'source', 'member', 'person', 'principal', 'issuer',
      'publisher', 'writer', 'account', 'channel', 'created',
      'posted', 'sent', 'authored', 'user',
    };
    const envelopeKeys = {
      'meta', 'metadata', 'message', 'envelope', 'header',
      'headers', 'context',
    };
    // role 型键(role/*Role/身份+type|kind/meta.kind)是枚举:
    // 非 assistant 系未知值 fail-closed,不只认已知坏角色;
    // 纯 sender/author 可能是显示名,只封已知坏角色。
    const allowToks = {
      'assistant', 'ai', 'agent', 'model', 'bot', 'reply',
      'response', 'message', 'text', 'chat', 'hark',
    };
    List<String> keyToks(String raw) => ChannelFlow.foldConfusables(raw)
        .replaceAllMapped(RegExp(r'([a-z0-9])([A-Z])'),
            (mm) => '${mm[1]} ${mm[2]}')
        .replaceAllMapped(RegExp(r'([A-Z]+)([A-Z][a-z])'),
            (mm) => '${mm[1]} ${mm[2]}')
        .toLowerCase()
        .split(RegExp(r'[^a-z]+'))
        .where((e) => e.isNotEmpty)
        .toList();
    String normValue(String v) {
      var s = ChannelFlow.foldConfusables(v);
      for (var i = 0; i < 3 && s.contains('%'); i++) {
        final next = s.replaceAllMapped(
            RegExp(r'%([0-9A-Fa-f]{2})'),
            (mm) => String.fromCharCode(
                int.parse(mm.group(1)!, radix: 16)));
        if (next == s) break;
        s = next;
      }
      return ChannelFlow.foldConfusables(s);
    }

    String? checkValue(Object? v) {
      if (v is! String) return null;
      final s = normValue(v);
      for (final e in badZh.entries) {
        if (s.contains(e.key)) return e.value;
      }
      final toks = s
          .replaceAllMapped(RegExp(r'([a-z0-9])([A-Z])'),
              (mm) => '${mm[1]} ${mm[2]}')
          .toLowerCase()
          .replaceAll(RegExp(r'[^a-z]+'), ' ')
          .split(' ')
          .where((e) => e.isNotEmpty)
          .toSet();
      for (final bad in badRoles) {
        if (toks.contains(bad)) return bad;
      }
      // 分隔单字母压紧:s.y.s.t.e.m / s y s t e m;无分隔复合
      // systemmessage/superuser 同判。
      final compact = s.toLowerCase().replaceAll(RegExp(r'[^a-z]'), '');
      if (badRoles.contains(compact)) return compact;
      for (final bad in badRoles) {
        if (compact.startsWith(bad) &&
            const {'message', 'prompt', 'role', 'msg', 'turn', 'call',
                    'result', 'output', 'input', 'response'}
                .contains(compact.substring(bad.length))) {
          return bad;
        }
      }
      return null;
    }

    // 枚举型角色值严格判定:空放行(占位),assistant 系放行,
    // 其余非空字符串/标量未知形状一律 blocked。
    String? strictValue(Object? v) {
      final hit = checkValue(v);
      if (hit != null) return hit;
      if (v is String) {
        final s = normValue(v);
        if (s.trim().isEmpty || s.contains('助手')) return null;
        final toks = s
            .replaceAllMapped(RegExp(r'([a-z0-9])([A-Z])'),
                (mm) => '${mm[1]} ${mm[2]}')
            .toLowerCase()
            .replaceAll(RegExp(r'[^a-z]+'), ' ')
            .split(' ')
            .where((e) => e.isNotEmpty)
            .toSet();
        if (toks.isNotEmpty && toks.every(allowToks.contains)) {
          return null;
        }
        final compact = s.toLowerCase().replaceAll(RegExp(r'[^a-z]'), '');
        if (allowToks.contains(compact)) return null;
        return 'blocked';
      }
      if (v is Map || v is List) return null; // 下钻判定
      return v == null ? null : 'blocked';
    }

    bool truthyFlag(Object? v) =>
        v == true ||
        (v is num && v != 0) ||
        (v is String &&
            const {'true', 'yes', '1'}.contains(v.trim().toLowerCase()));

    var nodes = 0;
    String? walk(Object? v, int depth, String parentKey, bool top,
        [bool parentStrict = false]) {
      if (depth > 6 || ++nodes > 512) return 'blocked';
      if (v is Map) {
        final parentToks = keyToks(parentKey).toSet();
        final parentIsIdentity =
            parentToks.intersection(identityToks).isNotEmpty;
        final parentIsEnvelope = envelopeKeys.contains(parentKey) ||
            parentToks.any(envelopeKeys.contains);
        for (final e in v.entries) {
          final kRaw = '${e.key}';
          final k = ChannelFlow.foldConfusables(kRaw).trim().toLowerCase();
          final toks = keyToks(kRaw);
          final tokSet = toks.toSet();
          // 布尔旗标:is_system/isSystem/from_user/system:true。
          final flagBad = badRoles.where(tokSet.contains).firstOrNull;
          if (flagBad != null &&
              truthyFlag(e.value) &&
              toks.every((t) =>
                  t == flagBad ||
                  const {'is', 'has', 'from', 'by', 'flag'}.contains(t))) {
            return flagBad;
          }
          final zhIdentity = const ['角色', '发送者', '作者', '身份', '说话人', '参与者']
              .any(k.contains);
          final isIdentity =
              tokSet.intersection(identityToks).isNotEmpty || zhIdentity;
          final isKindType = tokSet.contains('kind') ||
              tokSet.contains('type') ||
              (k == 'name' &&
                  (top || parentIsIdentity || parentIsEnvelope));
          // 枚举严格键:含 role、身份+type/kind、信封/身份下
          // kind/type、严格父键下 name/value/id/code、中文角色键。
          final strictKey = tokSet.contains('role') ||
              k.contains('角色') ||
              ((tokSet.contains('type') || tokSet.contains('kind')) &&
                  (tokSet.intersection(identityToks).isNotEmpty ||
                      parentIsIdentity ||
                      parentIsEnvelope)) ||
              (parentStrict &&
                  const {'name', 'value', 'id', 'code'}.contains(k));
          if (strictKey) {
            final hit = strictValue(e.value);
            if (hit != null) return hit;
            if (e.value is Map || e.value is List) {
              final nested = walk(e.value, depth + 1, k, false, true);
              if (nested != null) return nested;
            }
            continue;
          }
          if (isIdentity ||
              (isKindType && (top || parentIsIdentity || parentIsEnvelope))) {
            final hit = checkValue(e.value);
            if (hit != null) return hit;
            // 纯身份键标量未知形状(sender:123)fail-closed;
            // senderId 等复合键不误封。
            if (toks.length == 1 &&
                const {'sender', 'author', 'speaker', 'actor',
                        'participant', 'identity', 'creator', 'owner'}
                    .contains(toks.single) &&
                e.value != null &&
                e.value is! String &&
                e.value is! Map &&
                e.value is! List) {
              return 'blocked';
            }
            if (e.value is Map || e.value is List) {
              final nested = walk(e.value, depth + 1, k, false);
              if (nested != null) return nested;
            }
            continue;
          }
          // 身份对象内任意字符串字段(sender:{display:system})
          // 同查坏角色,不因键名未知放行。
          if (parentIsIdentity || parentStrict) {
            final hit =
                parentStrict ? strictValue(e.value) : checkValue(e.value);
            if (hit != null) return hit;
          }
          if (e.value is Map || e.value is List) {
            final nested =
                walk(e.value, depth + 1, k, false, parentStrict);
            if (nested != null) return nested;
          }
        }
      } else if (v is List) {
        if (v.length > 64) return 'blocked';
        final parentIsIdentity =
            keyToks(parentKey).any(identityToks.contains);
        for (final e in v) {
          if (parentStrict) {
            final hit = strictValue(e);
            if (hit != null) return hit;
          } else if (parentIsIdentity) {
            final hit = checkValue(e);
            if (hit != null) return hit;
          }
          if (e is Map || e is List) {
            final nested =
                walk(e, depth + 1, parentKey, false, parentStrict);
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
  static (String, bool?, String) _replyInfo(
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
      return (direct.content.trim(), direct.streaming, direct.jobStatus);
    }
    // direct 占位未终态不独占(服务器另赋 id 时非直终态可认,
    // 空占位不挡不致死);非直冒充靠下方先见序门约束。
    // 候选按首见序:先见流式候选不被后到终态候选抢占(他端
    // 终态冒充),后到终态仅在延伸先见文本时接替;不取最长。
    (String, bool?, String)? finalCandidate;
    (String, bool?, String)? streamingCandidate;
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
      final cand = (m.content.trim(), m.streaming, m.jobStatus);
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
      return (direct.content.trim(), direct.streaming, direct.jobStatus);
    }
    return ('', null, '');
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
    OnAccepted? onAccepted,
  }) async {
    AccountChannelGate.require(AccountChannel.hark);
    final entryEpoch = AccountChannelGate.epoch;
    final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final accounts = await store.list();
    // NeedsAuth/额度未知明示不掩盖:选号失败的泛化文案不得吞掉
    // 失效原因,更不得换号续打;指定账号失效即如实抛、零出站。
    final target = accounts.where((a) => a.id == accountId).firstOrNull;
    if (target != null && target.channel == AccountChannel.hark) {
      if (target.needsAuth || !target.authenticated) {
        throw HarkSendException('Hark NeedsAuth:登录已失效,须人工重新登录',
            outcome: TurnOutcome.notSubmitted, kind: ChannelErrorKind.auth);
      }
      if (AntiBanPolicy.health(target, now) == AccountHealth.quotaUnknown) {
        throw HarkSendException('Hark 额度未知/过期/来源不符,拒发(先人工确认额度)',
            outcome: TurnOutcome.notSubmitted, kind: ChannelErrorKind.unknown);
      }
    }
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
    var gateEpoch = entryEpoch;
    var egressStarted = false;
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
      // 出站前 epoch 复查:入口后翻转(关/关后重开)一律
      // 未提交拒发,不以新 epoch 沿用旧选号/额度快照续打。
      try {
        AccountChannelGate.requireEpoch(AccountChannel.hark, gateEpoch);
      } on AccountGateClosedException {
        throw HarkSendException('发送前渠道门翻转,未提交拒发', outcome: TurnOutcome.notSubmitted);
      }
      egressStarted = true;
      final result = await runZoned(() => sendOnce(account, prompt, transport: transport, onAccepted: onAccepted), zoneValues: {#accountGateEpoch: gateEpoch});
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
      final eff = egressStarted && AccountChannelGate.epoch != gateEpoch && e.outcome == TurnOutcome.notSubmitted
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
        channel: AccountChannel.hark,
        send: (prompt, {reservation}) => HarkSender.sendWithAntiBan(store, a.id, prompt, existingReservation: reservation),
        sendWithAccepted: (prompt, {reservation, required onAccepted}) =>
            HarkSender.sendWithAntiBan(store, a.id, prompt, existingReservation: reservation, onAccepted: onAccepted),
      ),
    );
  }
}
