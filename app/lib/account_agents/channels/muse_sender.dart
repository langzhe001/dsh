// Muse 渠道协议发送(逐渠道第四项,手写对照原版 protocol_muse.rs
// send_and_stream_reply 逻辑,借方法不抄代码):
//   auth/check -> wake/lease-vm(standard/hatch_vm 轮换,50s 截止)
//   -> hatch/token + noise-notary-token(delegation.=CVM 机密实例)
//   -> Noise_XX_25519_AESGCM_SHA256 WS(wss 网关 /v1/noise)
//   -> POST /chat/subscribe(delta_stream) -> POST /chat/stream
//      (items text + node_id + capabilities delta_stream)
//   -> delta.text_append 累加 / delta.message_done 收尾;
//      审批 sentinel 事件 -> SERVICE_SENTINEL GET /approvals 核实,
//      只上报 NeedsApproval,永不自动批准(原版 auto-approve 不移植)。
// cookie/token 全程只在原生侧解密注入
// (AccountProfileStoreBridge.museSend),Dart 只收事件行与审批 JSON,
// 永不接触 cookie/token 真值。主号永不进此工具:只用小号,
// UI 启用确认与账号页均明示警告。
// 抗封(原版基础上加严自创):额度>=85 拒发、同出口多号拒发、
// 审批永不自动批、lease 轮询抖动。发送前 pickAndReserve 选号(冷却停轮/间隔/并发1/粘性),
// markUsed 持预留 token 落盘,错误经生产者冷却/NeedsAuth/协议变更;
// 代理未接线时配代理账号拒绝发送,绝不直连泄漏出口。
// TurnOutcome 三态:提交前失败=notSubmitted,写出后断连=unknown,
// 已提交无回复/待审批=submitted。Muse 仅 CVM 机密实例且确认
// 未提交时许 DOM 回退(ChannelFlow.fallbackStep 精确 CVM 词界),
// 其余失败只抛不降级重发。
// 诚实标注:未真机联调,实验性;附件上传/媒体/额度/旁聊未接。
import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart' show PlatformException;

import '../executors/member_executors.dart';
import '../gate/account_channel_gate.dart';
import '../registry/account_registry.dart' show MemberKind;
import '../store/account_store.dart';
import '../store/anti_ban_policy.dart';
import '../webview/account_profiles.dart';
import 'channel_adapter.dart';

/// 原生一轮结果:lines 为 daemon 事件 JSON 行,approvalJson 为
/// sentinel GET /approvals 原文(均不含凭据)。
typedef MuseNativeResult = ({List<String> lines, String? approvalJson});

typedef MuseTransport = Future<MuseNativeResult> Function(
  AccountRecord account, {
  required String prompt,
  required String nodeId,
});

class MuseSendException implements Exception {
  MuseSendException(
    this.message, {
    required this.outcome,
    this.kind = ChannelErrorKind.unknown,
    this.cvmFallback = false,
    this.needsApproval = false,
    this.approvalId,
    this.partialText = '',
  });
  final String message;
  final TurnOutcome outcome;
  final ChannelErrorKind kind;

  /// CVM 机密实例且未提交:唯一许 DOM 回退的 Muse 情形。
  final bool cvmFallback;

  /// 审批 sentinel 命中:已提交待人工审批,永不自动批准。
  final bool needsApproval;
  final String? approvalId;
  final String partialText;
  @override
  String toString() => 'MuseSendException($outcome,$kind): $message';
}

/// 审批事件判定(对照原版 is_explicit_muse_approval_event):
/// .status/.list 结尾不算;approval./permission./review. 前缀或
/// approval_request 等关键词命中。终态事件不算待审批。
bool isMuseApprovalEvent(String evLow) {
  if (evLow.endsWith('.status') || evLow.endsWith('.list')) return false;
  final tokens = evLow.split(RegExp(r'[._\-/ ]+')).where((e) => e.isNotEmpty).toSet();
  const terminal = {'resolved', 'approved', 'denied', 'dismissed', 'expired', 'cancelled', 'completed'};
  if (tokens.intersection(terminal).isNotEmpty && !tokens.contains('not')) return false;
  return evLow.startsWith('approval.') ||
      evLow.startsWith('permission.') ||
      evLow.startsWith('review.') ||
      evLow.contains('approval_request') ||
      evLow.contains('approval.request') ||
      evLow.contains('permission_request') ||
      evLow.contains('permission.request') ||
      evLow.contains('egress.request') ||
      evLow.contains('egress_approval') ||
      evLow.contains('requires_action') ||
      evLow.contains('needs_review') ||
      evLow.contains('task_review') ||
      evLow.contains('review_request') ||
      evLow.contains('review.request') ||
      evLow.contains('sentinel.approval');
}

/// 事件累加器(对照原版 process_muse_event_line 核心):
/// delta.text_append 前缀去重累加,delta.message_done 以
/// display_text/transcript 兜底并收尾,message.assistant 全文,
/// message.user 跳过,审批 sentinel 只记录不上报批准。
class MuseStreamAccumulator {
  String _text = '';
  String _bubble = '';
  bool finished = false;
  bool approvalSignal = false;
  String? approvalId;
  String? sessionId;
  String? errorMsg;
  ChannelErrorKind? structuredKind;
  bool malformedSentinel = false;
  final pendingApprovalIds = <String>{};
  final decidedApprovalIds = <String>{};
  bool unknownApproval = false;
  bool get hasPendingApproval => unknownApproval || pendingApprovalIds.isNotEmpty || (approvalSignal && approvalId == null);

  String get text => _text.trim();

  static String _str(Object? v) => v is String ? v : '';

  void _append(String chunk) {
    if (chunk.isEmpty) return;
    // 前缀去重加强:不设原版 >=4 字门槛,短气泡全量重发也不重复。
    if (_bubble.isNotEmpty) {
      if (chunk == _bubble) return;
      if (chunk.startsWith(_bubble)) chunk = chunk.substring(_bubble.length);
      if (chunk.isEmpty) return;
    }
    _text += chunk;
    _bubble += chunk;
  }

  void pushLine(String line) {
    final trimmed = line.trim();
    if (trimmed.isEmpty) return;
    Object? decoded;
    try {
      decoded = jsonDecode(trimmed);
    } catch (_) {
      // 畸形行 fail-closed:非空行解析失败不得静默忽略当完成。
      malformedSentinel = true;
      final lowRaw = trimmed.toLowerCase();
      if (lowRaw.contains('approval') || lowRaw.contains('sentinel') || lowRaw.contains('permission')) {
        approvalSignal = true;
        unknownApproval = true;
      }
      return;
    }
    if (decoded is! Map) {
      malformedSentinel = true;
      return;
    }
    final ev = decoded.cast<String, dynamic>();
    final nameRaw = ev['event'] ?? ev['event_name'] ?? ev['type'];
    if (nameRaw != null && nameRaw is! String) malformedSentinel = true;
    final name = _str(nameRaw);
    final low = name.toLowerCase();
    if (ev['payload'] != null && ev['payload'] is! Map) malformedSentinel = true;
    final payload = ev['payload'] is Map ? (ev['payload'] as Map).cast<String, dynamic>() : const <String, dynamic>{};
    // 终态审批事件的 status=denied/expired 不是账号错误,不进结构分类。
    final lowStatus0 = '${payload['status'] ?? ev['status'] ?? ''}'.trim().toLowerCase();
    const terminal0 = {'resolved', 'approved', 'denied', 'dismissed', 'expired', 'cancelled', 'completed'};
    final approvalish = low.contains('approval') || low.contains('permission') || low.contains('review');
    if (!(approvalish && terminal0.contains(lowStatus0))) {
      for (final m in [ev, payload]) {
        final k = ChannelFlow.structuredErrorKind(m);
        if (k != null) {
          structuredKind = structuredKind == null ? k : ChannelFlow.mergeKind(structuredKind!, k);
        }
      }
    }
    final sid = _str(ev['session_id']).isNotEmpty ? _str(ev['session_id']) : _str(payload['session_id']);
    if (sid.isNotEmpty) sessionId = sid;

    // id/status 同节点绑定:不跨子对象拼凑(A 对象 id + B 对象
    // status 不得合成终态/待批)。多 id 冲突 fail-closed 未知。
    final bound = <({String id, String status})>[];
    void collectBound(Map<String, dynamic> m, [int depth = 0]) {
      if (depth > 4) return;
      var ownId = '';
      for (final k in ['approval_id', 'approvalId']) {
        final v = m[k];
        if (v is String && v.trim().isNotEmpty) ownId = v.trim();
        if (v is num) ownId = '$v';
        if (ownId.isNotEmpty) break;
      }
      if (ownId.isNotEmpty) {
        bound.add((id: ownId, status: '${m['status'] ?? ''}'.trim().toLowerCase()));
      }
      for (final k in ['approval', 'sentinel', 'data']) {
        final nestedAp = m[k];
        if (nestedAp is Map) collectBound(nestedAp.cast<String, dynamic>(), depth + 1);
      }
    }

    collectBound(payload);
    if (bound.isEmpty) collectBound(ev);
    final boundIds = bound.map((b) => b.id).toSet();
    final boundConflict = boundIds.length > 1;
    final hint = boundConflict ? '' : (bound.isEmpty ? '' : bound.first.id);
    // 同 id 多 status:非终态优先(fail-closed 不假终态清待批)。
    const terminalSet0 = {'resolved', 'approved', 'denied', 'dismissed', 'expired', 'cancelled', 'completed'};
    final boundStatuses = [for (final b in bound) if (b.id == hint && b.status.isNotEmpty) b.status];
    final statusText = boundConflict
        ? ''
        : boundStatuses.isEmpty
            ? ''
            : boundStatuses.firstWhere((s) => !terminalSet0.contains(s), orElse: () => boundStatuses.first);
    const terminalStatus = {'resolved', 'approved', 'denied', 'dismissed', 'expired', 'cancelled', 'completed'};
    final tokens = low.split(RegExp(r'[._\-/ ]+')).toSet();
    final isTerminalApproval = (low.contains('approval') || low.contains('permission') || low.contains('review')) &&
        (terminalStatus.contains(statusText) || (tokens.intersection(terminalStatus).isNotEmpty && !tokens.contains('not')));
    if (boundConflict && approvalish) {
      // 多子对象多 id 冲突:不拼凑终态/待批,未知待批 fail-closed。
      approvalSignal = true;
      unknownApproval = true;
    } else if (isTerminalApproval) {
      if (hint.isNotEmpty) {
        decidedApprovalIds.add(hint); // 墓碑:乱序/重放 pending 不复活
        pendingApprovalIds.remove(hint);
      }
      // 终态不清未知:无 id 终态/已知 id 终态都不能证明无 id 的
      // 待审批已决,unknownApproval 保留待人工(fail-closed)。
      if (pendingApprovalIds.isEmpty && !unknownApproval) {
        approvalSignal = false; approvalId = null;
      } else if ((approvalId == hint || approvalId == null) && pendingApprovalIds.isNotEmpty) {
        approvalId = pendingApprovalIds.first;
      } else if (unknownApproval) {
        approvalSignal = true; approvalId = null;
      }
    } else if (isMuseApprovalEvent(low) || (const {'pending','waiting','waiting_approval','requires_action','open'}.contains(statusText) && hint.isNotEmpty && approvalish)) {
      if (hint.isNotEmpty && decidedApprovalIds.contains(hint)) {
        // 已决墓碑命中:忽略重放
      } else {
        approvalSignal = true;
        if (hint.isNotEmpty) { pendingApprovalIds.add(hint); approvalId = hint; } else { unknownApproval = true; }
      }
    }
    // payload 错误码字段(code/error_code/type)同样参与分类:
    // 事件名无 error 时 rate_limited/account_disabled 不得漏判。
    final nested = payload['error'] is Map ? (payload['error'] as Map).cast<String, dynamic>() : const <String, dynamic>{};
    // 只认结构化 code/status/error 对象;正文 message 文本不分类,
    // 正常回复谈验证码/封禁不得误停吞回复。
    final errCode = [
      _str(payload['code']), _str(payload['error_code']), _str(payload['errorCode']),
      _str(ev['code']), _str(ev['error_code']), _str(nested['code']),
      '${payload['status'] ?? ''}', '${nested['status'] ?? ''}',
    ].where((e) => e.isNotEmpty).join(' ');
    final isErrorEvent = low.contains('error') || nested.isNotEmpty;
    if (isErrorEvent || errCode.isNotEmpty) {
      final kind = ChannelFlow.classifyNativeError('$low $errCode');
      if (isErrorEvent || kind != ChannelErrorKind.network) {
        if (errorMsg == null || ChannelFlow.classifyNativeError(errorMsg!) == ChannelErrorKind.network) {
          errorMsg = errCode.isEmpty ? name : errCode;
        }
      }
    }
    switch (name) {
      case 'message.user':
        return;
      case 'delta.message_start':
        finished = false;
        _bubble = '';
        if (_text.trim().isNotEmpty && !_text.endsWith('\n')) _text += '\n\n';
      case 'delta.text_append':
        if (finished) finished = false; // done 后 append 重开,旧 finished 不掩盖截断
        _append(_str(payload['text']));
      case 'message.assistant':
        final t = _str(payload['text']).isNotEmpty ? _str(payload['text']) : _str(ev['text']);
        if (t.trim().length > _text.trim().length) _text = t;
      case 'delta.message_done':
        final doneErr = '${payload['error'] ?? ev['error'] ?? ''}'.toLowerCase();
        if (doneErr.contains('approval')) { approvalSignal = true; unknownApproval = true; }
        finished = true;
        if (_text.trim().isEmpty) {
          final dt = _str(payload['display_text']).isNotEmpty ? _str(payload['display_text']) : _str(ev['display_text']);
          if (dt.trim().isNotEmpty) {
            _text = dt;
            break;
          }
          final transcript = payload['transcript'];
          final msgs = transcript is Map ? transcript['messages'] : null;
          if (msgs is List) {
            for (final m in msgs.reversed) {
              if (m is Map && m['role'] == 'assistant') {
                final parts = m['content'];
                if (parts is List) {
                  _text = parts.whereType<Map>().map((p) => _str(p['text'])).join();
                }
                break;
              }
            }
          }
        }
    }
  }
}

/// sentinel /approvals 原文取首个待审批 id(只读核实,不决策)。
bool museApprovalJsonMalformed(String? approvalJson) {
  if (approvalJson == null || approvalJson.trim().isEmpty) return false;
  try {
    final v = jsonDecode(approvalJson);
    if (v is List) return v.isNotEmpty && firstMuseApprovalId(approvalJson) == null;
    if (v is! Map) return true;
    if (v.isEmpty) return false;
    if (firstMuseApprovalId(approvalJson) != null) return false;
    // 嵌套空态递归认:只含空列表/空 map/0/null/良性 status 的
    // 结构算无待审批;其余未知形状一律畸形待人工,不假成功。
    bool emptyish(Object? node, int depth) {
      if (depth > 6) return false;
      if (node == null) return true;
      if (node is num) return node == 0;
      if (node is String) {
        return node.trim().isEmpty ||
            const {'ok','success','none','resolved','approved','denied','dismissed','expired','cancelled','completed'}.contains(node.trim().toLowerCase());
      }
      if (node is List) return node.every((e) => emptyish(e, depth + 1));
      if (node is Map) {
        const emptyKeys = {'approvals','pending_approvals','pending','items','data','count','total','status','state','result'};
        return node.entries.every((e) => emptyKeys.contains('${e.key}') && emptyish(e.value, depth + 1));
      }
      return false;
    }
    return !emptyish(v, 0);
  } catch (_) {
    return true;
  }
}

String? firstMuseApprovalId(String? approvalJson) {
  if (approvalJson == null || approvalJson.trim().isEmpty) return null;
  try {
    final v = jsonDecode(approvalJson);
    String? walk(Object? node, int depth, {bool approvalContext = false}) {
      if (depth > 6) return null;
      if (node is Map) {
        final status = '${node['status'] ?? ''}'.trim().toLowerCase();
        const terminal = {'resolved', 'approved', 'dismissed', 'expired', 'cancelled', 'completed', 'denied'};
        // 终态节点整棵跳过:其嵌套子项不得复活为待审批(墓碑)。
        if (terminal.contains(status)) return null;
        // 只认 approval 上下文 id,session/user 对象通用 id 不算
        // 待审批(通用砖):generic id 须在 approvals/items 等
        // 审批上下文或根节点,且同节点 pending 类 status 绑定;
        // 父 status 不与子 id 跨对象拼凑。
        final explicit = node['approval_id'] ?? node['approvalId'];
        final generic = (approvalContext || depth == 0) && node.containsKey('status') ? node['id'] : null;
        final idRaw = explicit ?? (const {'pending','waiting','waiting_approval','requires_action','open','created',''}.contains(status) ? generic : null);
        final id = idRaw is num ? '$idRaw' : idRaw;
        if (id is String && id.trim().isNotEmpty) return id.trim();
        for (final e in node.entries) {
          final ctx = approvalContext ||
              const {'approvals','pending_approvals','pending','items','approval','sentinel'}.contains('${e.key}');
          final found = walk(e.value, depth + 1, approvalContext: ctx);
          if (found != null) return found;
        }
      } else if (node is List) {
        for (final child in node) {
          final found = walk(child, depth + 1, approvalContext: approvalContext);
          if (found != null) return found;
        }
      }
      return null;
    }

    return walk(v, 0);
  } catch (_) {
    return null;
  }
}

abstract final class MuseSender {
  /// 纯协议一轮(不含选号):transport 可注入供测试;生产走原生桥。
  static Future<String> sendOnce(
    AccountRecord account,
    String prompt, {
    required String nodeId,
    MuseTransport? transport,
  }) async {
    ChannelFlow.requireVerifiedSend(account);
    final t = transport ?? AccountProfileStoreBridge.museSend;
    final MuseNativeResult result;
    try {
      result = await t(account, prompt: prompt, nodeId: nodeId);
    } on MuseSendException {
      rethrow;
    } catch (e) {
      final s = e is PlatformException ? e.code : '$e';
      final acc = MuseStreamAccumulator();
      if (e is PlatformException && e.details is String) {
        for (final line in (e.details as String).split('\n')) {
          if (line.isNotEmpty) acc.pushLine(line);
        }
      }
      final partial = acc.text;
      final needsAp = acc.hasPendingApproval || acc.malformedSentinel;
      // 相位判定:POST_/部分文本/审批证据即已提交;PRE_ 仅无证据
      // 时确认未提交;auth 字样只定 kind 不推断三态。
      final hasPost = RegExp(r'(^|[^A-Z])POST_[A-Z0-9_]+').hasMatch(s);
      final hasPre = RegExp(r'(^|[^A-Z])PRE_[A-Z0-9_]+').hasMatch(s);
      final evidence = partial.isNotEmpty || needsAp || acc.structuredKind != null || acc.errorMsg != null;
      final phaseOutcome = hasPost || evidence
          ? TurnOutcome.submitted
          : hasPre
              ? TurnOutcome.notSubmitted
              : TurnOutcome.unknown;
      if (s.contains('MUSE_NEEDS_AUTH')) {
        throw MuseSendException('Muse 登录已失效',
            outcome: phaseOutcome,
            kind: acc.structuredKind == null ? ChannelErrorKind.auth : ChannelFlow.mergeKind(ChannelErrorKind.auth, acc.structuredKind!), partialText: partial,
            needsApproval: needsAp, approvalId: acc.approvalId);
      }
      if (s.contains('PRE_CVM') && !hasPost && !evidence) {
        throw MuseSendException('Muse CVM 机密实例需网页端证明,未提交',
            outcome: TurnOutcome.notSubmitted, cvmFallback: true, partialText: partial);
      }
      var kind = ChannelFlow.classifyNativeError(s);
      if (acc.structuredKind != null) kind = ChannelFlow.mergeKind(kind, acc.structuredKind!);
      if (acc.errorMsg != null) kind = ChannelFlow.mergeKind(kind, ChannelFlow.classifyNativeError(acc.errorMsg!));
      final outcome = phaseOutcome;
      throw MuseSendException('Muse 发送失败: $s', outcome: outcome, kind: kind,
          partialText: partial, needsApproval: needsAp, approvalId: acc.approvalId);
    }
    final acc = MuseStreamAccumulator();
    for (final line in result.lines) {
      acc.pushLine(line);
    }
    final sentinelId = firstMuseApprovalId(result.approvalJson);
    // 墓碑同源:哨兵 JSON 里已决 id 的陈旧 pending 不复活待审批。
    final approvalId = acc.approvalId ??
        (sentinelId != null && acc.decidedApprovalIds.contains(sentinelId) ? null : sentinelId);
    if (acc.malformedSentinel || museApprovalJsonMalformed(result.approvalJson)) {
      throw MuseSendException('Muse 审批哨兵畸形,待人工核实未自动批准',
          outcome: TurnOutcome.submitted, needsApproval: true,
          approvalId: approvalId, partialText: acc.text);
    }
    if (acc.structuredKind != null) {
      throw MuseSendException(acc.errorMsg ?? 'Muse 结构化错误体',
          outcome: TurnOutcome.submitted, kind: acc.structuredKind!,
          partialText: acc.text,
          needsApproval: acc.approvalSignal || approvalId != null, approvalId: approvalId);
    }
    if (acc.errorMsg != null && ChannelFlow.classifyNativeError(acc.errorMsg!) != ChannelErrorKind.network) {
      throw MuseSendException(acc.errorMsg!, outcome: TurnOutcome.submitted,
          kind: ChannelFlow.classifyNativeError(acc.errorMsg!), partialText: acc.text,
          needsApproval: acc.approvalSignal || approvalId != null, approvalId: approvalId);
    }
    if (acc.hasPendingApproval || (approvalId != null && acc.pendingApprovalIds.isEmpty && !acc.unknownApproval)) {
      // 审批 sentinel:已提交待人工审批,永不自动批准、不重发。
      throw MuseSendException(
        'Muse 待人工审批(sentinel),未自动批准',
        outcome: TurnOutcome.submitted,
        needsApproval: true,
        approvalId: approvalId,
        partialText: acc.text,
      );
    }
    if (acc.errorMsg != null) {
      throw MuseSendException(acc.errorMsg!,
          outcome: TurnOutcome.submitted,
          kind: ChannelFlow.classifyNativeError(acc.errorMsg!),
          partialText: acc.text);
    }
    if (acc.text.isEmpty) {
      throw MuseSendException('Muse 未返回有效回复(已提交,不重发)', outcome: TurnOutcome.submitted);
    }
    if (!acc.finished) {
      throw MuseSendException('Muse 流未终态(截断)', outcome: TurnOutcome.submitted, partialText: acc.text);
    }
    return acc.text;
  }

  /// 完整一轮:门/已验证/代理未接线拒绝 -> 抗封选号预留 ->
  /// markUsed 落盘 -> 协议发送 -> 错误生产者落盘停号/冷却。
  static Future<String> sendWithAntiBan(
    AccountStore store,
    String accountId,
    String prompt, {
    MuseTransport? transport,
    int? nowMs,
    AccountReservation? existingReservation,
  }) async {
    AccountChannelGate.require(AccountChannel.muse);
    final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final accounts = await store.list();
    final picked = existingReservation != null
        ? AntiBanPolicy.adoptReservation(accounts, existingReservation, now,
            channel: AccountChannel.muse, accountId: accountId)
        : AntiBanPolicy.pickAndReserve(
            accounts,
            now,
            channel: AccountChannel.muse,
            stickyId: accountId,
            eligibleIds: {accountId},
          );
    if (picked == null) {
      throw MuseSendException('Muse 账号不可用(门关/冷却/忙/间隔/额度/未启用)', outcome: TurnOutcome.notSubmitted);
    }
    final (account, reservation) = picked;
    var gateEpoch = AccountChannelGate.epoch;
    String? phaseToken;
    var phaseSubmitting = false;
    try {
      if (account.authSource != AuthSource.verified || !account.authCookieExact) {
        throw MuseSendException('Muse 登录未经 cookie 核实(用户自证),拒绝协议发送', outcome: TurnOutcome.notSubmitted);
      }
      if (account.hasProxy) {
        throw MuseSendException('代理尚未接线:拒绝直连发送防出口泄漏', outcome: TurnOutcome.notSubmitted);
      }
      // 抗风控加严(自创,严于原版):额度 >=85 直接拒发不等 100;
      // 多个启用 Muse 号同出口无独立代理一律拒发,防关联判定。
      // 额度未知拒发:无额度抓取渠道,未知按 0 放行是假安全;
      // 须人工/抓取确认已用 <85 才可发(抗风控加严)。
      if (account.quotaUsedPercent == null) {
        throw MuseSendException('Muse 额度未知,加严拒发保号(先确认额度已用 <85%)',
            outcome: TurnOutcome.notSubmitted);
      }
      if (account.quotaUsedPercent! >= AntiBanPolicy.quotaWarnPercent) {
        throw MuseSendException('Muse 额度已用 >=85%,加严拒发保号', outcome: TurnOutcome.notSubmitted);
      }
      final sharedEgress = accounts
          .where((a) => a.channel == AccountChannel.muse && a.enabled && !a.proxyConfigured)
          .length;
      if (sharedEgress > 1) {
        throw MuseSendException('多个 Muse 号同 IP 出口无独立代理,加严拒发防关联', outcome: TurnOutcome.notSubmitted);
      }
      final block = ChannelFlow.startBlock(account, now);
      if (block != null) {
        throw MuseSendException('Muse 启动被拦:${block.name}', outcome: TurnOutcome.notSubmitted);
      }
      try {
        phaseToken = await AntiBanPolicy.beginSendPhase(AccountChannel.muse, account.id);
      } catch (_) {
        throw MuseSendException('发送相位占位/落盘失败,未提交拒发', outcome: TurnOutcome.notSubmitted);
      }
      AntiBanPolicy.beginInFlight(reservation.token);
      await store.markUsed(account, now, reservationToken: reservation.token);
      try {
        await AntiBanPolicy.advanceSendPhase(phaseToken, 'submitting');
        phaseSubmitting = true;
      } catch (_) {
        throw MuseSendException('发送相位推进落盘失败,按未知停号不提交', outcome: TurnOutcome.unknown);
      }
      final nodeId = 'node-${now.toRadixString(16)}-${account.id.hashCode.abs().toRadixString(16)}';
      gateEpoch = AccountChannelGate.epoch;
      final result = await runZoned(() => sendOnce(account, prompt, nodeId: nodeId, transport: transport), zoneValues: {#accountGateEpoch: gateEpoch});
      if (AccountChannelGate.epoch != gateEpoch) {
        throw MuseSendException('发送期间渠道门翻转,结果按未知已提交停号', outcome: TurnOutcome.unknown, partialText: result);
      }
      await ChannelFlow.invalidateQuotaOrQuarantine(store, account);
      try {
        await AntiBanPolicy.endSendPhase(phaseToken, definite: true);
      } catch (_) {
        throw MuseSendException('回复已得但相位清日志失败,按已提交停号不重发', outcome: TurnOutcome.submitted, partialText: result);
      }
      return result;
    } on MuseSendException catch (e) {
      final eff = AccountChannelGate.epoch != gateEpoch && e.outcome == TurnOutcome.notSubmitted
          ? MuseSendException(e.message, outcome: TurnOutcome.unknown, kind: e.kind,
              needsApproval: e.needsApproval, approvalId: e.approvalId, partialText: e.partialText)
          : e;
      await ChannelFlow.persistStop(store, account, eff.kind, originalError: eff, outcome: eff.outcome, needsApproval: eff.needsApproval);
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

/// 注册 Muse 账号执行器:只认 verified(cookie 核实)账号,
/// 用户自证账号不注册、selectable 恒 false。未联调实验性。
/// 主号永不进此工具,只用小号。
void registerMuseExecutors(AccountStore store, List<AccountRecord> accounts) {
  for (final a in accounts) {
    if (a.channel != AccountChannel.muse || a.authSource != AuthSource.verified || !a.authCookieExact) continue;
    MemberExecutorRegistry.register(
      MemberExecutor(
        id: a.id,
        kind: MemberKind.accountChannel,
        send: (prompt, {reservation}) => MuseSender.sendWithAntiBan(store, a.id, prompt, existingReservation: reservation),
      ),
    );
  }
}
