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
import 'dart:convert';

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
  const terminal = ['resolved', 'approved', 'denied', 'auto_allow', 'dismissed', 'expired', 'cancelled', 'completed'];
  if (terminal.any(evLow.contains)) return false;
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
      return;
    }
    if (decoded is! Map) return;
    final ev = decoded.cast<String, dynamic>();
    final name = _str(ev['event']).isNotEmpty ? _str(ev['event']) : _str(ev['event_name']);
    final low = name.toLowerCase();
    final payload = ev['payload'] is Map ? (ev['payload'] as Map).cast<String, dynamic>() : const <String, dynamic>{};
    final sid = _str(ev['session_id']).isNotEmpty ? _str(ev['session_id']) : _str(payload['session_id']);
    if (sid.isNotEmpty) sessionId = sid;

    final hint = _str(payload['approval_id']).isNotEmpty ? _str(payload['approval_id']) : _str(ev['approval_id']);
    if (isMuseApprovalEvent(low) || hint.isNotEmpty) {
      approvalSignal = true;
      if (hint.isNotEmpty) approvalId = hint;
    }
    // payload 错误码字段(code/error_code/type)同样参与分类:
    // 事件名无 error 时 rate_limited/account_disabled 不得漏判。
    final nested = payload['error'] is Map ? (payload['error'] as Map).cast<String, dynamic>() : const <String, dynamic>{};
    final errCode = [
      _str(payload['code']), _str(payload['error_code']), _str(payload['errorCode']),
      _str(ev['code']), _str(ev['error_code']), _str(nested['code']), _str(nested['message']),
      _str(payload['message']), '${payload['status'] ?? ''}', '${nested['status'] ?? ''}',
    ].where((e) => e.isNotEmpty).join(' ');
    final errHint = '$low ${errCode.toLowerCase()}';
    if (errHint.contains('error') ||
        errHint.contains('rate_limit') ||
        errHint.contains('rate limited') ||
        errHint.contains('429') ||
        errHint.contains('captcha') ||
        errHint.contains('banned') ||
        errHint.contains('account_disabled') ||
        errHint.contains('risk') ||
        errCode.contains('风控') || errCode.contains('验证码') || errCode.contains('封禁') ||
        _str(payload['message']).contains('风控') || _str(payload['message']).contains('验证码') ||
        _str(payload['message']).contains('封禁') || _str(payload['message']).contains('请求过于频繁') ||
        _str(payload['message']).contains('登录失效')) {
      final msg = _str(payload['message']).isNotEmpty ? _str(payload['message']) : name;
      errorMsg ??= errCode.isEmpty ? msg : '$errCode $msg';
    }
    switch (name) {
      case 'message.user':
        return;
      case 'delta.message_start':
        _bubble = '';
        if (_text.trim().isNotEmpty && !_text.endsWith('\n')) _text += '\n\n';
      case 'delta.text_append':
        _append(_str(payload['text']));
      case 'message.assistant':
        final t = _str(payload['text']).isNotEmpty ? _str(payload['text']) : _str(ev['text']);
        if (t.trim().length > _text.trim().length) _text = t;
      case 'delta.message_done':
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
String? firstMuseApprovalId(String? approvalJson) {
  if (approvalJson == null || approvalJson.trim().isEmpty) return null;
  try {
    final v = jsonDecode(approvalJson);
    String? walk(Object? node, int depth) {
      if (depth > 6) return null;
      if (node is Map) {
        final id = node['approval_id'] ?? node['approvalId'] ?? node['id'];
        final status = '${node['status'] ?? ''}'.toLowerCase();
        const terminal = {'resolved', 'approved', 'denied', 'dismissed', 'expired', 'cancelled', 'completed'};
        if (id is String && id.trim().isNotEmpty && !terminal.contains(status)) return id.trim();
        for (final child in node.values) {
          final found = walk(child, depth + 1);
          if (found != null) return found;
        }
      } else if (node is List) {
        for (final child in node) {
          final found = walk(child, depth + 1);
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
    final t = transport ?? AccountProfileStoreBridge.museSend;
    final MuseNativeResult result;
    try {
      result = await t(account, prompt: prompt, nodeId: nodeId);
    } on MuseSendException {
      rethrow;
    } catch (e) {
      // 原生错误码带阶段前缀:PRE_=提交前,POST_=已提交,其余未知。
      final s = '$e';
      if (s.contains('MUSE_NEEDS_AUTH')) {
        throw MuseSendException('Muse 登录已失效', outcome: TurnOutcome.notSubmitted, kind: ChannelErrorKind.auth);
      }
      if (s.contains('PRE_CVM')) {
        throw MuseSendException('Muse CVM 机密实例需网页端证明,未提交',
            outcome: TurnOutcome.notSubmitted, cvmFallback: true);
      }
      // 429/风控/封禁一律分类停号冷却,不得落 network 绕过落盘。
      final kind = ChannelFlow.classifyNativeError(s);
      if (s.contains('PRE_')) {
        throw MuseSendException('Muse 提交前失败: $s', outcome: TurnOutcome.notSubmitted, kind: kind);
      }
      if (s.contains('POST_')) {
        throw MuseSendException('Muse 已提交未获回复: $s', outcome: TurnOutcome.submitted, kind: kind);
      }
      throw MuseSendException('Muse 发送结果未知(不重发): $s', outcome: TurnOutcome.unknown, kind: kind);
    }
    final acc = MuseStreamAccumulator();
    for (final line in result.lines) {
      acc.pushLine(line);
    }
    final approvalId = acc.approvalId ?? firstMuseApprovalId(result.approvalJson);
    if (acc.errorMsg != null && ChannelFlow.classifyNativeError(acc.errorMsg!) != ChannelErrorKind.network) {
      throw MuseSendException(acc.errorMsg!, outcome: TurnOutcome.submitted,
          kind: ChannelFlow.classifyNativeError(acc.errorMsg!), partialText: acc.text,
          needsApproval: acc.approvalSignal || approvalId != null, approvalId: approvalId);
    }
    if (acc.approvalSignal || approvalId != null) {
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
      await store.markUsed(account, now, reservationToken: reservation.token);
      final nodeId = 'node-${now.toRadixString(16)}-${account.id.hashCode.abs().toRadixString(16)}';
      return await sendOnce(account, prompt, nodeId: nodeId, transport: transport);
    } on MuseSendException catch (e) {
      await ChannelFlow.persistStop(store, account, e.kind, originalError: e);
      rethrow;
    } finally {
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
