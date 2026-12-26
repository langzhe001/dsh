// 编排器核心(期2):群四模式 + 路由冷却 + 全新本地审批队列。
// 蜂巢 v1 只读留痕,不写 RoomLog/不登记座位。brain_dispatch 注入防护:
// 仅用户选定 brain 本轮回复可含 dispatch,引用文本中的块不执行。
import '../gate/account_channel_gate.dart';
import '../registry/account_registry.dart';
import '../store/anti_ban_policy.dart';

enum GroupMode { parallel, review, a2aRelay, commander }

enum ApprovalOutcome { approved, rejected, invalid }

class ApprovalRequest {
  ApprovalRequest({
    required this.id,
    required this.accountId,
    required this.toolId,
    required this.argsHash,
    required Map<String, Object?> args,
    required this.summary,
    required this.expiryMs,
    this.autoApproveAllowed = false,
  }) : args = Map.unmodifiable(args);
  final String id;
  final String accountId;
  final String toolId;
  final String argsHash;

  /// 原始参数不可变副本:审批界面展示与执行都以此为准,
  /// 入队后任何人改不了,防批 A 执行 B。
  final Map<String, Object?> args;
  final String summary;
  final int expiryMs;

  /// 是否允许自动批准通道;默认 false,且 neverAutoApprove 永远压过它。
  final bool autoApproveAllowed;

  /// 永不自动批:金额/收件人/删除/命令/凭据填写。
  bool get neverAutoApprove =>
      const {'payment', 'send_to_recipient', 'file_delete', 'command_exec', 'credential_fill'}.contains(toolId);
}

class ApprovalQueue {
  final _pending = <String, ApprovalRequest>{};
  final _decided = <String, ApprovalOutcome>{};

  /// 入队不覆盖:同 id 已 pending 或已决策一律拒绝,返回 false。
  bool enqueue(ApprovalRequest r) {
    if (_pending.containsKey(r.id) || _decided.containsKey(r.id)) return false;
    _pending[r.id] = r;
    return true;
  }

  /// 人工决策,可批准可拒绝。绑定 accountId+toolId+argsHash+expiry,
  /// 任一不符返回 invalid 且不消费 pending(防串批/重放)。
  /// 过期请求移除并返回 invalid。
  ApprovalOutcome decide(
    String id, {
    required String accountId,
    required String toolId,
    required String argsHash,
    required int nowMs,
    required bool approved,
  }) {
    final r = _pending[id];
    if (r == null || _decided.containsKey(id)) return ApprovalOutcome.invalid;
    if (r.expiryMs <= nowMs) {
      _pending.remove(id);
      return ApprovalOutcome.invalid;
    }
    if (r.accountId != accountId || r.toolId != toolId || r.argsHash != argsHash) {
      return ApprovalOutcome.invalid;
    }
    final outcome = approved ? ApprovalOutcome.approved : ApprovalOutcome.rejected;
    _decided[id] = outcome;
    _pending.remove(id);
    return outcome;
  }

  /// 自动批准:neverAutoApprove/未声明可自动/过期一律 invalid,
  /// 且不消费 pending,留给人工决策。
  ApprovalOutcome tryAutoApprove(String id, {required int nowMs}) {
    final r = _pending[id];
    if (r == null || _decided.containsKey(id)) return ApprovalOutcome.invalid;
    if (r.neverAutoApprove || !r.autoApproveAllowed || r.expiryMs <= nowMs) {
      return ApprovalOutcome.invalid;
    }
    _decided[id] = ApprovalOutcome.approved;
    _pending.remove(id);
    return ApprovalOutcome.approved;
  }

  ApprovalOutcome? outcomeOf(String id) => _decided[id];
  List<ApprovalRequest> get pending => List.unmodifiable(_pending.values);
}

abstract final class Orchestrator {
  /// 轮次目标解析:门关的目标直接剔除,不得自动改道未授权目标。
  static List<RegistryMember> resolveTargets(List<RegistryMember> members, int nowMs) => [
    for (final m in members)
      if (m.selectable(nowMs)) m,
  ];

  /// 按模式排执行顺序:parallel 全并行,review/a2aRelay/commander 顺序。
  static bool isParallel(GroupMode mode) => mode == GroupMode.parallel;

  /// brain_dispatch 解析:只认本轮 nonce 标记块,引用转发文本不执行。
  static List<String> parseDispatch(String brainReply, String turnNonce) {
    final marker = 'brain_dispatch:$turnNonce';
    final lines = brainReply.split('\n');
    final out = <String>[];
    var inside = false;
    for (final line in lines) {
      if (line.trim() == marker) {
        inside = true;
      } else if (inside && line.trim() == 'end_dispatch') {
        inside = false;
      } else if (inside && line.trim().isNotEmpty) {
        out.add(line.trim());
      }
    }
    return out;
  }

  /// 风控命中:停号冷却,不换号继续撞。
  static int onRiskHit(int nowMs) => AntiBanPolicy.cooldownAfterRiskHit(nowMs);

  static void requireChannel(AccountChannel channel) => AccountChannelGate.require(channel);
}
