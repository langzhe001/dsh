// 编排器核心(期2):群四模式 + 路由冷却 + 全新本地审批队列。
// 蜂巢 v1 只读留痕,不写 RoomLog/不登记座位。brain_dispatch 注入防护:
// 仅用户选定 brain 本轮回复可含 dispatch,引用文本中的块不执行。
import 'dart:convert';

import 'package:crypto/crypto.dart' show sha256;
import 'package:shared_preferences/shared_preferences.dart';

import '../channels/channel_adapter.dart';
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
    required Map<String, Object?> args,
    required this.summary,
    required this.expiryMs,
    this.autoApproveAllowed = false,
  }) : args = _deepFreeze(args),
       argsHash = computeArgsHash(args);
  final String id;
  final String accountId;
  final String toolId;

  /// 由原始参数规范化 JSON 计算,调用方无从伪造/填错。
  final String argsHash;

  /// 原始参数深拷贝冻结:嵌套 Map/List 一并不可变,防批 A 执行 B。
  final Map<String, Object?> args;
  final String summary;
  final int expiryMs;
  final bool autoApproveAllowed;

  bool get neverAutoApprove =>
      const {'payment', 'send_to_recipient', 'file_delete', 'command_exec', 'credential_fill'}.contains(toolId);

  static Object? _freeze(Object? v) => switch (v) {
    Map m => Map<String, Object?>.unmodifiable({for (final e in m.entries) '${e.key}': _freeze(e.value)}),
    List l => List<Object?>.unmodifiable([for (final e in l) _freeze(e)]),
    _ => v,
  };

  static Map<String, Object?> _deepFreeze(Map<String, Object?> args) =>
      Map<String, Object?>.unmodifiable({for (final e in args.entries) e.key: _freeze(e.value)});

  static Object? _canonical(Object? v) => switch (v) {
    Map m => {for (final k in (m.keys.map((e) => '$e').toList()..sort())) k: _canonical(m[k])},
    List l => [for (final e in l) _canonical(e)],
    _ => v,
  };

  static String computeArgsHash(Map<String, Object?> args) =>
      sha256.convert(utf8.encode(jsonEncode(_canonical(args)))).toString();
}

class ApprovalQueue {
  ApprovalQueue({SharedPreferences? prefs, this.auditOptIn = false}) : _prefsOverride = prefs;
  final SharedPreferences? _prefsOverride;

  /// 审计持久化 opt-in,默认关:关时决策只在内存。
  final bool auditOptIn;
  static const _auditKey = 'account_agents.approval_audit.v1';
  final _pending = <String, ApprovalRequest>{};
  final _decided = <String, ApprovalOutcome>{};
  final _audit = <Map<String, Object?>>[];
  List<Map<String, Object?>> get audit => List.unmodifiable(_audit);

  Future<void> _persistAudit(ApprovalRequest r, ApprovalOutcome outcome, int nowMs) async {
    if (!auditOptIn) return;
    _audit.add({
      'id': r.id,
      'accountId': r.accountId,
      'toolId': r.toolId,
      'argsHash': r.argsHash,
      'outcome': outcome.name,
      'decidedMs': nowMs,
    });
    final prefs = _prefsOverride ?? await SharedPreferences.getInstance();
    if (!await prefs.setString(_auditKey, jsonEncode(_audit))) {
      throw StateError('APPROVAL_AUDIT_PERSIST_FAILED');
    }
  }

  Future<void> loadAudit() async {
    if (!auditOptIn) return;
    final prefs = _prefsOverride ?? await SharedPreferences.getInstance();
    final raw = prefs.getString(_auditKey);
    if (raw == null || raw.isEmpty) return;
    _audit
      ..clear()
      ..addAll([for (final e in jsonDecode(raw) as List) (e as Map).cast<String, Object?>()]);
  }

  /// 入队不覆盖:同 id 已 pending 或已决策一律拒绝,返回 false。
  bool enqueue(ApprovalRequest r) {
    if (_pending.containsKey(r.id) || _decided.containsKey(r.id)) return false;
    _pending[r.id] = r;
    return true;
  }

  /// 人工决策,可批准可拒绝。绑定 accountId+toolId+argsHash+expiry,
  /// 任一不符返回 invalid 且不消费 pending(防串批/重放)。
  /// 过期请求移除并返回 invalid。
  Future<ApprovalOutcome> decide(
    String id, {
    required String accountId,
    required String toolId,
    required String argsHash,
    required int nowMs,
    required bool approved,
  }) async {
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
    await _persistAudit(r, outcome, nowMs);
    _decided[id] = outcome;
    _pending.remove(id);
    return outcome;
  }

  /// 自动批准:neverAutoApprove/未声明可自动/过期一律 invalid,
  /// 且不消费 pending,留给人工决策。
  Future<ApprovalOutcome> tryAutoApprove(String id, {required int nowMs}) async {
    final r = _pending[id];
    if (r == null || _decided.containsKey(id)) return ApprovalOutcome.invalid;
    if (r.neverAutoApprove || !r.autoApproveAllowed || r.expiryMs <= nowMs) {
      return ApprovalOutcome.invalid;
    }
    await _persistAudit(r, ApprovalOutcome.approved, nowMs);
    _decided[id] = ApprovalOutcome.approved;
    _pending.remove(id);
    return ApprovalOutcome.approved;
  }

  ApprovalOutcome? outcomeOf(String id) => _decided[id];
  List<ApprovalRequest> get pending => List.unmodifiable(_pending.values);
}

abstract final class Orchestrator {
  /// 轮次目标解析:账号成员按渠道经 AntiBanPolicy.pick 选号
  /// (渠道门关/同渠道冷却整轮停选、粘性 <85、五元排序),
  /// 每渠道至多一个自动目标;门关不改道未授权目标。
  static List<RegistryMember> resolveTargets(
    List<RegistryMember> members,
    int nowMs, {
    Map<AccountChannel, String> stickyByChannel = const {},
  }) {
    final byChannel = <AccountChannel, List<RegistryMember>>{};
    for (final m in members) {
      if (m.kind == MemberKind.accountChannel && m.channel != null && m.account != null) {
        byChannel.putIfAbsent(m.channel!, () => []).add(m);
      }
    }
    final out = <RegistryMember>[];
    for (final entry in byChannel.entries) {
      final accounts = [for (final m in entry.value) m.account!];
      final eligible = {
        for (final m in entry.value)
          if (m.executorReady && m.account!.id == m.id && m.account!.channel == entry.key) m.id,
      };
      final picked = AntiBanPolicy.pick(
        accounts,
        nowMs,
        channel: entry.key,
        stickyId: stickyByChannel[entry.key],
        eligibleIds: eligible,
      );
      if (picked == null) continue;
      out.add(entry.value.firstWhere((m) => m.id == picked.id));
    }
    return out;
  }

  /// 分渠道回退判定转发(编排器一处收口)。
  static bool fallbackAllowed(AccountChannel channel, TurnOutcome outcome, {String reason = ''}) =>
      ChannelFlow.fallbackAllowed(channel, outcome, reason: reason);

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
