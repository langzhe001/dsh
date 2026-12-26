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

  /// 审计条目深拷贝回出,调用方改返回 map 不污染内部别名。
  List<Map<String, Object?>> get audit => List.unmodifiable([for (final e in _audit) Map<String, Object?>.of(e)]);

  Future<void> _persistAudit(ApprovalRequest r, ApprovalOutcome outcome, int nowMs) async {
    if (!auditOptIn) return;
    final entry = {
      'id': r.id,
      'accountId': r.accountId,
      'toolId': r.toolId,
      'argsHash': r.argsHash,
      'outcome': outcome.name,
      'decidedMs': nowMs,
    };
    final prefs = _prefsOverride ?? await SharedPreferences.getInstance();
    // 先写盘成功才进内存,失败不留假审计/重复条目。
    if (!await prefs.setString(_auditKey, jsonEncode([..._audit, entry]))) {
      throw StateError('APPROVAL_AUDIT_PERSIST_FAILED');
    }
    _audit.add(entry);
  }

  Future<void> loadAudit() async {
    if (!auditOptIn) return;
    final prefs = _prefsOverride ?? await SharedPreferences.getInstance();
    final raw = prefs.getString(_auditKey);
    if (raw == null || raw.isEmpty) return;
    final entries = [for (final e in jsonDecode(raw) as List) Map<String, Object?>.of((e as Map).cast())];
    _audit
      ..clear()
      ..addAll(entries);
    // 已决策集随审计持久恢复:重启后同 id 不得重放再批。
    for (final e in entries) {
      final id = e['id'];
      final outcome = ApprovalOutcome.values.where((o) => o.name == e['outcome']).firstOrNull;
      if (id is String && outcome != null) _decided[id] = outcome;
    }
  }

  /// 入队不覆盖:同 id 已 pending 或已决策一律拒绝,返回 false。
  bool enqueue(ApprovalRequest r) {
    if (r.id.isEmpty || r.accountId.isEmpty || r.toolId.isEmpty || r.expiryMs <= 0) return false;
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
    // 先消费后 await:并发 decide 第二个必见已决策,防双批。
    // 审计落盘失败抛错且决策已消费(fail-closed,不重放)。
    _decided[id] = outcome;
    _pending.remove(id);
    await _persistAudit(r, outcome, nowMs);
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
    _decided[id] = ApprovalOutcome.approved;
    _pending.remove(id);
    await _persistAudit(r, ApprovalOutcome.approved, nowMs);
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
      // 过 selectable 全查(执行器/门/渠道/抗封),不只看 executorReady。
      // 粘性耗尽成员 selectable=false,但 pick 排序仍可另选他人。
      final eligible = {
        for (final m in entry.value)
          if (m.selectable(nowMs) ||
              (m.executorReady &&
                  m.account!.id == m.id &&
                  m.account!.channel == entry.key &&
                  AntiBanPolicy.health(m.account!, nowMs) == AccountHealth.exhausted))
            m.id,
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
  static const maxDispatchTargets = 16;
  static final _dispatchTargetPattern = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$');

  /// 上限+allowlist:nonce 须足够长,目标须成员 id 形态、去重、
  /// 至多 16 个,块未闭合整块丢弃,只认第一块。
  static List<String> parseDispatch(String brainReply, String turnNonce) {
    if (turnNonce.length < 16) return const [];
    final marker = 'brain_dispatch:$turnNonce';
    final out = <String>[];
    var inside = false;
    var closed = false;
    for (final line in brainReply.split('\n')) {
      final t = line.trim();
      if (!inside && !closed && t == marker) {
        inside = true;
      } else if (inside && t == 'end_dispatch') {
        inside = false;
        closed = true;
        break;
      } else if (inside && t.isNotEmpty) {
        if (!_dispatchTargetPattern.hasMatch(t)) return const [];
        if (!out.contains(t)) out.add(t);
        if (out.length > maxDispatchTargets) return const [];
      }
    }
    return closed ? out : const [];
  }

  /// 风控命中:停号冷却,不换号继续撞。
  static int onRiskHit(int nowMs) => AntiBanPolicy.cooldownAfterRiskHit(nowMs);

  static void requireChannel(AccountChannel channel) => AccountChannelGate.require(channel);
}
