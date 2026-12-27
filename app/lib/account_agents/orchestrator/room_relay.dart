// 房间 @mention 接力防环(期3 slice A,计划 §6.1,借 BotArk 方法不抄代码)。
// 纯 Dart 状态机:无网络、无 IO、无通道依赖;编排器把成员消息喂进来,
// 按返回的 RelayOutcome 决定是否真的派发给被 @ 的成员。
//
// 三帽:最大跳数(默认 6,钳制 1–15)、每成员最大回访(默认 3,钳制 1–10)、
// 是否允许回传上一人(默认不允许,防 A↔B 乒乓)。任一帽或房间预算上限触发
// 即暂停等人工:触发的那条接力被扣为 pending,不计数、不扣预算;
// 人工 Continue 批准这一条并开启新窗口,人工简报重置计数并丢弃 pending。
// [FINAL] 共识收尾;预算是房间级硬上限,简报不重置,Continue 须显式追加额度。

/// 房间接力状态。
enum RoomRelayStatus { active, pausedAwaitingHuman, finishedFinal }

/// 接力被暂停或拒绝的原因;relayed/finished/resumed/briefApplied 时为 null。
enum RelayBlockReason {
  hopCap,
  revisitCap,
  returnToPrevious,
  budgetCap,
  alreadyPaused,
  alreadyFinished,
  selfMention,
  unknownMember,
  invalidCost,
  notPaused,
}

/// 一次操作的结果类别。
enum RelayOutcomeKind { relayed, paused, rejected, finished, resumed, briefApplied }

/// 防环配置;构造即钳制,钳制后的值才是生效值。
class RoomRelayConfig {
  RoomRelayConfig({
    int maxHops = 6,
    int maxRevisitsPerMember = 3,
    this.allowReturnToPrevious = false,
    int? roomBudgetCap,
  }) : maxHops = maxHops.clamp(1, 15),
       maxRevisitsPerMember = maxRevisitsPerMember.clamp(1, 10),
       roomBudgetCap = roomBudgetCap == null
           ? null
           : (roomBudgetCap < 0 ? 0 : roomBudgetCap);

  /// 每窗口最大接力跳数,1–15,默认 6。
  final int maxHops;

  /// 每窗口同一成员被 @ 的最大次数,1–10,默认 3。
  final int maxRevisitsPerMember;

  /// 是否允许 B 把话回传给刚 @ 他的 A;默认 false。
  final bool allowReturnToPrevious;

  /// 房间预算上限(抽象单位,由调用方按 token/消息计价);null = 不限。
  final int? roomBudgetCap;
}

/// 一条被帽扣下的待批接力。
class PendingMention {
  const PendingMention({
    required this.from,
    required this.to,
    required this.text,
    required this.cost,
  });

  final String from;
  final String to;
  final String text;
  final int cost;
}

/// 操作结果;调用方据 kind 行动,据 reason 向人工解释暂停。
class RelayOutcome {
  const RelayOutcome(this.kind, {this.reason, this.from, this.to});

  final RelayOutcomeKind kind;
  final RelayBlockReason? reason;
  final String? from;
  final String? to;

  bool get isRelayed => kind == RelayOutcomeKind.relayed;
  bool get isPaused => kind == RelayOutcomeKind.paused;
}

/// 单房间接力防环状态机。成员名单可选:给了则未知成员一律拒绝。
class RoomRelay {
  RoomRelay({RoomRelayConfig? config, Set<String>? members})
    : config = config ?? RoomRelayConfig(),
      members = members == null ? null : Set.unmodifiable(members);

  /// 人工派发/简报的发送者标识,不是房间成员。
  static const String humanId = 'human';

  static const String finalMarker = '[FINAL]';

  final RoomRelayConfig config;
  final Set<String>? members;

  RoomRelayStatus _status = RoomRelayStatus.active;
  RelayBlockReason? _pauseReason;
  PendingMention? _pending;
  int _hopsUsed = 0;
  final Map<String, int> _visits = {};
  String? _lastFrom;
  String? _lastTo;
  int _budgetSpent = 0;
  int _budgetGranted = 0;

  RoomRelayStatus get status => _status;
  bool get isPaused => _status == RoomRelayStatus.pausedAwaitingHuman;
  bool get isFinished => _status == RoomRelayStatus.finishedFinal;
  RelayBlockReason? get pauseReason => _pauseReason;
  PendingMention? get pendingMention => _pending;
  int get hopsUsed => _hopsUsed;
  int visitsOf(String member) => _visits[member] ?? 0;
  String? get lastFrom => _lastFrom;
  String? get lastTo => _lastTo;
  int get budgetSpent => _budgetSpent;

  /// 生效预算上限 = 配置上限 + 人工 Continue 累计追加;null = 不限。
  int? get effectiveBudgetCap =>
      config.roomBudgetCap == null ? null : config.roomBudgetCap! + _budgetGranted;

  int? get budgetRemaining {
    final cap = effectiveBudgetCap;
    return cap == null ? null : cap - _budgetSpent;
  }

  static bool hasFinalMarker(String text) => text.contains(finalMarker);

  /// 从文本提取 @mention,保序去重;给了名单则只保留名单内成员。
  static List<String> parseMentions(String text, {Set<String>? members}) {
    final seen = <String>{};
    final out = <String>[];
    for (final match in RegExp(r'@([A-Za-z0-9_.\-]+)').allMatches(text)) {
      final name = match.group(1)!;
      if (members != null && !members.contains(name)) continue;
      if (seen.add(name)) out.add(name);
    }
    return out;
  }

  bool _isKnown(String id) => members == null || members!.contains(id);

  bool _budgetAllows(int cost) {
    final cap = effectiveBudgetCap;
    return cap == null || _budgetSpent + cost <= cap;
  }

  RelayOutcome _pause(RelayBlockReason reason, PendingMention mention) {
    _status = RoomRelayStatus.pausedAwaitingHuman;
    _pauseReason = reason;
    _pending = mention;
    return RelayOutcome(
      RelayOutcomeKind.paused,
      reason: reason,
      from: mention.from,
      to: mention.to,
    );
  }

  RelayOutcome _execute(String from, String to, int cost) {
    _hopsUsed++;
    _visits[to] = visitsOf(to) + 1;
    _lastFrom = from;
    _lastTo = to;
    _budgetSpent += cost;
    return RelayOutcome(RelayOutcomeKind.relayed, from: from, to: to);
  }

  void _resetWindow() {
    _hopsUsed = 0;
    _visits.clear();
    _lastFrom = null;
    _lastTo = null;
  }

  /// 成员消息接力:[from] @ 了 [to]。被帽触发时该条扣为 pending 等人工。
  RelayOutcome submit({
    required String from,
    required String to,
    String text = '',
    int cost = 1,
  }) {
    if (isFinished) {
      return RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.alreadyFinished,
        from: from,
        to: to,
      );
    }
    if (isPaused) {
      return RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.alreadyPaused,
        from: from,
        to: to,
      );
    }
    if (!_isKnown(from) || !_isKnown(to)) {
      return RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.unknownMember,
        from: from,
        to: to,
      );
    }
    if (cost < 0) {
      return RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.invalidCost,
        from: from,
        to: to,
      );
    }
    // [FINAL] 共识收尾优先于各帽,不计跳、不扣预算。
    if (hasFinalMarker(text)) {
      _status = RoomRelayStatus.finishedFinal;
      _pending = null;
      return RelayOutcome(RelayOutcomeKind.finished, from: from, to: to);
    }
    if (from == to) {
      return RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.selfMention,
        from: from,
        to: to,
      );
    }
    final mention = PendingMention(from: from, to: to, text: text, cost: cost);
    if (!config.allowReturnToPrevious &&
        _lastFrom != null &&
        from == _lastTo &&
        to == _lastFrom) {
      return _pause(RelayBlockReason.returnToPrevious, mention);
    }
    if (_hopsUsed + 1 > config.maxHops) {
      return _pause(RelayBlockReason.hopCap, mention);
    }
    if (visitsOf(to) + 1 > config.maxRevisitsPerMember) {
      return _pause(RelayBlockReason.revisitCap, mention);
    }
    if (!_budgetAllows(cost)) {
      return _pause(RelayBlockReason.budgetCap, mention);
    }
    return _execute(from, to, cost);
  }

  /// 人工 Continue:批准 pending 那一条并开启新计数窗口。
  /// 预算暂停时须用 [additionalBudget] 追加额度;追加后仍不够则保持暂停
  /// (追加的额度保留)。非暂停状态调用为拒绝,不改变任何计数。
  RelayOutcome continueRelay({int additionalBudget = 0}) {
    if (!isPaused) {
      return const RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.notPaused,
      );
    }
    if (additionalBudget > 0) _budgetGranted += additionalBudget;
    final pending = _pending;
    if (pending != null && !_budgetAllows(pending.cost)) {
      _pauseReason = RelayBlockReason.budgetCap;
      return RelayOutcome(
        RelayOutcomeKind.paused,
        reason: RelayBlockReason.budgetCap,
        from: pending.from,
        to: pending.to,
      );
    }
    _resetWindow();
    _status = RoomRelayStatus.active;
    _pauseReason = null;
    _pending = null;
    if (pending == null) {
      return const RelayOutcome(RelayOutcomeKind.resumed);
    }
    // 人工已批准这一条:绕过三帽直接执行,计入新窗口第一跳。
    return _execute(pending.from, pending.to, pending.cost);
  }

  /// 人工简报:重置跳数/回访/回传计数,丢弃 pending,开启新一轮。
  /// 不重置已花预算;若正因预算暂停,简报不解除暂停(须 Continue 追加)。
  /// [FINAL] 之后简报视为人工开启新一轮。
  RelayOutcome humanBrief() {
    _resetWindow();
    _pending = null;
    if (isPaused && _pauseReason == RelayBlockReason.budgetCap) {
      return const RelayOutcome(
        RelayOutcomeKind.paused,
        reason: RelayBlockReason.budgetCap,
      );
    }
    _status = RoomRelayStatus.active;
    _pauseReason = null;
    return const RelayOutcome(RelayOutcomeKind.briefApplied);
  }

  /// 人工手动派发给 [to]:等价简报重置后派第一跳,仍受预算上限约束。
  RelayOutcome humanDispatch({
    required String to,
    String text = '',
    int cost = 1,
  }) {
    if (!_isKnown(to)) {
      return RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.unknownMember,
        from: humanId,
        to: to,
      );
    }
    if (cost < 0) {
      return RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.invalidCost,
        from: humanId,
        to: to,
      );
    }
    _resetWindow();
    _pending = null;
    _status = RoomRelayStatus.active;
    _pauseReason = null;
    if (!_budgetAllows(cost)) {
      return _pause(
        RelayBlockReason.budgetCap,
        PendingMention(from: humanId, to: to, text: text, cost: cost),
      );
    }
    return _execute(humanId, to, cost);
  }
}
