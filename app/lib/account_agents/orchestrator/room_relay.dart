// 房间 @mention 接力防环(期3 slice A,计划 §6.1,借 BotArk 方法不抄代码)。
// 纯 Dart 状态机:无网络、无 IO、无通道依赖;编排器把成员消息喂进来,
// 按返回的 RelayOutcome 决定是否真的派发给被 @ 的成员。
//
// 三帽:最大跳数(默认 6,钳制 1–15)、每成员最大回访(默认 3,钳制 1–10)、
// 是否允许回传上一人(默认不允许,防 A↔B 乒乓;回传记忆保留最近 8 对
// 已执行接力,任一对的反向接力都触发)。任一帽或房间预算上限触发
// 即暂停等人工:触发的那条接力被扣为 pending,不计数、不扣预算;
// 人工 Continue 批准这一条并开启新窗口,人工简报重置计数并丢弃 pending
// (丢弃的 pending 随 outcome.droppedPending 回报,不静默消失)。
// [FINAL] 共识收尾:仅首行独立成词才生效(引文/代码行不算),且在
// 长度/未知成员检查之前扫描;预算是房间级硬上限,简报不重置,
// Continue 在预算暂停下须 remaining>0 或显式追加额度(pending 已被
// 简报丢弃时同样如此,防 brief+Continue 零追加绕过预算)。
// submit 的 messageId 与 continueRelay 的 idempotencyKey 做幂等去重
// (各保留最近 256 个,随序列化持久化);同一 id 重试返回先前 outcome,
// 不重复计数/扣费/追加。toJson/fromJson 供调用方持久化;恢复校验
// 失败一律 fail-closed 暂停,须人工 Continue 追加额度确认后才恢复。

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
  invalidMember, // 空/超长/不可解析字符集 id,或成员冒充 human
  textTooLong,
  invalidRequestId, // messageId / idempotencyKey 空/超长/含空白控制符
}

/// 一次操作的结果类别。
enum RelayOutcomeKind {
  relayed,
  paused,
  rejected,
  finished,
  resumed,
  briefApplied,
}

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
           : roomBudgetCap.clamp(0, RoomRelay.maxBudgetUnits);

  /// 每窗口最大接力跳数,1–15,默认 6。
  final int maxHops;

  /// 每窗口同一成员被 @ 的最大次数,1–10,默认 3。
  final int maxRevisitsPerMember;

  /// 是否允许回传给最近 8 对接力中任一对的发送者;默认 false。
  final bool allowReturnToPrevious;

  /// 房间预算上限(抽象单位,由调用方按 token/消息计价);null = 不限。
  /// 上限非 null 时 cost 必须 > 0,零成本接力会被拒绝(防免费绕预算)。
  final int? roomBudgetCap;

  Map<String, dynamic> toJson() => {
    'maxHops': maxHops,
    'maxRevisitsPerMember': maxRevisitsPerMember,
    'allowReturnToPrevious': allowReturnToPrevious,
    'roomBudgetCap': roomBudgetCap,
  };

  /// 严格解析:越界/类型错误抛 [FormatException],不静默钳制
  /// (钳制只发生在构造时;落盘值越界说明数据已损坏或被篡改)。
  factory RoomRelayConfig.fromJson(Object? json) {
    if (json is! Map) throw const FormatException('config not a map');
    final maxHops = json['maxHops'];
    final maxRevisits = json['maxRevisitsPerMember'];
    final allowReturn = json['allowReturnToPrevious'];
    final cap = json['roomBudgetCap'];
    if (maxHops is! int || maxHops < 1 || maxHops > 15) {
      throw const FormatException('config.maxHops out of range');
    }
    if (maxRevisits is! int || maxRevisits < 1 || maxRevisits > 10) {
      throw const FormatException('config.maxRevisitsPerMember out of range');
    }
    if (allowReturn is! bool) {
      throw const FormatException('config.allowReturnToPrevious not bool');
    }
    if (cap != null &&
        (cap is! int || cap < 0 || cap > RoomRelay.maxBudgetUnits)) {
      throw const FormatException('config.roomBudgetCap out of range');
    }
    return RoomRelayConfig(
      maxHops: maxHops,
      maxRevisitsPerMember: maxRevisits,
      allowReturnToPrevious: allowReturn,
      roomBudgetCap: cap as int?,
    );
  }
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

  Map<String, dynamic> toJson() => {
    'from': from,
    'to': to,
    'text': text,
    'cost': cost,
  };

  @override
  bool operator ==(Object other) =>
      other is PendingMention &&
      other.from == from &&
      other.to == to &&
      other.text == text &&
      other.cost == cost;

  @override
  int get hashCode => Object.hash(from, to, text, cost);
}

/// 一对已执行的接力(回传记忆的单元)。
class RelayPair {
  const RelayPair({required this.from, required this.to});

  final String from;
  final String to;

  Map<String, dynamic> toJson() => {'from': from, 'to': to};

  @override
  bool operator ==(Object other) =>
      other is RelayPair && other.from == from && other.to == to;

  @override
  int get hashCode => Object.hash(from, to);

  @override
  String toString() => '$from->$to';
}

/// 操作结果;调用方据 kind 行动,据 reason 向人工解释暂停。
class RelayOutcome {
  const RelayOutcome(
    this.kind, {
    this.reason,
    this.from,
    this.to,
    this.droppedPending,
  });

  final RelayOutcomeKind kind;
  final RelayBlockReason? reason;
  final String? from;
  final String? to;

  /// 本次操作丢弃(未执行)的先前 pending,如简报/人工派发覆盖、
  /// pending 带 [FINAL] 被收尾。null = 没有 pending 被丢弃。
  final PendingMention? droppedPending;

  bool get isRelayed => kind == RelayOutcomeKind.relayed;
  bool get isPaused => kind == RelayOutcomeKind.paused;

  Map<String, dynamic> toJson() => {
    'kind': kind.name,
    'reason': reason?.name,
    'from': from,
    'to': to,
    'droppedPending': droppedPending?.toJson(),
  };
}

/// 单房间接力防环状态机。成员名单可选:给了则未知成员一律拒绝,
/// 且名单内 id 必须与 parseMentions 可解析字符集一致,否则构造抛错
/// (不可解析的成员永远 @ 不到,留着只会静默失效)。
class RoomRelay {
  RoomRelay({RoomRelayConfig? config, Set<String>? members})
    : config = config ?? RoomRelayConfig(),
      members = members == null ? null : Set.unmodifiable(members) {
    if (members != null) {
      for (final id in members) {
        if (!_parseableMemberId(id)) {
          throw ArgumentError.value(
            id,
            'members',
            'member id not parseable as @mention',
          );
        }
      }
    }
  }

  RoomRelay._restored({
    required this.config,
    required this.members,
    required RoomRelayStatus status,
    required RelayBlockReason? pauseReason,
    required PendingMention? pending,
    required int hopsUsed,
    required Map<String, int> visits,
    required List<RelayPair> recentPairs,
    required int budgetSpent,
    required int budgetGranted,
    required Map<String, RelayOutcome> seenSubmitIds,
    required Map<String, RelayOutcome> seenContinueKeys,
    required bool restoreCorrupt,
  }) : _status = status,
       _pauseReason = pauseReason,
       _pending = pending,
       _hopsUsed = hopsUsed,
       _budgetSpent = budgetSpent,
       _budgetGranted = budgetGranted,
       _restoreCorrupt = restoreCorrupt {
    _visits.addAll(visits);
    _recentPairs.addAll(recentPairs);
    _seenSubmitIds.addAll(seenSubmitIds);
    _seenContinueKeys.addAll(seenContinueKeys);
  }

  /// 人工派发/简报的发送者标识,不是房间成员。
  static const String humanId = 'human';

  static const String finalMarker = '[FINAL]';

  /// 单跳 cost 上限与预算总量上限:防 int64 溢出绕预算
  /// (cost 近 2^63 时 spent+cost 回绕为负曾可穿帽)。
  static const int maxCostPerHop = 1 << 40;
  static const int maxBudgetUnits = 1 << 50;
  static const int maxTextLength = 65536;
  static const int maxMentionsPerMessage = 64;

  /// 回传记忆保留的最近已执行接力对数。
  static const int maxRecentPairs = 8;

  /// messageId / idempotencyKey 各保留的去重条目上限(FIFO 淘汰)。
  static const int maxRememberedRequestIds = 256;

  static const int _jsonVersion = 1;

  final RoomRelayConfig config;
  final Set<String>? members;

  RoomRelayStatus _status = RoomRelayStatus.active;
  RelayBlockReason? _pauseReason;
  PendingMention? _pending;
  int _hopsUsed = 0;
  final Map<String, int> _visits = {};
  final List<RelayPair> _recentPairs = [];
  int _budgetSpent = 0;
  int _budgetGranted = 0;
  final Map<String, RelayOutcome> _seenSubmitIds = {};
  final Map<String, RelayOutcome> _seenContinueKeys = {};
  bool _restoreCorrupt = false;

  RoomRelayStatus get status => _status;
  bool get isPaused => _status == RoomRelayStatus.pausedAwaitingHuman;
  bool get isFinished => _status == RoomRelayStatus.finishedFinal;
  RelayBlockReason? get pauseReason => _pauseReason;
  PendingMention? get pendingMention => _pending;
  int get hopsUsed => _hopsUsed;
  int visitsOf(String member) => _visits[member] ?? 0;

  /// 最近已执行接力对(旧→新,至多 [maxRecentPairs] 对)。
  List<RelayPair> get recentPairs => List.unmodifiable(_recentPairs);
  String? get lastFrom => _recentPairs.isEmpty ? null : _recentPairs.last.from;
  String? get lastTo => _recentPairs.isEmpty ? null : _recentPairs.last.to;
  int get budgetSpent => _budgetSpent;

  /// 恢复时数据损坏而 fail-closed 暂停;人工 Continue 追加额度确认后清除。
  bool get isRestoreCorrupt => _restoreCorrupt;

  /// 生效预算上限 = 配置上限 + 人工 Continue 累计追加;null = 不限。
  int? get effectiveBudgetCap => config.roomBudgetCap == null
      ? null
      : (config.roomBudgetCap! > maxBudgetUnits - _budgetGranted
            ? maxBudgetUnits
            : config.roomBudgetCap! + _budgetGranted);

  int? get budgetRemaining {
    final cap = effectiveBudgetCap;
    return cap == null ? null : cap - _budgetSpent;
  }

  // 成员 id 字符集与 parseMentions 的捕获组严格一致:
  // 首尾 [A-Za-z0-9_],中间可含 . - ;长度上限另计。
  static final _memberIdRe = RegExp(
    r'^[A-Za-z0-9_](?:[A-Za-z0-9_.\-]*[A-Za-z0-9_])?$',
  );

  /// id 能否被 @mention 解析出来(human 也可解析,但不是成员)。
  static bool _parseableMemberId(String id) =>
      id.isNotEmpty && id.length <= 128 && _memberIdRe.hasMatch(id);

  static bool _validMemberId(String id) =>
      _parseableMemberId(id) && id != humanId;

  static bool _validRequestId(String id) =>
      id.isNotEmpty &&
      id.length <= 128 &&
      !id.contains(RegExp(r'[\s\x00-\x1f\x7f]'));

  /// 去掉一行内的行内代码跨度(`...` / ``...``);未闭合的反引号
  /// 之后整段按代码处理。
  static String _stripInlineCode(String line) {
    final buf = StringBuffer();
    var i = 0;
    while (i < line.length) {
      if (line[i] == '`') {
        var j = i;
        while (j < line.length && line[j] == '`') {
          j++;
        }
        final ticks = line.substring(i, j);
        final close = line.indexOf(ticks, j);
        if (close < 0) break; // 未闭合:余下全是代码
        buf.write(' ');
        i = close + ticks.length;
      } else {
        buf.write(line[i]);
        i++;
      }
    }
    return buf.toString();
  }

  static bool _isQuotedOrCodeLine(String line) {
    final trimmed = line.trimLeft();
    return trimmed.startsWith('>') ||
        trimmed.startsWith('```') ||
        trimmed.startsWith('~~~') ||
        line.startsWith('    ') ||
        line.startsWith('\t');
  }

  // [FINAL] 仅首行、独立成词才收尾:引文/代码行、行内代码里、
  // 第二行起的 [FINAL] 都不算(防引用旧结论误收尾)。
  static final _finalRe = RegExp(r'(^|\s)\[FINAL\](\s|$)');
  static bool hasFinalMarker(String text) {
    var firstLine = text.split('\n').first;
    if (firstLine.startsWith('\uFEFF')) firstLine = firstLine.substring(1);
    if (firstLine.endsWith('\r')) {
      firstLine = firstLine.substring(0, firstLine.length - 1);
    }
    if (_isQuotedOrCodeLine(firstLine)) return false;
    return _finalRe.hasMatch(_stripInlineCode(firstLine));
  }

  /// 从文本提取 @mention,保序去重;给了名单则只保留名单内成员。
  /// 引文行(>)、围栏代码块、缩进代码行、行内代码跨度里的
  /// @mention 不算(引用旧消息不应触发新接力)。
  static List<String> parseMentions(String text, {Set<String>? members}) {
    final seen = <String>{};
    final out = <String>[];
    final scan = text.length > maxTextLength
        ? text.substring(0, maxTextLength)
        : text;
    // @ 前不得紧贴词字符(email 的 foo@bar 不是 mention);
    // 名字尾部标点(句号/连字符)不吞进 id;单条至多 64 个。
    final mentionRe = RegExp(
      r'(?<![A-Za-z0-9_.\-])@([A-Za-z0-9_](?:[A-Za-z0-9_.\-]*[A-Za-z0-9_])?)',
    );
    String? fence; // 当前围栏标记(``` 或 ~~~),null = 不在围栏内
    for (var line in scan.split('\n')) {
      if (line.endsWith('\r')) line = line.substring(0, line.length - 1);
      final trimmed = line.trimLeft();
      if (fence != null) {
        if (trimmed.startsWith(fence)) fence = null;
        continue;
      }
      if (trimmed.startsWith('```')) {
        fence = '```';
        continue;
      }
      if (trimmed.startsWith('~~~')) {
        fence = '~~~';
        continue;
      }
      if (_isQuotedOrCodeLine(line)) continue;
      for (final match in mentionRe.allMatches(_stripInlineCode(line))) {
        final name = match.group(1)!;
        if (name.length > 128) continue;
        if (members != null && !members.contains(name)) continue;
        if (seen.add(name) && out.length < maxMentionsPerMessage) {
          out.add(name);
        }
      }
    }
    return out;
  }

  bool _isKnown(String id) => members == null || members!.contains(id);

  bool _budgetAllows(int cost) {
    final cap = effectiveBudgetCap;
    // 溢出安全比较:不做 spent+cost 加法。
    return cap == null || cost <= cap - _budgetSpent;
  }

  bool _invalidCost(int cost) =>
      cost < 0 ||
      cost > maxCostPerHop ||
      (cost == 0 && config.roomBudgetCap != null);

  RelayOutcome _pause(
    RelayBlockReason reason,
    PendingMention mention, {
    PendingMention? droppedPending,
  }) {
    _status = RoomRelayStatus.pausedAwaitingHuman;
    _pauseReason = reason;
    _pending = mention;
    return RelayOutcome(
      RelayOutcomeKind.paused,
      reason: reason,
      from: mention.from,
      to: mention.to,
      droppedPending: droppedPending,
    );
  }

  RelayOutcome _execute(
    String from,
    String to,
    int cost, {
    PendingMention? droppedPending,
  }) {
    _hopsUsed++;
    _visits[to] = visitsOf(to) + 1;
    _recentPairs.add(RelayPair(from: from, to: to));
    if (_recentPairs.length > maxRecentPairs) {
      _recentPairs.removeRange(0, _recentPairs.length - maxRecentPairs);
    }
    _budgetSpent = _budgetSpent > maxBudgetUnits - cost
        ? maxBudgetUnits
        : _budgetSpent + cost;
    return RelayOutcome(
      RelayOutcomeKind.relayed,
      from: from,
      to: to,
      droppedPending: droppedPending,
    );
  }

  void _resetWindow() {
    _hopsUsed = 0;
    _visits.clear();
    _recentPairs.clear();
  }

  RelayOutcome _finish({
    required String from,
    required String to,
    PendingMention? droppedPending,
  }) {
    _status = RoomRelayStatus.finishedFinal;
    _pauseReason = null;
    _pending = null;
    return RelayOutcome(
      RelayOutcomeKind.finished,
      from: from,
      to: to,
      droppedPending: droppedPending,
    );
  }

  static RelayOutcome _remember(
    Map<String, RelayOutcome> seen,
    String id,
    RelayOutcome outcome,
  ) {
    seen[id] = outcome;
    while (seen.length > maxRememberedRequestIds) {
      seen.remove(seen.keys.first);
    }
    return outcome;
  }

  /// 成员消息接力:[from] @ 了 [to]。被帽触发时该条扣为 pending 等人工。
  /// [messageId] 非 null 时幂等:同一 id 重试返回先前 outcome,不重复
  /// 计数/扣费(调用方须保证 id 在房间内唯一标识一条消息)。
  RelayOutcome submit({
    required String from,
    required String to,
    String text = '',
    int cost = 1,
    String? messageId,
  }) {
    if (messageId != null) {
      if (!_validRequestId(messageId)) {
        return RelayOutcome(
          RelayOutcomeKind.rejected,
          reason: RelayBlockReason.invalidRequestId,
          from: from,
          to: to,
        );
      }
      final prior = _seenSubmitIds[messageId];
      if (prior != null) return prior;
    }
    final outcome = _submit(from: from, to: to, text: text, cost: cost);
    return messageId == null
        ? outcome
        : _remember(_seenSubmitIds, messageId, outcome);
  }

  RelayOutcome _submit({
    required String from,
    required String to,
    required String text,
    required int cost,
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
    if (!_validMemberId(from) || !_validMemberId(to)) {
      return RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.invalidMember,
        from: from,
        to: to,
      );
    }
    // [FINAL] 共识收尾优先于长度/未知成员/cost/各帽,不计跳、不扣预算。
    if (hasFinalMarker(text)) {
      return _finish(from: from, to: to, droppedPending: _pending);
    }
    if (text.length > maxTextLength) {
      return RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.textTooLong,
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
    if (_invalidCost(cost)) {
      return RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.invalidCost,
        from: from,
        to: to,
      );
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
        _recentPairs.any((p) => p.from == to && p.to == from)) {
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
  /// 预算暂停时须 remaining>0 或用 [additionalBudget] 追加额度——
  /// pending 已被简报丢弃时同样如此,零追加不能绕过已耗尽的预算;
  /// 追加后 pending 仍不够则保持暂停(追加的额度保留)。
  /// pending 带首行 [FINAL] 时收尾房间而非执行该条,追加额度不入账。
  /// [idempotencyKey] 非 null 时幂等:同一 key 重试返回先前 outcome,
  /// 不重复追加/执行;新的尝试须换新 key。非暂停状态调用为拒绝。
  RelayOutcome continueRelay({
    int additionalBudget = 0,
    String? idempotencyKey,
  }) {
    if (idempotencyKey != null) {
      if (!_validRequestId(idempotencyKey)) {
        return RelayOutcome(
          RelayOutcomeKind.rejected,
          reason: RelayBlockReason.invalidRequestId,
          from: _pending?.from,
          to: _pending?.to,
        );
      }
      final prior = _seenContinueKeys[idempotencyKey];
      if (prior != null) return prior;
    }
    final outcome = _continueRelay(additionalBudget: additionalBudget);
    return idempotencyKey == null
        ? outcome
        : _remember(_seenContinueKeys, idempotencyKey, outcome);
  }

  RelayOutcome _continueRelay({required int additionalBudget}) {
    if (!isPaused) {
      return const RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.notPaused,
      );
    }
    if (additionalBudget < 0) {
      return RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.invalidCost,
        from: _pending?.from,
        to: _pending?.to,
      );
    }
    final pending = _pending;
    if (pending != null && hasFinalMarker(pending.text)) {
      return _finish(
        from: pending.from,
        to: pending.to,
        droppedPending: pending,
      );
    }
    if (_restoreCorrupt) {
      // 恢复损坏的 fail-closed 暂停:须人工显式追加额度确认才恢复,
      // 简报/派发/零追加 Continue 都不能悄悄解除。
      if (additionalBudget == 0) {
        return const RelayOutcome(
          RelayOutcomeKind.paused,
          reason: RelayBlockReason.budgetCap,
        );
      }
      _grantBudget(additionalBudget);
      _restoreCorrupt = false;
      _resetWindow();
      _status = RoomRelayStatus.active;
      _pauseReason = null;
      _pending = null;
      return const RelayOutcome(RelayOutcomeKind.resumed);
    }
    if (_pauseReason == RelayBlockReason.budgetCap &&
        additionalBudget == 0 &&
        (budgetRemaining ?? 1) <= 0) {
      return RelayOutcome(
        RelayOutcomeKind.paused,
        reason: RelayBlockReason.budgetCap,
        from: pending?.from,
        to: pending?.to,
      );
    }
    _grantBudget(additionalBudget);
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

  void _grantBudget(int additionalBudget) {
    if (additionalBudget <= 0 || config.roomBudgetCap == null) return;
    final room = maxBudgetUnits - _budgetGranted;
    _budgetGranted += additionalBudget > room ? room : additionalBudget;
  }

  /// 人工简报:重置跳数/回访/回传计数,丢弃 pending(随 outcome 回报),
  /// 开启新一轮。不重置已花预算;若正因预算暂停,简报不解除暂停
  /// (须 Continue 且 remaining>0 或追加额度)。[FINAL] 之后简报
  /// 视为人工开启新一轮。恢复损坏的暂停简报不能解除。
  RelayOutcome humanBrief() {
    if (_restoreCorrupt) {
      return const RelayOutcome(
        RelayOutcomeKind.paused,
        reason: RelayBlockReason.budgetCap,
      );
    }
    final dropped = _pending;
    _resetWindow();
    _pending = null;
    if (isPaused && _pauseReason == RelayBlockReason.budgetCap) {
      return RelayOutcome(
        RelayOutcomeKind.paused,
        reason: RelayBlockReason.budgetCap,
        droppedPending: dropped,
      );
    }
    _status = RoomRelayStatus.active;
    _pauseReason = null;
    return RelayOutcome(RelayOutcomeKind.briefApplied, droppedPending: dropped);
  }

  /// 人工手动派发给 [to]:等价简报重置后派第一跳,仍受预算上限约束;
  /// 先前 pending 被丢弃并随 outcome 回报。文本首行 [FINAL] 时收尾
  /// 房间(在长度/未知成员检查之前),不派发。
  RelayOutcome humanDispatch({
    required String to,
    String text = '',
    int cost = 1,
  }) {
    if (isFinished) {
      // FINAL 后须先简报开新轮,派发不静默复活已收尾房间。
      return RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.alreadyFinished,
        from: humanId,
        to: to,
      );
    }
    if (_restoreCorrupt) {
      return RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.alreadyPaused,
        from: humanId,
        to: to,
      );
    }
    if (hasFinalMarker(text)) {
      return _finish(from: humanId, to: to, droppedPending: _pending);
    }
    if (!_validMemberId(to) || !_isKnown(to)) {
      return RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.unknownMember,
        from: humanId,
        to: to,
      );
    }
    if (text.length > maxTextLength) {
      return RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.textTooLong,
        from: humanId,
        to: to,
      );
    }
    if (_invalidCost(cost)) {
      return RelayOutcome(
        RelayOutcomeKind.rejected,
        reason: RelayBlockReason.invalidCost,
        from: humanId,
        to: to,
      );
    }
    final dropped = _pending;
    _resetWindow();
    _pending = null;
    _status = RoomRelayStatus.active;
    _pauseReason = null;
    if (!_budgetAllows(cost)) {
      return _pause(
        RelayBlockReason.budgetCap,
        PendingMention(from: humanId, to: to, text: text, cost: cost),
        droppedPending: dropped,
      );
    }
    return _execute(humanId, to, cost, droppedPending: dropped);
  }

  /// 序列化全部状态机状态(含去重记忆),供调用方持久化。
  /// 接线(单例持有/落盘时机)不在本状态机内。
  Map<String, dynamic> toJson() => {
    'version': _jsonVersion,
    'config': config.toJson(),
    'members': members?.toList(),
    'status': _status.name,
    'pauseReason': _pauseReason?.name,
    'pending': _pending?.toJson(),
    'hopsUsed': _hopsUsed,
    'visits': Map<String, dynamic>.from(_visits),
    'recentPairs': [for (final p in _recentPairs) p.toJson()],
    'budgetSpent': _budgetSpent,
    'budgetGranted': _budgetGranted,
    'seenSubmitIds': [
      for (final e in _seenSubmitIds.entries)
        {'id': e.key, 'outcome': e.value.toJson()},
    ],
    'seenContinueKeys': [
      for (final e in _seenContinueKeys.entries)
        {'id': e.key, 'outcome': e.value.toJson()},
    ],
    'restoreCorrupt': _restoreCorrupt,
  };

  /// 从 [toJson] 的结果恢复。任何字段损坏/不一致都不抛错、不静默
  /// 修正,而是返回 fail-closed 暂停的房间(isRestoreCorrupt),
  /// 保留能解析出的 config/members;须人工 Continue 追加额度确认。
  factory RoomRelay.fromJson(Map<String, dynamic> json) => restore(json);

  /// [fromJson] 的宽容入口:非 Map 输入同样 fail-closed。
  static RoomRelay restore(Object? json) {
    RoomRelayConfig? parsedConfig;
    Set<String>? parsedMembers;
    var membersParsed = false;
    try {
      if (json is! Map) throw const FormatException('not a map');
      // 先尽量解析 config/members,损坏恢复时保留这两项。
      try {
        parsedConfig = RoomRelayConfig.fromJson(json['config']);
      } on FormatException {
        parsedConfig = null;
      }
      try {
        parsedMembers = _parseMembers(json['members']);
        membersParsed = true;
      } on FormatException {
        parsedMembers = null;
      }
      if (parsedConfig == null || !membersParsed) {
        throw const FormatException('config/members corrupt');
      }
      return _restoreValid(json, parsedConfig, parsedMembers);
    } on FormatException {
      return RoomRelay._restored(
        config: parsedConfig ?? RoomRelayConfig(),
        members: membersParsed && parsedMembers != null
            ? Set.unmodifiable(parsedMembers)
            : null,
        status: RoomRelayStatus.pausedAwaitingHuman,
        pauseReason: RelayBlockReason.budgetCap,
        pending: null,
        hopsUsed: 0,
        visits: const {},
        recentPairs: const [],
        budgetSpent: 0,
        budgetGranted: 0,
        seenSubmitIds: const {},
        seenContinueKeys: const {},
        restoreCorrupt: true,
      );
    }
  }

  static Set<String>? _parseMembers(Object? json) {
    if (json == null) return null;
    if (json is! List) throw const FormatException('members not a list');
    final members = <String>{};
    for (final id in json) {
      if (id is! String || !_parseableMemberId(id)) {
        throw const FormatException('members contains unparseable id');
      }
      if (!members.add(id)) {
        throw const FormatException('members contains duplicate id');
      }
    }
    return members;
  }

  static RoomRelay _restoreValid(
    Map<dynamic, dynamic> json,
    RoomRelayConfig config,
    Set<String>? members,
  ) {
    Never bad(String what) => throw FormatException('corrupt: $what');

    if (json['version'] != _jsonVersion) bad('version');
    final status = RoomRelayStatus.values.asNameMap()[json['status']];
    if (status == null) bad('status');
    final pauseReasonRaw = json['pauseReason'];
    final pauseReason = pauseReasonRaw == null
        ? null
        : RelayBlockReason.values.asNameMap()[pauseReasonRaw];
    if (pauseReasonRaw != null && pauseReason == null) bad('pauseReason');
    final restoreCorrupt = json['restoreCorrupt'];
    if (restoreCorrupt is! bool) bad('restoreCorrupt');

    bool knownOrHuman(String id) =>
        id == humanId || members == null || members.contains(id);

    PendingMention? parsePending(Object? raw, String what) {
      if (raw == null) return null;
      if (raw is! Map) bad(what);
      final from = raw['from'];
      final to = raw['to'];
      final text = raw['text'];
      final cost = raw['cost'];
      if (from is! String || !(from == humanId || _validMemberId(from))) {
        bad('$what.from');
      }
      if (to is! String || !_validMemberId(to)) bad('$what.to');
      if (text is! String || text.length > maxTextLength) bad('$what.text');
      if (cost is! int ||
          cost < 0 ||
          cost > maxCostPerHop ||
          (cost == 0 && config.roomBudgetCap != null)) {
        bad('$what.cost');
      }
      if (!knownOrHuman(from) || !knownOrHuman(to)) bad('$what member');
      return PendingMention(from: from, to: to, text: text, cost: cost);
    }

    final pending = parsePending(json['pending'], 'pending');

    final hopsUsed = json['hopsUsed'];
    if (hopsUsed is! int || hopsUsed < 0 || hopsUsed > config.maxHops) {
      bad('hopsUsed');
    }
    final visitsRaw = json['visits'];
    if (visitsRaw is! Map) bad('visits');
    final visits = <String, int>{};
    var visitSum = 0;
    for (final e in visitsRaw.entries) {
      final id = e.key;
      final count = e.value;
      if (id is! String || !_validMemberId(id) || !knownOrHuman(id)) {
        bad('visits key');
      }
      if (count is! int || count < 1 || count > config.maxRevisitsPerMember) {
        bad('visits value');
      }
      visits[id] = count;
      visitSum += count;
    }
    if (visitSum != hopsUsed) bad('visits sum != hopsUsed');

    final pairsRaw = json['recentPairs'];
    if (pairsRaw is! List) bad('recentPairs');
    final expectedPairs = hopsUsed < maxRecentPairs ? hopsUsed : maxRecentPairs;
    if (pairsRaw.length != expectedPairs) bad('recentPairs length');
    final pairs = <RelayPair>[];
    for (final raw in pairsRaw) {
      if (raw is! Map) bad('recentPairs entry');
      final from = raw['from'];
      final to = raw['to'];
      if (from is! String || !(from == humanId || _validMemberId(from))) {
        bad('recentPairs.from');
      }
      if (to is! String || !_validMemberId(to)) bad('recentPairs.to');
      if (from == to) bad('recentPairs self');
      if (!knownOrHuman(from) || !knownOrHuman(to)) bad('recentPairs member');
      pairs.add(RelayPair(from: from, to: to));
    }
    if (!config.allowReturnToPrevious) {
      for (var i = 0; i < pairs.length; i++) {
        for (var j = i + 1; j < pairs.length; j++) {
          if (pairs[j].from == pairs[i].to && pairs[j].to == pairs[i].from) {
            bad('recentPairs contains return pair');
          }
        }
      }
    }
    if (pairs.isNotEmpty && (visits[pairs.last.to] ?? 0) < 1) {
      bad('recentPairs last not visited');
    }

    final budgetSpent = json['budgetSpent'];
    final budgetGranted = json['budgetGranted'];
    if (budgetSpent is! int ||
        budgetSpent < 0 ||
        budgetSpent > maxBudgetUnits) {
      bad('budgetSpent');
    }
    if (budgetGranted is! int ||
        budgetGranted < 0 ||
        budgetGranted > maxBudgetUnits) {
      bad('budgetGranted');
    }
    if (config.roomBudgetCap == null) {
      if (budgetGranted != 0) bad('budgetGranted without cap');
    } else {
      final cap = config.roomBudgetCap! > maxBudgetUnits - budgetGranted
          ? maxBudgetUnits
          : config.roomBudgetCap! + budgetGranted;
      if (budgetSpent > cap) bad('budgetSpent over cap');
    }

    // 状态一致性。
    if (restoreCorrupt) {
      if (status != RoomRelayStatus.pausedAwaitingHuman ||
          pauseReason != RelayBlockReason.budgetCap ||
          pending != null) {
        bad('restoreCorrupt state');
      }
    } else if (status == RoomRelayStatus.pausedAwaitingHuman) {
      if (pauseReason == null) bad('paused without reason');
      if (pending == null && pauseReason != RelayBlockReason.budgetCap) {
        bad('paused without pending');
      }
      if (pauseReason == RelayBlockReason.budgetCap &&
          config.roomBudgetCap == null) {
        bad('budget pause without cap');
      }
      if (pauseReason == RelayBlockReason.budgetCap && pending != null) {
        final cap = config.roomBudgetCap! > maxBudgetUnits - budgetGranted
            ? maxBudgetUnits
            : config.roomBudgetCap! + budgetGranted;
        if (pending.cost <= cap - budgetSpent) {
          bad('budget pause but pending affordable');
        }
      }
    } else {
      if (pauseReason != null || pending != null) {
        bad('non-paused with pauseReason/pending');
      }
    }

    Map<String, RelayOutcome> parseSeen(Object? raw, String what) {
      if (raw is! List || raw.length > maxRememberedRequestIds) bad(what);
      final seen = <String, RelayOutcome>{};
      for (final entry in raw) {
        if (entry is! Map) bad('$what entry');
        final id = entry['id'];
        if (id is! String || !_validRequestId(id)) bad('$what id');
        if (seen.containsKey(id)) bad('$what duplicate id');
        final o = entry['outcome'];
        if (o is! Map) bad('$what outcome');
        final kind = RelayOutcomeKind.values.asNameMap()[o['kind']];
        if (kind == null) bad('$what outcome.kind');
        final reasonRaw = o['reason'];
        final reason = reasonRaw == null
            ? null
            : RelayBlockReason.values.asNameMap()[reasonRaw];
        if (reasonRaw != null && reason == null) bad('$what outcome.reason');
        final needsReason =
            kind == RelayOutcomeKind.paused ||
            kind == RelayOutcomeKind.rejected;
        if (needsReason != (reason != null)) bad('$what outcome reason/kind');
        String? parseParty(Object? v, String field) {
          if (v == null) return null;
          if (v is! String || !(v == humanId || _validMemberId(v))) {
            bad('$what outcome.$field');
          }
          return v;
        }

        seen[id] = RelayOutcome(
          kind,
          reason: reason,
          from: parseParty(o['from'], 'from'),
          to: parseParty(o['to'], 'to'),
          droppedPending: parsePending(
            o['droppedPending'],
            '$what outcome.droppedPending',
          ),
        );
      }
      return seen;
    }

    return RoomRelay._restored(
      config: config,
      members: members == null ? null : Set.unmodifiable(members),
      status: status,
      pauseReason: pauseReason,
      pending: pending,
      hopsUsed: hopsUsed,
      visits: visits,
      recentPairs: pairs,
      budgetSpent: budgetSpent,
      budgetGranted: budgetGranted,
      seenSubmitIds: parseSeen(json['seenSubmitIds'], 'seenSubmitIds'),
      seenContinueKeys: parseSeen(json['seenContinueKeys'], 'seenContinueKeys'),
      restoreCorrupt: restoreCorrupt,
    );
  }
}
