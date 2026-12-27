// 期3 Slice B:额度分档路由(统一计划 §6.4,纯 Dart,无 Flutter/IO 依赖)。
//
// 口径:本模块只认「剩余百分比」。现仓落盘为已用百分比
// (quotaUsedPercent,85 警告/100 停,见 anti_ban_policy),调用方经
// QuotaCandidate.fromUsedPercent 在边界换算 remaining=100-used;
// 额度未知/过期/source 不符一律传 null,绝不臆造百分比
// (不沿用旧 effectiveUsedPercent 的未知按 50% 估)。
//
// 分档(剩余%):>15 ample(已用<85),1..15 low(已用 85..99),
// 0 exhausted(已用>=100,排除),null unknown(默认排除;
// allowUnknownLast 时排最后且结果显式带 quotaUnknown 标记)。
//
// 路由规则:
// - 只接受同 provider 账号池(跨 provider 转移归大脑式有序列表,
//   不在本模块);混 provider/重复 id/越界百分比直接抛错,不静默修正。
// - 粘性优先:粘性账号可用且 ample 时直接复用,不因他人剩余更高
//   而换号;粘性跌入 low(阈值穿越)才落入分档排序另选,结果带
//   stickyThresholdCrossed 标记;粘性被冷却/忙/耗尽/未知排除时
//   结果带 stickyExclusionReasons,换号不静默。
// - 冷却中/忙碌中账号逐个排除(理由入 excluded),其余照常路由。
// - auth 失效(NeedsAuth)不换号掩盖:池内任一账号 authFailed
//   即整轮停选,outcome=authFailureNoSwitch,须人工重新登录。
// - 失败替代:非 auth 失败给失败号 120s 冷却且只换一个替代,
//   第二次失败 outcome=replacementLimitReached 停选,不连环换号。
// - 排序确定性:(档位,剩余%降序,lastAssignedMs 升序,id 升序),
//   与输入顺序无关;未知不参与剩余%比较(无臆造值)。

/// 额度档位,按剩余百分比划分。
enum QuotaTier {
  /// 剩余 >15%(已用 <85%):正常档,粘性可保持。
  ample,

  /// 剩余 1..15%(已用 85..99%):低档,可用但排后,粘性让位。
  low,

  /// 剩余 0%(已用 >=100%):耗尽,排除。
  exhausted,

  /// 剩余未知(null/过期):不臆造,默认排除或显式排最后。
  unknown,
}

/// 候选被排除的理由;一个候选可同时命中多条,全部列出不掩盖。
enum QuotaExclusionReason {
  cooldown,
  busy,
  exhausted,
  unknownQuota,
  authFailure,
  failedThisAttempt,
}

/// 路由结果类型;凡未选号/换号都必须能从 outcome 读出原因。
enum QuotaRouteOutcome {
  /// 正常选号(已知额度)。
  selected,

  /// 选了未知额度账号(仅 allowUnknownLast),显式标记不冒充已知。
  selectedUnknownQuota,

  /// 无可用候选(全被排除或空池)。
  noEligible,

  /// auth 失效停选,不换号掩盖,须人工登录恢复。
  authFailureNoSwitch,

  /// 粘性 id 不在池内:数据不一致,停选不静默改选他人。
  stickyNotFound,

  /// 已用掉唯一一次失败替代,停选不连环换号。
  replacementLimitReached,
}

/// 失败类型:auth 与其余失败的处置截然不同,不得混同。
enum QuotaFailureKind {
  /// 认证失效/封号:停选,人工恢复,零替代。
  auth,

  /// 风控/限流等非 auth 失败:失败号冷却 120s,只换一个替代。
  riskOrTransient,
}

/// 单个候选账号的路由输入(不可变值对象,调用方从 AccountRecord 映射)。
///
/// 映射约定:remainingPercent = 100 - quotaUsedPercent;当
/// quotaUsedPercent 为 null、quotaStale(now) 或 quotaSource 不符时
/// 必须传 null(未知),不得传陈旧数字。authFailed 对应 needsAuth。
class QuotaCandidate {
  QuotaCandidate({
    required this.id,
    required this.provider,
    required this.remainingPercent,
    this.cooldownUntilMs = 0,
    this.busyUntilMs = 0,
    this.authFailed = false,
    this.lastAssignedMs = 0,
  }) {
    // id/provider 只许不透明标识形态:URL/userinfo/空白形
    // 秘密不得借候选字段进决策/排除清单外泄(phase06b)。
    final idShape = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$');
    if (!idShape.hasMatch(id)) {
      throw ArgumentError.value(id, 'id', 'QUOTA_CANDIDATE_ID_INVALID');
    }
    if (!idShape.hasMatch(provider)) {
      throw ArgumentError.value(
          provider, 'provider', 'QUOTA_CANDIDATE_PROVIDER_INVALID');
    }
    final r = remainingPercent;
    if (r != null && (r < 0 || r > 100)) {
      // 越界是口径错误,抛错而非钳制:钳制会把畸形数据冒充已知额度。
      throw ArgumentError.value(r, 'remainingPercent', 'QUOTA_REMAINING_OUT_OF_RANGE');
    }
    if (cooldownUntilMs < 0 || busyUntilMs < 0 || lastAssignedMs < 0) {
      throw ArgumentError('QUOTA_CANDIDATE_NEGATIVE_TIMESTAMP');
    }
  }

  /// 从现仓已用百分比换算;quotaFresh=false(过期/source 不符)
  /// 或 usedPercent=null 时剩余为未知 null,不供陈旧数。
  factory QuotaCandidate.fromUsedPercent({
    required String id,
    required String provider,
    required int? usedPercent,
    bool quotaFresh = true,
    int cooldownUntilMs = 0,
    int busyUntilMs = 0,
    bool authFailed = false,
    int lastAssignedMs = 0,
  }) {
    if (usedPercent != null && (usedPercent < 0 || usedPercent > 100)) {
      throw ArgumentError.value(usedPercent, 'usedPercent', 'QUOTA_USED_OUT_OF_RANGE');
    }
    return QuotaCandidate(
      id: id,
      provider: provider,
      remainingPercent: (usedPercent == null || !quotaFresh) ? null : 100 - usedPercent,
      cooldownUntilMs: cooldownUntilMs,
      busyUntilMs: busyUntilMs,
      authFailed: authFailed,
      lastAssignedMs: lastAssignedMs,
    );
  }

  final String id;
  final String provider;

  /// 剩余百分比 0..100;null=未知,永不臆造。
  final int? remainingPercent;
  final int cooldownUntilMs;
  final int busyUntilMs;

  /// NeedsAuth/auth 失效:整轮停选,不换号掩盖。
  final bool authFailed;

  /// 最近一次分配时刻;排序键之一(越久未用越优先)。
  final int lastAssignedMs;

  QuotaTier get tier => QuotaTiers.tierForRemaining(remainingPercent);
}

/// 被排除候选及其全部理由。
class QuotaExclusion {
  const QuotaExclusion(this.id, this.reasons);
  final String id;
  final List<QuotaExclusionReason> reasons;
}

/// 路由决策:选谁、为何、谁被排除、是否换了号,全部显式。
class QuotaRouteDecision {
  const QuotaRouteDecision({
    required this.outcome,
    this.selectedId,
    this.selectedTier,
    this.selectedRemainingPercent,
    this.rankedIds = const [],
    this.excluded = const [],
    this.authFailedIds = const [],
    this.stickyKept = false,
    this.stickyThresholdCrossed = false,
    this.stickyExclusionReasons = const [],
    this.failedAccountCooldownUntilMs,
    this.requiresManualAuth = false,
  });

  final QuotaRouteOutcome outcome;

  /// 选中的账号;停选/无可用时为 null。
  final String? selectedId;
  final QuotaTier? selectedTier;

  /// 选中账号的剩余%;未知额度选中时为 null,不臆造。
  final int? selectedRemainingPercent;

  /// 可用候选的确定性排序(id 列表),首位即非粘性时的选中者。
  final List<String> rankedIds;

  /// 被排除候选(按 id 升序)及理由。
  final List<QuotaExclusion> excluded;

  /// 池内 auth 失效账号(按 id 升序);非空时必停选。
  final List<String> authFailedIds;

  /// 是否因粘性复用了原账号(而非排序胜出)。
  final bool stickyKept;

  /// 粘性账号跌入低档/耗尽导致让位排序(换号原因显式)。
  final bool stickyThresholdCrossed;

  /// 粘性账号被排除的理由(冷却/忙/耗尽/未知);非空即换号已明示。
  final List<QuotaExclusionReason> stickyExclusionReasons;

  /// 失败替代路径下,失败账号应落盘的冷却截止时刻(失败时刻+120s)。
  final int? failedAccountCooldownUntilMs;

  /// auth 失效须人工重新登录,路由层无权自动恢复或换号。
  final bool requiresManualAuth;

  bool get quotaUnknown => outcome == QuotaRouteOutcome.selectedUnknownQuota;
  bool get hasSelection => selectedId != null;
}

abstract final class QuotaTiers {
  /// 低档阈值:剩余 <=15%(已用 >=85%)入低档,粘性在此让位。
  static const lowRemainingThresholdPercent = 15;

  /// 非 auth 失败冷却时长(§6.4:120s,只换一个替代)。
  static const failureCooldownMs = 120 * 1000;

  /// 单次派发允许的失败替代次数上限。
  static const maxReplacements = 1;

  static QuotaTier tierForRemaining(int? remainingPercent) {
    if (remainingPercent == null) return QuotaTier.unknown;
    if (remainingPercent < 0 || remainingPercent > 100) {
      throw ArgumentError.value(
        remainingPercent,
        'remainingPercent',
        'QUOTA_REMAINING_OUT_OF_RANGE',
      );
    }
    if (remainingPercent == 0) return QuotaTier.exhausted;
    return remainingPercent <= lowRemainingThresholdPercent
        ? QuotaTier.low
        : QuotaTier.ample;
  }

  static int _tierRank(QuotaTier t) => switch (t) {
    QuotaTier.ample => 0,
    QuotaTier.low => 1,
    QuotaTier.unknown => 2,
    QuotaTier.exhausted => 3,
  };

  static void _validatePool(List<QuotaCandidate> pool, int nowMs) {
    if (nowMs < 0) throw ArgumentError.value(nowMs, 'nowMs', 'QUOTA_NEGATIVE_NOW');
    final ids = <String>{};
    String? provider;
    for (final c in pool) {
      if (!ids.add(c.id)) {
        throw ArgumentError.value(c.id, 'pool', 'QUOTA_DUPLICATE_CANDIDATE_ID');
      }
      provider ??= c.provider;
      if (c.provider != provider) {
        throw ArgumentError('QUOTA_MIXED_PROVIDER_POOL');
      }
    }
  }

  static List<QuotaExclusionReason> _reasons(
    QuotaCandidate c,
    int nowMs, {
    required bool allowUnknownLast,
    String? failedId,
  }) {
    return [
      if (c.authFailed) QuotaExclusionReason.authFailure,
      if (c.id == failedId) QuotaExclusionReason.failedThisAttempt,
      if (c.cooldownUntilMs > nowMs) QuotaExclusionReason.cooldown,
      if (c.busyUntilMs > nowMs) QuotaExclusionReason.busy,
      if (c.tier == QuotaTier.exhausted) QuotaExclusionReason.exhausted,
      if (c.tier == QuotaTier.unknown && !allowUnknownLast)
        QuotaExclusionReason.unknownQuota,
    ];
  }

  /// 确定性排序:档位 -> 剩余%降序(未知无值,不比较臆造数,
  /// 同为未知跳过此键) -> 最近分配升序 -> id 升序。
  static int _compare(QuotaCandidate x, QuotaCandidate y) {
    final tier = _tierRank(x.tier).compareTo(_tierRank(y.tier));
    if (tier != 0) return tier;
    final xr = x.remainingPercent;
    final yr = y.remainingPercent;
    if (xr != null && yr != null && xr != yr) return yr.compareTo(xr);
    if (x.lastAssignedMs != y.lastAssignedMs) {
      return x.lastAssignedMs.compareTo(y.lastAssignedMs);
    }
    return x.id.compareTo(y.id);
  }

  /// 同 provider 池内路由。stickyId 为当前粘性账号(可空)。
  /// allowUnknownLast=true 时未知额度排最后可选,结果显式标记;
  /// 默认未知排除(fail-closed,与现仓 quotaUnknown 拒发一致)。
  static QuotaRouteDecision route(
    List<QuotaCandidate> pool, {
    required int nowMs,
    String? stickyId,
    bool allowUnknownLast = false,
  }) => _route(
    pool,
    nowMs: nowMs,
    stickyId: stickyId,
    allowUnknownLast: allowUnknownLast,
  );

  /// 失败后替代路由:auth 失败零替代停选;非 auth 失败给失败号
  /// 120s 冷却(截止时刻回给调用方落盘)且只换一个替代,
  /// replacementsAlreadyUsed>=1 时停选,不连环换号。
  static QuotaRouteDecision routeReplacement(
    List<QuotaCandidate> pool, {
    required int nowMs,
    required String failedId,
    required QuotaFailureKind failureKind,
    int replacementsAlreadyUsed = 0,
    bool allowUnknownLast = false,
  }) {
    _validatePool(pool, nowMs);
    if (replacementsAlreadyUsed < 0) {
      throw ArgumentError.value(
        replacementsAlreadyUsed,
        'replacementsAlreadyUsed',
        'QUOTA_NEGATIVE_REPLACEMENTS',
      );
    }
    if (!pool.any((c) => c.id == failedId)) {
      throw ArgumentError.value(failedId, 'failedId', 'QUOTA_FAILED_ID_NOT_IN_POOL');
    }
    if (failureKind == QuotaFailureKind.auth) {
      // 失效明示:不选替代、不给冷却掩盖,人工登录恢复。
      return QuotaRouteDecision(
        outcome: QuotaRouteOutcome.authFailureNoSwitch,
        authFailedIds: [failedId],
        requiresManualAuth: true,
        excluded: [
          QuotaExclusion(failedId, const [QuotaExclusionReason.authFailure]),
        ],
      );
    }
    final cooldownUntil = nowMs + failureCooldownMs;
    if (replacementsAlreadyUsed >= maxReplacements) {
      return QuotaRouteDecision(
        outcome: QuotaRouteOutcome.replacementLimitReached,
        failedAccountCooldownUntilMs: cooldownUntil,
        excluded: [
          QuotaExclusion(failedId, const [
            QuotaExclusionReason.failedThisAttempt,
            QuotaExclusionReason.cooldown,
          ]),
        ],
      );
    }
    return _route(
      pool,
      nowMs: nowMs,
      allowUnknownLast: allowUnknownLast,
      failedId: failedId,
      failedCooldownUntilMs: cooldownUntil,
    );
  }

  static QuotaRouteDecision _route(
    List<QuotaCandidate> pool, {
    required int nowMs,
    String? stickyId,
    bool allowUnknownLast = false,
    String? failedId,
    int? failedCooldownUntilMs,
  }) {
    _validatePool(pool, nowMs);

    final authFailedIds = [
      for (final c in pool)
        if (c.authFailed) c.id,
    ]..sort();
    final reasonsById = <String, List<QuotaExclusionReason>>{
      for (final c in pool)
        c.id: _reasons(c, nowMs, allowUnknownLast: allowUnknownLast, failedId: failedId),
    };
    final excluded = [
      for (final c in [...pool]..sort((a, b) => a.id.compareTo(b.id)))
        if (reasonsById[c.id]!.isNotEmpty)
          QuotaExclusion(c.id, List.unmodifiable(reasonsById[c.id]!)),
    ];

    QuotaRouteDecision stop(
      QuotaRouteOutcome outcome, {
      bool requiresManualAuth = false,
      List<QuotaExclusionReason> stickyReasons = const [],
    }) => QuotaRouteDecision(
      outcome: outcome,
      excluded: excluded,
      authFailedIds: authFailedIds,
      stickyExclusionReasons: stickyReasons,
      failedAccountCooldownUntilMs: failedCooldownUntilMs,
      requiresManualAuth: requiresManualAuth,
    );

    // auth 失效整轮停选:换号即掩盖失效,禁止。
    if (authFailedIds.isNotEmpty) {
      return stop(QuotaRouteOutcome.authFailureNoSwitch, requiresManualAuth: true);
    }

    QuotaCandidate? sticky;
    if (stickyId != null) {
      sticky = pool.where((c) => c.id == stickyId).firstOrNull;
      if (sticky == null) return stop(QuotaRouteOutcome.stickyNotFound);
    }

    final eligible = [
      for (final c in pool)
        if (reasonsById[c.id]!.isEmpty) c,
    ]..sort(_compare);
    final rankedIds = [for (final c in eligible) c.id];

    final stickyReasons = sticky == null
        ? const <QuotaExclusionReason>[]
        : reasonsById[sticky.id]!;
    // 粘性未知(allowUnknownLast 下未被排除)让位同样须明示:
    // 旧口径只标 low/exhausted,未知粘性被换号时标记全空,
    // 调用方读不出换号原因(phase06b)。
    final stickyCrossed =
        sticky != null &&
        (sticky.tier == QuotaTier.low ||
            sticky.tier == QuotaTier.exhausted ||
            sticky.tier == QuotaTier.unknown);

    if (eligible.isEmpty) {
      return QuotaRouteDecision(
        outcome: QuotaRouteOutcome.noEligible,
        excluded: excluded,
        authFailedIds: authFailedIds,
        stickyThresholdCrossed: stickyCrossed,
        stickyExclusionReasons: stickyReasons,
        failedAccountCooldownUntilMs: failedCooldownUntilMs,
      );
    }

    // 粘性保持:可用且 ample 直接复用,排序再高也不换号。
    // 粘性 low/未知/被排除则落入排序,换号原因由标记字段明示。
    final stickyKept =
        sticky != null && stickyReasons.isEmpty && sticky.tier == QuotaTier.ample;
    final selected = stickyKept ? sticky : eligible.first;

    return QuotaRouteDecision(
      outcome: selected.tier == QuotaTier.unknown
          ? QuotaRouteOutcome.selectedUnknownQuota
          : QuotaRouteOutcome.selected,
      selectedId: selected.id,
      selectedTier: selected.tier,
      selectedRemainingPercent: selected.remainingPercent,
      rankedIds: rankedIds,
      excluded: excluded,
      authFailedIds: authFailedIds,
      stickyKept: stickyKept,
      stickyThresholdCrossed: stickyCrossed && selected.id != sticky?.id,
      stickyExclusionReasons: stickyReasons,
      failedAccountCooldownUntilMs: failedCooldownUntilMs,
    );
  }
}
