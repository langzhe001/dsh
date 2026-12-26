// 抗封控策略(大王令重点项,对照原项目 account-session/proxy_bridge/
// group_orchestrator 逻辑借方法不抄代码):
// - 每账号隔离 profile/代理/时区/UA,同 IP 多账号关联风险明示
// - 额度 85% 警告、100% 停号;未知按 50% 估算并明示
// - 429/验证码/风控命中:冷却 120s 停号,且冷却期间禁止轮换到
//   其他账号续打(同出口换号撞风控正是封号形态,A-81)
// - 单账号并发 1(忙碌截止)、请求最小间隔带抖动、粘性选号
// - 未确认封号风险/未认证的账号不得进入自动化
import 'dart:convert';
import 'dart:math';

import 'package:shared_preferences/shared_preferences.dart';

import '../gate/account_channel_gate.dart';
import 'account_store.dart';

enum AccountHealth { ok, warnQuota, exhausted, cooling, busy, unauthenticated, needsAuth, unacknowledged, disabled, quotaUnknown, quarantined }

class AccountReservation {
  const AccountReservation(this.accountId, this.token, this.expiresMs);
  final String accountId;
  final String token;
  final int expiresMs;
}

abstract final class AntiBanPolicy {
  static const quotaWarnPercent = 85;
  static const quotaStopPercent = 100;
  static const unknownQuotaAssumedPercent = 50;
  static const riskCooldownMs = 120 * 1000;
  static const minRequestIntervalMs = 1500;
  static const maxJitterMs = 1500;
  static const maxConcurrentPerAccount = 1;
  static final _reservations = <String, AccountReservation>{};

  /// 停号落盘失败的渠道级内存隔离:落盘成功前整渠道停选,
  /// 防换号续打;落盘成功后移除由持久状态接管。
  static final _quarantinedChannels = <AccountChannel, Set<String>>{};
  static final _activeQuarantineTokens = <String>{};
  static const _quarantineKey = 'account_agents.quarantine.v1';
  static bool isQuarantined(AccountChannel c) => (_quarantinedChannels[c]?.isNotEmpty ?? false);
  static bool _quarantineLoaded = false;
  static bool _transientQuarantine = false;

  static String _newToken() {
    final r = Random.secure();
    return List.generate(16, (_) => r.nextInt(256).toRadixString(16).padLeft(2, '0')).join();
  }

  static Future<void> _persistQuarantine() async {
    final prefs = await SharedPreferences.getInstance();
    final encoded = jsonEncode({for (final e in _quarantinedChannels.entries) e.key.name: e.value.toList()});
    if (!await prefs.setString(_quarantineKey, encoded) || prefs.getString(_quarantineKey) != encoded) {
      throw StateError('QUARANTINE_PERSIST_FAILED');
    }
  }

  /// 隔离令牌持久:停号落盘失败的隔离跨重启保留;令牌所有权,
  /// 并发他路/unknown 错误不得误清他人隔离。落盘成功后持令牌清。
  // 隔离操作串行链:并发 quarantine/clear/load 不得竞态覆盖
  // 持久记录(后写者抹掉先行隔离=换号续打窗口)。
  static Future<void> _quarantineChain = Future.value();
  static Future<T> _serializedQuarantine<T>(Future<T> Function() op) {
    final run = _quarantineChain.then((_) => op());
    _quarantineChain = run.then((_) {}, onError: (_) {});
    return run;
  }

  static Future<String> quarantineChannel(AccountChannel c) => _serializedQuarantine(() async {
    await _loadQuarantineLocked(); // 先恢复磁盘隔离,未加载先写不得抹他渠道
    final token = _newToken();
    _activeQuarantineTokens.add(token);
    (_quarantinedChannels[c] ??= {}).add(token);
    try { await _persistQuarantine(); } catch (_) { _activeQuarantineTokens.remove(token); rethrow; }
    return token;
  });

  /// 逐令牌隔离:落盘失败也返回令牌(内存隔离保留),调用方停号
  /// 落盘成功后只清自己令牌,不误清并发他人/无主/损坏令牌。
  static Future<String> quarantineChannelToken(AccountChannel c) => _serializedQuarantine(() async {
    final token = _newToken();
    _activeQuarantineTokens.add(token); // 在飞登记:人工恢复不得清
    (_quarantinedChannels[c] ??= {}).add(token);
    try {
      await _loadQuarantineLocked();
      (_quarantinedChannels[c] ??= {}).add(token);
      await _persistQuarantine();
    } catch (_) {
      (_quarantinedChannels[c] ??= {}).add(token); // 内存隔离保留 fail-closed
    }
    return token;
  });

  static void deactivateQuarantineToken(String token) => _activeQuarantineTokens.remove(token);
  static Future<void> clearQuarantine(AccountChannel c, String token) => _serializedQuarantine(() async {
    await _loadQuarantineLocked();
    _activeQuarantineTokens.remove(token);
    if (!(_quarantinedChannels[c]?.remove(token) ?? false)) return;
    if (_quarantinedChannels[c]!.isEmpty) _quarantinedChannels.remove(c);
    try {
      await _persistQuarantine();
    } catch (_) {
      // 落盘失败恢复内存隔离:磁盘仍隔离时内存不得先放行。
      (_quarantinedChannels[c] ??= {}).add(token);
      _activeQuarantineTokens.add(token);
      rethrow;
    }
  });

  /// 停号落盘成功后清本渠道全部隔离令牌(恢复令牌对账:
  /// 停号已落盘的隔离使命完成,不得永久砖渠道)。
  static Future<void> clearQuarantineChannel(AccountChannel c) => _serializedQuarantine(() async {
    await _loadQuarantineLocked();
    // 逐令牌:只清非在飞孤儿/损坏令牌,在飞停号令牌保留。
    final all = _quarantinedChannels[c];
    if (all == null) return;
    final removed = all.where((t) => !_activeQuarantineTokens.contains(t)).toSet();
    if (removed.isEmpty) return;
    all.removeAll(removed);
    if (all.isEmpty) _quarantinedChannels.remove(c);
    try {
      await _persistQuarantine();
    } catch (_) {
      (_quarantinedChannels[c] ??= {}).addAll(removed);
      rethrow;
    }
  });

  /// 启动/列表时恢复持久隔离(合并内存,不覆盖在飞令牌)。
  /// 损坏/畸形记录 fail-closed:全渠道隔离并把恢复态持久化,
  /// 重启后仍隔离,不因记录损坏静默放行。
  static Future<void> loadQuarantine() => _serializedQuarantine(_loadQuarantineLocked);

  static Future<void> _loadQuarantineLocked() async {
    if (_quarantineLoaded) return;
    final SharedPreferences prefs;
    try {
      prefs = await SharedPreferences.getInstance();
    } catch (_) {
      // 瞬时读失败 fail-closed 全渠道隔离且不置 loaded;成功恢复后清瞬时标记,不永久砖。
      _transientQuarantine = true;
      for (final c in AccountChannel.values) {
        (_quarantinedChannels[c] ??= {}).add('transient-quarantine-record');
      }
      rethrow;
    }
    String? raw;
    try { raw = prefs.getString(_quarantineKey); } catch (_) { raw = ''; }
    if (raw == null) {
      if (_transientQuarantine) {
        _transientQuarantine = false;
        for (final c in AccountChannel.values) {
          _quarantinedChannels[c]?.remove('transient-quarantine-record');
          if (_quarantinedChannels[c]?.isEmpty ?? false) _quarantinedChannels.remove(c);
        }
      }
      _quarantineLoaded = true; return;
    }
    if (raw.isEmpty) { for (final c in AccountChannel.values) { (_quarantinedChannels[c] ??= {}).add('corrupt-quarantine-record'); } await _persistQuarantine(); _quarantineLoaded = true; return; }
    var corrupt = false;
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! Map) {
        corrupt = true;
      } else {
        for (final e in decoded.entries) {
          final channel = AccountChannel.values.where((c) => c.name == e.key).firstOrNull;
          if (channel == null || e.value is! List) {
            corrupt = true;
            continue;
          }
          final tokens = (e.value as List).whereType<String>().where((t) => t.isNotEmpty).toList();
          if (tokens.length != (e.value as List).length || tokens.isEmpty) corrupt = true;
          (_quarantinedChannels[channel] ??= {}).addAll(tokens);
        }
      }
    } catch (_) {
      corrupt = true;
    }
    if (corrupt) {
      for (final c in AccountChannel.values) {
        (_quarantinedChannels[c] ??= {}).add('corrupt-quarantine-record');
      }
      // 恢复态落盘:损坏原文被合法隔离记录替换,跨重启仍隔离。
      await _persistQuarantine();
    }
    if (_transientQuarantine && !corrupt) {
      _transientQuarantine = false;
      for (final c in AccountChannel.values) {
        _quarantinedChannels[c]?.remove('transient-quarantine-record');
        if (_quarantinedChannels[c]?.isEmpty ?? false) _quarantinedChannels.remove(c);
      }
      await _persistQuarantine();
    }
    _quarantineLoaded = true;
  }

  /// 人工确认恢复:整渠道隔离清除(孤儿/损坏令牌出口)。
  static Future<void> recoverQuarantine(AccountChannel c) => clearQuarantineChannel(c);

  static final _inFlightTokens = <String>{};
  static void beginInFlight(String token) => _inFlightTokens.add(token);
  static void endInFlight(String token) => _inFlightTokens.remove(token);
  static void _pruneReservations(int nowMs) {
    // 在飞令牌不随 TTL 过期:慢流 >11min 不得双发同号。
    _reservations.removeWhere((_, r) => r.expiresMs <= nowMs && !_inFlightTokens.contains(r.token));
    _claimedTokens.removeWhere((t, exp) => exp <= nowMs && !_inFlightTokens.contains(t) &&
        !_reservations.values.any((r) => r.token == t));
  }

  static bool isReserved(String accountId, int nowMs) {
    _pruneReservations(nowMs);
    return _reservations.containsKey(accountId);
  }

  /// 并发预留:同步原子占号,同账号第二路 pick 必落空/另选。
  static AccountReservation? reserve(AccountRecord a, int nowMs, {int ttlMs = 660000}) {
    _pruneReservations(nowMs);
    if (_reservations.containsKey(a.id) || _quotaBusy.contains(a.id) || !usable(a, nowMs)) return null;
    final r0 = Random.secure();
    final token = List.generate(16, (_) => r0.nextInt(256).toRadixString(16).padLeft(2, '0')).join();
    final r = AccountReservation(a.id, token, nowMs + ttlMs);
    _reservations[a.id] = r;
    return r;
  }

  static bool ownsReservation(String accountId, String token, int nowMs) {
    _pruneReservations(nowMs);
    return _reservations[accountId]?.token == token;
  }

  static final _claimedTokens = <String, int>{};
  static bool isClaimed(String token) => _claimedTokens.containsKey(token);
  static final _quotaBusy = <String>{};
  static final _quotaBusyChannels = <AccountChannel, String>{};
  /// 额度抓取锁:先 prune 过期预留(过期占号不永久堵抓取),
  /// 同账号并发拒;带渠道时同渠道异账号也拒(渠道级锁防并发撞风控)。
  static bool beginQuotaFetch(String id, {AccountChannel? channel, int? nowMs}) {
    _pruneReservations(nowMs ?? DateTime.now().millisecondsSinceEpoch);
    if (_reservations.containsKey(id) || _quotaBusy.contains(id)) return false;
    if (channel != null && _quotaBusyChannels.containsKey(channel)) return false;
    _quotaBusy.add(id);
    if (channel != null) _quotaBusyChannels[channel] = id;
    return true;
  }
  static void endQuotaFetch(String id) {
    _quotaBusy.remove(id);
    _quotaBusyChannels.removeWhere((_, v) => v == id);
  }
  static bool isQuotaBusy(String id) => _quotaBusy.contains(id);
  static final _consumedTokens = <String>{};
  static bool consumeClaimed(String token) {
    if (!_claimedTokens.containsKey(token) || _consumedTokens.contains(token)) return false;
    _consumedTokens.add(token); // 墓碑保留到 release,防二次 adopt
    return true;
  }
  static bool isConsumedClaimed(String token) => _consumedTokens.contains(token);
  static bool validQuotaSource(AccountRecord a) {
    if (a.quotaUsedPercent == null) return a.quotaSource == null;
    return switch (a.channel) {
      AccountChannel.cue || AccountChannel.xiaodou => a.quotaSource == 'fetched',
      AccountChannel.muse || AccountChannel.hark || AccountChannel.instinct || AccountChannel.grok || AccountChannel.custom => a.quotaSource == 'manual',
      _ => false,
    };
  }
  static bool releaseReservation(String token) {
    _claimedTokens.remove(token);
    _consumedTokens.remove(token);
    _inFlightTokens.remove(token);
    final id = _reservations.entries.where((e) => e.value.token == token).firstOrNull?.key;
    if (id == null) return false;
    _reservations.remove(id);
    return true;
  }

  static AccountHealth health(AccountRecord a, int nowMs) {
    if (isQuarantined(a.channel)) return AccountHealth.quarantined;
    if (a.needsAuth) return AccountHealth.needsAuth;
    if (!a.enabled) return AccountHealth.disabled;
    if (a.riskAcknowledgedMs == 0) return AccountHealth.unacknowledged;
    if (a.cooldownUntilMs > nowMs) return AccountHealth.cooling;
    if (!a.authenticated) return AccountHealth.unauthenticated;
    // 额度未知 fail-closed:中央层一律不可用,不按 50% 估放行;
    // 过期额度(>24h)按未知。须抓取/人工确认后才可发送。
    // 额度判定先于 busy:忙碌不得掩盖未知/耗尽(收养豁免只豁免忙)。
    if (a.quotaUsedPercent == null || a.quotaStale(nowMs) || !validQuotaSource(a)) {
      return AccountHealth.quotaUnknown;
    }
    final quota = a.quotaUsedPercent!.clamp(0, 100);
    if (quota >= quotaStopPercent) return AccountHealth.exhausted;
    if (a.busyUntilMs > nowMs) return AccountHealth.busy;
    if (quota >= quotaWarnPercent) return AccountHealth.warnQuota;
    return AccountHealth.ok;
  }

  static int _jitterMs(AccountRecord a) => a.lastUsedMs == 0 ? 0 : (a.id.hashCode ^ a.lastUsedMs) % maxJitterMs;
  static bool intervalOk(AccountRecord a, int nowMs) =>
      a.lastUsedMs == 0 || (nowMs >= a.lastUsedMs && nowMs >= a.lastUsedMs + minRequestIntervalMs + _jitterMs(a));

  static bool usable(AccountRecord a, int nowMs) {
    final h = health(a, nowMs);
    return h == AccountHealth.ok || h == AccountHealth.warnQuota;
  }

  /// 额度分档(原 evaluate_account_quota):<85 tier0,85-99 tier1,
  /// 未知 tier3(按 50% 估),>=100 depleted 不可选。
  static int quotaTier(AccountRecord a, [int? nowMs]) {
    if (nowMs != null && a.quotaStale(nowMs)) return 3;
    final q = a.quotaUsedPercent?.clamp(0, 100);
    if (q == null) return 3;
    if (q >= quotaStopPercent) return 4;
    return q >= quotaWarnPercent ? 1 : 0;
  }

  static int effectiveUsedPercent(AccountRecord a, [int? nowMs]) =>
      (nowMs != null && a.quotaStale(nowMs) ? unknownQuotaAssumedPercent : (a.quotaUsedPercent ?? unknownQuotaAssumedPercent))
          .clamp(0, 100);

  /// 粘性可用:原 sticky_ok = 已用 <85(未知不粘)。
  static bool stickyOk(AccountRecord a, [int? nowMs]) =>
      a.quotaUsedPercent != null &&
      !(nowMs != null && a.quotaStale(nowMs)) &&
      a.quotaUsedPercent!.clamp(0, 100) < quotaWarnPercent;

  /// 选号(原 select_auto_channel_account):渠道门关整轮停选;
  /// 同渠道任一启用账号冷却中整轮停选不轮换续打;粘性账号
  /// 可用且 <85 直接复用,粘性不可用(冷却/忙/未认证/NeedsAuth)
  /// 停选不静默换号,仅额度 >=85 时落入五元排序另选。
  /// 五元排序:(in_cooldown,is_busy,quota_tier,effective_used_pct,
  /// last_assigned) 升序。eligibleIds 非空时只选其中账号
  /// (执行器就绪等上层资格),冷却停轮仍看同渠道全部启用账号。
  static AccountRecord? pick(
    List<AccountRecord> accounts,
    int nowMs, {
    required AccountChannel channel,
    String? stickyId,
    Set<String>? eligibleIds,
    Set<String> excludedIds = const {},
  }) {
    if (!AccountChannelGate.allows(channel)) return null;
    _pruneReservations(nowMs);
    final channelAccounts = [
      for (final a in accounts)
        if (a.channel == channel) a,
    ];
    // 冲突组也停轮:任一同渠道记录冷却/NeedsAuth 整轮停选,
    // 不得靠重复冲突藏起封号账号绕停轮。
    if (isQuarantined(channel)) return null;
    // 停轮语义:needsAuth 落盘即禁用,不得再要求 enabled 才停轮
    // (否则停号成功之时正是停轮失效之时,换号续打)。
    if (channelAccounts.any((a) => a.cooldownUntilMs > nowMs || a.needsAuth)) return null;
    // 去重:同 id 或同 profile 冲突整组排除,完全相同只留一份。
    final byId = <String, List<AccountRecord>>{};
    for (final a in channelAccounts) {
      byId.putIfAbsent(a.id, () => []).add(a);
    }
    final pool = <AccountRecord>[];
    for (final group in byId.values) {
      final first = group.first;
      if (group.every(
        (a) => a.toJson().toString() == first.toJson().toString() && a.proxyConfigured == first.proxyConfigured,
      )) {
        pool.add(first);
      }
    }
    final profileCounts = <String, int>{};
    for (final a in accounts) {
      profileCounts[a.profileId] = (profileCounts[a.profileId] ?? 0) + 1;
    }
    pool.removeWhere((a) => (profileCounts[a.profileId] ?? 0) > 1);
    bool eligible(AccountRecord a) =>
        (eligibleIds == null || eligibleIds.contains(a.id)) &&
        !excludedIds.contains(a.id) &&
        !_reservations.containsKey(a.id) &&
        !_quotaBusy.contains(a.id);
    if (stickyId != null) {
      for (final a in pool) {
        if (a.id != stickyId) continue;
        // 粘性耗尽/警告(>=85 含 100)落入排序另选;冷却/忙/未认证/
        // NeedsAuth/禁用停选不静默换号。
        if (usable(a, nowMs) && eligible(a) && stickyOk(a, nowMs) && intervalOk(a, nowMs)) {
          return a;
        }
        if (usable(a, nowMs) && eligible(a) && stickyOk(a, nowMs) && !intervalOk(a, nowMs)) return null;
        if (health(a, nowMs) == AccountHealth.exhausted) break;
        if (_reservations.containsKey(a.id)) return null;
        if (excludedIds.contains(a.id)) break;
        if (!usable(a, nowMs) || !eligible(a)) return null;
        break;
      }
    }
    final candidates = [
      for (final a in pool)
        if (usable(a, nowMs) && eligible(a) && intervalOk(a, nowMs)) a,
    ];
    if (candidates.isEmpty) return null;
    int cmp(AccountRecord x, AccountRecord y) {
      final keys = <int Function(AccountRecord)>[
        (a) => a.cooldownUntilMs > nowMs ? 1 : 0,
        (a) => a.busyUntilMs > nowMs ? 1 : 0,
        (a) => quotaTier(a, nowMs),
        (a) => effectiveUsedPercent(a, nowMs),
        (a) => a.lastUsedMs,
      ];
      for (final k in keys) {
        final d = k(x).compareTo(k(y));
        if (d != 0) return d;
      }
      return x.id.compareTo(y.id);
    }

    candidates.sort(cmp);
    return candidates.first;
  }

  /// pick+预留一步完成(同步,无并发窗口);预留失败整轮落空不换号撞。
  static (AccountRecord, AccountReservation)? pickAndReserve(
    List<AccountRecord> accounts,
    int nowMs, {
    required AccountChannel channel,
    String? stickyId,
    Set<String>? eligibleIds,
    Set<String> excludedIds = const {},
    bool claim = true,
  }) {
    final picked = pick(
      accounts,
      nowMs,
      channel: channel,
      stickyId: stickyId,
      eligibleIds: eligibleIds,
      excludedIds: excludedIds,
    );
    if (picked == null) return null;
    final reservation = reserve(picked, nowMs);
    if (reservation != null && claim) _claimedTokens[reservation.token] = reservation.expiresMs;
    return reservation == null ? null : (picked, reservation);
  }

  /// 复用编排器已预留占号:核实 token 归属/账号/渠道后直接用,
  /// 渠道层不得再 pickAndReserve 二次占号自撞忙碌。释放归派发方。
  static (AccountRecord, AccountReservation)? adoptReservation(
    List<AccountRecord> accounts,
    AccountReservation reservation,
    int nowMs, {
    required AccountChannel channel,
    required String accountId,
  }) {
    if (reservation.accountId != accountId || !ownsReservation(accountId, reservation.token, nowMs)) {
      return null;
    }
    if (_claimedTokens.containsKey(reservation.token) || _consumedTokens.contains(reservation.token)) return null; // 二次收养拒绝,防双发
    // 预留后复查停轮:同渠道任一冷却/NeedsAuth/隔离即拒绝,
    // 本号健康非 ok/warnQuota(busy 为本轮占号豁免)拒绝。
    // 收养回退全查:门/custom origin/停轮/冲突/verified 精确 cookie/
    // 代理/间隔,不得比 pickAndReserve 宽松(收养不是绕守卫的后门)。
    if (!AccountChannelGate.allows(channel)) return null;
    if (isQuarantined(channel)) return null;
    if (accounts.any((a) => a.channel == channel && (a.cooldownUntilMs > nowMs || a.needsAuth))) {
      return null;
    }
    final matches = [for (final a in accounts) if (a.id == accountId && a.channel == channel) a];
    if (matches.length != 1) return null;
    final a = matches.single;
    if (accounts.any((x) => x.id != a.id && x.profileId == a.profileId)) return null;
    if (channel == AccountChannel.custom && !AccountChannelGate.allowsCustomOrigin(a.customSiteOrigin)) return null;
    if (a.authSource != AuthSource.verified || !a.authCookieExact || a.hasProxy || !validQuotaSource(a) || isQuotaBusy(a.id)) return null;
    if (a.channel == AccountChannel.muse && (a.quotaUsedPercent ?? 100) >= quotaWarnPercent) return null;
    final h = health(a, nowMs);
    if (h != AccountHealth.ok && h != AccountHealth.warnQuota) return null; // busy 不豁免,与 sender 一致
    if (!intervalOk(a, nowMs)) return null;
    _claimedTokens[reservation.token] = reservation.expiresMs; // 全查通过最后才占 claimed
    return (a, reservation);
  }

  /// 风控命中后的冷却截止;命中即停号,不自动重试。
  static int cooldownAfterRiskHit(int nowMs) => nowMs + riskCooldownMs;

  /// 风控命中落到记录:冷却+清忙碌,调用方必须持久化后才算停号。
  static AccountRecord applyRiskHit(AccountRecord a, int nowMs) =>
      a.copyWith(cooldownUntilMs: cooldownAfterRiskHit(nowMs), busyUntilMs: 0);

  /// 封号/账号被禁:禁用+NeedsAuth+清认证,须人工重新登录确认,
  /// 不得自动换号续打。调用方必须持久化。
  static AccountRecord applyNeedsAuth(AccountRecord a, int nowMs) => a.copyWith(
    enabled: false,
    authenticated: false,
    needsAuth: true,
    busyUntilMs: 0,
    cooldownUntilMs: cooldownAfterRiskHit(nowMs),
  );

  /// needsAuth 恢复形态:人工登录确认后清标记,仍停用待手动启用。
  static AccountRecord applyAuthRecovered(AccountRecord a) =>
      a.copyWith(enabled: false, authenticated: true, needsAuth: false, busyUntilMs: 0, cooldownUntilMs: 0);

  static AccountRecord applyBanned(AccountRecord a, int nowMs) => a.copyWith(
    enabled: false,
    authenticated: false,
    needsAuth: true,
    busyUntilMs: 0,
    cooldownUntilMs: cooldownAfterRiskHit(nowMs),
  );

  /// 下一请求最早时刻:最小间隔+抖动,避免固定节奏。
  static int nextRequestEarliestMs(int lastRequestMs, {Random? random}) =>
      lastRequestMs + minRequestIntervalMs + (random ?? Random()).nextInt(maxJitterMs);

  /// 同出口风险:多账号未设独立代理时同 IP 关联,启用页须明示。
  /// 只看 hasProxy 布尔,不读代理真值。
  static bool sharedEgressRisk(List<AccountRecord> accounts) =>
      accounts.where((a) => a.enabled && !a.proxyConfigured).length > 1;
}
