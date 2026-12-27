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
import '../proxy/proxy_binding.dart';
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
  static final _reservationChannels = <String, AccountChannel>{}; // accountId->渠道(兄占位互斥)
  static bool hasReservationForChannel(AccountChannel c) => _reservationChannels.values.contains(c);

  /// 停号落盘失败的渠道级内存隔离:落盘成功前整渠道停选,
  /// 防换号续打;落盘成功后移除由持久状态接管。
  static final _quarantinedChannels = <AccountChannel, Set<String>>{};
  static final _activeQuarantineTokens = <String>{};
  static const _quarantineKey = 'account_agents.quarantine.v1';
  static bool isQuarantined(AccountChannel c) => (_quarantinedChannels[c]?.isNotEmpty ?? false);
  static int quarantineTokenCount(AccountChannel c) => _quarantinedChannels[c]?.length ?? 0;
  static bool hasActiveQuarantine(AccountChannel c) =>
      (_quarantinedChannels[c] ?? const <String>{}).any(_activeQuarantineTokens.contains);
  static int activeQuarantineTokenCount(AccountChannel c) =>
      (_quarantinedChannels[c] ?? const <String>{}).where(_activeQuarantineTokens.contains).length;
  static bool _quarantineLoaded = false;
  static void clearQuarantineForTest() {
    _quarantinedChannels.clear();
    _activeQuarantineTokens.clear();
    _transientQuarantine = false;
  }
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
      // 不得恢复为活跃令牌:清隔离失败变活跃砖,人工恢复也清不掉。
      (_quarantinedChannels[c] ??= {}).add(token);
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

  // 发送相位持久日志(Hark 等三态渠道提交前未知隔离支撑):
  // begin(preSubmit) 落盘后才可进提交段,advance(submitting)
  // 必须在真正提交网络请求前落盘。进程死后重启 load:
  // preSubmit 残留=确定未提交,只清日志不隔离;
  // submitting/unknown 残留=可能已提交,逐令牌转本渠道隔离,
  // 人工核对后 recover,不自动重发、不清他渠道。
  static const _sendPhaseKey = 'account_agents.send_phase.v1';
  static final _sendPhases = <String, ({AccountChannel channel, String accountId, String phase})>{};
  static bool hasUnresolvedSendPhase(AccountChannel c) =>
      _sendPhases.values.any((e) => e.channel == c && e.phase != 'preSubmit');
  static bool hasSendPhaseFor(String accountId) => _sendPhases.values.any((e) => e.accountId == accountId);

  static Future<void> _persistSendPhases() async {
    final prefs = await SharedPreferences.getInstance();
    final encoded = jsonEncode({
      for (final e in _sendPhases.entries)
        e.key: {'channel': e.value.channel.name, 'accountId': e.value.accountId, 'phase': e.value.phase},
    });
    if (!await prefs.setString(_sendPhaseKey, encoded) || prefs.getString(_sendPhaseKey) != encoded) {
      throw StateError('SEND_PHASE_PERSIST_FAILED');
    }
  }

  /// 开始一轮发送相位;落盘失败抛错,调用方不得提交。
  /// 同账号已有相位(重复占位)拒绝,防双发。
  static Future<String> beginSendPhase(AccountChannel c, String accountId) =>
      _serializedQuarantine(() async {
        if (!isValidAccountId(accountId)) throw ArgumentError('SEND_PHASE_ACCOUNT_INVALID');
        await _loadQuarantineLocked();
        // await 后复查删除集:相位占位与删除并发即拒(A6)。
        if (AccountStore.isDeleting(accountId)) {
          throw StateError('SEND_PHASE_ACCOUNT_DELETING');
        }
        if (isQuarantined(c)) throw StateError('SEND_PHASE_QUARANTINED');
        if (hasSendPhaseFor(accountId) ||
            _sendPhases.values.any((e) => e.channel == c)) {
          throw StateError('SEND_PHASE_DUPLICATE'); // 同渠道兄账号相位在飞也不得双发
        }
        final token = _newToken();
        _sendPhases[token] = (channel: c, accountId: accountId, phase: 'preSubmit');
        try {
          await _persistSendPhases();
        } catch (_) {
          _sendPhases.remove(token);
          rethrow;
        }
        return token;
      });

  /// 相位推进(preSubmit->submitting->unknown),落盘成功才算数;
  /// 推进失败抛错,调用方须按未知已提交停号隔离,不得继续提交。
  static Future<void> advanceSendPhase(String token, String phase) =>
      _serializedQuarantine(() async {
        final cur = _sendPhases[token];
        if (cur == null) throw StateError('SEND_PHASE_UNKNOWN_TOKEN');
        if (!const {'preSubmit', 'submitting', 'unknown'}.contains(phase)) {
          throw ArgumentError('SEND_PHASE_INVALID');
        }
        // 相位只进不退:submitting 不得退回 preSubmit 抹未知。
        const rank = {'preSubmit': 0, 'submitting': 1, 'unknown': 2};
        if (rank[phase]! < rank[cur.phase]!) throw StateError('SEND_PHASE_REGRESS');
        _sendPhases[token] = (channel: cur.channel, accountId: cur.accountId, phase: phase);
        try {
          await _persistSendPhases();
        } catch (_) {
          _sendPhases[token] = cur;
          rethrow;
        }
      });

  /// 结束相位:definite=true(确定未提交/确定已受理且已处置)
  /// 清日志;definite=false(未知)逐令牌转本渠道隔离后清日志。
  /// 任一步落盘失败抛错且隔离/日志保留 fail-closed。
  static Future<void> endSendPhase(String token, {required bool definite}) =>
      _serializedQuarantine(() async {
        final cur = _sendPhases[token];
        if (cur == null) return;
        if (!definite) {
          (_quarantinedChannels[cur.channel] ??= {}).add(token);
          await _persistQuarantine(); // 先隔离落盘,再清日志
        }
        _sendPhases.remove(token);
        try {
          await _persistSendPhases();
        } catch (_) {
          _sendPhases[token] = cur; // 日志保留,重启再转隔离
          rethrow;
        }
      });

  /// 重启残留相位处置(仅 load 时,本进程在飞相位不误转)。
  static Future<void> _recoverSendPhasesLocked(SharedPreferences prefs) async {
    String? raw;
    try { raw = prefs.getString(_sendPhaseKey); } catch (_) { raw = ''; }
    if (raw == null || raw.isEmpty) {
      if (raw != null && raw.isEmpty) {
        // 空记录=损坏:未知渠道,全渠道隔离(与隔离损坏同口径)。
        for (final c in AccountChannel.values) {
          (_quarantinedChannels[c] ??= {}).add('corrupt-send-phase-record');
        }
        await _persistQuarantine();
      }
      return;
    }
    var corrupt = false;
    final leftover = <String, ({AccountChannel channel, String accountId, String phase})>{};
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! Map) {
        corrupt = true;
      } else {
        for (final e in decoded.entries) {
          final v = e.value;
          final channel = v is Map
              ? AccountChannel.values.where((c) => c.name == v['channel']).firstOrNull
              : null;
          if (channel == null || v is! Map || v['accountId'] is! String ||
              !isValidAccountId(v['accountId'] as String?) ||
              !const {'preSubmit', 'submitting', 'unknown'}.contains(v['phase'])) {
            corrupt = true;
            continue;
          }
          leftover['${e.key}'] = (channel: channel, accountId: v['accountId'] as String, phase: v['phase'] as String);
        }
      }
    } catch (_) {
      corrupt = true;
    }
    if (corrupt) {
      for (final c in AccountChannel.values) {
        (_quarantinedChannels[c] ??= {}).add('corrupt-send-phase-record');
      }
    }
    // submitting/unknown 逐令牌转本渠道隔离;preSubmit 确定未提交只清。
    for (final e in leftover.entries) {
      if (e.value.phase != 'preSubmit') {
        (_quarantinedChannels[e.value.channel] ??= {}).add(e.key);
      }
    }
    await _persistQuarantine(); // 隔离先落盘
    _sendPhases.clear();
    await _persistSendPhases(); // 再清日志;失败重启重转,不丢隔离
  }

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
      await _recoverSendPhasesLocked(prefs);
      _quarantineLoaded = true; return;
    }
    if (raw.isEmpty) { for (final c in AccountChannel.values) { (_quarantinedChannels[c] ??= {}).add('corrupt-quarantine-record'); } await _persistQuarantine(); await _recoverSendPhasesLocked(prefs); _quarantineLoaded = true; return; }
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
    await _recoverSendPhasesLocked(prefs);
    _quarantineLoaded = true;
  }

  /// 人工确认恢复:只清本渠道非活跃隔离令牌(孤儿/损坏),
  /// 活跃令牌(在飞 persistStop 停号落盘中)保留——人工恢复
  /// 不得在停号落盘完成前放行渠道换号续打;活跃令牌由其
  /// 持有人落盘成功后清、失败后 deactivate 成孤儿再人工清。
  /// 他渠道令牌一律不动。落盘失败回滚内存隔离并抛错,
  /// UI 不得谎报已恢复。
  static Future<void> recoverQuarantine(AccountChannel c) => _serializedQuarantine(() async {
    await _loadQuarantineLocked();
    final all = _quarantinedChannels[c];
    if (all == null) return;
    final removed = all.where((t) => !_activeQuarantineTokens.contains(t)).toSet();
    if (removed.isEmpty) return; // 只剩活跃令牌:保留,不谎报恢复
    all.removeAll(removed);
    if (all.isEmpty) _quarantinedChannels.remove(c);
    try {
      await _persistQuarantine();
    } catch (_) {
      (_quarantinedChannels[c] ??= {}).addAll(removed);
      rethrow;
    }
  });

  static final _inFlightTokens = <String>{};
  static void beginInFlight(String token) => _inFlightTokens.add(token);
  static void endInFlight(String token) => _inFlightTokens.remove(token);
  static void _pruneReservations(int nowMs) {
    // 在飞令牌不随 TTL 过期:慢流 >11min 不得双发同号。
    _reservations.removeWhere((_, r) => r.expiresMs <= nowMs && !_inFlightTokens.contains(r.token));
    _reservationChannels.removeWhere((id, _) => !_reservations.containsKey(id));
    _claimedTokens.removeWhere((t, exp) => exp <= nowMs && !_inFlightTokens.contains(t) &&
        !_reservations.values.any((r) => r.token == t));
    // consumed 墓碑随预留/claimed 一同回收,不无限累积;
    // 预留已过期时 adopt 本就因 ownsReservation 失败被拒。
    _consumedTokens.removeWhere((t) => !_claimedTokens.containsKey(t) &&
        !_inFlightTokens.contains(t) &&
        !_reservations.values.any((r) => r.token == t));
  }

  static bool isReserved(String accountId, int nowMs) {
    _pruneReservations(nowMs);
    return _reservations.containsKey(accountId);
  }

  /// 并发预留:同步原子占号,同账号第二路 pick 必落空/另选。
  static AccountReservation? reserve(AccountRecord a, int nowMs, {int ttlMs = 660000}) {
    if (!isValidAccountId(a.id) || ttlMs <= 0 || ttlMs > 3600000) return null;
    // 删除进行中一律拒占位:快照 usable 不查删除集会与删除
    // 在飞检查形成 TOCTOU,发送与 profile 删除并发(A6)。
    if (AccountStore.isDeleting(a.id)) return null;
    _pruneReservations(nowMs);
    // 兄占位互斥:同渠道任一账号额度抓取/未决发送相位在飞,
    // 本号不得再占发送位并发撞同渠道(重复投/风控形态)。
    if (_reservations.containsKey(a.id) || _quotaBusy.contains(a.id) ||
        _quotaBusyChannels.containsKey(a.channel) || hasUnresolvedSendPhase(a.channel) ||
        !usable(a, nowMs)) { return null; }
    final r0 = Random.secure();
    final token = List.generate(16, (_) => r0.nextInt(256).toRadixString(16).padLeft(2, '0')).join();
    final r = AccountReservation(a.id, token, nowMs + ttlMs);
    _reservations[a.id] = r;
    _reservationChannels[a.id] = a.channel;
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
  static final _quotaBusyTokens = <String, String>{}; // accountId->占位令牌
  static bool isQuotaBusyChannel(AccountChannel c) => _quotaBusyChannels.containsKey(c);
  static String? quotaFetchToken(String id) => _quotaBusyTokens[id];
  /// 额度抓取锁:先 prune 过期预留(过期占号不永久堵抓取),
  /// 同账号并发拒;带渠道时同渠道异账号也拒(渠道级锁防并发撞风控)。
  static bool beginQuotaFetch(String id, {AccountChannel? channel, int? nowMs}) =>
      beginQuotaFetchToken(id, channel: channel, nowMs: nowMs) != null;

  /// 额度抓取占位(令牌版):同账号/同渠道兄账号发送预留或
  /// 未决相位在飞一律拒;结束须持令牌,失败路的 end 不得
  /// 清掉先行者的占位(重复抓取/发送窗口)。
  static String? beginQuotaFetchToken(String id, {AccountChannel? channel, int? nowMs}) {
    if (!isValidAccountId(id)) return null;
    if (AccountStore.isDeleting(id)) return null; // A6 删除 TOCTOU
    _pruneReservations(nowMs ?? DateTime.now().millisecondsSinceEpoch);
    if (_reservations.containsKey(id) || _quotaBusy.contains(id)) return null;
    if (channel != null &&
        (_quotaBusyChannels.containsKey(channel) ||
            hasReservationForChannel(channel) ||
            hasUnresolvedSendPhase(channel))) {
      return null;
    }
    final token = _newToken();
    _quotaBusy.add(id);
    _quotaBusyTokens[id] = token;
    if (channel != null) _quotaBusyChannels[channel] = id;
    return token;
  }

  static void endQuotaFetchToken(String id, String token) {
    if (_quotaBusyTokens[id] != token) return; // 非持有人不得清占位
    _quotaBusyTokens.remove(id);
    _quotaBusy.remove(id);
    _quotaBusyChannels.removeWhere((_, v) => v == id);
  }

  /// 旧入口保留:仅清本账号占位;新代码须用令牌版。
  static void endQuotaFetch(String id) {
    final token = _quotaBusyTokens[id];
    if (token != null) endQuotaFetchToken(id, token);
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
    _reservationChannels.remove(id);
    return true;
  }

  static AccountHealth health(AccountRecord a, int nowMs) {
    if (isQuarantined(a.channel)) return AccountHealth.quarantined;
    if (a.needsAuth) return AccountHealth.needsAuth;
    if (!a.enabled) return AccountHealth.disabled;
    if (a.riskAcknowledgedMs <= 0) return AccountHealth.unacknowledged;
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
    // 兄占位:同渠道额度抓取/未决发送相位在飞整轮停选,
    // 不得选兄账号并发发送。
    if (_quotaBusyChannels.containsKey(channel) || hasUnresolvedSendPhase(channel)) return null;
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
    // profile 冲突按不同 id 计:同 id 完全相同副本只留一份,
    // 不因副本计数把唯一账号整组排除。
    final profileOwners = <String, Set<String>>{};
    for (final a in accounts) {
      (profileOwners[a.profileId] ??= {}).add(a.id);
    }
    pool.removeWhere((a) => (profileOwners[a.profileId]?.length ?? 0) > 1);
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
    if (AccountStore.isDeleting(accountId)) return null; // A6 删除 TOCTOU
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
    if (a.authSource != AuthSource.verified || !a.authCookieExact || a.hasProxy || !validQuotaSource(a) ||
        isQuotaBusy(a.id) || isQuotaBusyChannel(channel) || hasUnresolvedSendPhase(channel)) { return null; }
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

  /// 同出口 IP 查重告警(统一计划 §4 第三件):已绑账号之间同观测
  /// IP/同出口键/池超额(账号数>节点数必然撞节点)一律告警,
  /// 建号/绑定期与周期探测后调用,要求错开后再启用。判定单源在
  /// proxy_binding.detectDuplicateEgress,本层只做策略入口;
  /// 未绑账号的风险仍由 sharedEgressRisk 明示,两者互补不替代。
  static List<ProxyEgressWarning> sameEgressWarnings(
    List<ProxyBinding> bindings, {
    Map<String, int> poolNodeCounts = const {},
  }) =>
      detectDuplicateEgress(bindings, poolNodeCounts: poolNodeCounts);

  static bool hasSameEgressWarning(
    List<ProxyBinding> bindings, {
    Map<String, int> poolNodeCounts = const {},
  }) =>
      sameEgressWarnings(bindings, poolNodeCounts: poolNodeCounts).isNotEmpty;
}
