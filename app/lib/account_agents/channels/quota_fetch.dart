// 额度抓取接线(手写对照原版 build_cue_quota / parse_quota_summary,
// 借方法不抄代码):Cue GetAvailableCredits/GetFreeQuota,
// 小豆 subscription/quota/summary。原版 quota_percent 为剩余百分比,
// 本仓 quotaUsedPercent 为已用百分比,边界转换 used=100-remaining
// 或直接按已用口径计算,钳制 0..100。百分比一律向上取整
// (ceil):宁可高估已用提前停号,不低估放行撞额度上限。
// cookie 只在原生解密注入(AccountProfileStoreBridge.quotaFetch),
// Dart 只收额度 JSON。抗风控:门开+verified+配代理拒绝直连,
// 抓取间隔下限防高频撞风控,失败不改缓存、不轮换账号。
// 其余渠道无官方额度接口联调,额度板保持缓存壳诚实标注。
// 诚实标注:未真机联调,实验性。
//
// 出站清单条目(额度面):目的地仅 cue/xiaodou 原生白名单额度
// 接口(cookie 原生注入);触发仅用户显式同步或 dispatch 前
// 额度未知自动同步(同账号 60s 间隔下限);数据仅账号标识;
// 默认门关零出站,关 master/渠道开关即停。Hark 无额度接口:
// supports=false,额度能力 manual,未知按未知处理——
// parse/sync/ensure 一律不臆造百分比、不出站、不清人工额度,
// 发送侧额度未知 fail-closed 拒发(见 hark_sender)。
import 'dart:convert';

import 'package:flutter/services.dart' show PlatformException;

import '../gate/account_channel_gate.dart';
import 'channel_adapter.dart' show ChannelFlow, ChannelErrorKind;
import '../store/account_store.dart';
import '../store/anti_ban_policy.dart';
import '../webview/account_profiles.dart';

typedef QuotaTransport = Future<String> Function(AccountRecord account);

abstract final class QuotaFetch {
  /// 抓取最小间隔:同账号 60s 内不重复抓(防风控高频)。
  static const minFetchIntervalMs = 60 * 1000;
  static final _lastFetchMs = <String, int>{};

  /// 已接额度抓取的渠道全集;不在此集(含 Hark)=额度未知/manual。
  static const supportedChannels = <AccountChannel>{
    AccountChannel.cue,
    AccountChannel.xiaodou,
  };

  static bool supports(AccountChannel channel) =>
      supportedChannels.contains(channel);

  /// 数值字段:缺失/null 跳别名;存在但畸形(bool/列表/非有限/
  /// 百分号/全角/乱逗号字符串数字)回 NaN 哨兵,调用方一律按
  /// 未知处理,不得跳到别名字段或默认值冒充已知额度。
  static double? _num(Map<String, dynamic> v, List<String> keys) {
    for (final k in keys) {
      if (!v.containsKey(k) || v[k] == null) continue;
      final x = v[k];
      if (x is num) return x.isFinite ? x.toDouble() : double.nan;
      if (x is String) {
        final t = x.trim();
        if (t.contains(',') && !RegExp(r'^-?\d{1,3}(,\d{3})+(\.\d+)?$').hasMatch(t)) {
          return double.nan;
        }
        final n = double.tryParse(t.replaceAll(',', ''));
        return (n != null && n.isFinite) ? n : double.nan;
      }
      return double.nan;
    }
    return null;
  }

  static bool _truthy(Object? v) => v == true || v == 1 || v == 'true';

  static Map<String, dynamic> _map(Object? v) => v is Map ? v.cast<String, dynamic>() : const {};

  /// Cue 额度 -> 已用百分比(原 build_cue_quota 口径):
  /// 每日积分 cap>0 按 (cap-rem)/cap;否则周期积分同理;
  /// freeQuota left<=0 已用尽=100,left>0 无百分比(null 不冒充)。
  /// freeQuota 保守档:left>0 无总盘时按警告档 85% 记(可用但
  /// 不粘性、不冒充低占用);有总盘按真实比例;left<=0 耗尽。
  static int? _freeQuotaUsedPercent(Map<String, dynamic> payload) {
    final fq = _map(payload['freeQuota']);
    final left = _num(fq, ['leftQuota', 'left_quota']);
    if (left == null || !left.isFinite) return null;
    if (left <= 0) return 100;
    final total = _num(fq, ['totalQuota', 'total_quota', 'maxQuota', 'max_quota']);
    if (total != null) {
      if (!total.isFinite || total <= 0 || left > total) return null;
      return (((total - left) / total) * 100).ceil().clamp(0, 100);
    }
    return AntiBanPolicy.quotaWarnPercent;
  }

  static int? parseCueUsedPercent(Map<String, dynamic> payload) {
    final credits = _map(payload['credits']);
    if (credits.isEmpty) return _freeQuotaUsedPercent(payload);
    final capRaw = _num(credits, ['maxRefreshCredits', 'max_refresh_credits']);
    if (capRaw != null && (!capRaw.isFinite || capRaw < 0)) return null;
    final capDaily = capRaw ?? 0;
    if (capDaily > 0) {
      final remRaw = _num(credits, ['refreshCredits', 'refresh_credits']);
      // 换算守卫:剩余缺失/为负/超过上限=口径不明,返回未知
      // 不冒充已用 0%(假额度会放行撞风控)。
      if (remRaw == null || !remRaw.isFinite || remRaw < 0 || remRaw > capDaily) return null;
      return (((capDaily - remRaw) / capDaily) * 100).ceil().clamp(0, 100);
    }
    final periodic = _num(credits, [
      'periodicCredits',
      'periodic_credits',
      'proMonthlyCredits',
      'pro_monthly_credits',
    ]);
    final total = _num(credits, ['totalCredits', 'total_credits']);
    if ((periodic != null && !periodic.isFinite) || (total != null && !total.isFinite)) return null;
    if (periodic != null && periodic > 0 && total != null) {
      if (total < 0 || total > periodic) return null;
      return (((periodic - total) / periodic) * 100).ceil().clamp(0, 100);
    }
    return _freeQuotaUsedPercent(payload);
  }

  /// 小豆额度 -> 已用百分比(原 parse_quota_summary 口径):
  /// 耗尽(window/incentive 且剩余 0)=100;否则 usage 数组
  /// used/total 合计;无合计用主项 used_percent。
  static int? parseXiaodouUsedPercent(Map<String, dynamic> payload) {
    final data = _map(payload['data']);
    if (data.isEmpty) return null;
    final remaining = _num(data, ['quota_remaining_amount']);
    if (remaining != null && !remaining.isFinite) return null;
    final windowExhausted = _truthy(_map(data['window_limit_section'])['usage_exhausted']);
    final incentiveExhausted = _truthy(_map(data['incentive_quota_section'])['usage_exhausted']);
    if (remaining == 0 && (windowExhausted || incentiveExhausted)) return 100;
    final usage = data['quota_blance_usage'] ?? data['quota_balance_usage'];
    if (usage is List && usage.isNotEmpty) {
      var totalSum = 0.0;
      var usedSum = 0.0;
      int? primaryPct;
      for (final item in usage) {
        final m = _map(item);
        final t = _num(m, ['total_amount']);
        final u = _num(m, ['used_amount']);
        // 缺字段/非 finite 不得默认 0 冒充已知额度。
        if (t == null || u == null || !t.isFinite || !u.isFinite || t < 0 || u < 0) return null;
        totalSum += t;
        usedSum += u;
        final title = m['title'] is String ? (m['title'] as String).trim() : '';
        final catRaw = _num(m, ['category']);
        final cat = (catRaw != null && catRaw.isFinite) ? catRaw.toInt() : 0;
        if (primaryPct == null && (title == '套餐' || cat == 1)) {
          final rawPct = _num(m, ['used_percent']);
          primaryPct = (rawPct == null || !rawPct.isFinite || rawPct < 0 || rawPct > 100)
              ? null
              : rawPct.ceil();
        }
      }
      if (totalSum > 0) {
        if (usedSum > totalSum) return null;
        return (usedSum * 100 / totalSum).ceil().clamp(0, 100);
      }
      if (primaryPct != null) return primaryPct;
    }
    return null;
  }

  static int? parseUsedPercent(AccountChannel channel, String json) {
    // 不支持渠道(含 Hark):任何载荷(含伪造 used%/畸形/巨型)
    // 一律未知 null,不解析不臆造,也不抛错掩盖未知语义。
    if (!supports(channel)) return null;
    if (json.length > 1024 * 1024) return null; // 巨型响应不解析
    final v = jsonDecode(json);
    if (v is! Map) return null;
    final payload = v.cast<String, dynamic>();
    return switch (channel) {
      AccountChannel.cue => parseCueUsedPercent(payload),
      AccountChannel.xiaodou => parseXiaodouUsedPercent(payload),
      _ => null,
    };
  }

  static final _inFlight = <String, Future<int?>>{};

  /// 抓取并落盘:门开+verified+无代理+间隔下限+并发 join;
  /// 完成时 CAS+复查,旧抓取不覆盖新值;错误中央停号落盘。
  static final _inFlightSnap = <String, String>{};
  static Future<int?> syncQuota(
    AccountStore store,
    AccountRecord account, {
    QuotaTransport? transport,
    int? nowMs,
  }) {
    // 不支持渠道(含 Hark):未知即返回 null,零出站、不占抓取锁、
    // 不清人工额度缓存——未知不得被同步动作改写成已知/清零。
    if (!supports(account.channel)) return Future.value(null);
    // 占位快照含全部排除字段:快照不符不 join 第一路结果绕排除。
    final snap = '${account.channel.name}|${account.profileId}|${account.customSiteOrigin}'
        '|${account.authSource.name}|${account.hasProxy}'
        '|${account.authenticated}|${account.needsAuth}|${account.enabled}'
        '|${account.authCookieExact}|${account.riskAcknowledgedMs > 0}';
    final running = _inFlight[account.id];
    if (running != null) {
      if (_inFlightSnap[account.id] == snap) return running;
      // 快照不符不 join 绕排除:等第一路完再走完整流程。
      return running.then((_) => syncQuota(store, account, transport: transport, nowMs: nowMs),
          onError: (_) => syncQuota(store, account, transport: transport, nowMs: nowMs));
    }
    final quotaToken = AntiBanPolicy.beginQuotaFetchToken(account.id, channel: account.channel);
    if (quotaToken == null) {
      return Future.error(StateError('额度抓取同账号/同渠道并发拒绝'));
    }
    final Future<int?> future;
    try {
      future = _syncQuota(store, account, transport: transport, nowMs: nowMs);
    } catch (_) {
      AntiBanPolicy.endQuotaFetchToken(account.id, quotaToken); // 同步抛清锁,不留渠道/账号锁
      rethrow;
    }
    _inFlight[account.id] = future;
    _inFlightSnap[account.id] = snap;
    return future.whenComplete(() {
      if (identical(_inFlight[account.id], future)) {
        _inFlight.remove(account.id);
        _inFlightSnap.remove(account.id);
      }
      AntiBanPolicy.endQuotaFetchToken(account.id, quotaToken);
    });
  }

  /// dispatch 前额度未知自动同步:cue/小豆 quotaUnknown 时先
  /// syncQuota,调用方随后重读账号重 resolve;非未知/不支持
  /// 渠道直接返回 false 不抓。同步失败向上抛,由调用方决定
  /// 是否继续 resolve(未知仍会被选号排除)。
  static Future<bool> ensureQuotaForDispatch(
    AccountStore store,
    AccountRecord account, {
    QuotaTransport? transport,
    int? nowMs,
  }) async {
    if (!supports(account.channel)) return false;
    final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    if (AntiBanPolicy.health(account, now) != AccountHealth.quotaUnknown) return false;
    await syncQuota(store, account, transport: transport, nowMs: nowMs);
    return true;
  }

  static Future<void> _clearQuota(AccountStore store, AccountRecord stored, int now) async {
    try {
      await store.recordFetchedQuota(stored, null, expectedQuotaUpdatedMs: stored.quotaUpdatedMs, fetchStartedMs: now);
    } catch (_) {
      final fresh = (await store.list()).where((a) => a.id == stored.id).firstOrNull;
      if (fresh != null && fresh.quotaUsedPercent != null) {
        await store.recordFetchedQuota(fresh, null, expectedQuotaUpdatedMs: fresh.quotaUpdatedMs, fetchStartedMs: now);
      }
    }
  }

  static Future<int?> _syncQuota(
    AccountStore store,
    AccountRecord account, {
    QuotaTransport? transport,
    int? nowMs,
  }) async {
    final epoch0 = AccountChannelGate.epoch;
    if (!supports(account.channel)) return null;
    final stored = (await store.list()).where((a) => a.id == account.id).firstOrNull;
    if (stored == null || stored.channel != account.channel) {
      throw StateError('额度抓取账号不存在或渠道不符');
    }
    final clearNow = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final allAccounts = await store.list();
    if (!AccountChannelGate.allows(stored.channel) ||
        stored.authSource != account.authSource || stored.hasProxy != account.hasProxy ||
        stored.authSource != AuthSource.verified || !stored.authCookieExact || !stored.authenticated || stored.needsAuth ||
        !stored.enabled || stored.riskAcknowledgedMs <= 0 ||
        allAccounts.any((a) => a.channel == stored.channel && a.id != stored.id && (a.needsAuth || a.cooldownUntilMs > clearNow)) ||
        stored.hasProxy) {
      await _clearQuota(store, stored, clearNow); // 排除即清,旧缓存不得放行
      throw StateError('额度抓取排除(快照/未核实/代理),已清额度');
    }
    final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    if (now > DateTime.now().millisecondsSinceEpoch + 5 * 60 * 1000) {
      await _clearQuota(store, stored, clearNow);
      throw StateError('额度抓取时钟异常,拒绝');
    }
    if (stored.busyUntilMs > now ||
        allAccounts.any((a) => a.channel == stored.channel && a.id != stored.id && a.busyUntilMs > now)) {
      // 本号/兄号发送中只停抓不清额度:同渠道发送与抓取不并发
      // 撞风控,也不把已知额度清未知。
      throw StateError('账号/同渠道兄号忙碌中,额度抓取停抓不撞风控');
    }
    if (stored.cooldownUntilMs > now || AntiBanPolicy.isQuarantined(stored.channel)) {
      await _clearQuota(store, stored, now);
      throw StateError('账号冷却/隔离中,额度抓取停抓不撞风控');
    }
    final last = _lastFetchMs[stored.id] ?? 0;
    if (last > 0 && (now < last || now - last < minFetchIntervalMs)) {
      // 时钟回拨同样不重抓;缓存过期/source 不符不供数并清。
      if (stored.quotaStale(now) || !AntiBanPolicy.validQuotaSource(stored)) {
        await _clearQuota(store, stored, now);
        return null;
      }
      return stored.quotaUsedPercent;
    }
    if (AccountChannelGate.epoch != epoch0) {
      await _clearQuota(store, stored, now);
      throw StateError('额度抓取前渠道门翻转,已清额度');
    }
    final expectedStamp = stored.quotaUpdatedMs;
    final t = transport ?? AccountProfileStoreBridge.quotaFetch;
    final String json;
    try {
      json = await t(stored);
    } catch (e) {
      _lastFetchMs[stored.id] = now;
      try {
        await ChannelFlow.persistStop(store, stored, ChannelFlow.classifyNativeError(e is PlatformException ? e.code : '$e'), originalError: e);
      } finally {
        // 抓取失败清额度(停号落盘后清,防旧快照回写覆盖):
        // 旧新鲜缓存不得继续放行发送(失败即未知)。
        await _clearQuota(store, stored, now);
      }
      rethrow;
    }
    _lastFetchMs[stored.id] = now;
    // 完成复查:门 epoch 翻转(关后重开也算)/auth/冷却/隔离中途
    // 变化则不落盘旧结果并清旧额度。
    if (!AccountChannelGate.allows(stored.channel) || AccountChannelGate.epoch != epoch0) {
      await _clearQuota(store, stored, now);
      throw StateError('额度抓取期间渠道门关闭,结果丢弃已清额度');
    }
    final freshAll = await store.list();
    final fresh = freshAll.where((a) => a.id == stored.id).firstOrNull;
    if (fresh == null ||
        fresh.needsAuth || !fresh.enabled || fresh.riskAcknowledgedMs <= 0 || fresh.hasProxy ||
        freshAll.any((a) => a.channel == stored.channel && a.id != stored.id && (a.needsAuth || a.cooldownUntilMs > DateTime.now().millisecondsSinceEpoch)) ||
        fresh.authSource != AuthSource.verified || !fresh.authCookieExact ||
        fresh.busyUntilMs > DateTime.now().millisecondsSinceEpoch ||
        freshAll.any((a) => a.channel == stored.channel && a.id != stored.id && a.busyUntilMs > DateTime.now().millisecondsSinceEpoch) ||
        !fresh.authenticated ||
        fresh.cooldownUntilMs > DateTime.now().millisecondsSinceEpoch ||
        AntiBanPolicy.isQuarantined(stored.channel)) {
      // 状态变化排除落盘并清旧额度,防排除后旧缓存仍放行。
      await _clearQuota(store, stored, now);
      throw StateError('额度抓取期间账号状态变化,结果丢弃');
    }
    // 200 body 结构化错误统一停号:transport 正常返回的错误体
    // 不得解析成 null 静默放行下轮发送。
    ChannelErrorKind? bodyKind;
    try {
      if (json.length > 1024 * 1024) throw const FormatException('QUOTA_BODY_TOO_LARGE');
      final v = jsonDecode(json);
      if (v is Map) {
        final payload = v.cast<String, dynamic>();
        bodyKind = ChannelFlow.structuredErrorKind(payload);
        for (final k in ['data','credits','freeQuota']) {
          final inner = payload[k];
          if (bodyKind == null && inner is Map) {
            bodyKind = ChannelFlow.structuredErrorKind(inner.cast<String, dynamic>());
          }
        }
      } else {
        bodyKind = ChannelErrorKind.protocolChanged;
      }
    } catch (_) {
      bodyKind = ChannelErrorKind.protocolChanged;
    }
    if (bodyKind != null) {
      try {
        await ChannelFlow.persistStop(store, stored, bodyKind);
      } finally {
        await _clearQuota(store, stored, now);
      }
      throw StateError('额度抓取错误体停号:${bodyKind.name}');
    }
    final int? used;
    try {
      used = parseUsedPercent(stored.channel, json);
    } catch (_) {
      await _clearQuota(store, stored, now);
      return null;
    }
    await store.recordFetchedQuota(stored, used, expectedQuotaUpdatedMs: expectedStamp, fetchStartedMs: now);
    return used;
  }
}
