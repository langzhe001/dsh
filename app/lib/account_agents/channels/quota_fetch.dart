// 额度抓取接线(手写对照原版 build_cue_quota / parse_quota_summary,
// 借方法不抄代码):Cue GetAvailableCredits/GetFreeQuota,
// 小豆 subscription/quota/summary。原版 quota_percent 为剩余百分比,
// 本仓 quotaUsedPercent 为已用百分比,边界转换 used=100-remaining
// 或直接按已用口径计算,钳制 0..100。
// cookie 只在原生解密注入(AccountProfileStoreBridge.quotaFetch),
// Dart 只收额度 JSON。抗风控:门开+verified+配代理拒绝直连,
// 抓取间隔下限防高频撞风控,失败不改缓存、不轮换账号。
// 其余渠道无官方额度接口联调,额度板保持缓存壳诚实标注。
// 诚实标注:未真机联调,实验性。
import 'dart:convert';

import '../gate/account_channel_gate.dart';
import 'channel_adapter.dart' show ChannelErrorKind, ChannelFlow;
import '../store/account_store.dart';
import '../store/anti_ban_policy.dart';
import '../webview/account_profiles.dart';

typedef QuotaTransport = Future<String> Function(AccountRecord account);

abstract final class QuotaFetch {
  /// 抓取最小间隔:同账号 60s 内不重复抓(防风控高频)。
  static const minFetchIntervalMs = 60 * 1000;
  static final _lastFetchMs = <String, int>{};

  static bool supports(AccountChannel channel) =>
      channel == AccountChannel.cue || channel == AccountChannel.xiaodou;

  static double? _num(Map<String, dynamic> v, List<String> keys) {
    for (final k in keys) {
      final x = v[k];
      if (x is num) return x.toDouble();
      if (x is String) {
        final n = double.tryParse(x.trim().replaceAll(',', ''));
        if (n != null) return n;
      }
    }
    return null;
  }

  static Map<String, dynamic> _map(Object? v) => v is Map ? v.cast<String, dynamic>() : const {};

  /// Cue 额度 -> 已用百分比(原 build_cue_quota 口径):
  /// 每日积分 cap>0 按 (cap-rem)/cap;否则周期积分同理;
  /// freeQuota left<=0 已用尽=100,left>0 无百分比(null 不冒充)。
  static int? parseCueUsedPercent(Map<String, dynamic> payload) {
    final credits = _map(payload['credits']);
    if (credits.isEmpty) {
      final fq = _map(payload['freeQuota']);
      final left = _num(fq, ['leftQuota', 'left_quota']);
      if (left == null) return null;
      return left <= 0 ? 100 : null;
    }
    final capDaily = _num(credits, ['maxRefreshCredits', 'max_refresh_credits']) ?? 0;
    if (capDaily > 0) {
      final remRaw = _num(credits, ['refreshCredits', 'refresh_credits']);
      // 换算守卫:剩余缺失/为负/超过上限=口径不明,返回未知
      // 不冒充已用 0%(假额度会放行撞风控)。
      if (remRaw == null || remRaw < 0 || remRaw > capDaily) return null;
      return (((capDaily - remRaw) / capDaily) * 100).round().clamp(0, 100);
    }
    final periodic = _num(credits, [
      'periodicCredits',
      'periodic_credits',
      'proMonthlyCredits',
      'pro_monthly_credits',
    ]);
    final total = _num(credits, ['totalCredits', 'total_credits']);
    if (periodic != null && periodic > 0 && total != null) {
      if (total < 0 || total > periodic) return null;
      return (((periodic - total) / periodic) * 100).round().clamp(0, 100);
    }
    return null;
  }

  /// 小豆额度 -> 已用百分比(原 parse_quota_summary 口径):
  /// 耗尽(window/incentive 且剩余 0)=100;否则 usage 数组
  /// used/total 合计;无合计用主项 used_percent。
  static int? parseXiaodouUsedPercent(Map<String, dynamic> payload) {
    final data = _map(payload['data']);
    if (data.isEmpty) return null;
    final remaining = _num(data, ['quota_remaining_amount']);
    final windowExhausted = _map(data['window_limit_section'])['usage_exhausted'] == true;
    final incentiveExhausted = _map(data['incentive_quota_section'])['usage_exhausted'] == true;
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
        final title = (m['title'] as String?)?.trim() ?? '';
        final cat = (m['category'] as num?)?.toInt() ?? 0;
        if (primaryPct == null && (title == '套餐' || cat == 1)) {
          final rawPct = (m['used_percent'] as num?)?.toDouble();
          primaryPct = (rawPct == null || !rawPct.isFinite || rawPct < 0 || rawPct > 100)
              ? null
              : rawPct.toInt();
        }
      }
      if (totalSum > 0) {
        if (usedSum > totalSum) return null;
        return (usedSum * 100 / totalSum).floor().clamp(0, 100);
      }
      if (primaryPct != null) return primaryPct;
    }
    return null;
  }

  static int? parseUsedPercent(AccountChannel channel, String json) {
    final v = jsonDecode(json);
    if (v is! Map) return null;
    final payload = v.cast<String, dynamic>();
    return switch (channel) {
      AccountChannel.cue => parseCueUsedPercent(payload),
      AccountChannel.xiaodou => parseXiaodouUsedPercent(payload),
      _ => null,
    };
  }

  /// 抓取并落盘:门开+verified+无代理+间隔下限;解析不出百分比
  /// 不改缓存返回 null;auth 失效抛错由调用方停号,不轮换。
  static Future<int?> syncQuota(
    AccountStore store,
    AccountRecord account, {
    QuotaTransport? transport,
    int? nowMs,
  }) async {
    if (!supports(account.channel)) return null;
    AccountChannelGate.require(account.channel);
    // 以落盘记录为准,不信调用方过期快照(渠道/认证/代理/冷却)。
    final stored = (await store.list()).where((a) => a.id == account.id).firstOrNull;
    if (stored == null || stored.channel != account.channel) {
      throw StateError('额度抓取账号不存在或渠道不符');
    }
    if (stored.authSource != account.authSource || stored.hasProxy != account.hasProxy) {
      throw StateError('额度抓取账号快照与落盘不一致,拒绝');
    }
    if (stored.authSource != AuthSource.verified || !stored.authCookieExact || !stored.authenticated || stored.needsAuth) {
      throw StateError('额度抓取只认 cookie 核实且登录有效账号');
    }
    if (stored.hasProxy) {
      throw StateError('代理尚未接线:拒绝直连抓取防出口泄漏');
    }
    final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    if (stored.cooldownUntilMs > now || stored.busyUntilMs > now) {
      throw StateError('账号冷却/忙碌中,额度抓取停抓不撞风控');
    }
    final last = _lastFetchMs[stored.id] ?? 0;
    if (now - last < minFetchIntervalMs) return stored.quotaUsedPercent;
    _lastFetchMs[stored.id] = now;
    final t = transport ?? AccountProfileStoreBridge.quotaFetch;
    final String json;
    try {
      json = await t(stored);
    } catch (e) {
      // auth/429/风控/封禁落盘停号冷却,不只抛给 UI 了事。
      final kind = ChannelFlow.classifyNativeError('$e');
      if (kind != ChannelErrorKind.network && kind != ChannelErrorKind.unknown) {
        AntiBanPolicy.quarantineChannel(stored.channel);
      }
      await (switch (kind) {
        ChannelErrorKind.banned || ChannelErrorKind.auth => store.markNeedsAuth(stored, now),
        ChannelErrorKind.rateLimited ||
        ChannelErrorKind.captcha ||
        ChannelErrorKind.riskControl => store.recordRiskHit(stored, now),
        _ => Future.value(stored),
      }).then((_) {
        AntiBanPolicy.clearQuarantine(stored.channel);
        return stored;
      }).catchError((Object persistError) {
        throw StateError('停号落盘失败(fail-closed,渠道已隔离):$persistError;原错误:$e');
      });
      rethrow;
    }
    final used = parseUsedPercent(stored.channel, json);
    if (used == null) {
      // 解析未知清旧缓存,旧低额度不得继续冒充当前额度。
      await store.recordQuota(stored, null);
      return null;
    }
    await store.recordQuota(stored, used);
    return used;
  }
}
