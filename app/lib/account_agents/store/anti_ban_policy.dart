// 抗封控策略(大王令重点项,对照原项目 account-session/proxy_bridge/
// group_orchestrator 逻辑借方法不抄代码):
// - 每账号隔离 profile/代理/时区/UA,同 IP 多账号关联风险明示
// - 额度 85% 警告、100% 停号;未知按 50% 估算并明示
// - 429/验证码/风控命中:冷却 120s 停号,且冷却期间禁止轮换到
//   其他账号续打(同出口换号撞风控正是封号形态,A-81)
// - 单账号并发 1(忙碌截止)、请求最小间隔带抖动、粘性选号
// - 未确认封号风险/未认证的账号不得进入自动化
import 'dart:math';

import 'account_store.dart';

enum AccountHealth { ok, warnQuota, exhausted, cooling, busy, unauthenticated, unacknowledged, disabled }

abstract final class AntiBanPolicy {
  static const quotaWarnPercent = 85;
  static const quotaStopPercent = 100;
  static const unknownQuotaAssumedPercent = 50;
  static const riskCooldownMs = 120 * 1000;
  static const minRequestIntervalMs = 1500;
  static const maxJitterMs = 1500;
  static const maxConcurrentPerAccount = 1;

  static AccountHealth health(AccountRecord a, int nowMs) {
    if (!a.enabled) return AccountHealth.disabled;
    if (a.riskAcknowledgedMs == 0) return AccountHealth.unacknowledged;
    if (a.cooldownUntilMs > nowMs) return AccountHealth.cooling;
    if (!a.authenticated) return AccountHealth.unauthenticated;
    if (a.busyUntilMs > nowMs) return AccountHealth.busy;
    final quota = a.quotaPercent ?? unknownQuotaAssumedPercent;
    if (quota >= quotaStopPercent) return AccountHealth.exhausted;
    if (quota >= quotaWarnPercent) return AccountHealth.warnQuota;
    return AccountHealth.ok;
  }

  static bool usable(AccountRecord a, int nowMs) {
    final h = health(a, nowMs);
    return h == AccountHealth.ok || h == AccountHealth.warnQuota;
  }

  /// 粘性选号:优先上次用过的可用账号;无则额度最低者。
  /// 抗封硬线:任一已启用账号在风控冷却中,整轮停选返回 null,
  /// 不得轮换其他账号续打;粘性账号不可用(冷却/忙/未认证)同样停,
  /// 不静默换号。全部不可用返回 null,调用方停轮次。
  static AccountRecord? pick(List<AccountRecord> accounts, int nowMs, {String? stickyId}) {
    if (accounts.any((a) => a.enabled && a.cooldownUntilMs > nowMs)) return null;
    if (stickyId != null) {
      for (final a in accounts) {
        if (a.id == stickyId) return usable(a, nowMs) ? a : null;
      }
    }
    final candidates = [
      for (final a in accounts)
        if (usable(a, nowMs)) a,
    ];
    if (candidates.isEmpty) return null;
    candidates.sort(
      (x, y) => (x.quotaPercent ?? unknownQuotaAssumedPercent).compareTo(y.quotaPercent ?? unknownQuotaAssumedPercent),
    );
    return candidates.first;
  }

  /// 风控命中后的冷却截止;命中即停号,不自动重试。
  static int cooldownAfterRiskHit(int nowMs) => nowMs + riskCooldownMs;

  /// 风控命中落到记录:冷却+清忙碌,调用方必须持久化后才算停号。
  static AccountRecord applyRiskHit(AccountRecord a, int nowMs) =>
      a.copyWith(cooldownUntilMs: cooldownAfterRiskHit(nowMs), busyUntilMs: 0);

  /// 下一请求最早时刻:最小间隔+抖动,避免固定节奏。
  static int nextRequestEarliestMs(int lastRequestMs, {Random? random}) =>
      lastRequestMs + minRequestIntervalMs + (random ?? Random()).nextInt(maxJitterMs);

  /// 同出口风险:多账号未设独立代理时同 IP 关联,启用页须明示。
  /// 只看 hasProxy 布尔,不读代理真值。
  static bool sharedEgressRisk(List<AccountRecord> accounts) =>
      accounts.where((a) => a.enabled && !a.proxyConfigured).length > 1;
}
