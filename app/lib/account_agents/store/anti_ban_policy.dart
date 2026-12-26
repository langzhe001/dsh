// 抗封控策略(大王令重点项,对照原项目 account-session/proxy_bridge/
// group_orchestrator 逻辑借方法不抄代码):
// - 每账号隔离 profile/代理/时区/UA,同 IP 多账号关联风险明示
// - 额度 85% 警告、100% 停号;未知按 50% 估算并明示
// - 429/验证码/风控命中:冷却 120s 停号,不得换号继续撞(A-81)
// - 单账号并发 1、请求最小间隔带抖动、粘性选号(同会话不乱跳账号)
// - 未确认封号风险的账号不得启用自动化
import 'dart:math';

import 'account_store.dart';

enum AccountHealth { ok, warnQuota, exhausted, cooling, unacknowledged, disabled }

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
  /// 全部冷却/耗尽时返回 null,调用方停轮次,不得换号撞风控。
  static AccountRecord? pick(List<AccountRecord> accounts, int nowMs, {String? stickyId}) {
    final candidates = [for (final a in accounts) if (usable(a, nowMs)) a];
    if (candidates.isEmpty) return null;
    for (final a in candidates) {
      if (a.id == stickyId) return a;
    }
    candidates.sort(
      (x, y) => (x.quotaPercent ?? unknownQuotaAssumedPercent).compareTo(y.quotaPercent ?? unknownQuotaAssumedPercent),
    );
    return candidates.first;
  }

  /// 风控命中后的冷却截止;命中即停号,不自动重试。
  static int cooldownAfterRiskHit(int nowMs) => nowMs + riskCooldownMs;

  /// 下一请求最早时刻:最小间隔+抖动,避免固定节奏。
  static int nextRequestEarliestMs(int lastRequestMs, {Random? random}) =>
      lastRequestMs + minRequestIntervalMs + (random ?? Random()).nextInt(maxJitterMs);

  /// 同出口风险:多账号未设独立代理时同 IP 关联,启用页须明示。
  static bool sharedEgressRisk(List<AccountRecord> accounts) =>
      accounts.where((a) => a.enabled && (a.proxyUrl == null || a.proxyUrl!.isEmpty)).length > 1;
}
