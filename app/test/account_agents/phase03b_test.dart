// Phase3 Slice B 负例:额度分档路由(§6.4)。
// 85/100 分档(剩余 15/0)、未知不臆造、粘性阈值、冷却/忙排除、
// auth 失效不换号掩盖、失败只换一个替代、确定性 tie-break。
import 'package:dsh_app/account_agents/store/quota_tiers.dart';
import 'package:flutter_test/flutter_test.dart';

const _now = 1000000;

QuotaCandidate _c(
  String id, {
  String provider = 'hark',
  int? remaining = 50,
  int cooldownUntilMs = 0,
  int busyUntilMs = 0,
  bool authFailed = false,
  int lastAssignedMs = 0,
}) => QuotaCandidate(
  id: id,
  provider: provider,
  remainingPercent: remaining,
  cooldownUntilMs: cooldownUntilMs,
  busyUntilMs: busyUntilMs,
  authFailed: authFailed,
  lastAssignedMs: lastAssignedMs,
);

List<QuotaExclusionReason> _reasonsOf(QuotaRouteDecision d, String id) =>
    d.excluded.where((e) => e.id == id).single.reasons;

void main() {
  group('分档边界(剩余% <-> 已用 85/100)', () {
    test('剩余 16 ample / 15 low / 1 low / 0 exhausted / null unknown', () {
      expect(QuotaTiers.tierForRemaining(100), QuotaTier.ample);
      expect(QuotaTiers.tierForRemaining(16), QuotaTier.ample);
      expect(QuotaTiers.tierForRemaining(15), QuotaTier.low);
      expect(QuotaTiers.tierForRemaining(1), QuotaTier.low);
      expect(QuotaTiers.tierForRemaining(0), QuotaTier.exhausted);
      expect(QuotaTiers.tierForRemaining(null), QuotaTier.unknown);
    });

    test('已用换算:84->剩余16 ample,85->15 low,100->0 排除', () {
      QuotaCandidate used(int u) => QuotaCandidate.fromUsedPercent(
        id: 'a$u',
        provider: 'hark',
        usedPercent: u,
      );
      expect(used(84).remainingPercent, 16);
      expect(used(84).tier, QuotaTier.ample);
      expect(used(85).remainingPercent, 15);
      expect(used(85).tier, QuotaTier.low);
      expect(used(100).tier, QuotaTier.exhausted);
    });

    test('负例:越界百分比抛错不钳制冒充已知', () {
      expect(() => _c('a', remaining: 101), throwsArgumentError);
      expect(() => _c('a', remaining: -1), throwsArgumentError);
      expect(
        () => QuotaCandidate.fromUsedPercent(
          id: 'a',
          provider: 'hark',
          usedPercent: 101,
        ),
        throwsArgumentError,
      );
      expect(() => QuotaTiers.tierForRemaining(-5), throwsArgumentError);
    });

    test('负例:过期额度按未知,不供陈旧低已用数', () {
      final stale = QuotaCandidate.fromUsedPercent(
        id: 'a',
        provider: 'hark',
        usedPercent: 10,
        quotaFresh: false,
      );
      expect(stale.remainingPercent, isNull);
      expect(stale.tier, QuotaTier.unknown);
      final d = QuotaTiers.route([stale, _c('b', remaining: 20)], nowMs: _now);
      expect(d.selectedId, 'b');
      expect(_reasonsOf(d, 'a'), [QuotaExclusionReason.unknownQuota]);
    });
  });

  group('未知额度不臆造', () {
    test('默认排除:未知不按 50% 估排进已知之前', () {
      final d = QuotaTiers.route(
        [_c('u', remaining: null), _c('k', remaining: 5)],
        nowMs: _now,
      );
      expect(d.outcome, QuotaRouteOutcome.selected);
      expect(d.selectedId, 'k'); // 低档已知也胜未知
      expect(d.rankedIds, ['k']);
      expect(_reasonsOf(d, 'u'), [QuotaExclusionReason.unknownQuota]);
    });

    test('全未知默认无可用,不臆造选号', () {
      final d = QuotaTiers.route([_c('u', remaining: null)], nowMs: _now);
      expect(d.outcome, QuotaRouteOutcome.noEligible);
      expect(d.selectedId, isNull);
    });

    test('allowUnknownLast:未知排最后且显式标记,剩余仍 null', () {
      final d = QuotaTiers.route(
        [_c('u', remaining: null), _c('low', remaining: 3)],
        nowMs: _now,
        allowUnknownLast: true,
      );
      expect(d.rankedIds, ['low', 'u']);
      expect(d.selectedId, 'low');
      expect(d.quotaUnknown, isFalse);

      final only = QuotaTiers.route(
        [_c('u', remaining: null)],
        nowMs: _now,
        allowUnknownLast: true,
      );
      expect(only.outcome, QuotaRouteOutcome.selectedUnknownQuota);
      expect(only.quotaUnknown, isTrue);
      expect(only.selectedTier, QuotaTier.unknown);
      expect(only.selectedRemainingPercent, isNull); // 不臆造百分比
    });
  });

  group('粘性优先与阈值', () {
    test('粘性 ample 直接复用,他人剩余更高不换号', () {
      final d = QuotaTiers.route(
        [_c('sticky', remaining: 20), _c('rich', remaining: 99)],
        nowMs: _now,
        stickyId: 'sticky',
      );
      expect(d.selectedId, 'sticky');
      expect(d.stickyKept, isTrue);
      expect(d.stickyThresholdCrossed, isFalse);
    });

    test('粘性跌入低档(剩余15)让位 ample,换号带标记', () {
      final d = QuotaTiers.route(
        [_c('sticky', remaining: 15), _c('rich', remaining: 16)],
        nowMs: _now,
        stickyId: 'sticky',
      );
      expect(d.selectedId, 'rich');
      expect(d.stickyKept, isFalse);
      expect(d.stickyThresholdCrossed, isTrue);
    });

    test('粘性低档但全池皆低档时仍选排序首位(可为粘性本身)', () {
      final d = QuotaTiers.route(
        [_c('sticky', remaining: 15), _c('other', remaining: 10)],
        nowMs: _now,
        stickyId: 'sticky',
      );
      expect(d.selectedId, 'sticky');
      expect(d.stickyKept, isFalse); // 靠排序胜出,非粘性保持
      expect(d.stickyThresholdCrossed, isFalse); // 未实际换号
    });

    test('粘性耗尽排除另选,理由明示', () {
      final d = QuotaTiers.route(
        [_c('sticky', remaining: 0), _c('other', remaining: 50)],
        nowMs: _now,
        stickyId: 'sticky',
      );
      expect(d.selectedId, 'other');
      expect(d.stickyExclusionReasons, [QuotaExclusionReason.exhausted]);
      expect(d.stickyThresholdCrossed, isTrue);
    });

    test('负例:粘性未知不粘,另选已知且理由明示', () {
      final d = QuotaTiers.route(
        [_c('sticky', remaining: null), _c('other', remaining: 50)],
        nowMs: _now,
        stickyId: 'sticky',
      );
      expect(d.selectedId, 'other');
      expect(d.stickyExclusionReasons, [QuotaExclusionReason.unknownQuota]);
    });

    test('负例:粘性 id 不在池停选,不静默改选他人', () {
      final d = QuotaTiers.route(
        [_c('other', remaining: 50)],
        nowMs: _now,
        stickyId: 'ghost',
      );
      expect(d.outcome, QuotaRouteOutcome.stickyNotFound);
      expect(d.selectedId, isNull);
    });
  });

  group('冷却/忙碌/耗尽排除', () {
    test('冷却中排除,到期时刻(==now)恢复可用', () {
      final cooling = QuotaTiers.route(
        [_c('a', remaining: 99, cooldownUntilMs: _now + 1), _c('b', remaining: 20)],
        nowMs: _now,
      );
      expect(cooling.selectedId, 'b');
      expect(_reasonsOf(cooling, 'a'), [QuotaExclusionReason.cooldown]);

      final recovered = QuotaTiers.route(
        [_c('a', remaining: 99, cooldownUntilMs: _now), _c('b', remaining: 20)],
        nowMs: _now,
      );
      expect(recovered.selectedId, 'a');
    });

    test('忙碌中排除,即使剩余最高', () {
      final d = QuotaTiers.route(
        [_c('a', remaining: 99, busyUntilMs: _now + 5000), _c('b', remaining: 20)],
        nowMs: _now,
      );
      expect(d.selectedId, 'b');
      expect(_reasonsOf(d, 'a'), [QuotaExclusionReason.busy]);
    });

    test('多重命中理由全列:冷却+忙+耗尽不掩盖', () {
      final d = QuotaTiers.route(
        [
          _c('a', remaining: 0, cooldownUntilMs: _now + 1, busyUntilMs: _now + 1),
          _c('b', remaining: 20),
        ],
        nowMs: _now,
      );
      expect(_reasonsOf(d, 'a'), [
        QuotaExclusionReason.cooldown,
        QuotaExclusionReason.busy,
        QuotaExclusionReason.exhausted,
      ]);
    });

    test('粘性冷却中换号带理由,不静默', () {
      final d = QuotaTiers.route(
        [_c('sticky', remaining: 90, cooldownUntilMs: _now + 120000), _c('b')],
        nowMs: _now,
        stickyId: 'sticky',
      );
      expect(d.selectedId, 'b');
      expect(d.stickyExclusionReasons, [QuotaExclusionReason.cooldown]);
    });

    test('空池/全排除无可用', () {
      expect(
        QuotaTiers.route(const [], nowMs: _now).outcome,
        QuotaRouteOutcome.noEligible,
      );
      final d = QuotaTiers.route([_c('a', remaining: 0)], nowMs: _now);
      expect(d.outcome, QuotaRouteOutcome.noEligible);
      expect(_reasonsOf(d, 'a'), [QuotaExclusionReason.exhausted]);
    });
  });

  group('auth 失效不换号掩盖', () {
    test('粘性 auth 失效:停选,健康替代也不选', () {
      final d = QuotaTiers.route(
        [_c('sticky', remaining: 90, authFailed: true), _c('healthy', remaining: 99)],
        nowMs: _now,
        stickyId: 'sticky',
      );
      expect(d.outcome, QuotaRouteOutcome.authFailureNoSwitch);
      expect(d.selectedId, isNull);
      expect(d.authFailedIds, ['sticky']);
      expect(d.requiresManualAuth, isTrue);
    });

    test('非粘性账号 auth 失效同样整轮停选(不轮换掩盖封号)', () {
      final d = QuotaTiers.route(
        [_c('a', remaining: 90), _c('b', remaining: 90, authFailed: true)],
        nowMs: _now,
        stickyId: 'a',
      );
      expect(d.outcome, QuotaRouteOutcome.authFailureNoSwitch);
      expect(d.selectedId, isNull);
      expect(_reasonsOf(d, 'b'), [QuotaExclusionReason.authFailure]);
    });

    test('失败替代 auth 类:零替代,人工恢复标记', () {
      final d = QuotaTiers.routeReplacement(
        [_c('failed', remaining: 90), _c('healthy', remaining: 99)],
        nowMs: _now,
        failedId: 'failed',
        failureKind: QuotaFailureKind.auth,
      );
      expect(d.outcome, QuotaRouteOutcome.authFailureNoSwitch);
      expect(d.selectedId, isNull);
      expect(d.requiresManualAuth, isTrue);
      expect(d.failedAccountCooldownUntilMs, isNull);
    });
  });

  group('失败冷却 120s 只换一个替代', () {
    test('非 auth 失败:失败号冷却截止=now+120s,选一个替代', () {
      final d = QuotaTiers.routeReplacement(
        [_c('failed', remaining: 99), _c('alt', remaining: 30), _c('alt2', remaining: 20)],
        nowMs: _now,
        failedId: 'failed',
        failureKind: QuotaFailureKind.riskOrTransient,
      );
      expect(d.selectedId, 'alt');
      expect(d.failedAccountCooldownUntilMs, _now + 120000);
      expect(_reasonsOf(d, 'failed'), [QuotaExclusionReason.failedThisAttempt]);
      expect(d.rankedIds, ['alt', 'alt2']);
    });

    test('负例:替代再失败停选,不连环换第三个', () {
      final d = QuotaTiers.routeReplacement(
        [_c('alt', remaining: 30), _c('third', remaining: 99)],
        nowMs: _now,
        failedId: 'alt',
        failureKind: QuotaFailureKind.riskOrTransient,
        replacementsAlreadyUsed: 1,
      );
      expect(d.outcome, QuotaRouteOutcome.replacementLimitReached);
      expect(d.selectedId, isNull);
      expect(d.failedAccountCooldownUntilMs, _now + 120000);
    });

    test('替代池含 auth 失效账号:停选不掩盖', () {
      final d = QuotaTiers.routeReplacement(
        [
          _c('failed', remaining: 90),
          _c('banned', remaining: 90, authFailed: true),
          _c('healthy', remaining: 90),
        ],
        nowMs: _now,
        failedId: 'failed',
        failureKind: QuotaFailureKind.riskOrTransient,
      );
      expect(d.outcome, QuotaRouteOutcome.authFailureNoSwitch);
      expect(d.selectedId, isNull);
    });

    test('无替代可用:明确无可用,冷却截止仍回给调用方落盘', () {
      final d = QuotaTiers.routeReplacement(
        [_c('failed', remaining: 90), _c('dry', remaining: 0)],
        nowMs: _now,
        failedId: 'failed',
        failureKind: QuotaFailureKind.riskOrTransient,
      );
      expect(d.outcome, QuotaRouteOutcome.noEligible);
      expect(d.failedAccountCooldownUntilMs, _now + 120000);
    });

    test('负例:failedId 不在池/负替代计数抛错', () {
      expect(
        () => QuotaTiers.routeReplacement(
          [_c('a')],
          nowMs: _now,
          failedId: 'ghost',
          failureKind: QuotaFailureKind.riskOrTransient,
        ),
        throwsArgumentError,
      );
      expect(
        () => QuotaTiers.routeReplacement(
          [_c('a')],
          nowMs: _now,
          failedId: 'a',
          failureKind: QuotaFailureKind.riskOrTransient,
          replacementsAlreadyUsed: -1,
        ),
        throwsArgumentError,
      );
    });
  });

  group('确定性排序与池校验', () {
    test('排序键:档位>剩余降序>最近分配升序>id 升序,输入序无关', () {
      final pool = [
        _c('low', remaining: 10, lastAssignedMs: 1),
        _c('b', remaining: 50, lastAssignedMs: 100),
        _c('a', remaining: 50, lastAssignedMs: 100),
        _c('old', remaining: 50, lastAssignedMs: 50),
        _c('rich', remaining: 80, lastAssignedMs: 999),
      ];
      final forward = QuotaTiers.route(pool, nowMs: _now);
      final reversed = QuotaTiers.route(pool.reversed.toList(), nowMs: _now);
      expect(forward.rankedIds, ['rich', 'old', 'a', 'b', 'low']);
      expect(reversed.rankedIds, forward.rankedIds);
      expect(reversed.selectedId, forward.selectedId);
    });

    test('未知之间 tie-break 同样确定(lastAssigned 后 id)', () {
      final d = QuotaTiers.route(
        [
          _c('u2', remaining: null, lastAssignedMs: 10),
          _c('u1', remaining: null, lastAssignedMs: 10),
          _c('u0', remaining: null, lastAssignedMs: 5),
        ],
        nowMs: _now,
        allowUnknownLast: true,
      );
      expect(d.rankedIds, ['u0', 'u1', 'u2']);
    });

    test('负例:混 provider 池抛错(跨 provider 不在本模块)', () {
      expect(
        () => QuotaTiers.route(
          [_c('a'), _c('b', provider: 'cue')],
          nowMs: _now,
        ),
        throwsArgumentError,
      );
    });

    test('负例:重复 id/空 id/负时刻抛错', () {
      expect(
        () => QuotaTiers.route([_c('a'), _c('a')], nowMs: _now),
        throwsArgumentError,
      );
      expect(() => _c(''), throwsArgumentError);
      expect(() => QuotaTiers.route([_c('a')], nowMs: -1), throwsArgumentError);
      expect(() => _c('a', cooldownUntilMs: -1), throwsArgumentError);
    });
  });
}
