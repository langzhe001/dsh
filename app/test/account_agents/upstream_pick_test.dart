// 上游三选一(2026-12-31):BotArk 为上游,muse-switcher 只借方法。
// 本文件覆盖借入三件的修正点:账本记 extra/重置显式/跨天不丢、
// 接力包上限+manualOnly、卫生判定代理等价写法归一。
import 'package:dsh_app/account_agents/store/quota_usage_handoff.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('UsageLedger', () {
    test('firstSeen then delta, plan and extra separate', () {
      final l = UsageLedger();
      final e1 = l.record(const QuotaObservation(
          accountId: 'a', atMs: 0, planUsedPercent: 10, extraUsedPercent: 0));
      expect(e1!.kind, UsageEventKind.firstSeen);
      expect(e1.planDeltaPercent, 0);
      final e2 = l.record(const QuotaObservation(
          accountId: 'a', atMs: 1000, planUsedPercent: 13, extraUsedPercent: 2));
      expect(e2!.kind, UsageEventKind.delta);
      expect(e2.planDeltaPercent, 3);
      expect(e2.extraDeltaPercent, 2);
    });

    test('reset on percent drop, other dimension still counted', () {
      final l = UsageLedger();
      l.record(const QuotaObservation(
          accountId: 'a', atMs: 0, planUsedPercent: 95, extraUsedPercent: 10));
      final e = l.record(const QuotaObservation(
          accountId: 'a', atMs: 1000, planUsedPercent: 2, extraUsedPercent: 12));
      expect(e!.kind, UsageEventKind.reset);
      expect(e.planDeltaPercent, 0);
      expect(e.extraDeltaPercent, 2);
    });

    test('unknown observation is no-op, out of range throws', () {
      final l = UsageLedger();
      expect(l.record(const QuotaObservation(accountId: 'a', atMs: 0)), isNull);
      expect(l.events, isEmpty);
      expect(
          () => l.record(const QuotaObservation(
              accountId: 'a', atMs: 0, planUsedPercent: 101)),
          throwsArgumentError);
    });

    test('sumBetween attributes cross-midnight delta to observation day', () {
      final l = UsageLedger();
      const day = 86400000;
      l.record(const QuotaObservation(
          accountId: 'a', atMs: day - 1000, planUsedPercent: 50));
      l.record(const QuotaObservation(
          accountId: 'a', atMs: day + 1000, planUsedPercent: 55));
      expect(l.sumBetween('a', day, day * 2).plan, 5);
      expect(l.sumBetween('a', 0, day).plan, 0);
    });
  });

  group('HandoffPack', () {
    test('caps messages and total chars, marks truncation, manualOnly', () {
      final msgs = [
        for (var i = 0; i < 12; i++)
          HandoffMessage(role: 'user', text: 'm$i ${'x' * 800}'),
      ];
      final p = HandoffPack.build(
          sourceAccountId: 'a',
          targetAccountId: 'b',
          createdAtMs: 0,
          messages: msgs);
      expect(p.manualOnly, isTrue);
      expect(p.truncated, isTrue);
      expect(p.messageCount, lessThanOrEqualTo(HandoffPack.maxMessages));
      expect(p.text, contains('跨号接力上下文'));
      expect(p.text, isNot(contains('m0 '))); // 只保留最近 8 条
    });

    test('same source and target rejected', () {
      expect(
          () => HandoffPack.build(
              sourceAccountId: 'a',
              targetAccountId: 'a',
              createdAtMs: 0,
              messages: const []),
          throwsArgumentError);
    });
  });

  group('SafetyHygiene', () {
    test('proxy equivalent spellings normalize to one key, no credentials', () {
      final a = SafetyHygiene.normalizeProxyKey('socks5://user:pass@Host:1080');
      final b = SafetyHygiene.normalizeProxyKey('socks5h://host');
      final c = SafetyHygiene.normalizeProxyKey('host:1080:user:pass');
      expect(a, 'socks5://host:1080');
      expect(b, a);
      expect(c, a);
      expect(a, isNot(contains('pass')));
      expect(SafetyHygiene.normalizeProxyKey('ftp://host:21'), isNull);
      expect(SafetyHygiene.normalizeProxyKey(null), isNull);
    });

    test('same egress, warm cap, timezone mismatch warnings', () {
      final w = SafetyHygiene.audit(const [
        HygieneAccount(
            accountId: 'a',
            egressIp: '1.2.3.4',
            egressCountry: 'US',
            timezone: 'Asia/Tokyo',
            warm: true),
        HygieneAccount(accountId: 'b', egressIp: '1.2.3.4', warm: true),
        HygieneAccount(accountId: 'c', egressIp: '1.2.3.4', warm: true),
      ]);
      final kinds = w.map((e) => e.kind).toSet();
      expect(kinds, contains(HygieneWarningKind.sameEgressIp));
      expect(kinds, contains(HygieneWarningKind.warmCapExceeded));
      expect(kinds, contains(HygieneWarningKind.timezoneEgressMismatch));
      expect(kinds, contains(HygieneWarningKind.unproxiedWarmPool));
    });

    test('clean accounts produce no warnings', () {
      final w = SafetyHygiene.audit(const [
        HygieneAccount(
            accountId: 'a',
            proxyUrl: 'socks5://h1:1080',
            egressIp: '1.1.1.1',
            egressCountry: 'JP',
            timezone: 'Asia/Tokyo',
            warm: true),
        HygieneAccount(
            accountId: 'b',
            proxyUrl: 'socks5://h2:1080',
            egressIp: '2.2.2.2',
            warm: true),
      ]);
      expect(w, isEmpty);
    });
  });
}
