import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:dsh_app/account_agents/vault/account_vault.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord rec(String id, {int? quota, int cooldown = 0, bool enabled = true, int ack = 1, String? proxy}) =>
    AccountRecord(
      id: id,
      channel: AccountChannel.muse,
      label: id,
      profileId: 'p-$id',
      proxyUrl: proxy,
      hasProxy: proxy != null,
      enabled: enabled,
      authenticated: true,
      quotaUsedPercent: quota,
  quotaUpdatedMs: 9999999999999,
      cooldownUntilMs: cooldown,
      riskAcknowledgedMs: ack,
      createdMs: 0,
    );

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('gate default closed, epoch invalidates cache', () {
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(loaded: true));
    expect(AccountChannelGate.allows(AccountChannel.muse), isFalse);
    expect(() => AccountChannelGate.require(AccountChannel.muse), throwsA(isA<AccountGateClosedException>()));
    const open = AccountChannelSwitches(master: true, channels: {AccountChannel.muse}, loaded: true, epoch: 3);
    AccountChannelGate.rememberForTest(open);
    expect(AccountChannelGate.cacheUsable(AccountChannel.muse, 3), isTrue);
    expect(AccountChannelGate.cacheUsable(AccountChannel.muse, 2), isFalse);
    AccountChannelGate.rememberForTest(open.copyWith(master: false));
    expect(AccountChannelGate.cacheUsable(AccountChannel.muse, 3), isFalse);
  });

  test('anti-ban: quota tiers, cooldown, sticky pick, shared egress', () {
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.muse}, loaded: true),
    );
    const now = 1000000;
    expect(AntiBanPolicy.health(rec('a', quota: 90), now), AccountHealth.warnQuota);
    expect(AntiBanPolicy.health(rec('a', quota: 100), now), AccountHealth.exhausted);
    expect(AntiBanPolicy.health(rec('a', cooldown: now + 1), now), AccountHealth.cooling);
    expect(AntiBanPolicy.health(rec('a', ack: 0), now), AccountHealth.unacknowledged);
    final picked = AntiBanPolicy.pick(
      [rec('a', quota: 10), rec('b', quota: 80)],
      now,
      channel: AccountChannel.muse,
      stickyId: 'b',
    );
    expect(picked?.id, 'b');
    expect(AntiBanPolicy.pick([rec('a', cooldown: now + 9999)], now, channel: AccountChannel.muse), isNull);
    expect(AntiBanPolicy.sharedEgressRisk([rec('a'), rec('b')]), isTrue);
    expect(AntiBanPolicy.sharedEgressRisk([rec('a', proxy: 'http://127.0.0.1:1'), rec('b')]), isFalse);
  });

  test('store profile exclusive + vault roundtrip mask', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs);
    await store.seedForTest(rec('a'));
    expect(
      () => store.upsert(
        AccountRecord(id: 'b', channel: AccountChannel.hark, label: 'b', profileId: 'p-a', createdMs: 0),
      ),
      throwsStateError,
    );
    expect(AccountVault.mask('secret1234'), '****1234');
    expect((await store.list()).single.id, 'a');
  });
}
