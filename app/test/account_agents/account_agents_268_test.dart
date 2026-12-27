import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:dsh_app/account_agents/store/quota_and_export.dart';
import 'package:dsh_app/account_agents/vault/account_vault.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart';
import 'package:dsh_app/secrets/secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

class _FakeSecureStorage extends AppSecureStorage {
  final map = <String, String>{};
  @override
  Future<String?> read({required String key}) async => map[key];
  @override
  Future<void> write({required String key, required String? value}) async =>
      value == null ? map.remove(key) : map[key] = value;
  @override
  Future<void> delete({required String key}) async => map.remove(key);
}

AccountRecord rec(
  String id, {
  AccountChannel channel = AccountChannel.muse,
  String? profile,
  String? origin,
  bool needsAuth = false,
}) => AccountRecord(
  id: id,
  channel: channel,
  label: id,
  profileId: profile ?? 'p-$id',
  customSiteOrigin: origin,
  enabled: true,
  authenticated: !needsAuth,
  authSource: AuthSource.verified,
  authCookieExact: true,
  needsAuth: needsAuth,
  riskAcknowledgedMs: 1,
  quotaUsedPercent: 10,
  quotaUpdatedMs: 1000000,
  createdMs: 0,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const now = 1000000;

  test('negative: gate epoch flipped explicit cannot stall; custom missing excluded', () {
    const s = AccountChannelSwitches(master: true, loaded: true, epoch: 5);
    expect(s.copyWith(master: false, epoch: 5).epoch, 6);
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(
        master: true,
        channels: {AccountChannel.custom},
        customOrigins: {'https://example.com'},
        loaded: true,
      ),
    );
    expect(ChannelFlow.startBlock(rec('c', channel: AccountChannel.custom), now), ChannelStartBlock.customSiteMissing);
    expect(
      ChannelFlow.startBlock(rec('c', channel: AccountChannel.custom, origin: 'https://example.com'), now),
      isNull,
    );
    expect(AccountStore.validCustomOrigin('https://example.com/path'), isFalse);
    expect(AccountStore.validCustomOrigin('http://example.com'), isFalse);
  });

  test('negative: upsert rebind + unknown channel isolated preserved', () async {
    SharedPreferences.setMockInitialValues({
      'account_agents.accounts.v1': jsonEncode([
        {'id': 'future', 'channel': 'futureChannel', 'label': 'f', 'profileId': 'p-future', 'createdMs': 0},
      ]),
    });
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(
      prefs: prefs,
      vault: AccountVault(storage: _FakeSecureStorage(), prefs: prefs),
    );
    await store.seedForTest(rec('a'));
    expect((await store.list()).map((a) => a.id), ['a']);
    expect(prefs.getString('account_agents.accounts.v1'), contains('futureChannel'));
    expect(() => store.upsert(rec('a', channel: AccountChannel.hark)), throwsStateError);
    expect(() => store.upsert(rec('a', profile: 'p-other')), throwsStateError);
  });

  test('negative: reservation concurrent pick + needsAuth recovery gate', () async {
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.muse}, loaded: true),
    );
    final first = AntiBanPolicy.pickAndReserve([rec('a'), rec('b')], now, channel: AccountChannel.muse);
    expect(first, isNotNull);
    final second = AntiBanPolicy.pick([rec('a'), rec('b')], now, channel: AccountChannel.muse);
    expect(second?.id, isNot(first!.$1.id));
    expect(AntiBanPolicy.releaseReservation(first.$2.token), isTrue);

    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(
      prefs: prefs,
      vault: AccountVault(storage: _FakeSecureStorage(), prefs: prefs),
    );
    await store.seedForTest(rec('x'));
    final marked = await store.markNeedsAuth(rec('x'), now);
    expect(marked.needsAuth && !marked.enabled && !marked.authenticated, isTrue);
    expect(() => store.recoverAuth(marked, loginConfirmed: false), throwsStateError);
    final recovered = await store.recoverAuth(marked, loginConfirmed: true);
    expect(recovered.authenticated && !recovered.needsAuth && !recovered.enabled, isTrue);
  });

  test('negative: fallbackStep gate/health, quota honest shell, cookie list gate', () async {
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(loaded: true));
    expect(
      ChannelFlow.fallbackStep(
        AccountChannel.hark,
        TurnOutcome.notSubmitted,
        account: rec('a', channel: AccountChannel.hark),
        nowMs: now,
      ),
      isNull,
    );
    expect(() => AccountProfileStoreBridge.list(rec('a')), throwsA(isA<AccountGateClosedException>()));
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.hark}, loaded: true),
    );
    expect(
      ChannelFlow.fallbackStep(
        AccountChannel.hark,
        TurnOutcome.notSubmitted,
        account: rec('a', channel: AccountChannel.hark, needsAuth: true),
        nowMs: now,
      ),
      isNull,
    );
    expect(QuotaBoard.liveFetchImplemented, isTrue); // 2.6.18 cue/xiaodou 抓取接线
  });

  test('negative: approval alias + pending persist opt-in + audit append', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final q = ApprovalQueue(prefs: prefs, auditOptIn: true);
    final realNow = DateTime.now().millisecondsSinceEpoch;
    final r = ApprovalRequest(
      id: 'alias-1',
      accountId: 'a',
      toolId: 'Pay',
      args: const {'x': 1},
      summary: 's',
      expiryMs: realNow + 999999,
      autoApproveAllowed: true,
    );
    expect(r.toolId, 'payment');
    expect(r.neverAutoApprove, isTrue);
    expect(await q.enqueue(r), isTrue);
    await q.flushPersistence();
    expect(prefs.getString('account_agents.approval_pending.v1'), contains('alias-1'));
    expect(await q.tryAutoApprove('alias-1', nowMs: realNow), ApprovalOutcome.invalid);
    expect(
      await q.decide('alias-1', accountId: 'a', toolId: 'PAYMENTS', argsHash: r.argsHash, nowMs: realNow, approved: false),
      ApprovalOutcome.rejected,
    );
    expect(prefs.getString('account_agents.approval_pending.v1'), isNot(contains('alias-1')));
  });

  test('negative: brain cap 4 allowlist + resolveTargets dedupe/excluded', () {
    const nonce = 'nonce-0123456789abcdef';
    final five = [for (var i = 0; i < 5; i++) 'm$i'].join('\n');
    expect(
      Orchestrator.parseDispatch(
        'brain_dispatch:$nonce\n$five\nend_dispatch',
        nonce,
        allowedTargets: {'m0', 'm1', 'm2', 'm3', 'm4'},
      ),
      isEmpty,
    );
    expect(
      Orchestrator.parseDispatch('brain_dispatch:$nonce\nstranger\nend_dispatch', nonce, allowedTargets: {'member-a'}),
      isEmpty,
    );
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.muse}, loaded: true),
    );
    RegistryMember member(AccountRecord a, {bool ready = true}) => RegistryMember.forTest(
      id: a.id,
      kind: MemberKind.accountChannel,
      label: a.id,
      channel: a.channel,
      account: a,
      executorReady: ready,
    );
    final targets = Orchestrator.resolveTargets(
      [member(rec('a'), ready: false), member(rec('b')), member(rec('b'))],
      now,
      stickyByChannel: const {AccountChannel.muse: 'a'},
    );
    expect(targets.map((m) => m.id), ['b']);
  });
}
