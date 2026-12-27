import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:dsh_app/account_agents/vault/account_vault.dart';
import 'package:dsh_app/secrets/secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

class _FakeSecureStorage extends AppSecureStorage {
  final map = <String, String>{};
  bool failWrite = false;
  @override
  Future<String?> read({required String key}) async => map[key];
  @override
  Future<void> write({required String key, required String? value}) async {
    if (failWrite) return;
    if (value == null) {
      map.remove(key);
    } else {
      map[key] = value;
    }
  }

  @override
  Future<void> delete({required String key}) async => map.remove(key);
}

AccountRecord rec(
  String id, {
  AccountChannel channel = AccountChannel.muse,
  int cooldown = 0,
  int busy = 0,
  bool auth = true,
  String? proxy,
}) => AccountRecord(
  id: id,
  channel: channel,
  label: id,
  profileId: 'p-$id',
  proxyUrl: proxy,
  hasProxy: proxy != null,
  enabled: true,
  authenticated: auth,
  authSource: AuthSource.verified,
  authCookieExact: true,
  busyUntilMs: busy,
  cooldownUntilMs: cooldown,
  riskAcknowledgedMs: 1,
  quotaUsedPercent: 10,
  quotaUpdatedMs: 1000000,
  createdMs: 0,
);

void openGate() => AccountChannelGate.rememberForTest(
  const AccountChannelSwitches(master: true, channels: {AccountChannel.muse, AccountChannel.hark}, loaded: true),
);

void main() {
  SharedPreferences.setMockInitialValues({});
  TestWidgetsFlutterBinding.ensureInitialized();
  const now = 1000000;

  test('H1 gate epoch increments only on flip', () {
    const s0 = AccountChannelSwitches(loaded: true, epoch: 5);
    expect(s0.copyWith(loaded: true).epoch, 5);
    expect(s0.copyWith(master: true).epoch, 6);
    expect(s0.copyWith(master: true).copyWith(master: true).epoch, 6);
  });

  test('H3 anti-ban: cooling blocks rotation, busy/unauth unusable', () {
    openGate();
    expect(AntiBanPolicy.pick([rec('a', cooldown: now + 9999), rec('b')], now, channel: AccountChannel.muse), isNull);
    expect(
      AntiBanPolicy.pick(
        [rec('a', busy: now + 9999), rec('b')],
        now,
        channel: AccountChannel.muse,
        stickyId: 'a',
      ),
      isNull,
    );
    expect(AntiBanPolicy.usable(rec('a', auth: false), now), isFalse);
    expect(AntiBanPolicy.usable(rec('a', busy: now + 1), now), isFalse);
  });

  test('H3/H6 channel: params checked, fallback only notSubmitted', () {
    openGate();
    expect(ChannelFlow.canStart(rec('a'), now), isTrue);
    expect(ChannelFlow.startBlock(rec('a', auth: false), now), ChannelStartBlock.unauthenticated);
    expect(ChannelFlow.startBlock(rec('a', busy: now + 1), now), ChannelStartBlock.busy);
    expect(() => ChannelFlow.stepsForAccount(AccountChannel.hark, rec('a'), now), throwsStateError);
    expect(ChannelFlow.steps(AccountChannel.muse), contains(ChannelFlowStep.domFallback)); // 条件步,仅 CVM+未提交执行
    bool fb(TurnOutcome o) =>
        ChannelFlow.fallbackStep(
          AccountChannel.hark,
          o,
          account: rec('a', channel: AccountChannel.hark),
          nowMs: now,
        ) !=
        null;
    expect(fb(TurnOutcome.notSubmitted), isTrue);
    expect(fb(TurnOutcome.submitted), isFalse);
    expect(fb(TurnOutcome.unknown), isFalse);
  });

  test('H7 approval: no overwrite, rejectable, toolId bound, args immutable', () async {
    final q = ApprovalQueue();
    final realNow = DateTime.now().millisecondsSinceEpoch;
    ApprovalRequest req(String tool) =>
        ApprovalRequest(id: '1', accountId: 'a', toolId: tool, args: {'x': 1}, summary: 's', expiryMs: realNow + 999999);
    expect(await q.enqueue(req('read')), isTrue);
    expect(await q.enqueue(req('payment')), isFalse);
    expect(q.pending.single.toolId, 'read');
    expect(() => q.pending.single.args['x'] = 2, throwsUnsupportedError);
    expect(
      await q.decide(
        '1',
        accountId: 'a',
        toolId: 'payment',
        argsHash: q.pending.single.argsHash,
        nowMs: realNow,
        approved: true,
      ),
      ApprovalOutcome.invalid,
    );
    expect(q.pending, hasLength(1));
    expect(
      await q.decide(
        '1',
        accountId: 'a',
        toolId: 'read',
        argsHash: q.pending.single.argsHash,
        nowMs: realNow,
        approved: false,
      ),
      ApprovalOutcome.rejected,
    );
    expect(q.outcomeOf('1'), ApprovalOutcome.rejected);
  });

  test('H8 selectable: executor/auth/channel match required', () {
    openGate();
    final accounts = [rec('a'), rec('b', auth: false)];
    expect(AccountRegistry.fromAccounts(accounts).first.selectable(now), isFalse);
    // fromAccounts 不可伪造就绪;selectable 正例走测试缝成员。
    final ready = AccountRegistry.fromAccounts(accounts, executorReadyIds: {'a', 'b'});
    expect(ready[0].selectable(now), isFalse);
    final readyMember = RegistryMember.forTest(
      id: 'a',
      kind: MemberKind.accountChannel,
      label: 'a',
      channel: AccountChannel.muse,
      account: rec('a'),
      executorReady: true,
    );
    expect(readyMember.selectable(now), isTrue);
    final mismatched = RegistryMember.forTest(
      id: 'a',
      kind: MemberKind.accountChannel,
      label: 'a',
      channel: AccountChannel.hark,
      account: rec('a'),
      executorReady: true,
    );
    expect(mismatched.selectable(now), isFalse);
  });

  test('H1/H2 proxyUrl vault-only + legacy migration strips prefs', () async {
    SharedPreferences.setMockInitialValues({
      'account_agents.accounts.v1': jsonEncode([
        {
          'id': 'old',
          'channel': 'muse',
          'label': 'old',
          'profileId': 'p-old',
          'proxyUrl': 'http://user:pass@127.0.0.1:9',
          'enabled': true,
          'riskAcknowledgedMs': 1,
          'createdMs': 0,
        },
      ]),
    });
    final prefs = await SharedPreferences.getInstance();
    final vault = AccountVault(storage: _FakeSecureStorage(), prefs: prefs);
    final store = AccountStore(prefs: prefs, vault: vault);
    final listed = await store.list();
    expect(listed.single.hasProxy, isTrue);
    expect(listed.single.proxyUrl, isNull);
    expect(prefs.getString('account_agents.accounts.v1'), isNot(contains('pass')));
    openGate();
    expect(await store.resolveProxyUrl(listed.single), 'http://user:pass@127.0.0.1:9');
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(loaded: true));
    expect(() => store.resolveProxyUrl(listed.single), throwsA(isA<AccountGateClosedException>()));
    // upsert 带代理:落盘形态无明文
    await store.seedForTest(rec('n', proxy: 'http://u:p2@127.0.0.1:2'));
    expect(prefs.getString('account_agents.accounts.v1'), isNot(contains('p2')));
    expect(await vault.get('n', AccountStore.proxyKind), 'http://u:p2@127.0.0.1:2');
  });

  test('H1 vault master key persist failure fail-closed', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final storage = _FakeSecureStorage()..failWrite = true;
    final vault = AccountVault(storage: storage, prefs: prefs);
    expect(() => vault.put('a', 'cookie:meta.ai', 'secret'), throwsStateError);
    expect(prefs.getString('account_agents.vault.records.v1'), isNull);
  });

  test('H5 deletion receipt: full clear and media-not-configured blocks', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final vault = AccountVault(storage: _FakeSecureStorage(), prefs: prefs);
    final store = AccountStore(prefs: prefs, vault: vault);
    final account = rec('a', proxy: 'http://u:p@127.0.0.1:1');
    await store.seedForTest(account);
    await vault.put('a', 'cookie:meta.ai', 'cookie-value');

    final blocked = AccountDeletionService(
      store: store,
      vault: vault,
      profileExists: (_) async => ProfileExistence.bound,
      profileDeleter: (_, _) async => true,
      mediaDeleter: (_) async => true,
      mediaExists: (_) async => false,
    );
    final r1 = await blocked.delete(account);
    expect(r1.complete, isFalse);
    expect(r1.mediaStatus, MediaCleanupStatus.deleted);
    expect(r1.vaultCleared, isTrue);
    expect(r1.recordRemoved, isFalse);
    expect((await store.list()).single.enabled, isFalse);
    expect(await vault.has('a', 'cookie:meta.ai'), isFalse);

    final full = AccountDeletionService(
      store: store,
      vault: vault,
      profileExists: (_) async => ProfileExistence.absent,
      profileDeleter: (_, _) async => true,
      mediaDeleter: (_) async => true,
      mediaExists: (_) async => false,
    );
    final r2 = await full.delete((await store.list()).single);
    expect(r2.complete, isTrue);
    expect(await store.list(), isEmpty);
  });
}
