import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:dsh_app/account_agents/store/quota_and_export.dart';
import 'package:dsh_app/account_agents/vault/account_vault.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord rec(
  String id, {
  AccountChannel channel = AccountChannel.muse,
  String? profile,
  int quota = 10,
  bool needsAuth = false,
  int cooldown = 0,
}) => AccountRecord(
  id: id,
  channel: channel,
  label: id,
  profileId: profile ?? 'p-$id',
  enabled: !needsAuth,
  authenticated: !needsAuth,
  authSource: AuthSource.verified,
  authCookieExact: true,
  needsAuth: needsAuth,
  quotaUsedPercent: quota,
  quotaUpdatedMs: 1000000,
  cooldownUntilMs: cooldown,
  riskAcknowledgedMs: 1,
  createdMs: 0,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const now = 1000000;
  setUp(
    () => AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(
        master: true,
        channels: {AccountChannel.muse, AccountChannel.custom, AccountChannel.dot},
        customOrigins: {'https://example.com'},
        loaded: true,
        epoch: 9,
      ),
    ),
  );

  test('negative: private host forms rejected both layers', () {
    for (final o in [
      'https://foo.localhost',
      'https://127.1',
      'https://0177.0.0.1',
      'https://localhost.',
      'https://example.com.',
      'https://foo.lan',
      'https://0x7f.0.0.1',
      'https://example.com:443',
    ]) {
      expect(AccountStore.validCustomOrigin(o), isFalse, reason: o);
    }
    expect(AccountStore.validCustomOrigin('https://example.com:8443'), isTrue);
  });

  test('negative: same profile different id excluded; conflict needsAuth stops', () {
    expect(
      AntiBanPolicy.pick(
        [rec('a', profile: 'p-x'), rec('b', profile: 'p-x')],
        now,
        channel: AccountChannel.muse,
      ),
      isNull,
    );
    expect(
      AntiBanPolicy.pick(
        [rec('a'), rec('a', needsAuth: true, cooldown: now + 9999), rec('b')],
        now,
        channel: AccountChannel.muse,
      ),
      isNull,
    );
  });

  test('negative: classify banned beats 429; quota window validated', () {
    expect(ChannelFlow.classify(429, 'account banned'), ChannelErrorKind.banned);
    expect(() => QuotaWindow(usedPercent: 1, windowSeconds: 0), throwsArgumentError);
    expect(() => QuotaWindow(usedPercent: 1, resetAtMs: -1), throwsArgumentError);
  });

  test('negative: approval aliases + hash key types + auto registry', () async {
    for (final t in ['wire_transfer', 'delete', 'exec_command', 'send_email_now', 'remove_file']) {
      expect(
        ApprovalRequest(
          id: t,
          accountId: 'a',
          toolId: t,
          args: const {},
          summary: 's',
          expiryMs: now + 9,
        ).neverAutoApprove,
        isTrue,
        reason: t,
      );
    }
    expect(
      ApprovalRequest.computeArgsHash({
        'm': <Object?, Object?>{1: 'a'},
      }),
      isNot(
        ApprovalRequest.computeArgsHash({
          'm': {'1': 'a'},
        }),
      ),
    );
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final q = ApprovalQueue(prefs: prefs);
    // 时钟下限新规:decide/auto 的 nowMs 回拨不复活过期,
    // 故 expiry/nowMs 须用真实当前时间(固定小 now 已过期)。
    final realNow = DateTime.now().millisecondsSinceEpoch;
    final r = ApprovalRequest(
      id: 'auto1',
      accountId: 'a',
      toolId: 'read_file',
      args: const {'x': 1},
      summary: 's',
      expiryMs: realNow + 999999,
      autoApproveAllowed: true,
    );
    expect(await q.enqueue(r), isTrue);
    // 未注册 opt-in:自称不作数
    expect(await q.tryAutoApprove('auto1', nowMs: realNow), ApprovalOutcome.invalid);
    await ApprovalQueue.setAuditConsent(true);
    await ApprovalQueue.registerAutoApproveTool('read_file');
    expect(await q.tryAutoApprove('auto1', nowMs: realNow), ApprovalOutcome.approved);
    ApprovalQueue.unregisterAutoApproveTool('read_file');
  });

  test('negative: upsert anti-ban guard + producers; vault NUL id', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs);
    final seeded = await store.seedForTest(rec('a', cooldown: now + 5000));
    expect(() => store.upsert(seeded.copyWith(cooldownUntilMs: 0)), throwsStateError);
    expect(() => store.upsert(seeded.copyWith(quotaUsedPercent: 0)), throwsStateError);
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.muse}, loaded: true),
    );
    final quota = await store.recordManualQuota(seeded, 42);
    expect(quota.quotaUsedPercent, 42);
    final reservation = AntiBanPolicy.reserve(quota, DateTime.now().millisecondsSinceEpoch + 10000)!;
    final usedAt = DateTime.now().millisecondsSinceEpoch + 10000;
    expect(AntiBanPolicy.adoptReservation([quota], reservation, usedAt, channel: AccountChannel.muse, accountId: quota.id), isNotNull);
    final used = await store.markUsed(quota, usedAt, reservationToken: reservation.token);
    expect(used.lastUsedMs, usedAt);
    final vault = AccountVault(prefs: prefs);
    expect(() => vault.deleteAccount('a\u0000b'), throwsArgumentError);
    expect(() => vault.hasAny(''), throwsArgumentError);
  });

  test('negative: deletion token ownership + unknown sanitized store', () async {
    SharedPreferences.setMockInitialValues({
      'account_agents.accounts.v1':
          '[{"id":"u1","channel":"futureChan","label":"u","profileId":"p-u","proxyUrl":"http://u:p@h:1","createdMs":0},'
          '{"id":"a2610del","channel":"muse","label":"a","profileId":"p-a2610del","enabled":false,"createdMs":0}]',
    });
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs);
    final listed = await store.list();
    expect(listed.map((a) => a.id), ['a2610del']);
    expect(prefs.getString('account_agents.accounts.v1'), isNot(contains('proxyUrl')));
    final vault = AccountVault(prefs: prefs);
    final svc = AccountDeletionService(
      store: store,
      vault: vault,
      profileExists: (_) async => ProfileExistence.absent,
      profileDeleter: (_, _) async => true,
      mediaApplicable: false,
    );
    svc.cancel('del-guessed-token');
    final receipt = await svc.delete(listed.single, token: 'del-guessed-token');
    expect(receipt.complete, isTrue);
    expect(receipt.token, isNot('del-guessed-token'));
  });

  test('negative: export preview commit binding', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs);
    await store.seedForTest(rec('z'));
    await EncryptedExport.setExportConsent(true);
    final exported = await EncryptedExport.exportAccounts([rec('z')], 'long-password-123');
    final svc = AccountDeletionService(
      store: store,
      vault: AccountVault(prefs: prefs),
      profileExists: (_) async => ProfileExistence.absent,
      profileDeleter: (_, _) async => true,
      mediaApplicable: false,
    );
    expect((await svc.delete(rec('z'))).complete, isTrue);
    final preview = await EncryptedExport.previewImport(exported, 'long-password-123');
    expect(preview.records.single.profileId, isEmpty);
    final committed = await EncryptedExport.commitImport(preview, newProfileId: (r) => 'p-new-${r.id}');
    expect(committed.single.enabled, isFalse);
    expect(() => EncryptedExport.commitImport(preview, newProfileId: (r) => 'p-x'), throwsStateError);
  });
}
