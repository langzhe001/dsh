import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:dsh_app/account_agents/store/quota_and_export.dart';
import 'package:dsh_app/account_agents/vault/account_vault.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart';
import 'package:dsh_app/secrets/secure_storage.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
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
  bool enabled = true,
  bool authenticated = true,
  int lastUsed = 0,
}) => AccountRecord(
  id: id,
  channel: channel,
  label: id,
  profileId: profile ?? 'p-$id',
  enabled: enabled,
  authenticated: authenticated,
  quotaUsedPercent: 10,
  quotaUpdatedMs: 1000000,
  lastUsedMs: lastUsed,
  riskAcknowledgedMs: 1,
  createdMs: 0,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const now = 10000000;
  setUp(
    () => AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(
        master: true,
        channels: {AccountChannel.muse, AccountChannel.hark, AccountChannel.custom},
        customOrigins: {'https://example.com'},
        loaded: true,
        epoch: 99,
      ),
    ),
  );

  test('gate controller: corrupt confirmed type + legacy purge fail-closed', () async {
    SharedPreferences.setMockInitialValues({
      'account_agents.gate.v2': '{"confirmed":"false","master":true,"channels":["muse"],"epoch":5}',
      'account_agents_master': true,
      'account_agents_muse': true,
    });
    final c = ProviderContainer();
    addTearDown(c.dispose);
    final ctl = c.read(accountChannelGateProvider.notifier);
    await ctl.ready;
    expect(c.read(accountChannelGateProvider).master, isFalse);
    expect(AccountChannelGate.allows(AccountChannel.muse), isFalse);
    final prefs = await SharedPreferences.getInstance();
    expect(prefs.containsKey('account_agents_master'), isFalse);
    // 正常开关往返经控制器落盘。
    await ctl.setMaster(true);
    await ctl.setChannel(AccountChannel.muse, true);
    expect(AccountChannelGate.allows(AccountChannel.muse), isTrue);
    await ctl.setMaster(false);
    expect(AccountChannelGate.allows(AccountChannel.muse), isFalse);
    expect(() => ctl.setCustomOrigin('https://foo.home.arpa', true), throwsArgumentError);
    expect(isValidCustomOrigin('https://example.onion'), isFalse);
    expect(isValidCustomOrigin('https://xn--nxasmqxa.example.com'), isFalse);
  });

  test('vault legacy NUL key migrated, delete really clears', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final vault = AccountVault(storage: _FakeSecureStorage(), prefs: prefs);
    await vault.put('a', 'cookie:muse.ai', 'secret-value');
    // 人工退回旧键形态模拟 2.6.5 前密文。
    final raw = jsonDecode(prefs.getString('account_agents.vault.records.v1')!) as Map;
    final value = raw.values.single;
    await prefs.setString('account_agents.vault.records.v1', jsonEncode({'a\u0000cookie:muse.ai': value}));
    expect(await vault.get('a', 'cookie:muse.ai'), 'secret-value');
    expect(prefs.getString('account_agents.vault.records.v1'), isNot(contains(r'\u0000')));
    expect(await vault.deleteAccount('a'), 1);
    expect(await vault.hasAny('a'), isFalse);
  });

  test('first auth + enable producers; protocolChanged producer', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs);
    await store.upsert(rec('a', enabled: false, authenticated: false).copyWith(riskAcknowledgedMs: 0, quotaUsedPercent: null));
    expect(() => store.setEnabled(rec('a'), true), throwsStateError);
    await store.acknowledgeRisk(rec('a'), now);
    final authed = await store.confirmFirstAuth(rec('a'), loginConfirmed: true);
    expect(authed.authenticated, isTrue);
    expect(authed.enabled, isFalse);
    expect((await store.setEnabled(authed, true)).enabled, isTrue);
    final changed = await ChannelFlow.recordError(store, authed, 426, 'upgrade required', now);
    expect(changed.needsAuth, isTrue);
    expect(changed.enabled, isFalse);
    expect(ChannelFlow.classify(null, 'protocol version unsupported'), ChannelErrorKind.protocolChanged);
  });

  test('sticky interval stops, cross-channel same profile excluded', () {
    final sticky = rec('a', lastUsed: now - 100);
    final other = rec('b');
    expect(
      AntiBanPolicy.pick([sticky, other], now, channel: AccountChannel.muse, stickyId: 'a'),
      isNull,
    );
    final cross = rec('c', channel: AccountChannel.hark, profile: 'p-b');
    expect(AntiBanPolicy.pick([other, cross], now, channel: AccountChannel.muse), isNull);
  });

  test('approval alias stems, never register, redacted decide', () async {
    expect(ApprovalRequest.canonicalToolId('wiretransfer'), 'payment');
    expect(ApprovalRequest.canonicalToolId('deletefile'), 'file_delete');
    expect(() => ApprovalQueue.registerAutoApproveTool('wiretransfer'), throwsStateError);
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    await ApprovalQueue.setAuditConsent(true);
    final q = ApprovalQueue(prefs: prefs, auditOptIn: true);
    final realNow = DateTime.now().millisecondsSinceEpoch;
    final r = ApprovalRequest(
      id: 'red1',
      accountId: 'a',
      toolId: 'read',
      args: const {'x': 1},
      summary: 's',
      expiryMs: realNow + 999999,
    );
    expect(await q.enqueue(r), isTrue);
    // 模拟重启恢复:pending 落盘后新队列 load,参数脱敏不可批准。
    final q2 = ApprovalQueue(prefs: prefs, auditOptIn: false);
    await q2.loadAudit();
    expect(
      await q2.decide('red1', accountId: 'a', toolId: 'read', argsHash: r.argsHash, nowMs: realNow, approved: true),
      ApprovalOutcome.invalid,
    );
    expect(
      await q2.decide('red1', accountId: 'a', toolId: 'read', argsHash: r.argsHash, nowMs: realNow, approved: false),
      ApprovalOutcome.rejected,
    );
  });

  test('export forge rejected; commit consent revocation rejected', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs);
    await EncryptedExport.setExportConsent(true);
    expect(() => EncryptedExport.exportAccounts([rec('ghost')], 'long-password-123'), throwsStateError);
    await store.seedForTest(rec('z'));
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
    await EncryptedExport.setExportConsent(false);
    expect(() => EncryptedExport.commitImport(preview, newProfileId: (r) => 'p-new'), throwsStateError);
    expect(await store.list(), isEmpty);
  });

  test('custom steps require per-origin account', () {
    expect(() => ChannelFlow.steps(AccountChannel.custom), throwsStateError);
    final custom = AccountRecord(
      id: 'c',
      channel: AccountChannel.custom,
      label: 'c',
      profileId: 'p-c',
      customSiteOrigin: 'https://other.example.com',
      createdMs: 0,
    );
    expect(() => ChannelFlow.steps(AccountChannel.custom, account: custom), throwsA(anything));
  });
}
