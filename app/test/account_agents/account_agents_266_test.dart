import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:dsh_app/account_agents/store/quota_and_export.dart';
import 'package:dsh_app/account_agents/vault/account_vault.dart';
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
  int? quota,
  int lastUsed = 0,
  String? proxy,
  bool hasProxy = false,
}) => AccountRecord(
  id: id,
  channel: channel,
  label: id,
  profileId: 'p-$id',
  proxyUrl: proxy,
  hasProxy: hasProxy || proxy != null,
  enabled: true,
  authenticated: true,
  quotaUsedPercent: quota,
  quotaUpdatedMs: 1000000,
  lastUsedMs: lastUsed,
  riskAcknowledgedMs: 1,
  createdMs: 0,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const now = 1000000;

  test('pick: gate closed stops round, sticky >=85 falls to five-tuple sort', () {
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(loaded: true));
    expect(AntiBanPolicy.pick([rec('a', quota: 1)], now, channel: AccountChannel.muse), isNull);
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.muse}, loaded: true),
    );
    final picked = AntiBanPolicy.pick(
      [rec('sticky', quota: 90), rec('low', quota: 10, lastUsed: 5), rec('mid', quota: 10, lastUsed: 1)],
      now,
      channel: AccountChannel.muse,
      stickyId: 'sticky',
    );
    expect(picked?.id, 'mid');
    // 跨渠道不选
    expect(
      AntiBanPolicy.pick([rec('h', channel: AccountChannel.hark, quota: 1)], now, channel: AccountChannel.muse),
      isNull,
    );
  });

  test('resolveTargets via pick, executor unverified when webView unbound', () {
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.muse}, loaded: true),
    );
    final unbound = AccountRegistry.fromAccounts([rec('a', quota: 1)], executorReadyIds: {'a'});
    expect(unbound.single.executorReady, isFalse);
    expect(Orchestrator.resolveTargets(unbound, now), isEmpty);
    // webViewBound 不可传参伪造:fromAccounts 执行器恒未就绪。
    final bound = AccountRegistry.fromAccounts(
      [rec('a', quota: 50), rec('b', quota: 10)],
      executorReadyIds: {'a', 'b'},
    );
    expect(bound.every((m) => !m.executorReady), isTrue);
    expect(Orchestrator.resolveTargets(bound, now), isEmpty);
  });

  test('fallback per channel + banned disables NeedsAuth', () {
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {...AccountChannel.values}, loaded: true),
    );
    bool fb(AccountChannel ch, {String reason = ''}) =>
        ChannelFlow.fallbackStep(
          ch,
          TurnOutcome.notSubmitted,
          account: rec('a', channel: ch),
          nowMs: now,
          reason: reason,
        ) !=
        null;
    expect(fb(AccountChannel.cue), isFalse);
    expect(fb(AccountChannel.xiaodou), isFalse);
    expect(fb(AccountChannel.dot), isFalse);
    expect(fb(AccountChannel.gemini), isFalse);
    expect(fb(AccountChannel.muse), isFalse);
    expect(fb(AccountChannel.muse, reason: 'CVM lease failed'), isTrue);
    expect(fb(AccountChannel.instinct), isTrue);
    final banned = ChannelFlow.applyError(rec('a'), ChannelFlow.classify(403, 'account banned'), now);
    expect(banned.enabled, isFalse);
    expect(banned.needsAuth, isTrue);
    expect(AntiBanPolicy.health(banned, now), AccountHealth.needsAuth);
  });

  test('descriptors corrected + instinct/grok present', () {
    expect(channelDescriptors[AccountChannel.muse]?.loginUrl, 'https://muse.ai/');
    expect(channelDescriptors[AccountChannel.hark]?.loginUrl, 'https://app.hark.com/');
    expect(channelDescriptors[AccountChannel.cue]?.cookieDomain, 'cue.im');
    expect(channelDescriptors[AccountChannel.dot]?.loginUrl, 'https://chatgpt.com/dots');
    expect(channelDescriptors[AccountChannel.gemini]?.cookieDomain, 'gemini.google.com');
    expect(channelDescriptors[AccountChannel.instinct]?.loginUrl, 'https://app.instinct.com/');
    expect(channelDescriptors[AccountChannel.grok]?.loginUrl, 'https://x.com/i/chat');
  });

  test('approval argsHash computed, deep freeze, audit opt-in persists', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final args = <String, Object?>{
      'nested': {'x': 1},
      'list': [1, 2],
    };
    final realNow = DateTime.now().millisecondsSinceEpoch;
    final r = ApprovalRequest(id: '1', accountId: 'a', toolId: 'read', args: args, summary: 's', expiryMs: realNow + 999999);
    expect(r.argsHash, ApprovalRequest.computeArgsHash(args));
    (args['nested'] as Map)['x'] = 99;
    expect((r.args['nested'] as Map)['x'], 1);
    expect(() => (r.args['nested'] as Map)['x'] = 2, throwsUnsupportedError);
    final q = ApprovalQueue(prefs: prefs, auditOptIn: true);
    await q.enqueue(r);
    expect(
      await q.decide('1', accountId: 'a', toolId: 'read', argsHash: r.argsHash, nowMs: realNow, approved: true),
      ApprovalOutcome.approved,
    );
    final q2 = ApprovalQueue(prefs: prefs, auditOptIn: true);
    await q2.loadAudit();
    expect(q2.audit.single['outcome'], 'approved');
  });

  test('export D7 persistent consent + 600k iterations', () async {
    SharedPreferences.setMockInitialValues({});
    await SharedPreferences.getInstance();
    expect(() => EncryptedExport.exportAccounts([rec('a')], 'long-password-123'), throwsStateError);
    await EncryptedExport.setExportConsent(true);
    await AccountStore(prefs: await SharedPreferences.getInstance()).seedForTest(rec('a'));
    final exported = await EncryptedExport.exportAccounts([rec('a')], 'long-password-123');
    expect(exported, contains('"iterations":600000'));
    await EncryptedExport.setExportConsent(false);
    expect(() => EncryptedExport.previewImport(exported, 'long-password-123'), throwsStateError);
  });

  test('proxy clear removes vault, deletion notApplicable + cancel', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final vault = AccountVault(storage: _FakeSecureStorage(), prefs: prefs);
    final store = AccountStore(prefs: prefs, vault: vault);
    await store.seedForTest(rec('a', proxy: 'http://u:p@127.0.0.1:1'));
    expect(await vault.get('a', AccountStore.proxyKind), isNotNull);
    final cleared = await store.upsert(rec('a', hasProxy: false));
    expect(cleared.hasProxy, isFalse);
    expect(await vault.get('a', AccountStore.proxyKind), isNull);

    final svc = AccountDeletionService(
      store: store,
      vault: vault,
      profileExists: (_) async => ProfileExistence.absent,
      profileDeleter: (_, _) async => true,
      mediaApplicable: false,
    );
    final receipt = await svc.delete(cleared);
    expect(receipt.mediaStatus, MediaCleanupStatus.notApplicable);
    expect(receipt.complete, isTrue);
  });
}
