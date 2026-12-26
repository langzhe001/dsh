import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:dsh_app/account_agents/store/account_deletion.dart';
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
  var writes = 0;
  @override
  Future<String?> read({required String key}) async => map[key];
  @override
  Future<void> write({required String key, required String? value}) async {
    writes++;
    value == null ? map.remove(key) : map[key] = value;
  }

  @override
  Future<void> delete({required String key}) async => map.remove(key);
}

AccountRecord rec(
  String id, {
  AccountChannel channel = AccountChannel.muse,
  int? quota,
  bool needsAuth = false,
  bool enabled = true,
  int cooldown = 0,
  String? proxy,
  bool hasProxy = false,
}) => AccountRecord(
  id: id,
  channel: channel,
  label: id,
  profileId: 'p-$id',
  proxyUrl: proxy,
  hasProxy: hasProxy || proxy != null,
  enabled: enabled,
  authenticated: !needsAuth,
  needsAuth: needsAuth,
  quotaUsedPercent: quota,
  cooldownUntilMs: cooldown,
  riskAcknowledgedMs: 1,
  createdMs: 0,
);

void openGate() => AccountChannelGate.rememberForTest(
  const AccountChannelSwitches(master: true, channels: {AccountChannel.muse}, loaded: true),
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const now = 1000000;

  test('gate epoch monotonic + copyWith cannot rewind', () {
    const s = AccountChannelSwitches(master: true, loaded: true, epoch: 5);
    expect(s.copyWith(epoch: 1).epoch, 5);
    expect(s.copyWith(master: false).epoch, 6);
  });

  test('vault concurrent puts + master key memoized once', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final secure = _FakeSecureStorage();
    final vault = AccountVault(storage: secure, prefs: prefs);
    await Future.wait([for (var i = 0; i < 10; i++) vault.put('a$i', 'k', 'secret-$i')]);
    for (var i = 0; i < 10; i++) {
      expect(await vault.get('a$i', 'k'), 'secret-$i');
    }
    expect(secure.writes, 1);
    expect(() => vault.put('a\u0000b', 'k', 'x'), throwsArgumentError);
  });

  test('store concurrent upserts no lost update; proxy bound/masked/cleared', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final vault = AccountVault(storage: _FakeSecureStorage(), prefs: prefs);
    final store = AccountStore(prefs: prefs, vault: vault);
    openGate();
    final stored = await store.seedForTest(rec('a', proxy: 'http://user:pass@127.0.0.1:9'));
    expect(stored.proxyUrl, isNull);
    expect(stored.hasProxy, isTrue);
    expect(await store.maskedProxy(stored), '****.1:9');
    // 伪造同 id 不同渠道读不到
    expect(() => store.resolveProxyUrl(rec('a', channel: AccountChannel.hark)), throwsStateError);
    await Future.wait([for (var i = 0; i < 8; i++) store.seedForTest(rec('b$i'))]);
    expect((await store.list()).length, 9);
    // hasProxy 伪造被纠正;落盘 hasProxy=true 但 vault 被外部清空 -> 抛错
    final forged = await store.seedForTest(rec('c', hasProxy: true));
    expect(forged.hasProxy, isFalse);
    await vault.deleteKind('a', AccountStore.proxyKind);
    expect(() => store.resolveProxyUrl(stored), throwsStateError);
  });

  test('anti-ban banned/auth stops round; sticky exhausted falls to sort', () {
    openGate();
    final banned = rec('x', needsAuth: true, enabled: false, cooldown: now + 9999);
    expect(AntiBanPolicy.pick([banned, rec('y', quota: 1)], now, channel: AccountChannel.muse), isNull);
    final auth = rec('x', needsAuth: true);
    expect(AntiBanPolicy.pick([auth, rec('y', quota: 1)], now, channel: AccountChannel.muse), isNull);
    final picked = AntiBanPolicy.pick(
      [rec('sticky', quota: 100), rec('y', quota: 10)],
      now,
      channel: AccountChannel.muse,
      stickyId: 'sticky',
    );
    expect(picked?.id, 'y');
    // 额度钳制
    expect(AntiBanPolicy.effectiveUsedPercent(rec('a', quota: 150)), 100);
    expect(AntiBanPolicy.effectiveUsedPercent(rec('a', quota: -5)), 0);
  });

  test('export consent persistent, id collision, field caps', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    await EncryptedExport.setExportConsent(true);
    expect(() => EncryptedExport.exportAccounts([rec('a'), rec('a')], 'long-password-123'), throwsArgumentError);
    expect(
      () => EncryptedExport.exportAccounts([
        AccountRecord(id: 'a', channel: AccountChannel.muse, label: 'x' * 600, profileId: 'p-a', createdMs: 0),
      ], 'long-password-123'),
      throwsArgumentError,
    );
    final exported = await EncryptedExport.exportAccounts([rec('a')], 'long-password-123');
    await AccountStore(
      prefs: prefs,
      vault: AccountVault(storage: _FakeSecureStorage(), prefs: prefs),
    ).seedForTest(rec('a'));
    expect(() => EncryptedExport.previewImport(exported, 'long-password-123'), throwsFormatException);
  });

  test('deletion binding mismatch + cancel reset next round', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final vault = AccountVault(storage: _FakeSecureStorage(), prefs: prefs);
    final store = AccountStore(prefs: prefs, vault: vault);
    await store.seedForTest(rec('a'));
    final svc = AccountDeletionService(
      store: store,
      vault: vault,
      profileExists: (_) async => ProfileExistence.absent,
      profileDeleter: (_, _) async => true,
      mediaApplicable: false,
    );
    final forged = AccountRecord(id: 'a', channel: AccountChannel.hark, label: 'a', profileId: 'p-other', createdMs: 0);
    final bad = await svc.delete(forged);
    expect(bad.complete, isFalse);
    expect((await store.list()).length, 1);
    svc.cancel('stale-token');
    final good = await svc.delete(rec('a'));
    expect(good.complete, isTrue);
  });

  test('fallback steps consistent + CVM exact token', () {
    for (final ch in AccountChannel.values) {
      AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: {ch}, loaded: true));
      final hasStep = ChannelFlow.steps(ch).contains(ChannelFlowStep.domFallback);
      final account = AccountRecord(
        id: 'a',
        channel: ch,
        label: 'a',
        profileId: 'p-a',
        customSiteOrigin: ch == AccountChannel.custom ? 'https://example.com' : null,
        enabled: true,
        authenticated: true,
        riskAcknowledgedMs: 1,
        createdMs: 0,
      );
      if (ch == AccountChannel.custom) {
        AccountChannelGate.rememberForTest(
          const AccountChannelSwitches(
            master: true,
            channels: {AccountChannel.custom},
            customOrigins: {'https://example.com'},
            loaded: true,
          ),
        );
      }
      final allowed =
          ChannelFlow.fallbackStep(
            ch,
            TurnOutcome.notSubmitted,
            account: account,
            nowMs: now,
            reason: 'CVM lease failed',
          ) !=
          null;
      expect(hasStep, allowed, reason: ch.name);
    }
    openGate();
    bool fb(String reason) =>
        ChannelFlow.fallbackStep(
          AccountChannel.muse,
          TurnOutcome.notSubmitted,
          account: rec('a'),
          nowMs: now,
          reason: reason,
        ) !=
        null;
    expect(fb('XCVMX'), isFalse);
    expect(fb('cvm failed'), isFalse);
    expect(fb('CVM: lease'), isTrue);
  });

  test('approval consume-before-await no double decide; audit restores decided', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final q = ApprovalQueue(prefs: prefs, auditOptIn: true);
    final r = ApprovalRequest(
      id: '1',
      accountId: 'a',
      toolId: 'read',
      args: const {'x': 1},
      summary: 's',
      expiryMs: now + 9999,
    );
    await q.enqueue(r);
    final results = await Future.wait([
      q.decide('1', accountId: 'a', toolId: 'read', argsHash: r.argsHash, nowMs: now, approved: true),
      q.decide('1', accountId: 'a', toolId: 'read', argsHash: r.argsHash, nowMs: now, approved: true),
    ]);
    expect(results.where((o) => o == ApprovalOutcome.approved).length, 1);
    final q2 = ApprovalQueue(prefs: prefs, auditOptIn: true);
    await q2.loadAudit();
    expect(await q2.enqueue(r), isFalse);
    q2.audit.first['outcome'] = 'hacked';
    expect(q2.audit.first['outcome'], 'approved');
  });

  test('resolveTargets through selectable; quota board internal gate clamp', () {
    openGate();
    RegistryMember member(AccountRecord a, {bool ready = true}) => RegistryMember.forTest(
      id: a.id,
      kind: MemberKind.accountChannel,
      label: a.id,
      channel: a.channel,
      account: a,
      executorReady: ready,
    );
    expect(Orchestrator.resolveTargets([member(rec('a', quota: 1), ready: false)], now), isEmpty);
    expect(Orchestrator.resolveTargets([member(rec('a', needsAuth: true))], now), isEmpty);
    expect(Orchestrator.resolveTargets([member(rec('a', quota: 1))], now).single.id, 'a');
    expect(QuotaBoard.board([rec('a', quota: 150)]).single?.usedPercent, 100);
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(loaded: true));
    expect(QuotaBoard.board([rec('a', quota: 10)]).single, isNull);
  });

  test('brain dispatch caps allowlist unterminated', () {
    const nonce = 'nonce-0123456789abcdef';
    expect(
      Orchestrator.parseDispatch('brain_dispatch:$nonce\nsend x\nend_dispatch', nonce, allowedTargets: {'member-a'}),
      isEmpty,
    );
    expect(Orchestrator.parseDispatch('brain_dispatch:$nonce\nmember-a', nonce, allowedTargets: {'member-a'}), isEmpty);
    final many = [for (var i = 0; i < 20; i++) 'm$i'].join('\n');
    expect(
      Orchestrator.parseDispatch('brain_dispatch:$nonce\n$many\nend_dispatch', nonce, allowedTargets: {'member-a'}),
      isEmpty,
    );
    expect(
      Orchestrator.parseDispatch(
        'brain_dispatch:$nonce\nmember-a\nmember-a\nend_dispatch',
        nonce,
        allowedTargets: {'member-a'},
      ),
      ['member-a'],
    );
  });

  test('descriptors single source domains', () {
    for (final d in channelDescriptors.values) {
      if (d.cookieDomain.isNotEmpty) expect(d.cookieDomains, contains(d.cookieDomain));
    }
    expect(channelDescriptors[AccountChannel.muse]?.cookieDomains, ['muse.ai']);
    // 导出 JSON 不含代理真值(负例)
    expect(jsonEncode(rec('a', proxy: 'http://u:p@h').toJson()).contains('u:p'), isFalse);
  });
}
