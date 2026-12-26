import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/quota_and_export.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  test('approval binding anti-replay, never auto approve', () async {
    final q = ApprovalQueue();
    final r = ApprovalRequest(
      id: '1',
      accountId: 'a',
      toolId: 'payment',
      args: const {'amount': 1},
      summary: 'pay',
      expiryMs: 9999999999999,
    );
    expect(await q.enqueue(r), isTrue);
    expect(r.neverAutoApprove, isTrue);
    expect(await q.tryAutoApprove('1', nowMs: 0), ApprovalOutcome.invalid);
    expect(
      await q.decide('1', accountId: 'b', toolId: 'payment', argsHash: r.argsHash, nowMs: 0, approved: true),
      ApprovalOutcome.invalid,
    );
    expect(
      await q.decide('1', accountId: 'a', toolId: 'payment', argsHash: r.argsHash, nowMs: 0, approved: true),
      ApprovalOutcome.approved,
    );
    expect(
      await q.decide('1', accountId: 'a', toolId: 'payment', argsHash: r.argsHash, nowMs: 0, approved: true),
      ApprovalOutcome.invalid,
    );
  });

  test('dispatch only with turn nonce', () {
    const nonce = 'nonce-0123456789abcdef';
    expect(
      Orchestrator.parseDispatch('brain_dispatch:$nonce\nmember-a\nend_dispatch', nonce, allowedTargets: {'member-a'}),
      ['member-a'],
    );
    expect(
      Orchestrator.parseDispatch('brain_dispatch:old\nmember-a\nend_dispatch', nonce, allowedTargets: {'member-a'}),
      isEmpty,
    );
    expect(
      Orchestrator.parseDispatch('brain_dispatch:n1\nmember-a\nend_dispatch', 'n1', allowedTargets: {'member-a'}),
      isEmpty,
    );
  });

  test('channel flow gated + error classify cooldown', () {
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(loaded: true));
    expect(() => ChannelFlow.steps(AccountChannel.muse), throwsA(isA<AccountGateClosedException>()));
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.muse}, loaded: true),
    );
    expect(ChannelFlow.steps(AccountChannel.muse).first, ChannelFlowStep.loginInProfile);
    expect(ChannelFlow.shouldCooldown(ChannelFlow.classify(429, '')), isTrue);
    expect(ChannelFlow.classify(401, ''), ChannelErrorKind.auth);
  });

  test('encrypted export allowlist + import preview', () async {
    final account = AccountRecord(
      id: 'a',
      channel: AccountChannel.muse,
      label: 'a',
      profileId: 'p-a',
      proxyUrl: 'http://user:pass@127.0.0.1:1',
      enabled: true,
      authenticated: true,
      riskAcknowledgedMs: 1,
      createdMs: 0,
    );
    SharedPreferences.setMockInitialValues({});
    await SharedPreferences.getInstance();
    await EncryptedExport.setExportConsent(true);
    final exported = await EncryptedExport.exportAccounts([account], 'long-password-123');
    final preview = await EncryptedExport.previewImport(exported, 'long-password-123');
    expect(preview.records.single.id, 'a');
    expect(preview.records.single.enabled, isFalse);
    expect(preview.records.single.proxyUrl, isNull);
    expect(exported.contains('pass'), isFalse);
  });
}
