import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/store/quota_and_export.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('approval binding anti-replay, never auto approve', () {
    final q = ApprovalQueue();
    const r = ApprovalRequest(
      id: '1',
      accountId: 'a',
      toolId: 'payment',
      argsHash: 'h',
      summary: 'pay',
      expiryMs: 9999999999999,
    );
    q.enqueue(r);
    expect(r.neverAutoApprove, isTrue);
    expect(q.decide('1', accountId: 'b', argsHash: 'h', nowMs: 0), isFalse);
    expect(q.decide('1', accountId: 'a', argsHash: 'h', nowMs: 0), isTrue);
    expect(q.decide('1', accountId: 'a', argsHash: 'h', nowMs: 0), isFalse);
  });

  test('dispatch only with turn nonce', () {
    expect(Orchestrator.parseDispatch('brain_dispatch:n1\nsend x\nend_dispatch', 'n1'), ['send x']);
    expect(Orchestrator.parseDispatch('brain_dispatch:old\nsend x\nend_dispatch', 'n1'), isEmpty);
  });

  test('channel flow gated + error classify cooldown', () {
    AccountChannelGate.remember(const AccountChannelSwitches(loaded: true));
    expect(() => ChannelFlow.steps(AccountChannel.muse), throwsA(isA<AccountGateClosedException>()));
    AccountChannelGate.remember(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.muse}, loaded: true),
    );
    expect(ChannelFlow.steps(AccountChannel.muse).first, ChannelFlowStep.loginInProfile);
    expect(ChannelFlow.shouldCooldown(ChannelFlow.classify(429, '')), isTrue);
    expect(ChannelFlow.classify(401, ''), ChannelErrorKind.auth);
  });

  test('encrypted export roundtrip', () async {
    final exported = await EncryptedExport.exportJson('{"a":1}', 'long-password-123', List.filled(16, 7));
    expect(await EncryptedExport.importJson(exported, 'long-password-123'), '{"a":1}');
  });
}
