// Phase01/02 review 5 blockers 负例。
import 'dart:convert';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/proxy/proxy_binding.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('1 allowsAt redirect/nav targetOrigin null rejects even gate open', () {
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
        master: true, channels: {AccountChannel.hark}, loaded: true, epoch: 9101));
    expect(AccountChannelGate.allowsAt(GateInterceptionPoint.redirect, AccountChannel.hark), isFalse);
    expect(AccountChannelGate.allowsAt(GateInterceptionPoint.webviewNavigation, AccountChannel.hark), isFalse);
    expect(AccountChannelGate.allowsAt(GateInterceptionPoint.request, AccountChannel.hark), isTrue);
  });
  test('2 requireEgress availableRefs null unprobed rejects', () {
    final cfg = ProxyBindingConfig.of(
        [ProxyBinding.single(accountId: 'a1', endpointRef: 'ep1', boundAtMs: 1)]);
    expect(() => requireEgress(cfg, 'a1'),
        throwsA(isA<ProxyBindingException>().having((e) => e.error, 'error', ProxyBindingError.unavailable)));
  });
  test('3 Hark sendOnce injected transport still gate-checked', () async {
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
        master: false, channels: {}, loaded: true, epoch: 9102));
    var calls = 0;
    final account = AccountRecord(
      id: 'h1', channel: AccountChannel.hark, label: 'h', profileId: 'p',
      authenticated: true, authSource: AuthSource.verified, authCookieExact: true,
      quotaUsedPercent: 10, quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
      quotaSource: 'manual', createdMs: 1,
    );
    await expectLater(
      HarkSender.sendOnce(account, 'hi', transport: (a, {required method, required path, body, query = const {}}) async { calls++; return (200, '{}'); }),
      throwsA(isA<HarkSendException>()),
    );
    expect(calls, 0);
  });
  test('4 ProxyBinding.fromJson residual fields reject', () {
    for (final raw in [
      {'accountId':'a1','sourceType':'single','boundAtMs':1,'endpointRef':'ep1','poolId':'p1'},
      {'accountId':'a1','sourceType':'poolNode','boundAtMs':1,'poolId':'p','nodeId':'n','usernameTemplate':'u-{account}'},
      {'accountId':'a1','sourceType':'stickyTemplate','boundAtMs':1,'templateId':'t','templateEndpointRef':'e','usernameTemplate':'u-{account}','provider':'hark','endpointRef':'ep1'},
    ]) {
      expect(ProxyBindingConfig.parse(jsonEncode([raw])).readable, isFalse, reason: '$raw');
    }
  });
  test('5 sticky template plaintext/secret-shaped rejected', () {
    for (final bad in ['u-{account}@host', 'https://u-{account}', 'u {account}', 'p@ss-{account}', 'u-{account}/x']) {
      expect(() => ProxyStickyTemplate(templateId: 't', endpointRef: 'e', usernameTemplate: bad),
          throwsArgumentError, reason: bad);
    }
    expect(ProxyStickyTemplate(templateId: 't', endpointRef: 'e', usernameTemplate: 'u-{account}-{provider}')
        .renderUsername(accountId: 'a1', provider: 'hark'), 'u-a1-hark');
  });
}
