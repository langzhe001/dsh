// 2.6.19:小G 活面 FAIL 修复负例——原生错误分类停号、DOM 持久停、
// Hark 基线防假回复、额度换算守卫、双重预留、Muse 额度未知拒发。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/dom_sender.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/channels/muse_sender.dart';
import 'package:dsh_app/account_agents/channels/quota_fetch.dart';
import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord _rec(AccountChannel channel, {String id = 'acct-2619', int? quota}) => AccountRecord(
  id: id,
  channel: channel,
  label: 'x',
  profileId: 'profile-$id',
  customSiteOrigin: channel == AccountChannel.custom ? 'https://example.com' : null,
  enabled: true,
  authenticated: true,
  authSource: AuthSource.verified,
  authCookieExact: true,
  riskAcknowledgedMs: 1,
  quotaUsedPercent: quota,
  quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
  createdMs: 1,
);

void main() {
  setUp(() { AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: const {AccountChannel.hark, AccountChannel.cue, AccountChannel.custom}, customOrigins: const {'https://example.com'}, loaded: true, epoch: 9000)); });
  TestWidgetsFlutterBinding.ensureInitialized();

  test('原生错误分类:429/风控/封禁/验证码不落 network', () {
    expect(ChannelFlow.classifyNativeError('PRE_TOKEN_HTTP_429'), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.classifyNativeError('WS_HANDSHAKE_429'), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.classifyNativeError('PRE_RISK_WAF'), ChannelErrorKind.riskControl);
    expect(ChannelFlow.classifyNativeError('POST_BANNED'), ChannelErrorKind.banned);
    expect(ChannelFlow.classifyNativeError('captcha required'), ChannelErrorKind.captcha);
    expect(ChannelFlow.classifyNativeError('QUOTA_NEEDS_AUTH'), ChannelErrorKind.auth);
  });

  test('DOM 映射:POST 验证码已提交但停号分类,无 composer 协议变更', () {
    final post = mapDomNativeError('POST_DOM_CAPTCHA', 'POST_DOM_CAPTCHA');
    expect(post.outcome, TurnOutcome.submitted);
    expect(post.kind, ChannelErrorKind.captcha);
    final rate = mapDomNativeError('PRE_DOM_RATE_LIMIT', 'x');
    expect(rate.outcome, TurnOutcome.notSubmitted);
    expect(rate.kind, ChannelErrorKind.rateLimited);
    expect(mapDomNativeError('PRE_DOM_NO_COMPOSER', 'x').kind, ChannelErrorKind.protocolChanged);
  });

  test('DOM 原生抛错经 sendOnce 映射,不裸抛绕过持久停', () async {
    await expectLater(
      DomSender.sendOnce(
        _rec(AccountChannel.custom),
        'hi',
        transport: (a, {required prompt}) async => throw StateError('POST_DOM_CAPTCHA'),
      ),
      throwsA(
        isA<DomSendException>()
            .having((e) => e.outcome, 'outcome', TurnOutcome.submitted)
            .having((e) => e.kind, 'kind', ChannelErrorKind.captcha),
      ),
    );
  });

  test('Hark 基线轮询失败未发送,不认旧回复', () async {
    var sent = false;
    Future<(int, String)> transport(
      AccountRecord a, {
      required String method,
      required String path,
      Map<String, String> query = const {},
      String? body,
    }) async {
      if (path.endsWith('/conversations/main')) return (200, jsonEncode({'conversationId': 'cid'}));
      if (path.endsWith('/messages/send')) sent = true;
      return (500, 'err');
    }

    await expectLater(
      HarkSender.sendOnce(_rec(AccountChannel.hark), 'hi', transport: transport),
      throwsA(isA<HarkSendException>().having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)),
    );
    expect(sent, isFalse);
  });

  test('额度换算守卫:剩余超上限/已用超总量返回未知不冒充 0', () {
    expect(
      QuotaFetch.parseCueUsedPercent({
        'credits': {'maxRefreshCredits': 100, 'refreshCredits': 150},
      }),
      isNull,
    );
    expect(
      QuotaFetch.parseCueUsedPercent({
        'credits': {'maxRefreshCredits': 100, 'refreshCredits': 25},
      }),
      75,
    );
    expect(
      QuotaFetch.parseXiaodouUsedPercent({
        'data': {
          'quota_blance_usage': [
            {'total_amount': 10, 'used_amount': 20},
          ],
        },
      }),
      isNull,
    );
  });

  test('双重预留:dispatch 透传同一预留,渠道不二次占号', () async {
    SharedPreferences.setMockInitialValues({});
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.hark}, loaded: true),
    );
    final store = AccountStore();
    final account = _rec(AccountChannel.hark, id: 'acct-dispatch', quota: 10);
    await store.seedForTest(account);
    var sends = 0;
    MemberExecutorRegistry.register(
      MemberExecutor(
        id: account.id,
        kind: MemberKind.accountChannel,
        send: (prompt, {reservation}) async {
          sends++;
          expect(reservation, isNotNull);
          expect(AntiBanPolicy.ownsReservation(account.id, reservation!.token, DateTime.now().millisecondsSinceEpoch), isTrue);
          return 'ok';
        },
      ),
    );
    final members = AccountRegistry.fromAccounts([account]);
    final targets = Orchestrator.resolveTargets(
      members,
      DateTime.now().millisecondsSinceEpoch,
      stickyByChannel: {AccountChannel.hark: account.id},
    );
    expect(targets, hasLength(1));
    final results = await Orchestrator.dispatchTargets(targets, 'hi');
    expect(results.single.text, 'ok');
    expect(sends, 1);
    // 派发后预留已释放,可再次选号。
    expect(AntiBanPolicy.isReserved(account.id, DateTime.now().millisecondsSinceEpoch), isFalse);
    MemberExecutorRegistry.unregister(account.id, MemberKind.accountChannel);
  });

  test('Muse 额度未知拒发', () async {
    SharedPreferences.setMockInitialValues({});
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.muse}, loaded: true),
    );
    final store = AccountStore();
    final account = _rec(AccountChannel.muse, id: 'acct-muse-quota');
    await store.seedForTest(account);
    await expectLater(
      MuseSender.sendWithAntiBan(store, account.id, 'hi'),
      throwsA(isA<MuseSendException>().having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)),
    );
  });
}
