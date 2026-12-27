// 2.6.14:H2/M1 标注(userAttested vs verified)+Hark 协议发送三态。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord _hark({AuthSource source = AuthSource.verified, bool hasProxy = false}) => AccountRecord(
  id: 'acct-hark',
  channel: AccountChannel.hark,
  label: 'h',
  profileId: 'profile-hark',
  hasProxy: hasProxy,
  enabled: true,
  authenticated: true,
  authSource: source,
  authCookieExact: true,
  riskAcknowledgedMs: 1,
  quotaUsedPercent: 10,
  quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
  createdMs: 1,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() {
    AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: const {AccountChannel.hark}, loaded: true, epoch: 9000));
  });

  test('authSource 旧记录降自证,needsAuth 清来源', () {
    final legacy = AccountRecord.fromJson({
      'id': 'a1',
      'channel': 'hark',
      'label': 'x',
      'profileId': 'p1',
      'authenticated': true,
      'createdMs': 1,
    });
    expect(legacy.authSource, AuthSource.userAttested);
    expect(_hark().copyWith(needsAuth: true).authSource, AuthSource.none);
    expect(_hark().toJson()['authSource'], 'verified');
  });

  test('Hark 协议:主会话->预轮询->发送->轮询新回复', () async {
    var polls = 0;
    Future<(int, String)> transport(
      AccountRecord a, {
      required String method,
      required String path,
      Map<String, String> query = const {},
      String? body,
    }) async {
      if (path.endsWith('/conversations/main')) return (200, jsonEncode({'conversationId': 'cid-1'}));
      if (path.endsWith('/messages/send')) {
        final b = jsonDecode(body!) as Map;
        expect(b['conversationId'], 'cid-1');
        expect(b['idempotencyKey'], isNotEmpty);
        expect(b['responseMessageId'], isNotEmpty);
        return (200, '{}');
      }
      polls++;
      final frames = polls == 1
          ? [
              jsonEncode({
                'type': 'snapshot',
                'data': {
                  'messages': [
                    {'id': 'old', 'role': 'assistant', 'content': '旧回复'},
                  ],
                },
              }),
            ]
          : [
              jsonEncode({
                'type': 'patches',
                'data': [
                  {
                    'op': 'message_add',
                    'value': {'id': 'new', 'role': 'assistant', 'content': '新回复'},
                  },
                ],
              }),
            ];
      return (200, jsonEncode({'frames': frames}));
    }

    final text = await HarkSender.sendOnce(
      _hark(),
      'hi',
      transport: transport,
      pollInterval: const Duration(milliseconds: 1),
    );
    expect(text, '新回复');
  });

  test('Hark 三态:429=notSubmitted,POST 网络失败=unknown', () async {
    Future<(int, String)> base(
      AccountRecord a, {
      required String method,
      required String path,
      Map<String, String> query = const {},
      String? body,
    }) async {
      if (path.endsWith('/conversations/main')) return (200, '{"conversationId":"c"}');
      if (path.endsWith('/sync/poll')) {
        return (200, jsonEncode({'frames': [jsonEncode({'type':'snapshot','data':{'messages':[]}})]}));
      }
      return (429, 'rate limited');
    }

    await expectLater(
      HarkSender.sendOnce(_hark(), 'hi', transport: base, pollInterval: const Duration(milliseconds: 1)),
      throwsA(isA<HarkSendException>().having((e) => e.outcome, 'outcome', TurnOutcome.notSubmitted)),
    );
    Future<(int, String)> boom(
      AccountRecord a, {
      required String method,
      required String path,
      Map<String, String> query = const {},
      String? body,
    }) async {
      if (method == 'POST') throw Exception('socket closed');
      return base(a, method: method, path: path, query: query, body: body);
    }

    await expectLater(
      HarkSender.sendOnce(_hark(), 'hi', transport: boom, pollInterval: const Duration(milliseconds: 1)),
      throwsA(isA<HarkSendException>().having((e) => e.outcome, 'outcome', TurnOutcome.unknown)),
    );
  });

  test('自证/配代理账号拒绝发送不直连', () async {
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.hark}, loaded: true, epoch: 99),
    );
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs);
    await store.seedForTest(_hark(source: AuthSource.userAttested));
    await expectLater(
      HarkSender.sendWithAntiBan(
        store,
        'acct-hark',
        'hi',
        transport: (_, {required method, required path, query = const {}, body}) async => (200, '{}'),
      ),
      throwsA(isA<HarkSendException>()),
    );
  });
}
