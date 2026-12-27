// 2.6.16:小豆协议发送累加器/轮询回退/三态/永不回退/只认 verified。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/xiaodou_sender.dart';
import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart' show MemberKind;
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';

AccountRecord _xd({AuthSource source = AuthSource.verified, String id = 'acct-xd'}) => AccountRecord(
  id: id,
  channel: AccountChannel.xiaodou,
  label: 'x',
  profileId: 'profile-xd',
  enabled: true,
  authenticated: true,
  authSource: source,
  authCookieExact: true,
  riskAcknowledgedMs: 1,
  quotaUsedPercent: 10,
  quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
  createdMs: 1,
);

String _blocks(String text, {String bid = 'b1'}) => jsonEncode({
  'message': {
    'user_type': 2,
    'content_block': [
      {
        'block_type': 10000,
        'block_id': bid,
        'content': {
          'text_block': {'text': text},
        },
      },
    ],
  },
});

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  // gate setUp/tearDown:sendOnce 直调守门,不靠他文件残留开态;
  // 每例开 xiaodou,例后关门复位不污染后续。
  var gateEpoch = 261600;
  setUp(() {
    AccountChannelGate.rememberForTest(AccountChannelSwitches(
        master: true,
        channels: const {AccountChannel.xiaodou},
        loaded: true,
        epoch: ++gateEpoch));
  });
  tearDown(() {
    AccountChannelGate.rememberForTest(AccountChannelSwitches(
        loaded: true, epoch: ++gateEpoch));
  });

  test('小豆累加器:心跳忽略/ACK/用户帧跳过/patch 前缀替换/REPLY_END', () {
    final acc = XiaodouSseAccumulator();
    acc.pushEvent('SSE_HEARTBEAT', '');
    acc.pushEvent('SSE_ACK', jsonEncode({
      'query_list': [
        {'question_id': 'q1'},
      ],
      'ack_client_meta': {'conversation_id': 'c1'},
    }));
    expect(acc.questionId, 'q1');
    expect(acc.conversationId, 'c1');
    acc.pushEvent('CHUNK', _blocks('用户话').replaceAll('"user_type":2', '"user_type":1'));
    expect(acc.combinedText, isEmpty);
    acc.pushEvent(
      'CHUNK',
      jsonEncode({
        'patch_op': [
          {
            'patch_type': 2,
            'patch_object': 'b1',
            'patch_value': {
              'text_block': {'text': '你好'},
            },
          },
        ],
      }),
    );
    acc.pushEvent(
      'CHUNK',
      jsonEncode({
        'patch_op': [
          {
            'patch_type': 2,
            'patch_object': 'b1',
            'patch_value': {
              'text_block': {'text': '你好世界'},
            },
          },
        ],
      }),
    );
    acc.pushEvent('SSE_REPLY_END', '');
    expect(acc.combinedText, '你好世界');
    expect(acc.finished, isTrue);
  });

  test('小豆 sendOnce:SSE 取回复;空流轮询回退;仍空 submitted 不回退', () async {
    Future<XiaodouNativeResult> transport(
      AccountRecord a, {
      required String prompt,
      required bool clearContext,
    }) async => (
      conversationId: 'c1',
      events: [('CHUNK', _blocks('回复')), ('SSE_REPLY_END', '')],
    );
    expect(await XiaodouSender.sendOnce(_xd(), 'hi', transport: transport, nowMs: 2000000), '回复');

    Future<XiaodouNativeResult> empty(
      AccountRecord a, {
      required String prompt,
      required bool clearContext,
    }) async => (conversationId: 'c1', events: const <(String, String)>[]);
    Future<List<Map<String, dynamic>>> poll(AccountRecord a, {required int limit}) async => [
      {
        'user_type': 2,
        'conversation_id': 'c1',
        'reply_id': '',
        'create_time': 2000,
        'content_block': [
          {
            'block_type': 10000,
            'block_id': 'b9',
            'content': {
              'text_block': {'text': '轮询回复'},
            },
          },
        ],
      },
    ];
    expect(
      await XiaodouSender.sendOnce(_xd(), 'hi',
          transport: empty, pollTransport: poll, pollDelay: Duration.zero, nowMs: 2000000),
      '轮询回复',
    );
    await expectLater(
      XiaodouSender.sendOnce(_xd(), 'hi',
          transport: empty,
          pollTransport: (a, {required limit}) async => const [],
          pollDelay: Duration.zero,
          nowMs: 2000000),
      throwsA(isA<XiaodouSendException>().having((e) => e.outcome, 'outcome', TurnOutcome.submitted)),
    );
  });

  test('小豆三态:PRE/NEEDS_AUTH/未知;永不 DOM 回退', () async {
    XiaodouTransport failing(String code) =>
        (AccountRecord a, {required String prompt, required bool clearContext}) async => throw StateError(code);
    await expectLater(
      XiaodouSender.sendOnce(_xd(), 'hi', transport: failing('PRE_XIAODOU_RECENT_1')),
      throwsA(isA<XiaodouSendException>().having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)),
    );
    await expectLater(
      XiaodouSender.sendOnce(_xd(), 'hi', transport: failing('XIAODOU_NEEDS_AUTH')),
      throwsA(
        isA<XiaodouSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.unknown)
            .having((e) => e.kind, 'k', ChannelErrorKind.auth),
      ),
    );
    await expectLater(
      XiaodouSender.sendOnce(_xd(), 'hi', transport: failing('boom')),
      throwsA(isA<XiaodouSendException>().having((e) => e.outcome, 'o', TurnOutcome.unknown)),
    );
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.xiaodou}, loaded: true, epoch: 99),
    );
    expect(
      ChannelFlow.fallbackStep(
        AccountChannel.xiaodou,
        TurnOutcome.notSubmitted,
        account: _xd(),
        nowMs: DateTime.now().millisecondsSinceEpoch,
      ),
      isNull,
    );
    expect(ChannelFlow.steps(AccountChannel.xiaodou), isNot(contains(ChannelFlowStep.domFallback)));
  });

  test('小豆注册只认 verified', () {
    registerXiaodouExecutors(AccountStore(), [
      _xd(id: 'xd-verified'),
      _xd(id: 'xd-attested', source: AuthSource.userAttested),
    ]);
    expect(MemberExecutorRegistry.isReady('xd-verified', MemberKind.accountChannel), isTrue);
    expect(MemberExecutorRegistry.isReady('xd-attested', MemberKind.accountChannel), isFalse);
  });
}
