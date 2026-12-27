// 2.6.15:Cue 协议发送累加器/三态/永不回退/只认 verified 注册。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart' show MemberKind;
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';

AccountRecord _cue({AuthSource source = AuthSource.verified, String id = 'acct-cue'}) => AccountRecord(
  id: id,
  channel: AccountChannel.cue,
  label: 'c',
  profileId: 'profile-cue',
  enabled: true,
  authenticated: true,
  authSource: source,
  authCookieExact: true,
  riskAcknowledgedMs: 1,
  quotaUsedPercent: 10,
  quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
  createdMs: 1,
);

String _frame(Map<String, dynamic> payload) => '42${jsonEncode(['message', payload])}';

Map<String, dynamic> _event(Map<String, dynamic> ev, {String sid = 'sess-1'}) => {
  'type': 'event',
  'sessionId': sid,
  'event': ev,
};

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() {
    AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: const {AccountChannel.cue}, loaded: true, epoch: 9000));
  });

  test('Cue 累加器:ack 前帧缓冲重放,delta 去重拼接,settled', () {
    final acc = CueStreamAccumulator(expectedUserMsgId: 'm1', sendStartedMs: 10000);
    // ack 前 delta 缓冲,ack 后按 ts 重放不丢
    acc.pushTextFrame(
      _frame(_event({'type': 'chatDelta', 'id': 'd0', 'sender': 'assistant', 'timestamp': 10001, 'targetEventId': 'a1', 'delta': {'content': '旧'}})),
      'sess-1',
    );
    expect(acc.combinedText, isEmpty);
    acc.pushTextFrame(_frame(_event({'type': 'chat', 'id': 'm1', 'sender': 'user', 'timestamp': 10002})), 'sess-1');
    expect(acc.userMsgAcked, isTrue);
    final d1 = _frame(_event({'type': 'chatDelta', 'id': 'd1', 'sender': 'assistant', 'timestamp': 10003, 'targetEventId': 'a1', 'delta': {'content': '你好'}}));
    acc.pushTextFrame(d1, 'sess-1');
    acc.pushTextFrame(d1, 'sess-1'); // 去重
    acc.pushTextFrame(
      _frame(_event({'type': 'chatDelta', 'id': 'd2', 'sender': 'assistant', 'timestamp': 10004, 'targetEventId': 'a1', 'delta': {'content': '世界'}})),
      'sess-1',
    );
    // 异会话帧丢弃
    acc.pushTextFrame(
      _frame(_event({'type': 'chat', 'id': 'x', 'sender': 'assistant', 'timestamp': 10005, 'content': '串话'}, sid: 'other')),
      'sess-1',
    );
    acc.pushTextFrame(_frame(_event({'type': 'statusUpdate', 'agentStatus': 'stopped', 'timestamp': 10006})), 'sess-1');
    expect(acc.combinedText, '旧你好世界');
    expect(acc.settled, isTrue);
  });

  test('Cue sendOnce:帧流取回复;空回复 submitted 不回退', () async {
    Future<CueNativeResult> transport(
      AccountRecord a, {
      required String prompt,
      required String msgId,
      required int sentAtMs,
    }) async {
      expect(msgId.length, 22);
      return (
        sessionUid: 'sess-1',
        frames: [
          _frame(_event({'type': 'chat', 'id': msgId, 'sender': 'user', 'timestamp': sentAtMs + 1})),
          _frame(_event({'type': 'chat', 'id': 'a1', 'sender': 'assistant', 'timestamp': sentAtMs + 2, 'content': '回复'})),
          _frame(_event({'type': 'statusUpdate', 'agentStatus': 'stopped', 'timestamp': sentAtMs + 3})),
        ],
      );
    }

    expect(await CueSender.sendOnce(_cue(), 'hi', transport: transport, nowMs: 20000), '回复');

    Future<CueNativeResult> empty(
      AccountRecord a, {
      required String prompt,
      required String msgId,
      required int sentAtMs,
    }) async => (sessionUid: 'sess-1', frames: const <String>[]);
    await expectLater(
      CueSender.sendOnce(_cue(), 'hi', transport: empty, nowMs: 20000),
      throwsA(isA<CueSendException>().having((e) => e.outcome, 'outcome', TurnOutcome.submitted)),
    );
  });

  test('Cue 三态:PRE notSubmitted / NEEDS_AUTH auth / 未知 unknown;永不 DOM 回退', () async {
    CueTransport failing(String code) =>
        (AccountRecord a, {required String prompt, required String msgId, required int sentAtMs}) async =>
            throw StateError(code);
    await expectLater(
      CueSender.sendOnce(_cue(), 'hi', transport: failing('PRE_CUE_NO_SESSION')),
      throwsA(isA<CueSendException>().having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)),
    );
    await expectLater(
      CueSender.sendOnce(_cue(), 'hi', transport: failing('CUE_NEEDS_AUTH')),
      throwsA(
        isA<CueSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.unknown)
            .having((e) => e.kind, 'k', ChannelErrorKind.auth),
      ),
    );
    await expectLater(
      CueSender.sendOnce(_cue(), 'hi', transport: failing('boom')),
      throwsA(isA<CueSendException>().having((e) => e.outcome, 'o', TurnOutcome.unknown)),
    );
    // cue 永不回退:即使 notSubmitted
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.cue}, loaded: true, epoch: 99),
    );
    expect(
      ChannelFlow.fallbackStep(
        AccountChannel.cue,
        TurnOutcome.notSubmitted,
        account: _cue(),
        nowMs: DateTime.now().millisecondsSinceEpoch,
      ),
      isNull,
    );
    expect(ChannelFlow.steps(AccountChannel.cue), isNot(contains(ChannelFlowStep.domFallback)));
  });

  test('Cue 注册只认 verified', () {
    
    registerCueExecutors(AccountStore(), [
      _cue(id: 'cue-verified'),
      _cue(id: 'cue-attested', source: AuthSource.userAttested),
    ]);
    expect(MemberExecutorRegistry.isReady('cue-verified', MemberKind.accountChannel), isTrue);
    expect(MemberExecutorRegistry.isReady('cue-attested', MemberKind.accountChannel), isFalse);
  });
}
