// 2.6.17:Muse 协议发送累加器/审批 sentinel/三态/CVM 唯一回退/只认 verified。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/muse_sender.dart';
import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart' show MemberKind;
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';

AccountRecord _muse({AuthSource source = AuthSource.verified, String id = 'acct-muse'}) => AccountRecord(
  id: id,
  channel: AccountChannel.muse,
  label: 'm',
  profileId: 'profile-muse',
  enabled: true,
  authenticated: true,
  authSource: source,
  authCookieExact: true,
  riskAcknowledgedMs: 1,
  quotaUsedPercent: 10,
  quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
  createdMs: 1,
);

String _ev(String event, Map<String, dynamic> payload) =>
    jsonEncode({'event': event, 'session_id': 's1', 'payload': payload});

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  // gate setUp/tearDown:sendOnce 直调守门,不靠他文件残留开态;
  // 每例开 muse,例后关门复位不污染后续。
  var gateEpoch = 261700;
  setUp(() {
    AccountChannelGate.rememberForTest(AccountChannelSwitches(
        master: true,
        channels: const {AccountChannel.muse},
        loaded: true,
        epoch: ++gateEpoch));
  });
  tearDown(() {
    AccountChannelGate.rememberForTest(AccountChannelSwitches(
        loaded: true, epoch: ++gateEpoch));
  });

  test('Muse 累加器:text_append 前缀去重/message_done 收尾/用户帧跳过', () {
    final acc = MuseStreamAccumulator();
    acc.pushLine(_ev('message.user', {'text': '问'}));
    acc.pushLine(_ev('delta.message_start', {}));
    acc.pushLine(_ev('delta.text_append', {'text': '你好'}));
    acc.pushLine(_ev('delta.text_append', {'text': '你好世界'}));
    acc.pushLine(_ev('delta.text_append', {'text': '你好世界'}));
    acc.pushLine(_ev('delta.message_done', {}));
    expect(acc.text, '你好世界');
    expect(acc.finished, isTrue);
    expect(acc.sessionId, 's1');
  });

  test('Muse 累加器:message_done display_text/transcript 兜底', () {
    final a = MuseStreamAccumulator()..pushLine(_ev('delta.message_done', {'display_text': '全文'}));
    expect(a.text, '全文');
    final b = MuseStreamAccumulator()
      ..pushLine(_ev('delta.message_done', {
        'transcript': {
          'messages': [
            {'role': 'user', 'content': [{'text': '问'}]},
            {'role': 'assistant', 'content': [{'text': '答'}]},
          ],
        },
      }));
    expect(b.text, '答');
  });

  test('审批 sentinel 判定:.status 不算/终态不算/approval_request 算', () {
    expect(isMuseApprovalEvent('sentinel.approval_request'), isTrue);
    expect(isMuseApprovalEvent('approval.status'), isFalse);
    expect(isMuseApprovalEvent('approval.resolved'), isFalse);
    expect(isMuseApprovalEvent('delta.text_append'), isFalse);
    expect(firstMuseApprovalId(jsonEncode({'items': [{'approval_id': 'ap1', 'status': 'pending'}]})), 'ap1');
    expect(firstMuseApprovalId(jsonEncode({'items': [{'approval_id': 'ap1', 'status': 'approved'}]})), isNull);
  });

  test('Muse sendOnce:正常回复;审批上报 submitted 不自动批', () async {
    final ok = await MuseSender.sendOnce(
      _muse(),
      'hi',
      nodeId: 'n1',
      transport: (a, {required prompt, required nodeId}) async => (
        lines: [_ev('delta.text_append', {'text': '回复'}), _ev('delta.message_done', {})],
        approvalJson: null,
      ),
    );
    expect(ok, '回复');
    await expectLater(
      MuseSender.sendOnce(
        _muse(),
        'hi',
        nodeId: 'n1',
        transport: (a, {required prompt, required nodeId}) async => (
          lines: [
            _ev('delta.text_append', {'text': '部分'}),
            _ev('sentinel.approval_request', {'approval_id': 'ap9'}),
          ],
          approvalJson: jsonEncode({'items': [{'approval_id': 'ap9', 'status': 'pending'}]}),
        ),
      ),
      throwsA(isA<MuseSendException>()
          .having((e) => e.outcome, 'outcome', TurnOutcome.submitted)
          .having((e) => e.needsApproval, 'needsApproval', isTrue)
          .having((e) => e.approvalId, 'approvalId', 'ap9')
          .having((e) => e.partialText, 'partialText', '部分')),
    );
  });

  test('Muse 三态:CVM 未提交唯一回退;POST submitted;未知 unknown', () async {
    Future<String> fail(String code) => MuseSender.sendOnce(
          _muse(),
          'hi',
          nodeId: 'n1',
          transport: (a, {required prompt, required nodeId}) async => throw StateError(code),
        );
    await expectLater(
      fail('PRE_CVM_DELEGATION'),
      throwsA(isA<MuseSendException>()
          .having((e) => e.outcome, 'outcome', TurnOutcome.notSubmitted)
          .having((e) => e.cvmFallback, 'cvmFallback', isTrue)),
    );
    // fallbackStep:仅 CVM 词界+未提交许回退,其余一律禁
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.muse}, loaded: true, epoch: 99),
    );
    final now = DateTime.now().millisecondsSinceEpoch;
    expect(
      ChannelFlow.fallbackStep(AccountChannel.muse, TurnOutcome.notSubmitted,
          account: _muse(), nowMs: now, reason: 'CVM 机密实例'),
      ChannelFlowStep.domFallback,
    );
    expect(
      ChannelFlow.fallbackStep(AccountChannel.muse, TurnOutcome.notSubmitted,
          account: _muse(), nowMs: now, reason: '网络失败'),
      isNull,
    );
    expect(
      ChannelFlow.fallbackStep(AccountChannel.muse, TurnOutcome.submitted,
          account: _muse(), nowMs: now, reason: 'CVM 机密实例'),
      isNull,
    );
    await expectLater(
      fail('POST_MUSE_FAILED'),
      throwsA(isA<MuseSendException>().having((e) => e.outcome, 'outcome', TurnOutcome.submitted)),
    );
    await expectLater(
      fail('boom'),
      throwsA(isA<MuseSendException>().having((e) => e.outcome, 'outcome', TurnOutcome.unknown)),
    );
    await expectLater(
      fail('MUSE_NEEDS_AUTH'),
      throwsA(isA<MuseSendException>().having((e) => e.kind, 'kind', ChannelErrorKind.auth)),
    );
  });

  test('注册只认 verified:自证账号不注册', () {
    registerMuseExecutors(AccountStore(), [
      _muse(id: 'acct-verified'),
      _muse(source: AuthSource.userAttested, id: 'acct-attested'),
    ]);
    expect(MemberExecutorRegistry.isReady('acct-verified', MemberKind.accountChannel), isTrue);
    expect(MemberExecutorRegistry.isReady('acct-attested', MemberKind.accountChannel), isFalse);
  });
}
