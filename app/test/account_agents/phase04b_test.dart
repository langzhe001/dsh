// Phase4b:Muse+Dot sendWithAccepted/gate epoch 接线负例。
// Muse 受理证据(POST/文本/审批/结构错误)恰一次触发,无证据
// (PRE_CVM/未知/空结果)不冒充;Dot 仅 ack/POST 证据触发,
// 无 ack 如实返回不落盘受理,生产 transport 未接线 fail-closed。
// 注入 transport 一律守门:开关默认关零出站,落盘失败中止
// submitted 不重发,在途门翻转 unknown 不冒充成功。
// 无网络/登录:transport 全注入假件。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/dot_sender.dart';
import 'package:dsh_app/account_agents/channels/muse_sender.dart';
import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart'
    show MemberKind;
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord _acct(
  String id,
  AccountChannel channel, {
  AuthSource source = AuthSource.verified,
  int? quota = 10,
}) =>
    AccountRecord(
      id: id,
      channel: channel,
      label: 'x-$id',
      profileId: 'p-$id',
      enabled: true,
      authenticated: true,
      authSource: source,
      authCookieExact: source == AuthSource.verified,
      riskAcknowledgedMs: 1,
      quotaUsedPercent: quota,
      quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
      createdMs: 1,
    );

var _epoch = 5000;
void _gate({required bool open, Set<AccountChannel> channels = const {}}) {
  _epoch++;
  AccountChannelGate.rememberForTest(
    AccountChannelSwitches(
      master: open,
      channels: open ? channels : const {},
      loaded: true,
      epoch: _epoch,
    ),
  );
}

Future<AccountStore> _store() async {
  SharedPreferences.setMockInitialValues({});
  final prefs = await SharedPreferences.getInstance();
  return AccountStore(prefs: prefs);
}

String _ev(String event, Map<String, dynamic> payload) =>
    jsonEncode({'event': event, 'session_id': 's1', 'payload': payload});

MuseTransport _museHappy({void Function()? onCall}) =>
    (a, {required prompt, required nodeId}) async {
      onCall?.call();
      return (
        lines: [
          _ev('delta.text_append', {'text': '回复'}),
          _ev('delta.message_done', {}),
        ],
        approvalJson: null,
      );
    };

DotTransport _dotResult({
  String text = '回复',
  bool finished = true,
  bool acked = true,
  String? errorMessage,
  void Function()? onCall,
}) =>
    (a, {required prompt, required msgId, required sentAtMs}) async {
      onCall?.call();
      return (
        text: text,
        finished: finished,
        acked: acked,
        errorMessage: errorMessage,
      );
    };

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() => _gate(open: false));
  tearDown(() => _gate(open: false));

  test('capability: muse wired true, dot ack unavailable false', () {
    expect(MuseSender.capability.supportsOnAccepted, isTrue);
    expect(MuseSender.capability.channel, AccountChannel.muse);
    // Dot 生产协议/ack 未落地:不得提前声明受理保证。
    expect(DotSender.capability.supportsOnAccepted, isFalse);
    expect(DotSender.capability.channel, AccountChannel.dot);
    expect(DotSender.capability.experimental, isTrue);
  });

  group('Muse onAccepted', () {
    test('evidence fires exactly once, reply returned', () async {
      _gate(open: true, channels: const {AccountChannel.muse});
      var fired = 0;
      final text = await MuseSender.sendOnce(
        _acct('m4b-happy', AccountChannel.muse),
        'hi',
        nodeId: 'n1',
        transport: _museHappy(),
        onAccepted: () async => fired++,
      );
      expect(text, '回复');
      expect(fired, 1);
    });

    test('gate closed default: injected transport zero egress, no fire',
        () async {
      var calls = 0;
      var fired = 0;
      await expectLater(
        MuseSender.sendOnce(
          _acct('m4b-gate', AccountChannel.muse),
          'hi',
          nodeId: 'n1',
          transport: _museHappy(onCall: () => calls++),
          onAccepted: () async => fired++,
        ),
        throwsA(isA<MuseSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)),
      );
      expect(calls, 0);
      expect(fired, 0);
    });

    test('PRE_CVM/unknown never fire; POST fires once', () async {
      _gate(open: true, channels: const {AccountChannel.muse});
      MuseTransport failing(String code) =>
          (a, {required prompt, required nodeId}) async =>
              throw StateError(code);
      var fired = 0;
      await expectLater(
        MuseSender.sendOnce(_acct('m4b-cvm', AccountChannel.muse), 'hi',
            nodeId: 'n1',
            transport: failing('PRE_CVM_DELEGATION'),
            onAccepted: () async => fired++),
        throwsA(isA<MuseSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)
            .having((e) => e.cvmFallback, 'cvm', isTrue)),
      );
      expect(fired, 0);
      await expectLater(
        MuseSender.sendOnce(_acct('m4b-unk', AccountChannel.muse), 'hi',
            nodeId: 'n1',
            transport: failing('socket died'),
            onAccepted: () async => fired++),
        throwsA(isA<MuseSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.unknown)),
      );
      expect(fired, 0);
      await expectLater(
        MuseSender.sendOnce(_acct('m4b-post', AccountChannel.muse), 'hi',
            nodeId: 'n1',
            transport: failing('POST_STREAM_DIED'),
            onAccepted: () async => fired++),
        throwsA(isA<MuseSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.submitted)),
      );
      expect(fired, 1);
    });

    test('empty result: submitted, no fire (no evidence)', () async {
      _gate(open: true, channels: const {AccountChannel.muse});
      var fired = 0;
      await expectLater(
        MuseSender.sendOnce(
          _acct('m4b-empty', AccountChannel.muse),
          'hi',
          nodeId: 'n1',
          transport: (a, {required prompt, required nodeId}) async =>
              (lines: const <String>[], approvalJson: null),
          onAccepted: () async => fired++,
        ),
        throwsA(isA<MuseSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.submitted)),
      );
      expect(fired, 0);
    });

    test('approval evidence fires once, needsApproval not auto-approved',
        () async {
      _gate(open: true, channels: const {AccountChannel.muse});
      var fired = 0;
      await expectLater(
        MuseSender.sendOnce(
          _acct('m4b-appr', AccountChannel.muse),
          'hi',
          nodeId: 'n1',
          transport: (a, {required prompt, required nodeId}) async => (
            lines: [
              _ev('delta.text_append', {'text': '部分'}),
              _ev('sentinel.approval_request', {'approval_id': 'ap9'}),
            ],
            approvalJson:
                jsonEncode({'items': [{'approval_id': 'ap9', 'status': 'pending'}]}),
          ),
          onAccepted: () async => fired++,
        ),
        throwsA(isA<MuseSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.submitted)
            .having((e) => e.needsApproval, 'na', isTrue)
            .having((e) => e.partialText, 'p', '部分')),
      );
      expect(fired, 1);
    });

    test('onAccepted persist failure: submitted, partial kept', () async {
      _gate(open: true, channels: const {AccountChannel.muse});
      var fired = 0;
      await expectLater(
        MuseSender.sendOnce(
          _acct('m4b-persist', AccountChannel.muse),
          'hi',
          nodeId: 'n1',
          transport: _museHappy(),
          onAccepted: () async {
            fired++;
            throw StateError('OUTBOX_PERSIST_FAILED');
          },
        ),
        throwsA(isA<MuseSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.submitted)
            .having((e) => e.partialText, 'p', '回复')),
      );
      expect(fired, 1);
    });

    test('gate flip in flight: accepted once, unknown not success', () async {
      _gate(open: true, channels: const {AccountChannel.muse});
      var fired = 0;
      await expectLater(
        MuseSender.sendOnce(
          _acct('m4b-flip', AccountChannel.muse),
          'hi',
          nodeId: 'n1',
          transport: _museHappy(onCall: () => _gate(open: false)),
          onAccepted: () async => fired++,
        ),
        throwsA(isA<MuseSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.unknown)
            .having((e) => e.partialText, 'p', '回复')),
      );
      expect(fired, 1);
    });

    test('sendWithAntiBan gate closed zero egress; open fires once', () async {
      final store = await _store();
      await store.seedForTest(_acct('m4b-full', AccountChannel.muse));
      var calls = 0;
      var fired = 0;
      await expectLater(
        MuseSender.sendWithAntiBan(store, 'm4b-full', 'hi',
            transport: _museHappy(onCall: () => calls++),
            onAccepted: () async => fired++),
        throwsA(isA<AccountGateClosedException>()),
      );
      expect(calls, 0);
      expect(fired, 0);
      _gate(open: true, channels: const {AccountChannel.muse});
      final text = await MuseSender.sendWithAntiBan(store, 'm4b-full', 'hi',
          transport: _museHappy(onCall: () => calls++),
          onAccepted: () async => fired++);
      expect(text, '回复');
      expect(calls, 1);
      expect(fired, 1);
    });
  });

  group('Dot onAccepted', () {
    test('acked fires exactly once, reply returned', () async {
      _gate(open: true, channels: const {AccountChannel.dot});
      var fired = 0;
      final text = await DotSender.sendOnce(
        _acct('d4b-happy', AccountChannel.dot),
        'hi',
        transport: _dotResult(),
        onAccepted: () async => fired++,
      );
      expect(text, '回复');
      expect(fired, 1);
    });

    test('no ack but success text is acceptance evidence: fires once',
        () async {
      _gate(open: true, channels: const {AccountChannel.dot});
      var fired = 0;
      final text = await DotSender.sendOnce(
        _acct('d4b-noack', AccountChannel.dot),
        'hi',
        transport: _dotResult(acked: false),
        onAccepted: () async => fired++,
      );
      expect(text, '回复');
      // 成功终态文本本身是受理证据(同 Cue):无 ack 也恰一次
      // 落盘,executor 零触发守卫下不得假成功返回。
      expect(fired, 1);
    });

    test('gate closed default: injected transport zero egress, no fire',
        () async {
      var calls = 0;
      var fired = 0;
      await expectLater(
        DotSender.sendOnce(
          _acct('d4b-gate', AccountChannel.dot),
          'hi',
          transport: _dotResult(onCall: () => calls++),
          onAccepted: () async => fired++,
        ),
        throwsA(isA<DotSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)),
      );
      expect(calls, 0);
      expect(fired, 0);
    });

    test('production transport unwired: fail-closed notSubmitted', () async {
      _gate(open: true, channels: const {AccountChannel.dot});
      var fired = 0;
      await expectLater(
        DotSender.sendOnce(
          _acct('d4b-prod', AccountChannel.dot),
          'hi',
          onAccepted: () async => fired++,
        ),
        throwsA(isA<DotSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)
            .having((e) => e.message, 'm',
                contains('DOT_PROTOCOL_NOT_WIRED'))),
      );
      expect(fired, 0);
    });

    test('PRE never fires; POST fires once; unknown never fires', () async {
      _gate(open: true, channels: const {AccountChannel.dot});
      DotTransport failing(String code) =>
          (a, {required prompt, required msgId, required sentAtMs}) async =>
              throw StateError(code);
      var fired = 0;
      await expectLater(
        DotSender.sendOnce(_acct('d4b-pre', AccountChannel.dot), 'hi',
            transport: failing('PRE_DOT_NO_SESSION'),
            onAccepted: () async => fired++),
        throwsA(isA<DotSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)),
      );
      expect(fired, 0);
      await expectLater(
        DotSender.sendOnce(_acct('d4b-unk', AccountChannel.dot), 'hi',
            transport: failing('socket died'),
            onAccepted: () async => fired++),
        throwsA(isA<DotSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.unknown)),
      );
      expect(fired, 0);
      await expectLater(
        DotSender.sendOnce(_acct('d4b-post', AccountChannel.dot), 'hi',
            transport: failing('POST_DOT_STREAM_DIED'),
            onAccepted: () async => fired++),
        throwsA(isA<DotSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.submitted)),
      );
      expect(fired, 1);
    });

    test('acked error/empty/unfinished: fire once, submitted', () async {
      _gate(open: true, channels: const {AccountChannel.dot});
      var fired = 0;
      for (final t in [
        _dotResult(text: '部分', errorMessage: 'rate limited'),
        _dotResult(text: ''),
        _dotResult(text: '部分', finished: false),
      ]) {
        await expectLater(
          DotSender.sendOnce(_acct('d4b-err', AccountChannel.dot), 'hi',
              transport: t, onAccepted: () async => fired++),
          throwsA(isA<DotSendException>()
              .having((e) => e.outcome, 'o', TurnOutcome.submitted)),
        );
      }
      expect(fired, 3);
    });

    test('onAccepted persist failure: submitted, partial kept', () async {
      _gate(open: true, channels: const {AccountChannel.dot});
      var fired = 0;
      await expectLater(
        DotSender.sendOnce(
          _acct('d4b-persist', AccountChannel.dot),
          'hi',
          transport: _dotResult(),
          onAccepted: () async {
            fired++;
            throw StateError('OUTBOX_PERSIST_FAILED');
          },
        ),
        throwsA(isA<DotSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.submitted)
            .having((e) => e.partialText, 'p', '回复')),
      );
      expect(fired, 1);
    });

    test('gate flip in flight: accepted once, unknown not success', () async {
      _gate(open: true, channels: const {AccountChannel.dot});
      var fired = 0;
      await expectLater(
        DotSender.sendOnce(
          _acct('d4b-flip', AccountChannel.dot),
          'hi',
          transport: _dotResult(onCall: () => _gate(open: false)),
          onAccepted: () async => fired++,
        ),
        throwsA(isA<DotSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.unknown)
            .having((e) => e.partialText, 'p', '回复')),
      );
      expect(fired, 1);
    });

    test('userAttested/quota unknown/quota>=85 refuse zero egress', () async {
      _gate(open: true, channels: const {AccountChannel.dot});
      var calls = 0;
      for (final a in [
        _acct('d4b-att', AccountChannel.dot,
            source: AuthSource.userAttested),
        _acct('d4b-qunk', AccountChannel.dot, quota: null),
        _acct('d4b-q85', AccountChannel.dot, quota: 85),
      ]) {
        await expectLater(
          DotSender.sendOnce(a, 'hi',
              transport: _dotResult(onCall: () => calls++)),
          throwsA(isA<DotSendException>()
              .having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)),
        );
      }
      expect(calls, 0);
    });

    test('sendWithAntiBan gate closed zero egress; open still fail-closed '
        'until quota source lands', () async {
      final store = await _store();
      await store.seedForTest(_acct('d4b-full', AccountChannel.dot));
      var calls = 0;
      var fired = 0;
      await expectLater(
        DotSender.sendWithAntiBan(store, 'd4b-full', 'hi',
            transport: _dotResult(onCall: () => calls++),
            onAccepted: () async => fired++),
        throwsA(isA<AccountGateClosedException>()),
      );
      expect(calls, 0);
      _gate(open: true, channels: const {AccountChannel.dot});
      // 中央 health/validQuotaSource 尚无 dot 分支(并行切片):
      // 完整一轮 fail-closed 未提交,注入 transport 零出站。
      await expectLater(
        DotSender.sendWithAntiBan(store, 'd4b-full', 'hi',
            transport: _dotResult(onCall: () => calls++),
            onAccepted: () async => fired++),
        throwsA(isA<DotSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)),
      );
      expect(calls, 0);
      expect(fired, 0);
    });
  });

  test('executor registration: verified only, sendWithAccepted wired',
      () async {
    final store = await _store();
    registerMuseExecutors(store, [_acct('m4b-reg', AccountChannel.muse)]);
    registerDotExecutors(store, [
      _acct('d4b-reg', AccountChannel.dot),
      _acct('d4b-att2', AccountChannel.dot,
          source: AuthSource.userAttested),
    ]);
    addTearDown(() {
      MemberExecutorRegistry.unregister('m4b-reg', MemberKind.accountChannel);
      MemberExecutorRegistry.unregister('d4b-reg', MemberKind.accountChannel);
    });
    expect(MemberExecutorRegistry.isReady('m4b-reg', MemberKind.accountChannel),
        isTrue);
    expect(MemberExecutorRegistry.isReady('d4b-reg', MemberKind.accountChannel),
        isTrue);
    expect(
        MemberExecutorRegistry.isReady('d4b-att2', MemberKind.accountChannel),
        isFalse);
    // 门关默认经执行器派发 onAccepted:零出站拒发,不降级。
    var fired = 0;
    await expectLater(
      MemberExecutorRegistry.dispatch(
        'm4b-reg',
        MemberKind.accountChannel,
        'hi',
        channel: AccountChannel.muse,
        onAccepted: () async => fired++,
      ),
      throwsA(isA<AccountGateClosedException>()),
    );
    expect(fired, 0);
  });
}
