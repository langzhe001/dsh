// Phase4a slice D:Hark+Cue sendWithAccepted 接线负例。
// onAccepted 恰一次且只在确认受理时触发(Hark POST 2xx 非
// 错误体/Cue ack 或 POST_ 证据),落盘失败中止不重发,确知
// 未受理不触发且 outbox 回 pending,accepted 不可逆同键零
// 重发,未实现渠道 fail-closed 不降级,开关默认关零出站,
// gate epoch 翻转复查。无网络/登录:transport 全注入假件。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord _acct(String id, AccountChannel channel) => AccountRecord(
  id: id,
  channel: channel,
  label: 'x-$id',
  profileId: 'p-$id',
  enabled: true,
  authenticated: true,
  authSource: AuthSource.verified,
  authCookieExact: true,
  riskAcknowledgedMs: 1,
  quotaUsedPercent: 10,
  quotaSource: channel == AccountChannel.cue ? 'fetched' : 'manual',
  quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
  createdMs: 1,
);

var _epoch = 4000;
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

String _snapshot() => jsonEncode({
  'frames': [
    jsonEncode({
      'type': 'snapshot',
      'data': {'messages': const []},
    }),
  ],
});

String _replyFrame() => jsonEncode({
  'frames': [
    jsonEncode({
      'type': 'patches',
      'data': [
        {
          'op': 'message_add',
          'value': {
            'id': 'new-reply',
            'role': 'assistant',
            'content': '新回复',
            'isStreaming': false,
          },
        },
      ],
    }),
  ],
});

/// Hark 假 transport:记录出站序,POST 结果可脚本化。
class _HarkFake {
  _HarkFake({this.postStatus = 200, this.postPollStatus = 200});
  int postStatus;
  int postPollStatus;
  final calls = <String>[];
  int get posts => calls.where((c) => c.startsWith('POST')).length;
  var _awaitingBaseline = true;

  Future<(int, String)> call(
    AccountRecord a, {
    required String method,
    required String path,
    Map<String, String> query = const {},
    String? body,
  }) async {
    calls.add('$method $path');
    if (path.endsWith('/conversations/main')) {
      _awaitingBaseline = true;
      return (200, jsonEncode({'conversationId': 'cid-1'}));
    }
    if (path.endsWith('/messages/send')) {
      return (postStatus, postStatus == 200 ? '{}' : 'err');
    }
    if (_awaitingBaseline) {
      _awaitingBaseline = false;
      return (200, _snapshot());
    }
    if (postPollStatus != 200) return (postPollStatus, 'expired');
    return (200, _replyFrame());
  }
}

String _cueFrame(Map<String, dynamic> payload) =>
    '42${jsonEncode(['message', payload])}';

Map<String, dynamic> _cueEvent(Map<String, dynamic> ev) => {
  'type': 'event',
  'sessionId': 'sess-1',
  'event': ev,
};

CueTransport _cueHappy({void Function()? onCall}) =>
    (a, {required prompt, required msgId, required sentAtMs}) async {
      onCall?.call();
      return (
        sessionUid: 'sess-1',
        frames: [
          _cueFrame(_cueEvent({'type': 'chat', 'id': msgId, 'sender': 'user', 'timestamp': sentAtMs + 1})),
          _cueFrame(_cueEvent({'type': 'chat', 'id': 'a1', 'sender': 'assistant', 'timestamp': sentAtMs + 2, 'content': '回复'})),
          _cueFrame(_cueEvent({'type': 'statusUpdate', 'agentStatus': 'stopped', 'timestamp': sentAtMs + 3})),
        ],
      );
    };

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final registered = <(String, MemberKind)>[];

  void register(MemberExecutor e) {
    registered.add((e.id, e.kind));
    MemberExecutorRegistry.register(e);
  }

  setUp(() {
    AccountProviderRegistry.clearForTest();
    _gate(open: false);
  });
  tearDown(() {
    for (final (id, kind) in registered) {
      MemberExecutorRegistry.unregister(id, kind);
    }
    registered.clear();
    AccountProviderRegistry.clearForTest();
    _gate(open: false);
  });

  test('capability: only hark/cue/muse/xiaodou declare supportsOnAccepted',
      () {
    // 期4b/4d 接线后 muse/xiaodou 同声明;dot 协议未接线恒 false。
    const declared = {
      AccountChannel.hark,
      AccountChannel.cue,
      AccountChannel.muse,
      AccountChannel.xiaodou,
    };
    expect(HarkSender.capability.supportsOnAccepted, isTrue);
    for (final c in AccountChannel.values) {
      expect(defaultCapabilityDescriptors[c]!.supportsOnAccepted,
          declared.contains(c),
          reason: '$c');
    }
  });

  group('Hark onAccepted', () {
    test('fires exactly once at POST acceptance, before reply polling', () async {
      _gate(open: true, channels: const {AccountChannel.hark});
      final fake = _HarkFake();
      var fired = 0;
      var callsAtFire = -1;
      final text = await HarkSender.sendOnce(
        _acct('h4a-happy', AccountChannel.hark),
        'hi',
        transport: fake.call,
        pollInterval: const Duration(milliseconds: 1),
        onAccepted: () async {
          fired++;
          callsAtFire = fake.calls.length;
        },
      );
      expect(text, '新回复');
      expect(fired, 1);
      // main + baseline poll + POST 已出站,回复轮询尚未开始。
      expect(callsAtFire, 3);
      expect(fake.posts, 1);
    });

    test('definite reject / 5xx unknown: never fires', () async {
      _gate(open: true, channels: const {AccountChannel.hark});
      for (final (status, outcome) in [
        (429, TurnOutcome.notSubmitted),
        (500, TurnOutcome.unknown),
      ]) {
        final fake = _HarkFake(postStatus: status);
        var fired = 0;
        await expectLater(
          HarkSender.sendOnce(
            _acct('h4a-$status', AccountChannel.hark),
            'hi',
            transport: fake.call,
            pollInterval: const Duration(milliseconds: 1),
            onAccepted: () async => fired++,
          ),
          throwsA(isA<HarkSendException>().having((e) => e.outcome, 'o', outcome)),
        );
        expect(fired, 0, reason: 'HTTP $status');
        expect(fake.posts, 1);
      }
    });

    test('onAccepted persist failure aborts before polling, submitted', () async {
      _gate(open: true, channels: const {AccountChannel.hark});
      final fake = _HarkFake();
      var fired = 0;
      await expectLater(
        HarkSender.sendOnce(
          _acct('h4a-persist', AccountChannel.hark),
          'hi',
          transport: fake.call,
          pollInterval: const Duration(milliseconds: 1),
          onAccepted: () async {
            fired++;
            throw StateError('OUTBOX_PERSIST_FAILED');
          },
        ),
        throwsA(isA<HarkSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.submitted)),
      );
      expect(fired, 1);
      expect(fake.calls, hasLength(3)); // 无回复轮询出站
    });

    test('gate closed default: sendWithAntiBan zero egress, no fire', () async {
      final store = await _store();
      await store.seedForTest(_acct('h4a-gate', AccountChannel.hark));
      final fake = _HarkFake();
      var fired = 0;
      await expectLater(
        HarkSender.sendWithAntiBan(store, 'h4a-gate', 'hi',
            transport: fake.call, onAccepted: () async => fired++),
        throwsA(isA<AccountGateClosedException>()),
      );
      expect(fake.calls, isEmpty);
      expect(fired, 0);
    });
  });

  group('Cue onAccepted', () {
    test('ack evidence fires exactly once, reply returned', () async {
      _gate(open: true, channels: const {AccountChannel.cue});
      var fired = 0;
      final text = await CueSender.sendOnce(
        _acct('c4a-happy', AccountChannel.cue),
        'hi',
        transport: _cueHappy(),
        nowMs: 20000,
        onAccepted: () async => fired++,
      );
      expect(text, '回复');
      expect(fired, 1);
    });

    test('PRE never fires; POST fires once; no-ack empty never fires', () async {
      _gate(open: true, channels: const {AccountChannel.cue});
      CueTransport failing(String code) =>
          (a, {required prompt, required msgId, required sentAtMs}) async =>
              throw StateError(code);
      var fired = 0;
      await expectLater(
        CueSender.sendOnce(_acct('c4a-pre', AccountChannel.cue), 'hi',
            transport: failing('PRE_CUE_NO_SESSION'),
            onAccepted: () async => fired++),
        throwsA(isA<CueSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)),
      );
      expect(fired, 0);
      await expectLater(
        CueSender.sendOnce(_acct('c4a-post', AccountChannel.cue), 'hi',
            transport: failing('POST_CUE_STREAM_DIED'),
            onAccepted: () async => fired++),
        throwsA(isA<CueSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.submitted)),
      );
      expect(fired, 1);
      await expectLater(
        CueSender.sendOnce(_acct('c4a-empty', AccountChannel.cue), 'hi',
            transport: (a, {required prompt, required msgId, required sentAtMs}) async =>
                (sessionUid: 'sess-1', frames: const <String>[]),
            nowMs: 20000,
            onAccepted: () async => fired++),
        throwsA(isA<CueSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.submitted)),
      );
      expect(fired, 1); // 无 ack 证据不冒充受理
    });

    test('onAccepted persist failure: submitted, partial kept, no success', () async {
      _gate(open: true, channels: const {AccountChannel.cue});
      var fired = 0;
      await expectLater(
        CueSender.sendOnce(
          _acct('c4a-persist', AccountChannel.cue),
          'hi',
          transport: _cueHappy(),
          nowMs: 20000,
          onAccepted: () async {
            fired++;
            throw StateError('OUTBOX_PERSIST_FAILED');
          },
        ),
        throwsA(isA<CueSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.submitted)
            .having((e) => e.partialText, 'p', '回复')),
      );
      expect(fired, 1);
    });

    test('gate closed default: production sendOnce zero egress, no fire', () async {
      var fired = 0;
      await expectLater(
        CueSender.sendOnce(_acct('c4a-gate', AccountChannel.cue), 'hi',
            onAccepted: () async => fired++),
        throwsA(isA<CueSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)),
      );
      expect(fired, 0);
    });

    test('gate flip in flight: accepted persisted once, unknown not success',
        () async {
      _gate(open: true, channels: const {AccountChannel.cue});
      final store = await _store();
      await store.seedForTest(_acct('c4a-flip', AccountChannel.cue));
      var fired = 0;
      final transport = _cueHappy(onCall: () => _gate(open: false));
      await expectLater(
        CueSender.sendWithAntiBan(store, 'c4a-flip', 'hi',
            transport: transport, onAccepted: () async => fired++),
        throwsA(isA<CueSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.unknown)
            .having((e) => e.partialText, 'p', '回复')),
      );
      expect(fired, 1);
    });
  });

  group('registry contract', () {
    test('unimplemented channel fail-closed; gate closed beats unsupported',
        () async {
      var fired = 0;
      // 门关默认:先门拒,不暴露未实现判定。
      await expectLater(
        AccountProviderRegistry.sendWithAccepted(
            AccountChannel.instinct, 'x1', 'hi',
            onAccepted: () async => fired++),
        throwsA(isA<AccountGateClosedException>()),
      );
      _gate(open: true, channels: const {AccountChannel.instinct});
      await expectLater(
        AccountProviderRegistry.sendWithAccepted(
            AccountChannel.instinct, 'x1', 'hi',
            onAccepted: () async => fired++),
        throwsA(isA<StateError>().having((e) => e.message, 'm',
            'PROVIDER_ON_ACCEPTED_UNSUPPORTED:instinct')),
      );
      expect(fired, 0);
      // 伪造描述符声明支持:注册期能力天花板直接拒绝
      // (PROVIDER_CAPABILITY_EXCEEDS_DEFAULT),不待派发。
      final store = await _store();
      expect(
        () => AccountProviderRegistry.register(StoreAccountChannelProvider(
          AccountChannel.grok,
          store,
          capability: const ProviderCapabilityDescriptor(
            channel: AccountChannel.grok,
            supportsOnAccepted: true,
          ),
        )),
        throwsA(isA<ArgumentError>().having((e) => e.message, 'm',
            'PROVIDER_CAPABILITY_EXCEEDS_DEFAULT')),
      );
      _gate(open: true, channels: const {AccountChannel.grok});
      await expectLater(
        AccountProviderRegistry.sendWithAccepted(
            AccountChannel.grok, 'm1', 'hi',
            onAccepted: () async => fired++),
        throwsA(isA<StateError>().having((e) => e.message, 'm',
            'PROVIDER_ON_ACCEPTED_UNSUPPORTED:grok')),
      );
      expect(fired, 0);
    });

    test('hark provider dispatches to executor sendWithAccepted only', () async {
      _gate(open: true, channels: const {AccountChannel.hark});
      final store = await _store();
      await store.seedForTest(_acct('h4a-reg', AccountChannel.hark));
      AccountProviderRegistry.register(
          StoreAccountChannelProvider(AccountChannel.hark, store));
      var legacy = 0;
      register(MemberExecutor(
        id: 'h4a-reg',
        kind: MemberKind.accountChannel,
        send: (p, {reservation}) async {
          legacy++;
          return 'legacy';
        },
      ));
      // 执行器未实现受理面:发送前拒绝,不降级 legacy。
      await expectLater(
        AccountProviderRegistry.sendWithAccepted(
            AccountChannel.hark, 'h4a-reg', 'hi',
            onAccepted: () async {}),
        throwsA(isA<StateError>().having((e) => e.message, 'm',
            startsWith('EXECUTOR_ON_ACCEPTED_UNSUPPORTED'))),
      );
      expect(legacy, 0);
      var fired = 0;
      register(MemberExecutor(
        id: 'h4a-reg',
        kind: MemberKind.accountChannel,
        send: (p, {reservation}) async {
          legacy++;
          return 'legacy';
        },
        sendWithAccepted: (p, {reservation, required onAccepted}) async {
          await onAccepted();
          return 'accepted-ok';
        },
      ));
      final text = await AccountProviderRegistry.sendWithAccepted(
          AccountChannel.hark, 'h4a-reg', 'hi',
          onAccepted: () async => fired++);
      expect(text, 'accepted-ok');
      expect(fired, 1);
      expect(legacy, 0);
    });
  });

  group('orchestrator outbox wiring', () {
    late Outbox outbox;
    setUp(() async {
      SharedPreferences.setMockInitialValues({});
      final prefs = await SharedPreferences.getInstance();
      Outbox.simulateRestartForTest();
      outbox = Outbox(prefs: prefs);
    });

    ResolvedTarget target(String id, AccountChannel channel) => ResolvedTarget(
          RegistryMember.forTest(
            id: id,
            kind: MemberKind.accountChannel,
            label: id,
            channel: channel,
            account: _acct(id, channel),
            executorReady: true,
          ),
          null,
          channel: channel,
        );

    test('hark accepted irreversible: same key zero resend', () async {
      _gate(open: true, channels: const {AccountChannel.hark});
      final fake = _HarkFake();
      register(MemberExecutor(
        id: 'h4a-ob',
        kind: MemberKind.accountChannel,
        send: (p, {reservation}) async => 'legacy',
        sendWithAccepted: (p, {reservation, required onAccepted}) =>
            HarkSender.sendOnce(_acct('h4a-ob', AccountChannel.hark), p,
                transport: fake.call,
                pollInterval: const Duration(milliseconds: 1),
                onAccepted: onAccepted),
      ));
      final r1 = await Orchestrator.dispatchOnce(
          outbox: outbox,
          idempotencyKey: 'k-hark',
          target: target('h4a-ob', AccountChannel.hark),
          prompt: 'hi');
      expect(r1.text, '新回复');
      expect(r1.state, OutboxState.accepted);
      final r2 = await Orchestrator.dispatchOnce(
          outbox: outbox,
          idempotencyKey: 'k-hark',
          target: target('h4a-ob', AccountChannel.hark),
          prompt: 'hi');
      expect(r2.error, isA<OutboxNotResentException>());
      expect(fake.posts, 1);
    });

    test('hark notSubmitted returns pending and same key can retry', () async {
      _gate(open: true, channels: const {AccountChannel.hark});
      final fake = _HarkFake(postStatus: 429);
      register(MemberExecutor(
        id: 'h4a-retry',
        kind: MemberKind.accountChannel,
        send: (p, {reservation}) async => 'legacy',
        sendWithAccepted: (p, {reservation, required onAccepted}) =>
            HarkSender.sendOnce(_acct('h4a-retry', AccountChannel.hark), p,
                transport: fake.call,
                pollInterval: const Duration(milliseconds: 1),
                onAccepted: onAccepted),
      ));
      final r1 = await Orchestrator.dispatchOnce(
          outbox: outbox,
          idempotencyKey: 'k-retry',
          target: target('h4a-retry', AccountChannel.hark),
          prompt: 'hi');
      expect(r1.state, OutboxState.pending);
      expect(outbox.canSend('k-retry'), isTrue);
      fake.postStatus = 200;
      final r2 = await Orchestrator.dispatchOnce(
          outbox: outbox,
          idempotencyKey: 'k-retry',
          target: target('h4a-retry', AccountChannel.hark),
          prompt: 'hi');
      expect(r2.text, '新回复');
      expect(r2.state, OutboxState.accepted);
      expect(fake.posts, 2);
    });

    test('hark accepted then poll auth fail: noReply, zero resend', () async {
      _gate(open: true, channels: const {AccountChannel.hark});
      final fake = _HarkFake(postPollStatus: 401);
      register(MemberExecutor(
        id: 'h4a-noreply',
        kind: MemberKind.accountChannel,
        send: (p, {reservation}) async => 'legacy',
        sendWithAccepted: (p, {reservation, required onAccepted}) =>
            HarkSender.sendOnce(_acct('h4a-noreply', AccountChannel.hark), p,
                transport: fake.call,
                pollInterval: const Duration(milliseconds: 1),
                onAccepted: onAccepted),
      ));
      final r1 = await Orchestrator.dispatchOnce(
          outbox: outbox,
          idempotencyKey: 'k-noreply',
          target: target('h4a-noreply', AccountChannel.hark),
          prompt: 'hi');
      expect(r1.state, OutboxState.noReply);
      final r2 = await Orchestrator.dispatchOnce(
          outbox: outbox,
          idempotencyKey: 'k-noreply',
          target: target('h4a-noreply', AccountChannel.hark),
          prompt: 'hi');
      expect(r2.error, isA<OutboxNotResentException>());
      expect(fake.posts, 1);
    });

    test('cue accepted via ack; same key zero resend', () async {
      _gate(open: true, channels: const {AccountChannel.cue});
      var transportCalls = 0;
      register(MemberExecutor(
        id: 'c4a-ob',
        kind: MemberKind.accountChannel,
        send: (p, {reservation}) async => 'legacy',
        sendWithAccepted: (p, {reservation, required onAccepted}) =>
            CueSender.sendOnce(_acct('c4a-ob', AccountChannel.cue), p,
                transport: _cueHappy(onCall: () => transportCalls++),
                // 重复触发守卫已移执行器层且抛错(phase06c 锁),
                // 此处只验 ack 落盘 + 同 key 零重发。
                onAccepted: onAccepted),
      ));
      final r1 = await Orchestrator.dispatchOnce(
          outbox: outbox,
          idempotencyKey: 'k-cue',
          target: target('c4a-ob', AccountChannel.cue),
          prompt: 'hi');
      expect(r1.text, '回复');
      expect(r1.state, OutboxState.accepted);
      final r2 = await Orchestrator.dispatchOnce(
          outbox: outbox,
          idempotencyKey: 'k-cue',
          target: target('c4a-ob', AccountChannel.cue),
          prompt: 'hi');
      expect(r2.error, isA<OutboxNotResentException>());
      expect(transportCalls, 1);
    });
  });
}
