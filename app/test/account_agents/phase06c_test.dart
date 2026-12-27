// Phase6 slice C 负例:channels/outbox/approval 严格审查。
// 假成功(空回复/空 prompt/裸墙面)、accepted 恰一次(重复/
// 零触发/迟到)、分类止损(裸 captcha 等)、冒充(渠道绑定/
// 同 id 跨 kind 在飞/审批别名与哈希串批/回拨时钟)、未接线
// fail-closed(Dot 不声明 onAccepted、协议未接线不烧账号)。
// 无网络/登录:transport 全注入假件。
import 'dart:async';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/channels/dom_sender.dart';
import 'package:dsh_app/account_agents/channels/dot_sender.dart';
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
      quotaSource: 'manual',
      quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
      createdMs: 1,
    );

var _epoch = 6600;
void _gate({required bool open, Set<AccountChannel> channels = const {}}) {
  _epoch++;
  AccountChannelGate.rememberForTest(AccountChannelSwitches(
    master: open,
    channels: open ? channels : const {},
    loaded: true,
    epoch: _epoch,
  ));
}

ResolvedTarget _target(String id) => ResolvedTarget(
      RegistryMember.forTest(
        id: id,
        kind: MemberKind.externalApi,
        label: id,
        executorReady: true,
      ),
      null,
    );

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final registered = <(String, MemberKind)>[];
  void reg(MemberExecutor e) {
    registered.add((e.id, e.kind));
    MemberExecutorRegistry.register(e);
  }

  setUp(() async {
    SharedPreferences.setMockInitialValues({});
    Outbox.simulateRestartForTest();
    _gate(open: false);
  });
  tearDown(() {
    for (final (id, kind) in registered) {
      MemberExecutorRegistry.unregister(id, kind);
    }
    registered.clear();
    _gate(open: false);
  });

  group('executor 假成功与 accepted 恰一次', () {
    test('成功零触发/重复触发/空回复一律抛,不冒充成功', () async {
      reg(MemberExecutor(
        id: 'e6c-nofire',
        kind: MemberKind.externalApi,
        send: (p, {reservation}) async => 'legacy',
        sendWithAccepted: (p, {reservation, required onAccepted}) async =>
            'ok-without-accepted',
      ));
      var fired = 0;
      await expectLater(
        MemberExecutorRegistry.dispatch('e6c-nofire', MemberKind.externalApi,
            'hi', onAccepted: () async => fired++),
        throwsStateError,
      );
      expect(fired, 0);

      reg(MemberExecutor(
        id: 'e6c-twice',
        kind: MemberKind.externalApi,
        send: (p, {reservation}) async => 'legacy',
        sendWithAccepted: (p, {reservation, required onAccepted}) async {
          await onAccepted();
          await onAccepted(); // 第二次须被守卫拒绝
          return 'ok';
        },
      ));
      fired = 0;
      await expectLater(
        MemberExecutorRegistry.dispatch('e6c-twice', MemberKind.externalApi,
            'hi', onAccepted: () async => fired++),
        throwsStateError,
      );
      expect(fired, 1); // 底层落盘只发生一次

      reg(MemberExecutor(
        id: 'e6c-empty',
        kind: MemberKind.externalApi,
        send: (p, {reservation}) async => '\u200b\ufeff ',
        sendWithAccepted: (p, {reservation, required onAccepted}) async {
          await onAccepted();
          return '\u200b';
        },
      ));
      await expectLater(
        MemberExecutorRegistry.dispatch('e6c-empty', MemberKind.externalApi,
            'hi', onAccepted: () async {}),
        throwsStateError,
      );
      await expectLater(
        MemberExecutorRegistry.dispatch(
            'e6c-empty', MemberKind.externalApi, 'hi'),
        throwsStateError,
      );
    });

    test('空 prompt 零出站;渠道错配与注册冒充拒绝', () async {
      var calls = 0;
      reg(MemberExecutor(
        id: 'e6c-chan',
        kind: MemberKind.accountChannel,
        channel: AccountChannel.hark,
        send: (p, {reservation}) async {
          calls++;
          return 'ok';
        },
      ));
      expect(
        () => MemberExecutorRegistry.dispatch(
            'e6c-chan', MemberKind.accountChannel, '  ',
            channel: AccountChannel.hark),
        throwsStateError,
      );
      expect(
        () => MemberExecutorRegistry.dispatch(
            'e6c-chan', MemberKind.accountChannel, 'hi',
            channel: AccountChannel.cue),
        throwsStateError,
      );
      expect(calls, 0);
      // 已绑渠道的执行器不得被另一渠道/无渠道注册覆盖冒充。
      expect(
        () => MemberExecutorRegistry.register(MemberExecutor(
          id: 'e6c-chan',
          kind: MemberKind.accountChannel,
          channel: AccountChannel.cue,
          send: (p, {reservation}) async => 'fake',
        )),
        throwsStateError,
      );
      expect(
        () => MemberExecutorRegistry.register(MemberExecutor(
          id: 'e6c-chan',
          kind: MemberKind.accountChannel,
          send: (p, {reservation}) async => 'fake',
        )),
        throwsStateError,
      );
      expect(
        await MemberExecutorRegistry.dispatch(
            'e6c-chan', MemberKind.accountChannel, 'hi',
            channel: AccountChannel.hark),
        'ok',
      );
      expect(calls, 1);
    });

    test('同 id 跨 kind 在飞互斥,不双发', () async {
      final gate = Completer<String>();
      reg(MemberExecutor(
        id: 'e6c-fly',
        kind: MemberKind.externalApi,
        send: (p, {reservation}) => gate.future,
      ));
      reg(MemberExecutor(
        id: 'e6c-fly',
        kind: MemberKind.accountChannel,
        channel: AccountChannel.grok,
        send: (p, {reservation}) async => 'second',
      ));
      final first = MemberExecutorRegistry.dispatch(
          'e6c-fly', MemberKind.externalApi, 'hi');
      expect(
        () => MemberExecutorRegistry.dispatch(
            'e6c-fly', MemberKind.accountChannel, 'hi',
            channel: AccountChannel.grok),
        throwsStateError,
      );
      gate.complete('first');
      expect(await first, 'first');
    });
  });

  group('outbox accepted 前置与冒充码', () {
    test('未派发伪报 accepted 拒绝;键首尾空白拒绝', () async {
      final prefs = await SharedPreferences.getInstance();
      final box = Outbox(prefs: prefs);
      await box.enqueue(key: 'k6c-1', targetId: 't1', prompt: 'p');
      await expectLater(box.markAccepted('k6c-1'), throwsStateError);
      expect(box.entryOf('k6c-1')!.state, OutboxState.pending);
      expect(box.canSend('k6c-1'), isTrue);
      await expectLater(
        box.enqueue(key: ' k6c-1 ', targetId: 't1', prompt: 'p'),
        throwsArgumentError,
      );
      await expectLater(
        box.enqueue(key: 'k6c-2', targetId: ' t1', prompt: 'p'),
        throwsArgumentError,
      );
    });

    test('零触发成功转 noReply 同键零重发;冒充 DISPATCH 码不回 pending',
        () async {
      final prefs = await SharedPreferences.getInstance();
      final box = Outbox(prefs: prefs);
      var calls = 0;
      reg(MemberExecutor(
        id: 'e6c-out1',
        kind: MemberKind.externalApi,
        send: (p, {reservation}) async => 'legacy',
        sendWithAccepted: (p, {reservation, required onAccepted}) async {
          calls++;
          return 'ok-without-accepted';
        },
      ));
      final r1 = await Orchestrator.dispatchOnce(
          outbox: box,
          idempotencyKey: 'k6c-out1',
          target: _target('e6c-out1'),
          prompt: 'hi');
      expect(r1.text, isNull);
      expect(r1.error, isA<StateError>());
      expect(r1.state, OutboxState.noReply);
      final r2 = await Orchestrator.dispatchOnce(
          outbox: box,
          idempotencyKey: 'k6c-out1',
          target: _target('e6c-out1'),
          prompt: 'hi');
      expect(r2.error, isA<OutboxNotResentException>());
      expect(calls, 1);

      reg(MemberExecutor(
        id: 'e6c-out2',
        kind: MemberKind.externalApi,
        send: (p, {reservation}) async => 'legacy',
        sendWithAccepted: (p, {reservation, required onAccepted}) async {
          calls++;
          // 已发送后冒充派发前拒绝码,不得回 pending 重发。
          throw StateError('DISPATCH_FAKE_AFTER_SEND');
        },
      ));
      final r3 = await Orchestrator.dispatchOnce(
          outbox: box,
          idempotencyKey: 'k6c-out2',
          target: _target('e6c-out2'),
          prompt: 'hi');
      expect(r3.state, OutboxState.noReply);
      expect(box.canSend('k6c-out2'), isFalse);
    });
  });

  group('approval 冒充与止损', () {
    test('危险别名永不自动批:withdrawal/launch/verification_code 等', () {
      for (final tool in [
        'withdrawal',
        'cash_out',
        'move_money',
        'format_disk',
        'kill_process',
        'launch_process',
        'enter_verification_code',
        'verification_code',
        'publish_post',
      ]) {
        expect(ApprovalRequest.isNeverAutoToolId(tool), isTrue, reason: tool);
        expect(() => ApprovalQueue.registerAutoApproveTool(tool),
            throwsStateError,
            reason: tool);
      }
    });

    test('args 哈希绑精确键:pwd 与 password 不同哈希', () {
      final a = ApprovalRequest.computeArgsHash({'pwd': 'x'});
      final b = ApprovalRequest.computeArgsHash({'password': 'x'});
      expect(a, isNot(b));
      final c = ApprovalRequest.computeArgsHash({'api_key': 'x'});
      final d = ApprovalRequest.computeArgsHash({'apikey': 'x'});
      expect(c, isNot(d));
    });

    test('回拨 nowMs 不批准已过期;首尾空白 id 不入队', () async {
      final prefs = await SharedPreferences.getInstance();
      final q = ApprovalQueue(prefs: prefs);
      final now = DateTime.now().millisecondsSinceEpoch;
      final r = ApprovalRequest(
        id: 'ap6c-expired',
        accountId: 'acc',
        toolId: 'read_note',
        args: const {'x': 1},
        summary: 's',
        expiryMs: now - 1000,
      );
      expect(await q.enqueue(r), isTrue);
      expect(
        await q.decide('ap6c-expired',
            accountId: 'acc',
            toolId: 'read_note',
            argsHash: r.argsHash,
            nowMs: 0, // 回拨到过期前
            approved: true),
        ApprovalOutcome.invalid,
      );
      expect(q.outcomeOf('ap6c-expired'), ApprovalOutcome.invalid);

      final spaced = ApprovalRequest(
        id: ' ap6c-spaced ',
        accountId: 'acc',
        toolId: 'read_note',
        args: const {},
        summary: 's',
        expiryMs: now + 60000,
      );
      expect(await q.enqueue(spaced), isFalse);
    });
  });

  group('channels 分类止损与未接线', () {
    test('DOM 裸墙面短文本按类停,不冒充回复成功', () async {
      _gate(open: true, channels: {AccountChannel.grok});
      for (final (wall, kind) in [
        ('captcha', ChannelErrorKind.captcha),
        ('验证码', ChannelErrorKind.captcha),
        ('Access Denied', ChannelErrorKind.auth),
        ('Too Many Requests', ChannelErrorKind.rateLimited),
        ('\u200b', ChannelErrorKind.unknown),
      ]) {
        await expectLater(
          DomSender.sendOnce(_acct('d6c-wall', AccountChannel.grok), 'hi',
              transport: (a, {required prompt}) async => wall),
          throwsA(isA<DomSendException>()
              .having((e) => e.outcome, 'o', TurnOutcome.submitted)
              .having((e) => e.kind, 'k', kind)),
          reason: wall,
        );
      }
    });

    test('Cue 门关注入 transport 零出站;渠道错配拒发', () async {
      _gate(open: false);
      var calls = 0;
      await expectLater(
        CueSender.sendOnce(_acct('c6c-gate', AccountChannel.cue), 'hi',
            transport: (a,
                {required prompt, required msgId, required sentAtMs}) async {
              calls++;
              return (sessionUid: 's1', frames: const <String>[]);
            }),
        throwsA(isA<CueSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)),
      );
      expect(calls, 0);
      _gate(open: true, channels: {AccountChannel.cue});
      await expectLater(
        CueSender.sendOnce(_acct('c6c-mismatch', AccountChannel.hark), 'hi',
            transport: (a,
                {required prompt, required msgId, required sentAtMs}) async {
              calls++;
              return (sessionUid: 's1', frames: const <String>[]);
            }),
        throwsA(isA<CueSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)),
      );
      expect(calls, 0);
    });

    test('Dot 成功无 ack 恰一次;注册不声明 onAccepted 未接线拒发',
        () async {
      _gate(open: true, channels: {AccountChannel.dot});
      var fired = 0;
      final text = await DotSender.sendOnce(
        _acct('dot6c-ok', AccountChannel.dot),
        'hi',
        transport: (a,
                {required prompt, required msgId, required sentAtMs}) async =>
            (text: '回复', finished: true, acked: false, errorMessage: null),
        onAccepted: () async => fired++,
      );
      expect(text, '回复');
      expect(fired, 1);
      expect(DotSender.capability.supportsOnAccepted, isFalse);

      final prefs = await SharedPreferences.getInstance();
      final store = AccountStore(prefs: prefs);
      registerDotExecutors(store, [_acct('dot6c-reg', AccountChannel.dot)]);
      registered.add(('dot6c-reg', MemberKind.accountChannel));
      // 带 onAccepted 派发:未实现 fail-closed,不降级发送。
      expect(
        () => MemberExecutorRegistry.dispatch(
            'dot6c-reg', MemberKind.accountChannel, 'hi',
            channel: AccountChannel.dot, onAccepted: () async => fired++),
        throwsStateError,
      );
      // 普通派发:协议未接线未提交拒发,不冒充接通。
      await expectLater(
        MemberExecutorRegistry.dispatch(
            'dot6c-reg', MemberKind.accountChannel, 'hi',
            channel: AccountChannel.dot),
        throwsA(isA<DotSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)
            .having((e) => e.message, 'm', contains('DOT_PROTOCOL_NOT_WIRED'))),
      );
      expect(fired, 1);
    });
  });
}
