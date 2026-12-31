// Phase2 slice D 负例:outbox 幂等三态(pending/accepted/
// no-reply,accepted 不可逆,崩溃恢复不重发,onAccepted 先
// 落盘后返回)+ 审批收件箱(永不自动批/未知 fail-closed)。
import 'dart:convert';

import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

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
  late SharedPreferences prefs;
  late Outbox outbox;
  final registered = <String>[];

  setUp(() async {
    SharedPreferences.setMockInitialValues({});
    prefs = await SharedPreferences.getInstance();
    Outbox.simulateRestartForTest();
    outbox = Outbox(prefs: prefs);
  });
  tearDown(() {
    for (final id in registered) {
      MemberExecutorRegistry.unregister(id, MemberKind.externalApi);
    }
    registered.clear();
  });

  void registerAccepted(
    String id,
    Future<String> Function(String, OnAccepted) body,
  ) {
    registered.add(id);
    MemberExecutorRegistry.register(MemberExecutor(
      id: id,
      kind: MemberKind.externalApi,
      // 旧形态被调用即暴露:onAccepted 派发不得降级走它。
      send: (p, {reservation}) async => 'legacy-should-not-run',
      sendWithAccepted: (p, {reservation, required onAccepted}) =>
          body(p, onAccepted),
    ));
  }

  group('outbox 三态与幂等登记', () {
    test('同键同载荷幂等返回既有,异载荷冲突抛错,只存哈希', () async {
      final a = await outbox.enqueue(
          key: 'k1', targetId: 't1', prompt: 'hello', nowMs: 10);
      final b = await outbox.enqueue(
          key: 'k1', targetId: 't1', prompt: 'hello', nowMs: 20);
      expect(identical(a, b), isTrue);
      expect(a.state, OutboxState.pending);
      expect(outbox.canSend('k1'), isTrue);
      await expectLater(
        outbox.enqueue(key: 'k1', targetId: 't1', prompt: 'other'),
        throwsStateError,
      );
      await expectLater(
        outbox.enqueue(key: 'k1', targetId: 't2', prompt: 'hello'),
        throwsStateError,
      );
      expect(prefs.getString('account_agents.outbox.v1'),
          isNot(contains('hello')));
    });

    test('accepted 不可逆:不可回 pending,noReply 后不可再受理', () async {
      await outbox.enqueue(key: 'k2', targetId: 't1', prompt: 'p');
      expect(await outbox.beginDispatch('k2'), isTrue);
      expect(await outbox.beginDispatch('k2'), isFalse); // 派发中不重入
      await outbox.markAccepted('k2');
      await outbox.markAccepted('k2'); // 幂等
      expect(outbox.canSend('k2'), isFalse);
      await expectLater(
          outbox.markFailedBeforeAccepted('k2'), throwsStateError);
      expect(outbox.entryOf('k2')!.state, OutboxState.accepted);
      await outbox.markNoReply('k2');
      await outbox.markNoReply('k2'); // 终态幂等
      await expectLater(outbox.markAccepted('k2'), throwsStateError);
      expect(await outbox.beginDispatch('k2'), isFalse);
    });

    test('未派发 pending 不得伪报 no-reply;未知键 fail-closed', () async {
      await outbox.enqueue(key: 'k3', targetId: 't1', prompt: 'p');
      await expectLater(outbox.markNoReply('k3'), throwsStateError);
      expect(outbox.entryOf('k3')!.state, OutboxState.pending);
      await expectLater(outbox.markAccepted('nope'), throwsStateError);
      await expectLater(outbox.beginDispatch('nope'), throwsStateError);
      expect(outbox.canSend('nope'), isFalse);
    });

    test('确知未受理失败回 pending 可重试', () async {
      await outbox.enqueue(key: 'k4', targetId: 't1', prompt: 'p');
      await outbox.beginDispatch('k4');
      await outbox.markFailedBeforeAccepted('k4');
      expect(outbox.canSend('k4'), isTrue);
      expect(await outbox.beginDispatch('k4'), isTrue);
    });

    test('墓碑满额新登记拒绝,不静默淘汰 accepted', () async {
      SharedPreferences.setMockInitialValues({
        'account_agents.outbox.v1': jsonEncode([
          for (var i = 0; i < Outbox.maxEntries; i++)
            {
              'key': 'seed$i',
              'targetId': 't1',
              'promptHash': 'a' * 64,
              'state': 'accepted',
              'dispatchStarted': true,
              'createdMs': 1,
              'updatedMs': 1,
            },
        ]),
      });
      prefs = await SharedPreferences.getInstance();
      Outbox.simulateRestartForTest();
      outbox = Outbox(prefs: prefs);
      await expectLater(
        outbox.enqueue(key: 'new', targetId: 't1', prompt: 'p'),
        throwsStateError,
      );
      expect((await outbox.load()).length, Outbox.maxEntries);
    });

    test('损坏持久数据整表阻断:不擦原文、不放行发送', () async {
      for (final raw in [
        '{bad',
        '[{"key":"x","state":"teleported"}]',
        '[{"key":"x","targetId":"t","promptHash":"${'a' * 64}",'
            '"state":"pending","dispatchStarted":false,'
            '"createdMs":1,"updatedMs":1},'
            '{"key":"x","targetId":"t","promptHash":"${'a' * 64}",'
            '"state":"accepted","dispatchStarted":true,'
            '"createdMs":1,"updatedMs":1}]',
      ]) {
        SharedPreferences.setMockInitialValues(
            {'account_agents.outbox.v1': raw});
        prefs = await SharedPreferences.getInstance();
        Outbox.simulateRestartForTest();
        outbox = Outbox(prefs: prefs);
        await expectLater(outbox.recover(), throwsStateError, reason: raw);
        await expectLater(
          outbox.enqueue(key: 'y', targetId: 't', prompt: 'p'),
          throwsStateError,
          reason: raw,
        );
        expect(outbox.canSend('x'), isFalse, reason: raw);
        expect(prefs.getString('account_agents.outbox.v1'), raw,
            reason: '原文保留待人工处理');
      }
    });
  });

  group('崩溃恢复不重发', () {
    test('accepted 后崩溃:恢复转 noReply,同键派发零发送', () async {
      var calls = 0;
      registerAccepted('ext-d1', (p, onAccepted) async {
        calls++;
        await onAccepted();
        return 'ok';
      });
      await outbox.enqueue(key: 'crash1', targetId: 'ext-d1', prompt: 'p');
      await outbox.beginDispatch('crash1');
      await outbox.markAccepted('crash1');
      Outbox.simulateRestartForTest();
      final recovered = await Outbox(prefs: prefs).recover();
      expect(recovered.single.state, OutboxState.noReply);
      final r = await Orchestrator.dispatchOnce(
        outbox: Outbox(prefs: prefs),
        idempotencyKey: 'crash1',
        target: _target('ext-d1'),
        prompt: 'p',
      );
      expect(r.error, isA<OutboxNotResentException>());
      expect(r.state, OutboxState.noReply);
      expect(calls, 0);
    });

    test('已派发未确认受理崩溃:结局未知转 noReply 不重发', () async {
      var calls = 0;
      registerAccepted('ext-d2', (p, onAccepted) async {
        calls++;
        return 'ok';
      });
      await outbox.enqueue(key: 'crash2', targetId: 'ext-d2', prompt: 'p');
      await outbox.beginDispatch('crash2');
      Outbox.simulateRestartForTest();
      final recovered = await Outbox(prefs: prefs).recover();
      expect(recovered.single.state, OutboxState.noReply);
      final r = await Orchestrator.dispatchOnce(
        outbox: Outbox(prefs: prefs),
        idempotencyKey: 'crash2',
        target: _target('ext-d2'),
        prompt: 'p',
      );
      expect(r.error, isA<OutboxNotResentException>());
      expect(calls, 0);
    });

    test('未派发 pending 崩溃:恢复仍可发送且只发一次', () async {
      var calls = 0;
      registerAccepted('ext-d3', (p, onAccepted) async {
        calls++;
        await onAccepted();
        return 'reply';
      });
      await outbox.enqueue(key: 'crash3', targetId: 'ext-d3', prompt: 'p');
      Outbox.simulateRestartForTest();
      final box = Outbox(prefs: prefs);
      expect((await box.recover()).single.state, OutboxState.pending);
      final r1 = await Orchestrator.dispatchOnce(
        outbox: box,
        idempotencyKey: 'crash3',
        target: _target('ext-d3'),
        prompt: 'p',
      );
      expect(r1.text, 'reply');
      expect(r1.state, OutboxState.accepted);
      final r2 = await Orchestrator.dispatchOnce(
        outbox: box,
        idempotencyKey: 'crash3',
        target: _target('ext-d3'),
        prompt: 'p',
      );
      expect(r2.error, isA<OutboxNotResentException>());
      expect(calls, 1);
    });
  });

  group('onAccepted 语义', () {
    test('onAccepted 返回时 accepted 已持久落盘', () async {
      registerAccepted('ext-d4', (p, onAccepted) async {
        await onAccepted();
        final raw = prefs.getString('account_agents.outbox.v1')!;
        expect(raw, contains('"state":"accepted"'));
        return 'done';
      });
      final r = await Orchestrator.dispatchOnce(
        outbox: outbox,
        idempotencyKey: 'oa1',
        target: _target('ext-d4'),
        prompt: 'p',
      );
      expect(r.text, 'done');
      expect(r.state, OutboxState.accepted);
    });

    test('受理后失败转 noReply,同键重试零重发', () async {
      var calls = 0;
      registerAccepted('ext-d5', (p, onAccepted) async {
        calls++;
        await onAccepted();
        throw StateError('reply stream died');
      });
      final r1 = await Orchestrator.dispatchOnce(
        outbox: outbox,
        idempotencyKey: 'oa2',
        target: _target('ext-d5'),
        prompt: 'p',
      );
      expect(r1.state, OutboxState.noReply);
      final r2 = await Orchestrator.dispatchOnce(
        outbox: outbox,
        idempotencyKey: 'oa2',
        target: _target('ext-d5'),
        prompt: 'p',
      );
      expect(r2.error, isA<OutboxNotResentException>());
      expect(calls, 1);
    });

    test('受理前未知结局失败 fail-closed 转 noReply 不重试', () async {
      var calls = 0;
      registerAccepted('ext-d6', (p, onAccepted) async {
        calls++;
        throw StateError('socket reset mid-submit');
      });
      final r = await Orchestrator.dispatchOnce(
        outbox: outbox,
        idempotencyKey: 'oa3',
        target: _target('ext-d6'),
        prompt: 'p',
      );
      expect(r.state, OutboxState.noReply);
      expect(calls, 1);
    });

    test('执行器不支持 onAccepted:发送前拒绝,键回 pending 可重试',
        () async {
      var legacyCalls = 0;
      registered.add('ext-d7');
      MemberExecutorRegistry.register(MemberExecutor(
        id: 'ext-d7',
        kind: MemberKind.externalApi,
        send: (p, {reservation}) async {
          legacyCalls++;
          return 'legacy';
        },
      ));
      final r1 = await Orchestrator.dispatchOnce(
        outbox: outbox,
        idempotencyKey: 'oa4',
        target: _target('ext-d7'),
        prompt: 'p',
      );
      expect(r1.error, isA<StateError>());
      expect(r1.state, OutboxState.noReply);
      expect(outbox.canSend('oa4'), isFalse);
      expect(legacyCalls, 0); // 不降级无受理保证发送
      registerAccepted('ext-d7', (p, onAccepted) async {
        await onAccepted();
        return 'now-supported';
      });
      final r2 = await Orchestrator.dispatchOnce(
        outbox: outbox,
        idempotencyKey: 'oa4b',
        target: _target('ext-d7'),
        prompt: 'p',
      );
      expect(r2.text, 'now-supported');
    });

    test('dispatchTargets 带 outbox:同前缀二次零重发;参数不成对抛错',
        () async {
      var calls = 0;
      registerAccepted('ext-d8', (p, onAccepted) async {
        calls++;
        await onAccepted();
        return 'ok';
      });
      final first = await Orchestrator.dispatchTargets(
        [_target('ext-d8')],
        'p',
        outbox: outbox,
        outboxKeyPrefix: 'round-d8',
      );
      expect(first.single.outcome, 'accepted');
      final second = await Orchestrator.dispatchTargets(
        [_target('ext-d8')],
        'p',
        outbox: outbox,
        outboxKeyPrefix: 'round-d8',
      );
      expect(second.single.error, isA<OutboxNotResentException>());
      expect(second.single.outcome, 'accepted');
      expect(calls, 1);
      await expectLater(
        Orchestrator.dispatchTargets([_target('ext-d8')], 'p',
            outbox: outbox),
        throwsArgumentError,
      );
    });
  });

  group('审批收件箱:永不自动批/未知 fail-closed', () {
    ApprovalRequest req(String id, String tool,
            {bool auto = false, int? expiryMs}) =>
        ApprovalRequest(
          id: id,
          accountId: 'acct-d',
          toolId: tool,
          args: const {'x': 1},
          summary: 's',
          expiryMs: expiryMs ??
              DateTime.now().millisecondsSinceEpoch + 60000,
          autoApproveAllowed: auto,
        );

    test('永不自动批工具:标志构造即剥,注册拒绝,自动批 invalid 留人工',
        () async {
      final q = ApprovalQueue(prefs: prefs);
      for (final tool in ['payment', 'sendMessage', 'wiretransfer']) {
        expect(() => ApprovalQueue.registerAutoApproveTool(tool),
            throwsStateError,
            reason: tool);
      }
      final r = req('ap-d1', 'sendMessage', auto: true);
      expect(r.neverAutoApprove, isTrue);
      expect(r.autoApproveAllowed, isFalse);
      expect(await q.enqueue(r), isTrue);
      final now = DateTime.now().millisecondsSinceEpoch;
      expect(await q.tryAutoApprove('ap-d1', nowMs: now),
          ApprovalOutcome.invalid);
      expect(q.pending.any((e) => e.id == 'ap-d1'), isTrue);
      // 人工拒绝仍可达:收件箱不是死队列。
      expect(
        await q.decide('ap-d1',
            accountId: 'acct-d',
            toolId: 'sendMessage',
            argsHash: r.argsHash,
            nowMs: now,
            approved: false),
        ApprovalOutcome.rejected,
      );
    });

    test('未知工具/未知 id/空工具一律 fail-closed', () async {
      final q = ApprovalQueue(prefs: prefs);
      expect(() => ApprovalQueue.registerAutoApproveTool('   '),
          throwsStateError);
      expect(() => ApprovalQueue.registerAutoApproveTool('%20%20'),
          throwsStateError);
      final r = req('ap-d2', 'phase02d_unknown_tool', auto: true);
      expect(await q.enqueue(r), isTrue);
      final now = DateTime.now().millisecondsSinceEpoch;
      // 未注册(未知)工具即使声明可自动也不自动批。
      expect(await q.tryAutoApprove('ap-d2', nowMs: now),
          ApprovalOutcome.invalid);
      expect(q.pending.any((e) => e.id == 'ap-d2'), isTrue);
      // 未知 id 自动批/人工决策均 invalid,不凭空批准。
      expect(await q.tryAutoApprove('ap-d-unknown', nowMs: now),
          ApprovalOutcome.invalid);
      expect(
        await q.decide('ap-d-unknown',
            accountId: 'acct-d',
            toolId: 'phase02d_unknown_tool',
            argsHash: r.argsHash,
            nowMs: now,
            approved: true),
        ApprovalOutcome.invalid,
      );
      expect(q.outcomeOf('ap-d-unknown'), isNull);
    });

    test('正对照:显式注册的已知安全工具才可自动批', () async {
      final q = ApprovalQueue(prefs: prefs);
      await ApprovalQueue.setAuditConsent(true);
      await ApprovalQueue.registerAutoApproveTool('phase02d_read');
      addTearDown(
          () => ApprovalQueue.unregisterAutoApproveTool('phase02d_read'));
      final r = req('ap-d3', 'phase02d_read', auto: true);
      expect(await q.enqueue(r), isTrue);
      final now = DateTime.now().millisecondsSinceEpoch;
      expect(await q.tryAutoApprove('ap-d3', nowMs: now),
          ApprovalOutcome.approved);
      // 已决不可重放。
      expect(await q.tryAutoApprove('ap-d3', nowMs: now),
          ApprovalOutcome.invalid);
    });
  });
}
