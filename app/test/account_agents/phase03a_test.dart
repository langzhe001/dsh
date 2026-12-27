// Phase3 slice A 负例:房间 @mention 接力防环(计划 §6.1)。
// 三帽(跳数/回访/回传)触发暂停、Continue 批准 pending 并开新窗口、
// 人工简报重置计数、[FINAL] 收尾、房间预算硬上限,及非法输入拒绝。
import 'package:dsh_app/account_agents/orchestrator/room_relay.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('配置钳制', () {
    test('默认值 6/3/不回传/预算不限', () {
      final config = RoomRelayConfig();
      expect(config.maxHops, 6);
      expect(config.maxRevisitsPerMember, 3);
      expect(config.allowReturnToPrevious, isFalse);
      expect(config.roomBudgetCap, isNull);
    });

    test('越界钳制到 1–15 / 1–10,负预算钳到 0', () {
      expect(RoomRelayConfig(maxHops: 0).maxHops, 1);
      expect(RoomRelayConfig(maxHops: 99).maxHops, 15);
      expect(RoomRelayConfig(maxRevisitsPerMember: 0).maxRevisitsPerMember, 1);
      expect(
        RoomRelayConfig(maxRevisitsPerMember: 99).maxRevisitsPerMember,
        10,
      );
      expect(RoomRelayConfig(roomBudgetCap: -5).roomBudgetCap, 0);
    });
  });

  group('互 @ 环与三帽', () {
    test('默认不许回传:A→B 后 B→A 立即暂停,pending 扣下不计数', () {
      final room = RoomRelay(members: {'a', 'b'});
      expect(room.submit(from: 'a', to: 'b').isRelayed, isTrue);
      final outcome = room.submit(from: 'b', to: 'a');
      expect(outcome.kind, RelayOutcomeKind.paused);
      expect(outcome.reason, RelayBlockReason.returnToPrevious);
      expect(room.isPaused, isTrue);
      expect(room.hopsUsed, 1);
      expect(room.visitsOf('a'), 0);
      expect(room.pendingMention?.from, 'b');
      expect(room.pendingMention?.to, 'a');
    });

    test('允许回传时乒乓环被回访帽截停', () {
      final room = RoomRelay(
        config: RoomRelayConfig(
          maxHops: 15,
          maxRevisitsPerMember: 2,
          allowReturnToPrevious: true,
        ),
        members: {'a', 'b'},
      );
      expect(room.submit(from: 'a', to: 'b').isRelayed, isTrue);
      expect(room.submit(from: 'b', to: 'a').isRelayed, isTrue);
      expect(room.submit(from: 'a', to: 'b').isRelayed, isTrue);
      expect(room.submit(from: 'b', to: 'a').isRelayed, isTrue);
      final outcome = room.submit(from: 'a', to: 'b');
      expect(outcome.kind, RelayOutcomeKind.paused);
      expect(outcome.reason, RelayBlockReason.revisitCap);
      expect(room.visitsOf('b'), 2);
    });

    test('跳数帽:第 maxHops+1 跳暂停', () {
      final room = RoomRelay(
        config: RoomRelayConfig(maxHops: 2, allowReturnToPrevious: true),
        members: {'a', 'b', 'c'},
      );
      expect(room.submit(from: 'a', to: 'b').isRelayed, isTrue);
      expect(room.submit(from: 'b', to: 'c').isRelayed, isTrue);
      final outcome = room.submit(from: 'c', to: 'a');
      expect(outcome.kind, RelayOutcomeKind.paused);
      expect(outcome.reason, RelayBlockReason.hopCap);
      expect(room.hopsUsed, 2);
    });

    test('回访帽独立于跳数:同一成员被 @ 超限暂停', () {
      final room = RoomRelay(
        config: RoomRelayConfig(
          maxHops: 15,
          maxRevisitsPerMember: 1,
          allowReturnToPrevious: true,
        ),
        members: {'a', 'b', 'c'},
      );
      expect(room.submit(from: 'a', to: 'b').isRelayed, isTrue);
      expect(room.submit(from: 'b', to: 'c').isRelayed, isTrue);
      final outcome = room.submit(from: 'c', to: 'b');
      expect(outcome.kind, RelayOutcomeKind.paused);
      expect(outcome.reason, RelayBlockReason.revisitCap);
    });

    test('暂停期间成员消息一律拒绝,不替换 pending', () {
      final room = RoomRelay(members: {'a', 'b', 'c'});
      room.submit(from: 'a', to: 'b');
      room.submit(from: 'b', to: 'a');
      final outcome = room.submit(from: 'c', to: 'a');
      expect(outcome.kind, RelayOutcomeKind.rejected);
      expect(outcome.reason, RelayBlockReason.alreadyPaused);
      expect(room.pendingMention?.from, 'b');
      expect(room.hopsUsed, 1);
    });
  });

  group('Continue 与简报', () {
    test('Continue 批准 pending、开新窗口,之后可继续接力', () {
      final room = RoomRelay(
        config: RoomRelayConfig(maxHops: 1),
        members: {'a', 'b', 'c'},
      );
      room.submit(from: 'a', to: 'b');
      expect(room.submit(from: 'b', to: 'c').isPaused, isTrue);
      final resumed = room.continueRelay();
      expect(resumed.isRelayed, isTrue);
      expect(resumed.from, 'b');
      expect(resumed.to, 'c');
      expect(room.isPaused, isFalse);
      expect(room.hopsUsed, 1);
      expect(room.visitsOf('c'), 1);
      expect(room.pendingMention, isNull);
      // 新窗口同样受帽:再跳一跳又暂停。
      expect(room.submit(from: 'c', to: 'a').isPaused, isTrue);
    });

    test('非暂停时 Continue 被拒绝且不重置计数', () {
      final room = RoomRelay(members: {'a', 'b'});
      room.submit(from: 'a', to: 'b');
      final outcome = room.continueRelay();
      expect(outcome.kind, RelayOutcomeKind.rejected);
      expect(outcome.reason, RelayBlockReason.notPaused);
      expect(room.hopsUsed, 1);
    });

    test('人工简报重置跳数/回访/回传并丢弃 pending', () {
      final room = RoomRelay(members: {'a', 'b'});
      room.submit(from: 'a', to: 'b');
      room.submit(from: 'b', to: 'a'); // 回传帽暂停
      expect(room.isPaused, isTrue);
      final outcome = room.humanBrief();
      expect(outcome.kind, RelayOutcomeKind.briefApplied);
      expect(room.isPaused, isFalse);
      expect(room.hopsUsed, 0);
      expect(room.visitsOf('b'), 0);
      expect(room.pendingMention, isNull);
      // 回传记忆已清:b→a 现在是新一轮第一跳,不再触发回传帽。
      expect(room.submit(from: 'b', to: 'a').isRelayed, isTrue);
    });

    test('人工手动派发重置窗口并计第一跳', () {
      final room = RoomRelay(members: {'a', 'b', 'c'});
      room.submit(from: 'a', to: 'b');
      room.submit(from: 'b', to: 'c');
      final outcome = room.humanDispatch(to: 'a');
      expect(outcome.isRelayed, isTrue);
      expect(outcome.from, RoomRelay.humanId);
      expect(room.hopsUsed, 1);
      expect(room.visitsOf('a'), 1);
      expect(room.visitsOf('b'), 0);
    });
  });

  group('[FINAL] 共识收尾', () {
    test('FINAL 结束房间,之后接力一律拒绝', () {
      final room = RoomRelay(members: {'a', 'b'});
      room.submit(from: 'a', to: 'b');
      final outcome = room.submit(from: 'b', to: 'a', text: '同意 [FINAL]');
      expect(outcome.kind, RelayOutcomeKind.finished);
      expect(room.isFinished, isTrue);
      final after = room.submit(from: 'a', to: 'b');
      expect(after.kind, RelayOutcomeKind.rejected);
      expect(after.reason, RelayBlockReason.alreadyFinished);
    });

    test('FINAL 不计跳不扣预算,且优先于回传帽', () {
      final room = RoomRelay(
        config: RoomRelayConfig(roomBudgetCap: 1),
        members: {'a', 'b'},
      );
      room.submit(from: 'a', to: 'b'); // 花掉全部预算
      final outcome = room.submit(from: 'b', to: 'a', text: '[FINAL]');
      expect(outcome.kind, RelayOutcomeKind.finished);
      expect(room.hopsUsed, 1);
      expect(room.budgetSpent, 1);
    });

    test('暂停期间 FINAL 不生效,仍等人工', () {
      final room = RoomRelay(members: {'a', 'b'});
      room.submit(from: 'a', to: 'b');
      room.submit(from: 'b', to: 'a');
      final outcome = room.submit(from: 'a', to: 'b', text: '[FINAL]');
      expect(outcome.kind, RelayOutcomeKind.rejected);
      expect(outcome.reason, RelayBlockReason.alreadyPaused);
      expect(room.isFinished, isFalse);
    });

    test('FINAL 后人工简报开启新一轮', () {
      final room = RoomRelay(members: {'a', 'b'});
      room.submit(from: 'a', to: 'b', text: '[FINAL]');
      expect(room.isFinished, isTrue);
      expect(room.humanBrief().kind, RelayOutcomeKind.briefApplied);
      expect(room.submit(from: 'a', to: 'b').isRelayed, isTrue);
    });
  });

  group('房间预算上限', () {
    test('超预算暂停且不扣费;Continue 不追加额度仍暂停', () {
      final room = RoomRelay(
        config: RoomRelayConfig(
          maxHops: 15,
          maxRevisitsPerMember: 10,
          allowReturnToPrevious: true,
          roomBudgetCap: 3,
        ),
        members: {'a', 'b'},
      );
      expect(room.submit(from: 'a', to: 'b', cost: 2).isRelayed, isTrue);
      final outcome = room.submit(from: 'b', to: 'a', cost: 2);
      expect(outcome.kind, RelayOutcomeKind.paused);
      expect(outcome.reason, RelayBlockReason.budgetCap);
      expect(room.budgetSpent, 2);
      expect(room.budgetRemaining, 1);

      final still = room.continueRelay();
      expect(still.kind, RelayOutcomeKind.paused);
      expect(still.reason, RelayBlockReason.budgetCap);
      expect(room.isPaused, isTrue);
      expect(room.pendingMention?.to, 'a');
    });

    test('Continue 追加足够额度后 pending 执行并扣费', () {
      final room = RoomRelay(
        config: RoomRelayConfig(
          allowReturnToPrevious: true,
          roomBudgetCap: 3,
        ),
        members: {'a', 'b'},
      );
      room.submit(from: 'a', to: 'b', cost: 2);
      room.submit(from: 'b', to: 'a', cost: 2);
      final outcome = room.continueRelay(additionalBudget: 1);
      expect(outcome.isRelayed, isTrue);
      expect(room.budgetSpent, 4);
      expect(room.effectiveBudgetCap, 4);
      expect(room.budgetRemaining, 0);
    });

    test('简报不重置已花预算,也不解除预算暂停', () {
      final room = RoomRelay(
        config: RoomRelayConfig(
          allowReturnToPrevious: true,
          roomBudgetCap: 1,
        ),
        members: {'a', 'b'},
      );
      room.submit(from: 'a', to: 'b');
      room.submit(from: 'b', to: 'a');
      expect(room.pauseReason, RelayBlockReason.budgetCap);
      final outcome = room.humanBrief();
      expect(outcome.kind, RelayOutcomeKind.paused);
      expect(outcome.reason, RelayBlockReason.budgetCap);
      expect(room.isPaused, isTrue);
      expect(room.budgetSpent, 1);
      expect(room.hopsUsed, 0);
    });

    test('预算为 0 时首跳即暂停;人工派发同样受预算约束', () {
      final room = RoomRelay(
        config: RoomRelayConfig(roomBudgetCap: 0),
        members: {'a', 'b'},
      );
      final outcome = room.submit(from: 'a', to: 'b');
      expect(outcome.kind, RelayOutcomeKind.paused);
      expect(outcome.reason, RelayBlockReason.budgetCap);
      final dispatched = room.humanDispatch(to: 'a');
      expect(dispatched.kind, RelayOutcomeKind.paused);
      expect(dispatched.reason, RelayBlockReason.budgetCap);
      expect(room.budgetSpent, 0);
    });
  });

  group('非法输入', () {
    test('自 @ / 未知成员 / 负 cost 拒绝且不计数', () {
      final room = RoomRelay(members: {'a', 'b'});
      expect(
        room.submit(from: 'a', to: 'a').reason,
        RelayBlockReason.selfMention,
      );
      expect(
        room.submit(from: 'a', to: 'ghost').reason,
        RelayBlockReason.unknownMember,
      );
      expect(
        room.submit(from: 'ghost', to: 'a').reason,
        RelayBlockReason.unknownMember,
      );
      expect(
        room.submit(from: 'a', to: 'b', cost: -1).reason,
        RelayBlockReason.invalidCost,
      );
      expect(room.hopsUsed, 0);
      expect(room.budgetSpent, 0);
      expect(room.isPaused, isFalse);
    });

    test('无名单时不校验成员', () {
      final room = RoomRelay();
      expect(room.submit(from: 'x', to: 'y').isRelayed, isTrue);
    });
  });

  group('mention 解析', () {
    test('保序去重,名单外过滤', () {
      expect(
        RoomRelay.parseMentions('@b 看一下 @a 和 @b,@ghost'),
        ['b', 'a', 'ghost'],
      );
      expect(
        RoomRelay.parseMentions('@b @a @ghost', members: {'a', 'b'}),
        ['b', 'a'],
      );
      expect(RoomRelay.parseMentions('没有 mention'), isEmpty);
    });

    test('FINAL 标记识别', () {
      expect(RoomRelay.hasFinalMarker('结论 [FINAL]'), isTrue);
      expect(RoomRelay.hasFinalMarker('[final] 小写不算'), isFalse);
    });
  });
}
