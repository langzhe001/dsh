// Phase6 slice D 负例:rooms 防环溢出/冒充/mention 伪造、
// MCP 参数深冻结/审批超时/并发/撤销/低熵 token、
// registry 能力天花板/重复成员/直调 send 资格与硬名单。
import 'dart:async';

import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/mcp/mcp_local.dart';
import 'package:dsh_app/account_agents/orchestrator/room_relay.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

const _token = 'phase06d-token-0123456789-abcdefghij';

var _epoch = 6000;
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
  quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
  createdMs: 1,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() {
    AccountProviderRegistry.clearForTest();
    _gate(open: false);
  });
  tearDown(() {
    AccountProviderRegistry.clearForTest();
    _gate(open: false);
  });

  group('room relay anti-loop hardening', () {
    test('huge cost cannot overflow past budget cap', () {
      final room = RoomRelay(
        config: RoomRelayConfig(roomBudgetCap: 10, allowReturnToPrevious: true),
        members: {'a', 'b'},
      );
      final out = room.submit(from: 'a', to: 'b', cost: 9223372036854775807);
      expect(out.kind, RelayOutcomeKind.rejected);
      expect(out.reason, RelayBlockReason.invalidCost);
      expect(room.budgetSpent, 0);
      // 预算内正常跳 + 超预算暂停仍成立。
      expect(room.submit(from: 'a', to: 'b', cost: 10).isRelayed, isTrue);
      expect(room.submit(from: 'b', to: 'a', cost: 1).isPaused, isTrue);
      expect(
        room.continueRelay(additionalBudget: -5).reason,
        RelayBlockReason.invalidCost,
      );
      expect(room.isPaused, isTrue);
    });

    test('member cannot impersonate human; empty/control ids rejected', () {
      final room = RoomRelay(members: {'a', 'b', RoomRelay.humanId});
      expect(
        room.submit(from: RoomRelay.humanId, to: 'a').reason,
        RelayBlockReason.invalidMember,
      );
      expect(
        room.submit(from: 'a', to: RoomRelay.humanId).reason,
        RelayBlockReason.invalidMember,
      );
      final open = RoomRelay();
      expect(open.submit(from: '', to: 'b').reason,
          RelayBlockReason.invalidMember);
      expect(open.submit(from: 'a b', to: 'b').reason,
          RelayBlockReason.invalidMember);
      expect(open.hopsUsed, 0);
    });

    test('FINAL must stand alone; dispatch cannot revive finished room', () {
      final room = RoomRelay(members: {'a', 'b'});
      expect(
        room.submit(from: 'a', to: 'b', text: 'quote x[FINAL]y').isRelayed,
        isTrue,
      );
      expect(room.isFinished, isFalse);
      expect(
        room.submit(from: 'b', to: 'a', text: 'done [FINAL]').kind,
        RelayOutcomeKind.finished,
      );
      expect(room.humanDispatch(to: 'a').reason,
          RelayBlockReason.alreadyFinished);
      expect(room.humanBrief().kind, RelayOutcomeKind.briefApplied);
      expect(room.humanDispatch(to: 'a').isRelayed, isTrue);
    });

    test('mentions: email is not a mention, trailing punctuation trimmed', () {
      expect(RoomRelay.parseMentions('mail foo@bar.com then @alice.'),
          ['alice']);
      expect(RoomRelay.parseMentions('@a @b,@a', members: {'a', 'b'}),
          ['a', 'b']);
    });

    test('oversized text rejected without counting', () {
      final room = RoomRelay(members: {'a', 'b'});
      final big = 'x' * (RoomRelay.maxTextLength + 1);
      expect(room.submit(from: 'a', to: 'b', text: big).reason,
          RelayBlockReason.textTooLong);
      expect(room.hopsUsed, 0);
    });
  });

  group('mcp local hardening', () {
    McpLocalSurface surface({
      McpApprovalCallback? approval,
      Duration? timeout,
      int maxInFlight = 8,
    }) {
      final s = McpLocalSurface(
        enabled: true,
        approval: approval ?? (_) async => true,
        approvalTimeout: timeout ?? const Duration(seconds: 120),
        maxInFlight: maxInFlight,
      );
      s.setToken(_token);
      return s;
    }

    test('nested arguments deep-frozen: approval cannot mutate for handler',
        () async {
      Object? seenByHandler;
      final s = surface(
        approval: (r) async {
          // 审批方试图改嵌套参数:深冻结下抛错,handler 不执行。
          (r.arguments['nested'] as Map)['x'] = 'evil';
          return true;
        },
      );
      s.registerTool(
        McpToolDescriptor(name: 'room_send', description: 'Send'),
        (args) async {
          seenByHandler = args;
          return 'ok';
        },
      );
      await expectLater(
        s.callTool(
          toolName: 'room_send',
          presentedToken: _token,
          arguments: {
            'nested': {'x': 'orig'},
          },
        ),
        throwsA(isA<McpLocalException>()),
      );
      expect(seenByHandler, isNull);
    });

    test('non-JSON / oversized arguments rejected before approval', () async {
      var approvals = 0;
      final s = surface(
        approval: (_) async {
          approvals++;
          return true;
        },
      );
      s.registerTool(
        McpToolDescriptor(name: 'room_send', description: 'Send'),
        (_) async => 'ok',
      );
      await expectLater(
        s.callTool(
          toolName: 'room_send',
          presentedToken: _token,
          arguments: {'obj': Object()},
        ),
        throwsA(predicate<McpLocalException>(
            (e) => e.error == McpLocalError.invalidArguments)),
      );
      expect(approvals, 0);
    });

    test('approval timeout and in-flight cap fail closed', () async {
      var handled = 0;
      final slow = surface(
        approval: (_) => Completer<bool>().future,
        timeout: const Duration(milliseconds: 30),
      );
      slow.registerTool(
        McpToolDescriptor(name: 'room_send', description: 'Send'),
        (_) async {
          handled++;
          return 'ok';
        },
      );
      await expectLater(
        slow.callTool(toolName: 'room_send', presentedToken: _token),
        throwsA(predicate<McpLocalException>(
            (e) => e.error == McpLocalError.notApproved)),
      );
      expect(handled, 0);

      final gate = Completer<bool>();
      final capped = surface(approval: (_) => gate.future, maxInFlight: 1);
      capped.registerTool(
        McpToolDescriptor(name: 'room_send', description: 'Send'),
        (_) async => 'ok',
      );
      final first =
          capped.callTool(toolName: 'room_send', presentedToken: _token);
      await Future<void>.delayed(Duration.zero);
      await expectLater(
        capped.callTool(toolName: 'room_send', presentedToken: _token),
        throwsA(predicate<McpLocalException>(
            (e) => e.error == McpLocalError.tooManyInFlight)),
      );
      gate.complete(true);
      expect(await first, 'ok');
    });

    test('unregister during approval voids it; low-entropy token rejected',
        () async {
      var handled = 0;
      late McpLocalSurface s;
      s = surface(
        approval: (_) async {
          s.unregisterTool('room_send');
          return true;
        },
      );
      s.registerTool(
        McpToolDescriptor(name: 'room_send', description: 'Send'),
        (_) async {
          handled++;
          return 'ok';
        },
      );
      await expectLater(
        s.callTool(toolName: 'room_send', presentedToken: _token),
        throwsA(predicate<McpLocalException>(
            (e) => e.error == McpLocalError.unknownTool)),
      );
      expect(handled, 0);
      expect(() => s.setToken('a' * 40), throwsA(isA<McpLocalException>()));
    });

    test('handler exception details do not leak to caller', () async {
      final s = surface();
      s.registerTool(
        McpToolDescriptor(name: 'room_send', description: 'Send'),
        (_) async => throw StateError('secret-cookie-value'),
      );
      try {
        await s.callTool(toolName: 'room_send', presentedToken: _token);
        fail('should throw');
      } on McpLocalException catch (e) {
        expect(e.error, McpLocalError.handlerFailed);
        expect(e.toString(), isNot(contains('secret-cookie-value')));
      }
    });
  });

  group('registry allowlist hardening', () {
    Future<AccountStore> store() async {
      SharedPreferences.setMockInitialValues({});
      final prefs = await SharedPreferences.getInstance();
      return AccountStore(prefs: prefs);
    }

    test('duplicate members deduped; bad external labels dropped', () {
      final members = AccountRegistry.fromAccounts([
        _acct('dup1', AccountChannel.hark),
        _acct('dup1', AccountChannel.hark),
      ]);
      expect(members.length, 1);
      final ext = AccountRegistry.fromExternalMembers([
        (id: 'e1', kind: MemberKind.externalApi, label: 'E1'),
        (id: 'e1', kind: MemberKind.externalApi, label: 'E1 again'),
        (id: 'e2', kind: MemberKind.externalApi, label: 'bad\nlabel'),
        (id: 'e3', kind: MemberKind.hiveSeat, label: 'seat'),
      ]);
      expect(ext.map((m) => m.id), ['e1']);
    });

    test('capability ceiling: forged upgrades rejected at register', () async {
      final st = await store();
      // dot 伪造 supportsOnAccepted(默认 false)。
      expect(
        () => AccountProviderRegistry.register(StoreAccountChannelProvider(
          AccountChannel.dot,
          st,
          capability: const ProviderCapabilityDescriptor(
            channel: AccountChannel.dot,
            supportsOnAccepted: true,
          ),
        )),
        throwsArgumentError,
      );
      // gemini 伪造非 manualOnly 登录形态。
      expect(
        () => AccountProviderRegistry.register(StoreAccountChannelProvider(
          AccountChannel.gemini,
          st,
          capability: const ProviderCapabilityDescriptor(
            channel: AccountChannel.gemini,
            login: LoginCapability.webviewProfile,
          ),
        )),
        throwsArgumentError,
      );
      // hark 伪造 quota fetched / proxy bindable。
      expect(
        () => AccountProviderRegistry.register(StoreAccountChannelProvider(
          AccountChannel.hark,
          st,
          capability: const ProviderCapabilityDescriptor(
            channel: AccountChannel.hark,
            quota: QuotaCapability.fetched,
            proxy: ProxyCapability.bindable,
          ),
        )),
        throwsArgumentError,
      );
    });

    test('gemini/dot hard-blocked at registry even with gate open', () async {
      final st = await store();
      AccountProviderRegistry.register(
          StoreAccountChannelProvider(AccountChannel.gemini, st));
      AccountProviderRegistry.register(
          StoreAccountChannelProvider(AccountChannel.dot, st));
      _gate(open: true, channels: {AccountChannel.gemini, AccountChannel.dot});
      await expectLater(
        AccountProviderRegistry.send(AccountChannel.gemini, 'g1', 'hi'),
        throwsA(isA<StateError>()
            .having((e) => e.message, 'm', 'PROVIDER_MANUAL_ONLY:gemini')),
      );
      await expectLater(
        AccountProviderRegistry.send(AccountChannel.dot, 'd1', 'hi'),
        throwsA(isA<StateError>()
            .having((e) => e.message, 'm', 'PROVIDER_MANUAL_ONLY:dot')),
      );
      await expectLater(
        AccountProviderRegistry.connect(AccountChannel.gemini),
        throwsA(isA<StateError>()),
      );
    });

    test('direct send rejects ineligible account before dispatch', () async {
      final st = await store();
      // 未认证账号:直调 send 不得绕资格门进执行器。
      await st.seedForTest(AccountRecord(
        id: 'h6d-raw',
        channel: AccountChannel.hark,
        label: 'raw',
        profileId: 'p-raw',
        enabled: true,
        createdMs: 1,
      ));
      AccountProviderRegistry.register(
          StoreAccountChannelProvider(AccountChannel.hark, st));
      _gate(open: true, channels: {AccountChannel.hark});
      await expectLater(
        AccountProviderRegistry.send(AccountChannel.hark, 'h6d-raw', 'hi'),
        throwsA(isA<StateError>()
            .having((e) => e.message, 'm', startsWith('ACCOUNT_NOT_ELIGIBLE'))),
      );
    });
  });
}
