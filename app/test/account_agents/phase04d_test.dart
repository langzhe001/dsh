// Phase4d:小豆 sendWithAccepted/gate epoch(注入 transport
// 不绕门)+ custom 精确 origin allowlist(永不 '*')/预设
// 数据 + DOM partial/login-only 诚实面(无 onAccepted)。
// 无网络/登录:transport 全注入假件。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart'
    show TurnOutcome;
import 'package:dsh_app/account_agents/channels/custom_site.dart';
import 'package:dsh_app/account_agents/channels/dom_sender.dart';
import 'package:dsh_app/account_agents/channels/xiaodou_sender.dart';
import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart' show MemberKind;
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord _acct(String id, AccountChannel channel, {String? origin}) => AccountRecord(
      id: id,
      channel: channel,
      label: 'x-$id',
      profileId: 'p-$id',
      customSiteOrigin: origin,
      enabled: true,
      authenticated: true,
      authSource: AuthSource.verified,
      authCookieExact: true,
      riskAcknowledgedMs: 1,
      quotaUsedPercent: 10,
      quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
      createdMs: 1,
    );

var _epoch = 4400;
void _gate({required bool open, Set<AccountChannel> channels = const {}, Set<String> origins = const {}}) {
  _epoch++;
  AccountChannelGate.rememberForTest(AccountChannelSwitches(
    master: open,
    channels: open ? channels : const {},
    customOrigins: open ? origins : const {},
    loaded: true,
    epoch: _epoch,
  ));
}

String _blocks(String text) => jsonEncode({
      'message': {
        'user_type': 2,
        'content_block': [
          {
            'block_type': 10000,
            'block_id': 'b1',
            'content': {
              'text_block': {'text': text},
            },
          },
        ],
      },
    });

XiaodouTransport _xdHappy({void Function()? onCall}) =>
    (a, {required prompt, required clearContext}) async {
      onCall?.call();
      return (
        conversationId: 'c1',
        events: [
          ('SSE_ACK', jsonEncode({'query_list': [{'question_id': 'q1'}]})),
          ('CHUNK', _blocks('小豆回复')),
          ('SSE_REPLY_END', ''),
        ],
      );
    };

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('custom allowlist/presets', () {
    test('presets chatgpt/claude/deepseek/kimi exact-origin data', () {
      expect(customSitePresets.map((p) => p.id), ['chatgpt', 'claude', 'deepseek', 'kimi']);
      expect(customSitePresets.map((p) => p.origin), [
        'https://chatgpt.com',
        'https://claude.ai',
        'https://chat.deepseek.com',
        'https://www.kimi.com',
      ]);
      for (final p in customSitePresets) {
        expect(isValidCustomOrigin(p.origin), isTrue, reason: p.id);
        expect(p.origin.contains('*'), isFalse);
        expect(customPresetById(p.id), same(p));
        expect(customPresetForOrigin(p.origin), same(p));
      }
      // 子域/后缀相似不命中预设,不扩权。
      expect(customPresetForOrigin('https://evil.chatgpt.com'), isNull);
      expect(customPresetForOrigin('https://chatgpt.com.evil.example'), isNull);
      expect(customPresetById('nope'), isNull);
    });

    test("allowlist rejects '*'/wildcard/non-canonical, exact only", () {
      for (final bad in [
        '*',
        '*.chatgpt.com',
        'https://*.chatgpt.com',
        'http://chatgpt.com',
        'https://chatgpt.com/',
        'https://chatgpt.com:443',
        'https://CHATGPT.com',
        'https://user@chatgpt.com',
        'https://chatgpt.com/path',
        'https://127.0.0.1',
        'https://localhost',
      ]) {
        expect(() => CustomSiteAllowlist([bad]), throwsArgumentError, reason: bad);
      }
      final list = CustomSiteAllowlist(['https://chatgpt.com', 'https://claude.ai']);
      expect(list.allowsOrigin('https://chatgpt.com'), isTrue);
      expect(list.allowsOrigin('https://evil.chatgpt.com'), isFalse);
      expect(list.allowsOrigin('https://chatgpt.com.evil.example'), isFalse);
      expect(list.allowsOrigin('https://chatgpt.com:8443'), isFalse);
      expect(list.allowsUrl('https://chatgpt.com/c/123'), isTrue);
      expect(list.allowsUrl('https://evil.chatgpt.com/c/123'), isFalse);
      expect(list.allowsUrl('http://chatgpt.com/c/123'), isFalse);
      expect(CustomSiteAllowlist(const []).allowsOrigin('https://chatgpt.com'), isFalse);
    });
  });

  group('xiaodou gate epoch + onAccepted', () {
    test('gate closed: injected transport zero egress, no fire', () async {
      _gate(open: false);
      var calls = 0, fired = 0;
      await expectLater(
        XiaodouSender.sendOnce(_acct('xd4d-gate', AccountChannel.xiaodou), 'hi',
            transport: _xdHappy(onCall: () => calls++), onAccepted: () async => fired++),
        throwsA(isA<XiaodouSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)),
      );
      expect(calls, 0);
      expect(fired, 0);
    });

    test('ACK+text evidence fires exactly once, reply returned', () async {
      _gate(open: true, channels: {AccountChannel.xiaodou});
      var fired = 0;
      final text = await XiaodouSender.sendOnce(
          _acct('xd4d-happy', AccountChannel.xiaodou), 'hi',
          transport: _xdHappy(), onAccepted: () async => fired++);
      expect(text, '小豆回复');
      expect(fired, 1);
      expect(XiaodouSender.capability.supportsOnAccepted, isTrue);
    });

    test('PRE_ no fire; POST_ fires once, submitted', () async {
      _gate(open: true, channels: {AccountChannel.xiaodou});
      var fired = 0;
      XiaodouTransport failing(String code) =>
          (a, {required prompt, required clearContext}) async => throw StateError(code);
      await expectLater(
        XiaodouSender.sendOnce(_acct('xd4d-pre', AccountChannel.xiaodou), 'hi',
            transport: failing('PRE_XIAODOU_RECENT_1'), onAccepted: () async => fired++),
        throwsA(isA<XiaodouSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)),
      );
      expect(fired, 0);
      await expectLater(
        XiaodouSender.sendOnce(_acct('xd4d-post', AccountChannel.xiaodou), 'hi',
            transport: failing('POST_XIAODOU_STREAM_1'), onAccepted: () async => fired++),
        throwsA(isA<XiaodouSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.submitted)),
      );
      expect(fired, 1);
    });

    test('accepted callback failure: submitted, transport once, no resend', () async {
      _gate(open: true, channels: {AccountChannel.xiaodou});
      var calls = 0;
      await expectLater(
        XiaodouSender.sendOnce(_acct('xd4d-accfail', AccountChannel.xiaodou), 'hi',
            transport: _xdHappy(onCall: () => calls++),
            onAccepted: () async => throw StateError('disk')),
        throwsA(isA<XiaodouSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.submitted)),
      );
      expect(calls, 1);
    });

    test('epoch flip during transport: unknown, partial kept', () async {
      _gate(open: true, channels: {AccountChannel.xiaodou});
      XiaodouTransport flipping = (a, {required prompt, required clearContext}) async {
        _gate(open: false);
        _gate(open: true, channels: {AccountChannel.xiaodou}); // 关后重开 epoch 已变
        return (conversationId: 'c1', events: [('CHUNK', _blocks('在途回复')), ('SSE_REPLY_END', '')]);
      };
      await expectLater(
        XiaodouSender.sendOnce(_acct('xd4d-flip', AccountChannel.xiaodou), 'hi',
            transport: flipping),
        throwsA(isA<XiaodouSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.unknown)
            .having((e) => e.partialText, 'p', '在途回复')),
      );
    });

    test('empty stream: poll-found reply is acceptance evidence, fires once', () async {
      _gate(open: true, channels: {AccountChannel.xiaodou});
      var fired = 0;
      final text = await XiaodouSender.sendOnce(
        _acct('xd4d-poll', AccountChannel.xiaodou),
        'hi',
        transport: (a, {required prompt, required clearContext}) async =>
            (conversationId: 'c1', events: const <(String, String)>[]),
        pollTransport: (a, {required limit}) async => [
          {
            'user_type': 2,
            'conversation_id': 'c1',
            'reply_id': '',
            'create_time': DateTime.now().millisecondsSinceEpoch ~/ 1000,
            'content': '轮询回复',
          },
        ],
        pollDelay: Duration.zero,
        onAccepted: () async => fired++,
      );
      expect(text, '轮询回复');
      expect(fired, 1);
    });

    test('sendWithAntiBan happy fires once; gate closed zero egress', () async {
      SharedPreferences.setMockInitialValues({});
      final store = AccountStore(prefs: await SharedPreferences.getInstance());
      await store.seedForTest(_acct('xd4d-store', AccountChannel.xiaodou));
      _gate(open: false);
      var calls = 0, fired = 0;
      await expectLater(
        XiaodouSender.sendWithAntiBan(store, 'xd4d-store', 'hi',
            transport: _xdHappy(onCall: () => calls++), onAccepted: () async => fired++),
        throwsA(isA<AccountGateClosedException>()),
      );
      expect(calls, 0);
      _gate(open: true, channels: {AccountChannel.xiaodou});
      final text = await XiaodouSender.sendWithAntiBan(store, 'xd4d-store', 'hi',
          transport: _xdHappy(onCall: () => calls++), onAccepted: () async => fired++);
      expect(text, '小豆回复');
      expect(calls, 1);
      expect(fired, 1);
    });
  });

  group('dom/custom honest surface', () {
    test('custom sendOnce: origin not opted-in zero egress despite preset', () async {
      // 渠道开但 origin 未逐个 opt-in:预设存在不等于授权。
      _gate(open: true, channels: {AccountChannel.custom});
      var calls = 0;
      await expectLater(
        DomSender.sendOnce(
            _acct('cu4d-noopt', AccountChannel.custom, origin: 'https://chatgpt.com'), 'hi',
            transport: (a, {required prompt}) async {
              calls++;
              return 'x';
            }),
        throwsA(isA<DomSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.notSubmitted)),
      );
      expect(calls, 0);
    });

    test('custom sendOnce exact origin opted-in sends; preset adapter hit', () async {
      _gate(open: true, channels: {AccountChannel.custom}, origins: {'https://chatgpt.com'});
      final text = await DomSender.sendOnce(
          _acct('cu4d-ok', AccountChannel.custom, origin: 'https://chatgpt.com'), 'hi',
          transport: (a, {required prompt}) async => 'DOM 回复内容');
      expect(text, 'DOM 回复内容');
      expect(domAdapterForCustomOrigin('https://chatgpt.com').composerSelectors.first,
          '#prompt-textarea');
      expect(domAdapterForCustomOrigin('https://evil.chatgpt.com'),
          same(genericDomAdapter));
    });

    test('dom epoch flip during transport: unknown with partial', () async {
      _gate(open: true, channels: {AccountChannel.custom}, origins: {'https://claude.ai'});
      await expectLater(
        DomSender.sendOnce(
            _acct('cu4d-flip', AccountChannel.custom, origin: 'https://claude.ai'), 'hi',
            transport: (a, {required prompt}) async {
              _gate(open: false);
              return '在途 DOM 文本';
            }),
        throwsA(isA<DomSendException>()
            .having((e) => e.outcome, 'o', TurnOutcome.unknown)
            .having((e) => e.partialText, 'p', '在途 DOM 文本')),
      );
    });

    test('dom no onAccepted: dispatch fail-closed, zero egress', () async {
      expect(DomSender.supportsOnAccepted, isFalse);
      _gate(open: true, channels: {AccountChannel.custom}, origins: {'https://claude.ai'});
      SharedPreferences.setMockInitialValues({});
      final store = AccountStore(prefs: await SharedPreferences.getInstance());
      final acct = _acct('cu4d-reg', AccountChannel.custom, origin: 'https://claude.ai');
      registerDomExecutors(store, [acct]);
      expect(MemberExecutorRegistry.isReady('cu4d-reg', MemberKind.accountChannel), isTrue);
      expect(
        () => MemberExecutorRegistry.dispatch('cu4d-reg', MemberKind.accountChannel, 'hi',
            channel: AccountChannel.custom, onAccepted: () async {}),
        throwsA(isA<StateError>()
            .having((e) => e.message, 'm', startsWith('EXECUTOR_ON_ACCEPTED_UNSUPPORTED'))),
      );
      MemberExecutorRegistry.unregister('cu4d-reg', MemberKind.accountChannel);
    });
  });
}
