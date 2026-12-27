// Fidelity slice B:dot/xiaodou/custom/dom 对照 MAAM 原版
// (protocol_dot.rs/protocol_xiaodou.rs/site_adapters.rs)
// 的 error 偏差修复回归。intentional 偏差(dot Calpico
// 目标/custom 四预设/精确 origin/抗封加严)不在此翻案。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/custom_site.dart';
import 'package:dsh_app/account_agents/channels/dom_sender.dart';
import 'package:dsh_app/account_agents/channels/dot_sender.dart';
import 'package:dsh_app/account_agents/channels/xiaodou_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';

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

var _epoch = 7700;
void _openGate(Set<AccountChannel> channels) {
  _epoch++;
  AccountChannelGate.rememberForTest(AccountChannelSwitches(
    master: true,
    channels: channels,
    loaded: true,
    epoch: _epoch,
  ));
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('dot fidelity', () {
    test('dotMsgId is UUID v4 (MAAM request_id/idempotency_token)', () {
      final re = RegExp(
          r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$');
      final ids = List.generate(50, (_) => dotMsgId());
      for (final id in ids) {
        expect(re.hasMatch(id), isTrue, reason: id);
      }
      expect(ids.toSet(), hasLength(50));
    });

    test('result errorMessage PRE_ is notSubmitted, no onAccepted', () async {
      _openGate({AccountChannel.dot});
      var accepted = 0;
      await expectLater(
        DotSender.sendOnce(_acct('fb-dot-pre', AccountChannel.dot), 'hi',
            transport: (a, {required prompt, required msgId, required sentAtMs}) async =>
                (text: '', finished: false, acked: false, errorMessage: 'PRE_DOT_CONNECT'),
            onAccepted: () async => accepted++),
        throwsA(isA<DotSendException>()
            .having((e) => e.outcome, 'outcome', TurnOutcome.notSubmitted)),
      );
      expect(accepted, 0);
    });

    test('result errorMessage POST_/NEEDS_AUTH is submitted+auth, accepted once',
        () async {
      _openGate({AccountChannel.dot});
      var accepted = 0;
      await expectLater(
        DotSender.sendOnce(_acct('fb-dot-post', AccountChannel.dot), 'hi',
            transport: (a, {required prompt, required msgId, required sentAtMs}) async => (
                  text: 'partial',
                  finished: false,
                  acked: true,
                  errorMessage: 'POST_DOT_NEEDS_AUTH'
                ),
            onAccepted: () async => accepted++),
        throwsA(isA<DotSendException>()
            .having((e) => e.outcome, 'outcome', TurnOutcome.submitted)
            .having((e) => e.kind, 'kind', ChannelErrorKind.auth)
            .having((e) => e.partialText, 'partial', 'partial')),
      );
      expect(accepted, 1);
    });
  });

  group('xiaodou fidelity', () {
    test('outbound endpoints include launch/core bot fallback', () {
      expect(XiaodouSender.outboundEndpoints.join('\n'),
          contains('/alice/user/launch/core'));
      expect(XiaodouSender.outboundEndpoints.join('\n'),
          contains('/im/chain/recent_conv'));
      expect(XiaodouSender.outboundEndpoints.join('\n'),
          contains('/chat/completion'));
    });

    test('extractBlocksText content JSON code fenced, unknown JSON dropped', () {
      expect(
        XiaodouSseAccumulator.extractBlocksText([
          {
            'block_type': 10000,
            'content': jsonEncode({'code': 'print(1)', 'language': 'python'}),
          }
        ]),
        '\n```python\nprint(1)\n```\n',
      );
      expect(
        XiaodouSseAccumulator.extractBlocksText([
          {'block_type': 10000, 'content': jsonEncode({'foo': 'bar'})}
        ]),
        '',
      );
      expect(
        XiaodouSseAccumulator.extractBlocksText([
          {'block_type': 10000, 'content': '{malformed'}
        ]),
        '',
      );
    });

    test('extractMessageText content map/JSON not toString-ed', () {
      expect(
          XiaodouSseAccumulator.extractMessageText({
            'content': {'text': 'hello'}
          }),
          'hello');
      expect(
          XiaodouSseAccumulator.extractMessageText({
            'content': jsonEncode({'code': 'x=1', 'language': 'dart'})
          }),
          '\n```dart\nx=1\n```\n');
      expect(
          XiaodouSseAccumulator.extractMessageText({
            'content': {'other': 1}
          }),
          '');
    });

    test('patch content JSON code/text parsed, raw JSON not spliced', () {
      final acc = XiaodouSseAccumulator();
      acc.pushEvent(
          'SSE_ACK',
          jsonEncode({
            'query_list': [
              {'question_id': 'q1'}
            ],
            'ack_client_meta': {'conversation_id': 'c1'},
          }));
      acc.pushEvent(
          'CHUNK',
          jsonEncode({
            'patch_op': [
              {
                'patch_type': 1,
                'patch_object': 'b1',
                'patch_value': {
                  'content': jsonEncode({'code': 'a+b', 'language': 'js'}),
                },
              }
            ],
          }));
      expect(acc.combinedText, contains('```js\na+b\n```'));
      expect(acc.combinedText, isNot(contains('"code"')));
    });

    test('combinedText compares runes not UTF-16 length', () {
      final acc = XiaodouSseAccumulator();
      acc.pushEvent(
          'SSE_ACK',
          jsonEncode({
            'query_list': [
              {'question_id': 'q1'}
            ],
            'ack_client_meta': {'conversation_id': 'c1'},
          }));
      acc.pushEvent(
          'CHUNK',
          jsonEncode({
            'patch_op': [
              {
                'patch_type': 1,
                'patch_object': 'b1',
                'patch_value': {
                  'content_block': [
                    {
                      'block_id': 'b1',
                      'block_type': 10000,
                      'content': {
                        'text_block': {'text': '😀😀'}
                      },
                    }
                  ],
                },
              }
            ],
          }));
      acc.pushEvent(
          'FULL_MSG_NOTIFY',
          jsonEncode({
            'message': {'user_type': 2, 'content': 'abc'}
          }));
      // 原版 chars:全文 3 > emoji 块 2,取全文。
      expect(acc.combinedText, 'abc');
    });

    test('recent merge contains semantics (no duplicate segments)', () {
      Map<String, dynamic> msg(String text, int t) => {
            'user_type': 2,
            'reply_id': 'q1',
            'conversation_id': 'c1',
            'create_time': t,
            'content': text,
          };
      // 子串段不重复追加。
      expect(
        findXiaodouReplyInRecent([msg('hello world', 100), msg('hello', 101)],
            questionId: 'q1', conversationId: 'c1', startedSec: 100),
        'hello world',
      );
      // 非前缀包含段替换,不双份拼接。
      expect(
        findXiaodouReplyInRecent([msg('world', 100), msg('hello world', 101)],
            questionId: 'q1', conversationId: 'c1', startedSec: 100),
        'hello world',
      );
      // 互不包含仍追加。
      expect(
        findXiaodouReplyInRecent([msg('one', 100), msg('two', 101)],
            questionId: 'q1', conversationId: 'c1', startedSec: 100),
        'one\n\ntwo',
      );
    });
  });

  group('custom/dom fidelity', () {
    test('generic preset selectors match MAAM generic adapter', () {
      final deepseek = customPresetById('deepseek')!;
      expect(deepseek.adapter.composerSelectors,
          ['textarea', '[contenteditable="true"]', '[role="textbox"]']);
      expect(deepseek.adapter.sendButtonSelectors, [
        'button[data-testid*="send" i]',
        'button[aria-label*="Send" i]',
        'button[aria-label*="发送"]',
        'button[type="submit"]',
      ]);
      expect(deepseek.adapter.stopButtonSelectors, [
        'button[aria-label*="Stop" i]',
        'button[aria-label*="停止"]',
        'button[data-testid*="stop" i]',
        '[aria-busy="true"]',
      ]);
      expect(deepseek.adapter.assistantSelectors, [
        '[data-message-author-role="assistant"]',
        '[data-role="assistant"]',
        '[data-testid*="assistant" i]',
      ]);
      expect(deepseek.adapter.preferEnterSubmit, isFalse);
    });

    test('chatgpt preset selectors match MAAM dot adapter', () {
      final chatgpt = customPresetById('chatgpt')!;
      expect(chatgpt.adapter.composerSelectors.first, '#prompt-textarea');
      expect(chatgpt.adapter.composerSelectors,
          contains('textarea[data-id]'));
      expect(chatgpt.adapter.sendButtonSelectors.first,
          'button[data-testid="send-button"]');
      expect(chatgpt.adapter.stopButtonSelectors.first,
          'button[data-testid="stop-button"]');
      expect(chatgpt.adapter.preferEnterSubmit, isTrue);
      expect(domAdapterForCustomOrigin('https://chatgpt.com'),
          same(chatgpt.adapter));
      expect(domAdapterForCustomOrigin('https://evil.chatgpt.com'),
          same(genericDomAdapter));
    });

    test('dom generic assistant selectors match MAAM, dot never DOM', () {
      expect(genericDomAdapter.assistantSelectors, [
        '[data-message-author-role="assistant"]',
        '[data-role="assistant"]',
        '[data-testid*="assistant" i]',
      ]);
      expect(domAdapterFor(AccountChannel.dot), isNull);
      expect(domAdapterFor(AccountChannel.custom), same(genericDomAdapter));
      expect(DomSender.supportsOnAccepted, isFalse);
    });
  });
}
