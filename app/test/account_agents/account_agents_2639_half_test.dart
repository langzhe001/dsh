// 2.6.39 后半负例:小豆待槽/半对/裸END/轮询回声,Hark 非直冒充/
// 占位抢空/无序终快照/去重终单调,DOM 遮挡新鲜静态核。
import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/account_agents/channels/dom_sender.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/channels/xiaodou_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';

AccountRecord _rec(AccountChannel c, {String id = 'a2639h'}) => AccountRecord(
  id: id,
  channel: c,
  label: 'x',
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

void main() {
  setUp(() { AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: const {AccountChannel.hark, AccountChannel.cue, AccountChannel.grok}, loaded: true, epoch: 9000)); });
  test('小豆无id FULL/generic/content_block 待槽不覆 preACK 补丁,END 释放', () {
    final acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent(
      'STREAM',
      jsonEncode({
        'patch_op': [
          {
            'patch_object': 'b1',
            'patch_value': {
              'text_block': {'text': '补丁文'},
            },
          },
        ],
      }),
    );
    expect(acc.combinedText, '补丁文');
    acc.pushEvent(
      'FULL_MSG_NOTIFY',
      jsonEncode({
        'message': {'user_type': 2, 'content': '别轮更长全文内容'},
      }),
    );
    expect(acc.combinedText, '补丁文'); // 待槽挂起不覆
    acc.pushEvent(
      'STREAM',
      jsonEncode({
        'content_block': [
          {
            'block_id': 'b2',
            'content': {
              'text_block': {'text': '顶层绕槽更长文'},
            },
          },
        ],
      }),
    );
    expect(acc.combinedText, '补丁文'); // content_block 不绕槽
    acc.pushEvent('SSE_REPLY_END', '{}');
    expect(acc.combinedText, contains('更长')); // END 释放待槽最长
  });

  test('小豆半对不首锁+带id全文待成对ACK,异qid丢弃', () {
    final acc = XiaodouSseAccumulator();
    acc.pushEvent(
      'FULL_MSG_NOTIFY',
      jsonEncode({
        'message': {'user_type': 2, 'reply_id': 'q-other', 'content': '异轮全文'},
      }),
    );
    acc.pushEvent('SSE_ACK', '{"query_list":[{"question_id":"q-old"}]}');
    expect(acc.pendingQuestionId, 'q-old');
    expect(acc.combinedText, isEmpty); // 半对不授权应用
    acc.pushEvent('SSE_ACK', '{"query_list":[{"question_id":"q1"}]}');
    expect(acc.pendingQuestionId, 'q1'); // 后到半对覆盖首锁
    acc.pushEvent('SSE_ACK', '{"query_list":[{"question_id":"q1"}],"ack_client_meta":{"conversation_id":"c1"}}');
    expect(acc.questionId, 'q1');
    expect(acc.combinedText, isEmpty); // 异 qid 待全文已丢
  });

  test('小豆裸END形:[500]/{data:429}/引号码/false 全分类停', () {
    for (final (payload, code) in [('[500]', 500), ('{"data":429}', 429), (jsonEncode('"403"'), 403)]) {
      final acc = XiaodouSseAccumulator();
      acc.pushEvent('SSE_REPLY_END', payload);
      expect(acc.errorCode, code, reason: payload);
      expect(acc.structuredKind, isNotNull, reason: payload);
    }
    final acc = XiaodouSseAccumulator();
    acc.pushEvent('SSE_REPLY_END', 'false');
    expect(acc.structuredKind, isNotNull);
  });

  test('小豆轮询回声纠:bot标注原文复读/缺user_type弱证据不认', () {
    expect(
      findXiaodouReplyInRecent(
        [
          {'user_type': 2, 'conversation_id': 'c1', 'reply_id': 'q1', 'create_time': 1001, 'content': 'hi'},
        ],
        questionId: 'q1',
        conversationId: 'c1',
        startedSec: 950,
        prompt: 'hi',
      ),
      isNull,
    );
    expect(
      findXiaodouReplyInRecent(
        [
          {'conversation_id': '', 'reply_id': 'q1', 'content': '弱证据'},
        ],
        questionId: 'q1',
        conversationId: 'c1',
        startedSec: 950,
        prompt: 'hi',
      ),
      isNull,
    );
    expect(
      findXiaodouReplyInRecent(
        [
          {'conversation_id': 'c1', 'reply_id': 'q1', 'create_time': 1001, 'content': '真回复'},
        ],
        questionId: 'q1',
        conversationId: 'c1',
        startedSec: 950,
        prompt: 'hi',
      ),
      '真回复',
    );
  });

  test('Hark 无序终快照延伸增量终态+非直终态不抢先见流式', () async {
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.hark}, loaded: true, epoch: 3901),
    );
    var poll = 0;
    Future<(int, String)> t(
      AccountRecord a, {
      required String method,
      required String path,
      Map<String, String> query = const {},
      String? body,
    }) async {
      if (path.endsWith('/conversations/main')) {
        return (200, '{"conversationId":"c1"}');
      }
      if (path.endsWith('/messages/send')) return (200, '{}');
      poll++;
      if (poll == 1) {
        return (
          200,
          jsonEncode({
            'frames': [
              {
                'type': 'snapshot',
                'data': {
                  'messages': [
                    {'id': 'old', 'role': 'assistant', 'content': 'old', 'isStreaming': false},
                  ],
                },
              },
            ],
          }),
        );
      }
      if (poll == 2) {
        // 增量先终态(截断形)+他端终态冒充后到。
        return (
          200,
          jsonEncode({
            'frames': [
              {
                'type': 'patches',
                'data': [
                  {
                    'op': 'message_update',
                    'id': 'new1',
                    'fields': {'delta': 'hello', 'isStreaming': false},
                  },
                  {
                    'op': 'entry_add',
                    'id': 'evil',
                    'value': {'id': 'evil', 'role': 'assistant', 'content': '冒充终态', 'isStreaming': false},
                  },
                ],
              },
            ],
          }),
        );
      }
      // 终快照后到延伸 new1;部分快照重放同帧不被去重误杀。
      return (
        200,
        jsonEncode({
          'frames': [
            {
              'type': 'snapshot',
              'data': {
                'messages': [
                  {'id': 'new1', 'role': 'assistant', 'content': 'hello world', 'isStreaming': false},
                ],
              },
            },
          ],
        }),
      );
    }

    final text = await HarkSender.sendOnce(
      _rec(AccountChannel.hark),
      'hi',
      transport: t,
      pollInterval: const Duration(milliseconds: 1),
    );
    expect(text, 'hello world');
  });

  test('DOM 恰24000完整不误杀,超限仍截断停', () async {
    final ok = 'a' * 24000;
    expect(
      await DomSender.sendOnce(_rec(AccountChannel.grok), 'hi', transport: (a, {required prompt}) async => ok),
      ok,
    );
    await expectLater(
      DomSender.sendOnce(_rec(AccountChannel.grok), 'hi', transport: (a, {required prompt}) async => 'a' * 24001),
      throwsA(isA<DomSendException>()),
    );
  });

  test('原生静态核:遮挡多边形模糊mask字体/墙宽限/guest验证码填', () {
    final kt = File('android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt')
        .readAsStringSync();
    expect(kt, contains('鞋带面积'));
    expect(kt, contains('blur'));
    expect(kt, contains('background-clip:text'));
    expect(kt, contains('fontSize'));
    expect(kt, contains('elementFromPoint'));
    expect(kt, contains('wallObserve'));
    expect(kt, contains('guestWallShown'));
    expect(kt, contains("'captcha'"));
    expect(kt, contains('freshParts'));
    expect(kt, contains('truncStable'));
  });
}
