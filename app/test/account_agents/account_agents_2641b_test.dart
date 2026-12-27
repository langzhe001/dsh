// 2.6.41b 活阻断 5-9:cue逐结构/notify父历史/小豆待槽END封印
// 畸形ACK/hark直占位合并/DOM遮挡墙分类。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/channels/dom_sender.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/channels/xiaodou_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';

AccountRecord _rec(AccountChannel c) => AccountRecord(
      id: 'a2641b',
      channel: c,
      label: 'x',
      profileId: 'p-a2641b',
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
  setUp(() { AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: const {AccountChannel.hark, AccountChannel.cue, AccountChannel.grok}, loaded: true, epoch: 9000)); });
  test('5 cue preAck逐出伪装delta的结构验证码不静默成功', () {
    final acc = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 10000);
    Map<String, Object?> ev(Map<String, Object?> e, [Map<String, Object?> extra = const {}]) =>
        {'type': 'event', 'sessionId': 's1', ...extra, 'event': e};
    // 结构验证码伪装成指向用户消息的 delta(旧 disposable 形)。
    acc.pushFrame(ev({
      'type': 'chatDelta', 'id': 'cap1', 'sender': 'assistant',
      'timestamp': 10001, 'targetEventId': 'u1',
      'delta': {'content': 'x'}
    }, {'captcha': true}), 's1');
    for (var i = 0; i < 2000; i++) {
      acc.pushFrame(ev({
        'type': 'chatDelta', 'id': 'd$i', 'sender': 'assistant',
        'timestamp': 10002 + i, 'targetEventId': 'a1',
        'delta': {'content': 'x'}
      }), 's1');
    }
    acc.pushFrame(ev({'type': 'chat', 'id': 'u1', 'sender': 'user', 'timestamp': 13000}), 's1');
    expect(acc.structuredKind, ChannelErrorKind.captcha);
  });

  test('5 cue preAck无sid终态不被逐出静默', () {
    final acc = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 10000);
    acc.pushFrame({'type': 'agent_error', 'message': 'captcha required', 'timestamp': 10001}, 's1');
    for (var i = 0; i < 2000; i++) {
      acc.pushFrame({
        'type': 'event', 'sessionId': 's1',
        'event': {
          'type': 'chatDelta', 'id': 'd$i', 'sender': 'assistant',
          'timestamp': 10002 + i, 'targetEventId': 'a1',
          'delta': {'content': 'x'}
        }
      }, 's1');
    }
    acc.finish();
    expect(acc.structuredKind, isNotNull);
  });

  test('6 cue notify信封/嵌套父历史增量不重放', () {
    Map<String, Object?> notifyItem(String text) => {
          'sessionId': 's1',
          'event': {
            'type': 'chatDelta', 'id': 'h-$text', 'sender': 'assistant',
            'timestamp': 10002, 'targetEventId': 'a1',
            'delta': {'content': text}
          }
        };
    CueStreamAccumulator acked() {
      final a = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 10000);
      a.pushFrame({
        'type': 'event', 'sessionId': 's1',
        'event': {'type': 'chat', 'id': 'u1', 'sender': 'user', 'timestamp': 10001}
      }, 's1');
      return a;
    }

    // 信封层 obj 历史标记。
    var acc = acked();
    acc.pushFrame({
      'type': 'event', 'sessionId': 's1', 'isHistory': true,
      'event': {'type': 'eventsNotifyEventsAfter', 'events': [notifyItem('旧1')]}
    }, 's1');
    expect(acc.combinedText, isEmpty);
    // notify 事件嵌套父层历史标记。
    acc = acked();
    acc.pushFrame({
      'type': 'event', 'sessionId': 's1',
      'event': {
        'type': 'eventsNotifyEventsAfter',
        'parent': {'history': true},
        'events': [notifyItem('旧2')]
      }
    }, 's1');
    expect(acc.combinedText, isEmpty);
    // item 历史标记 + 嵌套 notify(递归丢外壳形)。
    acc = acked();
    acc.pushFrame({
      'type': 'event', 'sessionId': 's1',
      'event': {
        'type': 'eventsNotifyEventsAfter',
        'events': [
          {
            'sessionId': 's1', 'history': {'batch': 1},
            'event': {
              'type': 'eventsNotifyEventsAfter',
              'events': [notifyItem('旧3')]
            }
          }
        ]
      }
    }, 's1');
    expect(acc.combinedText, isEmpty);
    // 内层父层标记 + replay 字符串形。
    acc = acked();
    acc.pushFrame({
      'type': 'event', 'sessionId': 's1',
      'event': {
        'type': 'eventsNotifyEventsAfter',
        'events': [
          {
            'sessionId': 's1',
            'event': {
              'type': 'chatDelta', 'id': 'h4', 'sender': 'assistant',
              'timestamp': 10002, 'targetEventId': 'a1', 'replay': 'batch-9',
              'delta': {'content': '旧4'}
            }
          }
        ]
      }
    }, 's1');
    expect(acc.combinedText, isEmpty);
  });

  String full(String? qid, String text) => jsonEncode({
        'message': {
          'user_type': 2,
          'reply_id': ?qid,
          'content': text,
        }
      });
  String ack(String qid) => jsonEncode({
        'query_list': [
          {'question_id': qid}
        ],
        'ack_client_meta': {'conversation_id': 'c1'}
      });

  test('7 小豆待槽异qid最长不抢占真回复/无id不捏qid', () {
    var acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('FULL_MSG_NOTIFY', full('B', '别轮很长很长的全文文本不该认'));
    acc.pushEvent('FULL_MSG_NOTIFY', full('A', '真回复'));
    acc.pushEvent('SSE_ACK', ack('A'));
    expect(acc.combinedText, '真回复');
    // 无 id 长文先到,真 qid 短文后到:无 id 不继承 qid 冒充。
    acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('FULL_MSG_NOTIFY', full(null, '无id很长很长的文本不该冒充'));
    acc.pushEvent('FULL_MSG_NOTIFY', full('A', '真回复二'));
    acc.pushEvent('SSE_ACK', ack('A'));
    expect(acc.combinedText, '真回复二');
  });

  test('7 小豆裸END释放后post-END冲突帧不覆preACK补丁', () {
    final acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('FULL_MSG_NOTIFY', full(null, '真回复补丁文本'));
    acc.pushEvent('SSE_REPLY_END', '');
    expect(acc.combinedText, '真回复补丁文本');
    acc.pushEvent('FULL_MSG_NOTIFY', full('X', '冲突轮更长更长的全文覆写尝试'));
    expect(acc.combinedText, '真回复补丁文本');
    // generic 通道冲突 qid 同样不绕。
    acc.pushEvent('MESSAGE', full('Y', '冲突generic更长文本覆写尝试啊'));
    expect(acc.combinedText, '真回复补丁文本');
  });

  test('7 小豆裸形畸形ACK不崩fail-closed', () {
    for (final data in [
      '{"query_list":"oops","question_id":{"x":1}}',
      '{"query_list":[123],"ack_client_meta":"oops"}',
      '123',
      '["oops"]',
      '"qid"',
      'true',
    ]) {
      final acc = XiaodouSseAccumulator(prompt: 'hi');
      acc.pushEvent('SSE_ACK', data); // 不崩
      expect(acc.structuredKind, ChannelErrorKind.protocolChanged, reason: data);
      expect(acc.questionId, isNull, reason: data);
    }
    // 列表裹对象形可展开冻结。
    final acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('SSE_ACK',
        '[{"query_list":[{"question_id":"A"}],"ack_client_meta":{"conversation_id":"c1"}}]');
    expect(acc.questionId, 'A');
  });

  test('8 hark合并尾段重复不双吸/短串仍拼接', () {
    expect(mergeHarkPlaceholder('abcdefgh', 'efgh'), 'abcdefgh');
    expect(mergeHarkPlaceholder('efgh', 'abcdefgh'), 'abcdefgh');
    expect(mergeHarkPlaceholder('目的', '的'), '目的的');
    expect(mergeHarkPlaceholder('abcdefgh', 'xyz'), 'abcdefghxyz');
  });

  test('8 hark direct占位回声/基线原文不冒充新回复', () async {
    Future<void> scenario(String deltaText, String baselineText) async {
      String? responseId;
      var polls = 0;
      Future<(int, String)> t(AccountRecord a,
          {required String method,
          required String path,
          Map<String, String> query = const {},
          String? body}) async {
        if (path.endsWith('/conversations/main')) {
          return (200, '{"conversationId":"c1"}');
        }
        if (path.endsWith('/messages/send')) {
          responseId = (jsonDecode(body!) as Map)['responseMessageId'] as String;
          return (200, '{}');
        }
        polls++;
        if (polls == 1) {
          return (200, jsonEncode({
            'frames': [
              {
                'type': 'snapshot',
                'data': {
                  'messages': [
                    {'id': 'old1', 'role': 'assistant', 'content': baselineText, 'isStreaming': false}
                  ]
                }
              }
            ]
          }));
        }
        return (200, jsonEncode({
          'frames': [
            {
              'type': 'patches',
              'data': [
                {
                  'op': 'message_update', 'id': responseId,
                  'fields': {'delta': deltaText}
                }
              ]
            }
          ]
        }));
      }

      await expectLater(
        HarkSender.sendOnce(_rec(AccountChannel.hark), '回声问题文本',
            transport: t,
            pollDeadline: const Duration(milliseconds: 350),
            pollInterval: const Duration(milliseconds: 10)),
        throwsA(isA<HarkSendException>()
            .having((e) => e.partialText, 'partial', isEmpty)),
      );
    }

    await scenario('回声问题文本', '基线旧回复');
    const baseline = '基线旧回复原文重放冒充本轮新回复的长文本内容啊';
    await scenario(baseline, baseline);
  });

  test('9 DOM遮挡/基线相同/超时墙原生码分类停号', () {
    var e = mapDomNativeError('POST_DOM_TIMEOUT_GUEST_WALL', 'x');
    expect(e.outcome, TurnOutcome.submitted);
    expect(e.kind, ChannelErrorKind.auth);
    e = mapDomNativeError('POST_DOM_TIMEOUT_CAPTCHA_WALL', 'x');
    expect(e.outcome, TurnOutcome.submitted);
    expect(e.kind, ChannelErrorKind.captcha);
    e = mapDomNativeError('PRE_DOM_OCCLUDED_CLIP_POINTER_NONE', 'x');
    expect(e.outcome, TurnOutcome.notSubmitted);
    expect(e.kind, ChannelErrorKind.protocolChanged);
    e = mapDomNativeError('POST_DOM_BASELINE_SAME_TEXT_NOT_SHOWN', 'x');
    expect(e.outcome, TurnOutcome.submitted);
    expect(e.kind, ChannelErrorKind.protocolChanged);
  });

  test('9 DOM墙面头尾窗/短墙停号,长正文中段谈及放行', () async {
    final acc = _rec(AccountChannel.grok);
    final filler = '正文内容填充。' * 60;
    await expectLater(
      DomSender.sendOnce(acc, 'hi',
          transport: (a, {required prompt}) async => 'Continue as guest$filler'),
      throwsA(isA<DomSendException>()
          .having((e) => e.kind, 'kind', ChannelErrorKind.auth)),
    );
    await expectLater(
      DomSender.sendOnce(acc, 'hi',
          transport: (a, {required prompt}) async => '$filler Please complete the captcha'),
      throwsA(isA<DomSendException>()
          .having((e) => e.kind, 'kind', ChannelErrorKind.captcha)),
    );
    await expectLater(
      DomSender.sendOnce(acc, 'hi',
          transport: (a, {required prompt}) async => 'Verify you are not a robot'),
      throwsA(isA<DomSendException>()
          .having((e) => e.kind, 'kind', ChannelErrorKind.captcha)),
    );
    final ok = await DomSender.sendOnce(acc, 'hi',
        transport: (a, {required prompt}) async =>
            '$filler 这里讨论 captcha required 的处理方式 $filler');
    expect(ok, contains('讨论'));
  });
}
