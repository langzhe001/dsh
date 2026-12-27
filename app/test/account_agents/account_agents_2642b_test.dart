// 2.6.42b 线B负例:cue 历史 camel/list/deep13、sid/ts 别名
// 嵌套外增量旧 ts、notify events+items/非对象/深度;小豆
// flush/END 重封/前缀跨 qid/同封重写/裸畸形补丁/原生洪;
// hark system/tool 扩展/回声变体/基线稳空截;DOM 基线编辑/
// 新鲜窗遮挡/墙中段/变体宽限交替晚基线。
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
  id: 'a2642b',
  channel: c,
  label: 'x',
  profileId: 'p-a2642b',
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
  CueStreamAccumulator acked() {
    final a = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 10000);
    a.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {'type': 'chat', 'id': 'u1', 'sender': 'user', 'timestamp': 10001},
    }, 's1');
    return a;
  }

  Map<String, dynamic> delta(String text, [Map<String, dynamic> extra = const {}]) => {
    'type': 'event',
    'sessionId': 's1',
    'event': {
      'type': 'chatDelta',
      'id': 'd1',
      'sender': 'assistant',
      'timestamp': 10002,
      'targetEventId': 'a1',
      'delta': {'content': text},
      ...extra,
    },
  };

  test('6 cue 历史 camel/list/deep13 不冒充', () {
    for (final extra in [
      {'isHistoryReplay': true},
      {'fromHistoryCache': 'yes'},
      {'historyReplayFlag': 1},
      {'History': true},
      {
        'tags': ['history'],
      },
      {
        'flags': [
          ['replay'],
        ],
      },
      {
        'labels': [
          {'history': true},
        ],
      },
      {'source': 'historyReplay'},
      {'mode': 'snapshotReplay'},
    ]) {
      final acc = acked();
      acc.pushFrame(delta('old', extra), 's1');
      expect(acc.combinedText, isEmpty, reason: '$extra');
    }
    // 父链 13 层历史标记。
    var deep = <String, dynamic>{'history': true};
    for (var i = 0; i < 13; i++) {
      deep = {'parent': deep};
    }
    final acc = acked();
    acc.pushFrame(delta('old', deep), 's1');
    expect(acc.combinedText, isEmpty);
    // 良性不误杀。
    final ok = acked();
    ok.pushFrame(
      delta('new', {
        'isHistoryReplay': false,
        'tags': ['live'],
      }),
      's1',
    );
    expect(ok.combinedText, 'new');
  });

  test('7 cue sid/ts 别名嵌套外增量旧 ts', () {
    // 外层 meta conversationId 他会话。
    var acc = acked();
    acc.pushFrame({
      'type': 'event',
      'meta': {'conversationId': 's2'},
      'event': {
        'type': 'chatDelta',
        'id': 'd1',
        'sender': 'assistant',
        'timestamp': 10002,
        'targetEventId': 'a1',
        'delta': {'content': 'other'},
      },
    }, 's1');
    expect(acc.combinedText, isEmpty);
    // delta 嵌套 wrapper chatSessionId 冲突判协议。
    acc = acked();
    acc.pushFrame(
      delta('x', {
        'wrapper': {'chatSessionId': 's2', 'sessionId': 's1'},
      }),
      's1',
    );
    expect(acc.combinedText, isEmpty);
    expect(acc.structuredKind, ChannelErrorKind.protocolChanged);
    // B6:嵌套 meta/parent/envelope ts 是父链元数据,不一票
    // 陈旧整帧;ts 只认事件自身层强键(顶层旧 ts 仍丢,见他例)。
    for (final extra in [
      {
        'meta': {'eventTime': 1000},
      },
      {
        'parent': {'created': 1000},
      },
      {
        'delta2': {'timestampMs': 1000},
      },
    ]) {
      acc = acked();
      acc.pushFrame(delta('live', extra), 's1');
      expect(acc.combinedText, contains('live'), reason: '$extra');
    }
    acc = acked();
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'envelope': {'sentAt': 1000},
      'event': {
        'type': 'chatDelta',
        'id': 'd1',
        'sender': 'assistant',
        'timestamp': 10002,
        'targetEventId': 'a1',
        'delta': {'content': 'live'},
      },
    }, 's1');
    expect(acc.combinedText, contains('live'));
  });

  test('8 cue notify events+items 双表/非对象降级/深度', () {
    // items 表停号不被 events 表吞。
    var acc = acked();
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {
        'type': 'eventsNotifyEventsAfter',
        'events': [
          {
            'sessionId': 's1',
            'event': {
              'type': 'chatDelta',
              'id': 'd1',
              'sender': 'assistant',
              'timestamp': 10002,
              'targetEventId': 'a1',
              'delta': {'content': 'hi'},
            },
          },
        ],
        'items': [
          {
            'sessionId': 's1',
            'event': {'type': 'agent_error', 'captcha': true, 'timestamp': 10003},
          },
        ],
      },
    }, 's1');
    expect(acc.structuredKind, ChannelErrorKind.captcha);
    // events 非列表时 items 照常处理且记协议。
    acc = acked();
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {
        'type': 'eventsNotifyEventsAfter',
        'events': 'broken',
        'items': [
          {
            'sessionId': 's1',
            'event': {
              'type': 'chatDelta',
              'id': 'd1',
              'sender': 'assistant',
              'timestamp': 10002,
              'targetEventId': 'a1',
              'delta': {'content': 'hi'},
            },
          },
        ],
      },
    }, 's1');
    expect(acc.combinedText, 'hi');
    expect(acc.structuredKind, ChannelErrorKind.protocolChanged);
    // 非对象 item(JSON 字符串/列表裹)展开同门;纯标量记协议。
    acc = acked();
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {
        'type': 'eventsNotifyEventsAfter',
        'events': [
          jsonEncode({
            'sessionId': 's1',
            'event': {
              'type': 'chatDelta',
              'id': 'd1',
              'sender': 'assistant',
              'timestamp': 10002,
              'targetEventId': 'a1',
              'delta': {'content': 'str'},
            },
          }),
          42,
        ],
      },
    }, 's1');
    expect(acc.combinedText, 'str');
    expect(acc.structuredKind, ChannelErrorKind.protocolChanged);
    // 深嵌套 notify(6 层)内 delta 同门处理不丢。
    Map<String, dynamic> nest(int n) => n == 0
        ? {
            'sessionId': 's1',
            'event': {
              'type': 'chatDelta',
              'id': 'd1',
              'sender': 'assistant',
              'timestamp': 10002,
              'targetEventId': 'a1',
              'delta': {'content': 'deep'},
            },
          }
        : {
            'sessionId': 's1',
            'event': {
              'type': 'eventsNotifyEventsAfter',
              'events': [nest(n - 1)],
            },
          };
    acc = acked();
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {
        'type': 'eventsNotifyEventsAfter',
        'events': [nest(6)],
      },
    }, 's1');
    expect(acc.combinedText, 'deep');
  });

  String full(String? qid, String text) => jsonEncode({
    'message': {'user_type': 2, 'reply_id': ?qid, 'content': text},
  });
  String ack(String qid) => jsonEncode({
    'query_list': [
      {'question_id': qid},
    ],
    'ack_client_meta': {'conversation_id': 'c1'},
  });

  test('11 小豆 flush/END重封/前缀跨qid/同封重写/裸畸形补丁/原生洪', () {
    // 前缀跨 qid 不逐真槽:异 qid 长文以真文为前缀,ACK 真 qid 仍得真文。
    var acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('FULL_MSG_NOTIFY', full('A', '真回复文本'));
    acc.pushEvent('FULL_MSG_NOTIFY', full('B', '真回复文本加异轮后缀更长'));
    acc.pushEvent('SSE_ACK', ack('A'));
    expect(acc.combinedText, '真回复文本');
    // 同封 qid 非延伸重写阻断。
    acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('SSE_ACK', ack('A'));
    acc.pushEvent('FULL_MSG_NOTIFY', full('A', '封印原文'));
    acc.pushEvent('SSE_REPLY_END', '');
    acc.pushEvent('FULL_MSG_NOTIFY', full('A', '同封冲突重写更长文本'));
    expect(acc.combinedText, '封印原文');
    expect(acc.structuredKind, ChannelErrorKind.protocolChanged);
    // END 后冲突待槽不入槽,第二 END flush 不重封覆写。
    acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('FULL_MSG_NOTIFY', full(null, '真回复补丁文本'));
    acc.pushEvent('SSE_REPLY_END', '');
    acc.pushEvent(
      'MESSAGE',
      jsonEncode({
        'message': {'user_type': 2, 'reply_id': 'B', 'content': '冲突 generic 更长文本覆写'},
      }),
    );
    acc.pushEvent('SSE_REPLY_END', '');
    expect(acc.combinedText, '真回复补丁文本');
    // 裸畸形补丁:patch_op 非列表/项非对象记协议;裸 patch_value 文本入补丁。
    acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('SSE_ACK', ack('A'));
    acc.pushEvent('MESSAGE', jsonEncode({'patch_op': 'broken'}));
    expect(acc.structuredKind, ChannelErrorKind.protocolChanged);
    acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('SSE_ACK', ack('A'));
    acc.pushEvent(
      'MESSAGE',
      jsonEncode({
        'patch_op': [42],
      }),
    );
    expect(acc.structuredKind, ChannelErrorKind.protocolChanged);
    acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('SSE_ACK', ack('A'));
    acc.pushEvent(
      'MESSAGE',
      jsonEncode({
        'patch_op': [
          {'patch_type': 2, 'patch_object': 'b1', 'patch_value': '裸补丁文本'},
        ],
      }),
    );
    expect(acc.combinedText, contains('裸补丁文本'));
    // 裸 FULL 文本入待槽,END flush 释放;裸错误定终态。
    acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('FULL_MSG_NOTIFY', jsonEncode('裸全文回复'));
    acc.pushEvent('SSE_REPLY_END', '');
    expect(acc.combinedText, '裸全文回复');
    acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('STREAM_ERROR', '500');
    expect(acc.finished, isTrue);
    expect(acc.errorCode, 500);
    // 原生洪:事件量超界 boundExceeded 置位供 sendOnce 停扫。
    acc = XiaodouSseAccumulator(prompt: 'hi');
    for (var i = 0; i < 10005; i++) {
      acc.pushEvent('SSE_HEARTBEAT', '{}');
    }
    expect(acc.boundExceeded, isTrue);
    expect(acc.structuredKind, ChannelErrorKind.protocolChanged);
  });

  Future<void> harkScenario(String name, List<Object> pollFrames, {required bool expectOk, String? expectText}) async {
    String? responseId;
    var polls = 0;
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
      if (path.endsWith('/messages/send')) {
        responseId = (jsonDecode(body!) as Map)['responseMessageId'] as String;
        return (200, '{}');
      }
      polls++;
      if (polls == 1) {
        return (
          200,
          jsonEncode({
            'frames': [
              {
                'type': 'snapshot',
                'data': {
                  'messages': [
                    {'id': 'old1', 'role': 'assistant', 'content': '基线旧回复原文', 'isStreaming': false},
                  ],
                },
              },
            ],
          }),
        );
      }
      final frames = pollFrames.map((f) => jsonDecode(jsonEncode(f).replaceAll('RESP', responseId!))).toList();
      return (200, jsonEncode({'frames': frames}));
    }

    final future = HarkSender.sendOnce(
      _rec(AccountChannel.hark),
      '回声问题文本',
      transport: t,
      pollDeadline: const Duration(milliseconds: 600),
      pollInterval: const Duration(milliseconds: 10),
    );
    if (expectOk) {
      final text = await future;
      expect(text, isNotEmpty, reason: name);
      if (expectText != null) expect(text, expectText, reason: name);
    } else {
      await expectLater(future, throwsA(isA<HarkSendException>()), reason: name);
    }
  }

  test('12 hark system/tool扩展/回声变体/基线稳空截', () async {
    // role=assistant 但 sender=system 扩展冒充封堵。
    await harkScenario('senderSystem', [
      {
        'type': 'snapshot',
        'data': {
          'messages': [
            {'id': 'new1', 'role': 'assistant', 'sender': 'system', 'content': '系统扩展冒充回复', 'isStreaming': false},
          ],
        },
      },
    ], expectOk: false);
    // kind=tool_result 冒充封堵。
    await harkScenario('kindTool', [
      {
        'type': 'snapshot',
        'data': {
          'messages': [
            {'id': 'new1', 'role': 'assistant', 'kind': 'tool_result', 'content': '工具扩展冒充回复', 'isStreaming': false},
          ],
        },
      },
    ], expectOk: false);
    // 回声变体:markdown/标签/重复。
    for (final echo in ['**回声问题文本**', '用户:回声问题文本', '> 回声问题文本']) {
      await harkScenario('echo:$echo', [
        {
          'type': 'snapshot',
          'data': {
            'messages': [
              {'id': 'new1', 'role': 'assistant', 'content': echo, 'isStreaming': false},
            ],
          },
        },
      ], expectOk: false);
    }
    // 真回复仍可认。
    await harkScenario(
      'ok',
      [
        {
          'type': 'snapshot',
          'data': {
            'messages': [
              {'id': 'RESP', 'role': 'assistant', 'content': '真回复终态文本', 'isStreaming': false},
            ],
          },
        },
      ],
      expectOk: true,
      expectText: '真回复终态文本',
    );
  });

  test('13 DOM 基线编辑/新鲜窗遮挡/墙中段/变体宽限交替晚基线', () async {
    for (final code in [
      'POST_DOM_BASELINE_EDITED',
      'POST_DOM_FRESH_WINDOW_OCCLUSION_1_9',
      'POST_DOM_GRACE_ALTERNATE',
      'POST_DOM_LATE_BASELINE',
      'POST_DOM_SAMPLE_COVERAGE_LOW',
      'POST_DOM_VIEWPORT_OVERLAP',
    ]) {
      final e = mapDomNativeError(code, 'x');
      expect(e.outcome, TurnOutcome.submitted, reason: code);
      expect(e.kind, ChannelErrorKind.protocolChanged, reason: code);
    }
    final filler = '正文内容填充。' * 60;
    // 墙嵌中段组合停;单一谈及放行。
    await expectLater(
      DomSender.sendOnce(
        _rec(AccountChannel.grok),
        'hi',
        transport: (a, {required prompt}) async => '$filler Complete the captcha. Verify you are human. $filler',
      ),
      throwsA(isA<DomSendException>().having((e) => e.kind, 'kind', ChannelErrorKind.captcha)),
    );
    await expectLater(
      DomSender.sendOnce(
        _rec(AccountChannel.grok),
        'hi',
        transport: (a, {required prompt}) async => '$filler Guest limit reached. Please sign in to continue. $filler',
      ),
      throwsA(isA<DomSendException>().having((e) => e.kind, 'kind', ChannelErrorKind.auth)),
    );
    final ok = await DomSender.sendOnce(
      _rec(AccountChannel.grok),
      'hi',
      transport: (a, {required prompt}) async => '$filler 这里讨论 captcha required 的处理方式 $filler',
    );
    expect(ok, contains('讨论'));
    // 墙文案变体短文本。
    for (final wall in ["Verify you're human", 'Sign-in required', '人机校验失败，请重试']) {
      await expectLater(
        DomSender.sendOnce(_rec(AccountChannel.grok), 'hi', transport: (a, {required prompt}) async => wall),
        throwsA(isA<DomSendException>()),
        reason: wall,
      );
    }
    // 回声变体不认回复。
    await expectLater(
      DomSender.sendOnce(_rec(AccountChannel.grok), '回声问题文本', transport: (a, {required prompt}) async => '**回声问题文本**'),
      throwsA(isA<DomSendException>().having((e) => e.kind, 'kind', ChannelErrorKind.protocolChanged)),
    );
  });
}
