// 2.6.42a Dart 线负例:分类 camelCase 否定/无主 unsolved、弱 WAF
// 长墙与预算、cue notify 信封/历史弱标记/sid 别名、小豆 END
// 封印/晚 ACK/补丁界、hark 角色冒充/基线/终态重写、DOM 头尾墙、
// 审批 salvage 骨架加固(未接线,不冒充接线)。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/channels/dom_sender.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/channels/xiaodou_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord _rec(AccountChannel c) => AccountRecord(
      id: 'a2642a',
      channel: c,
      label: 'x',
      profileId: 'p-a2642a',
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
  test('1 分类 camelCase 复合否定停号,精确已解决良性', () {
    final stop = <String, ChannelErrorKind>{
      '{"captchaSolvedFailed":true}': ChannelErrorKind.captcha,
      '{"captchaFailed":true}': ChannelErrorKind.captcha,
      '{"needVerifyFailed":true}': ChannelErrorKind.captcha,
      '{"needVerify":true}': ChannelErrorKind.captcha,
      '{"verificationFailed":true}': ChannelErrorKind.captcha,
      '{"humanVerified":false}': ChannelErrorKind.captcha,
      '{"captchaSolved":false}': ChannelErrorKind.captcha,
      '{"quotaSolved":false}': ChannelErrorKind.quotaExhausted,
      '{"quotaSolvedFailed":true}': ChannelErrorKind.quotaExhausted,
      '{"quotaNotDone":true}': ChannelErrorKind.quotaExhausted,
      '{"authNotVerified":true}': ChannelErrorKind.auth,
      '{"x":"needVerifyFailed"}': ChannelErrorKind.captcha,
      '{"type":"captchaSolvedFailed"}': ChannelErrorKind.captcha,
      // 无主 type/标量 unsolved 必须停号不放行。
      '{"type":"unsolved"}': ChannelErrorKind.protocolChanged,
      '{"x":"unsolved"}': ChannelErrorKind.protocolChanged,
      '{"status":"unsolved"}': ChannelErrorKind.protocolChanged,
    };
    stop.forEach((body, kind) {
      expect(ChannelFlow.classifyResponse(200, body), kind, reason: body);
    });
    for (final body in [
      '{"captchaSolved":true}',
      '{"quotaSolved":true}',
      '{"captcha_solved":true}',
      '{"quota_done":true}',
      '{"captcha_not_required":true}',
      '{"type":"captcha_solved"}',
      '{"status":"captcha_solved"}',
      '{"x":"captcha_solved"}',
      '{"success":"captcha_solved"}',
    ]) {
      expect(ChannelFlow.classifyResponse(200, body),
          ChannelErrorKind.unknown,
          reason: body);
    }
    expect(ChannelFlow.classify(null, 'needVerifyFailed'),
        ChannelErrorKind.captcha);
    expect(ChannelFlow.classify(null, 'unsolved'),
        ChannelErrorKind.protocolChanged);
    expect(ChannelFlow.classify(null, 'captcha_solved'),
        ChannelErrorKind.unknown);
    expect(ChannelFlow.classifyNativeError('needVerifyFailed'),
        ChannelErrorKind.captcha);
    expect(ChannelFlow.classifyNativeError('unsolved'),
        ChannelErrorKind.protocolChanged);
    expect(ChannelFlow.classifyNativeError('CAPTCHA_SOLVED'),
        ChannelErrorKind.unknown);
  });

  test('2 弱WAF长墙/嵌套列表重编码/预算标量/过停收窄', () async {
    // 嵌套列表裹对象不绕分类。
    expect(ChannelFlow.classifyResponse(200, '[[{"captcha":true}]]'),
        ChannelErrorKind.captcha);
    expect(ChannelFlow.classifyResponse(200, '[[[{"error_code":429}]]]'),
        ChannelErrorKind.rateLimited);
    // 深层静默不放行。
    Object? deep = {'captcha': true};
    for (var i = 0; i < 30; i++) {
      deep = {'x': deep};
    }
    expect(ChannelFlow.classifyResponse(200, jsonEncode(deep)),
        ChannelErrorKind.protocolChanged);
    // cf_ray null 单独仍停;与 resolved 窄复合不误停。
    expect(ChannelFlow.classifyResponse(200, '{"cf_ray":null}'),
        ChannelErrorKind.riskControl);
    expect(
        ChannelFlow.classifyResponse(
            200, '{"success":true,"captcha_solved":true,"cf_ray":null}'),
        ChannelErrorKind.unknown);
    expect(
        ChannelFlow.classifyResponse(
            200, '{"captcha_not_required":true,"cf_ray":null}'),
        ChannelErrorKind.unknown);
    // ray 有真值仍停,哪怕带 resolved。
    expect(
        ChannelFlow.classifyResponse(
            200, '{"captcha_solved":true,"cf_ray":"abc123"}'),
        ChannelErrorKind.riskControl);
    // DOM 长墙:ray/error/waf 嵌中段/头尾都不成功。
    final filler = '正文内容填充。' * 60;
    for (final wall in [
      'Attention Required! Cloudflare Ray ID: abc $filler',
      '$filler cf-ray: abc request blocked',
      '${'x' * 400} Attention Required Cloudflare Ray ID abc ${'y' * 400}',
      'Complete captcha to continue $filler',
      '{"data":{"meta":{"ray_id":"x"},"text":"$filler"}}',
    ]) {
      await expectLater(
        DomSender.sendOnce(_rec(AccountChannel.grok), 'hi',
            transport: (a, {required prompt}) async => wall),
        throwsA(isA<DomSendException>()),
        reason: wall.substring(0, 30),
      );
    }
    // 裸 WAF 巨串分类有界且停风控。
    final sw = Stopwatch()..start();
    expect(ChannelFlow.classifyResponse(200, 'waf ${'x' * 200000}'),
        ChannelErrorKind.riskControl);
    expect(sw.elapsedMilliseconds, lessThan(5000));
  });

  CueStreamAccumulator acked({int start = 10000}) {
    final a =
        CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: start);
    a.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {
        'type': 'chat',
        'id': 'u1',
        'sender': 'user',
        'timestamp': start + 1
      }
    }, 's1');
    return a;
  }

  Map<String, dynamic> delta(String text,
          [Map<String, dynamic> extra = const {}]) =>
      {
        'type': 'event',
        'sessionId': 's1',
        'event': {
          'type': 'chatDelta',
          'id': 'd1',
          'sender': 'assistant',
          'timestamp': 10002,
          'targetEventId': 'a1',
          'delta': {'content': text},
          ...extra
        }
      };

  test('3 cue notify信封error429/验证码不丢项,嵌套同', () {
    var acc = acked();
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'error_code': 429,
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
              'delta': {'content': 'hi'}
            }
          }
        ]
      }
    }, 's1');
    expect(acc.structuredKind, ChannelErrorKind.rateLimited);
    // 嵌套 notify item 信封验证码不随外壳丢失。
    acc = acked();
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {
        'type': 'eventsNotifyEventsAfter',
        'events': [
          {
            'sessionId': 's1',
            'captcha': true,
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
                    'delta': {'content': 'hi'}
                  }
                }
              ]
            }
          }
        ]
      }
    }, 's1');
    expect(acc.structuredKind, ChannelErrorKind.captcha);
  });

  test('3 cue 历史弱标记字符串/深层/旧ts/sid别名/无sid notify', () {
    for (final extra in [
      {'source': 'history'},
      {'kind': 'history'},
      {'origin': 'replay'},
      {'source': 'history-replay'},
      {'channel': 'snapshot'},
    ]) {
      final acc = acked();
      acc.pushFrame(delta('old', extra), 's1');
      expect(acc.combinedText, isEmpty, reason: '$extra');
    }
    // 深层父链历史标记。
    var deep = <String, dynamic>{'history': true};
    for (var i = 0; i < 6; i++) {
      deep = {'parent': deep};
    }
    var acc = acked();
    acc.pushFrame(delta('old', deep), 's1');
    expect(acc.combinedText, isEmpty);
    // 外层旧 ts。
    acc = acked();
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'timestamp': 1000,
      'event': {
        'type': 'chatDelta',
        'id': 'd1',
        'sender': 'assistant',
        'targetEventId': 'a1',
        'delta': {'content': 'old'}
      }
    }, 's1');
    expect(acc.combinedText, isEmpty);
    // ISO 旧 ts(真实 epoch 起点)。
    final start = DateTime.utc(2026, 12, 27).millisecondsSinceEpoch;
    acc = acked(start: start);
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {
        'type': 'chatDelta',
        'id': 'd1',
        'sender': 'assistant',
        'createdAt': '2020-01-01T00:00:00Z',
        'targetEventId': 'a1',
        'delta': {'content': 'old'}
      }
    }, 's1');
    expect(acc.combinedText, isEmpty);
    // delta 层 sid 别名他会话不成功。
    acc = acked();
    acc.pushFrame({
      'type': 'event',
      'event': {
        'type': 'chatDelta',
        'id': 'd1',
        'sender': 'assistant',
        'timestamp': 10002,
        'targetEventId': 'a1',
        'delta': {'content': 'other', 'sessionId': 's2'}
      }
    }, 's1');
    expect(acc.combinedText, isEmpty);
    // notify 无 sid 内容不冒充本轮。
    acc = acked();
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {
        'type': 'eventsNotifyEventsAfter',
        'events': [
          {
            'event': {
              'type': 'chatDelta',
              'id': 'd1',
              'sender': 'assistant',
              'timestamp': 10002,
              'targetEventId': 'a1',
              'delta': {'content': 'nosid'}
            }
          }
        ]
      }
    }, 's1');
    expect(acc.combinedText, isEmpty);
  });

  test('3 cue preAck满缓冲逐出扫描有界且停号不丢', () {
    final acc =
        CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 10000);
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'captcha': true,
      'event': {
        'type': 'chatDelta',
        'id': 'cap1',
        'sender': 'assistant',
        'timestamp': 10001,
        'targetEventId': 'a1',
        'delta': {'content': 'x'}
      }
    }, 's1');
    final sw = Stopwatch()..start();
    for (var i = 0; i < 4000; i++) {
      acc.pushFrame({
        'type': 'event',
        'sessionId': 's1',
        'event': {
          'type': 'chatDelta',
          'id': 'd$i',
          'sender': 'assistant',
          'timestamp': 10002 + i,
          'targetEventId': 'a1',
          'delta': {'content': 'x'}
        }
      }, 's1');
    }
    expect(sw.elapsedMilliseconds, lessThan(10000));
    acc.finish();
    expect(acc.structuredKind, ChannelErrorKind.captcha);
  });

  String full(String? qid, String text) => jsonEncode({
        'message': {'user_type': 2, 'reply_id': ?qid, 'content': text}
      });
  String ack(String qid) => jsonEncode({
        'query_list': [
          {'question_id': qid}
        ],
        'ack_client_meta': {'conversation_id': 'c1'}
      });

  test('4 小豆 END封印空/冲突/晚ACK第二重写/前缀待丢/补丁界', () {
    // 空 END 后首份全文封印,第二份冲突不覆写。
    var acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('SSE_REPLY_END', '');
    acc.pushEvent('FULL_MSG_NOTIFY', full('B', '首份全文'));
    expect(acc.combinedText, '首份全文');
    acc.pushEvent('FULL_MSG_NOTIFY', full('C', '第二份冲突更长全文覆写'));
    expect(acc.combinedText, '首份全文');
    // END 冲突 qid 记协议停。
    acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('SSE_ACK', ack('A'));
    acc.pushEvent(
        'SSE_REPLY_END',
        jsonEncode({
          'message': {'user_type': 2, 'reply_id': 'B', 'content': '别轮END全文'}
        }));
    expect(acc.structuredKind, ChannelErrorKind.protocolChanged);
    expect(acc.combinedText, isEmpty);
    // 晚 ACK 不授权第二重写封印补丁。
    acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('FULL_MSG_NOTIFY', full(null, '真回复补丁文本'));
    acc.pushEvent('SSE_REPLY_END', '');
    acc.pushEvent('SSE_ACK', ack('X'));
    acc.pushEvent('FULL_MSG_NOTIFY', full('X', '冲突覆写更长更长的全文'));
    expect(acc.combinedText, '真回复补丁文本');
    expect(acc.structuredKind, ChannelErrorKind.protocolChanged);
    // 前缀待槽丢弃:截断前缀不抢占长文槽。
    acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('FULL_MSG_NOTIFY', full('A', '真回复完整长文本内容'));
    acc.pushEvent('FULL_MSG_NOTIFY', full(null, '真回复完整'));
    acc.pushEvent('SSE_ACK', ack('A'));
    expect(acc.combinedText, '真回复完整长文本内容');
    // preACK 无界补丁界强制。
    acc = XiaodouSseAccumulator(prompt: 'hi');
    for (var i = 0; i < 3000; i++) {
      acc.pushEvent(
          'MESSAGE',
          jsonEncode({
            'patch_op': [
              {
                'patch_type': 2,
                'patch_object': 'b$i',
                'patch_value': {'content': 'x' * 100}
              }
            ]
          }));
    }
    expect(acc.structuredKind, ChannelErrorKind.protocolChanged);
    expect(acc.combinedText.length, lessThan(300000));
  });

  Future<void> harkScenario(
    String name,
    List<Object> pollFrames, {
    required bool expectOk,
    String baseline = '基线旧回复原文',
  }) async {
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
                  {
                    'id': 'old1',
                    'role': 'assistant',
                    'content': baseline,
                    'isStreaming': false
                  }
                ]
              }
            }
          ]
        }));
      }
      final frames = pollFrames
          .map((f) => jsonDecode(jsonEncode(f).replaceAll('RESP', responseId!)))
          .toList();
      return (200, jsonEncode({'frames': frames}));
    }

    final future = HarkSender.sendOnce(_rec(AccountChannel.hark), '回声问题文本',
        transport: t,
        pollDeadline: const Duration(milliseconds: 500),
        pollInterval: const Duration(milliseconds: 10));
    if (expectOk) {
      expect(await future, isNotEmpty, reason: name);
    } else {
      await expectLater(future, throwsA(isA<HarkSendException>()),
          reason: name);
    }
  }

  test('5 hark 候选冒充角色/回声/基线/终态重放重写', () async {
    await harkScenario('systemRole', [
      {
        'type': 'patches',
        'data': [
          {
            'op': 'message_update',
            'id': 'sys1',
            'fields': {
              'delta': '系统冒充回复文本',
              'role': 'system',
              'isStreaming': false
            }
          }
        ]
      }
    ], expectOk: false);
    await harkScenario('userRoleCase', [
      {
        'type': 'patches',
        'data': [
          {
            'op': 'message_update',
            'id': 'u9',
            'fields': {
              'delta': '用户冒充回复文本',
              'role': 'USER',
              'isStreaming': false
            }
          }
        ]
      }
    ], expectOk: false);
    await harkScenario('baselineSuffix', [
      {
        'type': 'snapshot',
        'data': {
          'messages': [
            {
              'id': 'new1',
              'role': 'assistant',
              'content': '基线旧回复原文加后缀',
              'isStreaming': false
            }
          ]
        }
      }
    ], expectOk: false);
    await harkScenario('echoQuoted', [
      {
        'type': 'snapshot',
        'data': {
          'messages': [
            {
              'id': 'new1',
              'role': 'assistant',
              'content': '「回声问题文本」',
              'isStreaming': false
            }
          ]
        }
      }
    ], expectOk: false);
    // 终态后流式重放延伸不重写:成功文本仍是原终态。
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
                  {
                    'id': 'old1',
                    'role': 'assistant',
                    'content': '基线旧回复原文',
                    'isStreaming': false
                  }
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
                'op': 'message_update',
                'id': responseId,
                'fields': {
                  'content': '真回复终态文本',
                  'role': 'assistant',
                  'isStreaming': false
                }
              }
            ]
          },
          {
            'type': 'snapshot',
            'data': {
              'messages': [
                {
                  'id': responseId,
                  'role': 'assistant',
                  'content': '真回复终态文本被重放改写追加',
                  'isStreaming': true
                }
              ]
            }
          },
        ]
      }));
    }

    expect(
        await HarkSender.sendOnce(_rec(AccountChannel.hark), '回声问题文本',
            transport: t,
            pollDeadline: const Duration(milliseconds: 500),
            pollInterval: const Duration(milliseconds: 10)),
        '真回复终态文本');
    // 合并短重复不吞。
    expect(mergeHarkPlaceholder('abc', 'bc'), 'abcbc');
    expect(mergeHarkPlaceholder('目的', '的'), '目的的');
  });

  test('6 DOM 墙变体头尾/原生历史编辑码', () async {
    final filler = '正文内容填充。' * 60;
    for (final wall in [
      'Guest limit reached. Please login to continue. $filler',
      '$filler 游客次数已达上限，请登录后继续',
      'Login to continue $filler',
    ]) {
      await expectLater(
        DomSender.sendOnce(_rec(AccountChannel.grok), 'hi',
            transport: (a, {required prompt}) async => wall),
        throwsA(isA<DomSendException>()
            .having((e) => e.kind, 'kind', ChannelErrorKind.auth)),
        reason: wall.substring(0, 20),
      );
    }
    for (final code in [
      'POST_DOM_HISTORY_EDIT_STABLE',
      'POST_DOM_REPEAT_STABLE_FILL',
      'POST_DOM_BASELINE_LATE_EDIT',
    ]) {
      final e = mapDomNativeError(code, 'x');
      expect(e.outcome, TurnOutcome.submitted, reason: code);
      expect(e.kind, ChannelErrorKind.protocolChanged, reason: code);
    }
    // 长正文中段谈及仍放行。
    final ok = await DomSender.sendOnce(_rec(AccountChannel.grok), 'hi',
        transport: (a, {required prompt}) async =>
            '$filler 这里讨论 captcha required 的处理方式 $filler');
    expect(ok, contains('讨论'));
  });

  test('7 审批 salvage 骨架:never-auto 剥标志/JWT 脱敏/深 args 墓碑',
      () async {
    final r = ApprovalRequest(
        id: 'x2642',
        accountId: 'a',
        toolId: 'payment',
        args: const {},
        summary: 's',
        expiryMs: 9999999999999,
        autoApproveAllowed: true);
    expect(r.neverAutoApprove, isTrue);
    expect(r.autoApproveAllowed, isFalse);
    // JWT 形参数落盘脱敏,不进 pending 原文。
    SharedPreferences.setMockInitialValues({});
    final q0 = ApprovalQueue(
        prefs: await SharedPreferences.getInstance());
    await q0.enqueue(ApprovalRequest(
        id: 'jwt2642',
        accountId: 'a',
        toolId: 'read',
        args: const {
          'note':
              'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart'
        },
        summary: 's',
        expiryMs: 9999999999999));
    final rawPending = (await SharedPreferences.getInstance())
        .getString('account_agents.approval_pending.v1')!;
    expect(rawPending, isNot(contains('eyJ')));
    // 深嵌套 args salvage 不栈溢,损坏条目墓碑 invalid。
    Object? deepArgs = {'leaf': 1};
    for (var i = 0; i < 60; i++) {
      deepArgs = {'n': deepArgs};
    }
    SharedPreferences.setMockInitialValues({
      'account_agents.approval_pending.v1': jsonEncode([
        {
          'id': 'deep2642',
          'accountId': 'acc',
          'toolId': 'read',
          'args': deepArgs,
          'argsHash': 'h',
          'summary': 's',
          'expiryMs': 9999999999999,
          'autoApproveAllowed': false,
          'source': 'local'
        },
      ]),
    });
    final prefs = await SharedPreferences.getInstance();
    final q = ApprovalQueue(prefs: prefs);
    await q.loadAudit();
    expect(q.pending.where((e) => e.id == 'deep2642'), isEmpty);
    expect(q.outcomeOf('deep2642'), ApprovalOutcome.invalid);
  });
}
