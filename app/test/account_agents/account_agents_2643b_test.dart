// 2.6.43b 线B负例:分类归一(全角/零宽/同形/实体/转义)与
// percent 多轮/键名变体/否定值形态/base64·hex 重编码;
// 小豆 END 别名大小写/截断标记/迟到增量/回声变体;
// hark 嵌套角色冒充;DOM 计一次(词元+重复段)/墙面回声折叠。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/dom_sender.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/channels/xiaodou_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';

AccountRecord _rec(AccountChannel c) => AccountRecord(
  id: 'a2643b',
  channel: c,
  label: 'x',
  profileId: 'p-a2643b',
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
  test('分类归一:全角/零宽/同形/实体/转义/percent 不绕过', () {
    for (final hint in [
      'ｃａｐｔｃｈａ',
      'cap\u200btcha',
      'c\u0430ptcha', // 西里尔 а
      '&#99;aptcha',
      '&#x63;aptcha',
      r'\u0063aptcha',
      '%63aptcha',
      '%2563aptcha', // 双重编码
      'captcha_required',
    ]) {
      expect(ChannelFlow.classify(null, hint), ChannelErrorKind.captcha,
          reason: hint);
    }
    expect(ChannelFlow.classify(null, 'rate%20limit'),
        ChannelErrorKind.rateLimited);
    expect(ChannelFlow.classify(null, 'rate+limit'),
        ChannelErrorKind.rateLimited);
    expect(ChannelFlow.classify(null, 'ｂａｎｎｅｄ'), ChannelErrorKind.banned);
    expect(ChannelFlow.classify(null, 'ban\u200bned'),
        ChannelErrorKind.banned);
    // 已解决编码形态良性不误停。
    for (final hint in ['captcha_solved', '%63aptcha_solved',
        'captcha%20solved', 'ｃａｐｔｃｈａ＿ｓｏｌｖｅｄ']) {
      expect(ChannelFlow.classify(null, hint), ChannelErrorKind.unknown,
          reason: hint);
    }
    // 裸墙文本归一。
    expect(ChannelFlow.classifyResponse(200, 'ｊｕｓｔ ａ ｍｏｍｅｎｔ'),
        ChannelErrorKind.riskControl);
    expect(ChannelFlow.classifyResponse(200, 'just%20a%20moment'),
        ChannelErrorKind.riskControl);
    expect(ChannelFlow.classifyResponse(403, 'ｃａｐｔｃｈａ required'),
        ChannelErrorKind.captcha);
    // 原生错误 percent/全角。
    expect(ChannelFlow.classifyNativeError('HTTP_%34%32%39'),
        ChannelErrorKind.rateLimited);
    expect(ChannelFlow.classifyNativeError('%63aptcha'),
        ChannelErrorKind.captcha);
    expect(ChannelFlow.classifyNativeError('ｃａｐｔｃｈａ'),
        ChannelErrorKind.captcha);
  });

  test('分类键名变体与否定值形态', () {
    ChannelErrorKind body(Object? v) =>
        ChannelFlow.classifyResponse(200, jsonEncode(v));
    for (final v in [
      {'STATUS': 429},
      {'Code': 429},
      {'error-code': 429},
      {'err.code': 429},
      {'ｃｏｄｅ': 429},
      {'%63ode': 429},
      {'co\u200bde': 429},
      {'code': '%34%32%39'},
      {'code': '４２９'},
    ]) {
      expect(body(v), ChannelErrorKind.rateLimited, reason: '$v');
    }
    expect(body({'ｓｕｃｃｅｓｓ': false}), ChannelErrorKind.protocolChanged);
    expect(body({'SUCCESS': false}), ChannelErrorKind.protocolChanged);
    expect(body({'ｃａｐｔｃｈａ_required': true}), ChannelErrorKind.captcha);
    expect(body({'cap\u200btcha_required': true}), ChannelErrorKind.captcha);
    expect(body({'%63aptcha_required': true}), ChannelErrorKind.captcha);
    expect(body({'&#99;aptcha_required': true}), ChannelErrorKind.captcha);
    // 碰撞键双判:良性不覆盖停号。
    expect(ChannelFlow.classifyResponse(200, '{"code":429,"CODE":200}'),
        ChannelErrorKind.rateLimited);
    expect(ChannelFlow.classifyResponse(200, '{"CODE":200,"code":429}'),
        ChannelErrorKind.rateLimited);
    // 已解决键假值编码形态停号。
    for (final v in [
      {'%63aptcha_solved': false},
      {'ｃａｐｔｃｈａ＿ｓｏｌｖｅｄ': false},
      {'captcha_solved': '%66alse'},
      {'captcha_solved': 'ｆａｌｓｅ'},
      {'captcha_solved': 'not_solved'},
      {'captcha_solved': 'not solved'},
      {'captcha_not_yet_solved': true},
      {'human_never_verified': true},
    ]) {
      expect(body(v), ChannelErrorKind.captcha, reason: '$v');
    }
    // 良性不误停。
    for (final v in [
      {'captcha_solved': true},
      {'status': 'running'},
      {'status': '%63aptcha_solved'},
      {'status': '%6fk'},
      {'success': '%256fk'},
      {'captcha_solved_at': null},
      {'content': '讨论 captcha_required 的处理方式与历史背景说明文字'},
    ]) {
      expect(body(v), ChannelErrorKind.unknown, reason: '$v');
    }
  });

  test('分类重编码:base64/hex 内层同判,良性不误停', () {
    ChannelErrorKind body(Object? v) =>
        ChannelFlow.classifyResponse(200, jsonEncode(v));
    expect(body({'status': base64Encode(utf8.encode('captcha_required'))}),
        ChannelErrorKind.captcha);
    expect(
        body({'data': base64Encode(utf8.encode('{"captcha_required":true}'))}),
        ChannelErrorKind.captcha);
    expect(body({'data': base64UrlEncode(utf8.encode('{"code":429}'))}),
        ChannelErrorKind.rateLimited);
    expect(body({'status': '636170746368615f7265717569726564'}),
        ChannelErrorKind.captcha);
    expect(ChannelFlow.classify(null, base64Encode(utf8.encode('captcha'))),
        ChannelErrorKind.captcha);
    // 良性内层不误停;普通英文词不冒充重编码。
    for (final v in [
      {'status': base64Encode(utf8.encode('ok'))},
      {'status': base64Encode(utf8.encode('done'))},
      {'status': 'done'},
      {'status': 'running'},
      {'status': 'streaming'},
      {'success': base64Encode(utf8.encode('ok'))},
    ]) {
      expect(body(v), ChannelErrorKind.unknown, reason: '$v');
    }
    expect(body({'success': base64Encode(utf8.encode('false'))}),
        ChannelErrorKind.protocolChanged);
  });

  String full(String? qid, String text, [Map<String, dynamic> extra = const {}]) =>
      jsonEncode({
        'message': {'user_type': 2, 'reply_id': ?qid, 'content': text, ...extra},
      });
  String ack(String qid) => jsonEncode({
    'query_list': [
      {'question_id': qid},
    ],
    'ack_client_meta': {'conversation_id': 'c1'},
  });

  test('小豆 END 别名大小写/截断标记/迟到增量/回声变体', () {
    // END 别名大小写/camel/连字符定终态。
    for (final ev in ['sse_reply_end', 'ReplyEnd', 'SSE-REPLY-END', ' reply_end ']) {
      final acc = XiaodouSseAccumulator(prompt: 'hi');
      acc.pushEvent('SSE_ACK', ack('A'));
      acc.pushEvent('FULL_MSG_NOTIFY', full('A', '完整回复'));
      acc.pushEvent(ev, '');
      expect(acc.finished, isTrue, reason: ev);
      expect(acc.combinedText, '完整回复', reason: ev);
    }
    // 截断标记:END/FULL/第二 END 均协议停带 partial。
    for (final extra in [
      {'truncated': true},
      {'is_truncated': true},
      {'finish_reason': 'length'},
      {'finishReason': 'max_tokens'},
      {'stop_reason': 'length'},
      {'partial': true},
      {'is_complete': false},
    ]) {
      final acc = XiaodouSseAccumulator(prompt: 'hi');
      acc.pushEvent('SSE_ACK', ack('A'));
      acc.pushEvent('FULL_MSG_NOTIFY', full('A', '部分文本'));
      acc.pushEvent('SSE_REPLY_END', jsonEncode(extra));
      expect(acc.structuredKind, ChannelErrorKind.protocolChanged,
          reason: '$extra');
      expect(acc.combinedText, '部分文本', reason: '$extra');
    }
    var acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('SSE_ACK', ack('A'));
    acc.pushEvent('FULL_MSG_NOTIFY', full('A', '部分文本', {'truncated': true}));
    acc.pushEvent('SSE_REPLY_END', '');
    expect(acc.structuredKind, ChannelErrorKind.protocolChanged);
    acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('SSE_ACK', ack('A'));
    acc.pushEvent('FULL_MSG_NOTIFY', full('A', '完整回复'));
    acc.pushEvent('SSE_REPLY_END', '');
    acc.pushEvent('SSE_REPLY_END', jsonEncode({'truncated': true}));
    expect(acc.structuredKind, ChannelErrorKind.protocolChanged);
    // 良性终态标记不误停。
    acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('SSE_ACK', ack('A'));
    acc.pushEvent('FULL_MSG_NOTIFY',
        full('A', '完整回复', {'truncated': false, 'finish_reason': 'stop'}));
    acc.pushEvent('SSE_REPLY_END', jsonEncode({'finish_reason': 'end_turn'}));
    expect(acc.structuredKind, isNull);
    expect(acc.combinedText, '完整回复');
    // END 后迟到增量新文本:部分不冒充完整;重放已含文本良性。
    acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('SSE_ACK', ack('A'));
    acc.pushEvent('FULL_MSG_NOTIFY', full('A', '完整回复'));
    acc.pushEvent('SSE_REPLY_END', '');
    acc.pushEvent(
        'MESSAGE',
        jsonEncode({
          'patch_op': [
            {'patch_type': 2, 'patch_object': 'b1', 'patch_value': {'content': '迟到增量'}},
          ],
        }));
    expect(acc.structuredKind, ChannelErrorKind.protocolChanged);
    expect(acc.combinedText, '完整回复');
    acc = XiaodouSseAccumulator(prompt: 'hi');
    acc.pushEvent('SSE_ACK', ack('A'));
    acc.pushEvent('FULL_MSG_NOTIFY', full('A', '完整回复'));
    acc.pushEvent('SSE_REPLY_END', '');
    acc.pushEvent('SSE_HEARTBEAT', '{}');
    expect(acc.structuredKind, isNull);
    // 回声变体不认回复。
    for (final echo in ['**hi**', 'hi\u200b', 'ｈｉ', '> hi', '用户：hi', 'hi。']) {
      final a2 = XiaodouSseAccumulator(prompt: 'hi');
      a2.pushEvent('SSE_ACK', ack('A'));
      a2.pushEvent('FULL_MSG_NOTIFY', full('A', echo));
      a2.pushEvent('SSE_REPLY_END', '');
      expect(a2.combinedText, isNot(echo), reason: echo);
      expect(a2.combinedText, isEmpty, reason: echo);
    }
  });

  Future<void> harkScenario(
    String name,
    List<Object> pollFrames, {
    required bool expectOk,
    String? expectText,
  }) async {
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
      final frames =
          pollFrames.map((f) => jsonDecode(jsonEncode(f).replaceAll('RESP', responseId!))).toList();
      return (200, jsonEncode({'frames': frames}));
    }

    final future = HarkSender.sendOnce(
      _rec(AccountChannel.hark),
      '问题文本甲',
      transport: t,
      pollDeadline: const Duration(milliseconds: 600),
      pollInterval: const Duration(milliseconds: 10),
    );
    if (expectOk) {
      final text = await future;
      if (expectText != null) expect(text, expectText, reason: name);
    } else {
      await expectLater(future, throwsA(isA<HarkSendException>()), reason: name);
    }
  }

  test('hark 嵌套角色冒充封堵,嵌套 assistant 不认领', () async {
    Map<String, dynamic> snap(Map<String, dynamic> m) => {
      'type': 'snapshot',
      'data': {
        'messages': [m],
      },
    };
    for (final m in [
      {'id': 'n1', 'role': 'assistant', 'sender': {'role': 'system'}, 'content': '嵌套系统冒充', 'isStreaming': false},
      {'id': 'n1', 'role': 'assistant', 'author': {'kind': 'tool'}, 'content': '嵌套工具冒充', 'isStreaming': false},
      {'id': 'n1', 'role': 'assistant', 'meta': {'role': 'user'}, 'content': '嵌套用户冒充', 'isStreaming': false},
      {'id': 'n1', 'role': 'assistant', 'message': {'role': 'system', 'content': '内层'}, 'content': '嵌套消息冒充', 'isStreaming': false},
      {'id': 'n1', 'role': 'assistant', 'sender': 'syst\u0435m', 'content': '同形系统冒充', 'isStreaming': false},
      {'id': 'n1', 'role': 'assistant', 'sender': 'ｓｙｓｔｅｍ', 'content': '全角系统冒充', 'isStreaming': false},
      {'id': 'n1', 'role': 'assistant', 'sender': ['system'], 'content': '列表系统冒充', 'isStreaming': false},
      {'id': 'n1', 'role': '', 'author': {'role': 'assistant'}, 'content': '嵌套助手认领', 'isStreaming': false},
    ]) {
      await harkScenario('$m', [snap(m)], expectOk: false);
    }
    // patch fields/value 嵌套角色同封。
    await harkScenario('patchFieldsNested', [
      {
        'type': 'patches',
        'data': [
          {
            'op': 'message_update',
            'id': 'RESP',
            'fields': {
              'role': 'assistant',
              'sender': {'role': 'system'},
              'content': '补丁嵌套系统冒充',
              'isStreaming': false,
            },
          },
        ],
      },
    ], expectOk: false);
    await harkScenario('patchValueNested', [
      {
        'type': 'patches',
        'data': [
          {
            'op': 'entry_add',
            'id': 'n1',
            'value': {
              'id': 'n1',
              'role': 'assistant',
              'author': {'type': 'tool_result'},
              'content': '补丁值嵌套工具冒充',
              'isStreaming': false,
            },
          },
        ],
      },
    ], expectOk: false);
    // 良性嵌套(附件 type/嵌套 assistant 一致)不误封。
    await harkScenario(
      'okNestedBenign',
      [
        snap({
          'id': 'RESP',
          'role': 'assistant',
          'author': {'role': 'assistant'},
          'attachments': [
            {'type': 'image'},
          ],
          'content': '真回复终态文本',
          'isStreaming': false,
        }),
      ],
      expectOk: true,
      expectText: '真回复终态文本',
    );
  });

  test('DOM 计一次词元/重复段/墙面回声折叠', () async {
    for (final code in [
      'POST_DOM_DOUBLE_COUNTED',
      'POST_DOM_MULTI_SEGMENT_MERGE',
      'POST_DOM_STABLE_RECOUNT',
      'POST_DOM_COUNTED_TWICE',
      'POST_DOM_BASELINE_RECLAIMED',
    ]) {
      final e = mapDomNativeError(code, 'x');
      expect(e.outcome, TurnOutcome.submitted, reason: code);
      expect(e.kind, ChannelErrorKind.protocolChanged, reason: code);
    }
    // ACCOUNT 码不因 COUNT 子串误伤协议类。
    expect(mapDomNativeError('POST_DOM_ACCOUNT_SWITCHED', 'x').kind,
        isNot(ChannelErrorKind.protocolChanged));
    const seg = '这是一段足够长的回复内容用于测试重复计数问题。';
    for (final dup in ['$seg$seg', '$seg\n\n$seg', '$seg\n\n$seg\n\n$seg', '$seg\n$seg']) {
      await expectLater(
        DomSender.sendOnce(_rec(AccountChannel.grok), 'hi',
            transport: (a, {required prompt}) async => dup),
        throwsA(isA<DomSendException>()
            .having((e) => e.kind, 'kind', ChannelErrorKind.protocolChanged)),
        reason: dup,
      );
    }
    // 全角/零宽墙面与回声折叠同判。
    for (final wall in ['ｖｅｒｉｆｙ ｙｏｕ ａｒｅ ｈｕｍａｎ', 'verify you are hu\u200bman']) {
      await expectLater(
        DomSender.sendOnce(_rec(AccountChannel.grok), 'hi',
            transport: (a, {required prompt}) async => wall),
        throwsA(isA<DomSendException>()
            .having((e) => e.kind, 'kind', ChannelErrorKind.captcha)),
        reason: wall,
      );
    }
    await expectLater(
      DomSender.sendOnce(_rec(AccountChannel.grok), 'hi',
          transport: (a, {required prompt}) async => 'ｈｉ'),
      throwsA(isA<DomSendException>()
          .having((e) => e.kind, 'kind', ChannelErrorKind.protocolChanged)),
    );
    // 良性:单段/短重复/多段不同内容不误杀。
    expect(
        await DomSender.sendOnce(_rec(AccountChannel.grok), 'hi',
            transport: (a, {required prompt}) async => seg),
        seg);
    expect(
        await DomSender.sendOnce(_rec(AccountChannel.grok), 'hi',
            transport: (a, {required prompt}) async => '好的好的'),
        '好的好的');
    const multi = '第一段内容足够长用于测试多段回复。\n\n第二段内容与第一段完全不同。';
    expect(
        await DomSender.sendOnce(_rec(AccountChannel.grok), 'hi',
            transport: (a, {required prompt}) async => multi),
        multi);
  });
}
