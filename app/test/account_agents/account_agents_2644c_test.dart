// 2.6.44 切片 C 负例(C1-C7):小豆裸 END/截断全树/静默截帽、
// hark 角色别名键/布尔/中文/meta 信封/超限、DOM 双计全局
// 去重与 native 诊断码 mapper、muse 同形字审批/终态+pending/
// 信封合并/session 畸形/气泡重放/done 后改写/transcript 角色。
import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/dom_sender.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/channels/muse_sender.dart';
import 'package:dsh_app/account_agents/channels/xiaodou_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';

AccountRecord _rec(AccountChannel c) => AccountRecord(
      id: 'a2644c',
      channel: c,
      label: 'x',
      profileId: 'p-a2644c',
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

String _ack() => jsonEncode({
      'query_list': [
        {'question_id': 'q1'}
      ],
      'ack_client_meta': {'conversation_id': 'c1'},
    });

XiaodouSseAccumulator _xdPartial() {
  final acc = XiaodouSseAccumulator(prompt: 'hi');
  acc.pushEvent('SSE_ACK', _ack());
  acc.pushEvent(
      'CHUNK',
      jsonEncode({
        'patch_op': [
          {
            'patch_type': 2,
            'patch_object': 'b1',
            'patch_value': {'content': '半截回复'}
          }
        ]
      }));
  return acc;
}

void main() {
  setUp(() { AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: const {AccountChannel.hark, AccountChannel.cue, AccountChannel.grok}, loaded: true, epoch: 9000)); });
  TestWidgetsFlutterBinding.ensureInitialized();

  test('C1 小豆裸 END 非 JSON 分类 fail-closed 带 partial', () {
    final cases = <String, ChannelErrorKind>{
      'truncated': ChannelErrorKind.protocolChanged,
      'captcha_required': ChannelErrorKind.captcha,
      'error': ChannelErrorKind.protocolChanged,
      '{"code":500': ChannelErrorKind.protocolChanged,
      '"truncated"': ChannelErrorKind.protocolChanged,
      '"error"': ChannelErrorKind.protocolChanged,
    };
    cases.forEach((data, kind) {
      final acc = _xdPartial();
      acc.pushEvent('SSE_REPLY_END', data);
      expect(acc.structuredKind, kind, reason: data);
      expect(acc.combinedText, '半截回复', reason: data);
      expect(acc.finished, isTrue, reason: data);
    });
    final malformed = _xdPartial();
    malformed.pushEvent('SSE_REPLY_END', '{"code":500');
    expect(malformed.errorCode, 500);
    // 空 END/明确良性令牌/JSON 形不变,良性流成功。
    for (final data in ['', 'done', 'ok', '{}', '{"finish_reason":"stop"}']) {
      final acc = _xdPartial();
      acc.pushEvent('SSE_REPLY_END', data);
      expect(acc.structuredKind, isNull, reason: data);
      expect(acc.combinedText, '半截回复', reason: data);
    }
    // 引号短令牌非 ASCII/带标点同判(C1 残留):"截断"/
    // "error:500" 不得因字符集不符落入长文本成功分支。
    for (final data in [
      jsonEncode('截断'),
      jsonEncode('error:500'),
      jsonEncode('"截断"'),
      jsonEncode('请求失败'),
    ]) {
      final acc = _xdPartial();
      acc.pushEvent('SSE_REPLY_END', data);
      expect(acc.structuredKind, ChannelErrorKind.protocolChanged,
          reason: data);
      expect(acc.combinedText, '半截回复', reason: data);
      expect(acc.finished, isTrue, reason: data);
    }
    final err500 = _xdPartial();
    err500.pushEvent('SSE_REPLY_END', jsonEncode('error:500'));
    expect(err500.errorCode, 500);
    // 引号良性令牌/长句最终全文仍成功,不误杀。
    final quotedDone = _xdPartial();
    quotedDone.pushEvent('SSE_REPLY_END', jsonEncode('done'));
    expect(quotedDone.structuredKind, isNull);
    expect(quotedDone.combinedText, '半截回复');
    const longFinal = '这是一段完整的最终回复文本，内容足够明确，可以直接使用。';
    final longAcc = XiaodouSseAccumulator(prompt: 'hi');
    longAcc.pushEvent('SSE_ACK', _ack());
    longAcc.pushEvent('SSE_REPLY_END', jsonEncode(longFinal));
    expect(longAcc.structuredKind, isNull);
    expect(longAcc.combinedText, longFinal);
    // 中文截断令牌裸/引号同判 fail-closed(C1):截断/内容
    // 过长/已截断不得当最终全文成功,partial 保留。
    for (final data in [
      '截断',
      '内容过长',
      '已截断',
      '内容过长，已截断',
      jsonEncode('内容过长'),
      jsonEncode('已截断。'),
      jsonEncode('回复被截断'),
      jsonEncode('输出过长，内容不完整'),
    ]) {
      final acc = _xdPartial();
      acc.pushEvent('SSE_REPLY_END', data);
      expect(acc.structuredKind, ChannelErrorKind.protocolChanged,
          reason: data);
      expect(acc.combinedText, '半截回复', reason: data);
      expect(acc.finished, isTrue, reason: data);
    }
    // 中文状态令牌定 kind:验证码 captcha、登录失效 auth。
    final capAcc = _xdPartial();
    capAcc.pushEvent('SSE_REPLY_END', jsonEncode('请完成验证码'));
    expect(capAcc.structuredKind, ChannelErrorKind.captcha);
    final authAcc = _xdPartial();
    authAcc.pushEvent('SSE_REPLY_END', '登录已失效');
    expect(authAcc.structuredKind, ChannelErrorKind.auth);
    // 长正文讨论截断话题不误杀。
    const discuss = '这篇文章讨论了文本截断的处理方法，包括如何检测截断、'
        '如何恢复完整内容以及如何避免再次发生截断问题，值得仔细阅读。';
    final discussAcc = XiaodouSseAccumulator(prompt: 'hi');
    discussAcc.pushEvent('SSE_ACK', _ack());
    discussAcc.pushEvent('SSE_REPLY_END', jsonEncode(discuss));
    expect(discussAcc.structuredKind, isNull);
    expect(discussAcc.combinedText, discuss);
  });

  test('C2 小豆截断全树别名/心跳 ACK/静默截帽 boundExceeded', () {
    void expectTrunc(void Function(XiaodouSseAccumulator) feed, String why) {
      final acc = XiaodouSseAccumulator(prompt: 'hi');
      acc.pushEvent('SSE_ACK', _ack());
      feed(acc);
      expect(acc.structuredKind, ChannelErrorKind.protocolChanged,
          reason: why);
    }

    // patch_op/patch_value 内嵌套截断。
    expectTrunc((acc) {
      acc.pushEvent(
          'CHUNK',
          jsonEncode({
            'patch_op': [
              {
                'patch_type': 2,
                'patch_value': {'content': 'x', 'truncated': true}
              }
            ]
          }));
    }, 'patch_value truncated');
    // content_block 内截断。
    expectTrunc((acc) {
      acc.pushEvent(
          'FULL_MSG_NOTIFY',
          jsonEncode({
            'message': {
              'user_type': 2,
              'reply_id': 'q1',
              'content_block': [
                {
                  'block_id': 'b1',
                  'truncated': true,
                  'content': {
                    'text_block': {'text': '部分'}
                  }
                }
              ]
            }
          }));
    }, 'content_block truncated');
    // 键/值别名。
    for (final extra in [
      {'complete': false},
      {'has_more': true},
      {'truncated': 2},
      {'truncated': 'truncated'},
      {'finish_reason': 'length_limit'},
    ]) {
      expectTrunc((acc) {
        acc.pushEvent(
            'FULL_MSG_NOTIFY',
            jsonEncode({
              'message': {
                'user_type': 2,
                'reply_id': 'q1',
                'content': '部分',
                ...extra,
              }
            }));
      }, '$extra');
    }
    // 心跳/ACK 载截断不豁免。
    expectTrunc((acc) {
      acc.pushEvent('SSE_HEARTBEAT', jsonEncode({'truncated': true}));
    }, 'heartbeat truncated');
    final ackTrunc = XiaodouSseAccumulator(prompt: 'hi');
    ackTrunc.pushEvent(
        'SSE_ACK',
        jsonEncode({
          'query_list': [
            {'question_id': 'q1'}
          ],
          'ack_client_meta': {'conversation_id': 'c1'},
          'truncated': true,
        }));
    expect(ackTrunc.structuredKind, ChannelErrorKind.protocolChanged);
    // 静默截帽:post-ACK patch 2001 项 / content_block 513 块。
    final patchCap = XiaodouSseAccumulator(prompt: 'hi');
    patchCap.pushEvent('SSE_ACK', _ack());
    patchCap.pushEvent(
        'CHUNK',
        jsonEncode({
          'patch_op': [
            for (var i = 0; i < 2001; i++)
              {
                'patch_type': 2,
                'patch_object': 'b1',
                'patch_value': {'content': 'x'}
              }
          ]
        }));
    expect(patchCap.boundExceeded, isTrue);
    final blockCap = XiaodouSseAccumulator(prompt: 'hi');
    blockCap.pushEvent('SSE_ACK', _ack());
    blockCap.pushEvent(
        'FULL_MSG_NOTIFY',
        jsonEncode({
          'message': {
            'user_type': 2,
            'reply_id': 'q1',
            'content_block': [
              for (var i = 0; i < 513; i++)
                {
                  'block_id': 'b$i',
                  'content': {
                    'text_block': {'text': '段$i'}
                  }
                }
            ]
          }
        }));
    expect(blockCap.boundExceeded, isTrue);
    // 恰 512 块良性不误停。
    final blockOk = XiaodouSseAccumulator(prompt: 'hi');
    blockOk.pushEvent('SSE_ACK', _ack());
    blockOk.pushEvent(
        'FULL_MSG_NOTIFY',
        jsonEncode({
          'message': {
            'user_type': 2,
            'reply_id': 'q1',
            'content_block': [
              for (var i = 0; i < 512; i++)
                {
                  'block_id': 'b$i',
                  'content': {
                    'text_block': {'text': '段$i'}
                  }
                }
            ]
          }
        }));
    expect(blockOk.boundExceeded, isFalse);
    // 迟到 patch_ops 别名 + 子串不判良性;长尾段重放良性。
    final late = _xdPartial();
    late.pushEvent('SSE_REPLY_END', '');
    late.pushEvent(
        'MESSAGE',
        jsonEncode({
          'patch_ops': [
            {
              'patch_value': {'content': '迟到新文'}
            }
          ]
        }));
    expect(late.structuredKind, ChannelErrorKind.protocolChanged);
    final sub = XiaodouSseAccumulator(prompt: 'hi');
    sub.pushEvent('SSE_ACK', _ack());
    sub.pushEvent(
        'FULL_MSG_NOTIFY',
        jsonEncode({
          'message': {
            'user_type': 2,
            'reply_id': 'q1',
            'content': 'abcdefghij完整回复'
          }
        }));
    sub.pushEvent('SSE_REPLY_END', '');
    sub.pushEvent(
        'MESSAGE',
        jsonEncode({
          'patch_op': [
            {
              'patch_value': {'content': 'cdef'}
            }
          ]
        }));
    expect(sub.structuredKind, ChannelErrorKind.protocolChanged);
    final replay = XiaodouSseAccumulator(prompt: 'hi');
    replay.pushEvent('SSE_ACK', _ack());
    replay.pushEvent(
        'FULL_MSG_NOTIFY',
        jsonEncode({
          'message': {
            'user_type': 2,
            'reply_id': 'q1',
            'content': '这是一段完整回复文本内容'
          }
        }));
    replay.pushEvent('SSE_REPLY_END', '');
    replay.pushEvent(
        'MESSAGE',
        jsonEncode({
          'patch_op': [
            {
              'patch_value': {'content': '完整回复文本内容'}
            }
          ]
        }));
    expect(replay.structuredKind, isNull);
  });

  test('C3 hark 角色别名键/布尔/中文/meta 信封/超限不认回复', () async {
    Future<bool> scenario(Map<String, dynamic> patch) async {
      var polls = 0;
      Future<(int, String)> transport(
        AccountRecord a, {
        required String method,
        required String path,
        Map<String, String> query = const {},
        String? body,
      }) async {
        if (path.endsWith('/conversations/main')) {
          return (200, jsonEncode({'conversationId': 'cid'}));
        }
        if (path.endsWith('/messages/send')) return (200, '{}');
        polls++;
        final frames = polls == 1
            ? [
                jsonEncode({
                  'type': 'snapshot',
                  'data': {'messages': []}
                })
              ]
            : [
                jsonEncode({
                  'type': 'patches',
                  'data': [patch]
                })
              ];
        return (200, jsonEncode({'frames': frames}));
      }

      try {
        await HarkSender.sendOnce(_rec(AccountChannel.hark), 'hi',
            transport: transport,
            pollDeadline: const Duration(milliseconds: 150),
            pollInterval: const Duration(milliseconds: 1));
        return true;
      } on HarkSendException {
        return false;
      }
    }

    Map<String, dynamic> entry(Map<String, dynamic> extra) => {
          'op': 'message_add',
          'id': 'new',
          'value': {
            'id': 'new',
            'role': 'assistant',
            'content': '冒充回复内容',
            'isStreaming': false,
            ...extra,
          },
        };
    for (final extra in <Map<String, dynamic>>[
      {'senderRole': 'system'},
      {'author_role': 'tool'},
      {'userType': 'system'},
      {'speaker': 'system'},
      {'is_system': true},
      {'sender': '系统'},
      {
        'meta': {'kind': 'system'}
      },
      {'sender': 's.y.s.t.e.m'},
      {'sender': '%73ystem'},
      // 7 层嵌套角色超深度界 fail-closed。
      {
        'a': {
          'b': {
            'c': {
              'd': {
                'e': {
                  'f': {
                    'g': {'role': 'system'}
                  }
                }
              }
            }
          }
        }
      },
      // 列表超 64 界 fail-closed。
      {
        'attachments': [
          for (var i = 0; i < 65; i++) {'type': 'image'}
        ]
      },
    ]) {
      expect(await scenario(entry(extra)), isFalse, reason: '$extra');
    }
    // patch 信封层 sender 与 fields 合并扫描。
    expect(
        await scenario({
          'op': 'message_update',
          'id': 'new',
          'sender': 'system',
          'fields': {
            'content': '冒充回复内容',
            'role': 'assistant',
            'isStreaming': false,
          },
        }),
        isFalse);
    // 良性附件 type:image + 嵌套 assistant 仍放行。
    expect(
        await scenario(entry({
          'attachments': [
            {'type': 'image'}
          ],
          'meta': {'kind': 'assistant'},
        })),
        isTrue);
    // 信封封堵按 value.id 优先键(C3 残留,同 snapshot):
    // patch id 缺失时 value.id 候选仍被信封 sender 封堵,
    // patch id 与 value.id 不符同样封堵;缺 id 良性仍放行。
    Map<String, dynamic> valueOnly() => {
          'id': 'new',
          'role': 'assistant',
          'content': '冒充回复内容',
          'isStreaming': false,
        };
    expect(
        await scenario(
            {'op': 'message_add', 'sender': 'system', 'value': valueOnly()}),
        isFalse);
    expect(
        await scenario(
            {'op': 'entry_add', 'sender': 'system', 'value': valueOnly()}),
        isFalse);
    expect(
        await scenario({
          'op': 'message_add',
          'id': 'other',
          'sender': 'system',
          'value': valueOnly(),
        }),
        isFalse);
    expect(await scenario({'op': 'message_add', 'value': valueOnly()}),
        isTrue);
  });

  test('C3 hark 信封封堵后干净重放同 id 仍封堵', () async {
    // 首轮 patch id 缺失/不符的 system 信封封堵 value.id
    // 候选后,后续干净 message_add 同 id 不得洗白放行。
    for (final first in <Map<String, dynamic>>[
      {
        'op': 'message_add',
        'sender': 'system',
        'value': {
          'id': 'new',
          'role': 'assistant',
          'content': '冒充回复内容',
          'isStreaming': false,
        },
      },
      {
        'op': 'message_add',
        'id': 'other',
        'sender': 'system',
        'value': {
          'id': 'new',
          'role': 'assistant',
          'content': '冒充回复内容',
          'isStreaming': false,
        },
      },
    ]) {
      var polls = 0;
      Future<(int, String)> transport(
        AccountRecord a, {
        required String method,
        required String path,
        Map<String, String> query = const {},
        String? body,
      }) async {
        if (path.endsWith('/conversations/main')) {
          return (200, jsonEncode({'conversationId': 'cid'}));
        }
        if (path.endsWith('/messages/send')) return (200, '{}');
        polls++;
        final patch = polls == 2
            ? first
            : {
                'op': 'message_add',
                'id': 'new',
                'value': {
                  'id': 'new',
                  'role': 'assistant',
                  'content': '冒充回复内容',
                  'isStreaming': false,
                },
              };
        final frames = polls == 1
            ? [
                jsonEncode({
                  'type': 'snapshot',
                  'data': {'messages': []}
                })
              ]
            : [
                jsonEncode({
                  'type': 'patches',
                  'data': [patch]
                })
              ];
        return (200, jsonEncode({'frames': frames}));
      }

      await expectLater(
        HarkSender.sendOnce(_rec(AccountChannel.hark), 'hi',
            transport: transport,
            pollDeadline: const Duration(milliseconds: 200),
            pollInterval: const Duration(milliseconds: 1)),
        throwsA(isA<HarkSendException>()),
        reason: '$first',
      );
    }
  });

  test('C4 DOM 双计全局去重/包含/分隔符,短句重复不误杀', () async {
    const a = '这是一段足够长的回复内容用于测试重复计数问题';
    const b = '另一段完全不同的内容用来分隔重复段落的出现';
    for (final dup in [
      '$a\n\n$b\n\n$a',
      '$a\n---\n$a',
      '$a\n\n$a。',
      '$a，$b\n\n$a',
      '这是一个短段落重复出现\n\n这是一个短段落重复出现\n\n这是一个短段落重复出现',
    ]) {
      await expectLater(
        DomSender.sendOnce(_rec(AccountChannel.grok), 'hi',
            transport: (x, {required prompt}) async => dup),
        throwsA(isA<DomSendException>()
            .having((e) => e.kind, 'kind', ChannelErrorKind.protocolChanged)
            .having((e) => e.partialText, 'partial', dup)),
        reason: dup,
      );
    }
    // 合法多段/短句重复成功。
    const multi = '第一段内容足够长用于测试多段回复。\n\n第二段内容与第一段完全不同。';
    expect(
        await DomSender.sendOnce(_rec(AccountChannel.grok), 'hi',
            transport: (x, {required prompt}) async => multi),
        multi);
    expect(
        await DomSender.sendOnce(_rec(AccountChannel.grok), 'hi',
            transport: (x, {required prompt}) async => '好的好的'),
        '好的好的');
    // 墙 kind 优先于去重(C4):重复墙面/周期填充墙面按
    // captcha/auth/riskControl 停,不得被 protocolChanged 抢先。
    const capWall = 'Please complete the captcha to continue now please';
    const guestWall = 'Continue as guest, guest limit reached, log in';
    const wafWall = 'Attention Required Cloudflare Ray ID abc blocked';
    for (final (wall, kind) in [
      ('$capWall\n\n$capWall', ChannelErrorKind.captcha),
      ('$guestWall\n\n$guestWall', ChannelErrorKind.auth),
      ('$wafWall\n\n$wafWall', ChannelErrorKind.riskControl),
    ]) {
      await expectLater(
        DomSender.sendOnce(_rec(AccountChannel.grok), 'hi',
            transport: (x, {required prompt}) async => wall),
        throwsA(isA<DomSendException>()
            .having((e) => e.kind, 'kind', kind)),
        reason: wall,
      );
    }
    final filler = '正文内容填充。' * 60;
    await expectLater(
      DomSender.sendOnce(_rec(AccountChannel.grok), 'hi',
          transport: (x, {required prompt}) async =>
              'Continue as guest$filler'),
      throwsA(isA<DomSendException>()
          .having((e) => e.kind, 'kind', ChannelErrorKind.auth)),
    );
    await expectLater(
      DomSender.sendOnce(_rec(AccountChannel.grok), 'hi',
          transport: (x, {required prompt}) async =>
              '$filler Please complete the captcha'),
      throwsA(isA<DomSendException>()
          .having((e) => e.kind, 'kind', ChannelErrorKind.captcha)),
    );
    // 周期填充合法文本不被克隆指纹误杀。
    expect(
        await DomSender.sendOnce(_rec(AccountChannel.grok), 'hi',
            transport: (x, {required prompt}) async => filler),
        filler);
    final a24000 = 'a' * 24000;
    expect(
        await DomSender.sendOnce(_rec(AccountChannel.grok), 'hi',
            transport: (x, {required prompt}) async => a24000),
        a24000);
  });

  test('C5 DOM native 诊断码 mapper + native 产码存在', () {
    final occ = mapDomNativeError('POST_DOM_OCCLUDED', 'x', partialText: '部');
    expect(occ.outcome, TurnOutcome.submitted);
    expect(occ.kind, ChannelErrorKind.protocolChanged);
    expect(occ.partialText, '部');
    expect(mapDomNativeError('POST_DOM_BASELINE_LATE_RENDER', 'x').kind,
        ChannelErrorKind.protocolChanged);
    expect(mapDomNativeError('POST_DOM_GRACE_WALL_CAPTCHA', 'x').kind,
        ChannelErrorKind.captcha);
    expect(mapDomNativeError('POST_DOM_GRACE_WALL_LOGIN', 'x').kind,
        ChannelErrorKind.auth);
    expect(mapDomNativeError('POST_DOM_GRACE_WALL_GUEST_LOGIN', 'x').kind,
        ChannelErrorKind.auth);
    final preOcc = mapDomNativeError('PRE_DOM_OCCLUDED_NO_COMPOSER', 'x');
    expect(preOcc.outcome, TurnOutcome.notSubmitted);
    expect(preOcc.kind, ChannelErrorKind.protocolChanged);
    expect(mapDomNativeError('PRE_DOM_BASELINE_UNSTABLE', 'x').outcome,
        TurnOutcome.notSubmitted);
    // native 生产码(源码断言;JS/Kotlin 行为须真机夹具验证)。
    final kt = File(
            'android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt')
        .readAsStringSync();
    for (final code in [
      'POST_DOM_OCCLUDED',
      'POST_DOM_BASELINE_LATE_RENDER',
      'POST_DOM_GRACE_WALL_',
      'PRE_DOM_OCCLUDED_NO_COMPOSER',
      'PRE_DOM_BASELINE_UNSTABLE',
      '__diag',
      'wallWindow',
      // 8/9 遮挡(C5 残留):JS diag 记 occluded,且 native
      // cov>=8 单独达阈(不依赖 occ>0),PRE/POST 均产码。
      'coveredCount>=8',
      'cov0 >= 8',
      'cov1 >= 8',
    ]) {
      expect(kt.contains(code), isTrue, reason: code);
    }
  });

  String ev(String event, Map<String, dynamic> payload,
          {Map<String, dynamic> extra = const {}}) =>
      jsonEncode(
          {'event': event, 'session_id': 's1', 'payload': payload, ...extra});

  test('C6 muse 同形字/零宽审批、终态+pending、信封合并、session 畸形', () {
    expect(isMuseApprovalEvent('\u0430pproval_request'), isTrue);
    expect(isMuseApprovalEvent('appro\u200bval_request'), isTrue);
    expect(isMuseApprovalEvent('approval_resolved_pending_request'), isTrue);
    expect(isMuseApprovalEvent('approval_request_resolved'), isFalse);
    expect(isMuseApprovalEvent('approval.resolved'), isFalse);
    // 终态+pending 名带 id 无 status 不写墓碑抑制真待批。
    final acc = MuseStreamAccumulator();
    acc.pushLine(ev('approval.request', {'approval_id': 'a1', 'status': 'pending'}));
    acc.pushLine(ev('approval_resolved_pending_request', {'approval_id': 'a1'}));
    expect(acc.pendingApprovalIds, contains('a1'));
    expect(acc.decidedApprovalIds, isNot(contains('a1')));
    expect(acc.hasPendingApproval, isTrue);
    // payload bound 不掩盖顶层待批(合并扫描)。
    final merged = MuseStreamAccumulator();
    merged.pushLine(jsonEncode({
      'event': 'approval.request',
      'session_id': 's1',
      'approval_id': 'a2',
      'status': 'pending',
      'payload': {
        'approvals': [
          {'id': 'a1', 'status': 'approved'}
        ]
      },
    }));
    expect(merged.pendingApprovalIds, contains('a2'));
    expect(merged.hasPendingApproval, isTrue);
    // session 非标量/嵌套异值标 malformed 且文本不污染。
    for (final bad in [
      jsonEncode({
        'event': 'delta.text_append',
        'session_id': ['s2'],
        'payload': {'text': 'OTHER'}
      }),
      jsonEncode({
        'event': 'delta.text_append',
        'session_id': 's1',
        'payload': {
          'text': 'OTHER',
          'meta': {'session_id': 's2'}
        }
      }),
      jsonEncode({
        'event': 'delta.text_append',
        'session_id': 's1',
        'payload': {'text': 'OTHER', 'session_id': 's2'}
      }),
    ]) {
      final a = MuseStreamAccumulator();
      a.pushLine(ev('delta.text_append', {'text': 'hi'}));
      a.pushLine(bad);
      expect(a.malformedSentinel, isTrue, reason: bad);
      expect(a.text, 'hi', reason: bad);
    }
    // 正常 resolved 清待批。
    final ok = MuseStreamAccumulator();
    ok.pushLine(ev('approval.request', {'approval_id': 'a1', 'status': 'pending'}));
    ok.pushLine(ev('approval.resolved', {'approval_id': 'a1', 'status': 'approved'}));
    expect(ok.hasPendingApproval, isFalse);
  });

  test('C7 muse 气泡重放/重叠 delta/done 改写/transcript 角色', () {
    // 气泡重放不双计。
    const bubble = '这是一段足够长的气泡回复内容用于重放测试';
    final replay = MuseStreamAccumulator();
    replay.pushLine(ev('delta.message_start', {}));
    replay.pushLine(ev('delta.text_append', {'text': bubble}));
    replay.pushLine(ev('delta.message_start', {}));
    replay.pushLine(ev('delta.text_append', {'text': bubble}));
    replay.pushLine(ev('delta.message_done', {}));
    expect(replay.text, bubble);
    expect(replay.finished, isTrue);
    // delta 重叠后缀只入非重叠部分。
    final overlap = MuseStreamAccumulator();
    overlap.pushLine(ev('delta.text_append', {'text': '0123456789abcdef'}));
    overlap.pushLine(ev('delta.text_append', {'text': '89abcdefXYZ'}));
    overlap.pushLine(ev('delta.message_done', {}));
    expect(overlap.text, '0123456789abcdefXYZ');
    // 气泡重放分片前缀 hold(C7 残留):首片只是已完成气泡
    // 前缀时先扣住不入正文,后续片补全/全量重发均不双计,
    // 末字不重复;补全后延伸只入延伸后缀。
    MuseStreamAccumulator replayChunks(List<String> chunks) {
      final a = MuseStreamAccumulator();
      a.pushLine(ev('delta.message_start', {}));
      a.pushLine(ev('delta.text_append', {'text': bubble}));
      a.pushLine(ev('delta.message_start', {}));
      for (final c in chunks) {
        a.pushLine(ev('delta.text_append', {'text': c}));
      }
      a.pushLine(ev('delta.message_done', {}));
      return a;
    }

    expect(
        replayChunks([bubble.substring(0, 10), bubble.substring(10)]).text,
        bubble);
    expect(
        replayChunks(
                [bubble.substring(0, bubble.length - 1), bubble.substring(bubble.length - 1)])
            .text,
        bubble);
    expect(replayChunks([bubble.substring(0, 10), bubble]).text, bubble);
    expect(
        replayChunks(
                [bubble.substring(0, 10), '${bubble.substring(10)}延伸'])
            .text,
        '$bubble\n\n延伸');
    // 前缀扣住后分叉是合法新气泡:扣住前缀如实入正文不丢失。
    expect(
        replayChunks([bubble.substring(0, 10), '新气泡的后续文本内容']).text,
        '$bubble\n\n${bubble.substring(0, 10)}新气泡的后续文本内容');
    // delta 全尾段重发不重复(C7 残留):尾段整片重发无新字,
    // 不得把尾段(含末字)再拼一遍。
    final tail = MuseStreamAccumulator();
    tail.pushLine(ev('delta.text_append', {'text': '0123456789abcdef'}));
    tail.pushLine(ev('delta.text_append', {'text': '89abcdef'}));
    tail.pushLine(ev('delta.message_done', {}));
    expect(tail.text, '0123456789abcdef');
    // done 后 assistant 延伸改写重开 finished,新 done 才终态。
    final rewrite = MuseStreamAccumulator();
    rewrite.pushLine(ev('delta.text_append', {'text': '原始回复'}));
    rewrite.pushLine(ev('delta.message_done', {}));
    expect(rewrite.finished, isTrue);
    rewrite.pushLine(ev('message.assistant', {'text': '原始回复加长版'}));
    expect(rewrite.finished, isFalse);
    expect(rewrite.text, '原始回复加长版');
    rewrite.pushLine(ev('delta.message_done', {}));
    expect(rewrite.finished, isTrue);
    // 互非延伸改写标 malformed,不覆写已收。
    final conflict = MuseStreamAccumulator();
    conflict.pushLine(ev('delta.text_append', {'text': '原始回复内容'}));
    conflict.pushLine(ev('delta.message_done', {}));
    conflict.pushLine(ev('message.assistant', {'text': '完全不同的更长文本内容啊'}));
    expect(conflict.malformedSentinel, isTrue);
    expect(conflict.finished, isFalse);
    expect(conflict.text, '原始回复内容');
    // transcript 内嵌 tool part 不拼入。
    final tr = MuseStreamAccumulator();
    tr.pushLine(ev('delta.message_done', {
      'transcript': {
        'messages': [
          {
            'role': 'assistant',
            'content': [
              {'type': 'tool', 'text': '工具文本'},
              {'type': 'text', 'text': '答'},
            ]
          }
        ]
      }
    }));
    expect(tr.text, '答');
    expect(tr.malformedSentinel, isTrue);
    // 正常多气泡短句重复成功。
    final multi = MuseStreamAccumulator();
    multi.pushLine(ev('delta.message_start', {}));
    multi.pushLine(ev('delta.text_append', {'text': '好的'}));
    multi.pushLine(ev('delta.message_start', {}));
    multi.pushLine(ev('delta.text_append', {'text': '好的'}));
    multi.pushLine(ev('delta.message_done', {}));
    expect(multi.text, '好的\n\n好的');
    expect(multi.finished, isTrue);
    // 三片重放补全/残片 done 丢弃/补全后单独延伸片(C7)。
    expect(
        replayChunks([
          bubble.substring(0, 6),
          bubble.substring(6, 12),
          bubble.substring(12),
        ]).text,
        bubble);
    expect(replayChunks([bubble.substring(0, 10)]).text, bubble);
    expect(
        replayChunks(
                [bubble.substring(0, 10), bubble.substring(10), '后续'])
            .text,
        '$bubble\n\n后续');
    // 全尾段重发两次仍不重复。
    final tail2 = MuseStreamAccumulator();
    tail2.pushLine(ev('delta.text_append', {'text': '0123456789abcdef'}));
    tail2.pushLine(ev('delta.text_append', {'text': '89abcdef'}));
    tail2.pushLine(ev('delta.text_append', {'text': '89abcdef'}));
    tail2.pushLine(ev('delta.message_done', {}));
    expect(tail2.text, '0123456789abcdef');
  });
}
