// 2.6.44 B 切片负例:classifier 弱WAF标点/percent深度/否定
// unresolved/reencoded前缀、Cue history兄弟/tags帽/ts本层、
// approval bound收窄/unknown清除/details打捞、预算作用域。
import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/channels/muse_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  // gate setUp/tearDown:B7 sendOnce 直调守门,不靠他文件残留
  // 开态(单跑本文件曾因门关误拒);每例开 muse,例后关门复位。
  var gateEpoch = 264400;
  setUp(() {
    AccountChannelGate.rememberForTest(AccountChannelSwitches(
        master: true,
        channels: const {AccountChannel.muse},
        loaded: true,
        epoch: ++gateEpoch));
  });
  tearDown(() {
    AccountChannelGate.rememberForTest(AccountChannelSwitches(
        loaded: true, epoch: ++gateEpoch));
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
        'timestamp': start + 1,
      },
    }, 's1');
    return a;
  }

  Map<String, dynamic> deltaEv(String text,
          [Map<String, dynamic> extra = const {}]) =>
      {
        'type': 'chatDelta',
        'id': 'd1',
        'sender': 'assistant',
        'timestamp': 10002,
        'targetEventId': 'a1',
        'delta': {'content': text},
        ...extra,
      };

  Map<String, dynamic> notifyItem(Map<String, dynamic> inner,
          [Map<String, dynamic> extra = const {}]) =>
      {'sessionId': 's1', ...extra, 'event': inner};

  Map<String, dynamic> notify(List<Object?> events) => {
        'type': 'event',
        'sessionId': 's1',
        'event': {'type': 'eventsNotifyEventsAfter', 'events': events},
      };

  test('B1 弱WAF空白/标点折叠 Dart 停风控,正文不误停', () {
    for (final body in [
      'just\n\na  moment',
      'security: check',
      'request: blocked',
      'just.a.moment',
      'blocked\tby',
      'cf.ray',
    ]) {
      expect(ChannelFlow.classify(200, body),
          ChannelErrorKind.riskControl, reason: body);
      expect(ChannelFlow.classifyResponse(200, body),
          ChannelErrorKind.riskControl, reason: body);
    }
    expect(
        ChannelFlow.structuredErrorKind({'x': 'security: check'}),
        ChannelErrorKind.riskControl);
    expect(
        ChannelFlow.structuredErrorKind(
            {'x': 'request: blocked'}),
        ChannelErrorKind.riskControl);
    // 正文谈 security check 不误停。
    expect(
        ChannelFlow.structuredErrorKind(
            {'content': 'security: check explained in docs'}),
        isNull);
  });

  test('B2 percent 4/8/16重停,超帽协议,深层标量有界,良性不误停', () {
    String layers(int n) {
      var x = '%63aptcha';
      for (var i = 1; i < n; i++) {
        x = x.replaceAll('%', '%25');
      }
      return x;
    }

    for (final n in [4, 8, 16]) {
      expect(ChannelFlow.classify(null, layers(n)),
          ChannelErrorKind.captcha, reason: '$n');
    }
    expect(ChannelFlow.classify(null, layers(17)),
        ChannelErrorKind.protocolChanged);
    expect(
        ChannelFlow.structuredErrorKind({'%25252563ode': 429}),
        ChannelErrorKind.rateLimited);
    // 4000 层标量:有界协议停,不栈溢/不放行。
    var deep = '%63aptcha';
    for (var i = 0; i < 4000; i++) {
      deep = deep.replaceAll('%', '%25');
    }
    expect(ChannelFlow.classify(null, deep),
        ChannelErrorKind.protocolChanged);
    expect(ChannelFlow.structuredErrorKind({'x': deep}),
        ChannelErrorKind.protocolChanged);
    expect(ChannelFlow.classifyResponse(200, jsonEncode({'x': deep})),
        ChannelErrorKind.protocolChanged);
    // 畸形 JSON 形协议停,纯文本不误停。
    expect(ChannelFlow.classifyResponse(200, '{"x":'),
        ChannelErrorKind.protocolChanged);
    expect(ChannelFlow.classify(null, '%63aptcha_solved'),
        ChannelErrorKind.unknown);
  });

  test('B3 unresolved/unconfirmed 按主体停,resolved 良性', () {
    expect(ChannelFlow.structuredErrorKind({'quota_unresolved': true}),
        ChannelErrorKind.quotaExhausted);
    expect(ChannelFlow.structuredErrorKind({'auth_unresolved': true}),
        ChannelErrorKind.auth);
    expect(
        ChannelFlow.structuredErrorKind(
            {'verification_unresolved': true}),
        ChannelErrorKind.captcha);
    expect(ChannelFlow.structuredErrorKind({'risk_unconfirmed': true}),
        ChannelErrorKind.riskControl);
    expect(ChannelFlow.structuredErrorKind({'quota_resolved': true}),
        isNull);
    expect(ChannelFlow.structuredErrorKind({'captcha_solved': true}),
        isNull);
  });

  test('B4 reencoded 前缀/畸形括号段停且定类一致,示例不误停', () {
    for (final v in [
      'err={"quota":true}',
      'x{quota:true}',
      '{quota}',
    ]) {
      expect(ChannelFlow.structuredErrorKind({'x': v}),
          ChannelErrorKind.quotaExhausted, reason: v);
    }
    expect(ChannelFlow.structuredErrorKind({'error': '{quota:true}'}),
        ChannelErrorKind.quotaExhausted);
    expect(
        ChannelFlow.structuredErrorKind(
            {'content': 'example {quota} in docs'}),
        isNull);
    expect(ChannelFlow.structuredErrorKind({'x': 'see {example} here'}),
        isNull);
  });

  test('B5 Cue history兄弟不污染整批,tags有序超帽/markers', () {
    var acc = acked();
    acc.pushFrame(
        notify([
          notifyItem(deltaEv('old'), {'history': true}),
          notifyItem(deltaEv('new', {'error_code': 429})),
        ]),
        's1');
    expect(acc.structuredKind, ChannelErrorKind.rateLimited);
    expect(acc.combinedText, isNot(contains('old')));

    final fill = List<String>.generate(300, (i) => 'tag$i');
    for (final tags in [
      ['history', ...fill],
      [...fill.take(256), 'history', ...fill.skip(256)],
      [...fill, 'history'],
    ]) {
      acc = acked();
      acc.pushFrame(
          {
            'type': 'event',
            'sessionId': 's1',
            'event': deltaEv('hist', {'tags': tags}),
          },
          's1');
      expect(acc.combinedText, isEmpty, reason: 'history tag 位置');
    }
    // 正常 300 tags 不误丢。
    acc = acked();
    acc.pushFrame(
        {
          'type': 'event',
          'sessionId': 's1',
          'event': deltaEv('live', {'tags': fill}),
        },
        's1');
    expect(acc.combinedText, contains('live'));
    // markers 键同认。
    acc = acked();
    acc.pushFrame(
        {
          'type': 'event',
          'sessionId': 's1',
          'event': deltaEv('hist', {
            'markers': ['history']
          }),
        },
        's1');
    expect(acc.combinedText, isEmpty);
  });

  test('B6 Cue 嵌套/歧义 ts 不误陈旧,顶层旧 ts 仍丢', () {
    const start = 1700000000000;
    var acc = acked(start: start);
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {
        'type': 'chatDelta',
        'id': 'd1',
        'sender': 'assistant',
        'timestamp': start + 2,
        'targetEventId': 'a1',
        'meta': {'createdAt': '2020-01-01T00:00:00Z'},
        'delta': {'content': 'live', 'time': 0},
        'parts': [
          {'date': '2020-01-01'}
        ],
      },
    }, 's1');
    expect(acc.combinedText, contains('live'));

    acc = acked(start: start);
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {
        'type': 'chatDelta',
        'id': 'd1',
        'sender': 'assistant',
        'timestamp': start - 100000,
        'targetEventId': 'a1',
        'delta': {'content': 'old'},
      },
    }, 's1');
    expect(acc.combinedText, isEmpty);
  });

  test('B7 approval bound收窄/flag/unknown清除', () {
    MuseStreamAccumulator accOf(List<Map<String, dynamic>> evs) {
      final a = MuseStreamAccumulator();
      for (final e in evs) {
        a.pushLine(jsonEncode(e));
      }
      return a;
    }

    // generic items open 不误报。
    var acc = accOf([
      {
        'event': 'delta.message_done',
        'payload': {
          'items': [
            {'id': 123, 'status': 'open'}
          ],
          'text': 'hi',
        },
      },
    ]);
    expect(acc.hasPendingApproval, isFalse);
    // generic data.required 不误报。
    acc = accOf([
      {
        'event': 'delta.message_done',
        'payload': {
          'data': {'required': true},
          'text': 'hi',
        },
      },
    ]);
    expect(acc.hasPendingApproval, isFalse);
    // payload waiting_approval 标志打捞。
    acc = accOf([
      {
        'event': 'delta.message_done',
        'payload': {'waiting_approval': true, 'text': 'hi'},
      },
    ]);
    expect(acc.hasPendingApproval, isTrue);
    // 混合多 id 后全终态清 unknown。
    acc = accOf([
      {
        'event': 'approval_request',
        'payload': {
          'approvals': [
            {'id': 'a', 'status': 'pending'},
            {'id': 'b', 'status': 'resolved'},
          ],
        },
      },
    ]);
    expect(acc.hasPendingApproval, isTrue);
    acc.pushLine(jsonEncode({
      'event': 'approval_resolved',
      'payload': {
        'approvals': [
          {'id': 'a', 'status': 'resolved'},
          {'id': 'b', 'status': 'resolved'},
        ],
      },
    }));
    expect(acc.hasPendingApproval, isFalse);
    expect(acc.unknownApproval, isFalse);
  });

  test('B7 details approvals 打捞不误判 PRE', () async {
    final account = AccountRecord(
      id: 'muse-2644b',
      channel: AccountChannel.muse,
      label: 'm',
      profileId: 'profile-muse-2644b',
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
    try {
      await MuseSender.sendOnce(account, 'hi',
          nodeId: 'n1',
          transport: (a, {required prompt, required nodeId}) async =>
              throw PlatformException(
                code: 'PRE_MUSE_FAILED',
                details: {
                  'approvals': [
                    {'id': 'ap1', 'status': 'pending'}
                  ],
                },
              ));
      fail('应抛待审批');
    } on MuseSendException catch (e) {
      expect(e.needsApproval, isTrue);
      expect(e.outcome, TurnOutcome.submitted);
      expect(e.approvalId, 'ap1');
    }
  });

  test('B8 预算跨调用不污染,Cue prune 大 content 不误停', () {
    final big = {
      'x': List<String>.generate(200, (_) => 'a' * 10000),
    };
    ChannelFlow.structuredErrorKind(big);
    expect(ChannelFlow.classify(200, 'ok'), ChannelErrorKind.unknown);
    expect(ChannelFlow.structuredErrorKind({'status': 'ok'}), isNull);

    final acc = acked();
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': deltaEv('live', {
        'meta': List.generate(6000, (i) => {'k': i}),
      }),
    }, 's1');
    expect(acc.combinedText, contains('live'));
    expect(acc.structuredKind, isNull);
  });

  test('B2 性能形状:success指数嵌套/共享DAG/多否定词有界且停号', () {
    Map<String, dynamic> nest(int n) => n == 0
        ? {'code': 200}
        : {'success': nest(n - 1), 'ok': nest(n - 1)};
    var sw = Stopwatch()..start();
    expect(ChannelFlow.structuredErrorKind(nest(16)), isNotNull);
    expect(sw.elapsedMilliseconds, lessThan(5000));
    // 共享引用 DAG 同形不挂。
    Map<String, dynamic> dag = {'code': 200};
    for (var i = 0; i < 16; i++) {
      dag = {'success': dag, 'ok': dag};
    }
    sw = Stopwatch()..start();
    expect(ChannelFlow.structuredErrorKind(dag), isNotNull);
    expect(sw.elapsedMilliseconds, lessThan(5000));
    // 多否定词长串不二次方,无主体不误停。
    sw = Stopwatch()..start();
    expect(ChannelFlow.classify(null, '${'not ' * 20000}solved'),
        ChannelErrorKind.unknown);
    expect(sw.elapsedMilliseconds, lessThan(5000));
    // success 子树共用判定不降定类:message/code 内层同判。
    expect(
        ChannelFlow.structuredErrorKind({
          'success': {'message': 'captcha'}
        }),
        ChannelErrorKind.captcha);
    expect(
        ChannelFlow.structuredErrorKind({
          'success': {'code': 429}
        }),
        ChannelErrorKind.rateLimited);
    expect(
        ChannelFlow.structuredErrorKind({
          'success': {'message': 'ok', 'status': 'running'}
        }),
        isNull);
  });

  test('B 原生静态锚:foldPunct/percent16/brace/approval信号', () {
    final kt = File(
            'android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt')
        .readAsStringSync();
    expect(kt, contains('fun foldPunct'));
    expect(kt, contains('for (i in 0 until 16)'));
    expect(kt, contains('"unresolved", "unconfirmed", "uncompleted"'));
    expect(kt, contains('fun braceHint'));
    expect(kt, contains('fun approvalKeyIn'));
    expect(kt, contains('lines.size >= 10000'));
  });
}
