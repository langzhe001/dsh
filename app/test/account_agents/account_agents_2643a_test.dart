// 2.6.43a 线A负例:origin精确销毁/登录watchdog交接静态锚点;
// cue notify信封子树/列表/ts/sid/history别名、他会话污染、
// preAck重放序。纯逻辑走 CueStreamAccumulator。
import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  CueStreamAccumulator acked({int start = 10000}) {
    final a = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: start);
    a.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {'type': 'chat', 'id': 'u1', 'sender': 'user', 'timestamp': start + 1},
    }, 's1');
    return a;
  }

  Map<String, dynamic> deltaEv(String text, [Map<String, dynamic> extra = const {}]) => {
    'type': 'chatDelta',
    'id': 'd1',
    'sender': 'assistant',
    'timestamp': 10002,
    'targetEventId': 'a1',
    'delta': {'content': text},
    ...extra,
  };

  Map<String, dynamic> notify(
    Object? events, {
    Map<String, dynamic> outerExtra = const {},
    Map<String, dynamic> evExtra = const {},
    String key = 'events',
  }) => {
    'type': 'event',
    'sessionId': 's1',
    ...outerExtra,
    'event': {'type': 'eventsNotifyEventsAfter', key: events, ...evExtra},
  };

  Map<String, dynamic> item(Map<String, dynamic> inner, [Map<String, dynamic> extra = const {}]) => {
    'sessionId': 's1',
    ...extra,
    'event': inner,
  };

  test('A1 原生静态锚:origin精确销毁/分隔符转义/watchdog交接', () {
    final kt = File('android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt')
        .readAsStringSync();
    // destroyMatching 只毁 origin 精确匹配活面,不连带异 origin。
    expect(kt, contains('originMatches(channel, it.entry.origin, origin)'));
    // baseKey 组件转义,account/profile 含 :/|/# 不串号。
    expect(kt, contains('private fun escKey'));
    // registerOrphan 只清精确 origin 待结算,不清异 origin。
    expect(kt, isNot(contains('pendingDestroys.keys.removeAll')));
    // teardownLogin 失败自交接 watchdog,不靠调用方补 post;
    // 2.6.44 A3 改退避+帽,不再恒 500ms 无界重试。
    expect(kt, contains('teardownPending = !loginDestroyed'));
    expect(kt, contains('teardownCapExhausted'));
    expect(kt, isNot(contains('if (teardownPending) handler.postDelayed(gateWatchdog, 500)')));
    // 异 origin 活面挡结算时记待结算,晚到本 origin 创建被拒。
    expect(kt, contains('pendingDestroys.getOrPut(wantKey)'));
  });

  test('A2 cue notify信封旧ts/嵌套item旧ts整批历史不冒充', () {
    // 外层信封旧 ts + item 新鲜:整批历史。
    var acc = acked();
    acc.pushFrame(notify([item(deltaEv('old'))], outerExtra: {'timestamp': 1000}), 's1');
    expect(acc.combinedText, isEmpty);
    // notify 事件层旧 ts 别名。
    acc = acked();
    acc.pushFrame(notify([item(deltaEv('old'))], evExtra: {'createdAt': 1000}), 's1');
    expect(acc.combinedText, isEmpty);
    // 嵌套 notify 的 item 层旧 ts 不随外壳丢失。
    acc = acked();
    acc.pushFrame(
      notify([
        item(
          {
            'type': 'eventsNotifyEventsAfter',
            'events': [item(deltaEv('old'))],
          },
          {'timestamp': 1000},
        ),
      ]),
      's1',
    );
    expect(acc.combinedText, isEmpty);
    // 信封旧 ts 的旧验证码不误停本轮。
    acc = acked();
    acc.pushFrame(notify([item(deltaEv('hi'))], outerExtra: {'timestamp': 1000, 'captcha': true}), 's1');
    expect(acc.structuredKind, isNull);
    expect(acc.combinedText, isEmpty);
  });

  test('A3 cue notify信封子树error/验证码,他会话子树不污染', () {
    // 信封 meta 子树验证码不丢。
    var acc = acked();
    acc.pushFrame(
      notify(
        [item(deltaEv('hi'))],
        outerExtra: {
          'meta': {
            'detail': {'captcha': true},
          },
        },
      ),
      's1',
    );
    expect(acc.structuredKind, ChannelErrorKind.captcha);
    // evMap data 子树 429 不丢。
    acc = acked();
    acc.pushFrame(
      notify(
        [item(deltaEv('hi'))],
        evExtra: {
          'data': {'error_code': 429},
        },
      ),
      's1',
    );
    expect(acc.structuredKind, ChannelErrorKind.rateLimited);
    // 他会话兄弟子树(meta.events)验证码不污染本轮,本会话内容照收。
    acc = acked();
    acc.pushFrame(
      notify(
        [item(deltaEv('hi'))],
        outerExtra: {
          'meta': {
            'events': [
              {'sessionId': 's2', 'captcha': true},
            ],
          },
        },
      ),
      's1',
    );
    expect(acc.structuredKind, isNull);
    expect(acc.combinedText, 'hi');
    // delta 子树 events 他会话验证码不污染。
    acc = acked();
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': deltaEv('hi', {
        'meta': {
          'events': [
            {'sessionId': 's2', 'captcha': true},
          ],
        },
      }),
    }, 's1');
    expect(acc.structuredKind, isNull);
    expect(acc.combinedText, 'hi');
    // 信封 sid 别名冲突(meta s2 vs 外层 s1):整帧不认记协议。
    acc = acked();
    acc.pushFrame(
      notify(
        [item(deltaEv('hi'))],
        outerExtra: {
          'meta': {'sessionId': 's2', 'captcha': true},
        },
      ),
      's1',
    );
    expect(acc.structuredKind, ChannelErrorKind.protocolChanged);
    expect(acc.combinedText, isEmpty);
  });

  test('A4 cue events/items非对象/深嵌套/字符串/多元素列表展开', () {
    // events 为 JSON 字符串裹列表,内含验证码终态不丢分类。
    var acc = acked();
    acc.pushFrame(
      notify(
        jsonEncode([
          item(deltaEv('hi')),
          {'sessionId': 's1', 'captcha': true, 'event': deltaEv('x')},
        ]),
      ),
      's1',
    );
    expect(acc.structuredKind, ChannelErrorKind.captcha);
    // items 为 id->item 映射表。
    acc = acked();
    acc.pushFrame(notify({'a': item(deltaEv('hi'))}, key: 'items'), 's1');
    expect(acc.combinedText, 'hi');
    // item 为多元素列表裹两 item,第二项验证码不丢。
    acc = acked();
    acc.pushFrame(
      notify([
        [
          item(deltaEv('hi')),
          {'sessionId': 's1', 'captcha': true, 'event': deltaEv('x')},
        ],
      ]),
      's1',
    );
    expect(acc.structuredKind, ChannelErrorKind.captcha);
    // 深嵌套列表(>4 层)裹 item。
    Object? deepItem = item(deltaEv('hi'));
    for (var i = 0; i < 7; i++) {
      deepItem = [deepItem];
    }
    acc = acked();
    acc.pushFrame(notify([deepItem]), 's1');
    expect(acc.combinedText, 'hi');
    // item.event 为 JSON 字符串。
    acc = acked();
    acc.pushFrame(
      notify([
        {'sessionId': 's1', 'event': jsonEncode(deltaEv('hi'))},
      ]),
      's1',
    );
    expect(acc.combinedText, 'hi');
    // event 本身为列表裹事件,验证码不丢。
    acc = acked();
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': [
        deltaEv('hi'),
        {'type': 'chatDelta', 'captcha': true, 'sessionId': 's1'},
      ],
    }, 's1');
    expect(acc.structuredKind, ChannelErrorKind.captcha);
    // 超 200 cap 的尾部验证码不静默降级:分类仍记。
    acc = acked();
    acc.pushFrame(
      notify([
        for (var i = 0; i < 205; i++) item(deltaEv('x', {'id': 'd$i'})),
        {'sessionId': 's1', 'captcha': true, 'event': deltaEv('tail')},
      ]),
      's1',
    );
    expect(acc.structuredKind, ChannelErrorKind.captcha);
  });

  test('A5 cue ts别名/字符串/嵌套取最早, sid嵌套别名', () {
    final start = DateTime.utc(2026, 12, 27).millisecondsSinceEpoch;
    for (final extra in <Map<String, dynamic>>[
      {'timestampMs': 1000},
      {'created_at_ms': 1000},
      {'event_ts': 1000},
      {'serverTime': 1000},
      {'timestamp': '1,000'},
      {'timestamp': '1000ms'},
      {
        'timestamp': {'value': 1000},
      },
      {
        'timestamp': [1000, 10002],
      },
      // B6 meta.modifiedAt 父链元数据不判陈旧,已移出本表。
    ]) {
      final acc = acked();
      acc.pushFrame({'type': 'event', 'sessionId': 's1', 'event': deltaEv('old', extra)}, 's1');
      expect(acc.combinedText, isEmpty, reason: '$extra');
    }
    // 真实 epoch:秒级字符串/ISO 斜杠日期旧 ts。
    var acc = acked(start: start);
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': deltaEv('old', {'timestamp': '1700000000'}),
    }, 's1');
    expect(acc.combinedText, isEmpty);
    // sid 嵌套形态:session:{id}/sessionIds 列表他会话不认。
    for (final extra in <Map<String, dynamic>>[
      {
        'session': {'id': 's2'},
      },
      {
        'meta': {
          'session': {'uid': 's2'},
        },
      },
      {
        'sessionIds': ['s2'],
      },
      {'chatId': 's2'},
      {'threadId': 's2'},
      // delta 子树 events 里的他会话 sid 不靠 skipKeys 绕过。
      {
        'delta': {
          'content': 'old',
          'events': [
            {'sessionId': 's2'},
          ],
        },
      },
    ]) {
      acc = acked();
      acc.pushFrame({'type': 'event', 'sessionId': 's1', 'event': deltaEv('old', extra)}, 's1');
      expect(acc.combinedText, isEmpty, reason: '$extra');
    }
  });

  test('A6 cue history别名/嵌套name/stale/backfill', () {
    for (final extra in <Map<String, dynamic>>[
      {'stale': true},
      {'backfill': true},
      {'isOld': true},
      {'archived': '2020-01-01'},
      {
        'source': {'name': 'history'},
      },
      {
        'tags': [
          {'name': 'replay'},
        ],
      },
      {
        'provenance': {'value': 'snapshot'},
      },
    ]) {
      final acc = acked();
      acc.pushFrame({'type': 'event', 'sessionId': 's1', 'event': deltaEv('old', extra)}, 's1');
      expect(acc.combinedText, isEmpty, reason: '$extra');
    }
    // 良性 stale:false / archived:null 不误杀。
    final acc = acked();
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': deltaEv('hi', {'stale': false, 'archived': null}),
    }, 's1');
    expect(acc.combinedText, 'hi');
  });

  test('A7 cue preAck重放序:ts别名/嵌套seq/无ts内容不被终态截断', () {
    // delta 用 createdAt 乱序到达,按别名 ts 重放拼接。
    var acc = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 10000);
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': deltaEv('B', {'id': 'd2', 'timestamp': null, 'createdAt': 10003}),
    }, 's1');
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': deltaEv('A', {'id': 'd1', 'timestamp': null, 'createdAt': 10002}),
    }, 's1');
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {'type': 'chat', 'id': 'u1', 'sender': 'user', 'timestamp': 10004},
    }, 's1');
    expect(acc.combinedText, 'AB');
    // 无 ts delta 先到、终态 ts<ack 后到:内容不被终态截断。
    acc = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 10000);
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': deltaEv('hi', {'timestamp': null}),
    }, 's1');
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {'type': 'statusUpdate', 'agentStatus': 'stopped', 'timestamp': 10002},
    }, 's1');
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {'type': 'chat', 'id': 'u1', 'sender': 'user', 'timestamp': 10005},
    }, 's1');
    expect(acc.combinedText, 'hi');
    expect(acc.settled, isTrue);
    // delta.seq 嵌套标记同 ts 排序。
    acc = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 10000);
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {
        'type': 'chatDelta',
        'id': 'd2',
        'sender': 'assistant',
        'timestamp': 10002,
        'targetEventId': 'a1',
        'delta': {'content': 'B', 'seq': 2},
      },
    }, 's1');
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {
        'type': 'chatDelta',
        'id': 'd1',
        'sender': 'assistant',
        'timestamp': 10002,
        'targetEventId': 'a1',
        'delta': {'content': 'A', 'seq': 1},
      },
    }, 's1');
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {'type': 'chat', 'id': 'u1', 'sender': 'user', 'timestamp': 10004},
    }, 's1');
    expect(acc.combinedText, 'AB');
  });

  test('A8 cue ack/终态/内容别名形态', () {
    // ack sender 大小写 + 嵌套 message id。
    var acc = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 10000);
    acc.pushFrame({'type': 'event', 'sessionId': 's1', 'event': deltaEv('hi')}, 's1');
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {
        'type': 'chat',
        'sender': 'USER',
        'message': {'id': 'u1'},
        'timestamp': 10003,
      },
    }, 's1');
    expect(acc.userMsgAcked, isTrue);
    expect(acc.combinedText, 'hi');
    // status_update 蛇形 + status 字段终态。
    acc = acked();
    acc.pushFrame({'type': 'event', 'sessionId': 's1', 'event': deltaEv('hi')}, 's1');
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {'type': 'status_update', 'status': 'stopped', 'timestamp': 10003},
    }, 's1');
    expect(acc.settled, isTrue);
    expect(acc.combinedText, 'hi');
    // delta 为字符串 / content 分片列表。
    acc = acked();
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {
        'type': 'chatDelta',
        'id': 'd1',
        'sender': 'Assistant',
        'timestamp': 10002,
        'targetEventId': 'a1',
        'delta': 'hi',
      },
    }, 's1');
    expect(acc.combinedText, 'hi');
  });

  test('A9 原生综合自查静态锚:入参校验/WS101/守卫/DOM墙宽限/capture回滚', () {
    final kt = File('android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt')
        .readAsStringSync();
    // destroyMatching/markDestroyedBase 入参强校验,非法不记 pending。
    expect(kt, contains('private fun validScopeArgs'));
    expect(kt, contains('if (!validScopeArgs(kind, channel, accountId, profileId, epoch, origin))'));
    // WS101 逐行严格头解析,不靠子串伪装。
    expect(kt, contains('tokens("upgrade") != listOf("websocket")'));
    expect(kt, isNot(contains('lower.contains("upgrade: websocket")')));
    // 守卫:anchor/area href、meta refresh、NamedNodeMap 同门。
    expect(kt, contains("['HTMLAnchorElement','href','nav']"));
    expect(kt, contains("tag==='meta'&&(n==='content'||n==='http-equiv')"));
    expect(kt, contains("'setNamedItem','setNamedItemNS'"));
    // DOM loginWall 走 3 轮墙宽限,不瞬时误杀。
    expect(kt, contains('json.optBoolean("loginWall") -> "login"'));
    // capture 门翻转只回滚本次值恢复旧 cookie;无绑定残留不盲删。
    expect(kt, contains('val previousCookie = cookieVault().getString(name, null)'));
    expect(kt, contains('PROFILE_UNBOUND_DELETE_REJECTED'));
    // quota 非有限数不算可算口径。
    expect(kt, contains('takeIf { it.isFinite() }'));
  });

  test('A10 cue 命名空间帧/多余参数/sid容器畸形/斜杠日期', () {
    // 命名空间 message 帧不冒充本轮。
    var acc = acked();
    acc.pushTextFrame(
        '42/admin,["message",{"type":"event","sessionId":"s1","event":${jsonEncode(deltaEv('evil'))}}]',
        's1');
    expect(acc.combinedText, isEmpty);
    // 多余参数内含验证码结构停号不静默丢。
    acc = acked();
    acc.pushTextFrame(
        '42["message",{"type":"event","sessionId":"s1","event":${jsonEncode(deltaEv('hi'))}},{"type":"error","error_code":"captcha_required","sessionId":"s1"}]',
        's1');
    expect(acc.structuredKind, isNotNull);
    // sid 容器无可提取标量判协议,不当无 sid 放行。
    acc = acked();
    acc.pushFrame({
      'type': 'event',
      'session': {'foo': 'bar'},
      'event': deltaEv('hi'),
    }, 's1');
    expect(acc.combinedText, isEmpty);
    expect(acc.structuredKind, ChannelErrorKind.protocolChanged);
    // session:{value:s2} 他会话不污染。
    acc = acked();
    acc.pushFrame({
      'type': 'event',
      'session': {'value': 's2'},
      'event': deltaEv('evil'),
    }, 's1');
    expect(acc.combinedText, isEmpty);
    // d/m/yyyy 旧日期判陈旧(发送窗 2023-11-14 前后)。
    acc = acked(start: 1700000000000);
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': deltaEv('old', {'timestamp': '01/02/2020'}),
    }, 's1');
    expect(acc.combinedText, isEmpty);
  });

  test('A11 cue finish无ack只定错误不收内容/sender与status别名', () {
    // ack 前停号 delta:finish 只记分类,内容不入回复流。
    var acc = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 10000);
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': deltaEv('partial', {'error_code': 'captcha_required'}),
    }, 's1');
    acc.finish();
    expect(acc.combinedText, isEmpty);
    expect(acc.structuredKind, isNotNull);
    expect(acc.userMsgAcked, isFalse);
    // sender 别名 agent/human + status 别名 in_progress/finished。
    acc = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 10000);
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {'type': 'chat', 'sender': 'human', 'client_message_id': 'u1', 'timestamp': 10001},
    }, 's1');
    expect(acc.userMsgAcked, isTrue);
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': deltaEv('hi', {'sender': 'agent'}),
    }, 's1');
    acc.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {'type': 'statusUpdate', 'status': 'finished', 'timestamp': 10003},
    }, 's1');
    expect(acc.combinedText, 'hi');
    expect(acc.settled, isTrue);
  });

  test('A12 cue notify inner列表尾部停号不丢', () {
    final acc = acked();
    final inners = <Object?>[
      for (var i = 0; i < 200; i++) deltaEv('x$i', {'id': 'd$i'}),
      {'type': 'error', 'error_code': 'captcha_required', 'timestamp': 10002},
    ];
    acc.pushFrame(notify([{'sessionId': 's1', 'event': inners}]), 's1');
    expect(acc.structuredKind, isNotNull);
  });
}
