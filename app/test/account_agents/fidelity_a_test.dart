// Fidelity slice A 负例:hark/cue/muse 对照原 MAAM 协议的
// 错误偏差修复。Hark jobStatus/error/待授权终态、panel op、
// 早期短回复稳定 7 轮;Cue idle/ready 非终态、无 id delta
// 不误去重;Muse subagent lane 隔离、message_done pending
// work、agent.status 等待、origin/execution 异轮过滤。
// 无网络:transport 全注入假件。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/channels/muse_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';

AccountRecord _hark() => AccountRecord(
      id: 'h1',
      channel: AccountChannel.hark,
      label: 'x-h1',
      profileId: 'p-h1',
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

var _epoch = 9000;
void _gateOpen() {
  _epoch++;
  AccountChannelGate.rememberForTest(
    AccountChannelSwitches(
      master: true,
      channels: const {AccountChannel.hark},
      loaded: true,
      epoch: _epoch,
    ),
  );
}

String _frames(List<Object> frames) => jsonEncode({
      'frames': [for (final f in frames) jsonEncode(f)],
    });

String _snapshotEmpty() => _frames([
      {
        'type': 'snapshot',
        'data': {'messages': const []},
      },
    ]);

/// 脚本化 Hark transport:基线空快照,POST 后按序回 poll 帧,
/// 末帧重复。polls 记录 POST 后轮询次数。
class _HarkFake {
  _HarkFake(this.pollFrames);
  final List<String> pollFrames;
  var _baseline = true;
  var _idx = 0;
  var polls = 0;

  Future<(int, String)> call(
    AccountRecord a, {
    required String method,
    required String path,
    Map<String, String> query = const {},
    String? body,
  }) async {
    if (path.endsWith('/conversations/main')) {
      return (200, jsonEncode({'conversationId': 'cid-1'}));
    }
    if (path.endsWith('/messages/send')) return (200, '{}');
    if (_baseline) {
      _baseline = false;
      return (200, _snapshotEmpty());
    }
    polls++;
    final frame = pollFrames[_idx < pollFrames.length ? _idx : pollFrames.length - 1];
    if (_idx < pollFrames.length) _idx++;
    return (200, frame);
  }
}

String _harkMsg(Map<String, dynamic> value) => _frames([
      {
        'type': 'patches',
        'data': [
          {'op': 'message_add', 'value': value},
        ],
      },
    ]);

void main() {
  group('hark fidelity', () {
    setUp(_gateOpen);

    test('jobStatus failed + 部分文本不冒充成功', () async {
      final fake = _HarkFake([
        _harkMsg({
          'id': 'r1',
          'role': 'assistant',
          'content': '部分回复',
          'isStreaming': false,
          'jobStatus': 'failed',
          'error': 'generation failed',
        }),
      ]);
      await expectLater(
        HarkSender.sendOnce(_hark(), 'hi',
            transport: fake.call,
            pollInterval: const Duration(milliseconds: 1)),
        throwsA(isA<HarkSendException>()
            .having((e) => e.outcome, 'outcome', TurnOutcome.submitted)
            .having((e) => e.partialText, 'partial', '部分回复')),
      );
    });

    test('panel_add userInputRequest 待授权上抛不超时', () async {
      final fake = _HarkFake([
        _frames([
          {
            'type': 'patches',
            'data': [
              {
                'op': 'panel_add',
                'id': 'panel-1',
                'fields': {
                  'userInputRequest': {
                    'requestId': 'req-1',
                    'prompt': '允许执行?',
                  },
                },
              },
            ],
          },
        ]),
      ]);
      await expectLater(
        HarkSender.sendOnce(_hark(), 'hi',
            transport: fake.call,
            pollInterval: const Duration(milliseconds: 1),
            pollDeadline: const Duration(seconds: 2)),
        throwsA(isA<HarkSendException>()
            .having((e) => e.outcome, 'outcome', TurnOutcome.submitted)
            .having((e) => e.message, 'message', contains('授权'))),
      );
    });

    test('snapshot asks 空消息表待授权不丢', () async {
      final fake = _HarkFake([
        _frames([
          {
            'type': 'snapshot',
            'data': {
              'messages': const [],
              'asks': [
                {
                  'userInputRequest': {'requestId': 'req-2'},
                },
              ],
            },
          },
        ]),
      ]);
      await expectLater(
        HarkSender.sendOnce(_hark(), 'hi',
            transport: fake.call,
            pollInterval: const Duration(milliseconds: 1),
            pollDeadline: const Duration(seconds: 2)),
        throwsA(isA<HarkSendException>()
            .having((e) => e.outcome, 'outcome', TurnOutcome.submitted)
            .having((e) => e.message, 'message', contains('授权'))),
      );
    });

    test('jobStatus running 阻止收尾,completed 后才返回', () async {
      final longText = '长回复' * 30; // >80 字避开早期短回复 7 轮
      final running = _harkMsg({
        'id': 'r1',
        'role': 'assistant',
        'content': longText,
        'isStreaming': false,
        'jobStatus': 'running',
      });
      final done = _frames([
        {
          'type': 'patches',
          'data': [
            {
              'op': 'message_update',
              'id': 'r1',
              'fields': {
                'content': longText,
                'isStreaming': false,
                'jobStatus': 'completed',
              },
            },
          ],
        },
      ]);
      final fake = _HarkFake([running, running, running, running, done]);
      final text = await HarkSender.sendOnce(_hark(), 'hi',
          transport: fake.call,
          pollInterval: const Duration(milliseconds: 1),
          pollDeadline: const Duration(seconds: 5));
      expect(text, longText);
      // 4 轮 running 未返回,第 5 轮 completed 才收尾。
      expect(fake.polls, 5);
    });

    test('早期短回复稳定 7 轮才收尾', () async {
      final fake = _HarkFake([
        _harkMsg({
          'id': 'r1',
          'role': 'assistant',
          'content': '短回复',
          'isStreaming': false,
        }),
      ]);
      final text = await HarkSender.sendOnce(_hark(), 'hi',
          transport: fake.call,
          pollInterval: const Duration(milliseconds: 1));
      expect(text, '短回复');
      // 首现 1 轮 + 稳定 7 轮。
      expect(fake.polls, greaterThanOrEqualTo(8));
    });
  });

  group('cue fidelity', () {
    Map<String, dynamic> frame(Map<String, dynamic> ev) => {
          'type': 'event',
          'sessionId': 'sess-1',
          'event': ev,
        };

    CueStreamAccumulator acked() {
      final acc = CueStreamAccumulator(
          expectedUserMsgId: 'msg-1', sendStartedMs: 1000000);
      acc.pushFrame(
          frame({
            'type': 'chat',
            'sender': 'user',
            'id': 'msg-1',
            'timestamp': 1000000,
          }),
          'sess-1');
      return acc;
    }

    test('idle/ready 不是终态,stopped 才 settled', () {
      final acc = acked();
      acc.pushFrame(
          frame({
            'type': 'chatDelta',
            'sender': 'assistant',
            'targetEventId': 'a1',
            'timestamp': 1001000,
            'delta': {'content': 'partial'},
          }),
          'sess-1');
      acc.pushFrame(
          frame({
            'type': 'statusUpdate',
            'agentStatus': 'idle',
            'timestamp': 1002000,
          }),
          'sess-1');
      expect(acc.settled, isFalse);
      acc.pushFrame(
          frame({
            'type': 'statusUpdate',
            'agentStatus': 'ready',
            'timestamp': 1003000,
          }),
          'sess-1');
      expect(acc.settled, isFalse);
      acc.pushFrame(
          frame({
            'type': 'statusUpdate',
            'agentStatus': 'stopped',
            'timestamp': 1004000,
          }),
          'sess-1');
      expect(acc.settled, isTrue);
      expect(acc.combinedText, 'partial');
    });

    test('无 id 同 ts 同文 delta 不误去重', () {
      final acc = acked();
      for (var i = 0; i < 2; i++) {
        acc.pushFrame(
            frame({
              'type': 'chatDelta',
              'sender': 'assistant',
              'targetEventId': 'a1',
              'timestamp': 1001000,
              'delta': {'content': 'ha'},
            }),
            'sess-1');
      }
      expect(acc.combinedText, 'haha');
    });
  });

  group('muse fidelity', () {
    String ev(String name, Map<String, dynamic> payload) =>
        jsonEncode({'event': name, 'payload': payload});

    test('subagent lane 文本/done 不入根回复', () {
      final acc = MuseStreamAccumulator();
      acc.pushLine(ev('delta.text_append',
          {'text': '子代理文本', 'stream_lane': 'subagent'}));
      acc.pushLine(ev('delta.message_done', {'stream_lane': 'subagent'}));
      expect(acc.text, isEmpty);
      expect(acc.finished, isFalse);
      acc.pushLine(ev('delta.text_append', {'text': '根回复'}));
      acc.pushLine(ev('delta.message_done', {}));
      expect(acc.text, '根回复');
      expect(acc.finished, isTrue);
    });

    test('message_done 带后台任务不是终态', () {
      final acc = MuseStreamAccumulator();
      acc.pushLine(ev('delta.text_append', {'text': '阶段回复'}));
      acc.pushLine(
          ev('delta.message_done', {'background_job_id': 'job-1'}));
      expect(acc.finished, isFalse);
      acc.pushLine(ev('delta.message_done', {}));
      expect(acc.finished, isTrue);
    });

    test('等待子代理时 done 不收尾,idle 后收尾', () {
      final acc = MuseStreamAccumulator();
      acc.pushLine(ev('agent.status',
          {'activity_code': 'waiting_for_subagents', 'count': 1}));
      acc.pushLine(ev('delta.text_append', {'text': '回复'}));
      acc.pushLine(ev('delta.message_done', {}));
      expect(acc.finished, isFalse);
      acc.pushLine(
          ev('agent.status', {'activity_code': 'idle', 'count': 0}));
      expect(acc.finished, isTrue);
    });

    test('异 execution 事件整行过滤', () {
      final acc = MuseStreamAccumulator(expectedNodeId: 'node-1');
      acc.pushLine(ev('message.user', {
        'node_id': 'node-1',
        'metadata': {'root_message_execution_id': 'exec-1'},
        'chat_context': {'device_id': 'dev-1'},
      }));
      acc.pushLine(ev('delta.text_append', {
        'text': '异轮文本',
        'metadata': {'root_message_execution_id': 'exec-2'},
      }));
      acc.pushLine(ev('delta.text_append', {
        'text': '本轮回复',
        'metadata': {'root_message_execution_id': 'exec-1'},
      }));
      acc.pushLine(ev('delta.message_done', {
        'metadata': {'root_message_execution_id': 'exec-1'},
      }));
      expect(acc.text, '本轮回复');
      expect(acc.finished, isTrue);
    });
  });
}
