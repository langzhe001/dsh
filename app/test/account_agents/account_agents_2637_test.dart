// 2.6.37 负例:origin 同 epoch 撤销销毁诚实/分类对等递归上限/
// Cue sid 信封上限会话/审批绑定 salvage/Hark 序小豆冻 qid。
import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/channels/muse_sender.dart';
import 'package:dsh_app/account_agents/channels/xiaodou_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord _rec(AccountChannel c, {String id = 'a2637', String? origin}) => AccountRecord(
      id: id,
      channel: c,
      label: 'x',
      profileId: 'p-$id',
      customSiteOrigin: origin,
      enabled: true,
      authenticated: true,
      authSource: AuthSource.verified,
      authCookieExact: true,
      riskAcknowledgedMs: 1,
      quotaUsedPercent: 10,
      quotaSource: c == AccountChannel.cue || c == AccountChannel.xiaodou ? 'fetched' : 'manual',
      quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
      createdMs: 1,
    );

void main() {
  setUp(() { AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: const {AccountChannel.hark, AccountChannel.cue}, loaded: true, epoch: 9000)); });
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('dsh/account_profiles');
  final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  test('同 epoch origin 撤销销毁 scope,失败保留可重试', () async {
    var destroyOk = false;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'destroyWebViews') return destroyOk;
      return null;
    });
    const origin = 'https://example.com';
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
      master: true,
      channels: {AccountChannel.custom},
      customOrigins: {origin},
      loaded: true,
      epoch: 3701,
    ));
    final acc = _rec(AccountChannel.custom, origin: origin);
    AccountProfileStoreBridge.loginViewParams(acc);
    expect(AccountProfileStoreBridge.hasScope('login', acc.id), isTrue);
    // 同 epoch 撤销 origin:渠道仍开,scope 必须进销毁且失败不吞。
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
      master: true,
      channels: {AccountChannel.custom},
      loaded: true,
      epoch: 3701,
    ));
    expect(await AccountProfileStoreBridge.settlePendingDestroys(), isFalse);
    expect(AccountProfileStoreBridge.hasScope('login', acc.id), isTrue);
    expect(AccountProfileStoreBridge.pendingDestroyCount, greaterThan(0));
    destroyOk = true;
    expect(await AccountProfileStoreBridge.destroyWebViewScope('login', acc.id), isTrue);
    expect(AccountProfileStoreBridge.hasScope('login', acc.id), isFalse);
  });

  test('DOM 在途 origin 同 epoch 撤销结果不供数', () async {
    const origin = 'https://example.org';
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'domSend') {
        AccountChannelGate.rememberForTest(const AccountChannelSwitches(
          master: true,
          channels: {AccountChannel.custom},
          loaded: true,
          epoch: 3702,
        ));
        return 'reply';
      }
      return true;
    });
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
      master: true,
      channels: {AccountChannel.custom},
      customOrigins: {origin},
      loaded: true,
      epoch: 3702,
    ));
    await expectLater(
      AccountProfileStoreBridge.domSend(_rec(AccountChannel.custom, id: 'dom2637', origin: origin), prompt: 'hi'),
      throwsA(isA<StateError>()),
    );
    await AccountProfileStoreBridge.settlePendingDestroys();
  });

  test('分类对等 error_detail/success message/type429.5/error false', () {
    Map<String, dynamic> j(String s) => jsonDecode(s) as Map<String, dynamic>;
    expect(ChannelFlow.structuredErrorKind(j('{"error_detail":null,"result":{"ok":true}}')), isNull);
    expect(ChannelFlow.structuredErrorKind(j('{"error_detail":{"message":"captcha"}}')),
        ChannelErrorKind.captcha);
    expect(ChannelFlow.structuredErrorKind(j('{"success":{"message":"captcha"}}')),
        ChannelErrorKind.captcha);
    expect(ChannelFlow.structuredErrorKind(j('{"success":{"message":"ok","status":"running"}}')), isNull);
    expect(ChannelFlow.structuredErrorKind(j('{"type":429.5}')), isNotNull);
    expect(ChannelFlow.structuredErrorKind(j('{"type":"429.5"}')), isNotNull);
    expect(ChannelFlow.structuredErrorKind(j('{"type":true}')), isNotNull);
    expect(ChannelFlow.structuredErrorKind(j('{"kind":429.5}')), isNotNull);
    expect(ChannelFlow.structuredErrorKind(j('{"error":false,"message":"captcha"}')),
        ChannelErrorKind.captcha);
    expect(ChannelFlow.structuredErrorKind(j('{"error":false}')), isNull);
    expect(ChannelFlow.structuredErrorKind(j('{"error":[false,429]}')),
        ChannelErrorKind.rateLimited);
    expect(ChannelFlow.structuredErrorKind(j('{"success":200.5}')), isNotNull);
  });

  test('分类递归上限 success 指数嵌套与深列表不挂', () {
    Map<String, dynamic> nest(int n) =>
        n == 0 ? {'code': 200} : {'success': nest(n - 1), 'ok': nest(n - 1)};
    final sw = Stopwatch()..start();
    expect(ChannelFlow.structuredErrorKind(nest(16)), isNotNull);
    expect(sw.elapsedMilliseconds, lessThan(5000));
    Object deep = 429;
    for (var i = 0; i < 100; i++) {
      deep = [deep];
    }
    expect(ChannelFlow.structuredErrorKind({'error': deep}), isNotNull);
    expect(ChannelFlow.classifyResponse(200, jsonEncode(List.filled(600, {'code': 200}))),
        ChannelErrorKind.protocolChanged);
  });

  test('Cue 他会话深帧不污染/信封畸形/200 上限不静默', () {
    final acc = CueStreamAccumulator(sendStartedMs: 0, expectedUserMsgId: 'u1');
    Map<String, dynamic> nest(int n) => n == 0
        ? {'type': 'chat', 'sender': 'assistant', 'id': 'm1', 'content': 'hi'}
        : {
            'type': 'eventsNotifyEventsAfter',
            'events': [
              {'event': nest(n - 1)}
            ]
          };
    acc.pushFrame({'type': 'event', 'sessionId': 'other', 'event': nest(30)}, 's1');
    expect(acc.structuredKind, isNull);
    final acc2 = CueStreamAccumulator(sendStartedMs: 0, expectedUserMsgId: 'u1');
    acc2.pushFrame({'type': 'event', 'sessionId': 's1', 'event': 'broken'}, 's1');
    expect(acc2.structuredKind, ChannelErrorKind.protocolChanged);
    final acc3 = CueStreamAccumulator(sendStartedMs: 0, expectedUserMsgId: 'u1');
    acc3.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {
        'type': 'eventsNotifyEventsAfter',
        'events': [
          for (var i = 0; i < 201; i++)
            {
              'sessionId': 's1',
              'event': {'type': 'statusUpdate', 'agentStatus': 'running'}
            },
        ],
      }
    }, 's1');
    expect(acc3.structuredKind, ChannelErrorKind.protocolChanged);
    final acc4 = CueStreamAccumulator(sendStartedMs: 0, expectedUserMsgId: 'u1');
    acc4.pushTextFrame('42["message","broken"]', 's1');
    expect(acc4.structuredKind, ChannelErrorKind.protocolChanged);
  });

  test('Cue 空 sessionUid 任意会话帧不认', () async {
    await expectLater(
      CueSender.sendOnce(
        _rec(AccountChannel.cue, id: 'cue2637'),
        'hi',
        transport: (a, {required prompt, required msgId, required sentAtMs}) async =>
            (sessionUid: '', frames: const <String>[]),
      ),
      throwsA(isA<CueSendException>()
          .having((e) => e.kind, 'kind', ChannelErrorKind.protocolChanged)
          .having((e) => e.outcome, 'outcome', TurnOutcome.submitted)),
    );
  });

  test('审批 id/status 跨子对象不拼凑,通用 id 非审批上下文不认', () {
    final acc = MuseStreamAccumulator();
    acc.pushLine(jsonEncode({
      'event': 'approval.request',
      'payload': {
        'approval': {'approval_id': 'a1'},
        'data': {'status': 'resolved'},
      },
    }));
    // B 对象 resolved 不得终态 A 对象 a1:a1 仍待批,无墓碑。
    expect(acc.pendingApprovalIds, contains('a1'));
    expect(acc.decidedApprovalIds, isNot(contains('a1')));
    final acc2 = MuseStreamAccumulator();
    acc2.pushLine(jsonEncode({
      'event': 'approval.request',
      'payload': {
        'approval': {'approval_id': 'a1', 'status': 'pending'},
        'data': {'approval_id': 'a2', 'status': 'resolved'},
      },
    }));
    expect(acc2.unknownApproval, isTrue);
    expect(acc2.decidedApprovalIds, isEmpty);
    expect(firstMuseApprovalId('{"user":{"id":"u1","status":"pending"}}'), isNull);
    expect(firstMuseApprovalId('{"status":"pending","user":{"id":"u1","status":""}}'), isNull);
    expect(firstMuseApprovalId('{"approvals":[{"id":"a9","status":"pending"}]}'), 'a9');
  });

  test('审批 salvage 有效保留损坏墓碑,墓碑失败留原文静态核', () async {
    SharedPreferences.setMockInitialValues({
      'account_agents.approval_pending.v1': jsonEncode([
        {'id': 'bad2637'},
        {
          'id': 'good2637',
          'accountId': 'acc',
          'toolId': 'read',
          'args': <String, Object?>{},
          'argsHash': 'h',
          'summary': 's',
          'expiryMs': 9999999999999,
        },
      ]),
    });
    final q = ApprovalQueue(prefs: await SharedPreferences.getInstance());
    await q.loadAudit();
    expect(q.outcomeOf('bad2637'), ApprovalOutcome.invalid);
    expect(q.pending.map((r) => r.id), contains('good2637'));
    final src = File('lib/account_agents/orchestrator/orchestrator.dart').readAsStringSync();
    expect(src.contains('if (tombstoneOk && rewritePending)'), isTrue);
    expect(src.contains('if (added) await _persistDecided();\n    }\n    if (!await prefs.remove(key)'), isTrue);
  });

  test('Hark 无序重打包不双计,基线长文最长不冒充', () async {
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
      master: true,
      channels: {AccountChannel.hark},
      loaded: true,
      epoch: 3703,
    ));
    Map<String, Object?> patch(String id, Map<String, Object?> fields) => {
          'type': 'patches',
          'data': [
            {'op': 'message_update', 'id': id, 'fields': fields}
          ],
        };
    var poll = 0;
    Future<(int, String)> t(AccountRecord a,
        {required String method, required String path, Map<String, String> query = const {}, String? body}) async {
      if (path.endsWith('/conversations/main')) return (200, '{"conversationId":"c1"}');
      if (path.endsWith('/messages/send')) return (200, '{}');
      poll++;
      if (poll == 1) {
        return (200, jsonEncode({'frames': [
          {'type': 'snapshot', 'data': {'messages': [
            {'id': 'old', 'role': 'assistant', 'content': 'old', 'isStreaming': false},
          ]}},
        ]}));
      }
      if (poll == 2) {
        return (200, jsonEncode({'frames': [
          {'type': 'patches', 'data': [
            {'op': 'message_update', 'id': 'new1', 'fields': {'delta': 'a', 'isStreaming': true}},
            {'op': 'message_update', 'id': 'new1', 'fields': {'delta': 'b', 'isStreaming': true}},
          ]},
        ]}));
      }
      // 无序重打包:同 delta 拆帧倒序 + 终态全文,不得拼成 abba。
      return (200, jsonEncode({'frames': [
        patch('new1', {'delta': 'b', 'isStreaming': true}),
        patch('new1', {'delta': 'a', 'isStreaming': true}),
        patch('new1', {'content': 'ab', 'isStreaming': false}),
      ]}));
    }

    final text = await HarkSender.sendOnce(_rec(AccountChannel.hark, id: 'hark2637'), 'hi',
        transport: t, pollInterval: const Duration(milliseconds: 1));
    expect(text, 'ab');

    final baseline = '基' * 100;
    var poll2 = 0;
    Future<(int, String)> t2(AccountRecord a,
        {required String method, required String path, Map<String, String> query = const {}, String? body}) async {
      if (path.endsWith('/conversations/main')) return (200, '{"conversationId":"c1"}');
      if (path.endsWith('/messages/send')) return (200, '{}');
      poll2++;
      if (poll2 == 1) {
        return (200, jsonEncode({'frames': [
          {'type': 'snapshot', 'data': {'messages': [
            {'id': 'old', 'role': 'assistant', 'content': baseline, 'isStreaming': false},
          ]}},
        ]}));
      }
      return (200, jsonEncode({'frames': [
        {'type': 'patches', 'data': [
          {'op': 'entry_add', 'id': 'new1', 'value': {'id': 'new1', 'role': 'assistant', 'content': 'real answer', 'isStreaming': false}},
          {'op': 'entry_add', 'id': 'new2', 'value': {'id': 'new2', 'role': 'assistant', 'content': '$baseline suffix', 'isStreaming': false}},
        ]},
      ]}));
    }

    final text2 = await HarkSender.sendOnce(_rec(AccountChannel.hark, id: 'hark2638'), 'hi',
        transport: t2, pollInterval: const Duration(milliseconds: 1));
    expect(text2, 'real answer');
  });

  test('小豆首 END 不丢第二 END,qid 首见冻结', () {
    final acc = XiaodouSseAccumulator();
    acc.pushEvent('SSE_ACK', '{"query_list":[{"question_id":"q1"}],"ack_client_meta":{"conversation_id":"c1"}}');
    acc.pushEvent('SSE_REPLY_END', '{}');
    acc.pushEvent('SSE_ACK', '{"query_list":[{"question_id":"q2"}],"ack_client_meta":{"conversation_id":"c2"}}');
    acc.pushEvent('SSE_REPLY_END', '{"error_code":429,"error_msg":"rate"}');
    expect(acc.questionId, 'q1');
    expect(acc.conversationId, 'c1');
    expect(acc.errorCode, 429);
    final acc2 = XiaodouSseAccumulator();
    acc2.pushEvent('SSE_REPLY_END', '{}');
    acc2.pushEvent('SSE_REPLY_END',
        jsonEncode({'message': {'user_type': 2, 'content': '最终全文'}}));
    expect(acc2.combinedText, '最终全文');
    expect(acc2.finished, isTrue);
  });
}
