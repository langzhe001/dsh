// 2.6.39 复审前半负例:销毁墓碑结算/分类词弱WAF预算/cue逐历史/
// 审批salvage同形。
import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/channels/dom_sender.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord _rec(AccountChannel c, {String id = 'a2639b'}) => AccountRecord(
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
      quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
      createdMs: 1,
    );

void main() {
  setUp(() { AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: const {AccountChannel.hark, AccountChannel.cue, AccountChannel.grok}, loaded: true, epoch: 9000)); });
  test('分类裸键/裸值 captcha need_verify waf quota 停,假值/solved/额度键良性', () {
    expect(ChannelFlow.classifyResponse(200, '{"captcha":true}'),
        ChannelErrorKind.captcha);
    expect(ChannelFlow.classifyResponse(200, '{"need_verify":true}'),
        ChannelErrorKind.captcha);
    expect(ChannelFlow.classifyResponse(200, '{"waf":true}'),
        ChannelErrorKind.riskControl);
    expect(ChannelFlow.classifyResponse(200, '{"quota":true}'),
        ChannelErrorKind.quotaExhausted);
    expect(ChannelFlow.classifyResponse(200, '{"x":"need_verify"}'),
        ChannelErrorKind.captcha);
    expect(ChannelFlow.classifyResponse(200, '{"x":"quota"}'),
        ChannelErrorKind.quotaExhausted);
    for (final body in [
      '{"captcha":false}',
      '{"captcha":"off"}',
      '{"need_verify":0}',
      '{"captcha_solved":true}',
      '{"quota_remaining":40}',
      '{"quota_remaining_amount":"40"}',
      '{"success":{"message":false}}',
      '{"text":"captcha"}',
    ]) {
      expect(ChannelFlow.classifyResponse(200, body),
          ChannelErrorKind.unknown, reason: body);
    }
  });

  test('分类弱WAF非JSON停风控+大JSON预算不假停', () {
    for (final body in [
      'request blocked',
      'blocked by firewall',
      'security check',
      'cloudflare challenge',
      'waf',
    ]) {
      expect(ChannelFlow.classifyResponse(200, body),
          ChannelErrorKind.riskControl, reason: body);
    }
    final big = {
      'data': [for (var i = 0; i < 5000; i++) {'id': i, 'name': 'item$i'}]
    };
    expect(ChannelFlow.classifyResponse(200, jsonEncode(big)),
        ChannelErrorKind.unknown);
  });

  test('DOM弱WAF/JSON裸验证码额度不当成功', () async {
    final acc = _rec(AccountChannel.grok);
    await expectLater(
      DomSender.sendOnce(acc, 'hi',
          transport: (a, {required prompt}) async => 'Request blocked by WAF'),
      throwsA(isA<DomSendException>()
          .having((e) => e.kind, 'kind', ChannelErrorKind.riskControl)),
    );
    await expectLater(
      DomSender.sendOnce(acc, 'hi',
          transport: (a, {required prompt}) async => '{"captcha":true}'),
      throwsA(isA<DomSendException>()
          .having((e) => e.kind, 'kind', ChannelErrorKind.captcha)),
    );
    await expectLater(
      DomSender.sendOnce(acc, 'hi',
          transport: (a, {required prompt}) async => '{"quota":true}'),
      throwsA(isA<DomSendException>()
          .having((e) => e.kind, 'kind', ChannelErrorKind.quotaExhausted)),
    );
  });

  test('hark POST 2xx裸验证码停不进轮询', () async {
    var polls = 0;
    Future<(int, String)> t(AccountRecord a,
        {required String method,
        required String path,
        Map<String, String> query = const {},
        String? body}) async {
      if (path.endsWith('/conversations/main')) {
        return (200, '{"conversationId":"c1"}');
      }
      if (path.endsWith('/messages/send')) return (200, '{"captcha":true}');
      polls++;
      return (200, '{"frames":[{"type":"snapshot","data":{"messages":[]}}]}');
    }

    await expectLater(
      HarkSender.sendOnce(_rec(AccountChannel.hark), 'hi',
          transport: t, pollInterval: const Duration(milliseconds: 1)),
      throwsA(isA<HarkSendException>()
          .having((e) => e.kind, 'kind', ChannelErrorKind.captcha)
          .having((e) => e.outcome, 'outcome', TurnOutcome.unknown)),
    );
    expect(polls, 1); // 仅基线轮询,POST 后不续轮
  });

  test('cue preAck 201 delta不截成功+历史标记不占位不冒充', () {
    final acc = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 10000);
    Map<String, Object?> ev(Map<String, Object?> e) =>
        {'type': 'event', 'sessionId': 's1', 'event': e};
    // 历史 delta/终态先到不入本轮。
    acc.pushFrame(ev({
      'type': 'chatDelta', 'id': 'h1', 'sender': 'assistant',
      'timestamp': 10001, 'targetEventId': 'a1', 'isHistory': 'true',
      'delta': {'content': '旧'}
    }), 's1');
    for (var i = 0; i < 201; i++) {
      acc.pushFrame(ev({
        'type': 'chatDelta', 'id': 'd$i', 'sender': 'assistant',
        'timestamp': 10002 + i, 'targetEventId': 'a1',
        'delta': {'content': 'x'}
      }), 's1');
    }
    acc.pushFrame(ev({'type': 'chat', 'id': 'u1', 'sender': 'user', 'timestamp': 10300}), 's1');
    expect(acc.combinedText.length, 201);
    expect(acc.structuredKind, isNull);
    // notify item 层历史标记过滤。
    final acc2 = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 10000);
    acc2.pushFrame(ev({'type': 'chat', 'id': 'u1', 'sender': 'user', 'timestamp': 10001}), 's1');
    acc2.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {
        'type': 'eventsNotifyEventsAfter',
        'events': [
          {
            'sessionId': 's1',
            'isHistory': true,
            'event': {
              'type': 'chatDelta', 'id': 'h2', 'sender': 'assistant',
              'timestamp': 10002, 'targetEventId': 'a1',
              'delta': {'content': '历史'}
            }
          }
        ]
      }
    }, 's1');
    expect(acc2.combinedText, isEmpty);
  });

  test('cue 结构验证码帧 ack永不到 finish不丢停', () {
    final acc = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 10000);
    acc.pushFrame({'type': 'captcha', 'sessionId': 's1', 'captcha': true}, 's1');
    acc.finish();
    expect(acc.structuredKind, ChannelErrorKind.captcha);
  });

  test('审批 never-auto同形别名+salvage剥自动标志+同意损坏形态', () async {
    for (final tool in [
      'pаyment', // 西里尔 а
      '𝐩𝐚𝐲𝐦𝐞𝐧𝐭',
      'ⓟⓐⓨⓜⓔⓝⓣ',
      'páyment',
      'p4yment',
      'pay\u00adment',
    ]) {
      expect(ApprovalRequest.isNeverAutoToolId(tool), isTrue, reason: tool);
      expect(() => ApprovalQueue.registerAutoApproveTool(tool),
          throwsStateError, reason: tool);
    }
    SharedPreferences.setMockInitialValues({
      'account_agents.approval_audit.opt_in': 'yes',
      'account_agents.approval_corrupt_blocked.v1': 'yes',
      'account_agents.approval_pending.v1': jsonEncode([
        {
          'id': 'homoglyph2639b',
          'accountId': 'acc',
          'toolId': 'pаyment',
          'args': <String, Object?>{},
          'argsHash': 'h',
          'summary': 's',
          'expiryMs': 9999999999999,
          'autoApproveAllowed': true,
        },
      ]),
    });
    final q = ApprovalQueue(prefs: await SharedPreferences.getInstance());
    await q.loadAudit();
    final restored =
        q.pending.where((r) => r.id == 'homoglyph2639b').firstOrNull;
    expect(restored, isNotNull);
    expect(restored!.neverAutoApprove, isTrue);
    expect(restored.autoApproveAllowed, isFalse);
    expect(
        await q.tryAutoApprove('homoglyph2639b',
            nowMs: DateTime.now().millisecondsSinceEpoch),
        ApprovalOutcome.invalid);
  });

  test('原生静态核:销毁条件墓碑/过期不假真/登记拒并发', () {
    final kt = File(
            'android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt')
        .readAsStringSync();
    expect(kt, contains('markDestroyedBase'));
    expect(kt, contains('markDomDestroyedBase'));
    expect(kt, contains('markLoginDestroyedBase'));
    expect(kt, contains('WEBVIEW_DESTROY_PENDING'));
    expect(kt, isNot(contains('DESTROY_GRACE_MS')));
    final dart = File('lib/account_agents/webview/account_profiles.dart')
        .readAsStringSync();
    expect(dart, contains('settlePendingDestroys'));
    expect(dart, contains('POST_DOM_DESTROY_UNCONFIRMED'));
  });
}
