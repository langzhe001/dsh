// 2.6.36 负例:守卫构造器/销毁 stillAllowed/隔离保活跃/
// Cue 深度 sid/分类对等/DOM shown 基线(原生静态核)。
import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('分类对等 type 数值 wrapper message success 形态', () {
    Map<String, dynamic> j(String s) => jsonDecode(s) as Map<String, dynamic>;
    expect(ChannelFlow.structuredErrorKind(j('{"type":429}')), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.structuredErrorKind(j('{"type":"429"}')), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.structuredErrorKind(j('{"error_kind":401}')), ChannelErrorKind.auth);
    expect(ChannelFlow.structuredErrorKind(j('{"data":{"message":"captcha"},"code":403}')),
        ChannelErrorKind.captcha);
    expect(ChannelFlow.structuredErrorKind(j('{"data":{"message":"captcha"},"code":200}')), isNull);
    expect(ChannelFlow.structuredErrorKind(j('{"success":"200"}')), isNull);
    expect(ChannelFlow.structuredErrorKind(j('{"success":[true]}')), isNull);
    expect(ChannelFlow.structuredErrorKind(j('{"success":[]}')), isNotNull);
    expect(ChannelFlow.structuredErrorKind(j('{"success":{}}')), isNotNull);
    expect(ChannelFlow.structuredErrorKind(j('{"success":{"code":429}}')),
        ChannelErrorKind.rateLimited);
    expect(ChannelFlow.structuredErrorKind(j('{"error":false}')), isNull);
    expect(ChannelFlow.structuredErrorKind(j('{"errors":[]}')), isNull);
    expect(ChannelFlow.structuredErrorKind(j('{"error":"loading"}')), isNull);
    expect(ChannelFlow.structuredErrorKind(j('{"fault":{"error_msg":"captcha"}}')),
        ChannelErrorKind.captcha);
    expect(ChannelFlow.classifyResponse(200, 'challenge_platform cf_ray'),
        ChannelErrorKind.riskControl);
  });

  test('Cue notify 深度帽与 sid 污染', () {
    final acc = CueStreamAccumulator(sendStartedMs: 0, expectedUserMsgId: 'u1');
    Map<String, dynamic> nest(int n) => n == 0
        ? {'type': 'chat', 'sender': 'assistant', 'id': 'm1', 'content': 'hi'}
        : {
            'type': 'eventsNotifyEventsAfter',
            'events': [
              {'event': nest(n - 1)}
            ]
          };
    acc.pushFrame({'type': 'event', 'sessionId': 's1', 'event': nest(30)}, 's1');
    expect(acc.structuredKind, ChannelErrorKind.protocolChanged);
    expect(acc.combinedText, isEmpty);
    // 他会话 inner 结构错误不污染本会话分类。
    final acc2 = CueStreamAccumulator(sendStartedMs: 0, expectedUserMsgId: 'u1');
    acc2.pushFrame({
      'type': 'event',
      'sessionId': 's1',
      'event': {
        'type': 'eventsNotifyEventsAfter',
        'events': [
          {
            'sessionId': 'other',
            'event': {'type': 'agent_error', 'code': 429, 'message': 'captcha'}
          }
        ]
      }
    }, 's1');
    expect(acc2.structuredKind, isNull);
    expect(acc2.errorMsg, isNull);
  });

  test('同 epoch 关门销毁 scope 静态核', () {
    final src = File('lib/account_agents/webview/account_profiles.dart').readAsStringSync();
    expect(src.contains('sc.gateEpoch != newEpoch || !stillAllowed'), isTrue);
    expect(AccountChannelGate.allows(AccountChannel.hark), isFalse);
    expect(AccountProfileStoreBridge.hasScope('login', 'none'), isFalse);
  });

  test('隔离人工恢复保活跃', () async {
    SharedPreferences.setMockInitialValues({});
    await AntiBanPolicy.loadQuarantine();
    final tok = await AntiBanPolicy.quarantineChannelToken(AccountChannel.cue);
    await AntiBanPolicy.recoverQuarantine(AccountChannel.cue);
    expect(AntiBanPolicy.isQuarantined(AccountChannel.cue), isTrue);
    expect(AntiBanPolicy.activeQuarantineTokenCount(AccountChannel.cue), 1);
    AntiBanPolicy.deactivateQuarantineToken(tok);
    await AntiBanPolicy.recoverQuarantine(AccountChannel.cue);
    expect(AntiBanPolicy.isQuarantined(AccountChannel.cue), isFalse);
  });

  test('原生守卫/DOM/OAuth 静态核', () {
    final kt = File(
            'android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt')
        .readAsStringSync();
    expect(kt.contains('O.create(null)'), isTrue);
    expect(kt.contains('NW.prototype=OW.prototype;'), isFalse);
    expect(kt.contains('WebTransport'), isTrue);
    expect(kt.contains('fetchLater'), isTrue);
    expect(kt.contains("LOGINMODE?'follow':'error'"), isTrue); // 登录面跟随重定向,DOM 面 error
    expect(kt.contains('accounts.google.com'), isTrue);
    expect(kt.contains('POST_DOM_TRUNCATED'), isTrue);
    // Dart/Kotlin IdP 集一致。
    for (final h in ['accounts.google.com', 'login.microsoftonline.com', 'appleid.apple.com']) {
      expect(channelDescriptors[AccountChannel.hark]!.authHosts.contains(h), isTrue);
      expect(kt.contains(h), isTrue);
    }
  });
}
