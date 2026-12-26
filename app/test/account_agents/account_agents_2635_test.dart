// 2.6.35 负例:门接收/握手与 DOM/login 销毁、Hark 相持久、
// 一分类器 WAF/body/良性/数值、审批 unknown 不清、隔离逐渠道、
// 额度兄占位令牌、原生静态核。
import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/muse_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('一分类器 WAF body 良性数值', () {
    Map<String, dynamic> j(String s) => jsonDecode(s) as Map<String, dynamic>;
    // WAF 挑战页 2xx 非 JSON 判风控,不被 needsAuth 抢走重打。
    expect(
      ChannelFlow.classifyResponse(200, '<title>Just a moment...</title> cf-ray'),
      ChannelErrorKind.riskControl,
    );
    expect(ChannelFlow.classifyNativeError('PRE_RISK_WAF'), ChannelErrorKind.riskControl);
    // denied/expired 不再良性;loading/ack 良性不误停。
    expect(ChannelFlow.structuredErrorKind(j('{"status":"denied"}')), ChannelErrorKind.auth);
    expect(ChannelFlow.structuredErrorKind(j('{"status":"expired"}')), ChannelErrorKind.auth);
    expect(ChannelFlow.structuredErrorKind(j('{"status":"loading"}')), isNull);
    expect(ChannelFlow.structuredErrorKind(j('{"status":"ack"}')), isNull);
    // success 0/false 不假成功;数值/字符串码同判。
    expect(ChannelFlow.structuredErrorKind(j('{"success":0}')), isNotNull);
    expect(ChannelFlow.structuredErrorKind(j('{"success":false}')), isNotNull);
    expect(ChannelFlow.structuredErrorKind(j('{"kind":"429.0"}')), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.structuredErrorKind(j('{"kind":429}')), ChannelErrorKind.rateLimited);
    // wrapper 标量/数组同判。
    expect(ChannelFlow.classifyResponse(200, '["captcha_required"]'), ChannelErrorKind.captcha);
    expect(ChannelFlow.classifyResponse(200, '"429"'), ChannelErrorKind.rateLimited);
  });

  test('审批终空不清 unknown', () {
    final acc = MuseStreamAccumulator();
    acc.pushLine('{"event":"approval.request","payload":{}}');
    expect(acc.hasPendingApproval, isTrue);
    acc.pushLine('{"event":"approval.resolved","payload":{}}');
    expect(acc.hasPendingApproval, isTrue);
    acc.pushLine('{"event":"message_done","payload":{}}');
    expect(acc.hasPendingApproval, isTrue);
  });

  test('发送相位持久兄拒双发未知只隔离本渠道', () async {
    SharedPreferences.setMockInitialValues({});
    await AntiBanPolicy.loadQuarantine();
    final tok = await AntiBanPolicy.beginSendPhase(AccountChannel.hark, 'a2635');
    // 同渠道兄账号相位在飞拒双发。
    await expectLater(
      AntiBanPolicy.beginSendPhase(AccountChannel.hark, 'b2635'),
      throwsA(anything),
    );
    await AntiBanPolicy.advanceSendPhase(tok, 'submitting');
    await expectLater(
      AntiBanPolicy.advanceSendPhase(tok, 'preSubmit'),
      throwsA(anything),
    );
    await AntiBanPolicy.endSendPhase(tok, definite: false);
    expect(AntiBanPolicy.isQuarantined(AccountChannel.hark), isTrue);
    expect(AntiBanPolicy.isQuarantined(AccountChannel.cue), isFalse);
    await AntiBanPolicy.recoverQuarantine(AccountChannel.hark);
    expect(AntiBanPolicy.isQuarantined(AccountChannel.hark), isFalse);
    expect(AntiBanPolicy.isQuarantined(AccountChannel.cue), isFalse);
  });

  test('额度兄占位令牌失败不清先行者', () {
    final t1 = AntiBanPolicy.beginQuotaFetchToken('q2635a', channel: AccountChannel.cue);
    expect(t1, isNotNull);
    expect(AntiBanPolicy.beginQuotaFetchToken('q2635b', channel: AccountChannel.cue), isNull);
    AntiBanPolicy.endQuotaFetchToken('q2635b', 'bogus');
    expect(AntiBanPolicy.beginQuotaFetchToken('q2635b', channel: AccountChannel.cue), isNull);
    AntiBanPolicy.endQuotaFetchToken('q2635a', t1!);
    final t2 = AntiBanPolicy.beginQuotaFetchToken('q2635b', channel: AccountChannel.cue);
    expect(t2, isNotNull);
    AntiBanPolicy.endQuotaFetchToken('q2635b', t2!);
  });

  test('原生门接收握手销毁静态核', () {
    final kt = File(
      'android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt',
    ).readAsStringSync();
    expect(kt, contains('"destroyWebViews"'));
    expect(kt, contains('WS_FRAME_TIMEOUT'));
    expect(kt, contains('cookieHeader(cookie)'));
    expect(kt, contains('gateCheck'));
    // Dart 发送五渠道均接相位持久。
    for (final f in ['hark', 'cue', 'muse', 'xiaodou', 'dom']) {
      final dart = File('lib/account_agents/channels/${f}_sender.dart').readAsStringSync();
      expect(dart, contains('beginSendPhase'), reason: f);
      expect(dart, contains('advanceSendPhase'), reason: f);
      expect(dart, contains('endSendPhase'), reason: f);
    }
    expect(AccountChannelGate.epoch, isA<int>());
  });
}
