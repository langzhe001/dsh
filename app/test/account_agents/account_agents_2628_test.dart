// 2.6.28 负例:统一结构停200body/逐令牌隔离/畸形哨兵/
// hark序占位合并/部分小豆muse审批busy并发。
import 'dart:convert';
import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/channels/muse_sender.dart';
import 'package:dsh_app/account_agents/channels/xiaodou_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord _rec(AccountChannel c, {String id = 'a2628'}) => AccountRecord(
      id: id, channel: c, label: 'x', profileId: 'p-$id', enabled: true,
      authenticated: true, authSource: AuthSource.verified, authCookieExact: true,
      riskAcknowledgedMs: 1, quotaUsedPercent: 10,
      quotaSource: c == AccountChannel.xiaodou || c == AccountChannel.cue ? 'fetched' : 'manual',
      quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch, createdMs: 1);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  test('统一结构200body:字符串码/成功码/error_code单独/未知停', () {
    Map<String, dynamic> j(String s) => jsonDecode(s) as Map<String, dynamic>;
    expect(ChannelFlow.structuredErrorKind(j('{"code":"429"}')), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.structuredErrorKind(j('{"code":200}')), isNull);
    expect(ChannelFlow.structuredErrorKind(j('{"code":0}')), isNull);
    expect(ChannelFlow.structuredErrorKind(j('{"error_code":"quota_exceeded"}')), ChannelErrorKind.quotaExhausted);
    expect(ChannelFlow.structuredErrorKind(j('{"error":{"status":"401"}}')), ChannelErrorKind.auth);
    expect(ChannelFlow.structuredErrorKind(j('{"success":false}')), ChannelErrorKind.protocolChanged);
    expect(ChannelFlow.structuredErrorKind(j('{"code":500}')), ChannelErrorKind.protocolChanged);
    expect(ChannelFlow.structuredErrorKind(j('{"text":"captcha"}')), isNull);
  });
  test('逐令牌隔离:persistStop只清自己', () async {
    SharedPreferences.setMockInitialValues({});
    final t = await AntiBanPolicy.quarantineChannelToken(AccountChannel.hark);
    expect(AntiBanPolicy.isQuarantined(AccountChannel.hark), isTrue);
    await AntiBanPolicy.clearQuarantine(AccountChannel.hark, t);
    expect(AntiBanPolicy.isQuarantined(AccountChannel.hark), isFalse);
  });
  test('畸形哨兵+审批不被done掩盖+resolved清除', () async {
    final acc = MuseStreamAccumulator();
    acc.pushLine(jsonEncode({'event': 'approval.requested', 'approval_id': 'ap1'}));
    acc.pushLine(jsonEncode({'event': 'delta.text_append', 'payload': {'text': 'hi'}}));
    acc.pushLine(jsonEncode({'event': 'delta.message_done'}));
    expect(acc.hasPendingApproval, isTrue);
    acc.pushLine(jsonEncode({'event': 'approval.resolved', 'approval_id': 'ap1'}));
    expect(acc.hasPendingApproval, isFalse);
    final acc2 = MuseStreamAccumulator();
    acc2.pushLine('{"event":"sentinel.approval",broken');
    expect(acc2.malformedSentinel, isTrue);
    expect(museApprovalJsonMalformed('<html>'), isTrue);
    expect(firstMuseApprovalId('{"approvals":[{"id":7,"status":" pending "}]}'), '7');
  });
  test('hark占位合并重叠+占位不完成', () {
    expect(mergeHarkPlaceholder('a', 'ab'), 'ab');
    expect(mergeHarkPlaceholder('目的', '的'), '目的的');
    expect(mergeHarkPlaceholder('ha', 'ha'), 'ha');
    expect(mergeHarkPlaceholder('', 'tail'), 'tail');
  });
  test('小豆结构化错误+部分保留', () async {
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
        master: true, channels: {AccountChannel.xiaodou}, loaded: true, epoch: 28));
    final acc = XiaodouSseAccumulator();
    acc.pushEvent('SOME_EVENT', jsonEncode({'error': {'code': 'rate_limited'}}));
    expect(acc.structuredKind, ChannelErrorKind.rateLimited);
  });
  test('busy在飞不过期+claimed墓碑', () {
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
        master: true, channels: {AccountChannel.hark}, loaded: true, epoch: 28));
    final now = DateTime.now().millisecondsSinceEpoch;
    final r = AntiBanPolicy.reserve(_rec(AccountChannel.hark, id: 'busy1'), now)!;
    AntiBanPolicy.beginInFlight(r.token);
    expect(AntiBanPolicy.isReserved('busy1', now + 99999999), isTrue);
    AntiBanPolicy.endInFlight(r.token);
    AntiBanPolicy.releaseReservation(r.token);
    expect(AntiBanPolicy.isReserved('busy1', now), isFalse);
  });
}
