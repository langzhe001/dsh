// 2.6.29 负例:原生Dart统一停200body/良性白名单/审批未知停prefs/
// 隔离恢复/渠道锁门epoch/hark序包含/完成标记。
import 'dart:convert';
import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/channels/muse_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord _rec(AccountChannel c, {String id = 'a2629'}) => AccountRecord(
      id: id, channel: c, label: 'x', profileId: 'p-$id', enabled: true,
      authenticated: true, authSource: AuthSource.verified, authCookieExact: true,
      riskAcknowledgedMs: 1, quotaUsedPercent: 10, quotaSource: 'manual',
      quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch, createdMs: 1);

void main() {
  setUp(() { AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: const {AccountChannel.hark, AccountChannel.cue}, loaded: true, epoch: 9000)); });
  TestWidgetsFlutterBinding.ensureInitialized();
  test('良性白名单不误停+漏停字段全停', () {
    Map<String, dynamic> j(String s) => jsonDecode(s) as Map<String, dynamic>;
    for (final s in ['{"status":"ok","code":0}','{"status":"completed","code":1}',
      '{"status":"pending"}','{"error":"none"}','{"status":1}','{"success":true,"status":"running"}']) {
      expect(ChannelFlow.structuredErrorKind(j(s)), isNull, reason: s);
    }
    expect(ChannelFlow.structuredErrorKind(j('{"error":{"code":429}}')), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.structuredErrorKind(j('{"code":0,"error_code":429}')), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.structuredErrorKind(j('{"status_code":710012001}')), isNotNull);
    expect(ChannelFlow.structuredErrorKind(j('{"errors":[{"code":"captcha_required"}]}')), ChannelErrorKind.captcha);
    expect(ChannelFlow.structuredErrorKind(j('{"error":{"message":"rate limited"}}')), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.structuredErrorKind(j('{"type":"rate_limited"}')), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.structuredErrorKind(j('{"success":"false"}')), ChannelErrorKind.protocolChanged);
    expect(ChannelFlow.structuredErrorKind(j('{"data":{"error":{"code":403}}}')), ChannelErrorKind.auth);
    expect(ChannelFlow.classifyNativeError('PRE_XIAODOU_RECENT_123'), ChannelErrorKind.protocolChanged);
  });
  test('hark序包含+完成标记占位/纯标记/陈旧复活', () async {
    expect(mergeHarkPlaceholder('abcXYZ', 'abc'), 'abcXYZ');
    expect(mergeHarkPlaceholder('haha', 'ha'), 'haha');
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
        master: true, channels: {AccountChannel.hark}, loaded: true, epoch: 29));
    var polls = 0;
    Future<(int, String)> t(AccountRecord a, {required String method, required String path,
        Map<String, String> query = const {}, String? body}) async {
      if (path.contains('conversations')) return (200, '{"conversationId":"c1"}');
      if (method == 'POST') return (200, '{"ok":true}');
      polls++;
      if (polls == 1) {
        return (200, jsonEncode({'frames': [jsonEncode({'type':'snapshot','data':{'messages':[]}})]}));
      }
      // 完成标记先到(未知 id),base 后到无标记
      return (200, jsonEncode({'frames': [
        jsonEncode({'type':'patches','data':[{'op':'message_update','id':'r1','fields':{'delta':'hello','isStreaming':false,'role':'assistant'}}]}),
        jsonEncode({'type':'patches','data':[{'op':'entry_add','id':'r1','value':{'id':'r1','role':'assistant','content':''}}]}),
      ]}));
    }
    final text = await HarkSender.sendOnce(_rec(AccountChannel.hark), 'hi',
        transport: t, pollInterval: const Duration(milliseconds: 1));
    expect(text, 'hello');
  });
  test('审批未知形状不假成功', () {
    expect(museApprovalJsonMalformed('{"approvals":[{"status":"pending"}]}'), isTrue);
    expect(museApprovalJsonMalformed('{"pending_approvals":1}'), isTrue);
    expect(museApprovalJsonMalformed('{"approvals":[]}'), isFalse);
    expect(museApprovalJsonMalformed('{}'), isFalse);
  });
  test('隔离恢复出口+门epoch复查', () async {
    SharedPreferences.setMockInitialValues({});
    await AntiBanPolicy.loadQuarantine();
    final tok = await AntiBanPolicy.quarantineChannelToken(AccountChannel.cue);
    expect(AntiBanPolicy.isQuarantined(AccountChannel.cue), isTrue);
    AntiBanPolicy.deactivateQuarantineToken(tok); // 在飞结束成孤儿后人工恢复
    await AntiBanPolicy.recoverQuarantine(AccountChannel.cue);
    expect(AntiBanPolicy.isQuarantined(AccountChannel.cue), isFalse);
    expect(tok, isNotEmpty);
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
        master: true, channels: {AccountChannel.cue}, loaded: true, epoch: 29));
    expect(() => AccountChannelGate.requireEpoch(AccountChannel.cue, 28), throwsA(anything));
    AccountChannelGate.requireEpoch(AccountChannel.cue, 29);
  });
}
