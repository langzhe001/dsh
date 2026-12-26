// 2.6.30 负例:一分类器body优先递归/良性完整/muse auth停/
// 审批墓碑机/隔离逐令牌/门epoch步/hark帧/cue小豆/额度手动。
import 'dart:convert';
import 'dart:io';
import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/muse_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  test('分类器body优先递归+良性完整', () {
    Map<String, dynamic> j(String s) => jsonDecode(s) as Map<String, dynamic>;
    expect(ChannelFlow.structuredErrorKind(j('{"result":{"payload":{"error":{"code":"captcha_required"}}}}')), ChannelErrorKind.captcha);
    expect(ChannelFlow.structuredErrorKind(j('{"response":{"data":[{"error_code":429}]}}')), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.classifyResponse(403, '{"error":{"code":"account_disabled"}}'), ChannelErrorKind.banned);
    expect(ChannelFlow.structuredErrorKind(j('{"status":"in-progress","code":202}')), isNull);
    expect(ChannelFlow.structuredErrorKind(j('{"status":"waiting_for_approval"}')), isNull);
    expect(ChannelFlow.classifyResponse(200, '{"text":"captcha banned"}'), ChannelErrorKind.unknown);
  });
  test('审批墓碑乱序重放+unknown不清', () {
    final acc = MuseStreamAccumulator();
    acc.pushLine('{"event":"approval.resolved","payload":{"approval_id":"a1"}}');
    acc.pushLine('{"event":"approval.request","payload":{"approval_id":"a1"}}');
    expect(acc.hasPendingApproval, isFalse);
    acc.pushLine('{"event":"approval.request","payload":{}}');
    expect(acc.hasPendingApproval, isTrue);
    acc.pushLine('{"event":"approval.resolved","payload":{}}');
    expect(acc.hasPendingApproval, isTrue); // 2.6.35:无 id 终态不清 unknown 审批
  });
  test('隔离人工恢复保活跃只清非活跃', () async {
    SharedPreferences.setMockInitialValues({});
    await AntiBanPolicy.loadQuarantine();
    final tok = await AntiBanPolicy.quarantineChannelToken(AccountChannel.hark);
    await AntiBanPolicy.recoverQuarantine(AccountChannel.hark);
    expect(AntiBanPolicy.isQuarantined(AccountChannel.hark), isTrue); // 2.6.36:活跃在飞令牌人工恢复保留
    AntiBanPolicy.deactivateQuarantineToken(tok);
    await AntiBanPolicy.recoverQuarantine(AccountChannel.hark);
    expect(AntiBanPolicy.isQuarantined(AccountChannel.hark), isFalse); // 非活跃后人工恢复清本渠道
  });
  test('审批墓碑持久同意关不重放', () async {
    SharedPreferences.setMockInitialValues({});
    final q = ApprovalQueue();
    await q.loadAudit();
    final r = ApprovalRequest(id: 'ap2630', accountId: 'a', toolId: 'note', args: const {}, summary: 's', expiryMs: 9999999999999);
    expect(await q.enqueue(r), isTrue);
    expect(await q.decide('ap2630', accountId: 'a', toolId: 'note', argsHash: r.argsHash, nowMs: 1, approved: false), ApprovalOutcome.rejected);
    expect(await q.enqueue(r), isFalse);
    final prefs = await SharedPreferences.getInstance();
    expect(prefs.getString('account_agents.approval_decided.v1'), contains('ap2630'));
  });
  test('原生门步/帧DOM/cue小豆静态核', () {
    final kt = File('android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt').readAsStringSync();
    expect(kt, contains('requireGate'));
    expect(kt, contains('PRE_GATE_CLOSED'));
    expect(kt, contains('PRE_CUE_JOIN_UNCONFIRMED'));
    expect(kt, contains('元组同会话'));
    expect(kt, contains('contentDocument'));
    expect(kt, isNot(contains('if (it != "MUSE_NEEDS_AUTH")')));
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(master: true, channels: {AccountChannel.hark}, loaded: true, epoch: 30));
    expect(() => AccountChannelGate.requireEpoch(AccountChannel.hark, 29), throwsA(anything));
  });
}
