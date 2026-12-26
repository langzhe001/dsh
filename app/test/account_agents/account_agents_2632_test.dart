// 2.6.32 负例:小G活阻断12项。
import 'dart:io';
import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/channels/dom_sender.dart';
import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart' show MemberKind;
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  test('相auth未知:POST_NEEDS_AUTH已提交不回退', () {
    expect(mapDomNativeError('POST_DOM_NEEDS_AUTH', 'x').outcome, TurnOutcome.submitted);
    expect(mapDomNativeError('DOM_NEEDS_AUTH', 'x').outcome, TurnOutcome.notSubmitted);
    expect(mapDomNativeError('WEIRD_CODE', 'x').outcome, TurnOutcome.unknown);
  });
  test('一分类器:WAF/unauthenticated统一', () {
    expect(ChannelFlow.classify(403, 'Just a moment'), ChannelErrorKind.riskControl);
    expect(ChannelFlow.classify(null, 'unauthenticated'), ChannelErrorKind.auth);
    expect(ChannelFlow.classifyResponse(302, 'captcha required'), ChannelErrorKind.captcha);
  });
  test('cue终态吸收', () {
    final acc = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 0);
    acc.pushFrame({'type':'event','sessionId':'s1','event':{'type':'chat','id':'u1','sender':'user'}}, 's1');
    acc.pushFrame({'type': 'agent_error', 'sessionId':'s1','message': 'boom'}, 's1');
    acc.pushFrame({'type': 'event', 'event': {'type': 'statusUpdate', 'agentStatus': 'running'}}, 's1');
    expect(acc.settled, isTrue);
    expect(acc.errorMsg, 'boom');
  });
  test('dispatch重复拒绝', () async {
    MemberExecutorRegistry.register(MemberExecutor(id: 'dup1', kind: MemberKind.externalApi,
        send: (p, {reservation}) async { await Future<void>.delayed(const Duration(milliseconds: 50)); return 'ok'; }));
    final f = MemberExecutorRegistry.dispatch('dup1', MemberKind.externalApi, 'x');
    expect(() => MemberExecutorRegistry.dispatch('dup1', MemberKind.externalApi, 'x'), throwsStateError);
    expect(await f, 'ok');
    MemberExecutorRegistry.unregister('dup1', MemberKind.externalApi);
  });
  test('审批同源', () async {
    SharedPreferences.setMockInitialValues({});
    final q = ApprovalQueue(prefs: await SharedPreferences.getInstance());
    final r = ApprovalRequest(id: 'a1', accountId: 'acc', toolId: 'read', args: const {}, summary: 's',
        expiryMs: 9999999999999, source: 'host1/session1');
    expect(await q.enqueue(r), isTrue);
    expect(await q.decide('a1', accountId: 'acc', toolId: 'read', argsHash: r.argsHash,
        nowMs: 1, approved: true, source: 'host2/session9'), ApprovalOutcome.invalid);
    expect(await q.decide('a1', accountId: 'acc', toolId: 'read', argsHash: r.argsHash,
        nowMs: 1, approved: true, source: 'host1/session1'), ApprovalOutcome.approved);
  });
  test('原生WS帧DOM iframe静态核', () {
    final kt = File('android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt').readAsStringSync();
    expect(kt, contains('gateCheck()'));
    expect(kt, contains('cd.location.origin===location.origin'));
    expect(kt, contains('setAcceptThirdPartyCookies(wv, false)'));
    expect(kt, contains('POST_GATE_CLOSED'));
  });
}
