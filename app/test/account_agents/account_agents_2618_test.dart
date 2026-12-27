// 2.6.18:DOM 渠道(custom/instinct/grok)发送/Dot 手动/额度抓取解析。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/dom_sender.dart';
import 'package:dsh_app/account_agents/channels/quota_fetch.dart';
import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart' show MemberKind;
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord _rec(
  AccountChannel channel, {
  AuthSource source = AuthSource.verified,
  String id = 'acct-dom',
}) => AccountRecord(
  id: id,
  channel: channel,
  label: 'd',
  profileId: 'profile-$id',
  customSiteOrigin: channel == AccountChannel.custom ? 'https://example.com' : null,
  enabled: true,
  authenticated: true,
  authSource: source,
  authCookieExact: true,
  riskAcknowledgedMs: 1,
  quotaUsedPercent: 10,
  quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
  createdMs: 1,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('DOM 适配器:custom/instinct/grok 有,dot/gemini/协议渠道无', () {
    expect(domAdapterFor(AccountChannel.custom), isNotNull);
    expect(domAdapterFor(AccountChannel.instinct), isNotNull);
    expect(domAdapterFor(AccountChannel.grok), isNotNull);
    expect(domAdapterFor(AccountChannel.dot), isNull);
    expect(domAdapterFor(AccountChannel.gemini), isNull);
    expect(domAdapterFor(AccountChannel.muse), isNull);
  });

  test('Dot 手动:steps manualBrowse 无 domFallback,sendOnce 拒绝', () async {
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.dot}, loaded: true),
    );
    expect(ChannelFlow.steps(AccountChannel.dot), contains(ChannelFlowStep.manualBrowse));
    expect(ChannelFlow.steps(AccountChannel.dot), isNot(contains(ChannelFlowStep.domFallback)));
    await expectLater(
      DomSender.sendOnce(_rec(AccountChannel.dot), 'hi', transport: (a, {required prompt}) async => 'x'),
      throwsA(isA<DomSendException>().having((e) => e.outcome, 'outcome', TurnOutcome.notSubmitted)),
    );
  });

  test('DOM steps:登录->捕获->DOM,fallback 仅未提交', () {
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(
        master: true,
        channels: {AccountChannel.grok},
        loaded: true,
      ),
    );
    expect(ChannelFlow.steps(AccountChannel.grok), [
      ChannelFlowStep.loginInProfile,
      ChannelFlowStep.captureCookie,
      ChannelFlowStep.domFallback,
      ChannelFlowStep.done,
    ]);
    final a = _rec(AccountChannel.grok);
    final now = DateTime.now().millisecondsSinceEpoch;
    expect(
      ChannelFlow.fallbackStep(AccountChannel.grok, TurnOutcome.notSubmitted, account: a, nowMs: now),
      ChannelFlowStep.domFallback,
    );
    expect(ChannelFlow.fallbackStep(AccountChannel.grok, TurnOutcome.unknown, account: a, nowMs: now), isNull);
    expect(ChannelFlow.fallbackStep(AccountChannel.grok, TurnOutcome.submitted, account: a, nowMs: now), isNull);
  });

  test('原生错误码三态映射', () {
    expect(mapDomNativeError('PRE_DOM_NO_COMPOSER', 'x').outcome, TurnOutcome.notSubmitted);
    expect(mapDomNativeError('POST_DOM_TIMEOUT', 'x').outcome, TurnOutcome.submitted);
    expect(mapDomNativeError('DOM_NEEDS_AUTH', 'x').kind, ChannelErrorKind.auth);
    expect(mapDomNativeError('PRE_RISK_CAPTCHA', 'x').kind, ChannelErrorKind.captcha);
    expect(mapDomNativeError('WEIRD', 'x').outcome, TurnOutcome.unknown);
  });

  test('DOM sendOnce 正常/空回复 submitted 不重发', () async {
    // sendOnce 直调同查门:先开 instinct 渠道门。
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.instinct}, loaded: true),
    );
    final ok = await DomSender.sendOnce(
      _rec(AccountChannel.instinct),
      'hi',
      transport: (a, {required prompt}) async => ' 回复 ',
    );
    expect(ok, '回复');
    await expectLater(
      DomSender.sendOnce(_rec(AccountChannel.instinct), 'hi', transport: (a, {required prompt}) async => '  '),
      throwsA(isA<DomSendException>().having((e) => e.outcome, 'outcome', TurnOutcome.submitted)),
    );
  });

  test('注册只认 verified:自证/dot 不注册', () {
    registerDomExecutors(AccountStore(), [
      _rec(AccountChannel.grok, id: 'g1'),
      _rec(AccountChannel.grok, source: AuthSource.userAttested, id: 'g2'),
      _rec(AccountChannel.dot, id: 'd1'),
      _rec(AccountChannel.custom, id: 'c1'),
    ]);
    expect(MemberExecutorRegistry.isReady('g1', MemberKind.accountChannel), isTrue);
    expect(MemberExecutorRegistry.isReady('g2', MemberKind.accountChannel), isFalse);
    expect(MemberExecutorRegistry.isReady('d1', MemberKind.accountChannel), isFalse);
    expect(MemberExecutorRegistry.isReady('c1', MemberKind.accountChannel), isTrue);
  });

  test('Cue 额度解析:每日积分/免费耗尽/无百分比不冒充', () {
    expect(
      QuotaFetch.parseCueUsedPercent({
        'credits': {'maxRefreshCredits': 100, 'refreshCredits': 25},
      }),
      75,
    );
    expect(
      QuotaFetch.parseCueUsedPercent({
        'freeQuota': {'leftQuota': 0},
      }),
      100,
    );
    expect(
      QuotaFetch.parseCueUsedPercent({
        'freeQuota': {'leftQuota': 50},
      }),
      85, // 2.6.34 freeQuota left>0 保守可用档,不再恒未知
    );
  });

  test('小豆额度解析:合计已用/耗尽100/主项百分比', () {
    expect(
      QuotaFetch.parseXiaodouUsedPercent({
        'data': {
          'quota_remaining_amount': '40',
          'quota_blance_usage': [
            {'title': '套餐', 'category': 1, 'total_amount': '100', 'used_amount': '60', 'used_percent': 60},
          ],
        },
      }),
      60,
    );
    expect(
      QuotaFetch.parseXiaodouUsedPercent({
        'data': {
          'quota_remaining_amount': '0',
          'window_limit_section': {'usage_exhausted': true},
        },
      }),
      100,
    );
    expect(QuotaFetch.parseUsedPercent(AccountChannel.hark, jsonEncode({'data': {}})), isNull);
  });

  test('额度 sync:自证拒绝/解析落盘/限频', () async {
    SharedPreferences.setMockInitialValues({});
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.cue}, loaded: true),
    );
    final store = AccountStore();
    final a = _rec(AccountChannel.cue, id: 'cue-q');
    await store.seedForTest(a);
    await expectLater(
      QuotaFetch.syncQuota(
        store,
        _rec(AccountChannel.cue, source: AuthSource.userAttested, id: 'cue-q'),
        transport: (x) async => '{}',
      ),
      throwsStateError,
    );
    final used = await QuotaFetch.syncQuota(
      store,
      a,
      nowMs: 1000000,
      transport: (x) async => jsonEncode({
        'credits': {'maxRefreshCredits': 200, 'refreshCredits': 50},
      }),
    );
    expect(used, 75);
    expect((await store.list()).single.quotaUsedPercent, 75);
    // 60s 内限频:不抓取,返回缓存。
    final again = await QuotaFetch.syncQuota(
      store,
      (await store.list()).single,
      nowMs: 1000000 + 1000,
      transport: (x) async => throw StateError('should not fetch'),
    );
    expect(again, 75);
  });
}
