// 2.6.34 负例:Hark/Cue/小豆终态与去重、额度 dispatch、门 epoch、
// custom capture、WAF 一分类器、审批隔离、DOM iframe Dart 侧。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/cue_sender.dart';
import 'package:dsh_app/account_agents/channels/dom_sender.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/channels/quota_fetch.dart';
import 'package:dsh_app/account_agents/channels/xiaodou_sender.dart';
import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart' show MemberKind, RegistryMember;
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:dsh_app/account_agents/vault/account_vault.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart';
import 'package:dsh_app/secrets/secure_storage.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

class _FakeSecureStorage extends AppSecureStorage {
  final map = <String, String>{};
  @override
  Future<String?> read({required String key}) async => map[key];
  @override
  Future<void> write({required String key, required String? value}) async =>
      value == null ? map.remove(key) : map[key] = value;
  @override
  Future<void> delete({required String key}) async => map.remove(key);
}

AccountRecord _rec(
  AccountChannel c, {
  String id = 'a2634',
  int? quota = 10,
  String? quotaSource,
  String? customSiteOrigin,
  bool enabled = true,
}) => AccountRecord(
  id: id,
  channel: c,
  label: 'x',
  profileId: 'p-$id',
  customSiteOrigin: customSiteOrigin,
  enabled: enabled,
  authenticated: true,
  authSource: AuthSource.verified,
  authCookieExact: true,
  riskAcknowledgedMs: 1,
  quotaUsedPercent: quota,
  quotaSource: quotaSource ?? (quota == null ? null : (c == AccountChannel.cue || c == AccountChannel.xiaodou ? 'fetched' : 'manual')),
  quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
  createdMs: 1,
);

void _gate(Set<AccountChannel> channels, int epoch) {
  AccountChannelGate.rememberForTest(
    AccountChannelSwitches(master: true, channels: channels, loaded: true, epoch: epoch),
  );
}

/// Hark transport:基线 snapshot 后按 polls 逐轮回帧表(末轮重复)。
HarkTransport _hark(List<List<Object?>> polls, {Object? baseline}) {
  var poll = 0;
  return (a, {required method, required path, query = const {}, body}) async {
    if (path.endsWith('/conversations/main')) return (200, jsonEncode({'conversationId': 'c1'}));
    if (path.endsWith('/messages/send')) return (200, '{}');
    poll++;
    if (poll == 1) {
      return (200, jsonEncode({'frames': [baseline ?? {'type': 'snapshot', 'data': {'messages': [
        {'id': 'old', 'role': 'assistant', 'content': 'old', 'isStreaming': false},
      ]}}]}));
    }
    final frames = polls[(poll - 2).clamp(0, polls.length - 1)];
    return (200, jsonEncode({'frames': frames}));
  };
}

Map<String, Object?> _patch(String id, Map<String, Object?> fields) => {
  'type': 'patches',
  'data': [
    {'op': 'message_update', 'id': id, 'fields': fields},
  ],
};

void main() {
  setUp(() { AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: const {AccountChannel.hark, AccountChannel.cue}, loaded: true, epoch: 9000)); });
  TestWidgetsFlutterBinding.ensureInitialized();

  test('hark delta-only占位终态+final吸收', () async {
    _gate({AccountChannel.hark}, 3401);
    final text = await HarkSender.sendOnce(
      _rec(AccountChannel.hark),
      'hi',
      transport: _hark([
        [_patch('new1', {'delta': 'hello', 'isStreaming': false})],
        [
          _patch('new1', {'delta': 'hello', 'isStreaming': false}),
          _patch('new1', {'delta': ' world', 'isStreaming': true}),
          _patch('new1', {'content': 'changed longer text', 'isStreaming': true}),
        ],
      ]),
      pollInterval: const Duration(milliseconds: 1),
    );
    expect(text, 'hello');
  });

  test('hark streaming=true卡死稳定终态+整帧累计去重不误杀', () async {
    _gate({AccountChannel.hark}, 3402);
    final f = _patch('new1', {'delta': 'ha', 'isStreaming': true});
    final text = await HarkSender.sendOnce(
      _rec(AccountChannel.hark),
      'hi',
      transport: _hark([
        [f],
        [f, f], // 累计表增长:合法重复 delta 不误杀
        [f, f], // 整表重放:不双计,稳定 6 轮收尾
      ]),
      pollInterval: const Duration(milliseconds: 1),
    );
    expect(text, 'haha');
  });

  test('hark基线空id复用+direct占位不独占', () async {
    _gate({AccountChannel.hark}, 3403);
    String? responseId;
    var poll = 0;
    Future<(int, String)> t(AccountRecord a,
        {required String method, required String path, Map<String, String> query = const {}, String? body}) async {
      if (path.endsWith('/conversations/main')) return (200, '{"conversationId":"c1"}');
      if (path.endsWith('/messages/send')) {
        responseId = (jsonDecode(body!) as Map)['responseMessageId'] as String;
        return (200, '{}');
      }
      poll++;
      if (poll == 1) {
        return (200, jsonEncode({'frames': [
          {'type': 'snapshot', 'data': {'messages': {
            'old': {'id': '', 'role': 'assistant', 'content': 'old', 'isStreaming': false},
          }}},
        ]}));
      }
      return (200, jsonEncode({'frames': [
        _patch(responseId!, {'delta': 'partial', 'isStreaming': true}),
        {'type': 'patches', 'data': [
          {'op': 'entry_add', 'id': 'new1', 'value': {'id': '', 'role': 'assistant', 'content': 'answer', 'isStreaming': false}},
        ]},
      ]}));
    }
    final text = await HarkSender.sendOnce(_rec(AccountChannel.hark), 'hi',
        transport: t, pollInterval: const Duration(milliseconds: 1));
    expect(text, 'answer');
  });

  test('cue ack前缓冲重放+历史错误相序+settled吸收', () {
    final acc = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 10000);
    Map<String, Object?> ev(Map<String, Object?> e) => {'type': 'event', 'event': e};
    // delta 先到、时间戳在 ack 之后:缓冲重放不丢
    acc.pushFrame(ev({'type': 'chatDelta', 'id': 'd1', 'sender': 'assistant', 'timestamp': 10005,
        'targetEventId': 'a1', 'delta': {'content': '你好'}}), 's1');
    expect(acc.combinedText, isEmpty);
    acc.pushFrame(ev({'type': 'chat', 'id': 'u1', 'sender': 'user', 'timestamp': 10002}), 's1');
    expect(acc.combinedText, '你好');
    acc.pushFrame({'type':'event','sessionId':'s1','event':{'type': 'statusUpdate', 'agentStatus': 'stopped', 'timestamp': 10006}}, 's1');
    expect(acc.settled, isTrue);
    // settled 成功后迟到错误吸收
    acc.pushFrame({'type': 'agent_error', 'message': 'late boom', 'timestamp': 10007}, 's1');
    acc.pushFrame(ev({'type': 'statusUpdate', 'agentStatus': 'error', 'description': 'late', 'timestamp': 10008}), 's1');
    expect(acc.errorMsg, isNull);
    expect(acc.settled, isTrue);
    // 历史顶层错误(时间戳早于发送窗)不误停
    final acc2 = CueStreamAccumulator(expectedUserMsgId: 'u1', sendStartedMs: 10000);
    acc2.pushFrame({'type': 'agent_error', 'message': 'old boom', 'timestamp': 1000}, 's1');
    expect(acc2.errorMsg, isNull);
    expect(acc2.settled, isFalse);
  });

  test('小豆END宽限收全文/错误+auth只定kind', () async {
    final acc = XiaodouSseAccumulator();
    acc.pushEvent('SSE_REPLY_END', '{}');
    acc.pushEvent('FULL_MSG_NOTIFY', jsonEncode({'message': {'user_type': 2, 'content': '全文'}}));
    expect(acc.combinedText, '全文');
    final acc2 = XiaodouSseAccumulator();
    acc2.pushEvent('SSE_REPLY_END', '{}');
    acc2.pushEvent('STREAM_ERROR', '{"error_msg":"boom"}');
    expect(acc2.errorMsg, 'boom');
    _gate({AccountChannel.xiaodou}, 3404);
    await expectLater(
      XiaodouSender.sendOnce(_rec(AccountChannel.xiaodou), 'hi',
          transport: (a, {required prompt, required clearContext}) async => (
                conversationId: 'c1',
                events: [('STREAM_ERROR', '{"error_code":710012001,"error_msg":"auth"}')],
              ),
          pollDelay: Duration.zero),
      throwsA(isA<XiaodouSendException>()
          .having((e) => e.outcome, 'outcome', TurnOutcome.submitted)
          .having((e) => e.kind, 'kind', ChannelErrorKind.auth)),
    );
  });

  test('小豆轮询qid独占/cid/排序/末轮确认', () async {
    expect(
      findXiaodouReplyInRecent([
        {'user_type': 2, 'conversation_id': 'c1', 'reply_id': 'other', 'create_time': 1000, 'content': '别轮'},
        {'user_type': 2, 'conversation_id': 'c1', 'reply_id': 'q1', 'create_time': 1001, 'content': '本轮'},
      ], questionId: 'q1', conversationId: 'c1', startedSec: 950),
      '本轮',
    );
    expect(
      findXiaodouReplyInRecent([
        {'user_type': 2, 'conversation_id': 'c1', 'create_time': 1002, 'content': '二'},
        {'user_type': 2, 'conversation_id': 'c1', 'create_time': 1001, 'content': '一'},
      ], conversationId: 'c1', startedSec: 1000),
      '一\n\n二',
    );
    _gate({AccountChannel.xiaodou}, 3405);
    var polls = 0;
    final text = await XiaodouSender.sendOnce(
      _rec(AccountChannel.xiaodou),
      'hi',
      transport: (a, {required prompt, required clearContext}) async =>
          (conversationId: 'c1', events: [('SSE_ACK', '{"query_list":[{"question_id":"q1"}]}')]),
      pollTransport: (a, {required limit}) async {
        polls++;
        if (polls < 6) return const [];
        return [
          {'user_type': 2, 'conversation_id': 'c1', 'reply_id': 'q1',
           'create_time': DateTime.now().millisecondsSinceEpoch ~/ 1000, 'content': '末轮全文'},
        ];
      },
      pollDelay: Duration.zero,
    );
    expect(text, '末轮全文');
    expect(polls, 7); // 第6轮找到+第7轮确认
  });

  test('额度freeQuota保守档+dispatch前自动sync', () async {
    expect(QuotaFetch.parseCueUsedPercent({'freeQuota': {'leftQuota': 5}}),
        AntiBanPolicy.quotaWarnPercent);
    expect(QuotaFetch.parseCueUsedPercent({'freeQuota': {'leftQuota': 5, 'totalQuota': 20}}), 75);
    expect(QuotaFetch.parseCueUsedPercent({'freeQuota': {'leftQuota': 0}}), 100);
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs);
    _gate({AccountChannel.cue}, 3406);
    final seeded = await store.seedForTest(_rec(AccountChannel.cue, id: 'q2634', quota: null));
    final synced = await QuotaFetch.ensureQuotaForDispatch(store, seeded,
        transport: (a) async => '{"freeQuota":{"leftQuota":5}}');
    expect(synced, isTrue);
    final fresh = (await store.list()).single;
    expect(fresh.quotaUsedPercent, AntiBanPolicy.quotaWarnPercent);
    // 已知额度不再抓
    expect(await QuotaFetch.ensureQuotaForDispatch(store, fresh,
        transport: (a) async => throw StateError('should not fetch')), isFalse);
  });

  test('beginQuotaFetch prune+渠道级锁+inFlight同步抛清锁', () async {
    _gate({AccountChannel.cue}, 3407);
    final now = DateTime.now().millisecondsSinceEpoch;
    final rec = _rec(AccountChannel.cue, id: 'lock1');
    final reservation = AntiBanPolicy.reserve(rec, now, ttlMs: 1);
    expect(reservation, isNotNull);
    expect(AntiBanPolicy.beginQuotaFetch('lock1', channel: AccountChannel.cue, nowMs: now + 10), isTrue);
    expect(AntiBanPolicy.beginQuotaFetch('lock2', channel: AccountChannel.cue, nowMs: now), isFalse);
    AntiBanPolicy.endQuotaFetch('lock1');
    expect(AntiBanPolicy.beginQuotaFetch('lock2', channel: AccountChannel.cue, nowMs: now), isTrue);
    AntiBanPolicy.endQuotaFetch('lock2');
    var calls = 0;
    MemberExecutorRegistry.register(MemberExecutor(
      id: 'sync-throw2634',
      kind: MemberKind.externalApi,
      send: (p, {reservation}) {
        calls++;
        if (calls == 1) throw StateError('sync boom');
        return Future.value('ok');
      },
    ));
    expect(() => MemberExecutorRegistry.dispatch('sync-throw2634', MemberKind.externalApi, 'x'),
        throwsStateError);
    expect(await MemberExecutorRegistry.dispatch('sync-throw2634', MemberKind.externalApi, 'x'), 'ok');
    MemberExecutorRegistry.unregister('sync-throw2634', MemberKind.externalApi);
  });

  test('dispatch去重release+每目标requireEpoch', () async {
    _gate({AccountChannel.hark}, 3408);
    final now = DateTime.now().millisecondsSinceEpoch;
    MemberExecutorRegistry.register(MemberExecutor(
        id: 'dup2634', kind: MemberKind.externalApi, send: (p, {reservation}) async => 'ok'));
    final picked = AntiBanPolicy.pickAndReserve([_rec(AccountChannel.hark, id: 'other2634')], now,
        channel: AccountChannel.hark);
    expect(picked, isNotNull);
    RegistryMember member() => RegistryMember.forTest(
        id: 'dup2634', kind: MemberKind.externalApi, label: 'x', executorReady: true);
    final results = await Orchestrator.dispatchTargets(
      [ResolvedTarget(member(), null), ResolvedTarget(member(), picked!.$2)],
      'hi',
    );
    expect(results.single.text, 'ok');
    expect(AntiBanPolicy.isReserved('other2634', now), isFalse);
    MemberExecutorRegistry.unregister('dup2634', MemberKind.externalApi);
    // epoch 翻转后目标拒发
    var called = false;
    MemberExecutorRegistry.register(MemberExecutor(
        id: 'epoch2634', kind: MemberKind.accountChannel,
        send: (p, {reservation}) async { called = true; return 'ok'; }));
    final target = ResolvedTarget(
      RegistryMember.forTest(id: 'epoch2634', kind: MemberKind.accountChannel, label: 'x',
          channel: AccountChannel.hark, account: _rec(AccountChannel.hark, id: 'epoch2634'),
          executorReady: true),
      null,
      channel: AccountChannel.hark,
      gateEpoch: 3407,
    );
    final r2 = await Orchestrator.dispatchTargets([target], 'hi');
    expect(r2.single.error, isA<AccountGateClosedException>());
    expect(called, isFalse);
    MemberExecutorRegistry.unregister('epoch2634', MemberKind.accountChannel);
  });

  test('WAF一分类器词界', () {
    expect(ChannelFlow.classify(null, 'wafers are great'), isNot(ChannelErrorKind.riskControl));
    expect(ChannelFlow.classify(403, 'waf blocked'), ChannelErrorKind.riskControl);
    expect(ChannelFlow.classify(403, 'Attention Required! Cloudflare'), ChannelErrorKind.riskControl);
    expect(ChannelFlow.classifyNativeError('WAF_BLOCKED'), ChannelErrorKind.riskControl);
    expect(ChannelFlow.classifyNativeError('SWAFFORD'), isNot(ChannelErrorKind.riskControl));
    expect(mapDomNativeError('PRE_DOM_CAPTCHA', 'x').kind, ChannelErrorKind.captcha);
    expect(genericDomAdapter.composerSelectors, domComposerSelectors);
  });

  test('审批auto同源隔离', () async {
    SharedPreferences.setMockInitialValues({});
    final q = ApprovalQueue(prefs: await SharedPreferences.getInstance());
    await ApprovalQueue.setAuditConsent(true);
    await ApprovalQueue.registerAutoApproveTool('read2634');
    final r = ApprovalRequest(id: 'ap2634', accountId: 'acc', toolId: 'read2634', args: const {},
        summary: 's', expiryMs: 9999999999999, autoApproveAllowed: true, source: 'host1/s1');
    expect(await q.enqueue(r), isTrue);
    expect(await q.tryAutoApprove('ap2634', nowMs: 1, source: 'host2/s9'), ApprovalOutcome.invalid);
    expect(await q.tryAutoApprove('ap2634', nowMs: 1, source: 'host1/s1'), ApprovalOutcome.approved);
    ApprovalQueue.unregisterAutoApproveTool('read2634');
  });

  test('custom带端口capture不死路', () async {
    SharedPreferences.setMockInitialValues({});
    _gate({AccountChannel.custom}, 3409);
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
        master: true, channels: {AccountChannel.custom},
        customOrigins: {'https://example.com:8443'}, loaded: true, epoch: 3410));
    const channel = MethodChannel('dsh/account_profiles');
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      return switch (call.method) {
        'captureCookies' => '****1234',
        'existsProfile' => 'bound',
        _ => null,
      };
    });
    addTearDown(() => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, null));
    final account = _rec(AccountChannel.custom,
        id: 'cust2634', customSiteOrigin: 'https://example.com:8443', enabled: false);
    final mask = await AccountProfileStoreBridge.captureCookieToVault(
      account: account,
      url: 'https://example.com:8443/',
      vault: AccountVault(storage: _FakeSecureStorage(), prefs: await SharedPreferences.getInstance()),
    );
    expect(mask, '****1234');
  });

  test('门旧v2无confirmed开态回写confirmed', () async {
    SharedPreferences.setMockInitialValues({
      'account_agents.gate.v2': jsonEncode({
        'master': true,
        'channels': ['hark'],
        'customOrigins': <String>[],
        'epoch': 3411,
      }),
    });
    _gate({AccountChannel.hark}, 3410);
    final container = ProviderContainer();
    addTearDown(container.dispose);
    container.read(accountChannelGateProvider);
    await container.read(accountChannelGateProvider.notifier).ready;
    final prefs = await SharedPreferences.getInstance();
    final raw = jsonDecode(prefs.getString('account_agents.gate.v2')!) as Map;
    expect(raw['confirmed'], isTrue);
    expect(raw['master'], isTrue);
    expect(container.read(accountChannelGateProvider).allows(AccountChannel.hark), isTrue);
  });
}
