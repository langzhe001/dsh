// 2.6.24:小G 活阻断11项负例——429重抛(原生静态核)/分类下划线/
// muse payload/部分UI结果/隔离串行损坏持久/recover-capture新鲜重读/
// syncQuota失败清/hark去重分类优先/cookie标签看板页脚(文案静态核)。
import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/channels/muse_sender.dart';
import 'package:dsh_app/account_agents/channels/quota_fetch.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:dsh_app/account_agents/vault/account_vault.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart';
import 'package:dsh_app/secrets/secure_storage.dart';
import 'package:flutter/services.dart';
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
  String id = 'a2624',
  bool enabled = true,
  bool needsAuth = false,
  int? quota = 10,
}) => AccountRecord(
  id: id,
  channel: c,
  label: 'x',
  profileId: 'p-$id',
  enabled: enabled,
  authenticated: !needsAuth,
  authSource: needsAuth ? AuthSource.none : AuthSource.verified,
  authCookieExact: !needsAuth,
  needsAuth: needsAuth,
  riskAcknowledgedMs: 1,
  quotaUsedPercent: quota,
  quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
  createdMs: 1,
);

void main() {
  setUp(() { AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: const {AccountChannel.hark, AccountChannel.cue}, loaded: true, epoch: 9000)); });
  TestWidgetsFlutterBinding.ensureInitialized();

  test('分类下划线+优先级:captcha/risk 不被 403 抢先 auth', () {
    expect(ChannelFlow.classify(403, 'captcha_required'), ChannelErrorKind.captcha);
    expect(ChannelFlow.classify(403, 'risk_control'), ChannelErrorKind.riskControl);
    expect(ChannelFlow.classify(200, 'account_disabled'), ChannelErrorKind.banned);
    expect(ChannelFlow.classify(200, 'rate_limited'), ChannelErrorKind.rateLimited);
    expect(ChannelFlow.classifyNativeError('PRE_ACCOUNT_DISABLED'), ChannelErrorKind.banned);
    expect(ChannelFlow.classifyNativeError('NEEDS_AUTH RATE_LIMITED'), ChannelErrorKind.rateLimited);
  });

  test('muse payload 错误码参与分类', () {
    final acc = MuseStreamAccumulator()
      ..pushLine(jsonEncode({'event': 'delta.message_done', 'payload': {'code': 'rate_limited', 'message': 'slow'}}));
    expect(acc.errorMsg, contains('rate_limited'));
    expect(ChannelFlow.classifyNativeError(acc.errorMsg!), ChannelErrorKind.rateLimited);
  });

  test('原生 429 重抛:launch/notary/wake 不吞', () {
    final kt = File(
      'android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/account_agents/AccountProfilePlugin.kt',
    ).readAsStringSync();
    // 2.6.54 阶段码:auth/lease/token 分段 + structuredStop
    // 模板 PRE_<prefix>_HTTP_429,不再有裸 PRE_MUSE_HTTP_。
    expect(kt, contains('PRE_MUSE_AUTH_HTTP_'));
    expect(kt, contains('PRE_MUSE_LEASE_HTTP_'));
    expect(kt, contains('PRE_MUSE_TOKEN_HTTP_'));
    expect(kt, contains(r'PRE_${prefix}_HTTP_429'));
    expect(kt, contains('throw e'));
  });

  test('隔离串行+损坏持久恢复', () async {
    SharedPreferences.setMockInitialValues({'account_agents.quarantine.v1': 'not-json{'});
    await AntiBanPolicy.loadQuarantine();
    expect(AntiBanPolicy.isQuarantined(AccountChannel.hark), isTrue);
    final prefs = await SharedPreferences.getInstance();
    final raw = prefs.getString('account_agents.quarantine.v1')!;
    expect(jsonDecode(raw), isA<Map>()); // 恢复态已持久化为合法记录
    // 并发隔离/清除串行不丢令牌。
    final tokens = await Future.wait([
      AntiBanPolicy.quarantineChannel(AccountChannel.cue),
      AntiBanPolicy.quarantineChannel(AccountChannel.cue),
    ]);
    expect(tokens.toSet().length, 2);
    await AntiBanPolicy.clearQuarantine(AccountChannel.cue, tokens.first);
    expect(AntiBanPolicy.isQuarantined(AccountChannel.cue), isTrue);
    await AntiBanPolicy.clearQuarantine(AccountChannel.cue, tokens.last);
    // cue 仍有损坏隔离令牌,不得误清。
    expect(AntiBanPolicy.isQuarantined(AccountChannel.cue), isTrue);
  });

  test('syncQuota 抓取失败清额度', () async {
    SharedPreferences.setMockInitialValues({});
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.cue}, loaded: true, epoch: 24),
    );
    final store = AccountStore();
    final a = _rec(AccountChannel.cue, id: 'cue-fail');
    await store.seedForTest(a);
    await expectLater(
      QuotaFetch.syncQuota(store, a, transport: (x) async => throw StateError('PRE_QUOTA_HTTP_429')),
      throwsStateError,
    );
    expect((await store.list()).single.quotaUsedPercent, isNull);
  });

  test('hark patch 重放去重+403 captcha 分类优先', () async {
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.hark}, loaded: true, epoch: 25),
    );
    var polls = 0;
    Future<(int, String)> t(
      AccountRecord a, {
      required String method,
      required String path,
      Map<String, String> query = const {},
      String? body,
    }) async {
      if (path.endsWith('/conversations/main')) return (200, jsonEncode({'conversationId': 'c1'}));
      if (path.endsWith('/messages/send')) return (200, '{}');
      polls++;
      if (polls == 1) {
        return (
          200,
          jsonEncode({
            'frames': [
              {
                'type': 'snapshot',
                'data': {
                  'messages': [
                    {'id': 'old', 'role': 'assistant', 'content': 'old', 'isStreaming': false},
                  ],
                },
              },
            ],
          }),
        );
      }
      final patch = {
        'op': 'message_update',
        'id': 'new1',
        'fields': {'delta': 'hello', 'isStreaming': false},
      };
      return (
        200,
        jsonEncode({
          'frames': [
            {
              'type': 'patches',
              'data': [
                {
                  'op': 'entry_add',
                  'id': 'new1',
                  'value': {'id': 'new1', 'role': 'assistant', 'content': '', 'isStreaming': true},
                },
                patch,
                patch, // 同 patch 重放不得双计
              ],
            },
          ],
        }),
      );
    }

    final text = await HarkSender.sendOnce(
      _rec(AccountChannel.hark),
      'hi',
      transport: t,
      pollInterval: const Duration(milliseconds: 1),
    );
    expect(text, 'hello');

    Future<(int, String)> t403(
      AccountRecord a, {
      required String method,
      required String path,
      Map<String, String> query = const {},
      String? body,
    }) async => (403, 'captcha_required');
    await expectLater(
      HarkSender.sendOnce(_rec(AccountChannel.hark), 'hi', transport: t403),
      throwsA(isA<HarkSendException>().having((e) => e.kind, 'k', ChannelErrorKind.captcha)),
    );
  });

  test('capture 新鲜重读:过期快照启用态不绕白名单', () async {
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.hark}, loaded: true, epoch: 26),
    );
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(
      const MethodChannel('dsh/account_profiles'),
      (call) async => call.method == 'existsProfile' ? 'bound' : '****abcd',
    );
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(
        const MethodChannel('dsh/account_profiles'),
        null,
      ),
    );
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs);
    // 落盘为启用未认证(不可捕获),快照谎称停用。
    await store.seedForTest(_rec(AccountChannel.hark, id: 'cap1').copyWith(authenticated: false, authSource: AuthSource.none, authCookieExact: false));
    final vault = AccountVault(storage: _FakeSecureStorage(), prefs: prefs);
    await expectLater(
      AccountProfileStoreBridge.captureCookieToVault(
        account: _rec(AccountChannel.hark, id: 'cap1', enabled: false),
        url: 'https://app.hark.com/',
        vault: vault,
        store: store,
      ),
      throwsStateError,
    );
  });

  test('部分文本随派发结果回 UI', () async {
    SharedPreferences.setMockInitialValues({});
    await AntiBanPolicy.loadQuarantine();
    await AntiBanPolicy.recoverQuarantine(AccountChannel.hark);
    AccountChannelGate.rememberForTest(const AccountChannelSwitches(
        master: true, channels: {AccountChannel.hark}, loaded: true, epoch: 2624));
    MemberExecutorRegistry.register(
      MemberExecutor(
        id: 'partial-1',
        kind: MemberKind.accountChannel,
        send: (prompt, {reservation}) async =>
            throw HarkSendException('截断', outcome: TurnOutcome.submitted, partialText: '已收到一半'),
      ),
    );
    final member = AccountRegistry.fromAccounts([_rec(AccountChannel.hark, id: 'partial-1')]).single;
    final results = await Orchestrator.dispatchTargets([ResolvedTarget(member, null)], 'hi');
    expect(results.single.partialText, '已收到一半');
    MemberExecutorRegistry.unregister('partial-1', MemberKind.accountChannel);
  });

  test('cookie 标签与看板页脚文案不夸大', () {
    final ui = File('lib/ui/settings/account_channels_page.dart').readAsStringSync();
    expect(ui, contains('cookie 核实,未服务器核实'));
    expect(ui, contains('额度未知/过期一律拒发不估算'));
    expect(ui, isNot(contains('未知按 50% 估')));
    expect(ui, contains('已收到部分回复'));
  });
}
