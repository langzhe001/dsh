// Slice D correctness 负例:gate copyWith 影子/build 清记忆、
// proxy 桥出站拒绝、custom requireEpoch origin、approval
// allowlist+consent+脱敏归一、vault 凭据门、store F6/F7、
// proxy egressKey/assignAll 撞出口、outbox typed not-sent。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/proxy/proxy_binding.dart';
import 'package:dsh_app/account_agents/proxy/proxy_pool.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:dsh_app/account_agents/vault/account_vault.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart';
import 'package:dsh_app/secrets/secure_storage.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

class _FakeSecureStorage extends AppSecureStorage {
  final map = <String, String>{};
  @override
  Future<String?> read({required String key}) async => map[key];
  @override
  Future<void> write({required String key, required String? value}) async {
    value == null ? map.remove(key) : map[key] = value;
  }

  @override
  Future<void> delete({required String key}) async => map.remove(key);
}

AccountRecord _rec(
  String id, {
  AccountChannel channel = AccountChannel.hark,
  bool hasProxy = false,
  String? customSiteOrigin,
}) => AccountRecord(
  id: id,
  channel: channel,
  label: 'x',
  profileId: 'profile-$id',
  hasProxy: hasProxy,
  customSiteOrigin: customSiteOrigin,
  enabled: true,
  authenticated: true,
  authSource: AuthSource.verified,
  authCookieExact: true,
  riskAcknowledgedMs: 1,
  quotaUsedPercent: 10,
  quotaSource: 'manual',
  quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
  createdMs: 1,
);

var _epoch = 770000;
void _gate(Set<AccountChannel> channels, {Set<String> origins = const {}}) {
  AccountChannelGate.rememberForTest(
    AccountChannelSwitches(
      master: true,
      channels: channels,
      customOrigins: origins,
      loaded: true,
      epoch: ++_epoch,
    ),
  );
}

void _close() {
  AccountChannelGate.rememberForTest(
    AccountChannelSwitches(loaded: true, epoch: ++_epoch),
  );
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  // F7 须在任何 quarantine load 之前跑(静态 loaded 一次性)。
  test('F7: create 入口先 loadQuarantine,持久隔离生效', () async {
    SharedPreferences.setMockInitialValues({
      'account_agents.quarantine.v1': jsonEncode({
        'hark': ['tok-f7'],
      }),
    });
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs);
    await store.create(
      AccountRecord(
        id: 'f7-acct',
        channel: AccountChannel.hark,
        label: 'x',
        profileId: 'profile-f7-acct',
        createdMs: 1,
      ),
    );
    expect(AntiBanPolicy.isQuarantined(AccountChannel.hark), isTrue);
  });

  test('P0: copyWith 影子形参不崩,上限更关放行/更开强制全关', () {
    const open = AccountChannelSwitches(
      master: true,
      channels: {AccountChannel.hark, AccountChannel.cue},
      customOrigins: {'https://example.com'},
      loaded: true,
      epoch: AccountChannelSwitches.maxEpoch,
    );
    // 无参/单参 copyWith:旧影子实现 channels.contains 解引用崩。
    expect(open.copyWith().channels, open.channels);
    expect(open.copyWith(master: false).master, isFalse);
    // 上限时更关(子集)放行,不强制全关。
    final narrowed = open.copyWith(channels: {AccountChannel.hark});
    expect(narrowed.master, isTrue);
    expect(narrowed.channels, {AccountChannel.hark});
    // 上限时更开(新增渠道)强制全关。
    final widened = open.copyWith(
      channels: {AccountChannel.hark, AccountChannel.cue, AccountChannel.dot},
    );
    expect(widened.master, isFalse);
    expect(widened.channels, isEmpty);
    // 上限时重开 master 强制全关。
    const closed = AccountChannelSwitches(
      loaded: true,
      epoch: AccountChannelSwitches.maxEpoch,
    );
    expect(closed.copyWith(master: true).master, isFalse);
  });

  test('F2: 控制器 build 清全局记忆为未加载全关', () async {
    SharedPreferences.setMockInitialValues({});
    _gate({AccountChannel.hark});
    expect(AccountChannelGate.allows(AccountChannel.hark), isTrue);
    final container = ProviderContainer();
    addTearDown(container.dispose);
    container.read(accountChannelGateProvider);
    // 加载完成前旧开态不供数。
    expect(AccountChannelGate.allows(AccountChannel.hark), isFalse);
    expect(AccountChannelGate.masterAllows, isFalse);
    await container.read(accountChannelGateProvider.notifier).ready;
    expect(AccountChannelGate.allows(AccountChannel.hark), isFalse);
  });

  test('P1: loginViewParams 与桥出站拒绝 proxyConfigured 账号', () async {
    _gate({AccountChannel.hark, AccountChannel.cue});
    final proxied = _rec('proxy-acct', hasProxy: true);
    expect(
      () => AccountProfileStoreBridge.loginViewParams(proxied),
      throwsA(
        isA<StateError>().having(
          (e) => e.message,
          'message',
          'PRE_PROXY_EGRESS_UNSUPPORTED',
        ),
      ),
    );
    await expectLater(
      AccountProfileStoreBridge.harkRequest(
        proxied,
        method: 'GET',
        path: '/api/auth/get-session',
      ),
      throwsA(isA<StateError>()),
    );
    await expectLater(
      AccountProfileStoreBridge.cueSend(
        _rec('proxy-cue', channel: AccountChannel.cue, hasProxy: true),
        prompt: 'hi',
        msgId: 'm1',
        sentAtMs: 1,
      ),
      throwsA(isA<StateError>()),
    );
    await expectLater(
      AccountProfileStoreBridge.quotaFetch(
        _rec('proxy-q', channel: AccountChannel.cue, hasProxy: true),
      ),
      throwsA(isA<StateError>()),
    );
    _close();
  });

  test('P1: orchestrator custom requireEpoch 带 targetOrigin', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    Outbox.simulateRestartForTest();
    final outbox = Outbox(prefs: prefs);
    var sent = 0;
    MemberExecutorRegistry.register(
      MemberExecutor(
        id: 'custom-acct',
        kind: MemberKind.accountChannel,
        channel: AccountChannel.custom,
        send: (p, {reservation}) async => 'legacy',
        sendWithAccepted: (p, {reservation, required onAccepted}) async {
          sent++;
          await onAccepted();
          return 'ok';
        },
      ),
    );
    addTearDown(
      () => MemberExecutorRegistry.unregister(
        'custom-acct',
        MemberKind.accountChannel,
      ),
    );
    ResolvedTarget target() => ResolvedTarget(
      RegistryMember.forTest(
        id: 'custom-acct',
        kind: MemberKind.accountChannel,
        label: 'x',
        channel: AccountChannel.custom,
        account: _rec(
          'custom-acct',
          channel: AccountChannel.custom,
          customSiteOrigin: 'https://example.com',
        ),
        executorReady: true,
      ),
      null,
      channel: AccountChannel.custom,
    );
    // origin 已 opt-in:不再被无 origin requireEpoch 恒拒。
    _gate({AccountChannel.custom}, origins: {'https://example.com'});
    final ok = await Orchestrator.dispatchOnce(
      outbox: outbox,
      idempotencyKey: 'k-custom-ok',
      target: target(),
      prompt: 'hi',
    );
    expect(ok.text, 'ok');
    expect(sent, 1);
    // origin 未 opt-in:拒发零发送。
    _gate({AccountChannel.custom});
    final bad = await Orchestrator.dispatchOnce(
      outbox: outbox,
      idempotencyKey: 'k-custom-bad',
      target: target(),
      prompt: 'hi',
    );
    expect(bad.error, isA<AccountGateClosedException>());
    expect(sent, 1);
    _close();
  });

  test('P2: approval allowlist 未知=never-auto,只读动词放行', () {
    for (final t in [
      'frobnicate',
      'update_record',
      'create_user',
      'download_file',
      'payment',
      'sendMessage',
      'phase02d_unknown_tool',
    ]) {
      expect(ApprovalRequest.isNeverAutoToolId(t), isTrue, reason: t);
      expect(
        () => ApprovalQueue.registerAutoApproveTool(t),
        throwsStateError,
        reason: t,
      );
    }
    for (final t in ['read_file', 'get_balance', 'list_accounts', 'read2634']) {
      expect(ApprovalRequest.isNeverAutoToolId(t), isFalse, reason: t);
    }
  });

  test('P2: registerAutoApproveTool 须持久同意,同意后可自动批', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    await expectLater(
      ApprovalQueue.registerAutoApproveTool('read_gate_d'),
      throwsStateError,
    );
    await ApprovalQueue.setAuditConsent(true);
    await ApprovalQueue.registerAutoApproveTool('read_gate_d');
    addTearDown(() => ApprovalQueue.unregisterAutoApproveTool('read_gate_d'));
    final q = ApprovalQueue(prefs: prefs);
    final r = ApprovalRequest(
      id: 'ap-gate-d',
      accountId: 'a1',
      toolId: 'read_gate_d',
      args: const {'x': 1},
      summary: 's',
      expiryMs: DateTime.now().millisecondsSinceEpoch + 60000,
      autoApproveAllowed: true,
    );
    expect(await q.enqueue(r), isTrue);
    expect(
      await q.tryAutoApprove(
        'ap-gate-d',
        nowMs: DateTime.now().millisecondsSinceEpoch,
      ),
      ApprovalOutcome.approved,
    );
  });

  test('P2: 脱敏键名归一,分隔/零宽变体不落盘', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final q = ApprovalQueue(prefs: prefs);
    final r = ApprovalRequest(
      id: 'ap-redact-d',
      accountId: 'a1',
      toolId: 'read_file',
      args: const {
        'api-key': 'sek-alpha',
        'api\u200bkey': 'sek-beta',
        'pass-word': 'sek-gamma',
        'nested': {'t.o.k.e.n': 'sek-delta'},
        'note': 'api-key=sek-epsilon',
      },
      summary: 's',
      expiryMs: DateTime.now().millisecondsSinceEpoch + 60000,
    );
    expect(await q.enqueue(r), isTrue);
    final raw = prefs.getString('account_agents.approval_pending.v1') ?? '';
    for (final sek in [
      'sek-alpha',
      'sek-beta',
      'sek-gamma',
      'sek-delta',
      'sek-epsilon',
    ]) {
      expect(raw, isNot(contains(sek)), reason: sek);
    }
  });

  test('P2: vault 凭据 kind 门关不供数,proxy/cookie 标记豁免', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final vault = AccountVault(storage: _FakeSecureStorage(), prefs: prefs);
    await vault.put('v-acct', 'token', 'tok-value');
    await vault.put('v-acct', AccountStore.proxyKind, 'http://u:p@h:1');
    await vault.put('v-acct', 'cookie:app.hark.com', 'marker');
    _close();
    await expectLater(
      vault.get('v-acct', 'token'),
      throwsA(isA<AccountGateClosedException>()),
    );
    await expectLater(
      vault.get('v-acct', 'api-key'),
      throwsA(isA<AccountGateClosedException>()),
    );
    // store 设置/迁移路径:门关仍可读 proxy 与 cookie 标记。
    expect(await vault.get('v-acct', AccountStore.proxyKind), 'http://u:p@h:1');
    expect(await vault.get('v-acct', 'cookie:app.hark.com'), 'marker');
    _gate({AccountChannel.hark});
    expect(await vault.get('v-acct', 'token'), 'tok-value');
    // 逐渠道门:cue 未开时带 channel 读凭据拒绝。
    await expectLater(
      vault.get('v-acct', 'token', channel: AccountChannel.cue),
      throwsA(isA<AccountGateClosedException>()),
    );
    _close();
  });

  test('F6: _list 重复 id 抛错前剥秘密并落盘', () async {
    Map<String, Object?> entry() => {
      'id': 'dup-acct',
      'channel': 'hark',
      'label': 'x',
      'profileId': 'profile-dup-acct',
      'createdMs': 1,
      'access_token': 'sek-dup-token',
      'proxyUrl': 'http://u:sek-dup-pass@127.0.0.1:9',
    };
    SharedPreferences.setMockInitialValues({
      'account_agents.accounts.v1': jsonEncode([entry(), entry()]),
    });
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs);
    await expectLater(store.list(), throwsStateError);
    final raw = prefs.getString('account_agents.accounts.v1') ?? '';
    expect(raw, isNot(contains('sek-dup-token')));
    expect(raw, isNot(contains('sek-dup-pass')));
    expect(raw, isNot(contains('proxyUrl')));
  });

  test('P3: egressKey 含 endpointRef,assignAll 拒绝撞出口', () {
    ProxyPoolNode node(String id, String ep) =>
        ProxyPoolNode(nodeId: id, endpointRef: ep);
    final pool = ProxyPool(
      NodeListPoolSource(
        poolId: 'pool1',
        nodes: [node('n1', 'ep-a'), node('n2', 'ep-b')],
        pinning: ProxyNodePinning.manual,
        manualPins: {'a1': 'n1', 'a2': 'n2', 'a3': 'n1'},
      ),
    );
    expect(pool.assign('a1').egressKey, 'pool:pool1/n1@ep-a');
    expect(pool.assignAll(['a1', 'a2']).length, 2);
    expect(
      () => pool.assignAll(['a1', 'a3']),
      throwsA(
        isA<ProxyPoolException>().having(
          (e) => e.error,
          'error',
          ProxyPoolError.duplicateEgress,
        ),
      ),
    );
    // 异 nodeId 同 endpointRef 同样撞出口。
    final sameEp = ProxyPool(
      NodeListPoolSource(
        poolId: 'pool1',
        nodes: [node('n1', 'ep-a'), node('n2', 'ep-a')],
        pinning: ProxyNodePinning.manual,
        manualPins: {'a1': 'n1', 'a2': 'n2'},
      ),
    );
    expect(
      () => sameEp.assignAll(['a1', 'a2']),
      throwsA(isA<ProxyPoolException>()),
    );
    // 粘性来源每账号渲染名不同,不误判撞出口。
    final sticky = ProxyPool(
      StickyTemplatePoolSource(
        poolId: 'resin',
        template: ProxyStickyTemplate(
          templateId: 'tpl1',
          endpointRef: 'resin-ep',
          usernameTemplate: 'u-{account}-{provider}',
        ),
      ),
    );
    expect(sticky.assignAll(['a1', 'a2'], provider: 'hark').length, 2);
  });

  test('P2: outbox 只认 typed not-sent,文案/dynamic 不回 pending', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    Outbox.simulateRestartForTest();
    final outbox = Outbox(prefs: prefs);

    Future<OutboxState?> run(String id, Object error) async {
      MemberExecutorRegistry.register(
        MemberExecutor(
          id: id,
          kind: MemberKind.externalApi,
          send: (p, {reservation}) async => 'legacy',
          sendWithAccepted: (p, {reservation, required onAccepted}) async =>
              throw error,
        ),
      );
      addTearDown(
        () => MemberExecutorRegistry.unregister(id, MemberKind.externalApi),
      );
      final r = await Orchestrator.dispatchOnce(
        outbox: outbox,
        idempotencyKey: 'k-$id',
        target: ResolvedTarget(
          RegistryMember.forTest(
            id: id,
            kind: MemberKind.externalApi,
            label: 'x',
            executorReady: true,
          ),
          null,
        ),
        prompt: 'hi',
      );
      return r.state;
    }

    // 文案前缀冒充确知未发送:结局未知 noReply,不重发。
    expect(
      await run('ext-state', StateError('EXECUTOR_NOT_REGISTERED:ext-state')),
      OutboxState.noReply,
    );
    // typed 渠道三态 notSubmitted:回 pending 可重试。
    expect(
      await run(
        'ext-hark',
        HarkSendException('pre', outcome: TurnOutcome.notSubmitted),
      ),
      OutboxState.pending,
    );
    // typed 派发前拒绝:回 pending。
    expect(
      await run('ext-typed', DispatchNotSentException('DISPATCH_STOP_ROUND:x')),
      OutboxState.pending,
    );
  });
}
