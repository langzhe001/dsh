// 2.6.43c 线C负例:通配DNS私网origin/审批percent-繁体-变体选择符
// 归一/脱敏键变体/额度畸形类型/ store畸形隔离与秘密抹除/导入字段/
// 删除许可与在飞守卫/派发渠道必填-同id去重-同渠道停轮/vault畸形键/
// 粘性副本/负风险/selectable代理/额度间隔source/旧epoch/导出绑定。
import 'dart:async';
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/quota_fetch.dart';
import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/orchestrator/orchestrator.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:dsh_app/account_agents/store/quota_and_export.dart';
import 'package:dsh_app/account_agents/vault/account_vault.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart' show ProfileExistence;
import 'package:dsh_app/secrets/secure_storage.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

class _FakeSecure extends AppSecureStorage {
  final map = <String, String>{};
  @override
  Future<String?> read({required String key}) async => map[key];
  @override
  Future<void> write({required String key, required String? value}) async =>
      value == null ? map.remove(key) : map[key] = value;
  @override
  Future<void> delete({required String key}) async => map.remove(key);
}

AccountRecord _rec(AccountChannel c, {String id = 'a2643c', int risk = 1, bool hasProxy = false, int? quota = 10, String? source}) =>
    AccountRecord(
      id: id, channel: c, label: 'x', profileId: 'p-$id',
      enabled: true, authenticated: true, authSource: AuthSource.verified,
      authCookieExact: true, riskAcknowledgedMs: risk, hasProxy: hasProxy,
      quotaUsedPercent: quota, quotaSource: source,
      quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch, createdMs: 1,
    );

void _gate(Set<AccountChannel> ch, {int epoch = 7}) =>
    AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: ch, loaded: true, epoch: epoch));

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('A origin wildcard private', () {
    for (final o in [
      'https://127.0.0.1.nip.io', 'https://127-0-0-1.sslip.io',
      'https://10.0.0.1.example.com', 'https://lvh.me',
      'https://localtest.me', 'https://0x7f000001.example.com',
      'https://192-168-1-1.example.com',
    ]) {
      expect(isValidCustomOrigin(o), isFalse, reason: o);
    }
    expect(isValidCustomOrigin('https://api.example.com'), isTrue);
    expect(isValidCustomOrigin('https://api.example.com:8443'), isTrue);
    expect(isValidCustomOrigin('https://%61pi.example.com'), isFalse);
    expect(isValidCustomOrigin('https://ａpi.example.com'), isFalse);
  });

  test('B canonical variants never-auto', () {
    for (final t in [
      'pay%6dent', '%70ayment', 'pāyment', 'pay\uFE0Fment',
      '轉帳', '匯款', '刪除檔案', '執行命令', '發送郵件', '輸入密碼',
      '付 款', 'buy_now', 'purchase_item', '充值', '购买商品',
    ]) {
      expect(ApprovalRequest.isNeverAutoToolId(t), isTrue, reason: t);
    }
    expect(ApprovalRequest.isNeverAutoToolId('read_file'), isFalse);
    expect(ApprovalRequest.isNeverAutoToolId('get_balance'), isFalse);
    // 深嵌套 args 构造即拒,不栈溢。
    Object? deep = 'x';
    for (var i = 0; i < 100; i++) { deep = [deep]; }
    expect(() => ApprovalRequest(id: 'deep1', accountId: 'a', toolId: 'read_file',
        args: {'v': deep}, summary: 's', expiryMs: 9999999999999), throwsArgumentError);
  });

test('S gate legacy negative epoch closed', () async {
    SharedPreferences.setMockInitialValues({
      'account_agents_master': true, 'account_agents_muse': true, 'account_agents_epoch': -5,
    });
    final container = ProviderContainer();
    addTearDown(container.dispose);
    container.read(accountChannelGateProvider);
    await container.read(accountChannelGateProvider.notifier).ready;
    expect(AccountChannelGate.allows(AccountChannel.muse), isFalse);
  });

  test('C redact bearer/passcode keys in pending persist', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final q = ApprovalQueue(prefs: prefs);
    final ok = await q.enqueue(ApprovalRequest(
      id: 'probe-redact-1', accountId: 'a1', toolId: 'read_file',
      args: {'bearer': 'abc123valueXYZ', 'passcode': '99887766', 'verificationCode': '112233', 'cardNumber': '6222021234567890'},
      summary: 'read', expiryMs: DateTime.now().millisecondsSinceEpoch + 60000,
    ));
    expect(ok, isTrue);
    final raw = prefs.getString('account_agents.approval_pending.v1') ?? '';
    for (final s in ['abc123valueXYZ', '99887766', '112233', '6222021234567890']) {
      expect(raw.contains(s), isFalse, reason: s);
    }
  });

  test('D quota parse malformed types', () {
    // string used_percent + numeric title/category must not throw
    expect(QuotaFetch.parseXiaodouUsedPercent({'data': {'quota_balance_usage': [
      {'total_amount': 0, 'used_amount': 0, 'title': '套餐', 'category': 'x', 'used_percent': '42'}
    ]}}), 42);
    // Infinity cap string must be unknown, not throw/NaN
    expect(QuotaFetch.parseCueUsedPercent({'credits': {'maxRefreshCredits': 'Infinity', 'refreshCredits': 5}}), isNull);
    expect(QuotaFetch.parseCueUsedPercent({'credits': {'maxRefreshCredits': double.infinity, 'refreshCredits': 5}}), isNull);
    // malformed primary alias must not fall through to secondary
    expect(QuotaFetch.parseCueUsedPercent({'credits': {'maxRefreshCredits': 'bad', 'max_refresh_credits': 100, 'refreshCredits': 50}}), isNull);
    // bool amounts malformed
    expect(QuotaFetch.parseXiaodouUsedPercent({'data': {'quota_balance_usage': [
      {'total_amount': true, 'used_amount': 1}
    ]}}), isNull);
    // 百分号/全角字符串数字畸形按未知;耗尽字符串形态认停号。
    expect(QuotaFetch.parseCueUsedPercent({'credits': {'maxRefreshCredits': '100%', 'refreshCredits': 5}}), isNull);
    expect(QuotaFetch.parseCueUsedPercent({'credits': {'maxRefreshCredits': '１００', 'refreshCredits': 5}}), isNull);
    expect(QuotaFetch.parseXiaodouUsedPercent({'data': {
      'quota_remaining_amount': 0,
      'window_limit_section': {'usage_exhausted': 'true'},
    }}), 100);
  });

  test('E store malformed entries isolated not brick', () async {
    final base = _rec(AccountChannel.hark, id: 'good2643c').toJson();
    Map<String, Object?> variant(String id, Map<String, Object?> patch) =>
        {...base, 'id': id, 'profileId': 'p-$id', ...patch};
    SharedPreferences.setMockInitialValues({
      'account_agents.accounts.v1': jsonEncode([
        base,
        variant('badproxy', {'proxyUrl': 123}),
        variant('badquota', {'quotaUsedPercent': null, 'quotaPercent': '50', 'quotaSource': null}),
        variant('negrisk', {'riskAcknowledgedMs': -5}),
        variant('badauthsrc', {'authSource': 'verifiedd'}),
        variant('dblquota', {'quotaUsedPercent': 99.9}),
      ]),
    });
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs, vault: AccountVault(storage: _FakeSecure(), prefs: prefs));
    final list = await store.list();
    expect(list.map((a) => a.id), ['good2643c']);
  });

  test('F unknown entry secret variants stripped on save', () async {
    SharedPreferences.setMockInitialValues({
      'account_agents.accounts.v1': jsonEncode([
        {'id': 'unk1', 'channel': 'futurechan', 'label': 'u', 'profileId': 'p-unk1',
         'access_token': 'SECRET1', 'ProxyUrl': 'SECRET2', 'nested': {'refreshToken': 'SECRET3'},
         'authorization': 'SECRET4', 'client_secret': 'SECRET5'},
      ]),
    });
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs, vault: AccountVault(storage: _FakeSecure(), prefs: prefs));
    await store.upsert(AccountRecord(id: 'new2643c', channel: AccountChannel.hark, label: 'n', profileId: 'p-new2643c', createdMs: 1));
    final raw = prefs.getString('account_agents.accounts.v1') ?? '';
    for (final s in ['SECRET1','SECRET2','SECRET3','SECRET4','SECRET5']) {
      expect(raw.contains(s), isFalse, reason: s);
    }
    expect(raw.contains('unk1'), isTrue); // isolation preserved
  });

  test('G batchImport proxyUrl/long label rejected', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs, vault: AccountVault(storage: _FakeSecure(), prefs: prefs));
    await expectLater(
      store.batchImport([AccountRecord(id: 'imp1', channel: AccountChannel.hark, label: 'x', profileId: 'p-imp1', proxyUrl: 'http://u:p@h:1', createdMs: 1)]),
      throwsA(anything));
    await expectLater(
      store.batchImport([AccountRecord(id: 'imp2', channel: AccountChannel.hark, label: 'x' * 600, profileId: 'p-imp2', createdMs: 1)]),
      throwsA(anything));
    expect(await store.list(), isEmpty);
  });

  test('H disableForDeletion outside deletion rejected', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs, vault: AccountVault(storage: _FakeSecure(), prefs: prefs));
    final now = DateTime.now().millisecondsSinceEpoch;
    final seeded = await store.seedForTest(_rec(AccountChannel.hark, id: 'busy2643c').copyWith(busyUntilMs: now + 600000));
    await expectLater(store.disableForDeletion(seeded), throwsA(anything));
    final after = (await store.list()).single;
    expect(after.busyUntilMs, now + 600000);
    expect(after.enabled, isTrue);
  });

  test('I executor dispatch channel required + reservation kind', () async {
    final gate1 = Completer<String>();
    MemberExecutorRegistry.register(MemberExecutor(id: 'bro1', kind: MemberKind.accountChannel, send: (p, {reservation}) => gate1.future));
    MemberExecutorRegistry.register(MemberExecutor(id: 'bro2', kind: MemberKind.accountChannel, send: (p, {reservation}) async => 'two'));
    // no channel: must reject accountChannel dispatch
    expect(() => MemberExecutorRegistry.dispatch('bro2', MemberKind.accountChannel, 'x'), throwsA(anything));
    final f1 = MemberExecutorRegistry.dispatch('bro1', MemberKind.accountChannel, 'x', channel: AccountChannel.hark);
    expect(() => MemberExecutorRegistry.dispatch('bro2', MemberKind.accountChannel, 'x', channel: AccountChannel.hark), throwsA(anything));
    gate1.complete('one');
    expect(await f1, 'one');
    MemberExecutorRegistry.register(MemberExecutor(id: 'ext2643c', kind: MemberKind.externalApi, send: (p, {reservation}) async => 'ext'));
    expect(() => MemberExecutorRegistry.dispatch('ext2643c', MemberKind.externalApi, 'x',
        reservation: const AccountReservation('ext2643c', 'tok', 9999999999999)), throwsA(anything));
  });

  test('J dispatch duplicate id across kinds + same-channel stop-round', () async {
    var calls = <String>[];
    MemberExecutorRegistry.register(MemberExecutor(id: 'dup2643c', kind: MemberKind.externalApi, send: (p, {reservation}) async { calls.add('ext'); return 'ext'; }));
    MemberExecutorRegistry.register(MemberExecutor(id: 'dup2643c', kind: MemberKind.dshBackend, send: (p, {reservation}) async { calls.add('dsh'); return 'dsh'; }));
    RegistryMember m(MemberKind k) => RegistryMember.forTest(id: 'dup2643c', kind: k, label: 'd', executorReady: true);
    final r = await Orchestrator.dispatchTargets([ResolvedTarget(m(MemberKind.externalApi), null), ResolvedTarget(m(MemberKind.dshBackend), null)], 'hi');
    expect(calls.length, 1, reason: '$calls $r');
    // same channel: first errors, second must not send
    calls = [];
    MemberExecutorRegistry.register(MemberExecutor(id: 'sc1', kind: MemberKind.accountChannel, send: (p, {reservation}) async { calls.add('sc1'); throw StateError('429'); }));
    MemberExecutorRegistry.register(MemberExecutor(id: 'sc2', kind: MemberKind.accountChannel, send: (p, {reservation}) async { calls.add('sc2'); return 'ok2'; }));
    _gate({AccountChannel.hark});
    RegistryMember am(String id) => RegistryMember.forTest(id: id, kind: MemberKind.accountChannel, label: id,
        channel: AccountChannel.hark, account: _rec(AccountChannel.hark, id: id), executorReady: true);
    final r2 = await Orchestrator.dispatchTargets(
        [ResolvedTarget(am('sc1'), null, channel: AccountChannel.hark), ResolvedTarget(am('sc2'), null, channel: AccountChannel.hark)], 'hi',
        mode: GroupMode.review);
    expect(calls, ['sc1'], reason: '$r2');
    expect(r2[1].error, isNotNull);
  });

  test('K vault malformed key not false-cleared + mask runes', () async {
    SharedPreferences.setMockInitialValues({
      'account_agents.vault.records.v1': jsonEncode({'victim2643c': 'AAAA', '["victim2643c","cookie:x","extra"]': 'BBBB'}),
    });
    final prefs = await SharedPreferences.getInstance();
    final vault = AccountVault(storage: _FakeSecure(), prefs: prefs);
    await expectLater(vault.deleteAccount('victim2643c'), throwsA(anything));
    expect(AccountVault.mask('ab😀😀😀😀'), '****😀😀😀😀');
  });

  test('M anti-ban identical duplicates + negative risk health', () {
    _gate({AccountChannel.hark});
    final now = DateTime.now().millisecondsSinceEpoch;
    final a = _rec(AccountChannel.hark, id: 'same2643c');
    expect(AntiBanPolicy.pick([a, a], now, channel: AccountChannel.hark)?.id, 'same2643c');
    final neg = _rec(AccountChannel.hark, id: 'neg2643c', risk: -5);
    expect(AntiBanPolicy.usable(neg, now), isFalse);
    expect(AntiBanPolicy.pick([neg], now, channel: AccountChannel.hark), isNull);
  });

  test('N selectable hasProxy false', () {
    _gate({AccountChannel.hark});
    final now = DateTime.now().millisecondsSinceEpoch;
    final m = RegistryMember.forTest(id: 'px2643c', kind: MemberKind.accountChannel, label: 'p',
        channel: AccountChannel.hark, account: _rec(AccountChannel.hark, id: 'px2643c', hasProxy: true), executorReady: true);
    expect(m.selectable(now), isFalse);
  });

  test('R quota interval invalid source not served', () async {
    _gate({AccountChannel.cue});
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs, vault: AccountVault(storage: _FakeSecure(), prefs: prefs));
    final seeded = await store.seedForTest(_rec(AccountChannel.cue, id: 'cue2643c', source: 'fetched'));
    final used = await QuotaFetch.syncQuota(store, seeded, transport: (_) async => jsonEncode({'credits': {'maxRefreshCredits': 100, 'refreshCredits': 90}}));
    expect(used, 10);
    final fresh = (await store.list()).single;
    await store.seedForTest(fresh.copyWith(quotaUsedPercent: 33, quotaSource: 'manual', quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch));
    final again = await QuotaFetch.syncQuota(store, fresh, transport: (_) async => throw StateError('should not fetch'));
    expect(again, isNull);
  });


  test('T export forged fields not exported', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs, vault: AccountVault(storage: _FakeSecure(), prefs: prefs));
    await store.seedForTest(AccountRecord(id: 'exp2643c', channel: AccountChannel.custom, label: 'real',
        profileId: 'p-exp2643c', customSiteOrigin: 'https://real.example.com', createdMs: 1));
    await EncryptedExport.setExportConsent(true);
    final forged = AccountRecord(id: 'exp2643c', channel: AccountChannel.custom, label: 'forged',
        profileId: 'p-exp2643c', customSiteOrigin: 'https://evil.example.com', createdMs: 1);
    // secure: either reject or export stored values; preview must show real
    String encoded;
    try {
      encoded = await EncryptedExport.exportAccounts([forged], 'password-123456');
    } catch (_) {
      return; // rejection acceptable
    }
    // remove existing to allow preview collision check? preview rejects existing id.
    // Instead decode via preview after deleting store record raw
    await prefs.remove('account_agents.accounts.v1');
    final preview = await EncryptedExport.previewImport(encoded, 'password-123456');
    expect(preview.records.single.label, 'real');
    expect(preview.records.single.customSiteOrigin, 'https://real.example.com');
  });

  test('U upsert enabled flip/label empty rejected; malformed known preserved stripped', () async {
    SharedPreferences.setMockInitialValues({
      'account_agents.accounts.v1': jsonEncode([
        {'id': 'mal2643c', 'channel': 'hark', 'label': 123, 'profileId': 'p-mal2643c',
         'access-token': 'SECRET9', 'nested': [{'refresh_token': 'SECRET10'}]},
      ]),
    });
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs, vault: AccountVault(storage: _FakeSecure(), prefs: prefs));
    final seeded = await store.seedForTest(_rec(AccountChannel.hark, id: 'flip2643c'));
    await expectLater(store.upsert(seeded.copyWith(enabled: false)), throwsA(anything));
    await expectLater(
        store.upsert(AccountRecord(id: 'empty2643c', channel: AccountChannel.hark, label: '', profileId: 'p-empty2643c', createdMs: 1)),
        throwsA(anything));
    final raw = prefs.getString('account_agents.accounts.v1') ?? '';
    expect(raw.contains('mal2643c'), isTrue); // 隔离项保留不静默删
    expect(raw.contains('SECRET9'), isFalse);
    expect(raw.contains('SECRET10'), isFalse);
  });

  test('V deletion in-flight guard + anti-ban invalid inputs', () async {
    _gate({AccountChannel.hark});
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final vault = AccountVault(storage: _FakeSecure(), prefs: prefs);
    final store = AccountStore(prefs: prefs, vault: vault);
    final seeded = await store.seedForTest(_rec(AccountChannel.hark, id: 'del2643c'));
    final now = DateTime.now().millisecondsSinceEpoch;
    final reservation = AntiBanPolicy.reserve(seeded, now)!;
    final svc = AccountDeletionService(
      store: store, vault: vault,
      profileDeleter: (_, _) async => true,
      profileExists: (_) async => ProfileExistence.absent,
      mediaExists: (_) async => false,
      mediaDeleter: (_) async => true,
    );
    final receipt = await svc.delete(seeded);
    expect(receipt.complete, isFalse);
    expect(receipt.errors.join(), contains('in_flight'));
    expect((await store.list()).any((a) => a.id == 'del2643c'), isTrue);
    AntiBanPolicy.releaseReservation(reservation.token);
    expect(AntiBanPolicy.reserve(seeded, now, ttlMs: 0), isNull);
    expect(AntiBanPolicy.beginQuotaFetchToken('../bad', channel: AccountChannel.hark), isNull);
    await expectLater(AntiBanPolicy.beginSendPhase(AccountChannel.hark, '../bad'), throwsArgumentError);
  });

  test('W resolve duplicate id account vs external only one target', () async {
    _gate({AccountChannel.hark});
    MemberExecutorRegistry.register(MemberExecutor(id: 'sameid2643c', kind: MemberKind.externalApi, send: (p, {reservation}) async => 'ext'));
    final now = DateTime.now().millisecondsSinceEpoch;
    final accountMember = RegistryMember.forTest(id: 'sameid2643c', kind: MemberKind.accountChannel, label: 'a',
        channel: AccountChannel.hark, account: _rec(AccountChannel.hark, id: 'sameid2643c'), executorReady: true);
    final externalMember = RegistryMember.forTest(id: 'sameid2643c', kind: MemberKind.externalApi, label: 'e', executorReady: true);
    final targets = Orchestrator.resolveTargets([accountMember, externalMember], now);
    expect(targets.length, 1);
    for (final t in targets) { t.release(); }
  });
}
