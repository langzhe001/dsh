// Slice B 配额/可选死锁:手动额度与启用是本地落盘(零网络),
// 门关/停用/冷却/忙/代理/兄号状态不得拦,否则 muse 可选须
// 手动额度、填额度又须先启用开门,永远 no_selectable_roles。
// 安全全查仍在 selectable/send。本文件覆盖:放松后可填可启、
// 保留守卫(值域/抓取源渠道/抓取额度/CAS/认证风险)、细粒度
// unavailableReason 码、桥接 no_selectable_roles detail 明示。
import 'package:dsh_app/account_agents/executors/member_executors.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/mainchat/account_model_role.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:dsh_app/account_agents/vault/account_vault.dart';
import 'package:dsh_app/secrets/secure_storage.dart';
import 'package:dsh_app/state/account_mainchat_bridge.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

var _epoch = 77000;
void _gate({
  required bool open,
  Set<AccountChannel> channels = const {},
  Set<String> customOrigins = const {},
}) {
  _epoch++;
  AccountChannelGate.rememberForTest(
    AccountChannelSwitches(
      master: open,
      channels: open ? channels : const {},
      customOrigins: open ? customOrigins : const {},
      loaded: true,
      epoch: _epoch,
    ),
  );
}

int _now() => DateTime.now().millisecondsSinceEpoch;

AccountRecord _acct(
  String id,
  AccountChannel channel, {
  bool enabled = true,
  bool authenticated = true,
  AuthSource authSource = AuthSource.verified,
  bool authCookieExact = true,
  bool needsAuth = false,
  int riskAcknowledgedMs = 1,
  int? quota = 10,
  int? quotaUpdatedMs,
  String? quotaSource,
  String? customSiteOrigin,
  bool hasProxy = false,
  String? proxyUrl,
  int cooldownUntilMs = 0,
  int busyUntilMs = 0,
}) => AccountRecord(
  id: id,
  channel: channel,
  label: 'x-$id',
  profileId: 'p-$id',
  customSiteOrigin: customSiteOrigin,
  proxyUrl: proxyUrl,
  hasProxy: hasProxy,
  enabled: enabled,
  authenticated: authenticated,
  authSource: authSource,
  authCookieExact: authCookieExact,
  needsAuth: needsAuth,
  riskAcknowledgedMs: riskAcknowledgedMs,
  quotaUsedPercent: quota,
  quotaUpdatedMs: quota == null ? 0 : (quotaUpdatedMs ?? _now()),
  quotaSource: quotaSource,
  cooldownUntilMs: cooldownUntilMs,
  busyUntilMs: busyUntilMs,
  createdMs: 1,
);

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

Future<AccountStore> _store() async {
  SharedPreferences.setMockInitialValues({});
  final prefs = await SharedPreferences.getInstance();
  return AccountStore(
    prefs: prefs,
    vault: AccountVault(storage: _FakeSecureStorage(), prefs: prefs),
  );
}

RegistryMember _member(AccountRecord a, {bool executorReady = true}) =>
    RegistryMember.forTest(
      id: a.id,
      kind: MemberKind.accountChannel,
      label: a.label,
      channel: a.channel,
      account: a,
      executorReady: executorReady,
    );

String _reason(AccountRecord a, {bool executorReady = true}) =>
    MainChatAccountRoleCatalog.unavailableReason(
      _member(a, executorReady: executorReady),
      _now(),
    );

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  tearDown(() => _gate(open: false));

  group('recordManualQuota local attestation', () {
    test('disabled + gate off: manual quota records, then enable, '
        'then selectable once gate opens (deadlock chain broken)', () async {
      _gate(open: false);
      final store = await _store();
      final seeded = await store.seedForTest(
        _acct('dq-m1', AccountChannel.muse, enabled: false, quota: null),
      );
      // 旧守卫:停用+门关 -> QUOTA_MANUAL_GUARD,额度永远填不了。
      final withQuota = await store.recordManualQuota(seeded, 42);
      expect(withQuota.quotaUsedPercent, 42);
      expect(withQuota.quotaSource, 'manual');
      expect(withQuota.enabled, isFalse);
      // 旧守卫:门关 -> setEnabled 抛错,开门后仍不可选。
      final enabled = await store.setEnabled(withQuota, true);
      expect(enabled.enabled, isTrue);
      // 门仍关:本地 flag 不放行,selectable 依旧 false。
      expect(_member(enabled).selectable(_now()), isFalse);
      expect(_reason(enabled), 'gate_closed');
      _gate(open: true, channels: {AccountChannel.muse});
      expect(_member(enabled).selectable(_now()), isTrue);
    });

    test('cooldown/busy/proxy/sibling-needsAuth do not block '
        'manual quota', () async {
      _gate(open: false);
      final store = await _store();
      await store.seedForTest(
        _acct('dq-sib', AccountChannel.muse, enabled: false, needsAuth: true, quota: null),
      );
      final seeded = await store.seedForTest(
        _acct(
          'dq-m2',
          AccountChannel.muse,
          enabled: false,
          quota: null,
          proxyUrl: 'http://127.0.0.1:9',
          cooldownUntilMs: _now() + 60000,
          busyUntilMs: _now() + 60000,
        ),
      );
      expect(seeded.hasProxy, isTrue);
      final r = await store.recordManualQuota(seeded, 7);
      expect(r.quotaUsedPercent, 7);
      expect(r.quotaSource, 'manual');
    });

    test('kept guards: value range, fetched-source channels, '
        'fresh fetched quota, CAS', () async {
      _gate(open: false);
      final store = await _store();
      final muse = await store.seedForTest(
        _acct('dq-m3', AccountChannel.muse, enabled: false, quota: null),
      );
      await expectLater(
        store.recordManualQuota(muse, 101),
        throwsA(predicate((e) => '$e'.contains('QUOTA_VALUE_INVALID'))),
      );
      await expectLater(
        store.recordManualQuota(muse, -1),
        throwsA(predicate((e) => '$e'.contains('QUOTA_VALUE_INVALID'))),
      );
      for (final ch in [
        AccountChannel.cue,
        AccountChannel.xiaodou,
        AccountChannel.gemini,
        AccountChannel.dot,
      ]) {
        final a = await store.seedForTest(
          _acct('dq-${ch.name}', ch, enabled: false, quota: null),
        );
        await expectLater(
          store.recordManualQuota(a, 10),
          throwsA(
            predicate((e) => '$e'.contains('QUOTA_MANUAL_NOT_ALLOWED')),
          ),
          reason: ch.name,
        );
      }
      final hark = await store.seedForTest(
        _acct(
          'dq-h1',
          AccountChannel.hark,
          enabled: false,
          quota: 30,
          quotaSource: 'fetched',
        ),
      );
      await expectLater(
        store.recordManualQuota(hark, 10),
        throwsA(predicate((e) => '$e'.contains('QUOTA_FETCHED_NOT_MANUAL'))),
      );
      await expectLater(
        store.recordManualQuota(muse, 10, expectedQuotaUpdatedMs: 12345),
        throwsA(predicate((e) => '$e'.contains('QUOTA_CAS_CONFLICT'))),
      );
      // CAS 对上则放行。
      final ok = await store.recordManualQuota(
        muse,
        10,
        expectedQuotaUpdatedMs: muse.quotaUpdatedMs,
      );
      expect(ok.quotaUsedPercent, 10);
    });
  });

  group('setEnabled local flag', () {
    test('gate off + custom origin not opted in: enable records; '
        'selectable still gate-checked', () async {
      _gate(open: false);
      final store = await _store();
      final seeded = await store.seedForTest(
        _acct(
          'dq-u1',
          AccountChannel.custom,
          enabled: false,
          customSiteOrigin: 'https://example.com',
        ),
      );
      final enabled = await store.setEnabled(seeded, true);
      expect(enabled.enabled, isTrue);
      expect(_member(enabled).selectable(_now()), isFalse);
      // 门开但 origin 未 opt-in:仍不可选且原因明示。
      _gate(open: true, channels: {AccountChannel.custom});
      expect(_member(enabled).selectable(_now()), isFalse);
      expect(_reason(enabled), 'custom_origin_not_opted_in');
      _gate(
        open: true,
        channels: {AccountChannel.custom},
        customOrigins: {'https://example.com'},
      );
      expect(_member(enabled).selectable(_now()), isTrue);
    });

    test('kept guards: unauthenticated / needsAuth / risk '
        'unacknowledged cannot enable even gate-off; disable always', () async {
      _gate(open: false);
      final store = await _store();
      final unauth = await store.seedForTest(
        _acct(
          'dq-m4',
          AccountChannel.muse,
          enabled: false,
          authenticated: false,
          authSource: AuthSource.none,
          authCookieExact: false,
          quota: null,
        ),
      );
      await expectLater(
        store.setEnabled(unauth, true),
        throwsA(predicate((e) => '$e'.contains('ACCOUNT_ENABLE_GUARD'))),
      );
      final needsAuth = await store.seedForTest(
        _acct('dq-m5', AccountChannel.muse, enabled: false, needsAuth: true, quota: null),
      );
      await expectLater(
        store.setEnabled(needsAuth, true),
        throwsA(predicate((e) => '$e'.contains('ACCOUNT_ENABLE_GUARD'))),
      );
      final noRisk = await store.seedForTest(
        _acct('dq-m6', AccountChannel.muse, enabled: false, riskAcknowledgedMs: 0),
      );
      await expectLater(
        store.setEnabled(noRisk, true),
        throwsA(predicate((e) => '$e'.contains('ACCOUNT_ENABLE_GUARD'))),
      );
      // 停用随时可(门关亦然)。
      final on = await store.seedForTest(_acct('dq-m7', AccountChannel.muse));
      expect((await store.setEnabled(on, false)).enabled, isFalse);
    });
  });

  group('unavailableReason granular codes', () {
    setUp(
      () => _gate(
        open: true,
        channels: {
          AccountChannel.muse,
          AccountChannel.hark,
          AccountChannel.cue,
          AccountChannel.xiaodou,
          AccountChannel.custom,
          AccountChannel.dot,
        },
        customOrigins: {'https://example.com'},
      ),
    );

    test('healthy muse/hark selectable; hark warn quota still selectable', () {
      expect(_member(_acct('dq-r0', AccountChannel.muse)).selectable(_now()), isTrue);
      expect(
        _member(_acct('dq-r0h', AccountChannel.hark, quota: 90)).selectable(_now()),
        isTrue,
      );
    });

    test('account qualification codes', () {
      final cases = <(AccountRecord, String)>[
        (_acct('dq-r1', AccountChannel.muse, enabled: false), 'account_disabled'),
        (
          _acct('dq-r2', AccountChannel.muse, riskAcknowledgedMs: 0),
          'risk_not_acknowledged',
        ),
        (
          _acct('dq-r3', AccountChannel.muse, enabled: false, needsAuth: true, quota: null),
          'needs_auth',
        ),
        (
          _acct(
            'dq-r4',
            AccountChannel.muse,
            authenticated: false,
            authSource: AuthSource.none,
            authCookieExact: false,
          ),
          'not_authenticated',
        ),
        (
          _acct(
            'dq-r5',
            AccountChannel.muse,
            authSource: AuthSource.userAttested,
            authCookieExact: false,
          ),
          'auth_not_verified',
        ),
        (_acct('dq-r6', AccountChannel.muse, hasProxy: true), 'proxy_not_wired'),
        (
          _acct('dq-r7', AccountChannel.muse, cooldownUntilMs: _now() + 60000),
          'cooldown',
        ),
        (
          _acct('dq-r8', AccountChannel.muse, busyUntilMs: _now() + 60000),
          'busy',
        ),
      ];
      for (final (a, code) in cases) {
        expect(_member(a).selectable(_now()), isFalse, reason: code);
        expect(_reason(a), code, reason: a.id);
      }
    });

    test('quota codes: unknown/stale/wrong-source, muse warn, exhausted', () {
      final cases = <(AccountRecord, String)>[
        (_acct('dq-q1', AccountChannel.muse, quota: null), 'quota_unknown'),
        (
          _acct(
            'dq-q2',
            AccountChannel.muse,
            quota: 10,
            quotaUpdatedMs: _now() - 25 * 3600 * 1000,
          ),
          'quota_unknown',
        ),
        (
          _acct('dq-q3', AccountChannel.muse, quota: 10, quotaSource: 'fetched'),
          'quota_unknown',
        ),
        (_acct('dq-q4', AccountChannel.muse, quota: 85), 'quota_at_or_over_warn'),
        (_acct('dq-q5', AccountChannel.muse, quota: 99), 'quota_at_or_over_warn'),
        (_acct('dq-q6', AccountChannel.muse, quota: 100), 'quota_exhausted'),
        (_acct('dq-q7', AccountChannel.hark, quota: 100), 'quota_exhausted'),
        (_acct('dq-q8', AccountChannel.hark, quota: null), 'quota_unknown'),
      ];
      for (final (a, code) in cases) {
        expect(_member(a).selectable(_now()), isFalse, reason: code);
        expect(_reason(a), code, reason: a.id);
      }
    });

    test('channel/gate/executor/custom-origin codes', () {
      expect(_reason(_acct('dq-c1', AccountChannel.dot)), 'channel_not_wired');
      expect(
        _reason(_acct('dq-c2', AccountChannel.muse), executorReady: false),
        'executor_not_ready',
      );
      expect(
        _reason(
          _acct(
            'dq-c3',
            AccountChannel.custom,
            customSiteOrigin: 'https://other.example.com',
          ),
        ),
        'custom_origin_not_opted_in',
      );
      _gate(open: true, channels: {AccountChannel.hark});
      expect(_reason(_acct('dq-c4', AccountChannel.muse)), 'gate_closed');
    });

    test('reservation -> busy; quarantine -> channel_quarantined', () async {
      final a = _acct('dq-b1', AccountChannel.muse);
      final reservation = AntiBanPolicy.reserve(a, _now());
      expect(reservation, isNotNull);
      try {
        expect(_member(a).selectable(_now()), isFalse);
        expect(_reason(a), 'busy');
      } finally {
        AntiBanPolicy.releaseReservation(reservation!.token);
      }
      expect(_member(a).selectable(_now()), isTrue);

      SharedPreferences.setMockInitialValues({});
      final token = await AntiBanPolicy.quarantineChannelToken(
        AccountChannel.muse,
      );
      try {
        expect(_member(a).selectable(_now()), isFalse);
        expect(_reason(a), 'channel_quarantined');
      } finally {
        await AntiBanPolicy.clearQuarantine(AccountChannel.muse, token);
      }
      expect(_member(a).selectable(_now()), isTrue);
    });
  });

  group('bridge no_selectable_roles detail', () {
    test('detail lists each role id:reason; nothing registered', () async {
      _gate(
        open: true,
        channels: {AccountChannel.muse, AccountChannel.hark},
      );
      final accounts = [
        _acct('dq-bm', AccountChannel.muse, enabled: false),
        _acct('dq-bh', AccountChannel.hark, quota: null),
      ];
      final registered = <String>[];
      final adapter = MainChatAccountRoleAdapter(
        loadAccounts: () async => accounts,
        bootstrapExecutors: (list) {
          for (final a in list) {
            registered.add(a.id);
            MemberExecutorRegistry.register(
              MemberExecutor(
                id: a.id,
                kind: MemberKind.accountChannel,
                channel: a.channel,
                send: (prompt, {reservation}) async => 'ok',
                sendWithAccepted:
                    (prompt, {reservation, required onAccepted}) async {
                      await onAccepted();
                      return 'ok';
                    },
              ),
            );
          }
        },
      );
      addTearDown(() {
        for (final id in registered) {
          MemberExecutorRegistry.unregister(id, MemberKind.accountChannel);
        }
      });
      var routeCalls = 0;
      final bridge = AccountMainChatBridge(
        registerRoute: (draft) async {
          routeCalls++;
          return 'custom-account-channels';
        },
        adapter: adapter,
      );
      // catalogRoles 全目录含不可用+原因;selectableRoles 为空。
      final all = await bridge.catalogRoles();
      expect(all.map((r) => '${r.id}:${r.unavailableReason}'), [
        'account:muse:dq-bm:account_disabled',
        'account:hark:dq-bh:quota_unknown',
      ]);
      expect(await bridge.selectableRoles(), isEmpty);
      Object? error;
      try {
        await bridge.start();
      } catch (e) {
        error = e;
      }
      expect(error, isA<MainChatAccountRoleException>());
      final ex = error! as MainChatAccountRoleException;
      expect(ex.code, 'no_selectable_roles');
      expect(
        ex.detail,
        'account:muse:dq-bm:account_disabled,'
        'account:hark:dq-bh:quota_unknown',
      );
      expect(routeCalls, 0);
      expect(bridge.running, isFalse);
    });

    test('no accounts at all -> detail no_roles', () async {
      _gate(open: true, channels: {AccountChannel.muse});
      final bridge = AccountMainChatBridge(
        registerRoute: (draft) async => 'custom-account-channels',
        adapter: MainChatAccountRoleAdapter(loadAccounts: () async => const []),
      );
      Object? error;
      try {
        await bridge.start();
      } catch (e) {
        error = e;
      }
      final ex = error! as MainChatAccountRoleException;
      expect(ex.code, 'no_selectable_roles');
      expect(ex.detail, 'no_roles');
      expect(bridge.running, isFalse);
    });
  });
}
