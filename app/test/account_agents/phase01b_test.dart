// Phase0/1 slice B 负例: vault Keystore 姿势/不可用 fail-closed
// 无明文回退/备份排除/日志脱敏; MULTI_PROFILE 判定 fail-closed;
// WebView 登录-only 面; 删号三处清理钩子(vault+profile 两处,
// store 一处由 AccountDeletionService 协调)。
import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/vault/account_vault.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart';
import 'package:dsh_app/secrets/secure_storage.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

class _FakeSecureStorage extends AppSecureStorage {
  final map = <String, String>{};
  bool failRead = false;
  bool failWrite = false;
  @override
  Future<String?> read({required String key}) async {
    if (failRead) throw StateError('keystore gone: $key');
    return map[key];
  }

  @override
  Future<void> write({required String key, required String? value}) async {
    if (failWrite) throw StateError('keystore gone: $key');
    value == null ? map.remove(key) : map[key] = value;
  }

  @override
  Future<void> delete({required String key}) async => map.remove(key);
}

AccountRecord _rec(
  String id, {
  AccountChannel channel = AccountChannel.hark,
  String? customSiteOrigin,
}) => AccountRecord(
  id: id,
  channel: channel,
  label: 'x',
  profileId: 'profile-$id',
  customSiteOrigin: customSiteOrigin,
  createdMs: 1,
);

void _gate(Set<AccountChannel> channels, int epoch,
    {Set<String> customOrigins = const {}}) {
  AccountChannelGate.rememberForTest(AccountChannelSwitches(
    master: true,
    channels: channels,
    customOrigins: customOrigins,
    loaded: true,
    epoch: epoch,
  ));
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('dsh/account_profiles');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() async {
    // 还原 MULTI_PROFILE 支持态与门,避免污染同进程后续用例。
    messenger.setMockMethodCallHandler(channel, (call) async => true);
    await AccountProfileStoreBridge.isSupported();
    messenger.setMockMethodCallHandler(channel, null);
    _gate(const {}, 9100);
  });

  test('vault 姿势声明与备份排除清单,manifest allowBackup=false', () {
    expect(AccountVault.cipherAlgorithm, 'AES-256-GCM');
    expect(AccountVault.masterKeyBits, 256);
    expect(AccountVault.nonceBytes, 12);
    expect(AccountVault.macBytes, 16);
    expect(AccountVault.plaintextFallback, isFalse);
    expect(AccountVault.backupExcludedKeys,
        containsAll([AccountVault.masterKeyStorageKey, AccountVault.recordsPrefsKey]));
    expect(AccountVault.deletionCleanupPlace, 'vault');
    expect(AccountProfileStoreBridge.deletionCleanupPlaces,
        ['vault', 'webviewProfile', 'store']);
    final manifest =
        File('android/app/src/main/AndroidManifest.xml').readAsStringSync();
    expect(manifest, contains('android:allowBackup="false"'));
  });

  test('安全存储不可用: put/探针 fail-closed, prefs 无明文无记录', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final storage = _FakeSecureStorage()..failRead = true;
    final vault = AccountVault(storage: storage, prefs: prefs);
    expect(await vault.isAvailable(), isFalse);
    await expectLater(vault.requireAvailable(),
        throwsA(predicate((e) => '$e'.contains('VAULT_UNAVAILABLE'))));
    await expectLater(vault.put('acct-b1', 'token', 'super-secret-value'),
        throwsA(predicate((e) => '$e'.contains('VAULT_UNAVAILABLE'))));
    // 无明文回退: prefs 里既无原文也无记录键。
    expect(prefs.getString(AccountVault.recordsPrefsKey), isNull);
    expect(prefs.getKeys().join(), isNot(contains('super-secret-value')));
    // 写失败同理,不缓存未落盘主密钥冒充可用。
    storage.failRead = false;
    storage.failWrite = true;
    expect(await vault.isAvailable(), isFalse);
    expect(storage.map, isEmpty);
  });

  test('有密文无主密钥: VAULT_KEY_MISSING,不生成新钥冒充空库', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final storage = _FakeSecureStorage();
    final vault = AccountVault(storage: storage, prefs: prefs);
    await vault.put('acct-b2', 'token', 'value-1234');
    storage.map.clear(); // 模拟 Keystore 密钥丢失
    final vault2 = AccountVault(storage: storage, prefs: prefs);
    await expectLater(vault2.get('acct-b2', 'token'),
        throwsA(predicate((e) => '$e'.contains('VAULT_KEY_MISSING'))));
    expect(storage.map, isEmpty, reason: '不得生成新主密钥覆盖');
    expect(await vault2.isAvailable(), isFalse);
  });

  test('逐记录 AEAD: 同明文异密文、AAD 串记录/篡改拒绝且不回显', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final vault =
        AccountVault(storage: _FakeSecureStorage(), prefs: prefs);
    const secret = 'tok-live-abcdef123456';
    await vault.put('acct-b3', 'token', secret);
    await vault.put('acct-b3', 'cookie:app.hark.com', secret);
    final raw = prefs.getString(AccountVault.recordsPrefsKey)!;
    expect(raw, isNot(contains(secret)));
    expect(raw, isNot(contains(base64Encode(utf8.encode(secret)))));
    final records = (jsonDecode(raw) as Map).cast<String, String>();
    expect(records.values.toSet(), hasLength(2), reason: '随机 nonce 逐记录');
    expect(await vault.get('acct-b3', 'token'), secret);

    // 串记录: 两条密文互换,AAD 不符必须拒绝。
    final keys = records.keys.toList();
    final swapped = {keys[0]: records[keys[1]]!, keys[1]: records[keys[0]]!};
    await prefs.setString(
        AccountVault.recordsPrefsKey, jsonEncode(swapped));
    await expectLater(
        vault.get('acct-b3', 'token'),
        throwsA(predicate((e) =>
            '$e'.contains('VAULT_RECORD_UNREADABLE') &&
            !'$e'.contains(secret))));

    // 篡改一位密文同样拒绝。
    final tampered = Map.of(records);
    final ct = base64Decode(tampered[keys[0]]!);
    ct[ct.length - 1] ^= 1;
    tampered[keys[0]] = base64Encode(ct);
    await prefs.setString(
        AccountVault.recordsPrefsKey, jsonEncode(tampered));
    await expectLater(vault.get('acct-b3', keys[0].contains('token') ? 'token' : 'cookie:app.hark.com'),
        throwsStateError);
  });

  test('日志脱敏与错误代码折叠', () {
    const secret = 'tok-live-abcdef123456';
    final line = AccountVault.redactForLog(
      'put $secret b64=${base64Encode(utf8.encode(secret))} '
      'Authorization: Bearer abc.def cookie=session=xyz token: hunter2',
      secrets: [secret],
    );
    expect(line, isNot(contains(secret)));
    expect(line, isNot(contains(base64Encode(utf8.encode(secret)))));
    expect(line, isNot(contains('abc.def')));
    expect(line, isNot(contains('hunter2')));
    expect(line, contains('****3456'));
    expect(AccountVault.safeErrorCode(StateError('VAULT_UNAVAILABLE')),
        'VAULT_UNAVAILABLE');
    expect(
        AccountVault.safeErrorCode(StateError('boom $secret')),
        'VAULT_ERROR_REDACTED');
    expect(AccountVault.safeErrorCode(Exception(secret)),
        'VAULT_ERROR_REDACTED');
  });

  test('删号 vault 一处: deleteAccount 后 verifyAccountCleared, 他账号不动',
      () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final vault =
        AccountVault(storage: _FakeSecureStorage(), prefs: prefs);
    await vault.put('acct-b4', 'token', 'v1');
    await vault.put('acct-b4', 'cookie:app.hark.com', 'v2');
    await vault.put('acct-b5', 'token', 'v3');
    expect(await vault.verifyAccountCleared('acct-b4'), isFalse);
    expect(await vault.deleteAccount('acct-b4'), 2);
    expect(await vault.verifyAccountCleared('acct-b4'), isTrue);
    expect(await vault.get('acct-b5', 'token'), 'v3');
  });

  test('MULTI_PROFILE 不支持/探针失败: 判定 fail-closed, create 不达原生建号',
      () async {
    _gate({AccountChannel.hark}, 9101);
    final calls = <String>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call.method);
      if (call.method == 'isSupported') return false;
      return true;
    });
    expect(await AccountProfileStoreBridge.isSupported(), isFalse);
    expect(AccountProfileStoreBridge.multiProfileVerdict,
        MultiProfileVerdict.unsupported);
    await expectLater(
        AccountProfileStoreBridge.create(_rec('acct-b6')),
        throwsA(predicate(
            (e) => '$e'.contains('MULTI_PROFILE_UNSUPPORTED'))));
    expect(calls, isNot(contains('createProfile')));
    expect(() => AccountProfileStoreBridge.loginViewParams(_rec('acct-b6')),
        throwsStateError);

    // 探针抛错(原生未接线)同样不支持,不默认放行。
    messenger.setMockMethodCallHandler(channel, (call) async {
      throw PlatformException(code: 'NO_NATIVE');
    });
    expect(await AccountProfileStoreBridge.isSupported(), isFalse);
    expect(AccountProfileStoreBridge.multiProfileVerdict,
        MultiProfileVerdict.unsupported);
    await expectLater(AccountProfileStoreBridge.requireMultiProfileSupported(),
        throwsStateError);
  });

  test('MULTI_PROFILE 支持: create 先探针后建 profile', () async {
    _gate({AccountChannel.hark}, 9102);
    // 先置不支持态,确保 create 走实测探针而非缓存直通。
    messenger.setMockMethodCallHandler(channel, (call) async => false);
    expect(await AccountProfileStoreBridge.isSupported(), isFalse);
    final calls = <String>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call.method);
      return true;
    });
    await AccountProfileStoreBridge.create(_rec('acct-b7'));
    expect(calls.first, 'isSupported');
    expect(calls, contains('createProfile'));
    expect(AccountProfileStoreBridge.multiProfileVerdict,
        MultiProfileVerdict.supported);
  });

  test('WebView 登录-only 面: 参数声明 + 导航白名单负例', () async {
    _gate({AccountChannel.hark, AccountChannel.custom}, 9103,
        customOrigins: {'https://example.com:8443'});
    messenger.setMockMethodCallHandler(channel, (call) async => true);
    await AccountProfileStoreBridge.isSupported();
    final hark = _rec('acct-b8');
    final params = AccountProfileStoreBridge.loginViewParams(hark);
    expect(params['purpose'], 'login-only');
    expect(params['jsBridge'], isFalse);
    expect(params['loginUrl'], 'https://app.hark.com/');
    await AccountProfileStoreBridge.destroyLoginView(hark);

    bool nav(AccountRecord a, String u) =>
        AccountProfileStoreBridge.isLoginNavigationAllowed(a, u);
    expect(nav(hark, 'https://app.hark.com/login'), isTrue);
    expect(nav(hark, 'https://sub.hark.com/'), isTrue);
    expect(nav(hark, 'https://accounts.google.com/o/oauth2'), isTrue);
    expect(nav(hark, 'http://app.hark.com/'), isFalse);
    expect(nav(hark, 'https://evil.com/'), isFalse);
    expect(nav(hark, 'https://app.hark.com.evil.com/'), isFalse);
    expect(nav(hark, 'https://user@app.hark.com/'), isFalse);
    expect(nav(hark, 'https://app.hark.com:8443/'), isFalse);
    expect(nav(hark, r'https://app.hark.com\@evil.com/'), isFalse);

    final custom = _rec('acct-b9',
        channel: AccountChannel.custom,
        customSiteOrigin: 'https://example.com:8443');
    expect(nav(custom, 'https://example.com:8443/login'), isTrue);
    expect(nav(custom, 'https://example.com/login'), isFalse,
        reason: 'custom origin 端口精确');
    expect(nav(custom, 'https://sub.example.com:8443/'), isFalse);

    // 门关: 导航全拒,登录参数不产出。
    _gate(const {}, 9104);
    expect(nav(hark, 'https://app.hark.com/'), isFalse);
    expect(() => AccountProfileStoreBridge.loginViewParams(hark),
        throwsStateError);
  });

  test('删号 profile 一处: 销毁活面+删+复读 absent, 残留回 false, 关门可清',
      () async {
    _gate(const {}, 9105); // 关门状态下清理不得被门挡
    var exists = 'bound';
    final calls = <String>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call.method);
      return switch (call.method) {
        'existsProfile' => exists,
        'deleteProfile' => () {
            exists = 'absent';
            return true;
          }(),
        _ => true, // destroyWebViews
      };
    });
    expect(
        await AccountProfileStoreBridge.deleteProfileVerified(_rec('acct-b10')),
        isTrue);
    expect(calls, contains('deleteProfile'));

    // 删除后仍 bound(残留): 不报已清。
    exists = 'bound';
    messenger.setMockMethodCallHandler(channel, (call) async {
      return call.method == 'existsProfile' ? exists : true;
    });
    expect(
        await AccountProfileStoreBridge.deleteProfileVerified(_rec('acct-b11')),
        isFalse);

    // 原本 absent: 不调 deleteProfile 也算已清。
    exists = 'absent';
    calls.clear();
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call.method);
      return call.method == 'existsProfile' ? exists : true;
    });
    expect(
        await AccountProfileStoreBridge.deleteProfileVerified(_rec('acct-b12')),
        isTrue);
    expect(calls, isNot(contains('deleteProfile')));
  });
}
