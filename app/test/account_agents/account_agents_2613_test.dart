// 2.6.13 接线活面修复:H1 捕获白名单/H2 空掩码/H3 id 穿越/
// H5 认证域与 cookie 域分开。
import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/vault/account_vault.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:dsh_app/secrets/secure_storage.dart';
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

AccountRecord _rec({
  String id = 'acct-1',
  AccountChannel channel = AccountChannel.hark,
  bool enabled = false,
  bool authenticated = false,
  bool needsAuth = false,
}) => AccountRecord(
  id: id,
  channel: channel,
  label: 'x',
  profileId: 'profile-1',
  enabled: enabled,
  authenticated: authenticated,
  needsAuth: needsAuth,
  quotaUsedPercent: 10,
  quotaUpdatedMs: DateTime.now().millisecondsSinceEpoch,
  createdMs: 1,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('H3 id 穿越全入口拒绝', () async {
    for (final bad in ['..', '.', '../x', 'a/b', r'a\b', 'a..b', '.hidden', 'a.', '']) {
      expect(isValidAccountId(bad), isFalse, reason: bad);
    }
    expect(isValidAccountId('acct-1_x:y.z'), isTrue);
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(prefs: prefs);
    expect(() => store.upsert(_rec(id: '..')), throwsArgumentError);
    expect(() => store.batchImport([_rec(id: '../evil')]), throwsStateError);
    expect(() => AccountProfileStoreBridge.delete('..', 'acct-1'), throwsArgumentError);
    expect(() => AccountVault(prefs: prefs).put('..', 'cookie:x', 'v'), throwsArgumentError);
  });

  test('H5 认证域与 cookie 域分开', () {
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.dot}, loaded: true, epoch: 9),
    );
    final dot = _rec(channel: AccountChannel.dot);
    final params = AccountProfileStoreBridge.loginViewParams(dot);
    expect(params['allowedHosts'], contains('auth.openai.com'));
    expect(params['cookieDomains'], ['chatgpt.com']);
    expect(channelDescriptors[AccountChannel.cue]!.authHosts, contains('api.manus.im'));
    expect(channelDescriptors[AccountChannel.cue]!.cookieDomains, ['cue.im']);
  });

  test('H1 禁用未认证/needsAuth 可捕获,H2 空掩码抛错不写标记', () async {
    AccountChannelGate.rememberForTest(
      const AccountChannelSwitches(master: true, channels: {AccountChannel.hark}, loaded: true, epoch: 10),
    );
    String? cookieResult;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(
      const MethodChannel('dsh/account_profiles'),
      (call) async => call.method == 'existsProfile' ? 'bound' : cookieResult,
    );
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(
        const MethodChannel('dsh/account_profiles'),
        null,
      ),
    );
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final vault = AccountVault(storage: _FakeSecureStorage(), prefs: prefs);

    // 空掩码:禁用未认证能进捕获,但空 cookie 抛错且不写 vault 标记。
    cookieResult = null;
    await expectLater(
      AccountProfileStoreBridge.captureCookieToVault(account: _rec(), url: 'https://app.hark.com/', vault: vault),
      throwsStateError,
    );
    expect(await vault.has('acct-1', 'cookie:app.hark.com'), isFalse);

    // 非空掩码:禁用 needsAuth 重新登录可捕获并写标记。
    cookieResult = '****abcd';
    final mask = await AccountProfileStoreBridge.captureCookieToVault(
      account: _rec(needsAuth: true),
      url: 'https://app.hark.com/',
      vault: vault,
    );
    expect(mask, '****abcd');
    expect(await vault.has('acct-1', 'cookie:app.hark.com'), isTrue);

    // 启用未认证不可捕获(状态不一致)。
    await expectLater(
      AccountProfileStoreBridge.captureCookieToVault(
        account: _rec(enabled: true),
        url: 'https://app.hark.com/',
        vault: vault,
      ),
      throwsStateError,
    );
  });
}
