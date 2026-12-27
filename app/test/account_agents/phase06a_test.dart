// Phase6 slice A 负例:gate/egress 严格审查。
// allowsAt 四点验 origin、cache/requireEpoch custom 逐 origin、
// origin 保留域/超长、epoch 上限重开强制关、token/poller
// custom origin 精确撤销、控制器加载交集合并落盘、WebView
// 五路原生出站翻转不供数/畸形响应不冒充空成功/畸形请求
// 不达原生、steps 渠道错配、导航 authority percent 编码。
import 'dart:convert';

import 'package:dsh_app/account_agents/channels/channel_adapter.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

AccountRecord _rec(
  AccountChannel channel, {
  String id = 'acct-06a',
  String? customSiteOrigin,
}) => AccountRecord(
  id: id,
  channel: channel,
  label: 'x',
  profileId: 'profile-$id',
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

var _epoch = 606000;
void _gate(Set<AccountChannel> channels,
    {Set<String> customOrigins = const {}}) {
  AccountChannelGate.rememberForTest(AccountChannelSwitches(
    master: true,
    channels: channels,
    customOrigins: customOrigins,
    loaded: true,
    epoch: ++_epoch,
  ));
}

void _close() {
  AccountChannelGate.rememberForTest(
      AccountChannelSwitches(loaded: true, epoch: ++_epoch));
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('dsh/account_profiles');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  Future<Object?> Function(MethodCall)? handler;

  setUp(() async {
    _close();
    handler = null;
    messenger.setMockMethodCallHandler(
        channel, (call) async => handler == null ? true : await handler!(call));
    await AccountProfileStoreBridge.isSupported();
  });
  tearDown(() async {
    _close();
    handler = (_) async => true;
    await AccountProfileStoreBridge.settlePendingDestroys();
    await AccountProfileStoreBridge.isSupported();
    messenger.setMockMethodCallHandler(channel, null);
    handler = null;
  });

  test('allowsAt: request/poll 带私网明文 origin 同样拒绝', () {
    _gate(const {AccountChannel.hark});
    for (final point in GateInterceptionPoint.values) {
      for (final bad in [
        'http://app.hark.com',
        'https://127.0.0.1',
        'https://10.0.0.1.nip.io',
        'https://home.arpa',
        'https://app.hark.com/path',
      ]) {
        expect(
          AccountChannelGate.allowsAt(point, AccountChannel.hark,
              targetOrigin: bad),
          isFalse,
          reason: '$point $bad',
        );
      }
      expect(
        AccountChannelGate.allowsAt(point, AccountChannel.hark,
            targetOrigin: 'https://app.hark.com'),
        isTrue,
        reason: '$point ok origin',
      );
    }
    // 无 origin:request/poll 可,redirect/nav 不可。
    expect(
        AccountChannelGate.allowsAt(
            GateInterceptionPoint.request, AccountChannel.hark),
        isTrue);
    expect(
        AccountChannelGate.allowsAt(
            GateInterceptionPoint.redirect, AccountChannel.hark),
        isFalse);
  });

  test('cacheUsable/requireEpoch: custom 须逐 origin,负 epoch 拒绝', () {
    _gate(const {AccountChannel.custom},
        customOrigins: const {'https://example.com'});
    final epoch = AccountChannelGate.epoch;
    expect(AccountChannelGate.cacheUsable(AccountChannel.custom, epoch),
        isFalse);
    expect(
        AccountChannelGate.cacheUsable(AccountChannel.custom, epoch,
            targetOrigin: 'https://other.example.com'),
        isFalse);
    expect(
        AccountChannelGate.cacheUsable(AccountChannel.custom, epoch,
            targetOrigin: 'https://example.com'),
        isTrue);
    expect(AccountChannelGate.cacheUsable(AccountChannel.custom, -1,
        targetOrigin: 'https://example.com'), isFalse);
    expect(
      () => AccountChannelGate.requireEpoch(AccountChannel.custom, epoch),
      throwsA(isA<AccountGateClosedException>()),
    );
    AccountChannelGate.requireEpoch(AccountChannel.custom, epoch,
        targetOrigin: 'https://example.com');
  });

  test('isValidCustomOrigin: 保留域/超长主机拒绝,合法带端口放行', () {
    for (final bad in [
      'https://home.arpa',
      'https://foo.home.arpa',
      'https://foo.example',
      'https://foo.localdomain',
      'https://${'a' * 63}.${'b' * 63}.${'c' * 63}.${'d' * 63}.com',
    ]) {
      expect(isValidCustomOrigin(bad), isFalse, reason: bad);
    }
    expect(isValidCustomOrigin('https://example.com:8443'), isTrue);
    expect(isValidCustomOrigin('https://sub.example.co.uk'), isTrue);
  });

  test('epoch 上限: 关闭/撤销可,重开/新增强制全关防旧缓存复活', () {
    const max = AccountChannelSwitches.maxEpoch;
    const open = AccountChannelSwitches(
        master: true,
        channels: {AccountChannel.hark},
        loaded: true,
        epoch: max);
    final closed = open.copyWith(master: false);
    expect(closed.master, isFalse);
    expect(closed.epoch, max);
    final reopened = closed.copyWith(master: true);
    expect(reopened.master, isFalse);
    expect(reopened.channels, isEmpty);
    expect(reopened.allows(AccountChannel.hark), isFalse);

    const custom = AccountChannelSwitches(
        master: true,
        channels: {AccountChannel.custom},
        customOrigins: {'https://a.example.com', 'https://b.example.com'},
        loaded: true,
        epoch: max);
    final revoked =
        custom.copyWith(customOrigins: const {'https://a.example.com'});
    expect(revoked.master, isTrue);
    expect(revoked.customOrigins, {'https://a.example.com'});
    final added = revoked.copyWith(customOrigins: const {
      'https://a.example.com',
      'https://c.example.com',
    });
    expect(added.allows(AccountChannel.custom), isFalse);
  });

  test('token custom origin: 无 origin 即取消,异 origin 撤销不误杀', () {
    _gate(const {AccountChannel.custom}, customOrigins: const {
      'https://a.example.com',
      'https://b.example.com',
    });
    expect(AccountChannelGate.trackInFlight(AccountChannel.custom).isCancelled,
        isTrue);
    final token = AccountChannelGate.trackInFlight(AccountChannel.custom,
        targetOrigin: 'https://a.example.com');
    expect(token.isCancelled, isFalse);
    // 同 epoch 撤销 b:a 的在途不取消。
    AccountChannelGate.rememberForTest(AccountChannelSwitches(
      master: true,
      channels: const {AccountChannel.custom},
      customOrigins: const {'https://a.example.com'},
      loaded: true,
      epoch: AccountChannelGate.epoch,
    ));
    expect(token.isCancelled, isFalse);
    token.throwIfCancelled();
    // 同 epoch 撤销 a:立即取消。
    AccountChannelGate.rememberForTest(AccountChannelSwitches(
      master: true,
      channels: const {AccountChannel.custom},
      loaded: true,
      epoch: AccountChannelGate.epoch,
    ));
    expect(token.isCancelled, isTrue);
  });

  test('poller custom origin: 无 origin 不启动,本 origin 撤销即停', () async {
    _gate(const {AccountChannel.custom}, customOrigins: const {
      'https://a.example.com',
      'https://b.example.com',
    });
    final noOrigin = AccountGatePoller(AccountChannel.custom);
    expect(noOrigin.start(const Duration(milliseconds: 5), () {}), isFalse);

    final poller = AccountGatePoller(AccountChannel.custom,
        targetOrigin: 'https://a.example.com');
    var ticks = 0;
    expect(poller.start(const Duration(milliseconds: 5), () => ticks++),
        isTrue);
    await Future<void>.delayed(const Duration(milliseconds: 30));
    expect(ticks, greaterThan(0));
    // 同 epoch 撤销 b:继续轮询。
    AccountChannelGate.rememberForTest(AccountChannelSwitches(
      master: true,
      channels: const {AccountChannel.custom},
      customOrigins: const {'https://a.example.com'},
      loaded: true,
      epoch: AccountChannelGate.epoch,
    ));
    expect(poller.isRunning, isTrue);
    final before = ticks;
    await Future<void>.delayed(const Duration(milliseconds: 30));
    expect(ticks, greaterThan(before));
    // 同 epoch 撤销 a:立即停。
    AccountChannelGate.rememberForTest(AccountChannelSwitches(
      master: true,
      channels: const {AccountChannel.custom},
      loaded: true,
      epoch: AccountChannelGate.epoch,
    ));
    expect(poller.isRunning, isFalse);
    poller.stop();
  });

  test('控制器加载: 记忆已关交集合并落盘,磁盘旧开态不重启复活', () async {
    _close();
    final memEpoch = AccountChannelGate.epoch;
    SharedPreferences.setMockInitialValues({
      'account_agents.gate.v2': jsonEncode({
        'confirmed': true,
        'master': true,
        'channels': ['hark'],
        'customOrigins': <String>[],
        'epoch': memEpoch - 1,
      }),
    });
    final container = ProviderContainer();
    addTearDown(container.dispose);
    container.read(accountChannelGateProvider);
    await container.read(accountChannelGateProvider.notifier).ready;
    expect(AccountChannelGate.allows(AccountChannel.hark), isFalse);
    final prefs = await SharedPreferences.getInstance();
    final disk = jsonDecode(prefs.getString('account_agents.gate.v2')!) as Map;
    expect(disk['master'], isFalse);
    expect(disk['channels'], isEmpty);
    expect(disk['epoch'], memEpoch);
  });

  test('WebView 出站: 原生在途门翻转五路结果不供数', () async {
    Future<void> flipCase(
      AccountChannel ch,
      Future<Object?> Function() call,
      Object? nativeResult,
      String code,
    ) async {
      _gate({ch});
      handler = (_) async {
        _close();
        return nativeResult;
      };
      await expectLater(
        call(),
        throwsA(predicate((e) => '$e'.contains(code))),
        reason: code,
      );
    }

    await flipCase(
      AccountChannel.hark,
      () => AccountProfileStoreBridge.harkRequest(_rec(AccountChannel.hark),
          method: 'GET', path: '/api/messages'),
      {'status': 200, 'body': '{}'},
      'POST_HARK_GATE_FLIPPED_UNKNOWN',
    );
    await flipCase(
      AccountChannel.cue,
      () => AccountProfileStoreBridge.cueSend(_rec(AccountChannel.cue),
          prompt: 'hi', msgId: 'm1', sentAtMs: 1),
      {'sessionUid': 's1', 'frames': <String>[]},
      'POST_CUE_GATE_FLIPPED_UNKNOWN',
    );
    await flipCase(
      AccountChannel.xiaodou,
      () => AccountProfileStoreBridge.xiaodouSend(
          _rec(AccountChannel.xiaodou),
          prompt: 'hi',
          clearContext: false),
      {'conversationId': 'c1', 'events': <Object?>[]},
      'POST_XIAODOU_GATE_FLIPPED_UNKNOWN',
    );
    await flipCase(
      AccountChannel.cue,
      () => AccountProfileStoreBridge.quotaFetch(_rec(AccountChannel.cue)),
      '{"used":1}',
      'QUOTA_GATE_FLIPPED',
    );
    await flipCase(
      AccountChannel.xiaodou,
      () => AccountProfileStoreBridge.xiaodouRecent(
          _rec(AccountChannel.xiaodou),
          limit: 12),
      <Object?>[],
      'XIAODOU_RECENT_GATE_FLIPPED',
    );
  });

  test('WebView 出站: 畸形原生响应不冒充空成功', () async {
    Future<void> badCase(
      AccountChannel ch,
      Future<Object?> Function() call,
      Object? nativeResult,
    ) async {
      _gate({ch});
      handler = (_) async => nativeResult;
      await expectLater(call(), throwsStateError, reason: '$nativeResult');
    }

    await badCase(
      AccountChannel.hark,
      () => AccountProfileStoreBridge.harkRequest(_rec(AccountChannel.hark),
          method: 'GET', path: '/api/messages'),
      {'status': null, 'body': null},
    );
    await badCase(
      AccountChannel.cue,
      () => AccountProfileStoreBridge.cueSend(_rec(AccountChannel.cue),
          prompt: 'hi', msgId: 'm1', sentAtMs: 1),
      {'sessionUid': 's1', 'frames': [123]},
    );
    await badCase(
      AccountChannel.xiaodou,
      () => AccountProfileStoreBridge.xiaodouSend(
          _rec(AccountChannel.xiaodou),
          prompt: 'hi',
          clearContext: false),
      {
        'conversationId': 'c1',
        'events': [
          [1, 2]
        ],
      },
    );
    await badCase(
      AccountChannel.cue,
      () => AccountProfileStoreBridge.quotaFetch(_rec(AccountChannel.cue)),
      '',
    );
    await badCase(
      AccountChannel.xiaodou,
      () => AccountProfileStoreBridge.xiaodouRecent(
          _rec(AccountChannel.xiaodou),
          limit: 12),
      null,
    );
    await badCase(
      AccountChannel.xiaodou,
      () => AccountProfileStoreBridge.xiaodouRecent(
          _rec(AccountChannel.xiaodou),
          limit: 12),
      [123],
    );
  });

  test('WebView 出站: 畸形请求 PRE 拒绝且零原生调用', () async {
    var calls = 0;
    handler = (_) async {
      calls++;
      return true;
    };
    _gate(const {AccountChannel.hark});
    await expectLater(
      AccountProfileStoreBridge.harkRequest(_rec(AccountChannel.hark),
          method: 'DELETE', path: '/api/messages'),
      throwsStateError,
    );
    await expectLater(
      AccountProfileStoreBridge.harkRequest(_rec(AccountChannel.hark),
          method: 'GET', path: 'https://evil.example.com/api'),
      throwsStateError,
    );
    _gate(const {AccountChannel.cue});
    await expectLater(
      AccountProfileStoreBridge.cueSend(_rec(AccountChannel.cue),
          prompt: '  ', msgId: 'm1', sentAtMs: 1),
      throwsStateError,
    );
    _gate(const {AccountChannel.xiaodou});
    await expectLater(
      AccountProfileStoreBridge.xiaodouRecent(_rec(AccountChannel.xiaodou),
          limit: 0),
      throwsStateError,
    );
    _gate(const {AccountChannel.custom},
        customOrigins: const {'https://example.com'});
    await expectLater(
      AccountProfileStoreBridge.domSend(
          _rec(AccountChannel.custom,
              customSiteOrigin: 'https://example.com'),
          prompt: ''),
      throwsStateError,
    );
    expect(calls, 0);
  });

  test('steps 渠道错配拒绝;导航 authority percent 编码拒绝', () {
    _gate(const {AccountChannel.hark});
    expect(
      () => ChannelFlow.steps(AccountChannel.hark,
          account: _rec(AccountChannel.muse)),
      throwsStateError,
    );
    final hark = _rec(AccountChannel.hark);
    expect(
        AccountProfileStoreBridge.isLoginNavigationAllowed(
            hark, 'https://app.hark.com/login'),
        isTrue);
    expect(
        AccountProfileStoreBridge.isLoginNavigationAllowed(
            hark, 'https://app%2ehark.com/login'),
        isFalse);
    expect(
        AccountProfileStoreBridge.isLoginNavigationAllowed(
            hark, 'https://app.hark.com./login'),
        isFalse);
  });
}
