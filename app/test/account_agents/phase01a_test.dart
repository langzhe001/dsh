// Phase0/1 slice A 负例:provider 契约+能力描述符、gate 四拦截点
// 默认全关、取消在途/停轮询、账号 CRUD 存在性语义。
import 'dart:async';

import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/registry/account_registry.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/vault/account_vault.dart';
import 'package:dsh_app/secrets/secure_storage.dart';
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

AccountRecord _fresh(String id, {AccountChannel channel = AccountChannel.hark}) =>
    AccountRecord(
      id: id,
      channel: channel,
      label: 'x-$id',
      profileId: 'p-$id',
      customSiteOrigin:
          channel == AccountChannel.custom ? 'https://example.com' : null,
      createdMs: 1,
    );

var _epoch = 100;
void _gate({required bool open, Set<AccountChannel> channels = const {AccountChannel.hark}}) {
  _epoch++;
  AccountChannelGate.rememberForTest(AccountChannelSwitches(
    master: open,
    channels: open ? channels : const {},
    customOrigins: open ? const {'https://example.com'} : const {},
    loaded: true,
    epoch: _epoch,
  ));
}

Future<AccountStore> _store() async {
  SharedPreferences.setMockInitialValues({});
  final prefs = await SharedPreferences.getInstance();
  return AccountStore(prefs: prefs, vault: AccountVault(storage: _FakeSecure(), prefs: prefs));
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() {
    AccountProviderRegistry.clearForTest();
    _gate(open: false);
  });
  tearDown(() {
    AccountProviderRegistry.clearForTest();
    _gate(open: false);
  });

  test('gate default all-off: four interception points all block', () {
    // 未加载态同样全关。
    AccountChannelGate.rememberForTest(const AccountChannelSwitches());
    for (final point in GateInterceptionPoint.values) {
      for (final c in AccountChannel.values) {
        expect(AccountChannelGate.allowsAt(point, c), isFalse, reason: '$point/$c');
        expect(
          () => AccountChannelGate.requireAt(point, c),
          throwsA(isA<AccountGateClosedException>()),
        );
      }
    }
    _gate(open: false);
    for (final point in GateInterceptionPoint.values) {
      expect(AccountChannelGate.allowsAt(point, AccountChannel.hark), isFalse);
    }
  });

  test('gate open: redirect/nav reject private/plaintext origin, stale epoch blocks', () {
    _gate(open: true);
    final epoch = AccountChannelGate.epoch;
    expect(AccountChannelGate.allowsAt(GateInterceptionPoint.request, AccountChannel.hark), isTrue);
    expect(
      AccountChannelGate.allowsAt(GateInterceptionPoint.redirect, AccountChannel.hark,
          targetOrigin: 'https://app.hark.com'),
      isTrue,
    );
    for (final bad in ['http://app.hark.com', 'https://127.0.0.1', 'https://localhost', 'https://10.0.0.1.nip.io']) {
      expect(
        AccountChannelGate.allowsAt(GateInterceptionPoint.redirect, AccountChannel.hark, targetOrigin: bad),
        isFalse,
        reason: bad,
      );
      expect(
        AccountChannelGate.allowsAt(GateInterceptionPoint.webviewNavigation, AccountChannel.hark, targetOrigin: bad),
        isFalse,
        reason: bad,
      );
    }
    // 代际翻转(关后重开)后旧 epoch 四处全拦。
    _gate(open: false);
    _gate(open: true);
    for (final point in GateInterceptionPoint.values) {
      expect(
        AccountChannelGate.allowsAt(point, AccountChannel.hark, capturedEpoch: epoch),
        isFalse,
        reason: '$point stale epoch',
      );
    }
    // custom:渠道开但 origin 未 opt-in 拦;opt-in 后放行。
    _gate(open: true, channels: const {AccountChannel.custom});
    expect(
      AccountChannelGate.allowsAt(GateInterceptionPoint.request, AccountChannel.custom,
          targetOrigin: 'https://evil.example.com'),
      isFalse,
    );
    expect(
      AccountChannelGate.allowsAt(GateInterceptionPoint.request, AccountChannel.custom,
          targetOrigin: 'https://example.com'),
      isTrue,
    );
    expect(AccountChannelGate.allowsAt(GateInterceptionPoint.request, AccountChannel.custom), isFalse);
  });

  test('cancel in-flight: token cancelled on close and on epoch flip', () async {
    // 门关创建即已取消。
    final closed = AccountChannelGate.trackInFlight(AccountChannel.hark);
    expect(closed.isCancelled, isTrue);
    expect(() => closed.throwIfCancelled(), throwsA(isA<AccountGateClosedException>()));

    _gate(open: true);
    final token = AccountChannelGate.trackInFlight(AccountChannel.hark);
    expect(token.isCancelled, isFalse);
    token.throwIfCancelled(); // 不抛
    _gate(open: false);
    expect(token.isCancelled, isTrue);
    await token.onCancel;

    // 关后重开:旧代际令牌不复活。
    _gate(open: true);
    final token2 = AccountChannelGate.trackInFlight(AccountChannel.hark);
    _gate(open: false);
    _gate(open: true);
    expect(token2.isCancelled, isTrue);
    expect(() => token2.throwIfCancelled(), throwsA(isA<AccountGateClosedException>()));
  });

  test('poller: gate closed never starts; flip stops polling', () async {
    final poller = AccountGatePoller(AccountChannel.hark);
    var ticks = 0;
    expect(poller.start(const Duration(milliseconds: 5), () => ticks++), isFalse);
    await Future<void>.delayed(const Duration(milliseconds: 30));
    expect(ticks, 0);
    expect(poller.isRunning, isFalse);

    _gate(open: true);
    expect(poller.start(const Duration(milliseconds: 5), () => ticks++), isTrue);
    await Future<void>.delayed(const Duration(milliseconds: 40));
    expect(ticks, greaterThan(0));
    _gate(open: false);
    expect(poller.isRunning, isFalse);
    final stoppedAt = ticks;
    await Future<void>.delayed(const Duration(milliseconds: 30));
    expect(ticks, stoppedAt);
    poller.stop();
  });

  test('capability descriptors: conservative defaults, all channels covered', () {
    expect(defaultCapabilityDescriptors.keys.toSet(), AccountChannel.values.toSet());
    for (final d in defaultCapabilityDescriptors.values) {
      expect(d.approval, ApprovalCapability.none, reason: d.channel.name);
      expect(d.proxy, isNot(ProxyCapability.bindable), reason: d.channel.name);
      expect(d.experimental, isTrue, reason: d.channel.name);
    }
    expect(AccountProviderRegistry.capabilityFor(AccountChannel.cue).quota, QuotaCapability.fetched);
    expect(AccountProviderRegistry.capabilityFor(AccountChannel.xiaodou).quota, QuotaCapability.fetched);
    expect(AccountProviderRegistry.capabilityFor(AccountChannel.hark).quota, QuotaCapability.manual);
    expect(AccountProviderRegistry.capabilityFor(AccountChannel.gemini).manualOnly, isTrue);
    expect(AccountProviderRegistry.capabilityFor(AccountChannel.custom).login, LoginCapability.customSite);
  });

  test('provider contract: gate closed rejects connect/send/subscribe, status reports closed', () async {
    final store = await _store();
    await store.create(_fresh('a1'));
    AccountProviderRegistry.register(StoreAccountChannelProvider(AccountChannel.hark, store));

    // 本地元数据可读,出站面全拒。
    expect((await AccountProviderRegistry.listAccounts(AccountChannel.hark)).map((a) => a.id), ['a1']);
    final status = await AccountProviderRegistry.getStatus(AccountChannel.hark);
    expect(status.state, ProviderConnectionState.gateClosed);
    expect(status.accountCount, 1);
    expect(status.selectableCount, 0);
    await expectLater(
      AccountProviderRegistry.connect(AccountChannel.hark),
      throwsA(isA<AccountGateClosedException>()),
    );
    await expectLater(
      AccountProviderRegistry.send(AccountChannel.hark, 'a1', 'hi'),
      throwsA(isA<AccountGateClosedException>()),
    );
    await expectLater(
      AccountProviderRegistry.subscribe(AccountChannel.hark).first,
      throwsA(isA<AccountGateClosedException>()),
    );
  });

  test('provider contract: gate open but executor unregistered send fails honestly', () async {
    final store = await _store();
    await store.create(_fresh('a2'));
    final provider = StoreAccountChannelProvider(AccountChannel.hark, store);
    AccountProviderRegistry.register(provider);
    _gate(open: true);
    final status = await provider.connect();
    expect(status.state, ProviderConnectionState.unavailable); // 未认证/执行器未就绪
    await expectLater(provider.send('a2', 'hi'), throwsA(isA<StateError>()));
    await expectLater(provider.send('missing', 'hi'), throwsA(isA<StateError>()));
    await expectLater(provider.send('../evil', 'hi'), throwsA(isA<ArgumentError>()));
    // subscribe:门翻转关流并先发 gateClosed。
    final events = <AccountProviderEvent>[];
    final done = Completer<void>();
    provider.subscribe().listen(events.add, onDone: done.complete);
    _gate(open: false);
    await done.future.timeout(const Duration(seconds: 2));
    expect(events.map((e) => e.kind), contains(AccountProviderEventKind.gateClosed));
  });

  test('provider registry: duplicate register and unregistered rejected', () async {
    final store = await _store();
    AccountProviderRegistry.register(StoreAccountChannelProvider(AccountChannel.hark, store));
    expect(
      () => AccountProviderRegistry.register(StoreAccountChannelProvider(AccountChannel.hark, store)),
      throwsA(isA<StateError>()),
    );
    _gate(open: true, channels: const {AccountChannel.cue});
    await expectLater(
      AccountProviderRegistry.connect(AccountChannel.cue),
      throwsA(isA<StateError>()),
    );
    // 门关优先于未注册:默认全关语义不被未注册掩盖。
    _gate(open: false);
    await expectLater(
      AccountProviderRegistry.connect(AccountChannel.cue),
      throwsA(isA<AccountGateClosedException>()),
    );
  });

  test('account CRUD: create/read/update existence semantics', () async {
    final store = await _store();
    final created = await store.create(_fresh('c1'));
    expect(created.id, 'c1');
    expect(await store.exists('c1'), isTrue);
    expect((await store.getById('c1'))?.label, 'x-c1');
    expect(await store.getById('nope'), isNull);
    await expectLater(store.getById('../evil'), throwsA(isA<ArgumentError>()));
    // create 不覆盖既有。
    await expectLater(store.create(_fresh('c1')), throwsA(isA<StateError>()));
    // update 不静默新建;更新既有走 upsert 守卫(改 label 合法)。
    await expectLater(store.update(_fresh('ghost')), throwsA(isA<StateError>()));
    final updated = await store.update(created.copyWith(label: 'renamed'));
    expect(updated.label, 'renamed');
    expect((await store.getById('c1'))?.label, 'renamed');
    // update 不得伪造启用/认证转移。
    await expectLater(
      store.update(updated.copyWith(enabled: true)),
      throwsA(isA<StateError>()),
    );
    // listByChannel 过滤。
    await store.create(_fresh('c2', channel: AccountChannel.cue));
    expect((await store.listByChannel(AccountChannel.hark)).map((a) => a.id), ['c1']);
    expect((await store.listByChannel(AccountChannel.cue)).map((a) => a.id), ['c2']);
    expect(await store.listByChannel(AccountChannel.muse), isEmpty);
  });
}
