// 2.6.44 A 切片负例:A5 account_store 剥秘密已知条目当轮
// 供数、A6 删除 TOCTOU(reserve/额度/相位查删除集)、
// A4 custom 私网 Dart 向量 + native 镜像源码断言;
// A1/A2/A3/A7 native 源码断言(行为须真机/原生测试)。
import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/account_agents/channels/hark_sender.dart';
import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:dsh_app/account_agents/vault/account_vault.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart'
    show ProfileExistence;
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

AccountRecord _rec(String id) => AccountRecord(
  id: id,
  channel: AccountChannel.hark,
  label: 'x',
  profileId: 'p-$id',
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

void main() {
  setUp(() { AccountChannelGate.rememberForTest(AccountChannelSwitches(master: true, channels: const {AccountChannel.hark, AccountChannel.cue}, loaded: true, epoch: 9000)); });
  TestWidgetsFlutterBinding.ensureInitialized();

  test('A5 known entry with secret served on first list, secret stripped', () async {
    final entry = {
      ..._rec('a5known').toJson(),
      'access_token': 'SECRET-A5',
      'nested': {'refreshToken': 'SECRET-A5-NESTED'},
    };
    SharedPreferences.setMockInitialValues({
      'account_agents.accounts.v1': jsonEncode([entry]),
    });
    final prefs = await SharedPreferences.getInstance();
    final store = AccountStore(
      prefs: prefs,
      vault: AccountVault(storage: _FakeSecure(), prefs: prefs),
    );
    final first = await store.list();
    expect(first.map((a) => a.id), ['a5known']);
    final raw = prefs.getString('account_agents.accounts.v1') ?? '';
    expect(raw.contains('SECRET-A5'), isFalse);
    expect(raw.contains('access_token'), isFalse);
    // Second list still serves it (no disappear/reappear flip).
    expect((await store.list()).map((a) => a.id), ['a5known']);
  });

  test('A6 reserve/quota/send-phase rejected while deletion in flight', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final vault = AccountVault(storage: _FakeSecure(), prefs: prefs);
    final store = AccountStore(prefs: prefs, vault: vault);
    final account = await store.seedForTest(_rec('a6del'));
    final now = DateTime.now().millisecondsSinceEpoch;
    // Sanity: usable snapshot reserves before deletion; release it.
    final before = AntiBanPolicy.reserve(account, now);
    expect(before, isNotNull);
    AntiBanPolicy.releaseReservation(before!.token);

    var reserveDuring = 'unset';
    var quotaDuring = 'unset';
    var phaseDuring = 'unset';
    final svc = AccountDeletionService(
      store: store,
      vault: vault,
      profileExists: (_) async {
        // Runs after disable persisted, deletion permit held:
        // every new in-flight claim must be refused (TOCTOU).
        reserveDuring =
            AntiBanPolicy.reserve(
                  account,
                  DateTime.now().millisecondsSinceEpoch,
                ) ==
                null
            ? 'rejected'
            : 'accepted';
        quotaDuring =
            AntiBanPolicy.beginQuotaFetchToken(
                  account.id,
                  channel: account.channel,
                ) ==
                null
            ? 'rejected'
            : 'accepted';
        try {
          await AntiBanPolicy.beginSendPhase(account.channel, account.id);
          phaseDuring = 'accepted';
        } catch (_) {
          phaseDuring = 'rejected';
        }
        return ProfileExistence.absent;
      },
      profileDeleter: (_, _) async => true,
      mediaApplicable: false,
    );
    final receipt = await svc.delete(account);
    expect(reserveDuring, 'rejected');
    expect(quotaDuring, 'rejected');
    expect(phaseDuring, 'rejected');
    expect(receipt.complete, isTrue, reason: '${receipt.errors}');
    expect(await store.list(), isEmpty);
  });

  test('A6 pre-existing reservation blocks deletion, record retained', () async {
    SharedPreferences.setMockInitialValues({});
    final prefs = await SharedPreferences.getInstance();
    final vault = AccountVault(storage: _FakeSecure(), prefs: prefs);
    final store = AccountStore(prefs: prefs, vault: vault);
    final account = await store.seedForTest(_rec('a6busy'));
    final reservation = AntiBanPolicy.reserve(
      account,
      DateTime.now().millisecondsSinceEpoch,
    );
    expect(reservation, isNotNull);
    final svc = AccountDeletionService(
      store: store,
      vault: vault,
      profileExists: (_) async => ProfileExistence.absent,
      profileDeleter: (_, _) async => true,
      mediaApplicable: false,
    );
    final receipt = await svc.delete(account);
    expect(receipt.complete, isFalse);
    expect(receipt.errors.join(','), contains('in_flight'));
    final after = (await store.list()).single;
    expect(after.enabled, isTrue);
    AntiBanPolicy.releaseReservation(reservation!.token);
  });

  test('A4 custom private-host vectors rejected Dart side', () {
    for (final o in [
      'https://127.0.0.1.nip.io',
      'https://127-0-0-1.sslip.io',
      'https://10.0.0.1.example.com',
      'https://lvh.me',
      'https://sub.lvh.me',
      'https://localtest.me',
      'https://0x7f000001.example.com',
      'https://xn--api.example.com',
      'https://api.xn--example.com',
      'https://192-168-1-1.example.com',
      'https://foo.xip.io',
      'https://foo.traefik.me',
      'https://foo.local.gd',
    ]) {
      expect(isValidCustomOrigin(o), isFalse, reason: o);
    }
    expect(isValidCustomOrigin('https://api.example.com'), isTrue);
    expect(isValidCustomOrigin('https://api.example.com:8443'), isTrue);
  });

  test('A1/A2/A3/A4/A7 native source guards present', () {
    final kt = File(
      'android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/'
      'account_agents/AccountProfilePlugin.kt',
    ).readAsStringSync();
    // A1 register stale filter is channel/profile/origin exact.
    expect(
      kt.contains('originMatches(entry.channel, old.origin, entry.origin)'),
      isTrue,
    );
    // A2 tombstone ack records pending guard (both branches use
    // getOrPut on wantKey; ack no longer removes pending).
    expect(kt.contains('pendingDestroys.remove(wantKey)\n                        return true'), isFalse);
    // A3 backoff + cap + retain state in both teardown paths.
    expect(kt.contains('teardownCapExhausted'), isTrue);
    expect(kt.contains('600_000L'), isTrue);
    expect(kt.contains('30_000L'), isTrue);
    // A4 native private-host mirror incl xn-- and wildcard DNS.
    expect(kt.contains('h.contains("xn--")'), isTrue);
    expect(kt.contains('.nip.io'), isTrue);
    expect(kt.contains('.sslip.io'), isTrue);
    expect(kt.contains('lvh.me'), isTrue);
    // A7 link href property rel+data check and rel setter wrap.
    expect(kt.contains("spec[0]==='HTMLLinkElement'"), isTrue);
    expect(kt.contains('HTMLLinkElement.rel'), isTrue);
  });

  // C3/C5 slice iii 负例:信封 sender=system 在 patch id
  // 缺失/不符时双 id 墓碑,干净重放同 id 不洗白;未知枚举
  // 角色 fail-closed;C5 native DOM 码 >=8 且 cov>=8 单独达阈。
  test('C3 hark envelope tombstone + unknown role fail-closed', () async {
    Future<bool> run(List<Map<String, dynamic>> patches) async {
      var polls = 0;
      Future<(int, String)> transport(
        AccountRecord a, {
        required String method,
        required String path,
        Map<String, String> query = const {},
        String? body,
      }) async {
        if (path.endsWith('/conversations/main')) {
          return (200, jsonEncode({'conversationId': 'cid'}));
        }
        if (path.endsWith('/messages/send')) return (200, '{}');
        polls++;
        final frames = polls == 1
            ? [
                jsonEncode({
                  'type': 'snapshot',
                  'data': {'messages': []}
                })
              ]
            : [
                jsonEncode({
                  'type': 'patches',
                  'data': [patches[polls - 2 < patches.length ? polls - 2 : patches.length - 1]]
                })
              ];
        return (200, jsonEncode({'frames': frames}));
      }

      try {
        await HarkSender.sendOnce(_rec('c3x'), 'hi',
            transport: transport,
            pollDeadline: const Duration(milliseconds: 150),
            pollInterval: const Duration(milliseconds: 1));
        return true;
      } on HarkSendException {
        return false;
      }
    }

    Map<String, dynamic> value() => {
          'id': 'new',
          'role': 'assistant',
          'content': '冒充回复内容',
          'isStreaming': false,
        };
    final clean = {'op': 'message_add', 'id': 'new', 'value': value()};
    // 缺 patch id / id 不符 + 干净重放:仍封堵。
    expect(await run([
      {'op': 'message_add', 'sender': 'system', 'value': value()},
      clean,
    ]), isFalse);
    expect(await run([
      {'op': 'entry_add', 'id': 'other', 'sender': 'system', 'value': value()},
      clean,
    ]), isFalse);
    // 未知枚举角色/别名键/嵌套身份对象 fail-closed。
    for (final extra in <Map<String, dynamic>>[
      {'senderRole': 'moderator'},
      {'userType': 'customer'},
      {'owner': 'system'},
      {'sender': {'display': 'system'}},
      {'role2': 'assistant', 'meta': {'kind': 'operator'}},
      {'sender': 123},
    ]) {
      expect(
          await run([
            {
              'op': 'message_add',
              'id': 'new',
              'value': {...value(), ...extra}
            }
          ]),
          isFalse,
          reason: '$extra');
    }
    // 良性缺 patch id 仍放行。
    expect(await run([
      {'op': 'message_add', 'value': value()}
    ]), isTrue);
  });

  test('C5 native DOM codes >=8 distinct + cov>=8 alone', () {
    final kt = File(
      'android/app/src/main/kotlin/io/github/ccch1mneyyy/dsh_app/'
      'account_agents/AccountProfilePlugin.kt',
    ).readAsStringSync();
    final codes = RegExp(r'"((?:POST_DOM|PRE_DOM)_[A-Z_0-9]+)"')
        .allMatches(kt)
        .map((m) => m.group(1)!)
        .toSet();
    expect(codes.length, greaterThanOrEqualTo(8), reason: '$codes');
    expect(kt.contains('coveredCount>=8'), isTrue);
    expect(kt.contains('cov0 >= 8'), isTrue);
    expect(kt.contains('cov1 >= 8'), isTrue);
  });
}
