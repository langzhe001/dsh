// Phase06 slice B 严审负例:凭据/vault/代理/store。
// 明文残留(秘密键变体/秘密形值/JSON 与 URL 脱敏)、模板字面
// 秘密与渲染名外泄、同 IP 写法绕过、删除孤儿残留、额度未知
// 冒充已知(旧字段补来源/越界钳制/粘性未知换号无标记)。
import 'dart:convert';

import 'package:dsh_app/account_agents/gate/account_channel_gate.dart';
import 'package:dsh_app/account_agents/proxy/proxy_binding.dart';
import 'package:dsh_app/account_agents/proxy/proxy_pool.dart';
import 'package:dsh_app/account_agents/store/account_store.dart';
import 'package:dsh_app/account_agents/store/anti_ban_policy.dart';
import 'package:dsh_app/account_agents/store/quota_tiers.dart';
import 'package:dsh_app/account_agents/vault/account_vault.dart';
import 'package:dsh_app/account_agents/webview/account_profiles.dart'
    show ProfileExistence;
import 'package:dsh_app/secrets/secure_storage.dart';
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

Map<String, Object?> _entry(String id, Map<String, Object?> extra) => {
  'id': id,
  'channel': 'hark',
  'label': 'x',
  'profileId': 'profile-$id',
  'createdMs': 1,
  ...extra,
};

Future<(SharedPreferences, AccountStore, AccountVault)> _storeWith(
  List<Object?> entries,
) async {
  SharedPreferences.setMockInitialValues({
    'account_agents.accounts.v1': jsonEncode(entries),
  });
  final prefs = await SharedPreferences.getInstance();
  final vault = AccountVault(storage: _FakeSecureStorage(), prefs: prefs);
  return (prefs, AccountStore(prefs: prefs, vault: vault), vault);
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('vault 脱敏:JSON 引号键值/URL userinfo/base64url 不漏', () {
    const secret = 'tok-live-abcdef123456';
    final b64url = base64Encode(utf8.encode(secret))
        .replaceAll('+', '-')
        .replaceAll('/', '_')
        .replaceAll('=', '');
    final line = AccountVault.redactForLog(
      '{"token":"hunter2secret","api_key": "k-123456"} '
      'proxy=socks5://user:p4ssw0rd@host.example:1080 '
      "password: 'quoted-pass' enc=$b64url",
      secrets: [secret],
    );
    for (final leak in [
      'hunter2secret',
      'k-123456',
      'p4ssw0rd',
      'quoted-pass',
      b64url,
      secret,
    ]) {
      expect(line, isNot(contains(leak)), reason: leak);
    }
    // 大写秘密不得冒充错误代码透传。
    expect(
      AccountVault.safeErrorCode(StateError('BEARER:ABCDEF123456')),
      'VAULT_ERROR_REDACTED',
    );
    expect(
      AccountVault.safeErrorCode(StateError('SECRET-ABCDEF123456')),
      'VAULT_ERROR_REDACTED',
    );
    expect(
      AccountVault.safeErrorCode(StateError('VAULT_UNAVAILABLE')),
      'VAULT_UNAVAILABLE',
    );
  });

  test('store 残留:秘密键变体与秘密形值供数前抹除落盘', () async {
    final (prefs, store, _) = await _storeWith([
      _entry('a1', {
        'pass': 'p1-plain',
        'user_pwd': 'p2-plain',
        'jwt': 'p3-plain',
        'seedPhrase': 'p4-plain',
        'totp': 'p5-plain',
        'dsn': 'p6-plain',
        'signingKey': 'p7-plain',
        'note': 'socks5://user:p8-plain@host.example:1080',
        'memo': 'token=p9-plain',
        'futureField': 'keep-me',
      }),
    ]);
    final listed = await store.list();
    expect(listed.single.id, 'a1');
    final raw = prefs.getString('account_agents.accounts.v1')!;
    for (var i = 1; i <= 9; i++) {
      expect(raw, isNot(contains('p$i-plain')), reason: 'p$i');
    }
    expect(raw, contains('keep-me'));
  });

  test('store 写入口:label 夹带秘密形值拒绝落盘', () async {
    final (_, store, _) = await _storeWith([]);
    final rec = AccountRecord(
      id: 'a1',
      channel: AccountChannel.hark,
      label: 'socks5://user:p4ss@host.example:1080',
      profileId: 'profile-a1',
      createdMs: 1,
    );
    await expectLater(store.create(rec), throwsArgumentError);
    expect(await store.list(), isEmpty);
  });

  test('额度未知:旧 quotaPercent 无来源不补 fetched/manual', () async {
    final now = DateTime.now().millisecondsSinceEpoch;
    final (_, store, _) = await _storeWith([
      _entry('a1', {
        'enabled': true,
        'authenticated': true,
        'authSource': 'verified',
        'authCookieExact': true,
        'riskAcknowledgedMs': 1,
        'quotaPercent': 10,
        'quotaUpdatedMs': now,
      }),
    ]);
    final rec = (await store.list()).single;
    expect(rec.quotaUsedPercent, 10);
    expect(rec.quotaSource, 'missing');
    expect(AntiBanPolicy.validQuotaSource(rec), isFalse);
    expect(
      AntiBanPolicy.health(rec, now),
      AccountHealth.quotaUnknown,
    );
  });

  test('额度未知:落盘越界额度隔离,不钳制成 ample', () async {
    final now = DateTime.now().millisecondsSinceEpoch;
    for (final bad in [-50, 150]) {
      final (_, store, _) = await _storeWith([
        _entry('a1', {
          'quotaUsedPercent': bad,
          'quotaUpdatedMs': now,
          'quotaSource': 'manual',
        }),
      ]);
      expect(await store.list(), isEmpty, reason: '$bad');
    }
  });

  test('代理引用:斜杠/冒号/等号形明文与拼键歧义拒绝', () {
    for (final bad in ['a/b', 'user:pass', 'token=abc', 'ep 1', '@host']) {
      expect(
        () => ProxyBinding.single(
          accountId: 'a1',
          endpointRef: bad,
          boundAtMs: 1,
        ),
        throwsArgumentError,
        reason: bad,
      );
      expect(
        () => ProxyPoolNode(nodeId: 'n1', endpointRef: bad),
        throwsArgumentError,
        reason: bad,
      );
    }
  });

  test('模板:字面段夹带长口令/秘密关键词拒绝', () {
    for (final bad in [
      'u-{account}-Xk9f27QpLm4Zw8RtYb3Nc', // 长字面串
      'password-{account}',
      'u-{account}-secretvalue',
    ]) {
      expect(
        () => ProxyStickyTemplate(
          templateId: 't1',
          endpointRef: 'ep1',
          usernameTemplate: bad,
        ),
        throwsArgumentError,
        reason: bad,
      );
    }
    expect(
      ProxyStickyTemplate(
        templateId: 't1',
        endpointRef: 'ep1',
        usernameTemplate: 'user-{account}-session-{provider}',
      ).renderUsername(accountId: 'a1', provider: 'hark'),
      'user-a1-session-hark',
    );
  });

  test('模板外泄:分配 JSON/变更审计/告警不含渲染用户名', () {
    final pool = ProxyPool(
      StickyTemplatePoolSource(
        poolId: 'resin',
        template: ProxyStickyTemplate(
          templateId: 't1',
          endpointRef: 'resin-ep',
          usernameTemplate: 'u-{account}-{provider}',
        ),
      ),
    );
    final a = pool.assign('acct-secret1', provider: 'hark');
    expect(a.stickyUsername, 'u-acct-secret1-hark');
    expect(jsonEncode(a.toJson()), isNot(contains('u-acct-secret1-hark')));
    final change = diffBinding(
      null,
      a.bindingAt(1),
      changedAtMs: 1,
      reason: 'bind',
    )!;
    expect(
      jsonEncode(change.toJson()),
      isNot(contains('u-acct-secret1-hark')),
    );
    // short_uuid 撞渲染名:告警 detail 只露掩码哈希,不露渲染名。
    final shortPool = ProxyPool(
      StickyTemplatePoolSource(
        poolId: 'resin',
        template: ProxyStickyTemplate(
          templateId: 't2',
          endpointRef: 'resin-ep',
          usernameTemplate: 'u-{short_uuid}',
        ),
      ),
    );
    final warnings = detectDuplicateEgress([
      shortPool.assign('acctsec1-x', provider: 'hark').bindingAt(1),
      shortPool.assign('acctsec1-y', provider: 'hark').bindingAt(1),
    ]);
    expect(warnings.single.kind, ProxyEgressWarningKind.sameEgressKey);
    expect(warnings.single.detail, isNot(contains('u-acctsec1')));
    expect(warnings.single.detail, contains('****'));
  });

  test('同 IP:IPv6 写法/映射/前导零归一查重,畸形 IPv6 拒绝', () {
    ProxyBinding bound(String id, String ip) => ProxyBinding.single(
      accountId: id,
      endpointRef: 'ep-$id',
      boundAtMs: 1,
      observedEgressIp: ip,
    );
    final warnings = detectDuplicateEgress([
      bound('a1', '2001:0db8:0000:0000:0000:0000:0000:0001'),
      bound('a2', '2001:DB8::1'),
      bound('a3', '::ffff:10.0.0.1'),
      bound('a4', '010.0.0.1'),
    ]);
    final sameIp = warnings
        .where((w) => w.kind == ProxyEgressWarningKind.sameObservedIp)
        .toList();
    expect(sameIp.length, 2);
    expect(
      sameIp.map((w) => w.accountIds.join(',')),
      containsAll(['a1,a2', 'a3,a4']),
    );
    for (final bad in [':::', '1:2:3', '::ffff:999.1.1.1', '12345::1']) {
      expect(() => bound('a9', bad), throwsArgumentError, reason: bad);
    }
    // ipChanged 写法不同同 IP 不误报风险事件。
    final change = diffBinding(
      bound('a1', '2001:db8::1'),
      bound('a1', '2001:0db8:0:0:0:0:0:1'),
      changedAtMs: 2,
      reason: 'ip-observed',
    );
    expect(change?.ipChanged ?? false, isFalse);
  });

  test('故障转移:目标撞他人节点/观测 IP 时跳过,全撞拒绝', () {
    final pool = ProxyPool(
      NodeListPoolSource(
        poolId: 'pool1',
        pinning: ProxyNodePinning.manual,
        manualPins: {'a1': 'n1', 'a2': 'n2', 'a3': 'n3'},
        nodes: [
          ProxyPoolNode(nodeId: 'n1', endpointRef: 'ep-n1'),
          ProxyPoolNode(
            nodeId: 'n2',
            endpointRef: 'ep-n2',
            observedEgressIp: '10.0.0.2',
          ),
          ProxyPoolNode(
            nodeId: 'n3',
            endpointRef: 'ep-n3',
            observedEgressIp: '10.0.0.3',
          ),
        ],
      ),
    );
    final current = pool.assign('a1');
    final other = pool.assign('a2');
    final moved = pool.failover(
      current,
      confirmedIpChange: true,
      changedAtMs: 2,
      others: [other],
    );
    expect(moved.next.nodeId, 'n3'); // n2 已被 a2 占用,不撞同出口
    expect(
      () => pool.failover(
        current,
        confirmedIpChange: true,
        changedAtMs: 2,
        others: [other, pool.assign('a3')],
      ),
      throwsA(
        isA<ProxyPoolException>().having(
          (e) => e.error,
          'error',
          ProxyPoolError.noHealthyNode,
        ),
      ),
    );
  });

  test('删除孤儿:记录不存在仍清 vault/媒体/未知条目', () async {
    final (prefs, store, vault) = await _storeWith([
      // 未知渠道隔离条目:已知记录不存在,残留堵重建。
      {
        'id': 'ghost1',
        'channel': 'unknown-channel',
        'label': 'x',
        'profileId': 'profile-ghost1',
        'createdMs': 1,
      },
    ]);
    await vault.put('ghost1', 'token', 'orphan-secret');
    var mediaDeleted = false;
    final svc = AccountDeletionService(
      store: store,
      vault: vault,
      profileExists: (_) async => ProfileExistence.absent,
      profileDeleter: (_, _) async => true,
      mediaExists: (_) async => !mediaDeleted,
      mediaDeleter: (_) async {
        mediaDeleted = true;
        return true;
      },
    );
    final receipt = await svc.delete(
      AccountRecord(
        id: 'ghost1',
        channel: AccountChannel.hark,
        label: 'x',
        profileId: 'profile-ghost1',
        createdMs: 1,
      ),
    );
    expect(receipt.complete, isTrue, reason: '${receipt.errors}');
    expect(receipt.vaultRecordsRemoved, 1);
    expect(await vault.hasAny('ghost1'), isFalse);
    expect(mediaDeleted, isTrue);
    expect(
      prefs.getString('account_agents.accounts.v1'),
      isNot(contains('ghost1')),
    );
  });

  test('删除回执:底层异常文本不进 errors', () async {
    final (_, store, vault) = await _storeWith([
      _entry('a1', {}),
    ]);
    final svc = AccountDeletionService(
      store: store,
      vault: vault,
      profileExists: (_) async =>
          throw StateError('native boom token=leak-me-123'),
      profileDeleter: (_, _) async => true,
      mediaApplicable: false,
    );
    final receipt = await svc.delete((await store.list()).single);
    expect(receipt.complete, isFalse);
    expect(receipt.errors.join(','), isNot(contains('leak-me-123')));
    // 元数据保留供重试,不假删除。
    expect((await store.list()).single.id, 'a1');
  });

  test('额度分档:粘性未知让位有标记,秘密形 id/provider 拒绝', () {
    QuotaCandidate c(String id, int? remaining) => QuotaCandidate(
      id: id,
      provider: 'hark',
      remainingPercent: remaining,
    );
    final d = QuotaTiers.route(
      [c('a1', null), c('a2', 90)],
      nowMs: 1000,
      stickyId: 'a1',
      allowUnknownLast: true,
    );
    expect(d.selectedId, 'a2');
    expect(d.stickyThresholdCrossed, isTrue);
    expect(d.quotaUnknown, isFalse);
    expect(
      () => QuotaCandidate(
        id: 'a1',
        provider: 'https://user:pass@host',
        remainingPercent: 50,
      ),
      throwsArgumentError,
    );
    expect(
      () => QuotaCandidate(
        id: 'token=abc',
        provider: 'hark',
        remainingPercent: 50,
      ),
      throwsArgumentError,
    );
  });
}
