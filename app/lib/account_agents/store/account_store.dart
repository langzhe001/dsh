// 账号元数据 store:只存非秘密字段(凭据在 vault)。
// proxyUrl 含代理凭据,属秘密:只进 vault(kind=proxyUrl),SharedPreferences
// 只留 hasProxy 布尔;旧版明文 proxyUrl 在 list() 时迁移进 vault 并抹除,
// 迁移失败抛错不供数(fail-closed)。
// 抗封字段对齐原项目 account-session:每账号独立 profile/代理/时区/UA,
// 额度百分比、冷却截止、粘性选择、风险确认、认证态、忙碌截止。
import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart' show kDebugMode;
import 'package:shared_preferences/shared_preferences.dart';

import '../gate/account_channel_gate.dart';
import '../vault/account_vault.dart';

const _unset = Object();

class AccountRecord {
  AccountRecord({
    required this.id,
    required this.channel,
    required this.label,
    required this.profileId,
    this.proxyUrl,
    this.hasProxy = false,
    this.timezone,
    this.userAgent,
    this.customSiteOrigin,
    this.enabled = false,
    this.authenticated = false,
    this.needsAuth = false,
    this.busyUntilMs = 0,
    int? quotaUsedPercent,
    this.cooldownUntilMs = 0,
    this.lastUsedMs = 0,
    this.riskAcknowledgedMs = 0,
    required this.createdMs,
  }) : quotaUsedPercent = quotaUsedPercent?.clamp(0, 100);

  final String id;
  final AccountChannel channel;
  final String label;

  /// 隔离 WebView profile id,每账号独占,禁止共享/复用他人 profile。
  final String profileId;

  /// 仅运行时字段,永不序列化;真值在 vault,经 resolveProxyUrl 门控读取。
  final String? proxyUrl;

  /// 是否已在 vault 存了代理(非秘密布尔,可落盘)。
  final bool hasProxy;
  final String? timezone;
  final String? userAgent;

  /// custom 渠道站点 origin(https://host),非 custom 必须为空。
  final String? customSiteOrigin;
  final bool enabled;

  /// 登录态是否已确认有效;未认证不得进入自动化流程。
  final bool authenticated;

  /// 封号/风控后置位:禁用且须重新登录确认,不得自动化(NeedsAuth)。
  final bool needsAuth;

  /// 忙碌截止时刻(单账号并发 1);未到时刻不得再派活。
  final int busyUntilMs;

  /// 订阅额度已用百分比;null=未知(按 50% 误判明示,见抗封策略)。
  final int? quotaUsedPercent;
  final int cooldownUntilMs;
  final int lastUsedMs;

  /// 封号风险确认时间;0=未确认,未确认账号不得启用自动化。
  final int riskAcknowledgedMs;
  final int createdMs;

  bool get proxyConfigured => hasProxy || (proxyUrl != null && proxyUrl!.isNotEmpty);

  AccountRecord copyWith({
    String? label,
    Object? proxyUrl = _unset,
    bool? hasProxy,
    Object? timezone = _unset,
    Object? userAgent = _unset,
    Object? customSiteOrigin = _unset,
    bool? enabled,
    bool? authenticated,
    bool? needsAuth,
    int? busyUntilMs,
    Object? quotaUsedPercent = _unset,
    int? cooldownUntilMs,
    int? lastUsedMs,
    int? riskAcknowledgedMs,
  }) => AccountRecord(
    id: id,
    channel: channel,
    label: label ?? this.label,
    profileId: profileId,
    proxyUrl: identical(proxyUrl, _unset) ? this.proxyUrl : proxyUrl as String?,
    hasProxy: hasProxy ?? this.hasProxy,
    timezone: identical(timezone, _unset) ? this.timezone : timezone as String?,
    userAgent: identical(userAgent, _unset) ? this.userAgent : userAgent as String?,
    customSiteOrigin: identical(customSiteOrigin, _unset) ? this.customSiteOrigin : customSiteOrigin as String?,
    enabled: enabled ?? this.enabled,
    authenticated: (needsAuth ?? this.needsAuth) ? false : (authenticated ?? this.authenticated),
    needsAuth: needsAuth ?? this.needsAuth,
    busyUntilMs: busyUntilMs ?? this.busyUntilMs,
    quotaUsedPercent: identical(quotaUsedPercent, _unset) ? this.quotaUsedPercent : quotaUsedPercent as int?,
    cooldownUntilMs: cooldownUntilMs ?? this.cooldownUntilMs,
    lastUsedMs: lastUsedMs ?? this.lastUsedMs,
    riskAcknowledgedMs: riskAcknowledgedMs ?? this.riskAcknowledgedMs,
    createdMs: createdMs,
  );

  /// 落盘形态:proxyUrl 永不出现(allowlist 字段)。
  Map<String, Object?> toJson() => {
    'id': id,
    'channel': channel.name,
    'label': label,
    'profileId': profileId,
    'hasProxy': proxyConfigured,
    'timezone': timezone,
    'userAgent': userAgent,
    'customSiteOrigin': customSiteOrigin,
    'enabled': enabled,
    'authenticated': authenticated,
    'needsAuth': needsAuth,
    'busyUntilMs': busyUntilMs,
    'quotaUsedPercent': quotaUsedPercent,
    'cooldownUntilMs': cooldownUntilMs,
    'lastUsedMs': lastUsedMs,
    'riskAcknowledgedMs': riskAcknowledgedMs,
    'createdMs': createdMs,
  };

  factory AccountRecord.fromJson(Map<String, dynamic> j) => AccountRecord(
    id: j['id'] as String,
    channel: AccountChannel.values.byName(j['channel'] as String),
    label: j['label'] as String,
    profileId: j['profileId'] as String,
    // 旧版明文 proxyUrl 不进内存记录;迁移由 AccountStore.list 先行处理。
    hasProxy: j['hasProxy'] as bool? ?? ((j['proxyUrl'] as String?)?.isNotEmpty ?? false),
    timezone: j['timezone'] as String?,
    userAgent: j['userAgent'] as String?,
    customSiteOrigin: j['customSiteOrigin'] as String?,
    enabled: j['enabled'] as bool? ?? false,
    authenticated: (j['needsAuth'] as bool? ?? false) ? false : (j['authenticated'] as bool? ?? false),
    needsAuth: j['needsAuth'] as bool? ?? false,
    busyUntilMs: j['busyUntilMs'] as int? ?? 0,
    quotaUsedPercent: _clampQuota((j['quotaUsedPercent'] as num?)?.toInt() ?? (j['quotaPercent'] as num?)?.toInt()),
    cooldownUntilMs: j['cooldownUntilMs'] as int? ?? 0,
    lastUsedMs: j['lastUsedMs'] as int? ?? 0,
    riskAcknowledgedMs: j['riskAcknowledgedMs'] as int? ?? 0,
    createdMs: j['createdMs'] as int? ?? 0,
  );
}

int? _clampQuota(int? q) => q?.clamp(0, 100);

class AccountStore {
  AccountStore({SharedPreferences? prefs, AccountVault? vault})
    : _prefsOverride = prefs,
      _vault = vault ?? AccountVault(prefs: prefs) {
    if (!kDebugMode && (prefs != null || vault != null)) throw StateError('DI_SEALED');
  }
  final SharedPreferences? _prefsOverride;
  final AccountVault _vault;
  static const _key = 'account_agents.accounts.v1';
  static const proxyKind = 'proxyUrl';
  Future<SharedPreferences> get _prefs async => _prefsOverride ?? SharedPreferences.getInstance();
  // 串行锁:list 迁移/upsert/remove/resolve 排队,防读-改-写竞态。
  static Future<void> _lock = Future<void>.value(); // 跨实例单例锁
  Future<T> _serialized<T>(Future<T> Function() op) {
    final run = _lock.then((_) => op());
    _lock = run.then((_) {}, onError: (_) {});
    return run;
  }

  Future<List<AccountRecord>> list() => _serialized(_list);

  Future<List<AccountRecord>> _list() async {
    final prefs = await _prefs;
    final raw = prefs.getString(_key);
    if (raw == null || raw.isEmpty) return [];
    final entries = [for (final e in jsonDecode(raw) as List) (e as Map).cast<String, dynamic>()];
    // 碰撞先于迁移:重复 id/profile 时绝不先迁代理覆盖他人凭据。
    final known = [
      for (final e in entries)
        if (AccountChannel.values.any((c) => c.name == e['channel'])) e,
    ];
    if (known.map((e) => e['id']).toSet().length != known.length ||
        known.map((e) => e['profileId']).toSet().length != known.length) {
      throw StateError('ACCOUNT_STORE_DUPLICATE_ID_OR_PROFILE');
    }
    // 旧版明文 proxyUrl 迁移:vault 落盘成功后才抹除明文并回写;
    // 任一步失败抛错,绝不把带明文代理的记录供出去。
    var migrated = false;
    for (final e in entries) {
      if (!e.containsKey('proxyUrl')) continue;
      final legacy = e['proxyUrl'] as String?;
      if (legacy != null && legacy.isNotEmpty) {
        await _vault.put(e['id'] as String, proxyKind, legacy);
        e['hasProxy'] = true;
      }
      e.remove('proxyUrl');
      migrated = true;
    }
    if (migrated) await _saveRaw(prefs, entries);
    // 未知渠道枚举隔离:不供数、不删除,保存时原样保留(见 _save)。
    final records = [
      for (final e in entries)
        if (AccountChannel.values.any((c) => c.name == e['channel'])) AccountRecord.fromJson(e),
    ];
    // id/profile 碰撞=数据损坏,拒绝供数防串账号。
    if (records.map((a) => a.id).toSet().length != records.length ||
        records.map((a) => a.profileId).toSet().length != records.length) {
      throw StateError('ACCOUNT_STORE_DUPLICATE_ID_OR_PROFILE');
    }
    return records;
  }

  Future<void> _saveRaw(SharedPreferences prefs, List<Map<String, dynamic>> entries) async {
    if (!await prefs.setString(_key, jsonEncode(entries))) {
      throw StateError('ACCOUNT_STORE_PERSIST_FAILED');
    }
  }

  Future<void> _save(List<AccountRecord> all) async {
    final prefs = await _prefs;
    final raw = prefs.getString(_key);
    final unknown = <Map<String, dynamic>>[];
    if (raw != null && raw.isNotEmpty) {
      for (final e in jsonDecode(raw) as List) {
        final m = (e as Map).cast<String, dynamic>();
        if (!AccountChannel.values.any((c) => c.name == m['channel'])) unknown.add(m);
      }
    }
    await _saveRaw(prefs, [for (final a in all) a.toJson().cast<String, dynamic>(), ...unknown]);
    // 落盘核实:复读条数一致才算成功。
    final verify = prefs.getString(_key);
    if (verify == null || (jsonDecode(verify) as List).length != all.length + unknown.length) {
      throw StateError('ACCOUNT_STORE_PERSIST_VERIFY_FAILED');
    }
  }

  static bool validCustomOrigin(String? origin) {
    if (origin == null) return false;
    final uri = Uri.tryParse(origin);
    if (uri == null || _isPrivateHost(uri.host.toLowerCase())) return false;
    return uri.scheme == 'https' &&
        uri.host.contains('.') &&
        uri.userInfo.isEmpty &&
        (uri.path.isEmpty || uri.path == '/') &&
        uri.query.isEmpty &&
        uri.fragment.isEmpty &&
        origin == 'https://${uri.host}${uri.hasPort ? ':${uri.port}' : ''}';
  }

  /// 私网/回环/链路本地/保留地址与本地名一律拒绝(SSRF 面)。
  static bool _isPrivateHost(String host) {
    if (host == 'localhost' || host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.lan'))
      return true;
    if (host.contains(':')) {
      final h = host.replaceAll('[', '').replaceAll(']', '');
      return h == '::1' ||
          h.startsWith('fe8') ||
          h.startsWith('fe9') ||
          h.startsWith('fea') ||
          h.startsWith('feb') ||
          h.startsWith('fc') ||
          h.startsWith('fd') ||
          h.startsWith('::ffff:');
    }
    final parts = host.split('.');
    if (parts.length == 4 && parts.every((x) => int.tryParse(x) != null)) {
      final a = int.parse(parts[0]), b = int.parse(parts[1]);
      return a == 0 ||
          a == 10 ||
          a == 127 ||
          (a == 169 && b == 254) ||
          (a == 172 && b >= 16 && b <= 31) ||
          (a == 192 && b == 168) ||
          (a == 100 && b >= 64 && b <= 127) ||
          a >= 224;
    }
    // 纯数字/十六进制 IP 伪装形态拒绝。
    if (RegExp(r'^(0x[0-9a-f]+|\d+)$').hasMatch(host)) return true;
    return false;
  }

  /// 删除互斥:删除进行中 upsert 一律拒绝,防复活/重新启用。
  static final _deleting = <String>{};
  static void beginDeletion(String id) => _deleting.add(id);
  static void endDeletion(String id) => _deleting.remove(id);

  /// 写入记录;proxyUrl 语义绑定:非空=写入 vault,显式 null 且
  /// hasProxy=false=清除 vault 代理,proxyUrl null 且 hasProxy=true=
  /// 保留已有代理。元数据落盘失败时 vault 回滚到写前真值
  /// (旧值恢复/新写删除/已清恢复),不留元数据与 vault 不一致。
  Future<AccountRecord> upsert(AccountRecord record) => _serialized(() => _upsert(record));

  /// 测试种子(debug 封死):绕转移守卫仅限测试构造既有状态。
  Future<AccountRecord> seedForTest(AccountRecord record) {
    if (!kDebugMode) throw StateError('DI_SEALED');
    return _serialized(() => _upsert(record, trustedTransition: true));
  }

  Future<AccountRecord> _upsert(AccountRecord record, {bool trustedTransition = false}) async {
    if (record.id.isEmpty ||
        record.profileId.isEmpty ||
        record.id.length > 128 ||
        record.profileId.length > 128 ||
        record.label.length > 512 ||
        (record.timezone?.length ?? 0) > 64 ||
        (record.userAgent?.length ?? 0) > 512 ||
        record.id.contains('\u0000') ||
        record.profileId.contains('\u0000') ||
        (record.channel == AccountChannel.custom
            ? !validCustomOrigin(record.customSiteOrigin)
            : record.customSiteOrigin != null)) {
      throw ArgumentError('ACCOUNT_FIELD_INVALID');
    }
    final all = await _list();
    final i = all.indexWhere((a) => a.id == record.id);
    // 重绑拒绝:同 id 不得换渠道/profile/custom 站点,防孤儿凭据串号。
    if (i >= 0 &&
        (all[i].channel != record.channel ||
            all[i].profileId != record.profileId ||
            all[i].customSiteOrigin != record.customSiteOrigin)) {
      throw StateError('ACCOUNT_REBIND_REJECTED');
    }
    if (_deleting.contains(record.id) && !trustedTransition) throw StateError('ACCOUNT_DELETION_IN_PROGRESS');
    // 转移守卫:启用/认证/风险确认/needsAuth 恢复只能由生产者方法,
    // 通用 upsert 不得伪造。新建记录不得直接启用/已认证。
    if (!trustedTransition) {
      final old = i >= 0 ? all[i] : null;
      if (record.enabled && !(record.authenticated && !record.needsAuth && record.riskAcknowledgedMs > 0)) {
        throw StateError('ACCOUNT_ENABLE_GUARD');
      }
      if (old == null && (record.enabled || record.authenticated || record.riskAcknowledgedMs > 0)) {
        throw StateError('ACCOUNT_TRANSITION_GUARD');
      }
      if (old != null &&
          ((old.needsAuth && !record.needsAuth) ||
              (!old.authenticated && record.authenticated) ||
              (record.riskAcknowledgedMs != old.riskAcknowledgedMs))) {
        throw StateError('ACCOUNT_TRANSITION_GUARD');
      }
    }
    if (all.any((a) => a.id != record.id && a.profileId == record.profileId)) {
      throw StateError('PROFILE_ALREADY_OWNED');
    }
    final prevProxy = await _vault.get(record.id, proxyKind);
    var stored = record;
    var proxyTouched = false;
    if (record.proxyUrl != null && record.proxyUrl!.isNotEmpty) {
      await _vault.put(record.id, proxyKind, record.proxyUrl!);
      proxyTouched = true;
      stored = record.copyWith(hasProxy: true);
    } else if (!record.hasProxy && prevProxy != null) {
      await _vault.deleteKind(record.id, proxyKind);
      proxyTouched = true;
      stored = record.copyWith(hasProxy: false);
    } else {
      stored = record.copyWith(hasProxy: prevProxy != null);
    }
    if (i >= 0) {
      all[i] = stored;
    } else {
      all.add(stored);
    }
    try {
      await _save(all);
    } catch (_) {
      if (proxyTouched) {
        try {
          if (prevProxy == null) {
            await _vault.deleteKind(record.id, proxyKind);
          } else {
            await _vault.put(record.id, proxyKind, prevProxy);
          }
        } catch (_) {}
      }
      rethrow;
    }
    // 返回记录清掉代理真值,只留 hasProxy 布尔,防调用方持有/落日志。
    return stored.copyWith(proxyUrl: null);
  }

  /// 绑定核实:以落盘记录为准,伪造同 id 不同渠道/profile 的
  /// 记录读不到代理;hasProxy 与 vault 不一致一律抛错不供数。
  Future<AccountRecord> _bound(AccountRecord record) async {
    final stored = (await _list()).where((a) => a.id == record.id).firstOrNull;
    if (stored == null || stored.channel != record.channel || stored.profileId != record.profileId) {
      throw StateError('ACCOUNT_BINDING_MISMATCH');
    }
    return stored;
  }

  /// 门控读取代理真值:渠道门关时不读 vault。
  Future<String?> resolveProxyUrl(AccountRecord record) => _serialized(() async {
    final stored = await _bound(record);
    AccountChannelGate.require(stored.channel);
    final proxy = await _vault.get(stored.id, proxyKind);
    if (stored.hasProxy && (proxy == null || proxy.isEmpty)) {
      throw StateError('PROXY_MISSING_IN_VAULT');
    }
    if (!stored.hasProxy && proxy != null) {
      throw StateError('PROXY_BINDING_INCONSISTENT');
    }
    return proxy;
  });

  /// 代理掩码展示:last-4,不回真值;绑定/一致性同 resolve。
  Future<String?> maskedProxy(AccountRecord record) => _serialized(() async {
    final stored = await _bound(record);
    AccountChannelGate.require(stored.channel);
    final proxy = await _vault.get(stored.id, proxyKind);
    if (stored.hasProxy && (proxy == null || proxy.isEmpty)) {
      throw StateError('PROXY_MISSING_IN_VAULT');
    }
    if (!stored.hasProxy && proxy != null) {
      throw StateError('PROXY_BINDING_INCONSISTENT');
    }
    return proxy == null ? null : AccountVault.mask(proxy);
  });

  /// needsAuth 生产者:风控/auth 落盘(禁用+清认证+冷却),不靠调用方记得存。
  Future<AccountRecord> markNeedsAuth(AccountRecord record, int nowMs) => _serialized(() async {
    final stored = await _bound(record);
    return _upsert(
      stored.copyWith(
        enabled: false,
        authenticated: false,
        needsAuth: true,
        busyUntilMs: 0,
        cooldownUntilMs: nowMs + 120000,
        proxyUrl: null,
        hasProxy: stored.hasProxy,
      ),
      trustedTransition: true,
    );
  });

  /// needsAuth 恢复:仅人工重新登录确认后;恢复后仍停用,须手动启用。
  Future<AccountRecord> recoverAuth(AccountRecord record, {required bool loginConfirmed}) => _serialized(() async {
    if (!loginConfirmed) throw StateError('AUTH_RECOVERY_NOT_CONFIRMED');
    final stored = await _bound(record);
    return _upsert(
      stored.copyWith(
        enabled: false,
        authenticated: true,
        needsAuth: false,
        busyUntilMs: 0,
        cooldownUntilMs: 0,
        proxyUrl: null,
        hasProxy: stored.hasProxy,
      ),
      trustedTransition: true,
    );
  });

  /// 风险确认生产者:人工确认后才写 riskAcknowledgedMs。
  Future<AccountRecord> acknowledgeRisk(AccountRecord record, int nowMs) => _serialized(() async {
    if (nowMs <= 0) throw StateError('RISK_ACK_INVALID');
    final stored = await _bound(record);
    return _upsert(
      stored.copyWith(riskAcknowledgedMs: nowMs, proxyUrl: null, hasProxy: stored.hasProxy),
      trustedTransition: true,
    );
  });

  /// 删除停用生产者(删除互斥内唯一允许的写)。
  Future<AccountRecord> disableForDeletion(AccountRecord record) => _serialized(() async {
    final stored = await _bound(record);
    return _upsert(
      stored.copyWith(enabled: false, busyUntilMs: 0, proxyUrl: null, hasProxy: stored.hasProxy),
      trustedTransition: true,
    );
  });

  /// 删除元数据记录,返回是否原本存在;落盘失败抛错、记录保留。
  /// 完整删除(vault/profile/媒体)走 AccountDeletionService,勿直接调此。
  Future<bool> remove(String id) => _serialized(() async {
    final all = await _list();
    if (!all.any((a) => a.id == id)) return false;
    await _save([
      for (final a in all)
        if (a.id != id) a,
    ]);
    return true;
  });
}
