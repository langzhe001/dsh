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
    bool authenticated = false,
    this.needsAuth = false,
    this.busyUntilMs = 0,
    int? quotaUsedPercent,
    this.cooldownUntilMs = 0,
    this.lastUsedMs = 0,
    this.riskAcknowledgedMs = 0,
    required this.createdMs,
  }) : quotaUsedPercent = quotaUsedPercent?.clamp(0, 100),
       authenticated = needsAuth ? false : authenticated;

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

final class AccountStore {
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
    final decoded = jsonDecode(raw);
    if (decoded is! List) throw const FormatException('ACCOUNT_STORE_CORRUPT');
    final entries = <Map<String, dynamic>>[];
    var sanitized = false;
    for (final e in decoded) {
      if (e is! Map) {
        sanitized = true; // 畸形条目隔离:不供数,保存时丢弃不毒化整店
        continue;
      }
      entries.add(e.cast<String, dynamic>());
    }
    bool validId(Object? v) => v is String && v.isNotEmpty && v.length <= 128 && !v.contains('\u0000');
    bool known(Map<String, dynamic> e) =>
        AccountChannel.values.any((c) => c.name == e['channel']) &&
        validId(e['id']) &&
        validId(e['profileId']) &&
        e['label'] is String &&
        (e['label'] as String).length <= 512;
    // 隔离项进全部碰撞检查:未知/畸形条目的 id/profile 与已知碰撞也拒绝。
    final ids = [
      for (final e in entries)
        if (validId(e['id'])) e['id'],
    ];
    final profiles = [
      for (final e in entries)
        if (validId(e['profileId'])) e['profileId'],
    ];
    if (ids.toSet().length != ids.length || profiles.toSet().length != profiles.length) {
      throw StateError('ACCOUNT_STORE_DUPLICATE_ID_OR_PROFILE');
    }
    // 迁移只校验已知合法条目;未知/畸形条目的明文代理直接抹除不进 vault。
    var migrated = sanitized;
    for (final e in entries) {
      if (!e.containsKey('proxyUrl')) continue;
      final legacy = e['proxyUrl'] as String?;
      if (known(e) && legacy != null && legacy.isNotEmpty) {
        await _vault.put(e['id'] as String, proxyKind, legacy);
        // 迁移回读核实后才抹明文。
        if (await _vault.get(e['id'] as String, proxyKind) != legacy) {
          throw StateError('PROXY_MIGRATION_VERIFY_FAILED');
        }
        e['hasProxy'] = true;
      }
      e.remove('proxyUrl');
      migrated = true;
    }
    if (migrated) await _saveRaw(prefs, entries);
    return [
      for (final e in entries)
        if (known(e)) AccountRecord.fromJson(e),
    ];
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
      try {
        final decoded = jsonDecode(raw);
        if (decoded is List) {
          for (final e in decoded) {
            if (e is! Map) continue;
            final m = e.cast<String, dynamic>();
            if (!AccountChannel.values.any((c) => c.name == m['channel'])) {
              // 隔离项重存前抹秘密字段,防明文代理原样落盘。
              m.removeWhere(
                (k, _) => const {'proxyUrl', 'cookie', 'token', 'password', 'secret', 'apiKey'}.contains(k),
              );
              unknown.add(m);
            }
          }
        }
      } catch (_) {
        // 损坏原始数据不毒化保存:已知记录照常落盘。
      }
    }
    await _saveRaw(prefs, [for (final a in all) a.toJson().cast<String, dynamic>(), ...unknown]);
    final verify = prefs.getString(_key);
    if (verify == null || (jsonDecode(verify) as List).length != all.length + unknown.length) {
      throw StateError('ACCOUNT_STORE_PERSIST_VERIFY_FAILED');
    }
  }

  static bool validCustomOrigin(String? origin) => isValidCustomOrigin(origin);

  /// 删除互斥:删除进行中 upsert 一律拒绝,防复活/重新启用。
  static final _deleting = <String, String>{};
  static var _deletionSeq = 0;
  static String beginDeletion(String id) {
    final token = 'del-${_deletionSeq++}-${DateTime.now().microsecondsSinceEpoch}';
    _deleting[id] = token;
    return token;
  }

  static void endDeletion(String id, String token) {
    if (_deleting[id] == token) _deleting.remove(id);
  }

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
    if (_deleting.containsKey(record.id) && !trustedTransition) throw StateError('ACCOUNT_DELETION_IN_PROGRESS');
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
      // 抗封守卫:冷却/忙碌/额度/最近使用只能由生产者方法改,
      // 通用 upsert 不得清冷却、清忙、改额度复活账号。
      if (old == null &&
          (record.cooldownUntilMs != 0 ||
              record.busyUntilMs != 0 ||
              record.lastUsedMs != 0 ||
              record.quotaUsedPercent != null)) {
        throw StateError('ACCOUNT_ANTIBAN_GUARD');
      }
      if (old != null &&
          (record.cooldownUntilMs != old.cooldownUntilMs ||
              record.busyUntilMs != old.busyUntilMs ||
              record.lastUsedMs != old.lastUsedMs ||
              record.quotaUsedPercent != old.quotaUsedPercent)) {
        throw StateError('ACCOUNT_ANTIBAN_GUARD');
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
  void _requireNotDeleting(String id) {
    if (_deleting.containsKey(id)) throw StateError('ACCOUNT_DELETION_IN_PROGRESS');
  }

  /// 风控命中生产者:冷却落盘,不靠调用方记得存。
  Future<AccountRecord> recordRiskHit(AccountRecord record, int nowMs) => _serialized(() async {
    _requireNotDeleting(record.id);
    final stored = await _bound(record);
    return _upsert(
      stored.copyWith(cooldownUntilMs: nowMs + 120000, busyUntilMs: 0, proxyUrl: null, hasProxy: stored.hasProxy),
      trustedTransition: true,
    );
  });

  /// 额度生产者:抓取/人工录入后落盘(钳制在构造)。
  Future<AccountRecord> recordQuota(AccountRecord record, int? usedPercent) => _serialized(() async {
    _requireNotDeleting(record.id);
    final stored = await _bound(record);
    return _upsert(
      stored.copyWith(quotaUsedPercent: usedPercent, proxyUrl: null, hasProxy: stored.hasProxy),
      trustedTransition: true,
    );
  });

  /// 使用生产者:最近使用+忙碌截止落盘(间隔/并发依据)。
  Future<AccountRecord> markUsed(AccountRecord record, int nowMs, {int busyMs = 300000}) => _serialized(() async {
    _requireNotDeleting(record.id);
    final stored = await _bound(record);
    return _upsert(
      stored.copyWith(lastUsedMs: nowMs, busyUntilMs: nowMs + busyMs, proxyUrl: null, hasProxy: stored.hasProxy),
      trustedTransition: true,
    );
  });

  Future<AccountRecord> markNeedsAuth(AccountRecord record, int nowMs) => _serialized(() async {
    _requireNotDeleting(record.id);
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
    _requireNotDeleting(record.id);
    AccountChannelGate.require(record.channel);
    final stored = await _bound(record);
    if (!stored.needsAuth) throw StateError('AUTH_RECOVERY_NOT_NEEDED');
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
    _requireNotDeleting(record.id);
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
    // 删除互斥内仅删除服务可删元数据:beginDeletion 持有时 remove 放行,
    // 其余路径与删除并发时由删除服务串行锁保证;此处拒绝无互斥的裸删
    // 已启用账号,防绕过 vault/profile 清理。
    final all = await _list();
    final target = all.where((a) => a.id == id).firstOrNull;
    if (target != null && target.enabled && !_deleting.containsKey(id)) {
      throw StateError('ACCOUNT_REMOVE_REQUIRES_DELETION_SERVICE');
    }
    if (!all.any((a) => a.id == id)) return false;
    await _save([
      for (final a in all)
        if (a.id != id) a,
    ]);
    return true;
  });
}
