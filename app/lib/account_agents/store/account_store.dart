// 账号元数据 store:只存非秘密字段(凭据在 vault)。
// proxyUrl 含代理凭据,属秘密:只进 vault(kind=proxyUrl),SharedPreferences
// 只留 hasProxy 布尔;旧版明文 proxyUrl 在 list() 时迁移进 vault 并抹除,
// 迁移失败抛错不供数(fail-closed)。
// 抗封字段对齐原项目 account-session:每账号独立 profile/代理/时区/UA,
// 额度百分比、冷却截止、粘性选择、风险确认、认证态、忙碌截止。
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter/foundation.dart' show kDebugMode;
import 'package:path_provider/path_provider.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../gate/account_channel_gate.dart';
import 'anti_ban_policy.dart';
import '../channels/channel_adapter.dart' show descriptorForAccount;
import '../vault/account_vault.dart';
import '../webview/account_profiles.dart';

part 'account_deletion.dart';

const _unset = Object();

/// 认证来源(H2/M1 标注):verified=cookie 捕获非空掩码核实;
/// userAttested=用户点确认自证(dot/instinct/grok/custom 无捕获步),
/// 未经核实,UI 必须区分显示,协议发送只认 verified。
enum AuthSource { none, userAttested, verified }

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
    AuthSource authSource = AuthSource.none,
    bool authCookieExact = false,
    this.needsAuth = false,
    this.busyUntilMs = 0,
    int? quotaUsedPercent,
    this.quotaUpdatedMs = 0,
    String? quotaSource,
    this.cooldownUntilMs = 0,
    this.lastUsedMs = 0,
    this.riskAcknowledgedMs = 0,
    this.authEpoch = 0,
    required this.createdMs,
  }) : quotaUsedPercent = quotaUsedPercent?.clamp(0, 100),
       quotaSource = quotaUsedPercent == null ? null : (quotaSource ?? ((channel == AccountChannel.cue || channel == AccountChannel.xiaodou) ? 'fetched' : 'manual')),
       authenticated = needsAuth ? false : authenticated,
       authSource = (needsAuth || !authenticated)
           ? AuthSource.none
           : (authSource == AuthSource.verified && !authCookieExact ? AuthSource.userAttested : authSource),
       // verified 必须有精确会话 cookie 名核实标记;无标记的
       // verified(旧版任意 cookie 捕获)构造即降自证,迁移不冒充。
       authCookieExact = authSource == AuthSource.verified && authCookieExact && authenticated && !needsAuth;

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
  final AuthSource authSource;

  /// 精确会话 cookie 名核实标记(2.6.20 起):verified 且此为 true
  /// 才算核实;旧落盘 verified 无标记一律降 userAttested 须重登。
  final bool authCookieExact;

  /// 封号/风控后置位:禁用且须重新登录确认,不得自动化(NeedsAuth)。
  final bool needsAuth;

  /// 忙碌截止时刻(单账号并发 1);未到时刻不得再派活。
  final int busyUntilMs;

  /// 订阅额度已用百分比;null=未知(按 50% 误判明示,见抗封策略)。
  final int? quotaUsedPercent;
  final int quotaUpdatedMs;

  /// 额度来源:manual=人工确认,fetched=接口抓取;null=无/未知。
  /// 抓取额度禁止手动覆盖,来源落盘可审计。
  final String? quotaSource;

  /// 额度时效:>24h、无时间戳、未来时间戳(>5min 容差,时钟污染)
  /// 一律按未知(fail-closed),未来戳不得永不过期。
  bool quotaStale(int nowMs) =>
      quotaUpdatedMs <= 0 || quotaUpdatedMs > nowMs + 5 * 60 * 1000 || nowMs - quotaUpdatedMs > 24 * 3600 * 1000;
  final int cooldownUntilMs;
  final int lastUsedMs;

  /// 封号风险确认时间;0=未确认,未确认账号不得启用自动化。
  final int riskAcknowledgedMs;
  final int authEpoch;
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
    AuthSource? authSource,
    bool? authCookieExact,
    bool? needsAuth,
    int? busyUntilMs,
    Object? quotaUsedPercent = _unset,
    int? quotaUpdatedMs,
    Object? quotaSource = _unset,
    int? cooldownUntilMs,
    int? lastUsedMs,
    int? riskAcknowledgedMs,
    int? authEpoch,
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
    authSource: authSource ?? this.authSource,
    authCookieExact: authCookieExact ?? this.authCookieExact,
    needsAuth: needsAuth ?? this.needsAuth,
    busyUntilMs: busyUntilMs ?? this.busyUntilMs,
    quotaUsedPercent: identical(quotaUsedPercent, _unset) ? this.quotaUsedPercent : quotaUsedPercent as int?,
    quotaUpdatedMs: quotaUpdatedMs ?? this.quotaUpdatedMs,
    quotaSource: identical(quotaSource, _unset) ? this.quotaSource : quotaSource as String?,
    cooldownUntilMs: cooldownUntilMs ?? this.cooldownUntilMs,
    lastUsedMs: lastUsedMs ?? this.lastUsedMs,
    riskAcknowledgedMs: riskAcknowledgedMs ?? this.riskAcknowledgedMs,
    authEpoch: authEpoch ?? this.authEpoch,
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
    'authSource': authSource.name,
    'authCookieExact': authCookieExact,
    'needsAuth': needsAuth,
    'busyUntilMs': busyUntilMs,
    'quotaUsedPercent': quotaUsedPercent,
    'quotaUpdatedMs': quotaUpdatedMs,
    'quotaSource': quotaSource,
    'cooldownUntilMs': cooldownUntilMs,
    'lastUsedMs': lastUsedMs,
    'riskAcknowledgedMs': riskAcknowledgedMs,
    'authEpoch': authEpoch,
    'createdMs': createdMs,
  };

  factory AccountRecord.fromJson(Map<String, dynamic> j) => AccountRecord(
    id: j['id'] as String,
    channel: AccountChannel.values.byName(j['channel'] as String),
    label: j['label'] as String,
    profileId: j['profileId'] as String,
    // 旧版明文 proxyUrl 不进内存记录;迁移由 AccountStore.list 先行处理。
    hasProxy: j['hasProxy'] as bool? ?? (j['proxyUrl'] is String && (j['proxyUrl'] as String).isNotEmpty),
    timezone: j['timezone'] as String?,
    userAgent: j['userAgent'] as String?,
    customSiteOrigin: j['customSiteOrigin'] as String?,
    enabled: j['enabled'] as bool? ?? false,
    authenticated: (j['needsAuth'] as bool? ?? false) ? false : (j['authenticated'] as bool? ?? false),
    // 旧记录无来源字段:已认证一律降 userAttested,不冒充已验证。
    // 迁移:verified 无精确 cookie 标记(2.6.20 前任意 cookie 捕获)
    // 降 userAttested,须重新登录捕获精确会话 cookie 才恢复 verified。
    authSource: _migratedAuthSource(j),
    authCookieExact: j['authCookieExact'] == true && j['authSource'] == 'verified',
    needsAuth: j['needsAuth'] as bool? ?? false,
    busyUntilMs: j['busyUntilMs'] as int? ?? 0,
    quotaUsedPercent: _clampQuota((j['quotaUsedPercent'] is num ? (j['quotaUsedPercent'] as num).toInt() : null) ?? (j['quotaPercent'] is num ? (j['quotaPercent'] as num).toInt() : null)),
    quotaUpdatedMs: j['quotaUpdatedMs'] is int ? j['quotaUpdatedMs'] as int : 0,
    // 落盘缺失 source 不得伪造合法来源:标 missing 判无效停发。
    // 旧字段 quotaPercent 供数时同判:只看 quotaUsedPercent
    // 会让构造器按渠道默认补 fetched/manual,未知冒充已知
    // (phase06b)。
    quotaSource: (j['quotaUsedPercent'] == null && j['quotaPercent'] == null)
        ? null
        : (j['quotaSource'] is String ? j['quotaSource'] as String : 'missing'),
    cooldownUntilMs: j['cooldownUntilMs'] as int? ?? 0,
    lastUsedMs: j['lastUsedMs'] as int? ?? 0,
    riskAcknowledgedMs: j['riskAcknowledgedMs'] as int? ?? 0,
    authEpoch: j['authEpoch'] as int? ?? 0,
    createdMs: j['createdMs'] as int? ?? 0,
  );
}

int? _clampQuota(int? q) => q?.clamp(0, 100);

AuthSource _migratedAuthSource(Map<String, dynamic> j) {
  final raw = AuthSource.values.where((e) => e.name == j['authSource']).firstOrNull;
  if (raw == AuthSource.verified && j['authCookieExact'] != true) {
    return (j['authenticated'] as bool? ?? false) ? AuthSource.userAttested : AuthSource.none;
  }
  return raw ?? ((j['authenticated'] as bool? ?? false) ? AuthSource.userAttested : AuthSource.none);
}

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

  Future<List<AccountRecord>> list() => _serialized(() async {
    await AntiBanPolicy.loadQuarantine();
    return _list();
  });

  // ---- 期1 账号 CRUD 语义面(计划 §3 store 行):create/update/get
  // 在 upsert 守卫之上加存在性语义,防 create 静默覆盖、update
  // 静默新建。删除不在此面:完整删除(vault+profile+store 三处)
  // 只走 AccountDeletionService,裸删元数据一律拒绝(见
  // _removeWithPermit),CRUD 的 D 由删除服务承接。
  // 本地元数据 CRUD 不查门:门管出站/轮询/缓存供数,建号本身
  // 零出站;启用/认证等转移仍由 upsert 守卫+生产者方法把关。

  /// 按 id 读单账号;不存在回 null,id 形态非法抛错不供数。
  Future<AccountRecord?> getById(String id) async {
    if (!isValidAccountId(id)) throw ArgumentError('ACCOUNT_ID_INVALID');
    return (await list()).where((a) => a.id == id).firstOrNull;
  }

  Future<bool> exists(String id) async => await getById(id) != null;

  Future<List<AccountRecord>> listByChannel(AccountChannel channel) async =>
      [for (final a in await list()) if (a.channel == channel) a];

  /// 新建账号:id 已存在拒绝(不覆盖既有账号/凭据绑定)。
  Future<AccountRecord> create(AccountRecord record) => _serialized(() async {
    if ((await _list()).any((a) => a.id == record.id)) {
      throw StateError('ACCOUNT_ALREADY_EXISTS:${record.id}');
    }
    return _upsert(record);
  });

  /// 更新既有账号:id 不存在拒绝(不静默新建);字段/转移守卫同 upsert。
  Future<AccountRecord> update(AccountRecord record) => _serialized(() async {
    if (!(await _list()).any((a) => a.id == record.id)) {
      throw StateError('ACCOUNT_NOT_FOUND:${record.id}');
    }
    return _upsert(record);
  });


  static const _schemaKeys = {
    'id', 'channel', 'label', 'profileId', 'hasProxy', 'timezone',
    'userAgent', 'customSiteOrigin', 'enabled', 'authenticated',
    'authSource', 'authCookieExact', 'needsAuth', 'busyUntilMs',
    'quotaUsedPercent', 'quotaPercent', 'quotaUpdatedMs', 'quotaSource',
    'cooldownUntilMs', 'lastUsedMs', 'riskAcknowledgedMs', 'authEpoch',
    'createdMs', 'proxyUrl',
  };

  /// 秘密字段识别(归一化键名:大小写/下划线/连字符变体同判,
  /// 嵌套 Map/List 递归):隔离/未知条目重存前一律抹除。
  static bool _isSecretKey(String k, {bool top = true}) {
    if (top && _schemaKeys.contains(k)) return false;
    final n = k.toLowerCase().replaceAll(RegExp(r'[^a-z0-9]'), '');
    // pass/pwd/jwt/seedphrase/totp/dsn/socks 等变体同判:
    // 只认 password/passwd 全称会被 pass/user_pwd 绕过残留
    // 明文(phase06b)。
    return n.contains('token') || n.contains('secret') ||
        n.contains('pass') || n.contains('pwd') ||
        n.contains('cookie') || n.contains('authorization') ||
        n.contains('credential') || n.contains('apikey') ||
        n.contains('proxy') || n.contains('private') ||
        n.contains('session') || n.contains('bearer') ||
        n.contains('jwt') || n.contains('mnemonic') ||
        n.contains('seedphrase') || n.contains('totp') ||
        n.contains('dsn') || n.contains('socks') ||
        n.contains('connectionstring') ||
        (n.endsWith('key') && n.length > 3) ||
        n == 'key' || n == 'auth' || n == 'otp' || n == 'pin' || n == 'cvv';
  }

  /// 良性键名下夹带秘密形值(URL userinfo/Bearer/键值秘密)
  /// 同样抹除:未知条目会被长期保留,note/memo 形残留不得
  /// 把代理口令明文留在 prefs(phase06b)。
  static bool _secretShapedValue(Object? v) =>
      v is String &&
      (RegExp(r'[a-z][a-z0-9+.-]*://[^/\s@]+@', caseSensitive: false).hasMatch(v) ||
          RegExp(r'Bearer\s+\S+', caseSensitive: false).hasMatch(v) ||
          RegExp(r'(cookie|token|password|passwd|passphrase|api[_-]?key|secret|authorization)\s*[:=]\s*\S+',
                  caseSensitive: false)
              .hasMatch(v));

  static Object? _stripSecrets(Object? v, {bool top = true}) => switch (v) {
        Map m => {
            for (final e in m.entries)
              if (!_isSecretKey('${e.key}', top: top) &&
                  // 顶层 proxyUrl 是旧版迁移入口:list() 同轮迁入
                  // vault 后抹除,不得在迁移前按秘密形值先删丢代理。
                  !(_secretShapedValue(e.value) &&
                      !(top && e.key == 'proxyUrl')))
                '${e.key}': _stripSecrets(e.value, top: false),
          },
        List l => [
            for (final e in l)
              if (!_secretShapedValue(e)) _stripSecrets(e, top: false),
          ],
        _ => v,
      };

  /// 已知合法条目判定(单源):畸形类型/负数时间戳/未知 authSource/
  /// 非整数额度一律隔离不供数,不砖整店、不降级冒充。
  static bool _knownEntry(Map<String, dynamic> e) {
    bool validId(Object? v) => v is String && isValidAccountId(v);
    bool optStr(String k, int max) => e[k] == null || (e[k] is String && (e[k] as String).length <= max);
    bool optBool(String k) => e[k] == null || e[k] is bool;
    bool optNonNegInt(String k) => e[k] == null || (e[k] is int && (e[k] as int) >= 0);
    // 越界额度(-50/150)隔离不供数:钳制会把畸形负值洗成
    // 0% 已用 ample 放行,未知/畸形一律 fail-closed(phase06b)。
    bool optQuota(String k) =>
        e[k] == null ||
        (e[k] is num &&
            (e[k] as num).isFinite &&
            (e[k] as num) == (e[k] as num).truncate() &&
            (e[k] as num) >= 0 &&
            (e[k] as num) <= 100);
    final channel = AccountChannel.values.where((c) => c.name == e['channel']).firstOrNull;
    return channel != null &&
        validId(e['id']) &&
        validId(e['profileId']) &&
        e['label'] is String &&
        (e['label'] as String).length <= 512 &&
        optStr('timezone', 64) &&
        optStr('userAgent', 512) &&
        optBool('hasProxy') &&
        optBool('enabled') &&
        optBool('authenticated') &&
        optBool('needsAuth') &&
        optBool('authCookieExact') &&
        (e['proxyUrl'] == null || e['proxyUrl'] is String) &&
        (e['authSource'] == null ||
            (e['authSource'] is String && AuthSource.values.any((x) => x.name == e['authSource']))) &&
        optNonNegInt('busyUntilMs') &&
        optNonNegInt('quotaUpdatedMs') &&
        optStr('quotaSource', 16) &&
        optNonNegInt('cooldownUntilMs') &&
        optNonNegInt('lastUsedMs') &&
        optNonNegInt('riskAcknowledgedMs') &&
        optNonNegInt('authEpoch') &&
        optNonNegInt('createdMs') &&
        optQuota('quotaUsedPercent') &&
        optQuota('quotaPercent') &&
        (channel == AccountChannel.custom
            ? (e['customSiteOrigin'] is String && validCustomOrigin(e['customSiteOrigin'] as String))
            : e['customSiteOrigin'] == null);
  }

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
    bool validId(Object? v) => v is String && isValidAccountId(v);
    bool known(Map<String, dynamic> e) => _knownEntry(e);
    // 隔离判定以入场形态为准:畸形 proxyUrl 被迁移抹除后
    // 条目不得变合法复活供数。存下标不存 Map 本体:剥秘密
    // 会换新 Map,identity 集合 contains 恒 false 致已知条目
    // 当轮消失(A5)。
    final knownBefore = {
      for (var i = 0; i < entries.length; i++)
        if (known(entries[i])) i,
    };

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
    // schema 外秘密字段(access_token/ProxyUrl/嵌套 refreshToken 等)
    // 在供数前抹除并落盘,不等下次保存才清。
    for (var i = 0; i < entries.length; i++) {
      final stripped = _stripSecrets(entries[i]) as Map<String, Object?>;
      if (jsonEncode(stripped) != jsonEncode(entries[i])) {
        entries[i] = stripped.cast<String, dynamic>();
        migrated = true;
      }
    }
    for (final e in entries) {
      if (!e.containsKey('proxyUrl')) continue;
      final legacy = e['proxyUrl'] is String ? e['proxyUrl'] as String : null;
      if (known(e) && legacy != null && legacy.isNotEmpty) {
        final existing = await _vault.get(e['id'] as String, proxyKind);
        if (existing != null && existing.isNotEmpty) {
          // 过期明文不得覆盖 vault 新代理:抹明文,hasProxy 以 vault 为准。
          e['hasProxy'] = true;
          e.remove('proxyUrl');
          migrated = true;
          continue;
        }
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
      for (var i = 0; i < entries.length; i++)
        if (knownBefore.contains(i)) AccountRecord.fromJson(entries[i]),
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
          final savedIds = {for (final a in all) a.id};
          for (final e in decoded) {
            if (e is! Map) continue;
            final m = e.cast<String, dynamic>();
            // 未知渠道/畸形隔离项保留不静默删除(与保存集 id 碰撞
            // 的除外),重存前递归抹秘密字段变体。
            if (!_knownEntry(m) && !savedIds.contains(m['id'])) {
              final stripped = (_stripSecrets(m) as Map<String, Object?>).cast<String, dynamic>();
              stripped.remove('proxyUrl');
              unknown.add(stripped);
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
  // 私有化:仅同库 AccountDeletionService 可签发删除许可,
  // 外部 beginDeletion+remove 绕完整删除的路封死。
  static String _beginDeletion(String id) {
    final r = Random.secure();
    final token = 'del-${List.generate(16, (_) => r.nextInt(256).toRadixString(16).padLeft(2, '0')).join()}';
    _deleting[id] = token;
    return token;
  }

  static void _endDeletion(String id, String token) {
    if (_deleting[id] == token) _deleting.remove(id);
  }

  /// 删除进行中查询:reserve/额度抓取/发送相位占位前必查,
  /// 只查快照 usable 会与删除检查形成 TOCTOU(A6)——删除
  /// 许可在检查前已签发,许可后一切新占位一律拒绝。
  static bool isDeleting(String id) => _deleting.containsKey(id);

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
    if (!isValidAccountId(record.id) ||
        !isValidAccountId(record.profileId) ||
        record.label.isEmpty ||
        record.label.length > 512 ||
        record.label.contains('\u0000') ||
        (record.timezone?.length ?? 0) > 64 ||
        (record.timezone?.contains('\u0000') ?? false) ||
        (record.userAgent?.length ?? 0) > 512 ||
        (record.userAgent?.contains('\u0000') ?? false) ||
        // 非秘密字段不得夹带秘密形值落盘(label/UA/timezone
        // 写入口同读入口口径,phase06b)。
        _secretShapedValue(record.label) ||
        _secretShapedValue(record.timezone) ||
        _secretShapedValue(record.userAgent) ||
        (record.proxyUrl?.length ?? 0) > 4096 ||
        (record.proxyUrl?.contains('\u0000') ?? false) ||
        record.createdMs < 0 ||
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
      if (old == null &&
          (record.enabled ||
              record.authenticated ||
              record.authSource != AuthSource.none ||
              record.riskAcknowledgedMs > 0)) {
        throw StateError('ACCOUNT_TRANSITION_GUARD');
      }
      // enabled 翻转只能走 setEnabled 生产者(门/custom origin 全查),
      // 通用 upsert 不得绕门启用或静默停用。
      if (old != null && record.enabled != old.enabled) {
        throw StateError('ACCOUNT_TRANSITION_GUARD');
      }
      if (old != null &&
          ((old.needsAuth && !record.needsAuth) ||
              (!old.authenticated && record.authenticated) ||
              (record.authSource != old.authSource) ||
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
              record.quotaUsedPercent != old.quotaUsedPercent ||
              record.quotaUpdatedMs != old.quotaUpdatedMs ||
              record.quotaSource != old.quotaSource ||
              record.authCookieExact != old.authCookieExact ||
              record.authEpoch != old.authEpoch)) {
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
    if (stored.channel == AccountChannel.custom) AccountChannelGate.requireCustomOrigin(stored.customSiteOrigin);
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
    if (stored.channel == AccountChannel.custom) AccountChannelGate.requireCustomOrigin(stored.customSiteOrigin);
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

  /// 额度生产者(内部):来源必标,CAS 期望时间戳防旧值覆盖新值。
  Future<AccountRecord> _recordQuota(
    AccountRecord record,
    int? usedPercent, {
    required String? source,
    int? expectedQuotaUpdatedMs,
    int? stampMs,
  }) async {
    _requireNotDeleting(record.id);
    final stored = await _bound(record);
    if (expectedQuotaUpdatedMs != null && stored.quotaUpdatedMs != expectedQuotaUpdatedMs) {
      throw StateError('QUOTA_CAS_CONFLICT');
    }
    final now = DateTime.now().millisecondsSinceEpoch;
    final stamp = usedPercent == null ? 0 : (stampMs ?? now);
    if (usedPercent != null && (stamp <= 0 || stamp > now + 5 * 60 * 1000)) {
      throw StateError('QUOTA_STAMP_INVALID');
    }
    return _upsert(
      stored.copyWith(
        quotaUsedPercent: usedPercent,
        quotaUpdatedMs: stamp,
        quotaSource: usedPercent == null ? null : source,
        proxyUrl: null,
        hasProxy: stored.hasProxy,
      ),
      trustedTransition: true,
    );
  }

  /// 手动额度守卫:仅无抓取源渠道、门开、已认证、非 needsAuth/
  /// 冷却/忙/隔离;抓取额度禁止手动覆盖;值域 0..100。
  Future<AccountRecord> recordManualQuota(AccountRecord record, int usedPercent, {int? expectedQuotaUpdatedMs}) => _serialized(() async {
    if (usedPercent < 0 || usedPercent > 100) throw StateError('QUOTA_VALUE_INVALID');
    final stored = await _bound(record);
    AccountChannelGate.require(stored.channel);
    if (stored.channel == AccountChannel.custom) AccountChannelGate.requireCustomOrigin(stored.customSiteOrigin);
    if (stored.channel == AccountChannel.cue ||
        stored.channel == AccountChannel.xiaodou ||
        stored.channel == AccountChannel.gemini ||
        stored.channel == AccountChannel.dot) {
      throw StateError('QUOTA_MANUAL_NOT_ALLOWED');
    }
    final now = DateTime.now().millisecondsSinceEpoch;
    final all = await _list();
    if (!stored.enabled || stored.riskAcknowledgedMs <= 0 ||
        !stored.authenticated || stored.authSource != AuthSource.verified || !stored.authCookieExact ||
        stored.needsAuth || stored.hasProxy ||
        stored.cooldownUntilMs > now || stored.busyUntilMs > now ||
        AntiBanPolicy.isQuarantined(stored.channel) || AntiBanPolicy.isQuotaBusy(stored.id) ||
        AntiBanPolicy.isQuotaBusyChannel(stored.channel) ||
        AntiBanPolicy.hasReservationForChannel(stored.channel) ||
        AntiBanPolicy.hasUnresolvedSendPhase(stored.channel) ||
        AntiBanPolicy.isReserved(stored.id, now) ||
        all.any((a) => a.channel == stored.channel && a.id != stored.id && (a.needsAuth || a.cooldownUntilMs > now))) {
      throw StateError('QUOTA_MANUAL_GUARD');
    }
    if (stored.quotaSource == 'fetched' && !stored.quotaStale(now)) {
      throw StateError('QUOTA_FETCHED_NOT_MANUAL');
    }
    return _recordQuota(stored, usedPercent, source: 'manual', expectedQuotaUpdatedMs: expectedQuotaUpdatedMs);
  });

  /// 手动额度消费:一轮提交/未知/成功后失效,快照不得 24h 连发。
  Future<void> invalidateManualQuota(AccountRecord record) => _serialized(() async {
    final stored = await _bound(record);
    if (stored.quotaUsedPercent == null) return; // manual/fetched 一轮后均失效防连发
    await _recordQuota(stored, null, source: null);
  });

  /// 抓取额度落盘(syncQuota 专用):CAS+抓取开始时刻打戳,
  /// 旧抓取不得覆盖新值刷新 TTL。usedPercent=null 清未知。
  Future<AccountRecord> recordFetchedQuota(
    AccountRecord record,
    int? usedPercent, {
    required int expectedQuotaUpdatedMs,
    required int fetchStartedMs,
  }) => _serialized(() async {
    if (usedPercent != null) {
      // 锁内排除复查(TOCTOU):门/启用/auth/代理/冷却/隔离/停轮
      // 任一变化不落盘抓取额度,清旧额度防放行。
      final stored = await _bound(record);
      final now = DateTime.now().millisecondsSinceEpoch;
      final all = await _list();
      if (!AccountChannelGate.allows(stored.channel) ||
          !stored.enabled || stored.riskAcknowledgedMs <= 0 ||
          stored.needsAuth || !stored.authenticated ||
          stored.authSource != AuthSource.verified || !stored.authCookieExact ||
          stored.hasProxy || stored.cooldownUntilMs > now || stored.busyUntilMs > now ||
          AntiBanPolicy.hasReservationForChannel(stored.channel) ||
          AntiBanPolicy.hasUnresolvedSendPhase(stored.channel) ||
          AntiBanPolicy.isQuarantined(stored.channel) ||
          all.any((a) => a.channel == stored.channel && a.id != stored.id &&
              (a.needsAuth || a.cooldownUntilMs > now))) {
        await _recordQuota(stored, null, source: null,
            expectedQuotaUpdatedMs: stored.quotaUpdatedMs, stampMs: fetchStartedMs);
        throw StateError('QUOTA_FETCH_EXCLUDED_AT_COMMIT');
      }
    }
    return _recordQuota(record, usedPercent, source: 'fetched',
        expectedQuotaUpdatedMs: expectedQuotaUpdatedMs, stampMs: fetchStartedMs);
  });

  /// 兼容旧入口:等同手动额度守卫,不再是无守卫万能写。
  Future<AccountRecord> recordQuota(AccountRecord record, int? usedPercent) async {
    if (usedPercent == null) {
      return _serialized(() => _recordQuota(record, null, source: null));
    }
    return recordManualQuota(record, usedPercent);
  }

  /// 使用生产者:最近使用+忙碌截止落盘(间隔/并发依据)。
  Future<AccountRecord> markUsed(
    AccountRecord record,
    int nowMs, {
    int busyMs = 660000,
    required String reservationToken,
  }) => _serialized(() async {
    if (busyMs <= 0 || busyMs > 3600000) throw StateError('MARK_USED_BUSY_INVALID');
    _requireNotDeleting(record.id);
    final stored = await _bound(record);
    // 忙所有权:须持本账号预留 token,任意调用方不得占忙。
    if (!AntiBanPolicy.ownsReservation(stored.id, reservationToken, nowMs)) {
      throw StateError('RESERVATION_TOKEN_MISMATCH');
    }
    // 锁内全查(与 adopt 同严):排队期间门关/停用/额度清/代理/
    // source 漂移/冲突落地不得照常发送。
    AccountChannelGate.require(stored.channel);
    if (stored.channel == AccountChannel.custom) AccountChannelGate.requireCustomOrigin(stored.customSiteOrigin);
    final all = await _list();
    if (AntiBanPolicy.isQuarantined(stored.channel) ||
        all.any((a) => a.channel == stored.channel && (a.cooldownUntilMs > nowMs || a.needsAuth)) ||
        all.any((a) => a.id != stored.id && a.profileId == stored.profileId) ||
        !stored.enabled || stored.riskAcknowledgedMs <= 0 || !stored.authenticated || stored.needsAuth ||
        stored.hasProxy || stored.busyUntilMs > nowMs || AntiBanPolicy.isQuotaBusy(stored.id) ||
        AntiBanPolicy.isQuotaBusyChannel(stored.channel) ||
        AntiBanPolicy.hasUnresolvedSendPhase(stored.channel) ||
        stored.quotaUsedPercent == null || stored.quotaStale(nowMs) || stored.quotaUsedPercent! >= 100 ||
        (stored.channel == AccountChannel.muse && stored.quotaUsedPercent! >= 85) ||
        !AntiBanPolicy.validQuotaSource(stored) ||
        !AntiBanPolicy.intervalOk(stored, nowMs) ||
        stored.authSource != AuthSource.verified ||
        !stored.authCookieExact) {
      throw StateError('MARK_USED_STOP_ROUND');
    }
    if (!AntiBanPolicy.isClaimed(reservationToken) || AntiBanPolicy.isConsumedClaimed(reservationToken)) {
      throw StateError('RESERVATION_NOT_CLAIMED_OR_CONSUMED');
    }
    if (nowMs < stored.lastUsedMs) throw StateError('CLOCK_ROLLBACK');
    final used = await _upsert(
      stored.copyWith(lastUsedMs: nowMs, busyUntilMs: nowMs + busyMs, proxyUrl: null, hasProxy: stored.hasProxy),
      trustedTransition: true,
    );
    AntiBanPolicy.consumeClaimed(reservationToken); // 落盘成功才烧 token,失败可重试
    return used;
  });

  /// 清 busy CAS:成功/终态后清忙保留 lastUsed 间隔;只清自己
  /// markUsed 写下的 busyUntil,不得清他人新占。
  Future<void> clearBusy(AccountRecord record, {required int expectedBusyUntilMs}) => _serialized(() async {
    final stored = await _bound(record);
    if (stored.busyUntilMs != expectedBusyUntilMs || stored.busyUntilMs == 0) return;
    await _upsert(stored.copyWith(busyUntilMs: 0, proxyUrl: null, hasProxy: stored.hasProxy),
        trustedTransition: true);
  });

  Future<AccountRecord> markNeedsAuth(AccountRecord record, int nowMs) => _serialized(() async {
    _requireNotDeleting(record.id);
    final stored = await _bound(record);
    await _deleteCaptureMarker(stored);
    return _upsert(
      stored.copyWith(
        enabled: false,
        authenticated: false,
        needsAuth: true,
        busyUntilMs: 0,
        cooldownUntilMs: nowMs + 120000,
        quotaUsedPercent: null,
        quotaUpdatedMs: 0,
        quotaSource: null,
        authEpoch: stored.authEpoch + 1,
        proxyUrl: null,
        hasProxy: stored.hasProxy,
      ),
      trustedTransition: true,
    );
  });

  /// needsAuth 恢复:仅人工重新登录确认后;恢复后仍停用,须手动启用。
  Future<AccountRecord> recoverAuth(
    AccountRecord record, {
    required bool loginConfirmed,
    AuthSource source = AuthSource.userAttested,
  }) => _serialized(() async {
    if (!loginConfirmed) throw StateError('AUTH_RECOVERY_NOT_CONFIRMED');
    if (source == AuthSource.none) throw StateError('AUTH_SOURCE_NONE');
    _requireNotDeleting(record.id);
    // 新鲜重读后按落盘记录查门,不信调用方过期快照的渠道/站点。
    final stored = await _bound(record);
    AccountChannelGate.require(stored.channel);
    if (stored.channel == AccountChannel.custom) AccountChannelGate.requireCustomOrigin(stored.customSiteOrigin);
    if (!stored.needsAuth) throw StateError('AUTH_RECOVERY_NOT_NEEDED');
    if (source == AuthSource.verified) {
      await _requireCaptureMarker(stored);
      await _deleteCaptureMarker(stored); // 原子消费:落盘失败标记已烧,重捕获
    }
    final recovered = await _upsert(
      stored.copyWith(
        enabled: false,
        authenticated: true,
        authSource: source,
        authCookieExact: source == AuthSource.verified,
        needsAuth: false,
        busyUntilMs: 0,
        cooldownUntilMs: 0,
        quotaUsedPercent: null,
        quotaUpdatedMs: 0,
        quotaSource: null,
        proxyUrl: null,
        hasProxy: stored.hasProxy,
      ),
      trustedTransition: true,
    );
    return recovered; // 不整清隔离:他号在飞令牌保留
  });

  Future<void> _deleteCaptureMarker(AccountRecord stored) async {
    final d = descriptorForAccount(stored);
    if (d != null) await _vault.deleteKind(stored.id, 'cookie:${d.cookieDomain}');
  }

  /// verified 凭据核实:source 自称不作数,vault 须有捕获标记
  /// (captureCookieToVault 原生精确 cookie 捕获后写入并重读核实)。
  Future<void> _requireCaptureMarker(AccountRecord stored) async {
    final descriptor = descriptorForAccount(stored);
    if (descriptor == null) throw StateError('VERIFIED_NO_DESCRIPTOR');
    final marker = await _vault.get(stored.id, 'cookie:${descriptor.cookieDomain}');
    // v2 证据:绑 channel/profile/domain/捕获时刻(10 分钟新鲜窗),
    // 陈旧/伪造/串号 marker 不得恢复 verified。
    try {
      final v = jsonDecode(marker ?? '');
      final now = DateTime.now().millisecondsSinceEpoch;
      if (v is! Map || v['v'] != 2 || v['channel'] != stored.channel.name ||
          v['profileId'] != stored.profileId || v['domain'] != descriptor.cookieDomain ||
          v['authEpoch'] != stored.authEpoch ||
          v['mask'] is! String || (v['mask'] as String).isEmpty ||
          v['capturedMs'] is! int || (v['capturedMs'] as int) > now + 60000 ||
          now - (v['capturedMs'] as int) > 10 * 60 * 1000) {
        throw StateError('VERIFIED_CAPTURE_MARKER_MISSING');
      }
    } on StateError { rethrow; } catch (_) {
      throw StateError('VERIFIED_CAPTURE_MARKER_MISSING');
    }
  }

  /// 捕获标记写入进 store 串行锁并复查 authEpoch:封号前在途捕获
  /// 落地时 epoch 已变则拒绝,旧捕获不得复活 verified。
  Future<void> writeCaptureMarker(AccountRecord record, String marker, int expectedEpoch) =>
      _serialized(() async {
        _requireNotDeleting(record.id);
        final stored = await _bound(record);
        if (stored.authEpoch != expectedEpoch) throw StateError('CAPTURE_MARKER_EPOCH_STALE');
        final d = descriptorForAccount(stored);
        if (d == null) throw StateError('VERIFIED_NO_DESCRIPTOR');
        await _vault.put(stored.id, 'cookie:${d.cookieDomain}', marker);
        if (await _vault.get(stored.id, 'cookie:${d.cookieDomain}') != marker) {
          await _vault.deleteKind(stored.id, 'cookie:${d.cookieDomain}');
          throw StateError('COOKIE_CAPTURE_VERIFY_FAILED');
        }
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

  /// 首认证生产者:登录确认后未认证->已认证(仍停用),解启用死锁。
  Future<AccountRecord> confirmFirstAuth(
    AccountRecord record, {
    required bool loginConfirmed,
    AuthSource source = AuthSource.userAttested,
  }) => _serialized(() async {
    if (!loginConfirmed) throw StateError('AUTH_NOT_CONFIRMED');
    if (source == AuthSource.none) throw StateError('AUTH_SOURCE_NONE');
    _requireNotDeleting(record.id);
    final stored = await _bound(record);
    AccountChannelGate.require(stored.channel);
    if (stored.channel == AccountChannel.custom) {
      AccountChannelGate.requireCustomOrigin(stored.customSiteOrigin);
    }
    if (stored.needsAuth) throw StateError('AUTH_USE_RECOVER');
    if (source == AuthSource.verified) {
      await _requireCaptureMarker(stored);
      await _deleteCaptureMarker(stored);
    }
    final confirmed = await _upsert(
      stored.copyWith(
        authenticated: true,
        authSource: source,
        authCookieExact: source == AuthSource.verified,
        enabled: false,
        quotaUsedPercent: null,
        quotaUpdatedMs: 0,
        quotaSource: null,
        proxyUrl: null,
        hasProxy: stored.hasProxy,
      ),
      trustedTransition: true,
    );
    return confirmed;
  });

  /// 启用生产者:启用须已认证+风险确认+门开;停用随时可。
  Future<AccountRecord> setEnabled(AccountRecord record, bool enabled) => _serialized(() async {
    _requireNotDeleting(record.id);
    final stored = await _bound(record);
    if (enabled) {
      AccountChannelGate.require(stored.channel);
      if (stored.channel == AccountChannel.custom) {
        AccountChannelGate.requireCustomOrigin(stored.customSiteOrigin);
      }
      if (!stored.authenticated || stored.needsAuth || stored.riskAcknowledgedMs <= 0) {
        throw StateError('ACCOUNT_ENABLE_GUARD');
      }
    }
    return _upsert(
      stored.copyWith(enabled: enabled, proxyUrl: null, hasProxy: stored.hasProxy),
      trustedTransition: true,
    );
  });

  /// 协议变更生产者:停用+NeedsAuth+冷却,不自动重试撞新协议。
  Future<AccountRecord> markProtocolChanged(AccountRecord record, int nowMs) => _serialized(() async {
    _requireNotDeleting(record.id);
    final stored = await _bound(record);
    await _deleteCaptureMarker(stored);
    return _upsert(
      stored.copyWith(
        enabled: false,
        authenticated: false,
        needsAuth: true,
        busyUntilMs: 0,
        cooldownUntilMs: nowMs + 120000,
        quotaUsedPercent: null,
        quotaUpdatedMs: 0,
        quotaSource: null,
        authEpoch: stored.authEpoch + 1,
        proxyUrl: null,
        hasProxy: stored.hasProxy,
      ),
      trustedTransition: true,
    );
  });

  /// 批量导入原子落盘:全校验后一次保存,无半导入。
  Future<List<AccountRecord>> batchImport(List<AccountRecord> records) => _serialized(() async {
    final all = await _list();
    final ids = {for (final a in all) a.id};
    final profiles = {for (final a in all) a.profileId};
    for (final r in records) {
      if (r.enabled ||
          r.authenticated ||
          r.authSource != AuthSource.none ||
          r.authCookieExact ||
          r.needsAuth ||
          r.riskAcknowledgedMs != 0 ||
          r.hasProxy ||
          r.quotaUsedPercent != null ||
          r.quotaUpdatedMs != 0 ||
          r.quotaSource != null ||
          r.cooldownUntilMs != 0 ||
          r.busyUntilMs != 0 ||
          r.lastUsedMs != 0) {
        throw StateError('IMPORT_RECORD_NOT_FRESH');
      }
      if (!isValidAccountId(r.id) || !isValidAccountId(r.profileId)) {
        throw StateError('IMPORT_ID_INVALID');
      }
      if (_deleting.containsKey(r.id)) throw StateError('ACCOUNT_DELETION_IN_PROGRESS');
      if (r.label.isEmpty || r.label.length > 512 || r.label.contains('\u0000') ||
          (r.timezone?.length ?? 0) > 64 || (r.timezone?.contains('\u0000') ?? false) ||
          (r.userAgent?.length ?? 0) > 512 || (r.userAgent?.contains('\u0000') ?? false) ||
          (r.proxyUrl != null && r.proxyUrl!.isNotEmpty) ||
          r.authEpoch != 0 || r.createdMs < 0) {
        throw StateError('IMPORT_FIELD_INVALID');
      }
      if (!ids.add(r.id) || !profiles.add(r.profileId)) throw StateError('IMPORT_COLLISION');
      if (r.channel == AccountChannel.custom ? !validCustomOrigin(r.customSiteOrigin) : r.customSiteOrigin != null) {
        throw StateError('IMPORT_CUSTOM_SITE_INVALID');
      }
    }
    final next = [...all, ...records];
    await _save(next);
    return records;
  });

  /// 删除停用生产者(删除互斥内唯一允许的写)。
  Future<AccountRecord> disableForDeletion(AccountRecord record) => _serialized(() async {
    // 仅删除服务持许可期间可为:外部调用清 busy+停用再重启用
    // 不得绕单账号并发。
    if (!_deleting.containsKey(record.id)) throw StateError('DISABLE_REQUIRES_DELETION_SERVICE');
    final stored = await _bound(record);
    return _upsert(
      stored.copyWith(enabled: false, busyUntilMs: 0, proxyUrl: null, hasProxy: stored.hasProxy),
      trustedTransition: true,
    );
  });

  /// 删除中止回滚:停用落盘后复查在飞命中时恢复删除前
  /// enabled/busy,仅删除许可期间可为(A6)。
  Future<AccountRecord> restoreAfterDeletionAbort(AccountRecord original) => _serialized(() async {
    if (!_deleting.containsKey(original.id)) {
      throw StateError('RESTORE_REQUIRES_DELETION_SERVICE');
    }
    final stored = await _bound(original);
    return _upsert(
      stored.copyWith(
        enabled: original.enabled,
        busyUntilMs: original.busyUntilMs,
        proxyUrl: null,
        hasProxy: stored.hasProxy,
      ),
      trustedTransition: true,
    );
  });

  /// 删除元数据记录,返回是否原本存在;落盘失败抛错、记录保留。
  /// 完整删除(vault/profile/媒体)走 AccountDeletionService,勿直接调此。
  /// 元数据删除仅删除服务持许可可为(同库私有许可),裸删一律拒绝,
  /// 禁用账号也不例外,防 vault/profile/媒体孤儿。
  Future<bool> _removeWithPermit(String id, String permit) => _serialized(() async {
    if (_deleting[id] != permit) throw StateError('ACCOUNT_REMOVE_REQUIRES_DELETION_SERVICE');
    final all = await _list();
    if (!all.any((a) => a.id == id)) return false;
    await _save([
      for (final a in all)
        if (a.id != id) a,
    ]);
    return true;
  });

  /// 孤儿清理(phase06b):已知记录不存在时,同 id 的未知/隔离
  /// 条目仍可能残留 prefs 且堵住重建/删除;删除服务持许可
  /// 时按 id 抹除该条目并复读核实。返回是否原本有残留条目。
  Future<bool> _purgeUnknownWithPermit(String id, String permit) =>
      _serialized(() async {
        if (_deleting[id] != permit) {
          throw StateError('ACCOUNT_REMOVE_REQUIRES_DELETION_SERVICE');
        }
        final prefs = await _prefs;
        final raw = prefs.getString(_key);
        if (raw == null || raw.isEmpty) return false;
        final decoded = jsonDecode(raw);
        if (decoded is! List) throw const FormatException('ACCOUNT_STORE_CORRUPT');
        final kept = <Map<String, dynamic>>[];
        var purged = false;
        for (final e in decoded) {
          if (e is Map && e['id'] == id) {
            purged = true;
            continue;
          }
          if (e is Map) kept.add(e.cast<String, dynamic>());
        }
        if (purged) await _saveRaw(prefs, kept);
        final verify = prefs.getString(_key);
        if (verify != null &&
            verify.isNotEmpty &&
            (jsonDecode(verify) as List)
                .any((e) => e is Map && e['id'] == id)) {
          throw StateError('ACCOUNT_PURGE_VERIFY_FAILED');
        }
        return purged;
      });
}
