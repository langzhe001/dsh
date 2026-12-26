// 账号元数据 store:只存非秘密字段(凭据在 vault)。
// proxyUrl 含代理凭据,属秘密:只进 vault(kind=proxyUrl),SharedPreferences
// 只留 hasProxy 布尔;旧版明文 proxyUrl 在 list() 时迁移进 vault 并抹除,
// 迁移失败抛错不供数(fail-closed)。
// 抗封字段对齐原项目 account-session:每账号独立 profile/代理/时区/UA,
// 额度百分比、冷却截止、粘性选择、风险确认、认证态、忙碌截止。
import 'dart:convert';

import 'package:shared_preferences/shared_preferences.dart';

import '../gate/account_channel_gate.dart';
import '../vault/account_vault.dart';

const _unset = Object();

class AccountRecord {
  const AccountRecord({
    required this.id,
    required this.channel,
    required this.label,
    required this.profileId,
    this.proxyUrl,
    this.hasProxy = false,
    this.timezone,
    this.userAgent,
    this.enabled = false,
    this.authenticated = false,
    this.busyUntilMs = 0,
    this.quotaPercent,
    this.cooldownUntilMs = 0,
    this.lastUsedMs = 0,
    this.riskAcknowledgedMs = 0,
    required this.createdMs,
  });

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
  final bool enabled;

  /// 登录态是否已确认有效;未认证不得进入自动化流程。
  final bool authenticated;

  /// 忙碌截止时刻(单账号并发 1);未到时刻不得再派活。
  final int busyUntilMs;

  /// 订阅额度已用百分比;null=未知(按 50% 误判明示,见抗封策略)。
  final int? quotaPercent;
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
    String? timezone,
    String? userAgent,
    bool? enabled,
    bool? authenticated,
    int? busyUntilMs,
    int? quotaPercent,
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
    timezone: timezone ?? this.timezone,
    userAgent: userAgent ?? this.userAgent,
    enabled: enabled ?? this.enabled,
    authenticated: authenticated ?? this.authenticated,
    busyUntilMs: busyUntilMs ?? this.busyUntilMs,
    quotaPercent: quotaPercent ?? this.quotaPercent,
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
    'enabled': enabled,
    'authenticated': authenticated,
    'busyUntilMs': busyUntilMs,
    'quotaPercent': quotaPercent,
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
    enabled: j['enabled'] as bool? ?? false,
    authenticated: j['authenticated'] as bool? ?? false,
    busyUntilMs: j['busyUntilMs'] as int? ?? 0,
    quotaPercent: j['quotaPercent'] as int?,
    cooldownUntilMs: j['cooldownUntilMs'] as int? ?? 0,
    lastUsedMs: j['lastUsedMs'] as int? ?? 0,
    riskAcknowledgedMs: j['riskAcknowledgedMs'] as int? ?? 0,
    createdMs: j['createdMs'] as int? ?? 0,
  );
}

class AccountStore {
  AccountStore({SharedPreferences? prefs, AccountVault? vault})
    : _prefsOverride = prefs,
      _vault = vault ?? AccountVault(prefs: prefs);
  final SharedPreferences? _prefsOverride;
  final AccountVault _vault;
  static const _key = 'account_agents.accounts.v1';
  static const proxyKind = 'proxyUrl';
  Future<SharedPreferences> get _prefs async => _prefsOverride ?? SharedPreferences.getInstance();

  Future<List<AccountRecord>> list() async {
    final prefs = await _prefs;
    final raw = prefs.getString(_key);
    if (raw == null || raw.isEmpty) return [];
    final entries = [for (final e in jsonDecode(raw) as List) (e as Map).cast<String, dynamic>()];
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
    return [for (final e in entries) AccountRecord.fromJson(e)];
  }

  Future<void> _saveRaw(SharedPreferences prefs, List<Map<String, dynamic>> entries) async {
    if (!await prefs.setString(_key, jsonEncode(entries))) {
      throw StateError('ACCOUNT_STORE_PERSIST_FAILED');
    }
  }

  Future<void> _save(List<AccountRecord> all) async =>
      _saveRaw(await _prefs, [for (final a in all) a.toJson().cast<String, dynamic>()]);

  /// 写入记录;带 proxyUrl 时先落 vault 再落元数据,元数据落盘失败
  /// 回滚刚写的代理(仅当此前无代理),整体抛错不假成功。
  Future<AccountRecord> upsert(AccountRecord record) async {
    if (record.id.isEmpty || record.profileId.isEmpty) {
      throw ArgumentError('ACCOUNT_ID_OR_PROFILE_EMPTY');
    }
    final all = await list();
    final i = all.indexWhere((a) => a.id == record.id);
    // profile 独占:新账号不得占用已有账号的 profileId。
    if (all.any((a) => a.id != record.id && a.profileId == record.profileId)) {
      throw StateError('PROFILE_ALREADY_OWNED');
    }
    var stored = record;
    var wroteProxy = false;
    final hadProxyBefore = i >= 0 && all[i].proxyConfigured;
    if (record.proxyUrl != null && record.proxyUrl!.isNotEmpty) {
      await _vault.put(record.id, proxyKind, record.proxyUrl!);
      wroteProxy = true;
      stored = record.copyWith(hasProxy: true);
    }
    if (i >= 0) {
      all[i] = stored;
    } else {
      all.add(stored);
    }
    try {
      await _save(all);
    } catch (_) {
      if (wroteProxy && !hadProxyBefore) {
        try {
          await _vault.deleteKind(record.id, proxyKind);
        } catch (_) {}
      }
      rethrow;
    }
    return stored;
  }

  /// 门控读取代理真值:渠道门关时不读 vault。
  Future<String?> resolveProxyUrl(AccountRecord record) async {
    AccountChannelGate.require(record.channel);
    if (!record.proxyConfigured) return null;
    return _vault.get(record.id, proxyKind);
  }

  /// 删除元数据记录,返回是否原本存在;落盘失败抛错、记录保留。
  /// 完整删除(vault/profile/媒体)走 AccountDeletionService,勿直接调此。
  Future<bool> remove(String id) async {
    final all = await list();
    if (!all.any((a) => a.id == id)) return false;
    await _save([
      for (final a in all)
        if (a.id != id) a,
    ]);
    return true;
  }
}
