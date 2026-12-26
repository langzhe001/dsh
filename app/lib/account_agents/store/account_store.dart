// 账号元数据 store:只存非秘密字段(凭据在 vault)。
// 抗封字段对齐原项目 account-session:每账号独立 profile/代理/时区/UA,
// 额度百分比、冷却截止、粘性选择、风险确认记录。
import 'dart:convert';

import 'package:shared_preferences/shared_preferences.dart';

import '../gate/account_channel_gate.dart';

class AccountRecord {
  const AccountRecord({
    required this.id,
    required this.channel,
    required this.label,
    required this.profileId,
    this.proxyUrl,
    this.timezone,
    this.userAgent,
    this.enabled = false,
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
  final String? proxyUrl;
  final String? timezone;
  final String? userAgent;
  final bool enabled;

  /// 订阅额度已用百分比;null=未知(按 50% 误判明示,见抗封策略)。
  final int? quotaPercent;
  final int cooldownUntilMs;
  final int lastUsedMs;

  /// 封号风险确认时间;0=未确认,未确认账号不得启用自动化。
  final int riskAcknowledgedMs;
  final int createdMs;

  AccountRecord copyWith({
    String? label,
    String? proxyUrl,
    String? timezone,
    String? userAgent,
    bool? enabled,
    int? quotaPercent,
    int? cooldownUntilMs,
    int? lastUsedMs,
    int? riskAcknowledgedMs,
  }) => AccountRecord(
    id: id,
    channel: channel,
    label: label ?? this.label,
    profileId: profileId,
    proxyUrl: proxyUrl ?? this.proxyUrl,
    timezone: timezone ?? this.timezone,
    userAgent: userAgent ?? this.userAgent,
    enabled: enabled ?? this.enabled,
    quotaPercent: quotaPercent ?? this.quotaPercent,
    cooldownUntilMs: cooldownUntilMs ?? this.cooldownUntilMs,
    lastUsedMs: lastUsedMs ?? this.lastUsedMs,
    riskAcknowledgedMs: riskAcknowledgedMs ?? this.riskAcknowledgedMs,
    createdMs: createdMs,
  );

  Map<String, Object?> toJson() => {
    'id': id,
    'channel': channel.name,
    'label': label,
    'profileId': profileId,
    'proxyUrl': proxyUrl,
    'timezone': timezone,
    'userAgent': userAgent,
    'enabled': enabled,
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
    proxyUrl: j['proxyUrl'] as String?,
    timezone: j['timezone'] as String?,
    userAgent: j['userAgent'] as String?,
    enabled: j['enabled'] as bool? ?? false,
    quotaPercent: j['quotaPercent'] as int?,
    cooldownUntilMs: j['cooldownUntilMs'] as int? ?? 0,
    lastUsedMs: j['lastUsedMs'] as int? ?? 0,
    riskAcknowledgedMs: j['riskAcknowledgedMs'] as int? ?? 0,
    createdMs: j['createdMs'] as int? ?? 0,
  );
}

class AccountStore {
  AccountStore({SharedPreferences? prefs}) : _prefsOverride = prefs;
  final SharedPreferences? _prefsOverride;
  static const _key = 'account_agents.accounts.v1';
  Future<SharedPreferences> get _prefs async => _prefsOverride ?? SharedPreferences.getInstance();

  Future<List<AccountRecord>> list() async {
    final raw = (await _prefs).getString(_key);
    if (raw == null || raw.isEmpty) return [];
    return [for (final e in jsonDecode(raw) as List) AccountRecord.fromJson(e as Map<String, dynamic>)];
  }

  Future<void> _save(List<AccountRecord> all) async =>
      (await _prefs).setString(_key, jsonEncode([for (final a in all) a.toJson()]));

  Future<void> upsert(AccountRecord record) async {
    final all = await list();
    final i = all.indexWhere((a) => a.id == record.id);
    // profile 独占:新账号不得占用已有账号的 profileId。
    if (all.any((a) => a.id != record.id && a.profileId == record.profileId)) {
      throw StateError('PROFILE_ALREADY_OWNED');
    }
    if (i >= 0) {
      all[i] = record;
    } else {
      all.add(record);
    }
    await _save(all);
  }

  Future<void> remove(String id) async => _save([for (final a in await list()) if (a.id != id) a]);
}
