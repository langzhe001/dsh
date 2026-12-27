// 期5:账号额度板(窗口形状,非 balance)+手动口令加密导出(D-7 默认不做,
// 此为可选实现,默认关)。期6可选件(网关/IM/Gemini自动化/群自动化/笔记)
// 按默认值全部关闭,逐个立项才开。
//
// 导出 schema allowlist:只出 id/channel/label/timezone/userAgent,
// 密钥类字段(cookie/token/proxyUrl/password/secret/apiKey/profileId/
// 额度/冷却/认证态)结构上进不了导出。salt 内部安全随机生成,
// AAD 绑 version/kdf/iterations/salt,防降级篡改。
// 导入先 preview:解密+schema 校验+密钥字段拒绝,只回预览不落盘;
// 预览记录强制 enabled=false/未确认风险/未认证/profile 待重建。
import 'dart:convert';
import 'dart:math';

import 'package:cryptography/cryptography.dart' show Hmac, Pbkdf2, SecretBox, SecretKey;
import 'package:cryptography/dart.dart' show DartAesGcm;

import 'package:shared_preferences/shared_preferences.dart';

import '../gate/account_channel_gate.dart';
import 'account_store.dart';
import 'anti_ban_policy.dart';

class QuotaWindow {
  QuotaWindow({required int usedPercent, this.resetAtMs, this.windowSeconds, this.quotaSource, this.updatedMs})
    : usedPercent = usedPercent.clamp(0, 100) {
    if ((resetAtMs != null && (resetAtMs! <= DateTime.now().millisecondsSinceEpoch || resetAtMs! > 4102444800000)) ||
        (windowSeconds != null && (windowSeconds! <= 0 || windowSeconds! > 31536000))) {
      throw ArgumentError('QUOTA_WINDOW_INVALID');
    }
  }
  final int usedPercent;
  final int? resetAtMs;
  final int? windowSeconds;
  final String? quotaSource;
  final int? updatedMs;

  /// 诚实壳:无实时抓取,数字只是本地缓存百分比,不得冒充 live。
  bool get isLive => false;
  String get source => 'cachedOnly';
}

abstract final class QuotaBoard {
  /// Cue/小豆额度抓取已接线(未真机联调,见 quota_fetch);
  /// 板面仍读落盘缓存,刷新动作触发抓取。其余渠道无抓取。
  static const liveFetchImplemented = true;
  static const liveFetchChannels = {'cue', 'xiaodou'};

  /// 内部门判定:逐账号查其渠道门,调用方无从伪造 gateOpen;
  /// 门关显已关闭不供缓存数,百分比钳制 0..100。
  static List<QuotaWindow?> board(List<AccountRecord> accounts, {int? nowMs}) => [
    for (final a in accounts)
      if (!AccountChannelGate.allows(a.channel) ||
          (a.channel == AccountChannel.custom && !AccountChannelGate.allowsCustomOrigin(a.customSiteOrigin)) ||
          a.quotaUsedPercent == null ||
          a.quotaStale(nowMs ?? DateTime.now().millisecondsSinceEpoch) ||
          !AntiBanPolicy.validQuotaSource(a))
        null // 过期/source 不符不供数,板面不得显陈旧数字冒充新鲜
      else
        QuotaWindow(usedPercent: a.quotaUsedPercent!.clamp(0, 100), quotaSource: a.quotaSource, updatedMs: a.quotaUpdatedMs),
  ];
}

class ImportPreview {
  ImportPreview._({
    required List<AccountRecord> records,
    required this.warnings,
    required this.issuedMs,
    required this.consentSeq,
  }) : records = List.unmodifiable(records);
  final List<AccountRecord> records;
  final List<String> warnings;
  final int issuedMs;
  final int consentSeq;
}

abstract final class EncryptedExport {
  static const _version = 2;
  static const _kdf = 'pbkdf2-hmac-sha256';
  static const _iterations = 600000;
  static const _maxIterations = 2000000;
  static const _maxAccounts = 200;
  static const maxExportBytes = 1024 * 1024;
  static const _maxFieldChars = 512;
  static const _allowedFields = {'id', 'channel', 'label', 'timezone', 'userAgent', 'customSiteOrigin'};
  static final _aes = DartAesGcm.with256bits();

  static Future<SecretKey> _derive(String password, List<int> salt, int iterations) => Pbkdf2(
    macAlgorithm: Hmac.sha256(),
    iterations: iterations,
    bits: 256,
  ).deriveKey(secretKey: SecretKey(utf8.encode(password)), nonce: salt);

  static List<int> _aad(int iterations, String saltB64) =>
      utf8.encode('account-export-v$_version\u0000$_kdf\u0000$iterations\u0000$saltB64');

  static Map<String, Object?> _allowlisted(AccountRecord a) => {
    'id': a.id,
    'channel': a.channel.name,
    'label': a.label,
    'timezone': a.timezone,
    'userAgent': a.userAgent,
    'customSiteOrigin': a.customSiteOrigin,
  };

  /// 导出账号元数据(allowlist),salt 内部生成,调用方无从复用/弱化。
  static const _consentKey = 'account_agents.export.d7_opt_in';

  /// D-7 同意须持久化(设置页动作落盘),调用方布尔不作数。
  static const _consentSeqKey = 'account_agents.export.d7_opt_in.seq';
  static Future<bool> exportConsent() async {
    final p = await SharedPreferences.getInstance();
    return p.get(_consentKey) == true; // 类型损坏按未同意
  }

  static Future<void> setExportConsent(bool enabled) async {
    final p = await SharedPreferences.getInstance();
    final seqRaw = p.get(_consentSeqKey);
    final seq = (seqRaw is int ? seqRaw : 0) + 1;
    if (!await p.setBool(_consentKey, enabled) ||
        !await p.setInt(_consentSeqKey, seq) ||
        p.getBool(_consentKey) != enabled) {
      throw StateError('EXPORT_CONSENT_PERSIST_FAILED');
    }
  }

  /// 返回同意代际;导出/预览结束复查代际未变(撤销 TOCTOU)。
  static Future<int> _requireConsent() async {
    final p = await SharedPreferences.getInstance();
    if (p.get(_consentKey) != true) throw StateError('EXPORT_D7_NOT_ENABLED');
    final seqRaw = p.get(_consentSeqKey);
    return seqRaw is int ? seqRaw : 0;
  }

  static Future<void> _recheckConsent(int seq) async {
    if (await _requireConsent() != seq) throw StateError('EXPORT_CONSENT_CHANGED');
  }

  static void _checkField(String? v, int max, String name) {
    if (v != null && v.length > max) throw ArgumentError('EXPORT_FIELD_TOO_LONG:$name');
  }

  static Future<String> exportAccounts(List<AccountRecord> accounts, String password) async {
    final consentSeq = await _requireConsent();
    if (password.length < 12 || password.length > 256) throw ArgumentError('口令须 12..256 位');
    if (accounts.length > _maxAccounts) throw ArgumentError('EXPORT_TOO_MANY_ACCOUNTS');
    if (accounts.map((a) => a.id).toSet().length != accounts.length) {
      throw ArgumentError('EXPORT_DUPLICATE_ID');
    }
    for (final a in accounts) {
      _checkField(a.id, 128, 'id');
      _checkField(a.label, _maxFieldChars, 'label');
      _checkField(a.timezone, 64, 'timezone');
      _checkField(a.userAgent, _maxFieldChars, 'userAgent');
      if (!isValidAccountId(a.id) || a.label.isEmpty || a.label.contains('\u0000')) {
        throw ArgumentError('EXPORT_FIELD_EMPTY');
      }
      if (a.channel == AccountChannel.custom
          ? !AccountStore.validCustomOrigin(a.customSiteOrigin)
          : a.customSiteOrigin != null) {
        throw ArgumentError('EXPORT_CUSTOM_SITE_INVALID');
      }
    }
    // exportable 绑定落盘记录:伪造账号不得导出,导出值以落盘
    // 记录为准(同 id/profile 伪造 label/站点不得进导出包)。
    final stored = {for (final a in await AccountStore().list()) a.id: a};
    final bound = <AccountRecord>[];
    for (final a in accounts) {
      final st = stored[a.id];
      if (st == null || st.channel != a.channel || st.profileId != a.profileId) {
        throw StateError('EXPORT_ACCOUNT_NOT_BOUND');
      }
      bound.add(st);
    }
    final random = Random.secure();
    final salt = List<int>.generate(32, (_) => random.nextInt(256));
    final saltB64 = base64Encode(salt);
    final plain = jsonEncode({
      'schema': 'account-agents-export',
      'accounts': [for (final a in bound) _allowlisted(a)],
    });
    final box = await _aes.encrypt(
      utf8.encode(plain),
      secretKey: await _derive(password, salt, _iterations),
      aad: _aad(_iterations, saltB64),
    );
    final encoded = jsonEncode({
      'version': _version,
      'kdf': _kdf,
      'iterations': _iterations,
      'salt': saltB64,
      'data': base64Encode(box.concatenation()),
    });
    if (utf8.encode(encoded).length > maxExportBytes) throw StateError('EXPORT_TOO_LARGE');
    await _recheckConsent(consentSeq);
    return encoded;
  }

  /// 导入预览:只解密校验不落盘。schema 外字段(含一切密钥字段)
  /// 出现即整包拒绝;预览记录不可直接启用。
  static final _issuedPreviews = <ImportPreview>{};
  static Future<ImportPreview> previewImport(String exported, String password) async {
    final consentSeq = await _requireConsent();
    if (password.length < 12 || password.length > 256) throw ArgumentError('口令须 12..256 位');
    if (utf8.encode(exported).length > maxExportBytes) {
      throw const FormatException('EXPORT_TOO_LARGE');
    }
    final j = jsonDecode(exported);
    if (j is! Map<String, dynamic>) throw const FormatException('EXPORT_FORMAT_UNSUPPORTED');
    final iterations = j['iterations'];
    final saltB64 = j['salt'];
    if (j['version'] != _version ||
        j['kdf'] != _kdf ||
        iterations is! int ||
        iterations < _iterations ||
        iterations > _maxIterations ||
        saltB64 is! String ||
        j['data'] is! String) {
      throw const FormatException('EXPORT_FORMAT_UNSUPPORTED');
    }
    final salt = base64Decode(saltB64);
    if (salt.length != 32) {
      throw const FormatException('EXPORT_SALT_INVALID');
    }
    final clear = await _aes.decrypt(
      SecretBox.fromConcatenation(base64Decode(j['data'] as String), nonceLength: 12, macLength: 16),
      secretKey: await _derive(password, salt, iterations),
      aad: _aad(iterations, saltB64),
    );
    final payload = jsonDecode(utf8.decode(clear));
    if (payload is! Map<String, dynamic> ||
        payload['schema'] != 'account-agents-export' ||
        payload['accounts'] is! List) {
      throw const FormatException('EXPORT_SCHEMA_INVALID');
    }
    final entries = payload['accounts'] as List;
    if (entries.length > _maxAccounts) throw const FormatException('EXPORT_TOO_MANY_ACCOUNTS');
    final seen = <String>{};
    final records = <AccountRecord>[];
    for (final e in entries) {
      if (e is! Map<String, dynamic>) throw const FormatException('EXPORT_SCHEMA_INVALID');
      // allowlist 之外任何字段(含 cookie/token/proxyUrl 等密钥)整包拒绝。
      if (e.keys.any((k) => !_allowedFields.contains(k))) {
        throw const FormatException('EXPORT_FIELD_NOT_ALLOWED');
      }
      final id = e['id'];
      final label = e['label'];
      final channelName = e['channel'];
      if (id is! String ||
          !isValidAccountId(id) ||
          label is! String ||
          label.isEmpty ||
          label.length > _maxFieldChars ||
          label.contains('\u0000') ||
          channelName is! String) {
        throw const FormatException('EXPORT_SCHEMA_INVALID');
      }
      if (!seen.add(id)) {
        throw const FormatException('EXPORT_ID_COLLISION');
      }
      final channel = AccountChannel.values.where((c) => c.name == channelName).firstOrNull;
      if (channel == null) throw const FormatException('EXPORT_CHANNEL_UNKNOWN');
      if ((e['timezone'] != null &&
              (e['timezone'] is! String ||
                  (e['timezone'] as String).length > 64 ||
                  (e['timezone'] as String).contains('\u0000'))) ||
          (e['userAgent'] != null &&
              (e['userAgent'] is! String ||
                  (e['userAgent'] as String).length > _maxFieldChars ||
                  (e['userAgent'] as String).contains('\u0000'))) ||
          channelName.length > 32) {
        throw const FormatException('EXPORT_SCHEMA_INVALID');
      }
      final customOrigin = e['customSiteOrigin'];
      if (customOrigin != null && customOrigin is! String) {
        throw const FormatException('EXPORT_CUSTOM_SITE_INVALID');
      }
      if (channel == AccountChannel.custom
          ? !AccountStore.validCustomOrigin(customOrigin as String?)
          : customOrigin != null) {
        throw const FormatException('EXPORT_CUSTOM_SITE_INVALID');
      }
      records.add(
        AccountRecord(
          id: id,
          channel: channel,
          label: label,
          // profile 必须在本机重建,导入不带旧 profile;空值使 upsert 拒绝直写。
          profileId: '',
          timezone: e['timezone'] as String?,
          userAgent: e['userAgent'] as String?,
          customSiteOrigin: customOrigin as String?,
          enabled: false,
          authenticated: false,
          riskAcknowledgedMs: 0,
          createdMs: 0,
        ),
      );
    }
    // 解密后复查:同意代际 + existingIds 新鲜快照碰撞。
    await _recheckConsent(consentSeq);
    final existingIds = {for (final a in await AccountStore().list()) a.id};
    if (records.any((r) => existingIds.contains(r.id))) {
      throw const FormatException('EXPORT_ID_COLLISION');
    }
    final preview = ImportPreview._(
      records: records,
      warnings: const ['导入不含任何凭据,每账号须重新登录', '导入账号默认停用,须重建隔离 profile 并重新确认封号风险'],
      issuedMs: DateTime.now().millisecondsSinceEpoch,
      consentSeq: consentSeq,
    );
    _issuedPreviews.add(preview);
    return preview;
  }

  /// 提交导入:预览须本服务签发且未过期,同意与碰撞提交时复查;
  /// profileId 由本机重建回调分配,记录停用未认证落盘。
  static Future<List<AccountRecord>> commitImport(
    ImportPreview preview, {
    required String Function(AccountRecord record) newProfileId,
  }) async {
    if (!_issuedPreviews.remove(preview)) throw StateError('IMPORT_PREVIEW_NOT_ISSUED');
    if (DateTime.now().millisecondsSinceEpoch - preview.issuedMs > 600000) {
      throw StateError('IMPORT_PREVIEW_EXPIRED');
    }
    // 同意序号绑定预览:中途撤销/变更后提交拒绝。
    await _recheckConsent(preview.consentSeq);
    final store = AccountStore();
    final existing = await store.list();
    if (preview.records.any((r) => existing.any((a) => a.id == r.id))) {
      throw const FormatException('EXPORT_ID_COLLISION');
    }
    // 原子批量落盘:预生成 profile 并全校验,无半导入。
    final records = [
      for (final r in preview.records)
        AccountRecord(
          id: r.id,
          channel: r.channel,
          label: r.label,
          profileId: newProfileId(r),
          timezone: r.timezone,
          userAgent: r.userAgent,
          customSiteOrigin: r.customSiteOrigin,
          createdMs: DateTime.now().millisecondsSinceEpoch,
        ),
    ];
    await _recheckConsent(preview.consentSeq);
    return store.batchImport(records);
  }
}

/// 期6可选件默认开关:全关。
abstract final class OptionalFeatures {
  static const localGateway = false; // D-1
  static const imInbound = false; // D-2
  static const geminiAutomation = false; // D-4
  static const groupAutomation = false; // D-5 仅通知
  static const notesWrite = false; // D-6 只读引用
}
