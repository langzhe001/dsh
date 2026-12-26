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

import '../gate/account_channel_gate.dart';
import 'account_store.dart';

class QuotaWindow {
  const QuotaWindow({required this.usedPercent, this.resetAtMs, this.windowSeconds});
  final int usedPercent;
  final int? resetAtMs;
  final int? windowSeconds;
}

abstract final class QuotaBoard {
  /// 门关时显已关闭,不供缓存数(调用方传 gateOpen)。
  static List<QuotaWindow?> board(List<AccountRecord> accounts, {required bool gateOpen}) {
    if (!gateOpen) return [for (final _ in accounts) null];
    return [
      for (final a in accounts) a.quotaUsedPercent == null ? null : QuotaWindow(usedPercent: a.quotaUsedPercent!),
    ];
  }
}

class ImportPreview {
  const ImportPreview({required this.records, required this.warnings});
  final List<AccountRecord> records;
  final List<String> warnings;
}

abstract final class EncryptedExport {
  static const _version = 2;
  static const _kdf = 'pbkdf2-hmac-sha256';
  static const _iterations = 600000;
  static const _maxIterations = 2000000;
  static const _maxAccounts = 200;
  static const maxExportBytes = 1024 * 1024;
  static const _maxFieldChars = 512;
  static const _allowedFields = {'id', 'channel', 'label', 'timezone', 'userAgent'};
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
  };

  /// 导出账号元数据(allowlist),salt 内部生成,调用方无从复用/弱化。
  static Future<String> exportAccounts(List<AccountRecord> accounts, String password, {bool d7OptIn = false}) async {
    // D-7 默认不做:未显式 opt-in 一律拒绝,不静默提供导出面。
    if (!d7OptIn) throw StateError('EXPORT_D7_NOT_ENABLED');
    if (password.length < 12) throw ArgumentError('口令至少 12 位');
    if (accounts.length > _maxAccounts) throw ArgumentError('EXPORT_TOO_MANY_ACCOUNTS');
    final random = Random.secure();
    final salt = List<int>.generate(32, (_) => random.nextInt(256));
    final saltB64 = base64Encode(salt);
    final plain = jsonEncode({
      'schema': 'account-agents-export',
      'accounts': [for (final a in accounts) _allowlisted(a)],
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
    return encoded;
  }

  /// 导入预览:只解密校验不落盘。schema 外字段(含一切密钥字段)
  /// 出现即整包拒绝;预览记录不可直接启用。
  static Future<ImportPreview> previewImport(String exported, String password, {bool d7OptIn = false}) async {
    if (!d7OptIn) throw StateError('EXPORT_D7_NOT_ENABLED');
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
    if (salt.length < 16 || salt.length > 64) {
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
          id.isEmpty ||
          id.length > _maxFieldChars ||
          label is! String ||
          label.isEmpty ||
          label.length > _maxFieldChars ||
          channelName is! String) {
        throw const FormatException('EXPORT_SCHEMA_INVALID');
      }
      if (!seen.add(id)) throw const FormatException('EXPORT_DUPLICATE_ID');
      final channel = AccountChannel.values.where((c) => c.name == channelName).firstOrNull;
      if (channel == null) throw const FormatException('EXPORT_CHANNEL_UNKNOWN');
      if ((e['timezone'] != null && e['timezone'] is! String) ||
          (e['userAgent'] != null && e['userAgent'] is! String)) {
        throw const FormatException('EXPORT_SCHEMA_INVALID');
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
          enabled: false,
          authenticated: false,
          riskAcknowledgedMs: 0,
          createdMs: 0,
        ),
      );
    }
    return ImportPreview(records: records, warnings: const ['导入不含任何凭据,每账号须重新登录', '导入账号默认停用,须重建隔离 profile 并重新确认封号风险']);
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
