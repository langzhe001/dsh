// 期5:账号额度板(窗口形状,非 balance)+手动口令加密导出(D-7 默认不做,
// 此为可选实现,默认关)。期6可选件(网关/IM/Gemini自动化/群自动化/笔记)
// 按默认值全部关闭,逐个立项才开。
import 'dart:convert';

import 'package:cryptography/cryptography.dart' show Hmac, Pbkdf2, SecretBox, SecretKey;
import 'package:cryptography/dart.dart' show DartAesGcm;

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
      for (final a in accounts)
        a.quotaPercent == null ? null : QuotaWindow(usedPercent: a.quotaPercent!),
    ];
  }
}

/// 口令加密导出:PBKDF2-HMAC-SHA256 210k + AES-256-GCM,格式带版本/salt。
abstract final class EncryptedExport {
  static const _iterations = 210000;
  static final _aes = DartAesGcm.with256bits();

  static Future<SecretKey> _derive(String password, List<int> salt) =>
      Pbkdf2(macAlgorithm: Hmac.sha256(), iterations: _iterations, bits: 256)
          .deriveKey(secretKey: SecretKey(utf8.encode(password)), nonce: salt);

  static Future<String> exportJson(String plainJson, String password, List<int> salt) async {
    if (password.length < 12) throw ArgumentError('口令至少 12 位');
    final box = await _aes.encrypt(utf8.encode(plainJson), secretKey: await _derive(password, salt));
    return jsonEncode({
      'version': 1,
      'kdf': 'pbkdf2-hmac-sha256',
      'iterations': _iterations,
      'salt': base64Encode(salt),
      'data': base64Encode(box.concatenation()),
    });
  }

  static Future<String> importJson(String exported, String password) async {
    final j = jsonDecode(exported) as Map<String, dynamic>;
    if (j['version'] != 1) throw const FormatException('EXPORT_FORMAT_UNSUPPORTED');
    final clear = await _aes.decrypt(
      SecretBox.fromConcatenation(base64Decode(j['data'] as String), nonceLength: 12, macLength: 16),
      secretKey: await _derive(password, base64Decode(j['salt'] as String)),
    );
    return utf8.decode(clear);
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
