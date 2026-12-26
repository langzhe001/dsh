// 账号凭据 vault(规格 §11.5):单主密钥存平台安全存储,逐记录
// AES-256-GCM, AAD 绑 accountId+kind 防串记录;密文存 SharedPreferences。
// 凭据永不进 rootfs/日志/导出 schema;对外只回 last-4 掩码。
import 'dart:convert';

import 'package:cryptography/cryptography.dart' show SecretBox, SecretKey;
import 'package:cryptography/dart.dart' show DartAesGcm;
import 'package:shared_preferences/shared_preferences.dart';

import '../../secrets/secure_storage.dart';

class AccountVault {
  AccountVault({AppSecureStorage? storage, SharedPreferences? prefs})
    : _storage = storage ?? const AppSecureStorage(),
      _prefsOverride = prefs;

  final AppSecureStorage _storage;
  final SharedPreferences? _prefsOverride;
  final _aes = DartAesGcm.with256bits();
  static const _masterKeyName = 'account_agents.vault.master.v1';
  static const _recordsKey = 'account_agents.vault.records.v1';
  SecretKey? _key;

  Future<SharedPreferences> get _prefs async => _prefsOverride ?? SharedPreferences.getInstance();

  Future<SecretKey> _masterKey() async {
    if (_key != null) return _key!;
    var encoded = await _storage.read(key: _masterKeyName);
    if (encoded == null) {
      // 有密文无主密钥=密钥丢失,fail-closed 不生成新钥冒充空库。
      final records = (await _prefs).getString(_recordsKey);
      if (records != null && records.isNotEmpty && records != '{}') {
        throw StateError('VAULT_KEY_MISSING');
      }
      final key = await _aes.newSecretKey();
      encoded = base64Encode(await key.extractBytes());
      await _storage.write(key: _masterKeyName, value: encoded);
    }
    return _key = SecretKey(base64Decode(encoded));
  }

  Future<Map<String, String>> _records() async {
    final raw = (await _prefs).getString(_recordsKey);
    if (raw == null || raw.isEmpty) return {};
    return (jsonDecode(raw) as Map).cast<String, String>();
  }

  Future<void> _saveRecords(Map<String, String> records) async =>
      (await _prefs).setString(_recordsKey, jsonEncode(records));

  static String _recordId(String accountId, String kind) => '$accountId\u0000$kind';
  static List<int> _aad(String accountId, String kind) => utf8.encode('account-vault-v1\u0000$accountId\u0000$kind');

  Future<void> put(String accountId, String kind, String secret) async {
    final box = await _aes.encrypt(utf8.encode(secret), secretKey: await _masterKey(), aad: _aad(accountId, kind));
    final records = await _records();
    records[_recordId(accountId, kind)] = base64Encode(box.concatenation());
    await _saveRecords(records);
  }

  Future<String?> get(String accountId, String kind) async {
    final encoded = (await _records())[_recordId(accountId, kind)];
    if (encoded == null) return null;
    final clear = await _aes.decrypt(
      SecretBox.fromConcatenation(base64Decode(encoded), nonceLength: 12, macLength: 16),
      secretKey: await _masterKey(),
      aad: _aad(accountId, kind),
    );
    return utf8.decode(clear);
  }

  Future<void> deleteAccount(String accountId) async {
    final records = await _records();
    records.removeWhere((id, _) => id.startsWith('$accountId\u0000'));
    await _saveRecords(records);
  }

  /// 对外掩码只露 last-4。
  static String mask(String secret) => secret.length <= 4 ? '****' : '****${secret.substring(secret.length - 4)}';
}
