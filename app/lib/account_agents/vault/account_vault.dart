// 账号凭据 vault(规格 §11.5):单主密钥存平台安全存储,逐记录
// AES-256-GCM, AAD 绑 accountId+kind 防串记录;密文存 SharedPreferences。
// 凭据永不进 rootfs/日志/导出 schema;对外只回 last-4 掩码。
// 持久化任一步失败抛错且不缓存未落盘状态(fail-closed,无假成功)。
import 'dart:async';
import 'dart:convert';

import 'package:cryptography/cryptography.dart' show SecretBox, SecretKey;
import 'package:cryptography/dart.dart' show DartAesGcm;
import 'package:flutter/foundation.dart' show kDebugMode;
import 'package:shared_preferences/shared_preferences.dart';

import '../../secrets/secure_storage.dart';
import '../gate/account_channel_gate.dart' show isValidAccountId;

final class AccountVault {
  AccountVault({AppSecureStorage? storage, SharedPreferences? prefs})
    : _storage = storage ?? const AppSecureStorage(),
      _prefsOverride = prefs {
    if (!kDebugMode && (storage != null || prefs != null)) throw StateError('DI_SEALED');
  }

  final AppSecureStorage _storage;
  final SharedPreferences? _prefsOverride;
  final _aes = DartAesGcm.with256bits();
  static const _masterKeyName = 'account_agents.vault.master.v1';
  static const _recordsKey = 'account_agents.vault.records.v1';
  SecretKey? _key;
  Future<SecretKey>? _keyFuture;
  // 串行锁:put/get/delete 的读-改-写排队,防并发互相覆盖/复活。
  static Future<void> _lock = Future<void>.value(); // 跨实例单例锁
  Future<T> _serialized<T>(Future<T> Function() op) {
    final run = _lock.then((_) => op());
    _lock = run.then((_) {}, onError: (_) {});
    return run;
  }

  Future<SharedPreferences> get _prefs async => _prefsOverride ?? SharedPreferences.getInstance();

  /// 主密钥记忆化:并发首访共享同一 Future,只生成/读一次,
  /// 防两把钥匙竞写、密文互解不开。失败清缓存可重试。
  Future<SecretKey> _masterKey() {
    if (_key != null) return Future.value(_key);
    return _keyFuture ??= _loadMasterKey().then(
      (k) => _key = k,
      onError: (Object e) {
        _keyFuture = null;
        throw e;
      },
    );
  }

  Future<SecretKey> _loadMasterKey() async {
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
      // 写后读回核对:落盘失败/被吞时不缓存这把钥匙,避免密文写出后解不开。
      if (await _storage.read(key: _masterKeyName) != encoded) {
        throw StateError('VAULT_KEY_PERSIST_FAILED');
      }
    }
    final List<int> keyBytes;
    try {
      keyBytes = base64Decode(encoded);
    } catch (_) {
      throw StateError('VAULT_KEY_INVALID');
    }
    if (keyBytes.length != 32) throw StateError('VAULT_KEY_INVALID');
    return SecretKey(keyBytes);
  }

  Future<Map<String, String>> _records() async {
    final prefs = await _prefs;
    final raw = prefs.getString(_recordsKey);
    if (raw == null || raw.isEmpty) return {};
    final decoded = jsonDecode(raw);
    if (decoded is! Map || decoded.values.any((v) => v is! String)) {
      throw const FormatException('VAULT_RECORDS_CORRUPT');
    }
    final records = decoded.cast<String, String>();
    // 键形态全校验:非旧键/非 [id,kind] JSON 的畸形键可能是
    // 凭据残留,整库 fail-closed 抛错,删除不得报假已清。
    for (final key in records.keys) {
      if (key.contains('\u0000')) continue; // 旧键下方迁移校验
      Object? d;
      try { d = jsonDecode(key); } catch (_) { d = null; }
      if (d is! List || d.length != 2 ||
          d[0] is! String || d[1] is! String ||
          !isValidAccountId(d[0] as String) || !isValidAccountId(d[1] as String)) {
        throw const FormatException('VAULT_RECORDS_CORRUPT');
      }
    }
    // 旧键迁移:2.6.5 前 recordId='$id\u0000$kind',不迁移旧密文
    // 不可见、删除报已清而凭据永久残留。迁移后回读核实才供数。
    var migrated = false;
    for (final key in records.keys.toList()) {
      if (!key.contains('\u0000')) continue;
      final parts = key.split('\u0000');
      if (parts.length != 2 || parts.any((x) => !isValidAccountId(x))) {
        throw const FormatException('VAULT_RECORDS_CORRUPT');
      }
      final newKey = _recordId(parts[0], parts[1]);
      if (records.containsKey(newKey) && records[newKey] != records[key]) {
        throw StateError('VAULT_LEGACY_KEY_COLLISION');
      }
      records[newKey] = records.remove(key)!;
      migrated = true;
    }
    if (migrated) {
      await _saveRecords(records);
      final verify = prefs.getString(_recordsKey);
      if (verify == null || verify.contains('\\u0000')) throw StateError('VAULT_LEGACY_MIGRATION_FAILED');
    }
    return records;
  }

  Future<void> _saveRecords(Map<String, String> records) async {
    final prefs = await _prefs;
    final encoded = jsonEncode(records);
    if (!await prefs.setString(_recordsKey, encoded) || prefs.getString(_recordsKey) != encoded) {
      throw StateError('VAULT_PERSIST_FAILED');
    }
  }

  static String _recordId(String accountId, String kind) => jsonEncode([accountId, kind]);
  static void _checkId(String accountId, [String? kind]) {
    if (!isValidAccountId(accountId) || (kind != null && !isValidAccountId(kind))) {
      throw ArgumentError('VAULT_ID_INVALID');
    }
  }

  static bool _belongs(String recordId, String accountId) {
    if (recordId.contains('\u0000')) return recordId.split('\u0000').first == accountId;
    try {
      final d = jsonDecode(recordId);
      return d is List && d.length == 2 && d[0] == accountId;
    } catch (_) {
      return false;
    }
  }

  static List<int> _aad(String accountId, String kind) => utf8.encode('account-vault-v1\u0000$accountId\u0000$kind');

  Future<void> put(String accountId, String kind, String secret) => _serialized(() => _put(accountId, kind, secret));

  Future<void> _put(String accountId, String kind, String secret) async {
    _checkId(accountId, kind);
    if (secret.isEmpty) throw ArgumentError('VAULT_PUT_EMPTY');
    final box = await _aes.encrypt(utf8.encode(secret), secretKey: await _masterKey(), aad: _aad(accountId, kind));
    final records = await _records();
    records[_recordId(accountId, kind)] = base64Encode(box.concatenation());
    // 落盘失败抛错,旧记录在 prefs 里原样保留(无半写状态)。
    await _saveRecords(records);
  }

  Future<String?> get(String accountId, String kind) => _serialized(() => _get(accountId, kind));

  Future<String?> _get(String accountId, String kind) async {
    _checkId(accountId, kind);
    final encoded = (await _records())[_recordId(accountId, kind)];
    if (encoded == null) return null;
    final clear = await _aes.decrypt(
      SecretBox.fromConcatenation(base64Decode(encoded), nonceLength: 12, macLength: 16),
      secretKey: await _masterKey(),
      aad: _aad(accountId, kind),
    );
    return utf8.decode(clear);
  }

  Future<bool> has(String accountId, String kind) => _serialized(() async {
    _checkId(accountId, kind);
    return (await _records()).containsKey(_recordId(accountId, kind));
  });

  Future<bool> hasAny(String accountId) => _serialized(() async {
    _checkId(accountId);
    return (await _records()).keys.any((id) => _belongs(id, accountId));
  });

  /// 删单条,返回是否原本存在。落盘失败抛错。
  Future<bool> deleteKind(String accountId, String kind) => _serialized(() => _deleteKind(accountId, kind));

  Future<bool> _deleteKind(String accountId, String kind) async {
    _checkId(accountId, kind);
    final records = await _records();
    if (records.remove(_recordId(accountId, kind)) == null) return false;
    await _saveRecords(records);
    return true;
  }

  /// 删账号全部记录,返回删除条数;删后复读核对,残留即抛错。
  Future<int> deleteAccount(String accountId) => _serialized(() => _deleteAccount(accountId));

  Future<int> _deleteAccount(String accountId) async {
    _checkId(accountId);
    final records = await _records();
    final before = records.length;
    records.removeWhere((id, _) => _belongs(id, accountId));
    await _saveRecords(records);
    final after = await _records();
    if (after.keys.any((id) => _belongs(id, accountId))) {
      throw StateError('VAULT_DELETE_INCOMPLETE');
    }
    return before - records.length;
  }

  /// 对外掩码只露 last-4(按 rune 计,不切代理对)。
  static String mask(String secret) {
    final runes = secret.runes.toList();
    return runes.length <= 4 ? '****' : '****${String.fromCharCodes(runes.sublist(runes.length - 4))}';
  }
}
