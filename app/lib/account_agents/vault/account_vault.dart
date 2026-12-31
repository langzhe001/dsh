// 账号凭据 vault(计划 §3/§6.3):单主密钥经 AppSecureStorage 存
// 平台安全存储(Android 侧须真机核实为 Keystore 托管/包裹,见
// device-pending),逐记录 AES-256-GCM(随机 nonce),AAD 绑
// accountId+kind 防串记录;密文存 SharedPreferences。
// 安全存储不可用/主密钥缺失/记录损坏一律 fail-closed 抛错,
// 绝不回退明文、绝不生成新钥冒充空库。备份排除靠 manifest
// allowBackup=false + backupExcludedKeys 清单供规则/审计引用。
// 凭据永不进 rootfs/日志/导出 schema;对外只回 last-4 掩码,
// 错误只回稳定代码(redactForLog/safeErrorCode),不回显原文。
// 持久化任一步失败抛错且不缓存未落盘状态(fail-closed,无假成功)。
import 'dart:async';
import 'dart:convert';

import 'package:cryptography/cryptography.dart' show SecretBox, SecretKey;
import 'package:cryptography/dart.dart' show DartAesGcm;
import 'package:flutter/foundation.dart' show kDebugMode;
import 'package:shared_preferences/shared_preferences.dart';

import '../../secrets/secure_storage.dart';
import '../gate/account_channel_gate.dart'
    show AccountChannel, AccountChannelGate, AccountGateClosedException, isValidAccountId;

final class AccountVault {
  AccountVault({AppSecureStorage? storage, SharedPreferences? prefs})
    : _storage = storage ?? const AppSecureStorage(),
      _prefsOverride = prefs {
    if (!kDebugMode && (storage != null || prefs != null)) throw StateError('DI_SEALED');
  }

  // 加密姿势单源(计划 §6.3):审计/测试只认这一份声明,
  // 与下方实现参数不一致即视为回归。
  static const cipherAlgorithm = 'AES-256-GCM';
  static const masterKeyBits = 256;
  static const nonceBytes = 12;
  static const macBytes = 16;
  static const plaintextFallback = false;
  static const masterKeyStorageKey = 'account_agents.vault.master.v1';
  static const recordsPrefsKey = 'account_agents.vault.records.v1';

  /// 备份排除清单:主密钥与密文记录均不得进任何备份/迁移包。
  /// 现靠 AndroidManifest allowBackup=false 全量排除;若将来
  /// 启用 dataExtractionRules,此清单逐项列入 exclude。
  static const backupExcludedKeys = [masterKeyStorageKey, recordsPrefsKey];

  /// 删号三处清理中本模块负责的一处(另两处:WebView profile、
  /// store 元数据,由 AccountDeletionService 协调,全清才报成功)。
  static const deletionCleanupPlace = 'vault';

  final AppSecureStorage _storage;
  final SharedPreferences? _prefsOverride;
  final _aes = DartAesGcm.with256bits();
  static const _masterKeyName = masterKeyStorageKey;
  static const _recordsKey = recordsPrefsKey;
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

  Future<String?> _storageRead() async {
    try {
      return await _storage.read(key: _masterKeyName);
    } catch (_) {
      // Keystore/安全存储不可用:通道不可用,拒绝明文回退;
      // 底层异常文本不透传(可能含路径/键名细节)。
      throw StateError('VAULT_UNAVAILABLE');
    }
  }

  Future<SecretKey> _loadMasterKey() async {
    var encoded = await _storageRead();
    if (encoded == null) {
      // 有密文无主密钥=密钥丢失,fail-closed 不生成新钥冒充空库。
      final records = (await _prefs).getString(_recordsKey);
      if (records != null && records.isNotEmpty && records != '{}') {
        throw StateError('VAULT_KEY_MISSING');
      }
      final key = await _aes.newSecretKey();
      encoded = base64Encode(await key.extractBytes());
      try {
        await _storage.write(key: _masterKeyName, value: encoded);
      } catch (_) {
        throw StateError('VAULT_UNAVAILABLE');
      }
      // 写后读回核对:落盘失败/被吞时不缓存这把钥匙,避免密文写出后解不开。
      if (await _storageRead() != encoded) {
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
    final Object? decoded;
    try {
      decoded = jsonDecode(raw);
    } catch (_) {
      throw const FormatException('VAULT_RECORDS_CORRUPT');
    }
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
    final bool ok;
    try {
      ok = await prefs.setString(_recordsKey, encoded);
    } catch (_) {
      throw StateError('VAULT_PERSIST_FAILED');
    }
    if (!ok || prefs.getString(_recordsKey) != encoded) {
      throw StateError('VAULT_PERSIST_FAILED');
    }
  }

  /// 建号前可用性探针(计划 §6.3):主密钥可读/可建才回 true;
  /// 安全存储不可用或有密文无主密钥回 false,调用方须拒绝建号,
  /// 不得降级明文。空库时探针会生成并落盘主密钥(与首写同路)。
  Future<bool> isAvailable() => _serialized(() async {
    try {
      await _masterKey();
      return true;
    } catch (_) {
      return false;
    }
  });

  /// 同 isAvailable,但保留稳定错误代码供 UI 明示拒绝原因。
  Future<void> requireAvailable() => _serialized(() async {
    await _masterKey();
  });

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

  /// 凭据 kind 判定(归一剥分隔/零宽):token/password/secret/
  /// api-key/credential/session 等。proxyUrl 与 cookie: 捕获
  /// 标记豁免——前者 store 设置/迁移路径门关也须读,后者只存
  /// 掩码标记,原始 cookie 永不进 Dart vault。
  static bool isCredentialKind(String kind) {
    final n = kind
        .toLowerCase()
        .replaceAll(RegExp(r'[^a-z0-9]'), '');
    if (n == 'proxyurl' || kind.startsWith('cookie:')) return false;
    return RegExp(
      r'token|password|passwd|secret|apikey|accesskey|credential|privatekey|session|cookie|bearer|authorization|otp|totp|passcode|mnemonic',
    ).hasMatch(n);
  }

  /// 读凭据须过门:给了 [channel] 查逐渠道门(custom 另查
  /// [customOrigin]),凭据 kind 未给渠道至少查总门;门关抛
  /// AccountGateClosedException,不供数。非凭据 kind 不查门。
  Future<String?> get(
    String accountId,
    String kind, {
    AccountChannel? channel,
    String? customOrigin,
  }) => _serialized(
    () => _get(accountId, kind, channel: channel, customOrigin: customOrigin),
  );

  Future<String?> _get(
    String accountId,
    String kind, {
    AccountChannel? channel,
    String? customOrigin,
  }) async {
    _checkId(accountId, kind);
    if (channel != null) {
      AccountChannelGate.require(channel);
      if (channel == AccountChannel.custom) {
        AccountChannelGate.requireCustomOrigin(customOrigin);
      }
    } else if (isCredentialKind(kind) && !AccountChannelGate.masterAllows) {
      throw AccountGateClosedException(null);
    }
    final encoded = (await _records())[_recordId(accountId, kind)];
    if (encoded == null) return null;
    final key = await _masterKey(); // VAULT_* 代码原样上抛
    try {
      final clear = await _aes.decrypt(
        SecretBox.fromConcatenation(base64Decode(encoded), nonceLength: nonceBytes, macLength: macBytes),
        secretKey: key,
        aad: _aad(accountId, kind),
      );
      return utf8.decode(clear);
    } catch (_) {
      // 篡改/串记录(AAD 不符)/畸形密文:只回代码,
      // 不回显密文或部分明文。
      throw StateError('VAULT_RECORD_UNREADABLE');
    }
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

  /// 删号协调核实钩子:该账号 vault 残留为零才回 true;
  /// 记录损坏/不可读抛错(fail-closed,不当已清)。
  Future<bool> verifyAccountCleared(String accountId) async =>
      !await hasAny(accountId);

  /// 日志脱敏钩子:已知凭据原文及其 base64 形态一律掩码,
  /// 常见凭据键值/Bearer 形态兜底掩码。日志侧只许经此或
  /// safeErrorCode 输出 vault 相关文本。
  static String redactForLog(String input, {Iterable<String> secrets = const []}) {
    var out = input;
    for (final secret in secrets) {
      if (secret.isEmpty) continue;
      out = out.replaceAll(secret, mask(secret));
      // base64 标准/URL-safe/去填充三形态同掩:日志里换编码
      // 不得绕过脱敏(phase06b)。
      final b64 = base64Encode(utf8.encode(secret));
      for (final form in {
        b64,
        b64.replaceAll('=', ''),
        b64.replaceAll('+', '-').replaceAll('/', '_'),
        b64.replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', ''),
      }) {
        if (form.isNotEmpty) out = out.replaceAll(form, '****');
      }
    }
    out = out.replaceAllMapped(
      RegExp(r'Bearer\s+\S+', caseSensitive: false),
      (_) => 'Bearer ****',
    );
    // URL userinfo(http://user:pass@host)整段掩:代理 URL 进
    // 日志是最常见明文形态,键值正则盖不住(phase06b)。
    out = out.replaceAllMapped(
      RegExp(r'([a-z][a-z0-9+.-]*://)[^/\s@]+@', caseSensitive: false),
      (m) => '${m[1]}****@',
    );
    // 键值形态含 JSON 引号键/引号值:"token":"x"、'password': 'x'
    // 与裸 token=x 同掩,引号不得成为绕过口(phase06b)。
    out = out.replaceAllMapped(
      RegExp(
          r'''["']?(cookie|token|password|passwd|passphrase|api[_-]?key|secret|authorization|credential|proxy[_-]?url)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|\S+)''',
          caseSensitive: false),
      (m) => '${m[1]}=****',
    );
    return out;
  }

  /// 错误日志只回稳定代码:形如 VAULT_*/大写代码原样,
  /// 其余(可能夹带原文的异常文本)一律折叠为脱敏占位。
  static String safeErrorCode(Object error) {
    final msg = switch (error) {
      StateError e => e.message,
      ArgumentError e => '${e.message}',
      FormatException e => e.message,
      _ => '',
    };
    // 只认大写下划线代码:含连字符/冒号后缀的大写秘密
    // (BEARER:XXXX/SECRET-XXXX)不得冒充代码原样透传;
    // 秘密词段(BEARER/SECRET/TOKEN 等)即使纯大写下划线
    // 形态也折叠,防秘密本体恰为该形态时透传(phase06b)。
    const secretSegs = {
      'BEARER', 'SECRET', 'TOKEN', 'PASSWORD', 'PASSWD', 'COOKIE',
      'CREDENTIAL', 'CREDENTIALS', 'AUTHORIZATION', 'APIKEY',
    };
    final ok = RegExp(r'^[A-Z][A-Z0-9_]{2,}$').hasMatch(msg) &&
        msg.split('_').every((seg) => !secretSegs.contains(seg));
    return ok ? msg : 'VAULT_ERROR_REDACTED';
  }

  /// 对外掩码只露 last-4(按 rune 计,不切代理对)。
  static String mask(String secret) {
    final runes = secret.runes.toList();
    return runes.length <= 4 ? '****' : '****${String.fromCharCodes(runes.sublist(runes.length - 4))}';
  }
}
