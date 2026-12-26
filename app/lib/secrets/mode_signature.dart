// HMAC signatures for persisted permission modes that skip approval.
//
// Those picks live in plain SharedPreferences JSON (agent new-chat defaults,
// the auto-approve switch). Anything that can rewrite preferences -- a
// restored backup, another app with broad file access, a prompt-injected
// agent that reaches the file -- must not be able to escalate them to
// bypass/full-access by editing text. The signing key lives in secure
// storage (Android Keystore / HUKS), never in preferences; a missing or
// invalid signature falls back to the approval-required default, so a
// legacy unsigned bypass is dropped once and the person re-picks it.
import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';

import 'secure_storage.dart';

abstract final class ModeSignature {
  static const _keyName = 'mode_hmac_key_v1';
  static const _storage = AppSecureStorage();
  static Future<String>? _key;

  /// Drops the cached key; tests swap the secure-storage mock between cases.
  @visibleForTesting
  static void resetForTest() => _key = null;

  static Future<String> _signingKey() => _key ??= () async {
    final existing = await _storage.read(key: _keyName);
    if (existing != null && existing.length >= 32) return existing;
    final random = Random.secure();
    final generated = [for (var i = 0; i < 32; i++) random.nextInt(256)]
        .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
        .join();
    await _storage.write(key: _keyName, value: generated);
    return generated;
  }();

  /// Signature binding [value] to its [scope] and owner [id]; null when
  /// secure storage is unavailable (the pick then simply does not persist
  /// as a bypass).
  static Future<String?> sign(String scope, String id, String value) async {
    try {
      final key = await _signingKey();
      final mac = Hmac(sha256, utf8.encode(key));
      return base64Url.encode(mac.convert(utf8.encode('dsh-go-mode-v1\u0000$scope\u0000$id\u0000$value')).bytes);
    } catch (_) {
      _key = null;
      return null;
    }
  }

  /// Whether [signature] proves [value] was persisted by the app itself.
  static Future<bool> verify(String scope, String id, String value, String? signature) async {
    if (signature == null || signature.isEmpty) return false;
    final expected = await sign(scope, id, value);
    if (expected == null || expected.length != signature.length) return false;
    var diff = 0;
    for (var i = 0; i < expected.length; i++) {
      diff |= expected.codeUnitAt(i) ^ signature.codeUnitAt(i);
    }
    return diff == 0;
  }
}
