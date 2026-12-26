// 账号完整删除:停用落盘 -> 清 vault -> 删 profile -> 清媒体 ->
// 删元数据,每步带回执。任一步失败保留元数据记录(已停用),
// 可重试续删;绝不出现记录没了、凭据/profile 还留着的假删除。
// 删除不查渠道门:关门状态下也必须能清理。
import 'dart:math';

import 'package:flutter/foundation.dart' show kDebugMode;

import '../vault/account_vault.dart';
import '../webview/account_profiles.dart';
import 'account_store.dart';

enum MediaCleanupStatus { deleted, notApplicable, notConfigured, failed, cancelled }

class AccountDeletionReceipt {
  const AccountDeletionReceipt({
    required this.accountId,
    required this.disabled,
    required this.vaultCleared,
    required this.vaultRecordsRemoved,
    required this.profileDeleted,
    required this.mediaStatus,
    required this.recordRemoved,
    required this.errors,
    this.token = '',
  });
  final String accountId;
  final bool disabled;
  final bool vaultCleared;
  final int vaultRecordsRemoved;
  final bool profileDeleted;
  final MediaCleanupStatus mediaStatus;
  final bool recordRemoved;
  final List<String> errors;
  final String token;

  bool get complete =>
      disabled &&
      vaultCleared &&
      profileDeleted &&
      (mediaStatus == MediaCleanupStatus.deleted || mediaStatus == MediaCleanupStatus.notApplicable) &&
      recordRemoved &&
      errors.isEmpty;
}

final class AccountDeletionService {
  AccountDeletionService({
    required this._store,
    required this._vault,
    Future<bool> Function(String profileId, String accountId)? profileDeleter,
    Future<ProfileExistence> Function(AccountRecord account)? profileExists,
    Future<bool> Function(String accountId)? mediaExists,
    this._mediaDeleter,
    this._mediaApplicable = true,
  }) : _profileDeleter = profileDeleter ?? AccountProfileStoreBridge.delete,
       _profileExists = profileExists ?? AccountProfileStoreBridge.exists,
       _mediaExists = mediaExists {
    if (!kDebugMode &&
        (profileDeleter != null ||
            profileExists != null ||
            mediaExists != null ||
            _mediaDeleter != null ||
            !_mediaApplicable)) {
      throw StateError('DI_SEALED');
    }
  }

  final AccountStore _store;
  final AccountVault _vault;
  final Future<bool> Function(String profileId, String accountId) _profileDeleter;
  final Future<ProfileExistence> Function(AccountRecord account) _profileExists;
  final Future<bool> Function(String accountId)? _mediaExists;

  /// 媒体清理器未接线时为 null:回执明示 notConfigured 且不删元数据,
  /// 不假装媒体已清。
  final Future<bool> Function(String accountId)? _mediaDeleter;
  final bool _mediaApplicable;
  // 跨实例单例锁+删除 token:并发删除串行,取消只认本轮 token。
  static Future<void> _lock = Future<void>.value();
  static String? _activeToken;
  static final _cancelledTokens = <String>{};
  static final _issuedTokens = <String>{};
  bool get _cancelRequested => _activeToken != null && _cancelledTokens.contains(_activeToken);

  /// 取消删除:须带本轮 token,旧 token/无 token 不得误取消新一轮。
  void cancel(String token) {
    // 只认本服务签发且未完成的 token,预注册毒化/猜测无效。
    if (_issuedTokens.contains(token)) _cancelledTokens.add(token);
  }

  String newToken() {
    final r = Random.secure();
    final token = 'del-${List.generate(16, (_) => r.nextInt(256).toRadixString(16).padLeft(2, '0')).join()}';
    _issuedTokens.add(token);
    return token;
  }

  Future<AccountDeletionReceipt> delete(AccountRecord input, {String? token}) {
    final effective = (token != null && _issuedTokens.contains(token)) ? token : newToken();
    final run = _lock.then((_) => _delete(input, effective));
    _lock = run.then((_) {}, onError: (_) {});
    return run;
  }

  Future<AccountDeletionReceipt> _delete(AccountRecord input, String token) async {
    _activeToken = token;
    final deletionPermit = AccountStore.beginDeletion(input.id);
    try {
      return await _deleteInner(input, token);
    } finally {
      AccountStore.endDeletion(input.id, deletionPermit);
      _cancelledTokens.remove(token);
      _issuedTokens.remove(token);
      if (_activeToken == token) _activeToken = null;
    }
  }

  Future<AccountDeletionReceipt> _deleteInner(AccountRecord input, String token) async {
    final errors = <String>[];
    var disabled = false;
    var vaultCleared = false;
    var vaultRemoved = 0;
    var profileDeleted = false;
    var mediaStatus = MediaCleanupStatus.notConfigured;
    var recordRemoved = false;

    // 0) 绑定核实:以落盘记录为准,伪造同 id 不同渠道/profile 不删。
    final stored = (await _store.list()).where((a) => a.id == input.id).firstOrNull;
    if (stored == null || stored.channel != input.channel || stored.profileId != input.profileId) {
      errors.add('binding:mismatch_or_not_found');
      return _receipt(input.id, false, false, 0, false, mediaStatus, false, errors);
    }
    final account = stored;
    // 1) 先停用并落盘,防删除途中被派活;失败即中止。
    try {
      await _store.disableForDeletion(account);
      disabled = true;
    } catch (e) {
      errors.add('disable:$e');
      return _receipt(
        account.id,
        disabled,
        vaultCleared,
        vaultRemoved,
        profileDeleted,
        mediaStatus,
        recordRemoved,
        errors,
      );
    }

    // 2) 清 vault 全部记录(含 cookie/proxyUrl)。
    if (_cancelRequested) errors.add('cancelled');
    try {
      if (_cancelRequested) throw StateError('cancelled');
      vaultRemoved = await _vault.deleteAccount(account.id);
      vaultCleared = !(await _vault.hasAny(account.id));
      if (!vaultCleared) errors.add('vault:verify_residual');
    } catch (e) {
      errors.add('vault:$e');
    }

    // 3) 删隔离 profile;原本不存在视为已清(可重试)。
    // 核实不看 deleter 自报:删后 exists 复读为准。
    try {
      if (_cancelRequested) throw StateError('cancelled');
      final before = await _profileExists(account);
      if (before != ProfileExistence.absent) {
        // unboundOrMismatch 也尝试删除:原生对 cookie 残留可清,
        // 对真无绑定 profile 拒绝;最终以 exists 复读三态为准。
        await _profileDeleter(account.profileId, account.id);
      }
      profileDeleted = await _profileExists(account) == ProfileExistence.absent;
      if (!profileDeleted) errors.add('profile:verify_residual');
    } catch (e) {
      errors.add('profile:$e');
    }

    // 4) 清媒体;未接线明示,不冒充。
    if (_cancelRequested) {
      mediaStatus = MediaCleanupStatus.cancelled;
      if (!errors.contains('cancelled')) errors.add('cancelled');
    } else if (!_mediaApplicable) {
      mediaStatus = MediaCleanupStatus.notApplicable;
    } else if (_mediaDeleter == null) {
      errors.add('media:cleaner_not_configured');
    } else {
      try {
        final ok = await _mediaDeleter(account.id);
        // 媒体复核:deleter 自报不算,exists 复读仍在即失败。
        final residual = _mediaExists == null ? !ok : await _mediaExists(account.id);
        mediaStatus = ok && !residual ? MediaCleanupStatus.deleted : MediaCleanupStatus.failed;
        if (mediaStatus == MediaCleanupStatus.failed) errors.add('media:delete_returned_false');
      } catch (e) {
        mediaStatus = MediaCleanupStatus.failed;
        errors.add('media:$e');
      }
    }

    // 5) 前面全清才删元数据;否则保留停用记录供重试。
    if (!_cancelRequested &&
        vaultCleared &&
        profileDeleted &&
        (mediaStatus == MediaCleanupStatus.deleted || mediaStatus == MediaCleanupStatus.notApplicable)) {
      try {
        recordRemoved = await _store.remove(account.id) && !(await _store.list()).any((a) => a.id == account.id);
        if (!recordRemoved) errors.add('record:verify_residual');
      } catch (e) {
        errors.add('record:$e');
      }
    }

    return _receipt(
      account.id,
      disabled,
      vaultCleared,
      vaultRemoved,
      profileDeleted,
      mediaStatus,
      recordRemoved,
      errors,
    );
  }

  AccountDeletionReceipt _receipt(
    String id,
    bool disabled,
    bool vaultCleared,
    int vaultRemoved,
    bool profileDeleted,
    MediaCleanupStatus mediaStatus,
    bool recordRemoved,
    List<String> errors,
  ) => AccountDeletionReceipt(
    token: _activeToken ?? '',
    accountId: id,
    disabled: disabled,
    vaultCleared: vaultCleared,
    vaultRecordsRemoved: vaultRemoved,
    profileDeleted: profileDeleted,
    mediaStatus: mediaStatus,
    recordRemoved: recordRemoved,
    errors: List.unmodifiable(errors),
  );
}
