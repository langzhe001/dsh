// 账号完整删除:停用落盘 -> 清 vault -> 删 profile -> 清媒体 ->
// 删元数据,每步带回执。任一步失败保留元数据记录(已停用),
// 可重试续删;绝不出现记录没了、凭据/profile 还留着的假删除。
// 删除不查渠道门:关门状态下也必须能清理。
part of 'account_store.dart';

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
    Future<bool> Function(String accountId)? mediaDeleter,
    this._mediaApplicable = true,
  }) : _profileDeleter = profileDeleter ?? AccountProfileStoreBridge.delete,
       _profileExists = profileExists ?? AccountProfileStoreBridge.exists,
       _mediaExists = mediaExists ?? _defaultMediaExists,
       _mediaDeleter = mediaDeleter ?? _defaultMediaDelete {
    if (!kDebugMode &&
        (profileDeleter != null ||
            profileExists != null ||
            mediaExists != null ||
            mediaDeleter != null ||
            !_mediaApplicable)) {
      throw StateError('DI_SEALED');
    }
  }

  final AccountStore _store;
  final AccountVault _vault;
  final Future<bool> Function(String profileId, String accountId) _profileDeleter;
  final Future<ProfileExistence> Function(AccountRecord account) _profileExists;
  final Future<bool> Function(String accountId) _mediaExists;

  /// 媒体清理器未接线时为 null:回执明示 notConfigured 且不删元数据,
  /// 不假装媒体已清。
  final Future<bool> Function(String accountId) _mediaDeleter;
  final bool _mediaApplicable;
  // 跨实例单例锁+删除 token:并发删除串行,取消只认本轮 token。
  static Future<void> _lock = Future<void>.value();
  static String? _activeToken;
  static final _cancelledTokens = <String>{};
  static final _issuedTokens = <String>{};
  bool get _cancelRequested => _activeToken != null && _cancelledTokens.contains(_activeToken);

  /// 生产媒体目录:support/account_agents_media/id,删后复读核实。
  static Future<Directory> _mediaDir(String accountId) async {
    if (!isValidAccountId(accountId)) throw ArgumentError('MEDIA_ID_INVALID');
    final base = await getApplicationSupportDirectory();
    final root = Directory('${base.path}/account_agents_media');
    final dir = Directory('${root.path}/$accountId');
    // 规范包含:解析符号链接后父目录必须恰为媒体根,防 .. / 链接逃逸
    // 递归删除到根外。根不存在时按词法规范路径判定。
    // 账号目录本身是符号链接(指向兄账号目录等)一律拒绝递归删。
    if (await FileSystemEntity.type(dir.path, followLinks: false) == FileSystemEntityType.link) {
      throw ArgumentError('MEDIA_PATH_ESCAPE');
    }
    final rootPath = await root.exists() ? await root.resolveSymbolicLinks() : root.absolute.path;
    final dirPath = await dir.exists() ? await dir.resolveSymbolicLinks() : dir.absolute.path;
    if (!dirPath.startsWith('$rootPath/') || dirPath.substring(rootPath.length + 1).contains('/')) {
      throw ArgumentError('MEDIA_PATH_ESCAPE');
    }
    return dir;
  }

  static Future<bool> _defaultMediaExists(String accountId) async => (await _mediaDir(accountId)).exists();
  static Future<bool> _defaultMediaDelete(String accountId) async {
    final dir = await _mediaDir(accountId);
    if (await dir.exists()) await dir.delete(recursive: true);
    return !(await dir.exists());
  }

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
    final deletionPermit = AccountStore._beginDeletion(input.id);
    _permit = deletionPermit;
    try {
      return await _deleteInner(input, token);
    } finally {
      AccountStore._endDeletion(input.id, deletionPermit);
      _cancelledTokens.remove(token);
      _issuedTokens.remove(token);
      if (_activeToken == token) _activeToken = null;
    }
  }

  String _permit = '';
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
    if (stored != null &&
        (stored.channel != input.channel || stored.profileId != input.profileId)) {
      errors.add('binding:mismatch');
      return _receipt(input.id, false, false, 0, false, mediaStatus, false, errors);
    }
    // 孤儿清理(phase06b):已知记录不存在(已删一半/条目被隔离)
    // 不等于无残留——vault/媒体/profile/未知条目可能还在。
    // 旧路直接报 mismatch 放弃,凭据永久残留且堵重建;现以
    // input 为据走完清理,profile 删除仍由原生绑定核实把关,
    // 全清才报 complete。
    final orphan = stored == null;
    final account = stored ?? input;
    // 在飞守卫:预留/额度抓取/发送相位在飞时不删,防发送途中
    // 清 vault/profile 后捕获标记复活成孤儿凭据。删除许可已
    // 在 _delete 先行签发,reserve/额度/相位占位查删除集
    // 拒绝新占位(A6),此处查许可前已占位者。
    bool inFlight() =>
        AntiBanPolicy.isReserved(account.id, DateTime.now().millisecondsSinceEpoch) ||
        AntiBanPolicy.isQuotaBusy(account.id) ||
        AntiBanPolicy.hasSendPhaseFor(account.id);
    if (inFlight()) {
      errors.add('in_flight:reservation_or_quota_or_send_phase');
      return _receipt(account.id, false, false, 0, false, mediaStatus, false, errors);
    }
    // 1) 先停用并落盘,防删除途中被派活;失败即中止。
    // 孤儿无记录可停用:删除许可已封新占位,视为已停用。
    try {
      if (!orphan) await _store.disableForDeletion(account);
      disabled = true;
    } catch (e) {
      errors.add('disable:${AccountVault.safeErrorCode(e)}');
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
    // 停用落盘后复查在飞(A6 纵深):命中即中止并回滚
    // enabled/busy,回执如实报未删,不与发送并发清凭据。
    if (inFlight()) {
      errors.add('in_flight_after_disable:reservation_or_quota_or_send_phase');
      try {
        if (!orphan) await _store.restoreAfterDeletionAbort(account);
        disabled = orphan;
      } catch (e) {
        errors.add('disable_rollback:${AccountVault.safeErrorCode(e)}');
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

    // 2) 清 vault 全部记录(含 cookie/proxyUrl)。
    if (_cancelRequested) errors.add('cancelled');
    try {
      if (_cancelRequested) throw StateError('cancelled');
      vaultRemoved = await _vault.deleteAccount(account.id);
      vaultCleared = !(await _vault.hasAny(account.id));
      if (!vaultCleared) errors.add('vault:verify_residual');
    } catch (e) {
      errors.add('vault:${AccountVault.safeErrorCode(e)}');
    }

    // 3) 删隔离 profile;原本不存在视为已清(可重试)。
    // 核实不看 deleter 自报:删后 exists 复读为准。
    try {
      if (_cancelRequested) throw StateError('cancelled');
      // 先销毁本账号 login/DOM scope,活面不得在 profile 删除后复活;
      // 销毁失败如实记错(回执不完整),仍继续以 exists 复读为准。
      if (!await AccountProfileStoreBridge.destroyWebViewScope('login', account.id) ||
          !await AccountProfileStoreBridge.destroyWebViewScope('dom', account.id)) {
        errors.add('webview:destroy_failed');
      }
      final before = await _profileExists(account);
      if (before != ProfileExistence.absent) {
        // unboundOrMismatch 也尝试删除:原生对 cookie 残留可清,
        // 对真无绑定 profile 拒绝;最终以 exists 复读三态为准。
        await _profileDeleter(account.profileId, account.id);
      }
      profileDeleted = await _profileExists(account) == ProfileExistence.absent;
      if (!profileDeleted) errors.add('profile:verify_residual');
    } catch (e) {
      errors.add('profile:${AccountVault.safeErrorCode(e)}');
    }

    // 4) 清媒体;未接线明示,不冒充。
    if (_cancelRequested) {
      mediaStatus = MediaCleanupStatus.cancelled;
      if (!errors.contains('cancelled')) errors.add('cancelled');
    } else if (!_mediaApplicable) {
      mediaStatus = MediaCleanupStatus.notApplicable;
    } else {
      try {
        final ok = await _mediaDeleter(account.id);
        // 媒体复核:deleter 自报不算,exists 复读仍在即失败。
        final residual = await _mediaExists(account.id);
        mediaStatus = ok && !residual ? MediaCleanupStatus.deleted : MediaCleanupStatus.failed;
        if (mediaStatus == MediaCleanupStatus.failed) errors.add('media:delete_returned_false');
      } catch (e) {
        mediaStatus = MediaCleanupStatus.failed;
        errors.add('media:${AccountVault.safeErrorCode(e)}');
      }
    }

    // 5) 前面全清才删元数据;否则保留停用记录供重试。
    if (!_cancelRequested &&
        vaultCleared &&
        profileDeleted &&
        (mediaStatus == MediaCleanupStatus.deleted || mediaStatus == MediaCleanupStatus.notApplicable)) {
      try {
        if (orphan) {
          await _store._purgeUnknownWithPermit(account.id, _permit);
          recordRemoved =
              !(await _store.list()).any((a) => a.id == account.id);
        } else {
          recordRemoved =
              await _store._removeWithPermit(account.id, _permit) &&
              !(await _store.list()).any((a) => a.id == account.id);
        }
        if (!recordRemoved) errors.add('record:verify_residual');
      } catch (e) {
        errors.add('record:${AccountVault.safeErrorCode(e)}');
      }
    }

    // 终局复核:元数据删除后 vault 又出现残留(并发捕获复活)
    // 回执不得报完整。
    if (vaultCleared) {
      try {
        if (await _vault.hasAny(account.id)) {
          vaultCleared = false;
          errors.add('vault:residual_after_record_removal');
        }
      } catch (e) {
        vaultCleared = false;
        errors.add('vault:final_verify:$e');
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
