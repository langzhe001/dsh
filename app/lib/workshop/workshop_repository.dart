import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:archive/archive.dart';
import 'package:flutter/foundation.dart' show compute;
import 'package:flutter/services.dart';

import '../pets/pet_pack_validator.dart' show PetArchive, PetValidationException;
import '../state/market_stats.dart' show marketClientTelemetryHeader;
import '../themes/theme_library.dart';
import '../themes/theme_pack.dart';
import '../themes/theme_pack_validator.dart';
import '../update/downloader.dart';
import '../update/installer.dart';
import '../update/update_config.dart' show DownloadUrl;
import '../update/update_http.dart';
import 'workshop_client.dart';
import 'workshop_export.dart';
import 'workshop_http.dart';
import 'workshop_models.dart';
import 'workshop_preview.dart';
import 'workshop_receipt.dart';

export '../update/downloader.dart' show CancelToken, DownloadProgress;

/// A local row can have a per-package failure without hiding its neighbours.
sealed class WorkshopLocalEntry {
  const WorkshopLocalEntry({required this.localId, this.issue});
  final String localId;
  /// Stable local diagnostic, separate from catalog availability/withdrawal.
  final String? issue;
}

/// A valid receipt remains an uninstall target even when its pack is broken.
class WorkshopInstalled extends WorkshopLocalEntry {
  const WorkshopInstalled({required super.localId, required this.receipt, super.issue});
  final WorkshopReceipt receipt;
}

/// No trusted network identity: display the error, but do not authorize an
/// expected-receipt removal or match this row to a public catalog entry.
class WorkshopInstallationIssue extends WorkshopLocalEntry {
  const WorkshopInstallationIssue({required super.localId, required String issue}) : super(issue: issue);
}

class WorkshopItemState {
  const WorkshopItemState({required this.entry, this.installed, this.unavailable, this.updateAvailable = false, this.installedWithdrawn = false});
  final WorkshopEntry entry;
  final WorkshopInstalled? installed;
  final String? unavailable;
  final bool updateAvailable;
  final bool installedWithdrawn;
}

/// Installed resources remain visible when their public entry disappears.
/// A withdrawn release is still removable and is never silently reinstalled.
class WorkshopInstalledState {
  const WorkshopInstalledState({required this.installed, this.entry, this.unavailable,
    this.updateAvailable = false, this.installedWithdrawn = false});
  final WorkshopLocalEntry installed;
  final WorkshopEntry? entry;
  final String? unavailable;
  final bool updateAvailable;
  final bool installedWithdrawn;
}

/// The production implementation calls the existing package installers. This
/// seam lets orchestration tests prove that rejected downloads never install.
abstract interface class WorkshopPackages {
  Future<List<WorkshopLocalEntry>> installed();
  Future<int> copyOverhead(String kind);
  Future<WorkshopInstalled> install(File archive, WorkshopReceipt receipt, {required bool replaceExisting});
  Future<void> remove(WorkshopInstalled installed);
}

class LocalWorkshopPackages implements WorkshopPackages {
  const LocalWorkshopPackages({this.themes});
  final ThemeLibrary? themes;

  @override
  Future<List<WorkshopLocalEntry>> installed() async {
    final result = <WorkshopLocalEntry>[];
    if (themes case final themeLib?) {
      final themeFound = await themeLib.workshopReceipts();
      for (final entry in themeFound.entries) {
        if (entry.value.receipt case final receipt?) {
          result.add(WorkshopInstalled(localId: entry.key, receipt: receipt, issue: entry.value.issue));
        } else {
          result.add(WorkshopInstallationIssue(localId: entry.key, issue: entry.value.issue!));
        }
      }
    }
    return result;
  }
  @override
  Future<int> copyOverhead(String kind) async => 0;

  @override
  Future<WorkshopInstalled> install(File archive, WorkshopReceipt receipt, {required bool replaceExisting}) async {
    switch (receipt.kind) {
      case 'theme':
        final themeLib = themes;
        if (themeLib == null) workshopInvalid('workshop_unsupported_kind');
        final result = await themeLib.install(archive, workshop: receipt, replaceExisting: replaceExisting);
        return WorkshopInstalled(localId: result.id, receipt: receipt);
      default: workshopInvalid('workshop_unsupported_kind');
    }
  }
  @override
  Future<void> remove(WorkshopInstalled installed) async {
    switch (installed.receipt.kind) {
      case 'theme':
        final themeLib = themes;
        if (themeLib == null) workshopInvalid('workshop_unsupported_kind');
        await themeLib.remove(installed.localId, expectedWorkshop: installed.receipt);
      default: workshopInvalid('workshop_unsupported_kind');
    }
  }
}

/// Public metadata before an archive has been exported and hashed. The actual
/// declaration of sharing rights is a separate explicit submit argument.
class WorkshopPublication {
  WorkshopPublication(Map<String, Object?> value) : _value = WorkshopMetadata.fromJson({
    ...value, 'sha256': '0' * 64, 'size': 1, 'rightsConfirmed': true,
  });
  final WorkshopMetadata _value;
  String get kind => _value.kind;
  String get id => _value.id;
  String get author => _value.author;
  String get license => _value.license;
  String get source => _value.source;
  String? get category => _value.category;
  String? get previewSource => _value.previewSource;
  WorkshopMetadata withArchive(String sha256, int size) => WorkshopMetadata.fromJson({..._value.toJson(), 'sha256': sha256, 'size': size});
}

class WorkshopPreparedUpload {
  const WorkshopPreparedUpload({required this.file, required this.metadata, required this.files});
  final File file;
  final WorkshopMetadata metadata;
  /// The UI can show exactly which archive members will be submitted.
  final List<String> files;
}

/// A verified, zero-persistence theme pack ready for live preview.
///
/// For already-installed themes, [tempDir] and [tempFontId] are null so
/// [dispose] leaves the installed theme intact. For downloaded previews,
/// [dispose] forgets temporary fonts, evicts cached preview images, and deletes
/// [tempDir].
class WorkshopThemePreviewSession {
  WorkshopThemePreviewSession({
    required this.pack,
    required this.fonts,
    this.tempFontId,
    this.tempDir,
  });

  final ThemePack pack;
  final Map<String, String> fonts;
  final String? tempFontId;
  final Directory? tempDir;

  bool _disposed = false;
  bool get disposed => _disposed;

  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    if (tempFontId case final id?) {
      ThemeFonts.instance.forget(id);
    }
    final dir = tempDir;
    if (dir == null) return;
    try {
      if (await dir.exists()) {
        await for (final entity in dir.list(followLinks: false)) {
          if (entity is File && themeImageExtensions.any(entity.path.toLowerCase().endsWith)) {
            try {
              evictThemeImage(entity);
            } on Object {
              // Pure Dart tests without PaintingBinding initialized.
            }
          }
        }
        await dir.delete(recursive: true);
      }
    } on FileSystemException {
      // Best-effort cleanup of the isolated temp preview folder.
    }
  }
}

class WorkshopRepository {
  WorkshopRepository({required this.client, required this.packages, required this.downloadDirectory,
    required this.appVersion, Future<int?> Function()? freeBytes, this._hasher = sha256OfFile})
    : freeBytes = freeBytes ?? _nativeFreeBytes;
  final WorkshopClient client;
  final WorkshopPackages packages;
  final Directory downloadDirectory;
  final String appVersion;
  final Future<int?> Function() freeBytes;
  final Sha256Hasher _hasher;
  // A replacement provider may overlap a still-closing repository. The
  // downloader and cache pruning share a queue across instances of one root.
  static final _queues = <String, _WorkshopRepositoryQueue>{};
  _WorkshopRepositoryQueue get _queue => _queues.putIfAbsent(
    downloadDirectory.absolute.uri.normalizePath().toString(), _WorkshopRepositoryQueue.new);

  Future<T> _exclusive<T>(Future<T> Function() body) {
    final queue = _queue;
    final run = queue.tail.then((_) async {
      try { return await body(); } on Object catch (error) { throw workshopLocalError(error); }
    });
    queue.tail = run.then((_) {}, onError: (_) {});
    return run;
  }

  Future<List<WorkshopLocalEntry>> installed() => _exclusive(packages.installed);

  Future<List<WorkshopItemState>> states(WorkshopCatalog catalog) => _exclusive(() async {
    final installed = await packages.installed();
    return [for (final entry in catalog.entries) _state(catalog, entry, installed)];
  });

  Future<List<WorkshopInstalledState>> installedStates(WorkshopCatalog catalog) => _exclusive(() async {
    final installed = await packages.installed();
    return installed.map((item) {
      if (item is! WorkshopInstalled) return WorkshopInstalledState(installed: item, unavailable: item.issue);
      final receipt = item.receipt;
      if (!receipt.matchesOrigin(client.origin)) return WorkshopInstalledState(installed: item, unavailable: 'workshop_other_origin');
      final entry = catalog.find(receipt.kind, receipt.id);
      final withdrawn = catalog.blocked(receipt.kind, receipt.id, receipt.version);
      if (entry == null) {
        return WorkshopInstalledState(installed: item, installedWithdrawn: withdrawn,
          unavailable: withdrawn ? 'workshop_version_withdrawn' : 'workshop_not_found');
      }
      final state = _state(catalog, entry, [item]);
      return WorkshopInstalledState(installed: item, entry: entry, unavailable: state.unavailable,
        updateAvailable: state.updateAvailable, installedWithdrawn: state.installedWithdrawn);
    }).toList();
  });

  WorkshopItemState _state(WorkshopCatalog catalog, WorkshopEntry entry, List<WorkshopLocalEntry> installed) {
    final meta = entry.metadata;
    final old = installed.whereType<WorkshopInstalled>().where((item) => item.receipt.matchesOrigin(client.origin) && item.receipt.identity == meta.identity).firstOrNull;
    var unavailable = catalog.unavailable(entry, appVersion);
    var update = false;
    if (old != null) {
      final comparison = WorkshopVersion.tryParse(meta.version)!.compareTo(WorkshopVersion.tryParse(old.receipt.version)!);
      if (comparison == 0 && meta.sha256 != old.receipt.sha256) unavailable = 'workshop_version_rewritten';
      update = comparison > 0 && unavailable == null;
    }
    return WorkshopItemState(entry: entry, installed: old, unavailable: unavailable, updateAvailable: update,
      installedWithdrawn: old != null && catalog.blocked(old.receipt.kind, old.receipt.id, old.receipt.version));
  }

  Future<WorkshopEntry> _current(WorkshopEntry requested) async {
    final catalog = (await client.catalog(requireFresh: true)).catalog;
    final m = requested.metadata;
    if (!m.supported) workshopInvalid('workshop_unsupported_kind');
    if (catalog.blocked(m.kind, m.id, m.version)) workshopInvalid('workshop_version_withdrawn');
    final now = catalog.find(m.kind, m.id);
    if (now == null) workshopInvalid('workshop_not_found');
    final reason = catalog.unavailable(now, appVersion);
    if (reason != null) workshopInvalid(reason);
    if (now.metadata.version != m.version || now.metadata.sha256 != m.sha256 || now.metadata.size != m.size) workshopInvalid('workshop_catalog_changed');
    return now;
  }

  Future<void> _space(int required) async {
    final available = await freeBytes();
    if (available != null && available < required) workshopInvalid('workshop_no_space');
  }

  /// One resumable archive slot. Only this module's digest filenames are
  /// pruned; unrelated files and directories are never recursively removed.
  Future<void> _keepDownload(String sha256) async {
    if (!await downloadDirectory.exists()) return;
    await for (final entity in downloadDirectory.list(followLinks: false)) {
      if (entity is! File) continue;
      final name = entity.uri.pathSegments.last;
      if (!RegExp(r'^[a-f0-9]{64}\.zip(?:\.part)?$').hasMatch(name)) continue;
      if (name == '$sha256.zip' || name == '$sha256.zip.part') continue;
      await entity.delete();
    }
  }

  Future<WorkshopInstalled> install(WorkshopEntry requested, {bool replaceExisting = false, CancelToken? cancel,
    void Function(DownloadProgress)? onProgress, void Function()? onVerifying}) => _exclusive(() async {
    void cancelled() { if (cancel?.isCancelled ?? false) workshopInvalid('workshop_cancelled'); }
    cancelled();
    final entry = await _current(requested), meta = entry.metadata;
    final overhead = await packages.copyOverhead(meta.kind);
    await _keepDownload(meta.sha256);
    // Existing bytes already consume disk; this deliberately reserves a full
    // new ZIP, a full staging tree and a little metadata/journal headroom.
    final installSpace = workshopExpandedBytes + overhead + 4 * 1024 * 1024;
    await _space(meta.size + installSpace);
    cancelled();
    final transport = _WorkshopDownloadHttp(client.http, client.origin.resolve(meta.archivePath), meta.size);
    final downloader = ApkDownloader(http: transport, directory: downloadDirectory, hasher: _hasher);
    final outcome = await downloader.download(fileName: '${meta.sha256}.zip', sha256: meta.sha256,
      urls: [DownloadUrl(client.origin.resolve(meta.archivePath), mirrorId: null, label: 'Workshop')], expectedSize: meta.size,
      cancel: cancel, onProgress: onProgress, onVerifying: onVerifying);
    cancelled();
    switch (outcome) {
      case DownloadCancelled(): workshopInvalid('workshop_cancelled');
      case DownloadFailed(:final failure):
        if (transport.failure case final error?) throw error;
        if (failure == DownloadFailure.storage) await _space(installSpace);
        workshopInvalid(switch (failure) {
          DownloadFailure.network => 'workshop_network', DownloadFailure.unavailable => 'workshop_download_unavailable',
          DownloadFailure.checksum => 'workshop_sha_mismatch', DownloadFailure.storage => 'workshop_storage',
        });
      case DownloadDone(:final file):
        if (await file.length() != meta.size) workshopInvalid('workshop_size_mismatch');
        await _space(installSpace);
        // Revalidate after the space query, immediately before installer
        // handoff. Later withdrawals do not revoke an installation in flight.
        await _current(entry);
        cancelled();
        return packages.install(file, WorkshopReceipt(kind: meta.kind, id: meta.id, version: meta.version, sha256: meta.sha256, origin: client.origin), replaceExisting: replaceExisting);
    }
  });

  Future<void> uninstall(WorkshopLocalEntry installed) => _exclusive(() {
    if (installed is! WorkshopInstalled) workshopInvalid('workshop_install_record');
    return packages.remove(installed);
  });

  /// Prepares a Workshop theme pack for live zero-persistence preview.
  ///
  /// - If the exact same `(origin, id, version, sha256)` theme is already
  ///   installed locally without issues, loads it directly without touching disk.
  /// - Otherwise downloads and verifies the archive against the current catalog
  ///   (SHA-256, size, [ThemePackValidator.validateThemeArchive]), extracts only
  ///   referenced assets into an isolated temp directory (never `<appSupport>/themes/`
  ///   or `.workshop-source.json`), and loads bundled fonts under a disposable id.
  Future<WorkshopThemePreviewSession> prepareThemePreview(
    WorkshopEntry requested, {
    CancelToken? cancel,
    void Function(DownloadProgress)? onProgress,
    void Function()? onVerifying,
    Directory? previewTempRoot,
  }) => _exclusive(() async {
    void cancelled() { if (cancel?.isCancelled ?? false) workshopInvalid('workshop_cancelled'); }
    cancelled();
    if (requested.metadata.kind != 'theme') workshopInvalid('workshop_unsupported_kind');

    // Fast path: reuse an already-installed identical Workshop theme without downloading.
    final reqMeta = requested.metadata;
    final pkgs = packages;
    if (pkgs is LocalWorkshopPackages && pkgs.themes != null) {
      final installed = await pkgs.installed();
      final match = installed.whereType<WorkshopInstalled>().where((item) =>
        item.issue == null &&
        item.receipt.matchesOrigin(client.origin) &&
        item.receipt.kind == 'theme' &&
        item.receipt.id == reqMeta.id &&
        item.receipt.version == reqMeta.version &&
        item.receipt.sha256 == reqMeta.sha256,
      ).firstOrNull;
      if (match != null) {
        try {
          final pack = await pkgs.themes!.load(match.localId);
          final fonts = await ThemeFonts.instance.loadFor(pack);
          return WorkshopThemePreviewSession(pack: pack, fonts: fonts);
        } on Object {
          // Local copy unreadable: fall through to fresh isolated download.
        }
      }
    }

    final entry = await _current(requested), meta = entry.metadata;
    await _keepDownload(meta.sha256);
    final previewSpace = themeTotalAssetByteCap + 4 * 1024 * 1024;
    await _space(meta.size + previewSpace);
    cancelled();
    final transport = _WorkshopDownloadHttp(client.http, client.origin.resolve(meta.archivePath), meta.size);
    final downloader = ApkDownloader(http: transport, directory: downloadDirectory, hasher: _hasher);
    final outcome = await downloader.download(
      fileName: '${meta.sha256}.zip',
      sha256: meta.sha256,
      urls: [DownloadUrl(client.origin.resolve(meta.archivePath), mirrorId: null, label: 'Workshop')],
      expectedSize: meta.size,
      cancel: cancel,
      onProgress: onProgress,
      onVerifying: onVerifying,
    );
    cancelled();
    final File archiveFile;
    switch (outcome) {
      case DownloadCancelled(): workshopInvalid('workshop_cancelled');
      case DownloadFailed(:final failure):
        if (transport.failure case final error?) throw error;
        if (failure == DownloadFailure.storage) await _space(previewSpace);
        workshopInvalid(switch (failure) {
          DownloadFailure.network => 'workshop_network',
          DownloadFailure.unavailable => 'workshop_download_unavailable',
          DownloadFailure.checksum => 'workshop_sha_mismatch',
          DownloadFailure.storage => 'workshop_storage',
        });
      case DownloadDone(:final file):
        archiveFile = file;
    }
    if (await archiveFile.length() != meta.size) workshopInvalid('workshop_size_mismatch');
    await _current(entry);
    cancelled();

    final bytes = await workshopArchiveSnapshot(archiveFile, meta);
    final ValidatedThemePack validated;
    try {
      final archive = PetArchive.read(bytes);
      if (archive.manifestPaths('theme.json').isEmpty) {
        workshopInvalid('workshop_theme_no_pack');
      }
      validated = ThemePackValidator.validateThemeArchive(archive);
    } on ThemeValidationException catch (error) {
      throw WorkshopException(_mapThemeValidationCode(error.code));
    } on PetValidationException catch (error) {
      throw WorkshopException(_mapThemeValidationCode(error.code));
    }
    if (validated.pack.id != meta.id) workshopInvalid('workshop_theme_bad_pack');
    cancelled();

    final baseTemp = previewTempRoot ?? Directory.systemTemp;
    await baseTemp.create(recursive: true);
    final tempDir = await baseTemp.createTemp('workshop-theme-preview-');
    final stamp = DateTime.now().microsecondsSinceEpoch;
    final tempFontId = 'preview-$stamp';
    try {
      for (final asset in validated.assets.entries) {
        await File('${tempDir.path}/${asset.key}').writeAsBytes(asset.value, flush: true);
      }
      await File('${tempDir.path}/theme.json').writeAsString(jsonEncode(validated.json), flush: true);
      final pack = ThemePack.parse(validated.json, folderPath: tempDir.path).copyWith(
        id: tempFontId,
        assetRevision: stamp,
      );
      final fonts = await ThemeFonts.instance.loadFor(pack);
      cancelled();
      return WorkshopThemePreviewSession(
        pack: pack,
        fonts: fonts,
        tempFontId: tempFontId,
        tempDir: tempDir,
      );
    } on Object {
      ThemeFonts.instance.forget(tempFontId);
      try {
        if (await tempDir.exists()) await tempDir.delete(recursive: true);
      } on FileSystemException {
        // Best-effort cleanup after failure.
      }
      rethrow;
    }
  });

  /// Exporting is explicit; no account settings or personal state are read.
  Future<WorkshopPreparedUpload> prepareTheme(
    ThemeLibrary library,
    String localId,
    File destination,
    WorkshopPublication publication, {
    WorkshopPreviewInput? preview,
  }) => _exclusive(() async {
    if (publication.kind != 'theme') workshopInvalid('workshop_unsupported_kind');
    if (publication.previewSource != null && preview == null) workshopInvalid('workshop_preview_missing');
    if (preview?.source != publication.previewSource) workshopInvalid('workshop_bad_metadata');
    if (preview == null) {
      final file = await library.exportZip(
        localId,
        destination,
        publicId: publication.id,
        author: publication.author,
        license: publication.license,
        source: publication.source,
      );
      return _prepared(file, publication);
    }
    final target = await workshopExportTarget(destination);
    Directory? owned;
    try {
      await target.parent.create(recursive: true);
      final directory = await target.parent.createTemp('.workshop-theme-preview-');
      owned = directory;
      final exported = await library.exportZip(
        localId,
        File('${directory.path}/theme.zip'),
        publicId: publication.id,
        author: publication.author,
        license: publication.license,
        source: publication.source,
      );
      final bytes = await compute(workshopThemePreviewZip, (await exported.readAsBytes(), preview));
      await workshopCommitExport(target, (staging) async {
        await staging.writeAsBytes(bytes, flush: true);
      });
      return await _prepared(target, publication);
    } finally {
      final directory = owned;
      try {
        if (directory != null && await directory.exists()) await directory.delete(recursive: true);
      } on FileSystemException {
        // Ignored.
      }
    }
  });

  Future<WorkshopPreparedUpload> _prepared(File file, WorkshopPublication publication) async {
    final size = await file.length();
    if (size < 1 || size > workshopArchiveBytes) workshopInvalid('workshop_body_too_large');
    final metadata = publication.withArchive(await _hasher(file), size);
    final bytes = await workshopArchiveSnapshot(file, metadata);
    final archive = ZipDecoder().decodeBytes(bytes);
    return WorkshopPreparedUpload(file: file, metadata: metadata,
      files: List.unmodifiable(archive.files.where((f) => f.isFile).map((f) => f.name).toList()..sort()));
  }
}

class _WorkshopRepositoryQueue {
  Future<void> tail = Future.value();
}

Future<int?> _nativeFreeBytes() async {
  try { return (await const ChannelUpdateInstaller().installedApp()).freeBytes; }
  on MissingPluginException { return null; }
  on PlatformException { return null; }
}

/// Known package format, content, path, size and compatibility diagnostics.
///
/// Use with an explicitly local diagnostic, not to infer its origin from the
/// string. Membership does not prove corruption or authorize removal. The
/// installed listing does not fully validate model or image contents; a valid
/// receipt with a local issue still keeps its ordinary removal fence.
///
/// Receipt, storage, missing-runtime, export-target, preview and catalog
/// availability codes keep their separate handling. This classifies the mapped
/// code, not the source exception's enum. Unlisted/future codes retain the
/// caller's fallback; an equal string from another source proves no provenance.
const Set<String> workshopPackageValidationCodes = {
  'workshop_theme_not_a_zip',
  'workshop_theme_no_pack',
  'workshop_theme_bad_pack',
  'workshop_theme_missing_asset',
  'workshop_theme_bad_asset',
  'workshop_theme_too_large',
};

WorkshopException workshopLocalError(Object error) {
  if (error is WorkshopException) return error;
  final int? errno;
  if (error is ThemeImportException) {
    errno = error.osErrorCode;
    if (error.problem != ThemeImportProblem.storage) {
      return WorkshopException('workshop_theme_${_problemName(error.problem.name)}');
    }
  } else if (error is FileSystemException) {
    errno = error.osError?.errorCode;
  } else { return workshopTransportError(error); }
  return WorkshopException(const {28, 122}.contains(errno) ? 'workshop_no_space' : 'workshop_storage');
}

String _problemName(String name) => name.replaceAllMapped(RegExp('[A-Z]'), (m) => '_${m[0]!.toLowerCase()}');

String _mapThemeValidationCode(String code) {
  if (const {
    'archive-size',
    'archive-entries',
    'archive-expanded-size',
    'archive-member-size',
    'theme-size',
    'theme-asset-too-large',
    'theme-asset-total-size',
  }.contains(code)) {
    return 'workshop_theme_too_large';
  }
  if (code == 'theme-asset-missing' || code == 'archive-member-missing') {
    return 'workshop_theme_missing_asset';
  }
  if (code == 'archive-path' ||
      code == 'theme-asset-alias' ||
      code.startsWith('theme-png-') ||
      code.startsWith('theme-image-') ||
      code.startsWith('theme-font-') ||
      code.startsWith('png-')) {
    return 'workshop_theme_bad_asset';
  }
  if (code == 'archive-theme-count') return 'workshop_theme_no_pack';
  if (code.startsWith('json-') || code.startsWith('theme-')) return 'workshop_theme_bad_pack';
  return 'workshop_theme_not_a_zip';
}

class _WorkshopDownloadHttp implements UpdateHttp {
  _WorkshopDownloadHttp(this.inner, this.url, this.size);
  final WorkshopHttp inner;
  final Uri url;
  final int size;
  WorkshopException? failure;

  Never _fail(String code) {
    failure = WorkshopException(code);
    throw failure!;
  }

  @override
  Future<UpdateHttpResponse> get(Uri requested, {Map<String, String> headers = const {}, Duration timeout = const Duration(seconds: 15)}) async {
    if (requested != url) _fail('workshop_untrusted_origin');
    final response = await inner.get(
      requested,
      headers: {...headers, marketClientTelemetryHeader: '1'},
      timeout: timeout,
    );
    if (response.status != 200 && response.status != 206 && response.status != 416) {
      failure = await workshopResponseError(response);
      throw failure!;
    }
    if (response.status == 416) return response;
    var expected = size;
    var valid = response.headers['content-encoding'] == null || response.headers['content-encoding'] == 'identity';
    if (response.status == 206) {
      final range = RegExp(r'^bytes (\d+)-(\d+)/(\d+)$').firstMatch(response.headers['content-range'] ?? '');
      final offset = int.tryParse(RegExp(r'^bytes=(\d+)-$').firstMatch(headers['range'] ?? '')?[1] ?? '0');
      final start = int.tryParse(range?[1] ?? ''), end = int.tryParse(range?[2] ?? ''), total = int.tryParse(range?[3] ?? '');
      valid = valid && start == offset && start != null && start >= 0 && start < size && end == size - 1 && total == size;
      if (start != null) expected = size - start;
    }
    if (!valid || response.contentLength != null && response.contentLength != expected) {
      await response.discard();
      _fail('workshop_download_range');
    }
    var seen = 0;
    // Cancellation must reach the HTTP subscription while it is waiting for
    // another chunk; an async generator can remain suspended at that await.
    final bounded = response.body.map((chunk) {
      if (chunk.length > expected - seen) _fail('workshop_size_mismatch');
      seen += chunk.length;
      return chunk;
    });
    return UpdateHttpResponse(status: response.status, headers: response.headers, contentLength: response.contentLength, body: bounded);
  }
}

