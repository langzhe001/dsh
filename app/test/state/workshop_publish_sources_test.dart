import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:ui' show Rect, Size;

import 'package:dsh_app/state/workshop_dependencies.dart';
import 'package:dsh_app/state/workshop_preferences.dart';
import 'package:dsh_app/state/workshop_publication.dart';
import 'package:dsh_app/state/workshop_publish_sources.dart';
import 'package:dsh_app/themes/theme_library.dart';
import 'package:dsh_app/themes/theme_pack.dart';
import 'package:dsh_app/workshop/workshop_models.dart';
import 'package:dsh_app/workshop/workshop_preview.dart';
import 'package:dsh_app/workshop/workshop_repository.dart';
import 'package:flutter/services.dart' show MethodChannel;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import '../workshop/support.dart' show workshopPng, workshopUnzip, workshopZip;
import 'workshop_state_support.dart' show StateClient, StatePackages, stateSettled, stateSignal;

const _source = WorkshopPublishSource(kind: 'theme', localId: 'user-cat', name: 'Cat');
WorkshopPublicationInput _input() => WorkshopPublicationInput(id: 'cat', titleZh: '小猫', titleEn: 'Cat',
  author: 'Author', license: 'CC0-1.0', source: 'https://source.example/cat');

class _Repository extends WorkshopRepository {
  _Repository() : super(client: StateClient(), packages: StatePackages(),
    downloadDirectory: Directory('unused-source-downloads'), appVersion: '1.0.0');
  bool fail = false;
  String? selected;
  WorkshopPreviewInput? preview;
  Future<WorkshopPreparedUpload> _write(File destination, WorkshopPublication publication) async {
    await destination.writeAsBytes([1, 2, 3, 4]);
    if (fail) throw const WorkshopException('workshop_no_space');
    // Tests the state/ownership seam, not an archive parser or hash verifier.
    return WorkshopPreparedUpload(file: destination, metadata: publication.withArchive('a' * 64, 4),
      files: const ['theme.json']);
  }
  @override
  Future<WorkshopPreparedUpload> prepareTheme(ThemeLibrary library, String localId, File destination,
    WorkshopPublication publication, {WorkshopPreviewInput? preview}) async {
    selected = localId;
    this.preview = preview;
    return _write(destination, publication);
  }
}

typedef _Loader = Future<WorkshopPublishSources> Function();
class _LoaderChoice extends Notifier<_Loader> {
  _LoaderChoice(this.initial);
  final _Loader initial;
  @override
  _Loader build() => initial;
  void select(_Loader next) => state = next;
}
final _loaderChoice = NotifierProvider<_LoaderChoice, _Loader>(() => throw StateError('Missing source loader'));

Future<WorkshopPublishSources> _ready(ProviderContainer container) {
  final done = Completer<WorkshopPublishSources>();
  final subscription = container.listen(workshopPublishSourcesProvider, (_, next) {
    if (!next.loading && !done.isCompleted) done.complete(next);
  }, fireImmediately: true);
  return done.future.whenComplete(subscription.close);
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('installed theme and picked theme ZIP both prepare an attributed theme archive', () async {
    final root = await Directory.systemTemp.createTemp('workshop-theme-source-test-');
    final library = ThemeLibrary(() async => Directory('${root.path}/local'));
    final repository = WorkshopRepository(
      client: StateClient(),
      packages: StatePackages(),
      downloadDirectory: Directory('${root.path}/downloads'),
      appVersion: '1.4.0',
    );
    final container = ProviderContainer(overrides: [
      workshopRepositoryProvider.overrideWith((ref) async => repository),
      workshopDirectoryProvider.overrideWithValue(() async => root),
      themeLibraryProvider.overrideWithValue(library),
    ]);
    const paths = MethodChannel('plugins.flutter.io/path_provider');
    final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(paths, (call) async {
      expect(call.method, 'getTemporaryDirectory');
      return root.path;
    });
    try {
      final local = await library.saveCustom(ThemePack.parse({'schema': 1, 'id': 'mine', 'name': 'My local theme'}));
      final sources = await container.read(workshopSourcesLoaderProvider)();
      final installed = sources.values.singleWhere((source) => source.kind == 'theme');
      expect(installed.localId, local.id);
      expect(installed.fromFile, isFalse);

      final zip = workshopZip(root, {
        'folder/theme.json': utf8.encode(jsonEncode({'schema': 1, 'id': 'mine', 'name': 'My ZIP theme'})),
      });
      final picked = await container.read(workshopFileStagerProvider)(zip);
      expect(picked.kind, 'theme');
      expect(picked.localId, installed.localId);
      expect(picked.fromFile, isTrue);
      expect((await library.load(local.id)).name, 'My local theme');

      final prepare = container.read(workshopPrepareDraftProvider);
      final publication = _input().publication('theme');
      for (final source in [installed, picked]) {
        final draft = await prepare(source, publication);
        try {
          expect((draft.upload.metadata.kind, draft.upload.metadata.id), ('theme', 'cat'));
          final files = workshopUnzip(draft.upload.file);
          expect(files.keys, ['theme.json']);
          final manifest = jsonDecode(utf8.decode(files['theme.json']!)) as Map<String, dynamic>;
          expect(manifest['name'], source.name);
          expect(manifest['author'], 'Author');
        } finally {
          await draft.dispose();
        }
      }
    } finally {
      messenger.setMockMethodCallHandler(paths, null);
      container.dispose();
      await root.delete(recursive: true);
    }
  });



  test('failed source refresh preserves the old choices', () async {
    var fail = false;
    final container = ProviderContainer(overrides: [
      workshopSourcesLoaderProvider.overrideWithValue(() async {
        if (fail) throw const WorkshopException('workshop_storage');
        return WorkshopPublishSources(values: [_source]);
      }),
    ]);
    container.listen(workshopPublishSourcesProvider, (_, _) {});
    try {
      expect((await _ready(container)).values.single, same(_source));
      fail = true;
      await container.read(workshopPublishSourcesProvider.notifier).refresh();
      final current = container.read(workshopPublishSourcesProvider);
      expect(current.values.single, same(_source));
      expect(current.issues['all']?.code, 'workshop_storage');
      expect(current.loading, isFalse);
    } finally { container.dispose(); }
  });

  test('a synchronously throwing source factory becomes state after initialization', () async {
    final container = ProviderContainer(overrides: [
      workshopSourcesLoaderProvider.overrideWithValue(() => throw const WorkshopException('workshop_storage')),
    ]);
    try {
      final current = await _ready(container);
      expect(current.loading, isFalse);
      expect(current.issues['all']?.code, 'workshop_storage');
    } finally { container.dispose(); }
  });

  test('late source refresh cannot overwrite a newly selected loader generation', () async {
    final entered = Completer<void>(), gate = Completer<WorkshopPublishSources>();
    var count = 0;
    final choice = _LoaderChoice(() async {
      if (++count == 1) return WorkshopPublishSources(values: [_source]);
      entered.complete();
      return gate.future;
    });
    final container = ProviderContainer(overrides: [
      _loaderChoice.overrideWith(() => choice),
      workshopSourcesLoaderProvider.overrideWith((ref) => ref.watch(_loaderChoice)),
    ]);
    container.listen(workshopPublishSourcesProvider, (_, _) {});
    await _ready(container);
    final pending = container.read(workshopPublishSourcesProvider.notifier).refresh();
    final settled = stateSettled(pending);
    try {
      await stateSignal(entered, pending);
      choice.select(() async => WorkshopPublishSources(values: const [
        WorkshopPublishSource(kind: 'theme', localId: 'other-theme'),
      ]));
      expect((await _ready(container)).values.single.kind, 'theme');
      gate.complete(WorkshopPublishSources(values: [_source]));
      await pending;
      expect(container.read(workshopPublishSourcesProvider).values.single.localId, 'other-theme');
    } finally {
      if (!gate.isCompleted) gate.complete(WorkshopPublishSources());
      await settled;
      container.dispose();
    }
  });

  test('preparation owns a fresh private directory and cleanup leaves siblings intact', () async {
    final root = await Directory.systemTemp.createTemp('workshop-prepare-test-');
    final repository = _Repository();
    final container = ProviderContainer(overrides: [
      workshopRepositoryProvider.overrideWith((ref) async => repository),
      workshopDirectoryProvider.overrideWithValue(() async => root),
    ]);
    try {
      final sibling = File('${root.path}/keep.txt')..writeAsStringSync('keep');
      final draft = await container.read(workshopPrepareDraftProvider)(_source, _input().publication('theme'));
      expect(repository.selected, 'user-cat');
      expect(draft.directoryName, matches(r'^draft-[A-Za-z0-9_-]{1,100}$'));
      expect(await draft.upload.file.exists(), isTrue);
      expect(draft.upload.metadata.id, 'cat');
      expect(draft.upload.files, ['theme.json']);
      await draft.dispose();
      await draft.dispose();
      expect(await draft.upload.file.parent.exists(), isFalse);
      expect(sibling.readAsStringSync(), 'keep');
    } finally {
      container.dispose();
      await root.delete(recursive: true);
    }
  });




  test('failed preparation removes its own partial output and keeps the original stable error', () async {
    final root = await Directory.systemTemp.createTemp('workshop-failed-prepare-test-');
    final repository = _Repository()..fail = true;
    final container = ProviderContainer(overrides: [
      workshopRepositoryProvider.overrideWith((ref) async => repository),
      workshopDirectoryProvider.overrideWithValue(() async => root),
    ]);
    try {
      await expectLater(container.read(workshopPrepareDraftProvider)(_source, _input().publication('theme')),
        throwsA(isA<WorkshopException>().having((error) => error.code, 'code', 'workshop_no_space')));
      expect(await Directory('${root.path}/exports').list().toList(), isEmpty);
    } finally { container.dispose(); await root.delete(recursive: true); }
  });

  test('restoring a retained journal does no preparation and works before local file availability is known', () async {
    final root = await Directory.systemTemp.createTemp('workshop-restore-test-');
    final container = ProviderContainer(overrides: [
      workshopDirectoryProvider.overrideWithValue(() async => root),
    ]);
    try {
      final pending = WorkshopPendingSubmission(requestId: 'a' * 32, fingerprint: 'b' * 64,
        directoryName: 'draft-original', metadata: _input().publication('theme').withArchive('c' * 64, 4),
        files: const ['pack.json']);
      final restored = await container.read(workshopRestoreDraftProvider)(pending);
      expect(restored.retained, isTrue);
      expect(await restored.upload.file.exists(), isFalse);
      expect(restored.upload.metadata.toJson(), pending.metadata.toJson());
      await restored.upload.file.parent.create(recursive: true);
      await restored.upload.file.writeAsBytes([1, 2, 3, 4]);
      await restored.dispose();
      expect(await restored.upload.file.exists(), isTrue);
      restored.retained = false;
      await restored.dispose();
      expect(await restored.upload.file.parent.exists(), isFalse);
    } finally { container.dispose(); await root.delete(recursive: true); }
  });

  test('restore rejects a non-private basename before requesting the storage root', () async {
    var rootReads = 0;
    final container = ProviderContainer(overrides: [
      workshopDirectoryProvider.overrideWithValue(() async { rootReads++; return Directory('unused-root'); }),
    ]);
    try {
      final invalid = WorkshopPendingSubmission(requestId: 'a' * 32, fingerprint: 'b' * 64,
        directoryName: 'outside/child', metadata: _input().publication('theme').withArchive('c' * 64, 4), files: []);
      await expectLater(container.read(workshopRestoreDraftProvider)(invalid),
        throwsA(isA<WorkshopException>().having((error) => error.code, 'code', 'workshop_preferences')));
      expect(rootReads, 0);
    } finally { container.dispose(); }
  });

  test('overlapping cleanup coalesces and failed cleanup remains retryable', () async {
    final gate = Completer<void>();
    var calls = 0;
    final draft = WorkshopPreparedDraft(directoryName: 'draft-test',
      upload: WorkshopPreparedUpload(file: File('unused-test-archive'),
        metadata: _input().publication('theme').withArchive('a' * 64, 4), files: []),
      cleanup: () async { if (++calls == 1) await gate.future; });
    final first = draft.dispose(), second = draft.dispose();
    final settled = Future.wait([first, second]).then<void>((_) {}, onError: (Object error, StackTrace stack) {});
    try {
      expect(identical(first, second), isTrue);
      gate.completeError(const WorkshopException('workshop_storage'));
      await expectLater(first, throwsA(isA<WorkshopException>()));
      await settled;
      expect(calls, 1);
      await draft.dispose();
      await draft.dispose();
      expect(calls, 2);
    } finally {
      if (!gate.isCompleted) gate.complete();
      await settled;
    }
  });

  test('a synchronously failing cleanup callback can be retried', () async {
    var calls = 0;
    final draft = WorkshopPreparedDraft(directoryName: 'draft-sync-cleanup',
      upload: WorkshopPreparedUpload(file: File('unused-test-archive'),
        metadata: _input().publication('theme').withArchive('a' * 64, 4), files: []),
      cleanup: () {
        if (++calls == 1) throw const WorkshopException('workshop_storage');
        return Future<void>.value();
      });
    await expectLater(draft.dispose(), throwsA(isA<WorkshopException>()));
    await draft.dispose();
    await draft.dispose();
    expect(calls, 2);
  });

  test('theme publish source prefills description, tags, bilingual title, and infers category from theme.json', () async {
    final root = await Directory.systemTemp.createTemp('workshop-theme-prefill-');
    final library = ThemeLibrary(() async => Directory('${root.path}/themes'));
    const paths = MethodChannel('plugins.flutter.io/path_provider');
    final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(paths, (call) async => root.path);
    final container = ProviderContainer(overrides: [
      themeLibraryProvider.overrideWithValue(library),
    ]);
    try {
      final paperTheme = ThemePack.parse({
        'schema': 1,
        'id': 'cobalt-codex',
        'name': 'Cobalt Codex',
        'title': {'zh': '钴蓝手稿', 'en': 'Cobalt Codex'},
        'description': '纸墨风阅读主题，带清晰的代码块与浅深双色。',
        'tags': ['纸墨', '钴蓝', '极简'],
        'author': 'Studio',
        'license': 'MIT',
        'source': 'https://example.com/cobalt',
        'surfaces': {'preset': 'paper'},
        'typography': {'readingFont': 'serif'},
      });
      await library.saveCustom(paperTheme);

      final sources = await container.read(workshopSourcesLoaderProvider)();
      final localSource = sources.values.singleWhere((s) => s.kind == 'theme');
      final localInput = localSource.initialInput();
      expect(localInput.id, 'cobalt-codex');
      expect(localInput.titleZh, '钴蓝手稿');
      expect(localInput.titleEn, 'Cobalt Codex');
      expect(localInput.description, '纸墨风阅读主题，带清晰的代码块与浅深双色。');
      expect(localInput.tags, ['纸墨', '钴蓝', '极简']);
      expect(localInput.category, 'minimal');
      expect(localSource.recommendedTags, containsAll(['纸墨', '衬线']));

      // Picked theme ZIP also prefills all fields and infers retro category for mono terminal theme.
      final retroZip = workshopZip(root, {
        'theme.json': utf8.encode(jsonEncode({
          'schema': 1,
          'id': 'crt-terminal',
          'name': 'CRT Terminal',
          'title': {'zh': '复古终端', 'en': 'CRT Terminal'},
          'description': '绿色荧光复古终端主题',
          'tags': ['终端', '复古'],
          'surfaces': {'preset': 'flat'},
          'typography': {'uiFont': 'mono'},
        })),
      });
      final zipSource = await container.read(workshopFileStagerProvider)(retroZip);
      final zipInput = zipSource.initialInput();
      expect(zipInput.titleZh, '复古终端');
      expect(zipInput.titleEn, 'CRT Terminal');
      expect(zipInput.description, '绿色荧光复古终端主题');
      expect(zipInput.tags, ['终端', '复古']);
      expect(zipInput.category, 'retro');
      expect(zipSource.recommendedTags, contains('等宽'));
    } finally {
      messenger.setMockMethodCallHandler(paths, null);
      container.dispose();
      await root.delete(recursive: true);
    }
  });
}
