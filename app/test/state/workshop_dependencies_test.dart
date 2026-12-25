import 'dart:async';
import 'dart:io';

import 'package:dsh_app/state/workshop_dependencies.dart';
import 'package:dsh_app/update/update_http.dart';
import 'package:dsh_app/workshop/workshop_http.dart';
import 'package:dsh_app/workshop/workshop_models.dart';
import 'package:dsh_app/workshop/workshop_receipt.dart';
import 'package:dsh_app/workshop/workshop_repository.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

final _worker = Uri.parse('https://workshop.example');
Matcher _error(String code) => throwsA(isA<WorkshopException>().having((error) => error.code, 'code', code));
Future<void> _settled<T>(Future<T> pending) => pending.then<void>((_) {}, onError: (Object error, StackTrace stack) {});
Future<void> _signal<T>(Completer<void> signal, Future<T> pending) => Future.any([
  signal.future,
  pending.then<void>((_) {
    if (!signal.isCompleted) fail('Dependency operation ended before the expected signal');
  }),
]);

class _Http extends WorkshopHttp {
  int closes = 0;
  @override
  void close() { closes++; }
  @override
  Future<UpdateHttpResponse> request(String method, Uri url, {Map<String, String> headers = const {},
    List<int>? body, Duration timeout = const Duration(seconds: 30)}) async => throw StateError('Unexpected HTTP');
}

class _Packages implements WorkshopPackages {
  @override
  Future<List<WorkshopLocalEntry>> installed() async => [];
  @override
  Future<int> copyOverhead(String kind) async => 0;
  @override
  Future<WorkshopInstalled> install(File archive, WorkshopReceipt receipt, {required bool replaceExisting}) async =>
    throw StateError('Dependency tests do not install');
  @override
  Future<void> remove(WorkshopInstalled installed) async => throw StateError('Dependency tests do not remove');
}

final _retryProvider = Provider<void Function(bool)>((ref) =>
  (includeLocal) => retryWorkshopDependencies(ref, includeLocal: includeLocal));

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('an absent deployment does not load a directory or create HTTP', () async {
    var directories = 0, clients = 0;
    final container = ProviderContainer(overrides: [
      workshopOriginProvider.overrideWithValue(null),
      workshopDirectoryProvider.overrideWithValue(() async { directories++; return Directory('unused-workshop'); }),
      workshopHttpFactoryProvider.overrideWithValue((origin) { clients++; return _Http(); }),
    ]);
    try {
      await expectLater(container.read(workshopClientProvider.future), _error('workshop_unconfigured'));
      expect(directories, 0);
      expect(clients, 0);
    } finally { container.dispose(); }
  });

  test('a directory arriving after disposal cannot create an HTTP client', () async {
    final entered = Completer<void>(), directory = Completer<Directory>();
    var clients = 0, disposed = false;
    final container = ProviderContainer(overrides: [
      workshopOriginProvider.overrideWithValue(_worker),
      workshopDirectoryProvider.overrideWithValue(() { entered.complete(); return directory.future; }),
      workshopHttpFactoryProvider.overrideWithValue((origin) { clients++; return _Http(); }),
    ]);
    final pending = container.read(workshopClientProvider.future);
    final settled = _settled(pending);
    try {
      await _signal(entered, pending);
      container.dispose();
      disposed = true;
      directory.complete(Directory('unused-late-workshop'));
      await expectLater(pending, _error('workshop_cancelled'));
      expect(clients, 0);
    } finally {
      if (!directory.isCompleted) directory.complete(Directory('unused-late-workshop'));
      if (!disposed) container.dispose();
      await settled;
    }
  });

  test('retry replaces a failed repository while keeping healthy dependencies open', () async {
    final http = _Http(), packages = _Packages();
    var directories = 0, clients = 0, packageLoads = 0;
    final container = ProviderContainer(overrides: [
      workshopOriginProvider.overrideWithValue(_worker),
      workshopDirectoryProvider.overrideWithValue(() async {
        directories++;
        if (directories == 2) throw const WorkshopException('workshop_storage');
        return Directory('unused-workshop');
      }),
      workshopHttpFactoryProvider.overrideWithValue((origin) { clients++; return http; }),
      workshopPackagesProvider.overrideWith((ref) async { packageLoads++; return packages; }),
      workshopAppVersionProvider.overrideWithValue('2.0.0'),
    ]);
    try {
      final client = await container.read(workshopClientProvider.future);
      await expectLater(container.read(workshopRepositoryProvider.future), _error('workshop_storage'));
      expect(directories, 2);
      container.read(_retryProvider)(true);
      final repository = await container.read(workshopRepositoryProvider.future);
      expect(repository.client, same(client));
      expect(repository.packages, same(packages));
      expect(clients, 1);
      expect(packageLoads, 1);
      expect(directories, 3);
      expect(http.closes, 0);
      container.read(_retryProvider)(true);
      expect(await container.read(workshopRepositoryProvider.future), same(repository));
      expect(directories, 3);
      expect(http.closes, 0);
    } finally { container.dispose(); }
    expect(http.closes, 1);
  });

  test('local retry is explicit and does not recreate a healthy client', () async {
    final http = _Http(), packages = _Packages();
    var packageLoads = 0, clients = 0;
    final container = ProviderContainer(overrides: [
      workshopOriginProvider.overrideWithValue(_worker),
      workshopDirectoryProvider.overrideWithValue(() async => Directory('unused-workshop')),
      workshopHttpFactoryProvider.overrideWithValue((origin) { clients++; return http; }),
      workshopPackagesProvider.overrideWith((ref) async {
        packageLoads++;
        if (packageLoads == 1) throw const WorkshopException('workshop_storage');
        return packages;
      }),
    ]);
    try {
      final client = await container.read(workshopClientProvider.future);
      await expectLater(container.read(workshopPackagesProvider.future), _error('workshop_storage'));
      container.read(_retryProvider)(false);
      await expectLater(container.read(workshopPackagesProvider.future), _error('workshop_storage'));
      expect(packageLoads, 1);
      container.read(_retryProvider)(true);
      expect(await container.read(workshopPackagesProvider.future), same(packages));
      expect(packageLoads, 2);
      expect(await container.read(workshopClientProvider.future), same(client));
      expect(clients, 1);
      expect(http.closes, 0);
    } finally { container.dispose(); }
  });

}
