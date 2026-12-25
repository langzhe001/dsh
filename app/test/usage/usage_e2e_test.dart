// Usage statistics are truly off in this build: counting must never send
// anything. A real HTTP server on loopback (no binding in this file: real
// sockets) proves nothing arrives; the raw HTTP helper still gives up on a
// server that never answers.

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/phone/phone_channel.dart';
import 'package:dsh_app/runtime/runtime_bridge.dart';
import 'package:dsh_app/runtime/runtime_state.dart';
import 'package:dsh_app/state/phone_state.dart' show phoneChannelProvider;
import 'package:dsh_app/usage/usage_ledger.dart';
import 'package:dsh_app/usage/usage_net.dart';
import 'package:dsh_app/usage/usage_stats.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../shell/golden_harness.dart' show FakeRuntime;

class _Received {
  _Received(this.method, this.path, this.headers, this.body);

  final String method;
  final String path;
  final HttpHeaders headers;
  final Map<String, Object?> body;
}

class _NoPhone extends PhoneChannel {
  @override
  Future<PhoneStatus> status() async => const PhoneStatus.notReady();
}

void main() {
  final wasActive = UsageBuild.active;
  late HttpServer server;
  late List<_Received> received;
  late List<int> replies;
  late DateTime now;
  void Function()? resume;

  setUp(() async {
    UsageBuild.active = true;
    received = [];
    replies = [];
    now = DateTime(2026, 10, 28, 9);
    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((request) async {
      final text = await utf8.decodeStream(request);
      received.add(
        _Received(request.method, request.uri.path, request.headers, jsonDecode(text) as Map<String, Object?>),
      );
      request.response
        ..statusCode = replies.isEmpty ? 204 : replies.removeAt(0)
        // A cookie the app must never send back.
        ..headers.add('set-cookie', 'tracker=1; Path=/');
      await request.response.close();
    });
  });

  tearDown(() async {
    UsageBuild.active = wasActive;
    await server.close(force: true);
  });

  Future<void> settle([int ms = 0]) async {
    // Real sockets: wait in real time until the server has answered.
    for (var i = 0; i < 40; i++) {
      await Future<void>.delayed(Duration(milliseconds: ms == 0 ? 5 : ms));
    }
  }

  Future<ProviderContainer> start(Map<String, Object> prefs) async {
    SharedPreferences.setMockInitialValues(prefs);
    final container = ProviderContainer(
      overrides: [
        usageClockProvider.overrideWithValue(() => now),
        usageDeviceProvider.overrideWithValue(
          () async => const UsageDevice(app: '0.9.9', build: 10301000, sdk: 34, abi: 'arm64-v8a', maker: 'vivo'),
        ),
        usageLanguageProvider.overrideWithValue(() => 'en'),
        usageResumesProvider.overrideWithValue((onResume) {
          resume = onResume;
          return () => resume = null;
        }),
        localRuntimeProvider.overrideWith(
          () => FakeRuntime(
            const LocalRuntimeState(
              loaded: true,
              status: RuntimeStatus(phase: RuntimePhase.running, currentExecutionMode: 'proot'),
            ),
          ),
        ),
        phoneChannelProvider.overrideWithValue(_NoPhone()),
      ],
    );
    addTearDown(container.dispose);
    container.read(usageStatsProvider);
    await settle();
    return container;
  }

  test('telemetry is truly off: counting sends nothing, ever', () async {
    final c = await start({UsageStatsController.noticedKey: true});
    final usage = c.read(usageStatsProvider.notifier);
    expect(c.read(usageStatsProvider).enabled, isFalse);
    expect(c.read(usageStatsProvider).collecting, isFalse);
    usage
      ..count(UsageCount.turns)
      ..count(UsageCount.phone)
      ..plugins(1);
    for (var d = 29; d <= 31; d++) {
      now = DateTime(2026, 10, d, 9);
      usage.count(UsageCount.share);
      resume?.call();
      await settle();
    }
    expect(received, isEmpty, reason: 'no usage report leaves the device');
  });

  test('a server that never answers is given up on in time, quietly', () async {
    final silent = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final sockets = <Socket>[];
    silent.listen(sockets.add);
    addTearDown(() async {
      for (final s in sockets) {
        s.destroy();
      }
      await silent.close();
    });
    final watch = Stopwatch()..start();
    await expectLater(
      const IoUsageHttp().post(
        Uri.parse('http://127.0.0.1:${silent.port}/api/usage/v1'),
        '{}',
        timeout: const Duration(milliseconds: 300),
      ),
      throwsA(isA<TimeoutException>()),
    );
    expect(watch.elapsed, lessThan(const Duration(seconds: 3)));
  });

  test('turned off, the server hears nothing', () async {
    final c = await start({UsageStatsController.noticedKey: true});
    final usage = c.read(usageStatsProvider.notifier);
    usage.count(UsageCount.turns);
    await settle();
    await usage.setEnabled(false);
    for (var d = 29; d <= 31; d++) {
      now = DateTime(2026, 10, d, 9);
      usage.count(UsageCount.turns);
      resume?.call();
      await settle();
    }
    expect(received, isEmpty);
  });
}
