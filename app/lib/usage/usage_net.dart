// Usage statistics reporting is permanently off in this build: there is no
// endpoint and nothing is ever sent. What remains is the API surface the
// rest of the app (and the update check) already references, plus the
// native device facts channel (MethodChannel `dsh/usage`,
// usage/UsagePlugin.kt), which the update check reads locally.

import 'package:flutter/services.dart';

import '../state/app_info.dart';
import 'usage_ledger.dart';

/// Whether this build counts and reports at all: never. The setter exists
/// only so existing assignments keep compiling; it changes nothing.
abstract final class UsageBuild {
  static bool get active => false;
  static set active(bool _) {}
}

/// One POST; a seam so tests never touch the network. The production
/// implementation below never sends.
abstract interface class UsageHttp {
  /// The response status; throws on a network failure or after [timeout].
  Future<int> post(Uri url, String json, {Duration timeout});
}

/// Never sends: reporting is off, so every call is answered locally as
/// "collects nothing" (404) without touching the network.
class IoUsageHttp implements UsageHttp {
  const IoUsageHttp();

  @override
  Future<int> post(Uri url, String json, {Duration timeout = const Duration(seconds: 10)}) async => 404;
}

/// The phone's facts. Without the native side (tests, other platforms) the
/// version from [AppInfo] and nothing else.
class UsageDeviceChannel {
  const UsageDeviceChannel([this.channel = const MethodChannel('dsh/usage')]);

  final MethodChannel channel;

  Future<UsageDevice> read() async {
    final fallback = AppInfo.version.split('+').first;
    try {
      final map = await channel.invokeMapMethod<String, Object?>('device') ?? const {};
      String text(String key) => map[key] is String ? map[key]! as String : '';
      int number(String key) => map[key] is num ? (map[key]! as num).toInt() : 0;
      final app = text('versionName');
      return UsageDevice(
        app: app.isEmpty ? fallback : app,
        build: number('versionCode'),
        sdk: number('sdk'),
        abi: text('abi'),
        maker: usageMaker(text('maker')),
        model: text('model').isEmpty ? '' : usageMaker(text('model')),
        rom: text('rom').isEmpty ? '' : usageMaker(text('rom')),
      );
    } on MissingPluginException {
      return UsageDevice(app: fallback);
    } on PlatformException {
      return UsageDevice(app: fallback);
    }
  }
}
