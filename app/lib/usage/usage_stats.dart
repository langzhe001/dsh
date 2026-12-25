// Anonymous usage statistics are permanently off in this build: nothing is
// counted, kept or sent, and there is no switch that turns it back on. The
// controller keeps its old API so the many call sites compile unchanged;
// every recording entry point is a no-op, [UsageStatsState.enabled] and
// [UsageStatsState.collecting] are always false, and any ledger an older
// build left in preferences is dropped on first load.

import 'dart:async';

import 'package:flutter/widgets.dart' show AppLifecycleListener, VoidCallback;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../l10n/l10n.dart';
import '../phone/phone_channel.dart';
import 'usage_ledger.dart';
import 'usage_net.dart';
import 'usage_v4_ledger.dart';

export 'usage_ledger.dart' show UsageCount;
export 'usage_v4_ledger.dart' show UsageTokenSource, UsageOperation, UsageOutcome;

class UsageStatsState {
  // [enabled] is accepted for source compatibility and always stored as
  // false: reporting cannot be turned on.
  const UsageStatsState({this.loaded = false, bool enabled = false, this.noticed = false, this.v4Noticed = false})
    : enabled = false;

  final bool loaded;

  /// The switch. Always off.
  final bool enabled;

  /// The person has seen the switch and what it says.
  final bool noticed;

  /// The person has seen the Android v4 notice (the upgrade toast).
  final bool v4Noticed;

  /// The full statistics: never collecting.
  bool get collecting => false;

  UsageStatsState copyWith({bool? loaded, bool? enabled, bool? noticed, bool? v4Noticed}) => UsageStatsState(
    loaded: loaded ?? this.loaded,
    noticed: noticed ?? this.noticed,
    v4Noticed: v4Noticed ?? this.v4Noticed,
  );
}

// Seams kept for source compatibility; nothing reads them any more.
final usageClockProvider = Provider<DateTime Function()>((ref) => DateTime.now);
final usageHttpProvider = Provider<UsageHttp>((ref) => const IoUsageHttp());
final usageDeviceProvider = Provider<Future<UsageDevice> Function()>((ref) => const UsageDeviceChannel().read);
final usageLanguageProvider = Provider<String Function()>(
  (ref) =>
      () => AppLocale.current.languageCode,
);

/// Calls back each time the app comes to the front; returns how to stop.
final usageResumesProvider = Provider<VoidCallback Function(VoidCallback onResume)>(
  (ref) =>
      (onResume) => AppLifecycleListener(onResume: onResume).dispose,
);

/// A phone control task began between [before] and [now]: a new number, or
/// active again.
bool phoneTaskStarted(PhoneTaskStatus before, PhoneTaskStatus now) =>
    now.active && (!before.active || (now.id != null && now.id != before.id));

class UsageStatsController extends Notifier<UsageStatsState> {
  static const enabledKey = 'usage_stats_enabled';
  static const noticedKey = 'usage_stats_noticed';
  static const daysKey = 'usage_stats_days';
  static const iidKey = 'usage_stats_iid';
  static const iidSinceKey = 'usage_stats_iid_since';
  static const failedAtKey = 'usage_stats_failed_at';
  static const closedDayKey = 'usage_stats_closed_day';
  static const v4NoticeKey = 'usage_stats_v4_noticed';
  static const v4LedgerKey = 'usage_stats_v4_ledger';
  static const v4FailedKey = 'usage_stats_v4_failed_at';
  static const v4ClosedKey = 'usage_stats_v4_closed_day';

  static const retryGap = Duration(minutes: 10);
  static const timeout = Duration(seconds: 10);
  static const saveDebounce = Duration(seconds: 2);

  /// Android's daily activity: never observed.
  bool get observesDaily => false;

  /// Model usage and operation results: never observed.
  bool get observesChatLogUsage => false;

  @override
  UsageStatsState build() {
    unawaited(_purge());
    return const UsageStatsState(loaded: true, noticed: true, v4Noticed: true);
  }

  /// Drops whatever an older build kept for reporting and records the
  /// opt-out, so nothing pending can ever go out and any other reader of
  /// [enabledKey] sees off.
  Future<void> _purge() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      await prefs.setBool(enabledKey, false);
      for (final key in [
        daysKey,
        iidKey,
        iidSinceKey,
        failedAtKey,
        closedDayKey,
        v4LedgerKey,
        v4FailedKey,
        v4ClosedKey,
      ]) {
        await prefs.remove(key);
      }
    } catch (_) {
      // No preferences backend: nothing kept, so nothing to drop.
    }
  }

  /// One more event today. Not counted.
  void count(UsageCount _) {}

  /// A model reply reported its tokens. Not counted.
  void tokens(int _, int _) {}

  void chatLogUsage(Map<String, Object?>? rawUsage, {bool partial = false, required bool local}) {}

  void tokenUsage(UsageTokenSource source, Map<String, Object?>? rawUsage, {bool partial = false}) {}

  /// Nothing is timed: callers already treat a null settle as "not
  /// observing".
  void Function(UsageOutcome, {UsageOperation? actual})? beginOperation(UsageOperation _) => null;

  /// The host's plugin list was read. Not counted.
  void plugins(int _) {}

  /// Nothing to be told about any more.
  Future<void> markNoticed() async {}

  /// There is no switch: the argument is ignored and statistics stay off.
  Future<void> setEnabled(bool _) async {}

  /// The app came to the front. Nothing is recorded or sent.
  Future<void> foreground() async {}

  /// Nothing is ever sent.
  Future<void> send() async {}
}

final usageStatsProvider = NotifierProvider<UsageStatsController, UsageStatsState>(UsageStatsController.new);
