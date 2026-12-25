// Keeps the live activity (lib/notify/live_activity.dart) fed: the active
// host's running sessions, pushed to `dsh/notify` whenever they change.

import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../l10n/l10n.dart';
import '../notify/live_activity.dart';
import 'android_features.dart';
import 'appearance_state.dart';
import 'hosts_state.dart';
import 'locale_state.dart';
import 'notify_state.dart';
import 'sessions_state.dart';

export '../notify/live_activity.dart';

/// What the live activity shows now; null: nothing running.
final liveActivityProvider = Provider<LiveActivity?>((ref) {
  ref.watch(appLanguageProvider);
  final host = ref.watch(activeHostProvider);
  final sessions = ref.watch(sessionsProvider).value ?? const [];
  return liveActivityOf(
    host: host.encode(),
    runs: [
      for (final s in sessions)
        if (s.running && !s.isSubagent) (sessionId: s.sessionId, title: s.title, updatedAt: s.updatedAt),
    ],
  );
});

/// What `dsh/notify` is told: off with notifications or the switch, else the
/// activity. No pet picture any more, so no pack.
final livePushProvider = Provider<LivePush>((ref) {
  ref.watch(appLanguageProvider);
  final os = ref.watch(operatingSystemProvider);
  final enabled = ref.watch(notifyPrefsProvider.select((p) => p.enabled && p.live));
  final activity = enabled ? ref.watch(liveActivityProvider) : null;
  return LivePush(
    enabled: enabled,
    activity: activity,
    focusChip: activity?.focusChip,
    requestId: activity?.requestId,
    approveLabel: activity?.approveLabel,
    declineLabel: activity?.declineLabel,
    hasActiveRuns: enabled ? activity != null : false,
    canStop: os == 'android' ? false : null,
    accentArgb: os == 'android' ? ref.watch(accentProvider).seed.toARGB32() : null,
    badgeCount: activity?.badgeCount,
    locale: AppLocale.current.languageCode,
  );
});

/// What iOS draws besides the [LivePush]: the theme's accent (light, dark)
/// and locale. No pet still and no stop button (that was the pet's).
typedef IosLive = ({LivePush push, int tint, int tintDark, bool canStop, String locale});

final iosLiveProvider = Provider<IosLive>((ref) {
  ref.watch(appLanguageProvider);
  final push = ref.watch(livePushProvider);
  final accent = ref.watch(accentProvider);
  return (
    push: push,
    tint: accent.seed.toARGB32(),
    tintDark: accent.seedDark.toARGB32(),
    canStop: false,
    locale: AppLocale.current.languageCode,
  );
});

/// Watch it to keep the live activity fed. Equal pushes are not sent twice.
final liveActivityBridgeProvider = Provider<void>((ref) {
  final os = ref.read(operatingSystemProvider);
  if (os == 'ios') {
    ref.listen<IosLive>(iosLiveProvider, (previous, next) {
      if (previous == next) return;
      final push = next.push;
      final activity = push.activity;
      final l10n = appL10n;
      unawaited(
        ref.read(notifyChannelProvider).liveWith(push, {
          'tint': next.tint,
          'tintDark': next.tintDark,
          'canStop': next.canStop,
          'locale': next.locale,
          'hasActiveRuns': push.hasActiveRuns ?? activity?.hasActiveRuns ?? false,
          'requestId': ?activity?.requestId,
          'approveLabel': ?activity?.approveLabel,
          'declineLabel': ?activity?.declineLabel,
          'badgeCount': ?activity?.badgeCount,
          'labels': {'stop': l10n.liveStop, 'stale': l10n.liveStale},
          'artKey': null,
          'artPixel': false,
        }),
      );
    }, fireImmediately: true);
    return;
  }
  // Only OH owns an ordinary fallback here. Android keeps its original
  // native live-activity lifecycle and receives no extra disposal message.
  if (os == 'ohos') {
    final channel = ref.read(notifyChannelProvider);
    ref.onDispose(() => unawaited(channel.live(const LivePush(enabled: false))));
  }
  ref.listen<LivePush>(livePushProvider, (previous, next) {
    if (previous == next) return;
    unawaited(ref.read(notifyChannelProvider).live(next));
  }, fireImmediately: true);
});

/// What the phone offers; re-read with `ref.invalidate` when the app comes back.
final liveSystemStatusProvider = FutureProvider<LiveSystemStatus>(
  (ref) => ref.watch(notifyChannelProvider).liveStatus(fresh: true),
);
