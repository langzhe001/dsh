import 'dart:async';

import 'package:dsh_client/dsh_client.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../notify/chat_alerts.dart';
import '../notify/notify_channel.dart';
import '../notify/answer_native_request.dart';
import 'android_features.dart';
import 'bots_state.dart';
import 'chat_state.dart';
import 'connection_state.dart';
import 'hosts_state.dart';
import 'sessions_state.dart';

export '../notify/chat_alerts.dart';
export '../notify/notify_channel.dart';

final notifyChannelProvider = Provider<NotifyChannel>((ref) => NotifyChannel());

// ── Settings ─────────────────────────────────────────────────────────────────

/// 设置 → 通知: a master switch plus one per kind of event.
class NotifyPrefs {
  const NotifyPrefs({
    this.enabled = true,
    this.done = true,
    this.failed = true,
    this.approval = true,
    this.question = true,
    this.live = true,
    this.loaded = false,
  });

  final bool enabled;

  /// 一轮正常完成.
  final bool done;

  /// 一轮出错或被停下.
  final bool failed;

  /// 等你确认（审批）.
  final bool approval;

  /// 向你提问.
  final bool question;

  /// 实时活动: the status bar chip / island while DSH works (lib/notify/live_activity.dart).
  final bool live;
  final bool loaded;

  bool allows(AlertKind kind) =>
      enabled &&
      switch (kind) {
        AlertKind.done => done,
        AlertKind.failed || AlertKind.stopped => failed,
        AlertKind.approval => approval,
        AlertKind.question => question,
      };

  NotifyPrefs copyWith({
    bool? enabled,
    bool? done,
    bool? failed,
    bool? approval,
    bool? question,
    bool? live,
    bool? loaded,
  }) => NotifyPrefs(
    enabled: enabled ?? this.enabled,
    done: done ?? this.done,
    failed: failed ?? this.failed,
    approval: approval ?? this.approval,
    question: question ?? this.question,
    live: live ?? this.live,
    loaded: loaded ?? this.loaded,
  );
}

class NotifyPrefsController extends Notifier<NotifyPrefs> {
  static const _keys = (
    enabled: 'notify_enabled',
    done: 'notify_done',
    failed: 'notify_failed',
    approval: 'notify_approval',
    question: 'notify_question',
    live: 'notify_live',
  );

  late Future<void> _loaded;

  @override
  NotifyPrefs build() {
    _loaded = _load();
    return const NotifyPrefs();
  }

  Future<void> _load() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      state = NotifyPrefs(
        enabled: prefs.getBool(_keys.enabled) ?? true,
        done: prefs.getBool(_keys.done) ?? true,
        failed: prefs.getBool(_keys.failed) ?? true,
        approval: prefs.getBool(_keys.approval) ?? true,
        question: prefs.getBool(_keys.question) ?? true,
        live: prefs.getBool(_keys.live) ?? true,
        loaded: true,
      );
    } catch (_) {
      // No preferences backend (tests): defaults, all on.
      state = state.copyWith(loaded: true);
    }
  }

  /// Applies after the stored values are in, so a load finishing late can't
  /// undo a switch flipped right after launch.
  Future<void> _save(String key, bool value, NotifyPrefs Function(NotifyPrefs) apply) async {
    await _loaded;
    state = apply(state);
    try {
      await (await SharedPreferences.getInstance()).setBool(key, value);
    } catch (_) {
      // Kept for this run only.
    }
  }

  Future<void> setEnabled(bool v) => _save(_keys.enabled, v, (s) => s.copyWith(enabled: v));
  Future<void> setDone(bool v) => _save(_keys.done, v, (s) => s.copyWith(done: v));
  Future<void> setFailed(bool v) => _save(_keys.failed, v, (s) => s.copyWith(failed: v));
  Future<void> setApproval(bool v) => _save(_keys.approval, v, (s) => s.copyWith(approval: v));
  Future<void> setQuestion(bool v) => _save(_keys.question, v, (s) => s.copyWith(question: v));
  Future<void> setLive(bool v) => _save(_keys.live, v, (s) => s.copyWith(live: v));
}

final notifyPrefsProvider = NotifierProvider<NotifyPrefsController, NotifyPrefs>(NotifyPrefsController.new);

/// What the system allows; re-read with `ref.invalidate` (the settings page
/// does on resume, after the person may have changed it).
final notifySystemStatusProvider = FutureProvider<NotifySystemStatus>(
  (ref) => ref.watch(notifyChannelProvider).status(),
);

// ── Where the person is looking ──────────────────────────────────────────────

/// A simple settable flag (set by [ChatAlertHost] in the UI).
class FlagController extends Notifier<bool> {
  FlagController(this._initial);

  final bool _initial;

  @override
  bool build() => _initial;

  void set(bool value) {
    if (value != state) state = value;
  }
}

/// The app is on screen (resumed or briefly inactive, e.g. the notification
/// shade is down). Set from the app lifecycle by the alert host.
final appForegroundProvider = NotifierProvider<FlagController, bool>(() => FlagController(true));

/// The app is in `AppLifecycleState.inactive` (e.g. power button / screen lock
/// transition or system sheet). Terminal alerts on the viewed chat are buffered
/// briefly so they aren't dropped if `paused`/`hidden` follows immediately.
final appInactiveProvider = NotifierProvider<FlagController, bool>(() => FlagController(false));

/// The chat is the current route (no settings page or sheet pushed over it).
final chatOnScreenProvider = NotifierProvider<FlagController, bool>(() => FlagController(true));

/// Something asked for the person's attention unbidden in this launch (the
/// usage statistics toast, an update offer, the background running line):
/// the star prompt waits for another launch.
final launchNoticeShownProvider = NotifierProvider<FlagController, bool>(() => FlagController(false));

/// A conversation on a host.
typedef ChatTarget = ({HostRef host, String sessionId});

/// The conversation a voice call is having, while the call is up.
final callChatProvider = NotifierProvider<CallChat, ChatTarget?>(CallChat.new);

class CallChat extends Notifier<ChatTarget?> {
  @override
  ChatTarget? build() => null;

  void set(ChatTarget? target) => state = target;
}

/// The conversation the person is looking at right now, or null. On a call,
/// the call's: they hear it and speak to it, though the chat is under the call.
final viewedChatProvider = Provider<ChatTarget?>((ref) {
  if (!ref.watch(appForegroundProvider)) return null;
  if (ref.watch(callChatProvider) case final call?) return call;
  if (!ref.watch(chatOnScreenProvider)) return null;
  final session = ref.watch(currentSessionProvider);
  if (session == null) return null;
  return (host: ref.watch(activeHostProvider), sessionId: session);
});

// ── Delivery ─────────────────────────────────────────────────────────────────

/// Where a connected host's alerts come from (tests swap in a fake).
final alertSourceFactoryProvider = Provider<AlertSource Function(HostConnection connection)>(
  (ref) =>
      (connection) => DshAlertSource(connection.client),
);

/// How long a request waits before alerting, and how long after a reconnect
/// the Host gets to redeliver what is still pending.
final alertTimingProvider = Provider<({Duration announce, Duration reconcile})>(
  (ref) => (announce: const Duration(milliseconds: 800), reconcile: const Duration(seconds: 3)),
);

enum AlertDelivery { none, banner, system }

/// System notification in the background, a banner in the foreground, and
/// nothing for the conversation already on screen.
AlertDelivery deliveryFor(
  ChatAlert alert, {
  required NotifyPrefs prefs,
  required bool foreground,
  ChatTarget? viewed,
}) {
  if (!prefs.allows(alert.kind)) return AlertDelivery.none;
  // A user-initiated Stop already happened in front of the person; keep
  // unexpected/hook/parent stops and all errors alerting.
  if (alert.kind == AlertKind.stopped && alert.cancelCause == 'user') return AlertDelivery.none;
  // A lifecycle listener may still see the last foreground viewed target.
  if (!foreground) return AlertDelivery.system;
  if (isViewedChat(viewed, alert.host, alert.sessionId)) return AlertDelivery.none;
  return AlertDelivery.banner;
}

/// Whether [host]'s [sessionId] is the conversation being looked at ([viewedChatProvider]). Its
/// alerts aren't delivered; the chat page feels them itself (lib/ui/chat/chat_screen.dart).
bool isViewedChat(ChatTarget? viewed, HostRef host, String sessionId) =>
    viewed != null && viewed.host == host && viewed.sessionId == sessionId;

NotifyPost postFor(ChatAlert alert, {bool reAlert = true}) => NotifyPost(
  group: notifyGroup(alert.host, alert.sessionId),
  key: alert.key,
  attention: alert.kind.attention,
  title: alert.title,
  text: alert.text,
  publicText: alert.kind.publicText,
  sessionId: alert.sessionId,
  host: alert.host,
  kind: alert.kind.name,
  eventId: alert.eventId,
  canApprove: alert.canApprove,
  fullText: alert.fullText,
  requestToken: alert.requestToken,
  reAlert: reAlert,
);

/// Watches the on-device engine and the active remote host for alerts, posts
/// system notifications or raises the in-app banner (the state: the banner on
/// screen, or null), and clears what the person has seen.
///
/// Remote hosts are best effort: alerts come only while the app process lives
/// and the link is up.
class ChatAlertsController extends Notifier<ChatAlert?> {
  static const _maxBannerQueue = 3;
  static const _inactiveBufferTtl = Duration(seconds: 3);
  static const _iosPromptPrefKey = 'ios_notify_first_turn_prompted';

  final Map<HostRef, (HostConnection, HostAlertTracker)> _trackers = {};
  final List<ChatAlert> _bannerQueue = [];
  final List<({ChatAlert alert, DateTime at})> _inactiveTerminal = [];
  Object _lifetime = Object();
  bool _iosPromptChecked = false;

  /// False while [build] runs (listeners fire immediately, before there is a
  /// state to read or replace).
  bool _built = false;
  StreamSubscription<NotifyAction>? _actions;

  NotifyChannel get _channel => ref.read(notifyChannelProvider);

  ChatAlert? get _banner => _built ? state : null;

  set _banner(ChatAlert? value) {
    if (_built) state = value;
  }

  @override
  ChatAlert? build() {
    _built = false;
    _lifetime = Object();
    final channel = _channel;
    unawaited(() async {
      if (!(await channel.status()).native || !ref.mounted) return;
      _actions = channel.actions.listen((action) async {
        await channel.completeAction(action, await respondAction(action));
      });
    }());
    ref.onDispose(() {
      _lifetime = Object();
      _bannerQueue.clear();
      _inactiveTerminal.clear();
      unawaited(_actions?.cancel());
      for (final (_, tracker) in _trackers.values) {
        unawaited(tracker.dispose());
      }
      _trackers.clear();
    });
    ref.listen(localConnectionProvider, (_, next) {
      _attach(HostRef.local, next.value);
    }, fireImmediately: true);
    ref.listen(activeConnectionProvider, (_, next) {
      final conn = next.value;
      final host = conn == null ? null : _remoteRef(conn);
      for (final other in [..._trackers.keys]) {
        if (!other.isLocal && other != host) _attach(other, null);
      }
      if (host != null) _attach(host, conn);
    }, fireImmediately: true);
    ref.listen(viewedChatProvider, (_, viewed) {
      if (viewed != null) _seen(viewed);
    }, fireImmediately: true);
    ref.listen(notifyPrefsProvider.select((p) => p.enabled), (was, enabled) {
      // Switched off: what is already in the shade goes too.
      if (was == true && !enabled) {
        _banner = null;
        _bannerQueue.clear();
        _inactiveTerminal.clear();
        unawaited(_channel.cancelAll());
      }
    });
    ref.listen(appInactiveProvider, (_, inactive) {
      // Returned to active resumed screen: buffered terminal alerts were seen.
      if (!inactive && ref.read(appForegroundProvider)) _inactiveTerminal.clear();
    });
    ref.listen(appForegroundProvider, (_, foreground) {
      // Attention banners are recovered from pending requests below, exactly
      // once. Only terminal banners (active + queued) and terminal alerts that
      // arrived during `inactive` (screen-lock / swipe-home transition) need a
      // separate migration to the shade.
      if (!foreground) {
        final terminal = <ChatAlert>[];
        final banner = _banner;
        if (banner != null) {
          _banner = null;
          if (!banner.kind.attention) terminal.add(banner);
        }
        for (final queued in _bannerQueue) {
          if (!queued.kind.attention) terminal.add(queued);
        }
        _bannerQueue.clear();
        final now = DateTime.now();
        for (final buffered in _inactiveTerminal) {
          if (now.difference(buffered.at) <= _inactiveBufferTtl) terminal.add(buffered.alert);
        }
        _inactiveTerminal.clear();
        final seenKeys = <(HostRef, String, String)>{};
        for (final alert in terminal) {
          if (seenKeys.add((alert.host, alert.sessionId, alert.key))) {
            unawaited(_channel.show(postFor(alert)));
          }
        }
      }
      if (!foreground) {
        // A request may have been quiet because its conversation was visible.
        final pending = [for (final (_, tracker) in _trackers.values) ...tracker.pendingAlerts];
        for (final alert in pending) {
          _deliver(alert);
        }
      }
    });
    _built = true;
    return null;
  }

  /// Answers the approval behind a tapped notification button on its host.
  Future<NotifyActionResult> respondAction(NotifyAction action) async {
    if (ref.read(operatingSystemProvider) == 'ohos') return _respondOhosAction(action);
    final attached = _trackers[action.host];
    if (attached == null || !attached.$2.source.connected) return NotifyActionResult.failed;
    final request = attached.$2.approvalFor(action.eventId);
    if (request == null) return NotifyActionResult.gone;
    try {
      await attached.$1.client.respondApproval(request, action.decision);
      return NotifyActionResult.handled;
    } catch (_) {
      return NotifyActionResult.failed;
    }
  }

  Future<NotifyActionResult> _respondOhosAction(NotifyAction action) async {
    final attached = _trackers[action.host];
    if (attached == null || !attached.$2.source.connected) return NotifyActionResult.failed;
    final sessionId = action.sessionId;
    final token = action.requestToken;
    if (sessionId == null ||
        token == null ||
        action.actionId == null ||
        action.group != notifyGroup(action.host, sessionId) ||
        action.key != action.eventId) {
      return NotifyActionResult.gone;
    }
    final scope = ref;
    final lifetime = _lifetime;
    final generation = attached.$1.client.mux.generation;
    bool current() =>
        scope.mounted &&
        identical(_lifetime, lifetime) &&
        identical(_trackers[action.host]?.$1.client, attached.$1.client) &&
        identical(_trackers[action.host]?.$2, attached.$2) &&
        attached.$2.requestMatches(action.eventId, sessionId, token);
    if (!current()) return NotifyActionResult.gone;
    if (generation == null) return NotifyActionResult.failed;
    // Notification previews deliberately allow more than the floating pet can show.
    // The displayed session is the root; the original request can belong to a subagent.
    final request = attached.$2.approvalFor(action.eventId);
    if (request == null) return NotifyActionResult.gone;
    try {
      final sent =
          (action.decision == ApprovalDecision.allowOnce || action.decision == ApprovalDecision.reject) &&
          await answerNativeRequest(
            client: attached.$1.client,
            generation: generation,
            eventId: request.eventId,
            outcome: {'kind': 'result', 'value': action.decision.wire},
            current: current,
          );
      return sent ? NotifyActionResult.handled : NotifyActionResult.gone;
    } catch (_) {
      return NotifyActionResult.failed;
    }
  }

  /// The host a remote connection belongs to; null for 本机.
  HostRef? _remoteRef(HostConnection connection) {
    final id = connection.hostId;
    if (connection.isLocal || id == null) return null;
    final active = ref.read(activeHostProvider);
    return switch (connection.kind) {
      HostKind.local => null,
      HostKind.ssh => HostRef.ssh(id),
      HostKind.relay => HostRef.relay(id, name: active.id == id ? active.name : null),
      HostKind.computer => HostRef.computer(id),
    };
  }

  void _attach(HostRef host, HostConnection? connection) {
    final current = _trackers[host];
    if (current != null && identical(current.$1, connection)) return;
    if (current != null &&
        connection != null &&
        identical(current.$1.client, connection.client) &&
        current.$2.updateConnection(previous: current.$1, next: connection)) {
      // A name/cwd refresh wraps the same live client. Keep its pending scopes,
      // alert history; future metadata uses the new wrapper.
      _trackers[host] = (connection, current.$2);
      return;
    }
    if (current != null) {
      _trackers.remove(host);
      unawaited(current.$2.dispose());
    }
    if (connection == null) return;
    final timing = ref.read(alertTimingProvider);
    final scope = ref, lifetime = _lifetime;
    late final HostAlertTracker tracker;
    bool attached() =>
        scope.mounted &&
        identical(_lifetime, lifetime) &&
        identical(_trackers[host]?.$1.client, connection.client) &&
        identical(_trackers[host]?.$2, tracker);
    tracker = HostAlertTracker(
      host: host,
      source: ref.read(alertSourceFactoryProvider)(connection),
      onAlert: (alert) {
        if (attached()) _onAlert(alert);
      },
      onWithdraw: (host, session, key) {
        if (attached()) _onWithdraw(host, session, key);
      },
      onSessionGone: (host, session) {
        if (attached()) _onSessionGone(host, session);
      },
      onReannounce: (alert) {
        if (attached()) _onReannounce(alert);
      },
      onRequestEpochChanged: (host) {},
      connection: connection,
      onRunningEdge: (_) {
        if (attached()) _maybePromptIosNotificationPermission();
      },
      skipApproval: (sessionId) =>
          attached() && scope.exists(chatProvider(sessionId)) && scope.read(chatProvider(sessionId)).autoApprove,
      announceDelay: timing.announce,
      reconcileDelay: timing.reconcile,
    );
    _trackers[host] = (connection, tracker);
    tracker.start();
  }

  void _onReannounce(ChatAlert alert) {
    if (ref.read(operatingSystemProvider) != 'ohos') return;
    if (ref.read(dsBotSessionFilterProvider)(alert.host, alert.sessionId)) return;
    // HostReady invalidates old action tokens even when the same event is redelivered.
    // Refresh only a system notification; do not replay banners or pet activity.
    if (deliveryFor(
          alert,
          prefs: ref.read(notifyPrefsProvider),
          foreground: ref.read(appForegroundProvider),
          viewed: ref.read(viewedChatProvider),
        ) ==
        AlertDelivery.system) {
      unawaited(_channel.show(postFor(alert, reAlert: false)));
    }
  }

  /// Notes a prompt submission so a fast-fail turn whose `running=true` edge
  /// was missed still probes `lastTurn` when it settles idle.
  void markPromptActivity(HostRef host, String sessionId) {
    _trackers[host]?.$2.markPromptActivity(sessionId);
  }

  /// Surfaces a client-side / pre-turn `send()` failure when the person already
  /// switched away or locked the screen before the RPC returned.
  void reportSendFailure({
    required HostRef host,
    required String sessionId,
    String? title,
    required String text,
    String? detail,
  }) {
    final trimmedDetail = snippet(detail, max: 240);
    final fullText = trimmedDetail != null && !text.contains(trimmedDetail) ? '$text\n$trimmedDetail' : text;
    _deliver(
      ChatAlert(
        host: host,
        sessionId: sessionId,
        kind: AlertKind.failed,
        key: turnKey,
        title: alertTitle(title),
        text: text,
        fullText: fullText,
      ),
    );
  }

  void _maybePromptIosNotificationPermission() {
    if (_iosPromptChecked || ref.read(operatingSystemProvider) != 'ios' || !ref.read(notifyPrefsProvider).enabled) {
      return;
    }
    _iosPromptChecked = true;
    unawaited(() async {
      try {
        final prefs = await SharedPreferences.getInstance();
        if (prefs.getBool(_iosPromptPrefKey) == true) return;
        final system = await _channel.status();
        if (!ref.mounted || !system.native || system.enabled) return;
        await prefs.setBool(_iosPromptPrefKey, true);
        await _channel.requestPermission();
        if (ref.mounted) ref.invalidate(notifySystemStatusProvider);
      } catch (_) {}
    }());
  }

  void _onAlert(ChatAlert alert) {
    if (!_trackers.containsKey(alert.host)) return;
    _deliver(alert);
  }

  void _deliver(ChatAlert alert) {
    // DS Bot's own conversations: it sends its own notifications.
    if (ref.read(dsBotSessionFilterProvider)(alert.host, alert.sessionId)) return;
    final prefs = ref.read(notifyPrefsProvider);
    final foreground = ref.read(appForegroundProvider);
    final delivery = deliveryFor(
      alert,
      prefs: prefs,
      foreground: foreground,
      viewed: ref.read(viewedChatProvider),
    );
    switch (delivery) {
      case AlertDelivery.none:
        if (foreground &&
            ref.read(appInactiveProvider) &&
            !alert.kind.attention &&
            prefs.allows(alert.kind) &&
            !(alert.kind == AlertKind.stopped && alert.cancelCause == 'user') &&
            isViewedChat(ref.read(viewedChatProvider), alert.host, alert.sessionId)) {
          _inactiveTerminal.removeWhere((e) => e.alert.host == alert.host && e.alert.sessionId == alert.sessionId);
          _inactiveTerminal.add((alert: alert, at: DateTime.now()));
          if (_inactiveTerminal.length > 4) _inactiveTerminal.removeAt(0);
        }
        return;
      case AlertDelivery.banner:
        _showBanner(alert);
        alert.kind.feel();
      case AlertDelivery.system:
        unawaited(_channel.show(postFor(alert)));
    }
  }

  static int _bannerPriority(AlertKind kind) => switch (kind) {
    AlertKind.approval || AlertKind.question => 2,
    AlertKind.failed => 1,
    AlertKind.done || AlertKind.stopped => 0,
  };

  void _enqueueBanner(ChatAlert alert, {bool front = false}) {
    _bannerQueue.removeWhere((a) => a.host == alert.host && a.sessionId == alert.sessionId && a.key == alert.key);
    if (_bannerQueue.length >= _maxBannerQueue) {
      final lowIndex = _bannerQueue.indexWhere((a) => _bannerPriority(a.kind) == 0);
      _bannerQueue.removeAt(lowIndex >= 0 ? lowIndex : 0);
    }
    if (front) {
      _bannerQueue.insert(0, alert);
    } else {
      _bannerQueue.add(alert);
    }
  }

  void _showBanner(ChatAlert next) {
    final current = _banner;
    if (current == null) {
      _banner = next;
      return;
    }
    if (current.host == next.host && current.sessionId == next.sessionId && current.key == next.key) {
      _banner = next;
      return;
    }
    if (current.kind == next.kind && next.kind.attention) {
      _banner = next;
      return;
    }
    if (_bannerPriority(next.kind) > _bannerPriority(current.kind)) {
      _enqueueBanner(current, front: true);
      _banner = next;
      return;
    }
    _enqueueBanner(next);
  }

  void _advanceBanner() {
    _banner = _bannerQueue.isEmpty ? null : _bannerQueue.removeAt(0);
  }

  void _onWithdraw(HostRef host, String sessionId, String key) {
    unawaited(_channel.cancel(notifyGroup(host, sessionId), key));
    _bannerQueue.removeWhere((a) => a.host == host && a.sessionId == sessionId && a.key == key);
    _inactiveTerminal.removeWhere((e) => e.alert.host == host && e.alert.sessionId == sessionId && e.alert.key == key);
    final banner = _banner;
    if (banner != null && banner.host == host && banner.sessionId == sessionId && banner.key == key) _advanceBanner();
  }

  void _onSessionGone(HostRef host, String sessionId) {
    _clearSessionNotifications(host, sessionId);
  }

  void _clearSessionNotifications(HostRef host, String sessionId) {
    unawaited(_channel.cancelGroup(notifyGroup(host, sessionId)));
    _bannerQueue.removeWhere((a) => a.host == host && a.sessionId == sessionId);
    _inactiveTerminal.removeWhere((e) => e.alert.host == host && e.alert.sessionId == sessionId);
    final banner = _banner;
    if (banner != null && banner.host == host && banner.sessionId == sessionId) _advanceBanner();
  }

  /// The person is looking at [chat]: its notifications and banner are moot.
  void _seen(ChatTarget chat) => _clearSessionNotifications(chat.host, chat.sessionId);

  /// Hides [alert]'s banner (timeout or swipe); shows the next queued banner if any.
  void dismissBanner(ChatAlert alert) {
    if (identical(_banner, alert)) {
      _advanceBanner();
    } else {
      _bannerQueue.removeWhere((queued) => identical(queued, alert));
    }
  }

  /// Opens [sessionId] on [host] (a tapped notification or banner).
  void open(HostRef host, String sessionId) {
    // Always select: it also stops a still-pending restore of the last host
    // from switching away again on a cold start.
    ref.read(activeHostProvider.notifier).select(host);
    ref.read(currentSessionProvider.notifier).select(sessionId);
  }
}

final chatAlertsProvider = NotifierProvider<ChatAlertsController, ChatAlert?>(ChatAlertsController.new);
