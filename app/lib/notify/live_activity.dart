// The live activity (native: android/.../notify/LiveActivity.kt): one ongoing
// notification Android 16 promotes to a Live Update — the status bar chip, the
// top of the shade, the lock screen — and HyperOS, ColorOS and MagicOS draw in
// their islands.
//
// Stage B: the pet that fed this is gone, so it now says only that work is
// running on the active host, from the session list itself. Waiting / done /
// failed moments were the pet's and are not shown here; ordinary alerts still
// cover them (notify_state.dart).

import 'package:flutter/foundation.dart';

import '../l10n/l10n.dart';
import 'chat_alerts.dart' show alertTitle;

enum LiveKind { running, waiting, done, failed }

/// The conversation a tap opens: the host it lives on, encoded as the native
/// side expects, and its session id.
@immutable
class LiveTarget {
  const LiveTarget(this.host, this.sessionId);

  final String host;
  final String sessionId;

  Map<String, Object?> toMap() => {'host': host, 'sessionId': sessionId};

  @override
  bool operator ==(Object other) => other is LiveTarget && other.host == host && other.sessionId == sessionId;

  @override
  int get hashCode => Object.hash(host, sessionId);
}

/// What the live activity says. Equal values are not pushed again.
@immutable
class LiveActivity {
  const LiveActivity({
    required this.kind,
    required this.title,
    required this.text,
    required this.chip,
    required this.publicText,
    this.mood = 'thinking',
    this.since,
    this.target,
    this.eventId,
    this.focusChip,
    this.requestId,
    this.approveLabel,
    this.declineLabel,
    this.hasActiveRuns,
    this.badgeCount,
  });

  final LiveKind kind;

  /// The conversation's title, masked.
  final String title;
  final String text;

  /// A word or two for the chip and the island.
  final String chip;

  /// Ultra-short 2–5 char label for HyperOS Super Island bigIslandArea.
  final String? focusChip;

  /// The lock screen's line when it hides sensitive content.
  final String publicText;

  /// The state name the native side picks a picture by; no pet, so always
  /// the plain running state.
  final String mood;

  /// When the run started: the chip counts up from it.
  final DateTime? since;

  /// The conversation a tap opens.
  final LiveTarget? target;

  /// The request it waits on (real host eventId only; never synthetic).
  final String? eventId;

  /// Pending approval request ID when inline Allow/Deny actions are safe to offer.
  final String? requestId;
  final String? approveLabel;
  final String? declineLabel;

  /// True whenever ANY session is still running across connected hosts.
  final bool? hasActiveRuns;

  /// Extra concurrent active runs or pending items beyond the primary one (0 when single).
  final int? badgeCount;

  Map<String, Object?> toMap() => {
    'kind': kind.name,
    'title': title,
    'text': text,
    'chip': chip,
    'publicText': publicText,
    'mood': mood,
    'sinceMs': ?since?.millisecondsSinceEpoch,
    if (target case final target?) ...target.toMap(),
    'eventId': ?eventId,
    'focusChip': ?focusChip,
    'requestId': ?requestId,
    'approveLabel': ?approveLabel,
    'declineLabel': ?declineLabel,
    'hasActiveRuns': ?hasActiveRuns,
    'badgeCount': ?badgeCount,
  };

  @override
  bool operator ==(Object other) =>
      other is LiveActivity &&
      other.kind == kind &&
      other.title == title &&
      other.text == text &&
      other.chip == chip &&
      other.focusChip == focusChip &&
      other.publicText == publicText &&
      other.mood == mood &&
      other.since == since &&
      other.target == target &&
      other.eventId == eventId &&
      other.requestId == requestId &&
      other.approveLabel == approveLabel &&
      other.declineLabel == declineLabel &&
      other.hasActiveRuns == hasActiveRuns &&
      other.badgeCount == badgeCount;

  @override
  int get hashCode => Object.hash(
    kind,
    title,
    text,
    chip,
    focusChip,
    publicText,
    mood,
    since,
    target,
    eventId,
    requestId,
    approveLabel,
    declineLabel,
    hasActiveRuns,
    badgeCount,
  );

  @override
  String toString() => 'LiveActivity(${kind.name} "$title" · $text)';
}

/// One running conversation on the active host.
typedef LiveRun = ({String sessionId, String? title, DateTime updatedAt});

/// What the live activity shows for [runs] on [host] (encoded); null when
/// nothing runs. The most recently touched run names the card.
LiveActivity? liveActivityOf({required String host, required List<LiveRun> runs}) {
  if (runs.isEmpty) return null;
  final l10n = appL10n;
  final sorted = [...runs]..sort((a, b) => b.updatedAt.compareTo(a.updatedAt));
  final first = sorted.first;
  final line = runs.length > 1 ? '${l10n.liveThinking} · ${l10n.liveRunsCount(runs.length)}' : l10n.liveThinking;
  return LiveActivity(
    kind: LiveKind.running,
    title: alertTitle(first.title),
    text: line,
    chip: l10n.liveChipThinking,
    focusChip: l10n.liveFocusChipThinking,
    publicText: l10n.livePublicRunning,
    target: LiveTarget(host, first.sessionId),
    hasActiveRuns: true,
    badgeCount: (runs.length - 1).clamp(0, 99),
  );
}
