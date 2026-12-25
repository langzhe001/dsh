// 模式 (lib/state/app_mode_state.dart): 工作 is the only mode. The 模式 sheet
// and its key in the drawer stay as the way to 网页界面; opening the startup
// mode on launch is 工作 itself, so [ModeLaunch] just shows the home.

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../feel/feel.dart';
import '../../l10n/l10n.dart';
import '../../state/app_mode_state.dart';
import '../../state/ui_mode_state.dart';
import '../common/app_sheet.dart';
import '../common/sheet_title_bar.dart';
import '../settings/settings_widgets.dart';
import '../shell/page_frame.dart';
import '../theme/app_icons.dart';
import '../theme/theme.dart';

/// Shows [mode]: 工作 is the home, so this pops back to it.
void openAppMode(BuildContext context, AppMode mode) {
  Navigator.of(context).popUntil((route) => route.isFirst);
  feelAppMode(mode);
}

/// 声音与触感 for arriving in [mode] (lib/feel/feel_patterns.dart).
void feelAppMode(AppMode mode) => switch (mode) {
  AppMode.work => Feel.moment(Haptic.modeWork, Cue.modeWork),
};

String appModeLabel(L10n l10n, AppMode mode) => switch (mode) {
  AppMode.work => l10n.modeWork,
};

IconData appModeIcon(AppMode mode) => switch (mode) {
  AppMode.work => AppIcons.chat,
};

/// 模式: 工作, marked, and the way to 网页界面.
Future<void> showModeSheet(BuildContext context, {required AppMode current}) => showAppSheet<void>(
  context,
  isScrollControlled: true,
  builder: (_) => ModeSheet(current: current, onOpen: (mode) => openAppMode(context, mode)),
);

class ModeSheet extends ConsumerWidget {
  const ModeSheet({super.key, required this.current, required this.onOpen});

  final AppMode current;
  final ValueChanged<AppMode> onOpen;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    String subtitle(AppMode mode) => switch (mode) {
      AppMode.work => l10n.modeWorkSubtitle,
    };
    return SafeArea(
      top: false,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          SheetTitleBar(l10n.modeSheetTitle),
          Flexible(
            child: SingleChildScrollView(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  SheetGroup(
                    margin: const EdgeInsets.fromLTRB(SheetTitleBar.inset, 0, SheetTitleBar.inset, 12),
                    children: [
                      for (final mode in AppMode.values)
                        Semantics(
                          key: ValueKey('mode-row-${mode.name}'),
                          selected: mode == current,
                          inMutuallyExclusiveGroup: true,
                          child: SettingsTile(
                            icon: appModeIcon(mode),
                            tinted: false,
                            title: appModeLabel(l10n, mode),
                            subtitle: subtitle(mode),
                            onTap: () => mode == current ? Navigator.of(context).pop() : onOpen(mode),
                            trailing: mode == current
                                ? Icon(AppIcons.selected, size: 20, color: scheme.primary)
                                : const SizedBox(width: 20),
                          ),
                        ),
                    ],
                  ),
                  // 网页界面 is how the home looks rather than another mode: one row
                  // under it, so the drawer needs no key of its own for it.
                  SheetGroup(
                    margin: const EdgeInsets.fromLTRB(SheetTitleBar.inset, 0, SheetTitleBar.inset, 12),
                    children: [
                      SettingsTile(
                        key: const ValueKey('mode-web'),
                        icon: AppIcons.web,
                        tinted: false,
                        title: l10n.webSwitchToWeb,
                        subtitle: l10n.hubInterfaceWebHint,
                        onTap: () {
                          Navigator.of(context).popUntil((route) => route.isFirst);
                          unawaited(ref.read(uiModeProvider.notifier).set(UiMode.web));
                        },
                      ),
                    ],
                  ),
                  const SizedBox(height: 4),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

/// One word per mode.
String appModeShortLabel(L10n l10n, AppMode mode) => switch (mode) {
  AppMode.work => l10n.modeWork,
};

/// The drawer's key to 模式 (and from there to 网页界面).
class ModeKey extends StatelessWidget {
  const ModeKey({super.key, this.current = AppMode.work, this.size = 36, this.tier = GlassTier.pill});

  final AppMode current;
  final double size;
  final GlassTier tier;

  @override
  Widget build(BuildContext context) => GlassIconButton(
    key: const ValueKey('mode-key'),
    icon: AppIcons.modes,
    tooltip: context.l10n.modeKeyTooltip,
    size: size,
    tier: tier,
    onPressed: () => unawaited(showModeSheet(context, current: current)),
  );
}

/// Opens the startup mode once per launch, before the home shows. 工作 is the
/// home, so this draws the backdrop only until the stored choice is read.
class ModeLaunch extends ConsumerStatefulWidget {
  const ModeLaunch({super.key, required this.child});

  final Widget child;

  @override
  ConsumerState<ModeLaunch> createState() => _ModeLaunchState();
}

/// Set once the startup mode has been opened this launch.
final modeLaunchedProvider = NotifierProvider<_Launched, bool>(_Launched.new);

class _Launched extends Notifier<bool> {
  @override
  bool build() => false;

  void mark() => state = true;
}

class _ModeLaunchState extends ConsumerState<ModeLaunch> {
  @override
  Widget build(BuildContext context) {
    final mode = ref.watch(appModeProvider);
    final launched = ref.watch(modeLaunchedProvider);
    if (launched) return widget.child;
    if (!mode.loaded) return const AppBackdrop(child: SizedBox.expand());
    WidgetsBinding.instance.addPostFrameCallback((_) => ref.read(modeLaunchedProvider.notifier).mark());
    return widget.child;
  }
}
