// Regression tests for desktop Windows Skia render/GPU/fold/idle optimizations:
// - ProgressiveBlur desktop Skia soft veil (0 BackdropFilters vs 7-layer mobile fallback)
// - GlassSurface desktop Skia shared unbounded blur filter + RRect shadow/edge painting
// - DesktopFrame sidebar fold & resize rebuild isolation (ChatViewport, Theme, Offstage tabs, _Chats preservation)
// - DesktopHover / StatusDot RepaintBoundary isolation and desktop 15 Hz StatusDot pulse
// - PetLayer settled post-frame polling (no infinite idle poll loop) and PetSprite minFrameMs striding

import 'dart:ui' as ui;

import 'package:dsh_app/desktop/platform.dart';
import 'package:dsh_app/desktop/ui/desktop_bits.dart';
import 'package:dsh_app/desktop/ui/desktop_frame.dart';
import 'package:dsh_app/desktop/ui/desktop_layout_state.dart';
import 'package:dsh_app/desktop/ui/desktop_sidebar.dart';
import 'package:dsh_app/l10n/l10n.dart';
import 'package:dsh_app/ui/chat/chat_chrome.dart';
import 'package:dsh_app/ui/common/progressive_blur.dart';
import 'package:dsh_app/ui/common/status_dot.dart';
import 'package:dsh_app/ui/pets/pet_perch.dart';
import 'package:dsh_app/ui/shell/sessions_drawer.dart';
import 'package:dsh_app/ui/theme/theme.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../chat/support/harness.dart';
import '../shell/adaptive/support.dart';
import 'support.dart';

void main() {
  setUpAll(loadDesktopFonts);

  setUp(() {
    SharedPreferences.setMockInitialValues({});
    freezeClocks();
  });

  tearDown(() {
    thawClocks();
  });

  group('ProgressiveBlur desktop Skia soft veil', () {
    testWidgets('desktop Skia uses a gradient veil with zero BackdropFilters; mobile keeps stepped fallback', (
      tester,
    ) async {
      // Test binding runs on Skia (!isShaderFilterSupported).
      expect(ui.ImageFilter.isShaderFilterSupported, isFalse);

      Widget harness({required double occludedEdge}) => MaterialApp(
        theme: buildLightTheme(),
        home: AppMotionScope(
          fluid: true,
          progressiveBlur: true,
          child: Scaffold(
            body: SizedBox(
              width: 400,
              height: 80,
              child: ProgressiveBlur(
                direction: AxisDirection.up,
                height: 56,
                maxSigma: 8,
                occludedEdge: occludedEdge,
              ),
            ),
          ),
        ),
      );

      // Mobile / non-desktop Skia keeps 7-layer BackdropFilter fallback unchanged.
      debugDesktop = false;
      await tester.pumpWidget(harness(occludedEdge: 0));
      expect(find.byType(BackdropFilter), findsNWidgets(ProgressiveBlur.maxFallbackLayers));

      // Desktop Skia replaces 7 stacked BackdropFilters with a single gradient veil.
      debugDesktop = true;
      addTearDown(() => debugDesktop = false);
      await tester.pumpWidget(harness(occludedEdge: 0));
      expect(find.byType(BackdropFilter), findsNothing);
      expect(find.descendant(of: find.byType(ProgressiveBlur), matching: find.byType(DecoratedBox)), findsOneWidget);

      // Fully occluded edge renders nothing.
      await tester.pumpWidget(harness(occludedEdge: 56));
      expect(find.byType(BackdropFilter), findsNothing);
      expect(find.descendant(of: find.byType(ProgressiveBlur), matching: find.byType(DecoratedBox)), findsNothing);
    });
  });

  group('GlassSurface desktop Skia blur and shadow fast paths', () {
    testWidgets('desktop Skia resolves a single shared unbounded blur config capped at desktopSkiaMaxBlurSigma', (
      tester,
    ) async {
      debugDesktop = true;
      addTearDown(() => debugDesktop = false);

      GlassFinish? chromeA;
      GlassFinish? chromeB;
      GlassFinish? cappedRef;
      const cappedStyle = GlassStyle(
        fill: Color(0xB3FFFFFF),
        fallbackFill: Color(0xF5FFFFFF),
        hairline: Color(0x14000000),
        rim: Color(0xD9FFFFFF),
        blurSigma: GlassSurface.desktopSkiaMaxBlurSigma,
        saturation: 1.0,
      );

      await tester.pumpWidget(
        MaterialApp(
          theme: buildLightTheme(),
          home: Scaffold(
            body: Builder(
              builder: (context) {
                const a = GlassSurface(tier: GlassTier.chrome, grouped: true, stadium: true);
                const b = GlassSurface(tier: GlassTier.chrome, grouped: true, circle: true);
                const ref = GlassSurface(tier: GlassTier.chrome, style: cappedStyle, grouped: true);
                chromeA = a.resolveFinish(context);
                chromeB = b.resolveFinish(context);
                cappedRef = ref.resolveFinish(context);
                return BackdropGroup(
                  child: Column(
                    children: [
                      const SizedBox(width: 140, height: 44, child: a),
                      const SizedBox(width: 44, height: 44, child: b),
                      const SizedBox(
                        width: 180,
                        height: 52,
                        child: GlassSurface(tier: GlassTier.chrome),
                      ),
                      SizedBox(
                        width: 160,
                        height: 48,
                        child: GlassSurface(
                          tier: GlassTier.card,
                          style: DshSurfaces.of(context).chrome,
                        ),
                      ),
                    ],
                  ),
                );
              },
            ),
          ),
        ),
      );
      await tester.pump();

      expect(chromeA?.filter, isNotNull);
      // Direct ui.ImageFilter (not bounded per-pill), enabling BackdropGroup pass sharing.
      expect(chromeA!.filter!.filter, isNotNull);
      expect(identical(chromeA!.filter, chromeB!.filter), isTrue);
      // Chrome sigma=18 / saturation=1.3 collapses to the capped sigma=10 / saturation=1 config.
      expect(identical(chromeA!.filter, cappedRef!.filter), isTrue);
      expect(tester.takeException(), isNull);
    });
  });

  group('DesktopFrame fold and resize rebuild isolation', () {
    testWidgets('sidebar fold does not rebuild chat viewport, theme dependents, or unmount DrawerSessionList', (
      tester,
    ) async {
      useDesktop(tester, const Size(1280, 800));
      mockClipboard(tester);
      var chatBuilds = 0;

      final chatProbe = Builder(
        builder: (context) {
          chatBuilds++;
          // Subscribe to both Theme and ChatViewport (what ChatScreen depends on).
          Theme.of(context);
          final vp = ChatViewport.of(context);
          return ColoredBox(
            color: vp.narrow ? Colors.red : Colors.transparent,
            child: const SizedBox.expand(),
          );
        },
      );

      await tester.pumpWidget(
        ProviderScope(
          overrides: desktopOverrides(),
          child: MaterialApp(
            theme: buildLightTheme(),
            locale: AppLocale.zhCN,
            supportedLocales: AppLocale.supported,
            localizationsDelegates: const [L10n.delegate, ...GlobalMaterialLocalizations.delegates],
            home: DesktopFrame(chat: chatProbe, panel: null),
          ),
        ),
      );
      for (var i = 0; i < 20; i++) {
        await tester.pump(const Duration(milliseconds: 16));
      }

      final sessionListElementBefore = tester.element(find.byType(DrawerSessionList));
      expect(tester.getSize(find.byType(DesktopSidebar)).width, DesktopLayout.defaultWidth);

      // Reset build counter after initial settle, then trigger sidebar fold via Ctrl+B.
      chatBuilds = 0;
      await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
      await tester.sendKeyEvent(LogicalKeyboardKey.keyB);
      await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);

      final widths = <double>[];
      for (var i = 0; i < 35; i++) {
        await tester.pump(const Duration(milliseconds: 16));
        widths.add(tester.getSize(find.byType(DesktopSidebar)).width);
      }

      expect(widths.last, DesktopLayout.foldedWidth);
      expect(widths.any((w) => w < DesktopLayout.defaultWidth && w > DesktopLayout.foldedWidth), isTrue);
      // Chat subtree must NOT rebuild on fold ticks when breakpoint & Theme are unchanged.
      expect(chatBuilds, 0, reason: 'sidebar fold must not rebuild chat or invalidate memoized desktop theme');

      // Unfold back and verify DrawerSessionList element was preserved (never torn down).
      await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
      await tester.sendKeyEvent(LogicalKeyboardKey.keyB);
      await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
      for (var i = 0; i < 35; i++) {
        await tester.pump(const Duration(milliseconds: 16));
      }
      expect(tester.getSize(find.byType(DesktopSidebar)).width, DesktopLayout.defaultWidth);
      expect(tester.element(find.byType(DrawerSessionList)), same(sessionListElementBefore));
      expect(chatBuilds, 0);
    });
  });

  group('DesktopHover and StatusDot isolation', () {
    testWidgets('DesktopHover wraps its animated container in a RepaintBoundary', (tester) async {
      await tester.pumpWidget(
        MaterialApp(
          theme: buildLightTheme(),
          home: Scaffold(
            body: DesktopHover(onTap: () {}, child: const Text('Row')),
          ),
        ),
      );
      expect(
        find.descendant(of: find.byType(DesktopHover), matching: find.byType(RepaintBoundary)),
        findsAtLeastNWidgets(1),
      );
    });

    testWidgets('desktop StatusDot pulses via 15 Hz stepped animation inside RepaintBoundary and stops cleanly', (
      tester,
    ) async {
      debugDesktop = true;
      addTearDown(() => debugDesktop = false);

      final tone = ValueNotifier(StatusTone.busy);
      final ticking = ValueNotifier(true);
      addTearDown(tone.dispose);
      addTearDown(ticking.dispose);

      await tester.pumpWidget(
        MaterialApp(
          theme: buildLightTheme(),
          home: Scaffold(
            body: ValueListenableBuilder<bool>(
              valueListenable: ticking,
              builder: (_, enabled, _) => TickerMode(
                enabled: enabled,
                child: ValueListenableBuilder<StatusTone>(
                  valueListenable: tone,
                  builder: (_, t, _) => StatusDot(tone: t),
                ),
              ),
            ),
          ),
        ),
      );
      await tester.pump();

      final fadeFinder = find.descendant(of: find.byType(StatusDot), matching: find.byType(FadeTransition));
      expect(fadeFinder, findsOneWidget);
      expect(
        find.descendant(of: find.byType(StatusDot), matching: find.byType(RepaintBoundary)),
        findsOneWidget,
      );
      // Desktop stepped pulse uses a 66ms timer instead of continuous 120 Hz vsync ticks.
      expect(tester.binding.hasScheduledFrame, isFalse);
      final anim = tester.widget<FadeTransition>(fadeFinder).opacity;
      final initial = anim.value;
      await tester.pump(const Duration(milliseconds: 200));
      expect(anim.value, lessThan(initial));

      // Disabling TickerMode (hidden Offstage tab) stops stepping.
      ticking.value = false;
      await tester.pump();
      final paused = anim.value;
      await tester.pump(const Duration(milliseconds: 300));
      expect(anim.value, paused);

      // Returning to busy reuses the exact same Animation instance.
      ticking.value = true;
      tone.value = StatusTone.ok;
      await tester.pump();
      tone.value = StatusTone.busy;
      await tester.pump();
      expect(tester.widget<FadeTransition>(fadeFinder).opacity, same(anim));

      await tester.pumpWidget(const SizedBox.shrink());
    });
  });

}
