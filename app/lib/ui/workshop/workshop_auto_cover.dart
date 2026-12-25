import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../state/workshop_publish_sources.dart';
import '../../themes/theme_library.dart';
import 'workshop_theme_auto_cover.dart';

typedef WorkshopAutoCoverBuilder = Widget Function(WorkshopPublishSource, ValueChanged<Uint8List?>);

final workshopAutoCoverBuilderProvider = Provider<WorkshopAutoCoverBuilder>((ref) {
  return (source, onResult) => _GeneratedCover(
    generate: () => workshopGenerateThemeCover(
      library: source.themeLibrary ?? ref.read(themeLibraryProvider),
      localId: source.localId,
    ),
    onResult: onResult,
  );
});

class _GeneratedCover extends StatefulWidget {
  const _GeneratedCover({required this.generate, required this.onResult});

  final Future<Uint8List> Function() generate;
  final ValueChanged<Uint8List?> onResult;

  @override
  State<_GeneratedCover> createState() => _GeneratedCoverState();
}

class _GeneratedCoverState extends State<_GeneratedCover> {
  @override
  void initState() {
    super.initState();
    unawaited(_generate());
  }

  Future<void> _generate() async {
    Uint8List? bytes;
    try {
      bytes = await Future.sync(widget.generate);
    } on Object {
      // A missing or unreadable preview must not stop a submission.
    }
    if (mounted) widget.onResult(bytes);
  }

  @override
  Widget build(BuildContext context) => const SizedBox.shrink();
}
