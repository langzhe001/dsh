import 'dart:async';

import 'package:dsh_client/dsh_client.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../feel/feel.dart';
import '../../l10n/l10n.dart';
import '../../state/attachments.dart';
import '../../state/hive_state.dart';
import '../common/pressable.dart';
import '../theme/theme.dart';
import 'hive_bits.dart';
import 'hive_files.dart';

/// The line to write on in a room, as the chat's own is: whom the words are for, the words
/// with what goes along, and sending them. What is not sent yet is kept here.
class RoomComposer extends ConsumerStatefulWidget {
  const RoomComposer({super.key, required this.room, required this.watch, required this.to, required this.onEverybody});

  final HiveRoom room;
  final HiveWatch watch;

  /// Whom the words are for; null: everybody.
  final RoomSeat? to;

  /// The words are for everybody again.
  final VoidCallback onEverybody;

  @override
  ConsumerState<RoomComposer> createState() => RoomComposerState();
}

class RoomComposerState extends ConsumerState<RoomComposer> {
  final _line = FocusNode(), _draft = TextEditingController();

  /// Pictures and files that go with the next words.
  final _files = <DraftAttachment>[];

  /// What this Host takes; null: words alone.
  HiveAttachmentLimits? get _limits => widget.room.source.view.attachments;

  @override
  void dispose() {
    _line.dispose();
    _draft.dispose();
    super.dispose();
  }

  void focus() => _line.requestFocus();

  void _add(HiveAttachmentLimits limits, List<DraftAttachment> picked, {String? problem}) {
    final (:ok, problem: said) = admitHiveDrafts(limits, _files, picked, problem: problem);
    if (ok.isNotEmpty) {
      Feel.tick();
      setState(() => _files.addAll(ok));
    }
    if (said != null) ScaffoldMessenger.maybeOf(context)?.showSnackBar(SnackBar(content: Text(said)));
  }

  Future<bool> _send(String text) async {
    final files = List.of(_files);
    final sent = await hiveTry(
      context,
      () => widget.watch.say(
        widget.room.id,
        text.isEmpty ? context.l10n.hiveFilesOnly : text,
        to: widget.to?.id,
        attachments: [
          for (final file in files)
            (name: file.name, mediaType: file.mediaType ?? 'application/octet-stream', bytes: file.bytes),
        ],
      ),
    );
    if (sent && mounted) setState(() => _files.removeWhere(files.contains));
    return sent;
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n, limits = _limits, to = widget.to;
    return GlassSurface(
      tier: GlassTier.chrome,
      borderRadius: const BorderRadius.all(Radius.circular(AppShape.xl)),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          HiveFileTray(files: _files, onRemove: (file) => setState(() => _files.remove(file))),
          Padding(
            padding: EdgeInsets.fromLTRB(limits == null ? 14 : 7, 7, 7, 7),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.end,
              children: [
                // Pictures and files, where this Host takes them.
                if (limits != null)
                  Padding(
                    padding: const EdgeInsetsDirectional.only(bottom: 2, end: 8),
                    child: HiveAttachKey(
                      limits: limits,
                      held: _files,
                      onPicked: (picked) => setState(() => _files.addAll(picked)),
                    ),
                  ),
                AnimatedSize(
                  duration: AppMotion.of(context, AppMotion.standard),
                  curve: AppMotion.glide,
                  alignment: AlignmentDirectional.centerStart,
                  child: to == null ? const SizedBox(height: 40) : _For(to, onTap: widget.onEverybody),
                ),
                Expanded(
                  child: HiveInput(
                    controller: _draft,
                    height: 40,
                    bare: true,
                    focusNode: _line,
                    sendEmpty: _files.isNotEmpty,
                    hint: hiveSayTo(l10n, to == null ? l10n.hiveEverybody : hiveSeatName(to)),
                    onSend: _send,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

/// 「@ ◉」 before the words for as long as they are for one alone, the hint being gone with the
/// first of them. A tap makes them everybody's again.
class _For extends StatelessWidget {
  const _For(this.seat, {required this.onTap});

  final RoomSeat seat;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context), scheme = theme.colorScheme;
    return Pressable(
      onTap: feelTap(onTap),
      semanticLabel: context.l10n.hiveRecipientKey(hiveSeatName(seat)),
      child: Container(
        height: 28,
        margin: const EdgeInsetsDirectional.only(bottom: 6, end: 6),
        padding: const EdgeInsets.symmetric(horizontal: 8),
        decoration: ShapeDecoration(
          color: scheme.primary.withValues(alpha: theme.brightness == Brightness.dark ? 0.2 : 0.1),
          shape: const StadiumBorder(),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          spacing: 3,
          children: [
            Text(
              '@',
              style: theme.textTheme.labelLarge?.copyWith(
                color: scheme.primary,
                fontWeight: FontWeight.w600,
                height: 1.1,
              ),
            ),
            HiveGlyph(seat.agent, name: hiveSeatName(seat), size: 16),
          ],
        ),
      ),
    );
  }
}
