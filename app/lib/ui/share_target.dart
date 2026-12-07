/// Destination conversation picker shown when another app shares photos,
/// videos, or text/links into Tycus ("Share to Tycus").
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../facade.dart';
import '../media.dart';
import '../providers.dart';
import '../share_receive.dart';
import 'avatars.dart';
import 'common.dart';
import 'conversation.dart';
import 'theme.dart';

/// Human-readable summary of shared media items (e.g. "1 photo", "3 photos",
/// "2 photos, 1 video").
String sharedMediaSummary(List<SharedMediaItem> items) {
  var photos = 0;
  var videos = 0;
  for (final item in items) {
    if (item.kind == MediaKind.video) {
      videos++;
    } else {
      photos++;
    }
  }
  final parts = <String>[
    if (photos > 0) countText(photos, 'photo'),
    if (videos > 0) countText(videos, 'video'),
  ];
  return parts.join(', ');
}

/// Lets the user review shared content (photo/video previews + optional
/// caption, or editable shared text/link), pick a destination conversation,
/// and send using Tycus's existing photo/video/text pipelines.
class ShareTargetScreen extends ConsumerStatefulWidget {
  const ShareTargetScreen({super.key, required this.payload});

  final IncomingSharePayload payload;

  @override
  ConsumerState<ShareTargetScreen> createState() => _ShareTargetScreenState();
}

class _ShareTargetScreenState extends ConsumerState<ShareTargetScreen> {
  late final IncomingSharePayload _payload;
  late final TextEditingController _text;
  late List<SharedMediaItem> _items;
  String? _selectedConvId;
  bool _sending = false;
  bool _cleanedUp = false;

  @override
  void initState() {
    super.initState();
    _payload = widget.payload;
    _text = TextEditingController(text: _payload.text ?? '');
    _items = List<SharedMediaItem>.of(_payload.items);
  }

  @override
  void dispose() {
    _text.dispose();
    if (!_sending) {
      _cleanupStaged();
    }
    super.dispose();
  }

  void _cleanupStaged() {
    if (_cleanedUp) return;
    _cleanedUp = true;
    unawaited(cleanupIncomingShare(_payload));
  }

  bool get _hasMedia => _items.isNotEmpty;

  String? _textError() {
    final trimmed = _text.text.trim();
    final len = utf8.encode(trimmed).length;
    if (_hasMedia) {
      if (len > maxCaptionBytes) {
        return 'Caption too long ($len / $maxCaptionBytes bytes)';
      }
      return null;
    }
    if (trimmed.isEmpty) {
      return 'Enter a message to send';
    }
    if (len > maxTextBytes) {
      return 'Message too long ($len / $maxTextBytes bytes)';
    }
    return null;
  }

  void _removeItem(int index) {
    if (_items.length <= 1 || _sending) return;
    setState(() {
      final removed = _items.removeAt(index);
      if (_payload.shareId == null) cleanupSharedPath(removed.path);
    });
  }

  Future<void> _send(Conversation target) async {
    if (_sending) return;
    if (_textError() != null) return;
    final messenger = ScaffoldMessenger.of(context);
    final nav = Navigator.of(context);
    final rootNav = Navigator.of(context, rootNavigator: true);
    final facade = ref.read(facadeProvider);
    final transcoder = ref.read(videoTranscoderProvider);
    final getTempDir = ref.read(tempDirProvider);

    final captionOrText = _text.text.trim();
    final itemsToSend = List<SharedMediaItem>.of(_items);
    final hasMedia = itemsToSend.isNotEmpty;

    final statusNotifier = ValueNotifier<String>(
      hasMedia ? 'Preparing…' : 'Sending…',
    );
    final cancelableNotifier = ValueNotifier<bool>(false);
    var cancelled = false;
    var dialogOpen = true;

    setState(() => _sending = true);

    final dialogFuture = showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (_) => PopScope(
        canPop: false,
        child: ValueListenableBuilder<String>(
          valueListenable: statusNotifier,
          builder: (context, label, _) => ValueListenableBuilder<bool>(
            valueListenable: cancelableNotifier,
            builder: (context, canCancel, _) => AlertDialog(
              content: Row(
                children: [
                  const SizedBox(
                    width: 24,
                    height: 24,
                    child: CircularProgressIndicator(strokeWidth: 2.5),
                  ),
                  const SizedBox(width: Space.l),
                  Expanded(child: Text(label)),
                ],
              ),
              actions: canCancel
                  ? [
                      TextButton(
                        key: const Key('cancel share send'),
                        onPressed: () {
                          cancelled = true;
                          unawaited(transcoder.cancel());
                        },
                        child: const Text('Cancel'),
                      ),
                    ]
                  : null,
            ),
          ),
        ),
      ),
    ).whenComplete(() => dialogOpen = false);

    var sentCount = 0;
    Object? failure;
    try {
      if (!hasMedia) {
        statusNotifier.value = 'Sending message…';
        await facade.send(target.id, captionOrText);
        sentCount = 1;
      } else {
        final total = itemsToSend.length;
        String? tempDir;
        for (var i = 0; i < total; i++) {
          if (cancelled) break;
          final item = itemsToSend[i];
          final itemCaption = i == 0 ? captionOrText : '';
          final step = total > 1 ? ' ${i + 1} of $total' : '';

          if (item.kind == MediaKind.video) {
            tempDir ??= await getTempDir();
            final stamp = DateTime.now().millisecondsSinceEpoch;
            final outPath = '$tempDir/tycus_share_vid_${stamp}_$i.mp4';
            final posterPath = '$tempDir/tycus_share_poster_${stamp}_$i.jpg';
            PreparedVideo? prepared;
            try {
              statusNotifier.value = 'Preparing video$step…';
              cancelableNotifier.value = true;
              prepared = await transcoder.transcode(
                inputPath: item.path,
                outputPath: outPath,
                posterPath: posterPath,
              );
              cancelableNotifier.value = false;
              statusNotifier.value = 'Sending video$step…';
              await facade.sendVideo(
                target.id,
                prepared.path,
                posterPath: prepared.posterPath,
                width: prepared.width,
                height: prepared.height,
                durationMs: prepared.durationMs,
                caption: itemCaption,
              );
              sentCount++;
            } on VideoTranscodeCancelled {
              cancelled = true;
              break;
            } finally {
              cancelableNotifier.value = false;
              cleanupSharedPath(prepared?.path ?? outPath);
              cleanupSharedPath(prepared?.posterPath ?? posterPath);
            }
          } else {
            statusNotifier.value = 'Sending photo$step…';
            await facade.sendPhoto(target.id, item.path, itemCaption);
            sentCount++;
          }
        }
      }
    } catch (e) {
      failure = e;
    } finally {
      // The last file operation has settled. A disposed screen can now give
      // native staging back even if its dialog disappeared with the navigator.
      if (!mounted) {
        _cleanupStaged();
      } else {
        setState(() => _sending = false);
        if (dialogOpen && rootNav.mounted && rootNav.canPop()) rootNav.pop();
        await dialogFuture;
      }
      statusNotifier.dispose();
      cancelableNotifier.dispose();
    }

    if (!mounted) return;

    if (failure != null) {
      final prefix = hasMedia && itemsToSend.length > 1 && sentCount > 0
          ? 'Sent $sentCount of ${itemsToSend.length}, failed on item ${sentCount + 1}: '
          : '';
      messenger.showSnackBar(
        SnackBar(content: Text('$prefix${errorText(failure)}')),
      );
      return;
    }

    if (cancelled) {
      if (sentCount > 0) {
        messenger.showSnackBar(
          SnackBar(
            content: Text(
              'Cancelled after sending $sentCount of ${itemsToSend.length}.',
            ),
          ),
        );
      }
      return;
    }

    nav.pushReplacement(
      MaterialPageRoute<void>(builder: (_) => ConversationScreen(id: target.id)),
    );
  }

  @override
  Widget build(BuildContext context) {
    final convsAsync = ref.watch(conversationsProvider);
    final peers = ref.watch(peersProvider).value ?? const <Peer>[];
    final names = ref.watch(namesProvider).value ?? const <String, String>{};
    final me = ref.watch(meProvider).value;
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final err = _textError();

    final allConvs = convsAsync.value ?? const <Conversation>[];
    final activeConvs = [
      for (final c in allConvs)
        if (!c.closed && !c.leaving) c,
    ];
    final eligibleConvs = [
      for (final c in activeConvs)
        if (!_hasMedia || c.hasMailbox) c,
    ];

    // Auto-select the sole eligible conversation so sharing takes one tap.
    final effectiveSelectedId =
        _selectedConvId != null &&
                eligibleConvs.any((c) => c.id == _selectedConvId)
            ? _selectedConvId
            : eligibleConvs.length == 1
            ? eligibleConvs.first.id
            : null;
    final selectedConv = effectiveSelectedId == null
        ? null
        : eligibleConvs.firstWhere((c) => c.id == effectiveSelectedId);

    final canSend = !_sending && selectedConv != null && err == null;

    return Scaffold(
      appBar: AppBar(title: const Text('Share to Tycus')),
      body: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(
              Space.l,
              Space.m,
              Space.l,
              Space.m,
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (_hasMedia) ...[
                  Text(
                    sharedMediaSummary(_items),
                    style: theme.textTheme.labelLarge?.copyWith(
                      color: scheme.onSurfaceVariant,
                    ),
                  ),
                  const SizedBox(height: Space.s),
                  SizedBox(
                    height: 92,
                    child: ListView.separated(
                      scrollDirection: Axis.horizontal,
                      itemCount: _items.length,
                      separatorBuilder: (_, _) =>
                          const SizedBox(width: Space.s),
                      itemBuilder: (context, index) => _ShareMediaThumb(
                        item: _items[index],
                        canRemove: _items.length > 1 && !_sending,
                        onRemove: () => _removeItem(index),
                      ),
                    ),
                  ),
                  const SizedBox(height: Space.m),
                  TextField(
                    key: const Key('share caption'),
                    controller: _text,
                    enabled: !_sending,
                    enableIMEPersonalizedLearning: false,
                    maxLines: 3,
                    minLines: 1,
                    decoration: InputDecoration(
                      labelText: _items.length > 1
                          ? 'Caption (optional, sent with first item)'
                          : 'Caption (optional)',
                      errorText: err,
                    ),
                    onChanged: (_) => setState(() {}),
                  ),
                ] else
                  TextField(
                    key: const Key('share text'),
                    controller: _text,
                    enabled: !_sending,
                    enableIMEPersonalizedLearning: false,
                    maxLines: 5,
                    minLines: 2,
                    decoration: InputDecoration(
                      labelText: 'Message',
                      errorText: err,
                    ),
                    onChanged: (_) => setState(() {}),
                  ),
              ],
            ),
          ),
          const Divider(height: 1),
          Padding(
            padding: const EdgeInsets.fromLTRB(
              Space.l,
              Space.m,
              Space.l,
              Space.xs,
            ),
            child: Text(
              'Send to',
              style: theme.textTheme.labelLarge?.copyWith(
                color: scheme.primary,
              ),
            ),
          ),
          Expanded(
            child: convsAsync.when(
              skipLoadingOnReload: true,
              loading: () => const LoadingState(),
              error: (e, _) => ErrorState(
                e,
                onRetry: () => ref.invalidate(conversationsProvider),
              ),
              data: (_) => activeConvs.isEmpty
                  ? const EmptyState(
                      key: Key('share no conversations'),
                      icon: Icons.forum_outlined,
                      title: 'No conversations yet',
                      body: 'Start or join a conversation in Tycus first.',
                    )
                  : ListView.builder(
                      itemCount: activeConvs.length,
                      itemBuilder: (context, i) {
                        final c = activeConvs[i];
                        final eligible = !_hasMedia || c.hasMailbox;
                        final selected = c.id == effectiveSelectedId;
                        final title = convTitle(
                          c,
                          peers: peers,
                          names: names,
                          me: me?.id,
                        );
                        return ListTile(
                          key: ValueKey('share conv ${c.id}'),
                          enabled: eligible && !_sending,
                          selected: selected,
                          leading: ConversationAvatar(
                            c,
                            peers: peers,
                            names: names,
                            me: me,
                          ),
                          title: Text(
                            title,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                          subtitle: !eligible
                              ? const Text('Requires a home server')
                              : null,
                          trailing: eligible
                              ? Icon(
                                  selected
                                      ? Icons.check_circle
                                      : Icons.radio_button_unchecked,
                                  color: selected
                                      ? scheme.primary
                                      : scheme.onSurfaceVariant,
                                )
                              : null,
                          onTap: eligible
                              ? () => setState(() => _selectedConvId = c.id)
                              : null,
                        );
                      },
                    ),
            ),
          ),
          SafeArea(
            top: false,
            child: Padding(
              padding: const EdgeInsets.all(Space.l),
              child: FilledButton.icon(
                key: const Key('confirm share send'),
                icon: const Icon(Icons.send, size: 18),
                label: Text(
                  selectedConv == null
                      ? 'Send'
                      : 'Send to ${convTitle(selectedConv, peers: peers, names: names, me: me?.id)}',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
                onPressed: canSend ? () => _send(selectedConv) : null,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _ShareMediaThumb extends StatelessWidget {
  const _ShareMediaThumb({
    required this.item,
    required this.canRemove,
    required this.onRemove,
  });

  final SharedMediaItem item;
  final bool canRemove;
  final VoidCallback onRemove;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final isVideo = item.kind == MediaKind.video;
    int? sizeBytes;
    try {
      final f = File(item.path);
      if (f.existsSync()) sizeBytes = f.lengthSync();
    } catch (_) {}

    return SizedBox(
      width: 92,
      height: 92,
      child: Stack(
        fit: StackFit.expand,
        children: [
          ClipRRect(
            borderRadius: BorderRadius.circular(10),
            child: isVideo
                ? Container(
                    color: scheme.surfaceContainerHighest,
                    child: Column(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        Icon(
                          Icons.videocam_rounded,
                          size: 30,
                          color: scheme.onSurfaceVariant,
                        ),
                        const SizedBox(height: 2),
                        Text(
                          sizeBytes != null ? formatBytes(sizeBytes) : 'Video',
                          style: Theme.of(context).textTheme.labelSmall
                              ?.copyWith(color: scheme.onSurfaceVariant),
                        ),
                      ],
                    ),
                  )
                : Image.file(
                    File(item.path),
                    fit: BoxFit.cover,
                    errorBuilder: (context, _, _) => Container(
                      color: scheme.surfaceContainerHighest,
                      alignment: Alignment.center,
                      child: Icon(
                        Icons.photo_outlined,
                        color: scheme.onSurfaceVariant,
                      ),
                    ),
                  ),
          ),
          if (canRemove)
            Positioned(
              top: 4,
              right: 4,
              child: GestureDetector(
                onTap: onRemove,
                child: Container(
                  width: 22,
                  height: 22,
                  decoration: const BoxDecoration(
                    color: Colors.black54,
                    shape: BoxShape.circle,
                  ),
                  alignment: Alignment.center,
                  child: const Icon(Icons.close, size: 14, color: Colors.white),
                ),
              ),
            ),
        ],
      ),
    );
  }
}
