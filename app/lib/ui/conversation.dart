import 'dart:async';
import 'dart:io';

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:qr_flutter/qr_flutter.dart';
import 'package:share_plus/share_plus.dart';

import '../facade.dart';
import '../media.dart';
import '../notify.dart';
import '../providers.dart';
import '../vault.dart';
import 'avatars.dart';
import 'backup.dart' show copySensitiveText, inviteClipboardTtlSeconds;
import 'common.dart';
import 'emoji.dart';
import 'group_mailboxes.dart';
import 'links.dart';
import 'message_info.dart';
import 'network_invite.dart' show InviteTtlPicker, inviteTtlPhrase;
import 'photo_widgets.dart';
import 'theme.dart';
import 'video_widgets.dart';
import 'voice_widgets.dart';

/// The conversation [id] from the list, or null while loading or once gone.
Conversation? _find(WidgetRef ref, String id) {
  for (final c in ref.watch(conversationsProvider).value ?? <Conversation>[]) {
    if (c.id == id) return c;
  }
  return null;
}

/// How an own message's delivery state reads. The node says 'sent' only
/// where no ack applies (sent to the group); 'pending' waits for one;
/// 'stored' is held for the recipient by a mailbox the group lists.
String deliveryLabel(String d, {bool canRetry = true}) => switch (d) {
  'not_delivered' =>
    canRetry ? 'Not delivered · Tap to retry' : 'Not delivered',
  'pending' => 'Sending…',
  'delivered' => 'Delivered',
  'stored' => 'Saved at home',
  'sent' => 'Sent to the group',
  _ => d,
};

/// Where a bubble sits in its run: consecutive messages from one sender,
/// shown as one group.
enum RunPosition { only, first, middle, last }

/// How one bubble shows: its [position] in its run, and whether it shows
/// its time and (own messages) its delivery label.
typedef BubbleLayout = ({RunPosition position, bool showTime, bool showLabel});

/// The longest gap between two messages of one run.
const runGapS = 5 * 60;

/// Whether [m] is an emoji-only text message (1 to 3 emojis, no attachment)
/// that renders enlarged without a bubble background.
bool isJumboEmojiMessage(Message m) =>
    m.attachment == null &&
    m.systemDivider == null &&
    jumboEmojiCount(m.text) != null;

/// Grouped reactions sharing one [emoji] on a message, preserving first-seen
/// order.
typedef ReactionGroup = ({
  String emoji,
  List<Reaction> items,
  bool includesMe,
});

/// Aggregates [reactions] by emoji in first-seen order.
List<ReactionGroup> groupReactions(List<Reaction> reactions) {
  if (reactions.isEmpty) return const [];
  final byEmoji = <String, List<Reaction>>{};
  for (final r in reactions) {
    (byEmoji[r.emoji] ??= []).add(r);
  }
  return [
    for (final e in byEmoji.entries)
      (emoji: e.key, items: e.value, includesMe: e.value.any((r) => r.mine)),
  ];
}

/// Whether [b], just after [a], continues [a]'s run: the same sender, the
/// same day, the same origin conversation, and at most [runGapS] apart.
/// Bubble-less jumbo emoji messages break a run so adjacent bubbles keep
/// full rounded corners.
bool _joins(Message a, Message b) {
  if (a.systemDivider != null || b.systemDivider != null) return false;
  if (isJumboEmojiMessage(a) || isJumboEmojiMessage(b)) return false;
  if (a.originTag != b.originTag) return false;
  if (a.from != b.from || a.mine != b.mine) return false;
  final (at, bt) = (a.atS.toInt(), b.atS.toInt());
  // Either way: a sender's clock can put a later message earlier.
  if ((bt - at).abs() > runGapS) return false;
  final (x, y) = (localTime(at), localTime(bt));
  return x.year == y.year && x.month == y.month && x.day == y.day;
}

/// How [m] shows, from its neighbours in time: [prev] just before it,
/// [next] just after, and whether the "New messages" divider sits between
/// them ([dividerBefore], [dividerAfter]), which breaks a run. The time
/// (and label) shows at a run's end, and inside a run where the delivery
/// state differs from the next message's, so each state stays on its
/// message.
BubbleLayout bubbleLayout(
  Message m, {
  Message? prev,
  Message? next,
  bool dividerBefore = false,
  bool dividerAfter = false,
}) {
  final joinsPrev = prev != null && !dividerBefore && _joins(prev, m);
  final joinsNext = next != null && !dividerAfter && _joins(m, next);
  final position = switch ((joinsPrev, joinsNext)) {
    (false, false) => RunPosition.only,
    (false, true) => RunPosition.first,
    (true, true) => RunPosition.middle,
    (true, false) => RunPosition.last,
  };
  final showTime = !joinsNext || m.delivery != next.delivery;
  return (
    position: position,
    showTime: showTime,
    showLabel: showTime && m.delivery != null,
  );
}

/// A bubble's corners: round, but tight where it joins the run's others,
/// on its sender's side (own on the right).
BorderRadius bubbleRadius(RunPosition p, {required bool mine}) {
  const round = Radius.circular(18);
  const joined = Radius.circular(4);
  final top = p == RunPosition.middle || p == RunPosition.last ? joined : round;
  final bottom = p == RunPosition.first || p == RunPosition.middle
      ? joined
      : round;
  return mine
      ? BorderRadius.only(
          topLeft: round,
          bottomLeft: round,
          topRight: top,
          bottomRight: bottom,
        )
      : BorderRadius.only(
          topLeft: top,
          bottomLeft: bottom,
          topRight: round,
          bottomRight: round,
        );
}

/// A message's identity: scoped by owning conversation tag and sender so
/// stitched timelines can never collide across `originTag` boundaries.
String messageKey(Message m) => '${m.originTag}/${m.from}/${m.id}';

/// Tag currently being re-homed interactively by this UI so the background
/// supersession listener doesn't race with `busy()` and direct navigation.
String? _locallyRehomingTag;

/// The first unread of [msgs] (oldest first) when [unread] of others'
/// messages are: the [unread]-th of others' from the end, as the node
/// counts them after its read mark. Null with none unread.
String? firstUnread(List<Message> msgs, int unread) {
  if (unread <= 0) return null;
  final others = msgs.where((m) => !m.mine && m.systemDivider == null).toList();
  if (others.isEmpty) return null;
  final i = others.length - unread;
  return messageKey(others[i < 0 ? 0 : i]);
}

class ConversationScreen extends ConsumerStatefulWidget {
  const ConversationScreen({super.key, required this.id});

  final String id;

  @override
  ConsumerState<ConversationScreen> createState() => _ConversationState();
}

class _ConversationState extends ConsumerState<ConversationScreen> {
  final _text = TextEditingController();

  /// Marks what the history shows as read when the app comes back to the
  /// front with this screen open.
  late final AppLifecycleListener _lifecycle;

  /// The unread count when the screen opened, before it marked any read,
  /// from the conversation list (loaded: the screen opens from it).
  late final int _unreadAtOpen;

  /// The first message unread when the screen opened ([messageKey]), found
  /// in the first history: the "New messages" divider sits above it until
  /// the screen closes. Null with none.
  String? _newFrom;
  bool _placed = false;

  /// Registers this screen as open, so its conversation doesn't notify
  /// while the app is in front.
  late final OpenScreens _open;
  late final VoiceRecorder _recorder;
  late final VoicePlayerController _player;

  bool _recording = false;
  bool _recordingAtCap = false;
  String? _recordedPath;
  Duration _recordingElapsed = Duration.zero;
  final List<double> _recordingSamples = [];
  Timer? _recordTimer;
  StreamSubscription<double>? _ampSub;

  /// Tag of the migration currently being joined from this screen, so the
  /// banner shows in-flight progress until the Welcome arrives.
  String? _joiningMigrationTag;
  bool _swappingToReplacement = false;

  @override
  void initState() {
    super.initState();
    _unreadAtOpen =
        ref
            .read(conversationsProvider)
            .value
            ?.where((c) => c.id == widget.id)
            .firstOrNull
            ?.unread ??
        0;
    _open = ref.read(openScreensProvider)..show(this, widget.id);
    _recorder = ref.read(voiceRecorderProvider);
    _player = ref.read(voicePlayerProvider);
    _lifecycle = AppLifecycleListener(onResume: _markRead);
    // On open (the first history) and whenever new messages arrive.
    ref.listenManual(historyProvider(widget.id), (_, next) {
      if (!next.hasValue) return;
      if (!_placed) {
        _placed = true;
        _newFrom = firstUnread(next.value!, _unreadAtOpen);
      }
      _markRead();
    }, fireImmediately: true);
    // When this conversation is superseded (e.g., Welcome arrives for a
    // migration we tapped Join on, or already superseded when opened), swap
    // cleanly to the replacement tag without stranding child routes.
    ref.listenManual(conversationsProvider, (_, next) {
      final convs = next.value;
      if (convs == null || _swappingToReplacement) return;
      if (_locallyRehomingTag == widget.id) return;
      if (convs.any((c) => c.id == widget.id)) return;
      final replacement = convs
          .where(
            (c) =>
                c.replacesTag == widget.id ||
                c.ancestorTags.contains(widget.id),
          )
          .firstOrNull;
      if (replacement == null) return;
      _swappingToReplacement = true;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted) return;
        final route = ModalRoute.of(context);
        if (route == null || !route.isActive) return;
        _openReplacementConversation(context, replacement.id);
      });
    }, fireImmediately: true);
  }

  @override
  void dispose() {
    _recordTimer?.cancel();
    _ampSub?.cancel();
    if (_recording) {
      final recorded = _recordedPath;
      _recordedPath = null;
      if (_recordingAtCap) {
        _deleteTempFile(recorded);
      } else {
        unawaited(
          _recorder
              .cancel()
              .catchError((_) {})
              .whenComplete(() => _deleteTempFile(recorded)),
        );
      }
    }
    unawaited(_player.stopAll().catchError((_) {}));
    _open.hide(this);
    _lifecycle.dispose();
    _text.dispose();
    super.dispose();
  }

  void _deleteTempFile(String? path) {
    if (path == null) return;
    try {
      final f = File(path);
      if (f.existsSync()) f.deleteSync();
    } catch (_) {
      // Best-effort cleanup of temp WAV.
    }
  }

  /// Marks the conversation read, but only while the app is in front: one
  /// open in a pocketed or backgrounded app stays unread (and notifies).
  /// Called on every history update; app-core makes a repeat a no-op.
  void _markRead() {
    if (WidgetsBinding.instance.lifecycleState != AppLifecycleState.resumed) {
      return;
    }
    _markReadNow();
  }

  /// Marks the conversation read, and removes its notification.
  void _markReadNow() {
    ref
        .read(facadeProvider)
        .markRead(widget.id)
        .catchError((Object e) => debugPrint('mark read: ${errorDetail(e)}'));
    ref
        .read(notificationsProvider)
        ?.cancel(widget.id)
        .catchError((Object e) => debugPrint('cancel: ${errorDetail(e)}'));
  }

  Future<void> _send() async {
    final t = _text.text.trim();
    if (t.isEmpty) return;
    final messenger = ScaffoldMessenger.of(context);
    // Cleared before the call, so a second Enter can't send it again and
    // typing during the call isn't erased; put back if the send fails.
    _text.clear();
    try {
      await ref.read(facadeProvider).send(widget.id, t);
      // Whoever sends has seen the conversation.
      if (mounted) _markReadNow();
    } catch (e) {
      if (mounted && _text.text.isEmpty) _text.text = t;
      messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
    }
  }

  Future<void> _attachMedia(Conversation? conv) async {
    final messenger = ScaffoldMessenger.of(context);
    if (conv != null && !conv.hasMailbox) {
      messenger.showSnackBar(
        const SnackBar(
          content: Text(
            'Photos and videos require a conversation with a home server.',
          ),
        ),
      );
      return;
    }
    if (conv != null && (conv.closed || conv.leaving)) {
      messenger.showSnackBar(
        const SnackBar(content: Text("Can't send media in this conversation.")),
      );
      return;
    }

    PickedMedia? picked;
    try {
      picked = await ref.read(mediaPickerProvider).pick();
    } catch (e) {
      if (mounted) {
        messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
      }
      return;
    }
    if (picked == null) return;
    try {
      if (!mounted) return;
      if (picked.kind == MediaKind.video) {
        await _sendPickedVideo(picked.path);
      } else {
        await _sendPickedPhoto(picked.path);
      }
    } finally {
      // The phone pickers hand over an unencrypted copy; a desktop one hands
      // over the user's own file.
      if (Platform.isAndroid || Platform.isIOS) _deleteTempFile(picked.path);
    }
  }

  Future<void> _sendPickedPhoto(String path) async {
    final draft = _text.text.trim();
    final caption = await showDialog<String>(
      context: context,
      builder: (_) => PhotoSendDialog(path: path, initialCaption: draft),
    );
    if (caption == null || !mounted) return;

    final ok = await busy(
      context,
      'Sending photo…',
      () => ref.read(facadeProvider).sendPhoto(widget.id, path, caption),
    );
    if (ok && mounted) {
      if (draft.isNotEmpty && _text.text.trim() == draft) {
        _text.clear();
      }
      _markReadNow();
    }
  }

  Future<void> _sendPickedVideo(String sourcePath) async {
    final dir = await ref.read(tempDirProvider)();
    if (!mounted) return;
    final stamp = DateTime.now().millisecondsSinceEpoch;
    final outPath = '$dir/tycus_vid_$stamp.mp4';
    final posterPath = '$dir/tycus_poster_$stamp.jpg';

    PreparedVideo? prepared;
    try {
      prepared = await _transcodeWithDialog(
        inputPath: sourcePath,
        outputPath: outPath,
        posterPath: posterPath,
      );
      if (prepared == null || !mounted) return;

      final draft = _text.text.trim();
      final caption = await showDialog<String>(
        context: context,
        builder: (_) =>
            VideoSendDialog(video: prepared!, initialCaption: draft),
      );
      if (caption == null || !mounted) return;

      final ok = await busy(
        context,
        'Sending video…',
        () => ref
            .read(facadeProvider)
            .sendVideo(
              widget.id,
              prepared!.path,
              posterPath: prepared.posterPath,
              width: prepared.width,
              height: prepared.height,
              durationMs: prepared.durationMs,
              caption: caption,
            ),
      );
      if (ok && mounted) {
        if (draft.isNotEmpty && _text.text.trim() == draft) {
          _text.clear();
        }
        _markReadNow();
      }
    } finally {
      _deleteTempFile(prepared?.path ?? outPath);
      _deleteTempFile(prepared?.posterPath ?? posterPath);
    }
  }

  Future<PreparedVideo?> _transcodeWithDialog({
    required String inputPath,
    required String outputPath,
    required String posterPath,
  }) async {
    final transcoder = ref.read(videoTranscoderProvider);
    final messenger = ScaffoldMessenger.of(context);
    final nav = Navigator.of(context, rootNavigator: true);
    var dialogOpen = true;
    var cancelled = false;

    final dialogFuture = showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (_) => PopScope(
        canPop: false,
        child: AlertDialog(
          content: const Row(
            children: [
              SizedBox(
                width: 24,
                height: 24,
                child: CircularProgressIndicator(strokeWidth: 2.5),
              ),
              SizedBox(width: Space.l),
              Expanded(child: Text('Preparing video…')),
            ],
          ),
          actions: [
            TextButton(
              key: const Key('cancel video transcode'),
              onPressed: () {
                cancelled = true;
                unawaited(transcoder.cancel());
              },
              child: const Text('Cancel'),
            ),
          ],
        ),
      ),
    ).whenComplete(() => dialogOpen = false);

    try {
      return await transcoder.transcode(
        inputPath: inputPath,
        outputPath: outputPath,
        posterPath: posterPath,
      );
    } on VideoTranscodeCancelled {
      return null;
    } catch (e) {
      if (!cancelled && mounted) {
        messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
      }
      return null;
    } finally {
      if (dialogOpen && nav.canPop()) {
        nav.pop();
      }
      await dialogFuture;
    }
  }

  Future<void> _startVoiceRecording(Conversation? conv) async {
    if (_recording) return;
    final messenger = ScaffoldMessenger.of(context);
    if (conv != null && !conv.hasMailbox) {
      messenger.showSnackBar(
        const SnackBar(
          content: Text(
            'Voice notes require a conversation with a home server.',
          ),
        ),
      );
      return;
    }
    if (conv != null && (conv.closed || conv.leaving)) {
      messenger.showSnackBar(
        const SnackBar(
          content: Text("Can't send voice notes in this conversation."),
        ),
      );
      return;
    }

    await _player.stopAll();

    bool allowed;
    try {
      allowed = await _recorder.hasPermission();
    } catch (e) {
      if (mounted) {
        messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
      }
      return;
    }
    if (!allowed) {
      if (mounted) {
        messenger.showSnackBar(
          const SnackBar(
            content: Text(
              'Microphone permission is required to record voice notes.',
            ),
          ),
        );
      }
      return;
    }
    if (!mounted) return;

    String? path;
    try {
      final dir = await ref.read(tempDirProvider)();
      path = '$dir/tycus_voice_${DateTime.now().millisecondsSinceEpoch}.wav';
      await _recorder.start(path);
      if (!mounted) {
        await _recorder.cancel();
        _deleteTempFile(path);
        return;
      }
      setState(() {
        _recording = true;
        _recordingAtCap = false;
        _recordedPath = path;
        _recordingElapsed = Duration.zero;
        _recordingSamples.clear();
      });
      _ampSub = _recorder.amplitudeStream().listen((level) {
        if (!mounted || !_recording || _recordingAtCap) return;
        setState(() {
          _recordingSamples.add(level);
          if (_recordingSamples.length > 28) {
            _recordingSamples.removeAt(0);
          }
        });
      });
      _recordTimer = Timer.periodic(const Duration(milliseconds: 100), (_) {
        if (!mounted || !_recording || _recordingAtCap) return;
        final next = _recordingElapsed + const Duration(milliseconds: 100);
        if (next >= voiceNoteMaxDuration) {
          setState(() => _recordingElapsed = voiceNoteMaxDuration);
          unawaited(_capVoiceRecording());
        } else {
          setState(() => _recordingElapsed = next);
        }
      });
    } catch (e) {
      _deleteTempFile(path);
      if (mounted) {
        messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
      }
    }
  }

  void _stopRecordingMeters() {
    _recordTimer?.cancel();
    _recordTimer = null;
    final sub = _ampSub;
    _ampSub = null;
    if (sub != null) {
      unawaited(sub.cancel().catchError((_) {}));
    }
  }

  Future<void> _capVoiceRecording() async {
    if (!_recording || _recordingAtCap) return;
    _stopRecordingMeters();
    final prevPath = _recordedPath;
    try {
      final path = await _recorder.stop();
      if (!mounted) {
        _deleteTempFile(path ?? prevPath);
        return;
      }
      setState(() {
        _recordingAtCap = true;
        if (path != null) _recordedPath = path;
      });
    } catch (e) {
      _deleteTempFile(prevPath);
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(errorText(e))));
        setState(() {
          _recording = false;
          _recordingAtCap = false;
          _recordedPath = null;
          _recordingElapsed = Duration.zero;
          _recordingSamples.clear();
        });
      }
    }
  }

  Future<void> _cancelVoiceRecording() async {
    _stopRecordingMeters();
    final atCap = _recordingAtCap;
    final path = _recordedPath;
    if (mounted) {
      setState(() {
        _recording = false;
        _recordingAtCap = false;
        _recordedPath = null;
        _recordingElapsed = Duration.zero;
        _recordingSamples.clear();
      });
    }
    if (atCap) {
      _deleteTempFile(path);
    } else {
      try {
        await _recorder.cancel();
      } catch (_) {
        // Ignore cancel errors on stop race.
      }
      _deleteTempFile(path);
    }
  }

  Future<void> _sendVoiceRecording() async {
    if (!_recording) return;
    final messenger = ScaffoldMessenger.of(context);
    final elapsed = _recordingElapsed;
    final atCap = _recordingAtCap;
    final initialPath = _recordedPath;

    _stopRecordingMeters();

    if (!atCap && elapsed < voiceNoteMinDuration) {
      if (mounted) {
        setState(() {
          _recording = false;
          _recordingAtCap = false;
          _recordedPath = null;
          _recordingElapsed = Duration.zero;
          _recordingSamples.clear();
        });
      }
      try {
        await _recorder.cancel();
      } catch (_) {}
      _deleteTempFile(initialPath);
      if (mounted) {
        messenger.showSnackBar(
          const SnackBar(content: Text('Voice note is too short.')),
        );
      }
      return;
    }

    String? path = initialPath;
    if (!atCap) {
      try {
        path = await _recorder.stop() ?? initialPath;
      } catch (e) {
        if (mounted) {
          setState(() {
            _recording = false;
            _recordingAtCap = false;
            _recordedPath = null;
            _recordingElapsed = Duration.zero;
            _recordingSamples.clear();
          });
          messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
        }
        _deleteTempFile(initialPath);
        return;
      }
    }

    if (mounted) {
      setState(() {
        _recording = false;
        _recordingAtCap = false;
        _recordedPath = null;
        _recordingElapsed = Duration.zero;
        _recordingSamples.clear();
      });
    }
    if (path == null || !mounted) {
      _deleteTempFile(path);
      return;
    }

    try {
      final ok = await busy(
        context,
        'Sending voice note…',
        () => ref.read(facadeProvider).sendVoiceNote(widget.id, path!, ''),
      );
      if (ok && mounted) {
        _markReadNow();
      }
    } finally {
      _deleteTempFile(path);
    }
  }

  Future<void> _retry(Message m) async {
    final messenger = ScaffoldMessenger.of(context);
    try {
      await ref.read(facadeProvider).retry(widget.id, m.id);
    } catch (e) {
      messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
    }
  }

  Future<void> _react(Message m, String emoji) async {
    final messenger = ScaffoldMessenger.of(context);
    try {
      await ref.read(facadeProvider).react(widget.id, m.from, m.id, emoji);
    } catch (e) {
      if (mounted) {
        messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
      }
    }
  }

  Future<void> _messageActions(
    Message m,
    String senderLabel, {
    required bool canReact,
  }) async {
    unawaited(HapticFeedback.mediumImpact());
    final cachedPath = m.attachment?.localPath;
    final myReaction = m.reactions.where((r) => r.mine).firstOrNull?.emoji;
    final quickChoices = [
      if (myReaction != null && !quickReactionEmojis.contains(myReaction))
        myReaction,
      ...quickReactionEmojis.take(
        myReaction != null && !quickReactionEmojis.contains(myReaction)
            ? quickReactionEmojis.length - 1
            : quickReactionEmojis.length,
      ),
    ];
    final result = await showModalBottomSheet<({String action, String? emoji})>(
      context: context,
      builder: (context) {
        final scheme = Theme.of(context).colorScheme;
        return SafeArea(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              if (canReact) ...[
                Padding(
                  padding: const EdgeInsets.fromLTRB(
                    Space.m,
                    Space.m,
                    Space.m,
                    Space.s,
                  ),
                  child: SingleChildScrollView(
                    scrollDirection: Axis.horizontal,
                    child: Row(
                      key: const Key('quick reaction bar'),
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        for (final e in quickChoices) ...[
                          _QuickReactionButton(
                            key: ValueKey('quick react $e'),
                            emoji: e,
                            selected: e == myReaction,
                            onTap: () {
                              unawaited(HapticFeedback.selectionClick());
                              Navigator.of(context).pop((
                                action: 'react',
                                emoji: e == myReaction ? '' : e,
                              ));
                            },
                          ),
                          const SizedBox(width: Space.xs),
                        ],
                        Tooltip(
                          message: 'More reactions',
                          child: Material(
                            color: scheme.surfaceContainerHigh,
                            shape: const CircleBorder(),
                            child: InkWell(
                              key: const Key('more reactions'),
                              customBorder: const CircleBorder(),
                              onTap: () => Navigator.of(
                                context,
                              ).pop((action: 'pick_emoji', emoji: null)),
                              child: SizedBox(
                                width: 42,
                                height: 42,
                                child: Icon(
                                  Icons.add_reaction_outlined,
                                  size: 22,
                                  color: scheme.onSurfaceVariant,
                                ),
                              ),
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
                const Divider(height: 1),
              ],
              if (m.text.isNotEmpty)
                ListTile(
                  leading: const Icon(Icons.copy),
                  title: const Text('Copy'),
                  onTap: () =>
                      Navigator.of(context).pop((action: 'copy', emoji: null)),
                ),
              if (cachedPath != null)
                ListTile(
                  leading: const Icon(Icons.share),
                  title: Text(switch (m.attachment?.mediaKind) {
                    MediaKind.audio => 'Share voice note',
                    MediaKind.video => 'Share video',
                    _ => 'Share photo',
                  }),
                  onTap: () =>
                      Navigator.of(context).pop((action: 'share', emoji: null)),
                ),
              ListTile(
                leading: const Icon(Icons.info_outline),
                title: const Text('Message info'),
                onTap: () =>
                    Navigator.of(context).pop((action: 'info', emoji: null)),
              ),
              ListTile(
                leading: Icon(Icons.delete_outline, color: scheme.error),
                title: Text('Delete', style: TextStyle(color: scheme.error)),
                onTap: () => Navigator.of(
                  context,
                ).pop((action: 'delete', emoji: null)),
              ),
            ],
          ),
        );
      },
    );
    if (!mounted || result == null) return;
    final action = result.action;
    if (action == 'react' && result.emoji != null) {
      await _react(m, result.emoji!);
    } else if (action == 'pick_emoji') {
      final picked = await showEmojiPickerSheet(
        context,
        currentEmoji: myReaction,
        title: 'React with emoji',
        clearLabel: myReaction != null ? 'Remove reaction' : null,
      );
      if (picked != null && mounted) {
        await _react(m, picked);
      }
    } else if (action == 'copy') {
      copyText(context, m.text, 'Message');
    } else if (action == 'share' && cachedPath != null) {
      final messenger = ScaffoldMessenger.of(context);
      final shareCacheDir = ref.read(shareCacheDirProvider);
      String? exportedPath;
      try {
        final sharePath = cachedPath.toLowerCase().endsWith('.enc')
            ? exportedPath = await ref
                  .read(facadeProvider)
                  .exportAttachmentForShare((
                    conv: m.originTag,
                    sender: m.from,
                    messageId: m.id,
                  ))
            : cachedPath;
        await ref.read(shareFileProvider)(sharePath, null);
      } catch (e) {
        if (mounted) {
          messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
        }
      } finally {
        await VaultOrchestrator.cleanupShareExport(exportedPath, shareCacheDir);
      }
    } else if (action == 'info') {
      final peers = ref.read(peersProvider).value ?? const <Peer>[];
      final names = ref.read(namesProvider).value ?? const <String, String>{};
      await showMessageInfoSheet(
        context,
        message: m,
        senderLabel: senderLabel,
        names: names,
        peers: peers,
      );
    } else if (action == 'delete') {
      await _delete(m);
    }
  }

  Future<void> _showReactionsSheet(
    Message m, {
    required bool canReact,
    required String Function(String from) name,
    String? initialEmoji,
  }) async {
    final remove = await showModalBottomSheet<bool>(
      context: context,
      showDragHandle: true,
      isScrollControlled: true,
      builder: (_) => _ReactionsSheet(
        reactions: m.reactions,
        canReact: canReact,
        name: name,
        initialEmoji: initialEmoji,
      ),
    );
    if (remove == true && mounted) {
      await _react(m, '');
    }
  }

  Future<void> _delete(Message m) async {
    final sure = await confirmDestructive(
      context,
      title: 'Delete message?',
      body:
          'This removes the message from this device only. Other members may '
          'still have it.',
      action: 'Delete',
    );
    if (!sure || !mounted) return;
    final messenger = ScaffoldMessenger.of(context);
    try {
      await ref.read(facadeProvider).deleteMessage(m.originTag, m.from, m.id);
    } catch (e) {
      messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
    }
  }

  @override
  Widget build(BuildContext context) {
    final conv = _find(ref, widget.id);
    final peers = ref.watch(peersProvider).value ?? [];
    final names = ref.watch(namesProvider).value ?? const <String, String>{};
    final me = ref.watch(meProvider).value;
    final issuer = ref.watch(statusProvider.select((s) => s.value?.issuer));
    final scheme = Theme.of(context).colorScheme;
    final showFullRefusedBanner =
        conv != null &&
        conv.isAdmin &&
        !conv.closed &&
        conv.fullRefusedMailboxes.isNotEmpty;
    final showMailboxWaitingBanner =
        conv != null &&
        !showFullRefusedBanner &&
        conv.isAdmin &&
        !conv.closed &&
        conv.mailboxes.isNotEmpty &&
        (conv.unacked > 0 || conv.notDelivered > 0) &&
        conv.mailboxes.every((mb) => conv.unconfirmedMailboxes.contains(mb));
    return Scaffold(
      appBar: AppBar(
        title: conv == null
            ? const Text('')
            : InkWell(
                borderRadius: BorderRadius.circular(8),
                onTap: () => Navigator.of(context).push(
                  MaterialPageRoute(
                    builder: (_) => MembersScreen(id: widget.id),
                  ),
                ),
                child: Row(
                  children: [
                    ConversationAvatar(
                      conv,
                      peers: peers,
                      names: names,
                      me: me,
                      radius: 16,
                    ),
                    const SizedBox(width: Space.s),
                    Expanded(
                      child: Text(
                        convTitle(conv, peers: peers, names: names, me: me?.id),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                  ],
                ),
              ),
        actions: [
          if (conv != null && !conv.closed)
            IconButton(
              tooltip: 'Invite to conversation',
              icon: const Icon(Icons.qr_code),
              onPressed: () => Navigator.of(context).push(
                MaterialPageRoute(builder: (_) => ShareScreen(id: widget.id)),
              ),
            ),
          if (conv != null)
            IconButton(
              tooltip: 'Members',
              icon: const Icon(Icons.people),
              onPressed: () => Navigator.of(context).push(
                MaterialPageRoute(builder: (_) => MembersScreen(id: widget.id)),
              ),
            ),
        ],
      ),
      body: Column(
        children: [
          if (conv != null &&
              (conv.rejoining || (!conv.closed && conv.outOfSync)))
            _RejoinBanner(
              conv: conv,
              groupFull: _groupFull(ref, conv.id),
              onRejoin: () => busy(
                context,
                'Rejoining',
                () => ref.read(facadeProvider).rejoin(widget.id),
              ),
            ),
          if (conv != null && conv.pendingMigrations.isNotEmpty)
            _MigrationBanner(
              notice: conv.pendingMigrations.first,
              extraCount: conv.pendingMigrations.length - 1,
              senderName: displayName(
                conv.pendingMigrations.first.fromNode,
                members: [...conv.members, ...conv.pendingRehomeMembers],
                names: names,
                peers: peers,
                me: me,
              ),
              newAdminName: displayName(
                conv.pendingMigrations.first.newAdmin,
                members: [...conv.members, ...conv.pendingRehomeMembers],
                names: names,
                peers: peers,
                me: me,
              ),
              joining:
                  _joiningMigrationTag == conv.pendingMigrations.first.newTag,
              groupFull: _groupFull(ref, conv.pendingMigrations.first.newTag),
              onJoin: () async {
                final target = conv.pendingMigrations.first.newTag;
                final ok = await busy(
                  context,
                  'Joining replacement group',
                  () => ref
                      .read(facadeProvider)
                      .acceptMigration(widget.id, target),
                );
                if (ok && mounted) {
                  setState(() => _joiningMigrationTag = target);
                }
              },
              onDismiss: () async {
                final target = conv.pendingMigrations.first.newTag;
                final ok = await busy(
                  context,
                  'Dismissing',
                  () => ref
                      .read(facadeProvider)
                      .dismissMigration(widget.id, target),
                );
                if (ok && mounted && _joiningMigrationTag == target) {
                  setState(() => _joiningMigrationTag = null);
                }
              },
            ),
          if (showFullRefusedBanner)
            _MailboxFullBanner(
              mailboxes: conv.fullRefusedMailboxes,
              peers: peers,
              issuer: issuer,
              onOpenMailboxes: () => Navigator.of(context).push(
                MaterialPageRoute(
                  builder: (_) => GroupMailboxesScreen(id: widget.id),
                ),
              ),
              onDismiss: () => busy(
                context,
                'Dismissing',
                () => ref
                    .read(facadeProvider)
                    .dismissMailboxFullNotices(widget.id),
              ),
            )
          else if (showMailboxWaitingBanner)
            _MailboxWaitingBanner(
              onOpenMailboxes: () => Navigator.of(context).push(
                MaterialPageRoute(
                  builder: (_) => GroupMailboxesScreen(id: widget.id),
                ),
              ),
            ),
          Expanded(
            child: ref
                .watch(historyProvider(widget.id))
                .when(
                  skipLoadingOnReload: true,
                  loading: () => const LoadingState(),
                  error: (e, _) => ErrorState(
                    e,
                    onRetry: () => ref.invalidate(historyProvider(widget.id)),
                  ),
                  data: (msgs) {
                    if (msgs.isEmpty) {
                      return conv?.closed == true
                          ? const Center(child: Text('No saved messages'))
                          : const EmptyState(
                              key: Key('no messages'),
                              icon: Icons.chat_bubble_outline,
                              title: 'No messages yet',
                              body: 'Say hello.',
                            );
                    }
                    final participants = <String>{
                      ...?conv?.members,
                      ...?conv?.pendingRehomeMembers,
                      for (final m in msgs)
                        if (m.systemDivider == null) m.from,
                    }.toList();
                    final otherCount = participants
                        .where((p) => p != me?.id)
                        .length;
                    return _history(
                      msgs,
                      // Names say who wrote only where more than one
                      // other could have (including stitched/pending members).
                      group: otherCount > 1,
                      canRetry: conv != null && !conv.closed,
                      canReact: conv != null && !conv.closed && !conv.leaving,
                      convClosed: conv?.closed == true,
                      name: (from) => displayName(
                        from,
                        members: participants,
                        names: names,
                        peers: peers,
                        me: me,
                      ),
                    );
                  },
                ),
          ),
          if (conv != null)
            SafeArea(
              child: Padding(
                padding: const EdgeInsets.all(Space.s),
                child: conv.closed
                    ? conv.isAdmin
                          ? Row(
                              children: [
                                const Expanded(
                                  child: Text(
                                    'Read-only history from a restored backup.',
                                  ),
                                ),
                                const SizedBox(width: Space.s),
                                FilledButton.tonalIcon(
                                  key: const Key('rehome archived button'),
                                  icon: const Icon(
                                    Icons.move_up_outlined,
                                    size: 18,
                                  ),
                                  label: const Text('Move to new group…'),
                                  onPressed: () => _rehomeArchivedConversation(
                                    context,
                                    ref,
                                    conv,
                                  ),
                                ),
                              ],
                            )
                          : Text(
                              conv.rejoining
                                  ? 'This conversation is closed until the admin lets you back in. You can still read its history.'
                                  : 'This conversation is closed. You can still read its history.',
                            )
                    : _recording
                  ? VoiceRecordingBar(
                      elapsed: _recordingElapsed,
                      samples: _recordingSamples,
                      atCap: _recordingAtCap,
                      onCancel: _cancelVoiceRecording,
                      onSend: _sendVoiceRecording,
                    )
                  : Row(
                      children: [
                        IconButton(
                          key: const Key('attach media'),
                          tooltip: 'Attach photo or video',
                          icon: const Icon(Icons.add_photo_alternate_outlined),
                          onPressed: () => _attachMedia(conv),
                        ),
                        Expanded(
                          child: TextField(
                            key: const Key('compose'),
                            controller: _text,
                            enableIMEPersonalizedLearning: false,
                            decoration: InputDecoration(
                              hintText: 'Message',
                              filled: true,
                              fillColor: scheme.surfaceContainerHigh,
                              isDense: true,
                              contentPadding: const EdgeInsets.symmetric(
                                horizontal: Space.l,
                                vertical: Space.m,
                              ),
                              border: OutlineInputBorder(
                                borderRadius: BorderRadius.circular(24),
                                borderSide: BorderSide.none,
                              ),
                            ),
                            onSubmitted: (_) => _send(),
                          ),
                        ),
                        const SizedBox(width: Space.xs),
                        ValueListenableBuilder(
                          valueListenable: _text,
                          builder: (context, v, _) => v.text.trim().isEmpty
                              ? IconButton.filledTonal(
                                  key: const Key('record voice'),
                                  tooltip: 'Record voice note',
                                  icon: const Icon(Icons.mic),
                                  onPressed: () => _startVoiceRecording(conv),
                                )
                              : IconButton.filled(
                                  tooltip: 'Send',
                                  icon: const Icon(Icons.send),
                                  onPressed: _send,
                                ),
                        ),
                      ],
                    ),
            ),
          ),
        ],
      ),
    );
  }

  /// [msgs], oldest first, as bubbles grouped in runs under day
  /// separators, newest at the bottom; [name] names a sender.
  Widget _history(
    List<Message> msgs, {
    required bool group,
    required bool canRetry,
    required bool canReact,
    required bool convClosed,
    required String Function(String from) name,
  }) {
    final now = DateTime.now();
    final h24 = use24h(context);
    bool dividerAbove(Message m) => messageKey(m) == _newFrom;
    final rows = <Widget>[];
    DateTime? lastDay;
    for (var i = 0; i < msgs.length; i++) {
      final m = msgs[i];
      if (m.systemDivider != null) {
        final adminLabel = m.mine ? 'you are' : '${name(m.from)} is';
        rows.add(
          _MovedDivider(
            key: ValueKey('moved ${m.originTag}'),
            label: 'Group moved — $adminLabel now admin',
          ),
        );
        continue;
      }
      final at = localTime(m.atS.toInt());
      final prev = i == 0 ? null : msgs[i - 1];
      final next = i + 1 == msgs.length ? null : msgs[i + 1];
      final newDay =
          lastDay == null ||
          lastDay.year != at.year ||
          lastDay.month != at.month ||
          lastDay.day != at.day;
      if (newDay) rows.add(_DaySeparator(dayLabel(at, now)));
      lastDay = at;
      if (dividerAbove(m)) rows.add(const _NewMessages());
      final layout = bubbleLayout(
        m,
        prev: prev,
        next: next,
        dividerBefore: dividerAbove(m),
        dividerAfter: next != null && dividerAbove(next),
      );
      final firstOfRun =
          layout.position == RunPosition.only ||
          layout.position == RunPosition.first;
      final who = m.mine ? 'You' : name(m.from);
      final canReactMsg = canReact && m.originTag == widget.id;
      rows.add(
        _Bubble(
          m,
          key: ValueKey('bubble ${messageKey(m)}'),
          convId: widget.id,
          convClosed: convClosed,
          layout: layout,
          who: who,
          showSender: group && !m.mine && firstOfRun,
          time: clockText(at, h24: h24),
          onRetry:
              canRetry &&
                  m.originTag == widget.id &&
                  m.delivery == 'not_delivered'
              ? () => _retry(m)
              : null,
          onLongPress: () => _messageActions(m, who, canReact: canReactMsg),
          onLinkTap: (link) => confirmAndOpenLink(context, ref, link),
          onReactionTap: (emoji) => _showReactionsSheet(
            m,
            canReact: canReactMsg,
            name: name,
            initialEmoji: emoji,
          ),
        ),
      );
    }
    return ListView(
      reverse: true,
      padding: const EdgeInsets.all(Space.s),
      children: rows.reversed.toList(),
    );
  }
}

/// Above the first message that was unread when the screen opened.
class _NewMessages extends StatelessWidget {
  const _NewMessages();

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final color = theme.colorScheme.primary;
    return Padding(
      key: const Key('new messages'),
      padding: const EdgeInsets.symmetric(vertical: Space.s),
      child: Row(
        children: [
          Expanded(child: Divider(color: color)),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: Space.s),
            child: Text(
              'New messages',
              style: theme.textTheme.labelMedium?.copyWith(color: color),
            ),
          ),
          Expanded(child: Divider(color: color)),
        ],
      ),
    );
  }
}

/// The day the messages below it were sent or received on.
class _DaySeparator extends StatelessWidget {
  const _DaySeparator(this.label);

  final String label;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Center(
      child: Container(
        margin: const EdgeInsets.symmetric(vertical: Space.m),
        padding: const EdgeInsets.symmetric(
          horizontal: Space.m,
          vertical: Space.xs,
        ),
        decoration: BoxDecoration(
          color: theme.colorScheme.surfaceContainerHighest,
          borderRadius: BorderRadius.circular(12),
        ),
        child: Text(
          label,
          style: theme.textTheme.labelMedium?.copyWith(
            color: theme.colorScheme.onSurfaceVariant,
          ),
        ),
      ),
    );
  }
}

/// One message: own on the right, others on the left, its corners and
/// spacing by its place in its run; the sender ([who]) on top when
/// [showSender], its time and (own) delivery state under it as [layout]
/// says. To a screen reader it is one item that always says who, when and
/// the delivery state.
class _Bubble extends StatelessWidget {
  const _Bubble(
    this.m, {
    super.key,
    required this.convId,
    required this.convClosed,
    required this.layout,
    required this.who,
    required this.showSender,
    required this.time,
    required this.onRetry,
    required this.onLongPress,
    required this.onLinkTap,
    required this.onReactionTap,
  });

  final Message m;
  final String convId;
  final bool convClosed;
  final BubbleLayout layout;
  final String who;
  final bool showSender;
  final String time;
  final VoidCallback? onRetry;
  final VoidCallback onLongPress;
  final void Function(MessageLink link) onLinkTap;
  final void Function(String emoji) onReactionTap;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final jumboSize = m.attachment == null && m.systemDivider == null
        ? jumboEmojiFontSize(m.text)
        : null;
    final isJumbo = jumboSize != null;
    final (bg, fg) = m.mine
        ? (scheme.primaryContainer, scheme.onPrimaryContainer)
        : (scheme.surfaceContainerHigh, scheme.onSurface);
    final meta = theme.textTheme.labelSmall?.copyWith(
      color: isJumbo ? scheme.onSurfaceVariant : fg.withValues(alpha: 0.7),
    );
    final radius = bubbleRadius(layout.position, mine: m.mine);
    final firstOfRun =
        layout.position == RunPosition.only ||
        layout.position == RunPosition.first;
    final delivery = m.delivery == null
        ? null
        : deliveryLabel(m.delivery!, canRetry: onRetry != null);
    final mediaLabel = switch (m.attachment?.mediaKind) {
      MediaKind.photo => 'Photo',
      MediaKind.audio => 'Voice note',
      MediaKind.video => 'Video',
      null => null,
    };
    final attachmentMessage = (
      conv: m.originTag,
      sender: m.from,
      messageId: m.id,
    );
    final isLegacyUncached =
        (m.originTag != convId || convClosed) &&
        m.attachment?.localPath == null;
    final reactionGroups = groupReactions(m.reactions);
    final reactionsLabel = reactionGroups.isEmpty
        ? null
        : 'Reactions: ${reactionGroups.map((g) => g.items.length > 1 ? '${g.emoji} ${g.items.length}' : g.emoji).join(', ')}';
    return Align(
      alignment: m.mine ? Alignment.centerRight : Alignment.centerLeft,
      child: ConstrainedBox(
        constraints: BoxConstraints(
          maxWidth: MediaQuery.sizeOf(context).width * 0.78,
        ),
        child: Padding(
          padding: EdgeInsets.only(top: firstOfRun ? Space.s : 2),
          child: Column(
            crossAxisAlignment: m.mine
                ? CrossAxisAlignment.end
                : CrossAxisAlignment.start,
            mainAxisSize: MainAxisSize.min,
            children: [
              Semantics(
                container: true,
                excludeSemantics: true,
                label: [
                  who,
                  ?mediaLabel,
                  if (m.text.isNotEmpty || mediaLabel == null) m.text,
                  time,
                  ?delivery,
                  ?reactionsLabel,
                ].join(', '),
                button: onRetry != null,
                onTap: onRetry,
                onTapHint: onRetry == null ? null : 'retry',
                onLongPress: onLongPress,
                onLongPressHint: 'message options',
                child: Material(
                  color: isJumbo ? Colors.transparent : bg,
                  borderRadius: radius,
                  child: InkWell(
                    borderRadius: radius,
                    onTap: onRetry,
                    onLongPress: onLongPress,
                    child: Padding(
                      padding: isJumbo
                          ? const EdgeInsets.symmetric(
                              horizontal: Space.xs,
                              vertical: 2,
                            )
                          : const EdgeInsets.symmetric(
                              horizontal: Space.m,
                              vertical: Space.s,
                            ),
                      child: IntrinsicWidth(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          children: [
                            if (showSender)
                              Text(
                                who,
                                style: theme.textTheme.labelMedium?.copyWith(
                                  color: scheme.primary,
                                ),
                              ),
                            if (m.attachment case final att?) ...[
                              if (showSender) const SizedBox(height: Space.xs),
                              if (isLegacyUncached)
                                _LegacyMediaUnavailable(
                                  att.mediaKind,
                                  color: fg,
                                )
                              else if (att.mediaKind == MediaKind.audio)
                                VoiceNoteBubbleContent(
                                  key: ValueKey(attachmentMessage),
                                  message: attachmentMessage,
                                  mine: m.mine,
                                  attachment: att,
                                )
                              else if (att.mediaKind == MediaKind.video)
                                VideoBubbleContent(
                                  key: ValueKey(attachmentMessage),
                                  message: attachmentMessage,
                                  senderLabel: who,
                                  timeLabel: time,
                                  caption: m.text,
                                  attachment: att,
                                )
                              else
                                PhotoBubbleContent(
                                  key: ValueKey(attachmentMessage),
                                  message: attachmentMessage,
                                  senderLabel: who,
                                  timeLabel: time,
                                  caption: m.text,
                                  attachment: att,
                                ),
                            ],
                            if (m.text.isNotEmpty || m.attachment == null) ...[
                              if (m.attachment != null)
                                const SizedBox(height: Space.xs),
                              if (isJumbo)
                                Text(
                                  m.text.trim(),
                                  key: ValueKey('jumbo emoji ${messageKey(m)}'),
                                  textAlign: m.mine
                                      ? TextAlign.end
                                      : TextAlign.start,
                                  style: TextStyle(
                                    fontSize: jumboSize,
                                    height: 1.15,
                                  ),
                                )
                              else
                                _BubbleText(
                                  text: m.text,
                                  color: fg,
                                  onLinkTap: onLinkTap,
                                ),
                            ],
                            if (layout.showTime) ...[
                              const SizedBox(height: 2),
                              // A Row, not a Wrap: IntrinsicWidth counts a
                              // Row's gap, so time and label stay on one line.
                              Row(
                                mainAxisAlignment: MainAxisAlignment.end,
                                children: [
                                  Text(time, style: meta),
                                  if (layout.showLabel && delivery != null) ...[
                                    const SizedBox(width: Space.s),
                                    Flexible(
                                      child: Text(
                                        delivery,
                                        style: m.delivery == 'not_delivered'
                                            ? meta?.copyWith(
                                                color: scheme.error,
                                              )
                                            : meta,
                                      ),
                                    ),
                                  ],
                                ],
                              ),
                            ],
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
              ),
              if (reactionGroups.isNotEmpty)
                Padding(
                  padding: const EdgeInsets.only(top: Space.xs, bottom: 2),
                  child: Wrap(
                    alignment: m.mine ? WrapAlignment.end : WrapAlignment.start,
                    spacing: Space.xs,
                    runSpacing: Space.xs,
                    children: [
                      for (final g in reactionGroups)
                        _ReactionPill(
                          key: ValueKey(
                            'reaction pill ${messageKey(m)} ${g.emoji}',
                          ),
                          group: g,
                          onTap: () => onReactionTap(g.emoji),
                        ),
                    ],
                  ),
                ),
            ],
          ),
        ),
      ),
    );
  }
}

class _QuickReactionButton extends StatelessWidget {
  const _QuickReactionButton({
    super.key,
    required this.emoji,
    required this.selected,
    required this.onTap,
  });

  final String emoji;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Semantics(
      button: true,
      selected: selected,
      label: selected ? 'Remove $emoji reaction' : 'React with $emoji',
      child: Material(
        color: selected
            ? scheme.primaryContainer
            : scheme.surfaceContainerHigh,
        shape: CircleBorder(
          side: selected
              ? BorderSide(color: scheme.primary, width: 1.5)
              : BorderSide.none,
        ),
        child: InkWell(
          customBorder: const CircleBorder(),
          onTap: onTap,
          child: SizedBox(
            width: 42,
            height: 42,
            child: Center(
              child: CenteredEmoji(emoji, size: 22, maxWidth: 34),
            ),
          ),
        ),
      ),
    );
  }
}

class _ReactionPill extends StatelessWidget {
  const _ReactionPill({super.key, required this.group, required this.onTap});

  final ReactionGroup group;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final count = group.items.length;
    return Semantics(
      button: true,
      label:
          '${group.emoji} reaction, ${count == 1 ? '1 person' : '$count people'}',
      hint: 'View who reacted',
      child: Material(
        color: group.includesMe
            ? scheme.primaryContainer
            : scheme.surfaceContainerHighest,
        shape: StadiumBorder(
          side: BorderSide(
            color: group.includesMe ? scheme.primary : scheme.outlineVariant,
            width: group.includesMe ? 1.25 : 1,
          ),
        ),
        child: InkWell(
          customBorder: const StadiumBorder(),
          onTap: onTap,
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 88),
            child: Padding(
              padding: const EdgeInsets.symmetric(
                horizontal: Space.s,
                vertical: 3,
              ),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Flexible(
                    child: Text(
                      group.emoji,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(fontSize: 15, height: 1.1),
                    ),
                  ),
                  if (count > 1) ...[
                    const SizedBox(width: 4),
                    Text(
                      '$count',
                      style: theme.textTheme.labelSmall?.copyWith(
                        color: group.includesMe
                            ? scheme.onPrimaryContainer
                            : scheme.onSurfaceVariant,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _ReactionsSheet extends StatefulWidget {
  const _ReactionsSheet({
    required this.reactions,
    required this.canReact,
    required this.name,
    this.initialEmoji,
  });

  final List<Reaction> reactions;
  final bool canReact;
  final String Function(String from) name;
  final String? initialEmoji;

  @override
  State<_ReactionsSheet> createState() => _ReactionsSheetState();
}

class _ReactionsSheetState extends State<_ReactionsSheet> {
  String? _filter;

  @override
  void initState() {
    super.initState();
    final groups = groupReactions(widget.reactions);
    if (groups.length > 1 &&
        widget.initialEmoji != null &&
        groups.any((g) => g.emoji == widget.initialEmoji)) {
      _filter = widget.initialEmoji;
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final groups = groupReactions(widget.reactions);
    final shown = _filter == null
        ? widget.reactions
        : widget.reactions.where((r) => r.emoji == _filter).toList();
    return SafeArea(
      child: ConstrainedBox(
        constraints: BoxConstraints(
          maxHeight: MediaQuery.sizeOf(context).height * 0.6,
        ),
        child: Column(
          key: const Key('reactions sheet'),
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(Space.l, 0, Space.l, Space.s),
              child: Text(
                'Reactions (${widget.reactions.length})',
                style: theme.textTheme.titleMedium,
              ),
            ),
            if (groups.length > 1)
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                padding: const EdgeInsets.fromLTRB(
                  Space.l,
                  0,
                  Space.l,
                  Space.s,
                ),
                child: Row(
                  children: [
                    FilterChip(
                      key: const Key('reaction filter all'),
                      selected: _filter == null,
                      showCheckmark: false,
                      label: Text('All ${widget.reactions.length}'),
                      onSelected: (_) => setState(() => _filter = null),
                    ),
                    for (final g in groups) ...[
                      const SizedBox(width: Space.xs),
                      FilterChip(
                        key: ValueKey('reaction filter ${g.emoji}'),
                        selected: _filter == g.emoji,
                        showCheckmark: false,
                        label: Text('${g.emoji} ${g.items.length}'),
                        onSelected: (_) => setState(() => _filter = g.emoji),
                      ),
                    ],
                  ],
                ),
              ),
            Flexible(
              child: ListView.builder(
                shrinkWrap: true,
                padding: const EdgeInsets.only(bottom: Space.m),
                itemCount: shown.length,
                itemBuilder: (context, i) {
                  final r = shown[i];
                  final label = r.mine ? 'You' : widget.name(r.from);
                  final removable = r.mine && widget.canReact;
                  return ListTile(
                    key: ValueKey('reactor ${r.from}'),
                    leading: MemberAvatar(id: r.from, label: label),
                    title: Text(label),
                    subtitle: removable ? const Text('Tap to remove') : null,
                    trailing: CenteredEmoji(r.emoji, size: 22, maxWidth: 64),
                    onTap: removable
                        ? () => Navigator.of(context).pop(true)
                        : null,
                  );
                },
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Renders a bubble's message text with clickable underlined links for
/// explicit `http(s)://`, `geo:`, and GPS coordinate spans, owning and
/// disposing its [TapGestureRecognizer]s cleanly.
class _BubbleText extends StatefulWidget {
  const _BubbleText({
    required this.text,
    required this.color,
    required this.onLinkTap,
  });

  final String text;
  final Color color;
  final void Function(MessageLink link) onLinkTap;

  @override
  State<_BubbleText> createState() => _BubbleTextState();
}

class _BubbleTextState extends State<_BubbleText> {
  late List<TextSegment> _segments;
  final List<TapGestureRecognizer> _recognizers = [];

  @override
  void initState() {
    super.initState();
    _rebuild();
  }

  @override
  void didUpdateWidget(_BubbleText oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.text != widget.text ||
        oldWidget.onLinkTap != widget.onLinkTap) {
      _disposeRecognizers();
      _rebuild();
    }
  }

  void _rebuild() {
    _segments = parseMessageSpans(widget.text);
    for (final s in _segments) {
      final link = s.link;
      if (link != null) {
        _recognizers.add(
          TapGestureRecognizer()..onTap = () => widget.onLinkTap(link),
        );
      }
    }
  }

  void _disposeRecognizers() {
    for (final r in _recognizers) {
      r.dispose();
    }
    _recognizers.clear();
  }

  @override
  void dispose() {
    _disposeRecognizers();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final baseStyle = TextStyle(color: widget.color);
    if (_recognizers.isEmpty) {
      return Text(widget.text, style: baseStyle);
    }
    final linkStyle = baseStyle.copyWith(
      decoration: TextDecoration.underline,
      decorationColor: widget.color,
    );
    var rec = 0;
    return Text.rich(
      TextSpan(
        style: baseStyle,
        children: [
          for (final s in _segments)
            if (s.link == null)
              TextSpan(text: s.text)
            else
              TextSpan(
                text: s.text,
                style: linkStyle,
                recognizer: _recognizers[rec++],
              ),
        ],
      ),
    );
  }
}

/// Shares [text] by the platform's share sheet; on iPad it points at
/// [origin], the button's box in global coordinates.
typedef ShareText = Future<void> Function(
  String text,
  Rect? origin, {
  String? subject,
});

/// The platform share sheet (share_plus); tests override it.
final shareProvider = Provider<ShareText>(
  (_) =>
      (text, origin, {subject}) => SharePlus.instance.share(
        ShareParams(
          text: text,
          subject: subject ?? inviteShareSubject,
          sharePositionOrigin: origin,
        ),
      ),
);

/// What sharing an invite sends: the bare invite, so that copying the
/// received message and pasting it into "Conversation invite" works (chat
/// apps copy a whole message). What it is goes in the subject, which email
/// shows.
String inviteShareText(String offer) => offer;

/// The share subject of an invite.
const inviteShareSubject = 'Join my Tycus conversation';

/// An invite to the conversation (an offer), as a QR code to scan, and to
/// copy or share as text.
class ShareScreen extends ConsumerStatefulWidget {
  const ShareScreen({super.key, required this.id});

  final String id;

  @override
  ConsumerState<ShareScreen> createState() => _ShareState();
}

class _ShareState extends ConsumerState<ShareScreen> {
  bool _newToNetwork = false;
  int _ttlS = 3600;
  late Future<String> _offer = _make();
  VoidCallback? _releasePrivacy;

  @override
  void initState() {
    super.initState();
    _releasePrivacy = ref
        .read(screenPrivacyGuardProvider)
        .enterSensitiveScreen();
  }

  @override
  void dispose() {
    _releasePrivacy?.call();
    _releasePrivacy = null;
    super.dispose();
  }

  Future<String> _make() => _newToNetwork
      ? ref.read(facadeProvider).networkInvite(_ttlS, conv: widget.id)
      : ref.read(facadeProvider).offer(widget.id);

  /// Opens the share sheet for [offer], from the button in [context].
  Future<void> _share(BuildContext context, String offer) async {
    final messenger = ScaffoldMessenger.of(context);
    final box = context.findRenderObject() as RenderBox?;
    final origin = box == null || !box.hasSize
        ? null
        : box.localToGlobal(Offset.zero) & box.size;
    try {
      await ref.read(shareProvider)(inviteShareText(offer), origin);
    } catch (e) {
      messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
    }
  }

  @override
  Widget build(BuildContext context) {
    final conv = _find(ref, widget.id);
    final canInvite =
        (ref.watch(statusProvider).value?.canInvite ?? false) &&
        (conv?.isAdmin ?? false);
    final showNetworkMode = canInvite && _newToNetwork;
    return Scaffold(
      appBar: AppBar(
        title: Text(switch (conv) {
          final c? =>
            'Invite to “${convTitle(c, peers: ref.watch(peersProvider).value ?? const [], names: ref.watch(namesProvider).value ?? const {}, me: ref.watch(meProvider).value?.id)}”',
          null => 'Invite to conversation',
        }),
      ),
      body: ListView(
        padding: const EdgeInsets.all(Space.xl),
        children: [
          if (conv != null && conv.isAdmin) GroupFullNotice(conv),
          if (canInvite) ...[
            SegmentedButton<bool>(
              key: const Key('share mode toggle'),
              segments: const [
                ButtonSegment<bool>(
                  value: false,
                  label: Text('Existing member'),
                ),
                ButtonSegment<bool>(value: true, label: Text('New to network')),
              ],
              selected: {_newToNetwork},
              showSelectedIcon: false,
              onSelectionChanged: (sel) {
                final next = sel.first;
                if (next == _newToNetwork) return;
                setState(() {
                  _newToNetwork = next;
                  _offer = _make();
                });
              },
            ),
            if (showNetworkMode) ...[
              const SizedBox(height: Space.m),
              InviteTtlPicker(
                key: const Key('share ttl picker'),
                selected: _ttlS,
                onChanged: (next) => setState(() {
                  _ttlS = next;
                  _offer = _make();
                }),
              ),
            ],
            const SizedBox(height: Space.l),
          ],
          FutureBuilder<String>(
            future: _offer,
            builder: (context, snap) {
              // Waiting first: a retry's snapshot still holds the last error.
              if (snap.connectionState != ConnectionState.done) {
                return const Padding(
                  padding: EdgeInsets.symmetric(vertical: Space.xl),
                  child: LoadingState(),
                );
              }
              if (snap.hasError) {
                return ErrorState(
                  snap.error!,
                  onRetry: () => setState(() {
                    _offer = _make();
                  }),
                );
              }
              final offer = snap.data!;
              return Column(
                children: [
                  Center(
                    child: QrImageView(
                      data: offer,
                      size: 280,
                      // Light in both themes: scanners want dark modules on light.
                      backgroundColor: Colors.white,
                    ),
                  ),
                  const SizedBox(height: Space.l),
                  Text(
                    showNetworkMode
                        ? 'Single-use invitation to join this network and this '
                              'conversation in one scan. Works for '
                              '${inviteTtlPhrase(_ttlS)}.'
                        : 'Someone on the same network scans this code, or '
                              'pastes the invite, to ask to join. It works for '
                              '24 hours.',
                    textAlign: TextAlign.center,
                    style: Theme.of(context).textTheme.bodyMedium,
                  ),
                  const SizedBox(height: Space.l),
                  Wrap(
                    alignment: WrapAlignment.center,
                    spacing: Space.s,
                    runSpacing: Space.s,
                    children: [
                      OutlinedButton.icon(
                        icon: const Icon(Icons.copy),
                        label: const Text('Copy'),
                        onPressed: () => copySensitiveText(
                          context,
                          offer,
                          'Invite',
                          ttlSeconds: inviteClipboardTtlSeconds,
                        ),
                      ),
                      Builder(
                        builder: (context) => FilledButton.icon(
                          icon: const Icon(Icons.share),
                          label: const Text('Share'),
                          onPressed: () => _share(context, offer),
                        ),
                      ),
                      if (showNetworkMode)
                        TextButton.icon(
                          key: const Key('share regenerate'),
                          icon: const Icon(Icons.refresh),
                          label: const Text('Regenerate'),
                          onPressed: () => setState(() {
                            _offer = _make();
                          }),
                        ),
                    ],
                  ),
                ],
              );
            },
          ),
        ],
      ),
    );
  }
}

/// Lowercased display names shared by two or more distinct members of
/// [members] (excluding unnamed members), mapped to the first seen display
/// spelling.
Map<String, String> duplicateMemberNames(
  List<String> members, {
  required Map<String, String> names,
  required List<Peer> peers,
  required Me me,
}) {
  final seen = <String, String>{};
  final counts = <String, int>{};
  for (final id in members.toSet()) {
    final label = id == me.id ? me.name : chatName(id, names, peers);
    if (label == null || label.isEmpty) continue;
    final key = label.toLowerCase();
    seen.putIfAbsent(key, () => label);
    counts[key] = (counts[key] ?? 0) + 1;
  }
  return {
    for (final e in seen.entries)
      if ((counts[e.key] ?? 0) > 1) e.key: e.value,
  };
}

/// Activity subtitle for a non-self member in [MembersScreen].
String memberActivityText(
  MemberInfo info, {
  required DateTime now,
  String? ageHint,
}) {
  final base = info.lastActiveS == null
      ? 'No messages yet'
      : lastActiveLabel(localTime(info.lastActiveS!.toInt()), now);
  return ageHint == null ? base : '$base · $ageHint';
}

/// The members; the admin removes, anyone leaves, and an out-of-sync member
/// rejoins.
class MembersScreen extends ConsumerWidget {
  const MembersScreen({super.key, required this.id});

  final String id;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final conv = _find(ref, id);
    final peers = ref.watch(peersProvider).value ?? [];
    final names = ref.watch(namesProvider).value ?? const <String, String>{};
    final me = ref.watch(meProvider).value;
    final issuer = ref.watch(statusProvider.select((s) => s.value?.issuer));
    final f = ref.read(facadeProvider);
    if (conv == null || me == null) {
      final convs = ref.watch(conversationsProvider).value;
      final replacement = convs
          ?.where((c) => c.replacesTag == id || c.ancestorTags.contains(id))
          .firstOrNull;
      if (replacement != null && _locallyRehomingTag != id) {
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (!context.mounted) return;
          final route = ModalRoute.of(context);
          if (route == null || !route.isCurrent) return;
          _openReplacementConversation(context, replacement.id);
        });
      }
      return Scaffold(
        appBar: AppBar(title: const Text('Members')),
        body: const LoadingState(),
      );
    }
    final theme = Theme.of(context);
    final now = DateTime.now();
    final title = convTitle(conv, peers: peers, names: names, me: me.id);
    final infoById = {for (final info in conv.memberInfo) info.id: info};
    final dupNames = duplicateMemberNames(
      conv.members,
      names: names,
      peers: peers,
      me: me,
    );

    // Group members sharing a duplicate display name so the admin can compare
    // join epochs and spot the older (reinstalled) ghost device.
    final dupEpochs = <String, List<BigInt>>{};
    for (final m in conv.members) {
      final label = m == me.id ? me.name : chatName(m, names, peers);
      if (label == null) continue;
      final key = label.toLowerCase();
      if (!dupNames.containsKey(key)) continue;
      final ep = infoById[m]?.joinedEpoch;
      if (ep != null) {
        (dupEpochs[key] ??= []).add(ep);
      }
    }

    String? ageHintFor(String m) {
      final label = m == me.id ? me.name : chatName(m, names, peers);
      if (label == null) return null;
      final key = label.toLowerCase();
      final epochs = dupEpochs[key];
      final ep = infoById[m]?.joinedEpoch;
      if (epochs == null || ep == null || epochs.length < 2) return null;
      final minEp = epochs.reduce((a, b) => a < b ? a : b);
      final maxEp = epochs.reduce((a, b) => a > b ? a : b);
      if (minEp == maxEp) return null;
      if (ep < maxEp) return 'Older device';
      return 'Newer device';
    }

    return Scaffold(
      appBar: AppBar(title: const Text('Members')),
      body: ListView(
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(
              Space.l,
              Space.l,
              Space.l,
              Space.m,
            ),
            child: Column(
              children: [
                ConversationAvatar(
                  conv,
                  peers: peers,
                  names: names,
                  me: me,
                  radius: 36,
                ),
                const SizedBox(height: Space.m),
                Text(
                  title,
                  key: const Key('members subtitle'),
                  textAlign: TextAlign.center,
                  style: theme.textTheme.titleLarge,
                ),
                const SizedBox(height: Space.xs),
                Text(
                  countText(conv.members.length, 'member'),
                  style: theme.textTheme.bodyMedium?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
                Text(
                  conv.postQuantum
                      ? 'Post-quantum encryption, up to $postQuantumMaxMembers people'
                      : 'Standard encryption',
                  key: const Key('group type'),
                  textAlign: TextAlign.center,
                  style: theme.textTheme.bodyMedium?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
                if (conv.isAdmin && !conv.closed) ...[
                  const SizedBox(height: Space.s),
                  TextButton.icon(
                    key: const Key('edit group meta'),
                    icon: const Icon(Icons.edit_outlined, size: 18),
                    label: const Text('Edit'),
                    onPressed: () async {
                      final res = await showGroupMetaDialog(
                        context,
                        title: 'Edit conversation',
                        submitLabel: 'Save',
                        initialName: conv.name,
                        initialAvatar: conv.avatar,
                        previewId: conv.id,
                      );
                      if (res == null || !context.mounted) return;
                      await busy(
                        context,
                        'Saving',
                        () => f.setGroupMeta(id, res.name, avatar: res.avatar),
                      );
                    },
                  ),
                ],
              ],
            ),
          ),
          if (conv.isAdmin && !conv.closed && dupNames.isNotEmpty)
            Padding(
              padding: const EdgeInsets.fromLTRB(Space.l, 0, Space.l, Space.m),
              child: Container(
                key: const Key('duplicate members banner'),
                padding: const EdgeInsets.all(Space.m),
                decoration: BoxDecoration(
                  color: theme.colorScheme.secondaryContainer,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Icon(
                      Icons.warning_amber_rounded,
                      size: 20,
                      color: theme.colorScheme.onSecondaryContainer,
                    ),
                    const SizedBox(width: Space.s),
                    Expanded(
                      child: Text(
                        dupNames.length == 1
                            ? 'Multiple members share the name ‘${dupNames.values.first}’. '
                                  'If someone reinstalled without a backup, remove the older entry.'
                            : 'Multiple members share a display name. '
                                  'If someone reinstalled without a backup, remove the older entry.',
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: theme.colorScheme.onSecondaryContainer,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          const Divider(),
          for (final m in conv.members)
            Builder(
              builder: (context) {
                final info = m == me.id ? null : infoById[m];
                final ageHint = m == me.id ? null : ageHintFor(m);
                final activity = info == null
                    ? null
                    : memberActivityText(info, now: now, ageHint: ageHint);
                final isOlderDuplicate = ageHint == 'Older device';
                return ListTile(
                  key: ValueKey('member $m'),
                  leading: MemberAvatar(
                    id: m,
                    label: displayName(
                      m,
                      members: conv.members,
                      names: names,
                      peers: peers,
                      me: me,
                    ),
                  ),
                  title: Row(
                    children: [
                      Flexible(
                        child: Text(
                          memberName(
                            m,
                            peers,
                            me,
                            names: names,
                            members: conv.members,
                          ),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                      if (m == conv.admin) ...[
                        const SizedBox(width: Space.s),
                        const _AdminLabel(),
                      ],
                    ],
                  ),
                  subtitle: activity == null
                      ? Text(shortId(m), style: monoStyle(context))
                      : Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(shortId(m), style: monoStyle(context)),
                            Text(
                              activity,
                              style: theme.textTheme.bodySmall?.copyWith(
                                color: isOlderDuplicate
                                    ? theme.colorScheme.error
                                    : theme.colorScheme.onSurfaceVariant,
                              ),
                            ),
                          ],
                        ),
                  trailing: conv.isAdmin && !conv.closed && m != me.id
                      ? IconButton(
                          tooltip: 'Remove',
                          icon: const Icon(Icons.person_remove),
                          onPressed: () async {
                            final deviceLine = activity == null
                                ? 'Device ${shortId(m)}'
                                : 'Device ${shortId(m)} · $activity';
                            final sure = await confirmDestructive(
                              context,
                              title:
                                  'Remove ${memberName(m, peers, me, names: names, members: conv.members)}?',
                              body:
                                  '$deviceLine\n\n'
                                  "They won't get new messages in this "
                                  'conversation.',
                              action: 'Remove',
                            );
                            if (sure && context.mounted) {
                              await busy(
                                context,
                                'Removing',
                                () => f.remove(id, m),
                              );
                            }
                          },
                        )
                      : null,
                );
              },
            ),
          if (conv.pendingRehomeMembers.isNotEmpty) ...[
            const Divider(),
            Padding(
              key: const Key('pending rehome section'),
              padding: const EdgeInsets.fromLTRB(
                Space.l,
                Space.s,
                Space.l,
                Space.s,
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.center,
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          'Waiting to move over',
                          style: theme.textTheme.labelMedium?.copyWith(
                            color: theme.colorScheme.onSurfaceVariant,
                          ),
                        ),
                        const SizedBox(height: Space.xs),
                        Text(
                          conv.pendingRehomeMembers
                              .map(
                                (m) => displayName(
                                  m,
                                  members: [
                                    ...conv.members,
                                    ...conv.pendingRehomeMembers,
                                  ],
                                  names: names,
                                  peers: peers,
                                  me: me,
                                ),
                              )
                              .join(', '),
                          style: theme.textTheme.bodyMedium,
                        ),
                      ],
                    ),
                  ),
                  if (conv.isAdmin && !conv.closed && conv.replacesTag != null)
                    TextButton.icon(
                      key: const Key('pending rehome resend notice'),
                      icon: const Icon(Icons.send_outlined, size: 18),
                      label: const Text('Resend notice'),
                      onPressed: () async {
                        var sent = 0;
                        final ok = await busy(
                          context,
                          'Resending move notice',
                          () async {
                            sent = await f.resendMigrationOffers(id);
                          },
                        );
                        if (!ok || !context.mounted) return;
                        final msg = sent == 0
                            ? 'No pending move notices left to resend'
                            : 'Resent move notice to ${countText(sent, 'member')}';
                        ScaffoldMessenger.of(
                          context,
                        ).showSnackBar(SnackBar(content: Text(msg)));
                      },
                    ),
                ],
              ),
            ),
          ],
          const Divider(),
          ListTile(
            key: const Key('mailboxes tile'),
            leading: Icon(
              conv.mailboxes.isEmpty
                  ? Icons.cloud_off_outlined
                  : Icons.dns_outlined,
            ),
            title: const Text('Mailboxes'),
            subtitle: Text(
              mailboxSummary(
                conv.mailboxes,
                peers: peers,
                issuer: issuer,
                unconfirmed: conv.isAdmin && !conv.closed
                    ? conv.unconfirmedMailboxes
                    : const [],
                fullRefused: conv.isAdmin && !conv.closed
                    ? conv.fullRefusedMailboxes
                    : const [],
              ),
            ),
            trailing: const Icon(Icons.chevron_right),
            onTap: () => Navigator.of(context).push(
              MaterialPageRoute(builder: (_) => GroupMailboxesScreen(id: id)),
            ),
          ),
          if (!conv.closed &&
              !conv.leaving &&
              !conv.rejoining &&
              !conv.outOfSync &&
              (!conv.isAdmin || conv.members.length > 1))
            ListTile(
              key: const Key('rotate encryption key'),
              leading: const Icon(Icons.key_outlined),
              title: const Text('Rotate encryption key'),
              subtitle: Text(
                conv.pcsPending
                    ? 'Key rotation pending… tap to resend'
                    : conv.lastPcsAtS > 0
                    ? 'Last rotated ${listTime(localTime(conv.lastPcsAtS), DateTime.now(), h24: use24h(context))}'
                    : conv.isAdmin
                    ? 'Refresh group encryption keys now'
                    : 'Refresh this device’s encryption key in this group',
              ),
              onTap: () async {
                final ok = await busy(
                  context,
                  'Rotating encryption key',
                  () => f.rotateKey(id),
                );
                if (!ok || !context.mounted) return;
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(
                    content: Text(
                      conv.isAdmin
                          ? 'Group encryption key rotated'
                          : 'Key rotation requested',
                    ),
                  ),
                );
              },
            ),
          if ((!conv.closed && !conv.leaving && !conv.outOfSync) ||
              (conv.closed && conv.isAdmin))
            ListTile(
              key: const Key('move to new group'),
              leading: const Icon(Icons.move_up_outlined),
              title: const Text('Move to new group…'),
              subtitle: Text(
                conv.closed
                    ? 'Choose members to invite and continue this chat'
                    : conv.isAdmin
                    ? 'Start a fresh group and invite current members'
                    : 'Take over as admin in a replacement group with current members',
              ),
              onTap: () => conv.closed
                  ? _rehomeArchivedConversation(context, ref, conv)
                  : _rehomeLiveConversation(
                      context,
                      ref,
                      conv,
                      peers: peers,
                      names: names,
                      me: me,
                    ),
            ),
          if (conv.rejoining)
            ListTile(
              leading: const Icon(Icons.sync),
              title: const Text('Rejoining — waiting for the admin'),
              subtitle: const Text(
                'Past messages are readable. Tap to send the request again.',
              ),
              onTap: () => busy(context, 'Rejoining', () => f.rejoin(id)),
            )
          else if (!conv.closed && conv.outOfSync)
            ListTile(
              leading: const Icon(Icons.sync_problem),
              title: const Text('Rejoin'),
              subtitle: const Text(
                "This device missed an update it can't catch up on.",
              ),
              onTap: () => busy(context, 'Rejoining', () => f.rejoin(id)),
            ),
          if (!conv.isAdmin && !conv.closed && !conv.leaving)
            ListTile(
              leading: const Icon(Icons.logout),
              title: const Text('Leave'),
              onTap: () async {
                final sure = await confirmDestructive(
                  context,
                  title:
                      'Leave “${convTitle(conv, peers: peers, names: names, me: me.id)}”?',
                  body: "You won't get its messages any more.",
                  action: 'Leave',
                );
                if (sure && context.mounted) {
                  await busy(context, 'Leaving', () => f.leave(id));
                }
              },
            )
          else if (!conv.isAdmin && !conv.closed && conv.leaving)
            const ListTile(
              leading: Icon(Icons.hourglass_top),
              title: Text('Leaving: waiting for the admin'),
            ),
          ListTile(
            leading: Icon(Icons.delete_outline, color: theme.colorScheme.error),
            title: Text(
              'Delete conversation',
              style: TextStyle(color: theme.colorScheme.error),
            ),
            onTap: () async {
              final title = convTitle(
                conv,
                peers: peers,
                names: names,
                me: me.id,
              );
              final ok = await confirmAndDeleteConversation(
                context,
                ref,
                conv,
                title: title,
              );
              if (ok && context.mounted) {
                Navigator.of(context).popUntil((r) => r.isFirst);
              }
            },
          ),
        ],
      ),
    );
  }
}

/// Asks to delete [conv] (role-aware copy), deletes it via [facadeProvider],
/// and clears any notification for it. Returns whether deletion succeeded.
Future<bool> confirmAndDeleteConversation(
  BuildContext context,
  WidgetRef ref,
  Conversation conv, {
  required String title,
}) async {
  final body = conv.closed
      ? 'Deletes this conversation and all its messages on this device.'
      : conv.isAdmin
      ? 'Removes all members, clears this conversation from home, and deletes '
            "all messages on this device. This can't be undone."
      : 'Leaves this conversation and deletes all its messages on this device.';
  final sure = await confirmDestructive(
    context,
    title: 'Delete “$title”?',
    body: body,
    action: 'Delete',
  );
  if (!sure || !context.mounted) return false;
  final ok = await busy(
    context,
    'Deleting',
    () => ref.read(facadeProvider).deleteConversation(conv.id),
  );
  if (ok) {
    ref
        .read(notificationsProvider)
        ?.cancel(conv.id)
        .catchError((Object e) => debugPrint('cancel: ${errorDetail(e)}'));
  }
  return ok;
}

/// Whether the admin answered this device's request to join [id] that the
/// group is full.
bool _groupFull(WidgetRef ref, String id) =>
    (ref.watch(waitingJoinsProvider).value ?? const []).any(
      (j) => j.id == id && j.groupFull,
    );

/// Top banner shown in [ConversationScreen] while a restored/out-of-sync
/// non-admin conversation is waiting for the admin's fresh Welcome. A closed
/// one can wait too: the core asks by itself when a commit only replaced this
/// device's leaf (spec/mls.md §6, Closing).
class _RejoinBanner extends StatelessWidget {
  const _RejoinBanner({
    required this.conv,
    required this.groupFull,
    required this.onRejoin,
  });

  final Conversation conv;
  final bool groupFull;
  final VoidCallback onRejoin;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final rejoining = conv.rejoining;
    return Material(
      key: const Key('rejoin banner'),
      color: scheme.secondaryContainer,
      child: Padding(
        padding: const EdgeInsets.symmetric(
          horizontal: Space.m,
          vertical: Space.s,
        ),
        child: Row(
          children: [
            Icon(
              rejoining ? Icons.sync : Icons.sync_problem,
              size: 20,
              color: scheme.onSecondaryContainer,
            ),
            const SizedBox(width: Space.s),
            Expanded(
              child: Text(
                groupFull
                    ? groupFullText
                    : rejoining
                    ? 'Rejoining conversation — waiting for the admin. '
                          'Past messages are readable; sending resumes once '
                          'rejoined.'
                    : "This device missed an update it can't catch up on.",
                style: theme.textTheme.bodySmall?.copyWith(
                  color: scheme.onSecondaryContainer,
                ),
              ),
            ),
            TextButton(
              key: const Key('retry rejoin'),
              onPressed: onRejoin,
              child: Text(rejoining ? 'Retry' : 'Rejoin'),
            ),
          ],
        ),
      ),
    );
  }
}

/// Inline banner shown in [ConversationScreen] when an admin's mailbox refused
/// `Join` as full and was automatically removed.
class _MailboxFullBanner extends StatelessWidget {
  const _MailboxFullBanner({
    required this.mailboxes,
    required this.peers,
    required this.issuer,
    required this.onOpenMailboxes,
    required this.onDismiss,
  });

  final List<String> mailboxes;
  final List<Peer> peers;
  final String? issuer;
  final VoidCallback onOpenMailboxes;
  final VoidCallback onDismiss;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final names = fullRefusedNames(mailboxes, peers: peers, issuer: issuer);
    final text = mailboxes.length == 1
        ? '$names mailbox was full and removed'
        : '$names mailboxes were full and removed';
    return Material(
      key: const Key('mailbox full banner'),
      color: scheme.errorContainer,
      child: Padding(
        padding: const EdgeInsets.symmetric(
          horizontal: Space.m,
          vertical: Space.s,
        ),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.center,
          children: [
            Icon(
              Icons.warning_amber_rounded,
              size: 20,
              color: scheme.onErrorContainer,
            ),
            const SizedBox(width: Space.s),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    text,
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: scheme.onErrorContainer,
                    ),
                  ),
                  OverflowBar(
                    alignment: MainAxisAlignment.end,
                    overflowAlignment: OverflowBarAlignment.end,
                    spacing: Space.xs,
                    children: [
                      TextButton(
                        key: const Key('dismiss mailbox full banner'),
                        style: TextButton.styleFrom(
                          foregroundColor: scheme.onErrorContainer,
                        ),
                        onPressed: onDismiss,
                        child: const Text('Dismiss'),
                      ),
                      FilledButton.tonal(
                        key: const Key('open mailboxes from banner'),
                        onPressed: onOpenMailboxes,
                        child: const Text('Mailboxes'),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Inline banner shown in [ConversationScreen] when an admin has stalled
/// outgoing sends and every listed mailbox is still unconfirmed.
class _MailboxWaitingBanner extends StatelessWidget {
  const _MailboxWaitingBanner({required this.onOpenMailboxes});

  final VoidCallback onOpenMailboxes;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    return Material(
      key: const Key('mailbox waiting banner'),
      color: scheme.secondaryContainer,
      child: Padding(
        padding: const EdgeInsets.symmetric(
          horizontal: Space.m,
          vertical: Space.s,
        ),
        child: Row(
          children: [
            Icon(
              Icons.sync,
              size: 20,
              color: scheme.onSecondaryContainer,
            ),
            const SizedBox(width: Space.s),
            Expanded(
              child: Text(
                'Waiting for mailbox server — retrying automatically',
                style: theme.textTheme.bodySmall?.copyWith(
                  color: scheme.onSecondaryContainer,
                ),
              ),
            ),
            TextButton(
              key: const Key('open mailboxes from banner'),
              onPressed: onOpenMailboxes,
              child: const Text('Mailboxes'),
            ),
          ],
        ),
      ),
    );
  }
}

/// Marks the admin's row.
class _AdminLabel extends StatelessWidget {
  const _AdminLabel();

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Container(
      key: const Key('admin label'),
      padding: const EdgeInsets.symmetric(horizontal: Space.s, vertical: 2),
      decoration: BoxDecoration(
        color: theme.colorScheme.secondaryContainer,
        borderRadius: BorderRadius.circular(Space.s),
      ),
      child: Text(
        'Admin',
        style: theme.textTheme.labelSmall?.copyWith(
          color: theme.colorScheme.onSecondaryContainer,
        ),
      ),
    );
  }
}

/// Top banner shown in [ConversationScreen] when an advisory re-home notice
/// (`Plain::Migrated` or `Body::MigrateOffer`) has arrived for this group.
class _MigrationBanner extends StatelessWidget {
  const _MigrationBanner({
    required this.notice,
    required this.senderName,
    required this.newAdminName,
    required this.extraCount,
    required this.joining,
    required this.groupFull,
    required this.onJoin,
    required this.onDismiss,
  });

  final PendingMigration notice;
  final String senderName;
  final String newAdminName;
  final int extraCount;
  final bool joining;
  final bool groupFull;
  final VoidCallback onJoin;
  final VoidCallback onDismiss;

  String get _headline {
    if (notice.fromAdmin && notice.reason == 0) {
      return notice.newAdmin != notice.fromNode
          ? '$senderName (admin) moved this group to $newAdminName'
          : '$senderName (admin) moved this group';
    }
    if (notice.fromAdmin && notice.reason == 2) {
      return '$senderName restored their device and moved this group';
    }
    return '$senderName started a replacement group';
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final baseBody = groupFull
        ? 'The new group is full. Ask its admin to make room, then join again.'
        : joining
        ? 'Joining replacement group…'
        : 'Tap Join to move over and keep your chat history. The new group '
              'uses ${notice.postQuantum ? 'post-quantum' : 'standard'} '
              'encryption.';
    final body = extraCount > 0
        ? '$baseBody (+$extraCount more move proposal${extraCount == 1 ? '' : 's'})'
        : baseBody;
    return Material(
      key: const Key('migration banner'),
      color: scheme.primaryContainer,
      child: Padding(
        padding: const EdgeInsets.symmetric(
          horizontal: Space.m,
          vertical: Space.s,
        ),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.center,
          children: [
            Icon(
              Icons.move_up_outlined,
              size: 20,
              color: scheme.onPrimaryContainer,
            ),
            const SizedBox(width: Space.s),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    _headline,
                    style: theme.textTheme.labelLarge?.copyWith(
                      color: scheme.onPrimaryContainer,
                    ),
                  ),
                  Text(
                    body,
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: scheme.onPrimaryContainer,
                    ),
                  ),
                  OverflowBar(
                    alignment: MainAxisAlignment.end,
                    overflowAlignment: OverflowBarAlignment.end,
                    spacing: Space.xs,
                    children: [
                      TextButton(
                        key: const Key('dismiss migration'),
                        onPressed: onDismiss,
                        child: const Text('Dismiss'),
                      ),
                      FilledButton.tonal(
                        key: const Key('join migration'),
                        onPressed: onJoin,
                        child: Text(joining && !groupFull ? 'Retry' : 'Join'),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Quiet centered timeline divider rendered at a stitched re-home boundary.
class _MovedDivider extends StatelessWidget {
  const _MovedDivider({super.key, required this.label});

  final String label;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: Space.m),
      child: Row(
        children: [
          Expanded(child: Divider(color: scheme.outlineVariant)),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: Space.s),
            child: Text(
              label,
              style: theme.textTheme.labelMedium?.copyWith(
                color: scheme.onSurfaceVariant,
              ),
            ),
          ),
          Expanded(child: Divider(color: scheme.outlineVariant)),
        ],
      ),
    );
  }
}

/// Placeholder for an uncached attachment from a superseded ancestor group.
class _LegacyMediaUnavailable extends StatelessWidget {
  const _LegacyMediaUnavailable(this.kind, {required this.color});

  final MediaKind kind;
  final Color color;

  @override
  Widget build(BuildContext context) {
    final (icon, label) = switch (kind) {
      MediaKind.photo => (
        Icons.broken_image_outlined,
        'Photo unavailable (from earlier group)',
      ),
      MediaKind.audio => (
        Icons.mic_off_outlined,
        'Voice note unavailable (from earlier group)',
      ),
      MediaKind.video => (
        Icons.videocam_off_outlined,
        'Video unavailable (from earlier group)',
      ),
    };
    return Row(
      key: const Key('legacy media unavailable'),
      mainAxisSize: MainAxisSize.min,
      children: [
        Icon(icon, size: 18, color: color.withValues(alpha: 0.7)),
        const SizedBox(width: Space.xs),
        Flexible(
          child: Text(
            label,
            style: Theme.of(context).textTheme.bodySmall?.copyWith(
              color: color.withValues(alpha: 0.7),
              fontStyle: FontStyle.italic,
            ),
          ),
        ),
      ],
    );
  }
}

void _openReplacementConversation(BuildContext context, String newTag) {
  final nav = Navigator.of(context);
  final route = ModalRoute.of(context);
  final next = MaterialPageRoute<void>(
    builder: (_) => ConversationScreen(id: newTag),
  );
  if (route?.isFirst == true) {
    nav.pushReplacement(next);
  } else {
    nav.pushAndRemoveUntil(next, (r) => r.isFirst);
  }
}

Future<void> _rehomeLiveConversation(
  BuildContext context,
  WidgetRef ref,
  Conversation conv, {
  required List<Peer> peers,
  required Map<String, String> names,
  required Me me,
}) async {
  final others = conv.members.where((m) => m != me.id).toList();
  final memberLabels = others
      .map(
        (m) => displayName(
          m,
          members: conv.members,
          names: names,
          peers: peers,
          me: me,
        ),
      )
      .join(', ');
  final buffer = StringBuffer();
  if (others.isEmpty) {
    buffer.write(
      'Starts a fresh replacement group with you as admin and keeps your '
      'existing history in this chat.',
    );
  } else {
    buffer.write(
      'Starts a fresh replacement group with you as admin and sends a move '
      'notice to $memberLabels. Each member chooses whether to join, and '
      'existing history stays stitched in this chat.',
    );
  }

  // A post-quantum group's replacement always is one too.
  final canUpgrade =
      !conv.postQuantum && conv.members.length <= postQuantumMaxMembers;
  var postQuantum = false;
  final confirmed = await showDialog<bool>(
    context: context,
    builder: (context) => AlertDialog(
      key: const Key('live rehome dialog'),
      scrollable: true,
      title: const Text('Move to new group?'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(buffer.toString()),
          if (canUpgrade) ...[
            const SizedBox(height: Space.s),
            StatefulBuilder(
              builder: (context, setState) => PostQuantumSwitch(
                value: postQuantum,
                onChanged: (v) => setState(() => postQuantum = v),
              ),
            ),
          ],
        ],
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('confirm rehome'),
          onPressed: () => Navigator.of(context).pop(true),
          child: const Text('Move'),
        ),
      ],
    ),
  );
  if (confirmed != true || !context.mounted) return;
  String? newTag;
  _locallyRehomingTag = conv.id;
  try {
    final ok = await busy(context, 'Moving to new group', () async {
      newTag = await ref
          .read(facadeProvider)
          .rehomeConversation(conv.id, postQuantum: postQuantum);
    });
    if (ok && newTag != null && context.mounted) {
      _openReplacementConversation(context, newTag!);
    }
  } finally {
    if (_locallyRehomingTag == conv.id) _locallyRehomingTag = null;
  }
}

Future<void> _rehomeArchivedConversation(
  BuildContext context,
  WidgetRef ref,
  Conversation conv,
) async {
  final me = ref.read(meProvider).value;
  if (me == null) return;
  final peers = ref.read(peersProvider).value ?? const <Peer>[];
  final names = ref.read(namesProvider).value ?? const <String, String>{};
  List<Message> msgs = ref.read(historyProvider(conv.id)).value ?? const [];
  if (msgs.isEmpty) {
    try {
      msgs = await ref.read(facadeProvider).history(conv.id);
    } catch (_) {
      msgs = const [];
    }
  }
  if (!context.mounted) return;

  final fromHistory = <String>{
    for (final m in msgs)
      if (m.systemDivider == null && !m.mine && m.from != me.id) m.from,
  }.toList();
  final otherKnown = (<String>{
    ...names.keys,
    for (final p in peers) p.id,
  }
        ..remove(me.id)
        ..removeAll(fromHistory))
      .toList();

  final chosen = await showDialog<List<String>>(
    context: context,
    builder: (_) => _ArchivedRehomeDialog(
      me: me,
      fromHistory: fromHistory,
      otherKnown: otherKnown,
      names: names,
      peers: peers,
    ),
  );
  if (chosen == null || chosen.isEmpty || !context.mounted) return;
  String? newTag;
  _locallyRehomingTag = conv.id;
  try {
    final ok = await busy(context, 'Moving to new group', () async {
      newTag = await ref
          .read(facadeProvider)
          .rehomeConversation(conv.id, recipients: chosen);
    });
    if (ok && newTag != null && context.mounted) {
      _openReplacementConversation(context, newTag!);
    }
  } finally {
    if (_locallyRehomingTag == conv.id) _locallyRehomingTag = null;
  }
}

/// Explicit recipient selection dialog for restored-admin archived groups
/// (spec/backup.md §5): all candidates start unchecked so removed members are
/// never re-invited by default.
class _ArchivedRehomeDialog extends StatefulWidget {
  const _ArchivedRehomeDialog({
    required this.me,
    required this.fromHistory,
    required this.otherKnown,
    required this.names,
    required this.peers,
  });

  final Me me;
  final List<String> fromHistory;
  final List<String> otherKnown;
  final Map<String, String> names;
  final List<Peer> peers;

  @override
  State<_ArchivedRehomeDialog> createState() => _ArchivedRehomeDialogState();
}

class _ArchivedRehomeDialogState extends State<_ArchivedRehomeDialog> {
  final _manualController = TextEditingController();
  final _selected = <String>{};
  final _addedManual = <String>[];
  String? _manualError;

  @override
  void dispose() {
    _manualController.dispose();
    super.dispose();
  }

  void _addManual() {
    final raw = _manualController.text.trim().toLowerCase();
    if (!RegExp(r'^[0-9a-f]{32}$').hasMatch(raw)) {
      setState(() {
        _manualError = 'Enter a 32-character hex device ID.';
      });
      return;
    }
    if (raw == widget.me.id) {
      setState(() {
        _manualError = "You can't invite your own device.";
      });
      return;
    }
    setState(() {
      _manualError = null;
      if (!widget.fromHistory.contains(raw) &&
          !widget.otherKnown.contains(raw) &&
          !_addedManual.contains(raw)) {
        _addedManual.add(raw);
      }
      _selected.add(raw);
      _manualController.clear();
    });
  }

  Widget _tile(String id, List<String> allIds) => CheckboxListTile(
    key: ValueKey('rehome recipient $id'),
    dense: true,
    contentPadding: EdgeInsets.zero,
    value: _selected.contains(id),
    title: Text(
      displayName(
        id,
        members: allIds,
        names: widget.names,
        peers: widget.peers,
        me: widget.me,
      ),
    ),
    subtitle: Text(shortId(id), style: monoStyle(context)),
    onChanged: (v) => setState(() {
      if (v == true) {
        _selected.add(id);
      } else {
        _selected.remove(id);
      }
    }),
  );

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final allIds = [
      ...widget.fromHistory,
      ...widget.otherKnown,
      ..._addedManual,
    ];
    return AlertDialog(
      key: const Key('archived rehome dialog'),
      title: const Text('Move to new group'),
      content: SizedBox(
        width: double.maxFinite,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'Select each person you want to invite to the replacement '
                'group. Leave anyone unchecked if they were removed before or '
                'after your backup.',
                style: theme.textTheme.bodySmall,
              ),
              const SizedBox(height: Space.m),
              if (allIds.isEmpty)
                Text(
                  'No known contacts found. Add a member device ID below.',
                  style: theme.textTheme.bodySmall,
                )
              else ...[
                if (widget.fromHistory.isNotEmpty) ...[
                  Text(
                    'Spoke in this chat',
                    style: theme.textTheme.labelMedium?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                  for (final id in widget.fromHistory) _tile(id, allIds),
                ],
                if (widget.otherKnown.isNotEmpty) ...[
                  if (widget.fromHistory.isNotEmpty)
                    const SizedBox(height: Space.s),
                  Text(
                    'Other contacts & peers',
                    style: theme.textTheme.labelMedium?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                  for (final id in widget.otherKnown) _tile(id, allIds),
                ],
                if (_addedManual.isNotEmpty) ...[
                  const SizedBox(height: Space.s),
                  Text(
                    'Added by ID',
                    style: theme.textTheme.labelMedium?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                  for (final id in _addedManual) _tile(id, allIds),
                ],
              ],
              const SizedBox(height: Space.s),
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      key: const Key('manual rehome id'),
                      controller: _manualController,
                      decoration: InputDecoration(
                        labelText: 'Add device ID (hex)',
                        errorText: _manualError,
                        isDense: true,
                      ),
                      onSubmitted: (_) => _addManual(),
                    ),
                  ),
                  const SizedBox(width: Space.xs),
                  TextButton(
                    key: const Key('add manual rehome id'),
                    onPressed: _addManual,
                    child: const Text('Add'),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('confirm rehome'),
          onPressed: _selected.isEmpty
              ? null
              : () => Navigator.of(context).pop(_selected.toList()),
          child: const Text('Move'),
        ),
      ],
    );
  }
}
