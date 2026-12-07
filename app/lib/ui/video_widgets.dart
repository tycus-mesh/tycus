/// Video message bubbles, send preview dialog, and full-screen video player
/// (spec/media.md §3, §7).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:video_player/video_player.dart';

import '../facade.dart';
import '../media.dart';
import '../providers.dart';
import '../vault.dart';
import 'photo_widgets.dart' show shareFileProvider;
import 'theme.dart';
import 'thumbhash.dart';

/// Builder for the video playback surface inside [VideoPlayerScreen]. Widget
/// tests override this provider so tests don't invoke platform video channels.
typedef VideoPlayerViewBuilder = Widget Function(
  BuildContext context,
  String path,
);

final videoPlayerViewProvider = Provider<VideoPlayerViewBuilder>(
  (_) =>
      (_, path) => _PlatformVideoPlayerView(path: path),
);

/// Renders a video (`MediaKind.video`) attachment inside a conversation bubble:
/// shows the ThumbHash poster placeholder with duration & size badges, manual
/// tap-to-download progress (videos never auto-download, spec/media.md §7),
/// and a play button once cached that opens [VideoPlayerScreen].
class VideoBubbleContent extends ConsumerStatefulWidget {
  const VideoBubbleContent({
    super.key,
    required this.message,
    required this.senderLabel,
    required this.timeLabel,
    required this.caption,
    required this.attachment,
  });

  final AttachmentMessage message;
  final String senderLabel;
  final String timeLabel;
  final String caption;
  final Attachment attachment;

  @override
  ConsumerState<VideoBubbleContent> createState() => _VideoBubbleContentState();
}

class _VideoBubbleContentState extends ConsumerState<VideoBubbleContent> {
  Uint8List? _thumbBmp;
  bool _downloading = false;
  String? _localError;

  @override
  void initState() {
    super.initState();
    _decodeThumb();
  }

  @override
  void didUpdateWidget(VideoBubbleContent oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.attachment.blobId != widget.attachment.blobId) {
      _downloading = false;
      _localError = null;
      _decodeThumb();
    }
  }

  void _decodeThumb() {
    final preview = widget.attachment.preview;
    _thumbBmp = preview.isEmpty ? null : thumbHashToBmp(preview);
  }

  double _aspectRatio() {
    final w = widget.attachment.width;
    final h = widget.attachment.height;
    if (w > 0 && h > 0) {
      return (w / h).clamp(0.55, 1.85);
    }
    return thumbHashAspectRatio(widget.attachment.preview)?.clamp(0.55, 1.85) ??
        16 / 9;
  }

  Future<void> _download() async {
    if (_downloading) return;
    setState(() {
      _downloading = true;
      _localError = null;
    });
    try {
      await ref.read(facadeProvider).downloadAttachment(widget.message);
    } catch (e) {
      if (mounted) {
        setState(() => _localError = errorText(e));
      }
    } finally {
      if (mounted) {
        setState(() => _downloading = false);
      }
    }
  }

  Future<void> _cancel() async {
    try {
      await ref.read(facadeProvider).cancelAttachment(widget.message);
    } catch (_) {
      // Ignore cancel race if transfer already finished.
    }
  }

  Future<void> _openPlayer(String path) async {
    await ref.read(voicePlayerProvider).stopAll().catchError((_) {});
    if (!mounted) return;
    var playbackTarget = path;
    if (path.toLowerCase().endsWith('.enc')) {
      try {
        playbackTarget = await ref
            .read(facadeProvider)
            .videoStreamUrl(widget.message);
      } catch (e) {
        if (mounted) {
          ScaffoldMessenger.of(context)
              .showSnackBar(SnackBar(content: Text(errorText(e))));
        }
        return;
      }
    }
    if (!mounted) return;
    await Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => VideoPlayerScreen(
          path: playbackTarget,
          message: widget.message,
          title: '${widget.senderLabel} · ${widget.timeLabel}',
          caption: widget.caption,
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final transfer = ref.watch(attachmentStatusProvider(widget.message)).value;
    final localPath = widget.attachment.localPath ?? transfer?.localPath;
    final isDownloading =
        _downloading || transfer?.state == MediaTransferState.downloading;
    final isFailed =
        !isDownloading &&
        localPath == null &&
        (_localError != null || transfer?.state == MediaTransferState.failed);

    final scheme = Theme.of(context).colorScheme;
    final ratio = _aspectRatio();
    const width = 236.0;
    final height = (width / ratio).clamp(120.0, 320.0);
    final durationLabel = widget.attachment.durationMs > 0
        ? formatDurationMs(widget.attachment.durationMs)
        : null;
    final bytesDone = transfer?.bytesDone ?? 0;
    final bytesTotal = transfer?.bytesTotal ?? widget.attachment.ciphertextSize;

    return ClipRRect(
      borderRadius: BorderRadius.circular(12),
      child: SizedBox(
        width: width,
        height: height,
        child: GestureDetector(
          key: ValueKey(
            localPath != null
                ? 'video ready ${widget.attachment.blobId}'
                : 'video download ${widget.attachment.blobId}',
          ),
          onTap: localPath != null
              ? () => _openPlayer(localPath)
              : isDownloading
              ? _cancel
              : _download,
          child: Stack(
            fit: StackFit.expand,
            children: [
              if (_thumbBmp case final bmp?)
                Image.memory(bmp, fit: BoxFit.cover, gaplessPlayback: true)
              else
                Container(color: scheme.surfaceContainerHighest),
              Container(color: Colors.black26),
              Center(
                child: localPath != null
                    ? Container(
                        width: 56,
                        height: 56,
                        decoration: const BoxDecoration(
                          color: Colors.black54,
                          shape: BoxShape.circle,
                        ),
                        alignment: Alignment.center,
                        child: const Icon(
                          Icons.play_arrow_rounded,
                          color: Colors.white,
                          size: 36,
                        ),
                      )
                    : Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: Space.m,
                          vertical: Space.s,
                        ),
                        decoration: BoxDecoration(
                          color: Colors.black54,
                          borderRadius: BorderRadius.circular(20),
                        ),
                        child: isDownloading
                            ? _VideoDownloadingBadge(
                                bytesDone: bytesDone,
                                bytesTotal: bytesTotal,
                              )
                            : Row(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  Icon(
                                    isFailed
                                        ? Icons.refresh
                                        : Icons.download_rounded,
                                    color: Colors.white,
                                    size: 20,
                                  ),
                                  const SizedBox(width: Space.xs),
                                  Text(
                                    isFailed
                                        ? 'Tap to retry'
                                        : formatBytes(
                                            widget.attachment.plaintextSize,
                                          ),
                                    style: const TextStyle(
                                      color: Colors.white,
                                      fontSize: 12,
                                      fontWeight: FontWeight.w500,
                                    ),
                                  ),
                                ],
                              ),
                      ),
              ),
              Positioned(
                left: Space.s,
                bottom: Space.s,
                child: Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: Space.s,
                    vertical: 3,
                  ),
                  decoration: BoxDecoration(
                    color: Colors.black54,
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const Icon(
                        Icons.videocam_rounded,
                        color: Colors.white,
                        size: 14,
                      ),
                      if (durationLabel != null) ...[
                        const SizedBox(width: 4),
                        Text(
                          durationLabel,
                          style: const TextStyle(
                            color: Colors.white,
                            fontSize: 11,
                            fontWeight: FontWeight.w500,
                            fontFeatures: [FontFeature.tabularFigures()],
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _VideoDownloadingBadge extends StatelessWidget {
  const _VideoDownloadingBadge({
    required this.bytesDone,
    required this.bytesTotal,
  });

  final int bytesDone;
  final int bytesTotal;

  @override
  Widget build(BuildContext context) {
    final progress = bytesTotal > 0
        ? (bytesDone / bytesTotal).clamp(0.0, 1.0)
        : null;
    final label = bytesTotal > 0
        ? bytesDone > 0
              ? '${formatBytes(bytesDone)} / ${formatBytes(bytesTotal)}'
              : formatBytes(bytesTotal)
        : 'Downloading…';
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        SizedBox(
          width: 20,
          height: 20,
          child: CircularProgressIndicator(
            value: progress != null && progress > 0 ? progress : null,
            strokeWidth: 2.5,
            color: Colors.white,
          ),
        ),
        const SizedBox(width: Space.s),
        Text(
          label,
          style: const TextStyle(
            color: Colors.white,
            fontSize: 12,
            fontWeight: FontWeight.w500,
            fontFeatures: [FontFeature.tabularFigures()],
          ),
        ),
        const SizedBox(width: Space.xs),
        const Icon(Icons.close, color: Colors.white70, size: 16),
      ],
    );
  }
}

/// Preview and optional caption dialog shown after transcoding a video and
/// before uploading it to the mailbox. Returns the caption on Send, or null on
/// Cancel.
class VideoSendDialog extends StatefulWidget {
  const VideoSendDialog({
    super.key,
    required this.video,
    this.initialCaption = '',
  });

  final PreparedVideo video;
  final String initialCaption;

  @override
  State<VideoSendDialog> createState() => _VideoSendDialogState();
}

class _VideoSendDialogState extends State<VideoSendDialog> {
  late final _caption = TextEditingController(text: widget.initialCaption);

  @override
  void dispose() {
    _caption.dispose();
    super.dispose();
  }

  String? _captionError() {
    final len = utf8.encode(_caption.text.trim()).length;
    if (len > maxCaptionBytes) {
      return 'Caption too long ($len / $maxCaptionBytes bytes)';
    }
    return null;
  }

  @override
  Widget build(BuildContext context) {
    final err = _captionError();
    final scheme = Theme.of(context).colorScheme;
    final v = widget.video;
    final metaParts = [
      if (v.durationMs > 0) formatDurationMs(v.durationMs),
      if (v.width > 0 && v.height > 0) '${v.width}×${v.height}',
      if (v.sizeBytes > 0) formatBytes(v.sizeBytes),
    ];
    final posterPath = v.posterPath;

    return AlertDialog(
      title: const Text('Send video'),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            ClipRRect(
              borderRadius: BorderRadius.circular(12),
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxHeight: 240),
                child: Stack(
                  alignment: Alignment.center,
                  children: [
                    if (posterPath != null && posterPath.isNotEmpty)
                      Image.file(
                        File(posterPath),
                        fit: BoxFit.contain,
                        errorBuilder: (context, _, _) =>
                            _posterFallback(scheme),
                      )
                    else
                      _posterFallback(scheme),
                    Container(
                      width: 48,
                      height: 48,
                      decoration: const BoxDecoration(
                        color: Colors.black54,
                        shape: BoxShape.circle,
                      ),
                      child: const Icon(
                        Icons.play_arrow_rounded,
                        color: Colors.white,
                        size: 32,
                      ),
                    ),
                  ],
                ),
              ),
            ),
            if (metaParts.isNotEmpty) ...[
              const SizedBox(height: Space.s),
              Text(
                metaParts.join(' · '),
                textAlign: TextAlign.center,
                style: Theme.of(context).textTheme.bodySmall
                    ?.copyWith(color: scheme.onSurfaceVariant),
              ),
            ],
            const SizedBox(height: Space.m),
            TextField(
              key: const Key('video caption'),
              controller: _caption,
              enableIMEPersonalizedLearning: false,
              maxLines: 3,
              minLines: 1,
              decoration: InputDecoration(
                labelText: 'Caption (optional)',
                errorText: err,
              ),
              onChanged: (_) => setState(() {}),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton.icon(
          key: const Key('confirm send video'),
          icon: const Icon(Icons.send, size: 18),
          label: const Text('Send'),
          onPressed: err == null
              ? () => Navigator.of(context).pop(_caption.text.trim())
              : null,
        ),
      ],
    );
  }

  Widget _posterFallback(ColorScheme scheme) => Container(
    height: 150,
    width: double.infinity,
    color: scheme.surfaceContainerHighest,
    alignment: Alignment.center,
    child: Icon(
      Icons.videocam_outlined,
      size: 44,
      color: scheme.onSurfaceVariant,
    ),
  );
}

/// Full-screen player for a downloaded MP4 video clip.
class VideoPlayerScreen extends ConsumerWidget {
  const VideoPlayerScreen({
    super.key,
    required this.path,
    this.message,
    required this.title,
    required this.caption,
  });

  final String path;
  final AttachmentMessage? message;
  final String title;
  final String caption;

  Future<void> _share(BuildContext context, WidgetRef ref) async {
    final messenger = ScaffoldMessenger.of(context);
    final box = context.findRenderObject() as RenderBox?;
    final origin = box == null || !box.hasSize
        ? null
        : box.localToGlobal(Offset.zero) & box.size;
    final shareCacheDir = ref.read(shareCacheDirProvider);
    String? exportedPath;
    try {
      final needsExport =
          path.startsWith('http://') || path.toLowerCase().endsWith('.enc');
      final sharePath = needsExport && message != null
          ? exportedPath = await ref
                .read(facadeProvider)
                .exportAttachmentForShare(message!)
          : path;
      await ref.read(shareFileProvider)(sharePath, origin);
    } catch (e) {
      if (context.mounted) {
        messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
      }
    } finally {
      await VaultOrchestrator.cleanupShareExport(exportedPath, shareCacheDir);
    }
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final buildPlayer = ref.watch(videoPlayerViewProvider);
    return Scaffold(
      backgroundColor: Colors.black,
      appBar: AppBar(
        backgroundColor: Colors.black87,
        foregroundColor: Colors.white,
        title: Text(title, style: const TextStyle(fontSize: 16)),
        actions: [
          Builder(
            builder: (btnContext) => IconButton(
              tooltip: 'Share video',
              icon: const Icon(Icons.share),
              onPressed: () => _share(btnContext, ref),
            ),
          ),
        ],
      ),
      body: Column(
        children: [
          Expanded(child: buildPlayer(context, path)),
          if (caption.isNotEmpty)
            SafeArea(
              top: false,
              child: Container(
                width: double.infinity,
                color: Colors.black87,
                padding: const EdgeInsets.all(Space.m),
                child: Text(
                  caption,
                  style: const TextStyle(color: Colors.white),
                ),
              ),
            ),
        ],
      ),
    );
  }
}

class _PlatformVideoPlayerView extends StatefulWidget {
  const _PlatformVideoPlayerView({required this.path});

  final String path;

  @override
  State<_PlatformVideoPlayerView> createState() =>
      _PlatformVideoPlayerViewState();
}

final _loopbackUrlPattern = RegExp(r'http://127\.0\.0\.1:\d+/\S+');

String _redactLoopbackUrls(String raw) =>
    raw.replaceAll(_loopbackUrlPattern, '[redacted-local-stream]');

class _PlatformVideoPlayerViewState extends State<_PlatformVideoPlayerView> {
  late final VideoPlayerController _controller;
  bool _initialized = false;
  String? _error;
  bool _showControls = true;
  bool _muted = false;
  Timer? _hideTimer;

  @override
  void initState() {
    super.initState();
    _controller = widget.path.startsWith('http://')
        ? VideoPlayerController.networkUrl(Uri.parse(widget.path))
        : VideoPlayerController.file(File(widget.path));
    _controller.addListener(_onPlayerUpdate);
    _init();
  }

  Future<void> _init() async {
    try {
      await _controller.initialize();
      if (!mounted) return;
      await _controller.play();
      if (!mounted) return;
      setState(() => _initialized = true);
      _scheduleHideControls();
    } catch (e) {
      if (mounted) {
        setState(() => _error = _redactLoopbackUrls(e.toString()));
      }
    }
  }

  void _onPlayerUpdate() {
    if (!mounted) return;
    final val = _controller.value;
    if (val.hasError && _error == null) {
      setState(
        () => _error = _redactLoopbackUrls(
          val.errorDescription ?? 'Playback error',
        ),
      );
      return;
    }
    if (val.isCompleted && !_showControls) {
      _hideTimer?.cancel();
      setState(() => _showControls = true);
      return;
    }
    setState(() {});
  }

  void _scheduleHideControls() {
    _hideTimer?.cancel();
    _hideTimer = Timer(const Duration(seconds: 3), () {
      if (mounted && _controller.value.isPlaying) {
        setState(() => _showControls = false);
      }
    });
  }

  void _toggleControls() {
    setState(() => _showControls = !_showControls);
    if (_showControls && _controller.value.isPlaying) {
      _scheduleHideControls();
    }
  }

  Future<void> _togglePlay() async {
    final val = _controller.value;
    if (val.isPlaying) {
      await _controller.pause();
      _hideTimer?.cancel();
      if (mounted) setState(() => _showControls = true);
    } else {
      if (val.duration > Duration.zero && val.position >= val.duration) {
        await _controller.seekTo(Duration.zero);
      }
      await _controller.play();
      _scheduleHideControls();
    }
  }

  Future<void> _toggleMute() async {
    final next = !_muted;
    await _controller.setVolume(next ? 0.0 : 1.0);
    if (mounted) setState(() => _muted = next);
  }

  @override
  void dispose() {
    _hideTimer?.cancel();
    _controller.removeListener(_onPlayerUpdate);
    unawaited(_controller.dispose());
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (_error != null) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(Space.l),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(Icons.error_outline, color: Colors.white70, size: 48),
              const SizedBox(height: Space.m),
              Text(
                _error!,
                textAlign: TextAlign.center,
                style: const TextStyle(color: Colors.white70),
              ),
            ],
          ),
        ),
      );
    }

    if (!_initialized) {
      return const Center(
        child: CircularProgressIndicator(color: Colors.white),
      );
    }

    final val = _controller.value;
    final durationMs = val.duration.inMilliseconds;
    final positionMs = val.position.inMilliseconds.clamp(
      0,
      durationMs > 0 ? durationMs : 0,
    );
    final aspect = val.aspectRatio > 0 ? val.aspectRatio : 16 / 9;

    return GestureDetector(
      behavior: HitTestBehavior.opaque,
      onTap: _toggleControls,
      child: Stack(
        alignment: Alignment.center,
        children: [
          Center(
            child: AspectRatio(
              aspectRatio: aspect,
              child: VideoPlayer(_controller),
            ),
          ),
          if (_showControls) ...[
            GestureDetector(
              onTap: _togglePlay,
              child: Container(
                width: 64,
                height: 64,
                decoration: const BoxDecoration(
                  color: Colors.black54,
                  shape: BoxShape.circle,
                ),
                child: Icon(
                  val.isPlaying
                      ? Icons.pause_rounded
                      : Icons.play_arrow_rounded,
                  color: Colors.white,
                  size: 40,
                ),
              ),
            ),
            Positioned(
              left: 0,
              right: 0,
              bottom: 0,
              child: Container(
                color: Colors.black54,
                padding: const EdgeInsets.symmetric(
                  horizontal: Space.m,
                  vertical: Space.xs,
                ),
                child: Row(
                  children: [
                    Text(
                      formatDurationMs(positionMs),
                      style: const TextStyle(
                        color: Colors.white,
                        fontSize: 12,
                        fontFeatures: [FontFeature.tabularFigures()],
                      ),
                    ),
                    Expanded(
                      child: Slider(
                        value: durationMs > 0 ? positionMs / durationMs : 0.0,
                        onChanged: durationMs > 0
                            ? (v) {
                                final target = Duration(
                                  milliseconds: (v * durationMs).round(),
                                );
                                _controller.seekTo(target);
                                _scheduleHideControls();
                              }
                            : null,
                      ),
                    ),
                    Text(
                      formatDurationMs(durationMs),
                      style: const TextStyle(
                        color: Colors.white,
                        fontSize: 12,
                        fontFeatures: [FontFeature.tabularFigures()],
                      ),
                    ),
                    IconButton(
                      tooltip: _muted ? 'Unmute' : 'Mute',
                      icon: Icon(
                        _muted
                            ? Icons.volume_off_rounded
                            : Icons.volume_up_rounded,
                        color: Colors.white,
                      ),
                      onPressed: _toggleMute,
                    ),
                  ],
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}
