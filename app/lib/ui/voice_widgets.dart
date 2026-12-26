/// Voice note message bubbles, interactive waveform scrubber, and inline
/// composer recording bar (spec/media.md §3, §7).
library;

import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../facade.dart';
import '../media.dart';
import '../providers.dart';
import 'theme.dart';

/// Formats a playback speed (`1×`, `1.5×`, `2×`).
String formatPlaybackRate(double rate) =>
    rate == rate.roundToDouble() ? '${rate.toInt()}×' : '$rate×';

/// Renders an audio (`MediaKind.audio`) attachment inside a conversation
/// bubble: play/pause or download/progress/retry button, 32-bar interactive
/// waveform from `attachment.preview`, duration readout, and speed toggle.
class VoiceNoteBubbleContent extends ConsumerStatefulWidget {
  const VoiceNoteBubbleContent({
    super.key,
    required this.message,
    required this.mine,
    required this.attachment,
  });

  final AttachmentMessage message;
  final bool mine;
  final Attachment attachment;

  @override
  ConsumerState<VoiceNoteBubbleContent> createState() =>
      _VoiceNoteBubbleContentState();
}

class _VoiceNoteBubbleContentState
    extends ConsumerState<VoiceNoteBubbleContent> {
  bool _autoAttempted = false;
  bool _downloading = false;
  String? _localError;

  String get _playerId =>
      '${widget.message.conv}:${widget.message.sender}:${widget.message.messageId}';

  @override
  void didUpdateWidget(VoiceNoteBubbleContent oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.attachment.blobId != widget.attachment.blobId) {
      _autoAttempted = false;
      _downloading = false;
      _localError = null;
    }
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

  void _maybeAutoDownload(
    String? localPath,
    MediaTransfer? transfer,
    AutoDownloadPolicy? policy,
    NetworkKind? net,
  ) {
    if (_autoAttempted || _downloading || localPath != null) return;
    if (transfer?.state == MediaTransferState.downloading ||
        transfer?.state == MediaTransferState.uploading) {
      return;
    }
    if (policy == null || net == null) return;
    if (!shouldAutoDownload(widget.attachment, policy, net)) return;
    _autoAttempted = true;
    final blobId = widget.attachment.blobId;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || widget.attachment.blobId != blobId) return;
      unawaited(
        ref
            .read(autoDownloadQueueProvider)
            .run(
              _download,
              shouldRun: () {
                if (!mounted ||
                    _downloading ||
                    widget.attachment.blobId != blobId) {
                  return false;
                }
                if (widget.attachment.localPath != null) return false;
                final currentPolicy = ref.read(mediaAutoDownloadProvider).value;
                final currentNet = ref.read(networkKindProvider).value;
                if (currentPolicy == null ||
                    currentNet == null ||
                    !shouldAutoDownload(
                      widget.attachment,
                      currentPolicy,
                      currentNet,
                    )) {
                  return false;
                }
                final current = ref
                    .read(attachmentStatusProvider(widget.message))
                    .value;
                if (current?.localPath != null ||
                    current?.state == MediaTransferState.downloading ||
                    current?.state == MediaTransferState.uploading) {
                  return false;
                }
                return true;
              },
            ),
      );
    });
  }

  Future<void> _togglePlay(String localPath) async {
    final messenger = ScaffoldMessenger.of(context);
    try {
      await ref
          .read(voicePlayerProvider)
          .toggle(
            _playerId,
            localPath,
            message: widget.message,
            durationMs: widget.attachment.durationMs,
          );
    } catch (e) {
      if (mounted) {
        messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
      }
    }
  }

  Future<void> _scrubTo(
    String? localPath,
    double fraction,
    int totalMs,
  ) async {
    if (localPath == null || totalMs <= 0) return;
    final player = ref.read(voicePlayerProvider);
    final target = Duration(
      milliseconds: (fraction.clamp(0.0, 1.0) * totalMs).round(),
    );
    if (!player.isActive(_playerId)) {
      await _togglePlay(localPath);
    }
    if (player.isActive(_playerId)) {
      await player.seek(_playerId, target);
    }
  }

  @override
  Widget build(BuildContext context) {
    final transfer = ref.watch(attachmentStatusProvider(widget.message)).value;
    final policy = ref.watch(mediaAutoDownloadProvider).value;
    final net = ref.watch(networkKindProvider).value;
    final localPath = widget.attachment.localPath ?? transfer?.localPath;
    final player = ref.watch(voicePlayerProvider);

    _maybeAutoDownload(localPath, transfer, policy, net);

    final isDownloading =
        _downloading || transfer?.state == MediaTransferState.downloading;
    final isFailed =
        !isDownloading &&
        localPath == null &&
        (_localError != null || transfer?.state == MediaTransferState.failed);

    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final fg = widget.mine ? scheme.onPrimaryContainer : scheme.onSurface;
    final accent = scheme.primary;
    final metaColor = fg.withValues(alpha: 0.72);

    return ListenableBuilder(
      listenable: player,
      builder: (context, _) {
        final active = player.isActive(_playerId);
        final playing = player.isPlaying(_playerId);
        final totalMs =
            active && player.duration.inMilliseconds > 0
            ? player.duration.inMilliseconds
            : widget.attachment.durationMs;
        final posMs = active ? player.position.inMilliseconds : 0;
        final progress = active && totalMs > 0
            ? (posMs / totalMs).clamp(0.0, 1.0)
            : 0.0;

        final String subtitle;
        if (active) {
          subtitle =
              '${formatDurationMs(posMs)} / ${formatDurationMs(totalMs)}';
        } else if (localPath != null) {
          subtitle = formatDurationMs(totalMs);
        } else if (isDownloading) {
          final done = transfer?.bytesDone ?? 0;
          final total = transfer?.bytesTotal ?? widget.attachment.ciphertextSize;
          subtitle = total > 0
              ? '${formatBytes(done)} / ${formatBytes(total)}'
              : 'Downloading…';
        } else if (isFailed) {
          subtitle = '${formatDurationMs(totalMs)} · Tap to retry';
        } else {
          subtitle =
              '${formatDurationMs(totalMs)} · ${formatBytes(widget.attachment.plaintextSize)}';
        }

        final dlBytesDone = transfer?.bytesDone ?? 0;
        final dlBytesTotal =
            transfer?.bytesTotal ?? widget.attachment.ciphertextSize;
        final dlProgress = dlBytesTotal > 0
            ? (dlBytesDone / dlBytesTotal).clamp(0.0, 1.0)
            : null;

        return SizedBox(
          width: 236,
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.center,
            children: [
              if (localPath != null)
                _CircleControlButton(
                  key: ValueKey('voice play ${widget.attachment.blobId}'),
                  tooltip: playing ? 'Pause voice note' : 'Play voice note',
                  background: accent,
                  foreground: scheme.onPrimary,
                  icon: playing ? Icons.pause_rounded : Icons.play_arrow_rounded,
                  onTap: () => _togglePlay(localPath),
                )
              else if (isDownloading)
                _DownloadingControlButton(
                  key: ValueKey('voice download ${widget.attachment.blobId}'),
                  background: accent.withValues(alpha: 0.16),
                  foreground: accent,
                  progress: dlProgress != null && dlProgress > 0
                      ? dlProgress
                      : null,
                  onTap: _cancel,
                )
              else
                _CircleControlButton(
                  key: ValueKey('voice download ${widget.attachment.blobId}'),
                  tooltip: isFailed ? 'Retry download' : 'Download voice note',
                  background: accent.withValues(alpha: 0.16),
                  foreground: accent,
                  icon: isFailed ? Icons.refresh : Icons.download_rounded,
                  onTap: _download,
                ),
              const SizedBox(width: Space.s),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    _InteractiveWaveform(
                      key: ValueKey('voice wave ${widget.attachment.blobId}'),
                      peaks: widget.attachment.preview,
                      progress: progress,
                      playedColor: accent,
                      unplayedColor: fg.withValues(alpha: 0.28),
                      enabled: localPath != null && totalMs > 0,
                      onScrub: (f) => _scrubTo(localPath, f, totalMs),
                    ),
                    const SizedBox(height: 4),
                    Row(
                      children: [
                        Expanded(
                          child: Text(
                            subtitle,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: theme.textTheme.labelSmall?.copyWith(
                              color: isFailed ? scheme.error : metaColor,
                              fontFeatures: const [
                                FontFeature.tabularFigures(),
                              ],
                            ),
                          ),
                        ),
                        if (active) ...[
                          const SizedBox(width: Space.xs),
                          InkWell(
                            key: ValueKey(
                              'voice rate ${widget.attachment.blobId}',
                            ),
                            borderRadius: BorderRadius.circular(10),
                            onTap: player.cycleRate,
                            child: Container(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 6,
                                vertical: 1,
                              ),
                              decoration: BoxDecoration(
                                color: accent.withValues(alpha: 0.16),
                                borderRadius: BorderRadius.circular(10),
                              ),
                              child: Text(
                                formatPlaybackRate(player.rate),
                                style: theme.textTheme.labelSmall?.copyWith(
                                  color: accent,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ),
                          ),
                        ],
                      ],
                    ),
                  ],
                ),
              ),
            ],
          ),
        );
      },
    );
  }
}

class _CircleControlButton extends StatelessWidget {
  const _CircleControlButton({
    super.key,
    required this.tooltip,
    required this.background,
    required this.foreground,
    required this.icon,
    required this.onTap,
  });

  final String tooltip;
  final Color background;
  final Color foreground;
  final IconData icon;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return Tooltip(
      message: tooltip,
      child: Material(
        color: background,
        shape: const CircleBorder(),
        child: InkWell(
          customBorder: const CircleBorder(),
          onTap: onTap,
          child: SizedBox(
            width: 40,
            height: 40,
            child: Icon(icon, color: foreground, size: 24),
          ),
        ),
      ),
    );
  }
}

class _DownloadingControlButton extends StatelessWidget {
  const _DownloadingControlButton({
    super.key,
    required this.background,
    required this.foreground,
    required this.progress,
    required this.onTap,
  });

  final Color background;
  final Color foreground;
  final double? progress;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return Tooltip(
      message: 'Cancel download',
      child: Material(
        color: background,
        shape: const CircleBorder(),
        child: InkWell(
          customBorder: const CircleBorder(),
          onTap: onTap,
          child: SizedBox(
            width: 40,
            height: 40,
            child: Stack(
              alignment: Alignment.center,
              children: [
                SizedBox(
                  width: 30,
                  height: 30,
                  child: CircularProgressIndicator(
                    value: progress,
                    strokeWidth: 2.5,
                    color: foreground,
                  ),
                ),
                Icon(Icons.close, color: foreground, size: 16),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _InteractiveWaveform extends StatelessWidget {
  const _InteractiveWaveform({
    super.key,
    required this.peaks,
    required this.progress,
    required this.playedColor,
    required this.unplayedColor,
    required this.enabled,
    required this.onScrub,
  });

  final List<int> peaks;
  final double progress;
  final Color playedColor;
  final Color unplayedColor;
  final bool enabled;
  final ValueChanged<double> onScrub;

  void _handleLocalDx(BuildContext context, double dx) {
    if (!enabled) return;
    final box = context.findRenderObject() as RenderBox?;
    final width = box?.size.width ?? 0;
    if (width <= 0) return;
    onScrub((dx / width).clamp(0.0, 1.0));
  }

  @override
  Widget build(BuildContext context) {
    final bars = peaks.isNotEmpty
        ? peaks
        : const <int>[
            48, 84, 128, 176, 140, 96, 160, 210, 180, 112, 72, 152, 200, 168,
            120, 88, 144, 192, 156, 104, 76, 136, 184, 148, 92, 64, 124, 164,
            132, 96, 72, 52,
          ];
    return Builder(
      builder: (ctx) => GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTapDown: (d) => _handleLocalDx(ctx, d.localPosition.dx),
        onHorizontalDragUpdate: (d) => _handleLocalDx(ctx, d.localPosition.dx),
        child: SizedBox(
          width: double.infinity,
          height: 28,
          child: CustomPaint(
            painter: _WaveformPainter(
              bars: bars,
              progress: progress,
              playedColor: playedColor,
              unplayedColor: unplayedColor,
            ),
          ),
        ),
      ),
    );
  }
}

class _WaveformPainter extends CustomPainter {
  const _WaveformPainter({
    required this.bars,
    required this.progress,
    required this.playedColor,
    required this.unplayedColor,
  });

  final List<int> bars;
  final double progress;
  final Color playedColor;
  final Color unplayedColor;

  @override
  void paint(Canvas canvas, Size size) {
    if (bars.isEmpty || size.width <= 0 || size.height <= 0) return;
    final count = bars.length;
    final step = size.width / count;
    final barWidth = math.max(2.0, math.min(3.5, step * 0.62));
    final radius = Radius.circular(barWidth / 2);
    final minH = 3.0;
    final maxH = size.height - 2.0;

    final playedPaint = Paint()..color = playedColor;
    final unplayedPaint = Paint()..color = unplayedColor;
    final cutoffX = progress * size.width;

    for (var i = 0; i < count; i++) {
      final norm = (bars[i].clamp(0, 255)) / 255.0;
      final h = minH + norm * (maxH - minH);
      final cx = (i + 0.5) * step;
      final top = (size.height - h) / 2;
      final rect = RRect.fromRectAndRadius(
        Rect.fromLTWH(cx - barWidth / 2, top, barWidth, h),
        radius,
      );
      canvas.drawRRect(rect, cx <= cutoffX ? playedPaint : unplayedPaint);
    }
  }

  @override
  bool shouldRepaint(_WaveformPainter old) =>
      old.progress != progress ||
      old.playedColor != playedColor ||
      old.unplayedColor != unplayedColor ||
      old.bars != bars;
}

/// Full-width inline composer bar shown while recording a voice note (or
/// holding at the 5:00 cap ready to send or discard).
class VoiceRecordingBar extends StatelessWidget {
  const VoiceRecordingBar({
    super.key,
    required this.elapsed,
    required this.samples,
    required this.atCap,
    required this.onCancel,
    required this.onSend,
  });

  final Duration elapsed;
  final List<double> samples;
  final bool atCap;
  final VoidCallback onCancel;
  final VoidCallback onSend;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final liveBars = <int>[
      for (final s in samples) (s.clamp(0.0, 1.0) * 255).round(),
    ];

    return Row(
      key: const Key('voice recording bar'),
      children: [
        IconButton(
          key: const Key('cancel voice recording'),
          tooltip: 'Discard voice note',
          icon: Icon(Icons.delete_outline, color: scheme.error),
          onPressed: onCancel,
        ),
        Expanded(
          child: Container(
            padding: const EdgeInsets.symmetric(
              horizontal: Space.m,
              vertical: Space.s,
            ),
            decoration: BoxDecoration(
              color: scheme.surfaceContainerHigh,
              borderRadius: BorderRadius.circular(24),
            ),
            child: Row(
              children: [
                if (atCap)
                  Icon(Icons.mic_off, size: 16, color: scheme.primary)
                else
                  Container(
                    width: 10,
                    height: 10,
                    decoration: BoxDecoration(
                      color: scheme.error,
                      shape: BoxShape.circle,
                    ),
                  ),
                const SizedBox(width: Space.s),
                Text(
                  formatDurationMs(elapsed.inMilliseconds),
                  key: const Key('voice recording timer'),
                  style: theme.textTheme.labelLarge?.copyWith(
                    fontFeatures: const [FontFeature.tabularFigures()],
                  ),
                ),
                const SizedBox(width: Space.s),
                Expanded(
                  child: SizedBox(
                    height: 24,
                    child: CustomPaint(
                      painter: _WaveformPainter(
                        bars: liveBars.isEmpty
                            ? const <int>[16, 16, 16, 16, 16, 16, 16, 16]
                            : liveBars,
                        progress: 1.0,
                        playedColor: atCap
                            ? scheme.primary
                            : scheme.error.withValues(alpha: 0.75),
                        unplayedColor: scheme.onSurfaceVariant.withValues(
                          alpha: 0.25,
                        ),
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(width: Space.xs),
        IconButton.filled(
          key: const Key('send voice recording'),
          tooltip: 'Send voice note',
          icon: const Icon(Icons.send),
          onPressed: onSend,
        ),
      ],
    );
  }
}
