/// Photo message bubbles, send preview dialog, and full-screen photo viewer
/// (spec/media.md §3, §7).
library;

import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:share_plus/share_plus.dart';

import '../facade.dart';
import '../media.dart';
import '../providers.dart';
import '../vault.dart';
import 'theme.dart';
import 'thumbhash.dart';

/// Bounded in-memory LRU cache of decrypted encrypted-photo [MemoryImage]s
/// keyed by local `.enc` path so scrolling bubbles in a conversation does not
/// re-decrypt from disk on every mount. Cleared on profile teardown and media
/// cache clear.
const int _decryptedPhotoCacheLimit = 24;
final LinkedHashMap<String, MemoryImage> _decryptedPhotoCache =
    LinkedHashMap<String, MemoryImage>();
int _decryptedPhotoCacheEpoch = 0;

MemoryImage? _cachedPhotoImage(String path) {
  final hit = _decryptedPhotoCache.remove(path);
  if (hit != null) {
    _decryptedPhotoCache[path] = hit;
  }
  return hit;
}

MemoryImage _putPhotoImage(String path, Uint8List bytes, int epoch) {
  final img = MemoryImage(bytes);
  if (epoch != _decryptedPhotoCacheEpoch) {
    return img;
  }
  _decryptedPhotoCache.remove(path);
  _decryptedPhotoCache[path] = img;
  while (_decryptedPhotoCache.length > _decryptedPhotoCacheLimit) {
    _decryptedPhotoCache.remove(_decryptedPhotoCache.keys.first);
  }
  return img;
}

/// Drops all in-memory decrypted photo references (called on profile switch,
/// teardown, and media cache clear).
void clearDecryptedPhotoCache() {
  _decryptedPhotoCacheEpoch++;
  _decryptedPhotoCache.clear();
}

/// Shares a local file at [path] through the platform share sheet.
typedef ShareFile = Future<void> Function(String path, Rect? origin);

/// Platform file share sheet; widget tests override it.
final shareFileProvider = Provider<ShareFile>(
  (_) =>
      (path, origin) => SharePlus.instance.share(
        ShareParams(files: [XFile(path)], sharePositionOrigin: origin),
      ),
);

/// Renders an attachment inside a conversation bubble: shows the decrypted
/// local image when cached, otherwise the ThumbHash placeholder with download
/// progress / tap-to-download overlay, and triggers policy-respecting
/// auto-download once per attachment.
class PhotoBubbleContent extends ConsumerStatefulWidget {
  const PhotoBubbleContent({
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
  ConsumerState<PhotoBubbleContent> createState() => _PhotoBubbleContentState();
}

class _PhotoBubbleContentState extends ConsumerState<PhotoBubbleContent> {
  Uint8List? _thumbBmp;
  MemoryImage? _decryptedImage;
  String? _decryptedPath;
  String? _failedPath;
  bool _loadingBytes = false;
  bool _autoAttempted = false;
  bool _downloading = false;
  String? _localError;

  @override
  void initState() {
    super.initState();
    _decodeThumb();
  }

  void _clearDecrypted() {
    _decryptedImage = null;
    _decryptedPath = null;
    _failedPath = null;
    _loadingBytes = false;
  }

  @override
  void didUpdateWidget(PhotoBubbleContent oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.attachment.blobId != widget.attachment.blobId) {
      _autoAttempted = false;
      _downloading = false;
      _localError = null;
      _clearDecrypted();
      _decodeThumb();
    }
  }

  void _ensureDecrypted(String localPath, {bool forceRetry = false}) {
    if (!localPath.toLowerCase().endsWith('.enc')) return;
    if (!forceRetry &&
        (_decryptedPath == localPath ||
            _failedPath == localPath ||
            _loadingBytes)) {
      return;
    }
    if (!forceRetry) {
      final cached = _cachedPhotoImage(localPath);
      if (cached != null) {
        _decryptedImage = cached;
        _decryptedPath = localPath;
        _failedPath = null;
        return;
      }
    }
    if (_loadingBytes) return;
    _loadingBytes = true;
    _failedPath = null;
    _decryptedPath = localPath;
    final epoch = _decryptedPhotoCacheEpoch;
    ref
        .read(facadeProvider)
        .readAttachmentBytes(widget.message)
        .then(
          (bytes) {
            if (!mounted || _decryptedPath != localPath) return;
            final image = _putPhotoImage(localPath, bytes, epoch);
            setState(() {
              _decryptedImage = image;
              _loadingBytes = false;
            });
          },
          onError: (_) {
            if (mounted && _decryptedPath == localPath) {
              setState(() {
                _decryptedPath = null;
                _failedPath = localPath;
                _loadingBytes = false;
              });
            }
          },
        );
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
        4 / 3;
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

  void _openViewer(String path) {
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => PhotoViewerScreen(
          path: path,
          message: widget.message,
          bytes: _decryptedImage?.bytes,
          heroTag: _heroTag,
          title: '${widget.senderLabel} · ${widget.timeLabel}',
          caption: widget.caption,
        ),
      ),
    );
  }

  String get _heroTag =>
      'photo-${widget.message.conv}-${widget.message.sender}-${widget.message.messageId}';

  @override
  Widget build(BuildContext context) {
    final transfer = ref.watch(attachmentStatusProvider(widget.message)).value;
    final policy = ref.watch(mediaAutoDownloadProvider).value;
    final net = ref.watch(networkKindProvider).value;
    final localPath = widget.attachment.localPath ?? transfer?.localPath;

    _maybeAutoDownload(localPath, transfer, policy, net);
    if (localPath != null) {
      _ensureDecrypted(localPath);
    } else if (_decryptedImage != null || _decryptedPath != null) {
      _clearDecrypted();
    }

    final isEncrypted = localPath?.toLowerCase().endsWith('.enc') ?? false;
    final isDownloading =
        _downloading || transfer?.state == MediaTransferState.downloading;
    final isFailed =
        !isDownloading &&
        localPath == null &&
        (_localError != null || transfer?.state == MediaTransferState.failed);
    final scheme = Theme.of(context).colorScheme;
    final ratio = _aspectRatio();
    final width = 236.0;
    final height = (width / ratio).clamp(120.0, 320.0);

    return ClipRRect(
      borderRadius: BorderRadius.circular(12),
      child: SizedBox(
        width: width,
        height: height,
        child: localPath != null
            ? GestureDetector(
                key: ValueKey('photo ready ${widget.attachment.blobId}'),
                onTap: () {
                  if (_failedPath == localPath) {
                    _ensureDecrypted(localPath, forceRetry: true);
                  }
                  _openViewer(localPath);
                },
                child: Hero(
                  tag: _heroTag,
                  child: isEncrypted
                      ? (_decryptedImage != null
                            ? Image(
                                image: _decryptedImage!,
                                fit: BoxFit.cover,
                                gaplessPlayback: true,
                                errorBuilder: (context, _, _) => Container(
                                  color: scheme.surfaceContainerHighest,
                                  alignment: Alignment.center,
                                  child: Icon(
                                    Icons.broken_image_outlined,
                                    color: scheme.onSurfaceVariant,
                                  ),
                                ),
                              )
                            : (_thumbBmp != null
                                  ? Image.memory(
                                      _thumbBmp!,
                                      fit: BoxFit.cover,
                                      gaplessPlayback: true,
                                    )
                                  : Container(
                                      color: scheme.surfaceContainerHighest,
                                    )))
                      : Image.file(
                          File(localPath),
                          fit: BoxFit.cover,
                          errorBuilder: (context, _, _) => Container(
                            color: scheme.surfaceContainerHighest,
                            alignment: Alignment.center,
                            child: Icon(
                              Icons.broken_image_outlined,
                              color: scheme.onSurfaceVariant,
                            ),
                          ),
                        ),
                ),
              )
            : GestureDetector(
                key: ValueKey('photo download ${widget.attachment.blobId}'),
                onTap: isDownloading ? _cancel : _download,
                child: Stack(
                  fit: StackFit.expand,
                  children: [
                    if (_thumbBmp case final bmp?)
                      Image.memory(
                        bmp,
                        fit: BoxFit.cover,
                        gaplessPlayback: true,
                      )
                    else
                      Container(color: scheme.surfaceContainerHighest),
                    Container(color: Colors.black26),
                    Center(
                      child: Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: Space.m,
                          vertical: Space.s,
                        ),
                        decoration: BoxDecoration(
                          color: Colors.black54,
                          borderRadius: BorderRadius.circular(20),
                        ),
                        child: isDownloading
                            ? _DownloadingBadge(
                                bytesDone: transfer?.bytesDone ?? 0,
                                bytesTotal:
                                    transfer?.bytesTotal ??
                                    widget.attachment.ciphertextSize,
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
                  ],
                ),
              ),
      ),
    );
  }
}

class _DownloadingBadge extends StatelessWidget {
  const _DownloadingBadge({required this.bytesDone, required this.bytesTotal});

  final int bytesDone;
  final int bytesTotal;

  @override
  Widget build(BuildContext context) {
    final progress = bytesTotal > 0
        ? (bytesDone / bytesTotal).clamp(0.0, 1.0)
        : null;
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
          bytesTotal > 0 ? formatBytes(bytesTotal) : 'Downloading…',
          style: const TextStyle(
            color: Colors.white,
            fontSize: 12,
            fontWeight: FontWeight.w500,
          ),
        ),
        const SizedBox(width: Space.xs),
        const Icon(Icons.close, color: Colors.white70, size: 16),
      ],
    );
  }
}

/// Preview and optional caption dialog shown after picking a photo and before
/// uploading it to the mailbox. Returns the caption on Send, or null on Cancel.
class PhotoSendDialog extends StatefulWidget {
  const PhotoSendDialog({
    super.key,
    required this.path,
    this.initialCaption = '',
  });

  final String path;
  final String initialCaption;

  @override
  State<PhotoSendDialog> createState() => _PhotoSendDialogState();
}

class _PhotoSendDialogState extends State<PhotoSendDialog> {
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
    return AlertDialog(
      title: const Text('Send photo'),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            ClipRRect(
              borderRadius: BorderRadius.circular(12),
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxHeight: 260),
                child: Image.file(
                  File(widget.path),
                  fit: BoxFit.contain,
                  errorBuilder: (context, _, _) => Container(
                    height: 120,
                    color: scheme.surfaceContainerHighest,
                    alignment: Alignment.center,
                    child: Icon(
                      Icons.photo_outlined,
                      size: 40,
                      color: scheme.onSurfaceVariant,
                    ),
                  ),
                ),
              ),
            ),
            const SizedBox(height: Space.m),
            TextField(
              key: const Key('photo caption'),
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
          key: const Key('confirm send photo'),
          icon: const Icon(Icons.send, size: 18),
          label: const Text('Send'),
          onPressed: err == null
              ? () => Navigator.of(context).pop(_caption.text.trim())
              : null,
        ),
      ],
    );
  }
}

/// Full-screen pinch-to-zoom viewer for a downloaded photo.
class PhotoViewerScreen extends ConsumerStatefulWidget {
  const PhotoViewerScreen({
    super.key,
    required this.path,
    this.message,
    this.bytes,
    required this.heroTag,
    required this.title,
    required this.caption,
  });

  final String path;
  final AttachmentMessage? message;
  final Uint8List? bytes;
  final String heroTag;
  final String title;
  final String caption;

  @override
  ConsumerState<PhotoViewerScreen> createState() => _PhotoViewerScreenState();
}

class _PhotoViewerScreenState extends ConsumerState<PhotoViewerScreen> {
  Future<MemoryImage>? _decryptFuture;
  MemoryImage? _image;

  @override
  void initState() {
    super.initState();
    final isEncrypted = widget.path.toLowerCase().endsWith('.enc');
    if (widget.bytes case final b?) {
      _image = MemoryImage(b);
    } else if (isEncrypted && widget.message != null) {
      final cached = _cachedPhotoImage(widget.path);
      if (cached != null) {
        _image = cached;
      } else {
        final epoch = _decryptedPhotoCacheEpoch;
        _decryptFuture = ref
            .read(facadeProvider)
            .readAttachmentBytes(widget.message!)
            .then(
              (b) => mounted
                  ? _putPhotoImage(widget.path, b, epoch)
                  : MemoryImage(b),
            );
      }
    }
  }

  Future<void> _share(BuildContext btnContext) async {
    final messenger = ScaffoldMessenger.of(context);
    final box = btnContext.findRenderObject() as RenderBox?;
    final origin = box == null || !box.hasSize
        ? null
        : box.localToGlobal(Offset.zero) & box.size;
    final shareCacheDir = ref.read(shareCacheDirProvider);
    String? exportedPath;
    try {
      final sharePath =
          widget.path.toLowerCase().endsWith('.enc') && widget.message != null
          ? exportedPath = await ref
                .read(facadeProvider)
                .exportAttachmentForShare(widget.message!)
          : widget.path;
      await ref.read(shareFileProvider)(sharePath, origin);
    } catch (e) {
      if (mounted) {
        messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
      }
    } finally {
      await VaultOrchestrator.cleanupShareExport(exportedPath, shareCacheDir);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: Colors.black,
      appBar: AppBar(
        backgroundColor: Colors.black87,
        foregroundColor: Colors.white,
        title: Text(widget.title, style: const TextStyle(fontSize: 16)),
        actions: [
          Builder(
            builder: (btnContext) => IconButton(
              tooltip: 'Share photo',
              icon: const Icon(Icons.share),
              onPressed: () => _share(btnContext),
            ),
          ),
        ],
      ),
      body: Column(
        children: [
          Expanded(
            child: Center(
              child: InteractiveViewer(
                minScale: 0.5,
                maxScale: 4.0,
                child: Hero(
                  tag: widget.heroTag,
                  child: _image != null
                      ? Image(
                          image: _image!,
                          fit: BoxFit.contain,
                          errorBuilder: (context, _, _) => const Icon(
                            Icons.broken_image_outlined,
                            color: Colors.white70,
                            size: 48,
                          ),
                        )
                      : _decryptFuture != null
                      ? FutureBuilder<MemoryImage>(
                          future: _decryptFuture,
                          builder: (context, snap) {
                            if (snap.hasData) {
                              return Image(
                                image: snap.data!,
                                fit: BoxFit.contain,
                                errorBuilder: (context, _, _) => const Icon(
                                  Icons.broken_image_outlined,
                                  color: Colors.white70,
                                  size: 48,
                                ),
                              );
                            }
                            if (snap.hasError) {
                              return const Icon(
                                Icons.broken_image_outlined,
                                color: Colors.white70,
                                size: 48,
                              );
                            }
                            return const CircularProgressIndicator(
                              color: Colors.white,
                            );
                          },
                        )
                      : Image.file(
                          File(widget.path),
                          fit: BoxFit.contain,
                          errorBuilder: (context, _, _) => const Icon(
                            Icons.broken_image_outlined,
                            color: Colors.white70,
                            size: 48,
                          ),
                        ),
                ),
              ),
            ),
          ),
          if (widget.caption.isNotEmpty)
            SafeArea(
              top: false,
              child: Container(
                width: double.infinity,
                color: Colors.black87,
                padding: const EdgeInsets.all(Space.m),
                child: Text(
                  widget.caption,
                  style: const TextStyle(color: Colors.white),
                ),
              ),
            ),
        ],
      ),
    );
  }
}
