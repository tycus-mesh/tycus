/// Platform photo picker, voice recorder, audio playback, network connectivity
/// abstraction, and client media policies (spec/media.md §7).
library;

import 'dart:async';
import 'dart:collection';
import 'dart:io';

import 'package:audioplayers/audioplayers.dart' as ap;
import 'package:connectivity_plus/connectivity_plus.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:image_picker/image_picker.dart';
import 'package:record/record.dart' as rec;

import 'facade.dart';

/// Auto-download ceiling for photos and voice notes (2 MiB, spec/media.md §7).
const int autoDownloadMaxBytes = 2 * 1024 * 1024;

/// Maximum prepared video size (25 MiB, spec/media.md §7).
const int videoMaxBytes = 25 * 1024 * 1024;

/// Target maximum short-side resolution for transcoded video (720p).
const int videoMaxShortSide = 720;

/// Maximum UTF-8 byte length of an attachment caption (spec/media.md §3).
const int maxCaptionBytes = 4000;

final _tempMediaName = RegExp(
  r'^tycus_(voice|vid|poster|share_vid|share_poster)_.*\.(wav|mp4|jpg)$',
);

/// Removes the voice notes, transcoded videos and posters a crash left
/// unencrypted in [dirPath].
void cleanTempMediaFiles(String dirPath) {
  try {
    for (final entry in Directory(dirPath).listSync(followLinks: false)) {
      if (entry is! File ||
          !_tempMediaName.hasMatch(entry.uri.pathSegments.last)) {
        continue;
      }
      try {
        entry.deleteSync();
      } catch (_) {}
    }
  } catch (_) {}
}

/// Maximum voice note duration (5 minutes, spec/media.md §7).
const Duration voiceNoteMaxDuration = Duration(minutes: 5);

/// Minimum voice note duration to guard against accidental taps.
const Duration voiceNoteMinDuration = Duration(milliseconds: 300);

/// Playback speeds offered on voice notes.
const List<double> voicePlaybackRates = [1.0, 1.5, 2.0];

/// A photo or video selected from the device's unified media picker.
class PickedMedia {
  const PickedMedia({required this.path, required this.kind});

  final String path;
  final MediaKind kind;
}

const _videoExtensions = {
  'mp4',
  'm4v',
  'mov',
  'webm',
  'mkv',
  '3gp',
  '3gpp',
  'avi',
  'ts',
  'mts',
  'm2ts',
  'mpeg',
  'mpg',
  'ogv',
};

/// Classifies a picked file as [MediaKind.video] or [MediaKind.photo] from its
/// reported MIME type (when present) or filename extension.
MediaKind classifyPickedMedia(String path, {String? mimeType}) {
  final mime = mimeType?.trim().toLowerCase();
  if (mime != null && mime.isNotEmpty) {
    if (mime.startsWith('video/')) return MediaKind.video;
    if (mime.startsWith('image/')) return MediaKind.photo;
  }
  final dot = path.lastIndexOf('.');
  if (dot != -1 && dot + 1 < path.length) {
    final ext = path.substring(dot + 1).toLowerCase();
    if (_videoExtensions.contains(ext)) return MediaKind.video;
  }
  return MediaKind.photo;
}

/// Abstraction over the platform unified photo+video picker so widget tests
/// inject a fake.
abstract interface class MediaPicker {
  /// Opens the gallery/files picker for both photos and videos, returning the
  /// selected file or null if cancelled.
  Future<PickedMedia?> pick();
}

class PlatformMediaPicker implements MediaPicker {
  final ImagePicker _picker = ImagePicker();

  @override
  Future<PickedMedia?> pick() async {
    final file = await _picker.pickMedia(
      // Avoid extra photo-library metadata prompts on iOS; Rust/transcoder
      // strip metadata anyway.
      requestFullMetadata: false,
    );
    if (file == null) return null;
    return PickedMedia(
      path: file.path,
      kind: classifyPickedMedia(file.path, mimeType: file.mimeType),
    );
  }
}

/// Output of OS-native video transcoding + poster extraction (spec/media.md §7).
class PreparedVideo {
  const PreparedVideo({
    required this.path,
    this.posterPath,
    required this.width,
    required this.height,
    required this.durationMs,
    required this.sizeBytes,
  });

  final String path;
  final String? posterPath;
  final int width;
  final int height;
  final int durationMs;
  final int sizeBytes;
}

/// Thrown when the user cancels an active video transcode.
class VideoTranscodeCancelled implements Exception {
  const VideoTranscodeCancelled();

  @override
  String toString() => 'Video preparation cancelled.';
}

/// Abstraction over OS-native H.264/AAC MP4 video transcoding + poster
/// extraction so widget tests inject a fake.
abstract interface class VideoTranscoder {
  Future<PreparedVideo> transcode({
    required String inputPath,
    required String outputPath,
    required String posterPath,
    int maxShortSide = videoMaxShortSide,
    int maxBytes = videoMaxBytes,
  });

  Future<void> cancel();
}

class PlatformVideoTranscoder implements VideoTranscoder {
  static const _channel = MethodChannel('tycus/video');

  @override
  Future<PreparedVideo> transcode({
    required String inputPath,
    required String outputPath,
    required String posterPath,
    int maxShortSide = videoMaxShortSide,
    int maxBytes = videoMaxBytes,
  }) async {
    if (!Platform.isAndroid && !Platform.isIOS) {
      throw StateError('Video upload is supported on Android and iOS devices.');
    }
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('transcode', {
        'inputPath': inputPath,
        'outputPath': outputPath,
        'posterPath': posterPath,
        'maxShortSide': maxShortSide,
        'maxBytes': maxBytes,
      });
      if (res == null) {
        throw StateError('Video transcoder returned no result.');
      }
      return PreparedVideo(
        path: res['path'] as String? ?? outputPath,
        posterPath: res['posterPath'] as String?,
        width: (res['width'] as num?)?.toInt() ?? 0,
        height: (res['height'] as num?)?.toInt() ?? 0,
        durationMs: (res['durationMs'] as num?)?.toInt() ?? 0,
        sizeBytes: (res['sizeBytes'] as num?)?.toInt() ?? 0,
      );
    } on PlatformException catch (e) {
      if (e.code == 'CANCELLED') {
        throw const VideoTranscodeCancelled();
      }
      throw StateError(e.message ?? 'Failed to prepare video.');
    }
  }

  @override
  Future<void> cancel() async {
    if (!Platform.isAndroid && !Platform.isIOS) return;
    try {
      await _channel.invokeMethod<void>('cancel');
    } catch (_) {
      // Best-effort cancellation.
    }
  }
}

/// Coarse IP connectivity kind used to evaluate [AutoDownloadPolicy].
enum NetworkKind { none, wifi, other }

/// Abstraction over platform network connectivity so tests inject a fake.
abstract interface class NetConnectivity {
  Future<NetworkKind> current();
  Stream<NetworkKind> onChanged();
}

NetworkKind _classifyConnectivity(List<ConnectivityResult> results) {
  if (results.contains(ConnectivityResult.wifi) ||
      results.contains(ConnectivityResult.ethernet)) {
    return NetworkKind.wifi;
  }
  if (results.any(
    (r) =>
        r == ConnectivityResult.mobile ||
        r == ConnectivityResult.vpn ||
        r == ConnectivityResult.other,
  )) {
    return NetworkKind.other;
  }
  return NetworkKind.none;
}

class PlatformConnectivity implements NetConnectivity {
  final Connectivity _c = Connectivity();

  @override
  Future<NetworkKind> current() async {
    try {
      return _classifyConnectivity(await _c.checkConnectivity());
    } catch (_) {
      return NetworkKind.other;
    }
  }

  @override
  Stream<NetworkKind> onChanged() =>
      _c.onConnectivityChanged.map(_classifyConnectivity);
}

/// Whether [a] should be downloaded automatically under [policy] and [net]
/// (spec/media.md §7):
/// - Already cached (`localPath != null`): false.
/// - Video, or any attachment > 2 MiB: always tap-to-download (false).
/// - Photos / voice notes <= 2 MiB: auto-download on any IP when `anyIp`, on
///   Wi-Fi/Ethernet only when `wifiOnly`, never when `manual`.
bool shouldAutoDownload(
  Attachment a,
  AutoDownloadPolicy policy,
  NetworkKind net,
) {
  if (a.localPath != null) return false;
  if (a.mediaKind == MediaKind.video) return false;
  if (a.plaintextSize > autoDownloadMaxBytes) return false;
  return switch (policy) {
    AutoDownloadPolicy.anyIp => net != NetworkKind.none,
    AutoDownloadPolicy.wifiOnly => net == NetworkKind.wifi,
    AutoDownloadPolicy.manual => false,
  };
}

/// Human-readable byte count ("840 B", "312 KB", "1.4 MB").
String formatBytes(int bytes) {
  if (bytes < 1024) return '$bytes B';
  if (bytes < 1024 * 1024) {
    final kb = bytes / 1024;
    return kb >= 100 ? '${kb.round()} KB' : '${kb.toStringAsFixed(1)} KB';
  }
  if (bytes < 1024 * 1024 * 1024) {
    final mb = bytes / (1024 * 1024);
    return mb >= 100 ? '${mb.round()} MB' : '${mb.toStringAsFixed(1)} MB';
  }
  return '${(bytes / (1024 * 1024 * 1024)).toStringAsFixed(2)} GB';
}

/// User-facing label for an [AutoDownloadPolicy].
String autoDownloadLabel(AutoDownloadPolicy policy) => switch (policy) {
  AutoDownloadPolicy.anyIp => 'Any IP connection',
  AutoDownloadPolicy.wifiOnly => 'Wi-Fi only',
  AutoDownloadPolicy.manual => 'Manual (tap to download)',
};

/// Formats a millisecond duration as `m:ss` (e.g. `0:00`, `0:34`, `5:00`).
String formatDurationMs(int ms) {
  final clamped = ms < 0 ? 0 : ms;
  final totalSeconds = (clamped / 1000).round();
  final minutes = totalSeconds ~/ 60;
  final seconds = totalSeconds % 60;
  return '$minutes:${seconds.toString().padLeft(2, '0')}';
}

/// Maps a microphone level in dBFS (typically `-55`..`0`) into `0.0`..`1.0`.
double normalizeAmplitudeDb(double dbfs) {
  if (!dbfs.isFinite) return 0.0;
  const minDb = -55.0;
  const maxDb = -3.0;
  return ((dbfs - minDb) / (maxDb - minDb)).clamp(0.0, 1.0);
}

/// Abstraction over microphone recording so widget tests inject a fake.
abstract interface class VoiceRecorder {
  Future<bool> hasPermission();
  Future<void> start(String outputPath);
  Future<String?> stop();
  Future<void> cancel();
  Stream<double> amplitudeStream();
  Future<void> dispose();
}

class PlatformVoiceRecorder implements VoiceRecorder {
  rec.AudioRecorder? _recorder;
  rec.AudioRecorder get _r => _recorder ??= rec.AudioRecorder();

  @override
  Future<bool> hasPermission() => _r.hasPermission();

  @override
  Future<void> start(String outputPath) => _r.start(
    const rec.RecordConfig(
      encoder: rec.AudioEncoder.wav,
      sampleRate: 48000,
      numChannels: 1,
      echoCancel: true,
      noiseSuppress: true,
    ),
    path: outputPath,
  );

  @override
  Future<String?> stop() => _recorder?.stop() ?? Future.value(null);

  @override
  Future<void> cancel() => _recorder?.cancel() ?? Future.value();

  @override
  Stream<double> amplitudeStream() => _r
      .onAmplitudeChanged(const Duration(milliseconds: 100))
      .map((a) => normalizeAmplitudeDb(a.current));

  @override
  Future<void> dispose() async {
    final r = _recorder;
    _recorder = null;
    if (r != null) await r.dispose();
  }
}

/// Coarse playback state for a voice note.
enum PlaybackStatus { stopped, playing, paused }

/// Abstraction over platform audio playback so widget tests inject a fake.
abstract interface class AudioPlayback {
  Stream<PlaybackStatus> get onStateChanged;
  Stream<Duration> get onPositionChanged;
  Stream<Duration> get onDurationChanged;
  Stream<void> get onComplete;

  Future<void> playFile(String path, {double rate = 1.0});
  Future<void> playUrl(String url, {String? mimeType, double rate = 1.0});
  Future<void> pause();
  Future<void> resume();
  Future<void> seek(Duration position);
  Future<void> setPlaybackRate(double rate);
  Future<void> stop();
  Future<void> dispose();
}

class PlatformAudioPlayback implements AudioPlayback {
  ap.AudioPlayer? _player;
  final _state = StreamController<PlaybackStatus>.broadcast();
  final _position = StreamController<Duration>.broadcast();
  final _duration = StreamController<Duration>.broadcast();
  final _complete = StreamController<void>.broadcast();
  final _subs = <StreamSubscription<dynamic>>[];

  ap.AudioPlayer _ensurePlayer() {
    if (_player case final p?) return p;
    // audioplayers logs player errors with the source URL, which carries the
    // loopback session token; errors still reach callers as exceptions.
    ap.AudioLogger.logLevel = ap.AudioLogLevel.none;
    final p = ap.AudioPlayer();
    _player = p;
    _subs.addAll([
      p.onPlayerStateChanged.listen(
        (s) => _state.add(switch (s) {
          ap.PlayerState.playing => PlaybackStatus.playing,
          ap.PlayerState.paused => PlaybackStatus.paused,
          _ => PlaybackStatus.stopped,
        }),
      ),
      p.onPositionChanged.listen(_position.add),
      p.onDurationChanged.listen(_duration.add),
      p.onPlayerComplete.listen((_) => _complete.add(null)),
    ]);
    return p;
  }

  @override
  Stream<PlaybackStatus> get onStateChanged => _state.stream;

  @override
  Stream<Duration> get onPositionChanged => _position.stream;

  @override
  Stream<Duration> get onDurationChanged => _duration.stream;

  @override
  Stream<void> get onComplete => _complete.stream;

  @override
  Future<void> playFile(String path, {double rate = 1.0}) async {
    final p = _ensurePlayer();
    await p.play(ap.DeviceFileSource(path));
    if (rate != 1.0) {
      await p.setPlaybackRate(rate);
    }
  }

  static final _loopbackUrlPattern = RegExp(r'https?://127\.0\.0\.1:\d+/\S+');

  @override
  Future<void> playUrl(
    String url, {
    String? mimeType,
    double rate = 1.0,
  }) async {
    final p = _ensurePlayer();
    try {
      await p.play(ap.UrlSource(url, mimeType: mimeType));
      if (rate != 1.0) {
        await p.setPlaybackRate(rate);
      }
    } catch (e) {
      // Never leak the authenticated loopback session token in player errors.
      final scrubbed = '$e'.replaceAll(
        _loopbackUrlPattern,
        'http://127.0.0.1/<redacted>',
      );
      throw StateError(scrubbed);
    }
  }

  @override
  Future<void> pause() => _player?.pause() ?? Future.value();

  @override
  Future<void> resume() => _player?.resume() ?? Future.value();

  @override
  Future<void> seek(Duration position) =>
      _player?.seek(position) ?? Future.value();

  @override
  Future<void> setPlaybackRate(double rate) =>
      _player?.setPlaybackRate(rate) ?? Future.value();

  @override
  Future<void> stop() => _player?.release() ?? Future.value();

  @override
  Future<void> dispose() async {
    for (final s in _subs) {
      await s.cancel();
    }
    _subs.clear();
    final p = _player;
    _player = null;
    if (p != null) await p.dispose();
    await _state.close();
    await _position.close();
    await _duration.close();
    await _complete.close();
  }
}

/// Single-active voice note player shared across bubbles: starting a second
/// voice note stops the first, and iOS `.ogg` files are decoded to a cached
/// temporary WAV via [Facade.decodeAudioWav] before handing to `AVPlayer`.
class VoicePlayerController extends ChangeNotifier {
  VoicePlayerController(this._playback, this._facade, {bool? decodeOggToWav})
    : _decodeOggToWav = decodeOggToWav ?? Platform.isIOS {
    _stateSub = _playback.onStateChanged.listen((s) {
      if (_status == s) return;
      _status = s;
      if (s == PlaybackStatus.stopped) {
        _activeId = null;
        _position = Duration.zero;
      }
      notifyListeners();
    });
    _posSub = _playback.onPositionChanged.listen((p) {
      _position = p;
      notifyListeners();
    });
    _durSub = _playback.onDurationChanged.listen((d) {
      if (d > Duration.zero) {
        _duration = d;
        notifyListeners();
      }
    });
    _completeSub = _playback.onComplete.listen((_) {
      _activeId = null;
      _status = PlaybackStatus.stopped;
      _position = Duration.zero;
      notifyListeners();
    });
  }

  final AudioPlayback _playback;
  final Facade _facade;
  final bool _decodeOggToWav;

  StreamSubscription<PlaybackStatus>? _stateSub;
  StreamSubscription<Duration>? _posSub;
  StreamSubscription<Duration>? _durSub;
  StreamSubscription<void>? _completeSub;

  String? _activeId;
  PlaybackStatus _status = PlaybackStatus.stopped;
  Duration _position = Duration.zero;
  Duration _duration = Duration.zero;
  double _rate = 1.0;
  int _generation = 0;

  String? get activeId => _activeId;
  PlaybackStatus get status => _status;
  Duration get position => _position;
  Duration get duration => _duration;
  double get rate => _rate;

  bool isActive(String id) => _activeId == id;
  bool isPlaying(String id) =>
      _activeId == id && _status == PlaybackStatus.playing;

  Future<void> toggle(
    String id,
    String localPath, {
    AttachmentMessage? message,
    int durationMs = 0,
  }) async {
    if (_activeId == id) {
      if (_status == PlaybackStatus.playing) {
        await _playback.pause();
        _status = PlaybackStatus.paused;
        notifyListeners();
        return;
      }
      if (_status == PlaybackStatus.paused) {
        await _playback.resume();
        _status = PlaybackStatus.playing;
        notifyListeners();
        return;
      }
    }

    final gen = ++_generation;
    if (_activeId != null) {
      await _playback.stop();
      if (gen != _generation) return;
    }

    final isEncrypted = localPath.toLowerCase().endsWith('.enc');
    String? streamUrl;
    String? streamMime;
    String? playablePath;
    if (isEncrypted && message != null) {
      // Zero-plaintext playback across all platforms (spec/vault.md §4.3):
      // stream over the authenticated loopback HTTP server (avoiding
      // audioplayers BytesSource's uncleaned temp-file fallback on Darwin/Linux).
      final target = await _facade.audioStreamUrl(
        message,
        decodeWav: _decodeOggToWav,
      );
      if (gen != _generation) return;
      if (target.startsWith('http://')) {
        streamUrl = target;
        streamMime = _decodeOggToWav ? 'audio/wav' : 'audio/ogg';
      } else {
        playablePath = target;
      }
    } else {
      playablePath = _decodeOggToWav && localPath.toLowerCase().endsWith('.ogg')
          ? await _facade.decodeAudioWav(localPath)
          : localPath;
      if (gen != _generation) return;
    }

    _activeId = id;
    _position = Duration.zero;
    _duration = Duration(milliseconds: durationMs > 0 ? durationMs : 0);
    _status = PlaybackStatus.playing;
    notifyListeners();

    try {
      if (streamUrl != null) {
        await _playback.playUrl(streamUrl, mimeType: streamMime, rate: _rate);
      } else {
        await _playback.playFile(playablePath!, rate: _rate);
      }
      if (gen != _generation) {
        // Only stop playback if `stopAll()` cleared `_activeId`; never stop a
        // newer voice note that has already taken over playback.
        if (_activeId == null) {
          await _playback.stop();
        }
      }
    } catch (_) {
      if (gen == _generation) {
        _activeId = null;
        _status = PlaybackStatus.stopped;
        _position = Duration.zero;
        notifyListeners();
      }
      rethrow;
    }
  }

  Future<void> seek(String id, Duration target) async {
    if (_activeId != id) return;
    final maxMs = _duration.inMilliseconds;
    final clampedMs = maxMs > 0
        ? target.inMilliseconds.clamp(0, maxMs)
        : (target.inMilliseconds < 0 ? 0 : target.inMilliseconds);
    final pos = Duration(milliseconds: clampedMs);
    _position = pos;
    notifyListeners();
    await _playback.seek(pos);
  }

  Future<void> cycleRate() async {
    final idx = voicePlaybackRates.indexOf(_rate);
    final next = voicePlaybackRates[(idx + 1) % voicePlaybackRates.length];
    _rate = next;
    notifyListeners();
    if (_activeId != null && _status != PlaybackStatus.stopped) {
      await _playback.setPlaybackRate(next);
    }
  }

  Future<void> stopAll() async {
    _generation += 1;
    if (_activeId == null && _status == PlaybackStatus.stopped) return;
    _activeId = null;
    _status = PlaybackStatus.stopped;
    _position = Duration.zero;
    notifyListeners();
    await _playback.stop();
  }

  @override
  void dispose() {
    _stateSub?.cancel();
    _posSub?.cancel();
    _durSub?.cancel();
    _completeSub?.cancel();
    _playback.dispose();
    super.dispose();
  }
}

/// Bounded FIFO concurrency gate for automatic attachment downloads (photos
/// and voice notes). Keeps background auto-downloads within a subset of the
/// daemon's `MAX_TRANSFERS_PER_APP` budget so opening a chat with many unread
/// media items downloads all of them in order while leaving slots free for
/// manual tap-to-download and uploads.
class AutoDownloadQueue {
  AutoDownloadQueue({this.maxConcurrent = 4}) : assert(maxConcurrent > 0);

  final int maxConcurrent;
  int _active = 0;
  final Queue<Completer<void>> _waiters = Queue<Completer<void>>();

  /// Number of auto-downloads currently executing.
  @visibleForTesting
  int get activeCount => _active;

  /// Number of auto-downloads currently waiting for a slot.
  @visibleForTesting
  int get queuedCount => _waiters.length;

  /// Acquires a concurrency slot in FIFO order and runs [task]. If [shouldRun]
  /// returns `false` once a slot becomes available (e.g. the widget unmounted
  /// or the attachment was already downloaded manually), the slot is released
  /// immediately without calling [task].
  Future<void> run(
    Future<void> Function() task, {
    bool Function()? shouldRun,
  }) async {
    if (_active >= maxConcurrent) {
      final gate = Completer<void>();
      _waiters.addLast(gate);
      await gate.future;
    } else {
      _active++;
    }
    try {
      if (shouldRun != null && !shouldRun()) return;
      await task();
    } finally {
      if (_waiters.isNotEmpty) {
        _waiters.removeFirst().complete();
      } else {
        _active--;
      }
    }
  }
}
