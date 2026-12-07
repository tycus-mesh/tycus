/// Incoming OS share receiver ("Share to Tycus"): receives photos, videos,
/// and plain text/links shared from other apps via the `tycus/share` channel.
library;

import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';

import 'facade.dart';
import 'media.dart';

/// Maximum UTF-8 byte length of a plain text message (`spec/mls.md` §4).
const int maxTextBytes = 16000;

const _shareChannel = MethodChannel('tycus/share');

/// One media item staged locally from an OS share intent/extension.
class SharedMediaItem {
  const SharedMediaItem({required this.path, required this.kind});

  final String path;
  final MediaKind kind;
}

/// Payload delivered when another app shares content into Tycus.
class IncomingSharePayload {
  const IncomingSharePayload({this.text, this.items = const [], this.shareId});

  /// Native platform (Android / iOS) owns this batch of staged files until Dart
  /// releases this ID via `releaseShare`.
  final String? shareId;

  final String? text;
  final List<SharedMediaItem> items;

  bool get hasMedia => items.isNotEmpty;

  bool get isEmpty =>
      items.isEmpty && (text == null || text!.trim().isEmpty);

  /// Parses the platform channel map into a typed [IncomingSharePayload], or
  /// null if empty or malformed.
  static IncomingSharePayload? fromMap(Map<Object?, Object?>? raw) {
    if (raw == null) return null;
    final rawText = raw['text'];
    final text = rawText is String && rawText.trim().isNotEmpty
        ? rawText.trim()
        : null;

    final items = <SharedMediaItem>[];
    final rawItems = raw['items'];
    if (rawItems is List) {
      for (final entry in rawItems) {
        if (entry is! Map) continue;
        final path = entry['path'];
        if (path is! String || path.isEmpty) continue;
        final kindStr = entry['kind'];
        final mime = entry['mime'] is String ? entry['mime'] as String : null;
        final kind = switch (kindStr) {
          'video' => MediaKind.video,
          'photo' => MediaKind.photo,
          _ => classifyPickedMedia(path, mimeType: mime),
        };
        items.add(SharedMediaItem(path: path, kind: kind));
      }
    }

    final id = raw['shareId'];
    final payload = IncomingSharePayload(
      text: text,
      items: items,
      shareId: id is String ? id : null,
    );
    return payload.isEmpty ? null : payload;
  }
}

Future<void> _releaseShare(String id) async {
  try {
    await _shareChannel.invokeMethod<void>('releaseShare', id);
  } on MissingPluginException {
    // The native engine has already detached and reclaimed the batch.
  }
}

/// Return the native staging slot (deleting the per-share directory on Android
/// and iOS), or delete individual staged files when no `shareId` is present.
Future<void> cleanupIncomingShare(IncomingSharePayload payload) async {
  final id = payload.shareId;
  if (id != null) {
    await _releaseShare(id);
    return;
  }
  for (final item in payload.items) {
    cleanupSharedPath(item.path);
  }
}

/// Best-effort deletion of a single staged share file at [path].
void cleanupSharedPath(String? path) {
  if (path == null || path.isEmpty) return;
  try {
    final f = File(path);
    if (f.existsSync()) f.deleteSync();
  } catch (_) {
    // Best-effort cleanup of temp share file.
  }
}

/// Abstraction over platform incoming shares so widget tests inject a fake.
abstract interface class IncomingShareReceiver {
  /// Returns and clears any share that launched or reattached the app.
  Future<IncomingSharePayload?> takePending();

  /// Live stream of shares arriving while the app is already running.
  Stream<IncomingSharePayload> get shares;

  void dispose();
}

class PlatformIncomingShareReceiver implements IncomingShareReceiver {
  PlatformIncomingShareReceiver() {
    if (Platform.isAndroid || Platform.isIOS) {
      _shareChannel.setMethodCallHandler(_onCall);
    }
  }

  final _ctrl = StreamController<IncomingSharePayload>.broadcast(sync: true);

  Future<IncomingSharePayload?> _decode(Map<Object?, Object?>? raw) async {
    final payload = IncomingSharePayload.fromMap(raw);
    final id = raw?['shareId'];
    if (payload == null && id is String) await _releaseShare(id);
    return payload;
  }

  Future<bool> _onCall(MethodCall call) async {
    if (call.method != 'onShare') return false;
    final args = call.arguments;
    if (args is! Map) return false;
    final payload = await _decode(args);
    if (payload == null) return false;
    if (_ctrl.isClosed || !_ctrl.hasListener) {
      await cleanupIncomingShare(payload);
      return false;
    }
    // Deliver before reporting acceptance so cancellation of a subscription
    // between event-loop turns cannot leave a native staging slot unclaimed.
    _ctrl.add(payload);
    return true;
  }

  @override
  Future<IncomingSharePayload?> takePending() async {
    if (!Platform.isAndroid && !Platform.isIOS) return null;
    try {
      final raw = await _shareChannel.invokeMapMethod<Object?, Object?>(
        'takePendingShare',
      );
      return await _decode(raw);
    } catch (_) {
      return null;
    }
  }

  @override
  Stream<IncomingSharePayload> get shares => _ctrl.stream;

  @override
  void dispose() {
    if (Platform.isAndroid || Platform.isIOS) {
      _shareChannel.setMethodCallHandler(null);
    }
    _ctrl.close();
  }
}
