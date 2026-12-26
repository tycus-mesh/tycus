import 'dart:io';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:path_provider/path_provider.dart';

import 'facade.dart';
import 'media.dart';
import 'radio.dart';
import 'radio_devices.dart';
import 'share_receive.dart';
import 'ui/backup.dart';

/// The facade; `main` overrides it with [RustFacade], tests with a fake.
final facadeProvider = Provider<Facade>(
  (_) => throw UnimplementedError('facadeProvider must be overridden'),
);

/// Where the node keeps its data: a directory of its own, which it creates
/// closed to others (the support directory itself may be open, 0755 on
/// Linux, and the node refuses that). It is kept out of backups: Android's
/// manifest (allowBackup, dataExtractionRules), iOS's AppDelegate.
final dataDirProvider = FutureProvider<String>(
  (_) async => '${(await getApplicationSupportDirectory()).path}/node',
);

/// Root directory holding `profiles.json` and per-profile node directories.
/// Derived as the parent of [dataDirProvider] so existing tests that override
/// [dataDirProvider] continue to work unchanged.
final profileRootDirProvider = FutureProvider<String>(
  (ref) async => Directory(await ref.watch(dataDirProvider.future)).parent.path,
);

/// Saved network/identity profiles under [profileRootDirProvider].
final profilesProvider = FutureProvider<List<Profile>>((ref) async {
  final root = await ref.watch(profileRootDirProvider.future);
  return ref.watch(facadeProvider).listProfiles(root);
});

/// Session-switching hooks registered by `Startup` so any screen can switch
/// profiles, add a fresh or restored profile, or disconnect & remove a profile
/// with full radio/notification/provider teardown.
class SessionActions {
  Future<void> Function(String profileId)? onSwitchProfile;
  Future<void> Function({required String label, required String deviceName})?
  onAddProfile;
  Future<RestoreResult?> Function({
    required String label,
    required Future<RestoreResult?> Function(String dataDir) runRestore,
  })?
  onRestoreProfile;
  Future<void> Function(String profileId)? onRemoveProfile;
  String? activeDataDir;
}

final sessionActionsProvider = Provider<SessionActions>(
  (_) => SessionActions(),
);

/// The node's change ticks, numbered so each one is a new value. Read only
/// once the node has started. Every query below watches it, so a tick
/// re-runs them as ordinary asynchronous calls, off the stream's callback.
final changesProvider = StreamProvider<int>((ref) {
  var n = 0;
  return ref.watch(facadeProvider).changes().map((_) => n++);
});

FutureProvider<T> _query<T>(Future<T> Function(Facade f) q) =>
    FutureProvider<T>((ref) {
      ref.watch(changesProvider);
      return q(ref.watch(facadeProvider));
    });

final meProvider = _query((f) => f.me());
final conversationsProvider = _query((f) => f.conversations());
final waitingJoinsProvider = _query((f) => f.waitingJoins());
final peersProvider = _query((f) => f.peers());
final namesProvider = _query(
  (f) async => {for (final n in await f.names()) n.id: n.name},
);
final statusProvider = _query((f) => f.status());
final logProvider = _query((f) => f.logTail(200));
final radioMediaProvider = _query((f) => f.radioMedia());
final mediaCacheStatsProvider = _query((f) => f.mediaCacheStats());
final mediaAutoDownloadProvider = _query((f) => f.mediaAutoDownload());

/// Platform photo/video picker; widget tests override it with a fake.
final mediaPickerProvider = Provider<MediaPicker>((_) => PlatformMediaPicker());

/// Platform backup file picker; widget tests override it with a fake.
final backupFilePickerProvider = Provider<BackupFilePicker>(
  (_) => PlatformBackupFilePicker(),
);

/// Platform video transcoder + poster extractor; widget tests override it.
final videoTranscoderProvider = Provider<VideoTranscoder>(
  (_) => PlatformVideoTranscoder(),
);

/// Platform incoming share receiver ("Share to Tycus"); tests override it.
final incomingShareProvider = Provider<IncomingShareReceiver>((ref) {
  final r = PlatformIncomingShareReceiver();
  ref.onDispose(r.dispose);
  return r;
});

/// Temporary directory lookup for voice note recordings; tests override it.
final tempDirProvider = Provider<Future<String> Function()>(
  (_) =>
      () async => (await getTemporaryDirectory()).path,
);

/// Platform voice recorder; widget tests override it with a fake.
final voiceRecorderProvider = Provider<VoiceRecorder>((ref) {
  final r = PlatformVoiceRecorder();
  ref.onDispose(() {
    r.dispose();
  });
  return r;
});

/// Platform audio playback; widget tests override it with a fake.
final audioPlaybackProvider = Provider<AudioPlayback>(
  (_) => PlatformAudioPlayback(),
);

/// Single-active voice note player shared across conversation bubbles.
final voicePlayerProvider = Provider<VoicePlayerController>((ref) {
  final ctrl = VoicePlayerController(
    ref.watch(audioPlaybackProvider),
    ref.watch(facadeProvider),
  );
  ref.onDispose(ctrl.dispose);
  return ctrl;
});

/// Platform network connectivity; widget tests override it with a fake.
final netConnectivityProvider = Provider<NetConnectivity>(
  (_) => PlatformConnectivity(),
);

/// Live IP connectivity kind (Wi-Fi / other IP / none).
final networkKindProvider = StreamProvider<NetworkKind>((ref) async* {
  final c = ref.watch(netConnectivityProvider);
  yield await c.current();
  yield* c.onChanged();
});

/// Bounded FIFO queue for automatic photo/voice downloads (4 concurrent slots,
/// leaving headroom within `MAX_TRANSFERS_PER_APP = 8` for manual actions).
final autoDownloadQueueProvider = Provider<AutoDownloadQueue>(
  (_) => AutoDownloadQueue(),
);

/// Transfer progress/status of the attachment in a specific history message.
final attachmentStatusProvider = FutureProvider.autoDispose
    .family<MediaTransfer, AttachmentMessage>((ref, key) {
      ref.watch(changesProvider);
      return ref.watch(facadeProvider).attachmentStatus(key);
    });

/// How this platform reaches radio devices; tests override it.
final radioDevicesProvider = Provider<RadioDevices>(
  (_) => PlatformRadioDevices(),
);

/// The saved interfaces and the pipes to their radios. Changing them is no
/// change tick (they are the configuration file, not the node): it
/// notifies its own listeners.
final radioControlProvider = Provider<RadioControl>(
  (ref) =>
      RadioControl(ref.watch(facadeProvider), ref.watch(radioDevicesProvider)),
);

final historyProvider = FutureProvider.autoDispose
    .family<List<Message>, String>((ref, conv) {
      ref.watch(changesProvider);
      return ref.watch(facadeProvider).history(conv);
    });

/// A member's display name: received `Name` (disambiguated with short ID when
/// another member of [members] shares the name), falling back to a known peer's
/// link name, else its short id.
String memberName(
  String id,
  List<Peer> peers,
  Me me, {
  Map<String, String> names = const {},
  List<String> members = const [],
  bool markSelf = true,
}) => displayName(
  id,
  members: members,
  names: names,
  peers: peers,
  me: me,
  markSelf: markSelf,
);
