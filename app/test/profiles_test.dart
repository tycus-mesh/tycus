import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tycus/facade.dart';
import 'package:tycus/media.dart';
import 'package:tycus/notify.dart';
import 'package:tycus/providers.dart';
import 'package:tycus/share_receive.dart';
import 'package:tycus/ui/app.dart';
import 'package:tycus/ui/backup.dart';
import 'package:tycus/ui/conversation.dart';
import 'package:tycus/ui/home.dart';
import 'package:tycus/ui/profiles.dart';
import 'package:tycus/ui/share_target.dart';

import 'fake_facade.dart';
import 'fake_notifications.dart';
import 'fake_radio.dart';

class _FakeIncomingShare implements IncomingShareReceiver {
  final _ctrl = StreamController<IncomingSharePayload>.broadcast();

  @override
  Stream<IncomingSharePayload> get shares => _ctrl.stream;

  @override
  Future<IncomingSharePayload?> takePending() async => null;

  void emit(IncomingSharePayload payload) => _ctrl.add(payload);

  @override
  void dispose() {
    _ctrl.close();
  }
}

class _FakeAudioPlayback implements AudioPlayback {
  bool disposed = false;
  int stops = 0;
  final _state = StreamController<PlaybackStatus>.broadcast();
  final _pos = StreamController<Duration>.broadcast();
  final _dur = StreamController<Duration>.broadcast();
  final _done = StreamController<void>.broadcast();

  @override
  Stream<PlaybackStatus> get onStateChanged => _state.stream;
  @override
  Stream<Duration> get onPositionChanged => _pos.stream;
  @override
  Stream<Duration> get onDurationChanged => _dur.stream;
  @override
  Stream<void> get onComplete => _done.stream;

  @override
  Future<void> playFile(String path, {double rate = 1.0}) async {
    if (disposed) throw StateError('playback disposed');
    _state.add(PlaybackStatus.playing);
  }

  @override
  Future<void> playUrl(
    String url, {
    String? mimeType,
    double rate = 1.0,
  }) async {
    if (disposed) throw StateError('playback disposed');
    _state.add(PlaybackStatus.playing);
  }

  @override
  Future<void> pause() async {}
  @override
  Future<void> resume() async {}
  @override
  Future<void> seek(Duration position) async {}
  @override
  Future<void> setPlaybackRate(double rate) async {}

  @override
  Future<void> stop() async {
    stops++;
    _state.add(PlaybackStatus.stopped);
  }

  @override
  Future<void> dispose() async {
    disposed = true;
    await _state.close();
    await _pos.close();
    await _dur.close();
    await _done.close();
  }
}

class _FakeNetConnectivity implements NetConnectivity {
  @override
  Future<NetworkKind> current() async => NetworkKind.wifi;

  @override
  Stream<NetworkKind> onChanged() => const Stream.empty();
}

class _FakeBackupPicker implements BackupFilePicker {
  _FakeBackupPicker(this.file);
  PickedBackupFile? file;

  @override
  Future<PickedBackupFile?> pick(String tempDir) async => file;

  @override
  Future<void> cancel() async {}
}

void main() {
  testWidgets(
    'switch profiles, add a new network, rename label, and disconnect & remove',
    (tester) async {
      final tmp = Directory.systemTemp.createTempSync('tycus_profiles_test_');
      addTearDown(() => tmp.deleteSync(recursive: true));
      final dirA = '${tmp.path}/node';
      final dirB = '${tmp.path}/profiles/p2';
      Directory(dirA).createSync(recursive: true);
      Directory(dirB).createSync(recursive: true);
      File('$dirA/node.conf').writeAsStringSync('version 2\nname alice\n');
      File('$dirB/node.conf').writeAsStringSync('version 2\nname work\n');

      final f = FakeFacade()
        ..enforceStarted = true
        ..statusValue = statusWith(const [], issuer: 'aa00aa00aa00aa00')
        ..peerList = [
          const Peer(id: 'aa00aa00aa00aa00', name: 'home-gw', up: true),
        ]
        ..profileList = [
          Profile(
            id: 'default',
            label: 'Home',
            dataDir: dirA,
            active: true,
            nodeId: '1111111111111111',
            deviceName: 'Alice',
            networkName: 'home-gw',
          ),
          Profile(
            id: 'p2',
            label: 'Work',
            dataDir: dirB,
            active: false,
            nodeId: '2222222222222222',
            deviceName: 'Work Phone',
            networkName: 'work-gw',
          ),
        ];

      f.onDeleteProfile = (dir) {
        final d = Directory(dir);
        if (d.existsSync()) d.deleteSync(recursive: true);
      };

      f.onStart = (dir, name) {
        if (dir == dirB) {
          f.meValue = const Me(id: '2222222222222222', name: 'Work Phone');
          f.statusValue = statusWith(const [], issuer: 'bb00bb00bb00bb00');
          f.peerList = [
            const Peer(id: 'bb00bb00bb00bb00', name: 'work-gw', up: true),
          ];
        } else if (dir == dirA) {
          f.meValue = const Me(id: '1111111111111111', name: 'Alice');
          f.statusValue = statusWith(const [], issuer: 'aa00aa00aa00aa00');
          f.peerList = [
            const Peer(id: 'aa00aa00aa00aa00', name: 'home-gw', up: true),
          ];
        } else {
          // Brand-new profile starts unjoined (Onboarding).
          f.meValue = Me(id: '3333333333333333', name: name);
          f.statusValue = statusWith(const []);
          f.peerList = [];
        }
      };

      await tester.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [
            facadeProvider.overrideWithValue(f),
            dataDirProvider.overrideWith((_) async => dirA),
            tempDirProvider.overrideWithValue(() async => tmp.path),
            notificationsProvider.overrideWithValue(FakeNotifications()),
            radioDevicesProvider.overrideWithValue(FakeRadioDevices()),
            netConnectivityProvider.overrideWithValue(_FakeNetConnectivity()),
          ],
          child: const TycusApp(),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byType(Home), findsOneWidget);
      expect(f.startedDir, dirA);

      // Open drawer -> Networks -> ProfilesScreen.
      await tester.tap(find.byTooltip('Open navigation menu'));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('drawer networks')));
      await tester.pumpAndSettle();
      expect(find.byType(ProfilesScreen), findsOneWidget);
      expect(find.byKey(const Key('profile default')), findsOneWidget);
      expect(find.byKey(const Key('profile p2')), findsOneWidget);

      // Rename inactive profile p2.
      await tester.tap(find.byKey(const Key('profile menu p2')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Rename label'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('profile label field')),
        'Field Ops',
      );
      await tester.tap(find.byKey(const Key('confirm profile label')));
      await tester.pumpAndSettle();
      expect(find.text('Field Ops'), findsOneWidget);

      // Tap inactive profile to switch.
      await tester.tap(find.byKey(const Key('profile p2')));
      await tester.pumpAndSettle();
      expect(f.calls, contains('stop'));
      expect(f.startedDir, dirB);
      expect(find.byType(Home), findsOneWidget);

      // Open Networks again and add a third fresh profile -> lands on Onboarding.
      await tester.tap(find.byTooltip('Open navigation menu'));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('drawer networks')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('add network profile')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('new profile label')),
        'Lab',
      );
      await tester.enterText(
        find.byKey(const Key('new profile device name')),
        'Lab Phone',
      );
      await tester.tap(find.byKey(const Key('confirm add profile')));
      await tester.pumpAndSettle();
      expect(find.byType(Onboarding), findsOneWidget);
      expect(f.meValue.name, 'Lab Phone');
      expect(f.profileList, hasLength(3));

      // Remove an inactive profile without stopping the running node.
      final stopsBefore = f.calls.where((c) => c == 'stop').length;
      await tester.tap(find.byTooltip('Open navigation menu'));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('drawer networks')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('profile menu default')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Remove'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Remove').last);
      await tester.pumpAndSettle();
      expect(f.profileList, hasLength(2));
      expect(f.calls.where((c) => c == 'stop').length, stopsBefore);

      // Disconnect & remove the active profile (p1) -> falls back to p2.
      final activeId = f.profileList.firstWhere((p) => p.active).id;
      await tester.tap(find.byKey(Key('profile menu $activeId')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Disconnect & remove'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Disconnect & remove').last);
      await tester.pumpAndSettle();
      expect(f.profileList, hasLength(1));
      expect(f.startedDir, dirB);

      // Disconnect & remove the last remaining profile -> returns to Welcome!
      await tester.tap(find.byTooltip('Open navigation menu'));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('drawer networks')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('profile menu p2')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Disconnect & remove'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Disconnect & remove').last);
      await tester.pumpAndSettle();
      expect(f.profileList, isEmpty);
      expect(f.started, isFalse);
      expect(find.text('Welcome to Tycus'), findsOneWidget);
    },
  );

  testWidgets(
    'restore backup as new profile stops active node, imports, and starts restored profile; cancel resumes previous',
    (tester) async {
      final tmp = Directory.systemTemp.createTempSync('tycus_prof_restore_');
      addTearDown(() => tmp.deleteSync(recursive: true));
      final dirA = '${tmp.path}/node';
      Directory(dirA).createSync(recursive: true);
      File('$dirA/node.conf').writeAsStringSync('version 2\nname alice\n');

      final f = FakeFacade()
        ..enforceStarted = true
        ..statusValue = statusWith(const [], issuer: 'aa00aa00aa00aa00')
        ..profileList = [
          Profile(
            id: 'default',
            label: 'Home',
            dataDir: dirA,
            active: true,
            nodeId: '1111111111111111',
            deviceName: 'Alice',
          ),
        ];

      final picker = _FakeBackupPicker(
        const PickedBackupFile(
          name: 'second.tycus',
          localPath: '/tmp/second.tycus',
          isTempCopy: false,
        ),
      );

      await tester.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [
            facadeProvider.overrideWithValue(f),
            dataDirProvider.overrideWith((_) async => dirA),
            tempDirProvider.overrideWithValue(() async => tmp.path),
            backupFilePickerProvider.overrideWithValue(picker),
            notificationsProvider.overrideWithValue(FakeNotifications()),
            radioDevicesProvider.overrideWithValue(FakeRadioDevices()),
            netConnectivityProvider.overrideWithValue(_FakeNetConnectivity()),
          ],
          child: const TycusApp(),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byTooltip('Open navigation menu'));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('drawer networks')));
      await tester.pumpAndSettle();

      // 1. Cancel out of RestoreBackupScreen -> empty slot deleted, original profile resumed.
      await tester.tap(find.byKey(const Key('restore network profile')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('confirm profile label')));
      await tester.pumpAndSettle();
      expect(find.byType(RestoreBackupScreen), findsOneWidget);
      expect(f.started, isFalse);

      await tester.pageBack();
      await tester.pumpAndSettle();
      expect(f.profileList, hasLength(1));
      expect(f.started, isTrue);
      expect(f.startedDir, dirA);

      // 2. Complete restore as new profile -> activates and starts the new profile.
      await tester.tap(find.byKey(const Key('restore network profile')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('profile label field')),
        'Restored',
      );
      await tester.tap(find.byKey(const Key('confirm profile label')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('pick backup file')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('recovery code input')),
        '12345-67890-12345-67890-12345-67890',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('restore submit')));
      await tester.pumpAndSettle();

      expect(f.profileList, hasLength(2));
      expect(f.profileList.last.active, isTrue);
      expect(f.profileList.last.label, 'Restored');
      expect(f.started, isTrue);
      expect(f.startedDir, f.profileList.last.dataDir);
      expect(find.text('Identity restored'), findsOneWidget);
    },
  );

  testWidgets(
    'after profile switch: notification taps, incoming shares, audio playback, '
    'single keepRunning, and profile metadata sync all keep working',
    (tester) async {
      final tmp = Directory.systemTemp.createTempSync('tycus_prof_post_');
      addTearDown(() => tmp.deleteSync(recursive: true));
      final dirA = '${tmp.path}/node';
      final dirB = '${tmp.path}/profiles/p2';
      Directory(dirA).createSync(recursive: true);
      Directory(dirB).createSync(recursive: true);
      File('$dirA/node.conf').writeAsStringSync('version 2\nname alice\n');
      File('$dirB/node.conf').writeAsStringSync('version 2\nname work\n');

      final notify = FakeNotifications();
      final share = _FakeIncomingShare();
      final playback = _FakeAudioPlayback();
      addTearDown(share.dispose);

      final f = FakeFacade()
        ..enforceStarted = true
        ..statusValue = statusWith(const [], issuer: 'aa00aa00aa00aa00')
        ..peerList = [
          const Peer(id: 'aa00aa00aa00aa00', name: 'home-gw', up: true),
        ]
        ..profileList = [
          Profile(
            id: 'default',
            label: 'Home',
            dataDir: dirA,
            active: true,
            deviceName: 'Alice',
          ),
          Profile(
            id: 'p2',
            label: 'Work',
            dataDir: dirB,
            active: false,
            deviceName: 'Work Phone',
          ),
        ];

      f.onStart = (dir, _) {
        if (dir == dirB) {
          f.meValue = const Me(id: '2222222222222222', name: 'Work Phone');
          f.statusValue = statusWith(const [], issuer: 'bb00bb00bb00bb00');
          f.peerList = [
            const Peer(id: 'bb00bb00bb00bb00', name: 'work-gw', up: true),
          ];
          f.convs = [conv('c_work', 'Work Chat', members: ['2222222222222222', 'cc'])];
        } else {
          f.meValue = const Me(id: '1111111111111111', name: 'Alice');
        }
      };

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [
            facadeProvider.overrideWithValue(f),
            dataDirProvider.overrideWith((_) async => dirA),
            tempDirProvider.overrideWithValue(() async => tmp.path),
            notificationsProvider.overrideWithValue(notify),
            incomingShareProvider.overrideWithValue(share),
            audioPlaybackProvider.overrideWithValue(playback),
            radioDevicesProvider.overrideWithValue(FakeRadioDevices()),
            netConnectivityProvider.overrideWithValue(_FakeNetConnectivity()),
          ],
          child: const TycusApp(),
        ),
      );
      await tester.pumpAndSettle();
      expect(notify.running, 1);

      // Switch to Work profile.
      await tester.tap(find.byTooltip('Open navigation menu'));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('drawer networks')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('profile p2')));
      await tester.pumpAndSettle();

      // keepRunning wasn't re-invoked; audio playback wasn't disposed; meta synced.
      expect(notify.running, 1);
      expect(playback.disposed, isFalse);
      final syncedWork = f.profileList.firstWhere((p) => p.id == 'p2');
      expect(syncedWork.networkName, 'work-gw');
      expect(syncedWork.deviceName, 'Work Phone');

      // Notification tap still opens conversation after switch (H1 regression).
      notify.tap('c_work');
      await tester.pumpAndSettle();
      expect(find.byType(ConversationScreen), findsOneWidget);

      // Incoming share still opens ShareTargetScreen after switch (H1 regression).
      share.emit(const IncomingSharePayload(text: 'shared after switch'));
      await tester.pumpAndSettle();
      expect(find.byType(ShareTargetScreen), findsOneWidget);
    },
  );

  testWidgets(
    'start failure during profile switch shows Retry and Switch profile instead of wedging, '
    'and profileLabelProblem enforces bounds',
    (tester) async {
      expect(profileLabelProblem('Home'), isNull);
      expect(profileLabelProblem(''), isNull);
      expect(profileLabelProblem('bad\nlabel'), isNotNull);
      expect(profileLabelProblem('a' * 65), isNotNull);

      final tmp = Directory.systemTemp.createTempSync('tycus_prof_err_');
      addTearDown(() => tmp.deleteSync(recursive: true));
      final dirA = '${tmp.path}/node';
      final dirB = '${tmp.path}/profiles/p2';
      Directory(dirA).createSync(recursive: true);
      Directory(dirB).createSync(recursive: true);
      File('$dirA/node.conf').writeAsStringSync('version 2\nname alice\n');
      File('$dirB/node.conf').writeAsStringSync('version 2\nname broken\n');

      var failB = true;
      final f = FakeFacade()
        ..enforceStarted = true
        ..statusValue = statusWith(const [], issuer: 'aa00aa00aa00aa00')
        ..profileList = [
          Profile(id: 'default', label: 'Home', dataDir: dirA, active: true),
          Profile(id: 'p2', label: 'Broken', dataDir: dirB, active: false),
        ];
      f.onStart = (dir, _) {
        if (dir == dirB && failB) {
          throw const AppError(kind: ErrorKind.other, detail: 'corrupt db');
        }
      };

      await tester.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [
            facadeProvider.overrideWithValue(f),
            dataDirProvider.overrideWith((_) async => dirA),
            tempDirProvider.overrideWithValue(() async => tmp.path),
            notificationsProvider.overrideWithValue(FakeNotifications()),
            radioDevicesProvider.overrideWithValue(FakeRadioDevices()),
            netConnectivityProvider.overrideWithValue(_FakeNetConnectivity()),
          ],
          child: const TycusApp(),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byTooltip('Open navigation menu'));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('drawer networks')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('profile p2')));
      await tester.pumpAndSettle();

      // Shows error + Retry + Switch profile (never wedged on spinner).
      expect(find.textContaining('corrupt db'), findsOneWidget);
      expect(find.byKey(const Key('startup switch profile')), findsOneWidget);

      // Can switch back to Home cleanly from the error screen.
      await tester.tap(find.byKey(const Key('startup switch profile')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('profile default')));
      await tester.pumpAndSettle();
      expect(find.byType(Home), findsOneWidget);
      expect(f.startedDir, dirA);
    },
  );
}
