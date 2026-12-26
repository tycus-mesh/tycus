import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tycus/facade.dart';
import 'package:tycus/media.dart';
import 'package:tycus/notify.dart';
import 'package:tycus/providers.dart';
import 'package:tycus/ui/app.dart';
import 'package:tycus/ui/backup.dart';
import 'package:tycus/ui/conversation.dart';
import 'package:tycus/ui/home.dart';
import 'package:tycus/ui/photo_widgets.dart';
import 'package:tycus/ui/settings.dart';

import 'fake_facade.dart';
import 'fake_notifications.dart';
import 'fake_radio.dart';

class _FakeBackupFilePicker implements BackupFilePicker {
  _FakeBackupFilePicker(this.file);
  PickedBackupFile? file;
  int calls = 0;

  @override
  Future<PickedBackupFile?> pick(String tempDir) async {
    calls++;
    return file;
  }

  @override
  Future<void> cancel() async {}
}

class _FakeNetConnectivity implements NetConnectivity {
  @override
  Future<NetworkKind> current() async => NetworkKind.wifi;

  @override
  Stream<NetworkKind> onChanged() => const Stream.empty();
}

void main() {
  testWidgets('welcome restore keeps an existing uninitialized directory', (
    tester,
  ) async {
    final root = Directory.systemTemp.createTempSync('tycus-restore');
    addTearDown(() => root.deleteSync(recursive: true));
    final dir = Directory('${root.path}/node')..createSync();
    final kept = File('${dir.path}/node.key')..writeAsStringSync('existing');
    final f = FakeFacade();
    await tester.pumpWidget(
      ProviderScope(
        retry: (_, _) => null,
        overrides: [
          facadeProvider.overrideWithValue(f),
          dataDirProvider.overrideWith((_) async => dir.path),
          radioDevicesProvider.overrideWithValue(FakeRadioDevices()),
        ],
        child: const MaterialApp(home: Startup()),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('restore from backup')));
    await tester.pumpAndSettle();
    final restore = tester.widget<RestoreBackupScreen>(
      find.byType(RestoreBackupScreen),
    );
    expect(restore.dataDir, f.profileList.single.dataDir);
    expect(restore.dataDir, isNot(dir.path));
    expect(Directory(restore.dataDir).existsSync(), isFalse);
    // If another process creates the destination, cancel must preserve it.
    Directory(restore.dataDir).createSync(recursive: true);
    final appeared = File('${restore.dataDir}/node.key')
      ..writeAsStringSync('appeared');
    await tester.pageBack();
    await tester.pumpAndSettle();
    expect(f.profileList.single.dataDir, restore.dataDir);
    expect(appeared.readAsStringSync(), 'appeared');
    expect(kept.readAsStringSync(), 'existing');
  });

  testWidgets(
    'welcome screen: restore from backup picks file, handles bad code, '
    'succeeds on retry, and starts restored node',
    (tester) async {
      final f = FakeFacade()
        ..statusValue = const Status(
          issuer: 'ff00ff00ff00ff00',
          linksUp: ['ff00ff00ff00ff00'],
          held: [],
          dropped: [],
          interfaces: [],
          canInvite: false,
        );
      var attempt = 0;
      f.onImportBackup = (dir, path, pass) {
        attempt++;
        if (attempt == 1) {
          throw const AppError(
            kind: ErrorKind.other,
            detail: 'wrong passphrase or corrupted backup',
          );
        }
        return RestoreResult(
          id: f.meValue.id,
          hasNetwork: true,
          mediaCount: 1,
          memberRejoins: 2,
          adminArchived: 1,
        );
      };
      final picker = _FakeBackupFilePicker(
        const PickedBackupFile(
          name: 'phone-backup.tycus',
          localPath: '/tmp/phone-backup.tycus',
          isTempCopy: false,
        ),
      );

      await tester.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [
            facadeProvider.overrideWithValue(f),
            dataDirProvider.overrideWith((_) async => '/nonexistent/tycus-bak'),
            tempDirProvider.overrideWithValue(() async => '/tmp'),
            backupFilePickerProvider.overrideWithValue(picker),
            netConnectivityProvider.overrideWithValue(_FakeNetConnectivity()),
          ],
          child: const MaterialApp(home: Startup()),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('restore from backup')));
      await tester.pumpAndSettle();
      expect(find.byType(RestoreBackupScreen), findsOneWidget);

      expect(
        tester
            .widget<FilledButton>(find.byKey(const Key('restore submit')))
            .onPressed,
        isNull,
      );

      await tester.tap(find.byKey(const Key('pick backup file')));
      await tester.pumpAndSettle();
      expect(picker.calls, 1);
      expect(find.text('phone-backup.tycus'), findsOneWidget);

      await tester.enterText(
        find.byKey(const Key('recovery code input')),
        '00000-00000-00000-00000-00000-00000',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('restore submit')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('restore error')), findsOneWidget);
      expect(
        find.textContaining('wrong passphrase or corrupted backup'),
        findsOneWidget,
      );

      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        SystemChannels.platform,
        (call) async => call.method == 'Clipboard.getData'
            ? {'text': '12345-67890-12345-67890-12345-67890'}
            : null,
      );
      addTearDown(
        () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          SystemChannels.platform,
          null,
        ),
      );
      await tester.tap(find.byKey(const Key('paste recovery code')));
      await tester.pump();
      await tester.tap(find.byKey(const Key('restore submit')));
      await tester.pumpAndSettle();

      expect(f.calls, contains('importBackup /tmp/phone-backup.tycus'));
      expect(f.calls, contains('start '));
      expect(find.byType(Home), findsOneWidget);
      expect(
        find.text(
          'Identity restored · Rejoining 2 conversations · 1 admin conversation restored as read-only history',
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'settings -> back up & transfer: creates backup, masks when backgrounded, '
    'copies code, and shares file',
    (tester) async {
      final f = FakeFacade()
        ..exportBackupResult = BackupResult(
          path: '/tmp/tycus-backup.tycus',
          recoveryCode: '11111-22222-33333-44444-55555-66666',
          bytes: BigInt.from(42 * 1024),
          hasNetwork: true,
          mediaCount: 1,
          adminGroups: 2,
        );
      final sharedPaths = <String>[];
      final copied = <String>[];
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        SystemChannels.platform,
        (call) async {
          if (call.method == 'Clipboard.setData') {
            copied.add((call.arguments as Map)['text'] as String);
          }
          return null;
        },
      );
      addTearDown(
        () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          SystemChannels.platform,
          null,
        ),
      );

      tester.view.physicalSize = const Size(1080, 3200);
      tester.view.devicePixelRatio = 2;
      addTearDown(tester.view.reset);

      await tester.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [
            facadeProvider.overrideWithValue(f),
            radioDevicesProvider.overrideWithValue(FakeRadioDevices()),
            notificationsProvider.overrideWithValue(FakeNotifications()),
            tempDirProvider.overrideWithValue(() async => '/tmp'),
            shareFileProvider.overrideWithValue((path, _) async {
              sharedPaths.add(path);
            }),
          ],
          child: const MaterialApp(home: SettingsScreen()),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('backup and transfer')));
      await tester.pumpAndSettle();
      expect(find.byType(BackupTransferScreen), findsOneWidget);

      await tester.tap(find.byKey(const Key('create backup')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('recovery code card')), findsOneWidget);
      expect(
        find.text('11111-22222-33333-44444-55555-66666'),
        findsOneWidget,
      );
      expect(find.textContaining('2 conversations'), findsOneWidget);

      // App-switcher privacy: code masks when backgrounded and returns on resume.
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      expect(
        find.text('11111-22222-33333-44444-55555-66666'),
        findsNothing,
      );
      expect(find.text('•••••-•••••-•••••-•••••-•••••-•••••'), findsOneWidget);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(
        find.text('11111-22222-33333-44444-55555-66666'),
        findsOneWidget,
      );

      await tester.tap(find.byKey(const Key('copy recovery code')));
      await tester.pumpAndSettle();
      expect(copied, ['11111-22222-33333-44444-55555-66666']);

      await tester.tap(find.text('Save or share backup file'));
      await tester.pump();
      expect(sharedPaths, hasLength(1));

      // Drain the 90s auto-clear clipboard timer cleanly before test teardown.
      await tester.pump(const Duration(seconds: 95));
    },
  );

  testWidgets(
    'backup screen on Android shows Save file and Share buttons when saver is available',
    (tester) async {
      final f = FakeFacade()
        ..exportBackupResult = BackupResult(
          path: '/tmp/tycus-backup-20261125-213716.tycus',
          recoveryCode: '11111-22222-33333-44444-55555-66666',
          bytes: BigInt.from(33 * 1024),
          hasNetwork: true,
          mediaCount: 0,
          adminGroups: 0,
        );
      final saved = <(String, String)>[];
      final shared = <String>[];

      await tester.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [
            facadeProvider.overrideWithValue(f),
            tempDirProvider.overrideWithValue(() async => '/tmp'),
            saveBackupFileProvider.overrideWithValue((path, name) async {
              saved.add((path, name));
              return true;
            }),
            shareFileProvider.overrideWithValue((path, _) async {
              shared.add(path);
            }),
          ],
          child: const MaterialApp(home: BackupTransferScreen()),
        ),
      );

      await tester.tap(find.byKey(const Key('create backup')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('save backup file')), findsOneWidget);
      expect(find.text('Share'), findsOneWidget);

      await tester.tap(find.byKey(const Key('save backup file')));
      await tester.pumpAndSettle();
      expect(saved, hasLength(1));
      expect(saved.single.$2, endsWith('.tycus'));
      expect(find.text('Backup saved'), findsOneWidget);

      await tester.tap(find.text('Share'));
      await tester.pump();
      expect(shared, hasLength(1));
    },
  );

  testWidgets(
    'pending-rejoin conversation shows Rejoining status on Home and retry '
    'banner above history in ConversationScreen',
    (tester) async {
      final f = FakeFacade()
        ..convs = [
          conv(
            'c1',
            'Family',
            isAdmin: false,
            outOfSync: true,
            rejoining: true,
          ),
          conv(
            'c2',
            'Old Group',
            isAdmin: false,
            outOfSync: true,
            rejoining: false,
          ),
        ]
        ..histories = {
          'c1': [
            const Message(
              from: 'bb22cc33dd44ee55',
              mine: false,
              id: 'm1',
              text: 'Restored pre-backup history',
              atS: 1700000000,
              originTag: 'c1',
              reactions: [],
            ),
          ],
        };

      expect(problemText(f.convs[0]), 'Rejoining…');
      expect(problemText(f.convs[1]), 'Out of sync');

      await tester.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [
            facadeProvider.overrideWithValue(f),
            netConnectivityProvider.overrideWithValue(_FakeNetConnectivity()),
          ],
          child: const MaterialApp(home: ConversationScreen(id: 'c1')),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('rejoin banner')), findsOneWidget);
      expect(
        find.textContaining('Rejoining conversation — waiting for the admin'),
        findsOneWidget,
      );
      expect(find.text('Restored pre-backup history'), findsOneWidget);

      await tester.tap(find.byKey(const Key('retry rejoin')));
      await tester.pumpAndSettle();
      expect(f.calls, contains('rejoin c1'));
    },
  );

  group('Android PlatformBackupFilePicker', () {
    const channel = MethodChannel('tycus/security');

    setUp(TestWidgetsFlutterBinding.ensureInitialized);

    test('picks staged temp file via native channel with 128 MiB cap', () async {
      final tmp = Directory.systemTemp.createTempSync('tycus-android-pick-');
      addTearDown(() => tmp.deleteSync(recursive: true));
      final staged = File('${tmp.path}/tycus-import-abc.tycus')
        ..writeAsBytesSync([1, 2, 3, 4]);

      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      Map<Object?, Object?>? seenArgs;
      messenger.setMockMethodCallHandler(channel, (call) async {
        expect(call.method, 'pickBackupFile');
        seenArgs = call.arguments as Map<Object?, Object?>?;
        return {'path': staged.path, 'name': 'alice-backup.tycus'};
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

      final picker = PlatformBackupFilePicker(useAndroidChannel: true);
      final picked = await picker.pick(tmp.path);

      expect(seenArgs, {'maxBytes': maxBackupBytes});
      expect(picked, isNotNull);
      expect(picked!.name, 'alice-backup.tycus');
      expect(picked.localPath, staged.path);
      expect(picked.isTempCopy, isTrue);
    });

    test('returns null on user cancellation or cancelled platform code', () async {
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      var callCount = 0;
      messenger.setMockMethodCallHandler(channel, (call) async {
        expect(call.method, 'pickBackupFile');
        callCount++;
        if (callCount == 1) return null;
        throw PlatformException(
          code: 'cancelled',
          message: 'Backup file selection was cancelled.',
        );
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

      final picker = PlatformBackupFilePicker(useAndroidChannel: true);
      expect(await picker.pick('/tmp'), isNull);
      expect(await picker.pick('/tmp'), isNull);
    });

    test('propagates BackupTooLarge error with user-facing message', () async {
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(channel, (call) async {
        expect(call.method, 'pickBackupFile');
        throw PlatformException(
          code: 'BackupTooLarge',
          message: 'Backup file exceeds the 128 MB limit.',
        );
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

      final picker = PlatformBackupFilePicker(useAndroidChannel: true);
      await expectLater(
        () => picker.pick('/tmp'),
        throwsA(
          isA<Exception>().having(
            (e) => e.toString(),
            'message',
            contains('Backup file exceeds the 128 MB limit.'),
          ),
        ),
      );
    });

    test('propagates timeout and fallback IO errors cleanly', () async {
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      var callCount = 0;
      messenger.setMockMethodCallHandler(channel, (call) async {
        callCount++;
        if (callCount == 1) {
          throw PlatformException(
            code: 'timeout',
            message: 'Reading the backup file timed out.',
          );
        }
        throw PlatformException(code: 'io');
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

      final picker = PlatformBackupFilePicker(useAndroidChannel: true);
      await expectLater(
        () => picker.pick('/tmp'),
        throwsA(
          isA<Exception>().having(
            (e) => e.toString(),
            'message',
            contains('Reading the backup file timed out.'),
          ),
        ),
      );
      await expectLater(
        () => picker.pick('/tmp'),
        throwsA(
          isA<Exception>().having(
            (e) => e.toString(),
            'message',
            contains("Couldn't read the selected backup file."),
          ),
        ),
      );
    });

    test('cancel invokes cancelPickBackupFile on Android channel', () async {
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      final methods = <String>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        methods.add(call.method);
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

      final picker = PlatformBackupFilePicker(useAndroidChannel: true);
      await picker.cancel();
      expect(methods, ['cancelPickBackupFile']);
    });

    testWidgets(
      'RestoreBackupScreen cleans up Android staged files on replace, dispose, '
      'and cancels in-flight pick when dismissed',
      (tester) async {
        final tmp = Directory.systemTemp.createTempSync('tycus-restore-clean-');
        addTearDown(() => tmp.deleteSync(recursive: true));
        final first = File('${tmp.path}/tycus-import-one.tycus')
          ..writeAsBytesSync([1, 2, 3]);
        final second = File('${tmp.path}/tycus-import-two.tycus')
          ..writeAsBytesSync([4, 5, 6]);
        final lateFile = File('${tmp.path}/tycus-import-three.tycus')
          ..writeAsBytesSync([7, 8, 9]);

        final messenger =
            TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
        var pickCount = 0;
        var cancelCalls = 0;
        final pendingPick = Completer<Map<String, String>?>();
        messenger.setMockMethodCallHandler(channel, (call) async {
          if (call.method == 'cancelPickBackupFile') {
            cancelCalls++;
            return null;
          }
          expect(call.method, 'pickBackupFile');
          pickCount++;
          if (pickCount == 1) {
            return {'path': first.path, 'name': 'first.tycus'};
          }
          if (pickCount == 2) {
            return {'path': second.path, 'name': 'second.tycus'};
          }
          return pendingPick.future;
        });
        addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

        final picker = PlatformBackupFilePicker(useAndroidChannel: true);
        await tester.pumpWidget(
          ProviderScope(
            retry: (_, _) => null,
            overrides: [
              facadeProvider.overrideWithValue(FakeFacade()),
              tempDirProvider.overrideWithValue(() async => tmp.path),
              backupFilePickerProvider.overrideWithValue(picker),
            ],
            child: const MaterialApp(
              home: RestoreBackupScreen(dataDir: '/nonexistent/restore-dir'),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // First pick stages `first`.
        await tester.tap(find.byKey(const Key('pick backup file')));
        await tester.pumpAndSettle();
        expect(find.text('first.tycus'), findsOneWidget);
        expect(first.existsSync(), isTrue);

        // Second pick replaces `first` and deletes its temp file.
        await tester.tap(find.byKey(const Key('pick backup file')));
        await tester.pumpAndSettle();
        expect(find.text('second.tycus'), findsOneWidget);
        expect(first.existsSync(), isFalse);
        expect(second.existsSync(), isTrue);

        // Third pick stays in flight while the screen is disposed.
        await tester.tap(find.byKey(const Key('pick backup file')));
        await tester.pump();
        await tester.pumpWidget(const SizedBox.shrink());
        await tester.pump();

        expect(cancelCalls, 1);
        expect(second.existsSync(), isFalse);

        // Even if the native call resolved right as dispose ran, its temp file is cleaned up.
        pendingPick.complete({'path': lateFile.path, 'name': 'late.tycus'});
        await tester.pump();
        expect(lateFile.existsSync(), isFalse);
      },
    );
  });
}
