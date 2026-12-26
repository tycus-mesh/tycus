import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tycus/facade.dart';
import 'package:tycus/media.dart';
import 'package:tycus/notify.dart';
import 'package:tycus/providers.dart';
import 'package:tycus/ui/app.dart';
import 'package:tycus/ui/backup.dart';
import 'package:tycus/ui/home.dart';
import 'package:tycus/ui/photo_widgets.dart';
import 'package:tycus/ui/profiles.dart';
import 'package:tycus/ui/settings.dart';
import 'package:tycus/vault.dart';

import 'fake_facade.dart';
import 'fake_notifications.dart';
import 'voice_test.dart' show FakeAudioPlayback;

/// In-memory [VaultKeystore] fake enforcing create-only semantics and tracking
/// created, opened, and deleted aliases for tests.
class FakeVaultKeystore implements VaultKeystore {
  final Map<String, Uint8List> keys = {};
  final List<String> created = [];
  final List<String> opened = [];
  final List<String> deleted = [];
  bool corruptNextReopen = false;
  int failOpenCount = 0;

  @override
  Future<CreatedOsKey> createKey(String alias) async {
    if (keys.containsKey(alias)) {
      throw const VaultKeystoreException('KEY_EXISTS', 'Alias already exists.');
    }
    final kek = Uint8List.fromList(
      List<int>.generate(32, (i) => (i * 13 + keys.length + 1) & 0xff),
    );
    keys[alias] = Uint8List.fromList(kek);
    created.add(alias);
    return CreatedOsKey(kek: kek, osBlob: Uint8List(0));
  }

  @override
  Future<Uint8List> openKey(String alias, Uint8List osBlob) async {
    if (failOpenCount > 0) {
      failOpenCount--;
      throw const VaultKeystoreException(
        'KEYSTORE_LOCKED',
        'Keystore unavailable before first unlock.',
      );
    }
    final stored = keys[alias];
    if (stored == null) {
      throw const VaultKeystoreException('KEY_NOT_FOUND', 'Missing key.');
    }
    opened.add(alias);
    final copy = Uint8List.fromList(stored);
    if (corruptNextReopen) {
      corruptNextReopen = false;
      copy[0] ^= 0xff;
    }
    return copy;
  }

  @override
  Future<void> deleteKey(String alias) async {
    deleted.add(alias);
    keys.remove(alias);
  }
}

/// Simulates Flutter's `StandardMessageCodec`, which returns unmodifiable
/// `Uint8List` views backed by the engine's reply `ByteData`.
class _UnmodifiableKeystore extends FakeVaultKeystore {
  @override
  Future<CreatedOsKey> createKey(String alias) async {
    final res = await super.createKey(alias);
    return CreatedOsKey(
      kek: res.kek.asUnmodifiableView(),
      osBlob: res.osBlob.asUnmodifiableView(),
    );
  }

  @override
  Future<Uint8List> openKey(String alias, Uint8List osBlob) async {
    final res = await super.openKey(alias, osBlob);
    return res.asUnmodifiableView();
  }
}

class _CapturingFacade extends FakeFacade {
  Uint8List? lastInitKek;
  Uint8List? lastUnlockKek;
  Uint8List? lastRestoreKek;
  bool failActivate = false;
  int failRestoreCount = 0;
  Object? failDeleteProfileError;
  Map<String, List<String>> aliasesByDir = {};
  VaultInspect? overrideInspect;
  Object? inspectError;
  int readAttachmentBytesCalls = 0;
  Uint8List? attachmentBytesOverride;
  String? exportAttachmentPathOverride;
  Future<String> Function(AttachmentMessage, bool)? onAudioStreamUrl;

  @override
  Future<VaultInspect> vaultInspect(String dataDir) async {
    if (inspectError case final e?) throw e;
    return overrideInspect ?? super.vaultInspect(dataDir);
  }

  @override
  Future<List<String>> vaultProfileOsAliases(
    String rootDir,
    String dataDir,
  ) async => aliasesByDir[dataDir] ?? [deviceKeyAlias];

  @override
  Future<Profile?> deleteProfile(String rootDir, String id) async {
    if (failDeleteProfileError case final e?) throw e;
    return super.deleteProfile(rootDir, id);
  }

  @override
  Future<VaultUnlocked> vaultInitOrMigrateDevice({
    required String dataDir,
    required String name,
    required String vaultIdHex,
    required String keyAlias,
    required Uint8List osBlob,
    required Uint8List kek,
  }) async {
    lastInitKek = kek;
    return super.vaultInitOrMigrateDevice(
      dataDir: dataDir,
      name: name,
      vaultIdHex: vaultIdHex,
      keyAlias: keyAlias,
      osBlob: osBlob,
      kek: kek,
    );
  }

  @override
  Future<VaultUnlocked> vaultUnlockWithOsKey({
    required String dataDir,
    required String name,
    required bool isBiometric,
    required Uint8List kek,
  }) async {
    lastUnlockKek = kek;
    return super.vaultUnlockWithOsKey(
      dataDir: dataDir,
      name: name,
      isBiometric: isBiometric,
      kek: kek,
    );
  }

  @override
  Future<RestoreResult> importBackupEncrypted({
    required String dataDir,
    required String backupPath,
    required String passphrase,
    required String vaultIdHex,
    required String keyAlias,
    required Uint8List osBlob,
    required Uint8List kek,
  }) async {
    lastRestoreKek = kek;
    if (failRestoreCount > 0) {
      failRestoreCount--;
      throw const AppError(
        kind: ErrorKind.other,
        detail: 'wrong recovery code',
      );
    }
    return super.importBackupEncrypted(
      dataDir: dataDir,
      backupPath: backupPath,
      passphrase: passphrase,
      vaultIdHex: vaultIdHex,
      keyAlias: keyAlias,
      osBlob: osBlob,
      kek: kek,
    );
  }

  @override
  Future<Profile> setActiveProfile(String rootDir, String id) async {
    if (failActivate) {
      throw const AppError(kind: ErrorKind.other, detail: 'registry not saved');
    }
    return super.setActiveProfile(rootDir, id);
  }

  @override
  Future<Uint8List> readAttachmentBytes(AttachmentMessage message) async {
    readAttachmentBytesCalls++;
    if (attachmentBytesOverride case final b?) {
      return Uint8List.fromList(b);
    }
    return super.readAttachmentBytes(message);
  }

  @override
  Future<String> exportAttachmentForShare(AttachmentMessage message) async {
    if (exportAttachmentPathOverride case final p?) {
      return p;
    }
    return super.exportAttachmentForShare(message);
  }

  @override
  Future<String> audioStreamUrl(
    AttachmentMessage message, {
    required bool decodeWav,
  }) async {
    if (onAudioStreamUrl case final fn?) {
      return fn(message, decodeWav);
    }
    return super.audioStreamUrl(message, decodeWav: decodeWav);
  }
}

class _FixedBackupPicker implements BackupFilePicker {
  _FixedBackupPicker(this.file);
  final PickedBackupFile file;

  @override
  Future<PickedBackupFile?> pick(String tempDir) async => file;

  @override
  Future<void> cancel() async {}
}

// 1x1 transparent PNG so Image(MemoryImage(...)) decodes cleanly in tests.
final _tinyPng = Uint8List.fromList(const [
  0x89,
  0x50,
  0x4e,
  0x47,
  0x0d,
  0x0a,
  0x1a,
  0x0a,
  0x00,
  0x00,
  0x00,
  0x0d,
  0x49,
  0x48,
  0x44,
  0x52,
  0x00,
  0x00,
  0x00,
  0x01,
  0x00,
  0x00,
  0x00,
  0x01,
  0x08,
  0x06,
  0x00,
  0x00,
  0x00,
  0x1f,
  0x15,
  0xc4,
  0x89,
  0x00,
  0x00,
  0x00,
  0x0d,
  0x49,
  0x44,
  0x41,
  0x54,
  0x78,
  0x9c,
  0x63,
  0x60,
  0x00,
  0x00,
  0x00,
  0x02,
  0x00,
  0x01,
  0xe2,
  0x21,
  0xbc,
  0x33,
  0x00,
  0x00,
  0x00,
  0x00,
  0x49,
  0x45,
  0x4e,
  0x44,
  0xae,
  0x42,
  0x60,
  0x82,
]);

void main() {
  group('VaultOrchestrator (Device-slot)', () {
    test(
      'openOrStart initializes uninit dir with reopen check and zeroes KEK',
      () async {
        final facade = _CapturingFacade()
          ..overrideInspect = VaultInspect(
            state: VaultState.uninit,
            hasBiometric: false,
            consecutiveFailures: 0,
            remainingLockoutS: BigInt.zero,
          );
        final keystore = FakeVaultKeystore();

        final unlocked = await VaultOrchestrator.openOrStart(
          facade: facade,
          keystore: keystore,
          dataDir: '/tmp/node',
          name: 'Alice',
        );

        expect(unlocked.me.name, 'Alice');
        expect(keystore.created, hasLength(1));
        expect(keystore.opened, equals(keystore.created));
        expect(keystore.deleted, isEmpty);
        expect(facade.lastInitKek, isNotNull);
        expect(facade.lastInitKek!.every((b) => b == 0), isTrue);
      },
    );

    test('openOrStart handles unmodifiable Uint8List views from StandardMessageCodec', () async {
      final facade = _CapturingFacade()
        ..overrideInspect = VaultInspect(
          state: VaultState.uninit,
          hasBiometric: false,
          consecutiveFailures: 0,
          remainingLockoutS: BigInt.zero,
        );
      final keystore = _UnmodifiableKeystore();

      final unlocked = await VaultOrchestrator.openOrStart(
        facade: facade,
        keystore: keystore,
        dataDir: '/tmp/node',
        name: 'Alice',
      );

      expect(unlocked.me.name, 'Alice');
      expect(keystore.created, hasLength(1));
      expect(keystore.opened, equals(keystore.created));
    });

    test('openOrStart refuses legacyPlaintext without touching keystore or Rust', () async {
      final facade = _CapturingFacade()
        ..overrideInspect = VaultInspect(
          state: VaultState.legacyPlaintext,
          hasBiometric: false,
          consecutiveFailures: 0,
          remainingLockoutS: BigInt.zero,
        );
      final keystore = FakeVaultKeystore();

      await expectLater(
        VaultOrchestrator.openOrStart(
          facade: facade,
          keystore: keystore,
          dataDir: '/tmp/node',
          name: 'Alice',
        ),
        throwsStateError,
      );

      expect(facade.started, isFalse);
      expect(keystore.created, isEmpty);
      expect(keystore.opened, isEmpty);
      expect(keystore.deleted, isEmpty);
    });

    test('openOrStart aborts on reopen mismatch without calling Rust or deleting key', () async {
      final facade = _CapturingFacade()
        ..overrideInspect = VaultInspect(
          state: VaultState.uninit,
          hasBiometric: false,
          consecutiveFailures: 0,
          remainingLockoutS: BigInt.zero,
        );
      final keystore = FakeVaultKeystore()..corruptNextReopen = true;

      await expectLater(
        VaultOrchestrator.openOrStart(
          facade: facade,
          keystore: keystore,
          dataDir: '/tmp/node',
          name: 'Alice',
        ),
        throwsA(
          isA<VaultKeystoreException>().having(
            (e) => e.code,
            'code',
            'REOPEN_MISMATCH',
          ),
        ),
      );

      expect(facade.started, isFalse);
      expect(keystore.created, hasLength(1));
      expect(keystore.deleted, isEmpty);
    });

    test(
      'openOrStart unlocks existing Device slot without creating a new key',
      () async {
        final keystore = FakeVaultKeystore();
        final vid = VaultOrchestrator.randomVaultIdHex();
        final alias = VaultOrchestrator.makeKeyAlias(vid);
        await keystore.createKey(alias);
        keystore.created.clear();

        final facade = _CapturingFacade()
          ..overrideInspect = VaultInspect(
            state: VaultState.needsDeviceUnlock,
            vaultIdHex: vid,
            hasBiometric: false,
            deviceSlot: VaultOsSlot(keyAlias: alias, osBlob: Uint8List(0)),
            consecutiveFailures: 0,
            remainingLockoutS: BigInt.zero,
          );

        await VaultOrchestrator.openOrStart(
          facade: facade,
          keystore: keystore,
          dataDir: '/tmp/node',
          name: '',
        );

        expect(keystore.created, isEmpty);
        expect(keystore.opened, [alias]);
        expect(facade.lastUnlockKek, isNotNull);
        expect(facade.lastUnlockKek!.every((b) => b == 0), isTrue);
      },
    );

    test(
      'openOrStart refuses unsupported Passcode-locked vault cleanly',
      () async {
        final facade = _CapturingFacade()
          ..overrideInspect = VaultInspect(
            state: VaultState.needsPasscodeUnlock,
            hasBiometric: false,
            consecutiveFailures: 0,
            remainingLockoutS: BigInt.zero,
          );
        final keystore = FakeVaultKeystore();

        await expectLater(
          VaultOrchestrator.openOrStart(
            facade: facade,
            keystore: keystore,
            dataDir: '/tmp/node',
            name: '',
          ),
          throwsA(isA<StateError>()),
        );
        expect(keystore.created, isEmpty);
        expect(keystore.deleted, isEmpty);
      },
    );

    test('restoreBackupEncrypted verifies Device key and zeroes KEK', () async {
      final facade = _CapturingFacade();
      final keystore = FakeVaultKeystore();

      await VaultOrchestrator.restoreBackupEncrypted(
        facade: facade,
        keystore: keystore,
        dataDir: '/tmp/restored',
        backupPath: '/tmp/a.tycus',
        passphrase: '00000-00000-00000-00000-00000-00000',
      );

      expect(keystore.created, hasLength(1));
      expect(keystore.opened, equals(keystore.created));
      expect(facade.lastRestoreKek, isNotNull);
      expect(facade.lastRestoreKek!.every((b) => b == 0), isTrue);
    });

    test(
      'sweepShareCache deletes share_plus directory but never follows symlinks',
      () async {
        final tmp = Directory.systemTemp.createTempSync('tycus_sweep_share_');
        addTearDown(() => tmp.deleteSync(recursive: true));

        final shareDir = Directory('${tmp.path}/share_plus')..createSync();
        File('${shareDir.path}/leaked.jpg').writeAsStringSync('secret');
        await VaultOrchestrator.sweepShareCache(() async => tmp.path);
        expect(shareDir.existsSync(), isFalse);

        // Symlinked share_plus must not delete target files.
        final outside = Directory('${tmp.path}/outside')..createSync();
        final victim = File('${outside.path}/keep.txt')
          ..writeAsStringSync('keep');
        Link('${tmp.path}/share_plus').createSync(outside.path);
        await VaultOrchestrator.sweepShareCache(() async => tmp.path);
        expect(victim.existsSync(), isTrue);
      },
    );
  });

  group('DesktopFileKeystore & ScreenPrivacyGuard', () {
    test('DesktopFileKeystore roundtrips through facade', () async {
      final facade = FakeFacade();
      final store = DesktopFileKeystore(
        facade: facade,
        rootDir: () async => '/tmp/root',
      );
      final alias = VaultOrchestrator.makeKeyAlias(
        VaultOrchestrator.randomVaultIdHex(),
      );

      final created = await store.createKey(alias);
      expect(created.kek, hasLength(32));
      expect(created.osBlob, isEmpty);

      final opened = await store.openKey(alias, Uint8List(0));
      expect(opened, equals(created.kek));

      await expectLater(
        store.openKey(alias, Uint8List.fromList([1])),
        throwsA(isA<VaultKeystoreException>()),
      );

      await store.deleteKey(alias);
      expect(facade.fakeFileKeys.containsKey(alias), isFalse);
    });

    test('ScreenPrivacyGuard ref-counts sensitive screens', () {
      final guard = ScreenPrivacyGuard();
      expect(guard.isSecure, isFalse);

      final r1 = guard.enterSensitiveScreen();
      final r2 = guard.enterSensitiveScreen();
      expect(guard.isSecure, isTrue);

      r1();
      r1(); // idempotent
      expect(guard.isSecure, isTrue);

      r2();
      expect(guard.isSecure, isFalse);
    });
  });

  group('Startup & Settings widget flows', () {
    testWidgets('Welcome launch sweeps share_plus cache immediately', (
      tester,
    ) async {
      final dir = Directory.systemTemp.createTempSync('tycus_welcome_sweep_');
      addTearDown(() => dir.deleteSync(recursive: true));
      final shareDir = Directory('${dir.path}/share_plus')..createSync();
      File('${shareDir.path}/export.jpg').writeAsStringSync('plain');

      final facade = FakeFacade();
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            facadeProvider.overrideWithValue(facade),
            dataDirProvider.overrideWith((_) async => '${dir.path}/node'),
            profileRootDirProvider.overrideWith((_) async => dir.path),
            tempDirProvider.overrideWithValue(() async => dir.path),
            shareCacheDirProvider.overrideWithValue(() async => dir.path),
            vaultKeystoreProvider.overrideWithValue(FakeVaultKeystore()),
          ],
          child: const TycusApp(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Welcome to Tycus'), findsOneWidget);
      expect(shareDir.existsSync(), isFalse);
    });

    testWidgets(
      'Removing last profile deletes OS key, stops foreground service, and returns to Welcome',
      (tester) async {
        final dir = Directory.systemTemp.createTempSync('tycus_remove_last_');
        addTearDown(() => dir.deleteSync(recursive: true));
        final nodeDir = Directory('${dir.path}/node')..createSync();
        File('${nodeDir.path}/node.conf')
            .writeAsStringSync('version 2\nname a\n');

        final facade = _CapturingFacade()
          ..overrideInspect = VaultInspect(
            state: VaultState.uninit,
            hasBiometric: false,
            consecutiveFailures: 0,
            remainingLockoutS: BigInt.zero,
          )
          ..onDeleteProfile = ((d) {
            if (Directory(d).existsSync()) {
              Directory(d).deleteSync(recursive: true);
            }
          })
          ..profileList = [
            Profile(
              id: 'default',
              label: 'Home',
              dataDir: nodeDir.path,
              active: true,
            ),
          ];
        final keystore = FakeVaultKeystore();
        final notify = FakeNotifications();

        tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.resumed,
        );
        await tester.pumpWidget(
          ProviderScope(
            overrides: [
              facadeProvider.overrideWithValue(facade),
              dataDirProvider.overrideWith((_) async => nodeDir.path),
              profileRootDirProvider.overrideWith((_) async => dir.path),
              tempDirProvider.overrideWithValue(() async => dir.path),
              vaultKeystoreProvider.overrideWithValue(keystore),
              notificationsProvider.overrideWithValue(notify),
            ],
            child: const TycusApp(),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byType(Home), findsOneWidget);
        expect(notify.running, 1);
        expect(keystore.created, hasLength(1));
        final createdAlias = keystore.created.single;

        final actions = ProviderScope.containerOf(
          tester.element(find.byType(Home)),
          listen: false,
        ).read(sessionActionsProvider);
        await actions.onRemoveProfile!('default');
        await tester.pumpAndSettle();

        expect(find.text('Welcome to Tycus'), findsOneWidget);
        expect(keystore.deleted, contains(createdAlias));
        expect(notify.stopped, 1);
      },
    );

    testWidgets(
      'Failed restore activation stops foreground service, shows error screen, and opens switch-only profiles',
      (tester) async {
        final dir = Directory.systemTemp.createTempSync('tycus_restore_fail_');
        addTearDown(() => dir.deleteSync(recursive: true));
        final dirA = Directory('${dir.path}/node')..createSync();
        File('${dirA.path}/node.conf').writeAsStringSync('version 2\nname a\n');

        final facade = _CapturingFacade()
          ..overrideInspect = VaultInspect(
            state: VaultState.uninit,
            hasBiometric: false,
            consecutiveFailures: 0,
            remainingLockoutS: BigInt.zero,
          )
          ..profileList = [
            Profile(
              id: 'default',
              label: 'Active',
              dataDir: dirA.path,
              active: true,
            ),
          ];
        final notify = FakeNotifications();

        tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.resumed,
        );
        await tester.pumpWidget(
          ProviderScope(
            overrides: [
              facadeProvider.overrideWithValue(facade),
              dataDirProvider.overrideWith((_) async => dirA.path),
              profileRootDirProvider.overrideWith((_) async => dir.path),
              tempDirProvider.overrideWithValue(() async => dir.path),
              vaultKeystoreProvider.overrideWithValue(FakeVaultKeystore()),
              notificationsProvider.overrideWithValue(notify),
            ],
            child: const TycusApp(),
          ),
        );
        await tester.pumpAndSettle();
        expect(notify.running, 1);

        final actions = ProviderScope.containerOf(
          tester.element(find.byType(Home)),
          listen: false,
        ).read(sessionActionsProvider);

        facade.failActivate = true;
        final err = await actions
            .onRestoreProfile!(
              label: 'Restored',
              runRestore: (_) async => RestoreResult(
                id: facade.meValue.id,
                hasNetwork: true,
                mediaCount: 0,
                memberRejoins: 0,
                adminArchived: 0,
              ),
            )
            .then<Object?>((_) => null, onError: (Object e) => e);
        await tester.pumpAndSettle();

        expect(err, isA<AppError>());
        expect(notify.stopped, 1);
        expect(find.textContaining('The backup was restored'), findsOneWidget);
        expect(find.byKey(const Key('startup switch profile')), findsOneWidget);

        await tester.tap(find.byKey(const Key('startup switch profile')));
        await tester.pumpAndSettle();
        expect(find.byType(ProfilesScreen), findsOneWidget);
        // Switch-only mode must hide Add / Restore buttons before startup succeeds.
        expect(find.byKey(const Key('add network profile')), findsNothing);
      },
    );

    testWidgets(
      'Hide message previews switch persists preference and reports save failure',
      (tester) async {
        final dir = Directory.systemTemp.createTempSync('tycus_preview_pref_');
        addTearDown(() => dir.deleteSync(recursive: true));
        final facade = FakeFacade();
        final notify = FakeNotifications();

        final container = ProviderContainer(
          overrides: [
            facadeProvider.overrideWithValue(facade),
            notificationsProvider.overrideWithValue(notify),
          ],
        );
        addTearDown(container.dispose);
        container.read(sessionActionsProvider).activeDataDir = dir.path;

        await tester.pumpWidget(
          UncontrolledProviderScope(
            container: container,
            child: const MaterialApp(home: SettingsScreen()),
          ),
        );
        await tester.pumpAndSettle();

        final tile = find.byKey(const Key('hide notification previews'));
        expect(tile, findsOneWidget);
        expect(tester.widget<SwitchListTile>(tile).value, isFalse);

        await tester.ensureVisible(tile);
        await tester.pumpAndSettle();
        await tester.runAsync(() async {
          await tester.tap(tile);
          await Future<void>.delayed(const Duration(milliseconds: 50));
        });
        await tester.pumpAndSettle();
        expect(tester.widget<SwitchListTile>(tile).value, isTrue);
        expect(
          loadNotificationRedaction(dir.path, appLockEnabled: false),
          isTrue,
        );

        // Point activeDataDir to a non-existent path so saving fails and reports an error.
        container.read(sessionActionsProvider).activeDataDir =
            '${dir.path}/missing/nested';
        await tester.ensureVisible(tile);
        await tester.pumpAndSettle();
        await tester.runAsync(() async {
          await tester.tap(tile);
          await Future<void>.delayed(const Duration(milliseconds: 50));
        });
        await tester.pumpAndSettle();
        expect(tester.widget<SwitchListTile>(tile).value, isTrue);
        expect(find.byType(SnackBar), findsOneWidget);
      },
    );

    testWidgets(
      'Startup failure shows Retry, Restore, and Remove; Retry and resume auto-retry recover',
      (tester) async {
        final dir = Directory.systemTemp.createTempSync('tycus_retry_resume_');
        addTearDown(() => dir.deleteSync(recursive: true));
        final nodeDir = Directory('${dir.path}/node')..createSync();
        File('${nodeDir.path}/node.conf')
            .writeAsStringSync('version 2\nname a\n');

        final keystore = FakeVaultKeystore();
        final vid = VaultOrchestrator.randomVaultIdHex();
        final alias = VaultOrchestrator.makeKeyAlias(vid);
        await keystore.createKey(alias);
        // First open fails (e.g. iOS pre-first-unlock); next open succeeds.
        keystore.failOpenCount = 1;

        final facade = _CapturingFacade()
          ..overrideInspect = VaultInspect(
            state: VaultState.needsDeviceUnlock,
            vaultIdHex: vid,
            hasBiometric: false,
            deviceSlot: VaultOsSlot(keyAlias: alias, osBlob: Uint8List(0)),
            consecutiveFailures: 0,
            remainingLockoutS: BigInt.zero,
          )
          ..profileList = [
            Profile(
              id: 'default',
              label: 'Home',
              dataDir: nodeDir.path,
              active: true,
            ),
          ];

        await tester.pumpWidget(
          ProviderScope(
            overrides: [
              facadeProvider.overrideWithValue(facade),
              dataDirProvider.overrideWith((_) async => nodeDir.path),
              profileRootDirProvider.overrideWith((_) async => dir.path),
              tempDirProvider.overrideWithValue(() async => dir.path),
              vaultKeystoreProvider.overrideWithValue(keystore),
            ],
            child: const TycusApp(),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text("Couldn't start"), findsOneWidget);
        expect(find.byKey(const Key('startup restore backup')), findsOneWidget);
        expect(find.byKey(const Key('startup remove profile')), findsOneWidget);

        // Resuming the app automatically retries once and recovers to Home.
        tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.resumed,
        );
        await tester.pumpAndSettle();
        expect(find.byType(Home), findsOneWidget);
      },
    );

    testWidgets(
      'Startup failure manual Retry succeeds and Remove broken profile returns to Welcome',
      (tester) async {
        final dir = Directory.systemTemp.createTempSync('tycus_broken_remove_');
        addTearDown(() => dir.deleteSync(recursive: true));
        final nodeDir = Directory('${dir.path}/node')..createSync();
        File('${nodeDir.path}/node.conf')
            .writeAsStringSync('version 2\nname a\n');

        final keystore = FakeVaultKeystore();
        final vid = VaultOrchestrator.randomVaultIdHex();
        final alias = VaultOrchestrator.makeKeyAlias(vid);
        // Key is permanently missing from keystore so startup fails.

        final facade = _CapturingFacade()
          ..aliasesByDir = {
            nodeDir.path: [alias],
          }
          ..overrideInspect = VaultInspect(
            state: VaultState.needsDeviceUnlock,
            vaultIdHex: vid,
            hasBiometric: false,
            deviceSlot: VaultOsSlot(keyAlias: alias, osBlob: Uint8List(0)),
            consecutiveFailures: 0,
            remainingLockoutS: BigInt.zero,
          )
          ..onDeleteProfile = ((d) {
            if (Directory(d).existsSync()) {
              Directory(d).deleteSync(recursive: true);
            }
          })
          ..profileList = [
            Profile(
              id: 'default',
              label: 'Broken',
              dataDir: nodeDir.path,
              active: true,
            ),
          ];

        await tester.pumpWidget(
          ProviderScope(
            overrides: [
              facadeProvider.overrideWithValue(facade),
              dataDirProvider.overrideWith((_) async => nodeDir.path),
              profileRootDirProvider.overrideWith((_) async => dir.path),
              tempDirProvider.overrideWithValue(() async => dir.path),
              vaultKeystoreProvider.overrideWithValue(keystore),
            ],
            child: const TycusApp(),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text("Couldn't start"), findsOneWidget);

        // Tapping Retry while still broken stays on the error screen.
        await tester.tap(find.text('Retry'));
        await tester.pumpAndSettle();
        expect(find.text("Couldn't start"), findsOneWidget);

        // Tapping Remove profile opens confirmation and returns to Welcome.
        await tester.tap(find.byKey(const Key('startup remove profile')));
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(FilledButton, 'Remove'));
        await tester.pumpAndSettle();

        expect(find.text('Welcome to Tycus'), findsOneWidget);
        expect(keystore.deleted, contains(alias));
      },
    );

    testWidgets(
      'Removing a broken inactive profile deletes its OS key without inspecting vault; failure keeps active session alive',
      (tester) async {
        final dir = Directory.systemTemp.createTempSync('tycus_inactive_rm_');
        addTearDown(() => dir.deleteSync(recursive: true));
        final dirA = Directory('${dir.path}/node')..createSync();
        final dirB = Directory('${dir.path}/profiles/b')
          ..createSync(recursive: true);
        File('${dirA.path}/node.conf').writeAsStringSync('version 2\nname a\n');
        File('${dirB.path}/node.conf').writeAsStringSync('version 2\nname b\n');

        final keystore = FakeVaultKeystore();
        const aliasB = 'tycus.vault.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.device.1';
        await keystore.createKey(aliasB);

        final facade = _CapturingFacade()
          ..overrideInspect = VaultInspect(
            state: VaultState.uninit,
            hasBiometric: false,
            consecutiveFailures: 0,
            remainingLockoutS: BigInt.zero,
          )
          ..aliasesByDir = {
            dirB.path: [aliasB],
          }
          ..profileList = [
            Profile(
              id: 'default',
              label: 'Active',
              dataDir: dirA.path,
              active: true,
            ),
            Profile(
              id: 'b',
              label: 'Broken Inactive',
              dataDir: dirB.path,
              active: false,
            ),
          ];

        await tester.pumpWidget(
          ProviderScope(
            overrides: [
              facadeProvider.overrideWithValue(facade),
              dataDirProvider.overrideWith((_) async => dirA.path),
              profileRootDirProvider.overrideWith((_) async => dir.path),
              tempDirProvider.overrideWithValue(() async => dir.path),
              vaultKeystoreProvider.overrideWithValue(keystore),
            ],
            child: const TycusApp(),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byType(Home), findsOneWidget);

        // Even if vaultInspect throws on anything now, removing inactive 'b'
        // must not call vaultInspect; first test a deleteProfile failure to
        // verify the active session stays alive and OS key is NOT deleted.
        facade.inspectError = const AppError(
          kind: ErrorKind.other,
          detail: 'corrupt vault.meta',
        );
        facade.failDeleteProfileError = const AppError(
          kind: ErrorKind.other,
          detail: 'disk busy',
        );

        final actions = ProviderScope.containerOf(
          tester.element(find.byType(Home)),
          listen: false,
        ).read(sessionActionsProvider);

        await expectLater(
          actions.onRemoveProfile!('b'),
          throwsA(isA<AppError>()),
        );
        await tester.pumpAndSettle();
        expect(find.byType(Home), findsOneWidget);
        expect(facade.started, isTrue);
        expect(keystore.deleted, isEmpty);

        // Clearing the delete error lets removal succeed and cleans up aliasB.
        facade.failDeleteProfileError = null;
        await actions.onRemoveProfile!('b');
        await tester.pumpAndSettle();
        expect(find.byType(Home), findsOneWidget);
        expect(facade.started, isTrue);
        expect(keystore.deleted, [aliasB]);
      },
    );

    testWidgets(
      'RestoreBackupScreen reuses a single PendingDeviceKey across wrong-passphrase retries',
      (tester) async {
        final dir = Directory.systemTemp.createTempSync('tycus_restore_key_');
        addTearDown(() => dir.deleteSync(recursive: true));
        final backupFile = File('${dir.path}/sample.tycus')
          ..writeAsStringSync('stub');

        final facade = _CapturingFacade()..failRestoreCount = 2;
        final keystore = FakeVaultKeystore();

        await tester.pumpWidget(
          ProviderScope(
            overrides: [
              facadeProvider.overrideWithValue(facade),
              vaultKeystoreProvider.overrideWithValue(keystore),
              tempDirProvider.overrideWithValue(() async => dir.path),
              backupFilePickerProvider.overrideWithValue(
                _FixedBackupPicker(
                  PickedBackupFile(
                    name: 'sample.tycus',
                    localPath: backupFile.path,
                    isTempCopy: false,
                  ),
                ),
              ),
            ],
            child: MaterialApp(
              home: RestoreBackupScreen(dataDir: '${dir.path}/restored'),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('pick backup file')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('recovery code input')),
          '00000-00000-00000-00000-00000-00000',
        );
        await tester.pumpAndSettle();

        // Two failed attempts + one successful attempt must only create ONE OS key.
        for (var i = 0; i < 3; i++) {
          await tester.tap(find.byKey(const Key('restore submit')));
          await tester.pumpAndSettle();
        }

        expect(keystore.created, hasLength(1));
        expect(keystore.opened, hasLength(1));
        expect(facade.lastRestoreKek, isNotNull);
        expect(facade.lastRestoreKek!.every((b) => b == 0), isTrue);
      },
    );

    testWidgets(
      'PhotoBubbleContent caches decrypted .enc photo across remounts until clearDecryptedPhotoCache',
      (tester) async {
        clearDecryptedPhotoCache();
        addTearDown(clearDecryptedPhotoCache);

        final facade = _CapturingFacade()..attachmentBytesOverride = _tinyPng;
        const AttachmentMessage msg = (
          conv: 'c1',
          sender: 'alice',
          messageId: 'm1',
        );
        final att = Attachment(
          blobId: 'blob1',
          mime: 'image/png',
          plaintextSize: _tinyPng.length,
          ciphertextSize: _tinyPng.length + 16,
          width: 1,
          height: 1,
          durationMs: 0,
          preview: Uint8List(0),
          mediaKind: MediaKind.photo,
          localPath: '/tmp/blob1.jpg.enc',
        );

        Widget buildTree(Key key) => ProviderScope(
          overrides: [facadeProvider.overrideWithValue(facade)],
          child: MaterialApp(
            home: Scaffold(
              body: PhotoBubbleContent(
                key: key,
                message: msg,
                senderLabel: 'Alice',
                timeLabel: '12:00',
                caption: '',
                attachment: att,
              ),
            ),
          ),
        );

        await tester.pumpWidget(buildTree(const ValueKey('mount-1')));
        await tester.pumpAndSettle();
        expect(facade.readAttachmentBytesCalls, 1);

        // Remounting (e.g. scrolling off-screen and back) reuses the LRU cache.
        await tester.pumpWidget(const SizedBox.shrink());
        await tester.pumpAndSettle();
        await tester.pumpWidget(buildTree(const ValueKey('mount-2')));
        await tester.pumpAndSettle();
        expect(facade.readAttachmentBytesCalls, 1);

        // Clearing the cache forces re-decryption on next mount.
        clearDecryptedPhotoCache();
        await tester.pumpWidget(const SizedBox.shrink());
        await tester.pumpAndSettle();
        await tester.pumpWidget(buildTree(const ValueKey('mount-3')));
        await tester.pumpAndSettle();
        expect(facade.readAttachmentBytesCalls, 2);
      },
    );

    testWidgets(
      'PhotoViewerScreen share deletes exported share-* temp file in finally',
      (tester) async {
        final dir = Directory.systemTemp.createTempSync('tycus_share_clean_');
        addTearDown(() => dir.deleteSync(recursive: true));
        final exported = File('${dir.path}/share-1234.jpg')
          ..writeAsStringSync('plain photo');

        final facade = _CapturingFacade()
          ..exportAttachmentPathOverride = exported.path;
        String? sharedPath;

        await tester.pumpWidget(
          ProviderScope(
            overrides: [
              facadeProvider.overrideWithValue(facade),
              shareCacheDirProvider.overrideWithValue(() async => dir.path),
              shareFileProvider.overrideWithValue((path, _) async {
                sharedPath = path;
                expect(File(path).existsSync(), isTrue);
              }),
            ],
            child: MaterialApp(
              home: PhotoViewerScreen(
                path: '/tmp/photo.jpg.enc',
                message: (conv: 'c1', sender: 'alice', messageId: 'm1'),
                bytes: _tinyPng,
                heroTag: 'hero-1',
                title: 'Alice',
                caption: '',
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byTooltip('Share photo'));
        await tester.pumpAndSettle();

        expect(sharedPath, exported.path);
        expect(exported.existsSync(), isFalse);
      },
    );

    test('VoicePlayerController rapid switch does not let first note stop the second', () async {
      final playback = FakeAudioPlayback();
      addTearDown(playback.dispose);

      final firstUrl = Completer<String>();
      final secondUrl = Completer<String>();
      final facade = _CapturingFacade()
        ..onAudioStreamUrl = (msg, _) {
          if (msg.messageId == 'm1') return firstUrl.future;
          return secondUrl.future;
        };

      final controller = VoicePlayerController(
        playback,
        facade,
        decodeOggToWav: false,
      );
      addTearDown(controller.dispose);

      const AttachmentMessage msg1 = (
        conv: 'c1',
        sender: 'alice',
        messageId: 'm1',
      );
      const AttachmentMessage msg2 = (
        conv: 'c1',
        sender: 'alice',
        messageId: 'm2',
      );

      final f1 = controller.toggle('m1', '/tmp/1.ogg.enc', message: msg1);
      final f2 = controller.toggle('m2', '/tmp/2.ogg.enc', message: msg2);

      secondUrl.complete('http://127.0.0.1:1234/2');
      await f2;
      firstUrl.complete('http://127.0.0.1:1234/1');
      await f1;

      expect(controller.activeId, 'm2');
      expect(controller.status, PlaybackStatus.playing);
      expect(playback.calls.where((c) => c == 'stop'), isEmpty);
      expect(
        playback.calls,
        contains('playUrl http://127.0.0.1:1234/2 mime=audio/ogg rate=1.0'),
      );
    });

    test('NewMessages.update redacts sender and body when redact is true', () {
      final tracker = NewMessages();
      final baseline = conv(
        'c1',
        'Secret Group',
        members: const ['alice', 'bob'],
        unread: 0,
      );
      // Initial baseline sync records existing history without notifying.
      expect(tracker.update([(baseline, const [])], redact: true), isEmpty);

      final unreadConv = withUnread(baseline, 1);
      const msg = Message(
        id: 'm1',
        from: 'alice',
        atS: 1700000000,
        text: 'Top secret message body',
        mine: false,
        originTag: 'c1',
        reactions: [],
      );

      final notes = tracker.update(
        [
          (unreadConv, [msg]),
        ],
        names: const {'alice': 'Alice'},
        redact: true,
      );
      expect(notes, hasLength(1));
      expect(notes.single.title, 'Tycus');
      expect(notes.single.lines.single.sender, 'Tycus');
      expect(notes.single.lines.single.text, 'New message');
      expect(notes.single.lines.single.from, isEmpty);
    });
  });
}
