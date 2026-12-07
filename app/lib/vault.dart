/// Platform keystore/keychain bridge (`tycus/vault`), desktop file key store
/// adapter, window/screen privacy guard (`tycus/security`), notification
/// redaction preference, and high-level vault lifecycle orchestration
/// (spec/vault.md).
library;

import 'dart:async';
import 'dart:io';
import 'dart:math';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'facade.dart';
import 'providers.dart';

/// Result of creating a new 32-byte OS-protected wrapping key (`kek`) and its
/// opaque platform blob (`osBlob`).
class CreatedOsKey {
  const CreatedOsKey({required this.kek, required this.osBlob});

  final Uint8List kek;
  final Uint8List osBlob;
}

/// Typed exception for keystore errors returned over `tycus/vault`.
class VaultKeystoreException implements Exception {
  const VaultKeystoreException(this.code, this.message);

  final String code;
  final String message;

  @override
  String toString() => message;
}

/// Uniform three-method Device wrapping-key store abstraction across Android
/// Keystore, iOS Keychain, and the Desktop file key store; widget tests inject
/// a fake.
abstract interface class VaultKeystore {
  /// Create-only: generate a new 32-byte wrapping key protected under [alias].
  /// Fails if [alias] already exists; never deletes keys on error paths.
  Future<CreatedOsKey> createKey(String alias);

  /// Recover the 32-byte wrapping key protected under [alias] using [osBlob].
  Future<Uint8List> openKey(String alias, Uint8List osBlob);

  /// Best-effort deletion of [alias] after a durable profile removal or wipe.
  Future<void> deleteKey(String alias);
}

class MethodChannelVaultKeystore implements VaultKeystore {
  static const _channel = MethodChannel('tycus/vault');

  Future<T> _invoke<T>(String method, [Map<String, Object?>? args]) async {
    try {
      final res = await _channel.invokeMethod<T>(method, args);
      return res as T;
    } on PlatformException catch (e) {
      throw VaultKeystoreException(
        e.code,
        e.message ?? 'Platform keystore error (${e.code}).',
      );
    }
  }

  @override
  Future<CreatedOsKey> createKey(String alias) async {
    final map = await _invoke<Map<Object?, Object?>>('createKey', {
      'keyAlias': alias,
    });
    final kek = map['kek']! as Uint8List;
    final osBlob = map['osBlob']! as Uint8List;
    if (kek.length != 32) {
      _zeroBytes(kek);
      throw const VaultKeystoreException(
        'KEYSTORE_ERROR',
        'Unexpected wrapping key length.',
      );
    }
    return CreatedOsKey(kek: kek, osBlob: osBlob);
  }

  @override
  Future<Uint8List> openKey(String alias, Uint8List osBlob) async {
    final kek = await _invoke<Uint8List>('openKey', {
      'keyAlias': alias,
      'osBlob': osBlob,
    });
    if (kek.length != 32) {
      _zeroBytes(kek);
      throw const VaultKeystoreException(
        'KEYSTORE_ERROR',
        'Unexpected wrapping key length.',
      );
    }
    return kek;
  }

  @override
  Future<void> deleteKey(String alias) async {
    if (!Platform.isAndroid && !Platform.isIOS) return;
    try {
      await _channel.invokeMethod<void>('deleteKey', {'keyAlias': alias});
    } catch (_) {
      // Best-effort OS key deletion.
    }
  }
}

/// Desktop implementation of [VaultKeystore] backed by `<root>/.keys/<alias>`
/// through the three desktop-only Rust FFI calls (`vaultFileKey*`).
class DesktopFileKeystore implements VaultKeystore {
  DesktopFileKeystore({required this.facade, required this.rootDir});

  final Facade facade;
  final Future<String> Function() rootDir;

  @override
  Future<CreatedOsKey> createKey(String alias) async {
    final root = await rootDir();
    final kek = await facade.vaultFileKeyCreate(root, alias);
    if (kek.length != 32) {
      _zeroBytes(kek);
      throw const VaultKeystoreException(
        'KEYSTORE_ERROR',
        'Unexpected file wrapping key length.',
      );
    }
    return CreatedOsKey(kek: kek, osBlob: Uint8List(0));
  }

  @override
  Future<Uint8List> openKey(String alias, Uint8List osBlob) async {
    if (osBlob.isNotEmpty) {
      throw const VaultKeystoreException(
        'INVALID_ARGS',
        'Desktop file key expects empty osBlob.',
      );
    }
    final root = await rootDir();
    final kek = await facade.vaultFileKeyOpen(root, alias);
    if (kek.length != 32) {
      _zeroBytes(kek);
      throw const VaultKeystoreException(
        'KEYSTORE_ERROR',
        'Unexpected file wrapping key length.',
      );
    }
    return kek;
  }

  @override
  Future<void> deleteKey(String alias) async {
    try {
      final root = await rootDir();
      await facade.vaultFileKeyDelete(root, alias);
    } catch (_) {
      // Best-effort file key deletion.
    }
  }
}

final vaultKeystoreProvider = Provider<VaultKeystore>((ref) {
  if (Platform.isAndroid || Platform.isIOS) {
    return MethodChannelVaultKeystore();
  }
  return DesktopFileKeystore(
    facade: ref.watch(facadeProvider),
    rootDir: () => ref.read(profileRootDirProvider.future),
  );
});

/// Ref-counted window/screen privacy controller coordinating transient
/// sensitive screens (backup export/restore and recovery codes) over
/// `tycus/security` (`setScreenSecure`, spec/vault.md §7).
class ScreenPrivacyGuard {
  static const _channel = MethodChannel('tycus/security');

  int _sensitiveScreens = 0;

  bool get isSecure => _sensitiveScreens > 0;

  /// Re-push the current privacy state to the native host (e.g. on resume).
  void resync() => unawaited(_apply());

  /// Mark a sensitive screen active; returns a release callback for `dispose()`.
  VoidCallback enterSensitiveScreen() {
    _sensitiveScreens += 1;
    unawaited(_apply());
    var released = false;
    return () {
      if (released) return;
      released = true;
      if (_sensitiveScreens > 0) _sensitiveScreens -= 1;
      unawaited(_apply());
    };
  }

  Future<void> _apply() async {
    if (!Platform.isAndroid && !Platform.isIOS) return;
    try {
      await _channel.invokeMethod<void>('setScreenSecure', {
        'secure': isSecure,
      });
    } catch (_) {
      // Ignore on unsupported platforms or widget tests.
    }
  }
}

final screenPrivacyGuardProvider = Provider<ScreenPrivacyGuard>(
  (_) => ScreenPrivacyGuard(),
);

/// Notification preview redaction preference (`<data_dir>/notify_redact`,
/// spec/vault.md §7). Defaults to enabled whenever App Lock is active, and
/// false otherwise unless explicitly toggled by the user.
bool loadNotificationRedaction(
  String? dataDir, {
  required bool appLockEnabled,
}) {
  if (dataDir == null) return appLockEnabled;
  final file = File('$dataDir/notify_redact');
  try {
    if (file.existsSync()) {
      final raw = file.readAsStringSync().trim();
      if (raw == '1' || raw == 'true') return true;
      if (raw == '0' || raw == 'false') return false;
    }
  } catch (_) {}
  return appLockEnabled;
}

/// Atomically writes `<data_dir>/notify_redact` via a sibling temp file +
/// rename so a concurrent reader never observes an empty/truncated file.
Future<void> saveNotificationRedaction(String dataDir, bool redact) async {
  final rand = VaultOrchestrator.randomVaultIdHex();
  final tmp = File('$dataDir/.notify_redact.tmp.$rand');
  try {
    await tmp.writeAsString(redact ? '1' : '0', flush: true);
    await tmp.rename('$dataDir/notify_redact');
  } catch (_) {
    try {
      if (tmp.existsSync()) tmp.deleteSync();
    } catch (_) {}
    rethrow;
  }
}

/// An uncommitted, reopen-verified Device key held across wrong-passphrase
/// backup restore retries so typos do not allocate orphan OS keys.
class PendingDeviceKey {
  PendingDeviceKey({
    required this.vaultIdHex,
    required this.keyAlias,
    required this.osBlob,
    required this.kek,
  });

  final String vaultIdHex;
  final String keyAlias;
  final Uint8List osBlob;
  final Uint8List kek;

  void zeroize() => _zeroBytes(kek);
}

/// Zero a `Uint8List` buffer in place on a best-effort basis after handing it
/// off across FFI / platform channels.
///
/// Flutter's `StandardMessageCodec` decodes platform-channel byte arrays as
/// unmodifiable views over the engine reply buffer; ignore `UnsupportedError`
/// so mobile `MethodChannelVaultKeystore` calls never fail during cleanup.
void _zeroBytes(Uint8List bytes) {
  try {
    bytes.fillRange(0, bytes.length, 0);
  } on UnsupportedError {
    // Platform-channel ByteData view is read-only.
  }
}

/// Constant-time byte comparison for Device key reopen verification.
bool _constantTimeEquals(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

/// High-level vault orchestration across [Facade] and [VaultKeystore].
///
/// Enforces spec/vault.md v2 rules:
/// - Caller generates fresh 16-byte `vault_id` and create-only random-suffixed
///   key aliases (`tycus.vault.<32-hex>.device.<16-hex>`).
/// - Every new Device key passes a reopen check (`createKey` -> `openKey` ->
///   constant-time compare) before any Rust commit.
/// - Keys are NEVER deleted on error paths; they are deleted only after Rust
///   returns `Ok` with removed/deleted aliases (already filtered by the sibling
///   ownership scan).
class VaultOrchestrator {
  static final Random _random = Random.secure();

  static String _randomHex(int byteLength) {
    final buf = StringBuffer();
    for (var i = 0; i < byteLength; i++) {
      final b = _random.nextInt(256);
      buf.write(b.toRadixString(16).padLeft(2, '0'));
    }
    return buf.toString();
  }

  /// Generate a fresh 16-byte random vault identifier (32 lowercase hex chars).
  static String randomVaultIdHex() => _randomHex(16);

  /// Build a fresh create-only Device OS key alias for [vaultIdHex].
  static String makeKeyAlias(String vaultIdHex) =>
      'tycus.vault.$vaultIdHex.device.${_randomHex(8)}';

  /// Create a new Device wrapping key and immediately reopen it to prove the
  /// OS keystore/keychain/file-store can return the identical 32-byte key
  /// before any destructive Rust commit (spec/vault.md §3).
  ///
  /// Never deletes the key on error. Caller must zero `result.kek`.
  static Future<CreatedOsKey> _createAndVerifyDeviceKey(
    VaultKeystore keystore,
    String alias,
  ) async {
    final created = await keystore.createKey(alias);
    Uint8List? reopened;
    try {
      reopened = await keystore.openKey(alias, created.osBlob);
      if (!_constantTimeEquals(created.kek, reopened)) {
        _zeroBytes(created.kek);
        throw const VaultKeystoreException(
          'REOPEN_MISMATCH',
          'Device wrapping key reopen verification failed.',
        );
      }
      return created;
    } catch (_) {
      _zeroBytes(created.kek);
      rethrow;
    } finally {
      if (reopened != null) _zeroBytes(reopened);
    }
  }

  /// Create and reopen-verify a [PendingDeviceKey] for backup restore so
  /// wrong-passphrase retries reuse one uncommitted key instead of allocating
  /// an orphan OS key on every typo.
  static Future<PendingDeviceKey> createPendingDeviceKey(
    VaultKeystore keystore,
  ) async {
    final vaultIdHex = randomVaultIdHex();
    final alias = makeKeyAlias(vaultIdHex);
    final created = await _createAndVerifyDeviceKey(keystore, alias);
    return PendingDeviceKey(
      vaultIdHex: vaultIdHex,
      keyAlias: alias,
      osBlob: created.osBlob,
      kek: created.kek,
    );
  }

  /// Inspect `dataDir` and silently initialize, migrate, or unlock its
  /// `Device`-slot vault.
  static Future<VaultUnlocked> openOrStart({
    required Facade facade,
    required VaultKeystore keystore,
    required String dataDir,
    required String name,
  }) async {
    final inspect = await facade.vaultInspect(dataDir);
    switch (inspect.state) {
      case VaultState.needsPasscodeUnlock:
        throw StateError(
          'This profile is protected by a passcode lock that is not '
          'supported in this build.',
        );

      case VaultState.needsDeviceUnlock:
        final slot = inspect.deviceSlot;
        if (slot == null) {
          throw StateError('Missing Device vault slot.');
        }
        final kek = await keystore.openKey(slot.keyAlias, slot.osBlob);
        try {
          return await facade.vaultUnlockWithOsKey(
            dataDir: dataDir,
            name: name,
            isBiometric: false,
            kek: kek,
          );
        } finally {
          _zeroBytes(kek);
        }

      case VaultState.legacyPlaintext:
        throw StateError(
          'Unencrypted pre-rc6 profile in $dataDir is no longer supported; '
          'restore from a backup or remove the profile to start fresh.',
        );

      case VaultState.uninit:
        final vaultIdHex = randomVaultIdHex();
        final alias = makeKeyAlias(vaultIdHex);
        final created = await _createAndVerifyDeviceKey(keystore, alias);
        try {
          return await facade.vaultInitOrMigrateDevice(
            dataDir: dataDir,
            name: name,
            vaultIdHex: vaultIdHex,
            keyAlias: alias,
            osBlob: created.osBlob,
            kek: created.kek,
          );
        } finally {
          _zeroBytes(created.kek);
        }
    }
  }

  /// Restore a `.tycus` backup directly into a fresh encrypted vault.
  ///
  /// When [pendingKey] is supplied, keeps it intact on error so the caller can
  /// retry a mistyped recovery code without leaking another OS key (the caller
  /// zeroes it on success or screen disposal).
  static Future<RestoreResult> restoreBackupEncrypted({
    required Facade facade,
    required VaultKeystore keystore,
    required String dataDir,
    required String backupPath,
    required String passphrase,
    PendingDeviceKey? pendingKey,
  }) async {
    final owned = pendingKey == null;
    final key = pendingKey ?? await createPendingDeviceKey(keystore);
    try {
      return await facade.importBackupEncrypted(
        dataDir: dataDir,
        backupPath: backupPath,
        passphrase: passphrase,
        vaultIdHex: key.vaultIdHex,
        keyAlias: key.keyAlias,
        osBlob: key.osBlob,
        kek: key.kek,
      );
    } finally {
      if (owned) key.zeroize();
    }
  }

  /// Best-effort deletion of a temporary decrypted share export file created by
  /// `exportAttachmentForShare` once the share call returns. On iOS (where
  /// `share()` awaits `UIActivityViewController` dismissal), also sweeps
  /// `share_plus`; on Android, `share_plus` is swept on app start and session
  /// teardown so the receiving app can finish reading the `FileProvider` URI.
  static Future<void> cleanupShareExport(
    String? exportedPath,
    Future<String?> Function() shareCacheDir,
  ) async {
    if (exportedPath != null) {
      try {
        final f = File(exportedPath);
        if (FileSystemEntity.typeSync(exportedPath, followLinks: false) ==
            FileSystemEntityType.file) {
          f.deleteSync();
        }
      } catch (_) {
        // Best-effort cleanup; startup/teardown sweep is the backstop.
      }
    }
    if (Platform.isIOS) {
      await sweepShareCache(shareCacheDir);
    }
  }

  /// Best-effort deletion of removed/unshared OS/file key aliases returned by
  /// Rust after a durable profile deletion.
  static Future<void> deleteAliases(
    VaultKeystore keystore,
    Iterable<String> aliases,
  ) async {
    for (final alias in aliases) {
      await keystore.deleteKey(alias);
    }
  }

  /// Best-effort deletion of the `share_plus` temporary export directory
  /// (`<cacheDir>/share_plus`, spec/vault.md §4.3). Never follows symlinks.
  /// Returns immediately when [dirProvider] yields `null` (desktop platforms
  /// where `share_plus` does not stage exports under a private app cache dir).
  static Future<void> sweepShareCache(
    Future<String?> Function() dirProvider,
  ) async {
    try {
      final base = await dirProvider();
      if (base == null || base.isEmpty) return;
      final path = '$base/share_plus';
      if (FileSystemEntity.typeSync(path, followLinks: false) ==
          FileSystemEntityType.directory) {
        Directory(path).deleteSync(recursive: true);
      }
    } catch (_) {
      // Best-effort cleanup.
    }
  }
}

/// Directory whose `share_plus/` child should be swept on app start and
/// session teardown. Scoped to Android and iOS app-private cache directories
/// so desktop Linux never touches `/tmp/share_plus`.
final shareCacheDirProvider = Provider<Future<String?> Function()>((ref) {
  if (!Platform.isAndroid && !Platform.isIOS) {
    return () async => null;
  }
  return ref.watch(tempDirProvider);
});
