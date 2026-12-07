/// Encrypted identity backup and restore screens (spec/backup.md).
library;

import 'dart:async';
import 'dart:io';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../facade.dart';
import '../media.dart';
import '../providers.dart';
import '../vault.dart';
import 'common.dart';
import 'photo_widgets.dart';
import 'theme.dart';

/// Hard limit matching `spec/backup.md` §3 (128 MiB).
const int maxBackupBytes = 128 * 1024 * 1024;

/// How long a copied recovery code remains on the clipboard before best-effort
/// auto-clearing (matches iOS `UIPasteboard` expiration and Dart timer).
const int recoveryCodeClipboardTtlSeconds = 90;

/// How long a copied invite stays on the clipboard: the shortest time an
/// invite is valid, so there is time to find the chat to paste it into.
/// The native `copySensitive` handlers cap the value at 600.
const int inviteClipboardTtlSeconds = 600;

const _securityChannel = MethodChannel('tycus/security');

/// Saves a local backup file to a user-chosen destination (Android SAF
/// `ACTION_CREATE_DOCUMENT`). Returns `true` if saved, `false` if cancelled.
typedef SaveBackupFile = Future<bool> Function(
  String sourcePath,
  String suggestedName,
);

/// Platform backup file saver; non-null on Android (where the system share
/// sheet has no "Save to Files" option), null on iOS/desktop where the share
/// sheet already handles saving. Widget tests may override it.
final saveBackupFileProvider = Provider<SaveBackupFile?>(
  (_) => Platform.isAndroid
      ? (sourcePath, suggestedName) async =>
            await _securityChannel.invokeMethod<bool>('saveFile', {
              'sourcePath': sourcePath,
              'suggestedName': suggestedName,
            }) ==
            true
      : null,
);

Timer? _clipboardClearTimer;

/// Copies a secret (a recovery code or an invite) using OS sensitivity flags where
/// available (`EXTRA_IS_SENSITIVE` on Android 13+, `localOnly` + expiration on
/// iOS) and schedules a best-effort clear after [ttlSeconds].
Future<void> copySensitiveText(
  BuildContext context,
  String text,
  String label, {
  int ttlSeconds = recoveryCodeClipboardTtlSeconds,
}) async {
  var usedNative = false;
  if (Platform.isAndroid || Platform.isIOS) {
    try {
      usedNative =
          await _securityChannel.invokeMethod<bool>('copySensitive', {
            'text': text,
            'clearAfterSeconds': ttlSeconds,
          }) ==
          true;
    } on MissingPluginException {
      // Fall back to standard Flutter clipboard.
    } on PlatformException {
      // Fall back to standard clipboard if platform channel fails.
    }
  }
  if (!usedNative) {
    await Clipboard.setData(ClipboardData(text: text));
  }
  _clipboardClearTimer?.cancel();
  _clipboardClearTimer = null;
  if (!usedNative && ttlSeconds > 0) {
    _clipboardClearTimer = Timer(
      Duration(seconds: ttlSeconds),
      () => unawaited(clearClipboardIfMatches(text)),
    );
  }
  if (context.mounted) {
    ScaffoldMessenger.of(context)
        .showSnackBar(SnackBar(content: Text('$label copied')));
  }
}

/// Clears the clipboard if it still holds [secret] (best-effort).
Future<void> clearClipboardIfMatches(String? secret) async {
  if (secret == null || secret.isEmpty) return;
  try {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    if (data?.text == secret) {
      await Clipboard.setData(const ClipboardData(text: ''));
    }
  } catch (_) {}
}

/// Removes temporary `.tycus` backup/import files from [dirPath].
void cleanTempBackupFiles(String dirPath) {
  try {
    final dir = Directory(dirPath);
    if (!dir.existsSync()) return;
    for (final entry in dir.listSync()) {
      if (entry is! File) continue;
      final name = entry.uri.pathSegments.last;
      if ((name.startsWith('tycus-backup-') ||
              name.startsWith('tycus-import-')) &&
          name.endsWith('.tycus')) {
        try {
          entry.deleteSync();
        } catch (_) {}
      }
    }
  } catch (_) {}
}

/// A picked `.tycus` backup file staged at a plain local filesystem path for
/// Rust `import_backup`.
class PickedBackupFile {
  const PickedBackupFile({
    required this.name,
    required this.localPath,
    required this.isTempCopy,
  });

  final String name;
  final String localPath;
  final bool isTempCopy;
}

/// Platform picker for `.tycus` backup files; widget tests override it.
abstract interface class BackupFilePicker {
  /// Prompts the user to choose a `.tycus` file and stages it into [tempDir]
  /// if needed (Android SAF `content://` URIs, iOS security-scoped URLs).
  /// Returns null if the user cancelled.
  Future<PickedBackupFile?> pick(String tempDir);

  /// Cancels an in-flight pick or staging operation, if any (best-effort).
  Future<void> cancel();
}

class PlatformBackupFilePicker implements BackupFilePicker {
  PlatformBackupFilePicker({
    bool? useAndroidChannel,
    this.channel = _securityChannel,
    this.maxBytes = maxBackupBytes,
  }) : _useAndroidChannel = useAndroidChannel ?? Platform.isAndroid;

  final bool _useAndroidChannel;
  final MethodChannel channel;
  final int maxBytes;

  @override
  Future<PickedBackupFile?> pick(String tempDir) async {
    if (_useAndroidChannel) {
      return _pickAndroid();
    }

    // No restrictive MIME filter: `.tycus` is not a registered OS MIME type on
    // iOS/desktop, so allowing any document ensures the user can always pick it.
    final file = await openFile();
    if (file == null) return null;

    final stamp = DateTime.now().millisecondsSinceEpoch;
    final staged = File('$tempDir/tycus-import-$stamp.tycus');
    var total = 0;
    final sink = staged.openWrite();
    try {
      await for (final chunk in file.openRead()) {
        total += chunk.length;
        if (total > maxBytes) {
          throw Exception('Backup file exceeds the 128 MB limit.');
        }
        sink.add(chunk);
      }
      await sink.flush();
      await sink.close();
    } catch (_) {
      try {
        await sink.close();
      } catch (_) {}
      try {
        if (staged.existsSync()) staged.deleteSync();
      } catch (_) {}
      rethrow;
    }

    final displayName = file.name.isNotEmpty
        ? file.name
        : file.path.split(Platform.pathSeparator).last;
    return PickedBackupFile(
      name: displayName,
      localPath: staged.path,
      isTempCopy: true,
    );
  }

  Future<PickedBackupFile?> _pickAndroid() async {
    try {
      // On Android, bypass file_selector_android (which buffers the full
      // document on the UI thread and copies it unbounded into its own cache)
      // and stream directly in bounded chunks off the UI thread via
      // MainActivity / BackupFileImporter.
      final result = await channel.invokeMapMethod<String, dynamic>(
        'pickBackupFile',
        {'maxBytes': maxBytes},
      );
      if (result == null) return null;
      final path = result['path'];
      if (path is! String || path.isEmpty) {
        throw Exception("Couldn't read the selected backup file.");
      }
      final rawName = result['name'];
      final name = (rawName is String && rawName.isNotEmpty)
          ? rawName
          : path.split(Platform.pathSeparator).last;
      return PickedBackupFile(name: name, localPath: path, isTempCopy: true);
    } on PlatformException catch (e) {
      if (e.code == 'cancelled') return null;
      final message = e.message;
      if (e.code == 'BackupTooLarge') {
        throw Exception(
          message != null && message.isNotEmpty
              ? message
              : 'Backup file exceeds the 128 MB limit.',
        );
      }
      throw Exception(
        message != null && message.isNotEmpty
            ? message
            : "Couldn't read the selected backup file.",
      );
    }
  }

  @override
  Future<void> cancel() async {
    if (!_useAndroidChannel) return;
    try {
      await channel.invokeMethod<void>('cancelPickBackupFile');
    } on MissingPluginException {
      // No native handler registered (e.g. unit tests without mock channel).
    } on PlatformException {
      // Best-effort cancellation.
    }
  }
}

/// Formats a timestamped filename (`tycus-backup-YYYYMMDD-HHMMSS.tycus`).
String backupFileName(DateTime now) {
  String p2(int n) => n.toString().padLeft(2, '0');
  return 'tycus-backup-'
      '${now.year}${p2(now.month)}${p2(now.day)}-'
      '${p2(now.hour)}${p2(now.minute)}${p2(now.second)}.tycus';
}

/// Settings -> **Back up & transfer**: creates an encrypted `.tycus` backup
/// protected by an auto-generated 30-digit recovery code and shares/saves it
/// via the platform share sheet (spec/backup.md §6).
class BackupTransferScreen extends ConsumerStatefulWidget {
  const BackupTransferScreen({super.key});

  @override
  ConsumerState<BackupTransferScreen> createState() =>
      _BackupTransferScreenState();
}

class _BackupTransferScreenState extends ConsumerState<BackupTransferScreen>
    with WidgetsBindingObserver {
  final _shareKey = GlobalKey();
  bool _exporting = false;
  bool _saving = false;
  bool _obscureCode = false;
  BackupResult? _result;
  String? _error;
  VoidCallback? _releasePrivacy;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _releasePrivacy = ref
        .read(screenPrivacyGuardProvider)
        .enterSensitiveScreen();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _releasePrivacy?.call();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    final hide = state != AppLifecycleState.resumed;
    if (hide != _obscureCode && mounted) {
      setState(() => _obscureCode = hide);
    }
  }

  Future<void> _createBackup() async {
    if (_exporting) return;
    setState(() {
      _exporting = true;
      _error = null;
    });
    try {
      final dir = await ref.read(tempDirProvider)();
      cleanTempBackupFiles(dir);
      final outPath = '$dir/${backupFileName(DateTime.now())}';
      final res = await ref.read(facadeProvider).exportBackup(outPath);
      if (!mounted) return;
      setState(() => _result = res);
    } catch (e) {
      if (mounted) setState(() => _error = errorText(e));
    } finally {
      if (mounted) setState(() => _exporting = false);
    }
  }

  Future<void> _saveBackup(String path) async {
    final save = ref.read(saveBackupFileProvider);
    if (save == null || _saving) return;
    final messenger = ScaffoldMessenger.of(context);
    setState(() => _saving = true);
    try {
      final name = path.split(Platform.pathSeparator).last;
      final saved = await save(path, name);
      if (saved && mounted) {
        messenger.showSnackBar(const SnackBar(content: Text('Backup saved')));
      }
    } catch (e) {
      if (mounted) {
        messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
      }
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  Future<void> _shareBackup(String path) async {
    final messenger = ScaffoldMessenger.of(context);
    final box = _shareKey.currentContext?.findRenderObject() as RenderBox?;
    final origin = box == null
        ? null
        : box.localToGlobal(Offset.zero) & box.size;
    try {
      await ref.read(shareFileProvider)(path, origin);
    } catch (e) {
      messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final res = _result;
    return Scaffold(
      appBar: AppBar(title: const Text('Back up & transfer')),
      body: ListView(
        padding: const EdgeInsets.all(Space.l),
        children: [
          Text('Encrypted backup', style: theme.textTheme.titleMedium),
          const SizedBox(height: Space.s),
          Text(
            'Creates one encrypted .tycus file containing your identity, '
            'network membership, radio settings, and chat history, protected '
            'by a 30-digit recovery code.',
            style: theme.textTheme.bodyMedium,
          ),
          const SizedBox(height: Space.s),
          Text(
            'Save the backup file and the recovery code separately. Without '
            'the recovery code, the backup cannot be opened.',
            style: theme.textTheme.bodyMedium?.copyWith(
              color: scheme.onSurfaceVariant,
            ),
          ),
          const SizedBox(height: Space.l),
          if (_exporting)
            const Padding(
              padding: EdgeInsets.symmetric(vertical: Space.l),
              child: LoadingState(label: 'Creating encrypted backup…'),
            )
          else if (res == null)
            FilledButton.icon(
              key: const Key('create backup'),
              onPressed: _createBackup,
              icon: const Icon(Icons.lock_outline),
              label: const Text('Create encrypted backup'),
            )
          else ...[
            Card(
              key: const Key('recovery code card'),
              color: scheme.surfaceContainerHigh,
              child: Padding(
                padding: const EdgeInsets.all(Space.l),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Row(
                      children: [
                        Icon(Icons.key, color: scheme.primary),
                        const SizedBox(width: Space.s),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                'Recovery code',
                                style: theme.textTheme.titleSmall,
                              ),
                              Text(
                                formatBytes(res.bytes.toInt()),
                                style: theme.textTheme.labelSmall?.copyWith(
                                  color: scheme.onSurfaceVariant,
                                ),
                              ),
                            ],
                          ),
                        ),
                        TextButton.icon(
                          key: const Key('copy recovery code'),
                          onPressed: () => copySensitiveText(
                            context,
                            res.recoveryCode,
                            'Recovery code',
                          ),
                          icon: const Icon(Icons.copy, size: 18),
                          label: const Text('Copy'),
                        ),
                      ],
                    ),
                    const SizedBox(height: Space.m),
                    Text(
                      _obscureCode
                          ? '•••••-•••••-•••••-•••••-•••••-•••••'
                          : res.recoveryCode,
                      key: const Key('recovery code value'),
                      style: monoStyle(context).copyWith(
                        fontSize: 16,
                        fontWeight: FontWeight.w600,
                        letterSpacing: 0.6,
                      ),
                    ),
                    const SizedBox(height: Space.s),
                    Text(
                      'Write this code down or save it in a password manager. '
                      "It won't be shown again after you leave this screen.",
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: scheme.onSurfaceVariant,
                      ),
                    ),
                    const SizedBox(height: Space.m),
                    if (ref.watch(saveBackupFileProvider) != null)
                      Wrap(
                        spacing: Space.s,
                        runSpacing: Space.s,
                        children: [
                          FilledButton.icon(
                            key: const Key('save backup file'),
                            onPressed: _saving
                                ? null
                                : () => _saveBackup(res.path),
                            icon: const Icon(Icons.save_alt),
                            label: Text(_saving ? 'Saving…' : 'Save file'),
                          ),
                          OutlinedButton.icon(
                            key: _shareKey,
                            onPressed: () => _shareBackup(res.path),
                            icon: const Icon(Icons.share),
                            label: const Text('Share'),
                          ),
                        ],
                      )
                    else
                      Align(
                        alignment: Alignment.centerLeft,
                        child: FilledButton.icon(
                          key: _shareKey,
                          onPressed: () => _shareBackup(res.path),
                          icon: const Icon(Icons.ios_share),
                          label: const Text('Save or share backup file'),
                        ),
                      ),
                    if (res.adminGroups > 0) ...[
                      const SizedBox(height: Space.m),
                      Text(
                        'You administer ${countText(res.adminGroups, 'conversation')}. '
                        'Restoring this backup keeps their history read-only. '
                        'Start a new conversation to invite members again.',
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: scheme.onSurfaceVariant,
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            ),
            const SizedBox(height: Space.s),
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton(
                key: const Key('create new backup'),
                onPressed: _createBackup,
                child: const Text('Create another backup'),
              ),
            ),
          ],
          if (_error != null) ...[
            const SizedBox(height: Space.m),
            ErrorState(_error!, title: 'Backup error'),
          ],
          const Divider(height: Space.xl * 2),
          Text('Moving to a new device', style: theme.textTheme.titleMedium),
          const SizedBox(height: Space.s),
          Text(
            'Only one device can use your identity at a time. After you have '
            'restored and verified your backup on your new device, uninstall '
            'Tycus from this device.\n\n'
            'If this device was stolen, ask your network admin to revoke it '
            'instead of restoring from a backup.',
            style: theme.textTheme.bodySmall?.copyWith(
              color: scheme.onSurfaceVariant,
            ),
          ),
        ],
      ),
    );
  }
}

String restoreSummary(RestoreResult result) => [
  'Identity restored',
  if (result.memberRejoins > 0)
    'Rejoining ${countText(result.memberRejoins, 'conversation')}',
  if (result.adminArchived > 0)
    '${countText(result.adminArchived, 'admin conversation')} restored as read-only history',
].join(' · ');

/// Welcome -> **Restore from backup**: lets the user choose a `.tycus` file
/// and enter its 30-digit recovery code (or CLI passphrase) to restore an
/// identity at a new [dataDir] path before starting the node.
class RestoreBackupScreen extends ConsumerStatefulWidget {
  const RestoreBackupScreen({super.key, required this.dataDir});

  final String dataDir;

  @override
  ConsumerState<RestoreBackupScreen> createState() =>
      _RestoreBackupScreenState();
}

class _RestoreBackupScreenState extends ConsumerState<RestoreBackupScreen> {
  final _code = TextEditingController();
  BackupFilePicker? _activePicker;
  PickedBackupFile? _picked;
  bool _picking = false;
  bool _restoring = false;
  String? _error;
  VoidCallback? _releasePrivacy;
  PendingDeviceKey? _pendingKey;

  @override
  void initState() {
    super.initState();
    _releasePrivacy = ref
        .read(screenPrivacyGuardProvider)
        .enterSensitiveScreen();
  }

  @override
  void dispose() {
    _releasePrivacy?.call();
    _pendingKey?.zeroize();
    _pendingKey = null;
    final activePicker = _activePicker;
    _activePicker = null;
    if (activePicker != null) {
      unawaited(activePicker.cancel().catchError((_) {}));
    }
    _cleanupPicked(_picked);
    _code.dispose();
    super.dispose();
  }

  void _cleanupPicked(PickedBackupFile? f) {
    if (f == null || !f.isTempCopy) return;
    try {
      final file = File(f.localPath);
      if (file.existsSync()) file.deleteSync();
    } catch (_) {}
  }

  Future<void> _pickFile() async {
    final picker = ref.read(backupFilePickerProvider);
    _activePicker = picker;
    setState(() {
      _picking = true;
      _error = null;
    });
    try {
      final tempDir = await ref.read(tempDirProvider)();
      final chosen = await picker.pick(tempDir);
      if (!mounted) {
        _cleanupPicked(chosen);
        return;
      }
      if (chosen != null) {
        _cleanupPicked(_picked);
        setState(() => _picked = chosen);
      }
    } catch (e) {
      if (mounted) setState(() => _error = errorText(e));
    } finally {
      if (identical(_activePicker, picker)) _activePicker = null;
      if (mounted) setState(() => _picking = false);
    }
  }

  Future<void> _pasteCode() async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    final text = data?.text;
    if (text == null || text.isEmpty || !mounted) return;
    _code.text = text.replaceAll(RegExp(r'[\r\n]+$'), '');
    setState(() => _error = null);
  }

  Future<void> _restore() async {
    final picked = _picked;
    final pass = _code.text;
    if (_restoring || picked == null || pass.isEmpty) return;
    setState(() {
      _restoring = true;
      _error = null;
    });
    try {
      final keystore = ref.read(vaultKeystoreProvider);
      if (_pendingKey == null) {
        final created = await VaultOrchestrator.createPendingDeviceKey(
          keystore,
        );
        if (!mounted) {
          created.zeroize();
          return;
        }
        _pendingKey = created;
      }
      final res = await VaultOrchestrator.restoreBackupEncrypted(
        facade: ref.read(facadeProvider),
        keystore: keystore,
        dataDir: widget.dataDir,
        backupPath: picked.localPath,
        passphrase: pass,
        pendingKey: _pendingKey,
      );
      _pendingKey?.zeroize();
      _pendingKey = null;
      if (!mounted) return;
      Navigator.of(context).pop(res);
    } catch (e) {
      if (mounted) setState(() => _error = errorText(e));
    } finally {
      if (mounted) setState(() => _restoring = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final canSubmit =
        !_restoring && !_picking && _picked != null && _code.text.isNotEmpty;
    return Scaffold(
      appBar: AppBar(title: const Text('Restore from backup')),
      body: ListView(
        padding: const EdgeInsets.all(Space.l),
        children: [
          Text(
            'Choose your .tycus backup file and enter the 30-digit recovery '
            'code from when it was created.',
            style: theme.textTheme.bodyMedium,
          ),
          const SizedBox(height: Space.s),
          Text(
            'Turn off or uninstall Tycus on the old device before restoring — '
            'only one device can use an identity at a time.',
            style: theme.textTheme.bodySmall?.copyWith(
              color: scheme.onSurfaceVariant,
            ),
          ),
          const SizedBox(height: Space.l),
          Card(
            color: scheme.surfaceContainerHigh,
            child: ListTile(
              key: const Key('pick backup file'),
              leading: const Icon(Icons.file_open_outlined),
              title: Text(
                _picked?.name ?? 'Choose .tycus backup file',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              ),
              subtitle: Text(
                _picked == null ? 'No file selected' : 'Tap to choose another',
              ),
              trailing: _picking
                  ? const SizedBox(
                      width: 20,
                      height: 20,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.chevron_right),
              onTap: _restoring || _picking ? null : _pickFile,
            ),
          ),
          const SizedBox(height: Space.l),
          TextField(
            key: const Key('recovery code input'),
            controller: _code,
            enabled: !_restoring,
            autocorrect: false,
            enableSuggestions: false,
            enableIMEPersonalizedLearning: false,
            maxLines: 2,
            minLines: 1,
            style: monoStyle(context),
            decoration: InputDecoration(
              labelText: 'Recovery code',
              hintText: '12345-67890-12345-67890-12345-67890',
              helperText: 'Hyphens and spaces are optional',
              suffixIcon: IconButton(
                key: const Key('paste recovery code'),
                tooltip: 'Paste recovery code',
                icon: const Icon(Icons.content_paste),
                onPressed: _restoring ? null : _pasteCode,
              ),
            ),
            onChanged: (_) => setState(() => _error = null),
            onSubmitted: (_) {
              if (canSubmit) _restore();
            },
          ),
          const SizedBox(height: Space.l),
          if (_restoring)
            const Padding(
              padding: EdgeInsets.symmetric(vertical: Space.m),
              child: LoadingState(label: 'Restoring backup…'),
            )
          else
            FilledButton(
              key: const Key('restore submit'),
              onPressed: canSubmit ? _restore : null,
              child: const Text('Restore'),
            ),
          if (_error != null) ...[
            const SizedBox(height: Space.l),
            ErrorState(
              _error!,
              key: const Key('restore error'),
              title: "Couldn't restore backup",
            ),
          ],
        ],
      ),
    );
  }
}
