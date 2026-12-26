import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../facade.dart';
import '../licenses.dart';
import '../media.dart';
import '../notify.dart';
import '../providers.dart';
import '../vault.dart';
import 'backup.dart';
import 'common.dart';
import 'photo_widgets.dart' show clearDecryptedPhotoCache;
import 'profiles.dart';
import 'radio_screen.dart';
import 'theme.dart';

const _buildName = String.fromEnvironment(
  'FLUTTER_BUILD_NAME',
  defaultValue: '?',
);
const _buildNumber = String.fromEnvironment('FLUTTER_BUILD_NUMBER');
const _gitSha = String.fromEnvironment('GIT_SHA', defaultValue: 'dev');

/// The app's version: pubspec's (the Flutter tool defines it), optional build
/// number, and the commit it was built from (`--dart-define=GIT_SHA=…`; "dev"
/// without).
const appVersion = _buildNumber == ''
    ? '$_buildName · $_gitSha'
    : '$_buildName ($_buildNumber) · $_gitSha';

/// This device (its name and ID), whether notifications are allowed, the
/// app's version and licences, and, collapsed, diagnostics.
class SettingsScreen extends ConsumerWidget {
  const SettingsScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final notifications = ref.watch(notificationsProvider);
    return Scaffold(
      appBar: AppBar(title: const Text('Settings')),
      body: ListView(
        padding: const EdgeInsets.symmetric(vertical: Space.s),
        children: [
          const SectionHeading('This device'),
          const _DeviceName(),
          const _DeviceId(),
          ListTile(
            key: const Key('networks and profiles'),
            title: const Text('Networks & profiles'),
            subtitle: const Text(
              'Switch home node, add a network, or disconnect',
            ),
            trailing: const Icon(Icons.chevron_right),
            onTap: () => Navigator.of(context).push(
              MaterialPageRoute<void>(builder: (_) => const ProfilesScreen()),
            ),
          ),
          ListTile(
            key: const Key('backup and transfer'),
            title: const Text('Back up & transfer'),
            subtitle: const Text(
              'Save an encrypted backup or move to a new device',
            ),
            trailing: const Icon(Icons.chevron_right),
            onTap: () => Navigator.of(context).push(
              MaterialPageRoute<void>(
                builder: (_) => const BackupTransferScreen(),
              ),
            ),
          ),
          // Only where Tycus posts notifications (Android and iOS).
          if (notifications != null) ...[
            const SectionHeading('Notifications'),
            _NotificationsRow(notifications),
            const _NotificationPreviewRow(),
          ],
          const SectionHeading('Media'),
          const _AutoDownloadRow(),
          const _MediaCacheRow(),
          const SectionHeading('About'),
          const ListTile(
            key: Key('version'),
            title: Text('Version'),
            trailing: Text(appVersion),
          ),
          ListTile(
            key: const Key('known limitations'),
            title: const Text('Known limitations'),
            subtitle: const Text(
              'Background delivery, offline storage, and backups',
            ),
            trailing: const Icon(Icons.chevron_right),
            onTap: () => _showKnownLimitations(context),
          ),
          ListTile(
            key: const Key('licences'),
            title: const Text('Open-source licences'),
            trailing: const Icon(Icons.chevron_right),
            onTap: () {
              registerTycusLicenses();
              showLicensePage(
                context: context,
                applicationName: 'Tycus',
                applicationVersion: appVersion,
                applicationLegalese: tycusLegalese,
              );
            },
          ),
          const Padding(
            padding: EdgeInsets.symmetric(horizontal: Space.l),
            child: _Diagnostics(),
          ),
        ],
      ),
    );
  }
}

void _showKnownLimitations(BuildContext context) {
  showDialog<void>(
    context: context,
    builder: (dialogContext) => AlertDialog(
      title: const Text('Known limitations'),
      content: const SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              '• Background delivery on iOS: generic “New message” push alerts '
              'wake Tycus via the push relay when connected to a home server, '
              'and iOS also checks periodically while suspended (or stays awake '
              'for an active BLE RNode radio). Open the app to decrypt and sync '
              'immediately.',
            ),
            SizedBox(height: Space.s),
            Text(
              '• Offline storage: conversations backed by a home-node mailbox '
              'keep messages for up to 30 days (1 MiB) and catch up when you '
              'reopen Tycus. Mailbox-less groups rely on a 1 MiB replay cache '
              'and lose older messages while offline.',
            ),
            SizedBox(height: Space.s),
            Text(
              '• Media attachments: photos, videos, voice notes, and Share to '
              'Tycus require a conversation with a home-node mailbox.',
            ),
            SizedBox(height: Space.s),
            Text(
              '• LoRa radio: optional and requires an external RNode. No '
              'special hardware is needed for IP/QUIC messaging.',
            ),
            SizedBox(height: Space.s),
            Text(
              '• Backups: uninstalling Tycus deletes your local encrypted '
              'vault. Export a .tycus backup in Back up & transfer before '
              'uninstalling or switching devices.',
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop(),
          child: const Text('Close'),
        ),
      ],
    ),
  );
}

/// This device's display name: tap to change it and announce the new name to
/// every active conversation (spec/mls.md §4).
class _DeviceName extends ConsumerWidget {
  const _DeviceName();

  Future<void> _rename(
    BuildContext context,
    WidgetRef ref,
    String current,
  ) async {
    final next = await showDialog<String>(
      context: context,
      builder: (_) => _RenameDialog(initial: current),
    );
    if (next == null || next == current || !context.mounted) return;
    final messenger = ScaffoldMessenger.of(context);
    try {
      await ref.read(facadeProvider).setName(next);
    } catch (e) {
      messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
    }
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final name = ref.watch(meProvider).value?.name;
    return ListTile(
      key: const Key('device name'),
      title: const Text('Device name'),
      trailing: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(name ?? '…'),
          const SizedBox(width: Space.xs),
          const Icon(Icons.chevron_right),
        ],
      ),
      onTap: name == null ? null : () => _rename(context, ref, name),
    );
  }
}

class _RenameDialog extends StatefulWidget {
  const _RenameDialog({required this.initial});

  final String initial;

  @override
  State<_RenameDialog> createState() => _RenameDialogState();
}

class _RenameDialogState extends State<_RenameDialog> {
  late final _c = TextEditingController(text: widget.initial);

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final problem = displayNameProblem(_c.text);
    final trimmed = _c.text.trim();
    final valid = trimmed.isNotEmpty && problem == null;
    return AlertDialog(
      title: const Text('Device name'),
      content: TextField(
        key: const Key('rename field'),
        controller: _c,
        autofocus: true,
        decoration: InputDecoration(
          labelText: 'Name',
          helperText: 'Shown to others in conversations',
          errorText: problem,
        ),
        onChanged: (_) => setState(() {}),
        onSubmitted: (_) {
          if (valid) Navigator.pop(context, trimmed);
        },
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('save name'),
          onPressed: valid ? () => Navigator.pop(context, trimmed) : null,
          child: const Text('Save'),
        ),
      ],
    );
  }
}

/// This device's ID, short, to copy in full.
class _DeviceId extends ConsumerWidget {
  const _DeviceId();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final id = ref.watch(meProvider).value?.id;
    return ListTile(
      key: const Key('this device'),
      title: const Text('Device ID'),
      subtitle: Text(id == null ? '…' : shortId(id), style: monoStyle(context)),
      trailing: id == null
          ? null
          : IconButton(
              tooltip: 'Copy Device ID',
              icon: const Icon(Icons.copy),
              onPressed: () => copyText(context, id, 'Device ID'),
            ),
    );
  }
}

/// Whether the system lets Tycus post notifications: "On", or "Off" with
/// Allow. Read again when the app resumes, as the user changes it in the
/// system's settings.
class _NotificationsRow extends StatefulWidget {
  const _NotificationsRow(this.n);

  final Notifications n;

  @override
  State<_NotificationsRow> createState() => _NotificationsRowState();
}

class _NotificationsRowState extends State<_NotificationsRow> {
  late final AppLifecycleListener _resumed;
  bool? _allowed;

  @override
  void initState() {
    super.initState();
    _resumed = AppLifecycleListener(onResume: _read);
    _read();
  }

  @override
  void dispose() {
    _resumed.dispose();
    super.dispose();
  }

  Future<void> _read() async {
    bool? allowed;
    try {
      allowed = await widget.n.allowed();
    } catch (_) {
      // Unknown: shown as such, and read again on the next resume.
    }
    if (mounted) setState(() => _allowed = allowed);
  }

  Future<void> _allow() async {
    try {
      await allowNotifications(widget.n);
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(
              "Couldn't ask to allow notifications: ${errorText(e)}",
            ),
          ),
        );
      }
    }
    await _read();
  }

  @override
  Widget build(BuildContext context) => ListTile(
    key: const Key('notifications'),
    title: const Text('Notifications'),
    trailing: switch (_allowed) {
      null => const Text('…'),
      true => const Text('On'),
      false => Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          const Text('Off'),
          const SizedBox(width: Space.s),
          TextButton(
            key: const Key('allow notifications'),
            onPressed: _allow,
            child: const Text('Allow'),
          ),
        ],
      ),
    },
  );
}

/// Collapsed: interface details, the log, and the messages that couldn't be
/// read. Each is built, and so read, only while open.
class _AutoDownloadRow extends ConsumerWidget {
  const _AutoDownloadRow();

  Future<void> _pick(
    BuildContext context,
    WidgetRef ref,
    AutoDownloadPolicy current,
  ) async {
    final chosen = await showDialog<AutoDownloadPolicy>(
      context: context,
      builder: (context) => SimpleDialog(
        title: const Text('Auto-download photos & voice'),
        children: [
          for (final p in AutoDownloadPolicy.values)
            SimpleDialogOption(
              key: Key('policy ${p.name}'),
              onPressed: () => Navigator.of(context).pop(p),
              child: Row(
                children: [
                  Icon(
                    p == current
                        ? Icons.radio_button_checked
                        : Icons.radio_button_unchecked,
                    color: p == current
                        ? Theme.of(context).colorScheme.primary
                        : null,
                  ),
                  const SizedBox(width: Space.m),
                  Expanded(child: Text(autoDownloadLabel(p))),
                ],
              ),
            ),
        ],
      ),
    );
    if (chosen == null || chosen == current || !context.mounted) return;
    final messenger = ScaffoldMessenger.of(context);
    try {
      await ref.read(facadeProvider).setMediaAutoDownload(chosen);
    } catch (e) {
      messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
    }
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final policy = ref.watch(mediaAutoDownloadProvider).value;
    return ListTile(
      key: const Key('auto download'),
      title: const Text('Auto-download photos & voice'),
      subtitle: Text(policy == null ? '…' : autoDownloadLabel(policy)),
      trailing: const Icon(Icons.chevron_right),
      onTap: policy == null ? null : () => _pick(context, ref, policy),
    );
  }
}

class _MediaCacheRow extends ConsumerWidget {
  const _MediaCacheRow();

  Future<void> _clear(BuildContext context, WidgetRef ref) async {
    final sure = await confirmDestructive(
      context,
      title: 'Clear media cache?',
      body:
          'This removes downloaded media from this device. Media still held '
          'by your home server can be downloaded again.',
      action: 'Clear',
    );
    if (!sure || !context.mounted) return;
    final messenger = ScaffoldMessenger.of(context);
    try {
      await ref.read(facadeProvider).mediaCacheClear();
    } catch (e) {
      messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
    } finally {
      clearDecryptedPhotoCache();
      PaintingBinding.instance.imageCache.clear();
    }
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final stats = ref.watch(mediaCacheStatsProvider).value;
    final bytes = stats?.bytes.toInt() ?? 0;
    final files = stats?.files ?? 0;
    final maxBytes = stats?.maxBytes.toInt() ?? 512 * 1024 * 1024;
    final subtitle = stats == null
        ? '…'
        : files == 0
        ? 'Empty (limit ${formatBytes(maxBytes)})'
        : '${formatBytes(bytes)} · ${countText(files, 'file')} '
              '(limit ${formatBytes(maxBytes)})';
    return ListTile(
      key: const Key('media cache'),
      title: const Text('Media cache'),
      subtitle: Text(subtitle),
      trailing: TextButton(
        key: const Key('clear media cache'),
        onPressed: files > 0 || bytes > 0 ? () => _clear(context, ref) : null,
        child: const Text('Clear'),
      ),
    );
  }
}

/// Collapsed: interface details, the log, and the messages that couldn't be
/// read. Each is built, and so read, only while open.
class _Diagnostics extends StatelessWidget {
  const _Diagnostics();

  @override
  Widget build(BuildContext context) {
    final head = Theme.of(context).textTheme.titleMedium;
    final mono = monoStyle(context);
    return ExpansionTile(
      key: const Key('diagnostics'),
      tilePadding: EdgeInsets.zero,
      childrenPadding: EdgeInsets.zero,
      expandedCrossAxisAlignment: CrossAxisAlignment.start,
      title: Text('Diagnostics', style: head),
      children: [
        const _InterfaceDetails(),
        ExpansionTile(
          key: const Key('log'),
          tilePadding: EdgeInsets.zero,
          childrenPadding: EdgeInsets.zero,
          expandedCrossAxisAlignment: CrossAxisAlignment.start,
          title: const Text('Log'),
          children: [
            Consumer(
              builder: (context, ref, _) => ref
                  .watch(logProvider)
                  .when(
                    skipLoadingOnReload: true,
                    loading: () => const LinearProgressIndicator(),
                    error: (e, _) => ErrorState(
                      e,
                      onRetry: () => ref.invalidate(logProvider),
                    ),
                    data: (lines) => lines.isEmpty
                        ? const Text(
                            'No log file (on desktop the log is stderr).',
                          )
                        : SelectableText(lines.join('\n'), style: mono),
                  ),
            ),
          ],
        ),
        Consumer(
          builder: (context, ref, _) {
            final dropped =
                ref.watch(statusProvider).value?.dropped ?? const <String>[];
            if (dropped.isEmpty) return const SizedBox.shrink();
            return ExpansionTile(
              key: const Key('dropped'),
              tilePadding: EdgeInsets.zero,
              expandedCrossAxisAlignment: CrossAxisAlignment.start,
              title: Text(
                "${countText(dropped.length, 'message')} couldn't be read",
              ),
              children: [for (final d in dropped) Text('  $d', style: mono)],
            );
          },
        ),
      ],
    );
  }
}

/// Technical details of each interface: an Internet interface's route
/// cost, and a running radio's boot count (its restarts, spec/link.md).
class _InterfaceDetails extends ConsumerWidget {
  const _InterfaceDetails();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final control = ref.watch(radioControlProvider);
    final status = ref.watch(statusProvider).value;
    return ListenableBuilder(
      listenable: control,
      builder: (context, _) {
        final lines = [
          for (final i in control.interfaces ?? const <InterfaceConfig>[])
            if (i.quic case final q?)
              '${i.name}: cost ${q.cost}'
            else if (interfaceStatus(status, i.name)?.radio?.boot case final b?)
              '${i.name}: boot $b',
        ];
        if (lines.isEmpty) return const SizedBox.shrink();
        return Padding(
          padding: const EdgeInsets.symmetric(vertical: Space.s),
          child: Text(lines.join('\n'), style: monoStyle(context)),
        );
      },
    );
  }
}

/// Optional notification preview redaction (`<data_dir>/notify_redact`,
/// spec/vault.md §7).
class _NotificationPreviewRow extends ConsumerStatefulWidget {
  const _NotificationPreviewRow();

  @override
  ConsumerState<_NotificationPreviewRow> createState() =>
      _NotificationPreviewRowState();
}

class _NotificationPreviewRowState
    extends ConsumerState<_NotificationPreviewRow> {
  bool _busy = false;
  late bool _redact;

  @override
  void initState() {
    super.initState();
    final dir = ref.read(sessionActionsProvider).activeDataDir;
    _redact = loadNotificationRedaction(dir, appLockEnabled: false);
  }

  Future<void> _toggle(bool value) async {
    final dir = ref.read(sessionActionsProvider).activeDataDir;
    if (dir == null || _busy) return;
    final messenger = ScaffoldMessenger.of(context);
    setState(() => _busy = true);
    try {
      await saveNotificationRedaction(dir, value);
      if (!mounted) return;
      setState(() => _redact = value);
    } catch (e) {
      if (!mounted) return;
      messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final dir = ref.read(sessionActionsProvider).activeDataDir;
    return SwitchListTile(
      key: const Key('hide notification previews'),
      title: const Text('Hide message previews'),
      subtitle: const Text(
        'Show a generic “New message” notification without sender or text',
      ),
      value: _redact,
      onChanged: (_busy || dir == null) ? null : _toggle,
    );
  }
}
