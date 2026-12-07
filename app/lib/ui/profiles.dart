/// Multi-network / multi-identity profile switcher (Networks & profiles).
library;

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../facade.dart';
import '../providers.dart';
import 'backup.dart';
import 'common.dart';
import 'theme.dart';

/// Maximum characters allowed in a profile label (matches `profiles.rs`).
const int maxProfileLabelChars = 64;

/// Why [raw] isn't a valid profile label, or null. Empty labels are allowed.
String? profileLabelProblem(String raw) {
  final trimmed = raw.trim();
  if (trimmed.runes.any((r) => r < 0x20 || r == 0x7f)) {
    return 'Label cannot contain control characters';
  }
  if (trimmed.runes.length > maxProfileLabelChars) {
    return 'At most $maxProfileLabelChars characters';
  }
  return null;
}

/// User-visible title for [p]: its explicit label, else joined network name,
/// else device name, else `'Default'`.
String profileDisplayTitle(Profile p) {
  if (p.label.trim().isNotEmpty) return p.label.trim();
  if (p.networkName != null && p.networkName!.trim().isNotEmpty) {
    return p.networkName!.trim();
  }
  if (p.deviceName != null && p.deviceName!.trim().isNotEmpty) {
    return p.deviceName!.trim();
  }
  return 'Default';
}

/// Manages saved network/identity profiles: switch active home node, add a new
/// network, restore an encrypted `.tycus` backup into a new profile, rename
/// labels, or disconnect and remove a profile.
///
/// When [switchOnly] is true (e.g. launched from the startup error screen),
/// only switching to another profile is offered; creating, restoring, renaming,
/// and removing profiles are hidden.
class ProfilesScreen extends ConsumerStatefulWidget {
  const ProfilesScreen({super.key, this.switchOnly = false});

  final bool switchOnly;

  @override
  ConsumerState<ProfilesScreen> createState() => _ProfilesScreenState();
}

class _ProfilesScreenState extends ConsumerState<ProfilesScreen> {
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) ref.invalidate(profilesProvider);
    });
  }

  Future<void> _runBusy(Future<void> Function() action) async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      await action();
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _switchTo(Profile p) async {
    if (p.active || _busy) return;
    final fn = ref.read(sessionActionsProvider).onSwitchProfile;
    if (fn == null) return;
    await _runBusy(() async {
      final messenger = ScaffoldMessenger.of(context);
      try {
        await fn(p.id);
      } catch (e) {
        if (mounted) {
          messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
        }
      }
    });
  }

  Future<void> _addNetwork() async {
    if (_busy) return;
    final fn = ref.read(sessionActionsProvider).onAddProfile;
    if (fn == null) return;
    final currentDevice = ref.read(meProvider).value?.name ?? '';
    final res = await showDialog<({String label, String deviceName})>(
      context: context,
      builder: (_) => _AddProfileDialog(initialDeviceName: currentDevice),
    );
    if (res == null || !mounted) return;
    await _runBusy(() async {
      final messenger = ScaffoldMessenger.of(context);
      try {
        await fn(label: res.label, deviceName: res.deviceName);
      } catch (e) {
        if (mounted) {
          messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
        }
      }
    });
  }

  Future<void> _restoreAsNew() async {
    if (_busy) return;
    final fn = ref.read(sessionActionsProvider).onRestoreProfile;
    if (fn == null) return;
    final label = await showDialog<String>(
      context: context,
      builder: (_) => const _LabelDialog(
        title: 'Restore backup as new profile',
        action: 'Continue',
        helper: 'Optional label to identify this network (e.g. Home, Field)',
      ),
    );
    if (label == null || !mounted) return;
    await _runBusy(() async {
      final messenger = ScaffoldMessenger.of(context);
      final nav = Navigator.of(context);
      try {
        await fn(
          label: label,
          runRestore: (dataDir) => nav.push<RestoreResult>(
            MaterialPageRoute(
              builder: (_) => RestoreBackupScreen(dataDir: dataDir),
            ),
          ),
        );
      } catch (e) {
        if (mounted) {
          messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
        }
      }
    });
  }

  Future<void> _rename(Profile p) async {
    if (_busy) return;
    final next = await showDialog<String>(
      context: context,
      builder: (_) => _LabelDialog(
        title: 'Rename profile',
        action: 'Save',
        initial: p.label,
        helper: 'Shown in the network switcher on this device',
      ),
    );
    if (next == null || next == p.label || !mounted) return;
    await _runBusy(() async {
      final messenger = ScaffoldMessenger.of(context);
      try {
        final root = await ref.read(profileRootDirProvider.future);
        await ref.read(facadeProvider).renameProfile(root, p.id, next);
        ref.invalidate(profilesProvider);
      } catch (e) {
        if (mounted) {
          messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
        }
      }
    });
  }

  Future<void> _remove(Profile p, int totalCount) async {
    if (_busy) return;
    final fn = ref.read(sessionActionsProvider).onRemoveProfile;
    if (fn == null) return;
    final title = profileDisplayTitle(p);
    setState(() => _busy = true);
    final bool sure;
    try {
      sure = await confirmDestructive(
        context,
        title: p.active ? 'Disconnect & remove “$title”?' : 'Remove “$title”?',
        body: totalCount <= 1
            ? 'This stops the node and deletes its identity, network '
                  'enrollment, and local chat history from this device, '
                  'returning to the welcome screen. Create a backup first if '
                  'you want to keep this identity.'
            : 'This deletes this profile’s identity, network enrollment, and '
                  'local chat history from this device. Create a backup first '
                  'if you want to keep it.',
        action: p.active ? 'Disconnect & remove' : 'Remove',
      );
    } finally {
      if (mounted) setState(() => _busy = false);
    }
    if (!sure || !mounted) return;
    await _runBusy(() async {
      final messenger = ScaffoldMessenger.of(context);
      try {
        await fn(p.id);
      } catch (e) {
        if (mounted) {
          messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
        }
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final profiles = ref.watch(profilesProvider);
    return Scaffold(
      appBar: AppBar(title: const Text('Networks & profiles')),
      body: profiles.when(
        skipLoadingOnReload: true,
        loading: () => const LoadingState(),
        error: (e, _) =>
            ErrorState(e, onRetry: () => ref.invalidate(profilesProvider)),
        data: (list) => ListView(
          padding: const EdgeInsets.all(Space.l),
          children: [
            Text(
              'Each profile keeps its own device identity, home node, radio '
              'settings, and conversations. One profile runs at a time.',
              style: theme.textTheme.bodyMedium?.copyWith(
                color: scheme.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: Space.l),
            if (list.isEmpty)
              const Padding(
                padding: EdgeInsets.symmetric(vertical: Space.l),
                child: Text('No saved profiles yet.'),
              )
            else
              for (final p in list)
                _ProfileCard(
                  profile: p,
                  enabled: !_busy,
                  switchOnly: widget.switchOnly,
                  onTap: p.active || _busy ? null : () => _switchTo(p),
                  onSwitch: () => _switchTo(p),
                  onRename: () => _rename(p),
                  onRemove: () => _remove(p, list.length),
                ),
            if (!widget.switchOnly) ...[
              const SizedBox(height: Space.l),
              FilledButton.icon(
                key: const Key('add network profile'),
                onPressed: _busy ? null : _addNetwork,
                icon: const Icon(Icons.add),
                label: const Text('Add network'),
              ),
              const SizedBox(height: Space.s),
              OutlinedButton.icon(
                key: const Key('restore network profile'),
                onPressed: _busy ? null : _restoreAsNew,
                icon: const Icon(Icons.restore),
                label: const Text('Restore backup as new profile'),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _ProfileCard extends StatelessWidget {
  const _ProfileCard({
    required this.profile,
    required this.enabled,
    this.switchOnly = false,
    required this.onTap,
    required this.onSwitch,
    required this.onRename,
    required this.onRemove,
  });

  final Profile profile;
  final bool enabled;
  final bool switchOnly;
  final VoidCallback? onTap;
  final VoidCallback onSwitch;
  final VoidCallback onRename;
  final VoidCallback onRemove;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final title = profileDisplayTitle(profile);
    final netLabel =
        (profile.networkName != null && profile.networkName!.isNotEmpty)
        ? profile.networkName!
        : 'Not joined to a network';
    final dev = profile.deviceName;
    final subParts = <String>[
      if (netLabel != title) netLabel,
      if (dev != null && dev.isNotEmpty && dev != title) dev,
    ];
    return Card(
      key: Key('profile ${profile.id}'),
      margin: const EdgeInsets.only(bottom: Space.s),
      color: profile.active ? scheme.secondaryContainer : null,
      clipBehavior: Clip.antiAlias,
      child: ListTile(
        onTap: onTap,
        leading: Icon(
          profile.active ? Icons.check_circle : Icons.hub_outlined,
          color: profile.active ? scheme.primary : scheme.onSurfaceVariant,
        ),
        title: Row(
          children: [
            Expanded(
              child: Text(title, maxLines: 1, overflow: TextOverflow.ellipsis),
            ),
            if (profile.active) ...[
              const SizedBox(width: Space.s),
              Text(
                'Active',
                style: theme.textTheme.labelSmall?.copyWith(
                  color: scheme.primary,
                  fontWeight: FontWeight.w600,
                ),
              ),
            ],
          ],
        ),
        subtitle: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (subParts.isNotEmpty) Text(subParts.join(' · ')),
            if (profile.nodeId case final id?)
              Text(
                shortId(id),
                style: monoStyle(context)
                    .copyWith(fontSize: 12, color: scheme.onSurfaceVariant),
              ),
          ],
        ),
        trailing: switchOnly
            ? (profile.active ? null : const Icon(Icons.chevron_right))
            : PopupMenuButton<String>(
                key: Key('profile menu ${profile.id}'),
                enabled: enabled,
                onSelected: (v) {
                  switch (v) {
                    case 'switch':
                      onSwitch();
                    case 'rename':
                      onRename();
                    case 'remove':
                      onRemove();
                  }
                },
                itemBuilder: (_) => [
                  if (!profile.active)
                    const PopupMenuItem(
                      value: 'switch',
                      child: Text('Switch to this network'),
                    ),
                  const PopupMenuItem(
                    value: 'rename',
                    child: Text('Rename label'),
                  ),
                  PopupMenuItem(
                    value: 'remove',
                    child: Text(
                      profile.active ? 'Disconnect & remove' : 'Remove',
                      style: TextStyle(color: scheme.error),
                    ),
                  ),
                ],
              ),
      ),
    );
  }
}

class _AddProfileDialog extends StatefulWidget {
  const _AddProfileDialog({required this.initialDeviceName});

  final String initialDeviceName;

  @override
  State<_AddProfileDialog> createState() => _AddProfileDialogState();
}

class _AddProfileDialogState extends State<_AddProfileDialog> {
  final _label = TextEditingController();
  late final _device = TextEditingController(text: widget.initialDeviceName);

  @override
  void dispose() {
    _label.dispose();
    _device.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final labelProblem = profileLabelProblem(_label.text);
    final problem = displayNameProblem(_device.text);
    final dev = _device.text.trim();
    final valid = dev.isNotEmpty && problem == null && labelProblem == null;
    return AlertDialog(
      title: const Text('Add network'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          TextField(
            key: const Key('new profile label'),
            controller: _label,
            autofocus: true,
            maxLength: maxProfileLabelChars,
            decoration: InputDecoration(
              labelText: 'Profile label (optional)',
              helperText: 'e.g. Home, Work, Field',
              errorText: labelProblem,
            ),
            onChanged: (_) => setState(() {}),
          ),
          const SizedBox(height: Space.m),
          TextField(
            key: const Key('new profile device name'),
            controller: _device,
            decoration: InputDecoration(
              labelText: 'Name for this device',
              helperText: 'Shown to others in conversations',
              errorText: problem,
            ),
            onChanged: (_) => setState(() {}),
            onSubmitted: (_) {
              if (valid) {
                Navigator.pop(context, (
                  label: _label.text.trim(),
                  deviceName: _device.text.trim(),
                ));
              }
            },
          ),
        ],
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('confirm add profile'),
          onPressed: valid
              ? () => Navigator.pop(context, (
                  label: _label.text.trim(),
                  deviceName: _device.text.trim(),
                ))
              : null,
          child: const Text('Create'),
        ),
      ],
    );
  }
}

class _LabelDialog extends StatefulWidget {
  const _LabelDialog({
    required this.title,
    required this.action,
    required this.helper,
    this.initial = '',
  });

  final String title;
  final String action;
  final String helper;
  final String initial;

  @override
  State<_LabelDialog> createState() => _LabelDialogState();
}

class _LabelDialogState extends State<_LabelDialog> {
  late final _c = TextEditingController(text: widget.initial);

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final problem = profileLabelProblem(_c.text);
    return AlertDialog(
      title: Text(widget.title),
      content: TextField(
        key: const Key('profile label field'),
        controller: _c,
        autofocus: true,
        maxLength: maxProfileLabelChars,
        decoration: InputDecoration(
          labelText: 'Profile label',
          helperText: widget.helper,
          errorText: problem,
        ),
        onChanged: (_) => setState(() {}),
        onSubmitted: (_) {
          if (problem == null) Navigator.pop(context, _c.text.trim());
        },
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('confirm profile label'),
          onPressed: problem == null
              ? () => Navigator.pop(context, _c.text.trim())
              : null,
          child: Text(widget.action),
        ),
      ],
    );
  }
}
