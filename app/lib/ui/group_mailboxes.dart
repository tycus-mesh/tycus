import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../facade.dart';
import '../providers.dart';
import 'common.dart';
import 'theme.dart';

/// Maximum mailboxes a group may list (spec/mailbox.md §1, spec/mls.md §4).
const int maxGroupMailboxes = 8;

final _hex32 = RegExp(r'^[0-9a-fA-F]{32}$');

/// Friendly label for a mailbox node ID, preferring its known peer name and
/// noting when it matches the device's current home server (`issuer`).
String mailboxLabel(String mb, {required List<Peer> peers, String? issuer}) {
  final name = peerName(mb, peers);
  final isIssuer = issuer != null && issuer == mb;
  if (name != null) {
    return isIssuer ? '$name (home server)' : name;
  }
  if (isIssuer) return 'Home server';
  return shortId(mb);
}

/// Whether [mb] has a human-readable label distinct from `shortId(mb)`.
bool _hasNamedLabel(String mb, {required List<Peer> peers, String? issuer}) =>
    peerName(mb, peers) != null || (issuer != null && issuer == mb);

/// Whether [mb] is currently known to be unreachable based on direct peer links
/// and node status (e.g. device is offline, issuer has no route, or direct peer
/// link is down). Remote multi-hop mailboxes not listed in [peers] while links
/// are up return `false` so they show as pending confirmation rather than
/// falsely unreachable.
bool isMailboxUnreachable(
  String mb, {
  required List<Peer> peers,
  Status? status,
}) {
  if (status != null && status.linksUp.isEmpty) {
    return true;
  }
  if (peers.any((p) => p.id == mb && p.up)) {
    return false;
  }
  if (status != null && status.issuer == mb) {
    return status.issuerRoute == null;
  }
  return peers.any((p) => p.id == mb);
}

/// Formats removed full-refused mailbox labels for inline notices.
String fullRefusedNames(
  List<String> mailboxes, {
  required List<Peer> peers,
  String? issuer,
}) => mailboxes
    .map((mb) => mailboxLabel(mb, peers: peers, issuer: issuer))
    .join(', ');

/// Concise one-line summary for the Mailboxes row in `MembersScreen`.
String mailboxSummary(
  List<String> mailboxes, {
  required List<Peer> peers,
  String? issuer,
  List<String> unconfirmed = const [],
  List<String> fullRefused = const [],
}) {
  final String base;
  if (mailboxes.isEmpty) {
    base = 'None (off-grid only)';
  } else {
    final primary = mailboxLabel(mailboxes.first, peers: peers, issuer: issuer);
    base = mailboxes.length == 1
        ? '1 mailbox · $primary'
        : '${mailboxes.length} mailboxes · $primary +${mailboxes.length - 1} more';
  }
  if (fullRefused.isNotEmpty) {
    return '$base · full server removed';
  }
  if (unconfirmed.isNotEmpty) {
    return '$base · pending confirmation';
  }
  return base;
}

/// Validates a candidate mailbox node ID before submitting to `setGroupMailboxes`.
/// Returns `null` when valid, or an explanatory validation error message.
String? validateMailboxCandidate(
  String raw, {
  required String meId,
  required List<String> members,
  required List<String> currentMailboxes,
}) {
  final clean = raw.trim().toLowerCase();
  if (clean.isEmpty) return 'Enter a 32-character hex node ID';
  if (!_hex32.hasMatch(clean)) {
    return 'Node ID must be 32 hexadecimal characters';
  }
  if (clean == meId.toLowerCase()) {
    return 'This device cannot be a group mailbox';
  }
  if (members.any((m) => m.toLowerCase() == clean)) {
    return 'Group members cannot be listed as mailboxes';
  }
  if (currentMailboxes.any((m) => m.toLowerCase() == clean)) {
    return 'Mailbox is already listed';
  }
  return null;
}

/// Full-screen view for inspecting (members) or managing (admin) a
/// conversation's ordered mailbox list (spec/mls.md §4–§5, spec/mailbox.md §3).
class GroupMailboxesScreen extends ConsumerWidget {
  const GroupMailboxesScreen({super.key, required this.id});

  final String id;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final convsAsync = ref.watch(conversationsProvider);
    final meAsync = ref.watch(meProvider);
    if (convsAsync.hasError || meAsync.hasError) {
      final err = convsAsync.error ?? meAsync.error!;
      return Scaffold(
        appBar: AppBar(title: const Text('Mailboxes')),
        body: ErrorState(
          err,
          onRetry: () {
            ref.invalidate(conversationsProvider);
            ref.invalidate(meProvider);
          },
        ),
      );
    }

    final conv = convsAsync.value?.where((c) => c.id == id).firstOrNull;
    final peers = ref.watch(peersProvider).value ?? const <Peer>[];
    final me = meAsync.value;
    final status = ref.watch(statusProvider).value;
    final issuer = status?.issuer;
    final f = ref.read(facadeProvider);

    if (conv == null || me == null) {
      return Scaffold(
        appBar: AppBar(title: const Text('Mailboxes')),
        body: const LoadingState(),
      );
    }

    final theme = Theme.of(context);
    final canEdit = conv.isAdmin && !conv.closed;

    Conversation? latestConv() => ref
        .read(conversationsProvider)
        .value
        ?.where((c) => c.id == id)
        .firstOrNull;

    Future<void> moveMailbox(String mb, int delta) async {
      final latest = latestConv();
      if (latest == null || latest.closed || !latest.isAdmin) return;
      final from = latest.mailboxes.indexOf(mb);
      if (from < 0) return;
      final to = from + delta;
      if (to < 0 || to >= latest.mailboxes.length) return;
      final next = List<String>.of(latest.mailboxes);
      final moved = next.removeAt(from);
      next.insert(to, moved);
      await busy(
        context,
        'Updating mailboxes',
        () => f.setGroupMailboxes(id, next),
      );
    }

    Future<void> confirmAndRemove(String mb) async {
      final current = latestConv();
      if (current == null || current.closed || !current.isAdmin) return;
      if (!current.mailboxes.contains(mb)) return;
      final label = mailboxLabel(mb, peers: peers, issuer: issuer);
      final isLast = current.mailboxes.length == 1;
      final body = isLast
          ? 'This revokes $label and deletes its stored message log and media '
                'blobs for this conversation.\n\n'
                'Without any mailboxes, messages only reach members who are '
                'online and media attachments cannot be sent.'
          : 'This revokes $label and deletes its stored message log and media '
                'blobs for this conversation.\n\n'
                'Members who have not yet downloaded media stored there will '
                'not be able to fetch it after removal.';
      final sure = await confirmDestructive(
        context,
        title: 'Remove $label?',
        body: body,
        action: 'Remove',
      );
      if (!sure || !context.mounted) return;
      final latest = latestConv();
      if (latest == null || latest.closed || !latest.isAdmin) return;
      if (!latest.mailboxes.contains(mb)) return;
      final next = [
        for (final m in latest.mailboxes)
          if (m != mb) m,
      ];
      await busy(
        context,
        'Removing mailbox',
        () => f.setGroupMailboxes(id, next),
      );
    }

    Future<void> showAddDialog() async {
      final chosen = await showDialog<String>(
        context: context,
        builder: (_) => _AddMailboxDialog(
          meId: me.id,
          members: conv.members,
          currentMailboxes: conv.mailboxes,
          peers: peers,
          issuer: issuer,
        ),
      );
      if (chosen == null || !context.mounted) return;
      final latest = latestConv();
      if (latest == null || latest.closed || !latest.isAdmin) return;
      if (latest.mailboxes.contains(chosen) ||
          latest.mailboxes.length >= maxGroupMailboxes) {
        return;
      }
      final next = [...latest.mailboxes, chosen];
      await busy(
        context,
        'Adding mailbox',
        () => f.setGroupMailboxes(id, next),
      );
    }

    final showSync =
        canEdit && (conv.mailboxes.isNotEmpty || conv.members.length > 1);
    final showReorder = canEdit && conv.mailboxes.length > 1;
    final compactActionConstraints = const BoxConstraints(
      minWidth: 36,
      minHeight: 36,
    );

    return Scaffold(
      appBar: AppBar(title: const Text('Mailboxes')),
      body: ListView(
        children: [
          if (canEdit && conv.fullRefusedMailboxes.isNotEmpty)
            Padding(
              padding: const EdgeInsets.fromLTRB(
                Space.l,
                Space.m,
                Space.l,
                Space.xs,
              ),
              child: Container(
                key: const Key('mailbox full notice'),
                padding: const EdgeInsets.all(Space.m),
                decoration: BoxDecoration(
                  color: theme.colorScheme.errorContainer,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Icon(
                          Icons.warning_amber_rounded,
                          size: 20,
                          color: theme.colorScheme.onErrorContainer,
                        ),
                        const SizedBox(width: Space.s),
                        Expanded(
                          child: Text(
                            conv.fullRefusedMailboxes.length == 1
                                ? '${fullRefusedNames(conv.fullRefusedMailboxes, peers: peers, issuer: issuer)} was full and removed from this chat'
                                : '${fullRefusedNames(conv.fullRefusedMailboxes, peers: peers, issuer: issuer)} were full and removed from this chat',
                            style: theme.textTheme.bodyMedium?.copyWith(
                              color: theme.colorScheme.onErrorContainer,
                            ),
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: Space.xs),
                    Align(
                      alignment: Alignment.centerRight,
                      child: TextButton(
                        key: const Key('dismiss mailbox full notice'),
                        style: TextButton.styleFrom(
                          foregroundColor: theme.colorScheme.onErrorContainer,
                        ),
                        onPressed: () => busy(
                          context,
                          'Dismissing',
                          () => f.dismissMailboxFullNotices(id),
                        ),
                        child: const Text('Dismiss'),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          if (conv.mailboxes.isEmpty)
            Padding(
              padding: const EdgeInsets.all(Space.l),
              child: Container(
                key: const Key('no mailboxes state'),
                padding: const EdgeInsets.all(Space.l),
                decoration: BoxDecoration(
                  color: theme.colorScheme.surfaceContainerHighest,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Column(
                  children: [
                    Icon(
                      Icons.cloud_off_outlined,
                      size: 32,
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                    const SizedBox(height: Space.s),
                    Text(
                      'No mailboxes (off-grid only)',
                      style: theme.textTheme.titleMedium,
                    ),
                    const SizedBox(height: Space.xs),
                    Text(
                      canEdit
                          ? 'Messages are delivered only to members who are '
                                'online. Add at least one mailbox for offline '
                                'catch-up and media attachments.'
                          : conv.closed
                          ? 'Messages were delivered only to members who were '
                                'online.'
                          : 'Messages are delivered only to members who are '
                                'online. Only the group admin can add a mailbox '
                                'for offline catch-up and media attachments.',
                      textAlign: TextAlign.center,
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: theme.colorScheme.onSurfaceVariant,
                      ),
                    ),
                  ],
                ),
              ),
            )
          else ...[
            Padding(
              padding: const EdgeInsets.fromLTRB(
                Space.l,
                Space.m,
                Space.l,
                Space.xs,
              ),
              child: Text(
                canEdit ? 'Priority order (top server is pulled first)' : 'Servers storing encrypted messages for this conversation',
                style: theme.textTheme.labelMedium?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                ),
              ),
            ),
            for (var i = 0; i < conv.mailboxes.length; i++)
              Builder(
                builder: (context) {
                  final mb = conv.mailboxes[i];
                  final label = mailboxLabel(mb, peers: peers, issuer: issuer);
                  final hasName = _hasNamedLabel(
                    mb,
                    peers: peers,
                    issuer: issuer,
                  );
                  final isPrimary = i == 0;
                  final isUnconfirmed = conv.unconfirmedMailboxes.contains(mb);
                  final isUnreachable =
                      isUnconfirmed &&
                      isMailboxUnreachable(mb, peers: peers, status: status);
                  final subtitleWidgets = <Widget>[
                    if (isPrimary)
                      Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 6,
                          vertical: 1,
                        ),
                        decoration: BoxDecoration(
                          color: theme.colorScheme.primaryContainer,
                          borderRadius: BorderRadius.circular(6),
                        ),
                        child: Text(
                          'Primary',
                          style: theme.textTheme.labelSmall?.copyWith(
                            color: theme.colorScheme.onPrimaryContainer,
                          ),
                        ),
                      ),
                    if (canEdit)
                      Container(
                        key: ValueKey('mailbox status $mb'),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 6,
                          vertical: 1,
                        ),
                        decoration: BoxDecoration(
                          color: !isUnconfirmed
                              ? theme.colorScheme.tertiaryContainer
                              : isUnreachable
                              ? theme.colorScheme.errorContainer
                              : theme.colorScheme.secondaryContainer,
                          borderRadius: BorderRadius.circular(6),
                        ),
                        child: Text(
                          !isUnconfirmed
                              ? 'Confirmed'
                              : isUnreachable
                              ? 'Unreachable'
                              : 'Pending confirmation',
                          style: theme.textTheme.labelSmall?.copyWith(
                            color: !isUnconfirmed
                                ? theme.colorScheme.onTertiaryContainer
                                : isUnreachable
                                ? theme.colorScheme.onErrorContainer
                                : theme.colorScheme.onSecondaryContainer,
                          ),
                        ),
                      ),
                    if (canEdit && isUnconfirmed && !isUnreachable)
                      Text(
                        'Retrying automatically',
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: theme.colorScheme.onSurfaceVariant,
                        ),
                      ),
                    if (hasName)
                      Text(
                        shortId(mb),
                        style: monoStyle(context),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      )
                    else if (!isPrimary && !canEdit)
                      Text(
                        'Tap to copy node ID',
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: theme.colorScheme.onSurfaceVariant,
                        ),
                      ),
                  ];
                  return ListTile(
                    key: ValueKey('mailbox $mb'),
                    leading: CircleAvatar(
                      radius: 16,
                      backgroundColor: isPrimary
                          ? theme.colorScheme.primaryContainer
                          : theme.colorScheme.surfaceContainerHighest,
                      foregroundColor: isPrimary
                          ? theme.colorScheme.onPrimaryContainer
                          : theme.colorScheme.onSurfaceVariant,
                      child: Text(
                        '${i + 1}',
                        style: theme.textTheme.labelMedium,
                      ),
                    ),
                    title: Text(
                      label,
                      style: hasName ? null : monoStyle(context),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                    ),
                    subtitle: Wrap(
                      spacing: Space.xs,
                      runSpacing: 2,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: subtitleWidgets,
                    ),
                    onTap: () => copyText(context, mb, 'Mailbox node ID'),
                    trailing: canEdit
                        ? Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              if (showReorder) ...[
                                IconButton(
                                  key: ValueKey('mailbox up $mb'),
                                  tooltip: 'Move up',
                                  visualDensity: VisualDensity.compact,
                                  padding: EdgeInsets.zero,
                                  constraints: compactActionConstraints,
                                  icon: const Icon(
                                    Icons.arrow_upward,
                                    size: 20,
                                  ),
                                  onPressed: i > 0
                                      ? () => moveMailbox(mb, -1)
                                      : null,
                                ),
                                IconButton(
                                  key: ValueKey('mailbox down $mb'),
                                  tooltip: 'Move down',
                                  visualDensity: VisualDensity.compact,
                                  padding: EdgeInsets.zero,
                                  constraints: compactActionConstraints,
                                  icon: const Icon(
                                    Icons.arrow_downward,
                                    size: 20,
                                  ),
                                  onPressed: i + 1 < conv.mailboxes.length
                                      ? () => moveMailbox(mb, 1)
                                      : null,
                                ),
                              ],
                              IconButton(
                                key: ValueKey('mailbox remove $mb'),
                                tooltip: 'Remove mailbox',
                                visualDensity: VisualDensity.compact,
                                padding: EdgeInsets.zero,
                                constraints: compactActionConstraints,
                                icon: const Icon(
                                  Icons.delete_outline,
                                  size: 20,
                                ),
                                onPressed: () => confirmAndRemove(mb),
                              ),
                            ],
                          )
                        : IconButton(
                            tooltip: 'Copy node ID',
                            icon: const Icon(Icons.copy, size: 20),
                            onPressed: () =>
                                copyText(context, mb, 'Mailbox node ID'),
                          ),
                  );
                },
              ),
          ],
          if (canEdit) ...[
            const Divider(),
            ListTile(
              key: const Key('add mailbox'),
              leading: const Icon(Icons.add),
              title: const Text('Add mailbox'),
              subtitle: Text(
                conv.mailboxes.length >= maxGroupMailboxes
                    ? 'Maximum of $maxGroupMailboxes mailboxes reached'
                    : 'Add a home server or relay by node ID',
              ),
              enabled: conv.mailboxes.length < maxGroupMailboxes,
              onTap: conv.mailboxes.length < maxGroupMailboxes
                  ? showAddDialog
                  : null,
            ),
            if (showSync)
              ListTile(
                key: const Key('sync mailboxes'),
                leading: const Icon(Icons.sync),
                title: Text(
                  conv.mailboxes.isEmpty
                      ? 'Sync off-grid list'
                      : 'Retry join & sync',
                ),
                subtitle: Text(
                  conv.mailboxes.isEmpty
                      ? 'Re-broadcast the empty mailbox list to members.'
                      : 'Re-send join requests to mailboxes and '
                            're-broadcast this list to members.',
                ),
                onTap: () async {
                  final ok = await busy(
                    context,
                    'Syncing mailboxes',
                    () => f.refreshGroupMailboxes(id),
                  );
                  if (ok && context.mounted) {
                    ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(
                        content: Text(
                          conv.mailboxes.isEmpty
                              ? 'Mailbox sync sent'
                              : 'Retry queued — waiting for mailbox confirmation',
                        ),
                      ),
                    );
                  }
                },
              ),
            const Divider(),
            Padding(
              padding: const EdgeInsets.fromLTRB(
                Space.l,
                Space.s,
                Space.l,
                Space.l,
              ),
              child: Container(
                padding: const EdgeInsets.all(Space.m),
                decoration: BoxDecoration(
                  color: theme.colorScheme.surfaceContainerHighest,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Icon(
                      Icons.info_outline,
                      size: 18,
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                    const SizedBox(width: Space.s),
                    Expanded(
                      child: Text(
                        'Switching servers: add the new mailbox first so the '
                        'old server logs the update for offline members and '
                        'keeps serving media, then remove the old server once '
                        'members have updated.',
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: theme.colorScheme.onSurfaceVariant,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}

class _AddMailboxDialog extends StatefulWidget {
  const _AddMailboxDialog({
    required this.meId,
    required this.members,
    required this.currentMailboxes,
    required this.peers,
    required this.issuer,
  });

  final String meId;
  final List<String> members;
  final List<String> currentMailboxes;
  final List<Peer> peers;
  final String? issuer;

  @override
  State<_AddMailboxDialog> createState() => _AddMailboxDialogState();
}

class _AddMailboxDialogState extends State<_AddMailboxDialog> {
  final _ctrl = TextEditingController();
  String? _error;

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  List<({String id, String label})> _suggestions() {
    final out = <({String id, String label})>[];
    final seen = <String>{};
    void consider(String id) {
      final norm = id.trim().toLowerCase();
      if (!seen.add(norm)) return;
      if (validateMailboxCandidate(
            norm,
            meId: widget.meId,
            members: widget.members,
            currentMailboxes: widget.currentMailboxes,
          ) !=
          null) {
        return;
      }
      out.add((
        id: norm,
        label: mailboxLabel(norm, peers: widget.peers, issuer: widget.issuer),
      ));
    }

    if (widget.issuer != null) {
      consider(widget.issuer!);
    }
    for (final p in widget.peers) {
      consider(p.id);
    }
    return out;
  }

  void _submit() {
    final err = validateMailboxCandidate(
      _ctrl.text,
      meId: widget.meId,
      members: widget.members,
      currentMailboxes: widget.currentMailboxes,
    );
    if (err != null) {
      setState(() => _error = err);
      return;
    }
    Navigator.of(context).pop(_ctrl.text.trim().toLowerCase());
  }

  @override
  Widget build(BuildContext context) {
    final suggestions = _suggestions();
    final theme = Theme.of(context);
    return AlertDialog(
      title: const Text('Add mailbox'),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (suggestions.isNotEmpty) ...[
              Text(
                'Suggested nodes',
                style: theme.textTheme.labelMedium?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                ),
              ),
              const SizedBox(height: Space.xs),
              Wrap(
                spacing: Space.xs,
                runSpacing: Space.xs,
                children: [
                  for (final s in suggestions)
                    ActionChip(
                      key: ValueKey('suggest mailbox ${s.id}'),
                      avatar: const Icon(Icons.dns_outlined, size: 16),
                      label: Text(
                        s.label,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                      onPressed: () {
                        _ctrl.text = s.id;
                        setState(() => _error = null);
                      },
                    ),
                ],
              ),
              const SizedBox(height: Space.m),
            ],
            TextField(
              key: const Key('mailbox id field'),
              controller: _ctrl,
              decoration: InputDecoration(
                labelText: 'Mailbox node ID (32 hex)',
                hintText: '0123456789abcdef…',
                errorText: _error,
                suffixIcon: IconButton(
                  tooltip: 'Paste',
                  icon: const Icon(Icons.content_paste),
                  onPressed: () async {
                    final data = await Clipboard.getData(Clipboard.kTextPlain);
                    if (data?.text != null && mounted) {
                      _ctrl.text = data!.text!.trim();
                      if (_error != null) setState(() => _error = null);
                    }
                  },
                ),
              ),
              style: monoStyle(context),
              autocorrect: false,
              enableSuggestions: false,
              onChanged: (_) {
                if (_error != null) setState(() => _error = null);
              },
              onSubmitted: (_) => _submit(),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('confirm add mailbox'),
          onPressed: _submit,
          child: const Text('Add'),
        ),
      ],
    );
  }
}
