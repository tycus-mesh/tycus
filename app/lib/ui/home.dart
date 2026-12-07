import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../facade.dart';
import '../notify.dart';
import '../providers.dart';
import 'avatars.dart';
import 'common.dart';
import 'conversation.dart';
import 'connections.dart';
import 'network_invite.dart';
import 'profiles.dart';
import 'settings.dart';
import 'theme.dart';

/// Onboarding until this node has joined a network (it has an issuer), then
/// the conversation list. Its route is registered in [OpenScreens]: while
/// it is the top one, messages notify silently.
class Home extends ConsumerStatefulWidget {
  const Home({super.key});

  @override
  ConsumerState<Home> createState() => _HomeState();
}

class _HomeState extends ConsumerState<Home> {
  late final OpenScreens _open = ref.read(openScreensProvider);

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _open.list = ModalRoute.of(context);
  }

  @override
  void dispose() {
    _open.list = null;
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final status = ref.watch(statusProvider);
    final joined = status.value?.issuer != null;
    return Scaffold(
      appBar: AppBar(
        title: const Text('Tycus'),
        actions: [
          IconButton(
            tooltip: 'Connections',
            // Marked while something is wrong, as Connections' banner says.
            icon: Badge(
              key: const Key('connections badge'),
              isLabelVisible: status.value != null && hasProblem(status.value!),
              child: const Icon(Icons.hub),
            ),
            onPressed: () => Navigator.of(context).push(
              MaterialPageRoute(builder: (_) => const ConnectionsScreen()),
            ),
          ),
        ],
      ),
      drawer: const HomeDrawer(),
      body: status.when(
        skipLoadingOnReload: true,
        loading: () => const LoadingState(),
        error: (e, _) =>
            ErrorState(e, onRetry: () => ref.invalidate(statusProvider)),
        data: (s) =>
            s.issuer == null ? const Onboarding() : const ConversationList(),
      ),
      floatingActionButton: joined
          ? FloatingActionButton(
              key: const Key('start or join'),
              tooltip: 'New or join a conversation',
              onPressed: () => _startOrJoin(context),
              child: const Icon(Icons.add),
            )
          : null,
    );
  }

  /// Asks whether to start a conversation or join one, then does it.
  Future<void> _startOrJoin(BuildContext context) async {
    final join = await showModalBottomSheet<bool>(
      context: context,
      builder: (context) => SafeArea(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            ListTile(
              key: const Key('new conversation'),
              leading: const Icon(Icons.edit_outlined),
              title: const Text('New conversation'),
              onTap: () => Navigator.of(context).pop(false),
            ),
            ListTile(
              key: const Key('join conversation'),
              leading: const Icon(Icons.group_add),
              title: const Text('Join a conversation'),
              subtitle: const Text('Scan or paste an invite'),
              onTap: () => Navigator.of(context).pop(true),
            ),
          ],
        ),
      ),
    );
    if (join == null || !context.mounted) return;
    if (join) {
      await Navigator.of(context)
          .push(MaterialPageRoute<void>(builder: (_) => const AcceptScreen()));
    } else {
      await _create(context);
    }
  }

  Future<void> _create(BuildContext context) async {
    final res = await showGroupMetaDialog(
      context,
      title: 'New conversation',
      submitLabel: 'Create',
      choosePostQuantum: true,
    );
    if (res == null || !context.mounted) return;
    final f = ref.read(facadeProvider);
    String? id;
    final label = res.name.isEmpty
        ? 'Creating conversation'
        : 'Creating “${res.name}”';
    final ok = await busy(context, label, () async {
      id = await f.create(
        res.name,
        avatar: res.avatar,
        postQuantum: res.postQuantum,
      );
    });
    if (ok && context.mounted) {
      Navigator.of(context)
          .push(MaterialPageRoute(builder: (_) => ConversationScreen(id: id!)));
    }
  }
}

/// The app's places: Conversations (home, where it opens), Connections and
/// Settings; this device's name at the top.
class HomeDrawer extends ConsumerWidget {
  const HomeDrawer({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = Theme.of(context);
    final name = ref.watch(meProvider).value?.name;
    final canInvite = ref.watch(statusProvider).value?.canInvite ?? false;
    void open(Widget screen) {
      Navigator.of(context)
        ..pop()
        ..push(MaterialPageRoute<void>(builder: (_) => screen));
    }

    return NavigationDrawer(
      key: const Key('drawer'),
      selectedIndex: 0,
      onDestinationSelected: (i) => switch (i) {
        1 => open(const ConnectionsScreen()),
        2 => open(const ProfilesScreen()),
        3 => open(const SettingsScreen()),
        4 when canInvite => open(const NetworkInviteScreen()),
        _ => Navigator.of(context).pop(),
      },
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(
            Space.xl,
            Space.l,
            Space.l,
            Space.m,
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('Tycus', style: theme.textTheme.titleLarge),
              if (name != null && name.isNotEmpty)
                Text(
                  name,
                  key: const Key('drawer device name'),
                  style: theme.textTheme.bodyMedium?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
            ],
          ),
        ),
        const NavigationDrawerDestination(
          key: Key('drawer conversations'),
          icon: Icon(Icons.forum_outlined),
          selectedIcon: Icon(Icons.forum),
          label: Text('Conversations'),
        ),
        const NavigationDrawerDestination(
          key: Key('drawer connections'),
          icon: Icon(Icons.hub_outlined),
          selectedIcon: Icon(Icons.hub),
          label: Text('Connections'),
        ),
        const NavigationDrawerDestination(
          key: Key('drawer networks'),
          icon: Icon(Icons.swap_horiz_outlined),
          selectedIcon: Icon(Icons.swap_horiz),
          label: Text('Networks'),
        ),
        const NavigationDrawerDestination(
          key: Key('drawer settings'),
          icon: Icon(Icons.settings_outlined),
          selectedIcon: Icon(Icons.settings),
          label: Text('Settings'),
        ),
        if (canInvite)
          const NavigationDrawerDestination(
            key: Key('drawer invite network'),
            icon: Icon(Icons.person_add_outlined),
            selectedIcon: Icon(Icons.person_add),
            label: Text('Network invite'),
          ),
      ],
    );
  }
}

/// A greeting, and joining a network from an invitation. This device's
/// ID is in Settings.
class Onboarding extends ConsumerWidget {
  const Onboarding({super.key});

  Future<void> _join(BuildContext context, WidgetRef ref, String token) => busy(
    context,
    'Joining the network (up to 30 s)',
    () => ref.read(facadeProvider).join(token),
  );

  Future<void> _scan(BuildContext context, WidgetRef ref) async {
    final v = await Navigator.of(context)
        .push<String>(MaterialPageRoute(builder: (_) => const ScanScreen()));
    if (v != null && context.mounted) await _join(context, ref, v.trim());
  }

  Future<void> _paste(BuildContext context, WidgetRef ref) async {
    final text = (await Clipboard.getData(Clipboard.kTextPlain))?.text?.trim();
    if (!context.mounted) return;
    if (text == null || text.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Copy the invitation first.')),
      );
      return;
    }
    await _join(context, ref, text);
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = Theme.of(context);
    return ListView(
      padding: const EdgeInsets.all(Space.xl),
      children: [
        Text('Join a network', style: theme.textTheme.headlineSmall),
        const SizedBox(height: Space.s),
        Text(
          'Scan the invitation from your home node, or paste it.',
          style: theme.textTheme.bodyLarge,
        ),
        const SizedBox(height: Space.xl),
        if (canScan) ...[
          FilledButton.icon(
            key: const Key('scan invitation'),
            icon: const Icon(Icons.qr_code_scanner),
            label: const Text('Scan invitation'),
            onPressed: () => _scan(context, ref),
          ),
          const SizedBox(height: Space.m),
        ],
        FilledButton.tonalIcon(
          key: const Key('paste invitation'),
          icon: const Icon(Icons.content_paste),
          label: const Text('Paste invitation'),
          onPressed: () => _paste(context, ref),
        ),
      ],
    );
  }
}

class ConversationList extends ConsumerWidget {
  const ConversationList({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final peers = ref.watch(peersProvider).value ?? const <Peer>[];
    final names = ref.watch(namesProvider).value ?? const <String, String>{};
    final me = ref.watch(meProvider).value;
    final waiting = ref.watch(waitingJoinsProvider).value ?? const [];
    return ref
        .watch(conversationsProvider)
        .when(
          skipLoadingOnReload: true,
          loading: () => const LoadingState(),
          error: (e, _) => ErrorState(
            e,
            onRetry: () => ref.invalidate(conversationsProvider),
          ),
          // Starting and joining stay where they are: the + button.
          data: (convs) {
            // Rejoining, or moving to a replacement group, shows in the
            // conversation itself.
            final shown = {
              for (final c in convs) ...[
                c.id,
                for (final m in c.pendingMigrations) m.newTag,
              ],
            };
            final invites = [
              for (final j in waiting)
                if (!shown.contains(j.id)) j,
            ];
            if (convs.isEmpty && invites.isEmpty) {
              return const EmptyState(
                key: Key('no conversations'),
                icon: Icons.forum_outlined,
                title: 'No conversations yet',
                body: "Start one, or join one you've been invited to.",
              );
            }
            return ListView(
              children: [
                for (final j in invites)
                  _WaitingRow(
                    j,
                    from: displayName(
                      j.admin,
                      members: [j.admin],
                      names: names,
                      peers: peers,
                      me: me,
                    ),
                  ),
                for (final c in byLastActivity(convs))
                  _ConversationRow(c, peers: peers, names: names, me: me),
              ],
            );
          },
        );
  }
}

/// An invite this device has used, until its admin lets it in.
class _WaitingRow extends ConsumerWidget {
  const _WaitingRow(this.join, {required this.from});

  final WaitingJoin join;
  final String from;

  @override
  Widget build(BuildContext context, WidgetRef ref) => ListTile(
    key: ValueKey('waiting ${join.id}'),
    leading: CircleAvatar(
      child: Icon(
        join.groupFull ? Icons.group_off_outlined : Icons.hourglass_empty,
      ),
    ),
    title: Text(
      'Invite from $from',
      maxLines: 1,
      overflow: TextOverflow.ellipsis,
    ),
    subtitle: Text(
      join.groupFull ? groupFullText : "Waiting for the admin's device",
    ),
    trailing: TextButton(
      key: ValueKey('remove waiting ${join.id}'),
      onPressed: () => busy(
        context,
        'Removing',
        () => ref.read(facadeProvider).deleteConversation(join.id),
      ),
      child: const Text('Remove'),
    ),
  );
}

/// [convs] latest activity first; those with no messages after, in the
/// order given.
List<Conversation> byLastActivity(List<Conversation> convs) {
  final indexed = convs.indexed.toList()
    ..sort((a, b) {
      final at = a.$2.last?.atS.toInt();
      final bt = b.$2.last?.atS.toInt();
      if (at != bt) {
        if (at == null) return 1;
        if (bt == null) return -1;
        return bt.compareTo(at);
      }
      return a.$1.compareTo(b.$1);
    });
  return [for (final (_, c) in indexed) c];
}

/// One line previewing [c]'s last message: "You: …" for this device's own,
/// "Name: …" (the sender) for another's in a group; whitespace runs, newlines
/// included, read as one space. Null with no message.
String? previewText(
  Conversation c,
  List<Peer> peers, {
  Map<String, String> names = const {},
  Me? me,
}) {
  final last = c.last;
  if (last == null) return null;
  final text = last.text.replaceAll(RegExp(r'\s+'), ' ').trim();
  if (last.mine) return 'You: $text';
  final allMembers = {...c.members, ...c.pendingRehomeMembers}.toList();
  if (allMembers.length <= 2) return text;
  final who = displayName(
    last.from,
    members: allMembers,
    names: names,
    peers: peers,
    me: me,
  );
  return '$who: $text';
}

/// What is wrong with [c], for its row ("2 not delivered · Out of sync"),
/// or null.
String? problemText(Conversation c) {
  final problems = [
    if (c.closed) 'Closed',
    if (c.notDelivered > 0) '${c.notDelivered} not delivered',
    if (c.rejoining) 'Rejoining…' else if (c.outOfSync) 'Out of sync',
    if (c.leaving) 'Leaving',
  ];
  return problems.isEmpty ? null : problems.join(' · ');
}

/// An unread count for its pill: up to 99, then "99+".
String unreadText(int n) => n > 99 ? '99+' : '$n';

class _ConversationRow extends ConsumerWidget {
  const _ConversationRow(
    this.c, {
    required this.peers,
    required this.names,
    required this.me,
  });

  final Conversation c;
  final List<Peer> peers;
  final Map<String, String> names;
  final Me? me;

  Future<void> _actions(
    BuildContext context,
    WidgetRef ref,
    String title,
  ) async {
    final canEdit = c.isAdmin && !c.closed;
    final action = await showModalBottomSheet<String>(
      context: context,
      builder: (context) {
        final scheme = Theme.of(context).colorScheme;
        return SafeArea(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              if (canEdit)
                ListTile(
                  key: const Key('edit conversation action'),
                  leading: const Icon(Icons.edit_outlined),
                  title: const Text('Edit conversation'),
                  onTap: () => Navigator.of(context).pop('edit'),
                ),
              ListTile(
                leading: Icon(Icons.delete_outline, color: scheme.error),
                title: Text(
                  'Delete conversation',
                  style: TextStyle(color: scheme.error),
                ),
                onTap: () => Navigator.of(context).pop('delete'),
              ),
            ],
          ),
        );
      },
    );
    if (!context.mounted || action == null) return;
    if (action == 'edit') {
      final res = await showGroupMetaDialog(
        context,
        title: 'Edit conversation',
        submitLabel: 'Save',
        initialName: c.name,
        initialAvatar: c.avatar,
        previewId: c.id,
      );
      if (res == null || !context.mounted) return;
      await busy(
        context,
        'Saving',
        () => ref
            .read(facadeProvider)
            .setGroupMeta(c.id, res.name, avatar: res.avatar),
      );
    } else if (action == 'delete') {
      await confirmAndDeleteConversation(context, ref, c, title: title);
    }
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final title = convTitle(c, peers: peers, names: names, me: me?.id);
    final problem = problemText(c);
    final hasMoveNotice = c.pendingMigrations.isNotEmpty;
    final subtitleText = hasMoveNotice
        ? (problem != null
              ? '$problem · Replacement group available'
              : 'Replacement group available')
        : (problem ??
              previewText(c, peers, names: names, me: me) ??
              '${c.members.length} member${c.members.length == 1 ? '' : 's'}');
    final last = c.last;
    return ListTile(
      leading: ConversationAvatar(c, peers: peers, names: names, me: me),
      title: Text(
        title,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
        style: c.unread > 0
            ? const TextStyle(fontWeight: FontWeight.bold)
            : null,
      ),
      subtitle: Text(
        subtitleText,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
        // Stronger while unread.
        style: TextStyle(
          color: problem != null
              ? scheme.error
              : hasMoveNotice
              ? scheme.primary
              : c.unread > 0
              ? scheme.onSurface
              : scheme.onSurfaceVariant,
        ),
      ),
      trailing: last == null
          ? null
          : Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.end,
              children: [
                Text(
                  listTime(
                    localTime(last.atS.toInt()),
                    DateTime.now(),
                    h24: use24h(context),
                  ),
                  style: theme.textTheme.labelSmall?.copyWith(
                    color: scheme.onSurfaceVariant,
                  ),
                ),
                if (c.unread > 0) ...[
                  const SizedBox(height: Space.xs),
                  Semantics(
                    label: '${c.unread} unread',
                    excludeSemantics: true,
                    child: Container(
                      key: const Key('unread'),
                      padding: const EdgeInsets.symmetric(horizontal: 6),
                      constraints: const BoxConstraints(minWidth: 20),
                      decoration: BoxDecoration(
                        color: scheme.primary,
                        borderRadius: BorderRadius.circular(10),
                      ),
                      child: Text(
                        unreadText(c.unread),
                        textAlign: TextAlign.center,
                        style: theme.textTheme.labelSmall?.copyWith(
                          color: scheme.onPrimary,
                        ),
                      ),
                    ),
                  ),
                ],
              ],
            ),
      onTap: () => Navigator.of(
        context,
      ).push(MaterialPageRoute(builder: (_) => ConversationScreen(id: c.id))),
      onLongPress: () => _actions(context, ref, title),
    );
  }
}

/// Join a conversation from its invite (`chat2:`, or a combined `msg1:` invite
/// carrying an embedded conversation offer), scanned or pasted. Never alters
/// this device's network enrollment.
class AcceptScreen extends ConsumerWidget {
  const AcceptScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) => Scaffold(
    appBar: AppBar(title: const Text('Join a conversation')),
    body: Padding(
      padding: const EdgeInsets.all(24),
      child: TokenEntry(
        label: 'Conversation invite',
        action: 'Join',
        onSubmit: (t) async {
          final ok = await busy(
            context,
            'Asking to join',
            () => ref.read(facadeProvider).accept(t),
          );
          if (ok && context.mounted) Navigator.of(context).pop();
        },
      ),
    ),
  );
}
