import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../facade.dart';
import '../providers.dart';
import '../radio.dart';
import 'add_interface.dart';
import 'common.dart';
import 'network_invite.dart';
import 'profiles.dart';
import 'radio_screen.dart';
import 'theme.dart';

/// No link up while joined: the device reaches no one, and what it sends
/// waits until a link comes back.
bool isOffline(Status s) => s.issuer != null && s.linksUp.isEmpty;

/// Whether something is wrong now: offline, a failed sync, or actions not
/// sent yet. The dropped list is a history that only grows, not a current
/// problem. The Connections banner and the home screen's badge show it.
bool hasProblem(Status s) =>
    isOffline(s) || s.syncError != null || s.held.isNotEmpty;

/// What is wrong, if anything; the network this device joined; and every
/// saved interface and its state (results/saved_interfaces.md §5).
/// Diagnostics are in Settings.
class ConnectionsScreen extends ConsumerWidget {
  const ConnectionsScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    // A radio can be added once the network holds radio settings: before
    // joining there are none, and app-core would refuse it.
    final media = ref.watch(radioMediaProvider).value ?? const <Medium>[];
    final canAdd = media.isNotEmpty;
    const inset = EdgeInsets.symmetric(horizontal: Space.m);
    return Scaffold(
      appBar: AppBar(title: const Text('Connections')),
      body: ListView(
        padding: const EdgeInsets.only(top: Space.s, bottom: Space.xl),
        children: [
          const _Problems(),
          const SectionHeading('Network'),
          const Padding(padding: inset, child: NetworkSection()),
          SectionHeading(
            'Interfaces',
            trailing: canAdd
                ? TextButton.icon(
                    key: const Key('add radio'),
                    icon: const Icon(Icons.add),
                    label: const Text('Add radio'),
                    onPressed: () => _add(context, ref),
                  )
                : null,
          ),
          Padding(
            padding: inset,
            child: _Interfaces(canAdd: canAdd),
          ),
        ],
      ),
    );
  }

  /// Asks for the kind of radio to add, then adds one.
  Future<void> _add(BuildContext context, WidgetRef ref) async {
    final transports = ref.read(radioControlProvider).devices.transports;
    final t = await showModalBottomSheet<Transport>(
      context: context,
      builder: (context) => SafeArea(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const ListTile(title: Text('Add a radio')),
            for (final t in transports)
              ListTile(
                leading: Icon(t == Transport.ble ? Icons.bluetooth : Icons.usb),
                title: Text(addTitle(t)),
                onTap: () => Navigator.of(context).pop(t),
              ),
            if (transports.isEmpty)
              const ListTile(
                title: Text("Radios aren't supported on this device."),
              ),
          ],
        ),
      ),
    );
    if (t == null || !context.mounted) return;
    await Navigator.of(context)
        .push(MaterialPageRoute<void>(builder: (_) => AddInterfaceScreen(t)));
  }
}

/// What is wrong now, in a tonal error container; nothing when all is well.
class _Problems extends ConsumerWidget {
  const _Problems();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final s = ref.watch(statusProvider).value;
    if (s == null || !hasProblem(s)) return const SizedBox.shrink();
    final scheme = Theme.of(context).colorScheme;
    final on = scheme.onErrorContainer;
    Widget line(Key key, IconData icon, String text, {VoidCallback? onTap}) =>
        ListTile(
          key: key,
          dense: true,
          iconColor: on,
          textColor: on,
          leading: Icon(icon),
          title: Text(text),
          trailing: onTap == null ? null : const Icon(Icons.chevron_right),
          onTap: onTap,
        );
    return Padding(
      padding: const EdgeInsets.fromLTRB(Space.l, Space.s, Space.l, 0),
      child: Material(
        key: const Key('problems'),
        color: scheme.errorContainer,
        borderRadius: BorderRadius.circular(12),
        clipBehavior: Clip.antiAlias,
        child: Column(
          children: [
            if (isOffline(s))
              line(
                const Key('offline'),
                Icons.cloud_off,
                'Offline. Messages wait until a connection comes back.',
              ),
            if (s.syncError case final e?)
              line(const Key('sync'), Icons.sync_problem, 'Sync failed: $e'),
            if (s.held.isNotEmpty)
              line(
                const Key('held'),
                Icons.schedule_send,
                "${countText(s.held.length, 'change')} waiting to send",
                onTap: () => _showHeld(context, s.held),
              ),
          ],
        ),
      ),
    );
  }

  static Future<void> _showHeld(BuildContext context, List<String> held) =>
      showDialog<void>(
        context: context,
        builder: (context) => AlertDialog(
          title: const Text("Not sent yet"),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                for (final h in held)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 8),
                    child: Text(h),
                  ),
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(context).pop(),
              child: const Text('Close'),
            ),
          ],
        ),
      );
}

/// A peer's name from [peers]: a link that carries the node's own name (as
/// the enrollment link does), not a radio link, which is named after its
/// interface and id.
String? _peerName(List<Peer> peers, String id) => peers
    .where((p) => p.id == id && p.name.isNotEmpty && !p.name.contains(id))
    .firstOrNull
    ?.name;

/// The network this device joined: its home node by name (the issuer's
/// enrollment link; its short id where no peer names it), whether it is
/// reachable, directly or through a relay (its route's next hop), its id to
/// copy, and the network settings held. A
/// section of its own: [onTap] can open a page of its own later.
class NetworkSection extends ConsumerWidget {
  const NetworkSection({super.key, this.onTap});

  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    return ref
        .watch(statusProvider)
        .when(
          skipLoadingOnReload: true,
          loading: () => const LinearProgressIndicator(),
          error: (e, _) =>
              ErrorState(e, onRetry: () => ref.invalidate(statusProvider)),
          data: (s) {
            final issuer = s.issuer;
            if (issuer == null) {
              return ListTile(
                key: const Key('network'),
                contentPadding: const EdgeInsets.symmetric(
                  horizontal: Space.xs,
                ),
                leading: const Icon(Icons.hub),
                title: const Text('Not joined to a network yet'),
                trailing: TextButton(
                  key: const Key('connections switch network'),
                  onPressed: () => Navigator.of(context).push(
                    MaterialPageRoute<void>(
                      builder: (_) => const ProfilesScreen(),
                    ),
                  ),
                  child: const Text('Profiles'),
                ),
              );
            }
            final peers = ref.watch(peersProvider).value ?? const <Peer>[];
            final media = ref.watch(radioMediaProvider).value ?? const [];
            final name = _peerName(peers, issuer);
            // Any link to the issuer itself, over QUIC or radio; or a route
            // whose next hop is the issuer (a neighbor with a link up is a
            // route to itself: spec/net.md, Routing).
            final hop = s.issuerRoute;
            final direct =
                hop == issuer || peers.any((p) => p.id == issuer && p.up);
            final reachable = direct || hop != null;
            final muted = Theme.of(context).colorScheme.onSurfaceVariant;
            final mono = monoStyle(context);
            return Card(
              key: const Key('network'),
              clipBehavior: Clip.antiAlias,
              child: InkWell(
                onTap: onTap,
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(
                    Space.l,
                    Space.m,
                    Space.xs,
                    Space.m,
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          const Icon(Icons.home_outlined),
                          const SizedBox(width: Space.m),
                          Expanded(
                            child: Text(
                              name ?? shortId(issuer),
                              style: Theme.of(context).textTheme.titleMedium,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: Space.xs),
                      Row(
                        key: const Key('reachable'),
                        children: [
                          Icon(
                            Icons.circle,
                            size: 10,
                            color: reachable
                                ? okColor(context)
                                : offColor(context),
                          ),
                          const SizedBox(width: Space.s),
                          Expanded(
                            child: Text(
                              direct
                                  ? 'Reachable directly'
                                  : hop != null
                                  ? 'Reachable via '
                                        '${_peerName(peers, hop) ?? shortId(hop)}'
                                  : 'Not reachable right now',
                            ),
                          ),
                        ],
                      ),
                      Row(
                        children: [
                          Text(shortId(issuer), style: mono),
                          IconButton(
                            tooltip: 'Copy Home ID',
                            visualDensity: VisualDensity.compact,
                            iconSize: 18,
                            icon: const Icon(Icons.copy),
                            onPressed: () =>
                                copyText(context, issuer, 'Home ID'),
                          ),
                        ],
                      ),
                      if (media.isNotEmpty)
                        Text(
                          'Network settings · radio: '
                          '${media.map((m) => m.name).join(', ')}',
                          style: TextStyle(color: muted),
                        ),
                      const SizedBox(height: Space.s),
                      Wrap(
                        spacing: Space.s,
                        runSpacing: Space.xs,
                        children: [
                          if (s.canInvite)
                            OutlinedButton.icon(
                              key: const Key('connections invite network'),
                              icon: const Icon(Icons.person_add_outlined),
                              label: const Text('Invite to network'),
                              onPressed: () => Navigator.of(context).push(
                                MaterialPageRoute<void>(
                                  builder: (_) => const NetworkInviteScreen(),
                                ),
                              ),
                            ),
                          TextButton.icon(
                            key: const Key('connections reenroll'),
                            icon: const Icon(Icons.key_outlined),
                            label: const Text('Re-enroll'),
                            onPressed: () => Navigator.of(context).push(
                              MaterialPageRoute<void>(
                                builder: (_) => const ReenrollScreen(),
                              ),
                            ),
                          ),
                          TextButton.icon(
                            key: const Key('connections switch network'),
                            icon: const Icon(Icons.swap_horiz),
                            label: const Text('Switch / Disconnect'),
                            onPressed: () => Navigator.of(context).push(
                              MaterialPageRoute<void>(
                                builder: (_) => const ProfilesScreen(),
                              ),
                            ),
                          ),
                        ],
                      ),
                    ],
                  ),
                ),
              ),
            );
          },
        );
  }
}

/// Apply a new `msg1:` network invitation on an already-joined device (for
/// example to promote it to a network admin with a `--may-add` token while
/// keeping its identity and conversations). Previews the token's issuer and
/// role and asks for explicit confirmation before enrolling, and ignores any
/// embedded conversation offer.
class ReenrollScreen extends ConsumerWidget {
  const ReenrollScreen({super.key});

  Future<void> _submit(BuildContext context, WidgetRef ref, String raw) async {
    final f = ref.read(facadeProvider);
    final status = ref.read(statusProvider).value;
    InviteInfo info;
    try {
      info = await f.inspectInvite(raw);
    } catch (e) {
      if (context.mounted) {
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(SnackBar(content: Text(errorText(e))));
      }
      return;
    }
    if (!context.mounted) return;
    final currentIssuer = status?.issuer;
    final issuerChanged =
        currentIssuer != null && info.issuer != currentIssuer;
    final downgrading = (status?.canInvite ?? false) && !info.isAdmin;
    final roleLabel = info.isAdmin
        ? 'Network admin (can invite new devices)'
        : 'Standard node';
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) {
        final scheme = Theme.of(context).colorScheme;
        return AlertDialog(
          title: const Text('Update network credential?'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('Issuer: ${shortId(info.issuer)}'),
              const SizedBox(height: Space.xs),
              Text('Role: $roleLabel'),
              if (issuerChanged) ...[
                const SizedBox(height: Space.m),
                Text(
                  'Warning: this invitation is from a different issuer than '
                  'your current home node (${shortId(currentIssuer)}). Future '
                  'conversations will use the new issuer as their mailbox.',
                  style: TextStyle(color: scheme.error),
                ),
              ],
              if (downgrading) ...[
                const SizedBox(height: Space.m),
                Text(
                  'Warning: this will remove network-admin (invite) authority '
                  'from this device.',
                  style: TextStyle(color: scheme.error),
                ),
              ],
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(context).pop(false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              style: (issuerChanged || downgrading)
                  ? FilledButton.styleFrom(
                      backgroundColor: scheme.error,
                      foregroundColor: scheme.onError,
                    )
                  : null,
              onPressed: () => Navigator.of(context).pop(true),
              child: const Text('Update credential'),
            ),
          ],
        );
      },
    );
    if (confirmed != true || !context.mounted) return;
    final ok = await busy(
      context,
      'Updating credential (up to 30 s)',
      () => f.reenroll(raw),
    );
    if (ok && context.mounted) Navigator.of(context).pop();
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) => Scaffold(
    appBar: AppBar(title: const Text('Re-enroll on network')),
    body: Padding(
      padding: const EdgeInsets.all(Space.xl),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            'Scan or paste a new invitation from your home node to update '
            'this device’s network credential without losing conversations.',
            style: Theme.of(context).textTheme.bodyMedium,
          ),
          const SizedBox(height: Space.l),
          TokenEntry(
            label: 'Network invitation',
            action: 'Continue',
            onSubmit: (t) => _submit(context, ref, t),
          ),
        ],
      ),
    ),
  );
}

/// How an interface's icon reads: green while it reaches someone, neutral
/// while on but reaching no one yet, grey otherwise.
enum _Reach { someone, noOne, off }

Icon _stateIcon(BuildContext context, IconData icon, _Reach reach) => Icon(
  icon,
  color: switch (reach) {
    _Reach.someone => okColor(context),
    _Reach.noOne => Theme.of(context).colorScheme.primary,
    _Reach.off => offColor(context),
  },
);

/// The saved interfaces, a row each; with no radio saved, a hint to add
/// one where one [canAdd] be added.
class _Interfaces extends ConsumerWidget {
  const _Interfaces({required this.canAdd});

  final bool canAdd;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final control = ref.watch(radioControlProvider);
    final status = ref.watch(statusProvider).value;
    return ListenableBuilder(
      listenable: control,
      builder: (context, _) {
        final list = control.interfaces;
        if (list == null) {
          return control.error == null
              ? const LinearProgressIndicator()
              : ErrorState(control.error!, onRetry: control.refresh);
        }
        // Nothing saved and none to add yet (before joining): no empty card.
        if (list.isEmpty && control.error == null && !canAdd) {
          return const SizedBox.shrink();
        }
        return Card(
          child: Column(
            children: [
              if (control.error != null)
                ErrorState(control.error!, onRetry: control.refresh),
              for (final i in list)
                if (i.quic != null)
                  _QuicRow(i.name, interfaceStatus(status, i.name))
                else if (i.rnode case final r?)
                  _RadioRow(
                    i.name,
                    r,
                    interfaceStatus(status, i.name)?.radio,
                    control.pipe(i.name),
                  ),
              // No radio saved: a hint, not a problem (the banner is for
              // problems).
              if (canAdd && !list.any((i) => i.rnode != null))
                Padding(
                  key: const Key('no radio'),
                  padding: const EdgeInsets.fromLTRB(
                    Space.l,
                    Space.xs,
                    Space.l,
                    Space.m,
                  ),
                  child: Align(
                    alignment: Alignment.centerLeft,
                    child: Text(
                      'Add a radio to reach others without the internet.',
                      style: TextStyle(
                        color: Theme.of(context).colorScheme.onSurfaceVariant,
                      ),
                    ),
                  ),
                ),
            ],
          ),
        );
      },
    );
  }
}

void _open(BuildContext context, String name) =>
    Navigator.of(context)
        .push(MaterialPageRoute<void>(builder: (_) => InterfaceScreen(name)));

/// A row's title: one line, cut short rather than wrapped.
Text _title(String text) =>
    Text(text, maxLines: 1, overflow: TextOverflow.ellipsis);

/// The QUIC interface, shown as the internet: the links up on it; its
/// listen port is new on each start, so it isn't shown.
class _QuicRow extends StatelessWidget {
  const _QuicRow(this.name, this.s);

  final String name;
  final InterfaceStatus? s;

  @override
  Widget build(BuildContext context) {
    final up = s?.quic?.linksUp ?? const [];
    return ListTile(
      key: Key('iface $name'),
      leading: _stateIcon(
        context,
        Icons.public,
        up.isEmpty ? _Reach.off : _Reach.someone,
      ),
      title: _title('Internet'),
      subtitle: Text(
        up.isEmpty
            ? 'Not connected'
            : "${countText(up.length, 'connection')}: ${up.join(', ')}",
      ),
      onTap: () => _open(context, name),
    );
  }
}

/// A radio interface, by its name, its transport by its icon: its state,
/// its tags, and its on/off switch. Green only while it hears someone.
class _RadioRow extends StatelessWidget {
  const _RadioRow(this.name, this.r, this.s, this.pipe);

  final String name;
  final RnodeConfig r;
  final RadioState? s;
  final RadioPipe? pipe;

  @override
  Widget build(BuildContext context) {
    final running = r.on_ && (s?.running ?? false);
    return ListTile(
      key: Key('iface $name'),
      leading: _stateIcon(
        context,
        r.transport == Transport.ble ? Icons.bluetooth : Icons.usb,
        !running
            ? _Reach.off
            : s!.neighbors.isEmpty
            ? _Reach.noOne
            : _Reach.someone,
      ),
      title: _title(name),
      subtitle: withPipe(
        pipe,
        (context, p) => Wrap(
          spacing: 6,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text(radioStateText(r, s, p)),
            if (s?.collisions.isNotEmpty ?? false) const _Tag('Address in use'),
            if (r.overridden) const _Tag('Custom settings'),
          ],
        ),
      ),
      trailing: Switch(
        key: Key('on $name'),
        value: r.on_,
        onChanged: (v) => setOn(context, name, r, v),
      ),
      onTap: () => _open(context, name),
    );
  }
}

class _Tag extends StatelessWidget {
  const _Tag(this.text);

  final String text;

  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
    decoration: BoxDecoration(
      color: Theme.of(context).colorScheme.secondaryContainer,
      borderRadius: BorderRadius.circular(8),
    ),
    child: Text(text, style: Theme.of(context).textTheme.labelSmall),
  );
}
