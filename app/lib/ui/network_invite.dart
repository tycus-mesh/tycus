import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../facade.dart';
import '../providers.dart';
import '../vault.dart';
import 'backup.dart' show copySensitiveText, inviteClipboardTtlSeconds;
import 'common.dart';
import 'conversation.dart' show inviteShareText, shareProvider;
import 'theme.dart';

/// Standard TTL choices for delegated network invitations (`msg-admin/1`,
/// spec/enroll.md §7).
const inviteTtlOptions = <(int, String)>[
  (600, '10 min'),
  (3600, '1 hour'),
  (86400, '24 hours'),
  (604800, '7 days'),
];

/// Human-readable expiry phrase for an invite TTL in seconds.
String inviteTtlPhrase(int ttlS) => switch (ttlS) {
  600 => '10 minutes',
  3600 => '1 hour',
  86400 => '24 hours',
  604800 => '7 days',
  _ => '${ttlS ~/ 60} minutes',
};

/// Compact wrapping selector for [inviteTtlOptions] that stays readable on
/// narrow mobile viewports and elevated accessibility text scales.
class InviteTtlPicker extends StatelessWidget {
  const InviteTtlPicker({
    super.key,
    required this.selected,
    required this.onChanged,
  });

  final int selected;
  final ValueChanged<int> onChanged;

  @override
  Widget build(BuildContext context) => Wrap(
    spacing: Space.s,
    runSpacing: Space.s,
    children: [
      for (final (secs, label) in inviteTtlOptions)
        ChoiceChip(
          label: Text(label),
          selected: selected == secs,
          showCheckmark: false,
          onSelected: (isSelected) {
            if (!isSelected || secs == selected) return;
            onChanged(secs);
          },
        ),
    ],
  );
}

/// Share subject for network-only invitations.
const networkInviteShareSubject = 'Join my Tycus network';

/// Screen for a network admin (`MAY_ADD`) to request a single-use `msg1:`
/// network invitation from the home node, optionally embedding a `chat2:`
/// offer for an admin-owned conversation.
class NetworkInviteScreen extends ConsumerStatefulWidget {
  const NetworkInviteScreen({super.key, this.initialConvId});

  final String? initialConvId;

  @override
  ConsumerState<NetworkInviteScreen> createState() =>
      _NetworkInviteScreenState();
}

class _NetworkInviteScreenState extends ConsumerState<NetworkInviteScreen> {
  int _ttlS = 3600;
  late String? _convId = widget.initialConvId;
  int _gen = 0;
  bool _loading = false;
  String? _token;
  Object? _error;
  VoidCallback? _releasePrivacy;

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
    _releasePrivacy = null;
    super.dispose();
  }

  void _clear() {
    _gen += 1;
    _loading = false;
    _token = null;
    _error = null;
  }

  Future<void> _generate() async {
    final gen = ++_gen;
    final ttl = _ttlS;
    final conv = _convId;
    setState(() {
      _loading = true;
      _token = null;
      _error = null;
    });
    try {
      final token = await ref
          .read(facadeProvider)
          .networkInvite(ttl, conv: conv);
      if (!mounted || gen != _gen) return;
      setState(() {
        _loading = false;
        _token = token;
      });
    } catch (e) {
      if (!mounted || gen != _gen) return;
      setState(() {
        _loading = false;
        _error = e;
      });
    }
  }

  Future<void> _share(BuildContext context, String token, bool hasConv) async {
    final messenger = ScaffoldMessenger.of(context);
    final box = context.findRenderObject() as RenderBox?;
    final origin = box == null || !box.hasSize
        ? null
        : box.localToGlobal(Offset.zero) & box.size;
    try {
      await ref.read(shareProvider)(
        inviteShareText(token),
        origin,
        subject: hasConv ? null : networkInviteShareSubject,
      );
    } catch (e) {
      messenger.showSnackBar(SnackBar(content: Text(errorText(e))));
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final convs =
        ref.watch(conversationsProvider).value ?? const <Conversation>[];
    final peers = ref.watch(peersProvider).value ?? const <Peer>[];
    final names = ref.watch(namesProvider).value ?? const <String, String>{};
    final me = ref.watch(meProvider).value;
    final eligible = [
      for (final c in convs)
        if (c.isAdmin && !c.closed && !c.leaving) c,
    ];
    final selectedConv =
        _convId != null && eligible.any((c) => c.id == _convId) ? _convId : null;

    return Scaffold(
      appBar: AppBar(title: const Text('Invite to network')),
      body: ListView(
        padding: const EdgeInsets.all(Space.xl),
        children: [
          Text('Expires in', style: theme.textTheme.labelLarge),
          const SizedBox(height: Space.s),
          InviteTtlPicker(
            key: const Key('network invite ttl'),
            selected: _ttlS,
            onChanged: (next) => setState(() {
              _ttlS = next;
              _clear();
            }),
          ),
          if (eligible.isNotEmpty) ...[
            const SizedBox(height: Space.l),
            DropdownButtonFormField<String?>(
              key: const Key('network invite conv picker'),
              initialValue: selectedConv,
              isExpanded: true,
              decoration: const InputDecoration(
                labelText: 'Also invite to conversation',
                border: OutlineInputBorder(),
              ),
              items: [
                const DropdownMenuItem<String?>(
                  value: null,
                  child: Text('Network only', overflow: TextOverflow.ellipsis),
                ),
                for (final c in eligible)
                  DropdownMenuItem<String?>(
                    value: c.id,
                    child: Text(
                      convTitle(c, peers: peers, names: names, me: me?.id),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
              ],
              onChanged: (next) {
                if (next == _convId) return;
                setState(() {
                  _convId = next;
                  _clear();
                });
              },
            ),
          ],
          const SizedBox(height: Space.xl),
          for (final c in eligible)
            if (c.id == selectedConv) GroupFullNotice(c),
          if (_loading)
            const Padding(
              padding: EdgeInsets.symmetric(vertical: Space.xl),
              child: LoadingState(),
            )
          else if (_error case final err?)
            ErrorState(err, onRetry: _generate)
          else if (_token case final token?)
            Column(
              children: [
                Center(
                  child: QrImageView(
                    key: const Key('network invite qr'),
                    data: token,
                    size: 280,
                    backgroundColor: Colors.white,
                  ),
                ),
                const SizedBox(height: Space.l),
                Text(
                  selectedConv == null
                      ? 'Single-use invitation to join this network. '
                            'Works for ${inviteTtlPhrase(_ttlS)}.'
                      : 'Single-use invitation to join this network and ask '
                            'to join the selected conversation. Works for '
                            '${inviteTtlPhrase(_ttlS)}.',
                  textAlign: TextAlign.center,
                  style: theme.textTheme.bodyMedium,
                ),
                const SizedBox(height: Space.l),
                Wrap(
                  alignment: WrapAlignment.center,
                  spacing: Space.s,
                  runSpacing: Space.s,
                  children: [
                    OutlinedButton.icon(
                      key: const Key('copy network invite'),
                      icon: const Icon(Icons.copy),
                      label: const Text('Copy'),
                      onPressed: () => copySensitiveText(
                        context,
                        token,
                        'Network invite',
                        ttlSeconds: inviteClipboardTtlSeconds,
                      ),
                    ),
                    Builder(
                      builder: (context) => FilledButton.icon(
                        key: const Key('share network invite'),
                        icon: const Icon(Icons.share),
                        label: const Text('Share'),
                        onPressed: () =>
                            _share(context, token, selectedConv != null),
                      ),
                    ),
                    TextButton.icon(
                      key: const Key('regenerate network invite'),
                      icon: const Icon(Icons.refresh),
                      label: const Text('Regenerate'),
                      onPressed: _generate,
                    ),
                  ],
                ),
              ],
            )
          else
            Column(
              children: [
                Text(
                  selectedConv == null
                      ? 'Create a single-use invitation to join this network. '
                            'Works for ${inviteTtlPhrase(_ttlS)}.'
                      : 'Create a single-use invitation to join this network '
                            'and ask to join the selected conversation. Works '
                            'for ${inviteTtlPhrase(_ttlS)}.',
                  textAlign: TextAlign.center,
                  style: theme.textTheme.bodyMedium,
                ),
                const SizedBox(height: Space.l),
                FilledButton.icon(
                  key: const Key('create network invite'),
                  icon: const Icon(Icons.qr_code),
                  label: const Text('Create invite'),
                  onPressed: _generate,
                ),
              ],
            ),
        ],
      ),
    );
  }
}
