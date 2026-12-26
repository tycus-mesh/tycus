import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tycus/facade.dart';
import 'package:tycus/providers.dart';
import 'package:tycus/ui/conversation.dart';
import 'package:tycus/ui/group_mailboxes.dart';

import 'fake_facade.dart';

Widget _harness(FakeFacade f, Widget child, {double textScale = 1.0}) =>
    ProviderScope(
      retry: (_, _) => null,
      overrides: [facadeProvider.overrideWithValue(f)],
      child: MaterialApp(
        home: MediaQuery(
          data: MediaQueryData(textScaler: TextScaler.linear(textScale)),
          child: child,
        ),
      ),
    );

List<String> _recordCopies(WidgetTester tester) {
  final copied = <String>[];
  final messenger = tester.binding.defaultBinaryMessenger;
  messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
    if (call.method == 'Clipboard.setData') {
      copied.add((call.arguments as Map)['text'] as String);
    }
    return null;
  });
  addTearDown(
    () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
  );
  return copied;
}

void main() {
  const me = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const bob = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
  const homeMb = '11111111111111111111111111111111';
  const relayMb = '22222222222222222222222222222222';
  const customMb = '33333333333333333333333333333333';
  const tag = '0123456789abcdef0123456789abcdef';

  const statusWithHome = Status(
    issuer: homeMb,
    issuerRoute: homeMb,
    canInvite: true,
    linksUp: [homeMb],
    held: [],
    dropped: [],
    interfaces: [],
  );

  test(
    'mailboxLabel and mailboxSummary cover named, issuer-only, and unknown',
    () {
      expect(
        mailboxLabel(
          homeMb,
          peers: const [Peer(id: homeMb, name: 'home', up: true)],
          issuer: homeMb,
        ),
        'home (home server)',
      );
      expect(
        mailboxLabel(homeMb, peers: const [], issuer: homeMb),
        'Home server',
      );
      expect(
        mailboxLabel(customMb, peers: const [], issuer: homeMb),
        shortId(customMb),
      );
      expect(
        mailboxSummary(const [homeMb], peers: const [], issuer: homeMb),
        '1 mailbox · Home server',
      );
      expect(
        mailboxSummary(
          const [homeMb],
          peers: const [],
          issuer: homeMb,
          unconfirmed: const [homeMb],
        ),
        '1 mailbox · Home server · pending confirmation',
      );
      expect(
        mailboxSummary(
          const [],
          peers: const [],
          issuer: homeMb,
          fullRefused: const [homeMb],
        ),
        'None (off-grid only) · full server removed',
      );
    },
  );

  testWidgets(
    'off-grid admin sees empty state, no approval group-tag tile, and off-grid sync when other members exist',
    (tester) async {
      final f = FakeFacade()
        ..meValue = const Me(id: me, name: 'Admin')
        ..statusValue = statusWithHome
        ..peerList = [
          const Peer(id: homeMb, name: 'home', up: true),
          const Peer(id: relayMb, name: 'relay', up: true),
        ]
        ..convs = [
          conv(
            tag,
            'Off-grid crew',
            members: const [me, bob],
            isAdmin: true,
            hasMailbox: false,
            mailboxes: const [],
          ),
        ];

      await tester.pumpWidget(_harness(f, const MembersScreen(id: tag)));
      await tester.pumpAndSettle();

      expect(find.text('None (off-grid only)'), findsOneWidget);

      await tester.tap(find.byKey(const Key('mailboxes tile')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('no mailboxes state')), findsOneWidget);
      expect(find.byKey(const Key('add mailbox')), findsOneWidget);
      // Admin of a multi-member off-grid group can re-broadcast `[]`.
      expect(find.byKey(const Key('sync mailboxes')), findsOneWidget);
      expect(find.text('Sync off-grid list'), findsOneWidget);
      expect(find.byKey(const Key('mailbox screen group tag')), findsNothing);
      expect(find.text('Group tag for home server approval'), findsNothing);

      // Solo off-grid admin has nobody to broadcast to, so sync tile is hidden.
      f.convs = [
        conv(
          tag,
          'Solo off-grid',
          members: const [me],
          isAdmin: true,
          hasMailbox: false,
          mailboxes: const [],
        ),
      ];
      f.tick();
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('sync mailboxes')), findsNothing);
    },
  );

  testWidgets(
    'non-admin member and closed-group admin see read-only view and tailored empty copy',
    (tester) async {
      final copied = _recordCopies(tester);
      final f = FakeFacade()
        ..meValue = const Me(id: me, name: 'Member')
        ..statusValue = statusWithHome
        ..peerList = [
          const Peer(id: homeMb, name: 'home', up: true),
          const Peer(id: relayMb, name: 'relay', up: true),
        ]
        ..convs = [
          conv(
            'c_member',
            'Family',
            members: const [bob, me],
            isAdmin: false,
            mailboxes: const [homeMb, relayMb],
          ),
          conv(
            'c_member_empty',
            'Off-grid member',
            members: const [bob, me],
            isAdmin: false,
            hasMailbox: false,
            mailboxes: const [],
          ),
          conv(
            'c_closed',
            'Archived',
            members: const [me, bob],
            isAdmin: true,
            closed: true,
            mailboxes: const [homeMb],
          ),
        ];

      await tester.pumpWidget(_harness(f, const MembersScreen(id: 'c_member')));
      await tester.pumpAndSettle();

      expect(
        find.text('2 mailboxes · home (home server) +1 more'),
        findsOneWidget,
      );

      await tester.tap(find.byKey(const Key('mailboxes tile')));
      await tester.pumpAndSettle();

      expect(find.byKey(const ValueKey('mailbox $homeMb')), findsOneWidget);
      expect(find.byKey(const ValueKey('mailbox $relayMb')), findsOneWidget);
      expect(find.text('Primary'), findsOneWidget);
      expect(find.byKey(const Key('add mailbox')), findsNothing);
      expect(find.byKey(const Key('sync mailboxes')), findsNothing);
      expect(
        find.byKey(const ValueKey('mailbox remove $homeMb')),
        findsNothing,
      );
      expect(find.byKey(const ValueKey('mailbox up $relayMb')), findsNothing);

      // Tapping copies the full mailbox node ID.
      await tester.tap(find.byKey(const ValueKey('mailbox $homeMb')));
      await tester.pumpAndSettle();
      expect(copied, [homeMb]);

      // Member off-grid empty state explains only admin can add a mailbox.
      await tester.pumpWidget(
        KeyedSubtree(
          key: const ValueKey('member empty harness'),
          child: _harness(f, const GroupMailboxesScreen(id: 'c_member_empty')),
        ),
      );
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Only the group admin can add a mailbox'),
        findsOneWidget,
      );

      // Closed group admin is also read-only.
      await tester.pumpWidget(
        KeyedSubtree(
          key: const ValueKey('closed harness'),
          child: _harness(f, const GroupMailboxesScreen(id: 'c_closed')),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('mailbox $homeMb')), findsOneWidget);
      expect(find.byKey(const Key('add mailbox')), findsNothing);
      expect(
        find.byKey(const ValueKey('mailbox remove $homeMb')),
        findsNothing,
      );
    },
  );

  testWidgets('admin adds via suggestion and manual ID, validates inputs, reorders up/down, '
      'syncs, and removes with destructive confirmation', (tester) async {
    final f = FakeFacade()
      ..meValue = const Me(id: me, name: 'Admin')
      ..statusValue = statusWithHome
      ..peerList = [
        const Peer(id: homeMb, name: 'home', up: true),
        const Peer(id: relayMb, name: 'relay', up: true),
        const Peer(id: bob, name: 'Bob', up: true),
      ]
      ..convs = [
        conv(
          tag,
          'Team',
          members: const [me, bob],
          isAdmin: true,
          mailboxes: const [homeMb],
        ),
      ];

    await tester.pumpWidget(_harness(f, const GroupMailboxesScreen(id: tag)));
    await tester.pumpAndSettle();

    // With only 1 mailbox, reorder arrows are omitted to save horizontal space.
    expect(find.byKey(const ValueKey('mailbox up $homeMb')), findsNothing);
    expect(find.byKey(const ValueKey('mailbox down $homeMb')), findsNothing);

    // Open Add mailbox dialog: homeMb (already listed) and bob (active member)
    // must NOT be suggested; relayMb IS suggested.
    await tester.tap(find.byKey(const Key('add mailbox')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const ValueKey('suggest mailbox $relayMb')),
      findsOneWidget,
    );
    expect(find.byKey(const ValueKey('suggest mailbox $homeMb')), findsNothing);
    expect(find.byKey(const ValueKey('suggest mailbox $bob')), findsNothing);

    // Validation errors: empty, invalid hex, self (uppercase), active member, duplicate.
    await tester.tap(find.byKey(const Key('confirm add mailbox')));
    await tester.pumpAndSettle();
    expect(find.text('Enter a 32-character hex node ID'), findsOneWidget);

    await tester.enterText(find.byKey(const Key('mailbox id field')), 'abc');
    await tester.tap(find.byKey(const Key('confirm add mailbox')));
    await tester.pumpAndSettle();
    expect(
      find.text('Node ID must be 32 hexadecimal characters'),
      findsOneWidget,
    );

    await tester.enterText(
      find.byKey(const Key('mailbox id field')),
      me.toUpperCase(),
    );
    await tester.tap(find.byKey(const Key('confirm add mailbox')));
    await tester.pumpAndSettle();
    expect(find.text('This device cannot be a group mailbox'), findsOneWidget);

    await tester.enterText(
      find.byKey(const Key('mailbox id field')),
      bob.toUpperCase(),
    );
    await tester.tap(find.byKey(const Key('confirm add mailbox')));
    await tester.pumpAndSettle();
    expect(
      find.text('Group members cannot be listed as mailboxes'),
      findsOneWidget,
    );

    await tester.enterText(
      find.byKey(const Key('mailbox id field')),
      homeMb.toUpperCase(),
    );
    await tester.tap(find.byKey(const Key('confirm add mailbox')));
    await tester.pumpAndSettle();
    expect(find.text('Mailbox is already listed'), findsOneWidget);

    // Pick suggested relayMb and add it.
    await tester.tap(find.byKey(const ValueKey('suggest mailbox $relayMb')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('confirm add mailbox')));
    await tester.pumpAndSettle();

    expect(f.calls.last, 'setGroupMailboxes $tag $homeMb,$relayMb');
    expect(find.byKey(const ValueKey('mailbox $relayMb')), findsOneWidget);

    // Top item's Move up is disabled; bottom item's Move down is disabled.
    expect(
      tester
          .widget<IconButton>(find.byKey(const ValueKey('mailbox up $homeMb')))
          .onPressed,
      isNull,
    );
    expect(
      tester
          .widget<IconButton>(
            find.byKey(const ValueKey('mailbox down $relayMb')),
          )
          .onPressed,
      isNull,
    );

    // Add a third mailbox manually (uppercase + spaces normalized).
    await tester.tap(find.byKey(const Key('add mailbox')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('mailbox id field')),
      '  ${customMb.toUpperCase()}  ',
    );
    await tester.tap(find.byKey(const Key('confirm add mailbox')));
    await tester.pumpAndSettle();
    expect(f.calls.last, 'setGroupMailboxes $tag $homeMb,$relayMb,$customMb');

    // Unknown mailbox shows shortId once (not duplicated in subtitle).
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('mailbox $customMb')),
        matching: find.text(shortId(customMb)),
      ),
      findsOneWidget,
    );

    // Reorder: move relayMb up to primary, then move relayMb down.
    await tester.tap(find.byKey(const ValueKey('mailbox up $relayMb')));
    await tester.pumpAndSettle();
    expect(f.calls.last, 'setGroupMailboxes $tag $relayMb,$homeMb,$customMb');

    await tester.tap(find.byKey(const ValueKey('mailbox down $relayMb')));
    await tester.pumpAndSettle();
    expect(f.calls.last, 'setGroupMailboxes $tag $homeMb,$relayMb,$customMb');

    // Trigger explicit Retry join & sync.
    await tester.tap(find.byKey(const Key('sync mailboxes')));
    await tester.pumpAndSettle();
    expect(f.calls.last, 'refreshGroupMailboxes $tag');
    expect(
      find.text('Retry queued — waiting for mailbox confirmation'),
      findsOneWidget,
    );

    // Remove customMb: cancel does nothing, confirm removes.
    await tester.tap(find.byKey(const ValueKey('mailbox remove $customMb')));
    await tester.pumpAndSettle();
    expect(
      find.textContaining('deletes its stored message log'),
      findsOneWidget,
    );
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(f.calls.last, 'refreshGroupMailboxes $tag');

    await tester.tap(find.byKey(const ValueKey('mailbox remove $customMb')));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, 'Remove'));
    await tester.pumpAndSettle();
    expect(f.calls.last, 'setGroupMailboxes $tag $homeMb,$relayMb');

    // Remove relayMb, then remove last mailbox (homeMb) verifying off-grid warning.
    await tester.tap(find.byKey(const ValueKey('mailbox remove $relayMb')));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, 'Remove'));
    await tester.pumpAndSettle();
    expect(f.calls.last, 'setGroupMailboxes $tag $homeMb');

    await tester.tap(find.byKey(const ValueKey('mailbox remove $homeMb')));
    await tester.pumpAndSettle();
    expect(
      find.textContaining('media attachments cannot be sent'),
      findsOneWidget,
    );
    await tester.tap(find.widgetWithText(FilledButton, 'Remove'));
    await tester.pumpAndSettle();
    expect(f.calls.last, 'setGroupMailboxes $tag');
    expect(find.byKey(const Key('no mailboxes state')), findsOneWidget);
  });

  testWidgets(
    'mid-dialog JoinRefused update is preserved when confirming Add or Remove',
    (tester) async {
      final f = FakeFacade()
        ..meValue = const Me(id: me, name: 'Admin')
        ..statusValue = statusWithHome
        ..convs = [
          conv(
            tag,
            'Team',
            members: const [me, bob],
            isAdmin: true,
            mailboxes: const [homeMb, relayMb],
          ),
        ];

      await tester.pumpWidget(_harness(f, const GroupMailboxesScreen(id: tag)));
      await tester.pumpAndSettle();

      // Open Add dialog, then simulate JoinRefused dropping relayMb mid-dialog.
      await tester.tap(find.byKey(const Key('add mailbox')));
      await tester.pumpAndSettle();
      f.convs = [
        conv(
          tag,
          'Team',
          members: const [me, bob],
          isAdmin: true,
          mailboxes: const [homeMb],
        ),
      ];
      f.tick();
      await tester.pumpAndSettle();

      await tester.enterText(
        find.byKey(const Key('mailbox id field')),
        customMb,
      );
      await tester.tap(find.byKey(const Key('confirm add mailbox')));
      await tester.pumpAndSettle();

      // Must NOT resurrect dropped relayMb!
      expect(f.calls.last, 'setGroupMailboxes $tag $homeMb,$customMb');

      // Open Remove dialog for homeMb while customMb is dropped mid-dialog.
      await tester.tap(find.byKey(const ValueKey('mailbox remove $homeMb')));
      await tester.pumpAndSettle();
      f.convs = [
        conv(
          tag,
          'Team',
          members: const [me, bob],
          isAdmin: true,
          mailboxes: const [homeMb],
        ),
      ];
      f.tick();
      await tester.pumpAndSettle();

      await tester.tap(find.widgetWithText(FilledButton, 'Remove'));
      await tester.pumpAndSettle();
      expect(f.calls.last, 'setGroupMailboxes $tag');
    },
  );

  testWidgets('backend errors show SnackBar and suppress sync confirmation', (
    tester,
  ) async {
    final f = FakeFacade()
      ..meValue = const Me(id: me, name: 'Admin')
      ..statusValue = statusWithHome
      ..onRefreshGroupMailboxes = (_) {
        throw Exception('revocation limit reached');
      }
      ..onSetGroupMailboxes = (_, _) {
        throw Exception('revocation limit reached');
      }
      ..convs = [
        conv(
          tag,
          'Team',
          members: const [me, bob],
          isAdmin: true,
          mailboxes: const [homeMb],
        ),
      ];

    await tester.pumpWidget(_harness(f, const GroupMailboxesScreen(id: tag)));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('sync mailboxes')));
    await tester.pumpAndSettle();
    expect(
      find.text('Retry queued — waiting for mailbox confirmation'),
      findsNothing,
    );
    expect(find.textContaining('revocation limit reached'), findsOneWidget);

    await tester.tap(find.byKey(const Key('add mailbox')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('mailbox id field')), customMb);
    await tester.tap(find.byKey(const Key('confirm add mailbox')));
    await tester.pumpAndSettle();
    expect(find.textContaining('revocation limit reached'), findsOneWidget);
  });

  testWidgets(
    'narrow mobile screen (320x568) with 1.5x text scale renders without overflow',
    (tester) async {
      tester.view.physicalSize = const Size(320, 568);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final f = FakeFacade()
        ..meValue = const Me(id: me, name: 'Admin')
        ..statusValue = statusWithHome
        ..peerList = [
          const Peer(id: homeMb, name: 'home-server-primary', up: true),
          const Peer(id: relayMb, name: 'backup-relay-node', up: true),
        ]
        ..convs = [
          conv(
            tag,
            'Team',
            members: const [me, bob],
            isAdmin: true,
            mailboxes: const [homeMb, relayMb],
          ),
        ];

      await tester.pumpWidget(
        _harness(f, const GroupMailboxesScreen(id: tag), textScale: 1.5),
      );
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets('add mailbox is disabled once 8 mailboxes are listed', (
    tester,
  ) async {
    final eight = [
      for (var i = 1; i <= 8; i++) i.toRadixString(16).padLeft(2, '0') * 16,
    ];
    final f = FakeFacade()
      ..meValue = const Me(id: me, name: 'Admin')
      ..convs = [
        conv(tag, 'Full', members: const [me], isAdmin: true, mailboxes: eight),
      ];

    await tester.pumpWidget(_harness(f, const GroupMailboxesScreen(id: tag)));
    await tester.pumpAndSettle();

    await tester.scrollUntilVisible(find.byKey(const Key('add mailbox')), 200);
    expect(find.text('Maximum of 8 mailboxes reached'), findsOneWidget);
    final tile = tester.widget<ListTile>(find.byKey(const Key('add mailbox')));
    expect(tile.enabled, isFalse);
  });

  testWidgets(
    'admin sees Confirmed, Pending confirmation, and Unreachable status chips, plus full-refused card with Dismiss',
    (tester) async {
      final f = FakeFacade()
        ..meValue = const Me(id: me, name: 'Admin')
        ..statusValue = statusWithHome
        ..peerList = const [
          Peer(id: homeMb, name: 'home', up: true),
          Peer(id: relayMb, name: 'relay', up: true),
          Peer(id: customMb, name: 'down-relay', up: false),
        ]
        ..convs = [
          conv(
            tag,
            'Team',
            members: const [me, bob],
            isAdmin: true,
            mailboxes: const [homeMb, relayMb, customMb],
            unconfirmedMailboxes: const [relayMb, customMb],
            fullRefusedMailboxes: const [homeMb],
          ),
        ];

      await tester.pumpWidget(_harness(f, const GroupMailboxesScreen(id: tag)));
      await tester.pumpAndSettle();

      // Full-refused warning card at top names the removed mailbox and dismisses cleanly.
      expect(find.byKey(const Key('mailbox full notice')), findsOneWidget);
      expect(
        find.text('home (home server) was full and removed from this chat'),
        findsOneWidget,
      );

      // Per-mailbox status chips reflect confirmed, pending (auto-retrying), and unreachable.
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('mailbox status $homeMb')),
          matching: find.text('Confirmed'),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('mailbox status $relayMb')),
          matching: find.text('Pending confirmation'),
        ),
        findsOneWidget,
      );
      expect(find.text('Retrying automatically'), findsOneWidget);
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('mailbox status $customMb')),
          matching: find.text('Unreachable'),
        ),
        findsOneWidget,
      );

      // Dismissing full-refused notice calls facade and removes card.
      await tester.tap(find.byKey(const Key('dismiss mailbox full notice')));
      await tester.pumpAndSettle();
      expect(f.calls, contains('dismissMailboxFullNotices $tag'));
      expect(find.byKey(const Key('mailbox full notice')), findsNothing);

      // Going completely offline marks reachable unconfirmed mailbox as Unreachable.
      f.statusValue = const Status(
        issuer: homeMb,
        canInvite: true,
        linksUp: [],
        held: [],
        dropped: [],
        interfaces: [],
      );
      f.tick();
      await tester.pumpAndSettle();
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('mailbox status $relayMb')),
          matching: find.text('Unreachable'),
        ),
        findsOneWidget,
      );
      // Confirmed mailbox stays Confirmed even while offline.
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('mailbox status $homeMb')),
          matching: find.text('Confirmed'),
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets('off-grid empty mailbox sync still shows Mailbox sync sent', (
    tester,
  ) async {
    final f = FakeFacade()
      ..meValue = const Me(id: me, name: 'Admin')
      ..statusValue = statusWithHome
      ..convs = [
        conv(
          tag,
          'Off-grid',
          members: const [me, bob],
          isAdmin: true,
          hasMailbox: false,
          mailboxes: const [],
        ),
      ];

    await tester.pumpWidget(_harness(f, const GroupMailboxesScreen(id: tag)));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('sync mailboxes')));
    await tester.pumpAndSettle();
    expect(find.text('Mailbox sync sent'), findsOneWidget);
  });
}
