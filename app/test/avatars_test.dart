import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tycus/facade.dart';
import 'package:tycus/providers.dart';
import 'package:tycus/ui/avatars.dart';
import 'package:tycus/ui/conversation.dart';
import 'package:tycus/ui/home.dart';

import 'fake_facade.dart';

const _me = 'aa11bb22cc33dd44';
const _joined = Status(
  issuer: 'ff00ff00ff00ff00',
  canInvite: false,
  linksUp: ['ff00ff00ff00ff00'],
  held: [],
  dropped: [],
  interfaces: [],
);

Widget _harness(FakeFacade f, Widget child) => ProviderScope(
  retry: (_, _) => null,
  overrides: [facadeProvider.overrideWithValue(f)],
  child: MaterialApp(home: child),
);

void main() {
  test(
    'groupNameProblem allows empty and <= 64 UTF-8 bytes; rejects controls/overlong',
    () {
      expect(groupNameProblem(''), isNull);
      expect(groupNameProblem('   '), isNull);
      expect(groupNameProblem('Field Ops'), isNull);
      expect(groupNameProblem('a' * 64), isNull);
      expect(groupNameProblem('a' * 65), 'At most 64 bytes');
      // 17 × 4-byte emoji = 68 UTF-8 bytes > 64.
      expect(groupNameProblem('🏕' * 17), 'At most 64 bytes');
      expect(groupNameProblem('line\nbreak'), 'No control characters');
      expect(groupNameProblem('tab\there'), 'No control characters');
    },
  );

  test('convTitle shows "New conversation" when solo and unnamed', () {
    expect(
      convTitle(conv('c1', '', members: const [_me]), me: _me),
      'New conversation',
    );
  });

  testWidgets(
    'ConversationAvatar renders single peer, stacked group, named initial, custom emoji/icon, and unknown fallback',
    (tester) async {
      const me = Me(id: _me, name: 'Me');
      const names = {'b1': 'Bob', 'c1': 'Carol'};

      final dm = conv('dm', '', members: const [_me, 'b1']);
      final unnamedGroup = conv('ug', '', members: const [_me, 'b1', 'c1']);
      final namedGroup = conv(
        'ng',
        'Field Ops',
        members: const [_me, 'b1', 'c1'],
      );
      final iconGroup = conv(
        'ig',
        'Radio Net',
        avatar: const GroupAvatar(color: 2, icon: 4),
        members: const [_me, 'b1', 'c1'],
      );
      final emojiGroup = conv(
        'eg',
        'Camp',
        avatar: const GroupAvatar(color: 6, emoji: '🏕️'),
        members: const [_me, 'b1', 'c1'],
      );
      final futureGroup = conv(
        'fg',
        'Future',
        avatar: const GroupAvatar(color: 99, icon: 250),
        members: const [_me, 'b1', 'c1'],
      );

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: Row(
              children: [
                ConversationAvatar(dm, names: names, me: me),
                ConversationAvatar(unnamedGroup, names: names, me: me),
                ConversationAvatar(namedGroup, names: names, me: me),
                ConversationAvatar(iconGroup, names: names, me: me),
                ConversationAvatar(emojiGroup, names: names, me: me),
                ConversationAvatar(futureGroup, names: names, me: me),
              ],
            ),
          ),
        ),
      );

      expect(find.byKey(const ValueKey('peer avatar dm')), findsOneWidget);
      expect(find.byKey(const ValueKey('stacked avatar ug')), findsOneWidget);
      // Named group without custom avatar shows its single initial, not stacked.
      expect(find.byKey(const ValueKey('stacked avatar ng')), findsNothing);
      expect(find.byKey(const ValueKey('custom avatar ig')), findsOneWidget);
      expect(find.byIcon(Icons.cell_tower), findsOneWidget);
      expect(find.byKey(const ValueKey('custom avatar eg')), findsOneWidget);
      expect(find.text('🏕️'), findsOneWidget);
      // Unrecognized icon/color IDs degrade gracefully to the group's initial.
      expect(find.byKey(const ValueKey('custom avatar fg')), findsOneWidget);
      expect(find.text('F'), findsNWidgets(2)); // Field Ops + Future
    },
  );

  testWidgets('creating an unnamed 1:1 conversation works with blank name', (
    tester,
  ) async {
    final f = FakeFacade()..statusValue = _joined;
    await tester.pumpWidget(_harness(f, const Home()));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('start or join')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('new conversation')));
    await tester.pumpAndSettle();

    // Create button is enabled even when the name is left blank.
    await tester.tap(find.byKey(const Key('save group meta')));
    await tester.pumpAndSettle();
    expect(f.calls.last, 'create');
    expect(find.byType(ConversationScreen), findsOneWidget);
  });

  testWidgets('creating a post-quantum group', (tester) async {
    final f = FakeFacade()..statusValue = _joined;
    await tester.pumpWidget(_harness(f, const Home()));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('start or join')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('new conversation')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('group name field')), 'Trio');
    await tester.ensureVisible(find.byKey(const Key('post-quantum')));
    await tester.tap(find.byKey(const Key('post-quantum')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('save group meta')));
    await tester.pumpAndSettle();
    expect(f.calls.last, 'create Trio pq');
  });

  for (final (postQuantum, type) in [
    (true, 'Post-quantum encryption, up to 8 people'),
    (false, 'Standard encryption'),
  ]) {
    testWidgets('members screen says "$type"; editing offers no other', (
      tester,
    ) async {
      final f = FakeFacade()
        ..statusValue = _joined
        ..convs = [conv('c1', 'Team', postQuantum: postQuantum)];
      await tester.pumpWidget(_harness(f, const MembersScreen(id: 'c1')));
      await tester.pumpAndSettle();
      expect(find.text(type), findsOneWidget);
      await tester.tap(find.byKey(const Key('edit group meta')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('group name field')), findsOneWidget);
      expect(find.byKey(const Key('post-quantum')), findsNothing);
    });
  }

  testWidgets('creating a group with searchable emoji picker and colour', (
    tester,
  ) async {
    final f = FakeFacade()..statusValue = _joined;
    await tester.pumpWidget(_harness(f, const Home()));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('start or join')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('new conversation')));
    await tester.pumpAndSettle();

    await tester.enterText(
      find.byKey(const Key('group name field')),
      'North Ridge',
    );
    await tester.tap(find.byKey(const Key('pick avatar emoji')));
    await tester.pumpAndSettle();
    // Search by keyword filters the grid without truncating input.
    await tester.enterText(
      find.byKey(const Key('emoji search field')),
      'alpine',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('pick emoji 🏔️')));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const ValueKey('avatar color 3')));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('save group meta')));
    await tester.pumpAndSettle();
    expect(f.calls.last, 'create North Ridge emoji:3:🏔️');
  });

  testWidgets(
    'picker accepts any custom Unicode emoji from keyboard and colour toggles back to auto',
    (tester) async {
      final f = FakeFacade()..statusValue = _joined;
      await tester.pumpWidget(_harness(f, const Home()));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('start or join')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('new conversation')));
      await tester.pumpAndSettle();

      await tester.enterText(find.byKey(const Key('group name field')), 'Zoo');
      await tester.tap(find.byKey(const Key('pick avatar emoji')));
      await tester.pumpAndSettle();
      // Enter an emoji not in the built-in curated list.
      await tester.enterText(find.byKey(const Key('emoji search field')), '🦒');
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('use custom emoji')));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const ValueKey('avatar color 2')));
      await tester.pump();
      // Tap again to clear colour back to auto (0).
      await tester.tap(find.byKey(const ValueKey('avatar color 2')));
      await tester.pump();

      await tester.tap(find.byKey(const Key('save group meta')));
      await tester.pumpAndSettle();
      expect(f.calls.last, 'create Zoo emoji:0:🦒');
    },
  );

  testWidgets(
    'admin edits and clears group name and avatar from MembersScreen; non-admin cannot',
    (tester) async {
      final f = FakeFacade()
        ..statusValue = _joined
        ..convs = [
          conv(
            'c1',
            'Field Ops',
            isAdmin: true,
            members: const [_me, 'b1', 'c1'],
          ),
          conv('c2', 'Read Only', isAdmin: false, members: const ['b1', _me]),
        ]
        ..nameList = const [
          MemberName(id: 'b1', name: 'Bob'),
          MemberName(id: 'c1', name: 'Carol'),
        ];

      // Admin sees Edit button, picks emoji + colour.
      await tester.pumpWidget(_harness(f, const MembersScreen(id: 'c1')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('edit group meta')), findsOneWidget);

      await tester.tap(find.byKey(const Key('edit group meta')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('group name field')),
        'Basecamp',
      );
      await tester.tap(find.byKey(const Key('pick avatar emoji')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('pick emoji 🏕️')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('avatar color 6')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('save group meta')));
      await tester.pumpAndSettle();

      expect(f.calls.last, 'setGroupMeta c1 Basecamp emoji:6:🏕️');
      expect(find.text('Basecamp'), findsOneWidget);
      expect(find.text('🏕️'), findsOneWidget);

      // Admin clears name, clears emoji via "Use letter", and toggles off colour
      // -> falls back to member names + stacked avatar.
      await tester.tap(find.byKey(const Key('edit group meta')));
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('group name field')), '');
      await tester.tap(find.byKey(const Key('pick avatar emoji')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('clear emoji')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('avatar color 6')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('save group meta')));
      await tester.pumpAndSettle();

      expect(f.calls.last, 'setGroupMeta c1');
      expect(find.text('Bob, Carol'), findsOneWidget);
      expect(find.byKey(const ValueKey('stacked avatar c1')), findsOneWidget);

      // Non-admin does not see Edit button.
      await tester.pumpWidget(_harness(f, const MembersScreen(id: 'c2')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('edit group meta')), findsNothing);
    },
  );

  testWidgets('admin can edit group meta from Home long-press menu', (
    tester,
  ) async {
    final f = FakeFacade()
      ..statusValue = _joined
      ..convs = [conv('c1', 'Old Name', isAdmin: true)];

    await tester.pumpWidget(_harness(f, const Home()));
    await tester.pumpAndSettle();

    await tester.longPress(find.text('Old Name'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('edit conversation action')));
    await tester.pumpAndSettle();

    await tester.enterText(
      find.byKey(const Key('group name field')),
      'New Name',
    );
    await tester.tap(find.byKey(const Key('save group meta')));
    await tester.pumpAndSettle();

    expect(f.calls.last, 'setGroupMeta c1 New Name');
    expect(find.text('New Name'), findsOneWidget);
  });
}
