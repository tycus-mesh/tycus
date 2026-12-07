import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mobile_scanner/mobile_scanner.dart';
import 'package:tycus/facade.dart';
import 'package:tycus/providers.dart';
import 'package:tycus/ui/backup.dart' show inviteClipboardTtlSeconds;
import 'package:tycus/ui/common.dart';
import 'package:tycus/ui/conversation.dart';
import 'package:tycus/ui/network_invite.dart';

import 'fake_facade.dart';

/// [child] over [f], its shares recorded in [shared].
Widget harness(FakeFacade f, Widget child, {List<String>? shared}) =>
    ProviderScope(
      retry: (_, _) => null,
      overrides: [
        facadeProvider.overrideWithValue(f),
        shareProvider.overrideWithValue(
          (text, _, {subject}) async => shared?.add(text),
        ),
      ],
      child: MaterialApp(home: child),
    );

/// Records what is copied to the clipboard.
List<String> recordCopies(WidgetTester tester) {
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
  const me = 'aa11bb22cc33dd44';
  const bob = '0123456789abcdef0123456789abcdef';
  const cat = 'fedcba9876543210fedcba9876543210';

  testWidgets(
    'members: titled Members over the conversation; each row a name and '
    'the short id; the admin marked',
    (tester) async {
      final f = FakeFacade()
        ..convs = [
          conv('c1', 'room', members: const [me, bob, cat]),
        ]
        ..peerList = [const Peer(id: bob, name: 'bob', up: true)];
      await tester.pumpWidget(harness(f, const MembersScreen(id: 'c1')));
      await tester.pumpAndSettle();

      expect(find.text('Members'), findsOneWidget);
      expect(find.text('room'), findsOneWidget);
      expect(find.textContaining(': members'), findsNothing);

      Finder inRow(String id, String text) => find.descendant(
        of: find.byKey(ValueKey('member $id')),
        matching: find.text(text),
      );
      expect(inRow(me, 'phone (you)'), findsOneWidget);
      expect(inRow(me, shortId(me)), findsOneWidget);
      expect(inRow(bob, 'bob'), findsOneWidget);
      expect(inRow(bob, shortId(bob)), findsOneWidget);
      // No name: the short id names it, and is its id too.
      expect(inRow(cat, shortId(cat)), findsNWidgets(2));
      expect(find.text(bob), findsNothing, reason: 'never the full id');
      expect(find.text(cat), findsNothing);

      // The admin (the first member, here) only.
      expect(inRow(me, 'Admin'), findsOneWidget);
      expect(find.text('Admin'), findsOneWidget);
    },
  );

  testWidgets('admin can copy the group tag for mailbox approval', (
    tester,
  ) async {
    const tag = 'aabbccddeeff00112233445566778899';
    final copied = recordCopies(tester);
    final f = FakeFacade()..convs = [conv(tag, 'room')];
    await tester.pumpWidget(harness(f, const MembersScreen(id: tag)));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('mailboxes tile')));
    await tester.pumpAndSettle();

    expect(find.text(tag), findsOneWidget);
    await tester.tap(find.byTooltip('Copy group tag'));
    await tester.pump();
    expect(copied, [tag]);
  });

  testWidgets(
    'members: shows last active, duplicate-name admin warning, older/newer '
    'hints, and device context in Remove dialog',
    (tester) async {
      final nowS = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      const bobOld = bob;
      const bobNew = cat;
      final f = FakeFacade()
        ..nameList = const [
          MemberName(id: bobOld, name: 'Bob'),
          MemberName(id: bobNew, name: 'Bob'),
        ]
        ..convs = [
          conv(
            'c1',
            'room',
            members: const [me, bobOld, bobNew],
            memberInfo: [
              MemberInfo(id: me, lastActiveS: nowS - 30),
              MemberInfo(
                id: bobOld,
                lastActiveS: nowS - 3 * 24 * 3600 - 60,
                joinedEpoch: BigInt.from(1),
              ),
              MemberInfo(id: bobNew, joinedEpoch: BigInt.from(4)),
            ],
          ),
        ];
      await tester.pumpWidget(harness(f, const MembersScreen(id: 'c1')));
      await tester.pumpAndSettle();

      // Admin sees the duplicate-name banner.
      expect(find.byKey(const Key('duplicate members banner')), findsOneWidget);
      expect(
        find.textContaining('Multiple members share the name ‘Bob’.'),
        findsOneWidget,
      );

      Finder inRow(String id, Finder matching) =>
          find.descendant(of: find.byKey(ValueKey('member $id')), matching: matching);

      // Self row stays clean (no activity line).
      expect(inRow(me, find.textContaining('Last active')), findsNothing);
      // Older ghost shows last active + Older device; newer reinstall shows
      // No messages yet + Newer device.
      expect(
        inRow(bobOld, find.text('Last active 3d ago · Older device')),
        findsOneWidget,
      );
      expect(
        inRow(bobNew, find.text('No messages yet · Newer device')),
        findsOneWidget,
      );

      // Tapping Remove on the older Bob includes device ID and activity in the
      // confirmation dialog, and confirming removes that exact member ID.
      await tester.tap(inRow(bobOld, find.byTooltip('Remove')));
      await tester.pumpAndSettle();
      expect(
        find.textContaining(
          'Device ${shortId(bobOld)} · Last active 3d ago · Older device',
        ),
        findsOneWidget,
      );
      await tester.tap(find.widgetWithText(FilledButton, 'Remove'));
      await tester.pumpAndSettle();
      expect(f.calls, contains('remove c1 $bobOld'));
    },
  );

  testWidgets(
    'members: non-admin hides duplicate-name banner and Remove buttons',
    (tester) async {
      final nowS = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final f = FakeFacade()
        ..nameList = const [
          MemberName(id: bob, name: 'Bob'),
          MemberName(id: cat, name: 'bob'),
        ]
        ..convs = [
          conv(
            'c1',
            'room',
            isAdmin: false,
            members: const [bob, me, cat],
            memberInfo: [
              MemberInfo(id: bob, lastActiveS: nowS - 120),
              MemberInfo(id: me),
              MemberInfo(id: cat),
            ],
          ),
        ];
      await tester.pumpWidget(harness(f, const MembersScreen(id: 'c1')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('duplicate members banner')), findsNothing);
      expect(find.byTooltip('Remove'), findsNothing);
      expect(find.text('Last active 2m ago'), findsOneWidget);
      expect(find.text('No messages yet'), findsOneWidget);
    },
  );

  test('lastActiveLabel formats relative and calendar dates', () {
    final now = DateTime(2026, 11, 25, 14, 0, 0);
    expect(lastActiveLabel(DateTime(2026, 11, 25, 13, 59, 30), now), 'Last active just now');
    expect(lastActiveLabel(DateTime(2026, 11, 25, 13, 55, 0), now), 'Last active 5m ago');
    expect(lastActiveLabel(DateTime(2026, 11, 25, 11, 0, 0), now), 'Last active 3h ago');
    expect(lastActiveLabel(DateTime(2026, 11, 23, 14, 0, 0), now), 'Last active 2d ago');
    expect(lastActiveLabel(DateTime(2026, 11, 10, 14, 0, 0), now), 'Last active 10 Nov');
    expect(lastActiveLabel(DateTime(2025, 11, 10, 14, 0, 0), now), 'Last active 10 Nov 2025');
  });

  testWidgets('invite: the code; Copy copies it, Share shares it', (
    tester,
  ) async {
    final copied = recordCopies(tester);
    final shared = <String>[];
    final f = FakeFacade()..convs = [conv('c1', 'room')];
    await tester.pumpWidget(
      harness(f, const ShareScreen(id: 'c1'), shared: shared),
    );
    await tester.pumpAndSettle();

    expect(find.text('Invite to “room”'), findsOneWidget);
    expect(find.textContaining('It works for 10 minutes.'), findsOneWidget);
    expect(
      find.text('offer-c1'),
      findsNothing,
      reason: 'the code is behind Copy and Share, not printed',
    );

    await tester.tap(find.text('Copy'));
    await tester.pump();
    expect(copied, ['offer-c1']);
    expect(find.text('Invite copied'), findsOneWidget);

    await tester.tap(find.text('Share'));
    await tester.pump();
    // The bare invite: pasted back into the join field, it works.
    expect(shared, ['offer-c1']);

    // Drain the clipboard auto-clear timer before test teardown.
    await tester.pump(
      const Duration(seconds: inviteClipboardTtlSeconds + 5),
    );
  });

  for (final (postQuantum, members, full) in [
    (true, 8, true),
    (true, 7, false),
    (false, 8, false),
  ]) {
    testWidgets('invite: ${full ? 'says' : "doesn't say"} the group is full '
        '(post-quantum: $postQuantum, $members members)', (tester) async {
      final f = FakeFacade()
        ..convs = [
          conv(
            'c1',
            'room',
            members: [for (var i = 0; i < members; i++) '$i' * 32],
            postQuantum: postQuantum,
          ),
        ];
      final says = full ? findsOneWidget : findsNothing;
      await tester.pumpWidget(harness(f, const ShareScreen(id: 'c1')));
      await tester.pumpAndSettle();
      expect(find.textContaining('This group is full'), says);
      // A member who has to get back in still can.
      expect(find.text('Copy'), findsOneWidget);

      await tester.pumpWidget(
        harness(f, const NetworkInviteScreen(initialConvId: 'c1')),
      );
      await tester.pumpAndSettle();
      expect(find.textContaining('This group is full'), says);
    });
  }

  testWidgets('invite: a share that fails says so', (tester) async {
    final f = FakeFacade()..convs = [conv('c1', 'room')];
    await tester.pumpWidget(
      ProviderScope(
        retry: (_, _) => null,
        overrides: [
          facadeProvider.overrideWithValue(f),
          shareProvider.overrideWithValue(
            (_, _, {subject}) async => throw Exception('no share sheet'),
          ),
        ],
        child: const MaterialApp(home: ShareScreen(id: 'c1')),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Share'));
    await tester.pump();
    expect(find.text('Exception: no share sheet'), findsOneWidget);
  });

  testWidgets('scan: camera access off says how to allow it, or to paste', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        home: Builder(
          builder: (context) => TextButton(
            onPressed: () => Navigator.of(context).push(
              MaterialPageRoute<void>(
                builder: (_) => const Scaffold(
                  body: ScanUnavailable(
                    MobileScannerException(
                      errorCode: MobileScannerErrorCode.permissionDenied,
                    ),
                  ),
                ),
              ),
            ),
            child: const Text('open'),
          ),
        ),
      ),
    );
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();

    expect(find.text('Camera access is off'), findsOneWidget);
    expect(
      find.text('Allow it in settings to scan, or paste the invite instead.'),
      findsOneWidget,
    );
    await tester.tap(find.text('Paste instead'));
    await tester.pumpAndSettle();
    expect(find.text('Camera access is off'), findsNothing);
    expect(find.text('open'), findsOneWidget, reason: 'back to paste');
  });

  testWidgets('scan: another camera error says to paste', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: Scaffold(
          body: ScanUnavailable(
            MobileScannerException(
              errorCode: MobileScannerErrorCode.unsupported,
            ),
          ),
        ),
      ),
    );
    expect(find.text("The camera can't be used"), findsOneWidget);
    expect(find.text('Paste the invite instead.'), findsOneWidget);
  });

  testWidgets('scan: the frame and its hint draw over the camera', (
    tester,
  ) async {
    await tester.pumpWidget(
      const MaterialApp(home: Scaffold(body: ScanFrame())),
    );
    expect(find.text('Point the camera at the QR code'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}
