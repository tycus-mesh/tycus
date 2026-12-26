import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tycus/facade.dart';
import 'package:tycus/media.dart';
import 'package:tycus/providers.dart';
import 'package:tycus/ui/app.dart';
import 'package:tycus/ui/common.dart';
import 'package:tycus/ui/conversation.dart';
import 'package:tycus/ui/connections.dart';
import 'package:tycus/ui/home.dart';
import 'package:tycus/ui/settings.dart';

import 'fake_facade.dart';

const joined = Status(
  issuer: 'ff00ff00ff00ff00',
  canInvite: false,
  linksUp: ['ff00ff00ff00ff00'],
  held: [],
  dropped: [],
  interfaces: [],
);

Widget harness(
  FakeFacade f,
  Widget child, {
  NetConnectivity? connectivity,
}) => ProviderScope(
  retry: (_, _) => null,
  overrides: [
    facadeProvider.overrideWithValue(f),
    // No node.conf here: the first run, which asks for a name.
    dataDirProvider.overrideWith((_) async => '/nonexistent/tycus-test'),
    netConnectivityProvider.overrideWithValue(
      connectivity ?? _FakeNetConnectivity(NetworkKind.wifi),
    ),
  ],
  child: MaterialApp(home: child),
);

/// The clipboard holds [text] (null: empty) for the rest of the test.
void setClipboard(WidgetTester tester, String? text) {
  tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
    SystemChannels.platform,
    (call) async => call.method == 'Clipboard.getData'
        ? (text == null ? null : {'text': text})
        : null,
  );
  addTearDown(
    () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      null,
    ),
  );
}

/// Taps onboarding's Paste with [text] on the clipboard.
Future<void> pasteInvitation(WidgetTester tester, String text) async {
  setClipboard(tester, text);
  await tester.tap(find.byKey(const Key('paste invitation')));
  await tester.pumpAndSettle();
}

void main() {
  test('an error from app-core reads by its kind; other, by its detail', () {
    AppError e(ErrorKind k) => AppError(kind: k, detail: 'the detail');
    expect(
      errorText(e(ErrorKind.notStarted)),
      'Tycus is still starting. Try again in a moment.',
    );
    expect(errorText(e(ErrorKind.notJoined)), 'Join a network first.');
    expect(
      errorText(e(ErrorKind.invalidInvitation)),
      "That invitation isn't valid. Check you copied all of it.",
    );
    expect(
      errorText(e(ErrorKind.issuerUnreachable)),
      "Joined the network, but home can't be reached right now, so the "
      "conversation wasn't joined. Try the invitation again later.",
    );
    expect(errorText(e(ErrorKind.other)), 'the detail');
    expect(errorDetail(e(ErrorKind.notJoined)), 'the detail');
    expect(errorText(Exception('x')), 'Exception: x');
  });

  testWidgets('first run: name, then join by pasting an invitation', (
    tester,
  ) async {
    final f = FakeFacade();
    f.onJoin = (_) => f.statusValue = joined;
    await tester.pumpWidget(harness(f, const Startup()));
    await tester.pumpAndSettle();

    // A welcome: what the app is, then the name.
    expect(find.byKey(const Key('logo')), findsOneWidget);
    expect(find.text('Welcome to Tycus'), findsOneWidget);
    expect(
      find.text('Messages that get through, over the internet or by radio.'),
      findsOneWidget,
    );
    expect(find.text('Shown to others in conversations'), findsOneWidget);
    await tester.enterText(find.byKey(const Key('name')), 'phone');
    await tester.tap(find.text('Start'));
    await tester.pumpAndSettle();
    expect(f.calls, ['start phone']);
    expect(find.byType(Onboarding), findsOneWidget);
    // Onboarding leads with joining: the device's ID is in Settings.
    expect(find.text('Join a network'), findsOneWidget);
    expect(
      find.text('Scan the invitation from your home node, or paste it.'),
      findsOneWidget,
    );
    expect(find.text('aa11bb22cc33dd44'), findsNothing);
    expect(find.text('Device ID'), findsNothing);

    await pasteInvitation(tester, '  tok123 ');
    expect(f.calls.last, 'join tok123');
    expect(find.byType(Onboarding), findsNothing);
    expect(find.byType(ConversationList), findsOneWidget);
  });

  testWidgets('a display name allows spaces and refuses over 32 bytes', (
    tester,
  ) async {
    final f = FakeFacade();
    await tester.pumpWidget(harness(f, const Startup()));
    await tester.pumpAndSettle();
    Finder start() => find.widgetWithText(FilledButton, 'Start');
    String? error() => tester
        .widget<TextField>(find.byKey(const Key('name')))
        .decoration!
        .errorText;

    // Over 32 bytes is refused; Start is disabled.
    await tester.enterText(find.byKey(const Key('name')), 'a' * 33);
    await tester.pump();
    expect(error(), 'At most 32 bytes');
    expect(tester.widget<FilledButton>(start()).onPressed, isNull);
    await tester.testTextInput.receiveAction(TextInputAction.done);
    await tester.pumpAndSettle();
    expect(f.calls, isEmpty);

    // Display names with spaces and punctuation are accepted and trimmed.
    await tester.enterText(find.byKey(const Key('name')), "  Ana's Pixel ");
    await tester.pump();
    expect(error(), isNull);
    await tester.tap(start());
    await tester.pumpAndSettle();
    expect(f.calls, ["start Ana's Pixel"]);
  });

  test(
    'nameProblem: spaces allowed, over 32 UTF-8 bytes or controls refused',
    () {
      expect(nameProblem('phone'), isNull);
      expect(nameProblem('  phone\n'), isNull);
      expect(nameProblem(''), isNull);
      expect(nameProblem("Ana's Pixel"), isNull);
      expect(nameProblem('phone#1'), isNull);
      expect(nameProblem('a' * 32), isNull);
      expect(nameProblem('a' * 33), 'At most 32 bytes');
      // 9 × 4-byte emoji = 36 UTF-8 bytes > 32.
      expect(nameProblem('😀' * 9), 'At most 32 bytes');
      expect(nameProblem('my\tphone'), 'No control characters');
      expect(nameProblem('my\nphone'), 'No control characters');
    },
  );

  testWidgets('a change tick keeps onboarding, with no spinner', (
    tester,
  ) async {
    final f = FakeFacade();
    await tester.pumpWidget(harness(f, const Home()));
    await tester.pumpAndSettle();
    f.tick();
    await tester.pump();
    expect(find.byType(CircularProgressIndicator), findsNothing);
    expect(find.byType(Onboarding), findsOneWidget);
  });

  testWidgets('paste with nothing copied says so and joins nothing', (
    tester,
  ) async {
    final f = FakeFacade();
    await tester.pumpWidget(harness(f, const Home()));
    await tester.pumpAndSettle();
    setClipboard(tester, null);
    await tester.tap(find.byKey(const Key('paste invitation')));
    await tester.pumpAndSettle();
    expect(find.text('Copy the invitation first.'), findsOneWidget);
    expect(f.calls.where((c) => c.startsWith('join')), isEmpty);
  });

  testWidgets('a failed join shows its error and stays on onboarding', (
    tester,
  ) async {
    final f = FakeFacade();
    f.onJoin = (_) => throw Exception('no route to issuer');
    await tester.pumpWidget(harness(f, const Home()));
    await tester.pumpAndSettle();
    await pasteInvitation(tester, 'tok');
    expect(find.textContaining('no route to issuer'), findsOneWidget);
    expect(find.byType(Onboarding), findsOneWidget);
  });

  testWidgets('a failed join of a known kind: plain words, then the detail', (
    tester,
  ) async {
    final f = FakeFacade();
    f.onJoin = (_) => throw const AppError(
      kind: ErrorKind.invalidInvitation,
      detail: "the invitation's conversation offer isn't valid",
    );
    await tester.pumpWidget(harness(f, const Home()));
    await tester.pumpAndSettle();
    await pasteInvitation(tester, 'tok');
    expect(
      find.text(
        "That invitation isn't valid. Check you copied all of it.\n"
        "the invitation's conversation offer isn't valid",
      ),
      findsOneWidget,
    );
  });

  testWidgets('list shows members and problems, and refreshes on a tick', (
    tester,
  ) async {
    final f = FakeFacade()
      ..statusValue = joined
      ..convs = [
        conv('c1', 'room', members: ['aa11bb22cc33dd44', 'b', 'c']),
        conv('c2', 'quiet', notDelivered: 2, outOfSync: true, leaving: true),
      ];
    await tester.pumpWidget(harness(f, const Home()));
    await tester.pumpAndSettle();
    expect(find.text('room'), findsOneWidget);
    expect(find.text('3 members'), findsOneWidget);
    // Problems replace the preview, in one line.
    expect(
      find.text('2 not delivered · Out of sync · Leaving'),
      findsOneWidget,
    );

    f.convs = [...f.convs, conv('c3', 'new one')];
    f.tick();
    await tester.pumpAndSettle();
    expect(find.text('new one'), findsOneWidget);
  });

  testWidgets('the Connections button is badged only while something is '
      'wrong: offline, a failed sync, actions not sent', (tester) async {
    final f = FakeFacade()..statusValue = joined;
    await tester.pumpWidget(harness(f, const Home()));
    await tester.pumpAndSettle();
    bool badged() => tester
        .widget<Badge>(find.byKey(const Key('connections badge')))
        .isLabelVisible;
    expect(badged(), isFalse);

    for (final wrong in const [
      Status(
        issuer: 'ff00ff00ff00ff00',
        canInvite: false,
        linksUp: [],
        held: [],
        dropped: [],
        interfaces: [],
      ),
      Status(
        issuer: 'ff00ff00ff00ff00',
        canInvite: false,
        linksUp: ['ff00ff00ff00ff00'],
        held: [],
        syncError: 'timed out',
        dropped: [],
        interfaces: [],
      ),
      Status(
        issuer: 'ff00ff00ff00ff00',
        canInvite: false,
        linksUp: ['ff00ff00ff00ff00'],
        held: ['no route'],
        dropped: [],
        interfaces: [],
      ),
    ]) {
      f.statusValue = wrong;
      f.tick();
      await tester.pumpAndSettle();
      expect(badged(), isTrue, reason: '$wrong');
    }

    // A drop is history, not a current problem.
    f.statusValue = const Status(
      issuer: 'ff00ff00ff00ff00',
      canInvite: false,
      linksUp: ['ff00ff00ff00ff00'],
      held: [],
      dropped: ['bad epoch'],
      interfaces: [],
    );
    f.tick();
    await tester.pumpAndSettle();
    expect(badged(), isFalse);
  });

  testWidgets('conversation shows delivery states; tap retries', (
    tester,
  ) async {
    final f = FakeFacade()
      ..statusValue = joined
      ..convs = [
        conv('c1', 'room', members: ['aa11bb22cc33dd44', 'bob1', 'cat1']),
      ]
      ..peerList = [const Peer(id: 'bob1', name: 'bob', up: true)]
      ..histories = {
        'c1': const [
          Message(
            from: 'bob1',
            mine: false,
            id: 'm0',
            text: 'hi',
            atS: 0,
            originTag: 'c1',
            reactions: [],
          ),
          Message(
            from: 'me',
            mine: true,
            id: 'm1',
            text: 'one',
            atS: 0,
            delivery: 'sent',
            originTag: 'c1',
            reactions: [],
          ),
          Message(
            from: 'me',
            mine: true,
            id: 'm2',
            text: 'two',
            atS: 0,
            delivery: 'pending',
            originTag: 'c1',
            reactions: [],
          ),
          Message(
            from: 'me',
            mine: true,
            id: 'm3',
            text: 'three',
            atS: 0,
            delivery: 'delivered',
            originTag: 'c1',
            reactions: [],
          ),
          Message(
            from: 'me',
            mine: true,
            id: 'm4',
            text: 'four',
            atS: 0,
            delivery: 'stored',
            originTag: 'c1',
            reactions: [],
          ),
          Message(
            from: 'me',
            mine: true,
            id: 'm5',
            text: 'five',
            atS: 0,
            delivery: 'not_delivered',
            originTag: 'c1',
            reactions: [],
          ),
        ],
      };
    await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
    await tester.pumpAndSettle();
    expect(find.text('bob'), findsOneWidget);
    for (final s in [
      'Sent to the group',
      'Sending…',
      'Delivered',
      'Saved at home',
    ]) {
      expect(find.text(s), findsOneWidget);
    }
    // Tapping a delivered message does nothing; a not-delivered one retries.
    await tester.tap(find.text('three'));
    await tester.pumpAndSettle();
    expect(f.calls, isEmpty);
    await tester.tap(find.text('Not delivered · Tap to retry'));
    await tester.pumpAndSettle();
    expect(f.calls, ['retry c1 m5']);

    await tester.enterText(find.byKey(const Key('compose')), 'hello');
    await tester.pump(); // Send turns on with text.
    await tester.tap(find.byTooltip('Send'));
    await tester.pumpAndSettle();
    expect(f.calls.sublist(f.calls.length - 2), [
      'send c1 hello',
      'markRead c1',
    ], reason: 'sending marks it read');
  });

  testWidgets('leave asks first; cancel does nothing, confirm leaves', (
    tester,
  ) async {
    final f = FakeFacade()
      ..statusValue = joined
      ..convs = [conv('c1', 'room', isAdmin: false)];
    await tester.pumpWidget(harness(f, const MembersScreen(id: 'c1')));
    await tester.pumpAndSettle();

    await tester.tap(find.text('Leave'));
    await tester.pumpAndSettle();
    expect(find.text('Leave “room”?'), findsOneWidget);
    expect(find.text("You won't get its messages any more."), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(f.calls, isEmpty);

    await tester.tap(find.text('Leave'));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, 'Leave'));
    await tester.pumpAndSettle();
    expect(f.calls, ['leave c1']);
  });

  testWidgets('admin sees Delete conversation (not Leave) and pops to home', (
    tester,
  ) async {
    final f = FakeFacade()
      ..statusValue = joined
      ..convs = [conv('c1', 'room', isAdmin: true)];
    await tester.pumpWidget(harness(f, const Home()));
    await tester.pumpAndSettle();

    await tester.tap(find.text('room'));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Members'));
    await tester.pumpAndSettle();

    expect(find.text('Leave'), findsNothing);
    final deleteTile = find.text('Delete conversation');
    expect(deleteTile, findsOneWidget);
    await tester.ensureVisible(deleteTile);
    await tester.pumpAndSettle();

    await tester.tap(deleteTile);
    await tester.pumpAndSettle();
    expect(find.text('Delete “room”?'), findsOneWidget);
    expect(find.textContaining('Removes all members'), findsOneWidget);
    await tester.tap(find.widgetWithText(FilledButton, 'Delete'));
    await tester.pumpAndSettle();

    expect(f.calls, contains('deleteConversation c1'));
    expect(find.byKey(const Key('no conversations')), findsOneWidget);
  });

  testWidgets('archived admin chat shows history and hides outbound actions', (
    tester,
  ) async {
    final f = FakeFacade()
      ..statusValue = joined
      ..convs = [conv('c1', 'room', isAdmin: true, closed: true)];
    await tester.pumpWidget(harness(f, const Home()));
    await tester.pumpAndSettle();

    await tester.tap(find.text('room'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Read-only history'), findsOneWidget);
    expect(find.byKey(const Key('compose')), findsNothing);
    expect(find.byTooltip('Invite to conversation'), findsNothing);
    expect(find.byKey(const Key('attach media')), findsNothing);
    await tester.tap(find.byTooltip('Members'));
    await tester.pumpAndSettle();
    expect(find.byTooltip('Remove'), findsNothing);
    await tester.tap(find.text('Delete conversation'));
    await tester.pumpAndSettle();
    expect(
      find.text(
        'Deletes this conversation and all its messages on this device.',
      ),
      findsOneWidget,
    );
  });

  testWidgets('closed member chat hides Leave; home long-press deletes', (
    tester,
  ) async {
    final f = FakeFacade()
      ..statusValue = joined
      ..convs = [conv('c1', 'ended', isAdmin: false, closed: true)];
    await tester.pumpWidget(harness(f, const Home()));
    await tester.pumpAndSettle();

    expect(find.text('Closed'), findsOneWidget);

    // Inside MembersScreen of a closed chat: no Leave, only Delete conversation.
    await tester.tap(find.text('ended'));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Members'));
    await tester.pumpAndSettle();
    expect(find.text('Leave'), findsNothing);
    expect(find.text('Delete conversation'), findsOneWidget);

    // Pop back to home and delete via long-press on the conversation row.
    await tester.pageBack();
    await tester.pumpAndSettle();
    await tester.pageBack();
    await tester.pumpAndSettle();

    await tester.longPress(find.text('ended'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Delete conversation'));
    await tester.pumpAndSettle();
    expect(find.text('Delete “ended”?'), findsOneWidget);
    expect(
      find.text(
        'Deletes this conversation and all its messages on this device.',
      ),
      findsOneWidget,
    );
    await tester.tap(find.widgetWithText(FilledButton, 'Delete'));
    await tester.pumpAndSettle();

    expect(f.calls, contains('deleteConversation c1'));
    expect(find.byKey(const Key('no conversations')), findsOneWidget);
  });

  testWidgets('remove asks first; cancel does nothing, confirm removes', (
    tester,
  ) async {
    final f = FakeFacade()
      ..statusValue = joined
      ..convs = [
        conv('c1', 'room', members: const ['aa11bb22cc33dd44', 'bob1']),
      ]
      ..peerList = [const Peer(id: 'bob1', name: 'bob', up: true)];
    await tester.pumpWidget(harness(f, const MembersScreen(id: 'c1')));
    await tester.pumpAndSettle();

    await tester.tap(find.byTooltip('Remove'));
    await tester.pumpAndSettle();
    expect(find.text('Remove bob?'), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(f.calls, isEmpty);

    await tester.tap(find.byTooltip('Remove'));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, 'Remove'));
    await tester.pumpAndSettle();
    expect(f.calls, ['remove c1 bob1']);
  });

  testWidgets('no conversations: an empty state, the actions still there', (
    tester,
  ) async {
    final f = FakeFacade()..statusValue = joined;
    await tester.pumpWidget(harness(f, const Home()));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('no conversations')), findsOneWidget);
    expect(find.text('No conversations yet'), findsOneWidget);
    expect(
      find.text("Start one, or join one you've been invited to."),
      findsOneWidget,
    );
    expect(find.byKey(const Key('start or join')), findsOneWidget);

    f.convs = [conv('c1', 'room')];
    f.tick();
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('no conversations')), findsNothing);
    expect(find.text('room'), findsOneWidget);
  });

  testWidgets('+ offers a new conversation and joining one', (tester) async {
    final f = FakeFacade()..statusValue = joined;
    await tester.pumpWidget(harness(f, const Home()));
    await tester.pumpAndSettle();
    // The app bar: the menu, the title and Connections only.
    expect(find.byTooltip('Join a conversation'), findsNothing);
    expect(find.byTooltip('Open navigation menu'), findsOneWidget);
    expect(find.byTooltip('Connections'), findsOneWidget);

    await tester.tap(find.byKey(const Key('start or join')));
    await tester.pumpAndSettle();
    expect(find.text('New conversation'), findsOneWidget);
    expect(find.text('Join a conversation'), findsOneWidget);
    await tester.tap(find.byKey(const Key('join conversation')));
    await tester.pumpAndSettle();
    expect(find.byType(AcceptScreen), findsOneWidget);
    await tester.pageBack();
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('start or join')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('new conversation')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('group name field')), 'room');
    await tester.tap(find.byKey(const Key('save group meta')));
    await tester.pumpAndSettle();
    expect(f.calls.last, 'create room');
    expect(find.byType(ConversationScreen), findsOneWidget);
  });

  testWidgets('the drawer: the device name, Conversations, Connections and '
      'Settings', (tester) async {
    final f = FakeFacade()..statusValue = joined;
    await tester.pumpWidget(harness(f, const Home()));
    await tester.pumpAndSettle();

    Future<void> openDrawer() async {
      await tester.tap(find.byTooltip('Open navigation menu'));
      await tester.pumpAndSettle();
    }

    await openDrawer();
    expect(find.byKey(const Key('drawer device name')), findsOneWidget);
    expect(find.text('phone'), findsOneWidget);
    expect(find.text('Contacts'), findsNothing);
    await tester.tap(find.byKey(const Key('drawer conversations')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('drawer')), findsNothing);
    expect(find.byType(ConversationList), findsOneWidget);

    await openDrawer();
    await tester.tap(find.byKey(const Key('drawer connections')));
    // Not settled: the interfaces, never read here, show a progress bar.
    await tester.pump(const Duration(seconds: 1));
    await tester.pump(const Duration(seconds: 1));
    expect(find.byType(ConnectionsScreen), findsOneWidget);
    await tester.pageBack();
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('drawer')), findsNothing, reason: 'closed');

    await openDrawer();
    await tester.tap(find.byKey(const Key('drawer settings')));
    await tester.pumpAndSettle();
    expect(find.byType(SettingsScreen), findsOneWidget);
  });

  testWidgets('no messages: an empty state, and the compose field', (
    tester,
  ) async {
    final f = FakeFacade()
      ..statusValue = joined
      ..convs = [conv('c1', 'room')];
    await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
    await tester.pumpAndSettle();
    expect(find.text('No messages yet'), findsOneWidget);
    expect(find.text('Say hello.'), findsOneWidget);
    expect(find.byKey(const Key('compose')), findsOneWidget);
  });

  testWidgets('ErrorState: title, the error as is, and Retry calls back', (
    tester,
  ) async {
    var retries = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: ErrorState(Exception('boom'), onRetry: () => retries++),
        ),
      ),
    );
    expect(find.text('Something went wrong'), findsOneWidget);
    expect(find.text('Exception: boom'), findsOneWidget);
    await tester.tap(find.text('Retry'));
    expect(retries, 1);

    await tester.pumpWidget(
      MaterialApp(home: Scaffold(body: ErrorState(Exception('boom')))),
    );
    expect(find.text('Retry'), findsNothing, reason: 'no Retry without one');
  });

  testWidgets('a failed conversation list: Retry reads it again', (
    tester,
  ) async {
    final f = _FailingConversations()..statusValue = joined;
    await tester.pumpWidget(harness(f, const Home()));
    await tester.pumpAndSettle();
    expect(find.text('Something went wrong'), findsOneWidget);
    expect(find.text('Exception: disk full'), findsOneWidget);

    f.fail = false;
    await tester.tap(find.text('Retry'));
    await tester.pumpAndSettle();
    expect(find.text('Something went wrong'), findsNothing);
    expect(find.text('No conversations yet'), findsOneWidget);
  });

  group('times', () {
    // A Friday afternoon.
    final now = DateTime(2026, 11, 20, 15);

    test('the list: time today, Yesterday, weekday, then the date', () {
      String at(DateTime t, {bool h24 = true}) => listTime(t, now, h24: h24);
      expect(at(DateTime(2026, 11, 20, 14, 5)), '14:05');
      expect(at(DateTime(2026, 11, 20, 14, 5), h24: false), '2:05 PM');
      expect(at(DateTime(2026, 11, 20, 0, 7), h24: false), '12:07 AM');
      expect(at(DateTime(2026, 11, 20, 0, 7)), '00:07');
      expect(at(DateTime(2026, 11, 19, 23, 59)), 'Yesterday');
      expect(at(DateTime(2026, 11, 16, 9)), 'Mon');
      expect(at(DateTime(2026, 11, 13, 9)), '13 Nov');
      expect(at(DateTime(2025, 12, 30)), '30 Dec 2025');
      // Another clock ahead: a later day reads as its date.
      expect(at(DateTime(2026, 11, 21, 9)), '21 Nov');
    });

    test('day separators: Today, Yesterday, then weekday and date', () {
      expect(dayLabel(DateTime(2026, 11, 20, 1), now), 'Today');
      expect(dayLabel(DateTime(2026, 11, 19, 23), now), 'Yesterday');
      expect(dayLabel(DateTime(2026, 11, 16), now), 'Mon 16 Nov');
      expect(dayLabel(DateTime(2025, 12, 30), now), 'Tue 30 Dec 2025');
    });
  });

  test('preview: own as You, a sender only in groups, one line', () {
    const peers = [Peer(id: 'bob1', name: 'bob', up: true)];
    LastMessage last(String from, {bool mine = false}) =>
        LastMessage(from: from, mine: mine, text: 'hi\n  there\n', atS: 0);
    final pair = ['aa11bb22cc33dd44', 'bob1'];
    final trio = [...pair, 'cat1'];
    expect(
      previewText(
        conv('c', 'x', members: pair, last: last('me', mine: true)),
        peers,
      ),
      'You: hi there',
    );
    expect(
      previewText(conv('c', 'x', members: pair, last: last('bob1')), peers),
      'hi there',
    );
    expect(
      previewText(conv('c', 'x', members: trio, last: last('bob1')), peers),
      'bob: hi there',
    );
    expect(
      previewText(
        conv('c', 'x', members: trio, last: last('0123456789abcdef')),
        peers,
      ),
      '0123456789ab: hi there',
    );
    expect(previewText(conv('c', 'x'), peers), isNull);
  });

  test('sorted by last activity; those without messages after, in order', () {
    LastMessage at(int s) =>
        LastMessage(from: 'b', mine: false, text: 't', atS: s);
    final sorted = byLastActivity([
      conv('c1', 'a'),
      conv('c2', 'b', last: at(100)),
      conv('c3', 'c'),
      conv('c4', 'd', last: at(200)),
    ]);
    expect([for (final c in sorted) c.id], ['c4', 'c2', 'c1', 'c3']);
  });

  test("title: the name; else members' names; else the short tag", () {
    const me = 'aa11bb22cc33dd44';
    const peers = [
      Peer(id: 'ff00', name: 'home', up: true),
      Peer(id: 'p1', name: 'ann', up: true),
      Peer(id: 'p2', name: 'ben', up: true),
      Peer(id: 'p3', name: 'cy', up: true),
    ];
    const unnamed = '1c07ab99887766';
    expect(convTitle(conv('c', 'room'), peers: peers, me: me), 'room');
    expect(
      convTitle(
        conv('c', '', members: [me, unnamed, 'ff00']),
        peers: peers,
        me: me,
      ),
      'home, 1c07ab…',
    );
    expect(
      convTitle(
        conv('0123456789abcdef', '', members: [me, unnamed]),
        peers: peers,
        me: me,
      ),
      '0123456789ab',
    );
    expect(
      convTitle(
        conv('c', '', members: [me, 'ff00', 'p1', unnamed, 'p2', 'p3']),
        peers: peers,
        me: me,
      ),
      'home, ann, ben +2',
    );
  });

  testWidgets('the list: latest first, with previews, times and avatars', (
    tester,
  ) async {
    final now = DateTime.now();
    final f = FakeFacade()
      ..statusValue = joined
      ..convs = [
        conv('c1', 'older'),
        conv(
          'c2',
          'newer',
          last: LastMessage(
            from: 'x',
            mine: true,
            text: 'see\nyou',
            atS: now.millisecondsSinceEpoch ~/ 1000,
          ),
        ),
      ];
    await tester.pumpWidget(harness(f, const Home()));
    await tester.pumpAndSettle();
    expect(
      tester.getTopLeft(find.text('newer')).dy,
      lessThan(tester.getTopLeft(find.text('older')).dy),
    );
    expect(find.text('You: see you'), findsOneWidget);
    expect(find.text('1 member'), findsOneWidget, reason: 'no message yet');
    expect(find.text('N'), findsOneWidget, reason: 'the avatar');
    // en_US in tests: 12-hour.
    expect(find.text(clockText(now, h24: false)), findsOneWidget);
  });

  testWidgets('unread: a bold title and a count; none, neither', (
    tester,
  ) async {
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    LastMessage last(String text) =>
        LastMessage(from: 'bob1', mine: false, text: text, atS: now);
    final f = FakeFacade()
      ..statusValue = joined
      ..convs = [
        conv('c1', 'news', unread: 3, last: last('hi')),
        conv('c2', 'quiet', last: last('old')),
      ];
    await tester.pumpWidget(harness(f, const Home()));
    await tester.pumpAndSettle();
    FontWeight? weight(String t) =>
        tester.widget<Text>(find.text(t)).style?.fontWeight;
    expect(weight('news'), FontWeight.bold);
    expect(weight('quiet'), isNot(FontWeight.bold));
    expect(find.byKey(const Key('unread')), findsOneWidget);
    expect(
      find.descendant(
        of: find.byKey(const Key('unread')),
        matching: find.text('3'),
      ),
      findsOneWidget,
    );
    // The preview: stronger while unread.
    final scheme = Theme.of(tester.element(find.text('hi'))).colorScheme;
    Color? color(String t) => tester.widget<Text>(find.text(t)).style?.color;
    expect(color('hi'), scheme.onSurface);
    expect(color('old'), scheme.onSurfaceVariant);
  });

  testWidgets('the unread pill: up to 99, then 99+; read as "N unread"', (
    tester,
  ) async {
    final handle = tester.ensureSemantics();
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final last = LastMessage(from: 'bob1', mine: false, text: 'x', atS: now);
    final f = FakeFacade()
      ..statusValue = joined
      ..convs = [
        conv('c1', 'busy', unread: 120, last: last),
        conv('c2', 'some', unread: 99, last: last),
      ];
    await tester.pumpWidget(harness(f, const Home()));
    await tester.pumpAndSettle();
    expect(unreadText(100), '99+');
    expect(find.text('99+'), findsOneWidget);
    expect(find.text('99'), findsOneWidget);
    expect(find.text('120'), findsNothing);
    expect(find.bySemanticsLabel(RegExp('120 unread')), findsOneWidget);
    expect(find.bySemanticsLabel(RegExp('99 unread')), findsOneWidget);
    handle.dispose();
  });

  testWidgets('an open conversation is marked read in the foreground only', (
    tester,
  ) async {
    void lifecycle(List<AppLifecycleState> steps) {
      for (final s in steps) {
        tester.binding.handleAppLifecycleStateChanged(s);
      }
    }

    Message msg(String id) => Message(
      from: 'bob1',
      mine: false,
      id: id,
      text: id,
      atS: 0,
      originTag: 'c1',
      reactions: const [],
    );
    final f = FakeFacade()
      ..statusValue = joined
      ..convs = [conv('c1', 'room')]
      ..histories = {
        'c1': [msg('m0')],
      };
    lifecycle(const [AppLifecycleState.resumed]);
    await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
    await tester.pumpAndSettle();
    expect(f.calls, contains('markRead c1'), reason: 'on open');

    // A new message while in front: marked again.
    f.calls.clear();
    f.histories = {
      'c1': [msg('m0'), msg('m1')],
    };
    f.tick();
    await tester.pumpAndSettle();
    expect(f.calls, contains('markRead c1'));

    // Backgrounded: a new message stays unread.
    lifecycle(const [
      AppLifecycleState.inactive,
      AppLifecycleState.hidden,
      AppLifecycleState.paused,
    ]);
    f.calls.clear();
    f.histories = {
      'c1': [msg('m0'), msg('m1'), msg('m2')],
    };
    f.tick();
    await tester.pumpAndSettle();
    // No frames while paused; the history provider still updated.
    final container = ProviderScope.containerOf(
      tester.element(find.byType(ConversationScreen)),
    );
    expect(container.read(historyProvider('c1')).value?.length, 3);
    expect(f.calls, isNot(contains('markRead c1')));

    // Back in front: marked then.
    lifecycle(const [
      AppLifecycleState.hidden,
      AppLifecycleState.inactive,
      AppLifecycleState.resumed,
    ]);
    await tester.pumpAndSettle();
    expect(f.calls, contains('markRead c1'));
  });

  testWidgets('a conversation: sender on the first of a run, day separators, '
      'times', (tester) async {
    final now = DateTime.now();
    int s(DateTime t) => t.millisecondsSinceEpoch ~/ 1000;
    final yesterday = DateTime(now.year, now.month, now.day - 1, 12);
    final f = FakeFacade()
      ..statusValue = joined
      ..convs = [
        conv('c1', 'room', members: ['aa11bb22cc33dd44', 'bob1', 'cat1']),
      ]
      ..peerList = [const Peer(id: 'bob1', name: 'bob', up: true)]
      ..histories = {
        'c1': [
          Message(
            from: 'bob1',
            mine: false,
            id: 'm0',
            text: 'a',
            atS: s(yesterday),
            originTag: 'c1',
            reactions: const [],
          ),
          Message(
            from: 'bob1',
            mine: false,
            id: 'm1',
            text: 'b',
            atS: s(now),
            originTag: 'c1',
            reactions: const [],
          ),
          Message(
            from: 'bob1',
            mine: false,
            id: 'm2',
            text: 'c',
            atS: s(now),
            originTag: 'c1',
            reactions: const [],
          ),
          Message(
            from: 'aa11bb22cc33dd44',
            mine: true,
            id: 'm3',
            text: 'd',
            atS: s(now),
            delivery: 'delivered',
            originTag: 'c1',
            reactions: const [],
          ),
          Message(
            from: 'bob1',
            mine: false,
            id: 'm4',
            text: 'e',
            atS: s(now),
            originTag: 'c1',
            reactions: const [],
          ),
        ],
      };
    await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
    await tester.pumpAndSettle();
    expect(find.text('Yesterday'), findsOneWidget);
    expect(find.text('Today'), findsOneWidget);
    // m0 (a new day), m1 (a new day), m4 (after mine); not m2.
    expect(find.text('bob'), findsNWidgets(3));
    expect(find.text('Delivered'), findsOneWidget);
    // Times at the ends of runs: m2 (not m1), m3, m4.
    expect(find.text(clockText(now, h24: false)), findsNWidgets(3));
  });

  testWidgets('one other member: no sender names', (tester) async {
    final f = FakeFacade()
      ..statusValue = joined
      ..convs = [
        conv('c1', 'room', members: ['aa11bb22cc33dd44', 'bob1']),
      ]
      ..peerList = [const Peer(id: 'bob1', name: 'bob', up: true)]
      ..histories = {
        'c1': const [
          Message(
            from: 'bob1',
            mine: false,
            id: 'm0',
            text: 'hi',
            atS: 0,
            originTag: 'c1',
            reactions: [],
          ),
        ],
      };
    await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
    await tester.pumpAndSettle();
    expect(find.text('hi'), findsOneWidget);
    expect(find.text('bob'), findsNothing);
  });

  testWidgets('composer shows Mic when empty and Send once text is typed', (
    tester,
  ) async {
    final f = FakeFacade()
      ..statusValue = joined
      ..convs = [conv('c1', 'room')];
    await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('record voice')), findsOneWidget);
    expect(find.byTooltip('Send'), findsNothing);

    await tester.enterText(find.byKey(const Key('compose')), '   ');
    await tester.pump();
    expect(find.byKey(const Key('record voice')), findsOneWidget);
    expect(find.byTooltip('Send'), findsNothing);

    await tester.enterText(find.byKey(const Key('compose')), 'hi');
    await tester.pump();
    expect(find.byKey(const Key('record voice')), findsNothing);
    expect(find.byTooltip('Send'), findsOneWidget);

    await tester.tap(find.byTooltip('Send'));
    await tester.pumpAndSettle();
    expect(f.calls.sublist(f.calls.length - 2), ['send c1 hi', 'markRead c1']);
    expect(find.byKey(const Key('record voice')), findsOneWidget, reason: 'cleared');
  });

  testWidgets('ErrorState: plain words, then the detail when it says more', (
    tester,
  ) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: Scaffold(
          body: ErrorState(
            AppError(kind: ErrorKind.notJoined, detail: 'no issuer'),
          ),
        ),
      ),
    );
    expect(find.text('Join a network first.'), findsOneWidget);
    expect(find.text('no issuer'), findsOneWidget);
  });

  testWidgets('resuming from background signals networkChanged to the node', (
    tester,
  ) async {
    final f = FakeFacade()..statusValue = joined;
    await tester.pumpWidget(harness(f, const Startup()));
    await tester.pumpAndSettle();

    await tester.enterText(find.byKey(const Key('name')), 'phone');
    await tester.tap(find.text('Start'));
    await tester.pumpAndSettle();
    expect(f.calls, ['start phone']);

    // Transient inactive -> resumed (e.g. notification shade) does not rebind.
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();
    expect(f.calls, isNot(contains('networkChanged')));

    // Backgrounded (paused) -> resumed triggers networkChanged once.
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();
    expect(f.calls.where((c) => c == 'networkChanged').length, 1);

    // A second resumed without another pause does not fire again.
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();
    expect(f.calls.where((c) => c == 'networkChanged').length, 1);
  });

  testWidgets('connectivity changes signal networkChanged on reachable transitions', (
    tester,
  ) async {
    final f = FakeFacade()..statusValue = joined;
    final net = _FakeNetConnectivity(NetworkKind.wifi);
    addTearDown(net.close);
    await tester.pumpWidget(harness(f, const Startup(), connectivity: net));
    await tester.pumpAndSettle();

    await tester.enterText(find.byKey(const Key('name')), 'phone');
    await tester.tap(find.text('Start'));
    await tester.pumpAndSettle();
    expect(f.calls, ['start phone']);

    // Dropping offline does not rebind; coming back online does.
    net.emit(NetworkKind.none);
    await tester.pumpAndSettle();
    expect(f.calls.where((c) => c == 'networkChanged').length, 0);

    net.emit(NetworkKind.wifi);
    await tester.pumpAndSettle();
    expect(f.calls.where((c) => c == 'networkChanged').length, 1);

    // Switching Wi-Fi -> Cellular rebinds immediately.
    net.emit(NetworkKind.other);
    await tester.pumpAndSettle();
    expect(f.calls.where((c) => c == 'networkChanged').length, 2);

    // Duplicate event for the same network kind does not rebind again.
    net.emit(NetworkKind.other);
    await tester.pumpAndSettle();
    expect(f.calls.where((c) => c == 'networkChanged').length, 2);
  });
}

class _FakeNetConnectivity implements NetConnectivity {
  _FakeNetConnectivity(this._kind);

  NetworkKind _kind;
  final _ctrl = StreamController<NetworkKind>.broadcast();

  void emit(NetworkKind kind) {
    _kind = kind;
    _ctrl.add(kind);
  }

  void close() => _ctrl.close();

  @override
  Future<NetworkKind> current() async => _kind;

  @override
  Stream<NetworkKind> onChanged() => _ctrl.stream;
}

/// Conversations fail to read while [fail] is set.
class _FailingConversations extends FakeFacade {
  bool fail = true;

  @override
  Future<List<Conversation>> conversations() async {
    if (fail) throw Exception('disk full');
    return super.conversations();
  }
}
