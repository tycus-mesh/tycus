import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tycus/facade.dart';
import 'package:tycus/notify.dart';
import 'package:tycus/providers.dart';
import 'package:tycus/ui/common.dart';
import 'package:tycus/ui/conversation.dart';
import 'package:tycus/ui/home.dart';
import 'package:tycus/ui/message_info.dart';

import 'fake_facade.dart';
import 'fake_notifications.dart';

const me = 'aa11bb22cc33dd44';

const joined = Status(
  issuer: 'ff00ff00ff00ff00',
  canInvite: false,
  linksUp: [],
  held: [],
  dropped: [],
  interfaces: [],
);

/// Noon today, local, in seconds: far from midnight, so minutes either side
/// stay on the same day.
final noon = () {
  final n = DateTime.now();
  return DateTime(n.year, n.month, n.day, 12).millisecondsSinceEpoch ~/ 1000;
}();

Message other(String id, {int at = 0, String from = 'bob1', String originTag = 'c1'}) =>
    Message(
      from: from,
      mine: false,
      id: id,
      text: 'text $id',
      atS: noon + at,
      originTag: originTag,
      reactions: const [],
    );

Message own(
  String id, {
  int at = 0,
  String delivery = 'delivered',
  String originTag = 'c1',
}) => Message(
  from: me,
  mine: true,
  id: id,
  text: 'text $id',
  atS: noon + at,
  delivery: delivery,
  originTag: originTag,
  reactions: const [],
);

/// [msgs]' layouts, in order, each from its neighbours; [dividerAt] is the
/// index the "New messages" divider sits above.
List<BubbleLayout> layouts(List<Message> msgs, {int? dividerAt}) => [
  for (var i = 0; i < msgs.length; i++)
    bubbleLayout(
      msgs[i],
      prev: i == 0 ? null : msgs[i - 1],
      next: i + 1 == msgs.length ? null : msgs[i + 1],
      dividerBefore: dividerAt == i,
      dividerAfter: dividerAt == i + 1,
    ),
];

List<RunPosition> positions(List<Message> msgs, {int? dividerAt}) => [
  for (final l in layouts(msgs, dividerAt: dividerAt)) l.position,
];

const only = RunPosition.only;
const first = RunPosition.first;
const middle = RunPosition.middle;
const last = RunPosition.last;

Widget harness(FakeFacade f, Widget child, {Notifications? notifications}) =>
    ProviderScope(
      retry: (_, _) => null,
      overrides: [
        facadeProvider.overrideWithValue(f),
        notificationsProvider.overrideWithValue(notifications),
      ],
      child: MaterialApp(home: child),
    );

void main() {
  group('runs', () {
    test('one sender, close together: first, middle, last', () {
      expect(positions([other('a'), other('b', at: 60), other('c', at: 120)]), [
        first,
        middle,
        last,
      ]);
      expect(positions([other('a')]), [only]);
    });

    test('a sender change breaks a run', () {
      expect(
        positions([
          other('a'),
          other('b', from: 'cat1'),
          own('c'),
          own('d'),
          other('e'),
        ]),
        [only, only, first, last, only],
      );
    });

    test('a gap over 5 minutes breaks a run; 5 minutes exactly does not', () {
      expect(positions([other('a'), other('b', at: 300)]), [first, last]);
      expect(positions([other('a'), other('b', at: 301)]), [only, only]);
      // A sender's clock behind: the gap counts either way.
      expect(positions([other('a'), other('b', at: -301)]), [only, only]);
    });

    test('a day change breaks a run', () {
      final midnight =
          DateTime.fromMillisecondsSinceEpoch(noon * 1000)
              .copyWith(hour: 24)
              .millisecondsSinceEpoch ~/
          1000;
      final before = Message(
        from: 'bob1',
        mine: false,
        id: 'a',
        text: 'a',
        atS: midnight - 30,
        originTag: 'c1',
        reactions: const [],
      );
      final after = Message(
        from: 'bob1',
        mine: false,
        id: 'b',
        text: 'b',
        atS: midnight + 30,
        originTag: 'c1',
        reactions: const [],
      );
      expect(positions([before, after]), [only, only]);
    });

    test('the "New messages" divider breaks a run', () {
      final msgs = [other('a'), other('b'), other('c')];
      expect(positions(msgs, dividerAt: 1), [only, first, last]);
      expect(positions(msgs, dividerAt: 2), [first, last, only]);
      expect(layouts(msgs, dividerAt: 1).first.showTime, isTrue);
    });

    test('time only at the end of a run; others have no label', () {
      final l = layouts([other('a'), other('b'), other('c')]);
      expect([for (final x in l) x.showTime], [false, false, true]);
      expect([for (final x in l) x.showLabel], [false, false, false]);
    });

    test('inside a run, time and label show where the state differs from '
        'the next', () {
      final l = layouts([
        own('a'),
        own('b', delivery: 'not_delivered'),
        own('c', delivery: 'pending'),
        own('d', delivery: 'pending'),
        own('e', delivery: 'delivered'),
        own('f', delivery: 'delivered'),
      ]);
      expect(
        [for (final x in l) x.position],
        [first, middle, middle, middle, middle, last],
      );
      expect(
        [for (final x in l) x.showTime],
        [true, true, false, true, false, true],
      );
      expect(
        [for (final x in l) x.showLabel],
        [true, true, false, true, false, true],
      );
    });

    test('corners: tight where a bubble joins, on its sender\'s side', () {
      const r = Radius.circular(18);
      const j = Radius.circular(4);
      BorderRadius br(Radius tl, Radius tr, Radius bl, Radius b) =>
          BorderRadius.only(
            topLeft: tl,
            topRight: tr,
            bottomLeft: bl,
            bottomRight: b,
          );
      expect(bubbleRadius(only, mine: true), br(r, r, r, r));
      expect(bubbleRadius(first, mine: true), br(r, r, r, j));
      expect(bubbleRadius(middle, mine: true), br(r, j, r, j));
      expect(bubbleRadius(last, mine: true), br(r, j, r, r));
      expect(bubbleRadius(only, mine: false), br(r, r, r, r));
      expect(bubbleRadius(first, mine: false), br(r, r, j, r));
      expect(bubbleRadius(middle, mine: false), br(j, r, j, r));
      expect(bubbleRadius(last, mine: false), br(j, r, r, r));
    });

    test('the first unread: the N-th of others\' messages from the end', () {
      final msgs = [other('a'), other('b'), own('c'), other('d')];
      expect(firstUnread(msgs, 0), isNull);
      expect(firstUnread(msgs, 1), messageKey(msgs[3]));
      expect(firstUnread(msgs, 2), messageKey(msgs[1]));
      expect(firstUnread(msgs, 9), messageKey(msgs[0]), reason: 'clamped');
      expect(firstUnread([own('x')], 1), isNull);
    });
  });

  group('the conversation screen', () {
    void resume(WidgetTester tester) {
      if (tester.binding.lifecycleState == AppLifecycleState.resumed) return;
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    }

    FakeFacade facade(List<Message> msgs, {int unread = 0}) => FakeFacade()
      ..convs = [
        conv('c1', 'room', members: [me, 'bob1'], unread: unread),
      ]
      ..histories = {'c1': msgs};

    testWidgets('"New messages" above the first unread, until it closes', (
      tester,
    ) async {
      resume(tester);
      final f = facade([
        other('a'),
        other('b', at: 10),
        own('c', at: 20),
        other('d', at: 30),
        other('e', at: 40),
      ], unread: 2)..statusValue = joined;
      // Opened from the list, as the app does.
      await tester.pumpWidget(harness(f, const Home()));
      await tester.pumpAndSettle();
      await tester.tap(find.text('room'));
      await tester.pumpAndSettle();
      expect(f.calls, contains('markRead c1'));
      expect(f.convs.single.unread, 0, reason: 'marked read');
      final divider = find.byKey(const Key('new messages'));
      expect(divider, findsOneWidget);
      expect(find.text('New messages'), findsOneWidget);
      double y(Finder x) => tester.getTopLeft(x).dy;
      expect(y(divider), greaterThan(y(find.text('text c'))));
      expect(y(divider), lessThan(y(find.text('text d'))));
      // It breaks the run: d starts one, so c (mine) and b keep their times.
      expect(
        tester
            .widget<Material>(
              find
                  .descendant(
                    of: find.byKey(const ValueKey('bubble c1/bob1/d')),
                    matching: find.byType(Material),
                  )
                  .first,
            )
            .borderRadius,
        bubbleRadius(first, mine: false),
      );

      // A message arriving while open: the divider stays where it was.
      f.histories = {
        'c1': [...f.histories['c1']!, other('f', at: 50)],
      };
      f.tick();
      await tester.pumpAndSettle();
      expect(divider, findsOneWidget);
      expect(y(divider), lessThan(y(find.text('text d'))));
    });

    testWidgets('nothing unread: no divider', (tester) async {
      resume(tester);
      final f = facade([other('a'), own('b')]);
      await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('new messages')), findsNothing);
    });

    testWidgets('times at the ends of runs; corners by place in the run', (
      tester,
    ) async {
      final at = clockText(localTime(noon), h24: false);
      final f = facade([
        other('a'),
        other('b'),
        other('c'),
        own('d'),
        own('e'),
        own('f'),
        own('g', at: 1000),
      ]);
      await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
      await tester.pumpAndSettle();
      bool timed(String key) => find
          .descendant(
            of: find.byKey(ValueKey('bubble c1/$key')),
            matching: find.textContaining(RegExp(r'^\d+:\d\d')),
          )
          .evaluate()
          .isNotEmpty;
      expect(
        [
          for (final k in [
            'bob1/a',
            'bob1/b',
            'bob1/c',
            '$me/d',
            '$me/e',
            '$me/f',
            '$me/g',
          ])
            timed(k),
        ],
        [false, false, true, false, false, true, true],
      );
      expect(find.text(at), findsNWidgets(2));
      expect(find.text('Delivered'), findsNWidgets(2));
      BorderRadiusGeometry? radius(String key) => tester
          .widget<Material>(
            find
                .descendant(
                  of: find.byKey(ValueKey('bubble c1/$key')),
                  matching: find.byType(Material),
                )
                .first,
          )
          .borderRadius;
      expect(radius('bob1/a'), bubbleRadius(first, mine: false));
      expect(radius('bob1/b'), bubbleRadius(middle, mine: false));
      expect(radius('bob1/c'), bubbleRadius(last, mine: false));
      expect(radius('$me/d'), bubbleRadius(first, mine: true));
      expect(radius('$me/e'), bubbleRadius(middle, mine: true));
      expect(radius('$me/f'), bubbleRadius(last, mine: true));
      expect(radius('$me/g'), bubbleRadius(only, mine: true));
      // Concretely: own first, its joining corner bottom-right.
      expect(
        radius('$me/d'),
        const BorderRadius.only(
          topLeft: Radius.circular(18),
          topRight: Radius.circular(18),
          bottomLeft: Radius.circular(18),
          bottomRight: Radius.circular(4),
        ),
      );
    });

    testWidgets('each bubble reads with who, when and its state; a failed '
        'one keeps its retry', (tester) async {
      final handle = tester.ensureSemantics();
      final at = clockText(localTime(noon), h24: false);
      final f = facade([
        other('a'),
        other('b'),
        own('c', delivery: 'not_delivered'),
        own('d'),
      ]);
      await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
      await tester.pumpAndSettle();
      // a's time isn't shown; its label still says it.
      expect(find.bySemanticsLabel('bob1, text a, $at'), findsOneWidget);
      final failed = find.bySemanticsLabel(
        'You, text c, $at, Not delivered · Tap to retry',
      );
      expect(failed, findsOneWidget);
      expect(
        tester.getSemantics(failed),
        matchesSemantics(
          label: 'You, text c, $at, Not delivered · Tap to retry',
          isButton: true,
          hasTapAction: true,
          onTapHint: 'retry',
          hasLongPressAction: true,
          onLongPressHint: 'message options',
        ),
      );
      expect(
        find.bySemanticsLabel('You, text d, $at, Delivered'),
        findsOneWidget,
      );
      handle.dispose();
    });

    testWidgets('marking read clears the notification; sending marks read', (
      tester,
    ) async {
      final n = FakeNotifications();
      final f = facade([other('a')], unread: 1);
      // Opened in the background: not read yet.
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      await tester.pumpWidget(
        harness(f, const ConversationScreen(id: 'c1'), notifications: n),
      );
      await tester.pump();
      expect(f.calls, isNot(contains('markRead c1')));
      expect(n.cancelled, isEmpty);

      for (final s in const [
        AppLifecycleState.hidden,
        AppLifecycleState.inactive,
        AppLifecycleState.resumed,
      ]) {
        tester.binding.handleAppLifecycleStateChanged(s);
      }
      await tester.pumpAndSettle();
      expect(f.calls, contains('markRead c1'));
      expect(n.cancelled, contains('c1'));

      f.calls.clear();
      n.cancelled.clear();
      await tester.enterText(find.byKey(const Key('compose')), 'hey');
      await tester.pump();
      await tester.tap(find.byTooltip('Send'));
      await tester.pumpAndSettle();
      expect(f.calls.take(2), ['send c1 hey', 'markRead c1']);
      expect(n.cancelled, contains('c1'));
    });

    testWidgets('a send refused as too long restores the draft and shows it', (
      tester,
    ) async {
      final f = facade([]);
      f.onSend = (_, _) => throw const AppError(
        kind: ErrorKind.other,
        detail: 'message too long (16001 bytes; maximum is 16000 bytes)',
      );
      await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
      await tester.pumpAndSettle();

      await tester.enterText(
        find.byKey(const Key('compose')),
        'too long draft',
      );
      await tester.pump();
      await tester.tap(find.byTooltip('Send'));
      await tester.pumpAndSettle();

      expect(
        tester
            .widget<TextField>(find.byKey(const Key('compose')))
            .controller
            ?.text,
        'too long draft',
      );
      expect(
        find.text('message too long (16001 bytes; maximum is 16000 bytes)'),
        findsOneWidget,
      );
    });

    testWidgets('received device names show in groups and disambiguate '
        'duplicates case-insensitively', (tester) async {
      const bob = 'bb11bb11bb11bb11';
      const carol = 'cc22cc22cc22cc22';
      const imposter = 'dd33dd33dd33dd33';
      final f = FakeFacade()
        ..statusValue = joined
        ..meValue = const Me(id: me, name: 'Phone')
        ..nameList = const [
          MemberName(id: bob, name: 'Alice'),
          MemberName(id: carol, name: 'alice'),
          MemberName(id: imposter, name: 'phone'),
        ]
        ..convs = [
          const Conversation(
            id: 'c1',
            name: '',
            admin: me,
            isAdmin: true,
            hasMailbox: true,
            mailboxes: ['11111111111111111111111111111111'],
            unconfirmedMailboxes: [],
            fullRefusedMailboxes: [],
            members: [me, bob, carol, imposter],
            memberInfo: [],
            closed: false,
            outOfSync: false,
            rejoining: false,
            leaving: false,
            unacked: 0,
            notDelivered: 0,
            unread: 0,
            ancestorTags: [],
            pendingMigrations: [],
            pendingRehomeMembers: [],
            lastPcsAtS: 0,
            pcsPending: false,
            postQuantum: false,
          ),
        ]
        ..histories = {
          'c1': [
            other('a', from: bob),
            other('b', from: carol, at: 10),
            other('c', from: imposter, at: 20),
          ],
        };
      await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
      await tester.pumpAndSettle();

      // Untitled conversation uses received names in its AppBar title.
      expect(find.text('Alice, alice, phone'), findsOneWidget);
      // Duplicate names (including matching own name case-insensitively) show
      // short IDs beside them.
      expect(find.text('Alice (${shortId(bob)})'), findsOneWidget);
      expect(find.text('alice (${shortId(carol)})'), findsOneWidget);
      expect(find.text('phone (${shortId(imposter)})'), findsOneWidget);
    });

    testWidgets('long-pressing a bubble offers Copy and local Delete', (
      tester,
    ) async {
      final f = facade([other('a1', from: 'bob1'), own('b2', at: 10)]);
      await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
      await tester.pumpAndSettle();

      // Long-press and tap Copy.
      await tester.longPress(find.text('text a1'));
      await tester.pumpAndSettle();
      expect(find.text('Copy'), findsOneWidget);
      expect(find.text('Delete'), findsOneWidget);
      await tester.tap(find.text('Copy'));
      await tester.pumpAndSettle();
      expect(find.text('Message copied'), findsOneWidget);
      expect(f.calls, isNot(contains(startsWith('deleteMessage'))));

      // Long-press -> Delete -> Cancel keeps the message.
      await tester.longPress(find.text('text a1'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Delete'));
      await tester.pumpAndSettle();
      expect(find.text('Delete message?'), findsOneWidget);
      expect(find.textContaining('from this device only'), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('bubble c1/bob1/a1')), findsOneWidget);

      // Long-press -> Delete -> Confirm removes the message locally.
      await tester.longPress(find.text('text a1'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Delete'));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(FilledButton, 'Delete'));
      await tester.pumpAndSettle();
      expect(f.calls, contains('deleteMessage c1 bob1 a1'));
      expect(find.byKey(const ValueKey('bubble c1/bob1/a1')), findsNothing);
      expect(find.byKey(ValueKey('bubble c1/$me/b2')), findsOneWidget);
    });

    testWidgets('a failed local delete shows its error in a snack bar', (
      tester,
    ) async {
      final f = facade([own('b2')]);
      f.onDeleteMessage = (_, _, _) => throw const AppError(
        kind: ErrorKind.other,
        detail: 'no such conversation',
      );
      await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
      await tester.pumpAndSettle();

      await tester.longPress(find.text('text b2'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Delete'));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(FilledButton, 'Delete'));
      await tester.pumpAndSettle();

      expect(find.text('no such conversation'), findsOneWidget);
      expect(find.byKey(ValueKey('bubble c1/$me/b2')), findsOneWidget);
    });

    testWidgets('Message info shows live LoRa, mailbox, outgoing, and legacy metadata', (
      tester,
    ) async {
      const aliceId = '11112222333344445555666677778888';
      const relayId = 'aaaa1111bbbb2222cccc3333dddd4444';
      const mailboxId = 'ff00ff00ff00ff00ff00ff00ff00ff00';
      final f = facade([
        Message(
          from: aliceId,
          mine: false,
          id: '0102030405060708',
          text: 'via lora',
          atS: noon,
          originTag: 'c1',
          meta: const MessageMeta(
            live: LiveDeliveryMeta(
              hops: 2,
              ageMs: 4200,
              via: relayId,
              transport: DeliveryTransport.lora,
              rssiDbm: -92,
              snrQdb: 30,
            ),
          ),
          reactions: const [],
        ),
        Message(
          from: aliceId,
          mine: false,
          id: '1112131415161718',
          text: 'via mailbox',
          atS: noon + 10,
          originTag: 'c1',
          meta: const MessageMeta(
            mailbox: MailboxDeliveryMeta(mailbox: mailboxId),
          ),
          reactions: const [],
        ),
        Message(
          from: me,
          mine: true,
          id: '2122232425262728',
          text: 'my msg',
          atS: noon + 20,
          delivery: 'stored',
          attempts: 2,
          originTag: 'c1',
          reactions: const [],
        ),
        Message(
          from: aliceId,
          mine: false,
          id: '3132333435363738',
          text: 'legacy msg',
          atS: noon + 30,
          originTag: 'c1',
          reactions: const [],
        ),
      ])
        ..nameList = const [MemberName(id: aliceId, name: 'Alice')]
        ..peerList = const [
          Peer(id: relayId, name: 'Relay-1', up: true),
          Peer(id: mailboxId, name: 'home', up: true),
        ];

      await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
      await tester.pumpAndSettle();

      // 1. Live LoRa message with hops, relay, RSSI/SNR, and transit time.
      await tester.longPress(find.text('via lora'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Message info'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('message info sheet')), findsOneWidget);
      expect(find.text('Alice'), findsWidgets);
      expect(find.text('3 hops (2 relays)'), findsOneWidget);
      expect(find.text('LoRa · Relay-1'), findsOneWidget);
      expect(find.text('RSSI -92 dBm · SNR +7.5 dB'), findsOneWidget);
      expect(find.text('4.2 s'), findsOneWidget);
      expect(find.text('0102030405060708'), findsOneWidget);
      Navigator.of(tester.element(find.byKey(const Key('message info sheet')))).pop();
      await tester.pumpAndSettle();

      // 2. Mailbox-pulled message.
      await tester.longPress(find.text('via mailbox'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Message info'));
      await tester.pumpAndSettle();
      expect(find.text('Pulled from mailbox'), findsOneWidget);
      expect(find.text('home'), findsOneWidget);
      expect(find.text(mailboxId), findsOneWidget);
      Navigator.of(tester.element(find.byKey(const Key('message info sheet')))).pop();
      await tester.pumpAndSettle();

      // 3. Outgoing message with attempt count.
      await tester.longPress(find.text('my msg'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Message info'));
      await tester.pumpAndSettle();
      expect(find.text('Stored on mailbox (2 attempts)'), findsOneWidget);
      expect(find.text('Sent'), findsOneWidget);
      Navigator.of(tester.element(find.byKey(const Key('message info sheet')))).pop();
      await tester.pumpAndSettle();

      // 4. Legacy message without recorded network metadata.
      await tester.longPress(find.text('legacy msg'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Message info'));
      await tester.pumpAndSettle();
      expect(find.text('No network metadata recorded'), findsOneWidget);
    });
  });

  group('message info formatting', () {
    test('hop labels', () {
      expect(hopLabel(0), 'Direct (1 hop)');
      expect(hopLabel(1), '2 hops (1 relay)');
      expect(hopLabel(3), '4 hops (3 relays)');
    });

    test('transit age formatting', () {
      expect(transitAgeText(0), '< 1 s');
      expect(transitAgeText(999), '< 1 s');
      expect(transitAgeText(4200), '4.2 s');
      expect(transitAgeText(60000), '1m');
      expect(transitAgeText(125000), '2m 5s');
      expect(transitAgeText(3600000), '1h');
      expect(transitAgeText(3900000), '1h 5m');
    });

    test('signal formatting', () {
      expect(signalText(null, null), isNull);
      expect(signalText(-95, null), 'RSSI -95 dBm');
      expect(signalText(null, -10), 'SNR -2.5 dB');
      expect(signalText(-88, 28), 'RSSI -88 dBm · SNR +7.0 dB');
    });

    test('byte sizes and outgoing status', () {
      expect(byteSizeText(512), '512 B');
      expect(byteSizeText(2048), '2.0 KB');
      expect(byteSizeText(2 * 1024 * 1024), '2.0 MB');
      expect(outgoingStatusText('delivered', 1), 'Delivered');
      expect(outgoingStatusText('sent', 1), 'Sent to the group');
      expect(outgoingStatusText('not_delivered', 3), 'Not delivered (3 attempts)');
    });
  });

  group('MembersScreen key rotation (PCS)', () {
    testWidgets('member triggers rotateKey and can tap again to resend while pending', (
      tester,
    ) async {
      final f = FakeFacade()
        ..convs = [
          conv(
            'c1',
            'Room',
            isAdmin: false,
            members: const ['bb22cc33dd44ee55', 'aa11bb22cc33dd44'],
          ),
        ];
      await tester.pumpWidget(harness(f, const MembersScreen(id: 'c1')));
      await tester.pumpAndSettle();

      final tile = find.byKey(const Key('rotate encryption key'));
      expect(tile, findsOneWidget);
      expect(
        find.text('Refresh this device’s encryption key in this group'),
        findsOneWidget,
      );

      await tester.ensureVisible(tile);
      await tester.tap(tile);
      await tester.pumpAndSettle();

      expect(f.calls, contains('rotateKey c1'));
      expect(find.text('Key rotation requested'), findsOneWidget);
      expect(
        find.text('Key rotation pending… tap to resend'),
        findsOneWidget,
      );

      // Tap again while pending -> idempotent resend works (never locked out).
      await tester.tap(tile);
      await tester.pumpAndSettle();
      expect(f.calls.where((c) => c == 'rotateKey c1').length, 2);
    });

    testWidgets('a closed conversation shows Rejoining only while it waits', (
      tester,
    ) async {
      final f = FakeFacade()
        ..convs = [
          conv('c1', 'Room', isAdmin: false, closed: true, rejoining: true),
        ];
      await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
      await tester.pumpAndSettle();
      final banner = find.byKey(const Key('rejoin banner'));
      expect(banner, findsOneWidget);
      expect(find.textContaining('closed until the admin'), findsOneWidget);
      await tester.tap(find.byKey(const Key('retry rejoin')));
      await tester.pumpAndSettle();
      expect(f.calls, contains('rejoin c1'));

      // Removed by the admin: no way back is offered.
      f.convs = [conv('c1', 'Room', isAdmin: false, closed: true)];
      f.tick();
      await tester.pumpAndSettle();
      expect(banner, findsNothing);
      expect(find.textContaining('This conversation is closed.'), findsOneWidget);
    });

    testWidgets('admin rotates group key when members > 1; hidden for solo admin or rejoining', (
      tester,
    ) async {
      final f = FakeFacade()
        ..convs = [
          conv(
            'c1',
            'Room',
            isAdmin: true,
            members: const ['aa11bb22cc33dd44', 'bb22cc33dd44ee55'],
          ),
        ];
      await tester.pumpWidget(harness(f, const MembersScreen(id: 'c1')));
      await tester.pumpAndSettle();

      final tile = find.byKey(const Key('rotate encryption key'));
      expect(tile, findsOneWidget);
      await tester.ensureVisible(tile);
      await tester.pumpAndSettle();
      await tester.tap(tile);
      await tester.pumpAndSettle();
      expect(f.calls, contains('rotateKey c1'));
      expect(find.text('Group encryption key rotated'), findsOneWidget);
      expect(find.textContaining('Last rotated '), findsOneWidget);

      // Hidden for solo admin.
      f.convs = [
        conv(
          'c1',
          'Solo',
          isAdmin: true,
          members: const ['aa11bb22cc33dd44'],
        ),
      ];
      f.tick();
      await tester.pumpAndSettle();
      expect(tile, findsNothing);

      // Hidden while rejoining, leaving, outOfSync, or closed.
      for (final hidden in [
        conv(
          'c1',
          'Rejoining',
          isAdmin: false,
          rejoining: true,
          members: const ['bb22cc33dd44ee55', 'aa11bb22cc33dd44'],
        ),
        conv(
          'c1',
          'Leaving',
          isAdmin: false,
          leaving: true,
          members: const ['bb22cc33dd44ee55', 'aa11bb22cc33dd44'],
        ),
        conv(
          'c1',
          'OutOfSync',
          isAdmin: false,
          outOfSync: true,
          members: const ['bb22cc33dd44ee55', 'aa11bb22cc33dd44'],
        ),
        conv(
          'c1',
          'Closed',
          isAdmin: true,
          closed: true,
          members: const ['aa11bb22cc33dd44', 'bb22cc33dd44ee55'],
        ),
      ]) {
        f.convs = [hidden];
        f.tick();
        await tester.pumpAndSettle();
        expect(tile, findsNothing, reason: 'should hide for ${hidden.name}');
      }
    });

    testWidgets(
      'mailbox banners stay hidden on healthy/empty chats and appear when stuck or full-refused',
      (tester) async {
        const homeMb = '11111111111111111111111111111111';
        const relayMb = '22222222222222222222222222222222';
        final f = FakeFacade()
          ..meValue = const Me(id: me, name: 'Admin')
          ..statusValue = const Status(
            issuer: homeMb,
            issuerRoute: homeMb,
            canInvite: true,
            linksUp: [homeMb],
            held: [],
            dropped: [],
            interfaces: [],
          )
          ..peerList = const [Peer(id: homeMb, name: 'home', up: true)]
          ..convs = [
            // Healthy chat: confirmed mailbox -> no banner.
            conv(
              'c1',
              'Team',
              members: const [me, 'bob1'],
              isAdmin: true,
              mailboxes: const [homeMb],
            ),
          ];

        await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('mailbox full banner')), findsNothing);
        expect(find.byKey(const Key('mailbox waiting banner')), findsNothing);

        // Unconfirmed mailbox with no stalled messages -> no banner.
        f.convs = [
          conv(
            'c1',
            'Team',
            members: const [me, 'bob1'],
            isAdmin: true,
            mailboxes: const [homeMb],
            unconfirmedMailboxes: const [homeMb],
          ),
        ];
        f.tick();
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('mailbox waiting banner')), findsNothing);

        // Empty (off-grid) chat with stalled send -> no mailbox banner.
        f.convs = [
          conv(
            'c1',
            'Team',
            members: const [me, 'bob1'],
            isAdmin: true,
            hasMailbox: false,
            mailboxes: const [],
            unacked: 1,
          ),
        ];
        f.tick();
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('mailbox waiting banner')), findsNothing);

        // Partial confirmation (only 1 of 2 mailboxes unconfirmed) -> no banner.
        f.convs = [
          conv(
            'c1',
            'Team',
            members: const [me, 'bob1'],
            isAdmin: true,
            mailboxes: const [homeMb, relayMb],
            unconfirmedMailboxes: const [relayMb],
            unacked: 1,
          ),
        ];
        f.tick();
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('mailbox waiting banner')), findsNothing);

        // All listed mailboxes unconfirmed AND outgoing send stalled -> waiting banner shows.
        f.convs = [
          conv(
            'c1',
            'Team',
            members: const [me, 'bob1'],
            isAdmin: true,
            mailboxes: const [homeMb],
            unconfirmedMailboxes: const [homeMb],
            unacked: 1,
          ),
        ];
        f.tick();
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('mailbox waiting banner')), findsOneWidget);
        expect(
          find.text('Waiting for mailbox server — retrying automatically'),
          findsOneWidget,
        );
        expect(find.byKey(const Key('mailbox full banner')), findsNothing);

        // Full-refused takes precedence over waiting banner and dismisses cleanly.
        f.convs = [
          conv(
            'c1',
            'Team',
            members: const [me, 'bob1'],
            isAdmin: true,
            mailboxes: const [relayMb],
            unconfirmedMailboxes: const [relayMb],
            fullRefusedMailboxes: const [homeMb],
            notDelivered: 1,
          ),
        ];
        f.tick();
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('mailbox full banner')), findsOneWidget);
        expect(
          find.text('home (home server) mailbox was full and removed'),
          findsOneWidget,
        );
        expect(find.byKey(const Key('mailbox waiting banner')), findsNothing);

        // Dismiss clears full-refused banner; waiting banner remains because relayMb is still unconfirmed + stalled.
        await tester.tap(find.byKey(const Key('dismiss mailbox full banner')));
        await tester.pumpAndSettle();
        expect(f.calls, contains('dismissMailboxFullNotices c1'));
        expect(find.byKey(const Key('mailbox full banner')), findsNothing);
        expect(find.byKey(const Key('mailbox waiting banner')), findsOneWidget);

        // Tapping Mailboxes opens GroupMailboxesScreen.
        await tester.tap(find.byKey(const Key('open mailboxes from banner')));
        await tester.pumpAndSettle();
        expect(find.text('Mailboxes'), findsOneWidget);
      },
    );
  });

  group('jumbo emoji messages', () {
    test('jumbo emoji messages break corner-joining in runs', () {
      final a = other('a', at: 0);
      const b = Message(
        from: 'bob1',
        mine: false,
        id: 'b',
        text: '🔥',
        atS: 0,
        originTag: 'c1',
        reactions: [],
      );
      final bAtNoon = Message(
        from: b.from,
        mine: b.mine,
        id: b.id,
        text: b.text,
        atS: noon + 10,
        originTag: b.originTag,
        reactions: const [],
      );
      final c = other('c', at: 20);
      expect(positions([a, bAtNoon, c]), [only, only, only]);

      // 4 emojis stay normal bubble and join runs normally.
      final four = Message(
        from: 'bob1',
        mine: false,
        id: 'd',
        text: '🔥🔥🔥🔥',
        atS: noon + 10,
        originTag: 'c1',
        reactions: const [],
      );
      expect(positions([a, four, c]), [first, middle, last]);
    });

    testWidgets(
      '1, 2, 3 emoji-only messages step down in size without bubble; >=4 and media captions stay normal',
      (tester) async {
        final f = FakeFacade()
          ..statusValue = joined
          ..convs = [conv('c1', 'Room', members: const [me, 'bob1'])]
          ..histories = {
            'c1': [
              Message(
                from: me,
                mine: true,
                id: 'e1',
                text: '🔥',
                atS: noon,
                delivery: 'delivered',
                originTag: 'c1',
                reactions: const [],
              ),
              Message(
                from: me,
                mine: true,
                id: 'e2',
                text: '🔥👍',
                atS: noon + 1,
                delivery: 'delivered',
                originTag: 'c1',
                reactions: const [],
              ),
              Message(
                from: me,
                mine: true,
                id: 'e3',
                text: '🔥👍❤️',
                atS: noon + 2,
                delivery: 'delivered',
                originTag: 'c1',
                reactions: const [],
              ),
              Message(
                from: me,
                mine: true,
                id: 'e4',
                text: '🔥👍❤️😂',
                atS: noon + 3,
                delivery: 'delivered',
                originTag: 'c1',
                reactions: const [],
              ),
              Message(
                from: 'bob1',
                mine: false,
                id: 'cap',
                text: '🔥',
                attachment: Attachment(
                  mediaKind: MediaKind.photo,
                  mime: 'image/jpeg',
                  blobId: '11' * 32,
                  plaintextSize: 1000,
                  ciphertextSize: 1024,
                  width: 100,
                  height: 100,
                  durationMs: 0,
                  preview: Uint8List(0),
                ),
                atS: noon + 4,
                originTag: 'c1',
                reactions: const [],
              ),
            ],
          };

        tester.view.physicalSize = const Size(800, 1400);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });
        await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
        await tester.pumpAndSettle();

        final t1 = tester.widget<Text>(
          find.byKey(const ValueKey('jumbo emoji c1/$me/e1')),
        );
        final t2 = tester.widget<Text>(
          find.byKey(const ValueKey('jumbo emoji c1/$me/e2')),
        );
        final t3 = tester.widget<Text>(
          find.byKey(const ValueKey('jumbo emoji c1/$me/e3')),
        );
        expect(t1.style?.fontSize, 48.0);
        expect(t2.style?.fontSize, 36.0);
        expect(t3.style?.fontSize, 28.0);

        // 1..3 emoji bubbles use transparent Material; 4 emojis use normal bubble.
        final mat1 = tester.widget<Material>(
          find
              .descendant(
                of: find.byKey(const ValueKey('bubble c1/$me/e1')),
                matching: find.byType(Material),
              )
              .first,
        );
        final mat4 = tester.widget<Material>(
          find
              .descendant(
                of: find.byKey(const ValueKey('bubble c1/$me/e4')),
                matching: find.byType(Material),
              )
              .first,
        );
        expect(mat1.color, Colors.transparent);
        expect(mat4.color, isNot(Colors.transparent));
        expect(
          find.byKey(const ValueKey('jumbo emoji c1/$me/e4')),
          findsNothing,
        );
        expect(
          find.byKey(const ValueKey('jumbo emoji c1/bob1/cap')),
          findsNothing,
        );
      },
    );
  });

  group('message reactions', () {
    testWidgets(
      'long-press adds, replaces, removes reaction; + opens picker; pill opens who-reacted sheet',
      (tester) async {
        final f = FakeFacade()
          ..statusValue = joined
          ..nameList = const [MemberName(id: 'bob1', name: 'Bob')]
          ..convs = [conv('c1', 'Room', members: const [me, 'bob1'])]
          ..histories = {
            'c1': [
              Message(
                from: 'bob1',
                mine: false,
                id: 'm1',
                text: 'hello world',
                atS: noon,
                originTag: 'c1',
                reactions: [
                  Reaction(
                    from: 'bob1',
                    mine: false,
                    emoji: '👍',
                    atS: noon + 5,
                  ),
                ],
              ),
            ],
          };

        await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
        await tester.pumpAndSettle();

        // Bob's initial 👍 pill shows without count "1".
        expect(
          find.byKey(const ValueKey('reaction pill c1/bob1/m1 👍')),
          findsOneWidget,
        );

        // Long-press bubble -> quick reaction bar appears alongside Copy/Message info/Delete.
        await tester.longPress(find.text('hello world'));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('quick reaction bar')), findsOneWidget);
        expect(find.text('Copy'), findsOneWidget);
        expect(find.text('Message info'), findsOneWidget);

        // Tap 👍 -> joins Bob's reaction (count becomes 2).
        await tester.tap(find.byKey(const ValueKey('quick react 👍')));
        await tester.pumpAndSettle();
        expect(f.calls.last, 'react c1 bob1 m1 👍');
        expect(find.text('2'), findsOneWidget);

        // Tap reaction pill -> opens Reactions sheet listing Bob and You ("Tap to remove").
        await tester.tap(
          find.byKey(const ValueKey('reaction pill c1/bob1/m1 👍')),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('reactions sheet')), findsOneWidget);
        expect(find.text('Reactions (2)'), findsOneWidget);
        expect(find.text('Tap to remove'), findsOneWidget);

        // Tap own row in sheet -> removes own reaction.
        await tester.tap(find.byKey(const ValueKey('reactor $me')));
        await tester.pumpAndSettle();
        expect(f.calls.last, 'react c1 bob1 m1 ');
        expect(find.text('2'), findsNothing);

        // Long-press -> tap "+" -> pick 🚀 from full emoji picker.
        await tester.longPress(find.text('hello world'));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('more reactions')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('emoji search field')),
          'rocket',
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const ValueKey('pick emoji 🚀')));
        await tester.pumpAndSettle();
        expect(f.calls.last, 'react c1 bob1 m1 🚀');
        expect(
          find.byKey(const ValueKey('reaction pill c1/bob1/m1 🚀')),
          findsOneWidget,
        );

        // Long-press again -> custom 🚀 is surfaced in quick bar; tapping it toggles off.
        await tester.longPress(find.text('hello world'));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const ValueKey('quick react 🚀')));
        await tester.pumpAndSettle();
        expect(f.calls.last, 'react c1 bob1 m1 ');
        expect(
          find.byKey(const ValueKey('reaction pill c1/bob1/m1 🚀')),
          findsNothing,
        );
      },
    );

    testWidgets(
      'closed conversation hides quick reaction bar and makes reaction sheet read-only',
      (tester) async {
        final f = FakeFacade()
          ..statusValue = joined
          ..convs = [
            conv('c1', 'Archived', closed: true, members: const [me, 'bob1']),
          ]
          ..histories = {
            'c1': [
              Message(
                from: 'bob1',
                mine: false,
                id: 'm1',
                text: 'old msg',
                atS: noon,
                originTag: 'c1',
                reactions: [
                  Reaction(from: me, mine: true, emoji: '❤️', atS: noon + 1),
                ],
              ),
            ],
          };

        await tester.pumpWidget(harness(f, const ConversationScreen(id: 'c1')));
        await tester.pumpAndSettle();

        // Long-press shows Copy/Message info/Delete, NOT quick reaction bar.
        await tester.longPress(find.text('old msg'));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('quick reaction bar')), findsNothing);
        expect(find.text('Message info'), findsOneWidget);
        Navigator.of(tester.element(find.text('Message info'))).pop();
        await tester.pumpAndSettle();

        // Tapping pill still opens Reactions sheet read-only (no "Tap to remove").
        await tester.tap(
          find.byKey(const ValueKey('reaction pill c1/bob1/m1 ❤️')),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('reactions sheet')), findsOneWidget);
        expect(find.text('Tap to remove'), findsNothing);
      },
    );

    testWidgets(
      'crafted 32-byte non-emoji reaction string and 2.5x text scale do not overflow',
      (tester) async {
        const crafted = 'WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW';
        final f = FakeFacade()
          ..statusValue = joined
          ..nameList = const [MemberName(id: 'bob1', name: 'Bob')]
          ..convs = [conv('c1', 'Room', members: const [me, 'bob1'])]
          ..histories = {
            'c1': [
              Message(
                from: 'bob1',
                mine: false,
                id: 'm1',
                text: 'hello',
                atS: noon,
                originTag: 'c1',
                reactions: [
                  Reaction(
                    from: me,
                    mine: true,
                    emoji: crafted,
                    atS: noon + 1,
                  ),
                ],
              ),
            ],
          };

        await tester.pumpWidget(
          MediaQuery(
            data: const MediaQueryData(
              size: Size(360, 700),
              textScaler: TextScaler.linear(2.5),
            ),
            child: harness(f, const ConversationScreen(id: 'c1')),
          ),
        );
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);

        // Open quick-reaction bar containing crafted own reaction at 2.5x scale.
        await tester.longPress(find.text('hello'));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('quick reaction bar')), findsOneWidget);
        expect(tester.takeException(), isNull);
        Navigator.of(tester.element(find.text('Message info'))).pop();
        await tester.pumpAndSettle();

        // Open Reactions sheet: reactor name remains visible with non-zero width.
        await tester.tap(
          find.byKey(const ValueKey('reaction pill c1/bob1/m1 $crafted')),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('reactions sheet')), findsOneWidget);
        expect(tester.getSize(find.text('You')).width, greaterThan(20));
        expect(tester.takeException(), isNull);
      },
    );
  });
}
