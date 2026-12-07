import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tycus/facade.dart';
import 'package:tycus/notify.dart';
import 'package:tycus/providers.dart';
import 'package:tycus/ui/app.dart';
import 'package:tycus/ui/conversation.dart';
import 'package:tycus/ui/home.dart';

import 'fake_facade.dart';
import 'fake_notifications.dart';

/// A facade whose history reads fail while [failing] is set, and its
/// conversation reads while [convsFailing] is; with a read mark as the
/// node keeps one: unread counts are others' messages after it.
class FlakyFacade extends FakeFacade {
  bool failing = false;
  bool convsFailing = false;

  /// By conversation, how many of its history's messages are read.
  final readTo = <String, int>{};

  @override
  Future<List<Message>> history(String conv) async {
    if (failing) throw Exception('node gone');
    return super.history(conv);
  }

  @override
  Future<List<Conversation>> conversations() async {
    if (convsFailing) throw Exception('node busy');
    return [
      for (final c in convs)
        withUnread(
          c,
          (histories[c.id] ?? const <Message>[])
              .skip(readTo[c.id] ?? 0)
              .where((m) => !m.mine)
              .length,
        ),
    ];
  }

  /// Holds `create` until completed, where set.
  Completer<void>? createGate;

  @override
  Future<String> create(
    String name, {
    GroupAvatar? avatar,
    bool postQuantum = false,
  }) async {
    await createGate?.future;
    return super.create(name, avatar: avatar, postQuantum: postQuantum);
  }

  @override
  Future<void> markRead(String conv) async {
    calls.add('markRead $conv');
    final n = histories[conv]?.length ?? 0;
    if ((readTo[conv] ?? 0) >= n) return;
    readTo[conv] = n;
    tick();
  }
}

Message from(String who, String id, String text) =>
    Message(from: who, mine: false, id: id, text: text, atS: 0, originTag: 'c1');
Message mine(String id, String text) => Message(
  from: 'aa11bb22cc33dd44',
  mine: true,
  id: id,
  text: text,
  atS: 0,
  originTag: 'c1',
);

/// A notification's texts, in order.
List<String> texts(Incoming m) => [for (final l in m.lines) l.text];

const joined = Status(
  issuer: 'ff00ff00ff00ff00',
  canInvite: false,
  linksUp: [],
  held: [],
  dropped: [],
  interfaces: [],
);

/// Moves the app's lifecycle one legal step at a time (an
/// AppLifecycleListener asserts each transition).
/// Steps already taken are skipped.
void lifecycle(WidgetTester tester, List<AppLifecycleState> steps) {
  final now = tester.binding.lifecycleState;
  if (now == steps.last) return;
  for (final s in steps) {
    tester.binding.handleAppLifecycleStateChanged(s);
  }
}

const toBackground = [
  AppLifecycleState.inactive,
  AppLifecycleState.hidden,
  AppLifecycleState.paused,
];
const toForeground = [
  AppLifecycleState.hidden,
  AppLifecycleState.inactive,
  AppLifecycleState.resumed,
];

void main() {
  group('NewMessages', () {
    // Everything unread.
    final room = conv('c1', 'room', unread: 99);

    test('the first look only records what is there', () {
      final n = NewMessages();
      expect(
        n.update([
          (room, [from('b', 'm0', 'old')]),
        ]),
        isEmpty,
      );
      final found = n.update([
        (room, [from('b', 'm0', 'old'), from('b', 'm1', 'new')]),
      ]);
      expect(found.map((m) => m.title), ['room']);
      // Still unread: listed, though not new.
      expect(texts(found.single), ['old', 'new']);
    });

    test('own messages and already seen ones are not new', () {
      final n = NewMessages()..update([(room, [])]);
      expect(
        n
            .update([
              (room, [mine('m0', 'me'), from('b', 'm1', 'hi')]),
            ])
            .map(texts),
        [
          ['hi'],
        ],
      );
      expect(
        n.update([
          (room, [mine('m0', 'me'), from('b', 'm1', 'hi')]),
        ]),
        isEmpty,
      );
    });

    test('ids are the sender\'s: the same id from another is new', () {
      final n = NewMessages()
        ..update([
          (room, [from('b', 'm0', 'x')]),
        ]);
      expect(
        n
            .update([
              (room, [from('b', 'm0', 'x'), from('c', 'm0', 'y')]),
            ])
            .map(texts),
        [
          ['x', 'y'],
        ],
      );
      expect(
        n.update([
          (room, [from('b', 'm0', 'x'), from('c', 'm0', 'y')]),
        ]),
        isEmpty,
      );
    });

    test('several new messages: one notification listing the unread ones '
        'in order, the last ones only, senders named', () {
      final group = conv(
        'c1',
        'room',
        members: ['aa11bb22cc33dd44', 'bb', 'cc'],
        unread: 9,
      );
      final n = NewMessages()..update([(group, [])]);
      // Nine unread from others, one of mine among them.
      final msgs = [
        from('bb', 'm0', 'read'),
        for (var i = 1; i <= 9; i++) ...[
          Message(
            from: i.isEven ? 'bb' : 'cc11dd22ee33ff44',
            mine: false,
            id: 'u$i',
            text: 'u$i',
            atS: 1000 + i,
            originTag: 'c1',
          ),
          if (i == 5) mine('m5', 'mine'),
        ],
      ];
      final found = n.update(
        [(group, msgs)],
        peers: const [Peer(id: 'bb', name: 'Bob', up: true)],
      );
      expect(found, hasLength(1));
      final m = found.single;
      expect(m.group, isTrue);
      expect(m.unread, 9);
      expect(
        [for (final l in m.lines) '${l.sender}: ${l.text} @${l.atS}'],
        [
          'cc11dd22ee33: u3 @1003',
          'Bob: u4 @1004',
          'cc11dd22ee33: u5 @1005',
          'Bob: u6 @1006',
          'cc11dd22ee33: u7 @1007',
          'Bob: u8 @1008',
          'cc11dd22ee33: u9 @1009',
        ],
      );
      expect(m.lines.map((l) => l.from).toSet(), {'bb', 'cc11dd22ee33ff44'});
    });

    test('one other member: not a group', () {
      final n = NewMessages()..update([(room, [])]);
      expect(
        n
            .update([
              (room, [from('b', 'm0', 'hi')]),
            ])
            .single
            .group,
        isFalse,
      );
    });

    test('read since: a new message starts a fresh list', () {
      final n = NewMessages()..update([(room, [])]);
      final msgs = [from('b', 'm0', 'one'), from('b', 'm1', 'two')];
      expect(n.update([(conv('c1', 'room', unread: 2), msgs)]).map(texts), [
        ['one', 'two'],
      ]);
      expect(
        n
            .update([
              (
                conv('c1', 'room', unread: 1),
                [...msgs, mine('m2', 'reply'), from('b', 'm3', 'three')],
              ),
            ])
            .map(texts),
        [
          ['three'],
        ],
      );
    });

    test('a conversation joined later is new in full', () {
      final n = NewMessages()..update([(room, [])]);
      expect(
        n
            .update([
              (room, []),
              (conv('c2', '', unread: 1), [from('b', 'm0', 'welcome')]),
            ])
            .map((m) => '${m.title}: ${texts(m).join()}'),
        ['${shortId('c2')}: welcome'],
      );
    });

    test('only unread ones: a message marked read is never new', () {
      final n = NewMessages()
        ..update([
          (conv('c1', 'room'), [from('b', 'm0', 'old')]),
        ]);
      final msgs = [
        from('b', 'm0', 'old'),
        from('b', 'm1', 'read'),
        mine('m2', 'mine'),
        from('b', 'm3', 'unread'),
      ];
      final found = n.update([(conv('c1', 'room', unread: 1), msgs)]);
      expect(found.map(texts), [
        ['unread'],
      ]);
      expect(found.single.unread, 1, reason: 'the badge count');
      // Read since: nothing, and the unread one stays seen.
      expect(n.update([(conv('c1', 'room'), msgs)]), isEmpty);
      // Read before it was ever looked at: never notifies.
      expect(
        n.update([
          (conv('c1', 'room'), [...msgs, from('b', 'm4', 'read at once')]),
        ]),
        isEmpty,
      );
    });
  });

  test('a background refusal is told by its exception class', () {
    expect(
      isBackgroundRefusal(
        PlatformException(
          code: 'error',
          message: 'startForegroundService() not allowed due to ...',
          stacktrace:
              'android.app.ForegroundServiceStartNotAllowedException: '
              'startForegroundService() not allowed due to ...\n\tat ...',
        ),
      ),
      isTrue,
    );
    // The same words from another exception aren't one.
    expect(
      isBackgroundRefusal(
        PlatformException(
          code: 'error',
          message: 'not allowed',
          stacktrace: 'java.lang.SecurityException: not allowed',
        ),
      ),
      isFalse,
    );
  });

  test('how a message notifies: none in its open conversation, silent on '
      'the list, else in full', () {
    final open = OpenScreens();
    const resumed = AppLifecycleState.resumed;
    final a = Object(), a2 = Object();
    expect(alertFor(resumed, open, 'c1'), Alert.headsUp);
    open.show(a, 'c1');
    expect(alertFor(resumed, open, 'c1'), Alert.none);
    expect(alertFor(resumed, open, 'c2'), Alert.headsUp);
    for (final s in [
      AppLifecycleState.inactive,
      AppLifecycleState.hidden,
      AppLifecycleState.paused,
      AppLifecycleState.detached,
      null,
    ]) {
      expect(alertFor(s, open, 'c1'), Alert.headsUp);
    }
    // Opened anew as the old screen closes: open until both are gone.
    open.show(a2, 'c1');
    open.hide(a);
    expect(alertFor(resumed, open, 'c1'), Alert.none);
    open.hide(a2);
    expect(alertFor(resumed, open, 'c1'), Alert.headsUp);
  });

  group('on change ticks', () {
    late FlakyFacade f;
    late FakeNotifications n;
    late List<Object> errors;

    Widget app(Widget home) => ProviderScope(
      retry: (_, _) => null,
      overrides: [
        facadeProvider.overrideWithValue(f),
        notificationsProvider.overrideWithValue(n),
      ],
      child: MaterialApp(home: home),
    );

    /// Home, with notifications started as Startup starts them.
    Future<void> home(WidgetTester tester) async {
      await tester.pumpWidget(app(const Home()));
      final container = ProviderScope.containerOf(
        tester.element(find.byType(Home)),
      );
      container.read(sessionActionsProvider).activeDataDir =
          '/tmp/tycus-notify-test';
      watchNewMessages(container, errors.add);
      await tester.pumpAndSettle();
    }

    setUp(() {
      errors = [];
      f = FlakyFacade()
        ..statusValue = joined
        ..convs = [conv('c1', 'room')]
        ..histories = {
          'c1': [from('b', 'm0', 'before')],
        };
      n = FakeNotifications();
    });

    testWidgets('a notification that fails is reported; the rest show', (
      tester,
    ) async {
      f
        ..convs = [conv('c1', 'room'), conv('c2', 'hall')]
        ..histories = {...f.histories, 'c2': []};
      await home(tester);
      lifecycle(tester, toBackground);
      n.showFails.add('bad');
      f.histories = {
        'c1': [from('b', 'm0', 'before'), from('b', 'm1', 'bad')],
        'c2': [from('b', 'm2', 'good')],
      };
      f.tick();
      await tester.pumpAndSettle();
      expect(n.shown, ['hall: good']);
      expect(errors.map((e) => '$e'), ['Exception: cannot show bad']);
      lifecycle(tester, toForeground);
    });

    testWidgets('a failed read is retried on the next tick', (tester) async {
      await home(tester);
      lifecycle(tester, toBackground);
      f.failing = true;
      f.histories = {
        'c1': [from('b', 'm0', 'before'), from('b', 'm1', 'late')],
      };
      f.tick();
      await tester.pumpAndSettle();
      expect(n.shown, isEmpty);
      f.failing = false;
      f.tick();
      await tester.pumpAndSettle();
      expect(n.shown, ['room: late']);
      expect(errors, isEmpty);
      lifecycle(tester, toForeground);
    });

    testWidgets('in the background: others\' new messages, once each', (
      tester,
    ) async {
      await home(tester);
      lifecycle(tester, toBackground);

      f.histories = {
        'c1': [
          from('b', 'm0', 'before'),
          mine('m1', 'mine'),
          from('b', 'm2', 'hi'),
        ],
      };
      f.tick();
      await tester.pumpAndSettle();
      expect(n.shown, ['room: hi']);
      expect(n.silent, [false], reason: 'the list, but in the background');

      // The next tick (a heartbeat) brings nothing new.
      f.tick();
      await tester.pumpAndSettle();
      expect(n.shown, ['room: hi']);
      lifecycle(tester, toForeground);
    });

    testWidgets('in the background on a screen that watches nothing', (
      tester,
    ) async {
      await home(tester);
      await tester.tap(find.byKey(const Key('start or join')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('join conversation')));
      await tester.pumpAndSettle();
      expect(find.byType(AcceptScreen), findsOneWidget);
      lifecycle(tester, toBackground);

      f.histories = {
        'c1': [from('b', 'm0', 'before'), from('b', 'm1', 'while away')],
      };
      f.tick();
      await tester.pumpAndSettle();
      expect(n.shown, ['room: while away']);
      lifecycle(tester, toForeground);
    });

    testWidgets(
      'in the foreground, on the conversation\'s screen: none, and not '
      'later either',
      (tester) async {
        lifecycle(tester, toForeground);
        await home(tester);
        await tester.tap(find.text('room'));
        await tester.pumpAndSettle();
        expect(find.byType(ConversationScreen), findsOneWidget);

        f.histories = {
          'c1': [from('b', 'm0', 'before'), from('b', 'm1', 'seen here')],
        };
        f.tick();
        await tester.pumpAndSettle();
        expect(find.text('seen here'), findsOneWidget);
        expect(n.shown, isEmpty);

        lifecycle(tester, toBackground);
        f.tick();
        await tester.pumpAndSettle();
        expect(n.shown, isEmpty);
        lifecycle(tester, toForeground);
      },
    );

    testWidgets('in the foreground on the list: notifies', (tester) async {
      lifecycle(tester, toForeground);
      await home(tester);
      f.histories = {
        'c1': [from('b', 'm0', 'before'), from('b', 'm1', 'on the list')],
      };
      f.tick();
      await tester.pumpAndSettle();
      expect(n.shown, ['room: on the list']);
      expect(n.silent, [true]);
      expect(n.numbers, [2], reason: 'still the badge count');

      // Its drawer open, the list is still in front.
      await tester.tap(find.byTooltip('Open navigation menu'));
      await tester.pumpAndSettle();
      f.histories = {
        'c1': [...f.histories['c1']!, from('b', 'm2', 'drawer')],
      };
      f.tick();
      await tester.pumpAndSettle();
      expect(n.silent, [true, true]);
    });

    testWidgets('in the foreground in Settings: in full', (tester) async {
      lifecycle(tester, toForeground);
      await home(tester);
      await tester.tap(find.byTooltip('Open navigation menu'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Settings'));
      await tester.pumpAndSettle();
      f.histories = {
        'c1': [from('b', 'm0', 'before'), from('b', 'm1', 'in settings')],
      };
      f.tick();
      await tester.pumpAndSettle();
      expect(n.shown, ['room: in settings']);
      expect(n.silent, [false]);

      // Back on the list: silent.
      await tester.pageBack();
      await tester.pumpAndSettle();
      f.histories = {
        'c1': [...f.histories['c1']!, from('b', 'm2', 'on the list')],
      };
      f.tick();
      await tester.pumpAndSettle();
      expect(n.silent, [false, true]);
    });

    testWidgets('in the foreground in one conversation: another notifies', (
      tester,
    ) async {
      f
        ..convs = [conv('c1', 'room'), conv('c2', 'hall')]
        ..histories = {...f.histories, 'c2': []};
      lifecycle(tester, toForeground);
      await home(tester);
      await tester.tap(find.text('room'));
      await tester.pumpAndSettle();

      f.histories = {
        'c1': [from('b', 'm0', 'before'), from('b', 'm1', 'here')],
        'c2': [from('c', 'm2', 'there')],
      };
      f.tick();
      await tester.pumpAndSettle();
      expect(find.text('here'), findsOneWidget);
      expect(n.shown, ['hall: there']);
      expect(n.silent, [false]);
    });

    testWidgets('a screen over the conversation (Members): still open, '
        'read there, no notification', (tester) async {
      lifecycle(tester, toForeground);
      await home(tester);
      await tester.tap(find.text('room'));
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('Members'));
      await tester.pumpAndSettle();

      f.histories = {
        'c1': [from('b', 'm0', 'before'), from('b', 'm1', 'behind')],
      };
      f.tick();
      await tester.pumpAndSettle();
      expect(f.readTo['c1'], 2, reason: 'read by the screen underneath');
      expect(n.shown, isEmpty);

      // In the background it notifies, and isn't read.
      lifecycle(tester, toBackground);
      f.histories = {
        'c1': [...f.histories['c1']!, from('b', 'm2', 'away')],
      };
      f.tick();
      await tester.pumpAndSettle();
      expect(n.shown, ['room: away']);
      expect(f.readTo['c1'], 2);
      lifecycle(tester, toForeground);
    });

    testWidgets('closing the conversation: it notifies again', (tester) async {
      lifecycle(tester, toForeground);
      await home(tester);
      await tester.tap(find.text('room'));
      await tester.pumpAndSettle();
      await tester.pageBack();
      await tester.pumpAndSettle();

      f.histories = {
        'c1': [from('b', 'm0', 'before'), from('b', 'm1', 'after')],
      };
      f.tick();
      await tester.pumpAndSettle();
      expect(n.shown, ['room: after']);
    });

    testWidgets('the badge count is the conversation\'s unread count', (
      tester,
    ) async {
      await home(tester);
      lifecycle(tester, toBackground);
      f.histories = {
        'c1': [
          from('b', 'm0', 'before'),
          from('b', 'm1', 'one'),
          from('b', 'm2', 'two'),
        ],
      };
      f.tick();
      await tester.pumpAndSettle();
      // One notification for both, listing every unread message: 'before'
      // was never read either.
      expect(n.shown, ['room: two']);
      expect(n.lines, [
        ['b: before', 'b: one', 'b: two'],
      ]);
      expect(n.numbers, [3]);
      lifecycle(tester, toForeground);
    });

    testWidgets('the list grows with each message, senders named, until '
        'read; then it starts afresh', (tester) async {
      f.peerList = const [Peer(id: 'b', name: 'Bob', up: true)];
      await home(tester);
      lifecycle(tester, toBackground);
      f.histories = {
        'c1': [...f.histories['c1']!, from('b', 'm1', 'one')],
      };
      f.tick();
      await tester.pumpAndSettle();
      f.histories = {
        'c1': [...f.histories['c1']!, from('b', 'm2', 'two')],
      };
      f.tick();
      await tester.pumpAndSettle();
      expect(n.lines, [
        ['Bob: before', 'Bob: one'],
        ['Bob: before', 'Bob: one', 'Bob: two'],
      ]);
      expect(n.silent, [false, false], reason: 'each alerts');

      await f.markRead('c1');
      await tester.pumpAndSettle();
      expect(n.shown, hasLength(2), reason: 'read: nothing new');
      f.histories = {
        'c1': [...f.histories['c1']!, from('b', 'm3', 'three')],
      };
      f.tick();
      await tester.pumpAndSettle();
      expect(n.lines.last, ['Bob: three']);
      lifecycle(tester, toForeground);
    });

    testWidgets('read on the open screen before the watcher looked: no '
        'notification later; and the notification is cleared', (tester) async {
      lifecycle(tester, toForeground);
      await home(tester);
      await tester.tap(find.text('room'));
      await tester.pumpAndSettle();
      expect(n.cancelled, contains('c1'), reason: 'marked read on open');
      n.cancelled.clear();

      // The watcher's look fails this time; the screen marks it read.
      f.convsFailing = true;
      f.histories = {
        'c1': [from('b', 'm0', 'before'), from('b', 'm1', 'seen here')],
      };
      f.tick();
      await tester.pumpAndSettle();
      expect(find.text('seen here'), findsOneWidget);
      expect(f.readTo['c1'], 2);
      expect(n.cancelled, contains('c1'));

      // The watcher's next look, in the background, finds it new but read.
      f.convsFailing = false;
      lifecycle(tester, toBackground);
      f.tick();
      await tester.pumpAndSettle();
      expect(n.shown, isEmpty);
      lifecycle(tester, toForeground);
    });
  });

  group('the background service', () {
    late FakeNotifications n;

    /// Startup, then Start with a name.
    Future<void> start(WidgetTester tester, {void Function()? before}) async {
      await tester.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [
            facadeProvider.overrideWithValue(FakeFacade()),
            notificationsProvider.overrideWithValue(n),
            dataDirProvider.overrideWith(
              (_) async => '/nonexistent/tycus-test',
            ),
          ],
          child: const MaterialApp(home: Startup()),
        ),
      );
      await tester.pumpAndSettle();
      expect(n.running, 0);
      await tester.enterText(find.byKey(const Key('name')), 'phone');
      before?.call();
      await tester.tap(find.text('Start'));
      await tester.pumpAndSettle();
    }

    Future<void> cycle(WidgetTester tester) async {
      lifecycle(tester, toBackground);
      lifecycle(tester, toForeground);
      await tester.pumpAndSettle();
    }

    setUp(() => n = FakeNotifications());

    testWidgets('starts once the node does', (tester) async {
      lifecycle(tester, toForeground);
      await start(tester);
      expect(n.running, 1);
      await cycle(tester);
      expect(n.running, 1);
    });

    testWidgets('refused in the background: Home anyway, and again on resume', (
      tester,
    ) async {
      lifecycle(tester, toForeground);
      n.failures.add(const BackgroundDenied('not allowed'));
      await start(tester);
      expect(n.running, 1);
      expect(find.byType(Home), findsOneWidget);
      expect(find.byType(SnackBar), findsNothing);

      await cycle(tester);
      expect(n.running, 2);
      // Running now: no more tries.
      await cycle(tester);
      expect(n.running, 2);
    });

    testWidgets('started while backgrounded: waits for the resume', (
      tester,
    ) async {
      lifecycle(tester, toForeground);
      // The user presses Home just as the node starts.
      await start(tester, before: () => lifecycle(tester, toBackground));
      expect(n.running, 0);
      lifecycle(tester, toForeground);
      await tester.pumpAndSettle();
      expect(n.running, 1);
      expect(find.byType(Home), findsOneWidget);
    });

    testWidgets('another failure is shown, and not retried', (tester) async {
      lifecycle(tester, toForeground);
      n.failures.add(Exception('no notification channel'));
      await start(tester);
      expect(find.byType(Home), findsOneWidget);
      expect(find.textContaining('no notification channel'), findsOneWidget);
      await cycle(tester);
      expect(n.running, 1);
    });
  });

  group('tapping a message notification', () {
    late FlakyFacade f;
    late FakeNotifications n;

    /// Startup, then Start with a name: Home, the conversation list.
    Future<void> start(WidgetTester tester) async {
      lifecycle(tester, toForeground);
      await tester.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [
            facadeProvider.overrideWithValue(f),
            notificationsProvider.overrideWithValue(n),
            dataDirProvider.overrideWith(
              (_) async => '/nonexistent/tycus-test',
            ),
          ],
          child: const MaterialApp(home: Startup()),
        ),
      );
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('name')), 'phone');
      await tester.tap(find.text('Start'));
      await tester.pumpAndSettle();
    }

    /// The conversation open on top, if one is.
    String? open(WidgetTester tester) {
      final screens = find.byType(ConversationScreen, skipOffstage: false);
      if (screens.evaluate().isEmpty) return null;
      final top = screens.evaluate().where(
        (e) => ModalRoute.of(e)?.isCurrent ?? false,
      );
      return top.isEmpty ? null : (top.single.widget as ConversationScreen).id;
    }

    Future<void> back(WidgetTester tester) async {
      await tester.pageBack();
      await tester.pumpAndSettle();
    }

    setUp(() {
      f = FlakyFacade()
        ..statusValue = joined
        ..convs = [conv('c1', 'room'), conv('c2', 'hall')]
        ..histories = {
          'c1': [from('b', 'm0', 'hi')],
          'c2': [from('b', 'm1', 'hello')],
        };
      n = FakeNotifications();
    });

    testWidgets('while running: opens it; Back returns to the list; marked '
        'read', (tester) async {
      await start(tester);
      expect(open(tester), isNull);
      n.tap('c1');
      await tester.pumpAndSettle();
      expect(open(tester), 'c1');
      expect(f.calls, contains('markRead c1'));
      expect(n.cancelled, contains('c1'));
      await back(tester);
      expect(open(tester), isNull);
      expect(find.byType(ConversationList), findsOneWidget);
    });

    testWidgets('at launch: opens it once the node has started', (
      tester,
    ) async {
      n.launch = 'c2';
      await start(tester);
      expect(open(tester), 'c2');
      await back(tester);
      expect(find.byType(ConversationList), findsOneWidget);
    });

    testWidgets('a conversation that is gone: the list', (tester) async {
      await start(tester);
      await tester.tap(find.text('room'));
      await tester.pumpAndSettle();
      expect(open(tester), 'c1');
      n.tap('gone');
      await tester.pumpAndSettle();
      expect(open(tester), isNull);
      expect(find.byType(ConversationList), findsOneWidget);
    });

    testWidgets('during a busy dialog, for a conversation that is gone: '
        'the list; the dialog closing later takes nothing else', (
      tester,
    ) async {
      await start(tester);
      f.createGate = Completer();
      await tester.tap(find.byKey(const Key('start or join')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('new conversation')));
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('group name field')), 'new');
      await tester.tap(find.byKey(const Key('save group meta')));
      await tester.pump();
      expect(find.textContaining('Creating'), findsOneWidget);
      n.tap('gone');
      await tester.pumpAndSettle();
      expect(find.textContaining('Creating'), findsNothing);
      // Opened over the list once created, as without the tap.
      f.convs = [...f.convs, conv('c0', 'new')];
      f.createGate!.complete();
      await tester.pumpAndSettle();
      expect(open(tester), 'c0');
      await back(tester);
      expect(find.byType(ConversationList), findsOneWidget);
    });

    testWidgets('in the conversation it is for: opened anew, and still '
        'open', (tester) async {
      await start(tester);
      await tester.tap(find.text('room'));
      await tester.pumpAndSettle();
      n.tap('c1');
      await tester.pumpAndSettle();
      expect(open(tester), 'c1');
      expect(
        find.byType(ConversationScreen, skipOffstage: false),
        findsOneWidget,
        reason: 'the old screen is gone',
      );
      f.histories = {
        'c1': [from('b', 'm0', 'hi'), from('b', 'm2', 'here')],
        'c2': f.histories['c2']!,
      };
      f.tick();
      await tester.pumpAndSettle();
      expect(n.shown, isEmpty);
    });

    testWidgets('in another conversation: switches; Back returns to the '
        'list', (tester) async {
      await start(tester);
      await tester.tap(find.text('room'));
      await tester.pumpAndSettle();
      // With a screen over it too.
      await tester.tap(find.byTooltip('Members'));
      await tester.pumpAndSettle();
      n.tap('c2');
      await tester.pumpAndSettle();
      expect(open(tester), 'c2');
      await back(tester);
      expect(open(tester), isNull);
      expect(find.byType(ConversationList), findsOneWidget);
    });

    testWidgets('tapping a notification after two moves (A -> B -> C) opens C '
        'and cancels stale notifications', (tester) async {
      f
        ..convs = [
          conv(
            'hopC',
            'Crew',
            replacesTag: 'hopB',
            ancestorTags: const ['hopB', 'hopA'],
          ),
        ]
        ..histories = {
          'hopC': [from('b', 'm0', 'after two moves')],
        };
      await start(tester);
      // Watcher cancels both superseded ancestors (hopB and hopA).
      expect(n.cancelled, containsAll(['hopB', 'hopA']));
      // Tapping an older notification for hopA opens hopC.
      n.tap('hopA');
      await tester.pumpAndSettle();
      expect(open(tester), 'hopC');
    });
  });
}
