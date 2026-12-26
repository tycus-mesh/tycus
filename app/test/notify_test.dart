import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_local_notifications/flutter_local_notifications.dart'
    hide Message;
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

Message from(String who, String id, String text) => Message(
  from: who,
  mine: false,
  id: id,
  text: text,
  atS: 0,
  originTag: 'c1',
  reactions: const [],
);
Message mine(String id, String text) => Message(
  from: 'aa11bb22cc33dd44',
  mine: true,
  id: id,
  text: text,
  atS: 0,
  originTag: 'c1',
  reactions: const [],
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
            reactions: const [],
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
    // When remote APNs handles background, background/headless states
    // (`hidden`/`paused`/`detached`/`null`) suppress duplicate local alerts,
    // while `inactive` still notifies locally for non-open conversations
    // because iOS `AppDelegate.willPresent` suppresses generic APNs banners
    // during foreground `.inactive` states (Control Center, call overlay, etc.).
    for (final s in [
      AppLifecycleState.hidden,
      AppLifecycleState.paused,
      AppLifecycleState.detached,
      null,
    ]) {
      expect(
        alertFor(s, open, 'c1', remotePushHandlesBackground: true),
        Alert.none,
      );
      expect(
        alertFor(
          s,
          open,
          'c2',
          remotePushHandlesBackground: true,
          suppressListInFront: true,
        ),
        Alert.none,
      );
    }
    expect(
      alertFor(
        AppLifecycleState.inactive,
        open,
        'c2',
        remotePushHandlesBackground: true,
        suppressListInFront: true,
      ),
      Alert.headsUp,
    );
    expect(
      alertFor(
        AppLifecycleState.inactive,
        open,
        'c1',
        remotePushHandlesBackground: true,
        suppressListInFront: true,
      ),
      Alert.none,
    );
    expect(
      alertFor(resumed, open, 'c2', remotePushHandlesBackground: true),
      Alert.headsUp,
    );
    // On iOS (suppressListInFront), the open conversation is also suppressed
    // during cold-launch/foreground transitions (inactive/null), while real
    // background states still fire when remote push is not handling background
    // (e.g. off-grid LoRa).
    for (final s in [AppLifecycleState.inactive, null]) {
      expect(alertFor(s, open, 'c1', suppressListInFront: true), Alert.none);
      expect(alertFor(s, open, 'c2', suppressListInFront: true), Alert.headsUp);
    }
    for (final s in [
      AppLifecycleState.hidden,
      AppLifecycleState.paused,
      AppLifecycleState.detached,
    ]) {
      expect(alertFor(s, open, 'c1', suppressListInFront: true), Alert.headsUp);
    }
    // Opened anew as the old screen closes: open until both are gone.
    open.show(a2, 'c1');
    open.hide(a);
    expect(alertFor(resumed, open, 'c1'), Alert.none);
    open.hide(a2);
    expect(alertFor(resumed, open, 'c1'), Alert.headsUp);
  });

  testWidgets('alertFor suppresses list-in-front alerts on iOS while keeping '
      'Android silent shade notifications and off-grid background alerts', (
    tester,
  ) async {
    final open = OpenScreens();
    await tester.pumpWidget(
      MaterialApp(
        home: Builder(
          builder: (context) {
            open.list = ModalRoute.of(context);
            return const SizedBox.shrink();
          },
        ),
      ),
    );
    expect(open.listInFront, isTrue);
    expect(alertFor(AppLifecycleState.resumed, open, 'c1'), Alert.silent);
    for (final s in [
      AppLifecycleState.resumed,
      AppLifecycleState.inactive,
      null,
    ]) {
      expect(
        alertFor(s, open, 'c1', suppressListInFront: true),
        Alert.none,
        reason: 'iOS list in front suppresses in $s',
      );
    }
    for (final s in [
      AppLifecycleState.hidden,
      AppLifecycleState.paused,
      AppLifecycleState.detached,
    ]) {
      expect(
        alertFor(s, open, 'c1', suppressListInFront: true),
        Alert.headsUp,
        reason: 'off-grid background still alerts in $s',
      );
      expect(
        alertFor(
          s,
          open,
          'c1',
          remotePushHandlesBackground: true,
          suppressListInFront: true,
        ),
        Alert.none,
        reason: 'APNs suppresses background in $s',
      );
    }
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

  group('IosNotifications', () {
    const flnChannel = MethodChannel(
      'dexterous.com/flutter/local_notifications',
    );
    const iosChannel = MethodChannel('tycus/notifications');

    FlutterLocalNotificationsPlatform? savedPlatform;
    late List<MethodCall> flnCalls;
    late List<MethodCall> iosCalls;
    late bool allowedVal;
    late bool canAskVal;
    late bool requestGrants;
    late bool badgeAccepted;
    Completer<void>? requestGate;
    late Map<String, Object?>? launchDetails;

    Future<IosNotifications> createIos() =>
        IosNotifications.createInitialized(channel: iosChannel);

    setUp(() {
      TestWidgetsFlutterBinding.ensureInitialized();
      try {
        savedPlatform = FlutterLocalNotificationsPlatform.instance;
      } catch (_) {
        savedPlatform = null;
      }
      debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
      IOSFlutterLocalNotificationsPlugin.registerWith();

      flnCalls = [];
      iosCalls = [];
      allowedVal = false;
      canAskVal = true;
      requestGrants = true;
      badgeAccepted = true;
      requestGate = null;
      launchDetails = null;

      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(flnChannel, (call) async {
        flnCalls.add(call);
        if (call.method == 'initialize') return true;
        if (call.method == 'getNotificationAppLaunchDetails') {
          return launchDetails ?? const {'notificationLaunchedApp': false};
        }
        return null;
      });
      messenger.setMockMethodCallHandler(iosChannel, (call) async {
        iosCalls.add(call);
        if (call.method == 'request') {
          await requestGate?.future;
          if (canAskVal) {
            canAskVal = false;
            allowedVal = requestGrants;
          }
          return allowedVal;
        }
        return switch (call.method) {
          'allowed' => allowedVal,
          'canAskAgain' => canAskVal,
          'openSettings' => null,
          'scheduleBackgroundRefresh' => null,
          'cancelBackgroundRefresh' => null,
          'setBadgeCount' => badgeAccepted,
          _ => null,
        };
      });
    });

    tearDown(() {
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(flnChannel, null);
      messenger.setMockMethodCallHandler(iosChannel, null);
      if (savedPlatform case final prev?) {
        FlutterLocalNotificationsPlatform.instance = prev;
      }
      debugDefaultTargetPlatformOverride = null;
    });

    test('initialize disables eager permission prompts and delegates '
        'permission/settings/refresh channel methods', () async {
      final ios = await createIos();
      expect(flnCalls.single.method, 'initialize');
      final initArgs = flnCalls.single.arguments as Map<Object?, Object?>;
      expect(initArgs['requestAlertPermission'], isFalse);
      expect(initArgs['requestBadgePermission'], isFalse);
      expect(initArgs['requestSoundPermission'], isFalse);

      expect(await ios.allowed(), isFalse);
      expect(await ios.canAskAgain(), isTrue);
      expect(await ios.request(), isTrue);
      expect(await ios.allowed(), isTrue);
      expect(await ios.canAskAgain(), isFalse);
      await ios.openSettings();
      await ios.setBadgeCount(4);

      expect(iosCalls.map((c) => c.method).toList(), [
        'allowed',
        'canAskAgain',
        'request',
        'allowed',
        'canAskAgain',
        'openSettings',
        'setBadgeCount',
      ]);
      expect(iosCalls.last.arguments, 4);
    });

    test('allowNotifications on iOS prompts once when notDetermined and '
        'opens settings only once previously denied', () async {
      final ios = await createIos();
      // First prompt declined: do not jump immediately to Settings.
      requestGrants = false;
      await allowNotifications(ios);
      expect(iosCalls.map((c) => c.method).toList(), [
        'canAskAgain',
        'request',
      ]);

      // Subsequent tap after refusal: no prompt can show, so open Settings.
      iosCalls.clear();
      await allowNotifications(ios);
      expect(iosCalls.map((c) => c.method).toList(), [
        'canAskAgain',
        'request',
        'canAskAgain',
        'openSettings',
      ]);
    });

    test('keepRunning prompts once (non-fatal if declined) and schedules '
        'refresh; stopRunning cancels refresh on Cold Lock', () async {
      final ios = await createIos();
      requestGrants = false;
      await ios.keepRunning();
      expect(iosCalls.map((c) => c.method).toList(), [
        'canAskAgain',
        'request',
        'scheduleBackgroundRefresh',
      ]);

      // Second keepRunning skips request since status is no longer notDetermined.
      iosCalls.clear();
      await ios.keepRunning();
      expect(iosCalls.map((c) => c.method).toList(), [
        'canAskAgain',
        'scheduleBackgroundRefresh',
      ]);

      // Cold Lock tears down scheduled background refresh, clears badge, and
      // clears delivered notifications.
      iosCalls.clear();
      await ios.stopRunning();
      expect(iosCalls.map((c) => c.method).toList(), [
        'cancelBackgroundRefresh',
        'setBadgeCount',
        'clearDeliveredNotifications',
      ]);
      expect(iosCalls[1].arguments, 0);
    });

    test('stopRunning during keepRunning prompt prevents scheduling '
        'background refresh after Cold Lock', () async {
      final ios = await createIos();
      final gate = Completer<void>();
      requestGate = gate;

      final keepFuture = ios.keepRunning();
      await Future<void>.delayed(Duration.zero);
      await ios.stopRunning();
      gate.complete();
      await keepFuture;

      expect(
        iosCalls.map((c) => c.method),
        isNot(contains('scheduleBackgroundRefresh')),
      );
    });

    test('show formats 1:1, group, silent, and redacted notifications and '
        'cancel uses the matching notification id', () async {
      final ios = await createIos();
      flnCalls.clear();

      // 1:1 heads-up notification: no subtitle, thread grouped by conv.
      await ios.show(
        const Incoming(
          conv: 'conv-dm',
          title: 'Alice',
          group: false,
          lines: [
            IncomingLine(
              from: 'alice-id',
              sender: 'Alice',
              text: 'Hello there',
              atS: 1700000000,
            ),
          ],
          unread: 1,
        ),
        silent: false,
      );
      final dmArgs = flnCalls.last.arguments as Map<Object?, Object?>;
      final dmSpec = dmArgs['platformSpecifics'] as Map<Object?, Object?>;
      expect(dmArgs['title'], 'Alice');
      expect(dmArgs['body'], 'Hello there');
      expect(dmArgs['payload'], 'conv-dm');
      expect(dmSpec['subtitle'], isNull);
      expect(dmSpec['threadIdentifier'], 'conv-dm');
      expect(dmSpec['presentAlert'], isTrue);
      expect(dmSpec['presentBanner'], isTrue);
      expect(dmSpec['presentList'], isTrue);
      expect(dmSpec['presentSound'], isTrue);
      expect(dmSpec['presentBadge'], isTrue);

      // Group silent notification: subtitle is sender, banner/sound suppressed.
      await ios.show(
        const Incoming(
          conv: 'conv-grp',
          title: 'Crew',
          group: true,
          lines: [
            IncomingLine(
              from: 'bob-id',
              sender: 'Bob',
              text: 'On my way',
              atS: 1700000001,
            ),
          ],
          unread: 3,
        ),
        silent: true,
      );
      final grpArgs = flnCalls.last.arguments as Map<Object?, Object?>;
      final grpSpec = grpArgs['platformSpecifics'] as Map<Object?, Object?>;
      expect(grpArgs['title'], 'Crew');
      expect(grpArgs['body'], 'On my way');
      expect(grpSpec['subtitle'], 'Bob');
      expect(grpSpec['threadIdentifier'], 'conv-grp');
      expect(grpSpec['presentAlert'], isFalse);
      expect(grpSpec['presentBanner'], isFalse);
      expect(grpSpec['presentSound'], isFalse);
      expect(grpSpec['presentList'], isTrue);
      expect(grpSpec['presentBadge'], isTrue);

      // Redacted group notification via NewMessages: no sender/text leak.
      final news = NewMessages();
      final groupConv = conv(
        'conv-secret',
        'Secret Ops',
        members: const ['me', 'bob-id', 'carol-id'],
        unread: 1,
      );
      news.update([(groupConv, const [])]);
      final redacted = news.update(
        [
          (groupConv, [from('bob-id', 'm1', 'top secret payload')]),
        ],
        peers: const [Peer(id: 'bob-id', name: 'Bob', up: true)],
        redact: true,
      );
      expect(redacted, hasLength(1));
      await ios.show(redacted.single, silent: false);
      final redArgs = flnCalls.last.arguments as Map<Object?, Object?>;
      final redSpec = redArgs['platformSpecifics'] as Map<Object?, Object?>;
      expect(redArgs['title'], 'Tycus');
      expect(redArgs['body'], 'New message');
      expect(redSpec['subtitle'], isNull);
      expect(redArgs['payload'], 'conv-secret');

      // Cancel passes the exact id used by show.
      await ios.cancel('conv-dm');
      expect(flnCalls.last.method, 'cancel');
      expect(flnCalls.last.arguments, dmArgs['id']);
    });

    test('taps stream and launchTap decode conversation payloads', () async {
      launchDetails = {
        'notificationLaunchedApp': true,
        'notificationResponse': {
          'notificationId': 42,
          'payload': 'conv-cold',
          'notificationResponseType': 0,
        },
      };
      final ios = await createIos();
      expect(await ios.launchTap(), 'conv-cold');

      final tapped = <String>[];
      final sub = ios.taps.listen(tapped.add);
      addTearDown(sub.cancel);

      final codec = const StandardMethodCodec();
      final msg = codec.encodeMethodCall(
        const MethodCall('didReceiveNotificationResponse', {
          'notificationId': 43,
          'payload': 'conv-warm',
          'notificationResponseType': 0,
        }),
      );
      await TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .handlePlatformMessage(flnChannel.name, msg, (_) {});
      await Future<void>.delayed(Duration.zero);
      expect(tapped, ['conv-warm']);
    });

    testWidgets('watchNewMessages syncs total unread badge count on iOS '
        'and clears to 0 once read', (tester) async {
      try {
        final ios = await createIos();
        final f = FlakyFacade()
          ..statusValue = joined
          ..convs = [conv('c1', 'room'), conv('c2', 'hall')]
          ..histories = {
            'c1': [from('b', 'm0', 'old')],
            'c2': [],
          };
        final container = ProviderContainer(
          retry: (_, _) => null,
          overrides: [
            facadeProvider.overrideWithValue(f),
            notificationsProvider.overrideWithValue(ios),
          ],
        );
        addTearDown(container.dispose);
        container.read(sessionActionsProvider).activeDataDir =
            '/tmp/tycus-ios-badge-test';
        final cancelWatch = watchNewMessages(container, (_) {});
        addTearDown(() => cancelWatch?.call());

        await tester.pumpAndSettle();
        List<Object?> badgeCounts() => [
          for (final c in iosCalls)
            if (c.method == 'setBadgeCount') c.arguments,
        ];
        expect(badgeCounts(), [1]);

        // Rejected badge update is not cached and retries on the next tick.
        badgeAccepted = false;
        f.histories = {
          'c1': [from('b', 'm0', 'old')],
          'c2': [from('c', 'm1', 'hey')],
        };
        f.tick();
        await tester.pumpAndSettle();
        expect(badgeCounts(), [1, 2]);

        badgeAccepted = true;
        f.tick();
        await tester.pumpAndSettle();
        expect(badgeCounts(), [1, 2, 2]);

        // Mark both read -> total unread drops to 0.
        await f.markRead('c1');
        await f.markRead('c2');
        await tester.pumpAndSettle();
        expect(badgeCounts().last, 0);
      } finally {
        debugDefaultTargetPlatformOverride = null;
      }
    });
  });

  group('IosBackgroundRefreshHandler', () {
    const bgChannel = MethodChannel('tycus/background');
    const codec = StandardMethodCodec();

    Future<Object?> sendFromIos(String method) async {
      final completer = Completer<Object?>();
      await TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .handlePlatformMessage(
            bgChannel.name,
            codec.encodeMethodCall(MethodCall(method)),
            (ByteData? reply) {
              if (reply == null) {
                completer.complete(null);
              } else {
                completer.complete(codec.decodeEnvelope(reply));
              }
            },
          );
      return completer.future;
    }

    setUp(() {
      TestWidgetsFlutterBinding.ensureInitialized();
    });

    test(
      'calls networkChanged, waits bounded window, and returns true',
      () async {
        var networkCalls = 0;
        final handler = IosBackgroundRefreshHandler(
          isActive: () => true,
          onNetworkChanged: () async => networkCalls++,
          waitDuration: const Duration(milliseconds: 30),
          channel: bgChannel,
        )..attach();
        addTearDown(handler.detach);

        final ok = await sendFromIos('refresh');
        expect(ok, isTrue);
        expect(networkCalls, 1);
      },
    );

    test('aborts immediately on cancelRefresh from iOS', () async {
      var networkCalls = 0;
      final handler = IosBackgroundRefreshHandler(
        isActive: () => true,
        onNetworkChanged: () async => networkCalls++,
        waitDuration: const Duration(seconds: 30),
        channel: bgChannel,
      )..attach();
      addTearDown(handler.detach);

      final refreshFuture = sendFromIos('refresh');
      await Future<void>.delayed(Duration.zero);
      expect(networkCalls, 1);

      await sendFromIos('cancelRefresh');
      expect(await refreshFuture, isFalse);
    });

    test(
      'no-ops safely without touching node when Cold Locked or stopped',
      () async {
        var networkCalls = 0;
        final handler = IosBackgroundRefreshHandler(
          isActive: () => false,
          onNetworkChanged: () async => networkCalls++,
          waitDuration: const Duration(milliseconds: 30),
          channel: bgChannel,
        )..attach();
        addTearDown(handler.detach);

        expect(await sendFromIos('refresh'), isFalse);
        expect(networkCalls, 0);
      },
    );

    test(
      'aborts cleanly if Cold Lock happens while networkChanged is in flight',
      () async {
        var active = true;
        final gate = Completer<void>();
        final handler = IosBackgroundRefreshHandler(
          isActive: () => active,
          onNetworkChanged: () => gate.future,
          waitDuration: const Duration(seconds: 30),
          channel: bgChannel,
        )..attach();
        addTearDown(handler.detach);

        final refreshFuture = sendFromIos('refresh');
        await Future<void>.delayed(Duration.zero);
        active = false;
        handler.cancel(result: false);
        gate.complete();

        expect(await refreshFuture, isFalse);
      },
    );

    test('returns false cleanly if networkChanged throws', () async {
      final handler = IosBackgroundRefreshHandler(
        isActive: () => true,
        onNetworkChanged: () async => throw StateError('node stopped'),
        waitDuration: const Duration(milliseconds: 30),
        channel: bgChannel,
      )..attach();
      addTearDown(handler.detach);

      expect(await sendFromIos('refresh'), isFalse);
    });

    test('unsuspends QUIC on wake, re-suspends on completion and iOS cancel, '
        'handles overlapping cancelRefresh->refresh, and serializes fast pause->resume', () async {
      final calls = <String>[];
      var active = true;
      final lifecycle = IosQuicLifecycle(
        isActive: () => active,
        onSetQuicSuspended: (s) async => calls.add('suspend:$s'),
        onNetworkChanged: () async => calls.add('networkChanged'),
        initialState: AppLifecycleState.paused,
      );
      // Cold background launch suspends QUIC once started.
      await lifecycle.syncLifecycle(AppLifecycleState.paused);
      expect(calls, ['suspend:true']);
      calls.clear();

      final handler = IosBackgroundRefreshHandler(
        isActive: () => active,
        onNetworkChanged: () async => calls.add('unexpected'),
        quicLifecycle: lifecycle,
        waitDuration: const Duration(milliseconds: 30),
        channel: bgChannel,
      )..attach();
      addTearDown(handler.detach);

      // 1. Normal completion unsuspends (rebind+dial) without a redundant
      //    mid-handshake networkChanged, then re-suspends after waitDuration.
      expect(await sendFromIos('refresh'), isTrue);
      expect(calls, ['suspend:false', 'suspend:true']);

      // 2. iOS cancelRefresh (expiration/timeout) also re-suspends QUIC.
      calls.clear();
      final cancelHandler = IosBackgroundRefreshHandler(
        isActive: () => active,
        onNetworkChanged: () async => calls.add('unexpected'),
        quicLifecycle: lifecycle,
        waitDuration: const Duration(seconds: 30),
        channel: bgChannel,
      )..attach();
      addTearDown(cancelHandler.detach);

      final f1 = sendFromIos('refresh');
      await Future<void>.delayed(Duration.zero);
      expect(calls, ['suspend:false']);
      await sendFromIos('cancelRefresh');
      expect(await f1, isFalse);
      expect(calls, ['suspend:false', 'suspend:true']);

      // 3. Back-to-back APNs pushes hand off without cancelRefresh, extending
      //    the active wake without tearing down QUIC or calling networkChanged
      //    (which would rebind UDP sockets mid-handshake).
      calls.clear();
      final f2 = sendFromIos('refresh');
      await Future<void>.delayed(Duration.zero);
      expect(calls, ['suspend:false']);
      final f3 = sendFromIos('refresh');
      expect(await f2, isTrue);
      await Future<void>.delayed(Duration.zero);
      expect(lifecycle.wantSuspended, isFalse);
      expect(calls, ['suspend:false']);

      // 4. Foreground resume during an active refresh clears `_paused` before
      //    cancelling the refresh wait, keeping QUIC up without a spurious
      //    suspend:true tear-down or redundant mid-handshake networkChanged.
      calls.clear();
      final resumeFut = lifecycle.onResumed(notifyNetworkChanged: true);
      cancelHandler.cancel(result: true);
      await resumeFut;
      expect(await f3, isTrue);
      expect(lifecycle.wantSuspended, isFalse);
      expect(calls, isEmpty);

      // 5. Transient hidden -> resumed (never paused / never suspended) still
      //    triggers networkChanged.
      await lifecycle.onResumed(notifyNetworkChanged: true);
      expect(calls, ['networkChanged']);

      // 6. Fast pause -> resume while setQuicSuspended(true) is still in
      //    flight serializes strictly (no concurrent calls; ends unsuspended
      //    without a redundant mid-handshake networkChanged).
      calls.clear();
      final pauseGate = Completer<void>();
      var inFlight = 0;
      var maxConcurrent = 0;
      final serialLifecycle = IosQuicLifecycle(
        isActive: () => true,
        onSetQuicSuspended: (s) async {
          inFlight++;
          if (inFlight > maxConcurrent) maxConcurrent = inFlight;
          calls.add('suspend:$s');
          if (s && !pauseGate.isCompleted) {
            await pauseGate.future;
          }
          inFlight--;
        },
        onNetworkChanged: () async {
          inFlight++;
          if (inFlight > maxConcurrent) maxConcurrent = inFlight;
          calls.add('networkChanged');
          inFlight--;
        },
      );
      final pFut = serialLifecycle.onPaused();
      await Future<void>.delayed(Duration.zero);
      final rFut = serialLifecycle.onResumed(notifyNetworkChanged: true);
      pauseGate.complete();
      await Future.wait([pFut, rFut]);
      expect(maxConcurrent, 1);
      expect(calls, ['suspend:true', 'suspend:false']);
      expect(serialLifecycle.wantSuspended, isFalse);

      // 7. Handoff when isActive() flipped false cancels the prior wake
      //    instead of orphaning it with QUIC unsuspended.
      calls.clear();
      active = true;
      await lifecycle.onPaused();
      expect(calls, ['suspend:true']);
      calls.clear();
      final f4 = sendFromIos('refresh');
      await Future<void>.delayed(Duration.zero);
      expect(calls, ['suspend:false']);
      active = false;
      expect(await sendFromIos('refresh'), isFalse);
      expect(await f4, isFalse);

      // 8. Handoff while prevBegin is in flight does not re-invoke
      //    beginRefresh if cancelled before prevBegin throws.
      var beginCalls = 0;
      final beginGate = Completer<void>();
      final raceHandler = IosBackgroundRefreshHandler(
        isActive: () => true,
        onNetworkChanged: () async {
          beginCalls++;
          await beginGate.future;
        },
        waitDuration: const Duration(seconds: 30),
        channel: bgChannel,
      )..attach();
      addTearDown(raceHandler.detach);
      final r1 = sendFromIos('refresh');
      await Future<void>.delayed(Duration.zero);
      final r2 = sendFromIos('refresh');
      await Future<void>.delayed(Duration.zero);
      raceHandler.cancel(result: false);
      beginGate.completeError(StateError('transient'));
      expect(await r1, isFalse);
      expect(await r2, isFalse);
      expect(beginCalls, 1);

      // 9. Foreground resume past recentResumeWindow (e.g. an extended
      //    multi-push wake that sat backgrounded for several seconds) invokes
      //    networkChanged to revive any defunct socket and run pull_all(),
      //    while resuming within recentResumeWindow still avoids a mid-handshake
      //    rebind.
      var fakeNow = DateTime.utc(2026, 12, 18, 13, 35, 36);
      final timedCalls = <String>[];
      final timedLifecycle = IosQuicLifecycle(
        isActive: () => true,
        onSetQuicSuspended: (s) async => timedCalls.add('suspend:$s'),
        onNetworkChanged: () async => timedCalls.add('networkChanged'),
        initialState: AppLifecycleState.paused,
        now: () => fakeNow,
      );
      await timedLifecycle.syncLifecycle(AppLifecycleState.paused);
      final timedHandler = IosBackgroundRefreshHandler(
        isActive: () => true,
        onNetworkChanged: () async => timedCalls.add('unexpected'),
        quicLifecycle: timedLifecycle,
        waitDuration: const Duration(seconds: 30),
        channel: bgChannel,
      )..attach();
      addTearDown(timedHandler.detach);

      // Fresh wake (< 1.5s): foreground resume skips networkChanged.
      timedCalls.clear();
      final w1 = sendFromIos('refresh');
      await Future<void>.delayed(Duration.zero);
      expect(timedCalls, ['suspend:false']);
      fakeNow = fakeNow.add(const Duration(milliseconds: 500));
      timedCalls.clear();
      final freshResumed = timedLifecycle.onResumed(notifyNetworkChanged: true);
      timedHandler.cancel(result: true);
      await freshResumed;
      expect(await w1, isTrue);
      expect(timedCalls, isEmpty);

      // Extended multi-push wake (>= 1.5s): foreground resume triggers
      // networkChanged without suspending QUIC.
      await timedLifecycle.onPaused();
      timedCalls.clear();
      final w2 = sendFromIos('refresh');
      await Future<void>.delayed(Duration.zero);
      fakeNow = fakeNow.add(const Duration(seconds: 3));
      final w3 = sendFromIos('refresh');
      expect(await w2, isTrue);
      await Future<void>.delayed(Duration.zero);
      expect(timedCalls, ['suspend:false']);

      fakeNow = fakeNow.add(const Duration(seconds: 7));
      timedCalls.clear();
      final staleResumed = timedLifecycle.onResumed(notifyNetworkChanged: true);
      timedHandler.cancel(result: true);
      await staleResumed;
      expect(await w3, isTrue);
      expect(timedLifecycle.wantSuspended, isFalse);
      expect(timedCalls, ['networkChanged']);

      // Backward clock step (NTP/NITZ) fails safe and triggers networkChanged.
      await timedLifecycle.onPaused();
      timedCalls.clear();
      final w4 = sendFromIos('refresh');
      await Future<void>.delayed(Duration.zero);
      fakeNow = fakeNow.subtract(const Duration(seconds: 5));
      timedCalls.clear();
      final skewResumed = timedLifecycle.onResumed(notifyNetworkChanged: true);
      timedHandler.cancel(result: true);
      await skewResumed;
      expect(await w4, isTrue);
      expect(timedCalls, ['networkChanged']);
    });
  });

  group('IosPushCoordinator', () {
    const pushChannel = MethodChannel('tycus/push');
    const codec = StandardMethodCodec();
    const relayUrl = 'https://push.tycus.chat';
    final tokenA = 'a' * 64;
    final tokenB = 'b' * 64;
    final pushId1 = '1' * 32;
    final pushId2 = '2' * 32;
    final pushId3 = '3' * 32;
    final authToken1 = 'c' * 64;
    final authToken2 = 'd' * 64;
    final authToken3 = 'e' * 64;

    late Directory rootDir;
    late String profileADir;
    late String profileBDir;
    late FakeFacade facade;
    late _FakePushRelayClient relay;
    late List<MethodCall> nativeCalls;
    Map<String, Object?>? cachedNativeToken;

    Future<void> emitToken(String token, {bool sandbox = false}) async {
      final msg = codec.encodeMethodCall(
        MethodCall('onToken', {'token': token, 'sandbox': sandbox}),
      );
      await TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .handlePlatformMessage(pushChannel.name, msg, (_) {});
      await Future<void>.delayed(Duration.zero);
    }

    setUp(() {
      TestWidgetsFlutterBinding.ensureInitialized();
      rootDir = Directory.systemTemp.createTempSync('tycus_push_test_');
      profileADir = '${rootDir.path}/profiles/a';
      profileBDir = '${rootDir.path}/profiles/b';
      Directory(profileADir).createSync(recursive: true);
      Directory(profileBDir).createSync(recursive: true);
      facade = FakeFacade()..started = true;
      relay = _FakePushRelayClient();
      nativeCalls = [];
      cachedNativeToken = null;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(pushChannel, (call) async {
            nativeCalls.add(call);
            return switch (call.method) {
              'register' => null,
              'getToken' => cachedNativeToken,
              _ => null,
            };
          });
    });

    tearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(pushChannel, null);
      if (rootDir.existsSync()) {
        rootDir.deleteSync(recursive: true);
      }
    });

    test('token received registers with relay, caches push_reg.json under '
        'profileRootDir, and calls facade.setPushRegistration', () async {
      relay.nextResponses.add(
        PushRelayResponse(
          pushId: pushId1,
          pushUrl: '$relayUrl/v1/notify/$pushId1',
          authToken: authToken1,
        ),
      );
      final coord = IosPushCoordinator(
        facade: facade,
        cacheDir: () async => rootDir.path,
        relayBaseUrl: relayUrl,
        channel: pushChannel,
        relayClient: relay,
      );
      addTearDown(coord.detach);

      await coord.attach();
      expect(nativeCalls.map((c) => c.method), ['register', 'getToken']);

      await coord.onSessionStarted(profileADir);
      expect(relay.registerCalls, isEmpty, reason: 'waiting for APNs token');
      // Retrying sync while attached with no token re-requests APNs registration
      // so offline launches recover automatically once online.
      expect(nativeCalls.map((c) => c.method), [
        'register',
        'getToken',
        'register',
      ]);

      await emitToken(tokenA, sandbox: true);
      await coord.sync();

      expect(relay.registerCalls, hasLength(1));
      expect(relay.registerCalls.single.relayBaseUrl, relayUrl);
      expect(relay.registerCalls.single.apnsToken, tokenA);
      expect(relay.registerCalls.single.sandbox, isTrue);

      expect(facade.pushUrl, '$relayUrl/v1/notify/$pushId1');
      expect(facade.pushAuthToken, authToken1);

      final regFile = File('${rootDir.path}/${IosPushCoordinator.regFileName}');
      expect(regFile.existsSync(), isTrue);
      final cached = jsonDecode(regFile.readAsStringSync()) as Map;
      expect(cached['data_dir'], profileADir);
      expect(cached['apns_token'], tokenA);
      expect(cached['sandbox'], isTrue);
      expect(cached['push_id'], pushId1);
      expect(cached['push_url'], '$relayUrl/v1/notify/$pushId1');
      expect(cached['auth_token'], authToken1);
    });

    test('restart or unlock with matching cached push_reg.json skips HTTP '
        '/v1/register and directly sets facade registration', () async {
      final now = DateTime.utc(2026, 6, 15, 12);
      File('${rootDir.path}/${IosPushCoordinator.regFileName}')
          .writeAsStringSync(
            jsonEncode({
              'relay_url': relayUrl,
              'apns_token': tokenA,
              'sandbox': false,
              'data_dir': profileADir,
              'push_id': pushId1,
              'push_url': '$relayUrl/v1/notify/$pushId1',
              'auth_token': authToken1,
              'registered_at_ms': now
                  .subtract(const Duration(days: 5))
                  .millisecondsSinceEpoch,
            }),
          );
      cachedNativeToken = {'token': tokenA.toUpperCase(), 'sandbox': false};

      final coord = IosPushCoordinator(
        facade: facade,
        cacheDir: () async => rootDir.path,
        relayBaseUrl: relayUrl,
        channel: pushChannel,
        relayClient: relay,
        now: () => now,
      );
      addTearDown(coord.detach);

      await coord.attach();
      await coord.onSessionStarted(profileADir);

      expect(relay.registerCalls, isEmpty);
      expect(facade.pushUrl, '$relayUrl/v1/notify/$pushId1');
      expect(facade.pushAuthToken, authToken1);

      // Cold Lock clears facade registration but keeps cache for same profile.
      await coord.onSessionStopped();
      expect(facade.pushUrl, isNull);
      expect(
        File('${rootDir.path}/${IosPushCoordinator.regFileName}').existsSync(),
        isTrue,
      );

      // Unlocking the same profile reuses cache without hitting /v1/register.
      await coord.onSessionStarted(profileADir);
      expect(relay.registerCalls, isEmpty);
      expect(facade.pushUrl, '$relayUrl/v1/notify/$pushId1');
      expect(facade.pushAuthToken, authToken1);
    });

    test('legacy push_reg.json without registered_at_ms and registrations '
        'older than 14 days force a fresh /v1/register', () async {
      var clock = DateTime.utc(2026, 6, 15, 12);
      // 1. Legacy cached entry without registered_at_ms refreshes once.
      File('${rootDir.path}/${IosPushCoordinator.regFileName}')
          .writeAsStringSync(
            jsonEncode({
              'relay_url': relayUrl,
              'apns_token': tokenA,
              'sandbox': false,
              'data_dir': profileADir,
              'push_id': pushId1,
              'push_url': '$relayUrl/v1/notify/$pushId1',
              'auth_token': authToken1,
            }),
          );
      relay.nextResponses.addAll([
        PushRelayResponse(
          pushId: pushId2,
          pushUrl: '$relayUrl/v1/notify/$pushId2',
          authToken: authToken2,
        ),
        PushRelayResponse(
          pushId: pushId3,
          pushUrl: '$relayUrl/v1/notify/$pushId3',
          authToken: authToken3,
        ),
      ]);
      cachedNativeToken = {'token': tokenA, 'sandbox': false};

      final coord = IosPushCoordinator(
        facade: facade,
        cacheDir: () async => rootDir.path,
        relayBaseUrl: relayUrl,
        channel: pushChannel,
        relayClient: relay,
        now: () => clock,
      );
      addTearDown(coord.detach);

      await coord.attach();
      await coord.onSessionStarted(profileADir);

      expect(relay.registerCalls, hasLength(1));
      expect(facade.pushUrl, '$relayUrl/v1/notify/$pushId2');
      final saved =
          jsonDecode(
                File(
                  '${rootDir.path}/${IosPushCoordinator.regFileName}',
                ).readAsStringSync(),
              )
              as Map<String, Object?>;
      expect(saved['registered_at_ms'], clock.millisecondsSinceEpoch);

      // 2. Small backward NTP clock skew (10 min) stays fresh -> no re-register.
      clock = clock.subtract(const Duration(minutes: 10));
      await coord.sync();
      expect(relay.registerCalls, hasLength(1));

      // 3. Advancing 13 days stays fresh -> no re-register.
      clock = DateTime.utc(2026, 6, 15, 12).add(const Duration(days: 13));
      await coord.sync();
      expect(relay.registerCalls, hasLength(1));

      // 4. Advancing to 14 days forces a fresh /v1/register even while in-memory
      //    _syncedToFacade still matches.
      clock = DateTime.utc(2026, 6, 15, 12).add(const Duration(days: 14));
      await coord.sync();
      expect(relay.registerCalls, hasLength(2));
      expect(facade.pushUrl, '$relayUrl/v1/notify/$pushId3');
    });

    test('stale or legacy push_reg.json falls back to cached registration on '
        'relay failure without clearing retry backoff, then refreshes later', () async {
      var clock = DateTime.utc(2026, 6, 15, 12);
      File('${rootDir.path}/${IosPushCoordinator.regFileName}')
          .writeAsStringSync(
            jsonEncode({
              'relay_url': relayUrl,
              'apns_token': tokenA,
              'sandbox': false,
              'data_dir': profileADir,
              'push_id': pushId1,
              'push_url': '$relayUrl/v1/notify/$pushId1',
              'auth_token': authToken1,
            }),
          );
      relay.nextErrors.add(const SocketException('relay unreachable'));
      cachedNativeToken = {'token': tokenA, 'sandbox': false};

      final coord = IosPushCoordinator(
        facade: facade,
        cacheDir: () async => rootDir.path,
        relayBaseUrl: relayUrl,
        channel: pushChannel,
        relayClient: relay,
        now: () => clock,
      );
      addTearDown(coord.detach);

      await coord.attach();
      await coord.onSessionStarted(profileADir);

      // Refresh failed, so cached registration was still applied to the facade.
      expect(relay.registerCalls, hasLength(1));
      expect(facade.pushUrl, '$relayUrl/v1/notify/$pushId1');
      expect(facade.pushAuthToken, authToken1);

      // Backoff is preserved (no immediate retry before 5 s).
      await coord.sync();
      expect(relay.registerCalls, hasLength(1));

      // Once backoff elapses and the relay recovers, refresh completes.
      relay.nextResponses.add(
        PushRelayResponse(
          pushId: pushId2,
          pushUrl: '$relayUrl/v1/notify/$pushId2',
          authToken: authToken2,
        ),
      );
      clock = clock.add(const Duration(seconds: 6));
      await coord.sync();
      expect(relay.registerCalls, hasLength(2));
      expect(facade.pushUrl, '$relayUrl/v1/notify/$pushId2');
      expect(facade.pushAuthToken, authToken2);
    });

    test(
      'switching profiles A -> B -> A rotates relay registration instead of '
      'reusing invalidated push_id, and removing inactive A keeps B',
      () async {
        relay.nextResponses.addAll([
          PushRelayResponse(
            pushId: pushId1,
            pushUrl: '$relayUrl/v1/notify/$pushId1',
            authToken: authToken1,
          ),
          PushRelayResponse(
            pushId: pushId2,
            pushUrl: '$relayUrl/v1/notify/$pushId2',
            authToken: authToken2,
          ),
          PushRelayResponse(
            pushId: pushId3,
            pushUrl: '$relayUrl/v1/notify/$pushId3',
            authToken: authToken3,
          ),
        ]);
        cachedNativeToken = {'token': tokenA, 'sandbox': false};
        final coord = IosPushCoordinator(
          facade: facade,
          cacheDir: () async => rootDir.path,
          relayBaseUrl: relayUrl,
          channel: pushChannel,
          relayClient: relay,
        );
        addTearDown(coord.detach);

        await coord.attach();
        await coord.onSessionStarted(profileADir);
        expect(relay.registerCalls, hasLength(1));
        expect(facade.pushUrl, '$relayUrl/v1/notify/$pushId1');

        // Switch A -> B: rotates relay push_id + auth_token for B.
        await coord.onSessionStopped();
        await coord.onSessionStarted(profileBDir);
        expect(relay.registerCalls, hasLength(2));
        expect(facade.pushUrl, '$relayUrl/v1/notify/$pushId2');
        expect(facade.pushAuthToken, authToken2);

        // Removing inactive profile A must NOT unregister active profile B or
        // delete push_reg.json.
        await coord.onProfileRemoved(profileADir, clearFacade: false);
        expect(relay.unregisterCalls, isEmpty);
        expect(
          File('${rootDir.path}/${IosPushCoordinator.regFileName}')
              .existsSync(),
          isTrue,
        );
        expect(facade.pushUrl, '$relayUrl/v1/notify/$pushId2');

        // Switch B -> A: A must re-register (pushId1 was deduplicated/deleted
        // on the relay when B registered).
        await coord.onSessionStopped();
        await coord.onSessionStarted(profileADir);
        expect(relay.registerCalls, hasLength(3));
        expect(facade.pushUrl, '$relayUrl/v1/notify/$pushId3');
        expect(facade.pushAuthToken, authToken3);
      },
    );

    test('APNs token rotation re-registers, updates push_reg.json, and '
        'updates facade registration', () async {
      relay.nextResponses.addAll([
        PushRelayResponse(
          pushId: pushId1,
          pushUrl: '$relayUrl/v1/notify/$pushId1',
          authToken: authToken1,
        ),
        PushRelayResponse(
          pushId: pushId2,
          pushUrl: '$relayUrl/v1/notify/$pushId2',
          authToken: authToken2,
        ),
      ]);
      final coord = IosPushCoordinator(
        facade: facade,
        cacheDir: () async => rootDir.path,
        relayBaseUrl: relayUrl,
        channel: pushChannel,
        relayClient: relay,
      );
      addTearDown(coord.detach);

      await coord.attach();
      await coord.onSessionStarted(profileADir);
      await emitToken(tokenA, sandbox: false);
      await coord.sync();
      expect(facade.pushUrl, '$relayUrl/v1/notify/$pushId1');

      await emitToken(tokenB, sandbox: false);
      await coord.sync();

      expect(relay.registerCalls, hasLength(2));
      expect(relay.registerCalls.last.apnsToken, tokenB);
      expect(facade.pushUrl, '$relayUrl/v1/notify/$pushId2');
      expect(facade.pushAuthToken, authToken2);

      final cached = jsonDecode(
        File('${rootDir.path}/${IosPushCoordinator.regFileName}')
            .readAsStringSync(),
      ) as Map;
      expect(cached['apns_token'], tokenB);
      expect(cached['push_id'], pushId2);
      expect(cached['auth_token'], authToken2);
    });

    test(
      'profile removal calls DELETE /v1/register/{push_id} with Bearer '
      'auth, deletes push_reg.json, and clears facade registration',
      () async {
        relay.nextResponses.add(
          PushRelayResponse(
            pushId: pushId1,
            pushUrl: '$relayUrl/v1/notify/$pushId1',
            authToken: authToken1,
          ),
        );
        cachedNativeToken = {'token': tokenA, 'sandbox': false};
        final coord = IosPushCoordinator(
          facade: facade,
          cacheDir: () async => rootDir.path,
          relayBaseUrl: relayUrl,
          channel: pushChannel,
          relayClient: relay,
        );
        addTearDown(coord.detach);

        await coord.attach();
        await coord.onSessionStarted(profileADir);
        expect(facade.pushUrl, '$relayUrl/v1/notify/$pushId1');

        await coord.onProfileRemoved(profileADir);

        expect(relay.unregisterCalls, hasLength(1));
        expect(relay.unregisterCalls.single.relayBaseUrl, relayUrl);
        expect(relay.unregisterCalls.single.pushId, pushId1);
        expect(relay.unregisterCalls.single.authToken, authToken1);
        expect(
          File('${rootDir.path}/${IosPushCoordinator.regFileName}')
              .existsSync(),
          isFalse,
        );
        expect(facade.pushUrl, isNull);
        expect(facade.calls, contains('clearPushRegistration'));
      },
    );

    test('transient HTTP failure backs off without throwing and retries '
        'cleanly on next sync', () async {
      var now = DateTime.utc(2026, 1, 1, 12, 0, 0);
      relay.nextErrors.addAll([
        const PushRelayHttpException(500, 'server error'),
        TimeoutException('timed out'),
      ]);
      relay.nextResponses.add(
        PushRelayResponse(
          pushId: pushId1,
          pushUrl: '$relayUrl/v1/notify/$pushId1',
          authToken: authToken1,
        ),
      );
      cachedNativeToken = {'token': tokenA, 'sandbox': false};
      final coord = IosPushCoordinator(
        facade: facade,
        cacheDir: () async => rootDir.path,
        relayBaseUrl: relayUrl,
        channel: pushChannel,
        relayClient: relay,
        now: () => now,
        initialBackoff: const Duration(seconds: 5),
      );
      addTearDown(coord.detach);

      await coord.attach();
      await coord.onSessionStarted(profileADir);
      expect(relay.registerCalls, hasLength(1));
      expect(facade.pushUrl, isNull);

      // Immediate retry inside backoff window is skipped.
      await coord.sync();
      expect(relay.registerCalls, hasLength(1));

      // Advance past first 5s backoff -> hits TimeoutException, backs off 10s.
      now = now.add(const Duration(seconds: 5));
      await coord.sync();
      expect(relay.registerCalls, hasLength(2));
      expect(facade.pushUrl, isNull);

      // Still inside 10s backoff window.
      now = now.add(const Duration(seconds: 9));
      await coord.sync();
      expect(relay.registerCalls, hasLength(2));

      // Advance past 10s backoff -> succeeds.
      now = now.add(const Duration(seconds: 1));
      await coord.sync();
      expect(relay.registerCalls, hasLength(3));
      expect(facade.pushUrl, '$relayUrl/v1/notify/$pushId1');
      expect(facade.pushAuthToken, authToken1);
    });

    test('stale HTTP failure during session switch does not poison new '
        'session backoff', () async {
      final now = DateTime.utc(2026, 1, 1, 12, 0, 0);
      final staleGate = Completer<PushRelayResponse>();
      relay.pendingRegisters.add(staleGate.future);
      relay.nextResponses.add(
        PushRelayResponse(
          pushId: pushId2,
          pushUrl: '$relayUrl/v1/notify/$pushId2',
          authToken: authToken2,
        ),
      );
      cachedNativeToken = {'token': tokenA, 'sandbox': false};
      final coord = IosPushCoordinator(
        facade: facade,
        cacheDir: () async => rootDir.path,
        relayBaseUrl: relayUrl,
        channel: pushChannel,
        relayClient: relay,
        now: () => now,
        initialBackoff: const Duration(seconds: 60),
      );
      addTearDown(coord.detach);

      await coord.attach();
      final startA = coord.onSessionStarted(profileADir);
      await Future<void>.delayed(Duration.zero);
      expect(relay.registerCalls, hasLength(1));

      // Switch to profile B while profile A's HTTP register is still in flight.
      await coord.onSessionStopped();
      final startB = coord.onSessionStarted(profileBDir);
      await Future<void>.delayed(Duration.zero);

      // Profile A's stale HTTP call fails: must NOT poison profile B's backoff.
      staleGate.completeError(const PushRelayHttpException(500, 'stale error'));
      await Future.wait([startA, startB]);

      expect(relay.registerCalls, hasLength(2));
      expect(facade.pushUrl, '$relayUrl/v1/notify/$pushId2');
      expect(facade.pushAuthToken, authToken2);
    });

    test('onSessionStopped waits for in-flight setPushRegistration before '
        'calling clearPushRegistration', () async {
      final setGate = Completer<void>();
      final gatedFacade = _GatedPushFacade(setGate: setGate)..started = true;
      relay.nextResponses.add(
        PushRelayResponse(
          pushId: pushId1,
          pushUrl: '$relayUrl/v1/notify/$pushId1',
          authToken: authToken1,
        ),
      );
      cachedNativeToken = {'token': tokenA, 'sandbox': false};
      final coord = IosPushCoordinator(
        facade: gatedFacade,
        cacheDir: () async => rootDir.path,
        relayBaseUrl: relayUrl,
        channel: pushChannel,
        relayClient: relay,
      );
      addTearDown(coord.detach);

      await coord.attach();
      final startFuture = coord.onSessionStarted(profileADir);
      await Future<void>.delayed(Duration.zero);
      expect(gatedFacade.events, ['set:start']);

      final stopFuture = coord.onSessionStopped();
      await Future<void>.delayed(Duration.zero);
      // clearPushRegistration must wait until setPushRegistration finishes.
      expect(gatedFacade.events, ['set:start']);

      setGate.complete();
      await Future.wait([startFuture, stopFuture]);

      expect(gatedFacade.events, ['set:start', 'set:done', 'clear']);
      expect(gatedFacade.pushUrl, isNull);
    });

    test(
      'empty or insecure relayBaseUrl disables coordinator as a no-op',
      () async {
        cachedNativeToken = {'token': tokenA, 'sandbox': false};
        for (final badUrl in [
          '',
          'http://push.tycus.chat',
          'https://push.tycus.chat?foo=bar',
          'https://push.tycus.chat#frag',
        ]) {
          final coord = IosPushCoordinator(
            facade: facade,
            cacheDir: () async => rootDir.path,
            relayBaseUrl: badUrl,
            channel: pushChannel,
            relayClient: relay,
          );
          addTearDown(coord.detach);

          expect(coord.enabled, isFalse, reason: 'badUrl=$badUrl');
          await coord.attach();
          await coord.onSessionStarted(profileADir);
          await coord.sync(force: true);
          await coord.onSessionStopped();
          await coord.onProfileRemoved(profileADir);
        }

        expect(nativeCalls, isEmpty);
        expect(relay.registerCalls, isEmpty);
        expect(relay.unregisterCalls, isEmpty);
        expect(facade.calls, isEmpty);
      },
    );

    test('HttpPushRelayClient rejects plaintext http by default, refuses 302 '
        'redirects, validates fields, and speaks POST/DELETE over HTTP', () async {
      await HttpOverrides.runWithHttpOverrides(() async {
        final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(() => server.close(force: true));

        final seen = <String>[];
        String? seenBearer;
        Map<String, Object?>? seenBody;
        var registerStatus = HttpStatus.ok;
        String? registerBodyOverride;
        var deleteStatus = HttpStatus.noContent;
        final baseUrl = 'http://127.0.0.1:${server.port}';

        server.listen((req) async {
          seen.add('${req.method} ${req.uri.path}');
          if (req.method == 'POST' && req.uri.path == '/v1/register') {
            final raw = await utf8.decoder.bind(req).join();
            seenBody = (jsonDecode(raw) as Map).cast<String, Object?>();
            req.response.statusCode = registerStatus;
            if (registerStatus == HttpStatus.found) {
              req.response.headers.set(
                HttpHeaders.locationHeader,
                '$baseUrl/redirected',
              );
            } else if (registerStatus == HttpStatus.tooManyRequests) {
              req.response.headers.set(HttpHeaders.retryAfterHeader, '42');
            } else if (registerStatus == HttpStatus.ok) {
              req.response.headers.contentType = ContentType.json;
              req.response.write(
                registerBodyOverride ??
                    jsonEncode({
                      'push_id': pushId1,
                      'push_url': '$relayUrl/v1/notify/$pushId1',
                      'auth_token': authToken1,
                    }),
              );
            }
            await req.response.close();
            return;
          }
          if (req.method == 'DELETE' &&
              req.uri.path == '/v1/register/$pushId1') {
            seenBearer = req.headers.value(HttpHeaders.authorizationHeader);
            req.response.statusCode = deleteStatus;
            if (deleteStatus == HttpStatus.found) {
              req.response.headers.set(
                HttpHeaders.locationHeader,
                '$baseUrl/redirected',
              );
            }
            await req.response.close();
            return;
          }
          req.response.statusCode = HttpStatus.notFound;
          await req.response.close();
        });

        // Default client rejects plaintext http:// without sending any request.
        final strictClient = HttpPushRelayClient();
        await expectLater(
          () => strictClient.register(
            relayBaseUrl: baseUrl,
            apnsToken: tokenA,
            sandbox: false,
          ),
          throwsFormatException,
        );
        await expectLater(
          () => strictClient.unregister(
            relayBaseUrl: baseUrl,
            pushId: pushId1,
            authToken: authToken1,
          ),
          throwsFormatException,
        );
        expect(seen, isEmpty);

        final client = HttpPushRelayClient(allowInsecureHttp: true);

        final resp = await client.register(
          relayBaseUrl: baseUrl,
          apnsToken: tokenA,
          sandbox: true,
        );
        expect(resp.pushId, pushId1);
        expect(resp.pushUrl, '$relayUrl/v1/notify/$pushId1');
        expect(resp.authToken, authToken1);
        expect(seenBody, {'apns_token': tokenA, 'sandbox': true});

        // Non-string JSON field throws FormatException (never TypeError).
        registerBodyOverride = jsonEncode({
          'push_id': 12345,
          'push_url': '$relayUrl/v1/notify/$pushId1',
          'auth_token': authToken1,
        });
        await expectLater(
          () => client.register(
            relayBaseUrl: baseUrl,
            apnsToken: tokenA,
            sandbox: false,
          ),
          throwsFormatException,
        );

        // Oversized push_url (>256 chars) throws FormatException.
        registerBodyOverride = jsonEncode({
          'push_id': pushId1,
          'push_url': '$relayUrl/${'x' * 250}/v1/notify/$pushId1',
          'auth_token': authToken1,
        });
        await expectLater(
          () => client.register(
            relayBaseUrl: baseUrl,
            apnsToken: tokenA,
            sandbox: false,
          ),
          throwsFormatException,
        );
        registerBodyOverride = null;

        // 302 redirect on register is NOT followed.
        registerStatus = HttpStatus.found;
        await expectLater(
          () => client.register(
            relayBaseUrl: baseUrl,
            apnsToken: tokenA,
            sandbox: false,
          ),
          throwsA(
            isA<PushRelayHttpException>().having(
              (e) => e.statusCode,
              'statusCode',
              302,
            ),
          ),
        );

        registerStatus = HttpStatus.tooManyRequests;
        await expectLater(
          () => client.register(
            relayBaseUrl: baseUrl,
            apnsToken: tokenA,
            sandbox: false,
          ),
          throwsA(
            isA<PushRelayHttpException>()
                .having((e) => e.statusCode, 'statusCode', 429)
                .having(
                  (e) => e.retryAfter,
                  'retryAfter',
                  const Duration(seconds: 42),
                ),
          ),
        );

        // 302 redirect on unregister is NOT followed.
        deleteStatus = HttpStatus.found;
        await expectLater(
          () => client.unregister(
            relayBaseUrl: baseUrl,
            pushId: pushId1,
            authToken: authToken1,
          ),
          throwsA(
            isA<PushRelayHttpException>().having(
              (e) => e.statusCode,
              'statusCode',
              302,
            ),
          ),
        );

        deleteStatus = HttpStatus.noContent;
        await client.unregister(
          relayBaseUrl: baseUrl,
          pushId: pushId1,
          authToken: authToken1,
        );
        expect(seenBearer, 'Bearer $authToken1');

        deleteStatus = HttpStatus.notFound;
        await client.unregister(
          relayBaseUrl: baseUrl,
          pushId: pushId1,
          authToken: authToken1,
        );
        expect(
          seen.where((s) => s.contains('/redirected')),
          isEmpty,
          reason: 'redirects must never be followed',
        );
        expect(seen, [
          'POST /v1/register',
          'POST /v1/register',
          'POST /v1/register',
          'POST /v1/register',
          'POST /v1/register',
          'DELETE /v1/register/$pushId1',
          'DELETE /v1/register/$pushId1',
          'DELETE /v1/register/$pushId1',
        ]);
      }, _DirectHttpOverrides());
    });

    testWidgets('Startup wires IosPushCoordinator on start and resume', (
      tester,
    ) async {
      var now = DateTime.utc(2026, 1, 1, 12, 0, 0);
      relay.nextErrors.add(const PushRelayHttpException(503, 'unavailable'));
      relay.nextResponses.add(
        PushRelayResponse(
          pushId: pushId1,
          pushUrl: '$relayUrl/v1/notify/$pushId1',
          authToken: authToken1,
        ),
      );
      cachedNativeToken = {'token': tokenA, 'sandbox': false};
      final coord = IosPushCoordinator(
        facade: facade,
        cacheDir: () async => rootDir.path,
        relayBaseUrl: relayUrl,
        channel: pushChannel,
        relayClient: relay,
        now: () => now,
        initialBackoff: const Duration(seconds: 5),
      );

      lifecycle(tester, toForeground);
      await tester.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [
            facadeProvider.overrideWithValue(facade),
            notificationsProvider.overrideWithValue(FakeNotifications()),
            iosPushCoordinatorProvider.overrideWithValue(coord),
            dataDirProvider.overrideWith((_) async => profileADir),
          ],
          child: const MaterialApp(home: Startup()),
        ),
      );
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('name')), 'iphone');
      await tester.tap(find.text('Start'));
      await tester.pumpAndSettle();

      // First attempt failed with 503; Startup stays healthy on Home.
      expect(find.byType(Home), findsOneWidget);
      expect(relay.registerCalls, hasLength(1));
      expect(facade.pushUrl, isNull);

      // App resumes after backoff -> retries and registers with facade.
      now = now.add(const Duration(seconds: 6));
      lifecycle(tester, toBackground);
      lifecycle(tester, toForeground);
      await tester.pumpAndSettle();

      expect(relay.registerCalls, hasLength(2));
      expect(facade.pushUrl, '$relayUrl/v1/notify/$pushId1');
      expect(facade.pushAuthToken, authToken1);
    });

    testWidgets(
      'watchNewMessages uses home-server pushSynced + issuer QUIC link for '
      'background suppression and clears delivered alerts only in foreground',
      (tester) async {
        const issuerId = 'ff00ff00ff00ff00ff00ff00ff00ff00';
        const otherId = 'ee00ee00ee00ee00ee00ee00ee00ee00';
        const issuerPeerUp = Peer(id: issuerId, name: 'tycus-gw', up: true);
        const issuerPeerDown = Peer(id: issuerId, name: 'tycus-gw', up: false);
        const otherPeerUp = Peer(id: otherId, name: 'lan-peer', up: true);

        const issuerQuicStatus = Status(
          issuer: issuerId,
          canInvite: false,
          linksUp: ['tycus-gw'],
          held: [],
          dropped: [],
          interfaces: [
            InterfaceStatus(
              name: 'quic0',
              quic: QuicState(linksUp: ['tycus-gw']),
            ),
          ],
        );
        final loraOnlyStatus = Status(
          issuer: issuerId,
          canInvite: false,
          linksUp: const ['tycus-gw'],
          held: const [],
          dropped: const [],
          interfaces: [
            const InterfaceStatus(
              name: 'quic0',
              quic: QuicState(linksUp: []),
            ),
            radioStatus('rnode-ble', running: true, boot: 1),
          ],
        );
        const nonIssuerQuicStatus = Status(
          issuer: issuerId,
          canInvite: false,
          linksUp: ['lan-peer'],
          held: [],
          dropped: [],
          interfaces: [
            InterfaceStatus(
              name: 'quic0',
              quic: QuicState(linksUp: ['lan-peer']),
            ),
          ],
        );

        const suspendedIssuerStatus = Status(
          issuer: issuerId,
          canInvite: false,
          linksUp: [],
          held: [],
          dropped: [],
          interfaces: [
            InterfaceStatus(
              name: 'quic0',
              quic: QuicState(linksUp: []),
            ),
          ],
        );
        const unenrolledStatus = Status(
          issuer: null,
          canInvite: false,
          linksUp: [],
          held: [],
          dropped: [],
          interfaces: [],
        );

        const issuerLoraPeerUp = Peer(
          id: issuerId,
          name: 'rnode-ble-ff00',
          up: true,
        );
        expect(issuerQuicLinkUp(issuerQuicStatus, [issuerPeerUp]), isTrue);
        // Multi-link issuer: LoRa link listed before QUIC link must still match.
        expect(
          issuerQuicLinkUp(issuerQuicStatus, [issuerLoraPeerUp, issuerPeerUp]),
          isTrue,
        );
        expect(issuerQuicLinkUp(issuerQuicStatus, [issuerPeerDown]), isFalse);
        expect(issuerQuicLinkUp(loraOnlyStatus, [issuerPeerUp]), isFalse);
        expect(
          issuerQuicLinkUp(nonIssuerQuicStatus, [issuerPeerDown, otherPeerUp]),
          isFalse,
        );
        expect(
          issuerPushCoversBackground(issuerQuicStatus, [issuerPeerUp]),
          isTrue,
        );
        expect(
          issuerPushCoversBackground(suspendedIssuerStatus, [issuerPeerDown]),
          isTrue,
        );
        expect(issuerPushCoversBackground(unenrolledStatus, []), isFalse);
        expect(
          issuerPushCoversBackground(issuerQuicStatus, [issuerPeerDown]),
          isFalse,
        );
        expect(
          issuerPushCoversBackground(loraOnlyStatus, [issuerPeerUp]),
          isFalse,
        );
        expect(
          issuerPushCoversBackground(nonIssuerQuicStatus, [
            issuerPeerDown,
            otherPeerUp,
          ]),
          isFalse,
        );

        const flnChannel = MethodChannel(
          'dexterous.com/flutter/local_notifications',
        );
        const iosChannel = MethodChannel('tycus/notifications');
        final iosCalls = <MethodCall>[];
        FlutterLocalNotificationsPlatform? savedPlatform;
        try {
          savedPlatform = FlutterLocalNotificationsPlatform.instance;
        } catch (_) {}
        debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
        IOSFlutterLocalNotificationsPlugin.registerWith();
        final messenger =
            TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(flnChannel, (call) async {
          if (call.method == 'initialize') return true;
          return null;
        });
        messenger.setMockMethodCallHandler(iosChannel, (call) async {
          iosCalls.add(call);
          if (call.method == 'setBadgeCount') return true;
          return null;
        });
        addTearDown(() {
          messenger.setMockMethodCallHandler(flnChannel, null);
          messenger.setMockMethodCallHandler(iosChannel, null);
          if (savedPlatform case final prev?) {
            FlutterLocalNotificationsPlatform.instance = prev;
          }
          debugDefaultTargetPlatformOverride = null;
        });

        try {
          final ios = await IosNotifications.createInitialized(
            channel: iosChannel,
          );
          final f = FlakyFacade()
            ..statusValue = issuerQuicStatus
            ..peerList = [issuerPeerUp]
            ..pushSyncedValue = true
            ..convs = [conv('c1', 'room')]
            ..histories = {'c1': []};
          final n = FakeNotifications();
          final coord = IosPushCoordinator(
            facade: f,
            cacheDir: () async => rootDir.path,
            relayBaseUrl: relayUrl,
            channel: pushChannel,
            relayClient: relay,
          );

          // Cold background launch with totalUnread == 0 must NOT clear delivered
          // APNs alerts (prevents wiping the banner that woke the app).
          lifecycle(tester, toBackground);
          final iosContainer = ProviderContainer(
            retry: (_, _) => null,
            overrides: [
              facadeProvider.overrideWithValue(f),
              notificationsProvider.overrideWithValue(ios),
              iosPushCoordinatorProvider.overrideWithValue(coord),
            ],
          );
          addTearDown(iosContainer.dispose);
          iosContainer.read(sessionActionsProvider).activeDataDir = profileADir;
          final cancelIos = watchNewMessages(iosContainer, (_) {});
          addTearDown(() => cancelIos?.call());
          await tester.pumpAndSettle();
          expect(
            iosCalls.where((c) => c.method == 'clearDeliveredNotifications'),
            isEmpty,
          );

          // Foreground resume with totalUnread == 0 clears delivered alerts once.
          lifecycle(tester, toForeground);
          f.tick();
          await tester.pumpAndSettle();
          expect(
            iosCalls.where((c) => c.method == 'clearDeliveredNotifications'),
            hasLength(1),
          );
          // Cold Lock stopRunning also clears delivered alerts.
          await ios.stopRunning();
          expect(
            iosCalls.where((c) => c.method == 'clearDeliveredNotifications'),
            hasLength(2),
          );

          // Now verify background local alert suppression vs fallbacks via FakeNotifications.
          f.histories = {
            'c1': [from('b', 'm0', 'initial')],
          };
          final container = ProviderContainer(
            retry: (_, _) => null,
            overrides: [
              facadeProvider.overrideWithValue(f),
              notificationsProvider.overrideWithValue(n),
              iosPushCoordinatorProvider.overrideWithValue(coord),
            ],
          );
          addTearDown(container.dispose);
          addTearDown(coord.detach);
          container.read(sessionActionsProvider).activeDataDir = profileADir;
          final cancelWatch = watchNewMessages(container, (_) {});
          addTearDown(() => cancelWatch?.call());
          await tester.pumpAndSettle();
          expect(n.shown, isEmpty);

          // 1. Backgrounded + pushSynced + issuer QUIC up -> local alert suppressed,
          //    cursor still advances so m1 never pops up later.
          lifecycle(tester, toBackground);
          f.histories = {
            'c1': [from('b', 'm0', 'initial'), from('b', 'm1', 'via quic')],
          };
          f.tick();
          await tester.pumpAndSettle();
          expect(n.shown, isEmpty);

          // 1b. Post-suspend wake race (QUIC just suspended, no radio/LAN up) ->
          //     still suppressed while pushSynced is true.
          f.statusValue = suspendedIssuerStatus;
          f.peerList = [issuerPeerDown];
          f.histories = {
            'c1': [
              from('b', 'm0', 'initial'),
              from('b', 'm1', 'via quic'),
              from('b', 'm1b', 'after suspend'),
            ],
          };
          f.tick();
          await tester.pumpAndSettle();
          expect(n.shown, isEmpty);

          // 1c. Background transition through `hidden` while APNs handles
          //     background suppresses duplicate local banners; `inactive`
          //     without the conversation or list in front still notifies
          //     locally (since `AppDelegate.willPresent` suppresses APNs in
          //     foreground `.inactive` states like Control Center or calls).
          f.statusValue = issuerQuicStatus;
          f.peerList = [issuerPeerUp];
          tester.binding.handleAppLifecycleStateChanged(
            AppLifecycleState.hidden,
          );
          f.histories = {
            'c1': [
              from('b', 'm0', 'initial'),
              from('b', 'm1', 'via quic'),
              from('b', 'm1b', 'after suspend'),
              from('b', 'm1c', 'during hidden'),
            ],
          };
          f.tick();
          await tester.pumpAndSettle();
          expect(n.shown, isEmpty);

          tester.binding.handleAppLifecycleStateChanged(
            AppLifecycleState.inactive,
          );
          f.histories = {
            'c1': [
              from('b', 'm0', 'initial'),
              from('b', 'm1', 'via quic'),
              from('b', 'm1b', 'after suspend'),
              from('b', 'm1c', 'during hidden'),
              from('b', 'm1d', 'during inactive'),
            ],
          };
          f.tick();
          await tester.pumpAndSettle();
          expect(n.shown, ['room: during inactive']);
          n.shown.clear();
          tester.binding.handleAppLifecycleStateChanged(
            AppLifecycleState.hidden,
          );
          tester.binding.handleAppLifecycleStateChanged(
            AppLifecycleState.paused,
          );

          // 2. Off-grid BLE/LoRa only (no issuer QUIC) -> local alert fires for m2 ONLY.
          f.statusValue = loraOnlyStatus;
          f.histories = {
            'c1': [
              from('b', 'm0', 'initial'),
              from('b', 'm1', 'via quic'),
              from('b', 'm1b', 'after suspend'),
              from('b', 'm1c', 'during hidden'),
              from('b', 'm1d', 'during inactive'),
              from('b', 'm2', 'via lora'),
            ],
          };
          f.tick();
          await tester.pumpAndSettle();
          expect(n.shown, ['room: via lora']);

          // 3. Non-issuer QUIC peer only (issuer down) -> local alert fires.
          n.shown.clear();
          f.statusValue = nonIssuerQuicStatus;
          f.peerList = [issuerPeerDown, otherPeerUp];
          f.histories = {
            'c1': [
              from('b', 'm0', 'initial'),
              from('b', 'm1', 'via quic'),
              from('b', 'm1b', 'after suspend'),
              from('b', 'm1c', 'during hidden'),
              from('b', 'm1d', 'during inactive'),
              from('b', 'm2', 'via lora'),
              from('b', 'm3', 'via lan'),
            ],
          };
          f.tick();
          await tester.pumpAndSettle();
          expect(n.shown, ['room: via lan']);

          // 4. Issuer QUIC up, but home server has NOT synced push -> local fallback fires.
          n.shown.clear();
          f.statusValue = issuerQuicStatus;
          f.peerList = [issuerPeerUp];
          f.pushSyncedValue = false;
          f.histories = {
            'c1': [
              from('b', 'm0', 'initial'),
              from('b', 'm1', 'via quic'),
              from('b', 'm1b', 'after suspend'),
              from('b', 'm1c', 'during hidden'),
              from('b', 'm1d', 'during inactive'),
              from('b', 'm2', 'via lora'),
              from('b', 'm3', 'via lan'),
              from('b', 'm4', 'unsynced fallback'),
            ],
          };
          f.tick();
          await tester.pumpAndSettle();
          expect(n.shown, ['room: unsynced fallback']);
        } finally {
          debugDefaultTargetPlatformOverride = null;
        }
      },
    );

    testWidgets(
      'Startup suspends QUIC on iOS pause, unsuspends without redundant '
      'networkChanged on resume, and keeps active refresh links up',
      (tester) async {
        const flnChannel = MethodChannel(
          'dexterous.com/flutter/local_notifications',
        );
        const iosChannel = MethodChannel('tycus/notifications');
        FlutterLocalNotificationsPlatform? savedPlatform;
        try {
          savedPlatform = FlutterLocalNotificationsPlatform.instance;
        } catch (_) {}
        debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
        IOSFlutterLocalNotificationsPlugin.registerWith();
        final messenger =
            TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(flnChannel, (call) async {
          if (call.method == 'initialize') return true;
          if (call.method == 'getNotificationAppLaunchDetails') {
            return const {'notificationLaunchedApp': false};
          }
          return null;
        });
        messenger.setMockMethodCallHandler(iosChannel, (call) async {
          if (call.method == 'canAskAgain') return false;
          if (call.method == 'allowed') return true;
          if (call.method == 'setBadgeCount') return true;
          return null;
        });
        addTearDown(() {
          messenger.setMockMethodCallHandler(flnChannel, null);
          messenger.setMockMethodCallHandler(iosChannel, null);
          if (savedPlatform case final prev?) {
            FlutterLocalNotificationsPlatform.instance = prev;
          }
          debugDefaultTargetPlatformOverride = null;
        });
        try {
          final ios = await IosNotifications.createInitialized(
            channel: iosChannel,
          );
          lifecycle(tester, toForeground);
          await tester.pumpWidget(
            ProviderScope(
              retry: (_, _) => null,
              overrides: [
                facadeProvider.overrideWithValue(facade),
                notificationsProvider.overrideWithValue(ios),
                iosPushCoordinatorProvider.overrideWithValue(null),
                dataDirProvider.overrideWith((_) async => profileADir),
              ],
              child: const MaterialApp(home: Startup()),
            ),
          );
          await tester.pumpAndSettle();
          await tester.enterText(find.byKey(const Key('name')), 'iphone');
          await tester.tap(find.text('Start'));
          await tester.pumpAndSettle();
          facade.calls.clear();

          lifecycle(tester, toBackground);
          await tester.pumpAndSettle();
          expect(facade.quicSuspended, isTrue);
          expect(facade.calls, contains('setQuicSuspended true'));

          facade.calls.clear();
          lifecycle(tester, toForeground);
          await tester.pumpAndSettle();
          expect(facade.quicSuspended, isFalse);
          expect(
            facade.calls.where(
              (c) =>
                  c == 'setQuicSuspended true' ||
                  c == 'setQuicSuspended false' ||
                  c == 'networkChanged',
            ),
            ['setQuicSuspended false'],
          );

          // Transient hidden -> resumed (without paused) still triggers
          // networkChanged.
          facade.calls.clear();
          tester.binding.handleAppLifecycleStateChanged(
            AppLifecycleState.hidden,
          );
          tester.binding.handleAppLifecycleStateChanged(
            AppLifecycleState.resumed,
          );
          await tester.pumpAndSettle();
          expect(
            facade.calls.where(
              (c) =>
                  c == 'setQuicSuspended true' ||
                  c == 'setQuicSuspended false' ||
                  c == 'networkChanged',
            ),
            ['networkChanged'],
          );

          // Opening from an active iOS background refresh wake must keep the
          // live QUIC link up (no spurious setQuicSuspended true tear-down or
          // redundant networkChanged).
          lifecycle(tester, toBackground);
          await tester.pumpAndSettle();
          expect(facade.quicSuspended, isTrue);

          facade.calls.clear();
          const codec = StandardMethodCodec();
          final refreshDone = Completer<Object?>();
          messenger.handlePlatformMessage(
            'tycus/background',
            codec.encodeMethodCall(const MethodCall('refresh')),
            (ByteData? reply) {
              refreshDone.complete(
                reply == null ? null : codec.decodeEnvelope(reply),
              );
            },
          );
          await tester.pump();
          expect(facade.quicSuspended, isFalse);
          expect(
            facade.calls.where(
              (c) =>
                  c == 'setQuicSuspended true' ||
                  c == 'setQuicSuspended false' ||
                  c == 'networkChanged',
            ),
            ['setQuicSuspended false'],
          );

          facade.calls.clear();
          lifecycle(tester, toForeground);
          await tester.pumpAndSettle();
          expect(await refreshDone.future, isTrue);
          expect(facade.quicSuspended, isFalse);
          expect(
            facade.calls.where(
              (c) =>
                  c == 'setQuicSuspended true' ||
                  c == 'setQuicSuspended false' ||
                  c == 'networkChanged',
            ),
            isEmpty,
          );
        } finally {
          debugDefaultTargetPlatformOverride = null;
        }
      },
    );

    testWidgets(
      'Startup cold-launched in paused state suspends QUIC immediately and '
      'unsuspends on foreground resume',
      (tester) async {
        const flnChannel = MethodChannel(
          'dexterous.com/flutter/local_notifications',
        );
        const iosChannel = MethodChannel('tycus/notifications');
        FlutterLocalNotificationsPlatform? savedPlatform;
        try {
          savedPlatform = FlutterLocalNotificationsPlatform.instance;
        } catch (_) {}
        debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
        IOSFlutterLocalNotificationsPlugin.registerWith();
        final messenger =
            TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(flnChannel, (call) async {
          if (call.method == 'initialize') return true;
          if (call.method == 'getNotificationAppLaunchDetails') {
            return const {'notificationLaunchedApp': false};
          }
          return null;
        });
        messenger.setMockMethodCallHandler(iosChannel, (call) async {
          if (call.method == 'canAskAgain') return false;
          if (call.method == 'allowed') return true;
          if (call.method == 'setBadgeCount') return true;
          return null;
        });
        addTearDown(() {
          messenger.setMockMethodCallHandler(flnChannel, null);
          messenger.setMockMethodCallHandler(iosChannel, null);
          if (savedPlatform case final prev?) {
            FlutterLocalNotificationsPlatform.instance = prev;
          }
          debugDefaultTargetPlatformOverride = null;
        });
        try {
          final ios = await IosNotifications.createInitialized(
            channel: iosChannel,
          );
          lifecycle(tester, toForeground);
          await tester.pumpWidget(
            ProviderScope(
              retry: (_, _) => null,
              overrides: [
                facadeProvider.overrideWithValue(facade),
                notificationsProvider.overrideWithValue(ios),
                iosPushCoordinatorProvider.overrideWithValue(null),
                dataDirProvider.overrideWith((_) async => profileADir),
              ],
              child: const MaterialApp(home: Startup()),
            ),
          );
          await tester.pumpAndSettle();
          await tester.enterText(find.byKey(const Key('name')), 'iphone');
          // App enters paused right as Startup._start() begins so _start()
          // completes while lifecycleState == AppLifecycleState.paused.
          lifecycle(tester, toBackground);
          await tester.tap(find.text('Start'));
          await tester.pumpAndSettle();
          expect(facade.quicSuspended, isTrue);
          expect(facade.calls, contains('setQuicSuspended true'));

          // User taps app icon / APNs banner -> resumes cleanly without a
          // redundant mid-handshake networkChanged rebind.
          facade.calls.clear();
          lifecycle(tester, toForeground);
          await tester.pumpAndSettle();
          expect(find.byType(Home), findsOneWidget);
          expect(facade.quicSuspended, isFalse);
          expect(
            facade.calls.where(
              (c) =>
                  c == 'setQuicSuspended true' ||
                  c == 'setQuicSuspended false' ||
                  c == 'networkChanged',
            ),
            ['setQuicSuspended false'],
          );
        } finally {
          debugDefaultTargetPlatformOverride = null;
        }
      },
    );

    testWidgets(
      'iOS cold launch into Home suppresses duplicate local notifications '
      'while updating badge, and still alerts when another screen is open',
      (tester) async {
        const flnChannel = MethodChannel(
          'dexterous.com/flutter/local_notifications',
        );
        const iosChannel = MethodChannel('tycus/notifications');
        final flnCalls = <MethodCall>[];
        final iosCalls = <MethodCall>[];
        FlutterLocalNotificationsPlatform? savedPlatform;
        try {
          savedPlatform = FlutterLocalNotificationsPlatform.instance;
        } catch (_) {}
        debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
        IOSFlutterLocalNotificationsPlugin.registerWith();
        final messenger =
            TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(flnChannel, (call) async {
          flnCalls.add(call);
          if (call.method == 'initialize') return true;
          if (call.method == 'getNotificationAppLaunchDetails') {
            return const {'notificationLaunchedApp': false};
          }
          return null;
        });
        messenger.setMockMethodCallHandler(iosChannel, (call) async {
          iosCalls.add(call);
          if (call.method == 'canAskAgain') return false;
          if (call.method == 'allowed') return true;
          if (call.method == 'setBadgeCount') return true;
          return null;
        });
        addTearDown(() {
          messenger.setMockMethodCallHandler(flnChannel, null);
          messenger.setMockMethodCallHandler(iosChannel, null);
          if (savedPlatform case final prev?) {
            FlutterLocalNotificationsPlatform.instance = prev;
          }
          debugDefaultTargetPlatformOverride = null;
        });

        try {
          final ios = await IosNotifications.createInitialized(
            channel: iosChannel,
          );
          final open = OpenScreens();
          bool? listInFrontBeforeHomeMount;
          final f =
              _PreMountCheckFacade(
                  onFirstHistory: () {
                    // Runs during watchNewMessages's initial scan triggered inside
                    // Startup._start() before Home has built on the next frame.
                    if (find.byType(Home).evaluate().isEmpty) {
                      listInFrontBeforeHomeMount = open.listInFront;
                    }
                  },
                )
                ..statusValue = joined
                ..pushSyncedValue = false
                ..convs = [conv('c1', 'room')]
                ..histories = {
                  'c1': [from('b', 'm0', 'old')],
                };
          // Seed node.conf so Startup auto-starts just like a cold launch after
          // tapping an APNs push banner.
          File('$profileADir/node.conf').writeAsStringSync('name = iphone\n');
          // Cold start while lifecycleState is still inactive (before active).
          lifecycle(tester, [AppLifecycleState.inactive]);
          await tester.pumpWidget(
            ProviderScope(
              retry: (_, _) => null,
              overrides: [
                facadeProvider.overrideWithValue(f),
                notificationsProvider.overrideWithValue(ios),
                openScreensProvider.overrideWithValue(open),
                iosPushCoordinatorProvider.overrideWithValue(null),
                dataDirProvider.overrideWith((_) async => profileADir),
              ],
              child: const MaterialApp(home: Startup()),
            ),
          );
          await tester.pumpAndSettle();
          expect(
            listInFrontBeforeHomeMount,
            isTrue,
            reason: 'Startup registers root route before Home mounts',
          );
          expect(find.byType(Home), findsOneWidget);
          flnCalls.clear();

          // Mailbox pull arrives during inactive cold-launch transition before
          // pushSynced becomes true -> badge updates, zero local notification.
          f.histories = {
            'c1': [from('b', 'm0', 'old'), from('b', 'm1', 'pulled on cold')],
          };
          f.tick();
          await tester.pumpAndSettle();
          expect(flnCalls.where((c) => c.method == 'show'), isEmpty);

          // App reaches resumed on Home -> another message arrives while on the
          // chat list -> still zero local notification, badge increments.
          tester.binding.handleAppLifecycleStateChanged(
            AppLifecycleState.resumed,
          );
          f.histories = {
            'c1': [
              from('b', 'm0', 'old'),
              from('b', 'm1', 'pulled on cold'),
              from('b', 'm2', 'while on list'),
            ],
          };
          f.tick();
          await tester.pumpAndSettle();
          expect(flnCalls.where((c) => c.method == 'show'), isEmpty);
          final badges = [
            for (final c in iosCalls)
              if (c.method == 'setBadgeCount') c.arguments,
          ];
          expect(badges.last, 3);

          // Navigating into Settings -> new message fires an in-app heads-up
          // banner so the user still gets notified away from the list, both in
          // resumed and in inactive (e.g. Control Center / call overlay).
          await tester.tap(find.byTooltip('Open navigation menu'));
          await tester.pumpAndSettle();
          await tester.tap(find.text('Settings'));
          await tester.pumpAndSettle();
          f.histories = {
            'c1': [
              from('b', 'm0', 'old'),
              from('b', 'm1', 'pulled on cold'),
              from('b', 'm2', 'while on list'),
              from('b', 'm3', 'while in settings'),
            ],
          };
          f.tick();
          await tester.pumpAndSettle();
          expect(flnCalls.where((c) => c.method == 'show'), hasLength(1));

          tester.binding.handleAppLifecycleStateChanged(
            AppLifecycleState.inactive,
          );
          f.histories = {
            'c1': [
              from('b', 'm0', 'old'),
              from('b', 'm1', 'pulled on cold'),
              from('b', 'm2', 'while on list'),
              from('b', 'm3', 'while in settings'),
              from('b', 'm4', 'while inactive in settings'),
            ],
          };
          f.tick();
          await tester.pumpAndSettle();
          expect(flnCalls.where((c) => c.method == 'show'), hasLength(2));
          lifecycle(tester, toForeground);
        } finally {
          debugDefaultTargetPlatformOverride = null;
        }
      },
    );
  });
}

class _PreMountCheckFacade extends FlakyFacade {
  _PreMountCheckFacade({required this.onFirstHistory});

  final VoidCallback onFirstHistory;
  bool _checked = false;

  @override
  Future<List<Message>> history(String conv) {
    if (!_checked) {
      _checked = true;
      onFirstHistory();
    }
    return super.history(conv);
  }
}

class _DirectHttpOverrides extends HttpOverrides {}

class _GatedPushFacade extends FakeFacade {
  _GatedPushFacade({required this.setGate});

  final Completer<void> setGate;
  final List<String> events = [];

  @override
  Future<void> setPushRegistration(String url, String authToken) async {
    events.add('set:start');
    await setGate.future;
    await super.setPushRegistration(url, authToken);
    events.add('set:done');
  }

  @override
  Future<void> clearPushRegistration() async {
    events.add('clear');
    await super.clearPushRegistration();
  }
}

class _RegisterCall {
  const _RegisterCall({
    required this.relayBaseUrl,
    required this.apnsToken,
    required this.sandbox,
  });

  final String relayBaseUrl;
  final String apnsToken;
  final bool sandbox;
}

class _UnregisterCall {
  const _UnregisterCall({
    required this.relayBaseUrl,
    required this.pushId,
    required this.authToken,
  });

  final String relayBaseUrl;
  final String pushId;
  final String authToken;
}

class _FakePushRelayClient implements PushRelayClient {
  final List<_RegisterCall> registerCalls = [];
  final List<_UnregisterCall> unregisterCalls = [];
  final List<Future<PushRelayResponse>> pendingRegisters = [];
  final List<PushRelayResponse> nextResponses = [];
  final List<Object> nextErrors = [];
  Object? unregisterError;

  @override
  Future<PushRelayResponse> register({
    required String relayBaseUrl,
    required String apnsToken,
    required bool sandbox,
    Duration timeout = const Duration(seconds: 10),
  }) async {
    registerCalls.add(
      _RegisterCall(
        relayBaseUrl: relayBaseUrl,
        apnsToken: apnsToken,
        sandbox: sandbox,
      ),
    );
    if (pendingRegisters.isNotEmpty) {
      return pendingRegisters.removeAt(0);
    }
    if (nextErrors.isNotEmpty) {
      throw nextErrors.removeAt(0);
    }
    return nextResponses.removeAt(0);
  }

  @override
  Future<void> unregister({
    required String relayBaseUrl,
    required String pushId,
    required String authToken,
    Duration timeout = const Duration(seconds: 5),
  }) async {
    unregisterCalls.add(
      _UnregisterCall(
        relayBaseUrl: relayBaseUrl,
        pushId: pushId,
        authToken: authToken,
      ),
    );
    if (unregisterError case final e?) {
      throw e;
    }
  }
}
