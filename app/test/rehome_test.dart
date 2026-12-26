import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:tycus/facade.dart';
import 'package:tycus/notify.dart';
import 'package:tycus/providers.dart';
import 'package:tycus/ui/conversation.dart';
import 'package:tycus/ui/home.dart';

import 'fake_facade.dart';

const _me = 'aa11bb22cc33dd44aa11bb22cc33dd44';
const _bob = 'bb22cc33dd44ee55bb22cc33dd44ee55';
const _carol = 'cc33dd44ee55ff66cc33dd44ee55ff66';
const _dave = 'dd44ee55ff660011dd44ee55ff660011';

const _joined = Status(
  issuer: 'ff00ff00ff00ff00ff00ff00ff00ff00',
  canInvite: false,
  linksUp: [],
  held: [],
  dropped: [],
  interfaces: [],
);

Widget _harness(FakeFacade f, Widget child) => ProviderScope(
  retry: (_, _) => null,
  overrides: [
    facadeProvider.overrideWithValue(f),
    notificationsProvider.overrideWithValue(null),
  ],
  child: MaterialApp(home: child),
);

void main() {
  group('Group re-home UI', () {
    testWidgets('waiting and refused requests to join show where they belong', (
      tester,
    ) async {
      // A small phone with large text: the rows still fit.
      tester.view.physicalSize = const Size(320, 568);
      tester.view.devicePixelRatio = 1;
      tester.platformDispatcher.textScaleFactorTestValue = 1.5;
      addTearDown(tester.view.reset);
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
      WaitingJoin join(String id, {required bool full}) =>
          WaitingJoin(id: id, admin: _bob, groupFull: full);
      final f = FakeFacade()
        ..meValue = const Me(id: _me, name: 'Carol')
        ..statusValue = _joined
        ..nameList = const [MemberName(id: _bob, name: 'Bob')]
        ..waiting = [join('w1', full: false)];
      await tester.pumpWidget(_harness(f, const Home()));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('no conversations')), findsNothing);
      expect(find.text('Invite from Bob'), findsOneWidget);
      expect(find.text("Waiting for the admin's device"), findsOneWidget);

      const full = "This group is full. Ask for a new invite when there's room.";
      f.waiting = [join('w1', full: true)];
      f.tick();
      await tester.pumpAndSettle();
      expect(find.text(full), findsOneWidget);
      expect(tester.takeException(), isNull);

      // Rejoining, or moving to a replacement group, isn't a row of its own.
      f.waiting = [
        join('w1', full: true),
        join('back', full: true),
        join('new1', full: true),
      ];
      f.convs = [
        conv('back', 'Back', isAdmin: false, closed: true, rejoining: true),
        conv(
          'old1',
          'Moved',
          members: [_bob, _me],
          isAdmin: false,
          pendingMigrations: const [
            PendingMigration(
              newTag: 'new1',
              newAdmin: _bob,
              fromNode: _bob,
              fromAdmin: true,
              reason: 0,
              receivedAtS: 1700000100,
              postQuantum: true,
            ),
          ],
        ),
      ];
      f.tick();
      await tester.pumpAndSettle();
      expect(find.text('Invite from Bob'), findsOneWidget);

      await tester.tap(find.byKey(const ValueKey('remove waiting w1')));
      await tester.pumpAndSettle();
      expect(f.calls, contains('deleteConversation w1'));
      expect(find.text('Invite from Bob'), findsNothing);
    });

    testWidgets('a conversation says that the group it rejoins is full', (
      tester,
    ) async {
      final f = FakeFacade()
        ..meValue = const Me(id: _me, name: 'Carol')
        ..statusValue = _joined
        ..waiting = const [
          WaitingJoin(id: 'back', admin: _bob, groupFull: true),
        ]
        ..convs = [
          conv('back', 'Back', isAdmin: false, closed: true, rejoining: true),
        ];
      await tester.pumpWidget(
        _harness(f, const ConversationScreen(id: 'back')),
      );
      await tester.pumpAndSettle();
      expect(
        find.descendant(
          of: find.byKey(const Key('rejoin banner')),
          matching: find.textContaining('This group is full.'),
        ),
        findsOneWidget,
      );
    });

    testWidgets(
      'migration banner renders by reason, supports Dismiss and Join with auto-swap',
      (tester) async {
        final f = FakeFacade()
          ..meValue = const Me(id: _me, name: 'Carol')
          ..statusValue = _joined
          ..nameList = const [
            MemberName(id: _bob, name: 'Bob'),
            MemberName(id: _dave, name: 'Dave'),
          ]
          ..convs = [
            conv(
              'old1',
              'Field Team',
              members: [_bob, _me, _dave],
              isAdmin: false,
              pendingMigrations: const [
                PendingMigration(
                  newTag: 'new1',
                  newAdmin: _dave,
                  fromNode: _dave,
                  fromAdmin: false,
                  reason: 1,
                  receivedAtS: 1700000100,
                  postQuantum: true,
                ),
              ],
            ),
          ]
          ..histories = {
            'old1': const [
              Message(
                from: _bob,
                mine: false,
                id: 'm1',
                text: 'before move',
                atS: 1700000000,
                originTag: 'old1',
                reactions: [],
              ),
            ],
          };

        await tester.pumpWidget(
          _harness(f, const ConversationScreen(id: 'old1')),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('migration banner')), findsOneWidget);
        expect(
          find.text('Dave started a replacement group'),
          findsOneWidget,
        );
        expect(
          find.textContaining('The new group uses post-quantum encryption.'),
          findsOneWidget,
        );

        // Tap Join: sends acceptMigration, keeps old1 open with Joining state.
        await tester.tap(find.byKey(const Key('join migration')));
        await tester.pumpAndSettle();
        expect(f.calls, contains('acceptMigration old1 new1'));
        expect(find.text('Joining replacement group…'), findsOneWidget);

        // The new group is full: says so, and Join asks again.
        f.waiting = const [
          WaitingJoin(id: 'new1', admin: _dave, groupFull: true),
        ];
        f.tick();
        await tester.pumpAndSettle();
        expect(find.textContaining('The new group is full.'), findsOneWidget);
        f.waiting = const [
          WaitingJoin(id: 'new1', admin: _dave, groupFull: false),
        ];
        await tester.tap(find.widgetWithText(FilledButton, 'Join'));
        f.tick();
        await tester.pumpAndSettle();
        expect(find.text('Joining replacement group…'), findsOneWidget);
        f.waiting = const [];

        // Simulate Welcome arriving: old1 superseded (hidden), new1 replaces old1.
        f.convs = [
          conv(
            'new1',
            'Field Team',
            members: [_dave, _me],
            isAdmin: false,
            replacesTag: 'old1',
          ),
        ];
        f.histories = {
          'new1': const [
            Message(
              from: _bob,
              mine: false,
              id: 'm1',
              text: 'before move',
              atS: 1700000000,
              originTag: 'old1',
              reactions: [],
            ),
            Message(
              from: _dave,
              mine: false,
              id: 'moved:new1',
              text: '',
              atS: 1700000200,
              originTag: 'new1',
              systemDivider: 'moved',
              reactions: [],
            ),
            Message(
              from: _dave,
              mine: false,
              id: 'm2',
              text: 'welcome to the new room',
              atS: 1700000300,
              originTag: 'new1',
              reactions: [],
            ),
          ],
        };
        f.tick();
        await tester.pumpAndSettle();

        // Screen auto-swapped to new1 with stitched history & Moved divider!
        expect(find.byKey(const ValueKey('moved new1')), findsOneWidget);
        expect(
          find.text('Group moved — Dave is now admin'),
          findsOneWidget,
        );
        expect(find.text('before move'), findsOneWidget);
        expect(find.text('welcome to the new room'), findsOneWidget);
      },
    );

    testWidgets('move notice fits a small phone with large text', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(320, 568);
      tester.view.devicePixelRatio = 1.0;
      tester.platformDispatcher.textScaleFactorTestValue = 1.5;
      addTearDown(tester.view.reset);
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
      final f = FakeFacade()
        ..meValue = const Me(id: _me, name: 'Carol')
        ..statusValue = _joined
        ..nameList = const [MemberName(id: _bob, name: 'Bob')]
        ..convs = [
          conv(
            'old1',
            'Field Team',
            members: [_bob, _me],
            isAdmin: false,
            pendingMigrations: const [
              PendingMigration(
                newTag: 'new1',
                newAdmin: _bob,
                fromNode: _bob,
                fromAdmin: true,
                reason: 2,
                receivedAtS: 1700000100,
                postQuantum: true,
              ),
            ],
          ),
        ]
        ..histories = {
          'old1': const [
            Message(
              from: _bob,
              mine: false,
              id: 'm1',
              text: 'before move',
              atS: 1700000000,
              originTag: 'old1',
              reactions: [],
            ),
          ],
        };
      await tester.pumpWidget(
        _harness(f, const ConversationScreen(id: 'old1')),
      );
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(find.byKey(const Key('join migration')).hitTestable(), findsOne);
      expect(find.byType(TextField).hitTestable(), findsOne);
    });

    testWidgets('Dismiss hides migration banner and calls dismissMigration', (
      tester,
    ) async {
      final f = FakeFacade()
        ..meValue = const Me(id: _me, name: 'Carol')
        ..statusValue = _joined
        ..nameList = const [MemberName(id: _bob, name: 'Bob')]
        ..convs = [
          conv(
            'old1',
            'Ops',
            members: [_bob, _me],
            isAdmin: false,
            pendingMigrations: const [
              PendingMigration(
                newTag: 'new1',
                newAdmin: _bob,
                fromNode: _bob,
                fromAdmin: true,
                reason: 2,
                receivedAtS: 1700000100,
                postQuantum: false,
              ),
            ],
          ),
        ];

      await tester.pumpWidget(_harness(f, const ConversationScreen(id: 'old1')));
      await tester.pumpAndSettle();
      expect(
        find.textContaining('The new group uses standard encryption.'),
        findsOneWidget,
      );

      expect(
        find.text('Bob restored their device and moved this group'),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('dismiss migration')));
      await tester.pumpAndSettle();

      expect(f.calls, contains('dismissMigration old1 new1'));
      expect(find.byKey(const Key('migration banner')), findsNothing);
    });

    testWidgets(
      'stitched delete targets originTag and legacy uncached media shows unavailable',
      (tester) async {
        final f = FakeFacade()
          ..meValue = const Me(id: _me, name: 'Carol')
          ..statusValue = _joined
          ..autoDownloadPolicyValue = AutoDownloadPolicy.anyIp
          ..nameList = const [MemberName(id: _bob, name: 'Bob')]
          ..convs = [
            conv(
              'new1',
              'Ops',
              members: [_me, _bob],
              isAdmin: true,
              replacesTag: 'old1',
            ),
          ]
          ..histories = {
            'new1': [
              const Message(
                from: _bob,
                mine: false,
                id: 'old_m1',
                text: 'legacy text',
                atS: 1700000000,
                originTag: 'old1',
                reactions: [],
              ),
              Message(
                from: _bob,
                mine: false,
                id: 'old_photo',
                text: 'old pic',
                atS: 1700000010,
                originTag: 'old1',
                attachment: Attachment(
                  mediaKind: MediaKind.photo,
                  mime: 'image/jpeg',
                  blobId: '11' * 32,
                  plaintextSize: 10000,
                  ciphertextSize: 10200,
                  width: 800,
                  height: 600,
                  durationMs: 0,
                  preview: Uint8List(0),
                ),
                reactions: const [],
              ),
              const Message(
                from: _me,
                mine: true,
                id: 'moved:new1',
                text: '',
                atS: 1700000100,
                originTag: 'new1',
                systemDivider: 'moved',
                reactions: [],
              ),
            ],
          };

        await tester.pumpWidget(
          _harness(f, const ConversationScreen(id: 'new1')),
        );
        await tester.pumpAndSettle();

        expect(
          find.text('Group moved — you are now admin'),
          findsOneWidget,
        );
        // Uncached legacy media shows unavailable placeholder and never downloads.
        expect(
          find.byKey(const Key('legacy media unavailable')),
          findsOneWidget,
        );
        expect(
          f.calls,
          isNot(contains(startsWith('downloadAttachment'))),
        );

        // Deleting a stitched old message calls deleteMessage with originTag = 'old1'.
        await tester.longPress(find.text('legacy text'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Delete'));
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(FilledButton, 'Delete'));
        await tester.pumpAndSettle();
        expect(f.calls, contains('deleteMessage old1 $_bob old_m1'));
      },
    );

    testWidgets(
      'MembersScreen shows pending rehome members and Move to new group flow',
      (tester) async {
        final f = FakeFacade()
          ..meValue = const Me(id: _me, name: 'Bob')
          ..statusValue = _joined
          ..nameList = const [
            MemberName(id: _carol, name: 'Carol'),
            MemberName(id: _dave, name: 'Dave'),
          ]
          ..convs = [
            conv(
              'old1',
              'Field Team',
              members: [_carol, _me, _dave],
              isAdmin: false,
              hasMailbox: true,
              pendingRehomeMembers: const [_dave],
            ),
          ]
          ..histories = {
            'old1': const [
              Message(
                from: _carol,
                mine: false,
                id: 'm1',
                text: 'old msg',
                atS: 1700000000,
                originTag: 'old1',
                reactions: [],
              ),
            ],
          };

        await tester.pumpWidget(_harness(f, const MembersScreen(id: 'old1')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('pending rehome section')), findsOneWidget);
        expect(find.text('Waiting to move over'), findsOneWidget);
        // Non-admin cannot resend move notices.
        expect(
          find.byKey(const Key('pending rehome resend notice')),
          findsNothing,
        );

        // Tap Move to new group… -> dialog shows members + mailbox note -> confirm.
        await tester.scrollUntilVisible(
          find.byKey(const Key('move to new group')),
          200,
        );
        await tester.ensureVisible(find.byKey(const Key('move to new group')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('move to new group')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('live rehome dialog')), findsOneWidget);
        expect(find.textContaining('Carol, Dave'), findsOneWidget);
        expect(find.textContaining('strict group allowlisting'), findsNothing);

        await tester.tap(find.byKey(const Key('confirm rehome')));
        await tester.pumpAndSettle();

        expect(f.calls, contains('rehomeConversation old1'));
        // Landed in the new replacement ConversationScreen with stitched history.
        expect(find.byType(ConversationScreen), findsOneWidget);
        expect(find.text('old msg'), findsOneWidget);
        expect(find.text('Group moved — you are now admin'), findsOneWidget);
      },
    );

    for (final (postQuantum, size, offered) in [
      (false, 8, true),
      (false, 9, false),
      (true, 3, false),
    ]) {
      testWidgets('moving a group offers post-quantum encryption if it can '
          '(post-quantum: $postQuantum, $size members)', (tester) async {
        // A small phone with large text: the dialog still fits.
        tester.view.physicalSize = const Size(320, 568);
        tester.view.devicePixelRatio = 1;
        tester.platformDispatcher.textScaleFactorTestValue = 2;
        addTearDown(tester.view.reset);
        addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
        final f = FakeFacade()
          ..meValue = const Me(id: _me, name: 'Alice')
          ..statusValue = _joined
          ..convs = [
            conv(
              'old1',
              'Team',
              members: [_me, for (var i = 1; i < size; i++) '$i' * 32],
              postQuantum: postQuantum,
            ),
          ];
        await tester.pumpWidget(_harness(f, const MembersScreen(id: 'old1')));
        await tester.pumpAndSettle();
        final move = find.byKey(const Key('move to new group'));
        await tester.scrollUntilVisible(move, 200);
        await tester.ensureVisible(move);
        await tester.pumpAndSettle();
        await tester.tap(move);
        await tester.pumpAndSettle();

        final choice = find.byKey(const Key('post-quantum'));
        expect(choice, offered ? findsOneWidget : findsNothing);
        if (offered) {
          expect(tester.widget<SwitchListTile>(choice).value, isFalse);
          // The row is taller than what shows of it here.
          final toggle = find.descendant(
            of: choice,
            matching: find.byType(Switch),
          );
          await tester.ensureVisible(toggle);
          await tester.pumpAndSettle();
          await tester.tap(toggle);
          await tester.pumpAndSettle();
          expect(tester.widget<SwitchListTile>(choice).value, isTrue);
        }
        expect(tester.takeException(), isNull);
        await tester.tap(find.byKey(const Key('confirm rehome')));
        await tester.pump();
        expect(
          f.calls,
          contains('rehomeConversation old1${offered ? ' pq' : ''}'),
        );
      });
    }

    testWidgets(
      'restored-admin bottom bar opens recipient picker and calls rehomeConversation with explicit recipients',
      (tester) async {
        final f = FakeFacade()
          ..meValue = const Me(id: _me, name: 'Alice')
          ..statusValue = _joined
          ..nameList = const [
            MemberName(id: _bob, name: 'Bob'),
            MemberName(id: _carol, name: 'Carol'),
          ]
          ..convs = [
            conv(
              'old1',
              'Team',
              members: const [_me],
              isAdmin: true,
              closed: true,
            ),
          ]
          ..histories = {
            'old1': const [
              Message(
                from: _bob,
                mine: false,
                id: 'm1',
                text: 'hello before backup',
                atS: 1700000000,
                originTag: 'old1',
                reactions: [],
              ),
              Message(
                from: _carol,
                mine: false,
                id: 'm2',
                text: 'removed later',
                atS: 1700000010,
                originTag: 'old1',
                reactions: [],
              ),
            ],
          };

        await tester.pumpWidget(
          _harness(f, const ConversationScreen(id: 'old1')),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('rehome archived button')), findsOneWidget);
        await tester.tap(find.byKey(const Key('rehome archived button')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('archived rehome dialog')), findsOneWidget);
        // All candidates start UNCHECKED by default (spec/backup.md §5) so the
        // Move button stays disabled until the admin explicitly selects someone.
        expect(
          tester
              .widget<FilledButton>(find.byKey(const Key('confirm rehome')))
              .onPressed,
          isNull,
        );
        // Explicitly select only Bob (leaving removed Carol unchecked).
        await tester.tap(find.byKey(const ValueKey('rehome recipient $_bob')));
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('confirm rehome')));
        await tester.pumpAndSettle();

        expect(f.calls, contains('rehomeConversation old1 $_bob'));
        expect(find.byType(ConversationScreen), findsOneWidget);
        expect(find.text('hello before backup'), findsOneWidget);
      },
    );

    testWidgets(
      'Home row shows replacement group available even alongside outOfSync',
      (tester) async {
        final f = FakeFacade()
          ..meValue = const Me(id: _me, name: 'Carol')
          ..statusValue = _joined
          ..convs = [
            conv(
              'old1',
              'Field Team',
              members: [_bob, _me],
              isAdmin: false,
              outOfSync: true,
              pendingMigrations: const [
                PendingMigration(
                  newTag: 'new1',
                  newAdmin: _bob,
                  fromNode: _bob,
                  fromAdmin: true,
                  reason: 0,
                  receivedAtS: 1700000100,
                  postQuantum: false,
                ),
              ],
            ),
          ];

        await tester.pumpWidget(_harness(f, const Home()));
        await tester.pumpAndSettle();

        expect(
          find.text('Out of sync · Replacement group available'),
          findsOneWidget,
        );
      },
    );

    testWidgets(
      'same-day stitched history renders one day separator and preserves sender names',
      (tester) async {
        final now = DateTime.now();
        final noon =
            DateTime(now.year, now.month, now.day, 12).millisecondsSinceEpoch ~/
            1000;
        final f = FakeFacade()
          ..meValue = const Me(id: _me, name: 'Alice')
          ..statusValue = _joined
          ..nameList = const [
            MemberName(id: _bob, name: 'Bob'),
            MemberName(id: _carol, name: 'Carol'),
          ]
          ..convs = [
            // Newly re-homed: only Alice is in members so far; Bob & Carol are
            // still pendingRehomeMembers, and group is unnamed.
            conv(
              'new1',
              '',
              members: const [_me],
              isAdmin: true,
              replacesTag: 'old1',
              pendingRehomeMembers: const [_bob, _carol],
            ),
          ]
          ..histories = {
            'new1': [
              Message(
                from: _bob,
                mine: false,
                id: 'm1',
                text: 'before move',
                atS: noon,
                originTag: 'old1',
                reactions: const [],
              ),
              Message(
                from: _me,
                mine: true,
                id: 'moved:new1',
                text: '',
                atS: noon + 60,
                originTag: 'new1',
                systemDivider: 'moved',
                reactions: const [],
              ),
              Message(
                from: _carol,
                mine: false,
                id: 'm1',
                text: 'same-day after move',
                atS: noon + 120,
                originTag: 'new1',
                reactions: const [],
              ),
            ],
          };

        await tester.pumpWidget(
          _harness(f, const ConversationScreen(id: 'new1')),
        );
        await tester.pumpAndSettle();

        // Unnamed freshly re-homed group falls back to pendingRehomeMembers in title.
        expect(find.text('Bob, Carol'), findsOneWidget);
        // Only ONE 'Today' day separator (not duplicated after Moved divider).
        expect(find.text('Today'), findsOneWidget);
        // Sender names stay visible on stitched messages from Bob & Carol even
        // while conv.members only contains me.
        expect(find.text('Bob'), findsOneWidget);
        expect(find.text('Carol'), findsOneWidget);
      },
    );

    testWidgets(
      'auto-swap with MembersScreen stacked on top pops cleanly to new tag',
      (tester) async {
        final f = FakeFacade()
          ..meValue = const Me(id: _me, name: 'Carol')
          ..statusValue = _joined
          ..convs = [
            conv('old1', 'Team', members: [_bob, _me], isAdmin: false),
          ]
          ..histories = {'old1': const []};

        await tester.pumpWidget(_harness(f, const Home()));
        await tester.pumpAndSettle();

        await tester.tap(find.text('Team'));
        await tester.pumpAndSettle();
        await tester.tap(find.byTooltip('Members'));
        await tester.pumpAndSettle();
        expect(find.byType(MembersScreen), findsOneWidget);

        // Welcome arrives while MembersScreen is on top of ConversationScreen(old1).
        f.convs = [
          conv(
            'new1',
            'Team',
            members: [_bob, _me],
            isAdmin: false,
            replacesTag: 'old1',
          ),
        ];
        f.histories = {'new1': const []};
        f.tick();
        await tester.pumpAndSettle();

        expect(find.byType(MembersScreen), findsNothing);
        expect(find.byType(ConversationScreen), findsOneWidget);
        // Pressing Back returns straight to Home (not stranded old1).
        await tester.pageBack();
        await tester.pumpAndSettle();
        expect(find.byType(Home), findsOneWidget);
      },
    );

    test('NewMessages ignores systemDivider and scopes keys by originTag', () {
      final tracker = NewMessages();
      final c = conv('new1', 'Team', members: [_bob, _me], unread: 1);
      // Baseline has old1 message with id 'm1'.
      expect(
        tracker.update([
          (
            c,
            const [
              Message(
                from: _bob,
                mine: false,
                id: 'm1',
                text: 'old message',
                atS: 1700000000,
                originTag: 'old1',
                reactions: [],
              ),
            ],
          ),
        ]),
        isEmpty,
      );
      // Only a Moved divider appears: must NOT produce a notification.
      expect(
        tracker.update([
          (
            c,
            const [
              Message(
                from: _bob,
                mine: false,
                id: 'm1',
                text: 'old message',
                atS: 1700000000,
                originTag: 'old1',
                reactions: [],
              ),
              Message(
                from: _bob,
                mine: false,
                id: 'moved:new1',
                text: '',
                atS: 1700000100,
                originTag: 'new1',
                systemDivider: 'moved',
                reactions: [],
              ),
            ],
          ),
        ]),
        isEmpty,
      );
      // A new message in new1 reusing the same (from, id) MUST still notify.
      final found = tracker.update([
        (
          c,
          const [
            Message(
              from: _bob,
              mine: false,
              id: 'm1',
              text: 'old message',
              atS: 1700000000,
              originTag: 'old1',
              reactions: [],
            ),
            Message(
              from: _bob,
              mine: false,
              id: 'moved:new1',
              text: '',
              atS: 1700000100,
              originTag: 'new1',
              systemDivider: 'moved',
              reactions: [],
            ),
            Message(
              from: _bob,
              mine: false,
              id: 'm1',
              text: 'new message same id',
              atS: 1700000200,
              originTag: 'new1',
              reactions: [],
            ),
          ],
        ),
      ]);
      expect(found, hasLength(1));
      expect(found.single.lines.single.text, 'new message same id');
    });

    testWidgets(
      'multi-hop re-home (A -> B -> C) auto-swaps ConversationScreen from A to C',
      (tester) async {
        final f = FakeFacade()
          ..meValue = const Me(id: _me, name: 'Carol')
          ..statusValue = _joined
          ..convs = [
            conv('hopA', 'Crew', members: const [_bob, _me], isAdmin: false),
          ]
          ..histories = {
            'hopA': const [
              Message(
                from: _bob,
                mine: false,
                id: 'm1',
                text: 'first',
                atS: 1700000000,
                originTag: 'hopA',
                reactions: [],
              ),
            ],
            'hopC': const [
              Message(
                from: _bob,
                mine: false,
                id: 'm1',
                text: 'first',
                atS: 1700000000,
                originTag: 'hopA',
                reactions: [],
              ),
              Message(
                from: _bob,
                mine: false,
                id: 'moved:hopC',
                text: '',
                atS: 1700000200,
                originTag: 'hopC',
                systemDivider: 'moved',
                reactions: [],
              ),
              Message(
                from: _bob,
                mine: false,
                id: 'm2',
                text: 'latest',
                atS: 1700000300,
                originTag: 'hopC',
                reactions: [],
              ),
            ],
          };

        await tester.pumpWidget(_harness(f, const ConversationScreen(id: 'hopA')));
        await tester.pumpAndSettle();
        expect(find.text('first'), findsOneWidget);

        // Group moves two hops (hopA -> hopB -> hopC); only hopC remains in
        // conversations() with replacesTag == hopB and ancestorTags == [hopB, hopA].
        f.convs = [
          conv(
            'hopC',
            'Crew',
            members: const [_bob, _me],
            isAdmin: false,
            replacesTag: 'hopB',
            ancestorTags: const ['hopB', 'hopA'],
          ),
        ];
        f.tick();
        await tester.pumpAndSettle();

        expect(find.text('latest'), findsOneWidget);
        expect(find.byType(ConversationScreen), findsOneWidget);
      },
    );

    testWidgets(
      'MembersScreen Resend notice button calls resendMigrationOffers for admin',
      (tester) async {
        final f = FakeFacade()
          ..meValue = const Me(id: _me, name: 'Bob')
          ..statusValue = _joined
          ..nameList = const [
            MemberName(id: _carol, name: 'Carol'),
            MemberName(id: _dave, name: 'Dave'),
          ]
          ..convs = [
            conv(
              'new1',
              'Field Team',
              members: const [_me],
              isAdmin: true,
              replacesTag: 'old1',
              pendingRehomeMembers: const [_carol, _dave],
            ),
          ];

        await tester.pumpWidget(_harness(f, const MembersScreen(id: 'new1')));
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('pending rehome section')), findsOneWidget);
        expect(
          find.byKey(const Key('pending rehome resend notice')),
          findsOneWidget,
        );
        await tester.tap(find.byKey(const Key('pending rehome resend notice')));
        await tester.pumpAndSettle();
        expect(f.calls, contains('resendMigrationOffers new1'));
        expect(find.text('Resent move notice to 2 members'), findsOneWidget);

        // When replacesTag is null (e.g. old_tag deleted) or group is closed,
        // the Resend notice button is hidden.
        f.convs = [
          conv(
            'new1',
            'Field Team',
            members: const [_me],
            isAdmin: true,
            replacesTag: null,
            pendingRehomeMembers: const [_carol],
          ),
        ];
        f.tick();
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('pending rehome resend notice')),
          findsNothing,
        );

        f.convs = [
          conv(
            'new1',
            'Field Team',
            members: const [_me],
            isAdmin: true,
            closed: true,
            replacesTag: 'old1',
            pendingRehomeMembers: const [_carol],
          ),
        ];
        f.tick();
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('pending rehome resend notice')),
          findsNothing,
        );
      },
    );

    testWidgets(
      'MembersScreen Resend notice shows singular and empty feedback',
      (tester) async {
        final f = FakeFacade()
          ..meValue = const Me(id: _me, name: 'Bob')
          ..statusValue = _joined
          ..convs = [
            conv(
              'new1',
              'Field Team',
              members: const [_me],
              isAdmin: true,
              replacesTag: 'old1',
              pendingRehomeMembers: const [_carol],
            ),
          ];

        await tester.pumpWidget(_harness(f, const MembersScreen(id: 'new1')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('pending rehome resend notice')));
        await tester.pumpAndSettle();
        expect(find.text('Resent move notice to 1 member'), findsOneWidget);
      },
    );
  });
}
