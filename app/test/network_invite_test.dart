import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:qr_flutter/qr_flutter.dart';

import 'package:tycus/facade.dart';
import 'package:tycus/providers.dart';
import 'package:tycus/ui/backup.dart' show inviteClipboardTtlSeconds;
import 'package:tycus/ui/connections.dart';
import 'package:tycus/ui/conversation.dart';
import 'package:tycus/ui/home.dart';
import 'package:tycus/ui/network_invite.dart';

import 'fake_facade.dart';

Status _status({required bool canInvite}) => statusWith(
  const [],
  issuer: 'ff00ff00ff00ff00',
  issuerRoute: 'ff00ff00ff00ff00',
  canInvite: canInvite,
  linksUp: const ['home'],
);

Widget _harness(
  FakeFacade f,
  Widget child, {
  Future<void> Function(String text, Rect? origin, {String? subject})? onShare,
  double? textScale,
}) => ProviderScope(
  key: UniqueKey(),
  retry: (_, _) => null,
  overrides: [
    facadeProvider.overrideWithValue(f),
    if (onShare != null) shareProvider.overrideWithValue(onShare),
  ],
  child: MaterialApp(
    home: child,
    builder: textScale == null
        ? null
        : (context, inner) => MediaQuery(
            data: MediaQuery.of(context)
                .copyWith(textScaler: TextScaler.linear(textScale)),
            child: inner!,
          ),
  ),
);

void main() {
  testWidgets(
    'drawer and Connections hide Invite to network for standard nodes',
    (tester) async {
      final f = FakeFacade()..statusValue = _status(canInvite: false);
      await tester.pumpWidget(_harness(f, const Home()));
      await tester.pumpAndSettle();

      final scaffoldState = tester.firstState<ScaffoldState>(
        find.byType(Scaffold),
      );
      scaffoldState.openDrawer();
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('drawer invite network')), findsNothing);

      await tester.pumpWidget(
        _harness(f, const Scaffold(body: NetworkSection())),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('connections invite network')), findsNothing);
    },
  );

  testWidgets(
    'drawer and Connections open NetworkInviteScreen without auto-minting until Create invite is tapped',
    (tester) async {
      final f = FakeFacade()..statusValue = _status(canInvite: true);
      await tester.pumpWidget(_harness(f, const Home()));
      await tester.pumpAndSettle();

      tester.firstState<ScaffoldState>(find.byType(Scaffold)).openDrawer();
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('drawer invite network')), findsOneWidget);

      await tester.tap(find.byKey(const Key('drawer invite network')));
      await tester.pumpAndSettle();
      expect(find.byType(NetworkInviteScreen), findsOneWidget);
      // Opening the screen does not burn an invite slot automatically.
      expect(f.calls, isNot(contains('networkInvite 3600')));

      await tester.tap(find.byKey(const Key('create network invite')));
      await tester.pumpAndSettle();
      expect(f.calls, contains('networkInvite 3600'));

      await tester.pumpWidget(
        _harness(f, const Scaffold(body: NetworkSection())),
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('connections invite network')),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('connections invite network')));
      await tester.pumpAndSettle();
      expect(find.byType(NetworkInviteScreen), findsOneWidget);
    },
  );

  testWidgets(
    'NetworkInviteScreen supports explicit Create, TTL & conversation picker, copy, share with network subject, regenerate, and retry',
    (tester) async {
      String? copied;
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        SystemChannels.platform,
        (call) async {
          if (call.method == 'Clipboard.setData') {
            copied = (call.arguments as Map)['text'] as String?;
          }
          return null;
        },
      );
      addTearDown(
        () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          SystemChannels.platform,
          null,
        ),
      );

      String? shared;
      String? sharedSubject;
      var attempt = 0;
      final f = FakeFacade()
        ..statusValue = _status(canInvite: true)
        ..convs = [
          conv('c1', 'Family', isAdmin: true),
          conv('c2', 'Read only', isAdmin: false),
          conv('c3', 'Old chat', isAdmin: true, closed: true),
        ]
        ..onNetworkInvite = (ttl, c) async {
          attempt += 1;
          if (attempt == 1) {
            throw Exception('home node offline');
          }
          return 'msg1:tok-$attempt-$ttl-${c ?? 'net'}';
        };

      await tester.pumpWidget(
        _harness(
          f,
          const NetworkInviteScreen(),
          onShare: (text, _, {subject}) async {
            shared = text;
            sharedSubject = subject;
          },
        ),
      );
      await tester.pumpAndSettle();

      // First Create fails -> ErrorState with Retry
      await tester.tap(find.byKey(const Key('create network invite')));
      await tester.pumpAndSettle();
      expect(find.textContaining('home node offline'), findsOneWidget);
      await tester.tap(find.text('Retry'));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('network invite qr')), findsOneWidget);
      expect(
        tester.widget<QrImageView>(find.byKey(const Key('network invite qr'))),
        isNotNull,
      );
      expect(find.textContaining('Works for 1 hour.'), findsOneWidget);

      // Copy & Share (network-only uses network subject)
      await tester.ensureVisible(find.byKey(const Key('copy network invite')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('copy network invite')));
      await tester.pumpAndSettle();
      expect(copied, 'msg1:tok-2-3600-net');

      ScaffoldMessenger.of(
        tester.element(find.byType(NetworkInviteScreen)),
      ).clearSnackBars();
      await tester.pumpAndSettle();

      await tester.ensureVisible(find.byKey(const Key('share network invite')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('share network invite')));
      await tester.pumpAndSettle();
      expect(shared, 'msg1:tok-2-3600-net');
      expect(sharedSubject, networkInviteShareSubject);

      // Changing TTL clears the old QR without minting until Create invite is tapped
      await tester.ensureVisible(find.text('24 hours'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('24 hours'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('network invite qr')), findsNothing);
      expect(f.calls, isNot(contains('networkInvite 86400')));

      // Select eligible admin conversation (non-admin and closed excluded)
      await tester.ensureVisible(
        find.byKey(const Key('network invite conv picker')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('network invite conv picker')));
      await tester.pumpAndSettle();
      expect(find.text('Family').last, findsOneWidget);
      expect(find.text('Read only'), findsNothing);
      expect(find.text('Old chat'), findsNothing);
      await tester.tap(find.text('Family').last);
      await tester.pumpAndSettle();

      await tester.ensureVisible(
        find.byKey(const Key('create network invite')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('create network invite')));
      await tester.pumpAndSettle();
      expect(f.calls.last, 'networkInvite 86400 c1');

      // Regenerate
      await tester.ensureVisible(
        find.byKey(const Key('regenerate network invite')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('regenerate network invite')));
      await tester.pumpAndSettle();
      expect(f.calls.where((c) => c == 'networkInvite 86400 c1').length, 2);

      // Selecting 7 days clears the old QR, updates expiry copy, and mints with 604800s.
      await tester.ensureVisible(find.text('7 days'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('7 days'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('network invite qr')), findsNothing);
      expect(f.calls, isNot(contains('networkInvite 604800 c1')));
      expect(find.textContaining('Works for 7 days.'), findsOneWidget);

      await tester.ensureVisible(
        find.byKey(const Key('create network invite')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('create network invite')));
      await tester.pumpAndSettle();
      expect(f.calls.last, 'networkInvite 604800 c1');
      expect(find.textContaining('Works for 7 days.'), findsOneWidget);

      // Drain the clipboard auto-clear timer before test teardown.
      await tester.pump(
        const Duration(seconds: inviteClipboardTtlSeconds + 5),
      );
    },
  );

  testWidgets(
    'ShareScreen hides mode toggle for standard nodes and non-admin conversations',
    (tester) async {
      final f = FakeFacade()
        ..statusValue = _status(canInvite: false)
        ..convs = [conv('c1', 'Family', isAdmin: true)];

      await tester.pumpWidget(_harness(f, const ShareScreen(id: 'c1')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('share mode toggle')), findsNothing);

      // Even when canInvite is true, non-admin conversation hides toggle.
      f
        ..statusValue = _status(canInvite: true)
        ..convs = [conv('c2', 'Other', isAdmin: false)];
      await tester.pumpWidget(_harness(f, const ShareScreen(id: 'c2')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('share mode toggle')), findsNothing);
    },
  );

  testWidgets(
    'ShareScreen toggles between Existing member (chat2:) and New to network (msg1:) when canInvite and conv admin',
    (tester) async {
      String? shared;
      final f = FakeFacade()
        ..statusValue = _status(canInvite: true)
        ..convs = [conv('c1', 'Family', isAdmin: true)];

      await tester.pumpWidget(
        _harness(
          f,
          const ShareScreen(id: 'c1'),
          onShare: (text, _, {subject}) async => shared = text,
        ),
      );
      await tester.pumpAndSettle();

      // Default is Existing member (chat2: offer)
      expect(find.byKey(const Key('share mode toggle')), findsOneWidget);
      expect(find.byKey(const Key('share ttl picker')), findsNothing);
      await tester.tap(find.text('Share'));
      await tester.pumpAndSettle();
      expect(shared, 'offer-c1');

      // Switch to New to network
      await tester.tap(find.text('New to network'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('share ttl picker')), findsOneWidget);
      expect(f.calls, contains('networkInvite 3600 c1'));
      expect(
        find.textContaining('join this network and this conversation'),
        findsOneWidget,
      );

      await tester.tap(find.text('Share'));
      await tester.pumpAndSettle();
      expect(shared, 'msg1:invite-3600-c1');

      // Change TTL to 10 min
      await tester.tap(find.text('10 min'));
      await tester.pumpAndSettle();
      expect(f.calls, contains('networkInvite 600 c1'));
      expect(find.textContaining('Works for 10 minutes.'), findsOneWidget);

      // Regenerate
      await tester.tap(find.byKey(const Key('share regenerate')));
      await tester.pumpAndSettle();
      expect(f.calls.where((c) => c == 'networkInvite 600 c1').length, 2);

      // Change TTL to 7 days
      await tester.tap(find.text('7 days'));
      await tester.pumpAndSettle();
      expect(f.calls, contains('networkInvite 604800 c1'));
      expect(find.textContaining('Works for 7 days.'), findsOneWidget);
    },
  );

  testWidgets(
    'AcceptScreen never calls join; ReenrollScreen previews issuer/role and warns on downgrade before calling reenroll',
    (tester) async {
      final f = FakeFacade()
        ..statusValue = _status(canInvite: true)
        ..onInspectInvite = (_) async => const InviteInfo(
          issuer: '1122334455667788',
          isAdmin: false,
          hasOffer: false,
        );

      // AcceptScreen routes msg1: to accept() (never join/reenroll).
      await tester.pumpWidget(_harness(f, const AcceptScreen()));
      await tester.pumpAndSettle();
      await tester.enterText(find.byKey(const Key('token')), 'msg1:disguised');
      await tester.tap(find.text('Join'));
      await tester.pumpAndSettle();
      expect(f.calls, contains('accept msg1:disguised'));
      expect(f.calls.where((c) => c.startsWith('join ')), isEmpty);
      expect(f.calls.where((c) => c.startsWith('reenroll ')), isEmpty);

      // ReenrollScreen previews issuer + downgrade warning and respects Cancel.
      await tester.pumpWidget(
        _harness(f, const Scaffold(body: NetworkSection())),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('connections reenroll')));
      await tester.pumpAndSettle();
      expect(find.byType(ReenrollScreen), findsOneWidget);

      await tester.enterText(find.byKey(const Key('token')), 'msg1:downgrade');
      await tester.tap(find.text('Continue'));
      await tester.pumpAndSettle();
      expect(find.text('Update network credential?'), findsOneWidget);
      expect(find.textContaining('different issuer'), findsOneWidget);
      expect(
        find.textContaining('remove network-admin (invite) authority'),
        findsOneWidget,
      );

      // Cancel does not call reenroll.
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(f.calls.where((c) => c.startsWith('reenroll ')), isEmpty);

      // Confirming calls reenroll.
      await tester.tap(find.text('Continue'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Update credential'));
      await tester.pumpAndSettle();
      expect(f.calls, contains('reenroll msg1:downgrade'));
    },
  );

  testWidgets(
    'NetworkInviteScreen and ShareScreen TTL picker render cleanly at 320x568 with 1.5x text scale',
    (tester) async {
      tester.view.physicalSize = const Size(320, 568);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final f = FakeFacade()
        ..statusValue = _status(canInvite: true)
        ..convs = [
          conv('c1', 'Neighborhood Emergency Preparedness Group', isAdmin: true),
        ];

      await tester.pumpWidget(
        _harness(
          f,
          const NetworkInviteScreen(initialConvId: 'c1'),
          textScale: 1.5,
        ),
      );
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      await tester.tap(find.text('7 days'));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(find.textContaining('Works for 7 days.'), findsOneWidget);

      await tester.pumpWidget(
        _harness(f, const ShareScreen(id: 'c1'), textScale: 1.5),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('New to network'));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      await tester.tap(find.text('7 days'));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(f.calls, contains('networkInvite 604800 c1'));
    },
  );
}
