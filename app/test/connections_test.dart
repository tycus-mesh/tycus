import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tycus/facade.dart';
import 'package:tycus/providers.dart';
import 'package:tycus/ui/add_interface.dart';
import 'package:tycus/ui/connections.dart';
import 'package:tycus/ui/theme.dart';

import 'fake_facade.dart';
import 'fake_radio.dart';

/// The theme's status colours, as the screen under test sees them.
Color ok(WidgetTester tester) =>
    okColor(tester.element(find.byType(Icon).first));
Color off(WidgetTester tester) =>
    offColor(tester.element(find.byType(Icon).first));

const medium868 = Medium(
  name: 'eu868',
  frequencyHz: 868100000,
  bandwidthHz: 125000,
  spreadingFactor: 8,
  codingRate: 6,
  duty: 0.01,
);

final ble = rnodeIface('rnode-ble', Transport.ble, rnode.id, medium915);
final usb = rnodeIface(
  'rnode-usb',
  Transport.usb,
  '239a:8029:E2A1',
  medium915,
  params: RadioParams(
    frequencyHz: medium915.frequencyHz,
    bandwidthHz: medium915.bandwidthHz,
    spreadingFactor: 7,
    codingRate: medium915.codingRate,
    duty: medium915.duty,
  ),
  addr: 7,
  on: false,
);

void main() {
  late FakeFacade f;
  late FakeRadioDevices devs;

  setUp(() {
    f = FakeFacade()..media = [medium915];
    devs = FakeRadioDevices()
      ..found = {
        Transport.ble: [rnode],
        Transport.usb: [usbRnode],
      };
  });

  /// The Connections page over [f] and [devs], its interfaces read as
  /// after a start; on a screen tall enough for all of it.
  Future<ProviderContainer> show(WidgetTester tester) async {
    tester.view.physicalSize = const Size(1080, 5000);
    tester.view.devicePixelRatio = 2;
    addTearDown(tester.view.reset);
    final container = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        facadeProvider.overrideWithValue(f),
        radioDevicesProvider.overrideWithValue(devs),
      ],
    );
    addTearDown(container.dispose);
    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: container,
        child: const MaterialApp(home: ConnectionsScreen()),
      ),
    );
    unawaited(container.read(radioControlProvider).refresh());
    await tester.pumpAndSettle();
    return container;
  }

  /// Pumps until settled, letting the real event loop run meanwhile: a
  /// stopping pipe awaits subscription cancels, whose futures complete in
  /// the root zone, outside the test's fake time.
  Future<void> settle(WidgetTester tester) async {
    for (var i = 0; i < 10; i++) {
      await tester.runAsync(() => Future<void>.delayed(Duration.zero));
      await tester.pump(const Duration(milliseconds: 10));
    }
    await tester.pumpAndSettle();
  }

  Finder row(String name) => find.byKey(Key('iface $name'));
  Finder inDialog(String text) =>
      find.descendant(of: find.byType(AlertDialog), matching: find.text(text));
  Color? iconColor(WidgetTester tester, String name) => tester
      .widget<Icon>(
        find.descendant(of: row(name), matching: find.byType(Icon)).first,
      )
      .color;
  Finder inRow(String name, String text) =>
      find.descendant(of: row(name), matching: find.text(text));

  testWidgets('QUIC and radios listed with their states and tags', (
    tester,
  ) async {
    // On a medium of its own: at most one radio is on per medium.
    final failing = rnodeIface('rnode-c', Transport.ble, 'CC:DD', medium868);
    f
      ..media = [medium915, medium868]
      ..ifaces = [quic0, ble, usb, failing];
    f.statusValue = statusWith([
      const InterfaceStatus(
        name: 'quic0',
        quic: QuicState(linksUp: ['home', 'gw1']),
      ),
      radioStatus(
        'rnode-ble',
        running: true,
        boot: 4,
        neighbors: ['ff00ff00ff00ff00'],
        collisions: [Collision(node: 'bb00bb00bb00bb00', hellos: BigInt.two)],
      ),
      radioStatus('rnode-usb', on: false),
      radioStatus('rnode-c', lastError: 'the RNode didn\'t answer'),
    ]);
    devs.connectGate = Completer<void>();
    await show(tester);

    // Plain labels: the internet, and a radio by its name, its transport
    // shown by its icon; titles on one line.
    expect(inRow('quic0', 'Internet'), findsOneWidget);
    expect(inRow('quic0', '2 connections: home, gw1'), findsOneWidget);
    expect(find.textContaining('QUIC'), findsNothing);
    expect(find.textContaining('RNode'), findsNothing);
    expect(inRow('rnode-usb', 'rnode-usb'), findsOneWidget);
    expect(tester.widget<Text>(inRow('rnode-usb', 'rnode-usb')).maxLines, 1);
    expect(tester.widget<Text>(inRow('quic0', 'Internet')).maxLines, 1);
    expect(
      find.descendant(of: row('rnode-usb'), matching: find.byIcon(Icons.usb)),
      findsOneWidget,
    );
    expect(
      find.descendant(
        of: row('rnode-ble'),
        matching: find.byIcon(Icons.bluetooth),
      ),
      findsOneWidget,
    );
    expect(find.textContaining('[::]'), findsNothing, reason: 'no port');
    // The pipes are still connecting.
    expect(inRow('rnode-c', 'Waiting for device'), findsOneWidget);
    expect(inRow('rnode-usb', 'Off'), findsOneWidget);
    expect(inRow('rnode-usb', 'Custom settings'), findsOneWidget);

    devs.connectGate!.complete();
    devs.connectGate = null;
    await settle(tester);
    // No boot count on the row: it is in Settings' Diagnostics.
    expect(inRow('rnode-ble', 'On · 1 neighbor'), findsOneWidget);
    expect(find.textContaining('boot'), findsNothing);
    expect(inRow('rnode-ble', 'Address in use'), findsOneWidget);
    expect(inRow('rnode-ble', 'Custom settings'), findsNothing);
    expect(inRow('rnode-c', 'Error: the RNode didn\'t answer'), findsOneWidget);
    // Green while reaching someone (a radio hearing a neighbor, QUIC with
    // links), grey when off or failing.
    expect(iconColor(tester, 'quic0'), ok(tester));
    expect(iconColor(tester, 'rnode-ble'), ok(tester));
    expect(iconColor(tester, 'rnode-usb'), off(tester));
    expect(iconColor(tester, 'rnode-c'), off(tester));
    // QUIC with no links: "No links", grey, not "Up".
    f.statusValue = statusWith([
      const InterfaceStatus(
        name: 'quic0',
        quic: QuicState(linksUp: []),
      ),
      radioStatus('rnode-ble', running: true, boot: 4),
      radioStatus('rnode-usb', on: false),
      radioStatus('rnode-c', lastError: 'the RNode didn\'t answer'),
    ]);
    f.tick();
    await settle(tester);
    expect(inRow('quic0', 'Not connected'), findsOneWidget);
    expect(iconColor(tester, 'quic0'), off(tester));
    // Running but hearing no one: neutral, neither green nor an error.
    expect(inRow('rnode-ble', 'On · no one heard yet'), findsOneWidget);
    final neutral = iconColor(tester, 'rnode-ble');
    expect(
      neutral,
      Theme.of(tester.element(row('rnode-ble'))).colorScheme.primary,
    );
    expect(neutral, isNot(ok(tester)));
    expect(neutral, isNot(off(tester)));
    expect(
      neutral,
      isNot(Theme.of(tester.element(row('rnode-ble'))).colorScheme.error),
    );
    // Two radios on, two pipes at once; none for the one that is off.
    expect(devs.connects.map((d) => d.id), [rnode.id, 'CC:DD']);
    expect(f.calls, ['radioAttach rnode-ble', 'radioAttach rnode-c']);

    // Attached, not yet running, no error: starting.
    f.statusValue = statusWith([radioStatus('rnode-c')]);
    f.tick();
    await settle(tester);
    expect(inRow('rnode-c', 'Starting'), findsOneWidget);
  });

  testWidgets('the row\'s switch turns a radio off, and on', (tester) async {
    f.ifaces = [quic0, ble];
    final container = await show(tester);
    final control = container.read(radioControlProvider);
    expect(control.pipe('rnode-ble'), isNotNull);
    f.calls.clear();

    await tester.tap(find.byKey(const Key('on rnode-ble')));
    await settle(tester);
    expect(f.calls, [
      'radioDetach rnode-ble',
      'interfaceSet rnode-ble lora915 txp 14 addr 13124 sf 9 duty 1.0 '
          'on false',
    ]);
    expect(inRow('rnode-ble', 'Off'), findsOneWidget);
    expect(control.pipe('rnode-ble'), isNull);

    await tester.tap(find.byKey(const Key('on rnode-ble')));
    await settle(tester);
    expect(f.calls.skip(2), [
      endsWith('on true'),
      'radioAttach rnode-ble',
    ], reason: 'set on, then the pipe attaches');
    expect(control.pipe('rnode-ble'), isNotNull);
  });

  testWidgets('a second radio on, on the medium of one that is on: asks '
      'to switch; Cancel leaves both, Switch turns one off, then the other '
      'on', (tester) async {
    f.ifaces = [quic0, ble, usb];
    final container = await show(tester);
    final control = container.read(radioControlProvider);
    f.calls.clear();

    await tester.tap(find.byKey(const Key('on rnode-usb')));
    await settle(tester);
    expect(find.text('Switch radios?'), findsOneWidget);
    expect(
      find.text(
        'rnode-ble is on, on lora915. Turn it off and turn on rnode-usb?',
      ),
      findsOneWidget,
    );
    expect(find.textContaining('medium'), findsNothing);
    await tester.tap(find.text('Cancel'));
    await settle(tester);
    expect(f.calls, isEmpty, reason: 'cancelled, nothing done');
    expect(inRow('rnode-usb', 'Off'), findsOneWidget);
    expect(control.pipe('rnode-ble'), isNotNull, reason: 'the other runs on');

    await tester.tap(find.byKey(const Key('on rnode-usb')));
    await settle(tester);
    await tester.tap(find.text('Switch'));
    await settle(tester);
    expect(f.calls, [
      'radioDetach rnode-ble',
      startsWith('interfaceSet rnode-ble '),
      startsWith('interfaceSet rnode-usb '),
      'radioAttach rnode-usb',
    ]);
    expect(f.calls[1], endsWith('on false'));
    expect(f.calls[2], endsWith('on true'));
    expect(inRow('rnode-ble', 'Off'), findsOneWidget);
    expect(control.pipe('rnode-ble'), isNull);
    expect(control.pipe('rnode-usb'), isNotNull);
  });

  /// Records what is copied to the clipboard.
  List<String> recordCopies(WidgetTester tester) {
    final copied = <String>[];
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (call) async {
        if (call.method == 'Clipboard.setData') {
          copied.add((call.arguments as Map)['text'] as String);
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
    return copied;
  }

  const issuer = 'ff00ff00ff00ff00ff00ff00ff00ff00';
  Finder inNetworkText(String text) => find.descendant(
    of: find.byKey(const Key('network')),
    matching: find.text(text),
  );
  Color? dotColor(WidgetTester tester) => tester
      .widget<Icon>(
        find.descendant(
          of: find.byKey(const Key('reachable')),
          matching: find.byIcon(Icons.circle),
        ),
      )
      .color;
  Status joinedWith({
    List<String> linksUp = const ['home'],
    List<String> held = const [],
    String? syncError,
    List<String> dropped = const [],
    String? issuerRoute,
    bool canInvite = false,
  }) => Status(
    issuer: issuer,
    issuerRoute: issuerRoute,
    canInvite: canInvite,
    linksUp: linksUp,
    held: held,
    syncError: syncError,
    dropped: dropped,
    interfaces: const [],
  );

  testWidgets('only the internet: a muted hint to add a radio, gone once '
      'one is saved', (tester) async {
    await show(tester);
    expect(
      find.text('Add a radio to reach others without the internet.'),
      findsOne,
    );
    expect(find.byKey(const Key('problems')), findsNothing);

    f.ifaces = [quic0, ble];
    final container = ProviderScope.containerOf(
      tester.element(find.byType(ConnectionsScreen)),
    );
    await container.read(radioControlProvider).refresh();
    await settle(tester);
    expect(find.byKey(const Key('no radio')), findsNothing);
  });

  testWidgets('only connections: no diagnostics, no device id', (tester) async {
    f.statusValue = joinedWith(dropped: ['bad epoch']);
    await show(tester);
    expect(find.byKey(const Key('diagnostics')), findsNothing);
    expect(find.text('Diagnostics'), findsNothing);
    expect(find.text('Device ID'), findsNothing);
    expect(find.textContaining('couldn\'t be read'), findsNothing);
  });

  testWidgets('the network: home by name, reachable directly, its '
      'id copied, the network settings held', (tester) async {
    final copied = recordCopies(tester);
    f
      ..media = [medium915, medium868]
      ..peerList = [
        // The issuer's radio link, named after its interface and id, is not
        // taken for its name.
        const Peer(id: issuer, name: 'rnode-ble-$issuer', up: false),
        const Peer(id: issuer, name: 'home', up: true),
      ]
      ..statusValue = joinedWith();
    await show(tester);
    Finder inNetwork(String text) => find.descendant(
      of: find.byKey(const Key('network')),
      matching: find.text(text),
    );
    expect(inNetwork('home'), findsOneWidget);
    expect(inNetwork('Reachable directly'), findsOneWidget);
    expect(inNetwork(shortId(issuer)), findsOneWidget);
    expect(
      inNetwork('Network settings · radio: lora915, eu868'),
      findsOneWidget,
    );
    expect(find.textContaining('Joined via'), findsNothing);
    expect(find.textContaining('All good'), findsNothing);
    await tester.tap(find.byTooltip('Copy Home ID'));
    await tester.pump();
    expect(copied, [issuer]);

    // No link to the issuer up (the device may still be online through
    // others), and no route to it; no name known: its short id; no
    // settings held: none shown.
    f
      ..media = []
      ..peerList = [const Peer(id: 'gw1', name: 'gw1', up: true)]
      ..statusValue = joinedWith(linksUp: ['gw1']);
    f.tick();
    await tester.pumpAndSettle();
    expect(inNetwork('Not reachable right now'), findsOneWidget);
    expect(dotColor(tester), off(tester));
    expect(inNetwork(shortId(issuer)), findsNWidgets(2), reason: 'name, id');
    expect(find.textContaining('Network settings'), findsNothing);
    expect(find.byKey(const Key('problems')), findsNothing, reason: 'online');

    f.statusValue = statusWith(const []);
    f.tick();
    await tester.pumpAndSettle();
    expect(find.text('Not joined to a network yet'), findsOneWidget);
    expect(find.byTooltip('Copy Home ID'), findsNothing);
  });

  testWidgets('the network: home reachable through a relay, by the next '
      'hop\'s name, or its short id; a route through home itself is '
      'direct', (tester) async {
    const relay = 'ab12ab12ab12ab12ab12ab12ab12ab12';
    f
      ..peerList = [
        // The relay's radio link is not taken for its name.
        const Peer(id: relay, name: 'rnode-ble-$relay', up: true),
        const Peer(id: relay, name: 'gw1', up: true),
      ]
      ..statusValue = joinedWith(linksUp: ['gw1'], issuerRoute: relay);
    await show(tester);
    expect(inNetworkText('Reachable via gw1'), findsOneWidget);
    expect(dotColor(tester), ok(tester));

    f
      ..peerList = [const Peer(id: relay, name: 'rnode-ble-$relay', up: true)]
      ..statusValue = joinedWith(linksUp: ['x'], issuerRoute: relay);
    f.tick();
    await tester.pumpAndSettle();
    expect(inNetworkText('Reachable via ${shortId(relay)}'), findsOneWidget);

    // The route reaches home before its peer row does: still direct.
    f
      ..peerList = []
      ..statusValue = joinedWith(issuerRoute: issuer);
    f.tick();
    await tester.pumpAndSettle();
    expect(inNetworkText('Reachable directly'), findsOneWidget);
    expect(dotColor(tester), ok(tester));
  });

  testWidgets('the problem banner: only when something is wrong; the held '
      'reasons on a tap', (tester) async {
    f
      ..peerList = [const Peer(id: issuer, name: 'home', up: true)]
      ..statusValue = joinedWith(dropped: ['bad epoch']);
    await show(tester);
    // A drop is history, not a current problem.
    expect(find.byKey(const Key('problems')), findsNothing);

    // Offline alone.
    f.statusValue = joinedWith(linksUp: []);
    f.tick();
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('problems')), findsOneWidget);
    expect(
      find.text('Offline. Messages wait until a connection comes back.'),
      findsOneWidget,
    );
    expect(find.textContaining('Sync failed'), findsNothing);
    expect(find.textContaining('sent yet'), findsNothing);
    final banner = tester.widget<Material>(find.byKey(const Key('problems')));
    expect(
      banner.color,
      Theme.of(tester.element(find.byKey(const Key('problems'))))
          .colorScheme
          .errorContainer,
    );

    // Everything at once, then the held reasons.
    f.statusValue = joinedWith(
      linksUp: [],
      held: ['no route to ab12', 'mailbox full'],
      syncError: 'timed out',
    );
    f.tick();
    await tester.pumpAndSettle();
    expect(find.text('Sync failed: timed out'), findsOneWidget);
    expect(find.text('2 changes waiting to send'), findsOneWidget);
    expect(find.text('no route to ab12'), findsNothing);
    await tester.tap(find.text('2 changes waiting to send'));
    await tester.pumpAndSettle();
    expect(inDialog('no route to ab12'), findsOneWidget);
    expect(inDialog('mailbox full'), findsOneWidget);
    await tester.tap(find.text('Close'));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);

    // Not joined: no links is no problem.
    f.statusValue = statusWith(const []);
    f.tick();
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('problems')), findsNothing);
  });

  group('add', () {
    testWidgets('over Bluetooth: picked once, saved, connected; a restart '
        'connects with no scan', (tester) async {
      await show(tester);
      await tester.tap(find.text('Add radio'));
      await settle(tester);
      expect(find.textContaining('QUIC'), findsNothing, reason: 'no footnote');
      await tester.tap(find.text('RNode over Bluetooth'));
      await settle(tester);
      expect(find.textContaining('rnodeconf -p'), findsOneWidget);
      expect(find.textContaining('keep only one'), findsOneWidget);
      await tester.tap(find.text('RNode 1A2B'));
      await settle(tester);
      expect(devs.binds, [rnode]);

      final name = tester.widget<TextField>(find.byKey(const Key('name')));
      expect(name.controller!.text, 'rnode-1a2b-ble');
      String text(String key) =>
          tester.widget<TextField>(find.byKey(Key(key))).controller!.text;
      expect(text('txp'), '0', reason: 'not 14: the user sets the power');
      expect(text('addr'), '13124', reason: 'what app-core would choose');
      expect(find.text('Network settings'), findsOneWidget);
      await tester.enterText(find.byKey(const Key('txp')), '10');
      await tester.tap(find.widgetWithText(FilledButton, 'Add'));
      await settle(tester);
      expect(
        f.calls.first,
        'interfaceAdd rnode-1a2b-ble ble:AA:BB lora915 10 '
        '13124',
      );
      // Back on Connections, its pipe connected to the binding.
      expect(inRow('rnode-1a2b-ble', 'rnode-1a2b-ble'), findsOneWidget);
      expect(devs.scans, [Transport.ble]);
      expect(devs.connects, [rnode]);

      // The app starts again: the saved binding, no scan.
      final again = ProviderContainer(
        overrides: [
          facadeProvider.overrideWithValue(f),
          radioDevicesProvider.overrideWithValue(devs),
        ],
      );
      addTearDown(again.dispose);
      await again.read(radioControlProvider).refresh();
      await settle(tester);
      expect(devs.scans, [Transport.ble]);
      expect(devs.connects, [rnode, rnode]);
    });

    testWidgets('while another radio on its medium is on: saved off, and '
        'a switch offered; declined, it stays off', (tester) async {
      f.ifaces = [quic0, ble];
      final container = await show(tester);
      await tester.tap(find.text('Add radio'));
      await settle(tester);
      await tester.tap(find.text('RNode over Bluetooth'));
      await settle(tester);
      await tester.tap(find.text('RNode 1A2B'));
      await settle(tester);
      await tester.enterText(find.byKey(const Key('name')), 'second');
      await tester.tap(find.widgetWithText(FilledButton, 'Add'));
      await settle(tester);
      expect(find.text('Switch to it now?'), findsOneWidget);
      expect(
        find.text(
          'rnode-ble is on, on lora915. Turn it off and turn on second?',
        ),
        findsOneWidget,
      );
      await tester.tap(inDialog('Cancel'));
      await settle(tester);
      expect(inRow('second', 'Off'), findsOneWidget);
      final control = container.read(radioControlProvider);
      expect(control.pipe('second'), isNull, reason: 'no pipe while off');
      expect(control.pipe('rnode-ble'), isNotNull, reason: 'the other runs on');
    });

    testWidgets('saved off, then switched to at once', (tester) async {
      f.ifaces = [quic0, ble];
      final container = await show(tester);
      await tester.tap(find.text('Add radio'));
      await settle(tester);
      await tester.tap(find.text('RNode over Bluetooth'));
      await settle(tester);
      await tester.tap(find.text('RNode 1A2B'));
      await settle(tester);
      await tester.enterText(find.byKey(const Key('name')), 'second');
      await tester.tap(find.widgetWithText(FilledButton, 'Add'));
      await settle(tester);
      f.calls.clear();
      await tester.tap(find.text('Switch'));
      await settle(tester);
      expect(f.calls, [
        'radioDetach rnode-ble',
        allOf(startsWith('interfaceSet rnode-ble '), endsWith('on false')),
        allOf(startsWith('interfaceSet second '), endsWith('on true')),
        'radioAttach second',
      ]);
      expect(find.text('Connections'), findsOneWidget);
      expect(inRow('rnode-ble', 'Off'), findsOneWidget);
      final control = container.read(radioControlProvider);
      expect(control.pipe('second'), isNotNull);
      expect(control.pipe('rnode-ble'), isNull);
    });

    testWidgets('over USB: permission puts the serial number in the binding', (
      tester,
    ) async {
      devs.bindings = {usbRnode.id: '239a:8029:E2A1'};
      final container = await show(tester);
      await tester.tap(find.text('Add radio'));
      await settle(tester);
      await tester.tap(find.text('RNode over USB'));
      await settle(tester);
      expect(find.textContaining('USB-OTG'), findsOneWidget);
      await tester.tap(find.text('WisBlock RAK4631'));
      await settle(tester);
      final name = tester.widget<TextField>(find.byKey(const Key('name')));
      expect(name.controller!.text, 'wisblock-rak4631-usb');
      await tester.enterText(find.byKey(const Key('name')), 'rak');
      await tester.enterText(find.byKey(const Key('addr')), '4097');
      await tester.tap(find.widgetWithText(FilledButton, 'Add'));
      await settle(tester);
      expect(
        f.calls.first,
        'interfaceAdd rak usb:239a:8029:E2A1 lora915 0 '
        '4097',
      );
      expect(devs.scans, [Transport.usb]);
      expect(
        container.read(radioControlProvider).pipe('rak')!.device.id,
        '239a:8029:E2A1',
      );
      expect(devs.connects.single.id, '239a:8029:E2A1');
    });

    testWidgets('before joining (no network settings held): no Add radio '
        'and no hint to add one; offered once they are held', (tester) async {
      f.media = [];
      await show(tester);
      expect(find.byKey(const Key('add radio')), findsNothing);
      expect(find.text('Add radio'), findsNothing);
      expect(find.byKey(const Key('no radio')), findsNothing);
      f.ifaces = [];
      final container = ProviderScope.containerOf(
        tester.element(find.byType(ConnectionsScreen)),
      );
      await container.read(radioControlProvider).refresh();
      await settle(tester);
      expect(
        find.descendant(
          of: find.byType(ConnectionsScreen),
          matching: find.byType(Card),
        ),
        findsNothing,
        reason: 'nothing saved, nothing to add: no empty card',
      );

      f.media = [medium915];
      f.tick();
      await settle(tester);
      expect(find.byKey(const Key('add radio')), findsOneWidget);
      expect(find.byKey(const Key('no radio')), findsOneWidget);
    });

    testWidgets('with no medium held (the form reached anyway): '
        'app-core\'s error, plainly', (tester) async {
      f.media = [];
      final container = ProviderContainer(
        retry: (_, _) => null,
        overrides: [
          facadeProvider.overrideWithValue(f),
          radioDevicesProvider.overrideWithValue(devs),
        ],
      );
      addTearDown(container.dispose);
      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: const MaterialApp(home: AddInterfaceScreen(Transport.ble)),
        ),
      );
      await settle(tester);
      await tester.tap(find.text('RNode 1A2B'));
      await settle(tester);
      expect(
        find.text('Network settings: none yet. Join a network first.'),
        findsOneWidget,
      );
      final addr = tester.widget<TextField>(find.byKey(const Key('addr')));
      expect(addr.controller!.text, isEmpty, reason: 'no address to suggest');
      await tester.tap(find.widgetWithText(FilledButton, 'Add'));
      await settle(tester);
      expect(
        find.text('Join a network that has radio settings first.'),
        findsOneWidget,
      );
      expect(find.byKey(const Key('name')), findsOneWidget, reason: 'stays');
    });

    testWidgets('Bluetooth off: said plainly, and turned on from here', (
      tester,
    ) async {
      devs.bluetoothOff = true;
      await show(tester);
      await tester.tap(find.text('Add radio'));
      await settle(tester);
      await tester.tap(find.text('RNode over Bluetooth'));
      await settle(tester);
      expect(find.text('Bluetooth is off.'), findsOneWidget);
      expect(find.textContaining('Bad state'), findsNothing);
      await tester.tap(find.text('Turn on'));
      await settle(tester);
      expect(devs.turnOns, 1);
      expect(find.text('Bluetooth is off.'), findsNothing);
      expect(find.text('RNode 1A2B'), findsOneWidget);
    });

    testWidgets('Bluetooth off where the app can\'t turn it on (iOS)', (
      tester,
    ) async {
      devs
        ..bluetoothOff = true
        ..canTurnOnBluetooth = false;
      await show(tester);
      await tester.tap(find.text('Add radio'));
      await settle(tester);
      await tester.tap(find.text('RNode over Bluetooth'));
      await settle(tester);
      expect(
        find.text('Bluetooth is off: turn it on in Settings.'),
        findsOneWidget,
      );
      expect(find.text('Turn on'), findsNothing);
    });

    testWidgets('none found: a hint for the transport; Scan again scans', (
      tester,
    ) async {
      devs.found = {};
      await show(tester);
      await tester.tap(find.text('Add radio'));
      await settle(tester);
      await tester.tap(find.text('RNode over Bluetooth'));
      await settle(tester);
      expect(find.text('No radios found'), findsOneWidget);
      expect(
        find.text(
          'Make sure the RNode is on and its Bluetooth is enabled, then '
          'scan again.',
        ),
        findsOneWidget,
      );
      devs.found = {
        Transport.ble: [rnode],
      };
      await tester.tap(find.text('Scan again'));
      await settle(tester);
      expect(devs.scans, [Transport.ble, Transport.ble]);
      expect(find.text('No radios found'), findsNothing);
      expect(find.text('RNode 1A2B'), findsOneWidget);

      await tester.pageBack();
      await settle(tester);
      devs.found = {};
      await tester.tap(find.text('Add radio'));
      await settle(tester);
      await tester.tap(find.text('RNode over USB'));
      await settle(tester);
      expect(
        find.text('Plug the RNode in with a USB cable, then scan again.'),
        findsOneWidget,
      );
    });

    testWidgets('no USB where there is none (iOS)', (tester) async {
      devs.transports = [Transport.ble];
      await show(tester);
      await tester.tap(find.text('Add radio'));
      await settle(tester);
      expect(find.text('RNode over Bluetooth'), findsOneWidget);
      expect(find.text('RNode over USB'), findsNothing);
    });

    test('names from the device', () {
      expect(defaultName('RNode 903D', Transport.ble, []), 'rnode-903d-ble');
      expect(
        defaultName('RNode 903D', Transport.ble, ['rnode-903d-ble']),
        'rnode-903d-2-ble',
      );
      expect(defaultName('', Transport.usb, []), 'rnode-usb');
      expect(
        defaultName('4631 board', Transport.usb, []),
        'rnode-4631-board-usb',
      );
      expect(defaultName('x' * 40, Transport.ble, []).length, lessThan(33));
    });
  });

  group('area', () {
    Future<void> open(WidgetTester tester, String name) async {
      await tester.tap(row(name));
      await settle(tester);
    }

    Finder field(String key) => find.byKey(Key(key));

    /// Opens, or closes, the radio parameters.
    Future<void> expand(WidgetTester tester) async {
      await tester.tap(find.text('Radio parameters'));
      await settle(tester);
    }

    testWidgets('the radio parameters: collapsed while the network\'s, '
        'open by themselves when custom; power and address always shown', (
      tester,
    ) async {
      f.ifaces = [quic0, ble, usb];
      await show(tester);
      await open(tester, 'rnode-ble');
      expect(field('txp'), findsOneWidget);
      expect(field('addr'), findsOneWidget);
      expect(field('param-sf'), findsNothing);
      expect(find.text('As the network settings'), findsOneWidget);
      await expand(tester);
      expect(field('param-sf'), findsOneWidget);
      // Edited, collapsed and opened again: the value stays.
      await tester.enterText(field('param-sf'), '7');
      await tester.pump();
      expect(find.text('Custom values'), findsOneWidget);
      await expand(tester);
      expect(field('param-sf'), findsNothing);
      await expand(tester);
      expect(tester.widget<TextField>(field('param-sf')).controller!.text, '7');

      await tester.pageBack();
      await settle(tester);
      await open(tester, 'rnode-usb');
      expect(field('param-sf'), findsOneWidget, reason: 'custom: open');
      expect(find.text('Custom values'), findsOneWidget);
    });

    testWidgets('the last error: only when there is one, in the error '
        'colour', (tester) async {
      f.ifaces = [quic0, ble];
      f.statusValue = statusWith([radioStatus('rnode-ble', running: true)]);
      await show(tester);
      await open(tester, 'rnode-ble');
      expect(field('last error'), findsNothing);
      expect(find.text('Last error'), findsNothing);
      expect(find.textContaining('—'), findsNothing);

      f.statusValue = statusWith([
        radioStatus('rnode-ble', lastError: 'the RNode didn\'t answer'),
      ]);
      f.tick();
      await settle(tester);
      expect(field('last error'), findsOneWidget);
      expect(
        find.descendant(
          of: field('last error'),
          matching: find.text('the RNode didn\'t answer'),
        ),
        findsOneWidget,
      );
      final tile = tester.widget<ListTile>(field('last error'));
      expect(
        tile.textColor,
        Theme.of(tester.element(field('last error'))).colorScheme.error,
      );
    });

    testWidgets('remove asks with the shared confirmation; Cancel does '
        'nothing', (tester) async {
      f.ifaces = [quic0, ble];
      await show(tester);
      await open(tester, 'rnode-ble');
      final error = Theme.of(tester.element(field('remove'))).colorScheme.error;
      final button = tester.widget<ButtonStyleButton>(field('remove'));
      expect(button.style!.foregroundColor!.resolve({}), error);
      f.calls.clear();
      await tester.tap(find.text('Remove interface'));
      await settle(tester);
      expect(find.text('Remove rnode-ble?'), findsOneWidget);
      final remove = tester.widget<FilledButton>(
        find.widgetWithText(FilledButton, 'Remove'),
      );
      expect(remove.style!.backgroundColor!.resolve({}), error);
      await tester.tap(inDialog('Cancel'));
      await settle(tester);
      expect(find.byType(AlertDialog), findsNothing);
      expect(f.calls, isEmpty, reason: 'cancelled, nothing removed');
      expect(find.text('Remove interface'), findsOneWidget, reason: 'stays');
    });

    testWidgets('no marks while editing; a parameter that differs asks once '
        'at Save, then saves and goes back; reset to network settings', (
      tester,
    ) async {
      f.ifaces = [quic0, ble];
      await show(tester);
      await open(tester, 'rnode-ble');
      await expand(tester);
      expect(find.text('Reset to network settings'), findsOneWidget);
      expect(find.text('Network settings'), findsOneWidget);
      expect(find.textContaining('medium'), findsNothing);

      await tester.enterText(field('param-sf'), '7');
      await tester.pump();
      expect(find.textContaining('differs from'), findsNothing);
      expect(find.textContaining('won\'t hear'), findsNothing);
      f.calls.clear();
      await tester.tap(find.text('Save'));
      await settle(tester);
      expect(find.text('Not the network settings'), findsOneWidget);
      expect(find.text('• Spreading factor 7 instead of 9'), findsOneWidget);
      expect(find.textContaining('won\'t hear radios'), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      await settle(tester);
      expect(f.calls, isEmpty, reason: 'cancelled, not saved');
      expect(find.text('Save'), findsOneWidget, reason: 'still editing');

      await tester.tap(find.text('Save'));
      await settle(tester);
      await tester.tap(find.text('Save anyway'));
      await settle(tester);
      expect(
        f.calls.last,
        'interfaceSet rnode-ble lora915 txp 14 addr 13124 sf 7 duty 1.0 on true',
      );
      // Saved: back on Connections.
      expect(find.text('Connections'), findsOneWidget);
      expect(inRow('rnode-ble', 'Custom settings'), findsOneWidget);

      await open(tester, 'rnode-ble');
      await tester.tap(find.text('Reset to network settings'));
      await tester.pump();
      await tester.tap(find.text('Save'));
      await settle(tester);
      expect(find.text('Not the network settings'), findsNothing);
      expect(f.calls.last, contains('sf 9 duty 1.0'));
      expect(find.text('Connections'), findsOneWidget);
      expect(inRow('rnode-ble', 'Custom settings'), findsNothing);
    });

    testWidgets('duty below or above the network\'s is listed at Save', (
      tester,
    ) async {
      f
        ..media = [medium868]
        ..ifaces = [quic0, rnodeIface('r', Transport.ble, rnode.id, medium868)];
      await show(tester);
      await open(tester, 'r');
      await expand(tester);
      expect(
        tester.widget<TextField>(field('param-duty')).controller!.text,
        '1.00',
      );
      await tester.enterText(field('param-duty'), '0.50');
      await tester.tap(find.text('Save'));
      await settle(tester);
      expect(
        find.text('• Duty cycle 0.50 % instead of 1.00 %'),
        findsOneWidget,
      );
      expect(find.textContaining('won\'t hear'), findsNothing);
      await tester.tap(find.text('Cancel'));
      await settle(tester);

      await tester.enterText(field('param-duty'), '2');
      await tester.tap(find.text('Save'));
      await settle(tester);
      expect(find.textContaining('above the network\'s'), findsOneWidget);
      expect(find.textContaining('legal limit'), findsOneWidget);
      await tester.tap(find.text('Save anyway'));
      await settle(tester);
      expect(f.calls.last, contains('duty 0.02 on true'));
    });

    testWidgets('a duty typed differently but equal is no change', (
      tester,
    ) async {
      f
        ..media = [medium868]
        ..ifaces = [quic0, rnodeIface('r', Transport.ble, rnode.id, medium868)];
      await show(tester);
      await open(tester, 'r');
      await expand(tester);
      await tester.enterText(field('param-duty'), '1');
      await tester.tap(find.text('Save'));
      await settle(tester);
      expect(find.text('Not the network settings'), findsNothing);
      expect(f.calls.last, contains('duty 0.01 on true'));
    });

    testWidgets('another network settings choice fills the parameters from '
        'it; all matching, Save just saves', (tester) async {
      f
        ..media = [medium915, medium868]
        ..ifaces = [quic0, ble];
      await show(tester);
      await open(tester, 'rnode-ble');
      await expand(tester);
      await tester.enterText(field('param-sf'), '12');
      await tester.tap(field('medium'));
      await settle(tester);
      await tester.tap(find.text('eu868').last);
      await settle(tester);
      expect(tester.widget<TextField>(field('param-sf')).controller!.text, '8');
      expect(
        tester.widget<TextField>(field('param-freq')).controller!.text,
        '868100000',
      );
      await tester.tap(find.text('Save'));
      await settle(tester);
      expect(find.text('Not the network settings'), findsNothing);
      expect(f.calls.last, contains('rnode-ble eu868 txp 14'));
      expect(f.calls.last, contains('sf 8 duty 0.01 on true'));
      expect(find.text('Connections'), findsOneWidget);
    });

    testWidgets('a collision shows; the address is edited here', (
      tester,
    ) async {
      f.ifaces = [quic0, ble];
      f.statusValue = statusWith([
        radioStatus(
          'rnode-ble',
          running: true,
          boot: 3,
          collisions: [
            Collision(node: 'bb00bb00bb00bb00aa', hellos: BigInt.two),
          ],
        ),
      ]);
      await show(tester);
      await open(tester, 'rnode-ble');
      expect(find.byKey(const Key('collision')), findsOneWidget);
      expect(find.textContaining('device bb00bb00bb00 uses'), findsOneWidget);
      await tester.enterText(field('addr'), '4242');
      await tester.tap(find.text('Save'));
      await settle(tester);
      expect(f.calls.last, contains('addr 4242'));
    });

    testWidgets('a value the bridge can\'t carry is refused, not cut', (
      tester,
    ) async {
      f.ifaces = [quic0, ble];
      await show(tester);
      await open(tester, 'rnode-ble');
      await expand(tester);
      f.calls.clear();
      await tester.enterText(field('param-freq'), '9150000000');
      await tester.tap(find.text('Save'));
      await settle(tester);
      expect(f.calls, isEmpty);
      expect(
        find.textContaining('Frequency: a whole number up to'),
        findsOneWidget,
      );
    });

    testWidgets('the off switch in the area', (tester) async {
      f.ifaces = [quic0, ble];
      await show(tester);
      await open(tester, 'rnode-ble');
      await tester.tap(field('on'));
      await settle(tester);
      expect(f.calls.last, endsWith('on false'));
      expect(find.text('Off'), findsOneWidget);
    });

    testWidgets('the area\'s switch asks to switch radios too', (tester) async {
      final ble2 = rnodeIface(
        'ble2',
        Transport.ble,
        'CC:DD',
        medium915,
        on: false,
      );
      f.ifaces = [quic0, ble, ble2];
      await show(tester);
      await open(tester, 'ble2');
      f.calls.clear();
      await tester.tap(field('on'));
      await settle(tester);
      expect(
        find.text('rnode-ble is on, on lora915. Turn it off and turn on ble2?'),
        findsOneWidget,
      );
      await tester.tap(find.text('Switch'));
      await settle(tester);
      expect(f.calls, [
        'radioDetach rnode-ble',
        allOf(startsWith('interfaceSet rnode-ble '), endsWith('on false')),
        allOf(startsWith('interfaceSet ble2 '), endsWith('on true')),
        'radioAttach ble2',
      ]);
    });

    testWidgets('remove refused: the node\'s reason as is, and Off offered', (
      tester,
    ) async {
      const why =
          'messages are owed to ab12, reachable only over interface '
          'rnode-ble: turn it off instead, or wait until they are delivered '
          'or expire';
      f
        ..ifaces = [quic0, ble]
        ..removeRefusal = why;
      await show(tester);
      await open(tester, 'rnode-ble');
      await tester.tap(find.text('Remove interface'));
      await settle(tester);
      await tester.tap(find.widgetWithText(FilledButton, 'Remove'));
      await settle(tester);
      expect(find.text('Not removed'), findsOneWidget);
      expect(find.text(why), findsOneWidget);
      await tester.tap(find.text('Turn off'));
      await settle(tester);
      expect(f.calls.last, endsWith('on false'));
      expect(find.text('rnode-ble'), findsOneWidget, reason: 'still here');
    });

    testWidgets('removed: back to Connections, gone from the list', (
      tester,
    ) async {
      f.ifaces = [quic0, ble];
      await show(tester);
      await open(tester, 'rnode-ble');
      await tester.tap(find.text('Remove interface'));
      await settle(tester);
      await tester.tap(find.widgetWithText(FilledButton, 'Remove'));
      await settle(tester);
      expect(f.calls.contains('interfaceRemove rnode-ble'), isTrue);
      expect(find.text('Connections'), findsOneWidget);
      expect(row('rnode-ble'), findsNothing);
    });
  });
}
