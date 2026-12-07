import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tycus/facade.dart';
import 'package:tycus/licenses.dart';
import 'package:tycus/notify.dart';
import 'package:tycus/providers.dart';
import 'package:tycus/ui/settings.dart';

import 'fake_facade.dart';
import 'fake_notifications.dart';
import 'fake_radio.dart';

void main() {
  late FakeFacade f;
  late FakeRadioDevices devs;
  late FakeNotifications? n;

  setUp(() {
    f = FakeFacade()..media = [medium915];
    devs = FakeRadioDevices();
    n = FakeNotifications();
  });

  /// Settings over [f], [devs] and [n], the interfaces read as after a
  /// start; on a screen tall enough for all of it.
  Future<void> show(WidgetTester tester) async {
    tester.view.physicalSize = const Size(1080, 5000);
    tester.view.devicePixelRatio = 2;
    addTearDown(tester.view.reset);
    final container = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        facadeProvider.overrideWithValue(f),
        radioDevicesProvider.overrideWithValue(devs),
        notificationsProvider.overrideWithValue(n),
      ],
    );
    addTearDown(container.dispose);
    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: container,
        child: const MaterialApp(home: SettingsScreen()),
      ),
    );
    unawaited(container.read(radioControlProvider).refresh());
    await tester.pumpAndSettle();
  }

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

  Finder inRow(String key, String text) =>
      find.descendant(of: find.byKey(Key(key)), matching: find.text(text));

  testWidgets('this device: its name, and its short id copied in full', (
    tester,
  ) async {
    final copied = recordCopies(tester);
    await show(tester);
    expect(inRow('device name', 'Device name'), findsOneWidget);
    expect(inRow('device name', 'phone'), findsOneWidget);
    expect(inRow('this device', 'Device ID'), findsOneWidget);
    expect(inRow('this device', shortId(f.meValue.id)), findsOneWidget);
    await tester.tap(find.byTooltip('Copy Device ID'));
    await tester.pump();
    expect(copied, [f.meValue.id]);
    expect(find.text('Device ID copied'), findsOneWidget);
  });

  testWidgets('device name: tap to rename, validates length, updates live', (
    tester,
  ) async {
    await show(tester);
    await tester.tap(find.byKey(const Key('device name')));
    await tester.pumpAndSettle();

    // Over 32 bytes disables Save.
    await tester.enterText(find.byKey(const Key('rename field')), 'x' * 33);
    await tester.pump();
    expect(find.text('At most 32 bytes'), findsOneWidget);
    expect(
      tester.widget<FilledButton>(find.byKey(const Key('save name'))).onPressed,
      isNull,
    );

    // Valid name with spaces saves and updates the row reactively.
    await tester.enterText(
      find.byKey(const Key('rename field')),
      "Ana's Pixel",
    );
    await tester.pump();
    await tester.tap(find.byKey(const Key('save name')));
    await tester.pumpAndSettle();
    expect(f.calls, ["setName Ana's Pixel"]);
    expect(inRow('device name', "Ana's Pixel"), findsOneWidget);
  });

  testWidgets('about: the version, and the licences', (tester) async {
    await show(tester);
    expect(inRow('version', 'Version'), findsOneWidget);
    expect(inRow('version', appVersion), findsOneWidget);
    expect(appVersion, endsWith(' · dev'), reason: 'no GIT_SHA in tests');

    // Pre-warm rootBundle's string cache on the real event loop: assets
    // >= 50 KiB decode on a worker isolate, which FakeAsync's pumpAndSettle
    // cannot advance while LicensePage's loading spinner is animating.
    registerTycusLicenses();
    final entries = await tester.runAsync(
      () => LicenseRegistry.licenses.toList(),
    );
    final packages = entries!.expand((e) => e.packages).toSet();
    expect(packages, contains('Tycus'));
    expect(packages, contains('SQLCipher (via libsqlite3-sys)'));
    expect(packages, contains('minicbor (BlueOak-1.0.0)'));
    expect(packages, contains('ICU4X (Unicode-3.0)'));
    expect(packages, contains('x25519-dalek'));
    expect(
      packages,
      contains('MPL-2.0 source-code notices (hpke-rs, serialport)'),
    );

    await tester.tap(find.byKey(const Key('licences')));
    await tester.pumpAndSettle();
    expect(find.byType(LicensePage), findsOneWidget);
    expect(find.text(tycusLegalese), findsOneWidget);
  });

  testWidgets('about: known limitations dialog', (tester) async {
    await show(tester);
    expect(inRow('known limitations', 'Known limitations'), findsOneWidget);
    await tester.tap(find.byKey(const Key('known limitations')));
    await tester.pumpAndSettle();
    expect(find.textContaining('Background delivery on iOS'), findsOneWidget);
    expect(find.textContaining('Export a .tycus backup'), findsOneWidget);
    await tester.tap(find.text('Close'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Background delivery on iOS'), findsNothing);
  });

  test('parseNoticeSections extracts headed notice blocks', () {
    final entries = parseNoticeSections(
      'Preamble ignored\n\n'
      '=== Alpha ===\n\nFirst notice.\n\n'
      '=== Beta ===\n\nSecond\nnotice.\n',
    );
    expect(entries, hasLength(2));
    expect(entries[0].packages.toList(), ['Alpha']);
    expect(entries[0].paragraphs.map((p) => p.text).toList(), ['First notice.']);
    expect(entries[1].packages.toList(), ['Beta']);
  });

  testWidgets('notifications on: just "On"', (tester) async {
    await show(tester);
    expect(inRow('notifications', 'On'), findsOneWidget);
    expect(find.byKey(const Key('allow notifications')), findsNothing);
  });

  testWidgets('notifications off: Allow asks; allowed, they read "On"', (
    tester,
  ) async {
    n!.allowedValue = false;
    await show(tester);
    expect(inRow('notifications', 'Off'), findsOneWidget);
    await tester.tap(find.byKey(const Key('allow notifications')));
    await tester.pumpAndSettle();
    expect(n!.calls, ['request']);
    expect(inRow('notifications', 'On'), findsOneWidget);
  });

  testWidgets('notifications off, the prompt refused: no settings', (
    tester,
  ) async {
    n!
      ..allowedValue = false
      ..grant = false;
    await show(tester);
    await tester.tap(find.byKey(const Key('allow notifications')));
    await tester.pumpAndSettle();
    expect(n!.calls, ['request'], reason: 'the user just said no');
    expect(inRow('notifications', 'Off'), findsOneWidget);
  });

  testWidgets('notifications refused for good: Allow opens the settings; '
      'the status is read again on resume', (tester) async {
    n!
      ..allowedValue = false
      ..prompts = false
      ..canAskAfter = false;
    await show(tester);
    await tester.tap(find.byKey(const Key('allow notifications')));
    await tester.pumpAndSettle();
    expect(n!.calls, ['request', 'openSettings']);
    expect(inRow('notifications', 'Off'), findsOneWidget);

    // Turned on in the system's settings, then back to the app.
    n!.allowedValue = true;
    for (final s in [
      AppLifecycleState.inactive,
      AppLifecycleState.hidden,
      AppLifecycleState.paused,
      AppLifecycleState.hidden,
      AppLifecycleState.inactive,
      AppLifecycleState.resumed,
    ]) {
      tester.binding.handleAppLifecycleStateChanged(s);
    }
    await tester.pumpAndSettle();
    expect(inRow('notifications', 'On'), findsOneWidget);
  });

  test('allowNotifications: settings only when no prompt showed', () async {
    // Refused once before: the prompt shows again and is refused again.
    final again = FakeNotifications()
      ..allowedValue = false
      ..grant = false
      ..canAskBefore = true
      ..canAskAfter = false;
    await allowNotifications(again);
    expect(again.calls, ['request']);
  });

  testWidgets('no notifications on this platform: no row', (tester) async {
    n = null;
    await show(tester);
    expect(find.text('Notifications'), findsNothing);
    expect(find.byKey(const Key('notifications')), findsNothing);
  });

  testWidgets('diagnostics collapsed at the bottom: interface details, the '
      'log read only when opened, what couldn\'t be read', (tester) async {
    f
      ..ifaces = [
        quic0,
        rnodeIface('rnode-ble', Transport.ble, rnode.id, medium915, on: false),
      ]
      ..statusValue = Status(
        issuer: 'ff00ff00ff00ff00',
        canInvite: false,
        linksUp: const ['ff00ff00ff00ff00'],
        held: const [],
        dropped: const ['bad epoch', 'bad sig'],
        interfaces: [radioStatus('rnode-ble', running: true, boot: 4)],
      );
    await show(tester);
    expect(find.text('Diagnostics'), findsOneWidget);
    expect(find.text('Log'), findsNothing, reason: 'collapsed');
    expect(find.textContaining('couldn\'t be read'), findsNothing);
    expect(find.textContaining('boot'), findsNothing);
    expect(
      tester.getTopLeft(find.text('Diagnostics')).dy,
      greaterThan(tester.getTopLeft(find.byKey(const Key('licences'))).dy),
      reason: 'at the bottom',
    );

    await tester.tap(find.text('Diagnostics'));
    await tester.pumpAndSettle();
    expect(find.textContaining('quic0: cost 10'), findsOneWidget);
    expect(find.textContaining('rnode-ble: boot 4'), findsOneWidget);

    expect(find.text('2 messages couldn\'t be read'), findsOneWidget);
    expect(find.textContaining('bad epoch'), findsNothing);
    await tester.tap(find.text('2 messages couldn\'t be read'));
    await tester.pumpAndSettle();
    expect(find.textContaining('bad epoch'), findsOneWidget);

    expect(find.textContaining('No log file'), findsNothing);
    await tester.tap(find.text('Log'));
    await tester.pumpAndSettle();
    expect(find.textContaining('No log file'), findsOneWidget);
  });
}
