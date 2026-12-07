import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tycus/facade.dart';
import 'package:tycus/media.dart';
import 'package:tycus/notify.dart';
import 'package:tycus/providers.dart';
import 'package:tycus/share_receive.dart';
import 'package:tycus/ui/app.dart';
import 'package:tycus/ui/conversation.dart';
import 'package:tycus/ui/share_target.dart';

import 'fake_facade.dart';
import 'fake_notifications.dart';
import 'fake_radio.dart';

const _me = 'aa11bb22cc33dd44';

class FakeIncomingShareReceiver implements IncomingShareReceiver {
  FakeIncomingShareReceiver({this.pending});

  IncomingSharePayload? pending;
  final _ctrl = StreamController<IncomingSharePayload>.broadcast();

  @override
  Future<IncomingSharePayload?> takePending() async {
    final p = pending;
    pending = null;
    return p;
  }

  @override
  Stream<IncomingSharePayload> get shares => _ctrl.stream;

  void emit(IncomingSharePayload payload) => _ctrl.add(payload);

  @override
  void dispose() {
    _ctrl.close();
  }
}

class _DelayedPhotoFacade extends FakeFacade {
  final reading = Completer<void>();
  final done = Completer<void>();

  @override
  Future<void> sendPhoto(String conv, String sourcePath, String caption) async {
    reading.complete();
    await done.future;
  }
}

List<String> _trackNativeReleases() {
  const channel = MethodChannel('tycus/share');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final ids = <String>[];
  messenger.setMockMethodCallHandler(channel, (call) async {
    expect(call.method, 'releaseShare');
    ids.add(call.arguments as String);
    return null;
  });
  addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
  return ids;
}

class _FakeVideoTranscoder implements VideoTranscoder {
  final calls = <String>[];

  @override
  Future<PreparedVideo> transcode({
    required String inputPath,
    required String outputPath,
    required String posterPath,
    int maxShortSide = videoMaxShortSide,
    int maxBytes = videoMaxBytes,
  }) async {
    calls.add('transcode $inputPath');
    File(outputPath).writeAsBytesSync([0, 0, 0, 20, 102, 116, 121, 112]);
    File(posterPath).writeAsBytesSync([0xFF, 0xD8, 0xFF, 0xD9]);
    return PreparedVideo(
      path: outputPath,
      posterPath: posterPath,
      width: 1280,
      height: 720,
      durationMs: 5000,
      sizeBytes: 1200000,
    );
  }

  @override
  Future<void> cancel() async {}
}

class _FakeConnectivity implements NetConnectivity {
  @override
  Future<NetworkKind> current() async => NetworkKind.wifi;

  @override
  Stream<NetworkKind> onChanged() => const Stream.empty();
}

Widget _harness(
  FakeFacade f,
  Widget child, {
  FakeIncomingShareReceiver? receiver,
  _FakeVideoTranscoder? transcoder,
  String? tempDirPath,
  String? dataDirPath,
}) => ProviderScope(
  retry: (_, _) => null,
  overrides: [
    facadeProvider.overrideWithValue(f),
    notificationsProvider.overrideWithValue(FakeNotifications()),
    radioDevicesProvider.overrideWithValue(FakeRadioDevices()),
    netConnectivityProvider.overrideWithValue(_FakeConnectivity()),
    incomingShareProvider.overrideWithValue(
      receiver ?? FakeIncomingShareReceiver(),
    ),
    videoTranscoderProvider.overrideWithValue(
      transcoder ?? _FakeVideoTranscoder(),
    ),
    if (tempDirPath != null)
      tempDirProvider.overrideWithValue(() async => tempDirPath),
    if (dataDirPath != null)
      dataDirProvider.overrideWith((_) async => dataDirPath),
  ],
  child: MaterialApp(home: child),
);

void main() {
  group('IncomingSharePayload & helpers', () {
    test('fromMap parses text, photos, videos, and ignores empty maps', () {
      expect(IncomingSharePayload.fromMap(null), isNull);
      expect(IncomingSharePayload.fromMap({}), isNull);
      expect(IncomingSharePayload.fromMap({'text': '   '}), isNull);

      final textOnly = IncomingSharePayload.fromMap({
        'text': '  https://example.com  ',
        'shareId': 'text-share',
        'items': <Object>[],
      });
      expect(textOnly, isNotNull);
      expect(textOnly!.text, 'https://example.com');
      expect(textOnly.hasMedia, isFalse);
      expect(textOnly.shareId, 'text-share');

      final media = IncomingSharePayload.fromMap({
        'text': 'look!',
        'items': [
          {'path': '/tmp/a.jpg', 'kind': 'photo'},
          {'path': '/tmp/b.mov', 'mime': 'video/quicktime'},
          {'path': '', 'kind': 'photo'},
        ],
      });
      expect(media, isNotNull);
      expect(media!.text, 'look!');
      expect(media.items.length, 2);
      expect(media.items[0].kind, MediaKind.photo);
      expect(media.items[1].kind, MediaKind.video);
    });

    test('sharedMediaSummary formats photo and video counts', () {
      expect(
        sharedMediaSummary([
          const SharedMediaItem(path: '/a.jpg', kind: MediaKind.photo),
        ]),
        '1 photo',
      );
      expect(
        sharedMediaSummary([
          const SharedMediaItem(path: '/a.jpg', kind: MediaKind.photo),
          const SharedMediaItem(path: '/b.jpg', kind: MediaKind.photo),
          const SharedMediaItem(path: '/c.mp4', kind: MediaKind.video),
        ]),
        '2 photos, 1 video',
      );
    });
  });

  group('ShareTargetScreen', () {
    testWidgets(
      'multi-photo share filters ineligible conversations, sends sequentially with caption on first item, and cleans up',
      (tester) async {
        final tmp = Directory.systemTemp.createTempSync('tycus_share_photos_');
        addTearDown(() => tmp.deleteSync(recursive: true));
        final p1 = File('${tmp.path}/one.jpg')..writeAsBytesSync([1, 2, 3]);
        final p2 = File('${tmp.path}/two.jpg')..writeAsBytesSync([4, 5, 6]);

        final f = FakeFacade()
          ..convs = [
            conv('c_mb', 'Family', members: [_me, 'bob1'], hasMailbox: true),
            conv('c_nomb', 'Local only', members: [_me, 'bob1'], hasMailbox: false),
            conv('c_closed', 'Closed', members: [_me, 'bob1'], closed: true),
            conv('c_leaving', 'Leaving', members: [_me, 'bob1'], leaving: true),
          ]
          ..histories = {'c_mb': []};

        await tester.pumpWidget(
          _harness(
            f,
            ShareTargetScreen(
              payload: IncomingSharePayload(
                items: [
                  SharedMediaItem(path: p1.path, kind: MediaKind.photo),
                  SharedMediaItem(path: p2.path, kind: MediaKind.photo),
                ],
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('2 photos'), findsOneWidget);
        // Closed and leaving conversations are omitted.
        expect(find.text('Closed'), findsNothing);
        expect(find.text('Leaving'), findsNothing);
        // Mailbox-less group shows disabled hint for media shares.
        expect(find.text('Requires a home server'), findsOneWidget);
        // Sole eligible conversation ('Family') is auto-selected.
        expect(find.text('Send to Family'), findsOneWidget);

        await tester.enterText(
          find.byKey(const Key('share caption')),
          'weekend trip',
        );
        await tester.pump();
        await tester.tap(find.byKey(const Key('confirm share send')));
        await tester.pumpAndSettle();

        expect(f.calls, contains('sendPhoto c_mb ${p1.path} weekend trip'));
        expect(f.calls, contains('sendPhoto c_mb ${p2.path} '));
        expect(find.byType(ConversationScreen), findsOneWidget);
        expect(p1.existsSync(), isFalse);
        expect(p2.existsSync(), isFalse);
      },
    );

    testWidgets(
      'mixed photo and video share transcodes video and cleans up all temp files',
      (tester) async {
        final tmp = Directory.systemTemp.createTempSync('tycus_share_mixed_');
        addTearDown(() => tmp.deleteSync(recursive: true));
        final p1 = File('${tmp.path}/pic.jpg')..writeAsBytesSync([1, 2, 3]);
        final v1 = File('${tmp.path}/clip.mov')..writeAsBytesSync([9, 8, 7]);
        final transcoder = _FakeVideoTranscoder();

        final f = FakeFacade()
          ..convs = [
            conv('c1', 'Room 1', members: [_me, 'bob1'], hasMailbox: true),
            conv('c2', 'Room 2', members: [_me, 'bob2'], hasMailbox: true),
          ]
          ..histories = {'c1': [], 'c2': []};

        await tester.pumpWidget(
          _harness(
            f,
            ShareTargetScreen(
              payload: IncomingSharePayload(
                items: [
                  SharedMediaItem(path: p1.path, kind: MediaKind.photo),
                  SharedMediaItem(path: v1.path, kind: MediaKind.video),
                ],
              ),
            ),
            transcoder: transcoder,
            tempDirPath: tmp.path,
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('1 photo, 1 video'), findsOneWidget);
        // With 2 eligible conversations, user picks Room 2 explicitly.
        await tester.tap(find.byKey(const ValueKey('share conv c2')));
        await tester.pump();
        await tester.tap(find.byKey(const Key('confirm share send')));
        await tester.pumpAndSettle();

        expect(transcoder.calls, ['transcode ${v1.path}']);
        expect(f.calls, contains('sendPhoto c2 ${p1.path} '));
        expect(
          f.calls.any((c) => c.startsWith('sendVideo c2 ') && c.contains('1280x720 5000ms')),
          isTrue,
        );
        expect(p1.existsSync(), isFalse);
        expect(v1.existsSync(), isFalse);
        // No leftover transcoded video or poster files in tmp.
        expect(tmp.listSync(), isEmpty);
      },
    );

    testWidgets('disposing during a photo send waits for the file reader', (
      tester,
    ) async {
      final released = _trackNativeReleases();
      final f = _DelayedPhotoFacade()
        ..convs = [conv('room', 'Room', members: [_me], hasMailbox: true)];
      await tester.pumpWidget(
        _harness(
          f,
          const ShareTargetScreen(
            payload: IncomingSharePayload(
              shareId: 'photo-share',
              items: [
                SharedMediaItem(path: '/staged/photo.jpg', kind: MediaKind.photo),
              ],
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('confirm share send')));
      await tester.pump();
      expect(f.reading.isCompleted, isTrue);
      await tester.pumpWidget(const SizedBox.shrink());
      expect(released, isEmpty);
      f.done.complete();
      await tester.pump();
      expect(released, ['photo-share']);
    });

    testWidgets('a failed send keeps its slot for retry until dismissal', (
      tester,
    ) async {
      final released = _trackNativeReleases();
      final f = FakeFacade()
        ..convs = [conv('room', 'Room', members: [_me])]
        ..onSend = (_, _) => throw StateError('unavailable');
      await tester.pumpWidget(
        _harness(
          f,
          const ShareTargetScreen(
            payload: IncomingSharePayload(text: 'send later', shareId: 'text-share'),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('confirm share send')));
      await tester.pumpAndSettle();
      expect(find.byType(ShareTargetScreen), findsOneWidget);
      expect(released, isEmpty);
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump();
      expect(released, ['text-share']);
    });

    testWidgets('text share allows mailbox-less conversations and sends text', (
      tester,
    ) async {
      final released = _trackNativeReleases();
      final f = FakeFacade()
        ..convs = [
          conv('c_local', 'Mesh only', members: [_me, 'bob1'], hasMailbox: false),
        ]
        ..histories = {'c_local': []};

      await tester.pumpWidget(
        _harness(
          f,
          const ShareTargetScreen(
            payload: IncomingSharePayload(
              text: 'https://circuitdojo.com',
              shareId: 'link',
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('https://circuitdojo.com'), findsOneWidget);
      expect(find.text('Send to Mesh only'), findsOneWidget);

      await tester.tap(find.byKey(const Key('confirm share send')));
      await tester.pumpAndSettle();

      expect(f.calls, contains('send c_local https://circuitdojo.com'));
      expect(released, ['link']);
      expect(find.byType(ConversationScreen), findsOneWidget);
    });
  });

  group('Startup incoming share routing', () {
    testWidgets('cold-start pending share opens ShareTargetScreen once joined', (
      tester,
    ) async {
      final tmp = Directory.systemTemp.createTempSync('tycus_startup_share_');
      addTearDown(() => tmp.deleteSync(recursive: true));
      File('${tmp.path}/node.conf').writeAsStringSync('# existing node\n');

      final receiver = FakeIncomingShareReceiver(
        pending: const IncomingSharePayload(text: 'shared link'),
      );
      final f = FakeFacade()
        ..statusValue = statusWith(const [], issuer: 'home1234')
        ..convs = [
          conv('c1', 'General', members: [_me, 'bob1']),
        ];

      await tester.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [
            facadeProvider.overrideWithValue(f),
            notificationsProvider.overrideWithValue(FakeNotifications()),
            radioDevicesProvider.overrideWithValue(FakeRadioDevices()),
            netConnectivityProvider.overrideWithValue(_FakeConnectivity()),
            incomingShareProvider.overrideWithValue(receiver),
            dataDirProvider.overrideWith((_) async => tmp.path),
          ],
          child: const TycusApp(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byType(ShareTargetScreen), findsOneWidget);
      expect(find.text('shared link'), findsOneWidget);
    });

    testWidgets(
      'incoming share before joining a network shows message and deletes temp files',
      (tester) async {
        final tmp = Directory.systemTemp.createTempSync('tycus_unjoined_share_');
        addTearDown(() => tmp.deleteSync(recursive: true));
        File('${tmp.path}/node.conf').writeAsStringSync('# existing node\n');
        final staged = File('${tmp.path}/shared.jpg')..writeAsBytesSync([1, 2]);

        final receiver = FakeIncomingShareReceiver();
        final f = FakeFacade()..statusValue = statusWith(const []);

        await tester.pumpWidget(
          ProviderScope(
            retry: (_, _) => null,
            overrides: [
              facadeProvider.overrideWithValue(f),
              notificationsProvider.overrideWithValue(FakeNotifications()),
              radioDevicesProvider.overrideWithValue(FakeRadioDevices()),
              netConnectivityProvider.overrideWithValue(_FakeConnectivity()),
              incomingShareProvider.overrideWithValue(receiver),
              dataDirProvider.overrideWith((_) async => tmp.path),
            ],
            child: const TycusApp(),
          ),
        );
        await tester.pumpAndSettle();

        receiver.emit(
          IncomingSharePayload(
            items: [SharedMediaItem(path: staged.path, kind: MediaKind.photo)],
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byType(ShareTargetScreen), findsNothing);
        expect(
          find.text('Join a network first before sharing to Tycus.'),
          findsOneWidget,
        );
        expect(staged.existsSync(), isFalse);

        final released = _trackNativeReleases();
        receiver.emit(
          const IncomingSharePayload(text: 'unjoined', shareId: 'ignored'),
        );
        await tester.pumpAndSettle();
        expect(released, ['ignored']);
      },
    );
  });
}
