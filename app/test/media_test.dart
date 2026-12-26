import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tycus/facade.dart';
import 'package:tycus/media.dart';
import 'package:tycus/notify.dart';
import 'package:tycus/providers.dart';
import 'package:tycus/ui/conversation.dart';
import 'package:tycus/ui/photo_widgets.dart';
import 'package:tycus/ui/settings.dart';
import 'package:tycus/ui/thumbhash.dart';

import 'fake_facade.dart';
import 'fake_notifications.dart';
import 'fake_radio.dart';

const _me = 'aa11bb22cc33dd44';

/// Valid 25-byte ThumbHash (solid warm color, 4:3 landscape, no alpha).
final _sampleThumbHash = Uint8List.fromList([
  0x28, 0x08, 0x06, 0x05, 0x80, // header24 + header16 (landscape, ly=5)
  0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77,
  0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77,
]);

class FakeMediaPicker implements MediaPicker {
  FakeMediaPicker({this.next});

  PickedMedia? next;
  int callCount = 0;

  @override
  Future<PickedMedia?> pick() async {
    callCount++;
    return next;
  }
}

class FakeConnectivity implements NetConnectivity {
  FakeConnectivity(this.kind);

  NetworkKind kind;
  final _ctrl = StreamController<NetworkKind>.broadcast();

  @override
  Future<NetworkKind> current() async => kind;

  @override
  Stream<NetworkKind> onChanged() => _ctrl.stream;

  void emit(NetworkKind next) {
    kind = next;
    _ctrl.add(next);
  }
}

const _defaultBlobId =
    '1111111111111111111111111111111111111111111111111111111111111111';

Attachment _photoAttachment({
  String blobId = _defaultBlobId,
  int plaintextSize = 320 * 1024,
  String? localPath,
  MediaKind kind = MediaKind.photo,
}) => Attachment(
  mediaKind: kind,
  mime: kind == MediaKind.video ? 'video/mp4' : 'image/jpeg',
  blobId: blobId,
  plaintextSize: plaintextSize,
  ciphertextSize: plaintextSize + 16 * ((plaintextSize + 65535) ~/ 65536),
  width: 1600,
  height: 1200,
  durationMs: 0,
  preview: _sampleThumbHash,
  localPath: localPath,
);

Widget _harness(
  FakeFacade f,
  Widget child, {
  FakeMediaPicker? picker,
  FakeConnectivity? connectivity,
  List<String>? sharedFiles,
}) => ProviderScope(
  retry: (_, _) => null,
  overrides: [
    facadeProvider.overrideWithValue(f),
    notificationsProvider.overrideWithValue(FakeNotifications()),
    radioDevicesProvider.overrideWithValue(FakeRadioDevices()),
    mediaPickerProvider.overrideWithValue(picker ?? FakeMediaPicker()),
    netConnectivityProvider.overrideWithValue(
      connectivity ?? FakeConnectivity(NetworkKind.wifi),
    ),
    if (sharedFiles != null)
      shareFileProvider.overrideWithValue((path, _) async {
        sharedFiles.add(path);
      }),
  ],
  child: MaterialApp(home: child),
);

void main() {
  group('thumbhash and media helpers', () {
    test('decodeThumbHash produces valid RGBA and BMP bytes', () {
      final img = decodeThumbHash(_sampleThumbHash);
      expect(img, isNotNull);
      expect(img!.width, greaterThan(0));
      expect(img.height, greaterThan(0));
      expect(img.rgba.length, img.width * img.height * 4);

      final bmp = thumbHashToBmp(_sampleThumbHash);
      expect(bmp, isNotNull);
      expect(bmp![0], 0x42); // 'B'
      expect(bmp[1], 0x4D); // 'M'
      expect(bmp.length, 54 + img.width * img.height * 4);

      // Empty or truncated hashes return null cleanly.
      expect(decodeThumbHash(Uint8List(0)), isNull);
      expect(decodeThumbHash(Uint8List.fromList([1, 2, 3])), isNull);
      expect(thumbHashToBmp(Uint8List.fromList([1, 2, 3, 4, 5])), isNull);
    });

    test('shouldAutoDownload enforces policy, media kind, and 2 MiB cap', () {
      final smallPhoto = _photoAttachment(plaintextSize: 500 * 1024);
      final bigPhoto = _photoAttachment(plaintextSize: 3 * 1024 * 1024);
      final cachedPhoto = _photoAttachment(localPath: '/tmp/a.jpg');
      final video = _photoAttachment(
        plaintextSize: 200 * 1024,
        kind: MediaKind.video,
      );

      expect(
        shouldAutoDownload(
          smallPhoto,
          AutoDownloadPolicy.anyIp,
          NetworkKind.other,
        ),
        isTrue,
      );
      expect(
        shouldAutoDownload(
          smallPhoto,
          AutoDownloadPolicy.anyIp,
          NetworkKind.none,
        ),
        isFalse,
      );
      expect(
        shouldAutoDownload(
          smallPhoto,
          AutoDownloadPolicy.wifiOnly,
          NetworkKind.wifi,
        ),
        isTrue,
      );
      expect(
        shouldAutoDownload(
          smallPhoto,
          AutoDownloadPolicy.wifiOnly,
          NetworkKind.other,
        ),
        isFalse,
      );
      expect(
        shouldAutoDownload(
          smallPhoto,
          AutoDownloadPolicy.manual,
          NetworkKind.wifi,
        ),
        isFalse,
      );
      expect(
        shouldAutoDownload(
          bigPhoto,
          AutoDownloadPolicy.anyIp,
          NetworkKind.wifi,
        ),
        isFalse,
      );
      expect(
        shouldAutoDownload(
          video,
          AutoDownloadPolicy.anyIp,
          NetworkKind.wifi,
        ),
        isFalse,
      );
      expect(
        shouldAutoDownload(
          cachedPhoto,
          AutoDownloadPolicy.anyIp,
          NetworkKind.wifi,
        ),
        isFalse,
      );
    });

    test('formatBytes formats B, KB, MB, GB cleanly', () {
      expect(formatBytes(512), '512 B');
      expect(formatBytes(1536), '1.5 KB');
      expect(formatBytes(320 * 1024), '320 KB');
      expect(formatBytes(1572864), '1.5 MB');
      expect(formatBytes(512 * 1024 * 1024), '512 MB');
    });

    test('classifyPickedMedia inspects MIME type then file extension', () {
      expect(
        classifyPickedMedia('/tmp/clip', mimeType: 'video/mp4'),
        MediaKind.video,
      );
      expect(
        classifyPickedMedia('/tmp/clip.mp4', mimeType: 'image/jpeg'),
        MediaKind.photo,
      );
      expect(classifyPickedMedia('/tmp/VID_001.MOV'), MediaKind.video);
      expect(classifyPickedMedia('/tmp/movie.mkv'), MediaKind.video);
      expect(classifyPickedMedia('/tmp/IMG_001.HEIC'), MediaKind.photo);
      expect(classifyPickedMedia('/tmp/photo.jpg'), MediaKind.photo);
    });
  });

  group('photo messaging UI', () {
    testWidgets('sending a photo picks, confirms caption, and calls sendPhoto', (
      tester,
    ) async {
      final f = FakeFacade()
        ..convs = [
          conv('c1', 'photos', members: [_me, 'bob1'], hasMailbox: true),
        ]
        ..histories = {'c1': []};
      final picker = FakeMediaPicker(
        next: const PickedMedia(path: '/tmp/picked.jpg', kind: MediaKind.photo),
      );

      await tester.pumpWidget(
        _harness(f, const ConversationScreen(id: 'c1'), picker: picker),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('attach media')));
      await tester.pumpAndSettle();
      // Preview/caption dialog opens directly with Send button.
      expect(find.text('Send photo'), findsOneWidget);
      await tester.enterText(
        find.byKey(const Key('photo caption')),
        'mountain view',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('confirm send photo')));
      await tester.pumpAndSettle();

      expect(picker.callCount, 1);
      expect(
        f.calls,
        contains('sendPhoto c1 /tmp/picked.jpg mountain view'),
      );
    });

    testWidgets('mailbox-less conversation refuses media attach with message', (
      tester,
    ) async {
      final f = FakeFacade()
        ..convs = [
          conv('c1', 'local', members: [_me, 'bob1'], hasMailbox: false),
        ]
        ..histories = {'c1': []};
      final picker = FakeMediaPicker(
        next: const PickedMedia(path: '/tmp/picked.jpg', kind: MediaKind.photo),
      );

      await tester.pumpWidget(
        _harness(f, const ConversationScreen(id: 'c1'), picker: picker),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('attach media')));
      await tester.pumpAndSettle();

      expect(picker.callCount, 0);
      expect(
        find.text(
          'Photos and videos require a conversation with a home server.',
        ),
        findsOneWidget,
      );
    });

    testWidgets(
      'manual policy shows tap-to-download placeholder, then opens full-screen viewer',
      (tester) async {
        final tmp = Directory.systemTemp.createTempSync('tycus_photo_test_');
        addTearDown(() => tmp.deleteSync(recursive: true));
        final cached = File('${tmp.path}/cached.bmp')
          ..writeAsBytesSync(thumbHashToBmp(_sampleThumbHash)!);
        final blobId = '22' * 32;
        final shared = <String>[];

        final f = FakeFacade()
          ..autoDownloadPolicyValue = AutoDownloadPolicy.manual
          ..onDownloadAttachment = ((_) async => cached.path)
          ..convs = [
            conv('c1', 'room', members: [_me, 'bob1']),
          ]
          ..histories = {
            'c1': [
              Message(
                from: 'bob1',
                mine: false,
                id: 'm1',
                text: 'sunset caption',
                attachment: _photoAttachment(blobId: blobId),
                atS: 1700000000,
                originTag: 'c1',
                reactions: const [],
              ),
            ],
          };

        await tester.pumpWidget(
          _harness(
            f,
            const ConversationScreen(id: 'c1'),
            sharedFiles: shared,
          ),
        );
        await tester.pumpAndSettle();

        // Manual policy: NOT auto-downloaded; shows size label on placeholder.
        expect(
          f.calls,
          isNot(contains(startsWith('downloadAttachment'))),
        );
        expect(find.byKey(ValueKey('photo download $blobId')), findsOneWidget);
        expect(find.text('320 KB'), findsOneWidget);
        expect(find.text('sunset caption'), findsOneWidget);

        // Tap placeholder -> downloads and transitions to ready photo.
        await tester.tap(find.byKey(ValueKey('photo download $blobId')));
        await tester.pumpAndSettle();
        expect(f.calls, contains('downloadAttachment c1 bob1 m1'));
        expect(find.byKey(ValueKey('photo ready $blobId')), findsOneWidget);

        // Tap ready photo -> opens full-screen viewer with Share action.
        await tester.tap(find.byKey(ValueKey('photo ready $blobId')));
        await tester.pumpAndSettle();
        expect(find.byType(PhotoViewerScreen), findsOneWidget);
        expect(find.text('sunset caption'), findsOneWidget);

        await tester.tap(find.byTooltip('Share photo'));
        await tester.pumpAndSettle();
        expect(shared, [cached.path]);
      },
    );

    testWidgets('photo status and downloads belong to the sending message', (
      tester,
    ) async {
      final tmp = Directory.systemTemp.createTempSync('tycus_photo_test_');
      addTearDown(() => tmp.deleteSync(recursive: true));
      final photo = File('${tmp.path}/photo.bmp')
        ..writeAsBytesSync(thumbHashToBmp(_sampleThumbHash)!);
      final attachment = _photoAttachment(blobId: '44' * 32);
      final f = FakeFacade()
        ..autoDownloadPolicyValue = AutoDownloadPolicy.manual
        ..onDownloadAttachment = ((_) async => photo.path)
        ..convs = [conv('c1', 'room', members: [_me, 'bob1', 'carol'])]
        ..histories = {
          'c1': [
            for (final sender in ['bob1', 'carol'])
              Message(
                from: sender,
                mine: false,
                id: 'm1',
                text: '',
                attachment: attachment,
                atS: 1700000000,
                originTag: 'c1',
                reactions: const [],
              ),
          ],
        };
      await tester.pumpWidget(_harness(f, const ConversationScreen(id: 'c1')));
      await tester.pumpAndSettle();

      Finder button(String sender, String state) => find.descendant(
        of: find.byKey(ValueKey('bubble c1/$sender/m1')),
        matching: find.byKey(ValueKey('photo $state ${attachment.blobId}')),
      );
      await tester.tap(button('bob1', 'download'));
      await tester.pumpAndSettle();
      expect(f.calls, contains('downloadAttachment c1 bob1 m1'));
      expect(button('bob1', 'ready'), findsOneWidget);
      expect(button('carol', 'download'), findsOneWidget);
    });

    testWidgets(
      'wifiOnly policy skips auto-download on cellular and runs on Wi-Fi',
      (tester) async {
        final blobId = '33' * 32;
        final f = FakeFacade()
          ..autoDownloadPolicyValue = AutoDownloadPolicy.wifiOnly
          ..convs = [
            conv('c1', 'room', members: [_me, 'bob1']),
          ]
          ..histories = {
            'c1': [
              Message(
                from: 'bob1',
                mine: false,
                id: 'm1',
                text: '',
                attachment: _photoAttachment(blobId: blobId),
                atS: 1700000000,
                originTag: 'c1',
                reactions: const [],
              ),
            ],
          };
        final conn = FakeConnectivity(NetworkKind.other);

        await tester.pumpWidget(
          _harness(f, const ConversationScreen(id: 'c1'), connectivity: conn),
        );
        await tester.pumpAndSettle();
        expect(f.calls, isNot(contains(startsWith('downloadAttachment'))));

        // Switch to Wi-Fi -> auto-download fires automatically.
        conn.emit(NetworkKind.wifi);
        await tester.pumpAndSettle();
        expect(f.calls, contains('downloadAttachment c1 bob1 m1'));
      },
    );
  });

  group('Settings media controls', () {
    testWidgets('changes auto-download policy and clears media cache', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1080, 5000);
      tester.view.devicePixelRatio = 2;
      addTearDown(tester.view.reset);

      final f = FakeFacade()
        ..autoDownloadPolicyValue = AutoDownloadPolicy.anyIp
        ..mediaCacheStatsValue = MediaCacheStats(
          bytes: BigInt.from(1572864),
          files: 3,
          maxBytes: BigInt.from(512 * 1024 * 1024),
        );

      await tester.pumpWidget(_harness(f, const SettingsScreen()));
      await tester.pumpAndSettle();

      expect(find.text('Any IP connection'), findsOneWidget);
      expect(find.text('1.5 MB · 3 files (limit 512 MB)'), findsOneWidget);

      // Change policy to Wi-Fi only.
      await tester.tap(find.byKey(const Key('auto download')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('policy wifiOnly')));
      await tester.pumpAndSettle();
      expect(f.calls, contains('setMediaAutoDownload wifiOnly'));
      expect(find.text('Wi-Fi only'), findsOneWidget);

      // Clear media cache after confirmation.
      await tester.tap(find.byKey(const Key('clear media cache')));
      await tester.pumpAndSettle();
      expect(find.text('Clear media cache?'), findsOneWidget);
      await tester.tap(find.widgetWithText(FilledButton, 'Clear'));
      await tester.pumpAndSettle();
      expect(f.calls, contains('mediaCacheClear'));
      expect(find.text('Empty (limit 512 MB)'), findsOneWidget);
    });
  });

  group('AutoDownloadQueue', () {
    test('caps concurrency at maxConcurrent, drains in FIFO order, and '
        'releases slots on skipped tasks and errors', () async {
      final queue = AutoDownloadQueue(maxConcurrent: 4);
      final gates = List<Completer<void>>.generate(10, (_) => Completer());
      final started = <int>[];
      var inFlight = 0;
      var peak = 0;

      final futures = <Future<void>>[];
      for (var i = 0; i < 10; i++) {
        final index = i;
        futures.add(
          queue
              .run(
                () async {
                  started.add(index);
                  inFlight++;
                  if (inFlight > peak) peak = inFlight;
                  try {
                    await gates[index].future;
                    if (index == 1) {
                      throw StateError('transient download failure');
                    }
                  } finally {
                    inFlight--;
                  }
                },
                // Task #5 was cancelled/unmounted before its turn arrived.
                shouldRun: () => index != 5,
              )
              .catchError((_) {}),
        );
      }

      // Immediately: first 4 are active, remaining 6 are queued.
      expect(started, [0, 1, 2, 3]);
      expect(queue.activeCount, 4);
      expect(queue.queuedCount, 6);

      // Complete task 0 -> starts task 4.
      gates[0].complete();
      await Future<void>.delayed(Duration.zero);
      expect(started, [0, 1, 2, 3, 4]);

      // Fail task 1 -> skips task 5 (shouldRun=false) and immediately starts 6.
      gates[1].complete();
      await Future<void>.delayed(Duration.zero);
      expect(started, [0, 1, 2, 3, 4, 6]);

      // Complete remaining gates -> drains 7, 8, 9 in FIFO order.
      for (var i = 2; i < 10; i++) {
        if (!gates[i].isCompleted) gates[i].complete();
      }
      await Future.wait(futures);

      expect(started, [0, 1, 2, 3, 4, 6, 7, 8, 9]);
      expect(peak, 4);
      expect(queue.activeCount, 0);
      expect(queue.queuedCount, 0);
    });
  });
}
