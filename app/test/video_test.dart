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
import 'package:tycus/ui/photo_widgets.dart' show shareFileProvider;
import 'package:tycus/ui/thumbhash.dart';
import 'package:tycus/ui/video_widgets.dart';

import 'fake_facade.dart';
import 'fake_notifications.dart';
import 'fake_radio.dart';

const _me = 'aa11bb22cc33dd44';

final _sampleThumbHash = Uint8List.fromList([
  0x28, 0x08, 0x06, 0x05, 0x80,
  0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77,
  0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77,
]);

class _FakeMediaPicker implements MediaPicker {
  _FakeMediaPicker({this.nextVideoPath});

  String? nextVideoPath;
  int callCount = 0;

  @override
  Future<PickedMedia?> pick() async {
    callCount++;
    final path = nextVideoPath;
    return path == null
        ? null
        : PickedMedia(path: path, kind: MediaKind.video);
  }
}

class _FakeVideoTranscoder implements VideoTranscoder {
  _FakeVideoTranscoder({this.onTranscode});

  Future<PreparedVideo> Function(
    String inputPath,
    String outputPath,
    String posterPath,
  )? onTranscode;

  int cancelCount = 0;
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
    if (onTranscode != null) {
      return onTranscode!(inputPath, outputPath, posterPath);
    }
    File(outputPath).writeAsBytesSync([0, 0, 0, 16, 102, 116, 121, 112]);
    File(posterPath).writeAsBytesSync(thumbHashToBmp(_sampleThumbHash)!);
    return PreparedVideo(
      path: outputPath,
      posterPath: posterPath,
      width: 1280,
      height: 720,
      durationMs: 14000,
      sizeBytes: 3 * 1024 * 1024,
    );
  }

  @override
  Future<void> cancel() async {
    cancelCount++;
  }
}

class _FakeConnectivity implements NetConnectivity {
  @override
  Future<NetworkKind> current() async => NetworkKind.wifi;

  @override
  Stream<NetworkKind> onChanged() => const Stream.empty();
}

Attachment _videoAttachment({
  required String blobId,
  int plaintextSize = 4 * 1024 * 1024,
  int durationMs = 18000,
  String? localPath,
}) => Attachment(
  mediaKind: MediaKind.video,
  mime: 'video/mp4',
  blobId: blobId,
  plaintextSize: plaintextSize,
  ciphertextSize: plaintextSize + 16 * ((plaintextSize + 65535) ~/ 65536),
  width: 1280,
  height: 720,
  durationMs: durationMs,
  preview: _sampleThumbHash,
  localPath: localPath,
);

Widget _harness(
  FakeFacade f,
  Widget child, {
  _FakeMediaPicker? picker,
  _FakeVideoTranscoder? transcoder,
  String? tempDirPath,
  List<String>? sharedFiles,
  List<String>? openedPlayerPaths,
}) => ProviderScope(
  retry: (_, _) => null,
  overrides: [
    facadeProvider.overrideWithValue(f),
    notificationsProvider.overrideWithValue(FakeNotifications()),
    radioDevicesProvider.overrideWithValue(FakeRadioDevices()),
    mediaPickerProvider.overrideWithValue(picker ?? _FakeMediaPicker()),
    videoTranscoderProvider.overrideWithValue(
      transcoder ?? _FakeVideoTranscoder(),
    ),
    netConnectivityProvider.overrideWithValue(_FakeConnectivity()),
    if (tempDirPath != null)
      tempDirProvider.overrideWithValue(() async => tempDirPath),
    if (sharedFiles != null)
      shareFileProvider.overrideWithValue((path, _) async {
        sharedFiles.add(path);
      }),
    videoPlayerViewProvider.overrideWithValue((_, path) {
      openedPlayerPaths?.add(path);
      return Center(child: Text('Playing $path'));
    }),
  ],
  child: MaterialApp(home: child),
);

void main() {
  group('video clip messaging UI', () {
    testWidgets(
      'picking a video transcodes, confirms caption, calls sendVideo, and cleans up temp files',
      (tester) async {
        final tmp = Directory.systemTemp.createTempSync('tycus_vid_test_');
        addTearDown(() => tmp.deleteSync(recursive: true));

        String? capturedOutPath;
        String? capturedPosterPath;
        final transcoder = _FakeVideoTranscoder(
          onTranscode: (input, output, poster) async {
            capturedOutPath = output;
            capturedPosterPath = poster;
            File(output).writeAsBytesSync([0, 0, 0, 20, 102, 116, 121, 112]);
            File(poster).writeAsBytesSync(thumbHashToBmp(_sampleThumbHash)!);
            return PreparedVideo(
              path: output,
              posterPath: poster,
              width: 1280,
              height: 720,
              durationMs: 14000,
              sizeBytes: 3 * 1024 * 1024,
            );
          },
        );
        final picker = _FakeMediaPicker(nextVideoPath: '/tmp/camera_clip.mov');
        final f = FakeFacade()
          ..convs = [
            conv('c1', 'videos', members: [_me, 'bob1'], hasMailbox: true),
          ]
          ..histories = {'c1': []};

        await tester.pumpWidget(
          _harness(
            f,
            const ConversationScreen(id: 'c1'),
            picker: picker,
            transcoder: transcoder,
            tempDirPath: tmp.path,
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('attach media')));
        await tester.pumpAndSettle();

        expect(find.text('Send video'), findsOneWidget);
        expect(find.text('0:14 · 1280×720 · 3.0 MB'), findsOneWidget);

        await tester.enterText(
          find.byKey(const Key('video caption')),
          'trail clip',
        );
        await tester.pump();
        await tester.tap(find.byKey(const Key('confirm send video')));
        await tester.pumpAndSettle();

        expect(picker.callCount, 1);
        expect(transcoder.calls, ['transcode /tmp/camera_clip.mov']);
        expect(
          f.calls,
          contains(
            'sendVideo c1 $capturedOutPath 1280x720 14000ms trail clip',
          ),
        );
        // Temporary transcoded video & poster must be deleted after sending.
        expect(File(capturedOutPath!).existsSync(), isFalse);
        expect(File(capturedPosterPath!).existsSync(), isFalse);
      },
    );

    testWidgets('cancelling during video preparation aborts cleanly', (
      tester,
    ) async {
      final tmp = Directory.systemTemp.createTempSync('tycus_vid_cancel_');
      addTearDown(() => tmp.deleteSync(recursive: true));

      final completer = Completer<PreparedVideo>();
      late _FakeVideoTranscoder transcoder;
      transcoder = _FakeVideoTranscoder(
        onTranscode: (_, _, _) => completer.future,
      );
      final picker = _FakeMediaPicker(nextVideoPath: '/tmp/long.mov');
      final f = FakeFacade()
        ..convs = [
          conv('c1', 'videos', members: [_me, 'bob1'], hasMailbox: true),
        ]
        ..histories = {'c1': []};

      await tester.pumpWidget(
        _harness(
          f,
          const ConversationScreen(id: 'c1'),
          picker: picker,
          transcoder: transcoder,
          tempDirPath: tmp.path,
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('attach media')));
      await tester.pump();
      await tester.pump();

      expect(find.text('Preparing video…'), findsOneWidget);
      await tester.tap(find.byKey(const Key('cancel video transcode')));
      completer.completeError(const VideoTranscodeCancelled());
      await tester.pumpAndSettle();

      expect(transcoder.cancelCount, 1);
      expect(find.text('Send video'), findsNothing);
      expect(f.calls.where((c) => c.startsWith('sendVideo')), isEmpty);
    });

    testWidgets(
      'video bubble never auto-downloads on Wi-Fi, downloads on tap, and opens player with Share',
      (tester) async {
        final blobId = '44' * 32;
        final cachedPath = '/tmp/cached-$blobId.mp4';
        final shared = <String>[];
        final played = <String>[];

        final f = FakeFacade()
          ..autoDownloadPolicyValue = AutoDownloadPolicy.anyIp
          ..onDownloadAttachment = ((_) async => cachedPath)
          ..convs = [
            conv('c1', 'room', members: [_me, 'bob1']),
          ]
          ..histories = {
            'c1': [
              Message(
                from: 'bob1',
                mine: false,
                id: 'm1',
                text: 'check this out',
                attachment: _videoAttachment(blobId: blobId),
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
            openedPlayerPaths: played,
          ),
        );
        await tester.pumpAndSettle();

        // Videos must NEVER auto-download even under anyIp + Wi-Fi.
        expect(
          f.calls,
          isNot(contains(startsWith('downloadAttachment'))),
        );
        expect(find.byKey(ValueKey('video download $blobId')), findsOneWidget);
        expect(find.text('4.0 MB'), findsOneWidget);
        expect(find.text('0:18'), findsOneWidget);
        expect(find.text('check this out'), findsOneWidget);

        // Tap placeholder -> downloads and shows play button.
        await tester.tap(find.byKey(ValueKey('video download $blobId')));
        await tester.pumpAndSettle();
        expect(f.calls, contains('downloadAttachment c1 bob1 m1'));
        expect(find.byKey(ValueKey('video ready $blobId')), findsOneWidget);

        // Tap ready video -> opens full-screen player with caption & Share.
        await tester.tap(find.byKey(ValueKey('video ready $blobId')));
        await tester.pumpAndSettle();
        expect(find.byType(VideoPlayerScreen), findsOneWidget);
        expect(played, [cachedPath]);
        expect(find.text('check this out'), findsOneWidget);

        await tester.tap(find.byTooltip('Share video'));
        await tester.pumpAndSettle();
        expect(shared, [cachedPath]);
      },
    );

    testWidgets(
      'failed video download shows Tap to retry and retries on tap',
      (tester) async {
        final blobId = '55' * 32;
        var attempt = 0;
        final f = FakeFacade()
          ..onDownloadAttachment = ((_) async {
            attempt++;
            if (attempt == 1) throw Exception('mailbox unreachable');
            return '/tmp/ok-$blobId.mp4';
          })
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
                attachment: _videoAttachment(blobId: blobId),
                atS: 1700000000,
                originTag: 'c1',
                reactions: const [],
              ),
            ],
          };

        await tester.pumpWidget(
          _harness(f, const ConversationScreen(id: 'c1')),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(ValueKey('video download $blobId')));
        await tester.pumpAndSettle();
        expect(find.text('Tap to retry'), findsOneWidget);

        await tester.tap(find.byKey(ValueKey('video download $blobId')));
        await tester.pumpAndSettle();
        expect(find.byKey(ValueKey('video ready $blobId')), findsOneWidget);
      },
    );
  });
}
