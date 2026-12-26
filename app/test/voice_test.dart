import 'dart:async';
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
import 'package:tycus/ui/voice_widgets.dart';

import 'fake_facade.dart';
import 'fake_notifications.dart';
import 'fake_radio.dart';

const _me = 'aa11bb22cc33dd44';

final _sampleWaveform = Uint8List.fromList(
  List<int>.generate(32, (i) => ((i * 19 + 40) % 240) + 10),
);

class FakeVoiceRecorder implements VoiceRecorder {
  FakeVoiceRecorder({this.permission = true});

  bool permission;
  final calls = <String>[];
  String? activePath;
  final _ampCtrl = StreamController<double>.broadcast();

  void emitAmplitude(double normalized) => _ampCtrl.add(normalized);

  @override
  Future<bool> hasPermission() async {
    calls.add('hasPermission');
    return permission;
  }

  @override
  Future<void> start(String outputPath) async {
    activePath = outputPath;
    calls.add('start $outputPath');
  }

  @override
  Future<String?> stop() async {
    final p = activePath;
    activePath = null;
    calls.add('stop');
    return p;
  }

  @override
  Future<void> cancel() async {
    activePath = null;
    calls.add('cancel');
  }

  @override
  Stream<double> amplitudeStream() => _ampCtrl.stream;

  @override
  Future<void> dispose() async {
    await _ampCtrl.close();
  }
}

class FakeAudioPlayback implements AudioPlayback {
  final calls = <String>[];
  final _state = StreamController<PlaybackStatus>.broadcast();
  final _pos = StreamController<Duration>.broadcast();
  final _dur = StreamController<Duration>.broadcast();
  final _complete = StreamController<void>.broadcast();

  void emitPosition(Duration d) => _pos.add(d);
  void emitDuration(Duration d) => _dur.add(d);
  void emitComplete() => _complete.add(null);

  @override
  Stream<PlaybackStatus> get onStateChanged => _state.stream;
  @override
  Stream<Duration> get onPositionChanged => _pos.stream;
  @override
  Stream<Duration> get onDurationChanged => _dur.stream;
  @override
  Stream<void> get onComplete => _complete.stream;

  @override
  Future<void> playFile(String path, {double rate = 1.0}) async {
    calls.add('play $path rate=$rate');
    _state.add(PlaybackStatus.playing);
  }

  @override
  Future<void> playUrl(
    String url, {
    String? mimeType,
    double rate = 1.0,
  }) async {
    calls.add('playUrl $url mime=$mimeType rate=$rate');
    _state.add(PlaybackStatus.playing);
  }

  @override
  Future<void> pause() async {
    calls.add('pause');
    _state.add(PlaybackStatus.paused);
  }

  @override
  Future<void> resume() async {
    calls.add('resume');
    _state.add(PlaybackStatus.playing);
  }

  @override
  Future<void> seek(Duration position) async {
    calls.add('seek ${position.inMilliseconds}');
    _pos.add(position);
  }

  @override
  Future<void> setPlaybackRate(double rate) async {
    calls.add('rate $rate');
  }

  @override
  Future<void> stop() async {
    calls.add('stop');
    _state.add(PlaybackStatus.stopped);
  }

  @override
  Future<void> dispose() async {
    await _state.close();
    await _pos.close();
    await _dur.close();
    await _complete.close();
  }
}

class _FakeConnectivity implements NetConnectivity {
  _FakeConnectivity(this.kind);
  final NetworkKind kind;
  @override
  Future<NetworkKind> current() async => kind;
  @override
  Stream<NetworkKind> onChanged() => const Stream.empty();
}

Attachment _voiceAttachment({
  String blobId =
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
  int plaintextSize = 108 * 1024,
  int durationMs = 34000,
  String? localPath,
}) => Attachment(
  mediaKind: MediaKind.audio,
  mime: 'audio/ogg',
  blobId: blobId,
  plaintextSize: plaintextSize,
  ciphertextSize: plaintextSize + 16 * ((plaintextSize + 65535) ~/ 65536),
  width: 0,
  height: 0,
  durationMs: durationMs,
  preview: _sampleWaveform,
  localPath: localPath,
);

Widget _harness(
  FakeFacade f,
  Widget child, {
  FakeVoiceRecorder? recorder,
  FakeAudioPlayback? playback,
  bool decodeOggToWav = false,
  NetworkKind net = NetworkKind.wifi,
  List<String>? sharedFiles,
}) {
  final pb = playback ?? FakeAudioPlayback();
  return ProviderScope(
    retry: (_, _) => null,
    overrides: [
      facadeProvider.overrideWithValue(f),
      notificationsProvider.overrideWithValue(FakeNotifications()),
      radioDevicesProvider.overrideWithValue(FakeRadioDevices()),
      netConnectivityProvider.overrideWithValue(_FakeConnectivity(net)),
      tempDirProvider.overrideWithValue(() async => '/tmp/tycus_test'),
      voiceRecorderProvider.overrideWithValue(recorder ?? FakeVoiceRecorder()),
      audioPlaybackProvider.overrideWithValue(pb),
      voicePlayerProvider.overrideWith((ref) {
        final ctrl = VoicePlayerController(
          pb,
          f,
          decodeOggToWav: decodeOggToWav,
        );
        ref.onDispose(ctrl.dispose);
        return ctrl;
      }),
      if (sharedFiles != null)
        shareFileProvider.overrideWithValue((path, _) async {
          sharedFiles.add(path);
        }),
    ],
    child: MaterialApp(home: child),
  );
}

void main() {
  group('voice helpers and controller', () {
    test('formatDurationMs, normalizeAmplitudeDb, and formatPlaybackRate', () {
      expect(formatDurationMs(-50), '0:00');
      expect(formatDurationMs(0), '0:00');
      expect(formatDurationMs(499), '0:00');
      expect(formatDurationMs(500), '0:01');
      expect(formatDurationMs(34000), '0:34');
      expect(formatDurationMs(300000), '5:00');

      expect(normalizeAmplitudeDb(-80), 0.0);
      expect(normalizeAmplitudeDb(-55), 0.0);
      expect(normalizeAmplitudeDb(-29), closeTo(0.5, 0.01));
      expect(normalizeAmplitudeDb(-3), 1.0);
      expect(normalizeAmplitudeDb(double.nan), 0.0);

      expect(formatPlaybackRate(1.0), '1×');
      expect(formatPlaybackRate(1.5), '1.5×');
      expect(formatPlaybackRate(2.0), '2×');
    });

    test('shouldAutoDownload allows audio <= 2 MiB and respects policy', () {
      final smallAudio = _voiceAttachment(plaintextSize: 120 * 1024);
      final bigAudio = _voiceAttachment(plaintextSize: 3 * 1024 * 1024);
      expect(
        shouldAutoDownload(
          smallAudio,
          AutoDownloadPolicy.anyIp,
          NetworkKind.other,
        ),
        isTrue,
      );
      expect(
        shouldAutoDownload(
          smallAudio,
          AutoDownloadPolicy.wifiOnly,
          NetworkKind.other,
        ),
        isFalse,
      );
      expect(
        shouldAutoDownload(
          smallAudio,
          AutoDownloadPolicy.wifiOnly,
          NetworkKind.wifi,
        ),
        isTrue,
      );
      expect(
        shouldAutoDownload(
          smallAudio,
          AutoDownloadPolicy.manual,
          NetworkKind.wifi,
        ),
        isFalse,
      );
      expect(
        shouldAutoDownload(
          bigAudio,
          AutoDownloadPolicy.anyIp,
          NetworkKind.wifi,
        ),
        isFalse,
      );
    });

    test('VoicePlayerController decodes .ogg to WAV on iOS only', () async {
      final f = FakeFacade()
        ..onDecodeAudioWav = (src) async => '/tmp/play-decoded.wav';
      final pbIos = FakeAudioPlayback();
      final iosCtrl = VoicePlayerController(pbIos, f, decodeOggToWav: true);
      await iosCtrl.toggle('v1', '/cache/abc.ogg', durationMs: 5000);
      expect(f.calls, contains('decodeAudioWav /cache/abc.ogg'));
      expect(pbIos.calls, contains('play /tmp/play-decoded.wav rate=1.0'));
      iosCtrl.dispose();

      final f2 = FakeFacade();
      final pbAndroid = FakeAudioPlayback();
      final androidCtrl = VoicePlayerController(
        pbAndroid,
        f2,
        decodeOggToWav: false,
      );
      await androidCtrl.toggle('v1', '/cache/abc.ogg', durationMs: 5000);
      expect(f2.calls, isNot(contains(startsWith('decodeAudioWav'))));
      expect(pbAndroid.calls, contains('play /cache/abc.ogg rate=1.0'));
      androidCtrl.dispose();
    });

    test('NewMessages uses media fallback labels for captionless attachments', () {
      final nm = NewMessages();
      final c = conv('c1', 'room', members: [_me, 'bob1'], unread: 0);
      // Initial baseline (empty history).
      expect(nm.update([(c, const <Message>[])]), isEmpty);

      final unreadConv = withUnread(c, 2);
      final incoming = nm.update([
        (
          unreadConv,
          [
            Message(
              from: 'bob1',
              mine: false,
              id: 'm1',
              text: '',
              attachment: _voiceAttachment(),
              atS: 1700000001,
              originTag: 'c1',
              reactions: const [],
            ),
            Message(
              from: 'bob1',
              mine: false,
              id: 'm2',
              text: 'listen to this',
              attachment: _voiceAttachment(blobId: 'bb' * 32),
              atS: 1700000002,
              originTag: 'c1',
              reactions: const [],
            ),
          ],
        ),
      ]);
      expect(incoming, hasLength(1));
      expect(incoming.single.lines.map((l) => l.text), [
        '[Voice note]',
        'listen to this',
      ]);
    });
  });

  group('voice recording UI', () {
    testWidgets('records voice note, shows timer, and sends on tap', (
      tester,
    ) async {
      final f = FakeFacade()
        ..convs = [conv('c1', 'room', members: [_me, 'bob1'], hasMailbox: true)]
        ..histories = {'c1': []};
      final recorder = FakeVoiceRecorder();

      await tester.pumpWidget(
        _harness(f, const ConversationScreen(id: 'c1'), recorder: recorder),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('record voice')));
      await tester.pump();
      expect(find.byKey(const Key('voice recording bar')), findsOneWidget);
      expect(find.text('0:00'), findsOneWidget);

      recorder.emitAmplitude(0.7);
      await tester.pump(const Duration(milliseconds: 1200));
      expect(find.text('0:01'), findsOneWidget);

      await tester.tap(find.byKey(const Key('send voice recording')));
      await tester.pumpAndSettle();

      expect(recorder.calls, contains('stop'));
      expect(
        f.calls.any((c) => c.startsWith('sendVoiceNote c1 /tmp/tycus_test/')),
        isTrue,
      );
      expect(find.byKey(const Key('voice recording bar')), findsNothing);
      expect(find.byKey(const Key('record voice')), findsOneWidget);
    });

    testWidgets('cancelling a recording discards without sending', (
      tester,
    ) async {
      final f = FakeFacade()
        ..convs = [conv('c1', 'room', members: [_me, 'bob1'], hasMailbox: true)]
        ..histories = {'c1': []};
      final recorder = FakeVoiceRecorder();

      await tester.pumpWidget(
        _harness(f, const ConversationScreen(id: 'c1'), recorder: recorder),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('record voice')));
      await tester.pump(const Duration(milliseconds: 600));
      await tester.tap(find.byKey(const Key('cancel voice recording')));
      await tester.pumpAndSettle();

      expect(recorder.calls, contains('cancel'));
      expect(f.calls, isNot(contains(startsWith('sendVoiceNote'))));
      expect(find.byKey(const Key('record voice')), findsOneWidget);
    });

    testWidgets('too-short recording cancels with feedback', (tester) async {
      final f = FakeFacade()
        ..convs = [conv('c1', 'room', members: [_me, 'bob1'], hasMailbox: true)]
        ..histories = {'c1': []};
      final recorder = FakeVoiceRecorder();

      await tester.pumpWidget(
        _harness(f, const ConversationScreen(id: 'c1'), recorder: recorder),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('record voice')));
      await tester.pump(const Duration(milliseconds: 100));
      await tester.tap(find.byKey(const Key('send voice recording')));
      await tester.pumpAndSettle();

      expect(recorder.calls, contains('cancel'));
      expect(f.calls, isNot(contains(startsWith('sendVoiceNote'))));
      expect(find.text('Voice note is too short.'), findsOneWidget);
    });

    testWidgets('hitting 5:00 cap auto-stops and holds ready to send', (
      tester,
    ) async {
      final f = FakeFacade()
        ..convs = [conv('c1', 'room', members: [_me, 'bob1'], hasMailbox: true)]
        ..histories = {'c1': []};
      final recorder = FakeVoiceRecorder();

      await tester.pumpWidget(
        _harness(f, const ConversationScreen(id: 'c1'), recorder: recorder),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('record voice')));
      await tester.pump();
      await tester.pump(const Duration(minutes: 5));
      await tester.pump();

      expect(recorder.calls.where((c) => c == 'stop').length, 1);
      expect(find.byKey(const Key('voice recording bar')), findsOneWidget);
      expect(find.text('5:00'), findsOneWidget);

      await tester.tap(find.byKey(const Key('send voice recording')));
      await tester.pumpAndSettle();
      // Should not call stop a second time.
      expect(recorder.calls.where((c) => c == 'stop').length, 1);
      expect(
        f.calls.any((c) => c.startsWith('sendVoiceNote c1 /tmp/tycus_test/')),
        isTrue,
      );
    });

    testWidgets('mailbox-less conversation refuses voice recording cleanly', (
      tester,
    ) async {
      final f = FakeFacade()
        ..convs = [
          conv('c1', 'local', members: [_me, 'bob1'], hasMailbox: false),
        ]
        ..histories = {'c1': []};
      final recorder = FakeVoiceRecorder();

      await tester.pumpWidget(
        _harness(f, const ConversationScreen(id: 'c1'), recorder: recorder),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('record voice')));
      await tester.pumpAndSettle();
      expect(recorder.calls, isEmpty);
      expect(
        find.text('Voice notes require a conversation with a home server.'),
        findsOneWidget,
      );
    });

    testWidgets('denied microphone permission refuses voice recording cleanly', (
      tester,
    ) async {
      final f = FakeFacade()
        ..convs = [conv('c2', 'room', members: [_me, 'bob1'], hasMailbox: true)]
        ..histories = {'c2': []};
      final denied = FakeVoiceRecorder(permission: false);
      await tester.pumpWidget(
        _harness(f, const ConversationScreen(id: 'c2'), recorder: denied),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('record voice')));
      await tester.pumpAndSettle();
      expect(
        find.text('Microphone permission is required to record voice notes.'),
        findsOneWidget,
      );
      expect(find.byKey(const Key('voice recording bar')), findsNothing);
    });
  });

  group('voice note bubble & playback UI', () {
    testWidgets(
      'manual policy downloads on tap, plays/pauses, cycles speed, and switches active note',
      (tester) async {
        final b1 = '11' * 32;
        final b2 = '22' * 32;
        final shared = <String>[];
        final playback = FakeAudioPlayback();

        final f = FakeFacade()
          ..autoDownloadPolicyValue = AutoDownloadPolicy.manual
          ..onDownloadAttachment = ((message) async => '/tmp/cached-${message.messageId}.ogg')
          ..convs = [conv('c1', 'room', members: [_me, 'bob1'])]
          ..histories = {
            'c1': [
              Message(
                from: 'bob1',
                mine: false,
                id: 'm1',
                text: '',
                attachment: _voiceAttachment(
                  blobId: b1,
                  plaintextSize: 108 * 1024,
                  durationMs: 34000,
                ),
                atS: 1700000000,
                originTag: 'c1',
                reactions: const [],
              ),
              Message(
                from: _me,
                mine: true,
                id: 'm2',
                text: '',
                attachment: _voiceAttachment(
                  blobId: b2,
                  plaintextSize: 45 * 1024,
                  durationMs: 12000,
                  localPath: '/tmp/cached-$b2.ogg',
                ),
                atS: 1700000010,
                originTag: 'c1',
                reactions: const [],
              ),
            ],
          };

        await tester.pumpWidget(
          _harness(
            f,
            const ConversationScreen(id: 'c1'),
            playback: playback,
            sharedFiles: shared,
          ),
        );
        await tester.pumpAndSettle();

        // First voice note is uncached under manual policy.
        expect(find.byKey(ValueKey('voice download $b1')), findsOneWidget);
        expect(find.text('0:34 · 108 KB'), findsOneWidget);

        // Tap download -> transitions to ready play button.
        await tester.tap(find.byKey(ValueKey('voice download $b1')));
        await tester.pumpAndSettle();
        expect(f.calls, contains('downloadAttachment c1 bob1 m1'));
        expect(find.byKey(ValueKey('voice play $b1')), findsOneWidget);

        // Play first voice note.
        await tester.tap(find.byKey(ValueKey('voice play $b1')));
        await tester.pump();
        expect(playback.calls, contains('play /tmp/cached-m1.ogg rate=1.0'));
        expect(find.byKey(ValueKey('voice rate $b1')), findsOneWidget);
        expect(find.text('1×'), findsOneWidget);

        // Cycle speed 1× -> 1.5×.
        await tester.tap(find.byKey(ValueKey('voice rate $b1')));
        await tester.pump();
        expect(playback.calls, contains('rate 1.5'));
        expect(find.text('1.5×'), findsOneWidget);

        // Progress updates show elapsed / total.
        playback.emitPosition(const Duration(seconds: 12));
        await tester.pump();
        expect(find.text('0:12 / 0:34'), findsOneWidget);

        // Pause first voice note.
        await tester.tap(find.byKey(ValueKey('voice play $b1')));
        await tester.pump();
        expect(playback.calls, contains('pause'));

        // Start second voice note -> stops first and plays second at 1.5×.
        await tester.tap(find.byKey(ValueKey('voice play $b2')));
        await tester.pump();
        expect(playback.calls, contains('stop'));
        expect(playback.calls, contains('play /tmp/cached-$b2.ogg rate=1.5'));

        // Long-press cached voice note -> Share voice note & Message info duration.
        await tester.longPress(find.byKey(ValueKey('voice wave $b2')));
        await tester.pumpAndSettle();
        expect(find.text('Share voice note'), findsOneWidget);
        await tester.tap(find.text('Message info'));
        await tester.pumpAndSettle();
        expect(find.textContaining('audio/ogg · 0:12'), findsOneWidget);
      },
    );
  });
}
