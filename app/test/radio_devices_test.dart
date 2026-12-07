import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tycus/facade.dart';
import 'package:tycus/radio.dart';
import 'package:tycus/radio_devices.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('USB input during open stays ordered and ends on overflow', () async {
    const calls = MethodChannel('tycus/usb');
    const data = EventChannel('tycus/usb/data');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    final opened = Completer<String>();
    final listening = Completer<MockStreamHandlerEventSink>();
    messenger.setMockMethodCallHandler(calls, (call) async {
      if (call.method == 'open') return opened.future;
      return null;
    });
    messenger.setMockStreamHandler(
      data,
      MockStreamHandler.inline(onListen: (_, sink) => listening.complete(sink)),
    );
    addTearDown(() {
      messenger.setMockMethodCallHandler(calls, null);
      messenger.setMockStreamHandler(data, null);
    });

    final connecting = PlatformRadioDevices().connect(
      const RadioDevice(Transport.usb, 'test', ''),
    );
    final events = await listening.future;
    events.success(Uint8List.fromList([1, 2]));
    events.success(Uint8List(maxRadioInputBytes - 2));
    events.success(Uint8List.fromList([3]));
    await pumpEventQueue();
    opened.complete('Test radio');
    final link = await connecting;
    await expectLater(
      link.input,
      emitsInOrder([
        orderedEquals([1, 2]),
        hasLength(maxRadioInputBytes - 2),
        emitsError(isA<StateError>()),
        emitsDone,
      ]),
    );
    await link.close();
  });
}
