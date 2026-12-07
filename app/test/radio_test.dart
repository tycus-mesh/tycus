import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:tycus/facade.dart';
import 'package:tycus/radio.dart';
import 'package:tycus/ui/radio_screen.dart';

import 'fake_facade.dart';
import 'fake_radio.dart';

Uint8List b(List<int> v) => Uint8List.fromList(v);

void main() {
  test('chunks split at the write size, the last one short', () {
    final c = chunks(Uint8List.fromList(List.generate(50, (i) => i)), 20);
    expect(c.map((c) => c.length), [20, 20, 10]);
    expect(c.expand((c) => c), List.generate(50, (i) => i));
    expect(chunks(Uint8List(0), 20), isEmpty);
    expect(chunks(Uint8List(509), 509).single.length, 509);
  });

  test('a USB device arriving by vid:pid may be the one with a serial', () {
    const bound = RadioDevice(Transport.usb, '239a:8029:E2A1F3C4', '');
    expect(
      bound.arrivedAs(const RadioDevice(Transport.usb, '239a:8029', '')),
      isTrue,
    );
    expect(
      bound.arrivedAs(const RadioDevice(Transport.usb, '239a:802', '')),
      isFalse,
    );
    expect(
      usbRnode.arrivedAs(const RadioDevice(Transport.usb, '239a:8029', '')),
      isTrue,
    );
    expect(
      rnode.arrivedAs(const RadioDevice(Transport.usb, 'AA:BB', '')),
      isFalse,
    );
  });

  test('the device name shows once connected', () async {
    final f = FakeFacade();
    final devs = FakeRadioDevices()..names = {rnode.id: 'RNode 1A2B'};
    final pipe = RadioPipe(f, devs, 'r0', rnode)..start();
    await pumpEventQueue();
    expect(pipe.state.value.device, 'RNode 1A2B');
    await pipe.stop();
  });

  group('pipe', () {
    late FakeFacade f;
    late FakeRadioDevices devs;
    late List<Duration> sleeps;
    late RadioPipe pipe;

    /// A pipe whose waits are recorded and return at once; it stops
    /// itself at the [stopAt]th wait.
    RadioPipe make({int stopAt = 1 << 30}) {
      pipe = RadioPipe(
        f,
        devs,
        'r0',
        rnode,
        sleep: (d) async {
          sleeps.add(d);
          if (sleeps.length >= stopAt) unawaited(pipe.stop());
        },
      );
      return pipe;
    }

    setUp(() {
      f = FakeFacade();
      devs = FakeRadioDevices();
      sleeps = [];
    });

    test('device bytes go to the node, node bytes to the device', () async {
      make().start();
      await pumpEventQueue();
      expect(pipe.state.value.phase, PipePhase.connected);
      expect(f.calls, ['radioAttach r0']);
      final link = devs.links.single;

      link.inputs.add(b([0xc0, 1]));
      link.inputs.add(b([2, 0xc0]));
      await pumpEventQueue();
      expect(f.pushed, [0xc0, 1, 2, 0xc0]);

      f.attached.single.add(b([0xc0, 9, 0xc0]));
      await pumpEventQueue();
      expect(link.writes, [
        [0xc0, 9, 0xc0],
      ]);

      await pipe.stop();
      expect(f.calls.last, 'radioDetach r0');
      expect(link.closed, isTrue);
      expect(pipe.state.value.phase, PipePhase.stopped);
    });

    test('pushes run one at a time, in order', () async {
      final gate = Completer<void>();
      var inFlight = 0;
      var most = 0;
      f.onPush = (_) async {
        most = ++inFlight > most ? inFlight : most;
        await gate.future;
        inFlight--;
      };
      make().start();
      await pumpEventQueue();
      final link = devs.links.single;
      for (var i = 0; i < 5; i++) {
        link.inputs.add(b([i]));
        await pumpEventQueue();
      }
      gate.complete();
      await pumpEventQueue();
      expect(most, 1);
      expect(f.pushed, [0, 1, 2, 3, 4]);
      await pipe.stop();
    });

    test(
      'a full input budget ends the connection without forwarding a suffix',
      () async {
        final gate = Completer<void>();
        f.onPush = (_) => gate.future;
        make(stopAt: 1).start();
        await pumpEventQueue();
        final link = devs.links.single;
        link.inputs.add(Uint8List(maxRadioInputBytes - 1));
        link.inputs.add(b([1]));
        await pumpEventQueue();
        expect(f.calls, ['radioAttach r0']);
        link.inputs.add(b([2]));
        await pumpEventQueue();
        expect(f.calls, ['radioAttach r0', 'radioDetach r0']);
        gate.complete();
        await pipe.stop();
        expect(f.pushed, hasLength(maxRadioInputBytes - 1));
        expect(link.closed, isTrue);
      },
    );

    test('a replacement attachment waits for the prior input call', () async {
      final gate = Completer<void>();
      f.onPush = (_) => gate.future;
      make().start();
      await pumpEventQueue();
      final link = devs.links.single;
      link.inputs.add(b([1]));
      link.inputs.add(b([2]));
      await pumpEventQueue();
      await f.attached.single.close();
      await pumpEventQueue();
      link.inputs.add(b([3]));
      await pumpEventQueue();
      expect(f.calls, ['radioAttach r0', 'radioDetach r0']);
      gate.complete();
      await pumpEventQueue();
      expect(f.calls.last, 'radioAttach r0');
      link.inputs.add(b([4]));
      await pumpEventQueue();
      expect(f.pushed, [1, 4]);
      await pipe.stop();
    });

    test('writes run one at a time, in order', () async {
      make().start();
      await pumpEventQueue();
      final link = devs.links.single..gate = Completer<void>();
      final node = f.attached.single;
      node.add(b([1]));
      node.add(b([2]));
      node.add(b([3]));
      await pumpEventQueue();
      expect(link.writes, [
        [1],
      ]);
      link.gate!.complete();
      link.gate = null;
      await pumpEventQueue();
      expect(link.writes, [
        [1],
        [2],
        [3],
      ]);
      await pipe.stop();
    });

    test('the node ending the stream: detach, then attach again', () async {
      make().start();
      await pumpEventQueue();
      await f.attached.single.close();
      await pumpEventQueue();
      expect(f.calls, ['radioAttach r0', 'radioDetach r0', 'radioAttach r0']);
      // The device stays connected throughout.
      expect(devs.connects, hasLength(1));
      expect(pipe.state.value.phase, PipePhase.connected);
      // The new attachment carries the node's bytes.
      f.attached.last.add(b([7]));
      await pumpEventQueue();
      expect(devs.links.single.writes, [
        [7],
      ]);
      await pipe.stop();
    });

    test('losing the device detaches and reconnects', () async {
      make(stopAt: 2).start();
      await pumpEventQueue();
      await devs.links.first.inputs.close();
      await pumpEventQueue();
      expect(f.calls.take(2), ['radioAttach r0', 'radioDetach r0']);
      expect(devs.links.first.closed, isTrue);
      expect(devs.connects, hasLength(2));
      expect(sleeps, [const Duration(seconds: 1)]);
      expect(f.calls.last, 'radioAttach r0');
      await pipe.stop();
    });

    test(
      'backoff doubles from 1 s to 30 s, and resets on connecting',
      () async {
        devs.failures = 7;
        make(stopAt: 9).start();
        await pumpEventQueue();
        // Seven failures, then a connection.
        expect(
          sleeps,
          [1, 2, 4, 8, 16, 30, 30].map((s) => Duration(seconds: s)),
        );
        expect(pipe.state.value.phase, PipePhase.connected);
        // Lost: back to 1 s.
        await devs.links.single.inputs.close();
        await pumpEventQueue();
        expect(sleeps.last, const Duration(seconds: 1));
        // Lost again: the ninth wait stops it.
        await devs.links.last.inputs.close();
        await pumpEventQueue();
        expect(pipe.state.value.phase, PipePhase.stopped);
      },
    );

    test('a failed connection shows why while waiting', () async {
      devs.failures = 1;
      final wait = Completer<void>();
      pipe = RadioPipe(f, devs, 'r0', rnode, sleep: (_) => wait.future);
      pipe.start();
      await pumpEventQueue();
      expect(pipe.state.value.phase, PipePhase.waiting);
      expect(pipe.state.value.error, contains('no answer'));
      wait.complete();
      await pumpEventQueue();
      expect(pipe.state.value.phase, PipePhase.connected);
      await pipe.stop();
    });
  });

  test('stopping during the wait to reconnect ends it at once', () async {
    final f = FakeFacade();
    final devs = FakeRadioDevices()..failures = 1;
    final pipe = RadioPipe(
      f,
      devs,
      'r0',
      rnode,
      sleep: (_) => Completer<void>().future,
    );
    pipe.start();
    await pumpEventQueue();
    expect(pipe.state.value.phase, PipePhase.waiting);
    await pipe.stop();
    expect(pipe.state.value.phase, PipePhase.stopped);
    expect(devs.connects, hasLength(1));
  });

  test('the device plugged back in ends the wait to reconnect', () async {
    final f = FakeFacade();
    final devs = FakeRadioDevices()..failures = 1;
    final pipe = RadioPipe(
      f,
      devs,
      'r0',
      rnode,
      sleep: (_) => Completer<void>().future,
    );
    pipe.start();
    await pumpEventQueue();
    expect(pipe.state.value.phase, PipePhase.waiting);
    // Another device: still waiting.
    devs.arrived.add(const RadioDevice(Transport.usb, '239a:8029', ''));
    await pumpEventQueue();
    expect(pipe.state.value.phase, PipePhase.waiting);
    expect(devs.connects, hasLength(1));
    devs.arrived.add(rnode);
    await pumpEventQueue();
    expect(pipe.state.value.phase, PipePhase.connected);
    expect(devs.connects, hasLength(2));
    await pipe.stop();
    expect(devs.arrived.hasListener, isFalse);
  });

  group('control', () {
    late FakeFacade f;
    late FakeRadioDevices devs;
    late RadioControl c;

    final ble = rnodeIface('rnode-ble', Transport.ble, rnode.id, medium915);
    // On a medium of its own: at most one radio is on per medium.
    const medium868 = Medium(
      name: 'eu868',
      frequencyHz: 868100000,
      bandwidthHz: 125000,
      spreadingFactor: 8,
      codingRate: 6,
      duty: 0.01,
    );
    final usb = rnodeIface(
      'rnode-usb',
      Transport.usb,
      '239a:8029:E2A1',
      medium868,
      addr: 7,
    );

    setUp(() {
      f = FakeFacade()..media = [medium915, medium868];
      devs = FakeRadioDevices();
      c = RadioControl(f, devs);
    });

    test('two radios on: two pipes at once, each to its own binding and '
        'interface, with no scan', () async {
      f.ifaces = [quic0, ble, usb];
      await c.refresh();
      await pumpEventQueue();
      expect(devs.scans, isEmpty);
      expect(devs.connects, [
        rnode,
        const RadioDevice(Transport.usb, '239a:8029:E2A1', ''),
      ]);
      expect(c.pipe('rnode-ble')!.state.value.phase, PipePhase.connected);
      expect(c.pipe('rnode-usb')!.state.value.phase, PipePhase.connected);
      expect(c.pipe('quic0'), isNull);
      expect(f.calls, ['radioAttach rnode-ble', 'radioAttach rnode-usb']);

      // Bytes go each their own way.
      devs.links[0].inputs.add(b([1]));
      devs.links[1].inputs.add(b([2]));
      f.attachedTo('rnode-ble').add(b([3]));
      f.attachedTo('rnode-usb').add(b([4]));
      await pumpEventQueue();
      expect(f.pushedTo, {
        'rnode-ble': [1],
        'rnode-usb': [2],
      });
      expect(devs.links[0].writes, [
        [3],
      ]);
      expect(devs.links[1].writes, [
        [4],
      ]);
      await c.pipe('rnode-ble')!.stop();
      await c.pipe('rnode-usb')!.stop();
    });

    test('an interface that is off runs no pipe', () async {
      f.ifaces = [
        quic0,
        rnodeIface('r', Transport.ble, rnode.id, medium915, on: false),
      ];
      await c.refresh();
      await pumpEventQueue();
      expect(c.pipe('r'), isNull);
      expect(devs.connects, isEmpty);
    });

    test('turning off stops the pipe before the node is told; on starts '
        'it again', () async {
      f.ifaces = [quic0, ble];
      await c.refresh();
      await pumpEventQueue();
      f.calls.clear();
      await c.set('rnode-ble', savedSettings(ble.rnode!, on: false));
      expect(f.calls.first, 'radioDetach rnode-ble');
      expect(f.calls.last, startsWith('interfaceSet rnode-ble'));
      expect(f.calls.last, endsWith('on false'));
      expect(c.pipe('rnode-ble'), isNull);
      expect(devs.links.single.closed, isTrue);

      await c.set('rnode-ble', savedSettings(ble.rnode!, on: true));
      await pumpEventQueue();
      expect(c.pipe('rnode-ble')!.state.value.phase, PipePhase.connected);
      expect(devs.connects, hasLength(2));
      await c.pipe('rnode-ble')!.stop();
    });

    test('adding starts its pipe; the binding is what was picked', () async {
      await c.refresh();
      await c.add('r', Transport.usb, '239a:8029:E2A1', 'lora915', 10, null);
      await pumpEventQueue();
      expect(
        f.calls.first,
        'interfaceAdd r usb:239a:8029:E2A1 lora915 10 null',
      );
      expect(c.config('r')!.rnode!.addr, f.derivedAddr);
      expect(c.pipe('r')!.device.id, '239a:8029:E2A1');
      expect(devs.scans, isEmpty);
      await c.pipe('r')!.stop();
    });

    test('remove detaches first; refused, the pipe starts again', () async {
      f.ifaces = [quic0, ble];
      await c.refresh();
      await pumpEventQueue();
      f.calls.clear();
      f.removeRefusal = 'messages are owed to X: turn it off instead';
      await expectLater(c.remove('rnode-ble'), throwsA(isA<AppError>()));
      expect(f.calls.take(2), [
        'radioDetach rnode-ble',
        'interfaceRemove rnode-ble',
      ]);
      await pumpEventQueue();
      expect(c.pipe('rnode-ble')!.state.value.phase, PipePhase.connected);

      f.removeRefusal = null;
      await c.remove('rnode-ble');
      expect(c.pipe('rnode-ble'), isNull);
      expect(c.config('rnode-ble'), isNull);
    });
  });
}
