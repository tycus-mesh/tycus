import 'dart:async';
import 'dart:typed_data';

import 'package:tycus/facade.dart';
import 'package:tycus/radio.dart';

/// A connection to a device in memory: the test adds what the device sends
/// to [input], closes it to lose the device, and reads [writes].
class FakeLink implements RadioLink {
  FakeLink(this.name);

  @override
  final String name;
  final inputs = StreamController<Uint8List>();
  final writes = <List<int>>[];
  bool closed = false;

  /// While set, a write waits for it.
  Completer<void>? gate;

  @override
  Stream<Uint8List> get input => inputs.stream;

  @override
  Future<void> write(Uint8List bytes) async {
    writes.add(bytes);
    await gate?.future;
  }

  @override
  Future<void> close() async {
    closed = true;
    if (!inputs.isClosed) unawaited(inputs.close());
  }
}

class FakeRadioDevices implements RadioDevices {
  @override
  List<Transport> transports = [Transport.ble, Transport.usb];

  /// What a scan finds, by transport.
  Map<Transport, List<RadioDevice>> found = {};

  /// The scans run, by transport.
  final scans = <Transport>[];

  /// The binding a device's [bind] returns, if not its id (USB: the id
  /// with the serial number, read once permitted).
  Map<String, String> bindings = {};
  final binds = <RadioDevice>[];

  /// While set, a connect waits for it.
  Completer<void>? connectGate;

  /// How many connects fail before one succeeds.
  int failures = 0;
  final links = <FakeLink>[];
  final connects = <RadioDevice>[];

  /// The name a connected device gives, by id.
  Map<String, String> names = {};

  /// While set, a Bluetooth scan fails as with Bluetooth off.
  bool bluetoothOff = false;
  @override
  bool canTurnOnBluetooth = true;
  int turnOns = 0;

  @override
  Stream<List<RadioDevice>> scan(Transport t) {
    scans.add(t);
    return t == Transport.ble && bluetoothOff
        ? Stream.error(const BluetoothOff())
        : Stream.value(found[t] ?? const []);
  }

  @override
  Future<String> bind(RadioDevice d) async {
    binds.add(d);
    return bindings[d.id] ?? d.id;
  }

  @override
  Future<void> turnOnBluetooth() async {
    turnOns++;
    bluetoothOff = false;
  }

  /// The test adds a device to say it was plugged in.
  final arrived = StreamController<RadioDevice>.broadcast();

  @override
  Stream<RadioDevice> get arrivals => arrived.stream;

  @override
  Future<RadioLink> connect(RadioDevice d) async {
    connects.add(d);
    await connectGate?.future;
    if (failures > 0) {
      failures--;
      throw StateError('no answer');
    }
    final l = FakeLink(names[d.id] ?? '');
    links.add(l);
    return l;
  }
}

const rnode = RadioDevice(Transport.ble, 'AA:BB', 'RNode 1A2B');
const usbRnode = RadioDevice(Transport.usb, '239a:8029', 'WisBlock RAK4631');
