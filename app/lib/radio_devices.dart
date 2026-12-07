/// The radio's transports on a phone (results/app_radio.md §3, §4): an
/// RNode over Bluetooth LE (the Nordic UART Service, flutter_blue_plus) on
/// Android and iOS, or over USB-OTG (CDC-ACM, the app's own Android code in
/// UsbSerial.kt) on Android.
library;

import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_blue_plus/flutter_blue_plus.dart';

import 'facade.dart';
import 'radio.dart';

/// The Nordic UART Service and its characteristics.
final nusService = Guid('6E400001-B5A3-F393-E0A9-E50E24DCCA9E');
final nusRx = Guid('6E400002-B5A3-F393-E0A9-E50E24DCCA9E');
final nusTx = Guid('6E400003-B5A3-F393-E0A9-E50E24DCCA9E');

/// Bluetooth and, on Android, USB.
class PlatformRadioDevices implements RadioDevices {
  @override
  List<Transport> get transports => [
    if (Platform.isAndroid || Platform.isIOS) Transport.ble,
    if (Platform.isAndroid) Transport.usb,
  ];

  @override
  Stream<List<RadioDevice>> scan(Transport t) => switch (t) {
    Transport.ble => _bleScan(),
    Transport.usb => Stream.fromFuture(_Usb.list()),
  };

  @override
  Future<String> bind(RadioDevice d) => switch (d.transport) {
    // Paired by connecting once (the OS asks for the passkey), then let go.
    Transport.ble => timed('ble ${d.id}: pair', () async {
      final link = await _BleLink.connect(d.id);
      await link.close();
      return d.id;
    }),
    Transport.usb => timed('usb ${d.id}: permission', () => _Usb.permit(d.id)),
  };

  @override
  Future<RadioLink> connect(RadioDevice d) => switch (d.transport) {
    Transport.ble => timed(
      'ble ${d.id}: connect',
      () => _BleLink.connect(d.id),
    ),
    Transport.usb => timed(
      'usb ${d.id}: connect',
      () => _UsbLink.connect(d.id),
    ),
  };

  @override
  Stream<RadioDevice> get arrivals => Platform.isAndroid
      ? _Usb.attached.map((id) => RadioDevice(Transport.usb, id, ''))
      : const Stream.empty();

  @override
  bool get canTurnOnBluetooth => Platform.isAndroid;

  @override
  Future<void> turnOnBluetooth() => FlutterBluePlus.turnOn();
}

/// Scans for 10 s for peripherals offering the UART service (a service
/// filter, which iOS needs to scan in the background); RNodes name
/// themselves "RNode XXXX". Cancelling stops the scan. With Bluetooth off
/// it fails with [BluetoothOff]; on Android, starting the scan asks for
/// the nearby devices permission first, and scans once it is granted.
Stream<List<RadioDevice>> _bleScan() {
  final c = StreamController<List<RadioDevice>>();
  StreamSubscription<List<ScanResult>>? sub;
  var ended = false;
  var started = false;
  // Once, whether cancelled or done; only a scan this stream started is
  // stopped, so a cancelled one can't stop the next.
  Future<void> end() async {
    if (ended) return;
    ended = true;
    await sub?.cancel();
    if (started) await FlutterBluePlus.stopScan();
    if (!c.isClosed) await c.close();
  }

  c.onListen = () async {
    try {
      await _bluetoothOn();
      if (ended) return;
      started = true;
      sub = FlutterBluePlus.onScanResults.listen(
        (rs) => c.add([
          for (final r in rs)
            RadioDevice(
              Transport.ble,
              r.device.remoteId.str,
              r.advertisementData.advName.isNotEmpty
                  ? r.advertisementData.advName
                  : r.device.platformName,
            ),
        ]),
      );
      await FlutterBluePlus.startScan(
        withServices: [nusService],
        timeout: const Duration(seconds: 10),
      );
      await FlutterBluePlus.isScanning.where((s) => !s).first;
    } catch (e) {
      if (!ended) c.addError(e);
    }
    await end();
  };
  c.onCancel = end;
  return c.stream;
}

/// Throws unless Bluetooth is on: [BluetoothOff] when it is off.
Future<void> _bluetoothOn() async {
  // The first state can be `unknown` while the plugin starts.
  final s = await FlutterBluePlus.adapterState
      .where((s) => s != BluetoothAdapterState.unknown)
      .first
      .timeout(const Duration(seconds: 3));
  switch (s) {
    case BluetoothAdapterState.on:
      return;
    case BluetoothAdapterState.unauthorized:
      throw const _NoBluetooth(
        'The app may not use Bluetooth: allow it in Settings',
      );
    case BluetoothAdapterState.unavailable:
      throw const _NoBluetooth('This device has no Bluetooth');
    default:
      throw const BluetoothOff();
  }
}

/// Bluetooth the app can't use, said as is (no "Bad state:" before it).
class _NoBluetooth implements Exception {
  const _NoBluetooth(this.why);

  final String why;

  @override
  String toString() => why;
}

/// Notifications can arrive while the device is opening, before RadioPipe
/// listens. Preserve that prefix in order, or end the stream on overflow.
void Function(Uint8List) _receiveInto(StreamController<Uint8List> input) {
  var earlyBytes = 0;
  return (bytes) {
    if (bytes.isEmpty || input.isClosed) return;
    if (!input.hasListener) {
      earlyBytes += bytes.length;
      if (earlyBytes > maxRadioInputBytes) {
        input.addError(StateError('Radio input overflow while connecting'));
        unawaited(input.close());
        return;
      }
    }
    input.add(bytes);
  };
}

/// An RNode over Bluetooth LE: RX takes the phone's writes, TX notifies
/// what the RNode sends; both carry the same KISS stream as USB, split at
/// any byte.
class _BleLink implements RadioLink {
  _BleLink(this._dev, this._rx);

  final BluetoothDevice _dev;
  final BluetoothCharacteristic _rx;
  final _input = StreamController<Uint8List>(sync: true);
  final _subs = <StreamSubscription<Object?>>[];

  @override
  String get name => _dev.platformName;

  /// Android waits this long after bonding: the RNode drops the link once
  /// paired (Ratspeak's POST_BOND_RECONNECT_DELAY_MS).
  static const _afterBond = Duration(milliseconds: 2600);

  static Future<RadioLink> connect(String id) async {
    await _bluetoothOn();
    final dev = BluetoothDevice.fromId(id);
    if (Platform.isAndroid &&
        await dev.bondState.first != BluetoothBondState.bonded) {
      // The RNode wants an encrypted, authenticated link: Android shows
      // its passkey dialog (the passkey is on the RNode's display, or sent
      // over USB by `rnodeconf -p`). iOS pairs on the first encrypted
      // access instead, with its own dialog.
      await dev.connect(mtu: null);
      try {
        await dev.createBond();
      } finally {
        await dev.disconnect();
      }
      await Future<void>.delayed(_afterBond);
    }
    await dev.connect(mtu: null);
    try {
      final svc = (await dev.discoverServices()).firstWhere(
        (s) => s.uuid == nusService,
        orElse: () => throw StateError('not an RNode: no UART service'),
      );
      BluetoothCharacteristic char(Guid g) => svc.characteristics.firstWhere(
        (c) => c.uuid == g,
        orElse: () => throw StateError('not an RNode: no $g'),
      );
      final rx = char(nusRx);
      final tx = char(nusTx);
      final link = _BleLink(dev, rx);
      final receive = _receiveInto(link._input);
      link._subs.add(
        tx.onValueReceived.listen((v) => receive(Uint8List.fromList(v))),
      );
      link._subs.add(
        dev.connectionState.listen((s) {
          if (s == BluetoothConnectionState.disconnected) link._lost();
        }),
      );
      await tx.setNotifyValue(true);
      // The MTU last, with nothing else in flight; iOS negotiates its own.
      if (Platform.isAndroid) await dev.requestMtu(512);
      return link;
    } catch (_) {
      await dev.disconnect();
      rethrow;
    }
  }

  void _lost() {
    for (final s in _subs) {
      s.cancel();
    }
    if (!_input.isClosed) _input.close();
  }

  @override
  Stream<Uint8List> get input => _input.stream;

  @override
  Future<void> write(Uint8List bytes) async {
    // 20 bytes before the MTU is negotiated (the 23-byte default).
    final size = _dev.mtuNow - 3;
    for (final c in chunks(bytes, size < 20 ? 20 : size)) {
      // With response on iOS: CoreBluetooth's writes without one can
      // return before the controller takes them.
      await _rx.write(c, withoutResponse: !Platform.isIOS);
    }
  }

  @override
  Future<void> close() async {
    _lost();
    await timed('ble ${_dev.remoteId}: disconnect', _dev.disconnect);
  }
}

/// The app's CDC-ACM driver (android/.../UsbSerial.kt), one device at a
/// time: 115200 8N1, DTR and RTS on.
abstract final class _Usb {
  static const _calls = MethodChannel('tycus/usb');
  static const _data = EventChannel('tycus/usb/data');

  /// The CDC-ACM devices plugged in, by `vid:pid`: the driver calls
  /// `attached` on the channel for each.
  static final Stream<String> attached = () {
    final c = StreamController<String>.broadcast();
    _calls.setMethodCallHandler((call) async {
      if (call.method != 'attached') return;
      radioLog('usb ${call.arguments}: attached');
      c.add(call.arguments as String);
    });
    return c.stream;
  }();

  /// Asks for permission for device [id]; its id with the serial number.
  static Future<String> permit(String id) async =>
      (await _calls.invokeMethod<String>('permit', id))!;

  static Future<List<RadioDevice>> list() async {
    final ds = await _calls.invokeListMethod<Map<Object?, Object?>>('list');
    return [
      for (final d in ds ?? const <Map<Object?, Object?>>[])
        RadioDevice(Transport.usb, '${d['id']}', '${d['name']}'),
    ];
  }
}

class _UsbLink implements RadioLink {
  _UsbLink(this._id, this._input, this.name);

  final String _id;
  final Stream<Uint8List> _input;
  @override
  final String name;

  /// Opens the device `id` names (asking for USB permission when the app
  /// doesn't have it). Its bytes arrive on the data channel, which ends
  /// when the device is unplugged or closed.
  static Future<RadioLink> connect(String id) async {
    final input = _Usb._data.receiveBroadcastStream().map(
      (b) => b as Uint8List,
    );
    // Listening first: nothing it sends once open is missed.
    final c = StreamController<Uint8List>(sync: true);
    final sub = input.listen(
      _receiveInto(c),
      onError: (Object e) {
        radioLog('usb $id: data error: $e');
        if (!c.isClosed) c.addError(e);
      },
      onDone: () {
        radioLog('usb $id: data ended');
        c.close();
      },
    );
    c.onCancel = sub.cancel;
    final String? name;
    try {
      name = await timed(
        'usb $id: open',
        () => _Usb._calls.invokeMethod<String>('open', id),
      );
    } catch (_) {
      await sub.cancel();
      rethrow;
    }
    return _UsbLink(id, c.stream, name ?? '');
  }

  @override
  Stream<Uint8List> get input => _input;

  @override
  Future<void> write(Uint8List bytes) =>
      _Usb._calls.invokeMethod<void>('write', bytes);

  @override
  Future<void> close() =>
      timed('usb $_id: close', () => _Usb._calls.invokeMethod<void>('close'));
}
