/// The app-supplied radios (spec/app.md §8; results/app_radio.md,
/// results/saved_interfaces.md): one KISS pipe per saved radio interface
/// that is on, between the node and the RNode the app reaches itself over
/// Bluetooth or USB, as the interface's binding says. Bytes from the
/// device go to `radioPush`; the `radioAttach` stream's bytes are written
/// to the device. The transports are behind [RadioDevices] and [RadioLink]
/// (radio_devices.dart), so the pipes are tested with fakes.
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/foundation.dart';

import 'facade.dart';

/// How the phone reaches an RNode, said to the user.
extension TransportLabel on Transport {
  String get label => switch (this) {
    Transport.ble => 'Bluetooth',
    Transport.usb => 'USB',
  };
}

/// A radio device the app can connect to: a Bluetooth peripheral by its
/// platform id, or a USB device by vendor and product id and its serial
/// number.
@immutable
class RadioDevice {
  const RadioDevice(this.transport, this.id, this.name);

  final Transport transport;

  /// Bluetooth: the platform's remote id. USB: `vid:pid` in hex, and
  /// `:serial` when the device reports one and the app may read it. A
  /// saved interface's binding is this id (its `device`).
  final String id;
  final String name;

  /// Whether a device arriving as [a] (USB: by `vid:pid`) may be this one.
  bool arrivedAs(RadioDevice a) =>
      a.transport == transport && (a.id == id || id.startsWith('${a.id}:'));

  @override
  bool operator ==(Object other) =>
      other is RadioDevice && other.transport == transport && other.id == id;
  @override
  int get hashCode => Object.hash(transport, id);
}

/// One connection to an RNode.
abstract interface class RadioLink {
  /// The device's own name ("RNode 903D"), as it gives it on connecting;
  /// empty if it gives none.
  String get name;

  /// The bytes the RNode sends. It ends when the connection is lost.
  Stream<Uint8List> get input;

  /// Writes [bytes] to the RNode, in order, whole (the link splits them as
  /// its transport needs). Throws when the connection is lost.
  Future<void> write(Uint8List bytes);

  /// Ends the connection.
  Future<void> close();
}

/// Finding and connecting to radio devices.
abstract interface class RadioDevices {
  /// The transports this platform has: Bluetooth on Android and iOS, USB
  /// on Android only (iOS has no USB serial without MFi).
  List<Transport> get transports;

  /// The devices found so far on [t]; it ends when the search does.
  Stream<List<RadioDevice>> scan(Transport t);

  /// Makes [d] ready to connect to without asking again, and returns the
  /// id to save as its binding: Bluetooth pairs (the OS asks for the
  /// passkey) and keeps its id; USB asks for permission, which lets the
  /// app read the serial number into the id.
  Future<String> bind(RadioDevice d);

  /// Connects to [d], pairing first where it isn't (the OS asks for the
  /// passkey, or for USB permission).
  Future<RadioLink> connect(RadioDevice d);

  /// Devices as they are plugged in (USB). A Bluetooth connect waits for
  /// its device to come back; a USB one fails at once while it is
  /// unplugged, so a pipe waiting to reconnect tries again when its device
  /// arrives here, not at the end of its backoff.
  Stream<RadioDevice> get arrivals;

  /// Whether the app can ask to turn Bluetooth on (Android); elsewhere
  /// (iOS) the user turns it on in Settings.
  bool get canTurnOnBluetooth;

  /// Asks the user to turn Bluetooth on (the OS asks for the nearby
  /// devices permission first); completes once it is on.
  Future<void> turnOnBluetooth();
}

/// Bluetooth is off: a scan or a connection over it needs it turned on.
class BluetoothOff implements Exception {
  const BluetoothOff();

  @override
  String toString() => 'Bluetooth is off';
}

/// [bytes] in pieces of at most [size]: what one write to a BLE
/// characteristic carries (the ATT MTU − 3).
List<Uint8List> chunks(Uint8List bytes, int size) => [
  for (var i = 0; i < bytes.length; i += size)
    Uint8List.sublistView(bytes, i, (i + size).clamp(0, bytes.length)),
];

/// Logs a step of reaching the radio's device: `radio: ` lines under the
/// `flutter` tag in logcat, beside the USB driver's `TycusUsb` ones.
void radioLog(String msg) => debugPrint('radio: $msg');

/// Runs [f], logging when it starts and how long it took, and its error.
Future<T> timed<T>(String what, Future<T> Function() f) async {
  final sw = Stopwatch()..start();
  radioLog('$what ...');
  try {
    final r = await f();
    radioLog('$what: done in ${sw.elapsedMilliseconds} ms');
    return r;
  } catch (e) {
    radioLog(
      '$what: failed in ${sw.elapsedMilliseconds} ms: ${errorDetail(e)}',
    );
    rethrow;
  }
}

/// What the pipe is doing, for the Connections page.
@immutable
class PipeState {
  const PipeState(this.phase, {this.error, this.device});

  final PipePhase phase;

  /// Why the last connection failed or ended, if it did.
  final String? error;

  /// The device's own name, as it gave it when last connected.
  final String? device;
}

enum PipePhase { stopped, connecting, connected, waiting }

/// The pipe between the node and one device: connects, attaches, and
/// reconnects after losing the device with a backoff of [minBackoff],
/// doubling to [maxBackoff], reset once a connection succeeds; or at once
/// when the device arrives ([RadioDevices.arrivals]).
///
/// While connected, it attaches the node's stream, and attaches again
/// whenever the node ends it (a failed try, or the radio stopped): the
/// node's own retry delay decides when it takes the stream. Losing the
/// device detaches it, which stops the radio.
class RadioPipe {
  RadioPipe(
    this._facade,
    this._devices,
    this.iface,
    this.device, {
    this.minBackoff = const Duration(seconds: 1),
    this.maxBackoff = const Duration(seconds: 30),
    Future<void> Function(Duration)? sleep,
  }) : _sleep = sleep ?? Future.delayed;

  final Facade _facade;
  final RadioDevices _devices;

  /// The radio interface it attaches to.
  final String iface;
  final RadioDevice device;
  final Duration minBackoff;
  final Duration maxBackoff;
  final Future<void> Function(Duration) _sleep;

  final state = ValueNotifier(const PipeState(PipePhase.stopped));
  bool _stopped = false;
  final _wake = Completer<void>();
  Completer<void>? _session;
  Future<void>? _run;

  /// The pipe in a log line.
  String get _tag => 'pipe $iface ${device.transport.name} ${device.id}';

  /// Starts connecting; it keeps on until [stop].
  void start() => _run ??= _loop();

  /// Stops: ends the connection and detaches the node's stream, or the
  /// connecting, or the wait to reconnect.
  Future<void> stop() async {
    radioLog('$_tag: stop (${state.value.phase.name})');
    _stopped = true;
    _end(_wake);
    _end(_session);
    await timed('$_tag: stop waits for its loop', () async => _run);
    state.value = const PipeState(PipePhase.stopped);
  }

  Future<void> _loop() async {
    var backoff = minBackoff;
    // Completed when the device arrives (is plugged in) during a round:
    // the wait to reconnect ends then.
    var arrived = Completer<void>();
    final arrivals = _devices.arrivals.where(device.arrivedAs).listen((_) {
      radioLog('$_tag: its device arrived');
      _end(arrived);
    });
    while (!_stopped) {
      arrived = Completer<void>();
      state.value = PipeState(
        PipePhase.connecting,
        error: state.value.error,
        device: state.value.device,
      );
      String? error;
      final sw = Stopwatch()..start();
      radioLog('$_tag: connecting');
      try {
        // A stop doesn't wait for a connection being made (pairing or a
        // permission prompt can take long): one made after it is closed.
        final connecting = _devices.connect(device);
        final link = await Future.any<RadioLink?>([
          connecting,
          _wake.future.then((_) => null),
        ]);
        if (link == null || _stopped) {
          radioLog(
            '$_tag: stopped while connecting, after '
            '${sw.elapsedMilliseconds} ms; a link made later is closed',
          );
          unawaited(
            connecting.then(
              (l) {
                radioLog('$_tag: closing a link made after the stop');
                return l.close();
              },
              onError: (Object e) =>
                  radioLog('$_tag: the connect left at the stop failed: $e'),
            ),
          );
          break;
        }
        radioLog('$_tag: connected in ${sw.elapsedMilliseconds} ms');
        backoff = minBackoff;
        state.value = PipeState(
          PipePhase.connected,
          device: link.name.isEmpty ? null : link.name,
        );
        error = await _connected(link);
        radioLog('$_tag: connection ended: ${error ?? '(stopped)'}');
      } catch (e) {
        error = errorDetail(e);
        radioLog(
          '$_tag: connecting failed in ${sw.elapsedMilliseconds} ms: $error',
        );
      }
      if (_stopped) break;
      state.value = PipeState(
        PipePhase.waiting,
        error: error,
        device: state.value.device,
      );
      radioLog('$_tag: waiting ${backoff.inMilliseconds} ms');
      await Future.any([_sleep(backoff), _wake.future, arrived.future]);
      backoff = backoff * 2 > maxBackoff ? maxBackoff : backoff * 2;
    }
    await arrivals.cancel();
    radioLog('$_tag: loop ended');
  }

  /// Runs the pipe over [link] until the device is lost (or [stop]); the
  /// reason it ended, if there is one to show.
  Future<String?> _connected(RadioLink link) async {
    final done = _session = Completer<void>();
    String? why;
    void end(String reason) {
      why ??= reason;
      _end(done);
    }

    _Pusher? push;
    Future<void>? detaching;
    Future<void> detach() {
      final drain = push?.stop();
      push = null;
      return detaching ??= () async {
        await _detach();
        // A push is addressed by interface name. It must finish before
        // the same name can receive bytes for a new attachment.
        await drain;
      }();
    }

    final input = link.input.listen(
      (b) => push?.add(b),
      onError: (Object e) => end('the device: ${errorDetail(e)}'),
      onDone: () => end('the device disconnected'),
    );
    StreamSubscription<Uint8List>? out;
    void attach() {
      if (done.isCompleted) return;
      detaching = null;
      push = _Pusher(
        _facade,
        iface,
        () => end('the radio input buffer is full'),
      );
      late final StreamSubscription<Uint8List> sub;
      sub = out = _facade
          .radioAttach(iface)
          .listen(
            (b) {
              // One write at a time, in order: the stream waits meanwhile.
              sub.pause();
              link
                  .write(b)
                  .then(
                    (_) => sub.resume(),
                    onError: (Object e) =>
                        end('writing to the device: ${errorDetail(e)}'),
                  );
            },
            onError: (Object e) => end(errorDetail(e)),
            // The node ended this attachment: detach, then attach again.
            onDone: () async {
              if (done.isCompleted) return;
              await detach();
              attach();
            },
            cancelOnError: true,
          );
    }

    attach();
    await done.future;
    radioLog('$_tag: ending the connection: ${why ?? '(stopped)'}');
    // Detach first: the node's stream ends only when its thread stops,
    // which detaching asks for at once. A cancel before it waits for the
    // node's next frame to the radio, minutes apart (seen: 162 s).
    await timed('$_tag: detach', detach);
    await timed('$_tag: cancel the node stream', () async => out?.cancel());
    await timed('$_tag: cancel the device input', input.cancel);
    try {
      await timed('$_tag: close the link', link.close);
    } catch (_) {
      // Already gone.
    }
    return why;
  }

  static void _end(Completer<void>? c) {
    if (c != null && !c.isCompleted) c.complete();
  }

  Future<void> _detach() async {
    try {
      await _facade.radioDetach(iface);
    } catch (_) {
      // Nothing was attached.
    }
  }
}

/// Maximum bytes buffered on the app's side of a radio input stream.
const maxRadioInputBytes = 64 * 1024;

/// The device's bytes to `radioPush`, one call at a time and in order:
/// the bridge may run concurrent calls in any order. Bytes that arrive
/// while a call runs go together in the next. A push with nothing
/// attached (between attachments) is dropped, as the node restarts the
/// radio on the next attachment anyway.
class _Pusher {
  _Pusher(this._facade, this._iface, this._onOverflow);

  final Facade _facade;
  final String _iface;
  final void Function() _onOverflow;
  final _pending = BytesBuilder(copy: false);
  Future<void>? _draining;
  int _inFlight = 0;
  bool _stopped = false;

  void add(Uint8List b) {
    if (_stopped || b.isEmpty) return;
    if (b.length > maxRadioInputBytes - _inFlight - _pending.length) {
      stop();
      _onOverflow();
      return;
    }
    _pending.add(b);
    if (_inFlight == 0) _draining = _drain();
  }

  Future<void>? stop() {
    _stopped = true;
    _pending.clear();
    return _draining;
  }

  Future<void> _drain() async {
    while (_pending.isNotEmpty) {
      final bytes = _pending.takeBytes();
      _inFlight = bytes.length;
      try {
        await _facade.radioPush(_iface, bytes);
      } catch (_) {
        // Not attached: dropped.
      }
    }
    _inFlight = 0;
  }
}

/// The saved interfaces (results/saved_interfaces.md §1), and a pipe to
/// the device of each radio interface that is on. Every change to them
/// goes through here, one at a time, so the pipes follow the list.
class RadioControl extends ChangeNotifier {
  RadioControl(this._facade, this._devices);

  final Facade _facade;
  final RadioDevices _devices;
  final _pipes = <String, RadioPipe>{};
  Future<void> _last = Future.value();

  RadioDevices get devices => _devices;

  /// The saved interfaces, once read; null before.
  List<InterfaceConfig>? interfaces;

  /// Why they couldn't be read, the last time they were.
  Object? error;

  /// Interface [name]'s saved configuration, if it has one.
  InterfaceConfig? config(String name) =>
      interfaces?.where((i) => i.name == name).firstOrNull;

  /// The pipe to interface [name]'s device, while it is on.
  RadioPipe? pipe(String name) => _pipes[name];

  /// Reads the saved interfaces and runs a pipe for each radio that is on:
  /// after the node starts.
  Future<void> refresh() => _serial(_reload);

  /// Stops every active radio pipe and clears cached interface configs: before
  /// stopping or switching the node in this process.
  Future<void> stopAll() => _serial(() async {
    radioLog('stopAll (${_pipes.length} pipes)');
    for (final name in [..._pipes.keys]) {
      await _stop(name);
    }
    interfaces = null;
    error = null;
    notifyListeners();
  });

  /// Adds a radio interface (its pipe connects at once), then reads the
  /// list again; app-core's error if it refuses.
  Future<InterfaceConfig> add(
    String name,
    Transport transport,
    String device,
    String medium,
    int txp,
    int? addr,
  ) => _serial(() async {
    radioLog('add $name ${transport.name}:$device on $medium');
    try {
      return await _facade.interfaceAdd(
        name,
        transport,
        device,
        medium,
        txp,
        addr,
      );
    } finally {
      await _reload();
    }
  });

  /// Sets interface [name] to [s], in one change. Turned off, its pipe
  /// stops first, so it doesn't attach again to an interface that is off.
  Future<InterfaceConfig> set(String name, InterfaceSettings s) =>
      _serial(() async {
        radioLog('set $name (on: ${s.on_})');
        if (!s.on_) await _stop(name);
        try {
          return await _facade.interfaceSet(name, s);
        } finally {
          await _reload();
        }
      });

  /// Removes interface [name]: its pipe detaches first (the order #106
  /// set), then the node removes it. Refused (it alone reaches a neighbor
  /// messages are owed to), its pipe starts again.
  Future<void> remove(String name) => _serial(() async {
    radioLog('remove $name');
    await _stop(name);
    try {
      await _facade.interfaceRemove(name);
    } finally {
      await _reload();
    }
  });

  Future<T> _serial<T>(Future<T> Function() f) {
    final r = _last.then((_) => f());
    _last = r.then((_) {}, onError: (_) {});
    return r;
  }

  Future<void> _stop(String name) async {
    final p = _pipes.remove(name);
    if (p == null) return;
    notifyListeners();
    await timed('stop the pipe of $name', p.stop);
  }

  /// Reads the list, then starts the pipes it wants and stops the rest.
  Future<void> _reload() async {
    final List<InterfaceConfig> list;
    try {
      list = await _facade.interfaces();
    } catch (e) {
      radioLog('interfaces: ${errorDetail(e)}');
      error = e;
      notifyListeners();
      return;
    }
    interfaces = list;
    error = null;
    final want = {
      for (final i in list)
        if (i.rnode case final r? when r.on_)
          i.name: RadioDevice(r.transport, r.device, ''),
    };
    for (final MapEntry(key: name, value: p) in [..._pipes.entries]) {
      if (want[name] != p.device) await _stop(name);
    }
    for (final MapEntry(key: name, value: d) in want.entries) {
      if (_pipes.containsKey(name)) continue;
      radioLog('starting a pipe for $name to ${d.transport.name}:${d.id}');
      _pipes[name] = RadioPipe(_facade, _devices, name, d)..start();
    }
    notifyListeners();
  }
}
