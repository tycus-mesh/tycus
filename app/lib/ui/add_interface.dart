import 'dart:math';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../facade.dart';
import '../providers.dart';
import '../radio.dart';
import 'common.dart';
import 'radio_screen.dart';

/// The Add interface choice for [t].
String addTitle(Transport t) => switch (t) {
  Transport.ble => 'RNode over Bluetooth',
  // Offered only on Android (RadioDevices.transports), so not said.
  Transport.usb => 'RNode over USB',
};

/// A name for an interface on device [device] over [t], from the device's
/// own name ("RNode 903D" over Bluetooth: `rnode-903d-ble`), and none of
/// [taken]. Interface names are letters, digits, `-` and `_`, starting with
/// a letter, at most 32 long.
String defaultName(String device, Transport t, Iterable<String> taken) {
  var base = device
      .toLowerCase()
      .replaceAll(RegExp('[^a-z0-9]+'), '-')
      .replaceAll(RegExp(r'^-+|-+$'), '');
  if (!base.startsWith(RegExp('[a-z]'))) {
    base = base.isEmpty ? 'rnode' : 'rnode-$base';
  }
  final end = '-${t.name}';
  base = base.substring(0, min(base.length, 32 - end.length - 3));
  var name = '$base$end';
  for (var i = 2; taken.contains(name); i++) {
    name = '$base-$i$end';
  }
  return name;
}

/// Adding an RNode over [transport] (results/saved_interfaces.md §5): find
/// it and pick it once (the OS pairs it, or asks for USB permission), then
/// name it and set its network settings, power and address. The binding is saved
/// with the interface, so it is never searched for again.
class AddInterfaceScreen extends ConsumerStatefulWidget {
  const AddInterfaceScreen(this.transport, {super.key});

  final Transport transport;

  @override
  ConsumerState<AddInterfaceScreen> createState() => _AddState();
}

class _AddState extends ConsumerState<AddInterfaceScreen> {
  Stream<List<RadioDevice>>? _scan;

  /// Each scan's number: its results start empty, not with the last one's.
  int _scans = 0;
  RadioDevice? _picked;
  String? _binding;

  static const _bleHelp =
      'Turn on the RNode\'s Bluetooth (press its button), then scan. If it '
      'asks for a code, it\'s on the RNode\'s screen; if it has none, see '
      'below. One phone or computer at a time can use it.';
  static const _bleCli =
      'Or from a computer: rnodeconf -b turns Bluetooth on; rnodeconf -p '
      'opens pairing for 35 s and, on an RNode without a screen, shows the '
      'code.';
  static const _usbHelp =
      'Plug the RNode in with a USB-OTG cable, and allow the app to use it.';
  static const _twice =
      'Added over both Bluetooth and USB, one RNode is two interfaces that '
      'fight over one radio: keep only one of the two on.';

  RadioDevices get _devices => ref.read(radioControlProvider).devices;

  @override
  void initState() {
    super.initState();
    _scan = _devices.scan(widget.transport);
  }

  void _rescan() => setState(() {
    _scans++;
    _scan = _devices.scan(widget.transport);
  });

  Future<void> _pick(RadioDevice d) async {
    setState(() => _scan = null);
    String? binding;
    await busy(
      context,
      widget.transport == Transport.ble
          ? 'Pairing with ${d.name.isEmpty ? d.id : d.name}'
          : 'Asking to use ${d.name.isEmpty ? d.id : d.name}',
      () async => binding = await _devices.bind(d),
    );
    if (!mounted) return;
    if (binding == null) return _rescan();
    setState(() {
      _picked = d;
      _binding = binding;
    });
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: Text('Add ${addTitle(widget.transport)}')),
    body: ListView(
      padding: const EdgeInsets.all(16),
      keyboardDismissBehavior: ScrollViewKeyboardDismissBehavior.onDrag,
      children: _binding == null
          ? _find(context)
          : [
              _Form(
                widget.transport,
                _picked!,
                _binding!,
                key: const ValueKey('form'),
              ),
            ],
    ),
  );

  List<Widget> _find(BuildContext context) => [
    Text(widget.transport == Transport.ble ? _bleHelp : _usbHelp),
    if (widget.transport == Transport.ble) ...[
      const SizedBox(height: 4),
      Text(
        _bleCli,
        style: Theme.of(context).textTheme.bodySmall
            ?.copyWith(color: Theme.of(context).colorScheme.onSurfaceVariant),
      ),
    ],
    const SizedBox(height: 8),
    const Text(_twice),
    Align(
      alignment: Alignment.centerRight,
      child: OutlinedButton(
        onPressed: _rescan,
        child: const Text('Scan again'),
      ),
    ),
    if (_scan != null)
      StreamBuilder<List<RadioDevice>>(
        key: ValueKey(_scans),
        stream: _scan,
        builder: (context, snap) => Column(
          children: [
            if (snap.connectionState != ConnectionState.done)
              const LinearProgressIndicator(),
            if (snap.hasError) _scanError(snap.error!),
            if (snap.connectionState == ConnectionState.done &&
                (snap.data?.isEmpty ?? true) &&
                !snap.hasError)
              // Scan again is the button above.
              EmptyState(
                key: const Key('none found'),
                icon: widget.transport == Transport.ble
                    ? Icons.bluetooth_searching
                    : Icons.usb,
                title: 'No radios found',
                body: widget.transport == Transport.ble
                    ? 'Make sure the RNode is on and its Bluetooth is '
                          'enabled, then scan again.'
                    : 'Plug the RNode in with a USB cable, then scan again.',
              ),
            for (final d in snap.data ?? const <RadioDevice>[])
              ListTile(
                title: Text(d.name.isEmpty ? d.id : d.name),
                subtitle: Text(d.id),
                trailing: const Icon(Icons.chevron_right),
                onTap: () => _pick(d),
              ),
          ],
        ),
      ),
  ];

  /// Why a scan failed; Bluetooth off, plainly, with a way to turn it on
  /// where the app can ask (Android).
  Widget _scanError(Object e) {
    if (e is! BluetoothOff) {
      return ErrorState(e, title: "Couldn't scan", onRetry: _rescan);
    }
    final devices = _devices;
    if (!devices.canTurnOnBluetooth) {
      return const ListTile(
        contentPadding: EdgeInsets.zero,
        title: Text('Bluetooth is off: turn it on in Settings.'),
      );
    }
    return ListTile(
      contentPadding: EdgeInsets.zero,
      title: const Text('Bluetooth is off.'),
      trailing: TextButton(
        onPressed: () async {
          final on = await busy(
            context,
            'Turning Bluetooth on',
            devices.turnOnBluetooth,
          );
          if (on && mounted) _rescan();
        },
        child: const Text('Turn on'),
      ),
    );
  }
}

/// The picked device's interface: name, network settings, power and
/// address.
class _Form extends ConsumerStatefulWidget {
  const _Form(this.transport, this.device, this.binding, {super.key});

  final Transport transport;
  final RadioDevice device;
  final String binding;

  @override
  ConsumerState<_Form> createState() => _FormState();
}

class _FormState extends ConsumerState<_Form> {
  late final _name = TextEditingController(
    text: defaultName(
      widget.device.name,
      widget.transport,
      ref.read(radioControlProvider).interfaces?.map((i) => i.name) ?? const [],
    ),
  );
  // 0 dBm until the user sets it: a higher power is the user's choice.
  final _txp = TextEditingController(text: '0');
  final _addr = TextEditingController();
  String? _medium;

  @override
  void initState() {
    super.initState();
    ref.read(radioMediaProvider.future).then((media) {
      if (media.isNotEmpty && mounted) _suggest(_medium ?? media.first.name);
    }, onError: (_) {});
  }

  /// Fills in the address app-core would choose on [medium] (still
  /// editable).
  Future<void> _suggest(String medium) async {
    try {
      final a = await ref.read(facadeProvider).suggestAddr(medium);
      // Dropped if another choice was made meanwhile: its own call fills.
      if (mounted && (_medium ?? medium) == medium) _addr.text = '$a';
    } catch (_) {
      // Left empty: app-core chooses one at Add.
    }
  }

  @override
  void dispose() {
    _name.dispose();
    _txp.dispose();
    _addr.dispose();
    super.dispose();
  }

  void _snack(String text) =>
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));

  Future<void> _add(List<Medium> media) async {
    FocusManager.instance.primaryFocus?.unfocus();
    final txp = int.tryParse(_txp.text.trim());
    if (txp == null || txp > 255) {
      return _snack('Transmit power: a whole number of dBm');
    }
    final a = _addr.text.trim();
    final addr = a.isEmpty ? null : int.tryParse(a);
    if (a.isNotEmpty && (addr == null || addr > 0xffff)) {
      return _snack('Address: a whole number from 0 to 65535, or empty');
    }
    // With no medium held, app-core says what to do first.
    final medium = _medium ?? media.firstOrNull?.name ?? '';
    final nav = Navigator.of(context);
    final messenger = ScaffoldMessenger.of(context);
    final control = ref.read(radioControlProvider);
    InterfaceConfig? added;
    final ok = await busy(context, 'Adding', () async {
      try {
        added = await control.add(
          _name.text.trim(),
          widget.transport,
          widget.binding,
          medium,
          txp,
          addr,
        );
      } on AppError catch (e) {
        // Here "not joined" also means the network has no radio settings.
        if (e.kind != ErrorKind.notJoined) rethrow;
        throw const AppError(
          kind: ErrorKind.other,
          detail: 'Join a network that has radio settings first.',
        );
      }
    });
    if (!ok) return;
    // Saved off: another radio on its medium is on (one on per medium).
    if (added?.rnode case final r? when !r.on_ && mounted) {
      final name = added!.name;
      if (radioOnWith(control, name, r.medium.name) case final other?) {
        await offerSwitch(
          context,
          'Switch to it now?',
          control,
          other,
          name,
          r,
        );
      } else {
        messenger.showSnackBar(
          const SnackBar(content: Text('Saved, turned off')),
        );
      }
    }
    // Gone already if a notification tap opened a conversation meanwhile.
    if (mounted) nav.pop();
  }

  @override
  Widget build(BuildContext context) {
    final media = ref.watch(radioMediaProvider).value ?? const <Medium>[];
    final d = widget.device;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        ListTile(
          contentPadding: EdgeInsets.zero,
          leading: Icon(
            widget.transport == Transport.ble ? Icons.bluetooth : Icons.usb,
          ),
          title: Text(d.name.isEmpty ? widget.binding : d.name),
          subtitle: Text(widget.binding),
        ),
        TextField(
          key: const Key('name'),
          controller: _name,
          decoration: const InputDecoration(
            labelText: 'Name',
            helperText: "Can't be changed once added",
          ),
        ),
        if (media.isEmpty)
          const Padding(
            padding: EdgeInsets.symmetric(vertical: 12),
            child: Text('Network settings: none yet. Join a network first.'),
          )
        else
          DropdownButtonFormField<String>(
            key: const Key('medium'),
            initialValue: _medium ?? media.first.name,
            isExpanded: true,
            decoration: const InputDecoration(labelText: 'Network settings'),
            items: [
              for (final m in media)
                DropdownMenuItem(value: m.name, child: Text(m.name)),
            ],
            onChanged: (v) {
              setState(() => _medium = v);
              if (v != null) _suggest(v);
            },
          ),
        TextField(
          key: const Key('txp'),
          controller: _txp,
          keyboardType: TextInputType.number,
          inputFormatters: [FilteringTextInputFormatter.digitsOnly],
          decoration: const InputDecoration(
            labelText: 'Transmit power',
            suffixText: 'dBm',
            helperText: 'Within what the band and the RNode allow',
          ),
        ),
        TextField(
          key: const Key('addr'),
          controller: _addr,
          keyboardType: TextInputType.number,
          inputFormatters: [FilteringTextInputFormatter.digitsOnly],
          decoration: const InputDecoration(
            labelText: 'Address',
            helperText:
                'Based on the Device ID, or a free one if another '
                'radio is saved on the same network settings',
          ),
        ),
        const SizedBox(height: 16),
        Row(
          mainAxisAlignment: MainAxisAlignment.end,
          children: [
            TextButton(
              onPressed: () => Navigator.of(context).pop(),
              child: const Text('Cancel'),
            ),
            const SizedBox(width: 8),
            FilledButton(
              onPressed: () => _add(media),
              child: const Text('Add'),
            ),
          ],
        ),
      ],
    );
  }
}
