import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../facade.dart';
import '../providers.dart';
import '../radio.dart';
import 'common.dart';
import 'theme.dart';

/// An interface's configuration area (results/saved_interfaces.md §5): a
/// radio's device, state and settings, every one editable, or a QUIC
/// interface, read-only. Settings apply at once, all in one change.
class InterfaceScreen extends ConsumerWidget {
  const InterfaceScreen(this.name, {super.key});

  final String name;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final control = ref.watch(radioControlProvider);
    return ListenableBuilder(
      listenable: control,
      builder: (context, _) {
        final c = control.config(name);
        if (c?.rnode case final r?) return _RadioArea(name, r);
        // The QUIC interface is the internet, as its row on Connections.
        return Scaffold(
          appBar: AppBar(title: Text(c?.quic == null ? name : 'Internet')),
          body: c?.quic == null
              ? const Padding(
                  padding: EdgeInsets.all(Space.l),
                  child: Text('Interface not found'),
                )
              : _QuicArea(name, c!.quic!),
        );
      },
    );
  }
}

/// Interface [name]'s state in the node's status, if it has one yet.
InterfaceStatus? interfaceStatus(Status? s, String name) =>
    s?.interfaces.where((i) => i.name == name).firstOrNull;

/// A radio interface's settings as saved, turned on or off.
InterfaceSettings savedSettings(RnodeConfig r, {required bool on}) =>
    InterfaceSettings(
      txp: r.txp,
      addr: r.addr,
      medium: r.medium.name,
      params: r.params,
      on_: on,
    );

/// A radio interface's state in a line: the saved on/off, the node's
/// state, and the pipe's (only the app knows it waits for the device).
String radioStateText(RnodeConfig c, RadioState? r, PipeState? p) {
  if (!c.on_) return 'Off';
  if (r != null && r.running) {
    final n = r.neighbors.length;
    return n == 0
        ? 'On · no one heard yet'
        : 'On · $n neighbor${n == 1 ? '' : 's'}';
  }
  final phase = p?.phase ?? PipePhase.connecting;
  if (phase == PipePhase.waiting && p?.error != null) {
    return 'Error: ${p!.error}';
  }
  if (phase != PipePhase.connected) return 'Waiting for device';
  if (r?.lastError case final e?) return 'Error: $e';
  return 'Starting';
}

/// [build] with the pipe's state, while there is a pipe.
Widget withPipe(
  RadioPipe? pipe,
  Widget Function(BuildContext context, PipeState? s) build,
) => pipe == null
    ? Builder(builder: (context) => build(context, null))
    : ValueListenableBuilder(
        valueListenable: pipe.state,
        builder: (context, s, _) => build(context, s),
      );

/// Turns radio interface [name] on or off, as saved otherwise. Turning it
/// on while another radio on its medium is on asks to switch to it: at
/// most one is on per medium (spec/app.md §8).
Future<void> setOn(
  BuildContext context,
  String name,
  RnodeConfig r,
  bool on,
) async {
  final control = ProviderScope.containerOf(
    context,
    listen: false,
  ).read(radioControlProvider);
  if (on) {
    if (radioOnWith(control, name, r.medium.name) case final other?) {
      await offerSwitch(context, 'Switch radios?', control, other, name, r);
      return;
    }
  }
  await busy(
    context,
    on ? 'Turning $name on' : 'Turning $name off',
    () => control.set(name, savedSettings(r, on: on)),
  );
}

/// The radio interface other than [name] that is on, on [medium], if one
/// is.
InterfaceConfig? radioOnWith(
  RadioControl control,
  String name,
  String medium,
) => control.interfaces
    ?.where(
      (i) =>
          i.name != name &&
          (i.rnode?.on_ ?? false) &&
          i.rnode!.medium.name == medium,
    )
    .firstOrNull;

/// Asks, under [title], to turn radio [other] off and [name] (saved as
/// [r]) on, both on one medium; once confirmed, does so, in that order.
Future<void> offerSwitch(
  BuildContext context,
  String title,
  RadioControl control,
  InterfaceConfig other,
  String name,
  RnodeConfig r,
) async {
  final sure = await showDialog<bool>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(title),
      content: Text(
        '${other.name} is on, on ${r.medium.name}. Turn it off and turn on '
        '$name?',
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: () => Navigator.of(context).pop(true),
          child: const Text('Switch'),
        ),
      ],
    ),
  );
  if (sure != true || !context.mounted) return;
  await busy(context, 'Switching to $name', () async {
    await control.set(other.name, savedSettings(other.rnode!, on: false));
    await control.set(name, savedSettings(r, on: true));
  });
}

class _QuicArea extends ConsumerWidget {
  const _QuicArea(this.name, this.q);

  final String name;
  final QuicConfig q;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final s = interfaceStatus(ref.watch(statusProvider).value, name);
    final up = s?.quic?.linksUp ?? const [];
    return ListView(
      padding: const EdgeInsets.symmetric(vertical: Space.s),
      children: [
        const ListTile(
          leading: Icon(Icons.public),
          title: Text(
            'Connects over the internet. It is set up automatically when you '
            'join a network.',
          ),
        ),
        ListTile(
          leading: const Icon(Icons.link),
          title: const Text('Connections'),
          subtitle: Text(up.isEmpty ? 'None' : up.join(', ')),
        ),
      ],
    );
  }
}

class _RadioArea extends ConsumerWidget {
  const _RadioArea(this.name, this.r);

  final String name;
  final RnodeConfig r;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final control = ref.watch(radioControlProvider);
    final state = interfaceStatus(ref.watch(statusProvider).value, name)?.radio;
    final error = Theme.of(context).colorScheme.error;
    return Scaffold(
      appBar: AppBar(
        title: Text(name),
        actions: [
          Switch(
            key: const Key('on'),
            value: r.on_,
            onChanged: (v) => setOn(context, name, r, v),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.only(top: Space.s, bottom: Space.xl),
        keyboardDismissBehavior: ScrollViewKeyboardDismissBehavior.onDrag,
        children: [
          for (final c in state?.collisions ?? const <Collision>[])
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: Space.m),
              child: _CollisionBanner(c),
            ),
          const SectionHeading('Device'),
          withPipe(control.pipe(name), (context, p) {
            final what = r.transport.label;
            return ListTile(
              key: const Key('device'),
              leading: Icon(
                r.transport == Transport.ble ? Icons.bluetooth : Icons.usb,
              ),
              title: Text('${p?.device ?? r.device} ($what)'),
              subtitle: Text(_pipeText(p)),
            );
          }),
          const SectionHeading('Status'),
          withPipe(control.pipe(name), (context, p) {
            final neighbors = state?.neighbors ?? const <String>[];
            final lastError = state?.lastError ?? p?.error;
            return Column(
              children: [
                ListTile(
                  key: const Key('state'),
                  leading: const Icon(Icons.sensors),
                  title: Text(radioStateText(r, state, p)),
                ),
                ListTile(
                  key: const Key('neighbors'),
                  leading: const Icon(Icons.people_outline),
                  title: const Text('Neighbors'),
                  trailing: Text('${neighbors.length}'),
                  subtitle: neighbors.isEmpty
                      ? null
                      : Text(neighbors.join('\n'), style: monoStyle(context)),
                ),
                // Only when there is one.
                if (lastError != null)
                  ListTile(
                    key: const Key('last error'),
                    iconColor: error,
                    textColor: error,
                    leading: const Icon(Icons.error_outline),
                    title: const Text('Last error'),
                    subtitle: Text(lastError),
                  ),
              ],
            );
          }),
          const SectionHeading('Settings'),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: Space.l),
            // Keyed: a banner coming or going above keeps its state.
            child: _Settings(name, r, key: ValueKey('settings $name')),
          ),
          const SizedBox(height: Space.xl),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: Space.l),
            child: Align(
              alignment: Alignment.centerLeft,
              child: OutlinedButton.icon(
                key: const Key('remove'),
                style: OutlinedButton.styleFrom(
                  foregroundColor: error,
                  side: BorderSide(color: error),
                ),
                icon: const Icon(Icons.delete_outline),
                label: const Text('Remove interface'),
                onPressed: () => _remove(context, control),
              ),
            ),
          ),
        ],
      ),
    );
  }

  static String _pipeText(PipeState? p) {
    if (p == null) return 'Not connected (off)';
    final what = switch (p.phase) {
      PipePhase.stopped => 'Not connected',
      PipePhase.connecting => 'Connecting',
      PipePhase.connected => 'Connected',
      PipePhase.waiting => 'Not connected; trying again',
    };
    return p.error == null || p.phase == PipePhase.connected
        ? what
        : '$what (${p.error})';
  }

  /// Removes the interface once confirmed; the node's refusal is shown as
  /// it says it, with a way to turn the interface off instead.
  Future<void> _remove(BuildContext context, RadioControl control) async {
    final sure = await confirmDestructive(
      context,
      title: 'Remove $name?',
      body:
          'Its device and settings are forgotten. To keep them, turn it off '
          'instead.',
      action: 'Remove',
    );
    if (!sure || !context.mounted) return;
    Object? refused;
    await busy(context, 'Removing $name', () async {
      try {
        await control.remove(name);
      } catch (e) {
        refused = e;
      }
    });
    if (!context.mounted) return;
    if (refused == null) {
      Navigator.of(context).pop();
      return;
    }
    final off = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Not removed'),
        content: Text(errorText(refused!)),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(false),
            child: const Text('Close'),
          ),
          if (r.on_)
            FilledButton(
              onPressed: () => Navigator.of(context).pop(true),
              child: const Text('Turn off'),
            ),
        ],
      ),
    );
    if (off == true && context.mounted) await setOn(context, name, r, false);
  }
}

/// Another node uses this radio's address on its medium.
class _CollisionBanner extends StatelessWidget {
  const _CollisionBanner(this.c);

  final Collision c;

  @override
  Widget build(BuildContext context) => Card(
    key: const Key('collision'),
    color: Theme.of(context).colorScheme.errorContainer,
    child: Padding(
      padding: const EdgeInsets.all(Space.m),
      child: Text(
        'Address in use: device ${shortId(c.node)} uses this radio\'s '
        'address too (heard ${c.hellos} times). One of the two must change '
        'it: edit the address below.',
        style: TextStyle(color: Theme.of(context).colorScheme.onErrorContainer),
      ),
    ),
  );
}

/// The radio parameters, each pre-filled from the medium unless the
/// interface overrides it (spec/enroll.md §4, Overrides).
enum Param {
  freq('Frequency', 'Hz'),
  bw('Bandwidth', 'Hz'),
  sf('Spreading factor', null),
  cr('Coding rate 4/', null),
  duty('Duty cycle', '%');

  const Param(this.label, this.unit);
  final String label;
  final String? unit;

  /// Its value in [m], as its field shows it.
  String of(Medium m) => switch (this) {
    freq => '${m.frequencyHz}',
    bw => '${m.bandwidthHz}',
    sf => '${m.spreadingFactor}',
    cr => '${m.codingRate}',
    duty => percent(m.duty),
  };

  /// Its value in [p], as its field shows it.
  String ofParams(RadioParams p) => switch (this) {
    freq => '${p.frequencyHz}',
    bw => '${p.bandwidthHz}',
    sf => '${p.spreadingFactor}',
    cr => '${p.codingRate}',
    duty => percent(p.duty),
  };
}

/// A duty fraction in percent, to the 1/10,000 the node keeps.
String percent(double f) => (f * 100).toStringAsFixed(2);

/// Medium, transmit power, address and the radio parameters: edited here,
/// saved together.
class _Settings extends ConsumerStatefulWidget {
  const _Settings(this.name, this.r, {super.key});

  final String name;
  final RnodeConfig r;

  @override
  ConsumerState<_Settings> createState() => _SettingsState();
}

class _SettingsState extends ConsumerState<_Settings> {
  late Medium _medium = widget.r.medium;
  late final _txp = TextEditingController(text: '${widget.r.txp}');
  late final _addr = TextEditingController(text: '${widget.r.addr}');
  late final _params = {
    for (final p in Param.values)
      p: TextEditingController(text: p.ofParams(widget.r.params))
        ..addListener(_changed),
  };

  void _changed() => setState(() {});

  /// How [p] differs from the network settings [m], a line each.
  static List<String> _changes(RadioParams p, Medium m) => [
    if (p.frequencyHz != m.frequencyHz)
      'Frequency ${p.frequencyHz} Hz instead of ${m.frequencyHz}',
    if (p.bandwidthHz != m.bandwidthHz)
      'Bandwidth ${p.bandwidthHz} Hz instead of ${m.bandwidthHz}',
    if (p.spreadingFactor != m.spreadingFactor)
      'Spreading factor ${p.spreadingFactor} instead of '
          '${m.spreadingFactor}',
    if (p.codingRate != m.codingRate)
      'Coding rate 4/${p.codingRate} instead of 4/${m.codingRate}',
    if (p.duty > m.duty)
      'Duty cycle ${percent(p.duty)} % instead of ${percent(m.duty)} %: '
          'above '
          'the network\'s, which is the legal limit where it runs',
    if (p.duty < m.duty)
      'Duty cycle ${percent(p.duty)} % instead of ${percent(m.duty)} %',
  ];

  /// Whether to save [p], which differs from the network settings [m]:
  /// asked once, listing what differs. A warning, not a block.
  Future<bool> _confirm(RadioParams p, Medium m) async {
    final changes = _changes(p, m);
    if (changes.isEmpty) return true;
    final unheard =
        p.frequencyHz != m.frequencyHz ||
        p.bandwidthHz != m.bandwidthHz ||
        p.spreadingFactor != m.spreadingFactor ||
        p.codingRate != m.codingRate;
    final sure = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Not the network settings'),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('Different from the network settings (${m.name}):'),
              for (final c in changes) Text('• $c'),
              if (unheard) ...[
                const SizedBox(height: 8),
                Text(
                  'This radio won\'t hear radios on the network settings '
                  '(${m.name}), and they won\'t hear it, unless they use the '
                  'same.',
                ),
              ],
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(context).pop(true),
            child: const Text('Save anyway'),
          ),
        ],
      ),
    );
    return sure == true;
  }

  @override
  void dispose() {
    _txp.dispose();
    _addr.dispose();
    for (final c in _params.values) {
      c.dispose();
    }
    super.dispose();
  }

  bool _differs(Param p) => _params[p]!.text.trim() != p.of(_medium);

  /// Every parameter as the medium has it.
  void _fill(Medium m) {
    for (final p in Param.values) {
      _params[p]!.text = p.of(m);
    }
  }

  void _snack(String text) =>
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));

  Future<void> _save() async {
    // Done typing: the progress dialog would hand the focus back to the
    // field, and the keyboard with it.
    FocusManager.instance.primaryFocus?.unfocus();
    int? whole(TextEditingController c) => int.tryParse(c.text.trim());
    final txp = whole(_txp);
    final addr = whole(_addr);
    final ints = {
      for (final p in Param.values)
        if (p != Param.duty) p: whole(_params[p]!),
    };
    final duty = double.tryParse(_params[Param.duty]!.text.trim());
    if (txp == null || txp > 255) {
      return _snack('Transmit power: a whole number of dBm');
    }
    if (addr == null || addr > 0xffff) {
      return _snack('Address: a whole number from 0 to 65535');
    }
    // Within what the bridge carries (u32 Hz, u8 otherwise): beyond, it
    // would keep only the low bits. app-core checks the real ranges.
    for (final MapEntry(key: p, value: v) in ints.entries) {
      final most = p == Param.freq || p == Param.bw ? 0xffffffff : 0xff;
      if (v == null || v > most) {
        return _snack('${p.label}: a whole number up to $most');
      }
    }
    if (duty == null) return _snack('Duty cycle: a percentage');
    final m = _medium;
    final params = RadioParams(
      frequencyHz: ints[Param.freq]!,
      bandwidthHz: ints[Param.bw]!,
      spreadingFactor: ints[Param.sf]!,
      codingRate: ints[Param.cr]!,
      // The network's own, exactly, where the field shows it or a value
      // equal to it ("1" for "1.00"): no override from rounding.
      duty: _differs(Param.duty) && (duty / 100 - m.duty).abs() > 1e-9
          ? duty / 100
          : m.duty,
    );
    if (!await _confirm(params, m) || !mounted) return;
    final saved = await busy(
      context,
      'Saving',
      () => ref
          .read(radioControlProvider)
          .set(
            widget.name,
            InterfaceSettings(
              txp: txp,
              addr: addr,
              medium: m.name,
              params: params,
              on_: widget.r.on_,
            ),
          ),
    );
    // Back to Connections: the list shows what was saved.
    if (saved && mounted) Navigator.of(context).pop();
  }

  @override
  Widget build(BuildContext context) {
    final m = _medium;
    final media = ref.watch(radioMediaProvider).value ?? [widget.r.medium];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        DropdownButtonFormField<String>(
          key: const Key('medium'),
          initialValue: m.name,
          isExpanded: true,
          decoration: const InputDecoration(labelText: 'Network settings'),
          items: [
            for (final x in media)
              DropdownMenuItem(value: x.name, child: Text(x.name)),
          ],
          // A new medium: its parameters, before anything is saved.
          onChanged: (v) {
            final x = media.where((x) => x.name == v).firstOrNull;
            if (x == null) return;
            setState(() => _medium = x);
            _fill(x);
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
                '0 to 65535; no two radios on the same network settings may '
                'share one',
          ),
        ),
        const SizedBox(height: Space.s),
        // Collapsed while they are the network's: most never change them.
        // The fields' text lives here, so collapsing loses nothing.
        ExpansionTile(
          key: const Key('params'),
          initiallyExpanded: widget.r.overridden,
          tilePadding: EdgeInsets.zero,
          childrenPadding: EdgeInsets.zero,
          shape: const Border(),
          collapsedShape: const Border(),
          title: const Text('Radio parameters'),
          subtitle: Text(
            Param.values.any(_differs)
                ? 'Custom values'
                : 'As the network settings',
          ),
          children: [
            for (final p in Param.values)
              TextField(
                key: Key('param-${p.name}'),
                controller: _params[p],
                keyboardType: p == Param.duty
                    ? const TextInputType.numberWithOptions(decimal: true)
                    : TextInputType.number,
                inputFormatters: [
                  p == Param.duty
                      ? FilteringTextInputFormatter.allow(RegExp(r'[0-9.]'))
                      : FilteringTextInputFormatter.digitsOnly,
                ],
                decoration: InputDecoration(
                  labelText: p.label,
                  suffixText: p.unit,
                ),
              ),
          ],
        ),
        const SizedBox(height: Space.s),
        Row(
          children: [
            TextButton(
              onPressed: Param.values.any(_differs)
                  ? () => _fill(_medium)
                  : null,
              child: const Text('Reset to network settings'),
            ),
            const Spacer(),
            FilledButton(onPressed: _save, child: const Text('Save')),
          ],
        ),
      ],
    );
  }
}
