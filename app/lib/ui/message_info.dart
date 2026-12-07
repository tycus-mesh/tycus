import 'package:flutter/material.dart';

import '../facade.dart';
import '../media.dart';
import 'common.dart';
import 'theme.dart';

/// Human-readable hop count from the `net` v5 header (`hops == 0` at origin,
/// incremented by each relay).
String hopLabel(int hops) {
  if (hops <= 0) return 'Direct (1 hop)';
  final total = hops + 1;
  return '$total hops (${countText(hops, 'relay')})';
}

/// Human-readable transit holding time from the `net` v5 `age_ms` header.
String transitAgeText(int ageMs) {
  if (ageMs < 1000) return '< 1 s';
  if (ageMs < 60000) return '${(ageMs / 1000).toStringAsFixed(1)} s';
  if (ageMs < 3600000) {
    final m = ageMs ~/ 60000;
    final s = (ageMs % 60000) ~/ 1000;
    return s == 0 ? '${m}m' : '${m}m ${s}s';
  }
  final h = ageMs ~/ 3600000;
  final m = (ageMs % 3600000) ~/ 60000;
  return m == 0 ? '${h}h' : '${h}h ${m}m';
}

/// Human-readable LoRa last-hop signal line, or null when neither reading is
/// present.
String? signalText(int? rssiDbm, int? snrQdb) {
  final parts = <String>[
    if (rssiDbm != null) 'RSSI $rssiDbm dBm',
    if (snrQdb != null) () {
      final db = snrQdb / 4.0;
      final sign = db >= 0 ? '+' : '';
      return 'SNR $sign${db.toStringAsFixed(1)} dB';
    }(),
  ];
  return parts.isEmpty ? null : parts.join(' · ');
}

/// Human-readable transport name.
String transportLabel(DeliveryTransport t) => switch (t) {
  DeliveryTransport.quic => 'QUIC',
  DeliveryTransport.lora => 'LoRa',
};

/// Full local date and time with seconds, e.g. "Today, 14:05:09".
String fullTimeText(DateTime t, DateTime now, {required bool h24}) {
  final mm = t.minute.toString().padLeft(2, '0');
  final ss = t.second.toString().padLeft(2, '0');
  final clock = h24
      ? '${t.hour.toString().padLeft(2, '0')}:$mm:$ss'
      : '${t.hour % 12 == 0 ? 12 : t.hour % 12}:$mm:$ss '
            '${t.hour < 12 ? 'AM' : 'PM'}';
  return '${dayLabel(t, now)}, $clock';
}

/// Compact byte size for attachment details.
String byteSizeText(int bytes) {
  if (bytes < 1024) return '$bytes B';
  if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
  return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
}

/// Detailed outgoing delivery status label for the Message info sheet.
String outgoingStatusText(String? delivery, int? attempts) {
  final base = switch (delivery) {
    'sent' => 'Sent to the group',
    'pending' => 'Sending…',
    'delivered' => 'Delivered',
    'stored' => 'Stored on mailbox',
    'not_delivered' => 'Not delivered',
    _ => 'Sent to the group',
  };
  if (attempts != null && attempts > 1) {
    return '$base ($attempts attempts)';
  }
  return base;
}

/// A human name for node [id] from chat names or non-synthetic peer link names,
/// or null if only its hex ID is known.
String? _knownNodeName(
  String id,
  Map<String, String> names,
  List<Peer> peers,
) {
  final n = names[id];
  if (n != null && n.isNotEmpty) return n;
  for (final p in peers) {
    if (p.id == id && p.name.isNotEmpty && !p.name.contains(id)) {
      return p.name;
    }
  }
  return null;
}

/// Opens a modal bottom sheet displaying metadata for [message].
Future<void> showMessageInfoSheet(
  BuildContext context, {
  required Message message,
  required String senderLabel,
  required Map<String, String> names,
  required List<Peer> peers,
}) {
  return showModalBottomSheet<void>(
    context: context,
    showDragHandle: true,
    isScrollControlled: true,
    builder: (context) => _MessageInfoSheet(
      message: message,
      senderLabel: senderLabel,
      names: names,
      peers: peers,
    ),
  );
}

class _MessageInfoSheet extends StatelessWidget {
  const _MessageInfoSheet({
    required this.message,
    required this.senderLabel,
    required this.names,
    required this.peers,
  });

  final Message message;
  final String senderLabel;
  final Map<String, String> names;
  final List<Peer> peers;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final mono = monoStyle(context);
    final now = DateTime.now();
    final h24 = use24h(context);
    final live = message.meta?.live;
    final mailbox = message.meta?.mailbox;
    final att = message.attachment;

    return SafeArea(
      child: ConstrainedBox(
        constraints: BoxConstraints(
          maxHeight: MediaQuery.sizeOf(context).height * 0.8,
        ),
        child: SingleChildScrollView(
          padding: const EdgeInsets.only(bottom: Space.l),
          child: Column(
            key: const Key('message info sheet'),
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(
                  Space.l,
                  0,
                  Space.l,
                  Space.s,
                ),
                child: Text('Message info', style: theme.textTheme.titleMedium),
              ),
              ListTile(
                leading: const Icon(Icons.person_outline),
                title: const Text('From'),
                subtitle: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(senderLabel),
                    Text(message.from, style: mono),
                  ],
                ),
                trailing: IconButton(
                  tooltip: 'Copy sender ID',
                  icon: const Icon(Icons.copy),
                  onPressed: () => copyText(context, message.from, 'Device ID'),
                ),
              ),
              const Divider(height: 1),
              if (message.mine)
                ListTile(
                  leading: const Icon(Icons.send_outlined),
                  title: const Text('Delivery'),
                  subtitle: Text(
                    outgoingStatusText(message.delivery, message.attempts),
                  ),
                )
              else if (live != null) ...[
                ListTile(
                  leading: const Icon(Icons.route_outlined),
                  title: const Text('Hops'),
                  subtitle: Text(hopLabel(live.hops)),
                ),
                () {
                  final viaName = _knownNodeName(live.via, names, peers);
                  final viaHead = viaName != null
                      ? '${transportLabel(live.transport)} · $viaName'
                      : '${transportLabel(live.transport)} · ${shortId(live.via)}';
                  return ListTile(
                    leading: Icon(
                      live.transport == DeliveryTransport.lora
                          ? Icons.cell_tower
                          : Icons.lan_outlined,
                    ),
                    title: const Text('Received via'),
                    subtitle: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(viaHead),
                        Text(live.via, style: mono),
                      ],
                    ),
                    trailing: IconButton(
                      tooltip: 'Copy relay ID',
                      icon: const Icon(Icons.copy),
                      onPressed: () =>
                          copyText(context, live.via, 'Neighbor ID'),
                    ),
                  );
                }(),
                if (signalText(live.rssiDbm, live.snrQdb) case final sig?)
                  ListTile(
                    leading: const Icon(Icons.signal_cellular_alt),
                    title: const Text('Signal'),
                    subtitle: Text(sig),
                  ),
                ListTile(
                  leading: const Icon(Icons.timer_outlined),
                  title: const Text('Transit time'),
                  subtitle: Text(transitAgeText(live.ageMs)),
                ),
              ] else if (mailbox != null) ...[
                const ListTile(
                  leading: Icon(Icons.markunread_mailbox_outlined),
                  title: Text('Delivery'),
                  subtitle: Text('Pulled from mailbox'),
                ),
                () {
                  final mbName = _knownNodeName(mailbox.mailbox, names, peers);
                  return ListTile(
                    leading: const Icon(Icons.dns_outlined),
                    title: const Text('Mailbox'),
                    subtitle: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        if (mbName != null) Text(mbName),
                        Text(mailbox.mailbox, style: mono),
                      ],
                    ),
                    trailing: IconButton(
                      tooltip: 'Copy mailbox ID',
                      icon: const Icon(Icons.copy),
                      onPressed: () =>
                          copyText(context, mailbox.mailbox, 'Mailbox ID'),
                    ),
                  );
                }(),
              ] else
                const ListTile(
                  leading: Icon(Icons.info_outline),
                  title: Text('Delivery'),
                  subtitle: Text('No network metadata recorded'),
                ),
              const Divider(height: 1),
              ListTile(
                leading: const Icon(Icons.schedule),
                title: Text(message.mine ? 'Sent' : 'Received'),
                subtitle: Text(
                  fullTimeText(
                    localTime(message.atS.toInt()),
                    now,
                    h24: h24,
                  ),
                ),
              ),
              ListTile(
                leading: const Icon(Icons.tag),
                title: const Text('Message ID'),
                subtitle: Text(message.id, style: mono),
                trailing: IconButton(
                  tooltip: 'Copy message ID',
                  icon: const Icon(Icons.copy),
                  onPressed: () => copyText(context, message.id, 'Message ID'),
                ),
              ),
              if (att != null)
                ListTile(
                  leading: const Icon(Icons.attachment),
                  title: const Text('Attachment'),
                  subtitle: Text(
                    [
                      if (att.mime.isNotEmpty) att.mime,
                      if (att.width > 0 && att.height > 0)
                        '${att.width}×${att.height}',
                      if (att.durationMs > 0) formatDurationMs(att.durationMs),
                      byteSizeText(att.plaintextSize),
                    ].join(' · '),
                  ),
                ),
            ],
          ),
        ),
      ),
    );
  }
}
