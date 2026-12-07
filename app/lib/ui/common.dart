import 'dart:io';
import 'dart:math';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

import '../facade.dart';
import 'theme.dart';

/// Whether this platform has a camera scanner (mobile_scanner).
final bool canScan = Platform.isAndroid || Platform.isIOS;

/// Runs [f] behind a modal progress dialog saying [label]; shows its error,
/// if any, in a snack bar. Whether it succeeded.
Future<bool> busy(
  BuildContext context,
  String label,
  Future<void> Function() f,
) async {
  final nav = Navigator.of(context);
  final messenger = ScaffoldMessenger.of(context);
  // Removed by itself, not by popping: a notification tap may have popped
  // it already, and opened another screen on top.
  final dialog = DialogRoute<void>(
    context: context,
    barrierDismissible: false,
    builder: (_) => PopScope(
      canPop: false,
      child: AlertDialog(
        content: Row(
          children: [
            const CircularProgressIndicator(),
            const SizedBox(width: 24),
            Expanded(child: Text(label)),
          ],
        ),
      ),
    ),
  );
  nav.push(dialog);
  try {
    await f();
    return true;
  } catch (e) {
    // The plain words, and app-core's own text under them where it says
    // more (a join can fail after enrolling, on the conversation part).
    final detail = errorDetail(e);
    messenger.showSnackBar(
      SnackBar(
        content: Text(
          detail == errorText(e) ? detail : '${errorText(e)}\n$detail',
        ),
      ),
    );
    return false;
  } finally {
    if (dialog.isActive) nav.removeRoute(dialog);
  }
}

/// The local time of [atS], Unix seconds.
DateTime localTime(int atS) => DateTime.fromMillisecondsSinceEpoch(atS * 1000);

/// Whether times read as 24-hour here: the device's setting, else the
/// locale's custom.
bool use24h(BuildContext context) =>
    hourFormat(
      of: MaterialLocalizations.of(context).timeOfDayFormat(
        alwaysUse24HourFormat: MediaQuery.alwaysUse24HourFormatOf(context),
      ),
    ) !=
    HourFormat.h;

const _weekdays = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const _months = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
];

/// The time of day of [t]: "14:05", or "2:05 PM" unless [h24].
String clockText(DateTime t, {required bool h24}) {
  final mm = t.minute.toString().padLeft(2, '0');
  if (h24) return '${t.hour.toString().padLeft(2, '0')}:$mm';
  final h = t.hour % 12 == 0 ? 12 : t.hour % 12;
  return '$h:$mm ${t.hour < 12 ? 'AM' : 'PM'}';
}

/// Calendar days from [t] to [now]: 0 the same day, 1 the day before;
/// negative when [t] is on a later day (a clock ahead).
int _daysBefore(DateTime t, DateTime now) => DateTime.utc(
  now.year,
  now.month,
  now.day,
).difference(DateTime.utc(t.year, t.month, t.day)).inDays;

/// "12 Nov", with the year when it isn't [now]'s.
String _date(DateTime t, DateTime now) =>
    '${t.day} ${_months[t.month - 1]}'
    '${t.year == now.year ? '' : ' ${t.year}'}';

/// When a conversation was last active, for the list: the time today,
/// "Yesterday", the weekday within a week, else the date.
String listTime(DateTime t, DateTime now, {required bool h24}) =>
    switch (_daysBefore(t, now)) {
      0 => clockText(t, h24: h24),
      1 => 'Yesterday',
      >= 2 && <= 6 => _weekdays[t.weekday - 1],
      _ => _date(t, now),
    };

/// A day separator in a conversation: "Today", "Yesterday", else
/// "Mon 10 Nov".
String dayLabel(DateTime t, DateTime now) => switch (_daysBefore(t, now)) {
  0 => 'Today',
  1 => 'Yesterday',
  _ => '${_weekdays[t.weekday - 1]} ${_date(t, now)}',
};

/// When a conversation member was last active: "Last active just now",
/// "Last active 5m ago", "Last active 3h ago", "Last active 2d ago", or
/// "Last active 12 Nov" (with year when not [now]'s).
String lastActiveLabel(DateTime t, DateTime now) {
  final diff = now.difference(t);
  if (diff.inSeconds < 60) return 'Last active just now';
  if (diff.inMinutes < 60) return 'Last active ${diff.inMinutes}m ago';
  if (diff.inHours < 24) return 'Last active ${diff.inHours}h ago';
  if (diff.inDays < 7) return 'Last active ${diff.inDays}d ago';
  return 'Last active ${_date(t, now)}';
}

/// [n] of [what], plural unless one: "2 messages".
String countText(int n, String what) => '$n $what${n == 1 ? '' : 's'}';

/// Copies [text] and says [what] was copied: "Device ID copied".
void copyText(BuildContext context, String text, String what) {
  Clipboard.setData(ClipboardData(text: text));
  ScaffoldMessenger.of(context)
      .showSnackBar(SnackBar(content: Text('$what copied')));
}

/// Asks [title] with [body] before a destructive [action]; whether the user
/// confirmed. Cancel, or dismissing the dialog, is no.
Future<bool> confirmDestructive(
  BuildContext context, {
  required String title,
  required String body,
  required String action,
}) async {
  final sure = await showDialog<bool>(
    context: context,
    builder: (context) {
      final scheme = Theme.of(context).colorScheme;
      return AlertDialog(
        title: Text(title),
        content: Text(body),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: scheme.error,
              foregroundColor: scheme.onError,
            ),
            onPressed: () => Navigator.of(context).pop(true),
            child: Text(action),
          ),
        ],
      );
    },
  );
  return sure == true;
}

/// A section's heading on a page of rows: [text] in the primary colour,
/// inset as a row's title is, and optionally a [trailing] action on its
/// right.
class SectionHeading extends StatelessWidget {
  const SectionHeading(this.text, {super.key, this.trailing});

  final String text;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final label = Text(
      text,
      style: theme.textTheme.titleSmall?.copyWith(
        color: theme.colorScheme.primary,
      ),
    );
    return Padding(
      padding: EdgeInsets.fromLTRB(
        Space.l,
        Space.l,
        trailing == null ? Space.l : Space.s,
        Space.xs,
      ),
      child: trailing == null
          ? label
          : Row(
              children: [
                Expanded(child: label),
                trailing!,
              ],
            ),
    );
  }
}

/// Nothing to show yet: an [icon], a [title], one line of [body], and
/// optionally an action ([actionLabel], [onAction]).
class EmptyState extends StatelessWidget {
  const EmptyState({
    super.key,
    required this.icon,
    required this.title,
    required this.body,
    this.actionLabel,
    this.onAction,
  });

  final IconData icon;
  final String title;
  final String body;
  final String? actionLabel;
  final VoidCallback? onAction;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(Space.xl),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(icon, size: 48, color: theme.colorScheme.outline),
            const SizedBox(height: Space.m),
            Text(
              title,
              style: theme.textTheme.titleMedium,
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: Space.xs),
            Text(
              body,
              style: theme.textTheme.bodyMedium?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
              textAlign: TextAlign.center,
            ),
            if (actionLabel != null && onAction != null) ...[
              const SizedBox(height: Space.l),
              FilledButton.tonal(
                onPressed: onAction,
                child: Text(actionLabel!),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

/// Something that failed, in place of its content: a short [title], the
/// error in plain words and, smaller, its own text where that says more
/// (both selectable), and Retry when [onRetry] is given,
/// which should read it again.
class ErrorState extends StatelessWidget {
  const ErrorState(
    this.error, {
    super.key,
    this.title = 'Something went wrong',
    this.onRetry,
  });

  final Object error;
  final String title;
  final VoidCallback? onRetry;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(Space.l),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.error_outline, size: 36, color: theme.colorScheme.error),
            const SizedBox(height: Space.s),
            Text(
              title,
              style: theme.textTheme.titleSmall,
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: Space.xs),
            SelectableText(
              errorText(error),
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
              textAlign: TextAlign.center,
            ),
            if (errorDetail(error) != errorText(error)) ...[
              const SizedBox(height: Space.xs),
              SelectableText(
                errorDetail(error),
                style: theme.textTheme.labelSmall?.copyWith(
                  color: theme.colorScheme.outline,
                ),
                textAlign: TextAlign.center,
              ),
            ],
            if (onRetry != null) ...[
              const SizedBox(height: Space.s),
              TextButton.icon(
                icon: const Icon(Icons.refresh),
                label: const Text('Retry'),
                onPressed: onRetry,
              ),
            ],
          ],
        ),
      ),
    );
  }
}

/// Waiting for something: a spinner, and a [label] if given.
class LoadingState extends StatelessWidget {
  const LoadingState({super.key, this.label});

  final String? label;

  @override
  Widget build(BuildContext context) => Center(
    child: Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        const CircularProgressIndicator(),
        if (label != null) ...[
          const SizedBox(height: Space.l),
          Text(label!, style: Theme.of(context).textTheme.bodyMedium),
        ],
      ],
    ),
  );
}

/// An invitation or a conversation invite: pasted as text, or scanned from a QR code on mobile.
class TokenEntry extends StatefulWidget {
  const TokenEntry({
    super.key,
    required this.label,
    required this.action,
    required this.onSubmit,
  });

  final String label;
  final String action;
  final void Function(String text) onSubmit;

  @override
  State<TokenEntry> createState() => _TokenEntryState();
}

class _TokenEntryState extends State<TokenEntry> {
  final _text = TextEditingController();

  @override
  void dispose() {
    _text.dispose();
    super.dispose();
  }

  void _submit() {
    final t = _text.text.trim();
    if (t.isNotEmpty) widget.onSubmit(t);
  }

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      TextField(
        key: const Key('token'),
        controller: _text,
        minLines: 1,
        maxLines: 4,
        decoration: InputDecoration(
          labelText: widget.label,
          suffixIcon: IconButton(
            tooltip: 'Paste',
            icon: const Icon(Icons.content_paste),
            onPressed: () async {
              final data = await Clipboard.getData(Clipboard.kTextPlain);
              if (data?.text != null) _text.text = data!.text!.trim();
            },
          ),
        ),
      ),
      const SizedBox(height: 12),
      Row(
        mainAxisAlignment: MainAxisAlignment.end,
        children: [
          if (canScan)
            TextButton.icon(
              icon: const Icon(Icons.qr_code_scanner),
              label: const Text('Scan'),
              onPressed: () async {
                final v = await Navigator.of(context).push<String>(
                  MaterialPageRoute(builder: (_) => const ScanScreen()),
                );
                if (v != null) {
                  _text.text = v;
                  _submit();
                }
              },
            ),
          const SizedBox(width: 8),
          FilledButton(onPressed: _submit, child: Text(widget.action)),
        ],
      ),
    ],
  );
}

/// The camera, until a QR code is read; pops with its text.
class ScanScreen extends StatefulWidget {
  const ScanScreen({super.key});

  @override
  State<ScanScreen> createState() => _ScanScreenState();
}

class _ScanScreenState extends State<ScanScreen> {
  bool _done = false;

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('Scan')),
    body: MobileScanner(
      overlayBuilder: (context, _) => const ScanFrame(),
      errorBuilder: (context, error) => ScanUnavailable(error),
      onDetect: (capture) {
        final v = capture.barcodes.firstOrNull?.rawValue;
        if (v == null || _done) return;
        _done = true;
        Navigator.of(context).pop(v);
      },
    ),
  );
}

/// Over the camera: a rounded square to aim the code into, the rest dimmed,
/// and a hint under it.
class ScanFrame extends StatelessWidget {
  const ScanFrame({super.key});

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return LayoutBuilder(
      builder: (context, constraints) {
        // Smaller in landscape, so the hint fits under it.
        final side = min(
          constraints.maxWidth * 0.7,
          constraints.maxHeight * 0.55,
        );
        return Stack(
          children: [
            Positioned.fill(
              child: CustomPaint(
                painter: _FramePainter(
                  side: side,
                  border: theme.colorScheme.primary,
                ),
              ),
            ),
            Positioned(
              left: Space.xl,
              right: Space.xl,
              top: (constraints.maxHeight + side) / 2 + Space.l,
              child: Text(
                'Point the camera at the QR code',
                textAlign: TextAlign.center,
                style: theme.textTheme.bodyLarge?.copyWith(color: Colors.white),
              ),
            ),
          ],
        );
      },
    );
  }
}

/// The dim surround of a centred rounded square [side] wide, with a
/// [border] round the square.
class _FramePainter extends CustomPainter {
  _FramePainter({required this.side, required this.border});

  final double side;
  final Color border;

  @override
  void paint(Canvas canvas, Size size) {
    final hole = RRect.fromRectAndRadius(
      Rect.fromCenter(
        center: size.center(Offset.zero),
        width: side,
        height: side,
      ),
      const Radius.circular(Space.xl),
    );
    canvas.drawPath(
      Path.combine(
        PathOperation.difference,
        Path()..addRect(Offset.zero & size),
        Path()..addRRect(hole),
      ),
      // Dim over the camera picture in either theme.
      Paint()..color = Colors.black54,
    );
    canvas.drawRRect(
      hole,
      Paint()
        ..color = border
        ..style = PaintingStyle.stroke
        ..strokeWidth = 4,
    );
  }

  @override
  bool shouldRepaint(_FramePainter old) =>
      old.side != side || old.border != border;
}

/// In place of the camera when it can't be used: camera access off, or
/// another camera [error]; pasting is the way round, back on the screen
/// before.
class ScanUnavailable extends StatelessWidget {
  const ScanUnavailable(this.error, {super.key});

  final MobileScannerException error;

  @override
  Widget build(BuildContext context) {
    final denied = error.errorCode == MobileScannerErrorCode.permissionDenied;
    return Container(
      color: Theme.of(context).colorScheme.surface,
      child: EmptyState(
        icon: denied ? Icons.no_photography_outlined : Icons.videocam_off,
        title: denied ? 'Camera access is off' : "The camera can't be used",
        body: denied
            ? 'Allow it in settings to scan, or paste the invite instead.'
            // The scanner's own messages are for developers.
            : 'Paste the invite instead.',
        actionLabel: 'Paste instead',
        onAction: () => Navigator.of(context).pop(),
      ),
    );
  }
}

/// Most members of a post-quantum group, this device included
/// (spec/mls.md §1).
const postQuantumMaxMembers = 8;

/// To someone whose request to join found the group full (spec/mls.md §5).
const groupFullText =
    "This group is full. Ask for a new invite when there's room.";

/// Chooses a post-quantum group when one is made (spec/mls.md §1).
class PostQuantumSwitch extends StatelessWidget {
  const PostQuantumSwitch({
    required this.value,
    required this.onChanged,
    super.key,
  });

  final bool value;
  final ValueChanged<bool> onChanged;

  @override
  Widget build(BuildContext context) => SwitchListTile(
    key: const Key('post-quantum'),
    contentPadding: EdgeInsets.zero,
    title: const Text('Post-quantum encryption'),
    subtitle: const Text(
      'Up to $postQuantumMaxMembers people. Best for internet '
      "groups. Can't be changed later.",
    ),
    value: value,
    onChanged: onChanged,
  );
}

/// On an invite to a full post-quantum group: the admin's node refuses a new
/// member without telling them. The invite stays, since a current member may
/// need one to get back in.
class GroupFullNotice extends StatelessWidget {
  const GroupFullNotice(this.conv, {super.key});

  final Conversation conv;

  @override
  Widget build(BuildContext context) {
    if (!conv.postQuantum || conv.members.length < postQuantumMaxMembers) {
      return const SizedBox.shrink();
    }
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.only(bottom: Space.l),
      child: Text(
        'This group is full ($postQuantumMaxMembers people). Remove someone '
        'before you invite a new person.',
        textAlign: TextAlign.center,
        style: theme.textTheme.bodyMedium?.copyWith(
          color: theme.colorScheme.error,
        ),
      ),
    );
  }
}
