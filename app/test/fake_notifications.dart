import 'dart:async';

import 'package:tycus/notify.dart';

class FakeNotifications implements Notifications {
  final shown = <String>[];
  var running = 0;
  var stopped = 0;

  /// What each `keepRunning` throws, in turn; it succeeds once they run out.
  final failures = <Object>[];

  @override
  Future<void> keepRunning() async {
    running++;
    if (failures.isNotEmpty) throw failures.removeAt(0);
  }

  @override
  Future<void> stopRunning() async {
    stopped++;
  }

  /// Newest texts whose notification fails to show.
  final showFails = <String>{};

  /// Each shown notification's badge count, in order.
  final numbers = <int>[];

  /// Whether each shown notification was silent, in order.
  final silent = <bool>[];

  /// Each shown notification's lines, as "sender: text", in order.
  final lines = <List<String>>[];

  @override
  Future<void> show(Incoming m, {required bool silent}) async {
    final text = m.lines.last.text;
    if (showFails.contains(text)) throw Exception('cannot show $text');
    shown.add('${m.title}: $text');
    lines.add([for (final l in m.lines) '${l.sender}: ${l.text}']);
    numbers.add(m.unread);
    this.silent.add(silent);
  }

  /// The conversations whose notification was cancelled, in order.
  final cancelled = <String>[];

  @override
  Future<void> cancel(String conv) async => cancelled.add(conv);

  /// Whether the system allows notifications now.
  bool allowedValue = true;

  /// What `request` makes [allowedValue]: the user's answer to the prompt.
  bool grant = true;

  /// Whether the system would show its prompt: false once refused for
  /// good, when `request` changes nothing.
  bool prompts = true;

  /// What `canAskAgain` returns, before and after a `request`.
  bool canAskBefore = false;
  bool canAskAfter = true;

  final calls = <String>[];

  @override
  Future<bool> allowed() async => allowedValue;

  @override
  Future<bool> request() async {
    calls.add('request');
    if (prompts) allowedValue = grant;
    return allowedValue;
  }

  @override
  Future<bool> canAskAgain() async =>
      calls.contains('request') ? canAskAfter : canAskBefore;

  @override
  Future<void> openSettings() async => calls.add('openSettings');

  final _taps = StreamController<String>();

  /// Taps conversation [conv]'s notification while the app runs.
  void tap(String conv) => _taps.add(conv);

  @override
  Stream<String> get taps => _taps.stream;

  /// The conversation whose notification launched the app.
  String? launch;

  @override
  Future<String?> launchTap() async => launch;
}
