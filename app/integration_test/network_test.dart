// The app against a real network, on the Linux desktop. Needs a running
// home node (`node init <dir> --listen … --enroll … --origination`, a
// `mailbox` line, `node run <dir>`), a conversation (`node chat create`) and
// a fresh invitation in a private file (`node invite <dir> --chat <tag>`; one use):
//
//   XDG_DATA_HOME=$(mktemp -d) flutter test integration_test -d linux \
//     --dart-define=NODE=<repo>/target/debug/node \
//     --dart-define=HOME_DIR=<home node dir> \
//     --dart-define=ROOM=<tag> --dart-define=TOKEN_FILE=<invitation file>
//
// The test plays the home node's chat user too, through the `node` CLI.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:tycus/main.dart' as app;
import 'package:tycus/ui/avatars.dart';

const node = String.fromEnvironment('NODE');
const homeDir = String.fromEnvironment('HOME_DIR');
const room = String.fromEnvironment('ROOM');
const tokenFile = String.fromEnvironment('TOKEN_FILE');

/// Runs the home node's CLI; its stdout.
Future<String> home(List<String> args, {String input = ''}) async {
  final process = await Process.start(node, args);
  final stdout = process.stdout.transform(utf8.decoder).join();
  final stderr = process.stderr.transform(utf8.decoder).join();
  process.stdin.add(utf8.encode(input));
  await process.stdin.close();
  if (await process.exitCode != 0) {
    throw Exception('node ${args.join(' ')}: ${await stderr}');
  }
  return stdout;
}

/// Pumps until [f] finds something, letting the home node's chat sync
/// between frames (it handles Knocks and acks only when it runs).
Future<void> pumpUntil(
  WidgetTester tester,
  Finder f, {
  Duration timeout = const Duration(seconds: 60),
}) async {
  final end = DateTime.now().add(timeout);
  final errors = <String>{};
  while (f.evaluate().isEmpty) {
    for (final e
        in find
            .descendant(of: find.byType(SnackBar), matching: find.byType(Text))
            .evaluate()) {
      errors.add('${(e.widget as Text).data}');
    }
    if (DateTime.now().isAfter(end)) {
      final shown = find
          .byType(Text)
          .evaluate()
          .map((e) => (e.widget as Text).data)
          .whereType<String>();
      throw TestFailure(
        'timed out waiting for $f; showing: ${shown.join(' | ')}; '
        'errors: ${errors.join(' | ')}',
      );
    }
    await home(['chat', 'sync', homeDir]);
    await tester.pump(const Duration(milliseconds: 300));
  }
}

/// Types into the text field [key]. Sets its controller: on the Linux
/// desktop `enterText` reached only the first field the test focused.
Future<void> type(WidgetTester tester, String key, String text) async {
  tester.widget<TextField>(find.byKey(Key(key))).controller!.text = text;
  await tester.pump();
}

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets(
    'starts, joins from an invitation, and chats with the home node',
    (tester) async {
      await app.main();
      await pumpUntil(tester, find.byKey(const Key('name')));
      await type(tester, 'name', 'linux-app');
      await tester.tap(find.text('Start'));
      final paste = find.byKey(const Key('paste invitation'));
      await pumpUntil(tester, paste);
      final token = (await File(tokenFile).readAsString()).trim();
      final messenger = tester.binding.defaultBinaryMessenger;
      // Supply this run's invitation without touching the desktop clipboard.
      messenger.setMockMethodCallHandler(
        SystemChannels.platform,
        (call) async =>
            call.method == 'Clipboard.getData' ? {'text': token} : null,
      );
      try {
        await tester.tap(paste);
      } finally {
        messenger.setMockMethodCallHandler(SystemChannels.platform, null);
      }

      // The invitation carries the room's offer: the home node welcomes us.
      final roomAvatar = find.byWidgetPredicate(
        (widget) => widget is ConversationAvatar && widget.c.id == room,
      );
      await pumpUntil(tester, roomAvatar);
      await tester.tap(roomAvatar);
      await pumpUntil(tester, find.byKey(const Key('compose')));

      await type(tester, 'compose', 'from app');
      await tester.tap(find.byTooltip('Send'));
      // Delivered in a conversation of two; just sent in a larger one (no
      // group acks).
      await pumpUntil(
        tester,
        find.textContaining(
          RegExp(r'^(Sent to the group|Delivered|Saved at home)$'),
        ),
      );
      final end = DateTime.now().add(const Duration(seconds: 30));
      while (!(await home(['chat', 'history', homeDir, room]))
          .contains('from app')) {
        if (DateTime.now().isAfter(end)) fail('the home node never got it');
        await home(['chat', 'sync', homeDir]);
      }
      await home(['chat', 'send', homeDir, room], input: 'from home');
      await pumpUntil(tester, find.text('from home'));
    },
    skip: tokenFile.isEmpty,
    timeout: const Timeout(Duration(minutes: 3)),
  );
}
