import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tycus/facade.dart';
import 'package:tycus/media.dart';
import 'package:tycus/providers.dart';
import 'package:tycus/ui/backup.dart';
import 'package:tycus/ui/conversation.dart';
import 'package:tycus/ui/network_invite.dart';
import 'package:tycus/vault.dart';

import 'fake_facade.dart';

void main() {
  group('M17 temp media cleanup', () {
    test('cleanTempMediaFiles sweeps tycus_* temps without following symlinks', () {
      final dir = Directory.systemTemp.createTempSync('tycus_m17_');
      final outside = Directory.systemTemp.createTempSync('tycus_m17_ext_');
      addTearDown(() {
        if (dir.existsSync()) dir.deleteSync(recursive: true);
        if (outside.existsSync()) outside.deleteSync(recursive: true);
      });

      final tycusFiles = [
        'tycus_voice_123.wav',
        'tycus_vid_456.mp4',
        'tycus_poster_789.jpg',
        'tycus_share_vid_101.mp4',
        'tycus_share_poster_102.jpg',
      ];
      for (final name in tycusFiles) {
        File('${dir.path}/$name').writeAsStringSync('tmp');
      }
      final extTarget = File('${outside.path}/real.jpg')
        ..writeAsStringSync('real');
      final symlinkFile = Link('${dir.path}/tycus_poster_link.jpg')
        ..createSync(extTarget.path);
      final keep = File('${dir.path}/unrelated.txt')..writeAsStringSync('keep');

      cleanTempMediaFiles(dir.path);
      for (final name in tycusFiles) {
        expect(File('${dir.path}/$name').existsSync(), isFalse);
      }
      expect(extTarget.existsSync(), isTrue);
      expect(symlinkFile.existsSync(), isTrue);
      expect(keep.existsSync(), isTrue);
    });
  });

  group('M19 screen privacy, clipboard TTL, and non-selectable recovery code', () {
    testWidgets(
      'NetworkInviteScreen activates ScreenPrivacyGuard and auto-clears copied invite',
      (tester) async {
        final guard = ScreenPrivacyGuard();
        String? clipboardText;
        tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          SystemChannels.platform,
          (call) async {
            if (call.method == 'Clipboard.setData') {
              clipboardText = (call.arguments as Map)['text'] as String?;
            } else if (call.method == 'Clipboard.getData') {
              return clipboardText == null ? null : {'text': clipboardText};
            }
            return null;
          },
        );
        addTearDown(
          () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
            SystemChannels.platform,
            null,
          ),
        );

        final f = FakeFacade()
          ..statusValue = statusWith(
            const [],
            issuer: 'ff00ff00ff00ff00',
            issuerRoute: 'ff00ff00ff00ff00',
            canInvite: true,
            linksUp: const ['home'],
          )
          ..onNetworkInvite = (_, _) async => 'msg1:secret-invite';

        expect(guard.isSecure, isFalse);
        await tester.pumpWidget(
          ProviderScope(
            retry: (_, _) => null,
            overrides: [
              facadeProvider.overrideWithValue(f),
              screenPrivacyGuardProvider.overrideWithValue(guard),
            ],
            child: const MaterialApp(home: NetworkInviteScreen()),
          ),
        );
        await tester.pumpAndSettle();
        expect(guard.isSecure, isTrue);

        await tester.tap(find.byKey(const Key('create network invite')));
        await tester.pumpAndSettle();
        await tester.ensureVisible(find.byKey(const Key('copy network invite')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('copy network invite')));
        await tester.pump();
        expect(clipboardText, 'msg1:secret-invite');

        // An invite outlasts a recovery code's 90 seconds, then is cleared.
        await tester.pump(const Duration(seconds: 95));
        expect(clipboardText, 'msg1:secret-invite');
        await tester.pump(const Duration(seconds: inviteClipboardTtlSeconds));
        expect(clipboardText, '');

        await tester.pumpWidget(const SizedBox.shrink());
        await tester.pumpAndSettle();
        expect(guard.isSecure, isFalse);
      },
    );

    testWidgets('ShareScreen activates and releases ScreenPrivacyGuard', (
      tester,
    ) async {
      final guard = ScreenPrivacyGuard();
      final f = FakeFacade()..convs = [conv('c1', 'room')];

      expect(guard.isSecure, isFalse);
      await tester.pumpWidget(
        ProviderScope(
          retry: (_, _) => null,
          overrides: [
            facadeProvider.overrideWithValue(f),
            screenPrivacyGuardProvider.overrideWithValue(guard),
          ],
          child: const MaterialApp(home: ShareScreen(id: 'c1')),
        ),
      );
      await tester.pumpAndSettle();
      expect(guard.isSecure, isTrue);

      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pumpAndSettle();
      expect(guard.isSecure, isFalse);
    });

    testWidgets(
      'the recovery code cannot be selected, so only Copy reaches the clipboard',
      (tester) async {
        final f = FakeFacade()
          ..exportBackupResult = BackupResult(
            path: '/tmp/tycus-backup.tycus',
            recoveryCode: '11111-22222-33333-44444-55555-66666',
            bytes: BigInt.from(4096),
            hasNetwork: true,
            mediaCount: 0,
            adminGroups: 0,
          );

        await tester.pumpWidget(
          ProviderScope(
            retry: (_, _) => null,
            overrides: [
              facadeProvider.overrideWithValue(f),
              tempDirProvider.overrideWithValue(() async => '/tmp'),
            ],
            child: const MaterialApp(home: BackupTransferScreen()),
          ),
        );
        await tester.tap(find.byKey(const Key('create backup')));
        await tester.pumpAndSettle();

        final codeWidget = tester.widget(
          find.byKey(const Key('recovery code value')),
        );
        expect(codeWidget, isA<Text>());
        expect(find.byType(SelectableText), findsNothing);
      },
    );
  });
}
