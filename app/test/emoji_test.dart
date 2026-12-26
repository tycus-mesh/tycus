import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tycus/ui/avatars.dart';
import 'package:tycus/ui/emoji.dart';

void main() {
  group('isEmojiGrapheme', () {
    test('recognizes standard, VS16, skin-tone, ZWJ, flag, and keycap emojis', () {
      const valid = [
        '😀',
        '🔥',
        '👍',
        '👍🏽',
        '☝🏽',
        '❤️',
        '🏕️',
        '☀️',
        '✈️',
        '👨‍👩‍👧‍👦',
        '👩‍❤️‍👨',
        '👩🏽‍⚕️',
        '❤️‍🔥',
        '🏳️‍🌈',
        '🇺🇸',
        '🇯🇵',
        '🏴󠁧󠁢󠁳󠁣󠁴󠁿',
        '1️⃣',
        '#️⃣',
        '*️⃣',
        '©️',
      ];
      for (final e in valid) {
        expect(isEmojiGrapheme(e), isTrue, reason: 'expected $e to be emoji');
      }
    });

    test('rejects text, numbers, CJK, punctuation, bare symbols, and VS15', () {
      const invalid = [
        '',
        ' ',
        'a',
        '1',
        '#',
        '*',
        '!',
        '?',
        '©',
        '™',
        '®',
        '→',
        '漢',
        'é',
        '😀\uFE0E',
        '❤\uFE0E',
        '😀\u0301',
        '🇺🇸🇺🇸', // 2 graphemes
        '🇺', // lone regional indicator
        '©\u200D©',
      ];
      for (final s in invalid) {
        expect(isEmojiGrapheme(s), isFalse, reason: 'expected "$s" rejected');
      }
    });

    test('every built-in avatar/reaction emoji choice is valid', () {
      for (final choice in builtInEmojiChoices) {
        expect(
          isValidSingleEmoji(choice.emoji),
          isTrue,
          reason: 'built-in choice ${choice.emoji} must pass isValidSingleEmoji',
        );
      }
      for (final q in quickReactionEmojis) {
        expect(
          isValidSingleEmoji(q),
          isTrue,
          reason: 'quick reaction $q must pass isValidSingleEmoji',
        );
      }
    });
  });

  group('jumboEmojiCount and jumboEmojiFontSize', () {
    test('1 = largest, 2 < 1, 3 < 2, >=4 returns null (normal text size)', () {
      expect(jumboEmojiCount('🔥'), 1);
      expect(jumboEmojiCount('  🔥  '), 1);
      expect(jumboEmojiCount('👨‍👩‍👧‍👦'), 1);
      expect(jumboEmojiCount('👍🏽🇺🇸'), 2);
      expect(jumboEmojiCount('😀😂❤️'), 3);
      expect(jumboEmojiCount('😀😂❤️🔥'), isNull);
      expect(jumboEmojiCount('🔥🔥🔥🔥🔥'), isNull);

      final s1 = jumboEmojiFontSize('🔥');
      final s2 = jumboEmojiFontSize('🔥🔥');
      final s3 = jumboEmojiFontSize('🔥🔥🔥');
      final s4 = jumboEmojiFontSize('🔥🔥🔥🔥');
      expect(s1, jumboEmojiSize1);
      expect(s2, jumboEmojiSize2);
      expect(s3, jumboEmojiSize3);
      expect(s4, isNull);
      expect(s1!, greaterThan(s2!));
      expect(s2, greaterThan(s3!));
    });

    test('rejects empty, mixed text, and internal whitespace', () {
      expect(jumboEmojiCount(''), isNull);
      expect(jumboEmojiCount('   '), isNull);
      expect(jumboEmojiCount('hi'), isNull);
      expect(jumboEmojiCount('hi 🔥'), isNull);
      expect(jumboEmojiCount('🔥 ok'), isNull);
      expect(jumboEmojiCount('🔥 👍'), isNull);
      expect(jumboEmojiCount('🔥\n👍'), isNull);
      expect(jumboEmojiCount('123'), isNull);
    });
  });

  testWidgets(
    'CenteredEmoji uses >=32pt FittedBox with cleared typography and clamps crafted wire strings',
    (tester) async {
      await tester.pumpWidget(
        const MaterialApp(
          home: MediaQuery(
            data: MediaQueryData(textScaler: TextScaler.linear(2.5)),
            child: Scaffold(
              body: Column(
                children: [
                  CircleAvatar(
                    radius: 20,
                    child: CenteredEmoji('🏕️', size: 19),
                  ),
                  CenteredEmoji(
                    'WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW',
                    size: 22,
                    maxWidth: 48,
                  ),
                ],
              ),
            ),
          ),
        ),
      );
      final emojiText = tester.widget<Text>(find.text('🏕️'));
      expect(emojiText.textAlign, TextAlign.center);
      expect(emojiText.textScaler, TextScaler.noScaling);
      expect(emojiText.style?.inherit, isFalse);
      expect(emojiText.style?.fontSize, greaterThanOrEqualTo(32.0));
      expect(emojiText.style?.height, 1.0);
      expect(emojiText.style?.letterSpacing, 0);
      expect(emojiText.style?.leadingDistribution, TextLeadingDistribution.even);
      expect(find.byType(FittedBox), findsOneWidget);

      final crafted = tester.widget<Text>(
        find.text('WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW'),
      );
      expect(crafted.maxLines, 1);
      expect(crafted.overflow, TextOverflow.ellipsis);
      expect(crafted.textScaler, TextScaler.noScaling);
      expect(tester.getSize(find.text('WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW')).width,
          lessThanOrEqualTo(48));
    },
  );
}
