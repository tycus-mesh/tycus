import 'dart:convert';
import 'dart:math' as math;

import 'package:flutter/material.dart';

/// Quick-reaction emojis shown at the top of the message long-press sheet.
const List<String> quickReactionEmojis = ['👍', '❤️', '😂', '😮', '😢', '🙏'];

/// Maximum UTF-8 byte length of a reaction or avatar emoji (`spec/mls.md` §4).
const int maxEmojiBytes = 32;

/// Font sizes for emoji-only text messages by emoji count (1..=3).
/// Messages with 4 or more emojis use the normal body text size.
const double jumboEmojiSize1 = 48.0;
const double jumboEmojiSize2 = 36.0;
const double jumboEmojiSize3 = 28.0;

const int _vs15 = 0xFE0E;
const int _vs16 = 0xFE0F;
const int _zwj = 0x200D;
const int _keycap = 0x20E3;
const int _blackFlag = 0x1F3F4;
const int _cancelTag = 0xE007F;

final RegExp _controlOrSpace = RegExp(r'[\x00-\x1F\x7F-\x9F\s]');

bool _isSkinTone(int r) => r >= 0x1F3FB && r <= 0x1F3FF;
bool _isRegionalIndicator(int r) => r >= 0x1F1E6 && r <= 0x1F1FF;
bool _isTagChar(int r) => r >= 0xE0020 && r <= 0xE007E;
bool _isKeycapBase(int r) =>
    (r >= 0x30 && r <= 0x39) || r == 0x23 || r == 0x2A;

/// Non-BMP pictographic emoji codepoints (excluding Fitzpatrick skin-tone
/// modifiers and regional indicators, handled separately).
bool _isSupplementaryEmoji(int r) {
  if (_isSkinTone(r) || _isRegionalIndicator(r)) return false;
  return r == 0x1F004 ||
      r == 0x1F0CF ||
      (r >= 0x1F170 && r <= 0x1F2FF) ||
      (r >= 0x1F300 && r <= 0x1F6FF) ||
      (r >= 0x1F7E0 && r <= 0x1F7FF) ||
      (r >= 0x1F900 && r <= 0x1FAFF);
}

/// BMP symbols that default to emoji presentation without requiring VS16
/// (UTS #51 `Emoji_Presentation`).
bool _isBmpEmojiPresentation(int r) =>
    (r >= 0x231A && r <= 0x231B) ||
    (r >= 0x23E9 && r <= 0x23EC) ||
    r == 0x23F0 ||
    r == 0x23F3 ||
    (r >= 0x25FD && r <= 0x25FE) ||
    (r >= 0x2614 && r <= 0x2615) ||
    (r >= 0x2648 && r <= 0x2653) ||
    r == 0x267F ||
    r == 0x2693 ||
    r == 0x26A1 ||
    (r >= 0x26AA && r <= 0x26AB) ||
    (r >= 0x26BD && r <= 0x26BE) ||
    (r >= 0x26C4 && r <= 0x26C5) ||
    r == 0x26CE ||
    r == 0x26D4 ||
    r == 0x26EA ||
    (r >= 0x26F2 && r <= 0x26F3) ||
    r == 0x26F5 ||
    r == 0x26FA ||
    r == 0x26FD ||
    r == 0x2705 ||
    (r >= 0x270A && r <= 0x270B) ||
    r == 0x2728 ||
    r == 0x274C ||
    r == 0x274E ||
    (r >= 0x2753 && r <= 0x2755) ||
    r == 0x2757 ||
    (r >= 0x2795 && r <= 0x2797) ||
    r == 0x27B0 ||
    r == 0x27BF ||
    (r >= 0x2B1B && r <= 0x2B1C) ||
    r == 0x2B50 ||
    r == 0x2B55;

/// BMP pictographs that have text presentation by default and require VS16
/// (`\uFE0F`), a skin-tone modifier, or a ZWJ sequence to render as emoji.
bool _isBmpTextDefaultPictograph(int r) =>
    r == 0x00A9 ||
    r == 0x00AE ||
    r == 0x203C ||
    r == 0x2049 ||
    r == 0x2122 ||
    r == 0x2139 ||
    (r >= 0x2194 && r <= 0x2199) ||
    (r >= 0x21A9 && r <= 0x21AA) ||
    r == 0x2328 ||
    r == 0x23CF ||
    (r >= 0x23ED && r <= 0x23EF) ||
    (r >= 0x23F1 && r <= 0x23F2) ||
    (r >= 0x23F8 && r <= 0x23FA) ||
    r == 0x24C2 ||
    (r >= 0x25AA && r <= 0x25AB) ||
    r == 0x25B6 ||
    r == 0x25C0 ||
    (r >= 0x25FB && r <= 0x25FC) ||
    (r >= 0x2600 && r <= 0x27BF) ||
    (r >= 0x2934 && r <= 0x2935) ||
    (r >= 0x2B05 && r <= 0x2B07) ||
    r == 0x3030 ||
    r == 0x303D ||
    r == 0x3297 ||
    r == 0x3299;

/// Validates one ZWJ-free emoji atom `[base, optional skin tone, optional VS16]`
/// and reports whether it has explicit/default emoji presentation.
({bool valid, bool emojiPresented}) _parseEmojiAtom(List<int> runes) {
  if (runes.isEmpty || runes.length > 3) {
    return (valid: false, emojiPresented: false);
  }
  final base = runes[0];
  final defaultEmoji =
      _isSupplementaryEmoji(base) || _isBmpEmojiPresentation(base);
  final textDefaultPicto = !defaultEmoji && _isBmpTextDefaultPictograph(base);
  if (!defaultEmoji && !textDefaultPicto) {
    return (valid: false, emojiPresented: false);
  }
  var idx = 1;
  var hasModifierOrVs16 = false;
  if (idx < runes.length && _isSkinTone(runes[idx])) {
    hasModifierOrVs16 = true;
    idx++;
  }
  if (idx < runes.length && runes[idx] == _vs16) {
    hasModifierOrVs16 = true;
    idx++;
  }
  if (idx != runes.length) {
    return (valid: false, emojiPresented: false);
  }
  return (valid: true, emojiPresented: defaultEmoji || hasModifierOrVs16);
}

/// Whether [grapheme] is a single Unicode emoji extended grapheme cluster
/// (UTS #51): standard pictographs, skin-tone modifiers, ZWJ sequences,
/// variation-selector-16 emojis, regional-indicator flags, subdivision tag
/// flags, and keycap sequences. Rejects plain ASCII, letters, digits, CJK,
/// punctuation, text-presentation (`\uFE0E`), and bare non-emoji symbols like
/// `©` or `™`.
bool isEmojiGrapheme(String grapheme) {
  if (grapheme.isEmpty || grapheme.characters.length != 1) return false;
  final runes = grapheme.runes.toList(growable: false);
  if (runes.contains(_vs15)) return false;

  // Keycap sequence: `[0-9#*]` + optional VS16 + U+20E3.
  if (runes.length == 2 && _isKeycapBase(runes[0]) && runes[1] == _keycap) {
    return true;
  }
  if (runes.length == 3 &&
      _isKeycapBase(runes[0]) &&
      runes[1] == _vs16 &&
      runes[2] == _keycap) {
    return true;
  }

  // Country flag: pair of Regional Indicator symbols.
  if (runes.length == 2 &&
      _isRegionalIndicator(runes[0]) &&
      _isRegionalIndicator(runes[1])) {
    return true;
  }

  // Subdivision tag flag: black flag + tag chars + cancel tag.
  if (runes.length >= 3 &&
      runes.first == _blackFlag &&
      runes.last == _cancelTag &&
      runes.sublist(1, runes.length - 1).every(_isTagChar)) {
    return true;
  }

  // Standalone emoji atom (no ZWJ).
  if (!runes.contains(_zwj)) {
    final parsed = _parseEmojiAtom(runes);
    return parsed.valid && parsed.emojiPresented;
  }

  // ZWJ sequence: split on U+200D; every part must be a valid pictograph atom
  // and at least one part must carry emoji presentation.
  var start = 0;
  var partCount = 0;
  var hasEmojiPresentation = false;
  for (var i = 0; i <= runes.length; i++) {
    if (i == runes.length || runes[i] == _zwj) {
      final parsed = _parseEmojiAtom(runes.sublist(start, i));
      if (!parsed.valid) return false;
      if (parsed.emojiPresented) hasEmojiPresentation = true;
      partCount++;
      start = i + 1;
    }
  }
  return partCount >= 2 && hasEmojiPresentation;
}

/// Returns `1`, `2`, or `3` if [text] (trimmed of leading/trailing whitespace)
/// consists exclusively of 1 to 3 emoji grapheme clusters with no internal
/// whitespace; otherwise returns `null` (including empty text, mixed text, or
/// 4+ emojis).
int? jumboEmojiCount(String text) {
  final trimmed = text.trim();
  if (trimmed.isEmpty) return null;
  var count = 0;
  for (final g in trimmed.characters) {
    count++;
    if (count > 3) return null;
    if (!isEmojiGrapheme(g)) return null;
  }
  return count;
}

/// Display font size for an emoji-only message, or `null` when [text] should
/// use the standard message text style (`>= 4` emojis or non-emoji text).
double? jumboEmojiFontSize(String text) => switch (jumboEmojiCount(text)) {
  1 => jumboEmojiSize1,
  2 => jumboEmojiSize2,
  3 => jumboEmojiSize3,
  _ => null,
};

/// Whether [raw] is a valid single custom emoji for reactions or group avatars
/// (1 emoji grapheme, `<= 32` UTF-8 bytes, no control or whitespace chars).
bool isValidSingleEmoji(String raw) {
  final t = raw.trim();
  if (t.isEmpty) return false;
  if (t.characters.length != 1) return false;
  if (_controlOrSpace.hasMatch(t)) return false;
  if (utf8.encode(t).length > maxEmojiBytes) return false;
  return isEmojiGrapheme(t);
}

/// Renders a single emoji optically centered inside a circular or square
/// container (such as `CircleAvatar`).
///
/// Clears inherited Material typography (`height: 1.50`, `letterSpacing: 0.15`,
/// platform text font) and renders emoji graphemes at `>= 32pt` scaled down
/// with [FittedBox] so iOS CoreText does not apply its small-size (`< 24pt`)
/// optical scaling and lowered baseline to `Apple Color Emoji`. For unexpected
/// multi-character wire strings (e.g. a crafted 32-byte reaction), falls back
/// to single-line ellipsized text constrained to [maxWidth].
class CenteredEmoji extends StatelessWidget {
  const CenteredEmoji(
    this.emoji, {
    super.key,
    required this.size,
    this.maxWidth,
  });

  final String emoji;
  final double size;
  final double? maxWidth;

  /// Minimum font size passed to the text engine for emoji graphemes so iOS
  /// CoreText avoids its `< 24pt` optical scaling and baseline shift.
  static const double _iosSafeMinFontSize = 32.0;

  @override
  Widget build(BuildContext context) {
    final color = DefaultTextStyle.of(context).style.color;
    if (isEmojiGrapheme(emoji)) {
      final box = size * 1.25;
      return SizedBox.square(
        dimension: maxWidth == null ? box : math.min(box, maxWidth!),
        child: FittedBox(
          fit: BoxFit.contain,
          alignment: Alignment.center,
          child: Text(
            emoji,
            maxLines: 1,
            softWrap: false,
            textAlign: TextAlign.center,
            textScaler: TextScaler.noScaling,
            style: TextStyle(
              inherit: false,
              color: color,
              fontSize: math.max(size, _iosSafeMinFontSize),
              height: 1.0,
              letterSpacing: 0,
              leadingDistribution: TextLeadingDistribution.even,
            ),
          ),
        ),
      );
    }
    return ConstrainedBox(
      constraints: BoxConstraints(maxWidth: maxWidth ?? size * 2.5),
      child: Text(
        emoji,
        maxLines: 1,
        softWrap: false,
        overflow: TextOverflow.ellipsis,
        textAlign: TextAlign.center,
        textScaler: TextScaler.noScaling,
        style: TextStyle(
          inherit: false,
          color: color,
          fontSize: size * 0.75,
          height: 1.0,
          letterSpacing: 0,
          leadingDistribution: TextLeadingDistribution.even,
        ),
      ),
    );
  }
}
