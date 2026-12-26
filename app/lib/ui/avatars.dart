import 'package:flutter/material.dart';

import '../facade.dart';
import 'common.dart';
import 'emoji.dart';
import 'theme.dart';

/// A light/dark container + foreground colour pair for avatars.
typedef AvatarColors = ({Color bg, Color fg});

/// Eight Material-harmonious swatch pairs, indexed 1..=8 on the wire
/// (`GroupAvatar.color`, spec/mls.md §4).
const List<AvatarColors> _lightSwatches = [
  (bg: Color(0xFFB2DFDB), fg: Color(0xFF004D40)), // 1: teal
  (bg: Color(0xFFBBDEFB), fg: Color(0xFF0D47A1)), // 2: blue
  (bg: Color(0xFFC5CAE9), fg: Color(0xFF1A237E)), // 3: indigo
  (bg: Color(0xFFE1BEE7), fg: Color(0xFF4A148C)), // 4: purple
  (bg: Color(0xFFF8BBD0), fg: Color(0xFF880E4F)), // 5: rose
  (bg: Color(0xFFFFE0B2), fg: Color(0xFFE65100)), // 6: amber
  (bg: Color(0xFFC8E6C9), fg: Color(0xFF1B5E20)), // 7: green
  (bg: Color(0xFFCFD8DC), fg: Color(0xFF263238)), // 8: slate
];

const List<AvatarColors> _darkSwatches = [
  (bg: Color(0xFF004D40), fg: Color(0xFFB2DFDB)), // 1: teal
  (bg: Color(0xFF0D47A1), fg: Color(0xFFBBDEFB)), // 2: blue
  (bg: Color(0xFF283593), fg: Color(0xFFC5CAE9)), // 3: indigo
  (bg: Color(0xFF6A1B9A), fg: Color(0xFFE1BEE7)), // 4: purple
  (bg: Color(0xFF880E4F), fg: Color(0xFFF8BBD0)), // 5: rose
  (bg: Color(0xFFE65100), fg: Color(0xFFFFE0B2)), // 6: amber
  (bg: Color(0xFF2E7D32), fg: Color(0xFFC8E6C9)), // 7: green
  (bg: Color(0xFF37474F), fg: Color(0xFFCFD8DC)), // 8: slate
];

/// Number of built-in avatar colour swatches (wire IDs `1..=avatarSwatchCount`).
const int avatarSwatchCount = 8;

/// Colour pair for swatch [colorId] (`1..=8`), or null if `0` / unrecognized.
AvatarColors? avatarSwatch(int colorId, Brightness brightness) {
  if (colorId < 1 || colorId > avatarSwatchCount) return null;
  final table = brightness == Brightness.dark ? _darkSwatches : _lightSwatches;
  return table[colorId - 1];
}

/// Deterministic swatch ID (`1..=8`) derived from a hex node ID or group tag.
int avatarColorIdFor(String id) {
  var h = 2166136261;
  for (final u in id.codeUnits) {
    h ^= u;
    h = (h * 16777619) & 0x7fffffff;
  }
  return (h % avatarSwatchCount) + 1;
}

/// Deterministic theme-aware colour pair for [id].
AvatarColors avatarColorsForId(String id, Brightness brightness) =>
    avatarSwatch(avatarColorIdFor(id), brightness)!;

/// Curated group icons for rendering wire `Icon` avatars (IDs `1..=12`,
/// spec/mls.md §4).
const Map<int, IconData> _wireGroupIcons = {
  1: Icons.group,
  2: Icons.home,
  3: Icons.terrain,
  4: Icons.cell_tower,
  5: Icons.hiking,
  6: Icons.cabin,
  7: Icons.sailing,
  8: Icons.directions_car,
  9: Icons.medical_services,
  10: Icons.star,
  11: Icons.bolt,
  12: Icons.build,
};

/// Resolves wire [iconId] to its [IconData], or null if unset/unrecognized.
IconData? groupIconData(int? iconId) =>
    iconId == null || iconId == 0 ? null : _wireGroupIcons[iconId];

/// First display character of [label] uppercased, or `?` when empty.
String avatarInitial(String label) {
  final t = label.trim();
  if (t.isEmpty) return '?';
  return t.characters.first.toUpperCase();
}

/// One searchable entry in the built-in emoji picker.
typedef EmojiChoice = ({String emoji, String keywords});

/// Categorized emoji list for the avatar picker (offline, zero-dependency).
const List<({String label, List<EmojiChoice> items})> _emojiCategories = [
  (
    label: 'Outdoors & Travel',
    items: [
      (emoji: '🏕️', keywords: 'camp camping tent outdoors'),
      (emoji: '🏔️', keywords: 'mountain peak snow alpine'),
      (emoji: '⛰️', keywords: 'mountain hill trail hike'),
      (emoji: '🌲', keywords: 'tree forest pine woods'),
      (emoji: '🔥', keywords: 'fire flame campfire hot'),
      (emoji: '🧭', keywords: 'compass navigate map direction'),
      (emoji: '🗺️', keywords: 'map travel explore route'),
      (emoji: '🥾', keywords: 'boot hiking trail walk'),
      (emoji: '🚲', keywords: 'bike bicycle cycling'),
      (emoji: '🚗', keywords: 'car drive road trip'),
      (emoji: '🚐', keywords: 'van camper overland'),
      (emoji: '⛵', keywords: 'boat sail sailboat water'),
      (emoji: '🛶', keywords: 'canoe kayak paddle river'),
      (emoji: '✈️', keywords: 'plane flight travel'),
      (emoji: '☀️', keywords: 'sun sunny weather'),
      (emoji: '🌙', keywords: 'moon night stars'),
    ],
  ),
  (
    label: 'Places & Gear',
    items: [
      (emoji: '🏠', keywords: 'home house family'),
      (emoji: '🏡', keywords: 'home garden house'),
      (emoji: '🏢', keywords: 'office work building'),
      (emoji: '📻', keywords: 'radio mesh lora comms'),
      (emoji: '📡', keywords: 'antenna satellite signal dish radio'),
      (emoji: '🔋', keywords: 'battery power energy'),
      (emoji: '🔦', keywords: 'flashlight torch light'),
      (emoji: '🛠️', keywords: 'tools workshop fix build'),
      (emoji: '⚙️', keywords: 'gear settings engineering'),
      (emoji: '💻', keywords: 'laptop computer code dev'),
      (emoji: '🚑', keywords: 'ambulance medical rescue ems'),
      (emoji: '🏥', keywords: 'hospital medical health'),
      (emoji: '🚨', keywords: 'alert emergency siren'),
      (emoji: '🛡️', keywords: 'shield security safety'),
      (emoji: '📦', keywords: 'box package supply'),
      (emoji: '🔑', keywords: 'key lock secret'),
    ],
  ),
  (
    label: 'Faces & People',
    items: [
      (emoji: '😀', keywords: 'smile happy grin'),
      (emoji: '😂', keywords: 'laugh lol joy tears funny'),
      (emoji: '🤣', keywords: 'rofl laugh funny hilarious'),
      (emoji: '😮', keywords: 'wow surprised shocked gasp'),
      (emoji: '😢', keywords: 'sad cry tear'),
      (emoji: '😡', keywords: 'angry mad rage'),
      (emoji: '🤔', keywords: 'think hmm wonder question'),
      (emoji: '😎', keywords: 'cool sunglasses'),
      (emoji: '🥳', keywords: 'party celebrate birthday'),
      (emoji: '🫡', keywords: 'salute respect roger copy'),
      (emoji: '🤝', keywords: 'handshake team deal'),
      (emoji: '👋', keywords: 'wave hello hi'),
      (emoji: '👍', keywords: 'thumbs up ok good yes'),
      (emoji: '👎', keywords: 'thumbs down no bad'),
      (emoji: '🙏', keywords: 'thanks please pray appreciate'),
      (emoji: '👏', keywords: 'clap applause bravo'),
      (emoji: '🙌', keywords: 'hands celebrate hooray'),
      (emoji: '💪', keywords: 'strong muscle gym'),
      (emoji: '🧠', keywords: 'brain smart think'),
      (emoji: '👀', keywords: 'eyes look watch'),
      (emoji: '👨‍👩‍👧‍👦', keywords: 'family parents kids'),
      (emoji: '🧑‍🤝‍🧑', keywords: 'friends group people'),
      (emoji: '🐶', keywords: 'dog puppy pet'),
      (emoji: '🐱', keywords: 'cat kitty pet'),
      (emoji: '🦊', keywords: 'fox animal'),
      (emoji: '🦉', keywords: 'owl bird night'),
    ],
  ),
  (
    label: 'Food & Fun',
    items: [
      (emoji: '☕', keywords: 'coffee cafe morning'),
      (emoji: '🍺', keywords: 'beer drinks pub'),
      (emoji: '🍕', keywords: 'pizza food dinner'),
      (emoji: '🌮', keywords: 'taco food'),
      (emoji: '🍔', keywords: 'burger food lunch'),
      (emoji: '🎂', keywords: 'cake birthday party'),
      (emoji: '🎸', keywords: 'guitar music band'),
      (emoji: '🎵', keywords: 'music song notes'),
      (emoji: '🎮', keywords: 'game gaming controller'),
      (emoji: '⚽', keywords: 'soccer football sport'),
      (emoji: '🏀', keywords: 'basketball sport'),
      (emoji: '⛷️', keywords: 'ski snow winter'),
      (emoji: '🏂', keywords: 'snowboard winter'),
      (emoji: '🎣', keywords: 'fishing fish lake'),
      (emoji: '📷', keywords: 'camera photo picture'),
      (emoji: '📚', keywords: 'books study read'),
    ],
  ),
  (
    label: 'Symbols',
    items: [
      (emoji: '⭐', keywords: 'star favorite'),
      (emoji: '✨', keywords: 'sparkles shine magic'),
      (emoji: '⚡', keywords: 'bolt lightning fast ops'),
      (emoji: '❤️', keywords: 'heart love red'),
      (emoji: '💚', keywords: 'green heart love'),
      (emoji: '💙', keywords: 'blue heart love'),
      (emoji: '🎉', keywords: 'party tada celebrate congrats'),
      (emoji: '💯', keywords: 'hundred perfect agree'),
      (emoji: '✅', keywords: 'check yes done ok'),
      (emoji: '❌', keywords: 'cross no cancel wrong'),
      (emoji: '🎯', keywords: 'target goal bullseye'),
      (emoji: '🚩', keywords: 'flag marker waypoint'),
      (emoji: '📍', keywords: 'pin location place'),
      (emoji: '🔔', keywords: 'bell notify alert'),
      (emoji: '💬', keywords: 'chat talk message'),
      (emoji: '🚀', keywords: 'rocket launch space'),
      (emoji: '🌍', keywords: 'earth world globe'),
      (emoji: '❄️', keywords: 'snow cold winter'),
      (emoji: '🌈', keywords: 'rainbow color'),
      (emoji: '🍀', keywords: 'clover luck green'),
    ],
  ),
];

/// All built-in emoji choices across every category (exposed for tests).
Iterable<EmojiChoice> get builtInEmojiChoices =>
    _emojiCategories.expand((c) => c.items);

/// Whether [raw] is a valid single custom emoji for the wire format
/// (1 emoji grapheme, `<= 32` UTF-8 bytes, no whitespace/control chars).
bool _isCustomEmoji(String raw) => isValidSingleEmoji(raw);

/// A single member's circular avatar, deterministically coloured by [id].
class MemberAvatar extends StatelessWidget {
  const MemberAvatar({
    super.key,
    required this.id,
    required this.label,
    this.radius = 20,
    this.borderColor,
    this.borderWidth = 0,
  });

  final String id;
  final String label;
  final double radius;
  final Color? borderColor;
  final double borderWidth;

  @override
  Widget build(BuildContext context) {
    final colors = avatarColorsForId(id, Theme.of(context).brightness);
    final inner = CircleAvatar(
      radius: radius - borderWidth,
      backgroundColor: colors.bg,
      foregroundColor: colors.fg,
      child: Text(
        avatarInitial(label),
        style: TextStyle(
          fontSize: (radius - borderWidth) * 0.85,
          fontWeight: FontWeight.w600,
        ),
      ),
    );
    if (borderWidth <= 0 || borderColor == null) return inner;
    return Container(
      width: radius * 2,
      height: radius * 2,
      decoration: BoxDecoration(shape: BoxShape.circle, color: borderColor),
      alignment: Alignment.center,
      child: inner,
    );
  }
}

/// A conversation's avatar:
/// 1. Custom shared [Conversation.avatar] (emoji, wire icon, or explicit colour
///    with the conversation's initial).
/// 2. 1:1 unnamed conversation (`others.length == 1`): single [MemberAvatar].
/// 3. Unnamed multi-member group (`others.length >= 2`): stacked two-member
///    circles in deterministic per-member colours.
/// 4. Named group or solo conversation: single circle in deterministic tag
///    colour with the first letter of the name (or group icon when solo &
///    unnamed).
class ConversationAvatar extends StatelessWidget {
  const ConversationAvatar(
    this.c, {
    super.key,
    this.peers = const [],
    this.names = const {},
    this.me,
    this.radius = 20,
  });

  final Conversation c;
  final List<Peer> peers;
  final Map<String, String> names;
  final Me? me;
  final double radius;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final brightness = theme.brightness;
    final title = convTitle(c, peers: peers, names: names, me: me?.id);

    // 1. Custom shared avatar (emoji, icon, or explicit colour).
    if (c.avatar case final av?) {
      final colors =
          avatarSwatch(av.color, brightness) ??
          avatarColorsForId(c.id, brightness);
      return _customCircle(
        key: ValueKey('custom avatar ${c.id}'),
        colors: colors,
        avatar: av,
        fallbackInitial: c.name.isNotEmpty ? avatarInitial(c.name) : null,
        radius: radius,
      );
    }

    // Order other members with named members first, matching convTitle.
    final others = [
      for (final m in c.members)
        if (m != me?.id) m,
    ];
    final ordered = [
      for (final m in others)
        if (chatName(m, names, peers) != null) m,
      for (final m in others)
        if (chatName(m, names, peers) == null) m,
    ];

    String labelFor(String id) => displayName(
      id,
      members: c.members,
      names: names,
      peers: peers,
      me: me,
    );

    // 2. Unnamed 1:1 conversation: single peer avatar.
    if (ordered.length == 1 && c.name.isEmpty) {
      final other = ordered.first;
      return MemberAvatar(
        key: ValueKey('peer avatar ${c.id}'),
        id: other,
        label: labelFor(other),
        radius: radius,
      );
    }

    // 3. Unnamed multi-member group: stacked two-member circles.
    if (ordered.length >= 2 && c.name.isEmpty) {
      final miniRadius = radius * 0.64;
      final size = radius * 2;
      return SizedBox(
        key: ValueKey('stacked avatar ${c.id}'),
        width: size,
        height: size,
        child: Stack(
          clipBehavior: Clip.none,
          children: [
            Positioned(
              left: 0,
              top: 0,
              child: MemberAvatar(
                id: ordered[0],
                label: labelFor(ordered[0]),
                radius: miniRadius,
              ),
            ),
            Positioned(
              right: 0,
              bottom: 0,
              child: MemberAvatar(
                id: ordered[1],
                label: labelFor(ordered[1]),
                radius: miniRadius,
                borderColor: theme.colorScheme.surface,
                borderWidth: radius >= 30 ? 2.5 : 1.5,
              ),
            ),
          ],
        ),
      );
    }

    // 4. Named conversation or solo unnamed conversation.
    final colors = avatarColorsForId(c.id, brightness);
    return CircleAvatar(
      radius: radius,
      backgroundColor: colors.bg,
      foregroundColor: colors.fg,
      child: c.name.isEmpty && ordered.isEmpty
          ? Icon(Icons.group_outlined, size: radius * 1.05)
          : Text(
              avatarInitial(title),
              style: TextStyle(
                fontSize: radius * 0.85,
                fontWeight: FontWeight.w600,
              ),
            ),
    );
  }
}

Widget _customCircle({
  Key? key,
  required AvatarColors colors,
  required GroupAvatar avatar,
  required String? fallbackInitial,
  required double radius,
}) {
  Widget child;
  if (avatar.emoji case final e? when e.isNotEmpty) {
    child = CenteredEmoji(e, size: radius * 0.95);
  } else if (groupIconData(avatar.icon) case final icon?) {
    child = Icon(icon, size: radius * 1.05, color: colors.fg);
  } else if (fallbackInitial != null) {
    child = Text(
      fallbackInitial,
      style: TextStyle(fontSize: radius * 0.85, fontWeight: FontWeight.w600),
    );
  } else {
    child = Icon(Icons.group_outlined, size: radius * 1.05, color: colors.fg);
  }
  return CircleAvatar(
    key: key,
    radius: radius,
    backgroundColor: colors.bg,
    foregroundColor: colors.fg,
    child: child,
  );
}

/// Opens a searchable emoji picker sheet. Returns the selected emoji, `''`
/// when cleared (if [clearLabel] is non-null and [currentEmoji] is non-empty),
/// or `null` when dismissed.
Future<String?> showEmojiPickerSheet(
  BuildContext context, {
  String? currentEmoji,
  String title = 'Choose emoji',
  String? clearLabel = 'Use letter',
}) => showModalBottomSheet<String>(
  context: context,
  isScrollControlled: true,
  useSafeArea: true,
  builder: (_) => _EmojiPickerSheet(
    currentEmoji: currentEmoji,
    title: title,
    clearLabel: clearLabel,
  ),
);

class _EmojiPickerSheet extends StatefulWidget {
  const _EmojiPickerSheet({
    this.currentEmoji,
    required this.title,
    this.clearLabel,
  });

  final String? currentEmoji;
  final String title;
  final String? clearLabel;

  @override
  State<_EmojiPickerSheet> createState() => _EmojiPickerSheetState();
}

class _EmojiPickerSheetState extends State<_EmojiPickerSheet> {
  final TextEditingController _search = TextEditingController();

  @override
  void dispose() {
    _search.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final raw = _search.text.trim();
    final query = raw.toLowerCase();
    final customEmoji = _isCustomEmoji(raw) ? raw : null;
    final hasExisting =
        widget.currentEmoji != null && widget.currentEmoji!.isNotEmpty;

    final filtered = [
      for (final cat in _emojiCategories)
        (
          label: cat.label,
          items: [
            for (final item in cat.items)
              if (query.isEmpty ||
                  item.emoji == raw ||
                  item.keywords.contains(query))
                item,
          ],
        ),
    ].where((c) => c.items.isNotEmpty).toList();

    return DraggableScrollableSheet(
      initialChildSize: 0.65,
      minChildSize: 0.4,
      maxChildSize: 0.9,
      expand: false,
      builder: (context, scroll) => Column(
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(
              Space.l,
              Space.m,
              Space.s,
              Space.xs,
            ),
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    widget.title,
                    style: theme.textTheme.titleMedium,
                  ),
                ),
                if (hasExisting && widget.clearLabel != null)
                  TextButton(
                    key: const Key('clear emoji'),
                    onPressed: () => Navigator.of(context).pop(''),
                    child: Text(widget.clearLabel!),
                  ),
              ],
            ),
          ),
          Padding(
            padding: const EdgeInsets.symmetric(
              horizontal: Space.l,
              vertical: Space.xs,
            ),
            child: TextField(
              key: const Key('emoji search field'),
              controller: _search,
              decoration: InputDecoration(
                hintText: 'Search or type any emoji',
                prefixIcon: const Icon(Icons.search),
                isDense: true,
                filled: true,
                fillColor: theme.colorScheme.surfaceContainerHigh,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(24),
                  borderSide: BorderSide.none,
                ),
                suffixIcon: _search.text.isEmpty
                    ? null
                    : IconButton(
                        icon: const Icon(Icons.close, size: 18),
                        onPressed: () {
                          _search.clear();
                          setState(() {});
                        },
                      ),
              ),
              onChanged: (_) => setState(() {}),
              onSubmitted: (_) {
                if (customEmoji != null) {
                  Navigator.of(context).pop(customEmoji);
                } else if (filtered.length == 1 &&
                    filtered.first.items.length == 1) {
                  Navigator.of(context).pop(filtered.first.items.first.emoji);
                }
              },
            ),
          ),
          Expanded(
            child: ListView(
              controller: scroll,
              padding: const EdgeInsets.fromLTRB(
                Space.l,
                Space.s,
                Space.l,
                Space.xl,
              ),
              children: [
                if (customEmoji != null) ...[
                  ListTile(
                    key: const Key('use custom emoji'),
                    contentPadding: EdgeInsets.zero,
                    leading: CenteredEmoji(customEmoji, size: 24),
                    title: Text('Use $customEmoji'),
                    onTap: () => Navigator.of(context).pop(customEmoji),
                  ),
                  const Divider(),
                ],
                if (filtered.isEmpty && customEmoji == null)
                  Padding(
                    padding: const EdgeInsets.symmetric(vertical: Space.xl),
                    child: Text(
                      'No matching emojis. You can also enter any emoji from your keyboard.',
                      textAlign: TextAlign.center,
                      style: theme.textTheme.bodyMedium?.copyWith(
                        color: theme.colorScheme.onSurfaceVariant,
                      ),
                    ),
                  ),
                for (final cat in filtered) ...[
                  Padding(
                    padding: const EdgeInsets.only(
                      top: Space.s,
                      bottom: Space.xs,
                    ),
                    child: Text(
                      cat.label,
                      style: theme.textTheme.labelMedium?.copyWith(
                        color: theme.colorScheme.onSurfaceVariant,
                      ),
                    ),
                  ),
                  Wrap(
                    spacing: Space.xs,
                    runSpacing: Space.xs,
                    children: [
                      for (final item in cat.items)
                        InkWell(
                          key: ValueKey('pick emoji ${item.emoji}'),
                          borderRadius: BorderRadius.circular(12),
                          onTap: () => Navigator.of(context).pop(item.emoji),
                          child: SizedBox(
                            width: 44,
                            height: 44,
                            child: Center(
                              child: CenteredEmoji(item.emoji, size: 26),
                            ),
                          ),
                        ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }
}

/// Result returned from [showGroupMetaDialog].
typedef GroupMetaResult = ({
  String name,
  GroupAvatar? avatar,
  bool postQuantum,
});

/// Opens a minimal create/edit dialog for a conversation's optional shared
/// name, optional emoji avatar (via picker sheet), and optional swatch colour
/// (spec/mls.md §4), and with [choosePostQuantum] its type, which is fixed once
/// created (§1). Returns null when cancelled.
Future<GroupMetaResult?> showGroupMetaDialog(
  BuildContext context, {
  required String title,
  required String submitLabel,
  String initialName = '',
  GroupAvatar? initialAvatar,
  String previewId = 'preview',
  bool choosePostQuantum = false,
}) => showDialog<GroupMetaResult>(
  context: context,
  builder: (_) => _GroupMetaDialog(
    title: title,
    submitLabel: submitLabel,
    initialName: initialName,
    initialAvatar: initialAvatar,
    previewId: previewId,
    choosePostQuantum: choosePostQuantum,
  ),
);

class _GroupMetaDialog extends StatefulWidget {
  const _GroupMetaDialog({
    required this.title,
    required this.submitLabel,
    required this.initialName,
    required this.initialAvatar,
    required this.previewId,
    required this.choosePostQuantum,
  });

  final String title;
  final String submitLabel;
  final String initialName;
  final GroupAvatar? initialAvatar;
  final String previewId;
  final bool choosePostQuantum;

  @override
  State<_GroupMetaDialog> createState() => _GroupMetaDialogState();
}

class _GroupMetaDialogState extends State<_GroupMetaDialog> {
  late final TextEditingController _name = TextEditingController(
    text: widget.initialName,
  );
  late String _emoji = widget.initialAvatar?.emoji ?? '';
  late int _color = widget.initialAvatar?.color ?? 0;
  bool _postQuantum = false;

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  GroupAvatar? get _selectedAvatar {
    if (_emoji.isNotEmpty) {
      return GroupAvatar(color: _color, emoji: _emoji);
    }
    if (_color != 0) {
      return GroupAvatar(color: _color, icon: 0);
    }
    return null;
  }

  bool get _canSubmit => groupNameProblem(_name.text) == null;

  Future<void> _pickEmoji() async {
    final picked = await showEmojiPickerSheet(
      context,
      currentEmoji: _emoji,
    );
    if (picked != null && mounted) {
      setState(() => _emoji = picked);
    }
  }

  void _submit() {
    if (!_canSubmit) return;
    Navigator.of(context).pop((
      name: _name.text.trim(),
      avatar: _selectedAvatar,
      postQuantum: _postQuantum,
    ));
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final nameErr = groupNameProblem(_name.text);
    final trimmedName = _name.text.trim();
    final previewColors =
        avatarSwatch(_color, theme.brightness) ??
        avatarColorsForId(widget.previewId, theme.brightness);

    return AlertDialog(
      title: Text(widget.title),
      content: SizedBox(
        width: 320,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Center(
                child: Column(
                  children: [
                    InkWell(
                      key: const Key('pick avatar emoji'),
                      customBorder: const CircleBorder(),
                      onTap: _pickEmoji,
                      child: Stack(
                        clipBehavior: Clip.none,
                        children: [
                          CircleAvatar(
                            radius: 36,
                            backgroundColor: previewColors.bg,
                            foregroundColor: previewColors.fg,
                            child: _emoji.isNotEmpty
                                ? CenteredEmoji(_emoji, size: 34)
                                : trimmedName.isNotEmpty
                                ? Text(
                                    avatarInitial(trimmedName),
                                    style: const TextStyle(
                                      fontSize: 28,
                                      fontWeight: FontWeight.w600,
                                    ),
                                  )
                                : const Icon(Icons.group_outlined, size: 32),
                          ),
                          Positioned(
                            right: -2,
                            bottom: -2,
                            child: Container(
                              padding: const EdgeInsets.all(5),
                              decoration: BoxDecoration(
                                color: scheme.surface,
                                shape: BoxShape.circle,
                                border: Border.all(
                                  color: scheme.outlineVariant,
                                ),
                              ),
                              child: Icon(
                                Icons.add_reaction_outlined,
                                size: 16,
                                color: scheme.onSurfaceVariant,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: Space.xs),
                    Text(
                      _emoji.isEmpty
                          ? 'Tap to pick emoji'
                          : 'Tap to change emoji',
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: scheme.onSurfaceVariant,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: Space.l),
              TextField(
                key: const Key('group name field'),
                controller: _name,
                autofocus: true,
                textCapitalization: TextCapitalization.sentences,
                decoration: InputDecoration(
                  labelText: 'Name (optional)',
                  helperText: 'Leave blank for 1:1 chats',
                  errorText: nameErr,
                ),
                onChanged: (_) => setState(() {}),
                onSubmitted: (_) => _submit(),
              ),
              if (widget.choosePostQuantum) ...[
                const SizedBox(height: Space.s),
                PostQuantumSwitch(
                  value: _postQuantum,
                  onChanged: (v) => setState(() => _postQuantum = v),
                ),
              ],
              const SizedBox(height: Space.l),
              Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  for (var c = 1; c <= avatarSwatchCount; c++)
                    _ColorDot(
                      key: ValueKey('avatar color $c'),
                      colors: avatarSwatch(c, theme.brightness)!,
                      selected: _color == c,
                      onTap: () =>
                          setState(() => _color = _color == c ? 0 : c),
                    ),
                ],
              ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('save group meta'),
          onPressed: _canSubmit ? _submit : null,
          child: Text(widget.submitLabel),
        ),
      ],
    );
  }
}

class _ColorDot extends StatelessWidget {
  const _ColorDot({
    super.key,
    required this.colors,
    required this.selected,
    required this.onTap,
  });

  final AvatarColors colors;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return InkResponse(
      onTap: onTap,
      radius: 18,
      child: Container(
        width: 28,
        height: 28,
        decoration: BoxDecoration(
          shape: BoxShape.circle,
          color: colors.bg,
          border: Border.all(
            color: selected ? scheme.primary : colors.fg.withValues(alpha: 0.25),
            width: selected ? 2.5 : 1,
          ),
        ),
        child: selected ? Icon(Icons.check, size: 16, color: colors.fg) : null,
      ),
    );
  }
}
