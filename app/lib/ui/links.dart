import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:url_launcher/url_launcher.dart';

import 'common.dart';
import 'theme.dart';

/// What kind of target a link in a message points to.
enum LinkKind { web, location }

/// A parsed link inside a chat message: either an explicit `http(s)://` URL,
/// an explicit `geo:` URI, or a decimal latitude/longitude coordinate pair.
@immutable
class MessageLink {
  const MessageLink({
    required this.kind,
    required this.display,
    required this.uri,
    this.fallbackUri,
  });

  final LinkKind kind;

  /// The exact substring as written in the message.
  final String display;

  /// Primary URI to launch externally.
  final Uri uri;

  /// Optional fallback URI (e.g. Apple Maps `maps:` when `geo:` has no handler
  /// on iOS).
  final Uri? fallbackUri;

  @override
  bool operator ==(Object other) =>
      other is MessageLink &&
      kind == other.kind &&
      display == other.display &&
      uri == other.uri &&
      fallbackUri == other.fallbackUri;

  @override
  int get hashCode => Object.hash(kind, display, uri, fallbackUri);

  @override
  String toString() => 'MessageLink($kind, $display -> $uri)';
}

/// One piece of a message's text: either plain text ([link] is null) or a
/// clickable [link] whose [MessageLink.display] equals [text].
@immutable
class TextSegment {
  const TextSegment.plain(this.text) : link = null;

  TextSegment.link(MessageLink this.link) : text = link.display;

  final String text;
  final MessageLink? link;

  @override
  bool operator ==(Object other) =>
      other is TextSegment && text == other.text && link == other.link;

  @override
  int get hashCode => Object.hash(text, link);

  @override
  String toString() => link == null ? 'Plain($text)' : 'Link($link)';
}

/// Matches explicit `http://` or `https://` URLs, or RFC 5870 `geo:` URIs.
final _uriPattern = RegExp(
  r'(?<![\w])(?:https?://[^\s<>"]+|geo:[+-]?\d+(?:\.\d+)?,[+-]?\d+(?:\.\d+)?(?:,[+-]?\d+(?:\.\d+)?)?(?:;[^\s<>"]*)?(?:\?[^\s<>"]*)?)',
  caseSensitive: false,
);

/// Matches `geo:` coordinates (`lat,lon`) at the start of a `geo:` URI.
final _geoCoords = RegExp(
  r'^geo:([+-]?\d+(?:\.\d+)?),([+-]?\d+(?:\.\d+)?)',
  caseSensitive: false,
);

/// Matches plain decimal GPS coordinates with at least 3 decimal places on
/// both latitude and longitude (e.g. `37.7749, -122.4194`). Requiring 3+
/// decimals avoids false positives on ordinary numbers like `1.5, 2.0`.
final _coordPattern = RegExp(
  r'(?<![\w\-+/:]|\d\.)([+-]?\d{1,2}\.\d{3,}),\s*([+-]?\d{1,3}\.\d{3,})(?![\w\-+]|\.\d)',
);

const _trailingSimple = {'.', ',', ';', ':', '!', '?', "'", '"', '…'};
const _closingBrackets = {')': '(', ']': '[', '}': '{'};

/// Strips sentence punctuation and unmatched closing brackets from the end of
/// a URL or `geo:` match while keeping balanced brackets (such as Wikipedia
/// paths like `https://en.wikipedia.org/wiki/LoRa_(protocol)`).
String _trimTrailing(String raw) {
  var end = raw.length;
  final excess = <String, int>{};
  while (end > 0) {
    final last = raw[end - 1];
    if (!_trailingSimple.contains(last)) {
      final open = _closingBrackets[last];
      if (open == null) break;
      // Count each bracket pair only on first use. Trimming a closer then
      // reduces its excess by one, without changing any other pair's count.
      final count =
          excess[last] ??
          last.allMatches(raw).length - open.allMatches(raw).length;
      if (count <= 0) break;
      excess[last] = count - 1;
    }
    end--;
  }
  return end == raw.length ? raw : raw.substring(0, end);
}

bool _validLatLon(double? lat, double? lon) =>
    lat != null &&
    lon != null &&
    lat.isFinite &&
    lon.isFinite &&
    lat >= -90.0 &&
    lat <= 90.0 &&
    lon >= -180.0 &&
    lon <= 180.0;

MessageLink? _parseUriCandidate(String trimmed) {
  final lower = trimmed.toLowerCase();
  if (lower.startsWith('http://') || lower.startsWith('https://')) {
    final uri = Uri.tryParse(trimmed);
    if (uri == null ||
        (uri.scheme != 'http' && uri.scheme != 'https') ||
        uri.host.isEmpty ||
        !RegExp(r'[a-zA-Z0-9]').hasMatch(uri.host)) {
      return null;
    }
    return MessageLink(kind: LinkKind.web, display: trimmed, uri: uri);
  }
  if (lower.startsWith('geo:')) {
    final m = _geoCoords.firstMatch(trimmed);
    if (m == null) return null;
    final latStr = m.group(1)!;
    final lonStr = m.group(2)!;
    final lat = double.tryParse(latStr);
    final lon = double.tryParse(lonStr);
    if (!_validLatLon(lat, lon)) return null;
    final parsed = Uri.tryParse(trimmed);
    if (parsed == null || parsed.scheme != 'geo') return null;
    // Add `?q=lat,lon` when no query is given so Android/OsmAnd drops a pin.
    final launchUri = parsed.hasQuery
        ? parsed
        : Uri.parse('geo:$latStr,$lonStr?q=$latStr,$lonStr');
    return MessageLink(
      kind: LinkKind.location,
      display: trimmed,
      uri: launchUri,
      fallbackUri: Uri.parse('maps:?ll=$latStr,$lonStr&q=$latStr,$lonStr'),
    );
  }
  return null;
}

/// Splits [text] into alternating plain and clickable link segments.
///
/// Only explicit `http://`, `https://`, `geo:`, and decimal GPS coordinates
/// (3+ decimal places) are turned into links. Bare hostnames and other URI
/// schemes (`javascript:`, `file:`, `tel:`, etc.) stay plain text.
List<TextSegment> parseMessageSpans(String text) {
  if (text.isEmpty) return const [];

  // Pass 1: find explicit `http(s)://` and `geo:` URIs.
  final uris = <({int start, int end, MessageLink link})>[];
  for (final m in _uriPattern.allMatches(text)) {
    final trimmed = _trimTrailing(m.group(0)!);
    if (trimmed.isEmpty) continue;
    final link = _parseUriCandidate(trimmed);
    if (link != null) {
      uris.add((start: m.start, end: m.start + trimmed.length, link: link));
    }
  }

  final out = <TextSegment>[];
  var cursor = 0;
  void addLink(int start, MessageLink link) {
    if (cursor < start) {
      out.add(TextSegment.plain(text.substring(cursor, start)));
    }
    out.add(TextSegment.link(link));
    cursor = start + link.display.length;
  }

  // Both match streams are in text order. Emit any earlier URIs, then only
  // the next URI can overlap the current coordinate pair.
  var nextUri = 0;
  for (final m in _coordPattern.allMatches(text)) {
    while (nextUri < uris.length && uris[nextUri].end <= m.start) {
      final uri = uris[nextUri++];
      addLink(uri.start, uri.link);
    }
    if (nextUri < uris.length && uris[nextUri].start < m.end) continue;
    final latStr = m.group(1)!;
    final lonStr = m.group(2)!;
    final lat = double.tryParse(latStr);
    final lon = double.tryParse(lonStr);
    if (!_validLatLon(lat, lon)) continue;
    addLink(
      m.start,
      MessageLink(
        kind: LinkKind.location,
        display: m.group(0)!,
        uri: Uri.parse('geo:$latStr,$lonStr?q=$latStr,$lonStr'),
        fallbackUri: Uri.parse('maps:?ll=$latStr,$lonStr&q=$latStr,$lonStr'),
      ),
    );
  }
  while (nextUri < uris.length) {
    final uri = uris[nextUri++];
    addLink(uri.start, uri.link);
  }
  if (cursor < text.length) {
    out.add(TextSegment.plain(text.substring(cursor)));
  }
  return out;
}

/// Launches [uri] in an external application; returns whether an app opened it.
typedef OpenUri = Future<bool> Function(Uri uri);

/// External URL launcher (`url_launcher`); tests override it.
final openUriProvider = Provider<OpenUri>(
  (_) =>
      (uri) => launchUrl(uri, mode: LaunchMode.externalApplication),
);

/// Asks the user to confirm before leaving Tycus to open [link], or lets them
/// copy it instead. Never fetches link previews or metadata.
Future<void> confirmAndOpenLink(
  BuildContext context,
  WidgetRef ref,
  MessageLink link,
) async {
  final isLocation = link.kind == LinkKind.location;
  final choice = await showDialog<_LinkAction>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(isLocation ? 'Open location?' : 'Open link?'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            isLocation
                ? 'This will open in your maps app outside Tycus.'
                : 'This will open in your browser outside Tycus.',
          ),
          const SizedBox(height: Space.m),
          SelectableText(link.display, style: monoStyle(context)),
        ],
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(_LinkAction.copy),
          child: Text(isLocation ? 'Copy' : 'Copy link'),
        ),
        TextButton(
          onPressed: () => Navigator.of(context).pop(_LinkAction.cancel),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: () => Navigator.of(context).pop(_LinkAction.open),
          child: const Text('Open'),
        ),
      ],
    ),
  );
  if (!context.mounted) return;
  if (choice == _LinkAction.copy) {
    copyText(context, link.display, isLocation ? 'Location' : 'Link');
    return;
  }
  if (choice != _LinkAction.open) return;

  final open = ref.read(openUriProvider);
  final messenger = ScaffoldMessenger.of(context);
  var opened = false;
  try {
    opened = await open(link.uri);
    if (!opened && link.fallbackUri != null && Platform.isIOS) {
      opened = await open(link.fallbackUri!);
    }
  } catch (_) {
    opened = false;
  }
  if (!opened) {
    messenger.showSnackBar(
      SnackBar(
        content: Text(
          isLocation
              ? 'No maps app found to open this location'
              : 'No app found to open this link',
        ),
      ),
    );
  }
}

enum _LinkAction { open, copy, cancel }
