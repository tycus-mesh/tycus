import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tycus/facade.dart';
import 'package:tycus/notify.dart';
import 'package:tycus/providers.dart';
import 'package:tycus/share_receive.dart' show maxTextBytes;
import 'package:tycus/ui/conversation.dart';
import 'package:tycus/ui/links.dart';

import 'fake_facade.dart';

const _me = 'aa11bb22cc33dd44';

final _noon = () {
  final n = DateTime.now();
  return DateTime(n.year, n.month, n.day, 12).millisecondsSinceEpoch ~/ 1000;
}();

Message _msg(String id, String text, {bool mine = false, String? delivery}) =>
    Message(
      from: mine ? _me : 'bob1',
      mine: mine,
      id: id,
      text: text,
      atS: _noon,
      delivery: delivery,
      originTag: 'c1',
      reactions: const [],
    );

Widget _harness(
  FakeFacade f, {
  required OpenUri openUri,
}) => ProviderScope(
  retry: (_, _) => null,
  overrides: [
    facadeProvider.overrideWithValue(f),
    notificationsProvider.overrideWithValue(null),
    openUriProvider.overrideWithValue(openUri),
  ],
  child: const MaterialApp(home: ConversationScreen(id: 'c1')),
);

/// Invokes the `TapGestureRecognizer` on the first `TextSpan` matching [text]
/// inside [RichText] widgets in the tree.
void _tapLinkSpan(WidgetTester tester, String text) {
  var tapped = false;
  for (final w in tester.widgetList<RichText>(find.byType(RichText))) {
    w.text.visitChildren((span) {
      if (span is TextSpan && span.text == text && span.recognizer != null) {
        (span.recognizer! as TapGestureRecognizer).onTap?.call();
        tapped = true;
        return false;
      }
      return true;
    });
    if (tapped) break;
  }
  expect(tapped, isTrue, reason: 'no clickable span found for "$text"');
}

void main() {
  group('parseMessageSpans', () {
    test('plain text with no links', () {
      expect(parseMessageSpans(''), isEmpty);
      expect(parseMessageSpans('hello world'), [
        const TextSegment.plain('hello world'),
      ]);
    });

    test('explicit http and https links with trailing punctuation trimmed', () {
      final segs = parseMessageSpans(
        'Check https://example.com/a?x=1&y=2#top, or http://192.168.1.1:8080/status!',
      );
      expect(segs.length, 5);
      expect(segs[0], const TextSegment.plain('Check '));
      expect(segs[1].link?.kind, LinkKind.web);
      expect(segs[1].link?.display, 'https://example.com/a?x=1&y=2#top');
      expect(
        segs[1].link?.uri,
        Uri.parse('https://example.com/a?x=1&y=2#top'),
      );
      expect(segs[2], const TextSegment.plain(', or '));
      expect(segs[3].link?.display, 'http://192.168.1.1:8080/status');
      expect(segs[4], const TextSegment.plain('!'));
    });

    test('keeps balanced parentheses in URLs and strips outer ones', () {
      final wiki = parseMessageSpans(
        'See (https://en.wikipedia.org/wiki/LoRa_(protocol)).',
      );
      expect(wiki.length, 3);
      expect(wiki[0], const TextSegment.plain('See ('));
      expect(
        wiki[1].link?.display,
        'https://en.wikipedia.org/wiki/LoRa_(protocol)',
      );
      expect(wiki[2], const TextSegment.plain(').'));

      final wrapped = parseMessageSpans('[https://example.com/test]');
      expect(wrapped[1].link?.display, 'https://example.com/test');
    });

    test('preserves the clickable text at the message size limit', () {
      const base = 'https://example.com/';
      const balanced = '(a)[b]{c}';
      const suffix = ']!).},';
      final path =
          'a' * (maxTextBytes - base.length - balanced.length - suffix.length);
      final link = '$base$path$balanced';
      final spans = parseMessageSpans('$link$suffix');
      expect(spans, hasLength(2));
      expect(spans.first.link?.display, link);
      expect(spans.first.link?.uri, Uri.parse(link));
      expect(spans.last, const TextSegment.plain(suffix));
    });

    test('merges coordinates and URIs in source order', () {
      const web = 'https://example.com/?ll=12.345,45.678';
      const geo = 'geo:30.123,40.567';
      const text = '10.123,20.567 $web; $geo 50.123,60.567 https://end.test';
      final spans = parseMessageSpans(text);
      expect(spans.map((s) => s.text).join(), text);
      expect(spans.where((s) => s.link != null).map((s) => s.text), [
        '10.123,20.567',
        web,
        geo,
        '50.123,60.567',
        'https://end.test',
      ]);
    });

    test('ignores bare domains and non-http(s) schemes', () {
      for (final sample in const [
        'visit example.com or node.conf or chat.db',
        'javascript:alert(1)',
        'file:///etc/passwd',
        'tel:+15551234567',
        'mailto:alice@example.com',
        'intent://scan/#Intent;end',
        'data:text/html,<h1>hi</h1>',
        'ftp://files.example.com/a',
        'http://',
        'https://...',
      ]) {
        final segs = parseMessageSpans(sample);
        expect(
          segs.where((s) => s.link != null),
          isEmpty,
          reason: 'should not linkify: $sample',
        );
      }
    });

    test('parses explicit geo: URIs and rejects invalid coordinates', () {
      final bare = parseMessageSpans('Camp at geo:45.5231,-122.6765.');
      expect(bare.length, 3);
      expect(bare[1].link?.kind, LinkKind.location);
      expect(bare[1].link?.display, 'geo:45.5231,-122.6765');
      expect(
        bare[1].link?.uri,
        Uri.parse('geo:45.5231,-122.6765?q=45.5231,-122.6765'),
      );
      expect(
        bare[1].link?.fallbackUri,
        Uri.parse('maps:?ll=45.5231,-122.6765&q=45.5231,-122.6765'),
      );

      final withQuery = parseMessageSpans(
        'geo:37.7749,-122.4194?q=37.7749,-122.4194(Base)',
      );
      expect(
        withQuery.single.link?.uri.toString(),
        'geo:37.7749,-122.4194?q=37.7749,-122.4194(Base)',
      );

      // Out of latitude/longitude bounds.
      expect(
        parseMessageSpans('geo:91.0,10.0').where((s) => s.link != null),
        isEmpty,
      );
      expect(
        parseMessageSpans('geo:10.0,181.0').where((s) => s.link != null),
        isEmpty,
      );
    });

    test('parses plain decimal GPS coordinates without false positives', () {
      final segs = parseMessageSpans('Meet at 37.7749, -122.4194 tomorrow.');
      expect(segs.length, 3);
      expect(segs[0], const TextSegment.plain('Meet at '));
      expect(segs[1].link?.kind, LinkKind.location);
      expect(segs[1].link?.display, '37.7749, -122.4194');
      expect(
        segs[1].link?.uri,
        Uri.parse('geo:37.7749,-122.4194?q=37.7749,-122.4194'),
      );
      expect(segs[2], const TextSegment.plain(' tomorrow.'));

      // Negative & compact form inside parens.
      final southern = parseMessageSpans('(-33.8688,151.2093)');
      expect(southern[1].link?.display, '-33.8688,151.2093');

      // Coordinates inside a URL stay part of the URL, not double-matched.
      final inUrl = parseMessageSpans(
        'https://maps.example.com/?ll=37.7749,-122.4194',
      );
      expect(inUrl.length, 1);
      expect(inUrl.single.link?.kind, LinkKind.web);

      // Rejects <3 decimals, IPs, and out-of-range values.
      for (final bad in const [
        '1.5, 2.0',
        '10.12, 20.34',
        '192.168.1.1, 10.0.0.1',
        '95.1234, 10.1234',
        '10.1234, -185.1234',
      ]) {
        expect(
          parseMessageSpans(bad).where((s) => s.link != null),
          isEmpty,
          reason: 'should not match coords in: $bad',
        );
      }
    });
  });

  group('bubble links and long-press copy', () {
    String? copiedClipboard;

    setUp(() {
      copiedClipboard = null;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(SystemChannels.platform, (call) async {
            if (call.method == 'Clipboard.setData') {
              copiedClipboard = (call.arguments as Map)['text'] as String?;
            }
            return null;
          });
    });

    tearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(SystemChannels.platform, null);
    });

    FakeFacade facade(List<Message> msgs) => FakeFacade()
      ..convs = [
        conv('c1', 'room', members: [_me, 'bob1']),
      ]
      ..histories = {'c1': msgs};

    testWidgets('tapping a web link confirms before opening, cancel does not '
        'launch, copy copies link', (tester) async {
      final opened = <Uri>[];
      final f = facade([_msg('a', 'See https://example.com/docs for info.')]);
      await tester.pumpWidget(
        _harness(
          f,
          openUri: (uri) async {
            opened.add(uri);
            return true;
          },
        ),
      );
      await tester.pumpAndSettle();

      // Tap link -> confirmation dialog appears; Cancel does nothing.
      _tapLinkSpan(tester, 'https://example.com/docs');
      await tester.pumpAndSettle();
      expect(find.text('Open link?'), findsOneWidget);
      expect(find.text('https://example.com/docs'), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(opened, isEmpty);

      // Tap link -> Copy link copies only the URL.
      _tapLinkSpan(tester, 'https://example.com/docs');
      await tester.pumpAndSettle();
      await tester.tap(find.text('Copy link'));
      await tester.pumpAndSettle();
      expect(copiedClipboard, 'https://example.com/docs');
      expect(find.text('Link copied'), findsOneWidget);
      expect(opened, isEmpty);

      // Tap link -> Open launches external URI.
      _tapLinkSpan(tester, 'https://example.com/docs');
      await tester.pumpAndSettle();
      await tester.tap(find.text('Open'));
      await tester.pumpAndSettle();
      expect(opened, [Uri.parse('https://example.com/docs')]);
    });

    testWidgets('tapping coordinates confirms and launches geo: URI', (
      tester,
    ) async {
      final opened = <Uri>[];
      final f = facade([_msg('a', 'Trailhead: 45.5231, -122.6765')]);
      await tester.pumpWidget(
        _harness(
          f,
          openUri: (uri) async {
            opened.add(uri);
            return true;
          },
        ),
      );
      await tester.pumpAndSettle();

      _tapLinkSpan(tester, '45.5231, -122.6765');
      await tester.pumpAndSettle();
      expect(find.text('Open location?'), findsOneWidget);
      await tester.tap(find.text('Open'));
      await tester.pumpAndSettle();
      expect(opened, [Uri.parse('geo:45.5231,-122.6765?q=45.5231,-122.6765')]);
    });

    testWidgets('failed launch shows snack bar', (tester) async {
      final f = facade([_msg('a', 'https://example.com')]);
      await tester.pumpWidget(_harness(f, openUri: (_) async => false));
      await tester.pumpAndSettle();

      _tapLinkSpan(tester, 'https://example.com');
      await tester.pumpAndSettle();
      await tester.tap(find.text('Open'));
      await tester.pumpAndSettle();
      expect(find.text('No app found to open this link'), findsOneWidget);
    });

    testWidgets('long-press on a linked bubble still opens message actions; '
        'failed bubble still retries on tap', (tester) async {
      final f = facade([
        _msg('a', 'Visit https://example.com'),
        _msg('b', 'failed text', mine: true, delivery: 'not_delivered'),
      ]);
      await tester.pumpWidget(_harness(f, openUri: (_) async => true));
      await tester.pumpAndSettle();

      await tester.longPress(find.text('Visit https://example.com'));
      await tester.pumpAndSettle();
      expect(find.text('Copy'), findsOneWidget);
      expect(find.text('Delete'), findsOneWidget);
      await tester.tap(find.text('Copy'));
      await tester.pumpAndSettle();
      expect(copiedClipboard, 'Visit https://example.com');
      expect(find.text('Message copied'), findsOneWidget);

      await tester.tap(find.text('failed text'));
      await tester.pumpAndSettle();
      expect(f.calls, contains('retry c1 b'));
    });
  });
}
