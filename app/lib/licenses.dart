import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// AGPL-3.0-or-later Appropriate Legal Notice shown in `showLicensePage`.
const tycusLegalese =
    'Copyright (c) 2026 Circuit Dojo LLC.\n'
    'Licensed under the GNU Affero General Public License v3.0 or later '
    '(AGPL-3.0-or-later). Provided with NO WARRANTY. '
    'See the Tycus entry below for the full licence text and '
    'third-party Rust and native notices.';

const _agplAsset = 'assets/licenses/LICENSE-AGPL';
const _noticesAsset = 'assets/licenses/THIRD-PARTY-NOTICES.txt';

bool _registered = false;
List<LicenseEntry>? _cachedEntries;

/// Splits `THIRD-PARTY-NOTICES.txt` (`=== Heading ===` sections) into
/// [LicenseEntry] items for Flutter's [LicenseRegistry].
List<LicenseEntry> parseNoticeSections(String raw) {
  final header = RegExp(r'^=== (.+) ===$');
  final entries = <LicenseEntry>[];
  String? currentHeading;
  final body = StringBuffer();

  void flush() {
    final heading = currentHeading;
    if (heading == null) return;
    final text = body.toString().trim();
    if (text.isNotEmpty) {
      entries.add(LicenseEntryWithLineBreaks([heading], text));
    }
    body.clear();
  }

  for (final rawLine in raw.split('\n')) {
    final line = rawLine.endsWith('\r')
        ? rawLine.substring(0, rawLine.length - 1)
        : rawLine;
    final match = header.firstMatch(line.trimRight());
    if (match != null) {
      flush();
      currentHeading = match.group(1)!.trim();
    } else if (currentHeading != null) {
      body.writeln(line);
    }
  }
  flush();
  return entries;
}

/// Resets cached entries and the idempotency guard for tests that call
/// `LicenseRegistry.reset`.
@visibleForTesting
void resetTycusLicensesForTest() {
  _registered = false;
  _cachedEntries = null;
}

/// Registers Tycus's AGPL-3.0-or-later licence and bundled third-party
/// Rust/native notices with Flutter's [LicenseRegistry]. Safe to call more
/// than once.
void registerTycusLicenses() {
  if (_registered) return;
  _registered = true;
  LicenseRegistry.addLicense(() async* {
    var entries = _cachedEntries;
    if (entries == null) {
      final agpl = await rootBundle.loadString(_agplAsset);
      final notices = await rootBundle.loadString(_noticesAsset);
      entries = [
        LicenseEntryWithLineBreaks(
          const ['Tycus'],
          'Copyright (c) 2026 Circuit Dojo LLC.\n'
          'Trademarks of Circuit Dojo LLC and Tycus are not granted by this '
          'licence; see the repository LICENSE file.\n\n'
          '${agpl.trim()}',
        ),
        ...parseNoticeSections(notices),
      ];
      _cachedEntries = entries;
    }
    for (final entry in entries) {
      yield entry;
    }
  });
}
