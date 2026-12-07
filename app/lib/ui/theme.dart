import 'package:flutter/material.dart';

/// The app's design tokens: themes, status colours, spacing and the id
/// text style. Screens take colours and text sizes from here or from the
/// theme's colour scheme and text theme, never as raw values, so both light
/// and dark read well.

/// The light or dark theme, from one seed.
ThemeData tycusTheme(Brightness brightness) =>
    ThemeData(colorSchemeSeed: Colors.teal, brightness: brightness);

/// Spacing steps for padding and gaps.
abstract final class Space {
  static const double xs = 4;
  static const double s = 8;
  static const double m = 12;
  static const double l = 16;
  static const double xl = 24;
}

/// Status "ok": something is reachable or working.
Color okColor(BuildContext context) =>
    Theme.of(context).brightness == Brightness.dark
    ? Colors.green.shade300
    : Colors.green.shade700;

/// Status "off": turned off or not reachable.
Color offColor(BuildContext context) => Theme.of(context).colorScheme.outline;

/// Ids, keys and log lines: small monospace.
TextStyle monoStyle(BuildContext context) =>
    Theme.of(context).textTheme.bodySmall!.copyWith(fontFamily: 'monospace');
