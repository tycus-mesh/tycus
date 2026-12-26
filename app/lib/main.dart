import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'facade.dart';
import 'licenses.dart';
import 'notify.dart';
import 'providers.dart';
import 'src/rust/frb_generated.dart';
import 'ui/app.dart';
import 'ui/common.dart';
import 'ui/theme.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  registerTycusLicenses();
  try {
    await RustLib.init();
    final notifications = await PlatformNotifications.create();
    runApp(
      ProviderScope(
        // No automatic retries: the next change tick asks again anyway.
        retry: (_, _) => null,
        overrides: [
          facadeProvider.overrideWithValue(RustFacade()),
          notificationsProvider.overrideWithValue(notifications),
        ],
        child: const TycusApp(),
      ),
    );
  } catch (e, st) {
    debugPrint('startup failed: $e\n$st');
    runApp(
      MaterialApp(
        title: 'Tycus',
        theme: tycusTheme(Brightness.light),
        darkTheme: tycusTheme(Brightness.dark),
        themeMode: ThemeMode.system,
        home: Scaffold(
          body: SafeArea(
            child: ErrorState(e, title: "Couldn't start Tycus"),
          ),
        ),
      ),
    );
  }
}
