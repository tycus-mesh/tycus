/// Local notifications for new messages from others, unless their
/// conversation is open in front; silent with the conversation list in
/// front (results/app_mvp.md §8). What is new is found by comparing each
/// conversation's history with the messages already seen, kept in memory
/// only: the first look after start only records them. Only unread
/// messages notify: what the stored read mark counts, as the conversation
/// list's count does.
library;

import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_local_notifications/flutter_local_notifications.dart'
    hide Message;
import 'package:flutter_local_notifications/flutter_local_notifications.dart'
    as fln
    show Message;
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'facade.dart';
import 'providers.dart';
import 'vault.dart';

/// One of a conversation's unread messages from another member, as its
/// notification lists it.
class IncomingLine {
  const IncomingLine({
    required this.from,
    required this.sender,
    required this.text,
    required this.atS,
  });

  /// The sender's node id.
  final String from;

  /// The sender as the conversation screen names them: the peer's name,
  /// else a short id.
  final String sender;
  final String text;

  /// When it arrived: Unix seconds, by this device's clock.
  final int atS;
}

/// A conversation's new messages from others, for its notification.
class Incoming {
  const Incoming({
    required this.conv,
    required this.title,
    required this.group,
    required this.lines,
    required this.unread,
  });

  final String conv;

  /// The conversation's title ([convTitle]).
  final String title;

  /// Whether more than one other member could have written: the
  /// conversation screen names senders then too.
  final bool group;

  /// The conversation's unread messages from others, oldest first, at most
  /// the last [maxLines], in history order. Never empty.
  final List<IncomingLine> lines;

  /// The conversation's unread count ([Conversation.unread]), for the
  /// launcher's badge.
  final int unread;

  /// How many messages a notification lists at most: Android shows few
  /// more.
  static const maxLines = 7;
}

/// The messages seen so far, by conversation, in memory.
class NewMessages {
  Map<String, Set<String>>? _seen;

  /// A notification for each conversation in [convs] with unread messages
  /// from others not seen before, listing all its unread messages from
  /// others ([Incoming.lines]), senders named from [peers]; all now marked
  /// seen. Unread are the last [Conversation.unread] of others' messages
  /// (history is in the node's order, the read mark a point in it): one
  /// already marked read never notifies. The first call only records what
  /// is there: history from before this process started isn't new. A
  /// conversation that appears later (just joined) is new in full.
  List<Incoming> update(
    List<(Conversation, List<Message>)> convs, {
    List<Peer> peers = const [],
    Map<String, String> names = const {},
    Me? me,
    bool redact = false,
  }) {
    final first = _seen == null;
    final old = _seen ?? {};
    final seen = <String, Set<String>>{};
    final found = <Incoming>[];
    for (final (c, msgs) in convs) {
      final ids = seen[c.id] = old[c.id] ?? {};
      final unread = msgs.reversed
          .where((m) => !m.mine && m.systemDivider == null)
          .take(c.unread)
          .toList()
          .reversed
          .toList();
      final unreadKeys = {for (final m in unread) _key(m)};
      var fresh = false;
      for (final m in msgs) {
        if (m.systemDivider != null) continue;
        final k = _key(m);
        if (ids.add(k) && !first && unreadKeys.contains(k)) fresh = true;
      }
      if (!fresh) continue;
      final shown = unread.skip(
        unread.length > Incoming.maxLines
            ? unread.length - Incoming.maxLines
            : 0,
      );
      if (redact) {
        final lastAtS = shown.last.atS.toInt();
        found.add(
          Incoming(
            conv: c.id,
            title: 'Tycus',
            group: false,
            lines: [
              IncomingLine(
                from: '',
                sender: 'Tycus',
                text: 'New message',
                atS: lastAtS,
              ),
            ],
            unread: c.unread,
          ),
        );
      } else {
        found.add(
          Incoming(
            conv: c.id,
            title: convTitle(c, peers: peers, names: names, me: me?.id),
            group: c.members.length > 2,
            lines: [
              for (final m in shown)
                IncomingLine(
                  from: m.from,
                  sender: displayName(
                    m.from,
                    members: c.members,
                    names: names,
                    peers: peers,
                    me: me,
                  ),
                  text: _notificationText(m),
                  atS: m.atS.toInt(),
                ),
            ],
            unread: c.unread,
          ),
        );
      }
    }
    _seen = seen;
    return found;
  }

  /// Message ids are scoped by owning conversation tag and sender.
  static String _key(Message m) => '${m.originTag}/${m.from}/${m.id}';

  /// Notification body for [m]: its text, or a media label when an attachment
  /// has no caption (matching `last_message` in `crates/app-core/src/lib.rs`).
  static String _notificationText(Message m) {
    if (m.text.isNotEmpty) return m.text;
    return switch (m.attachment?.mediaKind) {
      MediaKind.photo => '[Photo]',
      MediaKind.audio => '[Voice note]',
      MediaKind.video => '[Video]',
      null => m.text,
    };
  }
}

/// The screens that decide how a message notifies, in memory.
///
/// Conversation screens are open from when one opens until it closes, also
/// while another screen (Members, Share) covers it, since it marks its
/// messages read then too: a message it reads at once doesn't notify.
///
/// The conversation list is in front while its route is the top one: not
/// under a conversation, Settings or Connections, nor under a dialog or
/// sheet over it (those notify as elsewhere); its drawer open, it is.
class OpenScreens {
  final _open = <Object, String>{};
  ModalRoute<Object?>? _list;

  /// [screen] opened, showing conversation [conv].
  void show(Object screen, String conv) => _open[screen] = conv;

  /// [screen] closed.
  void hide(Object screen) => _open.remove(screen);

  /// Whether a screen shows conversation [conv]. Two can for a moment: a
  /// notification tap opens it anew as the old screen closes.
  bool isOpen(String conv) => _open.containsValue(conv);

  /// The conversation list shows in [route]; null once it doesn't.
  set list(ModalRoute<Object?>? route) => _list = route;

  /// Whether the conversation list is the top route.
  bool get listInFront => _list?.isCurrent ?? false;
}

final openScreensProvider = Provider<OpenScreens>((_) => OpenScreens());

/// How a new message notifies.
enum Alert {
  /// Not at all: its conversation is open in front, and read as it arrives.
  none,

  /// In the shade and the badge, without heads-up, sound or vibration: the
  /// conversation list is in front, where its row shows it.
  silent,

  /// In full.
  headsUp,
}

/// How a new message in conversation [conv] notifies: not while the app is
/// in the foreground ([state] `resumed`) with that conversation open;
/// silently with the conversation list in front; else in full. In the
/// background, or with the window closed and the process kept by the
/// foreground service, every conversation notifies in full.
Alert alertFor(AppLifecycleState? state, OpenScreens open, String conv) {
  if (state != AppLifecycleState.resumed) return Alert.headsUp;
  if (open.isOpen(conv)) return Alert.none;
  return open.listInFront ? Alert.silent : Alert.headsUp;
}

/// The platform's notifications.
abstract interface class Notifications {
  /// Asks to post notifications and keeps this process, with its node,
  /// running in the background. Throws [BackgroundDenied] when the system
  /// refuses because the app isn't visible. Called by [keepRunningWhenVisible].
  Future<void> keepRunning();

  /// Stops the foreground background service on Cold Lock (spec/vault.md §6).
  Future<void> stopRunning();

  /// Shows [m], replacing an earlier notification for its conversation
  /// (whose lines it lists again); [silent]: without heads-up, sound or vibration.
  Future<void> show(Incoming m, {required bool silent});

  /// Removes conversation [conv]'s notification, if one shows: it was read.
  Future<void> cancel(String conv);

  /// Whether the system lets Tycus post notifications.
  Future<bool> allowed();

  /// Shows the system's prompt to allow notifications, where it still
  /// shows one; whether they are allowed after.
  Future<bool> request();

  /// Whether the user refused the prompt and the system would show it
  /// again (Android's `shouldShowRequestPermissionRationale`): false both
  /// before the first prompt and once the system no longer shows it.
  Future<bool> canAskAgain();

  /// Opens the system's notification settings for Tycus.
  Future<void> openSettings();

  /// The conversations whose message notification was tapped while the
  /// app ran, in order. One listener: taps before it listens wait for it.
  Stream<String> get taps;

  /// The conversation whose message notification launched the app, if one
  /// did. Read once, at startup: later taps come on [taps].
  Future<String?> launchTap();
}

/// Asks the user to allow notifications: the system's prompt; or, where
/// the system no longer shows it (refused for good, or notifications
/// turned off in settings), the app's notification settings. A user who
/// just refused the prompt isn't sent to settings.
/// One who dismissed the first prompt without answering is: Android
/// doesn't count that as a refusal, so it looks as if no prompt showed.
Future<void> allowNotifications(Notifications n) async {
  final refusedBefore = await n.canAskAgain();
  if (await n.request()) return;
  // Neither before nor after: no prompt showed.
  if (!refusedBefore && !await n.canAskAgain()) await n.openSettings();
}

/// Android refused to start the foreground service because the app isn't
/// visible (Android 12+): it starts when the app is resumed next.
class BackgroundDenied implements Exception {
  const BackgroundDenied(this.message);
  final String message;
  @override
  String toString() => message;
}

/// Whether a failed service start is Android's refusal for an app in the
/// background: a ForegroundServiceStartNotAllowedException, whose Java stack
/// trace the method channel carries.
bool isBackgroundRefusal(PlatformException e) => [
  e.stacktrace,
  e.details,
  e.message,
].any((t) => '$t'.contains('ForegroundServiceStartNotAllowedException'));

/// Starts [n]'s background service while the app is in the foreground:
/// now if it is, else on its next resume, and again on a later resume when
/// the system refused it as backgrounded. Other failures go to [onError],
/// and it stops trying. The node and the UI never wait for it.
///
/// Returns a disposer that cancels any pending resume listener.
VoidCallback keepRunningWhenVisible(
  Notifications n,
  void Function(Object) onError,
) {
  var trying = false;
  var disposed = false;
  late final AppLifecycleListener resumed;
  void disposeListener() {
    if (disposed) return;
    disposed = true;
    resumed.dispose();
  }

  Future<void> attempt() async {
    if (trying || disposed) return;
    trying = true;
    try {
      await n.keepRunning();
      disposeListener();
    } on BackgroundDenied {
      // The next resume tries again.
    } catch (e) {
      disposeListener();
      onError(e);
    } finally {
      trying = false;
    }
  }

  resumed = AppLifecycleListener(onResume: attempt);
  if (WidgetsBinding.instance.lifecycleState == AppLifecycleState.resumed) {
    attempt();
  }
  return disposeListener;
}

/// The platform's notifications; null where there are none (iOS, where the
/// node runs only while the app is active, and the desktop).
final notificationsProvider = Provider<Notifications?>((_) => null);

/// Raises notifications for new messages, from the change ticks the UI
/// listens to: the node has one change listener, so this is the only other
/// place they go. Started once the node runs, for as long as the app lives.
/// It subscribes on the container, not from a widget: Riverpod pauses a
/// widget's subscriptions while another screen covers it, and with a screen
/// on top that watches nothing (Share, Accept, Scan) no ticks would arrive.
/// A notification that fails to show goes to [onError].
/// Returns a cancel handle that stops both the Riverpod subscription and any
/// in-flight notification scan (for clean profile teardown/switching).
VoidCallback? watchNewMessages(
  ProviderContainer c,
  void Function(Object) onError,
) {
  final notify = c.read(notificationsProvider);
  if (notify == null) return null;
  final f = c.read(facadeProvider);
  final open = c.read(openScreensProvider);
  final news = NewMessages();
  final cancelledSuperseded = <String>{};
  var running = false;
  var again = false;
  var closed = false;
  Future<void> look() async {
    if (closed) return;
    if (running) {
      again = true;
      return;
    }
    running = true;
    try {
      do {
        again = false;
        if (closed) return;
        final convs = <(Conversation, List<Message>)>[];
        final List<Peer> peers;
        final Map<String, String> names;
        final Me me;
        try {
          peers = await f.peers();
          names = {for (final n in await f.names()) n.id: n.name};
          me = await f.me();
          final histories = <String, List<Message>>{};
          for (final c in await f.conversations()) {
            histories[c.id] = await f.history(c.id);
          }
          // Unread counts read after the histories, so a message that
          // arrived between the two reads counts as unread, never as read.
          for (final c in await f.conversations()) {
            if (histories[c.id] case final h?) convs.add((c, h));
            final supersededTags = <String>{
              ?c.replacesTag,
              ...c.ancestorTags,
            };
            for (final oldTag in supersededTags) {
              if (cancelledSuperseded.add(oldTag)) {
                try {
                  await notify.cancel(oldTag);
                } catch (_) {}
              }
            }
          }
        } catch (_) {
          // A read failed: the next tick looks again, and the status
          // screen shows the node's errors.
          return;
        }
        if (closed) return;
        // Fail closed: default to redacted notifications if vault policy
        // cannot be read (spec/vault.md §7).
        var redact = true;
        try {
          final info = await f.vaultActiveInfo();
          final dir = c.read(sessionActionsProvider).activeDataDir;
          if (dir != null) {
            redact = loadNotificationRedaction(
              dir,
              appLockEnabled: info.hasPasscode,
            );
          }
        } catch (_) {}
        for (final m in news.update(
          convs,
          peers: peers,
          names: names,
          me: me,
          redact: redact,
        )) {
          if (closed) return;
          final state = WidgetsBinding.instance.lifecycleState;
          final alert = alertFor(state, open, m.conv);
          if (alert == Alert.none) continue;
          try {
            await notify.show(m, silent: alert == Alert.silent);
          } catch (e) {
            if (!closed) onError(e);
          }
        }
      } while (again && !closed);
    } finally {
      running = false;
    }
  }

  final sub = c.listen(
    changesProvider,
    (_, _) => look(),
    fireImmediately: true,
  );
  return () {
    closed = true;
    sub.close();
  };
}

/// Android: flutter_local_notifications, whose foreground service (types
/// `remoteMessaging` and `connectedDevice`) keeps the process running with
/// its window closed; and MainActivity's channel `tycus/notifications`
/// for what the plugin lacks (`canAskAgain`, `openSettings`).
class AndroidNotifications implements Notifications {
  AndroidNotifications._(this._plugin, this._taps);

  final FlutterLocalNotificationsPlugin _plugin;
  final StreamController<String> _taps;

  static const _channel = MethodChannel('tycus/notifications');

  /// The foreground service's notification.
  static const _serviceId = 1;

  /// Null off Android.
  static Future<AndroidNotifications?> create() async {
    if (!Platform.isAndroid) return null;
    final plugin = FlutterLocalNotificationsPlugin();
    // Single-subscription: a tap while the node still starts waits for the
    // app to listen.
    final taps = StreamController<String>();
    // Tapping a notification opens the app (its launch activity); a
    // message's, while the app runs, also comes here. MainActivity passes
    // on a tap that opens a new window onto the running engine.
    await plugin.initialize(
      settings: const InitializationSettings(
        // Every notification's small icon: a white mark Android tints.
        android: AndroidInitializationSettings('@drawable/ic_stat_tycus'),
      ),
      onDidReceiveNotificationResponse: (r) {
        if (_convOf(r) case final conv?) taps.add(conv);
      },
    );
    return AndroidNotifications._(plugin, taps);
  }

  /// The conversation a tapped notification is for: a message's payload.
  /// Null for the service's, which has none.
  static String? _convOf(NotificationResponse? r) => switch (r?.payload) {
    final p? when p.isNotEmpty => p,
    _ => null,
  };

  AndroidFlutterLocalNotificationsPlugin get _android => _plugin
      .resolvePlatformSpecificImplementation<
        AndroidFlutterLocalNotificationsPlugin
      >()!;

  @override
  Future<void> keepRunning() async {
    // Android 13+ asks the user; the service runs either way, its
    // notification then only in the task manager.
    await _android.requestNotificationsPermission();
    // Not sticky: a process the system killed comes back with the app,
    // not as a service without a node.
    try {
      await _start();
    } on PlatformException catch (e) {
      if (isBackgroundRefusal(e)) {
        throw BackgroundDenied(e.message ?? 'not allowed in the background');
      }
      rethrow;
    }
  }

  @override
  Future<void> stopRunning() async {
    try {
      await _android.stopForegroundService();
    } catch (_) {
      // Best-effort foreground service teardown on Cold Lock.
    }
  }

  Future<void> _start() async {
    // The first channel, 'node', showed a badge; Android keeps a channel's
    // settings once created, so its replacement has a new id and the old
    // one is deleted (a no-op once gone). Android refuses while a
    // foreground service still shows on it; it goes on a later start.
    try {
      await _android.deleteNotificationChannel(channelId: 'node');
    } on PlatformException catch (e) {
      debugPrint('old notification channel kept for now: ${e.message}');
    }
    await _startService();
  }

  Future<void> _startService() => _android.startForegroundService(
    id: _serviceId,
    // Neutral: the service runs whether or not anyone is reachable.
    title: 'Tycus is running',
    notificationDetails: const AndroidNotificationDetails(
      'service',
      'Running in the background',
      importance: Importance.low,
      ongoing: true,
      // Not a message: no dot on the launcher icon.
      channelShowBadge: false,
    ),
    startType: AndroidServiceStartType.startNotSticky,
    // connectedDevice for the radio, an RNode over Bluetooth or USB (its
    // install-time prerequisite is in the manifest).
    foregroundServiceTypes: {
      AndroidServiceForegroundType.foregroundServiceTypeRemoteMessaging,
      AndroidServiceForegroundType.foregroundServiceTypeConnectedDevice,
    },
  );

  /// Conversation [conv]'s notification: one per conversation, apart from
  /// the service's.
  static int _idOf(String conv) => 0x40000000 | (conv.hashCode & 0x3fffffff);

  @override
  Future<void> show(Incoming m, {required bool silent}) => _plugin.show(
    id: _idOf(m.conv),
    title: m.title,
    body: m.lines.last.text,
    notificationDetails: NotificationDetails(
      android: AndroidNotificationDetails(
        'messages',
        'Messages',
        // Conversation style: the unread messages, each with its sender
        // and time, newest last. The title shows for groups; one other's
        // messages show under their name.
        styleInformation: MessagingStyleInformation(
          const Person(name: 'You'),
          conversationTitle: m.group ? m.title : null,
          groupConversation: m.group,
          messages: [
            for (final l in m.lines)
              fln.Message(
                l.text,
                DateTime.fromMillisecondsSinceEpoch(l.atS * 1000),
                Person(key: l.from, name: l.sender),
              ),
          ],
        ),
        importance: Importance.high,
        priority: Priority.high,
        // Android's default, stated: a secure lock screen hides the text
        // only where the user's setting hides sensitive content. `secret`
        // would keep the whole notification off the lock screen.
        visibility: NotificationVisibility.private,
        // The launcher's badge count where it shows one: the conversation's
        // unread count, as its row's.
        number: m.unread,
        // NotificationCompat's setSilent: no heads-up, sound or vibration.
        silent: silent,
      ),
    ),
    // A tap opens the conversation.
    payload: m.conv,
  );

  @override
  Future<void> cancel(String conv) => _plugin.cancel(id: _idOf(conv));

  @override
  Future<bool> allowed() async =>
      await _android.areNotificationsEnabled() ?? false;

  @override
  Future<bool> request() async =>
      await _android.requestNotificationsPermission() ?? false;

  @override
  Future<bool> canAskAgain() async =>
      await _channel.invokeMethod<bool>('canAskAgain') ?? false;

  @override
  Future<void> openSettings() => _channel.invokeMethod<void>('openSettings');

  @override
  Stream<String> get taps => _taps.stream;

  @override
  Future<String?> launchTap() async {
    final d = await _plugin.getNotificationAppLaunchDetails();
    return d != null && d.didNotificationLaunchApp
        ? _convOf(d.notificationResponse)
        : null;
  }
}
