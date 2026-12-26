/// Local notifications for new messages from others, unless their
/// conversation is open in front; silent with the conversation list in
/// front (results/app_mvp.md §8). What is new is found by comparing each
/// conversation's history with the messages already seen, kept in memory
/// only: the first look after start only records them. Only unread
/// messages notify: what the stored read mark counts, as the conversation
/// list's count does.
library;

import 'dart:async';
import 'dart:convert';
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

/// Whether [status]'s issuer currently has an active QUIC link up.
bool issuerQuicLinkUp(Status status, List<Peer> peers) {
  final issuerId = status.issuer;
  if (issuerId == null) return false;
  final issuerNames = <String>{
    for (final p in peers)
      if (p.id == issuerId && p.up) p.name,
  };
  if (issuerNames.isEmpty) return false;
  return status.interfaces.any(
    (i) => i.quic != null && i.quic!.linksUp.any(issuerNames.contains),
  );
}

/// Whether [status]'s issuer APNs path covers background delivery: true when
/// the issuer currently has an active QUIC link up, or when an issuer is
/// enrolled and no alternative transport (running radio, live non-issuer peer,
/// or other active link) is up (e.g. right after an iOS background wake
/// re-suspends QUIC before the final notification scan runs).
bool issuerPushCoversBackground(Status status, List<Peer> peers) {
  final issuerId = status.issuer;
  if (issuerId == null) return false;
  if (issuerQuicLinkUp(status, peers)) return true;
  final hasRunningRadio = status.interfaces.any(
    (i) => i.radio?.running == true,
  );
  final hasNonIssuerPeerUp = peers.any((p) => p.id != issuerId && p.up);
  final hasAnyLinkUp =
      status.linksUp.isNotEmpty ||
      status.interfaces.any(
        (i) => i.quic != null && i.quic!.linksUp.isNotEmpty,
      );
  return !hasRunningRadio && !hasNonIssuerPeerUp && !hasAnyLinkUp;
}

/// How a new message in conversation [conv] notifies: not while the app is
/// in the foreground ([state] `resumed`) with that conversation open; with the
/// conversation list in front, silently on Android or not at all when
/// [suppressListInFront] is true (iOS, where the row updates live and the
/// badge is updated directly via `setBadgeCount`); else in full. Outside
/// `resumed`:
/// - In background/headless states (`hidden`, `paused`, `detached`, `null`),
///   notifies in full unless [remotePushHandlesBackground] is true (iOS with
///   issuer-acknowledged APNs push covering background delivery so APNs is the
///   sole alert path).
/// - In `inactive` (where iOS `AppDelegate.willPresent` suppresses generic APNs
///   banners while live QUIC still delivers messages) and `null` (before the
///   initial lifecycle state arrives), [remotePushHandlesBackground] does not
///   suppress `inactive`; instead, when [suppressListInFront] is true (iOS),
///   messages for the open conversation or while the conversation list is in
///   front are suppressed (`Alert.none`) while messages for other conversations
///   still alert (`Alert.headsUp`).
Alert alertFor(
  AppLifecycleState? state,
  OpenScreens open,
  String conv, {
  bool remotePushHandlesBackground = false,
  bool suppressListInFront = false,
}) {
  if (state != AppLifecycleState.resumed) {
    final isBackgrounded =
        state == AppLifecycleState.hidden ||
        state == AppLifecycleState.paused ||
        state == AppLifecycleState.detached ||
        state == null;
    if (remotePushHandlesBackground && isBackgrounded) return Alert.none;
    if (suppressListInFront &&
        (state == AppLifecycleState.inactive || state == null) &&
        (open.isOpen(conv) || open.listInFront)) {
      return Alert.none;
    }
    return Alert.headsUp;
  }
  if (open.isOpen(conv)) return Alert.none;
  if (open.listInFront) {
    return suppressListInFront ? Alert.none : Alert.silent;
  }
  return Alert.headsUp;
}

/// The platform's notifications.
abstract interface class Notifications {
  /// Asks to post notifications and keeps this process, with its node,
  /// running in the background. Throws [BackgroundDenied] when the system
  /// refuses because the app isn't visible. Called by [keepRunningWhenVisible].
  Future<void> keepRunning();

  /// Stops the platform's background runner (Android foreground service or
  /// iOS `BGAppRefreshTask`) on Cold Lock (spec/vault.md §6).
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

  /// Whether the system would still show its permission prompt on [request]:
  /// on Android, `shouldShowRequestPermissionRationale` (true only between
  /// first refusal and permanent refusal); on iOS, `authorizationStatus ==
  /// .notDetermined` (true only before the one-time system prompt).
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

/// The platform's notifications; null where there are none (desktop).
final notificationsProvider = Provider<Notifications?>((_) => null);

/// Creates the current platform's [Notifications] implementation (Android or
/// iOS), or null on desktop platforms.
abstract final class PlatformNotifications {
  static Future<Notifications?> create() async {
    if (Platform.isAndroid) return AndroidNotifications.create();
    if (Platform.isIOS) return IosNotifications.create();
    return null;
  }
}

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
  final push = c.read(iosPushCoordinatorProvider);
  final news = NewMessages();
  final cancelledSuperseded = <String>{};
  int? lastIosBadge;
  var clearedDeliveredInForeground = false;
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
        final supersededTags = <String>{};
        var remotePushHandlesBackground = false;
        try {
          final histories = <String, List<Message>>{};
          for (final c in await f.conversations()) {
            histories[c.id] = await f.history(c.id);
          }
          // Unread counts read after the histories, so a message that
          // arrived between the two reads counts as unread, never as read.
          for (final c in await f.conversations()) {
            if (histories[c.id] case final h?) convs.add((c, h));
            supersededTags.addAll({?c.replacesTag, ...c.ancestorTags});
          }
          // Read peer/link/push state after histories so a message delivered
          // right as the issuer QUIC link comes up (or right after a wake
          // re-suspends it) sees up-to-date push coverage. Keep `peers()` and
          // `status()` adjacent to minimize torn-snapshot windows.
          names = {for (final n in await f.names()) n.id: n.name};
          me = await f.me();
          final pushSynced = push != null && await f.pushSynced();
          peers = await f.peers();
          if (pushSynced) {
            remotePushHandlesBackground = issuerPushCoversBackground(
              await f.status(),
              peers,
            );
          }
        } catch (_) {
          // A read failed: the next tick looks again, and the status
          // screen shows the node's errors.
          return;
        }
        if (closed) return;
        for (final oldTag in supersededTags) {
          if (cancelledSuperseded.add(oldTag)) {
            try {
              await notify.cancel(oldTag);
            } catch (_) {}
          }
        }
        if (closed) return;
        if (notify is IosNotifications) {
          final totalUnread = convs.fold<int>(0, (sum, e) => sum + e.$1.unread);
          if (totalUnread != lastIosBadge) {
            if (await notify.setBadgeCount(totalUnread)) {
              lastIosBadge = totalUnread;
            }
          }
          final inForeground =
              WidgetsBinding.instance.lifecycleState ==
              AppLifecycleState.resumed;
          if (!inForeground || totalUnread > 0) {
            clearedDeliveredInForeground = false;
          } else if (!clearedDeliveredInForeground) {
            clearedDeliveredInForeground = true;
            await notify.clearDeliveredNotifications();
          }
        }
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
          final alert = alertFor(
            state,
            open,
            m.conv,
            remotePushHandlesBackground: remotePushHandlesBackground,
            suppressListInFront: notify is IosNotifications,
          );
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

/// The conversation a tapped notification is for: a message's payload.
/// Null for notifications without a conversation payload (e.g. Android's
/// foreground service notification).
String? _convOf(NotificationResponse? r) => switch (r?.payload) {
  final p? when p.isNotEmpty => p,
  _ => null,
};

/// Conversation [conv]'s notification id: one per conversation, apart from
/// Android's foreground service id (`1`).
int _notificationIdOf(String conv) => 0x40000000 | (conv.hashCode & 0x3fffffff);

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

  @override
  Future<void> show(Incoming m, {required bool silent}) => _plugin.show(
    id: _notificationIdOf(m.conv),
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
  Future<void> cancel(String conv) =>
      _plugin.cancel(id: _notificationIdOf(conv));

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

/// iOS: flutter_local_notifications for displaying/grouping/tapping local
/// notifications, and AppDelegate's channel `tycus/notifications` for
/// authorization status, prompting, Settings deep-link, badge updates, and
/// `BGAppRefreshTask` scheduling.
class IosNotifications implements Notifications {
  IosNotifications._(this._plugin, this._taps, {MethodChannel? channel})
    : _channel = channel ?? _defaultChannel;

  final FlutterLocalNotificationsPlugin _plugin;
  final StreamController<String> _taps;
  final MethodChannel _channel;
  int _runEpoch = 0;

  static const _defaultChannel = MethodChannel('tycus/notifications');

  /// Null off iOS.
  static Future<IosNotifications?> create() async {
    if (!Platform.isIOS) return null;
    return createInitialized();
  }

  /// Initializes [FlutterLocalNotificationsPlugin] with iOS settings without
  /// checking [Platform.isIOS], so unit tests can exercise the real plugin
  /// wiring on Linux.
  @visibleForTesting
  static Future<IosNotifications> createInitialized({
    FlutterLocalNotificationsPlugin? plugin,
    MethodChannel? channel,
  }) async {
    final p = plugin ?? FlutterLocalNotificationsPlugin();
    final taps = StreamController<String>();
    await p.initialize(
      settings: const InitializationSettings(
        iOS: DarwinInitializationSettings(
          requestAlertPermission: false,
          requestBadgePermission: false,
          requestSoundPermission: false,
        ),
      ),
      onDidReceiveNotificationResponse: (r) {
        if (_convOf(r) case final conv?) taps.add(conv);
      },
    );
    return IosNotifications._(p, taps, channel: channel);
  }

  @override
  Future<void> keepRunning() async {
    final epoch = _runEpoch;
    // Prompt once on first launch, matching Android's non-fatal startup
    // permission prompt; never throw BackgroundDenied if declined.
    if (await canAskAgain()) {
      try {
        await request();
      } catch (e) {
        debugPrint('iOS notification permission prompt: $e');
      }
    }
    if (_runEpoch != epoch) return;
    await _channel.invokeMethod<void>('scheduleBackgroundRefresh');
  }

  @override
  Future<void> stopRunning() async {
    _runEpoch++;
    try {
      await _channel.invokeMethod<void>('cancelBackgroundRefresh');
    } catch (_) {
      // Best-effort background refresh teardown on Cold Lock.
    }
    await setBadgeCount(0);
    await clearDeliveredNotifications();
  }

  /// Removes delivered notifications from iOS Notification Center (called on
  /// explicit foreground read when unread hits 0 and on Cold Lock).
  Future<void> clearDeliveredNotifications() async {
    try {
      await _channel.invokeMethod<void>('clearDeliveredNotifications');
    } catch (_) {
      // Best-effort cleanup.
    }
  }

  /// Updates the iOS application icon badge to the total unread count.
  /// Returns true if the OS accepted the update.
  Future<bool> setBadgeCount(int count) async {
    try {
      return await _channel.invokeMethod<bool>(
            'setBadgeCount',
            count < 0 ? 0 : count,
          ) ??
          false;
    } catch (_) {
      // Best-effort badge update (e.g. badge permission not granted).
      return false;
    }
  }

  @override
  Future<void> show(Incoming m, {required bool silent}) {
    final last = m.lines.last;
    final subtitle = m.group && last.sender.isNotEmpty ? last.sender : null;
    return _plugin.show(
      id: _notificationIdOf(m.conv),
      title: m.title,
      body: last.text,
      notificationDetails: NotificationDetails(
        iOS: DarwinNotificationDetails(
          subtitle: subtitle,
          threadIdentifier: m.conv,
          presentAlert: !silent,
          presentBanner: !silent,
          presentList: true,
          presentSound: !silent,
          presentBadge: true,
        ),
      ),
      payload: m.conv,
    );
  }

  @override
  Future<void> cancel(String conv) =>
      _plugin.cancel(id: _notificationIdOf(conv));

  @override
  Future<bool> allowed() async =>
      await _channel.invokeMethod<bool>('allowed') ?? false;

  @override
  Future<bool> request() async =>
      await _channel.invokeMethod<bool>('request') ?? false;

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

/// Single serialized owner of iOS QUIC background suspension state.
///
/// Reconciles `wantSuspended = _paused && !_refreshActive` through a single
/// sequential loop so concurrent lifecycle transitions (`paused` -> `resumed`)
/// and overlapping `content-available: 1` / `BGAppRefreshTask` wakes can never
/// race across FRB worker threads or leave the foreground app stranded offline.
class IosQuicLifecycle {
  IosQuicLifecycle({
    required this.isActive,
    required this.onSetQuicSuspended,
    required this.onNetworkChanged,
    AppLifecycleState? initialState,
    DateTime Function()? now,
    this.recentResumeWindow = const Duration(milliseconds: 1500),
  }) : _paused = initialState == AppLifecycleState.paused,
       _now = now ?? DateTime.now;

  final bool Function() isActive;
  final Future<void> Function(bool suspended) onSetQuicSuspended;
  final Future<void> Function() onNetworkChanged;
  final DateTime Function() _now;

  /// Window after an unsuspend (`onSetQuicSuspended(false)`) during which an
  /// active background refresh is assumed to still be mid-handshake so
  /// foreground `onResumed` will not interrupt it with a second UDP rebind.
  /// Past this window (e.g. a wake extended by multiple APNs pushes),
  /// foregrounding triggers `onNetworkChanged` to revive any `SO_DEFUNCT`
  /// socket and run `pull_all()` immediately.
  final Duration recentResumeWindow;

  bool _paused;
  bool _refreshActive = false;
  bool _appliedSuspended = false;
  bool _pendingNetworkChanged = false;
  DateTime? _unsuspendedAt;
  int _epoch = 0;
  Future<void>? _draining;

  bool get wantSuspended => _paused && !_refreshActive;

  /// Syncs desired pause state from [state] (e.g. once startup finishes after
  /// a cold background launch or a `paused` event during startup) and
  /// reconciles.
  Future<void> syncLifecycle(AppLifecycleState? state) {
    _paused = state == AppLifecycleState.paused;
    return _reconcile();
  }

  /// Records `AppLifecycleState.paused` and reconciles toward suspended.
  Future<void> onPaused() {
    _paused = true;
    return _reconcile();
  }

  /// Records `AppLifecycleState.resumed` and always reconciles toward
  /// unsuspended (even after a cold background launch where `onPaused` never
  /// fired). Skips `onNetworkChanged` only when a background refresh wake just
  /// unsuspended QUIC within [recentResumeWindow] (still potentially
  /// mid-handshake); otherwise triggers `onNetworkChanged` if QUIC stays
  /// unsuspended (e.g. `hidden -> resumed` or a wake extended across multiple
  /// background pushes). Resuming from suspended QUIC clears
  /// `_pendingNetworkChanged` because `onSetQuicSuspended(false)` already
  /// rebinds sockets and restarts dialers atomically.
  Future<void> onResumed({bool notifyNetworkChanged = false}) {
    final recovering = _paused || _appliedSuspended;
    final unsuspendedAt = _unsuspendedAt;
    final elapsed = unsuspendedAt == null
        ? null
        : _now().difference(unsuspendedAt);
    final freshRefresh =
        _refreshActive &&
        (_appliedSuspended ||
            (elapsed != null &&
                !elapsed.isNegative &&
                elapsed < recentResumeWindow));
    _paused = false;
    if (!freshRefresh && (notifyNetworkChanged || recovering)) {
      _pendingNetworkChanged = true;
    }
    return _reconcile();
  }

  /// Marks a background refresh wake active, unsuspending QUIC (which rebinds
  /// ephemeral sockets and restarts dialers atomically) or calling
  /// `onNetworkChanged` if QUIC was already unsuspended.
  Future<void> beginRefresh() {
    _refreshActive = true;
    _pendingNetworkChanged = true;
    return _reconcile();
  }

  /// Marks the active background refresh wake ended, re-suspending QUIC iff
  /// the app is still paused.
  Future<void> endRefresh() {
    _refreshActive = false;
    return _reconcile();
  }

  /// Clears applied runtime state on session teardown / profile switch.
  void reset() {
    _epoch++;
    _refreshActive = false;
    _appliedSuspended = false;
    _pendingNetworkChanged = false;
    _unsuspendedAt = null;
  }

  Future<void> _reconcile() async {
    while (_draining != null) {
      try {
        await _draining;
      } catch (_) {}
    }
    final completer = Completer<void>();
    _draining = completer.future;
    try {
      while (true) {
        if (!isActive()) {
          _pendingNetworkChanged = false;
          return;
        }
        final epoch = _epoch;
        final target = wantSuspended;
        if (_appliedSuspended != target) {
          await onSetQuicSuspended(target);
          if (_epoch != epoch) return;
          _appliedSuspended = target;
          if (target) {
            _unsuspendedAt = null;
          } else {
            _unsuspendedAt = _now();
            // Unsuspending already rebinds ephemeral UDP sockets, clears
            // unreachable gateway backoffs, and restarts all dialers; calling
            // onNetworkChanged right after would rebind sockets a second time
            // mid-handshake and stall the first QUIC connect for IDLE_TIMEOUT.
            _pendingNetworkChanged = false;
          }
          continue;
        }
        if (!target && _pendingNetworkChanged) {
          _pendingNetworkChanged = false;
          await onNetworkChanged();
          if (_epoch != epoch) return;
          continue;
        }
        return;
      }
    } finally {
      _draining = null;
      if (!completer.isCompleted) completer.complete();
    }
  }
}

/// Handles native iOS `BGAppRefreshTask` and remote-notification
/// (`content-available: 1`) callbacks arriving on `tycus/background`
/// (`refresh` and `cancelRefresh`).
class IosBackgroundRefreshHandler {
  IosBackgroundRefreshHandler({
    required this.isActive,
    required this.onNetworkChanged,
    this.quicLifecycle,
    this.waitDuration = defaultWaitDuration,
    MethodChannel? channel,
  }) : _channel = channel ?? defaultChannel;

  static const defaultChannel = MethodChannel('tycus/background');
  static const defaultWaitDuration = Duration(seconds: 12);

  /// True iff the node is started and the vault is unlocked (not Cold Locked
  /// or tearing down).
  final bool Function() isActive;

  /// Prompts the running node to reconnect over QUIC and pull from mailboxes
  /// when [quicLifecycle] is not provided.
  final Future<void> Function() onNetworkChanged;

  /// Optional serialized QUIC suspend/resume coordinator shared with app
  /// lifecycle transitions.
  final IosQuicLifecycle? quicLifecycle;

  /// Bounded window to stay awake while mailbox sync and notifications run.
  final Duration waitDuration;

  final MethodChannel _channel;
  Completer<bool>? _inFlight;
  Future<void>? _beginFuture;
  int _generation = 0;
  Timer? _timer;
  bool _attached = false;

  void attach() {
    if (_attached) return;
    _attached = true;
    _channel.setMethodCallHandler(_handleCall);
  }

  void detach() {
    cancel(result: false);
    if (!_attached) return;
    _attached = false;
    _channel.setMethodCallHandler(null);
  }

  /// Interrupts any in-flight refresh wait immediately (e.g. on Cold Lock,
  /// session teardown, resume to foreground, or iOS `expirationHandler`).
  void cancel({bool result = false}) {
    _timer?.cancel();
    _timer = null;
    final pending = _inFlight;
    _inFlight = null;
    if (pending != null && !pending.isCompleted) {
      pending.complete(result);
    }
  }

  Future<Object?> _handleCall(MethodCall call) async {
    switch (call.method) {
      case 'refresh':
        return refresh();
      case 'cancelRefresh':
        cancel(result: false);
        return null;
      default:
        throw MissingPluginException(
          'Not implemented on ${_channel.name}: ${call.method}',
        );
    }
  }

  /// Runs a single bounded background refresh if the node is active.
  ///
  /// When a refresh is already active (e.g. back-to-back APNs pushes while
  /// backgrounded), hands off cleanly and resets [waitDuration] without
  /// tearing down QUIC or calling `onNetworkChanged` (which would rebind UDP
  /// sockets mid-handshake).
  @visibleForTesting
  Future<bool> refresh() async {
    if (!isActive()) {
      cancel(result: false);
      return false;
    }
    final extending = _inFlight != null;
    final prev = _inFlight;
    final prevBegin = _beginFuture;
    _timer?.cancel();
    _timer = null;
    final gen = ++_generation;
    final completer = Completer<bool>();
    _inFlight = completer;
    if (prev != null && !prev.isCompleted) {
      prev.complete(true);
    }
    final beganRefresh = quicLifecycle != null;
    try {
      var needBegin = !extending;
      if (extending && prevBegin != null) {
        try {
          await prevBegin;
        } catch (_) {
          needBegin = true;
        }
        if (_inFlight != completer || completer.isCompleted || !isActive()) {
          if (_inFlight == completer) _inFlight = null;
          if (!completer.isCompleted) completer.complete(false);
          return await completer.future;
        }
      }
      if (needBegin) {
        final begin = quicLifecycle != null
            ? quicLifecycle!.beginRefresh()
            : onNetworkChanged();
        _beginFuture = begin;
        try {
          await begin;
        } finally {
          if (_beginFuture == begin) _beginFuture = null;
        }
      }
      if (_inFlight != completer || completer.isCompleted || !isActive()) {
        if (_inFlight == completer) _inFlight = null;
        if (!completer.isCompleted) completer.complete(false);
        return await completer.future;
      }
      _timer = Timer(waitDuration, () {
        if (_inFlight == completer) {
          _inFlight = null;
          _timer = null;
          if (!completer.isCompleted) completer.complete(isActive());
        }
      });
      return await completer.future;
    } catch (e) {
      debugPrint('background refresh networkChanged: $e');
      if (_inFlight == completer) _inFlight = null;
      if (!completer.isCompleted) completer.complete(false);
      return false;
    } finally {
      if (beganRefresh && _generation == gen) {
        try {
          await quicLifecycle!.endRefresh();
        } catch (e) {
          debugPrint('background refresh endRefresh: $e');
        }
      }
    }
  }
}

/// Default `tycus-push` relay base URL (`spec/push.md`). Setting
/// `--dart-define=PUSH_RELAY_URL=` (empty) disables relay registration cleanly.
const defaultPushRelayUrl = String.fromEnvironment(
  'PUSH_RELAY_URL',
  defaultValue: 'https://push.tycus.chat',
);

/// Push relay coordinator on iOS; null off iOS or when disabled via
/// `--dart-define=PUSH_RELAY_URL=`. Tests may override this provider.
final iosPushCoordinatorProvider = Provider<IosPushCoordinator?>((ref) {
  if (!Platform.isIOS) return null;
  final coordinator = IosPushCoordinator(
    facade: ref.watch(facadeProvider),
    cacheDir: () => ref.read(profileRootDirProvider.future),
  );
  if (!coordinator.enabled) return null;
  ref.onDispose(coordinator.detach);
  return coordinator;
});

String _normalizeRelayBaseUrl(String raw, {bool allowInsecureHttp = false}) {
  var s = raw.trim();
  while (s.endsWith('/')) {
    s = s.substring(0, s.length - 1);
  }
  if (s.isEmpty) return '';
  final uri = Uri.tryParse(s);
  if (uri == null ||
      uri.host.isEmpty ||
      uri.userInfo.isNotEmpty ||
      uri.hasQuery ||
      uri.hasFragment) {
    return '';
  }
  final schemeOk =
      uri.scheme == 'https' || (allowInsecureHttp && uri.scheme == 'http');
  if (!schemeOk) return '';
  return s;
}

String _normalizePath(String raw) {
  var s = raw.trim();
  while (s.length > 1 && s.endsWith('/')) {
    s = s.substring(0, s.length - 1);
  }
  return s;
}

bool _isLowerHex(String s, {required int minLen, required int maxLen}) {
  if (s.length < minLen || s.length > maxLen || s.length.isOdd) return false;
  for (var i = 0; i < s.length; i++) {
    final c = s.codeUnitAt(i);
    final digit = c >= 0x30 && c <= 0x39;
    final lower = c >= 0x61 && c <= 0x66;
    if (!digit && !lower) return false;
  }
  return true;
}

bool _isValidPushId(String s) => _isLowerHex(s, minLen: 32, maxLen: 32);

bool _isValidApnsToken(String s) => _isLowerHex(s, minLen: 64, maxLen: 256);

bool _isValidAuthToken(String s) {
  if (s.length < 16 || s.length > 256) return false;
  for (var i = 0; i < s.length; i++) {
    final c = s.codeUnitAt(i);
    if (c < 0x21 || c > 0x7e) return false;
  }
  return true;
}

bool _isValidPushUrl(String s) {
  if (s.isEmpty || s.length > 256 || s.contains(RegExp(r'\s'))) return false;
  final uri = Uri.tryParse(s);
  return uri != null &&
      uri.scheme == 'https' &&
      uri.host.isNotEmpty &&
      uri.userInfo.isEmpty &&
      !uri.hasQuery &&
      !uri.hasFragment;
}

String _inferRelayBaseUrl(String pushUrl) {
  const marker = '/v1/notify/';
  final idx = pushUrl.indexOf(marker);
  if (idx <= 0) return '';
  return _normalizeRelayBaseUrl(pushUrl.substring(0, idx));
}

/// Persisted device-level push relay registration cached in
/// `<profileRootDir>/push_reg.json` (excluded from iCloud/device backups and
/// `.tycus` exports). Records the owning profile's [dataDir] so switching
/// profiles rotates the relay capability (matching `spec/push.md` §2
/// deduplication on `(apns_token, sandbox)`) and removing an inactive profile
/// never tears down the active profile's registration.
class PushRelayRegistration {
  const PushRelayRegistration({
    required this.relayUrl,
    required this.apnsToken,
    required this.sandbox,
    required this.dataDir,
    required this.pushId,
    required this.pushUrl,
    required this.authToken,
    this.registeredAt,
  });

  final String relayUrl;
  final String apnsToken;
  final bool sandbox;
  final String dataDir;
  final String pushId;
  final String pushUrl;
  final String authToken;
  final DateTime? registeredAt;

  bool matches({
    required String relayUrl,
    required String apnsToken,
    required bool sandbox,
    required String dataDir,
  }) =>
      this.relayUrl == relayUrl &&
      this.apnsToken == apnsToken &&
      this.sandbox == sandbox &&
      this.dataDir == dataDir;

  /// Returns `true` when [registeredAt] is present and within [maxAge] of
  /// [now] (tolerating small backward NTP adjustments up to 24 h). Legacy
  /// entries without a timestamp return `false` so they refresh once and record
  /// `registered_at_ms` ahead of the relay's 30-day idle sweep.
  bool isFreshAt(
    DateTime now, {
    Duration maxAge = IosPushCoordinator.registrationRefreshInterval,
  }) {
    final at = registeredAt;
    if (at == null) return false;
    final age = now.toUtc().difference(at.toUtc());
    return age >= -const Duration(hours: 24) && age < maxAge;
  }

  Map<String, Object?> toJson() => {
    'relay_url': relayUrl,
    'apns_token': apnsToken,
    'sandbox': sandbox,
    'data_dir': dataDir,
    'push_id': pushId,
    'push_url': pushUrl,
    'auth_token': authToken,
    if (registeredAt != null)
      'registered_at_ms': registeredAt!.toUtc().millisecondsSinceEpoch,
  };

  static PushRelayRegistration? tryFromJson(
    Object? raw, {
    bool allowInsecureHttp = false,
  }) {
    if (raw is! Map<Object?, Object?>) return null;
    final apnsToken = raw['apns_token'];
    final sandbox = raw['sandbox'];
    final dataDir = raw['data_dir'];
    final pushId = raw['push_id'];
    final pushUrl = raw['push_url'];
    final authToken = raw['auth_token'];
    final rawRelayUrl = raw['relay_url'];
    if (apnsToken is! String ||
        sandbox is! bool ||
        dataDir is! String ||
        pushId is! String ||
        pushUrl is! String ||
        authToken is! String) {
      return null;
    }
    final normToken = apnsToken.trim().toLowerCase();
    final normDataDir = _normalizePath(dataDir);
    final normPushId = pushId.trim().toLowerCase();
    final normPushUrl = pushUrl.trim();
    final normRelayUrl = rawRelayUrl is String
        ? _normalizeRelayBaseUrl(
            rawRelayUrl,
            allowInsecureHttp: allowInsecureHttp,
          )
        : _inferRelayBaseUrl(normPushUrl);
    if (normDataDir.isEmpty ||
        !_isValidApnsToken(normToken) ||
        !_isValidPushId(normPushId) ||
        !_isValidPushUrl(normPushUrl) ||
        !_isValidAuthToken(authToken) ||
        normRelayUrl.isEmpty) {
      return null;
    }
    DateTime? registeredAt;
    final rawRegisteredAtMs = raw['registered_at_ms'];
    if (rawRegisteredAtMs is int && rawRegisteredAtMs > 0) {
      registeredAt = DateTime.fromMillisecondsSinceEpoch(
        rawRegisteredAtMs,
        isUtc: true,
      );
    }
    return PushRelayRegistration(
      relayUrl: normRelayUrl,
      apnsToken: normToken,
      sandbox: sandbox,
      dataDir: normDataDir,
      pushId: normPushId,
      pushUrl: normPushUrl,
      authToken: authToken,
      registeredAt: registeredAt,
    );
  }
}

/// Parsed response from `POST <relay>/v1/register` (`spec/push.md` §2).
class PushRelayResponse {
  const PushRelayResponse({
    required this.pushId,
    required this.pushUrl,
    required this.authToken,
  });

  final String pushId;
  final String pushUrl;
  final String authToken;
}

/// HTTP error returned by the push relay (without leaking tokens or bodies).
class PushRelayHttpException implements Exception {
  const PushRelayHttpException(
    this.statusCode,
    this.message, {
    this.retryAfter,
  });

  final int statusCode;
  final String message;
  final Duration? retryAfter;

  @override
  String toString() => 'PushRelayHttpException($statusCode): $message';
}

/// HTTP transport for `tycus-push` (`POST /v1/register`,
/// `DELETE /v1/register/{push_id}`); unit tests inject a fake.
abstract interface class PushRelayClient {
  Future<PushRelayResponse> register({
    required String relayBaseUrl,
    required String apnsToken,
    required bool sandbox,
    Duration timeout = const Duration(seconds: 10),
  });

  Future<void> unregister({
    required String relayBaseUrl,
    required String pushId,
    required String authToken,
    Duration timeout = const Duration(seconds: 5),
  });
}

/// `dart:io` [HttpClient] implementation of [PushRelayClient] (zero external
/// dependencies). Enforces `https://` and disables redirect following so APNs
/// and Bearer tokens cannot leak over plaintext or to third-party redirect
/// hosts.
class HttpPushRelayClient implements PushRelayClient {
  HttpPushRelayClient({
    HttpClient Function()? clientFactory,
    @visibleForTesting this.allowInsecureHttp = false,
  }) : _clientFactory = clientFactory ?? HttpClient.new;

  final HttpClient Function() _clientFactory;
  final bool allowInsecureHttp;

  static const _maxResponseBytes = 4096;

  @override
  Future<PushRelayResponse> register({
    required String relayBaseUrl,
    required String apnsToken,
    required bool sandbox,
    Duration timeout = const Duration(seconds: 10),
  }) async {
    final base = _normalizeRelayBaseUrl(
      relayBaseUrl,
      allowInsecureHttp: allowInsecureHttp,
    );
    if (base.isEmpty) {
      throw const FormatException('invalid push relay URL');
    }
    final uri = Uri.parse('$base/v1/register');
    final client = _clientFactory()..connectionTimeout = timeout;
    try {
      return await () async {
        final req = await client.postUrl(uri);
        req.followRedirects = false;
        req.headers.contentType = ContentType.json;
        req.add(
          utf8.encode(
            jsonEncode({'apns_token': apnsToken, 'sandbox': sandbox}),
          ),
        );
        final res = await req.close();
        if (res.statusCode != HttpStatus.ok) {
          await res.drain<void>();
          throw PushRelayHttpException(
            res.statusCode,
            'push relay register failed',
            retryAfter: _parseRetryAfter(res.headers),
          );
        }
        final body = await _readBoundedBody(res);
        final decoded = jsonDecode(body);
        if (decoded case {
          'push_id': final String rawPushId,
          'push_url': final String rawPushUrl,
          'auth_token': final String authToken,
        }) {
          final pushId = rawPushId.trim().toLowerCase();
          final pushUrl = rawPushUrl.trim();
          if (!_isValidPushId(pushId) ||
              !_isValidPushUrl(pushUrl) ||
              !_isValidAuthToken(authToken)) {
            throw const FormatException(
              'invalid push relay registration fields',
            );
          }
          return PushRelayResponse(
            pushId: pushId,
            pushUrl: pushUrl,
            authToken: authToken,
          );
        }
        throw const FormatException('unexpected push relay response');
      }().timeout(timeout);
    } finally {
      client.close(force: true);
    }
  }

  @override
  Future<void> unregister({
    required String relayBaseUrl,
    required String pushId,
    required String authToken,
    Duration timeout = const Duration(seconds: 5),
  }) async {
    final base = _normalizeRelayBaseUrl(
      relayBaseUrl,
      allowInsecureHttp: allowInsecureHttp,
    );
    final normId = pushId.trim().toLowerCase();
    if (base.isEmpty ||
        !_isValidPushId(normId) ||
        !_isValidAuthToken(authToken)) {
      throw const FormatException('invalid push unregister parameters');
    }
    final uri = Uri.parse('$base/v1/register/$normId');
    final client = _clientFactory()..connectionTimeout = timeout;
    try {
      await () async {
        final req = await client.deleteUrl(uri);
        req.followRedirects = false;
        req.headers.set(HttpHeaders.authorizationHeader, 'Bearer $authToken');
        final res = await req.close();
        await res.drain<void>();
        if (res.statusCode != HttpStatus.noContent &&
            res.statusCode != HttpStatus.notFound) {
          throw PushRelayHttpException(
            res.statusCode,
            'push relay unregister failed',
            retryAfter: _parseRetryAfter(res.headers),
          );
        }
      }().timeout(timeout);
    } finally {
      client.close(force: true);
    }
  }

  static Duration? _parseRetryAfter(HttpHeaders headers) {
    final raw = headers.value(HttpHeaders.retryAfterHeader)?.trim();
    if (raw == null || raw.isEmpty) return null;
    final secs = int.tryParse(raw);
    if (secs == null || secs <= 0) return null;
    return Duration(seconds: secs);
  }

  static Future<String> _readBoundedBody(HttpClientResponse response) async {
    final bytes = <int>[];
    await for (final chunk in response) {
      if (bytes.length + chunk.length > _maxResponseBytes) {
        throw const FormatException('push relay response exceeded size limit');
      }
      bytes.addAll(chunk);
    }
    return utf8.decode(bytes);
  }
}

/// Coordinates iOS APNs device token events on `tycus/push`, relay registration
/// (`POST /v1/register`, `DELETE /v1/register/{push_id}`), device-level cache
/// persistence (`<profileRootDir>/push_reg.json`), and home-server registration
/// via [Facade.setPushRegistration] / [Facade.clearPushRegistration].
class IosPushCoordinator {
  IosPushCoordinator({
    required this.facade,
    required Future<String> Function() cacheDir,
    String relayBaseUrl = defaultPushRelayUrl,
    MethodChannel? channel,
    PushRelayClient? relayClient,
    DateTime Function()? now,
    this.initialBackoff = const Duration(seconds: 5),
    this.maxBackoff = const Duration(minutes: 5),
    @visibleForTesting this.allowInsecureHttp = false,
  }) : _cacheDirProvider = cacheDir,
       relayBaseUrl = _normalizeRelayBaseUrl(
         relayBaseUrl,
         allowInsecureHttp: allowInsecureHttp,
       ),
       _channel = channel ?? defaultChannel,
       _relayClient =
           relayClient ??
           HttpPushRelayClient(allowInsecureHttp: allowInsecureHttp),
       _now = now ?? DateTime.now;

  static const defaultChannel = MethodChannel('tycus/push');
  static const regFileName = 'push_reg.json';
  static const registerTimeout = Duration(seconds: 10);
  static const unregisterTimeout = Duration(seconds: 5);
  /// Refresh cached relay registrations well before the push relay's 30-day
  /// idle TTL (`IDLE_TTL_SECS`) so quiet devices never lose push delivery.
  static const registrationRefreshInterval = Duration(days: 14);
  static const _maxRetryAfter = Duration(hours: 1);

  final Facade facade;
  final Future<String> Function() _cacheDirProvider;
  final String relayBaseUrl;
  final MethodChannel _channel;
  final PushRelayClient _relayClient;
  final DateTime Function() _now;
  final Duration initialBackoff;
  final Duration maxBackoff;
  final bool allowInsecureHttp;

  bool get enabled => relayBaseUrl.isNotEmpty;

  bool _attached = false;
  String? _apnsToken;
  bool _sandbox = false;
  String? _activeDataDir;
  String? _resolvedCacheDir;
  int _sessionEpoch = 0;
  PushRelayRegistration? _syncedToFacade;
  int _consecutiveFailures = 0;
  DateTime? _nextRetryAt;
  Future<void>? _inFlight;
  Future<void>? _facadeInFlight;
  bool _syncAgain = false;
  bool _forceAgain = false;

  /// Attaches to `tycus/push`, requests APNs token registration, and fetches
  /// any token already cached by `AppDelegate`.
  Future<void> attach() async {
    if (!enabled || _attached) return;
    _attached = true;
    _channel.setMethodCallHandler(_handleCall);
    try {
      await _channel.invokeMethod<void>('register');
    } catch (e) {
      debugPrint('iOS APNs register: $e');
    }
    if (!_attached) return;
    try {
      final raw = await _channel.invokeMethod<Object?>('getToken');
      if (!_attached) return;
      _applyTokenPayload(raw);
    } catch (e) {
      debugPrint('iOS APNs getToken: $e');
    }
  }

  /// Detaches from `tycus/push` and cancels any pending session sync.
  void detach() {
    _sessionEpoch++;
    _activeDataDir = null;
    _syncedToFacade = null;
    if (!_attached) return;
    _attached = false;
    _channel.setMethodCallHandler(null);
  }

  /// Marks [dataDir] as the active started profile and syncs push registration.
  Future<void> onSessionStarted(String dataDir) async {
    if (!enabled) return;
    _sessionEpoch++;
    _activeDataDir = _normalizePath(dataDir);
    _syncedToFacade = null;
    _consecutiveFailures = 0;
    _nextRetryAt = null;
    await sync();
  }

  /// Clears in-memory home-server push registration on profile switch or Cold
  /// Lock while keeping `<profileRootDir>/push_reg.json` for fast reuse when
  /// unlocking the same profile.
  Future<void> onSessionStopped() async {
    if (!enabled) return;
    if (_activeDataDir == null) return;
    _sessionEpoch++;
    _activeDataDir = null;
    _syncedToFacade = null;
    await _clearFacadeRegistration();
  }

  /// Best-effort unregisters the cached relay registration if it belongs to
  /// [dataDir] (`DELETE /v1/register/{push_id}`), removes
  /// `<profileRootDir>/push_reg.json`, and optionally clears the active
  /// home-server registration.
  Future<void> onProfileRemoved(
    String dataDir, {
    bool clearFacade = true,
  }) async {
    if (!enabled) return;
    final normDir = _normalizePath(dataDir);
    if (_activeDataDir == normDir) {
      _sessionEpoch++;
      _activeDataDir = null;
      _syncedToFacade = null;
    }
    final cacheDir = await _resolveCacheDir();
    if (cacheDir != null) {
      final cached = _loadCached(
        cacheDir,
        allowInsecureHttp: allowInsecureHttp,
      );
      if (cached != null && cached.dataDir == normDir) {
        final targetRelay = cached.relayUrl.isNotEmpty
            ? cached.relayUrl
            : relayBaseUrl;
        if (targetRelay.isNotEmpty) {
          try {
            await _relayClient.unregister(
              relayBaseUrl: targetRelay,
              pushId: cached.pushId,
              authToken: cached.authToken,
              timeout: unregisterTimeout,
            );
          } catch (e) {
            debugPrint('iOS push relay unregister failed: $e');
          }
        }
        final current = _loadCached(
          cacheDir,
          allowInsecureHttp: allowInsecureHttp,
        );
        if (current != null &&
            current.dataDir == normDir &&
            current.pushId == cached.pushId) {
          _deleteCached(cacheDir);
        }
      }
    }
    if (clearFacade) {
      await _clearFacadeRegistration();
    }
  }

  /// Ensures the active profile is registered with the push relay and home
  /// server. Safe to call on resume, connectivity changes, or token updates;
  /// never throws on transient relay errors.
  Future<void> sync({bool force = false}) {
    if (!enabled) return Future.value();
    if (_inFlight != null) {
      _syncAgain = true;
      if (force) _forceAgain = true;
      return _inFlight!;
    }
    final completer = Completer<void>();
    _inFlight = completer.future;
    _runSyncLoop(force: force, done: completer);
    return completer.future;
  }

  Future<Object?> _handleCall(MethodCall call) async {
    switch (call.method) {
      case 'onToken':
        _applyTokenPayload(call.arguments);
        return null;
      default:
        throw MissingPluginException(
          'Not implemented on ${_channel.name}: ${call.method}',
        );
    }
  }

  void _applyTokenPayload(Object? raw) {
    if (raw is! Map<Object?, Object?>) return;
    final rawToken = raw['token'];
    final sandbox = raw['sandbox'];
    if (rawToken is! String || sandbox is! bool) return;
    final token = rawToken.trim().toLowerCase();
    if (!_isValidApnsToken(token)) return;
    final changed = _apnsToken != token || _sandbox != sandbox;
    _apnsToken = token;
    _sandbox = sandbox;
    if (changed) {
      _consecutiveFailures = 0;
      _nextRetryAt = null;
    }
    unawaited(sync());
  }

  Future<void> _runSyncLoop({
    required bool force,
    required Completer<void> done,
  }) async {
    try {
      var nextForce = force;
      do {
        _syncAgain = false;
        final useForce = nextForce || _forceAgain;
        _forceAgain = false;
        nextForce = false;
        await _syncOnce(force: useForce);
      } while (_syncAgain);
    } finally {
      _inFlight = null;
      if (!done.isCompleted) done.complete();
    }
  }

  Future<void> _syncOnce({required bool force}) async {
    if (!enabled) return;
    final dataDir = _activeDataDir;
    final token = _apnsToken;
    final sandbox = _sandbox;
    if (dataDir == null) return;
    if (token == null) {
      // Recover automatically if the app launched offline and initial APNs
      // registration failed before connectivity returned.
      if (_attached) {
        try {
          await _channel.invokeMethod<void>('register');
        } catch (e) {
          debugPrint('iOS APNs register retry: $e');
        }
      }
      return;
    }

    final now = _now();
    final currentSynced = _syncedToFacade;
    if (currentSynced != null &&
        currentSynced.matches(
          relayUrl: relayBaseUrl,
          apnsToken: token,
          sandbox: sandbox,
          dataDir: dataDir,
        ) &&
        currentSynced.isFreshAt(now)) {
      return;
    }

    final epoch = _sessionEpoch;
    final cacheDir = await _resolveCacheDir();
    if (epoch != _sessionEpoch || _activeDataDir != dataDir) return;

    PushRelayRegistration? staleCached;
    if (cacheDir != null) {
      final cached = _loadCached(
        cacheDir,
        allowInsecureHttp: allowInsecureHttp,
      );
      if (cached != null &&
          cached.matches(
            relayUrl: relayBaseUrl,
            apnsToken: token,
            sandbox: sandbox,
            dataDir: dataDir,
          )) {
        if (cached.isFreshAt(now)) {
          await _applyToFacade(cached, epoch: epoch);
          return;
        }
        staleCached = cached;
      }
    }

    if (!force && _nextRetryAt != null && now.isBefore(_nextRetryAt!)) {
      if (staleCached != null && _syncedToFacade == null) {
        await _applyToFacade(staleCached, epoch: epoch, resetBackoff: false);
      }
      return;
    }

    final PushRelayResponse resp;
    try {
      resp = await _relayClient.register(
        relayBaseUrl: relayBaseUrl,
        apnsToken: token,
        sandbox: sandbox,
        timeout: registerTimeout,
      );
    } catch (e) {
      if (epoch == _sessionEpoch &&
          _activeDataDir == dataDir &&
          _apnsToken == token &&
          _sandbox == sandbox) {
        _recordFailure(e);
        if (staleCached != null && _syncedToFacade == null) {
          await _applyToFacade(staleCached, epoch: epoch, resetBackoff: false);
        }
      }
      debugPrint('iOS push relay register failed: $e');
      return;
    }

    if (epoch != _sessionEpoch || _activeDataDir != dataDir) return;
    if (_apnsToken != token || _sandbox != sandbox) {
      _syncAgain = true;
      return;
    }

    final reg = PushRelayRegistration(
      relayUrl: relayBaseUrl,
      apnsToken: token,
      sandbox: sandbox,
      dataDir: dataDir,
      pushId: resp.pushId,
      pushUrl: resp.pushUrl,
      authToken: resp.authToken,
      registeredAt: _now().toUtc(),
    );
    if (cacheDir != null) {
      try {
        _saveCached(cacheDir, reg);
      } catch (e) {
        debugPrint('iOS push registration cache write failed: $e');
      }
    }
    if (epoch != _sessionEpoch || _activeDataDir != dataDir) return;

    await _applyToFacade(reg, epoch: epoch);
  }

  Future<void> _applyToFacade(
    PushRelayRegistration reg, {
    required int epoch,
    bool resetBackoff = true,
  }) async {
    if (epoch != _sessionEpoch) return;
    final op = facade.setPushRegistration(reg.pushUrl, reg.authToken);
    _facadeInFlight = op;
    try {
      await op;
    } catch (e) {
      debugPrint('setPushRegistration failed: $e');
      return;
    } finally {
      if (identical(_facadeInFlight, op)) {
        _facadeInFlight = null;
      }
    }
    if (epoch != _sessionEpoch) return;
    _syncedToFacade = reg;
    if (resetBackoff) {
      _consecutiveFailures = 0;
      _nextRetryAt = null;
    }
  }

  Future<void> _clearFacadeRegistration() async {
    final pending = _facadeInFlight;
    if (pending != null) {
      try {
        await pending;
      } catch (_) {}
    }
    try {
      await facade.clearPushRegistration();
    } catch (e) {
      debugPrint('clearPushRegistration failed: $e');
    }
  }

  Future<String?> _resolveCacheDir() async {
    if (_resolvedCacheDir case final dir?) return dir;
    try {
      final raw = await _cacheDirProvider();
      final norm = _normalizePath(raw);
      if (norm.isEmpty) return null;
      _resolvedCacheDir = norm;
      return norm;
    } catch (e) {
      debugPrint('iOS push cache dir lookup failed: $e');
      return null;
    }
  }

  void _recordFailure(Object error) {
    _consecutiveFailures++;
    final shift = _consecutiveFailures - 1 < 6 ? _consecutiveFailures - 1 : 6;
    var delay = initialBackoff * (1 << shift);
    if (delay > maxBackoff) delay = maxBackoff;
    if (error is PushRelayHttpException && error.retryAfter != null) {
      var retryAfter = error.retryAfter!;
      if (retryAfter > _maxRetryAfter) retryAfter = _maxRetryAfter;
      if (retryAfter > delay) delay = retryAfter;
    }
    _nextRetryAt = _now().add(delay);
  }

  static String _regPath(String cacheDir) => '$cacheDir/$regFileName';

  static PushRelayRegistration? _loadCached(
    String cacheDir, {
    required bool allowInsecureHttp,
  }) {
    final path = _regPath(cacheDir);
    try {
      if (FileSystemEntity.typeSync(path, followLinks: false) !=
          FileSystemEntityType.file) {
        return null;
      }
      final raw = File(path).readAsStringSync();
      return PushRelayRegistration.tryFromJson(
        jsonDecode(raw),
        allowInsecureHttp: allowInsecureHttp,
      );
    } catch (_) {
      return null;
    }
  }

  static void _saveCached(String cacheDir, PushRelayRegistration reg) {
    final rand = VaultOrchestrator.randomVaultIdHex();
    final tmp = File('$cacheDir/.push_reg.tmp.$rand');
    final target = _regPath(cacheDir);
    try {
      tmp.writeAsStringSync(jsonEncode(reg.toJson()), flush: true);
      tmp.renameSync(target);
    } catch (_) {
      try {
        if (FileSystemEntity.typeSync(tmp.path, followLinks: false) ==
            FileSystemEntityType.file) {
          tmp.deleteSync();
        }
      } catch (_) {}
      rethrow;
    }
  }

  static void _deleteCached(String cacheDir) {
    final path = _regPath(cacheDir);
    try {
      if (FileSystemEntity.typeSync(path, followLinks: false) ==
          FileSystemEntityType.file) {
        File(path).deleteSync();
      }
    } catch (_) {}
  }
}
