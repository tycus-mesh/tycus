import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../facade.dart';
import '../media.dart';
import '../notify.dart';
import '../providers.dart';
import '../share_receive.dart';
import '../vault.dart';
import 'backup.dart';
import 'common.dart';
import 'conversation.dart';
import 'home.dart';
import 'photo_widgets.dart' show clearDecryptedPhotoCache;
import 'profiles.dart';
import 'share_target.dart';
import 'theme.dart';

class TycusApp extends StatelessWidget {
  const TycusApp({super.key});

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'Tycus',
    theme: tycusTheme(Brightness.light),
    darkTheme: tycusTheme(Brightness.dark),
    themeMode: ThemeMode.system,
    home: const Startup(),
  );
}

/// Starts the active profile's node, asking for a display name the first time
/// (when no profile has a node yet), then shows [Home]. Owns session teardown
/// and restarts when switching, adding, or removing network profiles.
class Startup extends ConsumerStatefulWidget {
  const Startup({super.key});

  @override
  ConsumerState<Startup> createState() => _StartupState();
}

class _StartupState extends ConsumerState<Startup> with WidgetsBindingObserver {
  final _name = TextEditingController();
  bool _started = false;
  bool _starting = false;
  bool _transitioning = false;
  String _startingLabel = 'Starting…';
  bool _checked = false;
  bool _backgrounded = false;
  bool _keepRunningStarted = false;
  bool _handledLaunchTap = false;
  String? _error;
  String? _retryDir;
  String? _retryProfileId;
  bool _autoRetriedOnResume = false;
  String? _activeProfileId;
  String? _activeDataDir;
  String? _lastSyncedDevice;
  String? _lastSyncedNetwork;
  StreamSubscription<String>? _taps;
  StreamSubscription<IncomingSharePayload>? _shares;
  StreamSubscription<NetworkKind>? _connectivity;
  VoidCallback? _cancelMsgWatcher;
  VoidCallback? _cancelKeepRunning;
  IosQuicLifecycle? _quicLifecycle;
  IosBackgroundRefreshHandler? _bgRefresh;
  IosPushCoordinator? _push;
  ProviderSubscription<AsyncValue<Status>>? _metaSync;
  late final OpenScreens _openScreens;
  late final SessionActions _actions;
  NetworkKind? _lastNetwork;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    final initialState = WidgetsBinding.instance.lifecycleState;
    _backgrounded =
        initialState == AppLifecycleState.paused ||
        initialState == AppLifecycleState.hidden;
    _openScreens = ref.read(openScreensProvider);
    _actions = ref.read(sessionActionsProvider);
    _actions.onSwitchProfile = _switchProfile;
    _actions.onAddProfile = _addProfile;
    _actions.onRestoreProfile = _restoreNewProfile;
    _actions.onRemoveProfile = _removeProfile;
    if (Platform.isIOS || ref.read(notificationsProvider) is IosNotifications) {
      bool isNodeLive() =>
          mounted && _started && !_starting && _activeDataDir != null;
      _quicLifecycle = IosQuicLifecycle(
        isActive: isNodeLive,
        onSetQuicSuspended: (suspended) =>
            ref.read(facadeProvider).setQuicSuspended(suspended),
        onNetworkChanged: () => ref.read(facadeProvider).networkChanged(),
        initialState: initialState,
      );
      _bgRefresh = IosBackgroundRefreshHandler(
        isActive: () => isNodeLive() && !_transitioning,
        onNetworkChanged: () => ref.read(facadeProvider).networkChanged(),
        quicLifecycle: _quicLifecycle,
      )..attach();
    }
    _push = ref.read(iosPushCoordinatorProvider);
    if (_push != null) {
      unawaited(_push!.attach());
    }
    // Sweep any leftover `share_plus` export cache on every app start,
    // including a Welcome launch with no profile yet (spec/vault.md §4.3).
    unawaited(
      VaultOrchestrator.sweepShareCache(ref.read(shareCacheDirProvider)),
    );
  }

  @override
  void dispose() {
    if (_actions.onSwitchProfile == _switchProfile) {
      _actions.onSwitchProfile = null;
      _actions.onAddProfile = null;
      _actions.onRestoreProfile = null;
      _actions.onRemoveProfile = null;
      _actions.activeDataDir = null;
    }
    WidgetsBinding.instance.removeObserver(this);
    _bgRefresh?.detach();
    _push?.detach();
    _cancelMsgWatcher?.call();
    _openScreens.list = null;
    _cancelKeepRunning?.call();
    _metaSync?.close();
    unawaited(_taps?.cancel());
    unawaited(_shares?.cancel());
    unawaited(_connectivity?.cancel());
    _name.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.hidden) {
      _backgrounded = true;
      _autoRetriedOnResume = false;
      if (state == AppLifecycleState.paused) {
        unawaited(
          _quicLifecycle?.onPaused().catchError(
            (Object e) => debugPrint('quic onPaused: ${errorDetail(e)}'),
          ),
        );
      }
    } else if (state == AppLifecycleState.resumed) {
      ref.read(screenPrivacyGuardProvider).resync();
      if (_started) {
        final wasBackgrounded = _backgrounded;
        _backgrounded = false;
        if (_quicLifecycle case final lifecycle?) {
          unawaited(
            lifecycle
                .onResumed(notifyNetworkChanged: wasBackgrounded)
                .catchError(
                  (Object e) => debugPrint('quic onResumed: ${errorDetail(e)}'),
                ),
          );
          if (wasBackgrounded) {
            unawaited(_push?.sync());
          }
        } else if (wasBackgrounded) {
          ref
              .read(facadeProvider)
              .networkChanged()
              .catchError(
                (Object e) => debugPrint('networkChanged: ${errorDetail(e)}'),
              );
          unawaited(_push?.sync());
        }
      } else if (!_started &&
          !_starting &&
          !_transitioning &&
          _error != null &&
          _retryDir != null &&
          !_autoRetriedOnResume) {
        // Recover automatically when iOS launches before first device unlock
        // and the user subsequently unlocks and returns to the app.
        _autoRetriedOnResume = true;
        unawaited(
          _start(
            _retryDir!,
            '',
            profileId: _retryProfileId,
            isAutoResumeRetry: true,
          ),
        );
      }
      // Cancel any in-flight background refresh AFTER `lifecycle.onResumed`
      // clears `_paused`, so `endRefresh()` keeps the live QUIC connection up
      // instead of tearing it down right as the user opens the app.
      _bgRefresh?.cancel(result: true);
    }
  }

  /// Stops the platform background runner (Android foreground service or
  /// iOS `BGAppRefreshTask`), if this session started it.
  Future<void> _stopForegroundService(ProviderContainer container) async {
    _bgRefresh?.cancel(result: false);
    _cancelKeepRunning?.call();
    _cancelKeepRunning = null;
    if (!_keepRunningStarted) return;
    _keepRunningStarted = false;
    try {
      await container.read(notificationsProvider)?.stopRunning();
    } catch (_) {}
  }

  Future<void> _teardownSession({bool stopForegroundService = false}) async {
    final container = ProviderScope.containerOf(context, listen: false);
    _bgRefresh?.cancel(result: false);
    _quicLifecycle?.reset();
    _cancelMsgWatcher?.call();
    _cancelMsgWatcher = null;
    _openScreens.list = null;
    if (stopForegroundService) await _stopForegroundService(container);
    _metaSync?.close();
    _metaSync = null;
    // Keep `_taps` subscribed across restarts: Notifications._taps is a
    // single-subscription stream, and `_open` ignores taps while `!_started`.
    unawaited(_shares?.cancel());
    _shares = null;
    unawaited(_connectivity?.cancel());
    _connectivity = null;
    _lastNetwork = null;
    _lastSyncedDevice = null;
    _lastSyncedNetwork = null;
    _activeProfileId = null;
    _activeDataDir = null;
    _actions.activeDataDir = null;
    clearDecryptedPhotoCache();
    PaintingBinding.instance.imageCache.clear();
    PaintingBinding.instance.imageCache.clearLiveImages();
    try {
      await container.read(voicePlayerProvider).stopAll();
    } catch (_) {}
    try {
      await container.read(radioControlProvider).stopAll();
    } catch (_) {}
    await _push?.onSessionStopped();
    await container.read(facadeProvider).stop();
    unawaited(
      VaultOrchestrator.sweepShareCache(container.read(shareCacheDirProvider)),
    );
  }

  void _invalidateNodeProviders(ProviderContainer container) {
    container.invalidate(changesProvider);
    container.invalidate(meProvider);
    container.invalidate(conversationsProvider);
    container.invalidate(waitingJoinsProvider);
    container.invalidate(peersProvider);
    container.invalidate(namesProvider);
    container.invalidate(statusProvider);
    container.invalidate(logProvider);
    container.invalidate(radioMediaProvider);
    container.invalidate(mediaCacheStatsProvider);
    container.invalidate(mediaAutoDownloadProvider);
    container.invalidate(profilesProvider);
  }

  Future<void> _syncActiveProfileMeta(ProviderContainer container) async {
    final id = _activeProfileId;
    if (id == null || !_started) return;
    try {
      final root = await container.read(profileRootDirProvider.future);
      final facade = container.read(facadeProvider);
      final me = await facade.me();
      final status = await facade.status();
      String? networkName;
      if (status.issuer case final issuer?) {
        final peers = await facade.peers();
        final named = peers
            .where(
              (p) =>
                  p.id == issuer &&
                  p.name.isNotEmpty &&
                  !p.name.contains(issuer),
            )
            .firstOrNull
            ?.name;
        networkName = named ?? shortId(issuer);
      }
      if (!mounted || !_started || _activeProfileId != id) return;
      if (me.name == _lastSyncedDevice && networkName == _lastSyncedNetwork) {
        return;
      }
      await facade.updateProfileMeta(
        root,
        id,
        deviceName: me.name,
        networkName: networkName ?? '',
      );
      if (mounted && _activeProfileId == id) {
        _lastSyncedDevice = me.name;
        _lastSyncedNetwork = networkName;
      }
    } catch (_) {}
  }

  Future<bool> _start(
    String dir,
    String name, {
    String? profileId,
    String label = 'Starting…',
    bool invalidateAfterStart = false,
    bool isAutoResumeRetry = false,
  }) async {
    _checked = true;
    setState(() {
      _starting = true;
      _startingLabel = label;
      _error = null;
    });
    final container = ProviderScope.containerOf(context, listen: false);
    final facade = container.read(facadeProvider);
    var nodeStarted = false;
    try {
      final keystore = container.read(vaultKeystoreProvider);
      await VaultOrchestrator.openOrStart(
        facade: facade,
        keystore: keystore,
        dataDir: dir,
        name: name,
      );
      nodeStarted = true;
      if (!mounted) {
        await facade.stop();
        return false;
      }

      // Resolve the adopted profile ID on first-run Welcome so metadata sync
      // runs immediately for the initial session too.
      var resolvedId = profileId;
      if (resolvedId == null) {
        try {
          final root = await container.read(profileRootDirProvider.future);
          final list = await facade.listProfiles(root);
          resolvedId =
              list.where((p) => p.dataDir == dir).firstOrNull?.id ??
              list.where((p) => p.active).firstOrNull?.id;
        } catch (_) {}
      }
      if (!mounted) {
        await facade.stop();
        return false;
      }

      _activeDataDir = dir;
      _activeProfileId = resolvedId;
      _actions.activeDataDir = dir;
      _retryDir = null;
      _retryProfileId = null;
      _autoRetriedOnResume = false;
      if (invalidateAfterStart) {
        _invalidateNodeProviders(container);
      }

      final messenger = ScaffoldMessenger.of(context);
      void show(String what, Object e) => messenger.showSnackBar(
        SnackBar(content: Text('$what: ${errorText(e)}')),
      );
      final notifications = ref.read(notificationsProvider);
      if (notifications != null && !_keepRunningStarted) {
        _keepRunningStarted = true;
        _cancelKeepRunning = keepRunningWhenVisible(
          notifications,
          (e) => show("Couldn't keep running in the background", e),
        );
      }
      // Register the root route before watchNewMessages starts so messages
      // pulled during cold startup while Home is mounting still see
      // listInFront == true.
      _openScreens.list = ModalRoute.of(context);
      _cancelMsgWatcher?.call();
      _cancelMsgWatcher = watchNewMessages(
        container,
        (e) => show("Couldn't show a notification", e),
      );
      // The saved interfaces, and a pipe to each radio that is on.
      container
          .read(radioControlProvider)
          .refresh()
          .catchError((Object e) => show("Couldn't set up the radios", e));
      // Clean up any temporary backup/import/media files left in tempDir from a prior run.
      unawaited(
        container.read(tempDirProvider)().then((tmp) {
          cleanTempBackupFiles(tmp);
          cleanTempMediaFiles(tmp);
        }, onError: (_) {}),
      );
      final net = container.read(netConnectivityProvider);
      unawaited(_connectivity?.cancel());
      _connectivity = net.onChanged().listen((kind) {
        final prev = _lastNetwork;
        _lastNetwork = kind;
        if (kind != NetworkKind.none && prev != null && prev != kind) {
          ref
              .read(facadeProvider)
              .networkChanged()
              .catchError(
                (Object e) => debugPrint('networkChanged: ${errorDetail(e)}'),
              );
          unawaited(_push?.sync());
        }
      }, onError: (_) {});
      net.current().then((kind) => _lastNetwork ??= kind, onError: (_) {});
      if (notifications != null) {
        // Subscribe once for the process lifetime: `taps` is single-subscription.
        _taps ??= notifications.taps.listen(_open);
        if (!_handledLaunchTap) {
          _handledLaunchTap = true;
          notifications.launchTap().then(
            (conv) => conv == null ? null : _open(conv),
            onError: (Object e) => debugPrint('launch tap: ${errorDetail(e)}'),
          );
        }
      }
      final incomingShare = container.read(incomingShareProvider);
      unawaited(_shares?.cancel());
      _shares = incomingShare.shares.listen(_openIncomingShare);
      incomingShare.takePending().then(
        (payload) => payload == null ? null : _openIncomingShare(payload),
        onError: (Object e) => debugPrint('pending share: ${errorDetail(e)}'),
      );
      setState(() {
        _started = true;
        _starting = false;
      });
      unawaited(
        _quicLifecycle
            ?.syncLifecycle(WidgetsBinding.instance.lifecycleState)
            .catchError(
              (Object e) => debugPrint('quic syncLifecycle: ${errorDetail(e)}'),
            ),
      );
      unawaited(_push?.onSessionStarted(dir));
      _metaSync?.close();
      _metaSync = container.listen(
        statusProvider,
        (_, _) => unawaited(_syncActiveProfileMeta(container)),
        fireImmediately: true,
      );
      return true;
    } catch (e) {
      _cancelMsgWatcher?.call();
      _cancelMsgWatcher = null;
      _openScreens.list = null;
      if (nodeStarted) {
        try {
          await facade.stop();
        } catch (_) {}
      }
      if (invalidateAfterStart) {
        container.invalidate(profilesProvider);
      }
      if (name.isEmpty) {
        _retryDir = dir;
        _retryProfileId = profileId;
        if (!isAutoResumeRetry) {
          _autoRetriedOnResume = false;
        }
      }
      if (mounted) {
        setState(() {
          _started = false;
          _error = errorText(e);
        });
      }
      return false;
    } finally {
      if (mounted) setState(() => _starting = false);
    }
  }

  Future<void> _switchProfile(String profileId) async {
    if (_transitioning) return;
    _transitioning = true;
    final container = ProviderScope.containerOf(context, listen: false);
    try {
      final root = await container.read(profileRootDirProvider.future);
      final facade = container.read(facadeProvider);
      if (!mounted) return;
      Navigator.of(context).popUntil((r) => r.isFirst);
      setState(() {
        _started = false;
        _starting = true;
        _startingLabel = 'Switching network…';
        _error = null;
      });
      await _teardownSession();
      final target = await facade.setActiveProfile(root, profileId);
      container.invalidate(profilesProvider);
      if (!mounted) return;
      final ok = await _start(
        target.dataDir,
        '',
        profileId: target.id,
        label: 'Switching network…',
        invalidateAfterStart: true,
      );
      if (!ok) {
        await _stopForegroundService(container);
      }
    } catch (e) {
      await _stopForegroundService(container);
      container.invalidate(profilesProvider);
      if (mounted) {
        setState(() {
          _started = false;
          _starting = false;
          _error = errorText(e);
        });
      }
    } finally {
      _transitioning = false;
    }
  }

  Future<void> _addProfile({
    required String label,
    required String deviceName,
  }) async {
    if (_transitioning) return;
    _transitioning = true;
    String? createdId;
    var toreDown = false;
    final prevId = _activeProfileId;
    final prevDir = _activeDataDir;
    final container = ProviderScope.containerOf(context, listen: false);
    try {
      final root = await container.read(profileRootDirProvider.future);
      final facade = container.read(facadeProvider);
      // Validate and allocate the slot before tearing down the running node.
      final created = await facade.createProfile(root, label);
      createdId = created.id;
      if (!mounted) return;
      Navigator.of(context).popUntil((r) => r.isFirst);
      setState(() {
        _started = false;
        _starting = true;
        _startingLabel = 'Creating profile…';
        _error = null;
      });
      toreDown = true;
      await _teardownSession();
      final active = await facade.setActiveProfile(root, created.id);
      container.invalidate(profilesProvider);
      if (!mounted) return;
      final ok = await _start(
        active.dataDir,
        deviceName,
        profileId: active.id,
        label: 'Creating profile…',
        invalidateAfterStart: true,
      );
      if (!ok) {
        // Roll back the empty profile slot so it isn't left broken as active.
        try {
          final aliases = await facade.vaultProfileOsAliases(
            root,
            active.dataDir,
          );
          await facade.deleteProfile(root, created.id);
          await VaultOrchestrator.deleteAliases(
            container.read(vaultKeystoreProvider),
            aliases,
          );
          if (prevId != null) await facade.setActiveProfile(root, prevId);
        } catch (_) {}
        container.invalidate(profilesProvider);
        if (mounted && prevDir != null) {
          final startErr = _error;
          final restored = await _start(
            prevDir,
            '',
            profileId: prevId,
            invalidateAfterStart: true,
          );
          if (!restored) {
            await _stopForegroundService(container);
          } else if (mounted && startErr != null) {
            ScaffoldMessenger.of(context)
                .showSnackBar(SnackBar(content: Text(startErr)));
          }
        } else {
          await _stopForegroundService(container);
        }
      }
      createdId = null;
    } catch (e) {
      if (createdId != null) {
        try {
          final root = await container.read(profileRootDirProvider.future);
          await container.read(facadeProvider).deleteProfile(root, createdId);
          if (prevId != null) {
            await container.read(facadeProvider).setActiveProfile(root, prevId);
          }
          container.invalidate(profilesProvider);
        } catch (_) {}
      }
      if (toreDown) {
        var restarted = false;
        if (mounted && prevDir != null) {
          restarted = await _start(
            prevDir,
            '',
            profileId: prevId,
            invalidateAfterStart: true,
          );
        }
        if (!restarted) {
          await _stopForegroundService(container);
          if (mounted) {
            setState(() {
              _started = false;
              _starting = false;
              _error = errorText(e);
            });
          }
        }
        return;
      }
      if (mounted) {
        setState(() {
          _starting = false;
          if (!_started) _error = errorText(e);
        });
      }
      rethrow;
    } finally {
      _transitioning = false;
    }
  }

  Future<RestoreResult?> _restoreNewProfile({
    required String label,
    required Future<RestoreResult?> Function(String dataDir) runRestore,
  }) async {
    if (_transitioning) return null;
    _transitioning = true;
    final container = ProviderScope.containerOf(context, listen: false);
    try {
      final root = await container.read(profileRootDirProvider.future);
      final facade = container.read(facadeProvider);
      final prevId = _activeProfileId;
      final prevDir = _activeDataDir;
      final created = await facade.createProfile(root, label);
      RestoreResult? res;
      try {
        // Stop the active node before opening RestoreBackupScreen because
        // app_core::import_backup refuses while another node runs in-process.
        await _teardownSession();
        res = await runRestore(created.dataDir);
      } catch (_) {
        res = null;
        rethrow;
      } finally {
        if (res == null) {
          try {
            await facade.discardUnusedProfile(root, created.id);
          } catch (_) {}
          if (mounted && prevDir != null) {
            final ok = await _start(
              prevDir,
              '',
              profileId: prevId,
              invalidateAfterStart: true,
            );
            if (!ok) {
              await _stopForegroundService(container);
              if (mounted) {
                Navigator.of(context).popUntil((r) => r.isFirst);
              }
            }
          } else {
            await _stopForegroundService(container);
            container.invalidate(profilesProvider);
          }
        }
      }
      if (res == null || !mounted) return res;
      final Profile active;
      try {
        active = await facade.setActiveProfile(root, created.id);
      } catch (e) {
        // The backup is restored and its profile stays listed, but nothing is
        // running: stop the service and show the error screen with Retry.
        await _stopForegroundService(container);
        if (mounted) {
          Navigator.of(context).popUntil((r) => r.isFirst);
          _invalidateNodeProviders(container);
          container.invalidate(profilesProvider);
          setState(() {
            _started = false;
            _starting = false;
            _error =
                "The backup was restored, but couldn't be made the active "
                'profile: ${errorText(e)}';
          });
        }
        rethrow;
      }
      container.invalidate(profilesProvider);
      if (!mounted) return res;
      Navigator.of(context).popUntil((r) => r.isFirst);
      setState(() {
        _started = false;
        _starting = true;
        _startingLabel = 'Starting restored profile…';
      });
      final ok = await _start(
        active.dataDir,
        '',
        profileId: active.id,
        label: 'Starting restored profile…',
        invalidateAfterStart: true,
      );
      if (!ok) {
        await _stopForegroundService(container);
      } else if (mounted) {
        final msg = restoreSummary(res);
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(msg)));
      }
      return res;
    } finally {
      _transitioning = false;
    }
  }

  Future<void> _removeProfile(String profileId) async {
    if (_transitioning) return;
    _transitioning = true;
    final container = ProviderScope.containerOf(context, listen: false);
    var toreDown = false;
    try {
      final root = await container.read(profileRootDirProvider.future);
      final facade = container.read(facadeProvider);
      final keystore = container.read(vaultKeystoreProvider);
      final list = await facade.listProfiles(root);
      final target = list.where((p) => p.id == profileId).firstOrNull;
      if (target == null) return;
      final removingActive = target.active || _activeProfileId == profileId;
      final aliasesToDelete = await facade.vaultProfileOsAliases(
        root,
        target.dataDir,
      );
      if (!removingActive) {
        await _push?.onProfileRemoved(target.dataDir, clearFacade: false);
        await facade.deleteProfile(root, profileId);
        await VaultOrchestrator.deleteAliases(keystore, aliasesToDelete);
        container.invalidate(profilesProvider);
        return;
      }
      if (!mounted) return;
      Navigator.of(context).popUntil((r) => r.isFirst);
      setState(() {
        _started = false;
        _starting = true;
        _startingLabel = 'Disconnecting…';
        _error = null;
      });
      toreDown = true;
      await _push?.onProfileRemoved(target.dataDir);
      await _teardownSession();
      final next = await facade.deleteProfile(root, profileId);
      await VaultOrchestrator.deleteAliases(keystore, aliasesToDelete);
      container.invalidate(profilesProvider);
      if (!mounted) return;
      if (next != null) {
        final ok = await _start(
          next.dataDir,
          '',
          profileId: next.id,
          invalidateAfterStart: true,
        );
        if (!ok) {
          await _stopForegroundService(container);
        }
      } else {
        await _stopForegroundService(container);
        _invalidateNodeProviders(container);
        _retryDir = null;
        _retryProfileId = null;
        _checked = false;
        _name.clear();
        setState(() {
          _started = false;
          _starting = false;
        });
      }
    } catch (e) {
      if (!toreDown) {
        // Active session is still running undisturbed; let ProfilesScreen
        // report the error without tearing down Startup.
        rethrow;
      }
      await _stopForegroundService(container);
      container.invalidate(profilesProvider);
      if (mounted) {
        setState(() {
          _started = false;
          _starting = false;
          _error = errorText(e);
        });
      }
    } finally {
      _transitioning = false;
    }
  }

  /// Removes a profile or unadopted directory from the startup error screen
  /// when the node cannot start (e.g. an unopenable OS Device key).
  Future<void> _removeBrokenStartupProfile(
    String targetDir,
    Profile? active,
  ) async {
    final title = active == null
        ? 'this profile'
        : '“${profileDisplayTitle(active)}”';
    final sure = await confirmDestructive(
      context,
      title: 'Remove $title?',
      body:
          'This permanently deletes its local identity, network enrollment, '
          'and chat history from this device so you can start fresh or '
          'restore from a backup.',
      action: 'Remove',
    );
    if (!sure || !mounted) return;
    if (active != null) {
      try {
        await _removeProfile(active.id);
      } catch (e) {
        if (mounted) setState(() => _error = errorText(e));
      }
      return;
    }
    if (_transitioning) return;
    _transitioning = true;
    final container = ProviderScope.containerOf(context, listen: false);
    try {
      final root = await container.read(profileRootDirProvider.future);
      final facade = container.read(facadeProvider);
      final keystore = container.read(vaultKeystoreProvider);
      await _push?.onProfileRemoved(targetDir, clearFacade: false);
      final aliases = await facade.vaultWipeDir(root, targetDir);
      await VaultOrchestrator.deleteAliases(keystore, aliases);
      await _stopForegroundService(container);
      _invalidateNodeProviders(container);
      _retryDir = null;
      _retryProfileId = null;
      _checked = false;
      _name.clear();
      if (mounted) {
        setState(() {
          _started = false;
          _starting = false;
          _error = null;
        });
      }
    } catch (e) {
      if (mounted) setState(() => _error = errorText(e));
    } finally {
      _transitioning = false;
    }
  }

  /// Opens conversation [id], from its notification: on top of the
  /// conversation list (this route), whatever was open, so Back returns to
  /// the list. One that no longer exists leaves just the list.
  Future<void> _open(String id) async {
    if (!_started) return;
    List<Conversation> convs;
    try {
      // Loaded here too for the screen, whose "New messages" divider
      // reads the unread count from it.
      convs = await ref.read(conversationsProvider.future);
    } catch (e) {
      debugPrint('open from notification: ${errorDetail(e)}');
      convs = [];
    }
    if (!mounted || !_started) return;
    final nav = Navigator.of(context)..popUntil((r) => r.isFirst);
    if (convs.any((c) => c.id == id)) {
      nav.push(MaterialPageRoute(builder: (_) => ConversationScreen(id: id)));
    } else if (convs
            .where((c) => c.replacesTag == id || c.ancestorTags.contains(id))
            .firstOrNull
        case final replacement?) {
      ref
          .read(notificationsProvider)
          ?.cancel(id)
          .catchError((Object e) => debugPrint('cancel: ${errorDetail(e)}'));
      nav.push(
        MaterialPageRoute(
          builder: (_) => ConversationScreen(id: replacement.id),
        ),
      );
    }
  }

  /// Opens [ShareTargetScreen] when another app shares photos, videos, or
  /// text into Tycus. Refuses cleanly (and cleans up temp files) if this
  /// device hasn't joined a network yet.
  Future<void> _openIncomingShare(IncomingSharePayload payload) async {
    if (!mounted || !_started || payload.isEmpty) {
      await cleanupIncomingShare(payload);
      return;
    }
    Status? status;
    try {
      status = await ref.read(statusProvider.future);
    } catch (e) {
      debugPrint('incoming share status: ${errorDetail(e)}');
    }
    if (!mounted || !_started) {
      await cleanupIncomingShare(payload);
      return;
    }
    if (status?.issuer == null) {
      unawaited(cleanupIncomingShare(payload));
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Join a network first before sharing to Tycus.'),
        ),
      );
      return;
    }
    final nav = Navigator.of(context)..popUntil((r) => r.isFirst);
    var opened = false;
    final picker = MaterialPageRoute<void>(
      builder: (_) {
        opened = true;
        return ShareTargetScreen(payload: payload);
      },
    );
    nav.push(picker);
    await picker.completed;
    // A route can be dismissed before its screen takes ownership in build.
    if (!opened) await cleanupIncomingShare(payload);
  }

  @override
  Widget build(BuildContext context) {
    if (_started) return const Home();
    final dir = ref.watch(dataDirProvider);
    final profilesAsync = ref.watch(profilesProvider);
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: dir.when(
            skipLoadingOnReload: true,
            loading: () => const LoadingState(),
            error: (e, _) => ErrorState(
              e,
              title: "Couldn't open the app's storage",
              onRetry: () => ref.invalidate(dataDirProvider),
            ),
            data: (legacyDir) {
              if (_starting) {
                return LoadingState(label: _startingLabel);
              }
              if (profilesAsync.isLoading) {
                return const LoadingState();
              }
              if (profilesAsync.hasError) {
                return ErrorState(
                  profilesAsync.error!,
                  title: "Couldn't load profiles",
                  onRetry: () => ref.invalidate(profilesProvider),
                );
              }
              final profiles = profilesAsync.value ?? const <Profile>[];
              final active =
                  profiles.where((p) => p.active).firstOrNull ??
                  profiles.firstOrNull;
              final targetDir = active?.dataDir ?? legacyDir;
              final exists =
                  File('$targetDir/node.conf').existsSync() ||
                  File('$targetDir/vault.meta').existsSync();
              if (exists && !_checked) {
                // A node exists here: start it; its name is already set.
                _checked = true;
                WidgetsBinding.instance.addPostFrameCallback(
                  (_) => _start(targetDir, '', profileId: active?.id),
                );
              }
              return SingleChildScrollView(
                padding: const EdgeInsets.all(Space.xl),
                child: ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 400),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      if (!exists && !_starting)
                        ..._welcome(context, targetDir, active?.id),
                      if (_error != null) ...[
                        ErrorState(
                          _error!,
                          title: "Couldn't start",
                          onRetry: exists
                              ? () =>
                                    _start(targetDir, '', profileId: active?.id)
                              : null,
                        ),
                        if (profiles.length > 1) ...[
                          const SizedBox(height: Space.m),
                          OutlinedButton.icon(
                            key: const Key('startup switch profile'),
                            onPressed: () => Navigator.of(context).push(
                              MaterialPageRoute<void>(
                                builder: (_) =>
                                    const ProfilesScreen(switchOnly: true),
                              ),
                            ),
                            icon: const Icon(Icons.swap_horiz),
                            label: const Text('Switch profile'),
                          ),
                        ],
                        if (exists) ...[
                          const SizedBox(height: Space.s),
                          OutlinedButton.icon(
                            key: const Key('startup restore backup'),
                            onPressed: () => _restore(targetDir, active?.id),
                            icon: const Icon(Icons.restore),
                            label: const Text('Restore from backup'),
                          ),
                          const SizedBox(height: Space.s),
                          TextButton.icon(
                            key: const Key('startup remove profile'),
                            onPressed: () =>
                                _removeBrokenStartupProfile(targetDir, active),
                            icon: const Icon(Icons.delete_outline),
                            label: const Text('Remove profile'),
                          ),
                        ],
                      ],
                    ],
                  ),
                ),
              );
            },
          ),
        ),
      ),
    );
  }

  /// The first start: what the app is, then a name for this device.
  List<Widget> _welcome(BuildContext context, String dir, String? profileId) {
    final theme = Theme.of(context);
    final problem = nameProblem(_name.text);
    return [
      Center(
        child: ClipRRect(
          borderRadius: BorderRadius.circular(Space.xl),
          child: Image.asset(
            'assets/icon/icon.png',
            key: const Key('logo'),
            width: 96,
            height: 96,
          ),
        ),
      ),
      const SizedBox(height: Space.xl),
      Text(
        'Welcome to Tycus',
        style: theme.textTheme.headlineSmall,
        textAlign: TextAlign.center,
      ),
      const SizedBox(height: Space.s),
      Text(
        'Messages that get through, over the internet or by radio.',
        style: theme.textTheme.bodyLarge,
        textAlign: TextAlign.center,
      ),
      const SizedBox(height: Space.xl),
      TextField(
        key: const Key('name'),
        controller: _name,
        decoration: InputDecoration(
          labelText: 'Name for this device',
          helperText: 'Shown to others in conversations',
          errorText: problem,
        ),
        // Shows a problem as it is typed.
        onChanged: (_) => setState(() {}),
        onSubmitted: (_) => _submit(dir, profileId),
      ),
      const SizedBox(height: Space.l),
      FilledButton(
        onPressed: problem == null ? () => _submit(dir, profileId) : null,
        child: const Text('Start'),
      ),
      const SizedBox(height: Space.s),
      TextButton(
        key: const Key('restore from backup'),
        onPressed: () => _restore(dir, profileId),
        child: const Text('Restore from backup'),
      ),
    ];
  }

  Future<void> _restore(String dir, String? profileId) async {
    final nav = Navigator.of(context);
    Future<RestoreResult?> open(String path) => nav.push<RestoreResult>(
      MaterialPageRoute(builder: (_) => RestoreBackupScreen(dataDir: path)),
    );

    // A failed first start can leave a directory without a node.conf. Keep
    // its files and offer the same fresh profile used by the network switcher.
    if (FileSystemEntity.typeSync(dir, followLinks: false) !=
        FileSystemEntityType.notFound) {
      try {
        await _restoreNewProfile(label: '', runRestore: open);
      } catch (e) {
        if (mounted) setState(() => _error = errorText(e));
      }
      return;
    }
    final res = await open(dir);
    if (res == null || !mounted) return;
    final ok = await _start(dir, '', profileId: profileId);
    if (!ok || !mounted) return;
    final msg = restoreSummary(res);
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
  }

  void _submit(String dir, String? profileId) {
    final name = _name.text.trim();
    if (name.isNotEmpty && nameProblem(name) == null) {
      _start(dir, name, profileId: profileId);
    }
  }
}

/// Why [name] can't be this device's display name (spec/mls.md §4), or null.
String? nameProblem(String name) => displayNameProblem(name);
