import AVFoundation
import BackgroundTasks
import Flutter
import UIKit
import UserNotifications

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private var videoTranscoder: VideoTranscoder?
  private var vaultKeychain: VaultKeychain?
  private var notificationsBridge: IosNotificationsBridge?
  private var securityChannel: FlutterMethodChannel?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    // The node keeps its key and state under Application Support
    // (providers.dart, dataDirProvider): none of it goes to iCloud or a
    // device backup, where a restore would clone the node's identity and
    // roll back its MLS state. Excluding the directory covers what is
    // created in it later.
    var support = try! FileManager.default.url(
      for: .applicationSupportDirectory, in: .userDomainMask,
      appropriateFor: nil, create: true)
    var noBackup = URLResourceValues()
    noBackup.isExcludedFromBackup = true
    try! support.setResourceValues(noBackup)
    // Forward notification presentation and tap callbacks to registered
    // Flutter plugins (flutter_local_notifications).
    UNUserNotificationCenter.current().delegate = self
    // Apple requires BGTaskScheduler registration before launch completes.
    BackgroundRefreshCoordinator.shared.register()
    // Request the APNs device token at startup (does not prompt the user).
    IosPushBridge.shared.registerForRemoteNotifications()
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "TycusVideo") {
      videoTranscoder = VideoTranscoder(messenger: registrar.messenger())
    }
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "TycusShare") {
      IncomingShare.shared.attach(messenger: registrar.messenger())
    }
    let messenger = engineBridge.applicationRegistrar.messenger()
    vaultKeychain = VaultKeychain(messenger: messenger)
    notificationsBridge = IosNotificationsBridge(messenger: messenger)
    BackgroundRefreshCoordinator.shared.attach(messenger: messenger)
    IosPushBridge.shared.attach(messenger: messenger)
    let channel = FlutterMethodChannel(
      name: "tycus/security",
      binaryMessenger: messenger
    )
    securityChannel = channel
    channel.setMethodCallHandler { call, result in
      switch call.method {
      case "copySensitive":
        guard
          let args = call.arguments as? [String: Any],
          let text = args["text"] as? String
        else {
          result(FlutterError(code: "invalid", message: "missing text", details: nil))
          return
        }
        let rawTtl = (args["clearAfterSeconds"] as? NSNumber)?.doubleValue ?? 90.0
        let ttl = rawTtl.isFinite ? min(max(rawTtl, 0.0), 600.0) : 90.0
        var options: [UIPasteboard.OptionsKey: Any] = [.localOnly: true]
        if ttl > 0 {
          options[.expirationDate] = Date().addingTimeInterval(ttl)
        }
        UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic: text]], options: options)
        result(true)
      case "setScreenSecure":
        let args = call.arguments as? [String: Any]
        let secure = (args?["secure"] as? Bool) ?? false
        MainActor.assumeIsolated {
          ScreenPrivacyCurtain.shared.setEnabled(secure)
        }
        result(nil)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  override func application(
    _ app: UIApplication,
    open url: URL,
    options: [UIApplication.OpenURLOptionsKey: Any] = [:]
  ) -> Bool {
    if IncomingShare.shared.handleOpenURL(url) {
      return true
    }
    return super.application(app, open: url, options: options)
  }

  override func userNotificationCenter(
    _ center: UNUserNotificationCenter,
    willPresent notification: UNNotification,
    withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
  ) {
    if notification.request.trigger is UNPushNotificationTrigger {
      // Suppress generic remote APNs banners while in foreground; the live
      // QUIC loop and local notification watcher handle foreground alerts.
      completionHandler([])
      return
    }
    super.userNotificationCenter(
      center,
      willPresent: notification,
      withCompletionHandler: completionHandler
    )
  }

  override func userNotificationCenter(
    _ center: UNUserNotificationCenter,
    didReceive response: UNNotificationResponse,
    withCompletionHandler completionHandler: @escaping () -> Void
  ) {
    if response.notification.request.trigger is UNPushNotificationTrigger {
      // Remote APNs banners are generic wake-ups; invoke the completion
      // handler directly so iOS does not warn when flutter_local_notifications
      // ignores non-local notification payloads.
      completionHandler()
      return
    }
    super.userNotificationCenter(
      center,
      didReceive: response,
      withCompletionHandler: completionHandler
    )
  }

  override func application(
    _ application: UIApplication,
    didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
  ) {
    IosPushBridge.shared.didRegister(deviceToken: deviceToken)
    super.application(
      application,
      didRegisterForRemoteNotificationsWithDeviceToken: deviceToken
    )
  }

  override func application(
    _ application: UIApplication,
    didFailToRegisterForRemoteNotificationsWithError error: Error
  ) {
    IosPushBridge.shared.didFailToRegister(error: error)
    super.application(
      application,
      didFailToRegisterForRemoteNotificationsWithError: error
    )
  }

  override func application(
    _ application: UIApplication,
    didReceiveRemoteNotification userInfo: [AnyHashable: Any],
    fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void
  ) {
    if application.applicationState == .active {
      completionHandler(.noData)
      return
    }
    BackgroundRefreshCoordinator.shared.runRemoteNotificationRefresh(
      completionHandler: completionHandler
    )
  }
}

/// Hardware-accelerated MP4 (H.264/AAC) video transcoder and poster frame
/// extractor backed by AVFoundation (spec/media.md §7).
private final class VideoTranscoder {
  private let channel: FlutterMethodChannel
  private let queue = DispatchQueue(label: "com.circuitdojo.tycus.video", qos: .userInitiated)
  private var currentExport: AVAssetExportSession?
  private var activeJobId: Int = 0

  init(messenger: FlutterBinaryMessenger) {
    channel = FlutterMethodChannel(name: "tycus/video", binaryMessenger: messenger)
    channel.setMethodCallHandler { [weak self] call, result in
      self?.handle(call, result: result)
    }
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "transcode":
      guard
        let args = call.arguments as? [String: Any],
        let inputPath = args["inputPath"] as? String,
        let outputPath = args["outputPath"] as? String,
        let posterPath = args["posterPath"] as? String
      else {
        result(FlutterError(code: "INVALID_ARGS", message: "Missing video transcode paths.", details: nil))
        return
      }
      let maxBytes = (args["maxBytes"] as? NSNumber)?.int64Value ?? (25 * 1024 * 1024)
      startTranscode(
        inputPath: inputPath,
        outputPath: outputPath,
        posterPath: posterPath,
        maxBytes: maxBytes,
        result: result
      )
    case "cancel":
      queue.async { [weak self] in
        self?.activeJobId += 1
        self?.currentExport?.cancelExport()
        self?.currentExport = nil
        DispatchQueue.main.async { result(nil) }
      }
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func startTranscode(
    inputPath: String,
    outputPath: String,
    posterPath: String,
    maxBytes: Int64,
    result: @escaping FlutterResult
  ) {
    queue.async { [weak self] in
      guard let self = self else { return }
      self.activeJobId += 1
      let jobId = self.activeJobId
      self.currentExport?.cancelExport()
      self.currentExport = nil

      let inputURL = URL(fileURLWithPath: inputPath)
      let outputURL = URL(fileURLWithPath: outputPath)
      let posterURL = URL(fileURLWithPath: posterPath)
      let asset = AVURLAsset(url: inputURL)

      let videoTracks = asset.tracks(withMediaType: .video)
      guard !videoTracks.isEmpty else {
        DispatchQueue.main.async {
          result(FlutterError(code: "INVALID_VIDEO", message: "Selected file has no readable video track.", details: nil))
        }
        return
      }

      self.extractPoster(asset: asset, to: posterURL)

      let compatible = AVAssetExportSession.exportPresets(compatibleWith: asset)
      let presets = [AVAssetExportPreset1280x720, AVAssetExportPresetMediumQuality]
        .filter { compatible.contains($0) }
      guard !presets.isEmpty else {
        DispatchQueue.main.async {
          result(FlutterError(code: "TRANSCODE_FAILED", message: "Unsupported video format.", details: nil))
        }
        return
      }

      self.exportWithPresets(
        jobId: jobId,
        asset: asset,
        presets: presets,
        index: 0,
        outputURL: outputURL,
        posterURL: posterURL,
        maxBytes: maxBytes,
        result: result
      )
    }
  }

  private func exportWithPresets(
    jobId: Int,
    asset: AVURLAsset,
    presets: [String],
    index: Int,
    outputURL: URL,
    posterURL: URL,
    maxBytes: Int64,
    result: @escaping FlutterResult
  ) {
    let fm = FileManager.default
    try? fm.removeItem(at: outputURL)

    guard let session = AVAssetExportSession(asset: asset, presetName: presets[index]) else {
      DispatchQueue.main.async {
        result(FlutterError(code: "TRANSCODE_FAILED", message: "Couldn't create export session.", details: nil))
      }
      return
    }
    session.outputURL = outputURL
    session.outputFileType = .mp4
    session.shouldOptimizeForNetworkUse = true
    session.metadata = []
    session.metadataItemFilter = AVMetadataItemFilter.forSharing()
    session.fileLengthLimit = maxBytes
    self.currentExport = session

    session.exportAsynchronously { [weak self] in
      guard let self = self else { return }
      self.queue.async {
        guard jobId == self.activeJobId else {
          try? fm.removeItem(at: outputURL)
          // The caller waits for an answer, and deletes the poster once it has one.
          DispatchQueue.main.async {
            result(FlutterError(code: "CANCELLED", message: "Video preparation cancelled.", details: nil))
          }
          return
        }
        self.currentExport = nil
        switch session.status {
        case .completed:
          let size = (try? fm.attributesOfItem(atPath: outputURL.path)[.size] as? NSNumber)?.int64Value ?? 0
          if size <= 0 || size > maxBytes {
            try? fm.removeItem(at: outputURL)
            if index + 1 < presets.count {
              self.exportWithPresets(
                jobId: jobId,
                asset: asset,
                presets: presets,
                index: index + 1,
                outputURL: outputURL,
                posterURL: posterURL,
                maxBytes: maxBytes,
                result: result
              )
              return
            }
            DispatchQueue.main.async {
              result(FlutterError(
                code: "TOO_LARGE",
                message: "Video exceeds the \(maxBytes / (1024 * 1024)) MB limit. Try a shorter clip.",
                details: nil
              ))
            }
            return
          }

          let outAsset = AVURLAsset(url: outputURL)
          if !fm.fileExists(atPath: posterURL.path) {
            self.extractPoster(asset: outAsset, to: posterURL)
          }
          let (w, h) = self.displayDimensions(asset: outAsset)
          let durSec = CMTimeGetSeconds(outAsset.duration)
          let durationMs = durSec.isFinite && durSec > 0 ? Int((durSec * 1000.0).rounded()) : 0
          let hasPoster = fm.fileExists(atPath: posterURL.path)
          DispatchQueue.main.async {
            result([
              "path": outputURL.path,
              "posterPath": hasPoster ? posterURL.path : NSNull(),
              "width": w,
              "height": h,
              "durationMs": durationMs,
              "sizeBytes": size,
            ])
          }
        case .cancelled:
          try? fm.removeItem(at: outputURL)
          DispatchQueue.main.async {
            result(FlutterError(code: "CANCELLED", message: "Video preparation cancelled.", details: nil))
          }
        default:
          try? fm.removeItem(at: outputURL)
          if index + 1 < presets.count {
            self.exportWithPresets(
              jobId: jobId,
              asset: asset,
              presets: presets,
              index: index + 1,
              outputURL: outputURL,
              posterURL: posterURL,
              maxBytes: maxBytes,
              result: result
            )
            return
          }
          let msg = session.error?.localizedDescription ?? "Failed to prepare video."
          DispatchQueue.main.async {
            result(FlutterError(code: "TRANSCODE_FAILED", message: msg, details: nil))
          }
        }
      }
    }
  }

  private func displayDimensions(asset: AVAsset) -> (Int, Int) {
    guard let track = asset.tracks(withMediaType: .video).first else { return (0, 0) }
    let rect = CGRect(origin: .zero, size: track.naturalSize).applying(track.preferredTransform)
    return (Int(abs(rect.width).rounded()), Int(abs(rect.height).rounded()))
  }

  private func extractPoster(asset: AVAsset, to posterURL: URL) {
    let gen = AVAssetImageGenerator(asset: asset)
    gen.appliesPreferredTrackTransform = true
    gen.maximumSize = CGSize(width: 512, height: 512)
    guard
      let cgImg = try? gen.copyCGImage(at: .zero, actualTime: nil),
      let data = UIImage(cgImage: cgImg).jpegData(compressionQuality: 0.8)
    else { return }
    try? data.write(to: posterURL, options: .atomic)
  }
}

/// Native iOS bridge on MethodChannel `tycus/notifications`: permission
/// queries/prompts, Settings deep-link, badge updates, and `BGAppRefreshTask`
/// scheduling/cancellation.
private final class IosNotificationsBridge {
  private let channel: FlutterMethodChannel

  init(messenger: FlutterBinaryMessenger) {
    channel = FlutterMethodChannel(name: "tycus/notifications", binaryMessenger: messenger)
    channel.setMethodCallHandler { [weak self] call, result in
      self?.handle(call, result: result)
    }
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "allowed":
      UNUserNotificationCenter.current().getNotificationSettings { settings in
        let ok: Bool
        switch settings.authorizationStatus {
        case .authorized, .provisional, .ephemeral:
          ok = true
        case .notDetermined, .denied:
          ok = false
        @unknown default:
          ok = false
        }
        DispatchQueue.main.async {
          result(ok)
        }
      }

    case "canAskAgain":
      UNUserNotificationCenter.current().getNotificationSettings { settings in
        let canAsk = settings.authorizationStatus == .notDetermined
        DispatchQueue.main.async {
          result(canAsk)
        }
      }

    case "request":
      UNUserNotificationCenter.current().requestAuthorization(
        options: [.alert, .badge, .sound]
      ) { granted, error in
        DispatchQueue.main.async {
          if let error = error {
            result(
              FlutterError(
                code: "NOTIFICATION_AUTH_ERROR",
                message: error.localizedDescription,
                details: nil
              )
            )
          } else {
            result(granted)
          }
        }
      }

    case "openSettings":
      DispatchQueue.main.async {
        let primaryString: String
        if #available(iOS 16.0, *) {
          primaryString = UIApplication.openNotificationSettingsURLString
        } else {
          primaryString = UIApplication.openSettingsURLString
        }
        guard let url = URL(string: primaryString) else {
          result(nil)
          return
        }
        UIApplication.shared.open(url, options: [:]) { success in
          if !success,
            let fallback = URL(string: UIApplication.openSettingsURLString),
            fallback != url
          {
            UIApplication.shared.open(fallback, options: [:]) { _ in
              DispatchQueue.main.async {
                result(nil)
              }
            }
          } else {
            DispatchQueue.main.async {
              result(nil)
            }
          }
        }
      }

    case "scheduleBackgroundRefresh":
      BackgroundRefreshCoordinator.shared.enableAndSchedule()
      result(nil)

    case "cancelBackgroundRefresh":
      BackgroundRefreshCoordinator.shared.disableAndCancel()
      result(nil)

    case "setBadgeCount":
      let rawCount = (call.arguments as? NSNumber)?.intValue ?? 0
      let count = max(0, rawCount)
      if #available(iOS 16.0, *) {
        UNUserNotificationCenter.current().setBadgeCount(count) { error in
          DispatchQueue.main.async {
            result(error == nil)
          }
        }
      } else {
        DispatchQueue.main.async {
          UIApplication.shared.applicationIconBadgeNumber = count
          result(true)
        }
      }

    case "clearDeliveredNotifications":
      UNUserNotificationCenter.current().removeAllDeliveredNotifications()
      result(nil)

    default:
      result(FlutterMethodNotImplemented)
    }
  }
}

/// Coordinates periodic iOS `BGAppRefreshTask` wakeups with the running Flutter
/// engine over MethodChannel `tycus/background`.
///
/// Phase 1 scopes background refresh to warm-suspended wakes where the Flutter
/// engine and Rust node are already running in memory: on a cold headless wake
/// after OS termination, `channel` is `nil` and the task completes cleanly
/// without rescheduling (avoiding repeated failed cold wakes under DAS until
/// APNs push support lands).
final class BackgroundRefreshCoordinator {
  static let shared = BackgroundRefreshCoordinator()

  private static let taskIdentifier = "com.circuitdojo.tycus.refresh"
  private static let channelName = "tycus/background"
  private static let refreshInterval: TimeInterval = 15 * 60
  private static let safetyTimeout: TimeInterval = 18

  // Accessed exclusively on `DispatchQueue.main`.
  private var registered = false
  private var enabled = false
  private var channel: FlutterMethodChannel?
  private var refreshGeneration: Int = 0
  private var cancelActiveRefresh: (() -> Void)?
  private var handoffActiveRefresh: (() -> Void)?

  private init() {}

  /// Registers the `BGAppRefreshTask` launch handler during app startup.
  func register() {
    dispatchPrecondition(condition: .onQueue(.main))
    guard !registered else { return }
    registered = true
    _ = BGTaskScheduler.shared.register(
      forTaskWithIdentifier: Self.taskIdentifier,
      using: nil
    ) { [weak self] task in
      guard let self = self, let refreshTask = task as? BGAppRefreshTask else {
        task.setTaskCompleted(success: false)
        return
      }
      self.handle(task: refreshTask)
    }
  }

  /// Attaches the Flutter binary messenger once the implicit engine initializes.
  func attach(messenger: FlutterBinaryMessenger) {
    dispatchPrecondition(condition: .onQueue(.main))
    channel = FlutterMethodChannel(name: Self.channelName, binaryMessenger: messenger)
  }

  func enableAndSchedule() {
    onMain {
      self.enabled = true
      self.submitRequest()
    }
  }

  func disableAndCancel() {
    onMain {
      self.enabled = false
      self.cancelActiveRefresh?()
      BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: Self.taskIdentifier)
    }
  }

  func scheduleIfEnabled() {
    onMain {
      guard self.enabled else { return }
      self.submitRequest()
    }
  }

  /// Triggers a bounded background sync in response to a remote APNs
  /// notification (`content-available: 1`). Guarantees `completionHandler` is
  /// invoked exactly once within `safetyTimeout`.
  func runRemoteNotificationRefresh(
    completionHandler: @escaping (UIBackgroundFetchResult) -> Void
  ) {
    onMain {
      guard UIApplication.shared.applicationState != .active else {
        completionHandler(.noData)
        return
      }
      guard let channel = self.channel else {
        completionHandler(.noData)
        return
      }
      // Hand off any active wake without sending `cancelRefresh` so Dart
      // extends its timer instead of tearing down or rebinding QUIC.
      self.handoffActiveRefresh?()
      self.refreshGeneration += 1
      let generation = self.refreshGeneration
      var completed = false
      var timeoutWork: DispatchWorkItem?

      func complete(_ result: UIBackgroundFetchResult) {
        dispatchPrecondition(condition: .onQueue(.main))
        guard !completed else { return }
        completed = true
        timeoutWork?.cancel()
        timeoutWork = nil
        if self.refreshGeneration == generation {
          self.cancelActiveRefresh = nil
          self.handoffActiveRefresh = nil
        }
        completionHandler(result)
      }

      let cancelAndFinish: () -> Void = {
        guard !completed else { return }
        channel.invokeMethod("cancelRefresh", arguments: nil)
        complete(.noData)
      }
      self.cancelActiveRefresh = cancelAndFinish
      self.handoffActiveRefresh = {
        complete(.newData)
      }

      let work = DispatchWorkItem {
        cancelAndFinish()
      }
      timeoutWork = work
      DispatchQueue.main.asyncAfter(deadline: .now() + Self.safetyTimeout, execute: work)

      channel.invokeMethod("refresh", arguments: nil) { response in
        DispatchQueue.main.async {
          let ok = (response as? Bool) ?? false
          complete(ok ? .newData : .noData)
        }
      }
    }
  }

  private func onMain(_ work: @escaping () -> Void) {
    if Thread.isMainThread {
      work()
    } else {
      DispatchQueue.main.async(execute: work)
    }
  }

  private func submitRequest() {
    dispatchPrecondition(condition: .onQueue(.main))
    let request = BGAppRefreshTaskRequest(identifier: Self.taskIdentifier)
    request.earliestBeginDate = Date(timeIntervalSinceNow: Self.refreshInterval)
    do {
      try BGTaskScheduler.shared.submit(request)
    } catch {
      // Expected on the iOS Simulator or when Background App Refresh is
      // disabled in Settings; never treat as fatal.
    }
  }

  private func handle(task: BGAppRefreshTask) {
    DispatchQueue.main.async {
      guard self.enabled, let channel = self.channel else {
        task.setTaskCompleted(success: false)
        return
      }
      self.handoffActiveRefresh?()
      self.refreshGeneration += 1
      let generation = self.refreshGeneration
      var completed = false
      var timeoutWork: DispatchWorkItem?

      func complete(_ success: Bool) {
        dispatchPrecondition(condition: .onQueue(.main))
        guard !completed else { return }
        completed = true
        timeoutWork?.cancel()
        timeoutWork = nil
        task.expirationHandler = nil
        if self.refreshGeneration == generation {
          self.cancelActiveRefresh = nil
          self.handoffActiveRefresh = nil
        }
        task.setTaskCompleted(success: success)
      }

      // Schedule the next refresh before running this one so an expiration or
      // timeout does not break the periodic cadence.
      self.submitRequest()

      let cancelAndFinish: () -> Void = {
        guard !completed else { return }
        channel.invokeMethod("cancelRefresh", arguments: nil)
        complete(false)
      }
      self.cancelActiveRefresh = cancelAndFinish
      self.handoffActiveRefresh = {
        complete(true)
      }

      task.expirationHandler = {
        DispatchQueue.main.async {
          cancelAndFinish()
        }
      }

      let work = DispatchWorkItem {
        cancelAndFinish()
      }
      timeoutWork = work
      DispatchQueue.main.asyncAfter(deadline: .now() + Self.safetyTimeout, execute: work)

      channel.invokeMethod("refresh", arguments: nil) { response in
        DispatchQueue.main.async {
          let ok = (response as? Bool) ?? false
          complete(ok)
        }
      }
    }
  }
}

/// Native iOS bridge on MethodChannel `tycus/push`: registers for APNs device
/// tokens, caches the latest `(token, sandbox)` in memory until Flutter
/// attaches, and forwards token updates to Flutter without logging the token.
final class IosPushBridge {
  static let shared = IosPushBridge()

  private static let channelName = "tycus/push"

  private static var isSandbox: Bool {
    #if DEBUG
      return true
    #else
      return false
    #endif
  }

  // Accessed exclusively on `DispatchQueue.main`.
  private var channel: FlutterMethodChannel?
  private var latestToken: String?
  private var latestSandbox: Bool = isSandbox

  private init() {}

  func attach(messenger: FlutterBinaryMessenger) {
    dispatchPrecondition(condition: .onQueue(.main))
    let ch = FlutterMethodChannel(name: Self.channelName, binaryMessenger: messenger)
    channel = ch
    ch.setMethodCallHandler { [weak self] call, result in
      self?.handle(call, result: result)
    }
  }

  func registerForRemoteNotifications() {
    onMain {
      UIApplication.shared.registerForRemoteNotifications()
    }
  }

  func didRegister(deviceToken: Data) {
    let token = deviceToken.map { String(format: "%02x", $0) }.joined()
    let sandbox = Self.isSandbox
    onMain {
      self.latestToken = token
      self.latestSandbox = sandbox
      self.channel?.invokeMethod(
        "onToken",
        arguments: [
          "token": token,
          "sandbox": sandbox,
        ]
      )
    }
  }

  func didFailToRegister(error: Error) {
    // Non-fatal: expected on the iOS Simulator or before APNs entitlement is
    // provisioned. Never log any device token.
    NSLog("Tycus APNs registration failed: %@", error.localizedDescription)
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "register":
      registerForRemoteNotifications()
      result(nil)
    case "getToken":
      onMain {
        if let token = self.latestToken {
          result([
            "token": token,
            "sandbox": self.latestSandbox,
          ])
        } else {
          result(nil)
        }
      }
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func onMain(_ work: @escaping () -> Void) {
    if Thread.isMainThread {
      work()
    } else {
      DispatchQueue.main.async(execute: work)
    }
  }
}
