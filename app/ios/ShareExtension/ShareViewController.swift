import Foundation
import UIKit
import UniformTypeIdentifiers

/// iOS Share Extension ("Share to Tycus"): stages shared photos, videos, URLs,
/// and plain text into an isolated per-share directory inside the shared App
/// Group container and hands off to the main Tycus app via
/// `tycus-share://incoming`.
///
/// Security & memory invariants:
/// - Stages providers sequentially (one active provider at a time) and streams
///   attachments in 64 KiB chunks inside `autoreleasepool` so large media stays
///   well below the iOS 120 MiB Share Extension memory ceiling.
/// - Enforces strict per-item and aggregate ceilings: <= 10 media items,
///   <= 50 MiB per photo, <= 512 MiB per video, <= 512 MiB total across the
///   entire batch, and <= 64 KiB UTF-8 text. An oversized batch is discarded.
/// - Enforces a 15-second idle timeout (tracking `Progress` updates and bytes
///   copied) and a 120-second wall-clock deadline, plus user cancellation.
/// - Isolates each share under `incoming_share/staging_<shareId>/` while
///   copying, promotes it atomically to `incoming_share/<shareId>/` when
///   committing `pending.json`, deletes its staging directory immediately on
///   cancel/timeout/error, and sweeps orphaned entries on every invocation.
/// - Excludes the shared staging folder from iCloud / device backups.
final class ShareViewController: UIViewController {
  private static let hostURL = URL(string: "tycus-share://incoming")!

  private var started = false
  private var didDismissExtension = false
  private var showingFailure = false
  private var coordinator: ShareStagingCoordinator?

  private let spinner = UIActivityIndicatorView(style: .large)
  private let titleLabel = UILabel()
  private let statusLabel = UILabel()
  private let actionButton = UIButton(type: .system)

  override func viewDidLoad() {
    super.viewDidLoad()
    view.backgroundColor = UIColor.systemBackground.withAlphaComponent(0.92)

    spinner.translatesAutoresizingMaskIntoConstraints = false
    spinner.startAnimating()

    titleLabel.translatesAutoresizingMaskIntoConstraints = false
    titleLabel.font = UIFont.preferredFont(forTextStyle: .headline)
    titleLabel.textColor = .label
    titleLabel.textAlignment = .center
    titleLabel.numberOfLines = 0
    titleLabel.text = "Share to Tycus"

    statusLabel.translatesAutoresizingMaskIntoConstraints = false
    statusLabel.font = UIFont.preferredFont(forTextStyle: .subheadline)
    statusLabel.textColor = .secondaryLabel
    statusLabel.textAlignment = .center
    statusLabel.numberOfLines = 0
    statusLabel.text = "Preparing…"

    actionButton.translatesAutoresizingMaskIntoConstraints = false
    actionButton.setTitle("Cancel", for: .normal)
    actionButton.titleLabel?.font = UIFont.preferredFont(forTextStyle: .body)
    actionButton.addTarget(self, action: #selector(handleActionButton), for: .touchUpInside)

    let stack = UIStackView(arrangedSubviews: [spinner, titleLabel, statusLabel, actionButton])
    stack.translatesAutoresizingMaskIntoConstraints = false
    stack.axis = .vertical
    stack.alignment = .center
    stack.spacing = 12
    stack.setCustomSpacing(20, after: statusLabel)

    view.addSubview(stack)
    NSLayoutConstraint.activate([
      stack.centerXAnchor.constraint(equalTo: view.safeAreaLayoutGuide.centerXAnchor),
      stack.centerYAnchor.constraint(equalTo: view.safeAreaLayoutGuide.centerYAnchor),
      stack.leadingAnchor.constraint(
        greaterThanOrEqualTo: view.safeAreaLayoutGuide.leadingAnchor,
        constant: 32
      ),
      stack.trailingAnchor.constraint(
        lessThanOrEqualTo: view.safeAreaLayoutGuide.trailingAnchor,
        constant: -32
      ),
    ])
  }

  override func viewDidAppear(_ animated: Bool) {
    super.viewDidAppear(animated)
    guard !started else { return }
    started = true
    startStaging()
  }

  override func viewDidDisappear(_ animated: Bool) {
    super.viewDidDisappear(animated)
    // If the user swiped down to dismiss while staging was still in progress,
    // cancel immediately and remove the staging directory synchronously.
    if isBeingDismissed || isMovingFromParent {
      coordinator?.cancelSynchronously()
    }
  }

  @objc private func handleActionButton() {
    if showingFailure {
      dismissExtension(cancelled: false)
      return
    }
    actionButton.isEnabled = false
    statusLabel.text = "Cancelling…"
    if let coordinator = coordinator {
      coordinator.cancelByUser()
    } else {
      dismissExtension(cancelled: true)
    }
  }

  private func startStaging() {
    let extensionItems = (extensionContext?.inputItems as? [NSExtensionItem]) ?? []
    var providers: [NSItemProvider] = []
    for item in extensionItems {
      if let attachments = item.attachments {
        providers.append(contentsOf: attachments)
      }
    }

    let workItems = ShareStagingCoordinator.buildWorkItems(from: providers)
    if workItems.isEmpty {
      dismissExtension(cancelled: false)
      return
    }

    let coordinator = ShareStagingCoordinator(
      onStatus: { [weak self] text in
        DispatchQueue.main.async {
          guard let self = self, !self.showingFailure else { return }
          self.statusLabel.text = text
        }
      },
      onFinished: { [weak self] outcome in
        DispatchQueue.main.async {
          guard let self = self else { return }
          switch outcome {
          case .committed:
            self.openHostAndDismiss()
          case .empty:
            self.dismissExtension(cancelled: false)
          case .cancelled:
            self.dismissExtension(cancelled: true)
          case .failed(let message):
            self.showFailure(message)
          }
        }
      }
    )
    self.coordinator = coordinator
    coordinator.start(workItems: workItems)
  }

  private func showFailure(_ message: String) {
    showingFailure = true
    spinner.stopAnimating()
    spinner.isHidden = true
    titleLabel.text = "Couldn't Share to Tycus"
    statusLabel.text = message
    actionButton.setTitle("Done", for: .normal)
    actionButton.isEnabled = true
  }

  private func openHostAndDismiss() {
    guard !didDismissExtension else { return }
    let opened = openHostApplication(url: Self.hostURL) { [weak self] _ in
      self?.dismissExtension(cancelled: false)
    }
    if !opened {
      dismissExtension(cancelled: false)
    }
  }

  private func dismissExtension(cancelled: Bool) {
    guard !didDismissExtension else { return }
    didDismissExtension = true
    if cancelled {
      let err = NSError(domain: NSCocoaErrorDomain, code: NSUserCancelledError)
      extensionContext?.cancelRequest(withError: err)
    } else {
      extensionContext?.completeRequest(returningItems: nil, completionHandler: nil)
    }
  }

  /// Walks the UIResponder chain to `UIApplication` and invokes
  /// `-[UIApplication openURL:options:completionHandler:]` (iOS 15–26).
  ///
  /// IMPORTANT: Must match `UIApplication` specifically — `UIWindowScene` sits
  /// earlier in the responder chain and responds to the same Objective-C selector
  /// (`openURL:options:completionHandler:`) with `UISceneOpenExternalURLOptions`
  /// instead of `NSDictionary`, which crashes if given an `NSDictionary`.
  private func openHostApplication(url: URL, completion: @escaping (Bool) -> Void) -> Bool {
    let selector = NSSelectorFromString("openURL:options:completionHandler:")
    var responder: UIResponder? = self
    while let current = responder {
      if let application = current as? UIApplication, application.responds(to: selector) {
        typealias OpenURLIMP = @convention(c) (
          AnyObject,
          Selector,
          NSURL,
          NSDictionary,
          (@convention(block) (Bool) -> Void)?
        ) -> Void
        let imp = application.method(for: selector)
        let fn = unsafeBitCast(imp, to: OpenURLIMP.self)
        var completed = false
        let finishOnce: @convention(block) (Bool) -> Void = { ok in
          DispatchQueue.main.async {
            guard !completed else { return }
            completed = true
            completion(ok)
          }
        }
        fn(application, selector, url as NSURL, NSDictionary(), finishOnce)
        // Guard against any OS version that does not fire the completion block.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
          finishOnce(true)
        }
        return true
      }
      responder = current.next
    }
    return false
  }
}

/// Non-UI background coordinator for one Share Extension invocation.
/// Kept separate from the `@MainActor`-isolated `UIViewController` so all
/// background staging, locking, deadline enforcement, and file cleanup stay
/// cleanly isolated from the main actor.
final class ShareStagingCoordinator {
  private static let appGroupID = "group.com.circuitdojo.tycus"
  private static let shareDirName = "incoming_share"
  private static let manifestName = "pending.json"
  private static let stagingPrefix = "staging_"
  private static let claimingPrefix = "claiming_"

  private static let maxItems = 10
  static let maxTotalBytes: Int64 = 512 * 1024 * 1024
  private static let maxPhotoInputBytes: Int64 = 50 * 1024 * 1024
  private static let maxVideoInputBytes: Int64 = 512 * 1024 * 1024
  private static let maxTextUTF8Bytes = 64 * 1024
  private static let maxManifestBytes = 256 * 1024
  static let maxDurationSeconds: TimeInterval = 120
  static let maxIdleSeconds: TimeInterval = 15
  private static let staleInterval: TimeInterval = 60 * 60
  private static let activeGraceInterval: TimeInterval = 5 * 60
  private static let copyBufferSize = 64 * 1024

  enum FinalOutcome {
    case committed
    case empty
    case cancelled
    case failed(String)
  }

  enum WorkItem {
    case media(
      provider: NSItemProvider,
      typeID: String,
      kind: String,
      maxBytes: Int64,
      slot: Int
    )
    case url(provider: NSItemProvider)
    case text(provider: NSItemProvider)
  }

  private struct StagedItem: Encodable {
    let fileName: String
    let kind: String
    let mime: String
  }

  private struct PendingManifest: Encodable {
    let shareId: String
    let text: String?
    let items: [StagedItem]
  }

  private struct ExistingManifest: Decodable {
    let shareId: String?
  }

  private enum StageFailure: Error {
    case cancelled
    case empty
    case timedOut
    case photoTooLarge
    case budgetExceeded
    case storageUnavailable
  }

  private enum CopyOutcome {
    case copied(Int64)
    case skipped
    case aborted(StageFailure)
  }

  private enum MediaStepOutcome {
    case staged(StagedItem)
    case skipped
    case aborted(StageFailure)
  }

  private enum TerminalState {
    case committed
    case failed(StageFailure)
  }

  private final class OnceFlag {
    private let lock = NSLock()
    private var done = false

    func claim() -> Bool {
      lock.lock()
      defer { lock.unlock() }
      if done { return false }
      done = true
      return true
    }
  }

  private let workQueue = DispatchQueue(
    label: "com.circuitdojo.tycus.share-ext.work",
    qos: .userInitiated
  )
  private let watchdogQueue = DispatchQueue(
    label: "com.circuitdojo.tycus.share-ext.watchdog",
    qos: .utility
  )

  private let shareDirectoryOverride: URL?
  private let durationLimitSeconds: TimeInterval
  private let idleLimitSeconds: TimeInterval
  private let onStatus: (String) -> Void
  private let onFinished: (FinalOutcome) -> Void

  // All mutable state below is guarded by `lock`. `lock` is never held across
  // disk I/O, UI callbacks, or `Progress` method calls.
  private let lock = NSLock()
  private let startedUptime: TimeInterval
  private var lastProgressUptime: TimeInterval
  private var remainingBytes: Int64
  private var activeProgress: Progress?
  private var lastCompletedUnits: Int64 = 0
  private var lastFractionCompleted: Double = 0.0
  private var terminalState: TerminalState?
  private var watchdog: DispatchSourceTimer?
  private var stagingDirURL: URL?

  init(
    shareDirectoryOverride: URL? = nil,
    maxTotalBytes: Int64 = ShareStagingCoordinator.maxTotalBytes,
    maxDurationSeconds: TimeInterval = ShareStagingCoordinator.maxDurationSeconds,
    maxIdleSeconds: TimeInterval = ShareStagingCoordinator.maxIdleSeconds,
    onStatus: @escaping (String) -> Void,
    onFinished: @escaping (FinalOutcome) -> Void
  ) {
    let now = ProcessInfo.processInfo.systemUptime
    self.shareDirectoryOverride = shareDirectoryOverride
    self.durationLimitSeconds = maxDurationSeconds
    self.idleLimitSeconds = maxIdleSeconds
    self.startedUptime = now
    self.lastProgressUptime = now
    self.remainingBytes = maxTotalBytes
    self.onStatus = onStatus
    self.onFinished = onFinished
  }

  deinit {
    cancelSynchronously()
  }

  static func buildWorkItems(from providers: [NSItemProvider]) -> [WorkItem] {
    var workItems: [WorkItem] = []
    var mediaSlotsUsed = 0
    for provider in providers {
      if provider.hasItemConformingToTypeIdentifier(UTType.movie.identifier) {
        guard mediaSlotsUsed < maxItems else { continue }
        workItems.append(
          .media(
            provider: provider,
            typeID: UTType.movie.identifier,
            kind: "video",
            maxBytes: maxVideoInputBytes,
            slot: mediaSlotsUsed
          )
        )
        mediaSlotsUsed += 1
      } else if provider.hasItemConformingToTypeIdentifier(UTType.image.identifier) {
        guard mediaSlotsUsed < maxItems else { continue }
        workItems.append(
          .media(
            provider: provider,
            typeID: UTType.image.identifier,
            kind: "photo",
            maxBytes: maxPhotoInputBytes,
            slot: mediaSlotsUsed
          )
        )
        mediaSlotsUsed += 1
      } else if provider.hasItemConformingToTypeIdentifier(UTType.url.identifier) {
        workItems.append(.url(provider: provider))
      } else if provider.hasItemConformingToTypeIdentifier(UTType.plainText.identifier) {
        workItems.append(.text(provider: provider))
      }
    }
    return workItems
  }

  func start(workItems: [WorkItem]) {
    startWatchdog()
    workQueue.async { [weak self] in
      guard let self = self, !self.isTerminated else { return }
      guard let shareDir = self.shareDirectoryOverride ?? Self.prepareShareDirectory() else {
        self.abort(with: .storageUnavailable)
        return
      }
      let previousShareId = Self.sweepAppGroupDirectory(in: shareDir)
      if self.isTerminated { return }

      let shareId = UUID().uuidString
      let stagingDir = shareDir.appendingPathComponent(
        "\(Self.stagingPrefix)\(shareId)",
        isDirectory: true
      )
      do {
        try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)
      } catch {
        self.abort(with: .storageUnavailable)
        return
      }

      if !self.registerStagingDirectory(stagingDir) {
        try? FileManager.default.removeItem(at: stagingDir)
        return
      }

      let stamp = Int64((Date().timeIntervalSince1970 * 1000.0).rounded())
      self.processNextItem(
        index: 0,
        workItems: workItems,
        shareId: shareId,
        shareDir: shareDir,
        stagingDir: stagingDir,
        previousShareId: previousShareId,
        stamp: stamp,
        stagedItems: [],
        texts: []
      )
    }
  }

  func cancelByUser() {
    abort(with: .cancelled)
  }

  func cancelSynchronously() {
    let dirToRemove = tryComplete(with: .failed(.cancelled))
    if let dir = dirToRemove.stagingDir, dirToRemove.won {
      try? FileManager.default.removeItem(at: dir)
    }
  }

  // MARK: - Thread-safe state helpers

  private var isTerminated: Bool {
    lock.lock()
    defer { lock.unlock() }
    return terminalState != nil
  }

  private var currentFailure: StageFailure? {
    lock.lock()
    defer { lock.unlock() }
    if case .failed(let failure) = terminalState {
      return failure
    }
    return nil
  }

  private func remainingBudget() -> Int64 {
    lock.lock()
    defer { lock.unlock() }
    return remainingBytes
  }

  private func deductBudget(_ bytes: Int64) -> Bool {
    lock.lock()
    defer { lock.unlock() }
    guard terminalState == nil, bytes >= 0, bytes <= remainingBytes else {
      return false
    }
    remainingBytes -= bytes
    lastProgressUptime = ProcessInfo.processInfo.systemUptime
    return true
  }

  private func recordProgress() {
    lock.lock()
    if terminalState == nil {
      lastProgressUptime = ProcessInfo.processInfo.systemUptime
    }
    lock.unlock()
  }

  private func registerStagingDirectory(_ dir: URL) -> Bool {
    lock.lock()
    defer { lock.unlock() }
    if terminalState != nil {
      return false
    }
    stagingDirURL = dir
    return true
  }

  private func setActiveProgress(_ progress: Progress?) {
    lock.lock()
    if terminalState != nil {
      lock.unlock()
      progress?.cancel()
      return
    }
    activeProgress = progress
    lastProgressUptime = ProcessInfo.processInfo.systemUptime
    lock.unlock()

    let units = progress?.completedUnitCount ?? 0
    let frac = progress?.fractionCompleted ?? 0.0
    lock.lock()
    if terminalState == nil, activeProgress === progress {
      lastCompletedUnits = units
      lastFractionCompleted = frac
    }
    lock.unlock()
  }

  private func startWatchdog() {
    let timer = DispatchSource.makeTimerSource(queue: watchdogQueue)
    timer.schedule(deadline: .now() + 1.0, repeating: 1.0, leeway: .milliseconds(200))
    timer.setEventHandler { [weak self] in
      guard let self = self else { return }
      if self.checkDeadlineExceeded() {
        self.abort(with: .timedOut)
      }
    }
    timer.resume()

    lock.lock()
    if terminalState != nil {
      lock.unlock()
      timer.cancel()
      return
    }
    watchdog = timer
    lock.unlock()
  }

  private func checkDeadlineExceeded() -> Bool {
    lock.lock()
    if terminalState != nil {
      lock.unlock()
      return false
    }
    let progress = activeProgress
    lock.unlock()

    let units = progress?.completedUnitCount ?? 0
    let frac = progress?.fractionCompleted ?? 0.0
    let now = ProcessInfo.processInfo.systemUptime

    lock.lock()
    defer { lock.unlock() }
    if terminalState != nil {
      return false
    }
    if progress != nil, progress === activeProgress,
      units > lastCompletedUnits || frac > lastFractionCompleted + 1e-6
    {
      lastCompletedUnits = units
      lastFractionCompleted = frac
      lastProgressUptime = now
    }
    let wallElapsed = now - startedUptime
    let idleElapsed = now - lastProgressUptime
    return wallElapsed >= durationLimitSeconds || idleElapsed >= idleLimitSeconds
  }

  /// Single-shot terminal transition. Returns `won == true` for exactly one caller.
  private func tryComplete(with state: TerminalState) -> (won: Bool, stagingDir: URL?) {
    lock.lock()
    if terminalState != nil {
      lock.unlock()
      return (false, nil)
    }
    terminalState = state
    let progressToCancel = activeProgress
    activeProgress = nil
    let timer = watchdog
    watchdog = nil
    let dir = stagingDirURL
    lock.unlock()

    timer?.cancel()
    if case .failed = state {
      progressToCancel?.cancel()
    }
    return (true, dir)
  }

  // MARK: - Sequential staging pipeline (runs on `workQueue`)

  private func processNextItem(
    index: Int,
    workItems: [WorkItem],
    shareId: String,
    shareDir: URL,
    stagingDir: URL,
    previousShareId: String?,
    stamp: Int64,
    stagedItems: [StagedItem],
    texts: [String]
  ) {
    guard !isTerminated else { return }
    if index >= workItems.count {
      commitShare(
        shareId: shareId,
        shareDir: shareDir,
        stagingDir: stagingDir,
        previousShareId: previousShareId,
        stagedItems: stagedItems,
        texts: texts
      )
      return
    }

    let statusText =
      workItems.count > 1
      ? "Preparing \(index + 1) of \(workItems.count)…"
      : "Preparing…"
    onStatus(statusText)

    switch workItems[index] {
    case .media(let provider, let typeID, let kind, let maxBytes, let slot):
      let stepOnce = OnceFlag()
      stageMedia(
        provider: provider,
        typeID: typeID,
        kind: kind,
        maxBytes: maxBytes,
        stagingDir: stagingDir,
        stamp: stamp,
        slot: slot
      ) { [weak self] outcome in
        guard let self = self, stepOnce.claim() else { return }
        self.workQueue.async {
          self.setActiveProgress(nil)
          if self.isTerminated { return }
          switch outcome {
          case .staged(let item):
            var nextItems = stagedItems
            nextItems.append(item)
            self.processNextItem(
              index: index + 1,
              workItems: workItems,
              shareId: shareId,
              shareDir: shareDir,
              stagingDir: stagingDir,
              previousShareId: previousShareId,
              stamp: stamp,
              stagedItems: nextItems,
              texts: texts
            )
          case .skipped:
            self.processNextItem(
              index: index + 1,
              workItems: workItems,
              shareId: shareId,
              shareDir: shareDir,
              stagingDir: stagingDir,
              previousShareId: previousShareId,
              stamp: stamp,
              stagedItems: stagedItems,
              texts: texts
            )
          case .aborted(let failure):
            self.abort(with: failure)
          }
        }
      }

    case .url(let provider):
      let urlOnce = OnceFlag()
      setActiveProgress(nil)
      loadTextOrURL(provider: provider, typeID: UTType.url.identifier) { [weak self] text in
        guard let self = self, urlOnce.claim() else { return }
        self.workQueue.async {
          if self.isTerminated { return }
          if let text = text {
            var nextTexts = texts
            nextTexts.append(text)
            self.processNextItem(
              index: index + 1,
              workItems: workItems,
              shareId: shareId,
              shareDir: shareDir,
              stagingDir: stagingDir,
              previousShareId: previousShareId,
              stamp: stamp,
              stagedItems: stagedItems,
              texts: nextTexts
            )
          } else if provider.hasItemConformingToTypeIdentifier(UTType.plainText.identifier) {
            let fallbackOnce = OnceFlag()
            self.setActiveProgress(nil)
            self.loadTextOrURL(provider: provider, typeID: UTType.plainText.identifier) {
              [weak self] fallback in
              guard let self = self, fallbackOnce.claim() else { return }
              self.workQueue.async {
                if self.isTerminated { return }
                var nextTexts = texts
                if let fallback = fallback {
                  nextTexts.append(fallback)
                }
                self.processNextItem(
                  index: index + 1,
                  workItems: workItems,
                  shareId: shareId,
                  shareDir: shareDir,
                  stagingDir: stagingDir,
                  previousShareId: previousShareId,
                  stamp: stamp,
                  stagedItems: stagedItems,
                  texts: nextTexts
                )
              }
            }
          } else {
            self.processNextItem(
              index: index + 1,
              workItems: workItems,
              shareId: shareId,
              shareDir: shareDir,
              stagingDir: stagingDir,
              previousShareId: previousShareId,
              stamp: stamp,
              stagedItems: stagedItems,
              texts: texts
            )
          }
        }
      }

    case .text(let provider):
      let textOnce = OnceFlag()
      setActiveProgress(nil)
      loadTextOrURL(provider: provider, typeID: UTType.plainText.identifier) { [weak self] text in
        guard let self = self, textOnce.claim() else { return }
        self.workQueue.async {
          if self.isTerminated { return }
          var nextTexts = texts
          if let text = text {
            nextTexts.append(text)
          }
          self.processNextItem(
            index: index + 1,
            workItems: workItems,
            shareId: shareId,
            shareDir: shareDir,
            stagingDir: stagingDir,
            previousShareId: previousShareId,
            stamp: stamp,
            stagedItems: stagedItems,
            texts: nextTexts
          )
        }
      }
    }
  }

  /// Must be called on `workQueue` so `setActiveProgress(_:)` executes before
  /// any callback-dispatched `workQueue` block.
  private func stageMedia(
    provider: NSItemProvider,
    typeID: String,
    kind: String,
    maxBytes: Int64,
    stagingDir: URL,
    stamp: Int64,
    slot: Int,
    completion: @escaping (MediaStepOutcome) -> Void
  ) {
    let preferredTypeID = Self.specificTypeIdentifier(for: provider, fallback: typeID)
    let fileOnce = OnceFlag()
    let fileProgress = provider.loadFileRepresentation(forTypeIdentifier: preferredTypeID) {
      [weak self] url, error in
      guard let self = self, fileOnce.claim() else { return }
      if self.isTerminated {
        completion(.aborted(self.currentFailure ?? .cancelled))
        return
      }
      if let url = url, error == nil {
        self.recordProgress()
        let mime = Self.mimeType(for: url, typeID: preferredTypeID, kind: kind)
        let ext = Self.extensionFor(mime: mime, url: url, kind: kind)
        let fileName = "share_\(stamp)_\(slot).\(ext)"
        let dstURL = stagingDir.appendingPathComponent(fileName)
        let batchRemaining = self.remainingBudget()
        let copyResult = self.streamCopy(
          from: url,
          to: dstURL,
          itemMaxBytes: maxBytes,
          batchRemaining: batchRemaining
        )
        switch copyResult {
        case .copied(let bytes):
          if self.deductBudget(bytes) {
            completion(.staged(StagedItem(fileName: fileName, kind: kind, mime: mime)))
          } else {
            try? FileManager.default.removeItem(at: dstURL)
            completion(.aborted(self.currentFailure ?? .budgetExceeded))
          }
        case .skipped:
          completion(.skipped)
        case .aborted(let failure):
          completion(.aborted(failure))
        }
        return
      }

      // Fallback for in-memory UIImage / Data photo providers (e.g. screenshots).
      guard kind == "photo" else {
        completion(.skipped)
        return
      }
      self.workQueue.async {
        if self.isTerminated {
          completion(.aborted(self.currentFailure ?? .cancelled))
          return
        }
        self.stagePhotoFallback(
          provider: provider,
          preferredTypeID: preferredTypeID,
          maxBytes: maxBytes,
          stagingDir: stagingDir,
          stamp: stamp,
          slot: slot,
          completion: completion
        )
      }
    }
    setActiveProgress(fileProgress)
  }

  /// Must be called on `workQueue`.
  private func stagePhotoFallback(
    provider: NSItemProvider,
    preferredTypeID: String,
    maxBytes: Int64,
    stagingDir: URL,
    stamp: Int64,
    slot: Int,
    completion: @escaping (MediaStepOutcome) -> Void
  ) {
    if provider.canLoadObject(ofClass: UIImage.self) {
      let imageOnce = OnceFlag()
      let imageProgress = provider.loadObject(ofClass: UIImage.self) { [weak self] reading, _ in
        guard let self = self, imageOnce.claim() else { return }
        if self.isTerminated {
          completion(.aborted(self.currentFailure ?? .cancelled))
          return
        }
        guard let image = reading as? UIImage else {
          completion(.skipped)
          return
        }
        self.recordProgress()
        let encoded: Data? = autoreleasepool {
          image.jpegData(compressionQuality: 0.92)
        }
        guard let jpeg = encoded, !jpeg.isEmpty else {
          completion(.skipped)
          return
        }
        completion(
          self.writeInMemoryPhoto(
            data: jpeg,
            mime: "image/jpeg",
            ext: "jpg",
            itemMaxBytes: maxBytes,
            stagingDir: stagingDir,
            stamp: stamp,
            slot: slot
          )
        )
      }
      setActiveProgress(imageProgress)
      return
    }

    let itemOnce = OnceFlag()
    setActiveProgress(nil)
    provider.loadItem(forTypeIdentifier: preferredTypeID, options: nil) { [weak self] item, _ in
      guard let self = self, itemOnce.claim() else { return }
      if self.isTerminated {
        completion(.aborted(self.currentFailure ?? .cancelled))
        return
      }
      self.recordProgress()
      if let fileURL = item as? URL, fileURL.isFileURL {
        let mime = Self.mimeType(for: fileURL, typeID: preferredTypeID, kind: "photo")
        let ext = Self.extensionFor(mime: mime, url: fileURL, kind: "photo")
        let fileName = "share_\(stamp)_\(slot).\(ext)"
        let dstURL = stagingDir.appendingPathComponent(fileName)
        let batchRemaining = self.remainingBudget()
        let copyResult = self.streamCopy(
          from: fileURL,
          to: dstURL,
          itemMaxBytes: maxBytes,
          batchRemaining: batchRemaining
        )
        switch copyResult {
        case .copied(let bytes):
          if self.deductBudget(bytes) {
            completion(.staged(StagedItem(fileName: fileName, kind: "photo", mime: mime)))
          } else {
            try? FileManager.default.removeItem(at: dstURL)
            completion(.aborted(self.currentFailure ?? .budgetExceeded))
          }
        case .skipped:
          completion(.skipped)
        case .aborted(let failure):
          completion(.aborted(failure))
        }
        return
      }
      if let image = item as? UIImage {
        let encoded: Data? = autoreleasepool {
          image.jpegData(compressionQuality: 0.92)
        }
        if let jpeg = encoded, !jpeg.isEmpty {
          completion(
            self.writeInMemoryPhoto(
              data: jpeg,
              mime: "image/jpeg",
              ext: "jpg",
              itemMaxBytes: maxBytes,
              stagingDir: stagingDir,
              stamp: stamp,
              slot: slot
            )
          )
          return
        }
      }
      if let data = item as? Data, !data.isEmpty {
        let mime = Self.mimeType(for: nil, typeID: preferredTypeID, kind: "photo")
        let ext = Self.extensionFor(mime: mime, url: nil, kind: "photo")
        completion(
          self.writeInMemoryPhoto(
            data: data,
            mime: mime,
            ext: ext,
            itemMaxBytes: maxBytes,
            stagingDir: stagingDir,
            stamp: stamp,
            slot: slot
          )
        )
        return
      }
      completion(.skipped)
    }
  }

  private func writeInMemoryPhoto(
    data: Data,
    mime: String,
    ext: String,
    itemMaxBytes: Int64,
    stagingDir: URL,
    stamp: Int64,
    slot: Int
  ) -> MediaStepOutcome {
    if isTerminated {
      return .aborted(currentFailure ?? .cancelled)
    }
    let byteCount = Int64(data.count)
    let batchRemaining = remainingBudget()
    let effectiveLimit = min(itemMaxBytes, batchRemaining)
    if byteCount > effectiveLimit {
      let err: StageFailure = (effectiveLimit < batchRemaining) ? .photoTooLarge : .budgetExceeded
      return .aborted(err)
    }
    let fileName = "share_\(stamp)_\(slot).\(ext)"
    let dstURL = stagingDir.appendingPathComponent(fileName)
    do {
      try data.write(to: dstURL, options: .atomic)
    } catch {
      try? FileManager.default.removeItem(at: dstURL)
      return .skipped
    }
    if !deductBudget(byteCount) {
      try? FileManager.default.removeItem(at: dstURL)
      return .aborted(currentFailure ?? .budgetExceeded)
    }
    return .staged(StagedItem(fileName: fileName, kind: "photo", mime: mime))
  }

  private func loadTextOrURL(
    provider: NSItemProvider,
    typeID: String,
    completion: @escaping (String?) -> Void
  ) {
    provider.loadItem(forTypeIdentifier: typeID, options: nil) { [weak self] item, _ in
      guard let self = self else { return }
      if self.isTerminated {
        completion(nil)
        return
      }
      self.recordProgress()
      var raw: String?
      if let url = item as? URL {
        // Never turn local file:// URLs into text payloads.
        if !url.isFileURL {
          raw = url.absoluteString
        }
      } else if let str = item as? String {
        raw = str
      } else if let attr = item as? NSAttributedString {
        raw = attr.string
      } else if let data = item as? Data {
        let slice = data.count > Self.maxTextUTF8Bytes ? data.prefix(Self.maxTextUTF8Bytes) : data
        raw = Self.decodeUTF8Prefix(slice)
      }
      let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines)
      guard let text = trimmed, !text.isEmpty else {
        completion(nil)
        return
      }
      completion(Self.truncateUTF8(text, maxBytes: Self.maxTextUTF8Bytes))
    }
  }

  private func commitShare(
    shareId: String,
    shareDir: URL,
    stagingDir: URL,
    previousShareId: String?,
    stagedItems: [StagedItem],
    texts: [String]
  ) {
    let combinedText = Self.joinDistinctTexts(texts)
    guard combinedText != nil || !stagedItems.isEmpty else {
      abort(with: .empty)
      return
    }

    guard tryComplete(with: .committed).won else { return }

    let fm = FileManager.default
    let committedDir = shareDir.appendingPathComponent(shareId, isDirectory: true)
    let manifestURL = shareDir.appendingPathComponent(Self.manifestName)

    do {
      if stagedItems.isEmpty {
        try? fm.removeItem(at: stagingDir)
      } else {
        try? fm.removeItem(at: committedDir)
        try fm.moveItem(at: stagingDir, to: committedDir)
      }
      let manifest = PendingManifest(
        shareId: shareId,
        text: combinedText,
        items: stagedItems
      )
      let data = try JSONEncoder().encode(manifest)
      try data.write(to: manifestURL, options: .atomic)
    } catch {
      try? fm.removeItem(at: stagingDir)
      try? fm.removeItem(at: committedDir)
      onFinished(.failed("Couldn't prepare shared files."))
      return
    }

    if let previous = previousShareId, previous != shareId {
      let prevURL = shareDir.appendingPathComponent(previous, isDirectory: true)
      try? fm.removeItem(at: prevURL)
    }

    onFinished(.committed)
  }

  private func abort(with failure: StageFailure) {
    let result = tryComplete(with: .failed(failure))
    guard result.won else { return }

    let stagingDir = result.stagingDir
    DispatchQueue.global(qos: .userInitiated).async { [weak self] in
      if let dir = stagingDir {
        try? FileManager.default.removeItem(at: dir)
      }
      guard let self = self else { return }
      switch failure {
      case .cancelled:
        self.onFinished(.cancelled)
      case .empty:
        self.onFinished(.empty)
      case .timedOut:
        self.onFinished(.failed("Sharing timed out. Please try again."))
      case .photoTooLarge:
        self.onFinished(.failed("One or more photos exceed the 50 MB limit."))
      case .budgetExceeded:
        self.onFinished(.failed("Shared files exceed the 512 MB limit."))
      case .storageUnavailable:
        self.onFinished(.failed("Couldn't prepare shared files."))
      }
    }
  }

  // MARK: - Streaming copy & App Group directory helpers

  private func streamCopy(
    from srcURL: URL,
    to dstURL: URL,
    itemMaxBytes: Int64,
    batchRemaining: Int64
  ) -> CopyOutcome {
    if isTerminated {
      return .aborted(currentFailure ?? .cancelled)
    }
    guard batchRemaining > 0 else {
      return .aborted(.budgetExceeded)
    }

    let effectiveLimit = min(itemMaxBytes, batchRemaining)
    let fm = FileManager.default
    try? fm.removeItem(at: dstURL)

    let accessed = srcURL.startAccessingSecurityScopedResource()
    defer {
      if accessed { srcURL.stopAccessingSecurityScopedResource() }
    }

    guard let input = InputStream(url: srcURL), let output = OutputStream(url: dstURL, append: false)
    else {
      return .skipped
    }
    input.open()
    output.open()
    defer {
      input.close()
      output.close()
    }

    enum ChunkStep {
      case more
      case eof
      case failed(CopyOutcome)
    }

    var buffer = [UInt8](repeating: 0, count: Self.copyBufferSize)
    var total: Int64 = 0

    copyLoop: while true {
      let step: ChunkStep = autoreleasepool {
        if isTerminated {
          return .failed(.aborted(currentFailure ?? .cancelled))
        }
        let readCount = input.read(&buffer, maxLength: buffer.count)
        if readCount < 0 {
          return .failed(.skipped)
        }
        if readCount == 0 {
          return .eof
        }
        let chunkBytes = Int64(readCount)
        if chunkBytes > effectiveLimit - total {
          let err: StageFailure =
            (effectiveLimit < batchRemaining) ? .photoTooLarge : .budgetExceeded
          return .failed(.aborted(err))
        }
        var written = 0
        while written < readCount {
          let n = buffer.withUnsafeBytes { rawBuf -> Int in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
              return -1
            }
            return output.write(base.advanced(by: written), maxLength: readCount - written)
          }
          if n <= 0 {
            return .failed(.skipped)
          }
          written += n
        }
        total += chunkBytes
        recordProgress()
        return .more
      }

      switch step {
      case .more:
        continue copyLoop
      case .eof:
        break copyLoop
      case .failed(let outcome):
        try? fm.removeItem(at: dstURL)
        return outcome
      }
    }

    if total == 0 {
      try? fm.removeItem(at: dstURL)
      return .skipped
    }
    return .copied(total)
  }

  private static func prepareShareDirectory() -> URL? {
    guard
      let container = FileManager.default.containerURL(
        forSecurityApplicationGroupIdentifier: appGroupID)
    else {
      return nil
    }
    var dir = container.appendingPathComponent(shareDirName, isDirectory: true)
    do {
      try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
      var values = URLResourceValues()
      values.isExcludedFromBackup = true
      try dir.setResourceValues(values)
      return dir
    } catch {
      return nil
    }
  }

  /// Sweeps orphaned staging directories, unreferenced share directories, and
  /// legacy flat files immediately while preserving any fresh `pending.json`
  /// (and its referenced share directory) until this invocation commits.
  private static func sweepAppGroupDirectory(in dir: URL) -> String? {
    let fm = FileManager.default
    let now = Date()
    let staleCutoff = now.addingTimeInterval(-staleInterval)
    let activeCutoff = now.addingTimeInterval(-activeGraceInterval)

    var preservedShareId: String?
    let manifestURL = dir.appendingPathComponent(manifestName)
    if let vals = try? manifestURL.resourceValues(
      forKeys: [.isSymbolicLinkKey, .isRegularFileKey, .fileSizeKey, .contentModificationDateKey]
    ) {
      let isFresh = (vals.contentModificationDate ?? .distantPast) >= staleCutoff
      let size = vals.fileSize ?? 0
      if vals.isSymbolicLink != true, vals.isRegularFile == true, isFresh,
        size > 0, size <= maxManifestBytes,
        let data = try? Data(contentsOf: manifestURL),
        let decoded = try? JSONDecoder().decode(ExistingManifest.self, from: data),
        let id = decoded.shareId,
        isValidShareID(id)
      {
        preservedShareId = id
      } else {
        try? fm.removeItem(at: manifestURL)
      }
    }

    guard
      let entries = try? fm.contentsOfDirectory(
        at: dir,
        includingPropertiesForKeys: [.contentModificationDateKey],
        options: [.skipsHiddenFiles]
      )
    else {
      return preservedShareId
    }

    for url in entries {
      let name = url.lastPathComponent
      if name == manifestName {
        continue
      }
      if let preserved = preservedShareId, name == preserved {
        continue
      }
      if name.hasPrefix(claimingPrefix) {
        let vals = try? url.resourceValues(forKeys: [.contentModificationDateKey])
        if let mtime = vals?.contentModificationDate, mtime >= activeCutoff {
          continue
        }
      }
      // Any prior staging_* directory (from a killed extension), unreferenced
      // share directory, expired claim, or legacy flat file is removed now.
      try? fm.removeItem(at: url)
    }

    return preservedShareId
  }

  private static func isValidShareID(_ id: String) -> Bool {
    guard !id.isEmpty, id.count <= 80 else { return false }
    for scalar in id.unicodeScalars {
      let v = scalar.value
      let isUpper = v >= 0x41 && v <= 0x5A
      let isLower = v >= 0x61 && v <= 0x7A
      let isDigit = v >= 0x30 && v <= 0x39
      let isDashOrUnderscore = v == 0x2D || v == 0x5F
      if !(isUpper || isLower || isDigit || isDashOrUnderscore) {
        return false
      }
    }
    return !id.hasPrefix(stagingPrefix) && !id.hasPrefix(claimingPrefix)
  }

  private static func specificTypeIdentifier(for provider: NSItemProvider, fallback: String)
    -> String
  {
    guard let fallbackType = UTType(fallback) else { return fallback }
    for id in provider.registeredTypeIdentifiers {
      if let ut = UTType(id), ut != fallbackType, ut.conforms(to: fallbackType) {
        return id
      }
    }
    return fallback
  }

  private static func mimeType(for url: URL?, typeID: String, kind: String) -> String {
    if let ext = url?.pathExtension, !ext.isEmpty,
      let ut = UTType(filenameExtension: ext),
      let mime = ut.preferredMIMEType
    {
      return mime.lowercased()
    }
    if let ut = UTType(typeID), let mime = ut.preferredMIMEType {
      return mime.lowercased()
    }
    return kind == "video" ? "video/mp4" : "image/jpeg"
  }

  private static func extensionFor(mime: String, url: URL?, kind: String) -> String {
    let rawExt: String?
    switch mime {
    case "image/jpeg": rawExt = "jpg"
    case "image/png": rawExt = "png"
    case "image/webp": rawExt = "webp"
    case "image/gif": rawExt = "gif"
    case "image/heic", "image/heif": rawExt = "heic"
    case "video/mp4": rawExt = "mp4"
    case "video/quicktime": rawExt = "mov"
    case "video/webm": rawExt = "webm"
    case "video/x-matroska": rawExt = "mkv"
    case "video/3gpp": rawExt = "3gp"
    default:
      if let ext = url?.pathExtension, !ext.isEmpty {
        rawExt = ext
      } else {
        rawExt = UTType(mimeType: mime)?.preferredFilenameExtension
      }
    }
    if let ext = rawExt {
      let clean = ext.lowercased().filter { ("a"..."z").contains($0) || ("0"..."9").contains($0) }
      if !clean.isEmpty && clean.count <= 6 {
        return clean
      }
    }
    return kind == "video" ? "mp4" : "jpg"
  }

  private static func joinDistinctTexts(_ pieces: [String]) -> String? {
    var seen = Set<String>()
    var out: [String] = []
    for piece in pieces {
      let trimmed = piece.trimmingCharacters(in: .whitespacesAndNewlines)
      if !trimmed.isEmpty && seen.insert(trimmed).inserted {
        out.append(trimmed)
      }
    }
    guard !out.isEmpty else { return nil }
    return truncateUTF8(out.joined(separator: "\n"), maxBytes: maxTextUTF8Bytes)
  }

  private static func decodeUTF8Prefix(_ data: Data) -> String? {
    var end = data.count
    let minEnd = max(0, end - 3)
    while end >= minEnd {
      if let s = String(data: data.prefix(end), encoding: .utf8) {
        return s
      }
      end -= 1
    }
    return nil
  }

  private static func truncateUTF8(_ s: String, maxBytes: Int) -> String {
    if s.utf8.count <= maxBytes { return s }
    var out = ""
    var count = 0
    for ch in s {
      let n = ch.utf8.count
      if count + n > maxBytes { break }
      out.append(ch)
      count += n
    }
    return out
  }
}
