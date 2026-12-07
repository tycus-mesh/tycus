import Flutter
import Foundation

/// Receives staged share payloads written by `ShareExtension` into the shared
/// App Group container (`group.com.circuitdojo.tycus`) and hands local per-share
/// copies to Dart over the `tycus/share` `FlutterMethodChannel`.
///
/// Security & lifecycle invariants:
/// - `pending.json` carries a validated `shareId` and bare file names only.
///   Every entry is checked for path traversal, symlinks, item count (<= 10),
///   per-file ceilings (<= 50 MiB photo, <= 512 MiB video), and the aggregate
///   batch ceiling (<= 512 MiB total) before being moved into Runner's own
///   per-share cache directory (`<Caches>/incoming_share/<shareId>/`).
/// - An oversized or malformed batch is discarded atomically.
/// - Claiming `pending.json` and `<shareId>/` uses atomic renames and removes
///   the App Group `<shareId>/` directory immediately upon completion.
/// - Runner retains `<Caches>/incoming_share/<shareId>/` until Dart calls
///   `releaseShare(shareId)` (or rejects `onShare`), and sweeps unreferenced
///   directories on startup and after each handoff.
/// - Both staging directories are excluded from iCloud/device backups.
final class IncomingShare {
  static let shared = IncomingShare()

  private static let channelName = "tycus/share"
  private static let urlScheme = "tycus-share"
  private static let appGroupID = "group.com.circuitdojo.tycus"
  private static let shareDirName = "incoming_share"
  private static let manifestName = "pending.json"
  private static let stagingPrefix = "staging_"
  private static let claimingPrefix = "claiming_"

  static let defaultMaxItems = 10
  static let defaultMaxTotalBytes: Int64 = 512 * 1024 * 1024
  static let defaultMaxPhotoInputBytes: Int64 = 50 * 1024 * 1024
  static let defaultMaxVideoInputBytes: Int64 = 512 * 1024 * 1024
  private static let maxTextUTF8Bytes = 64 * 1024
  private static let maxManifestBytes = 256 * 1024
  private static let maxMimeLength = 255
  private static let copyBufferSize = 64 * 1024
  private static let staleInterval: TimeInterval = 60 * 60
  private static let activeGraceInterval: TimeInterval = 5 * 60

  private let groupDirectoryOverride: URL?
  private let localDirectoryOverride: URL?
  private let maxItems: Int
  private let maxTotalBytes: Int64
  private let maxPhotoInputBytes: Int64
  private let maxVideoInputBytes: Int64

  private let ioQueue = DispatchQueue(label: "com.circuitdojo.tycus.share.io", qos: .userInitiated)
  // Accessed exclusively on `ioQueue`. Tracks local `<Caches>/incoming_share/<shareId>/`
  // directories currently owned by this process so startup/orphan sweeps never delete
  // an active or freshly consumed share.
  private var ioActiveShareIds = Set<String>()

  // Accessed exclusively on `DispatchQueue.main`.
  private var channel: FlutterMethodChannel?
  private var dartReady = false
  private var pendingPayload: [String: Any]?
  private var heldShareIds = Set<String>()

  private struct PendingItem: Decodable {
    let fileName: String
    let kind: String
    let mime: String?
  }

  private struct PendingManifest: Decodable {
    let shareId: String
    let text: String?
    let items: [PendingItem]?
  }

  private struct ExistingManifest: Decodable {
    let shareId: String?
  }

  internal init(
    groupDirectoryOverride: URL? = nil,
    localDirectoryOverride: URL? = nil,
    maxItems: Int = IncomingShare.defaultMaxItems,
    maxTotalBytes: Int64 = IncomingShare.defaultMaxTotalBytes,
    maxPhotoInputBytes: Int64 = IncomingShare.defaultMaxPhotoInputBytes,
    maxVideoInputBytes: Int64 = IncomingShare.defaultMaxVideoInputBytes
  ) {
    self.groupDirectoryOverride = groupDirectoryOverride
    self.localDirectoryOverride = localDirectoryOverride
    self.maxItems = maxItems
    self.maxTotalBytes = maxTotalBytes
    self.maxPhotoInputBytes = maxPhotoInputBytes
    self.maxVideoInputBytes = maxVideoInputBytes
  }

  /// Strict validation for per-share directory identifiers: ASCII `[A-Za-z0-9_-]{1,80}`
  /// matching Android's `DIRECTORY_NAME`, excluding internal `staging_` / `claiming_`
  /// prefixes so crafted manifests cannot reference reserved entries or traverse paths.
  static func isValidShareID(_ id: String) -> Bool {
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

  func attach(messenger: FlutterBinaryMessenger) {
    let ch = FlutterMethodChannel(name: Self.channelName, binaryMessenger: messenger)
    ch.setMethodCallHandler { [weak self] call, result in
      self?.handleMethodCall(call, result: result)
    }
    channel = ch
    dartReady = false
    ioQueue.async { [weak self] in
      self?.sweepOnStartup()
    }
  }

  @discardableResult
  func handleOpenURL(_ url: URL) -> Bool {
    guard url.scheme?.lowercased() == Self.urlScheme else {
      return false
    }
    consumeIfPending()
    return true
  }

  /// Checks the App Group staging folder for a pending share manifest and
  /// delivers it to Dart (or queues it until Dart calls `takePendingShare`).
  func consumeIfPending() {
    ioQueue.async { [weak self] in
      guard
        let self = self,
        let payload = self.consumeAppGroupShare(),
        let shareId = payload["shareId"] as? String
      else {
        return
      }
      DispatchQueue.main.async {
        self.deliverConsumedPayload(payload, shareId: shareId)
      }
    }
  }

  private func deliverConsumedPayload(_ payload: [String: Any], shareId: String) {
    heldShareIds.insert(shareId)
    if dartReady, let channel = channel {
      channel.invokeMethod("onShare", arguments: payload) { [weak self] response in
        DispatchQueue.main.async {
          guard let self = self else { return }
          if (response as? Bool) != true {
            self.releaseShare(id: shareId)
          }
        }
      }
    } else {
      if let previousId = pendingPayload?["shareId"] as? String, previousId != shareId {
        releaseShare(id: previousId)
      }
      pendingPayload = payload
    }
  }

  private func handleMethodCall(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "takePendingShare":
      ioQueue.async { [weak self] in
        guard let self = self else {
          DispatchQueue.main.async { result(nil) }
          return
        }
        let fresh = self.consumeAppGroupShare()
        DispatchQueue.main.async {
          self.dartReady = true
          if let fresh = fresh, let freshId = fresh["shareId"] as? String {
            if let oldId = self.pendingPayload?["shareId"] as? String, oldId != freshId {
              self.releaseShare(id: oldId)
            }
            self.pendingPayload = nil
            self.heldShareIds.insert(freshId)
            result(fresh)
          } else {
            let pending = self.pendingPayload
            self.pendingPayload = nil
            result(pending)
          }
        }
      }
    case "releaseShare":
      if let shareId = call.arguments as? String, Self.isValidShareID(shareId) {
        releaseShare(id: shareId)
      }
      result(nil)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func releaseShare(id: String) {
    heldShareIds.remove(id)
    ioQueue.async { [weak self] in
      self?.removeLocalShareDirectoryOnIO(id: id)
    }
  }

  private func removeLocalShareDirectoryOnIO(id: String) {
    ioActiveShareIds.remove(id)
    guard let localRoot = localShareDirectory(create: false) else { return }
    let dir = localRoot.appendingPathComponent(id, isDirectory: true)
    guard dir.standardizedFileURL.deletingLastPathComponent().path == localRoot.standardizedFileURL.path
    else {
      return
    }
    try? FileManager.default.removeItem(at: dir)
  }

  /// Must run on `ioQueue`. Atomically claims `pending.json` and its per-share
  /// App Group directory, enforces all per-item and aggregate limits, moves
  /// files into Runner's `<Caches>/incoming_share/<shareId>/`, removes the App
  /// Group directory immediately, and sweeps orphaned App Group entries.
  private func consumeAppGroupShare() -> [String: Any]? {
    guard let groupDir = appGroupShareDirectory(create: false) else { return nil }
    let fm = FileManager.default
    let manifestURL = groupDir.appendingPathComponent(Self.manifestName)

    guard
      let preVals = try? manifestURL.resourceValues(
        forKeys: [.isSymbolicLinkKey, .isRegularFileKey, .fileSizeKey]
      )
    else {
      return nil
    }
    if preVals.isSymbolicLink == true || preVals.isRegularFile != true {
      try? fm.removeItem(at: manifestURL)
      sweepAppGroupDirectoryOnIO(groupDir, isStartup: false)
      return nil
    }

    let claimToken = UUID().uuidString
    let claimedManifestURL = groupDir.appendingPathComponent("\(Self.claimingPrefix)\(claimToken).json")
    do {
      try fm.moveItem(at: manifestURL, to: claimedManifestURL)
    } catch {
      return nil
    }
    defer {
      try? fm.removeItem(at: claimedManifestURL)
    }

    let claimedVals = try? claimedManifestURL.resourceValues(
      forKeys: [.isSymbolicLinkKey, .isRegularFileKey, .fileSizeKey]
    )
    let manifestSize = claimedVals?.fileSize ?? 0
    guard
      claimedVals?.isSymbolicLink != true,
      claimedVals?.isRegularFile == true,
      manifestSize > 0,
      manifestSize <= Self.maxManifestBytes,
      let data = try? Data(contentsOf: claimedManifestURL),
      let manifest = try? JSONDecoder().decode(PendingManifest.self, from: data),
      Self.isValidShareID(manifest.shareId)
    else {
      sweepAppGroupDirectoryOnIO(groupDir, isStartup: false)
      return nil
    }

    let shareId = manifest.shareId
    let groupRootPath = groupDir.standardizedFileURL.path
    let srcShareDir = groupDir.appendingPathComponent(shareId, isDirectory: true)
    let claimedShareDir = groupDir.appendingPathComponent(
      "\(Self.claimingPrefix)\(claimToken)",
      isDirectory: true
    )

    var hasClaimedShareDir = false
    if srcShareDir.standardizedFileURL.deletingLastPathComponent().path == groupRootPath,
      let dirVals = try? srcShareDir.resourceValues(forKeys: [.isSymbolicLinkKey, .isDirectoryKey])
    {
      if dirVals.isSymbolicLink == true || dirVals.isDirectory != true {
        try? fm.removeItem(at: srcShareDir)
      } else {
        do {
          try fm.moveItem(at: srcShareDir, to: claimedShareDir)
          hasClaimedShareDir = true
        } catch {
          try? fm.removeItem(at: srcShareDir)
        }
      }
    }
    defer {
      if hasClaimedShareDir {
        try? fm.removeItem(at: claimedShareDir)
      }
      sweepAppGroupDirectoryOnIO(groupDir, isStartup: false)
    }

    let rawTrimmedText = manifest.text?.trimmingCharacters(in: .whitespacesAndNewlines)
    let text: String?
    if let raw = rawTrimmedText, !raw.isEmpty {
      text = Self.truncateUTF8(raw, maxBytes: Self.maxTextUTF8Bytes)
    } else {
      text = nil
    }

    var stagedItems: [[String: String]] = []
    if let rawItems = manifest.items, !rawItems.isEmpty {
      guard rawItems.count <= maxItems, hasClaimedShareDir,
        let localRoot = localShareDirectory(create: true)
      else {
        return nil
      }

      let localShareDir = localRoot.appendingPathComponent(shareId, isDirectory: true)
      guard
        localShareDir.standardizedFileURL.deletingLastPathComponent().path
          == localRoot.standardizedFileURL.path
      else {
        return nil
      }

      ioActiveShareIds.insert(shareId)
      var committed = false
      defer {
        if !committed {
          ioActiveShareIds.remove(shareId)
          try? fm.removeItem(at: localShareDir)
        }
      }

      try? fm.removeItem(at: localShareDir)
      do {
        try fm.createDirectory(at: localShareDir, withIntermediateDirectories: true)
      } catch {
        return nil
      }

      let claimedRootPath = claimedShareDir.standardizedFileURL.path
      var totalBytes: Int64 = 0

      for entry in rawItems {
        guard
          let staged = stageClaimedItem(
            entry,
            claimedDir: claimedShareDir,
            claimedRootPath: claimedRootPath,
            localShareDir: localShareDir,
            remainingTotalBytes: maxTotalBytes - totalBytes
          )
        else {
          // Discard the entire batch atomically on any invalid, symlinked, or
          // oversized item (including aggregate > 512 MiB).
          return nil
        }
        totalBytes += staged.bytes
        stagedItems.append(staged.dict)
      }

      committed = true
    }

    guard text != nil || !stagedItems.isEmpty else {
      return nil
    }

    var payload: [String: Any] = [
      "shareId": shareId,
      "items": stagedItems,
    ]
    if let text = text {
      payload["text"] = text
    }
    return payload
  }

  private func stageClaimedItem(
    _ entry: PendingItem,
    claimedDir: URL,
    claimedRootPath: String,
    localShareDir: URL,
    remainingTotalBytes: Int64
  ) -> (dict: [String: String], bytes: Int64)? {
    let kind = entry.kind
    guard kind == "photo" || kind == "video" else { return nil }
    let fileName = entry.fileName
    guard
      !fileName.isEmpty,
      fileName.count <= 255,
      fileName != ".",
      fileName != "..",
      !fileName.contains("/"),
      !fileName.contains("\\"),
      !fileName.contains("\0"),
      (fileName as NSString).lastPathComponent == fileName
    else {
      return nil
    }

    let srcURL = claimedDir.appendingPathComponent(fileName)
    guard srcURL.standardizedFileURL.deletingLastPathComponent().path == claimedRootPath else {
      return nil
    }

    let fm = FileManager.default
    let vals = try? srcURL.resourceValues(
      forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey]
    )
    guard vals?.isSymbolicLink != true, vals?.isRegularFile == true else {
      return nil
    }
    let itemLimit = (kind == "video") ? maxVideoInputBytes : maxPhotoInputBytes
    let effectiveLimit = min(itemLimit, remainingTotalBytes)
    let fileSize = Int64(vals?.fileSize ?? 0)
    guard fileSize > 0, fileSize <= effectiveLimit else {
      return nil
    }

    let dstURL = localShareDir.appendingPathComponent(fileName)
    guard
      dstURL.standardizedFileURL.deletingLastPathComponent().path
        == localShareDir.standardizedFileURL.path
    else {
      return nil
    }
    try? fm.removeItem(at: dstURL)

    do {
      try fm.moveItem(at: srcURL, to: dstURL)
    } catch {
      guard Self.streamCopy(from: srcURL, to: dstURL, maxBytes: effectiveLimit) else {
        try? fm.removeItem(at: dstURL)
        return nil
      }
      try? fm.removeItem(at: srcURL)
    }

    // Re-verify the moved/copied file on disk against the remaining ceiling.
    let dstVals = try? dstURL.resourceValues(
      forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey]
    )
    let actualSize = Int64(dstVals?.fileSize ?? 0)
    guard
      dstVals?.isSymbolicLink != true,
      dstVals?.isRegularFile == true,
      actualSize > 0,
      actualSize <= effectiveLimit
    else {
      try? fm.removeItem(at: dstURL)
      return nil
    }

    let rawMime = entry.mime?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    let mime: String
    if let candidate = rawMime, !candidate.isEmpty, candidate.count <= Self.maxMimeLength {
      mime = candidate
    } else {
      mime = (kind == "video") ? "video/mp4" : "image/jpeg"
    }

    return (
      dict: [
        "path": dstURL.path,
        "kind": kind,
        "mime": mime,
      ],
      bytes: actualSize
    )
  }

  private func appGroupShareDirectory(create: Bool) -> URL? {
    var dir: URL
    if let override = groupDirectoryOverride {
      dir = override
    } else {
      guard
        let container = FileManager.default.containerURL(
          forSecurityApplicationGroupIdentifier: Self.appGroupID)
      else {
        return nil
      }
      dir = container.appendingPathComponent(Self.shareDirName, isDirectory: true)
    }
    if create {
      try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
      var values = URLResourceValues()
      values.isExcludedFromBackup = true
      try? dir.setResourceValues(values)
    }
    return dir
  }

  private func localShareDirectory(create: Bool) -> URL? {
    var dir: URL
    if let override = localDirectoryOverride {
      dir = override
    } else {
      guard
        let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
      else {
        return nil
      }
      dir = caches.appendingPathComponent(Self.shareDirName, isDirectory: true)
    }
    if create {
      do {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try dir.setResourceValues(values)
      } catch {
        return nil
      }
    }
    return dir
  }

  /// Must run on `ioQueue`. Removes all unowned local cache entries (including
  /// crashed-run leftovers and legacy flat files) and orphaned App Group entries.
  private func sweepOnStartup() {
    if let local = localShareDirectory(create: false) {
      sweepLocalDirectoryOnIO(local)
    }
    if let group = appGroupShareDirectory(create: false) {
      sweepAppGroupDirectoryOnIO(group, isStartup: true)
    }
  }

  private func sweepLocalDirectoryOnIO(_ dir: URL) {
    let fm = FileManager.default
    guard
      let entries = try? fm.contentsOfDirectory(
        at: dir,
        includingPropertiesForKeys: nil,
        options: [.skipsHiddenFiles]
      )
    else {
      return
    }
    for url in entries {
      let name = url.lastPathComponent
      if ioActiveShareIds.contains(name) {
        continue
      }
      try? fm.removeItem(at: url)
    }
  }

  private func sweepAppGroupDirectoryOnIO(_ dir: URL, isStartup: Bool) {
    let fm = FileManager.default
    let now = Date()
    let staleCutoff = now.addingTimeInterval(-Self.staleInterval)
    let activeCutoff = now.addingTimeInterval(-Self.activeGraceInterval)

    var referencedShareId: String?
    let manifestURL = dir.appendingPathComponent(Self.manifestName)
    if let vals = try? manifestURL.resourceValues(
      forKeys: [.isSymbolicLinkKey, .isRegularFileKey, .fileSizeKey, .contentModificationDateKey]
    ) {
      let isFresh = (vals.contentModificationDate ?? .distantPast) >= staleCutoff
      let size = vals.fileSize ?? 0
      if vals.isSymbolicLink != true, vals.isRegularFile == true, isFresh,
        size > 0, size <= Self.maxManifestBytes,
        let data = try? Data(contentsOf: manifestURL),
        let decoded = try? JSONDecoder().decode(ExistingManifest.self, from: data),
        let id = decoded.shareId,
        Self.isValidShareID(id)
      {
        referencedShareId = id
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
      return
    }

    for url in entries {
      let name = url.lastPathComponent
      if name == Self.manifestName {
        continue
      }
      if let referenced = referencedShareId, name == referenced {
        continue
      }
      if name.hasPrefix(Self.stagingPrefix) {
        // Leave an active Share Extension's in-progress staging directory alone
        // until past its deadline grace window.
        let vals = try? url.resourceValues(forKeys: [.contentModificationDateKey])
        if let mtime = vals?.contentModificationDate, mtime >= activeCutoff {
          continue
        }
      }
      if !isStartup, name.hasPrefix(Self.claimingPrefix) {
        let vals = try? url.resourceValues(forKeys: [.contentModificationDateKey])
        if let mtime = vals?.contentModificationDate, mtime >= activeCutoff {
          continue
        }
      }
      try? fm.removeItem(at: url)
    }
  }

  private static func streamCopy(from srcURL: URL, to dstURL: URL, maxBytes: Int64) -> Bool {
    guard maxBytes > 0 else { return false }
    let fm = FileManager.default
    try? fm.removeItem(at: dstURL)

    guard let input = InputStream(url: srcURL), let output = OutputStream(url: dstURL, append: false)
    else {
      return false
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
      case failed
    }

    var buffer = [UInt8](repeating: 0, count: copyBufferSize)
    var total: Int64 = 0

    copyLoop: while true {
      let step: ChunkStep = autoreleasepool {
        let readCount = input.read(&buffer, maxLength: buffer.count)
        if readCount < 0 { return .failed }
        if readCount == 0 { return .eof }
        let chunkBytes = Int64(readCount)
        if chunkBytes > maxBytes - total { return .failed }
        var written = 0
        while written < readCount {
          let n = buffer.withUnsafeBytes { rawBuf -> Int in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
              return -1
            }
            return output.write(base.advanced(by: written), maxLength: readCount - written)
          }
          if n <= 0 { return .failed }
          written += n
        }
        total += chunkBytes
        return .more
      }
      switch step {
      case .more:
        continue copyLoop
      case .eof:
        break copyLoop
      case .failed:
        try? fm.removeItem(at: dstURL)
        return false
      }
    }

    if total == 0 {
      try? fm.removeItem(at: dstURL)
      return false
    }
    return true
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

  // MARK: - Internal test entry points

  internal func consumeAppGroupShareForTesting() -> [String: Any]? {
    ioQueue.sync { consumeAppGroupShare() }
  }

  internal func releaseShareForTesting(id: String) {
    ioQueue.sync { removeLocalShareDirectoryOnIO(id: id) }
  }

  internal func sweepOnStartupForTesting() {
    ioQueue.sync { sweepOnStartup() }
  }
}
