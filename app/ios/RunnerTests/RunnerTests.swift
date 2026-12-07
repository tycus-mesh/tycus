import Flutter
import UIKit
import UniformTypeIdentifiers
import XCTest
@testable import Runner

class RunnerTests: XCTestCase {
  private var tmpRoot: URL!
  private var groupDir: URL!
  private var localDir: URL!

  override func setUpWithError() throws {
    try super.setUpWithError()
    tmpRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("tycus_share_tests_\(UUID().uuidString)", isDirectory: true)
    groupDir = tmpRoot.appendingPathComponent("group", isDirectory: true)
    localDir = tmpRoot.appendingPathComponent("local", isDirectory: true)
    try FileManager.default.createDirectory(at: groupDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: localDir, withIntermediateDirectories: true)
  }

  override func tearDownWithError() throws {
    if let root = tmpRoot {
      try? FileManager.default.removeItem(at: root)
    }
    try super.tearDownWithError()
  }

  private func writeShare(
    shareId: String,
    text: String? = nil,
    files: [(name: String, kind: String, mime: String, size: Int)]
  ) throws {
    let shareSubdir = groupDir.appendingPathComponent(shareId, isDirectory: true)
    try FileManager.default.createDirectory(at: shareSubdir, withIntermediateDirectories: true)
    var manifestItems: [[String: String]] = []
    for file in files {
      let url = shareSubdir.appendingPathComponent(file.name)
      let data = Data(repeating: 0x41, count: file.size)
      try data.write(to: url)
      manifestItems.append([
        "fileName": file.name,
        "kind": file.kind,
        "mime": file.mime,
      ])
    }
    var manifest: [String: Any] = [
      "shareId": shareId,
      "items": manifestItems,
    ]
    if let text = text {
      manifest["text"] = text
    }
    let json = try JSONSerialization.data(withJSONObject: manifest)
    try json.write(to: groupDir.appendingPathComponent("pending.json"))
  }

  func testShareIDValidation() {
    XCTAssertTrue(IncomingShare.isValidShareID(UUID().uuidString))
    XCTAssertTrue(IncomingShare.isValidShareID("share_01-AZ"))
    XCTAssertFalse(IncomingShare.isValidShareID(""))
    XCTAssertFalse(IncomingShare.isValidShareID(".."))
    XCTAssertFalse(IncomingShare.isValidShareID("../escape"))
    XCTAssertFalse(IncomingShare.isValidShareID("a/b"))
    XCTAssertFalse(IncomingShare.isValidShareID("staging_abc"))
    XCTAssertFalse(IncomingShare.isValidShareID("claiming_abc"))
    XCTAssertFalse(IncomingShare.isValidShareID(String(repeating: "a", count: 81)))
  }

  func testValidShareMovesToPerShareLocalDirAndCleansAppGroup() throws {
    let share = IncomingShare(
      groupDirectoryOverride: groupDir,
      localDirectoryOverride: localDir,
      maxTotalBytes: 1024,
      maxPhotoInputBytes: 512,
      maxVideoInputBytes: 1024
    )
    let shareId = UUID().uuidString
    try writeShare(
      shareId: shareId,
      text: "hello",
      files: [
        (name: "a.jpg", kind: "photo", mime: "image/jpeg", size: 256),
        (name: "b.mp4", kind: "video", mime: "video/mp4", size: 512),
      ]
    )

    let payload = share.consumeAppGroupShareForTesting()
    XCTAssertNotNil(payload)
    XCTAssertEqual(payload?["shareId"] as? String, shareId)
    XCTAssertEqual(payload?["text"] as? String, "hello")

    let items = payload?["items"] as? [[String: String]] ?? []
    XCTAssertEqual(items.count, 2)
    for item in items {
      let path = try XCTUnwrap(item["path"])
      XCTAssertTrue(FileManager.default.fileExists(atPath: path))
      XCTAssertTrue(path.contains("/\(shareId)/"))
    }

    // App Group pending.json and per-share directory are removed immediately.
    XCTAssertFalse(
      FileManager.default.fileExists(atPath: groupDir.appendingPathComponent("pending.json").path)
    )
    XCTAssertFalse(
      FileManager.default.fileExists(atPath: groupDir.appendingPathComponent(shareId).path)
    )

    // Startup sweep preserves held share until Dart releases it.
    share.sweepOnStartupForTesting()
    XCTAssertTrue(
      FileManager.default.fileExists(atPath: localDir.appendingPathComponent(shareId).path)
    )

    // Releasing removes the local per-share directory immediately.
    share.releaseShareForTesting(id: shareId)
    XCTAssertFalse(
      FileManager.default.fileExists(atPath: localDir.appendingPathComponent(shareId).path)
    )
  }

  func testAggregateBudgetExceededDiscardsEntireBatch() throws {
    let share = IncomingShare(
      groupDirectoryOverride: groupDir,
      localDirectoryOverride: localDir,
      maxTotalBytes: 1000,
      maxPhotoInputBytes: 500,
      maxVideoInputBytes: 1000
    )
    let shareId = UUID().uuidString
    try writeShare(
      shareId: shareId,
      files: [
        (name: "v1.mp4", kind: "video", mime: "video/mp4", size: 600),
        (name: "v2.mp4", kind: "video", mime: "video/mp4", size: 500),
      ]
    )

    let payload = share.consumeAppGroupShareForTesting()
    XCTAssertNil(payload)
    XCTAssertFalse(
      FileManager.default.fileExists(atPath: groupDir.appendingPathComponent(shareId).path)
    )
    XCTAssertFalse(
      FileManager.default.fileExists(atPath: localDir.appendingPathComponent(shareId).path)
    )
  }

  func testPhotoLimitAndMaxItemCountRejectEntireBatch() throws {
    let share = IncomingShare(
      groupDirectoryOverride: groupDir,
      localDirectoryOverride: localDir,
      maxItems: 2,
      maxTotalBytes: 2048,
      maxPhotoInputBytes: 256,
      maxVideoInputBytes: 2048
    )

    // Oversized photo rejects the entire batch.
    let oversizedPhotoId = UUID().uuidString
    try writeShare(
      shareId: oversizedPhotoId,
      files: [
        (name: "ok.jpg", kind: "photo", mime: "image/jpeg", size: 128),
        (name: "big.jpg", kind: "photo", mime: "image/jpeg", size: 300),
      ]
    )
    XCTAssertNil(share.consumeAppGroupShareForTesting())
    XCTAssertFalse(
      FileManager.default.fileExists(atPath: groupDir.appendingPathComponent(oversizedPhotoId).path)
    )
    XCTAssertFalse(
      FileManager.default.fileExists(atPath: localDir.appendingPathComponent(oversizedPhotoId).path)
    )

    // More than maxItems rejects the entire batch.
    let tooManyId = UUID().uuidString
    try writeShare(
      shareId: tooManyId,
      files: [
        (name: "p1.jpg", kind: "photo", mime: "image/jpeg", size: 64),
        (name: "p2.jpg", kind: "photo", mime: "image/jpeg", size: 64),
        (name: "p3.jpg", kind: "photo", mime: "image/jpeg", size: 64),
      ]
    )
    XCTAssertNil(share.consumeAppGroupShareForTesting())
    XCTAssertFalse(
      FileManager.default.fileExists(atPath: groupDir.appendingPathComponent(tooManyId).path)
    )
    XCTAssertFalse(
      FileManager.default.fileExists(atPath: localDir.appendingPathComponent(tooManyId).path)
    )
  }

  func testOrphanedDirectoriesAndSymlinksAreRejectedAndSwept() throws {
    let share = IncomingShare(
      groupDirectoryOverride: groupDir,
      localDirectoryOverride: localDir,
      maxTotalBytes: 2048,
      maxPhotoInputBytes: 1024,
      maxVideoInputBytes: 2048
    )

    // Create an orphaned share directory in App Group and an abandoned local cache dir.
    let orphanGroup = groupDir.appendingPathComponent("orphan-group-share", isDirectory: true)
    let orphanLocal = localDir.appendingPathComponent("orphan-local-share", isDirectory: true)
    try FileManager.default.createDirectory(at: orphanGroup, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: orphanLocal, withIntermediateDirectories: true)
    try Data([1, 2, 3]).write(to: orphanGroup.appendingPathComponent("old.mp4"))
    try Data([1, 2, 3]).write(to: orphanLocal.appendingPathComponent("old.mp4"))

    // Create a share containing a symlink to an outside file.
    let outside = tmpRoot.appendingPathComponent("secret.txt")
    try Data("secret".utf8).write(to: outside)
    let symlinkShareId = UUID().uuidString
    let symDir = groupDir.appendingPathComponent(symlinkShareId, isDirectory: true)
    try FileManager.default.createDirectory(at: symDir, withIntermediateDirectories: true)
    try FileManager.default.createSymbolicLink(
      at: symDir.appendingPathComponent("link.jpg"),
      withDestinationURL: outside
    )
    let manifest: [String: Any] = [
      "shareId": symlinkShareId,
      "items": [["fileName": "link.jpg", "kind": "photo", "mime": "image/jpeg"]],
    ]
    try JSONSerialization.data(withJSONObject: manifest)
      .write(to: groupDir.appendingPathComponent("pending.json"))

    XCTAssertNil(share.consumeAppGroupShareForTesting())
    XCTAssertFalse(FileManager.default.fileExists(atPath: orphanGroup.path))
    XCTAssertFalse(FileManager.default.fileExists(atPath: symDir.path))
    XCTAssertFalse(
      FileManager.default.fileExists(atPath: localDir.appendingPathComponent(symlinkShareId).path)
    )

    share.sweepOnStartupForTesting()
    XCTAssertFalse(FileManager.default.fileExists(atPath: orphanLocal.path))
  }

  func testShareExtensionTwoItemsSecondStallsTimesOutCleansStagingAndAllowsNextShare() throws {
    let fixture1 = tmpRoot.appendingPathComponent("first.jpg")
    let fixture2 = tmpRoot.appendingPathComponent("second.mp4")
    try Data(repeating: 0x11, count: 4096).write(to: fixture1)
    try Data(repeating: 0x22, count: 8192).write(to: fixture2)

    // Item 1 supplies a valid image immediately.
    let provider1 = NSItemProvider()
    provider1.registerFileRepresentation(
      forTypeIdentifier: UTType.jpeg.identifier,
      fileOptions: [],
      visibility: .all
    ) { completion in
      completion(fixture1, false, nil)
      return nil
    }

    // Item 2 accepts the request and stalls indefinitely without reporting progress.
    let stalledCancelled = expectation(description: "stalled provider progress cancelled")
    let provider2 = NSItemProvider()
    provider2.registerFileRepresentation(
      forTypeIdentifier: UTType.mpeg4Movie.identifier,
      fileOptions: [],
      visibility: .all
    ) { _ in
      let progress = Progress(totalUnitCount: 100)
      progress.cancellationHandler = {
        stalledCancelled.fulfill()
      }
      return progress
    }

    let stalledWork = ShareStagingCoordinator.buildWorkItems(from: [provider1, provider2])
    XCTAssertEqual(stalledWork.count, 2)

    let timedOut = expectation(description: "stalled share times out after ~15s")
    var stalledOutcome: ShareStagingCoordinator.FinalOutcome?
    let start = ProcessInfo.processInfo.systemUptime
    let stalledCoordinator = ShareStagingCoordinator(
      shareDirectoryOverride: groupDir,
      onStatus: { _ in },
      onFinished: { outcome in
        stalledOutcome = outcome
        timedOut.fulfill()
      }
    )
    stalledCoordinator.start(workItems: stalledWork)

    wait(for: [timedOut, stalledCancelled], timeout: 25.0)
    let elapsed = ProcessInfo.processInfo.systemUptime - start
    XCTAssertGreaterThanOrEqual(elapsed, 14.0, "Idle watchdog fired too early: \(elapsed)s")
    XCTAssertLessThan(elapsed, 22.0, "Idle watchdog fired too late: \(elapsed)s")

    if case .failed(let message) = stalledOutcome {
      XCTAssertTrue(
        message.lowercased().contains("timed out"),
        "Expected timeout message, got: \(message)"
      )
    } else {
      XCTFail("Expected .failed timeout outcome, got: \(String(describing: stalledOutcome))")
    }

    // Staging directory (including item 1's copied file) and pending.json must be absent.
    let remainingAfterTimeout = try FileManager.default.contentsOfDirectory(
      atPath: groupDir.path
    )
    XCTAssertTrue(
      remainingAfterTimeout.isEmpty,
      "Expected clean App Group dir after timeout, found: \(remainingAfterTimeout)"
    )

    // Subsequent normal two-item share must commit cleanly and hand off to IncomingShare.
    let okProvider1 = NSItemProvider()
    okProvider1.registerFileRepresentation(
      forTypeIdentifier: UTType.jpeg.identifier,
      fileOptions: [],
      visibility: .all
    ) { completion in
      completion(fixture1, false, nil)
      return nil
    }
    let okProvider2 = NSItemProvider()
    okProvider2.registerFileRepresentation(
      forTypeIdentifier: UTType.mpeg4Movie.identifier,
      fileOptions: [],
      visibility: .all
    ) { completion in
      completion(fixture2, false, nil)
      return nil
    }

    let okWork = ShareStagingCoordinator.buildWorkItems(from: [okProvider1, okProvider2])
    XCTAssertEqual(okWork.count, 2)

    let committed = expectation(description: "subsequent normal share commits")
    var okOutcome: ShareStagingCoordinator.FinalOutcome?
    let okCoordinator = ShareStagingCoordinator(
      shareDirectoryOverride: groupDir,
      onStatus: { _ in },
      onFinished: { outcome in
        okOutcome = outcome
        committed.fulfill()
      }
    )
    okCoordinator.start(workItems: okWork)
    wait(for: [committed], timeout: 10.0)

    guard case .committed = okOutcome else {
      XCTFail("Expected .committed for normal share, got: \(String(describing: okOutcome))")
      return
    }

    let share = IncomingShare(
      groupDirectoryOverride: groupDir,
      localDirectoryOverride: localDir
    )
    let payload = share.consumeAppGroupShareForTesting()
    let items = payload?["items"] as? [[String: String]] ?? []
    XCTAssertEqual(items.count, 2)
    XCTAssertEqual(items.map { $0["kind"] }, ["photo", "video"])
    let shareId = try XCTUnwrap(payload?["shareId"] as? String)
    share.releaseShareForTesting(id: shareId)
    XCTAssertFalse(
      FileManager.default.fileExists(atPath: localDir.appendingPathComponent(shareId).path)
    )
  }
}
