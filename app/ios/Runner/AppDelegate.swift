import AVFoundation
import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private var videoTranscoder: VideoTranscoder?
  private var vaultKeychain: VaultKeychain?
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
    vaultKeychain = VaultKeychain(messenger: engineBridge.applicationRegistrar.messenger())
    let channel = FlutterMethodChannel(
      name: "tycus/security",
      binaryMessenger: engineBridge.applicationRegistrar.messenger()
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
