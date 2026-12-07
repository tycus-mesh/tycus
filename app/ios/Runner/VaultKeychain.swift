import Flutter
import Foundation
import Security
import UIKit

/// iOS Keychain `ThisDeviceOnly` (Device) wrapping key store on MethodChannel
/// `tycus/vault` (spec/vault.md §3).
///
/// Exposes three methods: `createKey`, `openKey`, `deleteKey`. Keys are
/// create-only and are never deleted on error paths.
final class VaultKeychain {
  private static let channelName = "tycus/vault"
  private static let serviceName = "com.circuitdojo.tycus.vault"
  private static let kekLength = 32
  private static let deviceAliasRegex = try! NSRegularExpression(
    pattern: "\\Atycus\\.vault\\.[0-9a-f]{32}\\.device\\.[0-9a-f]{16}\\z"
  )
  private static let anyAliasRegex = try! NSRegularExpression(
    pattern: "\\Atycus\\.vault\\.[0-9a-f]{32}\\.(device|bio)\\.[0-9a-f]{16}\\z"
  )

  private let channel: FlutterMethodChannel
  private let queue = DispatchQueue(label: "com.circuitdojo.tycus.vault", qos: .userInitiated)

  init(messenger: FlutterBinaryMessenger) {
    channel = FlutterMethodChannel(name: Self.channelName, binaryMessenger: messenger)
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else {
        result(FlutterError(code: "KEYCHAIN_ERROR", message: "Keychain bridge unavailable.", details: nil))
        return
      }
      self.handle(call, result: result)
    }
  }

  private func isValidDeviceAlias(_ alias: String) -> Bool {
    let range = NSRange(alias.startIndex..<alias.endIndex, in: alias)
    guard let match = Self.deviceAliasRegex.firstMatch(in: alias, range: range),
          match.range == range
    else {
      return false
    }
    return true
  }

  private func isValidAnyAlias(_ alias: String) -> Bool {
    let range = NSRange(alias.startIndex..<alias.endIndex, in: alias)
    guard let match = Self.anyAliasRegex.firstMatch(in: alias, range: range),
          match.range == range
    else {
      return false
    }
    return true
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "createKey":
      guard
        let args = call.arguments as? [String: Any],
        let alias = args["keyAlias"] as? String,
        isValidDeviceAlias(alias)
      else {
        result(FlutterError(code: "INVALID_ARGS", message: "Invalid createKey arguments.", details: nil))
        return
      }
      queue.async { [weak self] in
        guard let self = self else {
          DispatchQueue.main.async {
            result(FlutterError(code: "KEYCHAIN_ERROR", message: "Keychain bridge deallocated.", details: nil))
          }
          return
        }
        self.createDeviceKey(alias: alias, result: result)
      }

    case "openKey":
      guard
        let args = call.arguments as? [String: Any],
        let alias = args["keyAlias"] as? String,
        let blobTyped = args["osBlob"] as? FlutterStandardTypedData,
        isValidDeviceAlias(alias)
      else {
        result(FlutterError(code: "INVALID_ARGS", message: "Invalid openKey arguments.", details: nil))
        return
      }
      if !blobTyped.data.isEmpty {
        result(FlutterError(code: "INVALID_ARGS", message: "Device key expects empty osBlob.", details: nil))
        return
      }
      queue.async { [weak self] in
        guard let self = self else {
          DispatchQueue.main.async {
            result(FlutterError(code: "KEYCHAIN_ERROR", message: "Keychain bridge deallocated.", details: nil))
          }
          return
        }
        self.openDeviceKey(alias: alias, result: result)
      }

    case "deleteKey":
      guard
        let args = call.arguments as? [String: Any],
        let alias = args["keyAlias"] as? String,
        isValidAnyAlias(alias)
      else {
        result(FlutterError(code: "INVALID_ARGS", message: "Invalid key alias.", details: nil))
        return
      }
      queue.async { [weak self] in
        guard let self = self else {
          DispatchQueue.main.async {
            result(FlutterError(code: "KEYCHAIN_ERROR", message: "Keychain bridge deallocated.", details: nil))
          }
          return
        }
        self.deleteDeviceKek(alias)
        DispatchQueue.main.async { result(nil) }
      }

    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func createDeviceKey(alias: String, result: @escaping FlutterResult) {
    var bytes = Data(count: Self.kekLength)
    defer {
      if !bytes.isEmpty {
        bytes.resetBytes(in: 0..<bytes.count)
      }
    }
    let rc = bytes.withUnsafeMutableBytes { buf in
      SecRandomCopyBytes(kSecRandomDefault, Self.kekLength, buf.baseAddress!)
    }
    guard rc == errSecSuccess else {
      DispatchQueue.main.async {
        result(FlutterError(code: "KEYCHAIN_ERROR", message: "SecRandomCopyBytes failed.", details: nil))
      }
      return
    }
    // Create-only: never delete an existing item before SecItemAdd (spec/vault.md §3).
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.serviceName,
      kSecAttrAccount as String: alias,
      kSecValueData as String: bytes,
      kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
      kSecAttrSynchronizable as String: kCFBooleanFalse!,
    ]
    let status = SecItemAdd(query as CFDictionary, nil)
    if status == errSecSuccess {
      let kekReply = FlutterStandardTypedData(bytes: bytes)
      let blobReply = FlutterStandardTypedData(bytes: Data())
      DispatchQueue.main.async {
        result(["kek": kekReply, "osBlob": blobReply])
      }
    } else if status == errSecDuplicateItem {
      DispatchQueue.main.async {
        result(FlutterError(code: "KEY_EXISTS", message: "Keychain alias already exists.", details: nil))
      }
    } else {
      DispatchQueue.main.async {
        result(FlutterError(code: "KEYCHAIN_ERROR", message: "SecItemAdd failed (\(status)).", details: nil))
      }
    }
  }

  private func openDeviceKey(alias: String, result: @escaping FlutterResult) {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.serviceName,
      kSecAttrAccount as String: alias,
      kSecAttrSynchronizable as String: kCFBooleanFalse!,
      kSecReturnData as String: kCFBooleanTrue!,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecSuccess, var data = item as? Data, data.count == Self.kekLength {
      let reply = FlutterStandardTypedData(bytes: data)
      // Best-effort zeroing (note Foundation's CFData bridge may copy-on-write).
      data.resetBytes(in: 0..<data.count)
      DispatchQueue.main.async {
        result(reply)
      }
    } else if status == errSecItemNotFound {
      DispatchQueue.main.async {
        result(FlutterError(code: "KEY_NOT_FOUND", message: "Device vault key not found in Keychain.", details: nil))
      }
    } else {
      DispatchQueue.main.async {
        result(FlutterError(code: "KEYCHAIN_ERROR", message: "SecItemCopyMatching failed (\(status)).", details: nil))
      }
    }
  }

  private func deleteDeviceKek(_ alias: String) {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.serviceName,
      kSecAttrAccount as String: alias,
      kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
    ]
    SecItemDelete(query as CFDictionary)
  }
}

/// Native iOS opaque cover curtain installed on `sceneWillResignActive`
/// whenever `hide_in_switcher` is enabled or a security-sensitive screen is
/// active (spec/vault.md §7).
@MainActor
final class ScreenPrivacyCurtain {
  static let shared = ScreenPrivacyCurtain()

  private var enabled = false
  private var curtainView: UIView?

  func setEnabled(_ value: Bool) {
    enabled = value
    if !value {
      hide()
      return
    }
    // If the active scene is already inactive or backgrounded when protection
    // turns on, install the curtain immediately so the next snapshot is covered.
    for scene in UIApplication.shared.connectedScenes {
      guard let windowScene = scene as? UIWindowScene else { continue }
      if windowScene.activationState == .foregroundInactive ||
          windowScene.activationState == .background {
        let win = windowScene.windows.first { $0.isKeyWindow } ?? windowScene.windows.first
        showIfNeeded(in: win)
        break
      }
    }
  }

  func showIfNeeded(in window: UIWindow?) {
    guard enabled, let window = window else { return }
    if curtainView != nil { return }
    // Opaque system background guarantees zero bleed-through of sensitive text
    // in the iOS app switcher snapshot, layered with a native thick material.
    let container = UIView(frame: window.bounds)
    container.backgroundColor = .systemBackground
    container.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    container.tag = 0x5459_4355

    let blur = UIVisualEffectView(effect: UIBlurEffect(style: .systemThickMaterial))
    blur.frame = container.bounds
    blur.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    container.addSubview(blur)

    window.addSubview(container)
    curtainView = container
  }

  func hide() {
    curtainView?.removeFromSuperview()
    curtainView = nil
  }
}
