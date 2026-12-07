# Tycus app

The Flutter chat app over `crates/app-core`; build and run with `flutter run -d linux` (or `flutter build apk`, `flutter build ios`), after `flutter_rust_bridge_codegen generate` when the Rust API changes.

## Loading a local build onto a phone via CLI

### Android (USB)

```bash
cd app
flutter build apk --debug --dart-define=GIT_SHA="$(git rev-parse --short=8 HEAD)"
adb install -r build/app/outputs/flutter-apk/app-debug.apk
```

### iOS (USB, macOS)

Use `--profile` (AOT-compiled) rather than `--debug` so the app launches standalone on iOS without an attached debugger.

1. **Build unsigned `Runner.app`** (requires Flutter, Rust `aarch64-apple-ios`, Xcode, and CocoaPods with `LANG=en_US.UTF-8`):

   ```bash
   cd app
   LANG=en_US.UTF-8 flutter build ios --profile --no-codesign \
     --dart-define=GIT_SHA="$(git rev-parse --short=8 HEAD)"
   ```

2. **Find your device ID, development signing identity, and provisioning profile:**

   ```bash
   xcrun devicectl list devices
   security find-identity -v -p codesigning
   ls "$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles/"
   ```

   Pick your `Apple Development` identity hash and a development `.mobileprovision` profile whose `ProvisionedDevices` includes the iPhone's UDID (e.g. an `iOS Team Provisioning Profile: *` wildcard profile).

3. **Sign and install onto the connected iPhone** (run from a local macOS terminal session — SSH sessions cannot access `login.keychain-db` for `codesign` and fail with `errSecInternalComponent`):

   ```bash
   security unlock-keychain "$HOME/Library/Keychains/login.keychain-db"

   APP="build/ios/iphoneos/Runner.app"
   EXT="$APP/PlugIns/ShareExtension.appex"
   DEV="<DEVICE_ID>"                 # from `xcrun devicectl list devices`
   ID="<SIGNING_IDENTITY_SHA1>"      # Apple Development identity
   TEAM="<TEAM_ID>"                  # 10-character Apple Team ID
   PROF="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles/<APP_PROFILE>.mobileprovision"
   EXT_PROF="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles/<EXT_PROFILE>.mobileprovision"

   cp "$PROF" "$APP/embedded.mobileprovision"
   security cms -D -i "$PROF" | plutil -extract Entitlements xml1 -o /tmp/tycus-ent.plist -
   plutil -replace application-identifier -string "${TEAM}.com.circuitdojo.tycus" /tmp/tycus-ent.plist

   if [ -d "$EXT" ]; then
     cp "$EXT_PROF" "$EXT/embedded.mobileprovision"
     security cms -D -i "$EXT_PROF" | plutil -extract Entitlements xml1 -o /tmp/tycus-ext-ent.plist -
     plutil -replace application-identifier -string "${TEAM}.com.circuitdojo.tycus.ShareExtension" /tmp/tycus-ext-ent.plist
     codesign --force --sign "$ID" --timestamp=none --entitlements /tmp/tycus-ext-ent.plist "$EXT"
   fi

   for fw in "$APP"/Frameworks/*; do
     codesign --force --sign "$ID" --timestamp=none "$fw"
   done
   codesign --force --sign "$ID" --timestamp=none --entitlements /tmp/tycus-ent.plist "$APP"
   codesign --verify --deep --strict "$APP"

   xcrun devicectl device install app --device "$DEV" "$APP"
   xcrun devicectl device process launch --terminate-existing --device "$DEV" com.circuitdojo.tycus
   rm -f /tmp/tycus-ent.plist /tmp/tycus-ext-ent.plist
   ```

4. **Optional cleanup on tight-disk Macs** (removes `app/build`, `Pods`, and Xcode `DerivedData` for `Runner`):

   ```bash
   rm -rf build ios/Pods "$HOME"/Library/Developer/Xcode/DerivedData/Runner-*
   ```

## License

The Tycus application (`app/`, `crates/app-core/`, and `crates/app-ffi/`) is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE) (`AGPL-3.0-or-later`). Copyright (c) 2026 Circuit Dojo LLC. See the repository root [LICENSE](../LICENSE) for trademark terms; vendored `app/rust_builder/cargokit/` retains its own license ([`app/rust_builder/cargokit/LICENSE`](rust_builder/cargokit/LICENSE)).
