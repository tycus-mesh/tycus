import Flutter
import UIKit

class SceneDelegate: FlutterSceneDelegate {
  override func scene(
    _ scene: UIScene,
    willConnectTo session: UISceneSession,
    options connectionOptions: UIScene.ConnectionOptions
  ) {
    super.scene(scene, willConnectTo: session, options: connectionOptions)
    for context in connectionOptions.urlContexts {
      if IncomingShare.shared.handleOpenURL(context.url) {
        break
      }
    }
  }

  override func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
    var unhandled = Set<UIOpenURLContext>()
    for context in URLContexts {
      if !IncomingShare.shared.handleOpenURL(context.url) {
        unhandled.insert(context)
      }
    }
    if !unhandled.isEmpty {
      super.scene(scene, openURLContexts: unhandled)
    }
  }

  override func sceneWillResignActive(_ scene: UIScene) {
    super.sceneWillResignActive(scene)
    let win = self.window
      ?? (scene as? UIWindowScene)?.windows.first { $0.isKeyWindow }
      ?? (scene as? UIWindowScene)?.windows.first
    ScreenPrivacyCurtain.shared.showIfNeeded(in: win)
  }

  override func sceneDidBecomeActive(_ scene: UIScene) {
    super.sceneDidBecomeActive(scene)
    ScreenPrivacyCurtain.shared.hide()
  }

  override func sceneWillEnterForeground(_ scene: UIScene) {
    super.sceneWillEnterForeground(scene)
    IncomingShare.shared.consumeIfPending()
  }

  override func sceneDidEnterBackground(_ scene: UIScene) {
    super.sceneDidEnterBackground(scene)
    BackgroundRefreshCoordinator.shared.scheduleIfEnabled()
  }
}
