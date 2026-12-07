package com.circuitdojo.tycus

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import android.view.WindowManager
import com.dexterous.flutterlocalnotifications.FlutterLocalNotificationsPlugin
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.android.FlutterActivityLaunchConfigs
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.embedding.engine.FlutterEngineCache
import io.flutter.embedding.engine.dart.DartExecutor
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.PluginRegistry
import java.io.File

/**
 * The window onto one Flutter engine per process, kept in the engine cache:
 * closing the window doesn't destroy the engine, so its Dart isolate, which
 * owns the node's change listener and raises notifications, lives as long as
 * the process (kept by the foreground service). See results/app_mvp.md §8.
 *
 * The engine's own channel is set up once, with it: the radio's USB port
 * ([UsbSerial]). The window's lifecycle logs under `TycusUsb`, as plugging
 * in an RNode delivers its intent here.
 *
 * Channel `tycus/notifications` needs a window, so it is set up with each
 * one: `canAskAgain` (whether the system would show its notification
 * prompt again after a refusal) and `openSettings` (the app's notification
 * settings).
 */
class MainActivity : FlutterActivity() {
    /** Whether this window opened onto the running engine, not a new one. */
    private var reattached = false
    private var pendingSaveResult: MethodChannel.Result? = null
    private var pendingSaveSourcePath: String? = null
    private var pendingPickResult: MethodChannel.Result? = null
    private var pendingPickMaxBytes: Long = BackupFileImporter.MAX_BACKUP_BYTES
    private var awaitingPickActivity = false
    private val backupImporter by lazy { BackupFileImporter(applicationContext) }

    // Ignore untrusted Flutter launch extras on this exported activity (N15):
    // `provideFlutterEngine` manages the singleton cached engine directly.
    override fun getCachedEngineId(): String? = null

    override fun getCachedEngineGroupId(): String? = null

    override fun shouldDestroyEngineWithHost(): Boolean = false

    override fun getBackgroundMode(): FlutterActivityLaunchConfigs.BackgroundMode =
        FlutterActivityLaunchConfigs.BackgroundMode.opaque

    override fun provideFlutterEngine(context: Context): FlutterEngine =
        FlutterEngineCache.getInstance().get(ENGINE)?.also { reattached = true }
            ?: FlutterEngine(context.applicationContext).also {
                Log.d(TAG, "new engine")
                val appCtx = context.applicationContext
                BackupFileImporter.cleanStaleImportsAsync(appCtx.cacheDir)
                UsbSerial(appCtx, it.dartExecutor.binaryMessenger)
                VideoTranscoder(appCtx, it.dartExecutor.binaryMessenger)
                vaultKeystore = VaultKeystore(it.dartExecutor.binaryMessenger)
                registerSecurityChannel(appCtx, it)
                val shares = incomingShare ?: IncomingShare(appCtx).also { bridge ->
                    incomingShare = bridge
                }
                shares.attach(it)
                it.dartExecutor.executeDartEntrypoint(
                    DartExecutor.DartEntrypoint.createDefault(),
                )
                FlutterEngineCache.getInstance().put(ENGINE, it)
            }

    private fun handleSaveFile(call: MethodCall, result: MethodChannel.Result) {
        val sourcePath = call.argument<String>("sourcePath")
        if (sourcePath == null) {
            result.error("invalid", "missing sourcePath", null)
            return
        }
        val srcFile = File(sourcePath)
        if (!srcFile.isFile) {
            result.error("not_found", "Backup file not found", null)
            return
        }
        val suggestedName = call.argument<String>("suggestedName") ?: srcFile.name
        pendingSaveResult?.success(false)
        pendingSaveResult = result
        pendingSaveSourcePath = sourcePath
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/octet-stream"
            putExtra(Intent.EXTRA_TITLE, suggestedName)
        }
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQ_SAVE_FILE)
    }

    private fun handlePickBackupFile(call: MethodCall, result: MethodChannel.Result) {
        if (pendingPickResult != null || awaitingPickActivity || backupImporter.isBusy()) {
            result.error(
                BackupFileImporter.ERROR_BUSY,
                "A backup file selection is already in progress.",
                null,
            )
            return
        }
        val requestedMax = call.argument<Number>("maxBytes")?.toLong()
        val maxBytes = requestedMax ?: BackupFileImporter.MAX_BACKUP_BYTES
        if (maxBytes <= 0L || maxBytes > BackupFileImporter.MAX_BACKUP_BYTES) {
            result.error(
                BackupFileImporter.ERROR_INVALID,
                "Invalid backup size limit.",
                null,
            )
            return
        }
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        pendingPickResult = result
        pendingPickMaxBytes = maxBytes
        awaitingPickActivity = true
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(intent, REQ_PICK_BACKUP_FILE)
        } catch (_: ActivityNotFoundException) {
            awaitingPickActivity = false
            pendingPickResult = null
            result.error(
                "unavailable",
                "No file picker is available on this device.",
                null,
            )
        } catch (e: SecurityException) {
            awaitingPickActivity = false
            pendingPickResult = null
            result.error(
                "unavailable",
                e.message ?: "Couldn't open the file picker.",
                null,
            )
        }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        activeActivity = this
        applyScreenSecurity()
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, NOTIFICATIONS)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "canAskAgain" -> result.success(
                        Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                            shouldShowRequestPermissionRationale(
                                Manifest.permission.POST_NOTIFICATIONS,
                            ),
                    )
                    "openSettings" -> {
                        // Before Android 8 there is no notification page of
                        // its own: the app's details, which link to it.
                        startActivity(
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                                Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                                    .putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
                            } else {
                                Intent(
                                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                    Uri.fromParts("package", packageName, null),
                                )
                            },
                        )
                        result.success(null)
                    }
                    else -> result.notImplemented()
                }
            }
    }

    private fun applyScreenSecurity() {
        val secure = screenSecure
        if (secure) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            window.setHideOverlayWindows(secure)
            // Never below Android 12, where a screen dimmer would block every
            // touch (spec/vault.md §7).
            window.decorView.filterTouchesWhenObscured = secure
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(!secure)
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus &&
            pendingClipClearDeadlineMs > 0L &&
            SystemClock.elapsedRealtime() >= pendingClipClearDeadlineMs
        ) {
            tryClearSensitiveClipboard(applicationContext)
        }
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        cancelPendingBackupPick()
        if (activeActivity === this) {
            activeActivity = null
            MethodChannel(flutterEngine.dartExecutor.binaryMessenger, NOTIFICATIONS)
                .setMethodCallHandler(null)
        }
        super.cleanUpFlutterEngine(flutterEngine)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        Log.d(TAG, "activity ${hashCode()} onCreate: ${intent?.action}, task $taskId")
        super.onCreate(savedInstanceState)
        applyScreenSecurity()
        // A notification tapped with the window closed opens a new window
        // onto the running engine. The notifications plugin hears of a tap
        // only on an open window (onNewIntent) or as the launch (which Dart
        // reads once, at startup): it is passed on as if the window had been
        // open. Not again for a recreated window or one opened from recents,
        // whose intent is the old one. The plugin ignores other intents.
        if (savedInstanceState == null) {
            incomingShare?.handleIntent(intent)
        }
        if (reattached && savedInstanceState == null &&
            (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) == 0
        ) {
            (flutterEngine?.plugins?.get(FlutterLocalNotificationsPlugin::class.java)
                as? PluginRegistry.NewIntentListener)?.onNewIntent(intent)
        }
    }

    override fun onNewIntent(intent: Intent) {
        Log.d(TAG, "activity ${hashCode()} onNewIntent: ${intent.action}")
        super.onNewIntent(intent)
        setIntent(intent)
        incomingShare?.handleIntent(intent)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == REQ_SAVE_FILE) {
            val res = pendingSaveResult
            val srcPath = pendingSaveSourcePath
            pendingSaveResult = null
            pendingSaveSourcePath = null
            if (res == null) return
            val uri = if (resultCode == RESULT_OK) data?.data else null
            if (uri == null || srcPath == null) {
                res.success(false)
                return
            }
            Thread {
                try {
                    val out = contentResolver.openOutputStream(uri)
                        ?: throw IllegalStateException("Couldn't open destination file")
                    out.use { dst ->
                        File(srcPath).inputStream().use { src ->
                            src.copyTo(dst)
                        }
                    }
                    runOnUiThread { res.success(true) }
                } catch (e: Exception) {
                    runOnUiThread { res.error("io", e.message ?: "Save failed", null) }
                }
            }.start()
            return
        }
        if (requestCode == REQ_PICK_BACKUP_FILE) {
            if (!awaitingPickActivity) return
            awaitingPickActivity = false
            val res = pendingPickResult ?: return
            val uri = if (resultCode == RESULT_OK) data?.data else null
            if (uri == null) {
                pendingPickResult = null
                res.success(null)
                return
            }
            val maxBytes = pendingPickMaxBytes
            backupImporter.importUri(
                uri = uri,
                maxBytes = maxBytes,
                callback = object : BackupFileImporter.Callback {
                    override fun onSuccess(file: BackupFileImporter.ImportedBackupFile) {
                        if (pendingPickResult === res) pendingPickResult = null
                        res.success(mapOf("path" to file.path, "name" to file.name))
                    }

                    override fun onCancelled() {
                        if (pendingPickResult === res) pendingPickResult = null
                        res.success(null)
                    }

                    override fun onError(code: String, message: String) {
                        if (pendingPickResult === res) pendingPickResult = null
                        res.error(code, message, null)
                    }
                },
            )
            return
        }
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
    }

    private fun cancelPendingBackupPick() {
        if (awaitingPickActivity) {
            awaitingPickActivity = false
            val res = pendingPickResult
            pendingPickResult = null
            res?.success(null)
        } else if (backupImporter.isBusy()) {
            backupImporter.cancel()
        } else {
            val res = pendingPickResult
            pendingPickResult = null
            res?.success(null)
        }
    }

    override fun onDestroy() {
        Log.d(TAG, "activity ${hashCode()} onDestroy")
        pendingSaveResult?.success(false)
        pendingSaveResult = null
        pendingSaveSourcePath = null
        cancelPendingBackupPick()
        super.onDestroy()
    }

    private companion object {
        const val ENGINE = "tycus"
        const val TAG = "TycusUsb"
        const val NOTIFICATIONS = "tycus/notifications"
        const val SECURITY = "tycus/security"
        const val SENSITIVE_CLIP_LABEL = "Tycus sensitive secret"
        const val REQ_SAVE_FILE = 4102
        const val REQ_PICK_BACKUP_FILE = 4103
        val mainHandler = Handler(Looper.getMainLooper())
        var clipboardClearTask: Runnable? = null
        var pendingClipClearDeadlineMs: Long = 0L
        var incomingShare: IncomingShare? = null
        var vaultKeystore: VaultKeystore? = null
        var activeActivity: MainActivity? = null
        var screenSecure: Boolean = false

        fun tryClearSensitiveClipboard(appCtx: Context) {
            try {
                val mgr = appCtx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                val desc = mgr.primaryClipDescription
                if (desc == null) {
                    // On Android 10+, clipboard metadata is hidden while unfocused;
                    // keep `pendingClipClearDeadlineMs` set so onWindowFocusChanged
                    // retries once Tycus regains focus.
                    return
                }
                if (desc.label?.toString() == SENSITIVE_CLIP_LABEL) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        mgr.clearPrimaryClip()
                    } else {
                        mgr.setPrimaryClip(ClipData.newPlainText("", ""))
                    }
                }
                pendingClipClearDeadlineMs = 0L
            } catch (_: Exception) {
                // Best-effort clipboard wipe.
            }
        }

        fun registerSecurityChannel(appCtx: Context, flutterEngine: FlutterEngine) {
            MethodChannel(flutterEngine.dartExecutor.binaryMessenger, SECURITY)
                .setMethodCallHandler { call, result ->
                    when (call.method) {
                        "copySensitive" -> {
                            val text = call.argument<String>("text")
                            if (text == null) {
                                result.error("invalid", "missing text", null)
                                return@setMethodCallHandler
                            }
                            val clearAfterSeconds =
                                (call.argument<Number>("clearAfterSeconds")?.toLong() ?: 90L)
                                    .coerceIn(0L, 600L)
                            val cb = appCtx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            val clip = ClipData.newPlainText(SENSITIVE_CLIP_LABEL, text)
                            val extras = PersistableBundle()
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                            } else {
                                extras.putBoolean("android.content.extra.IS_SENSITIVE", true)
                            }
                            clip.description.extras = extras
                            cb.setPrimaryClip(clip)
                            clipboardClearTask?.let { mainHandler.removeCallbacks(it) }
                            clipboardClearTask = null
                            pendingClipClearDeadlineMs = 0L
                            if (clearAfterSeconds > 0L) {
                                val delayMs = clearAfterSeconds * 1000L
                                pendingClipClearDeadlineMs = SystemClock.elapsedRealtime() + delayMs
                                val clearTask = Runnable { tryClearSensitiveClipboard(appCtx) }
                                clipboardClearTask = clearTask
                                mainHandler.postDelayed(clearTask, delayMs)
                            }
                            result.success(true)
                        }
                        "setScreenSecure" -> {
                            screenSecure = call.argument<Boolean>("secure") ?: false
                            activeActivity?.applyScreenSecurity()
                            result.success(null)
                        }
                        "saveFile" -> {
                            val act = activeActivity
                            if (act == null) {
                                result.error("unavailable", "No active window is available.", null)
                                return@setMethodCallHandler
                            }
                            act.handleSaveFile(call, result)
                        }
                        "pickBackupFile" -> {
                            val act = activeActivity
                            if (act == null) {
                                result.error("unavailable", "No active window is available.", null)
                                return@setMethodCallHandler
                            }
                            act.handlePickBackupFile(call, result)
                        }
                        "cancelPickBackupFile" -> {
                            activeActivity?.cancelPendingBackupPick()
                            result.success(null)
                        }
                        else -> result.notImplemented()
                    }
                }
        }
    }
}
