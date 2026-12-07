package com.circuitdojo.tycus

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.RemoteException
import android.util.Log
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.util.UUID
import java.util.concurrent.Executors

/** One incoming share per process, from the Android intent until Dart finishes using its files. */
class IncomingShare(private val context: Context) :
    MethodChannel.MethodCallHandler, FlutterEngine.EngineLifecycleListener {
    private val main = Handler(Looper.getMainLooper())
    private val files = Executors.newSingleThreadExecutor()
    private val directory = File(context.cacheDir, "incoming_share")
    private var channel: MethodChannel? = null
    private var dartReady = false

    // All ownership transitions run on the main looper. File cleanup finishes before
    // a new owner is admitted. The staging service alone opens external providers.
    private var active: Share? = null
    private val replies = Messenger(Handler(Looper.getMainLooper()) { message ->
        val share = active
        if (share != null && message.data.getString("directory") == share.id) {
            share.onReply(message)
        }
        true
    })

    init {
        // Dart payloads cannot survive process death. Also clears legacy flat files.
        files.execute { clearDirectory(directory) }
    }

    fun attach(engine: FlutterEngine) {
        channel = MethodChannel(engine.dartExecutor.binaryMessenger, "tycus/share").also {
            it.setMethodCallHandler(this)
        }
        engine.addEngineLifecycleListener(this)
    }

    override fun onPreEngineRestart() {
        dartReady = false
        active?.finish()
    }

    override fun onEngineWillDestroy() {
        onPreEngineRestart()
        channel?.setMethodCallHandler(null)
        channel = null
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "takePendingShare" -> {
                dartReady = true
                val share = active
                val payload = share?.pending
                share?.pending = null
                result.success(payload)
            }
            "releaseShare" -> {
                active?.takeIf { it.id == call.arguments }?.finish()
                result.success(null)
            }
            else -> result.notImplemented()
        }
    }

    fun handleIntent(intent: Intent?): Boolean {
        if (intent == null || (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) != 0) {
            return false
        }
        val action = intent.action
        if (action != Intent.ACTION_SEND && action != Intent.ACTION_SEND_MULTIPLE) return false
        // Mark busy and rejected intents consumed as well, before unpacking their extras.
        intent.action = null
        if (active != null) return false

        val text: String?
        val uris: ArrayList<Uri>
        try {
            text = intent.getStringExtra(Intent.EXTRA_TEXT)?.trim()?.ifEmpty { null }
            uris = extractContentUris(intent, action)
        } catch (e: RuntimeException) {
            Log.w(TAG, "Invalid incoming share extras", e)
            return false
        }
        if (text == null && uris.isEmpty()) return false

        val share = Share(text, uris, intent.type)
        active = share
        if (uris.isEmpty()) {
            share.deliver(emptyList())
        } else {
            files.execute {
                // Refuse staging if previous or abandoned bytes cannot be removed.
                val ready = try {
                    clearDirectory(directory) && share.dir.mkdirs()
                } catch (e: SecurityException) {
                    Log.w(TAG, "Could not prepare incoming share directory", e)
                    false
                }
                main.post {
                    if (active === share && !share.finishing) {
                        if (ready) share.bind() else share.finish()
                    }
                }
            }
        }
        return true
    }

    private inner class Share(
        private val text: String?,
        private val uris: ArrayList<Uri>,
        private val mime: String?,
    ) : ServiceConnection {
        val id = UUID.randomUUID().toString()
        val dir = File(directory, id)
        var pending: Map<String, Any?>? = null
        var finishing = false
            private set
        private var bound = false
        private var worker: Messenger? = null
        private val timeout = Runnable { finish() }

        fun bind() {
            try {
                bound = context.bindService(
                    Intent(context, ShareStagingService::class.java), this, Context.BIND_AUTO_CREATE,
                )
                if (bound) main.postDelayed(timeout, BIND_TIMEOUT_MS) else finish()
            } catch (e: RuntimeException) {
                Log.w(TAG, "Could not bind share staging service", e)
                finish()
            }
        }

        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            if (!bound || finishing) return
            main.removeCallbacks(timeout)
            worker = Messenger(binder)
            val request = Message.obtain(null, ShareStagingService.STAGE).apply {
                replyTo = replies
                data = Bundle().apply {
                    putString("directory", id)
                    putParcelableArrayList("uris", uris)
                    putString("mime", mime)
                    putLong("budget", ShareStagingService.MAX_BYTES)
                }
            }
            try {
                worker?.send(request)
                // The service has its own deadline. Also recover from a lost terminal reply.
                main.postDelayed(timeout, REPLY_TIMEOUT_MS)
            } catch (e: RemoteException) {
                Log.w(TAG, "Could not start share staging", e)
                disconnected()
            }
        }

        override fun onServiceDisconnected(name: ComponentName) = disconnected()
        override fun onBindingDied(name: ComponentName) = disconnected()
        override fun onNullBinding(name: ComponentName) = disconnected()

        private fun disconnected() {
            if (!bound) return
            unbind()
            cleanup()
        }

        private fun unbind() {
            main.removeCallbacks(timeout)
            if (bound) {
                bound = false
                context.unbindService(this)
            }
            worker = null
        }

        fun onReply(message: Message) {
            if (!bound) return
            unbind()
            if (finishing || message.what != ShareStagingService.STAGED) {
                cleanup()
                return
            }
            val paths = message.data.getStringArrayList("paths")
            val kinds = message.data.getStringArrayList("kinds")
            val mimes = message.data.getStringArrayList("mimes")
            if (paths == null || kinds == null || mimes == null ||
                kinds.size != paths.size || mimes.size != paths.size
            ) {
                cleanup()
                return
            }
            deliver(paths.indices.map { i ->
                mapOf("path" to paths[i], "kind" to kinds[i], "mime" to mimes[i])
            })
        }

        fun deliver(items: List<Map<String, String>>) {
            if (items.isEmpty() && text == null) {
                finish()
                return
            }
            val payload = mapOf("shareId" to id, "text" to text, "items" to items)
            if (!dartReady) {
                pending = payload
                return
            }
            channel?.invokeMethod("onShare", payload, object : MethodChannel.Result {
                override fun success(result: Any?) {
                    if (result != true) finish()
                }
                override fun error(code: String, message: String?, details: Any?) = finish()
                override fun notImplemented() = finish()
            })
        }

        fun finish() {
            if (finishing || active !== this) return
            finishing = true
            pending = null
            val service = worker
            if (service != null) {
                // Remain occupied until the worker stops writing (reply or process death).
                try {
                    service.send(Message.obtain(null, ShareStagingService.CANCEL).apply {
                        replyTo = replies
                        data = Bundle().apply { putString("directory", id) }
                    })
                    return
                } catch (e: RemoteException) {
                    Log.w(TAG, "Share staging service disconnected", e)
                }
            }
            unbind()
            cleanup()
        }

        private fun cleanup() {
            finishing = true
            pending = null
            files.execute {
                clearDirectory(dir)
                main.post { if (active === this) active = null }
            }
        }
    }

    private fun clearDirectory(dir: File): Boolean =
        try {
            !dir.exists() || dir.deleteRecursively()
        } catch (e: SecurityException) {
            Log.w(TAG, "Could not remove staged files", e)
            false
        }

    private fun extractContentUris(intent: Intent, action: String): ArrayList<Uri> {
        val out = LinkedHashSet<Uri>()
        if (action == Intent.ACTION_SEND) {
            getParcelableUri(intent)?.let { if (isAllowedShareUri(context, it)) out.add(it) }
        } else {
            getParcelableUriList(intent)?.take(ShareStagingService.MAX_ITEMS)?.forEach { uri ->
                if (isAllowedShareUri(context, uri)) out.add(uri)
            }
        }
        if (out.isEmpty()) {
            val clip = intent.clipData
            if (clip != null) {
                for (i in 0 until minOf(clip.itemCount, ShareStagingService.MAX_ITEMS)) {
                    val uri = clip.getItemAt(i).uri
                    if (uri != null && isAllowedShareUri(context, uri)) out.add(uri)
                }
            }
        }
        return ArrayList(out)
    }

    @Suppress("DEPRECATION")
    private fun getParcelableUri(intent: Intent): Uri? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
        } else {
            intent.getParcelableExtra(Intent.EXTRA_STREAM)
        }

    @Suppress("DEPRECATION")
    private fun getParcelableUriList(intent: Intent): List<Uri>? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
        } else {
            intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM)
        }

    internal companion object {
        const val TAG = "TycusShare"
        const val BIND_TIMEOUT_MS = 10_000L
        const val REPLY_TIMEOUT_MS = 125_000L

        /**
         * Whether [uri] is another app's content. Our own providers are refused: staging runs
         * as our UID, so Android would let a crafted share read their private files. A share
         * from another profile carries its user ID ("10@media"), which is not part of the name.
         */
        fun isAllowedShareUri(context: Context, uri: Uri): Boolean {
            if (uri.scheme != "content") return false
            val authority = uri.authority?.substringAfterLast('@') ?: return false
            val provider = context.packageManager.resolveContentProvider(authority, 0)
            return provider?.packageName != context.packageName
        }
    }
}
