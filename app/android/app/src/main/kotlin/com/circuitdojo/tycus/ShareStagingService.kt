package com.circuitdojo.tycus

import android.app.Service
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.Process
import android.os.RemoteException
import android.os.SystemClock
import android.util.Log
import android.webkit.MimeTypeMap
import java.io.File
import java.io.IOException

/**
 * Provider calls run in the private :share_staging process. A provider can block inside MIME
 * lookup, opening an asset, or reading it. Its thread never owns the service's main looper,
 * which can terminate this process even when the provider ignores cancellation.
 */
class ShareStagingService : Service() {
    private val main = Handler(Looper.getMainLooper())
    private val requests = Messenger(Handler(Looper.getMainLooper()) { message ->
        handle(message)
        true
    })
    private var active: Job? = null

    private class Job(val directory: String, val reply: Messenger) {
        private val started = SystemClock.elapsedRealtime()

        @Volatile private var lastProgress = started

        fun remainingMs(now: Long = SystemClock.elapsedRealtime()): Long =
            minOf(started + MAX_DURATION_MS, lastProgress + MAX_IDLE_MS) - now

        fun progress() {
            val now = SystemClock.elapsedRealtime()
            if (remainingMs(now) <= 0) throw IOException("Share staging timed out")
            lastProgress = now
        }
    }

    override fun onBind(intent: Intent): IBinder = requests.binder

    override fun onUnbind(intent: Intent): Boolean {
        if (active != null) terminateWorker()
        return false
    }

    override fun onDestroy() {
        if (active != null) terminateWorker()
        super.onDestroy()
    }

    @Suppress("DEPRECATION")
    private fun handle(message: Message) {
        val data = message.data
        val directory = data.getString("directory") ?: return
        if (message.what == CANCEL) {
            if (active?.directory == directory) {
                terminateWorker()
            } else {
                message.replyTo?.let { reply(it, FAILED, directory) }
            }
            return
        }
        if (message.what != STAGE) return
        val receiver = message.replyTo ?: return
        val uris = data.getParcelableArrayList<Uri>("uris")
        val budget = data.getLong("budget")
        if (active != null || !DIRECTORY_NAME.matches(directory) || uris == null ||
            uris.size > MAX_ITEMS || budget !in 0L..MAX_BYTES ||
            uris.any { it.scheme != "content" }
        ) {
            reply(receiver, FAILED, directory)
            return
        }

        val job = Job(directory, receiver)
        active = job
        val watchdog = object : Runnable {
            override fun run() {
                if (active !== job) return
                val remaining = job.remainingMs()
                if (remaining <= 0) terminateWorker() else main.postDelayed(this, remaining)
            }
        }
        main.postDelayed(watchdog, job.remainingMs().coerceAtLeast(0))
        val fallbackMime = data.getString("mime")
        Thread({
            val payload = try {
                copyMedia(job, uris, fallbackMime, budget)
            } catch (e: Exception) {
                Log.w(TAG, "Could not finish staging incoming share", e)
                null
            }
            main.post {
                main.removeCallbacks(watchdog)
                if (active === job) {
                    active = null
                    if (payload == null || job.remainingMs() <= 0) {
                        reply(job.reply, FAILED, directory)
                    } else {
                        reply(job.reply, STAGED, directory, payload)
                    }
                }
            }
        }, "share-copy").start()
    }

    // This service is the only component in :share_staging. Killing it interrupts synchronous
    // Binder calls and blocked pipe reads alike. The owning process recovers via binder death.
    private fun terminateWorker() = Process.killProcess(Process.myPid())

    private fun reply(receiver: Messenger, what: Int, directory: String, data: Bundle = Bundle()) {
        data.putString("directory", directory)
        try {
            receiver.send(Message.obtain(null, what).also { it.data = data })
        } catch (_: RemoteException) {
            // The owner exited. Its next startup will clear the staging directory.
        }
    }

    private fun copyMedia(job: Job, uris: List<Uri>, fallbackMime: String?, budget: Long): Bundle {
        // The owner creates each request directory once. Cleanup must never race a recreation.
        val directory = File(File(cacheDir, "incoming_share"), job.directory)
        val paths = ArrayList<String>()
        val kinds = ArrayList<String>()
        val mimes = ArrayList<String>()
        var remaining = budget
        for ((index, uri) in uris.withIndex()) {
            // This value crosses Binder again in the result. Bound provider-supplied metadata
            // along with the files so a valid batch always fits a single reply.
            val rawMime = contentResolver.getType(uri) ?: fallbackMime ?: continue
            if (rawMime.length > 255) continue
            val mime = rawMime.trim().lowercase()
            val kind = when {
                mime.startsWith("image/") -> "photo"
                mime.startsWith("video/") -> "video"
                else -> continue
            }
            val itemLimit = if (kind == "photo") MAX_PHOTO_BYTES else MAX_BYTES
            val file = File(directory, "item_${index}.${extensionFor(mime, kind)}")
            val asset = contentResolver.openAssetFileDescriptor(uri, "r")
                ?: throw IOException("Shared media provider returned no asset")
            remaining -= asset.use {
                // createInputStream honors offsets and lengths for providers that return a slice.
                it.createInputStream().use { input ->
                    file.outputStream().use { output ->
                        copyLimited(input, output, minOf(remaining, itemLimit), job::progress)
                    }
                }
            }
            paths.add(file.absolutePath)
            kinds.add(kind)
            mimes.add(mime)
        }
        return Bundle().apply {
            putStringArrayList("paths", paths)
            putStringArrayList("kinds", kinds)
            putStringArrayList("mimes", mimes)
        }
    }

    private fun extensionFor(mime: String, kind: String): String {
        val mapped = when (mime) {
            "image/jpeg" -> "jpg"
            "image/png" -> "png"
            "image/webp" -> "webp"
            "image/gif" -> "gif"
            "image/heic", "image/heif" -> "heic"
            "video/mp4" -> "mp4"
            "video/quicktime" -> "mov"
            "video/webm" -> "webm"
            "video/x-matroska" -> "mkv"
            "video/3gpp" -> "3gp"
            else -> MimeTypeMap.getSingleton().getExtensionFromMimeType(mime)
        }
        val clean = mapped?.lowercase()?.filter { it in 'a'..'z' || it in '0'..'9' }
        if (!clean.isNullOrEmpty() && clean.length <= 6) return clean
        return if (kind == "video") "mp4" else "jpg"
    }

    companion object {
        const val STAGE = 1
        const val STAGED = 2
        const val FAILED = 3
        const val CANCEL = 4
        const val MAX_ITEMS = 10
        const val MAX_BYTES = 512L * 1024 * 1024
        private const val MAX_PHOTO_BYTES = 50L * 1024 * 1024
        private const val MAX_DURATION_MS = 120_000L
        private const val MAX_IDLE_MS = 15_000L
        private val DIRECTORY_NAME = Regex("[A-Za-z0-9_-]{1,80}")
        private const val TAG = "TycusShare"
    }
}
