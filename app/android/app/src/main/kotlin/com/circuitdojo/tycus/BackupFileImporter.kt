package com.circuitdojo.tycus

import android.content.Context
import android.content.res.AssetFileDescriptor
import android.net.Uri
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.os.OperationCanceledException
import android.os.SystemClock
import android.provider.OpenableColumns
import android.util.Log
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Stages a user-selected Android SAF `content://` backup document into a private
 * temporary file in [cacheDir] off the UI thread, enforcing a hard byte ceiling on
 * actual bytes read (never trusting [OpenableColumns.SIZE]), a single stream open,
 * total/idle deadlines, and cancellation with partial-file cleanup.
 */
internal class BackupFileImporter(
    private val context: Context,
    private val cacheDir: File = context.cacheDir,
    private val maxDurationMs: Long = DEFAULT_MAX_DURATION_MS,
    private val maxIdleMs: Long = DEFAULT_MAX_IDLE_MS,
) {
    data class ImportedBackupFile(
        val path: String,
        val name: String,
    )

    interface Callback {
        fun onSuccess(file: ImportedBackupFile)
        fun onCancelled()
        fun onError(code: String, message: String)
    }

    private class Job(
        val id: Long,
        val stagedFile: File,
        val callback: Callback,
        private val maxDurationMs: Long,
        private val maxIdleMs: Long,
    ) {
        val cancellationSignal = CancellationSignal()
        private val startedMs = SystemClock.elapsedRealtime()

        @Volatile
        private var lastProgressMs = startedMs

        @Volatile
        var workerThread: Thread? = null

        var watchdog: Runnable? = null

        private val aborted = AtomicBoolean(false)
        private val finished = AtomicBoolean(false)
        private val resourceLock = Any()
        private var openAsset: AssetFileDescriptor? = null
        private var openInput: InputStream? = null

        fun isAborted(): Boolean = aborted.get()

        fun markFinished(): Boolean = finished.compareAndSet(false, true)

        fun remainingMs(now: Long = SystemClock.elapsedRealtime()): Long =
            minOf(startedMs + maxDurationMs, lastProgressMs + maxIdleMs) - now

        fun markProgress() {
            val now = SystemClock.elapsedRealtime()
            if (remainingMs(now) <= 0L) throw TimedOutException()
            lastProgressMs = now
        }

        fun registerResources(asset: AssetFileDescriptor, input: InputStream) {
            synchronized(resourceLock) {
                if (aborted.get()) {
                    closeQuietly(input)
                    closeQuietly(asset)
                    throw AbortedException()
                }
                openAsset = asset
                openInput = input
            }
        }

        fun clearAndCloseResources() {
            val input: InputStream?
            val asset: AssetFileDescriptor?
            synchronized(resourceLock) {
                input = openInput
                asset = openAsset
                openInput = null
                openAsset = null
            }
            closeQuietly(input)
            closeQuietly(asset)
        }

        fun abort(): Pair<InputStream?, AssetFileDescriptor?> {
            aborted.set(true)
            synchronized(resourceLock) {
                val pair = openInput to openAsset
                openInput = null
                openAsset = null
                return pair
            }
        }
    }

    private class BackupTooLargeException(val maxBytes: Long) : IOException()
    private class TimedOutException : IOException()
    private class AbortedException : IOException()

    private val mainHandler = Handler(Looper.getMainLooper())
    private val cleanupExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "backup-import-cleanup").apply { isDaemon = true }
    }
    private val nextJobId = AtomicLong(0)

    // Accessed only on the main looper.
    private var activeJob: Job? = null

    fun isBusy(): Boolean {
        checkMainThread()
        return activeJob != null
    }

    fun importUri(
        uri: Uri,
        maxBytes: Long = MAX_BACKUP_BYTES,
        callback: Callback,
    ) {
        checkMainThread()
        if (activeJob != null) {
            callback.onError(ERROR_BUSY, "A backup file selection is already in progress.")
            return
        }
        if (maxBytes <= 0L || maxBytes > MAX_BACKUP_BYTES) {
            callback.onError(ERROR_INVALID, "Invalid backup size limit.")
            return
        }
        if (uri.scheme != "content") {
            callback.onError(ERROR_INVALID_URI, "Unsupported backup document URI.")
            return
        }

        val stagedFile = File(cacheDir, "$TEMP_PREFIX${UUID.randomUUID()}$TEMP_SUFFIX")
        val job = Job(
            id = nextJobId.incrementAndGet(),
            stagedFile = stagedFile,
            callback = callback,
            maxDurationMs = maxDurationMs,
            maxIdleMs = maxIdleMs,
        )
        activeJob = job

        val watchdog = object : Runnable {
            override fun run() {
                if (activeJob !== job) return
                val remaining = job.remainingMs()
                if (remaining <= 0L) {
                    abortJob(
                        job = job,
                        cancelled = false,
                        errorCode = ERROR_TIMEOUT,
                        errorMessage = "Reading the backup file timed out.",
                    )
                } else {
                    mainHandler.postDelayed(this, remaining)
                }
            }
        }
        job.watchdog = watchdog
        mainHandler.postDelayed(watchdog, job.remainingMs().coerceAtLeast(0L))

        val worker = Thread({
            runImport(job, uri, maxBytes)
        }, "backup-import-${job.id}").apply {
            isDaemon = true
        }
        job.workerThread = worker
        worker.start()
    }

    fun cancel() {
        checkMainThread()
        val job = activeJob ?: return
        abortJob(
            job = job,
            cancelled = true,
            errorCode = null,
            errorMessage = null,
        )
    }

    private fun abortJob(
        job: Job,
        cancelled: Boolean,
        errorCode: String?,
        errorMessage: String?,
    ) {
        if (!completeJobOnMain(job)) return
        val (input, asset) = job.abort()
        val worker = job.workerThread
        // Unblock provider IPC/IO and unlink any partial file off the main thread.
        cleanupExecutor.execute {
            try {
                job.cancellationSignal.cancel()
            } catch (_: Exception) {
            }
            closeQuietly(input)
            closeQuietly(asset)
            worker?.interrupt()
            deleteQuietly(job.stagedFile)
        }
        if (cancelled) {
            job.callback.onCancelled()
        } else {
            job.callback.onError(
                errorCode ?: ERROR_IO,
                errorMessage ?: "Couldn't read the selected backup file.",
            )
        }
    }

    private fun completeJobOnMain(job: Job): Boolean {
        job.watchdog?.let { mainHandler.removeCallbacks(it) }
        if (activeJob !== job) return false
        if (!job.markFinished()) return false
        activeJob = null
        return true
    }

    private fun runImport(job: Job, uri: Uri, maxBytes: Long) {
        var succeeded = false
        var displayName = DEFAULT_DISPLAY_NAME
        var errorCode: String? = null
        var errorMessage: String? = null
        try {
            if (job.isAborted()) throw AbortedException()
            if (job.remainingMs() <= 0L) throw TimedOutException()

            displayName = queryDisplayName(job, uri)
            if (job.isAborted()) throw AbortedException()
            if (job.remainingMs() <= 0L) throw TimedOutException()

            val parent = job.stagedFile.parentFile
            if (parent != null && !parent.exists() && !parent.mkdirs() && !parent.exists()) {
                throw IOException("Couldn't prepare temporary cache directory.")
            }

            // Open the content provider document ONCE and stream bounded chunks.
            // OpenableColumns.SIZE is deliberately never queried or trusted.
            val asset = context.contentResolver.openAssetFileDescriptor(
                uri,
                "r",
                job.cancellationSignal,
            ) ?: throw IOException("Couldn't open the selected backup file.")

            val input = try {
                asset.createInputStream()
            } catch (e: Exception) {
                closeQuietly(asset)
                throw e
            }
            job.registerResources(asset, input)

            FileOutputStream(job.stagedFile).use { output ->
                copyBounded(input, output, maxBytes, job)
            }

            if (job.isAborted()) throw AbortedException()
            if (job.remainingMs() <= 0L) throw TimedOutException()
            succeeded = true
        } catch (e: BackupTooLargeException) {
            errorCode = ERROR_TOO_LARGE
            errorMessage = if (e.maxBytes == MAX_BACKUP_BYTES) {
                "Backup file exceeds the 128 MB limit."
            } else {
                "Backup file exceeds the size limit."
            }
        } catch (_: TimedOutException) {
            errorCode = ERROR_TIMEOUT
            errorMessage = "Reading the backup file timed out."
        } catch (_: AbortedException) {
            // Already resolved by abortJob.
        } catch (_: OperationCanceledException) {
            if (!job.isAborted()) {
                errorCode = ERROR_IO
                errorMessage = "Reading the backup file was cancelled."
            }
        } catch (e: Exception) {
            if (!job.isAborted()) {
                Log.w(TAG, "Backup import failed", e)
                errorCode = ERROR_IO
                errorMessage = e.message?.takeIf { it.isNotBlank() }
                    ?: "Couldn't read the selected backup file."
            }
        } finally {
            job.clearAndCloseResources()
            if (!succeeded) {
                deleteQuietly(job.stagedFile)
            }
        }

        if (succeeded) {
            mainHandler.post {
                if (!completeJobOnMain(job)) {
                    // Cancelled or timed out while completion was in flight.
                    cleanupExecutor.execute { deleteQuietly(job.stagedFile) }
                    return@post
                }
                job.callback.onSuccess(
                    ImportedBackupFile(
                        path = job.stagedFile.absolutePath,
                        name = displayName,
                    ),
                )
            }
        } else if (errorCode != null) {
            postError(
                job,
                errorCode,
                errorMessage ?: "Couldn't read the selected backup file.",
            )
        }
    }

    private fun postError(job: Job, code: String, message: String) {
        mainHandler.post {
            if (!completeJobOnMain(job)) return@post
            job.callback.onError(code, message)
        }
    }

    private fun copyBounded(
        input: InputStream,
        output: FileOutputStream,
        maxBytes: Long,
        job: Job,
    ) {
        val buffer = ByteArray(COPY_BUFFER_BYTES)
        var total = 0L
        while (true) {
            if (job.isAborted()) throw AbortedException()
            if (job.remainingMs() <= 0L) throw TimedOutException()
            val count = input.read(buffer)
            if (count < 0) break
            if (job.isAborted()) throw AbortedException()
            if (count == 0) throw IOException("Document provider returned an empty read.")
            if (count.toLong() > maxBytes - total) {
                throw BackupTooLargeException(maxBytes)
            }
            output.write(buffer, 0, count)
            total += count
            job.markProgress()
        }
        output.flush()
    }

    private fun queryDisplayName(job: Job, uri: Uri): String {
        val queried = try {
            context.contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME),
                null,
                null,
                null,
                job.cancellationSignal,
            )?.use { cursor ->
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0 && cursor.moveToFirst()) cursor.getString(idx) else null
            }
        } catch (e: OperationCanceledException) {
            throw e
        } catch (_: Exception) {
            null
        }
        return sanitizeDisplayName(queried, uri)
    }

    private fun checkMainThread() {
        require(Looper.myLooper() == Looper.getMainLooper()) {
            "BackupFileImporter must be called on the main thread"
        }
    }

    companion object {
        const val MAX_BACKUP_BYTES = 128L * 1024 * 1024
        const val DEFAULT_MAX_DURATION_MS = 60_000L
        const val DEFAULT_MAX_IDLE_MS = 15_000L
        const val COPY_BUFFER_BYTES = 64 * 1024

        const val ERROR_TOO_LARGE = "BackupTooLarge"
        const val ERROR_TIMEOUT = "timeout"
        const val ERROR_BUSY = "busy"
        const val ERROR_INVALID = "invalid"
        const val ERROR_INVALID_URI = "invalid_uri"
        const val ERROR_IO = "io"

        private const val TEMP_PREFIX = "tycus-import-"
        private const val TEMP_SUFFIX = ".tycus"
        private const val DEFAULT_DISPLAY_NAME = "backup.tycus"
        private const val MAX_NAME_CHARS = 255
        private const val TAG = "TycusBackup"

        fun cleanStaleImports(dir: File) {
            try {
                val entries = dir.listFiles() ?: return
                for (entry in entries) {
                    if (!entry.isFile) continue
                    val name = entry.name
                    if (name.startsWith(TEMP_PREFIX) && name.endsWith(TEMP_SUFFIX)) {
                        deleteQuietly(entry)
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "Could not clean stale backup import files", e)
            }
        }

        fun cleanStaleImportsAsync(dir: File) {
            Thread({ cleanStaleImports(dir) }, "backup-import-sweep").apply {
                isDaemon = true
                start()
            }
        }

        internal fun sanitizeDisplayName(raw: String?, uri: Uri): String {
            val candidate = raw?.takeIf { it.isNotBlank() }
                ?: uri.lastPathSegment?.takeIf { it.isNotBlank() }
                ?: return DEFAULT_DISPLAY_NAME
            val base = candidate
                .substringAfterLast('/')
                .substringAfterLast('\\')
                .filter { ch -> ch.code >= 0x20 && ch.code != 0x7F }
                .trim()
                .take(MAX_NAME_CHARS)
            if (base.isEmpty() || base == "." || base == "..") {
                return DEFAULT_DISPLAY_NAME
            }
            return base
        }

        private fun deleteQuietly(file: File) {
            try {
                if (file.exists()) file.delete()
            } catch (_: Exception) {
            }
        }

        private fun closeQuietly(stream: InputStream?) {
            try {
                stream?.close()
            } catch (_: Exception) {
            }
        }

        private fun closeQuietly(asset: AssetFileDescriptor?) {
            try {
                asset?.close()
            } catch (_: Exception) {
            }
        }
    }
}
