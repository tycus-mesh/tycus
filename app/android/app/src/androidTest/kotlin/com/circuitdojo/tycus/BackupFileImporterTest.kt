package com.circuitdojo.tycus

import android.net.Uri
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.UUID
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class BackupFileImporterTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext
    private val samples = "content://${instrumentation.context.packageName}.backup-samples"

    private sealed interface Outcome {
        data class Success(val file: BackupFileImporter.ImportedBackupFile) : Outcome
        data object Cancelled : Outcome
        data class Error(val code: String, val message: String) : Outcome
    }

    @Before
    fun resetFixtures() {
        app.contentResolver.call(
            Uri.parse(samples),
            BackupSampleProvider.METHOD_RESET,
            null,
            null,
        )
    }

    private fun providerStats(): android.os.Bundle =
        requireNotNull(
            app.contentResolver.call(
                Uri.parse(samples),
                BackupSampleProvider.METHOD_STATS,
                null,
                null,
            ),
        )

    private fun awaitCancellableStarted(timeoutMs: Long): Boolean {
        val result = requireNotNull(
            app.contentResolver.call(
                Uri.parse(samples),
                BackupSampleProvider.METHOD_AWAIT_CANCELLABLE_STARTED,
                timeoutMs.toString(),
                null,
            ),
        )
        return result.getBoolean(BackupSampleProvider.EXTRA_STARTED, false)
    }

    private fun withTempDir(block: (File) -> Unit) {
        val dir = File(app.cacheDir, "backup-importer-test-${UUID.randomUUID()}")
        assertTrue(dir.mkdirs())
        try {
            block(dir)
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun importSync(
        importer: BackupFileImporter,
        uri: Uri,
        maxBytes: Long,
        timeoutSeconds: Long = 10,
    ): Outcome {
        val queue = LinkedBlockingQueue<Outcome>()
        instrumentation.runOnMainSync {
            importer.importUri(
                uri = uri,
                maxBytes = maxBytes,
                callback = object : BackupFileImporter.Callback {
                    override fun onSuccess(file: BackupFileImporter.ImportedBackupFile) {
                        queue.offer(Outcome.Success(file))
                    }

                    override fun onCancelled() {
                        queue.offer(Outcome.Cancelled)
                    }

                    override fun onError(code: String, message: String) {
                        queue.offer(Outcome.Error(code, message))
                    }
                },
            )
        }
        return requireNotNull(queue.poll(timeoutSeconds, TimeUnit.SECONDS)) {
            "Timed out waiting for BackupFileImporter outcome"
        }
    }

    @Test
    fun streamsOnceSanitizesNameAndIgnoresForgedTinyReportedSize() {
        withTempDir { dir ->
            val importer = BackupFileImporter(app, cacheDir = dir)
            val outcome = importSync(
                importer = importer,
                uri = Uri.parse("$samples/valid"),
                maxBytes = BackupSampleProvider.VALID_SIZE_BYTES.toLong(),
            )
            assertTrue("Expected success, got $outcome", outcome is Outcome.Success)
            val result = (outcome as Outcome.Success).file
            assertEquals("phone-backup.tycus", result.name)
            val stats = providerStats()
            assertEquals(1, stats.getInt(BackupSampleProvider.EXTRA_OPEN_COUNT))
            assertEquals(0, stats.getInt(BackupSampleProvider.EXTRA_SIZE_COLUMN_REQUESTED))

            val staged = File(result.path)
            assertTrue(staged.isFile)
            assertEquals(dir.canonicalFile, staged.parentFile?.canonicalFile)
            assertTrue(staged.name.startsWith("tycus-import-"))
            assertTrue(staged.name.endsWith(".tycus"))
            val bytes = staged.readBytes()
            assertEquals(BackupSampleProvider.VALID_SIZE_BYTES, bytes.size)
            for (i in bytes.indices) {
                assertEquals((i and 0xFF).toByte(), bytes[i])
            }
        }
    }

    @Test
    fun abortsOversizeDocumentWithForgedTinySizeAndDeletesPartialFile() {
        withTempDir { dir ->
            val limit = 128L * 1024L
            val importer = BackupFileImporter(app, cacheDir = dir)
            val outcome = importSync(
                importer = importer,
                uri = Uri.parse("$samples/oversize-forged"),
                maxBytes = limit,
            )
            assertTrue("Expected error, got $outcome", outcome is Outcome.Error)
            assertEquals(BackupFileImporter.ERROR_TOO_LARGE, (outcome as Outcome.Error).code)
            val stats = providerStats()
            assertEquals(1, stats.getInt(BackupSampleProvider.EXTRA_OPEN_COUNT))
            assertEquals(0, stats.getInt(BackupSampleProvider.EXTRA_SIZE_COLUMN_REQUESTED))
            assertTrue(
                "No partial temp files should remain after oversize abort",
                dir.listFiles().isNullOrEmpty(),
            )
            assertTrue(
                "Provider stream should be aborted well before full 2 MiB payload",
                stats.getLong(BackupSampleProvider.EXTRA_BYTES_EMITTED) <
                    BackupSampleProvider.OVERSIZE_STREAM_BYTES,
            )
        }
    }

    @Test
    fun abortsOversizeDocumentWithMissingSizeAndDeletesPartialFile() {
        withTempDir { dir ->
            val limit = 64L * 1024L
            val importer = BackupFileImporter(app, cacheDir = dir)
            val outcome = importSync(
                importer = importer,
                uri = Uri.parse("$samples/oversize-null-size"),
                maxBytes = limit,
            )
            assertTrue("Expected error, got $outcome", outcome is Outcome.Error)
            assertEquals(BackupFileImporter.ERROR_TOO_LARGE, (outcome as Outcome.Error).code)
            assertTrue(dir.listFiles().isNullOrEmpty())
        }
    }

    @Test
    fun timesOutStalledProviderCleansTempFileAndAllowsSubsequentImport() {
        withTempDir { dir ->
            val importer = BackupFileImporter(
                context = app,
                cacheDir = dir,
                maxDurationMs = 2_000L,
                maxIdleMs = 400L,
            )
            val outcome = importSync(
                importer = importer,
                uri = Uri.parse("$samples/stalled"),
                maxBytes = 256L * 1024L,
            )
            assertTrue("Expected timeout error, got $outcome", outcome is Outcome.Error)
            assertEquals(BackupFileImporter.ERROR_TIMEOUT, (outcome as Outcome.Error).code)

            waitFor(3_000L) { dir.listFiles().isNullOrEmpty() }

            // A stalled prior provider must not block a subsequent valid import.
            val next = importSync(
                importer = importer,
                uri = Uri.parse("$samples/valid"),
                maxBytes = BackupSampleProvider.VALID_SIZE_BYTES.toLong(),
            )
            assertTrue("Expected recovery import to succeed, got $next", next is Outcome.Success)
        }
    }

    @Test
    fun cancelMidStreamAbortsImportDeletesPartialFileAndRejectsConcurrentPick() {
        withTempDir { dir ->
            val importer = BackupFileImporter(
                context = app,
                cacheDir = dir,
                maxDurationMs = 30_000L,
                maxIdleMs = 30_000L,
            )
            val firstQueue = LinkedBlockingQueue<Outcome>()
            val secondQueue = LinkedBlockingQueue<Outcome>()

            instrumentation.runOnMainSync {
                importer.importUri(
                    uri = Uri.parse("$samples/cancellable"),
                    maxBytes = 256L * 1024L,
                    callback = object : BackupFileImporter.Callback {
                        override fun onSuccess(file: BackupFileImporter.ImportedBackupFile) {
                            firstQueue.offer(Outcome.Success(file))
                        }

                        override fun onCancelled() {
                            firstQueue.offer(Outcome.Cancelled)
                        }

                        override fun onError(code: String, message: String) {
                            firstQueue.offer(Outcome.Error(code, message))
                        }
                    },
                )
                // Concurrent import while active must fail with ERROR_BUSY.
                importer.importUri(
                    uri = Uri.parse("$samples/valid"),
                    maxBytes = 256L * 1024L,
                    callback = object : BackupFileImporter.Callback {
                        override fun onSuccess(file: BackupFileImporter.ImportedBackupFile) {
                            secondQueue.offer(Outcome.Success(file))
                        }

                        override fun onCancelled() {
                            secondQueue.offer(Outcome.Cancelled)
                        }

                        override fun onError(code: String, message: String) {
                            secondQueue.offer(Outcome.Error(code, message))
                        }
                    },
                )
            }

            val second = requireNotNull(secondQueue.poll(5, TimeUnit.SECONDS))
            assertTrue("Expected busy error, got $second", second is Outcome.Error)
            assertEquals(BackupFileImporter.ERROR_BUSY, (second as Outcome.Error).code)

            assertTrue(
                "Cancellable provider did not start streaming",
                awaitCancellableStarted(5_000L),
            )

            instrumentation.runOnMainSync { importer.cancel() }
            val first = requireNotNull(firstQueue.poll(5, TimeUnit.SECONDS))
            assertEquals(Outcome.Cancelled, first)
            waitFor(3_000L) { dir.listFiles().isNullOrEmpty() }
        }
    }

    @Test
    fun rejectsNonContentUriAndCleansOnlyStaleImportFiles() {
        withTempDir { dir ->
            val stale = File(dir, "tycus-import-stale.tycus").apply { writeBytes(byteArrayOf(1, 2)) }
            val unrelated = File(dir, "keep-me.txt").apply { writeText("ok") }

            BackupFileImporter.cleanStaleImports(dir)
            assertFalse(stale.exists())
            assertTrue(unrelated.exists())

            val importer = BackupFileImporter(app, cacheDir = dir)
            val outcome = importSync(
                importer = importer,
                uri = Uri.fromFile(unrelated),
                maxBytes = 1024L,
            )
            assertTrue("Expected invalid_uri error, got $outcome", outcome is Outcome.Error)
            assertEquals(BackupFileImporter.ERROR_INVALID_URI, (outcome as Outcome.Error).code)
        }
    }

    private fun waitFor(timeoutMs: Long, ready: () -> Boolean) {
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        while (!ready()) {
            assertTrue("Timed out waiting for condition", SystemClock.elapsedRealtime() < deadline)
            SystemClock.sleep(50)
        }
    }
}
