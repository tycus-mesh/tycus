package com.circuitdojo.tycus

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.util.UUID
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ShareStagingTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext
    private val samples = "content://${instrumentation.context.packageName}.share-samples"

    private fun stage(budget: Long, vararg names: String, checkResult: (Int, File) -> Unit) {
        val directory = File(File(app.cacheDir, "incoming_share"), UUID.randomUUID().toString())
        assertTrue(directory.mkdirs())
        val result = LinkedBlockingQueue<Int>()
        val replies = Messenger(Handler(Looper.getMainLooper()) { message ->
            result.offer(message.what)
            true
        })
        val connection = object : ServiceConnection {
            private var sent = false
            override fun onServiceConnected(name: ComponentName, binder: IBinder) {
                if (sent) return
                sent = true
                val request = Message.obtain(null, ShareStagingService.STAGE).apply {
                    replyTo = replies
                    data = Bundle().apply {
                        putString("directory", directory.name)
                        putLong("budget", budget)
                        putParcelableArrayList("uris", ArrayList(names.map { Uri.parse("$samples/$it") }))
                    }
                }
                Messenger(binder).send(request)
            }
            override fun onServiceDisconnected(name: ComponentName) {
                result.offer(WORKER_EXITED)
            }
        }
        val bound = app.bindService(Intent(app, ShareStagingService::class.java), connection, Context.BIND_AUTO_CREATE)
        try {
            assertTrue(bound)
            checkResult(requireNotNull(result.poll(30, TimeUnit.SECONDS)) { "No staging outcome" }, directory)
        } finally {
            if (bound) app.unbindService(connection)
            directory.deleteRecursively()
        }
    }

    @Test fun countsAssetSlicesAcrossTheWholeBatch() {
        stage(6, "one", "two") { result, directory ->
            assertEquals(ShareStagingService.STAGED, result)
            val items = requireNotNull(directory.listFiles())
            assertEquals(2, items.size)
            for (item in items) assertArrayEquals(byteArrayOf(1, 2, 3), item.readBytes())
        }
        stage(5, "one", "two") { result, directory ->
            assertEquals(ShareStagingService.FAILED, result)
            assertTrue(requireNotNull(directory.listFiles()).sumOf { it.length() } <= 5)
        }
    }

    @Test fun idleBatchIsCleanedBeforeTheNextShare() {
        lateinit var bridge: IncomingShare
        val media = Intent(Intent.ACTION_SEND_MULTIPLE).putParcelableArrayListExtra(
            Intent.EXTRA_STREAM, arrayListOf(Uri.parse("$samples/ready"), Uri.parse("$samples/delayed")),
        )
        instrumentation.runOnMainSync {
            bridge = IncomingShare(app)
            assertTrue(bridge.handleIntent(media))
        }
        val root = File(app.cacheDir, "incoming_share")
        waitFor(8_000) { root.walkTopDown().any { it.isFile && it.length() == 3L } }
        waitFor(25_000) {
            var accepted = false
            instrumentation.runOnMainSync {
                accepted = bridge.handleIntent(Intent(Intent.ACTION_SEND).putExtra(Intent.EXTRA_TEXT, "next"))
            }
            accepted
        }
        assertTrue("The abandoned batch was deleted", root.listFiles().isNullOrEmpty())
        instrumentation.runOnMainSync { bridge.onPreEngineRestart() }
        stage(3, "ready") { result, _ -> assertEquals(ShareStagingService.STAGED, result) }
    }

    private fun waitFor(timeoutMs: Long, ready: () -> Boolean) {
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        while (!ready()) {
            assertTrue("Timed out waiting for staging", SystemClock.elapsedRealtime() < deadline)
            SystemClock.sleep(50)
        }
    }

    @Test fun onlyTheOwnerCanReleaseAnAcceptedShare() {
        lateinit var bridge: IncomingShare
        var owner: String? = null
        val reply = object : MethodChannel.Result {
            override fun success(result: Any?) {
                if (result is Map<*, *>) owner = result["shareId"] as String
            }
            override fun error(code: String, message: String?, details: Any?) = throw AssertionError(code)
            override fun notImplemented() = throw AssertionError("Unexpected channel method")
        }
        fun text() = Intent(Intent.ACTION_SEND).putExtra(Intent.EXTRA_TEXT, "sample")
        instrumentation.runOnMainSync {
            bridge = IncomingShare(app)
            assertTrue(bridge.handleIntent(text()))
            bridge.onMethodCall(MethodCall("takePendingShare", null), reply)
            bridge.onMethodCall(MethodCall("releaseShare", "stale"), reply)
            val busy = text()
            assertTrue(!bridge.handleIntent(busy))
            assertEquals(null, busy.action)
            bridge.onMethodCall(MethodCall("releaseShare", requireNotNull(owner)), reply)
        }
        waitFor(5_000) {
            var admitted = false
            instrumentation.runOnMainSync { admitted = bridge.handleIntent(text()) }
            admitted
        }
        instrumentation.runOnMainSync { bridge.onPreEngineRestart() }
    }

    @Test fun refusesOwnProvidersButAcceptsAnotherProfilesShare() {
        val own = "${app.packageName}.flutter.share_provider"
        for (raw in listOf(
            "file:///data/data/${app.packageName}/files/node.key",
            "content://$own/share/secret",
            "content://0@$own/share/secret",
            "content://0%40$own/share/secret",
        )) {
            assertTrue("accepted $raw", !IncomingShare.isAllowedShareUri(app, Uri.parse(raw)))
        }
        assertTrue(IncomingShare.isAllowedShareUri(app, Uri.parse("$samples/one")))
        // Android adds the sending profile's user ID to a share from a work profile.
        assertTrue(IncomingShare.isAllowedShareUri(app, Uri.parse("content://10@media/external/images/1")))
    }

    private companion object {
        const val WORKER_EXITED = -1
    }
}
