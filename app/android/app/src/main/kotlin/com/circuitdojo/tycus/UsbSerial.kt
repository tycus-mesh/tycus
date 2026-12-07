package com.circuitdojo.tycus

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore

/**
 * A USB CDC-ACM serial port for the radio (results/app_radio.md §4): an
 * RNode on USB-OTG, such as the RAK4631. One device at a time, opened at
 * 115200 8N1 with DTR and RTS on, as a serial port on a desktop is.
 *
 * A device's id is `vid:pid` in hex, plus `:serial` when the device
 * reports a serial number and the app may read it (it has USB permission
 * for the device): the binding of a `lora app` interface
 * (results/saved_interfaces.md §1). An id without a serial number matches
 * the first device with its `vid:pid`.
 *
 * Channel `tycus/usb`: `list` (CDC-ACM devices: `id`, `name`),
 * `permit(id)` (asks for USB permission if the app hasn't it; the id with
 * the serial number, now readable), `open(id)` (asks for permission too;
 * the device's product name), `write(bytes)`, `close`; it calls
 * `attached(vid:pid)` on the app when a CDC-ACM device is plugged in, so a
 * pipe waiting to reconnect tries at once. Channel `tycus/usb/data`
 * carries what the device sends, and ends when it is closed or unplugged.
 *
 * Each step logs under the tag `TycusUsb` (`adb logcat -s TycusUsb`).
 */
class UsbSerial(private val context: Context, messenger: BinaryMessenger) :
    MethodChannel.MethodCallHandler, EventChannel.StreamHandler {

    private val usb = context.getSystemService(Context.USB_SERVICE) as UsbManager
    private val main = Handler(Looper.getMainLooper())
    private val writer = Executors.newSingleThreadExecutor()
    private var sink: EventChannel.EventSink? = null
    private var port: Port? = null

    init {
        val calls = MethodChannel(messenger, "tycus/usb")
        calls.setMethodCallHandler(this)
        EventChannel(messenger, "tycus/usb/data").setStreamHandler(this)
        val attached = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                val d = device(i) ?: return log("attached: no device in the intent")
                val acm = cdc(d) != null
                log("attached ${desc(d)} cdc=$acm permission=${usb.hasPermission(d)}")
                if (acm) calls.invokeMethod("attached", base(d))
            }
        }
        register(attached, IntentFilter(UsbManager.ACTION_USB_DEVICE_ATTACHED))
        val detached = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                val d = device(i)
                val ours = d != null && d.deviceName == port?.device?.deviceName
                log("detached ${d?.let(::desc)} open=${port != null} ours=$ours")
                if (ours) close()
            }
        }
        register(detached, IntentFilter(UsbManager.ACTION_USB_DEVICE_DETACHED))
    }

    private class Port(
        val device: UsbDevice,
        val conn: UsbDeviceConnection,
        val ifaces: List<UsbInterface>,
        val input: UsbEndpoint,
        val output: UsbEndpoint,
    ) {
        @Volatile var open = true
    }

    override fun onListen(arguments: Any?, events: EventChannel.EventSink) {
        log("data onListen (had a sink: ${sink != null}, open=${port != null})")
        sink = events
    }

    override fun onCancel(arguments: Any?) {
        log("data onCancel (had a sink: ${sink != null}, open=${port != null})")
        sink = null
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "list" -> {
                val all = usb.deviceList.values
                log("list: ${all.joinToString { "${desc(it)} cdc=${cdc(it) != null}" }}")
                result.success(
                    all.filter { cdc(it) != null }.map {
                        mapOf("id" to id(it), "name" to (it.productName ?: id(it)))
                    },
                )
            }
            "permit" -> permit(call.arguments as String, result)
            "open" -> open(call.arguments as String, result)
            "write" -> write(call.arguments as ByteArray, result)
            "close" -> {
                log("close requested (open=${port != null})")
                close()
                result.success(null)
            }
            else -> result.notImplemented()
        }
    }

    private fun base(d: UsbDevice) = "%04x:%04x".format(d.vendorId, d.productId)

    /**
     * The device's serial number, when it reports one and the app has
     * permission to read it; one that couldn't be a word of a
     * configuration line (whitespace, `:`) is left out.
     */
    private fun serial(d: UsbDevice): String? {
        if (!usb.hasPermission(d)) return null
        val s = try {
            d.serialNumber
        } catch (e: SecurityException) {
            null
        }
        return s?.takeIf { it.isNotEmpty() && it.none { c -> c.isWhitespace() || c == ':' } }
    }

    /** The device's id: `vid:pid`, and `:serial` when it can be read. */
    private fun id(d: UsbDevice) = serial(d)?.let { "${base(d)}:$it" } ?: base(d)

    /** Whether `id` names [d]: its `vid:pid`, and its serial number if `id` has one. */
    private fun matches(d: UsbDevice, id: String): Boolean {
        val parts = id.split(":", limit = 3)
        if (parts.size < 2 || base(d) != "${parts[0]}:${parts[1]}") return false
        return parts.size < 3 || serial(d) == parts[2]
    }

    /** The device in a log line: its id and its node (new on each plug). */
    private fun desc(d: UsbDevice) = "${id(d)} ${d.deviceName}"

    private fun log(msg: String) {
        Log.d(TAG, msg)
    }

    /** The CDC control and data interfaces, with the data bulk endpoints. */
    private fun cdc(d: UsbDevice): Triple<UsbInterface?, UsbInterface, Pair<UsbEndpoint, UsbEndpoint>>? {
        var control: UsbInterface? = null
        for (i in 0 until d.interfaceCount) {
            val f = d.getInterface(i)
            if (f.interfaceClass == UsbConstants.USB_CLASS_COMM && control == null) control = f
            if (f.interfaceClass != UsbConstants.USB_CLASS_CDC_DATA) continue
            var input: UsbEndpoint? = null
            var output: UsbEndpoint? = null
            for (e in 0 until f.endpointCount) {
                val ep = f.getEndpoint(e)
                if (ep.type != UsbConstants.USB_ENDPOINT_XFER_BULK) continue
                if (ep.direction == UsbConstants.USB_DIR_IN) input = ep else output = ep
            }
            if (input != null && output != null) return Triple(control, f, input to output)
        }
        return null
    }

    /**
     * Asks for permission for the device `id` names (one without it first,
     * for an id without a serial number); succeeds with its full id.
     */
    private fun permit(id: String, result: MethodChannel.Result) {
        log("permit $id requested")
        val d = usb.deviceList.values
            .filter { cdc(it) != null && matches(it, id) }
            .minByOrNull { usb.hasPermission(it) }
            ?: return result.fail("the USB device $id isn't connected")
        withPermission(d, result) { result.success(id(d)) }
    }

    /**
     * Opens the device `id` names. A serial number can be read only with
     * permission, so the devices with its `vid:pid` the app has no
     * permission for are asked for, one at a time, until one matches.
     */
    private fun open(id: String, result: MethodChannel.Result) {
        log("open $id requested (open=${port?.device?.let(::desc)}, sink=${sink != null})")
        if (port != null) return result.fail("a USB device is already open")
        val base = id.split(":").take(2).joinToString(":")
        val all = usb.deviceList.values.filter { cdc(it) != null && base(it) == base }
        val hit = all.firstOrNull { usb.hasPermission(it) && matches(it, id) }
        if (hit != null) return result.complete(hit) { openPort(hit) }
        val ask = all.firstOrNull { !usb.hasPermission(it) }
            ?: return result.fail("the USB device $id isn't connected")
        withPermission(ask, result) {
            if (matches(ask, id)) result.complete(ask) { openPort(ask) } else open(id, result)
        }
    }

    /** Runs [then] once the app has permission for [d], asking for it if need be. */
    private fun withPermission(d: UsbDevice, result: MethodChannel.Result, then: () -> Unit) {
        val has = usb.hasPermission(d)
        log("${desc(d)}: hasPermission=$has")
        if (has) return then()
        val action = "${context.packageName}.USB_PERMISSION"
        val asked = System.nanoTime()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                // Another device's answer, with two requests pending: not ours.
                if (device(i)?.deviceName != d.deviceName) return
                context.unregisterReceiver(this)
                val granted = i.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)
                log(
                    "permission broadcast for ${desc(d)} after " +
                        "${(System.nanoTime() - asked) / 1_000_000} ms: granted=$granted, " +
                        "device in intent ${device(i)?.let(::desc)}",
                )
                if (granted) then() else result.fail("USB permission was refused")
            }
        }
        register(receiver, IntentFilter(action))
        // Mutable: the system adds the grant to it; explicit, as Android 14
        // requires of a mutable one. One per device (its request code), so
        // two requests pending don't share one.
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
        val intent = PendingIntent.getBroadcast(
            context, d.deviceId, Intent(action).setPackage(context.packageName), flags,
        )
        log("permission requested for ${desc(d)} (action $action, flags $flags)")
        usb.requestPermission(d, intent)
    }

    private fun MethodChannel.Result.fail(msg: String) {
        log("fails: $msg")
        error("usb", msg, null)
    }

    /** Opens with [f]; succeeds with [d]'s product name. */
    private fun MethodChannel.Result.complete(d: UsbDevice, f: () -> Unit) =
        try {
            f()
            log("open succeeded")
            success(d.productName ?: base(d))
        } catch (e: Exception) {
            fail(e.message ?: "$e")
        }

    private fun openPort(d: UsbDevice) {
        log("openPort ${desc(d)}")
        val (control, data, eps) = cdc(d) ?: error("not a CDC-ACM device")
        val conn = usb.openDevice(d) ?: error("the USB device couldn't be opened")
        log("openPort: opened, fd ${conn.fileDescriptor}")
        val ifaces = listOfNotNull(control, data)
        for (f in ifaces) {
            if (!conn.claimInterface(f, true)) {
                conn.close()
                error("the USB device is in use")
            }
        }
        log("openPort: claimed interfaces ${ifaces.map { it.id }}")
        val ctl = control?.id ?: 0
        // SET_LINE_CODING: 115200 baud, 1 stop bit, no parity, 8 data bits.
        val coding = byteArrayOf(0x00, 0xC2.toByte(), 0x01, 0x00, 0, 0, 8)
        val lc = conn.controlTransfer(0x21, 0x20, 0, ctl, coding, coding.size, 1000)
        // SET_CONTROL_LINE_STATE: DTR and RTS.
        val ls = conn.controlTransfer(0x21, 0x22, 0x03, ctl, null, 0, 1000)
        log("openPort: line coding $lc, line state $ls")
        if (port != null) {
            conn.close()
            error("a USB device is already open")
        }
        val p = Port(d, conn, ifaces, eps.first, eps.second)
        port = p
        Thread({ read(p) }, "usb-read").start()
    }

    private fun read(p: Port) {
        val buf = ByteArray(p.input.maxPacketSize.coerceAtLeast(64) * 8)
        log("read thread starts on ${desc(p.device)}")
        var total = 0L
        val delivered = Semaphore(0)
        while (p.open) {
            val start = System.nanoTime()
            val n = p.conn.bulkTransfer(p.input, buf, buf.size, 200)
            if (n > 0) {
                if (total == 0L) log("read: first $n bytes")
                total += n
                val b = buf.copyOf(n)
                // Allow one read awaiting dispatch on the main looper. The USB
                // reader stops pulling from the device while that looper is busy.
                val posted = main.post {
                    try {
                        if (port === p) sink?.success(b)
                    } finally {
                        delivered.release()
                    }
                }
                if (!posted) return
                delivered.acquireUninterruptibly()
            } else if (n < 0 && System.nanoTime() - start < 100_000_000) {
                // -1 is a timeout or an error; well before the timeout it's
                // an error (the device is gone or broken): close, so the
                // stream ends and the app reconnects.
                log("read thread ends: transfer error $n after $total bytes")
                main.post { if (port === p) close() }
                return
            }
        }
        log("read thread ends: closed, after $total bytes")
    }

    private fun write(bytes: ByteArray, result: MethodChannel.Result) {
        val p = port ?: return result.error("usb", "no USB device is open", null)
        writer.execute {
            var off = 0
            while (off < bytes.size && p.open) {
                val n = p.conn.bulkTransfer(p.output, bytes, off, bytes.size - off, 1000)
                if (n <= 0) break
                off += n
            }
            main.post {
                if (off == bytes.size) {
                    result.success(null)
                } else {
                    log("write: $off of ${bytes.size} bytes written (open=${p.open})")
                    result.error("usb", "writing to the USB device failed", null)
                    if (port === p) close()
                }
            }
        }
    }

    /** Closes the open device, if any; its data stream ends. */
    private fun close() {
        val p = port ?: return
        log("close ${desc(p.device)} (sink=${sink != null})")
        port = null
        p.open = false
        for (f in p.ifaces) p.conn.releaseInterface(f)
        p.conn.close()
        sink?.endOfStream()
        sink = null
    }

    private fun register(r: BroadcastReceiver, f: IntentFilter) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.registerReceiver(r, f, Context.RECEIVER_NOT_EXPORTED)
        } else {
            context.registerReceiver(r, f)
        }
    }

    private companion object {
        const val TAG = "TycusUsb"
    }

    @Suppress("DEPRECATION")
    private fun device(i: Intent): UsbDevice? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            i.getParcelableExtra(UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
        } else {
            i.getParcelableExtra(UsbManager.EXTRA_DEVICE)
        }
}
