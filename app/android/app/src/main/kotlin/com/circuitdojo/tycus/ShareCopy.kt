package com.circuitdojo.tycus

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/** Applies the remaining batch and per-item limits to bytes actually supplied by the provider. */
internal fun copyLimited(
    input: InputStream,
    output: OutputStream,
    maxBytes: Long,
    onProgress: () -> Unit,
): Long {
    val buffer = ByteArray(64 * 1024)
    var copied = 0L
    while (true) {
        val count = input.read(buffer)
        if (count < 0) break
        if (count == 0 || count > maxBytes - copied) throw IOException("Invalid shared media size")
        output.write(buffer, 0, count)
        copied += count
        onProgress()
    }
    if (copied == 0L) throw IOException("Empty shared media")
    return copied
}
