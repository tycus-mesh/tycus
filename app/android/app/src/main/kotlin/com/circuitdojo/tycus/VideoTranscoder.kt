package com.circuitdojo.tycus

import android.content.Context
import android.graphics.Bitmap
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.annotation.OptIn
import androidx.media3.common.Effect
import androidx.media3.common.MediaItem
import androidx.media3.common.MimeTypes
import androidx.media3.common.util.UnstableApi
import androidx.media3.effect.Presentation
import androidx.media3.transformer.Composition
import androidx.media3.transformer.DefaultEncoderFactory
import androidx.media3.transformer.EditedMediaItem
import androidx.media3.transformer.EditedMediaItemSequence
import androidx.media3.transformer.Effects
import androidx.media3.transformer.ExportException
import androidx.media3.transformer.ExportResult
import androidx.media3.transformer.Transformer
import androidx.media3.transformer.VideoEncoderSettings
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.io.FileOutputStream
import java.util.concurrent.Executors
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt

/**
 * Hardware-accelerated MP4 (H.264/AAC) video transcoder and poster frame
 * extractor backed by AndroidX Media3 Transformer (spec/media.md §7).
 *
 * Scales down to <= 720p (never upscaling), strips container metadata by
 * remuxing into a clean MP4, adapts bitrate to fit under the 25 MiB client
 * ceiling, and extracts a <= 512px JPEG poster frame for Rust ThumbHash
 * generation.
 */
@OptIn(UnstableApi::class)
class VideoTranscoder(
    private val context: Context,
    messenger: BinaryMessenger,
) : MethodChannel.MethodCallHandler {

    private val mainHandler = Handler(Looper.getMainLooper())
    private val ioExecutor = Executors.newSingleThreadExecutor()

    private var activeTransformer: Transformer? = null
    private var pendingResult: MethodChannel.Result? = null
    private var activeOutputPath: String? = null
    private var activeJobId: Long = 0

    init {
        MethodChannel(messenger, CHANNEL).setMethodCallHandler(this)
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "transcode" -> handleTranscode(call, result)
            "cancel" -> handleCancel(result)
            else -> result.notImplemented()
        }
    }

    private fun handleTranscode(call: MethodCall, result: MethodChannel.Result) {
        val inputPath = call.argument<String>("inputPath")
        val outputPath = call.argument<String>("outputPath")
        val posterPath = call.argument<String>("posterPath")
        val maxShortSide = call.argument<Int>("maxShortSide") ?: DEFAULT_MAX_SHORT_SIDE
        val maxBytes = (call.argument<Number>("maxBytes")?.toLong()) ?: DEFAULT_MAX_BYTES

        if (inputPath.isNullOrBlank() || outputPath.isNullOrBlank() || posterPath.isNullOrBlank()) {
            result.error("INVALID_ARGS", "Missing video transcode paths.", null)
            return
        }

        cancelActiveInternal()
        val jobId = ++activeJobId
        pendingResult = result
        activeOutputPath = outputPath

        ioExecutor.execute {
            val probe = try {
                probeAndExtractPoster(inputPath, posterPath)
            } catch (e: Exception) {
                finishOnMain(jobId) { r ->
                    r.error("PROBE_FAILED", e.message ?: "Couldn't read video file.", null)
                }
                return@execute
            }

            if (probe.width <= 0 || probe.height <= 0) {
                finishOnMain(jobId) { r ->
                    r.error("INVALID_VIDEO", "Selected file has no readable video track.", null)
                }
                return@execute
            }

            val targetVideoBps = computeTargetVideoBitrate(probe.durationMs, maxBytes)
            if (targetVideoBps == null) {
                File(posterPath).delete()
                finishOnMain(jobId) { r ->
                    r.error(
                        "TOO_LONG",
                        "Video is too long to fit under ${maxBytes / (1024 * 1024)} MB.",
                        null,
                    )
                }
                return@execute
            }

            mainHandler.post {
                if (jobId != activeJobId) {
                    // Cancelled while probing: the caller has already cleaned up.
                    File(posterPath).delete()
                    return@post
                }
                startTransformer(
                    jobId = jobId,
                    inputPath = inputPath,
                    outputPath = outputPath,
                    posterPath = posterPath,
                    probe = probe,
                    maxShortSide = maxShortSide,
                    maxBytes = maxBytes,
                    targetVideoBps = targetVideoBps,
                )
            }
        }
    }

    private fun startTransformer(
        jobId: Long,
        inputPath: String,
        outputPath: String,
        posterPath: String,
        probe: VideoProbe,
        maxShortSide: Int,
        maxBytes: Long,
        targetVideoBps: Int,
    ) {
        val outFile = File(outputPath)
        outFile.parentFile?.mkdirs()
        if (outFile.exists()) outFile.delete()

        val videoEffects = mutableListOf<Effect>()
        val shortSide = min(probe.width, probe.height)
        if (shortSide > maxShortSide) {
            videoEffects.add(Presentation.createForShortSide(maxShortSide))
        }

        val mediaItem = MediaItem.fromUri(Uri.fromFile(File(inputPath)))
        val editedItem = EditedMediaItem.Builder(mediaItem)
            .setEffects(Effects(emptyList(), videoEffects))
            .build()
        val sequence = EditedMediaItemSequence.Builder(editedItem).build()
        val composition = Composition.Builder(sequence)
            .setHdrMode(Composition.HDR_MODE_TONE_MAP_HDR_TO_SDR_USING_MEDIACODEC)
            .build()

        val encoderFactory = DefaultEncoderFactory.Builder(context)
            .setRequestedVideoEncoderSettings(
                VideoEncoderSettings.Builder()
                    .setBitrate(targetVideoBps)
                    .build(),
            )
            .setEnableFallback(true)
            .build()

        val transformer = Transformer.Builder(context)
            .setVideoMimeType(MimeTypes.VIDEO_H264)
            .setAudioMimeType(MimeTypes.AUDIO_AAC)
            .setEncoderFactory(encoderFactory)
            .addListener(
                object : Transformer.Listener {
                    override fun onCompleted(
                        composition: Composition,
                        exportResult: ExportResult,
                    ) {
                        if (jobId != activeJobId) return
                        activeTransformer = null
                        ioExecutor.execute {
                            completeExport(
                                jobId = jobId,
                                outputPath = outputPath,
                                posterPath = posterPath,
                                fallbackProbe = probe,
                                maxBytes = maxBytes,
                            )
                        }
                    }

                    override fun onError(
                        composition: Composition,
                        exportResult: ExportResult,
                        exportException: ExportException,
                    ) {
                        if (jobId != activeJobId) return
                        activeTransformer = null
                        File(outputPath).delete()
                        finishOnMain(jobId) { r ->
                            r.error(
                                "TRANSCODE_FAILED",
                                exportException.message ?: "Failed to prepare video.",
                                null,
                            )
                        }
                    }
                },
            )
            .build()

        activeTransformer = transformer
        try {
            transformer.start(composition, outputPath)
        } catch (e: Exception) {
            activeTransformer = null
            File(outputPath).delete()
            finishOnMain(jobId) { r ->
                r.error("TRANSCODE_FAILED", e.message ?: "Failed to start video export.", null)
            }
        }
    }

    private fun completeExport(
        jobId: Long,
        outputPath: String,
        posterPath: String,
        fallbackProbe: VideoProbe,
        maxBytes: Long,
    ) {
        val outFile = File(outputPath)
        val sizeBytes = if (outFile.isFile) outFile.length() else 0L
        if (sizeBytes <= 0L) {
            outFile.delete()
            finishOnMain(jobId) { r ->
                r.error("TRANSCODE_FAILED", "Transcoded video file is empty.", null)
            }
            return
        }
        if (sizeBytes > maxBytes) {
            outFile.delete()
            finishOnMain(jobId) { r ->
                r.error(
                    "TOO_LARGE",
                    "Video exceeds the ${maxBytes / (1024 * 1024)} MB limit. Try a shorter clip.",
                    null,
                )
            }
            return
        }

        val posterFile = File(posterPath)
        val outProbe = try {
            probeAndExtractPoster(
                outputPath,
                if (posterFile.isFile && posterFile.length() > 0L) null else posterPath,
            )
        } catch (_: Exception) {
            fallbackProbe
        }

        val finalWidth = if (outProbe.width > 0) outProbe.width else fallbackProbe.width
        val finalHeight = if (outProbe.height > 0) outProbe.height else fallbackProbe.height
        val finalDuration = if (outProbe.durationMs > 0) outProbe.durationMs else fallbackProbe.durationMs
        val hasPoster = posterFile.isFile && posterFile.length() > 0L

        finishOnMain(jobId) { r ->
            r.success(
                mapOf(
                    "path" to outputPath,
                    "posterPath" to (if (hasPoster) posterPath else null),
                    "width" to finalWidth,
                    "height" to finalHeight,
                    "durationMs" to finalDuration,
                    "sizeBytes" to sizeBytes,
                ),
            )
        }
    }

    private fun handleCancel(result: MethodChannel.Result) {
        cancelActiveInternal()
        result.success(null)
    }

    private fun cancelActiveInternal() {
        activeJobId++
        activeTransformer?.cancel()
        activeTransformer = null
        activeOutputPath?.let { File(it).delete() }
        activeOutputPath = null
        val pending = pendingResult
        pendingResult = null
        pending?.error("CANCELLED", "Video preparation cancelled.", null)
    }

    private fun finishOnMain(jobId: Long, deliver: (MethodChannel.Result) -> Unit) {
        mainHandler.post {
            if (jobId != activeJobId) return@post
            val res = pendingResult ?: return@post
            pendingResult = null
            activeOutputPath = null
            deliver(res)
        }
    }

    private data class VideoProbe(
        val width: Int,
        val height: Int,
        val durationMs: Int,
    )

    private fun probeAndExtractPoster(videoPath: String, posterPath: String?): VideoProbe {
        val file = File(videoPath)
        require(file.isFile) { "Video file not found." }
        val retriever = MediaMetadataRetriever()
        try {
            retriever.setDataSource(videoPath)
            val rawW = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH)
                ?.toIntOrNull() ?: 0
            val rawH = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT)
                ?.toIntOrNull() ?: 0
            val rot = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_ROTATION)
                ?.toIntOrNull() ?: 0
            val durMs = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)
                ?.toLongOrNull()?.coerceIn(0L, Int.MAX_VALUE.toLong())?.toInt() ?: 0

            val rotated = rot == 90 || rot == 270
            val width = if (rotated) rawH else rawW
            val height = if (rotated) rawW else rawH

            if (posterPath != null) {
                extractPosterFrame(retriever, posterPath)
            }
            return VideoProbe(width = width, height = height, durationMs = durMs)
        } finally {
            try {
                retriever.release()
            } catch (_: Exception) {
            }
        }
    }

    private fun extractPosterFrame(retriever: MediaMetadataRetriever, posterPath: String) {
        val bitmap: Bitmap? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            retriever.getScaledFrameAtTime(
                0L,
                MediaMetadataRetriever.OPTION_CLOSEST_SYNC,
                POSTER_MAX_EDGE,
                POSTER_MAX_EDGE,
            )
        } else {
            val raw = retriever.getFrameAtTime(0L, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
            if (raw != null && max(raw.width, raw.height) > POSTER_MAX_EDGE) {
                val scale = POSTER_MAX_EDGE.toFloat() / max(raw.width, raw.height).toFloat()
                val scaled = Bitmap.createScaledBitmap(
                    raw,
                    max(1, (raw.width * scale).roundToInt()),
                    max(1, (raw.height * scale).roundToInt()),
                    true,
                )
                raw.recycle()
                scaled
            } else {
                raw
            }
        }
        if (bitmap == null) return
        try {
            val outFile = File(posterPath)
            outFile.parentFile?.mkdirs()
            FileOutputStream(outFile).use { fos ->
                bitmap.compress(Bitmap.CompressFormat.JPEG, 80, fos)
            }
        } finally {
            bitmap.recycle()
        }
    }

    private fun computeTargetVideoBitrate(durationMs: Int, maxBytes: Long): Int? {
        if (durationMs <= 0) return DEFAULT_VIDEO_BITRATE_BPS
        val durationSec = max(1.0, durationMs / 1000.0)
        // Reserve 8% for MP4 container overhead and VBR peaks.
        val budgetBits = (maxBytes * 0.92 * 8.0) / durationSec
        val availableVideoBps = budgetBits.toLong() - AUDIO_BITRATE_BPS
        if (availableVideoBps < MIN_VIDEO_BITRATE_BPS) {
            return null
        }
        return min(DEFAULT_VIDEO_BITRATE_BPS.toLong(), availableVideoBps).toInt()
    }

    private companion object {
        const val CHANNEL = "tycus/video"
        const val DEFAULT_MAX_SHORT_SIDE = 720
        const val DEFAULT_MAX_BYTES = 25L * 1024L * 1024L
        const val DEFAULT_VIDEO_BITRATE_BPS = 2_500_000
        const val MIN_VIDEO_BITRATE_BPS = 400_000L
        const val AUDIO_BITRATE_BPS = 128_000L
        const val POSTER_MAX_EDGE = 512
    }
}
