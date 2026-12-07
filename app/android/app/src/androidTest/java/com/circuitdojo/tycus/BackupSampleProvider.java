package com.circuitdojo.tycus;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.pm.PackageManager;
import android.content.res.AssetFileDescriptor;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.Binder;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/** Test-APK provider serving backup-import fixtures to the signed test app. */
public class BackupSampleProvider extends ContentProvider {
    public static final int VALID_SIZE_BYTES = 128 * 1024;
    public static final int OVERSIZE_STREAM_BYTES = 2 * 1024 * 1024;

    public static final String METHOD_RESET = "reset";
    public static final String METHOD_STATS = "stats";
    public static final String METHOD_AWAIT_CANCELLABLE_STARTED = "awaitCancellableStarted";
    public static final String EXTRA_OPEN_COUNT = "openCount";
    public static final String EXTRA_SIZE_COLUMN_REQUESTED = "sizeColumnRequested";
    public static final String EXTRA_BYTES_EMITTED = "bytesEmitted";
    public static final String EXTRA_STARTED = "started";

    private static final AtomicInteger openCount = new AtomicInteger(0);
    private static final AtomicInteger sizeColumnRequested = new AtomicInteger(0);
    private static final AtomicLong bytesEmitted = new AtomicLong(0);
    private static volatile CountDownLatch cancellableStarted = new CountDownLatch(1);

    private static void resetState() {
        openCount.set(0);
        sizeColumnRequested.set(0);
        bytesEmitted.set(0);
        cancellableStarted = new CountDownLatch(1);
    }

    @Override
    public Bundle call(String method, String arg, Bundle extras) {
        checkCaller();
        if (METHOD_RESET.equals(method)) {
            resetState();
            return new Bundle();
        }
        if (METHOD_STATS.equals(method)) {
            Bundle out = new Bundle();
            out.putInt(EXTRA_OPEN_COUNT, openCount.get());
            out.putInt(EXTRA_SIZE_COLUMN_REQUESTED, sizeColumnRequested.get());
            out.putLong(EXTRA_BYTES_EMITTED, bytesEmitted.get());
            return out;
        }
        if (METHOD_AWAIT_CANCELLABLE_STARTED.equals(method)) {
            long timeoutMs = arg != null ? Long.parseLong(arg) : 5_000L;
            boolean started = false;
            try {
                started = cancellableStarted.await(timeoutMs, TimeUnit.MILLISECONDS);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            Bundle out = new Bundle();
            out.putBoolean(EXTRA_STARTED, started);
            return out;
        }
        throw new UnsupportedOperationException("Unknown method: " + method);
    }

    private void checkCaller() {
        if (getContext().getPackageManager().checkSignatures(Binder.getCallingUid(), Process.myUid())
                != PackageManager.SIGNATURE_MATCH) {
            throw new SecurityException();
        }
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public String getType(Uri uri) {
        return "application/octet-stream";
    }

    @Override
    public Cursor query(
            Uri uri,
            String[] projection,
            String selection,
            String[] selectionArgs,
            String sortOrder
    ) {
        checkCaller();
        String[] cols = projection != null
                ? projection
                : new String[] {OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE};
        for (String col : cols) {
            if (OpenableColumns.SIZE.equals(col)) {
                sizeColumnRequested.incrementAndGet();
            }
        }
        String seg = uri.getLastPathSegment();
        String name;
        Long reportedSize;
        if ("valid".equals(seg)) {
            name = "../nested/phone-backup.tycus";
            reportedSize = 1L; // Forged tiny size; actual stream is VALID_SIZE_BYTES.
        } else if ("oversize-forged".equals(seg)) {
            name = "huge.tycus";
            reportedSize = 16L; // Forged tiny size; actual stream exceeds limit.
        } else if ("oversize-null-size".equals(seg)) {
            name = "nosize.tycus";
            reportedSize = null;
        } else if ("stalled".equals(seg)) {
            name = "stalled.tycus";
            reportedSize = 64L;
        } else if ("cancellable".equals(seg)) {
            name = "slow.tycus";
            reportedSize = 64L;
        } else {
            return null;
        }

        MatrixCursor cursor = new MatrixCursor(cols, 1);
        Object[] row = new Object[cols.length];
        for (int i = 0; i < cols.length; i++) {
            if (OpenableColumns.DISPLAY_NAME.equals(cols[i])) {
                row[i] = name;
            } else if (OpenableColumns.SIZE.equals(cols[i])) {
                row[i] = reportedSize;
            }
        }
        cursor.addRow(row);
        return cursor;
    }

    @Override
    public AssetFileDescriptor openAssetFile(Uri uri, String mode) throws FileNotFoundException {
        checkCaller();
        if (!"r".equals(mode)) {
            throw new SecurityException();
        }
        openCount.incrementAndGet();
        String seg = uri.getLastPathSegment();
        try {
            if ("valid".equals(seg)) {
                return openGeneratedFile(VALID_SIZE_BYTES);
            }
            if ("oversize-forged".equals(seg) || "oversize-null-size".equals(seg)) {
                return openStreamingPipe(OVERSIZE_STREAM_BYTES);
            }
            if ("stalled".equals(seg)) {
                return openStalledPipe(15_000L, false);
            }
            if ("cancellable".equals(seg)) {
                return openStalledPipe(15_000L, true);
            }
            throw new FileNotFoundException("Unknown backup fixture: " + seg);
        } catch (IOException e) {
            throw new FileNotFoundException(e.toString());
        }
    }

    private AssetFileDescriptor openGeneratedFile(int length) throws IOException {
        File file = File.createTempFile("backup-test", ".data", getContext().getCacheDir());
        try {
            try (FileOutputStream out = new FileOutputStream(file)) {
                byte[] chunk = new byte[16 * 1024];
                int written = 0;
                while (written < length) {
                    int n = Math.min(chunk.length, length - written);
                    for (int i = 0; i < n; i++) {
                        chunk[i] = (byte) ((written + i) & 0xFF);
                    }
                    out.write(chunk, 0, n);
                    written += n;
                }
            }
            ParcelFileDescriptor fd = ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY);
            return new AssetFileDescriptor(fd, 0, AssetFileDescriptor.UNKNOWN_LENGTH);
        } finally {
            file.delete();
        }
    }

    private AssetFileDescriptor openStreamingPipe(int totalBytes) throws IOException {
        ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
        Thread writer = new Thread(() -> {
            byte[] chunk = new byte[16 * 1024];
            for (int i = 0; i < chunk.length; i++) {
                chunk[i] = (byte) (i & 0xFF);
            }
            try (OutputStream out = new ParcelFileDescriptor.AutoCloseOutputStream(pipe[1])) {
                int remaining = totalBytes;
                while (remaining > 0) {
                    int n = Math.min(chunk.length, remaining);
                    out.write(chunk, 0, n);
                    bytesEmitted.addAndGet(n);
                    remaining -= n;
                }
            } catch (IOException ignored) {
                // Expected when reader aborts on size limit and closes pipe[0].
            }
        }, "backup-test-writer");
        writer.setDaemon(true);
        writer.start();
        return new AssetFileDescriptor(pipe[0], 0, AssetFileDescriptor.UNKNOWN_LENGTH);
    }

    private AssetFileDescriptor openStalledPipe(long holdMs, boolean writeHeaderAndSignal) throws IOException {
        ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
        if (writeHeaderAndSignal) {
            Thread writer = new Thread(() -> {
                try (OutputStream out = new ParcelFileDescriptor.AutoCloseOutputStream(pipe[1])) {
                    out.write(new byte[] {1, 2, 3, 4, 5, 6, 7, 8});
                    out.flush();
                    cancellableStarted.countDown();
                    Thread.sleep(holdMs);
                } catch (IOException | InterruptedException ignored) {
                }
            }, "backup-test-stalled");
            writer.setDaemon(true);
            writer.start();
        } else {
            new Handler(Looper.getMainLooper()).postDelayed(() -> {
                try {
                    pipe[1].close();
                } catch (IOException ignored) {
                }
            }, holdMs);
        }
        return new AssetFileDescriptor(pipe[0], 0, AssetFileDescriptor.UNKNOWN_LENGTH);
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException();
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException();
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException();
    }
}
