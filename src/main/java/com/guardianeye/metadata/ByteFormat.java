package com.guardianeye.metadata;

import java.util.Locale;

/** Formats byte counts for display. */
public final class ByteFormat {

    private ByteFormat() {
    }

    public static String of(long bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        }
        double kb = bytes / 1024.0;
        if (kb < 1024) {
            return String.format(Locale.ROOT, "%.1f KB", kb);
        }
        return String.format(Locale.ROOT, "%.2f MB", kb / 1024.0);
    }
}
