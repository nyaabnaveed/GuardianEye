package com.guardianeye.metadata;

/** Image container formats GuardianEye can inspect and clean. */
public enum ImageFormat {
    JPEG("JPEG", "jpg"),
    PNG("PNG", "png");

    private final String label;
    private final String extension;

    ImageFormat(String label, String extension) {
        this.label = label;
        this.extension = extension;
    }

    public String label() {
        return label;
    }

    /** Preferred file extension (without the dot). */
    public String extension() {
        return extension;
    }

    /**
     * Detects the format from the file's first bytes ("magic numbers"), not from its name,
     * so a renamed file is still handled correctly.
     *
     * @return the format, or {@code null} when the file is not a supported image
     */
    public static ImageFormat detect(byte[] d) {
        if (d.length >= 3 && (d[0] & 0xFF) == 0xFF && (d[1] & 0xFF) == 0xD8 && (d[2] & 0xFF) == 0xFF) {
            return JPEG;
        }
        if (d.length >= 8 && (d[0] & 0xFF) == 0x89 && d[1] == 'P' && d[2] == 'N' && d[3] == 'G'
                && d[4] == 0x0D && d[5] == 0x0A && d[6] == 0x1A && d[7] == 0x0A) {
            return PNG;
        }
        return null;
    }
}
