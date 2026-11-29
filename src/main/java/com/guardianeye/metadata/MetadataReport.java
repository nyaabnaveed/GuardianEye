package com.guardianeye.metadata;

import java.util.List;

/**
 * Result of inspecting an image.
 *
 * @param format       detected container format
 * @param fileName     file name (no directory)
 * @param fileSize     size in bytes
 * @param width        pixel width, or 0 when unknown
 * @param height       pixel height, or 0 when unknown
 * @param entries      readable metadata fields
 * @param containers   human readable list of removable data blocks (EXIF, XMP, thumbnails, trailing data ...)
 * @param orientation  EXIF orientation value (1-8), or 0 when absent
 */
public record MetadataReport(ImageFormat format, String fileName, long fileSize, int width, int height,
                             List<MetadataEntry> entries, List<String> containers, int orientation) {

    /** True when there is anything GuardianEye can remove from this file. */
    public boolean hasMetadata() {
        return !entries.isEmpty() || !containers.isEmpty();
    }

    /** True when the image carries GPS location fields. */
    public boolean hasGps() {
        return entries.stream().anyMatch(e -> e.category() == MetadataCategory.GPS);
    }
}
