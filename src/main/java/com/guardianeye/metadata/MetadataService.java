package com.guardianeye.metadata;

import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Locale;

/**
 * Public entry point of the metadata module: inspects images and writes cleaned copies.
 * Everything happens locally; the original file is only touched when the caller explicitly
 * passes the same path as source and target.
 */
public final class MetadataService {

    /** Largest file we will load into memory. */
    public static final long MAX_FILE_BYTES = 100L * 1024 * 1024;

    // ------------------------------------------------------------------ inspect

    public MetadataReport inspect(Path file) throws IOException, UnsupportedImageException, MalformedImageException {
        byte[] data = read(file);
        return inspect(data, file.getFileName().toString());
    }

    MetadataReport inspect(byte[] data, String fileName) throws UnsupportedImageException, MalformedImageException {
        ImageFormat format = requireFormat(data, fileName);
        ScanResult r = scan(format, data);
        return new MetadataReport(format, fileName, data.length, r.width(), r.height(), r.entries(),
                r.containers(), r.orientation());
    }

    // ------------------------------------------------------------------ clean

    /**
     * Writes a metadata-free copy of {@code source} to {@code target} and verifies the result.
     *
     * @param keepOrientation keep only the EXIF orientation tag so the photo is not displayed rotated
     */
    public CleanSummary clean(Path source, Path target, boolean keepOrientation)
            throws IOException, UnsupportedImageException, MalformedImageException {
        byte[] data = read(source);
        CleanResult result = cleanBytes(data, source.getFileName().toString(), keepOrientation);

        Path dir = target.toAbsolutePath().getParent();
        if (dir == null || !Files.isDirectory(dir)) {
            throw new IOException("The destination folder does not exist.");
        }
        Path tmp = Files.createTempFile(dir, ".guardianeye-", ".tmp");
        try {
            Files.write(tmp, result.data());
            try {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(tmp);
        }
        return new CleanSummary(target, data.length, result.data().length, result.removed(), keepOrientation);
    }

    /** Cleans in memory and verifies the output by scanning it again. */
    CleanResult cleanBytes(byte[] data, String fileName, boolean keepOrientation)
            throws UnsupportedImageException, MalformedImageException {
        ImageFormat format = requireFormat(data, fileName);
        CleanResult result = switch (format) {
            case JPEG -> JpegProcessor.clean(data, keepOrientation);
            case PNG -> PngProcessor.clean(data, keepOrientation);
        };
        verify(format, result.data(), keepOrientation);
        return result;
    }

    /** Re-reads the cleaned bytes and refuses to continue when anything but the allowed data remains. */
    private void verify(ImageFormat format, byte[] cleaned, boolean keepOrientation) throws MalformedImageException {
        ScanResult check = scan(format, cleaned);
        boolean onlyOrientation = check.entries().stream().allMatch(e -> e.name().equals("Orientation"));
        boolean onlyExifBlock = check.containers().stream().allMatch(c -> c.startsWith("EXIF data"));
        boolean clean = keepOrientation
                ? onlyOrientation && onlyExifBlock
                : check.entries().isEmpty() && check.containers().isEmpty();
        if (!clean) {
            throw new IllegalStateException("Verification failed: metadata is still present in the cleaned image. "
                    + "No file was written.");
        }
    }

    // ------------------------------------------------------------------ helpers

    /** Suggested file name for the cleaned copy, e.g. {@code holiday-clean.jpg}. */
    public static String suggestedName(Path source, ImageFormat format) {
        String name = source.getFileName().toString();
        int dot = name.lastIndexOf('.');
        String base = dot > 0 ? name.substring(0, dot) : name;
        String ext = dot > 0 && dot < name.length() - 1 ? name.substring(dot + 1).toLowerCase(Locale.ROOT)
                : format.extension();
        return base + "-clean." + ext;
    }

    private static ScanResult scan(ImageFormat format, byte[] data) throws MalformedImageException {
        return switch (format) {
            case JPEG -> JpegProcessor.scan(data);
            case PNG -> PngProcessor.scan(data);
        };
    }

    private static ImageFormat requireFormat(byte[] data, String fileName) throws UnsupportedImageException {
        ImageFormat format = ImageFormat.detect(data);
        if (format == null) {
            throw new UnsupportedImageException("\"" + fileName + "\" is not a JPEG or PNG image. "
                    + "GuardianEye currently supports JPEG (.jpg, .jpeg) and PNG (.png) files.");
        }
        return format;
    }

    private static byte[] read(Path file) throws IOException {
        if (!Files.isRegularFile(file)) {
            throw new IOException("The selected file could not be found.");
        }
        long size = Files.size(file);
        if (size == 0) {
            throw new IOException("The selected file is empty.");
        }
        if (size > MAX_FILE_BYTES) {
            throw new IOException("The file is too large (" + ByteFormat.of(size) + "). The limit is "
                    + ByteFormat.of(MAX_FILE_BYTES) + ".");
        }
        return Files.readAllBytes(file);
    }
}
