package com.guardianeye.metadata;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Optional;
import javax.imageio.ImageIO;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MetadataServiceTest {

    private final MetadataService service = new MetadataService();

    private static Optional<MetadataEntry> find(MetadataReport r, String name) {
        return r.entries().stream().filter(e -> e.name().equals(name)).findFirst();
    }

    private static void assertSamePixels(byte[] a, byte[] b) throws IOException {
        BufferedImage x = ImageIO.read(new ByteArrayInputStream(a));
        BufferedImage y = ImageIO.read(new ByteArrayInputStream(b));
        assertNotNull(x);
        assertNotNull(y);
        assertEquals(x.getWidth(), y.getWidth());
        assertEquals(x.getHeight(), y.getHeight());
        for (int j = 0; j < x.getHeight(); j++) {
            for (int i = 0; i < x.getWidth(); i++) {
                assertEquals(x.getRGB(i, j), y.getRGB(i, j), "pixel differs at " + i + "," + j);
            }
        }
    }

    // ------------------------------------------------------------------ JPEG

    @Test
    void inspectsJpegExifGpsAndOtherBlocks() throws Exception {
        MetadataReport r = service.inspect(TestImages.jpegWithEverything(1), "photo.jpg");

        assertEquals(ImageFormat.JPEG, r.format());
        assertEquals(64, r.width());
        assertEquals(48, r.height());
        assertTrue(r.hasMetadata());
        assertTrue(r.hasGps());

        assertEquals("TestCam", find(r, "Camera make").orElseThrow().value());
        assertEquals("Model X100", find(r, "Camera model").orElseThrow().value());
        assertEquals("PhotoEditor 9.1", find(r, "Software").orElseThrow().value());
        assertEquals("2024-03-09 18:44:59", find(r, "Date taken").orElseThrow().value());
        assertEquals("1/250 s", find(r, "Exposure time").orElseThrow().value());
        assertEquals("f/2.8", find(r, "Aperture").orElseThrow().value());
        assertEquals("4.25 mm", find(r, "Focal length").orElseThrow().value());
        assertEquals("TestLens 35mm", find(r, "Lens model").orElseThrow().value());

        String coords = find(r, "Coordinates").orElseThrow().value();
        String[] parts = coords.split(", ");
        assertEquals(33.738247, Double.parseDouble(parts[0]), 0.0001);
        assertEquals(73.098278, Double.parseDouble(parts[1]), 0.0001);
        assertTrue(find(r, "Latitude").orElseThrow().sensitive());
        assertEquals("540 m above sea level", find(r, "Altitude").orElseThrow().value());

        assertEquals("SecretEditor 3", find(r, "Creator tool (XMP)").orElseThrow().value());
        assertEquals("Alice", find(r, "Photographer (IPTC)").orElseThrow().value());
        assertEquals("secret comment", find(r, "JPEG comment").orElseThrow().value());

        String all = String.join("|", r.containers());
        assertTrue(all.contains("EXIF data"), all);
        assertTrue(all.contains("XMP metadata"), all);
        assertTrue(all.contains("IPTC"), all);
        assertTrue(all.contains("JPEG comment"), all);
        assertTrue(all.contains("Multi-picture"), all);
        assertTrue(all.contains("Extra data stored after the end"), all);
    }

    @Test
    void cleaningRemovesEverythingAndKeepsPixelsIdentical() throws Exception {
        byte[] src = TestImages.jpegWithEverything(1);
        CleanResult cleaned = service.cleanBytes(src, "photo.jpg", false);
        byte[] out = cleaned.data();

        // Nothing identifying survives in the raw bytes.
        for (String secret : new String[]{TestImages.SECRET_MAKE, TestImages.SECRET_COMMENT,
                TestImages.SECRET_TRAILER, "Exif", "SecretEditor", "XmpCam", "Alice", "Photoshop", "MPF",
                "Jane Doe", "PhotoEditor"}) {
            assertFalse(TestImages.contains(out, secret), "still contains: " + secret);
        }
        // Re-inspecting finds nothing.
        MetadataReport after = service.inspect(out, "clean.jpg");
        assertFalse(after.hasMetadata(), after.containers().toString());
        assertTrue(after.entries().isEmpty());
        assertFalse(cleaned.removed().isEmpty());

        // The image still decodes, and every pixel is identical: nothing was re-encoded.
        assertSamePixels(src, out);
        assertTrue(out.length < src.length);
    }

    @Test
    void keepOrientationPreservesOnlyThatTag() throws Exception {
        byte[] src = TestImages.jpegWithEverything(6);
        byte[] out = service.cleanBytes(src, "photo.jpg", true).data();

        MetadataReport after = service.inspect(out, "clean.jpg");
        assertEquals(6, after.orientation());
        assertEquals(1, after.entries().size());
        assertEquals("Orientation", after.entries().get(0).name());
        assertFalse(after.hasGps());
        assertFalse(TestImages.contains(out, TestImages.SECRET_MAKE));
        assertFalse(TestImages.contains(out, TestImages.SECRET_TRAILER));
        assertSamePixels(src, out);
    }

    @Test
    void jpegWithoutMetadataReportsNone() throws Exception {
        MetadataReport r = service.inspect(TestImages.plainJpeg(), "plain.jpg");
        assertFalse(r.hasMetadata());
        assertFalse(r.hasGps());
        assertEquals(64, r.width());
    }

    @Test
    void truncatedJpegIsRejectedCleanly() throws Exception {
        byte[] src = TestImages.jpegWithEverything(1);
        byte[] cut = Arrays.copyOf(src, 150);
        assertThrows(MalformedImageException.class, () -> service.inspect(cut, "broken.jpg"));
    }

    @Test
    void garbageEverywhereNeverCrashesTheScanner() throws Exception {
        byte[] src = TestImages.jpegWithEverything(1);
        java.util.Random rnd = new java.util.Random(42);
        for (int i = 0; i < 300; i++) {
            byte[] mutated = src.clone();
            for (int k = 0; k < 8; k++) {
                mutated[rnd.nextInt(Math.min(mutated.length, 700))] = (byte) rnd.nextInt(256);
            }
            try {
                service.inspect(mutated, "fuzz.jpg");
            } catch (MalformedImageException | UnsupportedImageException expected) {
                // fine: a clean, typed rejection
            }
        }
    }

    // ------------------------------------------------------------------ PNG

    @Test
    void inspectsAndCleansPng() throws Exception {
        byte[] src = TestImages.pngWithEverything(1);
        MetadataReport r = service.inspect(src, "shot.png");

        assertEquals(ImageFormat.PNG, r.format());
        assertEquals(64, r.width());
        assertEquals("Jane Doe", find(r, "Author").orElseThrow().value());
        assertEquals("hidden description", find(r, "Description").orElseThrow().value());
        assertEquals("2024-03-09 18:45:10", find(r, "Last modified").orElseThrow().value());
        assertEquals("TestCam", find(r, "Camera make").orElseThrow().value());
        assertTrue(r.hasGps());

        byte[] out = service.cleanBytes(src, "shot.png", false).data();
        assertFalse(service.inspect(out, "clean.png").hasMetadata());
        assertFalse(TestImages.contains(out, "Jane Doe"));
        assertFalse(TestImages.contains(out, "TestCam"));
        assertFalse(TestImages.contains(out, "eXIf"));
        assertSamePixels(src, out);
    }

    // ------------------------------------------------------------------ errors and files

    @Test
    void nonImageFilesAreRejectedWithAClearMessage() {
        byte[] text = "just some text".getBytes(StandardCharsets.UTF_8);
        UnsupportedImageException e = assertThrows(UnsupportedImageException.class,
                () -> service.inspect(text, "notes.jpg"));
        assertTrue(e.getMessage().contains("not a JPEG or PNG"));
    }

    @Test
    void formatIsDetectedFromContentNotFileName() throws Exception {
        MetadataReport r = service.inspect(TestImages.plainPng(), "actually-a-png.jpg");
        assertEquals(ImageFormat.PNG, r.format());
    }

    @Test
    void cleanWritesNewFileAndLeavesOriginalUntouched(@TempDir Path dir) throws Exception {
        Path source = dir.resolve("holiday.jpg");
        byte[] original = TestImages.jpegWithEverything(1);
        Files.write(source, original);
        Path target = dir.resolve(MetadataService.suggestedName(source, ImageFormat.JPEG));
        assertEquals("holiday-clean.jpg", target.getFileName().toString());

        CleanSummary summary = service.clean(source, target, false);

        assertArrayEquals(original, Files.readAllBytes(source), "the original must not change");
        assertTrue(Files.exists(target));
        assertEquals(Files.size(target), summary.cleanedSize());
        assertFalse(service.inspect(target).hasMetadata());
        try (var files = Files.list(dir)) {
            assertEquals(2, files.count(), "no temporary files may be left behind");
        }
    }

    @Test
    void overwritingTheOriginalOnlyHappensWhenTargetEqualsSource(@TempDir Path dir) throws Exception {
        Path source = dir.resolve("pic.jpg");
        Files.write(source, TestImages.jpegWithEverything(1));
        service.clean(source, source, false);
        assertFalse(service.inspect(source).hasMetadata());
    }

    @Test
    void missingOrEmptyFilesGiveFriendlyErrors(@TempDir Path dir) throws Exception {
        assertThrows(IOException.class, () -> service.inspect(dir.resolve("nope.jpg")));
        Path empty = dir.resolve("empty.jpg");
        Files.write(empty, new byte[0]);
        assertThrows(IOException.class, () -> service.inspect(empty));
    }
}
