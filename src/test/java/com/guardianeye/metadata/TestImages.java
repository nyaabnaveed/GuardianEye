package com.guardianeye.metadata;

import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.CRC32;
import java.util.zip.Deflater;
import javax.imageio.ImageIO;

/** Builds JPEG and PNG files that really contain metadata, for the tests. */
final class TestImages {

    static final String SECRET_MAKE = "TestCam";
    static final String SECRET_COMMENT = "secret comment";
    static final String SECRET_TRAILER = "TRAILING-SECRET";

    private TestImages() {
    }

    // ------------------------------------------------------------------ pixels

    static BufferedImage picture() {
        BufferedImage img = new BufferedImage(64, 48, BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < img.getHeight(); y++) {
            for (int x = 0; x < img.getWidth(); x++) {
                img.setRGB(x, y, ((x * 4) << 16) | ((y * 5) << 8) | ((x * y) & 0xFF));
            }
        }
        return img;
    }

    static byte[] plainJpeg() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ImageIO.write(picture(), "jpg", out);
        return out.toByteArray();
    }

    static byte[] plainPng() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ImageIO.write(picture(), "png", out);
        return out.toByteArray();
    }

    // ------------------------------------------------------------------ TIFF / EXIF

    record E(int tag, int type, int count, byte[] value) {
    }

    static E ascii(int tag, String s) {
        byte[] b = (s + "\0").getBytes(StandardCharsets.ISO_8859_1);
        return new E(tag, 2, b.length, b);
    }

    static E shortv(int tag, int v) {
        return new E(tag, 3, 1, new byte[]{(byte) (v >> 8), (byte) v});
    }

    static E rationals(int tag, long... numDen) {
        ByteBuffer bb = ByteBuffer.allocate(numDen.length * 4);
        for (long v : numDen) {
            bb.putInt((int) v);
        }
        return new E(tag, 5, numDen.length / 2, bb.array());
    }

    static E bytev(int tag, int v) {
        return new E(tag, 1, 1, new byte[]{(byte) v});
    }

    private static int tableSize(List<E> es) {
        return 2 + es.size() * 12 + 4;
    }

    private static int blobSize(List<E> es) {
        int n = 0;
        for (E e : es) {
            if (e.value.length > 4) {
                n += e.value.length + (e.value.length % 2);
            }
        }
        return n;
    }

    /** Big-endian TIFF with an IFD0, an Exif IFD and a GPS IFD. */
    static byte[] tiff(List<E> ifd0, List<E> exif, List<E> gps) {
        List<E> main = new ArrayList<>(ifd0);
        int ifd0Off = 8;
        int exifOff = ifd0Off + tableSize(main) + 2 * 12 /* two pointer entries */ + blobSize(main);
        main.add(new E(0x8769, 4, 1, ByteBuffer.allocate(4).putInt(exifOff).array()));
        int gpsOff = exifOff + tableSize(exif) + blobSize(exif);
        main.add(new E(0x8825, 4, 1, ByteBuffer.allocate(4).putInt(gpsOff).array()));
        main.sort((a, b) -> Integer.compare(a.tag, b.tag));
        // pointer entries were counted above, so recompute the Exif offset with the real list
        exifOff = ifd0Off + tableSize(main) + blobSize(main);
        gpsOff = exifOff + tableSize(exif) + blobSize(exif);
        main.removeIf(e -> e.tag == 0x8769 || e.tag == 0x8825);
        main.add(new E(0x8769, 4, 1, ByteBuffer.allocate(4).putInt(exifOff).array()));
        main.add(new E(0x8825, 4, 1, ByteBuffer.allocate(4).putInt(gpsOff).array()));
        main.sort((a, b) -> Integer.compare(a.tag, b.tag));

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(new byte[]{'M', 'M', 0, 42, 0, 0, 0, 8});
        writeIfd(out, main, ifd0Off);
        writeIfd(out, exif, exifOff);
        writeIfd(out, gps, gpsOff);
        return out.toByteArray();
    }

    private static void writeIfd(ByteArrayOutputStream out, List<E> es, int offset) {
        ByteBuffer table = ByteBuffer.allocate(tableSize(es));
        ByteArrayOutputStream blob = new ByteArrayOutputStream();
        int blobStart = offset + tableSize(es);
        table.putShort((short) es.size());
        for (E e : es) {
            table.putShort((short) e.tag).putShort((short) e.type).putInt(e.count);
            if (e.value.length <= 4) {
                byte[] v = new byte[4];
                System.arraycopy(e.value, 0, v, 0, e.value.length);
                table.put(v);
            } else {
                table.putInt(blobStart + blob.size());
                blob.writeBytes(e.value);
                if (e.value.length % 2 == 1) {
                    blob.write(0);
                }
            }
        }
        table.putInt(0);
        out.writeBytes(table.array());
        out.writeBytes(blob.toByteArray());
    }

    /** A realistic EXIF block: camera, software, dates, orientation and a GPS fix in Islamabad. */
    static byte[] sampleExif(int orientation) {
        List<E> ifd0 = List.of(
                ascii(0x010F, SECRET_MAKE),
                ascii(0x0110, "Model X100"),
                shortv(0x0112, orientation),
                ascii(0x0131, "PhotoEditor 9.1"),
                ascii(0x0132, "2024:03:09 18:45:10"),
                ascii(0x013B, "Jane Doe"));
        List<E> exif = List.of(
                rationals(0x829A, 1, 250),
                rationals(0x829D, 28, 10),
                shortv(0x8827, 400),
                ascii(0x9003, "2024:03:09 18:44:59"),
                rationals(0x920A, 425, 100),
                ascii(0xA434, "TestLens 35mm"));
        List<E> gps = List.of(
                ascii(0x0001, "N"),
                rationals(0x0002, 33, 1, 44, 1, 1769, 100),     // 33° 44' 17.69"
                ascii(0x0003, "E"),
                rationals(0x0004, 73, 1, 5, 1, 538, 10),         // 73° 5' 53.8"
                bytev(0x0005, 0),
                rationals(0x0006, 540, 1));
        return tiff(ifd0, exif, gps);
    }

    // ------------------------------------------------------------------ JPEG assembly

    private static byte[] app(int marker, byte[] payload) {
        int len = payload.length + 2;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0xFF);
        out.write(marker);
        out.write(len >> 8);
        out.write(len & 0xFF);
        out.writeBytes(payload);
        return out.toByteArray();
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] p : parts) {
            out.writeBytes(p);
        }
        return out.toByteArray();
    }

    private static byte[] ascii0(String s) {
        return (s + "\0").getBytes(StandardCharsets.ISO_8859_1);
    }

    /** JPEG carrying EXIF+GPS, XMP, IPTC, a comment, MPF and bytes after the end-of-image marker. */
    static byte[] jpegWithEverything(int orientation) throws IOException {
        byte[] plain = plainJpeg();
        // ImageIO writes SOI + JFIF APP0 first; insert our blocks right after the APP0 segment.
        int app0Len = ((plain[4] & 0xFF) << 8) | (plain[5] & 0xFF);
        int insertAt = 4 + app0Len;

        byte[] exif = app(0xE1, concat("Exif\0\0".getBytes(StandardCharsets.ISO_8859_1), sampleExif(orientation)));
        String xmp = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF><rdf:Description "
                + "xmp:CreatorTool=\"SecretEditor 3\" tiff:Make=\"XmpCam\"/></rdf:RDF></x:xmpmeta>";
        byte[] xmpSeg = app(0xE1, concat(ascii0("http://ns.adobe.com/xap/1.0/"), xmp.getBytes(StandardCharsets.UTF_8)));

        byte[] iim = concat(new byte[]{0x1C, 2, 80, 0, 5}, "Alice".getBytes(StandardCharsets.UTF_8));
        byte[] irb = concat("8BIM".getBytes(StandardCharsets.ISO_8859_1), new byte[]{0x04, 0x04, 0, 0},
                new byte[]{0, 0, 0, (byte) iim.length}, iim, new byte[]{(byte) (iim.length % 2)});
        byte[] iptc = app(0xED, concat(ascii0("Photoshop 3.0"), irb));

        byte[] comment = app(0xFE, SECRET_COMMENT.getBytes(StandardCharsets.UTF_8));
        byte[] mpf = app(0xE2, concat(ascii0("MPF"), new byte[]{1, 2, 3, 4}));
        byte[] trailer = SECRET_TRAILER.getBytes(StandardCharsets.UTF_8);

        return concat(java.util.Arrays.copyOfRange(plain, 0, insertAt), exif, xmpSeg, iptc, comment, mpf,
                java.util.Arrays.copyOfRange(plain, insertAt, plain.length), trailer);
    }

    // ------------------------------------------------------------------ PNG assembly

    private static byte[] chunk(String type, byte[] data) {
        CRC32 crc = new CRC32();
        byte[] t = type.getBytes(StandardCharsets.ISO_8859_1);
        crc.update(t);
        crc.update(data);
        ByteBuffer bb = ByteBuffer.allocate(12 + data.length);
        bb.putInt(data.length).put(t).put(data).putInt((int) crc.getValue());
        return bb.array();
    }

    /** PNG with tEXt, zTXt, tIME and eXIf chunks inserted after IHDR. */
    static byte[] pngWithEverything(int orientation) throws IOException {
        byte[] plain = plainPng();
        int ihdrEnd = 8 + 12 + 13; // signature + IHDR chunk
        byte[] text = chunk("tEXt", concat(ascii0("Author"), "Jane Doe".getBytes(StandardCharsets.ISO_8859_1)));

        Deflater def = new Deflater();
        byte[] src = "hidden description".getBytes(StandardCharsets.ISO_8859_1);
        def.setInput(src);
        def.finish();
        byte[] buf = new byte[256];
        int n = def.deflate(buf);
        def.end();
        byte[] ztxt = chunk("zTXt", concat(ascii0("Description"), new byte[]{0}, java.util.Arrays.copyOf(buf, n)));

        byte[] time = chunk("tIME", new byte[]{0x07, (byte) 0xE8, 3, 9, 18, 45, 10});
        byte[] exif = chunk("eXIf", sampleExif(orientation));
        return concat(java.util.Arrays.copyOfRange(plain, 0, ihdrEnd), text, ztxt, time, exif,
                java.util.Arrays.copyOfRange(plain, ihdrEnd, plain.length));
    }

    static boolean contains(byte[] haystack, String needle) {
        byte[] n = needle.getBytes(StandardCharsets.ISO_8859_1);
        outer:
        for (int i = 0; i <= haystack.length - n.length; i++) {
            for (int j = 0; j < n.length; j++) {
                if (haystack[i + j] != n[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }
}
