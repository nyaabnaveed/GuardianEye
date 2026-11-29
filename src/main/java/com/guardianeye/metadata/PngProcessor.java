package com.guardianeye.metadata;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/**
 * Lossless PNG metadata inspector and cleaner. Metadata chunks (text, EXIF, modification time)
 * are skipped while every image chunk is copied unchanged.
 */
final class PngProcessor {

    private record Chunk(String type, int start, int dataStart, int dataLen, int end) {
    }

    private record Structure(List<Chunk> chunks, int width, int height, int trailing) {
    }

    private static final Set<String> REMOVABLE = Set.of("tEXt", "zTXt", "iTXt", "eXIf", "tIME");
    private static final Set<String> SENSITIVE_KEYS = Set.of("author", "copyright", "description", "comment",
            "source", "disclaimer", "warning", "title");

    private PngProcessor() {
    }

    private static Structure parse(byte[] d) throws MalformedImageException {
        int n = d.length;
        List<Chunk> chunks = new ArrayList<>();
        int pos = 8;
        int width = 0;
        int height = 0;
        while (pos + 12 <= n) {
            long len = u32(d, pos);
            if (len < 0 || len > n - pos - 12L) {
                throw new MalformedImageException("The PNG file is truncated or has a damaged chunk.");
            }
            String type = new String(d, pos + 4, 4, StandardCharsets.ISO_8859_1);
            int end = pos + 12 + (int) len;
            chunks.add(new Chunk(type, pos, pos + 8, (int) len, end));
            if (type.equals("IHDR") && len >= 8) {
                width = (int) u32(d, pos + 8);
                height = (int) u32(d, pos + 12);
            }
            if (type.equals("IEND")) {
                return new Structure(chunks, width, height, n - end);
            }
            pos = end;
        }
        throw new MalformedImageException("The PNG file is incomplete (no end marker found).");
    }

    // ------------------------------------------------------------------ scan

    static ScanResult scan(byte[] d) throws MalformedImageException {
        Structure st = parse(d);
        List<MetadataEntry> entries = new ArrayList<>();
        List<String> containers = new ArrayList<>();
        int orientation = 0;

        for (Chunk c : st.chunks) {
            if (!REMOVABLE.contains(c.type)) {
                continue;
            }
            switch (c.type) {
                case "eXIf" -> {
                    containers.add("EXIF data (" + ByteFormat.of(c.end - c.start) + ")");
                    ExifParser.Result r = ExifParser.parse(d, c.dataStart, c.dataLen);
                    entries.addAll(r.entries());
                    if (r.orientation() > 0) {
                        orientation = r.orientation();
                    }
                }
                case "tIME" -> {
                    containers.add("Last-modified timestamp");
                    if (c.dataLen >= 7) {
                        entries.add(new MetadataEntry(MetadataCategory.DATE_TIME, "Last modified", String.format(
                                "%04d-%02d-%02d %02d:%02d:%02d", u16(d, c.dataStart), d[c.dataStart + 2] & 0xFF,
                                d[c.dataStart + 3] & 0xFF, d[c.dataStart + 4] & 0xFF, d[c.dataStart + 5] & 0xFF,
                                d[c.dataStart + 6] & 0xFF)));
                    }
                }
                default -> readText(d, c, entries, containers);
            }
        }
        if (st.trailing > 0) {
            containers.add("Extra data stored after the end of the image (" + ByteFormat.of(st.trailing) + ")");
        }
        return new ScanResult(st.width, st.height, List.copyOf(entries), List.copyOf(containers), orientation);
    }

    private static void readText(byte[] d, Chunk c, List<MetadataEntry> entries, List<String> containers) {
        int p = c.dataStart;
        int end = c.dataStart + c.dataLen;
        int nul = indexOf(d, (byte) 0, p, end);
        if (nul < 0) {
            containers.add("Text metadata");
            return;
        }
        String key = new String(d, p, nul - p, StandardCharsets.ISO_8859_1);
        String text;
        switch (c.type) {
            case "tEXt" -> text = new String(d, nul + 1, end - nul - 1, StandardCharsets.ISO_8859_1);
            case "zTXt" -> text = nul + 2 <= end
                    ? new String(inflate(d, nul + 2, end - nul - 2), StandardCharsets.ISO_8859_1) : "";
            default -> { // iTXt
                if (nul + 3 > end) {
                    containers.add("Text metadata: " + key);
                    return;
                }
                boolean compressed = d[nul + 1] == 1;
                int lang = indexOf(d, (byte) 0, nul + 3, end);
                int trans = lang < 0 ? -1 : indexOf(d, (byte) 0, lang + 1, end);
                if (trans < 0) {
                    containers.add("Text metadata: " + key);
                    return;
                }
                byte[] raw = compressed ? inflate(d, trans + 1, end - trans - 1)
                        : java.util.Arrays.copyOfRange(d, trans + 1, end);
                text = new String(raw, StandardCharsets.UTF_8);
            }
        }
        if (key.equals("XML:com.adobe.xmp")) {
            containers.add("XMP metadata (" + ByteFormat.of(c.end - c.start) + ")");
            entries.addAll(XmpReader.read(text));
            return;
        }
        containers.add("Text metadata: " + key);
        text = text.replace("\0", "").trim();
        if (text.isEmpty()) {
            return;
        }
        String lower = key.toLowerCase(java.util.Locale.ROOT);
        MetadataCategory cat = lower.equals("software") ? MetadataCategory.SOFTWARE
                : lower.contains("time") || lower.contains("date") ? MetadataCategory.DATE_TIME
                : MetadataCategory.OTHER;
        entries.add(new MetadataEntry(cat, key, text.length() > 300 ? text.substring(0, 300) + "…" : text,
                SENSITIVE_KEYS.contains(lower)));
    }

    // ------------------------------------------------------------------ clean

    static CleanResult clean(byte[] d, boolean keepOrientation) throws MalformedImageException {
        Structure st = parse(d);
        int orientation = keepOrientation ? scan(d).orientation() : 0;
        ByteArrayOutputStream out = new ByteArrayOutputStream(d.length);
        out.write(d, 0, 8);
        List<String> removed = new ArrayList<>();

        for (Chunk c : st.chunks) {
            if (REMOVABLE.contains(c.type)) {
                removed.add(switch (c.type) {
                    case "eXIf" -> "EXIF data (" + ByteFormat.of(c.end - c.start) + ")";
                    case "tIME" -> "Last-modified timestamp";
                    default -> "Text metadata (" + ByteFormat.of(c.end - c.start) + ")";
                });
                continue;
            }
            out.write(d, c.start, c.end - c.start);
            if (orientation > 0 && c.type.equals("IHDR")) {
                writeExif(out, orientation);
            }
        }
        if (st.trailing > 0) {
            removed.add("Extra data stored after the end of the image (" + ByteFormat.of(st.trailing) + ")");
        }
        return new CleanResult(out.toByteArray(), List.copyOf(removed));
    }

    private static void writeExif(ByteArrayOutputStream out, int orientation) {
        byte[] tiff = ExifParser.orientationOnlyTiff(orientation);
        byte[] type = {'e', 'X', 'I', 'f'};
        CRC32 crc = new CRC32();
        crc.update(type);
        crc.update(tiff);
        writeInt(out, tiff.length);
        out.write(type, 0, 4);
        out.write(tiff, 0, tiff.length);
        writeInt(out, crc.getValue());
    }

    // ------------------------------------------------------------------ helpers

    private static void writeInt(ByteArrayOutputStream out, long v) {
        out.write((int) (v >> 24) & 0xFF);
        out.write((int) (v >> 16) & 0xFF);
        out.write((int) (v >> 8) & 0xFF);
        out.write((int) v & 0xFF);
    }

    private static long u32(byte[] d, int p) {
        return ((long) (d[p] & 0xFF) << 24) | ((d[p + 1] & 0xFF) << 16) | ((d[p + 2] & 0xFF) << 8) | (d[p + 3] & 0xFF);
    }

    private static int u16(byte[] d, int p) {
        return ((d[p] & 0xFF) << 8) | (d[p + 1] & 0xFF);
    }

    private static int indexOf(byte[] d, byte b, int from, int to) {
        for (int i = from; i < to; i++) {
            if (d[i] == b) {
                return i;
            }
        }
        return -1;
    }

    /** Inflates compressed PNG text, capped at 64 KB so a decompression bomb cannot exhaust memory. */
    private static byte[] inflate(byte[] d, int off, int len) {
        Inflater inf = new Inflater();
        try {
            inf.setInput(d, off, len);
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            while (!inf.finished() && bos.size() < 65536) {
                int n = inf.inflate(buf);
                if (n == 0 && (inf.needsInput() || inf.needsDictionary())) {
                    break;
                }
                bos.write(buf, 0, n);
            }
            return bos.toByteArray();
        } catch (DataFormatException e) {
            return new byte[0];
        } finally {
            inf.end();
        }
    }
}
