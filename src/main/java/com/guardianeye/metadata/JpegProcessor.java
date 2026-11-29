package com.guardianeye.metadata;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Lossless JPEG metadata inspector and cleaner.
 *
 * <p>The cleaner works on the file's marker segments: metadata segments are simply not copied to
 * the output, and the compressed image data is copied byte for byte. The picture is therefore
 * never re-encoded, so quality is unchanged.</p>
 *
 * <p>Removed: EXIF, XMP, IPTC/Photoshop, comments, MPF, JFIF/JFXX thumbnails, all other application
 * segments and any data stored after the end-of-image marker. Kept: the segments needed to display
 * the picture correctly (JFIF header, Adobe colour-transform marker, ICC colour profile).</p>
 */
final class JpegProcessor {

    private enum Kind { KEEP, EXIF, XMP, XMP_EXT, IPTC, COMMENT, MPF, JFXX, JFIF_THUMB, OTHER_APP }

    /** One piece of the file. {@code marker == 0} means entropy-coded image data. */
    private record Seg(int marker, int start, int payload, int end) {
    }

    private record Structure(List<Seg> segs, int width, int height, int trailing, boolean complete) {
    }

    private JpegProcessor() {
    }

    // ------------------------------------------------------------------ structure

    private static Structure parse(byte[] d) throws MalformedImageException {
        int n = d.length;
        List<Seg> segs = new ArrayList<>();
        if (n < 4 || u8(d, 0) != 0xFF || u8(d, 1) != 0xD8) {
            throw new MalformedImageException("The file does not start like a valid JPEG image.");
        }
        segs.add(new Seg(0xD8, 0, 2, 2));
        int pos = 2;
        int width = 0;
        int height = 0;
        int trailing = 0;
        boolean complete = false;

        while (pos < n) {
            if (u8(d, pos) != 0xFF) {
                throw new MalformedImageException("The JPEG structure is damaged near byte " + pos + ".");
            }
            int markerStart = pos;
            while (pos < n && u8(d, pos) == 0xFF) {
                pos++; // skip fill bytes
            }
            if (pos >= n) {
                break;
            }
            int m = u8(d, pos++);
            if (m == 0xD9) {
                segs.add(new Seg(0xD9, markerStart, pos, pos));
                trailing = n - pos;
                complete = true;
                break;
            }
            if (m == 0x00) {
                throw new MalformedImageException("The JPEG structure is damaged near byte " + pos + ".");
            }
            if (m == 0x01 || (m >= 0xD0 && m <= 0xD8)) {
                segs.add(new Seg(m, markerStart, pos, pos));
                continue;
            }
            if (pos + 2 > n) {
                throw new MalformedImageException("The JPEG file is truncated.");
            }
            int len = (u8(d, pos) << 8) | u8(d, pos + 1);
            if (len < 2 || pos + len > n) {
                throw new MalformedImageException("The JPEG file is truncated or has a damaged segment.");
            }
            int payload = pos + 2;
            int end = pos + len;
            segs.add(new Seg(m, markerStart, payload, end));
            if (isSof(m) && end - payload >= 5 && width == 0) {
                height = (u8(d, payload + 1) << 8) | u8(d, payload + 2);
                width = (u8(d, payload + 3) << 8) | u8(d, payload + 4);
            }
            pos = end;

            if (m == 0xDA) {
                int dataStart = pos;
                while (pos < n) {
                    if (u8(d, pos) == 0xFF) {
                        if (pos + 1 >= n) {
                            pos = n;
                            break;
                        }
                        int next = u8(d, pos + 1);
                        if (next == 0x00 || (next >= 0xD0 && next <= 0xD7)) {
                            pos += 2;
                            continue;
                        }
                        if (next == 0xFF) {
                            pos++;
                            continue;
                        }
                        break; // a real marker follows
                    }
                    pos++;
                }
                segs.add(new Seg(0, dataStart, dataStart, pos));
            }
        }
        return new Structure(segs, width, height, trailing, complete);
    }

    private static boolean isSof(int m) {
        return m >= 0xC0 && m <= 0xCF && m != 0xC4 && m != 0xC8 && m != 0xCC;
    }

    private static Kind classify(byte[] d, Seg s) {
        int m = s.marker;
        int p = s.payload;
        int len = s.end - s.payload;
        switch (m) {
            case 0xE0:
                if (starts(d, p, len, "JFXX\0")) {
                    return Kind.JFXX;
                }
                if (starts(d, p, len, "JFIF\0")) {
                    return len >= 14 && u8(d, p + 12) * u8(d, p + 13) != 0 ? Kind.JFIF_THUMB : Kind.KEEP;
                }
                return Kind.OTHER_APP;
            case 0xE1:
                if (starts(d, p, len, "Exif\0\0")) {
                    return Kind.EXIF;
                }
                if (starts(d, p, len, "http://ns.adobe.com/xap/1.0/\0")) {
                    return Kind.XMP;
                }
                if (starts(d, p, len, "http://ns.adobe.com/xmp/extension/\0")) {
                    return Kind.XMP_EXT;
                }
                return Kind.OTHER_APP;
            case 0xE2:
                if (starts(d, p, len, "ICC_PROFILE\0")) {
                    return Kind.KEEP;
                }
                return starts(d, p, len, "MPF\0") ? Kind.MPF : Kind.OTHER_APP;
            case 0xED:
                return starts(d, p, len, "Photoshop 3.0\0") ? Kind.IPTC : Kind.OTHER_APP;
            case 0xEE:
                return starts(d, p, len, "Adobe") ? Kind.KEEP : Kind.OTHER_APP;
            case 0xFE:
                return Kind.COMMENT;
            default:
                return m >= 0xE0 && m <= 0xEF ? Kind.OTHER_APP : Kind.KEEP;
        }
    }

    private static String describe(Kind kind, Seg s) {
        String size = " (" + ByteFormat.of(s.end - s.start) + ")";
        return switch (kind) {
            case EXIF -> "EXIF data" + size;
            case XMP -> "XMP metadata" + size;
            case XMP_EXT -> "Extended XMP metadata" + size;
            case IPTC -> "IPTC / Photoshop data" + size;
            case COMMENT -> "JPEG comment" + size;
            case MPF -> "Multi-picture data, may embed extra images" + size;
            case JFXX -> "JFIF extension thumbnail" + size;
            case JFIF_THUMB -> "JFIF embedded thumbnail";
            case OTHER_APP -> "Application data block APP" + (s.marker - 0xE0) + size;
            case KEEP -> "";
        };
    }

    // ------------------------------------------------------------------ scan

    static ScanResult scan(byte[] d) throws MalformedImageException {
        Structure st = parse(d);
        List<MetadataEntry> entries = new ArrayList<>();
        List<String> containers = new ArrayList<>();
        int orientation = 0;

        for (Seg s : st.segs) {
            if (s.marker == 0) {
                continue;
            }
            Kind kind = classify(d, s);
            if (kind == Kind.KEEP) {
                continue;
            }
            containers.add(describe(kind, s));
            int len = s.end - s.payload;
            switch (kind) {
                case EXIF -> {
                    ExifParser.Result r = ExifParser.parse(d, s.payload + 6, len - 6);
                    entries.addAll(r.entries());
                    if (r.orientation() > 0) {
                        orientation = r.orientation();
                    }
                    if (r.hasThumbnail()) {
                        containers.add("Embedded preview thumbnail (inside EXIF)");
                    }
                }
                case XMP -> entries.addAll(XmpReader.read(
                        new String(d, s.payload + 29, Math.max(0, len - 29), StandardCharsets.UTF_8)));
                case IPTC -> entries.addAll(IptcReader.read(d, s.payload, s.end));
                case COMMENT -> {
                    String text = new String(d, s.payload, len, StandardCharsets.UTF_8).replace("\0", "").trim();
                    if (!text.isEmpty()) {
                        entries.add(new MetadataEntry(MetadataCategory.OTHER, "JPEG comment",
                                text.length() > 300 ? text.substring(0, 300) + "…" : text, true));
                    }
                }
                default -> {
                    // Presence is reported through the container list only.
                }
            }
        }
        if (st.trailing > 0) {
            containers.add("Extra data stored after the end of the image (" + ByteFormat.of(st.trailing) + ")");
        }
        return new ScanResult(st.width, st.height, List.copyOf(entries), List.copyOf(containers), orientation);
    }

    // ------------------------------------------------------------------ clean

    static CleanResult clean(byte[] d, boolean keepOrientation) throws MalformedImageException {
        Structure st = parse(d);
        int orientation = keepOrientation ? scan(d).orientation() : 0;

        // The orientation block goes after the SOI, or after a JFIF header that must stay first.
        int insertAfter = 0;
        if (st.segs.size() > 1 && st.segs.get(1).marker == 0xE0) {
            Kind k = classify(d, st.segs.get(1));
            if (k == Kind.KEEP || k == Kind.JFIF_THUMB) {
                insertAfter = 1;
            }
        }

        ByteArrayOutputStream out = new ByteArrayOutputStream(d.length);
        List<String> removed = new ArrayList<>();

        for (int i = 0; i < st.segs.size(); i++) {
            Seg s = st.segs.get(i);
            if (s.marker == 0xD9) {
                out.write(0xFF);
                out.write(0xD9);
            } else if (s.marker == 0) {
                out.write(d, s.start, s.end - s.start);
            } else {
                Kind kind = classify(d, s);
                if (kind == Kind.KEEP) {
                    out.write(d, s.start, s.end - s.start);
                } else if (kind == Kind.JFIF_THUMB) {
                    // Keep the JFIF header but declare a 0x0 thumbnail and drop the thumbnail pixels.
                    out.write(0xFF);
                    out.write(0xE0);
                    out.write(0x00);
                    out.write(0x10);
                    out.write(d, s.payload, 12);
                    out.write(0);
                    out.write(0);
                    removed.add(describe(kind, s));
                } else {
                    removed.add(describe(kind, s));
                }
            }
            if (orientation > 0 && i == insertAfter) {
                writeOrientation(out, orientation);
            }
        }
        if (st.trailing > 0) {
            removed.add("Extra data stored after the end of the image (" + ByteFormat.of(st.trailing) + ")");
        }
        return new CleanResult(out.toByteArray(), List.copyOf(removed));
    }

    private static void writeOrientation(ByteArrayOutputStream out, int orientation) {
        byte[] tiff = ExifParser.orientationOnlyTiff(orientation);
        int len = 2 + 6 + tiff.length;
        out.write(0xFF);
        out.write(0xE1);
        out.write(len >> 8);
        out.write(len & 0xFF);
        out.write(new byte[]{'E', 'x', 'i', 'f', 0, 0}, 0, 6);
        out.write(tiff, 0, tiff.length);
    }

    // ------------------------------------------------------------------ helpers

    private static int u8(byte[] d, int i) {
        return d[i] & 0xFF;
    }

    private static boolean starts(byte[] d, int pos, int avail, String prefix) {
        byte[] p = prefix.getBytes(StandardCharsets.ISO_8859_1);
        if (avail < p.length) {
            return false;
        }
        for (int i = 0; i < p.length; i++) {
            if (d[pos + i] != p[i]) {
                return false;
            }
        }
        return true;
    }
}
