package com.guardianeye.metadata;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Small dependency-free EXIF (TIFF structure) reader.
 *
 * <p>The data comes from untrusted files, so every read is bounds-checked and anything
 * unreadable is skipped instead of failing the whole inspection.</p>
 */
final class ExifParser {

    /** Parsed EXIF content. */
    record Result(List<MetadataEntry> entries, int orientation, boolean hasThumbnail) {
        static final Result EMPTY = new Result(List.of(), 0, false);
    }

    private record TagInfo(String name, MetadataCategory category, boolean sensitive) {
    }

    private record Raw(int ifd, int tag, int type, int count, int valuePos) {
    }

    private static final int IFD_MAIN = 0;
    private static final int IFD_EXIF = 1;
    private static final int IFD_GPS = 2;
    private static final int IFD_THUMB = 3;

    private static final int[] TYPE_SIZE = {0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8};
    private static final int MAX_ENTRIES_PER_IFD = 512;
    private static final int MAX_UNKNOWN_TAGS = 30;

    private static final Map<Integer, TagInfo> TAGS = new HashMap<>();
    private static final Map<Integer, String> GPS_TAGS = new HashMap<>();
    private static final Set<Integer> SKIPPED = Set.of(0x8769, 0x8825, 0xA005, 0x9000, 0xA000, 0x9101, 0x0213,
            0x0201, 0x0202, 0xA300, 0xA301, 0xC4A5);

    static {
        tag(0x010E, "Image description", MetadataCategory.OTHER, true);
        tag(0x010F, "Camera make", MetadataCategory.CAMERA, false);
        tag(0x0110, "Camera model", MetadataCategory.CAMERA, false);
        tag(0x0112, "Orientation", MetadataCategory.OTHER, false);
        tag(0x011A, "Horizontal resolution", MetadataCategory.OTHER, false);
        tag(0x011B, "Vertical resolution", MetadataCategory.OTHER, false);
        tag(0x0128, "Resolution unit", MetadataCategory.OTHER, false);
        tag(0x0131, "Software", MetadataCategory.SOFTWARE, false);
        tag(0x0132, "Date modified", MetadataCategory.DATE_TIME, false);
        tag(0x013B, "Artist / author", MetadataCategory.OTHER, true);
        tag(0x013C, "Host computer", MetadataCategory.SOFTWARE, true);
        tag(0x8298, "Copyright", MetadataCategory.OTHER, true);
        tag(0x829A, "Exposure time", MetadataCategory.CAMERA, false);
        tag(0x829D, "Aperture", MetadataCategory.CAMERA, false);
        tag(0x8822, "Exposure program", MetadataCategory.CAMERA, false);
        tag(0x8827, "ISO speed", MetadataCategory.CAMERA, false);
        tag(0x9003, "Date taken", MetadataCategory.DATE_TIME, false);
        tag(0x9004, "Date digitized", MetadataCategory.DATE_TIME, false);
        tag(0x9010, "Time zone offset", MetadataCategory.DATE_TIME, false);
        tag(0x9011, "Time zone offset (original)", MetadataCategory.DATE_TIME, false);
        tag(0x9012, "Time zone offset (digitized)", MetadataCategory.DATE_TIME, false);
        tag(0x9204, "Exposure compensation", MetadataCategory.CAMERA, false);
        tag(0x9207, "Metering mode", MetadataCategory.CAMERA, false);
        tag(0x9209, "Flash", MetadataCategory.CAMERA, false);
        tag(0x920A, "Focal length", MetadataCategory.CAMERA, false);
        tag(0x927C, "Maker note", MetadataCategory.CAMERA, true);
        tag(0x9286, "User comment", MetadataCategory.OTHER, true);
        tag(0x9290, "Sub-second time", MetadataCategory.DATE_TIME, false);
        tag(0x9291, "Sub-second time (original)", MetadataCategory.DATE_TIME, false);
        tag(0x9292, "Sub-second time (digitized)", MetadataCategory.DATE_TIME, false);
        tag(0xA001, "Colour space", MetadataCategory.OTHER, false);
        tag(0xA002, "Image width (EXIF)", MetadataCategory.OTHER, false);
        tag(0xA003, "Image height (EXIF)", MetadataCategory.OTHER, false);
        tag(0xA402, "Exposure mode", MetadataCategory.CAMERA, false);
        tag(0xA403, "White balance", MetadataCategory.CAMERA, false);
        tag(0xA405, "Focal length (35 mm)", MetadataCategory.CAMERA, false);
        tag(0xA420, "Image unique ID", MetadataCategory.OTHER, true);
        tag(0xA430, "Camera owner", MetadataCategory.OTHER, true);
        tag(0xA431, "Camera serial number", MetadataCategory.CAMERA, true);
        tag(0xA433, "Lens make", MetadataCategory.CAMERA, false);
        tag(0xA434, "Lens model", MetadataCategory.CAMERA, false);
        tag(0xA435, "Lens serial number", MetadataCategory.CAMERA, true);

        GPS_TAGS.put(0x0008, "Satellites used");
        GPS_TAGS.put(0x000C, "Speed unit");
        GPS_TAGS.put(0x000D, "Speed");
        GPS_TAGS.put(0x0010, "Direction reference");
        GPS_TAGS.put(0x0011, "Direction");
        GPS_TAGS.put(0x0012, "Map datum");
        GPS_TAGS.put(0x001B, "Processing method");
        GPS_TAGS.put(0x001C, "Area information");
    }

    private static void tag(int id, String name, MetadataCategory category, boolean sensitive) {
        TAGS.put(id, new TagInfo(name, category, sensitive));
    }

    private final byte[] d;
    private final int base;
    private final int len;
    private boolean littleEndian;
    private final List<Raw> raws = new ArrayList<>();
    private final Set<Integer> visited = new HashSet<>();
    private boolean thumbnail;

    private ExifParser(byte[] data, int offset, int length) {
        this.d = data;
        this.base = offset;
        this.len = length;
    }

    /**
     * Parses a TIFF block.
     *
     * @param data   buffer holding the TIFF header at {@code offset}
     * @param offset where the TIFF header ("II" or "MM") starts
     * @param length number of bytes available from {@code offset}
     */
    static Result parse(byte[] data, int offset, int length) {
        if (offset < 0 || length < 8 || offset + length > data.length) {
            return Result.EMPTY;
        }
        try {
            return new ExifParser(data, offset, length).run();
        } catch (RuntimeException e) {
            // Defensive: a malformed block must never break inspection of the rest of the file.
            return Result.EMPTY;
        }
    }

    // ------------------------------------------------------------------ parsing

    private Result run() {
        if (d[base] == 'I' && d[base + 1] == 'I') {
            littleEndian = true;
        } else if (d[base] == 'M' && d[base + 1] == 'M') {
            littleEndian = false;
        } else {
            return Result.EMPTY;
        }
        if (u16(2) != 42) {
            return Result.EMPTY;
        }
        long first = u32(4);
        int next = readIfd(first, IFD_MAIN, 0);
        if (next > 0) {
            readIfd(next, IFD_THUMB, 1);
        }

        List<MetadataEntry> entries = new ArrayList<>();
        Map<Integer, Raw> gps = new HashMap<>();
        int orientation = 0;
        int unknown = 0;
        for (Raw r : raws) {
            if (r.ifd == IFD_GPS) {
                gps.put(r.tag, r);
                continue;
            }
            if (r.ifd == IFD_THUMB || SKIPPED.contains(r.tag)) {
                continue;
            }
            if (r.tag == 0x0112 && r.ifd == IFD_MAIN) {
                long[] v = ints(r);
                if (v.length > 0) {
                    orientation = (int) v[0];
                }
            }
            TagInfo info = TAGS.get(r.tag);
            if (info == null) {
                if (unknown++ >= MAX_UNKNOWN_TAGS) {
                    continue;
                }
                info = new TagInfo(String.format("Unknown tag 0x%04X", r.tag), MetadataCategory.OTHER, false);
            }
            String value = format(r);
            if (value != null && !value.isBlank()) {
                entries.add(new MetadataEntry(info.category, info.name, value, info.sensitive));
            }
        }
        addGps(gps, entries);
        entries.sort((a, b) -> Integer.compare(a.category().ordinal(), b.category().ordinal()));
        return new Result(List.copyOf(entries), orientation, thumbnail);
    }

    /** Reads one IFD; returns the offset of the next IFD (0 when none). */
    private int readIfd(long offset, int kind, int depth) {
        if (depth > 4 || offset < 8 || offset + 2 > len || !visited.add((int) offset)) {
            return 0;
        }
        int pos = (int) offset;
        int count = u16(pos);
        if (count > MAX_ENTRIES_PER_IFD || pos + 2 + (long) count * 12 + 4 > len) {
            count = Math.min(count, Math.max(0, (len - pos - 2) / 12));
        }
        for (int i = 0; i < count; i++) {
            int e = pos + 2 + i * 12;
            int tag = u16(e);
            int type = u16(e + 2);
            long cnt = u32(e + 4);
            if (type < 1 || type > 12 || cnt > Integer.MAX_VALUE) {
                continue;
            }
            long size = (long) TYPE_SIZE[type] * cnt;
            int valuePos;
            if (size <= 4) {
                valuePos = e + 8;
            } else {
                long off = u32(e + 8);
                if (off < 0 || off + size > len) {
                    continue; // points outside the block
                }
                valuePos = (int) off;
            }
            if (kind == IFD_MAIN && tag == 0x8769) {
                readIfd(u32(e + 8), IFD_EXIF, depth + 1);
            } else if (kind == IFD_MAIN && tag == 0x8825) {
                readIfd(u32(e + 8), IFD_GPS, depth + 1);
            } else if (kind == IFD_THUMB) {
                if (tag == 0x0201 || tag == 0x0202) {
                    thumbnail = true;
                }
            } else {
                raws.add(new Raw(kind, tag, type, (int) cnt, valuePos));
            }
        }
        int nextPos = pos + 2 + count * 12;
        if (nextPos + 4 <= len && kind == IFD_MAIN) {
            long n = u32(nextPos);
            return n > 0 && n < len ? (int) n : 0;
        }
        return 0;
    }

    // ------------------------------------------------------------------ value access

    private int u8(int pos) {
        return d[base + pos] & 0xFF;
    }

    private int u16(int pos) {
        int a = u8(pos);
        int b = u8(pos + 1);
        return littleEndian ? (b << 8) | a : (a << 8) | b;
    }

    private long u32(int pos) {
        long a = u16(pos);
        long b = u16(pos + 2);
        return littleEndian ? (b << 16) | a : (a << 16) | b;
    }

    private int s16(int pos) {
        return (short) u16(pos);
    }

    private int s32(int pos) {
        return (int) u32(pos);
    }

    private long[] ints(Raw r) {
        int n = Math.min(r.count, 16);
        long[] out = new long[n];
        int size = TYPE_SIZE[r.type];
        for (int i = 0; i < n; i++) {
            int p = r.valuePos + i * size;
            switch (r.type) {
                case 1, 7 -> out[i] = u8(p);
                case 3 -> out[i] = u16(p);
                case 4 -> out[i] = u32(p);
                case 6 -> out[i] = (byte) u8(p);
                case 8 -> out[i] = s16(p);
                case 9 -> out[i] = s32(p);
                default -> {
                    return new long[0];
                }
            }
        }
        return out;
    }

    private double[] rationals(Raw r) {
        if (r.type != 5 && r.type != 10) {
            return new double[0];
        }
        int n = Math.min(r.count, 8);
        double[] out = new double[n];
        for (int i = 0; i < n; i++) {
            int p = r.valuePos + i * 8;
            double num = r.type == 5 ? u32(p) : s32(p);
            double den = r.type == 5 ? u32(p + 4) : s32(p + 4);
            out[i] = den == 0 ? Double.NaN : num / den;
        }
        return out;
    }

    private String ascii(Raw r) {
        int n = Math.min(r.count, 1024);
        int end = 0;
        while (end < n && d[base + r.valuePos + end] != 0) {
            end++;
        }
        String s = new String(d, base + r.valuePos, end, StandardCharsets.UTF_8);
        return clean(s);
    }

    private static String clean(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (char c : s.toCharArray()) {
            sb.append(Character.isISOControl(c) ? ' ' : c);
        }
        return sb.toString().trim();
    }

    // ------------------------------------------------------------------ formatting

    private String format(Raw r) {
        switch (r.tag) {
            case 0x0112:
                return orientationName(first(r));
            case 0x829A: {
                double[] v = rationals(r);
                if (v.length == 0 || Double.isNaN(v[0]) || v[0] <= 0) {
                    return null;
                }
                return (v[0] < 1 ? "1/" + Math.round(1 / v[0]) : num(v[0])) + " s";
            }
            case 0x829D: {
                double[] v = rationals(r);
                return v.length == 0 || Double.isNaN(v[0]) ? null : "f/" + num(v[0]);
            }
            case 0x920A: {
                double[] v = rationals(r);
                return v.length == 0 || Double.isNaN(v[0]) ? null : num(v[0]) + " mm";
            }
            case 0xA405:
                return first(r) > 0 ? first(r) + " mm" : null;
            case 0x9204: {
                double[] v = rationals(r);
                if (v.length == 0 || Double.isNaN(v[0])) {
                    return null;
                }
                return (v[0] > 0 ? "+" : "") + num(v[0]) + " EV";
            }
            case 0x8822:
                return pick(first(r), "Not defined", "Manual", "Normal program", "Aperture priority",
                        "Shutter priority", "Creative program", "Action program", "Portrait mode",
                        "Landscape mode");
            case 0x9207:
                return pick(first(r), "Unknown", "Average", "Center-weighted average", "Spot", "Multi-spot",
                        "Pattern", "Partial");
            case 0x9209:
                return (first(r) & 1) == 1 ? "Flash fired" : "Flash did not fire";
            case 0xA402:
                return pick(first(r), "Auto exposure", "Manual exposure", "Auto bracket");
            case 0xA403:
                return pick(first(r), "Auto white balance", "Manual white balance");
            case 0xA001:
                return first(r) == 1 ? "sRGB" : first(r) == 65535 ? "Uncalibrated" : String.valueOf(first(r));
            case 0x0128:
                return first(r) == 2 ? "inches" : first(r) == 3 ? "centimetres" : String.valueOf(first(r));
            case 0x9286:
                return userComment(r);
            case 0x927C:
                return r.count + " bytes of manufacturer-specific data";
            default:
                break;
        }
        return switch (r.type) {
            case 2 -> dateIfPossible(ascii(r));
            case 5, 10 -> joinDoubles(rationals(r));
            case 11, 12 -> null;
            case 7 -> r.count <= 16 ? hex(r) : r.count + " bytes";
            default -> joinLongs(ints(r), r.count);
        };
    }

    private long first(Raw r) {
        long[] v = ints(r);
        return v.length > 0 ? v[0] : -1;
    }

    private static String pick(long idx, String... names) {
        return idx >= 0 && idx < names.length ? names[(int) idx] : String.valueOf(idx);
    }

    private static String orientationName(long v) {
        return switch ((int) v) {
            case 1 -> "Normal (1)";
            case 2 -> "Mirrored horizontally (2)";
            case 3 -> "Rotated 180° (3)";
            case 4 -> "Mirrored vertically (4)";
            case 5 -> "Mirrored, rotated 270° clockwise (5)";
            case 6 -> "Rotated 90° clockwise (6)";
            case 7 -> "Mirrored, rotated 90° clockwise (7)";
            case 8 -> "Rotated 270° clockwise (8)";
            default -> String.valueOf(v);
        };
    }

    private String userComment(Raw r) {
        if (r.count <= 8) {
            return null;
        }
        int n = Math.min(r.count - 8, 1024);
        String charset = new String(d, base + r.valuePos, 8, StandardCharsets.ISO_8859_1);
        java.nio.charset.Charset cs = charset.startsWith("UNICODE")
                ? (littleEndian ? StandardCharsets.UTF_16LE : StandardCharsets.UTF_16BE)
                : StandardCharsets.UTF_8;
        String text = clean(new String(d, base + r.valuePos + 8, n, cs).replace("\0", ""));
        return text.isEmpty() ? null : text;
    }

    private String hex(Raw r) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < r.count; i++) {
            sb.append(String.format("%02X", u8(r.valuePos + i)));
            if (i < r.count - 1) {
                sb.append(' ');
            }
        }
        return sb.toString();
    }

    private static String dateIfPossible(String s) {
        // EXIF dates look like "2023:05:14 10:22:31"; show them in the more readable ISO style.
        if (s.length() >= 19 && s.charAt(4) == ':' && s.charAt(7) == ':' && s.charAt(10) == ' ') {
            return s.substring(0, 4) + "-" + s.substring(5, 7) + "-" + s.substring(8, 10) + s.substring(10);
        }
        return s;
    }

    private static String joinLongs(long[] v, int total) {
        if (v.length == 0) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(v.length, 8); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(v[i]);
        }
        if (total > 8) {
            sb.append(" …");
        }
        return sb.toString();
    }

    private static String joinDoubles(double[] v) {
        if (v.length == 0) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < v.length; i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(Double.isNaN(v[i]) ? "?" : num(v[i]));
        }
        return sb.toString();
    }

    /** Formats a number without useless trailing zeros. */
    static String num(double v) {
        if (Math.abs(v - Math.rint(v)) < 1e-9) {
            return Long.toString(Math.round(v));
        }
        String s = String.format(Locale.ROOT, "%.4f", v);
        int end = s.length();
        while (end > 0 && s.charAt(end - 1) == '0') {
            end--;
        }
        if (end > 0 && s.charAt(end - 1) == '.') {
            end--;
        }
        return s.substring(0, end);
    }

    // ------------------------------------------------------------------ GPS

    private void addGps(Map<Integer, Raw> gps, List<MetadataEntry> out) {
        if (gps.isEmpty()) {
            return;
        }
        Double lat = coordinate(gps.get(0x0002), gps.get(0x0001), 90);
        Double lon = coordinate(gps.get(0x0004), gps.get(0x0003), 180);
        if (lat != null) {
            out.add(new MetadataEntry(MetadataCategory.GPS, "Latitude",
                    num6(Math.abs(lat)) + "° " + (lat >= 0 ? "N" : "S"), true));
        }
        if (lon != null) {
            out.add(new MetadataEntry(MetadataCategory.GPS, "Longitude",
                    num6(Math.abs(lon)) + "° " + (lon >= 0 ? "E" : "W"), true));
        }
        if (lat != null && lon != null) {
            out.add(new MetadataEntry(MetadataCategory.GPS, "Coordinates", num6(lat) + ", " + num6(lon), true));
        }
        Raw alt = gps.get(0x0006);
        if (alt != null) {
            double[] v = rationals(alt);
            if (v.length > 0 && !Double.isNaN(v[0])) {
                boolean below = gps.get(0x0005) != null && first(gps.get(0x0005)) == 1;
                out.add(new MetadataEntry(MetadataCategory.GPS, "Altitude",
                        num(below ? -v[0] : v[0]) + " m " + (below ? "below" : "above") + " sea level", true));
            }
        }
        Raw time = gps.get(0x0007);
        if (time != null) {
            double[] v = rationals(time);
            if (v.length >= 3 && !Double.isNaN(v[0]) && !Double.isNaN(v[1]) && !Double.isNaN(v[2])) {
                String date = gps.get(0x001D) != null ? dateIfPossible(ascii(gps.get(0x001D))).replace(':', '-') : "";
                out.add(new MetadataEntry(MetadataCategory.GPS, "GPS timestamp (UTC)",
                        (date.isEmpty() ? "" : date + " ") + String.format(Locale.ROOT, "%02d:%02d:%02d",
                                (int) v[0], (int) v[1], (int) Math.round(v[2])), true));
            }
        }
        for (Map.Entry<Integer, String> g : GPS_TAGS.entrySet()) {
            Raw r = gps.get(g.getKey());
            if (r == null) {
                continue;
            }
            String value = r.type == 2 ? ascii(r) : r.type == 5 ? joinDoubles(rationals(r)) : joinLongs(ints(r), r.count);
            if (value != null && !value.isBlank()) {
                out.add(new MetadataEntry(MetadataCategory.GPS, g.getValue(), value, true));
            }
        }
    }

    private Double coordinate(Raw value, Raw ref, double limit) {
        if (value == null || ref == null) {
            return null;
        }
        double[] v = rationals(value);
        if (v.length < 3 || Double.isNaN(v[0]) || Double.isNaN(v[1]) || Double.isNaN(v[2])) {
            return null;
        }
        double result = v[0] + v[1] / 60.0 + v[2] / 3600.0;
        String r = ascii(ref);
        if (r.startsWith("S") || r.startsWith("W")) {
            result = -result;
        }
        return Math.abs(result) <= limit ? result : null;
    }

    private static String num6(double v) {
        return String.format(Locale.ROOT, "%.6f", v);
    }

    // ------------------------------------------------------------------ writing

    /**
     * Builds a tiny TIFF block that contains only the Orientation tag. Used when the user chooses
     * to keep the image upright while removing everything else.
     */
    static byte[] orientationOnlyTiff(int orientation) {
        return new byte[]{
            'M', 'M', 0, 42, 0, 0, 0, 8,            // big-endian header, IFD0 at offset 8
            0, 1,                                     // one entry
            0x01, 0x12, 0, 3, 0, 0, 0, 1,             // tag 0x0112, type SHORT, count 1
            0, (byte) orientation, 0, 0,              // value (left-justified)
            0, 0, 0, 0                                // no next IFD
        };
    }
}
