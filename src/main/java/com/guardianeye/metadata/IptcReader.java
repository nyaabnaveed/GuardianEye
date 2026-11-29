package com.guardianeye.metadata;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Reads the most common IPTC-IIM text fields from a Photoshop "8BIM" resource block (JPEG APP13). */
final class IptcReader {

    private IptcReader() {
    }

    /**
     * @param d      file bytes
     * @param offset start of the APP13 payload (the "Photoshop 3.0" signature)
     * @param end    end of the payload (exclusive)
     */
    static List<MetadataEntry> read(byte[] d, int offset, int end) {
        List<MetadataEntry> out = new ArrayList<>();
        try {
            int pos = offset + 14; // skip "Photoshop 3.0\0"
            while (pos + 12 <= end && d[pos] == '8' && d[pos + 1] == 'B' && d[pos + 2] == 'I' && d[pos + 3] == 'M') {
                int id = u16(d, pos + 4);
                int nameLen = d[pos + 6] & 0xFF;
                int p = pos + 7 + nameLen;
                if ((nameLen + 1) % 2 == 1) {
                    p++; // pascal string is padded to even length
                }
                if (p + 4 > end) {
                    break;
                }
                long size = ((long) u16(d, p) << 16) | u16(d, p + 2);
                p += 4;
                if (size < 0 || p + size > end) {
                    break;
                }
                if (id == 0x0404) {
                    readIim(d, p, (int) (p + size), out);
                }
                pos = (int) (p + size + (size % 2));
            }
        } catch (RuntimeException e) {
            // Malformed IPTC data is simply ignored.
        }
        return out;
    }

    private static void readIim(byte[] d, int start, int end, List<MetadataEntry> out) {
        int p = start;
        while (p + 5 <= end && (d[p] & 0xFF) == 0x1C) {
            int record = d[p + 1] & 0xFF;
            int dataset = d[p + 2] & 0xFF;
            int size = u16(d, p + 3);
            p += 5;
            if (size < 0 || p + size > end) {
                return;
            }
            if (record == 2) {
                String name = switch (dataset) {
                    case 5 -> "Title";
                    case 25 -> "Keyword";
                    case 55 -> "Date created";
                    case 80 -> "Photographer";
                    case 90 -> "City";
                    case 95 -> "State / province";
                    case 101 -> "Country";
                    case 116 -> "Copyright";
                    case 120 -> "Caption";
                    default -> null;
                };
                if (name != null) {
                    String v = new String(d, p, size, StandardCharsets.UTF_8).trim();
                    if (!v.isEmpty()) {
                        boolean date = dataset == 55;
                        out.add(new MetadataEntry(date ? MetadataCategory.DATE_TIME : MetadataCategory.OTHER,
                                name + " (IPTC)", v.length() > 300 ? v.substring(0, 300) + "…" : v, !date));
                    }
                }
            }
            p += size;
        }
    }

    private static int u16(byte[] d, int p) {
        return ((d[p] & 0xFF) << 8) | (d[p + 1] & 0xFF);
    }
}
