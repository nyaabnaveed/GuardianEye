package com.guardianeye.metadata;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pulls a handful of well-known properties out of an XMP packet with regular expressions.
 * The XML is never parsed by an XML engine, so there is no entity-expansion risk.
 */
final class XmpReader {

    private record Field(String property, String label, MetadataCategory category, boolean sensitive) {
    }

    private static final List<Field> FIELDS = List.of(
            new Field("xmp:CreatorTool", "Creator tool", MetadataCategory.SOFTWARE, false),
            new Field("tiff:Make", "Camera make", MetadataCategory.CAMERA, false),
            new Field("tiff:Model", "Camera model", MetadataCategory.CAMERA, false),
            new Field("xmp:CreateDate", "Date created", MetadataCategory.DATE_TIME, false),
            new Field("xmp:ModifyDate", "Date modified", MetadataCategory.DATE_TIME, false),
            new Field("photoshop:DateCreated", "Date created", MetadataCategory.DATE_TIME, false),
            new Field("exif:GPSLatitude", "GPS latitude", MetadataCategory.GPS, true),
            new Field("exif:GPSLongitude", "GPS longitude", MetadataCategory.GPS, true),
            new Field("dc:creator", "Creator", MetadataCategory.OTHER, true),
            new Field("dc:rights", "Rights", MetadataCategory.OTHER, true),
            new Field("dc:title", "Title", MetadataCategory.OTHER, false),
            new Field("dc:description", "Description", MetadataCategory.OTHER, true),
            new Field("xmpMM:DocumentID", "Document ID", MetadataCategory.OTHER, true));

    private XmpReader() {
    }

    static List<MetadataEntry> read(String xml) {
        List<MetadataEntry> out = new ArrayList<>();
        for (Field f : FIELDS) {
            String value = find(xml, f.property);
            if (value != null && !value.isBlank()) {
                out.add(new MetadataEntry(f.category, f.label + " (XMP)", trim(value), f.sensitive));
            }
        }
        return out;
    }

    private static String find(String xml, String property) {
        String p = Pattern.quote(property);
        Matcher attr = Pattern.compile(p + "=\"([^\"]*)\"").matcher(xml);
        if (attr.find()) {
            return attr.group(1).trim();
        }
        Matcher elem = Pattern.compile("<" + p + "[^>]*>(.*?)</" + p + ">", Pattern.DOTALL).matcher(xml);
        if (elem.find()) {
            return elem.group(1).replaceAll("<[^>]*>", " ").replaceAll("\\s+", " ").trim();
        }
        return null;
    }

    private static String trim(String s) {
        return s.length() > 300 ? s.substring(0, 300) + "…" : s;
    }
}
