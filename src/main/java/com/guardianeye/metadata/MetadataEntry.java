package com.guardianeye.metadata;

/**
 * One readable metadata field.
 *
 * @param category  UI group
 * @param name      human readable field name, e.g. "Camera model"
 * @param value     formatted value
 * @param sensitive true when the field can identify a person, place or device
 */
public record MetadataEntry(MetadataCategory category, String name, String value, boolean sensitive) {

    public MetadataEntry(MetadataCategory category, String name, String value) {
        this(category, name, value, false);
    }
}
