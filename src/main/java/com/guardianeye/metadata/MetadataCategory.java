package com.guardianeye.metadata;

/** Groups metadata fields so the UI can present them in a readable way. */
public enum MetadataCategory {
    GPS("GPS location"),
    CAMERA("Camera"),
    DATE_TIME("Date & time"),
    SOFTWARE("Software"),
    OTHER("Other fields");

    private final String title;

    MetadataCategory(String title) {
        this.title = title;
    }

    public String title() {
        return title;
    }
}
