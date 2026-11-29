package com.guardianeye.ui;

/** The screens of the application. {@code HOME} lives inside MainView.fxml; the others are loaded on demand. */
public enum Page {
    HOME(null),
    PASSWORD("/com/guardianeye/PasswordView.fxml"),
    METADATA("/com/guardianeye/MetadataView.fxml"),
    PHISHING("/com/guardianeye/PhishingView.fxml");

    private final String resource;

    Page(String resource) {
        this.resource = resource;
    }

    /** Classpath location of the FXML file, or {@code null} for the home page. */
    public String resource() {
        return resource;
    }
}
