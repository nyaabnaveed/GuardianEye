package com.guardianeye.phishing;

/** Overall risk assigned to a URL by the heuristic engine. */
public enum RiskLevel {
    LOW("Low Risk"),
    MEDIUM("Medium Risk"),
    HIGH("High Risk");

    private final String label;

    RiskLevel(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }
}
