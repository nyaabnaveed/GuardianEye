package com.guardianeye.password;

/** Overall password strength, from weakest to strongest. */
public enum StrengthLevel {
    VERY_WEAK("Very Weak"),
    WEAK("Weak"),
    MODERATE("Moderate"),
    STRONG("Strong"),
    VERY_STRONG("Very Strong");

    private final String label;

    StrengthLevel(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }
}
