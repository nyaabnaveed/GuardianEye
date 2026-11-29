package com.guardianeye.phishing;

/**
 * One reason that contributed to (or was noted during) the analysis.
 *
 * @param title    short headline
 * @param detail   plain-language explanation
 * @param points   how many risk points it added (0 for purely informational notes)
 * @param severity how it should be presented
 */
public record Indicator(String title, String detail, int points, Severity severity) {
}
