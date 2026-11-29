package com.guardianeye.phishing;

import java.util.List;

/**
 * Result of analysing a URL.
 *
 * @param valid            false when the text could not be understood as a web address
 * @param problem          user-facing explanation when {@code valid} is false
 * @param input            what the user typed (trimmed)
 * @param analyzedUrl      what was actually analysed (a scheme may have been assumed)
 * @param schemeAssumed    true when the user did not type http:// or https://
 * @param scheme           lower-case scheme
 * @param host             lower-case host name or IP
 * @param registrableDomain the domain the address really belongs to (best-effort), e.g. example.co.uk
 * @param risk             overall risk (only meaningful when valid)
 * @param score            0-100 risk points
 * @param indicators       everything that was noted, most serious first
 */
public record UrlAnalysis(boolean valid, String problem, String input, String analyzedUrl, boolean schemeAssumed,
                          String scheme, String host, String registrableDomain, RiskLevel risk, int score,
                          List<Indicator> indicators) {

    static UrlAnalysis invalid(String input, String problem) {
        return new UrlAnalysis(false, problem, input, "", false, "", "", "", RiskLevel.LOW, 0, List.of());
    }
}
