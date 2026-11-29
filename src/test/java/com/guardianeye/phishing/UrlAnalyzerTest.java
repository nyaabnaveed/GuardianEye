package com.guardianeye.phishing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class UrlAnalyzerTest {

    private final UrlAnalyzer analyzer = new UrlAnalyzer();

    private boolean has(UrlAnalysis a, String titlePart) {
        return a.indicators().stream().anyMatch(i -> i.title().contains(titlePart));
    }

    @ParameterizedTest(name = "{0} -> {1}")
    @CsvSource({
            "https://www.google.com,LOW",
            "https://github.com/anthropics/some-repo,LOW",
            "https://accounts.google.com/signin,LOW",
            "https://www.amazon.com/account/login,LOW",
            "https://en.wikipedia.org/wiki/Phishing,LOW",
            "https://www.bbc.co.uk/news,LOW",
            "https://nadra.gov.pk/services,LOW",
            "example.com,LOW",
            "http://example.com,LOW",
            "https://bit.ly/3abcDEF,MEDIUM",
            "https://paypa1.com/home,MEDIUM",
            "https://xn--pple-43d.com,MEDIUM",
            "http://192.168.0.1/login.php,HIGH",
            "http://3232235777/verify,HIGH",
            "https://secure-paypal-login.com/signin,HIGH",
            "https://paypal.com.secure-login.verify-account.xyz/update,HIGH",
            "http://www.paypal.com@evil-site.example/login,HIGH",
            "https://appleid-verify.support/account/confirm,HIGH",
            "http://microsoft-security-alert.top/urgent/reset-password,HIGH",
            "https://netflix.com.billing-update.work/pay,HIGH",
            "javascript:alert(document.cookie),HIGH",
            "vbscript:msgbox(1),HIGH"
    })
    void classifiesTypicalUrls(String url, RiskLevel expected) {
        UrlAnalysis a = analyzer.analyze(url);
        assertTrue(a.valid(), url + " should be analysable: " + a.problem());
        assertEquals(expected, a.risk(), url + " scored " + a.score() + " " + a.indicators());
    }

    @Test
    void individualIndicatorsAreExplained() {
        assertTrue(has(analyzer.analyze("http://10.0.0.5/a"), "IP address"));
        assertTrue(has(analyzer.analyze("http://0x7f.1/a"), "Disguised IP"));
        assertTrue(has(analyzer.analyze("https://tinyurl.com/x"), "shortener"));
        assertTrue(has(analyzer.analyze("https://a.b.c.d.example.com/"), "subdomains"));
        assertTrue(has(analyzer.analyze("https://my-bank-secure-login-portal.com/"), "hyphens"));
        assertTrue(has(analyzer.analyze("https://example.com/files/setup.exe"), "program file"));
        assertTrue(has(analyzer.analyze("https://example.com/invoice.pdf.exe"), "Double file extension"));
        assertTrue(has(analyzer.analyze("https://example.com/r?u=https://other.example"), "another web address"));
        assertTrue(has(analyzer.analyze("https://example.com:8081/"), "port"));
        assertTrue(has(analyzer.analyze("http://example.com/"), "Not encrypted"));
        assertTrue(has(analyzer.analyze("https://exаmple.com/"), "Mixed alphabets")); // Cyrillic 'а' inside Latin text
        assertTrue(has(analyzer.analyze("https://пример.example/"), "Non-English")); // all-Cyrillic label
        assertTrue(has(analyzer.analyze("https://paypаl.com/"), "Mixed alphabets"));
        assertTrue(has(analyzer.analyze("https://example.com/" + "a".repeat(100)), "Long URL"));
        assertTrue(has(analyzer.analyze("https://www." + "abcdefghij".repeat(3) + ".example.com/"), "long domain"));
        assertTrue(has(analyzer.analyze("https://rnicrosoft.com/"), "Look-alike"));
        assertTrue(has(analyzer.analyze("https://g00gle.com/"), "Look-alike"));
    }

    @Test
    void realBrandDomainsAreNotFlaggedAsImpersonation() {
        for (String url : new String[]{"https://www.paypal.com/signin", "https://login.microsoftonline.com/",
                "https://appleid.apple.com/", "https://www.amazon.co.uk/", "https://www.facebook.com/login"}) {
            assertFalse(has(analyzer.analyze(url), "Imitates"), url);
            assertFalse(has(analyzer.analyze(url), "Look-alike"), url);
        }
    }

    @Test
    void harmlessWordsContainingABrandAreNotFlagged() {
        assertFalse(has(analyzer.analyze("https://pineapple-recipes.com/"), "Imitates"));
        assertFalse(has(analyzer.analyze("https://www.googleplex-fan.example.org"), "Look-alike"));
    }

    @Test
    void registrableDomainHandlesMultiPartSuffixes() {
        assertEquals("example.co.uk", analyzer.analyze("https://shop.example.co.uk/x").registrableDomain());
        assertEquals("example.com.pk", analyzer.analyze("https://a.b.example.com.pk/").registrableDomain());
        assertEquals("example.com", analyzer.analyze("https://www.example.com").registrableDomain());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   ", "hello", "hello world", "http://", "https:///path", "http://exa mple.com",
            "mailto:someone@example.com", "http://example..com", "http://-.com", "http://example.123",
            "http://999.1.1.1", "http://example.com:99999", "http://example.com:abc", "http://[::1",
            "http://exa<mple>.com"})
    void invalidInputsAreRejectedWithAMessage(String input) {
        UrlAnalysis a = analyzer.analyze(input);
        assertFalse(a.valid(), "should be invalid: '" + input + "'");
        assertFalse(a.problem().isBlank());
    }

    @Test
    void nullAndOverlongInputAreHandled() {
        assertFalse(analyzer.analyze(null).valid());
        assertFalse(analyzer.analyze("https://example.com/" + "a".repeat(UrlAnalyzer.MAX_LENGTH)).valid());
    }

    @Test
    void controlCharactersAreRejected() {
        assertFalse(analyzer.analyze("https://example.com/\u0007").valid());
    }

    @Test
    void localhostAndIpv6AreAccepted() {
        assertTrue(analyzer.analyze("http://localhost:8080/").valid());
        UrlAnalysis v6 = analyzer.analyze("http://[2001:db8::1]/login");
        assertTrue(v6.valid());
        assertTrue(has(v6, "IP address"));
    }

    @Test
    void scoreIsCappedAndIndicatorsAreSortedByImportance() {
        UrlAnalysis a = analyzer.analyze(
                "http://user.paypal.com@192.168.1.1:8080/login/verify/update/secure/account/password/invoice.pdf.exe"
                        + "?u=https://x.example&" + "%41".repeat(10));
        assertTrue(a.score() <= 100);
        assertEquals(RiskLevel.HIGH, a.risk());
        for (int i = 1; i < a.indicators().size(); i++) {
            assertTrue(a.indicators().get(i - 1).points() >= a.indicators().get(i).points());
        }
    }

    @Test
    void cleanUrlsStillGetAnExplanation() {
        UrlAnalysis a = analyzer.analyze("https://www.google.com");
        assertEquals(0, a.score());
        assertTrue(has(a, "No suspicious patterns"));
    }

    @Test
    void defangMakesLinksInert() {
        assertEquals("hxxps://example[.]com/a.b?x=y.z", UrlAnalyzer.defang("https://example.com/a.b?x=y.z"));
        assertEquals("hxxp://sub[.]example[.]org", UrlAnalyzer.defang("http://sub.example.org"));
    }

    @Test
    void analysisNeverTouchesTheNetwork() {
        // A host that cannot exist: if the analyzer tried to resolve it, this would be slow or throw.
        long start = System.nanoTime();
        UrlAnalysis a = analyzer.analyze("https://this-host-does-not-exist-12345.invalid/path");
        assertTrue(a.valid());
        assertTrue((System.nanoTime() - start) / 1_000_000 < 500);
    }
}
