package com.guardianeye.password;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class PasswordAnalyzerTest {

    private final PasswordAnalyzer analyzer = new PasswordAnalyzer();

    private StrengthLevel level(String pw) {
        return analyzer.analyze(pw).level();
    }

    private boolean passed(PasswordAnalysis a, String labelStart) {
        return a.checks().stream().filter(c -> c.label().startsWith(labelStart)).findFirst().orElseThrow().passed();
    }

    @Test
    void commonPasswordsAreVeryWeakEvenWithTricks() {
        assertEquals(StrengthLevel.VERY_WEAK, level("password"));
        assertEquals(StrengthLevel.VERY_WEAK, level("123456"));
        assertEquals(StrengthLevel.VERY_WEAK, level("qwerty"));
        assertEquals(StrengthLevel.VERY_WEAK, level("P@ssw0rd"));
        assertEquals(StrengthLevel.VERY_WEAK, level("Password123"));
        assertEquals(StrengthLevel.VERY_WEAK, level("iloveyou"));
    }

    @Test
    void shortPasswordsAreCappedLow() {
        assertEquals(StrengthLevel.VERY_WEAK, level("aB3$x"));
        assertTrue(level("aB3$xY7").ordinal() <= StrengthLevel.WEAK.ordinal());
    }

    @Test
    void repeatsSequencesAndYearsAreDetected() {
        PasswordAnalysis rep = analyzer.analyze("aaaaaaaaaaaa");
        assertFalse(passed(rep, "No repeated"));
        assertEquals(StrengthLevel.VERY_WEAK, rep.level());

        PasswordAnalysis seq = analyzer.analyze("abcdefgh123456");
        assertFalse(passed(seq, "No keyboard or alphabet"));
        assertTrue(seq.level().ordinal() <= StrengthLevel.WEAK.ordinal());

        assertFalse(passed(analyzer.analyze("Zq8!mKp2024"), "No obvious years"));
        assertFalse(passed(analyzer.analyze("xyzabcabcabc"), "No repeated"));
    }

    @Test
    void dictionaryWordsAreFlaggedEvenWithSubstitutions() {
        assertFalse(passed(analyzer.analyze("Dr@gon!Slayer88"), "No common words"));
        assertFalse(passed(analyzer.analyze("MySunsh1ne#Day"), "No common words"));
    }

    @Test
    void longRandomLookingPasswordsAreVeryStrong() {
        assertEquals(StrengthLevel.VERY_STRONG, level("t9#Vq!2Lw@Zx7$Pm4^Kd"));
        assertEquals(StrengthLevel.VERY_STRONG, level("Gx7!uQ9#rT2$bN5&"));
    }

    @Test
    void levelsIncreaseWithQuality() {
        int weak = level("Tr0ub4d").ordinal();
        int moderate = level("blue7Garden").ordinal();
        int strong = level("kT8#mWq2$vLp9z").ordinal();
        assertTrue(weak < strong);
        assertTrue(moderate <= strong);
        assertTrue(level("kT8#mWq2$vLp9zXr5&Nb").ordinal() >= strong);
    }

    @Test
    void characterClassChecksAreAccurate() {
        PasswordAnalysis a = analyzer.analyze("Abcdef12!x");
        assertTrue(passed(a, "Contains lowercase"));
        assertTrue(passed(a, "Contains uppercase"));
        assertTrue(passed(a, "Contains numbers"));
        assertTrue(passed(a, "Contains special"));
        assertTrue(passed(a, "At least 8"));
        assertFalse(passed(a, "12 or more"));

        PasswordAnalysis b = analyzer.analyze("alllowercaseletters");
        assertFalse(passed(b, "Contains uppercase"));
        assertFalse(passed(b, "Contains numbers"));
        assertFalse(passed(b, "Contains special"));
    }

    @Test
    void scoreStaysInsideItsLevelBandAndIsMonotonicWithLevel() {
        String[] samples = {"abc", "password", "Tr0ub4d", "blue7Garden", "kT8#mWq2$vLp9z", "t9#Vq!2Lw@Zx7$Pm4^Kd"};
        int previous = -1;
        for (String s : samples) {
            PasswordAnalysis a = analyzer.analyze(s);
            assertTrue(a.score() >= 0 && a.score() <= 100);
            assertTrue(a.score() >= a.level().ordinal() * 20, s);
            assertTrue(a.score() >= previous - 19, "score should broadly rise: " + s);
            previous = a.score();
        }
    }

    @Test
    void feedbackExplainsWhatToImprove() {
        PasswordAnalysis a = analyzer.analyze("summer2024");
        assertFalse(a.suggestions().isEmpty());
        String all = String.join(" ", a.suggestions()).toLowerCase();
        assertTrue(all.contains("longer"));
        assertTrue(all.contains("year"));
    }

    @Test
    void strongPasswordGetsPositiveFeedback() {
        PasswordAnalysis a = analyzer.analyze("t9#Vq!2Lw@Zx7$Pm4^Kd");
        assertTrue(a.suggestions().get(0).startsWith("Looks good"));
        assertTrue(a.entropyBits() > 80);
        assertFalse(a.crackEstimate().isBlank());
    }

    @Test
    void invalidInputIsRejectedWithMessages() {
        assertThrows(IllegalArgumentException.class, () -> analyzer.analyze(""));
        assertThrows(IllegalArgumentException.class, () -> analyzer.analyze(null));
        assertThrows(IllegalArgumentException.class, () -> analyzer.analyze("bad\u0000pass"));
        assertThrows(IllegalArgumentException.class, () -> analyzer.analyze("x".repeat(PasswordAnalyzer.MAX_LENGTH + 1)));
        // exactly at the limit is fine
        analyzer.analyze("x7!".repeat(90).substring(0, PasswordAnalyzer.MAX_LENGTH));
    }

    @Test
    void resultNeverContainsThePassword() {
        String secret = "MyUn1queSecret#9x";
        PasswordAnalysis a = analyzer.analyze(secret);
        String dump = a.toString();
        assertFalse(dump.contains(secret));
    }

    @Test
    void unicodeAndSpacesAreHandled() {
        PasswordAnalysis a = analyzer.analyze("correct horse battery staple é");
        assertTrue(a.length() > 20);
        assertTrue(passed(a, "Contains special"));
    }
}
