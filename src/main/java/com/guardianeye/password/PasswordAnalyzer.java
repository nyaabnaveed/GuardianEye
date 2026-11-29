package com.guardianeye.password;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Local, rule-based password strength analysis.
 *
 * <p>Privacy: the password is only ever held in memory for the duration of {@link #analyze(String)}.
 * It is never written to disk, logged, or sent anywhere, and the returned {@link PasswordAnalysis}
 * does not contain it. The common-password list is bundled with the application, so no online
 * breach lookup is performed (and none is claimed).</p>
 *
 * <p>Method: the character-pool size gives a per-character cost in bits. Guessable structures
 * (dictionary words, keyboard runs, sequences, repeats, years) are charged far fewer bits, and the
 * sum is the estimated entropy.</p>
 */
public final class PasswordAnalyzer {

    /** Upper bound that keeps analysis instant and memory use predictable. */
    public static final int MAX_LENGTH = 256;

    private static final Pattern YEAR = Pattern.compile("(19|20)\\d{2}");
    private static final String[] KEYBOARD_ROWS = {
        "qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "qazwsxedcrfvtgbyhnujmikolp", "1q2w3e4r5t6y7u8i9o0p"
    };
    private static final double GUESSES_PER_SECOND = 1e10; // fast offline attack on a weak hash

    private final Set<String> commonPasswords;
    private final Set<String> commonWords;

    public PasswordAnalyzer() {
        this(load("/com/guardianeye/data/common-passwords.txt"), load("/com/guardianeye/data/common-words.txt"));
    }

    /** Package-private for tests. */
    PasswordAnalyzer(Set<String> commonPasswords, Set<String> commonWords) {
        this.commonPasswords = commonPasswords;
        this.commonWords = commonWords;
    }

    private static Set<String> load(String resource) {
        Set<String> out = new HashSet<>();
        try (InputStream in = PasswordAnalyzer.class.getResourceAsStream(resource)) {
            if (in == null) {
                return out; // analysis still works, just without the dictionary checks
            }
            BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            String line;
            while ((line = r.readLine()) != null) {
                line = line.trim().toLowerCase(Locale.ROOT);
                if (!line.isEmpty() && !line.startsWith("#")) {
                    out.add(line);
                }
            }
        } catch (IOException e) {
            // Falls back to whatever was loaded; never prevents the app from working.
        }
        return out;
    }

    /**
     * @throws IllegalArgumentException when the input is null, empty, too long or contains control characters
     */
    public PasswordAnalysis analyze(String password) {
        validate(password);
        int n = password.length();

        boolean lower = false;
        boolean upper = false;
        boolean digit = false;
        boolean symbol = false;
        boolean other = false;
        for (int i = 0; i < n; i++) {
            char c = password.charAt(i);
            if (c >= 'a' && c <= 'z') {
                lower = true;
            } else if (c >= 'A' && c <= 'Z') {
                upper = true;
            } else if (c >= '0' && c <= '9') {
                digit = true;
            } else if (c < 128) {
                symbol = true;
            } else {
                other = true;
            }
        }
        int classes = (lower ? 1 : 0) + (upper ? 1 : 0) + (digit ? 1 : 0) + (symbol || other ? 1 : 0);
        int pool = (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (symbol ? 33 : 0) + (other ? 100 : 0);
        double perChar = log2(Math.max(pool, 2));

        String lowerCase = password.toLowerCase(Locale.ROOT);
        String normalized = deLeet(lowerCase, 'l');
        String normalizedAlt = deLeet(lowerCase, 'i'); // a "1" can stand for either l or i

        // ---- find guessable structures, tracking which characters they cover
        double[] cost = new double[n];
        java.util.Arrays.fill(cost, perChar);
        boolean[] covered = new boolean[n];

        boolean commonExact = commonPasswords.contains(lowerCase) || commonPasswords.contains(normalized)
                || commonPasswords.contains(stripTrailingJunk(normalized))
                || commonPasswords.contains(normalizedAlt)
                || commonPasswords.contains(stripTrailingJunk(normalizedAlt));
        boolean hasSequence = false;
        boolean hasKeyboard = false;
        boolean hasRepeat = false;
        boolean hasYear = false;
        boolean hasWord = false;

        // repeated characters: aaaa, 1111
        for (int i = 0; i < n; ) {
            int j = i;
            while (j + 1 < n && password.charAt(j + 1) == password.charAt(i)) {
                j++;
            }
            int run = j - i + 1;
            if (run >= 3) {
                hasRepeat = true;
                cover(cost, covered, i, run, perChar + log2(run));
            }
            i = j + 1;
        }
        // ascending / descending runs: abc, 321, and keyboard rows
        hasSequence |= markRuns(lowerCase, cost, covered, perChar, false);
        hasKeyboard |= markKeyboard(lowerCase, cost, covered, perChar);
        // repeated blocks anywhere: abcabc, 121212, xyzabcabcabc
        hasRepeat |= markRepeatedBlocks(password, cost, covered);
        // years such as 1987 or 2024
        Matcher m = YEAR.matcher(password);
        while (m.find()) {
            hasYear = true;
            cover(cost, covered, m.start(), 4, 7);
        }
        // dictionary words (with common letter-for-digit swaps like p@ssw0rd)
        for (String word : commonWords) {
            if (word.length() < 4) {
                continue;
            }
            for (String candidate : new String[]{normalized, normalizedAlt}) {
                int from = 0;
                int idx;
                while ((idx = candidate.indexOf(word, from)) >= 0) {
                    hasWord = true;
                    cover(cost, covered, idx, word.length(), 11);
                    from = idx + word.length();
                }
            }
        }

        double entropy = 0;
        for (double c : cost) {
            entropy += c;
        }
        if (commonExact) {
            entropy = Math.min(entropy, 14);
        }

        StrengthLevel level = levelFor(entropy, n, classes, commonExact);
        int score = scoreFor(entropy, level);

        List<PasswordCheck> checks = new ArrayList<>();
        checks.add(new PasswordCheck("At least 8 characters", n >= 8, n + " characters"));
        checks.add(new PasswordCheck("12 or more characters (recommended)", n >= 12, ""));
        checks.add(new PasswordCheck("Contains lowercase letters", lower, ""));
        checks.add(new PasswordCheck("Contains uppercase letters", upper, ""));
        checks.add(new PasswordCheck("Contains numbers", digit, ""));
        checks.add(new PasswordCheck("Contains special characters", symbol || other, ""));
        checks.add(new PasswordCheck("Not a commonly used password", !commonExact,
                commonExact ? "This password appears in lists attackers try first." : ""));
        checks.add(new PasswordCheck("No keyboard or alphabet sequences", !(hasSequence || hasKeyboard),
                hasSequence || hasKeyboard ? "Patterns like abc, 123 or qwerty are easy to guess." : ""));
        checks.add(new PasswordCheck("No repeated characters or blocks", !hasRepeat,
                hasRepeat ? "Repeats such as aaa or abcabc add very little strength." : ""));
        checks.add(new PasswordCheck("No common words or names", !hasWord,
                hasWord ? "Dictionary words are tried early, even with swaps like @ for a." : ""));
        checks.add(new PasswordCheck("No obvious years", !hasYear,
                hasYear ? "Birth years and other years are very common in passwords." : ""));

        List<String> tips = new ArrayList<>();
        if (commonExact) {
            tips.add("Choose something else entirely: this exact password is on common-password lists.");
        }
        if (n < 12) {
            tips.add("Make it longer. Aim for at least 12 characters; length helps more than complexity.");
        }
        if (hasWord) {
            tips.add("Avoid real words and names. Try several unrelated words joined together, "
                    + "for example a four-word passphrase.");
        }
        if (hasSequence || hasKeyboard) {
            tips.add("Remove sequences like abc, 1234 or qwerty.");
        }
        if (hasRepeat) {
            tips.add("Avoid repeating characters or repeating the same block.");
        }
        if (hasYear) {
            tips.add("Do not use birth years or other years.");
        }
        if (classes < 3 && n < 16) {
            tips.add("Mix in uppercase letters, numbers and symbols, or make the password much longer.");
        }
        if (tips.isEmpty()) {
            tips.add("Looks good. Use a unique password for every account and store it in a password manager.");
        } else {
            tips.add("Use a different password for every account.");
        }

        return new PasswordAnalysis(level, score, entropy, n, crackEstimate(entropy), List.copyOf(checks),
                List.copyOf(tips));
    }

    /** Throws {@link IllegalArgumentException} with a user-presentable message when input is unusable. */
    public static void validate(String password) {
        if (password == null || password.isEmpty()) {
            throw new IllegalArgumentException("Enter a password to analyse.");
        }
        if (password.length() > MAX_LENGTH) {
            throw new IllegalArgumentException("That password is too long to analyse (maximum " + MAX_LENGTH
                    + " characters).");
        }
        for (int i = 0; i < password.length(); i++) {
            if (Character.isISOControl(password.charAt(i))) {
                throw new IllegalArgumentException("The password contains control characters, "
                        + "which are not supported.");
            }
        }
    }

    // ------------------------------------------------------------------ scoring

    private static StrengthLevel levelFor(double bits, int length, int classes, boolean common) {
        StrengthLevel level;
        if (common || bits < 28) {
            level = StrengthLevel.VERY_WEAK;
        } else if (bits < 40) {
            level = StrengthLevel.WEAK;
        } else if (bits < 60) {
            level = StrengthLevel.MODERATE;
        } else if (bits < 80) {
            level = StrengthLevel.STRONG;
        } else {
            level = StrengthLevel.VERY_STRONG;
        }
        // Length caps: short passwords are never rated highly, whatever their character mix.
        if (length < 6) {
            level = min(level, StrengthLevel.VERY_WEAK);
        } else if (length < 8) {
            level = min(level, StrengthLevel.WEAK);
        } else if (length < 10) {
            level = min(level, StrengthLevel.MODERATE);
        } else if (length < 12 || classes < 2) {
            level = min(level, StrengthLevel.STRONG);
        }
        return level;
    }

    private static StrengthLevel min(StrengthLevel a, StrengthLevel b) {
        return a.ordinal() <= b.ordinal() ? a : b;
    }

    private static int scoreFor(double bits, StrengthLevel level) {
        int raw = (int) Math.round(Math.min(100, bits / 90.0 * 100));
        // Keep the number inside its level's band so the label and the score never disagree.
        int lo = level.ordinal() * 20;
        int hi = lo + 19;
        int score = Math.max(lo, Math.min(hi, raw));
        return level == StrengthLevel.VERY_STRONG ? Math.max(80, Math.min(100, raw)) : score;
    }

    private static String crackEstimate(double bits) {
        double seconds = Math.pow(2, Math.min(bits, 200)) / 2.0 / GUESSES_PER_SECOND;
        if (seconds < 1) {
            return "less than a second";
        }
        if (seconds < 60) {
            return Math.round(seconds) + " seconds";
        }
        double minutes = seconds / 60;
        if (minutes < 60) {
            return Math.round(minutes) + " minutes";
        }
        double hours = minutes / 60;
        if (hours < 24) {
            return Math.round(hours) + " hours";
        }
        double days = hours / 24;
        if (days < 365) {
            return Math.round(days) + " days";
        }
        double years = days / 365;
        if (years < 1000) {
            return Math.round(years) + " years";
        }
        if (years < 1e6) {
            return Math.round(years / 1000) + " thousand years";
        }
        if (years < 1e9) {
            return Math.round(years / 1e6) + " million years";
        }
        return "billions of years";
    }

    // ------------------------------------------------------------------ pattern helpers

    private static double log2(double v) {
        return Math.log(v) / Math.log(2);
    }

    /** Marks {@code len} characters from {@code start} as covered and spreads {@code totalBits} over them. */
    private static void cover(double[] cost, boolean[] covered, int start, int len, double totalBits) {
        double alreadyCovered = 0;
        for (int i = start; i < start + len; i++) {
            if (covered[i]) {
                alreadyCovered++;
            }
        }
        if (alreadyCovered == len) {
            // fully covered by an earlier pattern; keep the cheaper explanation
            double current = 0;
            for (int i = start; i < start + len; i++) {
                current += cost[i];
            }
            if (totalBits >= current) {
                return;
            }
        }
        for (int i = start; i < start + len; i++) {
            cost[i] = totalBits / len;
            covered[i] = true;
        }
    }

    /** Detects runs such as "abcd", "4321", "xyz" of length 3 or more. */
    private static boolean markRuns(String s, double[] cost, boolean[] covered, double perChar, boolean unused) {
        boolean found = false;
        int n = s.length();
        int i = 0;
        while (i < n - 2) {
            int step = s.charAt(i + 1) - s.charAt(i);
            if ((step == 1 || step == -1) && sameClass(s.charAt(i), s.charAt(i + 1))) {
                int j = i + 1;
                while (j + 1 < n && s.charAt(j + 1) - s.charAt(j) == step && sameClass(s.charAt(j), s.charAt(j + 1))) {
                    j++;
                }
                int len = j - i + 1;
                if (len >= 3) {
                    found = true;
                    cover(cost, covered, i, len, perChar + 2 + log2(len));
                }
                i = j;
            } else {
                i++;
            }
        }
        return found;
    }

    private static boolean sameClass(char a, char b) {
        return (Character.isLetter(a) && Character.isLetter(b)) || (Character.isDigit(a) && Character.isDigit(b));
    }

    private static boolean markKeyboard(String s, double[] cost, boolean[] covered, double perChar) {
        boolean found = false;
        for (String row : KEYBOARD_ROWS) {
            String reversed = new StringBuilder(row).reverse().toString();
            for (String line : new String[]{row, reversed}) {
                for (int len = Math.min(line.length(), s.length()); len >= 4; len--) {
                    for (int start = 0; start + len <= line.length(); start++) {
                        String chunk = line.substring(start, start + len);
                        int from = 0;
                        int idx;
                        while ((idx = s.indexOf(chunk, from)) >= 0) {
                            found = true;
                            cover(cost, covered, idx, len, perChar + 2 + log2(len));
                            from = idx + len;
                        }
                    }
                }
            }
        }
        return found;
    }

    /**
     * Finds a block of 2 or more characters that repeats back to back (abcabc, 1212, ...). A block counts
     * when it covers at least 6 characters, or repeats 3 or more times.
     */
    private static boolean markRepeatedBlocks(String s, double[] cost, boolean[] covered) {
        boolean found = false;
        int n = s.length();
        int i = 0;
        while (i < n - 3) {
            int bestLen = 0;
            int bestPeriod = 0;
            int bestReps = 0;
            for (int p = 2; p <= (n - i) / 2; p++) {
                int reps = 1;
                while (i + (reps + 1) * p <= n && s.regionMatches(i, s, i + reps * p, p)) {
                    reps++;
                }
                int total = reps * p;
                if (reps >= 2 && (total >= 6 || reps >= 3) && total > bestLen) {
                    bestLen = total;
                    bestPeriod = p;
                    bestReps = reps;
                }
            }
            if (bestLen > 0) {
                found = true;
                double blockCost = 0;
                for (int k = i; k < i + bestPeriod; k++) {
                    blockCost += cost[k];
                }
                cover(cost, covered, i, bestLen, blockCost + log2(bestReps));
                i += bestLen;
            } else {
                i++;
            }
        }
        return found;
    }

    private static String deLeet(String s, char one) {
        StringBuilder sb = new StringBuilder(s.length());
        for (char c : s.toCharArray()) {
            sb.append(switch (c) {
                case '0' -> 'o';
                case '1' -> one;
                case '3' -> 'e';
                case '4', '@' -> 'a';
                case '5', '$' -> 's';
                case '7' -> 't';
                case '!' -> 'i';
                default -> c;
            });
        }
        return sb.toString();
    }

    /** "summer2024!" -> "summer": drops digits/symbols people append to a base word. */
    private static String stripTrailingJunk(String s) {
        int end = s.length();
        while (end > 0 && !Character.isLetter(s.charAt(end - 1))) {
            end--;
        }
        return s.substring(0, end);
    }
}
