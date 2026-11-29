package com.guardianeye.password;

import java.util.List;

/**
 * Result of analysing a password. Deliberately contains no copy of the password itself.
 *
 * @param level         overall strength
 * @param score         0-100, for the visual indicator
 * @param entropyBits   estimated guessing entropy after pattern penalties
 * @param length        number of characters analysed
 * @param crackEstimate rough offline-attack time, human readable (an estimate, not a promise)
 * @param checks        pass/fail criteria
 * @param suggestions   concrete improvements, most important first
 */
public record PasswordAnalysis(StrengthLevel level, int score, double entropyBits, int length,
                               String crackEstimate, List<PasswordCheck> checks, List<String> suggestions) {
}
