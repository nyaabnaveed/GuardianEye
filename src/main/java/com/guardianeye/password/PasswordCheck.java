package com.guardianeye.password;

/**
 * One line of the "what we checked" list.
 *
 * @param label  short description, e.g. "At least 12 characters"
 * @param passed whether the password satisfies it
 * @param detail extra explanation shown to the user (may be empty)
 */
public record PasswordCheck(String label, boolean passed, String detail) {
}
