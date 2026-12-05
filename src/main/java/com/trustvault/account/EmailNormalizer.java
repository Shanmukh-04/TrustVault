package com.trustvault.account;

import java.util.Locale;

/** One canonical form for emails so "Bob@X.com" and "bob@x.com " are the same account. */
public final class EmailNormalizer {

    private EmailNormalizer() {
    }

    public static String normalize(String email) {
        return email == null ? "" : email.trim().toLowerCase(Locale.ROOT);
    }
}
