package com.trustvault.service;

import java.util.Locale;
import java.util.Set;

/**
 * Cleans client-supplied file names and content types. Both come from the
 * browser and must not be trusted: a name could carry a path or header
 * characters, and a content type of text/html served inline would run script
 * in our origin.
 */
public final class FileNames {

    /** Types that are safe to show inline in the browser. Anything else is download-only. */
    private static final Set<String> INLINE_SAFE = Set.of(
            "application/pdf", "image/png", "image/jpeg", "image/gif", "image/webp", "text/plain");

    private FileNames() {
    }

    public static String sanitize(String original) {
        if (original == null) {
            return "file";
        }
        String name = original.replace('\\', '/');
        name = name.substring(name.lastIndexOf('/') + 1);
        name = name.replaceAll("[\\p{Cntrl}\"<>:|?*]", "_").strip();
        if (name.isEmpty() || name.equals(".") || name.equals("..")) {
            return "file";
        }
        return name.length() > 200 ? name.substring(name.length() - 200) : name;
    }

    public static String normaliseContentType(String contentType) {
        if (contentType == null || contentType.isBlank() || !contentType.matches("[\\w.+-]+/[\\w.+-]+.*")) {
            return "application/octet-stream";
        }
        String base = contentType.split(";", 2)[0].strip().toLowerCase(Locale.ROOT);
        return base.length() > 150 ? "application/octet-stream" : base;
    }

    public static boolean isInlineSafe(String contentType) {
        return INLINE_SAFE.contains(contentType);
    }
}
