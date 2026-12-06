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
        // Re-check the part we keep: "text/plain junk" would otherwise be stored and later
        // fail to parse when the file is served.
        return base.length() > 150 || !base.matches("[\\w.+-]+/[\\w.+-]+") ? "application/octet-stream" : base;
    }

    /**
     * The type to store for an upload. The browser's claim is only kept for an inline-safe
     * type when the first bytes really look like that type; otherwise the file is stored as
     * application/octet-stream and can only be downloaded, never shown inline. This stops,
     * for example, an HTML page renamed to .png from ever being rendered by the browser.
     */
    public static String checkedContentType(String declared, byte[] data) {
        String type = normaliseContentType(declared);
        if (!isInlineSafe(type) || type.equals("text/plain")) {
            return type; // download-only types and plain text (always sandboxed) need no check
        }
        return startsLike(type, data) ? type : "application/octet-stream";
    }

    private static boolean startsLike(String type, byte[] d) {
        return switch (type) {
            case "application/pdf" -> startsWith(d, 0, "%PDF-".getBytes());
            case "image/png" -> startsWith(d, 0, new byte[] {(byte) 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'});
            case "image/jpeg" -> startsWith(d, 0, new byte[] {(byte) 0xff, (byte) 0xd8, (byte) 0xff});
            case "image/gif" -> startsWith(d, 0, "GIF87a".getBytes()) || startsWith(d, 0, "GIF89a".getBytes());
            case "image/webp" -> startsWith(d, 0, "RIFF".getBytes()) && startsWith(d, 8, "WEBP".getBytes());
            default -> false;
        };
    }

    private static boolean startsWith(byte[] data, int offset, byte[] magic) {
        if (data == null || data.length < offset + magic.length) {
            return false;
        }
        for (int i = 0; i < magic.length; i++) {
            if (data[offset + i] != magic[i]) {
                return false;
            }
        }
        return true;
    }

    public static boolean isInlineSafe(String contentType) {
        return INLINE_SAFE.contains(contentType);
    }
}
