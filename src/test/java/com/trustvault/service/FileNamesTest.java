package com.trustvault.service;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** T14: a hostile file name or content type from the browser is cleaned before it is stored or sent back. */
class FileNamesTest {

    @Test
    void pathPartsAreStrippedFromFileNames() {
        assertThat(FileNames.sanitize("../../etc/passwd")).isEqualTo("passwd");
        assertThat(FileNames.sanitize("C:\\Users\\me\\report.pdf")).isEqualTo("report.pdf");
    }

    @Test
    void headerBreakingCharactersAreReplaced() {
        String name = FileNames.sanitize("a\r\nSet-Cookie: x=\"1\".txt");
        assertThat(name).doesNotContain("\r", "\n", "\"");
    }

    @Test
    void emptyOrDotNamesBecomeAPlainDefault() {
        assertThat(FileNames.sanitize(null)).isEqualTo("file");
        assertThat(FileNames.sanitize("  ")).isEqualTo("file");
        assertThat(FileNames.sanitize("..")).isEqualTo("file");
    }

    @Test
    void overlongNamesAreCut() {
        assertThat(FileNames.sanitize("x".repeat(500) + ".pdf")).hasSize(200).endsWith(".pdf");
    }

    @Test
    void untrustedContentTypesFallBackToDownloadOnly() {
        assertThat(FileNames.normaliseContentType("text/html; charset=utf-8")).isEqualTo("text/html");
        assertThat(FileNames.isInlineSafe(FileNames.normaliseContentType("text/html"))).isFalse();
        assertThat(FileNames.normaliseContentType("not a type")).isEqualTo("application/octet-stream");
        assertThat(FileNames.normaliseContentType(null)).isEqualTo("application/octet-stream");
    }
}
