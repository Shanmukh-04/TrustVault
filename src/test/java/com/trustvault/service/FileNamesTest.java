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

    @Test
    void inlineTypeIsKeptOnlyWhenTheBytesMatch() {
        byte[] png = {(byte) 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0};
        assertThat(FileNames.checkedContentType("image/png", png)).isEqualTo("image/png");
        assertThat(FileNames.checkedContentType("application/pdf", "%PDF-1.7 ...".getBytes())).isEqualTo("application/pdf");
        assertThat(FileNames.checkedContentType("text/plain", "hello".getBytes())).isEqualTo("text/plain");
    }

    @Test
    void htmlClaimingToBeAnImageOrPdfBecomesDownloadOnly() {
        byte[] html = "<html><script>alert(1)</script>".getBytes();
        assertThat(FileNames.checkedContentType("image/png", html)).isEqualTo("application/octet-stream");
        assertThat(FileNames.checkedContentType("application/pdf", html)).isEqualTo("application/octet-stream");
        assertThat(FileNames.checkedContentType("image/gif", new byte[0])).isEqualTo("application/octet-stream");
        assertThat(FileNames.isInlineSafe(FileNames.checkedContentType("image/jpeg", html))).isFalse();
    }

    @Test
    void contentTypeWithJunkAfterTheSubtypeIsNotStored() {
        assertThat(FileNames.normaliseContentType("text/plain junk")).isEqualTo("application/octet-stream");
        assertThat(FileNames.normaliseContentType("image/png; charset=x")).isEqualTo("image/png");
        assertThat(FileNames.normaliseContentType("text/html\r\nX-Evil: 1")).isEqualTo("application/octet-stream");
    }
}
