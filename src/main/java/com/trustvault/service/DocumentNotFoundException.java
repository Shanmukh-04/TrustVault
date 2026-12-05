package com.trustvault.service;

/**
 * Thrown when a document does not exist, was deleted, or the caller has no
 * access to it at all. These cases give the same answer (404) on purpose, so a
 * user cannot learn which document ids exist by probing them.
 */
public class DocumentNotFoundException extends RuntimeException {

    private final Long documentId;
    private final Long userId;

    public DocumentNotFoundException(Long documentId, Long userId) {
        super("Document not found");
        this.documentId = documentId;
        this.userId = userId;
    }

    public Long getDocumentId() {
        return documentId;
    }

    public Long getUserId() {
        return userId;
    }
}
