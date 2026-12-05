package com.trustvault.service;

import com.trustvault.entity.DocumentAction;

/**
 * Thrown when a document does not exist, was deleted, or the caller has no
 * access to it at all. These cases give the same answer (404) on purpose, so a
 * user cannot learn which document ids exist by probing them.
 */
public class DocumentNotFoundException extends RuntimeException {

    private final Long documentId;
    private final Long userId;

    private final DocumentAction action;
    private final Long documentOwnerId;

    /**
     * @param documentOwnerId the real owner when the document exists but the
     *                        caller may not see it, so the owner's audit trail
     *                        shows the attempt; null when the id does not exist
     */
    public DocumentNotFoundException(Long documentId, Long userId, DocumentAction action, Long documentOwnerId) {
        super("Document not found");
        this.documentId = documentId;
        this.userId = userId;
        this.action = action;
        this.documentOwnerId = documentOwnerId;
    }

    public DocumentAction getAction() {
        return action;
    }

    public Long getDocumentOwnerId() {
        return documentOwnerId;
    }

    public Long getDocumentId() {
        return documentId;
    }

    public Long getUserId() {
        return userId;
    }
}
