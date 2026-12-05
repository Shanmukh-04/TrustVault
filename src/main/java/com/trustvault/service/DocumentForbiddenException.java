package com.trustvault.service;

import com.trustvault.entity.DocumentAction;

/**
 * Thrown when the caller can see the document (it was shared with them) but
 * asked for more than they were granted: a VIEW grantee trying to download, or
 * any grantee trying to share, revoke or delete. Answered with 403.
 */
public class DocumentForbiddenException extends RuntimeException {

    private final Long documentId;
    private final Long userId;
    private final DocumentAction action;

    public DocumentForbiddenException(Long documentId, Long userId, DocumentAction action) {
        super("Not allowed to " + action.name().toLowerCase() + " this document");
        this.documentId = documentId;
        this.userId = userId;
        this.action = action;
    }

    public Long getDocumentId() {
        return documentId;
    }

    public Long getUserId() {
        return userId;
    }

    public DocumentAction getAction() {
        return action;
    }
}
