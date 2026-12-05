package com.trustvault.entity;

/**
 * What a grantee may do with a document that was shared with them.
 * DOWNLOAD includes VIEW. Neither level allows managing the document.
 */
public enum SharePermission {
    VIEW,
    DOWNLOAD;

    public boolean allows(DocumentAction action) {
        return switch (action) {
            case VIEW -> true;
            case DOWNLOAD -> this == DOWNLOAD;
            case SHARE, REVOKE, DELETE -> false;
        };
    }
}
