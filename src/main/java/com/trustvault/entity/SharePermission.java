package com.trustvault.entity;

/**
 * What a grantee may do with a document that was shared with them.
 * DOWNLOAD includes VIEW. Only the owner can manage sharing, so there is no
 * "manage" level that can be granted.
 */
public enum SharePermission {
    VIEW,
    DOWNLOAD;

    public boolean allows(DocumentAction action) {
        return switch (action) {
            case VIEW -> true;
            case DOWNLOAD -> this == DOWNLOAD;
            case MANAGE -> false;
        };
    }
}
