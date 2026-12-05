package com.trustvault.entity;

/**
 * The operations DocumentAccessService decides on.
 * VIEW and DOWNLOAD can be granted to other users through a share.
 * SHARE, REVOKE and DELETE manage the document and belong to its owner
 * (or an admin) only; no share level grants them.
 */
public enum DocumentAction {
    VIEW,
    DOWNLOAD,
    SHARE,
    REVOKE,
    DELETE;

    public boolean isManagement() {
        return this == SHARE || this == REVOKE || this == DELETE;
    }
}
