package com.trustvault.entity;

/**
 * The kinds of access the DocumentAccessService decides on.
 * MANAGE covers share, revoke, delete and reading the document's audit trail.
 */
public enum DocumentAction {
    VIEW,
    DOWNLOAD,
    MANAGE
}
