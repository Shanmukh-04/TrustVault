package com.trustvault.audit;

/** Security-relevant actions that get exactly one audit row each. */
public enum AuditAction {
    SIGNUP,
    LOGIN,
    LOGIN_FAILED,
    UPLOAD,
    SHARE,
    REVOKE,
    VIEW,
    DOWNLOAD,
    DELETE
}
