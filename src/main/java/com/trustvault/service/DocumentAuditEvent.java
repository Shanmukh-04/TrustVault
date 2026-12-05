package com.trustvault.service;

/**
 * Published once for every security-relevant document action.
 *
 * Success events are published inside the @Transactional service method that
 * did the work, after the work is done, and are delivered synchronously. A
 * listener that writes the audit row therefore joins the same transaction: if
 * the audit write fails, the action is rolled back too, so there is never an
 * action without its audit entry.
 *
 * The audit log module listens for this event; this module does not know how
 * entries are stored.
 */
public record DocumentAuditEvent(Type type, Long actorUserId, Long documentId, String detail) {

    public enum Type {
        UPLOAD,
        VIEW,
        DOWNLOAD,
        SHARE,
        REVOKE,
        DELETE,
        ACCESS_DENIED
    }
}
