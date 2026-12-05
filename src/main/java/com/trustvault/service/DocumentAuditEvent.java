package com.trustvault.service;

/**
 * Published once for every security-relevant document action, including
 * refused attempts.
 *
 * Success events are published inside the @Transactional service method that
 * did the work, after the work is done, and are delivered synchronously. A
 * listener that writes the audit row therefore joins the same transaction: if
 * the audit write fails, the action is rolled back too, so there is never an
 * action without its audit entry.
 *
 * The fields line up one-to-one with the audit module's AuditEvent
 * (action, outcome, actor, document, document owner, target user, details),
 * so its listener is a direct mapping.
 *
 * @param action          what was done or attempted
 * @param outcome         SUCCESS, or DENIED for a refused attempt
 * @param actorUserId     who did it
 * @param documentId      which document (the id the caller asked for, even if it does not exist)
 * @param documentOwnerId owner of the document, or null if the id does not exist
 * @param targetUserId    grantee for SHARE and REVOKE, otherwise null
 * @param details         short free text such as "permission=VIEW", may be null
 */
public record DocumentAuditEvent(Action action, Outcome outcome, Long actorUserId, Long documentId,
        Long documentOwnerId, Long targetUserId, String details) {

    /** Names match the audit module's AuditAction values. */
    public enum Action {
        UPLOAD,
        VIEW,
        DOWNLOAD,
        SHARE,
        REVOKE,
        DELETE
    }

    public enum Outcome {
        SUCCESS,
        DENIED
    }

    public static DocumentAuditEvent success(Action action, Long actorUserId, Long documentId,
            Long documentOwnerId, Long targetUserId, String details) {
        return new DocumentAuditEvent(action, Outcome.SUCCESS, actorUserId, documentId, documentOwnerId,
                targetUserId, details);
    }

    public static DocumentAuditEvent denied(Action action, Long actorUserId, Long documentId,
            Long documentOwnerId) {
        return new DocumentAuditEvent(action, Outcome.DENIED, actorUserId, documentId, documentOwnerId,
                null, null);
    }
}
