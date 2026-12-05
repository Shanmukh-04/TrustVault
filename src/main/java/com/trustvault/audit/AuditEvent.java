package com.trustvault.audit;

import java.util.Objects;

/**
 * What a feature tells the audit log. Build one with {@link #success} or {@link #denied}
 * and pass it to {@link AuditService#record(AuditEvent)}.
 *
 * <p>{@code documentOwnerId} matters: the audit page shows an owner every row whose
 * document_owner_id is theirs, so pass it whenever the document exists.
 */
public record AuditEvent(
        AuditAction action,
        AuditOutcome outcome,
        Long actorUserId,
        String actorEmail,
        Long documentId,
        Long documentOwnerId,
        Long targetUserId,
        String details) {

    public AuditEvent {
        Objects.requireNonNull(action, "action");
        Objects.requireNonNull(outcome, "outcome");
    }

    public static AuditEvent success(AuditAction action, Long actorUserId, Long documentId, Long documentOwnerId) {
        return new AuditEvent(action, AuditOutcome.SUCCESS, actorUserId, null, documentId, documentOwnerId, null, null);
    }

    public static AuditEvent denied(AuditAction action, Long actorUserId, Long documentId, Long documentOwnerId) {
        return new AuditEvent(action, AuditOutcome.DENIED, actorUserId, null, documentId, documentOwnerId, null, null);
    }

    /** A failed login: there is no authenticated user, only the email that was tried. */
    public static AuditEvent loginFailed(String attemptedEmail) {
        return new AuditEvent(AuditAction.LOGIN_FAILED, AuditOutcome.DENIED, null, attemptedEmail, null, null, null, null);
    }

    /** The user a share or revoke is about. */
    public AuditEvent withTarget(Long targetUserId) {
        return new AuditEvent(action, outcome, actorUserId, actorEmail, documentId, documentOwnerId, targetUserId, details);
    }

    /** Free text such as "permission=VIEW" or "file=report.pdf". Never put secrets here. */
    public AuditEvent withDetails(String details) {
        return new AuditEvent(action, outcome, actorUserId, actorEmail, documentId, documentOwnerId, targetUserId, details);
    }

    public AuditEvent withActorEmail(String actorEmail) {
        return new AuditEvent(action, outcome, actorUserId, actorEmail, documentId, documentOwnerId, targetUserId, details);
    }
}
