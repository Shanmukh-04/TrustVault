package com.trustvault.audit;

import java.time.Instant;

import org.hibernate.annotations.Immutable;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * One row of the audit trail. {@code @Immutable} and the absence of setters mean the
 * application cannot change a row once written; the database triggers enforce the same
 * thing for anything that bypasses JPA.
 */
@Entity
@Immutable
@Table(name = "audit_log")
public class AuditEntry {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, updatable = false, unique = true)
    private long seq;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false, length = 20)
    private AuditAction action;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false, length = 10)
    private AuditOutcome outcome;

    @Column(name = "actor_user_id", updatable = false)
    private Long actorUserId;

    @Column(name = "actor_email", updatable = false, length = 150)
    private String actorEmail;

    @Column(name = "document_id", updatable = false)
    private Long documentId;

    @Column(name = "document_owner_id", updatable = false)
    private Long documentOwnerId;

    @Column(name = "target_user_id", updatable = false)
    private Long targetUserId;

    @Column(updatable = false, length = 500)
    private String details;

    @Column(name = "client_ip", updatable = false, length = 45)
    private String clientIp;

    @Column(name = "prev_hash", nullable = false, updatable = false, length = 64)
    private String prevHash;

    @Column(name = "entry_hash", nullable = false, updatable = false, length = 64)
    private String entryHash;

    protected AuditEntry() {
        // JPA
    }

    AuditEntry(long seq, Instant createdAt, AuditAction action, AuditOutcome outcome, Long actorUserId,
            String actorEmail, Long documentId, Long documentOwnerId, Long targetUserId, String details,
            String clientIp, String prevHash, String entryHash) {
        this.seq = seq;
        this.createdAt = createdAt;
        this.action = action;
        this.outcome = outcome;
        this.actorUserId = actorUserId;
        this.actorEmail = actorEmail;
        this.documentId = documentId;
        this.documentOwnerId = documentOwnerId;
        this.targetUserId = targetUserId;
        this.details = details;
        this.clientIp = clientIp;
        this.prevHash = prevHash;
        this.entryHash = entryHash;
    }

    public Long getId() { return id; }
    public long getSeq() { return seq; }
    public Instant getCreatedAt() { return createdAt; }
    public AuditAction getAction() { return action; }
    public AuditOutcome getOutcome() { return outcome; }
    public Long getActorUserId() { return actorUserId; }
    public String getActorEmail() { return actorEmail; }
    public Long getDocumentId() { return documentId; }
    public Long getDocumentOwnerId() { return documentOwnerId; }
    public Long getTargetUserId() { return targetUserId; }
    public String getDetails() { return details; }
    public String getClientIp() { return clientIp; }
    public String getPrevHash() { return prevHash; }
    public String getEntryHash() { return entryHash; }
}
