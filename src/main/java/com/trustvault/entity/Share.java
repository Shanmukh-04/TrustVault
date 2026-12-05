package com.trustvault.entity;

import java.time.Instant;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;

/**
 * A grant of access to one document for one user.
 *
 * Revoking deletes the row. Access checks read this table on every request and
 * nothing caches it, so a revoke takes effect on the very next request.
 */
@Entity
@Table(name = "shares",
        uniqueConstraints = @UniqueConstraint(name = "uk_share_document_grantee",
                columnNames = {"document_id", "grantee_id"}))
public class Share {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "document_id", nullable = false)
    private Document document;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "grantee_id", nullable = false)
    private User grantee;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private SharePermission permission;

    @Column(name = "granted_at", nullable = false)
    private Instant grantedAt;

    protected Share() {
    }

    public Share(Document document, User grantee, SharePermission permission) {
        this.document = document;
        this.grantee = grantee;
        this.permission = permission;
    }

    @PrePersist
    protected void onCreate() {
        this.grantedAt = Instant.now();
    }

    public Long getId() {
        return id;
    }

    public Document getDocument() {
        return document;
    }

    public User getGrantee() {
        return grantee;
    }

    public SharePermission getPermission() {
        return permission;
    }

    public void setPermission(SharePermission permission) {
        this.permission = permission;
    }

    public Instant getGrantedAt() {
        return grantedAt;
    }
}
