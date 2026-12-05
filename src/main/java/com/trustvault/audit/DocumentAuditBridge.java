package com.trustvault.audit;

import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

import com.trustvault.service.DocumentAuditEvent;

/**
 * Receives the events the document services publish and writes them to the audit log.
 *
 * <p>Success events arrive synchronously inside the service's transaction, so
 * {@link AuditService#record} joins it: if the audit write fails, the upload/share/revoke
 * rolls back with it. Denied events are published outside a transaction, so record() opens
 * its own.
 */
@Component
public class DocumentAuditBridge {

    private final AuditService audit;

    public DocumentAuditBridge(AuditService audit) {
        this.audit = audit;
    }

    @EventListener
    public void on(DocumentAuditEvent e) {
        AuditAction action = AuditAction.valueOf(e.action().name());
        AuditEvent event = e.outcome() == DocumentAuditEvent.Outcome.SUCCESS
                ? AuditEvent.success(action, e.actorUserId(), e.documentId(), e.documentOwnerId())
                : AuditEvent.denied(action, e.actorUserId(), e.documentId(), e.documentOwnerId());
        audit.record(event.withTarget(e.targetUserId()).withDetails(e.details()));
    }
}
