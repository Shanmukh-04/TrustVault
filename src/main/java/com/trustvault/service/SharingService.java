package com.trustvault.service;

import java.util.List;

import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.trustvault.account.EmailNormalizer;
import com.trustvault.entity.Document;
import com.trustvault.entity.DocumentAction;
import com.trustvault.entity.Share;
import com.trustvault.entity.SharePermission;
import com.trustvault.entity.User;
import com.trustvault.repository.ShareRepository;
import com.trustvault.repository.UserRepository;

/**
 * Granting and revoking access. Both are management actions, which only the owner (or an
 * admin) has; a grantee can never re-share.
 */
@Service
public class SharingService {

    private final ShareRepository shares;
    private final UserRepository users;
    private final DocumentAccessService access;
    private final ApplicationEventPublisher events;

    public SharingService(ShareRepository shares, UserRepository users, DocumentAccessService access,
            ApplicationEventPublisher events) {
        this.shares = shares;
        this.users = users;
        this.access = access;
        this.events = events;
    }

    /**
     * Shares documentId with the user who has granteeEmail, or changes the level
     * of an existing share.
     */
    @Transactional
    public Share share(Long documentId, Long actorId, String granteeEmail, SharePermission permission) {
        Document document = access.requireAccess(documentId, actorId, DocumentAction.SHARE);
        if (permission == null) {
            throw new InvalidShareException("Choose view or download.");
        }
        // Same canonical form as signup and login, so "Bob@X.com " finds bob@x.com.
        String email = EmailNormalizer.normalize(granteeEmail);
        User grantee = users.findByEmail(email)
                .orElseThrow(() -> new InvalidShareException("No user with that email."));
        if (document.isOwnedBy(grantee.getId())) {
            throw new InvalidShareException("You already own this document.");
        }

        Share share = shares.findByDocumentIdAndGranteeId(documentId, grantee.getId())
                .map(existing -> {
                    existing.setPermission(permission);
                    return existing;
                })
                .orElseGet(() -> shares.save(new Share(document, grantee, permission)));

        events.publishEvent(DocumentAuditEvent.success(DocumentAuditEvent.Action.SHARE, actorId, documentId,
                document.getOwner().getId(), grantee.getId(), "permission=" + permission));
        return share;
    }

    /**
     * Removes granteeId's access. The share row is deleted in this transaction,
     * and every access check reads that table, so the grantee's next request is
     * refused.
     */
    @Transactional
    public void revoke(Long documentId, Long actorId, Long granteeId) {
        Document document = access.requireAccess(documentId, actorId, DocumentAction.REVOKE);
        int removed = shares.deleteByDocumentIdAndGranteeId(documentId, granteeId);
        if (removed == 0) {
            throw new InvalidShareException("That user does not have access.");
        }
        events.publishEvent(DocumentAuditEvent.success(DocumentAuditEvent.Action.REVOKE, actorId, documentId,
                document.getOwner().getId(), granteeId, null));
    }

    /** Current shares of a document, for its owner's management page. */
    @Transactional(readOnly = true)
    public List<Share> listShares(Long documentId, Long actorId) {
        access.requireAccess(documentId, actorId, DocumentAction.SHARE);
        List<Share> list = shares.findByDocumentIdOrderByGrantedAtAsc(documentId);
        list.forEach(s -> s.getGrantee().getEmail()); // initialise for the view
        return list;
    }
}
