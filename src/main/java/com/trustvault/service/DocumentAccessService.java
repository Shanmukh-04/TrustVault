package com.trustvault.service;

import java.util.Optional;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.trustvault.entity.Document;
import com.trustvault.entity.DocumentAction;
import com.trustvault.entity.Share;
import com.trustvault.entity.User;
import com.trustvault.entity.UserRole;
import com.trustvault.repository.DocumentRepository;
import com.trustvault.repository.ShareRepository;
import com.trustvault.repository.UserRepository;

/**
 * The one place that decides whether a user may do something to a document.
 * Every service method that takes a document id calls requireAccess before
 * anything is read or changed.
 *
 * Rules:
 *  - Unknown, deleted, or never-shared document: 404, the same answer for all
 *    three, so ids cannot be probed.
 *  - Owner: everything.
 *  - Admin: SHARE, REVOKE and DELETE on any document, but no VIEW or DOWNLOAD
 *    of its contents unless it is shared with them.
 *  - Grantee: VIEW with a VIEW or DOWNLOAD share, DOWNLOAD only with a
 *    DOWNLOAD share, never SHARE, REVOKE or DELETE. Asking for more than the
 *    grant: 403.
 *
 * The share is read from the database on every call and nothing caches it,
 * which is what makes a revoke take effect on the next request.
 */
@Service
public class DocumentAccessService {

    private final DocumentRepository documents;
    private final ShareRepository shares;
    private final UserRepository users;

    public DocumentAccessService(DocumentRepository documents, ShareRepository shares, UserRepository users) {
        this.documents = documents;
        this.shares = shares;
        this.users = users;
    }

    /**
     * Returns the document if userId may perform action on it, otherwise throws
     * DocumentNotFoundException (404) or DocumentForbiddenException (403).
     */
    @Transactional(readOnly = true)
    public Document requireAccess(Long documentId, Long userId, DocumentAction action) {
        if (documentId == null || userId == null || action == null) {
            throw new DocumentNotFoundException(documentId, userId, action, null);
        }
        Document document = documents.findByIdAndDeletedAtIsNull(documentId)
                .orElseThrow(() -> new DocumentNotFoundException(documentId, userId, action, null));
        Long ownerId = document.getOwner().getId();

        if (document.isOwnedBy(userId)) {
            return document;
        }
        if (action.isManagement() && isAdmin(userId)) {
            return document;
        }

        Optional<Share> share = shares.findByDocumentIdAndGranteeId(documentId, userId);
        if (share.isEmpty()) {
            throw new DocumentNotFoundException(documentId, userId, action, ownerId);
        }
        if (!share.get().getPermission().allows(action)) {
            throw new DocumentForbiddenException(documentId, userId, action, ownerId);
        }
        return document;
    }

    /** True if userId may perform action. For showing or hiding buttons only; never a substitute for requireAccess. */
    @Transactional(readOnly = true)
    public boolean can(Long documentId, Long userId, DocumentAction action) {
        try {
            requireAccess(documentId, userId, action);
            return true;
        } catch (DocumentNotFoundException | DocumentForbiddenException e) {
            return false;
        }
    }

    private boolean isAdmin(Long userId) {
        return users.findById(userId).map(User::getRole).filter(UserRole.ADMIN::equals).isPresent();
    }
}
