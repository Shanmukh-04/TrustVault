package com.trustvault.service;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;

import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

import com.trustvault.entity.Document;
import com.trustvault.entity.DocumentAction;
import com.trustvault.entity.DocumentContent;
import com.trustvault.entity.Share;
import com.trustvault.entity.User;
import com.trustvault.repository.DocumentContentRepository;
import com.trustvault.repository.DocumentRepository;
import com.trustvault.repository.ShareRepository;
import com.trustvault.repository.UserRepository;

/**
 * Upload, read and delete documents. Every method that takes a document id
 * starts with DocumentAccessService.requireAccess; there is no other way to
 * reach a document's bytes.
 */
@Service
public class DocumentService {

    /** Kept in step with spring.servlet.multipart.max-file-size. */
    public static final long MAX_FILE_BYTES = 10L * 1024 * 1024;

    private final DocumentRepository documents;
    private final DocumentContentRepository contents;
    private final ShareRepository shares;
    private final UserRepository users;
    private final DocumentAccessService access;
    private final ApplicationEventPublisher events;

    public DocumentService(DocumentRepository documents, DocumentContentRepository contents,
            ShareRepository shares, UserRepository users, DocumentAccessService access,
            ApplicationEventPublisher events) {
        this.documents = documents;
        this.contents = contents;
        this.shares = shares;
        this.users = users;
        this.access = access;
        this.events = events;
    }

    @Transactional
    public Document upload(Long ownerId, MultipartFile file) {
        if (file == null || file.isEmpty()) {
            throw new InvalidUploadException("Choose a non-empty file to upload.");
        }
        if (file.getSize() > MAX_FILE_BYTES) {
            throw new InvalidUploadException("Files can be at most 10 MB.");
        }
        User owner = users.findById(ownerId)
                .orElseThrow(() -> new IllegalStateException("Signed-in user no longer exists"));
        byte[] data;
        try {
            data = file.getBytes();
        } catch (IOException e) {
            throw new InvalidUploadException("Could not read the uploaded file.");
        }
        String fileName = FileNames.sanitize(file.getOriginalFilename());
        String contentType = FileNames.checkedContentType(file.getContentType(), data);

        Document document = documents.save(new Document(owner, fileName, contentType, data.length, sha256(data)));
        contents.save(new DocumentContent(document.getId(), data));

        events.publishEvent(DocumentAuditEvent.success(DocumentAuditEvent.Action.UPLOAD, ownerId,
                document.getId(), ownerId, null, "file=" + fileName + " bytes=" + data.length));
        return document;
    }

    /** Metadata for the detail page. Needs at least VIEW. */
    @Transactional(readOnly = true)
    public Document getForDetails(Long documentId, Long userId) {
        Document document = access.requireAccess(documentId, userId, DocumentAction.VIEW);
        document.getOwner().getEmail(); // initialise for the view, open-in-view is off
        return document;
    }

    /** Bytes for inline viewing. Needs VIEW. Records one VIEW audit event. */
    @Transactional
    public StoredFile openForView(Long documentId, Long userId) {
        Document document = access.requireAccess(documentId, userId, DocumentAction.VIEW);
        if (!FileNames.isInlineSafe(document.getContentType())) {
            // Serving e.g. text/html inline would run script in our origin.
            throw new PreviewNotAvailableException();
        }
        StoredFile file = load(document);
        events.publishEvent(DocumentAuditEvent.success(DocumentAuditEvent.Action.VIEW, userId, documentId,
                document.getOwner().getId(), null, null));
        return file;
    }

    /** Bytes as an attachment. Needs DOWNLOAD. Records one DOWNLOAD audit event. */
    @Transactional
    public StoredFile openForDownload(Long documentId, Long userId) {
        Document document = access.requireAccess(documentId, userId, DocumentAction.DOWNLOAD);
        StoredFile file = load(document);
        events.publishEvent(DocumentAuditEvent.success(DocumentAuditEvent.Action.DOWNLOAD, userId, documentId,
                document.getOwner().getId(), null, null));
        return file;
    }

    /**
     * Owner (or admin) only. Removes the bytes and every share, and hides the
     * document from all lookups. The metadata row stays for the audit trail.
     */
    @Transactional
    public void delete(Long documentId, Long userId) {
        Document document = access.requireAccess(documentId, userId, DocumentAction.DELETE);
        shares.deleteAllForDocument(documentId);
        contents.deleteById(documentId);
        document.markDeleted();
        events.publishEvent(DocumentAuditEvent.success(DocumentAuditEvent.Action.DELETE, userId, documentId,
                document.getOwner().getId(), null, "file=" + document.getFileName()));
    }

    @Transactional(readOnly = true)
    public List<Document> listOwned(Long userId) {
        return documents.findByOwnerIdAndDeletedAtIsNullOrderByCreatedAtDesc(userId);
    }

    /** Documents shared with userId. Revoked shares no longer exist, so they never appear. */
    @Transactional(readOnly = true)
    public List<Share> listSharedWith(Long userId) {
        return shares.findActiveSharesForGrantee(userId);
    }

    private StoredFile load(Document document) {
        DocumentContent content = contents.findById(document.getId())
                .orElseThrow(() -> new IllegalStateException("Document " + document.getId() + " has no content"));
        return new StoredFile(document, content.getData());
    }

    private static String sha256(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
