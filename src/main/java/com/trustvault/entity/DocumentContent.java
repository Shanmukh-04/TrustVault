package com.trustvault.entity;

import jakarta.persistence.Basic;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.Lob;
import jakarta.persistence.Table;

/**
 * The bytes of a document, stored in the database so that the app keeps its
 * files across restarts on hosts with an ephemeral disk. One row per document,
 * sharing the document's id.
 *
 * Nothing serves these bytes except DocumentService, and only after
 * DocumentAccessService has allowed the request.
 */
@Entity
@Table(name = "document_contents")
public class DocumentContent {

    @Id
    @Column(name = "document_id")
    private Long documentId;

    @Lob
    @Basic(fetch = FetchType.LAZY)
    @Column(name = "data", nullable = false, columnDefinition = "LONGBLOB")
    private byte[] data;

    protected DocumentContent() {
    }

    public DocumentContent(Long documentId, byte[] data) {
        this.documentId = documentId;
        this.data = data;
    }

    public Long getDocumentId() {
        return documentId;
    }

    public byte[] getData() {
        return data;
    }
}
