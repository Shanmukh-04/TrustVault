-- Documents, their bytes, and who they are shared with.
-- Bytes are kept apart from metadata so listing documents never reads files.

CREATE TABLE documents (
    id           BIGINT       NOT NULL AUTO_INCREMENT,
    owner_id     BIGINT       NOT NULL,
    file_name    VARCHAR(255) NOT NULL,
    content_type VARCHAR(150) NOT NULL,
    size_bytes   BIGINT       NOT NULL,
    sha256       VARCHAR(64)  NOT NULL,
    created_at   TIMESTAMP(6) NOT NULL,
    deleted_at   TIMESTAMP(6) NULL,
    PRIMARY KEY (id),
    CONSTRAINT fk_documents_owner FOREIGN KEY (owner_id) REFERENCES users (id)
);

CREATE INDEX idx_documents_owner ON documents (owner_id);

CREATE TABLE document_contents (
    document_id BIGINT   NOT NULL,
    data        LONGBLOB NOT NULL,
    PRIMARY KEY (document_id),
    CONSTRAINT fk_document_contents_document FOREIGN KEY (document_id) REFERENCES documents (id)
);

-- One row per (document, grantee). Revoking deletes the row.
CREATE TABLE shares (
    id          BIGINT       NOT NULL AUTO_INCREMENT,
    document_id BIGINT       NOT NULL,
    grantee_id  BIGINT       NOT NULL,
    permission  VARCHAR(20)  NOT NULL,
    granted_at  TIMESTAMP(6) NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uk_share_document_grantee UNIQUE (document_id, grantee_id),
    CONSTRAINT fk_shares_document FOREIGN KEY (document_id) REFERENCES documents (id),
    CONSTRAINT fk_shares_grantee FOREIGN KEY (grantee_id) REFERENCES users (id),
    CONSTRAINT ck_shares_permission CHECK (permission IN ('VIEW', 'DOWNLOAD'))
);

CREATE INDEX idx_shares_grantee ON shares (grantee_id);
