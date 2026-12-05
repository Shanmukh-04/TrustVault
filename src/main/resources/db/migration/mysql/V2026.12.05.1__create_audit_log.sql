-- Append-only, hash-chained audit trail (guarantee G5).
--
-- Every row stores the HMAC of the previous row (prev_hash) and its own HMAC
-- (entry_hash), computed by AuditService over all the row's fields. Changing,
-- removing or reordering any row breaks the chain, which /audit/verify reports.
--
-- No foreign keys on purpose: audit rows must outlive the users and documents
-- they describe, so ids are copied in (plus the actor's email as a snapshot).

CREATE TABLE audit_log (
    id                BIGINT       NOT NULL AUTO_INCREMENT,
    seq               BIGINT       NOT NULL,
    created_at        DATETIME(6)  NOT NULL,
    action            VARCHAR(20)  NOT NULL,
    outcome           VARCHAR(10)  NOT NULL,
    actor_user_id     BIGINT       NULL,
    actor_email       VARCHAR(150) NULL,
    document_id       BIGINT       NULL,
    document_owner_id BIGINT       NULL,
    target_user_id    BIGINT       NULL,
    details           VARCHAR(500) NULL,
    client_ip         VARCHAR(45)  NULL,
    prev_hash         CHAR(64)     NOT NULL,
    entry_hash        CHAR(64)     NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uk_audit_log_seq UNIQUE (seq),
    INDEX idx_audit_log_owner (document_owner_id, seq),
    INDEX idx_audit_log_document (document_id, seq)
);

-- One row holding the tip of the chain. Writers lock it (SELECT ... FOR UPDATE)
-- so concurrent inserts are serialised and can never fork the chain.
CREATE TABLE audit_chain_head (
    id        TINYINT  NOT NULL,
    last_seq  BIGINT   NOT NULL,
    last_hash CHAR(64) NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT ck_audit_chain_head_single CHECK (id = 1)
);

INSERT INTO audit_chain_head (id, last_seq, last_hash)
VALUES (1, 0, '0000000000000000000000000000000000000000000000000000000000000000');

-- The database itself refuses to change or remove audit rows, whatever the
-- application code does.
CREATE TRIGGER audit_log_no_update
BEFORE UPDATE ON audit_log
FOR EACH ROW
SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_log is append-only: UPDATE is not allowed';

CREATE TRIGGER audit_log_no_delete
BEFORE DELETE ON audit_log
FOR EACH ROW
SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_log is append-only: DELETE is not allowed';

-- The chain head may only move forward one step at a time and never be removed,
-- so nobody can roll it back to hide rows cut off the end of the log.
CREATE TRIGGER audit_chain_head_forward_only
BEFORE UPDATE ON audit_chain_head
FOR EACH ROW
BEGIN
    IF NEW.id <> OLD.id OR NEW.last_seq <> OLD.last_seq + 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_chain_head can only advance by one';
    END IF;
END;

CREATE TRIGGER audit_chain_head_no_delete
BEFORE DELETE ON audit_chain_head
FOR EACH ROW
SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_chain_head cannot be deleted';
