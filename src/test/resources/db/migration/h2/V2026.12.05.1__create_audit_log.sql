-- H2 copy of db/migration/mysql/V2026.12.05.1__create_audit_log.sql, used only by tests
-- that run on H2. Same tables; the triggers are Java (H2AuditTrigger) because
-- H2 has no SIGNAL statement. Keep the two files in step.

CREATE TABLE audit_log (
    id                BIGINT       NOT NULL AUTO_INCREMENT,
    seq               BIGINT       NOT NULL,
    created_at        TIMESTAMP(6) NOT NULL,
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
    CONSTRAINT uk_audit_log_seq UNIQUE (seq)
);
CREATE INDEX idx_audit_log_owner ON audit_log (document_owner_id, seq);
CREATE INDEX idx_audit_log_document ON audit_log (document_id, seq);

CREATE TABLE audit_chain_head (
    id        TINYINT  NOT NULL,
    last_seq  BIGINT   NOT NULL,
    last_hash CHAR(64) NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT ck_audit_chain_head_single CHECK (id = 1)
);

INSERT INTO audit_chain_head (id, last_seq, last_hash)
VALUES (1, 0, '0000000000000000000000000000000000000000000000000000000000000000');

CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
FOR EACH ROW CALL 'com.trustvault.audit.H2AuditTrigger';
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
FOR EACH ROW CALL 'com.trustvault.audit.H2AuditTrigger';
CREATE TRIGGER audit_chain_head_forward_only BEFORE UPDATE ON audit_chain_head
FOR EACH ROW CALL 'com.trustvault.audit.H2AuditTrigger';
CREATE TRIGGER audit_chain_head_no_delete BEFORE DELETE ON audit_chain_head
FOR EACH ROW CALL 'com.trustvault.audit.H2AuditTrigger';
