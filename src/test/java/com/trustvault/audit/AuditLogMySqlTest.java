package com.trustvault.audit;

import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.mysql.MySQLContainer;

/**
 * Runs the audit tests against a real MySQL 8.4 with the production Flyway migration and
 * its SIGNAL triggers, connecting as a non-root user like a real deployment. Needs Docker; skipped (not failed) when Docker is not running.
 */
@Testcontainers(disabledWithoutDocker = true)
class AuditLogMySqlTest extends AbstractAuditLogTest {

    @Container
    @ServiceConnection
    static final MySQLContainer MYSQL = new MySQLContainer("mysql:8.4")
            // Binary logging is on (as on managed MySQL hosts) and the app user is not SUPER,
            // so creating triggers needs this flag. Production needs the same setting.
            .withCommand("--log-bin-trust-function-creators=1");

    @Override
    void dropAuditTriggers() {
        jdbc.execute("DROP TRIGGER audit_log_no_update");
        jdbc.execute("DROP TRIGGER audit_log_no_delete");
    }

    @Override
    void createAuditTriggers() {
        jdbc.execute("""
                CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log FOR EACH ROW
                SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_log is append-only: UPDATE is not allowed'""");
        jdbc.execute("""
                CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log FOR EACH ROW
                SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_log is append-only: DELETE is not allowed'""");
    }
}
