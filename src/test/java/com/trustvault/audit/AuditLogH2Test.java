package com.trustvault.audit;

import org.springframework.test.context.TestPropertySource;

/** The same audit tests on H2 (MySQL mode), using the H2 copy of the migration. */
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:audit;MODE=MySQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.jpa.hibernate.ddl-auto=update"
})
class AuditLogH2Test extends AbstractAuditLogTest {

    @Override
    void dropAuditTriggers() {
        jdbc.execute("DROP TRIGGER audit_log_no_update");
        jdbc.execute("DROP TRIGGER audit_log_no_delete");
    }

    @Override
    void createAuditTriggers() {
        jdbc.execute("CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log "
                + "FOR EACH ROW CALL 'com.trustvault.audit.H2AuditTrigger'");
        jdbc.execute("CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log "
                + "FOR EACH ROW CALL 'com.trustvault.audit.H2AuditTrigger'");
    }
}
