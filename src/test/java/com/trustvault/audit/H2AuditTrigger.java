package com.trustvault.audit;

import java.sql.Connection;
import java.sql.SQLException;

import org.h2.api.Trigger;

/**
 * H2 stand-in for the MySQL SIGNAL triggers in the audit migration, so tests on H2
 * get the same append-only behaviour as production.
 */
public class H2AuditTrigger implements Trigger {

    private String table;

    @Override
    public void init(Connection conn, String schemaName, String triggerName, String tableName,
            boolean before, int type) {
        this.table = tableName.toUpperCase();
    }

    @Override
    public void fire(Connection conn, Object[] oldRow, Object[] newRow) throws SQLException {
        if ("AUDIT_LOG".equals(table)) {
            throw new SQLException("audit_log is append-only: " + (newRow == null ? "DELETE" : "UPDATE")
                    + " is not allowed", "45000");
        }
        // audit_chain_head: columns are (id, last_seq, last_hash)
        if (newRow == null) {
            throw new SQLException("audit_chain_head cannot be deleted", "45000");
        }
        long oldSeq = ((Number) oldRow[1]).longValue();
        long newSeq = ((Number) newRow[1]).longValue();
        if (!oldRow[0].equals(newRow[0]) || newSeq != oldSeq + 1) {
            throw new SQLException("audit_chain_head can only advance by one", "45000");
        }
    }
}
