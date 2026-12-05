package com.trustvault.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.support.TransactionTemplate;

import com.trustvault.entity.User;
import com.trustvault.repository.UserRepository;

/**
 * The G5 tests. They run twice: against real MySQL (the production database, with the real
 * triggers) and against H2. Audit rows can never be deleted, so tests never clean the table:
 * they create fresh users and documents ids and compare counts before and after.
 */
@SpringBootTest(properties = "trustvault.audit.hmac-key=test-hmac-key")
@AutoConfigureMockMvc
abstract class AbstractAuditLogTest {

    @Autowired AuditService audit;
    @Autowired UserRepository users;
    @Autowired JdbcTemplate jdbc;
    @Autowired TransactionTemplate tx;
    @Autowired ApplicationEventPublisher events;
    @Autowired MockMvc mvc;

    User alice;
    User bob;
    long aliceDoc;
    long bobDoc;

    /** Lets a test play an attacker with direct database access. */
    abstract void dropAuditTriggers();

    abstract void createAuditTriggers();

    @BeforeEach
    void setUp() {
        alice = users.save(new User("Alice", unique("alice"), "x"));
        bob = users.save(new User("Bob", unique("bob"), "x"));
        aliceDoc = Math.abs(UUID.randomUUID().getMostSignificantBits() % 1_000_000_000L) + 1;
        bobDoc = aliceDoc + 1;
    }

    // ---- append-only ------------------------------------------------------------

    @Test
    void recordWritesOneChainedRowPerCall() {
        long before = rowCount();
        AuditEntry first = audit.record(AuditEvent.success(AuditAction.UPLOAD, alice.getId(), aliceDoc, alice.getId())
                .withDetails("file=a.pdf"));
        AuditEntry second = audit.record(AuditEvent.success(AuditAction.SHARE, alice.getId(), aliceDoc, alice.getId())
                .withTarget(bob.getId()).withDetails("permission=VIEW"));

        assertThat(rowCount()).isEqualTo(before + 2);
        assertThat(second.getSeq()).isEqualTo(first.getSeq() + 1);
        assertThat(second.getPrevHash()).isEqualTo(first.getEntryHash());
        assertThat(first.getActorEmail()).isEqualTo(alice.getEmail());
        assertThat(audit.verifyChain().valid()).isTrue();
    }

    @Test
    void databaseRejectsUpdate() {
        AuditEntry e = audit.record(AuditEvent.success(AuditAction.VIEW, bob.getId(), aliceDoc, alice.getId()));
        assertThatThrownBy(() -> jdbc.update("UPDATE audit_log SET actor_email = 'someone@else' WHERE id = ?", e.getId()))
                .isInstanceOf(DataAccessException.class)
                .hasMessageContaining("append-only");
        assertThat(jdbc.queryForObject("SELECT actor_email FROM audit_log WHERE id = ?", String.class, e.getId()))
                .isEqualTo(bob.getEmail());
    }

    @Test
    void databaseRejectsDelete() {
        AuditEntry e = audit.record(AuditEvent.success(AuditAction.DOWNLOAD, bob.getId(), aliceDoc, alice.getId()));
        assertThatThrownBy(() -> jdbc.update("DELETE FROM audit_log WHERE id = ?", e.getId()))
                .isInstanceOf(DataAccessException.class)
                .hasMessageContaining("append-only");
        assertThat(rowExists(e.getId())).isTrue();
    }

    @Test
    void chainHeadCannotBeRolledBackOrDeleted() {
        audit.record(AuditEvent.success(AuditAction.VIEW, alice.getId(), aliceDoc, alice.getId()));
        assertThatThrownBy(() -> jdbc.update("UPDATE audit_chain_head SET last_seq = last_seq - 1 WHERE id = 1"))
                .isInstanceOf(DataAccessException.class);
        assertThatThrownBy(() -> jdbc.update("DELETE FROM audit_chain_head"))
                .isInstanceOf(DataAccessException.class);
    }

    // ---- tamper evidence --------------------------------------------------------

    @Test
    void editingARowBehindTheAppsBackIsDetected() {
        AuditEntry e = audit.record(AuditEvent.success(AuditAction.DOWNLOAD, bob.getId(), aliceDoc, alice.getId()));
        dropAuditTriggers();
        try {
            jdbc.update("UPDATE audit_log SET action = 'VIEW' WHERE id = ?", e.getId());
            ChainVerification v = audit.verifyChain();
            assertThat(v.valid()).isFalse();
            assertThat(v.brokenAtSeq()).isEqualTo(e.getSeq());
        } finally {
            jdbc.update("UPDATE audit_log SET action = 'DOWNLOAD' WHERE id = ?", e.getId());
            createAuditTriggers();
        }
        assertThat(audit.verifyChain().valid()).isTrue();
    }

    @Test
    void deletingTheNewestRowIsDetected() {
        AuditEntry e = audit.record(AuditEvent.success(AuditAction.DELETE, alice.getId(), aliceDoc, alice.getId()));
        Map<String, Object> row = jdbc.queryForMap("SELECT * FROM audit_log WHERE id = ?", e.getId());
        dropAuditTriggers();
        try {
            jdbc.update("DELETE FROM audit_log WHERE id = ?", e.getId());
            ChainVerification v = audit.verifyChain();
            assertThat(v.valid()).isFalse();
            assertThat(v.problem()).contains("chain head");
        } finally {
            reinsert(row);
            createAuditTriggers();
        }
        assertThat(audit.verifyChain().valid()).isTrue();
    }

    // ---- exactly one row, no gaps -----------------------------------------------

    @Test
    void auditRowRollsBackWithTheActionThatFailed() {
        long before = rowCount();
        assertThatThrownBy(() -> tx.executeWithoutResult(status -> {
            audit.record(AuditEvent.success(AuditAction.SHARE, alice.getId(), aliceDoc, alice.getId()));
            throw new IllegalStateException("share failed after audit");
        })).isInstanceOf(IllegalStateException.class);

        assertThat(rowCount()).isEqualTo(before);
        assertThat(audit.verifyChain().valid()).isTrue();
    }

    @Test
    void concurrentWritersNeverForkTheChain() throws Exception {
        long before = rowCount();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Callable<AuditEntry>> jobs = new ArrayList<>();
            for (int i = 0; i < 80; i++) {
                jobs.add(() -> audit.record(AuditEvent.success(AuditAction.VIEW, bob.getId(), aliceDoc, alice.getId())));
            }
            for (Future<AuditEntry> f : pool.invokeAll(jobs)) {
                f.get();
            }
        } finally {
            pool.shutdown();
        }
        assertThat(rowCount()).isEqualTo(before + 80);
        assertThat(audit.verifyChain().valid()).isTrue();
    }

    // ---- login ------------------------------------------------------------------

    @Test
    void loginSuccessAndFailureEachWriteOneRowWithoutThePassword() {
        long before = rowCount();
        events.publishEvent(new AuthenticationSuccessEvent(
                UsernamePasswordAuthenticationToken.authenticated(alice.getEmail(), null, List.of())));
        events.publishEvent(new AuthenticationFailureBadCredentialsEvent(
                UsernamePasswordAuthenticationToken.unauthenticated(alice.getEmail(), "hunter2-secret"),
                new BadCredentialsException("bad")));

        assertThat(rowCount()).isEqualTo(before + 2);
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT action, outcome, actor_user_id, actor_email, details FROM audit_log ORDER BY seq DESC LIMIT 2");
        // Column lookups on these maps are case-insensitive.
        assertThat(rows.get(1).get("action")).isEqualTo("LOGIN");
        assertThat(((Number) rows.get(1).get("actor_user_id")).longValue()).isEqualTo(alice.getId());
        assertThat(rows.get(0).get("action")).isEqualTo("LOGIN_FAILED");
        assertThat(rows.get(0).get("outcome")).isEqualTo("DENIED");
        assertThat(rows.get(0).get("actor_email")).isEqualTo(alice.getEmail());
        assertThat(rows.toString()).doesNotContain("hunter2-secret");
    }

    @Test
    void signupWritesExactlyOneSignupRow(@Autowired com.trustvault.account.AccountService accounts) {
        long before = rowCount();
        var form = new com.trustvault.account.SignupForm();
        form.setName("Carol");
        form.setEmail(unique("carol"));
        form.setPassword("a-long-enough-password");
        form.setConfirmPassword("a-long-enough-password");
        User carol = accounts.register(form);

        assertThat(rowCount()).isEqualTo(before + 1);
        assertThat(jdbc.queryForObject("SELECT action FROM audit_log WHERE actor_user_id = ?", String.class,
                carol.getId())).isEqualTo("SIGNUP");
    }

    // ---- who can read it --------------------------------------------------------

    @Test
    void ownerSeesOnlyRowsAboutTheirOwnDocuments() {
        audit.record(AuditEvent.success(AuditAction.UPLOAD, alice.getId(), aliceDoc, alice.getId()));
        audit.record(AuditEvent.success(AuditAction.UPLOAD, bob.getId(), bobDoc, bob.getId()));
        audit.record(AuditEvent.denied(AuditAction.VIEW, bob.getId(), aliceDoc, alice.getId()));

        var aliceView = audit.visibleTo(alice, null, 0, 50).getContent();
        assertThat(aliceView).hasSize(2).allMatch(e -> e.getDocumentOwnerId().equals(alice.getId()));
        assertThat(aliceView).anyMatch(e -> e.getOutcome() == AuditOutcome.DENIED);

        // Bob names Alice's document id: the owner filter still applies, so he gets nothing.
        assertThat(audit.visibleTo(bob, aliceDoc, 0, 50).getContent()).isEmpty();
    }

    @Test
    void adminSeesEverything() {
        audit.record(AuditEvent.success(AuditAction.UPLOAD, alice.getId(), aliceDoc, alice.getId()));
        audit.record(AuditEvent.success(AuditAction.UPLOAD, bob.getId(), bobDoc, bob.getId()));
        jdbc.update("UPDATE users SET role = 'ADMIN' WHERE id = ?", bob.getId());
        User admin = users.findById(bob.getId()).orElseThrow();

        assertThat(audit.visibleTo(admin, aliceDoc, 0, 50).getContent()).hasSize(1);
        assertThat(audit.visibleTo(admin, null, 0, 500).getTotalElements()).isEqualTo(rowCount());
    }

    @Test
    void auditPageRequiresLoginAndHidesOtherOwnersRows() throws Exception {
        audit.record(AuditEvent.success(AuditAction.UPLOAD, alice.getId(), aliceDoc, alice.getId())
                .withDetails("file=alice-secret-plan.pdf"));

        mvc.perform(get("/audit")).andExpect(status().is3xxRedirection())
                .andExpect(header().string("Location", org.hamcrest.Matchers.endsWith("/login")));

        mvc.perform(get("/audit").with(user(alice.getEmail())))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("alice-secret-plan.pdf")));

        mvc.perform(get("/audit").param("documentId", Long.toString(aliceDoc)).with(user(bob.getEmail())))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.not(
                        org.hamcrest.Matchers.containsString("alice-secret-plan.pdf"))));
    }

    // ---- helpers ----------------------------------------------------------------

    long rowCount() {
        return jdbc.queryForObject("SELECT COUNT(*) FROM audit_log", Long.class);
    }

    boolean rowExists(long id) {
        return jdbc.queryForObject("SELECT COUNT(*) FROM audit_log WHERE id = ?", Long.class, id) == 1;
    }

    private void reinsert(Map<String, Object> row) {
        List<String> cols = new ArrayList<>(row.keySet());
        String sql = "INSERT INTO audit_log (" + String.join(", ", cols) + ") VALUES ("
                + String.join(", ", cols.stream().map(c -> "?").toList()) + ")";
        jdbc.update(sql, cols.stream().map(row::get).toArray());
    }

    private static String unique(String name) {
        return name + "-" + UUID.randomUUID() + "@example.test";
    }
}
