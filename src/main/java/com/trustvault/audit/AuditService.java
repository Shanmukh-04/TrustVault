package com.trustvault.audit;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import com.trustvault.entity.User;
import com.trustvault.entity.UserRole;
import com.trustvault.repository.UserRepository;

/**
 * The only way anything is written to the audit trail.
 *
 * <p>Features call {@link #record(AuditEvent)} inside their own transaction, so the action
 * and its audit row commit or roll back together: no action without a row, no row for an
 * action that did not happen.
 */
@Service
public class AuditService {

    static final String GENESIS_HASH = "0".repeat(64);
    private static final int DETAILS_MAX = 500;
    private static final int EMAIL_MAX = 150;
    private static final int VERIFY_BATCH = 500;

    private final AuditEntryRepository entries;
    private final AuditHasher hasher;
    private final JdbcTemplate jdbc;
    private final UserRepository users;
    private final Clock clock;

    public AuditService(AuditEntryRepository entries, AuditHasher hasher, JdbcTemplate jdbc, UserRepository users) {
        this(entries, hasher, jdbc, users, Clock.systemUTC());
    }

    AuditService(AuditEntryRepository entries, AuditHasher hasher, JdbcTemplate jdbc, UserRepository users,
            Clock clock) {
        this.entries = entries;
        this.hasher = hasher;
        this.jdbc = jdbc;
        this.users = users;
        this.clock = clock;
    }

    /**
     * Appends one row to the chain. Joins the caller's transaction if there is one.
     * If this throws, the caller's action must not go ahead (and will roll back with it).
     */
    @Transactional(propagation = Propagation.REQUIRED)
    public AuditEntry record(AuditEvent event) {
        // Lock the chain tip. Every writer queues here, so two concurrent actions can
        // never both link to the same previous row.
        Map<String, Object> head = jdbc.queryForMap(
                "SELECT last_seq, last_hash FROM audit_chain_head WHERE id = 1 FOR UPDATE");
        long seq = ((Number) head.get("last_seq")).longValue() + 1;
        String prevHash = (String) head.get("last_hash");

        Instant now = AuditHasher.truncate(clock.instant());
        String email = truncate(resolveEmail(event), EMAIL_MAX);
        String details = truncate(event.details(), DETAILS_MAX);
        String ip = currentClientIp();

        String hash = hasher.hash(seq, now, event.action(), event.outcome(), event.actorUserId(), email,
                event.documentId(), event.documentOwnerId(), event.targetUserId(), details, ip, prevHash);

        AuditEntry saved = entries.save(new AuditEntry(seq, now, event.action(), event.outcome(),
                event.actorUserId(), email, event.documentId(), event.documentOwnerId(), event.targetUserId(),
                details, ip, prevHash, hash));

        int moved = jdbc.update("UPDATE audit_chain_head SET last_seq = ?, last_hash = ? WHERE id = 1 AND last_seq = ?",
                seq, hash, seq - 1);
        if (moved != 1) {
            throw new IllegalStateException("Audit chain head moved unexpectedly; refusing to write");
        }
        return saved;
    }

    /**
     * Rows a user may read: everything for an admin, otherwise only rows about documents
     * they own. {@code documentId} optionally narrows to one document; for a non-admin it
     * is combined with the owner filter, so naming someone else's document id returns nothing.
     */
    @Transactional(readOnly = true)
    public Page<AuditEntry> visibleTo(User viewer, Long documentId, int page, int size) {
        Pageable pageable = PageRequest.of(Math.max(page, 0), Math.clamp(size, 1, 200));
        if (viewer.getRole() == UserRole.ADMIN) {
            return documentId == null
                    ? entries.findAllByOrderBySeqDesc(pageable)
                    : entries.findByDocumentIdOrderBySeqDesc(documentId, pageable);
        }
        return documentId == null
                ? entries.findByDocumentOwnerIdOrderBySeqDesc(viewer.getId(), pageable)
                : entries.findByDocumentOwnerIdAndDocumentIdOrderBySeqDesc(viewer.getId(), documentId, pageable);
    }

    /**
     * Recomputes every hash from the stored fields and checks that each row points at the
     * one before it, that sequence numbers have no gaps, and that the last row matches the
     * chain head (so rows cut off the end are noticed too).
     */
    @Transactional(readOnly = true)
    public ChainVerification verifyChain() {
        long expectedSeq = 1;
        String expectedPrev = GENESIS_HASH;
        long checked = 0;
        List<AuditEntry> batch;
        long after = 0;
        do {
            batch = entries.findBySeqGreaterThanOrderBySeqAsc(after, PageRequest.of(0, VERIFY_BATCH));
            for (AuditEntry e : batch) {
                if (e.getSeq() != expectedSeq) {
                    return ChainVerification.broken(checked, expectedSeq,
                            "row " + expectedSeq + " is missing (next row found is " + e.getSeq() + ")");
                }
                if (!e.getPrevHash().equals(expectedPrev)) {
                    return ChainVerification.broken(checked, e.getSeq(), "does not link to the previous row");
                }
                if (!hasher.hash(e).equals(e.getEntryHash())) {
                    return ChainVerification.broken(checked, e.getSeq(), "contents do not match its hash");
                }
                expectedPrev = e.getEntryHash();
                expectedSeq++;
                checked++;
                after = e.getSeq();
            }
        } while (batch.size() == VERIFY_BATCH);

        Map<String, Object> head = jdbc.queryForMap("SELECT last_seq, last_hash FROM audit_chain_head WHERE id = 1");
        long headSeq = ((Number) head.get("last_seq")).longValue();
        if (headSeq != checked || !expectedPrev.equals(head.get("last_hash"))) {
            return ChainVerification.broken(checked, checked + 1,
                    "chain head says " + headSeq + " rows but only " + checked + " are present");
        }
        return ChainVerification.ok(checked);
    }

    private String resolveEmail(AuditEvent event) {
        if (event.actorEmail() != null || event.actorUserId() == null) {
            return event.actorEmail();
        }
        return users.findById(event.actorUserId()).map(User::getEmail).orElse(null);
    }

    private static String currentClientIp() {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attrs) {
            return truncate(attrs.getRequest().getRemoteAddr(), 45);
        }
        return null;
    }

    private static String truncate(String s, int max) {
        return s == null || s.length() <= max ? s : s.substring(0, max);
    }
}
