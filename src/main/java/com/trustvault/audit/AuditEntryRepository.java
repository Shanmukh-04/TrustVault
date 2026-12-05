package com.trustvault.audit;

import java.util.List;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.repository.Repository;

/**
 * Deliberately extends {@link Repository}, not JpaRepository: the only write it offers
 * is {@code save} of a new row. There is no delete or bulk update method to call.
 */
public interface AuditEntryRepository extends Repository<AuditEntry, Long> {

    AuditEntry save(AuditEntry entry);

    Page<AuditEntry> findAllByOrderBySeqDesc(Pageable pageable);

    Page<AuditEntry> findByDocumentIdOrderBySeqDesc(Long documentId, Pageable pageable);

    Page<AuditEntry> findByDocumentOwnerIdOrderBySeqDesc(Long documentOwnerId, Pageable pageable);

    Page<AuditEntry> findByDocumentOwnerIdAndDocumentIdOrderBySeqDesc(Long documentOwnerId, Long documentId,
            Pageable pageable);

    /** Rows in chain order, a batch at a time, for verification. */
    List<AuditEntry> findBySeqGreaterThanOrderBySeqAsc(long afterSeq, Pageable pageable);

    long count();
}
