package com.trustvault.repository;

import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import com.trustvault.entity.Share;

public interface ShareRepository extends JpaRepository<Share, Long> {

    Optional<Share> findByDocumentIdAndGranteeId(Long documentId, Long granteeId);

    List<Share> findByDocumentIdOrderByGrantedAtAsc(Long documentId);

    @Query("select s from Share s join fetch s.document d join fetch d.owner "
            + "where s.grantee.id = :granteeId and d.deletedAt is null order by s.grantedAt desc")
    List<Share> findActiveSharesForGrantee(Long granteeId);

    @Modifying
    @Query("delete from Share s where s.document.id = :documentId and s.grantee.id = :granteeId")
    int deleteByDocumentIdAndGranteeId(Long documentId, Long granteeId);

    @Modifying
    @Query("delete from Share s where s.document.id = :documentId")
    int deleteAllForDocument(Long documentId);
}
