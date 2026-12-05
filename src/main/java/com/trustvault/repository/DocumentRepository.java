package com.trustvault.repository;

import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;

import com.trustvault.entity.Document;

public interface DocumentRepository extends JpaRepository<Document, Long> {

    /** Deleted documents are treated as if they never existed. */
    Optional<Document> findByIdAndDeletedAtIsNull(Long id);

    List<Document> findByOwnerIdAndDeletedAtIsNullOrderByCreatedAtDesc(Long ownerId);
}
