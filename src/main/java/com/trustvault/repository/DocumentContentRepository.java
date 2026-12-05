package com.trustvault.repository;

import org.springframework.data.jpa.repository.JpaRepository;

import com.trustvault.entity.DocumentContent;

public interface DocumentContentRepository extends JpaRepository<DocumentContent, Long> {
}
