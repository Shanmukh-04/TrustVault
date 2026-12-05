package com.trustvault.service;

import com.trustvault.entity.Document;

/** A document together with its bytes, returned only after an access check. */
public record StoredFile(Document document, byte[] data) {
}
