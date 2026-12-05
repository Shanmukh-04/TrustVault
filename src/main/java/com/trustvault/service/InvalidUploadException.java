package com.trustvault.service;

/** A rejected upload (empty, too large, unreadable). Answered with 400. */
public class InvalidUploadException extends RuntimeException {

    public InvalidUploadException(String message) {
        super(message);
    }
}
