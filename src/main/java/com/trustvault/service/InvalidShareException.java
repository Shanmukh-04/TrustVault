package com.trustvault.service;

/** A share or revoke request that cannot be done (unknown user, nothing to revoke). Answered with 400. */
public class InvalidShareException extends RuntimeException {

    public InvalidShareException(String message) {
        super(message);
    }
}
