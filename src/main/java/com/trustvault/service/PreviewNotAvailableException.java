package com.trustvault.service;

/** The file type is not on the inline allow-list, so it cannot be viewed in the browser. */
public class PreviewNotAvailableException extends RuntimeException {

    public PreviewNotAvailableException() {
        super("This file type cannot be previewed");
    }
}
