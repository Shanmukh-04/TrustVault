package com.trustvault.web;

import org.springframework.context.ApplicationEventPublisher;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.servlet.ModelAndView;

import com.trustvault.service.DocumentAuditEvent;
import com.trustvault.service.DocumentForbiddenException;
import com.trustvault.service.DocumentNotFoundException;
import com.trustvault.service.PreviewNotAvailableException;

/**
 * Turns access denials into 404 and 403 pages and records each refused attempt
 * in the audit trail. This runs after the service transaction has rolled back,
 * so the audit module writes the denial in a transaction of its own.
 */
@ControllerAdvice
public class DocumentExceptionHandler {

    private final ApplicationEventPublisher events;

    public DocumentExceptionHandler(ApplicationEventPublisher events) {
        this.events = events;
    }

    @ExceptionHandler(DocumentNotFoundException.class)
    public ModelAndView notFound(DocumentNotFoundException e) {
        recordDenied(e.getAction(), e.getUserId(), e.getDocumentId(), e.getDocumentOwnerId());
        return page(HttpStatus.NOT_FOUND, "Document not found",
                "This document does not exist, or you do not have access to it.");
    }

    @ExceptionHandler(DocumentForbiddenException.class)
    public ModelAndView forbidden(DocumentForbiddenException e) {
        recordDenied(e.getAction(), e.getUserId(), e.getDocumentId(), e.getDocumentOwnerId());
        return page(HttpStatus.FORBIDDEN, "Not allowed", e.getMessage() + ".");
    }

    @ExceptionHandler(PreviewNotAvailableException.class)
    public ModelAndView noPreview(PreviewNotAvailableException e) {
        return page(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "No preview",
                "This file type cannot be shown in the browser.");
    }

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public ModelAndView tooLarge(MaxUploadSizeExceededException e) {
        return page(HttpStatus.PAYLOAD_TOO_LARGE, "File too large", "Files can be at most 10 MB.");
    }

    private void recordDenied(com.trustvault.entity.DocumentAction action, Long userId, Long documentId,
            Long ownerId) {
        if (action == null || userId == null) {
            return;
        }
        events.publishEvent(DocumentAuditEvent.denied(DocumentAuditEvent.Action.valueOf(action.name()),
                userId, documentId, ownerId));
    }

    private static ModelAndView page(HttpStatus status, String title, String message) {
        ModelAndView mav = new ModelAndView("documents/error");
        mav.setStatus(status);
        mav.addObject("status", status.value());
        mav.addObject("title", title);
        mav.addObject("message", message);
        return mav;
    }
}
