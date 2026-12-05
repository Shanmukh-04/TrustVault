package com.trustvault.audit;

import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.stereotype.Component;

import com.trustvault.repository.UserRepository;

/**
 * Turns Spring Security's own login events into audit rows, so the login code never has
 * to remember to do it. Spring publishes exactly one of these per authentication attempt
 * (via DefaultAuthenticationEventPublisher, registered in the security config).
 */
@Component
public class AuthenticationAuditListener {

    private final AuditService audit;
    private final UserRepository users;

    public AuthenticationAuditListener(AuditService audit, UserRepository users) {
        this.audit = audit;
        this.users = users;
    }

    @EventListener
    public void onSuccess(AuthenticationSuccessEvent event) {
        String email = event.getAuthentication().getName();
        Long userId = users.findByEmail(email).map(u -> u.getId()).orElse(null);
        audit.record(AuditEvent.success(AuditAction.LOGIN, userId, null, null).withActorEmail(email));
    }

    @EventListener
    public void onFailure(AbstractAuthenticationFailureEvent event) {
        // Only the email that was typed is recorded, never the password.
        audit.record(AuditEvent.loginFailed(event.getAuthentication().getName())
                .withDetails(event.getException().getClass().getSimpleName()));
    }
}
