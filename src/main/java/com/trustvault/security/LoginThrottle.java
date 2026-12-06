package com.trustvault.security;

import java.io.IOException;

import org.springframework.context.event.EventListener;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import com.trustvault.audit.AuditEvent;
import com.trustvault.audit.AuditService;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Runs before Spring Security's login filter. A POST /login for an email that is
 * locked out is refused before the password is checked, and recorded in the audit
 * trail as a failed login with details "LOCKED". Login results feed the limiter
 * through Spring Security's authentication events.
 */
@Component
public class LoginThrottle {

    private static final RequestMatcher LOGIN_POST =
            PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, "/login");

    private final LoginAttemptLimiter limiter;
    private final AuditService audit;

    public LoginThrottle(LoginAttemptLimiter limiter, AuditService audit) {
        this.limiter = limiter;
        this.audit = audit;
    }

    @EventListener
    public void onFailure(AbstractAuthenticationFailureEvent event) {
        limiter.recordFailure(event.getAuthentication().getName());
    }

    @EventListener
    public void onSuccess(AuthenticationSuccessEvent event) {
        limiter.recordSuccess(event.getAuthentication().getName());
    }

    /** Not a bean of its own, so Spring Boot does not also register it outside the security chain. */
    OncePerRequestFilter filter() {
        return new OncePerRequestFilter() {
            @Override
            protected boolean shouldNotFilter(HttpServletRequest request) {
                return !LOGIN_POST.matches(request);
            }

            @Override
            protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                    FilterChain chain) throws ServletException, IOException {
                String email = request.getParameter("email");
                if (email != null && limiter.isBlocked(email)) {
                    audit.record(AuditEvent.loginFailed(email).withDetails("LOCKED"));
                    response.sendRedirect(request.getContextPath() + "/login?locked");
                    return;
                }
                chain.doFilter(request, response);
            }
        };
    }
}
