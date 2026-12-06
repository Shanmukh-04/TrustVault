package com.trustvault.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.WebAttributes;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

/**
 * Central web security rules.
 *
 * Deny-by-default: only the login/signup pages, static CSS and the health check are public.
 * Everything else needs an authenticated server-side session. Per-document authorisation
 * (owner / shared-with) is NOT decided here; it is checked in the service layer on every request.
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    /** BCrypt work factor. 12 is roughly 250 ms per hash on a laptop: slow for attackers, fine for logins. */
    static final int BCRYPT_STRENGTH = 12;

    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(BCRYPT_STRENGTH);
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, LoginThrottle loginThrottle) throws Exception {
        http
            // Too many wrong passwords for one email: refuse further tries for a while.
            .addFilterBefore(loginThrottle.filter(), UsernamePasswordAuthenticationFilter.class)

            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/login", "/signup", "/css/**", "/api/health", "/error").permitAll()
                .anyRequest().authenticated())

            .formLogin(form -> form
                .loginPage("/login")
                .usernameParameter("email")
                .passwordParameter("password")
                .defaultSuccessUrl("/", true)
                .failureUrl("/login?error")
                .permitAll())

            // Logout must be a POST carrying the CSRF token, so another site cannot log users out.
            .logout(logout -> logout
                .logoutUrl("/logout")
                .logoutSuccessUrl("/login?logout")
                .invalidateHttpSession(true)
                .clearAuthentication(true)
                .deleteCookies("JSESSIONID"))

            // Sessions live on the server; the browser only holds the random JSESSIONID.
            // A new session id is issued at login so a planted (fixated) id is useless.
            .sessionManagement(session -> session
                .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
                .sessionFixation(fixation -> fixation.changeSessionId()))

            // CSRF protection is on (the default) for every state-changing request.
            // Thymeleaf adds the hidden _csrf field to every th:action form automatically.

            // API calls without a session get a plain 401 instead of a redirect to the login page.
            // Denials (including a stale or missing CSRF token) keep their 403 status, but the
            // exception is kept on the request so the error page can explain an expired session.
            .exceptionHandling(ex -> ex
                .authenticationEntryPoint(entryPoint())
                .accessDeniedHandler(accessDeniedHandler()))

            .headers(headers -> headers
                .frameOptions(frame -> frame.deny())
                .referrerPolicy(referrer -> referrer.policy(ReferrerPolicy.SAME_ORIGIN))
                .contentSecurityPolicy(csp -> csp.policyDirectives(
                    "default-src 'self'; object-src 'none'; base-uri 'self'; "
                        + "form-action 'self'; frame-ancestors 'none'")));

        return http.build();
    }

    private static AccessDeniedHandler accessDeniedHandler() {
        return (request, response, denied) -> {
            request.setAttribute(WebAttributes.ACCESS_DENIED_403, denied);
            response.sendError(HttpStatus.FORBIDDEN.value());
        };
    }

    /** Pages redirect to /login; anything under /api/ gets 401 so scripts see a clear failure. */
    private static AuthenticationEntryPoint entryPoint() {
        RequestMatcher api = PathPatternRequestMatcher.withDefaults().matcher("/api/**");
        AuthenticationEntryPoint unauthorized = new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED);
        AuthenticationEntryPoint loginPage = new LoginUrlAuthenticationEntryPoint("/login");
        return (request, response, authException) ->
            (api.matches(request) ? unauthorized : loginPage).commence(request, response, authException);
    }
}
