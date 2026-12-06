package com.trustvault.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;

import com.trustvault.entity.User;
import com.trustvault.repository.UserRepository;

/** A13: after 5 wrong passwords even the right one is refused, and the refusal is audited. */
@SpringBootTest
@AutoConfigureMockMvc
class LoginThrottleHttpTest {

    private static final String EMAIL = "throttle@example.com";
    private static final String PASSWORD = "correct horse battery";

    @Autowired MockMvc mvc;
    @Autowired UserRepository users;
    @Autowired PasswordEncoder encoder;
    @Autowired LoginAttemptLimiter limiter;
    @Autowired JdbcTemplate jdbc;

    @BeforeEach
    void setUp() {
        limiter.clear();
        if (users.findByEmail(EMAIL).isEmpty()) {
            users.save(new User("Throttle", EMAIL, encoder.encode(PASSWORD)));
        }
    }

    @Test
    void fiveWrongPasswordsLockTheAccountEvenForTheRightPassword() throws Exception {
        for (int i = 0; i < LoginAttemptLimiter.MAX_FAILURES; i++) {
            mvc.perform(formLogin("/login").userParameter("email").user(EMAIL).password("wrong"))
                    .andExpect(redirectedUrl("/login?error"));
        }
        Integer lockedBefore = lockedRows();
        mvc.perform(formLogin("/login").userParameter("email").user(EMAIL).password(PASSWORD))
                .andExpect(redirectedUrl("/login?locked"))
                .andExpect(unauthenticated());
        assertThat(lockedRows()).isEqualTo(lockedBefore + 1);
    }

    @Test
    void unknownEmailLocksTheSameWaySoLockingRevealsNothing() throws Exception {
        for (int i = 0; i < LoginAttemptLimiter.MAX_FAILURES; i++) {
            mvc.perform(formLogin("/login").userParameter("email").user("nobody@example.com").password("x"));
        }
        mvc.perform(formLogin("/login").userParameter("email").user("nobody@example.com").password("x"))
                .andExpect(redirectedUrl("/login?locked"));
    }

    @Test
    void otherAccountsAreNotAffected() throws Exception {
        for (int i = 0; i < LoginAttemptLimiter.MAX_FAILURES; i++) {
            mvc.perform(formLogin("/login").userParameter("email").user("victim@example.com").password("x"));
        }
        mvc.perform(formLogin("/login").userParameter("email").user(EMAIL).password(PASSWORD))
                .andExpect(authenticated());
    }

    private Integer lockedRows() {
        return jdbc.queryForObject(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'LOGIN_FAILED' AND details = 'LOCKED'", Integer.class);
    }
}
