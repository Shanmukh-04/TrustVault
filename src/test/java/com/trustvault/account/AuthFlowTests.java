package com.trustvault.account;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.model;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;

import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.event.ApplicationEvents;
import org.springframework.test.context.event.RecordApplicationEvents;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import com.trustvault.entity.User;
import com.trustvault.entity.UserRole;
import com.trustvault.repository.UserRepository;

/**
 * End-to-end tests for signup, login, sessions and CSRF, through the real security filter chain.
 */
@SpringBootTest
@AutoConfigureMockMvc
@RecordApplicationEvents
class AuthFlowTests {

    private static final String PASSWORD = "correct horse battery";

    @Autowired
    MockMvc mvc;

    @Autowired
    UserRepository users;

    @Autowired
    PasswordEncoder passwordEncoder;

    @Autowired
    ApplicationEvents events;

    @Autowired
    JdbcTemplate jdbc;

    @BeforeEach
    void cleanUsers() {
        // Other test classes share this database; documents and shares point at users.
        jdbc.update("DELETE FROM shares");
        jdbc.update("DELETE FROM document_contents");
        jdbc.update("DELETE FROM documents");
        users.deleteAll();
    }

    private void signup(String email, String password) throws Exception {
        mvc.perform(post("/signup").with(csrf())
                .param("name", "Alice")
                .param("email", email)
                .param("password", password)
                .param("confirmPassword", password))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrl("/login?registered"));
    }

    // ---- Protected pages -------------------------------------------------------------------

    @Test
    void anonymousUserIsRedirectedToLoginForPages() throws Exception {
        mvc.perform(get("/"))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrl("/login"));
        mvc.perform(get("/documents/1"))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrl("/login"));
    }

    @Test
    void anonymousApiCallGets401NotARedirect() throws Exception {
        mvc.perform(get("/api/documents/1")).andExpect(status().isUnauthorized());
    }

    @Test
    void publicPagesAreReachable() throws Exception {
        mvc.perform(get("/login")).andExpect(status().isOk());
        mvc.perform(get("/signup")).andExpect(status().isOk());
        mvc.perform(get("/api/health")).andExpect(status().isOk());
    }

    // ---- Signup ---------------------------------------------------------------------------

    @Test
    void signupStoresBcryptHashNotPlainPassword() throws Exception {
        signup("alice@example.com", PASSWORD);

        User saved = users.findByEmail("alice@example.com").orElseThrow();
        assertThat(saved.getPasswordHash()).isNotEqualTo(PASSWORD).startsWith("$2a$12$");
        assertThat(passwordEncoder.matches(PASSWORD, saved.getPasswordHash())).isTrue();
        assertThat(saved.getRole()).isEqualTo(UserRole.USER);
    }

    @Test
    void signupCannotMassAssignAdminRole() throws Exception {
        mvc.perform(post("/signup").with(csrf())
                .param("name", "Mallory")
                .param("email", "mallory@example.com")
                .param("password", PASSWORD)
                .param("confirmPassword", PASSWORD)
                .param("role", "ADMIN"))
            .andExpect(status().is3xxRedirection());

        assertThat(users.findByEmail("mallory@example.com").orElseThrow().getRole()).isEqualTo(UserRole.USER);
    }

    @Test
    void signupNormalisesEmailAndRejectsDuplicates() throws Exception {
        signup("Alice@Example.com ", PASSWORD);
        assertThat(users.existsByEmail("alice@example.com")).isTrue();

        mvc.perform(post("/signup").with(csrf())
                .param("name", "Alice again")
                .param("email", "ALICE@example.com")
                .param("password", PASSWORD)
                .param("confirmPassword", PASSWORD))
            .andExpect(status().isOk())
            .andExpect(model().attributeHasFieldErrors("form", "email"));
        assertThat(users.count()).isEqualTo(1);
    }

    @Test
    void signupRejectsShortOrMismatchedOrOverlongPasswords() throws Exception {
        mvc.perform(post("/signup").with(csrf())
                .param("name", "Bob").param("email", "bob@example.com")
                .param("password", "short").param("confirmPassword", "short"))
            .andExpect(status().isOk())
            .andExpect(model().attributeHasFieldErrors("form", "password"));

        mvc.perform(post("/signup").with(csrf())
                .param("name", "Bob").param("email", "bob@example.com")
                .param("password", PASSWORD).param("confirmPassword", PASSWORD + "x"))
            .andExpect(status().isOk())
            .andExpect(model().attributeHasFieldErrors("form", "confirmPassword"));

        // 30 three-byte characters = 90 bytes: over BCrypt's 72-byte limit even though only 30 chars.
        String longUnicode = "€".repeat(30);
        mvc.perform(post("/signup").with(csrf())
                .param("name", "Bob").param("email", "bob@example.com")
                .param("password", longUnicode).param("confirmPassword", longUnicode))
            .andExpect(status().isOk())
            .andExpect(model().attributeHasFieldErrors("form", "password"));

        assertThat(users.count()).isZero();
    }

    // ---- CSRF -----------------------------------------------------------------------------

    @Test
    void signupWithoutCsrfTokenIsForbidden() throws Exception {
        mvc.perform(post("/signup")
                .param("name", "Eve").param("email", "eve@example.com")
                .param("password", PASSWORD).param("confirmPassword", PASSWORD))
            .andExpect(status().isForbidden());
        assertThat(users.count()).isZero();
    }

    @Test
    void loginWithoutCsrfTokenIsForbidden() throws Exception {
        signup("alice@example.com", PASSWORD);
        mvc.perform(post("/login").param("email", "alice@example.com").param("password", PASSWORD))
            .andExpect(status().isForbidden())
            .andExpect(unauthenticated());
    }

    @Test
    void formsContainCsrfToken() throws Exception {
        mvc.perform(get("/login")).andExpect(content().string(
            org.hamcrest.Matchers.containsString("name=\"_csrf\"")));
        mvc.perform(get("/signup")).andExpect(content().string(
            org.hamcrest.Matchers.containsString("name=\"_csrf\"")));
    }

    // ---- Login / sessions -----------------------------------------------------------------

    @Test
    void loginWithCorrectPasswordSucceedsAndPublishesSuccessEvent() throws Exception {
        signup("alice@example.com", PASSWORD);

        mvc.perform(formLogin("/login").user("email", "alice@example.com").password(PASSWORD))
            .andExpect(redirectedUrl("/"))
            .andExpect(authenticated().withUsername("alice@example.com").withRoles("USER"));

        assertThat(events.stream(AuthenticationSuccessEvent.class)).hasSize(1);
    }

    @Test
    void loginIsCaseInsensitiveOnEmail() throws Exception {
        signup("alice@example.com", PASSWORD);
        mvc.perform(formLogin("/login").user("email", "ALICE@Example.com").password(PASSWORD))
            .andExpect(authenticated().withUsername("alice@example.com"));
    }

    @Test
    void wrongPasswordAndUnknownEmailFailTheSameWay() throws Exception {
        signup("alice@example.com", PASSWORD);

        mvc.perform(formLogin("/login").user("email", "alice@example.com").password("wrong password"))
            .andExpect(redirectedUrl("/login?error"))
            .andExpect(unauthenticated());
        mvc.perform(formLogin("/login").user("email", "nobody@example.com").password(PASSWORD))
            .andExpect(redirectedUrl("/login?error"))
            .andExpect(unauthenticated());

        assertThat(events.stream(AbstractAuthenticationFailureEvent.class)).hasSize(2);
    }

    @Test
    void sessionIdChangesOnLoginToPreventFixation() throws Exception {
        signup("alice@example.com", PASSWORD);
        MockHttpSession session = new MockHttpSession();
        String before = session.getId();

        MvcResult result = mvc.perform(post("/login").with(csrf()).session(session)
                // Simulate the browser presenting this (possibly attacker-planted) session id.
                .with(request -> {
                    request.setRequestedSessionId(before);
                    request.setRequestedSessionIdValid(true);
                    return request;
                })
                .param("email", "alice@example.com").param("password", PASSWORD))
            .andExpect(authenticated())
            .andReturn();

        assertThat(result.getRequest().getSession(false).getId()).isNotEqualTo(before);
        assertThat(session.getId()).isNotEqualTo(before);
    }

    @Test
    void loggedInSessionReachesHomeAndLogoutEndsIt() throws Exception {
        signup("alice@example.com", PASSWORD);
        MvcResult login = mvc.perform(formLogin("/login").user("email", "alice@example.com").password(PASSWORD))
            .andReturn();
        MockHttpSession session = (MockHttpSession) login.getRequest().getSession(false);

        mvc.perform(get("/").session(session))
            .andExpect(status().isOk())
            .andExpect(content().string(org.hamcrest.Matchers.containsString("alice@example.com")));

        // GET /logout must not log out (it would be a CSRF hole); only POST with a token does.
        mvc.perform(post("/logout").session(session)).andExpect(status().isForbidden());
        mvc.perform(post("/logout").with(csrf()).session(session))
            .andExpect(redirectedUrl("/login?logout"));

        assertThat(session.isInvalid()).isTrue();
        mvc.perform(get("/").session(session)).andExpect(status().is3xxRedirection());
    }

    @Test
    void securityHeadersAreSent() throws Exception {
        mvc.perform(get("/login"))
            .andExpect(header().string("X-Frame-Options", "DENY"))
            .andExpect(header().string("X-Content-Type-Options", "nosniff"))
            .andExpect(header().exists("Content-Security-Policy"));
    }
}
