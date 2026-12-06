package com.trustvault.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;

import com.trustvault.entity.SharePermission;
import com.trustvault.entity.User;
import com.trustvault.repository.ShareRepository;
import com.trustvault.repository.UserRepository;
import com.trustvault.security.TrustVaultUserDetails;
import com.trustvault.service.DocumentService;
import com.trustvault.service.SharingService;

/**
 * A signed-in user who guesses someone else's document link: every refused
 * request gets the designed status code, changes nothing, and leaves exactly
 * one DENIED row in the audit log attributed to the guesser and visible to the owner.
 */
@SpringBootTest(properties = "trustvault.audit.hmac-key=test-hmac-key")
@AutoConfigureMockMvc
class GuessedLinkAuditTest {

    @Autowired MockMvc mvc;
    @Autowired UserRepository users;
    @Autowired ShareRepository shares;
    @Autowired DocumentService documents;
    @Autowired SharingService sharing;
    @Autowired AuditService audit;
    @Autowired JdbcTemplate jdbc;

    User owner;
    User viewer;
    User stranger;
    Long docId;

    @BeforeEach
    void setUp() {
        owner = newUser("owner");
        viewer = newUser("viewer");
        stranger = newUser("stranger");
        docId = documents.upload(owner.getId(),
                new MockMultipartFile("file", "plan.txt", "text/plain", "top secret".getBytes())).getId();
        sharing.share(docId, owner.getId(), viewer.getEmail(), SharePermission.VIEW);
    }

    @Test
    void strangerGuessingTheLinkIsRefusedEverywhereAndEachAttemptIsAudited() throws Exception {
        long start = lastSeq();

        mvc.perform(get("/documents/{id}", docId).with(user(as(stranger)))).andExpect(status().isNotFound());
        mvc.perform(get("/documents/{id}/view", docId).with(user(as(stranger)))).andExpect(status().isNotFound());
        mvc.perform(get("/documents/{id}/download", docId).with(user(as(stranger)))).andExpect(status().isNotFound());
        mvc.perform(post("/documents/{id}/shares", docId).with(csrf()).with(user(as(stranger)))
                .param("email", stranger.getEmail()).param("permission", "DOWNLOAD"))
                .andExpect(status().isNotFound());
        mvc.perform(post("/documents/{id}/shares/{uid}/revoke", docId, viewer.getId())
                .with(csrf()).with(user(as(stranger))))
                .andExpect(status().isNotFound());
        mvc.perform(post("/documents/{id}/delete", docId).with(csrf()).with(user(as(stranger))))
                .andExpect(status().isNotFound());

        List<Map<String, Object>> rows = rowsAfter(start);
        assertThat(summary(rows)).containsExactly(
                "VIEW:DENIED", "VIEW:DENIED", "DOWNLOAD:DENIED", "SHARE:DENIED", "REVOKE:DENIED", "DELETE:DENIED");
        assertThat(rows).allSatisfy(r -> {
            assertThat(num(r, "actor_user_id")).isEqualTo(stranger.getId());
            assertThat(num(r, "document_id")).isEqualTo(docId);
            assertThat(num(r, "document_owner_id")).isEqualTo(owner.getId());
        });

        // Nothing changed: the stranger got no share, the viewer kept theirs, the document still exists.
        assertThat(shares.findByDocumentIdAndGranteeId(docId, stranger.getId())).isEmpty();
        assertThat(shares.findByDocumentIdAndGranteeId(docId, viewer.getId())).isPresent();
        mvc.perform(get("/documents/{id}/view", docId).with(user(as(owner)))).andExpect(status().isOk());
        assertThat(audit.verifyChain().valid()).isTrue();
    }

    @Test
    void viewGranteeGuessingTheDownloadLinkOrManagementFormsIsRefusedAndAudited() throws Exception {
        long start = lastSeq();

        mvc.perform(get("/documents/{id}/download", docId).with(user(as(viewer)))).andExpect(status().isForbidden());
        mvc.perform(post("/documents/{id}/shares", docId).with(csrf()).with(user(as(viewer)))
                .param("email", stranger.getEmail()).param("permission", "VIEW"))
                .andExpect(status().isForbidden());
        mvc.perform(post("/documents/{id}/shares/{uid}/revoke", docId, viewer.getId())
                .with(csrf()).with(user(as(viewer))))
                .andExpect(status().isForbidden());
        mvc.perform(post("/documents/{id}/delete", docId).with(csrf()).with(user(as(viewer))))
                .andExpect(status().isForbidden());

        List<Map<String, Object>> rows = rowsAfter(start);
        assertThat(summary(rows)).containsExactly("DOWNLOAD:DENIED", "SHARE:DENIED", "REVOKE:DENIED", "DELETE:DENIED");
        assertThat(rows).allSatisfy(r -> assertThat(num(r, "actor_user_id")).isEqualTo(viewer.getId()));
        assertThat(shares.findByDocumentIdAndGranteeId(docId, stranger.getId())).isEmpty();
        assertThat(shares.findByDocumentIdAndGranteeId(docId, viewer.getId())).isPresent();
    }

    @Test
    void revokedAccessFailsOnTheVeryNextRequestAndThatAttemptIsAudited() throws Exception {
        mvc.perform(get("/documents/{id}/view", docId).with(user(as(viewer)))).andExpect(status().isOk());
        mvc.perform(post("/documents/{id}/shares/{uid}/revoke", docId, viewer.getId())
                .with(csrf()).with(user(as(owner))))
                .andExpect(status().is3xxRedirection());
        long afterRevoke = lastSeq();

        mvc.perform(get("/documents/{id}/view", docId).with(user(as(viewer)))).andExpect(status().isNotFound());
        mvc.perform(get("/documents/{id}/download", docId).with(user(as(viewer)))).andExpect(status().isNotFound());

        List<Map<String, Object>> rows = rowsAfter(afterRevoke);
        assertThat(summary(rows)).containsExactly("VIEW:DENIED", "DOWNLOAD:DENIED");
        assertThat(rows).allSatisfy(r -> {
            assertThat(num(r, "actor_user_id")).isEqualTo(viewer.getId());
            assertThat(num(r, "document_owner_id")).isEqualTo(owner.getId());
        });
    }

    @Test
    void guessingAnIdThatDoesNotExistLooksTheSameAndIsStillAudited() throws Exception {
        Long missing = docId + 1_000_000;
        long start = lastSeq();

        String missingBody = mvc.perform(get("/documents/{id}/view", missing).with(user(as(stranger))))
                .andExpect(status().isNotFound()).andReturn().getResponse().getContentAsString();
        String othersBody = mvc.perform(get("/documents/{id}/view", docId).with(user(as(stranger))))
                .andExpect(status().isNotFound()).andReturn().getResponse().getContentAsString();
        // Same page apart from the per-request CSRF token in the logout form.
        assertThat(withoutCsrf(missingBody)).isEqualTo(withoutCsrf(othersBody));

        List<Map<String, Object>> rows = rowsAfter(start);
        assertThat(summary(rows)).containsExactly("VIEW:DENIED", "VIEW:DENIED");
        assertThat(num(rows.get(0), "actor_user_id")).isEqualTo(stranger.getId());
    }

    private static String withoutCsrf(String html) {
        return html.replaceAll("name=\"_csrf\" value=\"[^\"]*\"", "name=\"_csrf\"");
    }

    private List<Map<String, Object>> rowsAfter(long seq) {
        return jdbc.queryForList("SELECT action, outcome, actor_user_id, document_id, document_owner_id "
                + "FROM audit_log WHERE seq > ? ORDER BY seq", seq);
    }

    private static List<String> summary(List<Map<String, Object>> rows) {
        return rows.stream().map(r -> r.get("action") + ":" + r.get("outcome")).toList();
    }

    private static Long num(Map<String, Object> row, String column) {
        Object v = row.get(column);
        return v == null ? null : ((Number) v).longValue();
    }

    private long lastSeq() {
        Long seq = jdbc.queryForObject("SELECT last_seq FROM audit_chain_head WHERE id = 1", Long.class);
        return seq == null ? 0 : seq;
    }

    private User newUser(String label) {
        return users.save(new User(label, label + "-" + UUID.randomUUID() + "@test.local", "{noop}x"));
    }

    private static TrustVaultUserDetails as(User u) {
        return new TrustVaultUserDetails(u);
    }
}
