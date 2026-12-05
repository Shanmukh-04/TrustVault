package com.trustvault.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;

import com.trustvault.entity.SharePermission;
import com.trustvault.entity.User;
import com.trustvault.repository.UserRepository;
import com.trustvault.security.TrustVaultUserDetails;
import com.trustvault.service.DocumentService;
import com.trustvault.service.SharingService;

/**
 * G5 end to end: real services and real HTTP requests, then read the audit table.
 * Every action must leave exactly one row, in order, with the right actor and document.
 */
@SpringBootTest(properties = "trustvault.audit.hmac-key=test-hmac-key")
@AutoConfigureMockMvc
class AuditEndToEndTest {

    @Autowired MockMvc mvc;
    @Autowired UserRepository users;
    @Autowired DocumentService documents;
    @Autowired SharingService sharing;
    @Autowired AuditService audit;
    @Autowired JdbcTemplate jdbc;

    @Test
    void everyActionLeavesExactlyOneRowInOrder() throws Exception {
        User owner = users.save(new User("Owner", "owner-" + UUID.randomUUID() + "@test.local", "{noop}x"));
        User viewer = users.save(new User("Viewer", "viewer-" + UUID.randomUUID() + "@test.local", "{noop}x"));
        User stranger = users.save(new User("Stranger", "stranger-" + UUID.randomUUID() + "@test.local", "{noop}x"));
        long start = lastSeq();

        Long docId = documents.upload(owner.getId(),
                new MockMultipartFile("file", "plan.txt", "text/plain", "top secret".getBytes())).getId();
        sharing.share(docId, owner.getId(), viewer.getEmail(), SharePermission.VIEW);
        mvc.perform(get("/documents/{id}/view", docId).with(user(as(viewer))));                  // allowed view
        mvc.perform(get("/documents/{id}/download", docId).with(user(as(viewer))));               // view-only: denied
        mvc.perform(get("/documents/{id}/view", docId).with(user(as(stranger))));                 // stranger: denied
        mvc.perform(get("/documents/{id}/download", docId).with(user(as(owner))));                // owner download
        mvc.perform(post("/documents/{id}/shares/{uid}/revoke", docId, viewer.getId())
                .with(csrf()).with(user(as(owner))));
        mvc.perform(get("/documents/{id}/view", docId).with(user(as(viewer))));                   // revoked: denied
        mvc.perform(post("/documents/{id}/delete", docId).with(csrf()).with(user(as(owner))));

        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT action, outcome, actor_user_id, document_id, document_owner_id FROM audit_log "
                        + "WHERE seq > ? ORDER BY seq", start);
        List<String> summary = rows.stream().map(r -> r.get("action") + ":" + r.get("outcome")).toList();
        assertThat(summary).containsExactly(
                "UPLOAD:SUCCESS", "SHARE:SUCCESS", "VIEW:SUCCESS", "DOWNLOAD:DENIED", "VIEW:DENIED",
                "DOWNLOAD:SUCCESS", "REVOKE:SUCCESS", "VIEW:DENIED", "DELETE:SUCCESS");

        // Who: the stranger's refused attempt is attributed to the stranger and visible to the owner.
        assertThat(((Number) rows.get(4).get("actor_user_id")).longValue()).isEqualTo(stranger.getId());
        assertThat(((Number) rows.get(4).get("document_owner_id")).longValue()).isEqualTo(owner.getId());
        assertThat(rows).allMatch(r -> ((Number) r.get("document_id")).longValue() == docId);
        assertThat(audit.verifyChain().valid()).isTrue();
    }

    private long lastSeq() {
        Long seq = jdbc.queryForObject("SELECT last_seq FROM audit_chain_head WHERE id = 1", Long.class);
        return seq == null ? 0 : seq;
    }

    private static TrustVaultUserDetails as(User u) {
        return new TrustVaultUserDetails(u);
    }
}
