package com.trustvault.documents;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.head;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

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
 * The tricks a tester tries after the obvious id change: other HTTP methods,
 * junk ids, made-up permission levels, a grantee upgrading themselves, and an
 * admin trying to read what was never shared. Each must be refused without a
 * 500 and without the file's bytes in the response.
 */
@SpringBootTest
@AutoConfigureMockMvc
class TesterProbeHttpTest {

    private static final String SECRET = "salary sheet 2026";

    @Autowired MockMvc mvc;
    @Autowired UserRepository users;
    @Autowired ShareRepository shares;
    @Autowired DocumentService documents;
    @Autowired SharingService sharing;
    @Autowired JdbcTemplate jdbc;

    User owner;
    User viewer;
    User stranger;
    Long docId;

    @BeforeEach
    void setUp() {
        owner = TestUsers.create(users, "owner");
        viewer = TestUsers.create(users, "viewer");
        stranger = TestUsers.create(users, "stranger");
        docId = documents.upload(owner.getId(),
                new MockMultipartFile("file", "pay.txt", "text/plain", SECRET.getBytes())).getId();
        sharing.share(docId, owner.getId(), viewer.getEmail(), SharePermission.VIEW);
    }

    @Test
    void headRequestsAreCheckedLikeGets() throws Exception {
        mvc.perform(head("/documents/{id}/download", docId).with(user(as(stranger)))).andExpect(status().isNotFound());
        mvc.perform(head("/documents/{id}/download", docId).with(user(as(viewer)))).andExpect(status().isForbidden());
    }

    @Test
    void junkIdsAreRefusedWithoutAServerError() throws Exception {
        for (String id : new String[] { "abc", "-1", "0", "1.5", "99999999999999999999", "%27%20OR%201=1" }) {
            int code = mvc.perform(get("/documents/" + id + "/download").with(user(as(stranger))))
                    .andReturn().getResponse().getStatus();
            assertThat(code).as("status for id %s", id).isBetween(400, 499);
        }
    }

    @Test
    void madeUpPermissionLevelIsRefusedAndNothingIsShared() throws Exception {
        mvc.perform(post("/documents/{id}/shares", docId).with(csrf()).with(user(as(owner)))
                .param("email", stranger.getEmail()).param("permission", "OWNER"))
                .andExpect(status().is4xxClientError());
        assertThat(shares.findByDocumentIdAndGranteeId(docId, stranger.getId())).isEmpty();
    }

    @Test
    void viewGranteeCannotUpgradeThemselvesToDownload() throws Exception {
        mvc.perform(post("/documents/{id}/shares", docId).with(csrf()).with(user(as(viewer)))
                .param("email", viewer.getEmail()).param("permission", "DOWNLOAD"))
                .andExpect(status().isForbidden());
        assertThat(shares.findByDocumentIdAndGranteeId(docId, viewer.getId()))
                .get().extracting(s -> s.getPermission()).isEqualTo(SharePermission.VIEW);
        mvc.perform(get("/documents/{id}/download", docId).with(user(as(viewer)))).andExpect(status().isForbidden());
    }

    @Test
    void sharingWithTheStrangerDoesNotOpenOtherDocuments() throws Exception {
        Long other = documents.upload(owner.getId(),
                new MockMultipartFile("file", "other.txt", "text/plain", SECRET.getBytes())).getId();
        sharing.share(docId, owner.getId(), stranger.getEmail(), SharePermission.DOWNLOAD);

        mvc.perform(get("/documents/{id}/download", docId).with(user(as(stranger)))).andExpect(status().isOk());
        String body = mvc.perform(get("/documents/{id}/download", other).with(user(as(stranger))))
                .andExpect(status().isNotFound()).andReturn().getResponse().getContentAsString();
        assertThat(body).doesNotContain(SECRET);
    }

    @Test
    void afterRevokeTheDocumentLeavesTheSharedListAndEveryUrl() throws Exception {
        mvc.perform(post("/documents/{id}/shares/{uid}/revoke", docId, viewer.getId()).with(csrf()).with(user(as(owner))))
                .andExpect(status().is3xxRedirection());

        assertThat(mvc.perform(get("/documents").with(user(as(viewer)))).andReturn().getResponse()
                .getContentAsString()).doesNotContain("pay.txt");
        for (String suffix : new String[] { "", "/view", "/download" }) {
            String body = mvc.perform(get("/documents/" + docId + suffix).with(user(as(viewer))))
                    .andExpect(status().isNotFound()).andReturn().getResponse().getContentAsString();
            assertThat(body).doesNotContain(SECRET);
        }
    }

    @Test
    void adminCanRevokeOverHttpButCannotReadUnsharedFiles() throws Exception {
        User admin = TestUsers.create(users, "admin");
        jdbc.update("update users set role = 'ADMIN' where id = ?", admin.getId());
        admin = users.findById(admin.getId()).orElseThrow();

        mvc.perform(get("/documents/{id}/download", docId).with(user(as(admin)))).andExpect(status().isNotFound());
        mvc.perform(get("/documents/{id}/view", docId).with(user(as(admin)))).andExpect(status().isNotFound());
        mvc.perform(post("/documents/{id}/shares/{uid}/revoke", docId, viewer.getId()).with(csrf()).with(user(as(admin))))
                .andExpect(status().is3xxRedirection());
        assertThat(shares.findByDocumentIdAndGranteeId(docId, viewer.getId())).isEmpty();
    }

    private static TrustVaultUserDetails as(User user) {
        return new TrustVaultUserDetails(user);
    }
}
