package com.trustvault.documents;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.security.Principal;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.event.ApplicationEvents;
import org.springframework.test.context.event.RecordApplicationEvents;
import org.springframework.test.web.servlet.MockMvc;

import com.trustvault.entity.SharePermission;
import com.trustvault.entity.User;
import com.trustvault.repository.UserRepository;
import com.trustvault.service.DocumentAuditEvent;
import com.trustvault.service.DocumentService;
import com.trustvault.service.SharingService;

/**
 * The same guarantees, attacked over HTTP the way a tester would: a signed-in
 * user changing ids in URLs and posting forms directly.
 */
@SpringBootTest
@AutoConfigureMockMvc
@RecordApplicationEvents
class DocumentHttpTest {

    @Autowired MockMvc mvc;
    @Autowired UserRepository users;
    @Autowired DocumentService documents;
    @Autowired SharingService sharing;
    @Autowired ApplicationEvents events;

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
                new MockMultipartFile("file", "plan.txt", "text/plain", "top secret".getBytes())).getId();
        sharing.share(docId, owner.getId(), viewer.getEmail(), SharePermission.VIEW);
        events.clear();
    }

    @Test
    void strangerGuessingTheIdGetsNotFoundOnEveryUrl() throws Exception {
        mvc.perform(get("/documents/{id}", docId).principal(as(stranger))).andExpect(status().isNotFound());
        mvc.perform(get("/documents/{id}/view", docId).principal(as(stranger))).andExpect(status().isNotFound());
        mvc.perform(get("/documents/{id}/download", docId).principal(as(stranger))).andExpect(status().isNotFound());
        assertThat(mvc.perform(get("/documents/{id}/download", docId).principal(as(stranger)))
                .andReturn().getResponse().getContentAsString()).doesNotContain("top secret");
    }

    @Test
    void strangerPostingManagementFormsDirectlyIsRefusedAndNothingChanges() throws Exception {
        mvc.perform(post("/documents/{id}/shares", docId).principal(as(stranger))
                .param("email", stranger.getEmail()).param("permission", "DOWNLOAD"))
                .andExpect(status().isNotFound());
        mvc.perform(post("/documents/{id}/shares/{uid}/revoke", docId, viewer.getId()).principal(as(stranger)))
                .andExpect(status().isNotFound());
        mvc.perform(post("/documents/{id}/delete", docId).principal(as(stranger)))
                .andExpect(status().isNotFound());

        mvc.perform(get("/documents/{id}/view", docId).principal(as(viewer))).andExpect(status().isOk());
        mvc.perform(get("/documents/{id}/view", docId).principal(as(owner))).andExpect(status().isOk());
    }

    @Test
    void viewGranteeCanViewButDownloadIsForbidden() throws Exception {
        mvc.perform(get("/documents/{id}/view", docId).principal(as(viewer)))
                .andExpect(status().isOk())
                .andExpect(content().string("top secret"));
        mvc.perform(get("/documents/{id}/download", docId).principal(as(viewer)))
                .andExpect(status().isForbidden());
    }

    @Test
    void granteeCannotReshareOrDelete() throws Exception {
        mvc.perform(post("/documents/{id}/shares", docId).principal(as(viewer))
                .param("email", stranger.getEmail()).param("permission", "VIEW"))
                .andExpect(status().isForbidden());
        mvc.perform(post("/documents/{id}/delete", docId).principal(as(viewer)))
                .andExpect(status().isForbidden());
        mvc.perform(get("/documents/{id}", docId).principal(as(stranger))).andExpect(status().isNotFound());
    }

    @Test
    void urlThatWorkedAMinuteAgoFailsRightAfterRevoke() throws Exception {
        String viewUrl = "/documents/" + docId + "/view";
        mvc.perform(get(viewUrl).principal(as(viewer))).andExpect(status().isOk());

        mvc.perform(post("/documents/{id}/shares/{uid}/revoke", docId, viewer.getId()).principal(as(owner)))
                .andExpect(status().is3xxRedirection());

        mvc.perform(get(viewUrl).principal(as(viewer))).andExpect(status().isNotFound());
        mvc.perform(get("/documents/{id}", docId).principal(as(viewer))).andExpect(status().isNotFound());
    }

    @Test
    void fileResponsesAreNotCachedAndCannotBeSniffed() throws Exception {
        mvc.perform(get("/documents/{id}/view", docId).principal(as(viewer)))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().exists("Content-Security-Policy"));
    }

    @Test
    void htmlUploadIsNeverServedInline() throws Exception {
        Long html = documents.upload(owner.getId(),
                new MockMultipartFile("file", "x.html", "text/html", "<script>alert(1)</script>".getBytes())).getId();
        mvc.perform(get("/documents/{id}/view", html).principal(as(owner)))
                .andExpect(status().isUnsupportedMediaType());
        mvc.perform(get("/documents/{id}/download", html).principal(as(owner)))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Disposition", org.hamcrest.Matchers.startsWith("attachment")));
    }

    @Test
    void uploadIsPrivateAndListsOnlyShowWhatIsYours() throws Exception {
        mvc.perform(multipart("/documents")
                .file(new MockMultipartFile("file", "mine.txt", "text/plain", "x".getBytes()))
                .principal(as(stranger)))
                .andExpect(status().is3xxRedirection());

        String ownerPage = mvc.perform(get("/documents").principal(as(owner))).andReturn().getResponse().getContentAsString();
        String strangerPage = mvc.perform(get("/documents").principal(as(stranger))).andReturn().getResponse().getContentAsString();
        assertThat(ownerPage).contains("plan.txt").doesNotContain("mine.txt");
        assertThat(strangerPage).contains("mine.txt").doesNotContain("plan.txt");
    }

    @Test
    void notSignedInIsRefused() throws Exception {
        mvc.perform(get("/documents/{id}/view", docId)).andExpect(status().isUnauthorized());
    }

    @Test
    void deniedAttemptIsRecordedForTheOwnersTrail() throws Exception {
        mvc.perform(get("/documents/{id}/download", docId).principal(as(stranger))).andExpect(status().isNotFound());

        assertThat(events.stream(DocumentAuditEvent.class)).singleElement().satisfies(e -> {
            assertThat(e.outcome()).isEqualTo(DocumentAuditEvent.Outcome.DENIED);
            assertThat(e.action()).isEqualTo(DocumentAuditEvent.Action.DOWNLOAD);
            assertThat(e.actorUserId()).isEqualTo(stranger.getId());
            assertThat(e.documentOwnerId()).isEqualTo(owner.getId());
        });
    }

    private static Principal as(User user) {
        return user::getEmail;
    }
}
