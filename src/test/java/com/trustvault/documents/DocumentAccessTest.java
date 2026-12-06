package com.trustvault.documents;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.event.ApplicationEvents;
import org.springframework.test.context.event.RecordApplicationEvents;

import com.trustvault.entity.Document;
import com.trustvault.entity.DocumentAction;
import com.trustvault.entity.SharePermission;
import com.trustvault.entity.User;
import com.trustvault.repository.UserRepository;
import com.trustvault.service.DocumentAccessService;
import com.trustvault.service.DocumentAuditEvent;
import com.trustvault.service.DocumentForbiddenException;
import com.trustvault.service.DocumentNotFoundException;
import com.trustvault.service.DocumentService;
import com.trustvault.service.SharingService;

/**
 * Service-level proof of the access rules. No test-wide transaction: each
 * service call commits on its own, the way two separate HTTP requests would,
 * so "revoke, then the next request" is tested for real.
 */
@SpringBootTest
@RecordApplicationEvents
class DocumentAccessTest {

    @Autowired UserRepository users;
    @Autowired DocumentService documents;
    @Autowired SharingService sharing;
    @Autowired DocumentAccessService access;
    @Autowired JdbcTemplate jdbc;
    @Autowired ApplicationEvents events;

    User owner;
    User viewer;
    User downloader;
    User stranger;
    Long docId;

    @BeforeEach
    void setUp() {
        owner = TestUsers.create(users, "owner");
        viewer = TestUsers.create(users, "viewer");
        downloader = TestUsers.create(users, "downloader");
        stranger = TestUsers.create(users, "stranger");
        docId = documents.upload(owner.getId(),
                new MockMultipartFile("file", "secret.pdf", "application/pdf", "%PDF-1.4 secret".getBytes())).getId();
        sharing.share(docId, owner.getId(), viewer.getEmail(), SharePermission.VIEW);
        sharing.share(docId, owner.getId(), downloader.getEmail(), SharePermission.DOWNLOAD);
        events.clear();
    }

    // ---- G1: no access without a share --------------------------------------

    @Test
    void strangerGetsNotFoundForEveryAction() {
        for (DocumentAction action : DocumentAction.values()) {
            assertThatThrownBy(() -> access.requireAccess(docId, stranger.getId(), action))
                    .as(action.name())
                    .isInstanceOf(DocumentNotFoundException.class);
        }
    }

    @Test
    void strangerCannotReadBytesThroughTheService() {
        assertThatThrownBy(() -> documents.openForView(docId, stranger.getId()))
                .isInstanceOf(DocumentNotFoundException.class);
        assertThatThrownBy(() -> documents.openForDownload(docId, stranger.getId()))
                .isInstanceOf(DocumentNotFoundException.class);
    }

    @Test
    void missingDocumentLooksTheSameAsSomeoneElsesDocument() {
        DocumentNotFoundException missing = catchNotFound(() -> access.requireAccess(999_999L, stranger.getId(), DocumentAction.VIEW));
        DocumentNotFoundException hidden = catchNotFound(() -> access.requireAccess(docId, stranger.getId(), DocumentAction.VIEW));
        assertThat(missing.getMessage()).isEqualTo(hidden.getMessage());
    }

    @Test
    void newUploadIsPrivateToItsOwner() {
        Long fresh = documents.upload(owner.getId(),
                new MockMultipartFile("file", "a.txt", "text/plain", "hi".getBytes())).getId();
        assertThat(access.can(fresh, owner.getId(), DocumentAction.DOWNLOAD)).isTrue();
        assertThat(access.can(fresh, viewer.getId(), DocumentAction.VIEW)).isFalse();
        assertThat(documents.listSharedWith(viewer.getId()))
                .noneMatch(s -> s.getDocument().getId().equals(fresh));
    }

    // ---- G3: permission levels ----------------------------------------------

    @Test
    void viewGranteeCanViewButNotDownload() {
        assertThat(documents.openForView(docId, viewer.getId()).data()).isNotEmpty();
        assertThatThrownBy(() -> documents.openForDownload(docId, viewer.getId()))
                .isInstanceOf(DocumentForbiddenException.class);
    }

    @Test
    void downloadGranteeCanViewAndDownload() {
        assertThat(documents.openForView(docId, downloader.getId()).data()).isNotEmpty();
        assertThat(documents.openForDownload(docId, downloader.getId()).data()).isNotEmpty();
    }

    @Test
    void downgradingAShareTakesAwayDownloadAtOnce() {
        sharing.share(docId, owner.getId(), downloader.getEmail(), SharePermission.VIEW);
        assertThatThrownBy(() -> documents.openForDownload(docId, downloader.getId()))
                .isInstanceOf(DocumentForbiddenException.class);
    }

    @Test
    void sharingFindsTheUserWhateverCaseOrSpacesTheOwnerTypes() {
        String typed = "  " + stranger.getEmail().toUpperCase() + " ";
        sharing.share(docId, owner.getId(), typed, SharePermission.VIEW);
        assertThat(documents.openForView(docId, stranger.getId()).data()).isNotEmpty();
    }

    // ---- G4: owner-only control ---------------------------------------------

    @Test
    void granteeCannotShareRevokeOrDelete() {
        assertThatThrownBy(() -> sharing.share(docId, downloader.getId(), stranger.getEmail(), SharePermission.DOWNLOAD))
                .isInstanceOf(DocumentForbiddenException.class);
        assertThatThrownBy(() -> sharing.revoke(docId, downloader.getId(), viewer.getId()))
                .isInstanceOf(DocumentForbiddenException.class);
        assertThatThrownBy(() -> documents.delete(docId, downloader.getId()))
                .isInstanceOf(DocumentForbiddenException.class);
        assertThat(access.can(docId, stranger.getId(), DocumentAction.VIEW)).isFalse();
        assertThat(access.can(docId, viewer.getId(), DocumentAction.VIEW)).isTrue();
    }

    @Test
    void strangerNamingTheDocumentIdCannotShareRevokeOrDelete() {
        assertThatThrownBy(() -> sharing.share(docId, stranger.getId(), stranger.getEmail(), SharePermission.DOWNLOAD))
                .isInstanceOf(DocumentNotFoundException.class);
        assertThatThrownBy(() -> sharing.revoke(docId, stranger.getId(), viewer.getId()))
                .isInstanceOf(DocumentNotFoundException.class);
        assertThatThrownBy(() -> documents.delete(docId, stranger.getId()))
                .isInstanceOf(DocumentNotFoundException.class);
        assertThat(access.can(docId, stranger.getId(), DocumentAction.VIEW)).isFalse();
        assertThat(access.can(docId, owner.getId(), DocumentAction.VIEW)).isTrue();
    }

    @Test
    void adminCanManageButNotReadUnsharedContents() {
        User admin = TestUsers.create(users, "admin");
        jdbc.update("update users set role = 'ADMIN' where id = ?", admin.getId());

        assertThat(access.can(docId, admin.getId(), DocumentAction.SHARE)).isTrue();
        assertThat(access.can(docId, admin.getId(), DocumentAction.REVOKE)).isTrue();
        assertThat(access.can(docId, admin.getId(), DocumentAction.DELETE)).isTrue();
        assertThat(access.can(docId, admin.getId(), DocumentAction.VIEW)).isFalse();
        assertThat(access.can(docId, admin.getId(), DocumentAction.DOWNLOAD)).isFalse();
    }

    // ---- G2: revoke is immediate --------------------------------------------

    @Test
    void revokeBlocksTheVeryNextRequest() {
        assertThat(documents.openForDownload(docId, downloader.getId()).data()).isNotEmpty();

        sharing.revoke(docId, owner.getId(), downloader.getId());

        assertThatThrownBy(() -> documents.openForDownload(docId, downloader.getId()))
                .isInstanceOf(DocumentNotFoundException.class);
        assertThatThrownBy(() -> documents.openForView(docId, downloader.getId()))
                .isInstanceOf(DocumentNotFoundException.class);
        assertThat(documents.listSharedWith(downloader.getId()))
                .noneMatch(s -> s.getDocument().getId().equals(docId));
    }

    @Test
    void revokingOneUserLeavesOthersUntouched() {
        sharing.revoke(docId, owner.getId(), viewer.getId());
        assertThat(access.can(docId, viewer.getId(), DocumentAction.VIEW)).isFalse();
        assertThat(access.can(docId, downloader.getId(), DocumentAction.DOWNLOAD)).isTrue();
    }

    @Test
    void deletedDocumentIsGoneForEveryone() {
        documents.delete(docId, owner.getId());
        for (User u : new User[] {owner, viewer, downloader}) {
            assertThatThrownBy(() -> documents.openForView(docId, u.getId()))
                    .isInstanceOf(DocumentNotFoundException.class);
        }
        assertThat(documents.listOwned(owner.getId())).noneMatch(d -> d.getId().equals(docId));
    }

    // ---- G5 hook: exactly one audit event per action ------------------------

    @Test
    void eachSuccessfulActionPublishesExactlyOneAuditEvent() {
        Document doc = documents.upload(owner.getId(),
                new MockMultipartFile("file", "b.txt", "text/plain", "x".getBytes()));
        Long id = doc.getId();
        sharing.share(id, owner.getId(), viewer.getEmail(), SharePermission.DOWNLOAD);
        documents.openForView(id, viewer.getId());
        documents.openForDownload(id, viewer.getId());
        sharing.revoke(id, owner.getId(), viewer.getId());
        documents.delete(id, owner.getId());

        assertThat(events.stream(DocumentAuditEvent.class).map(DocumentAuditEvent::action))
                .containsExactly(DocumentAuditEvent.Action.UPLOAD, DocumentAuditEvent.Action.SHARE,
                        DocumentAuditEvent.Action.VIEW, DocumentAuditEvent.Action.DOWNLOAD,
                        DocumentAuditEvent.Action.REVOKE, DocumentAuditEvent.Action.DELETE);
        assertThat(events.stream(DocumentAuditEvent.class))
                .allMatch(e -> e.outcome() == DocumentAuditEvent.Outcome.SUCCESS)
                .allMatch(e -> owner.getId().equals(e.documentOwnerId()))
                .allMatch(e -> id.equals(e.documentId()));
    }

    @Test
    void refusedServiceCallPublishesNoSuccessEvent() {
        assertThatThrownBy(() -> documents.openForDownload(docId, viewer.getId()))
                .isInstanceOf(DocumentForbiddenException.class);
        assertThat(events.stream(DocumentAuditEvent.class)
                .filter(e -> e.outcome() == DocumentAuditEvent.Outcome.SUCCESS)).isEmpty();
    }

    private static DocumentNotFoundException catchNotFound(Runnable call) {
        try {
            call.run();
        } catch (DocumentNotFoundException e) {
            return e;
        }
        throw new AssertionError("expected DocumentNotFoundException");
    }
}
