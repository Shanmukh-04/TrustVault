# THREATS

Ways in that were considered, what stops each one, and the test that proves it.
Accounts and login (A), then document access and revoke (T). Audit-trail threats (L) are at the end.

## Accounts and login (A)

| # | Threat | What stops it | Test (`AuthFlowTests`) |
|---|---|---|---|
| A1 | Anonymous user opens a page or API directly | Deny-by-default filter chain: only login, signup, health and CSS are public. Pages redirect to `/login`, `/api/**` returns 401 | `anonymousUserIsRedirectedToLoginForPages`, `anonymousApiCallGets401NotARedirect` |
| A2 | Database password leaks from the repo | Credentials come from environment variables or a git-ignored `.env`. (The old password was scrubbed from git history, but it was pushed once, so it must be rotated.) | review of `application.properties` |
| A3 | Stolen database dump exposes passwords | BCrypt hashes (strength 12), no plain text stored | `signupStoresBcryptHashNotPlainPassword` |
| A4 | Signing up as ADMIN by sending `role=ADMIN` | `SignupForm` has no role field; the service always creates `USER` | `signupCannotMassAssignAdminRole` |
| A5 | Cross-site request forgery on signup, login or logout | CSRF protection on for every POST; logout is POST-only | `signupWithoutCsrfTokenIsForbidden`, `loginWithoutCsrfTokenIsForbidden`, `loggedInSessionReachesHomeAndLogoutEndsIt`, `formsContainCsrfToken` |
| A6 | Session fixation (attacker plants a session id, victim logs in) | Session id is changed on login | `sessionIdChangesOnLoginToPreventFixation` |
| A7 | Session reuse after logout | Logout invalidates the server-side session | `loggedInSessionReachesHomeAndLogoutEndsIt` |
| A8 | Session id stolen via script or URL | Cookie is HttpOnly, SameSite=Lax, `Secure` in production; session ids are never put in URLs; CSP blocks inline script | `securityHeadersAreSent` (headers); cookie flags are configuration |
| A9 | Finding which emails are registered by logging in | Wrong password and unknown email give the same message and redirect | `wrongPasswordAndUnknownEmailFailTheSameWay` |
| A10 | Duplicate accounts via case or spaces in email, or a signup race | Emails are normalised; unique index on `users.email` catches the race | `signupNormalisesEmailAndRejectsDuplicates` |
| A11 | Password truncated by BCrypt's 72-byte limit (two long passwords act the same) | Passwords over 72 bytes are rejected, not cut | `signupRejectsShortOrMismatchedOrOverlongPasswords` |
| A12 | Clickjacking | `X-Frame-Options: DENY` and CSP `frame-ancestors 'none'` | `securityHeadersAreSent` |
| A13 | Guessing one account's password online | After 5 wrong passwords for an email in 15 minutes, further tries for that email are refused before the password is checked (`LoginAttemptLimiter`, `LoginThrottle`), and each refusal is audited as `LOGIN_FAILED` / `LOCKED`. Unknown emails lock the same way, so a lock says nothing about whether the account exists | `LoginThrottleHttpTest` (3 tests), `LoginAttemptLimiterTest` (3 tests) |

Known gaps:
- No password reset.
- The lockout is per email, so anyone can lock a known email out for 15 minutes by typing wrong passwords. That is the price of not letting guesses through; it does not let them in.
- No per-IP limit, so trying one common password against many emails (spraying) is only slowed by BCrypt. Behind the host's proxies the client IP comes from `X-Forwarded-For`, which the client can forge, so an IP limit would be easy to dodge.
- The lock counts are kept in memory: a restart clears them, and they are not shared if the app ever runs on more than one instance.
- Signup says when an email is already registered. Login does not (A9), but signup does, so registered emails can still be found that way.

## Document access and revoke (T)

Every document request goes through
`DocumentAccessService.requireAccess(documentId, userId, action)`
(`src/main/java/com/trustvault/service/DocumentAccessService.java`).
The user id comes from the server-side session (`CurrentUser`), never from a
form field or URL.

| # | Way in | What stops it | Test that proves it |
|---|---|---|---|
| T1 | Change the document id in a URL, e.g. `/documents/7/download` | No share row for you means 404 | `DocumentHttpTest.strangerGuessingTheIdGetsNotFoundOnEveryUrl` |
| T2 | Probe ids to learn which documents exist | A missing document and someone else's document give the same 404 | `DocumentAccessTest.missingDocumentLooksTheSameAsSomeoneElsesDocument` |
| T3 | Skip the UI and post share / revoke / delete for someone else's document | SHARE, REVOKE and DELETE are owner or admin only, checked in the service | `DocumentHttpTest.strangerPostingManagementFormsDirectlyIsRefusedAndNothingChanges`, `DocumentAccessTest.strangerNamingTheDocumentIdCannotShareRevokeOrDelete` |
| T4 | A grantee re-shares the document or deletes it | No share level allows management (`SharePermission.allows`) | `DocumentHttpTest.granteeCannotReshareOrDelete`, `DocumentAccessTest.granteeCannotShareRevokeOrDelete` |
| T5 | A view-only user opens the download URL directly | DOWNLOAD needs a DOWNLOAD share: 403 | `DocumentHttpTest.viewGranteeCanViewButDownloadIsForbidden`, `DocumentAccessTest.viewGranteeCanViewButNotDownload` |
| T6 | Keep using a URL that worked before a revoke | Revoke deletes the share row, and every request reads the table again; nothing is cached | `DocumentHttpTest.urlThatWorkedAMinuteAgoFailsRightAfterRevoke`, `DocumentAccessTest.revokeBlocksTheVeryNextRequest` |
| T7 | Keep download rights after the owner lowers the share to view | The new level is read on the next request | `DocumentAccessTest.downgradingAShareTakesAwayDownloadAtOnce` |
| T8 | A cached copy in the browser or a proxy outlives the revoke | File responses are `Cache-Control: no-store` | `DocumentHttpTest.fileResponsesAreNotCachedAndCannotBeSniffed` |
| T9 | Upload an HTML or SVG file that runs script when someone else views it | Only pdf, png, jpeg, gif, webp and plain text are ever served inline; everything else is download-only. Every file response has `nosniff` and a restrictive Content-Security-Policy | `DocumentHttpTest.htmlUploadIsNeverServedInline` |
| T10 | A deleted document is still reachable through an old link or share | Delete removes the bytes and every share, and lookups ignore deleted documents | `DocumentAccessTest.deletedDocumentIsGoneForEveryone` |
| T11 | An admin quietly reads private files | Admins may manage documents but not view or download them unless shared | `DocumentAccessTest.adminCanManageButNotReadUnsharedContents` |
| T12 | A new upload is visible to others before it is shared | Uploads have no shares; only the owner passes the check | `DocumentAccessTest.newUploadIsPrivateToItsOwner`, `DocumentHttpTest.uploadIsPrivateAndListsOnlyShowWhatIsYours` |
| T13 | Another site tricks a signed-in owner's browser into revoking or deleting | CSRF token required on every POST (Spring Security) | `DocumentHttpTest.ownerPostWithoutCsrfTokenIsRefusedAndShareStaysInPlace` |
| T14 | Path or header injection through the uploaded file name | `FileNames.sanitize` strips paths and control characters; Content-Disposition is RFC 6266 encoded | `FileNamesTest` |
| T15 | Upload an HTML page that claims to be `image/png` or `application/pdf` so it is shown inline | The claimed type is only kept for an inline type when the file's first bytes match it (`FileNames.checkedContentType`); otherwise it is stored as `application/octet-stream` and is download-only | `FileNamesTest.htmlClaimingToBeAnImageOrPdfBecomesDownloadOnly`, `DocumentHttpTest.htmlRenamedToPngIsStoredAsDownloadOnly` |
| T16 | Send a malformed content type so every later view or download of the file fails | Only a clean `type/subtype` is stored; anything else becomes `application/octet-stream` | `FileNamesTest.contentTypeWithJunkAfterTheSubtypeIsNotStored` |
| T17 | Use a share link or token that keeps working after a revoke | There are no bearer links or share tokens at all: every URL is `/documents/{id}/...` and is checked against the signed-in user's share row on each request | `TesterProbeHttpTest.afterRevokeTheDocumentLeavesTheSharedListAndEveryUrl` |
| T18 | Send `HEAD` instead of `GET`, or junk ids (`abc`, `-1`, huge numbers, SQL text) hoping for a different code path or a 500 with details | `HEAD` goes to the same handler and check; ids are bound as numbers and queried with parameters, so junk gives a 4xx with no file bytes | `TesterProbeHttpTest.headRequestsAreCheckedLikeGets`, `TesterProbeHttpTest.junkIdsAreRefusedWithoutAServerError` |
| T19 | A view-only grantee posts the share form for themselves with `DOWNLOAD`, or an owner posts a made-up level like `OWNER` | SHARE needs ownership (403 for the grantee, level unchanged); the level is bound to the `SharePermission` enum, so unknown values are refused | `TesterProbeHttpTest.viewGranteeCannotUpgradeThemselvesToDownload`, `TesterProbeHttpTest.madeUpPermissionLevelIsRefusedAndNothingIsShared` |
| T20 | Being given one document is used to reach the owner's other documents | Access is per document id and user; a share on one document says nothing about another | `TesterProbeHttpTest.sharingWithTheStrangerDoesNotOpenOtherDocuments` |
| T21 | An admin uses the manage rights to read files over HTTP | Admins get 404 on view and download of unshared files but can still revoke | `TesterProbeHttpTest.adminCanRevokeOverHttpButCannotReadUnsharedFiles` |

Checking the tests themselves: with the owner check in `requireAccess`
replaced by `if (true)`, 18 of the 25 document tests fail, so they do test the
check rather than pass by accident.

### Known limits

- Revoke stops future access. A user who was allowed to download a file before
  the revoke may still have their own copy.
- Sharing by email tells the owner whether an account with that email exists.
- PDFs are shown inline without the CSP `sandbox` flag, because browsers refuse to
  render a PDF in a sandbox. Any script inside a PDF runs in the browser's PDF viewer,
  which keeps it away from the app's pages and cookies.
- Uploads are read into memory (up to 10 MB each). Many large uploads at once could
  use up the free host's memory.

## Audit trail (L): G5, complete and tamper-evident
Code: `src/main/java/com/trustvault/audit/`, migration `src/main/resources/db/migration/mysql/V2026.12.05.1__create_audit_log.sql`.
Tests: `AuditLogMySqlTest` (real MySQL 8.4 via Testcontainers, needs Docker) and `AuditLogH2Test` run the same cases from `AbstractAuditLogTest`; `AuditHasherTest` covers the hash itself.

| # | How someone could try it | What stops it | Test that proves it |
|---|---|---|---|
| L1 | Edit or delete a log row through the app | No endpoint writes to the log except `AuditService.record`. `AuditEntryRepository` extends `Repository` (only `save`, no delete/update), and `AuditEntry` is `@Immutable` with no setters. | `auditPageRequiresLoginAndHidesOtherOwnersRows` (page is read-only); there is no write route to test against |
| L2 | Run `UPDATE` / `DELETE` on `audit_log` with SQL (e.g. a future bug or SQL injection elsewhere) | MySQL `BEFORE UPDATE` / `BEFORE DELETE` triggers raise `SIGNAL SQLSTATE '45000'` | `databaseRejectsUpdate`, `databaseRejectsDelete` |
| L3 | Someone with DB admin rights drops the triggers and edits a row | Each row stores `entry_hash = HMAC-SHA256(key, prev_hash + all fields)`. `verifyChain()` recomputes every hash; an edit breaks that row's hash. The key lives only in `AUDIT_HMAC_KEY`, so a DB-only attacker cannot recompute a valid chain. | `editingARowBehindTheAppsBackIsDetected` |
| L4 | Delete a row in the middle of the log | The next row's `prev_hash` no longer matches, and `seq` has a gap | covered by the chain walk in `verifyChain()`; `deletingTheNewestRowIsDetected` covers the harder case below |
| L5 | Delete the newest rows (no "next row" to notice) | `audit_chain_head` stores the last seq and hash; verification compares the end of the chain to it. A trigger only lets the head advance by exactly one and forbids deleting it. | `deletingTheNewestRowIsDetected`, `chainHeadCannotBeRolledBackOrDeleted` |
| L6 | Two requests at once fork the chain (both link to the same previous row) | `record()` takes `SELECT ... FOR UPDATE` on the chain head, so writers queue | `concurrentWritersNeverForkTheChain` (80 writes on 8 threads, chain still verifies) |
| L7 | An action happens but its row is lost, or a row exists for an action that failed | `record()` joins the caller's transaction: if the audit insert fails the action rolls back, and if the action fails its row rolls back too | `auditRowRollsBackWithTheActionThatFailed` |
| L8 | Logins not recorded | `AuthenticationAuditListener` writes one row per Spring Security success or failure event; failed logins store only the typed email, never the password | `loginSuccessAndFailureEachWriteOneRowWithoutThePassword` |
| L9 | Read someone else's audit trail by naming their document id | Owners only get rows where `document_owner_id` is their own id; a `documentId` filter is added on top of that, never instead of it. Admins see all. | `ownerSeesOnlyRowsAboutTheirOwnDocuments`, `adminSeesEverything`, `auditPageRequiresLoginAndHidesOtherOwnersRows` |
| L10 | Shift text between fields so two different rows hash the same | Fields are serialised as `length:value|`, so boundaries cannot move | `AuditHasherTest.fieldBoundariesCannotBeShiftedToForgeACollision` |
| L11 | Guess another user's document link and leave no trace | Every 404/403 from the document pages is recorded as a DENIED row for the guesser, with the real owner's id so the owner sees it; a revoked user's next attempt is recorded the same way | `GuessedLinkAuditTest` (all four tests) |

Known limits (stated honestly):
- `TRUNCATE` and `DROP` skip row triggers. The app's DB user in production should not have `DROP` (which `TRUNCATE` needs) or `TRIGGER`; schema changes run with a separate migration user. If both the database and `AUDIT_HMAC_KEY` are compromised, an attacker could rewrite the whole chain; keeping the key outside the database is what makes that two separate breaches.
- Timestamps come from the app server clock, not a trusted time source.
- `client_ip` is read from `X-Forwarded-For` (the host terminates HTTPS at its proxies), and a client can put any value at the front of that header. Treat it as a hint, not evidence.
