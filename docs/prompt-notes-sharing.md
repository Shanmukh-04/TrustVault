# Prompt notes: document sharing (draft for Jay, not PROMPTS.md)

Where the AI tool got things wrong, and what was done about it.

> Notes from the Claude session that built document sharing. Jay: check each
> against its commit and rewrite in your own words in PROMPTS.md.


## 2026-12-05: One generic "manage" permission hid what was attempted

**Asked for:** Document and Share entities, upload, view-only and download
sharing, owner-only share and delete, instant revoke, every access decision in
one service, 404 for documents the user cannot see.

**What the AI produced:** `DocumentAccessService` with three actions: VIEW,
DOWNLOAD and a single MANAGE for share, revoke and delete
([ddccd0e](https://github.com/Shanmukh-04/TrustVault/commit/ddccd0e)).

**What was wrong:** with one MANAGE action, a refused attempt could only be
logged as "tried to manage". The audit trail must say exactly what was tried,
so a denied share and a denied delete were indistinguishable.

**What I did:** split MANAGE into SHARE, REVOKE and DELETE, with
`isManagement()` for the owner/admin rule
([0dbb625](https://github.com/Shanmukh-04/TrustVault/commit/0dbb625)).

## 2026-12-05: Audit event for denials did not fit the audit log

**What the AI produced:** a `DocumentAuditEvent` with an `ACCESS_DENIED` type,
no outcome field and no document owner id ([8ffd4c7](https://github.com/Shanmukh-04/TrustVault/commit/8ffd4c7)).

**What was wrong:** the audit log shows an owner the rows for documents they
own. A denial with no owner id would never appear on the owner's page, so the
owner could not see who tried to reach their file. `ACCESS_DENIED` also lost
which action was attempted, and did not match the audit module's actions.

**What I did:** the event now carries action, outcome (SUCCESS or DENIED),
actor, document, document owner and target user, matching the audit module.
The denial exceptions carry the owner id when the document exists
([0dbb625](https://github.com/Shanmukh-04/TrustVault/commit/0dbb625)). A test checks a refused download is recorded with the
owner's id (`DocumentHttpTest.deniedAttemptIsRecordedForTheOwnersTrail`,
[f1a4023](https://github.com/Shanmukh-04/TrustVault/commit/f1a4023)).

## 2026-12-05: Sharing lowercased the email before looking the user up

**What the AI produced:** `SharingService.share` lowercased the grantee's
email before `findByEmail`.

**What was wrong:** nothing guaranteed emails are stored lowercase, so sharing
with a user who signed up as `Asha@Example.com` would fail with "no user"
even though they exist.

**What I did:** removed the lowercasing before committing; the email is only
trimmed ([8ffd4c7](https://github.com/Shanmukh-04/TrustVault/commit/8ffd4c7)). Email case should be normalised once, at
signup and login, not guessed at here.

## 2026-12-05: Making sure the authorisation tests can actually fail

**What the AI produced:** 25 passing tests for the sharing rules
([d10a4a6](https://github.com/Shanmukh-04/TrustVault/commit/d10a4a6), [f1a4023](https://github.com/Shanmukh-04/TrustVault/commit/f1a4023)).

**What was wrong (risk):** tests that pass the first time may not test
anything. A common mistake is wrapping each test in one transaction, which
would hide whether a revoke really commits before the next request.

**What I did:** ran the tests with the owner check broken on purpose
(`if (true)` in `requireAccess`): 18 failed, then restored the code. The
tests have no test-wide transaction, so each call commits on its own like a
separate request.
