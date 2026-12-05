# TrustVault

A secure document-sharing system: private by default, shared per user at *view* or *download* level, revocable instantly, with an append-only audit trail. Spring Boot 4.2, Java 21, Spring Security, JPA, MySQL, Thymeleaf.

> Sections: accounts and login, documents and sharing. The audit log section is added by the audit work.

## Run it locally

Requirements: Java 21 and a MySQL 8 database.

1. Create a database and user:
   ```sql
   CREATE DATABASE trustvault_db;
   CREATE USER 'trustvault'@'localhost' IDENTIFIED BY 'choose-a-password';
   GRANT ALL ON trustvault_db.* TO 'trustvault'@'localhost';
   ```
2. Copy `.env.example` to `.env` (git-ignored) and fill it in, or export the same variables in your shell.
3. Start the app: `./mvnw spring-boot:run` and open http://localhost:8080 (it redirects to `/login`).
4. Run the tests: `./mvnw test`. They use an in-memory H2 database, so no MySQL or secrets are needed.

## Configuration (environment variables)

No secret is stored in the repository. `application.properties` only contains `${...}` placeholders.

| Variable | Required | Meaning |
|---|---|---|
| `DB_USERNAME` | yes | MySQL user |
| `DB_PASSWORD` | yes | MySQL password |
| `DB_URL` | no | JDBC URL, default `jdbc:mysql://localhost:3306/trustvault_db` |
| `COOKIE_SECURE` | no | Set `true` behind HTTPS (production) so the session cookie is `Secure` |
| `PORT` | no | HTTP port, default 8080 |
| `SHOW_SQL` | no | `true` to log SQL |
| `AUDIT_HMAC_KEY` | yes in production | Secret for the audit hash chain. Set once, never change (see Audit log) |

## Accounts and sessions

- Sign up at `/signup` (name, email, password of 8 to 72 characters). Emails are lower-cased and trimmed; duplicates are refused.
- Passwords are hashed with BCrypt (strength 12). Plain passwords are never stored or logged.
- Log in at `/login`. The session lives on the server; the browser only holds a random `JSESSIONID` cookie (HttpOnly, SameSite=Lax, never in the URL).
- Log out with the button in the page header (a POST with a CSRF token).
- Every page except `/login`, `/signup`, `/api/health` and static CSS requires a login. Unauthenticated `/api/**` calls get `401`; pages redirect to `/login`.
- New accounts are always ordinary users. Admins are not created through signup.

## Documents, sharing and revoke

### What a user can do

| Page / endpoint | Who may use it |
|---|---|
| `GET /documents` | Any signed-in user: lists documents you own and documents shared with you |
| `POST /documents` (multipart `file`, max 10 MB) | Any signed-in user; the new document is private to them |
| `GET /documents/{id}` | Owner, or a user it is shared with |
| `GET /documents/{id}/view` | Owner, or a VIEW or DOWNLOAD grantee. Only pdf, png, jpeg, gif, webp and plain text are shown inline |
| `GET /documents/{id}/download` | Owner, or a DOWNLOAD grantee |
| `POST /documents/{id}/shares` (`email`, `permission=VIEW\|DOWNLOAD`) | Owner or admin. Sharing again with the same user changes their level |
| `POST /documents/{id}/shares/{userId}/revoke` | Owner or admin |
| `POST /documents/{id}/delete` | Owner or admin |

### How access is decided

Every one of those requests ends up in one method,
`DocumentAccessService.requireAccess(documentId, userId, action)`:

1. The document is loaded by id, ignoring deleted ones. Not found: **404**.
2. The owner may do anything.
3. An admin may SHARE, REVOKE and DELETE any document, but may not VIEW or
   DOWNLOAD it unless it is shared with them.
4. Anyone else needs a row in `shares` for this document and this user. No row:
   **404**, the same answer as a document that does not exist, so ids cannot be
   probed.
5. A VIEW share allows VIEW; a DOWNLOAD share allows VIEW and DOWNLOAD; no share
   allows SHARE, REVOKE or DELETE. Asking for more than the grant: **403**.

The user id always comes from the server-side session, never from the request.
Controllers make no decisions of their own; hiding a button in a page is only
for convenience.

### Why revoke is immediate

Revoking deletes the user's row from `shares`. The access check reads that
table on every request and nothing caches it, so the next request after a
revoke is refused, whichever URL it uses. File responses are sent with
`Cache-Control: no-store` so a browser or proxy does not keep a copy either.

### Storage

File bytes are stored in the database (`document_contents`), separate from the
metadata in `documents`, so files survive restarts on hosts with no persistent
disk and lists never load file contents. Deleting a document is a soft delete:
the bytes and shares are removed and the document disappears from every
lookup, while its row stays so audit entries still point at a real id.

### Audit hook

Each successful upload, view, download, share, revoke and delete publishes
exactly one `DocumentAuditEvent` inside its transaction. Refused attempts are
published with outcome `DENIED` from `DocumentExceptionHandler`. `DocumentAuditBridge` passes each event to `AuditService` (see Audit log below).

### Tests

```
./mvnw test
```

`DocumentAccessTest` checks the rules at service level and `DocumentHttpTest`
attacks them over HTTP as a signed-in stranger, a view-only user and a former
grantee. Tests use an in-memory H2 database in MySQL mode.

## Audit log

Every security-relevant action writes exactly one row to `audit_log` through `AuditService.record(AuditEvent)`. Rows are hash-chained with HMAC-SHA256, and MySQL triggers refuse any `UPDATE` or `DELETE`. Owners read the log for their documents at `/audit`; admins see everything plus a live chain check. See THREATS.md (G5) for the design and the tests.

How it works:
- **Writing.** Features call `AuditService.record(...)` inside their own transaction. It locks the single row in `audit_chain_head` (`SELECT ... FOR UPDATE`), takes the next `seq`, computes `entry_hash = HMAC-SHA256(AUDIT_HMAC_KEY, prev_hash + every field)`, inserts the row and moves the head forward. If the feature's action fails, its audit row rolls back with it; if the audit insert fails, the action fails.
- **Logins.** `AuthenticationAuditListener` turns Spring Security's success and failure events into `LOGIN` / `LOGIN_FAILED` rows. Failed logins store the typed email, never the password.
- **Refused attempts.** A blocked view, download, share and so on is recorded as that action with outcome `DENIED`, so the owner sees who tried.
- **Append-only.** There is no update or delete route or repository method. MySQL triggers reject `UPDATE`/`DELETE` on `audit_log`, and only let the chain head advance by one.
- **Verifying.** `AuditService.verifyChain()` recomputes every hash, checks each row links to the one before, that `seq` has no gaps, and that the last row matches the chain head (so deleted tail rows are caught). Admins see the result at the top of `/audit`.
- **Reading.** `/audit` shows an owner every row whose `document_owner_id` is theirs (ids are copied into the row, so this still works after a document is deleted). Admins see all rows. Optional `?documentId=` filter is combined with the owner check.

Configuration needed in every real deployment:
- `AUDIT_HMAC_KEY`: a long random secret (for example `openssl rand -hex 32`). Changing it later makes old rows fail verification, so set it once and keep it.
- MySQL with binary logging (most hosted MySQL) only lets a non-SUPER user create triggers when `log_bin_trust_function_creators=1`. Set it in the host's parameter settings before the first start, or Flyway's audit migration fails.

Tests: `mvn test`. `AuditLogMySqlTest` runs against a throwaway MySQL in Docker and is skipped when Docker is not running.
