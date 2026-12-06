# PROMPTS.md

## How I Used AI During TrustVault Development

I used AI tools while developing TrustVault to help with implementation, debugging, understanding errors and writing tests. Some of the initial suggestions worked, but a few had problems that I found during testing and integration.

This file records those cases, what went wrong, and how the implementation was corrected. I have included the related commit references wherever available.

## 1. Separating Management Actions for Better Audit Logging

Date: 2026-12-05

While working on document permissions, I asked the AI to help implement document viewing, downloading, sharing, revoking access and deleting documents. I also wanted the authorization checks to be handled in one place and unauthorized document requests to return a 404 response.

The first implementation used three actions in `DocumentAccessService`:

* `VIEW`
* `DOWNLOAD`
* `MANAGE`

The problem was that `MANAGE` was being used for sharing, revoking and deleting. When I looked at the audit requirements, I realized that this did not give enough information about what someone had actually tried to do.

For example, an unauthorized sharing attempt and an unauthorized deletion attempt would both appear as `MANAGE`. That made the audit history less useful.

I changed this by separating `MANAGE` into three individual actions:

* `SHARE`
* `REVOKE`
* `DELETE`

I also added an `isManagement()` method so that the owner/admin authorization rule could be applied to these operations.

Related commits:

* Initial implementation: [`6bed8e2`](https://github.com/Shanmukh-04/TrustVault/commit/6bed8e2)
* Corrected implementation: [`14bbc23`](https://github.com/Shanmukh-04/TrustVault/commit/14bbc23)

## 2. Recording Denied Access Attempts in the Correct Audit History

Date: 2026-12-05

The initial audit implementation used a general `ACCESS_DENIED` event. It did not include an outcome field or the document owner's ID.

During review, I noticed two problems with this approach.

First, the audit interface displays events related to documents owned by a particular user. Without the owner's ID, a denied attempt could not be properly associated with that owner's audit history.

Second, `ACCESS_DENIED` alone did not tell me which operation had been attempted. It could have been a view, download, share, revoke or delete request.

I changed the audit event to store more useful information:

* The action that was attempted
* The outcome (`SUCCESS` or `DENIED`)
* Actor ID
* Document ID
* Document owner ID
* Target user ID

I also updated denial exceptions to carry the document owner's ID whenever the document exists.

To check the change, I added a test named `DocumentHttpTest.deniedAttemptIsRecordedForTheOwnersTrail`. It verifies that a denied download is recorded in the document owner's audit history.

Related commits:

* Initial implementation: [`73e8f49`](https://github.com/Shanmukh-04/TrustVault/commit/73e8f49)
* Corrected implementation: [`14bbc23`](https://github.com/Shanmukh-04/TrustVault/commit/14bbc23)
* Test: `DocumentHttpTest.deniedAttemptIsRecordedForTheOwnersTrail`
* Test commit: [`fc183c2`](https://github.com/Shanmukh-04/TrustVault/commit/fc183c2)

## 3. Handling Email Addresses Consistently During Sharing

Date: 2026-12-05

The first version of `SharingService.share` converted the recipient's email address to lowercase before searching for the user with `findByEmail`.

At first, this looked like a reasonable way to handle email addresses. However, I noticed that the application did not guarantee that all previously registered email addresses were stored in lowercase.

For example, if an existing account had a mixed-case email address in the database, converting the address to lowercase only during sharing could result in the user not being found.

I removed the unnecessary lowercase conversion from the sharing service and kept the trimming of surrounding whitespace.

The important point I took from this was that email normalization should be handled consistently during registration and login, rather than differently in individual services.

Related commit: [`73e8f49`](https://github.com/Shanmukh-04/TrustVault/commit/73e8f49)

## 4. Checking Whether Authorization Tests Actually Catch Security Problems

Date: 2026-12-05

The authorization implementation initially had 25 passing tests covering document-sharing rules.

However, I did not want to rely only on the fact that the tests were passing. I wanted to check whether they would actually detect a broken authorization condition.

I temporarily changed the authorization check inside `requireAccess` by replacing its condition with:

`if (true)`

This deliberately weakened the authorization check.

After running the tests, 18 tests failed. This showed that the test suite was detecting the authorization problem. I then restored the original implementation.

I also checked that the tests were not wrapped in a test-wide transaction. This matters because I wanted separate service calls to commit independently, especially when checking whether a revoked permission stays revoked for subsequent requests.

Related commits:

* Initial test implementation: [`87d665d`](https://github.com/Shanmukh-04/TrustVault/commit/87d665d)
* Additional tests: [`fc183c2`](https://github.com/Shanmukh-04/TrustVault/commit/fc183c2)
* Result of deliberately weakening authorization: 18 tests failed.

## 5. What I Learned From These Corrections

These issues helped me understand that implementing a security feature is not just about making the normal use case work.

Some of the main things I learned were:

1. Different management operations should be recorded separately in the audit history.
2. Denied operations need enough information to identify the actor, attempted action and document owner.
3. Email normalization should be consistent across registration, login and user lookup.
4. Authorization tests should detect failures when security checks are deliberately weakened.
5. Revocation tests should verify behavior across independently committed requests.
6. AI-generated code should not be accepted without reviewing and testing it.

## 6. My Use of AI and Developer Responsibility

I used AI tools as assistants during development, mainly for generating code, understanding implementation approaches, troubleshooting errors and suggesting tests.

I did not treat every generated suggestion as automatically correct. When I found problems, I reviewed the relevant code, made changes and used tests to check the behavior.

The commit references in this document help track the changes. I am responsible for understanding the implementation and verifying that the final application meets the security requirements.

## 7. MySQL Trigger Migration Failed on the Hosted Database

Date: 2026-12-05

One of the requirements for the audit log was to prevent existing records from being updated or deleted. I asked the AI to help create a Flyway migration with MySQL triggers using `SIGNAL` to block those operations.

The migration looked correct and compiled, but it failed when I ran the tests against a real MySQL 8.4 database using a normal database user.

The error was:

`You do not have the SUPER privilege and binary logging is enabled`

The problem was related to MySQL binary logging. The hosted database enables binary logging and does not provide the `SUPER` privilege to the application user. This meant that the migration could fail when deployed even though it appeared fine during initial development.

I kept the test user as a non-root user so that the tests would be closer to the production setup. The correction was to configure `log_bin_trust_function_creators=1` and document this setting in the README as a deployment requirement.

Related commit: [`89831e0`](https://github.com/Shanmukh-04/TrustVault/commit/89831e0)

## 8. AuditService Prevented the Application From Starting

Date: 2026-12-05

The AI-generated `AuditService` initially had two constructors. One of them accepted a `Clock`, which was intended to help with testing.

When I started the application, Spring could not choose the constructor and reported:

`No default constructor found`

Because the service could not be created, the application context failed to start. This also meant that audit records could not be written.

I checked the constructor setup and removed the unnecessary second constructor, leaving exactly one constructor for Spring to use.

This reminded me that code can look reasonable in isolation but still fail when Spring tries to create and inject the required beans.

Related commit: [`89831e0`](https://github.com/Shanmukh-04/TrustVault/commit/89831e0)

## 9. Why Plain SHA-256 Was Not Enough for the Audit Log

Date: 2026-12-05

During the audit-log implementation, I considered how to detect changes made directly to stored audit records.

The initial approach used a SHA-256 hash. However, I realized that someone who can modify the database could also recalculate the hashes after changing the records. In that situation, the hash alone would not reliably reveal the modification.

I changed the implementation to use HMAC-SHA256 instead. The HMAC key is kept in the `AUDIT_HMAC_KEY` environment variable rather than being stored directly in the database.

This was an important distinction: a normal hash does not provide the same protection as a keyed hash when someone can edit the underlying records.

Related commit: [`c0ad0e0`](https://github.com/Shanmukh-04/TrustVault/commit/c0ad0e0)

## 10. Why AUTO_INCREMENT Gaps Should Not Be Treated as Deleted Audit Records

Date: 2026-12-05

While checking the audit chain, I noticed a problem with using MySQL `AUTO_INCREMENT` IDs to detect missing records.

MySQL can skip ID values when a transaction rolls back. Therefore, an ID gap does not necessarily mean that an audit record was deleted.

Treating every gap as evidence of tampering would produce false alarms.

I changed the design to use a separate `seq` value. This sequence is obtained from a locked chain-head row and only advances when the transaction commits.

This makes the audit sequence independent of the gaps that can occur in normal `AUTO_INCREMENT` behavior.

Related commit: [`05131b8`](https://github.com/Shanmukh-04/TrustVault/commit/05131b8)

## 11. Detecting Deletion of the Newest Audit Records

Date: 2026-12-05

Another issue I found was that a hash chain could still appear valid if someone deleted the newest records.

For example, deleting the last few entries would leave an earlier part of the chain that still had valid hashes. A normal chain verification could therefore accept a shorter chain without knowing that newer entries had existed.

To address this, I added an `audit_chain_head` record containing the last sequence number and hash.

I also added a trigger that only allows the head to move forward by one, along with a check that verifies the end of the audit chain against the stored head.

I added a test named `deletingTheNewestRowIsDetected` to check this behavior.

Related commits:

* [`05131b8`](https://github.com/Shanmukh-04/TrustVault/commit/05131b8)
* [`c0ad0e0`](https://github.com/Shanmukh-04/TrustVault/commit/c0ad0e0)

## 12. Documents Migration Failed on a Fresh Database

Date: 2026-12-05

During integration, I merged the branches and ran the full test suite against a fresh database.

This exposed a migration-order problem. The documents migration contained foreign keys referencing the `users` table, but the `users` table was being created by Hibernate.

Flyway runs before Hibernate creates the tables, so the migration failed with:

`Table users not found`

The application could work with a database that already had the users table, but it could not initialize a completely empty database correctly.

I fixed the migration order by adding a migration that creates the `users` table first. This ensures that the required table exists before the documents migration tries to create its foreign keys.

Related commit: [`cc7f84b`](https://github.com/Shanmukh-04/TrustVault/commit/cc7f84b)

## 13. Test Configuration Was Replacing the Main Configuration

Date: 2026-12-05

I also encountered an issue with the test configuration.

The file `src/test/resources/application.properties` was taking precedence over the main application properties. Because the Flyway location setting was missing from the test file, Flyway did not use the intended configuration.

It ended up scanning both the MySQL and H2 migration folders and reported:

`Found more than one migration`

The issue was not with the migration scripts themselves. It was caused by the test configuration not containing the required Flyway settings.

I corrected this by repeating the necessary settings in the test properties file so that the test environment used the intended migration configuration.

Related commit: [`f379a60`](https://github.com/Shanmukh-04/TrustVault/commit/f379a60)

## 14. Security Review: Upload Validation, Login Protection and Request Matching

Date: 2026-12-06

I asked AI to review the whole TrustVault repository for security issues. My review prompt covered authentication, CSRF, IDOR, uploads, download headers, injection, security headers, error leakage, rate limiting, secrets, dependencies and the audit log. I also asked it to fix genuine findings and add tests.

The review identified a few issues that needed changes.

### Upload content-type validation

The uploaded file's browser-provided content type was being trusted. This meant someone could upload HTML while claiming it was an image or PDF, and the file could potentially be opened through `/view`.

I changed the implementation to check magic bytes for file types allowed for inline viewing. If the detected content did not match the claimed inline type, the file was stored as `application/octet-stream`, making it download-only.

Related commit: [`7e9d773`](https://github.com/Shanmukh-04/TrustVault/commit/7e9d773)

### Login brute-force protection

The review found that there was no limit on login guesses.

I added a lockout rule that blocks an email after five incorrect password attempts within 15 minutes. These refusals are recorded in the audit log as `LOGIN_FAILED` or `LOCKED`.

I chose to apply the limit per email rather than per IP address because `X-Forwarded-For` can be forged on Render.

Related commit: [`9cefeca`](https://github.com/Shanmukh-04/TrustVault/commit/9cefeca)

### Invalid text/plain uploads

I found that a file with a `text/plain` content type containing junk data could be stored and later cause a 500 error whenever someone tried to view or download it.

I corrected the content-type handling so this invalid content would not cause every subsequent view or download request to fail.

Related commit: [`c74c950`](https://github.com/Shanmukh-04/TrustVault/commit/c74c950)

### Threat documentation

I updated `THREATS.md` with the findings and known limitations from this review.

Related commit: [`f3336ac`](https://github.com/Shanmukh-04/TrustVault/commit/f3336ac)

### Other security checks

During this review, I also checked the following areas:

* Deny-by-default security configuration
* CSRF protection on all POST requests
* Session fixation protection
* Session cookie flags
* Document access through `DocumentAccessService`
* 404 versus 403 behavior
* No use of Thymeleaf `th:utext`
* Parameterized JPQL queries
* Fixed error-page messages
* Audit database triggers and the HMAC chain
* No secrets committed on the `main` branch

### A testing issue I had to correct

The AI initially matched the login path using `getServletPath()`. This returned an empty value under MockMvc, so the lockout test failed.

I changed the implementation to use `PathPatternRequestMatcher`, which resolved the request-matching issue.

This reminded me that code which looks correct in an implementation can still behave differently when tested through the application's actual test environment.

## Final Note

These are examples of issues that came up while using AI assistance during TrustVault development. Some were found while reviewing generated code, while others only appeared when running tests, integrating branches or using a fresh database.

I have included the related commit references and test names so that the changes can be traced back to the implementation. The main lesson for me is that AI can speed up development, but I still need to understand the code, question suggestions that do not make sense and verify the result through actual testing.
