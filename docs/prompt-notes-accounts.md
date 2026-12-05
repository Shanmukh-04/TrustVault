# Notes for Jay: material for PROMPTS.md (accounts and login)

These are raw notes from the AI session, NOT your PROMPTS.md. Rewrite them in your own words, with your own dates and prompts, and link the commits. Only keep what you can explain yourself. Real mistakes from this session, with the commit that holds each fix (fixes were tidied into these commits):

## 2026-12-05 · Move DB credentials out of the properties file
- **Asked:** move the MySQL credentials into environment variables.
- **Produced:** `${DB_USERNAME}` / `${DB_PASSWORD}` placeholders, a git-ignored `.env`, and `.env.example`.
- **Wrong or missing:** removing the password from the file does not remove it from git history; the initial commit still contains it.
- **Did instead:** noted it as a required follow-up in the hand-off: rotate the database password before the repo goes public.
- **Commit:** c160cd5

## 2026-12-05 · Security configuration (access control)
- **Asked:** add Spring Security with BCrypt, login, server-side sessions and CSRF.
- **Produced:** a filter chain where `/api/**` unauthenticated requests return 401, using `defaultAuthenticationEntryPointFor`.
- **Wrong:** the test for "anonymous user is redirected to /login" failed with 401 on normal pages. With only one entry point registered, it became the default for every URL, so pages returned 401 as well.
- **Did instead:** wrote one explicit entry point that picks 401 for `/api/**` and a redirect to `/login` for everything else. The test now proves both behaviours.
- **Commit:** b81e158

## 2026-12-05 · Signup mass assignment (authorisation)
- **Asked:** signup with validation.
- **Produced:** a form class; first draft considered binding straight to the `User` entity.
- **Wrong:** binding the entity would let a request send `role=ADMIN`.
- **Did instead:** a separate `SignupForm` with no role or id, and a test that posts `role=ADMIN` and checks the saved role is USER.
- **Commit:** 82bafc1, test in d9b6915

## 2026-12-05 · Session fixation test that tested nothing
- **Asked:** a test showing the session id changes on login.
- **Produced:** a test that passed a `MockHttpSession` to the login and compared ids.
- **Wrong:** the first version did not compile (`formLogin()` has no `session()` method). The second compiled but the failing run showed the id "10" equal to "10": the mock request never presented the old id as the browser's requested session id, so Spring had nothing to rotate.
- **Did instead:** post `/login` with the old id set as the requested (valid) session id and assert both the request's session id and the session object's id differ from before.
- **Commit:** d9b6915

## 2026-12-05 · Duplicate email test failed
- **Asked:** reject duplicate emails case-insensitively.
- **Produced:** normalisation inside the service only.
- **Wrong:** validation ran on the raw value before normalisation, and `"Alice@Example.com "` with a trailing space failed the `@Email` check, so signup returned the form page instead of redirecting.
- **Did instead:** trim name and email in the `SignupForm` setters, and normalise (lower-case) again in the service as the single source of truth.
- **Commit:** 82bafc1

## 2026-12-05 · Audit and sharing coordination (audit trail)
- **Asked:** make login auditable without writing audit rows from the login code.
- **Produced:** agreed with the audit work to rely on Spring's `AuthenticationSuccessEvent` and failure events.
- **Risk found:** `httpBasic` or per-request re-authentication would publish a success event on every request and flood the log with fake LOGIN entries, so it must stay off. Tests assert exactly one success event per login and one failure event per failed login.
- **Commit:** d9b6915
