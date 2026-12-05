# THREATS

Ways in that were considered, what stops each one, and the test that proves it.
This file covers accounts and login. Document access, revocation and audit threats are added by the other parts of the project.

| # | Threat | What stops it | Test (`AuthFlowTests`) |
|---|---|---|---|
| A1 | Anonymous user opens a page or API directly | Deny-by-default filter chain: only login, signup, health and CSS are public. Pages redirect to `/login`, `/api/**` returns 401 | `anonymousUserIsRedirectedToLoginForPages`, `anonymousApiCallGets401NotARedirect` |
| A2 | Database password leaks from the repo | Credentials come from environment variables or a git-ignored `.env`. (The old password is still in the first commit's history and must be rotated.) | review of `application.properties` |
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

Known gaps: no rate limiting or lockout on login attempts yet, and no password reset.
