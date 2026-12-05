# TrustVault

A secure document-sharing system: private by default, shared per user at *view* or *download* level, revocable instantly, with an append-only audit trail. Spring Boot 4.2, Java 21, Spring Security, JPA, MySQL, Thymeleaf.

> This README currently covers accounts, login and configuration. Other sections are added by the document-sharing and audit work.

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

## Accounts and sessions

- Sign up at `/signup` (name, email, password of 8 to 72 characters). Emails are lower-cased and trimmed; duplicates are refused.
- Passwords are hashed with BCrypt (strength 12). Plain passwords are never stored or logged.
- Log in at `/login`. The session lives on the server; the browser only holds a random `JSESSIONID` cookie (HttpOnly, SameSite=Lax, never in the URL).
- Log out with the button in the page header (a POST with a CSRF token).
- Every page except `/login`, `/signup`, `/api/health` and static CSS requires a login. Unauthenticated `/api/**` calls get `401`; pages redirect to `/login`.
- New accounts are always ordinary users. Admins are not created through signup.
