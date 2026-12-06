# Demo script (about 5 minutes)

A walkthrough that shows every flow and every gate on the live app,
https://trustvault-ryal.onrender.com. Open the URL a couple of minutes before
starting: the free host sleeps after 15 idle minutes and takes up to two
minutes to wake.

You need two browsers (or one normal and one private window) so two people are
signed in at once. Call them **Alice** (owner) and **Bob** (the other user).
An admin account is optional (see "Making an admin" in the README).

## 1. Accounts (Accounts, A1-A13)

1. Alice: open the URL. It redirects to `/login`. Sign up, then log in.
2. Bob: do the same in the second window.
3. Optional: type a wrong password for Bob 5 times. The 6th try is refused even
   with the right password for 15 minutes (A13).

## 2. Upload is private (T12)

1. Alice: **My documents > Upload** a small PDF or PNG. Note the id in the URL,
   e.g. `/documents/42`.
2. Bob: open `/documents/42`, `/documents/42/view` and `/documents/42/download`
   by typing them. Each shows "Document not found" (404), the same answer as an
   id that does not exist (G1, T1, T2).

## 3. Share at view level (G3)

1. Alice: on the document page, share with Bob's email at **view**.
2. Bob: refresh **My documents**. The file is under "Shared with me". Open it
   and click **View**: it shows inline.
3. Bob: type `/documents/42/download`. Refused with 403 (T5). There is no
   download button, but the point is that the URL is refused on the server.

## 4. Only the owner manages (G4)

1. Bob: there is no share or delete form. To prove it is not only hidden, open
   the browser dev tools console on the document page and post the form anyway:
   ```js
   const t = document.querySelector('meta[name="_csrf"]')?.content
     || document.querySelector('input[name="_csrf"]')?.value;
   fetch(location.pathname + '/delete', {method: 'POST',
     headers: {'Content-Type': 'application/x-www-form-urlencoded'},
     body: '_csrf=' + encodeURIComponent(t)}).then(r => r.status)
   ```
   It returns 403 and the document is still there (T3, T4).

## 5. Upgrade, then revoke (G2)

1. Alice: share again with Bob at **download**. Bob's download URL now works.
2. Bob: keep the download URL in the address bar.
3. Alice: click **Revoke** next to Bob.
4. Bob: press Enter on the same URL. 404 straight away. The document has also
   left Bob's "Shared with me" list (T6, T17).

## 6. Audit trail (G5)

1. Alice: open **Audit log**. Every step above is there with who, what, which
   document and when: UPLOAD, SHARE (view), VIEW, the DENIED download, SHARE
   (download), DOWNLOAD, REVOKE, and Bob's DENIED attempts after the revoke.
2. Point out there is no edit or delete button, and there is no route for one.
   In the database, triggers refuse `UPDATE` and `DELETE` on `audit_log`, and
   each row is HMAC-chained, so an edit made behind the app's back is detected.
3. With an admin account: `/audit` shows every row and a green "chain verified"
   result at the top.

## 7. Tests

Show `./mvnw test` passing (or the green CI run on GitHub), then open
THREATS.md: each threat names the test that proves it.
