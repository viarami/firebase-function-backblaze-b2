# Backblaze B2 File Upload Function

> Uploading files and images through a hardened Firebase Cloud Function to Backblaze B2.

Based on the original [Viarami tutorial](https://viarami.com/programming/backblaze-b2-firebase-cloud-functions), rewritten to remove hardcoded credentials, open unauthenticated uploads, race conditions, unbounded request bodies and EOL dependencies.

## Endpoints

| Function | Method | Allowed content |
| --- | --- | --- |
| `uploadFile` | `POST` (multipart/form-data, single `file` part) | Safe allowlisted extensions: `txt`, `csv`, `json`, `pdf`, `zip`, `gz`, `jpg`, `jpeg`, `png`, `gif`, `webp`, `mp3`, `mp4`, `doc`, `docx`, `xls`, `xlsx`, `ppt`, `pptx` |
| `uploadImage` | `POST` (multipart/form-data, single `file` part) | JPEG, PNG, GIF (verified by magic bytes) |

Both require a Firebase Authentication ID token in the `Authorization: Bearer <token>` header (anonymous Auth users are fine). Responses include `fileName`, `fileId`, `contentType` and `size`.

## Security controls

- **No hardcoded credentials.** `B2_ACCOUNT_ID` and `B2_APPLICATION_KEY` are bound via Firebase Secret Manager; `B2_BUCKET_ID` is a required environment parameter. Missing configuration fails closed with a generic 500.
- **Authentication required.** Every request must carry a valid, non-revoked Firebase ID token, verified with the Admin SDK (`checkRevoked = true`). Optional `ALLOWED_UIDS` restricts uploads to specific users and optional `ENFORCE_APP_CHECK=true` additionally verifies Firebase App Check tokens (`X-Firebase-AppCheck`).
- **No open CORS.** Origins are denied unless explicitly listed in `ALLOWED_ORIGINS`; `*` is never used. `OPTIONS` preflight returns 204 only for allowed origins.
- **Bounded streaming uploads.** The request is streamed into Busboy (never buffered in `req.rawBody`) with strict `fileSize`, `files: 1`, `fields`, `fieldSize`, `parts` and `Content-Length` limits, and a 100 MiB hard ceiling on configured limits. Files are held in memory only, so no temp files are left on disk and there is no path traversal surface.
- **Untrusted filename / MIME handling.** Object keys are generated with `crypto.randomUUID()` plus a canonical extension from a server-side allowlist. Client filenames and MIME types are never used for storage paths or response headers; declared types must match the canonical type, and image bytes are checked against magic bytes to block disguised HTML/JS/SVG payloads.
- **No shared request state.** Each request has its own parser state and B2 client, eliminating the original global `newFileName` / `tempFile` race condition.
- **Safe errors and logging.** Internal B2 errors, tokens and credentials are never returned to clients (generic 502) or written to logs (sanitized status/code only). Response headers include `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer` and `Content-Security-Policy: default-src 'none'`.
- **Modern, audited dependencies.** Node 22, `firebase-functions` v7 (Gen 2 HTTPS), `firebase-admin` v14, `busboy` v1.6. The vulnerable `b2-cloud-storage` / `request` dependency is replaced by a small B2 Native API v2 client using Node's built-in `fetch` with timeouts and single 401 re-authorization retry. `npm audit` reports 0 vulnerabilities.

## Setup

1. Install dependencies: `cd functions && npm ci`
2. Set Backblaze credentials. For deployed functions:

   ```sh
   firebase functions:secrets:set B2_ACCOUNT_ID
   firebase functions:secrets:set B2_APPLICATION_KEY
   ```

   Set non-secret parameters in `functions/.env.<project-id>` (or via the Firebase CLI), e.g. `B2_BUCKET_ID=your-bucket-id`. See `functions/.env.example` for all options.
3. For local emulation, copy `.env.example` to `functions/.env` and fill in the values.
4. Deploy: `npm run deploy` (or `firebase deploy --only functions` from the project root).

Optional: enable App Check in your client apps and set `ENFORCE_APP_CHECK=true` in `functions/.env.<project-id>` for additional protection against abuse. Consider also configuring per-user rate limits in Firestore for production workloads.

## Client example

```js
const idToken = await auth.currentUser.getIdToken();
const form = new FormData();
form.append("file", selectedFile);

const res = await fetch("https://<region>-<project>.cloudfunctions.net/uploadImage", {
  method: "POST",
  headers: { Authorization: `Bearer ${idToken}` },
  body: form,
});
```

## Tests

```sh
cd functions
npm test        # 23 unit/integration tests (node:test)
npm audit       # 0 vulnerabilities
```
