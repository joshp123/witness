# Background Server Upload Protocol (v1)

Witness includes an optional, disabled-by-default post-take uploader (`Settings -> Advanced -> Server Upload`) for shipping verified `.witness` bundles to a self-hosted HTTP/HTTPS receiver (for example, a Mac or Linux server over Tailscale or local Wi-Fi).

Zero network activity happens until you configure a server URL. Existing `.witness` 2.1 bundle layout, capture writers, exporters, and the local **Send to Mac** server are unchanged.

## Design Properties

- **Lock-safe and crash-safe:** Chunks (64 MiB default) are uploaded through a background `URLSession` (`nsurlsessiond`), with small metadata files batched concurrently, so in-flight transfers survive screen lock, app suspension, and system termination with minimal background wakeups and bounded temporary storage overhead.
- **Stateless resume:** The server's on-disk byte count (`Upload-Offset`) is authoritative. On relaunch or reconnect, Witness asks `HEAD` for each file's offset and resumes from there.
- **Strict verification before deletion:** Local deletion is **OFF by default**. Even when turned on, Witness deletes a local `.witness` bundle only after the server verifies every SHA-256 digest in `manifest.sha256.json` and returns a `manifest_sha256` matching the local manifest file.
- **Post-take `.mov` integrity:** `AVAssetWriter.finishWriting()` rewrites fragmented `.mov` containers on finalization, so bundles are queued only after finalization and manifest generation (or after orphan crash recovery regenerates the manifest).

## Authentication

All `/v1/*` endpoints expect:

```http
Authorization: Bearer <token>
```

When a token is configured on the server, missing or invalid credentials must return `401 Unauthorized`.

## Endpoints

### 1. Health check

```http
GET /v1/health
```

Response (`200 OK`, `application/json`):

```json
{
  "ok": true,
  "version": 1,
  "free_bytes": 446000000000
}
```

### 2. Query current file offset

```http
HEAD /v1/bundles/{bundle_id}/files/{relpath}
```

- `bundle_id`: safe ASCII identifier (`[A-Za-z0-9._-]{1,128}`), sourced from `info.json["bundle_id"]` (or sanitized folder name fallback).
- `relpath`: POSIX relative path inside the `.witness` bundle (e.g. `take/face.mov`, `take/room_depth.bin`, `info.json`, `manifest.sha256.json`). Receivers must reject `..`, leading `/`, `\`, NUL bytes, symlinks, `.DS_Store`, `*.part`, and case-insensitive path collisions.

Response:
- `200 OK` with `Upload-Offset: <bytes>` and `Cache-Control: no-store`
- `404 Not Found` if the file has not been started yet (client treats as offset `0`)

### 3. Append chunk

```http
PATCH /v1/bundles/{bundle_id}/files/{relpath}
Upload-Offset: <int64>
Content-Type: application/offset+octet-stream
Content-Length: <chunk_bytes>
```

- If `Upload-Offset` matches the server's current byte count (`0` for a new file, including 0-byte files), append the body, `fsync`, and return `204 No Content` with `Upload-Offset: <new_size>`.
- If `Upload-Offset` does not match the server's current byte count, return `409 Conflict` with the authoritative `Upload-Offset: <current_size>`.

### 4. Reset single file (on mismatch retry)

```http
DELETE /v1/bundles/{bundle_id}/files/{relpath}
```

Deletes the staged partial file so the client can re-upload it from byte `0`. Returns `204 No Content`.

### 5. Verify and commit bundle

Witness uploads `manifest.sha256.json` **last**, then calls:

```http
POST /v1/bundles/{bundle_id}/verify
Content-Type: application/json

{"bundle_name": "2026-12-29 16.33.44.witness"}
```

The receiver must:
1. Return `200 OK` with the saved receipt if `bundle_id` was already verified (idempotent).
2. Validate `manifest.sha256.json` (schema `1`) and check that every listed file exists with exact byte length and lowercase SHA-256 digest, `total_bytes` matches the sum of file sizes, and no unexpected extra files exist.
3. On any discrepancy, return `422 Unprocessable Entity`:
   ```json
   {
     "status": "mismatch",
     "mismatched": ["take/room_depth.bin"],
     "missing": [],
     "extra": []
   }
   ```
4. On success, commit the staged files atomically, compute the SHA-256 of `manifest.sha256.json` itself (`manifest_sha256`), persist a receipt, and return `200 OK`:
   ```json
   {
     "status": "verified",
     "bundle_id": "550e8400-e29b-41d4-a716-446655440000",
     "bundle_name": "2026-12-29 16.33.44.witness",
     "manifest_sha256": "<64-char-lowercase-hex>",
     "files": 24,
     "total_bytes": 223123456,
     "verified_at": "2026-12-29T16:40:00Z"
   }
   ```

### 6. Diagnostic log upload

```http
PUT /v1/logs/{device_id}/log.txt
Content-Type: text/plain; charset=utf-8
X-Witness-Reason: session_error
X-Witness-Device: iPhone18,1/iOS-27.3.0
```

Stores a bounded snapshot (up to 4 MiB) of `Documents/log.txt` and returns `204 No Content`.

## Optional iCloud Keychain Pairing from macOS

To avoid typing a server URL and bearer token on the iPhone, Witness can sync its Server Upload configuration through a shared synchronisable iCloud Keychain item (`WitnessUploadKeychainGroup` = `$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER).server-upload`, account `server-upload-config`).

`tools/witness-pair/Pair.swift` is a minimal macOS helper that writes or removes that iCloud Keychain item when built as a signed macOS app bundle with the same `keychain-access-groups` entitlement on the same Apple Account. Witness reads it automatically on launch and foreground, and falls back gracefully to local settings when the entitlement is absent.

