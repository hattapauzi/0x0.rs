# 0x0.rs

Independent MIT-licensed Rust file host implementing public uploads, exact-path downloads, attachment-by-default serving, isolated previews (plain text, sanitized Markdown, sandboxed Mermaid diagrams, seekable CSV grids), validated inline media with sandboxed video probing/posters, private admin health checks (`/healthz`, `/readyz`), and local disk or private S3-compatible storage.

> **Warning — NOT production-ready (v0.3).** Do **not** deploy v0.3 to the public internet yet. Moderation workflows, authentication, shared rate limiting, scheduled cleanup/reconciliation (v0.5), ClamAV malware scanning, and NSFW scanning are not implemented yet. Run only on loopback or trusted private test networks until subsequent safety milestones land.

## Uploading and Downloading (`curl`)

Set `PUBLIC_ORIGIN` to the canonical normalized HTTP(S) origin (no trailing slash or path) used to build returned URLs; the `Host` header is never trusted for returned links.

```bash
# Plain-text usage instructions (default) vs HTML uploader (Vary: Accept)
curl -fsS http://127.0.0.1:8081/
curl -fsS -H 'Accept: text/html' http://127.0.0.1:8081/

# Upload a file
curl -fsS -D - -F 'file=@example.txt' http://127.0.0.1:8081/

# Piped stdin upload (unknown Content-Length / chunked or HTTP/2)
printf 'hello world\n' | curl -fsS -D - -F 'file=@-;filename=hello.txt' http://127.0.0.1:8081/
```

Successful uploads return `200 OK` with:
- Response body: exact `<PUBLIC_ORIGIN>/<id><ext>\n` (single trailing newline)
- Header: `X-Expires: <unix-epoch-ms>` (omitted for permanent retention)
- Duplicate content uploaded with the same canonical filename and extension reuses the existing alias ID without shortening its expiry; different canonical filenames create distinct aliases with independent expirations, sharing only physical storage.

Downloads are **attachment-by-default** (`Content-Disposition: attachment`, `Content-Type: application/octet-stream`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: sandbox; default-src 'none'`, `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex`, `Cache-Control: no-cache`). Raw media (`/raw/<id><ext>`) is only served when extension, byte inspection, and decoder-validated media metadata all agree; otherwise clients receive `404` and fall back to attachment download.

### Status Codes

| Status | Meaning |
| --- | --- |
| `200` / `206` / `304` | OK, single-range partial content, or matching `If-None-Match` (only after exact authorization and storage check) |
| `400` | Invalid multipart framing, missing `file` part, extra/trailing parts, or forbidden form fields (`secret`, `expires`, `url`) |
| `404` | Unknown, expired, deleted, alternate/percent-encoded spelling, or ineligible preview/raw route |
| `405` | Unsupported HTTP method (`Allow: GET, HEAD, POST, OPTIONS` on `/`; `Allow: GET, HEAD, OPTIONS` on file routes) |
| `408` | Request Timeout (upload idle or total deadline exceeded) |
| `413` | Payload, framing, or part headers exceed limits |
| `414` | Request URI (path + query) exceeds 4096 bytes |
| `415` | Unsupported content/media type |
| `416` | Unsatisfiable `Range` header |
| `422` | Empty uploaded file |
| `451` | Restricted alias (takes precedence even when expired or conditional headers are present) |
| `500` | Storage integrity mismatch |
| `503` | Storage/database unavailable or sandbox busy (`Retry-After` set) |

### Limits

- **Uploads:** `512 MiB` (`536,870,912` bytes) payload default (`PUBLIC_MAX_BYTES`), `1 MiB` multipart framing overhead, `16 KiB` part headers, `1` part (`file` only), `30 s` idle timeout, `15 min` total upload timeout.
- **Plain text & Markdown previews:** `2 MiB` input cap, `8 MiB` output cap, `2 s` render budget.
- **Mermaid diagrams:** `64 KiB` source cap, `2 s` render budget, rendered inside an opaque-origin `<iframe sandbox="allow-scripts">` with strict CSP (`default-src 'none'`), `securityLevel: 'stricter'`, and vendored `mermaid` `13.0.0` (zero remote loads). Directives (`%%{...}%%`) and YAML frontmatter are rejected.
- **CSV grids:** `200 × 50` row/column tiles, `16 MiB` max row, `1 MiB` max cell, `16,384` max columns, `8 MiB` max JSON page response, `30 s` indexing budget, `2` concurrent indexers, `32`-entry / `64 MiB` cache.
- **Raster images:** `40 MP` (`40,000,000` pixels), `65,535` max dimension, `512 MiB` max decoder allocation, `5 s` deadline.
- **Video sidecar (`media` Compose service):** `96 MiB` (`100,663,296` bytes) input cap aligned to its `128 MiB` `/tmp` `tmpfs` and `512 MiB` memory limit (`64` PIDs limit, `1.0` CPU, `read_only: true`, `network_mode: none`).

## Running with Docker Compose

### 1. Provision secrets in a private directory

Local Compose file secrets preserve host file permissions inside the container mount instead of remapping `uid`, `gid`, or `mode`. Keep the parent directory private (`0700`, owned by the operator, with no shared parent access through alternate paths), and mount only the two individual files (`0644`) so the non-root container user (`10001:10001`) can read `/run/secrets/database_url` while `db` reads `/run/secrets/db_password`.

```bash
umask 077
mkdir -p secrets
chmod 0700 secrets

password=$(openssl rand -hex 32)
printf '%s\n' "$password" > secrets/db_password
printf 'postgresql://fhost:%s@db:5432/fhost\n' "$password" > secrets/database_url
unset password

chmod 0644 secrets/db_password secrets/database_url
```

If you supply your own password instead of generating a hex string, store the raw password in `secrets/db_password` and percent-encode reserved URI characters in `secrets/database_url`. Override `./secrets` by setting `SECRETS_DIR` to another `0700` directory before running Compose.

### 2. Start the stack

```bash
docker compose up -d --build
```

Compose publishes only loopback ports on `127.0.0.1` (`PUBLIC_PORT` defaults to `8081`, `ADMIN_PORT` defaults to `8082`). PostgreSQL is not published to the host. Health endpoints (`/healthz`, `/readyz`) are served **only** on the admin port and return `404` on the public port.

```bash
curl -fsS http://127.0.0.1:8082/readyz
curl -fsS http://127.0.0.1:8081/
```

### Rotating database credentials

`POSTGRES_PASSWORD_FILE` only initializes a fresh `pgdata` volume on first boot. To rotate credentials later without deleting `pgdata`, open an interactive `psql` session (`docker compose exec db psql -U fhost -d fhost`), run `\password fhost`, update both `db_password` (raw password) and `database_url` (percent-encoded if needed), and run `docker compose up -d --force-recreate app`.

## Reverse-Proxy Example (Nginx)

Disable request and response buffering so streaming uploads and downloads do not spool into proxy memory/disk, set the body limit slightly above the `512 MiB` payload cap (`520M` for multipart framing), and match the `15 min` upload timeout budget:

```nginx
location / {
    client_max_body_size 520M;
    proxy_request_buffering off;
    proxy_buffering off;
    proxy_http_version 1.1;
    proxy_read_timeout 960s;
    proxy_send_timeout 960s;
    proxy_set_header Host $host;
    proxy_pass http://127.0.0.1:8081;
}
```

Do **not** expose `127.0.0.1:8082` (the private admin listener) through a public reverse proxy.

## Running Natively

Build with Cargo (`cargo build --locked --release`, binary at `target/release/0x0`):

```bash
0x0 check     # Validate configuration without opening listeners
0x0 migrate   # Apply embedded SQLx migrations and exit
0x0 serve     # Serve public traffic and private health endpoints
```

Configuration precedence is: CLI flags (`--config`, `--public-bind`, `--admin-bind`, `--public-origin`, `--storage-*`, `--media-sandbox-socket`, `--access-*`), environment variables (`PUBLIC_BIND`, `ADMIN_BIND`, `PUBLIC_ORIGIN`, `PUBLIC_MAX_BYTES`, `STORAGE_*`, `MEDIA_SANDBOX_SOCKET`, `ACCESS_*`, `DATABASE_URL` or `DATABASE_URL_FILE`), `config.toml`, and built-in defaults (`127.0.0.1:8080` public, `127.0.0.1:8082` admin).

Supply database credentials via `DATABASE_URL_FILE` (e.g., systemd `LoadCredential=`) rather than plaintext URIs in `config.toml`. Setting both `DATABASE_URL` and `DATABASE_URL_FILE` is rejected.

## Client Addresses and Access Settings

Every public request is tied to its TCP peer. `X-Forwarded-For` is honoured **only** when the peer is listed in `trusted_proxies`; the chain is then validated in full (at most 16 entries and 1 KiB in total, bare IPs or `ip:port`, no empty entries) and read right to left, so the client is the first entry not appended by a trusted hop. If every entry is trusted, the leftmost one is used. A malformed or oversized chain from a trusted peer gets `400`; headers from any other peer are ignored. IPv4-mapped IPv6 addresses are treated as IPv4, and only throttling groups IPv6 clients by `/64`. Forwarded `Host` and scheme headers are never trusted: terminate TLS on the private reverse proxy and have it set `X-Forwarded-For` itself (nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`).

The `[access]` table (CLI `--access-*`, environment `ACCESS_*`, same names in upper case) holds:

| Setting | Default | Meaning |
| --- | --- | --- |
| `trusted_proxies` | none | Comma-separated (TOML: array) IPs or CIDRs of proxies allowed to set `X-Forwarded-For`; CIDRs with host bits (`10.0.0.1/8`) are rejected. |
| `staff_origin` | unset | Origin of the private staff API. Needs its own hostname (not just another port, even on loopback: `127.0.0.1` vs `localhost`), no credentials or path, and HTTPS unless `development` is true and the host is loopback. |
| `development` | `false` | Allows an HTTP loopback `staff_origin`. |
| `attribution_days` | `7` | Days to keep upload attribution; `0` disables it (maximum `3650`). |
| `login_attempts`, `login_window_minutes`, `account_login_attempts` | `10`, `15`, `10` | Staff login throttling per client and per account. |
| `upload_starts_per_hour`, `upload_bytes_per_hour` | `60`, `2 GiB` | Per-client upload budget; the byte budget must be at least `PUBLIC_MAX_BYTES`. |
| `uploads_per_client`, `uploads_global` | `4`, `64` | Concurrent uploads (global must be at least per-client). |
| `costly_jobs_per_client`, `costly_jobs_global` | `2`, `8` | Concurrent costly jobs such as media validation. |

## Storage, Permissions, and Media Isolation

- **Local disk:** Separate `./data` and `./scratch` directories owned by UID/GID `10001:10001` with mode `0700` (in Compose, `/var/lib/0x0/data` is a named volume and `/var/lib/0x0/scratch` is a bounded `tmpfs` defaulting to `512m`). Local storage is single-host only.
- **Private S3-compatible storage:** Use a dedicated private bucket that has **never** had versioning enabled (neither enabled nor suspended), with an enabled `AbortIncompleteMultipartUpload` lifecycle rule. Grant object reads (`HEAD`, ranges), writes (multipart initiate/upload/complete/abort), deletes, and `s3:ListBucket` on AWS so signed `HEAD` on absent keys returns `404` rather than `403`. HTTPS is required outside loopback.
- **Media isolation:** Host/native runs execute `ffprobe`/`ffmpeg` inside `bubblewrap` (`bwrap --unshare-all --clearenv`, minimal read-only binds, `RLIMIT_CPU`/`FSIZE`/`NOFILE`/`AS`, closed extra FDs). Under default Docker security policies (`apparmor=docker-default`, `seccomp=builtin`), `bwrap` cannot create namespaces inside containers, so Compose runs a dedicated `media` sidecar (`0x0 media-sandbox --socket /run/0x0-media/sandbox.sock`) that is read-only, networkless, secretless, `cap_drop: [ALL]`, `no-new-privileges:true`, and without DB or storage access. When the media sandbox is missing or stopped, new video uploads fail closed to attachment-only (`404` on `/raw/` and `/thumb/`). For previously validated videos, `/raw/` and playback remain available and already-cached posters continue to work (after reauthorization), while uncached `/thumb/.../poster.jpg` requests return `503` with `Retry-After`.
- **Manual recovery note:** The v0.5 background cleanup/reconciliation scheduler has not shipped yet. Operators must rely on the S3 incomplete-multipart abort lifecycle rule and manual inspection if a process crashes mid-upload or during deletion.

See [CONTRIBUTING.md](CONTRIBUTING.md) for verification commands, provenance rules, and Debian `ffmpeg`/`bubblewrap` distribution notes.

## License

MIT — see [LICENSE](LICENSE).
