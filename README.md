# 0x0.rs

Independent MIT-licensed Rust file host implementing public uploads, exact-path downloads, attachment-by-default serving, isolated previews (plain text, sanitized Markdown, sandboxed Mermaid diagrams, seekable CSV grids), validated inline media with sandboxed video probing/posters, ClamAV malware scanning, a local [NSFW check](#nsfw-check), a [staff dashboard](#dashboard) and [terminal interface](#terminal-interface), private admin health checks (`/healthz`, `/readyz`), and local disk or private S3-compatible storage.

> **Warning — NOT production-ready (v0.11.0).** Do **not** deploy v0.11.0 to the public internet yet: the v1.0 release gates are not met. Neither a clean [malware scan](#malware-scanning) nor a low [NSFW score](#nsfw-check) is a guarantee that a file is harmless. Run only on loopback or trusted private test networks. See [v0.11 limits](#v011-limits).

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
- Response body: exact [short link](#short-links) `<PUBLIC_ORIGIN>/<type>/<code>\n` (single trailing newline)
- Header: `X-Expires: <unix-epoch-ms>` (omitted for permanent retention)
- Duplicate content uploaded with the same canonical filename and extension reuses the existing alias ID without shortening its expiry; different canonical filenames create distinct aliases with independent expirations, sharing only physical storage.

#### Short links

An upload answers with a short link such as `https://files.example/mp4/4uhD_5ct-8x`: the file type in lower case, then 11 random letters, digits, `-` and `_`. That is about 2^66 codes, so finding any of 10,000 links at 1,000 guesses a second takes over 200,000 years on average. The length is not a setting. A code under the wrong type answers `404`.

- **Browsers and chat applications** get a small page with the name, a picture and details of the file. It sends people on to the long link, `/<id><ext>`, at once.

  | File | In the chat |
  | --- | --- |
  | Picture | The picture, at most 1024 pixels a side and about 300 KB (a GIF as it is; over `MEDIA_MAX_INPUT_BYTES` an icon), its type, size and dimensions |
  | Video | A still, the size, length and dimensions |
  | PDF | The first page, the size and the number of pages |
  | Anything else, such as Word, Excel, ZIP and text | An icon for that kind of file, its type and size |

  A PDF has the PDF icon instead while its page cannot be drawn: it is damaged, has a password, is over `MEDIA_MAX_INPUT_BYTES`, or takes over 4 seconds. The server remembers that for 10 minutes. In the NSFW mode [`reject`](#nsfw-check) the first page must also have a score within the threshold; the PDF itself is not checked and stays available. An upload waits up to 10 seconds for its picture, as applications ask for it at once.
- **`curl` and `wget`** get a `302` to the long link. Add `-L` to follow it. For pictures, videos and text the long link is a page too; to get the file itself, put `/download` before the path of the long link:

  ```bash
  long=$(curl -s -o /dev/null -w '%{redirect_url}' "$short")
  curl -fO "${long/"$origin"/"$origin/download"}"
  ```

A short link expires and is blocked together with its long link, and uploading the same file under the same name gives the same one. Long links keep working. Links from before v0.10 and imported links have no short link until the same file is uploaded again.

The long link of a **PDF** opens in the browser's own viewer, when the file is a PDF by its name and its bytes. `/download/<id><ext>` still saves it.

Other downloads are **attachment-by-default** (`Content-Disposition: attachment`, `Content-Type: application/octet-stream`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: sandbox; default-src 'none'`, `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex`, `Cache-Control: no-cache`). Raw media (`/raw/<id><ext>`) is only served when extension, byte inspection, and decoder-validated media metadata all agree; otherwise clients receive `404` and fall back to attachment download.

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
| `422` | Empty uploaded file, or a file beyond the [malware scan limits](#what-a-scan-can-and-cannot-do) |
| `429` | Client over its upload budget or concurrency limit (`Retry-After` set) |
| `451` | Restricted alias (takes precedence even when expired or conditional headers are present), upload of malware, banned or restricted content, upload over the NSFW threshold in [`reject`](#nsfw-check), or upload from a banned network |
| `500` | Storage integrity mismatch |
| `503` | Storage/database unavailable, sandbox busy, the malware scanner not ready, or, in [`reject`](#nsfw-check), a picture or video while the NSFW check is down (`Retry-After` set) |

### Limits

- **Uploads:** `512 MiB` (`536,870,912` bytes) payload default (`PUBLIC_MAX_BYTES`), `1 MiB` multipart framing overhead, `16 KiB` part headers, `1` part (`file` only), `30 s` idle timeout, `15 min` total upload timeout.
- **Malware scan:** `512 MiB` per file (`SCAN_MAX_BYTES`), `1 GiB` unpacked from an archive, at most `5 min` of waiting for the result.
- **Plain text & Markdown previews:** `2 MiB` input cap, `8 MiB` output cap, `2 s` render budget.
- **Mermaid diagrams:** `64 KiB` source cap, `2 s` render budget, rendered inside an opaque-origin `<iframe sandbox="allow-scripts">` with strict CSP (`default-src 'none'`), `securityLevel: 'stricter'`, and vendored `mermaid` `13.0.0` (zero remote loads). Directives (`%%{...}%%`) and YAML frontmatter are rejected.
- **CSV grids:** `200 × 50` row/column tiles, `16 MiB` max row, `1 MiB` max cell, `16,384` max columns, `8 MiB` max JSON page response, `30 s` indexing budget, `2` concurrent indexers, `32`-entry / `64 MiB` cache.
- **Raster images:** `40 MP` (`40,000,000` pixels), `65,535` max dimension, `512 MiB` max decoder allocation, `5 s` deadline.
- **Video sidecar (`media` Compose service):** `96 MiB` (`100,663,296` bytes) input cap, `128 MiB` `/tmp` `tmpfs`, `512 MiB` memory, `64` PIDs and `1.0` CPU by default ([settable](#compose-service-limits)); `read_only: true`, `network_mode: none`.

### Upload settings

Set these in `.env` (or the shell) with Compose, then run `docker compose up -d`; natively, give them to the server. Leave one unset to keep its default.

| Setting | Default | Meaning |
| --- | --- | --- |
| `PUBLIC_MAX_BYTES` | `536870912` | Largest upload, 1 to 9223372036854775807. See [what belongs together](#settings) before raising it. |
| `PUBLIC_RETENTION` | `dynamic` | `dynamic`: smaller files are kept longer. `fixed`: every file for the same time. `permanent`: files do not expire. |
| `PUBLIC_MIN_DAYS` | `30` | `dynamic` only. Days for a file of the largest size; 1 or more, not above `PUBLIC_MAX_DAYS`. |
| `PUBLIC_MAX_DAYS` | `365` | `dynamic` only. Days the smallest files get close to. Up to about 95 million. |
| `PUBLIC_FIXED_DAYS` | none | `fixed` only, and required there. 1 to about 95 million. |
| `PUBLIC_UI` | `false` | `true` or `false`. When `true`, `/` serves the browser HTML upload form; when `false`, `/` answers plain text to browsers too. |
| `SERVER_DRAIN_SECONDS` | `120` | `10`–`3600` seconds to let active file/URL uploads finish on shutdown. Set `APP_STOP_GRACE` higher (`135s` default). |
| `METRICS_TOKEN` / `METRICS_TOKEN_FILE` | none | 32–256 printable non-whitespace ASCII characters enabling `GET /metrics` on the admin port (set at most one). |
| `DATABASE_MAX_CONNECTIONS` | `32` | 1 to 4096 database connections for each server, worker or scheduler. All processes together must stay below PostgreSQL's `max_connections`, 100 in the shipped `db`. |

A day setting that does not belong to the mode, or a value set but empty, is refused at startup. A new retention applies to later uploads; existing links keep their expiry.

### Compose service limits

Set these in `.env` (or the shell), then run `docker compose up -d`. Leave one unset to keep its default. The [NSFW services](#settings-and-limits) have their own.

| Setting | Default | What it limits |
| --- | --- | --- |
| `SCRATCH_SIZE` | `1400m` | Temporary space, in memory, of `app` and of `worker` (each has its own). It holds whole copies of files being inspected (ZIP archives and videos, up to `PUBLIC_MAX_BYTES` each), NSFW-checked or [previewed by staff](#previews), so it must grow with that setting; see [scratch space](#settings-and-limits). |
| `MEDIA_MAX_INPUT_BYTES` | `100663296` (96 MiB) | Largest video or PDF that `media` makes a picture from, and largest video that it checks. Larger images have an icon in chats. |
| `MEDIA_TMP` | `128m` | Temporary space of `media`, in memory. Must be more than `MEDIA_MAX_INPUT_BYTES` plus 16 MiB, or `media` does not start. |
| `MEDIA_MEMORY` | `512m` | Memory limit of `media`, which includes that temporary space. |
| `MEDIA_PIDS` | `64` | Process and thread limit of `media`. |
| `MEDIA_CPUS` | `1.0` | CPUs of `media`. |
| `PREVIEWS_MEMORY` | `512m` | Memory limit of `previews`, which takes the pictures for [staff previews](#previews) and includes its temporary space. It uses little while idle. |
| `PREVIEWS_TMP` | `128m` | Temporary space of `previews`, in memory. Must be more than `SCAN_NSFW_MAX_BYTES` plus 16 MiB, or `previews` does not start. |
| `PREVIEWS_PIDS` | `64` | Process and thread limit of `previews`. |
| `PREVIEWS_CPUS` | `1.0` | CPUs of `previews`. Fewer make previews of long videos slower or incomplete. A video is decoded with one thread for each whole CPU, up to 4; raise `PREVIEWS_MEMORY` with it, as for `frames`. |
| `CLAMAV_MEMORY` | `3g` | Memory limit of `clamav`. A [signature update peaks at about 1.8 GiB](#malware-scanning). |
| `CLAMAV_PIDS` | `64` | Process and thread limit of `clamav`. |

## Running with Docker Compose

### 1. Provision secrets in a private directory

Local Compose file secrets preserve host file permissions inside the container mount instead of remapping `uid`, `gid`, or `mode`. Keep the parent directory private (`0700`, owned by the operator, with no shared parent access through alternate paths), and mount only the two individual files (`0644`) so the non-root container user (`10001:10001`) can read `/run/secrets/database_url` while `db` reads `/run/secrets/db_password`.

```bash
(
  umask 077
  mkdir -p secrets
  chmod 0700 secrets

  password=$(openssl rand -hex 32)
  printf '%s\n' "$password" > secrets/db_password
  printf 'postgresql://fhost:%s@db:5432/fhost\n' "$password" > secrets/database_url

  chmod 0644 secrets/db_password secrets/database_url
)
```

If you supply your own password instead of generating a hex string, store the raw password in `secrets/db_password` and percent-encode reserved URI characters in `secrets/database_url`. Override `./secrets` by setting `SECRETS_DIR` to another `0700` directory before running Compose.

### 2. Start the stack

```bash
docker compose up -d --build
```

This also starts the `scheduler` and `worker` services, which run [scheduled maintenance](#scheduled-maintenance), `clamav`, which [scans uploads](#malware-scanning), `model`, `nsfw` and `frames` for the [NSFW check](#nsfw-check), and `previews` for [staff previews](#previews). `model` downloads 88 MB from `huggingface.co` on the first start, then exits. Compose 2.20 or later is needed.

The scanner needs, on top of the rest of the stack:

- **Memory:** `clamd` holds about 1.1 GiB, and about 1.8 GiB was the measured peak while signatures update. The service is limited to 3 GiB (`CLAMAV_MEMORY`). Give the host at least 4 GiB, and count the [NSFW check](#nsfw-check) on top. `app` can also use up to `SCRATCH_SIZE` of memory on top. Small servers in `detect` or `off` can set `SCRATCH_SIZE=512m`.
- **Disk:** 560 MB for the image, about 200 MB for signatures (twice that during an update), and temporary space while scanning: a few GB when several large archives arrive at once.
- **Internet:** `clamav` downloads signatures from `database.clamav.net`.

**The first start takes a while for uploads.** The signatures in the image are too old to be used, so FreshClam downloads new ones: about a minute on a fast connection, after the images are pulled. Until then **uploads answer `503`** with `Retry-After`; downloads work from the first second. Watch it with `docker compose logs -f clamav` and `docker compose ps` (`clamav` becomes `healthy` when `clamd` answers, which can be before the new signatures are loaded). If an upload still answers `503` after ten minutes, the log says why. A download that fails is tried again after 2 hours, and `docker compose restart clamav` tries it at once. A refusal by the mirror is different: after a `403` FreshClam downloads nothing for 24 hours, and after a `429` for the time the mirror names, or 4 hours. The cool-down is stored in the `clamav_db` volume, so a restart does not shorten it; after a restart the log names when it ends (`cool-down until after`).

Compose publishes only loopback ports on `127.0.0.1` (`PUBLIC_PORT` defaults to `8081`, `ADMIN_PORT` defaults to `8082`). PostgreSQL is not published to the host. Health endpoints (`/healthz`, `/readyz`) and `/metrics` (when `METRICS_TOKEN` or `METRICS_TOKEN_FILE` is set) are served **only** on the admin port and return `404` on the public port.

```bash
curl -fsS http://127.0.0.1:8082/readyz
curl -fsS http://127.0.0.1:8081/
docker compose exec worker 0x0 policy status
```

### Rotating database credentials

`POSTGRES_PASSWORD_FILE` only initializes a fresh `pgdata` volume on first boot. To rotate credentials later without deleting `pgdata`, open an interactive `psql` session (`docker compose exec db psql -U fhost -d fhost`), run `\password fhost`, update both `db_password` (raw password) and `database_url` (percent-encoded if needed), and run `docker compose up -d --force-recreate app worker scheduler`.

### Deploying prebuilt images

`packaging/deploy/` runs a server on released images instead of building them. The server keeps a clone of this repository in `<deploy root>/app`; its settings, secrets, database and files sit beside it in `<deploy root>`, outside the clone. This needs Docker Compose 2.24.4 or later (for `!reset` and `!override`). The images on `ghcr.io` are public, so no `docker login` is needed to pull them. Each [GitHub Release](../../releases) attaches the Debian corresponding source of its images (`debian-sources-v<version>-amd64.tar`), the package list and `SHA256SUMS`.

Every release has an exact image tag `X.Y.Z`; pin that one, as `update <version>` does. Stable releases from 1.0.0 on also move `X.Y`, `X` and `latest`; `0.y.z` releases and pre-releases do not. See [Versioning and Releases](CONTRIBUTING.md#versioning-and-releases).

| File | Purpose |
| --- | --- |
| `compose.images.yaml` | Replaces every `build:` with the image of `ZERO_VERSION`. |
| `compose.server.example.yaml` | Copy to `<deploy root>/compose.server.yaml` and adjust. Its comments list the `.env` settings, for example `PUBLIC_ORIGIN=https://files.example.com` and `PUBLIC_LISTEN=192.0.2.10`. |
| `dc` | `docker compose` with the right files and `.env`. Always run Compose through it. |
| `update <version>` | Dumps the database, switches to the released tag and tests it. If it fails, it prints how to go back. |
| `restore <dump> <version>` | Restores a dump with the public port closed, and lists the moderation done since. |
| `pull-backup --host ops@files.example.com` | Run on another computer: copies a fresh dump, the settings, secrets and `data/`, and keeps the newest three. The copy holds secrets. |

`pull-backup` needs an image with `rsync` on the server. Build it there once:

```bash
printf 'FROM debian:bookworm-slim\nRUN apt-get update && apt-get install -y rsync\n' |
  docker build -t 0x0-backup-rsync:local -
```

A backup on the other computer is private to your user there. To recover on a new server, clone this repository into `<deploy root>/app`, create `<deploy root>/db`, copy the backup's files into `<deploy root>`, keep `secrets/` itself at `0700`, set permissions in `<deploy root>`, and then run `app/packaging/deploy/restore <dump> <version>`:

```bash
chmod 0644 secrets/*
[ ! -f clamd.conf ] || chmod 0644 clamd.conf
sudo chown -R 10001:10001 data/
```

## Malware scanning

No file gets a link before ClamAV has checked it. A detection answers `451` and the content is [blocked](#blocked-malware). If the scanner cannot vouch for a file (it is down, or its signatures are older than 48 hours), the upload answers `503`; try again later. Downloads never need the scanner.

The `worker` also scans what is already stored: files that were never scanned, and every clean file again after 7 days. A file found infected then is blocked on every server at once.

### Status

```bash
docker compose exec worker 0x0 policy status
```

```text
revision 1: virus required, rescan every 7 days
clean=3 never_scanned=0 overdue=0 too_large=0 failing=0 infected=1
nsfw=detect scored=2 flagged=0 allowed=0 never_scored=0 not_checkable=0 failing=0 blocked=0
```

It counts every stored file. `overdue` files wait for their rescan, `too_large` ones are beyond the scan limits, `failing` ones could not be scanned (storage or scanner errors; they are retried, waiting longer each time). While scanning is required, it exits `1` if files are failing, or if one has been waiting for more than a day; the `nsfw` line has [its own rules](#with-docker-compose). `0x0 staff file inspect <subject>` shows why a file has no result under `scan_failure`: `limit` (too large), `scanner` or `storage`, and when it is tried again. Restoring a quarantined or banned file that has no current clean result queues a scan of it; the restore does not wait for that. `0x0 policy retry` makes failed and too-large files due again at once:

```bash
docker compose exec worker 0x0 policy retry
```

The `scans` line of [`maintenance status`](#reading-maintenance-status) shows whether the background scan is running.

### Turning scanning off

Add this line to `.env`:

```ini
SCAN_VIRUS=off
```

```bash
docker compose up -d --scale clamav=0   # without --scale, clamav keeps running
```

**Off means not scanned:** new uploads are published without any check, and nothing is rescanned. Blocked content stays blocked. To turn scanning on again, remove the line and run `docker compose up -d`; the `worker` then scans every file without a current result. Keep `--scale clamav=0` on every later `up` for as long as scanning is off.

### Settings

| Setting | Default | Who reads it |
| --- | --- | --- |
| `SCAN_VIRUS` (`[scan] virus`) | none; Compose sets `required` | `0x0 policy apply` only. `required` or `off`. |
| `SCAN_RESCAN_DAYS` (`[scan] rescan_days`) | `7` | `0x0 policy apply` only. 1 to 30. |
| `SCAN_CLAMD_SOCKET` (`[scan] clamd_socket`, `--scan-clamd-socket`) | none | server and worker |
| `SCAN_MAX_BYTES` (`[scan] max_bytes`) | `536870912` | server and worker |

The rule lives in the database, so every server follows the same one. `SCAN_VIRUS` and `SCAN_RESCAN_DAYS` do nothing until `0x0 policy apply` stores them; Compose runs it at every `docker compose up -d`, and the same values again change nothing. Without a stored rule nothing is scanned.

Compose passes `SCAN_VIRUS`, `SCAN_RESCAN_DAYS`, `SCAN_MAX_BYTES` and `PUBLIC_MAX_BYTES` from the shell or `.env`.

**Three values belong together:** `PUBLIC_MAX_BYTES` (the largest upload) must not exceed `SCAN_MAX_BYTES` (the largest file scanned), and `StreamMaxLength` and `MaxFileSize` in `packaging/clamav/clamd.conf` must equal `SCAN_MAX_BYTES` (`MaxScanSize` at least that). After editing `clamd.conf`, run `docker compose restart clamav`; after changing the other two, `docker compose up -d`. `clamav` reads `clamd.conf` from your checkout, so it must be readable by others (`chmod 644`).

The signature age is judged by the database clock. Keep the database host and the scanner host [synchronised](#keep-the-clock-synchronised).

### What a scan can and cannot do

A clean result is **no guarantee**. ClamAV misses new malware, cannot look into encrypted archives or documents, and does not understand every format.

A file larger than 512 MiB, or one that unpacks to more than 1 GiB or takes too long to scan, is refused with `422`: trying again does not help.

### Natively (Debian)

These steps follow Debian's packages; adapt them elsewhere. The shipped `clamd.conf` also works with Debian's ClamAV 1.4.

```bash
sudo apt install clamav-daemon clamav-freshclam
sed 's|/run/clamav/clamd.sock|/run/clamav/clamd.ctl|' packaging/clamav/clamd.conf | sudo tee /etc/clamav/clamd.conf >/dev/null
sudo systemctl edit clamav-daemon     # add the two lines below
```

```ini
[Service]
Environment=TZ=UTC
```

`clamd` does not start before FreshClam has downloaded the first signatures, and `systemctl` skips it without an error. Wait until both files are there, then restart `clamd` only; restarting FreshClam would interrupt its download.

```bash
ls /var/lib/clamav/main.c?d /var/lib/clamav/daily.c?d   # repeat until both are listed
sudo systemctl restart clamav-daemon
systemctl is-active clamav-daemon                       # must print: active
```

- `clamd` reports the date of its signatures in local time, so it must run with `TZ=UTC`.
- `clamd.ctl` is the path that Debian's `clamav-daemon.socket` listens on.
- With your own `clamd.conf`, keep `AlertExceedsMax yes`: without it a file beyond a limit counts as clean. Keep the sizes as described under [Settings](#settings).
- Anyone who reaches the socket can use `clamd`, and stop it. To keep it private, add these lines to the `[Service]` section above, run `sudo usermod -aG clamav zero-host` (the user of the server and the worker), and restart `clamav-daemon`, the server and the worker:

  ```ini
  ExecStartPre=/bin/chown clamav:clamav /run/clamav
  ExecStartPre=/bin/chmod 750 /run/clamav
  ```

- `clamav-freshclam` keeps the signatures current.

Give the server `SCAN_CLAMD_SOCKET=/run/clamav/clamd.ctl`, and put the same line in [`/etc/0x0/maintenance.env`](#with-a-systemd-timer) for the worker. Then store the rule once, after `0x0 migrate`:

```bash
SCAN_VIRUS=required 0x0 policy apply   # needs only DATABASE_URL or DATABASE_URL_FILE
0x0 policy status
```

With the [NSFW check](#natively-debian-1), use the command there instead: this one turns that check off.

## NSFW check

Pictures and videos get a score from 0 to 1 from a model that runs on your own host. Nothing is sent to a service elsewhere. Compose starts in `detect`; natively it is `off` until you turn it on.

| `SCAN_NSFW` | What happens |
| --- | --- |
| `detect` | Uploads are published as before, never delayed or refused. The `worker` scores them afterwards. |
| `reject` | An upload is scored before it gets a link. Over the threshold it answers `451`; a file that [cannot be checked](#what-it-can-and-cannot-do) is published and marked as not checked. While the check itself is down, pictures and videos answer `503`. Stored files over the threshold are blocked (`451`) too, but not deleted early. |
| `off` | No scoring, no model download. |

### What it can and cannot do

- **The check is for ordinary uploads.** Someone who prepares a picture or video on purpose can get it past the check.
- **The model is strict by design:** pictures with much skin count as NSFW, so harmless swimwear or portraits can score high.
- By its maker's own figures it is about 96.5% accurate, and about 86% on AI-generated pictures. It misses some things and flags others wrongly.
- Videos and animations are sampled, not watched: **a short scene between two samples can be missed.**
- In very long files (longer than `SCAN_NSFW_FRAME_SECONDS` × `SCAN_NSFW_MAX_FRAMES`, 10 minutes by default) samples are spread out after the start, so **short scenes later on can be missed.**
- **It is not a check for child abuse material** and must not be used as one.
- Scored: JPEG, PNG/APNG, GIF, WebP, MP4 and WebM.
- Transparent pictures are checked twice, on white and on black. A transparent animation gets half as many samples.
- **Not checked** (`not_checkable`): other images and videos, by content or by extension (AVIF, HEIC, JPEG XL, BMP, ICO, TIFF, Matroska, MOV, AVI and more), WebM with transparency, videos with more than one video stream, GIFs with a frame that reaches outside the picture, files over `SCAN_NSFW_MAX_BYTES`, and pictures over 40 megapixels (some phones take 48 MP pictures). SVG does not count as an image.
- **Failing** (tried again): damaged files, such as most damaged JPEG files or a broken fragmented MP4, and edited MP4 files with several cuts in their edit list, which cannot be checked.
- **Audio-only MP4, WebM and Matroska files** (such as `.m4a`, `.m4b`, `.mka`) are not checked either.
- **Files that are not checked or failing are published, in `reject` too.** Staff see them as such, and `policy status` counts them. So `reject` stops only what it can check: the same video as MKV gets through.
- In `reject`, files without a score because they cannot be checked or are not pictures or videos (audio such as MP3 included) can be downloaded, but other sites cannot embed them. `detect` and `off` change nothing here.
- Changing the threshold or the mode later does not lift blocks already made. Staff can [allow](#nsfw-decisions) a file that was flagged by mistake.

The model is [AdamCodd/vit-base-nsfw-detector](https://huggingface.co/AdamCodd/vit-base-nsfw-detector) (Apache-2.0), quantized, pinned to one commit and checked by SHA-256. It is downloaded, not shipped with this repository.

### With Docker Compose

`docker compose up -d` does everything. It returns only when the download has ended, although the rest of the stack is already running; if you interrupt it, run it again. `nsfw` (the model) and `frames` (pictures out of videos) have no network and hold no secrets. A failed download does not stop the rest of the stack: `docker compose logs model` says why, `nsfw` waits, and the next `docker compose up -d` tries again. With `up -d --wait`, a failed download makes Compose exit `1` although the site is up; `docker compose up -d --wait app` waits for the site only. Meanwhile uploads work in `detect`, and pictures and videos answer `503` in `reject`.

```bash
docker compose exec worker 0x0 policy status   # counts, including what is waiting or failing
docker compose exec worker 0x0 policy retry    # try failed files again now
```

The `nsfw` job takes, in this order: in `reject`, stored scores over the threshold (blocked without the model); files with no current score, newest first; then failed files that are due again. Only one run goes at a time and a file is not interrupted, so one very long file at the highest settings delays blocking from stored scores.

While the check is on, `policy status` exits `1` if a file has waited more than a day for a current score. It also exits `1` while files are failing because of the scorer or storage. Damaged files show under `failing` and `not_checkable` ones under their own count and no more, as anyone can upload one.

**Without internet:** get [the model file](https://huggingface.co/AdamCodd/vit-base-nsfw-detector/resolve/8587de998f441aac03fdd57a85d2e4cb808c7d64/onnx/model_quantized.onnx) (88,500,985 bytes) on another machine, make it readable by others (`chmod 644`), and install it. It is verified like a download.

```bash
docker compose run --rm --no-deps --entrypoint /usr/local/bin/0x0 -v "$PWD/model_quantized.onnx:/source.onnx:ro" \
    model model fetch --dir /models --from /source.onnx
```

This needs the images already built; building them needs the internet.

### Turning it off

Put `SCAN_NSFW=off` in `.env` and run `docker compose up -d`. `model` downloads nothing and `nsfw` does nothing. To remove the two containers as well, add `--scale nsfw=0 --scale frames=0` to every `up`. Stored blocks stay.

### Settings and limits

Set these in `.env` (or the shell), then run `docker compose up -d`. Leave one unset to keep its default.

| Setting | Default | What it does, and what raising it costs |
| --- | --- | --- |
| `SCAN_NSFW` | `detect` in Compose, `off` natively | `off`, `detect` or `reject`. |
| `SCAN_NSFW_THRESHOLD` | `0.8` | 0.01 to 1. A score above it counts as NSFW. Lower flags more, including more harmless pictures. |
| `SCAN_NSFW_FRAME_SECONDS` | `5` | 1 to 600. Time between samples of a video or animation. Lower misses less and takes longer. |
| `SCAN_NSFW_MAX_FRAMES` | `120` | 4 to 600. Samples per file, two for each transparent picture; a longer file is sampled further apart after the start. 120 take about 50 s to score, and each is 432 KiB of memory in the `worker` or `app`. |
| `SCAN_NSFW_MAX_BYTES` | `100663296` (96 MiB) | Largest file checked. Raise `NSFW_FRAMES_TMP` and `NSFW_FRAMES_MEMORY` with it, see below. |
| `SCAN_NSFW_SCORE_SECONDS` | `10` | 1 to 300. Time allowed per picture. It must exceed the time for one picture times the number of files scored at once. |
| `SCAN_NSFW_DECODE_SECONDS` | `120` | 5 to 600. Time to take the pictures out of one file. Higher lets longer videos pass, and one can hold `frames` that long. |
| `SCAN_NSFW_DECODERS` | `1` | 1 to 4. Animations decoded at once in each of `app` and `worker`; a large one can take about 500 MiB each, and its scratch copy comes on top (see below). |
| `SCAN_NSFW_UPLOADS` | `4` | 1 to 16. Uploads that one server scores at once in `reject`; others wait. Each can put a copy of the file in scratch (see below). |
| `NSFW_THREADS` | `2` | Threads, and so CPUs, of the model. About 0.4 s per picture with 2, 0.74 s with 1. |
| `NSFW_MEMORY` | `512m` | Memory limit of `nsfw` and `model`. The scorer was measured at up to about 270 MiB. |
| `NSFW_PIDS` | `64` | Process and thread limit of `nsfw` and `model`. The scorer uses about `NSFW_THREADS` plus 3, so keep this well above `NSFW_THREADS`, which goes up to 256. |
| `NSFW_FRAMES_TMP` | `128m` | Temporary space of `frames`, in memory. Must be more than `SCAN_NSFW_MAX_BYTES` plus 16 MiB, or `frames` does not start. |
| `NSFW_FRAMES_MEMORY` | `512m` | Memory limit of `frames`, which includes that temporary space. It used about 123 MiB beside the video for 120 pictures. |
| `NSFW_FRAMES_CPUS` | `1.0` | CPUs of `frames`. Fewer make long videos run out of time. A video is decoded with one thread for each whole CPU, up to 4. Each thread after the first can need about 150 MiB more for 4K: raise `NSFW_FRAMES_MEMORY` with it. |
| `NSFW_FRAMES_PIDS` | `64` | Process and thread limit of `frames`. |
| `SCAN_NSFW_SCORER_SOCKET`, `SCAN_NSFW_FRAMES_SOCKET` | set by Compose | Server and worker: where the two services listen. |

**Scratch space.** With Compose, `app` keeps these copies in `SCRATCH_SIZE`, in memory. Allow at least (`SCAN_NSFW_UPLOADS` + `SCAN_NSFW_DECODERS`) × `SCAN_NSFW_MAX_BYTES`, which is 480 MiB with the defaults, plus 2 × `ACCESS_PREVIEWS` × `SCAN_NSFW_MAX_BYTES` (384 MiB) for [staff previews](#previews), which keep two copies of a picture while they decode it and one of a video, plus `PUBLIC_MAX_BYTES` (512 MiB) for one large ZIP archive or video being inspected. That is 1376 MiB, which the default of `1400m` fits. Several large files inspected at once need more, and so do pictures for chats while they are made: up to 4 × `MEDIA_MAX_INPUT_BYTES` (384 MiB) when large images come in together. Raise it with any of these settings. When it is full, large ZIP archives and NSFW checks in `reject` answer `503`, and a video is stored without a preview.

For example, to check videos up to 256 MiB:

```ini
SCAN_NSFW_MAX_BYTES=268435456
NSFW_FRAMES_TMP=300m
NSFW_FRAMES_MEMORY=768m
PREVIEWS_TMP=300m
PREVIEWS_MEMORY=768m
SCRATCH_SIZE=3g
```

The whole video is decoded, so a long one can run out of time: with one CPU and the default 120 s, about 30 minutes of 1080p30 is the most. Camera footage can be slower: on a 2.1 GHz Xeon, 55 seconds of 4K30 took 135 s. It then shows as failed, and is published unchecked. To check such videos, raise `NSFW_FRAMES_CPUS`, `SCAN_NSFW_DECODE_SECONDS` or both. A video of several hours runs into this limit: every try holds `frames` for the full `SCAN_NSFW_DECODE_SECONDS` (120 s), and other videos wait.

### Natively (Debian)

Debian 12 or later, x86-64 or ARM64. Create the `zero-host` user as for the [systemd timer](#with-a-systemd-timer); the server, the worker and the two services below must all run as it, because only the owner can use the sockets. Then install the binary, `ffmpeg`, ONNX Runtime 1.32.0 and the model:

```bash
sudo apt install ffmpeg curl
# A server with the dashboard: build its pages first, see "Running Natively".
cargo build --locked --release && sudo install -m 0755 target/release/0x0 /usr/local/bin/0x0

arch=x64 sum=bb169b7e374731730d2ae406fb39de7be4b315f413a9132efe896261c31bb503
# ARM64: arch=aarch64 sum=81a46251dd90da4122f4b9ceb4433f836fbc79ee1eddffca7c09033af81a1939
name=onnxruntime-linux-$arch-1.32.0
curl -fLO "https://github.com/microsoft/onnxruntime/releases/download/v1.32.0/$name.tgz"
echo "$sum  $name.tgz" | sha256sum -c - && tar -xzf "$name.tgz"
sudo install -m 0644 "$name/lib/libonnxruntime.so.1.32.0" /usr/local/lib/

sudo install -d -m 0755 /var/lib/0x0/models
sudo 0x0 model fetch --dir /var/lib/0x0/models   # offline: add --from model_quantized.onnx

sudo cp packaging/systemd/0x0-nsfw.service packaging/systemd/0x0-frames.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now 0x0-nsfw 0x0-frames
```

Give the server these settings, and put the same lines in [`/etc/0x0/maintenance.env`](#with-a-systemd-timer) for the worker:

```ini
SCAN_NSFW_SCORER_SOCKET=/run/0x0-nsfw/scorer.sock
SCAN_NSFW_FRAMES_SOCKET=/run/0x0-frames/sandbox.sock
```

Then store the rule, with your virus setting, after `0x0 migrate`:

```bash
SCAN_VIRUS=required SCAN_NSFW=detect 0x0 policy apply   # needs only DATABASE_URL or DATABASE_URL_FILE
```

Give all `SCAN_*` rule settings every time: one you leave out returns to its default, and without `SCAN_NSFW` the check is turned off.

The threads (`--threads`, with `TasksMax` well above it), the size limit and the memory limits are in the two unit files; change them with `sudo systemctl edit --full`. `--max-input-bytes` in `0x0-frames.service` must match `SCAN_NSFW_MAX_BYTES`.

## Reverse-Proxy Example (Nginx)

Disable request and response buffering so streaming uploads and downloads do not spool into proxy memory/disk, set the body limit slightly above the `512 MiB` payload cap (`520M` for multipart framing), allow `15 min` for sending an upload, and `330 s` for the answer, because a scan can take `5 min` (in [NSFW `reject`](#nsfw-check) this includes the wait for the score; a file that takes longer answers `503`, and the check goes on, so sending it again later can succeed):

```nginx
location / {
    client_max_body_size 520M;
    proxy_request_buffering off;
    proxy_buffering off;
    proxy_http_version 1.1;
    proxy_read_timeout 330s;
    proxy_send_timeout 960s;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_pass http://127.0.0.1:8081;
}
```

The app sees only the proxy unless you list it in `ACCESS_TRUSTED_PROXIES` (the address the app sees it connect from). Without that, every visitor shares one identity: rate limits, network bans and attribution hit everyone at once. That one setting covers both the public and the staff listener, so **every** proxy it trusts must set `X-Forwarded-For` itself, as above; nginx otherwise passes a client's own header through, and an uploader could forge their address.

Do **not** expose `127.0.0.1:8082` (the private admin listener) through a public reverse proxy.

## Running Natively

Build with Cargo, binary at `target/release/0x0`. The [dashboard](#dashboard)'s pages are built first, with Node.js 24, and Cargo puts them into the binary:

```bash
npm ci --ignore-scripts --prefix dashboard
npm run build --prefix dashboard
cargo build --locked --release
```

Cargo never runs `npm`. Without `dashboard/dist` it builds a working program whose staff host says that this build has no dashboard. It takes the pages that are there, old ones too, so build them again after every `git pull`. With `ZERO_HOST_REQUIRE_DASHBOARD=1` the build stops if the pages are missing. The Docker images need none of these steps: their build makes the pages, and the final images contain no Node.js.

```bash
0x0 check     # Validate configuration without opening listeners
0x0 migrate   # Apply embedded SQLx migrations and exit
0x0 serve     # Serve public traffic and private health endpoints
```

A native install also needs [scheduled maintenance](#scheduled-maintenance).

Configuration precedence is: CLI flags (`--config`, `--public-bind`, `--admin-bind`, `--public-*`, `--database-max-connections`, `--storage-*`, `--media-sandbox-socket`, `--scan-clamd-socket`, `--scan-nsfw-scorer-socket`, `--scan-nsfw-frames-socket`, `--access-*`, `--maintenance-expired-link-days`), environment variables (`PUBLIC_BIND`, `ADMIN_BIND`, `PUBLIC_*`, `DATABASE_MAX_CONNECTIONS`, `STORAGE_*`, `MEDIA_SANDBOX_SOCKET`, `SCAN_*`, `ACCESS_*`, `MAINTENANCE_EXPIRED_LINK_DAYS`, `DATABASE_URL` or `DATABASE_URL_FILE`), `config.toml`, and built-in defaults (`127.0.0.1:8080` public, `127.0.0.1:8082` admin).

Supply database credentials via `DATABASE_URL_FILE` (e.g., systemd `LoadCredential=`) rather than plaintext URIs in `config.toml`. Setting both `DATABASE_URL` and `DATABASE_URL_FILE` is rejected.

## Scheduled Maintenance

Maintenance deletes what has run out and rescans stored files. A scheduler queues jobs in PostgreSQL and a worker runs them.

| Job | Every | What it does |
| --- | --- | --- |
| `reclaim` | hour | Expires links, forgets [old expired links](#expired-link-records), and deletes stored bytes that no link needs, including leftovers of interrupted uploads and [malware](#blocked-malware) whose 30 days are over. |
| `attribution` | hour | Deletes upload addresses older than `attribution_days`. |
| `bans` | hour | Removes network bans that have ended. |
| `purges` | 15 minutes | Moves pending purges forward. |
| `scans` | hour | [Scans](#malware-scanning) stored files that have no current result. |
| `nsfw` | hour, and after an upload of a picture or video, a restore, or a `scans` run with results | [Scores](#nsfw-check) pictures and videos that have no current score. In `reject` it blocks stored files over the threshold. It runs beside the other jobs and does not hold them up. |
| `housekeeping` | day | Deletes expired staff sessions and confirmations, and job records older than 30 days. |

Pick **one** of the two ways to run it: Compose or a systemd timer. Running both is safe but pointless: they share one queue.

### With Docker Compose

`docker compose up -d --build` starts `scheduler` and `worker`. With the shipped `compose.yaml`, nothing else is needed: the worker uses the same database and storage volume as the server. If you changed the storage of `app` (S3, or another volume), make the same change to `worker` before `up -d --build`.

```bash
docker compose exec worker 0x0 maintenance status
docker compose exec worker 0x0 prune                 # queue every job now
docker compose exec worker 0x0 prune --job reclaim   # or just one
docker compose logs worker scheduler
```

### With a systemd timer

For a native install. The timer starts a pass every 15 minutes. A pass runs `0x0 scheduler --once`, then `0x0 worker --drain`, and exits. A pass that is still running is not started a second time.

The unit expects these names. If yours differ, edit the unit before installing it.

| What | Unit expects |
| --- | --- |
| Binary | `/usr/local/bin/0x0` |
| User and group | `zero-host` (the server should run as this user too) |
| Settings file | `/etc/0x0/maintenance.env` |
| Storage and scratch | `/var/lib/0x0/data`, `/var/lib/0x0/scratch` (the only paths it may write; not under `/home`) |

If your server already runs under another user, set `User=` and `Group=` in the unit to that user. Do not give its storage directory to a new user. Skip the `useradd` and storage `install -d` lines below.

If your server already stores files elsewhere, use that real absolute path, both in the settings file and in `ReadWritePaths=`. The same goes for a scratch directory it already has: point `STORAGE_SCRATCH` and `ReadWritePaths=` at it, because the skipped `install -d` line would have created the unit's.

```bash
# A server with the dashboard: build its pages first, see "Running Natively".
cargo build --locked --release
sudo install -m 0755 target/release/0x0 /usr/local/bin/0x0
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin zero-host
sudo install -d -m 0700 -o zero-host -g zero-host /var/lib/0x0/data /var/lib/0x0/scratch
sudo install -d -m 0755 /etc/0x0
sudo install -m 0600 /dev/null /etc/0x0/maintenance.env   # secrets: keep it root-only
sudoedit /etc/0x0/maintenance.env
```

Put the database and storage settings in that file. They must be the **same** as the server's. Before it deletes anything, the worker looks for the [storage marker](#storage-permissions-and-media-isolation) that the server wrote, and for some of the files the database knows about. If either is missing, it deletes nothing, and `reclaim` and `purges` fail with `failure=storage`. These checks cannot catch every mismatch, so compare the settings yourself.

```ini
DATABASE_URL=postgresql://fhost:PASSWORD@127.0.0.1:5432/fhost
STORAGE_BACKEND=local
STORAGE_ROOT=/var/lib/0x0/data
STORAGE_SCRATCH=/var/lib/0x0/scratch
# The scanner; see "Malware scanning".
SCAN_CLAMD_SOCKET=/run/clamav/clamd.ctl
#SCAN_MAX_BYTES=536870912
# Set these only if you want other values than the defaults:
#ACCESS_ATTRIBUTION_DAYS=7
#MAINTENANCE_EXPIRED_LINK_DAYS=30
```

For S3 storage, set the `STORAGE_*` values the server uses, and remove `/var/lib/0x0/data` from `ReadWritePaths=` in the unit (the unit does not start if a listed path is missing).

If the server is configured by a `config.toml`, add `--config /path/to/config.toml` to both `ExecStart=` lines. Leave the `STORAGE_*` lines out of the settings file, because they override the TOML. Use absolute paths in the TOML: under systemd a relative path starts at `/`.

The unit's user must be able to read the `config.toml` and any key files (`STORAGE_ACCESS_KEY_FILE`, `STORAGE_SECRET_KEY_FILE`). None of them may be under `/home`.

Apply migrations (`0x0 migrate`) first. Then install the units and run one pass by hand:

```bash
sudo cp packaging/systemd/0x0-maintenance.service packaging/systemd/0x0-maintenance.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start 0x0-maintenance.service
sudo systemctl enable --now 0x0-maintenance.timer
journalctl -u 0x0-maintenance.service
```

A pass that fails leaves the unit `failed` (`systemctl --failed`). Watch for that. The timer still starts the next pass.

To check the status, or to queue jobs for the next pass:

```bash
sudo systemd-run --wait --pipe --quiet -p User=zero-host -p EnvironmentFile=/etc/0x0/maintenance.env \
    /usr/local/bin/0x0 maintenance status
# replace "maintenance status" with "prune" or "prune --job reclaim"
# if you changed User= in the unit, use that user here
```

### Reading `maintenance status`

One line per job:

```text
reclaim state=succeeded last_success=2026-12-24T10:00:03Z attempts=1 failure=none health=ok
```

Exit code `0` means every job is `ok` or `working`. Exit code `1` means something needs attention, or the database could not be read. Exit code `2` means the configuration is invalid.

| `health` | Meaning |
| --- | --- |
| `ok` | It succeeded within the last two intervals. |
| `working` | `scans` and `nsfw` only: a pass is running and getting results, however long it takes. |
| `never-succeeded` | No run has succeeded yet. Normal for a moment after installing. If it stays, check that a scheduler and a worker are running. |
| `overdue` | The last success is older than two intervals. Check that a scheduler and a worker are running. A job with a very large backlog can also show this while it is still working, and during a long systemd pass other jobs can show it too. |
| `failed` | The last finished run gave up after 5 attempts. `failure=` says `storage`, `database`, `internal`, `scanner` or `scorer`. A new run is queued at the next interval. |
| `stalled` | The worker running it stopped reporting. Another worker takes it over. If it stays, no worker is running. |
| `clock-jumped` | The database clock went backwards. Nothing new is queued for this job until the clock catches up. |

`failure=storage` means that nothing was deleted, or not everything: storage refused or could not be reached, or the worker's storage is not the server's. The second case includes a server that has not started since the upgrade to v0.5.1. The worker log says which. Fix the cause; the next run tries again.

`failure=scanner` means that `clamd` could not be reached or its signatures are too old, that the worker has no `SCAN_CLAMD_SOCKET`, that the daemon died on a file, or that 20 scans in a row failed in the scanner. Like any failed job it is tried again, after 30, 60, 120 and 240 seconds, and then at the next interval. With the systemd timer a retry does not run after those delays but with the next pass, every 15 minutes.

`state=` is the queued or running job (`pending`, `running`, `stalled`), otherwise how the last one ended (`succeeded`, `failed`, or `none`).

### Keep the clock synchronised

The database clock decides when a link expires, so keep the database host synchronised (for example with NTP). A clock that runs ahead expires links early, and they stay expired after you correct it: `reclaim` then deletes their files. After the clock jumps back, `maintenance status` shows `clock-jumped`, and the job waits until the clock catches up.

### Expired link records

An expired link stops working at once. Its record stays for `expired_link_days` after expiry, then `reclaim` deletes it, with its upload address. The default is 30 days. The range is 1 to 3650; `0` is refused.

To change it with Compose, add a line to `.env` and run `docker compose up -d`:

```ini
MAINTENANCE_EXPIRED_LINK_DAYS=90
```

With systemd, set it in `/etc/0x0/maintenance.env`.

**After a record is deleted, staff cannot look that link up.** These records are kept past the window:

- links that were purged;
- links on content that staff have ever restricted, even if the restriction was lifted;
- links on content that is on hold, until the hold ends.

### Upgrading from v0.10

**Back up the database before the upgrade**, as [from v0.5](#upgrading-from-v05); going back means restoring that backup. There is no new setting.

- The migration adds the `pg_trgm` extension, which comes with PostgreSQL, and an index over the file names. Uploads wait while it is built. The database user must own the database or have `CREATE` on it; otherwise run `CREATE EXTENSION pg_trgm;` as an administrator first. Compose needs nothing.
- **Rebuild or update the `previews` container together with `app`.** Until both are new, previews of videos answer that they are unavailable.
- **Natively, previews of PDFs need `poppler-utils`** on the server.

### Upgrading from v0.9

**Back up the database before the upgrade**, as [from v0.5](#upgrading-from-v05); going back means restoring that backup.

- **Uploads answer with a [short link](#short-links)** instead of the long one. Scripts that take the ID or a `/download/` address out of the answer must follow the short link first, as shown there. Links that were given out before keep working.
- **With `packaging/deploy`, run the `update` of v0.10 for this one upgrade.** The one in your v0.9 clone does not know short links and reports its test upload as failed. In `<deploy root>/app`:

  ```bash
  git fetch --tags
  git show v0.10.0:packaging/deploy/update > /tmp/update-v0.10
  ZERO_APP_DIR=$PWD bash /tmp/update-v0.10 0.10.0
  ```
- **The long link of a PDF opens in the browser** instead of saving the file. Use `/download/` to save it.
- **Natively, install `poppler-utils`** beside `ffmpeg` and `bubblewrap` for the first pages of PDFs, and `fonts-liberation` for PDFs that do not hold their fonts. Without Poppler they have an icon. With Compose, `media` has both.
- **Rebuild or update `media` together with `app`.** An older `media` does not draw PDFs.
- **Upgrade at a quiet time.** While the migration builds an index, a v0.9 server that still runs answers neither uploads nor downloads. `packaging/deploy/update` stops it first.

### Upgrading from v0.8

**Back up the database before the upgrade**, as [from v0.5](#upgrading-from-v05).

v0.9 adds [importing](#importing-from-0x0-dockerized). Its database migration adds one table; there is no new setting. With Compose, `git pull` and `docker compose up -d --build`. Natively, replace the binary, run `0x0 migrate`, and restart the server and the workers.

v0.8's `migrate` refuses the upgraded database, so going back to v0.8 means restoring a backup.

### Upgrading from v0.7.1

v0.8 requires no database migration; an upgrade from v0.7.1 starts with an unchanged `.env`.

- **`PUBLIC_UI` now defaults to `false`**: browsers opening `/` receive plain-text instructions instead of the HTML upload form. Set `PUBLIC_UI=true` in `.env` (or config) if you want the HTML upload form enabled.
- **Staff proxy & `/metrics`**: if you expose the staff port through the Nginx example below, add `location = /metrics { return 404; }` alongside `/healthz` and `/readyz`, and keep `proxy_read_timeout` high enough for fetching plus checks (`FETCH_SECONDS + SCAN_WAIT_SECONDS + 60`, `660s` with defaults when `FETCH_ENABLED=true`, or `SCAN_WAIT_SECONDS + 30` otherwise).

### Upgrading from v0.7

v0.7.1 adds the [dashboard](#dashboard). There is no database migration and no new setting.

- **Change your proxy if it forwards only `/api/v1/` to the staff host**, as the v0.7 example did: otherwise there is no dashboard. Use the [new example](#host-separation-tls-and-proxy-trust), which forwards `/` and refuses `/healthz` and `/readyz`. The commands and `0x0 staff tui` work with either.
- The dashboard is served wherever the staff API is on. No setting turns it off separately.
- With Compose, `git pull` and `docker compose up -d --build`. The build now also pulls a Node.js image and the packages of the pages from the npm registry.
- Natively, [build the pages](#running-natively) before the program, then replace the binary and restart the server and the workers.

### Upgrading from v0.6.1

**Back up the database before the upgrade**, as [from v0.5](#upgrading-from-v05); going back means restoring that backup. With Compose:

```bash
(umask 077; docker compose exec -T db pg_dump -U fhost -Fc fhost > ~/0x0-before-v0.7.dump)
git pull
docker compose up -d --build
```

Natively: replace the binary, run `0x0 migrate`, restart the server and the workers, and install `bubblewrap` and `ffmpeg` on the server if it should make [previews](#previews).

- **You need not stop v0.6.1 processes first.** The migration only adds a table and indexes; it changes nothing that v0.6.1 reads or writes, and a running v0.6.1 server or worker keeps working. Uploads wait while the indexes are built. Upgrade at a quiet time and avoid staff actions until it is done; if `migrate` or a staff action fails during the upgrade, run it again. An upload can fail once too, from a lock conflict with the migration; sending it again works.
- Do not leave a v0.6.1 server or worker running next to v0.7 for longer than the upgrade: it does not remove a [reviewed](#reviewed-files) mark when it blocks a file.
- Compose starts a new container, `previews` (512 MiB at most, `PREVIEWS_MEMORY`). `SCRATCH_SIZE` now defaults to `1400m`; if `.env` sets it, raise it by 384 MiB. If you raised `SCAN_NSFW_MAX_BYTES`, raise `PREVIEWS_TMP` and `PREVIEWS_MEMORY` with it, as for `frames`, or `previews` does not start.
- Change the [staff host of your proxy](#host-separation-tls-and-proxy-trust) as in the example there, which includes `proxy_read_timeout 660s;`.
- `0x0 staff tui` needs a v0.7 server. Older `0x0 staff` commands keep working.

### Upgrading from v0.6

**Back up the database before the upgrade**, as [from v0.5](#upgrading-from-v05); going back works as described there too: restore that backup.

**Stop the v0.6 workers first.** They do not know the `nsfw` job and would take it. The database migration also builds an index on the links, and uploads wait while it does (about 1 s per 300,000 links). With Compose:

```bash
(umask 077; docker compose exec -T db pg_dump -U fhost -Fc fhost > ~/0x0-before-v0.6.1.dump)
git pull
docker compose build
docker compose stop app worker scheduler
docker compose up -d
```

Natively: stop the server and the timer (let a running pass end), set up the [NSFW check](#natively-debian-1), copy the new `0x0-maintenance.service` (with the two socket settings in its environment file), run `0x0 migrate`, store the rule with the [full `policy apply` command](#natively-debian-1), then start the new server and timer.

- With Compose the check is on afterwards, in `detect`. To upgrade without it, put `SCAN_NSFW=off` in `.env` first.
- The `worker` then scores every stored picture and video, newest first, about half a second or more per picture.
- In `reject`, a v0.6 server that is still running cannot publish unscored pictures or videos.

### Upgrading from v0.5

**Back up the database before the upgrade; going back means restoring that backup** into an empty database. There is no downgrade. Files uploaded in between are lost with it: their links answer `404`, and their bytes stay in storage, unused. Links whose files were deleted in between come back without them. Staff blocks, holds and purge records made since the backup are undone too: blocked content can be served or uploaded again until staff repeat them.

The backup holds private data, such as upload addresses and staff accounts. Keep it outside the checkout, readable only by you, as the command below does.

Stop the old servers and workers **first**, then migrate and start. A v0.5 server that is still running cannot publish once scanning is on, and a v0.5 worker does not know the `scans` job.

With Compose:

```bash
(umask 077; docker compose exec -T db pg_dump -U fhost -Fc fhost > ~/0x0-before-v0.6.dump)
git pull
docker compose build
docker compose stop app worker scheduler
docker compose up -d
```

Scanning is on afterwards. To upgrade without it, put [`SCAN_VIRUS=off`](#turning-scanning-off) in `.env` first. Natively: stop the server and the timer (let a running pass end), set up [`clamd`](#natively-debian), run `0x0 migrate` and [store the rule](#natively-debian) (to have the [NSFW check](#natively-debian-1) too, set it up first and use its command), then start the new server and timer.

- Uploads answer `503` until the signatures are downloaded. Downloads work, and files that were stored before stay available while they wait to be scanned.
- The `worker` then scans every stored file, one at a time. It keeps trying while the scanner starts; if the download takes longer than about 7 minutes, it starts within the hour, or at once with `docker compose exec worker 0x0 prune --job scans`.
- How long it takes depends on your files and disks. Measured on one machine: 27 files per second for small files (300,000 take about 3 hours), and about 18 s for a 512 MiB file. `0x0 policy status` shows the progress; it exits `1` while files have waited for more than a day.
- A stored file that is found infected is [blocked at once](#blocked-malware) and deleted after 30 days.

### Upgrading to v0.5.1

- Cleanup waits until the new server has started once: it marks its storage then. Apply the migration (`0x0 migrate`), then restart the server and the workers. With Compose, `docker compose up -d --build` does all of it. A run that comes first deletes nothing, fails with `failure=storage` and is retried.
- With the systemd timer, restart the server too, not only the binary that the timer runs.

### Upgrading from v0.4

- v0.4 never deleted stored files on a schedule. The first `reclaim` run deletes the bytes of **every** expired file that has no hold, including quarantined or banned content. Staff must put a hold on evidence **before** you upgrade: `0x0 staff action apply set_hold --hold-until <RFC 3339 time> --reason investigation --subject <uuid>`.
- The first `reclaim` run deletes the records of links that expired more than 30 days ago. To keep them longer, set [`MAINTENANCE_EXPIRED_LINK_DAYS`](#expired-link-records) **before** you upgrade.
- If you changed the storage of `app` in Compose (S3, or another volume), make the same change to `worker` **before** `docker compose up -d --build`.
- With Compose, upgrade with `docker compose up -d --build`. The images are built on your host, so without `--build` the old ones keep running.
- Upgrade at a quiet time. Uploads wait while the database migration builds its indexes; downloads normally continue, but many waiting uploads can use up the database connections. Avoid staff purges and quarantines until it is done. If `migrate` or a staff action fails during the upgrade, run it again: nothing is left half done.
- The Compose service `scrub-attribution` is gone. **Remove any cron entry or timer that runs `docker compose run --rm scrub-attribution`**; it now fails.
- A cron entry that runs `0x0 maintenance scrub-attribution` natively keeps working, but is no longer needed.

## Client Addresses and Access Settings

Every public request is tied to its TCP peer. `X-Forwarded-For` is honoured **only** when the peer is listed in `trusted_proxies`; the chain is then validated in full (at most 16 entries and 1 KiB in total, bare IPs or `ip:port`, no empty entries) and read right to left, so the client is the first entry not appended by a trusted hop. If every entry is trusted, the leftmost one is used. A malformed or oversized chain from a trusted peer gets `400`; headers from any other peer are ignored. IPv4-mapped IPv6 addresses are treated as IPv4, and only throttling groups IPv6 clients by `/64`. Forwarded `Host` and scheme headers are never trusted: terminate TLS on the private reverse proxy and have it set `X-Forwarded-For` itself (nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`).

The `[access]` table (CLI `--access-*`, environment `ACCESS_*`, same names in upper case) holds:

| Setting | Default | Meaning |
| --- | --- | --- |
| `trusted_proxies` | none | Comma-separated (TOML: array) IPs or CIDRs of proxies allowed to set `X-Forwarded-For`; CIDRs with host bits (`10.0.0.1/8`) are rejected. |
| `staff_origin` | unset | Origin of the private staff API and [dashboard](#dashboard). Needs its own hostname (not just another port, even on loopback: `127.0.0.1` vs `localhost`), no credentials or path, and HTTPS unless `development` is true and the host is loopback. |
| `development` | `false` | Allows an HTTP loopback `staff_origin`. |
| `attribution_days` | `7` | Days to keep upload attribution; `0` disables it (maximum `3650`). |
| `login_attempts`, `login_window_minutes`, `account_login_attempts` | `10`, `15`, `10` | Failed staff sign-ins allowed per client and per account in each window. Successful sign-ins do not count. |
| `upload_starts_per_hour`, `upload_bytes_per_hour` | `60`, `2 GiB` | Per-client upload budget; the byte budget must be at least `PUBLIC_MAX_BYTES`. |
| `uploads_per_client`, `uploads_global` | `4`, `64` | Concurrent uploads (global must be at least per-client). |
| `costly_jobs_per_client`, `costly_jobs_global` | `2`, `8` | Concurrent costly jobs such as media validation. |
| `previews` | `2` | [Staff previews](#previews) that one server makes at once, 0 to 8. `0` turns previews off. |
| `preview_seconds` | `120` | 5 to 600. Time to take the pictures out of one file. |
| `preview_pictures` | `6` | 1 to 12. Pictures of one video or animation. |
| `preview_text_bytes` | `65536` | 1024 to 1048576. How much of a text file a preview shows. |
| `preview_max_bytes` | `100663296` (96 MiB) | Largest picture or video that is previewed. Compose sets it to `SCAN_NSFW_MAX_BYTES`. |
| `preview_socket` | unset | Socket of a media sandbox for previews. Unset, the server decodes itself with `bubblewrap`. Compose sets it. |
| `status_seconds` | `60` | 10 to 3600. How long a server keeps its [status](#status-screen) counts before it counts again. |

Compose passes these settings through when they are set in the shell or `.env`, except `development`, and `preview_socket` and `preview_max_bytes`, which it sets itself. Leave one unset to keep its default; a number set to an empty value is rejected at startup.

## Staff API and CLI

Named staff inspect and restrict uploads through a private API on the internal listener. Its clients are the [dashboard](#dashboard) in a browser, the [terminal interface](#terminal-interface) and the [`0x0 staff` commands](#using-the-cli). The API and the dashboard stay disabled until `staff_origin` is set; restrictions already in place are enforced either way. The public listener serves neither.

### Host separation, TLS and proxy trust

- Give the staff origin its own hostname, never the public one, and reach it only over a private network or VPN.
- Terminate TLS on a private reverse proxy in front of the admin port. Pass `Host` through unchanged (the API and the dashboard reject any other authority), set `X-Forwarded-For`, and list only that proxy's address in `trusted_proxies`. Listing a wider network lets clients inside it forge their address.
- Never route the public hostname to the admin port.
- Forward `/`, for the dashboard and the API, but not `/healthz`, `/readyz` or `/metrics`: `/healthz` and `/readyz` have no host check, and Prometheus scrapes `/metrics` directly on the admin port.
- Set `proxy_read_timeout` to at least `FETCH_SECONDS + SCAN_WAIT_SECONDS + 60` (`660s` by default) when URL uploads are enabled, or `SCAN_WAIT_SECONDS + 30` otherwise.
- Keep the proxy's access log: the app does not record failed sign-ins, so this is where password guessing shows (`POST /api/v1/sessions` answered `401` or `429`).
- The `log_format` below covers only the access log: nginx's error log still records full request lines, link IDs included.

```nginx
# Goes in the http context, outside server {}. $uri has no query string, so no link IDs.
log_format staff '$remote_addr [$time_local] $request_method $uri $status';

server {
    listen 443 ssl;
    server_name staff.internal.example;
    ssl_certificate /etc/nginx/staff.pem;
    ssl_certificate_key /etc/nginx/staff.key;
    access_log /var/log/nginx/staff.access.log staff;
    location / {
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        # Longer than a preview or a 6-minute malware restore; nginx gives up after 60 s.
        proxy_read_timeout 660s;
        proxy_pass http://127.0.0.1:8082;
    }
    location = /healthz { return 404; }
    location = /readyz { return 404; }
    location = /metrics { return 404; }
}
```

```bash
export ACCESS_STAFF_ORIGIN=https://staff.internal.example
export ACCESS_TRUSTED_PROXIES=172.18.0.1   # the address the app sees the proxy connect from
docker compose up -d
```

### Bootstrap the first administrator

Bootstrap is the only staff command that talks to the database. It works once, on an installation with no accounts; there is no default password.

```bash
docker compose run --rm -T app staff bootstrap --name admin --password-stdin < admin-password
# natively: DATABASE_URL_FILE=/path/to/url 0x0 staff bootstrap --name admin --password-stdin
```

### Dashboard

Open the staff origin in a browser, such as `https://staff.internal.example/`, and sign in with a staff account. The dashboard is a client of the same API as the terminal interface, so roles, confirmations and the audit log are the same. It is made for phones and computers alike, from 360 pixels wide, and follows the system's light or dark setting.

| Page | Content |
| --- | --- |
| Review | Opens after signing in. Flagged (highest score first), not checked and blocked files, with counts |
| Files | Stored files, newest first |
| Networks | Blocked networks: add and remove them, show the links one of them uploaded (the newest 100) and act on them (each action takes the oldest 100 not yet blocked that way, which may not be the ones shown) |
| Audit | The audit log, newest first |
| Status | Policy, coverage, background jobs, components, storage and settings; problems first. Settings are read only |
| Accounts, Tokens | Admins only. Create accounts, enable or disable them, change roles and set passwords; issue, list and revoke fetch tokens |

A file's page shows its preview, score against the threshold, reasons, restrictions, hold, malware result and last clean scan, links (with the uploader's address while it may still be [disclosed](#attribution-privacy-and-retention)) and history; Admins see the state of a purge there and can retry it. While an uploader's address is shown, **Block this address** fills in the form for a new network block. The field at the top of every page [finds files](#finding-files) by name or by public link. Lists load further pages with a button. A selection holds at most 100 files of one list. Addresses of pages hold page names and internal IDs only, never file names, links or uploader addresses.

**Previews** are the [same as in the terminal interface](#previews). There is no playback and no download of the file. Nothing is previewed until you press **Show preview**, which is recorded in the audit log. Pictures arrive blurred; **Remove blur** and **Blur again** act on that file only, and the next file starts blurred. Text is shown as plain text, not blurred.

**Which visits write audit records.** Lists, Audit and Status write none.

- A file's page writes `attribution_read` each time it loads the file from the server and an uploader's address is shown on it: on opening, on reload, back and forward, on **Reload file**, on loading more of its links, and when it reloads after an action or a refused one. The next file never opens by itself.
- Showing the links of a network writes `attribution_read`, and so does asking what an action on them would affect.
- **Show preview** writes `content_preview`. A preview that the server refuses at once writes none.

**Actions** show what the server says they affect before anything changes. One target that can be undone takes a button; otherwise type `apply`, or `apply bulk <count>` for several, where `<count>` is the number of links. If the target changed meanwhile, the server refuses, and the page shows the new state for a new decision. A browser may send a request again by itself when the connection is cut: a second confirmation is answered as already used, which the dashboard and the terminal interface report as an unknown result. A network block or a token asked for that way can be made twice; the list then shows both. Remove every block of that network. Revoke the token that is not marked as just issued before you leave the page, because the mark goes with it. Restoring a block and removing a single link are done on a file's page. If an answer is lost after a confirmation, the page says that the result is unknown, reloads, and sends nothing again by itself: check the file and the audit log before trying again. A new token is shown once, with a copy button; copying leaves it in your clipboard.

**Signing out and tabs.** **Sign out** ends the session on the server, and says so if that failed. **Closing a tab or the browser does not sign out**: the session lasts until it expires, at most 8 hours, so sign out on a shared computer. The tabs of one browser share the session. Signing out, or signing in as someone else, in one tab clears the others at their next request or when they become visible; a disabled account is noticed the same way. The page keeps nothing in the browser's storage, apart from the session cookie, which its code cannot read. It clears itself when the session ends. After an upgrade, an open page says that it is older than the server and offers to reload.

Not in the dashboard: changing settings, search by uploader address, live updates (except Status), notifications, offline use, translations, and the commands that need the server itself (bootstrap, `policy`, `maintenance` and `prune`). How it was tested is under [v0.11 limits](#v011-limits).

### Terminal interface

`0x0 staff tui` does the daily work in one full-screen program. It is a client of the same staff API as the commands, so it needs no server configuration or database, and roles, confirmations and the audit log are the same. It takes `--endpoint`, `--login` and `--ca-cert` or their environment variables. It asks for the password before it takes over the screen; `--password-stdin` is refused. The terminal must be at least 80 × 24.

```bash
export STAFF_ENDPOINT=https://staff.internal.example STAFF_LOGIN=admin
0x0 staff tui
```

Run it on your own machine, or on any host that can reach the staff origin, over SSH with a terminal (`ssh -t host 0x0 staff tui --endpoint ... --login ...`). It also works inside `tmux`. Note that `tmux` keeps the program, and its signed-in session, running after a dropped connection; quit the program when you are done. Without `tmux`, a dropped connection ends the session on the server.

| Key | Screen | Content |
| --- | --- | --- |
| `1` | Review | Three lists: flagged (highest score first), not checked, blocked. `Tab` switches. |
| `2` | Files | Stored files, newest first. |
| `3` | Networks | Blocked networks; the links one of them uploaded. |
| `4` | Audit | The audit log, newest first. |
| `5` | Status | Policy, coverage, background jobs, components, storage and settings; problems first. |
| `6` | Accounts | Admins only. |
| `7` | Tokens | Admins only. |

| Where | Keys |
| --- | --- |
| Everywhere | `/` [finds files](#finding-files) by name or by public link, `r` reloads, `?` help, `q` or `Ctrl-C` quits, `Esc` goes back |
| Lists | arrows move, `PageDown` loads more, `Enter` opens, `Space` selects (at most 100), `a` acts on the selection or the current row |
| A file | `a` acts, `v` previews, `Left`/`Right` change the picture, arrows scroll, `PageDown` also loads further links and history, `b` blocks the uploader's address, `p` retries a purge (Admin) |
| Networks | `n` blocks a network, `d` removes a block, `Enter` shows its links, `a` acts on all of them |
| Accounts | `n` new, `e` enable or disable, `o` change role, `p` set a password |
| Tokens | `n` issue, `d` revoke |

A pasted link or password goes into the field that is open, or nowhere: pasted letters never act as keys.

#### Finding files

`/` in the terminal interface, and the field at the top of the [dashboard](#dashboard), search all files while you type, including blocked and expired ones:

1. names that contain every word you typed, in any order;
2. then names with those letters in that order, such as `hrep` for `holiday-report.pdf`;
3. then names that are spelled alike, so a typo still finds them.

The best 100 are shown. Paste a public link, short or long, to open exactly that file. Searching is not written to the audit log; opening a file is recorded as usual. Names are sent in the body of the request, so they do not appear in the access log of a proxy.

**Type** in every list is the extension in the file's name. Where the content is something else, it says so, such as `jpg (really zip)`.

**Actions** show what the server says they affect before anything changes. Press `y` for one target when it can be undone; otherwise type `apply`, or `apply bulk <count>` for several. If the file changed meanwhile, the server refuses and the preview is shown again. Removing single links and restoring a block are offered on a file's page only. A new token is shown once, on the screen; copy it with your terminal.

**If an answer is lost** after a confirmation, the interface says that the result is unknown, reloads, and sends nothing again by itself. Quitting at that moment is possible: it prints `Unknown result: ...` and exits with an error. Check the audit log before trying again.

**Differences from the commands.** Bootstrap, `policy`, `maintenance` and `prune` need the server itself and are not in the interface. There is no `--output-file` for a token and no `--limit` for the audit log. There is no separate `file list --recheck` list: open a malware block in the blocked list, and if the file page shows `Stored: no`, `recheck` applies.

**The session** is the one from sign-in, at most 8 hours. When it ends, or the account is disabled or changed, the screen is cleared at the next request and the password is asked for again. Quitting, `Ctrl-C`, `SIGTERM` and a closed terminal end the session on the server. If that fails, the program says so and the session lasts until it expires. It writes no files.

#### Previews

`v` in the terminal interface, and **Show preview** in the [dashboard](#dashboard), show a file. It never opens by itself, and each preview is written to the audit log before anything is shown. The server never sends the original bytes:

- **JPEG, PNG, GIF and WebP:** newly encoded pictures of at most 1024 × 1024 pixels, several for an animation (the moments that the NSFW check flagged, if any), on white and on black for a transparent one.
- **MP4 and WebM:** up to `preview_pictures` pictures with their times, spread over the moments that the NSFW check flagged, or over the video. When the time runs out, those made so far are shown, possibly none, and marked as incomplete.
- **PDF:** a picture of the first page, of at most 1024 × 1024 pixels. A page that takes longer than 4 seconds gives none.
- **Text, including Markdown, CSV, source code, SVG and HTML:** the first `preview_text_bytes` as plain text, never rendered.
- **Anything else** has no preview, and the screen says why.

The terminal interface shows real pictures in Kitty, Ghostty, iTerm2 and terminals with Sixel, also over SSH and in `tmux`. It asks the terminal when it starts. Other terminals, and every terminal while a window covers the page, get coloured half blocks: enough to recognise the subject, not details. Without true colour these use 256 colours, and with `NO_COLOR` there are only grey characters.

WezTerm and Konsole say that they know Kitty's pictures but do not draw them this way. On your own machine this is noticed. Over SSH, tell the program: start it with `WEZTERM_EXECUTABLE=1 TERM_PROGRAM=WezTerm` for WezTerm, or `KONSOLE_VERSION=1` for Konsole.

There is no sound, no playback and no download of the file.

Blocked files can be previewed, while the public still gets `451`. Malware never has a preview. **Most files in the "not checked" list have none either**, because the same decoder has just refused them: decide on their name, type, size, reason, links and uploader address. The dashboard says why there is no preview, too.

`preview_seconds` limits the taking of the pictures. With a sidecar it includes waiting for a slot there (a PDF does not wait, and is refused as busy) and copying the file to it, so moments late in very long videos may be missing, and the preview is then marked incomplete. It does not follow `SCAN_NSFW_DECODE_SECONDS`: if you raise that so that longer videos are checked, raise both.

With Compose, previews are made in the `previews` sidecar, apart from uploads and the NSFW check. A native server makes them itself with `bubblewrap`, `ffmpeg` and Poppler (Debian packages `bubblewrap`, `ffmpeg` and `poppler-utils`), in `STORAGE_SCRATCH`; no extra service is needed. They work with `SCAN_NSFW=off`.

#### Reviewed files

A file that cannot be checked would stay in the "not checked" list for ever. The `review` action (Moderators too) takes it out of that list and changes nothing else: no block, check, retry or public answer, and `policy status` still counts it. It comes back if a check fails for a different reason. A later detection or a score over the threshold is handled as for any file, and a block removes the mark. It is in the audit log, and `0x0 staff action apply review` does the same.

#### Status screen

The status screen reloads by itself every `status_seconds`, and so does the dashboard's Status page while it is open and visible. It shows the settings of the server that answered and the policy stored in the database. Settings that only the worker or Compose knows, such as `MAINTENANCE_EXPIRED_LINK_DAYS` and memory limits, are not shown, and neither are secrets or addresses of the database and storage. A part that cannot be read shows as unknown.

In `GET /api/v1/status`, `healthy` is `null` when the malware or NSFW counts could not be read, and so is that part. Beside `true` or `false`, `"nsfw": null` means that the NSFW check is off, and `"malware": null` that no scan policy is stored, which counts as unhealthy.

### Using the CLI

The CLI needs no server configuration or database. Set the origin and account with `--endpoint`/`STAFF_ENDPOINT` and `--login`/`STAFF_LOGIN`, and add `--ca-cert`/`STAFF_CA_CERT` for a private certificate authority. It accepts `https://` only, verifies certificates, follows no redirects and ignores proxy environment variables. It prompts for passwords without echo, or reads them from standard input with `--password-stdin` (one per line: yours, then a new account password, then any confirmation). No password or token is ever an argument, and none is stored. Each invocation signs in, runs one command and ends its session. Only failed sign-ins count against the login limits: with the defaults, 10 failures in 15 minutes from one client address or for one account get `429`, even with the right password, until the window ends. An attempt counts while it is being checked, so more than 10 sign-ins at the same instant are also refused.

```bash
export STAFF_ENDPOINT=https://staff.internal.example STAFF_LOGIN=admin
0x0 staff account create alice --role moderator
0x0 staff account list
0x0 staff account update <id> --enabled false        # or --role, --reset-password
0x0 staff token issue backup --output-file ./token   # new 0600 file; a terminal also works
0x0 staff token list
0x0 staff token revoke <id>
0x0 staff file list
0x0 staff file find https://files.example/<type>/<code>  # or the long link, or either without the host
0x0 staff file inspect <subject>
0x0 staff file history <subject>                # the file, its links and restrictions
0x0 staff status                                # health, coverage, jobs, settings
0x0 staff file list --flagged                   # scored over the NSFW threshold
0x0 staff file list --recheck                   # malware blocks with no stored copy
0x0 staff file list --unchecked                 # stored files that could not be checked
0x0 staff file list --blocked                   # latest block first
0x0 staff file list --newest                    # latest stored first
0x0 staff action apply review --reason investigation --subject <subject>
0x0 staff action apply allow --reason false_positive --subject <subject>
0x0 staff action apply recheck --reason false_positive --subject <subject>
0x0 staff action preview quarantine --reason abuse --subject <subject>
0x0 staff action apply ban --reason malware --subject <subject> --subject <subject>
0x0 staff action apply restore --reason false_positive --restriction <id>
0x0 staff network block 203.0.113.0/24 --duration-seconds 86400
0x0 staff network list
0x0 staff network links <id>
0x0 staff action preview quarantine --reason spam --network <id>
0x0 staff network unblock <id>
0x0 staff audit --limit 50
0x0 staff action apply purge --reason copyright --subject <subject>
0x0 staff purge status <subject>
0x0 staff purge retry <subject>
```

`file find` turns a reported link into the `subject` and `content_subject` that `inspect` and `action` take. It matches the exact link only ([search by name](#finding-files) is in the terminal interface and the dashboard), parses the URL locally without fetching it, also finds restricted, expired and purged links, and discloses no attribution. In `file find`, `restricted` means the public cannot open the link, while in inspect, preview and network link lists it is only that link's own flag, so `false` there doesn't mean the file is public. The API form is `GET /api/v1/files?link=<id><ext>` or `?link=<type>/<code>`.

Actions are `remove_link`, `quarantine`, `ban`, `set_hold` (`--hold-seconds` or `--hold-until`), `release_hold` (Admin only), `restore`, `purge`, [`allow`](#nsfw-decisions), [`recheck`](#blocked-malware) (Admin only) and [`review`](#reviewed-files). `action apply` prints the impact and applies it only after you type `apply`, or `apply bulk <count>` for a bulk selection; there is no flag to skip this. Output is JSON with control and bidirectional characters escaped.

A hold keeps stored bytes from cleanup and purge until its deadline, and `set_hold` can only extend it. To undo a mistyped one, an Admin ends it early:

```bash
0x0 staff action apply release_hold --reason operator_request --subject <uuid>
```

It ends every active hold on the content, including one left on a copy that a re-upload replaced. The preview shows the latest deadline being ended (`deadlines.content`). Once applied, the bytes are no longer protected: they can be purged at once (a purge is still refused while an operation on the bytes is in progress), and cleanup may delete them if no unexpired link needs them. That cannot be undone. Nothing else changes: restrictions, bans, quarantine and link lifetimes stay as they were. A subject with no active hold refuses the whole batch with `409`.

Ending the hold on [blocked malware](#blocked-malware) lets the next cleanup delete the file, permanent links or not, and it can then not be restored. For a suspected false alarm, `restore` first.

### Blocked malware

A detection blocks the content at once: every link answers `451`, and the same bytes are refused when uploaded again. A copy that never got a link is deleted straight away. A file that had one is kept for 30 days from the detection (longer if a staff hold says so), and `reclaim` then deletes it, permanent links included. The block, the scan result and the audit record stay. While the hold lasts a purge is refused, a bulk purge as a whole; release the hold first. That lets the next cleanup delete the file, permanent links or not, and it can then not be restored, so for a suspected false alarm `restore` first.

`0x0 staff file inspect <subject>` shows the detection, its time and the deletion date under `malware`. To release a false positive, an Admin runs `restore` on the malware restriction:

```bash
0x0 staff action apply restore --reason false_positive --restriction <id>
```

The server scans the stored file again first, so it needs a working scanner with current signatures, and it needs the file. Release large files one at a time. Expired links stay expired, other restrictions and the hold stay.

When no copy is stored (a refused upload, or a file that cleanup has deleted), `restore` cannot help. For a false alarm, an Admin runs `recheck` instead:

```bash
0x0 staff file list --recheck
0x0 staff action apply recheck --reason false_positive --subject <subject>
```

It needs malware scanning to be on, no stored copy, and no other block on the content. It deletes the detection, so the next upload of the same bytes is scanned again, and blocked again if it is still detected. If it passes, old links that have not expired serve it again.

### NSFW decisions

`0x0 staff file list --flagged` lists content that scored over the current threshold and is neither blocked nor allowed, highest first. That includes uploads that `reject` refused (`"stored": false`). Files that are already blocked are not in it: find one from its link with `file find`. It also lists files whose bytes have since been deleted, and scores taken with earlier sampling settings, which `policy status` does not count as flagged.

`file list` shows the score of each file as `nsfw_score`. `file inspect <subject>` shows more under `nsfw`: `score`, the current `threshold`, `model`, `allowed_at`, `failure` and `retry_at`. Its `over_threshold_when_scored_ms` holds the times of the samples that were over the threshold **of the moment they were scored**, so an empty list does not mean that nothing is over the current one.

```bash
0x0 staff action apply allow --reason false_positive --subject <subject>
```

`allow` lets the content through whatever it scores, and lifts its NSFW block if it has one; `restore` on that block does the same. A refused upload has to be sent again. Other blocks are not touched, and a later quarantine, ban or purge withdraws the allowance. Restoring a quarantined file does not bring an earlier allowance back.

### Roles and revocation

| Role | May |
| --- | --- |
| Admin | Everything, including accounts, fetch tokens, purge and releasing holds |
| Moderator | Find, list and inspect files, preview and apply actions other than purge, releasing holds and `recheck` (and not restoring a malware block or lifting the ban on purged content), manage network bans, read audit |

Disabling an account, changing its role or password, or `token revoke` takes effect on every replica at once; sessions also expire after 8 hours. The last enabled administrator cannot be disabled or demoted. Fetch tokens are only for later fetch features and are never accepted as staff credentials.

### Limit defaults, rotation and restarts

The defaults in the table under [access settings](#client-addresses-and-access-settings) are proposals; tune them to your deployment. `ACCESS_UPLOADS_GLOBAL` (default 64), `ACCESS_COSTLY_JOBS_GLOBAL` (default 8), `FETCHES_PER_TOKEN` (default 4) and `FETCHES_GLOBAL` (default 16) are all configurable in `.env`. Fixed internals: 8-hour staff sessions and 24-hour rotation of the HMAC keys used to group clients for throttling. Rate state lives in unlogged PostgreSQL tables shared by all replicas. Restarting a replica does not reset it, and a crashed replica's concurrency slots free up when their 60-second lease expires. A PostgreSQL crash (not a clean restart) empties these tables, so every budget starts over.

### Running several copies

Multiple `app` replicas should carry the same configuration and can share one PostgreSQL database (`DATABASE_URL`), one S3 bucket (`STORAGE_BACKEND=s3`) and the shared PostgreSQL rate/lease tables, with one `scheduler` (and as many `worker` processes as needed; `STORAGE_BACKEND=local` is single-host only).

- Global rate/concurrency limits (`ACCESS_UPLOADS_GLOBAL`, `ACCESS_COSTLY_JOBS_GLOBAL`, `FETCHES_GLOBAL`) are shared across all copies via PostgreSQL, while connection pools (`DATABASE_MAX_CONNECTIONS`) and sidecar/worker slots (`SCAN_UPLOADS`, `SCAN_NSFW_UPLOADS`, `SCAN_NSFW_DECODERS`, `ACCESS_PREVIEWS`) are per copy. Size PostgreSQL, your S3 endpoint, and `clamd`'s `MaxThreads` (`20` in `packaging/clamav/clamd.conf`) for the combined concurrency of all replicas.
- On `SIGTERM` or `SIGINT`, a copy stops accepting public connections and answers `503` on `/readyz` and on new staff API/dashboard requests with `Retry-After` (while `/healthz`, running staff requests, and `/metrics` with `zero_host_stopping 1` continue until the admin listener closes).
- Ordinary public requests and downloads drain for up to 10 seconds; active file and URL uploads keep running for up to `SERVER_DRAIN_SECONDS` (default `120`, range `10`–`3600`, plus 1 second to flush finished upload replies). In Compose, set `APP_STOP_GRACE` at least 15 seconds longer than `SERVER_DRAIN_SECONDS` (`135s` by default). The process exits `0` only if zero active uploads were cut off; a scan cut off by a hard kill takes up to 330 seconds for its lease to expire before another attempt runs.

### Uploading from a URL

`FETCH_ENABLED` is `false` by default. When set to `true`, holders of a `fetch`-scoped token (`0x0 staff token issue <label> --scope fetch`, or via the dashboard) can ask the server to download and host a public HTTP(S) URL:

```bash
curl -H 'Authorization: Bearer 0x0_<token>' -F 'url=https://example.org/report.pdf' https://files.example/
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `FETCH_ENABLED` | `false` | Enables `url` uploads with a `0x0_` Bearer token (`400` / ignored when `false`). |
| `FETCH_MAX_BYTES` | `PUBLIC_MAX_BYTES` | Maximum remote payload bytes (`1` to `PUBLIC_MAX_BYTES`). |
| `FETCH_SECONDS` | `300` | End-to-end fetch budget (`10`–`3600` seconds) from first DNS lookup to last byte. |
| `FETCH_CONNECT_SECONDS` | `10` | Per-hop DNS + TCP/TLS connect timeout (`1`–`60` seconds). |
| `FETCH_IDLE_SECONDS` | `30` | Maximum pause between received chunks (`5`–`600` seconds). |
| `FETCH_REDIRECTS` | `3` | Maximum HTTP redirects followed (`0`–`5`; HTTPS-to-HTTP downgrades refused). |
| `FETCH_PORTS` | `80,443` | Comma-separated allowed destination ports (up to 16). |
| `FETCH_DENY_NETWORKS` | none | Comma-separated CIDR deny list (up to 64 ranges), hidden from `/api/v1/status` (only count shown). |
| `FETCH_STARTS_PER_HOUR` | `60` | Per-token hourly fetch start budget. |
| `FETCH_BYTES_PER_HOUR` | `2147483648` | Per-token hourly fetched byte budget (not below `FETCH_MAX_BYTES` when enabled). |
| `FETCHES_PER_TOKEN` | `4` | Concurrent URL fetches per token across all replicas. |
| `FETCHES_GLOBAL` | `16` | Total concurrent URL fetches across all replicas. |

- **SSRF & egress protection:** every hop refuses private, loopback, link-local, CG-NAT, multicast, and reserved IANA IPv4/IPv6 ranges, IPv4-mapped/translated addresses, non-`2000::/3` IPv6, userinfo, non-HTTP(S) schemes, disallowed ports, own `PUBLIC_ORIGIN`/`ACCESS_STAFF_ORIGIN` hosts and their resolved IPs, and pins the TCP connection to the checked IP. List your server's own public IPs and IPv6 network in `FETCH_DENY_NETWORKS` (and add an outgoing firewall rule from `app` blocking internal/metadata networks).
- **Revocation, privacy & gates:** downloaded bytes go through the same malware scan, NSFW check, media validation and block rules as file uploads; logs record only the token ID and outcome (never the URL), which token created a link is not stored, and the saved filename comes from the originally typed URL's last path segment. Fetch tokens of a disabled admin account remain valid until explicitly revoked (`0x0 staff token revoke <id>`).

### Metrics (`/metrics`)

Set `METRICS_TOKEN` or `METRICS_TOKEN_FILE` (32–256 printable non-whitespace ASCII characters; setting both is refused at startup) to expose Prometheus text metrics at `GET /metrics` on the admin port (`ADMIN_BIND`), independent of `ACCESS_STAFF_ORIGIN`. When unset, `/metrics` returns `404` on both ports; on the public port it always returns `404`.

Requests must present `Authorization: Bearer <token>` (compared in constant time; missing/invalid gets `401`). Output contains process metrics (`zero_host_info`, `zero_host_stopping`, active/completed upload counters and byte totals, receive/check/total duration histograms, HTTP request counts, limit rejections, DB pool usage) and cached cluster metrics (`zero_host_shared_*` from Status, refreshed in the background after `ACCESS_STATUS_SECONDS` and timing out after 3 seconds with `zero_host_shared_up 0` if stale past `3 * ACCESS_STATUS_SECONDS`). No filenames, URLs, tokens or client IPs are ever exposed as labels or logs.

### Attribution privacy and retention

After `attribution_days` (default 7) an upload's client address is no longer disclosed to anyone. The `attribution` job then deletes the row, within about an hour when [maintenance](#scheduled-maintenance) is running. Give the worker the same `attribution_days` as the server.

Deleting rows cannot reach database backups, WAL archives or proxy access logs: give those their own retention no longer than you are willing to keep addresses, and keep upload addresses and paths out of long-lived logs.

### v0.11 limits

- Word, Excel, PowerPoint and OpenDocument files have an icon in chats, not a picture of their content.
- PDFs that name a font without holding it are drawn with a similar one, or with gaps for scripts that `media` has no font for, such as Chinese or Arabic.
- Each chat application decides how it shows a link. WhatsApp and Discord were tried with a page of the same form, before PDFs and icons were added; no others were tried.
- A server scans 4 uploads at a time, and one client can fill all of them within its upload budget. Other uploads wait, and answer `503` after 5 minutes.
- In [`reject`](#nsfw-check) it also scores `SCAN_NSFW_UPLOADS` uploads (4) at a time, and one client can fill those too.
- A purge takes at least 15 minutes to complete. The `purges` job moves it forward; `purge status` and `purge retry` do too. Downloads are refused from the moment it is applied.
- A reload of one of the dashboard's lists drops the further pages that were loaded: after an action whose rows cannot be changed in place, the list starts again at its first 100.
- The dashboard's review counts can lag the lists by up to a minute; they show when they were counted.
- An interrupted upload of purged bytes can leave a private copy for a while, even after the purge reports `complete`. A later `reclaim` run removes it; `purge retry` tries at once.
- An Admin can lift the ban left by a purge with `restore`, but the purged link stays `451`.
- Network bulk previews cover at most 100 links at a time.
- Files are not searched by uploader address. With a million names, a search took up to 1 second.
- [Previews](#previews) show still pictures and plain text, and most files that could not be checked have none.
- The terminal interface is tested end to end in `tmux` on x86-64 Linux. Real pictures were tried in Kitty and Ghostty on Linux; iTerm2, Sixel and pictures through `tmux` were not.
- The dashboard is tested with Playwright's Chromium, and signing in and out, previews and two actions (allow and quarantine) also with Firefox and WebKit, on x86-64 Linux, in desktop and phone-sized windows. **Not tested:** Safari (WebKit there is not Safari), real phones and tablets, browsers on Windows and macOS, screen readers, and reverse proxies other than the Nginx example.

## Importing from 0x0-dockerized

`0x0 import` copies the links and files of a 0x0-dockerized server into this one. It reads an export and never connects to the old server. **The two servers stay separate:** the copy is one-way, and a later upload, block, deletion or expiry on one does not reach the other. The old server keeps its address.

| Copied | Not copied |
| --- | --- |
| Full links, under the same file name | Uploader addresses |
| Old 12-character links, which redirect to the full link | The old event history |
| The expiry date of each file | Expired files, and files that no link names |
| Blocks: a removed link answers `451` | Files that 0x0.rs refuses, such as `.exe` and `.jar`; you [exclude](#3-do-a-dry-run) them |

It reads only database revision `b2c3d4e5f6a7` of 0x0-dockerized, not upstream 0x0.

### 1. Prepare the new server

- Start it with `docker compose up -d --build`, and upload a test file. An upload that works shows that the scanner is ready. In [`reject`](#nsfw-check), test with a picture, so that the NSFW check is ready too.
- Keep the services running during the import, `media` above all. While `media` is down, videos are imported **without a preview**, and a second run does not repair that.
- Keep scratch space free. With none left, the import stops. With room for one copy of a file but not two, a picture (natively also a video) can be imported without a preview.
- A video over `MEDIA_MAX_INPUT_BYTES` (96 MiB) gets no preview either. To give larger videos one, raise it, `MEDIA_TMP` and `MEDIA_MEMORY` ([limits](#compose-service-limits)) **before** `--apply`.
- The import runs in a second `app` container, with its own scratch space of `SCRATCH_SIZE`, in memory.
- Allow disk space for the export and, again, for the stored files.

Natively, run `0x0 import` as the server's user, with the server's settings including `SCAN_CLAMD_SOCKET` and the NSFW sockets, and give that user's group read access to the export instead of `10001`.

### 2. Export the old server

Run this on the old host, in the directory of its Compose file. Neither `files.csv` nor `up` may exist there yet: an existing `up` would make `cp` put the new copy inside it. `files.csv` holds every link, so keep it private.

```sh
umask 077
```

<!-- export:begin -->
```sh
docker exec postgres sh -c 'psql -X -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "
  COPY (SELECT id, sha256, token, link, ext, removed, original_name,
               (SELECT version_num FROM alembic_version) AS revision
        FROM file ORDER BY id) TO STDOUT WITH (FORMAT csv, HEADER, NULL '\''\N'\'')"' > files.csv
cp -a --reflink=auto data/up up
```
<!-- export:end -->

If `cp` reports `Permission denied`, copy as root: `rm -rf up && sudo cp -a --reflink=auto data/up up && sudo chown -R "$(id -u)" up`.

Move the export into a private directory:

```sh
mkdir -m 0700 ~/0x0-export
mv files.csv up ~/0x0-export/
```

If the new server is another machine, copy the directory there with `rsync -a`. It keeps the modification times of the files, from which the expiry dates follow.

```sh
rsync -a ~/0x0-export/ newhost.example:0x0-export/
```

On the new server, let the container's user (`10001`) read it, and nobody else but you:

```sh
sudo chgrp -R 10001 ~/0x0-export
sudo chmod -R u=rwX,g=rX,o= ~/0x0-export
```

### 3. Do a dry run

Replace `MAX_MIB` with the old server's largest upload in MiB: `MAX_SIZE_MB` in its `.env`, 512 if unset. On the old host, `docker exec 0x0st printenv MAX_SIZE` shows the value in use. Every expiry date depends on it.

```bash
docker compose run --rm -T -v "$HOME/0x0-export:/import:ro" app \
    import --rows /import/files.csv --files /import/up --source-max-mib MAX_MIB
```

A dry run writes nothing. It reads every file, so it takes a while. **Check `earliest expiry`, `latest expiry` and `expired` first.** They must fit what you know about the old server. The two dates are those of the files to import. A wrong `--source-max-mib` gives wrong dates, and running the import again does not correct them.

| Line in the report | Meaning |
| --- | --- |
| `to import` | Links that `--apply` will try to import. |
| `already there` | Links that this server has already. They are left as they are. |
| `blocked` | Removed links of the old server. Their files are not copied. |
| `blocked with unknown name` | Removed links without a usable name. Only their address is blocked, not a new upload of the file. |
| `blocked here` | Links not imported because this server blocks their content. |
| `aliases of existing links` | Old links that will redirect to another link, here or in the export, with the same file and name. They then expire when that link does. |
| `short links` | Old 12-character links in the export. |
| `blocked on the old server, open here` | See [running it again](#running-it-again). |

The list `problems` names a link (`<link><ext>`) or a row (`row:<id>`) and the reason. `--apply` writes nothing while there is a problem. Fix it in the export, or leave the link out with `--exclude <link><ext>` or `--exclude row:<id>`, once for each. If the report lists an excluded row under `whose block is not carried over`, that block is lost.

`--exclude` refuses a removed link, because its block would be lost. If a removed link has a problem, for example one link with two extensions or two digests, correct its rows in `files.csv` instead, and keep them removed. Then run the `chgrp` and `chmod` commands of step 2 again: an editor can replace the file and lose its group.

### Large files

The import takes files up to `SCAN_MAX_BYTES` (512 MiB) while scanning is required, else up to `PUBLIC_MAX_BYTES`. A larger file is a problem in the report. To import it, raise these together:

- `SCAN_MAX_BYTES` in `.env`, in bytes. The upload limit stays `PUBLIC_MAX_BYTES`.
- `StreamMaxLength` and `MaxFileSize` in `packaging/clamav/clamd.conf` to the same size, and `MaxScanSize` to at least that.
- `SCRATCH_SIZE`, so that it holds the largest archive or video, with room to spare.

Then run `docker compose up -d` and `docker compose restart clamav`, and wait until uploads work again. Keep the raised sizes afterwards: the `worker` rescans stored files with them.

Some files stay out of reach:

- ClamAV scans at most 2 GB (`SCAN_MAX_BYTES` can be at most 2147483645). Exclude larger files.
- A scan may take at most 240 s in `clamd` and 280 s in 0x0.rs, and no setting changes these times. An archive may unpack to at most `MaxScanSize` (1 GiB as shipped). A large file can fail on these limits although its size is allowed.

With scanning off, raise `SCAN_MAX_BYTES` and `PUBLIC_MAX_BYTES` to the same size, which also raises the upload limit. With Compose, the limit of 2147483645 still applies.

In [`reject`](#nsfw-check), files over `SCAN_NSFW_MAX_BYTES` are published without the NSFW check, as uploads are.

### 4. Import

Run the dry run's command with `--apply`, with the same `--source-max-mib` and `--exclude` options:

```bash
docker compose run --rm -T -v "$HOME/0x0-export:/import:ro" app \
    import --rows /import/files.csv --files /import/up --source-max-mib MAX_MIB --apply
```

Each file passes the checks of an upload before its link works. In `detect`, the `worker` scores the imported pictures and videos afterwards. The server may keep running. Only one import runs at a time.

The report then adds what happened:

- **`refused links`** got no link: a check refused them. They do not change the exit status, so read this list.
- **`unchecked links`** got no link because a scan gave no result while the scanner was well. The next run tries them again.
- **`stopped:`** says why the import ended early, and at which link. It stops when the scanner, the NSFW check, the storage or the database is unavailable, when the disk or scratch space is full, or when three files in a row cannot be checked. Fix the cause and run the same command again. If one link stops it every time, you can `--exclude` it.

If you interrupt it, or it is killed, nothing half-done is visible. The private copy of the unfinished file keeps its space for up to about 6 hours, then the ordinary [cleanup](#scheduled-maintenance) removes it. A file whose publication was cut off may be missing from the report's numbers; the next run finds it.

| Exit status | Meaning |
| --- | --- |
| `0` | The dry run found no problem, or `--apply` ran to its end. Refused files still give `0`. |
| `1` | There are problems, files are unchecked, the import stopped, another import is running, or the export cannot be read. |
| `2` | A wrong argument or setting, such as an `--exclude` that is not allowed. |

### Running it again

To add what is new on the old server, delete `~/0x0-export` on every host and start again at [step 2](#2-export-the-old-server). A second run adds new links and missing short links. It never unblocks, revives or extends anything: what staff blocked or deleted here stays so.

It also never closes a link. The list `blocked on the old server and still open here` names links that the old server removed, or whose file and name it removed, and that still open here, for example because they were imported before the removal. **Block them by hand** if you want them gone. If a listed link redirects, block the link that it leads to.

The list is not complete: if someone uploaded the same file under the same name to this server, the import blocks the old link, but that upload stays open under its own link and is **not** listed.

### Undoing an import

> **Warning:** this also deletes the staff accounts, every block made here and **everything uploaded to this server**. There is no way back without a backup.

```bash
docker compose down
docker volume ls    # this project's volumes end in _pgdata and _appdata
docker volume rm PROJECT_pgdata PROJECT_appdata
docker compose up -d
```

Put your project's name in place of `PROJECT`. With S3, empty the bucket **before** `docker compose up -d`, which writes a new [storage marker](#storage-permissions-and-media-isolation) into it. Then [create an administrator](#bootstrap-the-first-administrator) again and import again.

### Deleting the export

When you are done, delete the export on every host: `rm -rf ~/0x0-export`. Check that no `files.csv` or `up` is left in the old server's Compose directory. **Keep `data/up`:** it is the old server's own storage.

## ARM64

Linux on ARM64 is **tested, not supported** until v1.0. CI runs on `ubuntu-26.04-arm`: formatting, lint, the Rust test suite with PostgreSQL, the media sandbox test, the Compose smoke test and the NSFW test with the real model. The Compose smoke test builds the dashboard's pages there and fetches them through the Nginx example.

Not run on ARM64, only because these scripts are wired into the x86-64 jobs alone: the S3 storage contract (`storage-s3.sh`), the staff, terminal interface and maintenance contracts, the ClamAV tests (`clamd.sh`, `scan-contract.sh`), the public contract (`public-contract.sh`), the NSFW contract (`nsfw-contract.sh`), the import contract (`import-contract.sh`), the dashboard's own checks (`npm run check`) and the Playwright browser tests, the dashboard's included.

## Storage, Permissions, and Media Isolation

- **Local disk:** Separate `./data` and `./scratch` directories owned by UID/GID `10001:10001` with mode `0700` (in Compose, `/var/lib/0x0/data` is a named volume and `/var/lib/0x0/scratch` is a bounded `tmpfs`, [`SCRATCH_SIZE`](#compose-service-limits), defaulting to `1400m`). Local storage is single-host only.
- **Private S3-compatible storage:** Use a dedicated private bucket that has **never** had versioning enabled (neither enabled nor suspended), with an enabled `AbortIncompleteMultipartUpload` lifecycle rule. Grant object reads (`HEAD`, ranges), writes (multipart initiate/upload/complete/abort), deletes, and `s3:ListBucket` on AWS so signed `HEAD` on absent keys returns `404` rather than `403`. HTTPS is required outside loopback.
- **Storage marker:** When it starts, the server stores one small object in its storage and records its ID in the database. Leave it there. A worker that cannot find it deletes nothing. If it is lost, restart the server: it writes a new one. If storage is unreachable at startup, the server still serves and tries again.
- **Moving storage:** Follow this order:
  1. Stop the server **and** the worker (or the timer, and let a running pass end). A server left running keeps taking uploads and purges that the copy misses.
  2. Copy every object.
  3. Run `DELETE FROM fhost.storage_marker;` in `psql`.
  4. Change the storage settings of both. With the systemd timer and another local directory, change `ReadWritePaths=` in the unit too.
  5. Start the server, then the worker. With Compose, use `docker compose up -d`; `docker compose start` would keep the old settings.

  With no row, the server writes a new marker on the new storage, so a worker still on the old place is refused. **If you skip the `DELETE`**, the copied marker stays valid in both places and a worker left on the old one is still trusted.
- **"storage marker was missing; wrote a new one":** The server did not find its marker and marked the storage it has now. If you did not move storage, stop the worker and check the server's storage path or mount.
- **Media isolation:** Host/native runs execute `ffprobe`/`ffmpeg` and Poppler (`pdfinfo`/`pdftoppm`) inside `bubblewrap` (`bwrap --unshare-all --clearenv`, minimal read-only binds, `RLIMIT_CPU`/`FSIZE`/`NOFILE`/`AS`, closed extra FDs). Under default Docker security policies (`apparmor=docker-default`, `seccomp=builtin`), `bwrap` cannot create namespaces inside containers, so Compose runs a dedicated `media` sidecar (`0x0 media-sandbox --socket /run/0x0-media/sandbox.sock`) that is read-only, networkless, secretless, `cap_drop: [ALL]`, `no-new-privileges:true`, and without DB or storage access. When the media sandbox is missing or stopped, new video uploads fail closed to attachment-only (`404` on `/raw/` and `/thumb/`). For previously validated videos, `/raw/` and playback remain available and already-cached posters continue to work (after reauthorization), while uncached `/thumb/.../poster.jpg` requests return `503` with `Retry-After`. A poster that takes too long to make gets the same answer. For a PDF, `/thumb/.../poster.jpg` answers with the PDF icon instead.

See [CONTRIBUTING.md](CONTRIBUTING.md) for verification commands, provenance rules, and Debian `ffmpeg`/`poppler-utils`/`bubblewrap` distribution notes.

## Roadmap

[ROADMAP.md](ROADMAP.md) lists what is planned, what is under consideration and what is out of scope.

## License

MIT — see [LICENSE](LICENSE).

The dashboard's pages contain React, React DOM and Scheduler (MIT); their licence texts are served at `/licenses.txt` on the staff host.

The `nsfw` image contains [ONNX Runtime](https://github.com/microsoft/onnxruntime) (MIT); its licence and third-party notices are in `/usr/share/doc/onnxruntime/`. The [NSFW model](https://huggingface.co/AdamCodd/vit-base-nsfw-detector) is Apache-2.0 and is downloaded from its publisher, not distributed here.
