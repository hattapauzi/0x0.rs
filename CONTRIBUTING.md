# Contributing to 0x0.rs

This project is licensed under the MIT License (see [LICENSE](LICENSE)). All contributions must preserve clean MIT provenance and pass both automated CI checks and human provenance review.

## Provenance and Independent Authorship Gate

Before approving or merging any pull request, reviewers must verify and record evidence for:

1. **Independent authorship:** All source code, configuration, documentation, build scripts, and packaging must be authored independently. Do not copy, reuse, or translate code, templates, fixtures, or service unit files from EUPL-1.2-licensed projects or other incompatible sources.
2. **Fixture origin:** Test fixtures and sample inputs must be synthetic and disposable, created specifically for the test suite without real user data, third-party copyrighted material, or real credentials.
3. **Third-party licenses and notices:** Any new or updated Rust crate in `Cargo.lock` must use a reviewed, MIT-compatible SPDX license explicitly listed in `deny.toml` (no blanket exceptions). Changes to `deny.toml` require reviewing `cargo deny list --layout crate`.
   - npm packages (`dashboard/`, `tests/browser/`) need a licence listed in `dashboard/licenses.json`: `shipped` for what a page bundles, `tools` for what only builds or tests. See [Dashboard](#dashboard).
4. **Runtime and media container image audit:** The final images of `Dockerfile` build on `debian:bookworm-slim` and drop privileges to `10001:10001`:
   - The dashboard's pages are built in a `node:24.24.0-bookworm-slim` stage. Only the built files reach the program; Node.js stays in that stage.
   - The `runtime` stage installs only **`ca-certificates`** and **`curl`** (`--no-install-recommends`), with **no** `ffmpeg`, Node.js, or Playwright.
   - The `media` sidecar stage installs only **`ffmpeg`** (`--no-install-recommends`, Debian Bookworm candidate **`7:5.1.9-0+deb12u1`**; provides `ffmpeg` and `ffprobe`), **`poppler-utils`** (`22.12.0-2+deb12u3`; `pdfinfo` and `pdftoppm`) and **`fonts-liberation`** (`1:1.07.4-11`), isolated in a read-only, networkless, secretless container. For native host deployments on Debian Bookworm, **`bubblewrap`** (`0.12.0-1~deb12u1`) provides `bwrap` namespace isolation (verified on host with `bubblewrap 0.13.1` and `ffmpeg n9.1`).
   - **Poppler** is GPLv2/GPLv3. Like FFmpeg, it runs only as a separate program in the `media` container or `bwrap`, and is never linked into `0x0`. What follows about redistributing the `media` image applies to it too; the release collects its source with the others.
   - **FFmpeg GPL/LGPL corresponding-source obligation:** Debian's `ffmpeg` binary package is compiled with optional GPLv2+/GPLv3+/LGPLv2.1+ libraries (such as `libx264`). It is executed solely as an external isolated subprocess in the separate `media` container/process (never linked into the MIT-licensed `0x0` Rust binary). Anyone redistributing a built `media` container image must comply with Debian's `/usr/share/doc/ffmpeg/copyright` and the applicable GPL/LGPL corresponding-source obligations. For released images, `.github/workflows/release.yml` collects the exact Debian corresponding sources of all three images with `packaging/deploy/collect-debian-sources.sh` and publishes them on the GitHub Release before it pushes the public images.
   - The `nsfw` stage installs only **`ca-certificates`** and adds **ONNX Runtime 1.32.0** (MIT), downloaded from its GitHub release and checked by SHA-256; its `LICENSE` and `ThirdPartyNotices.txt` stay in the image under `/usr/share/doc/onnxruntime/`.
   - The NSFW model ([AdamCodd/vit-base-nsfw-detector](https://huggingface.co/AdamCodd/vit-base-nsfw-detector), Apache-2.0) is pinned to one commit and SHA-256 and downloaded at run time. It is not in the repository or in any image.
   - The Compose `clamav` service runs the official `clamav/clamav-debian` image, pinned by digest and unmodified, as its own container. ClamAV is GPLv2: the `0x0` binary only talks to `clamd` over a socket and must never link `libclamav`.
   - Reviewers must audit any addition or change to OS packages or base images for license compatibility, minimal package footprint, and notice obligations.
5. **Secret hygiene:** Never commit `.env` files or credentials, and never expose database URIs or passwords in `argv`, logs, diagnostics, or container layers.

## What `cargo-deny` Does and Does Not Verify

CI runs `cargo-deny` (`0.22.3`) against `deny.toml` to verify resolved `Cargo.lock` advisories, yanked crates, banned wildcards, crate sources (crates.io only), and SPDX license metadata.

`cargo-deny` **cannot** verify:

- **Human provenance or independent authorship** (it does not detect copied or translated logic).
- **npm packages**: `node dashboard/check-licenses.mjs` checks their licences.
- **Non-Rust OS packages or container base images** installed in `Dockerfile` (such as `ca-certificates` and `curl`).
- **Runtime configuration, secret handling, or network/privilege boundaries** (tested separately via Rust tests and `tests/compose.sh`).
- **Upstream manifest accuracy** if a third-party crate misdeclares its SPDX metadata relative to its actual `LICENSE` text.

## `cargo-deny` Version Pin (`0.22.3`)

CI and local gates pin `cargo-deny` `0.22.3` (`cargo install cargo-deny --version 0.22.3 --locked`). Older `0.18.x` releases (such as `0.18.5`) fail to parse current RustSec advisories that use CVSS 4.0 (e.g., `RUSTSEC-2026-0552`, `unsupported CVSS version: 4.0`). Note that in `0.22.3`, `--config` is a top-level flag placed before `check`.

## Dashboard

The staff dashboard is a React and TypeScript program in `dashboard/`. Node.js 24 and Vite build it into `dashboard/dist`, which `build.rs` puts into the `0x0` binary and which is not in Git (only an empty `.gitkeep`).

```bash
cd dashboard
npm ci --ignore-scripts
npm run check   # types and unit tests
npm run build
```

A plain `cargo build` works without these steps and gives a program without a dashboard. Build the pages first to run or test it, and again after changing them.

**Adding or updating a package.** Only React and React DOM run in the browser: no component, state or router library and no CSS framework. Install with an exact version and without install scripts (`npm install --ignore-scripts --save-exact`, with `--save-dev` for a tool), commit the lock file, and run the licence check:

```bash
node dashboard/check-licenses.mjs dashboard/package-lock.json tests/browser/package-lock.json
```

What a page imports is bundled, also if npm calls the package a tool. CI compares the packages named in the built `licenses.txt` with a fixed list (`react`, `react-dom`, `scheduler`), so a new shipped package needs a change there and a review.

## Vendored Frontend Asset: Mermaid

Diagram previews bundle a pinned, self-contained MIT-licensed browser build of `mermaid` (`13.0.0`) under `assets/vendor/mermaid/` so previews make zero remote runtime requests:

- `assets/vendor/mermaid/mermaid.min.js` (SHA-256 recorded in `PROVENANCE.md`; retains embedded third-party MIT/BSD-3-Clause/ISC notices)
- `assets/vendor/mermaid/LICENSE` (verbatim upstream MIT license)
- `assets/vendor/mermaid/PROVENANCE.md` (package version, official npm registry tarball URL, SRI SHA-512, SHA-256 checksums, verification date, and security configuration notes)

Re-verify tracked checksums after any change to `assets/vendor/mermaid/`:

```bash
sha256sum assets/vendor/mermaid/mermaid.min.js assets/vendor/mermaid/LICENSE
```

## Versioning and Releases

Versions follow [Semantic Versioning](https://semver.org/) (`X.Y.Z`, Git tag `vX.Y.Z`):

- `X` (major): breaking changes, such as a removed setting or a changed public URL or API.
- `Y` (minor): new features that keep existing deployments working.
- `Z` (patch): bug, operations and security fixes.
- `X.Y.Z-rc.N`: a release candidate of `X.Y.Z`.

Before 1.0.0 every release is a pre-release, and a minor version may break things.

To release:

1. Set the version everywhere it is written (`Cargo.toml`, `Cargo.lock`, the dashboard's package files, the README warning and the example overlay). This changes files only:

   ```bash
   packaging/deploy/bump-version patch   # or minor, major, or a full version such as 1.0.0-rc.1
   ```

   From a release candidate, always give the next version in full (`1.0.0-rc.2` or `1.0.0`).
2. Review `git diff`, open a pull request and merge it.
3. When CI on `main` has passed for that commit, tag it. The script prints these commands with the version filled in:

   ```bash
   git tag -a vX.Y.Z -m "vX.Y.Z" && git push origin refs/tags/vX.Y.Z
   ```

`.github/workflows/release.yml` then checks the tag, builds the three images, collects their Debian corresponding sources, publishes the GitHub Release and, last, pushes the images. The release notes hold the image names, the license and source notice, and the changelog GitHub generates from the merged pull requests, so give pull requests clear titles. The sources, the package list and `SHA256SUMS` are attached.

Image tags on `ghcr.io`, computed by `packaging/deploy/release-tags.sh`:

| Release | Tags |
| --- | --- |
| `0.y.z` or `X.Y.Z-rc.N` | the exact version only |
| stable, 1.0.0 or later | the exact version, and `X.Y`, `X` and `latest` |

An exact tag is never overwritten. A moving tag only moves forward: releasing `1.0.2` after `1.1.0` moves `1.0`, but not `1` or `latest`. (The tagged commit must still be on `main` with passing CI, so the workflow refuses a tag on a maintenance branch.) "After" goes by the stable `v*` Git tags, so delete the Git tag of a stable version that was never released, or older releases will not move the tags it would hold. Deployments should pin the exact version.

## Local Verification

Run the same checks enforced by `.github/workflows/ci.yml` before submitting changes. The `#[sqlx::test]` suite requires a reachable disposable PostgreSQL 16 instance with privileges to create and drop test databases; supply `DATABASE_URL` only to test commands rather than storing `.env` or exposing it to `clippy`/`build`:

```bash
(cd dashboard && npm ci --ignore-scripts && npm run check && npm run build)
node dashboard/check-licenses.mjs dashboard/package-lock.json tests/browser/package-lock.json
cargo fmt --all -- --check
env -u DATABASE_URL -u DATABASE_URL_FILE cargo clippy --locked --all-targets -- -D warnings
env -u DATABASE_URL -u DATABASE_URL_FILE cargo build --locked
DATABASE_URL=postgresql://fhost@127.0.0.1:5432/fhost cargo test --locked
cargo deny --version
cargo deny --locked check
bash tests/storage-s3.sh
bash tests/media-sandbox.sh
bash tests/nsfw-model.sh
DATABASE_URL=postgresql://fhost@127.0.0.1:5432/fhost bash tests/public-contract.sh
bash tests/compose.sh
bash tests/nsfw-contract.sh
bash tests/staff-contract.sh
bash tests/tui-contract.sh
DATABASE_URL=postgresql://fhost@127.0.0.1:5432/fhost bash tests/maintenance-contract.sh
bash tests/clamd.sh
DATABASE_URL=postgresql://fhost@127.0.0.1:5432/fhost bash tests/scan-contract.sh
npm ci --ignore-scripts --prefix tests/browser
DATABASE_URL=postgresql://fhost@127.0.0.1:5432/fhost npm test --prefix tests/browser
git diff --check main...HEAD
```

`tests/staff-contract.sh` needs Docker, OpenSSL, curl and Python 3, but no `DATABASE_URL`. It builds the runtime image, runs PostgreSQL, two replicas and an Nginx TLS proxy on a private network with random loopback ports and throwaway credentials, drives them with the host-built CLI, and removes only what it created.

`tests/tui-contract.sh` needs what the staff contract needs, and `tmux`. In the same setting, with a media sandbox for previews, it drives `0x0 staff tui` in a `tmux` server of its own. `ZERO_HOST_BIN` names an already built host program for it and for the staff contract.

`tests/maintenance-contract.sh` needs Docker, OpenSSL, curl, Python 3, `psql` and a disposable `DATABASE_URL` whose role may create databases. It checks the units in `packaging/systemd` (with `systemd-analyze verify` when available) and the Compose services, then runs a server, two schedulers and two workers on local and private S3 storage, and kills one worker in the middle of a run.

`tests/clamd.sh` runs the ignored scanner tests against the pinned ClamAV image with `packaging/clamav/clamd.conf`; it needs Docker and Python 3, and no network. `tests/scan-contract.sh` needs what the maintenance contract needs, and access to `database.clamav.net`: it runs two servers, a worker and a real `clamd` on local and private S3 storage. It keeps the signatures in the Docker volume `zero-scan-signatures` (or in the directory `SCAN_SIGNATURES` names), updates them when they are older than a day, and fails if it has none younger than 48 hours. Both need about 1.1 GiB of memory for `clamd` (more while signatures update), so do not run them side by side, or next to `tests/compose.sh`, which starts `clamd` too.

`tests/nsfw-model.sh` builds the `nsfw` image, installs the pinned model and scores generated pictures; it needs Docker and Python 3. It downloads the model (88 MB) unless `NSFW_MODEL_FILE` names a local copy. `tests/compose.sh` takes `NSFW_MODEL_FILE` too: without it, its first `up` downloads the model.

`tests/nsfw-contract.sh` needs Docker with Compose, OpenSSL, curl and Python 3, but no `DATABASE_URL`. It starts the Compose services (server, worker, scorer, `frames` and a throwaway PostgreSQL) in a project of its own with the real model, takes `NSFW_MODEL_FILE` like the two above, uploads generated pictures and a test video, drives the staff CLI from the built image, and removes what it created. It needs an x86-64 or ARM64 Linux host that can run the image's binary (glibc 2.36 or later).

The browser tests run the built `0x0` program, so build the pages and then the program first. The dashboard's tests also need `psql`, OpenSSL and a `DATABASE_URL` whose role may create databases, and Playwright's browsers (`npx --prefix tests/browser playwright install`).

`tests/compose.sh` takes the staff host's Nginx example from the README and runs it as written, so the README must hold exactly one Nginx block with that `server_name`.

`tests/compose.sh` does not depend on the signature download: it expects an upload with the scanner to answer `200`, or `503` while the signatures are not current.

### Storage parity and recovery

With `DATABASE_URL` set to the disposable SQLx test database URL, run:

```bash
cargo test --locked --test storage_contract # local parity
cargo test --locked --test recovery        # lease, cancellation and delayed-deletion races
bash tests/storage-s3.sh                    # same storage contract against private S3
bash tests/storage-s3.sh --memory           # Linux: 16 MiB baseline, then 512 MiB + one-byte overflow
```

The S3 harness needs a local Docker daemon, OpenSSL, and curl with SigV4 support. It runs an Apache-2.0 RustFS fixture by image digest, generates test-only credentials, and removes its own container and volume. It creates a fresh private, never-versioned bucket, installs and verifies an incomplete-multipart abort rule, checks that the configured principal gets `404` (not `403`) for a signed HEAD on a known-absent key, and checks that anonymous GET is denied for an existing key. Do not substitute a real bucket or production database. The S3 tests are explicitly selected: selecting them without the fixture fails rather than skips. The memory run reads peak RSS from each test process, not Cargo or the storage server; its input reuses one 256 KiB buffer.

Verify the negative license policy check (disallowed license must fail with `error[rejected]`):

```bash
(
  set -eu
  test -f deny.toml
  cargo deny check licenses
  scratch=$(mktemp -d)
  trap 'rm -f "$scratch/deny.toml" "$scratch/result"; rmdir "$scratch"' EXIT
  printf '[licenses]\nversion = 2\nallow = []\n' > "$scratch/deny.toml"
  if cargo deny --color never --config "$scratch/deny.toml" check licenses >"$scratch/result" 2>&1; then
    cat "$scratch/result"
    exit 1
  fi
  if ! grep -Fq 'error[rejected]' "$scratch/result"; then
    cat "$scratch/result"
    exit 1
  fi
)
```
