# Roadmap

This page says where 0x0.rs is going, what is still open, and what we do not plan to build. It has no dates: a release ships when its exit condition is met.

| Status | Meaning |
| --- | --- |
| **Planned** | Agreed. It will be built. |
| **Under consideration** | Worth discussing. Not agreed, and not promised. |
| **On demand** | Agreed in principle, but it waits until operators or users need it. |

## Up to v1.0

| Version | Content | Done when |
| --- | --- | --- |
| v0.7 | Full-screen terminal interface for staff (`0x0 staff tui`), with safe previews, lists of flagged, unchecked and blocked files, a reviewed mark and server status; ARM64 tests in CI | Sign-in, instant revocation, CSRF protection, safe previews, audit and redaction are tested on a separate staff host; the test suite passes on ARM64 |
| v0.7.1 | Web dashboard for staff on the same API, on phone and computer, with every screen and action of the terminal interface and the same previews, shown larger | Everything staff review can be done in a browser on the staff host, with previews blurred until asked for |
| v0.8 | Uploading from a URL with a scoped API token (`FETCH_*`); safe drain/restarts and tests with several replicas; protected Prometheus `/metrics`; `PUBLIC_UI=false` by default | Every redirect is checked against the address rules, limits are shared, and shutdown loses no returned link; metrics are reachable only on internal or staff listeners with a bearer token |
| v0.9 | Importing a copy of an existing Dockerized 0x0 installation, to local storage or S3 | A rehearsed import handles duplicates, missing files and conflicting types, and repeating it never makes a blocked file public again |
| v0.10 | Short links `/<type>/<code>` with previews for chat applications, and PDFs in the browser's own viewer | A short link shows the right picture and details in WhatsApp and Discord, leads to the long link at once, and ends with it |
| v0.11 | Staff tools: file types and mismatches in the lists, search by name as you type, larger previews, and real pictures in terminals that can show them | Staff find any file from part of its name in both interfaces, and a terminal without pictures loses nothing |
| v1.0-rc | Release rehearsal | The import rehearsal, security, licences and recovery documents are verified; memory and speed are measured on x86-64 and ARM64 hardware |
| v1.0 | Stable release | Signed artifacts, SBOMs, and native and Docker tests pass on x86-64 and ARM64 |

## After v1.0

### Planned

- **NSFW checks for more video formats**, such as MKV, AVI, MOV and Ogg video. Each format needs:
  - its own checks for hidden or damaged content, as MP4 has;
  - a review of the added decoding risk;
  - tests that use only harmless generated files.

  Until then these files are accepted and marked as "not checked", in `reject` too.

### On demand

- **Resumable uploads**, for large files on unreliable connections.
- **Distribution packages**, such as `.deb`.

### Under consideration

These are grouped by theme. The first item in each group is the one we would discuss first.

**Safety and moderation**

- **Abuse reports:** a public contact and report page that feeds a queue for staff. It needs protection against spam, and rules for how long a reporter's details are kept.
- **Operator text** on the home page and on the page for blocked files, such as terms and an abuse contact.
- **Review of refused uploads:** keep the bytes of a refused upload for a while, so that staff can look before they release it. Today they are deleted at once, and a release (`allow` or `recheck`) only lets the next upload through.
- **Block lists:** import SHA-256 lists of files to refuse. Matches are exact only.
- **Matching against databases of known child abuse material**, through a recognised service. It needs legal advice before any code, and it would send data to a third party.
- **Ignored malware signatures:** an audited list for known false alarms.
- **Upload rules by file type**, for operators who fight abuse of one format.
- **NSFW checks for AVIF and HEIC pictures**, with the same requirements as for video formats.
- **Colour profiles in the NSFW check:** judge pictures as browsers show them.
- **Archive listings for staff**, read inside the sandbox.

**Control for uploaders**

Identical uploads share one link today. The first three items therefore need links that are not shared.

- **Deletion tokens:** the uploader can delete their own upload without an account.
- **Shorter expiry**, chosen at upload.
- **Password-protected links.**
- **Removal of picture metadata**, such as location. It changes the file, and so its digest.

**Uploading and previews**

- **Private instances:** uploads only with a token.
- **Several files at once and QR codes** on the upload page.
- **Ready-made client settings**, such as a ShareX profile and shell helpers.
- **Better link previews** for videos shared in chat applications.
- **Pictures over 40 megapixels:** a setting for the limit, so that large phone pictures get previews and NSFW checks. It needs more memory for the decoder.

**Operations**

- **Safer restores:** restoring an old backup keeps the blocks and deletions that staff made after it.
- **A second factor for staff**, such as one-time codes or passkeys.
- **Fair use of the checks:** no single client can occupy every malware scan or NSFW check slot of a server.
- **Keep expired link records for good**, as an option next to `MAINTENANCE_EXPIRED_LINK_DAYS`.
- **Moving an old server over**, with a switch of its address and a way back. The [importer](README.md#importing-from-0x0-dockerized) only copies, and the two servers stay separate.

**Reach**

- **Accessibility review** against WCAG, and translations.
- **Import from an upstream 0x0 installation.**

## Known limitations

- All uploads on a server share four malware scan slots, and in `reject` a limited number of NSFW check slots. Files that are slow to check can delay others.
- ARM64 is tested in CI but not supported until v1.0; some contract and browser tests run on x86-64 only ([details](README.md#arm64)).
- The NSFW check looks at samples of a video or animation, so it can miss a short scene. Transparent pictures are scored on white and on black.
- The staff dashboard is not tested in Safari, on real phones or with screen readers.
- The upload page does not yet link its hints to its fields for screen readers.

See also the limits in the [README](README.md#v011-limits).

## Out of scope for v1.0

We will not accept these before v1.0: uploader accounts, deletion tokens, browser upload history, generic short URLs, importing an upstream 0x0 database, custom staff roles, replication across regions, and native Windows or macOS builds.

Some of these are under consideration for later, as listed above.

These do not fit the project, before or after v1.0:

- **End-to-end encryption**, because the server could no longer check or preview files.
- **One-time links and download limits**, because link previews and partial downloads would use them up, and every download would need a database write.
- **Albums and file requests**, because they need accounts and ownership.

0x0.rs will also not require Redis, Kubernetes, a Python runtime or an external identity provider.

## Contributing to the roadmap

- **To propose something**, open an issue. Describe the problem, who has it, and what happens today, before the solution.
- **To work on an item**, say so in its issue first, so that we can agree on the scope. Items under consideration need that agreement before any code.
- **For anything that opens uploaded files, blocks or deletes content, or changes the database**, include the risks and how you will test them.
- **Report security problems, and ways around the malware or NSFW checks, privately**, as [SECURITY.md](SECURITY.md) describes.

[CONTRIBUTING.md](CONTRIBUTING.md) has the rules on authorship, licences and tests.
