# Vendored Asset Provenance: Mermaid

- **Package:** `mermaid`
- **Version:** `13.0.0`
- **License:** MIT (`LICENSE` copied verbatim from `package/LICENSE`)
- **Download URL:** `https://registry.npmjs.org/mermaid/-/mermaid-13.0.0.tgz`
- **Registry tarball integrity (SRI):** `sha512-0Uk8PJOpT+swi1Pl+tuja0rpeBFNpC8KXNQwFqyBvggxR3ywmM6fA4JJDSJCTjFvPHSjlly7dsuedjHZR4GGIQ==`
- **Extracted file:** `package/dist/mermaid.min.js` → `assets/vendor/mermaid/mermaid.min.js` (2,661,855 bytes)
- **Verification date:** `2026-12-23`

## SHA-256 Checksums

- `mermaid.min.js`: `bf855332d909c8a5ec994c173e012110dea009ff1fc5d562cd736a76d4971bc5`
- `LICENSE`: `15df3015b013b1cf80d70fcc108c59d5acb281dac7571379dc45c4e4e5be4aaf`

## Embedded Third-Party Notices

`mermaid.min.js` is self-contained (zero dynamic chunk imports, zero remote runtime dependencies, no `sourceMappingURL`). Its leading legal comment preserves the full notices for bundled re-implementations/ports, all under MIT, BSD-3-Clause, or ISC licenses:

- `d3-sankey` (BSD-3-Clause)
- `d3-array` (BSD-3-Clause)
- `d3-shape` (BSD-3-Clause)
- `d3-hierarchy` (ISC)
- `d3-format` (ISC)
- `venn.js` (MIT)
- `fmin` (BSD-3-Clause)
- `zenuml-core` (MIT)
- `@braintree/sanitize-url` (MIT)
- `mermaid-ascii` (MIT)

## Security Configuration Note

In Mermaid `13.0.0`, the legacy `securityLevel: 'sandbox'` option is deprecated and downgraded to `'strict'`. 0x0.rs enforces containment at the browser boundary using an opaque-origin `<iframe sandbox="allow-scripts">` with a dedicated strict CSP (`default-src 'none'`, `img-src 'none'`, `font-src 'none'`, `connect-src 'none'`, `object-src 'none'`, `form-action 'none'`, `base-uri 'none'`), and additionally configures Mermaid `13.0.0` with `securityLevel: 'stricter'` (`linkSchemes: []`, `imageLabels: false`, `htmlLabels: false`, `suppressErrorRendering: true`) plus frame-side SVG sanitization. User-supplied `%%{...}%%` directives and YAML frontmatter are rejected before rendering so they cannot override security settings.

## Re-verify

```bash
sha256sum assets/vendor/mermaid/mermaid.min.js assets/vendor/mermaid/LICENSE
```
