mod support;

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use sqlx::PgPool;
use support::catalog;
use tokio::io::{AsyncSeekExt, SeekFrom};
use zero_host::{
    catalog::{
        ByteClass, ByteKind, CanonicalName, Catalog, Error, FileFacts, InspectError, Limits,
        MediaFacts, inspect_file,
    },
    names::{NameError, canonicalize},
    retention::Retention,
};

const FIXED: Retention = Retention::Fixed { days: 1 };

fn facts(kind: ByteKind, class: ByteClass) -> FileFacts {
    FileFacts {
        kind,
        class,
        revision: Some(1),
        media: None,
    }
}

async fn stage_bytes(catalog: &Catalog, data: &[u8]) -> zero_host::catalog::Staged {
    catalog
        .stage(stream::iter([Ok(Bytes::copy_from_slice(data))]).boxed())
        .await
        .unwrap()
}

async fn stage_chunks(catalog: &Catalog, chunks: Vec<Vec<u8>>) -> zero_host::catalog::Staged {
    catalog
        .stage(stream::iter(chunks.into_iter().map(|c| Ok(Bytes::from(c)))).boxed())
        .await
        .unwrap()
}

/// Build an inert Windows PE fixture with `PE\0\0` at `e_lfanew`.
fn make_pe(e_lfanew: u32) -> Vec<u8> {
    let total = (e_lfanew as usize) + 8;
    let mut buf = vec![0u8; total];
    buf[0] = b'M';
    buf[1] = b'Z';
    buf[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
    buf[e_lfanew as usize..e_lfanew as usize + 4].copy_from_slice(b"PE\0\0");
    buf
}

/// Build a single-entry inert ZIP archive with no compression (stored).
fn make_zip(entries: &[(&[u8], &[u8], &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();

    for (name, extra, payload) in entries {
        let local_offset = out.len() as u32;
        // Local file header
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // compression (stored)
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc32 (inert)
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // comp size
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // uncomp size
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(extra);
        out.extend_from_slice(payload);

        // Central directory header
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
        cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&0u16.to_le_bytes()); // flags
        cd.extend_from_slice(&0u16.to_le_bytes()); // compression
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
        cd.extend_from_slice(&0u32.to_le_bytes()); // crc32
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk number
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        cd.extend_from_slice(&local_offset.to_le_bytes());
        cd.extend_from_slice(name);
        cd.extend_from_slice(extra);
    }

    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);

    // EOCD
    let count = entries.len() as u16;
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

#[test]
fn name_matrix() {
    let text = facts(ByteKind::Text, ByteClass::Text);
    let bin = facts(ByteKind::Binary, ByteClass::Binary);

    // Missing, empty, stdin fallback -> "file" + inferred extension
    for raw in [None, Some(b"".as_slice()), Some(b"-".as_slice())] {
        let name = canonicalize(raw, &text).unwrap();
        assert_eq!(name.basename(), "file.txt");
        assert_eq!(name.extension(), ".txt");

        let name = canonicalize(raw, &bin).unwrap();
        assert_eq!(name.basename(), "file.bin");
        assert_eq!(name.extension(), ".bin");
    }

    // Extension inference matrix
    for (class, kind, expected_ext) in [
        (ByteClass::Format("jpeg".into()), ByteKind::Binary, ".jpg"),
        (ByteClass::Format("png".into()), ByteKind::Binary, ".png"),
        (ByteClass::Format("gif".into()), ByteKind::Binary, ".gif"),
        (ByteClass::Format("webp".into()), ByteKind::Binary, ".webp"),
        (ByteClass::Format("mp4".into()), ByteKind::Binary, ".mp4"),
        (ByteClass::Format("webm".into()), ByteKind::Binary, ".webm"),
        (ByteClass::Format("pdf".into()), ByteKind::Binary, ".pdf"),
        (ByteClass::Text, ByteKind::Text, ".txt"),
        (ByteClass::Binary, ByteKind::Binary, ".bin"),
        (ByteClass::Format("zip".into()), ByteKind::Binary, ".bin"),
        (ByteClass::Format("html".into()), ByteKind::Text, ".txt"),
        (ByteClass::Format("svg".into()), ByteKind::Text, ".txt"),
        (ByteClass::Format("xml".into()), ByteKind::Text, ".txt"),
    ] {
        let name = canonicalize(Some(b"note"), &facts(kind, class)).unwrap();
        assert_eq!(name.extension(), expected_ext);
        assert_eq!(name.basename(), format!("note{expected_ext}"));
    }

    // Forward slash, backslash, mixed separators
    for (raw, expected_base, expected_ext) in [
        (b"dir/sub/Report.PDF".as_slice(), "Report.PDF", ".PDF"),
        (b"C:\\Users\\a\\Pic.PnG".as_slice(), "Pic.PnG", ".PnG"),
        (b"dir/sub\\Mix.txt".as_slice(), "Mix.txt", ".txt"),
    ] {
        let name = canonicalize(Some(raw), &bin).unwrap();
        assert_eq!(name.basename(), expected_base);
        assert_eq!(name.extension(), expected_ext);
    }

    // Decomposed Unicode -> NFC, preserving case
    let nfd = "Cafe\u{0301}.TXT";
    let name = canonicalize(Some(nfd.as_bytes()), &text).unwrap();
    assert_eq!(name.basename(), "Caf\u{00E9}.TXT");
    assert_eq!(name.extension(), ".TXT");

    // Leading dot does NOT count as a suffix
    let dotfile = canonicalize(Some(b".profile"), &text).unwrap();
    assert_eq!(dotfile.basename(), ".profile.txt");
    assert_eq!(dotfile.extension(), ".txt");

    let dot_compound = canonicalize(Some(b".Tar.GZ"), &bin).unwrap();
    assert_eq!(dot_compound.basename(), ".Tar.GZ");
    assert_eq!(dot_compound.extension(), ".GZ");

    // Compound suffixes up to 9 bytes vs >9 bytes
    let tar_gz = canonicalize(Some(b"archive.Tar.GZ"), &bin).unwrap();
    assert_eq!(tar_gz.basename(), "archive.Tar.GZ");
    assert_eq!(tar_gz.extension(), ".Tar.GZ");

    let exact_9 = canonicalize(Some(b"a.ab.cdefg"), &bin).unwrap();
    assert_eq!(exact_9.extension(), ".ab.cdefg");

    let over_9_two = canonicalize(Some(b"a.abcd.efgh"), &bin).unwrap();
    assert_eq!(over_9_two.basename(), "a.abcd.efgh");
    assert_eq!(over_9_two.extension(), ".efgh");

    let single_9 = canonicalize(Some(b"a.abcdefgh"), &bin).unwrap();
    assert_eq!(single_9.extension(), ".abcdefgh");

    // Invalid final components & UTF-8 & controls & bidi marks
    for invalid in [
        [0xFFu8, 0xFE].as_slice(),
        b"bad\x80.txt",
        b".",
        b"..",
        b"dir/.",
        b"dir/..",
        b"dir/",
        b"dir\\",
        b"/",
        b"a\0b.txt",
        b"a\nb.txt",
        b"a\rb.txt",
        b"a\x1fb.txt",
        b"a\x7fb.txt",
        "a\u{0085}b.txt".as_bytes(),
        "a\u{061C}b.txt".as_bytes(),
        "a\u{200E}b.txt".as_bytes(),
        "a\u{200F}b.txt".as_bytes(),
        "a\u{202A}b.txt".as_bytes(),
        "a\u{202E}txt.exe".as_bytes(),
        "a\u{2066}b.txt".as_bytes(),
        "a\u{2069}b.txt".as_bytes(),
        b"foo.",
        b".hidden.",
        b"foo.abcdefghi",
        "foo.t\u{00E9}t".as_bytes(),
        b"foo.a-b",
        b"foo.a b",
    ] {
        assert_eq!(
            canonicalize(Some(invalid), &text).err(),
            Some(NameError::Invalid),
            "expected Invalid for {invalid:?}"
        );
    }

    // Prohibited final extensions (case-insensitive)
    for prohibited in [
        b"run.exe".as_slice(),
        b"RUN.EXE",
        b"dir/a.tar.Exe",
        b"Main.class",
        b"Main.CLASS",
        b"app.jar",
        b"app.tar.JaR",
    ] {
        assert_eq!(
            canonicalize(Some(prohibited), &bin).err(),
            Some(NameError::Prohibited),
            "expected Prohibited for {prohibited:?}"
        );
    }

    // 255 / 256 byte boundary AFTER extension inference
    let stem_251 = "a".repeat(251);
    let ok_255 = canonicalize(Some(stem_251.as_bytes()), &text).unwrap();
    assert_eq!(ok_255.basename().len(), 255);
    assert!(ok_255.basename().ends_with(".txt"));

    let stem_252 = "a".repeat(252);
    assert_eq!(
        canonicalize(Some(stem_252.as_bytes()), &text).err(),
        Some(NameError::Invalid)
    );

    // 255 / 256 after NFC normalization (decomposed is longer before NFC!)
    let decomposed_ok = format!("{}{}", "e\u{0301}".repeat(100), "a".repeat(51)); // NFC = 251 bytes + ".txt" = 255
    let ok_nfc = canonicalize(Some(decomposed_ok.as_bytes()), &text).unwrap();
    assert_eq!(ok_nfc.basename().len(), 255);
}

#[sqlx::test]
async fn type_matrix(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());

    // Windows PE inside head
    let pe_small = make_pe(0x80);
    let s = stage_bytes(&catalog, &pe_small).await;
    assert_eq!(
        catalog.inspect(&s).await.err(),
        Some(InspectError::Prohibited)
    );

    // Windows PE beyond 64 KiB head (seekable scratch path)
    let pe_large = make_pe(70_000);
    let s = stage_bytes(&catalog, &pe_large).await;
    assert_eq!(
        catalog.inspect(&s).await.err(),
        Some(InspectError::Prohibited)
    );

    // Tiny text starting with "MZ" without valid PE header is NOT a PE
    let s = stage_bytes(&catalog, b"MZ hello world\n").await;
    let f = catalog.inspect(&s).await.unwrap();
    assert_eq!(f.kind, ByteKind::Text);
    assert_eq!(f.class, ByteClass::Text);
    assert_eq!(f.revision, Some(1));
    assert_eq!(f.media, None);

    // Java class file (0xCAFEBABE + major version 52 = Java 8, 65 = Java 21)
    for major in [45u16, 52, 65] {
        let mut class_bytes = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00];
        class_bytes.extend_from_slice(&major.to_be_bytes());
        class_bytes.extend_from_slice(&[0u8; 8]);
        let s = stage_bytes(&catalog, &class_bytes).await;
        assert_eq!(
            catalog.inspect(&s).await.err(),
            Some(InspectError::Prohibited)
        );
    }

    // Mach-O universal fat binary header (nfat_arch = 2) is NOT a Java class
    let macho = [
        0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
    ];
    let s = stage_bytes(&catalog, &macho).await;
    let f = catalog.inspect(&s).await.unwrap();
    assert_eq!(f.class, ByteClass::Binary);

    // JAR detected via .class entry, META-INF/MANIFEST.MF, and 0xCAFE extra header
    let jar_class = make_zip(&[(b"pkg/Main.CLASS", b"", b"inert")]);
    let s = stage_bytes(&catalog, &jar_class).await;
    assert_eq!(
        catalog.inspect(&s).await.err(),
        Some(InspectError::Prohibited)
    );

    let jar_manifest = make_zip(&[(b"meta-inf/manifest.mf", b"", b"Manifest-Version: 1.0\r\n")]);
    let s = stage_bytes(&catalog, &jar_manifest).await;
    assert_eq!(
        catalog.inspect(&s).await.err(),
        Some(InspectError::Prohibited)
    );

    let jar_extra = make_zip(&[(b"hello.txt", &[0xFE, 0xCA, 0x00, 0x00], b"hi")]);
    let s = stage_bytes(&catalog, &jar_extra).await;
    assert_eq!(
        catalog.inspect(&s).await.err(),
        Some(InspectError::Prohibited)
    );

    // Redundant path segments in JAR entry names must still be rejected.
    for evasive_entry in [
        b"META-INF//MANIFEST.MF".as_slice(),
        b"META-INF/./MANIFEST.MF",
        b"x/../META-INF/MANIFEST.MF",
        b"META-INF\\.\\MANIFEST.MF",
        b"../META-INF/MANIFEST.MF",
        b"x/../pkg/Main.CLASS",
    ] {
        let jar = make_zip(&[(evasive_entry, b"", b"inert")]);
        let s = stage_bytes(&catalog, &jar).await;
        assert_eq!(
            catalog.inspect(&s).await.err(),
            Some(InspectError::Prohibited),
            "expected Prohibited for JAR entry {evasive_entry:?}"
        );
    }

    // Ordinary ZIP (empty and non-empty, including small multi-chunk delivery)
    let empty_zip = make_zip(&[]);
    let s = stage_bytes(&catalog, &empty_zip).await;
    let f = catalog.inspect(&s).await.unwrap();
    assert_eq!(f.kind, ByteKind::Binary);
    assert_eq!(f.class, ByteClass::Format("zip".into()));
    assert_eq!(f.media, None);

    let plain_zip = make_zip(&[(b"notes/hello.txt", b"", b"hello world")]);
    let zip_chunks: Vec<Vec<u8>> = plain_zip.chunks(16).map(|c| c.to_vec()).collect();
    let s = stage_chunks(&catalog, zip_chunks).await;
    let f = catalog.inspect(&s).await.unwrap();
    assert_eq!(f.kind, ByteKind::Binary);
    assert_eq!(f.class, ByteClass::Format("zip".into()));
    assert_eq!(f.media, None);

    // Text split across chunk boundaries inside multi-byte UTF-8 (2-, 3-, and 4-byte)
    let utf8_text = "héllo 世界 🚀\n";
    let byte_chunks: Vec<Vec<u8>> = utf8_text.as_bytes().iter().map(|&b| vec![b]).collect();
    let s = stage_chunks(&catalog, byte_chunks).await;
    let f = catalog.inspect(&s).await.unwrap();
    assert_eq!(f.kind, ByteKind::Text);
    assert_eq!(f.class, ByteClass::Text);
    assert_eq!(f.media, None);

    // Split where completing a 2-byte char and starting a 3-byte char land in the same 3-byte chunk.
    let s = stage_chunks(
        &catalog,
        vec![vec![0xC3], vec![0xA9, 0xE2, 0x82], vec![0xAC]],
    )
    .await;
    let f = catalog.inspect(&s).await.unwrap();
    assert_eq!(f.kind, ByteKind::Text);
    assert_eq!(f.class, ByteClass::Text);
    assert_eq!(f.media, None);

    // Markup: HTML, SVG, XML
    let cases: &[(&[u8], ByteKind, &str)] = &[
        (
            b"<!DOCTYPE html><html><body>hi</body></html>",
            ByteKind::Text,
            "html",
        ),
        (b"  <script>console.log(1)</script>", ByteKind::Text, "html"),
        (
            b"<!-- x --><script>alert(1)</script>",
            ByteKind::Text,
            "html",
        ),
        (b"<!DOCTYPE\n  html><html></html>", ByteKind::Text, "html"),
        (
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>",
            ByteKind::Text,
            "svg",
        ),
        (
            b"<!-- note -->\n<!DOCTYPE\r\n  svg><svg></svg>",
            ByteKind::Text,
            "svg",
        ),
        (b"<?xml version=\"1.0\"?><svg></svg>", ByteKind::Text, "svg"),
        (
            b"<?xml version=\"1.0\"?><!DOCTYPE\n  svg><svg/>",
            ByteKind::Text,
            "svg",
        ),
        (b"<?xml version=\"1.0\"?><root/>", ByteKind::Text, "xml"),
        (
            b"<?xml-stylesheet type=\"text/xsl\" href=\"style.xsl\"?><root/>",
            ByteKind::Text,
            "xml",
        ),
        (b"%PDF-1.7\n%inert\n", ByteKind::Binary, "pdf"),
        // Image signatures with invalid bodies -> format token recorded, NO media dimensions
        (
            &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x01, 0x02],
            ByteKind::Binary,
            "jpeg",
        ),
        (
            &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00],
            ByteKind::Binary,
            "png",
        ),
        (b"GIF89a\x00\x00bad", ByteKind::Binary, "gif"),
        (b"RIFF\x10\x00\x00\x00WEBPbad!", ByteKind::Binary, "webp"),
        // Video container signatures with invalid bodies
        (
            b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isom",
            ByteKind::Binary,
            "mp4",
        ),
        (
            &[
                0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x82, 0x84, b'w', b'e', b'b', b'm',
            ],
            ByteKind::Binary,
            "webm",
        ),
    ];
    for &(payload, expected_kind, expected_format) in cases {
        let s = stage_bytes(&catalog, payload).await;
        let f = catalog.inspect(&s).await.unwrap();
        assert_eq!(f.kind, expected_kind, "format {expected_format}");
        assert_eq!(f.class, ByteClass::Format(expected_format.into()));
        assert_eq!(f.revision, Some(1));
        assert_eq!(f.media, None);
    }

    // Binary bytes (NUL and invalid UTF-8)
    let s = stage_bytes(&catalog, &[0x00, 0x01, 0xFF, 0xFE, 0x80]).await;
    let f = catalog.inspect(&s).await.unwrap();
    assert_eq!(f.kind, ByteKind::Binary);
    assert_eq!(f.class, ByteClass::Binary);
    assert_eq!(f.media, None);

    // Caller filename extension / MIME does not change byte verdict
    let png_sig = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01];
    let s = stage_bytes(&catalog, &png_sig).await;
    let f = catalog.inspect(&s).await.unwrap();
    let as_txt = canonicalize(Some(b"pretend.txt"), &f).unwrap();
    assert_eq!(as_txt.extension(), ".txt");
    let link = catalog
        .publish_inspected(s, as_txt, f.clone(), FIXED)
        .await
        .unwrap();
    let resolved = catalog
        .resolve(&format!("{}{}", link.id, link.extension))
        .await
        .unwrap();
    assert_eq!(resolved.facts.class, ByteClass::Format("png".into()));
    assert_eq!(resolved.facts.media, None);
}

#[sqlx::test]
async fn dedup_shares_byte_facts_not_presentation_permission(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let payload = b"<!DOCTYPE html><p>inert</p>";

    let s1 = stage_bytes(&catalog, payload).await;
    let f1 = catalog.inspect(&s1).await.unwrap();
    let n1 = canonicalize(Some(b"page.html"), &f1).unwrap();
    let l1 = catalog
        .publish_inspected(s1, n1, f1.clone(), FIXED)
        .await
        .unwrap();

    let s2 = stage_bytes(&catalog, payload).await;
    let f2 = catalog.inspect(&s2).await.unwrap();
    assert_eq!(f1, f2);
    let n2 = canonicalize(Some(b"notes.txt"), &f2).unwrap();
    let l2 = catalog
        .publish_inspected(s2, n2, f2.clone(), FIXED)
        .await
        .unwrap();

    assert_ne!(l1.id, l2.id);
    let r1 = catalog
        .resolve(&format!("{}{}", l1.id, l1.extension))
        .await
        .unwrap();
    let r2 = catalog
        .resolve(&format!("{}{}", l2.id, l2.extension))
        .await
        .unwrap();
    assert_eq!(r1.facts, r2.facts);
    assert_eq!(r1.canonical_name, "page.html");
    assert_eq!(r2.canonical_name, "notes.txt");

    // Uninspected / mismatched facts rejected by publish_inspected
    let s3 = stage_bytes(&catalog, b"plain text").await;
    let forged = facts(ByteKind::Text, ByteClass::Text);
    let n3 = canonicalize(Some(b"plain.txt"), &forged).unwrap();
    assert_eq!(
        catalog.publish_inspected(s3, n3, forged, FIXED).await.err(),
        Some(Error::Input)
    );

    // Prohibited extension rejected as defense in depth
    let s4 = stage_bytes(&catalog, b"plain text").await;
    let f4 = catalog.inspect(&s4).await.unwrap();
    assert_eq!(
        catalog
            .publish_inspected(s4, CanonicalName::new("evil.exe", ".exe"), f4, FIXED)
            .await
            .err(),
        Some(Error::Input)
    );

    // Legacy facts rejected by publish_inspected
    let s5 = stage_bytes(&catalog, b"plain text").await;
    let n5 = canonicalize(Some(b"plain.txt"), &FileFacts::legacy(ByteKind::Text)).unwrap();
    assert_eq!(
        catalog
            .publish_inspected(s5, n5, FileFacts::legacy(ByteKind::Text), FIXED)
            .await
            .err(),
        Some(Error::Input)
    );
}

#[sqlx::test]
async fn oversized_zip_metadata_fails_closed(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());

    // EOCD claiming 100 MiB Central Directory
    let mut oversized_cd = Vec::new();
    oversized_cd.extend_from_slice(b"PK\x03\x04");
    oversized_cd.extend_from_slice(&[0u8; 26]);
    oversized_cd.extend_from_slice(b"PK\x05\x06");
    oversized_cd.extend_from_slice(&0u16.to_le_bytes()); // disk
    oversized_cd.extend_from_slice(&0u16.to_le_bytes()); // cd disk
    oversized_cd.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
    oversized_cd.extend_from_slice(&1u16.to_le_bytes()); // total entries
    oversized_cd.extend_from_slice(&(100u32 * 1024 * 1024).to_le_bytes()); // 100 MiB CD
    oversized_cd.extend_from_slice(&0u32.to_le_bytes()); // cd offset
    oversized_cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
    let s = stage_bytes(&catalog, &oversized_cd).await;
    assert_eq!(
        catalog.inspect(&s).await.err(),
        Some(InspectError::Unavailable)
    );

    // Truncated ZIP without EOCD fails closed
    let s = stage_bytes(&catalog, b"PK\x03\x04truncated").await;
    assert_eq!(
        catalog.inspect(&s).await.err(),
        Some(InspectError::Unavailable)
    );

    // ZIP64 claiming u64::MAX CD size fails closed without allocation
    let mut zip64 = Vec::new();
    zip64.extend_from_slice(b"PK\x03\x04");
    zip64.extend_from_slice(&[0u8; 26]);
    let z64_offset = zip64.len() as u64;
    zip64.extend_from_slice(b"PK\x06\x06");
    zip64.extend_from_slice(&44u64.to_le_bytes()); // record size
    zip64.extend_from_slice(&45u16.to_le_bytes()); // version made by
    zip64.extend_from_slice(&45u16.to_le_bytes()); // version needed
    zip64.extend_from_slice(&0u32.to_le_bytes()); // disk
    zip64.extend_from_slice(&0u32.to_le_bytes()); // cd disk
    zip64.extend_from_slice(&1u64.to_le_bytes()); // entries on disk
    zip64.extend_from_slice(&1u64.to_le_bytes()); // total entries
    zip64.extend_from_slice(&u64::MAX.to_le_bytes()); // absurd CD size
    zip64.extend_from_slice(&0u64.to_le_bytes()); // cd offset
    // ZIP64 locator
    zip64.extend_from_slice(b"PK\x06\x07");
    zip64.extend_from_slice(&0u32.to_le_bytes()); // disk
    zip64.extend_from_slice(&z64_offset.to_le_bytes());
    zip64.extend_from_slice(&1u32.to_le_bytes()); // total disks
    // EOCD pointing to ZIP64
    zip64.extend_from_slice(b"PK\x05\x06");
    zip64.extend_from_slice(&0u16.to_le_bytes());
    zip64.extend_from_slice(&0u16.to_le_bytes());
    zip64.extend_from_slice(&0xFFFFu16.to_le_bytes());
    zip64.extend_from_slice(&0xFFFFu16.to_le_bytes());
    zip64.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes());
    zip64.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes());
    zip64.extend_from_slice(&0u16.to_le_bytes());
    let s = stage_bytes(&catalog, &zip64).await;
    assert_eq!(
        catalog.inspect(&s).await.err(),
        Some(InspectError::Unavailable)
    );

    // Wrong-catalog staged handle fails closed as Unavailable
    let (_other_root, other) = support::catalog(&pool, Limits::default());
    let s = stage_bytes(&catalog, b"hello").await;
    assert_eq!(
        other.inspect(&s).await.err(),
        Some(InspectError::Unavailable)
    );
}

/// A bitmap whose file size, reserved field and pixel offset are junk: browsers ignore
/// the first two and repair the third, so only the size of the DIB header counts.
fn bmp(dib_header: u32) -> Vec<u8> {
    let mut data = b"BM\xff\xff\xff\xff\xfe\xfe\xfe\xfe\x01\0\0\0".to_vec();
    data.extend_from_slice(&dib_header.to_le_bytes());
    data.resize(70, 0);
    data
}

/// An icon (`kind` 1) or cursor (2) of `count` images: a junk first directory entry, one
/// naming `offset`, and `image` there.
fn ico(kind: u8, count: u16, offset: u32, image: &[u8]) -> Vec<u8> {
    let mut data = vec![0, 0, kind, 0];
    data.extend_from_slice(&count.to_le_bytes());
    data.resize(6 + 32, 0);
    data[6 + 16 + 12..].copy_from_slice(&offset.to_le_bytes());
    data.resize(data.len().max(offset as usize), 0);
    data.extend_from_slice(image);
    data
}

/// The header of a top-level MP4 box.
fn atom(size: u32, kind: &[u8; 4]) -> Vec<u8> {
    [&size.to_be_bytes()[..], kind].concat()
}

/// An unknown box of `size` bytes with a movie box after it.
fn behind(size: u32) -> Vec<u8> {
    let mut data = atom(size, b"abcd");
    data.resize(size as usize, 0);
    data.extend(atom(8, b"moov"));
    data
}

#[sqlx::test]
async fn pictures_and_videos_without_a_format_of_their_own_are_named(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let ftyp = |brand: &str| format!("\0\0\0\x18ftyp{brand}\0\0\0\0mif1").into_bytes();
    let png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR";
    let dib = 40u32.to_le_bytes();
    let mut long_directory = ico(1, 5000, 38, &[]);
    long_directory.resize(90_000, 0);

    let mut cases: Vec<(&str, Vec<u8>)> = ["iso8", "avif", "heic", "qt  "]
        .map(|brand| ("ftyp", ftyp(brand)))
        .to_vec();
    cases.extend([
        ("ebml", b"\x1a\x45\xdf\xa3\x9f\x42\x82\x88matroska".to_vec()),
        ("bmp", bmp(12)),
        ("bmp", bmp(40)),
        ("bmp", bmp(64)),
        ("bmp", bmp(124)),
        ("ico", ico(1, 2, 38, &dib)),
        ("ico", ico(2, 2, 38, png)),
        // Past what is read: taken for one.
        ("ico", ico(1, 2, 70_000, png)),
        ("ico", long_directory),
        ("tiff", b"II*\0\x08\0\0\0".to_vec()),
        ("tiff", b"MM\0*\0\0\0\x08".to_vec()),
        ("tiff", b"II+\0\x08\0\0\0".to_vec()),
        ("tiff", b"MM\0+\0\x08\0\0".to_vec()),
        ("jxl", b"\xff\x0a\xfa\x1f\x01".to_vec()),
        (
            "jxl",
            b"\0\0\0\x0cJXL \r\n\x87\x0a\0\0\0\x14ftypjxl ".to_vec(),
        ),
    ]);
    // QuickTime and MP4 players do not need `ftyp` to come first.
    for first in [
        b"moov", b"mdat", b"pnot", b"udta", b"ediw", b"wide", b"free", b"junk", b"pict", b"skip",
        b"uuid", b"prfl",
    ] {
        cases.push(("ftyp", atom(8, first)));
    }
    // Found by walking: after other boxes, and after a box with a 64-bit size.
    cases.push((
        "ftyp",
        [atom(16, b"abcd"), vec![0; 8], atom(8, b"moov")].concat(),
    ));
    let mut large = atom(1, b"abcd");
    large.extend_from_slice(&24u64.to_be_bytes());
    large.resize(24, 0);
    large.extend(atom(8, b"ftyp"));
    cases.push(("ftyp", large));
    // A size that says "to the end of the file" does not hide the box's own type.
    cases.push(("ftyp", atom(0, b"mdat")));
    for (token, data) in cases {
        let staged = stage_bytes(&catalog, &data).await;
        let found = catalog.inspect(&staged).await.unwrap();
        assert_eq!(found.class, ByteClass::Format(token.into()), "{data:?}");
        assert_eq!(found.kind, ByteKind::Binary, "{token}");
        // No name or serving of their own.
        let name = canonicalize(Some(b"note"), &found).unwrap();
        assert_eq!(name.extension(), ".bin", "{token}");
    }
}

#[sqlx::test]
async fn text_and_other_binaries_are_not_taken_for_pictures(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    for text in [
        "BMW drivers and their favourite roads, an essay.\n",
        "BM",
        "The ftyp box comes first.\nftyp, again.\n",
    ] {
        let staged = stage_bytes(&catalog, text.as_bytes()).await;
        let found = catalog.inspect(&staged).await.unwrap();
        assert_eq!(found.class, ByteClass::Text, "{text}");
    }
    let mut zero_count = ico(1, 0, 38, &40u32.to_le_bytes());
    zero_count.resize(64, 0);
    for data in [
        bmp(0),
        bmp(11),
        bmp(65),
        bmp(0x0001_0028),
        b"BM\0\x01".to_vec(),
        zero_count,
        // Nothing that could be a picture where the entries point.
        ico(1, 2, 38, &[0; 16]),
        ico(1, 2, 38, &[]),
        // A directory longer than the file.
        ico(1, 40_000, 38, &40u32.to_le_bytes()),
        b"\0\0\x01\0".to_vec(),
        // The walk stops at a size below 8, also a 64-bit one.
        [atom(4, b"abcd"), b"moov".to_vec()].concat(),
        [atom(1, b"abcd"), vec![0; 8], atom(8, b"moov")].concat(),
        // And where it leaves the file, however large the size claims to be.
        [atom(1, b"abcd"), vec![0xff; 8], atom(8, b"moov")].concat(),
        // It does not leave the head: an unknown box over 64 KiB, and a size of exactly
        // 64 KiB (`00 01 00 00`), each with a movie box behind it.
        behind(70_000),
        behind(65_536),
    ] {
        let staged = stage_bytes(&catalog, &data).await;
        let found = catalog.inspect(&staged).await.unwrap();
        assert_eq!(found.class, ByteClass::Binary, "{data:?}");
    }
}

#[sqlx::test]
async fn prohibited_does_not_persist_facts_and_non_pe_large_mz_passes(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());

    // Prohibited PE must not insert a row into fhost.generation_facts.
    let pe = make_pe(0x80);
    let s = stage_bytes(&catalog, &pe).await;
    assert_eq!(
        catalog.inspect(&s).await.err(),
        Some(InspectError::Prohibited)
    );
    let fact_count: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.generation_facts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(fact_count, 0);

    // Large file starting with "MZ" whose e_lfanew points past 64 KiB to non-PE bytes is allowed
    // without requiring full-file scratch, including when chunk boundaries straddle e_lfanew.
    let mut non_pe = vec![b'A'; 70_008];
    non_pe[0] = b'M';
    non_pe[1] = b'Z';
    non_pe[0x3C..0x40].copy_from_slice(&70_000u32.to_le_bytes());
    let non_pe_chunks = vec![non_pe[..70_002].to_vec(), non_pe[70_002..].to_vec()];
    let s = stage_chunks(&catalog, non_pe_chunks).await;
    let f = catalog.inspect(&s).await.unwrap();
    assert_eq!(f.class, ByteClass::Binary);
    assert_eq!(f.kind, ByteKind::Binary);

    // Large PE split right across the e_lfanew PE\0\0 signature is still caught.
    let pe_split = make_pe(70_000);
    let pe_chunks = vec![pe_split[..70_002].to_vec(), pe_split[70_002..].to_vec()];
    let s = stage_chunks(&catalog, pe_chunks).await;
    assert_eq!(
        catalog.inspect(&s).await.err(),
        Some(InspectError::Prohibited)
    );

    // ZIP64 claiming more than 65,536 entries fails closed without allocation.
    let mut zip64_entries = Vec::new();
    zip64_entries.extend_from_slice(b"PK\x03\x04");
    zip64_entries.extend_from_slice(&[0u8; 26]);
    let z64_offset = zip64_entries.len() as u64;
    zip64_entries.extend_from_slice(b"PK\x06\x06");
    zip64_entries.extend_from_slice(&44u64.to_le_bytes());
    zip64_entries.extend_from_slice(&45u16.to_le_bytes());
    zip64_entries.extend_from_slice(&45u16.to_le_bytes());
    zip64_entries.extend_from_slice(&0u32.to_le_bytes());
    zip64_entries.extend_from_slice(&0u32.to_le_bytes());
    zip64_entries.extend_from_slice(&65_537u64.to_le_bytes());
    zip64_entries.extend_from_slice(&65_537u64.to_le_bytes());
    zip64_entries.extend_from_slice(&0u64.to_le_bytes());
    zip64_entries.extend_from_slice(&0u64.to_le_bytes());
    zip64_entries.extend_from_slice(b"PK\x06\x07");
    zip64_entries.extend_from_slice(&0u32.to_le_bytes());
    zip64_entries.extend_from_slice(&z64_offset.to_le_bytes());
    zip64_entries.extend_from_slice(&1u32.to_le_bytes());
    zip64_entries.extend_from_slice(b"PK\x05\x06");
    zip64_entries.extend_from_slice(&0u16.to_le_bytes());
    zip64_entries.extend_from_slice(&0u16.to_le_bytes());
    zip64_entries.extend_from_slice(&0xFFFFu16.to_le_bytes());
    zip64_entries.extend_from_slice(&0xFFFFu16.to_le_bytes());
    zip64_entries.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes());
    zip64_entries.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes());
    zip64_entries.extend_from_slice(&0u16.to_le_bytes());
    let s = stage_bytes(&catalog, &zip64_entries).await;
    assert_eq!(
        catalog.inspect(&s).await.err(),
        Some(InspectError::Unavailable)
    );
}

#[sqlx::test]
async fn zip_inspection_uses_configured_scratch_dir(pool: PgPool) {
    let (_root, base_catalog) = catalog(&pool, Limits::default());
    let payload = vec![b'z'; 70_000];
    let zip = make_zip(&[(b"hello.txt", b"", &payload)]);
    assert!(zip.len() > 64 * 1024);

    let staged = stage_bytes(&base_catalog, &zip).await;

    // With a nonexistent configured scratch directory, inspection must fail closed
    // with Unavailable instead of falling back to the system temp dir.
    let bad_scratch = std::path::PathBuf::from("/nonexistent-0x0-scratch");
    let bad_catalog = base_catalog.clone().with_scratch(bad_scratch);
    assert_eq!(
        bad_catalog.inspect(&staged).await.err(),
        Some(InspectError::Unavailable)
    );

    // With a valid configured scratch directory, inspection succeeds.
    let real_scratch = tempfile::tempdir().unwrap();
    let good_catalog = base_catalog.with_scratch(real_scratch.path().to_path_buf());
    let facts = good_catalog.inspect(&staged).await.unwrap();
    assert_eq!(facts.class, ByteClass::Format("zip".into()));
    assert_eq!(facts.kind, ByteKind::Binary);
}

/// Stages `bytes`, records inspected facts with `media`, and returns both unpublished.
async fn staged_with_media(
    catalog: &Catalog,
    bytes: &[u8],
    media: Option<MediaFacts>,
) -> (zero_host::catalog::Staged, FileFacts) {
    let staged = stage_bytes(catalog, bytes).await;
    let mut facts = catalog.inspect(&staged).await.unwrap();
    facts.media = media;
    catalog.save_staged_facts(&staged, &facts).await.unwrap();
    (staged, facts)
}

#[sqlx::test]
async fn dedup_only_fills_a_missing_media_result(pool: PgPool) {
    let (_root, catalog) = catalog(&pool, Limits::default());
    let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01];
    let image = |side| {
        Some(MediaFacts::Image {
            width: side,
            height: side,
        })
    };
    let name = || CanonicalName::new("a", ".png");
    let winner_width = || async {
        sqlx::query_scalar::<_, Option<i32>>(
            "SELECT f.media_width FROM fhost.generation_facts f
             JOIN fhost.payloads p USING (generation)",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let exec = |sql: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
    };

    let (first, facts) = staged_with_media(&catalog, &png, None).await;
    catalog
        .publish_inspected(first, name(), facts, FIXED)
        .await
        .unwrap();

    // Refused uploads carry a media result and change nothing.
    for (refuse, restore, error) in [
        (
            "UPDATE fhost.links SET restricted = true",
            "UPDATE fhost.links SET restricted = false",
            Error::Restricted,
        ),
        (
            "UPDATE fhost.payloads SET blocked = true",
            "UPDATE fhost.payloads SET blocked = false",
            Error::Restricted,
        ),
        (
            "UPDATE fhost.generations SET lease_until = clock_timestamp() WHERE state = 'verified'",
            "SELECT 1",
            Error::Stale,
        ),
    ] {
        let (staged, facts) = staged_with_media(&catalog, &png, image(1)).await;
        exec(refuse).await;
        let result = catalog
            .publish_inspected(staged, name(), facts, FIXED)
            .await;
        assert_eq!(result.err(), Some(error), "{refuse}");
        exec(restore).await;
        assert_eq!(winner_width().await, None, "{refuse}");
    }

    // A winner inspected under another revision is left alone.
    let (staged, facts) = staged_with_media(&catalog, &png, image(1)).await;
    exec("UPDATE fhost.generation_facts f SET revision = 2 FROM fhost.payloads p WHERE f.generation = p.generation").await;
    catalog
        .publish_inspected(staged, name(), facts, FIXED)
        .await
        .unwrap();
    assert_eq!(winner_width().await, None);
    exec("UPDATE fhost.generation_facts f SET revision = 1 FROM fhost.payloads p WHERE f.generation = p.generation").await;

    // The missing result is filled once, then never overwritten or cleared.
    for (media, width) in [(image(1), 1), (image(2), 1), (None, 1)] {
        let (staged, facts) = staged_with_media(&catalog, &png, media).await;
        catalog
            .publish_inspected(staged, name(), facts, FIXED)
            .await
            .unwrap();
        assert_eq!(winner_width().await, Some(width));
    }
}

async fn rows(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM fhost.generations),
                (SELECT count(*) FROM fhost.generation_facts)",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test]
async fn local_file_gets_the_verdict_of_a_staged_one(pool: PgPool) {
    let (root, catalog) = catalog(&pool, Limits::default());
    let filler = vec![0x55u8; 100_000];
    let zip = make_zip(&[(b"a.txt", b"", b"inert")]);
    let jar = make_zip(&[(b"META-INF/MANIFEST.MF", b"", b"inert")]);
    let large_zip = make_zip(&[(b"a.bin", b"", &filler)]);
    let large_jar = make_zip(&[
        (b"a.bin", b"", &filler),
        (b"META-INF/MANIFEST.MF", b"", b""),
    ]);
    let cases = [
        b"hello\n".to_vec(),
        b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec(),
        zip[..zip.len() - 4].to_vec(),
        large_zip[..large_zip.len() - 4].to_vec(),
        zip,
        jar,
        large_zip,
        large_jar,
        make_pe(0x80),
        make_pe(70_000),
        b"\xca\xfe\xba\xbe\0\0\0\x34\0\0\0\0".to_vec(),
    ];
    let path = root.path().join("local");
    for data in cases {
        let what = (data.len(), data[..4].to_vec());
        std::fs::write(&path, &data).unwrap();
        let staged = stage_bytes(&catalog, &data).await;
        let expected = catalog.inspect(&staged).await;

        let before = rows(&pool).await;
        let mut file = tokio::fs::File::open(&path).await.unwrap();
        // wherever the position is
        file.seek(SeekFrom::Start(3)).await.unwrap();
        let size = data.len() as u64;
        assert_eq!(inspect_file(&mut file, size).await, expected, "{what:?}");
        assert_eq!(rows(&pool).await, before, "{what:?}");
    }

    // a file that is not the size the caller was told
    for data in [b"hello\n".to_vec(), make_zip(&[(b"a.bin", b"", &filler)])] {
        std::fs::write(&path, &data).unwrap();
        let mut file = tokio::fs::File::open(&path).await.unwrap();
        for size in [data.len() as u64 - 1, data.len() as u64 + 1] {
            assert_eq!(
                inspect_file(&mut file, size).await,
                Err(InspectError::Integrity),
                "{size}"
            );
        }
    }
}
