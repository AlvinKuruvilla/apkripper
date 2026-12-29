//! Runs the binary on small, harmless APKs and checks what it prints.

use std::{
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
    process::Command,
};

use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn report(apk: &Path) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_apkripper"))
        .arg(apk)
        .output()
        .expect("the binary was built for this test");
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).expect("the report is UTF-8")
}

/// Copies `clean.apk` to `copy_name`, passing the content of `file` through
/// `change`.
fn with_changed(copy_name: &str, file: &str, change: impl Fn(Vec<u8>) -> Vec<u8>) -> PathBuf {
    let clean = std::fs::read(fixture("clean.apk")).unwrap();
    let mut clean = ZipArchive::new(Cursor::new(clean)).unwrap();
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(copy_name);
    let mut copy = ZipWriter::new(std::fs::File::create(&path).unwrap());
    for i in 0..clean.len() {
        let mut entry = clean.by_index(i).unwrap();
        let name = entry.name().unwrap().into_owned();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        if name == file {
            data = change(data);
        }
        copy.start_file(name, SimpleFileOptions::default()).unwrap();
        copy.write_all(&data).unwrap();
    }
    copy.finish().unwrap();
    path
}

#[test]
fn clean_app() {
    assert_eq!(
        report(&fixture("clean.apk")),
        "\
pkg      android.appsecurity.cts.tinyapp
label    Tiny App for CTS
version  1.0 (10)
sdk      min 23, target 23
signer   none
entry    components 1, missing 0
  classes.dex  launcher     android.appsecurity.cts.tinyapp.MainActivity
tamper   none
"
    );
}

#[test]
fn class_that_no_dex_defines_is_missing() {
    // The new name has the same length, so every offset in the dex stays valid.
    let apk = with_changed("hidden.apk", "classes.dex", |mut dex| {
        let name = b"tinyapp/MainActivity;";
        let at = dex.windows(name.len()).position(|w| w == name).unwrap();
        dex[at..at + name.len()].copy_from_slice(b"tinyapp/LoadActivity;");
        dex
    });
    let report = report(&apk);
    let row = "  MISSING  launcher     android.appsecurity.cts.tinyapp.MainActivity\n";
    assert!(
        report.contains("entry    components 1, missing 1\n"),
        "{report}"
    );
    assert!(report.contains(row), "{report}");
    assert!(!report.contains("problem"), "{report}");
}

#[test]
fn unreadable_dex_is_reported_beside_the_missing_class() {
    let report = report(&with_changed("broken.apk", "classes.dex", |dex| {
        dex[..40].to_vec()
    }));
    assert!(
        report.contains("missing 1\n  problem  classes.dex: "),
        "{report}"
    );
}

#[test]
fn truncated_manifest_keeps_the_part_before_the_cut() {
    let report = report(&fixture("manifest-truncated.apk"));
    assert!(
        report.starts_with("pkg      android.appsecurity.cts.tinyapp\n"),
        "{report}"
    );
    assert!(
        report.contains("  problem  AndroidManifest.xml: "),
        "{report}"
    );
}

#[test]
fn main_activity_without_an_icon_is_info() {
    let utf16 = |s: &str| {
        s.encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>()
    };
    let apk = with_changed("info.apk", "AndroidManifest.xml", |mut xml| {
        // The string pool stores a UTF-16 length, the text and a zero. The new
        // text is shorter, so it fits in place and no offset changes.
        let old = utf16("\u{20}android.intent.category.LAUNCHER\0");
        let new = utf16("\u{1c}android.intent.category.INFO\0");
        let at = xml.windows(old.len()).position(|w| w == old).unwrap();
        xml[at..at + new.len()].copy_from_slice(&new);
        xml
    });
    let report = report(&apk);
    let rows = "  no launcher activity found\n  classes.dex  info         android.appsecurity.cts.tinyapp.MainActivity\n";
    assert!(report.contains(rows), "{report}");
}

#[test]
fn each_malformed_apk_names_its_damage() {
    let expected = [
        ("clean", r#"none"#),
        (
            "manifest-attribute-layout",
            r#"AndroidManifest.xml attribute start 24 (not 20), attribute size 24 (not 20)"#,
        ),
        (
            "manifest-decoy-attribute-name",
            r#"AndroidManifest.xml invalid attribute name "android:name""#,
        ),
        (
            "manifest-element-trailing-bytes",
            r#"AndroidManifest.xml extra bytes after attributes (8)"#,
        ),
        (
            "manifest-inflated",
            r#"AndroidManifest.xml unknown chunk 0xff00"#,
        ),
        (
            "manifest-invalid-attribute-name",
            r#"AndroidManifest.xml invalid attribute name "@garbage/name""#,
        ),
        (
            "manifest-invalid-element-name",
            r#"AndroidManifest.xml invalid element name "1nvalid element""#,
        ),
        (
            "manifest-map-position-chunk",
            r#"AndroidManifest.xml second string pool"#,
        ),
        (
            "manifest-non-xml-chunk",
            r#"AndroidManifest.xml unknown chunk 0xff00 x3"#,
        ),
        (
            "manifest-string-count-mismatch",
            r#"AndroidManifest.xml string count 31 (room for 26)"#,
        ),
        (
            "manifest-truncated",
            r#"AndroidManifest.xml cut off inside a chunk, elements never closed (2)"#,
        ),
        (
            "manifest-two-garbage-chunks",
            r#"AndroidManifest.xml unknown chunk 0x7777 x2"#,
        ),
        (
            "manifest-unclosed-elements",
            r#"AndroidManifest.xml elements never closed (1)"#,
        ),
        (
            "manifest-unknown-xml-chunk",
            r#"AndroidManifest.xml unknown chunk 0x17f"#,
        ),
        (
            "manifest-xml-node-header-size",
            r#"AndroidManifest.xml node header size 8 (not 16)"#,
        ),
        (
            "resources-config-size-huge",
            r#"resources.arsc configuration size 65535"#,
        ),
        (
            "resources-config-size-zero",
            r#"resources.arsc configuration size 0"#,
        ),
        (
            "resources-duplicate-package-id",
            r#"resources.arsc package given twice"#,
        ),
        (
            "resources-duplicate-type-chunk",
            r#"resources.arsc type given twice"#,
        ),
        (
            "resources-package-count-lie",
            r#"resources.arsc package count 2 (found 1)"#,
        ),
        (
            "resources-package-header-size",
            r#"resources.arsc package header size 292"#,
        ),
        (
            "resources-package-size-lies",
            r#"resources.arsc invalid chunk size 8, package count 1 (found 0)"#,
        ),
        (
            "resources-pool-package-gap",
            r#"resources.arsc unknown chunk 0x7777"#,
        ),
        (
            "resources-string-pool-garbage-chunk",
            r#"resources.arsc unknown chunk 0x7777"#,
        ),
        (
            "resources-trailing-garbage",
            r#"resources.arsc extra bytes after the end (65536)"#,
        ),
        (
            "resources-type-entries-out-of-bounds",
            r#"resources.arsc resource count 268435455"#,
        ),
        (
            "resources-unknown-chunk",
            r#"resources.arsc unknown chunk 0x7777"#,
        ),
        (
            "resources-unreadable",
            r#"resources.arsc cut off inside a chunk, package count 1 (found 0)"#,
        ),
        (
            "zip-compression-method-mismatch",
            r#"AndroidManifest.xml invalid compression method 65535"#,
        ),
        (
            "zip-duplicate-entry",
            r#"classes.dex listed more than once"#,
        ),
        ("zip-encryption-flag", r#"classes.dex encryption flag set"#),
        (
            "zip-entry-path-conflict",
            r#"AndroidManifest.xml also used as a folder"#,
        ),
        ("zip-eocd-not-at-end", r#"zip extra bytes after the end"#),
        (
            "zip-extra-central-directory-record",
            r#"zip extra bytes after the file list (65)"#,
        ),
        (
            "zip-fake-eocd-in-comment",
            r#"zip fake end record in the comment"#,
        ),
        ("zip-invalid-utf8-name", r#"assets/� name is not UTF-8"#),
        ("zip-local-header-missing", r#"classes.dex two names"#),
        ("zip-local-header-shifted", r#"classes.dex no local header"#),
        (
            "zip-missing-central-directory-record",
            r#"zip file count 4 (found 3)"#,
        ),
        (
            "zip-stored-size-mismatch",
            r#"resources.arsc uncompressed, but two sizes (32767, 896)"#,
        ),
        (
            "zip-unknown-compression-method",
            r#"resources.arsc invalid compression method 4660"#,
        ),
    ];
    for (name, tamper) in expected {
        let report = report(&fixture(&format!("{name}.apk")));
        let (_, found) = report.split_once("\ntamper ").unwrap();
        let found: Vec<_> = found.split_whitespace().collect();
        assert_eq!(found.join(" "), tamper, "{name}");
    }
}

#[test]
fn files_with_the_same_damage_share_a_row() {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("decoys.apk");
    std::fs::copy(fixture("clean.apk"), &path).unwrap();
    let file = std::fs::File::options()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut apk = ZipWriter::new_append(file).unwrap();
    for name in [
        "a",
        "a/x",
        "b",
        "b/x",
        "classes.dex/x",
        "classes2.dex",
        "classes2.dex/x",
    ] {
        apk.start_file(name, SimpleFileOptions::default()).unwrap();
    }
    apk.finish().unwrap();
    let report = report(&path);
    let rows = "
tamper   2 dex files          also used as a folder
         2 other files        also used as a folder
";
    assert!(report.ends_with(rows), "{report}");
}

#[test]
fn signers_are_listed_from_the_newest_scheme() {
    let report = report(&fixture("v31-tgt-33-no-v3-attr.apk"));
    let rows = "
signer   sha256   681b0e56a796350c08647352a4db800cc44b2adc8f4c72fa350bd05d4d50264d
         owner    CN=rsa-2048_2
         formats  v3.1

         sha256   fb5dbd3c669af9fc236c6991e6387b7f11ff0590997f22d0f5c74ff40e04fca8
         owner    CN=rsa-2048
         formats  v1, v2, v3
";
    assert!(report.contains(rows), "{report}");
}

#[test]
fn bytes_after_the_end_do_not_hide_the_signer() {
    let original = fixture("v31-tgt-33-no-v3-attr.apk");
    let mut data = std::fs::read(&original).unwrap();
    data.extend(b" \n");
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("trailing.apk");
    std::fs::write(&path, data).unwrap();
    let report = report(&path);
    assert!(
        report.contains("\nsigner   sha256   681b0e56a796350c"),
        "{report}"
    );
    assert!(report.contains("extra bytes after the end"), "{report}");
}

// In this APK, `SignerInfo` holds the issuer name as a PrintableString and the
// certificate holds it as a UTF8String. The copy has `cert.rsa` and `cert.sf`
// in lower case, which Android accepts.
#[test]
fn v1_signer_is_found_despite_name_encoding_and_file_name_case() {
    let original = fixture("v1-only-with-rsa-1024-cert-not-der.apk");
    let mut apk = ZipArchive::new(std::fs::File::open(&original).unwrap()).unwrap();
    let renamed = Path::new(env!("CARGO_TARGET_TMPDIR")).join("lower-case.apk");
    let mut copy = ZipWriter::new(std::fs::File::create(&renamed).unwrap());
    for i in 0..apk.len() {
        let mut entry = apk.by_index(i).unwrap();
        let name = entry.name().unwrap().into_owned();
        let name = match name.strip_prefix("META-INF/CERT.") {
            Some(extension) => format!("META-INF/cert.{}", extension.to_lowercase()),
            None => name,
        };
        copy.start_file(name, SimpleFileOptions::default()).unwrap();
        std::io::copy(&mut entry, &mut copy).unwrap();
    }
    copy.finish().unwrap();
    for path in [original, renamed] {
        let report = report(&path);
        assert!(
            report.contains("\nsigner   sha256   c5d4535a7e1c8111"),
            "{report}"
        );
        assert!(
            report.contains("  owner    CN=rsa-1024\n         formats  v1\n"),
            "{report}"
        );
    }
}
