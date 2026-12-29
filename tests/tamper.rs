//! Checks the `tamper` section.

mod common;

use common::{fixture, report, with_added};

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
    let path = with_added(
        "decoys.apk",
        &[
            "a",
            "a/x",
            "b",
            "b/x",
            "classes.dex/x",
            "classes2.dex",
            "classes2.dex/x",
        ],
    );
    let report = report(&path);
    let rows = "
tamper   2 dex files          also used as a folder
         2 other files        also used as a folder
";
    assert!(report.ends_with(rows), "{report}");
}
