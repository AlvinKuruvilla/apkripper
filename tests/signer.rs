//! Checks the `signer` section.

mod common;

use std::path::Path;

use common::{fixture, report};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

#[test]
fn signers_are_listed_from_the_newest_scheme() {
    let report = report(&fixture("v31-tgt-33-no-v3-attr.apk"));
    let rows = "
signer   sha256   681b0e56a796350c08647352a4db800cc44b2adc8f4c72fa350bd05d4d50264d
         owner    CN=rsa-2048_2
         formats  v3.1
         file     unchanged

         sha256   fb5dbd3c669af9fc236c6991e6387b7f11ff0590997f22d0f5c74ff40e04fca8
         owner    CN=rsa-2048
         formats  v1, v2, v3
         file     unchanged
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
    assert!(
        report.contains("  file     changed after signing\n"),
        "{report}"
    );
    assert!(report.contains("extra bytes after the end"), "{report}");
}

#[test]
fn an_edit_that_leaves_the_zip_valid_is_reported() {
    let mut data = std::fs::read(fixture("v31-tgt-33-no-v3-attr.apk")).unwrap();
    // The modification time in the first file's header.
    data[10] ^= 1;
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("edited.apk");
    std::fs::write(&path, data).unwrap();
    let report = report(&path);
    let changed = report.matches("  file     changed after signing\n").count();
    assert_eq!(changed, 2, "{report}");
    assert!(report.contains("tamper   none"), "{report}");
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
            report.contains(
                "  owner    CN=rsa-1024\n         formats  v1\n         file     not checked\n"
            ),
            "{report}"
        );
    }
}
