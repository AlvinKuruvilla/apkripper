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

/// Copies `clean.apk`, passing the content of `classes.dex` through `change`.
fn with_dex(name: &str, change: impl Fn(Vec<u8>) -> Vec<u8>) -> PathBuf {
    let clean = std::fs::read(fixture("clean.apk")).unwrap();
    let mut clean = ZipArchive::new(Cursor::new(clean)).unwrap();
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let mut copy = ZipWriter::new(std::fs::File::create(&path).unwrap());
    for i in 0..clean.len() {
        let mut entry = clean.by_index(i).unwrap();
        let name = entry.name().unwrap().into_owned();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        if name == "classes.dex" {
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
entry    components 1, missing 0
  classes.dex  launcher     android.appsecurity.cts.tinyapp.MainActivity
"
    );
}

#[test]
fn class_that_no_dex_defines_is_missing() {
    // The new name has the same length, so every offset in the dex stays valid.
    let apk = with_dex("hidden.apk", |mut dex| {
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
    let report = report(&with_dex("broken.apk", |dex| dex[..40].to_vec()));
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
