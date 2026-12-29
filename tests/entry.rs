//! Checks the `entry` section.

mod common;

use common::{fixture, report, with_changed};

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
    let row = "entry\tMISSING\tlauncher\tandroid.appsecurity.cts.tinyapp.MainActivity\n";
    assert!(report.contains(row), "{report}");
    assert!(!report.contains("problem"), "{report}");
}

#[test]
fn unreadable_dex_is_reported_beside_the_missing_class() {
    let report = report(&with_changed("broken.apk", "classes.dex", |dex| {
        dex[..40].to_vec()
    }));
    assert!(report.contains("entry\tproblem\tclasses.dex: "), "{report}");
}

#[test]
fn truncated_manifest_keeps_the_part_before_the_cut() {
    let report = report(&fixture("manifest-truncated.apk"));
    assert!(
        report.starts_with("pkg\tandroid.appsecurity.cts.tinyapp\t"),
        "{report}"
    );
    assert!(
        report.contains("entry\tproblem\tAndroidManifest.xml: "),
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
    let rows = "entry\tno launcher activity found\nentry\tclasses.dex\tinfo\tandroid.appsecurity.cts.tinyapp.MainActivity\n";
    assert!(report.contains(rows), "{report}");
}
