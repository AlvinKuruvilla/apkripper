//! Checks the `entry` section.

mod common;

use std::path::PathBuf;

use common::{fixture, report, screen, with_changed};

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

/// Copies `clean.apk` to `copy_name` with another intent category in place of
/// `LAUNCHER`, which `category` must not exceed in length.
fn with_category(copy_name: &str, category: &str) -> PathBuf {
    // The string pool stores a UTF-16 length, the text and a zero.
    let pooled = |s: &str| {
        let units: Vec<u16> = s.encode_utf16().collect();
        let length = u16::try_from(units.len()).unwrap();
        let all = [&[length], units.as_slice(), &[0]].concat();
        all.into_iter()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>()
    };
    let old = pooled("android.intent.category.LAUNCHER");
    let new = pooled(&format!("android.intent.category.{category}"));
    with_changed(copy_name, "AndroidManifest.xml", |mut xml| {
        // The new text fits in place, so no offset changes.
        let at = xml.windows(old.len()).position(|w| w == old).unwrap();
        xml[at..at + new.len()].copy_from_slice(&new);
        xml
    })
}

#[test]
fn main_activity_without_an_icon_is_info() {
    let report = report(&with_category("info.apk", "INFO"));
    let rows = "entry\tno launcher activity found\nentry\tclasses.dex\tinfo\tandroid.appsecurity.cts.tinyapp.MainActivity\n";
    assert!(report.contains(rows), "{report}");
}

#[test]
fn screen_counts_what_does_not_run_at_startup() {
    let apk = with_category("activity.apk", "HOME");
    let screen = screen(&apk);
    let rows = "
entry    1 component
  no launcher activity found
  1 more with --all
";
    assert!(screen.contains(rows), "{screen}");
    let row = "entry\tclasses.dex\tactivity\tandroid.appsecurity.cts.tinyapp.MainActivity\n";
    let report = report(&apk);
    assert!(report.contains(row), "{report}");
}
