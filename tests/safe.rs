//! Checks how the report prints text that comes from the APK.

mod common;

use common::{report, with_added};

// A file name that is also a folder gets a `tamper` row, which prints the name.
#[test]
fn escapes_control_and_invisible_characters_only() {
    let name = "Main$1 Настройки 設定 \u{1b}[2J\n\t\u{202e}\u{3164}";
    let report = report(&with_added("names.apk", &[name, &format!("{name}/x")]));
    let row = r"Main$1 Настройки 設定 \u{1b}[2J\u{a}\u{9}\u{202e}\u{3164}";
    let line = format!("tamper\t{row}\talso used as a folder\n");
    assert!(report.contains(&line), "{report}");
}
