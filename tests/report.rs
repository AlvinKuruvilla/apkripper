//! Checks a whole report.

mod common;

use common::{fixture, report};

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
