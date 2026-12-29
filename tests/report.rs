//! Checks a whole report in both layouts.

mod common;

use common::{fixture, report, screen, with_added};

#[test]
fn screen_layout() {
    assert_eq!(
        screen(&fixture("v31-tgt-33-no-v3-attr.apk")),
        "\
android.appsecurity.cts.tinyapp  \"Tiny App for CTS\"  1.0 (10)  sdk min 23, target 23

signer
  sha256   681b0e56a796350c08647352a4db800cc44b2adc8f4c72fa350bd05d4d50264d
  owner    CN=rsa-2048_2
  formats  v3.1
  file     unchanged

  sha256   fb5dbd3c669af9fc236c6991e6387b7f11ff0590997f22d0f5c74ff40e04fca8
  owner    CN=rsa-2048
  formats  v1, v2, v3
  file     unchanged

entry    1 component
  classes.dex  launcher  android.appsecurity.cts.tinyapp.MainActivity

payload  none

loader   none

tamper   none
"
    );
}

#[test]
fn each_line_names_its_section_when_piped() {
    assert_eq!(
        report(&fixture("clean.apk")),
        "\
pkg\tandroid.appsecurity.cts.tinyapp\t\"Tiny App for CTS\"\t1.0 (10)\tsdk min 23, target 23
signer\tnone
entry\tclasses.dex\tlauncher\tandroid.appsecurity.cts.tinyapp.MainActivity
payload\tnone
loader\tnone
tamper\tnone
"
    );
}

#[test]
fn chinese_names_do_not_shift_the_next_column() {
    let apk = with_added("wide.apk", &["classes.dex/x", "設定", "設定/x"]);
    let screen = screen(&apk);
    // Each of the two characters takes two columns, so `設定` is 4 wide. It needs
    // 7 spaces of padding to match the 11 of `classes.dex`, then the 2 spaces
    // that separate columns.
    let rows = "
tamper   2 files
  classes.dex  also used as a folder
  設定         also used as a folder
";
    assert!(screen.ends_with(rows), "{screen}");
}
