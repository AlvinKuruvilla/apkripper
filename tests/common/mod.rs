//! Runs the binary on small, harmless APKs, and builds changed copies of them.

// Each test file compiles this module on its own and uses only some of it.
#![allow(dead_code)]

use std::{
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
    process::Command,
};

use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

pub fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

pub fn report(apk: &Path) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_apkripper"))
        .arg(apk)
        .output()
        .expect("the binary was built for this test");
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).expect("the report is UTF-8")
}

/// Copies `clean.apk` to `copy_name`, passing the content of `file` through
/// `change`.
pub fn with_changed(copy_name: &str, file: &str, change: impl Fn(Vec<u8>) -> Vec<u8>) -> PathBuf {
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

/// Copies `clean.apk` to `copy_name` and adds an empty file for each of `names`.
pub fn with_added(copy_name: &str, names: &[&str]) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(copy_name);
    std::fs::copy(fixture("clean.apk"), &path).unwrap();
    let file = std::fs::File::options()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut apk = ZipWriter::new_append(file).unwrap();
    for name in names {
        apk.start_file(*name, SimpleFileOptions::default()).unwrap();
    }
    apk.finish().unwrap();
    path
}
