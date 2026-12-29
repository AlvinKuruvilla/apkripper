//! Runs the binary on small, harmless APKs, and builds changed copies of them.

// Each test file compiles this module on its own and uses only some of it.
#![allow(dead_code)]

pub mod dex;

use std::{
    ffi::OsStr,
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
    process::Command,
};

use flate2::{Compression, write::GzEncoder};
use rc4::{KeyInit, Rc4, StreamCipher};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

pub fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// The piped report: tab-separated lines, each starting with its section name.
pub fn report(apk: &Path) -> String {
    run(&[apk.as_ref()])
}

/// The report as a terminal shows it, without the colors.
pub fn screen(apk: &Path) -> String {
    run(&["--pretty".as_ref(), apk.as_ref()])
}

fn run(args: &[&OsStr]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_apkripper"))
        .args(args)
        .env("NO_COLOR", "1")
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
    let files: Vec<(&str, &[u8])> = names.iter().map(|name| (*name, &[][..])).collect();
    add(&path, &files);
    path
}

/// Adds files, each a name and its content, to the APK at `path`.
pub fn add(path: &Path, files: &[(&str, &[u8])]) {
    let file = std::fs::File::options()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let mut apk = ZipWriter::new_append(file).unwrap();
    for (name, content) in files {
        apk.start_file(*name, SimpleFileOptions::default()).unwrap();
        apk.write_all(content).unwrap();
    }
    apk.finish().unwrap();
}

/// Bytes that look encrypted, from a xorshift generator.
pub fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state.to_le_bytes()[0]
    };
    std::iter::repeat_with(next).take(len).collect()
}

pub fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in files {
        zip.start_file(*name, SimpleFileOptions::default()).unwrap();
        zip.write_all(content).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

pub fn encrypted(key: &str, mut data: Vec<u8>) -> Vec<u8> {
    let mut cipher = Rc4::new_from_slice(key.as_bytes()).unwrap();
    cipher.apply_keystream(&mut data);
    data
}

/// Packs `data` with gzip and maps each byte of the stream so that
/// `((byte ^ first) + add) ^ last` gives it back. The result has the layout of
/// RatHat's files: 24 random bytes, the length, the stream, and more random
/// bytes.
pub fn scrambled([first, add, last]: [u8; 3], data: &[u8]) -> Vec<u8> {
    let mut stream = GzEncoder::new(Vec::new(), Compression::best());
    stream.write_all(data).unwrap();
    let mut stream = stream.finish().unwrap();
    for byte in &mut stream {
        *byte = (*byte ^ last).wrapping_sub(add) ^ first;
    }
    let len = u32::try_from(stream.len()).unwrap().to_be_bytes();
    [&noise(24)[..], &len, &stream, &noise(1000)].concat()
}

/// Copies `clean.apk` to `copy_name` with its only component missing from
/// `classes.dex`. Also returns the original dex, which defines it.
pub fn packed(copy_name: &str) -> (PathBuf, Vec<u8>) {
    let clean = std::fs::File::open(fixture("clean.apk")).unwrap();
    let mut clean = ZipArchive::new(clean).unwrap();
    let mut original = Vec::new();
    let mut entry = clean.by_name("classes.dex").unwrap();
    entry.read_to_end(&mut original).unwrap();

    let apk = with_changed(copy_name, "classes.dex", |mut dex| {
        // The new name has the same length, so every offset stays valid.
        let name = b"tinyapp/MainActivity;";
        let at = dex.windows(name.len()).position(|w| w == name).unwrap();
        dex[at..at + name.len()].copy_from_slice(b"tinyapp/LoadActivity;");
        dex
    });
    (apk, original)
}

/// Copies `clean.apk` to `copy_name` with `dex` as its only dex, and with a
/// second launcher activity in its manifest that no dex defines. Half of the
/// component classes that the manifest names are therefore missing if `dex`
/// defines [`STARTUP`].
pub fn half_missing(copy_name: &str, dex: &[u8]) -> PathBuf {
    let apk = with_changed(copy_name, "AndroidManifest.xml", with_second_activity);
    let mut files = ZipArchive::new(std::fs::File::open(&apk).unwrap()).unwrap();
    let mut copy = ZipWriter::new(Cursor::new(Vec::new()));
    for i in 0..files.len() {
        let mut entry = files.by_index(i).unwrap();
        let name = entry.name().unwrap().into_owned();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        if name == "classes.dex" {
            data = dex.to_vec();
        }
        copy.start_file(name, SimpleFileOptions::default()).unwrap();
        copy.write_all(&data).unwrap();
    }
    std::fs::write(&apk, copy.finish().unwrap().into_inner()).unwrap();
    apk
}

/// The launcher activity of `clean.apk`.
pub const STARTUP: &str = "Landroid/appsecurity/cts/tinyapp/MainActivity;";

/// Repeats the `<activity>` element of a binary manifest. The class name of the
/// copy is `android.intent.action.MAIN`, because that string is already in the
/// file. `0x0102` and `0x0103` are the chunks that start and end an element. The
/// format is in Android's `ResourceTypes.h`:
/// <https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-16.0.0_r1/libs/androidfw/include/androidfw/ResourceTypes.h>
fn with_second_activity(mut xml: Vec<u8>) -> Vec<u8> {
    let short = |xml: &[u8], at: usize| u16::from_le_bytes([xml[at], xml[at + 1]]);
    let int = |xml: &[u8], at: usize| {
        let bytes = xml[at..at + 4].try_into().unwrap();
        usize::try_from(u32::from_le_bytes(bytes)).unwrap()
    };
    // The string pool follows the 8 bytes of the file header. Its strings are
    // UTF-16 with the length in front.
    let pool = 8;
    let strings = pool + int(&xml, pool + 20);
    let texts: Vec<String> = (0..int(&xml, pool + 8))
        .map(|i| {
            let at = strings + int(&xml, pool + 28 + 4 * i);
            let len = usize::from(short(&xml, at));
            let units: Vec<u16> = (1..=len).map(|i| short(&xml, at + 2 * i)).collect();
            String::from_utf16(&units).unwrap()
        })
        .collect();
    let index = |text: &str| texts.iter().position(|other| other == text).unwrap();
    let activity = index("activity");
    let old = u32::try_from(index(".MainActivity")).unwrap().to_le_bytes();
    let new = u32::try_from(index("android.intent.action.MAIN")).unwrap();

    let (mut start, mut end) = (None, None);
    let mut at = pool;
    while at < xml.len() {
        let next = at + int(&xml, at + 4);
        match short(&xml, at) {
            0x0102 if int(&xml, at + 20) == activity => start = Some(at),
            0x0103 if int(&xml, at + 20) == activity => end = Some(next),
            _ => {}
        }
        at = next;
    }
    let (start, end) = (start.unwrap(), end.unwrap());
    let mut copy = xml[start..end].to_vec();
    // An attribute has the string's index twice, as text and as a typed value.
    for word in copy
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .filter(|word| **word == old)
    {
        *word = new.to_le_bytes();
    }
    xml.splice(end..end, copy);
    let len = u32::try_from(xml.len()).unwrap();
    xml[4..8].copy_from_slice(&len.to_le_bytes());
    xml
}
