//! Checks the `payload` section.

mod common;

use std::{
    io::{Cursor, Read, Write},
    path::PathBuf,
};

use common::{add, fixture, report, screen, with_added, with_changed};
use rc4::{KeyInit, Rc4, StreamCipher};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

/// Bytes that look encrypted, from a xorshift generator.
fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state.to_le_bytes()[0]
    };
    std::iter::repeat_with(next).take(len).collect()
}

fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in files {
        zip.start_file(*name, SimpleFileOptions::default()).unwrap();
        zip.write_all(content).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

/// The lines of the piped `payload` section, without the section name.
fn payload(report: &str) -> Vec<&str> {
    let lines = report.lines();
    lines
        .filter_map(|line| line.strip_prefix("payload\t"))
        .collect()
}

fn encrypted(key: &str, mut data: Vec<u8>) -> Vec<u8> {
    let mut cipher = Rc4::new_from_slice(key.as_bytes()).unwrap();
    cipher.apply_keystream(&mut data);
    data
}

/// Copies `clean.apk` to `copy_name` with its only component missing from
/// `classes.dex`. Also returns the original dex, which defines it.
fn packed(copy_name: &str) -> (PathBuf, Vec<u8>) {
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

#[test]
fn rc4_key_is_found_among_the_strings_of_the_app() {
    let (apk, original) = packed("rc4.apk");
    let nested = zip_of(&[("classes.dex", &original), ("filler", &noise(150_000))]);
    let dex = [original, noise(150_000)].concat();
    // `clean.apk` has the strings `attr` and `this` in its dex, but not `absent`.
    add(
        &apk,
        &[
            ("assets/a.json", &encrypted("attr", nested.clone())),
            ("assets/b.json", &encrypted("this", dex.clone())),
            ("assets/c.json", &encrypted("absent", dex.clone())),
        ],
    );
    let report = report(&apk);
    let (nested, dex) = (nested.len(), dex.len());
    for row in [
        format!("RC4\t{nested}\tassets/a.json\tkey \"attr\"\tdefines 1 of 1 missing classes"),
        format!("RC4\t{dex}\tassets/b.json\tkey \"this\"\tdefines 1 of 1 missing classes"),
        format!("looks encrypted\t{dex}\tassets/c.json\tno RC4 key found"),
    ] {
        assert!(payload(&report).contains(&row.as_str()), "{report}");
    }
}

#[test]
fn hidden_dex_is_matched_to_the_missing_class() {
    let (apk, original) = packed("packed.apk");
    let nested = zip_of(&[("classes.dex", &original)]);
    add(
        &apk,
        &[("assets/a.json", &original), ("assets/b.mp3", &nested)],
    );

    let report = report(&apk);
    for (kind, len, name) in [
        ("dex", original.len(), "assets/a.json"),
        ("zip", nested.len(), "assets/b.mp3"),
    ] {
        let row = format!("{kind}\t{len}\t{name}\tdefines 1 of 1 missing classes");
        assert!(payload(&report).contains(&row.as_str()), "{report}");
    }
}

#[test]
fn only_large_files_of_unknown_type_look_encrypted() {
    let apk = with_added("encrypted.apk", &[]);
    let image = [&b"\x89PNG"[..], &noise(150_000)].concat();
    add(
        &apk,
        &[
            ("assets/large.json", &noise(150_000)),
            ("assets/small.json", &noise(50_000)),
            ("assets/text.json", &b"{\"key\": 1}".repeat(20_000)),
            ("assets/image.png", &image),
            ("classes2.dex", &noise(120_000)),
        ],
    );
    let report = report(&apk);
    let expected = [
        "looks encrypted\t150000\tassets/large.json\tno RC4 key found",
        "looks encrypted\t120000\tclasses2.dex\tno RC4 key found",
    ];
    assert_eq!(payload(&report), expected, "{report}");
}

#[test]
fn zips_that_hide_data_are_listed() {
    let ordinary = zip_of(&[("data.txt", b"text")]);
    let fake_dex = zip_of(&[("classes.dex", b"\x78\x9cnot a dex")]);
    // More than the 64 KB in which `Zip::parse` looks for the end record.
    let data_after = [ordinary.as_slice(), &noise(200_000)].concat();
    let apk = with_added("zips.apk", &[]);
    add(
        &apk,
        &[
            ("assets/ordinary.zip", &ordinary),
            ("assets/fake.zip", &fake_dex),
            ("assets/after.zip", &data_after),
        ],
    );
    let report = report(&apk);
    let (after, fake) = (data_after.len(), fake_dex.len());
    let expected = [
        format!("zip\t{after}\tassets/after.zip\t200 KB after the end"),
        format!("zip\t{fake}\tassets/fake.zip\tclasses.dex is not a dex"),
    ];
    assert_eq!(payload(&report), expected, "{report}");
}

#[test]
fn data_after_the_end_of_an_app_dex_is_listed() {
    let apk = with_changed("dex-tail.apk", "classes.dex", |dex| {
        [dex, noise(150_000)].concat()
    });
    let report = report(&apk);
    let rows = payload(&report);
    assert_eq!(rows.len(), 1, "{report}");
    assert!(rows[0].starts_with("dex\t"), "{report}");
    let end = "\tclasses.dex\t150 KB after the end";
    assert!(rows[0].ends_with(end), "{report}");
}

#[test]
fn elf_files_outside_lib_share_a_row_on_a_screen() {
    let apk = with_added("elf.apk", &[]);
    let elf = [&b"\x7fELF"[..], &[0; 1_996]].concat();
    add(
        &apk,
        &[
            ("lib/arm64-v8a/libusual.so", &elf),
            ("assets/tool", &elf),
            ("assets/tool2", &elf),
        ],
    );
    let screen = screen(&apk);
    let rows = "
payload  2 files
  ELF  4 KB  2 files, listed with --all
";
    assert!(screen.contains(rows), "{screen}");
    let report = report(&apk);
    let expected = ["ELF\t2000\tassets/tool", "ELF\t2000\tassets/tool2"];
    assert_eq!(payload(&report), expected, "{report}");
}
