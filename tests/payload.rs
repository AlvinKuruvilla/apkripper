//! Checks the `payload` section.

mod common;

use common::{
    add, encrypted, noise, packed, report, scrambled, screen, with_added, with_changed, zip_of,
};

/// The lines of the piped `payload` section, without the section name.
fn payload(report: &str) -> Vec<&str> {
    let lines = report.lines();
    lines
        .filter_map(|line| line.strip_prefix("payload\t"))
        .collect()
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
fn scrambled_gzip_is_opened_without_its_numbers() {
    let (apk, original) = packed("scrambled.apk");
    let dex = [original, noise(150_000)].concat();
    let missing = "defines 1 of 1 missing classes";
    // The numbers that scramble each file, and those that the report shows.
    // They can differ and still unscramble it.
    let cases = [
        ("a", [208, 33, 178], "((b ^ 47) + 95) ^ 205"),
        ("b", [31, 67, 38], "((b ^ 31) + 67) ^ 38"),
        ("c", [90, 0, 0], "((b ^ 0) + 0) ^ 90"),
        ("d", [0, 200, 0], "((b ^ 0) + 72) ^ 128"),
        ("e", [0, 0, 0], "((b ^ 0) + 0) ^ 0"),
    ];
    let files = cases.map(|(name, numbers, _)| (name, scrambled(numbers, &dex)));
    let mut damaged = files[0].1.clone();
    // Inside the stream, so its checksum does not match.
    damaged[100_000] ^= 1;
    let unknown = scrambled([1, 2, 3], &noise(150_000));
    let mut added: Vec<(&str, &[u8])> = files.iter().map(|(n, d)| (*n, &d[..])).collect();
    added.push(("damaged", &damaged));
    added.push(("unknown", &unknown));
    add(&apk, &added);

    let report = report(&apk);
    let rows = payload(&report);
    for ((name, _, shown), (_, data)) in cases.iter().zip(&files) {
        let row = format!(
            "scrambled\t{}\t{name}\t{shown}\tnumbers not found in the code\t{missing}",
            data.len()
        );
        assert!(rows.contains(&row.as_str()), "{report}");
    }
    for row in [
        format!(
            "looks encrypted\t{}\tdamaged\tno RC4 key found",
            damaged.len()
        ),
        format!(
            "scrambled\t{}\tunknown\t((b ^ 0) + 2) ^ 2\tnumbers not found in the code\tholds 150 KB of an unknown type",
            unknown.len()
        ),
    ] {
        assert!(rows.contains(&row.as_str()), "{report}");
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
fn godot_texture_does_not_look_encrypted() {
    let apk = with_added("godot.apk", &[]);
    let texture = [&b"GST2"[..], &noise(150_000)].concat();
    add(&apk, &[("assets/icon.ctex", &texture)]);
    let report = report(&apk);
    assert_eq!(payload(&report), ["none"], "{report}");
}

#[test]
fn only_media_with_a_valid_second_part_is_left_out() {
    let apk = with_added("media.apk", &[]);
    let noise = noise(150_000);
    // An `ftyp` box of 16 bytes, and the header of a box that holds the noise.
    let ftyp = b"\0\0\0\x10ftypisom\0\0\0\0";
    let mdat = [&150_008_u32.to_be_bytes()[..], b"mdat"].concat();
    // An Ogg page with one segment of 3 bytes.
    let page = [&b"OggS"[..], &[0; 22], &[1, 3], b"abc"].concat();
    add(
        &apk,
        &[
            ("assets/real.mp4", &[ftyp, &mdat[..], &noise].concat()),
            ("assets/fake.ttf", &[&ftyp[..], &noise].concat()),
            ("assets/real.ogg", &[&page[..], &page, &noise].concat()),
            ("assets/fake.ogg", &[&page[..], &noise].concat()),
        ],
    );
    let report = report(&apk);
    let expected = [
        "looks encrypted\t150031\tassets/fake.ogg\tno RC4 key found",
        "looks encrypted\t150016\tassets/fake.ttf\tno RC4 key found",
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
