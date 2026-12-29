//! Checks `--extract`.

mod common;

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use common::{add, encrypted, noise, packed, scrambled, with_added, zip_of};

/// An empty directory for one test.
fn directory(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&path);
    fs::create_dir(&path).unwrap();
    path
}

fn apkripper(current_directory: &Path, args: &[&str], apk: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_apkripper"))
        .current_dir(current_directory)
        .args(args)
        .arg(apk)
        .output()
        .unwrap()
}

/// The names in `directory`, sorted.
fn names(directory: &Path) -> Vec<String> {
    let entries = fs::read_dir(directory).unwrap();
    let mut names: Vec<_> = entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn payloads_are_saved_only_on_request() {
    let (apk, dex) = packed("extract.apk");
    let long_dex = [dex.clone(), noise(150_000)].concat();
    let two = zip_of(&[("classes.dex", &long_dex), ("classes2.dex", &dex)]);
    let mixed = zip_of(&[("classes.dex", &dex), ("lib.so", b"\x7fELF")]);
    add(
        &apk,
        &[
            ("assets/two.json", &encrypted("attr", two)),
            ("assets/mixed.bin", &mixed),
            ("assets/plain", &dex),
            ("assets/unknown.json", &noise(150_000)),
        ],
    );
    let work = directory("extract-request");
    assert!(apkripper(&work, &[], &apk).status.success());
    assert!(names(&work).is_empty());

    let output = apkripper(&work, &["--extract"], &apk);
    assert!(output.status.success(), "{output:?}");
    let saved = work.join("extract.extracted");
    assert_eq!(
        names(&saved),
        [
            "mixed.bin.zip",
            "plain.dex",
            "two.json.1.dex",
            "two.json.2.dex"
        ]
    );
    assert_eq!(fs::read(saved.join("two.json.1.dex")).unwrap(), long_dex);
    assert_eq!(fs::read(saved.join("two.json.2.dex")).unwrap(), dex);
    assert_eq!(fs::read(saved.join("mixed.bin.zip")).unwrap(), mixed);
    let report = String::from_utf8(output.stdout).unwrap();
    let line = "payload\tsaved\textract.extracted/two.json.1.dex\n";
    assert!(report.contains(line), "{report}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::metadata(saved.join("plain.dex")).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    }
}

#[test]
fn existing_files_are_never_changed() {
    let (apk, dex) = packed("again.apk");
    add(&apk, &[("assets/plain", &dex)]);
    let work = directory("extract-again");
    let args = ["--extract", "--directory", "out"];
    assert!(apkripper(&work, &args, &apk).status.success());

    let second = apkripper(&work, &args, &apk);
    assert!(second.status.success(), "{second:?}");
    let report = String::from_utf8(second.stdout).unwrap();
    assert!(
        report.contains("payload\talready saved\tout/plain.dex\n"),
        "{report}"
    );

    fs::write(work.join("out/plain.dex"), "notes").unwrap();
    let third = apkripper(&work, &args, &apk);
    assert!(!third.status.success(), "{third:?}");
    let report = String::from_utf8(third.stdout).unwrap();
    let line = "payload\tnot saved\tout/plain.dex\ta different file is there\n";
    assert!(report.contains(line), "{report}");
    assert_eq!(fs::read(work.join("out/plain.dex")).unwrap(), b"notes");
}

#[test]
fn names_from_the_apk_cannot_leave_the_directory() {
    let (apk, dex) = packed("names-extract.apk");
    add(
        &apk,
        &[
            ("assets/../../../up", &dex),
            ("assets/..\\..\\back", &dex),
            ("assets/-rf $(id)\n", &dex),
            ("assets/..", &dex),
            ("assets/same", &dex),
            ("assets/other/SAME", &dex),
        ],
    );
    let work = directory("extract-names");
    let output = apkripper(&work, &["--extract", "--directory", "out"], &apk);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(names(&work), ["out"]);
    assert_eq!(
        names(&work.join("out")),
        [
            "SAME-2.dex",
            "back.dex",
            "payload.dex",
            "rf___id__.dex",
            "same.dex",
            "up.dex"
        ]
    );
}

#[test]
fn nothing_is_created_without_readable_code() {
    let unknown = noise(150_000);
    let one: &[(&str, &[u8])] = &[("assets/unknown.json", &unknown)];
    let two: &[(&str, &[u8])] = &[one[0], ("assets/other.json", &unknown)];
    let cases = [
        ("none", &[][..], "nothing to save: no readable code"),
        (
            "one",
            one,
            "nothing saved: 1 file looks encrypted, no key found",
        ),
        (
            "two",
            two,
            "nothing saved: 2 files look encrypted, no key found",
        ),
    ];
    for (case, files, line) in cases {
        let apk = with_added(&format!("extract-{case}.apk"), &[]);
        add(&apk, files);
        let work = directory(&format!("extract-{case}"));
        let output = apkripper(&work, &["--extract"], &apk);
        assert!(output.status.success(), "{output:?}");
        let report = String::from_utf8(output.stdout).unwrap();
        assert!(report.contains(&format!("payload\t{line}\n")), "{report}");
        assert!(names(&work).is_empty());
    }
}

/// A bundle in the layout that `bundle.rs` describes.
fn bundle(files: &[(&str, &[u8])]) -> Vec<u8> {
    let len = |len: usize| u32::try_from(len).unwrap().to_be_bytes();
    let mut out = len(files.len()).to_vec();
    for (name, content) in files {
        out.extend(len(name.len()));
        out.extend(name.as_bytes());
        out.extend(len(content.len()));
        out.extend(*content);
    }
    out
}

#[test]
fn code_in_a_scrambled_bundle_is_listed_and_saved() {
    let (apk, dex) = packed("bundle.apk");
    let manifest: (&str, &[u8]) = ("AndroidManifest.xml", b"");
    let filler = noise(150_000);
    let second = zip_of(&[manifest, ("classes.dex", &dex), ("filler", &filler)]);
    let files: [(&str, &[u8]); 3] = [
        ("b.apk", &second),
        ("page.html", b"<html>"),
        ("../../up", &dex),
    ];
    let mut cut = bundle(&files);
    cut.pop();
    add(
        &apk,
        &[
            ("assets/data", &scrambled([208, 33, 178], &bundle(&files))),
            ("assets/cut", &scrambled([208, 33, 178], &cut)),
        ],
    );
    let work = directory("extract-bundle");
    let output = apkripper(&work, &["--extract", "--directory", "out"], &apk);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(names(&work), ["out"]);
    let saved = work.join("out");
    assert_eq!(names(&saved), ["b.apk", "up.dex"]);
    assert_eq!(fs::read(saved.join("b.apk")).unwrap(), second);
    assert_eq!(fs::read(saved.join("up.dex")).unwrap(), dex);

    let report = String::from_utf8(output.stdout).unwrap();
    let (second, dex) = (second.len(), dex.len());
    let rows = format!(
        "\tholds 3 files
payload\tholds\t{second}\tb.apk\tAPK\tdefines 1 of 1 missing classes
payload\tholds\t6\tpage.html
payload\tholds\t{dex}\t../../up\tdex\tdefines 1 of 1 missing classes
payload\tsaved\tout/b.apk
payload\tsaved\tout/up.dex
"
    );
    assert!(report.contains(&rows), "{report}");
    assert!(report.contains("of an unknown type\n"), "{report}");
}
