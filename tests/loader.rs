//! Checks the `loader` section.

mod common;

use common::{
    STARTUP, add,
    dex::{Class, Op, dex},
    half_missing, noise, report, scrambled, screen, with_added, with_changed,
};

const OBJECT: &str = "Ljava/lang/Object;";
const ACTIVITY: &str = "Landroid/app/Activity;";
const INVOKE: Op = Op::Call("Ljava/lang/reflect/Method;", "invoke");
const LOAD_DEX: Op = Op::Call("Ldalvik/system/DexClassLoader;", "<init>");
const OPEN_ASSET: Op = Op::Call("Landroid/content/res/AssetManager;", "open");
const WRITE_FILE: Op = Op::Call("Ljava/io/FileOutputStream;", "<init>");

/// The lines of the piped `loader` section, without the section name.
fn loader(report: &str) -> Vec<&str> {
    let lines = report.lines();
    lines
        .filter_map(|line| line.strip_prefix("loader\t"))
        .collect()
}

fn class(
    name: &'static str,
    superclass: &'static str,
    methods: Vec<(&'static str, Vec<Op>)>,
) -> Class {
    Class {
        name,
        superclass,
        methods,
    }
}

/// An unpacker that is reached in each way that `loader` follows, and a class
/// that nothing calls.
fn unpacker() -> Vec<u8> {
    dex(&[
        class(
            STARTUP,
            ACTIVITY,
            vec![("onCreate", vec![Op::Call("Lshell/Child;", "unpack")])],
        ),
        class("Lshell/Child;", "Lshell/Parent;", vec![]),
        class(
            "Lshell/Parent;",
            OBJECT,
            vec![
                ("<clinit>", vec![INVOKE]),
                ("read", vec![OPEN_ASSET, Op::Text("payload.json")]),
                (
                    "unpack",
                    vec![Op::Call("Lshell/Parent;", "read"), Op::New("Lshell/Task;")],
                ),
            ],
        ),
        class("Lshell/Task;", OBJECT, vec![("run", vec![WRITE_FILE])]),
        class("Llibrary/Json;", OBJECT, vec![("parse", vec![INVOKE])]),
    ])
}

#[test]
fn unpacker_is_followed_from_the_startup_class() {
    let apk = half_missing("unpacker.apk", &unpacker());
    add(&apk, &[("assets/payload.json", &noise(150_000))]);
    let expected = [
        "shell.Parent.read\treads assets\tnames assets/payload.json",
        "shell.Parent.<clinit>\treflection",
        "shell.Task.run\twrites files",
    ];
    let report = report(&apk);
    assert_eq!(loader(&report), expected, "{report}");

    let screen = screen(&apk);
    let rows = "
loader   2 classes
  shell.Parent  reflection  reads assets  names assets/payload.json
  shell.Task    writes files
";
    assert!(screen.contains(rows), "{screen}");
}

#[test]
fn app_with_its_classes_shows_only_code_that_loads_a_dex_or_names_a_payload() {
    let code = dex(&[
        class(STARTUP, ACTIVITY, vec![("onCreate", vec![INVOKE])]),
        class(
            "Lplugin/Host;",
            OBJECT,
            vec![("load", vec![LOAD_DEX, INVOKE])],
        ),
        class(
            "Lplugin/Data;",
            OBJECT,
            vec![("read", vec![Op::Text("assets/data")])],
        ),
    ]);
    let apk = with_changed("plugin.apk", "classes.dex", |_| code.clone());
    add(&apk, &[("assets/data", &noise(150_000))]);
    let expected = [
        "plugin.Data.read\tnames assets/data",
        "plugin.Host.load\tloads dex",
    ];
    let report = report(&apk);
    assert_eq!(loader(&report), expected, "{report}");
}

#[test]
fn classes_that_inherit_from_each_other_do_not_stall() {
    let code = dex(&[
        class(
            STARTUP,
            "Lshell/Loop;",
            vec![("onCreate", vec![Op::Call(STARTUP, "absent")])],
        ),
        class("Lshell/Loop;", STARTUP, vec![]),
    ]);
    let report = report(&half_missing("loop.apk", &code));
    assert_eq!(loader(&report), ["none"], "{report}");
}

#[test]
fn unreadable_dex_is_reported() {
    let apk = with_added("bad-dex.apk", &[]);
    add(&apk, &[("classes2.dex", b"not a dex")]);
    let report = report(&apk);
    assert!(
        loader(&report).contains(&"problem\tclasses2.dex not searched"),
        "{report}"
    );
}

#[test]
fn dex_with_one_long_name_for_every_string_is_searched_in_part() {
    let long = "a".repeat(60_000).leak();
    let mut code = vec![Op::Text(long)];
    code.extend((0..2_000).map(|i| Op::Text(format!("text {i}").leak())));
    let mut dex = dex(&[class(STARTUP, ACTIVITY, vec![("onCreate", code)])]);
    // The length in front of the string is 60,000 in ULEB128.
    let start = b"\xe0\xd4\x03aaaa";
    let at = dex.windows(start.len()).position(|w| w == start).unwrap();
    let at = u32::try_from(at).unwrap().to_le_bytes();
    // The table of string offsets follows the header of 0x70 bytes.
    let table = &mut dex[0x70..0x70 + 4 * 2_000];
    for offset in table.as_chunks_mut::<4>().0 {
        *offset = at;
    }
    let apk = with_changed("long-name.apk", "classes.dex", |_| dex.clone());
    add(&apk, &[("assets/data", &noise(150_000))]);
    let report = report(&apk);
    let problem = "problem\tclasses.dex searched in part: it repeats too much data";
    assert!(loader(&report).contains(&problem), "{report}");
}

#[test]
fn numbers_that_unscramble_a_payload_are_taken_from_the_code() {
    // The search finds 47, 95 and 205, which have the same effect.
    let numbers = Op::Unscramble([208, -223, 178]);
    let others = Op::Unscramble([1, 2, 3]);
    let code = dex(&[class(
        "Lshell/Codec;",
        OBJECT,
        vec![("decode", vec![numbers]), ("hash", vec![others])],
    )]);
    let apk = with_changed("numbers.apk", "classes.dex", |_| code.clone());
    let payload = scrambled([208, 33, 178], &noise(150_000));
    add(&apk, &[("assets/data", &payload)]);
    let report = report(&apk);
    assert_eq!(
        loader(&report),
        ["shell.Codec.decode\tunscrambles"],
        "{report}"
    );
    let row = "\tassets/data\t((b ^ 208) - 223) ^ 178\tholds 150 KB of an unknown type\n";
    assert!(report.contains(row), "{report}");
}
