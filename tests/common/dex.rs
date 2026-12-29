//! Builds dex files whose methods only make calls, create objects, mention
//! strings and calculate. The code never runs, so it need not pass verification, which lets
//! every call be an `invoke-static` with no arguments.
//!
//! The layout is in Android's `dex_file_structs.h`:
//! <https://android.googlesource.com/platform/art/+/refs/tags/android-16.0.0_r1/libdexfile/dex/dex_file_structs.h>

use std::collections::BTreeSet;

pub enum Op {
    /// Calls a method, given as its class and name, with no parameters.
    Call(&'static str, &'static str),
    New(&'static str),
    Text(&'static str),
    /// Calculates `((v0 ^ first) + add) ^ last`.
    Unscramble([i16; 3]),
}

pub struct Class {
    /// A descriptor such as `Lcom/shell/App;`.
    pub name: &'static str,
    pub superclass: &'static str,
    /// The name and code of each method. A name that starts with `<` makes it a
    /// direct method, as constructors are. The rest are virtual.
    pub methods: Vec<(&'static str, Vec<Op>)>,
}

const HEADER: usize = 0x70;
const NO_INDEX: u32 = u32::MAX;

pub fn dex(classes: &[Class]) -> Vec<u8> {
    // The format wants strings, types and methods sorted and without duplicates.
    let mut strings = BTreeSet::from(["V"]);
    let mut types = BTreeSet::from(["V"]);
    let mut methods = BTreeSet::new();
    for class in classes {
        types.extend([class.name, class.superclass]);
        for (name, code) in &class.methods {
            methods.insert((class.name, *name));
            for op in code {
                match op {
                    Op::Call(class, name) => {
                        types.insert(class);
                        methods.insert((class, name));
                    }
                    Op::New(class) => {
                        types.insert(class);
                    }
                    Op::Text(text) => {
                        strings.insert(text);
                    }
                    Op::Unscramble(_) => {}
                }
            }
        }
    }
    strings.extend(&types);
    strings.extend(methods.iter().map(|(_, name)| *name));
    let string = |text: &str| index(&strings, &text);
    let type_ = |name: &str| index(&types, &name);
    let method = |class: &str, name: &str| index(&methods, &(class, name));

    let string_ids = HEADER;
    let type_ids = string_ids + 4 * strings.len();
    let proto_ids = type_ids + 4 * types.len();
    let method_ids = proto_ids + 12;
    let class_defs = method_ids + 8 * methods.len();
    let data_start = class_defs + 32 * classes.len();

    // Everything after the tables, which refer to it by its offset in the file.
    let mut data = Vec::new();
    let mut ids = Vec::new();
    for text in &strings {
        put(&mut ids, &[offset(data_start + data.len())]);
        leb(&mut data, offset(text.len()));
        data.extend(text.as_bytes());
        data.push(0);
    }
    put(
        &mut ids,
        &types.iter().map(|name| string(name)).collect::<Vec<_>>(),
    );
    // The only prototype has no parameters and returns nothing.
    put(&mut ids, &[string("V"), type_("V"), 0]);
    for (class, name) in &methods {
        put(&mut ids, &[type_(class), string(name)]);
    }
    for class in classes {
        let mut members = Vec::new();
        for (name, ops) in &class.methods {
            let mut code: Vec<u16> = Vec::new();
            for op in ops {
                let short = |index: u32| u16::try_from(index).unwrap();
                match op {
                    // invoke-static {}
                    Op::Call(class, name) => code.extend([0x0071, short(method(class, name)), 0]),
                    // new-instance v0
                    Op::New(class) => code.extend([0x0022, short(type_(class))]),
                    // const-string v0
                    Op::Text(text) => code.extend([0x001a, short(string(text))]),
                    // xor-int/lit16, add-int/lit16 and xor-int/lit16, each on v0
                    Op::Unscramble(numbers) => {
                        let [first, add, last] = numbers.map(i16::cast_unsigned);
                        code.extend([0x00d7, first, 0x00d0, add, 0x00d7, last]);
                    }
                }
            }
            // return-void
            code.push(0x000e);
            // Code starts at a multiple of 4.
            while !(data_start + data.len()).is_multiple_of(4) {
                data.push(0);
            }
            members.push((
                method(class.name, name),
                offset(data_start + data.len()),
                *name,
            ));
            // One register, and no parameters, exception handlers or debug info.
            data.extend([1, 0, 0, 0, 0, 0, 0, 0]);
            put(&mut data, &[0, offset(code.len())]);
            data.extend(code.iter().flat_map(|unit| unit.to_le_bytes()));
        }
        members.sort_unstable();
        let (direct, virtual_): (Vec<_>, Vec<_>) = members
            .iter()
            .partition(|(_, _, name)| name.starts_with('<'));
        let class_data = offset(data_start + data.len());
        for count in [0, 0, direct.len(), virtual_.len()] {
            leb(&mut data, offset(count));
        }
        for group in [direct, virtual_] {
            let mut last = 0;
            for (index, code, _) in group {
                // Public. Each index is stored as the difference to the last.
                for value in [index - last, 1, code] {
                    leb(&mut data, value);
                }
                last = index;
            }
        }
        let (name, superclass) = (type_(class.name), type_(class.superclass));
        put(
            &mut ids,
            &[name, 1, superclass, 0, NO_INDEX, 0, class_data, 0],
        );
    }

    let mut out = b"dex\n035\0".to_vec();
    // The checksum and the hash. `apkripper` does not check them.
    out.resize(32, 0);
    let size = offset(data_start + data.len());
    put(&mut out, &[size, offset(HEADER), 0x1234_5678, 0, 0, 0]);
    for (count, start) in [
        (strings.len(), string_ids),
        (types.len(), type_ids),
        (1, proto_ids),
        (0, 0),
        (methods.len(), method_ids),
        (classes.len(), class_defs),
        (data.len(), data_start),
    ] {
        put(&mut out, &[offset(count), offset(start)]);
    }
    assert_eq!(out.len(), HEADER);
    out.extend(ids);
    out.extend(data);
    out
}

fn index<T: Ord>(items: &BTreeSet<T>, item: &T) -> u32 {
    offset(items.iter().position(|other| other == item).unwrap())
}

fn offset(value: usize) -> u32 {
    u32::try_from(value).unwrap()
}

fn put(out: &mut Vec<u8>, values: &[u32]) {
    out.extend(values.iter().flat_map(|value| value.to_le_bytes()));
}

/// Writes a number in the variable length that dex files use, ULEB128.
fn leb(out: &mut Vec<u8>, mut value: u32) {
    while value > 0x7f {
        out.push(value.to_le_bytes()[0] | 0x80);
        value >>= 7;
    }
    out.push(value.to_le_bytes()[0]);
}
