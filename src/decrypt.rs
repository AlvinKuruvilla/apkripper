//! Finds the RC4 key of an encrypted file among the strings of the app's dex.
//!
//! Some packers keep the RC4 key as a plain string in the app's own code.
//! PLAN.md has the evidence. Trying every string finds the key without reading
//! the unpacker's code. A key that the app computes, downloads or stores
//! in another form is not found.

use std::collections::HashSet;

use apkscope::{Apk, Dex, dex::ids::StringIdx, zip::AndroidReader};
use rc4::{KeyInit, Rc4, StreamCipher};

use crate::apk;

/// How many bytes are decrypted to rule out a wrong key. [`could_be_code`]
/// compares at most 5, so 8 is an arbitrary round number above that. Below 5,
/// no dex would match.
pub const HEAD: usize = 8;

/// Returns every distinct string in the app's dex files that RC4 accepts as a
/// key. Dex files that cannot be read are left out, because the `entry` section
/// already reports them.
pub fn keys(apk: &Apk<'_>) -> HashSet<String> {
    let mut keys = HashSet::new();
    for entry in apk.dex_entries() {
        let Ok(data) = apk::read(apk, &entry, AndroidReader::Extraction) else {
            continue;
        };
        let Ok((dex, _)) = Dex::parse_with(&data, &apk::limits()) else {
            continue;
        };
        // All strings of a valid dex together are shorter than the file. In a
        // damaged one, many entries can point into the same long string, which
        // would be read once per entry.
        let mut budget = data.len();
        for i in 0..dex.strings().len() {
            let Ok(i) = u32::try_from(i) else { break };
            let Ok(string) = dex.string(StringIdx(i)) else {
                continue;
            };
            let Some(left) = budget.checked_sub(string.raw().len()) else {
                break;
            };
            budget = left;
            if let Ok(key) = string.to_str()
                && (1..=256).contains(&key.len())
                && !keys.contains(&*key)
            {
                keys.insert(key.into_owned());
            }
        }
    }
    keys
}

/// Decrypts `data` in place.
pub fn rc4(key: &str, data: &mut [u8]) {
    let mut cipher =
        Rc4::new_from_slice(key.as_bytes()).expect("`keys` returns only lengths RC4 accepts");
    cipher.apply_keystream(data);
}

/// Whether `head` starts like a dex, a zip or an ELF file. A wrong key passes
/// about once in 2 billion tries, so `payload` also checks the whole decrypted
/// file.
pub fn could_be_code(head: &[u8]) -> bool {
    [&b"dex\n0"[..], b"PK\x03\x04", b"\x7fELF"]
        .iter()
        .any(|magic| head.starts_with(magic))
}
