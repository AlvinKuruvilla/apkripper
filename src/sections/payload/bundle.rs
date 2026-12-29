//! Reads the bundle of files that the packer of the RatHat family hides in an app.
//!
//! Its unpacker reads the bundle with `DataInputStream`, so every number is
//! big-endian:
//!
//! ```text
//! +-------+-------------+------+--------------+---------+----
//! | count | name length | name | content size | content | ...
//! +-------+-------------+------+--------------+---------+----
//!   4       4             n      4              m
//!         |<---------- repeated `count` times ---------->|
//! ```

/// The most files in a bundle. Each gets a row in the report. The value is
/// arbitrary, far above the 5 files of the largest bundle seen. A bundle with
/// more is reported as an unknown type.
const MAX_FILES: usize = 1000;

/// Returns the name and content of each file in the bundle `data`, or `None` if
/// it is not a bundle. The files must fill `data` exactly, so other data does not
/// pass by chance.
pub fn files(data: &[u8]) -> Option<Vec<(String, &[u8])>> {
    let (count, mut rest) = number(data)?;
    if !(1..=MAX_FILES).contains(&count) {
        return None;
    }
    let mut files = Vec::new();
    for _ in 0..count {
        let (name, content);
        (name, rest) = field(rest)?;
        (content, rest) = field(rest)?;
        files.push((str::from_utf8(name).ok()?.to_owned(), content));
    }
    rest.is_empty().then_some(files)
}

/// Splits off a number.
fn number(data: &[u8]) -> Option<(usize, &[u8])> {
    let (bytes, rest) = data.split_first_chunk()?;
    Some((usize::try_from(u32::from_be_bytes(*bytes)).ok()?, rest))
}

/// Splits off a length and as many bytes.
fn field(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = number(data)?;
    rest.split_at_checked(length)
}
