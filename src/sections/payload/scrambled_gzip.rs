//! Finds and unpacks a gzip stream whose bytes were scrambled.
//!
//! To unscramble a file, an unpacker computes `((byte ^ first) + add) ^ last` for
//! every byte. Trying all values of the three numbers finds the right ones without
//! reading the unpacker's code. The samples seen to use this calculation are from
//! the RatHat family, where the numbers differ from app to app.
//!
//! # How does it work?
//!
//! A gzip stream starts with known bytes. For each position up to [`MAX_START`]
//! and each `first` and `add`, one known byte gives `last`, and the other known
//! bytes rule out most numbers. The rest are tried on the whole stream. gzip ends
//! with a checksum and the size of the content, so wrong numbers do not pass by
//! chance.
//!
//! Different numbers can have the same effect. Adding 128 to any two of the three
//! changes nothing, so `first` and `add` are only tried below 128. Flipping every
//! bit of `first` and `last` while negating `add` changes nothing either. The
//! numbers found can therefore differ from those in the code, so `loader` looks
//! for the ones that the code contains.
//!
//! # Trade-offs
//!
//! Only this calculation and only gzip are tried, because no other combination
//! has been seen in a sample. Plain XOR and plain addition are special cases of
//! it.

use std::{
    fmt,
    io::{self, Read},
};

use flate2::read::GzDecoder;

use crate::apk;

/// The last position tried for the start of the stream. RatHat's streams start
/// at 28, after 24 unused bytes and the length. The value is arbitrary. Below 28
/// those streams are missed, and a higher value makes a file with no stream
/// slower to check.
const MAX_START: usize = 64;

/// The first bytes of a gzip stream: two that identify it, the compression method
/// deflate, and flags that say no optional field follows.
const GZIP: [u8; 4] = [0x1f, 0x8b, 8, 0];

/// How many bytes one try counts as, besides those it unpacks. `GzDecoder` reads
/// its input in blocks of this size, so even a try that fails at once costs one.
const TRY_COST: usize = 32 << 10;

/// The numbers that unscramble a byte, as `((byte ^ first) + add) ^ last`. Only
/// the lowest 8 bits of each have an effect, but the code can contain larger or
/// negative ones.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Numbers {
    pub first: i64,
    pub add: i64,
    pub last: i64,
}

impl fmt::Display for Numbers {
    /// Formats the calculation the way `jadx` does, so that a search for one of
    /// the numbers finds the code.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.add < 0 { '-' } else { '+' };
        let (first, add, last) = (self.first, self.add.unsigned_abs(), self.last);
        write!(f, "((b ^ {first}) {sign} {add}) ^ {last}")
    }
}

/// A scrambled gzip stream in a file.
#[derive(Clone, Copy)]
pub struct Scramble {
    first: u8,
    add: u8,
    last: u8,
    /// Where the stream starts.
    start: usize,
}

impl Scramble {
    fn apply(self, byte: u8) -> u8 {
        (byte ^ self.first).wrapping_add(self.add) ^ self.last
    }

    /// Returns the numbers that [`find`] found.
    pub fn numbers(self) -> Numbers {
        Numbers {
            first: self.first.into(),
            add: self.add.into(),
            last: self.last.into(),
        }
    }

    /// Whether `numbers` unscramble every byte as `self` does.
    pub fn is_undone_by(self, numbers: Numbers) -> bool {
        let low = |number: i64| number.to_le_bytes()[0];
        let other = Scramble {
            first: low(numbers.first),
            add: low(numbers.add),
            last: low(numbers.last),
            ..self
        };
        (0..=u8::MAX).all(|byte| self.apply(byte) == other.apply(byte))
    }

    /// Unpacks the gzip stream in `data` into `content`, which is cleared first.
    /// Returns whether the stream is valid and its content has at most `limit`
    /// bytes. Adds [`TRY_COST`] and the number of bytes unpacked to `unpacked`.
    fn try_unpack(
        self,
        data: &[u8],
        limit: usize,
        content: &mut Vec<u8>,
        unpacked: &mut usize,
    ) -> bool {
        content.clear();
        let changed = Changed {
            data: data.get(self.start..).unwrap_or_default(),
            table: std::array::from_fn(|i| self.apply(i.to_le_bytes()[0])),
        };
        // One byte over the limit tells content that is too long from content
        // that ends at the limit.
        let most = limit.saturating_add(1) as u64;
        let result = GzDecoder::new(changed).take(most).read_to_end(content);
        *unpacked = unpacked.saturating_add(TRY_COST + content.len());
        result.is_ok() && content.len() <= limit
    }

    /// Unpacks the gzip stream in `data`, which must be the data that [`find`]
    /// returned these numbers for.
    pub fn unpack(self, data: &[u8]) -> Vec<u8> {
        let mut content = Vec::new();
        self.try_unpack(data, apk::MAX_INFLATED, &mut content, &mut 0);
        content
    }
}

/// Finds the numbers for `data`, and returns them with the unpacked content. Stops
/// when `unpacked` exceeds `budget`.
pub fn find(data: &[u8], budget: usize, unpacked: &mut usize) -> Option<(Scramble, Vec<u8>)> {
    // Shared by all tries, because a hostile file can make many of them unpack
    // hundreds of megabytes before they fail.
    let mut content = Vec::new();
    for (start, head) in data.windows(GZIP.len()).take(MAX_START + 1).enumerate() {
        // Neither XOR nor addition carries into the lowest bit, so all bytes have
        // it flipped or none has. This rules out 7 of 8 positions in random data
        // before any numbers are tried.
        let mut flips = head.iter().zip(GZIP).map(|(&byte, want)| (byte ^ want) & 1);
        let flip = flips.next();
        if !flips.all(|other| Some(other) == flip) {
            continue;
        }
        for first in 0..128 {
            for add in 0..128 {
                let mut scramble = Scramble {
                    first,
                    add,
                    last: 0,
                    start,
                };
                scramble.last = scramble.apply(head[0]) ^ GZIP[0];
                let mut bytes = head.iter().zip(GZIP);
                if !bytes.all(|(&byte, want)| scramble.apply(byte) == want) {
                    continue;
                }
                let limit = budget.checked_sub(*unpacked)?.min(apk::MAX_INFLATED);
                if scramble.try_unpack(data, limit, &mut content, unpacked) {
                    return Some((scramble, content));
                }
            }
        }
    }
    None
}

/// Reads `data` with every byte replaced by its value in `table`.
struct Changed<'a> {
    data: &'a [u8],
    table: [u8; 256],
}

impl Read for Changed<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.data.read(buffer)?;
        for byte in &mut buffer[..count] {
            *byte = self.table[usize::from(*byte)];
        }
        Ok(count)
    }
}
