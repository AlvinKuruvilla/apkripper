//! Access to the files inside an APK.
//!
//! Samples often have false values in their zip headers, so [`read`] follows
//! the same rules as Android's own zip code. [`limits`] caps how much a sample
//! can make the tool unpack and parse.

use std::borrow::Cow;

use anyhow::{Context, Result};
use apkscope::{
    Apk, Arsc, Limits, Platform,
    arsc::Config,
    manifest::{Resolve, TableResolver, Typed},
    res::value::ResId,
    zip::{AndroidReader, Entry},
};

/// The most bytes that one compressed file can unpack to. [`limits`] gives the
/// reasons.
pub const MAX_INFLATED: usize = 512 << 20;

/// Bounds on the work one APK can cause. Except for the string limit, which
/// comes from the JVM, all values are arbitrary, chosen far above what real
/// apps need. A lower value makes a large app unreadable. A higher one lets a
/// small file use up the memory of the analysis box.
pub fn limits() -> Limits {
    Limits::NONE
        .with_zip_entries(1_000_000)
        .with_inflate_bytes(MAX_INFLATED as u64)
        .with_xml_depth(256)
        .with_xml_nodes(10_000_000)
        .with_table_items(10_000_000)
        .with_table_chunks(1_000_000)
        // The longest class name the JVM allows, in bytes.
        .with_string_bytes(65_535)
        .with_value_depth(32)
        .with_reference_depth(20)
        .with_notes(10_000)
}

/// Returns the bytes `reader` gets for `entry` on the newest Android release,
/// or the bytes `Apk::read` gets if Android refuses the entry.
///
/// `Apk::read` alone is not enough. Malware gives the manifest a made-up
/// compression method, or a compressed size that disagrees with the real one.
/// `Apk::read` then returns no bytes or too few, without an error. The fallback
/// exists because an analyst still wants to see refused entries.
pub fn read(apk: &Apk<'_>, entry: &Entry<'_>, reader: AndroidReader) -> Result<Vec<u8>> {
    let mut scratch = Vec::new();
    let as_android = apk
        .zip()
        .read_as(entry, Platform::LATEST, reader, &mut scratch, &limits());
    if let Ok(read) = as_android {
        return Ok(read.data.to_vec());
    }
    let mut scratch = Vec::new();
    let read = apk
        .read(entry, &mut scratch, &limits())
        .with_context(|| format!("read {}", entry.name_str()))?;
    Ok(read.data.to_vec())
}

/// How many bytes of dex files [`dex_files`] keeps in memory. The value is
/// arbitrary, far above the 60 MB of the largest of 100 random F-Droid apps. A
/// lower one makes a large app slower to read. A higher one lets a small APK, with
/// many dex files that each unpack to the limit, use up the memory of the
/// analysis box.
const MAX_KEPT: usize = 256 << 20;

/// One of the app's own dex files.
pub struct DexFile<'a> {
    entry: Entry<'a>,
    /// The content, or `None` if it was unreadable or over [`MAX_KEPT`].
    kept: Option<Vec<u8>>,
}

/// Unpacks the app's own dex files, in the order Android searches them. Several
/// sections need them, and unpacking is most of the work on many apps.
pub fn dex_files<'a>(apk: &Apk<'a>) -> Vec<DexFile<'a>> {
    let mut room = MAX_KEPT;
    let mut files = Vec::new();
    for entry in apk.dex_entries() {
        let mut kept = None;
        if room > 0 {
            kept = read(apk, &entry, AndroidReader::Extraction).ok();
        }
        if let Some(data) = &kept {
            match room.checked_sub(data.len()) {
                Some(left) => room = left,
                // Later files are not tried either, because each try unpacks a
                // file.
                None => (room, kept) = (0, None),
            }
        }
        files.push(DexFile { entry, kept });
    }
    files
}

impl DexFile<'_> {
    pub fn name(&self) -> String {
        self.entry.name_str().into_owned()
    }

    /// The position of the file's record in the zip, which identifies it.
    pub fn record_offset(&self) -> usize {
        self.entry.record_offset()
    }

    /// Returns the content if [`dex_files`] kept it.
    pub fn kept(&self) -> Option<&[u8]> {
        self.kept.as_deref()
    }

    /// Returns the content. A file that was not kept is unpacked again, which
    /// also returns the error of an unreadable one.
    pub fn read(&self, apk: &Apk<'_>) -> Result<Cow<'_, [u8]>> {
        match &self.kept {
            Some(data) => Ok(Cow::Borrowed(data)),
            None => read(apk, &self.entry, AndroidReader::Extraction).map(Cow::Owned),
        }
    }
}

/// The resource table, used to follow a manifest value such as `@string/name`.
/// Without a readable table, references stay unresolved.
pub struct Resources<'a> {
    pub table: Option<Arsc<'a>>,
    pub config: Config,
}

impl<'a> Resolve<'a> for Resources<'a> {
    fn get_resource(&self, id: ResId) -> apkscope::Result<Option<Typed<'a>>> {
        let Some(table) = &self.table else {
            return Ok(None);
        };
        let config = &self.config;
        TableResolver { table, config }.get_resource(id)
    }
}
