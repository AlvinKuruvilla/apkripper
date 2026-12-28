//! Access to the files inside an APK.
//!
//! Samples often have false values in their zip headers, so [`read`] follows
//! the same rules as Android's own zip code. [`limits`] caps how much a sample
//! can make the tool unpack and parse.

use anyhow::{Context, Result};
use apkscope::{
    Apk, Arsc, Limits, Platform,
    arsc::Config,
    manifest::{Resolve, TableResolver, Typed},
    res::value::ResId,
    zip::{AndroidReader, Entry},
};

/// Bounds on the work one APK can cause. Except for the string limit, which
/// comes from the JVM, all values are arbitrary, chosen far above what real
/// apps need. A lower value makes a large app unreadable. A higher one lets a
/// small file use up the memory of the analysis box.
pub fn limits() -> Limits {
    Limits::NONE
        .with_zip_entries(1_000_000)
        .with_inflate_bytes(512 << 20)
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
