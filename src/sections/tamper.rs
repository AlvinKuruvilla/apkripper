//! Finds malformed zip records, manifest chunks and resource table chunks.
//!
//! Malware damages these on purpose. Android skips the damage and installs the
//! app, but many analysis tools stop at it. The manifest and the resource table
//! are walked here chunk by chunk, using only the chunk headers, so a file that
//! `apkscope` refuses to parse is still checked.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashSet},
};

use apkscope::{
    Apk, Axml,
    axml::Event,
    note::NoteKind,
    zip::{Entry, Zip},
};

use crate::output::{Body, Cell, Section};

/// One kind of damage in a file.
pub struct Trick {
    pub label: &'static str,
    /// The bad value of the first occurrence, or an empty string.
    pub value: String,
    pub count: usize,
}

#[derive(Default)]
pub struct Tricks(pub Vec<Trick>);

impl Tricks {
    fn add(&mut self, label: &'static str, value: impl Into<String>) {
        match self.0.iter_mut().find(|trick| trick.label == label) {
            Some(trick) => trick.count += 1,
            None => self.0.push(Trick {
                label,
                value: value.into(),
                count: 1,
            }),
        }
    }
}

/// A damaged file, or several with the same damage.
pub struct Row {
    /// The name of the first file.
    pub name: String,
    pub files: usize,
    pub tricks: Tricks,
    /// What to call the files when there are several.
    pub plural: &'static str,
}

impl Row {
    fn cells(&self) -> Vec<Cell> {
        let name = match self.files {
            1 => self.name.clone(),
            files => format!("{files} {}", self.plural),
        };
        let tricks = self.tricks.0.iter().map(|trick| {
            let mut text = trick.label.to_owned();
            // The value is the first file's, so a group of files omits it.
            if self.files == 1 && !trick.value.is_empty() {
                text = format!("{text} {}", trick.value);
            }
            if self.files == 1 && trick.count > 1 {
                text = format!("{text} x{}", trick.count);
            }
            text
        });
        let tricks: Vec<String> = tricks.collect();
        vec![Cell::new(name), Cell::new(tricks.join(", "))]
    }
}

pub fn section(rows: &[Row]) -> Section {
    let summary = match rows.iter().map(|row| row.files).sum::<usize>() {
        0 => "none".into(),
        1 => "1 file".into(),
        files => format!("{files} files"),
    };
    Section {
        name: "tamper",
        summary,
        body: Body::Rows {
            rows: rows.iter().map(Row::cells).collect(),
            aligned: 1,
        },
        problems: Vec::new(),
    }
}

/// Damaged files, one row for each set of damage.
struct Groups {
    plural: &'static str,
    rows: BTreeMap<Vec<&'static str>, Row>,
}

impl Groups {
    fn new(plural: &'static str) -> Self {
        let rows = BTreeMap::new();
        Groups { plural, rows }
    }

    fn add(&mut self, name: &str, tricks: Tricks) {
        if tricks.0.is_empty() {
            return;
        }
        let labels = tricks.0.iter().map(|trick| trick.label).collect();
        self.rows
            .entry(labels)
            .and_modify(|row| row.files += 1)
            .or_insert_with(|| Row {
                name: name.to_owned(),
                files: 1,
                tricks,
                plural: self.plural,
            });
    }

    /// The rows, largest group first.
    fn into_rows(self) -> Vec<Row> {
        let mut rows: Vec<Row> = self.rows.into_values().collect();
        rows.sort_by_key(|row| Reverse(row.files));
        rows
    }
}

const MANIFEST: &str = "AndroidManifest.xml";
const RESOURCES: &str = "resources.arsc";

/// Lists the damaged files: the zip itself, the manifest, the resource table,
/// the dex files, then the other files. Dex files with the same damage share a
/// row. Other files with the same damage share one too.
pub fn read(
    apk: &Apk<'_>,
    manifest: Option<&[u8]>,
    document: Option<&Axml<'_>>,
    table: Option<&[u8]>,
) -> Vec<Row> {
    let zip = apk.zip();
    let parents = files_used_as_folders(zip);
    let dex_names: HashSet<_> = apk.dex_entries().map(|entry| entry.name_str()).collect();
    let mut manifest_tricks = Tricks::default();
    let mut table_tricks = Tricks::default();
    let mut dex_files = Groups::new("dex files");
    // Samples can hold thousands of decoy files, so the others are grouped.
    let mut others = Groups::new("other files");
    for entry in zip.entries() {
        let name = entry.name_str();
        match name.as_ref() {
            MANIFEST => check_entry(&entry, &parents, &mut manifest_tricks),
            RESOURCES => check_entry(&entry, &parents, &mut table_tricks),
            _ => {
                let mut tricks = Tricks::default();
                check_entry(&entry, &parents, &mut tricks);
                if dex_names.contains(&name) {
                    dex_files.add(&name, tricks);
                } else {
                    others.add(&name, tricks);
                }
            }
        }
    }

    if let Some(data) = manifest {
        check_manifest(data, &mut manifest_tricks);
    }
    if let Some(document) = document {
        check_names(document, &mut manifest_tricks);
    }
    if let Some(data) = table {
        check_table(data, &mut table_tricks);
    }

    let mut rows = Vec::new();
    for (name, tricks) in [
        ("zip", check_zip(zip)),
        (MANIFEST, manifest_tricks),
        (RESOURCES, table_tricks),
    ] {
        let mut single = Groups::new("");
        single.add(name, tricks);
        rows.extend(single.into_rows());
    }
    rows.extend(dex_files.into_rows());
    rows.extend(others.into_rows());
    rows
}

fn check_zip(zip: &Zip<'_>) -> Tricks {
    let mut tricks = Tricks::default();
    let used = zip.eocd().offset();
    if zip.end_records().len() > 1 || zip.last_eocd_signature() != used {
        tricks.add("several end records", "");
    } else if find(zip.data(), b"PK\x05\x06", used + 4).is_some() {
        tricks.add("fake end record in the comment", "");
    }
    let directory = zip.directory();
    if zip.eocd64().is_none() && directory.end < used {
        let extra = used - directory.end;
        tricks.add("extra bytes after the file list", format!("({extra})"));
    }
    for note in zip.notes().iter() {
        match note.kind {
            NoteKind::TrailingData => tricks.add("extra bytes after the end", ""),
            NoteKind::DiskNumber => tricks.add("invalid disk number", ""),
            NoteKind::OverlappingEntries => tricks.add("overlapping files", ""),
            NoteKind::DirectoryCountDiffers => {
                let (declared, actual) = (note.declared, note.actual);
                tricks.add("file count", format!("{declared} (found {actual})"));
            }
            // The other kinds are reported per file by `check_entry`, or also
            // occur in untampered APKs (`GapBetweenEntries`, `PrefixData`).
            _ => {}
        }
    }
    tricks
}

fn find(data: &[u8], pattern: &[u8], from: usize) -> Option<usize> {
    data.get(from..)?
        .windows(pattern.len())
        .position(|window| window == pattern)
}

/// The files whose name is also a folder of another file. Tools that unpack
/// the APK to disk cannot create both.
fn files_used_as_folders<'a>(zip: &Zip<'a>) -> HashSet<&'a [u8]> {
    let names: BTreeSet<&[u8]> = zip.entries().map(|entry| entry.name()).collect();
    names
        .iter()
        .filter(|name| !name.is_empty() && !name.ends_with(b"/"))
        .filter(|name| {
            let folder = [name, b"/".as_slice()].concat();
            names
                .range(folder.as_slice()..)
                .next()
                .is_some_and(|next| next.starts_with(&folder))
        })
        .copied()
        .collect()
}

fn check_entry(entry: &Entry<'_>, parents: &HashSet<&[u8]>, tricks: &mut Tricks) {
    let known = |method| matches!(method, 0 | 8);
    let central = entry.central();
    let local = entry.local().ok();
    let encrypted = |flags| flags & 1 != 0;
    if encrypted(central.flags()) || local.as_ref().is_some_and(|l| encrypted(l.flags())) {
        tricks.add("encryption flag set", "");
    }

    let method = central.method();
    let local_method = local.as_ref().map_or(method, |l| l.method());
    if let Some(bad) = [method, local_method].into_iter().find(|&m| !known(m)) {
        tricks.add("invalid compression method", bad.to_string());
    } else if method != local_method {
        tricks.add(
            "two compression methods",
            format!("({method}, {local_method})"),
        );
    }
    let (packed, size) = (entry.compressed_size(), entry.uncompressed_size());
    if method == 0 && packed != size {
        tricks.add("uncompressed, but two sizes", format!("({packed}, {size})"));
    }

    if local.is_none() {
        tricks.add("no local header", "");
    } else if entry.local_name() != Some(entry.name()) {
        tricks.add("two names", "");
    }
    if entry.duplicate_rank() > 0 {
        tricks.add("listed more than once", "");
    }
    if std::str::from_utf8(entry.name()).is_err() {
        tricks.add("name is not UTF-8", "");
    }
    if parents.contains(entry.name()) {
        tricks.add("also used as a folder", "");
    }
}

// Chunk types, from `ResourceTypes.h` in Android's `libs/androidfw`.
const POOL: u16 = 0x0001;
const TABLE: u16 = 0x0002;
const XML: u16 = 0x0003;
const XML_START_ELEMENT: u16 = 0x0102;
const XML_END_ELEMENT: u16 = 0x0103;
const XML_RESOURCE_MAP: u16 = 0x0180;
const TABLE_PACKAGE: u16 = 0x0200;
const TABLE_TYPE: u16 = 0x0201;

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let bytes = data.get(at..)?.first_chunk()?;
    Some(u16::from_le_bytes(*bytes))
}

fn u32_at(data: &[u8], at: usize) -> Option<usize> {
    let bytes = data.get(at..)?.first_chunk()?;
    usize::try_from(u32::from_le_bytes(*bytes)).ok()
}

struct Chunk<'a> {
    kind: u16,
    header: usize,
    data: &'a [u8],
}

/// Splits `data` into chunks. Stops at the first chunk whose size cannot be
/// right, because nothing says where the next one starts.
fn chunks<'a>(mut data: &'a [u8], tricks: &mut Tricks) -> Vec<Chunk<'a>> {
    let mut chunks = Vec::new();
    while !data.is_empty() {
        let (Some(kind), Some(header), Some(size)) =
            (u16_at(data, 0), u16_at(data, 2), u32_at(data, 4))
        else {
            tricks.add("cut off inside a chunk", "");
            break;
        };
        let header = usize::from(header);
        if header < 8 || size < header {
            tricks.add("invalid chunk size", size.to_string());
            break;
        }
        let Some((chunk, rest)) = data.split_at_checked(size) else {
            tricks.add("cut off inside a chunk", "");
            break;
        };
        chunks.push(Chunk {
            kind,
            header,
            data: chunk,
        });
        data = rest;
    }
    chunks
}

/// Checks the outer chunk and returns what it holds.
fn open<'a>(data: &'a [u8], kind: u16, tricks: &mut Tricks) -> &'a [u8] {
    let (Some(found), Some(header), Some(size)) =
        (u16_at(data, 0), u16_at(data, 2), u32_at(data, 4))
    else {
        tricks.add("cut off inside a chunk", "");
        return &[];
    };
    if found != kind {
        tricks.add("invalid file type", format!("{found:#x}"));
    }
    if size < data.len() {
        let extra = data.len() - size;
        tricks.add("extra bytes after the end", format!("({extra})"));
    } else if size > data.len() {
        tricks.add("invalid file size", size.to_string());
    }
    let end = size.min(data.len());
    data.get(usize::from(header)..end).unwrap_or_default()
}

fn check_pool(chunk: &Chunk<'_>, tricks: &mut Tricks) {
    let field = |at| u32_at(chunk.data, at).unwrap_or(0);
    let (count, styles, strings_start) = (field(8), field(12), field(20));
    // Offsets, 4 bytes each, fill the space from the header to the strings:
    // first one per string, then one per style.
    let room = (strings_start.saturating_sub(chunk.header) / 4).saturating_sub(styles);
    if count > room {
        tricks.add("string count", format!("{count} (room for {room})"));
    }
}

fn check_manifest(data: &[u8], tricks: &mut Tricks) {
    let body = open(data, XML, tricks);
    let mut pools = 0;
    let mut depth = 0_usize;
    for chunk in chunks(body, tricks) {
        match chunk.kind {
            POOL => {
                pools += 1;
                if pools > 1 {
                    tricks.add("second string pool", "");
                } else {
                    check_pool(&chunk, tricks);
                }
            }
            XML_RESOURCE_MAP => {}
            0x0100..=0x0104 => {
                if chunk.header != 16 {
                    tricks.add("node header size", format!("{} (not 16)", chunk.header));
                }
                match chunk.kind {
                    XML_START_ELEMENT => {
                        depth += 1;
                        check_attributes(&chunk, tricks);
                    }
                    XML_END_ELEMENT => depth = depth.saturating_sub(1),
                    _ => {}
                }
            }
            kind => tricks.add("unknown chunk", format!("{kind:#x}")),
        }
    }
    if depth > 0 {
        tricks.add("elements never closed", format!("({depth})"));
    }
}

fn check_attributes(chunk: &Chunk<'_>, tricks: &mut Tricks) {
    let field = |at| u16_at(chunk.data, chunk.header + at).map(usize::from);
    let (Some(start), Some(size), Some(count)) = (field(8), field(10), field(12)) else {
        tricks.add("cut off inside a chunk", "");
        return;
    };
    if start != 20 {
        tricks.add("attribute start", format!("{start} (not 20)"));
    }
    if size != 20 {
        tricks.add("attribute size", format!("{size} (not 20)"));
    }
    let end = chunk.header + start + size * count;
    if end < chunk.data.len() {
        let extra = chunk.data.len() - end;
        tricks.add("extra bytes after attributes", format!("({extra})"));
    } else if end > chunk.data.len() {
        tricks.add("attribute count", count.to_string());
    }
}

fn check_names(document: &Axml<'_>, tricks: &mut Tricks) {
    for event in document.events().flatten() {
        let Event::StartElement(element) = event else {
            continue;
        };
        if let Some(name) = element.name().map(|name| name.to_string())
            && !is_xml_name(&name)
        {
            tricks.add("invalid element name", quoted(&name));
        }
        let mut seen = HashSet::new();
        for attribute in element.attributes().flatten() {
            let id = attribute.resource_id();
            if id.is_some_and(|id| !seen.insert(id)) {
                tricks.add("attribute given twice", "");
            }
            let name = attribute.name().map(|name| name.to_string());
            // Android finds an attribute that has a resource ID by the ID, so
            // app shrinkers leave its name empty.
            if let Some(name) = name
                && !is_xml_name(&name)
                && !(name.is_empty() && id.is_some())
            {
                tricks.add("invalid attribute name", quoted(&name));
            }
        }
    }
}

/// `name` in quotes, cut after 40 characters. The length is arbitrary. A name
/// in a sample can be 65,535 bytes long, so printing it whole would fill the
/// screen.
fn quoted(name: &str) -> String {
    match name.char_indices().nth(40) {
        Some((end, _)) => format!("{:?}...", &name[..end]),
        None => format!("{name:?}"),
    }
}

/// Whether `name` is an XML name without a namespace prefix.
fn is_xml_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_alphabetic() || c == '_')
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn check_table(data: &[u8], tricks: &mut Tricks) {
    let body = open(data, TABLE, tricks);
    let mut packages = 0;
    let mut ids = HashSet::new();
    for chunk in chunks(body, tricks) {
        match chunk.kind {
            POOL => check_pool(&chunk, tricks),
            TABLE_PACKAGE => {
                packages += 1;
                let id = u32_at(chunk.data, 8);
                if !ids.insert(id) {
                    tricks.add("package given twice", "");
                }
                check_package(&chunk, tricks);
            }
            kind => tricks.add("unknown chunk", format!("{kind:#x}")),
        }
    }
    let declared = u32_at(data, 8).unwrap_or(0);
    if declared != packages {
        tricks.add("package count", format!("{declared} (found {packages})"));
    }
}

fn check_package(package: &Chunk<'_>, tricks: &mut Tricks) {
    // 288 since Android 5.0, which added `typeIdOffset`; 284 before.
    if !matches!(package.header, 284 | 288) {
        tricks.add("package header size", package.header.to_string());
    }
    let mut types = HashSet::new();
    for chunk in chunks(&package.data[package.header..], tricks) {
        match chunk.kind {
            POOL => check_pool(&chunk, tricks),
            TABLE_TYPE => {
                check_type(&chunk, tricks);
                // A type chunk is identified by its type and configuration.
                let config = chunk.data.get(20..chunk.header);
                if !types.insert((chunk.data.get(8), config)) {
                    tricks.add("type given twice", "");
                }
            }
            // Type specs, libraries, overlayables, policies, staged aliases.
            0x0202..=0x0206 => {}
            kind => tricks.add("unknown chunk", format!("{kind:#x}")),
        }
    }
}

fn check_type(chunk: &Chunk<'_>, tricks: &mut Tricks) {
    let field = |at| u32_at(chunk.data, at).unwrap_or(0);
    // The configuration is the last part of the header and starts at 20.
    let config = field(20);
    if config + 20 != chunk.header {
        tricks.add("configuration size", config.to_string());
    }
    // Flag 2 (`FLAG_OFFSET16`) marks 2-byte entry offsets.
    let flags = chunk.data.get(9).copied().unwrap_or(0);
    let width = if flags & 2 != 0 { 2 } else { 4 };
    let count = field(12);
    if chunk.header + count * width > chunk.data.len() {
        tricks.add("resource count", count.to_string());
    }
}
