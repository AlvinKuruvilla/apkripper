//! Files that hold code outside the usual places, or that could be hiding it.
//!
//! Android's class loader and linker check what a file contains and not what it
//! is called, so a file's type comes from its content here. Names only mark the
//! places where code is expected: the app's own dex files, `lib/<abi>/`, and the
//! dex files of a nested zip. A valid dex among the app's own is listed only if
//! a lot of data follows its end. Any other file is listed if it is:
//!
//! - a dex
//! - an ELF file outside `lib/<abi>/`
//! - a zip with an entry named like `classes.dex` or `classes2.dex`
//! - a large zip that cannot be read, or one with a lot of data after its end
//! - a large file of an unknown type that is as random as encrypted data
//!
//! For the last kind, `scrambled_gzip` looks for a gzip stream whose bytes were
//! scrambled, and `decrypt` looks for an RC4 key. A key is shown only
//! if the decrypted file passes [`opens`].
//!
//! # Trade-offs
//!
//! An encrypted file is listed because of how it looks, which proves nothing.
//! Compressed data of a format that [`formats`] does not know looks the same. A
//! payload that starts with the first bytes of a known format is not listed.
//!
//! The names and sizes in a zip can be false, so no file is skipped because of
//! them. This costs time. Reading stops once [`MAX_UNPACKED`] is exceeded. The
//! report then gives the number of files left unread.

mod bundle;
mod decrypt;
mod extract;
mod formats;
pub mod scrambled_gzip;

use std::{
    borrow::Cow,
    cmp::Reverse,
    collections::{HashMap, HashSet},
    path::Path,
};

use apkscope::{
    Apk, Dex,
    zip::{AndroidReader, Entry as ZipEntry, Zip},
};

use crate::{
    apk::{self, DexFile},
    output::{Body, Cell, Section},
    sections::entry::{self, Entry},
};
use extract::{Outcome, Output, Saved};
use scrambled_gzip::{Numbers, Scramble};

/// The size in bytes from which these are listed: a file that looks encrypted,
/// a zip that cannot be read, and data after the end of a zip or dex. In the
/// packed samples that PLAN.md describes, the smallest confirmed payload has
/// 200 KB. Machine learning models of up to 67 KB look encrypted too, so a much
/// lower value would list those.
const MIN_HIDDEN: usize = 100_000;

/// Bits of information per byte from which data looks encrypted. The maximum
/// is 8, and random data of `MIN_HIDDEN` bytes has more than 7.99. The value is
/// arbitrary. A lower one lists more compressed files.
const MIN_ENTROPY: f64 = 7.9;

/// How many bytes are unpacked from one APK. Arbitrary, but far above the size
/// of real apps. Without it, a small APK whose files all unpack to the limit
/// for a single file could keep the tool busy for hours.
const MAX_UNPACKED: usize = 4 << 30;

pub struct Payload {
    pub files: Vec<File>,
    /// What could not be read.
    pub problems: Vec<String>,
    /// How many classes named in the manifest are in none of the app's own dex
    /// files.
    missing: usize,
    /// Whether [`Payload::extract`] ran.
    extracted: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Dex,
    Elf,
    Apk,
    Zip,
    /// Unknown type and looks encrypted.
    Encrypted,
    /// Unknown type, found inside a scrambled file.
    Unknown,
}

impl Kind {
    fn text(self) -> &'static str {
        match self {
            Kind::Dex => "dex",
            Kind::Elf => "ELF",
            Kind::Apk => "APK",
            Kind::Zip => "zip",
            Kind::Encrypted => "looks encrypted",
            Kind::Unknown => "unknown",
        }
    }
}

/// How to get the content of a file that looks encrypted.
pub enum Method {
    /// Decrypt it with this RC4 key.
    Rc4(String),
    /// Unscramble the gzip stream in it and unpack that.
    ScrambledGzip(Scramble),
}

pub struct File {
    pub name: String,
    pub size: usize,
    /// How the file was opened, if it looked encrypted.
    pub method: Option<Method>,
    /// What is in the file. If there is a `method`, this is after using it.
    pub content: Content,
    /// The position in the APK's list of files.
    index: usize,
    /// Each path that [`Payload::extract`] tried to write for this file.
    pub saved: Vec<Saved>,
}

pub struct Content {
    pub kind: Kind,
    /// How many of the missing classes the file defines.
    pub defines: usize,
    /// What is wrong with the file.
    pub notes: Vec<String>,
    /// Whether [`Payload::extract`] tries to save the file.
    save: bool,
    /// The files inside, if this is a [`bundle`].
    parts: Vec<Part>,
}

/// A file in a [`bundle`].
pub struct Part {
    name: String,
    size: usize,
    /// `None` if the file is not one that `payload` would list.
    content: Option<Content>,
}

impl Content {
    fn new(kind: Kind) -> Self {
        Content {
            kind,
            defines: 0,
            notes: Vec::new(),
            save: false,
            parts: Vec::new(),
        }
    }
}

/// The missing classes, in the form that [`entry::search`] takes.
type Wanted = HashMap<String, Option<String>>;

/// Checks the files in `apk`. `entry` is `None` if the manifest is unreadable,
/// so no file can then be matched to the missing classes.
pub fn read(apk: &Apk<'_>, dex_files: &[DexFile<'_>], entry: Option<&Entry>) -> Payload {
    let components = entry.map_or(&[][..], |entry| &entry.components);
    let missing: Wanted = components
        .iter()
        .filter(|row| row.is_missing())
        .map(|row| (entry::descriptor(&row.class), None))
        .collect();
    let zip = apk.zip();
    let app_dex: HashMap<usize, &DexFile<'_>> = dex_files
        .iter()
        .map(|file| (file.record_offset(), file))
        .collect();
    let libraries = apk.native_libraries().map(|lib| lib.entry.record_offset());
    let libraries: HashSet<usize> = libraries.collect();

    let mut files: Vec<File> = Vec::new();
    let mut problems = Vec::new();
    let mut unreadable = 0_usize;
    let mut first_error = None;
    let mut seen = HashSet::new();
    let mut encrypted = Vec::new();
    let mut unpacked = 0_usize;
    for (i, entry) in zip.entries().enumerate() {
        if entry.is_dir() {
            continue;
        }
        if unpacked > MAX_UNPACKED {
            let left = zip.len() - i;
            let limit = size(MAX_UNPACKED);
            problems.push(format!("over {limit} unpacked; {left} files unread"));
            break;
        }
        let at = entry.record_offset();
        let read = match app_dex.get(&at) {
            Some(file) => file.read(apk),
            None => apk::read(apk, &entry, AndroidReader::Extraction).map(Cow::Owned),
        };
        let data = match read {
            Ok(data) => data,
            Err(e) => {
                unreadable += 1;
                first_error.get_or_insert_with(|| format!("{e:#}"));
                continue;
            }
        };
        unpacked = unpacked.saturating_add(data.len());

        let found = if app_dex.contains_key(&at) && is_dex(&data) {
            after_dex(&data)
        } else if libraries.contains(&at) && data.starts_with(b"\x7fELF") {
            None
        } else {
            classify(&data, &missing, &mut unpacked)
        };
        let Some(mut content) = found else {
            continue;
        };
        let name = entry.name_str().into_owned();
        // A zip can list the same file many times.
        if seen.insert((name.clone(), data.len())) {
            let mut method = None;
            if content.kind == Kind::Encrypted
                && let Some((scramble, inner)) =
                    scrambled_gzip::find(&data, MAX_UNPACKED, &mut unpacked)
            {
                content = classify_inner(&inner, &missing, &mut unpacked);
                method = Some(Method::ScrambledGzip(scramble));
            } else if content.kind == Kind::Encrypted {
                encrypted.push(Encrypted {
                    file: files.len(),
                    entry,
                    head: data[..decrypt::HEAD].to_vec(),
                });
            }
            files.push(File {
                name,
                size: data.len(),
                method,
                content,
                index: i,
                saved: Vec::new(),
            });
        }
    }
    if let Some(error) = first_error {
        problems.push(match unreadable {
            1 => error,
            count => format!("{count} files unreadable, first: {error}"),
        });
    }
    decrypt_files(
        apk,
        dex_files,
        &mut files,
        encrypted,
        &missing,
        &mut unpacked,
    );
    files.sort_by_key(|file| Reverse((file.content.defines, file.size)));
    Payload {
        files,
        problems,
        missing: missing.len(),
        extracted: false,
    }
}

/// A file that looks encrypted.
struct Encrypted<'a> {
    /// The index in [`Payload::files`].
    file: usize,
    entry: ZipEntry<'a>,
    /// The first [`decrypt::HEAD`] bytes. `MIN_HIDDEN` makes sure that there are
    /// as many.
    head: Vec<u8>,
}

/// Looks for the key of each file in `encrypted`. A file with a key gets the
/// kind, missing class count and notes of its decrypted content. A file without
/// one gets a note that says so.
fn decrypt_files(
    apk: &Apk<'_>,
    dex_files: &[DexFile<'_>],
    files: &mut [File],
    mut encrypted: Vec<Encrypted<'_>>,
    missing: &Wanted,
    unpacked: &mut usize,
) {
    if encrypted.is_empty() {
        return;
    }
    for key in decrypt::keys(apk, dex_files) {
        // RC4 combines the data with bytes that depend only on the key, so one
        // set of them serves for every file.
        let mut stream = [0; decrypt::HEAD];
        decrypt::rc4(&key, &mut stream);
        encrypted.retain(|candidate| {
            let mut head = stream;
            head.iter_mut()
                .zip(&candidate.head)
                .for_each(|(a, b)| *a ^= b);
            if !decrypt::could_be_code(&head) {
                return true;
            }
            let read = apk::read(apk, &candidate.entry, AndroidReader::Extraction);
            let Ok(mut data) = read else {
                return true;
            };
            decrypt::rc4(&key, &mut data);
            if !opens(&data) {
                return true;
            }
            let found = classify(&data, missing, unpacked);
            let file = &mut files[candidate.file];
            // `classify` returns `None` for a zip without a dex. The file stays
            // listed, because it was encrypted.
            file.content = found.unwrap_or_else(|| Content::new(Kind::Zip));
            file.content.save = true;
            file.method = Some(Method::Rc4(key.clone()));
            false
        });
    }
    for candidate in encrypted {
        let notes = &mut files[candidate.file].content.notes;
        notes.push("no RC4 key found".into());
    }
}

/// Whether `data` parses as a dex or a zip, or has the first bytes of an ELF
/// file with a valid word size, byte order and version.
fn opens(data: &[u8]) -> bool {
    if is_dex(data) {
        return Dex::parse_with(data, &apk::limits()).is_ok();
    }
    if data.starts_with(b"\x7fELF") {
        return matches!(data.get(4..7), Some([1 | 2, 1 | 2, 1]));
    }
    open_zip(data).is_some()
}

fn classify(data: &[u8], missing: &Wanted, unpacked: &mut usize) -> Option<Content> {
    if is_dex(data) {
        return Some(Content {
            defines: count_defined(&[data], missing),
            save: true,
            ..Content::new(Kind::Dex)
        });
    }
    if data.starts_with(b"\x7fELF") {
        // Not saved, because apps also ship ordinary programs and libraries
        // outside `lib/`.
        return Some(Content::new(Kind::Elf));
    }
    if data.starts_with(b"PK\x03\x04") {
        return classify_zip(data, missing, unpacked);
    }
    (!formats::is_known(data) && data.len() >= MIN_HIDDEN && entropy(data) >= MIN_ENTROPY)
        .then(|| Content::new(Kind::Encrypted))
}

/// Like [`classify`], for the content of a scrambled file. That is listed whatever
/// it is, because the app hides it.
fn classify_inner(data: &[u8], missing: &Wanted, unpacked: &mut usize) -> Content {
    if let Some(files) = bundle::files(data) {
        let parts = files.into_iter().map(|(name, data)| Part {
            name,
            size: data.len(),
            content: classify(data, missing, unpacked),
        });
        let parts: Vec<Part> = parts.collect();
        return Content {
            notes: vec![match parts.len() {
                1 => "holds 1 file".into(),
                count => format!("holds {count} files"),
            }],
            save: parts.iter().any(Part::is_saved),
            parts,
            ..Content::new(Kind::Unknown)
        };
    }
    match classify(data, missing, unpacked) {
        Some(content) if content.kind != Kind::Encrypted => content,
        _ => Content {
            notes: vec![format!("holds {} of an unknown type", size(data.len()))],
            ..Content::new(Kind::Unknown)
        },
    }
}

impl Part {
    fn is_saved(&self) -> bool {
        self.content.as_ref().is_some_and(|content| content.save)
    }
}

fn classify_zip(data: &[u8], missing: &Wanted, unpacked: &mut usize) -> Option<Content> {
    let Some((zip, end)) = open_zip(data) else {
        return (data.len() >= MIN_HIDDEN).then(|| Content {
            notes: vec!["cannot be read".into()],
            ..Content::new(Kind::Zip)
        });
    };
    let mut notes = Vec::new();
    let mut dexes = Vec::new();
    let mut has_dex_name = false;
    for entry in zip.entries().filter(|e| is_dex_name(e.name())) {
        has_dex_name = true;
        if *unpacked > MAX_UNPACKED {
            break;
        }
        let mut scratch = Vec::new();
        let read = zip.read(&entry, &mut scratch, &apk::limits());
        let content = read.map(|read| read.data.to_vec()).unwrap_or_default();
        *unpacked = unpacked.saturating_add(content.len());
        if is_dex(&content) {
            dexes.push(content);
        } else {
            notes.push(format!("{} is not a dex", entry.name_str()));
        }
    }
    let after = data.len() - end;
    if after >= MIN_HIDDEN {
        notes.push(format!("{} after the end", size(after)));
    }
    if !has_dex_name && notes.is_empty() {
        return None;
    }
    let kind = match zip.by_name(b"AndroidManifest.xml") {
        Some(_) => Kind::Apk,
        None => Kind::Zip,
    };
    let dexes: Vec<&[u8]> = dexes.iter().map(Vec::as_slice).collect();
    Some(Content {
        defines: count_defined(&dexes, missing),
        notes,
        save: !dexes.is_empty(),
        ..Content::new(kind)
    })
}

/// Returns the zip at the start of `data` and the offset where it ends.
///
/// `Zip::parse` looks for the end record only in the last 64 KB. Some packers
/// put megabytes of data after the record, so this searches the whole file.
fn open_zip(data: &[u8]) -> Option<(Zip<'_>, usize)> {
    const END: &[u8] = b"PK\x05\x06";
    let mut rest = data;
    // The signature can also occur by chance, but in random data only about once
    // in 4 GB. Sixteen tries is arbitrary. Without a limit, a file full of
    // signatures would be parsed once for each of them.
    for _ in 0..16 {
        let at = rest.windows(END.len()).rposition(|bytes| bytes == END)?;
        if let Some(&[low, high]) = data.get(at + 20..at + 22) {
            let end = at + 22 + usize::from(u16::from_le_bytes([low, high]));
            let zip = data.get(..end).map(|zip| Zip::parse(zip, &apk::limits()));
            if let Some(Ok(zip)) = zip
                && !zip.is_empty()
            {
                return Some((zip, end));
            }
        }
        rest = &data[..at];
    }
    None
}

/// Whether `name` is `classes.dex`, or the same with a number, as in
/// `classes2.dex`.
fn is_dex_name(name: &[u8]) -> bool {
    let number = name
        .strip_prefix(b"classes")
        .and_then(|rest| rest.strip_suffix(b".dex"));
    number.is_some_and(|number| number.iter().all(u8::is_ascii_digit))
}

fn is_dex(data: &[u8]) -> bool {
    data.starts_with(b"dex\n") || data.starts_with(b"cdex")
}

/// Reports a lot of data after the end that a dex gives in its header.
fn after_dex(data: &[u8]) -> Option<Content> {
    if !data.starts_with(b"dex\n") {
        return None;
    }
    let field = |at: usize| {
        let bytes = data.get(at..at + 4)?;
        let value = u32::from_le_bytes(bytes.try_into().expect("the range has 4 bytes"));
        usize::try_from(value).ok()
    };
    // Since dex version 41, one file can hold several dex files. The header is
    // then 120 bytes long and has the size of the whole file at offset 112.
    let header_size = field(36)?;
    let end = field(if header_size >= 120 { 112 } else { 32 })?;
    let after = data.len().saturating_sub(end);
    (after >= MIN_HIDDEN).then(|| Content {
        notes: vec![format!("{} after the end", size(after))],
        ..Content::new(Kind::Dex)
    })
}

/// Returns how many of the missing classes `dexes` define together.
fn count_defined(dexes: &[&[u8]], missing: &Wanted) -> usize {
    if missing.is_empty() {
        return 0;
    }
    let mut wanted = missing.clone();
    for dex in dexes {
        // A damaged dex still counts for the classes read before the error.
        let _ = entry::search(dex, "", &mut wanted);
    }
    wanted.values().filter(|found| found.is_some()).count()
}

/// Returns the Shannon entropy of `data` in bits per byte.
#[expect(clippy::cast_precision_loss, reason = "sizes stay far below 2^52")]
fn entropy(data: &[u8]) -> f64 {
    let mut counts = [0_usize; 256];
    for &byte in data {
        counts[usize::from(byte)] += 1;
    }
    let total = data.len() as f64;
    let used = counts.into_iter().filter(|&count| count > 0);
    let shares = used.map(|count| count as f64 / total);
    -shares.map(|share| share * share.log2()).sum::<f64>()
}

/// Formats a number of bytes for a person, such as `2.1 MB`.
#[expect(clippy::cast_precision_loss, reason = "sizes stay far below 2^52")]
fn size(bytes: usize) -> String {
    match bytes {
        0..1_000 => format!("{bytes} B"),
        1_000..1_000_000 => format!("{} KB", bytes / 1_000),
        _ => format!("{:.1} MB", bytes as f64 / 1e6),
    }
}

impl Payload {
    /// Saves to `directory` each decrypted file, and each dex, zip or APK that
    /// was not encrypted and has a dex. From a bundle, only such files are saved. The app's own dex files are left out.
    /// The files are read from `apk` again, so that `read` does not have to keep
    /// them all in memory.
    pub fn extract(&mut self, apk: &Apk<'_>, directory: &Path) {
        self.extracted = true;
        let mut output = Output::new(directory);
        for file in self.files.iter_mut().filter(|file| file.content.save) {
            let Some(entry) = apk.zip().entry(file.index) else {
                continue;
            };
            match apk::read(apk, &entry, AndroidReader::Extraction) {
                Ok(mut data) => {
                    match &file.method {
                        Some(Method::Rc4(key)) => decrypt::rc4(key, &mut data),
                        Some(Method::ScrambledGzip(scramble)) => {
                            data = scramble.unpack(&data);
                        }
                        None => {}
                    }
                    let parts = &file.content.parts;
                    if parts.is_empty() {
                        file.saved = output.save(&file.name, &data);
                    } else {
                        let files = bundle::files(&data).expect("`read` parsed the same data");
                        let files = parts.iter().zip(files);
                        file.saved = files
                            .filter(|(part, _)| part.is_saved())
                            .flat_map(|(_, (name, data))| output.save(&name, data))
                            .collect();
                    }
                }
                Err(e) => self.problems.push(format!("{e:#}")),
            }
        }
    }

    /// Returns how many paths [`Payload::extract`] could not write.
    pub fn failed(&self) -> usize {
        let saved = self.files.iter().flat_map(|file| &file.saved);
        saved
            .filter(|saved| matches!(saved.outcome, Outcome::Failed(_)))
            .count()
    }

    /// Formats the files for the report. Unless `all` is set, several ELF files
    /// share a row, because apps also ship ordinary programs and libraries
    /// outside `lib/`. `numbers` are those that `loader` found in the code.
    pub fn section(&self, all: bool, numbers: &[Numbers]) -> Section {
        let is_elf = |file: &&File| file.content.kind == Kind::Elf && file.method.is_none();
        let elf_count = self.files.iter().filter(is_elf).count();
        let share_elf = !all && elf_count > 1;

        let shown = self.files.iter().filter(|file| !share_elf || !is_elf(file));
        let mut rows = Vec::new();
        for file in shown {
            rows.push(self.cells(file, numbers));
            rows.extend(file.content.parts.iter().map(|part| self.part_cells(part)));
            rows.extend(file.saved.iter().map(saved_cells));
        }
        if self.extracted && self.files.iter().all(|file| file.saved.is_empty()) {
            let encrypted = self
                .files
                .iter()
                .filter(|file| file.content.kind == Kind::Encrypted);
            rows.push(vec![Cell::new(match encrypted.count() {
                0 => "nothing to save: no readable code".into(),
                1 => "nothing saved: 1 file looks encrypted, no key found".into(),
                count => format!("nothing saved: {count} files look encrypted, no key found"),
            })]);
        }
        if share_elf {
            let total = self.files.iter().filter(is_elf).map(|file| file.size).sum();
            rows.push(vec![
                Cell::new("ELF"),
                Cell::number(size(total), total),
                Cell::new(format!("{elf_count} files, listed with --all")),
            ]);
        }
        Section {
            name: "payload",
            summary: match self.files.len() {
                0 => "none".into(),
                1 => "1 file".into(),
                count => format!("{count} files"),
            },
            body: Body::Rows { rows, aligned: 2 },
            problems: self.problems.clone(),
        }
    }

    fn cells(&self, file: &File, numbers: &[Numbers]) -> Vec<Cell> {
        let mut cells = vec![
            Cell::new(match &file.method {
                Some(Method::Rc4(_)) => "RC4",
                Some(Method::ScrambledGzip(_)) => "scrambled",
                None => file.content.kind.text(),
            }),
            Cell::number(size(file.size), file.size),
            Cell::new(&file.name),
        ];
        match &file.method {
            Some(Method::Rc4(key)) => cells.push(Cell::new(format!("key \"{key}\""))),
            Some(Method::ScrambledGzip(scramble)) => {
                let in_code = numbers.iter().find(|n| scramble.is_undone_by(**n));
                let shown = in_code.copied().unwrap_or(scramble.numbers());
                cells.push(Cell::new(shown.to_string()));
                if in_code.is_none() {
                    cells.push(Cell::new("numbers not found in the code"));
                }
            }
            None => {}
        }
        cells.extend(self.content_cells(&file.content));
        cells
    }

    /// Formats a file in a bundle, for a row below the bundle's own.
    fn part_cells(&self, part: &Part) -> Vec<Cell> {
        let mut cells = vec![
            Cell::new("holds").nested(),
            Cell::number(size(part.size), part.size),
            Cell::new(&part.name),
        ];
        if let Some(content) = &part.content {
            cells.push(Cell::new(content.kind.text()));
            cells.extend(self.content_cells(content));
        }
        cells
    }

    fn content_cells(&self, content: &Content) -> Vec<Cell> {
        let mut cells = Vec::new();
        if content.defines > 0 {
            let (defines, missing) = (content.defines, self.missing);
            let text = format!("defines {defines} of {missing} missing classes");
            cells.push(Cell::good(text));
        }
        cells.extend(content.notes.iter().map(Cell::new));
        cells
    }
}

fn saved_cells(saved: &Saved) -> Vec<Cell> {
    let path = saved.path.display().to_string();
    match &saved.outcome {
        Outcome::New => vec![Cell::new("saved").nested(), Cell::saved(path)],
        Outcome::Unchanged => vec![Cell::new("already saved").nested(), Cell::saved(path)],
        Outcome::Failed(reason) => {
            vec![
                Cell::bad("not saved").nested(),
                Cell::new(path),
                Cell::new(reason),
            ]
        }
    }
}
