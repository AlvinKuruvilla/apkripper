//! Saves payloads to disk.
//!
//! The names and contents come from malware, so three rules apply:
//!
//! - A name is reduced to its last part, and to characters that are safe in any
//!   shell and file system. It cannot lead out of the output directory.
//! - A file is created without permission to execute it.
//! - A file that exists is never changed, because it can hold an analyst's work.

use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
};

use super::{is_dex, open_zip};
use crate::apk;

/// The size in bytes up to which the dex files of a zip are saved one by one.
/// They are all in memory at once, so a small zip that unpacks to more could
/// use up the memory of the analysis box. The value is arbitrary.
const MAX_DEXES: usize = 512 << 20;

pub struct Saved {
    pub path: PathBuf,
    pub outcome: Outcome,
}

pub enum Outcome {
    New,
    /// The file was there with the same content.
    Unchanged,
    /// Why the file could not be saved.
    Failed(String),
}

/// Writes payloads into one directory.
pub struct Output {
    directory: PathBuf,
    /// The names given out, in lower case because macOS and Windows treat
    /// `a.dex` and `A.dex` as the same file.
    used: HashSet<String>,
}

impl Output {
    pub fn new(directory: &Path) -> Self {
        Output {
            directory: directory.to_owned(),
            used: HashSet::new(),
        }
    }

    /// Saves the payload `data`, which was called `name` in the APK. A zip that
    /// holds only dex files is saved as those files, unless they are larger than
    /// `MAX_DEXES`. Any other payload is saved whole.
    pub fn save(&mut self, name: &str, data: &[u8]) -> Vec<Saved> {
        let dexes = only_dexes(data);
        let extension = match open_zip(data) {
            _ if dexes.is_some() || is_dex(data) => ".dex",
            Some((zip, _)) if zip.by_name(b"AndroidManifest.xml").is_some() => ".apk",
            Some(_) => ".zip",
            None => ".elf",
        };
        // `b.apk` keeps its name instead of becoming `b.apk.apk`.
        let name = safe_name(name);
        let name = self.unique(name.strip_suffix(extension).unwrap_or(&name));
        if let Some(dexes) = dexes {
            let count = dexes.len();
            return (1..)
                .zip(dexes)
                .map(|(i, dex)| match count {
                    1 => self.write(&format!("{name}.dex"), &dex),
                    _ => self.write(&format!("{name}.{i}.dex"), &dex),
                })
                .collect();
        }
        vec![self.write(&format!("{name}{extension}"), data)]
    }

    /// Returns `name`, with a number if an earlier payload has the same one.
    fn unique(&mut self, name: &str) -> String {
        let mut unique = name.to_owned();
        let mut number = 2;
        while !self.used.insert(unique.to_lowercase()) {
            unique = format!("{name}-{number}");
            number += 1;
        }
        unique
    }

    fn write(&self, name: &str, data: &[u8]) -> Saved {
        let path = self.directory.join(name);
        let outcome = match create(&path, data) {
            Ok(()) => Outcome::New,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => match has_content(&path, data) {
                Ok(true) => Outcome::Unchanged,
                Ok(false) => Outcome::Failed("a different file is there".into()),
                Err(e) => Outcome::Failed(e.to_string()),
            },
            Err(e) => Outcome::Failed(e.to_string()),
        };
        Saved { path, outcome }
    }
}

/// Creates the file at `path` and the directories above it. Fails if anything is
/// at `path`, even a broken link.
fn create(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(directory) = path.parent() {
        fs::create_dir_all(directory)?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file: File = options.open(path)?;
    file.write_all(data).inspect_err(|_| {
        // On the next run, half a file would count as a different one. If
        // removing it fails too, the first error is the one to report.
        let _ = fs::remove_file(path);
    })
}

fn has_content(path: &Path, data: &[u8]) -> io::Result<bool> {
    let metadata = fs::symlink_metadata(path)?;
    let same_size = usize::try_from(metadata.len()).is_ok_and(|len| len == data.len());
    Ok(metadata.is_file() && same_size && fs::read(path)? == data)
}

/// Returns the last part of a path from the APK, with `_` in place of every
/// character that is not an ASCII letter, digit, `.`, `-` or `_`.
fn safe_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let safe = last.chars().map(|c| match c {
        'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' => c,
        _ => '_',
    });
    // File systems allow 255 bytes. 100 is arbitrary but leaves room for the
    // number and the extension.
    let safe: String = safe.take(100).collect();
    // A leading dot hides the file. A leading dash looks like an option to the
    // tool that the file is passed to.
    let safe = safe.trim_start_matches(['.', '-']);
    if safe.is_empty() {
        "payload".into()
    } else {
        safe.into()
    }
}

/// Returns the files in the zip `data` if all are dex files and together have at
/// most `MAX_DEXES` bytes.
fn only_dexes(data: &[u8]) -> Option<Vec<Vec<u8>>> {
    let (zip, _) = open_zip(data)?;
    let mut dexes = Vec::new();
    let mut total = 0_usize;
    for entry in zip.entries() {
        let mut scratch = Vec::new();
        let content = zip.read(&entry, &mut scratch, &apk::limits()).ok()?;
        total = total.checked_add(content.data.len())?;
        if !is_dex(&content.data) || total > MAX_DEXES {
            return None;
        }
        dexes.push(content.data.to_vec());
    }
    Some(dexes)
}
