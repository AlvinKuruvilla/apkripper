//! A command-line triage tool for Android malware.
//!
//! Each section of the report has its own module, such as `pkg` or `entry`.
//! This file opens the APK, runs them and prints the results.

mod apk;
mod entry;
mod pkg;
mod safe;
mod signer;
mod tamper;

use std::{
    fmt::{self, Write as _},
    io::{self, Write as _},
    path::PathBuf,
};

use anyhow::{Context, Result};
use apkscope::{Apk, Arsc, Axml, Manifest, arsc::Config, zip::AndroidReader};
use clap::Parser;

use crate::{apk::Resources, entry::Role, safe::Safe};

/// Print facts and locations from a hostile APK.
#[derive(Parser)]
#[command(version)]
struct Args {
    apk: PathBuf,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let data = std::fs::read(&args.apk).with_context(|| format!("read {}", args.apk.display()))?;
    let report = report(&data)?;
    match io::stdout().write_all(report.as_bytes()) {
        // The reader closed the pipe, as `head` does.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => result.context("write the report"),
    }
}

fn report(data: &[u8]) -> Result<String> {
    let limits = apk::limits();
    let apk = Apk::parse(data, &limits).context("open the APK")?;
    let mut out = String::new();

    // Only values given as references need the resource table, so a broken
    // table is reported and the rest of the report still printed.
    let table_bytes = match apk.resources_entry() {
        Some(entry) => apk::read(&apk, &entry, AndroidReader::Resources).map(Some),
        None => Ok(None),
    };
    let table = match &table_bytes {
        Ok(Some(bytes)) => Arsc::parse(bytes, &limits)
            .map(Some)
            .context("parse resources.arsc"),
        Ok(None) => Ok(None),
        Err(e) => Err(anyhow::anyhow!("{e:#}")),
    };
    if let Err(e) = &table {
        writeln!(out, "problem  {}", Safe(&format!("{e:#}")))?;
    }
    let resources = Resources {
        table: table.unwrap_or_default(),
        config: Config::default(),
    };

    let signer = signer::read(&apk);
    let manifest = apk.manifest_entry().context("find AndroidManifest.xml")?;
    let manifest = apk::read(&apk, &manifest, AndroidReader::Resources);
    let document = match &manifest {
        Ok(bytes) => Axml::parse(bytes, &limits).context("parse AndroidManifest.xml"),
        Err(e) => Err(anyhow::anyhow!("{e:#}")),
    };
    let parsed = match &document {
        Ok(document) => Manifest::new(document).context("parse AndroidManifest.xml"),
        Err(e) => Err(anyhow::anyhow!("{e:#}")),
    };
    match parsed {
        Ok(parsed) => {
            write_pkg(&mut out, &pkg::read(&parsed, &resources))?;
            write_signer(&mut out, &signer)?;
            write_entry(&mut out, &entry::read(&apk, &parsed, &resources))?;
        }
        Err(e) => {
            writeln!(out, "problem  {}", Safe(&format!("{e:#}")))?;
            write_signer(&mut out, &signer)?;
        }
    }

    let table = table_bytes.as_ref().ok().and_then(Option::as_deref);
    let manifest = manifest.as_deref().ok();
    write_tamper(
        &mut out,
        &tamper::read(&apk, manifest, document.as_ref().ok(), table),
    )?;
    Ok(out)
}

fn write_signer(out: &mut String, signer: &signer::Signer) -> fmt::Result {
    if signer.certificates.is_empty() {
        writeln!(out, "signer   none")?;
    }
    for (i, certificate) in signer.certificates.iter().enumerate() {
        if i > 0 {
            writeln!(out)?;
        }
        let title = if i == 0 { "signer" } else { "" };
        write!(out, "{title:7}  sha256   {}", certificate.sha256)?;
        if let Some(key) = certificate.public_key {
            write!(out, "  public Android key ({key})")?;
        }
        let owner = certificate.subject.as_deref().unwrap_or("?");
        let formats: Vec<_> = certificate.schemes.iter().rev().copied().collect();
        writeln!(out, "\n         owner    {}", Safe(owner))?;
        writeln!(out, "         formats  {}", formats.join(", "))?;
        let file = match certificate.unchanged {
            Some(true) => "unchanged",
            Some(false) => "changed after signing",
            None => "not checked",
        };
        writeln!(out, "         file     {file}")?;
    }
    for problem in &signer.problems {
        writeln!(out, "  problem  {}", Safe(problem))?;
    }
    Ok(())
}

fn write_tamper(out: &mut String, rows: &[tamper::Row]) -> fmt::Result {
    if rows.is_empty() {
        return writeln!(out, "tamper   none");
    }
    for (i, row) in rows.iter().enumerate() {
        let title = if i == 0 { "tamper" } else { "" };
        let name = match row.files {
            1 => Safe(&row.name).to_string(),
            files => format!("{files} {}", row.plural),
        };
        let tricks: Vec<String> = row.tricks.0.iter().map(|t| trick(t, row.files)).collect();
        // Lines up the usual names, of which AndroidManifest.xml is longest.
        writeln!(out, "{title:7}  {name:19}  {}", tricks.join(", "))?;
    }
    Ok(())
}

fn trick(trick: &tamper::Trick, files: usize) -> String {
    let mut text = trick.label.to_owned();
    // The value is the first file's, so it is left out for a group of files.
    if files == 1 && !trick.value.is_empty() {
        write!(text, " {}", Safe(&trick.value)).expect("writing to a String cannot fail");
    }
    if files == 1 && trick.count > 1 {
        write!(text, " x{}", trick.count).expect("writing to a String cannot fail");
    }
    text
}

fn write_pkg(out: &mut String, pkg: &pkg::Pkg) -> fmt::Result {
    let shown = |value: &Option<String>| Safe(value.as_deref().unwrap_or("?")).to_string();
    let code = pkg.version_code.map(|code| code.to_string());
    writeln!(out, "pkg      {}", shown(&pkg.name))?;
    writeln!(out, "label    {}", shown(&pkg.label))?;
    let (name, code) = (shown(&pkg.version_name), shown(&code));
    writeln!(out, "version  {name} ({code})")?;
    let (min, target) = (shown(&pkg.min_sdk), shown(&pkg.target_sdk));
    writeln!(out, "sdk      min {min}, target {target}")
}

fn write_entry(out: &mut String, entry: &entry::Entry) -> fmt::Result {
    let rows = &entry.components;
    let missing = rows.iter().filter(|row| row.dex.is_none()).count();
    writeln!(out, "entry    components {}, missing {missing}", rows.len())?;
    for problem in &entry.problems {
        writeln!(out, "  problem  {}", Safe(problem))?;
    }
    if !rows.iter().any(|row| row.role == Role::Launcher) {
        writeln!(out, "  no launcher activity found")?;
    }

    // With half or more missing, the present ones go first because they are
    // the likely unpacker. Half is the lowest share measured in the 55 packed
    // APKs that PLAN.md describes. A higher threshold would leave the unpacker
    // below the missing rows in the APKs at that share. A lower one would also
    // reorder the rows of APKs with a smaller share missing than any of the 55.
    let mut rows: Vec<_> = rows.iter().collect();
    if missing * 2 >= rows.len() {
        rows.sort_by_key(|row| row.dex.is_none());
    }
    let dex = |row: &entry::Row| Safe(row.dex.as_deref().unwrap_or("MISSING")).to_string();
    let width = rows.iter().map(|row| dex(row).len()).max().unwrap_or(0);
    for row in rows {
        let (dex, role) = (dex(row), row.role.name());
        write!(out, "  {dex:width$}  {role:11}  {}", Safe(&row.class))?;
        if let Some(alias) = &row.alias {
            write!(out, "  alias {}", Safe(alias))?;
        }
        if row.disabled {
            write!(out, "  disabled")?;
        }
        for name in &row.ignored_names {
            write!(out, "  ignored duplicate {}", Safe(name))?;
        }
        writeln!(out)?;
    }
    Ok(())
}
