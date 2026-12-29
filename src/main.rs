//! A command-line triage tool for Android malware.
//!
//! Each section of the report has its own module, such as `pkg` or `entry`.
//! This file opens the APK, runs them and prints the text that `output` formats.

mod apk;
mod decrypt;
mod entry;
mod output;
mod payload;
mod pkg;
mod safe;
mod signer;
mod tamper;

use std::{
    io::{self, IsTerminal as _, Write as _},
    path::PathBuf,
};

use anyhow::{Context, Result};
use apkscope::{Apk, Arsc, Axml, Manifest, arsc::Config, zip::AndroidReader};
use clap::Parser;

use crate::{
    apk::Resources,
    output::{Body, Section},
};

/// Print facts and locations from a hostile APK.
#[derive(Parser)]
#[command(version)]
struct Args {
    apk: PathBuf,
    /// Use the screen layout even when the output is not a terminal
    #[arg(short, long)]
    pretty: bool,
    /// List every component in the screen layout. The piped layout always does
    #[arg(short, long)]
    all: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let data = std::fs::read(&args.apk).with_context(|| format!("read {}", args.apk.display()))?;
    let screen = args.pretty || io::stdout().is_terminal();
    let sections = report(&data, args.all || !screen)?;
    let report = if screen {
        output::screen(&sections)
    } else {
        output::plain(&sections)
    };
    // This stream removes the colors for a pipe, a dumb terminal or `NO_COLOR`.
    match anstream::stdout().write_all(report.as_bytes()) {
        // The reader closed the pipe, as `head` does.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => result.context("write the report"),
    }
}

fn report(data: &[u8], all: bool) -> Result<Vec<Section>> {
    let limits = apk::limits();
    let apk = Apk::parse(data, &limits).context("open the APK")?;
    let mut sections = Vec::new();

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
        sections.push(problem(e));
    }
    let resources = Resources {
        table: table.unwrap_or_default(),
        config: Config::default(),
    };

    let signer = signer::read(&apk).section();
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
            sections.push(pkg::read(&parsed, &resources).section());
            sections.push(signer);
            let entry = entry::read(&apk, &parsed, &resources);
            sections.push(entry.section(all));
            sections.push(payload::read(&apk, Some(&entry)).section(all));
        }
        Err(e) => {
            sections.push(problem(&e));
            sections.push(signer);
            sections.push(payload::read(&apk, None).section(all));
        }
    }

    let table = table_bytes.as_ref().ok().and_then(Option::as_deref);
    let manifest = manifest.as_deref().ok();
    let rows = tamper::read(&apk, manifest, document.as_ref().ok(), table);
    sections.push(tamper::section(&rows));
    Ok(sections)
}

/// Builds the section that says why the manifest or the resource table could
/// not be read.
fn problem(error: &anyhow::Error) -> Section {
    Section {
        name: "problem",
        summary: format!("{error:#}"),
        body: Body::Rows {
            rows: Vec::new(),
            aligned: 0,
        },
        problems: Vec::new(),
    }
}
