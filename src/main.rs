//! A command-line triage tool for Android malware.
//!
//! Each section of the report has its own module in `sections`.
//! This file opens the APK, runs them and prints the text that `output` formats.

mod apk;
mod output;
mod sections;

use std::{
    io::{self, IsTerminal as _, Write as _},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use apkscope::{Apk, Arsc, Axml, Manifest, arsc::Config, zip::AndroidReader};
use clap::Parser;

use crate::{
    apk::Resources,
    output::{Body, Section},
    sections::{entry, loader, payload, pkg, signer, tamper},
};

/// Print facts and locations from a hostile APK.
#[derive(Parser)]
#[command(version)]
struct Args {
    apk: PathBuf,
    /// Use the screen layout even when the output is not a terminal
    #[arg(short, long)]
    pretty: bool,
    /// List every component, ELF file and loader method in the screen layout. The
    /// piped layout always does
    #[arg(short, long)]
    all: bool,
    /// Save decrypted payloads, hidden dex files, and hidden zip and APK files
    /// that contain a dex
    #[arg(short, long)]
    extract: bool,
    /// Where to save payloads [default: for app.apk, app.extracted in the
    /// current directory]
    #[arg(short, long, requires = "extract")]
    directory: Option<PathBuf>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let data = std::fs::read(&args.apk).with_context(|| format!("read {}", args.apk.display()))?;
    let screen = args.pretty || io::stdout().is_terminal();
    let directory = args.extract.then(|| {
        args.directory.unwrap_or_else(|| {
            let mut name = args.apk.file_stem().unwrap_or_default().to_owned();
            name.push(".extracted");
            name.into()
        })
    });
    let (sections, failed) = report(&data, args.all || !screen, directory.as_deref())?;
    let report = if screen {
        output::screen(&sections)
    } else {
        output::plain(&sections)
    };
    // This stream removes the colors for a pipe, a dumb terminal or `NO_COLOR`.
    match anstream::stdout().write_all(report.as_bytes()) {
        // The reader closed the pipe, as `head` does.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {}
        result => result.context("write the report")?,
    }
    anyhow::ensure!(
        failed == 0,
        "{failed} not saved; the payload section says why"
    );
    Ok(())
}

/// Returns the sections, and how many paths could not be written. Payloads are
/// saved to `directory` if there is one.
fn report(data: &[u8], all: bool, directory: Option<&Path>) -> Result<(Vec<Section>, usize)> {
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
    let dex_files = apk::dex_files(&apk);
    let entry = match parsed {
        Ok(parsed) => {
            sections.push(pkg::read(&parsed, &resources).section());
            sections.push(signer);
            let entry = entry::read(&apk, &dex_files, &parsed, &resources);
            sections.push(entry.section(all));
            Some(entry)
        }
        Err(e) => {
            sections.push(problem(&e));
            sections.push(signer);
            None
        }
    };
    let mut payload = payload::read(&apk, &dex_files, entry.as_ref());
    let loader = loader::read(&dex_files, entry.as_ref(), &payload);

    if let Some(directory) = directory {
        payload.extract(&apk, directory);
    }
    sections.push(payload.section(all, &loader.numbers));
    sections.push(loader.section(all));

    let table = table_bytes.as_ref().ok().and_then(Option::as_deref);
    let manifest = manifest.as_deref().ok();
    let rows = tamper::read(&apk, manifest, document.as_ref().ok(), table);
    sections.push(tamper::section(&rows));
    Ok((sections, payload.failed()))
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
