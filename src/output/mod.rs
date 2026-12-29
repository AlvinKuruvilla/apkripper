//! Formats the report, for a screen or for another program.
//!
//! On a screen, a section is a heading with its rows or labeled fields indented
//! below it, except a title section, which is one line without a heading. For
//! another program, such as `grep`, each line starts with the name of its
//! section and has tabs between the values:
//!
//! ```text
//! screen                      another program
//!
//! entry    1 of 2 missing
//!   classes.dex  launcher     entry<TAB>classes.dex<TAB>launcher
//!   MISSING      service      entry<TAB>MISSING<TAB>service
//! ```
//!
//! A [`Cell`] can hold any text from the APK. Both forms escape it here, so a
//! tab or a terminal code in a file name cannot add a column or change color.

mod safe;

use std::fmt::Write as _;

use anstyle::{AnsiColor, Style};
use unicode_width::UnicodeWidthStr;

use safe::{Safe, is_escaped};

const HEADING: Style = Style::new().bold();
const LABEL: Style = Style::new().dimmed();
const BAD: Style = AnsiColor::Red.on_default().bold();
const GOOD: Style = AnsiColor::Green.on_default().bold();
const SAVED: Style = AnsiColor::Cyan.on_default();
const PROBLEM: Style = AnsiColor::Yellow.on_default();
/// Marks an escape, because the same characters could also be in the name.
const ESCAPE: Style = AnsiColor::Magenta.on_default();

const INFALLIBLE: &str = "writing to a String cannot fail";

/// One value.
pub struct Cell {
    text: String,
    style: Style,
    /// The exact value of a number that `text` rounds.
    number: Option<usize>,
    nested: bool,
}

impl Cell {
    pub fn new(text: impl Into<String>) -> Self {
        Cell {
            text: text.into(),
            style: Style::new(),
            number: None,
            nested: false,
        }
    }

    /// Makes this the first cell of a row that belongs to the row above. A
    /// screen indents the row further and does not align its columns.
    pub fn nested(self) -> Self {
        Cell {
            nested: true,
            ..self
        }
    }

    /// A number that a screen shows rounded, as `text`. In an aligned column it
    /// is aligned right. Piped output has the exact number, so that `sort -n`
    /// works on it.
    pub fn number(text: impl Into<String>, number: usize) -> Self {
        Cell {
            number: Some(number),
            ..Cell::new(text)
        }
    }

    /// A value shown in red on a screen.
    pub fn bad(text: impl Into<String>) -> Self {
        Cell {
            style: BAD,
            ..Cell::new(text)
        }
    }

    /// A proven result, shown in green on a screen.
    pub fn good(text: impl Into<String>) -> Self {
        Cell {
            style: GOOD,
            ..Cell::new(text)
        }
    }

    /// The path of a saved file, shown in cyan on a screen.
    pub fn saved(path: impl Into<String>) -> Self {
        Cell {
            style: SAVED,
            ..Cell::new(path)
        }
    }

    /// The columns this takes up on a screen. A Chinese character takes two.
    fn width(&self) -> usize {
        Safe(&self.text).to_string().width()
    }

    fn write(&self, out: &mut String) {
        let mut rest = self.text.as_str();
        while let Some(c) = rest.chars().next() {
            let escaped = is_escaped(c);
            let end = rest.find(|c| is_escaped(c) != escaped);
            let (run, after) = rest.split_at(end.unwrap_or(rest.len()));
            let style = if escaped { ESCAPE } else { self.style };
            write!(out, "{style}{}{style:#}", Safe(run)).expect(INFALLIBLE);
            rest = after;
        }
    }
}

/// A labeled value inside a record.
pub struct Field {
    pub label: &'static str,
    pub value: Cell,
    /// Extra text after the value.
    pub note: Option<Cell>,
}

pub enum Body {
    /// Values on one line without a heading.
    Title(Vec<Cell>),
    /// One line each. The first `aligned` columns are lined up.
    Rows {
        rows: Vec<Vec<Cell>>,
        aligned: usize,
    },
    /// One line for each field on a screen, one for each record otherwise.
    Records(Vec<Vec<Field>>),
}

pub struct Section {
    pub name: &'static str,
    /// Text beside the heading. Only a screen shows it, unless the section has
    /// no rows or records.
    pub summary: String,
    pub body: Body,
    /// What could not be read.
    pub problems: Vec<String>,
}

/// Returns the report for a screen, with color codes.
pub fn screen(sections: &[Section]) -> String {
    let mut out = String::new();
    for (i, section) in sections.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        if let Body::Title(cells) = &section.body {
            write_cells(&mut out, cells, 0, &[]);
        } else {
            let name = section.name;
            write!(out, "{HEADING}{name}{HEADING:#}").expect(INFALLIBLE);
            if !section.summary.is_empty() {
                // Lines up the summaries. The longest section name has 7 letters.
                let gap = " ".repeat(9_usize.saturating_sub(name.len()));
                write!(out, "{gap}{}", Safe(&section.summary)).expect(INFALLIBLE);
            }
            out.push('\n');
        }
        for problem in &section.problems {
            writeln!(out, "  {PROBLEM}problem{PROBLEM:#}  {}", Safe(problem)).expect(INFALLIBLE);
        }
        match &section.body {
            Body::Title(_) => {}
            Body::Rows { rows, aligned } => {
                let widths: Vec<usize> = (0..*aligned)
                    .map(|column| {
                        // A row with a single cell is a sentence, not a column.
                        let cells = rows.iter().filter(|row| row.len() > 1 && !row[0].nested);
                        let cells = cells.filter_map(|row| row.get(column));
                        cells.map(Cell::width).max().unwrap_or(0)
                    })
                    .collect();
                for row in rows {
                    if row.first().is_some_and(|cell| cell.nested) {
                        write_cells(&mut out, row, 4, &[]);
                    } else {
                        write_cells(&mut out, row, 2, &widths);
                    }
                }
            }
            Body::Records(records) => {
                for (i, record) in records.iter().enumerate() {
                    if i > 0 {
                        out.push('\n');
                    }
                    write_record(&mut out, record);
                }
            }
        }
    }
    out
}

fn write_cells(out: &mut String, cells: &[Cell], indent: usize, widths: &[usize]) {
    out.push_str(&" ".repeat(indent));
    for (i, cell) in cells.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        let padding = match widths.get(i) {
            Some(width) => " ".repeat(width.saturating_sub(cell.width())),
            None => String::new(),
        };
        if cell.number.is_some() {
            out.push_str(&padding);
            cell.write(out);
        } else {
            cell.write(out);
            // Padding after the last cell would only be trailing spaces.
            if i + 1 < cells.len() {
                out.push_str(&padding);
            }
        }
    }
    out.push('\n');
}

fn write_record(out: &mut String, record: &[Field]) {
    let width = record.iter().map(|field| field.label.len()).max();
    let width = width.unwrap_or(0);
    for field in record {
        let label = field.label;
        write!(out, "  {LABEL}{label:width$}{LABEL:#}  ").expect(INFALLIBLE);
        field.value.write(out);
        if let Some(note) = &field.note {
            out.push_str("  ");
            note.write(out);
        }
        out.push('\n');
    }
}

/// Returns the report for another program.
pub fn plain(sections: &[Section]) -> String {
    let mut out = String::new();
    for section in sections {
        let mut line = |values: &[&str]| {
            out.push_str(section.name);
            for value in values {
                write!(out, "\t{}", Safe(value)).expect(INFALLIBLE);
            }
            out.push('\n');
        };
        for problem in &section.problems {
            line(&["problem", problem]);
        }
        let lines: Vec<Vec<&Cell>> = match &section.body {
            Body::Title(cells) => vec![cells.iter().collect()],
            Body::Rows { rows, .. } => rows.iter().map(|row| row.iter().collect()).collect(),
            Body::Records(records) => records
                .iter()
                .map(|record| {
                    // Notes go last, so that a missing one moves no column.
                    let values = record.iter().map(|field| &field.value);
                    let notes = record.iter().filter_map(|field| field.note.as_ref());
                    values.chain(notes).collect()
                })
                .collect(),
        };
        if lines.is_empty() {
            line(&[&section.summary]);
        }
        for cells in lines {
            let texts = cells.iter().map(|cell| match cell.number {
                Some(number) => number.to_string(),
                None => cell.text.clone(),
            });
            let texts: Vec<String> = texts.collect();
            line(&texts.iter().map(String::as_str).collect::<Vec<_>>());
        }
    }
    out
}
