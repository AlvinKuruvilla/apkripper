//! Finds the dex that defines each class named in the manifest.
//!
//! A packer moves an app's real classes out of the APK's dex files and loads
//! them at run time, but the manifest still has to name them. A class that is
//! in the manifest and in no dex therefore suggests a packed app. In a packed
//! app, the manifest classes that a dex still defines usually belong to the
//! unpacker. Android's own classes are in no dex of the APK either, so
//! [`FRAMEWORK`] names the ones that a manifest can use directly.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap},
};

use anyhow::{Context, Result};
use apkscope::{
    Apk, Dex, Manifest,
    manifest::{Component, ComponentKind, Item, Read, attr, lite_text},
    zip::AndroidReader,
};

use crate::{
    apk::{self, Resources},
    output::{Body, Cell, Section},
};

/// The public classes of Android that a manifest can name without a subclass in
/// the app. Without this list, an app that names `android.app.Application` would
/// look packed.
///
/// These are the subclasses of `Application`, `Activity`, `Service`,
/// `BroadcastReceiver`, `ContentProvider` and `AppComponentFactory`, and those
/// classes themselves, that are not abstract in Android 16's list of public
/// classes. Android cannot create an abstract class.
/// <https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-16.0.0_r1/core/api/current.txt>
///
/// A class that is absent from this list shows as missing. Accepting every name
/// that starts with `android.` would instead let a packer hide a missing class
/// under an invented name.
const FRAMEWORK: [&str; 22] = [
    "android.accounts.AccountAuthenticatorActivity",
    "android.app.Activity",
    "android.app.ActivityGroup",
    "android.app.AliasActivity",
    "android.app.AppComponentFactory",
    "android.app.Application",
    "android.app.ExpandableListActivity",
    "android.app.ListActivity",
    "android.app.NativeActivity",
    "android.app.TabActivity",
    "android.app.admin.DelegatedAdminReceiver",
    "android.app.admin.DeviceAdminReceiver",
    "android.app.admin.DeviceAdminService",
    "android.appwidget.AppWidgetProvider",
    "android.content.SearchRecentSuggestionsProvider",
    "android.inputmethodservice.InputMethodService",
    "android.net.VpnService",
    "android.service.carrier.CarrierMessagingClientService",
    "android.service.dreams.DreamService",
    "android.service.quicksettings.TileService",
    "android.service.voice.VoiceInteractionService",
    "android.telephony.mbms.MbmsDownloadReceiver",
];

pub struct Entry {
    pub components: Vec<Row>,
    /// What could not be read. A class shown as missing may be in there.
    pub problems: Vec<String>,
}

pub struct Row {
    pub role: Role,
    pub class: String,
    pub source: Source,
    /// The `<activity-alias>` that names this class as its target.
    pub alias: Option<String>,
    pub disabled: bool,
    /// Further attributes on the same element with the resource ID that
    /// `class` was read from. Android uses the first; other tools may show one
    /// of these.
    pub ignored_names: Vec<String>,
}

/// Where a class is defined.
pub enum Source {
    /// The name of the first dex in the APK that defines it.
    Dex(String),
    /// Android itself, for a class in [`FRAMEWORK`] that no readable dex
    /// defines.
    Framework,
    Missing,
}

/// What a class is to Android. The order is the order a cold start from the
/// home screen runs them in, and `read` sorts by it. The kinds from `Activity`
/// on start only on request (an intent or a bind), so each kind keeps manifest
/// order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Factory,
    Application,
    Provider,
    Launcher,
    Info,
    Activity,
    Service,
    Receiver,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::Factory => "factory",
            Role::Application => "application",
            Role::Provider => "provider",
            Role::Launcher => "launcher",
            Role::Info => "info",
            Role::Activity => "activity",
            Role::Service => "service",
            Role::Receiver => "receiver",
        }
    }
}

impl Entry {
    /// Formats the components for the report.
    ///
    /// Setting `all` gives each component its own row. Otherwise:
    ///
    /// - Two or more aliases of one activity in the same role share a row.
    /// - If no class is missing, rows from `Role::Activity` onward are dropped,
    ///   leaving the startup components.
    /// - A row with a duplicate attribute is never dropped or shared.
    pub fn section(&self, all: bool) -> Section {
        let mut rows: Vec<_> = self.components.iter().collect();
        let missing = rows.iter().filter(|row| row.is_missing()).count();
        let summary = match (missing, rows.len()) {
            (0, 1) => "1 component".into(),
            (0, total) => format!("{total} components"),
            (_, total) => format!("{missing} of {total} missing"),
        };
        // With half or more missing, the present ones go first because they are
        // the likely unpacker. Half is the lowest share measured in the 55
        // packed APKs that PLAN.md describes. A higher threshold would leave the
        // unpacker below the missing rows in the APKs at that share. A lower one
        // would also reorder the rows of APKs with a smaller share missing than
        // any of the 55.
        if missing * 2 >= rows.len() {
            rows.sort_by_key(|row| row.is_missing());
        }
        let total = rows.len();
        if !all && missing == 0 {
            // A duplicate attribute can be there to mislead other tools, so its
            // row stays.
            rows.retain(|row| row.role < Role::Activity || !row.ignored_names.is_empty());
        }
        let hidden = total - rows.len();
        let mut cells = if all {
            rows.into_iter().map(Row::cells).collect()
        } else {
            with_shared_alias_rows(&rows)
        };
        if hidden > 0 {
            cells.push(vec![Cell::new(format!("{hidden} more with --all"))]);
        }
        if !self.components.iter().any(|row| row.role == Role::Launcher) {
            cells.insert(0, vec![Cell::new("no launcher activity found")]);
        }
        Section {
            name: "entry",
            summary,
            body: Body::Rows {
                rows: cells,
                aligned: 2,
            },
            problems: self.problems.clone(),
        }
    }
}

/// Returns the cells of `rows`, with one row for an activity that has two or
/// more aliases in the same role.
fn with_shared_alias_rows(rows: &[&Row]) -> Vec<Vec<Cell>> {
    let mut groups: BTreeMap<(Role, &str), Vec<&Row>> = BTreeMap::new();
    for row in rows {
        // A row with a duplicate attribute is not shared, so that it can show
        // the names.
        if row.ignored_names.is_empty() {
            let group = groups.entry((row.role, &row.class)).or_default();
            group.push(row);
        }
    }
    groups.retain(|_, group| group.iter().filter(|row| row.alias.is_some()).count() > 1);

    let mut cells = Vec::new();
    let mut done = BTreeSet::new();
    for row in rows {
        let key = (row.role, row.class.as_str());
        let group = groups.get(&key).filter(|_| row.ignored_names.is_empty());
        let Some(group) = group else {
            cells.push(row.cells());
            continue;
        };
        if !done.insert(key) {
            continue;
        }
        let (aliases, activity): (Vec<&Row>, Vec<&Row>) =
            group.iter().partition(|row| row.alias.is_some());
        let mut shared = row.class_cells();
        if activity.iter().any(|row| row.disabled) {
            shared.push(Cell::new("disabled"));
        }
        let disabled = aliases.iter().filter(|row| row.disabled).count();
        let mut text = format!("{} aliases", aliases.len());
        if disabled > 0 {
            text = format!("{text} ({disabled} disabled)");
        }
        shared.push(Cell::new(text));
        cells.push(shared);
    }
    cells
}

impl Row {
    pub fn is_missing(&self) -> bool {
        matches!(self.source, Source::Missing)
    }

    fn class_cells(&self) -> Vec<Cell> {
        let source = match &self.source {
            Source::Dex(name) => Cell::new(name),
            Source::Framework => Cell::new("framework"),
            Source::Missing => Cell::bad("MISSING"),
        };
        vec![source, Cell::new(self.role.name()), Cell::new(&self.class)]
    }

    fn cells(&self) -> Vec<Cell> {
        let mut cells = self.class_cells();
        if let Some(alias) = &self.alias {
            cells.push(Cell::new(format!("alias {alias}")));
        }
        if self.disabled {
            cells.push(Cell::new("disabled"));
        }
        for name in &self.ignored_names {
            cells.push(Cell::new(format!("ignored duplicate {name}")));
        }
        cells
    }
}

pub fn read<'a>(apk: &Apk<'a>, manifest: &Manifest<'_, 'a>, resources: &Resources<'a>) -> Entry {
    let mut entry = Entry {
        components: Vec::new(),
        problems: Vec::new(),
    };
    let app = match manifest.application() {
        Ok(Some(app)) => app,
        Ok(None) => {
            entry.problems.push("no <application>".into());
            return entry;
        }
        Err(e) => {
            entry.problems.push(format!("AndroidManifest.xml: {e}"));
            return entry;
        }
    };

    // Android starts providers by descending initOrder, so each row carries it
    // as a sort key. It is 0 for every other role.
    let mut rows: Vec<(i32, Row)> = Vec::new();
    for (role, id) in [
        (Role::Factory, attr::APP_COMPONENT_FACTORY),
        (Role::Application, attr::NAME),
    ] {
        match row(role, &app.item, id, resources) {
            Ok(row) => rows.extend(row.map(|row| (0, row))),
            Err(e) => entry.problems.push(format!("AndroidManifest.xml: {e:#}")),
        }
    }
    for component in app.components() {
        // A manifest cut off half way still names the components before the cut.
        let component = match component {
            Ok(component) => component,
            Err(e) => {
                let problem = format!("AndroidManifest.xml: {e}; later components unread");
                entry.problems.push(problem);
                break;
            }
        };
        match component_row(&component, resources, &mut entry.problems) {
            Ok(row) => rows.extend(row),
            Err(e) => entry.problems.push(format!("AndroidManifest.xml: {e:#}")),
        }
    }
    rows.sort_by_key(|(init_order, row)| (row.role, Reverse(*init_order)));
    entry.components = rows.into_iter().map(|(_, row)| row).collect();

    locate(apk, &mut entry);
    entry
}

fn component_row<'a>(
    component: &Component<'_, 'a>,
    resources: &Resources<'a>,
    problems: &mut Vec<String>,
) -> Result<Option<(i32, Row)>> {
    // An alias has no class of its own. Android starts its target.
    let (mut role, id) = match component.kind() {
        ComponentKind::Activity => (Role::Activity, attr::NAME),
        ComponentKind::ActivityAlias => (Role::Activity, attr::TARGET_ACTIVITY),
        ComponentKind::Service => (Role::Service, attr::NAME),
        ComponentKind::Receiver => (Role::Receiver, attr::NAME),
        ComponentKind::Provider => (Role::Provider, attr::NAME),
        kind => anyhow::bail!("component kind {kind:?} is not supported"),
    };
    if role == Role::Activity {
        match activity_role(component) {
            Ok(activity) => role = activity,
            // Damaged intent filters do not stop the activity from being listed.
            Err(e) => problems.push(format!("AndroidManifest.xml: {e:#}")),
        }
    }
    let Some(mut row) = row(role, &component.item, id, resources)? else {
        return Ok(None);
    };
    if component.kind() == ComponentKind::ActivityAlias {
        row.alias = class_name(&component.item, attr::NAME, resources)?;
    }
    let enabled = component.item.get(attr::ENABLED, resources);
    row.disabled = enabled.context("read android:enabled")?.get_boolean() == Read::Value(false);

    let mut init_order = 0;
    if role == Role::Provider {
        let value = component.item.get(attr::INIT_ORDER, resources);
        if let Read::Value(order) = value.context("read android:initOrder")?.get_int() {
            init_order = order;
        }
    }
    Ok(Some((init_order, row)))
}

fn row<'a>(
    role: Role,
    item: &Item<'_, 'a>,
    id: u32,
    resources: &Resources<'a>,
) -> Result<Option<Row>> {
    let Some(class) = class_name(item, id, resources)? else {
        return Ok(None);
    };
    let same_id = item
        .element
        .attributes()
        .flatten()
        .filter(|a| a.resource_id().is_some_and(|found| found.0 == id));
    let ignored_names = same_id
        .skip(1)
        .map(|a| {
            let mut name = String::new();
            lite_text(&a)
                .write(&mut name)
                .expect("writing to a String cannot fail");
            name
        })
        .collect();
    Ok(Some(Row {
        role,
        class,
        source: Source::Missing,
        alias: None,
        disabled: false,
        ignored_names,
    }))
}

fn class_name<'a>(
    item: &Item<'_, 'a>,
    id: u32,
    resources: &Resources<'a>,
) -> Result<Option<String>> {
    let mut name = String::new();
    let found = item
        .write_class_name(id, resources, &mut name)
        .context("read a class name")?;
    Ok(found.then_some(name))
}

/// Classifies an activity by the categories in its `MAIN` intent filters:
///
/// - `Launcher` if it has `LAUNCHER` or `LEANBACK_LAUNCHER`, so the home screen
///   of a phone or a TV shows an icon for it.
/// - `Info` if it has `INFO` and neither of those. It has no icon, but another
///   app, such as the dropper that installed this one, can open it with
///   `getLaunchIntentForPackage`, which tries `INFO` before `LAUNCHER`:
///   <https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-15.0.0_r1/core/java/android/app/ApplicationPackageManager.java#297>
/// - `Activity` otherwise.
fn activity_role(component: &Component<'_, '_>) -> Result<Role> {
    let mut role = Role::Activity;
    for filter in component.intent_filters() {
        let filter = filter.context("read an intent filter")?;
        let main = filter
            .actions()
            .flatten()
            .any(|a| lite_text(&a).eq_str("android.intent.action.MAIN"));
        if !main {
            continue;
        }
        for category in filter.categories().flatten() {
            let name = lite_text(&category);
            if name.eq_str("android.intent.category.LAUNCHER")
                || name.eq_str("android.intent.category.LEANBACK_LAUNCHER")
            {
                return Ok(Role::Launcher);
            }
            if name.eq_str("android.intent.category.INFO") {
                role = Role::Info;
            }
        }
    }
    Ok(role)
}

/// Fills in the source of each class. When several dex files define it, Android
/// uses the first.
fn locate(apk: &Apk<'_>, entry: &mut Entry) {
    let mut wanted: HashMap<String, Option<String>> = entry
        .components
        .iter()
        .map(|row| (descriptor(&row.class), None))
        .collect();
    let mut found_dex = false;
    for dex_entry in apk.dex_entries() {
        found_dex = true;
        let name = dex_entry.name_str().into_owned();
        let result = apk::read(apk, &dex_entry, AndroidReader::Extraction)
            .and_then(|data| search(&data, &name, &mut wanted));
        if let Err(e) = result {
            entry.problems.push(format!("{name}: {e:#}"));
        }
    }
    if !found_dex {
        entry.problems.push("no classes.dex".into());
    }
    for row in &mut entry.components {
        row.source = match wanted.get(&descriptor(&row.class)).cloned().flatten() {
            Some(name) => Source::Dex(name),
            None if FRAMEWORK.contains(&row.class.as_str()) => Source::Framework,
            None => Source::Missing,
        };
    }
}

/// Sets each class in `wanted` that the dex in `data` defines to `name`, unless
/// it is already set.
pub fn search(data: &[u8], name: &str, wanted: &mut HashMap<String, Option<String>>) -> Result<()> {
    let (dex, _) = Dex::parse_with(data, &apk::limits()).context("parse the header")?;
    // A valid dex stores each class name once, so all names together are
    // shorter than the file. A damaged class list can point every class at the
    // same long string, which would be read once per class.
    let mut budget = data.len();
    let mut unreadable = 0_usize;
    for class in dex.classes() {
        let Ok(class) = class.descriptor() else {
            unreadable += 1;
            continue;
        };
        budget = budget
            .checked_sub(class.raw().len())
            .context("class names exceed the file size; stopped")?;
        if let Some(slot) = wanted.get_mut(&*class.to_str_lossy()) {
            slot.get_or_insert_with(|| name.to_owned());
        }
    }
    anyhow::ensure!(unreadable == 0, "{unreadable} class names unreadable");
    Ok(())
}

/// The name of a class inside a dex: `com.example.Main` is `Lcom/example/Main;`.
pub fn descriptor(class: &str) -> String {
    format!("L{};", class.replace('.', "/"))
}
