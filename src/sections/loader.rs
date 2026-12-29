//! Finds the code that loads hidden code.
//!
//! Two searches find methods:
//!
//! - In every app, the dex files are searched for methods that load a dex, open
//!   an install session, unscramble a file that `payload` opened, or contain the
//!   name of a file that it lists.
//! - If at least half of the classes in the manifest are missing, calls are
//!   followed from the startup classes that are still there, which usually belong
//!   to the unpacker. All the [`Action`]s of the reached methods are shown.
//!
//! The second search exists because few unpackers call a dex loader directly.
//! Most use reflection, which ordinary libraries also do, so the calls mean
//! little outside the code that an unpacker starts.
//!
//! # Trade-offs
//!
//! The dex files are read without running the app, so code that is reached only
//! through reflection or native code is not followed. For the same reason, a file
//! name that the app decrypts or puts together at run time is not found, nor is a
//! file that is opened by its resource ID.
//!
//! A string that equals the name of a payload can mean something else. Libraries
//! that load dex files are listed too, because a list of known libraries would let
//! malware hide behind their names.

use std::{
    borrow::Cow,
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
};

use anyhow::Context;
use apkscope::{
    Dex,
    dalvik::{Index, Opcode, Operands, decode},
    dex::{
        class::Class as DexClass,
        ids::{MethodId, StringIdx, TypeIdx},
    },
};

use crate::{
    apk::{self, DexFile},
    output::{Body, Cell, Section},
    sections::{
        entry::{self, Entry, Role, Source},
        payload::{
            Method as Opened, Payload,
            scrambled_gzip::{Numbers, Scramble},
        },
    },
};

/// Something a method does, mostly by calling Android or Java. The order is the order in
/// a row of the report.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Action {
    LoadDex,
    Install,
    LoadNative,
    Reflect,
    Decrypt,
    /// Calculates with numbers that undo the scrambling of a payload.
    Unscramble,
    ReadAsset,
    WriteFile,
}

impl Action {
    fn of(class: &str, method: &str) -> Option<Self> {
        Some(match (class, method) {
            (
                "Ldalvik/system/DexClassLoader;"
                | "Ldalvik/system/PathClassLoader;"
                | "Ldalvik/system/InMemoryDexClassLoader;"
                | "Ldalvik/system/DelegateLastClassLoader;"
                | "Ldalvik/system/BaseDexClassLoader;"
                | "Ldalvik/system/DexFile;",
                "<init>" | "loadDex",
            ) => Action::LoadDex,
            ("Landroid/content/pm/PackageInstaller;", "openSession") => Action::Install,
            ("Ljava/lang/System;" | "Ljava/lang/Runtime;", "load" | "loadLibrary") => {
                Action::LoadNative
            }
            ("Ljava/lang/reflect/Method;", "invoke")
            | ("Ljava/lang/reflect/Constructor;", "newInstance")
            | ("Ljava/lang/reflect/Field;", "set") => Action::Reflect,
            ("Ljavax/crypto/Cipher;", "doFinal") => Action::Decrypt,
            ("Landroid/content/res/AssetManager;", "open" | "openFd" | "list") => Action::ReadAsset,
            ("Ljava/io/FileOutputStream;", "<init>") => Action::WriteFile,
            _ => return None,
        })
    }

    fn text(self) -> &'static str {
        match self {
            Action::LoadDex => "loads dex",
            Action::Install => "installs apps",
            Action::LoadNative => "loads native code",
            Action::Reflect => "reflection",
            Action::Decrypt => "cipher",
            Action::Unscramble => "unscrambles",
            Action::ReadAsset => "reads assets",
            Action::WriteFile => "writes files",
        }
    }

    /// Whether this is shown for a method that is not reached from a startup
    /// class. The others are common in ordinary libraries.
    fn is_rare(self) -> bool {
        matches!(self, Action::LoadDex | Action::Install | Action::Unscramble)
    }
}

/// What a method does, or all the methods of a class together.
#[derive(Clone, Default)]
struct Facts {
    actions: BTreeSet<Action>,
    /// The payload files whose names the code contains.
    names: BTreeSet<String>,
    /// How many calls lead here from a startup class.
    depth: Option<usize>,
}

impl Facts {
    fn is_empty(&self) -> bool {
        self.actions.is_empty() && self.names.is_empty()
    }

    fn add(&mut self, other: &Facts) {
        self.actions.extend(&other.actions);
        self.names.extend(other.names.iter().cloned());
        self.depth = match (self.depth, other.depth) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }

    fn cells(&self, name: String) -> Vec<Cell> {
        let mut cells = vec![Cell::new(name)];
        cells.extend(self.actions.iter().map(|action| Cell::new(action.text())));
        let names = self.names.iter();
        cells.extend(names.map(|name| Cell::new(format!("names {name}"))));
        cells
    }
}

pub struct Loader {
    /// What each method does, by class name and method name. Overloads share an
    /// entry.
    methods: BTreeMap<(String, String), Facts>,
    /// The numbers in the code that undo the scrambling of a payload.
    pub numbers: Vec<Numbers>,
    /// What was not searched.
    problems: Vec<String>,
}

/// Searches the app's dex files. `entry` is `None` if the manifest is unreadable,
/// so there are then no startup classes to follow.
pub fn read(dex_files: &[DexFile<'_>], entry: Option<&Entry>, payload: &Payload) -> Loader {
    let mut loader = Loader {
        methods: BTreeMap::new(),
        numbers: Vec::new(),
        problems: Vec::new(),
    };
    let scrambles = payload.files.iter().filter_map(|file| match file.method {
        Some(Opened::ScrambledGzip(scramble)) => Some(scramble),
        _ => None,
    });
    let scrambles: Vec<Scramble> = scrambles.collect();
    let files = file_names(dex_files, payload);
    let mut parsed = Vec::new();
    for file in dex_files {
        let name = file.name();
        // The dex is unreadable or over `apk::MAX_KEPT`. If the manifest is
        // readable, `entry` gives the error of an unreadable one.
        let Some(data) = file.kept() else {
            loader.problems.push(format!("{name} not searched"));
            continue;
        };
        match Dex::parse_with(data, &apk::limits()).context("parse") {
            Ok((dex, _)) => parsed.push((name, dex)),
            Err(_) => loader.problems.push(format!("{name} not searched")),
        }
    }
    let mut code: Vec<Code<'_, '_>> = parsed
        .iter()
        .map(|(_, dex)| Code::new(dex, &files, &scrambles))
        .collect();

    for code in &mut code {
        code.search(&mut loader.methods);
    }
    if let Some(entry) = entry.filter(|entry| entry.mostly_missing()) {
        let startup = entry.components.iter().filter(|row| {
            // The later roles do not run when the app starts.
            row.role <= Role::Launcher && matches!(row.source, Source::Dex(_))
        });
        let startup = startup.map(|row| entry::descriptor(&row.class)).collect();
        follow(&mut code, startup, &mut loader.methods);
    }
    for ((name, _), code) in parsed.iter().zip(&code) {
        loader.numbers.extend(&code.numbers);
        if code.budget == 0 {
            let text = format!("{name} searched in part: it repeats too much data");
            loader.problems.push(text);
        }
    }
    loader
}

/// Returns the strings that name a file in `payload`, each with the full name of
/// the file. Code can use the path in the APK, the path in `assets/` or the last
/// part.
fn file_names(dex_files: &[DexFile<'_>], payload: &Payload) -> HashMap<String, String> {
    // Ordinary code contains names such as `classes2.dex`.
    let own: HashSet<String> = dex_files.iter().map(DexFile::name).collect();
    let mut names = HashMap::new();
    for file in payload
        .files
        .iter()
        .filter(|file| !own.contains(&file.name))
    {
        let path = file.name.as_str();
        let asset = path.strip_prefix("assets/").unwrap_or(path);
        let last = path.rsplit('/').next().unwrap_or(path);
        for key in [path, asset, last] {
            names.insert(key.to_owned(), file.name.clone());
        }
    }
    names
}

/// How many times its own size is read from a dex. An instruction has at least 2
/// bytes and is read at most twice, so real code uses at most 2. The other 6 are
/// for names, because many methods can share a class name. That number is
/// arbitrary. A lower one would leave parts of real apps unread, and a higher one
/// gives a damaged dex more time and memory.
const READS: usize = 8;

/// The code of one dex.
struct Code<'d, 'a> {
    dex: &'d Dex<'a>,
    /// The action of a call to each method in the dex's method table.
    actions: Vec<Option<Action>>,
    /// The strings that name a payload.
    names: HashMap<StringIdx, String>,
    /// How the payloads are scrambled.
    scrambles: &'d [Scramble],
    /// The numbers found in the code that undo one of `scrambles`.
    numbers: BTreeSet<Numbers>,
    /// How much more is read: 1 for each byte of a name or string, and 2 for each
    /// method and each instruction. It starts at [`READS`] times the size of the
    /// dex. Without a limit, a small dex whose methods share code or whose names
    /// share bytes could keep the tool busy for minutes.
    budget: usize,
}

/// A method with code, and what [`Code::read`] found in it.
struct Method {
    name: String,
    /// The name with parameter and return types, which tells overloads apart.
    member: String,
    is_virtual: bool,
    facts: Facts,
    /// The class and member of each call.
    calls: Vec<(String, String)>,
    /// The classes it creates objects of.
    created: Vec<String>,
    /// Whether [`follow`] has been here.
    is_visited: bool,
}

impl<'d, 'a> Code<'d, 'a> {
    fn new(dex: &'d Dex<'a>, files: &HashMap<String, String>, scrambles: &'d [Scramble]) -> Self {
        let mut code = Code {
            dex,
            actions: Vec::new(),
            names: HashMap::new(),
            scrambles,
            numbers: BTreeSet::new(),
            budget: dex.input().len().saturating_mul(READS),
        };
        for id in dex.methods().iter() {
            let class = code.type_name(id.class_idx());
            let name = code.string(id.name_idx());
            let action = class
                .zip(name)
                .and_then(|(class, name)| Action::of(&class, &name));
            code.actions.push(action);
        }
        if !files.is_empty() {
            for i in (0..dex.strings().len()).map_while(|i| u32::try_from(i).ok()) {
                let string = code.string(StringIdx(i));
                if let Some(file) = string.and_then(|string| files.get(&*string)) {
                    code.names.insert(StringIdx(i), file.clone());
                }
            }
        }
        code
    }

    /// Takes `cost` from the budget. Returns `None` once it is used up.
    fn spend(&mut self, cost: usize) -> Option<()> {
        self.budget = self.budget.saturating_sub(cost);
        (self.budget > 0).then_some(())
    }

    fn string(&mut self, index: StringIdx) -> Option<Cow<'a, str>> {
        self.spend(1)?;
        let string = self.dex.string(index).ok()?;
        self.spend(string.raw().len())?;
        Some(string.to_str_lossy())
    }

    fn type_name(&mut self, index: TypeIdx) -> Option<Cow<'a, str>> {
        let id = self.dex.types().get(index.as_usize())?;
        self.string(id.descriptor_idx())
    }

    /// Returns the name of a method with its parameter and return types, such as
    /// `open(I)V`. `MethodRef::key` returns the same text, but reads a parameter
    /// list of any length before its cost is known.
    fn member(&mut self, id: MethodId<'a>) -> Option<String> {
        let mut member = self.string(id.name_idx())?.into_owned();
        let proto = self.dex.protos().get(id.proto_idx().as_usize())?;
        member.push('(');
        for parameter in self.dex.type_list(proto.parameters_off()).ok()?.iter() {
            member.push_str(&self.type_name(parameter)?);
        }
        member.push(')');
        member.push_str(&self.type_name(proto.return_type_idx())?);
        Some(member)
    }

    /// Whether `steps` are an XOR, an addition and an XOR that undo the scrambling
    /// of a payload. If they do, adds their numbers to `self.numbers`.
    fn unscrambles(&mut self, steps: [Option<(Opcode, i64)>; 3]) -> bool {
        use Opcode::{AddIntLit8, AddIntLit16, XorIntLit8, XorIntLit16};
        let [
            Some((XorIntLit8 | XorIntLit16, first)),
            Some((AddIntLit8 | AddIntLit16, add)),
            Some((XorIntLit8 | XorIntLit16, last)),
        ] = steps
        else {
            return false;
        };
        let numbers = Numbers { first, add, last };
        let mut scrambles = self.scrambles.iter();
        let found = scrambles.any(|scramble| scramble.is_undone_by(numbers));
        if found {
            self.numbers.insert(numbers);
        }
        found
    }

    /// Adds every method that has a rare action or names a payload.
    fn search(&mut self, found: &mut BTreeMap<(String, String), Facts>) {
        let mut actions = self.actions.iter().flatten();
        if self.names.is_empty()
            && self.scrambles.is_empty()
            && !actions.any(|action| action.is_rare())
        {
            return;
        }
        let dex = self.dex;
        for class in dex.classes() {
            let Some(class_name) = self.type_name(class.type_idx()) else {
                continue;
            };
            for mut method in self.read(&class, false) {
                method.facts.actions.retain(|action| action.is_rare());
                if !method.facts.is_empty() {
                    let key = (dotted(&class_name), method.name);
                    found.entry(key).or_default().add(&method.facts);
                }
            }
        }
    }

    /// Reads the methods of `class` that have code. Unless `follow` is set, calls
    /// and created classes are left empty, and only methods with an action or the
    /// name of a payload are returned.
    fn read(&mut self, class: &DexClass<'d, 'a>, follow: bool) -> Vec<Method> {
        let mut methods = Vec::new();
        let Ok(Some(data)) = class.data() else {
            return methods;
        };
        for method in data.methods().flatten() {
            if self.spend(2).is_none() {
                break;
            }
            if method.code_off == 0 {
                continue;
            }
            let (Ok(code), Some(id)) = (
                self.dex.code_at(method.code_off),
                self.dex.methods().get(method.index.as_usize()),
            ) else {
                continue;
            };
            let mut facts = Facts::default();
            let mut calls = Vec::new();
            let mut created = Vec::new();
            // The last three instructions that calculate with a literal. Compilers
            // put others between them, such as a conversion to a byte.
            let mut steps = [None; 3];
            let mut at = 0;
            while let Ok(instruction) = decode(code.insns(), at)
                && instruction.size > 0
                && self.spend(2).is_some()
            {
                at = instruction.next_offset();
                if !self.scrambles.is_empty()
                    && matches!(instruction.operands, Operands::ABLiteral { .. })
                {
                    let step = instruction.literal().map(|n| (instruction.opcode, n));
                    steps = [steps[1], steps[2], step];
                    if self.unscrambles(steps) {
                        facts.actions.insert(Action::Unscramble);
                    }
                }
                match instruction.index() {
                    Some(Index::Method(index)) => {
                        let index = index.as_usize();
                        facts
                            .actions
                            .extend(self.actions.get(index).copied().flatten());
                        if follow
                            && let Some(callee) = self.dex.methods().get(index)
                            && let Some(class) = self.type_name(callee.class_idx())
                            && let Some(member) = self.member(callee)
                        {
                            calls.push((class.into_owned(), member));
                        }
                    }
                    Some(Index::Type(index))
                        if follow && instruction.opcode == Opcode::NewInstance =>
                    {
                        created.extend(self.type_name(index).map(Cow::into_owned));
                    }
                    Some(Index::String(index)) => {
                        facts.names.extend(self.names.get(&index).cloned());
                    }
                    _ => {}
                }
            }
            if !follow && facts.is_empty() {
                continue;
            }
            let (Some(name), Some(member)) = (self.string(id.name_idx()), self.member(id)) else {
                continue;
            };
            methods.push(Method {
                name: name.into_owned(),
                member,
                is_virtual: !method.is_direct,
                facts,
                calls,
                created,
                is_visited: false,
            });
        }
        methods
    }
}

/// Turns a descriptor such as `La/b;` into `a.b`, as the manifest writes it.
fn dotted(descriptor: &str) -> String {
    let name = descriptor.strip_prefix('L').unwrap_or(descriptor);
    name.strip_suffix(';').unwrap_or(name).replace('/', ".")
}

/// A class that [`follow`] has reached.
struct Class {
    superclass: Option<String>,
    /// By [`Method::member`].
    methods: HashMap<String, Method>,
    /// Whether the static initializer counts as reached.
    is_started: bool,
    /// Whether the virtual methods count as reached.
    is_created: bool,
}

/// How many superclasses are searched for an inherited method. The value is
/// arbitrary, far above what real classes have. Without a limit, a class that is
/// its own superclass would never end the search.
const MAX_SUPERCLASSES: usize = 50;

/// Follows calls from all the methods of the classes in `startup`, and adds what
/// the reached methods do to `found`.
fn follow(
    code: &mut [Code<'_, '_>],
    startup: Vec<String>,
    found: &mut BTreeMap<(String, String), Facts>,
) {
    // Android uses the first dex that defines a class.
    let mut places = HashMap::new();
    for (i, code) in code.iter_mut().enumerate() {
        for class in code.dex.classes() {
            if let Some(name) = code.type_name(class.type_idx()) {
                places
                    .entry(name.into_owned())
                    .or_insert((i, class.index()));
            }
        }
    }

    let mut classes: HashMap<String, Option<Class>> = HashMap::new();
    let mut load = |name: &str| -> Option<Class> {
        let &(i, index) = places.get(name)?;
        let code = &mut code[i];
        let class = code.dex.class(index).ok()?;
        let methods = code.read(&class, true).into_iter();
        let superclass = class.superclass().and_then(|index| code.type_name(index));
        Some(Class {
            superclass: superclass.map(Cow::into_owned),
            methods: methods
                .map(|method| (method.member.clone(), method))
                .collect(),
            is_started: false,
            is_created: false,
        })
    };

    // The methods left to visit, each with its class, member and depth.
    let mut queue: VecDeque<(String, String, usize)> = VecDeque::new();
    for name in startup {
        let class = classes.entry(name.clone()).or_insert_with(|| load(&name));
        for member in class.iter().flat_map(|class| class.methods.keys()) {
            queue.push_back((name.clone(), member.clone(), 0));
        }
    }
    while let Some((mut name, member, depth)) = queue.pop_front() {
        // A call can name a subclass that inherits the method.
        for _ in 0..MAX_SUPERCLASSES {
            let class = classes.entry(name.clone()).or_insert_with(|| load(&name));
            match class {
                Some(class) if !class.methods.contains_key(&member) => match &class.superclass {
                    Some(superclass) => name.clone_from(superclass),
                    None => break,
                },
                _ => break,
            }
        }
        let Some(Some(class)) = classes.get_mut(&name) else {
            continue;
        };
        // Android runs the static initializer before the first use of a class.
        let initializer = "<clinit>()V";
        if !class.is_started && class.methods.contains_key(initializer) {
            queue.push_back((name.clone(), initializer.into(), depth));
        }
        class.is_started = true;
        let Some(method) = class.methods.get_mut(&member) else {
            continue;
        };
        if method.is_visited {
            continue;
        }
        method.is_visited = true;
        if !method.facts.is_empty() {
            method.facts.depth = Some(depth);
            let key = (dotted(&name), method.name.clone());
            found.entry(key).or_default().add(&method.facts);
        }
        let created = std::mem::take(&mut method.created);
        for (class, member) in std::mem::take(&mut method.calls) {
            queue.push_back((class, member, depth + 1));
        }
        // A call through an interface such as `Runnable` does not show the
        // object's class, so all the virtual methods that a created class
        // declares count as reached.
        for name in created {
            let class = classes.entry(name.clone()).or_insert_with(|| load(&name));
            let Some(class) = class.as_mut().filter(|class| !class.is_created) else {
                continue;
            };
            class.is_created = true;
            for method in class.methods.values().filter(|method| method.is_virtual) {
                queue.push_back((name.clone(), method.member.clone(), depth + 1));
            }
        }
    }
}

impl Loader {
    /// Formats the methods for the report. Unless `all` is set, the methods of a
    /// class share a row.
    pub fn section(&self, all: bool) -> Section {
        let mut classes: BTreeMap<&str, Facts> = BTreeMap::new();
        for ((class, _), facts) in &self.methods {
            classes.entry(class).or_default().add(facts);
        }
        let summary = match classes.len() {
            0 => "none".into(),
            1 => "1 class".into(),
            count => format!("{count} classes"),
        };
        let mut found: Vec<(String, Facts)> = if all {
            let methods = self.methods.iter();
            methods
                .map(|((class, method), facts)| (format!("{class}.{method}"), facts.clone()))
                .collect()
        } else {
            let classes = classes.into_iter();
            classes
                .map(|(name, facts)| (name.to_owned(), facts))
                .collect()
        };
        // The code that names a payload is the most useful, and then the code that
        // loads a dex. The rest is in the order in which the app reaches it.
        found.sort_by_key(|(_, facts)| {
            let loads = facts.actions.contains(&Action::LoadDex);
            let depth = facts.depth.unwrap_or(usize::MAX);
            (Reverse(!facts.names.is_empty()), Reverse(loads), depth)
        });
        Section {
            name: "loader",
            summary,
            body: Body::Rows {
                rows: found
                    .into_iter()
                    .map(|(name, facts)| facts.cells(name))
                    .collect(),
                aligned: 1,
            },
            problems: self.problems.clone(),
        }
    }
}
