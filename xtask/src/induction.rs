//! Complete inductive steps, split into native jobs under one result budget.
//!
//! `induction.matrix` names the proof domains. `preservation.matrix` names the
//! modules that a Step reads. Each logical group of the shared module is one
//! native job.

use core::time::Duration;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    time::Instant,
};

use crate::{Checkers, Failure, Kind, PROFILE_SECONDS, Profile, evidence};
use rscrypto::Sha256;

/// The Java heap of one native job of a Step, and the available memory that the job
/// reserves before it starts. The solver keeps its memory outside the heap. The
/// reservation is an admission estimate, not a hard limit.
const JOB_HEAP_GIB: u64 = 4;
const JOB_RESERVATION_GIB: u64 = 6;
/// The same for another Apalache profile, which can start from the whole invariant.
pub(crate) const PROOF_HEAP_GIB: u64 = 8;
pub(crate) const PROOF_RESERVATION_GIB: u64 = 14;

struct Domain {
    module: String,
    cinit: String,
    init: String,
}

/// The names that `preservation.matrix` gives.
struct Plan {
    /// The module and operator of the next-state relation.
    next: [String; 2],
    /// The module and operator of the inductive invariant, and its type predicate.
    invariant: [String; 3],
    /// The operator that makes a group's starting set from its assumptions.
    start: String,
    /// The shared module and its disjunction of logical groups.
    shared: [String; 2],
}

/// A logical group: each of its actions keeps each of its components, from
/// each state of its assumptions.
struct Group {
    name: String,
    actions: Vec<String>,
    assumptions: Vec<String>,
    components: Vec<String>,
}

fn read(path: &Path) -> Result<String, Failure> {
    fs::read_to_string(path).map_err(|error| Failure::new(format!("{}: {error}", path.display())))
}

/// The rows of a matrix file: no empty line and no `#` comment.
fn rows(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|row| !row.is_empty() && !row.starts_with('#'))
}

fn domains(dir: &Path) -> Result<Vec<Domain>, Failure> {
    let text = read(&dir.join("induction.matrix"))?;
    let mut found = BTreeSet::new();
    let mut domains = Vec::new();
    for row in rows(&text) {
        let fields: Vec<_> = row.split_whitespace().collect();
        let [module, cinit, init] = fields.as_slice() else {
            return Err(Failure::new(
                "induction.matrix: a row needs module, constant initializer, and invariant initializer".to_owned(),
            ));
        };
        if !fields.iter().all(|name| identifier(name)) || !found.insert(*module) {
            return Err(Failure::new(format!(
                "induction.matrix: invalid or repeated domain {row}"
            )));
        }
        domains.push(Domain {
            module: (*module).to_owned(),
            cinit: (*cinit).to_owned(),
            init: (*init).to_owned(),
        });
    }
    if domains.is_empty() {
        return Err(Failure::new("induction.matrix: no proof domains".to_owned()));
    }
    // Removing a manifest row must not silently remove an existing proof group.
    for path in crate::sorted_entries(dir)? {
        if let Some(module) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".Init.apalache"))
            && dir.join(format!("{module}Step.tla")).is_file()
            && !found.contains(module)
        {
            return Err(Failure::new(format!("induction.matrix: missing domain {module}")));
        }
    }
    Ok(domains)
}

/// Read `preservation.matrix`. Each name in it must be a TLA+ identifier.
fn plan(dir: &Path) -> Result<Plan, Failure> {
    let text = read(&dir.join("preservation.matrix"))?;
    let (mut next, mut invariant, mut start, mut shared) = (None, None, None, None);
    for row in rows(&text) {
        let fields: Vec<_> = row.split_whitespace().collect();
        let new = match fields.as_slice() {
            names if !names.iter().all(|name| identifier(name)) => false,
            ["next", module, operator] => next.replace([*module, *operator].map(str::to_owned)).is_none(),
            ["invariant", module, operator, types] => invariant
                .replace([*module, *operator, *types].map(str::to_owned))
                .is_none(),
            ["start", operator] => start.replace((*operator).to_owned()).is_none(),
            ["shared", module, groups] => shared.replace([*module, *groups].map(str::to_owned)).is_none(),
            _ => false,
        };
        if !new {
            return Err(Failure::new(format!(
                "preservation.matrix: unsupported or repeated row {row}"
            )));
        }
    }
    let missing = |row: &str| Failure::new(format!("preservation.matrix: no {row} row"));
    Ok(Plan {
        next: next.ok_or_else(|| missing("next"))?,
        invariant: invariant.ok_or_else(|| missing("invariant"))?,
        start: start.ok_or_else(|| missing("start"))?,
        shared: shared.ok_or_else(|| missing("shared"))?,
    })
}

fn identifier(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic()) && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Read one top-level definition with an exact signature and an explicit boundary.
/// This is a source format contract, not a general TLA+ parser.
fn body(source: &str, name: &str) -> Result<String, Failure> {
    let clean = evidence::literal_source(source);
    if clean.split_whitespace().filter(|word| *word == "MODULE").count() != 1 {
        return Err(Failure::new(format!("{name}: nested or missing module header")));
    }
    let header = format!("{name} ==");
    let mut found = None;
    let mut collecting = false;
    let mut value = String::new();
    for line in clean.lines().filter(|line| !line.trim().is_empty()) {
        if let Some(rest) = line.strip_prefix(&header) {
            if found.is_some() || collecting {
                return Err(Failure::new(format!("{name}: repeated definition")));
            }
            collecting = true;
            value.push_str(rest);
            value.push('\n');
        } else if collecting {
            if line.starts_with(char::is_whitespace) {
                value.push_str(line);
                value.push('\n');
            } else {
                let next_definition = line.split_once("==").is_some_and(|(lhs, _)| signature(lhs.trim()));
                if !next_definition && declaration(line).is_none() && !line.chars().all(|c| c == '=' || c == '-') {
                    return Err(Failure::new(format!("{name}: unsupported definition boundary {line}")));
                }
                collecting = false;
                found = Some(core::mem::take(&mut value));
            }
        }
    }
    found.ok_or_else(|| Failure::new(format!("{name}: missing or unterminated flat definition")))
}

fn signature(text: &str) -> bool {
    if identifier(text) {
        return true;
    }
    let Some((name, args)) = text.split_once('(') else {
        return false;
    };
    identifier(name)
        && args.strip_suffix(')').is_some_and(|args| {
            args.split(',').all(|arg| {
                let arg = arg.trim();
                identifier(arg) || arg.strip_suffix("(_)").is_some_and(identifier)
            })
        })
}

fn declaration(line: &str) -> Option<&str> {
    let (kind, names) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    matches!(kind, "CONSTANT" | "CONSTANTS" | "VARIABLE" | "VARIABLES").then_some(names)
}

fn terms(source: &str, name: &str, connective: &str) -> Result<Vec<String>, Failure> {
    let value = body(source, name)?;
    let words: Vec<_> = value.split_whitespace().collect();
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();
    for pair in words.chunks(2) {
        let [operator, term] = pair else {
            return Err(Failure::new(format!("{name}: use a flat list of named operators")));
        };
        if *operator != connective || !identifier(term) || !seen.insert(*term) {
            return Err(Failure::new(format!("{name}: unsupported or repeated term {pair:?}")));
        }
        names.push((*term).to_owned());
    }
    if names.is_empty() {
        return Err(Failure::new(format!("{name}: empty list")));
    }
    Ok(names)
}

/// The components of the invariant, with its type predicate.
fn components(dir: &Path, plan: &Plan) -> Result<Vec<String>, Failure> {
    let [module, invariant, type_predicate] = &plan.invariant;
    let components = terms(&read(&dir.join(format!("{module}.tla")))?, invariant, "/\\")?;
    if !components.contains(type_predicate) {
        return Err(Failure::new(format!(
            "{invariant}: the type predicate {type_predicate} is required"
        )));
    }
    Ok(components)
}

/// The components of the invariant that the operator `list` of `source` names.
fn selected(source: &str, list: &str, plan: &Plan, components: &[String]) -> Result<Vec<String>, Failure> {
    let [_, invariant, _] = &plan.invariant;
    if body(source, list)?.trim() == invariant {
        return Ok(components.to_vec());
    }
    let names = terms(source, list, "/\\")?;
    if names.iter().any(|term| !components.contains(term)) {
        return Err(Failure::new(format!("{list}: use only {invariant} components")));
    }
    Ok(names)
}

/// The assumptions of the proof `name` in `source`. Its start must hold every invariant state.
fn assumptions(source: &str, name: &str, plan: &Plan, components: &[String]) -> Result<Vec<String>, Failure> {
    let list = format!("{name}Assumptions");
    let assumptions = selected(source, &list, plan, components)?;
    let [_, _, type_predicate] = &plan.invariant;
    if !assumptions.contains(type_predicate) {
        return Err(Failure::new(format!("{list}: {type_predicate} is required")));
    }
    // Each wrapper of the start only adds auxiliary variables (the model README, "Inductive proofs").
    let start = format!("{}({list})", plan.start);
    if !body(source, &format!("{name}Init"))?.contains(&start) {
        return Err(Failure::new(format!("{name}Init: must start from {start}")));
    }
    Ok(assumptions)
}

/// Read the logical groups of the shared module. Together they must check each
/// action of the next-state relation against each component of the invariant
/// exactly once, each from a start that holds every invariant state.
fn groups(dir: &Path, plan: &Plan) -> Result<Vec<Group>, Failure> {
    let [next_module, next] = &plan.next;
    let actions: BTreeSet<_> = terms(&read(&dir.join(format!("{next_module}.tla")))?, next, "\\/")?
        .into_iter()
        .collect();
    let components = components(dir, plan)?;
    let [shared, list] = &plan.shared;
    let source = read(&dir.join(format!("{shared}.tla")))?;
    let mut covered = BTreeSet::new();
    let mut groups = Vec::new();
    for name in terms(&source, list, "\\/")? {
        let group = Group {
            actions: terms(&source, &format!("{name}Actions"), "\\/")?,
            assumptions: assumptions(&source, &name, plan, &components)?,
            components: selected(&source, &format!("{name}Components"), plan, &components)?,
            name,
        };
        let name = &group.name;
        for action in &group.actions {
            if !actions.contains(action) {
                return Err(Failure::new(format!("{name}: {action} is not in {next}")));
            }
            for component in &group.components {
                if !covered.insert((action.clone(), component.clone())) {
                    return Err(Failure::new(format!(
                        "{action}/{component}: repeated preservation pair"
                    )));
                }
            }
        }
        groups.push(group);
    }
    let missing = actions
        .iter()
        .flat_map(|action| {
            components
                .iter()
                .map(move |component| (action.clone(), component.clone()))
        })
        .find(|pair| !covered.contains(pair));
    if let Some((action, component)) = missing {
        return Err(Failure::new(format!(
            "the preservation groups omit {action}/{component}"
        )));
    }
    Ok(groups)
}

/// The module that the wrapper `<domain><role>` adds to its domain. The wrapper holds nothing else.
fn added(dir: &Path, domain: &str, role: &str) -> Result<String, Failure> {
    let wrapper = format!("{domain}{role}");
    let text = evidence::literal_source(&read(&dir.join(format!("{wrapper}.tla")))?);
    match text.split_whitespace().collect::<Vec<_>>().as_slice() {
        [_, "MODULE", name, _, "EXTENDS", first, added, _]
            if *name == wrapper && first.strip_suffix(',') == Some(domain) && identifier(added) =>
        {
            Ok((*added).to_owned())
        }
        _ => Err(Failure::new(format!(
            "{wrapper}: must extend only {domain} and one module"
        ))),
    }
}

fn options(path: &Path) -> Result<BTreeMap<String, String>, Failure> {
    let text = read(path)?;
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    if lines.next() != Some("check") {
        return Err(Failure::new(format!(
            "{}: an induction obligation must use check",
            path.display()
        )));
    }
    let mut options = BTreeMap::new();
    for line in lines {
        let Some((key, value)) = line.split_once('=') else {
            return Err(Failure::new(format!(
                "{}: unsupported induction argument {line}",
                path.display()
            )));
        };
        if options.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(Failure::new(format!(
                "{}: duplicate induction argument {key}",
                path.display()
            )));
        }
    }
    Ok(options)
}

/// Validate complete initialization, preservation coverage, and safety for every domain.
pub(crate) fn matrix(dir: &Path) -> Result<(), Failure> {
    if !dir.join("induction.matrix").exists() {
        return Ok(());
    }
    let plan = plan(dir)?;
    let components = components(dir, &plan)?;
    let [shared, list] = &plan.shared;
    let mut modules = BTreeSet::from([&plan.next[0], &plan.invariant[0], shared].map(String::clone));
    let mut protected = BTreeSet::from([plan.start.clone(), list.clone()]);
    for name in groups(dir, &plan)?
        .into_iter()
        .map(|group| group.name)
        .chain(["Safety".to_owned()])
    {
        protected.extend(["", "Actions", "Assumptions", "Components", "Init"].map(|part| format!("{name}{part}")));
    }
    for domain in domains(dir)? {
        if added(dir, &domain.module, "Step")? != *shared {
            return Err(Failure::new(format!("{}Step: must extend {shared}", domain.module)));
        }
        let safety = added(dir, &domain.module, "Safety")?;
        assumptions(&read(&dir.join(format!("{safety}.tla")))?, "Safety", &plan, &components)?;
        modules.extend([safety, domain.module.clone()]);
        for (role, init, invariant, length) in [
            (".Init", "Init", "IndInv", "0"),
            (".Step", domain.init.as_str(), "IndInv", "1"),
            ("Safety", "SafetyInit", "Safety", "0"),
        ] {
            let name = format!("{}{role}.apalache", domain.module);
            let mut actual = options(&dir.join(&name))?;
            let expected: BTreeMap<_, _> = [
                ("--cinit", domain.cinit.as_str()),
                ("--init", init),
                ("--next", "Next"),
                ("--inv", invariant),
                ("--length", length),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
            match (
                actual.remove("--discard-disabled").as_deref(),
                actual.remove("--no-deadlock").as_deref(),
            ) {
                (None, None) | (Some("false"), Some("true")) => {}
                _ => {
                    return Err(Failure::new(format!(
                        "{name}: use --discard-disabled=false and --no-deadlock=true together"
                    )));
                }
            }
            if actual != expected {
                return Err(Failure::new(format!("{name}: must check its complete obligation")));
            }
        }
    }
    // An override could narrow a checked relation or start to a vacuous one.
    for module in modules {
        let text = evidence::literal_source(&read(&dir.join(format!("{module}.tla")))?);
        for line in text.lines() {
            let overridden = line
                .strip_prefix("OVERRIDE_")
                .and_then(|rest| rest.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next());
            if let Some(name) = overridden.filter(|name| protected.contains(*name)) {
                return Err(Failure::new(format!(
                    "{module}: OVERRIDE_{name} bypasses a checked definition"
                )));
            }
        }
    }
    Ok(())
}

/// An aggregate Step has no separately selectable native cells in the model directory.
pub(crate) fn is_step(profile: &Profile) -> Result<bool, Failure> {
    if !profile.dir.join("induction.matrix").exists() {
        return Ok(false);
    }
    Ok(domains(&profile.dir)?.iter().any(|domain| {
        profile
            .file
            .file_name()
            .is_some_and(|name| name == format!("{}.Step.apalache", domain.module).as_str())
    }))
}

/// Write the exact profile of each group that the scheduler passes to the checker.
fn prepare(profile: &Profile, groups: &[Group], module: &str, out: &Path) -> Result<Vec<(Profile, PathBuf)>, Failure> {
    let mut arguments = options(&profile.file)?;
    // A partial action may be disabled. Preservation checks successors, not enabledness.
    arguments.insert("--discard-disabled".to_owned(), "false".to_owned());
    arguments.insert("--no-deadlock".to_owned(), "true".to_owned());
    // The start assumes the invariant, so the checker tests each clause of a component only after the step.
    arguments.insert("--tuning-options".to_owned(), "search.invariantFilter=1->.*".to_owned());
    let mut prepared = Vec::new();
    for group in groups {
        let name = &group.name;
        arguments.insert("--next".to_owned(), name.clone());
        arguments.insert("--init".to_owned(), format!("{name}Init"));
        arguments.insert("--inv".to_owned(), group.components.join(","));
        let file = out.join(format!("{module}.{name}.apalache"));
        let mut text = "check\n".to_owned();
        for (key, value) in &arguments {
            text.push_str(&format!("{key}={value}\n"));
        }
        fs::write(&file, text).map_err(|error| Failure::new(error.to_string()))?;
        prepared.push((
            Profile {
                name: format!("{}/{name}", profile.name),
                dir: profile.dir.clone(),
                module: format!("{module}.tla"),
                file,
                apalache: true,
                kind: Kind::Holds,
                expected: None,
            },
            out.join(name),
        ));
    }
    Ok(prepared)
}

/// The Apalache runs that this host admits at once: one for each core with
/// `reservation_gib` of available memory. Only Linux reports available memory, so
/// other hosts run one at a time.
pub(crate) fn concurrency(reservation_gib: u64) -> Result<(usize, Option<u64>), Failure> {
    if !cfg!(target_os = "linux") {
        return Ok((1, None));
    }
    let available_kib = crate::available_memory_kib(&read(Path::new("/proc/meminfo"))?)?;
    let cores = std::thread::available_parallelism().map_or(1, core::num::NonZero::get);
    let by_memory = available_kib / reservation_gib.saturating_mul(1024 * 1024);
    let slots = usize::try_from(by_memory)
        .map_or(cores, |by_memory| by_memory.min(cores))
        .max(1);
    Ok((slots, Some(available_kib)))
}

/// Poll every active result before starting another group. One clock covers all waves:
/// `elapsed` gives the time since the run started.
fn schedule(
    checkers: &Checkers,
    jobs: &[(Profile, PathBuf)],
    slots: usize,
    elapsed: impl Fn() -> Duration,
    budget: Duration,
    record: &mut fs::File,
) -> (usize, Result<(), Failure>) {
    let mut pending = jobs.iter();
    let mut active: Vec<crate::NativeRun> = Vec::new();
    let mut completed = 0_usize;
    let io_error = |error: std::io::Error| Failure::new(error.to_string());
    let within_budget = || {
        if elapsed() >= budget {
            Err(Failure::new(format!(
                "aggregate preservation exceeded {:.3} seconds",
                budget.as_secs_f64()
            )))
        } else {
            Ok(())
        }
    };
    let result = (|| {
        loop {
            within_budget()?;
            let mut index = 0;
            while index < active.len() {
                let status = active[index].child.try_wait().map_err(io_error)?;
                within_budget()?;
                if let Some(status) = status {
                    let native = active.remove(index);
                    let name = native.profile.name.clone();
                    let result = native.finish(status);
                    writeln!(
                        record,
                        "job-{}={name}\nstatus={status}\nelapsed-seconds={:.6}",
                        if result.is_ok() { "pass" } else { "fail" },
                        elapsed().as_secs_f64()
                    )
                    .map_err(io_error)?;
                    record.sync_all().map_err(io_error)?;
                    result?;
                    completed = completed.saturating_add(1);
                } else {
                    index = index.saturating_add(1);
                }
            }
            within_budget()?;
            if active.len() < slots
                && let Some((profile, out)) = pending.next()
            {
                writeln!(
                    record,
                    "job-start={}\nelapsed-seconds={:.6}",
                    profile.name,
                    elapsed().as_secs_f64()
                )
                .map_err(io_error)?;
                record.sync_all().map_err(io_error)?;
                match checkers.start_native(profile, out, JOB_HEAP_GIB) {
                    Ok(native) => active.push(native),
                    Err(error) => {
                        writeln!(record, "job-fail={}\nreason={}", profile.name, error.message).map_err(io_error)?;
                        return Err(error);
                    }
                }
                continue;
            }
            if active.is_empty() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    })();
    if let Err(error) = &result {
        for native in active {
            let name = native.profile.name.clone();
            // Do not let one cleanup or record error skip the other children.
            let cancelled = native.cancel(&error.message);
            let status = match cancelled {
                Ok(status) => status.to_string(),
                Err(failure) => format!("cleanup failed: {}", failure.message),
            };
            eprintln!("   cancelled {name}: {status}");
            if let Err(error) = writeln!(record, "job-cancel={name}\nstatus={status}") {
                eprintln!("   cannot record cancellation: {error}");
            }
        }
    }
    (completed, result)
}

/// Run all native jobs of one Step from one retained revision and one clock
/// start. At the budget, the scheduler kills each running checker, and the
/// Step fails. A late or partial aggregate never passes.
pub(crate) fn run(checkers: &Checkers, profile: &Profile, out: &Path) -> Result<(), Failure> {
    let started = Instant::now();
    let out = evidence::directory(out)?;
    let io_error = |error: std::io::Error| Failure::new(format!("{}: {error}", out.display()));
    let module = profile
        .module
        .strip_suffix(".tla")
        .map(|module| format!("{module}Step"))
        .ok_or_else(|| Failure::new("Step module has no .tla suffix".to_owned()))?;
    let groups = groups(&profile.dir, &plan(&profile.dir)?)?;
    let (slots, available_kib) = concurrency(JOB_RESERVATION_GIB)?;
    eprintln!(
        "── preservation {}: {} native jobs, {slots} concurrent, one {PROFILE_SECONDS}s budget\n   evidence: {}",
        profile.name,
        groups.len(),
        out.display()
    );
    let native = Profile {
        module: format!("{module}.tla"),
        ..profile.clone()
    };
    let closure = evidence::snapshot(&out, &native, &["preservation.matrix"])?;
    let mut record = fs::File::create(out.join("run.txt")).map_err(io_error)?;
    writeln!(record, "state=started\nprofile={}\nrole=aggregate-preservation\nbudget-seconds={PROFILE_SECONDS}\ncheckers={}\nmodel={}\nclosure=sha256:{}\n{closure}", profile.name, checkers.versions, crate::digest(&profile.dir)?, crate::hex(&Sha256::digest(closure.as_bytes()))).map_err(io_error)?;
    writeln!(
        record,
        "concurrency={slots}\nmemory-reservation-gib-per-checker={JOB_RESERVATION_GIB}\nmemory-reservation-kind=admission-not-hard-cap\nhost-available-memory-kib={available_kib:?}\nnative-jobs={}",
        groups.len()
    )
    .map_err(io_error)?;
    for group in &groups {
        let Group {
            name,
            actions,
            assumptions,
            components,
        } = group;
        writeln!(
            record,
            "job={name}\nactions={}\nassumptions={}\ncomponents={}",
            actions.join(","),
            assumptions.join(","),
            components.join(",")
        )
        .map_err(io_error)?;
    }
    record.sync_all().map_err(io_error)?;
    let (completed, result) = match prepare(profile, &groups, &module, &out) {
        Ok(jobs) => schedule(
            checkers,
            &jobs,
            slots,
            || started.elapsed(),
            Duration::from_secs(PROFILE_SECONDS),
            &mut record,
        ),
        Err(error) => (0, Err(error)),
    };
    let elapsed = started.elapsed();
    let result = if result.is_ok() && elapsed.as_secs() >= PROFILE_SECONDS {
        Err(Failure::new(format!(
            "aggregate preservation exceeded {PROFILE_SECONDS} seconds"
        )))
    } else {
        result
    };
    writeln!(
        record,
        "state=finished\nseconds={:.6}\ncompleted-jobs={completed}\nverdict={}",
        elapsed.as_secs_f64(),
        if result.is_ok() { "pass" } else { "fail" }
    )
    .map_err(io_error)?;
    if let Err(error) = &result {
        writeln!(record, "reason={}", error.message).map_err(io_error)?;
    }
    record.sync_all().map_err(io_error)?;
    if result.is_ok() {
        eprintln!(
            "   all {completed} native preservation jobs passed in {:.2}s",
            elapsed.as_secs_f64()
        );
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{JOB_HEAP_GIB, matrix};

    /// A small proof directory with two actions, two invariant components, and one domain.
    struct ProofFixture {
        dir: std::path::PathBuf,
    }

    fn module(name: &str, body: &str) -> String {
        format!(
            "----------------------- MODULE {name} -----------------------\n{body}\n=============================================================================\n"
        )
    }

    const SHARED: &str = "EXTENDS Inv
GroupTakeActions ==
  \\/ Take
GroupTake == Wrap(GroupTakeActions)
GroupTakeAssumptions == IndInv
GroupTakeComponents == IndInv
GroupTakeInit == Lift(Start(GroupTakeAssumptions))
GroupRestoreActions ==
  \\/ Restore
GroupRestore == Wrap(GroupRestoreActions)
GroupRestoreAssumptions ==
  /\\ TypeInd
GroupRestoreComponents == IndInv
GroupRestoreInit == Lift(Start(GroupRestoreAssumptions))
Groups ==
  \\/ GroupTake
  \\/ GroupRestore";

    const PLAN: &str = "next Spec Next
invariant Inv IndInv TypeInd
start Start
shared Shared Groups
";

    impl ProofFixture {
        fn new(name: &str) -> Self {
            let dir = crate::evidence::directory(&std::env::temp_dir().join(format!("xtask-induction-{name}")))
                .map_err(|error| error.message)
                .expect("scratch directory");
            let fixture = Self { dir };
            fixture.write(
                "Spec.tla",
                &module(
                    "Spec",
                    "EXTENDS Integers\nVARIABLES\n  state\nTake == state' = state + 1\nRestore == state' = state\nNext ==\n  \\/ Take\n  \\/ Restore",
                ),
            );
            fixture.write(
                "Inv.tla",
                &module(
                    "Inv",
                    "EXTENDS Spec\nTypeInd == state \\in Int\nRelationInv == TRUE\nStart(assumptions) == assumptions\nLift(I) == I\nWrap(A) == A\nIndInv ==\n  /\\ TypeInd\n  /\\ RelationInv",
                ),
            );
            fixture.write("Shared.tla", &module("Shared", SHARED));
            fixture.write("Proof.tla", &module("Proof", "EXTENDS Inv\nCInit == TRUE"));
            fixture.write("ProofStep.tla", &module("ProofStep", "EXTENDS Proof, Shared"));
            fixture.write("ProofSafety.tla", &module("ProofSafety", "EXTENDS Proof, Safe"));
            fixture.write(
                "Safe.tla",
                &module(
                    "Safe",
                    "EXTENDS Inv\nSafetyAssumptions ==\n  /\\ TypeInd\nSafetyInit == Start(SafetyAssumptions)",
                ),
            );
            fixture.write("induction.matrix", "Proof CInit IndInit\n");
            fixture.write("preservation.matrix", PLAN);
            for (role, init, inv, length) in [
                (".Init", "Init", "IndInv", 0),
                (".Step", "IndInit", "IndInv", 1),
                ("Safety", "SafetyInit", "Safety", 0),
            ] {
                fixture.write(
                    &format!("Proof{role}.apalache"),
                    &format!(
                        "check\n--cinit=CInit\n--init={init}\n--next=Next\n--inv={inv}\n--length={length}\n--discard-disabled=false\n--no-deadlock=true\n"
                    ),
                );
            }
            fixture
        }

        fn write(&self, name: &str, text: &str) {
            std::fs::write(self.dir.join(name), text).expect("write proof input");
        }

        /// The matrix check of this directory after one replacement in one file.
        fn check_with(&self, file: &str, from: &str, to: &str) -> Result<(), String> {
            let path = self.dir.join(file);
            let original = std::fs::read_to_string(&path).expect("proof input");
            assert!(original.contains(from), "{file} lacks {from}");
            self.write(file, &original.replacen(from, to, 1));
            let result = matrix(&self.dir).map_err(|error| error.message);
            self.write(file, &original);
            result
        }
    }

    impl Drop for ProofFixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.dir).expect("remove proof fixture");
        }
    }

    /// The groups must check each action against each invariant component once. Each
    /// proof must start from every invariant state.
    #[test]
    fn a_proof_requires_the_complete_product_from_every_invariant_state() {
        let fixture = ProofFixture::new("coverage");
        matrix(&fixture.dir)
            .map_err(|error| error.message)
            .expect("complete product");
        for (file, from, to, message) in [
            (
                "Shared.tla",
                "GroupRestoreComponents == IndInv",
                "GroupRestoreComponents ==\n  /\\ TypeInd",
                "omit",
            ),
            (
                "Shared.tla",
                "  \\/ GroupRestore\n",
                "  \\/ GroupRestore\n  \\/ GroupTake\n",
                "repeated",
            ),
            (
                "Shared.tla",
                "/\\ TypeInd\nGroupRestoreComponents",
                "/\\ TypeInd\n  /\\ Extra\nGroupRestoreComponents",
                "use only IndInv",
            ),
            (
                "Shared.tla",
                "GroupRestoreAssumptions ==\n  /\\ TypeInd",
                "GroupRestoreAssumptions ==\n  /\\ RelationInv",
                "TypeInd is required",
            ),
            (
                "Shared.tla",
                "Lift(Start(GroupRestoreAssumptions))",
                "Lift(GroupRestoreAssumptions)",
                "must start from",
            ),
            (
                "Proof.tla",
                "CInit == TRUE",
                "CInit == TRUE\nOVERRIDE_GroupRestoreActions == FALSE",
                "bypasses",
            ),
            (
                "Proof.tla",
                "CInit == TRUE",
                "CInit == TRUE\nOVERRIDE_Start(assumptions) == FALSE",
                "bypasses",
            ),
            ("Safe.tla", "/\\ TypeInd", "/\\ TypeInd\n  /\\ Extra", "use only IndInv"),
            (
                "Safe.tla",
                "SafetyInit ==",
                "OVERRIDE_Safety == TRUE\nSafetyInit ==",
                "bypasses",
            ),
        ] {
            let result = fixture.check_with(file, from, to);
            assert!(
                matches!(&result, Err(error) if error.contains(message)),
                "{file}: {to:?} gave {result:?}"
            );
        }
    }

    /// A profile that outlives its cap fails, and its checker is killed and reaped.
    #[cfg(unix)]
    #[test]
    fn profile_cap_kills_the_checker() {
        let mut fixture = CheckerFixture::new();
        fixture.job("late", "time.sleep(60)", "NoError", 0);
        let (profile, out) = fixture.jobs[0].clone();
        let run = fixture
            .checkers
            .start_native(&profile, &out, JOB_HEAP_GIB)
            .map_err(|error| error.message)
            .expect("start checker");
        // The cap can expire before the child writes its first event.
        let pid = run.child.id();
        let result = run.wait(core::time::Duration::from_millis(500));
        assert!(
            matches!(&result, Err(error) if error.message.contains("exceeded its cap")),
            "{:?}",
            result.map_err(|error| error.message)
        );
        assert_reaped(&pid.to_string());
    }

    #[cfg(unix)]
    fn assert_reaped(pid: &str) {
        let probe = std::process::Command::new("kill")
            .args(["-0", pid])
            .output()
            .expect("probe child");
        assert!(!probe.status.success(), "checker {pid} remains after its run");
    }

    #[cfg(unix)]
    struct CheckerFixture {
        root: std::path::PathBuf,
        checkers: crate::Checkers,
        jobs: Vec<(crate::Profile, std::path::PathBuf)>,
    }

    #[cfg(unix)]
    impl CheckerFixture {
        fn new() -> Self {
            let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .expect("repository root");
            let root = crate::evidence::directory(&repo.join("target/induction-tests"))
                .map_err(|error| error.message)
                .expect("scheduler inputs");
            // A run records the revision and the status of its repository. The fixture is a repository with one
            // commit, so the record does not read the checkout that runs the test, for example a synced worktree.
            for args in [
                ["init", "-q"].as_slice(),
                &["commit", "-q", "--allow-empty", "-m", "scheduler fixture"],
            ] {
                let status = std::process::Command::new("git")
                    .args(args)
                    .current_dir(&root)
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .envs([
                        ("GIT_AUTHOR_NAME", "fixture"),
                        ("GIT_AUTHOR_EMAIL", "fixture@example.invalid"),
                        ("GIT_COMMITTER_NAME", "fixture"),
                        ("GIT_COMMITTER_EMAIL", "fixture@example.invalid"),
                    ])
                    .status()
                    .expect("git");
                assert!(status.success(), "git {args:?} in the scheduler fixture");
            }
            let source = root.join("source");
            std::fs::create_dir(&source).expect("source directory");
            std::fs::write(source.join("Model.tla"), "---- MODULE Model ----\n====\n").expect("model input");
            let checker = root.join("checker");
            let python = std::process::Command::new("python3")
                .args(["-c", "import sys; print(sys.executable)"])
                .output()
                .expect("installed Python executable");
            assert!(python.status.success(), "cannot find the installed Python executable");
            let python = std::fs::canonicalize(String::from_utf8(python.stdout).expect("Python path").trim())
                .expect("resolve Python launcher");
            std::os::unix::fs::symlink(python, &checker).expect("native fixture executable");
            Self {
                checkers: crate::Checkers {
                    java_bin: root.join("bin"),
                    tla2tools: root.join("unused.jar"),
                    apalache: checker,
                    versions: "scheduler fixture".to_owned(),
                },
                root,
                jobs: Vec::new(),
            }
        }

        fn job(&mut self, name: &str, body: &str, outcome: &str, status: i32) {
            let source = self.root.join("source");
            let file = source.join(format!("Model.{name}.apalache"));
            let program = format!(
                "import os,sys,time; from pathlib import Path; root=Path({:?}); name={name:?}; events=root/'events'; open(events,'a').write(f'start {{name}} {{os.getpid()}}\\n'); {body}; open(events,'a').write(f'finish {{name}} {{os.getpid()}}\\n'); print('State 1: Checking 1 state invariants\\nThe outcome is: {outcome}',flush=True); sys.exit({status})",
                self.root.to_string_lossy()
            );
            std::fs::write(&file, format!("-c\n{program}\n")).expect("fixture profile");
            self.jobs.push((
                crate::Profile {
                    name: name.to_owned(),
                    dir: source,
                    module: "Model.tla".to_owned(),
                    file,
                    apalache: true,
                    kind: crate::Kind::Holds,
                    expected: None,
                },
                self.root.join(name),
            ));
        }

        fn run(&self, slots: usize, budget: core::time::Duration) -> (usize, Result<(), crate::Failure>) {
            let started = std::time::Instant::now();
            self.run_on(slots, budget, || started.elapsed())
        }

        fn run_on(
            &self,
            slots: usize,
            budget: core::time::Duration,
            elapsed: impl Fn() -> core::time::Duration,
        ) -> (usize, Result<(), crate::Failure>) {
            let mut record = std::fs::File::create(self.root.join("run.txt")).expect("aggregate record");
            super::schedule(&self.checkers, &self.jobs, slots, elapsed, budget, &mut record)
        }

        fn events(&self) -> String {
            std::fs::read_to_string(self.root.join("events")).expect("native child events")
        }

        fn assert_reaped(&self) {
            for line in self.events().lines().filter(|line| line.starts_with("start ")) {
                let pid = line.split_whitespace().nth(2).expect("child PID");
                assert_reaped(pid);
            }
        }
    }

    #[cfg(unix)]
    impl Drop for CheckerFixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).expect("remove scheduler fixture");
        }
    }

    /// Out-of-order completion starts each group once and never exceeds the selected slot count.
    #[cfg(unix)]
    #[test]
    fn preservation_scheduler_reuses_only_completed_slots() {
        let mut fixture = CheckerFixture::new();
        fixture.job(
            "first",
            "exec(\"while not (root/'release').exists():\\n time.sleep(0.01)\")",
            "NoError",
            0,
        );
        fixture.job("second", "pass", "NoError", 0);
        fixture.job("third", "(root/'release').touch()", "NoError", 0);
        fixture.job("fourth", "pass", "NoError", 0);
        let (completed, result) = fixture.run(2, core::time::Duration::from_secs(10));
        result.map_err(|error| error.message).expect("complete preservation");
        assert_eq!(completed, 4);
        let events = fixture.events();
        let mut active = std::collections::BTreeSet::new();
        let mut starts = Vec::new();
        for line in events.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            let name = fields[1];
            if fields[0] == "start" {
                assert!(active.insert(name), "duplicate active group {name}");
                starts.push(name);
                assert!(active.len() <= 2, "more than two active groups: {events}");
            } else {
                assert!(active.remove(name), "finished group was not active: {line}");
            }
        }
        starts.sort();
        assert_eq!(starts, ["first", "fourth", "second", "third"]);
        assert!(active.is_empty());
        let record = std::fs::read_to_string(fixture.root.join("run.txt")).expect("aggregate results");
        let second = record.find("job-pass=second").expect("second group result");
        let first = record.find("job-pass=first").expect("first group result");
        assert!(second < first);
        fixture.assert_reaped();
    }

    /// A failed native verdict, including exit zero, cancels siblings and leaves queued groups unstarted.
    #[cfg(unix)]
    #[test]
    fn preservation_scheduler_rejects_failed_and_inconclusive_children() {
        for (outcome, status) in [("Error", 12), ("SmtTimeout", 0)] {
            let mut fixture = CheckerFixture::new();
            fixture.job("blocked", "(root/'ready').touch(); time.sleep(60)", "NoError", 0);
            fixture.job(
                "failed",
                "exec(\"while not (root/'ready').exists():\\n time.sleep(0.01)\")",
                outcome,
                status,
            );
            fixture.job("queued", "pass", "NoError", 0);
            let (completed, result) = fixture.run(2, core::time::Duration::from_secs(10));
            assert_eq!(completed, 0);
            assert!(matches!(result, Err(error) if error.message.contains(outcome)));
            assert!(!fixture.events().contains("queued"));
            let record = std::fs::read_to_string(fixture.root.join("run.txt")).expect("aggregate results");
            assert!(record.contains("job-fail=failed"));
            assert!(record.contains("job-cancel=blocked"));
            fixture.assert_reaped();
        }
    }

    /// A spawn failure after a completed group cancels the active sibling and stops the remaining queue.
    #[cfg(unix)]
    #[test]
    fn preservation_scheduler_cancels_siblings_on_spawn_failure() {
        let mut fixture = CheckerFixture::new();
        fixture.job("blocked", "(root/'ready').touch(); time.sleep(60)", "NoError", 0);
        fixture.job(
            "remove",
            "exec(\"while not (root/'ready').exists():\\n time.sleep(0.01)\"); (root/'checker').unlink()",
            "NoError",
            0,
        );
        fixture.job("unspawned", "pass", "NoError", 0);
        fixture.job("queued", "pass", "NoError", 0);
        let (completed, result) = fixture.run(2, core::time::Duration::from_secs(10));
        assert_eq!(completed, 1);
        assert!(matches!(result, Err(error) if error.message.contains("cannot start apalache")));
        let events = fixture.events();
        assert!(!events.contains("unspawned") && !events.contains("queued"));
        let record = std::fs::read_to_string(fixture.root.join("run.txt")).expect("aggregate results");
        assert!(record.contains("job-fail=unspawned"));
        assert!(record.contains("job-cancel=blocked"));
        fixture.assert_reaped();
    }

    /// A later wave receives only the time left in the aggregate budget. The jobs set the clock, so the
    /// result does not depend on the load of the host.
    #[cfg(unix)]
    #[test]
    fn preservation_scheduler_keeps_one_deadline_across_waves() {
        let mut fixture = CheckerFixture::new();
        let clock = fixture.root.join("clock");
        std::fs::write(&clock, "0").expect("controlled clock");
        let set =
            |seconds: &str| format!("c=root/'clock.next'; c.write_text('{seconds}'); os.replace(c, root/'clock')");
        fixture.job("first", &set("1"), "NoError", 0);
        fixture.job("second", &format!("{}; time.sleep(60)", set("2.5")), "NoError", 0);
        fixture.job("queued", "pass", "NoError", 0);
        let (completed, result) = fixture.run_on(1, core::time::Duration::from_secs(2), || {
            let seconds = std::fs::read_to_string(&clock).expect("controlled clock");
            core::time::Duration::from_secs_f64(seconds.trim().parse().expect("clock seconds"))
        });
        assert_eq!(completed, 1);
        assert!(matches!(result, Err(error) if error.message.contains("exceeded 2.000 seconds")));
        let events = fixture.events();
        assert!(events.contains("start second"));
        assert!(!events.contains("finish second") && !events.contains("queued"));
        fixture.assert_reaped();
    }
}
