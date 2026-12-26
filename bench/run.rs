//! The measurement method of `docs/content/measurement.md`. A result comes from [`RUNS`] processes. Each process
//! measures an operation and its floor in turns, so a change of the speed of the host changes both.

use core::hint::black_box;
use core::time::Duration;
use std::process::Command;
use std::time::Instant;
use std::{env, fs, process};

/// The independent runs of a cell.
const RUNS: u32 = 20;
/// The quantile 0.975 of Student's t distribution with `RUNS - 1` degrees of freedom.
const QUANTILE: f64 = 2.093;
/// The operations of one side before the turn of the other side.
const BLOCK: usize = 64;
/// The time of a process that does not count, and then the time that counts.
const PHASES: [Duration; 2] = [Duration::from_millis(200), Duration::from_secs(1)];
/// The most operations of one side that a process counts.
const OPERATIONS_MAX: usize = 1 << 17;

/// The value of one metric in one run: ours, and the value of the floor.
pub(crate) struct Value {
    metric: &'static str,
    ours: f64,
    floor: Option<f64>,
}

/// The name of a cell, and the function that measures it in one run.
pub(crate) type Cell = (&'static str, fn() -> Vec<Value>);

/// Runs a block of operations of one side, and adds the time of each one in nanoseconds.
pub(crate) type Side = Box<dyn FnMut(&mut Vec<u32>)>;

/// The side whose operation is `run`. `make` makes the inputs of a block before the block starts, and the outputs drop
/// after it, so only `run` counts.
pub(crate) fn side<I: 'static, O: 'static>(
    mut make: impl FnMut() -> I + 'static,
    mut run: impl FnMut(I) -> O + 'static,
) -> Side {
    Box::new(move |times| {
        let inputs: Vec<I> = (0..BLOCK).map(|_| make()).collect();
        let timed = inputs.into_iter().map(|input| {
            let started = Instant::now();
            let output = black_box(run(black_box(input)));
            times.push(u32::try_from(started.elapsed().as_nanos()).unwrap_or(u32::MAX));
            output
        });
        drop(timed.collect::<Vec<O>>());
    })
}

/// The mean and the 99th percentile of the time of `ours` and of `floor`.
pub(crate) fn time(ours: Side, floor: Option<Side>) -> Vec<Value> {
    let mut sides: Vec<(Side, Vec<u32>)> = [Some(ours), floor]
        .into_iter()
        .flatten()
        .map(|side| (side, Vec::new()))
        .collect();
    for phase in PHASES {
        sides.iter_mut().for_each(|(_, times)| times.clear());
        let started = Instant::now();
        while started.elapsed() < phase && sides.iter().all(|(_, times)| times.len() < OPERATIONS_MAX) {
            sides.iter_mut().for_each(|(side, times)| side(times));
        }
    }
    let mut values = sides.into_iter().map(|(_, mut times)| {
        times.sort_unstable();
        let count = u32::try_from(times.len()).expect("a count under the limit");
        let mean = times.iter().map(|&time| f64::from(time)).sum::<f64>() / f64::from(count);
        [mean, f64::from(times[times.len() * 99 / 100])]
    });
    let (ours, floor) = (values.next().expect("our side"), values.next());
    let metrics = ["mean ns", "p99 ns"].into_iter().enumerate();
    let value = |(index, metric)| Value {
        metric,
        ours: ours[index],
        floor: floor.map(|floor| floor[index]),
    };
    metrics.map(value).collect()
}

/// The resident bytes that each of `units` units of `make` adds to this process, after one block of units warmed it.
/// `floor` is the least memory of a unit.
pub(crate) fn resident<T>(units: u32, mut make: impl FnMut() -> T, floor: Option<f64>) -> Value {
    let _warm: Vec<T> = (0..BLOCK).map(|_| make()).collect();
    let before = resident_bytes();
    let held: Vec<T> = (0..units).map(|_| make()).collect();
    let ours = (resident_bytes() - before) / f64::from(units);
    drop(held);
    Value {
        metric: "resident B",
        ours,
        floor,
    }
}

/// The proportional set size of this process on Linux, and the resident set size that `ps` gives on another system.
fn resident_bytes() -> f64 {
    let kibibytes = fs::read_to_string("/proc/self/smaps_rollup").map_or_else(
        |_| {
            let pid = process::id().to_string();
            let ps = Command::new("ps")
                .args(["-o", "rss=", "-p", &pid])
                .output()
                .expect("ps");
            String::from_utf8(ps.stdout).expect("text")
        },
        |rollup| {
            let pss = rollup.lines().find_map(|line| line.strip_prefix("Pss:"));
            pss.expect("the PSS").trim_end_matches("kB").to_owned()
        },
    );
    kibibytes.trim().parse::<f64>().expect("a size") * 1024.0
}

/// The geometric mean of `values`, and the bounds of its 95% interval.
fn interval(values: impl Iterator<Item = f64>) -> [f64; 3] {
    let logs: Vec<f64> = values.map(f64::ln).collect();
    let mean = logs.iter().sum::<f64>() / f64::from(RUNS);
    let variance = logs.iter().map(|log| (log - mean).powi(2)).sum::<f64>() / f64::from(RUNS - 1);
    let half = QUANTILE * (variance / f64::from(RUNS)).sqrt();
    [mean, mean - half, mean + half].map(f64::exp)
}

/// Measures each cell of `cells` that the arguments name, and prints one row of a Markdown table for each metric. With
/// no name, it prints the names.
#[expect(clippy::print_stdout, reason = "the results are the output of the benchmark")]
pub(crate) fn main(cells: &[Cell]) {
    // Cargo gives `--bench` to each benchmark.
    let names: Vec<String> = env::args().skip(1).filter(|name| name != "--bench").collect();
    let cell = |name: &str| {
        cells
            .iter()
            .find(|(cell, _)| *cell == name)
            .expect("the name of a cell")
            .1
    };
    if let [flag, name] = &*names
        && flag == "--run"
    {
        for Value { metric, ours, floor } in cell(name)() {
            println!(
                "{metric}\t{ours}\t{}",
                floor.map_or_else(String::new, |floor| floor.to_string())
            );
        }
        return;
    }
    if names.is_empty() {
        cells.iter().for_each(|(name, _)| println!("{name}"));
        return;
    }
    for name in &names {
        let _known = cell(name);
    }
    println!("{}\n", rscrypto::platform::describe());
    println!("| Cell | Metric | Ours (95%) | Floor | R (95%) | No loss |\n| --- | --- | --- | --- | --- | --- |");
    for name in &names {
        let runs: Vec<String> = (0..RUNS)
            .map(|_| {
                let program = env::current_exe().expect("the path of the benchmark");
                let run = Command::new(program).args(["--run", name]).output().expect("a run");
                assert!(run.status.success(), "{name}: {}", String::from_utf8_lossy(&run.stderr));
                String::from_utf8(run.stdout).expect("text")
            })
            .collect();
        for row in 0..runs[0].lines().count() {
            let column = |column| {
                let field = move |run: &String| run.lines().nth(row)?.split('\t').nth(column)?.parse::<f64>().ok();
                runs.iter().filter_map(field)
            };
            let metric = runs[0]
                .lines()
                .nth(row)
                .and_then(|line| line.split('\t').next())
                .expect("a metric");
            let [ours, low, high] = interval(column(1));
            let mut cells = format!("| {name} | {metric} | {ours:.0} ({low:.0} to {high:.0}) |");
            if column(2).next().is_some() {
                let [floor, ..] = interval(column(2));
                let [ratio, low, high] = interval(column(2).zip(column(1)).map(|(floor, ours)| floor / ours));
                let bound = if metric == "p99 ns" { 0.95 } else { 0.97 };
                let verdict = match (low >= bound, high < bound) {
                    (true, _) => "pass",
                    (_, true) => "loss",
                    _ => "inconclusive",
                };
                cells += &format!(" {floor:.0} | {ratio:.3} ({low:.3} to {high:.3}) | {verdict} |");
            } else {
                cells += " | | |";
            }
            println!("{cells}");
        }
    }
}
