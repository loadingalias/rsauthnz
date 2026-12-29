//! Writes each Rust block of the guides to `<guide>_<number>.rs`, which `src/lib.rs` compiles with the values of its guide.

use std::path::Path;
use std::{env, error::Error, fs};

/// The quickstart is `examples/quickstart`, and this block of the client guide needs `reqwest`.
const ELSEWHERE: [&str; 2] = ["quickstart_1", "client_1"];

fn main() -> Result<(), Box<dyn Error>> {
    let guides = "../../docs/content";
    println!("cargo::rerun-if-changed={guides}");
    println!("cargo::rerun-if-changed=src/lib.rs");
    let (table, out) = (fs::read_to_string("src/lib.rs")?, env::var("OUT_DIR")?);
    for guide in fs::read_dir(guides)? {
        let guide = guide?.path();
        if guide.extension().is_none_or(|kind| kind != "md") {
            continue;
        }
        let name = guide
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .replace('-', "_");
        for (index, rest) in fs::read_to_string(&guide)?.split("```rust\n").skip(1).enumerate() {
            let (name, code) = (
                format!("{name}_{}", index + 1),
                rest.split("```").next().unwrap_or_default(),
            );
            if !table.contains(&format!(" {name} ")) && !ELSEWHERE.contains(&&*name) {
                return Err(format!("give the block {name} of {} its line in src/lib.rs", guide.display()).into());
            }
            let arms = code.trim_start().starts_with('"');
            let (open, close) = if arms {
                ("match name {", "_ => None }")
            } else {
                ("{", "}")
            };
            fs::write(Path::new(&out).join(name + ".rs"), format!("{open}\n{code}{close}\n"))?;
        }
    }
    Ok(())
}
