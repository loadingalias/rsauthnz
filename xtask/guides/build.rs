//! Writes the Rust blocks of each guide to `<guide>.rs`, which `src/lib.rs` compiles with the values of the guide.

use std::path::Path;
use std::{env, error::Error, fs};

fn main() -> Result<(), Box<dyn Error>> {
    let (guides, table) = ("../../docs/content", "src/lib.rs");
    let example = "../../examples/quickstart/src/main.rs";
    for input in [guides, table, example] {
        println!("cargo::rerun-if-changed={input}");
    }
    let (table, example) = (fs::read_to_string(table)?, fs::read_to_string(example)?);
    let out = env::var("OUT_DIR")?;
    for guide in fs::read_dir(guides)? {
        let guide = guide?.path();
        let text = fs::read_to_string(&guide)?;
        let blocks = text.split("```rust\n").skip(1);
        let blocks = blocks.filter_map(|rest| rest.split("```").next());
        // The example compiles the quickstart. Each other block is one arm, so it takes no value from another block.
        let mut arms = String::new();
        for (index, code) in blocks.filter(|code| !example.ends_with(code)).enumerate() {
            let (open, close) = if code.starts_with('"') {
                ("match name {", "_ => None }")
            } else {
                ("{", "}")
            };
            arms += &format!("{index} => drop({open}\n{code}{close}),\n");
        }
        let name = guide.file_stem().unwrap_or_default().to_string_lossy();
        let name = name.replace('-', "_");
        if !arms.is_empty() && !table.contains(&format!(" {name} ")) {
            return Err(format!("{}: add its entry to src/lib.rs, or copy its example", guide.display()).into());
        }
        let blocks = format!("match any::<usize>() {{\n{arms}_ => {{}}\n}}");
        fs::write(Path::new(&out).join(name + ".rs"), blocks)?;
    }
    Ok(())
}
