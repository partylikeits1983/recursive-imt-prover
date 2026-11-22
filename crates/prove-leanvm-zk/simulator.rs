//! Standalone research example for a checkout with simulator.patch applied.
use leanvm::{Output, Program, Proof, Rate};
use leanvm_guest::PublicValues;
use primitives::hash::model;
use std::{error::Error, fs, path::Path};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().collect();
    let [_, mode, elf, records, dir] = args.as_slice() else {
        return Err("usage: model generate|verify ELF ORDERED_RECORDS MODEL_DIRECTORY".into());
    };
    let directory = Path::new(dir);
    let generating = match mode.as_str() {
        "generate" => true,
        "verify" => false,
        _ => return Err("unknown model action".into()),
    };
    let oracle = directory.join("compression-table.bin");
    if generating {
        fs::create_dir(directory)?;
    } else {
        model::import(&fs::read(&oracle)?);
    }
    let program = Program::from_elf(&fs::read(elf)?)?;
    let bytes = fs::read(records)?;
    let (records, tail) = bytes.as_chunks::<96>();
    if !tail.is_empty() || !(1..=64).contains(&records.len()) {
        return Err("expected 1 to 64 public records".into());
    }
    let dummy = [0u64; 4 * 4 + 2 + 32 * 4];
    for (i, record) in records.iter().enumerate() {
        let mut values = PublicValues::new();
        let words = record.as_chunks::<8>().0;
        let fields: [[u64; 4]; 3] =
            std::array::from_fn(|j| std::array::from_fn(|k| u64::from_le_bytes(words[4 * j + k])));
        values.commit(&fields);
        let output: Output = values.digest().into();
        let path = directory.join(format!("leaf-{i}.lvm"));
        if generating {
            let proof = program.model_leaf(&dummy, output, Rate::MIN)?;
            fs::write(&path, proof.to_bytes())?;
        }
        program.verify(output, &Proof::from_bytes(&fs::read(path)?)?)?;
    }
    assert_eq!(model::programmed_points(), records.len());
    if generating {
        fs::write(&oracle, model::export())?;
    }
    println!(
        "Model verified {} serialized public-record leaf views",
        records.len()
    );
    Ok(())
}
