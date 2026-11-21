//! Disk handoff to the recursive binary guest. Jobs contain only the public
//! client proof's verifier advice. The proof program enforces every hint.
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    io::{BufWriter, Write},
    path::Path,
};
use verifier::E;

pub fn shared(path: &Path, data: &[u8]) -> Result<()> {
    match fs::File::create_new(path) {
        Ok(mut f) => f.write_all(data)?,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            ensure!(
                fs::read(path)? == data,
                "inconsistent trusted program {}",
                path.display()
            );
        }
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

pub fn task(
    dir: &Path,
    kind: &str,
    i: usize,
    source: &str,
    hints: &[(String, Vec<Vec<E>>)],
) -> Result<()> {
    if i == 0 {
        shared(
            &dir.parent()
                .context("missing batch directory")?
                .join(format!("{kind}.py")),
            source.as_bytes(),
        )?;
    }
    let folder = dir.join(kind);
    fs::create_dir_all(&folder)?;
    let mut out = BufWriter::new(fs::File::create_new(folder.join(format!("{i}.job")))?);
    out.write_all(b"IMTBBJ01")?;
    fn size(out: &mut impl Write, n: usize) -> Result<()> {
        out.write_all(&u32::try_from(n)?.to_le_bytes())?;
        Ok(())
    }
    size(&mut out, hints.len())?;
    for (tag, rows) in hints {
        size(&mut out, tag.len())?;
        out.write_all(tag.as_bytes())?;
        size(&mut out, rows.len())?;
        for row in rows {
            size(&mut out, row.len())?;
            for e in row {
                out.write_all(&e.c0.to_le_bytes())?;
                out.write_all(&e.c1.to_le_bytes())?;
            }
        }
    }
    out.flush()?;
    Ok(())
}
