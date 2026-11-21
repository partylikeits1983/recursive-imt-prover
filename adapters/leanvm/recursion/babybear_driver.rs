// Compiled into the pinned upstream aggregation crate alongside its trusted guest.
use std::path::Path;

const BB_SHAPE: [usize; 3] = BB_SHAPE_PLACEHOLDER;
fn bb_command(args: &[String]) -> Option<Result<(), String>> {
    match args {
        [cmd] if cmd == "program-id" => {
            println!("{}", hex(&unified_guest().bytecode().fiat_shamir_iv()));
            Some(Ok(()))
        }
        [cmd, src, dest] if cmd == "bb-batch" => {
            Some(bb_run(Path::new(src), Path::new(dest), None, true))
        }
        [cmd, src, dest, flag] if cmd == "bb-batch" && flag == "--recursive-only" => {
            Some(bb_run(Path::new(src), Path::new(dest), None, false))
        }
        [cmd, src, dest, flags @ ..] if cmd == "bb-merge-wrapped" => {
            let compact = match flags {
                [] => true,
                [f] if f == "--recursive-only" => false,
                _ => return Some(Err("unexpected wrapped batch arguments".into())),
            };
            Some(bb_merge_wrapped(Path::new(src), Path::new(dest), compact))
        }
        [cmd, src, dest, i] if cmd == "bb-client" => Some(
            i.parse::<usize>()
                .map_err(|e| e.to_string())
                .and_then(|index| {
                    bb_run(
                        Path::new(src),
                        Path::new(dest),
                        Some((index, 0, 1 + BB_SHAPE.iter().sum::<usize>())),
                        false,
                    )
                }),
        ),
        [cmd, src, dest, i, s, n] if cmd == "bb-part" => Some((|| {
            let number = |v: &str| v.parse::<usize>().map_err(|e| e.to_string());
            bb_run(
                Path::new(src),
                Path::new(dest),
                Some((number(i)?, number(s)?, number(n)?)),
                false,
            )
        })()),
        _ => None,
    }
}
fn bb_addr(n: usize) -> F128 {
    F128::new(verifier::E::new(2, 0).pow(n as u64).c0, 0)
}
fn bb_id(manifest: &[u8; 192], start: usize, count: usize) -> Hash {
    let m = hash(&[b"IMT-BB-BUNDLE-01", manifest]);
    hash(&[
        b"IMT-BB-RANGE-V01",
        &m,
        &cell_bytes([bb_addr(start), bb_addr(count)].into_iter()),
    ])
}
fn bb_manifest(h: &mut Hints, m: &[u8; 192]) {
    h.push(
        "bb_manifest",
        m.as_chunks::<32>()
            .0
            .iter()
            .flat_map(hash_to_scalars)
            .collect(),
    );
}
fn bb_read(path: &Path, lim: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(lim as u64 + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() > lim {
        return Err("oversized BabyBear artifact".into());
    }
    Ok(bytes)
}
fn bb_job(h: &mut Hints, path: &Path) -> Result<(), String> {
    let data = bb_read(path, 128 << 20)?;
    let mut wire = data.as_slice();
    fn take<'a>(w: &mut &'a [u8], n: usize) -> Result<&'a [u8], String> {
        let (a, b) = w.split_at_checked(n).ok_or("truncated BabyBear advice")?;
        *w = b;
        Ok(a)
    }
    fn len(w: &mut &[u8]) -> Result<usize, String> {
        Ok(u32::from_le_bytes(take(w, 4)?.try_into().unwrap()) as usize)
    }
    if take(&mut wire, 8)? != b"IMTBBJ01" {
        return Err("unknown BabyBear job format".into());
    }
    let n = len(&mut wire)?;
    if n > 128 {
        return Err("too many advice streams".into());
    }
    let mut seen = std::collections::HashSet::new();
    for _ in 0..n {
        let l = len(&mut wire)?;
        if !(1..=96).contains(&l) {
            return Err("bad advice key length".into());
        }
        let name = std::str::from_utf8(take(&mut wire, l)?).map_err(|e| e.to_string())?;
        if !seen.insert(name)
            || matches!(
                name,
                "bb_mode"
                    | "bb_kernel"
                    | "bb_index"
                    | "bb_manifest"
                    | "bb_span"
                    | "count"
                    | "fs_seed"
                    | "leaf_defer"
                    | "child_count"
                    | "child_defer"
                    | "child_digests"
                    | "split_bits"
                    | "word_bits"
            )
        {
            return Err("duplicate or reserved advice stream".into());
        }
        let l = len(&mut wire)?;
        if l > wire.len() / 4 {
            return Err("bad advice stream length".into());
        }
        let mut rows = Vec::with_capacity(l);
        for _ in 0..l {
            let k = len(&mut wire)?;
            if k == 0 || k > wire.len() / 16 {
                return Err("bad advice row".into());
            }
            rows.push(
                take(&mut wire, 16 * k)?
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .map(|b| F128::from(u128::from_le_bytes(*b)))
                    .collect(),
            );
        }
        h.0.push((name.to_owned(), rows));
    }
    if !wire.is_empty() {
        return Err("trailing advice".into());
    }
    Ok(())
}
fn bb_leaf(m: &[u8; 192], start_index: usize, dir: &Path) -> Result<Node, String> {
    let [q, air, open] = BB_SHAPE;
    let (kind, offset, name) = if start_index == 0 {
        (0, 0, "bind")
    } else if start_index <= q {
        (1, start_index - 1, "fold")
    } else if start_index <= q + air {
        (2, start_index - 1 - q, "air")
    } else if start_index <= q + air + open {
        (3, start_index - 1 - q - air, "open")
    } else {
        return Err("invalid task index".into());
    };
    let claim = Statement {
        digest: bb_id(m, start_index, 1),
        count: 0,
    };
    let mut h = start(claim);
    h.push("bb_mode", vec![F128::ZERO]);
    h.push("bb_kernel", vec![F128::from(kind as u128)]);
    h.push("bb_index", vec![bb_addr(offset)]);
    bb_manifest(&mut h, m);
    bb_job(&mut h, &dir.join(name).join(format!("{offset}.job")))?;
    let d = DeferredBytecodeClaim::leaf();
    h.push("leaf_defer", vec![d.bytecode_value]);
    prove(claim, h, d, LEAF_LOG_INV_RATE, Transcript::Recursive)
}
fn bb_cached(
    path: &Path,
    claim: Statement,
    build: impl FnOnce() -> Result<Node, String>,
) -> Result<Node, String> {
    if path.exists() {
        let node = load(path.to_str().ok_or("non-UTF8 cache path")?)?;
        if node.claim != claim || !verify(&node.proof, claim) {
            return Err(format!("invalid saved proof {}", path.display()));
        }
        return Ok(node);
    }
    let t = Instant::now();
    let node = build()?;
    if node.claim != claim || !verify(&node.proof, claim) {
        return Err(format!("failed native verification for {}", path.display()));
    }
    let tmp = path.with_extension(format!("part-{}", std::process::id()));
    save(&tmp, &node)?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    println!(
        "{} cycles={} proof_bytes={} wall={:.3?}",
        path.display(),
        node.cycles,
        node.proof.to_bytes().len(),
        t.elapsed()
    );
    Ok(node)
}
fn bb_range(
    m: &[u8; 192],
    offset: usize,
    n: usize,
    dir: &Path,
    cache: &Path,
) -> Result<Node, String> {
    let t = 1 + BB_SHAPE.iter().sum::<usize>();
    if n == 0 || offset.checked_add(n).is_none_or(|end| end > t) {
        return Err("invalid BabyBear verification range".into());
    }
    let claim = if n == t {
        Statement {
            digest: m[..32].try_into().unwrap(),
            count: 1,
        }
    } else {
        Statement {
            digest: bb_id(m, offset, n),
            count: 0,
        }
    };
    bb_cached(&cache.join(format!("task-{offset}-{n}.imt")), claim, || {
        if n == 1 {
            // Transcript binding materializes every authenticated row in one
            // trace. Only one such trace needs to be resident across workers.
            let _binding = if offset == 0 {
                let path = cache
                    .parent()
                    .ok_or("missing batch cache")?
                    .join("binding.lock");
                let file = bb_lockfile(&path)?;
                file.lock().map_err(|e| e.to_string())?;
                Some(file)
            } else {
                None
            };
            return bb_leaf(m, offset, dir);
        }
        let left = n.next_power_of_two() / 2;
        let a = bb_range(m, offset, left, dir, cache)?;
        let b = bb_range(m, offset + left, n - left, dir, cache)?;
        let mut h = start(claim);
        h.push("bb_mode", vec![F128::ONE]);
        bb_manifest(&mut h, m);
        h.push(
            "bb_span",
            vec![bb_addr(offset), bb_addr(left), bb_addr(n - left)],
        );
        prove_pair(
            [&a, &b],
            claim,
            h,
            MERGE_LOG_INV_RATE,
            Transcript::Recursive,
        )
    })
}
fn bb_lockfile(path: &Path) -> Result<std::fs::File, String> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))
}
fn bb_try_lock(path: &Path) -> Result<std::fs::File, String> {
    let file = bb_lockfile(path)?;
    file.try_lock()
        .map_err(|e| format!("another prover owns {}: {e}", path.display()))?;
    Ok(file)
}
fn bb_statement(src: &Path) -> Result<[u8; 33], String> {
    let statement: [u8; 33] = bb_read(&src.join("statement.digest"), 33)?
        .try_into()
        .map_err(|_| "invalid public batch length")?;
    if !(1..=64).contains(&statement[32]) {
        return Err("invalid public batch count".into());
    }
    Ok(statement)
}
fn bb_merge_wrapped(src: &Path, out: &Path, compact: bool) -> Result<(), String> {
    std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
    let _lock = bb_try_lock(&out.join("worker.lock"))?;
    let statement = bb_statement(src)?;
    let mut layer = Vec::with_capacity(statement[32] as usize);
    for i in 0..statement[32] {
        let path = src.join(format!("client-{i:02}.imt"));
        let node = load(path.to_str().ok_or("invalid wrapped proof path")?)?;
        if node.claim.count != 1 || !verify(&node.proof, node.claim) {
            return Err(format!("invalid complete wrapped client {i}"));
        }
        layer.push(node);
    }
    bb_merge_layers(out, statement, layer, compact)
}
fn bb_run(
    src: &Path,
    out: &Path,
    part: Option<(usize, usize, usize)>,
    compact_terminal: bool,
) -> Result<(), String> {
    std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
    let _batch_lock = if part.is_none() {
        Some(bb_try_lock(&out.join("worker.lock"))?)
    } else {
        None
    };
    let profile = bb_read(&src.join("profile.bin"), 84)?;
    if profile.len() != 84
        || &profile[..8] != b"IMTBBP01"
        || BB_SHAPE
            .iter()
            .zip(profile[8..20].as_chunks::<4>().0)
            .any(|(a, b)| *a != u32::from_le_bytes(*b) as usize)
    {
        return Err("unexpected job profile".into());
    }
    println!(
        "program={} tasks_per_client={}",
        hex(&unified_guest().bytecode().fiat_shamir_iv()),
        1 + BB_SHAPE.iter().sum::<usize>()
    );
    let whole = 1 + BB_SHAPE.iter().sum::<usize>();
    let client = |i: usize, offset: usize, n: usize| -> Result<Node, String> {
        let dir = src.join(format!("client-{i:02}"));
        let cache = out.join(format!("client-{i:02}"));
        std::fs::create_dir_all(&cache).map_err(|e| e.to_string())?;
        let _client_lock = bb_try_lock(&cache.join("worker.lock"))?;
        let m: [u8; 192] = bb_read(&dir.join("manifest.bin"), 192)?
            .try_into()
            .map_err(|_| "bad manifest length")?;
        let saved = cache.join("manifest.bin");
        if saved.exists() {
            if bb_read(&saved, 192)? != m {
                return Err(format!("client {i} cache belongs to a different proof"));
            }
        } else {
            let tmp = cache.join(format!("manifest.part-{}", std::process::id()));
            std::fs::write(&tmp, m)
                .and_then(|()| std::fs::rename(tmp, saved))
                .map_err(|e| e.to_string())?;
        }
        bb_range(&m, offset, n, &dir, &cache)
    };
    if let Some((i, offset, n)) = part {
        report(&client(i, offset, n)?);
        return Ok(());
    }
    let statement = bb_statement(src)?;
    let layer = (0..statement[32] as usize)
        .map(|i| client(i, 0, whole))
        .collect::<Result<Vec<_>, _>>()?;
    bb_merge_layers(out, statement, layer, compact_terminal)
}
fn bb_merge_layers(
    out: &Path,
    statement: [u8; 33],
    mut layer: Vec<Node>,
    compact_terminal: bool,
) -> Result<(), String> {
    // Reject an incorrect public record order before creating persistent merge nodes.
    let mut claims: Vec<_> = layer.iter().map(|node| node.claim).collect();
    while claims.len() > 1 {
        claims = claims
            .chunks(2)
            .map(|pair| match pair {
                [a, b] => Statement::merge(*a, *b),
                [a] => *a,
                _ => unreachable!(),
            })
            .collect();
    }
    if claims[0].digest[..] != statement[..32] || claims[0].count != statement[32] {
        return Err("wrapped proofs differ from the expected ordered public records".into());
    }
    let mut level = 0;
    while layer.len() > 1 {
        level += 1;
        let final_level = layer.len() == 2;
        let mut next = Vec::new();
        let mut children = layer.into_iter();
        let mut j = 0;
        while let Some(a) = children.next() {
            if let Some(b) = children.next() {
                let claim = Statement::merge(a.claim, b.claim);
                let node = bb_cached(&out.join(format!("batch-{level}-{j}.imt")), claim, || {
                    merge(&a, &b, MERGE_LOG_INV_RATE, Transcript::Recursive)
                })?;
                if final_level && compact_terminal {
                    let path = out.join("terminal.imt");
                    if path.exists() {
                        let saved = load(path.to_str().ok_or("invalid output path")?)?;
                        if saved.claim != claim
                            || !verify_with_transcript(&saved.proof, claim, Transcript::Terminal)
                        {
                            return Err("invalid saved compact terminal proof".into());
                        }
                    } else {
                        let started = Instant::now();
                        let terminal = merge(&a, &b, 5, Transcript::Terminal)?;
                        println!("terminal_prove_s={:.3}", started.elapsed().as_secs_f64());
                        if !verify_with_transcript(&terminal.proof, claim, Transcript::Terminal) {
                            return Err("invalid compact terminal proof".into());
                        }
                        let temp = path.with_extension(format!("part-{}", std::process::id()));
                        save(&temp, &terminal)?;
                        std::fs::rename(temp, path).map_err(|e| e.to_string())?;
                    }
                }
                next.push(node);
            } else {
                next.push(a);
            }
            j += 1;
        }
        layer = next;
    }
    let node = layer.pop().unwrap();
    if node.claim.digest[..] != statement[..32]
        || node.claim.count != statement[32]
        || !verify(&node.proof, node.claim)
    {
        return Err("final proof does not match the ordered public record list".into());
    }
    let mut altered = node.claim;
    altered.digest[0] ^= 1;
    if verify(&node.proof, altered) {
        return Err("altered record list verified".into());
    }
    let output = out.join("root.imt");
    if output.exists() {
        let saved = load(output.to_str().ok_or("invalid output path")?)?;
        if saved.claim != node.claim || !verify(&saved.proof, node.claim) {
            return Err("existing aggregate differs".into());
        }
    } else {
        let temp = output.with_extension(format!("part-{}", std::process::id()));
        save(&temp, &node)?;
        std::fs::rename(temp, output).map_err(|e| e.to_string())?;
    }
    report(&node);
    Ok(())
}
