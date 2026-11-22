use std::{
    collections::BTreeSet,
    io::{BufRead, BufReader},
    path::Path,
    process::{Command, Stdio},
};

#[allow(dead_code)]
#[path = "../../../src/bin/tree-demo/progress.rs"]
mod progress;

use progress::{TreeKind, TreeProgress};

#[derive(Default)]
struct TreeView {
    tree: Option<TreeProgress>,
    active: BTreeSet<(usize, usize)>,
    peak_bytes: u64,
}

impl TreeView {
    fn show_event(&mut self, event: &str) {
        if let Some(error) = event.strip_prefix("error\t") {
            self.fail_active();
            eprintln!("{error}");
            return;
        }
        let fields = event.splitn(3, '\t').collect::<Vec<_>>();
        match fields.as_slice() {
            ["begin", count, profile] => {
                if let Ok(count @ 1..=64) = count.parse() {
                    let tree = TreeProgress::new(count, TreeKind::NativeZk);
                    tree.show(&format!(
                        "Preparing the {profile} profile for {count} clients"
                    ));
                    self.tree = Some(tree);
                }
            }
            ["line", worker, line] => self.show_stage(worker, line),
            ["finish"] => {
                if let Some(tree) = &self.tree {
                    tree.finish(self.peak_line());
                }
            }
            _ => {}
        }
    }

    fn show_stage(&mut self, worker: &str, line: &str) {
        let Some(tree) = self.tree.as_ref() else {
            return;
        };
        if let Some(bytes) = unsigned_field(line, "peak_rss_bytes=") {
            self.peak_bytes = self.peak_bytes.max(bytes);
            tree.update_peaks(self.peak_line());
            return;
        }
        if worker == "clock" {
            tree.message("Aggregation has passed 20 seconds");
            return;
        }
        let mut words = line.split_ascii_whitespace();
        let stage = match words.next() {
            Some("stage") => words.next().unwrap_or_default(),
            Some("client") => "client_done",
            _ => return,
        };
        match stage {
            "receive" => tree.message("Reading serialized client proofs"),
            "native_verify" => tree.message("Verifying the root in a fresh process"),
            "client" | "client_done" | "first_parent" | "first_parent_done" | "merge_node"
            | "merge_node_done" => {
                let Some(index) = unsigned_field(line, "index=") else {
                    return;
                };
                let level = match stage {
                    "client" | "client_done" => 0,
                    "first_parent" | "first_parent_done" => 1,
                    _ => unsigned_field(line, "depth=").unwrap_or_default() as usize + 1,
                };
                let index = index as usize;
                if stage.ends_with("_done") {
                    tree.end_node(level, index, true);
                    self.active.remove(&(level, index));
                } else {
                    tree.start_node(level, index);
                    self.active.insert((level, index));
                }
            }
            _ => {}
        }
    }

    fn fail_active(&mut self) {
        if let Some(tree) = &self.tree {
            for (level, index) in std::mem::take(&mut self.active) {
                tree.end_node(level, index, false);
            }
        }
    }

    fn peak_line(&self) -> String {
        let ram = match self.peak_bytes {
            0 => "—".into(),
            n if n >= 1 << 30 => format!("{:.1} GiB", n as f64 / (1 << 30) as f64),
            n => format!("{:.1} MiB", n as f64 / (1 << 20) as f64),
        };
        format!("Peak RAM {ram} · Peak CPU —")
    }
}

fn unsigned_field(line: &str, name: &str) -> Option<u64> {
    line.split_ascii_whitespace()
        .find_map(|field| field.strip_prefix(name))?
        .parse()
        .ok()
}

fn main() -> std::io::Result<()> {
    let adapter = Path::new(env!("CARGO_MANIFEST_DIR")).join("demo.py");
    let mut child = Command::new("python3")
        .arg(adapter)
        .args(std::env::args_os().skip(1))
        .env("IMT_ZK_RENDER_TREE", "1")
        .stdout(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().expect("child stdout is piped");
    let mut view = TreeView::default();
    for line in BufReader::new(stdout).lines() {
        let line = line?;
        if let Some(event) = line.strip_prefix("@tree\t") {
            view.show_event(event);
        } else {
            println!("{line}");
        }
    }
    let status = child.wait()?;
    if !status.success() {
        view.fail_active();
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}
