//! Level-by-level display for the balanced proof tree.
use std::{
    env,
    io::{self, IsTerminal, Write},
    sync::Mutex,
};

use anyhow::Result;
use clap::builder::styling::{AnsiColor, Style};

const DEFAULT_PEAKS: &str = "Peak RAM — · Peak CPU —";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Node {
    Waiting,
    Proving,
    Done,
    Failed,
}

impl Node {
    fn glyph(self) -> char {
        match self {
            Self::Waiting => '·',
            Self::Proving => '◇',
            Self::Done => '●',
            Self::Failed => '×',
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TreeKind {
    Standard,
    NativeZk,
}

pub(super) struct TreeProgress {
    kind: TreeKind,
    state: Mutex<ProgressState>,
    interactive: bool,
    color: bool,
}

struct ProgressState {
    rows: Vec<Vec<Node>>,
    peak_line: String,
    visible: bool,
}

impl TreeProgress {
    pub fn new(leaves: usize, kind: TreeKind) -> Self {
        let repeat_incomplete = kind == TreeKind::NativeZk;
        let capacity = if repeat_incomplete {
            leaves.max(2)
        } else {
            leaves
        };
        let rows: Vec<_> = (0..=capacity.next_power_of_two().ilog2())
            .map(|level| {
                let span = 1 << level;
                let count = if repeat_incomplete {
                    leaves.div_ceil(span)
                } else {
                    leaves / span + usize::from(leaves % span > span / 2)
                };
                vec![Node::Waiting; count]
            })
            .collect();
        let columns = env::var("COLUMNS")
            .ok()
            .and_then(|s| s.parse::<usize>().ok());
        let terminal = io::stderr().is_terminal() && env::var("TERM").as_deref() != Ok("dumb");
        let interactive =
            terminal && columns.is_none_or(|n| n >= 40.max(16 + position(leaves, 0, leaves - 1)));
        let color = terminal && env::var_os("NO_COLOR").is_none_or(|value| value.is_empty());
        Self {
            kind,
            state: Mutex::new(ProgressState {
                rows,
                peak_line: DEFAULT_PEAKS.into(),
                visible: false,
            }),
            interactive,
            color,
        }
    }

    pub fn show(&self, message: &str) {
        let mut state = self.state.lock().unwrap();
        eprintln!("\nProof tree   · waiting   ◇ proving   ● proved   × failed");
        if self.kind == TreeKind::NativeZk {
            eprintln!("{}", verifier_legend(state.rows.len(), self.color));
        } else if self.color {
            let [leaf, pair, merge] =
                [0, 1, 2].map(|level| row_style(level, self.kind, self.color));
            eprintln!(
                "Circuits     {leaf}IMT child{leaf:#}   {pair}First aggregation{pair:#}   {merge}Recursive merge{merge:#}"
            );
        }
        if self.interactive {
            eprint!(
                "{}{message}\n{}\n",
                tree(&state.rows, self.kind, self.color),
                state.peak_line
            );
            state.visible = true;
        }
    }

    pub fn update_peaks(&self, peak_line: String) {
        if !self.interactive {
            return;
        }
        let mut state = self.state.lock().unwrap();
        if state.peak_line == peak_line {
            return;
        }
        state.peak_line = peak_line;
        if state.visible {
            eprintln!("\x1b[1A\r\x1b[2K{}", state.peak_line);
        }
    }

    pub fn track<T>(
        &self,
        level: usize,
        index: usize,
        prove: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.start_node(level, index);
        let result = prove();
        self.end_node(level, index, result.is_ok());
        result
    }

    pub fn start_node(&self, level: usize, index: usize) {
        self.update(level, index, Node::Proving);
    }

    pub fn end_node(&self, level: usize, index: usize, ok: bool) {
        self.update(level, index, if ok { Node::Done } else { Node::Failed });
    }

    fn update(&self, level: usize, index: usize, node: Node) {
        let mut state = self.state.lock().unwrap();
        state.rows[level][index] = node;
        let rows = &state.rows;
        if self.interactive {
            let action = match node {
                Node::Proving => "Proving",
                Node::Done => "Proved",
                Node::Failed => "Failed",
                Node::Waiting => unreachable!(),
            };
            self.redraw(
                &state,
                &format!(
                    "{action}  {}  {}/{}",
                    label(level, rows.len()),
                    index + 1,
                    rows[level].len()
                ),
            );
        } else if node == Node::Failed
            || (node == Node::Done && rows[level].iter().all(|&n| n == Node::Done))
        {
            eprintln!("{}", row(rows, level, self.kind, self.color));
        }
    }

    pub fn message(&self, message: &str) {
        let state = self.state.lock().unwrap();
        if self.interactive {
            self.redraw(&state, message);
        } else {
            eprintln!("{message}");
        }
    }

    pub fn finish(&self, peak_line: String) {
        let mut state = self.state.lock().unwrap();
        if self.interactive {
            state.peak_line = peak_line;
            self.redraw(&state, "Root verified");
            state.visible = false;
        } else {
            eprint!("{}", tree(&state.rows, self.kind, self.color));
            eprintln!("Root verified");
        }
    }

    fn redraw(&self, state: &ProgressState, message: &str) {
        // One row per level, one connector per gap, a phase line and a peak line.
        // The state lock serializes redraws with the sampler.
        let mut out = io::stderr().lock();
        let _ = writeln!(
            out,
            "\x1b[{}A\r{}\x1b[2K{message}\n\x1b[2K{}",
            2 * state.rows.len() + 1,
            tree(&state.rows, self.kind, self.color),
            state.peak_line
        );
    }
}

fn label(level: usize, levels: usize) -> String {
    match level {
        0 => "Leaves".into(),
        1 => "Pairs".into(),
        n if n + 1 == levels => "Root".into(),
        n => format!("Merge {}", n - 1),
    }
}

fn position(leaves: usize, level: usize, index: usize) -> usize {
    // Keep a 64-leaf tree within 80 terminal columns. Smaller trees have
    // room to center a parent glyph between its two children.
    let spacing = if leaves > 32 { 1 } else { 2 };
    let span = 1 << level;
    let start = index * span;
    let width = span.min(leaves - start);
    start * spacing + (width - 1) * spacing / 2
}

fn verifier_legend(levels: usize, color: bool) -> String {
    let pair = row_style(1, TreeKind::NativeZk, color);
    let mut legend = format!("Verifiers    {pair}Pairs verify IMT leaves{pair:#}");
    if levels > 2 {
        let merge = row_style(2, TreeKind::NativeZk, color);
        legend.push_str(&format!("   {merge}Upper merges verify parents{merge:#}"));
    }
    legend
}

fn row_style(level: usize, kind: TreeKind, color: bool) -> Style {
    if !color || (kind == TreeKind::NativeZk && level == 0) {
        return Style::new();
    }
    match level {
        0 => AnsiColor::Cyan,
        1 => AnsiColor::Yellow,
        _ => AnsiColor::Magenta,
    }
    .on_default()
}

fn row(rows: &[Vec<Node>], level: usize, kind: TreeKind, color: bool) -> String {
    let nodes = &rows[level];
    let leaves = rows[0].len();
    let mut marks = vec![' '; position(leaves, level, nodes.len() - 1) + 1];
    for (index, &node) in nodes.iter().enumerate() {
        marks[position(leaves, level, index)] = node.glyph();
    }
    let done = nodes.iter().filter(|&&n| n == Node::Done).count();
    let style = row_style(level, kind, color);
    format!(
        "{style}{:<7} {:>2}/{:<2}  {}{style:#}",
        label(level, rows.len()),
        done,
        nodes.len(),
        marks.into_iter().collect::<String>()
    )
}

fn tree(rows: &[Vec<Node>], kind: TreeKind, color: bool) -> String {
    let leaves = rows[0].len();
    let mut lines = Vec::new();
    for level in 0..rows.len() {
        if level > 0 {
            let mut edges = vec![' '; position(leaves, 0, leaves - 1) + 1];
            for i in 0..rows[level].len() {
                let left = position(leaves, level - 1, 2 * i);
                let right_index = 2 * i + 1;
                if right_index << (level - 1) >= leaves {
                    edges[left] = '│';
                    continue;
                }
                let right = position(leaves, level - 1, right_index);
                edges[left] = '└';
                edges[left + 1..right].fill('─');
                edges[right] = '┘';
                let parent = position(leaves, level, i);
                if parent > left {
                    edges[parent] = '┬';
                } else {
                    edges[left] = '├';
                }
            }
            let style = row_style(level, kind, color && kind == TreeKind::NativeZk);
            lines.push(format!(
                "{:15}{style}{}{style:#}",
                "",
                edges.into_iter().collect::<String>().trim_end()
            ));
        }
        lines.push(row(rows, level, kind, color));
    }
    lines.push(String::new());
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use std::{sync::Barrier, thread};

    use super::{Node, TreeKind, TreeProgress, tree, verifier_legend};

    #[test]
    fn four_leaves_show_both_siblings_and_their_parent() {
        let rows = vec![
            vec![Node::Done; 4],
            vec![Node::Proving, Node::Done],
            vec![Node::Waiting],
        ];
        let diagram = tree(&rows, TreeKind::Standard, false);
        assert_eq!(
            diagram.lines().collect::<Vec<_>>(),
            [
                "Leaves   4/4   ● ● ● ●",
                "               └┬┘ └┬┘",
                "Pairs    1/2    ◇   ●",
                "                └─┬─┘",
                "Root     0/1      ·",
            ]
        );
    }

    #[test]
    fn all_supported_sizes_fit_eighty_columns() {
        for leaves in 1usize..=64 {
            let depth = leaves.next_power_of_two().ilog2() as usize;
            let display = TreeProgress::new(leaves, TreeKind::Standard);
            let state = display.state.lock().unwrap();
            let diagram = tree(&state.rows, display.kind, false);
            assert_eq!(
                state.rows.iter().map(Vec::len).sum::<usize>(),
                2 * leaves - 1
            );
            assert!(diagram.lines().all(|line| line.chars().count() <= 80));
            assert_eq!(diagram.lines().count(), 2 * depth + 1);
        }
    }

    #[test]
    fn repeated_subtrees_show_every_proof_without_extra_client_glyphs() {
        for leaves in 1usize..=64 {
            let display = TreeProgress::new(leaves, TreeKind::NativeZk);
            let state = display.state.lock().unwrap();
            let expected: Vec<_> = (0..=leaves.max(2).next_power_of_two().ilog2())
                .map(|level| leaves.div_ceil(1 << level))
                .collect();
            assert_eq!(
                state.rows.iter().map(Vec::len).collect::<Vec<_>>(),
                expected
            );
            let diagram = tree(&state.rows, display.kind, false);
            assert!(diagram.lines().all(|line| line.chars().count() <= 80));
            if !leaves.is_power_of_two() || leaves == 1 {
                assert!(diagram.contains('│'));
            }
        }
    }

    #[test]
    fn colors_follow_circuit_reuse_through_the_root() {
        let rows: Vec<_> = [8, 4, 2, 1].map(|n| vec![Node::Done; n]).into();
        let plain = tree(&rows, TreeKind::Standard, false);
        let colored = tree(&rows, TreeKind::Standard, true);
        let mut colors = ["\x1b[36m", "\x1b[33m", "\x1b[35m", "\x1b[35m"].into_iter();
        for (i, (line, expected)) in colored.lines().zip(plain.lines()).enumerate() {
            if i % 2 == 0 {
                assert_eq!(line, format!("{}{expected}\x1b[0m", colors.next().unwrap()));
            } else {
                assert_eq!(line, expected);
            }
        }
        assert_eq!(colors.next(), None);
    }

    #[test]
    fn zk_colors_identify_the_verifier_at_the_receiving_parent() {
        let rows = [16, 8, 4, 2, 1].map(|n| vec![Node::Done; n]);
        let diagram = tree(&rows, TreeKind::NativeZk, true);
        let lines: Vec<_> = diagram.lines().collect();
        assert!(!lines[0].contains('\x1b'));
        for (level, expected) in [
            (1, "\x1b[33m"),
            (2, "\x1b[35m"),
            (3, "\x1b[35m"),
            (4, "\x1b[35m"),
        ] {
            assert!(lines[2 * level - 1].trim_start().starts_with(expected));
            assert!(lines[2 * level].starts_with(expected));
        }
        assert_eq!(
            verifier_legend(2, false),
            "Verifiers    Pairs verify IMT leaves"
        );
        assert!(!tree(&rows, TreeKind::NativeZk, false).contains('\x1b'));
    }

    #[test]
    fn sibling_progress_follows_completion_order() {
        let display = TreeProgress::new(4, TreeKind::Standard);
        display.show("Proving child proofs");
        let barrier = Barrier::new(2);
        thread::scope(|scope| {
            let first = scope.spawn(|| {
                display.track(1, 0, || -> anyhow::Result<()> {
                    barrier.wait();
                    barrier.wait();
                    anyhow::bail!("failed sibling")
                })
            });
            barrier.wait();
            display.track(1, 1, || Ok(())).unwrap();
            let active = display.state.lock().unwrap().rows[1].clone();
            barrier.wait();
            assert!(first.join().unwrap().is_err());
            assert_eq!(active, [Node::Proving, Node::Done]);
            assert_eq!(
                display.state.lock().unwrap().rows[1],
                [Node::Failed, Node::Done]
            );
        });
    }
}
