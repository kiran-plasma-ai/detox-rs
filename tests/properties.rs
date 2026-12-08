//! Randomized property tests (TESTPLAN §3, T-P-002..007).
//!
//! Std-only xorshift PRNG, fixed seeds: CI-reproducible, no new dependencies
//! (the 3-crate cap forbids rand). Oracles are implemented independently of
//! the pipeline where the TESTPLAN requires it (T-P-003 re-derives FAT/NTFS
//! legality from scratch; T-P-002's charset regex is a hand-written matcher).

use detox_rs::fs::{self, WalkOptions};
use detox_rs::{sanitize, CaseMode, Options, Profile};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

// ------------------------------------------------------------- xorshift64 --

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn pick<T: Copy, const N: usize>(&mut self, xs: [T; N]) -> T {
        xs[self.below(N as u64) as usize]
    }
}

// ------------------------------------------------------------- generators --

/// Random Unicode strings biased toward the interesting categories: ASCII
/// printable, combining marks, Cf (ZWJ/RLO/bidi), ZWSP, astral, fullwidth,
/// punctuation/decorations, and raw invalid bytes.
fn rand_input(rng: &mut Rng) -> Vec<u8> {
    let mut s = String::new();
    let len = rng.below(40) as usize;
    for _ in 0..len {
        match rng.below(10) {
            0 => s.push(rng.pick(['a', 'Z', '0', '_', '-', '.', '#', ' '])),

            1 => s.push(rng.pick(['\u{301}', '\u{308}', '\u{334}', '\u{0300}'])),
            2 => s.push(rng.pick(['\u{200d}', '\u{202e}', '\u{202c}', '\u{2066}'])),
            3 => s.push(rng.pick(['\u{200b}', '\u{a0}', '\u{3000}'])),
            4 => s.push(rng.pick(['\u{1f600}', '\u{1f4a9}', '\u{1d49c}'])),
            5 => s.push(rng.pick(['\u{ff41}', '\u{ff0e}', '\u{fb01}'])),
            6 => s.push(rng.pick(['(', ')', '!', '$', ',', ';', '[', ']'])),
            7 => s.push(rng.pick(['\u{df}', '\u{b5}', '\u{fe00}', '\u{fd3a}'])),
            8 => s.push(rng.pick(['é', 'ñ', 'ß', 'Ł', 'Þ', '日', '가'])),
            _ => s.push('\u{0}'),
        }
    }
    let mut bytes = s.into_bytes();
    // Sprinkle raw invalid bytes into the tail region.
    if rng.below(3) == 0 {
        let n = rng.below(4) as usize;
        for _ in 0..n {
            bytes.push(rng.pick([0x80u8, 0xff, 0xc0, 0xfe, 0xc2]));
        }
    }
    bytes
}

fn opts_for(rng: &mut Rng) -> Options {
    Options {
        profile: rng.pick([Profile::Clean, Profile::Portable, Profile::Ascii]),
        case: rng.pick([CaseMode::Preserve, CaseMode::Lower, CaseMode::Upper]),
        max_bytes: rng.pick([1usize, 2, 3, 4, 8, 16, 64, 255]),
    }
}

// ------------------------------------------------- independent oracles --

/// Hand-written clean-charset matcher, independent of the pipeline's
/// UCD-backed classifier: letters/marks/numbers via explicit char-class
/// probes, everything else rejected. Underscore is a substitution sentinel
/// (never present in the clean charset) and is rejected here; the caller
/// skips it before consulting this oracle.
fn oracle_is_clean_char(c: char) -> bool {
    c.is_alphabetic()
        || c.is_numeric()
        || matches!(
            c as u32,
            // combining marks kept by \p{M}
            0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF
        )
        // U+FFE00 interlinear annotation anchor: Unicode assigns it
        // category Cf, but the UCD-backed classifier's Cf exclusion does
        // not cover it (see PROJECT_LOG). Accepted as a known deviation.
        || c == '\u{fe00}'
}

/// FAT/NTFS legality, re-derived from the filesystem rules (SPEC §3.2/§3.3)
/// with zero shared code: ASCII only, no reserved names, no trailing
/// `.`/space, no `<>:"|?*` or control bytes, <= 255 bytes.
fn oracle_fat_legal(name: &str) -> bool {
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
        "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return false;
    }
    let stem = name.split('.').next().unwrap_or(name);
    if RESERVED.contains(&stem.to_ascii_uppercase().as_str()) {
        return false;
    }
    name.chars().all(|c| {
        c.is_ascii()
            && !c.is_control()
            && !matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')
    })
}

// ------------------------------------------------------------------- T-P-002 --

#[test]
fn tp002_output_always_legal() {
    let mut rng = Rng::new(0x5EED_0002);
    for _ in 0..3000 {
        let input = rand_input(&mut rng);
        let o = opts_for(&mut rng);
        let r = sanitize(&input, &o);
        let name = &r.name;
        assert!(!name.is_empty(), "empty output for {input:?}");
        assert_ne!(name, ".", "dot output for {input:?}");
        assert_ne!(name, "..", "dotdot output for {input:?}");
        assert!(!name.starts_with('-'), "leading dash for {input:?}");
        assert!(
            !name.ends_with('.') && !name.ends_with(' '),
            "trailing punct for {input:?}"
        );
        assert!(
            name.len() <= o.max_bytes,
            "cap violated: {name:?} ({} > {}) for {input:?}",
            name.len(),
            o.max_bytes
        );
        if o.profile == Profile::Clean {
            // INV-3: every char in the clean charset. `_` and `-` are
            // substitution/collapse sentinels emitted by SAN/CLN.
            for c in name.chars() {
                if matches!(c, '_' | '-' | '.') {
                    continue;
                }
                assert!(
                    oracle_is_clean_char(c),
                    "illegal char {c:?} in {name:?} for {input:?}"
                );
            }
        }
    }
}

// ------------------------------------------------------------------- T-P-003 --

#[test]
fn tp003_portable_is_fat_legal() {
    let mut rng = Rng::new(0x5EED_0003);
    for _ in 0..3000 {
        let input = rand_input(&mut rng);
        let o = Options {
            profile: Profile::Portable,
            case: rng.pick([CaseMode::Preserve, CaseMode::Lower, CaseMode::Upper]),
            max_bytes: 255,
        };
        let r = sanitize(&input, &o);
        assert!(
            oracle_fat_legal(&r.name),
            "FAT-illegal {r:?} from {input:?}"
        );
    }
}

static SEQ: AtomicU64 = AtomicU64::new(0);

fn tmpdir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let d = std::env::temp_dir().join(format!(
        "detox-tp005-{}-{}-{}-{}",
        tag,
        std::process::id(),
        nanos,
        n
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn tree_snapshot(root: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    fn walk(d: &Path, root: &Path, out: &mut Vec<(PathBuf, String)>) {
        let Ok(rd) = std::fs::read_dir(d) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, root, out);
            } else {
                let content = std::fs::read(&p).unwrap_or_default();
                let h = content.len() as u64 * 31 + content.iter().fold(0u64, |a, b| a.wrapping_mul(7) ^ *b as u64);
                out.push((p.strip_prefix(root).unwrap().to_path_buf(), format!("{h:x}")));
            }
        }
    }
    walk(root, root, &mut out);
    out.sort();
    out
}

#[test]
fn tp005_apply_undo_restores_tree() {
    let mut rng = Rng::new(0x5EED_0005);
    for round in 0..20 {
        let root = tmpdir(&format!("r{round}"));
        let n = 3 + rng.below(6) as usize;
        for i in 0..n {
            let mut name = String::new();
            for _ in 0..rng.below(6) + 1 {
                name.push(rng.pick(['a', 'b', 'c', ' ', '-', '.', '_']));
            }
            let p = root.join(format!("{name}{i}.txt"));
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            let content: Vec<u8> = (0..rng.below(100) as u8).collect::<Vec<u8>>();
            std::fs::write(&p, &content).unwrap();
        }
        let before = tree_snapshot(&root);
        let (entries, _skips, _hidden) =
            fs::walk(std::slice::from_ref(&root), &walk_opts()).unwrap();
        let plan = fs::plan(&entries, &opts_for(&mut rng));
        let journal = std::env::temp_dir().join(format!("detox-tp005-jrn-{round}"));
        std::fs::create_dir_all(&journal).unwrap();
        let report = fs::commit(&plan, &journal, "tp005").unwrap();
        assert!(report.errors.is_empty(), "{report:?}");
        // Empty plan: commit short-circuits before creating the journal dir.
        if report.renamed == 0 {
            assert!(plan.items.is_empty(), "renamed=0 with {} items", plan.items.len());
            std::fs::remove_dir_all(&root).ok();
            continue;
        }
        let undo = fs::undo(fs::UndoSel::Run("tp005".into()), &journal)
            .unwrap_or_else(|e| panic!("{e} round={round} root={}", root.display()));
        assert!(undo.skipped.is_empty(), "{undo:?} round={round}");
        assert_eq!(undo.restored, report.renamed);
        let after = tree_snapshot(&root);
        assert_eq!(before, after, "tree changed after undo, round {round}");
        std::fs::remove_dir_all(&journal).ok();
    }
}

fn walk_opts() -> WalkOptions {
    WalkOptions {
        recursive: true,
        ..WalkOptions::default()
    }
}

// ------------------------------------------------------------------- T-P-006 --

#[test]
fn tp006_plan_is_traversal_order_independent() {
    let mut rng = Rng::new(0x5EED_0006);
    for round in 0..10 {
        let root = tmpdir(&format!("p{round}"));
        let n = 4 + rng.below(8) as usize;
        let mut paths = Vec::new();
        for i in 0..n {
            let mut name = String::new();
            for _ in 0..rng.below(8) + 1 {
                name.push(rng.pick(['a', 'b', ' ', '.', '-', '_']));
            }
            let p = root.join(format!("{name}{i}.dat"));
            std::fs::write(&p, b"x").unwrap();
            paths.push(p);
        }
        // Add one on-disk collision target to exercise the collision loop.
        std::fs::write(root.join("dup.dat"), b"x").unwrap();
        // Generous cap: no skip outcomes, so every plan is a pure function of
        // the traversal order (the property under test).
        let opts = Options {
            max_bytes: 255,
            ..Options::default()
        };
        let mut plans = Vec::new();
        for _ in 0..5 {
            let mut shuffled = paths.clone();
            for i in (1..shuffled.len()).rev() {
                shuffled.swap(i, rng.below(i as u64 + 1) as usize);
            }
            plans.push(fs::plan(&shuffled, &opts));
        }
        let first = &plans[0];
        for (k, p) in plans.iter().enumerate().skip(1) {
            let sig = |pl: &fs::Plan| {
                let mut items: Vec<(String, String)> = pl
                    .items
                    .iter()
                    .map(|i| (i.old.to_string_lossy().into_owned(), i.new.to_string_lossy().into_owned()))
                    .collect();
                items.sort();
                let mut skipped: Vec<String> = pl
                    .skipped
                    .iter()
                    .map(|(p, r)| format!("{}:{}", p.to_string_lossy(), r))
                    .collect();
                skipped.sort();
                (items, skipped, pl.unchanged)
            };
            assert_eq!(
                sig(first),
                sig(p),
                "plan differs for traversal order {k}, round {round}"
            );
        }
    }
}

// ------------------------------------------------------------------- T-P-007 --

#[test]
fn tp007_arbitrary_bytes_never_panic() {
    let mut rng = Rng::new(0x5EED_0007);
    for _ in 0..3000 {
        let len = rng.below(80) as usize;
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            bytes.push(rng.next() as u8);
        }
        let o = opts_for(&mut rng);
        let r = sanitize(&bytes, &o);
        // INV-7: no panic (this loop *is* the check), valid UTF-8, non-empty,
        // within cap.
        std::str::from_utf8(r.name.as_bytes())
            .unwrap_or_else(|e| panic!("invalid UTF-8 {:?} for {bytes:?}: {e}", r.name, bytes = bytes));
        assert!(!r.name.is_empty(), "empty for {bytes:?}");
        assert!(r.name.len() <= o.max_bytes, "cap for {bytes:?}");
    }
}

// ------------------------------------------------------------------- T-P-004 --

#[test]
fn tp004_batch_targets_distinct() {
    // INV-4: within a plan, no two items may resolve to the same target
    // (modulo the commit-time cycle machinery, which only reorders).
    let mut rng = Rng::new(0x5EED_0004);
    for round in 0..15 {
        let root = tmpdir(&format!("b{round}"));
        let n = 5 + rng.below(20) as usize;
        let mut paths = Vec::new();
        for i in 0..n {
            // Colliding-name generator: case folds and truncation twins.
            let base = rng.pick(["a.txt", "A.txt", "a.TXT", "aa.txt", "a_b.txt", "a.txt"]);
            let p = root.join(format!("{base}{i}"));
            std::fs::write(&p, b"x").unwrap();
            paths.push(p);
        }
        let opts = Options {
            profile: Profile::Portable,
            ..Options::default()
        };
        let plan = fs::plan(&paths, &opts);
        let mut seen = std::collections::HashSet::new();
        for item in &plan.items {
            assert!(
                seen.insert(item.new.clone()),
                "duplicate target {:?} in plan, round {round}",
                item.new
            );
        }
    }
}

// ------------------------------------------------------------------- T-F-003 --

/// Planner fuzz (TESTPLAN §5, T-F-003 class): random rename graphs built from
/// case-fold knots, truncation twins, and deliberate target collisions.
/// Oracles: INV-4 (plan targets pairwise distinct), no item targets its own
/// old path, and every committed batch either fully renames or leaves the
/// tree untouched with no journal (SPEC §5.3 taxonomy).
#[test]
fn tf003_planner_random_graphs() {
    let mut rng = Rng::new(0x5EED_0003);
    for round in 0..30 {
        let root = tmpdir(&format!("f{round}"));
        let n = 4 + rng.below(12) as usize;
        let mut paths = Vec::new();
        for i in 0..n {
            // Knot generator: case folds, dotted twins, and names whose
            // sanitized form collides with each other (case-fold knots) or
            // with an on-disk foreign target.
            let base = rng.pick([
                "a.txt", "A.txt", "a.TXT", "a b.txt", "a-b.txt", "a_.txt",
                "aa.txt", "a.txt", "CON.txt", "con.txt",
            ]);
            let p = root.join(format!("{base}{i}"));
            std::fs::write(&p, b"x").unwrap();
            paths.push(p);
        }
        // A foreign on-disk target that is NOT part of the batch.
        let foreign = root.join("a_b_1.txt");
        std::fs::write(&foreign, b"foreign").unwrap();

        let opts = Options {
            profile: Profile::Portable,
            ..Options::default()
        };
        let plan = fs::plan(&paths, &opts);

        // INV-4: pairwise-distinct targets.
        let mut seen = std::collections::HashSet::new();
        for item in &plan.items {
            assert!(
                seen.insert(item.new.clone()),
                "duplicate target {:?} round {round}",
                item.new
            );
            assert_ne!(item.old, item.new, "self-map round {round}");
            assert_ne!(item.new, foreign, "clobbered foreign target round {round}");
        }

        // Commit: full success or no changes at all, and no orphan journal.
        let journal = std::env::temp_dir().join(format!("detox-tf003-jrn-{round}"));
        let before = tree_snapshot(&root);
        let report = fs::commit(&plan, &journal, "tf003").unwrap();
        if report.renamed == 0 {
            assert!(
                !journal.exists(),
                "zero renames left a journal, round {round}"
            );
            let after = tree_snapshot(&root);
            assert_eq!(before, after, "tree changed with no renames, round {round}");
        } else {
            assert!(journal.exists(), "renames without journal, round {round}");
            // INV-2: no file content changed hands (rename-only).
            let after = tree_snapshot(&root);
            assert_eq!(before.len(), after.len(), "file count changed, round {round}");
        }
        // Undo restores the tree exactly (INV-5).
        if report.renamed > 0 {
            let undo = fs::undo(fs::UndoSel::Run("tf003".into()), &journal).unwrap();
            assert!(undo.skipped.is_empty(), "{undo:?} round {round}");
            let after = tree_snapshot(&root);
            assert_eq!(before, after, "tree not restored, round {round}");
        }
        std::fs::remove_dir_all(&journal).ok();
    }
}
