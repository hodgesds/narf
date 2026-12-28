// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Linux kernel credits: fs/ext4/namei.c:do_split and dx_probe (the leaf
// split and the index it updates), fs/ext4/hash.c:ext4fs_dirhash, and
// fs/namei.c (lookups and readdir hold the directory's i_rwsem shared, so
// no split runs under them), at b90c984d615e; see
// LICENSES.md#linux-kernel-credits.
// NARF source: drivers/fs/ext2/src/volume/dir_seq.rs at f88524612,
// https://github.com/hodgesds/narf (the read check this scenario judges).

//! Lookups and readdir of an indexed directory racing leaf splits.
//!
//! A lookup of `/usr/lib` is paused right after it copied the directory's
//! inode (the driver's `test-hooks` pause point). Another thread then
//! creates names that all hash into the leaf holding the looked-up name,
//! until that leaf splits and the name moves to a block past the size the
//! lookup copied. The lookup, let go, must still find the name with its
//! inode number. A readdir paused the same way while another leaf splits
//! must list every name once.
//!
//! The leaves, their hash ranges and the names in them are read from
//! `debugfs htree` before mounting; the new names' hashes come from the
//! driver's `ext4fs_dirhash`, checked first against the hashes `debugfs`
//! printed for the names already there.

use std::collections::BTreeMap;
use narf_lib::tcb_arena::{TcbArc};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use narf_block::BlockDeviceSync;
use narf_drivers_fs_ext2::htree;
use narf_drivers_fs_ext2::volume::dir_seq::test_hooks;
use narf_filesystem::{DirOps, FsError, ReaddirEntry, DIR_POS_FIRST};

use crate::{check, fixture, host, ImageDev, Opts};

/// Names created into one leaf's hash range: more than a 4 KiB leaf holds
/// even empty (20-byte records), so the leaf splits at least once.
const SPLIT_NAMES: usize = 210;

/// How long the paused read is waited for.
const PARK_WAIT: Duration = Duration::from_secs(10);

/// One leaf of an index, as `debugfs htree` shows it.
pub(crate) struct Leaf {
    /// The index's lowest hash for this leaf.
    pub(crate) start: u32,
    /// Its names: (hash, minor, inode, name).
    pub(crate) names: Vec<(u32, u32, u32, String)>,
}

/// `debugfs htree <dir>`: the root's hash version, the index's indirect
/// levels, and the leaves in hash order. `None` for an unindexed
/// directory.
pub(crate) fn leaves(image: &Path, dir: &str) -> Option<(u8, u32, Vec<Leaf>)> {
    let out = std::process::Command::new("debugfs")
        .args(["-R", &format!("htree {dir}")])
        .arg(image)
        .output()
        .expect("run debugfs");
    let text = String::from_utf8_lossy(&out.stdout);
    let mut version = None;
    let mut levels = None;
    let mut leaves: Vec<Leaf> = Vec::new();
    let mut pending: Option<u32> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("Hash Version:") {
            version = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("Indirect levels:") {
            levels = v.trim().parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix("Entry #") {
            // "Entry #1: Hash 0x78b7b4be, block 2"
            let hash = rest.split("Hash 0x").nth(1)?.split(',').next()?;
            pending = Some(u32::from_str_radix(hash, 16).ok()?);
        } else if line.starts_with("Reading directory block") {
            // Only an entry directly followed by its block's listing is a
            // leaf (the root's own list of entries comes first).
            if let Some(start) = pending.take() {
                leaves.push(Leaf {
                    start,
                    names: Vec::new(),
                });
            }
        } else if let Some(leaf) = leaves.last_mut() {
            // "61 0x00f9cfc6-ff402313 (32) lib00001_4f38a2ec.so.1", one or
            // more to a line.
            pending = None;
            let words: Vec<&str> = line.split_whitespace().collect();
            for w in words.windows(4) {
                let (Ok(ino), Some(hashes)) = (w[0].parse::<u32>(), w[1].strip_prefix("0x")) else {
                    continue;
                };
                let Some((hash, minor)) = hashes.split_once('-') else {
                    continue;
                };
                if !w[2].starts_with('(') || ino == 0 {
                    continue;
                }
                let (Ok(hash), Ok(minor)) = (
                    u32::from_str_radix(hash, 16),
                    u32::from_str_radix(minor, 16),
                ) else {
                    continue;
                };
                leaf.names.push((hash, minor, ino, w[3].to_string()));
            }
        }
    }
    Some((version?, levels?, leaves))
}

/// The volume's `s_hash_seed`, from the UUID-shaped string `dumpe2fs`
/// prints (its bytes in on-disk order).
fn hash_seed(image: &Path) -> Result<[u32; 4], String> {
    let text = crate::sb_field(image, "Directory Hash Seed");
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(format!("no directory hash seed in dumpe2fs: {text:?}"));
    }
    let mut seed = [0u32; 4];
    for (i, word) in seed.iter_mut().enumerate() {
        let mut bytes = [0u8; 4];
        for (j, b) in bytes.iter_mut().enumerate() {
            let at = (i * 4 + j) * 2;
            *b = u8::from_str_radix(&hex[at..at + 2], 16).map_err(|e| e.to_string())?;
        }
        *word = u32::from_le_bytes(bytes);
    }
    Ok(seed)
}

/// Names hashing strictly inside `[start, end)`, clear of either bound.
fn names_into(
    seed: &[u32; 4],
    version: u8,
    start: u32,
    end: u32,
    tag: &str,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for i in 0..5_000_000u64 {
        let name = format!("race-{tag}-{i}");
        let hash = htree::ext4fs_dirhash(name.as_bytes(), version, seed)
            .ok_or("ext4fs_dirhash refused a name")?
            .hash;
        if hash > start.saturating_add(2) && hash < end.saturating_sub(2) {
            out.push(name);
            if out.len() == SPLIT_NAMES {
                return Ok(out);
            }
        }
    }
    Err(format!(
        "no {SPLIT_NAMES} names hash into {start:#x}..{end:#x}"
    ))
}

fn run_io<T>(
    what: &str,
    f: impl std::future::Future<Output = Result<T, FsError>>,
) -> Result<T, String> {
    host::block_on(f).map_err(|e| format!("{what}: {e:?}"))
}

/// Pause the next read of `dir`, run `read` on a thread, and once it has
/// paused create `names` in `dir`; then let the read go and return what it
/// returned.
fn race<T: Send + 'static>(
    dir: &Arc<dyn DirOps>,
    names: &[String],
    read: impl FnOnce(Arc<dyn DirOps>) -> T + Send + 'static,
) -> Result<T, String> {
    test_hooks::pause_next_dir_read(dir.ino() as u32);
    let reader = {
        let dir = dir.clone();
        std::thread::spawn(move || read(dir))
    };
    let waited = Instant::now();
    while !test_hooks::dir_read_parked() {
        if waited.elapsed() > PARK_WAIT || reader.is_finished() {
            test_hooks::release_dir_read();
            let _ = reader.join();
            return Err("the read never reached its pause point".into());
        }
        std::thread::yield_now();
    }
    let created = names
        .iter()
        .try_for_each(|n| run_io(&format!("create {n}"), dir.create(n)).map(drop));
    test_hooks::release_dir_read();
    let read = reader
        .join()
        .map_err(|_| "the reader panicked".to_string())?;
    created.map(|()| read)
}

/// Every `expected` name in `listed` exactly once.
fn listed_once(listed: &[ReaddirEntry], expected: &[&str]) -> Result<(), String> {
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for e in listed {
        *seen.entry(e.name.as_str()).or_default() += 1;
    }
    let mut missing = Vec::new();
    for n in expected {
        match seen.get(n) {
            Some(1) => {}
            Some(k) => return Err(format!("listed {n} {k} times")),
            None => missing.push(*n),
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "left out {} of {} names, e.g. {:?}",
            missing.len(),
            expected.len(),
            &missing[..missing.len().min(3)]
        ))
    }
}

pub(crate) fn run(o: &Opts, seed: u64) -> Result<String, String> {
    let name = format!("dirrace-{seed}");
    let fx = fixture::build(&o.workdir, &name, &fixture::Spec::root(), seed);
    let (version, levels, leaves) =
        leaves(&fx.image, "/usr/lib").ok_or("/usr/lib is not an indexed directory")?;
    if levels != 0 {
        return Err(format!(
            "/usr/lib has {levels} indirect levels, wants a one-level index"
        ));
    }
    if leaves.len() < 4 {
        return Err(format!("/usr/lib has {} leaves, wants 4", leaves.len()));
    }
    let hash_seed = hash_seed(&fx.image)?;
    let unsigned =
        crate::sb_field(&fx.image, "Filesystem flags").contains("unsigned_directory_hash");
    let version = htree::lookup_hash_version(version, if unsigned { 3 } else { 0 });
    // The harness's hashes are the ones e2fsck indexed the names by.
    for leaf in &leaves {
        for (hash, minor, _, n) in &leaf.names {
            let ours =
                htree::ext4fs_dirhash(n.as_bytes(), version, &hash_seed).map(|h| (h.hash, h.minor));
            if ours != Some((*hash, *minor)) {
                return Err(format!(
                    "{n}: debugfs hashes it {hash:#x}-{minor:#x}, ext4fs_dirhash {ours:x?}"
                ));
            }
        }
    }
    let end = |i: usize| leaves.get(i + 1).map_or(u32::MAX, |l| l.start);
    // The lookup: the last name of a middle leaf, the first to move when
    // the leaf splits.
    let at = leaves.len() / 2;
    let (_, _, want_ino, target) = leaves[at]
        .names
        .iter()
        .max_by_key(|(hash, minor, _, _)| (*hash, *minor))
        .cloned()
        .ok_or("the middle leaf is empty")?;
    let lookup_names = names_into(&hash_seed, version, leaves[at].start, end(at), "l")?;
    // The readdir: another leaf splits.
    let other = 1;
    let readdir_names = names_into(&hash_seed, version, leaves[other].start, end(other), "r")?;

    let image = Arc::new(ImageDev::open(&fx.image, 512));
    let fs = crate::narf::mount(image as TcbArc<dyn BlockDeviceSync>)?;
    let result = (|| -> Result<String, String> {
        let lib = run_io("open /usr/lib", crate::narf::dir_at(&fs.root(), "/usr/lib"))?;
        // Unraced first: the name is there.
        let unraced = run_io(&format!("lookup {target}"), lib.lookup_async(&target))?;
        if unraced.ino() != u64::from(want_ino) {
            return Err(format!(
                "{target} is inode {}, debugfs says {want_ino}",
                unraced.ino()
            ));
        }
        drop(unraced);

        let target2 = target.clone();
        // Both races run, so each half reports on its own.
        let mut failed = Vec::new();
        let found = race(&lib, &lookup_names, move |lib| {
            host::block_on(lib.lookup_async(&target2)).map(|f| f.ino())
        })?;
        match found {
            Ok(ino) if ino == u64::from(want_ino) => {}
            Ok(ino) => failed.push(format!(
                "a lookup a leaf split overlapped found {target} as inode {ino}, not {want_ino}"
            )),
            Err(e) => failed.push(format!(
                "a lookup a leaf split overlapped failed for {target} (inode {want_ino}): {e:?}"
            )),
        }

        let listed = race(&lib, &readdir_names, |lib| {
            host::block_on(lib.readdir_async(DIR_POS_FIRST, 1 << 20))
        })?;
        let expected: Vec<&str> = leaves
            .iter()
            .flat_map(|l| l.names.iter().map(|n| n.3.as_str()))
            .chain(lookup_names.iter().map(String::as_str))
            .chain(readdir_names.iter().map(String::as_str))
            .collect();
        match listed {
            Ok(listed) => {
                if let Err(e) = listed_once(&listed, &expected) {
                    failed.push(format!("a readdir a leaf split overlapped {e}"));
                }
            }
            Err(e) => failed.push(format!("a readdir a leaf split overlapped failed: {e:?}")),
        }
        if !failed.is_empty() {
            return Err(failed.join("; "));
        }
        run_io("syncfs", lib.syncfs())?;
        Ok(format!(
            "lookup and readdir of /usr/lib ({} leaves) right across leaf splits",
            leaves.len()
        ))
    })();
    drop(fs);
    narf_block::registry::__reset_for_test();
    let summary = result?;
    let (code, out) = check::e2fsck(&fx.image);
    if code != 0 {
        return Err(format!("e2fsck: {out}"));
    }
    if !o.keep {
        let _ = std::fs::remove_dir_all(o.workdir.join(&name));
    }
    Ok(summary)
}
