// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Linux kernel credits: fs/ext4/namei.c:__ext4_find_entry,
// ext4_dx_find_entry, dx_probe and ext4_htree_next_block (a lookup in an
// indexed directory reads the index path and the leaf for the name's hash),
// at b90c984d615e; see LICENSES.md#linux-kernel-credits.
// NARF source: drivers/fs/ext2/src/dir_mut.rs, Ext2Volume::dx_find (the
// lookup this scenario judges), https://github.com/hodgesds/narf.

//! Name lookups in an indexed directory read the index, not the directory.
//!
//! On a freshly mounted volume (nothing cached), one lookup, a lookup of an
//! absent name, a create and an unlink in `/usr/lib` must each read at most
//! the index depth plus one leaf of the directory from the device: Linux's
//! `ext4_dx_find_entry` reads the `dx_probe` path and the leaf the name's
//! hash selects. Reads are counted as device requests that touch the
//! directory's data blocks (`debugfs blocks`), since the page cache may
//! read a 1 KiB-block directory four blocks at a time; requests that touch
//! the directory's extent-tree blocks are not counted (any lookup reads
//! them to map a block, and their folio may hold directory blocks too).
//! Then every name `debugfs htree` lists is looked up with its inode
//! number, and absent names are absent.
//!
//! Two fixtures: a one-level index at 4 KiB (16 leaves) and a two-level
//! index at 1 KiB (about 250 leaves).

use narf_lib::tcb_arena::TcbArc;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use narf_block::{BlockCaps, BlockDeviceSync, BlockIoError};
use narf_filesystem::{DirOps, FsError, FsInstance};

use crate::dir_race::{leaves, Leaf};
use crate::{check, fixture, host, ImageDev, Opts};

/// An image device that records the byte ranges it reads while on.
struct ReadLog {
    image: ImageDev,
    on: AtomicBool,
    reads: Mutex<Vec<(u64, u64)>>,
}

impl ReadLog {
    fn new(image: &Path) -> Self {
        Self {
            image: ImageDev::open(image, 512),
            on: AtomicBool::new(false),
            reads: Mutex::new(Vec::new()),
        }
    }

    fn start(&self) {
        self.reads.lock().unwrap().clear();
        self.on.store(true, Ordering::SeqCst);
    }

    /// The read requests since `start` that touched one of the
    /// directory's data blocks and none of its extent tree's (filesystem
    /// blocks of `bs` bytes). An extent-tree read maps a block; its 4 KiB
    /// folio can also hold directory blocks no lookup asked for.
    fn touching(&self, blocks: &DirBlocks, bs: u64) -> usize {
        self.on.store(false, Ordering::SeqCst);
        let touches = |set: &BTreeSet<u64>, off: u64, len: u64| {
            (off / bs..(off + len).div_ceil(bs)).any(|b| set.contains(&b))
        };
        self.reads
            .lock()
            .unwrap()
            .iter()
            .filter(|(off, len)| {
                touches(&blocks.data, *off, *len) && !touches(&blocks.tree, *off, *len)
            })
            .count()
    }
}

impl BlockDeviceSync for ReadLog {
    fn lba_size(&self) -> u32 {
        self.image.lba_size()
    }
    fn capacity(&self) -> u64 {
        self.image.capacity()
    }
    fn read(&self, lba: u64, n: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        if self.on.load(Ordering::SeqCst) {
            let lba_size = u64::from(self.image.lba_size());
            self.reads
                .lock()
                .unwrap()
                .push((lba * lba_size, u64::from(n) * lba_size));
        }
        self.image.read(lba, n, out)
    }
    fn write(&self, lba: u64, n: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.image.write(lba, n, data)
    }
    fn write_fua(&self, lba: u64, n: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.image.write_fua(lba, n, data)
    }
    fn flush(&self) -> Result<(), BlockIoError> {
        self.image.flush()
    }
    fn has_real_flush(&self) -> bool {
        self.image.has_real_flush()
    }
    fn capabilities(&self) -> BlockCaps {
        self.image.capabilities()
    }
}

fn run_io<T>(
    what: &str,
    f: impl std::future::Future<Output = Result<T, FsError>>,
) -> Result<T, String> {
    host::block_on(f).map_err(|e| format!("{what}: {e:?}"))
}

fn debugfs(image: &Path, request: &str) -> String {
    let out = std::process::Command::new("debugfs")
        .args(["-R", request])
        .arg(image)
        .output()
        .expect("run debugfs");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A directory's blocks on disk.
struct DirBlocks {
    /// Its data blocks: `debugfs blocks`, less the extent tree's.
    data: BTreeSet<u64>,
    /// Its extent tree's own blocks (`(ETBn):block` in `debugfs stat`),
    /// which a lookup reads to map a block whatever it looks for.
    tree: BTreeSet<u64>,
}

fn dir_blocks(image: &Path, dir: &str) -> Result<DirBlocks, String> {
    let tree: BTreeSet<u64> = debugfs(image, &format!("stat {dir}"))
        .split([',', ' ', '\n', '\t'])
        .filter_map(|w| w.strip_prefix("(ETB"))
        .filter_map(|w| w.split_once("):").and_then(|(_, b)| b.parse().ok()))
        .collect();
    let data: BTreeSet<u64> = debugfs(image, &format!("blocks {dir}"))
        .split_whitespace()
        .filter_map(|w| w.parse().ok())
        .filter(|b| !tree.contains(b))
        .collect();
    if data.is_empty() {
        return Err(format!("debugfs listed no blocks for {dir}"));
    }
    Ok(DirBlocks { data, tree })
}

/// One operation on an open `/usr/lib`.
type DirOp<'a> = dyn Fn(&TcbArc<dyn DirOps>) -> Result<(), String> + 'a;

/// A fresh mount of `image` with `/usr/lib` open, reads recorded from
/// here on; `op` runs on it, then the volume is synced and let go. The
/// read requests `op` made that touched the directory.
fn cold(
    image: &Path,
    blocks: &DirBlocks,
    bs: u64,
    op: impl FnOnce(&TcbArc<dyn DirOps>) -> Result<(), String>,
) -> Result<usize, String> {
    let dev = TcbArc::new(ReadLog::new(image));
    let fs = crate::narf::mount(dev.clone() as TcbArc<dyn BlockDeviceSync>)?;
    let result = (|| {
        let lib = run_io("open /usr/lib", crate::narf::dir_at(&fs.root(), "/usr/lib"))?;
        dev.start();
        let done = op(&lib);
        let reads = dev.touching(blocks, bs);
        run_io("syncfs", lib.syncfs())?;
        done.map(|()| reads)
    })();
    drop(fs);
    narf_block::registry::__reset_for_test();
    result
}

/// The costs of four operations on a cold cache, then every name.
fn fixture_run(
    o: &Opts,
    seed: u64,
    label: &str,
    spec: &fixture::Spec,
    want_levels: u32,
) -> Result<String, String> {
    let name = format!("dxlookup-{label}-{seed}");
    let fx = fixture::build(&o.workdir, &name, spec, seed);
    let (_, levels, leaves) = leaves(&fx.image, "/usr/lib").ok_or("/usr/lib is not indexed")?;
    if levels != want_levels || leaves.len() < 3 {
        return Err(format!(
            "/usr/lib has {levels} indirect levels and {} leaves, wants {want_levels} and 3+",
            leaves.len()
        ));
    }
    let blocks = dir_blocks(&fx.image, "/usr/lib")?;
    let bs = u64::from(spec.block_size);
    // The root, each index level, and one leaf.
    let budget = levels as usize + 2;
    let pick = |leaf: &Leaf| leaf.names.last().map(|n| (n.2, n.3.clone()));
    let (hit_ino, hit) = pick(&leaves[leaves.len() / 2]).ok_or("an empty leaf")?;
    let (_, gone) = pick(&leaves[leaves.len() / 3]).ok_or("an empty leaf")?;

    let mut costs = Vec::new();
    let mut failed = Vec::new();
    let mut measure = |what: &str, op: &DirOp<'_>| match cold(&fx.image, &blocks, bs, op) {
        Ok(reads) if reads <= budget => costs.push(format!("{what} {reads}")),
        Ok(reads) => failed.push(format!(
            "{what} read {reads} requests of /usr/lib's {} blocks, wants at most {budget}",
            blocks.data.len()
        )),
        Err(e) => failed.push(format!("{what}: {e}")),
    };
    measure("lookup", &|lib| {
        let f = run_io(&format!("lookup {hit}"), lib.lookup_async(&hit))?;
        (f.ino() == u64::from(hit_ino))
            .then_some(())
            .ok_or(format!("{hit} is inode {}, not {hit_ino}", f.ino()))
    });
    measure(
        "miss",
        &|lib| match host::block_on(lib.lookup_async("no-such-name.so.9")) {
            Err(FsError::NotFound) => Ok(()),
            Err(e) => Err(format!("a missing name: {e:?}")),
            Ok(_) => Err("a missing name was found".into()),
        },
    );
    measure("create", &|lib| {
        run_io("create", lib.create("dxlookup-new.so.1")).map(drop)
    });
    measure("unlink", &|lib| {
        run_io(&format!("unlink {gone}"), lib.unlink(&gone))
    });
    if !failed.is_empty() {
        return Err(format!("{label}: {}", failed.join("; ")));
    }

    // Every name, by its inode; the unlinked one and absent ones are not
    // found; the created one is.
    let dev = TcbArc::new(ReadLog::new(&fx.image));
    let fs: TcbArc<dyn FsInstance> = crate::narf::mount(dev as TcbArc<dyn BlockDeviceSync>)?;
    let swept = (|| -> Result<usize, String> {
        let lib = run_io("open /usr/lib", crate::narf::dir_at(&fs.root(), "/usr/lib"))?;
        let mut n = 0usize;
        for (_, _, ino, name) in leaves.iter().flat_map(|l| l.names.iter()) {
            let found = host::block_on(lib.lookup_async(name));
            match (found, *name == gone) {
                (Err(FsError::NotFound), true) => {}
                (Ok(f), false) if f.ino() == u64::from(*ino) => n += 1,
                (Ok(f), false) => return Err(format!("{name} is inode {}, not {ino}", f.ino())),
                (r, _) => return Err(format!("lookup {name}: {:?}", r.map(|f| f.ino()))),
            }
        }
        run_io(
            "lookup the created name",
            lib.lookup_async("dxlookup-new.so.1"),
        )?;
        for absent in ["absent.so", "lib99999_00000000.so.1", "dxlookup-new.so.2"] {
            if !matches!(
                host::block_on(lib.lookup_async(absent)),
                Err(FsError::NotFound)
            ) {
                return Err(format!("{absent} must not be found"));
            }
        }
        run_io("syncfs", lib.syncfs())?;
        Ok(n)
    })();
    drop(fs);
    narf_block::registry::__reset_for_test();
    let swept = swept.map_err(|e| format!("{label}: {e}"))?;
    let (code, out) = check::e2fsck(&fx.image);
    if code != 0 {
        return Err(format!("{label}: e2fsck: {out}"));
    }
    if !o.keep {
        let _ = std::fs::remove_dir_all(o.workdir.join(&name));
    }
    Ok(format!(
        "{label} ({levels} levels, {} leaves, {} blocks): {}; {swept} names found",
        leaves.len(),
        blocks.data.len(),
        costs.join(", ")
    ))
}

pub(crate) fn run(o: &Opts, seed: u64) -> Result<String, String> {
    let two_level = fixture::Spec {
        block_size: 1024,
        size_mib: 256,
        lib_files: 6000,
        packages: 20,
        ..fixture::Spec::root()
    };
    // Both fixtures run, so each reports on its own.
    let results = [
        fixture_run(o, seed, "4k", &fixture::Spec::root(), 0),
        fixture_run(o, seed, "1k", &two_level, 1),
    ];
    if results.iter().all(Result::is_ok) {
        Ok(results.map(Result::unwrap).join("; "))
    } else {
        Err(results
            .into_iter()
            .filter_map(Result::err)
            .collect::<Vec<_>>()
            .join("; "))
    }
}
