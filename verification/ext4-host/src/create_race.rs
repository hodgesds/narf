// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Linux kernel credits: fs/namei.c:filename_create, lookup_open and
// do_renameat2 (a name is checked and made with the parent's i_rwsem
// held), and fs/ext4/namei.c:ext4_find_dest_de (EEXIST), at b90c984d615e;
// see LICENSES.md#linux-kernel-credits.
// NARF source: drivers/fs/ext2/src/dir_mut.rs, Ext2Volume::check_name_free
// and dir_rename (the checks this scenario judges),
// https://github.com/hodgesds/narf.

//! Creates of a name another task holds or is making.
//!
//! The VFS looks a name up before it calls the filesystem and holds no lock
//! across the call, so each call below is the one a racing task's create
//! slipped in front of:
//!
//! - **taken**: mkdir, symlink, create and link of an existing name are each
//!   EEXIST (`Busy`), in a linear directory whose first block has room while
//!   a later block holds the name, and in the indexed `/usr/lib`.
//! - **racing**: threads make the same fresh names at once, each with a
//!   different operation; each name is made once and every other attempt
//!   is EEXIST.
//! - **noreplace**: a `RENAME_NOREPLACE` racing a create of its target; the
//!   two never both succeed (the rename would have replaced the new file).
//!
//! Afterwards each directory lists every name once (`debugfs ls -p`;
//! e2fsck finds a duplicate only within one block) and e2fsck is clean.

use narf_lib::tcb_arena::TcbArc;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use narf_filesystem::{DirOps, FsError, FsInstance};

use crate::dir_race::leaves;
use crate::{check, fixture, host, ImageDev, Opts};

/// Files in the linear directory: about three 4 KiB blocks of 68-byte
/// records.
const LINEAR_NAMES: usize = 150;
/// Names unlinked from the linear directory's first block, so it has room.
const FREED: usize = 8;
/// Fresh names each directory's racing threads make.
const RACE_NAMES: usize = 48;
const THREADS: usize = 4;
const RENAME_ROUNDS: usize = 128;
const RENAME_NOREPLACE: u32 = 1;
/// How much later than the last round's each round's create starts.
const CREATE_STAGGER: Duration = Duration::from_nanos(150);
const OPS: [&str; 4] = ["mkdir", "symlink", "create", "link"];

fn run_io<T>(
    what: &str,
    f: impl std::future::Future<Output = Result<T, FsError>>,
) -> Result<T, String> {
    host::block_on(f).map_err(|e| format!("{what}: {e:?}"))
}

fn linear_name(i: usize) -> String {
    format!("linear-{i:03}-{}", "x".repeat(48))
}

/// One attempt to make `name` in `dir` with operation `op` (an index of
/// [`OPS`]); `link` adds a name for `link_src`.
fn make(dir: &TcbArc<dyn DirOps>, name: &str, op: usize, link_src: &str) -> Result<(), FsError> {
    host::block_on(async {
        match op {
            0 => dir.mkdir(name).await.map(drop),
            1 => dir.symlink(name, "target").await.map(drop),
            2 => dir.create(name).await.map(drop),
            _ => dir.link(link_src, name).await,
        }
    })
}

/// Every operation on the existing `name` is EEXIST.
fn taken(dir: &TcbArc<dyn DirOps>, name: &str, link_src: &str) -> Result<(), String> {
    for (op, what) in OPS.iter().enumerate() {
        match make(dir, name, op, link_src) {
            Err(FsError::Busy) => {}
            other => {
                return Err(format!(
                    "{what} of the existing {name}: {other:?}, not EEXIST"
                ))
            }
        }
    }
    Ok(())
}

/// `THREADS` threads make each of `names` at once, thread `t` with
/// operation `(t + i) % 4` on name `i`. Exactly one attempt per name
/// succeeds; the others are EEXIST.
fn racing(dir: &TcbArc<dyn DirOps>, names: &[String], link_src: &str) -> Result<(), String> {
    let barrier = Arc::new(Barrier::new(THREADS));
    let results: Vec<Vec<Result<(), FsError>>> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..THREADS)
            .map(|t| {
                let barrier = barrier.clone();
                s.spawn(move || {
                    barrier.wait();
                    names
                        .iter()
                        .enumerate()
                        .map(|(i, name)| make(dir, name, (t + i) % OPS.len(), link_src))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().unwrap()).collect()
    });
    for (i, name) in names.iter().enumerate() {
        let mut made = 0;
        for (t, result) in results.iter().map(|r| &r[i]).enumerate() {
            match result {
                Ok(()) => made += 1,
                Err(FsError::Busy) => {}
                Err(e) => {
                    return Err(format!(
                        "{} of {name} racing the others: {e:?}, not EEXIST",
                        OPS[(t + i) % OPS.len()]
                    ))
                }
            }
        }
        if made != 1 {
            return Err(format!("{name} was made {made} times by racing creates"));
        }
    }
    Ok(())
}

/// A `RENAME_NOREPLACE` of `src-r` to `dst-r` racing a create of `dst-r`:
/// one of the two wins. The create starts a little later each round
/// (`CREATE_STAGGER`), so the rounds sweep it from before the rename to
/// after it, through the stretch where the rename has looked and not yet
/// locked. How many times the rename won.
fn noreplace(dir: &TcbArc<dyn DirOps>) -> Result<usize, String> {
    let mut renamed = 0;
    for r in 0..RENAME_ROUNDS {
        let (src, dst) = (format!("src-{r}"), format!("dst-{r}"));
        run_io(&format!("create {src}"), dir.create(&src))?;
        let barrier = Barrier::new(2);
        let stagger = CREATE_STAGGER * r as u32;
        let (rename, create) = std::thread::scope(|s| {
            let rename = s.spawn(|| {
                barrier.wait();
                host::block_on(dir.rename_to(&src, &**dir, &dst, RENAME_NOREPLACE))
            });
            let create = s.spawn(|| {
                barrier.wait();
                let start = Instant::now();
                while start.elapsed() < stagger {
                    std::hint::spin_loop();
                }
                host::block_on(dir.create(&dst)).map(drop)
            });
            (rename.join().unwrap(), create.join().unwrap())
        });
        match (rename, create) {
            (Ok(()), Err(FsError::Busy)) => renamed += 1,
            (Err(FsError::AlreadyExists), Ok(())) => {}
            (Ok(()), Ok(())) => {
                return Err(format!(
                    "RENAME_NOREPLACE of {src} replaced the {dst} a racing create made"
                ))
            }
            other => return Err(format!("{src} -> {dst} racing a create: {other:?}")),
        }
    }
    Ok(renamed)
}

/// `debugfs ls -p`: how many times each name is listed.
fn listed(image: &Path, dir: &str) -> Result<BTreeMap<String, usize>, String> {
    let out = std::process::Command::new("debugfs")
        .args(["-R", &format!("ls -p {dir}")])
        .arg(image)
        .output()
        .map_err(|e| format!("run debugfs: {e}"))?;
    let mut names = BTreeMap::new();
    // "/<inode>/<mode>/<uid>/<gid>/<name>/<size>/"
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(name) = line.split('/').nth(5) {
            *names.entry(name.to_string()).or_insert(0) += 1;
        }
    }
    if names.is_empty() {
        return Err(format!("debugfs listed nothing in {dir}"));
    }
    Ok(names)
}

fn listed_once(image: &Path, dir: &str) -> Result<usize, String> {
    let names = listed(image, dir)?;
    match names.iter().find(|(_, &n)| n != 1) {
        Some((name, n)) => Err(format!("{dir} lists {name} {n} times")),
        None => Ok(names.len()),
    }
}

pub(crate) fn run(o: &Opts, seed: u64) -> Result<String, String> {
    let name = format!("createrace-{seed}");
    let fx = fixture::build(&o.workdir, &name, &fixture::Spec::root(), seed);
    let (_, _, lib_leaves) = leaves(&fx.image, "/usr/lib").ok_or("/usr/lib is not indexed")?;
    // A name from each of a few leaves, and a file to link from.
    let lib_taken: Vec<String> = lib_leaves
        .iter()
        .step_by(lib_leaves.len().div_ceil(4).max(1))
        .filter_map(|leaf| leaf.names.last().map(|n| n.3.clone()))
        .collect();
    let lib_src = lib_leaves
        .first()
        .and_then(|leaf| leaf.names.first())
        .map(|n| n.3.clone())
        .ok_or("an empty leaf")?;

    let dev = TcbArc::new(ImageDev::open(&fx.image, 512));
    let fs: TcbArc<dyn FsInstance> =
        crate::narf::mount(dev as TcbArc<dyn narf_block::BlockDeviceSync>)?;
    // Each phase reports on its own, so one failing does not hide another.
    let mut passed = Vec::new();
    let mut failed = Vec::new();
    let mut judge = |what: &str, result: Result<String, String>| match result {
        Ok(note) => passed.push(note),
        Err(e) => failed.push(format!("{what}: {e}")),
    };
    let setup = (|| -> Result<(), String> {
        let root = fs.root();
        let lin = run_io("mkdir /linear", root.mkdir("linear"))?;
        for i in 0..LINEAR_NAMES {
            run_io("fill /linear", lin.create(&linear_name(i)))?;
        }
        for i in 0..FREED {
            run_io(
                "free room in /linear's first block",
                lin.unlink(&linear_name(i)),
            )?;
        }
        let lib = run_io("open /usr/lib", crate::narf::dir_at(&root, "/usr/lib"))?;
        let lin_src = linear_name(LINEAR_NAMES / 2);

        judge(
            "taken",
            (LINEAR_NAMES - 4..LINEAR_NAMES)
                .try_for_each(|i| taken(&lin, &linear_name(i), &lin_src))
                .and_then(|()| lib_taken.iter().try_for_each(|n| taken(&lib, n, &lib_src)))
                .map(|()| {
                    format!(
                        "taken {} names x {} ops EEXIST",
                        4 + lib_taken.len(),
                        OPS.len()
                    )
                }),
        );
        let fresh = |dir: &str| -> Vec<String> {
            (0..RACE_NAMES)
                .map(|i| format!("race-{dir}-{i:02}"))
                .collect()
        };
        judge(
            "racing",
            racing(&lin, &fresh("linear"), &lin_src)
                .and_then(|()| racing(&lib, &fresh("lib"), &lib_src))
                .map(|()| {
                    format!(
                        "{} names raced by {THREADS} threads, each made once",
                        2 * RACE_NAMES
                    )
                }),
        );
        judge(
            "noreplace",
            noreplace(&lin).map(|renamed| {
                format!("RENAME_NOREPLACE won {renamed}/{RENAME_ROUNDS} races with a create")
            }),
        );
        run_io("syncfs", root.syncfs())
    })();
    drop(fs);
    narf_block::registry::__reset_for_test();
    setup?;
    for dir in ["/linear", "/usr/lib"] {
        judge(
            "listed",
            listed_once(&fx.image, dir).map(|n| format!("{dir} {n} names listed once")),
        );
    }
    let (code, out) = check::e2fsck(&fx.image);
    if code != 0 {
        failed.push(format!("e2fsck: {out}"));
    }
    if !failed.is_empty() {
        return Err(failed.join("; "));
    }
    if !o.keep {
        let _ = std::fs::remove_dir_all(o.workdir.join(&name));
    }
    Ok(passed.join("; "))
}
