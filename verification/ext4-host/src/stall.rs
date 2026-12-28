// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Linux kernel credits: fs/ext4/fsync.c:ext4_fsync_journal,
// fs/jbd2/journal.c:jbd2_complete_transaction and
// jbd2_trans_will_send_data_barrier, fs/ext4/inode.c:ext4_map_blocks
// (ordered data for newly allocated blocks only) and ext4_setattr (no
// commit on a shrinking truncate), fs/jbd2/commit.c:
// jbd2_journal_commit_transaction (a committing transaction beside a
// running one), at b90c984d615e; see
// LICENSES.md#linux-kernel-credits.
// NARF source: drivers/fs/ext2/src/volume/jbd.rs at 84787f2e98da,
// https://github.com/hodgesds/narf (the journal commit).

//! Journal-commit stalls, judged by the device's write stream.
//!
//! - `fsync`/`fdatasync` of a file whose last change is already committed
//!   writes no commit block, yet still flushes the data it wrote (Linux
//!   waits only for the inode's `i_sync_tid` / `i_datasync_tid`).
//! - A commit started for one file does not write another file's
//!   overwrite-only pages: only blocks a transaction allocated (or made
//!   readable) are ordered data.
//! - While a commit's ordered-data write is held at the device, a create
//!   and write on another thread still complete: the commit's data phase
//!   does not hold the volume's update lock.
//! - Shrinking a file writes no commit block of its own.
//! - While a commit's log write is held at the device, a create, write and
//!   chown on another thread still complete: the commit's log and
//!   checkpoint I/O does not hold the update lock either, and the
//!   operations read the committing transaction's copies of the blocks it
//!   has not checkpointed yet.
//!
//! After every phase the image is unmounted and checked with `e2fsck`, and
//! the files read back with `debugfs`.

use narf_lib::tcb_arena::TcbArc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use narf_block::{BlockCaps, BlockDeviceSync, BlockIoError};
use narf_filesystem::{DirOps, FileOps, FsInstance};

use crate::dev::Ev;
use crate::{check, fixture, host, ImageDev, Opts};

/// How long a held write waits for the peer before it goes ahead.
const HOLD: Duration = Duration::from_secs(2);

#[derive(Default)]
struct Gate {
    /// The next write is held.
    armed: bool,
    /// A write is (or was) held.
    held: bool,
    /// The peer finished while the write was held.
    released: bool,
    /// The hold ran out before the peer finished.
    timed_out: bool,
}

/// An [`ImageDev`] whose next write, once armed, is held until the peer
/// finishes or [`HOLD`] runs out.
struct GateDev {
    image: TcbArc<ImageDev>,
    gate: Mutex<Gate>,
    changed: Condvar,
}

impl GateDev {
    fn new(image: TcbArc<ImageDev>) -> Self {
        Self {
            image,
            gate: Mutex::new(Gate::default()),
            changed: Condvar::new(),
        }
    }

    fn arm(&self) {
        *self.gate.lock().unwrap() = Gate {
            armed: true,
            ..Gate::default()
        };
    }

    fn wait_held(&self) -> bool {
        let gate = self.gate.lock().unwrap();
        let (gate, _) = self
            .changed
            .wait_timeout_while(gate, Duration::from_secs(30), |g| !g.held)
            .unwrap();
        gate.held
    }

    fn release(&self) {
        self.gate.lock().unwrap().released = true;
        self.changed.notify_all();
    }

    fn timed_out(&self) -> bool {
        self.gate.lock().unwrap().timed_out
    }

    fn gated(&self, write: impl FnOnce() -> Result<(), BlockIoError>) -> Result<(), BlockIoError> {
        let mut gate = self.gate.lock().unwrap();
        if gate.armed {
            gate.armed = false;
            gate.held = true;
            self.changed.notify_all();
            let (mut gate, wait) = self
                .changed
                .wait_timeout_while(gate, HOLD, |g| !g.released)
                .unwrap();
            gate.timed_out = wait.timed_out();
        } else {
            drop(gate);
        }
        write()
    }
}

impl BlockDeviceSync for GateDev {
    fn lba_size(&self) -> u32 {
        self.image.lba_size()
    }
    fn capacity(&self) -> u64 {
        self.image.capacity()
    }
    fn read(&self, lba: u64, n: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        self.image.read(lba, n, out)
    }
    fn write(&self, lba: u64, n: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.gated(|| self.image.write(lba, n, data))
    }
    fn write_fua(&self, lba: u64, n: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.gated(|| self.image.write_fua(lba, n, data))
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

/// A page of one repeated byte, so its writes can be told apart.
fn fill(byte: u8, len: usize) -> Vec<u8> {
    vec![byte; len]
}

/// Commit blocks among `events`.
fn commits(events: &[Ev]) -> usize {
    events.iter().filter(|e| crate::is_commit_write(e)).count()
}

/// Whether any write in `events` carries a whole block of `byte`.
fn writes_block_of(events: &[Ev], byte: u8, block: usize) -> Option<usize> {
    events.iter().position(|e| match e {
        Ev::Write { data, .. } => data
            .chunks_exact(block)
            .any(|c| c.iter().all(|&b| b == byte)),
        Ev::Flush => false,
    })
}

fn run_io<T>(
    what: &str,
    f: impl std::future::Future<Output = Result<T, narf_filesystem::FsError>>,
) -> Result<T, String> {
    host::block_on(f).map_err(|e| format!("{what}: {e:?}"))
}

fn write_all(file: &TcbArc<dyn FileOps>, offset: u64, data: &[u8]) -> Result<(), String> {
    let mut done = 0usize;
    while done < data.len() {
        let n = run_io("write", file.write(offset + done as u64, &data[done..]))?;
        if n == 0 {
            return Err("short write".into());
        }
        done += n;
    }
    Ok(())
}

struct Mounted {
    dev: TcbArc<GateDev>,
    fs: TcbArc<dyn FsInstance>,
    dir: TcbArc<dyn DirOps>,
}

impl Mounted {
    fn new(image: &std::path::Path) -> Result<Self, String> {
        let image = TcbArc::new(ImageDev::open(image, 512));
        image.set_recording(true);
        let dev = TcbArc::new(GateDev::new(image));
        let fs = crate::narf::mount(dev.clone() as TcbArc<dyn BlockDeviceSync>)?;
        let dir = run_io("mkdir /stall", fs.root().mkdir("stall"))?;
        Ok(Self { dev, fs, dir })
    }

    fn create(&self, name: &str) -> Result<TcbArc<dyn FileOps>, String> {
        run_io(&format!("create {name}"), self.dir.create(name))
    }

    /// The write stream since the last call.
    fn take(&self) -> Vec<Ev> {
        self.dev.image.take_log()
    }

    /// `generic_shutdown_super`: sync, then let go of the volume. Dirty
    /// pages hold their inode, and through it the volume, so without the
    /// sync the last unmount never runs.
    fn unmount(self) -> Result<(), String> {
        let synced = run_io("syncfs", self.dir.syncfs());
        drop(self.dir);
        drop(self.fs);
        narf_block::registry::__reset_for_test();
        synced
    }
}

/// `fsync`/`fdatasync` wait for the inode's own transaction only.
fn committed_inode_skips_commit(m: &Mounted) -> Result<(), String> {
    let f = m.create("f")?;
    write_all(&f, 0, &fill(0xA1, 64 * 1024))?;
    run_io("fsync f", f.fsync(false))?;
    // Unrelated metadata in the running transaction.
    let _g = m.create("g")?;
    m.take();
    run_io("fsync f again", f.fsync(false))?;
    let n = commits(&m.take());
    if n != 0 {
        return Err(format!(
            "fsync of a file with nothing uncommitted wrote {n} commit block(s)"
        ));
    }
    // An overwrite changes no block map: `fdatasync` needs its data on
    // the device, not a commit.
    write_all(&f, 0, &fill(0xA2, 4096))?;
    let _h = m.create("h")?;
    m.take();
    run_io("fdatasync f", f.fsync(true))?;
    let log = m.take();
    let n = commits(&log);
    if n != 0 {
        return Err(format!(
            "fdatasync after an overwrite wrote {n} commit block(s)"
        ));
    }
    let data =
        writes_block_of(&log, 0xA2, 4096).ok_or("fdatasync did not write the overwritten page")?;
    if !log[data..].iter().any(|e| matches!(e, Ev::Flush)) {
        return Err("fdatasync wrote the page but never flushed it".into());
    }
    // Positive controls: an inode change commits for fsync, an append
    // (size and block map) commits for fdatasync.
    run_io("chown f", f.set_owners(1000, 1000))?;
    m.take();
    run_io("fsync f after chown", f.fsync(false))?;
    if commits(&m.take()) == 0 {
        return Err("fsync after chown wrote no commit block".into());
    }
    write_all(&f, 64 * 1024, &fill(0xA3, 4096))?;
    m.take();
    run_io("fdatasync f after append", f.fsync(true))?;
    if commits(&m.take()) == 0 {
        return Err("fdatasync after an append wrote no commit block".into());
    }
    Ok(())
}

/// A commit writes the pages over blocks its transaction allocated or made
/// readable, whoever's commit it is, and only those.
fn overwrite_is_not_ordered(m: &Mounted) -> Result<(), String> {
    let f = m.create("o")?;
    write_all(&f, 0, &fill(0xB1, 64 * 1024))?;
    // Preallocated (unwritten) now, written below.
    let p = m.create("p")?;
    run_io("fallocate p", p.fallocate(0, 0, 16 * 1024))?;
    run_io("fsync o", f.fsync(false))?;
    write_all(&f, 0, &fill(0xB2, 16 * 1024))?;
    // Writes that make blocks file data in the running transaction, on
    // files nobody fsyncs: a block newly allocated, and an unwritten
    // extent converted.
    let a = m.create("a")?;
    write_all(&a, 0, &fill(0xB4, 4096))?;
    write_all(&p, 0, &fill(0xB5, 4096))?;
    let k = m.create("k")?;
    write_all(&k, 0, &fill(0xB3, 4096))?;
    m.take();
    run_io("fsync k", k.fsync(false))?;
    let log = m.take();
    let Some(commit) = log.iter().position(crate::is_commit_write) else {
        return Err("fsync of a new file wrote no commit block".into());
    };
    if writes_block_of(&log, 0xB2, 4096).is_some() {
        return Err("a commit for another file wrote this file's overwrite-only pages".into());
    }
    for (byte, what) in [
        (0xB4, "a new file's appended block"),
        (0xB5, "a write into a preallocated extent"),
    ] {
        if writes_block_of(&log[..commit], byte, 4096).is_none() {
            return Err(format!(
                "the commit did not write {what} before its commit block"
            ));
        }
    }
    // They are still dirty, and still reach the device with their own fsync.
    run_io("fsync o", f.fsync(false))?;
    if writes_block_of(&m.take(), 0xB2, 4096).is_none() {
        return Err("fsync of the overwritten file did not write it".into());
    }
    Ok(())
}

/// A commit's ordered-data write does not hold up other writers.
fn commit_data_does_not_block_writers(m: &Mounted) -> Result<(), String> {
    let small = m.create("small")?;
    write_all(&small, 0, &fill(0xC1, 4096))?;
    run_io("fsync small", small.fsync(false))?;
    // Ordered data for the next commit, on another inode.
    let big = m.create("big")?;
    write_all(&big, 0, &fill(0xC2, 4 << 20))?;
    // Metadata only: `fsync(small)` writes no data of its own first.
    run_io("chown small", small.set_owners(1000, 1000))?;
    m.dev.arm();
    let committer = {
        let small = small.clone();
        std::thread::spawn(move || run_io("fsync small", small.fsync(false)))
    };
    if !m.dev.wait_held() {
        return Err("the commit wrote nothing".into());
    }
    let peer = m
        .create("peer")
        .and_then(|p| write_all(&p, 0, &fill(0xC3, 4096)));
    m.dev.release();
    committer.join().expect("committer thread")?;
    peer?;
    if m.dev.timed_out() {
        return Err("a create and write waited for another file's commit to write its data".into());
    }
    Ok(())
}

/// Shrinking a file is an ordinary transaction.
fn truncate_does_not_commit(m: &Mounted) -> Result<(), String> {
    let t = m.create("t")?;
    write_all(&t, 0, &fill(0xD1, 64 * 1024))?;
    run_io("fsync t", t.fsync(false))?;
    let _u = m.create("u")?;
    m.take();
    run_io("truncate t", t.truncate(10_000))?;
    let n = commits(&m.take());
    if n != 0 {
        return Err(format!("a shrinking truncate wrote {n} commit block(s)"));
    }
    // The rest of the new last block is zeroed on the device by the
    // commit that shrinks the file, before its commit block.
    run_io("fsync t", t.fsync(false))?;
    let log = m.take();
    let Some(commit) = log.iter().position(crate::is_commit_write) else {
        return Err("fsync after a shrinking truncate wrote no commit block".into());
    };
    let mut last = fill(0xD1, 10_000 % 4096);
    last.resize(4096, 0);
    let zeroed = log[..commit].iter().any(|e| match e {
        Ev::Write { data, .. } => data.chunks_exact(4096).any(|c| c == &last[..]),
        Ev::Flush => false,
    });
    if !zeroed {
        return Err(
            "the commit did not write the new last block with its tail zeroed before its commit block"
                .into(),
        );
    }
    Ok(())
}

/// A commit's log and checkpoint I/O does not hold up other operations,
/// which read and update the blocks it is writing through its copies.
fn commit_io_does_not_block_writers(m: &Mounted) -> Result<(), String> {
    let f = m.create("f")?;
    write_all(&f, 0, &fill(0xE1, 4096))?;
    run_io("fsync f", f.fsync(false))?;
    // Metadata only, and no other file's data queued: the commit's first
    // write is to the log. The chown changes `f`'s inode-table block,
    // which the peer's new inode below most likely shares.
    run_io("chown f", f.set_owners(1000, 1000))?;
    m.dev.arm();
    let committer = {
        let f = f.clone();
        std::thread::spawn(move || run_io("fsync f", f.fsync(false)))
    };
    if !m.dev.wait_held() {
        return Err("the commit wrote nothing".into());
    }
    let peer = m.create("peer").and_then(|p| {
        write_all(&p, 0, &fill(0xE2, 4096))?;
        run_io("chown peer", p.set_owners(1001, 1001))
    });
    m.dev.release();
    committer.join().expect("committer thread")?;
    peer?;
    if m.dev.timed_out() {
        return Err(
            "a create, write and chown waited for another file's commit to write its log".into(),
        );
    }
    Ok(())
}

fn small_spec() -> fixture::Spec {
    fixture::Spec {
        size_mib: 64,
        lib_files: 8,
        packages: 2,
        ..fixture::Spec::root()
    }
}

/// `debugfs cat`.
fn cat(image: &std::path::Path, path: &str) -> Vec<u8> {
    std::process::Command::new("debugfs")
        .args(["-R", &format!("cat {path}")])
        .arg(image)
        .output()
        .expect("run debugfs")
        .stdout
}

/// `debugfs stat`'s owner of `path`.
fn owner(image: &std::path::Path, path: &str) -> Option<(u32, u32)> {
    let out = std::process::Command::new("debugfs")
        .args(["-R", &format!("stat {path}")])
        .arg(image)
        .output()
        .expect("run debugfs")
        .stdout;
    let text = String::from_utf8_lossy(&out);
    let mut words = text.split_whitespace();
    let mut field = |name: &str| {
        words.by_ref().find(|w| *w == name)?;
        words.next()?.parse().ok()
    };
    Some((field("User:")?, field("Group:")?))
}

/// What each phase leaves on disk.
fn expect_files(image: &std::path::Path, phase: &str) -> Result<(), String> {
    let mut want: Vec<(&str, Vec<u8>)> = Vec::new();
    match phase {
        "skip" => {
            let mut f = fill(0xA2, 4096);
            f.extend(fill(0xA1, 60 * 1024));
            f.extend(fill(0xA3, 4096));
            want.push(("f", f));
        }
        "ordered" => {
            let mut o = fill(0xB2, 16 * 1024);
            o.extend(fill(0xB1, 48 * 1024));
            want.push(("o", o));
            want.push(("k", fill(0xB3, 4096)));
            want.push(("a", fill(0xB4, 4096)));
            let mut p = fill(0xB5, 4096);
            p.extend(fill(0, 12 * 1024));
            want.push(("p", p));
        }
        "unlocked" => {
            want.push(("big", fill(0xC2, 4 << 20)));
            want.push(("peer", fill(0xC3, 4096)));
        }
        "truncate" => want.push(("t", fill(0xD1, 10_000))),
        "commit" => {
            want.push(("f", fill(0xE1, 4096)));
            want.push(("peer", fill(0xE2, 4096)));
            for (name, ids) in [("f", (1000, 1000)), ("peer", (1001, 1001))] {
                let got = owner(image, &format!("/stall/{name}"));
                if got != Some(ids) {
                    return Err(format!("/stall/{name} is owned by {got:?}, not {ids:?}"));
                }
            }
        }
        _ => return Err(format!("no files known for phase {phase}")),
    }
    for (name, data) in want {
        if cat(image, &format!("/stall/{name}")) != data {
            return Err(format!("/stall/{name} does not read back"));
        }
    }
    Ok(())
}

pub(crate) fn run(o: &Opts, seed: u64) -> Result<String, String> {
    type Phase = fn(&Mounted) -> Result<(), String>;
    let phases: [(&str, &str, Phase); 5] = [
        (
            "skip",
            "committed inode skips the commit",
            committed_inode_skips_commit,
        ),
        (
            "ordered",
            "overwrites are not ordered data",
            overwrite_is_not_ordered,
        ),
        (
            "unlocked",
            "commit data does not block writers",
            commit_data_does_not_block_writers,
        ),
        (
            "truncate",
            "truncate does not commit",
            truncate_does_not_commit,
        ),
        (
            "commit",
            "commit I/O does not block writers",
            commit_io_does_not_block_writers,
        ),
    ];
    let mut failed = Vec::new();
    for (label, what, phase) in phases {
        let name = format!("stall-{label}-{seed}");
        let fx = fixture::build(&o.workdir, &name, &small_spec(), seed);
        let m = Mounted::new(&fx.image)?;
        let result = phase(&m);
        let unmounted = m.unmount();
        let result = result.and(unmounted).and_then(|()| {
            if crate::sb_field(&fx.image, "Filesystem state") != "clean" {
                return Err("the last unmount did not mark the filesystem clean".into());
            }
            let (code, out) = check::e2fsck(&fx.image);
            if code != 0 {
                return Err(format!("e2fsck: {out}"));
            }
            expect_files(&fx.image, label)
        });
        match result {
            Ok(()) => {
                if !o.keep {
                    let _ = std::fs::remove_dir_all(o.workdir.join(&name));
                }
            }
            Err(e) => failed.push(format!("{what}: {e}")),
        }
    }
    if failed.is_empty() {
        Ok(
            "commits only for uncommitted inodes; data and log I/O lock-free; truncate in-transaction"
                .into(),
        )
    } else {
        Err(failed.join("; "))
    }
}
