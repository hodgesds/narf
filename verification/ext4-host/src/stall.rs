// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Linux kernel credits: fs/ext4/fsync.c:ext4_fsync_journal,
// fs/jbd2/journal.c:jbd2_complete_transaction and
// jbd2_trans_will_send_data_barrier, at b90c984d615e; see
// LICENSES.md#linux-kernel-credits.
// NARF source: drivers/fs/ext2/src/volume/jbd.rs at 84787f2e98da,
// https://github.com/hodgesds/narf (the journal commit).

//! Journal-commit stalls, judged by the device's write stream.
//!
//! - `fsync`/`fdatasync` of a file whose last change is already committed
//!   writes no commit block, yet still flushes the data it wrote (Linux
//!   waits only for the inode's `i_sync_tid` / `i_datasync_tid`).
//!
//! After every phase the image is unmounted and checked with `e2fsck`, and
//! the files read back with `debugfs`.

use std::sync::Arc;

use narf_block::BlockDeviceSync;
use narf_filesystem::{DirOps, FileOps, FsInstance};

use crate::dev::Ev;
use crate::{check, fixture, host, ImageDev, Opts};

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

fn write_all(file: &Arc<dyn FileOps>, offset: u64, data: &[u8]) -> Result<(), String> {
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
    image: Arc<ImageDev>,
    fs: Arc<dyn FsInstance>,
    dir: Arc<dyn DirOps>,
}

impl Mounted {
    fn new(image: &std::path::Path) -> Result<Self, String> {
        let image = Arc::new(ImageDev::open(image, 512));
        image.set_recording(true);
        let fs = crate::narf::mount(image.clone() as Arc<dyn BlockDeviceSync>)?;
        let dir = run_io("mkdir /stall", fs.root().mkdir("stall"))?;
        Ok(Self { image, fs, dir })
    }

    fn create(&self, name: &str) -> Result<Arc<dyn FileOps>, String> {
        run_io(&format!("create {name}"), self.dir.create(name))
    }

    /// The write stream since the last call.
    fn take(&self) -> Vec<Ev> {
        self.image.take_log()
    }

    fn unmount(self) {
        drop(self.dir);
        drop(self.fs);
        narf_block::registry::__reset_for_test();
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
    let phases: [(&str, &str, Phase); 1] = [(
        "skip",
        "committed inode skips the commit",
        committed_inode_skips_commit,
    )];
    let mut failed = Vec::new();
    for (label, what, phase) in phases {
        let name = format!("stall-{label}-{seed}");
        let fx = fixture::build(&o.workdir, &name, &small_spec(), seed);
        let m = Mounted::new(&fx.image)?;
        let result = phase(&m);
        m.unmount();
        let result = result.and_then(|()| {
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
        Ok("commits only for uncommitted inodes".into())
    } else {
        Err(failed.join("; "))
    }
}
