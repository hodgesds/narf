// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The `log-oracle` scenario: Linux's verdict on a tree-log NARF wrote.
//!
//! The in-kernel smokes prove NARF replays its own logs; this proves the
//! other direction of the same format — that Linux reads a NARF-written
//! log as a log at all. NARF fsyncs a committed file on the small
//! free-space-tree fixture and stops without committing, so the image
//! carries a pending log; Linux userspace then judges it on a copy:
//! the superblock's `log_root_transid` must be the committed generation
//! plus one (the rule Linux recovery reads the log-root tree with), and
//! a read-only `btrfs check` must pass, log phase included. Only a
//! mount replays a tree-log — `btrfs check` is read-only by default and
//! never replays, and `btrfs restore` extracts the committed tree only
//! — and this harness mounts nothing on the host, so the replay is a
//! NARF remount: the file must read back as it was fsynced, a sync must
//! commit the replayed state (log gone, generation advanced), and
//! Linux check and restore must then hold the same content.
//!
//! The reverse direction — NARF replaying a log Linux wrote — needs a
//! Linux-written log fixture, which only a loop mount can produce
//! (`drivers/fs/btrfs/testdata/regen_fixture.sh`,
//! `NARF_BTRFS_LINUX_LOG_ONLY=1`); there is no such fixture in-tree yet,
//! so this scenario covers the NARF-written half only.

use narf_lib::tcb_arena::TcbArc;
use std::path::Path;
use std::sync::Arc;

use narf_filesystem::{DirOps, FileOps, FsInstance};

use crate::dev::RecDev;
use crate::host::block_on;
use crate::model::Flat;
use crate::{dev, fixture, linux, narf, Args};

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31) ^ (i >> 8) as u8 ^ seed)
        .collect()
}

fn put(file: &TcbArc<dyn FileOps>, data: &[u8]) -> Result<(), String> {
    block_on(async {
        let n = file
            .write(0, data)
            .await
            .map_err(|e| format!("write: {e:?}"))?;
        if n != data.len() {
            return Err(format!("short write: {n} of {}", data.len()));
        }
        Ok(())
    })
}

fn fsync_file(file: &TcbArc<dyn FileOps>) -> Result<(), String> {
    block_on(file.fsync(false)).map_err(|e| format!("fsync: {e:?}"))
}

fn sync_dir(dir: &TcbArc<dyn DirOps>) -> Result<(), String> {
    block_on(dir.fsync(false)).map_err(|e| format!("sync: {e:?}"))
}

pub fn run(args: &Args) -> Result<String, String> {
    let dir = args.workdir.join("log-oracle");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join("fst.img");
    fixture::unsparse(&fixture::testdata().join("fixture-fst.img.sparse"), &img);
    linux::check(&img, true).map_err(|e| format!("pristine FST fixture: {e}"))?;
    let (fsid, nodesize, _) = dev::image_identity(&img);
    let mount = |path: &Path| -> Result<TcbArc<dyn FsInstance>, String> {
        let dev = TcbArc::new(RecDev::open(path, 512, fsid, nodesize));
        narf::register_root(dev, &fsid)?;
        // Not a production-root shape (mixed block groups): mounted under
        // the default policy, where the gate accepts what the writer can
        // keep consistent — as in `fst::run_bitmap`.
        narf_block::disk_policy::__set_policy_for_test(Some(
            narf_block::disk_policy::DiskPolicy::All,
        ));
        let fstype =
            narf_filesystem::lookup_fstype("btrfs").ok_or("btrfs fstype not registered")?;
        let source = format!("/dev/{}", narf::PART);
        fstype
            .init(&narf_filesystem::MountRequest {
                fs_type: "btrfs",
                source: &source,
                options: narf::FSTAB_OPTS,
                uid: 0,
                gid: 0,
                umask: 0o022,
                initial_namespace: true,
                read_only: false,
            })
            .map_err(|e| {
                format!(
                    "log-oracle mount: {e:?}; refusal: {:?}",
                    narf_drivers_fs_btrfs::rw_gate::last_refusal()
                )
            })
    };
    let fs = mount(&img)?;
    if fs.always_read_only() {
        return Err("FST fixture mounted read-only".into());
    }
    let root = fs.root();
    // A committed file first: the log of a new file also carries its
    // parent's directory entries, so the fsynced change is an overwrite
    // of a file the committed tree already has.
    let committed = pattern(9000, 2);
    let file = block_on(root.create("oracle.bin")).map_err(|e| format!("create: {e:?}"))?;
    put(&file, &committed)?;
    sync_dir(&root)?;
    let mut fsynced = committed.clone();
    fsynced[..8].copy_from_slice(b"fsynced!");
    put(&file, &fsynced)?;
    fsync_file(&file)?;
    // The image now carries a pending log, and nothing else: no commit
    // after the fsync. Copied while still mounted, as a crash here would
    // leave it — an unmount commits, and a commit ends the log. Everything
    // below runs on the copy.
    let snap = dir.join("snapshot.img");
    linux::clone_file(&img, &snap);
    drop(file);
    drop(root);
    drop(fs);
    narf::reset();
    let before = linux::log_super(&snap)?;
    if before.log_root == 0 {
        return Err("the fsync left no log on the device".into());
    }
    if before.log_root_transid != before.generation + 1 {
        return Err(format!(
            "the log names transid {}, want the committed generation {} + 1",
            before.log_root_transid, before.generation
        ));
    }
    // Linux judges the pending log in place: a read-only check walks
    // the log tree as one of its phases and must find it sound.
    linux::check(&snap, false).map_err(|e| format!("pending log: {e}"))?;
    // The replay is a NARF remount — the only mount this harness has.
    // The file must read back as fsynced, and a sync must commit the
    // replayed state so Linux can judge the committed tree.
    let fs = mount(&snap)?;
    let root = fs.root();
    let replayed = block_on(narf::file_at(&root, "oracle.bin"))
        .map_err(|e| format!("remount lookup: {e:?}"))?;
    let got = block_on(narf::read_all(&replayed)).map_err(|e| format!("remount read: {e:?}"))?;
    drop(replayed);
    if got != fsynced {
        return Err("NARF remount read oracle.bin differently than fsynced".into());
    }
    block_on(root.syncfs()).map_err(|e| format!("remount syncfs: {e:?}"))?;
    drop(root);
    drop(fs);
    narf::reset();
    let after = linux::log_super(&snap)?;
    if after.log_root != 0 || after.log_root_transid != 0 {
        return Err(format!(
            "replay remount left the log set: log_root {} log_root_transid {}",
            after.log_root, after.log_root_transid
        ));
    }
    if after.generation <= before.generation {
        return Err(format!(
            "replay remount left the generation at {}, want past {}",
            after.generation, before.generation
        ));
    }
    linux::check(&snap, false).map_err(|e| format!("after replay remount: {e}"))?;
    let restored = linux::restore(&snap, 5, &dir.join("restore"))?;
    match restored.get("oracle.bin") {
        Some(Flat::File { data, .. }) if data.as_slice() == fsynced.as_slice() => {}
        Some(Flat::File { .. }) => {
            return Err("restore after replay gave oracle.bin the wrong content".into());
        }
        _ => return Err("restore after replay lost oracle.bin".into()),
    }
    if !args.keep {
        let _ = std::fs::remove_dir_all(&dir);
    }
    Ok(format!(
        "log-oracle: OK\n    NARF fsync left a log (generation {} transid {}); Linux check judged it sound, NARF remount replayed it to generation {} and restore read oracle.bin as fsynced",
        before.generation, before.log_root_transid, after.generation
    ))
}
