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
//! plus one (the rule Linux recovery reads the log-root tree with), a
//! writable `btrfs check` must replay the log, and the file must come
//! back — through `btrfs restore` and through a NARF remount of what
//! Linux replayed — as it was fsynced, with the log gone.
//!
//! The reverse direction — NARF replaying a log Linux wrote — needs a
//! Linux-written log fixture, which only a loop mount can produce
//! (`drivers/fs/btrfs/testdata/regen_fixture.sh`,
//! `NARF_BTRFS_LINUX_LOG_ONLY=1`); there is no such fixture in-tree yet,
//! so this scenario covers the NARF-written half only.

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

fn put(file: &Arc<dyn FileOps>, data: &[u8]) -> Result<(), String> {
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

fn fsync_file(file: &Arc<dyn FileOps>) -> Result<(), String> {
    block_on(file.fsync(false)).map_err(|e| format!("fsync: {e:?}"))
}

fn sync_dir(dir: &Arc<dyn DirOps>) -> Result<(), String> {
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
    let mount = |path: &Path| -> Result<Arc<dyn FsInstance>, String> {
        let dev = Arc::new(RecDev::open(path, 512, fsid, nodesize));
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
    drop(file);
    drop(root);
    drop(fs);
    narf::reset();

    // The image now carries a pending log, and nothing else: no commit
    // after the fsync. Everything Linux does below runs on a copy.
    let snap = dir.join("snapshot.img");
    linux::clone_file(&img, &snap);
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
    // Linux replays the log (writable check) and the file comes back as
    // fsynced, with the log gone.
    linux::check_writable(&snap)?;
    let after = linux::log_super(&snap)?;
    if after.log_root != 0 || after.log_root_transid != 0 {
        return Err(format!(
            "Linux replay left the log set: log_root {} log_root_transid {}",
            after.log_root, after.log_root_transid
        ));
    }
    if after.generation != before.generation + 1 {
        return Err(format!(
            "Linux replay advanced the generation to {}, want {}",
            after.generation,
            before.generation + 1
        ));
    }
    let restored = linux::restore(&snap, 5, &dir.join("restore"))?;
    match restored.get("oracle.bin") {
        Some(Flat::File { data, .. }) if data.as_slice() == fsynced.as_slice() => {}
        Some(Flat::File { .. }) => {
            return Err("Linux replay gave oracle.bin the wrong content".into());
        }
        _ => return Err("Linux replay lost oracle.bin".into()),
    }
    // And NARF mounts what Linux replayed and reads the same file.
    let fs = mount(&snap)?;
    let replayed = block_on(narf::file_at(&fs.root(), "oracle.bin"))
        .map_err(|e| format!("remount lookup: {e:?}"))?;
    let got = block_on(narf::read_all(&replayed)).map_err(|e| format!("remount read: {e:?}"))?;
    drop(replayed);
    drop(fs);
    narf::reset();
    if got != fsynced {
        return Err("NARF remount read oracle.bin differently from Linux".into());
    }
    linux::check(&snap, false).map_err(|e| format!("after NARF remount: {e}"))?;
    if !args.keep {
        let _ = std::fs::remove_dir_all(&dir);
    }
    Ok(format!(
        "log-oracle: OK\n    NARF fsync left a log (generation {} transid {}); Linux check replayed it to generation {} and restore read oracle.bin as fsynced; NARF remount agrees",
        before.generation, before.log_root_transid, after.generation
    ))
}
