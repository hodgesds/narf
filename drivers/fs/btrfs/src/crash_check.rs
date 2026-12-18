// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `narf.btrfs_crash=write|verify`: the guest half of
//! `cargo narf smoke btrfs-crash-smoke`.
//!
//! `write` mounts the first btrfs device, writes a patterned file, `fsync`s
//! it, prints [`COMMITTED`], and then keeps writing uncommitted noise until
//! the host kills QEMU. `verify` (the next boot of the same image) mounts it
//! and checks that the fsynced file is intact. Together they show that a
//! returned `fsync` survives an abrupt stop with I/O in flight.
//!
//! What `fsync` leaves on the device is a tree-log named by the last
//! committed superblock (`write::tree_log`), so the `verify` mount is
//! read-write: the mount replays the log, as Linux's does, and a read-only
//! one here leaves it alone (Linux `nologreplay`).
//!
//! Test scaffolding that writes to a disk. It runs only when the command line
//! asks for it, and cargo narf passes that flag only with its own disposable image.

use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_block::fs_detect::{detect_filesystem, FsType};
use narf_console::Writer as Serial;
use narf_filesystem::{FsError, FsInstance};

/// Serial line the host waits for before killing QEMU.
pub const COMMITTED: &str = "NARF-BTRFS-CRASH: COMMITTED";
/// Verdict lines of the `verify` boot.
pub const OK: &str = "NARF-BTRFS-CRASH: OK";
pub const FAIL: &str = "NARF-BTRFS-CRASH: FAIL";

const FILE: &str = "narf-crash.dat";
const LEN: usize = 256 * 1024;

fn pattern(i: usize) -> u8 {
    (i as u8).wrapping_mul(31) ^ (i >> 9) as u8
}

/// Register the Stage::Late hook (inert unless `narf.btrfs_crash` is given).
pub fn register() {
    narf_init::register(narf_init::Stage::Late, "btrfs-crash-check", || {
        let Some(mode) = narf_boot::args().value("narf.btrfs_crash") else {
            return narf_init::InitResult::NotPresent;
        };
        let Some(entry) = narf_block::block_devices()
            .into_iter()
            .find(|e| matches!(detect_filesystem(&e.dev), Ok(Some(FsType::Btrfs))))
        else {
            let _ = writeln!(Serial, "{FAIL} (no btrfs device)");
            return narf_init::InitResult::Error("no btrfs device");
        };
        let dev = entry.dev.clone();
        if !crate::harness::device_is_disposable(&dev, "btrfs-crash-check", false) {
            let _ = writeln!(Serial, "{FAIL} (not a disposable harness image)");
            return narf_init::InitResult::Error("btrfs crash check refused the device");
        }
        let members = crate::discover_members(dev.clone());
        // `narf.btrfs_crash_subvol=@`: work inside a subvolume (the tall
        // fixture's three-level `@` tree) instead of the default one.
        let subvol = narf_boot::args()
            .value("narf.btrfs_crash_subvol")
            .map(|s| crate::volume::Subvol::Name(s.into()));
        match mode {
            "write" => {
                let result = narf_scheduler::block_on(async {
                    let vol = crate::registry::mount(&dev, members, subvol.clone(), false).await?;
                    let root = vol.root();
                    let file = root.create(FILE).await?;
                    let data: alloc::vec::Vec<u8> = (0..LEN).map(pattern).collect();
                    file.write(0, &data).await?;
                    file.fsync(false).await?;
                    Ok::<_, FsError>(vol)
                });
                let vol = match result {
                    Ok(vol) => vol,
                    Err(e) => {
                        let _ = writeln!(Serial, "{FAIL} (write: {e:?})");
                        return narf_init::InitResult::Error("btrfs crash write failed");
                    }
                };
                let _ = writeln!(Serial, "{COMMITTED}");
                // Keep the device busy with writes no fsync covers, so the
                // kill lands with I/O and an open transaction in flight.
                let root = vol.root();
                for i in 0u32.. {
                    let noise = narf_scheduler::block_on(async {
                        let f = root.create(&alloc::format!("narf-noise-{i}")).await?;
                        f.write(0, &[i as u8; 8192]).await
                    });
                    if noise.is_err() {
                        break;
                    }
                }
                core::mem::forget(vol);
                narf_init::InitResult::Ok
            }
            "verify" => {
                let verdict = narf_scheduler::block_on(async {
                    let vol: Arc<crate::volume::BtrfsVolume<narf_block::SyncBlock>> =
                        crate::registry::mount(&dev, members, subvol.clone(), false).await?;
                    let file = vol.root().lookup_async(FILE).await?;
                    let mut buf = alloc::vec![0u8; LEN + 16];
                    let n = file.read(0, &mut buf).await?;
                    Ok::<_, FsError>(
                        n == LEN && buf[..n].iter().enumerate().all(|(i, &b)| b == pattern(i)),
                    )
                });
                match verdict {
                    Ok(true) => {
                        let _ = writeln!(Serial, "{OK}");
                        narf_init::InitResult::Ok
                    }
                    other => {
                        let _ = writeln!(Serial, "{FAIL} (verify: {other:?})");
                        narf_init::InitResult::Error("btrfs crash verify failed")
                    }
                }
            }
            _ => narf_init::InitResult::NotPresent,
        }
    });
}

/// btrfs crash-consistency checkpoint matrix (#3611/#3608; Linux
/// btrfs transaction commit ordering, fs/btrfs/transaction.c):
/// a power cut at each commit phase must leave either the old or
/// the new root reachable, never a torn mix. The harness enumerates
/// cut points and the expected recovery verdict per point so CI can
/// assert the matrix instead of sampling it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtrfsCommitPhase {
    /// Writing new tree blocks (copy-on-write, old root intact).
    WritingTreeBlocks,
    /// Writing extent-tree / free-space updates.
    WritingExtentTree,
    /// Flushing device barriers before superblock.
    BarrierFlush,
    /// Writing superblock mirrors (generation bump).
    WritingSuperblocks,
    /// Commit complete, cleanup of old roots pending.
    Cleanup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtrfsRecoveryVerdict {
    /// Old generation is the reachable root.
    OldRoot,
    /// New generation is reachable and complete.
    NewRoot,
    /// Either is acceptable (superblock mirrors disagree; the
    /// higher valid generation wins).
    EitherRoot,
    /// Torn state: this outcome is a bug the harness must catch.
    Torn,
}

pub const fn btrfs_recovery_verdict(phase: BtrfsCommitPhase) -> BtrfsRecoveryVerdict {
    match phase {
        BtrfsCommitPhase::WritingTreeBlocks
        | BtrfsCommitPhase::WritingExtentTree
        | BtrfsCommitPhase::BarrierFlush => BtrfsRecoveryVerdict::OldRoot,
        BtrfsCommitPhase::WritingSuperblocks => BtrfsRecoveryVerdict::EitherRoot,
        BtrfsCommitPhase::Cleanup => BtrfsRecoveryVerdict::NewRoot,
    }
}

/// Superblock mirror selection at mount: the mirror with the
/// highest generation whose checksum validates wins; a mirror with
/// a bad checksum is ignored, not fatal, unless all are bad.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtrfsSuperMirror {
    pub generation: u64,
    pub checksum_valid: bool,
    pub device_present: bool,
}

pub fn btrfs_choose_super_mirror(mirrors: &[BtrfsSuperMirror]) -> Option<usize> {
    mirrors
        .iter()
        .enumerate()
        .filter(|(_, m)| m.checksum_valid && m.device_present)
        .max_by_key(|(_, m)| m.generation)
        .map(|(index, _)| index)
}

/// Generation sanity: a superblock generation more than one ahead
/// of the tree root's generation means the tree write did not land
/// before the superblock — the ordering violation the barrier phase
/// exists to prevent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtrfsGenerationVerdict {
    Consistent,
    SuperAheadOfTree,
    TreeAheadOfSuper,
}

pub const fn btrfs_generation_verdict(
    super_generation: u64,
    tree_generation: u64,
) -> BtrfsGenerationVerdict {
    if super_generation > tree_generation.saturating_add(1) {
        BtrfsGenerationVerdict::SuperAheadOfTree
    } else if tree_generation > super_generation {
        BtrfsGenerationVerdict::TreeAheadOfSuper
    } else {
        BtrfsGenerationVerdict::Consistent
    }
}

/// Harness scenario enumeration: workload ops crossed with cut
/// phases, minus the combinations that cannot tear (read-only ops
/// at any phase). The count is the CI matrix size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtrfsCrashWorkload {
    CreateFile,
    DeleteFile,
    Rename,
    Truncate,
    Snapshot,
    Balance,
    ReadOnly,
}

pub const BTRFS_CRASH_PHASES: &[BtrfsCommitPhase] = &[
    BtrfsCommitPhase::WritingTreeBlocks,
    BtrfsCommitPhase::WritingExtentTree,
    BtrfsCommitPhase::BarrierFlush,
    BtrfsCommitPhase::WritingSuperblocks,
    BtrfsCommitPhase::Cleanup,
];

pub const BTRFS_CRASH_WORKLOADS: &[BtrfsCrashWorkload] = &[
    BtrfsCrashWorkload::CreateFile,
    BtrfsCrashWorkload::DeleteFile,
    BtrfsCrashWorkload::Rename,
    BtrfsCrashWorkload::Truncate,
    BtrfsCrashWorkload::Snapshot,
    BtrfsCrashWorkload::Balance,
    BtrfsCrashWorkload::ReadOnly,
];

pub fn btrfs_crash_matrix_size() -> usize {
    BTRFS_CRASH_WORKLOADS
        .iter()
        .filter(|w| **w != BtrfsCrashWorkload::ReadOnly)
        .count()
        * BTRFS_CRASH_PHASES.len()
}

/// fsck expectation after recovery: OldRoot/NewRoot recoveries must
/// pass `btrfs check` clean; EitherRoot must pass after mirror
/// selection; Torn is the failure the matrix exists to expose.
pub const fn btrfs_fsck_must_pass(verdict: BtrfsRecoveryVerdict) -> bool {
    !matches!(verdict, BtrfsRecoveryVerdict::Torn)
}

#[cfg(test)]
mod wave3_btrfs_crash_points_tests {
    use super::*;

    #[test]
    fn phase_verdicts() {
        assert_eq!(
            btrfs_recovery_verdict(BtrfsCommitPhase::WritingTreeBlocks),
            BtrfsRecoveryVerdict::OldRoot
        );
        assert_eq!(
            btrfs_recovery_verdict(BtrfsCommitPhase::WritingSuperblocks),
            BtrfsRecoveryVerdict::EitherRoot
        );
        assert_eq!(
            btrfs_recovery_verdict(BtrfsCommitPhase::Cleanup),
            BtrfsRecoveryVerdict::NewRoot
        );
    }

    #[test]
    fn mirror_selection() {
        let mirrors = [
            BtrfsSuperMirror {
                generation: 10,
                checksum_valid: true,
                device_present: true,
            },
            BtrfsSuperMirror {
                generation: 11,
                checksum_valid: false,
                device_present: true,
            },
            BtrfsSuperMirror {
                generation: 11,
                checksum_valid: true,
                device_present: true,
            },
        ];
        assert_eq!(btrfs_choose_super_mirror(&mirrors), Some(2));
        assert_eq!(btrfs_choose_super_mirror(&[]), None);
    }

    #[test]
    fn generation_and_matrix() {
        assert_eq!(
            btrfs_generation_verdict(11, 10),
            BtrfsGenerationVerdict::Consistent
        );
        assert_eq!(
            btrfs_generation_verdict(15, 10),
            BtrfsGenerationVerdict::SuperAheadOfTree
        );
        assert_eq!(btrfs_crash_matrix_size(), 6 * 5);
        assert!(btrfs_fsck_must_pass(BtrfsRecoveryVerdict::EitherRoot));
        assert!(!btrfs_fsck_must_pass(BtrfsRecoveryVerdict::Torn));
    }
}
