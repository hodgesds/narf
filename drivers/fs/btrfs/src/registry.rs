// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! One shared filesystem instance per fsid.
//!
//! Linux `btrfs_get_tree_super` finds the `btrfs_fs_devices` by fsid and
//! reuses its superblock (`sget_fc`) when the filesystem is already mounted.
//! Every further `mount -o subvol=...` (`btrfs_get_tree_subvol` → `mount_subvol`)
//! is then a new root dentry over that one `btrfs_fs_info`. Every mount
//! therefore shares one transaction, allocator, superblock commit and
//! `transaction_kthread`. Without this, CachyOS's seven fstab subvolume
//! mounts of one partition would be seven independent writers, each committing
//! superblocks built from a tree the others had moved.
//!
//! The registry holds `Weak` references. A [`VolCore`] lives exactly as long
//! as some mount ([`BtrfsVolume`] view) of it does, and the next mount after
//! the last one goes builds a fresh instance from disk.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use narf_lib::tcb_arena::{TcbArc, TcbVec, TcbWeak};

use narf_block::{BlockDeviceSync, DiskIdentity, SyncBlock};
use narf_driver_runtime::DomainId;
use narf_filesystem::FsError;
use narf_lib::mutex::Mutex;
use narf_lib::sync::SharedRegistryLock;

use crate::out_of_line::boxed;
use crate::volume::{BtrfsVolume, Subvol, VolCore};

/// Where a member sits: the hardware identity of its disk, and the partition
/// number on it. Outlives the registry entry, which a driver that brings its
/// disk up again replaces under the filesystem.
type Place = (Arc<DiskIdentity>, Option<u32>);

/// A member the instance was opened with, and its place.
type MemberPlace = (Weak<SyncBlock>, Place);

/// One registered instance.
struct Entry {
    fsid: [u8; 16],
    /// Non-owning: a mount owns the instance.
    core: Weak<VolCore<SyncBlock>>,
    /// The places of the members the instance was opened with, for disks whose
    /// driver supplies an identity.
    places: Vec<MemberPlace>,
    named: Named,
}

/// The disk the first mount of an instance named, and its place. It is no
/// member when the mount left it out for the disk that replaced it.
type Named = (TcbWeak<dyn BlockDeviceSync>, Option<Place>);

/// An [`Entry`] whose instance is alive.
struct Live {
    core: Arc<VolCore<SyncBlock>>,
    places: Vec<MemberPlace>,
    named: Named,
}

impl Live {
    /// Whether the instance came up from a mount that named `dev`.
    fn was_named(&self, dev: &TcbArc<dyn BlockDeviceSync>) -> bool {
        let (named, place) = &self.named;
        named.ptr_eq(&TcbArc::downgrade(dev))
            || place
                .as_ref()
                .is_some_and(|named| place_of(dev).is_some_and(|dev| same_place(named, &dev)))
    }

    /// Whether `dev` is one of the disks the instance runs on, and not
    /// another disk with the same contents (Linux compares `device->devt`).
    fn runs_on(&self, dev: &TcbArc<dyn BlockDeviceSync>) -> bool {
        let members = self.core.member_devices();
        if members.iter().any(|member| TcbArc::ptr_eq(&member.0, dev)) {
            return true;
        }
        // A disk that was removed or replaced since is no member any more
        // (Linux `btrfs_rm_device`), and what comes to its place is none.
        let still_member = |opened: &Weak<SyncBlock>| {
            members
                .iter()
                .any(|m| Weak::as_ptr(opened) == Arc::as_ptr(m))
        };
        place_of(dev).is_some_and(|place| {
            self.places
                .iter()
                .any(|(opened, member)| same_place(member, &place) && still_member(opened))
        })
    }
}

/// Whether two places are one partition, or the whole, of one disk.
fn same_place((one, one_partno): &Place, (other, other_partno): &Place) -> bool {
    one_partno == other_partno && same_disk(one, other)
}

/// Whether two hardware identities are one disk: one place with one disk's
/// identity in it, or one NVMe namespace seen over two paths. The latter
/// reports the same namespace identifiers on every path (Linux
/// `nvme_ns_ids_equal`) under its subsystem's one serial and model number;
/// both are compared because some drives give every unit the same
/// identifiers (Linux `NVME_QUIRK_BOGUS_NID`). The namespace number is the
/// same on every path too (Linux `nvme_find_ns_head`), and tells apart the
/// namespaces of such a drive.
fn same_disk(one: &DiskIdentity, other: &DiskIdentity) -> bool {
    let ids = |disk: &DiskIdentity| (disk.uuid, disk.nguid, disk.eui64);
    let one_namespace = ids(one) != (None, None, None)
        && ids(one) == ids(other)
        && one.serial == other.serial
        && one.model == other.model;
    one.nsid == other.nsid
        && (one_namespace || (one.bus_path == other.bus_path && one.wwid() == other.wwid()))
}

/// The [`Place`] of a registered device; `None` when it is not registered or
/// its driver supplies no identity.
fn place_of(dev: &TcbArc<dyn BlockDeviceSync>) -> Option<Place> {
    let entry = narf_block::block_devices()
        .into_iter()
        .find(|entry| TcbArc::ptr_eq(&entry.dev, dev))?;
    // A device stacked on a disk carries the disk's identity too.
    if entry.parent.is_some() != entry.partno.is_some() {
        return None;
    }
    let disk = entry.identity.filter(|disk| !disk.bus_path.is_empty())?;
    Some((disk, entry.partno))
}

/// Live filesystem instances by fsid.
static CORES: SharedRegistryLock<Vec<Entry>> = SharedRegistryLock::new(Vec::new());

/// Serialises lookup-or-create, so two concurrent first mounts of one
/// filesystem cannot each build an instance (Linux holds `uuid_mutex` and the
/// `sget` lock for the same reason).
static MOUNT_LOCK: Mutex<()> = Mutex::new(());

/// The live instance of `fsid`, or every one without an `fsid`. The caller
/// drops them outside the lock. While it holds one, the last unmount of that
/// filesystem does not see itself as the last and commits nothing
/// ([`BtrfsVolume`]'s `Drop`), so no more are taken than are asked for.
fn live(fsid: Option<&[u8; 16]>) -> Vec<Live> {
    let mut entries = CORES.lock();
    entries.retain(|entry| entry.core.strong_count() > 0);
    entries
        .iter()
        .filter(|entry| fsid.is_none_or(|fsid| entry.fsid == *fsid))
        .filter_map(|entry| {
            Some(Live {
                core: entry.core.upgrade()?,
                places: entry.places.clone(),
                named: entry.named.clone(),
            })
        })
        .collect()
}

fn lookup(fsid: &[u8; 16]) -> Option<Arc<VolCore<SyncBlock>>> {
    let mut cores = CORES.lock();
    cores.retain(|entry| entry.core.strong_count() > 0);
    cores
        .iter()
        .find(|entry| entry.fsid == *fsid)
        .and_then(|entry| entry.core.upgrade())
}

/// Register the instance a mount of `source` brought up.
fn register(core: &Arc<VolCore<SyncBlock>>, source: &TcbArc<dyn BlockDeviceSync>) {
    let fsid = core.fsid();
    let places = core
        .member_devices()
        .iter()
        .filter_map(|member| Some((Arc::downgrade(member), place_of(&member.0)?)))
        .collect();
    let named = (TcbArc::downgrade(source), place_of(source));
    let mut cores = CORES.lock();
    cores.retain(|entry| entry.core.strong_count() > 0 && entry.fsid != fsid);
    cores.push(Entry {
        fsid,
        core: Arc::downgrade(core),
        places,
        named,
    });
}

/// The live instance for `fsid`, if any mount of it is open.
pub fn instance_for(fsid: &[u8; 16]) -> Option<Arc<VolCore<SyncBlock>>> {
    lookup(fsid)
}

/// Mount `subvol` (or the default subvolume) of the filesystem on `source`.
/// `devices` is `source` followed by the other candidate members.
///
/// When that filesystem is already mounted from `source`, or by a mount that
/// named `source` and left it out as replaced, the result is another view over
/// the same instance. Another disk with the same fsid is refused, as Linux
/// `device_list_add` refuses it: `AlreadyExists` for a duplicate of a member,
/// `Busy` for any other. A read-write request against
/// an instance that is read-only flips the instance writable, or fails with
/// `ReadOnly` when a member device or the feature set forbids it. Otherwise
/// the volume is mounted from disk and registered.
pub async fn mount(
    source: &TcbArc<dyn BlockDeviceSync>,
    devices: Vec<Arc<SyncBlock>>,
    subvol: Option<Subvol>,
    read_only: bool,
) -> Result<TcbArc<BtrfsVolume<SyncBlock>>, FsError> {
    mount_with(source, devices, subvol, read_only, false).await
}

/// [`mount`], leaving a pending log alone if `nologreplay`: only for a
/// read-only mount ([`crate::mount_opts::MountOptions::check`]). A filesystem
/// that is mounted already has no log left to replay, or keeps it.
pub async fn mount_with(
    source: &TcbArc<dyn BlockDeviceSync>,
    devices: Vec<Arc<SyncBlock>>,
    subvol: Option<Subvol>,
    read_only: bool,
    nologreplay: bool,
) -> Result<TcbArc<BtrfsVolume<SyncBlock>>, FsError> {
    let what = alloc::format!("{subvol:?}");
    // Boxed out of line: a mount's sub-futures are large, and held inline
    // (or merely `Box::pin`ed, whose poll LLVM inlines into the caller)
    // they made this future's poll frame 13,544 bytes, over the 8 KiB
    // kernel stack-frame budget. See `crate::out_of_line`.
    let result = boxed!(mount_inner(source, devices, subvol, read_only, nologreplay)).await;
    if let Err(error) = &result {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "btrfs: mount ({what}, {}) failed: {error:?}",
            if read_only { "ro" } else { "rw" }
        );
    }
    result
}

/// The `/dev` node of `source` in the block registry, if it is registered
/// there — what `btrfs_show_devname` prints for the filesystem.
fn registered_device_name(source: &TcbArc<dyn BlockDeviceSync>) -> Option<alloc::string::String> {
    narf_block::block_devices()
        .into_iter()
        .find(|entry| TcbArc::ptr_eq(&entry.dev, source))
        .map(|entry| alloc::format!("/dev/{}", entry.name))
}

async fn mount_inner(
    source: &TcbArc<dyn BlockDeviceSync>,
    devices: Vec<Arc<SyncBlock>>,
    subvol: Option<Subvol>,
    read_only: bool,
    nologreplay: bool,
) -> Result<TcbArc<BtrfsVolume<SyncBlock>>, FsError> {
    let _serial = MOUNT_LOCK.lock().await;
    let device_name = registered_device_name(source);
    let first = devices.first().cloned().ok_or(FsError::NotFound)?;
    // What `source` says it is, by the superblock copy a mount would use. A
    // disk in use may be read in the middle of a superblock write, and is then
    // known by itself. Any other that carries none fails the mount below.
    let superblock = boxed!(BtrfsVolume::device_superblock(first, DomainId::DRIVER_0))
        .await
        .ok();
    let mounted = match &superblock {
        Some(superblock) => live(Some(&superblock.fsid)).pop(),
        None => live(None).into_iter().find(|live| live.runs_on(source)),
    };
    if let Some(live) = mounted {
        // A disk without a superblock is known only as a member: one that was
        // named and has been removed since is no longer this filesystem.
        if !live.runs_on(source) && !live.was_named(source) {
            let duplicate =
                superblock.is_some_and(|sb| live.core.has_device(sb.devid, &sb.dev_uuid));
            return Err(if duplicate {
                FsError::AlreadyExists
            } else {
                FsError::Busy
            });
        }
        let core = live.core;
        if let Some(name) = &device_name {
            core.note_device_name(name);
        }
        return boxed!(BtrfsVolume::mount_view(&core, subvol, read_only)).await;
    }
    let volume = if read_only {
        let volume = if nologreplay {
            boxed!(BtrfsVolume::mount_devices_read_only(
                devices,
                DomainId::DRIVER_0,
                true
            ))
            .await?
        } else {
            boxed!(BtrfsVolume::mount_devices_ro_replaying(
                devices,
                DomainId::DRIVER_0,
                true
            ))
            .await?
        };
        if let Some(selector) = &subvol {
            boxed!(volume.switch_to_subvol(selector)).await?;
        }
        volume
    } else {
        boxed!(BtrfsVolume::mount_subvol_devices(
            devices,
            DomainId::DRIVER_0,
            true,
            subvol,
        ))
        .await?
    };
    if let Some(name) = &device_name {
        volume.core().note_device_name(name);
    }
    register(volume.core(), source);
    Ok(volume)
}
