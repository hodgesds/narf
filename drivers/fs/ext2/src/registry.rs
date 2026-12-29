// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: fs/super.c:sget_fc / grab_super at b90c984d615e;
// see LICENSES.md#linux-kernel-credits.
// NARF source: drivers/fs/btrfs/src/registry.rs at 84787f2e98da,
// https://github.com/hodgesds/narf (MOUNT_LOCK lookup-or-create).

//! One mounted volume per block device.
//!
//! Linux finds an existing superblock for the device (`get_tree_bdev` →
//! `sget_fc`), so a second `mount` of the same partition (systemd mounting
//! a bind of `/`, a second mount point of the same filesystem) shares the
//! first one's in-memory state. Two `Ext2Volume`s over one device would each
//! keep their own allocator locks, bitmaps and inode cache, and write over
//! each other. A second mount that would change the read-only state is
//! refused with EBUSY, as Linux refuses it ("Can't mount, would change RO
//! state").
//!
//! Only one volume is ever built over a device at a time, and never while
//! the previous one is still being torn down:
//!
//! - [`MOUNT_LOCK`] serialises lookup-or-create, as `sget_fc` publishes a
//!   nascent superblock under `sb_lock` and `grab_super` makes a concurrent
//!   mounter wait for `SB_BORN`. Two racing first mounts used to each run
//!   `ext4_fill_super`'s superblock update; the loser's volume then dropped
//!   and marked the device clean under the winner's live mount.
//! - A registered volume holds its [`Registration`] until its last-unmount
//!   teardown has finished, which runs under the same lock. A mount that
//!   finds the device's volume dead but still registered waits for that
//!   teardown, as `grab_super` waits out `SB_DYING`, instead of building a
//!   new volume that the old one's final "clean" superblock write would
//!   overwrite.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_block::{BlockDeviceSync, SyncBlock};
use narf_driver_runtime::DomainId;
use narf_filesystem::fs_registry::mount_wait;
use narf_filesystem::FsError;
use narf_lib::mutex::Mutex;
use narf_lib::sync::SharedRegistryLock;

use crate::mount_opts::PolicyOptions;
use crate::volume::Ext2Volume;
use narf_lib::tcb_arena::TcbWeak;

type Volume = Ext2Volume<SyncBlock>;

/// Serialises volume construction and last-unmount teardown (see the
/// module documentation). Held across the construction's device I/O, so an
/// async mutex. Never held while a registered volume's last reference can
/// drop on the holder's task: that volume's teardown takes it.
pub(crate) static MOUNT_LOCK: Mutex<()> = Mutex::new(());

/// Set while a registered volume exists, alive or still tearing down;
/// cleared by its teardown under [`MOUNT_LOCK`].
pub(crate) type Registration = Arc<AtomicBool>;

struct Entry {
    /// The identity of the registered device the volume mounts.
    key: usize,
    volume: TcbWeak<Volume>,
    registered: Registration,
}

static MOUNTED: SharedRegistryLock<alloc::vec::Vec<Entry>> =
    SharedRegistryLock::new(alloc::vec::Vec::new());

fn device_key(dev: &TcbArc<dyn BlockDeviceSync>) -> usize {
    TcbArc::as_ptr(dev) as *const () as usize
}

enum Lookup {
    Live(TcbArc<Volume>),
    /// Dropped, its teardown not yet finished.
    Dying,
    Vacant,
}

fn lookup(key: usize) -> Lookup {
    let mut mounted = MOUNTED.lock();
    mounted.retain(|e| e.volume.strong_count() > 0 || e.registered.load(Ordering::Acquire));
    let mut dying = false;
    for entry in mounted.iter().filter(|e| e.key == key) {
        match entry.volume.upgrade() {
            Some(volume) => return Lookup::Live(volume),
            None => dying = true,
        }
    }
    if dying {
        Lookup::Dying
    } else {
        Lookup::Vacant
    }
}

fn share(
    existing: TcbArc<Volume>,
    read_only: bool,
    policy: PolicyOptions,
) -> Result<TcbArc<Volume>, FsError> {
    // The superblock of one type is not found for the other, and the device is
    // held for it (`setup_bdev_super`, EBUSY).
    if existing.is_read_only() != read_only || existing.is_ext2_type() != policy.ext2_type {
        return Err(FsError::Busy);
    }
    // The shared superblock is the one the new mount will write through,
    // so the policies it named are the ones that must be in force.
    existing.apply_policy(policy);
    Ok(existing)
}

/// The volume on `dev`: the one already mounted, or a new mount.
/// `read_only` is what the caller asked for; a refused read-write request
/// is the caller's to report (the named `ext4` constructor does).
pub fn mount(dev: TcbArc<dyn BlockDeviceSync>, read_only: bool) -> Result<TcbArc<Volume>, FsError> {
    mount_wait(mount_async(dev, read_only))
}

/// [`mount`], awaited.
pub async fn mount_async(
    dev: TcbArc<dyn BlockDeviceSync>,
    read_only: bool,
) -> Result<TcbArc<Volume>, FsError> {
    mount_with_options_async(dev, read_only, false, PolicyOptions::default()).await
}

/// [`mount`] with ext4's `noload` and the `errors=` / `data_err=`
/// policies the mount named: the journal is not loaded under `noload`
/// (see [`Volume::mount_with_options`]). An already-mounted volume is
/// shared, with the named policies applied to it.
pub fn mount_with_options(
    dev: TcbArc<dyn BlockDeviceSync>,
    read_only: bool,
    noload: bool,
    policy: PolicyOptions,
) -> Result<TcbArc<Volume>, FsError> {
    mount_wait(mount_with_options_async(dev, read_only, noload, policy))
}

type Construction = Pin<Box<dyn Future<Output = Result<TcbArc<Volume>, FsError>>>>;

/// The new volume's mount, built in this frame straight into the heap and
/// polled through the box: its state stays out of the caller's poll frame,
/// which the kernel stack-frame budget bounds (`build/frame-budget.txt`).
#[inline(never)]
fn construct(
    dev: TcbArc<dyn BlockDeviceSync>,
    read_only: bool,
    noload: bool,
    policy: PolicyOptions,
) -> Construction {
    Box::pin(Volume::mount_with_options(
        SyncBlock::new(dev),
        DomainId::DRIVER_0,
        read_only,
        noload,
        policy,
    ))
}

/// [`mount_with_options`], awaited.
pub async fn mount_with_options_async(
    dev: TcbArc<dyn BlockDeviceSync>,
    read_only: bool,
    noload: bool,
    policy: PolicyOptions,
) -> Result<TcbArc<Volume>, FsError> {
    let key = device_key(&dev);
    loop {
        let serial = MOUNT_LOCK.lock().await;
        match lookup(key) {
            // Released before `share`: a refused share drops `existing`,
            // which may by then be the last reference, and its teardown
            // takes the lock.
            Lookup::Live(existing) => {
                drop(serial);
                return share(existing, read_only, policy);
            }
            // The old volume's teardown is queued on, or about to take,
            // the lock: let it run, then look again.
            Lookup::Dying => {
                drop(serial);
                narf_scheduler::yield_now().await;
                continue;
            }
            Lookup::Vacant => {}
        }
        // A volume that fails to mount is dropped here, unregistered: its
        // teardown does not take the lock.
        let volume = construct(dev, read_only, noload, policy).await?;
        let registered = Arc::new(AtomicBool::new(true));
        volume.register(registered.clone());
        MOUNTED.lock().push(Entry {
            key,
            volume: TcbArc::downgrade(&volume),
            registered,
        });
        drop(serial);
        return Ok(volume);
    }
}

#[doc(hidden)]
pub fn __reset_for_test() {
    MOUNTED.lock().clear();
}
