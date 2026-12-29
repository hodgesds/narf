// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: drivers/block/zram/zram_drv.c,
// Documentation/admin-guide/blockdev/zram.rst.

//! zram: disks that keep their pages compressed in RAM.
//!
//! A device `/dev/zram<N>` starts out with size 0. Writing its `disksize` in
//! `/sys/block/zram<N>/` creates the store (`narf_memory::zram`); from then on
//! it is an ordinary disk of 4 KiB blocks, on which a filesystem or swap can
//! live. Writing `reset` drops the store and all it holds. The attributes are
//! in `crate::sysfs::zram`; `/sys/class/zram-control/` adds and removes
//! devices.
//!
//! The device is in the block registry from the start, as its gendisk is on
//! Linux, and [`ZramFile`] is its node.
//!
//! Mounting, `swapon` and mapping a device do not go through an open node, so
//! a device that is about to lose its store asks the block registry whether it
//! has such users ([`ZramDevice::claim`]).
//!
//! LINUX-GAP: LZ4 is the only compressor, and there is neither writeback to a
//! backing device nor recompression: this is a kernel built without
//! `CONFIG_ZRAM_WRITEBACK` and `CONFIG_ZRAM_MULTI_COMP`.

use alloc::boxed::Box;
use alloc::format;
use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbVec;

use narf_block::registry::{BlockDeviceSync, BlockIoError};
use narf_block::BlockTopology;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::zram::{ZramError, ZramStats, ZramStore};

use crate::{FileOps, FsError, FsFuture, IoctlContext, Stat};
use narf_lib::tcb_arena::TcbArc;

const PAGE: usize = 4096;
/// Block major. Linux takes a free one at load time; this one is free here.
pub(crate) const ZRAM_MAJOR: u32 = 251;
/// Upper bound on devices. Their names are never freed, since the block
/// registry keeps `&'static str`s.
const MAX_DEVICES: u32 = 256;
/// The one compressor, as `comp_algorithm` names it.
pub(crate) const ALGORITHM: &str = "lz4";
/// `CRYPTO_MAX_ALG_NAME`.
const MAX_ALGORITHM_NAME: usize = 128;

struct State {
    /// `None` until `disksize` is set.
    store: Option<Arc<ZramStore>>,
    /// `mem_limit`, in pages; 0 is none.
    limit_pages: u64,
    /// Open nodes of the device.
    opens: usize,
    /// Being added, reset or removed: it cannot be opened (`zram->claim`).
    claimed: bool,
    failed_reads: u64,
    failed_writes: u64,
}

impl State {
    /// Whether `disksize` may be set now.
    fn is_configurable(&self) -> bool {
        self.store.is_none() && !self.claimed
    }
}

/// One zram device: the block-registry device and the state behind its
/// attributes.
pub struct ZramDevice {
    number: u32,
    name: &'static str,
    state: IrqSafeSpinLock<State>,
}

impl core::fmt::Debug for ZramDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ZramDevice")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

static DEVICES: IrqSafeSpinLock<TcbVec<TcbArc<ZramDevice>>> = IrqSafeSpinLock::new(TcbVec::new());
/// The names given out so far: device `n` is `NAMES[n]`.
static NAMES: IrqSafeSpinLock<TcbVec<&'static str>> = IrqSafeSpinLock::new(TcbVec::new());

/// `zram<n>`: exactly the names [`add`] gives out, so not `zram01`.
fn parse_name(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("zram")?;
    if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
        return None;
    }
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn find(number: u32) -> Option<TcbArc<ZramDevice>> {
    DEVICES
        .lock()
        .iter()
        .find(|device| device.number == number)
        .cloned()
}

/// The device called `name`.
pub(crate) fn by_name(name: &str) -> Option<TcbArc<ZramDevice>> {
    find(parse_name(name)?)
}

/// `(major, minor)` of the device called `name`.
pub fn device_number(name: &str) -> Option<(u32, u32)> {
    by_name(name).map(|device| (ZRAM_MAJOR, device.number))
}

/// The `/dev` node of the device called `name`.
pub fn lookup_zram_file(name: &str) -> Option<TcbArc<dyn FileOps>> {
    let device = by_name(name)?;
    Some(TcbArc::new(ZramFile {
        node: crate::block_node::BlockNode::of(device.name),
        device,
        counted_open: false,
    }))
}

/// Create the devices the kernel starts with (`zram.num_devices`, 1 unless
/// set), where they do not exist yet.
pub fn init(devices: u32) {
    for number in 0..devices.min(MAX_DEVICES) {
        if find(number).is_none() && add().is_err() {
            return;
        }
    }
}

/// `zram_add`: a new device of size 0. Returns its number, the lowest free.
pub fn add() -> Result<u32, FsError> {
    let device = {
        let mut devices = DEVICES.lock();
        let number = (0..MAX_DEVICES)
            .find(|number| devices.iter().all(|device| device.number != *number))
            .ok_or(FsError::NoSpace)?;
        let mut names = NAMES.lock();
        while names.len() <= number as usize {
            let name = format!("zram{}", names.len());
            names.push(narf_lib::shared_alloc::shared_static_str(&name));
        }
        let device = TcbArc::new(ZramDevice {
            number,
            name: names[number as usize],
            state: IrqSafeSpinLock::new(State {
                store: None,
                limit_pages: 0,
                opens: 0,
                // Until it is registered, so that it cannot be removed before.
                claimed: true,
                failed_reads: 0,
                failed_writes: 0,
            }),
        });
        devices.push(device.clone());
        device
    };
    narf_block::register_block_device(device.name, device.clone() as TcbArc<dyn BlockDeviceSync>);
    crate::sysfs::refresh_block_devices();
    // Before the uevent: udev opens the node on it.
    device.state.lock().claimed = false;
    crate::sysfs::block_device_added(device.name);
    Ok(device.number)
}

/// `zram_remove`: drop device `number` and what it holds.
pub fn remove(number: u32) -> Result<(), FsError> {
    let device = find(number).ok_or(FsError::NoDevice)?;
    // Not given back: nobody configures or opens the device any more.
    device.claim()?;
    crate::sysfs::block_device_removed(device.name);
    narf_block::unregister_block_device(device.name);
    crate::sysfs::refresh_block_devices();
    // Last: until here, `add` must not take the number.
    DEVICES
        .lock()
        .retain(|other| !TcbArc::ptr_eq(other, &device));
    Ok(())
}

/// How often [`ZramDevice::claim`] looks, and the milliseconds between looks.
const CLAIM_LOOKS: u32 = 20;
const CLAIM_PAUSE_MS: u64 = 10;

impl ZramDevice {
    /// Keep the device from being opened and take its store away, with the
    /// limit and the statistics (`zram_reset_device`), unless something uses
    /// it. May sleep.
    fn claim(&self) -> Result<(), FsError> {
        for look in 0..CLAIM_LOOKS {
            if look != 0 {
                // A snapshot of the registry holds every device while its owner
                // walks it, maybe doing I/O. So one look is not enough to say
                // that the device is mounted, a swap area or mapped.
                crate::wait_sync(narf_time::sleep_ms(CLAIM_PAUSE_MS));
            }
            let store = {
                let state = self.state.lock();
                if state.opens != 0 || state.claimed {
                    return Err(FsError::Busy);
                }
                drop(state);
                // Nobody finds the device between the look and the claim.
                narf_block::registry::with_idle_block_device(self.name, || {
                    let mut state = self.state.lock();
                    if state.opens != 0 || state.claimed {
                        return Err(FsError::Busy);
                    }
                    state.claimed = true;
                    state.limit_pages = 0;
                    state.failed_reads = 0;
                    state.failed_writes = 0;
                    Ok(state.store.take())
                })
            };
            let Some(store) = store else {
                continue;
            };
            // Under no lock: this frees every page.
            drop(store?);
            if let Some(entry) = narf_block::block_devices()
                .iter()
                .find(|entry| entry.name == self.name)
            {
                entry.stats.reset();
            }
            return Ok(());
        }
        Err(FsError::Busy)
    }

    /// `reset_store`.
    pub(crate) fn reset(&self) -> Result<(), FsError> {
        self.claim()?;
        self.state.lock().claimed = false;
        Ok(())
    }

    fn store(&self) -> Option<Arc<ZramStore>> {
        self.state.lock().store.clone()
    }

    /// `init_done`.
    pub(crate) fn is_initialized(&self) -> bool {
        self.state.lock().store.is_some()
    }

    /// Bytes.
    pub(crate) fn disksize(&self) -> u64 {
        self.store().map_or(0, |store| store.pages() * PAGE as u64)
    }

    /// `disksize_store`: give the device its size, rounded up to a page.
    pub(crate) fn set_disksize(&self, bytes: u64) -> Result<(), FsError> {
        if bytes == 0 {
            return Err(FsError::InvalidData);
        }
        if !self.state.lock().is_configurable() {
            return Err(FsError::Busy);
        }
        let streams = narf_lib::smp::online_count() as usize;
        let store = ZramStore::new(bytes.div_ceil(PAGE as u64), streams)
            .map(Arc::new)
            .map_err(|_| FsError::OutOfMemory)?;
        let mut state = self.state.lock();
        if !state.is_configurable() {
            drop(state);
            return Err(FsError::Busy);
        }
        state.store = Some(store);
        Ok(())
    }

    /// `comp_algorithm_store`.
    pub(crate) fn set_algorithm(&self, name: &[u8]) -> Result<(), FsError> {
        if name.len() >= MAX_ALGORITHM_NAME {
            return Err(FsError::ArgumentListTooLong);
        }
        if name.strip_suffix(b"\n").unwrap_or(name) != ALGORITHM.as_bytes() {
            return Err(FsError::InvalidData);
        }
        if self.is_initialized() {
            return Err(FsError::Busy);
        }
        Ok(())
    }

    /// `mem_limit`, in pages.
    pub(crate) fn limit_pages(&self) -> u64 {
        self.state.lock().limit_pages
    }

    pub(crate) fn set_limit(&self, bytes: u64) {
        self.state.lock().limit_pages = bytes.div_ceil(PAGE as u64);
    }

    /// `mem_used_max_store`: count the most memory used from now on.
    pub(crate) fn reset_max_used(&self) {
        if let Some(store) = self.store() {
            store.reset_max_used();
        }
    }

    /// `compact_store`.
    pub(crate) fn compact(&self) {
        if let Some(store) = self.store() {
            store.compact();
        }
    }

    pub(crate) fn stats(&self) -> ZramStats {
        self.store().map(|store| store.stats()).unwrap_or_default()
    }

    /// Failed reads and failed writes.
    pub(crate) fn failures(&self) -> (u64, u64) {
        let state = self.state.lock();
        (state.failed_reads, state.failed_writes)
    }

    /// The store, if it has blocks `[lba, lba + count)`.
    fn range(&self, lba: u64, count: u64) -> Result<Arc<ZramStore>, BlockIoError> {
        let store = self.store().ok_or(BlockIoError::OutOfRange)?;
        match lba.checked_add(count) {
            Some(end) if end <= store.pages() => Ok(store),
            _ => Err(BlockIoError::OutOfRange),
        }
    }
}

impl BlockDeviceSync for ZramDevice {
    fn lba_size(&self) -> u32 {
        PAGE as u32
    }

    fn capacity(&self) -> u64 {
        self.store().map_or(0, |store| store.pages())
    }

    fn read(&self, lba: u64, n_blocks: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        let store = self.range(lba, n_blocks.into())?;
        let len = usize::from(n_blocks) * PAGE;
        let out = out.get_mut(..len).ok_or(BlockIoError::BufferTooSmall)?;
        for (page, to) in (lba..).zip(out.chunks_exact_mut(PAGE)) {
            let to = to.try_into().map_err(|_| BlockIoError::BufferTooSmall)?;
            if store.read(page, to).is_err() {
                self.state.lock().failed_reads += 1;
                return Err(BlockIoError::DriverError);
            }
        }
        Ok(())
    }

    fn write(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        let store = self.range(lba, n_blocks.into())?;
        let len = usize::from(n_blocks) * PAGE;
        let data = data.get(..len).ok_or(BlockIoError::BufferTooSmall)?;
        let limit = self.limit_pages();
        for (page, from) in (lba..).zip(data.chunks_exact(PAGE)) {
            let from = from.try_into().map_err(|_| BlockIoError::BufferTooSmall)?;
            match store.write(page, from, limit) {
                Ok(()) => {}
                Err(ZramError::OutOfRange) => return Err(BlockIoError::OutOfRange),
                Err(ZramError::NoMemory | ZramError::Corrupt) => {
                    self.state.lock().failed_writes += 1;
                    return Err(BlockIoError::DriverError);
                }
            }
        }
        Ok(())
    }

    fn supports_trim(&self) -> bool {
        true
    }

    /// `zram_bio_discard`.
    fn trim(&self, lba: u64, n_blocks: u64) -> Result<(), BlockIoError> {
        let store = self.range(lba, n_blocks)?;
        store.free(lba, n_blocks);
        Ok(())
    }

    /// `zram_slot_free_notify`.
    fn swap_blocks_freed(&self, lba: u64, n_blocks: u64) {
        // Of a range that is not on the disk nothing is stored.
        let _ = self.trim(lba, n_blocks);
    }

    fn is_ram_backed(&self) -> bool {
        true
    }

    fn topology(&self) -> BlockTopology {
        BlockTopology {
            physical_block_size: PAGE as u32,
            io_min: PAGE as u32,
            io_opt: PAGE as u32,
            max_discard_sectors: u32::MAX,
            discard_granularity: PAGE as u32,
            // A page of zeros takes no memory (`ZRAM_SAME`).
            max_write_zeroes_sectors: u32::MAX,
            stable_writes: true,
            ..BlockTopology::default()
        }
    }
}

/// A `/dev/zram<N>` node. Everything but opening goes to a
/// [`crate::devfs_block::BlockFile`] made at the time, since the size of the
/// disk changes under a node.
pub struct ZramFile {
    device: TcbArc<ZramDevice>,
    /// This is an open of the device, which counts until it is dropped.
    counted_open: bool,
    /// Keeps what [`ZramFile::block_file`] shares while this is open.
    node: Arc<crate::block_node::BlockNode>,
}

impl core::fmt::Debug for ZramFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ZramFile")
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

impl Drop for ZramFile {
    fn drop(&mut self) {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        if self.counted_open {
            self.device.state.lock().opens -= 1;
        }
    }
}

impl ZramFile {
    fn block_file(&self) -> crate::devfs_block::BlockFile {
        // The registry's entry, for the queue settings and the statistics.
        let dev: TcbArc<dyn BlockDeviceSync> = narf_block::find_block_device(self.device.name)
            .unwrap_or_else(|| self.device.clone() as TcbArc<dyn BlockDeviceSync>);
        crate::devfs_block::BlockFile::named(dev, self.device.name, self.rdev())
    }
}

impl FileOps for ZramFile {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Box::pin(async move { self.block_file().read(offset, buf).await }) };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Box::pin(async move { self.block_file().write(offset, buf).await }) };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn stat(&self) -> Stat {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        self.block_file().stat()
    }

    fn owners(&self) -> (u32, u32) {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        self.block_file().owners()
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Box::pin(async move { self.block_file().set_owners(uid, gid).await }) };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Box::pin(async move { self.block_file().set_perms(perms).await }) };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn rdev(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        crate::devfs::linux_makedev(ZRAM_MAJOR, self.device.number)
    }

    fn ino(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        0xd002_0000_0000_0000 | self.rdev().wrapping_add(1)
    }

    fn swap_device(&self) -> Option<TcbArc<dyn BlockDeviceSync>> {
        self.block_file().swap_device()
    }

    fn block_limits(&self) -> Option<crate::block_node::BlockLimits> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        self.block_file().block_limits()
    }

    fn poll_readiness(&self) -> u32 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        crate::POLL_IN | crate::POLL_OUT
    }

    fn can_poll(&self) -> bool {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        true
    }

    /// `zram_open`.
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        {
            let mut state = self.device.state.lock();
            if state.claimed {
                return Err(FsError::Busy);
            }
            state.opens += 1;
        }
        Ok(Some(TcbArc::new(ZramFile {
            device: self.device.clone(),
            counted_open: true,
            node: self.node.clone(),
        })))
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_1
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move { self.block_file().ioctl_user_scoped(cmd, arg, context).await })
    }
}

#[cfg(feature = "kernel-test")]
#[path = "devfs_zram_tests.rs"]
mod tests;
