// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux device-mapper: mapped devices and their control ABI, as
//! `cryptsetup`, `dmsetup` and LVM drive it, and the mapping the kernel's
//! boot unlock publishes for an encrypted root.
//!
//! Reference: Linux include/uapi/linux/dm-ioctl.h and drivers/md/dm-ioctl.c.
//! Tables and their targets are `narf_block::dm`; `control` is the ioctl
//! interface, `live` the block device of a mapping. For a `crypt` target
//! userspace authenticates LUKS metadata and supplies the volume key: raw
//! table buffers and decoded keys are zeroized, and status never returns
//! volume-key bytes.
//!
//! [`activate_boot_root`] stands in for the initrd's `systemd-cryptsetup`:
//! the boot-unlocked root becomes an ordinary active mapping (`dm-N`, the
//! name and DM UUID cryptsetup would give it), so the installed system's
//! cryptsetup sees the volume as already active and udev names it.
use crate::devfs::{runtime_renames, RuntimeName};
use crate::tcb_map::TcbMap;
use crate::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture};
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    sync::Arc,
    vec,
    vec::Vec,
};
use core::sync::atomic::{AtomicU32, Ordering};
use narf_block::{
    dm::{Table, TableDevice},
    encrypted::EncryptedBlockDevice,
    registry::{BlockDeviceSync, BlockIoError},
};
use narf_lib::tcb_arena::TcbVec;
use narf_lib::{mutex::Mutex, sync::IrqSafeSpinLock};

mod control;
mod live;

pub use control::Control;
use live::LiveDevice;

/// Linux registers device-mapper dynamically; NARF uses the first number of
/// the dynamic block range, as an ordinary Linux boot gets.
const MAJOR: u32 = 253;
/// `1 << MINORBITS`.
const MAX_MINORS: u32 = 1 << 20;
const MAX_NAME: usize = 128;
const MAX_UUID: usize = 129;

// `libdevmapper.h` udev flags, carried in the prefix (bits 16..31) of a
// uevent's DM_COOKIE. A cookie whose base (bits 0..15) is zero has no
// notification semaphore: it only passes the flags to the udev rules.
const DM_UDEV_DISABLE_LIBRARY_FALLBACK: u32 = 0x0020;
const DM_UDEV_PRIMARY_SOURCE_FLAG: u32 = 0x0040;
const DM_UDEV_FLAGS_SHIFT: u32 = 16;

/// DM_COOKIE of the resume uevent the boot activation emits: the flags
/// libcryptsetup (`DM_UDEV_DISABLE_LIBRARY_FALLBACK`) and libdevmapper
/// (`DM_UDEV_PRIMARY_SOURCE_FLAG`, on every uevent-generating ioctl) set,
/// with base 0 because no process waits for udev to complete it. udev's
/// `10-dm.rules` decodes it with `dmsetup udevflags` and records
/// `DM_UDEV_PRIMARY_SOURCE_FLAG=1`, the marker that lets every later coldplug
/// ADD keep `/dev/mapper/<name>`; `95-dm-notify.rules`'s `dmsetup
/// udevcomplete` returns success for a base-0 cookie without a semaphore.
pub const BOOT_ACTIVATION_COOKIE: u32 =
    (DM_UDEV_PRIMARY_SOURCE_FLAG | DM_UDEV_DISABLE_LIBRARY_FALLBACK) << DM_UDEV_FLAGS_SHIFT;

// Serialize mutations across user copies and block/sysfs publication without
// holding an IRQ-masking lock across allocation, callbacks, or backing I/O.
static CONTROL: Mutex<()> = Mutex::new(());
static DEVICES: IrqSafeSpinLock<TcbVec<Arc<Mapping>>> = IrqSafeSpinLock::new(TcbVec::new());

/// Every mapped device.
fn mappings() -> Vec<Arc<Mapping>> {
    narf_lib::sync::snapshot_pre_reserved(
        || DEVICES.lock(),
        |maps| maps.len(),
        |maps, listed| listed.extend(maps.iter().cloned()),
    )
}

/// `dm-<minor>` for every minor ever used.
static NAMES: IrqSafeSpinLock<TcbMap<u32, &'static str>> = IrqSafeSpinLock::new(TcbMap::new());
/// Registry name of the mapping [`activate_boot_root`] published, while listed.
static BOOT_ROOT: IrqSafeSpinLock<Option<&'static str>> = IrqSafeSpinLock::new(None);
/// Symlinks udev created in `/dev/mapper` (its `mapper/$env{DM_NAME}` link,
/// written as a temporary name renamed into place). They shadow the
/// synthesized link of the same name and are dropped with their mapping.
static MAPPER_LINKS: IrqSafeSpinLock<crate::devfs::DynamicMap> =
    IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new());

struct Metadata {
    name: String,
    uuid: String,
    inactive: Option<Arc<Table>>,
    /// `dmsetup setgeometry`, as `HDIO_GETGEO` reports it.
    geometry: Geometry,
    /// The disk's ADD uevent went out: a table has been loaded.
    announced: bool,
    /// Remove once nothing holds the device (`DMF_DEFERRED_REMOVE`).
    deferred_remove: bool,
}

/// `struct hd_geometry`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Geometry {
    /// Heads per cylinder.
    pub heads: u8,
    /// Sectors per track.
    pub sectors: u8,
    /// Cylinders.
    pub cylinders: u16,
    /// First sector.
    pub start: u64,
}

struct Mapping {
    registry_name: &'static str,
    minor: u32,
    live: Arc<LiveDevice>,
    // Keeping the registry's guard makes held opens/mounts countable. The
    // live adapter has no reference back to Mapping, so this is not a cycle.
    guarded: Arc<dyn BlockDeviceSync>,
    metadata: IrqSafeSpinLock<Metadata>,
    /// Held over a suspension or resume (`md->suspend_lock`), whose waits
    /// must not hold up the other mappings: the I/O waited for may itself
    /// wait for one of them to resume. Taken before [`CONTROL`].
    suspending: Mutex<()>,
    /// DM_COOKIE of the resume uevent still to be emitted (0: none). Set only
    /// by [`activate_boot_root`]; sysfs takes it after the mapping's ADD.
    activation_cookie: AtomicU32,
}
impl Mapping {
    fn open_count(&self) -> u32 {
        Arc::strong_count(&self.guarded)
            .saturating_sub(2)
            .min(i32::MAX as usize) as u32
    }
    fn dev(&self) -> u64 {
        crate::devfs::linux_makedev(MAJOR, self.minor)
    }
    /// The mapping [`activate_boot_root`] published.
    fn is_boot_root(&self) -> bool {
        *BOOT_ROOT.lock() == Some(self.registry_name)
    }
}

/// Non-secret snapshot for sysfs discovery.
#[derive(Clone, Debug)]
pub struct MappingInfo {
    pub name: String,
    pub uuid: String,
    pub suspended: bool,
    /// The devices the active table maps, by registry name and the identity
    /// of the registration they were opened on.
    pub backings: Vec<(&'static str, narf_block::disk_policy::DevId)>,
}
fn mapping(registry_name: &str) -> Option<Arc<Mapping>> {
    DEVICES
        .lock()
        .iter()
        .find(|m| m.registry_name == registry_name)
        .cloned()
}
pub fn mapping_info(name: &str) -> Option<MappingInfo> {
    let map = mapping(name)?;
    // The table goes here, not under the metadata lock: the last reference to
    // one closes its devices.
    let backings = map.live.table().map_or_else(Vec::new, |t| {
        t.devices().iter().map(|d| (d.name, d.id)).collect()
    });
    let suspended = map.live.is_suspended();
    let backings = table.map_or_else(Vec::new, |t| {
        t.devices().iter().map(|d| (d.name, d.id)).collect()
    });
    let md = map.metadata.lock();
    Some(MappingInfo {
        name: md.name.clone(),
        uuid: md.uuid.clone(),
        suspended,
        backings,
    })
}
/// The geometry of mapped device `name` (`dm_blk_getgeo`), all zero until
/// `dmsetup setgeometry` sets one.
pub fn geometry(name: &str) -> Option<Geometry> {
    let map = mapping(name)?;
    let geometry = map.metadata.lock().geometry;
    Some(geometry)
}
pub fn device_number(name: &str) -> Option<(u32, u32)> {
    DEVICES
        .lock()
        .iter()
        .find(|m| m.registry_name == name)
        .map(|m| (MAJOR, m.minor))
}
pub fn registry_name(alias: &str) -> Option<&'static str> {
    DEVICES
        .lock()
        .iter()
        .find(|m| m.metadata.lock().name == alias)
        .map(|m| m.registry_name)
}
fn number(name: &str, minor: u32) -> u64 {
    let (major, minor) = crate::devfs_block::device_number(name, minor);
    crate::devfs::linux_makedev(major, minor)
}
fn backing(spec: &str) -> Result<(narf_block::RegisteredBlockDevice, u64), FsError> {
    let requested = spec.strip_prefix("/dev/").unwrap_or(spec);
    let devnum = if let Some((major, minor)) = requested.split_once(':') {
        Some(crate::devfs::linux_makedev(
            major.parse().map_err(|_| FsError::InvalidData)?,
            minor.parse().map_err(|_| FsError::InvalidData)?,
        ))
    } else {
        None
    };
    let alias = requested.strip_prefix("mapper/").and_then(registry_name);
    narf_block::block_devices()
        .into_iter()
        .find_map(|d| {
            let dev = number(d.name, d.minor);
            (devnum == Some(dev) || d.name == requested || alias == Some(d.name))
                .then_some((d, dev))
        })
        .ok_or(FsError::NoDevice)
}

/// A DM name `dm_hash_insert` accepts and `/dev/mapper` can hold.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < MAX_NAME
        && !matches!(name, "control" | "." | "..")
        && !name.contains('/')
        && !name.contains('\0')
}

/// Allocate a minor (that of `persistent`, a requested `dev_t`, else the
/// lowest free one), register `live` as `dm-<minor>` through `register`, and
/// list the mapping. Caller holds [`CONTROL`] and refreshes sysfs.
fn publish(
    name: String,
    uuid: String,
    persistent: Option<u64>,
    live: Arc<LiveDevice>,
    register: impl FnOnce(&'static str, Arc<dyn BlockDeviceSync>) -> Result<(), FsError>,
) -> Result<Arc<Mapping>, FsError> {
    let maps = mappings();
    if maps.iter().any(|m| {
        let md = m.metadata.lock();
        md.name == name || (!uuid.is_empty() && md.uuid == uuid)
    }) {
        // `dm_hash_insert`.
        return Err(FsError::Busy);
    }
    let free = |n: u32| !maps.iter().any(|m| m.minor == n);
    let minor = match persistent {
        // `MINOR(huge_decode_dev())`: the major is not looked at.
        Some(dev) => {
            let minor = ((dev & 0xff) | ((dev >> 12) & 0xfffff00)) as u32;
            if minor >= MAX_MINORS {
                return Err(FsError::InvalidData);
            }
            if !free(minor) {
                return Err(FsError::Busy);
            }
            minor
        }
        None => (0..MAX_MINORS).find(|n| free(*n)).ok_or(FsError::NoSpace)?,
    };
    let registry_name = *NAMES.lock().get_or_insert_with(minor, || {
        narf_lib::shared_alloc::shared_static_str(&format!("dm-{minor}"))
    });
    if narf_block::find_block_device(registry_name).is_some() {
        return Err(FsError::AlreadyExists);
    }
    register(registry_name, live.clone())?;
    live.set_name(registry_name);
    let guarded = narf_block::find_block_device(registry_name).ok_or(FsError::NoDevice)?;
    let map = narf_lib::sync::shared_arc(Mapping {
        registry_name,
        minor,
        live,
        guarded,
        metadata: IrqSafeSpinLock::new(Metadata {
            name,
            uuid,
            inactive: None,
            geometry: Geometry::default(),
            announced: false,
            deferred_remove: false,
        }),
        suspending: Mutex::new(()),
        activation_cookie: AtomicU32::new(0),
    });
    narf_lib::sync::lock_with_spare(|| DEVICES.lock(), 1).push(map.clone());
    Ok(map)
}

/// Remove `map` from the registry and the mapping list (DM_DEV_REMOVE once
/// nothing holds it). I/O through a stale handle then fails.
fn teardown(map: &Arc<Mapping>) {
    map.activation_cookie.store(0, Ordering::Release);
    map.live.remove();
    narf_block::registry::unregister_block_device(map.registry_name);
    DEVICES.lock().retain(|m| !Arc::ptr_eq(m, map));
    let inactive = map.metadata.lock().inactive.take();
    drop(inactive);
    {
        let mut boot = BOOT_ROOT.lock();
        if *boot == Some(map.registry_name) {
            *boot = None;
        }
    }
    forget_mapper_links(map.registry_name);
    crate::sysfs::refresh_block_devices();
}

/// The DM UUID libcryptsetup's `dm_prepare_uuid` gives a LUKS activation:
/// `CRYPT-<LUKS1|LUKS2>-<header UUID without dashes>-<name>`, cut to the
/// 128 bytes `DM_UUID_LEN` holds.
pub fn luks_dm_uuid(
    version: narf_block::encrypted::LuksVersion,
    header_uuid: &str,
    name: &str,
) -> String {
    let kind = match version {
        narf_block::encrypted::LuksVersion::Luks1 => "LUKS1",
        narf_block::encrypted::LuksVersion::Luks2 => "LUKS2",
    };
    let hex: String = header_uuid.chars().filter(|c| *c != '-').collect();
    let mut uuid = format!("CRYPT-{kind}-{hex}-{name}");
    let mut end = uuid.len().min(MAX_UUID - 1);
    while !uuid.is_char_boundary(end) {
        end -= 1;
    }
    uuid.truncate(end);
    uuid
}

/// Publish the boot-unlocked root `crypt` (the authenticated LUKS adapter
/// over the registered partition `backing`) as the active device-mapper
/// mapping `name` with DM UUID `uuid`, as the initrd's cryptsetup would
/// have: one `crypt` target at sector 0 covering the payload, `dm-<minor>`
/// (major 253) in the block registry, `/dev/mapper/<name>`, sysfs `dm/`.
///
/// The registry entry keeps exactly the backing partition's write authority
/// (`register_encrypted_root`), so `narf.disks` decides writes as it did for
/// the bare adapter. Its table is never replaced while it is registered:
/// TABLE_LOAD and suspension refuse this mapping, and removal (refused
/// while mounted) unregisters it. No `allow_discards`: cryptsetup's default.
///
/// The resume uevent (CHANGE with [`BOOT_ACTIVATION_COOKIE`]) follows the
/// mapping's ADD in the boot block coldplug window. Returns the registry
/// name (`dm-<minor>`).
pub fn activate_boot_root(
    name: &str,
    uuid: &str,
    backing_name: &str,
    crypt: EncryptedBlockDevice,
) -> Result<&'static str, BlockIoError> {
    // Boot runs before any control-device user; never wait here.
    let _guard = CONTROL.try_lock().ok_or(BlockIoError::DriverError)?;
    if !valid_name(name) || uuid.len() >= MAX_UUID {
        return Err(BlockIoError::DriverError);
    }
    let (entry, backing_dev) = backing(backing_name).map_err(|_| BlockIoError::DeviceRemoved)?;
    if entry.name != backing_name {
        return Err(BlockIoError::DeviceRemoved);
    }
    let device = TableDevice::new(entry.dev.clone(), entry.name, backing_dev, entry.dev_id);
    let table = narf_lib::sync::shared_arc(Table::from_crypt(crypt, device));
    let live = LiveDevice::new();
    live.bind(table.clone(), false)
        .map_err(|_| BlockIoError::DriverError)?;
    let mut refused = BlockIoError::DriverError;
    let map = publish(
        name.to_string(),
        uuid.to_string(),
        None,
        live,
        |dm, view| {
            let crypt = table.as_crypt().ok_or(FsError::NoDevice)?;
            narf_block::registry::register_encrypted_root(dm, entry.name, crypt, view).map_err(
                |error| {
                    refused = error;
                    FsError::NoDevice
                },
            )
        },
    )
    .map_err(|_| refused)?;
    // Its ADD goes out with the block coldplug, or from `dm_activated`.
    map.metadata.lock().announced = true;
    map.activation_cookie
        .store(BOOT_ACTIVATION_COOKIE, Ordering::Release);
    *BOOT_ROOT.lock() = Some(map.registry_name);
    drop(_guard);
    crate::sysfs::refresh_block_devices();
    crate::sysfs::dm_activated(map.registry_name);
    Ok(map.registry_name)
}

/// Undo [`activate_boot_root`] for a root that then failed to mount.
pub fn release_boot_root(registry_name: &str) {
    let map = mapping(registry_name);
    if let Some(map) = map {
        teardown(&map);
    }
}

/// The resume uevent's DM_COOKIE still owed for `registry_name`, taken once.
pub fn take_activation_cookie(registry_name: &str) -> Option<u32> {
    let map = mapping(registry_name)?;
    let cookie = map.activation_cookie.swap(0, Ordering::AcqRel);
    (cookie != 0).then_some(cookie)
}

/// The mapping [`activate_boot_root`] published (`dm-<minor>`, its registry
/// entry), while it is listed.
pub fn boot_root() -> Option<(&'static str, Arc<dyn BlockDeviceSync>)> {
    let name = (*BOOT_ROOT.lock())?;
    DEVICES
        .lock()
        .iter()
        .find(|m| m.registry_name == name)
        .map(|m| (m.registry_name, m.guarded.clone()))
}

/// Drop udev-created `/dev/mapper` links to `registry_name` (`../dm-N`,
/// `/dev/dm-N`): the name they point at may next belong to another mapping.
fn forget_mapper_links(registry_name: &str) {
    MAPPER_LINKS.lock().retain(|_, node| match node {
        crate::devfs::DynamicNode::Symlink { target, .. } => {
            target.rsplit('/').next() != Some(registry_name)
        }
        _ => true,
    });
}

#[doc(hidden)]
pub(crate) fn __dispatch_for_test(cmd: u8, buffer: &mut [u8]) -> Result<(), FsError> {
    let size = buffer.len();
    if cmd == control::DEV_SUSPEND {
        return crate::wait_sync(control::dev_suspend(buffer));
    }
    control::dispatch(cmd, buffer, size)
}

#[cfg(feature = "kernel-test")]
#[path = "device_mapper_tests.rs"]
mod tests;

/// `/dev/mapper`, populated synchronously without requiring udev: `control`
/// and one `<name>` → `/dev/dm-<minor>` link per mapping. udev may write its
/// own links here as well (devtmpfs semantics), see [`MAPPER_LINKS`].
#[derive(Debug)]
pub struct MapperDir;
impl MapperDir {
    fn generated(name: &str) -> bool {
        name == "control" || registry_name(name).is_some()
    }
}
impl DirOps for MapperDir {
    fn ino(&self) -> u64 {
        crate::devfs::named_inode("mapper", 3)
    }
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        if name == "control" {
            return Some(Arc::new(Control));
        }
        if let Some(file) = crate::devfs::dynamic_lookup_file(&MAPPER_LINKS, name) {
            return Some(file);
        }
        let registry = registry_name(name)?;
        Some(crate::devfs::symlink_file(name, format!("/dev/{registry}")))
    }
    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        let result = if Self::generated(name) {
            Err(FsError::AlreadyExists)
        } else {
            crate::devfs::dynamic_symlink(&MAPPER_LINKS, name, target)
        };
        Box::pin(async move { result })
    }
    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let result = crate::devfs::dynamic_unlink(&MAPPER_LINKS, name);
        Box::pin(async move { result })
    }
    // udev's `symlink_atomic`: `.#<name><random>` renamed over `<name>`.
    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        let result = if new_name == "control" {
            Err(FsError::Busy)
        } else {
            crate::devfs::dynamic_rename(&MAPPER_LINKS, old_name, new_name)
        };
        Box::pin(async move { result })
    }
    fn devtmpfs_name(&self, name: &str) -> Option<RuntimeName<'_>> {
        Some(if name == "control" {
            RuntimeName::beside_fixed(&MAPPER_LINKS, true)
        } else {
            RuntimeName::alias(&MAPPER_LINKS, Self::generated(name))
        })
    }
    runtime_renames!();
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(
            self.enumerate(0, usize::MAX)
                .into_iter()
                .map(|(name, file_type)| DirEntry {
                    name: alloc::borrow::Cow::Owned(name),
                    file_type,
                }),
        )
    }
    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        let mut out = vec![("control".to_string(), FileType::Special)];
        let devices = narf_lib::sync::lock_with_room(|| DEVICES.lock(), &mut out, |d| d.len());
        out.extend(
            devices
                .iter()
                .map(|m| (m.metadata.lock().name.clone(), FileType::Symlink)),
        );
        drop(devices);
        for entry in crate::devfs::dynamic_enumerate(&MAPPER_LINKS) {
            out.retain(|(name, _)| name != &entry.0);
            out.push(entry);
        }
        out.into_iter().skip(cursor).take(max).collect()
    }
}
