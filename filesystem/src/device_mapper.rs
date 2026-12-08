// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux device-mapper control ABI for manual cryptsetup activation, and the
//! mapping the kernel's boot unlock publishes for an encrypted root.
//!
//! Reference: Linux include/uapi/linux/dm-ioctl.h and drivers/md/dm-ioctl.c.
//! The first target is bounded, single-segment aes-xts-plain64. Userspace
//! authenticates LUKS metadata and supplies the volume key. Raw table buffers
//! and decoded keys are zeroized; status never returns volume-key bytes.
//!
//! [`activate_boot_root`] stands in for the initrd's `systemd-cryptsetup`:
//! the boot-unlocked root becomes an ordinary active mapping (`dm-N`, the
//! name and DM UUID cryptsetup would give it), so the installed system's
//! cryptsetup sees the volume as already active and udev names it.
use crate::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat};
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    sync::Arc,
    vec,
    vec::Vec,
};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use narf_block::{
    encrypted::{DmCryptParams, EncryptedBlockDevice},
    registry::{BlockDeviceSync, BlockIoError},
};
use narf_lib::{mutex::Mutex, sync::IrqSafeSpinLock};
use zeroize::{Zeroize, Zeroizing};

const HEADER: usize = 312;
const MAX_REQUEST: usize = 1024 * 1024;
const MAX_DEVICES: u32 = 256;
const READONLY: u32 = 1;
const SUSPENDED: u32 = 2;
// libdevmapper sets this historical private bit before every request and
// interprets the echoed bit as dm_info.exists. Linux leaves it untouched.
const EXISTS: u32 = 1 << 2;
const PERSISTENT: u32 = 1 << 3;
const STATUS_TABLE: u32 = 1 << 4;
const ACTIVE: u32 = 1 << 5;
const INACTIVE: u32 = 1 << 6;
const BUFFER_FULL: u32 = 1 << 8;
const QUERY_INACTIVE: u32 = 1 << 12;
const UUID_FLAG: u32 = 1 << 14;
const SECURE: u32 = 1 << 15;
const DEFERRED: u32 = 1 << 17;
const VERSION: [u32; 3] = [4, 26, 0];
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
static DEVICES: IrqSafeSpinLock<Vec<Arc<Mapping>>> = IrqSafeSpinLock::new(Vec::new());
static NAMES: IrqSafeSpinLock<Vec<&'static str>> = IrqSafeSpinLock::new(Vec::new());
/// Registry name of the mapping [`activate_boot_root`] published, while listed.
static BOOT_ROOT: IrqSafeSpinLock<Option<&'static str>> = IrqSafeSpinLock::new(None);
/// Symlinks udev created in `/dev/mapper` (its `mapper/$env{DM_NAME}` link,
/// written as a temporary name renamed into place). They shadow the
/// synthesized link of the same name and are dropped with their mapping.
static MAPPER_LINKS: IrqSafeSpinLock<crate::devfs::DynamicMap> =
    IrqSafeSpinLock::new(alloc::collections::BTreeMap::new());

struct Table {
    crypt: EncryptedBlockDevice,
    backing: &'static str,
    backing_dev: u64,
    backing_id: narf_block::disk_policy::DevId,
    length: u64,
    read_only: bool,
    discard: bool,
    // Contains only public geometry and a redacted key placeholder.
    status: String,
}
impl core::fmt::Debug for Table {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DmCryptTable")
            .field("backing", &self.backing)
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}
struct LiveDevice {
    active: IrqSafeSpinLock<Option<Arc<Table>>>,
    removed: AtomicBool,
}
impl Default for LiveDevice {
    fn default() -> Self {
        Self {
            active: IrqSafeSpinLock::new(None),
            removed: AtomicBool::new(false),
        }
    }
}
impl core::fmt::Debug for LiveDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DmBlockDevice").finish_non_exhaustive()
    }
}
impl LiveDevice {
    fn table(&self) -> Result<Arc<Table>, BlockIoError> {
        if self.removed.load(Ordering::Acquire) {
            return Err(BlockIoError::DeviceRemoved);
        }
        self.active.lock().clone().ok_or(BlockIoError::DriverError)
    }
}
impl BlockDeviceSync for LiveDevice {
    fn lba_size(&self) -> u32 {
        self.table().map_or(512, |t| t.crypt.lba_size())
    }
    fn capacity(&self) -> u64 {
        self.table().map_or(0, |t| t.crypt.capacity())
    }
    fn is_read_only(&self) -> bool {
        self.table()
            .map_or(true, |t| t.read_only || t.crypt.is_read_only())
    }
    fn accounts_process_io(&self) -> bool {
        self.table().is_ok_and(|t| t.crypt.accounts_process_io())
    }
    fn read(&self, lba: u64, count: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        self.table()?.crypt.read(lba, count, out)
    }
    fn write(&self, lba: u64, count: u16, data: &[u8]) -> Result<(), BlockIoError> {
        let t = self.table()?;
        if t.read_only {
            return Err(BlockIoError::ReadOnly);
        }
        t.crypt.write(lba, count, data)
    }
    fn flush(&self) -> Result<(), BlockIoError> {
        self.table()?.crypt.flush()
    }
    fn has_real_flush(&self) -> bool {
        self.table().is_ok_and(|t| t.crypt.has_real_flush())
    }
    // A wrapper forwards the cache model with `flush`: a crypt table over a
    // volatile-cache disk is a volatile-cache device (`dm_table_supports_flush`).
    fn capabilities(&self) -> narf_block::registry::BlockCaps {
        self.table()
            .map_or_else(|_| Default::default(), |t| t.crypt.capabilities())
    }
    fn supports_trim(&self) -> bool {
        self.table()
            .is_ok_and(|t| t.discard && !t.read_only && t.crypt.supports_trim())
    }
    fn topology(&self) -> narf_block::BlockTopology {
        self.table()
            .map_or_else(|_| Default::default(), |t| t.crypt.topology())
    }
    fn trim(&self, lba: u64, count: u64) -> Result<(), BlockIoError> {
        let t = self.table()?;
        if t.read_only {
            return Err(BlockIoError::ReadOnly);
        }
        if !t.discard {
            return Err(BlockIoError::DriverError);
        }
        t.crypt.trim(lba, count)
    }
}
struct Metadata {
    name: String,
    uuid: String,
    inactive: Option<Arc<Table>>,
    event: u32,
}
struct Mapping {
    registry_name: &'static str,
    minor: u32,
    live: Arc<LiveDevice>,
    // Keeping the registry's guard makes held opens/mounts countable. The
    // live adapter has no reference back to Mapping, so this is not a cycle.
    guarded: Arc<dyn BlockDeviceSync>,
    metadata: IrqSafeSpinLock<Metadata>,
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
        crate::devfs::linux_makedev(253, self.minor)
    }
}

/// Non-secret snapshot for sysfs discovery.
#[derive(Clone, Debug)]
pub struct MappingInfo {
    pub name: String,
    pub uuid: String,
    pub suspended: bool,
    pub backing: Option<&'static str>,
    pub backing_id: Option<narf_block::disk_policy::DevId>,
}
pub fn mapping_info(name: &str) -> Option<MappingInfo> {
    let map = DEVICES
        .lock()
        .iter()
        .find(|m| m.registry_name == name)
        .cloned()?;
    let md = map.metadata.lock();
    let table = map.live.active.lock();
    Some(MappingInfo {
        name: md.name.clone(),
        uuid: md.uuid.clone(),
        suspended: table.is_none(),
        backing: table.as_ref().map(|t| t.backing),
        backing_id: table.as_ref().map(|t| t.backing_id),
    })
}
pub fn device_number(name: &str) -> Option<(u32, u32)> {
    DEVICES
        .lock()
        .iter()
        .find(|m| m.registry_name == name)
        .map(|m| (253, m.minor))
}
pub fn registry_name(alias: &str) -> Option<&'static str> {
    DEVICES
        .lock()
        .iter()
        .find(|m| m.metadata.lock().name == alias)
        .map(|m| m.registry_name)
}
fn number(name: &str, index: usize) -> u64 {
    let (major, minor) =
        device_number(name).unwrap_or((crate::devfs_block::BLOCK_EXT_MAJOR, index as u32));
    crate::devfs::linux_makedev(major, minor)
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}
fn put32(b: &mut [u8], i: usize, v: u32) {
    b[i..i + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], i: usize, v: u64) {
    b[i..i + 8].copy_from_slice(&v.to_le_bytes());
}
fn cstr(b: &[u8]) -> Result<&str, FsError> {
    let n = b.iter().position(|b| *b == 0).ok_or(FsError::InvalidData)?;
    core::str::from_utf8(&b[..n]).map_err(|_| FsError::InvalidData)
}
fn text_field(b: &mut [u8], i: usize, len: usize, s: &str) {
    b[i..i + len].fill(0);
    b[i..i + s.len()].copy_from_slice(s.as_bytes());
}
fn find(b: &[u8]) -> Result<Arc<Mapping>, FsError> {
    let name = cstr(&b[48..176])?;
    let uuid = cstr(&b[176..305])?;
    if !name.is_empty() && !uuid.is_empty() {
        return Err(FsError::InvalidData);
    }
    let dev = u64_at(b, 40);
    DEVICES
        .lock()
        .iter()
        .find(|m| {
            let md = m.metadata.lock();
            if !uuid.is_empty() {
                md.uuid == uuid
            } else if !name.is_empty() {
                md.name == name
            } else {
                m.dev() == dev
            }
        })
        .cloned()
        .ok_or(FsError::NoDeviceAddress)
}
fn snapshot(map: &Mapping, b: &mut [u8], input_flags: u32) {
    let md = map.metadata.lock();
    let active = map.live.active.lock();
    let table = if input_flags & QUERY_INACTIVE != 0 {
        md.inactive.as_ref()
    } else {
        active.as_ref()
    };
    let mut flags = input_flags & EXISTS;
    if active.is_some() {
        flags |= ACTIVE;
    } else {
        flags |= SUSPENDED;
    }
    if md.inactive.is_some() {
        flags |= INACTIVE;
    }
    if table.is_some_and(|t| t.read_only || t.crypt.is_read_only()) {
        flags |= READONLY;
    }
    put32(b, 20, u32::from(table.is_some()));
    put32(b, 24, map.open_count());
    put32(b, 28, flags);
    put32(b, 32, md.event);
    put64(b, 40, map.dev());
    text_field(b, 48, 128, &md.name);
    text_field(b, 176, 129, &md.uuid);
}
fn append(b: &mut [u8], body: &[u8]) {
    if b.len() - HEADER < body.len() {
        let flags = u32_at(b, 28);
        put32(b, 28, flags | BUFFER_FULL);
        return;
    }
    b[HEADER..HEADER + body.len()].copy_from_slice(body);
    put32(b, 12, (HEADER + body.len()) as u32);
}
fn selected_table(map: &Mapping, flags: u32) -> Option<Arc<Table>> {
    if flags & QUERY_INACTIVE != 0 {
        map.metadata.lock().inactive.clone()
    } else {
        map.live.active.lock().clone()
    }
}
fn decimal(s: &str) -> Result<u64, FsError> {
    s.parse().map_err(|_| FsError::InvalidData)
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
        .enumerate()
        .find_map(|(index, d)| {
            let dev = number(d.name, index);
            (devnum == Some(dev) || d.name == requested || alias == Some(d.name))
                .then_some((d, dev))
        })
        .ok_or(FsError::NoDevice)
}
fn load_table(map: &Mapping, b: &[u8], flags: u32) -> Result<Arc<Table>, FsError> {
    if u32_at(b, 20) != 1 {
        return Err(FsError::InvalidData);
    }
    let start = u32_at(b, 16) as usize;
    let target = b
        .get(start..)
        .filter(|s| s.len() >= 41)
        .ok_or(FsError::InvalidData)?;
    if start < HEADER
        || start % 8 != 0
        || u64_at(target, 0) != 0
        || cstr(&target[24..40])? != "crypt"
    {
        return Err(FsError::InvalidData);
    }
    let next = u32_at(target, 20) as usize;
    if next != 0 && (next < 41 || next > target.len() || next % 8 != 0) {
        return Err(FsError::InvalidData);
    }
    let params = cstr(&target[40..if next == 0 { target.len() } else { next }])?;
    let mut words = params.split_ascii_whitespace();
    let cipher = words.next().ok_or(FsError::InvalidData)?;
    if !matches!(cipher, "aes-xts-plain64" | "capi:xts(aes)-plain64") {
        return Err(FsError::Unsupported);
    }
    let hex = words.next().ok_or(FsError::InvalidData)?;
    if !matches!(hex.len(), 64 | 128) {
        return Err(FsError::InvalidData);
    }
    let iv = decimal(words.next().ok_or(FsError::InvalidData)?)?;
    let (entry, dev) = backing(words.next().ok_or(FsError::InvalidData)?)?;
    let (name, backing_id, inner) = (entry.name, entry.dev_id, entry.dev);
    if name == map.registry_name {
        return Err(FsError::InvalidData);
    }
    let offset = decimal(words.next().ok_or(FsError::InvalidData)?)?;
    let mut sector_size = 512;
    let mut large = false;
    let mut discard = false;
    let mut options = Vec::new();
    if let Some(count) = words.next() {
        let count = decimal(count)?;
        if count > 16 {
            return Err(FsError::InvalidData);
        }
        for _ in 0..count {
            let option = words.next().ok_or(FsError::InvalidData)?;
            if options.contains(&option) {
                return Err(FsError::InvalidData);
            }
            match option {
                "allow_discards" => discard = true,
                "iv_large_sectors" => large = true,
                "same_cpu_crypt"
                | "submit_from_crypt_cpus"
                | "no_read_workqueue"
                | "no_write_workqueue" => {}
                _ if option.starts_with("sector_size:") => {
                    sector_size = option[12..].parse().map_err(|_| FsError::InvalidData)?
                }
                _ => return Err(FsError::Unsupported),
            }
            options.push(option);
        }
    }
    if words.next().is_some() {
        return Err(FsError::InvalidData);
    }
    let read_only = flags & READONLY != 0;
    if !read_only
        && (inner.is_read_only() || !narf_block::disk_policy::write_allowed(map.registry_name))
    {
        return Err(FsError::ReadOnly);
    }
    let length = u64_at(target, 8);
    let crypt = EncryptedBlockDevice::from_dm_crypt_hex(
        inner,
        hex,
        DmCryptParams {
            data_offset_sectors: offset,
            length_sectors: length,
            iv_offset_sectors: iv,
            sector_size,
            iv_large_sectors: large,
        },
    )
    .map_err(|_| FsError::InvalidData)?;
    let status = crypt_status(hex.len() / 2, iv, dev, offset, &options);
    Ok(Arc::new(Table {
        crypt,
        backing: name,
        backing_dev: dev,
        backing_id,
        length,
        read_only,
        discard,
        status,
    }))
}

/// `crypt_status(STATUSTYPE_TABLE)` for an aes-xts-plain64 target, with the
/// key printed as `key_len` zero bytes: the length cryptsetup checks, never
/// the volume key.
fn crypt_status(key_len: usize, iv: u64, dev: u64, offset: u64, options: &[&str]) -> String {
    let zeros = "0".repeat(key_len * 2);
    let mut status = format!(
        "aes-xts-plain64 {zeros} {iv} {}:{} {offset}",
        ((dev >> 8) & 0xfff) as u32,
        ((dev & 0xff) | ((dev >> 12) & 0xfffff00)) as u32
    );
    if !options.is_empty() {
        status.push_str(&format!(" {} {}", options.len(), options.join(" ")));
    }
    status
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
    live: LiveDevice,
    register: impl FnOnce(&'static str, Arc<dyn BlockDeviceSync>) -> Result<(), FsError>,
) -> Result<Arc<Mapping>, FsError> {
    let maps = DEVICES.lock().clone();
    if maps.iter().any(|m| {
        let md = m.metadata.lock();
        md.name == name || (!uuid.is_empty() && md.uuid == uuid)
    }) {
        return Err(FsError::AlreadyExists);
    }
    let minor = match persistent {
        Some(dev) => {
            if ((dev >> 8) & 0xfff) != 253 {
                return Err(FsError::InvalidData);
            }
            ((dev & 0xff) | ((dev >> 12) & 0xfffff00)) as u32
        }
        None => (0..MAX_DEVICES)
            .find(|n| !maps.iter().any(|m| m.minor == *n))
            .ok_or(FsError::NoSpace)?,
    };
    if minor >= MAX_DEVICES || maps.iter().any(|m| m.minor == minor) {
        return Err(FsError::Busy);
    }
    let registry_name = {
        let mut names = NAMES.lock();
        while names.len() <= minor as usize {
            let n = names.len();
            names.push(Box::leak(format!("dm-{n}").into_boxed_str()));
        }
        names[minor as usize]
    };
    if narf_block::find_block_device(registry_name).is_some() {
        return Err(FsError::AlreadyExists);
    }
    let live = Arc::new(live);
    register(registry_name, live.clone())?;
    let guarded = narf_block::find_block_device(registry_name).ok_or(FsError::NoDevice)?;
    let map = Arc::new(Mapping {
        registry_name,
        minor,
        live,
        guarded,
        metadata: IrqSafeSpinLock::new(Metadata {
            name,
            uuid,
            inactive: None,
            event: 0,
        }),
        activation_cookie: AtomicU32::new(0),
    });
    DEVICES.lock().push(map.clone());
    Ok(map)
}

/// Remove `map` from the registry and the mapping list (DM_DEV_REMOVE once
/// nothing holds it). I/O through a stale handle then fails.
fn teardown(map: &Arc<Mapping>) {
    map.live.removed.store(true, Ordering::Release);
    map.activation_cookie.store(0, Ordering::Release);
    narf_block::registry::unregister_block_device(map.registry_name);
    DEVICES.lock().retain(|m| !Arc::ptr_eq(m, map));
    map.live.active.lock().take();
    map.metadata.lock().inactive.take();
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
/// TABLE_LOAD and resume refuse an active mapping, and removal (refused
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
    let params = crypt.dm_crypt_params();
    let mut options = Vec::new();
    let sector_feature = format!("sector_size:{}", params.sector_size);
    if params.sector_size != 512 {
        options.push(sector_feature.as_str());
        if params.iv_large_sectors {
            options.push("iv_large_sectors");
        }
    }
    let status = crypt_status(
        crypt.key_len(),
        params.iv_offset_sectors,
        backing_dev,
        params.data_offset_sectors,
        &options,
    );
    let table = Arc::new(Table {
        crypt,
        backing: entry.name,
        backing_dev,
        backing_id: entry.dev_id,
        length: params.length_sectors,
        read_only: false,
        discard: false,
        status,
    });
    let live = LiveDevice {
        active: IrqSafeSpinLock::new(Some(table.clone())),
        removed: AtomicBool::new(false),
    };
    let mut refused = BlockIoError::DriverError;
    let map = publish(
        name.to_string(),
        uuid.to_string(),
        None,
        live,
        |dm, view| {
            narf_block::registry::register_encrypted_root(dm, entry.name, &table.crypt, view)
                .map_err(|error| {
                    refused = error;
                    FsError::NoDevice
                })
        },
    )
    .map_err(|_| refused)?;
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
    let map = DEVICES
        .lock()
        .iter()
        .find(|m| m.registry_name == registry_name)
        .cloned();
    if let Some(map) = map {
        teardown(&map);
    }
}

/// The resume uevent's DM_COOKIE still owed for `registry_name`, taken once.
pub fn take_activation_cookie(registry_name: &str) -> Option<u32> {
    let map = DEVICES
        .lock()
        .iter()
        .find(|m| m.registry_name == registry_name)
        .cloned()?;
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

/// Linux misc device 10:236; every command requires initial-namespace admin.
#[derive(Debug)]
pub struct Control;
impl FileOps for Control {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::InvalidData) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::InvalidData) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }
    fn rdev(&self) -> u64 {
        crate::devfs::linux_makedev(10, 236)
    }
    fn ino(&self) -> u64 {
        crate::devfs::char_device_inode(self.rdev())
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        ctx: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            if cmd & 0xffffff00 != 0xc138fd00 {
                return Err(FsError::Unsupported);
            }
            if !crate::caller_capable(21) {
                return Err(FsError::OperationNotPermitted);
            }
            let mut header = [0u8; HEADER];
            ctx.read(arg, &mut header)?;
            let requested_version = [u32_at(&header, 0), u32_at(&header, 4), u32_at(&header, 8)];
            for (i, v) in VERSION.iter().enumerate() {
                put32(&mut header, i * 4, *v);
            }
            ctx.write(arg, &header[..12])?;
            if requested_version[0] != 4 || requested_version[1] > VERSION[1] {
                return Err(FsError::InvalidData);
            }
            let size = u32_at(&header, 12) as usize;
            if !(HEADER..=MAX_REQUEST).contains(&size) {
                return Err(FsError::InvalidData);
            }
            let mut b = Zeroizing::new(vec![0u8; size]);
            b[..HEADER].copy_from_slice(&header);
            let flags = u32_at(&b, 28);
            let copied = ctx.read(arg + HEADER as u64, &mut b[HEADER..]);
            if flags & SECURE != 0 {
                let zero = [0u8; 4096];
                for offset in (0..size).step_by(zero.len()) {
                    ctx.write(arg + offset as u64, &zero[..zero.len().min(size - offset)])?;
                }
            }
            copied?;
            let _guard = CONTROL.lock().await;
            let result = dispatch(cmd as u8, &mut b, flags);
            let response_flags = u32_at(&b, 28) & !SECURE;
            put32(&mut b, 28, response_flags);
            // Dispatch never copies input target parameters to its response.
            // In particular failures still clear the secret-bearing tail.
            let output = u32_at(&b, 12) as usize;
            if result.is_err() {
                b[HEADER..].zeroize();
                put32(&mut b, 12, HEADER as u32);
            }
            ctx.write(arg, &b[..if result.is_ok() { output } else { HEADER }])?;
            result.map(|_| 0)
        })
    }
}
fn dispatch(cmd: u8, b: &mut [u8], flags: u32) -> Result<(), FsError> {
    // Capture TABLE_LOAD before wiping the output area. Other commands only
    // inspect fixed header fields or one bounded string.
    if cmd == 9 {
        let map = find(b)?;
        if map.live.active.lock().is_some() {
            return Err(FsError::Busy);
        }
        let table = load_table(&map, b, flags)?;
        map.metadata.lock().inactive = Some(table);
        b[HEADER..].zeroize();
        put32(b, 12, HEADER as u32);
        put32(b, 16, HEADER as u32);
        snapshot(&map, b, flags);
        return Ok(());
    }
    let rename = if cmd == 5 {
        let offset = u32_at(b, 16) as usize;
        if offset < HEADER {
            return Err(FsError::InvalidData);
        }
        Some(cstr(b.get(offset..).ok_or(FsError::InvalidData)?)?.to_string())
    } else {
        None
    };
    b[HEADER..].zeroize();
    put32(b, 12, HEADER as u32);
    put32(b, 16, HEADER as u32);
    put32(b, 28, flags & EXISTS);
    if flags & DEFERRED != 0 {
        return Err(FsError::Unsupported);
    }
    match cmd {
        0 => Ok(()),
        2 => {
            let maps = DEVICES.lock().clone();
            let mut body = Vec::new();
            for (i, map) in maps.iter().enumerate() {
                let md = map.metadata.lock();
                let start = body.len();
                let length = (12 + md.name.len() + 1 + 7) & !7;
                body.resize(start + length, 0);
                put64(&mut body, start, map.dev());
                if i + 1 < maps.len() {
                    put32(&mut body, start + 8, length as u32);
                }
                body[start + 12..start + 12 + md.name.len()].copy_from_slice(md.name.as_bytes());
            }
            if body.is_empty() {
                body.resize(16, 0);
            }
            append(b, &body);
            Ok(())
        }
        3 => {
            let name = cstr(&b[48..176])?.to_string();
            let uuid = cstr(&b[176..305])?.to_string();
            if !valid_name(&name) {
                return Err(FsError::InvalidData);
            }
            let persistent = (flags & PERSISTENT != 0).then(|| u64_at(b, 40));
            let map = publish(
                name,
                uuid,
                persistent,
                LiveDevice::default(),
                |name, live| {
                    narf_block::register_block_device(name, live);
                    Ok(())
                },
            )?;
            snapshot(&map, b, flags);
            crate::sysfs::refresh_block_devices();
            Ok(())
        }
        4 => {
            let map = find(b)?;
            // The registry and Mapping own two guard references; any more
            // hold an open file, mounted filesystem, or another mapping.
            if map.open_count() != 0 {
                return Err(FsError::Busy);
            }
            teardown(&map);
            Ok(())
        }
        5 => {
            let map = find(b)?;
            let rename = rename.ok_or(FsError::InvalidData)?;
            let uuid = flags & UUID_FLAG != 0;
            if rename.is_empty()
                || (!uuid
                    && (rename.contains('/') || matches!(rename.as_str(), "control" | "." | "..")))
            {
                return Err(FsError::InvalidData);
            }
            let maps = DEVICES.lock().clone();
            if rename.len() >= if uuid { 129 } else { 128 } {
                return Err(FsError::InvalidData);
            }
            if maps.iter().any(|m| {
                let md = m.metadata.lock();
                if uuid {
                    md.uuid == rename
                } else {
                    md.name == rename
                }
            }) {
                return Err(FsError::AlreadyExists);
            }
            {
                let mut md = map.metadata.lock();
                if uuid {
                    if !md.uuid.is_empty() {
                        return Err(FsError::InvalidData);
                    }
                    md.uuid = rename;
                } else {
                    md.name = rename;
                }
                md.event = md.event.wrapping_add(1);
            }
            if !uuid {
                forget_mapper_links(map.registry_name);
            }
            snapshot(&map, b, flags);
            crate::sysfs::refresh_block_devices();
            Ok(())
        }
        6 => {
            let map = find(b)?;
            if flags & SUSPENDED != 0 {
                if map.live.active.lock().is_some() {
                    // Live suspension is not implemented. A mapping something
                    // holds open (a mounted root) is in use; refusing it is
                    // EBUSY, as for removal, never a simulated freeze.
                    return Err(if map.open_count() != 0 {
                        FsError::Busy
                    } else {
                        FsError::Unsupported
                    });
                }
            } else {
                let table = { map.metadata.lock().inactive.take() };
                if let Some(table) = table {
                    if map.live.active.lock().is_some() {
                        return Err(FsError::Busy);
                    }
                    *map.live.active.lock() = Some(table);
                    let mut md = map.metadata.lock();
                    md.event = md.event.wrapping_add(1);
                }
            }
            snapshot(&map, b, flags);
            crate::sysfs::refresh_block_devices();
            Ok(())
        }
        7 => {
            let map = find(b)?;
            snapshot(&map, b, flags);
            Ok(())
        }
        10 => {
            let map = find(b)?;
            map.metadata.lock().inactive.take();
            snapshot(&map, b, flags);
            Ok(())
        }
        11 => {
            let map = find(b)?;
            let table = selected_table(&map, flags);
            snapshot(&map, b, flags);
            let mut body = vec![0u8; if table.is_some() { 16 } else { 8 }];
            if let Some(t) = table {
                put32(&mut body, 0, 1);
                put64(&mut body, 8, t.backing_dev);
            }
            append(b, &body);
            Ok(())
        }
        12 => {
            let map = find(b)?;
            let table = selected_table(&map, flags);
            snapshot(&map, b, flags);
            if let Some(table) = table {
                let text = if flags & STATUS_TABLE != 0 {
                    table.status.as_str()
                } else {
                    ""
                };
                let mut body = vec![0u8; (40 + text.len() + 1 + 7) & !7];
                put64(&mut body, 8, table.length);
                let len = body.len() as u32;
                put32(&mut body, 20, len);
                body[24..29].copy_from_slice(b"crypt");
                body[40..40 + text.len()].copy_from_slice(text.as_bytes());
                append(b, &body);
            }
            Ok(())
        }
        13 => {
            let mut body = [0u8; 24];
            put32(&mut body, 4, 1);
            put32(&mut body, 8, 17);
            body[16..21].copy_from_slice(b"crypt");
            append(b, &body);
            Ok(())
        }
        _ => Err(FsError::Unsupported),
    }
}

#[doc(hidden)]
pub(crate) fn __dispatch_for_test(cmd: u8, buffer: &mut [u8]) -> Result<(), FsError> {
    dispatch(cmd, buffer, u32_at(buffer, 28))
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
        out.extend(
            DEVICES
                .lock()
                .iter()
                .map(|m| (m.metadata.lock().name.clone(), FileType::Symlink)),
        );
        for entry in crate::devfs::dynamic_enumerate(&MAPPER_LINKS) {
            out.retain(|(name, _)| name != &entry.0);
            out.push(entry);
        }
        out.into_iter().skip(cursor).take(max).collect()
    }
}
