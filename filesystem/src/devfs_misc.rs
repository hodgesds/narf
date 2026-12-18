// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Miscellaneous `/dev` nodes: `/dev/full`, `/dev/btrfs-control`.
//!
//! Linux ref: `drivers/char/mem.c full_read` / `full_write`.
//!
//! ## `/dev/full`
//!
//! - `read()` fills the buffer with zeros (same behaviour as `/dev/zero`).
//! - `write()` always returns `FsError::NoSpace` (ENOSPC), signalling that
//!   the device has no room.
//!
//! This is useful for testing applications' error-handling paths: write to
//! `/dev/full` to simulate a disk-full condition without actually filling a
//! disk.
//!
//! ## Deferred
//!
//! - `/dev/loop0..7` — file-backed loopback block devices.  These require
//!   the `block/` loopback driver which is not yet implemented.
//! - `/dev/fuse` — userspace filesystem channel.  Requires the FUSE transport
//!   layer (`filesystem/src/fuse.rs` carries the protocol types but the
//!   channel device node is deferred until a full FUSE daemon is available).

use alloc::borrow::ToOwned;
use alloc::boxed::Box;

use crate::{FileOps, FileType, FsError, FsFuture, Mode, Stat};

/// `/dev/full` — read returns zeros; write returns ENOSPC.
///
/// Linux ref: `drivers/char/mem.c full_read` (returns zeros, like
///   `/dev/zero`) and `full_write` (returns -ENOSPC).
#[derive(Debug)]
pub struct DevFull;

impl FileOps for DevFull {
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let len = buf.len();
        for slot in buf.iter_mut() {
            *slot = 0;
        }
        Box::pin(async move { Ok(len) })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::NoSpace) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o666,
            },
            mtime_cycles: 0,
        }
    }

    fn rdev(&self) -> u64 {
        crate::devfs::linux_makedev(1, 7)
    }

    fn ino(&self) -> u64 {
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }
}

// ── /dev/btrfs-control ───────────────────────────────────────────────

/// `BTRFS_IOCTL_MAGIC`.
const BTRFS_IOCTL_MAGIC: u32 = 0x94;
/// `sizeof(struct btrfs_ioctl_vol_args)`: `__s64 fd; char name[4088]`.
const BTRFS_VOL_ARGS_SIZE: u32 = 4096;
const fn btrfs_ioc(dir: u32, nr: u32) -> u32 {
    (dir << 30) | (BTRFS_VOL_ARGS_SIZE << 16) | (BTRFS_IOCTL_MAGIC << 8) | nr
}
/// `BTRFS_IOC_SCAN_DEV` = `_IOW(0x94, 4, struct btrfs_ioctl_vol_args)`.
pub(crate) const BTRFS_IOC_SCAN_DEV: u32 = btrfs_ioc(1, 4);
/// `BTRFS_IOC_FORGET_DEV` = `_IOW(0x94, 5, ...)`.
pub(crate) const BTRFS_IOC_FORGET_DEV: u32 = btrfs_ioc(1, 5);
/// `BTRFS_IOC_DEVICES_READY` = `_IOR(0x94, 39, ...)`.
pub(crate) const BTRFS_IOC_DEVICES_READY: u32 = btrfs_ioc(2, 39);

/// Primary btrfs superblock offset, and the fields read from it.
const BTRFS_SUPER_OFFSET: u64 = 65536;
const BTRFS_SB_FSID: usize = 0x20;
const BTRFS_SB_MAGIC: usize = 0x40;
const BTRFS_SB_NUM_DEVICES: usize = 0x88;

/// `(fsid, num_devices)` from `dev`'s primary btrfs superblock.
fn btrfs_identity(dev: &dyn narf_block::BlockDeviceSync) -> Option<([u8; 16], u64)> {
    let lba = dev.lba_size() as u64;
    if lba == 0 || BTRFS_SUPER_OFFSET % lba != 0 || 4096 % lba != 0 {
        return None;
    }
    let first = BTRFS_SUPER_OFFSET / lba;
    let count = (4096 / lba) as u16;
    if first + u64::from(count) > dev.capacity() {
        return None;
    }
    let mut raw = alloc::vec![0u8; 4096];
    dev.read(first, count, &mut raw).ok()?;
    if raw.get(BTRFS_SB_MAGIC..BTRFS_SB_MAGIC + 8) != Some(b"_BHRfS_M".as_slice()) {
        return None;
    }
    let fsid: [u8; 16] = raw[BTRFS_SB_FSID..BTRFS_SB_FSID + 16].try_into().ok()?;
    let num = u64::from_le_bytes(
        raw[BTRFS_SB_NUM_DEVICES..BTRFS_SB_NUM_DEVICES + 8]
            .try_into()
            .ok()?,
    );
    Some((fsid, num))
}

/// `BTRFS_IOC_DEVICES_READY` for the device at `path`: `Ok(0)` when every
/// member of its filesystem is registered, `Ok(1)` when some are missing
/// (`btrfs_control_ioctl`: `ret = !(fs_devices->num_devices ==
/// fs_devices->total_devices)`), and an error for a path that is not a
/// registered btrfs member.
///
/// The device asked about is a member by construction: its own superblock
/// was just read. Only the *other* members are looked up, first by the
/// filesystem UUID the partition scan recorded (no I/O) and then by reading
/// their superblocks. Counting the asked-about device through a second read
/// made the answer depend on that read succeeding. When it failed (the root
/// is under heavy concurrent I/O while udev coldplugs), a single-device
/// root answered "not ready". udev then set `SYSTEMD_READY=0`, the
/// `/dev/disk/by-uuid/<fsid>` unit never appeared, and every fstab
/// subvolume mount timed out into emergency mode.
pub(crate) fn btrfs_devices_ready(path: &str) -> Result<u64, FsError> {
    let name = crate::fs_registry::block_source_name(path).ok_or(FsError::NotFound)?;
    let dev = narf_block::find_block_device(name).ok_or(FsError::NotFound)?;
    let Some((fsid, total)) = btrfs_identity(dev.as_ref()) else {
        // Logged: on a real machine this decides whether the root's
        // by-uuid device appears. udev treats the error as "no answer", which
        // leaves the device ready.
        let _ = core::fmt::Write::write_fmt(
            &mut narf_console::Writer,
            format_args!("btrfs-control: DEVICES_READY {name}: no readable btrfs superblock\n"),
        );
        return Err(FsError::InvalidData);
    };
    let total = total.max(1);
    if total == 1 {
        return Ok(0);
    }
    let fsid_text = narf_block::registry::format_uuid_bytes(&fsid);
    let others = narf_block::block_devices()
        .into_iter()
        .filter(|entry| entry.name != name)
        .filter(|entry| {
            entry
                .partition
                .as_ref()
                .is_some_and(|meta| meta.fs_uuid.eq_ignore_ascii_case(&fsid_text))
                || btrfs_identity(entry.dev.as_ref()).is_some_and(|(id, _)| id == fsid)
        })
        .count() as u64;
    let missing = 1 + others < total;
    if missing {
        let _ = core::fmt::Write::write_fmt(
            &mut narf_console::Writer,
            format_args!(
                "btrfs-control: DEVICES_READY {name}: {} of {total} member(s) present\n",
                1 + others
            ),
        );
    }
    Ok(u64::from(missing))
}

/// `/dev/btrfs-control` (misc 10:234), the btrfs device-scan channel.
///
/// systemd-udevd's `btrfs` builtin (`64-btrfs.rules`) asks it whether every
/// member of a btrfs filesystem is present. Without the node it records
/// `ID_BTRFS_READY=0` and `SYSTEMD_READY=0`, so the `/dev/disk/by-uuid/<fsid>`
/// device unit never appears and every fstab subvolume mount (the CachyOS
/// layout) times out into emergency mode. NARF assembles multi-device volumes
/// from the block registry at mount, so `SCAN_DEV` and `FORGET_DEV` have
/// nothing to record and succeed.
#[derive(Debug)]
pub struct DevBtrfsControl;

impl FileOps for DevBtrfsControl {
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
        crate::devfs::linux_makedev(10, 234)
    }

    fn ino(&self) -> u64 {
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn crate::IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            if !matches!(
                cmd,
                BTRFS_IOC_SCAN_DEV | BTRFS_IOC_FORGET_DEV | BTRFS_IOC_DEVICES_READY
            ) {
                return Err(FsError::Unsupported);
            }
            let mut args = alloc::vec![0u8; BTRFS_VOL_ARGS_SIZE as usize];
            context.read(arg, &mut args)?;
            let name = &args[8..];
            let len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
            let path = core::str::from_utf8(&name[..len]).map_err(|_| FsError::InvalidData)?;
            match cmd {
                BTRFS_IOC_DEVICES_READY => btrfs_devices_ready(path),
                // `FORGET_DEV` with an empty name forgets every unmounted
                // device; either way there is no scan cache to update.
                _ if path.is_empty() => Ok(0),
                _ => {
                    btrfs_devices_ready(path)?;
                    Ok(0)
                }
            }
        })
    }
}

// ── /dev/net/tun ─────────────────────────────────────────────────────
//
// Linux `drivers/net/tun.c`: open `/dev/net/tun` (misc 10:200),
// `ioctl(TUNSETIFF, &ifr)` attaches/creates the tun/tap device,
// then read/write move packets. The device state lives in
// `narf-net`; frame installs hooks so filesystem keeps no net
// dependency (same split as bonding_masters).

/// `tun_set_owner_group(name, owner, group)` hook signature.
pub type SetOwnerGroupFn = fn(&str, Option<u32>, Option<u32>) -> Result<(), i32>;

/// Hooks frame installs for `/dev/net/tun`.
#[derive(Debug)]
pub struct TunHooks {
    /// `tun_set_iff(name, flags) -> actual name or errno`.
    pub set_iff: fn(&str, u16) -> Result<alloc::string::String, i32>,
    /// `tun_read(name, buf) -> bytes or errno` (EAGAIN when empty).
    pub read: fn(&str, &mut [u8]) -> Result<usize, i32>,
    /// `tun_write(name, packet) -> bytes or errno`.
    pub write: fn(&str, &[u8]) -> Result<usize, i32>,
    /// `tun_set_persist(name, on)`.
    pub set_persist: fn(&str, bool) -> Result<(), i32>,
    /// `tun_set_owner_group(name, owner, group)`.
    pub set_owner_group: SetOwnerGroupFn,
    /// Readable check for poll.
    pub readable: fn(&str) -> bool,
}

static TUN_HOOKS: narf_lib::sync::IrqSafeSpinLock<Option<TunHooks>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Install the tun hooks (frame, at boot).
pub fn install_tun_hooks(hooks: TunHooks) {
    *TUN_HOOKS.lock() = Some(hooks);
}

fn errno_to_fs(errno: i32) -> FsError {
    match errno {
        11 => FsError::WouldBlock,
        19 => FsError::NoDevice,
        17 => FsError::AlreadyExists,
        16 => FsError::Busy,
        95 => FsError::Unsupported,
        90 => FsError::FileTooLarge,
        _ => FsError::InvalidData,
    }
}

/// `/dev/net` directory (`tun` node inside).
#[derive(Debug)]
pub struct DevNetDir;

impl crate::DirOps for DevNetDir {
    fn lookup(&self, name: &str) -> Option<alloc::sync::Arc<dyn FileOps>> {
        (name == "tun").then(|| {
            alloc::sync::Arc::new(DevTun {
                attached: narf_lib::sync::IrqSafeSpinLock::new(None),
            }) as alloc::sync::Arc<dyn FileOps>
        })
    }
    fn iter<'a>(&'a self) -> alloc::boxed::Box<dyn Iterator<Item = crate::DirEntry> + 'a> {
        alloc::boxed::Box::new(core::iter::once(crate::DirEntry {
            name: alloc::borrow::Cow::Borrowed("tun"),
            file_type: FileType::Special,
        }))
    }
}

/// One open `/dev/net/tun` file.
pub struct DevTun {
    attached: narf_lib::sync::IrqSafeSpinLock<Option<alloc::string::String>>,
}

impl core::fmt::Debug for DevTun {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DevTun").finish_non_exhaustive()
    }
}

const TUNSETIFF: u32 = 0x4004_54ca;
const TUNSETPERSIST: u32 = 0x4004_54cb;
const TUNSETOWNER: u32 = 0x4004_54cc;
const TUNSETGROUP: u32 = 0x4004_54ce;
const TUNGETIFF: u32 = 0x8004_54d2;

impl FileOps for DevTun {
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let name = self.attached.lock().clone().ok_or(FsError::InvalidData)?;
            let hooks = TUN_HOOKS.lock();
            let hooks = hooks.as_ref().ok_or(FsError::NoDevice)?;
            (hooks.read)(&name, buf).map_err(errno_to_fs)
        })
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let name = self.attached.lock().clone().ok_or(FsError::InvalidData)?;
            let hooks = TUN_HOOKS.lock();
            let hooks = hooks.as_ref().ok_or(FsError::NoDevice)?;
            (hooks.write)(&name, buf).map_err(errno_to_fs)
        })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o666,
            },
            mtime_cycles: 0,
        }
    }

    fn rdev(&self) -> u64 {
        crate::devfs::linux_makedev(10, 200)
    }

    fn ino(&self) -> u64 {
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }

    fn poll_readiness(&self) -> u32 {
        // POLLIN when a packet is queued, POLLOUT always.
        let readable = self.attached.lock().as_ref().is_some_and(|name| {
            TUN_HOOKS
                .lock()
                .as_ref()
                .is_some_and(|hooks| (hooks.readable)(name))
        });
        if readable {
            0x1 | 0x4
        } else {
            0x4
        }
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn crate::IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            match cmd {
                TUNSETIFF | TUNGETIFF => {
                    // struct ifreq: char name[16]; short flags; ...
                    let mut ifr = [0u8; 40];
                    context.read(arg, &mut ifr)?;
                    if cmd == TUNGETIFF {
                        let name = self.attached.lock().clone().ok_or(FsError::InvalidData)?;
                        ifr[..16].fill(0);
                        ifr[..name.len().min(15)].copy_from_slice(name.as_bytes());
                        context.write(arg, &ifr)?;
                        return Ok(0);
                    }
                    let len = ifr[..16].iter().position(|b| *b == 0).unwrap_or(16);
                    let template =
                        core::str::from_utf8(&ifr[..len]).map_err(|_| FsError::InvalidData)?;
                    let flags = u16::from_ne_bytes([ifr[16], ifr[17]]);
                    let actual = {
                        let hooks = TUN_HOOKS.lock();
                        let hooks = hooks.as_ref().ok_or(FsError::NoDevice)?;
                        (hooks.set_iff)(template, flags).map_err(errno_to_fs)?
                    };
                    ifr[..16].fill(0);
                    ifr[..actual.len().min(15)].copy_from_slice(actual.as_bytes());
                    context.write(arg, &ifr)?;
                    *self.attached.lock() = Some(actual);
                    Ok(0)
                }
                TUNSETPERSIST | TUNSETOWNER | TUNSETGROUP => {
                    let name = self.attached.lock().clone().ok_or(FsError::InvalidData)?;
                    let hooks = TUN_HOOKS.lock();
                    let hooks = hooks.as_ref().ok_or(FsError::NoDevice)?;
                    match cmd {
                        TUNSETPERSIST => {
                            (hooks.set_persist)(&name, arg != 0).map_err(errno_to_fs)?
                        }
                        TUNSETOWNER => (hooks.set_owner_group)(&name, Some(arg as u32), None)
                            .map_err(errno_to_fs)?,
                        _ => (hooks.set_owner_group)(&name, None, Some(arg as u32))
                            .map_err(errno_to_fs)?,
                    }
                    Ok(0)
                }
                _ => Err(FsError::Unsupported),
            }
        })
    }
}

// ── /dev/vhost-net, /dev/vhost-vsock, /dev/vhost-scsi ───────────────
//
// Linux `drivers/vhost/`: open creates a per-open vhost device,
// ioctls (VHOST_SET_OWNER, SET_MEM_TABLE, SET_VRING_*) configure
// it. State lives in `narf-drivers-virtio`; frame installs hooks.

/// Hooks frame installs for the vhost chardevs. `kind`: 0=net,
/// 1=vsock, 2=scsi. `open` returns an opaque handle; `ioctl`
/// receives the raw argument word plus, for SET_MEM_TABLE, the
/// region bytes read from userspace.
#[derive(Debug)]
pub struct VhostHooks {
    pub open: fn(u32) -> u64,
    pub close: fn(u64),
    pub ioctl: fn(u64, u32, u64, &[u8]) -> Result<u64, i32>,
}

static VHOST_HOOKS: narf_lib::sync::IrqSafeSpinLock<Option<VhostHooks>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Install the vhost hooks (frame, at boot).
pub fn install_vhost_hooks(hooks: VhostHooks) {
    *VHOST_HOOKS.lock() = Some(hooks);
}

/// One open `/dev/vhost-*` file.
pub struct DevVhost {
    kind: u32,
    handle: narf_lib::sync::IrqSafeSpinLock<Option<u64>>,
}

impl DevVhost {
    pub fn new(kind: u32) -> Self {
        Self {
            kind,
            handle: narf_lib::sync::IrqSafeSpinLock::new(None),
        }
    }

    fn ensure_open(&self) -> Result<u64, FsError> {
        let mut guard = self.handle.lock();
        if let Some(handle) = *guard {
            return Ok(handle);
        }
        let hooks = VHOST_HOOKS.lock();
        let hooks = hooks.as_ref().ok_or(FsError::NoDevice)?;
        let handle = (hooks.open)(self.kind);
        *guard = Some(handle);
        Ok(handle)
    }
}

impl core::fmt::Debug for DevVhost {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DevVhost")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Drop for DevVhost {
    fn drop(&mut self) {
        if let Some(handle) = *self.handle.lock() {
            if let Some(hooks) = VHOST_HOOKS.lock().as_ref() {
                (hooks.close)(handle);
            }
        }
    }
}

const VHOST_SET_MEM_TABLE: u32 = 0x4008_af05;

impl FileOps for DevVhost {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::Unsupported) })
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
        // misc minors: vhost-net 238, vhost-vsock 241, vhost-scsi 242.
        let minor = match self.kind {
            1 => 241,
            2 => 242,
            _ => 238,
        };
        crate::devfs::linux_makedev(10, minor)
    }

    fn ino(&self) -> u64 {
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn crate::IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            let handle = self.ensure_open()?;
            // For pointer-argument ioctls, fetch the fixed-size
            // struct (or the mem table header + regions) and pass
            // the bytes through; scalar ioctls pass arg directly.
            let mut bytes = alloc::vec![0u8; 64];
            let payload: &[u8] = if cmd == VHOST_SET_MEM_TABLE {
                let mut header = [0u8; 8];
                context.read(arg, &mut header)?;
                let nregions = u32::from_ne_bytes(header[..4].try_into().unwrap()) as usize;
                if nregions > 509 {
                    return Err(FsError::InvalidData);
                }
                bytes.resize(8 + nregions * 32, 0);
                context.read(arg, &mut bytes)?;
                &bytes
            } else if cmd & 0xc000_0000 != 0 {
                // _IOR/_IOW with size in bits 16..30.
                let size = ((cmd >> 16) & 0x3fff) as usize;
                if size > 0 && size <= 64 {
                    context.read(arg, &mut bytes[..size])?;
                    &bytes[..size]
                } else {
                    &[]
                }
            } else {
                &[]
            };
            let result = {
                let hooks = VHOST_HOOKS.lock();
                let hooks = hooks.as_ref().ok_or(FsError::NoDevice)?;
                (hooks.ioctl)(handle, cmd, arg, payload)
            };
            match result {
                Ok(value) => {
                    // _IOR: write the result struct back when the
                    // payload buffer was used for output.
                    if cmd & 0x8000_0000 != 0 && !payload.is_empty() {
                        let mut out = payload.to_vec();
                        if out.len() >= 8 {
                            out[..8].copy_from_slice(&value.to_ne_bytes());
                        }
                        context.write(arg, &out)?;
                    }
                    Ok(0)
                }
                Err(errno) => Err(match errno {
                    16 => FsError::Busy,
                    19 => FsError::NoDevice,
                    95 => FsError::Unsupported,
                    _ => FsError::InvalidData,
                }),
            }
        })
    }
}
