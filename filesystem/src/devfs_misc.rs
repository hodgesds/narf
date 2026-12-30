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
//! Loop devices (`/dev/loop-control`, `/dev/loop<N>`) live in
//! `devfs_loop`.
//!
//! ## Deferred
//!
//! - `/dev/fuse` — userspace filesystem channel.  Requires the FUSE transport
//!   layer (`filesystem/src/fuse.rs` carries the protocol types but the
//!   channel device node is deferred until a full FUSE daemon is available).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU16, Ordering};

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

    /// Explicit FRAME declaration: filesystem control state is shared FRAME state. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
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

/// `tun_set_ebpf(id, steering, program)` hook signature: `program` is the file
/// that the fd names, which may be no program (-EINVAL).
pub type TunSetEbpfFn = fn(u64, bool, Option<alloc::sync::Arc<dyn FileOps>>) -> Result<(), i32>;

/// `tun_set_owner_group(id, owner, group)` hook signature.
pub type SetOwnerGroupFn = fn(u64, Option<u32>, Option<u32>) -> Result<(), i32>;

/// The caller of a `TUNSETIFF`, whose rights the tun device core checks.
pub struct TunIffCaller<'a> {
    /// Network namespace the file was opened in.
    pub net_ns_id: u64,
    /// `ns_capable(net->user_ns, CAP_NET_ADMIN)` for that namespace.
    pub net_admin: bool,
    /// `capable(CAP_NET_ADMIN)`.
    pub init_net_admin: bool,
    /// `cred->euid`.
    pub euid: u32,
    /// `in_egroup_p`.
    pub in_egroup: &'a dyn Fn(u32) -> bool,
    /// The number that `TUNSETIFINDEX` asked for the device, 0 for any.
    pub ifindex: u32,
    /// Who gets a signal for the file (`tfile->fasync`): it is told `POLL_IN` of
    /// each packet and `POLL_OUT` of room to write.
    pub fasync: Option<&'a alloc::sync::Arc<narf_lib::readiness::Readiness>>,
}

impl core::fmt::Debug for TunIffCaller<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TunIffCaller")
            .field("net_ns_id", &self.net_ns_id)
            .field("net_admin", &self.net_admin)
            .field("init_net_admin", &self.init_net_admin)
            .field("euid", &self.euid)
            .field("ifindex", &self.ifindex)
            .finish_non_exhaustive()
    }
}

/// `tun_set_iff(name, flags, caller)` hook signature: the id the file is
/// attached to the device by, and the device's name.
pub type TunSetIffFn =
    fn(&str, u16, &TunIffCaller<'_>) -> Result<(u64, alloc::string::String), i32>;

/// `TUNATTACHFILTER`: the file's id, the `struct sock_fprog` and the
/// instructions that it names.
pub type TunAttachFilterFn = fn(u64, [u8; 16], &[u8]) -> Result<(), i32>;

/// A packet for its reader: `zeros` bytes of nothing, the end of a long virtio
/// header, stand after the first `at` of `bytes`.
#[derive(Debug, Default)]
pub struct TunMessage {
    pub bytes: alloc::vec::Vec<u8>,
    pub at: usize,
    pub zeros: usize,
}

/// `tun_write_parts(id, layout, packet, parts)` hook signature: `packet` came in
/// buffers of the lengths `parts`, and is without the bytes that `layout`
/// names. ESTALE (116) if the layout is another by now.
pub type TunWriteFn = fn(u64, (usize, usize), &[u8], &[usize]) -> Result<usize, i32>;

/// Hooks frame installs for `/dev/net/tun`. The functions but `set_iff` take
/// the id `set_iff` returned, which is that of the attached file.
#[derive(Clone, Copy, Debug)]
pub struct TunHooks {
    /// Create or attach to a device.
    pub set_iff: TunSetIffFn,
    /// The attached file is closed.
    pub detach: fn(u64),
    /// The name that the device has now; `None` when it is gone.
    pub name: fn(u64) -> Option<alloc::string::String>,
    /// The `ifr_flags` of `TUNGETIFF`.
    pub flags: fn(u64) -> Option<u16>,
    /// What `TUNGETFEATURES` answers.
    pub features: u32,
    /// `TUNSETTXFILTER` with `struct tun_filter`'s flags and addresses.
    pub set_tx_filter: fn(u64, u16, &[u8]) -> Result<u64, i32>,
    /// `TUNATTACHFILTER` with the `struct sock_fprog` and the instructions
    /// that it names.
    pub attach_filter: TunAttachFilterFn,
    /// `TUNDETACHFILTER`.
    pub detach_filter: fn(u64) -> Result<(), i32>,
    /// `TUNGETFILTER`.
    pub get_filter: fn(u64) -> Result<[u8; 16], i32>,
    /// `TUNSETSTEERINGEBPF` and `TUNSETFILTEREBPF`.
    pub set_ebpf: TunSetEbpfFn,
    /// The next packet for the file, as a buffer of so many bytes gets it, in
    /// shared memory (EAGAIN when there is none).
    pub read: fn(u64, usize) -> Result<TunMessage, i32>,
    /// Where in what the file writes the bytes start that mean nothing, the end
    /// of a long virtio header, and how many there are.
    pub write_layout: fn(u64) -> Result<(usize, usize), i32>,
    /// Take a packet.
    pub write: TunWriteFn,
    /// No packet is longer than this with what stands before it, but for the
    /// bytes that mean nothing.
    pub max_write: usize,
    /// `tun_set_persist(id, on)`.
    pub set_persist: fn(u64, bool) -> Result<(), i32>,
    /// `tun_set_owner_group(id, owner, group)`.
    pub set_owner_group: SetOwnerGroupFn,
    /// Whether the file can be read and written; `None` when its device is
    /// gone.
    pub poll: fn(u64) -> Option<(bool, bool)>,
    /// `TUNSETQUEUE` with its `ifr_flags`.
    pub set_queue: fn(u64, u16) -> Result<(), i32>,
    /// `TUNSETCARRIER`.
    pub set_carrier: fn(u64, bool) -> Result<(), i32>,
    /// `TUNSETOFFLOAD` with its `TUN_F_*`.
    pub set_offload: fn(u64, u64) -> Result<(), i32>,
    /// `TUNGETVNETHDRSZ`, `TUNGETVNETLE` or `TUNGETVNETBE`, by the number of
    /// the request.
    pub get_vnet: fn(u64, u64) -> Result<i32, i32>,
    /// `TUNSETVNETHDRSZ`, `TUNSETVNETLE` or `TUNSETVNETBE`.
    pub set_vnet: fn(u64, u64, i32) -> Result<(), i32>,
    /// `TUNSETLINK`.
    pub set_link: fn(u64, u64) -> Result<(), i32>,
    /// `TUNSETDEBUG`.
    pub set_debug: fn(u64, u32) -> Result<(), i32>,
    /// `TUNGETSNDBUF` and `TUNSETSNDBUF`.
    pub get_sndbuf: fn(u64) -> Result<i32, i32>,
    pub set_sndbuf: fn(u64, i32) -> Result<(), i32>,
    /// `SIOCGIFHWADDR` and `SIOCSIFHWADDR`, with a `struct sockaddr`.
    pub get_hwaddr: fn(u64) -> Result<[u8; 16], i32>,
    pub set_hwaddr: fn(u64, [u8; 16]) -> Result<(), i32>,
    /// The network namespace that the device is in now.
    pub net_ns: fn(u64) -> Result<u64, i32>,
}

static TUN_HOOKS: narf_lib::sync::IrqSafeSpinLock<Option<TunHooks>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Install the tun hooks (frame, at boot).
pub fn install_tun_hooks(hooks: TunHooks) {
    *TUN_HOOKS.lock() = Some(hooks);
}

/// The hooks, copied out so none runs with their lock held.
fn tun_hooks() -> Result<TunHooks, FsError> {
    let hooks = *TUN_HOOKS.lock();
    hooks.ok_or(FsError::NoDevice)
}

fn errno_to_fs(errno: i32) -> FsError {
    match errno {
        1 => FsError::OperationNotPermitted,
        5 => FsError::Io(narf_block::BlockError::IOError),
        7 => FsError::ArgumentListTooLong,
        11 => FsError::WouldBlock,
        12 => FsError::OutOfMemory,
        14 => FsError::BadAddress,
        19 => FsError::NoDevice,
        17 => FsError::AlreadyExists,
        16 => FsError::Busy,
        77 => FsError::BadFileState,
        90 => FsError::MessageTooLong,
        95 => FsError::OperationNotSupported,
        99 => FsError::AddressNotAvailable,
        _ => FsError::InvalidData,
    }
}

/// `/dev/net` directory (`tun` node inside).
#[derive(Debug)]
pub struct DevNetDir;

impl crate::DirOps for DevNetDir {
    fn lookup(&self, name: &str) -> Option<alloc::sync::Arc<dyn FileOps>> {
        (name == "tun")
            .then(|| alloc::sync::Arc::new(DevTun::new(None)) as alloc::sync::Arc<dyn FileOps>)
    }
    fn iter<'a>(&'a self) -> alloc::boxed::Box<dyn Iterator<Item = crate::DirEntry> + 'a> {
        alloc::boxed::Box::new(core::iter::once(crate::DirEntry {
            name: alloc::borrow::Cow::Borrowed("tun"),
            file_type: FileType::Special,
        }))
    }
}

/// The `/dev/net/tun` node, and what each open of it makes (`struct
/// tun_file`).
pub struct DevTun {
    /// The network namespace of the task that opened the file
    /// (`sock_net(&tfile->sk)`), which its devices belong to. The file keeps
    /// it. `None` for the node, which no one has opened.
    net: Option<alloc::sync::Arc<dyn crate::NetNs>>,
    /// The id of the device `TUNSETIFF` attached the file to.
    attached: narf_lib::sync::IrqSafeSpinLock<Option<u64>>,
    /// `tfile->ifindex`: the number that `TUNSETIFINDEX` asked for.
    ifindex: core::sync::atomic::AtomicU32,
    /// `tfile->fasync`. Nothing else waits on it: `poll` asks the device.
    fasync: alloc::sync::Arc<narf_lib::readiness::Readiness>,
}

impl DevTun {
    fn new(net: Option<alloc::sync::Arc<dyn crate::NetNs>>) -> Self {
        Self {
            net,
            attached: narf_lib::sync::IrqSafeSpinLock::new(None),
            ifindex: core::sync::atomic::AtomicU32::new(0),
            fasync: narf_lib::sync::shared_arc(narf_lib::readiness::Readiness::new(0)),
        }
    }

    /// The id of the file on a device that is no more, or none at all. -EEXIST
    /// with one: a file has one device in its life, or as many as were deleted
    /// under it.
    fn without_device(&self) -> Result<Option<u64>, FsError> {
        let attached = *self.attached.lock();
        let hooks = tun_hooks()?;
        if attached.is_some_and(|id| (hooks.flags)(id).is_some()) {
            return Err(FsError::AlreadyExists);
        }
        Ok(attached)
    }

    /// The id of the file on its device; -EBADFD without one.
    fn device(&self) -> Result<u64, FsError> {
        let attached = *self.attached.lock();
        attached.ok_or(FsError::BadFileState)
    }

    /// The id of the file on a tap; -EINVAL on a tun device, which has no
    /// filter by address or classic program.
    fn tap(&self) -> Result<u64, FsError> {
        const IFF_TAP: u16 = 0x0002;
        let id = self.device()?;
        let flags = (tun_hooks()?.flags)(id).ok_or(FsError::BadFileState)?;
        if flags & IFF_TAP == 0 {
            return Err(FsError::InvalidData);
        }
        Ok(id)
    }

    /// `update_filter`'s copy of `struct tun_filter`.
    fn set_tx_filter(&self, arg: u64, context: &dyn crate::IoctlContext) -> Result<u64, FsError> {
        let id = self.tap()?;
        let mut head = [0u8; 4];
        context.read(arg, &mut head)?;
        let flags = u16::from_ne_bytes([head[0], head[1]]);
        let count = u16::from_ne_bytes([head[2], head[3]]);
        let mut addrs = alloc::vec![0u8; usize::from(count) * 6];
        if count != 0 {
            context.read(user_offset(arg, 4)?, &mut addrs)?;
        }
        (tun_hooks()?.set_tx_filter)(id, flags, &addrs).map_err(errno_to_fs)
    }

    /// `tun_attach_filter`, with `bpf_check_basics_ok` of
    /// `bpf_prog_create_from_user`.
    fn attach_filter(&self, arg: u64, context: &dyn crate::IoctlContext) -> Result<u64, FsError> {
        const BPF_MAXINSNS: usize = 4096;
        let id = self.tap()?;
        let mut fprog = [0u8; 16];
        context.read(arg, &mut fprog)?;
        let len = usize::from(u16::from_ne_bytes([fprog[0], fprog[1]]));
        let filter = u64::from_ne_bytes([
            fprog[8], fprog[9], fprog[10], fprog[11], fprog[12], fprog[13], fprog[14], fprog[15],
        ]);
        if filter == 0 || len == 0 || len > BPF_MAXINSNS {
            return Err(FsError::InvalidData);
        }
        let mut insns = alloc::vec![0u8; len * 8];
        context.read(filter, &mut insns)?;
        (tun_hooks()?.attach_filter)(id, fprog, &insns).map_err(errno_to_fs)?;
        Ok(0)
    }

    /// `tun_set_ebpf`: the fd at `arg`, or -1 to take the program away.
    fn set_ebpf(
        &self,
        steering: bool,
        arg: u64,
        context: &dyn crate::IoctlContext,
    ) -> Result<u64, FsError> {
        let id = self.device()?;
        let mut fd = [0u8; 4];
        context.read(arg, &mut fd)?;
        let program = match i32::from_ne_bytes(fd) {
            -1 => None,
            fd => Some(context.file(fd)?),
        };
        (tun_hooks()?.set_ebpf)(id, steering, program).map_err(errno_to_fs)?;
        Ok(0)
    }

    /// `TUNSETIFF`, with the ifreq it reports back.
    fn set_iff(
        &self,
        ifr: &mut [u8; 40],
        context: &dyn crate::IoctlContext,
    ) -> Result<(), FsError> {
        const CAP_NET_ADMIN: u32 = 12;
        let before = self.without_device()?;
        let net = self.net.as_ref().ok_or(FsError::NoDevice)?;
        // `ifr.ifr_name[IFNAMSIZ-1] = '\0'`.
        let len = ifr[..15].iter().position(|b| *b == 0).unwrap_or(15);
        let flags = u16::from_ne_bytes([ifr[16], ifr[17]]);
        let hooks = tun_hooks()?;
        let (id, name) = {
            let template = core::str::from_utf8(&ifr[..len]).map_err(|_| FsError::InvalidData)?;
            let caller = TunIffCaller {
                net_ns_id: net.id(),
                net_admin: net.capable(CAP_NET_ADMIN),
                init_net_admin: context.capable(CAP_NET_ADMIN),
                euid: context.euid().ok_or(FsError::OperationNotPermitted)?,
                in_egroup: &|gid| context.in_egroup(gid),
                ifindex: self.ifindex.load(core::sync::atomic::Ordering::Relaxed),
                fasync: Some(&self.fasync),
            };
            (hooks.set_iff)(template, flags, &caller).map_err(errno_to_fs)?
        };
        put_ifr_name(ifr, &name);
        let taken = {
            let mut attached = self.attached.lock();
            let taken = *attached != before;
            if !taken {
                *attached = Some(id);
            }
            taken
        };
        if taken {
            // Another thread's TUNSETIFF on this file came first.
            (hooks.detach)(id);
            return Err(FsError::AlreadyExists);
        }
        Ok(())
    }
}

/// `get_user` of an `int`.
fn read_int(arg: u64, context: &dyn crate::IoctlContext) -> Result<i32, FsError> {
    let mut value = [0u8; 4];
    context.read(arg, &mut value)?;
    Ok(i32::from_ne_bytes(value))
}

/// The user address `offset` bytes after `arg`.
fn user_offset(arg: u64, offset: u64) -> Result<u64, FsError> {
    arg.checked_add(offset).ok_or(FsError::BadAddress)
}

/// `strcpy(ifr->ifr_name, tun->dev->name)`, NUL-padded to `IFNAMSIZ`.
fn put_ifr_name(ifr: &mut [u8; 40], name: &str) {
    let len = name.len().min(15);
    ifr[..16].fill(0);
    ifr[..len].copy_from_slice(&name.as_bytes()[..len]);
}

impl Drop for DevTun {
    /// `tun_chr_close`.
    fn drop(&mut self) {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
        let attached = self.attached.lock().take();
        if let (Some(id), Ok(hooks)) = (attached, tun_hooks()) {
            (hooks.detach)(id);
        }
    }
}

/// `open_related_ns` for the network namespace `net`, for whom it is there to
/// administer.
fn open_net_ns(net: &dyn crate::NetNs, context: &dyn crate::IoctlContext) -> Result<u64, FsError> {
    const CAP_NET_ADMIN: u32 = 12;
    if !net.capable(CAP_NET_ADMIN) {
        return Err(FsError::OperationNotPermitted);
    }
    context.install_net_ns(net.id()).map(|fd| fd as u64)
}

impl core::fmt::Debug for DevTun {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DevTun").finish_non_exhaustive()
    }
}

const TUNSETNOCSUM: u32 = 0x4004_54c8;
const TUNSETDEBUG: u32 = 0x4004_54c9;
const TUNSETIFF: u32 = 0x4004_54ca;
const TUNSETPERSIST: u32 = 0x4004_54cb;
const TUNSETOWNER: u32 = 0x4004_54cc;
const TUNSETLINK: u32 = 0x4004_54cd;
const TUNSETGROUP: u32 = 0x4004_54ce;
const TUNGETFEATURES: u32 = 0x8004_54cf;
const TUNSETOFFLOAD: u32 = 0x4004_54d0;
const TUNSETTXFILTER: u32 = 0x4004_54d1;
const TUNGETIFF: u32 = 0x8004_54d2;
const TUNGETSNDBUF: u32 = 0x8004_54d3;
const TUNSETSNDBUF: u32 = 0x4004_54d4;
const TUNATTACHFILTER: u32 = 0x4010_54d5;
const TUNDETACHFILTER: u32 = 0x4010_54d6;
const TUNGETVNETHDRSZ: u32 = 0x8004_54d7;
const TUNSETVNETHDRSZ: u32 = 0x4004_54d8;
const TUNSETQUEUE: u32 = 0x4004_54d9;
const TUNSETIFINDEX: u32 = 0x4004_54da;
const TUNGETFILTER: u32 = 0x8010_54db;
const TUNSETVNETLE: u32 = 0x4004_54dc;
const TUNGETVNETLE: u32 = 0x8004_54dd;
const TUNSETVNETBE: u32 = 0x4004_54de;
const TUNGETVNETBE: u32 = 0x8004_54df;
const TUNSETSTEERINGEBPF: u32 = 0x8004_54e0;
const TUNSETFILTEREBPF: u32 = 0x8004_54e1;
const TUNSETCARRIER: u32 = 0x4004_54e2;
const TUNGETDEVNETNS: u32 = 0x54e3;
const SIOCSIFHWADDR: u32 = 0x8924;
const SIOCGIFHWADDR: u32 = 0x8927;
const SIOCGSKNS: u32 = 0x894c;

/// Every read and write is one packet. The device core runs in the network
/// drivers' domain; the caller's memory is copied outside of it.
impl crate::MessageOps for DevTun {
    fn read_message(
        &self,
        max: usize,
        copy: &mut crate::MessageCopy<'_>,
    ) -> Result<usize, FsError> {
        const ZEROS: [u8; 256] = [0; 256];
        let TunMessage { bytes, at, zeros } = {
            let _instance_scope =
                crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
            let id = self.device()?;
            (tun_hooks()?.read)(id, max).map_err(errno_to_fs)?
        };
        let (head, rest) = bytes.split_at(at);
        if !head.is_empty() {
            copy(0, head)?;
        }
        let mut done = 0;
        while done < zeros {
            let part = (zeros - done).min(ZEROS.len());
            copy(at + done, &ZEROS[..part])?;
            done += part;
        }
        if !rest.is_empty() {
            copy(at + zeros, rest)?;
        }
        Ok(bytes.len() + zeros)
    }

    fn write_message(
        &self,
        len: usize,
        fetch: &mut crate::MessageFetch<'_>,
    ) -> Result<usize, FsError> {
        self.write_message_parts(&[len], fetch)
    }

    fn write_message_parts(
        &self,
        parts: &[usize],
        fetch: &mut crate::MessageFetch<'_>,
    ) -> Result<usize, FsError> {
        const ESTALE: i32 = 116;
        let len: usize = parts.iter().sum();
        loop {
            let (id, hooks, layout) = {
                let _instance_scope =
                    crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
                let (id, hooks) = (self.device()?, tun_hooks()?);
                let layout = (hooks.write_layout)(id).map_err(errno_to_fs)?;
                (id, hooks, layout)
            };
            // The bytes that mean nothing are not even read.
            let start = layout.0.min(len);
            let end = start.saturating_add(layout.1).min(len);
            let known = len - (end - start);
            if known > hooks.max_write {
                return Err(FsError::MessageTooLong);
            }
            let mut packet = alloc::vec![0u8; known];
            let (head, rest) = packet.split_at_mut(start);
            if !head.is_empty() {
                fetch(0, head)?;
            }
            if !rest.is_empty() {
                fetch(end, rest)?;
            }
            let _instance_scope =
                crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
            match (hooks.write)(id, layout, &packet, parts) {
                // `TUNSETVNETHDRSZ` came in between.
                Err(ESTALE) => {}
                written => return written.map_err(errno_to_fs),
            }
        }
    }
}

impl FileOps for DevTun {
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            crate::MessageOps::read_message(self, buf.len(), &mut |at, part| {
                buf[at..at + part.len()].copy_from_slice(part);
                Ok(())
            })
        })
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            crate::MessageOps::write_message(self, buf.len(), &mut |at, part| {
                part.copy_from_slice(&buf[at..at + part.len()]);
                Ok(())
            })
        })
    }

    fn message_ops(&self) -> Option<&dyn crate::MessageOps> {
        Some(self)
    }

    /// `tun_chr_open`: a file of its own, in the opener's network namespace.
    fn open_with(
        &self,
        _flags: u32,
        context: &dyn crate::IoctlContext,
    ) -> Result<Option<alloc::sync::Arc<dyn FileOps>>, FsError> {
        Ok(Some(alloc::sync::Arc::new(DevTun::new(context.net_ns()))))
    }

    fn stat(&self) -> Stat {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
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
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
        crate::devfs::linux_makedev(10, 200)
    }

    fn ino(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }

    fn poll_readiness(&self) -> u32 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
        let state = match (self.device(), tun_hooks()) {
            (Ok(id), Ok(hooks)) => (hooks.poll)(id),
            _ => None,
        };
        let Some((readable, writable)) = state else {
            return crate::POLL_ERR;
        };
        let mut ready = 0;
        if readable {
            ready |= crate::POLL_IN | crate::POLL_RDNORM;
        }
        if writable {
            ready |= crate::POLL_OUT | crate::POLL_WRNORM;
        }
        ready
    }

    /// `tun_chr_fasync`: `O_ASYNC` joins the list of the file.
    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        crate::is_fasync_waiter_id(id).then(|| self.fasync.arm_persistent(id, interest, waker))
    }

    fn disarm_readiness(&self, id: u64) -> bool {
        let listed = crate::is_fasync_waiter_id(id);
        if listed {
            self.fasync.disarm(id);
        }
        listed
    }

    fn fasync_sets_owner(&self) -> bool {
        true
    }

    /// `tun_chr_show_fdinfo`.
    fn show_fdinfo(&self, out: &mut alloc::string::String) {
        let attached = *self.attached.lock();
        let hooks = tun_hooks().ok();
        let name = attached.zip(hooks).and_then(|(id, hooks)| (hooks.name)(id));
        out.push_str("iff:\t");
        out.push_str(name.as_deref().unwrap_or(""));
        out.push('\n');
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_0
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
                        let id = self.device()?;
                        let hooks = tun_hooks()?;
                        let name = (hooks.name)(id).ok_or(FsError::BadFileState)?;
                        let flags = (hooks.flags)(id).ok_or(FsError::BadFileState)?;
                        put_ifr_name(&mut ifr, &name);
                        ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
                    } else {
                        self.set_iff(&mut ifr, context)?;
                    }
                    context.write(arg, &ifr)?;
                    Ok(0)
                }
                TUNGETFEATURES => {
                    context.write(arg, &tun_hooks()?.features.to_ne_bytes())?;
                    Ok(0)
                }
                TUNSETTXFILTER => self.set_tx_filter(arg, context),
                TUNATTACHFILTER => self.attach_filter(arg, context),
                TUNDETACHFILTER => {
                    let id = self.tap()?;
                    (tun_hooks()?.detach_filter)(id).map_err(errno_to_fs)?;
                    Ok(0)
                }
                TUNGETFILTER => {
                    let id = self.tap()?;
                    let fprog = (tun_hooks()?.get_filter)(id).map_err(errno_to_fs)?;
                    context.write(arg, &fprog)?;
                    Ok(0)
                }
                TUNSETQUEUE => {
                    let mut ifr = [0u8; 40];
                    context.read(arg, &mut ifr)?;
                    let flags = u16::from_ne_bytes([ifr[16], ifr[17]]);
                    // A file without a device has no queue to give up or get.
                    let id = self.device().map_err(|_| FsError::InvalidData)?;
                    (tun_hooks()?.set_queue)(id, flags).map_err(errno_to_fs)?;
                    Ok(0)
                }
                TUNSETIFINDEX => {
                    self.without_device()
                        .map_err(|_| FsError::OperationNotPermitted)?;
                    let ifindex =
                        u32::try_from(read_int(arg, context)?).map_err(|_| FsError::InvalidData)?;
                    self.ifindex
                        .store(ifindex, core::sync::atomic::Ordering::Relaxed);
                    Ok(0)
                }
                // Linux does nothing for it either.
                TUNSETNOCSUM => {
                    let id = self.device()?;
                    (tun_hooks()?.flags)(id).ok_or(FsError::BadFileState)?;
                    Ok(0)
                }
                TUNSETDEBUG => {
                    let id = self.device()?;
                    (tun_hooks()?.set_debug)(id, arg as u32).map_err(errno_to_fs)?;
                    Ok(0)
                }
                TUNSETLINK => {
                    let id = self.device()?;
                    (tun_hooks()?.set_link)(id, arg).map_err(errno_to_fs)?;
                    Ok(0)
                }
                TUNGETSNDBUF => {
                    let id = self.device()?;
                    let sndbuf = (tun_hooks()?.get_sndbuf)(id).map_err(errno_to_fs)?;
                    context.write(arg, &sndbuf.to_ne_bytes())?;
                    Ok(0)
                }
                TUNSETSNDBUF => {
                    let id = self.device()?;
                    let sndbuf = read_int(arg, context)?;
                    (tun_hooks()?.set_sndbuf)(id, sndbuf).map_err(errno_to_fs)?;
                    Ok(0)
                }
                SIOCGIFHWADDR | SIOCSIFHWADDR => {
                    let mut ifr = [0u8; 40];
                    context.read(arg, &mut ifr)?;
                    let id = self.device()?;
                    let hooks = tun_hooks()?;
                    let mut addr = [0u8; 16];
                    if cmd == SIOCSIFHWADDR {
                        addr.copy_from_slice(&ifr[16..32]);
                        (hooks.set_hwaddr)(id, addr).map_err(|errno| match errno {
                            // Of a request about a device `InvalidData` is EFAULT.
                            22 => FsError::InvalidPath,
                            errno => errno_to_fs(errno),
                        })?;
                    } else {
                        addr = (hooks.get_hwaddr)(id).map_err(errno_to_fs)?;
                        ifr[16..32].copy_from_slice(&addr);
                        context.write(arg, &ifr)?;
                    }
                    Ok(0)
                }
                // The namespace of the file, and that of its device.
                SIOCGSKNS => {
                    let net = self.net.as_ref().ok_or(FsError::NoDevice)?;
                    open_net_ns(&**net, context)
                }
                TUNGETDEVNETNS => {
                    let id = self.device()?;
                    let net_ns_id = (tun_hooks()?.net_ns)(id).map_err(errno_to_fs)?;
                    let net = context.net_ns_by_id(net_ns_id).ok_or(FsError::NoDevice)?;
                    open_net_ns(&*net, context)
                }
                TUNSETCARRIER => {
                    let id = self.device()?;
                    let carrier = read_int(arg, context)? != 0;
                    (tun_hooks()?.set_carrier)(id, carrier).map_err(errno_to_fs)?;
                    Ok(0)
                }
                TUNSETOFFLOAD => {
                    let id = self.device()?;
                    (tun_hooks()?.set_offload)(id, arg).map_err(errno_to_fs)?;
                    Ok(0)
                }
                TUNGETVNETHDRSZ | TUNGETVNETLE | TUNGETVNETBE => {
                    let id = self.device()?;
                    let value = (tun_hooks()?.get_vnet)(id, u64::from(cmd)).map_err(errno_to_fs)?;
                    context.write(arg, &value.to_ne_bytes())?;
                    Ok(0)
                }
                TUNSETVNETHDRSZ | TUNSETVNETLE | TUNSETVNETBE => {
                    let id = self.device()?;
                    let value = read_int(arg, context)?;
                    (tun_hooks()?.set_vnet)(id, u64::from(cmd), value).map_err(errno_to_fs)?;
                    Ok(0)
                }
                TUNSETSTEERINGEBPF => self.set_ebpf(true, arg, context),
                TUNSETFILTEREBPF => self.set_ebpf(false, arg, context),
                TUNSETPERSIST | TUNSETOWNER | TUNSETGROUP => {
                    // An attached file is all Linux asks for here: attaching
                    // is what `tun_not_capable` guards.
                    let id = self.device()?;
                    let hooks = tun_hooks()?;
                    match cmd {
                        TUNSETPERSIST => (hooks.set_persist)(id, arg != 0),
                        TUNSETOWNER => {
                            let uid = context.make_kuid(arg as u32);
                            (hooks.set_owner_group)(
                                id,
                                Some(uid.ok_or(FsError::InvalidData)?),
                                None,
                            )
                        }
                        _ => {
                            let gid = context.make_kgid(arg as u32);
                            (hooks.set_owner_group)(
                                id,
                                None,
                                Some(gid.ok_or(FsError::InvalidData)?),
                            )
                        }
                    }
                    .map_err(errno_to_fs)?;
                    Ok(0)
                }
                // `tun_vnet_ioctl`'s default, once there is a device.
                _ => {
                    self.device()?;
                    Err(FsError::InvalidData)
                }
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
/// region bytes read from userspace. `owned` says whether
/// `VHOST_SET_OWNER` was done.
#[derive(Debug)]
pub struct VhostHooks {
    pub open: fn(u32) -> u64,
    pub close: fn(u64),
    pub owned: fn(u64) -> bool,
    pub ioctl: fn(u64, u32, u64, &[u8]) -> Result<u64, i32>,
}

static VHOST_HOOKS: narf_lib::sync::IrqSafeSpinLock<Option<VhostHooks>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Install the vhost hooks (frame, at boot).
pub fn install_vhost_hooks(hooks: VhostHooks) {
    swap_vhost_hooks(Some(hooks));
    publish_vhost_parameters();
}

/// Install `hooks` and return what was installed before.
pub(crate) fn swap_vhost_hooks(hooks: Option<VhostHooks>) -> Option<VhostHooks> {
    core::mem::replace(&mut *VHOST_HOOKS.lock(), hooks)
}

/// `module_param(max_mem_regions, ushort, 0444)`: a VMM reads it to know how
/// many memory slots it can have.
pub(crate) fn publish_vhost_parameters() {
    crate::sysfs::add_builtin_param_rw(
        "vhost",
        "max_mem_regions",
        0o444,
        || alloc::format!("{}\n", vhost_max_mem_regions()),
        |value| {
            let regions = u16::try_from(crate::sysfs::param_set_int(value)?)
                .map_err(|_| FsError::OutOfRange)?;
            VHOST_MAX_MEM_REGIONS.store(regions, Ordering::Relaxed);
            Ok(())
        },
    );
}

/// Most regions in one `struct vhost_memory` (`vhost.max_mem_regions`, 64
/// unless the boot command line has another value).
static VHOST_MAX_MEM_REGIONS: AtomicU16 = AtomicU16::new(64);

pub(crate) fn vhost_max_mem_regions() -> usize {
    usize::from(VHOST_MAX_MEM_REGIONS.load(Ordering::Relaxed))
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
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
        let handle = *self.handle.lock();
        if let Some(handle) = handle {
            if let Some(hooks) = VHOST_HOOKS.lock().as_ref() {
                (hooks.close)(handle);
            }
        }
    }
}

const VHOST_SET_MEM_TABLE: u32 = 0x4008_af03;

/// `sizeof(struct vhost_memory)`: `nregions`, `padding`.
const VHOST_MEM_HEADER: usize = 8;
/// `sizeof(struct vhost_memory_region)`.
const VHOST_MEM_REGION: usize = 32;

/// The `struct vhost_memory` at `arg` (Linux `vhost_set_memory`). The header
/// is read once and the regions are copied behind it, so the table has the
/// number of regions that was checked, whatever the caller's memory holds
/// afterwards.
pub(crate) fn read_vhost_mem_table(
    arg: u64,
    context: &dyn crate::IoctlContext,
) -> Result<Vec<u8>, FsError> {
    let mut header = [0u8; VHOST_MEM_HEADER];
    context.read(arg, &mut header)?;
    let [n0, n1, n2, n3, padding @ ..] = header;
    if padding != [0; 4] {
        return Err(FsError::OperationNotSupported);
    }
    let nregions = u32::from_ne_bytes([n0, n1, n2, n3]) as usize;
    if nregions > vhost_max_mem_regions() {
        return Err(FsError::ArgumentListTooLong);
    }
    let mut table = alloc::vec![0u8; VHOST_MEM_HEADER + nregions * VHOST_MEM_REGION];
    table[..VHOST_MEM_HEADER].copy_from_slice(&header);
    let regions = arg
        .checked_add(VHOST_MEM_HEADER as u64)
        .ok_or(FsError::BadAddress)?;
    context.read(regions, &mut table[VHOST_MEM_HEADER..])?;
    Ok(table)
}

impl FileOps for DevVhost {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
        let __inner = { Box::pin(async move { Err(FsError::Unsupported) }) };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_0, __inner)
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
        let __inner = { Box::pin(async move { Err(FsError::Unsupported) }) };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_0, __inner)
    }

    fn stat(&self) -> Stat {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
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
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
        // misc minors: vhost-net 238, vhost-vsock 241, vhost-scsi 242.
        let minor = match self.kind {
            1 => 241,
            2 => 242,
            _ => 238,
        };
        crate::devfs::linux_makedev(10, minor)
    }

    fn ino(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_0);
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_0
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
                // Before anything is read (`vhost_dev_check_owner`).
                let owned = VHOST_HOOKS
                    .lock()
                    .as_ref()
                    .is_some_and(|hooks| (hooks.owned)(handle));
                if !owned {
                    return Err(FsError::OperationNotPermitted);
                }
                bytes = read_vhost_mem_table(arg, context)?;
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
                    1 => FsError::OperationNotPermitted,
                    14 => FsError::BadAddress,
                    16 => FsError::Busy,
                    19 => FsError::NoDevice,
                    95 => FsError::OperationNotSupported,
                    _ => FsError::InvalidData,
                }),
            }
        })
    }
}
