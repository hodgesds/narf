// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The DP AUX character devices: `/dev/drm_dp_aux<N>` and
//! `/sys/class/drm_dp_aux_dev/` (Linux 7.4
//! `drivers/gpu/drm/display/drm_dp_aux_dev.c`).
//!
//! Every registered [`DpAux`] channel gets a minor, the lowest free one
//! below 256 (`idr_alloc(&aux_idr, aux_dev, 0, DRM_AUX_MINORS)`), and:
//!
//! ```text
//! <parent>/drm_dp_aux_dev/drm_dp_aux<N>/   (`device_create` class glue)
//!     name       ro  aux->name and a newline (`name_show`)
//!     dev        ro  <major>:<N>
//!     uevent     MAJOR, MINOR, DEVNAME=drm_dp_aux<N>
//!     subsystem -> /sys/class/drm_dp_aux_dev, device -> <parent>
//! /sys/class/drm_dp_aux_dev/drm_dp_aux<N> -> the device
//! /sys/dev/char/<major>:<N> -> the device
//! /dev/drm_dp_aux<N>        (0600 root:root, as devtmpfs makes it)
//! ```
//!
//! The file is the DPCD: the file position is the DPCD address
//! (`fixed_size_llseek` over `AUX_MAX_OFFSET`, 1 MiB), and `read`/`write`
//! move the bytes in chunks of up to 16 (`DP_AUX_MAX_PAYLOAD_BYTES`)
//! through `drm_dp_dpcd_read` / `drm_dp_dpcd_write` ([`DpAux::dpcd_read`],
//! [`DpAux::dpcd_write`]). A failed chunk ends the transfer: the bytes
//! moved before it are returned, or its error when it was the first
//! (`auxdev_read_iter`, `auxdev_write_iter`). After the channel is
//! unregistered every open file gets `ENODEV`.
//!
//! The major is dynamic in Linux (`register_chrdev(0, "aux", ...)`); NARF
//! fixes it at [`AUX_MAJOR`], free in its static table, and lists it as
//! `aux` in `/proc/devices`.
//!
//! **Capability gate (NARF policy).** Linux guards the node by its 0600
//! mode alone. NARF also requires `CAP_SYS_RAWIO` at `open`, as it does for
//! i2c-dev (`narf_drivers_i2c::i2c_dev`): a write reaches any DPCD register
//! of the sink, its link-training and power state included, with no kernel
//! driver in between.
//!
//! LINUX-GAP: the class devices have no `power/` group (NARF gives class
//! devices none), and a read or write is not interrupted by a pending
//! signal between chunks (`signal_pending`).

extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_drivers_i2c::xfer::errno::{EBUSY, EINVAL, EIO, ENODEV, EPROTO, EREMOTEIO, ETIMEDOUT};
use narf_filesystem::ioctl_domain::{enter_instance, scope_future};
use narf_filesystem::sysfs::{
    get_or_create_child, get_root, kobject_add_attr, kobject_add_fallible_attr,
    kobject_add_uevent_attr, kobject_emit_uevent, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::{FileOps, FileType, FsError, FsFuture, Mode, Stat};
use narf_lib::id::DomainId;
use narf_lib::sync::{shared_arc, IrqSafeSpinLock};

use crate::drm_dp_helper::{DpAux, DP_AUX_MAX_PAYLOAD_BYTES, E2BIG};
use narf_lib::tcb_arena::TcbArc;

/// The `aux` character major (dynamic in Linux; see the module docs).
pub const AUX_MAJOR: u32 = 238;
/// `DRM_AUX_MINORS`.
pub const DRM_AUX_MINORS: u32 = 256;
/// `AUX_MAX_OFFSET`: the DPCD address space, 20 bits.
pub const AUX_MAX_OFFSET: u64 = 1 << 20;
/// The class (`class_create("drm_dp_aux_dev")`).
const CLASS: &str = "drm_dp_aux_dev";
/// `CAP_SYS_RAWIO`.
const CAP_SYS_RAWIO: u32 = 17;

/// devtmpfs inode metadata of one node.
#[derive(Clone, Copy, Debug)]
struct NodeMeta {
    uid: u32,
    gid: u32,
    perms: u16,
}

/// `struct drm_dp_aux_dev`: the minor, the channel and the node.
#[derive(Debug)]
pub struct AuxDev {
    index: u32,
    /// `None` only while the device is dropped.
    aux: Option<Arc<DpAux>>,
    /// The protection domain that registered the channel, whose memory the
    /// channel and its driver's state may be: the transfers and the drop of
    /// the last reference run there, whoever holds the file.
    domain: DomainId,
    /// Cleared by `drm_dp_aux_unregister_devnode`.
    live: AtomicBool,
    meta: IrqSafeSpinLock<NodeMeta>,
}

impl AuxDev {
    /// The minor (`aux_dev->index`).
    pub fn index(&self) -> u32 {
        self.index
    }

    /// The channel.
    pub fn aux(&self) -> &Arc<DpAux> {
        self.aux.as_ref().expect("there until the drop")
    }

    fn rdev(&self) -> u64 {
        narf_filesystem::devfs::linux_makedev(AUX_MAJOR, self.index)
    }

    fn live(&self) -> Result<(), FsError> {
        if self.live.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(FsError::NoDevice)
        }
    }
}

impl Drop for AuxDev {
    fn drop(&mut self) {
        let _scope = enter_instance(self.domain);
        drop(self.aux.take());
    }
}

struct Published {
    dev: TcbArc<AuxDev>,
    /// The device directory, the class directory it sits in and the
    /// directory that holds that.
    dir: TcbArc<Kobject>,
    holder: TcbArc<Kobject>,
    base: TcbArc<Kobject>,
}

static PUBLISHED: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<Published>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

fn sys_child(path: &[&str]) -> TcbArc<Kobject> {
    let mut k = get_root();
    for c in path {
        k = get_or_create_child(&k, c);
    }
    k
}

/// The target of a symlink in directory `from` to `to` (both absolute
/// `/sys` paths), as `kernfs_get_target_path` writes it: up from `from` to
/// the nearest directory that is an ancestor of `to`, then down to `to`
/// (so a link to an ancestor still names it: `../../../0000:c4:00.0`).
pub(crate) fn relative_link(from: &str, to: &str) -> String {
    let from: Vec<&str> = from.split('/').filter(|c| !c.is_empty()).collect();
    let to: Vec<&str> = to.split('/').filter(|c| !c.is_empty()).collect();
    let above = &to[..to.len().saturating_sub(1)];
    let common = from.iter().zip(above).take_while(|(a, b)| a == b).count();
    let mut out = "../".repeat(from.len() - common);
    out.push_str(&to[common..].join("/"));
    out
}

/// `drm_dp_aux_dev_init`: the class and the devfs provider. Idempotent.
pub fn init() {
    let _ = sys_child(&["class", CLASS]);
    narf_filesystem::devfs::register_provider(narf_filesystem::devfs::DeviceProvider {
        name: "drm_dp_aux_dev",
        lookup,
        lookup_dir: |_| None,
        enumerate,
    });
}

/// The `/sys/devices/` directory of `parent` (a path below
/// `/sys/devices/`), when it exists.
fn parent_device(parent: Option<&str>) -> Option<TcbArc<Kobject>> {
    let mut k = sys_child(&["devices"]);
    for c in parent?.split('/').filter(|c| !c.is_empty()) {
        k = k.get_child(c)?;
    }
    Some(k)
}

/// `drm_dp_aux_register_devnode`: a minor and the device for `aux`, below
/// the `/sys/devices/` path `parent` (`aux->dev`); a parent that is not in
/// sysfs, or none, puts it in `/sys/devices/virtual/` as `device_create`
/// does for a parentless class device. The minor, or `None` when all 256
/// are taken.
pub fn register_devnode(aux: &Arc<DpAux>, parent: Option<&str>) -> Option<u32> {
    init();
    let (dev, dir) = {
        let mut published = PUBLISHED.lock();
        if let Some(p) = published.iter().find(|p| Arc::ptr_eq(p.dev.aux(), aux)) {
            return Some(p.dev.index);
        }
        let index = (0..DRM_AUX_MINORS).find(|i| !published.iter().any(|p| p.dev.index == *i))?;
        let dev = TcbArc::new(AuxDev {
        // The device file: whoever opens it holds and drops it.
        let dev = shared_arc(AuxDev {
            index,
            aux: Some(aux.clone()),
            domain: DomainId::new(narf_arch::current_domain_byte() & 0xF),
            live: AtomicBool::new(true),
            meta: IrqSafeSpinLock::new(NodeMeta {
                uid: 0,
                gid: 0,
                perms: 0o600,
            }),
        });
        // get_device_parent: a class device below a bus device sits in a
        // glue directory named after the class; without a parent, in
        // /sys/devices/virtual/<class>/.
        let base = parent_device(parent).unwrap_or_else(|| sys_child(&["devices", "virtual"]));
        let holder = get_or_create_child(&base, CLASS);
        let name = format!("drm_dp_aux{index}");
        let dir = get_or_create_child(&holder, &name);
        published.push(Published {
            dev: dev.clone(),
            dir: dir.clone(),
            holder,
            base,
        });
        (dev, dir)
    };
    let index = dev.index;
    let name = format!("drm_dp_aux{index}");
    let path = dir.path();
    let shown = dev.clone();
    // name_show: ENODEV once the channel is unregistered.
    kobject_add_fallible_attr(&dir, "name", move || {
        shown.live()?;
        Ok(format!("{}\n", shown.aux().name()))
    });
    let devt = format!("{AUX_MAJOR}:{index}\n");
    kobject_add_attr(&dir, "dev", move || devt.clone());
    kobject_add_uevent_attr(
        &dir,
        format!("MAJOR={AUX_MAJOR}\nMINOR={index}\nDEVNAME={name}\n"),
    );
    dir.add_symlink(
        "subsystem",
        relative_link(&path, &format!("/sys/class/{CLASS}")),
    );
    if let Some(device) = parent_device(parent) {
        dir.add_symlink("device", relative_link(&path, &device.path()));
    }
    sys_child(&["class", CLASS]).add_symlink(
        name.clone(),
        relative_link(&format!("/sys/class/{CLASS}"), &path),
    );
    sys_child(&["dev", "char"]).add_symlink(
        format!("{AUX_MAJOR}:{index}"),
        relative_link("/sys/dev/char", &path),
    );
    kobject_emit_uevent(&dir, UeventAction::Add);
    Some(index)
}

/// `drm_dp_aux_unregister_devnode`: open files get `ENODEV` from here on,
/// and the device and its links go.
pub fn unregister_devnode(aux: &Arc<DpAux>) {
    let entry = {
        let mut published = PUBLISHED.lock();
        let Some(i) = published.iter().position(|p| Arc::ptr_eq(p.dev.aux(), aux)) else {
            return;
        };
        published.remove(i)
    };
    entry.dev.live.store(false, Ordering::Release);
    let index = entry.dev.index;
    let name = format!("drm_dp_aux{index}");
    sys_child(&["class", CLASS]).remove_symlink(&name);
    sys_child(&["dev", "char"]).remove_symlink(&format!("{AUX_MAJOR}:{index}"));
    kobject_emit_uevent(&entry.dir, UeventAction::Remove);
    entry.holder.remove_child(&name);
    // cleanup_glue_dir: the class directory goes with its last device.
    if entry.holder.child_names().is_empty() {
        entry.base.remove_child(CLASS);
    }
}

/// The device of channel `aux`, while registered.
pub fn devnode_of(aux: &Arc<DpAux>) -> Option<TcbArc<AuxDev>> {
    PUBLISHED
        .lock()
        .iter()
        .find(|p| Arc::ptr_eq(p.dev.aux(), aux))
        .map(|p| p.dev.clone())
}

/// The device of minor `index` (`drm_dp_aux_dev_get_by_minor`).
pub fn get_by_minor(index: u32) -> Option<TcbArc<AuxDev>> {
    PUBLISHED
        .lock()
        .iter()
        .find(|p| p.dev.index == index)
        .map(|p| p.dev.clone())
}

fn lookup(name: &str) -> Option<TcbArc<dyn FileOps>> {
    let index: u32 = name.strip_prefix("drm_dp_aux")?.parse().ok()?;
    if format!("drm_dp_aux{index}") != name {
        return None;
    }
    let dev: TcbArc<dyn FileOps> = get_by_minor(index)?;
    Some(dev)
}

fn enumerate() -> Vec<(String, FileType)> {
    PUBLISHED
        .lock()
        .iter()
        .map(|p| (format!("drm_dp_aux{}", p.dev.index), FileType::Special))
        .collect()
}

/// A positive errno of the DPCD helpers as the read/write error.
fn errno_fs(errno: i32) -> FsError {
    match errno {
        ENODEV => FsError::NoDevice,
        EBUSY => FsError::Busy,
        EINVAL => FsError::InvalidData,
        EPROTO => FsError::Protocol,
        EREMOTEIO => FsError::RemoteIo,
        ETIMEDOUT => FsError::TransferTimedOut,
        E2BIG => FsError::ArgumentListTooLong,
        EIO => FsError::Io(narf_block::BlockError::IOError),
        _ => FsError::Io(narf_block::BlockError::IOError),
    }
}

/// The bytes left before `AUX_MAX_OFFSET` from `pos`
/// (`iov_iter_truncate(to, AUX_MAX_OFFSET - pos)`): a position past the
/// end makes the difference negative, which truncates nothing.
fn room(pos: u64, len: usize) -> usize {
    if pos <= AUX_MAX_OFFSET {
        len.min((AUX_MAX_OFFSET - pos) as usize)
    } else {
        len
    }
}

/// `auxdev_read_iter`.
pub async fn read(dev: &AuxDev, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
    dev.live()?;
    let total = room(offset, buf.len());
    let mut pos = offset;
    let mut done = 0usize;
    let mut res: Result<usize, i32> = Ok(0);
    while done < total {
        let todo = (total - done).min(DP_AUX_MAX_PAYLOAD_BYTES);
        let mut chunk = [0u8; DP_AUX_MAX_PAYLOAD_BYTES];
        res = dev.aux().dpcd_read(pos as u32, &mut chunk[..todo]).await;
        match res {
            Ok(n) if n > 0 => {
                let n = n.min(todo);
                buf[done..done + n].copy_from_slice(&chunk[..n]);
                done += n;
                pos += n as u64;
            }
            _ => break,
        }
    }
    if done > 0 {
        return Ok(done);
    }
    res.map_err(errno_fs)
}

/// `auxdev_write_iter`.
pub async fn write(dev: &AuxDev, offset: u64, buf: &[u8]) -> Result<usize, FsError> {
    dev.live()?;
    let total = room(offset, buf.len());
    let mut pos = offset;
    let mut done = 0usize;
    let mut res: Result<usize, i32> = Ok(0);
    while done < total {
        let todo = (total - done).min(DP_AUX_MAX_PAYLOAD_BYTES);
        let mut chunk = [0u8; DP_AUX_MAX_PAYLOAD_BYTES];
        chunk[..todo].copy_from_slice(&buf[done..done + todo]);
        res = dev.aux().dpcd_write(pos as u32, &mut chunk[..todo]).await;
        match res {
            Ok(n) if n > 0 => {
                let n = n.min(todo);
                done += n;
                pos += n as u64;
            }
            _ => break,
        }
    }
    if done > 0 {
        return Ok(done);
    }
    res.map_err(errno_fs)
}

/// `fixed_size_llseek(file, offset, whence, AUX_MAX_OFFSET)`: SEEK_SET,
/// SEEK_CUR and SEEK_END over a file of `AUX_MAX_OFFSET` bytes whose
/// position may not pass it (`generic_file_llseek_size`, `vfs_setpos`).
pub fn llseek(offset: i64, whence: u32, pos: u64) -> Result<u64, i64> {
    const SEEK_SET: u32 = 0;
    const SEEK_CUR: u32 = 1;
    const SEEK_END: u32 = 2;
    let max = AUX_MAX_OFFSET as i64;
    let target = match whence {
        SEEK_SET => offset,
        SEEK_CUR if offset == 0 => return Ok(pos),
        SEEK_CUR => (pos as i64).checked_add(offset).ok_or(EINVAL as i64)?,
        SEEK_END => offset.checked_add(max).ok_or(EINVAL as i64)?,
        _ => return Err(EINVAL as i64),
    };
    if target < 0 || target > max {
        return Err(EINVAL as i64);
    }
    Ok(target as u64)
}

impl FileOps for AuxDev {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        scope_future(self.domain, Box::pin(read(self, offset, buf)))
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        scope_future(self.domain, Box::pin(write(self, offset, buf)))
    }

    fn llseek_pos(&self, offset: i64, whence: u32, pos: u64) -> Option<Result<u64, i64>> {
        Some(llseek(offset, whence, pos))
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: self.meta.lock().perms,
            },
            mtime_cycles: 0,
        }
    }

    fn rdev(&self) -> u64 {
        AuxDev::rdev(self)
    }

    fn ino(&self) -> u64 {
        narf_filesystem::devfs::char_device_inode(AuxDev::rdev(self))
    }

    fn owners(&self) -> (u32, u32) {
        let m = self.meta.lock();
        (m.uid, m.gid)
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        {
            let mut m = self.meta.lock();
            m.uid = uid;
            m.gid = gid;
        }
        Box::pin(async { Ok(()) })
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        self.meta.lock().perms = perms & 0o7777;
        Box::pin(async { Ok(()) })
    }

    /// `auxdev_open`, behind NARF's `CAP_SYS_RAWIO` gate (module docs):
    /// `ENODEV` once the channel is gone.
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        if !narf_filesystem::caller_capable(CAP_SYS_RAWIO) {
            return Err(FsError::OperationNotPermitted);
        }
        self.live()?;
        Ok(None)
    }
}

#[cfg(feature = "kernel-test")]
#[path = "drm_dp_aux_dev_tests.rs"]
mod tests;
