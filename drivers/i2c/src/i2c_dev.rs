// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! i2c-dev: `/dev/i2c-<N>` character devices, `/sys/class/i2c-dev/` and
//! the adapter devices `/sys/bus/i2c/devices/i2c-<N>`.
//!
//! Every adapter the [`crate::registry`] holds is published the way
//! Linux's I2C core and i2c-dev publish it:
//!
//! - the adapter device `i2c-<N>` under its parent's `/sys/devices/` path
//!   (or `/sys/devices/i2c-<N>` without a parent), with `name`,
//!   `new_device`, `delete_device` (both 0200), an empty `uevent` and the
//!   `subsystem` link, and `/sys/bus/i2c/devices/i2c-<N>` pointing at it
//!   (`i2c_register_adapter`, `i2c_adapter_groups`); an adapter with an
//!   ACPI companion is bound to it (`firmware_node` / `physical_node`), as
//!   `device_add` → `acpi_device_notify` binds it;
//! - the i2c-dev class device `i2c-<N>/i2c-dev/i2c-<N>` with `name`, `dev`
//!   (`89:<N>`), `uevent`, `subsystem` and `device`, reached through
//!   `/sys/class/i2c-dev/i2c-<N>` and `/sys/dev/char/89:<N>`
//!   (`i2cdev_attach_adapter`);
//! - the character device `/dev/i2c-<N>` (major 89, minor `N`, mode 0600
//!   root:root as devtmpfs creates it), whose opens carry an anonymous
//!   client (address and flags) for `read`/`write` and the ioctls
//!   (`i2cdev_open`, `i2cdev_ioctl`, `i2cdev_ioctl_rdwr`,
//!   `i2cdev_ioctl_smbus`, `i2cdev_read`, `i2cdev_write`);
//! - each client device `<N>-<addr>` with `name`, `modalias` and `uevent`
//!   (`i2c_dev_attrs`, `i2c_device_uevent`), and its
//!   `/sys/bus/i2c/devices/` link. A client with an ACPI companion is
//!   named `i2c-<ACPI device name>`, takes the ACPI device's `acpi:`
//!   modalias, and is bound to it (`firmware_node` / `physical_node`).
//!
//! **Capability gate (NARF policy).** Linux guards `/dev/i2c-*` by file
//! mode alone (0600, or a distribution's `i2c` group). NARF also requires
//! `CAP_SYS_RAWIO` of the opener, as it does for other raw hardware
//! channels (`/dev/fp*`): an i2c-dev descriptor reaches every target on
//! the bus — EEPROMs, embedded controllers, voltage regulators, the
//! display's DDC/CI — with no kernel driver in between. The check runs at
//! `open` after the DAC checks; a caller without the capability gets
//! EPERM. Tools such as ddcutil and i2c-tools therefore need root (or the
//! capability), not just group access.
//!
//! Ref: drivers/i2c/i2c-dev.c, drivers/i2c/i2c-core-base.c
//! (`i2c_register_adapter`, `new_device_store`, `delete_device_store`,
//! `name_show`, `modalias_show`, `i2c_device_uevent`, `i2c_dev_set_name`),
//! include/uapi/linux/i2c-dev.h, include/uapi/linux/i2c.h.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_bus::wakeup::WakeupDevice;
use narf_filesystem::sysfs::{
    get_or_create_child, get_root, kobject_add_attr, kobject_add_uevent_attr,
    kobject_add_writable_attr, kobject_emit_uevent, pm_wakeup_attr_group, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::{FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat};
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

use crate::client::{self, I2cClient};
use crate::msg_flags::*;
use crate::registry::{self, AdapterUser, I2cAdapter};
use crate::smbus::I2cFunc;
use crate::xfer::{self, errno::*};
use crate::I2cMsg;

/// `I2C_MAJOR` (include/linux/i2c-dev.h).
pub const I2C_MAJOR: u32 = 89;

/// `/dev/i2c-X` ioctls (include/uapi/linux/i2c-dev.h).
pub const I2C_RETRIES: u32 = 0x0701;
pub const I2C_TIMEOUT: u32 = 0x0702;
pub const I2C_SLAVE: u32 = 0x0703;
pub const I2C_TENBIT: u32 = 0x0704;
pub const I2C_FUNCS: u32 = 0x0705;
pub const I2C_SLAVE_FORCE: u32 = 0x0706;
pub const I2C_RDWR: u32 = 0x0707;
pub const I2C_PEC: u32 = 0x0708;
pub const I2C_SMBUS: u32 = 0x0720;

/// `I2C_RDWR_IOCTL_MAX_MSGS`.
pub const I2C_RDWR_IOCTL_MAX_MSGS: u32 = 42;
/// i2c-dev's cap on one message / one read or write.
const MAX_MSG_LEN: usize = 8192;
/// `sizeof(struct i2c_msg)` on a 64-bit kernel: addr, flags, len, pad,
/// buf pointer.
const I2C_MSG_SIZE: usize = 16;
/// `sizeof(struct i2c_rdwr_ioctl_data)` / `struct i2c_smbus_ioctl_data`.
const IOCTL_DATA_SIZE: usize = 16;

/// `I2C_NAME_SIZE`.
const I2C_NAME_SIZE: usize = 20;
/// `I2C_ADDR_OFFSET_TEN_BIT` / `I2C_ADDR_OFFSET_SLAVE`.
const I2C_ADDR_OFFSET_TEN_BIT: u16 = 0xa000;
const I2C_ADDR_OFFSET_SLAVE: u16 = 0x1000;

/// `CAP_SYS_RAWIO` (include/uapi/linux/capability.h).
const CAP_SYS_RAWIO: u32 = 17;

// ── Published state ────────────────────────────────────────────────────

/// devtmpfs inode metadata of one `/dev/i2c-N`: udev's chown/chmod must
/// outlive the lookup that made it.
#[derive(Clone, Copy, Debug)]
struct NodeMeta {
    uid: u32,
    gid: u32,
    perms: u16,
}

/// The `/dev/i2c-N` inode of one adapter.
#[derive(Debug)]
pub struct I2cDevNode {
    adapter: Arc<I2cAdapter>,
    meta: IrqSafeSpinLock<NodeMeta>,
}

impl I2cDevNode {
    fn rdev(&self) -> u64 {
        narf_filesystem::devfs::linux_makedev(I2C_MAJOR, self.adapter.nr())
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
}

struct Published {
    adapter: Arc<I2cAdapter>,
    dir: TcbArc<Kobject>,
    node: TcbArc<I2cDevNode>,
}

static PUBLISHED: SharedRegistryLock<Vec<TcbArc<Published>>> = SharedRegistryLock::new(Vec::new());
static CLIENT_DIRS: SharedRegistryLock<Vec<(Arc<I2cClient>, TcbArc<Kobject>)>> =
    SharedRegistryLock::new(Vec::new());

/// The relative symlink sysfs stores for a link in directory `from_dir`
/// to `to` (both `/sys/...`), as `kernfs_get_target_path` writes it: up
/// from `from_dir` to the nearest directory that is `to`'s parent or one of
/// its ancestors, then down. A device link to an ancestor is therefore
/// short (`../../../i2c-1`), not routed through `/sys`.
fn rel_link(from_dir: &str, to: &str) -> String {
    let from: Vec<&str> = from_dir.split('/').filter(|c| !c.is_empty()).collect();
    let to: Vec<&str> = to.split('/').filter(|c| !c.is_empty()).collect();
    let parent = &to[..to.len().saturating_sub(1)];
    let common = from.iter().zip(parent).take_while(|(a, b)| a == b).count();
    let mut out = "../".repeat(from.len() - common);
    out.push_str(&to[common..].join("/"));
    out
}

fn sys_child(path: &[&str]) -> TcbArc<Kobject> {
    let mut k = get_root();
    for c in path {
        k = get_or_create_child(&k, c);
    }
    k
}

/// `/sys/bus/i2c/{devices,drivers}` (`bus_register(&i2c_bus_type)`).
fn bus_devices() -> TcbArc<Kobject> {
    let _ = sys_child(&["bus", "i2c", "drivers"]);
    sys_child(&["bus", "i2c", "devices"])
}

/// The adapter's parent directory under `/sys/devices`: the driver's
/// [`crate::I2cBus::sysfs_parent`] when that device is published,
/// `/sys/devices` itself otherwise (a parentless `device_add`).
fn parent_dir(adapter: &I2cAdapter) -> TcbArc<Kobject> {
    let devices = sys_child(&["devices"]);
    adapter
        .bus()
        .sysfs_parent()
        .and_then(|path| crate::adapter_parent::devices_node(&path))
        .unwrap_or(devices)
}

/// Create `/sys/class/i2c-dev` (`class_register(&i2c_dev_class)`) and the
/// i2c bus directories, and install the devfs provider. Idempotent.
pub fn init() {
    let _ = sys_child(&["class", "i2c-dev"]);
    let _ = bus_devices();
    narf_filesystem::devfs::register_provider(narf_filesystem::devfs::DeviceProvider {
        name: "i2c-dev",
        lookup,
        lookup_dir: |_| None,
        enumerate,
    });
}

/// `i2c_register_adapter` + `i2cdev_attach_adapter`: publish `adapter`.
pub fn attach_adapter(adapter: &Arc<I2cAdapter>) {
    init();
    let nr = adapter.nr();
    let name = format!("i2c-{nr}");
    let dir = get_or_create_child(&parent_dir(adapter), &name);
    let path = dir.path();
    // device_add → acpi_device_notify → acpi_bind_one(dev, NULL): the
    // companion the bus driver set (`ACPI_COMPANION_SET`,
    // `device_set_node`).
    if let Some(handle) = adapter.bus().acpi_companion() {
        let _ = narf_filesystem::sysfs::acpi_bus::acpi_bind_one(&dir, &handle);
    }

    // i2c_adapter_groups: name, new_device, delete_device.
    let a = adapter.clone();
    kobject_add_attr(&dir, "name", move || {
        format!("{}\n", a.bus().adapter_name())
    });
    let a = adapter.clone();
    kobject_add_writable_attr(&dir, "new_device", String::new, move |buf| {
        new_device_store(&a, buf)
    });
    let a = adapter.clone();
    kobject_add_writable_attr(&dir, "delete_device", String::new, move |buf| {
        delete_device_store(&a, buf)
    });
    narf_filesystem::sysfs::attr_mode::kobject_set_attr_mode(&dir, "new_device", 0o200);
    narf_filesystem::sysfs::attr_mode::kobject_set_attr_mode(&dir, "delete_device", 0o200);
    // i2c_adapter_type has no uevent callback: the file is empty.
    kobject_add_uevent_attr(&dir, String::new());
    dir.add_symlink("subsystem", rel_link(&path, "/sys/bus/i2c"));
    bus_devices().add_symlink(name.clone(), rel_link("/sys/bus/i2c/devices", &path));

    // The i2c-dev class device.
    let cdev = get_or_create_child(&get_or_create_child(&dir, "i2c-dev"), &name);
    let cpath = cdev.path();
    let a = adapter.clone();
    kobject_add_attr(&cdev, "name", move || {
        format!("{}\n", a.bus().adapter_name())
    });
    let dev = format!("{I2C_MAJOR}:{nr}\n");
    kobject_add_attr(&cdev, "dev", move || dev.clone());
    kobject_add_uevent_attr(
        &cdev,
        format!("MAJOR={I2C_MAJOR}\nMINOR={nr}\nDEVNAME={name}\n"),
    );
    cdev.add_symlink("subsystem", rel_link(&cpath, "/sys/class/i2c-dev"));
    cdev.add_symlink("device", rel_link(&cpath, &path));
    sys_child(&["class", "i2c-dev"])
        .add_symlink(name.clone(), rel_link("/sys/class/i2c-dev", &cpath));
    sys_child(&["dev", "char"]).add_symlink(
        format!("{I2C_MAJOR}:{nr}"),
        rel_link("/sys/dev/char", &cpath),
    );

    let node = TcbArc::new(I2cDevNode {
        adapter: adapter.clone(),
        meta: IrqSafeSpinLock::new(NodeMeta {
            uid: 0,
            gid: 0,
            perms: 0o600,
        }),
    });
    PUBLISHED.lock().push(TcbArc::new(Published {
        adapter: adapter.clone(),
        dir: dir.clone(),
        node,
    }));
    kobject_emit_uevent(&dir, UeventAction::Add);
    kobject_emit_uevent(&cdev, UeventAction::Add);
    // Clients instantiated before the adapter was published.
    for c in client::clients_of(adapter.bus()) {
        client_added(&c);
    }
}

/// `i2cdev_detach_adapter` + `i2c_del_adapter`'s `device_unregister`.
pub fn detach_adapter(adapter: &Arc<I2cAdapter>) {
    let entry = {
        let mut published = PUBLISHED.lock();
        let Some(i) = published
            .iter()
            .position(|p| Arc::ptr_eq(&p.adapter, adapter))
        else {
            return;
        };
        published.remove(i)
    };
    let name = format!("i2c-{}", adapter.nr());
    if let Some(cdev) = entry
        .dir
        .get_child("i2c-dev")
        .and_then(|d| d.get_child(&name))
    {
        kobject_emit_uevent(&cdev, UeventAction::Remove);
    }
    let dropped: Vec<Arc<I2cClient>> = CLIENT_DIRS
        .lock()
        .iter()
        .filter(|(_, d)| d.path().starts_with(&format!("{}/", entry.dir.path())))
        .map(|(c, _)| c.clone())
        .collect();
    for c in &dropped {
        client_removed(c);
    }
    sys_child(&["class", "i2c-dev"]).remove_symlink(&name);
    sys_child(&["dev", "char"]).remove_symlink(&format!("{I2C_MAJOR}:{}", adapter.nr()));
    // device_del → acpi_device_notify_remove → acpi_unbind_one.
    narf_filesystem::sysfs::acpi_bus::acpi_unbind_one(&entry.dir);
    bus_devices().remove_symlink(&name);
    kobject_emit_uevent(&entry.dir, UeventAction::Remove);
    parent_of(&entry.dir).map(|p| p.remove_child(&name));
}

fn parent_of(dir: &TcbArc<Kobject>) -> Option<TcbArc<Kobject>> {
    let path = dir.path();
    let parent = path.rsplit_once('/')?.0;
    let mut k = get_root();
    for c in parent
        .trim_start_matches("/sys")
        .split('/')
        .filter(|c| !c.is_empty())
    {
        k = k.get_child(c)?;
    }
    Some(k)
}

fn published(adapter: &I2cAdapter) -> Option<TcbArc<Published>> {
    PUBLISHED
        .lock()
        .iter()
        .find(|p| core::ptr::eq(Arc::as_ptr(&p.adapter), adapter))
        .cloned()
}

/// The adapter device's sysfs directory (`/sys/devices/.../i2c-<N>`), while
/// it is published: what a DRM connector's `ddc` link points at.
pub fn adapter_kobject(adapter: &I2cAdapter) -> Option<TcbArc<Kobject>> {
    published(adapter).map(|p| p.dir.clone())
}

/// The sysfs path of `adapter`'s device (`/sys/devices/.../i2c-<N>`),
/// `None` while it is not published.
pub fn adapter_sysfs_path(adapter: &I2cAdapter) -> Option<String> {
    published(adapter).map(|p| p.dir.path())
}

/// The `<nr>-<addr>` name of a client device (`i2c_dev_set_name`).
pub fn client_dev_name(nr: u32, addr: u8) -> String {
    format!("{nr}-{addr:04x}")
}

/// `dev_name(&client->dev)` (`i2c_dev_set_name`): `i2c-<acpi_dev_name>` with an
/// ACPI companion.
pub(crate) fn dev_name_of(client: &I2cClient) -> String {
    if client.acpi_handle().is_some() {
        return format!("i2c-{}", client.kind());
    }
    let nr = registry::adapter_of(client.bus()).map_or(0, |adapter| adapter.nr());
    client_dev_name(nr, client.addr())
}

/// `wakeup_sysfs_add`, or `wakeup_sysfs_remove`, for the client's device.
pub(crate) fn client_wakeup_changed(client: &Arc<I2cClient>, device: WakeupDevice, capable: bool) {
    let dir = CLIENT_DIRS
        .lock()
        .iter()
        .find(|(c, _)| Arc::ptr_eq(c, client))
        .map(|(_, dir)| dir.clone());
    if let Some(dir) = dir {
        pm_wakeup_attr_group(&dir, device, capable);
    }
}

/// `device_register(&client->dev)`: the client's sysfs device.
pub fn client_added(client: &Arc<I2cClient>) {
    let Some(adapter) = registry::adapter_of(client.bus()) else {
        return;
    };
    let Some(entry) = published(&adapter) else {
        return;
    };
    if CLIENT_DIRS
        .lock()
        .iter()
        .any(|(c, _)| Arc::ptr_eq(c, client))
    {
        return;
    }
    let name = dev_name_of(client);
    let dir = get_or_create_child(&entry.dir, &name);
    let path = dir.path();
    let kind = client.kind().to_string();
    let shown = kind.clone();
    kobject_add_attr(&dir, "name", move || format!("{shown}\n"));
    // modalias_show / i2c_device_uevent: the companion's
    // `acpi_device_modalias` first, `i2c:<name>` without one.
    let modalias = client
        .acpi_handle()
        .and_then(narf_filesystem::sysfs::acpi_bus::acpi_device_modalias)
        .unwrap_or_else(|| format!("i2c:{kind}"));
    let shown = format!("{modalias}\n");
    kobject_add_attr(&dir, "modalias", move || shown.clone());
    let modalias = narf_filesystem::uevent::uevent_value(&modalias);
    kobject_add_uevent_attr(&dir, format!("MODALIAS={modalias}\n"));
    dir.add_symlink("subsystem", rel_link(&path, "/sys/bus/i2c"));
    bus_devices().add_symlink(name, rel_link("/sys/bus/i2c/devices", &path));
    if let Some(handle) = client.acpi_handle() {
        // device_add → acpi_device_notify → acpi_bind_one.
        let _ = narf_filesystem::sysfs::acpi_bus::acpi_bind_one(&dir, handle);
    }
    if let Some(device) = client.wakeup_device() {
        pm_wakeup_attr_group(&dir, device, true);
    }
    CLIENT_DIRS.lock().push((client.clone(), dir.clone()));
    kobject_emit_uevent(&dir, UeventAction::Add);
}

/// `device_unregister(&client->dev)`.
pub fn client_removed(client: &Arc<I2cClient>) {
    let dir = {
        let mut dirs = CLIENT_DIRS.lock();
        let Some(i) = dirs.iter().position(|(c, _)| Arc::ptr_eq(c, client)) else {
            return;
        };
        dirs.remove(i).1
    };
    let name = dir.name().to_string();
    // device_del → acpi_device_notify_remove → acpi_unbind_one.
    narf_filesystem::sysfs::acpi_bus::acpi_unbind_one(&dir);
    bus_devices().remove_symlink(&name);
    kobject_emit_uevent(&dir, UeventAction::Remove);
    if let Some(parent) = parent_of(&dir) {
        parent.remove_child(&name);
    }
}

/// The sysfs path of `client`'s device (`/sys/devices/.../i2c-<N>/<name>`),
/// `None` while its adapter is not published.
pub fn client_sysfs_path(client: &Arc<I2cClient>) -> Option<String> {
    let dir = CLIENT_DIRS
        .lock()
        .iter()
        .find(|(c, _)| Arc::ptr_eq(c, client))
        .map(|(_, d)| d.clone())?;
    Some(dir.path())
}

/// `sscanf("%hi")`: an `unsigned short` in C notation — `0x` hex, a
/// leading `0` octal, decimal otherwise — and the rest of the input.
fn parse_c_ushort(s: &str) -> Option<(u16, &str)> {
    let s = s.trim_start_matches([' ', '\t', '\n']);
    let (neg, s) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let (radix, digits) = if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
    {
        (16, rest)
    } else if s.starts_with('0') {
        (8, s)
    } else {
        (10, s)
    };
    let end = digits
        .char_indices()
        .find(|(_, c)| !c.is_digit(radix))
        .map_or(digits.len(), |(i, _)| i);
    if end == 0 {
        return None;
    }
    let v = u64::from_str_radix(&digits[..end], radix).ok()?;
    // %hi stores the conversion truncated to `short`.
    let v = if neg { v.wrapping_neg() } else { v } as u16;
    Some((v, &digits[end..]))
}

/// `sscanf(buf, "%hi%c", &addr, &end)` and its checks: the address, and
/// EINVAL for none or for anything but a newline after it.
fn parse_addr_param(rest: &str) -> Result<u16, FsError> {
    let (addr, tail) = parse_c_ushort(rest).ok_or(FsError::InvalidData)?;
    match tail.chars().next() {
        None | Some('\n') => Ok(addr),
        Some(_) => Err(FsError::InvalidData),
    }
}

/// `new_device_store`: "<type> <address>" instantiates a client.
fn new_device_store(adapter: &Arc<I2cAdapter>, buf: &[u8]) -> Result<(), FsError> {
    let s = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    let blank = s.find(' ').ok_or(FsError::InvalidData)?;
    if blank > I2C_NAME_SIZE - 1 {
        return Err(FsError::InvalidData);
    }
    let kind = s[..blank].to_string();
    let mut addr = parse_addr_param(&s[blank + 1..])?;
    let mut ten = false;
    if addr & I2C_ADDR_OFFSET_TEN_BIT == I2C_ADDR_OFFSET_TEN_BIT {
        addr &= !I2C_ADDR_OFFSET_TEN_BIT;
        ten = true;
    }
    if addr & I2C_ADDR_OFFSET_SLAVE != 0 {
        // I2C_CLIENT_SLAVE: a backend for the adapter's own slave mode,
        // which no NARF adapter has (`i2c_slave_register`).
        return Err(FsError::NotImplemented);
    }
    // i2c_check_addr_validity: a ten-bit address up to 0x3ff, a 7-bit one
    // 0x01..=0x7f. NARF clients are 7-bit. LINUX-GAP: a ten-bit client is
    // refused even on the adapters with I2C_FUNC_10BIT_ADDR (the GPU DP AUX
    // channels), which i2c-dev's I2C_TENBIT still reaches.
    if ten {
        return Err(if addr > 0x3ff {
            FsError::InvalidData
        } else {
            FsError::NotImplemented
        });
    }
    let addr = u8::try_from(addr).map_err(|_| FsError::InvalidData)?;
    match client::new_userspace_device(adapter.bus(), addr, kind) {
        Ok(_) => Ok(()),
        Err(crate::I2cError::Busy) => Err(FsError::Busy),
        Err(_) if adapter.is_leaving() => Err(FsError::NoDevice),
        Err(_) => Err(FsError::InvalidData),
    }
}

/// `delete_device_store`: "<address>" removes a userspace client.
fn delete_device_store(adapter: &Arc<I2cAdapter>, buf: &[u8]) -> Result<(), FsError> {
    let s = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    let addr = parse_addr_param(s)?;
    // `i2c_encode_flags_to_addr`: NARF clients carry no flag offsets.
    let addr = u8::try_from(addr).map_err(|_| FsError::NotFound)?;
    client::delete_userspace_device(adapter.bus(), addr).map_err(|_| FsError::NotFound)
}

// ── devfs ──────────────────────────────────────────────────────────────

fn lookup(name: &str) -> Option<TcbArc<dyn FileOps>> {
    let nr: u32 = name.strip_prefix("i2c-")?.parse().ok()?;
    if format!("i2c-{nr}") != name {
        return None;
    }
    let node = PUBLISHED
        .lock()
        .iter()
        .find(|p| p.adapter.nr() == nr)
        .map(|p| p.node.clone())?;
    Some(node)
}

fn enumerate() -> Vec<(String, FileType)> {
    PUBLISHED
        .lock()
        .iter()
        .map(|p| (format!("i2c-{}", p.adapter.nr()), FileType::Special))
        .collect()
}

impl FileOps for I2cDevNode {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::BadFd) })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::BadFd) })
    }

    fn stat(&self) -> Stat {
        I2cDevNode::stat(self)
    }

    fn rdev(&self) -> u64 {
        I2cDevNode::rdev(self)
    }

    fn ino(&self) -> u64 {
        narf_filesystem::devfs::char_device_inode(I2cDevNode::rdev(self))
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

    /// `i2cdev_open`, behind NARF's `CAP_SYS_RAWIO` gate (module docs):
    /// a fresh anonymous client per open, ENODEV once the adapter is gone.
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        if !narf_filesystem::caller_capable(CAP_SYS_RAWIO) {
            return Err(FsError::OperationNotPermitted);
        }
        Ok(Some(open_client(&self.adapter)?))
    }
}

/// `i2cdev_open` without the capability gate: the per-open file of
/// `adapter`. Kernel-internal and test entry point.
pub fn open_client(adapter: &Arc<I2cAdapter>) -> Result<TcbArc<dyn FileOps>, FsError> {
    let entry = published(adapter)
        .filter(|_| adapter.is_live())
        .ok_or(FsError::NoDevice)?;
    Ok(TcbArc::new(I2cDevFile {
        // i2cdev_open → i2c_get_adapter.
        adapter: AdapterUser::new(adapter).ok_or(FsError::NoDevice)?,
        node: entry.node.clone(),
        client: IrqSafeSpinLock::new(Client::default()),
    }))
}

// ── Per-open file ──────────────────────────────────────────────────────

/// The anonymous, never-registered client of one open (`file->private_data`).
#[derive(Clone, Copy, Debug, Default)]
struct Client {
    addr: u16,
    /// `I2C_M_TEN` (= `I2C_CLIENT_TEN`) and `I2C_CLIENT_PEC`.
    flags: u16,
}

#[derive(Debug)]
struct I2cDevFile {
    /// Put back when the file is closed (`i2cdev_release`).
    adapter: AdapterUser,
    node: TcbArc<I2cDevNode>,
    client: IrqSafeSpinLock<Client>,
}

/// A positive errno as the FsError the read/write path reports it with.
fn errno_fs(errno: i32) -> FsError {
    match errno {
        ENXIO => FsError::NoDeviceAddress,
        EREMOTEIO => FsError::RemoteIo,
        ETIMEDOUT => FsError::TransferTimedOut,
        EBUSY => FsError::Busy,
        EINVAL => FsError::InvalidData,
        EPROTO => FsError::Protocol,
        ENODEV => FsError::NoDevice,
        EFAULT => FsError::BadAddress,
        // LINUX-GAP: no FsError carries EOPNOTSUPP on the read/write path;
        // an SMBus-only adapter's read()/write() reports EINVAL.
        EOPNOTSUPP => FsError::Unsupported,
        // LINUX-GAP: an arbitration loss that outlived the retries is
        // -EAGAIN from Linux's read()/write(); FsError::WouldBlock would
        // park a blocking reader for a wakeup that never comes, so it is EIO.
        _ => FsError::Io(narf_block::BlockError::IOError),
    }
}

impl I2cDevFile {
    fn adapter(&self) -> &Arc<I2cAdapter> {
        &self.adapter
    }

    /// `i2c_master_recv` / `i2c_master_send` through the anonymous client.
    async fn master_io(&self, buf: &mut [u8], read: bool) -> Result<usize, i32> {
        let adapter = self.adapter();
        if !adapter.bus().functionality().contains(I2cFunc::I2C) {
            return Err(EOPNOTSUPP);
        }
        let c = *self.client.lock();
        let count = buf.len().min(MAX_MSG_LEN);
        let mut msgs = [I2cMsg {
            addr: c.addr,
            flags: (c.flags & I2C_M_TEN) | if read { I2C_M_RD } else { 0 },
            buf: &mut buf[..count],
        }];
        // `i2c_transfer_buffer_flags`: "If everything went ok (i.e. 1 msg
        // transmitted), return #bytes transmitted, else error code."
        match xfer::transfer(adapter, &mut msgs).await? {
            1 => Ok(count),
            _ => Err(EIO),
        }
    }

    async fn ioctl_inner(&self, cmd: u32, arg: u64, ctx: &dyn IoctlContext) -> Result<u64, i32> {
        let adapter = self.adapter();
        if !adapter.is_live() {
            return Err(ENODEV);
        }
        match cmd {
            I2C_SLAVE | I2C_SLAVE_FORCE => {
                let ten = self.client.lock().flags & I2C_M_TEN != 0;
                if arg > 0x3ff || (!ten && arg > 0x7f) {
                    return Err(EINVAL);
                }
                if cmd == I2C_SLAVE
                    && u8::try_from(arg).is_ok_and(|a| client::addr_bound(adapter.bus(), a))
                {
                    return Err(EBUSY);
                }
                self.client.lock().addr = arg as u16;
                Ok(0)
            }
            I2C_TENBIT => {
                let mut c = self.client.lock();
                if arg != 0 {
                    c.flags |= I2C_M_TEN;
                } else {
                    c.flags &= !I2C_M_TEN;
                }
                Ok(0)
            }
            I2C_PEC => {
                let mut c = self.client.lock();
                if arg != 0 {
                    c.flags |= xfer::I2C_CLIENT_PEC;
                } else {
                    c.flags &= !xfer::I2C_CLIENT_PEC;
                }
                Ok(0)
            }
            I2C_FUNCS => {
                let funcs = u64::from(adapter.bus().functionality().bits());
                ctx.write(arg, &funcs.to_ne_bytes()).map_err(|_| EFAULT)?;
                Ok(0)
            }
            I2C_RDWR => self.ioctl_rdwr(arg, ctx).await,
            I2C_SMBUS => self.ioctl_smbus(arg, ctx).await,
            I2C_RETRIES => {
                let retries = u32::try_from(arg)
                    .ok()
                    .filter(|r| *r <= i32::MAX as u32)
                    .ok_or(EINVAL)?;
                adapter.set_retries(retries);
                Ok(0)
            }
            I2C_TIMEOUT => {
                // "For historical reasons, user-space sets the timeout value
                // in units of 10 ms."
                if arg > (i32::MAX / 10) as u64 {
                    return Err(EINVAL);
                }
                // LINUX-GAP: the timeout bounds the core's arbitration-loss
                // retry loop, as `adap->timeout` does in `__i2c_transfer`;
                // NARF's controller drivers keep their own fixed per-transfer
                // completion budgets and do not read it.
                adapter.set_timeout_ms(arg as u32 * 10);
                Ok(0)
            }
            _ => Err(ENOTTY),
        }
    }

    /// `I2C_RDWR` + `i2cdev_ioctl_rdwr`.
    async fn ioctl_rdwr(&self, arg: u64, ctx: &dyn IoctlContext) -> Result<u64, i32> {
        let mut hdr = [0u8; IOCTL_DATA_SIZE];
        ctx.read(arg, &mut hdr).map_err(|_| EFAULT)?;
        let msgs_ptr = u64::from_ne_bytes(hdr[0..8].try_into().unwrap());
        let nmsgs = u32::from_ne_bytes(hdr[8..12].try_into().unwrap());
        if msgs_ptr == 0 || nmsgs == 0 || nmsgs > I2C_RDWR_IOCTL_MAX_MSGS {
            return Err(EINVAL);
        }
        let mut raw = vec![0u8; nmsgs as usize * I2C_MSG_SIZE];
        ctx.read(msgs_ptr, &mut raw).map_err(|_| EFAULT)?;
        let adapter = self.adapter();
        // "Adapter must support I2C transfers".
        if !adapter.bus().functionality().contains(I2cFunc::I2C) {
            return Err(EOPNOTSUPP);
        }
        let mut heads: Vec<(u16, u16, u64)> = Vec::with_capacity(nmsgs as usize);
        let mut bufs: Vec<Vec<u8>> = Vec::with_capacity(nmsgs as usize);
        for m in raw.chunks_exact(I2C_MSG_SIZE) {
            let addr = u16::from_ne_bytes([m[0], m[1]]);
            let mut flags = u16::from_ne_bytes([m[2], m[3]]);
            let len = usize::from(u16::from_ne_bytes([m[4], m[5]]));
            let ptr = u64::from_ne_bytes(m[8..16].try_into().unwrap());
            // "Limit the size of the message to a sane amount".
            if len > MAX_MSG_LEN {
                return Err(EINVAL);
            }
            // memdup_user of every buffer, reads included.
            let mut buf = vec![0u8; len];
            ctx.read(ptr, &mut buf).map_err(|_| EFAULT)?;
            flags |= I2C_M_DMA_SAFE;
            if flags & I2C_M_RECV_LEN != 0 {
                let extra = buf.first().copied().map_or(0, usize::from);
                if flags & I2C_M_RD == 0
                    || len < 1
                    || extra < 1
                    || len < extra + crate::smbus::SMBUS_BLOCK_MAX
                {
                    return Err(EINVAL);
                }
                buf.truncate(extra);
            }
            heads.push((addr, flags, ptr));
            bufs.push(buf);
        }
        let res = {
            let mut msgs: Vec<I2cMsg<'_>> = heads
                .iter()
                .zip(bufs.iter_mut())
                .map(|(&(addr, flags, _), buf)| I2cMsg {
                    addr,
                    flags,
                    buf: buf.as_mut_slice(),
                })
                .collect();
            xfer::transfer(adapter, &mut msgs).await
        };
        let n = res?;
        for ((_, flags, ptr), buf) in heads.iter().zip(bufs.iter()) {
            if flags & I2C_M_RD != 0 {
                ctx.write(*ptr, buf).map_err(|_| EFAULT)?;
            }
        }
        Ok(n as u64)
    }

    /// `I2C_SMBUS` + `i2cdev_ioctl_smbus`.
    async fn ioctl_smbus(&self, arg: u64, ctx: &dyn IoctlContext) -> Result<u64, i32> {
        use crate::xfer::*;
        let mut hdr = [0u8; IOCTL_DATA_SIZE];
        ctx.read(arg, &mut hdr).map_err(|_| EFAULT)?;
        let read_write = hdr[0];
        let command = hdr[1];
        let mut size = u32::from_ne_bytes(hdr[4..8].try_into().unwrap());
        let data_ptr = u64::from_ne_bytes(hdr[8..16].try_into().unwrap());
        if !matches!(
            size,
            I2C_SMBUS_BYTE
                | I2C_SMBUS_QUICK
                | I2C_SMBUS_BYTE_DATA
                | I2C_SMBUS_WORD_DATA
                | I2C_SMBUS_PROC_CALL
                | I2C_SMBUS_BLOCK_DATA
                | I2C_SMBUS_I2C_BLOCK_BROKEN
                | I2C_SMBUS_I2C_BLOCK_DATA
                | I2C_SMBUS_BLOCK_PROC_CALL
        ) {
            return Err(EINVAL);
        }
        if read_write != I2C_SMBUS_READ && read_write != I2C_SMBUS_WRITE {
            return Err(EINVAL);
        }
        let adapter = self.adapter();
        let c = *self.client.lock();
        let mut temp = [0u8; SMBUS_DATA_LEN];
        if size == I2C_SMBUS_QUICK || (size == I2C_SMBUS_BYTE && read_write == I2C_SMBUS_WRITE) {
            // "These are special: we do not use data".
            smbus_xfer(
                adapter, c.addr, c.flags, read_write, command, size, &mut temp,
            )
            .await?;
            return Ok(0);
        }
        if data_ptr == 0 {
            return Err(EINVAL);
        }
        let datasize = match size {
            I2C_SMBUS_BYTE_DATA | I2C_SMBUS_BYTE => 1,
            I2C_SMBUS_WORD_DATA | I2C_SMBUS_PROC_CALL => 2,
            _ => SMBUS_DATA_LEN,
        };
        if size == I2C_SMBUS_PROC_CALL
            || size == I2C_SMBUS_BLOCK_PROC_CALL
            || size == I2C_SMBUS_I2C_BLOCK_DATA
            || read_write == I2C_SMBUS_WRITE
        {
            ctx.read(data_ptr, &mut temp[..datasize])
                .map_err(|_| EFAULT)?;
        }
        if size == I2C_SMBUS_I2C_BLOCK_BROKEN {
            // "Convert old I2C block commands to the new convention."
            size = I2C_SMBUS_I2C_BLOCK_DATA;
            if read_write == I2C_SMBUS_READ {
                temp[0] = crate::smbus::SMBUS_BLOCK_MAX as u8;
            }
        }
        smbus_xfer(
            adapter, c.addr, c.flags, read_write, command, size, &mut temp,
        )
        .await?;
        if size == I2C_SMBUS_PROC_CALL
            || size == I2C_SMBUS_BLOCK_PROC_CALL
            || read_write == I2C_SMBUS_READ
        {
            ctx.write(data_ptr, &temp[..datasize]).map_err(|_| EFAULT)?;
        }
        Ok(0)
    }
}

impl FileOps for I2cDevFile {
    /// `i2cdev_read`: up to 8192 bytes from the client's address.
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner =
            { Box::pin(async move { self.master_io(buf, true).await.map_err(errno_fs) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    /// `i2cdev_write`: up to 8192 bytes to the client's address.
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            Box::pin(async move {
                let mut copy = buf[..buf.len().min(MAX_MSG_LEN)].to_vec();
                self.master_io(&mut copy, false).await.map_err(errno_fs)
            })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    /// `i2cdev_ioctl`. Failures are returned as the negative errno the
    /// Linux handler returns (the syscall layer passes the value through).
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_3
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        ctx: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            Ok(match self.ioctl_inner(cmd, arg, ctx).await {
                Ok(v) => v,
                Err(errno) => (-i64::from(errno)) as u64,
            })
        })
    }

    fn stat(&self) -> Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        self.node.stat()
    }

    fn rdev(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        self.node.rdev()
    }

    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        narf_filesystem::devfs::char_device_inode(self.node.rdev())
    }

    fn owners(&self) -> (u32, u32) {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let m = self.node.meta.lock();
        (m.uid, m.gid)
    }

    /// No file position (i2c-dev has no `llseek`).
    fn is_stream(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        true
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "i2c_dev_tests.rs"]
mod tests;
