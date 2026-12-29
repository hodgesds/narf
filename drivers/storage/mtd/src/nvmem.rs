// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2015 Srinivas Kandagatla <srinivas.kandagatla@linaro.org>
// Copyright (C) 2013 Maxime Ripard <maxime.ripard@free-electrons.com>
// Copyright © 1999-2010 David Woodhouse <dwmw2@infradead.org>
// Linux sources for portions of this file:
// - drivers/nvmem/core.c (GPL-2.0): nvmem_register()'s naming and id
//   allocation, nvmem_access_locked()'s range check,
//   bin_attr_nvmem_read(), nvmem_bin_attr_get_umode(), type_show() and
//   nvmem_type_str, __nvmem_device_get() by name, nvmem_device_read(),
//   nvmem_cell_info_to_nvmem_cell_entry_nodup(), __nvmem_cell_read()
//   and nvmem_device_cell_read().
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/nvmem/core.c
//   Original authors: Srinivas Kandagatla, Maxime Ripard
// - drivers/mtd/mtdcore.c (GPL-2.0-or-later): mtd_nvmem_reg_read(),
//   mtd_nvmem_add(), mtd_otp_size(), mtd_otp_nvmem_register(),
//   mtd_nvmem_user_otp_reg_read(), mtd_nvmem_fact_otp_reg_read() and
//   mtd_otp_nvmem_add().
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/mtdcore.c
//   Original authors: David Woodhouse
// Modified for NARF (Rust rewrite). 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! MTD devices as NVMEM providers.
//!
//! Every registered MTD device is an NVMEM device of the same name
//! (`mtd_nvmem_add()`): read-only, root-only, byte-addressed, reading
//! through `mtd_read()`. A flash with OTP areas also gets `user-otpN`
//! and `factory-otpN` devices over the user and factory areas, sized
//! by the sum of their regions (`mtd_otp_nvmem_add()`, run by
//! [`crate::partitions::device_parse_register`] before the device or
//! its partitions are added). `N` comes from the id every NVMEM device
//! takes, the MTD ones included (`nvmem_ida`).
//!
//! ```text
//! <mtdN class device>/mtdN/      the MTD device's provider
//! <mtd->dev.parent>/user-otpN/   OTP providers sit on the physical
//! <mtd->dev.parent>/factory-otpN/ device (/sys/devices/ without one)
//!     nvmem    0400, size bytes  (bin_attr_nvmem_read)
//!     type     "Unknown" or "OTP"
//!     uevent   subsystem -> /sys/bus/nvmem
//! /sys/bus/nvmem/devices/<name> -> the device
//! ```
//!
//! In-kernel users find a device with [`get`] (`nvmem_device_get()` by
//! name) and read it with [`NvmemDevice::read`] (`nvmem_device_read()`)
//! or [`NvmemDevice::cell_read`] (`nvmem_device_cell_read()`).
//!
//! Linux feeds the factory OTP bytes to `add_device_randomness()`, but
//! passes the read's return value (0 after a full read) as the length,
//! so nothing reaches the pool; the read is still done and its failure
//! still fails the registration, as there.
//!
//! LINUX-GAP: no Devicetree consumer reaches these providers yet:
//! `nvmem-cells` phandles into an MTD node, the `nvmem-cells`
//! compatible's legacy fixed cells, `nvmem-layout` and the `cells/`
//! sysfs group are not wired, and `of_node` is not set. The `power/`
//! group and the bus's `drivers_probe`, `drivers_autoprobe` and
//! `uevent` files are missing as for other NARF buses.

use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use narf_filesystem::sysfs::bin_ops::{self, BinOps, BinRead};
use narf_filesystem::sysfs::{
    get_or_create_child, kobject_add_attr, kobject_add_sized_bin_attr, kobject_add_uevent_attr,
    kobject_emit_uevent, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::FsError;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

use crate::class::{parent_device, publishing, relative_link, sys_child};
use crate::{MtdError, MtdInfo, OtpInfo};
use narf_lib::tcb_arena::TcbArc;

/// `enum nvmem_type`, as far as MTD uses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvmemType {
    /// `NVMEM_TYPE_UNKNOWN`: the MTD device itself.
    Unknown,
    /// `NVMEM_TYPE_OTP`: a user or factory OTP area.
    Otp,
}

impl NvmemType {
    /// `nvmem_type_str[]`, the sysfs `type` attribute.
    pub fn sysfs_name(self) -> &'static str {
        match self {
            NvmemType::Unknown => "Unknown",
            NvmemType::Otp => "OTP",
        }
    }
}

/// What a provider's `reg_read` reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvmemSource {
    /// `mtd_nvmem_reg_read()`: the device's data.
    Mtd,
    /// `mtd_nvmem_user_otp_reg_read()`: the user OTP area.
    UserOtp,
    /// `mtd_nvmem_fact_otp_reg_read()`: the factory OTP area.
    FactoryOtp,
}

/// `struct nvmem_cell_info`: a cell of `bytes` bytes at `offset`, or,
/// with `nbits` set, a bit field of `nbits` bits from `bit_offset`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NvmemCellInfo {
    pub offset: u32,
    pub bytes: u32,
    pub bit_offset: u32,
    pub nbits: u32,
}

/// The sysfs `nvmem` file's mode (`nvmem_bin_attr_get_umode()`): MTD
/// providers are root-only and have no `reg_write`, so 0400.
const NVMEM_MODE: u16 = 0o400;

/// `struct nvmem_device` registered for an MTD device.
pub struct NvmemDevice {
    /// `nvmem->id` (`nvmem_ida`).
    id: u32,
    /// The device name: `mtdN`, `user-otpN` or `factory-otpN`.
    name: String,
    size: u64,
    ntype: NvmemType,
    source: NvmemSource,
    /// `config.priv`: the MTD device read.
    mtd: Weak<MtdInfo>,
    /// The parent directory and the device's own, while published.
    dir: IrqSafeSpinLock<Option<(TcbArc<Kobject>, TcbArc<Kobject>)>>,
}

impl core::fmt::Debug for NvmemDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NvmemDevice")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("size", &self.size)
            .field("type", &self.ntype)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl NvmemDevice {
    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn nvmem_type(&self) -> NvmemType {
        self.ntype
    }

    pub fn source(&self) -> NvmemSource {
        self.source
    }

    /// `nvmem->read_only`: set by `mtd_nvmem_add()`, and for the OTP
    /// providers because they have no `reg_write`.
    pub fn read_only(&self) -> bool {
        true
    }

    /// `nvmem->root_only`: both MTD configs set it.
    pub fn root_only(&self) -> bool {
        true
    }

    /// The sysfs `nvmem` file's mode.
    pub fn mode(&self) -> u16 {
        NVMEM_MODE
    }

    /// Whether this provider reads `mtd`.
    pub fn belongs_to(&self, mtd: &Arc<MtdInfo>) -> bool {
        core::ptr::eq(self.mtd.as_ptr(), Arc::as_ptr(mtd))
    }

    /// The provider's `reg_read`: all `buf.len()` bytes at `offset`
    /// or an error (`-EIO` for a short read). `-ENODEV` once the MTD
    /// device is gone, as for a provider whose ops were cleared.
    fn reg_read(&self, offset: u64, buf: &mut [u8]) -> Result<(), MtdError> {
        let mtd = self.mtd.upgrade().ok_or(MtdError::NoDevice)?;
        let n = match self.source {
            // `-EUCLEAN` is good data: a status here, not an error.
            NvmemSource::Mtd => mtd.read(offset, buf).map(|_| buf.len())?,
            NvmemSource::UserOtp => mtd.read_user_prot_reg(offset, buf)?,
            NvmemSource::FactoryOtp => mtd.read_fact_prot_reg(offset, buf)?,
        };
        if n == buf.len() {
            Ok(())
        } else {
            Err(MtdError::Io)
        }
    }

    /// `nvmem_device_read(nvmem, offset, bytes, buf)`: `-ERANGE` for a
    /// range past the end (`nvmem_access_locked()`).
    pub fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), MtdError> {
        if offset > self.size || buf.len() as u64 > self.size - offset {
            return Err(MtdError::OutOfRange);
        }
        self.reg_read(offset, buf)
    }

    /// `nvmem_device_cell_read(nvmem, info, buf)`: the cell's bytes,
    /// a bit field shifted down to bit 0 with the bits above `nbits`
    /// cleared (`nvmem_shift_read_buffer_in_place()`).
    pub fn cell_read(&self, info: &NvmemCellInfo) -> Result<Vec<u8>, MtdError> {
        // nvmem_cell_info_to_nvmem_cell_entry_nodup(): word_size and
        // stride are 1, so every offset and length is aligned.
        let bytes = if info.nbits != 0 {
            (info.nbits + info.bit_offset).div_ceil(8)
        } else {
            info.bytes
        } as usize;
        let mut buf = alloc::vec![0u8; bytes];
        self.read(u64::from(info.offset), &mut buf)?;
        if info.bit_offset != 0 || info.nbits != 0 {
            narf_bus::of_net::nvmem_shift_read_buffer_in_place(
                &mut buf,
                bytes,
                info.bit_offset,
                info.nbits,
            );
        }
        Ok(buf)
    }

    /// `bin_attr_nvmem_read()` behind `sysfs_kf_bin_read()`, which
    /// clamps the request to the file's size. `EOPNOTSUPP` from the
    /// provider is `EPERM` to the reader.
    pub fn bin_read(&self, pos: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        if pos >= self.size {
            return Ok(0);
        }
        let count = buf
            .len()
            .min((self.size - pos).min(usize::MAX as u64) as usize);
        if count == 0 {
            return Ok(0);
        }
        match self.read(pos, &mut buf[..count]) {
            Ok(()) => Ok(count),
            Err(MtdError::NotSupported) => Err(FsError::OperationNotPermitted),
            Err(e) => Err(crate::chardev::fs_error(e)),
        }
    }
}

/// Every registered provider, in registration order.
static DEVICES: SharedRegistryLock<Vec<Arc<NvmemDevice>>> = SharedRegistryLock::new(Vec::new());

/// `dev_set_name()`'s three cases for the two `config.id`s MTD uses.
#[derive(Clone, Copy)]
enum DevId {
    /// `NVMEM_DEVID_NONE`: the name as given.
    None,
    /// `NVMEM_DEVID_AUTO`: the name and the device's id.
    Auto,
}

/// Where the provider's device hangs (`config.dev`).
enum Parent {
    /// The MTD class device (`mtd_nvmem_add()`).
    MtdDevice,
    /// `mtd->dev.parent` (`mtd_otp_nvmem_register()`).
    Physical,
}

/// `nvmem_register()` for one of the MTD configs.
fn register(
    mtd: &Arc<MtdInfo>,
    name: &str,
    devid: DevId,
    size: u64,
    ntype: NvmemType,
    source: NvmemSource,
    parent: Parent,
) -> Arc<NvmemDevice> {
    let dev = {
        let mut devices = DEVICES.lock();
        // ida_alloc(): the lowest id no provider holds.
        let id = (0u32..)
            .find(|i| !devices.iter().any(|d| d.id == *i))
            .unwrap_or(0);
        let name = match devid {
            DevId::None => String::from(name),
            DevId::Auto => format!("{name}{id}"),
        };
        let dev = narf_lib::sync::shared_arc(NvmemDevice {
            id,
            name,
            size,
            ntype,
            source,
            mtd: Arc::downgrade(mtd),
            dir: IrqSafeSpinLock::new(None),
        });
        devices.push(dev.clone());
        dev
    };
    let base = match parent {
        Parent::MtdDevice => crate::class::device_dir(mtd),
        Parent::Physical => Some(
            parent_device(mtd.dev_parent().as_deref()).unwrap_or_else(|| sys_child(&["devices"])),
        ),
    };
    if let Some(base) = base {
        publish(&dev, base);
    }
    dev
}

/// `nvmem_unregister()`.
fn unregister(dev: &Arc<NvmemDevice>) {
    DEVICES.lock().retain(|d| !Arc::ptr_eq(d, dev));
    unpublish(dev);
}

/// `device_add()` of the provider: its directory, attributes and the
/// bus link.
fn publish(dev: &Arc<NvmemDevice>, base: TcbArc<Kobject>) {
    if !publishing() {
        return;
    }
    let dir = get_or_create_child(&base, &dev.name);
    populate(&dir, dev);
    let path = dir.path();
    dir.add_symlink("subsystem", relative_link(&path, "/sys/bus/nvmem"));
    let _ = sys_child(&["bus", "nvmem", "drivers"]);
    sys_child(&["bus", "nvmem", "devices"]).add_symlink(
        dev.name.clone(),
        relative_link("/sys/bus/nvmem/devices", &path),
    );
    *dev.dir.lock() = Some((base, dir.clone()));
    kobject_emit_uevent(&dir, UeventAction::Add);
}

/// The provider's attributes (`nvmem_dev_groups`) on `dir`, reading
/// `dev` through a weak reference: `nvmem` and `type`, and an empty
/// `uevent` (the bus adds no variables). `force_ro` is hidden, as for
/// any provider without `reg_write`.
pub fn populate(dir: &TcbArc<Kobject>, dev: &Arc<NvmemDevice>) {
    let weak = Arc::downgrade(dev);
    let w = weak.clone();
    // The fallible read below answers; this one serves the table every
    // binary attribute needs.
    kobject_add_sized_bin_attr(
        dir,
        "nvmem",
        dev.mode(),
        dev.size,
        Arc::new(move |pos: usize, buf: &mut [u8]| {
            w.upgrade()
                .and_then(|d| d.bin_read(pos as u64, buf).ok())
                .unwrap_or(0)
        }),
    );
    let read: BinRead = Arc::new(move |pos: u64, buf: &mut [u8]| {
        weak.upgrade().ok_or(FsError::NoDevice)?.bin_read(pos, buf)
    });
    bin_ops::set(
        dir,
        "nvmem",
        BinOps {
            read: Some(read),
            ..BinOps::default()
        },
    );
    let ty = dev.ntype.sysfs_name();
    kobject_add_attr(dir, "type", move || format!("{ty}\n"));
    kobject_add_uevent_attr(dir, String::new());
}

/// `device_del()` of the provider.
fn unpublish(dev: &NvmemDevice) {
    let Some((base, dir)) = dev.dir.lock().take() else {
        return;
    };
    kobject_emit_uevent(&dir, UeventAction::Remove);
    bin_ops::clear_all(&dir);
    sys_child(&["bus", "nvmem", "devices"]).remove_symlink(&dev.name);
    base.remove_child(&dev.name);
}

/// `__nvmem_device_get(name, device_match_name)`: the provider named
/// `name`.
pub fn get(name: &str) -> Option<Arc<NvmemDevice>> {
    DEVICES.lock().iter().find(|d| d.name == name).cloned()
}

/// Every registered provider.
pub fn list() -> Vec<Arc<NvmemDevice>> {
    DEVICES.lock().clone()
}

/// The providers reading `mtd`.
pub fn of_mtd(mtd: &Arc<MtdInfo>) -> Vec<Arc<NvmemDevice>> {
    DEVICES
        .lock()
        .iter()
        .filter(|d| d.belongs_to(mtd))
        .cloned()
        .collect()
}

/// `mtd_nvmem_add()`: register `mtd` itself, under its class device
/// (`add_mtd_device()`, after `device_register()`).
pub fn mtd_nvmem_add(mtd: &Arc<MtdInfo>) -> Arc<NvmemDevice> {
    register(
        mtd,
        &format!("mtd{}", mtd.index()),
        DevId::None,
        mtd.size(),
        NvmemType::Unknown,
        NvmemSource::Mtd,
        Parent::MtdDevice,
    )
}

/// `nvmem_unregister(mtd->nvmem)` (`mtd_device_release()`).
pub fn mtd_nvmem_remove(mtd: &Arc<MtdInfo>) {
    let devs: Vec<_> = DEVICES
        .lock()
        .iter()
        .filter(|d| d.source == NvmemSource::Mtd && d.belongs_to(mtd))
        .cloned()
        .collect();
    for d in &devs {
        unregister(d);
    }
}

/// `mtd_otp_size()`: the sum of the user or factory regions' lengths;
/// `-ENODATA` means there are none.
fn otp_size(mtd: &MtdInfo, user: bool) -> Result<u64, MtdError> {
    // PAGE_SIZE of struct otp_info.
    const INFO_LEN: usize = 4096;
    let info = if user {
        mtd.get_user_prot_info(INFO_LEN)
    } else {
        mtd.get_fact_prot_info(INFO_LEN)
    };
    match info {
        Ok(regions) => Ok(regions.iter().map(|r: &OtpInfo| u64::from(r.length)).sum()),
        Err(MtdError::NoData) => Ok(0),
        Err(e) => Err(e),
    }
}

/// `mtd_otp_nvmem_add()`: the `user-otp` and `factory-otp` providers
/// of a flash with OTP areas. A device without the hooks gets none;
/// `-EOPNOTSUPP` from them is not an error. Any other error unregisters
/// what was added and fails.
pub fn mtd_otp_nvmem_add(mtd: &Arc<MtdInfo>) -> Result<(), MtdError> {
    use crate::otp_op;
    let mut user_dev = None;
    let r = (|| {
        if mtd.otp_ops() & (otp_op::USER_INFO | otp_op::USER_READ)
            == otp_op::USER_INFO | otp_op::USER_READ
        {
            let size = otp_size(mtd, true)?;
            if size > 0 {
                user_dev = Some(register(
                    mtd,
                    "user-otp",
                    DevId::Auto,
                    size,
                    NvmemType::Otp,
                    NvmemSource::UserOtp,
                    Parent::Physical,
                ));
            }
        }
        if mtd.otp_ops() & (otp_op::FACT_INFO | otp_op::FACT_READ)
            == otp_op::FACT_INFO | otp_op::FACT_READ
        {
            let size = otp_size(mtd, false)?;
            if size > 0 {
                // The read that feeds add_device_randomness() in Linux
                // (with a length of 0, see the module docs).
                let mut otp = alloc::vec![0u8; size as usize];
                let n = mtd.read_fact_prot_reg(0, &mut otp)?;
                if n != otp.len() {
                    return Err(MtdError::Io);
                }
                register(
                    mtd,
                    "factory-otp",
                    DevId::Auto,
                    size,
                    NvmemType::Otp,
                    NvmemSource::FactoryOtp,
                    Parent::Physical,
                );
            }
        }
        Ok(())
    })();
    match r {
        Ok(()) => Ok(()),
        Err(e) => {
            if let Some(d) = user_dev {
                unregister(&d);
            }
            if e == MtdError::NotSupported {
                Ok(())
            } else {
                narf_console::klog!(
                    "mtd: {}: failed to register OTP NVMEM device (errno {})",
                    mtd.name(),
                    e.errno()
                );
                Err(e)
            }
        }
    }
}

/// `nvmem_unregister()` of `mtd`'s `user-otp` and `factory-otp`
/// providers (`mtd_device_unregister()`, and a failed
/// `mtd_device_parse_register()`).
pub fn mtd_otp_nvmem_remove(mtd: &Arc<MtdInfo>) {
    let devs: Vec<_> = DEVICES
        .lock()
        .iter()
        .filter(|d| d.source != NvmemSource::Mtd && d.belongs_to(mtd))
        .cloned()
        .collect();
    for d in &devs {
        unregister(d);
    }
}

/// Providers saved by [`__snapshot_for_test`].
pub type Snapshot = Vec<Arc<NvmemDevice>>;

/// Test-only: the providers, saved with the MTD registry.
#[doc(hidden)]
pub fn __snapshot_for_test() -> Snapshot {
    DEVICES.lock().clone()
}

/// Test-only: put back a [`__snapshot_for_test`] snapshot.
#[doc(hidden)]
pub fn __restore_for_test(snapshot: Snapshot) {
    *DEVICES.lock() = snapshot;
}
