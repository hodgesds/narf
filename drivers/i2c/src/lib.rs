// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! I2C bus trait + AMD FCH and Intel LPSS controller drivers.
//!
//! Three layers:
//! - `I2cBus` trait + `I2cOp` + a process-global registry of buses,
//!   so HID-over-I2C and other client drivers can locate a bus by
//!   name (typically the ACPI path of the controller) without
//!   plumbing an Arc through every initcall.
//! - `amd_fch` — an AMD FCH I2C controller driver. The FCH I2C IP is
//!   the Synopsys DesignWare core lightly relabelled, so the register
//!   map below is the standard DW-i2c map. Discovery walks the AML
//!   namespace for `AMDI0010 / AMDI0019 / AMDI0510 / AMD0010`,
//!   decodes `_CRS` for MMIO base + IRQ, and hands the resulting
//!   driver instance to the registry.
//! - `lpss` — Intel PCH LPSS I2C controllers (Tiger Lake / Alder Lake
//!   / Raptor Lake and earlier). Same DW core, different ACPI HIDs
//!   (`INT3xxx` / `80860Fxx` / `808622xx`). Stage-0 skeleton:
//!   discovery + MMIO mapping + IC_COMP_TYPE probe + bus
//!   registration + transfer state machine.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod acpi;
pub mod adapter_parent;
pub mod amd_fch;
pub(crate) mod amdpsp;
pub mod bcm2835;
pub mod client;
pub mod dw;
pub(crate) mod dw_pm;
pub mod dw_speed;
pub mod exynos_hsi2c;
pub mod gsb;
pub mod i2c_dev;
pub mod i801;
pub mod lpss;
pub mod mux;
pub mod of;
pub mod piix4;
pub mod registry;
pub mod smbus;
pub mod smbus_region;
pub mod spd;
pub mod xfer;

#[cfg(any(test, feature = "kernel-test"))]
mod dw_model;

use alloc::boxed::Box;
use alloc::vec::Vec;
use async_trait::async_trait;

/// One operation in an I2C transfer. The bus issues a single
/// (repeated-)START between ops and a STOP after the last op. Repeated
/// reads/writes against the same target inside one `transfer()` call
/// are atomic with respect to other tasks holding the bus mutex.
#[derive(Debug)]
pub enum I2cOp<'a> {
    Write(&'a [u8]),
    Read(&'a mut [u8]),
}

/// Surface for I2C errors. Stays narrow on purpose: drivers turn
/// hardware-specific failure registers into one of these so callers
/// can decide policy (retry / abandon / log) without learning every
/// controller's quirks.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum I2cError {
    /// Target NACK'd its address phase — the device is not present
    /// at this slave address.
    Nack,
    /// Bus arbitration loss (multi-master). Rare on AMD FCH (no
    /// other master in PC layouts) but the controller still flags it.
    ArbLost,
    /// Generic transfer abort raised by the controller (TX_ABRT).
    /// `code` carries the controller-specific abort reason for logs.
    Abort(u32),
    /// Transfer didn't complete within the bus mutex's timeout.
    Timeout,
    /// Hardware register read returned an impossible value (read 0
    /// from the DW component-type register, etc.). Usually means the
    /// MMIO mapping points at the wrong place.
    BadHardware,
    /// The host is owned by someone else and did not become free: a
    /// stuck status register, or firmware (the FCH IMC) holding the
    /// SMBus semaphore. Linux returns `-EBUSY`.
    Busy,
    /// The adapter cannot run this kind of transfer: an SMBus-only
    /// host asked for raw I2C, or a size it has no hardware for.
    /// Linux returns `-EOPNOTSUPP`.
    Unsupported,
    /// The request itself is malformed — for example a block write
    /// longer than [`smbus::SMBUS_BLOCK_MAX`]. Linux returns `-EINVAL`.
    InvalidArgs,
    /// The device broke the protocol — for example an SMBus block read
    /// whose count is 0 or over 32. Linux returns `-EPROTO`.
    Protocol,
    /// The system sleeps, and the adapter with it. Linux returns
    /// `-ESHUTDOWN`.
    Suspended,
}

/// `I2C_M_*` message flags (include/uapi/linux/i2c.h).
pub mod msg_flags {
    /// Read from slave to master.
    pub const I2C_M_RD: u16 = 0x0001;
    /// Ten-bit target address (`I2C_FUNC_10BIT_ADDR`).
    pub const I2C_M_TEN: u16 = 0x0010;
    /// The buffer is DMA-safe (set by the core, not a protocol flag).
    pub const I2C_M_DMA_SAFE: u16 = 0x0200;
    /// The first received byte is the length of the rest.
    pub const I2C_M_RECV_LEN: u16 = 0x0400;
    /// Protocol mangling (`I2C_FUNC_PROTOCOL_MANGLING`): skip the read ACK.
    pub const I2C_M_NO_RD_ACK: u16 = 0x0800;
    /// Protocol mangling: carry on after a NAK.
    pub const I2C_M_IGNORE_NAK: u16 = 0x1000;
    /// Protocol mangling: invert the R/W bit.
    pub const I2C_M_REV_DIR_ADDR: u16 = 0x2000;
    /// No (repeated) START before this message (`I2C_FUNC_NOSTART`).
    pub const I2C_M_NOSTART: u16 = 0x4000;
    /// A STOP after this message (`I2C_FUNC_PROTOCOL_MANGLING`).
    pub const I2C_M_STOP: u16 = 0x8000;
}

/// One message of a combined transfer, Linux `struct i2c_msg`: its own
/// target address and `I2C_M_*` flags, and the bytes to write or the
/// buffer to read into (`flags & I2C_M_RD`).
#[derive(Debug)]
pub struct I2cMsg<'a> {
    pub addr: u16,
    pub flags: u16,
    pub buf: &'a mut [u8],
}

/// Async I2C bus interface. The implementor owns the controller's
/// MMIO + any IRQ vector and serialises concurrent transfers via its
/// own internal mutex — callers just `.transfer().await`.
#[async_trait]
pub trait I2cBus: Send + Sync + core::fmt::Debug {
    /// Issue a sequence of ops against the 7-bit target address
    /// `addr`. Single (repeated-)START between ops, STOP after last.
    async fn transfer(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError>;

    /// Identifier for the registry — typically the ACPI path of the
    /// controller (e.g. `\_SB.I2CA`). Unique within a single boot.
    fn name(&self) -> &str;

    /// Run one SMBus protocol transaction (Linux `smbus_xfer`). The
    /// default emulates it with I2C messages through
    /// [`I2cBus::transfer`] ([`smbus::emulate`]); SMBus-only hosts
    /// override it with their native transactions.
    async fn smbus_xfer(&self, addr: u8, op: smbus::SmbusOp<'_>) -> Result<(), I2cError> {
        smbus::emulate(self, addr, op).await
    }

    /// What this adapter can do (Linux `functionality`). The default
    /// matches the default [`I2cBus::smbus_xfer`]: raw I2C plus the
    /// SMBus sizes [`smbus::emulate`] can build.
    fn functionality(&self) -> smbus::I2cFunc {
        smbus::I2cFunc::EMULATED
    }

    /// The adapter's `name` (`adap->name`, `/sys/bus/i2c/devices/i2c-N/name`).
    /// Defaults to the registry key; controllers whose key is not the
    /// Linux adapter name (an ACPI path) override it.
    fn adapter_name(&self) -> &str {
        self.name()
    }

    /// The parent device's path under `/sys/devices/` (`adap->dev.parent`),
    /// e.g. `pci0000:00/0000:00:14.0`. `None` places the adapter at
    /// `/sys/devices/i2c-N`, where Linux puts an adapter without a parent.
    fn sysfs_parent(&self) -> Option<alloc::string::String> {
        None
    }

    /// The namespace object of the adapter's ACPI companion
    /// (`ACPI_COMPANION_SET(&adap->dev, …)`), e.g. `\_SB.I2CA`. Registering
    /// an adapter that has one binds its `i2c-<N>` directory to it
    /// (`firmware_node` / `physical_node`) and creates a client for every
    /// ACPI device whose `I2cSerialBus` names it
    /// ([`acpi::register_devices`]).
    fn acpi_companion(&self) -> Option<alloc::string::String> {
        None
    }

    /// The controller's Devicetree node path (`adap->dev.of_node`),
    /// whose available children are the devices on this bus.
    /// Registering an adapter that has one creates a client for
    /// every available child node ([`of::register_devices`]).
    fn of_node(&self) -> Option<alloc::string::String> {
        None
    }

    /// Run one combined transfer of `msgs` (`master_xfer`), returning the
    /// number of messages executed. The default maps the messages onto
    /// [`I2cBus::transfer`], which addresses one 7-bit target with plain
    /// read/write messages: [`I2cError::Unsupported`] (EOPNOTSUPP) for an
    /// adapter without `I2C_FUNC_I2C`, a ten-bit address, a receive-length
    /// read or a protocol-mangling flag; [`I2cError::InvalidArgs`] (EINVAL)
    /// for messages to two different targets, which the DesignWare core
    /// refuses the same way (`i2c_dw_xfer_msg`: "invalid target address").
    async fn master_xfer(&self, msgs: &mut [I2cMsg<'_>]) -> Result<usize, I2cError> {
        xfer::default_master_xfer(self, msgs).await
    }

    /// The Linux errno this adapter's driver reports for `e`, positive.
    /// A NAK is `-EREMOTEIO` from an I2C master (DesignWare
    /// `i2c_dw_handle_tx_abort`) and `-ENXIO` from an SMBus host (piix4,
    /// i801); adapters with other conventions override.
    fn linux_errno(&self, e: I2cError) -> i32 {
        xfer::default_errno(self.functionality(), e)
    }
}

/// Discover, instantiate, and register every supported I2C controller.
/// Stage::Device entry — called once during boot. Idempotent only in
/// the sense that re-running it on hardware that's already been
/// programmed will reprogram the registers; the registry's
/// `register_unique` collapses duplicate controller paths.
///
/// The AMD FCH and Intel LPSS probes run as separate initcalls so a
/// failure / no-match in one doesn't gate the other — the Stage-1
/// bring-up target group has both Zen2 / Zen4 laptops (FCH path) and
/// Intel laptops (LPSS path). Either initcall successfully registering
/// at least one bus is enough to install the GenericSerialBus
/// dispatcher.
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Device, "amd-fch-i2c", || {
        narf_bus::register_deferred_probe("amd-fch-i2c", amd_fch::probe_deferred);
        let n = amd_fch::probe_all();
        if n == 0 {
            // No AMD FCH I2C controllers in the namespace — quiet
            // success on non-AMD platforms (e.g. QEMU virt, Intel
            // laptops) is the right behaviour, the i2c-hid initcall
            // logs the absence when it can't find a controller for
            // its children.
            InitResult::NotPresent
        } else {
            // Install the GenericSerialBus dispatcher so AML
            // OperationRegion(..., GenericSerialBus, ...) field
            // accesses route through the I2C registry. Audit #5
            // real impl. Idempotent — set_gsb_dispatcher just
            // overwrites the fn pointer.
            narf_aml::oregion::set_gsb_dispatcher(gsb::dispatch);
            InitResult::Ok
        }
    });
    narf_init::register(Stage::Device, "lpss-i2c", || {
        let n = lpss::probe_all();
        if n == 0 {
            // No Intel LPSS I2C controllers in the namespace — quiet
            // success on non-Intel platforms.
            InitResult::NotPresent
        } else {
            // Install the GenericSerialBus dispatcher in case the
            // AMD initcall didn't (Intel-only platform). The
            // dispatcher itself routes through `registry::find`
            // regardless of which driver populated the entry, so
            // it works for either backend.
            narf_aml::oregion::set_gsb_dispatcher(gsb::dispatch);
            InitResult::Ok
        }
    });
    // i2c_dev_init: the i2c-dev class, /sys/bus/i2c and the /dev/i2c-N
    // provider, before the Stage::Device controller probes register
    // adapters (each of which publishes itself on registration).
    narf_init::register(Stage::Subsys, "i2c-dev", || {
        i2c_dev::init();
        InitResult::Ok
    });
    // Alder Lake-P Serial IO I2C #0/#1 are PCI functions (#3828),
    // not ACPI platform devices; claim them beside i801.
    narf_init::register(Stage::Subsys, "lpss-i2c-pci", || {
        lpss::register_pci_driver();
        InitResult::Ok
    });
    // SMBus OpRegions (ACPI 6.5 §13) route to whichever SMBus adapter
    // encloses the region, so the handler goes in before the hosts.
    narf_init::register(Stage::Subsys, "smbus-opregion", || {
        smbus_region::install();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "i801-smbus", || {
        i801::register_pci_driver();
        InitResult::Ok
    });
    // BCM2835 BSC I2C (#3572): claim the compatible at Subsys;
    // the Device walk binds enabled DT nodes.
    narf_init::register(Stage::Subsys, "bcm2835-i2c-dt", || {
        bcm2835::register_dt_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Device, "bcm2835-i2c", || {
        if narf_bus::probe_all_dt() == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
    // Exynos HSI2C (GS201/panther): claim the compatibles at
    // Subsys; the Device walk binds enabled DT nodes.
    narf_init::register(Stage::Subsys, "exynos-hsi2c-dt", || {
        exynos_hsi2c::register_dt_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Device, "exynos-hsi2c", || {
        if narf_bus::probe_all_dt() == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
    narf_init::register(Stage::Subsys, "piix4-smbus", || {
        piix4::register_pci_driver();
        InitResult::Ok
    });
}

/// Snapshot of every registered I2C bus. Cheap clone — Arcs only.
pub fn registered_buses() -> Vec<alloc::sync::Arc<dyn I2cBus>> {
    registry::list()
}

/// Lock-free count of registered buses. Diagnostics (e.g.
/// fb::status::paint) read this instead of `registered_buses().len()`
/// so they never block on the registry's IrqSafeSpinLock while a
/// driver is mid-probe.
pub fn registered_bus_count() -> u32 {
    registry::REGISTERED_COUNT.load(core::sync::atomic::Ordering::Acquire)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests;

#[cfg(any(test, feature = "kernel-test"))]
mod smbus_tests;
