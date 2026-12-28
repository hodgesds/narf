// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The VGA arbiter's default device (`boot_vga`).
//!
//! Linux: `vga_arbiter_add_pci_device`, `vga_is_boot_device`,
//! `vga_is_firmware_default`, `vga_arb_integrated_gpu`,
//! `vga_arbiter_del_pci_device` (`drivers/pci/vgaarb.c`), `pci_is_vga`
//! (`include/linux/pci.h`), `boot_vga_show` (`drivers/pci/pci-sysfs.c`),
//! `screen_info_pci_dev` / `pci_find_resource`.
//!
//! Each VGA-class function's decode state is recorded when it is
//! enumerated (as Linux's `vga_arbiter_add_pci_device` reads it from the
//! bus notifier, before any driver probes). The default is then, in
//! enumeration order: the function owning the firmware framebuffer (x86),
//! else the first legacy VGA device (I/O and memory decoding on, VGA
//! forwarding enabled on every bridge above it), else the last integrated
//! GPU with decoding on, else the first function with decoding on, else
//! the first VGA function.
//!
//! NARF has no `/dev/vga_arbiter` and no VGA resource locking; only the
//! default-device decision exists.

use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;
use crate::device::BusDevice;
use crate::pci::cmd;
use crate::pci_cfg;

/// `acpi_dev_is_video_device(ACPI_COMPANION(dev))`, provided by the ACPI
/// namespace owner.
pub type IntegratedGpuHook = fn(&BusDevice) -> bool;

static INTEGRATED: IrqSafeSpinLock<Option<IntegratedGpuHook>> = IrqSafeSpinLock::new(None);

/// The firmware framebuffer's physical range (`screen_info` `lfb_base`,
/// `lfb_size`), inclusive.
static FIRMWARE_FB: IrqSafeSpinLock<Option<(u64, u64)>> = IrqSafeSpinLock::new(None);

/// One VGA function as enumerated (`struct vga_device`).
#[derive(Copy, Clone, Debug)]
struct VgaDev {
    addr: BusAddr,
    /// `(owns & VGA_RSRC_LEGACY_MASK) == VGA_RSRC_LEGACY_MASK`.
    legacy: bool,
    /// `PCI_COMMAND & (PCI_COMMAND_IO | PCI_COMMAND_MEMORY)` at add.
    decodes: bool,
}

#[derive(Copy, Clone, Debug)]
struct Candidate {
    dev: VgaDev,
    firmware_default: bool,
}

struct State {
    devs: narf_lib::tcb_arena::TcbVec<VgaDev>,
    /// `Some(default)` once decided; the inner `None` = no default.
    decided: Option<Option<Candidate>>,
}

static STATE: IrqSafeSpinLock<State> = IrqSafeSpinLock::new(State {
    devs: narf_lib::tcb_arena::TcbVec::new(),
    decided: None,
});

/// Record the firmware framebuffer the boot console scans out of
/// (`sysfb_primary_display`); the first record is kept.
pub fn set_firmware_framebuffer(base: u64, size: u64) {
    if base == 0 || size == 0 {
        return;
    }
    let mut g = FIRMWARE_FB.lock();
    if g.is_none() {
        *g = Some((base, base.saturating_add(size - 1)));
    }
}

/// Install the integrated-GPU (ACPI video device) predicate.
pub fn set_integrated_gpu_hook(hook: IntegratedGpuHook) {
    *INTEGRATED.lock() = Some(hook);
}

/// `pci_is_vga`: class 0x0300 (VGA controller) or 0x0001 (pre-class-code
/// VGA).
pub fn is_vga(d: &BusDevice) -> bool {
    let class = d.id.class >> 8;
    pci_cfg::pcie_addr(d).is_some() && (class == 0x0300 || class == 0x0001)
}

fn command(d: &BusDevice) -> u16 {
    pci_cfg::read16(d, 0x04)
        .filter(|&c| c != u16::MAX)
        .unwrap_or(0)
}

/// `vga_arbiter_add_pci_device`'s ownership: I/O and memory decoding on,
/// and every bridge above forwarding VGA cycles (`PCI_BRIDGE_CTL_VGA`).
fn owns_legacy(d: &BusDevice, c: u16) -> bool {
    if c & cmd::IO_SPACE == 0 || c & cmd::MEM_SPACE == 0 {
        return false;
    }
    let mut cur = *d;
    for _ in 0..256 {
        let Some(bridge) = crate::pci::upstream_bridge(&cur) else {
            return true;
        };
        let ctl = pci_cfg::read16(&bridge, 0x3e).unwrap_or(0);
        if ctl == u16::MAX || ctl & 0x0008 == 0 {
            return false;
        }
        cur = bridge;
    }
    false
}

fn snapshot(d: &BusDevice) -> VgaDev {
    let c = command(d);
    VgaDev {
        addr: d.addr,
        legacy: owns_legacy(d, c),
        decodes: c & (cmd::IO_SPACE | cmd::MEM_SPACE) != 0,
    }
}

/// `vga_is_firmware_default`: x86 only, the function whose BAR contains
/// the firmware framebuffer (`screen_info_pci_dev`).
fn firmware_default_addr() -> Option<BusAddr> {
    if !cfg!(target_arch = "x86_64") {
        return None;
    }
    let (start, end) = (*FIRMWARE_FB.lock())?;
    crate::pci_resources::find_resource(start, end)
}

fn integrated(addr: BusAddr) -> bool {
    let Some(hook) = *INTEGRATED.lock() else {
        return false;
    };
    crate::registry::devices()
        .iter()
        .find(|d| d.addr == addr)
        .is_some_and(hook)
}

/// `vga_is_boot_device`: whether `dev` replaces the current default.
fn is_boot_device(
    cur: Option<&Candidate>,
    dev: &VgaDev,
    firmware: Option<BusAddr>,
) -> Option<Candidate> {
    if cur.is_some_and(|c| c.firmware_default) {
        return None;
    }
    if firmware == Some(dev.addr) {
        return Some(Candidate {
            dev: *dev,
            firmware_default: true,
        });
    }
    let me = Some(Candidate {
        dev: *dev,
        firmware_default: false,
    });
    if cur.is_some_and(|c| c.dev.legacy) {
        return None;
    }
    if dev.legacy {
        return me;
    }
    if dev.decodes {
        if integrated(dev.addr) {
            return me;
        }
        if cur.is_some_and(|c| c.dev.decodes) {
            return None;
        }
        return me;
    }
    if cur.is_none() {
        return me;
    }
    None
}

/// Record every enumerated VGA function (boot enumeration).
pub(crate) fn enumerated() {
    for d in crate::registry::devices() {
        device_added(&d);
    }
}

/// `vga_arbiter_add_pci_device` for one function.
pub(crate) fn device_added(d: &BusDevice) {
    if !is_vga(d) {
        return;
    }
    let dev = snapshot(d);
    let firmware = firmware_default_addr();
    // The integrated-GPU predicate evaluates firmware: decide outside the
    // lock.
    let decided = STATE.lock().decided;
    let next = decided.and_then(|cur| is_boot_device(cur.as_ref(), &dev, firmware));
    let mut g = STATE.lock();
    if g.devs.iter().any(|v| v.addr == dev.addr) {
        return;
    }
    g.devs.push(dev);
    if let (Some(_), Some(next)) = (g.decided, next) {
        g.decided = Some(Some(next));
    }
}

/// `vga_arbiter_del_pci_device`: removing the default leaves none.
pub(crate) fn device_removed(d: &BusDevice) {
    let mut g = STATE.lock();
    g.devs.retain(|v| v.addr != d.addr);
    if let Some(Some(cur)) = g.decided {
        if cur.dev.addr == d.addr {
            g.decided = Some(None);
        }
    }
}

/// `vga_default_device()`.
pub fn default_device() -> Option<BusAddr> {
    let devs = {
        let g = STATE.lock();
        if let Some(d) = g.decided {
            return d.map(|c| c.dev.addr);
        }
        g.devs.clone()
    };
    let firmware = firmware_default_addr();
    let mut cur: Option<Candidate> = None;
    for dev in &devs {
        if let Some(next) = is_boot_device(cur.as_ref(), dev, firmware) {
            cur = Some(next);
        }
    }
    let mut g = STATE.lock();
    g.decided.get_or_insert(cur).map(|c| c.dev.addr)
}

/// `boot_vga_show`: 1 for the default VGA device, 0 for other functions;
/// with no default device, whether the ROM is a shadow copy
/// (`IORESOURCE_ROM_SHADOW`), which NARF never sets up (0).
pub fn boot_vga(d: &BusDevice) -> u32 {
    match default_device() {
        Some(addr) => u32::from(addr == d.addr),
        None => 0,
    }
}
