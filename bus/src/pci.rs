// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCIe configuration-space helpers shared across drivers.
//!
//! Beyond the BAR / MSI-X paths in `bus::bar` / `bus::msix`, every
//! Stage-4 driver eventually flips a bit in the **command register**
//! (cfg offset 0x04). Without `Bus Master Enable` (bit 2) the device
//! can't DMA — its MSI writes and queue-buffer accesses get blocked
//! at the host bridge. QEMU's emulated devices are permissive and
//! work without BME being set, but real silicon refuses; keeping the
//! helper here means drivers don't each hand-roll the cfg-space
//! write.
//!
//! Cap-gated: `set_command` requires a live `Cap<BusDeviceCap, Write>`
//! the caller obtained from `claim_device_cap`. That's the same
//! authority MSI-X programming uses, since both touch cfg-space.

use core::sync::atomic::{compiler_fence, Ordering};

use narf_capabilities::{Cap, CapError, CapOp, Write};
use narf_memory::PhysAddr;

use crate::device::{BusDevice, BusKind};
use crate::registry::BusDeviceCap;

#[path = "pci_device_power.rs"]
pub mod device_power;
#[path = "pci_pme.rs"]
pub mod pme;

/// Cfg-space offset of the type-0 / type-1 Command register (PCIe spec
/// §7.5.1.1.3).
pub const COMMAND_OFFSET: u64 = 0x04;

/// Bits in the Command register we care about today.
pub mod cmd {
    /// I/O Space Enable. Required before reads/writes to I/O-space
    /// BARs are routed to the device.
    pub const IO_SPACE: u16 = 1 << 0;
    /// Memory Space Enable. Required before reads/writes to MMIO BARs
    /// are routed to the device. Most drivers want this on.
    pub const MEM_SPACE: u16 = 1 << 1;
    /// Bus Master Enable. Required for the device to issue any DMA
    /// (write its completion queue, fetch from a submission queue,
    /// or write an MSI message). All drivers that touch DMA need
    /// this set.
    pub const BUS_MASTER: u16 = 1 << 2;
    /// Disable INTx legacy interrupt assertion. Recommended on when
    /// using MSI / MSI-X exclusively.
    pub const INTX_DISABLE: u16 = 1 << 10;
}

/// Errors from `set_command` / `read_command` / `pm_d3hot_cycle`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PciError {
    /// Caller's cap epoch was revoked.
    AuthorityRevoked,
    /// Device isn't a PCIe transport (e.g. virtio-mmio).
    NotPcie,
    /// Device does not advertise the requested capability (e.g. PM).
    CapNotPresent,
    /// Config-space offset was misaligned or outside the 4 KiB window.
    BadOffset,
    /// A function disappeared or did not latch the required parked/D0 state.
    NotReady,
    /// Bus mastering refused: DMA entry is fail-closed
    /// (`IommuMode::Blocked`, translated DMA requested but no
    /// backend up), or identity DMA would run under IOMMU
    /// translation inherited from the previous kernel (#4268).
    /// Per-domain mode reprograms the units and lifts the
    /// refusal; `iommu=pt` is the explicit identity opt-in.
    StaleTranslation,
}

/// Refuse a bus-master grant while DMA entry is fail-closed
/// (`IommuMode::Blocked`) or inherited IOMMU translation is
/// recorded (#4268): parking `BUS_MASTER` at
/// enumeration is only half the contract if the first driver
/// to probe re-enables mastering under tables pointing at
/// the previous kernel's memory. Every bus path that sets
/// `BUS_MASTER` — endpoint `set_command`, bridge forwarding,
/// config restore — passes through here first. Memory/IO
/// decode and INTx changes are not DMA and stay allowed, so
/// a driver can still identify and reset the function.
pub(crate) fn refuse_blocked_mastering(device: &BusDevice, bits: u16) -> Result<(), PciError> {
    let endpoint = match device.kind {
        BusKind::Pcie { addr, .. } if addr.segment == 0 => Some(narf_io::iommu::Bdf::new(
            addr.bus,
            addr.device,
            addr.function,
        )),
        _ => None,
    };
    if bits & cmd::BUS_MASTER != 0 && narf_io::iommu::bus_mastering_refused_for(endpoint) {
        narf_io::iommu::log_dma_refusal_once("bus mastering");
        return Err(PciError::StaleTranslation);
    }
    Ok(())
}

impl From<narf_capabilities::CapError> for PciError {
    fn from(_: narf_capabilities::CapError) -> Self {
        PciError::AuthorityRevoked
    }
}

/// Read a dword from an arbitrary offset in the device's config
/// space.
///
/// The standard type-0 header is covered by `save_config`, but every
/// vendor puts device-specific state in the 0x40..0x100 window that
/// is neither a header field nor a capability-list entry — Intel's
/// HECI firmware-status words at 0x40 / 0x48 / 0x60, for instance.
/// Rather than have each such driver hand-roll an ECAM accessor,
/// they read through here.
///
/// `offset` must be dword-aligned and inside the 4 KiB config window.
/// A read of a device that has fallen off the bus returns the usual
/// all-ones, exactly as the raw ECAM read would — this helper does
/// not try to distinguish that from a legitimate `0xFFFF_FFFF`.
///
/// Cap-gated; the cap's epoch is checked.
pub fn read_config32(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    offset: u16,
) -> Result<u32, PciError> {
    cap.check_live()?;
    if offset % 4 != 0 || offset as u64 + 4 > CFG_WINDOW_BYTES {
        return Err(PciError::BadOffset);
    }
    let cfg = pcie_cfg_phys(device)?;
    // SAFETY: `cfg` is this function's identity-mapped ECAM window
    // and `offset` is dword-aligned and in range per the check above.
    Ok(unsafe { cfg_read32(cfg, offset as u64) })
}

/// Write a dword at an arbitrary offset in the device's config space.
///
/// The counterpart of [`read_config32`] for state that `restore_config`
/// does not cover — PCIe capability control words and extended
/// capabilities such as Resizable BAR, which a device-level reset
/// returns to their defaults. Fields sharing the dword with RW1C status
/// bits are the caller's responsibility: write zero there to leave the
/// status unchanged.
///
/// `offset` must be dword-aligned and inside the 4 KiB config window.
/// Cap-gated; the cap's epoch is checked.
pub fn write_config32(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    offset: u16,
    value: u32,
) -> Result<(), PciError> {
    cap.check_live()?;
    if offset % 4 != 0 || offset as u64 + 4 > CFG_WINDOW_BYTES {
        return Err(PciError::BadOffset);
    }
    let cfg = pcie_cfg_phys(device)?;
    // SAFETY: `cfg` is this function's identity-mapped ECAM window,
    // `offset` is dword-aligned and in range, and the live Write cap
    // proves exclusive authority over the device.
    unsafe { cfg_write32(cfg, offset as u64, value) };
    Ok(())
}

/// The configuration window for a naturally aligned access of `len` bytes
/// at `offset`.
fn cfg_field(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    offset: u16,
    len: u64,
) -> Result<PhysAddr, PciError> {
    cap.check_live()?;
    if u64::from(offset) % len != 0 || u64::from(offset) + len > CFG_WINDOW_BYTES {
        return Err(PciError::BadOffset);
    }
    pcie_cfg_phys(device)
}

/// Read a byte of the device's config space, for a register that is defined
/// as one: some functions decode the access width. Otherwise as
/// [`read_config32`].
pub fn read_config8(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    offset: u16,
) -> Result<u8, PciError> {
    let cfg = cfg_field(cap, device, offset, 1)?;
    // SAFETY: this function's config window; `cfg_field` checked the offset.
    Ok(unsafe { cfg_read8(cfg, u64::from(offset)) })
}

/// Read a word of the device's config space; see [`read_config8`].
pub fn read_config16(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    offset: u16,
) -> Result<u16, PciError> {
    let cfg = cfg_field(cap, device, offset, 2)?;
    // SAFETY: this function's config window; `cfg_field` checked the offset.
    Ok(unsafe { cfg_read16(cfg, u64::from(offset)) })
}

/// Write a byte of the device's config space and leave its neighbours
/// alone; otherwise as [`write_config32`].
pub fn write_config8(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    offset: u16,
    value: u8,
) -> Result<(), PciError> {
    let cfg = cfg_field(cap, device, offset, 1)?;
    // SAFETY: this function's config window; `cfg_field` checked the
    // offset, and the live Write cap proves authority over the device.
    unsafe { cfg_write8(cfg, u64::from(offset), value) };
    Ok(())
}

/// Write a word of the device's config space; see [`write_config8`].
pub fn write_config16(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    offset: u16,
    value: u16,
) -> Result<(), PciError> {
    let cfg = cfg_field(cap, device, offset, 2)?;
    // SAFETY: this function's config window; `cfg_field` checked the
    // offset, and the live Write cap proves authority over the device.
    unsafe { cfg_write16(cfg, u64::from(offset), value) };
    Ok(())
}

/// Size of one PCIe function's configuration window.
pub const CFG_WINDOW_BYTES: u64 = 4096;

/// Read the device's current Command-register value.
///
/// Cap-gated; the cap's epoch is checked.
pub fn read_command(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Result<u16, PciError> {
    cap.check_live()?;
    let cfg = pcie_cfg_phys(device)?;
    // SAFETY: cfg-space is identity-mapped for the lifetime of the
    // BusDevice, and offset 0x04 is well inside the type-0 header.
    // SAFETY: Valid memory or trusted environment
    Ok(unsafe { cfg_read16(cfg, COMMAND_OFFSET) })
}

/// OR `bits` into the device's Command register, leaving every other
/// bit unchanged. Used to flip on `MEM_SPACE | BUS_MASTER` before a
/// driver starts DMA, or to set `INTX_DISABLE` once MSI/MSI-X is up.
///
/// Memory enables verified root-first parent decoding before the endpoint;
/// a separate Bus Master grant also enables upstream mastering. Ambiguous
/// or cyclic parent paths and unavailable/failed readbacks are refused.
/// Cap-gated. The read-modify-write is *not* atomic against a parallel
/// writer — the Stage-3 single-threaded contract holds (only one
/// driver claims a given device).
pub fn set_command(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    bits: u16,
) -> Result<u16, PciError> {
    struct SetCommand<'a>(&'a BusDevice, u16);
    impl CapOp<BusDeviceCap, Write> for SetCommand<'_> {
        type Output = Result<u16, PciError>;
        fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<Self::Output, CapError> {
            Ok(set_command_current(self.0, self.1))
        }
    }
    let result = cap
        .invoke(SetCommand(device, bits))
        .map_err(PciError::from)?;
    if result.is_ok() && bits & (cmd::IO_SPACE | cmd::MEM_SPACE) != 0 {
        crate::pci_enable::driver_enabled(device);
    }
    result
}

/// [`set_command`] for the bus's own `pci_enable_device` path
/// (`crate::pci_enable`), which keeps its own enable count.
pub(crate) fn set_command_uncounted(device: &BusDevice, bits: u16) -> Result<u16, PciError> {
    set_command_current(device, bits)
}

fn set_command_current(device: &BusDevice, bits: u16) -> Result<u16, PciError> {
    refuse_blocked_mastering(device, bits)?;
    let cfg = pcie_cfg_phys(device)?;
    // SAFETY: same window, inside the caller's current Write invocation.
    let old = unsafe { cfg_read16(cfg, COMMAND_OFFSET) };
    if old == u16::MAX {
        return Err(PciError::NotReady);
    }
    let new = old | bits;
    // Initial register identification precedes the endpoint's DMA grant.
    // Linux pci_enable_device_flags enables the parent hierarchy before
    // decoding the endpoint. Waiting until BUS_MASTER leaves BAR reads
    // blocked on firmware-disabled ports (WCN6855 on Phoenix GPP6).
    let forwarding = if bits & cmd::BUS_MASTER != 0 {
        cmd::MEM_SPACE | cmd::BUS_MASTER
    } else {
        bits & cmd::MEM_SPACE
    };
    if forwarding != 0 {
        enable_upstream_bridges_for(device, forwarding)?;
    }
    // SAFETY: same window; caller owns the device exclusively. A word
    // write preserves the adjacent RW1C Status register.
    unsafe {
        cfg_write16(cfg, COMMAND_OFFSET, new);
        if cfg_read16(cfg, COMMAND_OFFSET) != new {
            return Err(PciError::NotReady);
        }
    }
    Ok(new)
}

// Preserve upstream's memory-only restore path without granting parent DMA.
// The same checked root-first path is used before restoring endpoint Command.
pub(crate) fn enable_bridges_for_command(device: &BusDevice, command: u16) -> Result<(), PciError> {
    if command == u16::MAX {
        return Ok(());
    }
    let bits = if command & cmd::BUS_MASTER != 0 {
        cmd::MEM_SPACE | cmd::BUS_MASTER
    } else {
        command & cmd::MEM_SPACE
    };
    if bits != 0 {
        enable_upstream_bridges_for(device, bits)?;
    }
    Ok(())
}

/// The Command value a bridge needs to forward its secondary side's
/// traffic, or `None` when it already does (or the bridge is gone).
///
/// A type-1 function with Bus Master Enable clear handles memory requests
/// arriving on its secondary side as Unsupported Requests, which silently
/// drops the downstream device's DMA writes and MSI/MSI-X messages while
/// its register accesses keep working.
pub const fn bridge_forwarding_command(command: u16) -> Option<u16> {
    let wanted = command | cmd::MEM_SPACE | cmd::BUS_MASTER;
    if command == u16::MAX || wanted == command {
        None
    } else {
        Some(wanted)
    }
}

/// Serializes Command updates on bridges, which several downstream
/// drivers share and none of them owns.
static BRIDGE_COMMAND: narf_lib::sync::IrqSafeSpinLock<()> =
    narf_lib::sync::IrqSafeSpinLock::new(());

/// The Command register of every bridge above `device`, nearest first.
/// Read-only: for drivers reporting why DMA or MSI did not arrive.
pub fn upstream_bridge_commands(device: &BusDevice) -> alloc::vec::Vec<(crate::PcieAddr, u16)> {
    let mut out = alloc::vec::Vec::new();
    let mut current = *device;
    for _ in 0..256 {
        let Some(bridge) = upstream_bridge(&current) else {
            break;
        };
        if let BusKind::Pcie { addr, cfg_phys } = bridge.kind {
            // SAFETY: the Command register is inside the bridge's registered
            // config window; this is a read.
            out.push((addr, unsafe { cfg_read16(cfg_phys, COMMAND_OFFSET) }));
        }
        current = bridge;
    }
    out
}

/// Linux `pci_enable_bridge`: before a function uses MMIO or DMA, every
/// bridge between it and the root must decode memory and forward upstream
/// requests. Firmware is not required to leave that enabled on ports it
/// did not boot from. Returns how many bridges had to be changed.
pub fn enable_upstream_bridges(device: &BusDevice) -> usize {
    enable_upstream_bridges_for(device, cmd::MEM_SPACE | cmd::BUS_MASTER).unwrap_or(0)
}

/// Bus-owned hierarchy policy, never a bridge grant to the endpoint driver.
/// Resolve the complete path before any mutation, then enable root first.
/// Memory-only endpoint setup must not grant bridge or endpoint mastering.
fn enable_upstream_bridges_for(device: &BusDevice, bits: u16) -> Result<usize, PciError> {
    // Bridge mastering forwards endpoint DMA/MSI upstream;
    // granting it under stale translation is the same
    // exposure as the endpoint grant (#4268).
    refuse_blocked_mastering(device, bits)?;
    let registered = crate::registry::devices();
    let mut path = alloc::vec::Vec::new();
    let mut current = *device;
    loop {
        let BusKind::Pcie { addr, .. } = current.kind else {
            return Err(PciError::NotPcie);
        };
        let mut parent = None;
        for candidate in &registered {
            let BusKind::Pcie { addr: bridge, .. } = candidate.kind else {
                continue;
            };
            if bridge.segment != addr.segment {
                continue;
            }
            let Some((secondary, subordinate)) = bridge_bus_range(candidate) else {
                continue;
            };
            // An unconfigured firmware port commonly has all bus numbers
            // zero; it is not a parent of every root-bus function.
            if secondary == bridge.bus || secondary != addr.bus {
                continue;
            }
            if subordinate < secondary
                || bridge == addr
                || parent.is_some()
                || candidate.addr == device.addr
                || path
                    .iter()
                    .any(|entry: &BusDevice| entry.addr == candidate.addr)
            {
                return Err(PciError::NotReady);
            }
            parent = Some(*candidate);
        }
        let Some(parent) = parent else {
            break;
        };
        if path.len() >= 255 {
            return Err(PciError::NotReady);
        }
        path.push(parent);
        current = parent;
    }

    let mut changed = 0;
    let _guard = BRIDGE_COMMAND.lock();
    for bridge in path.iter().rev() {
        let cfg = pcie_cfg_phys(bridge)?;
        // SAFETY: each function is a registered type-1 parent in the
        // validated same-segment path. The bus owns shared Command policy;
        // its lock serializes these word-only updates without touching
        // windows, Link Control, reset or adjacent RW1C Secondary Status.
        unsafe {
            let before = cfg_read16(cfg, COMMAND_OFFSET);
            if before == u16::MAX {
                return Err(PciError::NotReady);
            }
            let wanted = before | bits;
            if wanted != before {
                cfg_write16(cfg, COMMAND_OFFSET, wanted);
                changed += 1;
            }
            if cfg_read16(cfg, COMMAND_OFFSET) != wanted {
                return Err(PciError::NotReady);
            }
        }
    }
    Ok(changed)
}

/// Mask `bits` out of the device's Command register, leaving every
/// other bit unchanged.
pub fn clear_command(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    bits: u16,
) -> Result<u16, PciError> {
    cap.check_live()?;
    let cfg = pcie_cfg_phys(device)?;
    // SAFETY: same window.
    let old = unsafe { cfg_read16(cfg, COMMAND_OFFSET) };
    let new = old & !bits;
    // SAFETY: same window; caller owns the device.
    unsafe {
        cfg_write16(cfg, COMMAND_OFFSET, new);
    }
    Ok(new)
}

/// Command image with inherited bus mastering parked: only
/// `BUS_MASTER` clears. Memory/IO decode and INTx state are left
/// exactly as firmware (or, after kexec, Linux) left them — decode
/// is what lets the eventual driver read the device, and an
/// INTx-only driver may never clear `INTX_DISABLE` itself, so
/// parking must not set it.
pub const fn parked_command(command: u16) -> u16 {
    command & !cmd::BUS_MASTER
}

/// Park bus mastering inherited from the previous owner (#4158
/// slice 2). On a firmware boot this is usually already clear; on
/// the kexec path Linux quiesces its drivers, but a function it
/// left mastering — or one no NARF driver ever probes — could
/// otherwise DMA into RAM this kernel has already reused, for the
/// whole window between enumeration and that driver's
/// [`prepare_memory_probe`]. Clearing `BUS_MASTER` at enumeration
/// closes the window for every enumerated function at once; the
/// driver re-enables mastering only after it owns its DMA rings,
/// which is the existing probe contract.
///
/// Returns whether mastering was actually parked (`false` = it
/// was already clear, nothing written). An absent function
/// (all-ones Command) is `NotReady` and is never written. This
/// stops *new* DMA initiation; it is not proof that a transfer
/// already in flight when the previous kernel handed off has
/// drained — that remains the device reset in probe.
pub fn park_inherited_mastering(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<bool, PciError> {
    let command = read_command(cap, device)?;
    if command == u16::MAX {
        return Err(PciError::NotReady);
    }
    if command & cmd::BUS_MASTER == 0 {
        return Ok(false);
    }
    clear_command(cap, device, cmd::BUS_MASTER)?;
    if read_command(cap, device)? & cmd::BUS_MASTER != 0 {
        return Err(PciError::NotReady);
    }
    Ok(true)
}

/// MSI Message Control bit 0: MSI Enable (PCIe spec \u00a77.7.1).
const MSI_CONTROL_ENABLE: u16 = 1 << 0;
/// MSI-X Message Control bit 14: Function Mask (PCIe spec \u00a77.7.2).
const MSIX_CONTROL_MASK_ALL: u16 = 1 << 14;
/// MSI-X Message Control bit 15: MSI-X Enable.
const MSIX_CONTROL_ENABLE: u16 = 1 << 15;

/// MSI Message Control with inherited delivery parked: only Enable
/// clears. Multi-Message Enable / Capable and the 64-bit / masking
/// capability bits are the function's own description and stay.
pub const fn parked_msi_control(control: u16) -> u16 {
    control & !MSI_CONTROL_ENABLE
}

/// MSI-X Message Control with inherited delivery parked: Function
/// Mask set, Enable clear, table size untouched. The mask is what
/// stops an entry the previous owner left unmasked from delivering
/// if a driver flips Enable before programming the table.
pub const fn parked_msix_control(control: u16) -> u16 {
    (control | MSIX_CONTROL_MASK_ALL) & !MSIX_CONTROL_ENABLE
}

/// Park MSI / MSI-X delivery inherited from the previous owner
/// (#4268, the IRQ half of #4158 slice 2). Config space survives a
/// Linux kexec handoff: a function left with MSI Enable set holds a
/// message address/data naming Linux's APIC/vector (or an
/// interrupt-remapping entry Linux owned), and one left with MSI-X
/// enabled may hold unmasked table entries with the same. Parking
/// `BUS_MASTER` ([`park_inherited_mastering`]) stops delivery only
/// while mastering stays off \u2014 the probing driver re-enables
/// mastering for its DMA rings, and if that precedes reprogramming
/// MSI(-X), or the driver never touches the MSI caps (INTx/polling),
/// a pending interrupt fires as a DMA write to the inherited
/// address/vector. Clearing both enables (and setting the MSI-X
/// function mask) at enumeration and at probe closes that window;
/// drivers re-enable only through `msi::enable` /
/// `MsixTable::enable` after programming their own message/table.
///
/// Config-space only: no BAR or MSI-X table mapping is needed, so
/// this runs before any driver maps the function. INTx state is
/// deliberately untouched here \u2014 enumeration leaves it as handed
/// off and [`prepare_memory_probe`] sets `INTX_DISABLE`. The
/// inherited PCI PME enable parks with MSI/MSI-X: a function
/// left with PME_Enable set can assert PME# for a wake event
/// the previous owner armed, on a line this kernel has not
/// routed; drivers re-enable it only through their own PM
/// policy. PME_Status is preserved (written back as 0, the
/// RW1C no-op), so parking does not erase the evidence.
///
/// Returns whether MSI, MSI-X or PME was enabled and is now parked. A
/// function whose MSI-X was off gets its Function Mask set all the same,
/// and is `Ok(false)`, as is one without the caps. An absent function
/// (all-ones Command) is `NotReady` and is never written.
pub fn park_inherited_interrupts(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<bool, PciError> {
    cap.check_live()?;
    if read_command(cap, device)? == u16::MAX {
        return Err(PciError::NotReady);
    }
    let cfg = pcie_cfg_phys(device)?;
    let mut armed = false;
    // SAFETY: `device` is a live PCIe function (Command read back
    // above); the walker only does bounded aligned cfg reads.
    // A cap-walk error other than "no cap list" must not read
    // as "parked": NotPcie means this function was never
    // inspected, and reporting success would leave inherited
    // MSI delivery armed under a parked claim.
    let msi = match unsafe { crate::pci_cap::find_cap(device, crate::pci_cap::id::MSI) } {
        Ok(found) => found,
        Err(crate::pci_cap::CapError::NoCapList) => None,
        Err(crate::pci_cap::CapError::NotPcie) => return Err(PciError::NotPcie),
    };
    if let Some(off) = msi {
        // SAFETY: cap offset + 2 is Message Control, inside the
        // 256-byte standard config window at `cfg`.
        let control = unsafe { cfg_read16(cfg, off + 2) };
        if control == u16::MAX {
            return Err(PciError::NotReady);
        }
        let want = parked_msi_control(control);
        if want != control {
            // SAFETY: same register; caller owns the function.
            unsafe { cfg_write16(cfg, off + 2, want) };
            // SAFETY: readback of the same register.
            if unsafe { cfg_read16(cfg, off + 2) } & MSI_CONTROL_ENABLE != 0 {
                return Err(PciError::NotReady);
            }
            armed = true;
        }
    }
    // SAFETY: as above.
    let msix = match unsafe { crate::pci_cap::find_cap(device, crate::pci_cap::id::MSI_X) } {
        Ok(found) => found,
        Err(crate::pci_cap::CapError::NoCapList) => None,
        Err(crate::pci_cap::CapError::NotPcie) => return Err(PciError::NotPcie),
    };
    if let Some(off) = msix {
        // SAFETY: cap offset + 2 is Message Control, as above.
        let control = unsafe { cfg_read16(cfg, off + 2) };
        if control == u16::MAX {
            return Err(PciError::NotReady);
        }
        let want = parked_msix_control(control);
        if want != control {
            // SAFETY: same register; caller owns the function.
            unsafe { cfg_write16(cfg, off + 2, want) };
            // SAFETY: readback of the same register.
            let back = unsafe { cfg_read16(cfg, off + 2) };
            if back & MSIX_CONTROL_ENABLE != 0 || back & MSIX_CONTROL_MASK_ALL == 0 {
                return Err(PciError::NotReady);
            }
            // The mask alone is this kernel's: out of reset a function is
            // disabled and unmasked, and nobody armed it.
            armed |= control & MSIX_CONTROL_ENABLE != 0;
        }
    }
    // Inherited PME enable (PMCSR bit 8, PCI PM 1.2 §3.2.4):
    // park it with the MSI enables above. No PM cap is not an
    // error here — parking is best-effort over what exists.
    // SAFETY: as above, bounded cfg reads on a live function.
    let pm = match unsafe { crate::pci_cap::find_cap(device, PM_CAP_ID) } {
        Ok(found) => found,
        Err(crate::pci_cap::CapError::NoCapList) => None,
        Err(crate::pci_cap::CapError::NotPcie) => return Err(PciError::NotPcie),
    };
    if let Some(off) = pm {
        let pmcsr_off = off + PM_PMCSR_OFFSET;
        // SAFETY: PMCSR is a 2-byte aligned register inside
        // the PM capability.
        let pmcsr = unsafe { cfg_read16(cfg, pmcsr_off) };
        if pmcsr == u16::MAX {
            return Err(PciError::NotReady);
        }
        let want = parked_pmcsr(pmcsr);
        if want != pmcsr {
            // SAFETY: same register; caller owns the function.
            unsafe { cfg_write16(cfg, pmcsr_off, want) };
            // SAFETY: readback of the same register.
            if unsafe { cfg_read16(cfg, pmcsr_off) } & PM_PMCSR_PME_ENABLE != 0 {
                return Err(PciError::NotReady);
            }
            armed |= pmcsr & PM_PMCSR_PME_ENABLE != 0;
        }
    }
    Ok(armed)
}

/// PCIe Device Status bit 5: Transactions Pending — a
/// non-posted transaction the function issued has not completed.
const DEV_STATUS_TRANS_PENDING: u16 = 1 << 5;

/// Prove in-flight DMA drained after inherited mastering was
/// parked (#4268): poll PCIe Device Status Transactions
/// Pending until it clears, bounded. Clearing `BUS_MASTER`
/// stops new DMA initiation; this is the evidence that a
/// transfer already in flight at handoff finished. A function
/// without a PCIe capability reports `NotPcie` (drain
/// unobservable this way, recorded as such in the audit); a
/// pending bit that never clears is `PendingTimeout` and the
/// probe gate refuses reset-first classes on it after a kexec.
pub fn drain_inherited_dma(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> crate::reset_audit::DrainVerdict {
    use crate::reset_audit::DrainVerdict;
    if cap.check_live().is_err() {
        return DrainVerdict::NotChecked;
    }
    let Ok(cfg) = pcie_cfg_phys(device) else {
        return DrainVerdict::NotPcie;
    };
    // SAFETY: bounded aligned cfg reads on the enumerated
    // function, as in `park_inherited_interrupts`.
    let exp = match unsafe { crate::pci_cap::find_cap(device, crate::pci_cap::id::PCI_EXPRESS) } {
        Ok(found) => found,
        Err(_) => return DrainVerdict::NotPcie,
    };
    let Some(off) = exp else {
        return DrainVerdict::NotPcie;
    };
    // Device Status is at PCIe cap + 0x0A.
    for _ in 0..10_000 {
        // SAFETY: cap offset + 0x0A is Device Status, inside the
        // standard config window at `cfg`.
        let status = unsafe { cfg_read16(cfg, off + 0x0A) };
        if status == u16::MAX {
            return DrainVerdict::NotChecked;
        }
        if status & DEV_STATUS_TRANS_PENDING == 0 {
            return DrainVerdict::Drained;
        }
        core::hint::spin_loop();
    }
    DrainVerdict::PendingTimeout
}

/// PMCSR with inherited PME delivery parked: PME_Enable
/// (bit 8) clears, PME_Status (bit 15, RW1C) is written as 0
/// so parking preserves it, every other field untouched.
pub const fn parked_pmcsr(pmcsr: u16) -> u16 {
    pmcsr & !PM_PMCSR_PME_ENABLE & !PM_PMCSR_PME_STATUS
}

/// PCI capability ID for Power Management (PCI Bus PM Interface
/// Spec rev 1.2 §3.2.1).
const PM_CAP_ID: u8 = 0x01;
/// Offset from the PM cap header to the PMCSR (Power Management
/// Control / Status) register. PMCSR is 16 bits; bits [1:0] are the
/// PowerState field (00=D0, 01=D1, 10=D2, 11=D3hot).
const PM_PMCSR_OFFSET: u64 = 0x04;
const PM_PMCSR_STATE_MASK: u16 = 0x3;
/// PMCSR PME_Enable (bit 8).
const PM_PMCSR_PME_ENABLE: u16 = 1 << 8;
/// PMCSR PME_Status (bit 15, RW1C).
const PM_PMCSR_PME_STATUS: u16 = 1 << 15;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const PM_STATE_D0: u16 = 0;
const PM_STATE_D3HOT: u16 = 3;

/// Drive the device through a D3hot → D0 power-state cycle via its
/// PCI Power-Management capability. Used to clear sticky / latched
/// state on controllers whose soft-reset path doesn't recover from
/// every error mode — notably AMD FCH SDHCI, where SRST_ALL won't
/// self-clear from a DATA-line-stuck state without first cycling the
/// PM state (see Linux `drivers/mmc/host/sdhci-pci-core.c:
/// amd_sdhci_reset`).
///
/// This is D3hot, not D3cold — the link stays up, no _PS3/_PS0
/// ACPI methods are invoked, and config-space state survives. The
/// PCI PM spec §5.4 requires a 10 ms settle after each PMCSR write
/// before next config access.
///
/// Returns `Err(CapNotPresent)` if the device has no PM cap (very
/// unusual on PCIe — every endpoint must advertise it per PCIe
/// §7.5.2).
pub fn pm_d3hot_cycle(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Result<(), PciError> {
    cap.check_live()?;
    // SAFETY: walking the cap-list on identity-mapped PCIe ECAM.
    let pm_off = match unsafe { crate::pci_cap::find_cap(device, PM_CAP_ID) } {
        Ok(Some(off)) => off,
        _ => return Err(PciError::CapNotPresent),
    };
    let pmcsr_off = pm_off + PM_PMCSR_OFFSET;
    let cfg = pcie_cfg_phys(device)?;

    // SAFETY: caller owns the device; PMCSR is a 2-byte aligned
    // register inside the PM capability block.
    // SAFETY: Valid memory or trusted environment
    let cur = unsafe { cfg_read16(cfg, pmcsr_off) };
    // Enter D3hot.
    // SAFETY: same.
    unsafe {
        cfg_write16(
            cfg,
            pmcsr_off,
            (cur & !PM_PMCSR_STATE_MASK) | PM_STATE_D3HOT,
        );
    }
    // PCI PM Spec §5.4: 10 ms minimum before next config access.
    let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_ms(10));
    // Return to D0. The PowerState field is RW; bits 15..2 are
    // preserved so we don't clobber PME enable / data / status.
    // SAFETY: same.
    unsafe {
        cfg_write16(cfg, pmcsr_off, cur & !PM_PMCSR_STATE_MASK);
    }
    let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_ms(10));
    Ok(())
}

/// PCI PM 1.2 §5.4 / Linux `pci_pm_d3hot_delay`: the minimum interval after
/// a D3hot↔D0 PowerState write before the next config access.
pub const PM_D3HOT_DELAY_MS: u64 = 10;

/// The PowerState field of PMCSR (PCI PM 1.2 §3.2.4).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PciPowerState {
    D0,
    D1,
    D2,
    D3Hot,
}

impl PciPowerState {
    const fn bits(self) -> u16 {
        match self {
            PciPowerState::D0 => 0,
            PciPowerState::D1 => 1,
            PciPowerState::D2 => 2,
            PciPowerState::D3Hot => 3,
        }
    }
    const fn from_bits(bits: u16) -> Self {
        match bits & PM_PMCSR_STATE_MASK {
            0 => PciPowerState::D0,
            1 => PciPowerState::D1,
            2 => PciPowerState::D2,
            _ => PciPowerState::D3Hot,
        }
    }
}

fn pmcsr_offset(device: &BusDevice) -> Result<u64, PciError> {
    // SAFETY: walking the cap-list on identity-mapped PCIe ECAM.
    match unsafe { crate::pci_cap::find_cap(device, PM_CAP_ID) } {
        Ok(Some(off)) => Ok(off + PM_PMCSR_OFFSET),
        _ => Err(PciError::CapNotPresent),
    }
}

/// Read PMCSR's PowerState (Linux `pci_read_config_word(PCI_PM_CTRL)`).
/// `Ok(None)` when the function reads all-ones (gone from the bus).
pub fn power_state(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<Option<PciPowerState>, PciError> {
    cap.check_live()?;
    let off = pmcsr_offset(device)?;
    let cfg = pcie_cfg_phys(device)?;
    // SAFETY: PMCSR is a 2-byte aligned register inside the PM capability.
    let pmcsr = unsafe { cfg_read16(cfg, off) };
    Ok((pmcsr != u16::MAX).then_some(PciPowerState::from_bits(pmcsr)))
}

/// Write PMCSR's PowerState, preserving every other field and writing 0
/// to the RW1C PME_Status bit (Linux `pci_raw_set_power_state`'s PMCSR
/// update). Performs no delay: the caller waits [`PM_D3HOT_DELAY_MS`]
/// after a D3hot entry or exit before the next config access, with an
/// async sleep. D1/D2 are refused unless the PMC register advertises them.
pub fn set_power_state(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    state: PciPowerState,
) -> Result<(), PciError> {
    cap.check_live()?;
    let off = pmcsr_offset(device)?;
    let cfg = pcie_cfg_phys(device)?;
    // SAFETY: PMC (cap + 2) and PMCSR are inside the PM capability.
    let pmc = unsafe { cfg_read16(cfg, off - PM_PMCSR_OFFSET + 2) };
    let supported = match state {
        PciPowerState::D1 => pmc & (1 << 9) != 0,
        PciPowerState::D2 => pmc & (1 << 10) != 0,
        PciPowerState::D0 | PciPowerState::D3Hot => true,
    };
    if !supported {
        return Err(PciError::CapNotPresent);
    }
    // SAFETY: same register; the live Write cap proves device authority.
    unsafe {
        let pmcsr = cfg_read16(cfg, off);
        // linux-lit: 0x8000=PCI_PM_CTRL_PME_STATUS (RW1C)
        cfg_write16(
            cfg,
            off,
            (pmcsr & !PM_PMCSR_STATE_MASK & !0x8000) | state.bits(),
        );
    }
    Ok(())
}

/// Park inherited mastering and memory decoding, enter D0, and restore BARs
/// lost on D3hot exit before a driver sizes/maps them. Leaves INTx disabled
/// and MEM_SPACE/BUS_MASTER clear; the driver enables memory only after its
/// control mapping exists, and mastering only after owning its DMA rings.
///
/// Use for initial probe or after the caller has stopped its live owner.
/// Parking alone is not proof that outstanding DMA completed.
pub fn prepare_memory_probe(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<Option<PciPowerState>, PciError> {
    struct Prepare<'a>(&'a BusDevice);
    impl CapOp<BusDeviceCap, Write> for Prepare<'_> {
        type Output = Result<Option<PciPowerState>, PciError>;
        fn execute(self, cap: &Cap<BusDeviceCap, Write>) -> Result<Self::Output, CapError> {
            Ok(prepare_memory_probe_current(cap, self.0))
        }
    }
    cap.invoke(Prepare(device)).map_err(PciError::from)?
}

fn prepare_memory_probe_current(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<Option<PciPowerState>, PciError> {
    let park = || {
        if read_command(cap, device)? == u16::MAX {
            return Err(PciError::NotReady);
        }
        clear_command(cap, device, cmd::BUS_MASTER | cmd::MEM_SPACE)?;
        set_command(cap, device, cmd::INTX_DISABLE)?;
        if read_command(cap, device)? & (cmd::BUS_MASTER | cmd::MEM_SPACE | cmd::INTX_DISABLE)
            != cmd::INTX_DISABLE
        {
            return Err(PciError::NotReady);
        }
        // Inherited MSI/MSI-X enable parks with mastering (#4268):
        // re-enabling BME for DMA rings must not re-arm a message
        // the previous owner programmed.
        park_inherited_interrupts(cap, device)?;
        Ok(())
    };
    park()?;
    let previous = match power_state(cap, device) {
        Ok(Some(state)) => state,
        Err(PciError::CapNotPresent) => return Ok(None),
        Ok(None) => return Err(PciError::NotReady),
        Err(error) => return Err(error),
    };
    if previous != PciPowerState::D0 {
        const OFFSETS: [u16; 7] = [0x10, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x30];
        let mut bars = [0u32; 7];
        for (i, offset) in OFFSETS.iter().enumerate() {
            bars[i] = read_config32(cap, device, *offset)?;
        }
        set_power_state(cap, device, PciPowerState::D0)?;
        narf_scheduler::responsive_spin_until(
            || false,
            narf_time::Deadline::after_ms(PM_D3HOT_DELAY_MS),
        );
        if power_state(cap, device)? != Some(PciPowerState::D0) {
            return Err(PciError::NotReady);
        }
        // A soft reset on D3hot exit can also clear Command. Re-park before
        // restoring any address decoder; never restore inherited BME.
        park()?;
        for (offset, value) in OFFSETS.into_iter().zip(bars) {
            write_config32(cap, device, offset, value)?;
            if read_config32(cap, device, offset)? != value {
                return Err(PciError::NotReady);
            }
        }
    }
    Ok(Some(previous))
}

/// A type-1 (bridge) header's secondary and subordinate bus numbers
/// (cfg 0x19 / 0x1A), or `None` for a type-0 function.
pub fn bridge_bus_range(device: &BusDevice) -> Option<(u8, u8)> {
    let cfg = pcie_cfg_phys(device).ok()?;
    // SAFETY: header-type and bus-number bytes are inside the 64-byte header.
    let (header, secondary, subordinate) = unsafe {
        (
            cfg_read8(cfg, 0x0E),
            cfg_read8(cfg, 0x19),
            cfg_read8(cfg, 0x1A),
        )
    };
    (header != u8::MAX && header & 0x7f == 1).then_some((secondary, subordinate))
}

/// Linux `pci_upstream_bridge`: the bridge whose secondary bus is this
/// function's bus, among the registered devices. `None` for a function on
/// a root bus (or a non-PCIe device).
pub fn upstream_bridge(device: &BusDevice) -> Option<BusDevice> {
    let BusKind::Pcie { addr, .. } = device.kind else {
        return None;
    };
    crate::registry::devices().into_iter().find(|candidate| {
        let BusKind::Pcie { addr: bridge, .. } = candidate.kind else {
            return false;
        };
        bridge.segment == addr.segment
            && bridge != addr
            && bridge_bus_range(candidate).is_some_and(|(secondary, _)| secondary == addr.bus)
    })
}

/// Linux `pcie_find_root_port`: the root port above `device`, walking
/// upstream bridges until one reports the PCIe Root Port type. `None`
/// for a root-complex integrated endpoint (no bridge, or no root port
/// in the chain). A fabric read, like [`upstream_bridge`]: it names
/// topology the caller's endpoint authority does not cover, and reads
/// no register of the endpoint itself.
pub fn root_port(device: &BusDevice) -> Option<BusDevice> {
    let mut current = *device;
    // Bounded like `devfn_path`: a cyclic bridge chain cannot hang.
    for _ in 0..256 {
        let bridge = upstream_bridge(&current)?;
        if crate::pci_cfg::pcie_type(&bridge) == Some(crate::pci_cfg::port_type::ROOT_PORT) {
            return Some(bridge);
        }
        current = bridge;
    }
    None
}

/// `pci_pme_capable(root, PCI_D3cold)` for the root port above
/// `device` (xe's `xe_pm_pci_d3cold_capable`): `None` without a root
/// port, else whether its PMC advertises PME from D3cold
/// (`PCI_PM_CAP_PME_D3cold`, PMC bit 15; no PM capability is `false`,
/// as Linux's `!dev->pm_cap` is). Fabric read, as [`root_port`].
pub fn root_port_pme_d3cold(device: &BusDevice) -> Option<bool> {
    let root = root_port(device)?;
    let Some(pm) = crate::pci_cfg::find_cap(&root, crate::pci_cfg::CAP_ID_PM) else {
        return Some(false);
    };
    // PMC is the word after the capability header (`PCI_PM_PMC`).
    let pmc = crate::pci_cfg::read16(&root, pm + 2)?;
    Some(pmc != u16::MAX && pmc & (1 << 15) != 0)
}

/// Whether the function keeps its registers from D3hot to D0
/// (`PCI_PM_CTRL_NO_SOFT_RESET`). `false` without a power management capability.
pub fn pm_no_soft_reset(device: &BusDevice) -> bool {
    crate::pci_cfg::find_cap(device, crate::pci_cfg::CAP_ID_PM)
        // PCI_PM_CTRL
        .and_then(|pm| crate::pci_cfg::read16(device, pm + 4))
        .is_some_and(|pmcsr| pmcsr != u16::MAX && pmcsr & (1 << 3) != 0)
}

/// The devfn of every hop from the root bus down to `device`: the root
/// port (or root-bus function) first, `device` last, each
/// `device << 3 | function`. This is the chain Linux `pci_set_of_node`
/// follows through `of_pci_find_child_device` under the host bridge's
/// Devicetree node. `None` for a non-PCIe device or a broken chain.
pub fn devfn_path(device: &BusDevice) -> Option<alloc::vec::Vec<u8>> {
    let mut hops = alloc::vec::Vec::new();
    let mut current = *device;
    loop {
        let BusKind::Pcie { addr, .. } = current.kind else {
            return None;
        };
        hops.push(addr.device << 3 | addr.function);
        if hops.len() > 256 {
            return None;
        }
        match upstream_bridge(&current) {
            Some(bridge) => current = bridge,
            None => break,
        }
    }
    hops.reverse();
    Some(hops)
}

/// The header type's multi-function bit (cfg 0x0E bit 7, Linux
/// `dev->multifunction`). `false` for a non-PCIe device.
pub fn is_multifunction(device: &BusDevice) -> bool {
    let Ok(cfg) = pcie_cfg_phys(device) else {
        return false;
    };
    // SAFETY: the header-type byte is inside the 64-byte header.
    let header = unsafe { cfg_read8(cfg, 0x0E) };
    header != u8::MAX && header & 0x80 != 0
}

/// Another function of the same PCI device (Linux
/// `pci_get_domain_bus_and_slot(domain, bus, PCI_DEVFN(slot, function))`).
pub fn sibling_function(device: &BusDevice, function: u8) -> Option<BusDevice> {
    let BusKind::Pcie { addr, .. } = device.kind else {
        return None;
    };
    crate::registry::devices().into_iter().find(|candidate| {
        matches!(candidate.kind, BusKind::Pcie { addr: other, .. }
            if other.segment == addr.segment && other.bus == addr.bus
                && other.device == addr.device && other.function == function)
    })
}

#[inline]
fn pcie_cfg_phys(device: &BusDevice) -> Result<PhysAddr, PciError> {
    match device.kind {
        BusKind::Pcie { cfg_phys, .. } => Ok(cfg_phys),
        _ => Err(PciError::NotPcie),
    }
}

#[inline]
unsafe fn cfg_read16(cfg: PhysAddr, off: u64) -> u16 {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller asserts the slot is readable + 2-byte aligned.
    let v = unsafe {
        match crate::ecam::ptr_for(cfg, off) {
            Some(p) => core::ptr::read_volatile(p as *const u16),
            None => u16::MAX,
        }
    };
    compiler_fence(Ordering::SeqCst);
    v
}

#[inline]
unsafe fn cfg_write16(cfg: PhysAddr, off: u64, value: u16) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller asserts the slot is writable + 2-byte aligned.
    unsafe {
        if let Some(p) = crate::ecam::ptr_for(cfg, off) {
            core::ptr::write_volatile(p as *mut u16, value);
        };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Saved PCI config-space context for suspend/resume.
///
/// On D3hot (and S3 for the host) most PCIe endpoints lose their
/// configured BAR addresses, Command register, cache-line size,
/// interrupt-line, and MSI/MSI-X enable state. The PM registry
/// driver snapshots a `SavedPciConfig` on suspend and reapplies
/// it on resume.
///
/// Only the 64-byte type-0 header is captured. Capability blocks
/// (MSI, MSI-X, PCIe extended) live at vendor-specific offsets and
/// are restored by per-cap helpers (see `bus::msi`, `bus::msix`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SavedPciConfig {
    /// Command register (cfg+0x04). Low bit = I/O space, bit 1 =
    /// Memory space, bit 2 = Bus Master, bit 10 = INTx disable.
    pub command: u16,
    /// Cache-line size (cfg+0x0C) in 32-bit words.
    pub cache_line_size: u8,
    /// Master latency timer (cfg+0x0D). PCI-only; ignored on PCIe
    /// but we save+restore for completeness.
    pub latency_timer: u8,
    /// BIST (cfg+0x0F) — typically 0; restored as-is.
    pub bist: u8,
    /// BARs 0..=5 (cfg+0x10..0x28). Each is a 32-bit register; for
    /// 64-bit BARs the high half lives in the next slot.
    pub bars: [u32; 6],
    /// Cardbus CIS pointer (cfg+0x28).
    pub cardbus_cis_ptr: u32,
    /// Subsystem vendor/device (cfg+0x2C..0x2E, 0x2E..0x30). Most
    /// hardware exposes these as RO; saving for diagnostic parity.
    pub subsys_vendor: u16,
    pub subsys_device: u16,
    /// Expansion ROM base address (cfg+0x30).
    pub expansion_rom_bar: u32,
    /// Interrupt line / pin (cfg+0x3C..0x3E). INTx routing — even
    /// MSI-X devices have these populated by firmware.
    pub interrupt_line: u8,
    pub interrupt_pin: u8,
    /// Min_Gnt / Max_Lat (cfg+0x3E..0x40) — ignored on PCIe but
    /// captured for parity.
    pub min_gnt: u8,
    pub max_lat: u8,
}

/// Snapshot the type-0 header of `device`'s config space. Caller
/// holds a `Cap<BusDeviceCap, Write>` to prove device authority.
pub fn save_config(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<SavedPciConfig, PciError> {
    cap.check_live()?;
    let cfg = pcie_cfg_phys(device)?;
    // SAFETY: cfg-space is identity-mapped; offsets stay inside
    // the 64-byte type-0 header.
    // SAFETY: Valid memory or trusted environment
    let saved = unsafe {
        SavedPciConfig {
            command: cfg_read16(cfg, 0x04),
            cache_line_size: cfg_read8(cfg, 0x0C),
            latency_timer: cfg_read8(cfg, 0x0D),
            bist: cfg_read8(cfg, 0x0F),
            bars: [
                cfg_read32(cfg, 0x10),
                cfg_read32(cfg, 0x14),
                cfg_read32(cfg, 0x18),
                cfg_read32(cfg, 0x1C),
                cfg_read32(cfg, 0x20),
                cfg_read32(cfg, 0x24),
            ],
            cardbus_cis_ptr: cfg_read32(cfg, 0x28),
            subsys_vendor: cfg_read16(cfg, 0x2C),
            subsys_device: cfg_read16(cfg, 0x2E),
            expansion_rom_bar: cfg_read32(cfg, 0x30),
            interrupt_line: cfg_read8(cfg, 0x3C),
            interrupt_pin: cfg_read8(cfg, 0x3D),
            min_gnt: cfg_read8(cfg, 0x3E),
            max_lat: cfg_read8(cfg, 0x3F),
        }
    };
    Ok(saved)
}

/// Restore a previously-captured config snapshot. Writes BARs +
/// auxiliary fields *first*, then the Command register *last* —
/// the order matters because the device starts decoding MMIO /
/// honouring Bus Master access the moment the Command register
/// has those bits set, and we need the BAR base addresses in
/// place before that happens.
pub fn restore_config(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    saved: &SavedPciConfig,
) -> Result<(), PciError> {
    cap.check_live()?;
    // A snapshot taken with mastering on must not re-arm DMA
    // under inherited translation (#4268); refuse before any
    // write so the function stays parked, not half-restored.
    refuse_blocked_mastering(device, saved.command)?;
    let cfg = pcie_cfg_phys(device)?;
    // SAFETY: cfg-space writes within the type-0 header; the device
    // is in D0 (woken by the platform) but not yet command-enabled.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        // BARs first.
        cfg_write32(cfg, 0x10, saved.bars[0]);
        cfg_write32(cfg, 0x14, saved.bars[1]);
        cfg_write32(cfg, 0x18, saved.bars[2]);
        cfg_write32(cfg, 0x1C, saved.bars[3]);
        cfg_write32(cfg, 0x20, saved.bars[4]);
        cfg_write32(cfg, 0x24, saved.bars[5]);
        cfg_write32(cfg, 0x30, saved.expansion_rom_bar);
        // Aux fields.
        cfg_write8(cfg, 0x0C, saved.cache_line_size);
        cfg_write8(cfg, 0x0D, saved.latency_timer);
        cfg_write8(cfg, 0x0F, saved.bist);
        cfg_write8(cfg, 0x3C, saved.interrupt_line);
        // INTx pin / Min_Gnt / Max_Lat are RO on real silicon —
        // skip writes to avoid spurious config aborts on devices
        // that aren't tolerant.
    }
    enable_bridges_for_command(device, saved.command)?;
    // SAFETY: same live configuration window and exclusive endpoint.
    unsafe {
        // Command register LAST — re-enables MEM / BUS_MASTER /
        // INTx-disable in a single atomic-ish write, matching the
        // state the driver was running in before suspend.
        cfg_write16(cfg, 0x04, saved.command);
    }
    Ok(())
}

#[inline]
unsafe fn cfg_read8(cfg: PhysAddr, off: u64) -> u8 {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: the caller guarantees `cfg` is a valid, mapped ECAM config-space
    // base and `off` is within that device's config window, so `cfg.raw() + off`
    // is a readable MMIO address correctly aligned for a u8.
    // SAFETY: Valid memory or trusted environment
    let v = unsafe {
        match crate::ecam::ptr_for(cfg, off) {
            Some(p) => core::ptr::read_volatile(p as *const u8),
            None => u8::MAX,
        }
    };
    compiler_fence(Ordering::SeqCst);
    v
}

#[inline]
unsafe fn cfg_read32(cfg: PhysAddr, off: u64) -> u32 {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: the caller guarantees `cfg` is a valid, mapped ECAM config-space
    // base and `off` is a dword-aligned offset within that device's config
    // window, so `cfg.raw() + off` is a readable MMIO address valid for a u32.
    // SAFETY: Valid memory or trusted environment
    let v = unsafe {
        match crate::ecam::ptr_for(cfg, off) {
            Some(p) => core::ptr::read_volatile(p as *const u32),
            None => u32::MAX,
        }
    };
    compiler_fence(Ordering::SeqCst);
    v
}

#[inline]
unsafe fn cfg_write8(cfg: PhysAddr, off: u64, value: u8) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: the caller guarantees `cfg` is a valid, mapped ECAM config-space
    // base it exclusively owns and `off` is within that device's config window,
    // so `cfg.raw() + off` is a writable MMIO address correctly aligned for a u8.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        if let Some(p) = crate::ecam::ptr_for(cfg, off) {
            core::ptr::write_volatile(p, value);
        };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline]
unsafe fn cfg_write32(cfg: PhysAddr, off: u64, value: u32) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: the caller guarantees `cfg` is a valid, mapped ECAM config-space
    // base it exclusively owns and `off` is a dword-aligned offset within that
    // device's config window, so `cfg.raw() + off` is a writable MMIO address
    // valid for a u32.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        if let Some(p) = crate::ecam::ptr_for(cfg, off) {
            core::ptr::write_volatile(p as *mut u32, value);
        };
    }
    compiler_fence(Ordering::SeqCst);
}

/// PCI config-space offset for the INTx pin field (PCI Local Bus
/// Specification §6.2.4: byte 0x3D, values 0=no INTx, 1=INTA,
/// 2=INTB, 3=INTC, 4=INTD).
const INTERRUPT_PIN_OFFSET: u64 = 0x3D;

/// Read the device's INTx interrupt-pin selector. Returns `0` for
/// devices that don't drive a legacy INTx line, `1..=4` for
/// INTA..INTD. Used by the INTx fallback in drivers (e.g. xHCI)
/// when MSI-X cap walking fails — combined with the device's
/// slot via the AML `_PRT` lookup it resolves to the GSI to
/// route through the IOAPIC.
///
/// Cap-gated; the cap's epoch is checked.
pub fn read_intx_pin(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Result<u8, PciError> {
    cap.check_live()?;
    let cfg = pcie_cfg_phys(device)?;
    // SAFETY: cfg-space is identity-mapped for the lifetime of
    // the BusDevice; offset 0x3D is well inside the type-0
    // header.
    // SAFETY: Valid memory or trusted environment
    Ok(unsafe {
        match crate::ecam::ptr_for(cfg, INTERRUPT_PIN_OFFSET) {
            Some(p) => core::ptr::read_volatile(p as *const u8),
            None => u8::MAX,
        }
    })
}

/// Compute the GIC ITS DeviceID for a PCIe function. ITS uses the
/// bus master's RequesterID — for PCIe that's just the BDF packed
/// into a 16-bit value: `(bus << 8) | (dev << 3) | fn`. Same shape
/// QEMU virt's gpex-host-msi-irqfd uses for `requester_id_to_devid`.
///
/// Returns `None` for non-PCIe devices.
#[inline]
pub fn requester_id(device: &BusDevice) -> Option<u16> {
    match device.kind {
        BusKind::Pcie { addr, .. } => {
            Some(((addr.bus as u16) << 8) | ((addr.device as u16) << 3) | (addr.function as u16))
        }
        _ => None,
    }
}
