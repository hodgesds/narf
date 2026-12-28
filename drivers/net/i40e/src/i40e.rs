// SPDX-License-Identifier: GPL-2.0-only
// Copyright(c) 2013 - 2018 Intel Corporation.
// Copyright(c) 2013 - 2021 Intel Corporation.
// Copyright (C) 2025 Intel Corporation
// Linux sources for portions of this file:
// - drivers/net/ethernet/intel/i40e/i40e_devids.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/i40e/i40e_devids.h
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/i40e/i40e_register.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/i40e/i40e_register.h
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/i40e/i40e_common.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/i40e/i40e_common.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/i40e/i40e_adminq.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/i40e/i40e_adminq.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/i40e/i40e_adminq_cmd.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/cbbddb6/drivers/net/ethernet/intel/i40e/i40e_adminq_cmd.h
//   Original authors: Intel Corporation
// - include/linux/net/intel/libie/adminq.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/linux/net/intel/libie/adminq.h
//   Original authors: Intel Corporation
// Modified for NARF. Attribution updated 2026-12-04.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Intel Ethernet 700-series (`i40e`) — X710 / XL710 / XXV710 /
//! X722 — RSS, checksum/TSO and automatic PF recovery.
//!
//! ## Reference
//!
//! The implementation uses Linux v7.3-rc4 sources in `drivers/net/ethernet/intel/i40e/`.
//!
//! - `i40e_devids.h`     — the PCI device-ID table.
//! - `i40e_register.h`   — every MMIO offset used below.
//! - `i40e_common.c`     — `i40e_pf_reset`.
//! - `i40e_adminq.c`     — `i40e_config_asq_regs` /
//!   `i40e_config_arq_regs`, `i40e_asq_send_command`.
//! - `i40e_adminq_cmd.h` + `include/linux/net/intel/libie/adminq.h` —
//!   descriptor layout, flags, opcodes.
//! - Intel 710 Series Datasheet v4.1, Admin Queue descriptor flags:
//!   https://cdrdv2-public.intel.com/332464/332464_710_Series_Datasheet_v_4_1.pdf
//!
//! ## Hardware this targets
//!
//! Verified against the Minisforum **MS-03**, which carries a
//! dual-port **X710 for 10GbE SFP+** at PCI `59:00.0` and `59:00.1`
//! (`8086:1572`, rev 02).
//!
//! ## Why this chip is shaped differently from `igc` / `ixgbe`
//!
//! On the 700 series nearly nothing is programmed by poking rings
//! directly. The device runs its own firmware, and the driver talks
//! to it over a pair of DMA rings — the **Admin Transmit Queue**
//! (ATQ, driver → firmware) and **Admin Receive Queue** (ARQ,
//! firmware → driver, for unsolicited events). Getting a MAC
//! address, reading link state, or creating a VSI are all AQ
//! commands, not register writes. So the ordering here is:
//!
//! 1. PF reset (`i40e_pf_reset`): wait out any in-flight global
//!    reset, wait for the NVM "core + global done" bits, then pulse
//!    `PFGEN_CTRL.PFSWR` and wait for it to self-clear.
//! 2. Allocate and program the ATQ + ARQ rings.
//! 3. Handshake: `get_version` (0x0001) for the firmware and API
//!    versions, `driver_version` (0x0002) to announce ourselves.
//! 4. `clear_pxe_mode` (0x0110) to take the port away from the
//!    option ROM.
//! 5. `mac_address_read` (0x0107) for the port's LAN MAC, and
//!    `get_link_status` (0x0607) for speed / link.
//!
//! 6. Find the PF's main VSI via `get_switch_config` (0x0200) and
//!    read its context with `get_vsi_parameters` (0x0212).
//! 7. Stand up the LAN HMC, install the TX/RX queue contexts, enable
//!    the queues, and add the MAC filters the VSI needs to receive.
//!
//! ## Link state
//!
//! Link state is **event-driven**, not a snapshot. Firmware posts a
//! `get_link_status` event on the Admin Receive Queue whenever the
//! link changes, and `i40e_arq_pump` drains the ARQ and re-issues the
//! command. It ignores the event payload and trusts the command's
//! answer, which is what Linux's `i40e_handle_link_event` does — the
//! command is the authoritative read, and re-issuing it also re-arms
//! reporting, which firmware disarms after each event.
//!
//! That matters on this board: both SFP+ cages start empty, so a
//! cached bring-up snapshot would report the port down forever even
//! after a module is seated.
//!
//! Steps 6–7 live in the [`hmc`], [`vsi`] and [`ring`] submodules;
//! each documents the traps in its own layer.
//!
//! ## Scope
//!
//! Up to eight queue pairs with dedicated admin and per-pair MSI-X vectors. The frame
//! rings carry IPv4/IPv6 TCP/UDP checksum requests, TCP TSO requests, and RX
//! checksum results. Completions retain DMA ownership and wake bounded async
//! drains; timers provide lost-interrupt recovery and a TX progress watchdog.
//!
//! RSS and TX flow hashing distribute work across queues. Recovery preserves
//! the registered interface while rebuilding all PF state after a fault. Extra
//! VSIs, jumbo frames, tunnel offloads and hardware VLAN insertion are excluded.
//!
//! ## Multi-port
//!
//! The X710 presents one PF per port — two on the MS-03, four on the
//! QSFP parts. Each probes independently and registers under its own
//! name from [`INTERFACE_NAMES`] (`i40e0`, `i40e1`, …), assigned in
//! probe order.
//!
//! [`I40eNicIface`] owns an `Arc<I40eNic>` rather than indexing a
//! global. That is what makes this work: `Interface::rx_ring` returns
//! a reference borrowed from `&self`, so an interface with no storage
//! has to return a `static` — and every port would then share one
//! pair of rings, quietly delivering the second port's frames to the
//! first port's queue.

#![allow(dead_code)]

pub mod hmc;
mod interrupts;
pub mod irq;
/// Per-family MTU policy (issue #802): maxima, frame accounting
/// and the register program for a requested MTU. Pure — no MMIO.
pub(crate) mod mtu;
/// Shadow RAM reads and the Wake-on-LAN record of the board.
mod nvm;
use core::mem::ManuallyDrop;
use core::sync::atomic::AtomicBool;
pub mod offload;
pub mod pm;
pub mod ptp;
pub mod ring;
mod rss;
mod runtime;
pub use runtime::{I40eNic, RecoveryStatus};
mod rx_mode;
pub use rx_mode::RxMode;
pub mod vsi;
/// Wake-on-LAN (issue #792): pure gates + wire formats.
pub mod wol;

mod tests;

extern crate alloc;

use core::sync::atomic::{compiler_fence, AtomicU64, Ordering};

use alloc::sync::Arc;

use narf_bus::{map_bar, BusDevice, BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, Write};
use narf_io::{alloc_coherent, DmaBuffer};
use narf_ipc::{channel, Consumer, Producer};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::{Frame, RX_RING_N, TX_RING_N};

// ── PCI device IDs ──────────────────────────────────────────────────
//
// Linux `i40e_devids.h`. The 700 series spans XL710 (40G), X710
// (10G), XXV710 (25G) and X722; every one of them presents the same
// Admin Queue, so a single probe path covers the family.

/// Intel.
pub const I40E_VENDOR: u16 = 0x8086;

/// X710/XL710 SFP+ — `I40E_DEV_ID_SFP_XL710`. The SKU on the MS-03.
pub const I40E_DEV_SFP_XL710: u16 = 0x1572;
/// `I40E_DEV_ID_QEMU` — the emulated 700-series QEMU exposes.
pub const I40E_DEV_QEMU: u16 = 0x1574;
/// `I40E_DEV_ID_KX_B`.
pub const I40E_DEV_KX_B: u16 = 0x1580;
/// `I40E_DEV_ID_KX_C`.
pub const I40E_DEV_KX_C: u16 = 0x1581;
/// `I40E_DEV_ID_QSFP_A`.
pub const I40E_DEV_QSFP_A: u16 = 0x1583;
/// `I40E_DEV_ID_QSFP_B`.
pub const I40E_DEV_QSFP_B: u16 = 0x1584;
/// `I40E_DEV_ID_QSFP_C`.
pub const I40E_DEV_QSFP_C: u16 = 0x1585;
/// `I40E_DEV_ID_10G_BASE_T`.
pub const I40E_DEV_10G_BASE_T: u16 = 0x1586;
/// `I40E_DEV_ID_20G_KR2`.
pub const I40E_DEV_20G_KR2: u16 = 0x1587;
/// `I40E_DEV_ID_20G_KR2_A`.
pub const I40E_DEV_20G_KR2_A: u16 = 0x1588;
/// `I40E_DEV_ID_10G_BASE_T4`.
pub const I40E_DEV_10G_BASE_T4: u16 = 0x1589;
/// `I40E_DEV_ID_25G_B`.
pub const I40E_DEV_25G_B: u16 = 0x158A;
/// `I40E_DEV_ID_25G_SFP28`.
pub const I40E_DEV_25G_SFP28: u16 = 0x158B;
/// `I40E_DEV_ID_10G_BASE_T_BC`.
pub const I40E_DEV_10G_BASE_T_BC: u16 = 0x15FF;
/// `I40E_DEV_ID_10G_B`.
pub const I40E_DEV_10G_B: u16 = 0x104F;
/// `I40E_DEV_ID_10G_SFP`.
pub const I40E_DEV_10G_SFP: u16 = 0x104E;
/// `I40E_DEV_ID_5G_BASE_T_BC`.
pub const I40E_DEV_5G_BASE_T_BC: u16 = 0x101F;
/// `I40E_DEV_ID_1G_BASE_T_BC`.
pub const I40E_DEV_1G_BASE_T_BC: u16 = 0x0DD2;
/// `I40E_DEV_ID_X710_N3000`.
pub const I40E_DEV_X710_N3000: u16 = 0x0CF8;
/// `I40E_DEV_ID_XXV710_N3000`.
pub const I40E_DEV_XXV710_N3000: u16 = 0x0D58;
/// `I40E_DEV_ID_KX_X722`.
pub const I40E_DEV_KX_X722: u16 = 0x37CE;
/// `I40E_DEV_ID_QSFP_X722`.
pub const I40E_DEV_QSFP_X722: u16 = 0x37CF;
/// `I40E_DEV_ID_SFP_X722`.
pub const I40E_DEV_SFP_X722: u16 = 0x37D0;
/// `I40E_DEV_ID_1G_BASE_T_X722`.
pub const I40E_DEV_1G_BASE_T_X722: u16 = 0x37D1;
/// `I40E_DEV_ID_10G_BASE_T_X722`.
pub const I40E_DEV_10G_BASE_T_X722: u16 = 0x37D2;
/// `I40E_DEV_ID_SFP_I_X722`.
pub const I40E_DEV_SFP_I_X722: u16 = 0x37D3;
/// `I40E_DEV_ID_SFP_X722_A`.
pub const I40E_DEV_SFP_X722_A: u16 = 0x0DDA;

/// Every device ID this driver claims, in one `const` so
/// `register_pci_driver` and the match-table smoke cannot drift.
pub const SUPPORTED_DEVICE_IDS: &[u16] = &[
    I40E_DEV_X710_N3000,
    I40E_DEV_XXV710_N3000,
    I40E_DEV_1G_BASE_T_BC,
    I40E_DEV_SFP_X722_A,
    I40E_DEV_5G_BASE_T_BC,
    I40E_DEV_10G_SFP,
    I40E_DEV_10G_B,
    I40E_DEV_SFP_XL710,
    I40E_DEV_QEMU,
    I40E_DEV_KX_B,
    I40E_DEV_KX_C,
    I40E_DEV_QSFP_A,
    I40E_DEV_QSFP_B,
    I40E_DEV_QSFP_C,
    I40E_DEV_10G_BASE_T,
    I40E_DEV_20G_KR2,
    I40E_DEV_20G_KR2_A,
    I40E_DEV_10G_BASE_T4,
    I40E_DEV_25G_B,
    I40E_DEV_25G_SFP28,
    I40E_DEV_10G_BASE_T_BC,
    I40E_DEV_KX_X722,
    I40E_DEV_QSFP_X722,
    I40E_DEV_SFP_X722,
    I40E_DEV_1G_BASE_T_X722,
    I40E_DEV_10G_BASE_T_X722,
    I40E_DEV_SFP_I_X722,
];

/// Human-readable SKU tag for a device id.
pub const fn name_for(did: u16) -> &'static str {
    match did {
        I40E_DEV_SFP_XL710 => "i40e-x710-sfp",
        I40E_DEV_QEMU => "i40e-qemu",
        I40E_DEV_KX_B | I40E_DEV_KX_C => "i40e-xl710-kx",
        I40E_DEV_QSFP_A | I40E_DEV_QSFP_B | I40E_DEV_QSFP_C => "i40e-xl710-qsfp",
        I40E_DEV_10G_BASE_T | I40E_DEV_10G_BASE_T4 | I40E_DEV_10G_BASE_T_BC => "i40e-x710-baset",
        I40E_DEV_20G_KR2 | I40E_DEV_20G_KR2_A => "i40e-xl710-kr2",
        I40E_DEV_25G_B | I40E_DEV_25G_SFP28 | I40E_DEV_XXV710_N3000 => "i40e-xxv710",
        I40E_DEV_KX_X722
        | I40E_DEV_QSFP_X722
        | I40E_DEV_SFP_X722
        | I40E_DEV_1G_BASE_T_X722
        | I40E_DEV_10G_BASE_T_X722
        | I40E_DEV_SFP_I_X722
        | I40E_DEV_SFP_X722_A => "i40e-x722",
        _ => "i40e",
    }
}

/// `true` iff this driver claims `did`.
pub fn is_supported_device(did: u16) -> bool {
    let mut i = 0;
    while i < SUPPORTED_DEVICE_IDS.len() {
        if SUPPORTED_DEVICE_IDS[i] == did {
            return true;
        }
        i += 1;
    }
    false
}

// ── BAR + register offsets (Linux `i40e_register.h`) ────────────────

/// The 700 series puts its whole CSR space in BAR0.
pub const I40E_BAR_CSR: u8 = 0;

/// `I40E_PFGEN_CTRL` — PF control. Bit 0 (`PFSWR`) requests a PF
/// reset and self-clears when the reset finishes.
pub const REG_PFGEN_CTRL: u64 = 0x0009_2400;
/// `I40E_PFGEN_CTRL_PFSWR_MASK`.
pub const PFGEN_CTRL_PFSWR: u32 = 1 << 0;

/// `I40E_PFGEN_PORTNUM` — which physical port this PF is attached to.
pub const REG_PFGEN_PORTNUM: u64 = 0x001C_0480;
/// `I40E_PFGEN_PORTNUM_PORT_NUM_MASK` — bits [1:0].
pub const PFGEN_PORTNUM_MASK: u32 = 0x3;

/// `I40E_PF_FUNC_RID` — this function's requester id.
pub const REG_PF_FUNC_RID: u64 = 0x0009_C000;
/// `I40E_GLPCI_CAPSUP` — PCIe capability support.
pub const REG_GLPCI_CAPSUP: u64 = 0x000B_E4A8;
/// `I40E_GLPCI_CAPSUP_ARI_EN_MASK` — ARI is enabled, which widens
/// the function-number field of `PF_FUNC_RID` from 3 bits to 8.
pub const GLPCI_CAPSUP_ARI_EN: u32 = 1 << 4;
/// `I40E_PFLAN_QALLOC` — the PF's absolute LAN queue range.
pub const REG_PFLAN_QALLOC: u64 = 0x001C_0400;

/// Events the ARQ pump drains before yielding.
///
/// `I40E_AQ_WORK_LIMIT` in Linux, which sizes it as "max number of
/// VFs + a little". This driver has no VFs, so the bound is purely
/// about not letting a device that posts events faster than they can
/// be handled starve every other task on this CPU.
pub const AQ_WORK_LIMIT: u32 = 66;

/// Software queue-pair ceiling; CPUs and hardware resources may lower it.
pub const MAX_QUEUE_PAIRS: u16 = 8;

/// Interface names, one per probed PF.
///
/// `HwNic::name` returns `&'static str`, so a per-port name cannot be
/// built at runtime without leaking it. A fixed table costs nothing
/// and bounds the driver to a knowable number of ports: a 4-port X710
/// presents four PFs, so this covers four such cards.
///
/// Names are assigned in probe order. That is the same convention
/// every other NIC driver in tree uses, and it is stable for a fixed
/// board — but it is *not* topology-derived the way Linux's
/// `enp89s0f0` is, so a card added to another slot can renumber the
/// ports after it.
pub const INTERFACE_NAMES: &[&str] = &[
    "i40e0", "i40e1", "i40e2", "i40e3", "i40e4", "i40e5", "i40e6", "i40e7", "i40e8", "i40e9",
    "i40e10", "i40e11", "i40e12", "i40e13", "i40e14", "i40e15",
];

/// Name for the `index`-th probed PF, or `None` once the table is
/// exhausted.
///
/// Returning `None` rather than reusing a name is deliberate: the
/// registry rejects duplicates, so a reused name would leave the port
/// silently unregistered with no indication why. An explicit `None`
/// lets the probe say so.
pub fn interface_name(index: usize) -> Option<&'static str> {
    INTERFACE_NAMES.get(index).copied()
}

/// `I40E_GLGEN_RSTCTL` — global reset control; bits [5:0] hold
/// `GRSTDEL`, the global-reset delay in 100 ms units.
pub const REG_GLGEN_RSTCTL: u64 = 0x000B_8180;
/// `I40E_GLGEN_RSTCTL_GRSTDEL_MASK`.
pub const GLGEN_RSTCTL_GRSTDEL_MASK: u32 = 0x3F;

/// `I40E_GLGEN_RSTAT` — global reset status. `DEVSTATE` (bits [1:0])
/// is non-zero while a global reset is in flight.
pub const REG_GLGEN_RSTAT: u64 = 0x000B_8188;
/// `I40E_GLGEN_RSTAT_DEVSTATE_MASK`.
pub const GLGEN_RSTAT_DEVSTATE_MASK: u32 = 0x3;

/// `I40E_PFPM_APM` — PF power-management APM register (WoL,
/// issue #792). Re-exported from `wol` for the live path.
pub const REG_PFPM_APM: u64 = wol::REG_PFPM_APM;
/// `I40E_PFPM_WUFC` — PF wake-up filter control (WoL, issue #792).
pub const REG_PFPM_WUFC: u64 = wol::REG_PFPM_WUFC;

/// `I40E_GLNVM_ULD` — NVM upload-done status.
pub const REG_GLNVM_ULD: u64 = 0x000B_6008;
/// `I40E_GLNVM_ULD_CONF_CORE_DONE_MASK` (bit 3).
pub const GLNVM_ULD_CORE_DONE: u32 = 1 << 3;
/// `I40E_GLNVM_ULD_CONF_GLOBAL_DONE_MASK` (bit 4).
pub const GLNVM_ULD_GLOBAL_DONE: u32 = 1 << 4;
/// Both "done" bits — what `i40e_pf_reset` waits for.
pub const GLNVM_ULD_READY: u32 = GLNVM_ULD_CORE_DONE | GLNVM_ULD_GLOBAL_DONE;

// Admin Transmit Queue (driver → firmware).
/// `I40E_PF_ATQBAL` — ring base, low 32 bits.
pub const REG_PF_ATQBAL: u64 = 0x0008_0000;
/// `I40E_PF_ATQBAH` — ring base, high 32 bits.
pub const REG_PF_ATQBAH: u64 = 0x0008_0100;
/// `I40E_PF_ATQLEN` — descriptor count in bits [9:0], enable in 31.
pub const REG_PF_ATQLEN: u64 = 0x0008_0200;
/// `I40E_PF_ATQH` — head, advanced by firmware.
pub const REG_PF_ATQH: u64 = 0x0008_0300;
/// `I40E_PF_ATQT` — tail, the driver's doorbell.
pub const REG_PF_ATQT: u64 = 0x0008_0400;

// Admin Receive Queue (firmware → driver).
/// `I40E_PF_ARQBAL`.
pub const REG_PF_ARQBAL: u64 = 0x0008_0080;
/// `I40E_PF_ARQBAH`.
pub const REG_PF_ARQBAH: u64 = 0x0008_0180;
/// `I40E_PF_ARQLEN`.
pub const REG_PF_ARQLEN: u64 = 0x0008_0280;
/// `I40E_PF_ARQH`.
pub const REG_PF_ARQH: u64 = 0x0008_0380;
/// `I40E_PF_ARQT`.
pub const REG_PF_ARQT: u64 = 0x0008_0480;
/// `I40E_PF_ARQH_ARQH_MASK` — the head index is 10 bits; the upper
/// bits of the register are not part of it.
pub const ARQH_MASK: u32 = 0x3FF;

/// `I40E_PF_ATQLEN_ATQENABLE_MASK` / `..._ARQENABLE_MASK` (bit 31).
pub const AQLEN_ENABLE: u32 = 1 << 31;
/// `ATQOVFL` / `ARQOVFL` (bit 29) — queue overflowed.
pub const AQLEN_OVFL: u32 = 1 << 29;
/// `ATQCRIT` / `ARQCRIT` (bit 30) — critical error.
pub const AQLEN_CRIT: u32 = 1 << 30;

// ── Admin Queue descriptor ──────────────────────────────────────────

/// Admin Queue descriptor — `struct libie_aq_desc`, 32 bytes,
/// little-endian throughout.
///
/// `params` is a 16-byte union in Linux. Keeping it a raw byte array
/// here and decoding through typed helpers avoids replicating a
/// dozen `#[repr(C)]` payload structs for commands we do not issue.
#[repr(C, align(8))]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AqDesc {
    /// `LIBIE_AQ_FLAG_*`.
    pub flags: u16,
    /// Command opcode ([`AqOpcode`]).
    pub opcode: u16,
    /// Length of the indirect data buffer, when `BUF` is set.
    pub datalen: u16,
    /// Firmware's return value ([`AqError`]).
    pub retval: u16,
    pub cookie_high: u32,
    pub cookie_low: u32,
    /// Command-specific parameters. For an indirect command the last
    /// eight bytes are `addr_high` then `addr_low`.
    pub params: [u8; 16],
}
const _: () = assert!(core::mem::size_of::<AqDesc>() == 32);

// Descriptor flags — `LIBIE_AQ_FLAG_*`.
/// Descriptor Done — firmware has written this descriptor back.
pub const AQ_FLAG_DD: u16 = 1 << 0;
/// Complete.
pub const AQ_FLAG_CMP: u16 = 1 << 1;
/// Error — check `retval`.
pub const AQ_FLAG_ERR: u16 = 1 << 2;
/// VF error.
pub const AQ_FLAG_VFE: u16 = 1 << 3;
/// Large buffer (> 512 bytes).
pub const AQ_FLAG_LB: u16 = 1 << 9;
/// Read Data — the buffer is driver → firmware.
pub const AQ_FLAG_RD: u16 = 1 << 10;
/// VF command.
pub const AQ_FLAG_VFC: u16 = 1 << 11;
/// An external data buffer is attached.
pub const AQ_FLAG_BUF: u16 = 1 << 12;
/// Suppress completion interrupt (Intel 710 datasheet, Admin Queue flags).
pub const AQ_FLAG_SI: u16 = 1 << 13;
/// Error interrupt.
pub const AQ_FLAG_EI: u16 = 1 << 14;
/// Flush error.
pub const AQ_FLAG_FE: u16 = 1 << 15;

/// `LIBIE_AQ_LG_BUF` — buffers above this need `AQ_FLAG_LB`.
pub const AQ_LARGE_BUF: u16 = 512;
/// Alias used by the smokes to name the threshold they assert.
pub const AQC_LARGE_BUF_CHECK: u16 = AQ_LARGE_BUF;

/// The Admin Queue opcodes this driver issues.
/// Linux `enum i40e_admin_queue_opc`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum AqOpcode {
    /// Firmware + API version (direct).
    GetVersion = 0x0001,
    ListFunctionCapabilities = 0x000A,
    SetRssKey = 0x0B02,
    SetRssLut = 0x0B03,
    /// Announce the driver's version (indirect).
    DriverVersion = 0x0002,
    /// Tell firmware the driver is unloading (direct).
    QueueShutdown = 0x0003,
    /// Own a resource that the PFs share, like the NVM (direct).
    RequestResource = 0x0008,
    /// Give it back (direct).
    ReleaseResource = 0x0009,
    /// Read the port's MAC addresses (indirect).
    MacAddressRead = 0x0107,
    /// Change the MAC addresses (direct). Used by WoL
    /// (`i40e_aq_mac_address_write`).
    MacAddressWrite = 0x0108,
    /// Release the port from the option ROM's PXE mode (direct).
    ClearPxeMode = 0x0110,
    /// Read the PHY's capabilities (indirect, 0x218-byte response).
    /// Linux `i40e_aqc_opc_get_phy_abilities`.
    GetPhyAbilities = 0x0600,
    /// Program the PHY type / link speed / abilities (direct).
    /// Linux `i40e_aqc_opc_set_phy_config`.
    SetPhyConfig = 0x0601,
    /// Current link speed / state (direct).
    GetLinkStatus = 0x0607,
    /// Read the switch topology (indirect).
    GetSwitchConfig = 0x0200,
    /// Read an existing VSI's context (indirect).
    GetVsiParameters = 0x0212,
    /// Update selected sections of an existing VSI.
    UpdateVsiParameters = 0x0211,
    /// Add a MAC/VLAN filter to a VSI (indirect).
    AddMacvlan = 0x0250,
    /// Remove a MAC/VLAN filter from a VSI (indirect).
    RemoveMacvlan = 0x0251,
    /// Set the promiscuous modes of a VSI (direct).
    SetVsiPromiscuousModes = 0x0254,
    /// Enable the link and restart auto-negotiation (direct).
    SetLinkRestartAn = 0x0605,
    /// Read from the NVM (indirect).
    NvmRead = 0x0701,
    /// Read a register at its physical address (direct).
    DebugReadReg = 0xFF03,
}

/// Firmware return codes — `enum libie_aq_err`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AqError {
    Ok,
    Eperm,
    Enoent,
    /// Bad opcode.
    Esrch,
    Eio,
    Eagain,
    Enomem,
    Eacces,
    Ebusy,
    Eexist,
    Einval,
    Enospc,
    Enosys,
    /// Not allowed in the device's current mode.
    Emode,
    Enosec,
    Ebadsig,
    Esvn,
    Ebadman,
    Ebadbuf,
    /// A code this driver does not name.
    Other(u16),
}

impl AqError {
    /// Decode a `retval` field.
    pub const fn from_retval(v: u16) -> Self {
        match v {
            0 => AqError::Ok,
            1 => AqError::Eperm,
            2 => AqError::Enoent,
            3 => AqError::Esrch,
            5 => AqError::Eio,
            8 => AqError::Eagain,
            9 => AqError::Enomem,
            10 => AqError::Eacces,
            12 => AqError::Ebusy,
            13 => AqError::Eexist,
            14 => AqError::Einval,
            16 => AqError::Enospc,
            17 => AqError::Enosys,
            21 => AqError::Emode,
            24 => AqError::Enosec,
            25 => AqError::Ebadsig,
            26 => AqError::Esvn,
            27 => AqError::Ebadman,
            28 => AqError::Ebadbuf,
            other => AqError::Other(other),
        }
    }

    /// `true` for `LIBIE_AQ_RC_OK`.
    pub const fn is_ok(self) -> bool {
        matches!(self, AqError::Ok)
    }
}

// ── Ring geometry ───────────────────────────────────────────────────

/// ATQ / ARQ descriptor count. Linux defaults to 32 for the PF
/// (`I40E_AQ_LEN`); the field is 10 bits so anything up to 1023 is
/// legal.
pub const AQ_RING_LEN: u16 = 32;
/// Bytes in one AQ descriptor ring.
pub const AQ_RING_BYTES: usize = AQ_RING_LEN as usize * core::mem::size_of::<AqDesc>();
/// Per-descriptor data-buffer size. Linux uses 4096
/// (`I40E_AQ_BUF_SZ`); every command here needs far less, but the
/// ARQ buffers must be able to hold whatever event firmware posts.
pub const AQ_BUF_BYTES: usize = 4096;
/// `I40E_ADMINQ_DESC_ALIGNMENT` — the ring base must be 4 KiB
/// aligned.
pub const AQ_RING_ALIGN: usize = 4096;

/// `I40E_ASQ_CMD_TIMEOUT` is 250 ms in Linux. Same budget here.
pub const AQ_CMD_TIMEOUT_MS: u64 = 250;
/// Poll interval Linux `i40e_pf_reset` uses while waiting out a
/// global reset (`msleep(100)` per `GLGEN_RSTAT` read).
pub const GLOBAL_RESET_POLL_MS: u64 = 100;
/// Floor on the global-reset wait so a `GRSTDEL` of 0 still gets one
/// look at `GLGEN_RSTAT` (Linux skips the poll loop entirely there).
pub const GLOBAL_RESET_MIN_MS: u64 = 100;

/// Budget for waiting out a global reset, from `GLGEN_RSTCTL.GRSTDEL`
/// (100 ms units). Linux `i40e_pf_reset` polls `GLGEN_RSTAT`
/// `GRSTDEL * 20` times with `msleep(100)` between reads, i.e.
/// `GRSTDEL * 2 s`: 16 s for the default `GRSTDEL` of 8, which is the
/// "16 secs max" its comment refers to. There is no separate cap; the
/// 6-bit field bounds it at 126 s.
pub const fn global_reset_budget_ms(grstdel: u32) -> u64 {
    let polls = (grstdel & GLGEN_RSTCTL_GRSTDEL_MASK) as u64 * 20;
    let budget = polls * GLOBAL_RESET_POLL_MS;
    if budget < GLOBAL_RESET_MIN_MS {
        GLOBAL_RESET_MIN_MS
    } else {
        budget
    }
}
/// Budget for `GLNVM_ULD` to report core + global done. Linux polls
/// `I40E_PF_RESET_WAIT_COUNT` (200) times at ~10 ms.
pub const NVM_READY_MAX_MS: u64 = 2_000;
/// Budget for `PFGEN_CTRL.PFSWR` to self-clear.
pub const PF_RESET_MAX_MS: u64 = 1_000;

// ── Link status ─────────────────────────────────────────────────────

/// Negotiated link speed, decoded from the `link_speed` byte of a
/// `get_link_status` response. The byte is a one-hot bitmask, not an
/// ordinal — `enum i40e_aq_link_speed`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LinkSpeed {
    Unknown,
    Speed100Mb,
    Speed1Gb,
    Speed2_5Gb,
    Speed5Gb,
    Speed10Gb,
    Speed20Gb,
    Speed25Gb,
    Speed40Gb,
}

// `I40E_LINK_SPEED_*_SHIFT` from `i40e_adminq_cmd.h`.
const LINK_SPEED_2_5GB_BIT: u8 = 1 << 0;
const LINK_SPEED_100MB_BIT: u8 = 1 << 1;
const LINK_SPEED_1000MB_BIT: u8 = 1 << 2;
const LINK_SPEED_10GB_BIT: u8 = 1 << 3;
const LINK_SPEED_40GB_BIT: u8 = 1 << 4;
const LINK_SPEED_20GB_BIT: u8 = 1 << 5;
const LINK_SPEED_25GB_BIT: u8 = 1 << 6;
const LINK_SPEED_5GB_BIT: u8 = 1 << 7;

impl LinkSpeed {
    /// Decode the one-hot `link_speed` byte. Highest set bit wins if
    /// firmware ever reports more than one.
    pub const fn from_byte(b: u8) -> Self {
        if b & LINK_SPEED_40GB_BIT != 0 {
            LinkSpeed::Speed40Gb
        } else if b & LINK_SPEED_25GB_BIT != 0 {
            LinkSpeed::Speed25Gb
        } else if b & LINK_SPEED_20GB_BIT != 0 {
            LinkSpeed::Speed20Gb
        } else if b & LINK_SPEED_10GB_BIT != 0 {
            LinkSpeed::Speed10Gb
        } else if b & LINK_SPEED_5GB_BIT != 0 {
            LinkSpeed::Speed5Gb
        } else if b & LINK_SPEED_2_5GB_BIT != 0 {
            LinkSpeed::Speed2_5Gb
        } else if b & LINK_SPEED_1000MB_BIT != 0 {
            LinkSpeed::Speed1Gb
        } else if b & LINK_SPEED_100MB_BIT != 0 {
            LinkSpeed::Speed100Mb
        } else {
            LinkSpeed::Unknown
        }
    }

    /// Short label for the boot transcript.
    pub const fn label(self) -> &'static str {
        match self {
            LinkSpeed::Unknown => "unknown",
            LinkSpeed::Speed100Mb => "100M",
            LinkSpeed::Speed1Gb => "1G",
            LinkSpeed::Speed2_5Gb => "2.5G",
            LinkSpeed::Speed5Gb => "5G",
            LinkSpeed::Speed10Gb => "10G",
            LinkSpeed::Speed20Gb => "20G",
            LinkSpeed::Speed25Gb => "25G",
            LinkSpeed::Speed40Gb => "40G",
        }
    }
}

/// `I40E_AQ_LINK_UP` in the `link_info` byte.
pub const LINK_INFO_LINK_UP: u8 = 0x01;
/// `I40E_AQ_LSE_ENABLE` — ask firmware to post link-status events on
/// the ARQ from now on. Reporting is one-shot: firmware disarms it
/// after each event, so every `get_link_status` has to re-arm.
pub const AQ_LSE_ENABLE: u8 = 0x3;
/// `I40E_AQ_LSE_DISABLE`.
pub const AQ_LSE_DISABLE: u8 = 0x2;
/// `I40E_AQ_LSE_IS_ENABLED` — set in a *response*'s `command_flags`
/// when event reporting is currently armed.
pub const AQ_LSE_IS_ENABLED: u16 = 0x1;

/// `I40E_AQ_MEDIA_AVAILABLE` — a transceiver is present. On an SFP+
/// port with no module plugged this is clear even though the PF is
/// healthy, so it is reported separately from link state.
pub const LINK_INFO_MEDIA_AVAILABLE: u8 = 0x40;

/// Decoded `get_link_status` (0x0607) response.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkStatus {
    pub link_up: bool,
    pub media_available: bool,
    /// Firmware will post a link-status event on the ARQ.
    pub lse_enabled: bool,
    pub phy_type: u8,
    pub speed_raw: u8,
    pub max_frame_size: u16,
}

impl LinkStatus {
    /// Decode the 16-byte `params` of a completed `get_link_status`
    /// descriptor. Field order is `struct i40e_aqc_get_link_status`:
    /// `command_flags:u16`, `phy_type:u8`, `link_speed:u8`,
    /// `link_info:u8`, `an_info:u8`, `ext_info:u8`, `loopback:u8`,
    /// `max_frame_size:u16`, `config:u8`, …
    pub const fn parse(params: &[u8; 16]) -> Self {
        let link_info = params[4];
        let command_flags = u16::from_le_bytes([params[0], params[1]]);
        Self {
            link_up: link_info & LINK_INFO_LINK_UP != 0,
            media_available: link_info & LINK_INFO_MEDIA_AVAILABLE != 0,
            lse_enabled: command_flags & AQ_LSE_IS_ENABLED != 0,
            phy_type: params[2],
            speed_raw: params[3],
            max_frame_size: u16::from_le_bytes([params[8], params[9]]),
        }
    }

    /// Negotiated speed.
    pub const fn speed(&self) -> LinkSpeed {
        LinkSpeed::from_byte(self.speed_raw)
    }

    /// Pack into one word so the live state can live in an atomic
    /// that `Interface::link_up` can read from `&self`.
    pub const fn encode(&self) -> u64 {
        (self.link_up as u64)
            | ((self.media_available as u64) << 1)
            | ((self.lse_enabled as u64) << 2)
            | ((self.speed_raw as u64) << 8)
            | ((self.phy_type as u64) << 16)
            | ((self.max_frame_size as u64) << 32)
    }

    /// Inverse of [`Self::encode`].
    pub const fn decode(v: u64) -> Self {
        Self {
            link_up: v & 1 != 0,
            media_available: (v >> 1) & 1 != 0,
            lse_enabled: (v >> 2) & 1 != 0,
            speed_raw: ((v >> 8) & 0xFF) as u8,
            phy_type: ((v >> 16) & 0xFF) as u8,
            max_frame_size: ((v >> 32) & 0xFFFF) as u16,
        }
    }
}

impl LinkStatus {
    /// Decoded PHY type for this sample (issue #867).
    pub const fn phy_type_decoded(&self) -> I40ePhyType {
        I40ePhyType::from_byte(self.phy_type)
    }
}

/// PHY type reported by firmware (`enum i40e_aq_phy_type`).
///
/// Source: torvalds/linux @ cbbddb6b08cc9900a87cccaa9b22bbe06aa4f50a,
/// `drivers/net/ethernet/intel/i40e/i40e_adminq_cmd.h` lines
/// 1384–1428. Every named value in that enum is a variant here, in
/// the same order, with the same byte; the gaps in the enum (0x10,
/// 0x25, 0x28–0x2F, 0x32–0xFC) have no name in Linux either and
/// decode to [`I40ePhyType::Unknown`], never to a fabricated type.
/// The `name()` strings are the Linux constant suffixes verbatim.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum I40ePhyType {
    Sgmii,
    Base1000Kx,
    Base10GKx4,
    Base10GKr,
    Base40GKr4,
    Xaui,
    Xfi,
    Sfi,
    Xlaui,
    Xlppi,
    Base40GCr4Cu,
    Base10GCr1Cu,
    Base10GAoc,
    Base40GAoc,
    Unrecognized,
    Unsupported,
    Base100Tx,
    Base1000T,
    Base10GT,
    Base10GSr,
    Base10GLr,
    Base10GSfppCu,
    Base10GCr1,
    Base40GCr4,
    Base40GSr4,
    Base40GLr4,
    Base1000Sx,
    Base1000Lx,
    Base1000TOptical,
    Base20GKr2,
    Base25GKr,
    Base25GCr,
    Base25GSr,
    Base25GLr,
    Base25GAoc,
    Base25GAcc,
    Base2_5GT,
    Base5GT,
    Base2_5GTLinkStatus,
    Base5GTLinkStatus,
    NotSupportedHighTemp,
    Empty,
    Default,
    /// A byte Linux gives no name to (a gap in the enum, or a
    /// newer firmware value). The byte is preserved so callers can
    /// still report it; it is never mapped onto a named type.
    Unknown(u8),
}

impl I40ePhyType {
    /// Decode one AQ `phy_type` byte against the sourced table.
    pub const fn from_byte(b: u8) -> Self {
        match b {
            0x00 => Self::Sgmii,
            0x01 => Self::Base1000Kx,
            0x02 => Self::Base10GKx4,
            0x03 => Self::Base10GKr,
            0x04 => Self::Base40GKr4,
            0x05 => Self::Xaui,
            0x06 => Self::Xfi,
            0x07 => Self::Sfi,
            0x08 => Self::Xlaui,
            0x09 => Self::Xlppi,
            0x0A => Self::Base40GCr4Cu,
            0x0B => Self::Base10GCr1Cu,
            0x0C => Self::Base10GAoc,
            0x0D => Self::Base40GAoc,
            0x0E => Self::Unrecognized,
            0x0F => Self::Unsupported,
            0x11 => Self::Base100Tx,
            0x12 => Self::Base1000T,
            0x13 => Self::Base10GT,
            0x14 => Self::Base10GSr,
            0x15 => Self::Base10GLr,
            0x16 => Self::Base10GSfppCu,
            0x17 => Self::Base10GCr1,
            0x18 => Self::Base40GCr4,
            0x19 => Self::Base40GSr4,
            0x1A => Self::Base40GLr4,
            0x1B => Self::Base1000Sx,
            0x1C => Self::Base1000Lx,
            0x1D => Self::Base1000TOptical,
            0x1E => Self::Base20GKr2,
            0x1F => Self::Base25GKr,
            0x20 => Self::Base25GCr,
            0x21 => Self::Base25GSr,
            0x22 => Self::Base25GLr,
            0x23 => Self::Base25GAoc,
            0x24 => Self::Base25GAcc,
            0x26 => Self::Base2_5GT,
            0x27 => Self::Base5GT,
            0x30 => Self::Base2_5GTLinkStatus,
            0x31 => Self::Base5GTLinkStatus,
            0xFD => Self::NotSupportedHighTemp,
            0xFE => Self::Empty,
            0xFF => Self::Default,
            other => Self::Unknown(other),
        }
    }

    /// Inverse of [`Self::from_byte`].
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::Sgmii => 0x00,
            Self::Base1000Kx => 0x01,
            Self::Base10GKx4 => 0x02,
            Self::Base10GKr => 0x03,
            Self::Base40GKr4 => 0x04,
            Self::Xaui => 0x05,
            Self::Xfi => 0x06,
            Self::Sfi => 0x07,
            Self::Xlaui => 0x08,
            Self::Xlppi => 0x09,
            Self::Base40GCr4Cu => 0x0A,
            Self::Base10GCr1Cu => 0x0B,
            Self::Base10GAoc => 0x0C,
            Self::Base40GAoc => 0x0D,
            Self::Unrecognized => 0x0E,
            Self::Unsupported => 0x0F,
            Self::Base100Tx => 0x11,
            Self::Base1000T => 0x12,
            Self::Base10GT => 0x13,
            Self::Base10GSr => 0x14,
            Self::Base10GLr => 0x15,
            Self::Base10GSfppCu => 0x16,
            Self::Base10GCr1 => 0x17,
            Self::Base40GCr4 => 0x18,
            Self::Base40GSr4 => 0x19,
            Self::Base40GLr4 => 0x1A,
            Self::Base1000Sx => 0x1B,
            Self::Base1000Lx => 0x1C,
            Self::Base1000TOptical => 0x1D,
            Self::Base20GKr2 => 0x1E,
            Self::Base25GKr => 0x1F,
            Self::Base25GCr => 0x20,
            Self::Base25GSr => 0x21,
            Self::Base25GLr => 0x22,
            Self::Base25GAoc => 0x23,
            Self::Base25GAcc => 0x24,
            Self::Base2_5GT => 0x26,
            Self::Base5GT => 0x27,
            Self::Base2_5GTLinkStatus => 0x30,
            Self::Base5GTLinkStatus => 0x31,
            Self::NotSupportedHighTemp => 0xFD,
            Self::Empty => 0xFE,
            Self::Default => 0xFF,
            Self::Unknown(b) => b,
        }
    }

    /// The Linux `I40E_PHY_TYPE_*` constant suffix for this type
    /// (`"SFI"`, `"10GBASE_SR"`, …); `"UNKNOWN"` for an unnamed
    /// byte. This is the string published into iface metadata as
    /// `phy_type_name` — the raw byte stays alongside it in
    /// `phy_type`, so an unknown byte is still reportable.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sgmii => "SGMII",
            Self::Base1000Kx => "1000BASE_KX",
            Self::Base10GKx4 => "10GBASE_KX4",
            Self::Base10GKr => "10GBASE_KR",
            Self::Base40GKr4 => "40GBASE_KR4",
            Self::Xaui => "XAUI",
            Self::Xfi => "XFI",
            Self::Sfi => "SFI",
            Self::Xlaui => "XLAUI",
            Self::Xlppi => "XLPPI",
            Self::Base40GCr4Cu => "40GBASE_CR4_CU",
            Self::Base10GCr1Cu => "10GBASE_CR1_CU",
            Self::Base10GAoc => "10GBASE_AOC",
            Self::Base40GAoc => "40GBASE_AOC",
            Self::Unrecognized => "UNRECOGNIZED",
            Self::Unsupported => "UNSUPPORTED",
            Self::Base100Tx => "100BASE_TX",
            Self::Base1000T => "1000BASE_T",
            Self::Base10GT => "10GBASE_T",
            Self::Base10GSr => "10GBASE_SR",
            Self::Base10GLr => "10GBASE_LR",
            Self::Base10GSfppCu => "10GBASE_SFPP_CU",
            Self::Base10GCr1 => "10GBASE_CR1",
            Self::Base40GCr4 => "40GBASE_CR4",
            Self::Base40GSr4 => "40GBASE_SR4",
            Self::Base40GLr4 => "40GBASE_LR4",
            Self::Base1000Sx => "1000BASE_SX",
            Self::Base1000Lx => "1000BASE_LX",
            Self::Base1000TOptical => "1000BASE_T_OPTICAL",
            Self::Base20GKr2 => "20GBASE_KR2",
            Self::Base25GKr => "25GBASE_KR",
            Self::Base25GCr => "25GBASE_CR",
            Self::Base25GSr => "25GBASE_SR",
            Self::Base25GLr => "25GBASE_LR",
            Self::Base25GAoc => "25GBASE_AOC",
            Self::Base25GAcc => "25GBASE_ACC",
            Self::Base2_5GT => "2_5GBASE_T",
            Self::Base5GT => "5GBASE_T",
            Self::Base2_5GTLinkStatus => "2_5GBASE_T_LINK_STATUS",
            Self::Base5GTLinkStatus => "5GBASE_T_LINK_STATUS",
            Self::NotSupportedHighTemp => "NOT_SUPPORTED_HIGH_TEMP",
            Self::Empty => "EMPTY",
            Self::Default => "DEFAULT",
            Self::Unknown(_) => "UNKNOWN",
        }
    }
}

/// `I40E_AQ_PHY_REPORT_QUALIFIED_MODULES` — set in param0 of
/// `get_phy_abilities` to have firmware report qualified modules.
pub const AQ_PHY_REPORT_QUALIFIED_MODULES: u16 = 0x0001;
/// `I40E_AQ_PHY_REPORT_INITIAL_VALUES` — report initial values.
pub const AQ_PHY_REPORT_INITIAL_VALUES: u16 = 0x0002;
/// Length of the `get_phy_abilities` response:
/// `I40E_CHECK_STRUCT_LEN(0x218, i40e_aq_get_phy_abilities_resp)`.
pub const PHY_ABILITIES_RESP_LEN: u16 = 0x218;

/// Decoded `get_phy_abilities` (0x0600) response — the prefix of
/// `struct i40e_aq_get_phy_abilities_resp` (same Linux header,
/// lines 1501–1528): `phy_type:le32` is a *bitmap* using the
/// `i40e_aq_phy_type` values as bit offsets (not the single byte
/// `get_link_status` reports), `link_speed:u8` is the
/// `i40e_aq_link_speed` bitmap, then `abilities`, `eee_capability`,
/// `eer`, `phy_type_ext`, `phy_id[4]`, `module_type[3]` and
/// `qualified_module_count`. The 16 qualified-module descriptors
/// that follow are not decoded — module interrogation reads the
/// count and the module type here; per-module OUI/part-number
/// decoding is a follow-on, not this issue.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PhyAbilities {
    /// Supported PHY types, one bit per `i40e_aq_phy_type` value.
    pub phy_type_bitmap: u32,
    /// Supported link speeds (`i40e_aq_link_speed` bitmap).
    pub link_speed: u8,
    /// `I40E_AQ_PHY_FLAG_PAUSE_TX` (0x01) / `PAUSE_RX` (0x02).
    pub abilities: u8,
    pub eee_capability: u16,
    pub eer: u32,
    /// `I40E_AQ_PHY_TYPE_EXT_25G_*` bits.
    pub phy_type_ext: u8,
    pub phy_id: [u8; 4],
    pub module_type: [u8; 3],
    pub qualified_module_count: u8,
}

impl PhyAbilities {
    /// Decode the response buffer firmware wrote for
    /// `get_phy_abilities`. `None` when the buffer is shorter than
    /// the 24-byte decoded prefix.
    pub const fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 24 {
            return None;
        }
        Some(Self {
            phy_type_bitmap: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            link_speed: buf[4],
            abilities: buf[5],
            eee_capability: u16::from_le_bytes([buf[6], buf[7]]),
            eer: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            phy_type_ext: buf[13],
            phy_id: [buf[16], buf[17], buf[18], buf[19]],
            module_type: [buf[20], buf[21], buf[22]],
            qualified_module_count: buf[23],
        })
    }

    /// True when firmware reports `ty` as a supported PHY type
    /// (its bit set in the bitmap). The link-status sentinels
    /// (`NOT_SUPPORTED_HIGH_TEMP` / `EMPTY` / `DEFAULT`) and
    /// unknown bytes are not capability bits and always read
    /// false — a bitmap bit past the u32 cannot be set.
    pub const fn supports(self, ty: I40ePhyType) -> bool {
        let bit = ty.as_byte();
        if bit >= 32 {
            return false;
        }
        self.phy_type_bitmap & (1u32 << bit) != 0
    }
}

/// `I40E_AQ_PHY_FLAG_PAUSE_TX` — generate pause frames.
pub const PHY_PAUSE_TX: u8 = 0x01;
/// `I40E_AQ_PHY_FLAG_PAUSE_RX` — honor received pause frames.
pub const PHY_PAUSE_RX: u8 = 0x02;
/// `I40E_AQ_PHY_ENABLE_LINK` — set in `SetPhyConfig.abilities`.
pub const PHY_ENABLE_LINK: u8 = 0x08;
/// `I40E_AQ_PHY_ENABLE_AN` — enable auto-negotiation.
pub const PHY_ENABLE_AN: u8 = 0x10;
/// `I40E_AQ_PHY_ENABLE_ATOMIC_LINK`.
pub const PHY_ENABLE_ATOMIC_LINK: u8 = 0x20;
/// `I40E_AQ_SET_FEC_ABILITY_KR` — set in `PhyConfig.fec_config`.
pub const PHY_FEC_ABILITY_KR: u8 = 0x01;
/// `I40E_AQ_SET_FEC_ABILITY_RS`.
pub const PHY_FEC_ABILITY_RS: u8 = 0x02;
/// `I40E_AQ_SET_FEC_REQUEST_KR`.
pub const PHY_FEC_REQUEST_KR: u8 = 0x04;
/// `I40E_AQ_SET_FEC_REQUEST_RS`.
pub const PHY_FEC_REQUEST_RS: u8 = 0x08;
/// `I40E_AQ_SET_FEC_AUTO`.
pub const PHY_FEC_AUTO: u8 = 0x10;

impl PhyAbilities {
    /// Configured pause from the abilities byte (`I40E_AQ_PHY_FLAG_*`):
    /// `(rx, tx)` in ethtool pauseparam order.
    pub const fn pause(self) -> (bool, bool) {
        (
            self.abilities & PHY_PAUSE_RX != 0,
            self.abilities & PHY_PAUSE_TX != 0,
        )
    }

    /// `set_phy_config` parameters carrying a new pause policy
    /// (Linux `i40e_ethtool_set_pauseparam`): every other PHY field
    /// is preserved from the reported abilities, link + AN stay
    /// enabled, and only the pause bits change. Forced
    /// (non-autoneg) pause has no AQ encoding and is refused by
    /// the caller, never silently approximated.
    pub const fn pause_phy_config(self, rx: bool, tx: bool) -> PhyConfig {
        let mut abilities =
            (self.abilities & !(PHY_PAUSE_TX | PHY_PAUSE_RX)) | PHY_ENABLE_LINK | PHY_ENABLE_AN;
        if rx {
            abilities |= PHY_PAUSE_RX;
        }
        if tx {
            abilities |= PHY_PAUSE_TX;
        }
        PhyConfig {
            phy_type: self.phy_type_bitmap,
            link_speed: self.link_speed,
            abilities,
            eee_capability: self.eee_capability,
            eer: self.eer,
            low_power_ctrl: 0,
            phy_type_ext: self.phy_type_ext,
            fec_config: PHY_FEC_AUTO,
        }
    }
}

/// Parameters for `set_phy_config` (0x0601) — `struct
/// i40e_aq_set_phy_config` (same Linux header, lines 1531–1558).
/// `phy_type` is the same bitmap `get_phy_abilities` reports.
/// There is deliberately no in-tree caller yet: programming the
/// PHY changes live link state, so issuing it belongs to a
/// control-plane owner (ethtool path), not to probe — this issue
/// only wires the opcode and the encoding, with fixture coverage.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PhyConfig {
    pub phy_type: u32,
    pub link_speed: u8,
    pub abilities: u8,
    pub eee_capability: u16,
    pub eer: u32,
    pub low_power_ctrl: u8,
    pub phy_type_ext: u8,
    pub fec_config: u8,
}

impl PhyConfig {
    /// Encode into the 16-byte direct-command `params`:
    /// `phy_type:le32` @0, `link_speed` @4, `abilities` @5,
    /// `eee_capability:le16` @6, `eer:le32` @8, `low_power_ctrl`
    /// @12, `phy_type_ext` @13, `fec_config` @14, reserved @15.
    pub const fn encode(self) -> [u8; 16] {
        let phy_type = self.phy_type.to_le_bytes();
        let eee = self.eee_capability.to_le_bytes();
        let eer = self.eer.to_le_bytes();
        [
            phy_type[0],
            phy_type[1],
            phy_type[2],
            phy_type[3],
            self.link_speed,
            self.abilities,
            eee[0],
            eee[1],
            eer[0],
            eer[1],
            eer[2],
            eer[3],
            self.low_power_ctrl,
            self.phy_type_ext,
            self.fec_config,
            0,
        ]
    }
}

/// Decoded `get_version` (0x0001) response — i40e's `struct
/// i40e_aqc_get_version` (i40e_adminq_cmd.h): `rom_ver` and
/// `fw_build` as le32, then `fw_major`, `fw_minor`, `api_major` and
/// `api_minor` as le16. (ice/libie's `libie_aqc_get_ver` packs u8
/// branch/major/minor/patch fields instead; i40e firmware does not.)
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FirmwareVersion {
    pub rom_version: u32,
    pub fw_build: u32,
    pub fw_major: u16,
    pub fw_minor: u16,
    pub api_major: u16,
    pub api_minor: u16,
}

impl FirmwareVersion {
    /// Decode the 16-byte `params` of a completed `get_version`
    /// descriptor.
    pub const fn parse(params: &[u8; 16]) -> Self {
        Self {
            rom_version: u32::from_le_bytes([params[0], params[1], params[2], params[3]]),
            fw_build: u32::from_le_bytes([params[4], params[5], params[6], params[7]]),
            fw_major: u16::from_le_bytes([params[8], params[9]]),
            fw_minor: u16::from_le_bytes([params[10], params[11]]),
            api_major: u16::from_le_bytes([params[12], params[13]]),
            api_minor: u16::from_le_bytes([params[14], params[15]]),
        }
    }
}

/// `I40E_AQC_LAN_ADDR_VALID` in the `mac_address_read` response
/// `command_flags`.
pub const MAC_ADDR_LAN_VALID: u16 = 0x10;
/// `I40E_AQC_PORT_ADDR_VALID`.
pub const MAC_ADDR_PORT_VALID: u16 = 0x40;

/// `struct i40e_aqc_mac_address_read_data` — the 24-byte buffer the
/// firmware DMAs back for `mac_address_read`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct MacAddresses {
    pub pf_lan: [u8; 6],
    pub pf_san: [u8; 6],
    pub port: [u8; 6],
    pub pf_wol: [u8; 6],
}

impl MacAddresses {
    /// Decode the response buffer. Returns `None` if it is short.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 24 {
            return None;
        }
        let mut out = Self::default();
        out.pf_lan.copy_from_slice(&buf[0..6]);
        out.pf_san.copy_from_slice(&buf[6..12]);
        out.port.copy_from_slice(&buf[12..18]);
        out.pf_wol.copy_from_slice(&buf[18..24]);
        Some(out)
    }
}

/// `true` iff `mac` is one of the invalid sentinels.
pub const fn mac_is_invalid(mac: [u8; 6]) -> bool {
    let mut all_zero = true;
    let mut all_ff = true;
    let mut i = 0;
    while i < 6 {
        if mac[i] != 0x00 {
            all_zero = false;
        }
        if mac[i] != 0xFF {
            all_ff = false;
        }
        i += 1;
    }
    all_zero || all_ff
}

/// Order CPU access to coherent DMA against the peripheral on both arches.
fn dma_barrier() {
    compiler_fence(Ordering::SeqCst);
    #[cfg(target_arch = "aarch64")]
    // SAFETY: orders outer-shareable memory without accessing any object.
    unsafe {
        core::arch::asm!("dmb osh", options(nostack, preserves_flags))
    };
    #[cfg(not(target_arch = "aarch64"))]
    core::sync::atomic::fence(Ordering::SeqCst);
    compiler_fence(Ordering::SeqCst);
}

// ── Errors ──────────────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum I40eError {
    BarMapFailed,
    /// BAR0 was mapped but too small to hold the CSR space the AQ
    /// registers live in.
    BarTooSmall,
    NoMemory,
    /// A global reset never reached steady state.
    GlobalResetTimeout,
    /// `GLNVM_ULD` never reported core + global done.
    NvmNotReady,
    /// `PFGEN_CTRL.PFSWR` never self-cleared.
    PfResetTimeout,
    /// An ATQ / ARQ base register read back a value we did not write.
    AdminQueueConfig,
    /// A posted command never got its `DD` bit back.
    AdminQueueTimeout,
    /// Another command owns the Admin Send Queue.
    AdminQueueBusy,
    /// Firmware completed the command with a non-OK `retval`.
    AdminQueueError(AqError),
    /// The device reported an all-zero / all-FF MAC.
    BadMacAddress,
    /// The HMC capability registers read back as absent.
    HmcUnavailable,
    /// More queues were requested than this function can back.
    HmcTooManyQueues,
    /// The device reports a context size the packing tables were not
    /// written against, so every field would land at the wrong
    /// offset.
    HmcUnexpectedObjectSize,
    /// A queue index outside the configured range.
    BadQueueIndex,
    /// `get_switch_config` returned something undecodable.
    BadSwitchConfig,
    /// The switch reported no single PF VSI to attach to.
    NoMainVsi,
    /// `get_vsi_parameters` returned a short or undecodable context.
    BadVsiParams,
    /// `get_phy_abilities` returned a short or undecodable response.
    BadPhyAbilities,
    /// Firmware refused a MAC filter — typically out of filter
    /// resources.
    MacFilterRejected,
    /// `QTX_ENA.QENA_STAT` never followed the request.
    TxQueueEnableTimeout,
    /// `QRX_ENA.QENA_STAT` never followed the request.
    RxQueueEnableTimeout,
    /// `PFLAN_QALLOC` reported an empty queue range for this PF.
    NoQueuesAllocated,
    /// The main VSI does not use the negotiated contiguous TC0 queue map.
    UnexpectedVsiQueueMap,
    /// Frame was empty or larger than one descriptor buffer.
    FrameTooLong,
    /// No free TX descriptor.
    TxRingFull,
    /// The device's head never advanced past the posted descriptor.
    TxTimeout,
    /// Unsupported or malformed offload request.
    InvalidOffload,
    /// Completion head is outside the submitted interval.
    InvalidTxHead,
    /// MSI-X setup failed.
    InterruptSetup,
    /// Fatal device error; resources retained until reset.
    DeviceFailed,
    /// Malformed or unsupported firmware RSS resource description.
    BadRssCapabilities,
    /// WoL is not offered on this PF, or the request asked for a
    /// filter this family cannot arm (issue #792).
    WolUnsupported,
    /// The datapath was used while the device is suspended.
    Suspended,
}

// ── Live driver state ───────────────────────────────────────────────

/// A probed 700-series PF, brought up far enough to talk to its
/// firmware.
pub(super) struct Hardware {
    dma_device: narf_io::DmaDevice,
    csr: MmioRegion,
    /// ATQ descriptor ring.
    atq: ManuallyDrop<DmaBuffer>,
    /// One data buffer per ATQ slot, for indirect commands.
    atq_bufs: ManuallyDrop<alloc::vec::Vec<DmaBuffer>>,
    /// ARQ descriptor ring.
    arq: ManuallyDrop<DmaBuffer>,
    /// One data buffer per ARQ slot.
    arq_bufs: ManuallyDrop<alloc::vec::Vec<DmaBuffer>>,
    /// Next ATQ slot to post into.
    atq_next: IrqSafeSpinLock<u16>,
    atq_busy: AtomicBool,
    /// PCI device id, for diagnostics.
    pub device_id: u16,
    /// Physical port this PF drives (`PFGEN_PORTNUM`).
    pub port_num: u8,
    /// Firmware / API versions from `get_version`.
    pub fw: FirmwareVersion,
    /// The port's LAN MAC from `mac_address_read`.
    pub mac: [u8; 6],
    /// Live link state, as [`LinkStatus::encode`].
    ///
    /// An atomic rather than a plain field because the ARQ pump
    /// writes it while `Interface::link_up` reads it through `&self`,
    /// and because a cached snapshot taken at bring-up reports a
    /// cable plugged in afterwards as still down forever.
    link_state: AtomicU64,
    /// Next ARQ descriptor to inspect.
    arq_ntc: IrqSafeSpinLock<u16>,
    /// PF number within the device (`PF_FUNC_RID`).
    pub pf_id: u8,
    /// First absolute LAN queue assigned to this PF
    /// (`PFLAN_QALLOC.FIRSTQ`).
    pub base_queue: u16,
    /// Switch element id of the PF's main VSI.
    pub vsi_seid: u16,
    /// The main VSI's context as read at bring-up.
    pub vsi: vsi::VsiParams,
    /// LAN HMC backing store for the queue contexts.
    hmc: ManuallyDrop<hmc::LanHmc>,
    /// Each queue pair serializes its own descriptors and DMA ownership.
    queues: ManuallyDrop<alloc::vec::Vec<IrqSafeSpinLock<ring::QueuePair>>>,
    /// Programmed MTU (payload bytes), issue #802. Probe default
    /// 1500; changed only by [`Hardware::set_mtu`], which rewrites
    /// each queue's RX context `rxmax` (disable → rewrite → enable)
    /// before storing it. Survives recovery: `recover` reuses this
    /// `Hardware` and its queue pairs, and `configure` re-applies
    /// the stored per-queue `rx_max_frame`.
    mtu: IrqSafeSpinLock<u32>,
    /// What the firmware knows of the receive mode ([`I40eNic::set_rx_mode`]).
    synced: IrqSafeSpinLock<rx_mode::Synced>,
    rss: rss::RssConfig,
    reset_discarded: u64,
    interrupts: Option<interrupts::Interrupts>,
    /// Set by `suspend`, cleared by `resume`: the datapath gates
    /// refuse TX and RX while this is set (issue #793).
    suspended: AtomicBool,
}

// SAFETY: AQ transactions and per-queue locks serialize descriptor/buffer
// mutation. IRQ cookies remain boxed through handler synchronization. Runtime
// workers hold Arc leases; rebuilding obtains &mut Hardware only after it is
// unpublished and all leases have drained. DMA is freed/recycled only after
// confirmed reset. Identity/configuration fields are immutable while published.
unsafe impl Send for Hardware {}
// SAFETY: as above — every mutating path takes a lock, so concurrent
// `&Hardware` access from several CPUs is serialized.
unsafe impl Sync for Hardware {}

impl core::fmt::Debug for Hardware {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Hardware")
            .field("device_id", &self.device_id)
            .field("port_num", &self.port_num)
            .field("fw", &self.fw)
            .field("mac", &self.mac)
            .field("link", &self.link_status())
            .finish_non_exhaustive()
    }
}

// Cancellation/timeout cannot release an in-flight AQ slot for reuse. Poison
// the PF while keeping all DMA allocations owned until reset.
struct AqTransaction<'a> {
    nic: &'a Hardware,
    complete: bool,
}
impl Drop for AqTransaction<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.nic.irq().fail();
        }
        self.nic.atq_busy.store(false, Ordering::Release);
    }
}

impl Drop for Hardware {
    fn drop(&mut self) {
        // Mask and synchronize before reset invalidates queue/cause registers.
        self.interrupts.take();
        // SAFETY: exclusive PF ownership; reset completion ends all PF DMA.
        if unsafe { Self::pf_reset(&self.csr) }.is_ok() {
            // SAFETY: DMA is quiescent and these fields are dropped exactly once.
            unsafe {
                ManuallyDrop::drop(&mut self.queues);
                ManuallyDrop::drop(&mut self.hmc);
                ManuallyDrop::drop(&mut self.atq);
                ManuallyDrop::drop(&mut self.arq);
                ManuallyDrop::drop(&mut self.atq_bufs);
                ManuallyDrop::drop(&mut self.arq_bufs);
            }
        }
        // A failed reset quarantines DMA allocations: freeing memory still
        // reachable by the device would corrupt unrelated allocations.
    }
}

impl Hardware {
    /// Map BAR0, reset the PF, stand up the Admin Queue, and run the
    /// firmware handshake.
    ///
    /// # Safety
    /// Caller owns the device's BAR0 and config space exclusively.
    pub unsafe fn bring_up(
        device: &BusDevice,
        cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<Self, I40eError> {
        let dma_device =
            narf_bus::dma::configure_masked(device, u64::MAX).map_err(|_| I40eError::NoMemory)?;
        // SAFETY: forwarded — caller owns BAR0.
        let csr = unsafe { map_bar(device, I40E_BAR_CSR) }.map_err(|_| I40eError::BarMapFailed)?;
        // Every register this driver touches lives below 0x1C_0500;
        // a BAR that cannot cover `PFGEN_PORTNUM` is not a 700-series
        // CSR window.
        if csr.len < rss::CSR_END {
            return Err(I40eError::BarTooSmall);
        }

        // SAFETY: `csr` is the mapped CSR window and every offset is
        // bounds-checked above.
        unsafe { Self::pf_reset(&csr)? };

        // SAFETY: same.
        let port_num = (unsafe { csr.read32(REG_PFGEN_PORTNUM) } & PFGEN_PORTNUM_MASK) as u8;

        // PF number. With ARI enabled the function number is the full
        // low byte of `PF_FUNC_RID`; without it, only the low three
        // bits. The X710 is multi-function, so getting this wrong
        // points `GLHMC_LAN*BASE(pf)` at another port's FPM.
        // SAFETY: same.
        let (capsup, func_rid) =
            unsafe { (csr.read32(REG_GLPCI_CAPSUP), csr.read32(REG_PF_FUNC_RID)) };
        let pf_id = if capsup & GLPCI_CAPSUP_ARI_EN != 0 {
            (func_rid & 0xFF) as u8
        } else {
            (func_rid & 0x7) as u8
        };

        // The PF's absolute LAN queue range.
        // SAFETY: same.
        let qalloc = unsafe { csr.read32(REG_PFLAN_QALLOC) };
        let (base_queue, last_queue) = ring::decode_qalloc(qalloc);
        if qalloc & (1 << 31) == 0 || last_queue < base_queue {
            return Err(I40eError::NoQueuesAllocated);
        }

        // Admin Queue rings. `alloc_coherent` hands back page-aligned
        // memory, which satisfies `I40E_ADMINQ_DESC_ALIGNMENT`.
        let atq = dma_device
            .alloc_coherent(AQ_RING_BYTES.max(AQ_RING_ALIGN), DomainId::DRIVER_0)
            .map_err(|_| I40eError::NoMemory)?;
        let arq = dma_device
            .alloc_coherent(AQ_RING_BYTES.max(AQ_RING_ALIGN), DomainId::DRIVER_0)
            .map_err(|_| I40eError::NoMemory)?;
        let mut atq_bufs = alloc::vec::Vec::with_capacity(AQ_RING_LEN as usize);
        let mut arq_bufs = alloc::vec::Vec::with_capacity(AQ_RING_LEN as usize);
        for _ in 0..AQ_RING_LEN {
            atq_bufs.push(
                dma_device
                    .alloc_coherent(AQ_BUF_BYTES, DomainId::DRIVER_0)
                    .map_err(|_| I40eError::NoMemory)?,
            );
            arq_bufs.push(
                dma_device
                    .alloc_coherent(AQ_BUF_BYTES, DomainId::DRIVER_0)
                    .map_err(|_| I40eError::NoMemory)?,
            );
        }

        // Zero both rings before firmware can look at them.
        for i in 0..AQ_RING_LEN as usize {
            // SAFETY: `atq` / `arq` are identity-mapped DMA pages of
            // at least `AQ_RING_BYTES`; `i < AQ_RING_LEN`.
            unsafe {
                write_desc(&atq, i, AqDesc::default());
                write_desc(&arq, i, AqDesc::default());
            }
        }

        // The ARQ descriptors are pre-armed with their buffers so
        // firmware has somewhere to put events.
        for (i, buf) in arq_bufs.iter().enumerate() {
            let phys = buf.dma_addr().raw();
            let mut d = AqDesc {
                flags: AQ_FLAG_BUF | AQ_FLAG_LB,
                datalen: AQ_BUF_BYTES as u16,
                ..AqDesc::default()
            };
            set_desc_buf_addr(&mut d, phys);
            // SAFETY: as above.
            unsafe { write_desc(&arq, i, d) };
        }

        // Allocate before publishing any DMA address. Every subsequent failure
        // runs the NIC destructor, which resets before freeing DMA memory.
        // SAFETY: CSR mapping was validated and this caller owns the PF.
        let requested = rss::queue_count(
            narf_scheduler::online_cpu_set().len() as u16,
            last_queue - base_queue + 1,
            unsafe { csr.read32(hmc::REG_GLHMC_LANQMAX) }.min(u16::MAX as u32) as u16,
        )?;
        let interrupts = interrupts::Interrupts::new(cap, device, csr, requested)?;
        let count = interrupts.queue_count();
        // SAFETY: owned, size-validated BAR; no HMC addresses published yet.
        let hmc =
            unsafe { hmc::LanHmc::alloc(&dma_device, &csr, pf_id, count as u32, count as u32)? };
        let mut queues = alloc::vec::Vec::new();
        for q in 0..count {
            queues.push(IrqSafeSpinLock::new(ring::QueuePair::alloc(
                dma_device.clone(),
                q,
            )?));
        }

        let mut nic = Self {
            dma_device,
            csr,
            atq: ManuallyDrop::new(atq),
            atq_bufs: ManuallyDrop::new(atq_bufs),
            arq: ManuallyDrop::new(arq),
            arq_bufs: ManuallyDrop::new(arq_bufs),
            atq_next: IrqSafeSpinLock::new(0),
            atq_busy: AtomicBool::new(false),
            device_id: device.id.device,
            port_num,
            fw: FirmwareVersion::default(),
            mac: [0; 6],
            link_state: AtomicU64::new(0),
            arq_ntc: IrqSafeSpinLock::new(0),
            pf_id,
            base_queue,
            vsi_seid: 0,
            vsi: vsi::VsiParams::default(),
            hmc: ManuallyDrop::new(hmc),
            queues: ManuallyDrop::new(queues),
            mtu: IrqSafeSpinLock::new(mtu::STD_MTU),
            synced: IrqSafeSpinLock::new(rx_mode::Synced::default()),
            rss: rss::RssConfig::default(),
            reset_discarded: 0,
            interrupts: Some(interrupts),
            suspended: AtomicBool::new(false),
        };

        nic.initialize(false)?;
        Ok(nic)
    }

    fn initialize(&mut self, recovering: bool) -> Result<(), I40eError> {
        dma_barrier();
        // SAFETY: ownership of every published buffer is now held by self.
        unsafe {
            self.hmc.publish(&self.csr);
            Self::config_asq_regs(&self.csr, self.atq.dma_addr().raw())?;
            Self::config_arq_regs(&self.csr, self.arq.dma_addr().raw())?;
        }
        self.fw = self.aq_get_version()?;
        // Announce ourselves. Firmware tolerates this failing on some
        // NVM revisions, so a non-OK retval is logged, not fatal.
        let _ = self.aq_send_driver_version();
        // Take the port back from the option ROM. `Esrch` ("bad
        // opcode") is the documented answer on parts whose firmware
        // predates the command; treat only that as benign.
        match self.aq_clear_pxe_mode() {
            Ok(()) | Err(I40eError::AdminQueueError(AqError::Esrch)) => {}
            Err(e) => return Err(e),
        }
        let mac = self.aq_read_mac_address()?;
        if self.mac != [0; 6] && self.mac != mac {
            return Err(I40eError::BadMacAddress);
        }
        self.mac = mac;
        if mac_is_invalid(self.mac) {
            return Err(I40eError::BadMacAddress);
        }

        // Find the PF's main VSI. Firmware built it during device
        // init, so this reads the existing element rather than
        // creating one.
        let switch = self.aq_get_switch_config()?;
        let main_vsi = switch.main_vsi().ok_or(I40eError::NoMainVsi)?;
        self.vsi_seid = main_vsi.seid;
        self.vsi = self.aq_get_vsi_params(main_vsi.seid)?;
        self.aq_keep_vlan_headers()?;
        let caps = self.rss_capabilities()?;
        let available = caps.queue_limit(self.queues.len() as u16)?;
        if recovering && available != self.queues.len() as u16 {
            return Err(I40eError::NoQueuesAllocated);
        }
        self.queues.truncate(available as usize);
        self.aq_configure_queue_map(available)?;
        self.configure_rss(caps)?;

        // The queue set starts at PF-relative queue 0. Refuse an unexpected
        // firmware mapping rather than driving queues owned by another VSI.
        if !self.vsi.is_contiguous() || self.vsi.queue_mapping_0 != 0 {
            return Err(I40eError::UnexpectedVsiQueueMap);
        }

        // Linux lowers the hardware MSS guard before enabling TSO, otherwise
        // valid small-MSS packets trigger malicious-driver detection/reset.
        // SAFETY: this documented global threshold is only lowered to 64 bytes.
        unsafe {
            let mss = self.csr.read32(0x000E_64DC);
            if mss & 0x03FF_0000 > 0x0040_0000 {
                self.csr
                    .write32(0x000E_64DC, (mss & !0x03FF_0000) | 0x0040_0000);
            }
        }

        // Install the queue contexts and start the queues.
        // SAFETY: `self.csr` is this PF's mapped CSR window and the
        // HMC backing page is published.
        unsafe {
            for (index, queue) in self.queues.iter().enumerate() {
                queue.lock().configure(
                    &self.csr,
                    &self.hmc,
                    index as u32,
                    self.pf_id,
                    self.vsi.qs_handle_0,
                )?;
            }
            self.interrupts
                .as_mut()
                .unwrap()
                .enable(self.queues.len() as u16)?;
            for queue in self.queues.iter() {
                queue.lock().enable(&self.csr, self.base_queue)?;
            }
        }

        // Without these the VSI drops everything: a perfect match on
        // our own address, plus broadcast for ARP.
        self.aq_add_default_mac_filters(self.vsi_seid, self.mac)?;
        // They are all the filters after a reset, which also ended every
        // promiscuous mode.
        *self.synced.lock() = rx_mode::Synced::default();

        // Ask the PHY to bring the link up. On an empty SFP+ cage
        // this succeeds and the link still stays down, which is why
        // link state is reported separately from bring-up success.
        let _ = self.aq_set_link_restart_an(true);
        // Seeds the atomic and arms LSE reporting; from here the ARQ
        // pump keeps both current.
        self.refresh_link_status()?;
        if self.irq().failed() {
            return Err(I40eError::DeviceFailed);
        }

        Ok(())
    }

    fn irq(&self) -> &interrupts::Interrupts {
        self.interrupts.as_ref().unwrap()
    }

    /// Whether the datapath is gated for system suspend.
    pub fn suspended(&self) -> bool {
        self.suspended.load(Ordering::Acquire)
    }

    /// Suspend the PF for system suspend (issue #793): mask
    /// interrupts and disable every LAN queue via the `pm` plan,
    /// then gate the datapath. A second suspend is a no-op success.
    /// After it the PCI layer may put the function into D3.
    pub fn suspend(&self) -> Result<(), I40eError> {
        if self.suspended.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let bank = pm::MmioBank::new(&self.csr);
        let queues: alloc::vec::Vec<u16> = (0..self.queues.len() as u16).collect();
        pm::suspend_plan(&bank, self.base_queue, &queues);
        Ok(())
    }

    /// Whether D3 took the registers of the PF away, the Admin Queue with
    /// them, and the HMC contexts and the VSI.
    fn lost_state(&self) -> bool {
        // SAFETY: owned BAR0; the offset was checked at probe.
        unsafe { self.csr.read32(REG_PF_ATQBAL) != self.atq.dma_addr().raw() as u32 }
    }

    /// Resume a suspended PF (issue #793): re-enable every LAN
    /// queue and re-arm interrupts via the `pm` plan, then open the
    /// datapath gate. Resuming a running PF is a no-op success. A PF
    /// that lost its registers in D3 goes to the recovery pump, which
    /// resets and rebuilds it as Linux's resume does every time. A
    /// queue whose `QENA_STAT` never follows the request, or a PF
    /// whose cause register reports a fatal condition, fails the PF
    /// into the recovery pump (Linux rebuilds on resume,
    /// `i40e_reset_and_rebuild`) and reports the failure: the
    /// rebuild re-enables the queues and clears the gate
    /// (`recover`). Left merely suspended, nothing would ever
    /// reopen it once the interface's own gate opened.
    pub fn resume(&self) -> Result<(), I40eError> {
        if !self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        if self.irq().failed() {
            return Err(I40eError::DeviceFailed);
        }
        if self.lost_state() {
            self.irq().fail();
            return Ok(());
        }
        let bank = pm::MmioBank::new(&self.csr);
        let queues: alloc::vec::Vec<u16> = (0..self.queues.len() as u16).collect();
        if let Err(e) = pm::resume_plan(&bank, self.base_queue, &queues) {
            self.irq().fail();
            return Err(match e {
                "tx queue enable timeout" => I40eError::TxQueueEnableTimeout,
                "rx queue enable timeout" => I40eError::RxQueueEnableTimeout,
                _ => I40eError::DeviceFailed,
            });
        }
        self.suspended.store(false, Ordering::Release);
        Ok(())
    }

    /// Submit with negotiated metadata. Success means the ring owns a DMA copy;
    /// completion is asynchronous. A full ring leaves the caller's bytes intact.
    pub fn transmit_with_meta(
        &self,
        frame: &[u8],
        meta: narf_net::TxMeta,
        index: usize,
    ) -> Result<(), I40eError> {
        if self.irq().failed() || self.suspended.load(Ordering::Acquire) {
            return Err(I40eError::DeviceFailed);
        }
        let result = {
            let mut queue = self.queues[index].lock();
            // SAFETY: this PF owns the configured queue and its DMA buffers.
            unsafe { queue.submit(&self.csr, frame, meta, *self.mtu.lock()) }
        };
        if result == Err(I40eError::InvalidTxHead) {
            self.irq().fail();
        }
        result
    }

    /// Zero-copy counterpart to [`Self::transmit_with_meta`] (P-F): submit a
    /// frame already resident in an owned `DmaBuffer` at `buffer[offset..][..len]`
    /// with no copy. On ring-full / pre-DMA error the buffer is returned in the
    /// `Err` so the caller can retry without losing it.
    pub fn transmit_frame(
        &self,
        buffer: DmaBuffer,
        offset: usize,
        len: usize,
        meta: narf_net::TxMeta,
        index: usize,
    ) -> Result<(), (I40eError, DmaBuffer)> {
        if self.irq().failed() || self.suspended.load(Ordering::Acquire) {
            return Err((I40eError::DeviceFailed, buffer));
        }
        let result = {
            let mut queue = self.queues[index].lock();
            // SAFETY: this PF owns the configured queue and its DMA buffers.
            unsafe { queue.submit_frame(&self.csr, buffer, offset, len, meta, *self.mtu.lock()) }
        };
        if matches!(result, Err((I40eError::InvalidTxHead, _))) {
            self.irq().fail();
        }
        result
    }

    /// Submit one plain frame on queue 0 without waiting for completion.
    pub fn transmit(&self, frame: &[u8]) -> Result<(), I40eError> {
        self.transmit_with_meta(
            frame,
            narf_net::TxMeta::plain(),
            self.rss.tx_queue(frame, self.queues.len()),
        )
    }

    /// Change the MTU (issue #802). Validates via the pure policy
    /// module first (EINVAL 22 outside 68..=9706), no-ops when the
    /// MTU is unchanged, otherwise restarts every queue pair around
    /// the new RX context `rxmax` — stop, clear the rings, rewrite
    /// the contexts, enable (`QueuePair::restart_with_rx_frame`,
    /// Linux `i40e_change_mtu` → `i40e_vsi_reinit_locked`) — and then
    /// stores the new MTU. The RX/TX pools are fixed at the
    /// max-frame size, so no reallocation is needed; packets still
    /// queued for TX are dropped, as in Linux's down/up. A queue
    /// that does not stop or restart leaves its pair in an unknown
    /// state, so that fails the PF into the recovery pump (which
    /// rebuilds every queue and keeps the stored per-queue limit)
    /// and returns EIO; the stored MTU is untouched on any failure,
    /// so the next `set_mtu` retries the whole program.
    pub fn set_mtu(&self, mtu: u32) -> Result<(), i32> {
        let program = mtu::mtu_transition(mtu).map_err(|e| e.0)?;
        if program.mtu == *self.mtu.lock() {
            return Ok(());
        }
        for (index, queue) in self.queues.iter().enumerate() {
            let mut pair = queue.lock();
            // SAFETY: `self.csr` is this PF's mapped CSR window, the
            // HMC backing page is published, and these are the
            // arguments bring-up's configure/enable sequence used.
            let restarted = unsafe {
                pair.restart_with_rx_frame(
                    &self.csr,
                    &self.hmc,
                    index as u32,
                    self.pf_id,
                    self.vsi.qs_handle_0,
                    self.base_queue,
                    program.rx_frame as u16,
                )
            };
            if let Err(e) = restarted {
                drop(pair);
                self.irq().fail();
                return Err(match e {
                    I40eError::BadQueueIndex => 22, // EINVAL
                    _ => 5,                         // EIO
                });
            }
        }
        *self.mtu.lock() = program.mtu;
        Ok(())
    }

    /// Pop one received frame from queue 0, if any.
    pub fn receive(&self) -> Option<alloc::vec::Vec<u8>> {
        if self.irq().failed() || self.suspended.load(Ordering::Acquire) {
            return None;
        }
        let mut q = self.queues[0].lock();
        // SAFETY: as above.
        unsafe { q.receive(&self.csr) }
    }

    /// `i40e_pf_reset`: wait out any global reset, wait for the NVM
    /// to report ready, then pulse `PFGEN_CTRL.PFSWR`.
    ///
    /// # Safety
    /// `csr` must be this PF's mapped BAR0 and cover every offset
    /// touched here.
    unsafe fn pf_reset(csr: &MmioRegion) -> Result<(), I40eError> {
        // Linux derives the budget from `GRSTDEL`: `GRSTDEL * 20`
        // polls of `GLGEN_RSTAT`, 100 ms apart. See
        // `global_reset_budget_ms`.
        // SAFETY: caller-asserted mapped CSR window.
        let grstdel = unsafe { csr.read32(REG_GLGEN_RSTCTL) } & GLGEN_RSTCTL_GRSTDEL_MASK;
        let global_budget_ms = global_reset_budget_ms(grstdel);

        let global_idle = narf_scheduler::responsive_spin_until(
            // SAFETY: same.
            || unsafe { csr.read32(REG_GLGEN_RSTAT) } & GLGEN_RSTAT_DEVSTATE_MASK == 0,
            narf_time::Deadline::after_ms(global_budget_ms),
        );
        if !global_idle {
            return Err(I40eError::GlobalResetTimeout);
        }

        let nvm_ready = narf_scheduler::responsive_spin_until(
            // SAFETY: same.
            || unsafe { csr.read32(REG_GLNVM_ULD) } & GLNVM_ULD_READY == GLNVM_ULD_READY,
            narf_time::Deadline::after_ms(NVM_READY_MAX_MS),
        );
        if !nvm_ready {
            return Err(I40eError::NvmNotReady);
        }

        // SAFETY: same.
        let ctrl = unsafe { csr.read32(REG_PFGEN_CTRL) };
        // SAFETY: same; `PFGEN_CTRL` is a writable control register.
        unsafe { csr.write32(REG_PFGEN_CTRL, ctrl | PFGEN_CTRL_PFSWR) };
        dma_barrier();

        let cleared = narf_scheduler::responsive_spin_until(
            || {
                // SAFETY: same.
                let c = unsafe { csr.read32(REG_PFGEN_CTRL) };
                // Reset is a DMA lifetime boundary. A global reset starting
                // underneath us is not completion: wait for both domains idle.
                // SAFETY: same mapped CSR window.
                let rstat = unsafe { csr.read32(REG_GLGEN_RSTAT) };
                // SAFETY: same CSR window; reset must finish NVM loading too.
                let nvm = unsafe { csr.read32(REG_GLNVM_ULD) };
                c & PFGEN_CTRL_PFSWR == 0
                    && rstat & GLGEN_RSTAT_DEVSTATE_MASK == 0
                    && nvm & GLNVM_ULD_READY == GLNVM_ULD_READY
            },
            narf_time::Deadline::after_ms(PF_RESET_MAX_MS),
        );
        if !cleared {
            return Err(I40eError::PfResetTimeout);
        }
        Ok(())
    }

    /// `i40e_config_asq_regs`.
    ///
    /// # Safety
    /// `csr` must be this PF's mapped BAR0; `ring_phys` must be the
    /// 4 KiB-aligned physical base of an `AQ_RING_LEN`-entry ring.
    unsafe fn config_asq_regs(csr: &MmioRegion, ring_phys: u64) -> Result<(), I40eError> {
        // SAFETY: caller-asserted.
        unsafe {
            csr.write32(REG_PF_ATQH, 0);
            csr.write32(REG_PF_ATQT, 0);
            csr.write32(REG_PF_ATQLEN, AQ_RING_LEN as u32 | AQLEN_ENABLE);
            csr.write32(REG_PF_ATQBAL, ring_phys as u32);
            csr.write32(REG_PF_ATQBAH, (ring_phys >> 32) as u32);
        }
        dma_barrier();
        // Read one register back: if the low base doesn't stick, the
        // CSR window isn't really ours.
        // SAFETY: same.
        if unsafe { csr.read32(REG_PF_ATQBAL) } != ring_phys as u32 {
            return Err(I40eError::AdminQueueConfig);
        }
        Ok(())
    }

    /// `i40e_config_arq_regs`. Unlike the ATQ, the tail is advanced
    /// to the last slot so firmware sees every pre-armed buffer.
    ///
    /// # Safety
    /// As [`Self::config_asq_regs`].
    unsafe fn config_arq_regs(csr: &MmioRegion, ring_phys: u64) -> Result<(), I40eError> {
        // SAFETY: caller-asserted.
        unsafe {
            csr.write32(REG_PF_ARQH, 0);
            csr.write32(REG_PF_ARQT, 0);
            csr.write32(REG_PF_ARQLEN, AQ_RING_LEN as u32 | AQLEN_ENABLE);
            csr.write32(REG_PF_ARQBAL, ring_phys as u32);
            csr.write32(REG_PF_ARQBAH, (ring_phys >> 32) as u32);
            csr.write32(REG_PF_ARQT, (AQ_RING_LEN - 1) as u32);
        }
        dma_barrier();
        // SAFETY: same.
        if unsafe { csr.read32(REG_PF_ARQBAL) } != ring_phys as u32 {
            return Err(I40eError::AdminQueueConfig);
        }
        Ok(())
    }

    /// Post one descriptor on the ATQ and wait for firmware to write
    /// it back. `buf_in` is copied into the slot's data buffer before
    /// the doorbell when the command carries data outbound.
    ///
    /// Returns an owned response buffer and descriptor. Copying under the
    /// transaction gate prevents slot reuse racing a preempted decoder.
    fn aq_send(
        &self,
        opcode: AqOpcode,
        params: [u8; 16],
        buf_in: Option<&[u8]>,
        buf_len: u16,
    ) -> Result<(alloc::vec::Vec<u8>, AqDesc), I40eError> {
        let (bytes, wb) = self.aq_exchange(opcode, params, buf_in, buf_len)?;
        let rc = AqError::from_retval(wb.retval);
        if !rc.is_ok() {
            return Err(I40eError::AdminQueueError(rc));
        }
        Ok((bytes, wb))
    }

    /// [`Self::aq_send`] that leaves the firmware's `retval` to the caller.
    fn aq_exchange(
        &self,
        opcode: AqOpcode,
        params: [u8; 16],
        buf_in: Option<&[u8]>,
        buf_len: u16,
    ) -> Result<(alloc::vec::Vec<u8>, AqDesc), I40eError> {
        let mut transaction = self.aq_transaction()?;
        // The lock is held for the *whole* transaction — slot claim,
        // descriptor write, doorbell, and the wait for DD — not just
        // the slot claim. Two overlapping commands would each publish
        // their own `slot + 1` as the tail, and the later writer can
        // move the tail backwards past a descriptor firmware has not
        // fetched yet. That was latent while every AQ command came
        // from the single-threaded bring-up path; the ARQ pump now
        // issues `get_link_status` at arbitrary times, so it is real.
        //
        // Holding an `IrqSafeSpinLock` across the spin is sound here:
        // `responsive_spin_until` is a pure spin loop that never
        // parks, which is the `block_on_spin` case AGENTS.md allows.
        let mut slot_g = self.atq_next.lock();
        let slot = *slot_g as usize;
        *slot_g = (*slot_g + 1) % AQ_RING_LEN;

        let mut desc = AqDesc {
            flags: AQ_FLAG_SI,
            opcode: opcode as u16,
            datalen: 0,
            retval: 0,
            cookie_high: 0,
            cookie_low: 0,
            params,
        };

        if buf_len > 0 {
            let phys = self.atq_bufs[slot].dma_addr().raw();
            desc.flags |= AQ_FLAG_BUF;
            if buf_len > AQ_LARGE_BUF {
                desc.flags |= AQ_FLAG_LB;
            }
            desc.datalen = buf_len;
            if let Some(src) = buf_in {
                desc.flags |= AQ_FLAG_RD;
                let n = src.len().min(AQ_BUF_BYTES);
                for (i, b) in src.iter().take(n).enumerate() {
                    // SAFETY: `atq_bufs[slot]` is an identity-mapped
                    // `AQ_BUF_BYTES` DMA buffer and `i < n <= AQ_BUF_BYTES`.
                    unsafe {
                        core::ptr::write_volatile(
                            self.atq_bufs[slot].cpu_mut_ptr_at::<u8>(i as u64),
                            *b,
                        )
                    };
                }
            }
            set_desc_buf_addr(&mut desc, phys);
        }

        // SAFETY: `self.atq` is this PF's identity-mapped ring of
        // `AQ_RING_LEN` descriptors and `slot < AQ_RING_LEN`.
        unsafe { write_desc(&self.atq, slot, desc) };
        dma_barrier();

        // Doorbell: tail = the slot after the one we just filled.
        let tail = ((slot + 1) % AQ_RING_LEN as usize) as u32;
        // SAFETY: `self.csr` is this PF's mapped CSR window.
        unsafe { self.csr.write32(REG_PF_ATQT, tail) };
        dma_barrier();

        let done = narf_scheduler::responsive_spin_until(
            || {
                // SAFETY: as above — a volatile read of a descriptor
                // firmware writes back in place.
                let d = unsafe { read_desc(&self.atq, slot) };
                d.flags & AQ_FLAG_DD != 0
            },
            narf_time::Deadline::after_ms(AQ_CMD_TIMEOUT_MS),
        );
        if !done {
            return Err(I40eError::AdminQueueTimeout);
        }

        dma_barrier();
        // SAFETY: serialized AQ transaction still owns this descriptor.
        let wb = unsafe { read_desc(&self.atq, slot) };
        transaction.complete = true;
        drop(slot_g);
        // `i40e_asq_send_command` copies the whole buffer back. Here an answer
        // to a question ends where the firmware says; a buffer that was sent
        // keeps what the firmware did not write over.
        let len = if buf_in.is_some() {
            buf_len
        } else {
            buf_len.min(wb.datalen)
        };
        let bytes = self.atq_buf_bytes(slot, len.into());
        Ok((bytes, wb))
    }

    fn aq_transaction(&self) -> Result<AqTransaction<'_>, I40eError> {
        if self.irq().failed() {
            return Err(I40eError::DeviceFailed);
        }
        self.atq_busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| I40eError::AdminQueueBusy)?;
        Ok(AqTransaction {
            nic: self,
            complete: false,
        })
    }

    /// Runtime link refresh uses IRQ completion with a timer fallback. No
    /// IRQ-disabling lock spans an await, and cancellation poisons the PF.
    async fn refresh_link_async(&self) -> Result<LinkStatus, I40eError> {
        let mut transaction = self.aq_transaction()?;
        let deadline = narf_time::Deadline::after_ms(AQ_CMD_TIMEOUT_MS);
        let mut params = [0u8; 16];
        params[0] = AQ_LSE_ENABLE;
        let slot = {
            let mut next = self.atq_next.lock();
            let slot = *next as usize;
            *next = (*next + 1) % AQ_RING_LEN;
            // SAFETY: serialized transaction owns this AQ slot. SI is clear,
            // requesting completion notification on the admin vector.
            unsafe {
                write_desc(
                    &self.atq,
                    slot,
                    AqDesc {
                        opcode: AqOpcode::GetLinkStatus as u16,
                        params,
                        ..AqDesc::default()
                    },
                );
                dma_barrier();
                self.csr.write32(REG_PF_ATQT, *next as u32);
            }
            slot
        };
        loop {
            let activity = narf_interrupts::wait::wait_for_irq_until(
                self.irq().admin_vector(),
                narf_time::Deadline::after_ms(10),
            );
            if self.irq().failed() {
                return Err(I40eError::DeviceFailed);
            }
            // SAFETY: the live transaction owns slot through completion.
            let wb = unsafe { read_desc(&self.atq, slot) };
            if wb.flags & AQ_FLAG_DD != 0 {
                dma_barrier();
                // SAFETY: slot remains owned; re-read response fields after
                // acquiring device writeback.
                let wb = unsafe { read_desc(&self.atq, slot) };
                transaction.complete = true;
                let error = AqError::from_retval(wb.retval);
                if !error.is_ok() {
                    return Err(I40eError::AdminQueueError(error));
                }
                let link = LinkStatus::parse(&wb.params);
                self.link_state.store(link.encode(), Ordering::Release);
                return Ok(link);
            }
            if deadline.expired() {
                return Err(I40eError::AdminQueueTimeout);
            }
            self.irq().rearm_admin();
            let _ = activity.await;
        }
    }

    /// Copy `len` bytes out of the ATQ slot's data buffer — where
    /// firmware leaves an indirect command's response.
    fn atq_buf_bytes(&self, slot: usize, len: usize) -> alloc::vec::Vec<u8> {
        let n = len.min(AQ_BUF_BYTES);
        let mut out = alloc::vec::Vec::with_capacity(n);
        for i in 0..n {
            // SAFETY: `atq_bufs[slot]` is an identity-mapped
            // `AQ_BUF_BYTES` DMA buffer and `i < n <= AQ_BUF_BYTES`.
            out.push(unsafe {
                core::ptr::read_volatile(self.atq_bufs[slot].cpu_ptr_at::<u8>(i as u64))
            });
        }
        out
    }

    /// `get_version` (0x0001) — direct, response lands in `params`.
    pub fn aq_get_version(&self) -> Result<FirmwareVersion, I40eError> {
        let (_slot, wb) = self.aq_send(AqOpcode::GetVersion, [0; 16], None, 0)?;
        Ok(FirmwareVersion::parse(&wb.params))
    }

    /// `driver_version` (0x0002) — indirect; the version string goes
    /// in the data buffer, the numeric quad in `params`.
    pub fn aq_send_driver_version(&self) -> Result<(), I40eError> {
        let mut params = [0u8; 16];
        params[0] = DRIVER_VERSION_MAJOR;
        params[1] = DRIVER_VERSION_MINOR;
        params[2] = DRIVER_VERSION_BUILD;
        params[3] = DRIVER_VERSION_SUBBUILD;
        let name = DRIVER_VERSION_STRING.as_bytes();
        self.aq_send(
            AqOpcode::DriverVersion,
            params,
            Some(name),
            name.len() as u16,
        )?;
        Ok(())
    }

    /// `clear_pxe_mode` (0x0110). `rx_cnt = 2` is what Linux sends.
    pub fn aq_clear_pxe_mode(&self) -> Result<(), I40eError> {
        let mut params = [0u8; 16];
        params[0] = 0x2; // struct i40e_aqc_clear_pxe.rx_cnt
        self.aq_send(AqOpcode::ClearPxeMode, params, None, 0)?;
        Ok(())
    }

    /// `mac_address_read` (0x0107) — indirect. Returns the PF LAN
    /// MAC, which is the address the port transmits from.
    pub fn aq_read_mac_address(&self) -> Result<[u8; 6], I40eError> {
        const RESP_LEN: u16 = 24; // struct i40e_aqc_mac_address_read_data
        let (buf, wb) = self.aq_send(AqOpcode::MacAddressRead, [0; 16], None, RESP_LEN)?;
        let flags = u16::from_le_bytes([wb.params[0], wb.params[1]]);
        if flags & MAC_ADDR_LAN_VALID == 0 {
            return Err(I40eError::BadMacAddress);
        }
        MacAddresses::parse(&buf)
            .map(|m| m.pf_lan)
            .ok_or(I40eError::BadMacAddress)
    }

    /// `mac_address_write` (0x0108) — direct. Writes the command
    /// flags + MAC in the `i40e_aqc_mac_address_write` layout
    /// (see `wol::mac_address_write_params`).
    pub fn aq_mac_address_write(&self, flags: u16, mac: [u8; 6]) -> Result<(), I40eError> {
        let params = wol::mac_address_write_params(flags, mac);
        self.aq_send(AqOpcode::MacAddressWrite, params, None, 0)?;
        Ok(())
    }

    /// `i40e_enable_mc_magic_wake`: program the firmware's
    /// magic-packet wake filters with the two `mac_address_write`
    /// steps (first `LAA_WOL`, then `MC_MAG_EN |
    /// WOL_PRESERVE_ON_PFR | UPDATE_MC_MAG`) against this PF's LAN
    /// MAC. The caller gates this on the `WOL_MC_MAGIC_PKT_WAKE`
    /// capability. Like Linux's `void` function, a failed step is
    /// logged, not returned: a failed first write skips the second.
    pub fn enable_mc_magic_wake(&self) {
        use core::fmt::Write as _;
        let [laa, mc_magic] = wol::mc_magic_wake_steps(self.mac);
        if self.aq_mac_address_write(laa.0, laa.1).is_err() {
            let _ = writeln!(
                narf_console::Writer,
                "  i40e: Failed to update MAC address registers; cannot enable Multicast Magic packet wake up"
            );
            return;
        }
        if self.aq_mac_address_write(mc_magic.0, mc_magic.1).is_err() {
            let _ = writeln!(
                narf_console::Writer,
                "  i40e: Failed to enable Multicast Magic Packet wake up"
            );
        }
    }

    /// Program the PFPM WoL arming words (`i40e_io_suspend`):
    /// `PFPM_APM = APME` and `PFPM_WUFC = MAG` when WoL is
    /// enabled, both 0 otherwise.
    pub fn set_wol_pfpm(&self, wol_en: bool) {
        let (apm, wufc) = wol::suspend_pfpm(wol_en);
        // SAFETY: `self.csr` is this PF's mapped CSR window.
        unsafe {
            self.csr.write32(REG_PFPM_APM, apm);
            self.csr.write32(REG_PFPM_WUFC, wufc);
        }
    }

    /// `get_link_status` (0x0607) — direct.
    pub fn aq_get_link_status(&self) -> Result<LinkStatus, I40eError> {
        let mut params = [0u8; 16];
        // Ask firmware to post link-status events on the ARQ. This is
        // not sticky — firmware disarms reporting after each event,
        // so the ARQ pump re-issues this command on every one.
        params[0] = AQ_LSE_ENABLE;
        let (_slot, wb) = self.aq_send(AqOpcode::GetLinkStatus, params, None, 0)?;
        Ok(LinkStatus::parse(&wb.params))
    }

    /// `get_phy_abilities` (0x0600) — indirect. Reports the PHY
    /// types / speeds firmware supports and, when
    /// `report_qualified_modules` is set, the qualified modules
    /// for this port (`I40E_AQ_PHY_REPORT_QUALIFIED_MODULES` in
    /// param0). The 0x218-byte response fits one ATQ slot buffer
    /// (`AQ_BUF_BYTES` is 4096). No in-tree caller yet: capability
    /// interrogation is for the ethtool / module-state path, not
    /// for probe — this issue only wires the opcode and the
    /// decode, with fixture coverage.
    pub fn aq_get_phy_abilities(
        &self,
        report_qualified_modules: bool,
    ) -> Result<PhyAbilities, I40eError> {
        let mut params = [0u8; 16];
        let flags = if report_qualified_modules {
            AQ_PHY_REPORT_QUALIFIED_MODULES
        } else {
            0
        };
        params[0..2].copy_from_slice(&flags.to_le_bytes());
        let (buf, _wb) = self.aq_send(
            AqOpcode::GetPhyAbilities,
            params,
            None,
            PHY_ABILITIES_RESP_LEN,
        )?;
        PhyAbilities::parse(&buf).ok_or(I40eError::BadPhyAbilities)
    }

    /// `set_phy_config` (0x0601) — direct. Programs the PHY type
    /// bitmap / link speed / abilities from [`PhyConfig`]. No
    /// in-tree caller yet (see [`PhyConfig`]): programming the PHY
    /// changes live link state and belongs to a control-plane
    /// owner, not to probe.
    pub fn aq_set_phy_config(&self, config: &PhyConfig) -> Result<(), I40eError> {
        self.aq_send(AqOpcode::SetPhyConfig, config.encode(), None, 0)?;
        Ok(())
    }

    /// `queue_shutdown` (0x0003) — tell firmware the driver is going
    /// away, so it can stop posting ARQ events into rings we are
    /// about to free.
    pub fn aq_queue_shutdown(&self) -> Result<(), I40eError> {
        let mut params = [0u8; 16];
        params[0] = 0x1; // I40E_AQ_DRIVER_UNLOADING
        self.aq_send(AqOpcode::QueueShutdown, params, None, 0)?;
        Ok(())
    }

    /// Last known link state.
    pub fn link_status(&self) -> LinkStatus {
        LinkStatus::decode(self.link_state.load(Ordering::Acquire))
    }

    /// Ask firmware for the current link state, publish it, and re-arm
    /// link-status event reporting.
    ///
    /// Synchronous control-plane helper; the runtime ARQ pump uses the
    /// asynchronous transaction path instead.
    pub fn refresh_link_status(&self) -> Result<LinkStatus, I40eError> {
        let s = self.aq_get_link_status()?;
        self.link_state.store(s.encode(), Ordering::Release);
        Ok(s)
    }

    /// `true` when the link is currently up.
    pub fn link_up(&self) -> bool {
        !self.irq().failed() && self.link_status().link_up
    }

    /// Pop one Admin Receive Queue event, if firmware has posted one.
    ///
    /// Mirrors `i40e_clean_arq_element`: compare the firmware-advanced
    /// head against our cursor, take the descriptor, re-arm it against
    /// the same buffer, and publish the cleaned index as the new tail.
    pub fn poll_arq_event(&self) -> Option<AqDesc> {
        let mut ntc_g = self.arq_ntc.lock();
        let ntc = *ntc_g;
        // SAFETY: `self.csr` is this PF's mapped CSR window.
        let ntu = (unsafe { self.csr.read32(REG_PF_ARQH) } & ARQH_MASK) as u16;
        if ntu == ntc || ntu >= AQ_RING_LEN {
            return None;
        }

        dma_barrier();
        // SAFETY: `self.arq` is this PF's identity-mapped ARQ ring and
        // `ntc < AQ_RING_LEN`.
        let event = unsafe { read_desc(&self.arq, ntc as usize) };

        // Firmware overwrote `datalen` and the buffer address with the
        // event's, so the descriptor has to be rebuilt against the
        // slot's own buffer before it is handed back.
        let phys = self.arq_bufs[ntc as usize].dma_addr().raw();
        let mut rearmed = AqDesc {
            flags: AQ_FLAG_BUF | AQ_FLAG_LB,
            datalen: AQ_BUF_BYTES as u16,
            ..AqDesc::default()
        };
        set_desc_buf_addr(&mut rearmed, phys);
        // SAFETY: as above.
        unsafe { write_desc(&self.arq, ntc as usize, rearmed) };
        dma_barrier();

        // The tail is the last descriptor handed back, so it is the
        // one just cleaned — not the next one.
        // SAFETY: `self.csr` is this PF's mapped CSR window.
        unsafe { self.csr.write32(REG_PF_ARQT, ntc as u32) };
        dma_barrier();

        *ntc_g = (ntc + 1) % AQ_RING_LEN;
        Some(event)
    }

    /// Copy `len` bytes out of ARQ slot `slot`'s data buffer.
    pub fn arq_buf_bytes(&self, slot: usize, len: usize) -> alloc::vec::Vec<u8> {
        let n = len.min(AQ_BUF_BYTES);
        let mut out = alloc::vec::Vec::with_capacity(n);
        for i in 0..n {
            // SAFETY: `arq_bufs[slot]` is an identity-mapped
            // `AQ_BUF_BYTES` DMA buffer and `i < n <= AQ_BUF_BYTES`.
            out.push(unsafe {
                core::ptr::read_volatile(self.arq_bufs[slot].cpu_ptr_at::<u8>(i as u64))
            });
        }
        out
    }

    /// The port's LAN MAC.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }
}

/// Driver version reported to firmware via `driver_version`. Bumping
/// this is cosmetic — firmware only logs it.
pub const DRIVER_VERSION_MAJOR: u8 = 0;
pub const DRIVER_VERSION_MINOR: u8 = 1;
pub const DRIVER_VERSION_BUILD: u8 = 0;
pub const DRIVER_VERSION_SUBBUILD: u8 = 0;
/// Version string firmware stores alongside the numeric quad.
pub const DRIVER_VERSION_STRING: &str = "narf-i40e";

/// Write descriptor `i` of `ring`.
///
/// # Safety
/// `ring` must be an identity-mapped DMA region of at least
/// `AQ_RING_BYTES`, and `i` must be less than `AQ_RING_LEN`.
unsafe fn write_desc(ring: &DmaBuffer, i: usize, d: AqDesc) {
    let off = (i * core::mem::size_of::<AqDesc>()) as u64;
    // SAFETY: caller-asserted bounds; `AqDesc` is `repr(C)` POD.
    unsafe { core::ptr::write_volatile(ring.cpu_mut_ptr_at::<AqDesc>(off), d) };
}

/// Read descriptor `i` of `ring`.
///
/// # Safety
/// As [`write_desc`].
unsafe fn read_desc(ring: &DmaBuffer, i: usize) -> AqDesc {
    let off = (i * core::mem::size_of::<AqDesc>()) as u64;
    // SAFETY: caller-asserted bounds; `AqDesc` is `repr(C)` POD.
    unsafe { core::ptr::read_volatile(ring.cpu_ptr_at::<AqDesc>(off)) }
}

/// Stamp an indirect command's buffer address into the last eight
/// bytes of `params` (`addr_high` then `addr_low`, both LE).
pub fn set_desc_buf_addr(d: &mut AqDesc, phys: u64) {
    let hi = ((phys >> 32) as u32).to_le_bytes();
    let lo = (phys as u32).to_le_bytes();
    d.params[8..12].copy_from_slice(&hi);
    d.params[12..16].copy_from_slice(&lo);
}

/// Read back the buffer address an indirect descriptor carries.
pub fn desc_buf_addr(d: &AqDesc) -> u64 {
    let hi = u32::from_le_bytes([d.params[8], d.params[9], d.params[10], d.params[11]]);
    let lo = u32::from_le_bytes([d.params[12], d.params[13], d.params[14], d.params[15]]);
    ((hi as u64) << 32) | lo as u64
}

// ── Driver-match registration ───────────────────────────────────────

/// Every probed PF. The X710 on the MS-03 is dual-port, so unlike
/// the single-controller drivers this keeps a list.
static CONTROLLERS: IrqSafeSpinLock<alloc::vec::Vec<Arc<I40eNic>>> =
    IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// SendCtxFn registered with `narf_net::iface` at probe time; the
/// cookie is the PF's index in `CONTROLLERS`. The `Arc` is cloned out
/// of the lock before transmitting (same reasoning as e1000's send
/// path), and the stable-interface NIC leases its current hardware
/// generation inside `transmit_with_meta`.
fn i40e_send_frame(cookie: u64, frame: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
    let nic = CONTROLLERS.lock().get(cookie as usize).cloned().ok_or(())?;
    nic.transmit_with_meta(frame, meta).map_err(|_| ())
}

/// Owned-frame send hook: carries `tx_timing()`'s timestamp
/// cookie. Reserves the TXTIME register before the frame
/// leaves; success marks the request in-progress until
/// `take_timestamp` delivers (or times out) the stamp.
fn i40e_send_frame_owned(
    cookie: u64,
    frame: narf_net::Frame,
    meta: narf_net::TxMeta,
) -> Result<(), ()> {
    let nic = CONTROLLERS.lock().get(cookie as usize).cloned().ok_or(())?;
    let stamp_cookie = frame.tx_timing().timestamp_cookie;
    let tstamp = frame.tx_tstamp().cloned();
    let reserved = stamp_cookie.is_some_and(|c| nic.ptp_reserve_tx(c));
    let result = nic
        .transmit_with_meta(frame.payload(), meta)
        .map_err(|_| ());
    match (&result, stamp_cookie) {
        (Ok(()), Some(_)) if reserved => {
            if let Some(tstamp) = tstamp {
                tstamp.set_in_progress();
                tstamp.keep();
                tstamp.skb_tx_timestamp();
            }
        }
        (Err(()), Some(c)) if reserved => nic.ptp_unreserve_tx(c),
        _ => {}
    }
    result
}

/// PHC registration adapter (#4076): weak, so the registry
/// never keeps a PF alive.
#[derive(Debug)]
struct I40ePhcDevice(alloc::sync::Weak<I40eNic>);

impl narf_time::phc::HardwareClock for I40ePhcDevice {
    fn read_ns(&self) -> Result<u64, i32> {
        self.0.upgrade().ok_or(19)?.clock_read_ns()
    }
    fn set_ns(&self, ns: u64) -> Result<(), i32> {
        self.0.upgrade().ok_or(19)?.clock_set_ns(ns)
    }
    fn adjust(&self, delta_ns: i64, ppb: i32) -> Result<(), i32> {
        self.0.upgrade().ok_or(19)?.clock_adjust(delta_ns, ppb)
    }
    fn max_adjust_ppb(&self) -> u32 {
        ptp::MAX_PPB
    }
    fn frequency_ppb(&self) -> i32 {
        self.0.upgrade().map_or(0, |c| c.ptp_ppb())
    }
}

/// Probe entry — installed via `bus::register_pci_driver`.
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    if device.id.vendor != I40E_VENDOR || !is_supported_device(device.id.device) {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE
            | narf_bus::pci::cmd::BUS_MASTER
            | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;

    // SAFETY: probe owns the device's cfg space + BARs for the
    // duration of this call.
    let nic = match unsafe { Hardware::bring_up(&device, &cap) } {
        Ok(n) => n,
        Err(e) => {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  i40e: bring-up failed on {:04x}:{:04x}: {:?}",
                device.id.vendor,
                device.id.device,
                e,
            );
            return Err(narf_bus::ProbeError::BadDevice);
        }
    };

    {
        use core::fmt::Write as _;
        let link = nic.link_status();
        let _ = writeln!(
            narf_console::Writer,
            "  i40e: {} port {} {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} fw={}.{} api={}.{} link={} ({}{})",
            name_for(nic.device_id),
            nic.port_num,
            nic.mac[0],
            nic.mac[1],
            nic.mac[2],
            nic.mac[3],
            nic.mac[4],
            nic.mac[5],
            nic.fw.fw_major,
            nic.fw.fw_minor,
            nic.fw.api_major,
            nic.fw.api_minor,
            if link.link_up { "up" } else { "down" },
            link.speed().label(),
            if link.media_available {
                ""
            } else {
                ", no module"
            },
        );
        let _ = writeln!(
            narf_console::Writer,
            "  i40e: pf={} vsi seid={} qs_handle={} base_q={} {} queue pair(s), HMC {} B @ {:#018x}",
            nic.pf_id,
            nic.vsi_seid,
            nic.vsi.qs_handle_0,
            nic.base_queue,
            nic.queues.len(),
            nic.hmc.l2fpm_size,
            nic.hmc.backing_phys(),
        );
        if !link.lse_enabled {
            // Without event reporting the pump has nothing to drain
            // and link state would only move on a manual refresh.
            let _ = writeln!(
                narf_console::Writer,
                "  i40e: firmware did not arm link-status events; link state will not track \
                 cable changes"
            );
        }
    }

    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from(name_for(device.id.device)),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });

    let wol_board = nic.wol_board();
    // Hand the net stack its ends of the frame rings.
    let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
    let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();
    let nic = Arc::new(I40eNic::new(nic, rx_cons, tx_prod));
    // `i40e_probe`: a port that can wake does so until ethtool says no.
    nic.set_wol_board(wol_board);
    let wake = crate::wake::WakeFunction::new(cap, device);
    wake.set(nic.set_wol(wol::WAKE_MAGIC).is_ok());
    let index = {
        let mut g = CONTROLLERS.lock();
        g.push(nic.clone());
        g.len() - 1
    };

    // Publish to the kernel-side stack (issue #784): a dynamic `eth%d`
    // name + carrier/speed metadata via the shared helper, keyed by
    // the CONTROLLERS index so each PF's send path resolves to its own
    // NIC. The frame-ring registration below stays. Unlike the
    // registry's fixed name table, `iface` naming is unbounded, so
    // every PF publishes — including any beyond the first sixteen.
    let eth_name = crate::publish::publish_netdev_with_context(
        nic.mac,
        index as u64,
        i40e_send_frame,
        runtime::link_sample(nic.link_status()),
    );
    nic.set_ifname(eth_name.clone());
    // MTU hook (issue #802): installed once the netdev name exists.
    narf_net::iface::set_device_control(
        &eth_name,
        Arc::new(I40eMtuControl {
            nic: nic.clone(),
            wake: Some(wake),
        }),
    );
    narf_net::iface::set_owned_send_context(&eth_name, index as u64, i40e_send_frame_owned);
    // PTP hardware clock (#4076): start the PRTTSYN counter and
    // register the PHC so /dev/ptpN + ethtool ts_info report it.
    nic.ptp_init();
    let phc = narf_time::phc::register(Arc::new(I40ePhcDevice(Arc::downgrade(&nic))));
    nic.set_phc_index(phc as i32);
    narf_filesystem::devfs_ptp::register();

    // Device-PM registration (#793): system suspend fans out
    // through `I40eNic::suspend` / `I40eNic::resume` via the
    // `DevicePmOps` impl in `runtime.rs`, one entry per PF under
    // its `eth%d` name. The registry is idempotent on name. There
    // is no i40e detach path to withdraw the entry from yet — the
    // CONTROLLERS table is never drained either, so the entry lives
    // as long as the PF does.
    narf_power::device_pm::register_device_pm_ops(nic.ifname(), nic.clone());

    // Every PF is published under its own name. The X710 presents one
    // PF per port and the MS-03 has two, so this is the difference
    // between one usable 10G port and two.
    match interface_name(index) {
        Some(name) => {
            let auth = match narf_net::trusted_net_authority() {
                Some(a) => a.derive().ok(),
                None => None,
            };
            if let Some(auth) = auth {
                let iface = I40eNicIface {
                    name,
                    nic: nic.clone(),
                };
                if let Err(e) = narf_net::registry().register(&auth, iface) {
                    use core::fmt::Write as _;
                    let _ = writeln!(
                        narf_console::Writer,
                        "  i40e: {} not registered with the net stack: {:?}",
                        name,
                        e,
                    );
                }
            }
        }
        None => {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  i40e: more than {} ports probed; this one carries traffic but is not \
                 reachable from the net stack",
                INTERFACE_NAMES.len(),
            );
        }
    }

    runtime::spawn_pumps(nic, rx_prod, tx_cons);
    Ok(())
}

// ── MTU and receive mode control hook ───────────────────────────────

/// LINUX-GAP: the stack does not put every multicast group it listens to on the
/// device's list, so all of them are received.
const ALWAYS_ALL_MULTICAST: bool = !narf_net::iface::STACK_REGISTERS_MC_GROUPS;

/// `DeviceControl` adapter for the stack's MTU switch (issue #802) and
/// receive mode. LINUX-GAP: a new MAC address passes through untouched
/// (`i40e_set_mac`). Installed by `probe` after the netdev is
/// published.
#[derive(Debug)]
pub struct I40eMtuControl {
    nic: Arc<I40eNic>,
    wake: Option<crate::wake::WakeFunction>,
}

impl narf_net::iface::DeviceControl for I40eMtuControl {
    fn configure(&self, config: &narf_net::iface::DeviceConfig) -> Result<(), i32> {
        if let Err(e) = self.nic.set_mtu(config.mtu) {
            // A PF that is being rebuilt takes no MTU, but a receive mode, which
            // `ndo_set_rx_mode` cannot refuse.
            let dev = narf_net::iface::lookup(self.nic.ifname());
            if dev.is_none_or(|dev| dev.mtu != config.mtu) {
                return Err(e);
            }
        }
        self.nic.set_rx_mode(RxMode {
            promiscuous: config.promiscuous,
            all_multicast: config.all_multicast || ALWAYS_ALL_MULTICAST,
            addresses: config.addresses.iter().map(|a| a.addr).collect(),
        });
        Ok(())
    }
    fn unicast_filter(&self) -> bool {
        true
    }
    fn nic(&self) -> Option<&dyn narf_net::nic::NicControl> {
        Some(self)
    }
}

impl narf_net::nic::NicControl for I40eMtuControl {
    /// Linux `i40e_get_wol`.
    fn wol(&self) -> narf_net::nic::Result<narf_net::nic::WolInfo> {
        let (supported, wolopts) = self.nic.get_wol();
        Ok(narf_net::nic::WolInfo {
            supported,
            wolopts,
            sopass: [0; 6],
        })
    }
    /// Linux `i40e_set_wol`.
    fn set_wol(&self, wol: narf_net::nic::WolInfo) -> narf_net::nic::Result<()> {
        self.nic.set_wol(wol.wolopts).map_err(|_| 95)?;
        if let Some(function) = &self.wake {
            function.set(wol.wolopts != 0);
        }
        Ok(())
    }

    /// Linux `i40e_ethtool_get_pauseparam`: pause bits and AN state
    /// from the firmware-reported PHY abilities.
    fn pause_status(&self) -> narf_net::nic::Result<narf_net::nic::Pause> {
        let abilities = self.nic.aq_get_phy_abilities(false).map_err(|_| 5)?;
        let (rx, tx) = abilities.pause();
        Ok(narf_net::nic::Pause {
            autoneg: abilities.abilities & PHY_ENABLE_AN != 0,
            rx,
            tx,
        })
    }

    /// Linux `i40e_ethtool_set_pauseparam` over AQ `set_phy_config`.
    /// Forced pause (autoneg off) has no AQ encoding: -EOPNOTSUPP.
    fn timestamp_info(&self) -> (u32, u32, u32) {
        (0x47, 3, 3)
    }
    fn clock_index(&self) -> i32 {
        self.nic.phc_index()
    }
    fn clock_get(&self) -> narf_net::nic::Result<u64> {
        self.nic.clock_read_ns()
    }
    fn clock_set(&self, ns: u64) -> narf_net::nic::Result<()> {
        self.nic.clock_set_ns(ns)
    }
    fn clock_adjust(&self, delta_ns: i64, ppb: i32) -> narf_net::nic::Result<()> {
        self.nic.clock_adjust(delta_ns, ppb)
    }
    fn timestamp_config(&self) -> narf_net::nic::Result<narf_net::nic::TimestampConfig> {
        Ok(self.nic.ptp_config())
    }
    fn timestamps(&self, config: narf_net::nic::TimestampConfig) -> narf_net::nic::Result<()> {
        self.nic.set_ptp_config(config)
    }
    fn take_timestamp(&self) -> narf_net::nic::Result<Option<narf_net::nic::Timestamp>> {
        Ok(self.nic.ptp_take_timestamp())
    }
    fn set_pauseparam(&self, pause: narf_net::nic::Pause) -> narf_net::nic::Result<()> {
        if !pause.autoneg {
            return Err(95);
        }
        let abilities = self.nic.aq_get_phy_abilities(false).map_err(|_| 5)?;
        self.nic
            .aq_set_phy_config(&abilities.pause_phy_config(pause.rx, pause.tx))
            .map_err(|_| 5)
    }
}

/// One probed PF, as the net stack sees it.
///
/// This owns its `Arc<I40eNic>` rather than looking the controller up
/// by index. That is what makes multiple ports work at all:
/// `Interface::rx_ring` / `tx_ring` return a reference borrowed from
/// `&self`, so an interface with no storage of its own has to hand
/// back a `static` — and every instance would then share one pair of
/// rings, with the second port's frames landing in the first port's
/// queue. Borrowing straight out of the NIC gives each port its own.
#[derive(Debug)]
pub struct I40eNicIface {
    /// This port's name, from [`INTERFACE_NAMES`].
    name: &'static str,
    nic: Arc<I40eNic>,
}

impl I40eNicIface {
    /// The interface name this port registered under.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The controller behind this interface.
    pub fn nic(&self) -> &I40eNic {
        &self.nic
    }
}

impl narf_net::Interface for I40eNicIface {
    fn name(&self) -> &str {
        // The dynamic `eth%d` name once published (issue #784); the
        // per-port frame-ring name before probe gets that far.
        let n = self.nic.ifname();
        if n.is_empty() {
            self.name
        } else {
            n
        }
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.mac
    }
    fn mtu(&self) -> u32 {
        self.nic.mtu()
    }
    fn link_up(&self) -> bool {
        self.nic.link_up()
    }
    fn offloads(&self) -> narf_net::OffloadCapabilities {
        narf_net::OffloadCapabilities {
            tx_checksum: true,
            rx_checksum: true,
            max_tso_bytes: offload::MAX_TSO_BYTES as u32,
            vlan_insert: false,
        }
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.nic.rx_ipc_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.nic.tx_ipc_ring
    }
}

impl crate::HwNic for I40eNicIface {
    fn name(&self) -> &'static str {
        self.name
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.mac
    }
    fn mtu(&self) -> u32 {
        self.nic.mtu()
    }
    fn link_up(&self) -> bool {
        self.nic.link_up()
    }
    fn model(&self) -> crate::NicModel {
        crate::NicModel::IntelI40e
    }
    fn caps(&self) -> crate::NicCaps {
        let offloads = crate::NicCaps::TX_CSUM | crate::NicCaps::RX_CSUM | crate::NicCaps::TSO;
        if self.nic.queue_count() > 1 {
            offloads | crate::NicCaps::RSS
        } else {
            offloads
        }
    }
    fn ring_capacity(&self) -> usize {
        ring::RING_LEN as usize
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        <Self as narf_net::Interface>::rx_ring(self)
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        <Self as narf_net::Interface>::tx_ring(self)
    }
}

/// Register the i40e PCI driver — one match entry per device ID.
pub fn register_pci_driver() {
    for did in SUPPORTED_DEVICE_IDS.iter().copied() {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: name_for(did),
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: I40E_VENDOR,
                device: did,
            },
            probe,
        });
    }
}

/// Number of PFs brought up so far.
pub fn instance_count() -> usize {
    CONTROLLERS.lock().len()
}

/// `true` once at least one PF has been probed.
pub fn is_probed() -> bool {
    !CONTROLLERS.lock().is_empty()
}

/// Run `f` against PF `index`, if it exists.
pub fn with_controller<R>(index: usize, f: impl FnOnce(&I40eNic) -> R) -> Option<R> {
    CONTROLLERS.lock().get(index).map(|a| f(a))
}

#[doc(hidden)]
/// Test-only: drop every probed PF so a smoke can assert end-state.
pub fn __reset_for_test() {
    CONTROLLERS.lock().clear();
}
