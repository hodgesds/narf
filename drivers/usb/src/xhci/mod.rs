// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
//
// Interrupt allocation and placement follow Linux
// drivers/usb/host/xhci-pci.c (xhci_try_enable_msi), at ~/git/linux
// ecd997b0189a.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! xHCI 1.2 USB 3.x host controller driver — clean-room.
//!
//! ## References (public, non-GPL only)
//!
//! - Intel "eXtensible Host Controller Interface for Universal Serial
//!   Bus (xHCI)" Revision 1.2, May 2019. Section references throughout
//!   this file (e.g. `§5.4.5`) point at that spec.
//!   <https://www.intel.com/content/www/us/en/products/docs/io/universal-serial-bus/extensible-host-controler-interface-usb-xhci.html>
//! - "Universal Serial Bus 3.2 Specification" Revision 1.1, June 2022
//!   (USB-IF). Standard device requests + descriptor layouts cited as
//!   `USB 3.2 §9.x`.
//!   <https://www.usb.org/document-library/usb-32-revision-11-june-2022>
//! - "Universal Serial Bus Specification" Revision 2.0 (USB-IF, April
//!   2000). Boot-class device + control-transfer request semantics
//!   shared with xHCI; cited as `USB 2.0 §9.x` where applicable.
//!   <https://www.usb.org/document-library/usb-20-specification>
//! - PCIe Base Specification (PCI-SIG). MSI-X Capability layout
//!   (§6.1) + INTx-emulation contract referenced from the
//!   `try_enable_msix` / `try_install_intx` fallback path.
//!   <https://pcisig.com/specifications/pciexpress/>
//!
//! No GPL/BSD source code (Linux, FreeBSD, NetBSD, U-Boot) consulted
//! at any point during the writing of this driver.
//!
//! ## Targets
//!
//! - QEMU `qemu-xhci` (`1B36:000D`) — used by the smoke harness.
//! - AMD Phoenix family-19h xHCI controllers (`1022:15B9 / 15BA /
//!   15C0 / 15C1`) — the four xHCI host controllers exposed by the
//!   user's Ryzen 7 PRO 8840HS laptop.
//! - PCI class match (`Serial Bus Controller / USB / xHCI` —
//!   `0x0C/0x03/0x30`) as a backstop for any other AMD/Intel xHCI
//!   variant we don't have an explicit VID/DID entry for.
//!
//! ## BAR0 layout (§5.1)
//!
//! ```text
//!   +0x000               Capability Registers (CAPLENGTH bytes)
//!   +CAPLENGTH           Operational Registers + Port Register Set
//!   +RTSOFF              Runtime Registers (interrupters live here)
//!   +DBOFF               Doorbell Registers
//! ```
//!
//! ## Stage-5 cut
//!
//! - Reset + run/stop bring-up (was Stage-4)
//! - Event Ring Segment + ERST + interrupter 0 wired up (`§4.9.4`)
//! - Walk PORTSC and report connected ports (`§5.4.8`)
//! - Drive a USB2 port through reset (`PORTSC.PR`) so an attached
//!   device transitions to Default state (`§4.19.5`)
//! - Issue an `Enable Slot` command on the Command Ring and wait for
//!   the Command Completion Event on the Event Ring (`§4.6.3`).
//!
//! On top of that bring-up: Address Device + descriptor fetch,
//! control / bulk / interrupt transfer rings with retained-TD
//! ownership, Configure Endpoint, the Stop Endpoint + Set TR
//! Dequeue cancellation profile (`bulk_stop`), halted-endpoint
//! recovery via Reset Endpoint (`reset_endpoint`), slot reclamation
//! after Disable Slot (`reclaim_slot`), and full controller
//! recovery with live devices (`recover_controller`).

use core::sync::atomic::{AtomicU64, Ordering};

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use narf_arch::barrier::dma_wmb;
use narf_bus::{
    enable_msix, map_bar, BusAddr, BusDevice, BusDeviceCap, BusKind, DeviceId, MmioRegion,
    MsixTable,
};
use narf_capabilities::{Cap, Write};
use narf_io::{dma_alloc_coherent, DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbVec;

// Spec-aligned submodules. These factor out the register-field decode,
// TRB encode/decode helpers, and PCI-class matching constants so each
// layer of the xHCI specification has a discoverable home. The big
// monolithic implementation in this `mod.rs` still owns the live
// controller state machine — these are pure spec-encode shapes.
mod bulk_owner;
mod bulk_stop;
mod bulk_stop_native;
pub(crate) mod burst;
mod changing;
mod cmd_abort;
mod completion;
mod control_cancel;
#[cfg(feature = "kernel-test")]
#[path = "control_tests.rs"]
mod control_tests;
mod control_wait;
#[cfg(feature = "kernel-test")]
#[path = "demux_tests.rs"]
mod demux_tests;
mod event_wait;
mod irq;
#[cfg(feature = "kernel-test")]
#[path = "isoch_tests.rs"]
mod isoch_tests;
mod l1;
#[cfg(feature = "kernel-test")]
#[path = "recovery_tests.rs"]
mod recovery_tests;
mod release;
#[cfg(feature = "kernel-test")]
#[path = "root_port_tests.rs"]
mod root_port_tests;
#[cfg(feature = "kernel-test")]
#[path = "supervisor_wake_tests.rs"]
mod supervisor_wake_tests;
pub use bulk_owner::{
    Direction as BulkDirection, Token as BulkToken, Token as IsochToken, ISOCH_PIPELINE_DEPTH,
};
pub use control_wait::ControlLimit;
pub(crate) use l1::L1Port;
pub mod cap;
pub mod cmd_ring;
pub mod dcbaa;
pub mod enumerate;
pub mod event_ring;
pub mod ext_caps;
pub mod lpm;
pub mod op;
pub mod probe;
mod quirks;
mod readdress;
pub mod scratchpad;
mod sleep;
pub(crate) use sleep::User;
pub mod slot;
pub mod streams;
mod stuck_ports;
pub mod transfer_ring;

/// QEMU `qemu-xhci`.
pub const QEMU_XHCI_VENDOR: u16 = 0x1B36;
pub const QEMU_XHCI_DEVICE: u16 = 0x000D;

/// AMD Family-19h Phoenix xHCI host controllers. Ryzen 7 PRO
/// 8840HS exposes four of these (15B9 / 15BA / 15C0 / 15C1) on
/// `lspci` — two on the SoC's USB controller block, two on the
/// chipset side. Programming model is stock xHCI 1.1.
/// VIA VL805 (Pi 4 USB xHCI behind the BCM2711 PCIe host).
/// IDs from Linux `pci_ids.h` / `xhci-pci.c`, owned by the
/// bus crate's firmware-load quirk (`narf_bus::vl805`).
pub const VIA_VENDOR: u16 = narf_bus::vl805::PCI_VENDOR_ID_VIA;
pub const VIA_VL805: u16 = narf_bus::vl805::PCI_DEVICE_ID_VIA_VL805;

pub const AMD_VENDOR: u16 = 0x1022;

/// Intel Alder Lake xHCI controllers (census #3828 slice B).
/// PCH USB 3.2 xHCI: Linux `PCI_DEVICE_ID_INTEL_ALDER_LAKE_PCH_XHCI`
/// in `drivers/usb/host/xhci-pci.c` (pci.ids "Alder Lake PCH USB
/// 3.2 xHCI Host Controller"). Thunderbolt 4 / TCSS USB controller:
/// Linux `PCI_DEVICE_ID_INTEL_ALDER_LAKE_XHCI` (pci.ids "Alder
/// Lake-P Thunderbolt 4 USB Controller"). Both are class 0c0330
/// and already bound by the class backstop; the exact matches name
/// them like the AMD entries.
pub const INTEL_VENDOR: u16 = 0x8086;
pub const INTEL_ADL_PCH_XHCI: u16 = 0x51ED;
pub const INTEL_ADL_TCSS_XHCI: u16 = 0x461E;

pub const AMD_PHX_15B9: u16 = 0x15B9;
pub const AMD_PHX_15BA: u16 = 0x15BA;
pub const AMD_PHX_15C0: u16 = 0x15C0;
pub const AMD_PHX_15C1: u16 = 0x15C1;

/// PCI class triple for an xHCI controller. Class 0x0C (Serial
/// Bus), Subclass 0x03 (USB), Prog-IF 0x30 (xHCI). The bus's
/// `MatchKind::Class` only matches the high byte (0x0C), so this
/// catches every USB controller — that's a wider net than we
/// strictly want, but the probe path checks subclass + prog-if
/// before binding.
const PCI_CLASS_SERIAL_BUS: u8 = 0x0C;
const PCI_SUBCLASS_USB: u8 = 0x03;
const PCI_PROGIF_XHCI: u8 = 0x30;

// Capability-register offsets (relative to BAR0 + 0).
const CAP_CAPLENGTH: u64 = 0x00; // u8
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const CAP_HCIVERSION: u64 = 0x02; // u16
const CAP_HCSPARAMS1: u64 = 0x04; // u32: bits[7:0]=MaxSlots, [18:8]=MaxIntrs, [31:24]=MaxPorts
const CAP_HCSPARAMS3: u64 = 0x0C; // u32: bits[7:0]=U1 exit latency, [31:16]=U2
const CAP_HCCPARAMS1: u64 = 0x10; // u32
const CAP_DBOFF: u64 = 0x14; // u32
const CAP_RTSOFF: u64 = 0x18; // u32

// Operational-register offsets (relative to BAR0 + CAPLENGTH).
const OP_USBCMD: u64 = 0x00; // u32
const OP_USBSTS: u64 = 0x04; // u32
const OP_PAGESIZE: u64 = 0x08; // u32
const OP_CRCR: u64 = 0x18; // u64
const OP_DCBAAP: u64 = 0x30; // u64
const OP_CONFIG: u64 = 0x38; // u32

// CRCR bits (xHCI 1.2 §5.4.5).
const CRCR_RCS: u32 = 1 << 0; // Ring Cycle State
const CRCR_CA: u32 = 1 << 2; // Command Abort
const CRCR_CRR: u32 = 1 << 3; // Command Ring Running (RO)

/// Port Register Set base (relative to operational base, §5.4.8).
/// Each port is a 16-byte block: PORTSC / PORTPMSC / PORTLI / PORTHLPMC.
const OP_PORTSC_BASE: u64 = 0x400;
const PORT_REGS_STRIDE: u64 = 0x10;

// USBCMD bits.
const USBCMD_RS: u32 = 1 << 0; // Run/Stop
const USBCMD_HCRST: u32 = 1 << 1; // Host Controller Reset
const USBCMD_INTE: u32 = 1 << 2; // Interrupter Enable

// USBSTS bits.
const USBSTS_HCH: u32 = 1 << 0; // Host Controller Halted
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const USBSTS_HSE: u32 = 1 << 2; // Host System Error (RW1C — fatal: PCIe / mem fault)
const USBSTS_EINT: u32 = 1 << 3; // Event Interrupt (w1c)
const USBSTS_HCE: u32 = 1 << 12; // Host Controller Error (internal HC fault)
const USBSTS_CNR: u32 = 1 << 11; // Controller Not Ready

// PORTSC bits (§5.4.8).
const PORTSC_CCS: u32 = 1 << 0; // Current Connect Status (RO)
pub(crate) const PORTSC_PED: u32 = 1 << 1; // Port Enabled / Disabled (RW1C)
/// PORTSC.PLS — Port Link State, bits 5..8.
const PORTSC_PLS_MASK: u32 = 0xF << 5;
/// PORTSC.PP — Port Power, bit 9.
const PORTSC_PP: u32 = 1 << 9;
/// PORTSC change bits at [17..23] are RW1C — preserve the RO/RW
/// fields below them when writing back.
const PORTSC_CHG_MASK: u32 = 0x00FE_0000;
pub(crate) const PORTSC_CSC: u32 = 1 << 17; // Connect Status Change (RW1C)
const PORTSC_PEC: u32 = 1 << 18; // Port Enable Change (RW1C)
const PORTSC_PRC: u32 = 1 << 21; // Port Reset Change (RW1C)

// Interrupter Register Set (§5.5.2). One IR per interrupter,
// 32 bytes apart, starting at RTSOFF + 0x20 (IR0).
const IR_BASE_OFF: u64 = 0x20;
const IR_STRIDE: u64 = 0x20;
const IR_IMAN: u64 = 0x00; // u32
const IR_IMOD: u64 = 0x04; // u32
const IR_ERSTSZ: u64 = 0x08; // u32
const IR_ERSTBA_LO: u64 = 0x10; // u32
const IR_ERSTBA_HI: u64 = 0x14; // u32
const IR_ERDP_LO: u64 = 0x18; // u32
const IR_ERDP_HI: u64 = 0x1C; // u32

// IMAN bits.
const IMAN_IP: u32 = 1 << 0; // Interrupt Pending (w1c)
const IMAN_IE: u32 = 1 << 1; // Interrupt Enable

// ERDP.EHB — Event Handler Busy, bit 3, w1c (§5.5.2.3.3).
const ERDP_EHB: u64 = 1 << 3;

/// Event-Ring segment size in TRBs (§4.9.4 — implementation
/// chooses, host minimum 16). One segment is plenty for
/// bring-up; sizing up follows scaling work.
const ER_SEG_TRBS: usize = 64;
/// Command-Ring segment size in TRBs (§4.9.3).
const CMD_RING_TRBS: usize = 256;

/// TRB Type field is bits[15:10] of TRB.dword3 (§4.11.1).
const TRB_TYPE_SHIFT: u32 = 10;
const TRB_TYPE_MASK: u32 = 0x3F << TRB_TYPE_SHIFT;
/// Cycle bit — TRB.dword3 bit 0 (§4.11.1).
const TRB_CYCLE_BIT: u32 = 1 << 0;

// TRB types we care about (§6.4 — Command Descriptors / TRBs).
const TRB_TYPE_NORMAL: u32 = 1;
const TRB_TYPE_ISOCH: u32 = 5;
const TRB_TYPE_SETUP_STAGE: u32 = 2;
const TRB_TYPE_DATA_STAGE: u32 = 3;
const TRB_TYPE_STATUS_STAGE: u32 = 4;
const TRB_TYPE_LINK: u32 = 6;
const TRB_TYPE_ENABLE_SLOT_CMD: u32 = 9;
const TRB_TYPE_DISABLE_SLOT_CMD: u32 = 10;
const TRB_TYPE_ADDRESS_DEVICE_CMD: u32 = 11;
const TRB_TYPE_CONFIGURE_ENDPOINT_CMD: u32 = 12;
const TRB_TYPE_EVAL_CONTEXT_CMD: u32 = 13;
const TRB_TYPE_RESET_ENDPOINT_CMD: u32 = 14;
#[allow(dead_code)] // named for symmetry; the Stop profile encodes 15 in bulk_stop
const TRB_TYPE_STOP_ENDPOINT_CMD: u32 = 15;
const TRB_TYPE_SET_TR_DEQUEUE_CMD: u32 = 16;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const TRB_TYPE_NO_OP_CMD: u32 = 23;
const TRB_TYPE_TRANSFER_EVENT: u32 = 32;
const TRB_TYPE_CMD_COMPLETION: u32 = 33;
const TRB_TYPE_PORT_STATUS_CHANGE: u32 = 34;

/// USB Endpoint Type values for the EP Context (§6.2.3 Table 6-9).
/// Bits[5:3] of EP Context dword1.
const EP_TYPE_ISOCH_OUT: u32 = 1;
const EP_TYPE_BULK_OUT: u32 = 2;
const EP_TYPE_INT_OUT: u32 = 3;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const EP_TYPE_CONTROL: u32 = 4;
const EP_TYPE_ISOCH_IN: u32 = 5;
const EP_TYPE_BULK_IN: u32 = 6;
const EP_TYPE_INT_IN: u32 = 7;

// Setup Stage TRT (Transfer Type) field, bits[17:16] of dword3
// (§6.4.1.2.1). TRT_OUT_DATA used for control writes, TRT_IN_DATA
// for control reads with data stage; TRT_NO_DATA when no data
// stage. Stage Direction (DIR) bit on Data Stage / Status Stage:
// 1 = IN, 0 = OUT.
const TRT_NO_DATA: u32 = 0;
#[allow(dead_code)]
const TRT_OUT_DATA: u32 = 2;
const TRT_IN_DATA: u32 = 3;
const TRB_DIR_IN: u32 = 1 << 16;
/// IDT — Immediate Data, bit 6 of dword3. Used on Setup Stage to
/// pack the 8-byte SETUP packet into dword0/dword1.
const TRB_IDT: u32 = 1 << 6;
/// IOC — Interrupt On Completion, bit 5 of dword3.
const TRB_IOC: u32 = 1 << 5;
const TRB_TC: u32 = 1 << 1; // Toggle Cycle (Link TRB only, §6.4.4.1)
/// Iso TRB control bit (§6.4.1.3, table 6-49): Start Isochronous
/// As Soon As Possible. The controller picks the next available
/// frame instead of waiting for a host-specified Frame ID. Required
/// for our use case — we don't track the device's frame counter.
const TRB_SIA: u32 = 1 << 31;
/// CH — Chain bit, bit 4 of dword3.
const TRB_CH: u32 = 1 << 4;
/// ISP — Interrupt on Short Packet, bit 2 of dword3.
const TRB_ISP: u32 = 1 << 2;

/// HCCPARAMS2 (xHCI 1.1 on, §5.3.9) in the capability registers.
const CAP_HCCPARAMS2: u64 = 0x1c;
/// Large ESIT Payload Capability: intervals of more than 48 KiB, and no Mult field.
const HCC2_LEC: u32 = 1 << 4;
/// Double bandwidth of a high-speed isochronous endpoint of an eUSB2 device.
const HCC2_EUSB2_DIC: u32 = 1 << 11;

/// Doorbell array entry size = 4 bytes; entry 0 is the host
/// controller's command-ring doorbell, entries 1..MAX_SLOTS map
/// to per-device slot doorbells.
const DB_HC_COMMAND: u32 = 0;
/// Default Control Endpoint = DCI 1 (§4.8.1).
const DCI_CONTROL_EP: u32 = 1;
/// Transfer ring size for the default control endpoint.
const CTRL_TR_TRBS: usize = 64;
/// Every transfer ring (control and per-endpoint) is
/// `CTRL_TR_TRBS` TRBs in a 4 KiB allocation; that geometry
/// keeps a VL805's TRB overfetch inside the allocation, so
/// Linux's `XHCI_TRB_OVERFETCH` dummy page is not needed
/// (see `probe::transfer_ring_overfetch_safe`). That of an
/// isochronous endpoint with long intervals has more, with as
/// much room behind them ([`burst::ring_bytes`]).
const _: () = assert!(crate::xhci::probe::transfer_ring_overfetch_safe(
    CTRL_TR_TRBS,
    4096
));
/// Post-reset recovery before the first SETUP: TRSTRCY (10 ms, USB 2.0
/// §7.1.7.3) plus Linux `hub_port_reset`'s extra 40 ms.
const PORT_RESET_RECOVERY_MS: u64 = 50;
/// Quiet time after a successful Address Device (Linux `hub_port_init`
/// after `hub_set_address`; USB 2.0 §9.2.6.3 requires at least 2 ms).
const SET_ADDRESS_RECOVERY_MS: u64 = 10;
/// Timeout reports printed per controller before going quiet.
const TIMEOUT_REPORT_LIMIT: u32 = 16;

// Standard USB request constants (§9.4 USB 2.0).
pub const USB_REQ_GET_DESCRIPTOR: u8 = 6;
const USB_DESC_TYPE_DEVICE: u8 = 1;

/// The way from a root port to a device behind hubs. Bits 0 to 19 are the
/// xHCI route string, four bits for the port on each hub. It says 15 for
/// every port from 15 up, so bits 20 to 59 hold what each of the five port
/// numbers has above that, and two ports of a hub never have the same route.
pub type Route = u64;

/// The part of a [`Route`] that the controller gets.
pub const ROUTE_STRING_MASK: Route = 0x000F_FFFF;

/// The hub port that `route` takes at `tier` (0 at the root port), or 0.
pub const fn route_port(route: Route, tier: u32) -> u8 {
    if tier >= 5 {
        return 0;
    }
    let digit = (route >> (4 * tier)) & 0xF;
    (digit + ((route >> (20 + 8 * tier)) & 0xFF)) as u8
}

/// Per xHCI 1.2 §4.5.2 / §6.2.2: bus topology hint passed to
/// `address_device_with` so the controller can route through one or
/// more USB hubs to reach a downstream device. Construct via
/// [`Topology::ROOT`] for a device on the root hub, or via
/// [`Topology::for_downstream`] when descending into a hub.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Topology {
    /// xHCI 1.2 §4.5.2 "Route String": packed 4-bit hop sequence
    /// from the root downwards. Tier 1 hub port goes in bits[3:0],
    /// tier 2 in bits[7:4], etc., up to 5 tiers (20 bits). 0 for a
    /// device on the root hub. See [`Route`] for what lies above.
    pub route_string: Route,
    /// Slot ID of the parent high-speed hub when this is a low- or
    /// full-speed device behind it (§6.2.2 dword2[7:0]). 0 for HS+
    /// devices or devices on the root hub.
    pub parent_hub_slot_id: u8,
    /// Port number on the parent hub for an LS/FS device behind it
    /// (§6.2.2 dword2[15:8]). 0 if not applicable.
    pub parent_hub_port: u8,
    /// MTT (§6.2.2 dword0[25]) for an LS/FS device behind a high-speed
    /// hub running multiple transaction translators (Linux
    /// `xhci_setup_addressable_virt_dev`: `udev->tt->multi`). TT Think
    /// Time belongs to the hub's own slot ([`Xhci::mark_as_hub`]), never
    /// to the child's.
    pub mtt: bool,
}

impl Topology {
    /// Topology for a device directly on a root-hub port.
    pub const ROOT: Self = Self {
        route_string: 0,
        parent_hub_slot_id: 0,
        parent_hub_port: 0,
        mtt: false,
    };

    /// Compute the topology for a device reached via `parent_hub`
    /// at downstream port `hub_port`. `tier` is the number of hubs
    /// traversed before the parent (0 if `parent_hub` sits on the
    /// root hub). For HS+ devices, `parent_hub_slot_id` /
    /// `parent_hub_port` stay zero per §6.2.2 (the TT fields only
    /// matter when stepping LS/FS through an HS hub). Callers that
    /// know they're addressing an LS/FS device should override
    /// those fields manually.
    pub const fn for_downstream(parent_route: Route, parent_tier: u32, hub_port: u8) -> Self {
        // Append `hub_port` to the next 4-bit nibble. xHCI clamps
        // the route string at 20 bits (5 hubs); ports >15 must be
        // encoded as 15 per §4.5.2.
        let digit = if hub_port > 15 { 15 } else { hub_port };
        let route = if parent_tier < 5 {
            parent_route
                | ((digit as Route) << (4 * parent_tier))
                | (((hub_port - digit) as Route) << (20 + 8 * parent_tier))
        } else {
            parent_route
        };
        Self {
            route_string: route,
            parent_hub_slot_id: 0,
            parent_hub_port: 0,
            mtt: false,
        }
    }
}

/// Speed values reported in PORTSC[10..13] / Slot Context (§4.19.7).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PortSpeed {
    /// USB 1.1 Full Speed (12 Mbps).
    Full = 1,
    /// USB 1.1 Low Speed (1.5 Mbps).
    Low = 2,
    /// USB 2.0 High Speed (480 Mbps).
    High = 3,
    /// USB 3.x Super Speed (5 Gbps and up).
    Super = 4,
    SuperPlus = 5,
}

impl PortSpeed {
    fn from_portsc_speed(v: u32) -> Option<Self> {
        Some(match v {
            1 => PortSpeed::Full,
            2 => PortSpeed::Low,
            3 => PortSpeed::High,
            4 => PortSpeed::Super,
            5 => PortSpeed::SuperPlus,
            _ => return None,
        })
    }
    /// xHCI 1.2 Table 13: initial Max Packet Size for the
    /// Default Control Endpoint when populating the Input
    /// Endpoint 0 Context for Address Device. Full-speed
    /// devices may use 8/16/32/64; the host doesn't know
    /// which until it reads the first 8 bytes of the Device
    /// Descriptor, so the spec mandates programming 8 for FS
    /// (the smallest legal MPS, guaranteed safe). After
    /// GET_DESCRIPTOR returns the real bMaxPacketSize0, we
    /// issue Evaluate Context to refresh the EP0 context if
    /// it differs (audit F-22 + F-23).
    fn default_max_packet(self) -> u16 {
        match self {
            PortSpeed::Low => 8,
            PortSpeed::Full => 8,
            PortSpeed::High => 64,
            PortSpeed::Super | PortSpeed::SuperPlus => 512,
        }
    }

    /// Decode `bMaxPacketSize0` from the first eight bytes of a USB
    /// Device Descriptor.  Full-speed devices need this two-step
    /// negotiation: Address Device starts EP0 at the spec-mandated
    /// safe 8-byte MPS, then Evaluate Context installs the device's
    /// actual 8/16/32/64-byte MPS before any descriptor longer than a
    /// single packet is fetched.
    pub(crate) fn ep0_max_packet_from_descriptor(self, value: u8) -> Option<u16> {
        let value = value as u16;
        match self {
            PortSpeed::Low if value == 8 => Some(8),
            PortSpeed::Full if matches!(value, 8 | 16 | 32 | 64) => Some(value),
            PortSpeed::High if value == 64 => Some(64),
            PortSpeed::Super | PortSpeed::SuperPlus if value <= 13 => Some(1u16 << value),
            _ => None,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum XhciError {
    BarMapFailed,
    NoMemory,
    /// HCRST never cleared.
    ResetTimeout,
    /// CNR never cleared after reset.
    NotReady,
    /// USBSTS.HCH never cleared after Run/Stop=1.
    StartFailed,
    /// Command Ring is full.
    CmdRingFull,
    /// Command Completion Event never arrived.
    CmdTimeout,
    /// Command completed with non-success completion code.
    CmdFailed(u8),
    /// Port number out of range.
    BadPort,
    /// PORTSC.PR (port reset) never cleared.
    PortResetTimeout,
}

/// Return whether the SETUP packet requests a device-to-host data direction.
/// Kept as a small pure helper so the control-transfer API contract is covered
/// by the in-kernel test harness without constructing an MMIO controller.
pub(crate) const fn control_request_is_in(bm_request_type: u8) -> bool {
    bm_request_type & 0x80 != 0
}

#[derive(Copy, Clone, Debug)]
pub struct XhciCaps {
    pub caplength: u8,
    pub hciversion: u16,
    pub max_slots: u8,
    pub max_intrs: u16,
    pub max_ports: u8,
    pub dboff: u32,
    pub rtsoff: u32,
}

pub struct Xhci {
    /// Per-host requester domain for rings, contexts and transfer staging.
    dma: DmaDevice,
    pub mmio: MmioRegion,
    pub caps: XhciCaps,
    /// Whether Intel made the controller.
    intel: bool,
    /// Offset to the operational registers.
    op_off: u64,
    /// Offset to the runtime registers (interrupters live here).
    rts_off: u64,
    /// Offset to the doorbell array.
    db_off: u64,
    /// HCCPARAMS1.CSZ — `false` means 32-byte contexts, `true` means
    /// 64-byte. Stage-5 driver implements the 32-byte variant only;
    /// 64-byte support is a follow-up. Caps the slot allocator if
    /// the controller reports CSZ=1.
    csz_64byte: bool,
    /// HCCPARAMS1.MaxPSASize (bits 15:12): the Primary Stream
    /// Array holds at most `2^(max_psa_size+1)` entries; 0 means
    /// the controller cannot do bulk streams (#833 UAS).
    max_psa_size: u8,
    /// Per-port USB protocol major version, indexed 1..=max_ports.
    /// Populated by walking the xHCI Extended Capabilities list
    /// (cap id 2 = Supported Protocol Capability) at init. 0 means
    /// "unknown / no protocol cap matched"; typical values are 2
    /// (USB 2.0) and 3 (USB 3.x). connected_ports uses this to
    /// surface USB2 ports first — boot HID devices on
    /// laptops live behind the rate-matching hub on USB2 logical
    /// ports, but AMD xHCI lays USB3 protocol ports first in the
    /// PORTSC array, so a naive 1..=max_ports walk would try the
    /// USB3 sibling and then fail Address Device.
    port_protocols: Box<[u8]>,
    /// What each root port can do with USB 2 link power management.
    l1_ports: Box<[L1Port]>,
    /// Highest Minor Revision of the USB 3 Supported Protocol
    /// Capabilities (Linux `usb3_rhub.min_rev`): 0x10 / 0x20 for USB 3.1
    /// / 3.2 hosts, or 0x1 on early 3.1 hosts.
    usb3_min_rev: u8,
    /// USB2 ↔ USB3 sibling-port pairing. `port_siblings[N]` returns
    /// the OTHER logical port number that corresponds to the same
    /// physical receptacle. 0 = no sibling (xHCI lacks a second
    /// Supported Protocol Capability matching this port).
    ///
    /// Computed at init by zip-pairing the per-cap (port_off,
    /// port_count) ranges of the USB2 and USB3 caps: cap2 port N
    /// pairs with cap3 port N at the same offset within their
    /// respective ranges. xHCI 1.2 §7.2.2 / §7.2.2.1.4: the
    /// Compatible Port Offset / Compatible Port Count fields name
    /// a contiguous range of PORTSC entries; equivalent-physical-
    /// port pairing across protocols is by index within the range.
    ///
    /// Used by connected_ports() to suppress spurious USB3 CCS
    /// reports when a USB2 device is plugged in: AMD Renoir's xHCI
    /// flags the USB3 logical port "connected" with PLS=Polling
    /// because the SuperSpeed PHY sees voltage on D+/D-, but link
    /// training never completes (device is USB2-only). The actual
    /// device-bearing port is the USB2 sibling; reporting both
    /// causes the supervisor to chase a port that will never
    /// Address-Device.
    port_siblings: Box<[u8]>,
    /// DCBAA backing — kept alive for the controller's lifetime.
    dcbaa: DmaBuffer,
    cmd_ring: DmaBuffer,
    /// Event Ring segment (one segment of `ER_SEG_TRBS` entries).
    event_ring: DmaBuffer,
    /// Event Ring Segment Table — one entry pointing at `event_ring`.
    _erst: DmaBuffer,
    _scratch: Option<DmaBuffer>,
    /// Per-scratchpad-slot data pages. Audit F-01: pre-fix these
    /// were dropped immediately after their phys was written into
    /// the scratchpad buffer array, leaving the controller holding
    /// dangling pointers and corrupting the FIRST device
    /// transaction (manifested as Address Device → CmdFailed(4)
    /// USB Transaction Error on real Renoir hardware). Now kept
    /// alive for the controller's lifetime.
    _scratch_pages: alloc::vec::Vec<DmaBuffer>,
    /// Producer-cycle state for the command ring (toggles on wrap).
    cmd_pcs: IrqSafeSpinLock<u32>,
    /// Next free TRB index in the command ring.
    cmd_enqueue: IrqSafeSpinLock<usize>,
    /// Consumer-cycle state for the event ring (toggles on wrap).
    er_ccs: IrqSafeSpinLock<u32>,
    /// Next TRB index to dequeue on the event ring.
    er_dequeue: IrqSafeSpinLock<usize>,
    /// Events consumed since ERDP was last written.
    er_unpublished: core::sync::atomic::AtomicUsize,
    /// Per-slot device state. Indexed by slot id (1-based); slot 0
    /// is unused. Sized lazily on first `address_device` so we
    /// don't burn `MaxSlots+1` empty slots up-front.
    devices: IrqSafeSpinLock<alloc::vec::Vec<Option<Device>>>,
    slots: IrqSafeSpinLock<bulk_owner::Slots>,
    /// A controller reset has closed `slots` (`lock_slots`). Set and
    /// read with `slots` locked.
    slots_resetting: core::sync::atomic::AtomicBool,
    command_completions: IrqSafeSpinLock<completion::Commands>,
    /// Demuxed event queues populated by `xhci_isr` (and by
    /// callers when they happen to dequeue a TE not destined for
    /// them). Resolves audit findings #2 + #11: the ISR no longer
    /// drops events on the floor + `await_event` reads from
    /// the per-class queue instead of racing the ISR for the next
    /// event off the ring. Bounded depths — events overflow into
    /// `events_overflowed` which is a diagnostic counter.
    cmd_events: IrqSafeSpinLock<alloc::collections::VecDeque<[u32; 4]>>,
    transfer_events: IrqSafeSpinLock<alloc::collections::VecDeque<[u32; 4]>>,
    /// Serializes pop→latch publication across ISR/task CPUs. Stop CCE
    /// visibility must imply its preceding forced TEs already quarantined.
    demux_publication: IrqSafeSpinLock<()>,
    events_overflowed: core::sync::atomic::AtomicU32,
    /// Transfer Events dropped because nothing could ever take them
    /// (`unowned_transfer_route`).
    stray_events: core::sync::atomic::AtomicU32,
    /// Command and control-stage waits that expired since bring-up.
    /// The supervisor samples it around an enumeration attempt so a
    /// timed-out attempt is charged more of the port's retry budget
    /// than a fast failure; it also rate-limits the timeout report.
    timeouts: core::sync::atomic::AtomicU32,
    /// Number of completed full controller recoveries
    /// (`recover_controller`) since bring-up. The supervisor watches
    /// this epoch: a change means every slot, binding and handle from
    /// before the reset is dead and all ports must re-enumerate.
    recovery_epoch: core::sync::atomic::AtomicU64,
    pub running: bool,
    /// MSI-X table handle owned by this controller. `Some` when
    /// `bring_up` successfully programmed interrupter 0's vector;
    /// the supervisor pump can then `wait_for_irq(irq_vector).await`
    /// on event-ring updates instead of busy-polling. `None` falls
    /// back to the polling pump cadence.
    ///
    /// Held purely for ownership — never read after construction.
    /// Drop releases the MSI-X cap (clears the global enable bit
    /// and restores the device's INTx routing). `#[allow(dead_code)]`
    /// because the field is load-bearing for Drop semantics; the
    /// compiler can't see that.
    #[allow(dead_code)]
    msix: Option<MsixTable>,
    /// Whether interrupter 0 uses MSI-X, MSI, legacy INTx, or polling.
    irq_mode: IrqMode,
    /// IDT vector allocated for this controller's interrupter 0,
    /// or `None` if MSI-X/MSI/INTx wasn't enabled.
    pub irq_vector: Option<u8>,
    /// Stable controller index (`xhci<N>`, probe order). Every class
    /// binding records it, because slot IDs and root-port numbers are
    /// only unique within one controller.
    id: u8,
    /// The PCI function this controller drives, so a second probe of
    /// the same function (exact-ID and class matches both fire) does not
    /// bring it up twice.
    bus_addr: narf_bus::BusAddr,
    /// Waker of this controller's USB supervisor, poked by the demux on a
    /// Port Status Change Event.
    supervisor_waker: IrqSafeSpinLock<Option<core::task::Waker>>,
    /// Kicks of this controller's supervisor (`wake_supervisor`): its wait
    /// ends when the count moves past the value it saw.
    supervisor_kicks: AtomicU64,
    /// Waits for the next kick (`supervisor_wait::park`).
    supervisor_waiters: narf_lib::readiness::WaitQueue,
    /// Port Status Change Events demuxed on this controller.
    port_events: AtomicU64,
    /// Per-endpoint completion wakers `(slot, dci, waker)`: the demux wakes
    /// an endpoint's owner when a Transfer Event for it arrives, the shape
    /// of a Linux URB completion handler (`btusb_intr_complete`).
    endpoint_wakers: IrqSafeSpinLock<TcbVec<(u8, u8, core::task::Waker)>>,
    /// A command-ring abort is in progress (`cmd_abort`): new commands
    /// are queued without ringing the doorbell, as Linux's
    /// `CMD_RING_STATE_ABORTED` suppresses `xhci_ring_cmd_db`, and a
    /// second timed-out waiter leaves the abort to the first.
    cmd_abort_active: core::sync::atomic::AtomicBool,
    /// TRB pointer of the last command the controller completed: the
    /// command after it is the one the ring is executing.
    cmd_last_completion: AtomicU64,
    /// The controller must be reset (a Stop Endpoint timed out, a
    /// command-ring abort failed, or USBSTS reported HSE/HCE): the
    /// supervisor runs `recover_controller` (Linux `xhci_hc_died`).
    fatal_error: core::sync::atomic::AtomicBool,
    /// What this controller model needs (`xhci->quirks`).
    quirks: quirks::Quirks,
    /// Its PCI function, for the quirks in the configuration space.
    function: quirks::Function,
    stuck_ports: stuck_ports::StuckPorts,
    /// System sleep of this controller.
    sleep: sleep::Sleep,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum IrqMode {
    Msix,
    Msi,
    Intx,
    Polling,
}

impl IrqMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Msix => "msix",
            Self::Msi => "msi",
            Self::Intx => "intx",
            Self::Polling => "poll",
        }
    }
}

/// Per-slot device state held by the controller after a successful
/// Address Device. Holds the DMA pages backing the device context
/// + control transfer ring so they live as long as the slot does.
#[derive(Debug)]
pub struct Device {
    generation: u64,
    /// A command about the slot or its endpoints is under way.
    endpoint_configuration: bool,
    /// The endpoints that the last such command is about.
    changing: changing::Changing,
    control: bulk_owner::ControlState,
    pub slot_id: u8,
    pub port: u8,
    pub speed: PortSpeed,
    /// Route and parent-TT metadata used to address this slot. Kept so
    /// Evaluate Context updates (notably marking a downstream hub) do
    /// not accidentally erase its route string.
    pub topology: Topology,
    pub max_packet_ep0: u16,
    /// Device Context — 32-byte slot ctx + 31 × 32-byte EP ctx.
    /// Lives at DCBAA[slot_id]; engine-owned post-Address Device.
    _device_ctx: DmaBuffer,
    /// Control endpoint (DCI 1) transfer ring.
    ctrl_tr: DmaBuffer,
    /// Producer-cycle state for the control TR.
    ctrl_pcs: u32,
    /// Next-free TRB index on the control TR.
    ctrl_enq: usize,
    /// Persistent 4 KiB DMA scratch for control-IN data stages
    /// (audit F-45). Avoids alloc_coherent / drop churn on every
    /// GET_DESCRIPTOR / SET_CONFIGURATION call. 4 KiB is enough
    /// for any standard descriptor we fetch (max wTotalLength is
    /// 4096 here).
    ctrl_data: DmaBuffer,
    /// Per-endpoint state for non-control endpoints (DCI 2..31).
    /// Indexed by `dci - 2`. Bound when `configure_endpoints` runs.
    eps: alloc::vec::Vec<Option<EndpointState>>,
}

impl Device {
    /// Whether a command that is under way is about endpoint `dci`, which takes no
    /// transfer then.
    fn is_changing(&self, dci: u8) -> bool {
        self.endpoint_configuration && self.changing.has(dci)
    }
}

/// One bulk endpoint's xHCI stream state (#833): the Primary
/// Stream Context Array the Endpoint Context points at, plus one
/// transfer ring, one DMA page and one completion owner per
/// stream ID, all indexed by stream ID (index 0 is the reserved
/// stream; its ring/page exist only to keep the indexing direct
/// and are never begun or rung).
///
/// The array entries for IDs past `usable` stay zeroed, as Linux
/// leaves them: a device asking for an unconfigured stream ID
/// gets a controller error instead of an empty ring that waits
/// forever (`xhci_alloc_stream_info`).
#[derive(Debug)]
pub struct StreamEndpoint {
    /// Endpoint Context `MaxPStreams` value programmed for this
    /// endpoint; the array holds `2^(max_pstreams+1)` entries.
    pub max_pstreams: u8,
    /// Primary Stream Context Array entries (`2^(max_pstreams+1)`).
    pub entries: u32,
    /// Usable stream IDs are `1..=usable` (the tag space the
    /// caller negotiated; never past `entries - 1`).
    pub usable: u32,
    /// The Primary Stream Context Array itself: `entries` 16-byte
    /// stream contexts (xHCI 1.2 §6.2.4), retained for the
    /// endpoint's lifetime. The Endpoint Context TR Dequeue
    /// Pointer references this allocation while MaxPStreams > 0.
    psa: DmaBuffer,
    /// Per-stream completion owners.
    owners: bulk_owner::StreamPool,
    /// Per-stream transfer rings, indexed by stream ID.
    rings: alloc::vec::Vec<DmaBuffer>,
    /// Per-stream DMA scratch, indexed by stream ID: a stream's TD
    /// stages here, so concurrent tags never share a page. One page
    /// each until a stream carries a longer TD ([`MAX_STREAM_TD`]).
    dma_bufs: alloc::vec::Vec<DmaBuffer>,
    /// Per-stream producer-cycle state.
    pcs: alloc::vec::Vec<u32>,
    /// Per-stream next-free TRB index.
    enq: alloc::vec::Vec<usize>,
}

impl StreamEndpoint {
    /// Any stream TD in flight.
    fn active(&self) -> bool {
        self.owners.active()
    }
}

/// One bulk / interrupt / isoch endpoint's runtime state. Lives
/// for as long as the slot is configured.
#[derive(Debug)]
pub struct EndpointState {
    bulk: bulk_owner::State,
    /// xHCI bulk streams (#833), present only on an endpoint
    /// configured through `configure_endpoints_streamed` with a
    /// nonzero stream count. The plain `bulk`/`tr`/`dma_buf`
    /// state is never begun on such an endpoint: its ring is the
    /// stream array, and every TD rides a stream ring.
    streams: Option<StreamEndpoint>,
    /// Per-endpoint isochronous pipeline (#2060): up to
    /// `ISOCH_PIPELINE_DEPTH` TDs in flight at once, each in its
    /// own owner state with its own DMA page (see `isoch_bufs`).
    /// The bulk state is never begun on an isochronous endpoint
    /// (its kind check refuses it), so isochronous completions
    /// get their own pool: pointer-matched latching per TD and
    /// the Stop + Set TR Dequeue retirement path, which retires
    /// the whole pipeline at once.
    isoch: bulk_owner::IsochPool,
    /// One 4 KiB DMA page per isoch pipeline slot (#2060),
    /// indexed the same way as the pool: slot `i`'s TD stages
    /// in `isoch_bufs[i]`. `None` on non-isochronous endpoints,
    /// which never begin an isoch TD. A live TD's page is
    /// retained until that TD's exact Transfer Event retires
    /// it; dropping the receipt is not a cancellation or
    /// permission to overwrite that page.
    isoch_bufs: [Option<DmaBuffer>; ISOCH_PIPELINE_DEPTH],
    pub dci: u8,
    pub max_packet: u16,
    pub kind: EndpointKind,
    /// What it was configured with, to configure it again.
    config: EndpointConfig,
    /// Transfer ring backing the endpoint. Slots 0..CTRL_TR_TRBS-1
    /// are usable Normal/Setup/Data/Status TRBs; the last slot
    /// (CTRL_TR_TRBS-1) is reserved for a Link TRB pointing back
    /// to slot 0 with TC=1 (toggle cycle). Without the Link TRB
    /// the producer's `enq` would saturate at CTRL_TR_TRBS-1 and
    /// every subsequent enqueue would return CmdRingFull —
    /// silently killing the keyboard pump after ~64 reports.
    /// That of an isochronous endpoint has as many as its
    /// transfers need ([`burst::ring_trbs`]).
    tr: DmaBuffer,
    /// How many TRBs `tr` has, the Link TRB included.
    ring_trbs: usize,
    /// Persistent DMA scratch for bulk_in/bulk_out reuse. One 4
    /// KiB page per endpoint, allocated at configure time and
    /// kept alive for the endpoint's lifetime. Pre-fix, every
    /// bulk_in / bulk_out call did `alloc_coherent(4096)` and
    /// then dropped it at end-of-function — risky under AMD-Vi
    /// (a freed page can be reused by the next allocation while
    /// a delayed device write is still in flight) and slow
    /// under any allocator pressure. Isochronous transfers do
    /// not stage here; they use the per-slot `isoch_bufs`
    /// (#2060). Interrupt transfers use this page through
    /// `with_ep_dma_buf`.
    dma_buf: DmaBuffer,
    /// Producer-cycle state.
    pcs: u32,
    /// Next-free TRB index.
    enq: usize,
}

/// Direction + transfer type for a non-control endpoint. Maps to
/// EP Context Endpoint Type (§6.2.3 Table 6-9).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EndpointKind {
    BulkIn,
    BulkOut,
    InterruptIn,
    InterruptOut,
    IsochIn,
    IsochOut,
}

impl EndpointKind {
    fn ep_type(self) -> u32 {
        match self {
            EndpointKind::IsochOut => EP_TYPE_ISOCH_OUT,
            EndpointKind::BulkOut => EP_TYPE_BULK_OUT,
            EndpointKind::InterruptOut => EP_TYPE_INT_OUT,
            EndpointKind::IsochIn => EP_TYPE_ISOCH_IN,
            EndpointKind::BulkIn => EP_TYPE_BULK_IN,
            EndpointKind::InterruptIn => EP_TYPE_INT_IN,
        }
    }
    fn is_in(self) -> bool {
        matches!(
            self,
            EndpointKind::BulkIn | EndpointKind::InterruptIn | EndpointKind::IsochIn
        )
    }

    fn is_periodic(self) -> bool {
        matches!(
            self,
            EndpointKind::InterruptIn
                | EndpointKind::InterruptOut
                | EndpointKind::IsochIn
                | EndpointKind::IsochOut
        )
    }

    fn is_isochronous(self) -> bool {
        matches!(self, EndpointKind::IsochIn | EndpointKind::IsochOut)
    }
}

/// Caller-supplied endpoint description for `configure_endpoints`.
/// `ep_addr` matches the `bEndpointAddress` byte from the USB
/// endpoint descriptor (low 4 bits = endpoint number, bit 7 = IN
/// direction). `max_packet` retains the raw USB `wMaxPacketSize`
/// value so high-speed periodic endpoints keep bits 12:11 (the
/// additional transactions per microframe). `interval` is the raw
/// USB `bInterval`; [`Xhci::configure_endpoints`] translates it to
/// the xHCI Endpoint Context encoding using the addressed slot's
/// negotiated speed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EndpointConfig {
    pub ep_addr: u8,
    pub max_packet: u16,
    pub kind: EndpointKind,
    pub interval: u8,
    /// SuperSpeed Endpoint Companion descriptor following this
    /// endpoint in the configuration blob, when the descriptor
    /// walk found one. `configure_endpoints` uses it for the
    /// Endpoint Context MaxBurst/Mult/MaxESITPayload fields on
    /// SS/SSP slots (#3747); `None` keeps the USB 2.0
    /// translation.
    pub companion: Option<SsCompanion>,
}

impl EndpointConfig {
    /// DCI = (endpoint number * 2) + (1 if IN else 0). §4.8.1.
    pub fn dci(self) -> u8 {
        let num = self.ep_addr & 0x0F;
        let in_bit = if self.kind.is_in() { 1 } else { 0 };
        (num * 2) + in_bit
    }
}

/// Values written to the scheduling-related Endpoint Context fields.
/// Kept as a small pure translation so descriptor edge cases can be
/// regression-tested without a live controller.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct EndpointContextParams {
    pub max_packet: u16,
    pub max_burst: u8,
    pub interval: u8,
    pub max_esit_payload: u32,
    pub error_count: u8,
    /// Endpoint Context dword 0 Mult field (bits 9:8): SS
    /// isochronous transactions per burst minus one, from the
    /// SuperSpeed companion descriptor. 0 outside SS isoch.
    pub mult: u8,
}

/// SuperSpeed Endpoint Companion descriptor (USB 3.2 §9.6.7,
/// type 0x30): the burst/mult/bytes-per-interval data a USB 2.0
/// endpoint descriptor cannot carry. Linux reads it in
/// `xhci_endpoint_init` (drivers/usb/host/xhci-mem.c) via
/// `usb_ss_ep_companion` for the Endpoint Context MaxBurst,
/// Mult and MaxESITPayload fields (tracker #3747 gap 6).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SsCompanion {
    /// bMaxBurst: maximum burst size minus one (0..=15).
    pub max_burst: u8,
    /// bmAttributes bits 1:0: isochronous Mult minus one
    /// (transactions per burst); reserved for other types.
    pub mult: u8,
    /// wBytesPerInterval: maximum bytes per service interval
    /// for periodic endpoints; 0 for non-periodic.
    pub bytes_per_interval: u16,
    /// dwBytesPerInterval of the SuperSpeedPlus or eUSB2 isochronous companion.
    pub long_interval: Option<u32>,
    /// wMaxPacketSize of the eUSB2 companion. The endpoint descriptor of an endpoint
    /// with double bandwidth has none (USB 2.0 Double Isochronous IN Bandwidth ECN).
    pub double_packet: Option<u16>,
}

impl SsCompanion {
    /// Parse a companion descriptor body (starting at bLength).
    /// Refuses a short buffer, the wrong type, or bMaxBurst
    /// above the 4-bit Endpoint Context field.
    pub fn parse(desc: &[u8]) -> Option<Self> {
        if desc.len() < 6 || desc[0] < 6 || desc[1] != 0x30 || desc[2] > 15 {
            return None;
        }
        Some(Self {
            max_burst: desc[2],
            mult: desc[3] & 0x03,
            bytes_per_interval: u16::from_le_bytes([desc[4], desc[5]]),
            long_interval: None,
            double_packet: None,
        })
    }

    /// The eUSB2 companion of the endpoint descriptor at the start of `rest`, before the
    /// next endpoint or interface (`usb_parse_eusb2_isoc_endpoint_companion`).
    fn double_bandwidth(rest: &[u8]) -> Option<Self> {
        let mut behind = rest.get(usize::from(*rest.first()?)..)?;
        while let [len, kind, ..] = *behind {
            if matches!(kind, 0x04 | 0x05) {
                return None;
            }
            if let [8..=255, 0x12, p0, p1, b0, b1, b2, b3, ..] = *behind {
                return Some(Self {
                    max_burst: 2,
                    mult: 1,
                    bytes_per_interval: 0,
                    long_interval: Some(u32::from_le_bytes([b0, b1, b2, b3])),
                    double_packet: Some(u16::from_le_bytes([p0, p1])),
                });
            }
            behind = behind.get(usize::from(len.max(2))..)?;
        }
        None
    }

    /// The descriptor of an isochronous endpoint with packets of `max_packet` bytes,
    /// held to what such an endpoint can do (`usb_parse_ss_endpoint_companion`).
    fn isochronous(self, max_packet: u16) -> Self {
        let mult = self.mult.min(2);
        let most = u32::from(max_packet) * (u32::from(self.max_burst) + 1) * (u32::from(mult) + 1);
        let bytes = u32::from(self.bytes_per_interval).min(most);
        Self {
            max_burst: self.max_burst,
            mult,
            bytes_per_interval: bytes as u16,
            ..self
        }
    }
}

/// The SuperSpeed companion descriptor immediately following
/// the endpoint descriptor at `cfg[ep_offset..]`, if the next
/// descriptor in the configuration blob is one (type 0x30).
/// Descriptor walks call this so the companion reaches
/// [`EndpointConfig::companion`] instead of being skipped as
/// an unknown descriptor. `None` when the endpoint is last,
/// the next descriptor is anything else, or it is malformed.
pub fn companion_after(cfg: &[u8], ep_offset: usize) -> Option<SsCompanion> {
    let ep_len = usize::from(*cfg.get(ep_offset)?);
    if ep_len < 7 {
        return None;
    }
    let rest = &cfg[ep_offset..];
    let &[_, _, address, attributes, low, high, ..] = rest else {
        return None;
    };
    let (isochronous, size) = (attributes & 0x03 == 1, u16::from_le_bytes([low, high]));
    if isochronous && size == 0 && address & 0x80 != 0 {
        return SsCompanion::double_bandwidth(rest);
    }
    let behind = rest.get(ep_len..)?;
    let companion = SsCompanion::parse(behind)?;
    if !isochronous {
        return Some(companion);
    }
    let mut companion = companion.isochronous(size & 0x7ff);
    // Bit 7: a SuperSpeedPlus companion follows (`USB_SS_SSP_ISOC_COMP`).
    if behind[3] & 0x80 != 0 {
        let next = behind.get(usize::from(behind[0])..).unwrap_or(&[]);
        if let [8..=255, 0x31, _, _, b0, b1, b2, b3, ..] = *next {
            companion.long_interval = Some(u32::from_le_bytes([b0, b1, b2, b3]));
        }
    }
    Some(companion)
}

/// Endpoint Context dword 0 bits for `MaxPStreams` (xHCI 1.2 §6.2.3
/// Table 6-8, bits 14:10; Linux `EP_MAXPSTREAMS(p)`). The value is
/// the Primary Stream Array size encoded as `MaxPStreams =
/// log2(entries) - 1` (see `uas::max_pstreams_encode`); 0 disables
/// streams. `configure_endpoints_streamed` ORs this (with LSA)
/// into the Endpoint Context dword 0 and points the TR Dequeue
/// Pointer at the allocated Primary Stream Context Array, as
/// §6.2.3.2 requires for a nonzero value.
pub const fn ep_context_max_pstreams_field(max_pstreams: u8) -> u32 {
    ((max_pstreams as u32) & 0x1f) << 10
}

/// Translate USB 2.0 endpoint-descriptor scheduling fields to xHCI
/// Endpoint Context fields (xHCI 1.2 §6.2.3.4–6.2.3.8).
///
/// SuperSpeed endpoints go through
/// [`endpoint_context_params_ss`] with their companion descriptor;
/// this USB-2 path leaves burst/mult at the HS encoding.
pub(crate) fn endpoint_context_params(
    speed: PortSpeed,
    ep: EndpointConfig,
) -> Option<EndpointContextParams> {
    let max_packet = ep.max_packet & 0x07ff;
    if max_packet == 0 {
        return None;
    }

    let periodic = ep.kind.is_periodic();
    let max_burst = if speed == PortSpeed::High && periodic {
        ((ep.max_packet >> 11) & 0x03) as u8
    } else {
        0
    };
    // USB 2.0 reserves the 0b11 additional-transaction encoding.
    if max_burst == 3 {
        return None;
    }

    let interval = if periodic {
        match speed {
            PortSpeed::High | PortSpeed::Super | PortSpeed::SuperPlus => {
                if !(1..=16).contains(&ep.interval) {
                    return None;
                }
                ep.interval - 1
            }
            PortSpeed::Full if ep.kind.is_isochronous() => {
                if !(1..=16).contains(&ep.interval) {
                    return None;
                }
                ep.interval + 2
            }
            PortSpeed::Full | PortSpeed::Low => {
                if ep.interval == 0 {
                    return None;
                }
                // FS/LS interrupt bInterval is in milliseconds. Convert
                // bInterval*8 microframes to the nearest lower power of two.
                let microframes = u32::from(ep.interval) * 8;
                (31 - microframes.leading_zeros()) as u8
            }
        }
    } else {
        0
    };

    let max_esit_payload = if periodic {
        u32::from(max_packet) * (u32::from(max_burst) + 1)
    } else {
        0
    };
    Some(EndpointContextParams {
        max_packet,
        max_burst,
        interval,
        max_esit_payload,
        // xHCI requires CErr=0 for isoch and recommends 3 otherwise.
        error_count: if ep.kind.is_isochronous() { 0 } else { 3 },
        mult: 0,
    })
}

/// Translate a SuperSpeed endpoint + companion descriptor to
/// Endpoint Context fields (xHCI 1.2 §6.2.3; Linux
/// `xhci_endpoint_init`): MaxBurst is the companion's
/// bMaxBurst, Mult its bmAttributes low bits (isochronous
/// only), and MaxESITPayload the companion's
/// wBytesPerInterval for periodic endpoints — not the USB 2.0
/// `max_packet * (burst + 1)` product, which understates a
/// mult>0 isochronous endpoint by up to 3x. Refuses a
/// non-SS speed, a periodic endpoint with no
/// wBytesPerInterval, or one claiming more bytes per interval
/// than packet*(burst+1)*(mult+1) can carry.
pub(crate) fn endpoint_context_params_ss(
    speed: PortSpeed,
    ep: EndpointConfig,
    companion: SsCompanion,
) -> Option<EndpointContextParams> {
    if !matches!(speed, PortSpeed::Super | PortSpeed::SuperPlus) {
        return None;
    }
    let mut params = endpoint_context_params(speed, ep)?;
    params.max_burst = companion.max_burst;
    if ep.kind.is_periodic() {
        let mult = if ep.kind.is_isochronous() {
            companion.mult
        } else {
            0
        };
        let ceiling = u32::from(params.max_packet)
            * (u32::from(companion.max_burst) + 1)
            * (u32::from(mult) + 1);
        let mut esit = u32::from(companion.bytes_per_interval);
        // `usb_endpoint_max_periodic_payload`: the SuperSpeedPlus companion says it.
        let plus = speed == PortSpeed::SuperPlus && ep.kind.is_isochronous();
        if let Some(long) = companion.long_interval.filter(|_| plus) {
            esit = long;
            if long > burst::MAX_INTERVAL as u32 {
                return None;
            }
        } else if esit > ceiling {
            return None;
        }
        if esit == 0 {
            return None;
        }
        params.mult = mult;
        params.max_esit_payload = esit;
    }
    Some(params)
}

/// Zero every entry of a stopped event ring. An entry that stays has the
/// cycle bit of an earlier lap, and would pass for a new event.
fn clear_event_ring(ring: &DmaBuffer) {
    let base = ring.cpu_mut_ptr::<u32>();
    for word in 0..ER_SEG_TRBS * 4 {
        // SAFETY: `word` is inside the ring page, which the controller does
        // not write while it is halted.
        unsafe { core::ptr::write_volatile(base.add(word), 0) };
    }
    ring.sync(0, ER_SEG_TRBS * 16);
    device_dma_barrier();
}

/// What the Endpoint Context of `ep` says at a controller with these HCCPARAMS2, as
/// `xhci_endpoint_init` has it. One with large intervals takes no Mult, but Intel's do
/// for an eUSB2 device with double bandwidth (`xhci_get_endpoint_mult`), whose burst is
/// always of three packets (`xhci_get_endpoint_max_burst`). `None` if the controller has
/// no double bandwidth.
pub(crate) fn context_params(
    speed: PortSpeed,
    ep: EndpointConfig,
    hcc_params2: u32,
    intel: bool,
) -> Option<EndpointContextParams> {
    let Some(companion) = ep.companion else {
        return endpoint_context_params(speed, ep);
    };
    let large = hcc_params2 & HCC2_LEC != 0;
    let Some(packet) = companion.double_packet else {
        let mut params = endpoint_context_params_ss(speed, ep, companion)?;
        if large {
            params.mult = 0;
        }
        return Some(params);
    };
    if speed != PortSpeed::High
        || ep.kind != EndpointKind::IsochIn
        || hcc_params2 & HCC2_EUSB2_DIC == 0
    {
        return None;
    }
    let ep = EndpointConfig {
        max_packet: packet & 0x7ff,
        ..ep
    };
    let mut params = endpoint_context_params(speed, ep)?;
    params.max_burst = companion.max_burst;
    params.mult = if !large || intel { companion.mult } else { 0 };
    params.max_esit_payload = companion
        .long_interval
        .filter(|bytes| (1..=burst::MAX_INTERVAL as u32).contains(bytes))?;
    Some(params)
}

impl core::fmt::Debug for Xhci {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Xhci")
            .field("caps", &self.caps)
            .field("running", &self.running)
            .finish_non_exhaustive()
    }
}

impl Xhci {
    /// Read USBSTS. Public for tests / supervisors that want to check
    /// controller health without unsafe MMIO.
    pub fn usbsts(&self) -> u32 {
        // SAFETY: identity-mapped MMIO; OP_USBSTS in-range.
        unsafe { self.mmio.read32(self.op_off + OP_USBSTS) }
    }

    /// In-place recovery from `USBSTS.HCE` (xHCI 1.2 §5.4.2): the
    /// controller signalled an internal protocol error. HCE is RO —
    /// only HCRST clears it (§5.4.1.1). Re-runs the bring-up
    /// register dance (halt → HCRST → CNR clear → re-program
    /// CONFIG/DCBAAP/CRCR/IR0 → RS|INTE) against the *same* DMA
    /// pages we already allocated. Resets the command/event ring
    /// producer/consumer cursors and clears the command-ring TRBs
    /// so the next `submit_command` sees a fresh ring matching
    /// `cmd_pcs = 1`. Defensive: every known cause of HCE in this
    /// driver was fixed (CRCR/ERSTBA write order, IMAN re-write
    /// after MSI-X enable), but a transient hardware fault on real
    /// silicon could still trip HCE — recover instead of giving up.
    fn soft_recover(&self) -> Result<(), XhciError> {
        let slots = self.lock_slots()?;
        if slots.any_reserved() || self.command_completions.lock().active() {
            return Err(XhciError::NotReady);
        }
        // Closes the slot table until the restart completes, so no
        // Address Device attempt or command submission can publish
        // against the half-reset controller. The table is not locked
        // meanwhile: a reset takes up to seconds, and runs the sleep
        // pumps, which may poll a USB task on this very CPU.
        let _resetting = SlotsResetting::begin(slots, &self.slots_resetting);
        self.stop_and_reset_hardware()?;
        self.reprogram_and_restart()
    }

    /// The slot table, for one short step (Linux takes `xhci->lock` for
    /// it). Another CPU that holds it for such a step is waited for:
    /// failing there would leave the caller's slot or endpoint claimed for
    /// good. During a controller reset everybody gets `NotReady`.
    fn lock_slots(
        &self,
    ) -> Result<narf_lib::sync::IrqSafeSpinLockGuard<'_, bulk_owner::Slots>, XhciError> {
        lock_unless_resetting(&self.slots, &self.slots_resetting).ok_or(XhciError::NotReady)
    }

    /// First half of the reset dance: halt the controller and issue
    /// HCRST (the only way to clear HCE, xHCI §5.4.1.1), then wait
    /// for CNR to clear. On success the controller is stopped and
    /// provably performs no further DMA — that is what licenses a
    /// caller to release device DMA pages afterwards. Callers own
    /// the slot-reservation discipline: no command may be submitted
    /// concurrently (submission takes the same reservation and
    /// fails while a recovery holds it).
    fn stop_and_reset_hardware(&self) -> Result<(), XhciError> {
        if self.sleep.retired() {
            return Err(XhciError::NotReady);
        }
        let mmio = &self.mmio;
        let op_off = self.op_off;

        // Halt — clear RS, wait HCH=1.
        // SAFETY: identity-mapped MMIO.
        let cmd = unsafe { mmio.read32(op_off + OP_USBCMD) };
        // SAFETY: same.
        unsafe {
            mmio.write32(op_off + OP_USBCMD, cmd & !USBCMD_RS);
        }
        let _ = narf_scheduler::responsive_spin_until(
            // SAFETY: same.
            || unsafe { mmio.read32(op_off + OP_USBSTS) } & USBSTS_HCH != 0,
            narf_time::Deadline::after_ms(500),
        );

        if self.quirks.zero_64bit_registers {
            quirks::zero_64bit_registers(&self.regs(), self.caps.max_intrs);
        }

        // HCRST — only way to clear HCE (xHCI §5.4.1.1).
        // SAFETY: same.
        unsafe {
            mmio.write32(op_off + OP_USBCMD, USBCMD_HCRST);
        }
        // Intel xHCI quirk: pause 1 ms after writing HCRST before accessing registers.
        let pause_dl = narf_time::Deadline::after_ms(1);
        while !pause_dl.expired() {
            narf_scheduler::sleep_pumps::run();
            core::hint::spin_loop();
        }
        let reset_ok = narf_scheduler::responsive_spin_until(
            // SAFETY: same.
            || unsafe { mmio.read32(op_off + OP_USBCMD) } & USBCMD_HCRST == 0,
            narf_time::Deadline::after_ms(5_000),
        );
        if !reset_ok {
            return Err(XhciError::ResetTimeout);
        }
        if self.quirks.asmedia_flow_control {
            quirks::set_asmedia_flow_control(&self.function);
        }
        let cnr_clear = narf_scheduler::responsive_spin_until(
            // SAFETY: same.
            || unsafe { mmio.read32(op_off + OP_USBSTS) } & USBSTS_CNR == 0,
            narf_time::Deadline::after_ms(5_000),
        );
        if !cnr_clear {
            return Err(XhciError::NotReady);
        }
        Ok(())
    }

    /// Second half of the reset dance: re-program CONFIG / DCBAAP /
    /// CRCR / IR0 against the retained controller DMA pages, reset
    /// the command/event ring cursors, re-plant the command-ring
    /// Link TRB, drain the stale event queues and restart the
    /// controller. Assumes `stop_and_reset_hardware` has completed
    /// (CNR clear, no DMA in flight).
    fn reprogram_and_restart(&self) -> Result<(), XhciError> {
        let mmio = &self.mmio;
        let op_off = self.op_off;

        // Re-program CONFIG.
        // SAFETY: same.
        unsafe {
            mmio.write32(op_off + OP_CONFIG, self.caps.max_slots as u32);
        }

        // Re-program DCBAAP + CRCR. LOW-then-HIGH order — see the
        // comment in `bring_up`: the implementation commits the
        // full 64-bit address on the HIGH write, reading LOW at
        // that moment.
        let dcbaa_phys = self.dcbaa.dma_addr().raw();
        let cmd_phys = self.cmd_ring.dma_addr().raw();
        // SAFETY: same.
        unsafe {
            mmio.write32(op_off + OP_DCBAAP, dcbaa_phys as u32);
            mmio.write32(op_off + OP_DCBAAP + 4, (dcbaa_phys >> 32) as u32);
            mmio.write32(op_off + OP_CRCR, (cmd_phys as u32) | 1);
            mmio.write32(op_off + OP_CRCR + 4, (cmd_phys >> 32) as u32);
        }

        self.reset_event_ring();

        // Re-program IR0.
        let er_phys = self.event_ring.dma_addr().raw();
        let erst_phys = self._erst.dma_addr().raw();
        let ir0 = self.rts_off + IR_BASE_OFF;
        // SAFETY: same. LOW-then-HIGH order on ERDP/ERSTBA — see
        // the matching comment in `bring_up`.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            mmio.write32(ir0 + IR_ERSTSZ, 1);
            mmio.write32(ir0 + IR_ERDP_LO, er_phys as u32);
            mmio.write32(ir0 + IR_ERDP_HI, (er_phys >> 32) as u32);
            mmio.write32(ir0 + IR_ERSTBA_LO, erst_phys as u32);
            mmio.write32(ir0 + IR_ERSTBA_HI, (erst_phys >> 32) as u32);
            mmio.write32(ir0 + IR_IMOD, irq::IMODI);
            mmio.write32(ir0 + IR_IMAN, IMAN_IP | IMAN_IE);
        }

        // Post-HCRST the controller starts the command ring over at the
        // values we just programmed (CRCR.RCS=1), so we mirror that here.
        self.reset_command_ring();

        // Drain any queued events — they're stale (controller-reset
        // wiped its internal state).
        self.cmd_events.lock().clear();
        self.transfer_events.lock().clear();

        // Restart.
        if self.sleep.retired() {
            return Err(XhciError::NotReady);
        }
        dma_wmb();
        // SAFETY: same.
        unsafe {
            mmio.write32(op_off + OP_USBCMD, USBCMD_RS | USBCMD_INTE);
        }
        let running = narf_scheduler::responsive_spin_until(
            // SAFETY: same.
            || unsafe { mmio.read32(op_off + OP_USBSTS) } & USBSTS_HCH == 0,
            narf_time::Deadline::after_ms(1_000),
        );
        if !running {
            return Err(XhciError::StartFailed);
        }
        if self.usbsts() & USBSTS_HCE != 0 {
            // Recovery didn't stick — the trigger condition is still
            // present. Surface as StartFailed so the caller can decide.
            return Err(XhciError::StartFailed);
        }
        Ok(())
    }

    /// Empty the command ring of a halted controller and start over at its
    /// first entry with cycle 1 (Linux `xhci_clear_command_ring`). The
    /// caller points CRCR there.
    fn reset_command_ring(&self) {
        *self.cmd_pcs.lock() = 1;
        *self.cmd_enqueue.lock() = 0;
        // All-zero TRBs have cycle 0, so the controller stops at the first
        // entry that no command was written to. The Link TRB gets cycle 0
        // too; `submit_command_record` sets it when it wraps.
        let words = CMD_RING_TRBS * 4;
        let ring = self.cmd_ring.cpu_mut_ptr::<u32>();
        let base = self.cmd_ring.dma_addr().raw();
        let link = [
            base as u32,
            (base >> 32) as u32,
            0,
            (TRB_TYPE_LINK << TRB_TYPE_SHIFT) | TRB_TC,
        ];
        for word in 0..words {
            let value = match word.checked_sub(words - link.len()) {
                Some(i) => link[i],
                None => 0,
            };
            // SAFETY: `word` is inside the ring page, which this controller
            // owns and does not read while it is halted.
            unsafe { core::ptr::write_volatile(ring.add(word), value) };
        }
        self.cmd_ring.sync(0, words * 4);
        device_dma_barrier();
    }

    /// Empty the event ring of a halted controller and start over at its
    /// first entry with cycle 1 (Linux `xhci_resume`, after its reset). The
    /// caller points ERDP there.
    fn reset_event_ring(&self) {
        // Both halves of the event cursor change as one step: an interrupt or
        // a waiter on another CPU may be demuxing.
        let _publication = self.demux_publication.lock();
        let mut dequeue = self.er_dequeue.lock();
        let mut cycle = self.er_ccs.lock();
        clear_event_ring(&self.event_ring);
        *dequeue = 0;
        *cycle = 1;
        self.er_unpublished.store(0, Ordering::Release);
    }

    /// Whether the controller has signalled an internal error
    /// (USBSTS.HCE) that only a hardware reset clears. Supervisors
    /// poll this to decide between `soft_recover` (no slots owned)
    /// and `recover_controller` (slots owned).
    pub fn needs_recovery(&self) -> bool {
        self.fatal_error.load(Ordering::Acquire) || self.usbsts() & USBSTS_HCE != 0
    }

    /// Whether `error` says that somebody else used the default endpoint, and it
    /// is worth another try. Waits a moment for that.
    pub(crate) async fn try_again(&self, error: XhciError, patience: &narf_time::Deadline) -> bool {
        if error != XhciError::NotReady || patience.expired() || self.needs_recovery() {
            return false;
        }
        narf_time::sleep_ms(1).await;
        true
    }

    /// Mark the controller dead until `recover_controller` resets it
    /// (Linux `xhci_hc_died`), and wake the supervisor that runs the
    /// recovery.
    fn request_recovery(&self, why: &str) {
        if !self.fatal_error.swap(true, Ordering::AcqRel) {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  xhci{}: {} — controller reset requested",
                self.id,
                why
            );
        }
        self.wake_supervisor();
    }

    /// Number of completed full controller recoveries since
    /// bring-up. A change invalidates every slot, binding and
    /// `USBDevice` handle issued before it; supervisors compare the
    /// epoch across their loop iterations to trigger wholesale
    /// re-enumeration.
    pub fn recovery_epoch(&self) -> u64 {
        self.recovery_epoch.load(Ordering::SeqCst)
    }

    /// Full controller recovery with live devices — the path
    /// `soft_recover` refuses (it bails when any slot is reserved).
    ///
    /// Sequence, with the slot table closed throughout
    /// ([`SlotsResetting`]), so command submission and Address
    /// Device fail `NotReady` instead of publishing against a dying
    /// controller:
    ///   1. Invalidate every slot generation — in-flight operations
    ///      fail their next generation check rather than completing
    ///      against wiped state.
    ///   2. Halt + HCRST (`stop_and_reset_hardware`). Once this
    ///      returns, the controller provably performs no DMA.
    ///   3. Release every slot's DMA: zero its DCBAA entry, then
    ///      drop the `Device` (device/input contexts, control ring
    ///      and data pages, per-endpoint rings and buffers). Input
    ///      Context pages from Configure Endpoint attempts were
    ///      already adopted-or-retired by their own `CommandDma`
    ///      contract and are not tracked here.
    ///   4. Drop retained command receipts (their ring is about to
    ///      restart at cursor 0; a stale receipt could alias a
    ///      recycled entry's pointer).
    ///   5. Reset the slot table to all-unused and re-run the
    ///      bring-up register dance (`reprogram_and_restart`)
    ///      against the retained controller DMA (DCBAA page itself,
    ///      command/event rings, ERST, scratchpad).
    ///   6. Bump the recovery epoch and return it. Every pre-reset
    ///      handle is stale by construction: its generation no
    ///      longer exists in any slot.
    ///
    /// On error the controller is left halted with all generations
    /// invalidated — a dead but honest state; a later call may
    /// retry the whole sequence.
    pub fn recover_controller(&self) -> Result<u64, XhciError> {
        let mut slots = self.lock_slots()?;
        slots.invalidate_all();
        let _resetting = SlotsResetting::begin(slots, &self.slots_resetting);

        self.stop_and_reset_hardware()?;

        // DMA is stopped: free every slot's pages. Zero the DCBAA
        // entries first so no retained pointer names a freed page,
        // then drop the Device values outside the devices lock
        // (DmaBuffer release must not run under it longer than
        // necessary, and drop order across slots does not matter).
        let mut drained: alloc::vec::Vec<Device> = alloc::vec::Vec::new();
        {
            let mut devices = self.devices.lock();
            for slot in 1..=self.caps.max_slots {
                if devices.get(usize::from(slot)).is_some_and(Option::is_some) {
                    // SAFETY: DCBAA is a retained 256-entry page;
                    // `slot <= max_slots < 256` is in range. The
                    // controller is halted post-HCRST and cannot
                    // observe the transient value.
                    unsafe {
                        core::ptr::write_volatile(
                            self.dcbaa.cpu_mut_ptr_at::<u64>(u64::from(slot) * 8),
                            0,
                        );
                    }
                }
            }
            self.dcbaa.sync(0, self.dcbaa.len());
            device_dma_barrier();
            for entry in devices.iter_mut() {
                if let Some(device) = entry.take() {
                    drained.push(device);
                }
            }
        }
        drop(drained);

        self.command_completions.lock().clear();
        self.cmd_last_completion.store(0, Ordering::Release);
        // Still closed to everyone else, until the restart completes.
        self.slots.lock().reset();
        self.reprogram_and_restart()?;

        self.stuck_ports.forget();
        self.fatal_error.store(false, Ordering::Release);
        let epoch = self.recovery_epoch.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(epoch)
    }

    /// Bring up the controller far enough that USBCMD.RS = 1.
    ///
    /// # Safety
    /// Caller owns BAR0 exclusively.
    pub unsafe fn bring_up(
        device: &BusDevice,
        cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<Box<Self>, XhciError> {
        // SAFETY: caller-authority.
        let mmio = unsafe { map_bar(device, 0) }.map_err(|_| XhciError::BarMapFailed)?;
        // SAFETY: caller owns BAR0 exclusively.
        unsafe { Self::bring_up_mmio(device, cap, mmio) }
    }

    /// Bring up over an already-mapped register window: the
    /// platform (DT) entry point DWC3 host mode fronts
    /// (#1061), where the xHCI register file is the SoC
    /// window base rather than a PCI BAR.
    ///
    /// # Safety
    /// Caller owns the window exclusively.
    pub unsafe fn bring_up_mmio(
        device: &BusDevice,
        cap: &Cap<BusDeviceCap, Write>,
        mmio: MmioRegion,
    ) -> Result<Box<Self>, XhciError> {
        let dma =
            narf_bus::dma::configure_masked(device, u64::MAX).map_err(|_| XhciError::NoMemory)?;
        if mmio.len < 0x20 {
            return Err(XhciError::BarMapFailed);
        }

        // Read caps.
        // SAFETY: identity-mapped MMIO, BAR0 length checked above.
        let hci = unsafe { mmio.read32(CAP_CAPLENGTH) };
        let caplength = (hci & 0xFF) as u8;
        let hciversion = (hci >> 16) as u16;
        if hci == u32::MAX
            || hci == 0
            || u64::from(caplength) < 0x20
            || u64::from(caplength) + 0x40 > mmio.len
        {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  xhci: {:04x}:{:04x} invalid CAPLENGTH/HCI ({:#010x}, bar_len={:#x})",
                device.id.vendor,
                device.id.device,
                hci,
                mmio.len,
            );
            return Err(XhciError::NotReady);
        }
        // SAFETY: same.
        let p1 = unsafe { mmio.read32(CAP_HCSPARAMS1) };
        let max_slots = (p1 & 0xFF) as u8;
        let max_intrs = ((p1 >> 8) & 0x7FF) as u16;
        let max_ports = ((p1 >> 24) & 0xFF) as u8;
        // SAFETY: same.
        let dboff = unsafe { mmio.read32(CAP_DBOFF) } & !0x3;
        // SAFETY: same.
        let rtsoff = unsafe { mmio.read32(CAP_RTSOFF) } & !0x1F;
        // HCCPARAMS1 (§5.3.6). Bit 2 = CSZ (Context Size): 0 = 32-byte
        // contexts, 1 = 64-byte contexts. Stage-5 driver implements
        // 32-byte only — 64-byte controllers (rare on PC silicon)
        // bring_up succeeds but Address Device returns a fixed
        // CmdFailed code so the test surface flags it.
        // SAFETY: same.
        let hcc1 = unsafe { mmio.read32(CAP_HCCPARAMS1) };
        let csz_64byte = (hcc1 & (1 << 2)) != 0;
        let max_psa_size = ((hcc1 >> 12) & 0xF) as u8;
        // HCCPARAMS1.AC64 (bit 0): 1 = 64-bit DMA addresses supported,
        // 0 = controller can only consume <4 GiB phys addrs. The
        // driver hands the controller `alloc_coherent` buffers
        // straight from `DomainId::HOST`, which does NOT cap to
        // 32-bit on a 64-bit kernel; if AC64=0 the controller would
        // truncate the high 32 bits of any DCBAA/Command-Ring/ERST
        // pointer and corrupt arbitrary DRAM. Renoir + Phoenix are
        // AC64=1 (verified on the bring-up laptops); refuse bring-up
        // on AC64=0 hardware so the failure is loud rather than
        // silent corruption. xHCI 1.2 §5.3.6 + Linux
        // `drivers/usb/host/xhci.c:xhci_gen_setup` rejects AC64=0
        // when DMA mask can't be 32-bit-only.
        use core::fmt::Write as _;
        let ac64 = (hcc1 & 0x1) != 0;
        let _ = writeln!(
            narf_console::Writer,
            "  xhci: HCCPARAMS1={:#010x} AC64={} CSZ={}",
            hcc1,
            ac64 as u32,
            csz_64byte as u32,
        );
        if !ac64 {
            // Hard fail. The alternative (filtering alloc_coherent to
            // <4 GiB) needs a DMA-pool plumbing pass that doesn't
            // exist yet; keeping the failure mode predictable here.
            let _ = writeln!(
                narf_console::Writer,
                "  xhci: AC64=0 — controller can't address 64-bit DMA, refusing bring-up",
            );
            return Err(XhciError::NotReady);
        }

        // ── Extended Capabilities walk ─────────────────────────────
        // HCCPARAMS1[31:16] holds xECP, the offset to the first
        // Extended Capability in DWORD units from the *MMIO base*
        // (xHCI §7). Each cap header: byte0 = id, byte1 = next
        // (DWORDs from this cap, 0 terminates the list). We scan
        // for cap id 2 (Supported Protocol) which describes a
        // contiguous range of port numbers + their USB version.
        let mut port_protocols = vec![0u8; 256].into_boxed_slice();
        let mut l1_ports = vec![L1Port::None; 256].into_boxed_slice();
        let mut usb3_min_rev = 0u8;
        let mut port_siblings = vec![0u8; 256].into_boxed_slice();
        // Up to four Supported Protocol caps in practice (USB2 +
        // USB3 each per host-controller half on some xHCIs). Track
        // (major, port_off, port_count) so we can zip-pair them
        // after the scan.
        let mut proto_caps: [(u8, usize, usize); 4] = [(0, 0, 0); 4];
        let mut proto_caps_n: usize = 0;
        let xecp_dwords = (hcc1 >> 16) & 0xFFFF;
        if xecp_dwords != 0 {
            let mut cap_off = (xecp_dwords as u64) * 4;
            // Hard cap iterations; spec says lists terminate but
            // a malformed table shouldn't hang us forever.
            for _ in 0..32 {
                if cap_off + 16 > mmio.len {
                    break;
                }
                // SAFETY: identity-mapped MMIO region.
                let hdr = unsafe { mmio.read32(cap_off) };
                let cap_id = (hdr & 0xFF) as u8;
                let next_dwords = ((hdr >> 8) & 0xFF) as u64;
                match cap_id {
                    1 => {
                        // Audit F-08: USB Legacy Support
                        // Capability (xHCI 1.2 §7.1). BIOS owns
                        // the controller via SMM until we set
                        // HC OS Owned (bit 24) and wait for
                        // HC BIOS Owned (bit 16) to clear. SMI
                        // arbitration during halt/reset can
                        // corrupt MMIO writes — a known cause
                        // of CmdFailed(4) on real laptops where
                        // BIOS pre-arms USB legacy emulation.
                        // SAFETY: same.
                        let cur = unsafe { mmio.read32(cap_off) };
                        // Set OS Owned (bit 24) without
                        // disturbing other bits.
                        // SAFETY: same.
                        unsafe {
                            mmio.write32(cap_off, cur | (1 << 24));
                        }
                        // Wait up to 5s for BIOS to release.
                        // responsive_spin_until keeps cursor/FB/serial
                        // alive while the BIOS hand-off SMI runs;
                        // wall-clock budget is now explicit instead
                        // of a CPU-clock-dependent iter count.
                        let released = narf_scheduler::responsive_spin_until(
                            // SAFETY: same.
                            || unsafe { mmio.read32(cap_off) } & (1 << 16) == 0,
                            narf_time::Deadline::after_ms(5_000),
                        );
                        // If BIOS never released, force-clear by
                        // writing 0 to the BIOS-Owned bit (we
                        // own it now regardless). Spec: stale
                        // BIOS may not clear it.
                        if !released {
                            // SAFETY: same.
                            let cur = unsafe { mmio.read32(cap_off) };
                            // SAFETY: same.
                            unsafe {
                                mmio.write32(cap_off, cur & !(1u32 << 16));
                            }
                        }
                        // Mask all SMI sources in USBLEGCTLSTS
                        // (cap_off + 4): bits 0-12 are SMI
                        // enables; bits 16-31 are SMI status
                        // (RW1C). Clear status, disable SMIs.
                        // SAFETY: same.
                        let ctlsts = unsafe { mmio.read32(cap_off + 4) };
                        // Preserve reserved bits; clear enables
                        // (low half) + W1C status (high half).
                        // SAFETY: same.
                        unsafe {
                            mmio.write32(cap_off + 4, ctlsts & 0xFFFF_0000);
                        }
                    }
                    2 => {
                        // Supported Protocol Capability layout:
                        //   +0x00  cap_hdr (id=2, next, MinorRev, MajorRev)
                        //   +0x04  Name string ("USB ", LE)
                        //   +0x08  Compatible Port Offset (byte0) +
                        //          Compatible Port Count (byte1) +
                        //          Protocol Defined (bytes 2..4)
                        //   +0x0C  Protocol Slot Type
                        let major = ((hdr >> 24) & 0xFF) as u8;
                        if major == 3 {
                            // xhci_add_in_port: the root hub keeps the
                            // highest minor revision.
                            usb3_min_rev = usb3_min_rev.max(((hdr >> 16) & 0xFF) as u8);
                        }
                        // SAFETY: same.
                        let pinfo = unsafe { mmio.read32(cap_off + 0x08) };
                        let port_off = (pinfo & 0xFF) as usize;
                        let port_count = ((pinfo >> 8) & 0xFF) as usize;
                        for i in 0..port_count {
                            let p = port_off + i;
                            if p > 0 && p < 256 {
                                port_protocols[p] = major;
                                l1_ports[p] = l1::port_of(major, pinfo);
                            }
                        }
                        if proto_caps_n < proto_caps.len() {
                            proto_caps[proto_caps_n] = (major, port_off, port_count);
                            proto_caps_n += 1;
                        }
                    }
                    _ => {}
                }
                if next_dwords == 0 {
                    break;
                }
                cap_off += next_dwords * 4;
            }
        }

        // Zip-pair USB2 ↔ USB3 Supported Protocol caps. Two caps with
        // matching port_count (one major=2, one major=3) describe the
        // same physical ports at different logical PORTSC indices.
        // Pair them by intra-range index — xHCI 1.2 §7.2.2 names no
        // explicit pairing field, but in practice every implementation
        // (Intel, AMD, ASMedia, VIA) lays the USB2 and USB3 sub-ranges
        // such that range-relative index identifies the same physical
        // receptacle. If port_counts differ we pair the overlap and
        // leave the unmatched tail with no sibling.
        let mut idx_usb2: Option<usize> = None;
        let mut idx_usb3: Option<usize> = None;
        for (i, (major, _, _)) in proto_caps[..proto_caps_n].iter().enumerate() {
            match major {
                2 if idx_usb2.is_none() => idx_usb2 = Some(i),
                3 if idx_usb3.is_none() => idx_usb3 = Some(i),
                _ => {}
            }
        }
        if let (Some(i2), Some(i3)) = (idx_usb2, idx_usb3) {
            let (_, off2, n2) = proto_caps[i2];
            let (_, off3, n3) = proto_caps[i3];
            let n = n2.min(n3);
            for i in 0..n {
                let p2 = off2 + i;
                let p3 = off3 + i;
                if p2 > 0 && p2 < 256 && p3 > 0 && p3 < 256 {
                    port_siblings[p2] = p3 as u8;
                    port_siblings[p3] = p2 as u8;
                }
            }
        }

        let caps = XhciCaps {
            caplength,
            hciversion,
            max_slots,
            max_intrs,
            max_ports,
            dboff,
            rtsoff,
        };
        let op_off = caplength as u64;

        // quirk_usb_handoff_xhci: the ports that an EHCI controller shares
        // go to this one.
        let function = quirks::Function::new(*cap, *device);
        let quirks = quirks::Quirks::probe(&function, dma.iommu_domain().is_some());
        if quirks.shared_ports {
            quirks::take_shared_ports(&function);
        }

        // Halt the controller (R/S = 0) before reset.
        // SAFETY: identity-mapped MMIO.
        let cmd = unsafe { mmio.read32(op_off + OP_USBCMD) };
        // SAFETY: same.
        unsafe {
            mmio.write32(op_off + OP_USBCMD, cmd & !USBCMD_RS);
        }
        // Wait for HCH = 1. responsive_spin_until keeps cursor/FB
        // alive while the controller halts. xHCI 1.2 §5.4.1.1 says
        // the controller must halt within 16 ms of clearing R/S; use
        // a 500 ms budget so a slow controller still has headroom.
        let _ = narf_scheduler::responsive_spin_until(
            // SAFETY: same.
            || unsafe { mmio.read32(op_off + OP_USBSTS) } & USBSTS_HCH != 0,
            narf_time::Deadline::after_ms(500),
        );

        if quirks.zero_64bit_registers {
            let regs = sleep::MmioRegs {
                mmio,
                op_off,
                rts_off: u64::from(rtsoff),
            };
            quirks::zero_64bit_registers(&regs, max_intrs);
        }

        // Reset.
        // SAFETY: same.
        unsafe {
            mmio.write32(op_off + OP_USBCMD, USBCMD_HCRST);
        }
        // Intel xHCI quirk: pause 1 ms after writing HCRST before accessing registers.
        let pause_dl = narf_time::Deadline::after_ms(1);
        while !pause_dl.expired() {
            narf_scheduler::sleep_pumps::run();
            core::hint::spin_loop();
        }
        // responsive_spin_until ticks sleep_pumps across HCRST
        // self-clear. xHCI §4.2: HCRST should self-clear within
        // 100 ms on a healthy controller; allow 5,000 ms for slow firmware.
        let reset_ok = narf_scheduler::responsive_spin_until(
            // SAFETY: same.
            || unsafe { mmio.read32(op_off + OP_USBCMD) } & USBCMD_HCRST == 0,
            narf_time::Deadline::after_ms(5_000),
        );
        if !reset_ok {
            return Err(XhciError::ResetTimeout);
        }
        if quirks.asmedia_flow_control {
            quirks::set_asmedia_flow_control(&function);
        }
        // Wait for CNR = 0. xHCI §4.2: post-reset the controller may
        // hold CNR for up to ~1 s while it loads device-context
        // structures and runs internal POST; allow 5,000 ms for slow firmware.
        let cnr_clear = narf_scheduler::responsive_spin_until(
            // SAFETY: same.
            || unsafe { mmio.read32(op_off + OP_USBSTS) } & USBSTS_CNR == 0,
            narf_time::Deadline::after_ms(5_000),
        );
        if !cnr_clear {
            return Err(XhciError::NotReady);
        }

        // Set CONFIG.MAX_SLOTS_EN to the controller-supported max.
        // SAFETY: same.
        unsafe {
            mmio.write32(op_off + OP_CONFIG, max_slots as u32);
        }

        // Allocate the Device Context Base Address Array. Spec
        // requires a 64-byte-aligned (max_slots+1) * 8-byte array.
        // One 4 KiB page covers up to 511 slots — plenty.
        let dcbaa =
            dma_alloc_coherent(&dma, 4096, DomainId::HOST).map_err(|_| XhciError::NoMemory)?;
        let dcbaa_phys = dcbaa.dma_addr().raw();

        // Allocate the Command Ring. 4 KiB = 256 TRBs (each 16 bytes).
        // Place a Link TRB at slot N-1 with TC=1 pointing back at the
        // start so submit_command can wrap (audit F-39). Initialise
        // the link's cycle bit to 0 — submit_command flips it (and
        // toggles the producer cycle state) the first time it wraps,
        // matching the controller's PCS=1 dequeue state.
        let cmd_ring =
            dma_alloc_coherent(&dma, 4096, DomainId::HOST).map_err(|_| XhciError::NoMemory)?;
        let cmd_phys = cmd_ring.dma_addr().raw();
        let cmd_link_off = ((CMD_RING_TRBS - 1) * 16) as u64;
        let cmd_link_addr = cmd_phys + cmd_link_off;
        let cmd_link_d3 = (TRB_TYPE_LINK << TRB_TYPE_SHIFT) | TRB_TC;
        // SAFETY: identity-mapped DMA, in-page.
        unsafe {
            core::ptr::write_volatile(
                (cmd_ring).cpu_mut_ptr_at::<u32>((cmd_link_addr) - (cmd_ring).dma_addr().raw()),
                cmd_phys as u32,
            );
            core::ptr::write_volatile(
                (cmd_ring).cpu_mut_ptr_at::<u32>((cmd_link_addr + 4) - (cmd_ring).dma_addr().raw()),
                (cmd_phys >> 32) as u32,
            );
            core::ptr::write_volatile(
                (cmd_ring).cpu_mut_ptr_at::<u32>((cmd_link_addr + 8) - (cmd_ring).dma_addr().raw()),
                0,
            );
            core::ptr::write_volatile(
                (cmd_ring)
                    .cpu_mut_ptr_at::<u32>((cmd_link_addr + 12) - (cmd_ring).dma_addr().raw()),
                cmd_link_d3,
            );
        }

        // Optional: allocate scratchpad buffers if MAX_SCRATCHPAD_BUFS
        // is non-zero.
        // SAFETY: same.
        let p2 = unsafe { mmio.read32(0x08) }; // HCSPARAMS2
        let max_scratch_hi = (p2 >> 21) & 0x1F;
        let max_scratch_lo = (p2 >> 27) & 0x1F;
        let max_scratch = (max_scratch_hi << 5) | max_scratch_lo;
        let mut scratch_pages: alloc::vec::Vec<DmaBuffer> = alloc::vec::Vec::new();
        let scratch = if max_scratch > 0 {
            // One page holds 512 8-byte pointers — plenty for any
            // realistic scratchpad count (max 1023 per spec).
            let sb =
                dma_alloc_coherent(&dma, 4096, DomainId::HOST).map_err(|_| XhciError::NoMemory)?;
            let sb_phys = sb.dma_addr().raw();
            // PAGESIZE register tells us the natural scratchpad
            // page size; xHCI 1.2 §5.4.3 says it's a bitmap where
            // bit n means "supports 4 KiB << n". Use the lowest
            // set bit. Almost every controller advertises bit 0
            // (4 KiB); this is correct fallback.
            // SAFETY: identity-mapped MMIO.
            let pagesize_bits = unsafe { mmio.read32(op_off + OP_PAGESIZE) } & 0xFFFF;
            if pagesize_bits == 0 {
                return Err(XhciError::NotReady);
            }
            let page_shift = pagesize_bits.trailing_zeros();
            let page_size = 4096usize << page_shift;
            // Allocate ALL scratchpads (audit F-02 — pre-fix
            // capped at 8, under-provisioning controllers reporting
            // more) and KEEP them alive in scratch_pages
            // (audit F-01 — pre-fix dropped them, dangling
            // controller pointers).
            scratch_pages.reserve(max_scratch as usize);
            for i in 0..max_scratch as usize {
                let p = dma_alloc_coherent(&dma, page_size, DomainId::HOST)
                    .map_err(|_| XhciError::NoMemory)?;
                // SAFETY: identity-mapped DMA.
                unsafe {
                    core::ptr::write_volatile(
                        (sb).cpu_mut_ptr_at::<u64>(
                            (sb_phys + (i * 8) as u64) - (sb).dma_addr().raw(),
                        ),
                        p.dma_addr().raw(),
                    );
                }
                scratch_pages.push(p);
            }
            // Plant the scratchpad-buffer-array pointer at DCBAA[0].
            // SAFETY: identity-mapped DCBAA page.
            unsafe {
                core::ptr::write_volatile(dcbaa.cpu_mut_ptr::<u64>(), sb_phys);
            }
            Some(sb)
        } else {
            None
        };

        // Program DCBAAP + CRCR. Order: LOW-dword first, then HIGH.
        // CRCR specifically: xHCI 1.2 §5.4.5 / §4.9.3 describe the
        // Command Ring Pointer as a 64-bit register where the HIGH
        // dword write commits the ring-fetch state. An implementation
        // that latches CRP on the HIGH write reads the LOW dword at
        // that moment; HIGH-first would therefore initialise the
        // command-ring base at `(LOW=0 | HIGH=<our value>)` because
        // LOW wasn't yet stored, leaving the controller fetching
        // garbage TRBs from physical address 0. The first doorbell
        // then trips internal HC error. LOW-then-HIGH stages LOW
        // before the latch, so HIGH commits the correct full 64-bit
        // address. DCBAAP is plain RW (no commit-on-write side
        // effect) but follows the same pattern for symmetry.
        // SAFETY: same.
        unsafe {
            mmio.write32(op_off + OP_DCBAAP, dcbaa_phys as u32);
            mmio.write32(op_off + OP_DCBAAP + 4, (dcbaa_phys >> 32) as u32);
            // CRCR: bit 0 = Ring Cycle State (we use 1).
            mmio.write32(op_off + OP_CRCR, (cmd_phys as u32) | 1);
            mmio.write32(op_off + OP_CRCR + 4, (cmd_phys >> 32) as u32);
        }

        // ── Event ring setup (§4.9.4) ─────────────────────────────
        //
        // One segment of `ER_SEG_TRBS` entries. The Event Ring
        // Segment Table (ERST) gets one entry pointing at the
        // segment with the segment size in dword2[15:0]. ERSTSZ is
        // programmed before ERSTBA per spec §5.5.2.3.2 so the
        // controller knows how big the table is when it walks it.
        let event_ring =
            dma_alloc_coherent(&dma, 4096, DomainId::HOST).map_err(|_| XhciError::NoMemory)?;
        let er_phys = event_ring.dma_addr().raw();
        let erst =
            dma_alloc_coherent(&dma, 4096, DomainId::HOST).map_err(|_| XhciError::NoMemory)?;
        let erst_phys = erst.dma_addr().raw();
        // ERST entry layout (16 bytes, §6.5):
        //   +0  Ring Segment Base (64-bit, 64-byte aligned)
        //   +8  Ring Segment Size (low 16 bits = TRB count)
        //   +12 reserved
        // SAFETY: identity-mapped DMA page — fresh from
        // alloc_coherent, exclusive to this driver.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            core::ptr::write_volatile(erst.cpu_mut_ptr::<u64>(), er_phys);
            core::ptr::write_volatile(erst.cpu_mut_ptr_at::<u32>(8), ER_SEG_TRBS as u32);
            core::ptr::write_volatile(erst.cpu_mut_ptr_at::<u32>(12), 0);
        }

        // Program interrupter 0: ERSTSZ = 1 (one segment), ERSTBA =
        // erst_phys, ERDP = er_phys (initial dequeue == segment
        // base). IMAN: clear IP, set IE. IMOD = 0 (no moderation
        // for bring-up).
        let ir0 = rtsoff as u64 + IR_BASE_OFF;
        // SAFETY: identity-mapped MMIO.
        // Order matters: ERSTSZ first (sizes the table — xHCI 1.2
        // §5.5.2.3.2 says ERSTSZ shall be programmed before ERSTBA).
        // ERDP before ERSTBA (the dequeue must be valid by the time
        // the controller starts walking events). For the 64-bit
        // pairs we write LOW-then-HIGH because the spec describes
        // ERSTBA as latched on the HIGH write (§5.5.2.3.2): the
        // controller reads the LOW dword at that moment to compute
        // the segment-table base. HIGH-first would cause the
        // controller to read LOW=0 and disable the event ring
        // (erstba=0 ⇒ er_size=0), so transfer events never reach
        // the driver and every command times out. Same hazard as
        // CRCR earlier.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            mmio.write32(ir0 + IR_ERSTSZ, 1);
            mmio.write32(ir0 + IR_ERDP_LO, er_phys as u32);
            mmio.write32(ir0 + IR_ERDP_HI, (er_phys >> 32) as u32);
            mmio.write32(ir0 + IR_ERSTBA_LO, erst_phys as u32);
            mmio.write32(ir0 + IR_ERSTBA_HI, (erst_phys >> 32) as u32);
            mmio.write32(ir0 + IR_IMOD, irq::IMODI);
            // Leave IE=0 and INTE=0 until the IDT vector is installed and
            // this controller is published in CONTROLLERS (arm_interrupts).
            mmio.write32(ir0 + IR_IMAN, IMAN_IP);
        }

        // Run! Leave INTE=0 for now — arm_interrupts sets USBCMD.INTE and
        // IR_IMAN.IE only after the ISR is registered and CONTROLLERS has
        // this instance, preventing an early MSI from wedging IMAN.IP=1.
        dma_wmb();
        // SAFETY: same.
        unsafe {
            mmio.write32(op_off + OP_USBCMD, USBCMD_RS);
        }
        // Wait for HCH = 0. responsive_spin_until keeps cursor/FB
        // alive across the start. xHCI 1.2 §5.4.1.1 says the
        // controller starts running within ~16 ms of setting R/S;
        // 100 ms gives slow QEMU/firmware variants headroom.
        let running = narf_scheduler::responsive_spin_until(
            // SAFETY: same.
            || unsafe { mmio.read32(op_off + OP_USBSTS) } & USBSTS_HCH == 0,
            narf_time::Deadline::after_ms(1_000),
        );
        if !running {
            return Err(XhciError::StartFailed);
        }
        // Power every root-hub port. HCCPARAMS1.PPC (bit 3) = 1
        // means port power is software-controlled — ports come up
        // unpowered and SW must write PORTSC.PP=1 before any device
        // will report a connection (xHCI 1.2 §4.19.4). On AMD FCH
        // xHCI (1022:1639 on Renoir / similar on Phoenix) PPC=1,
        // which is why this Renoir laptop's xHCI saw zero connected
        // devices despite the BAR mapping correctly.
        //
        // Write PP=1 unconditionally — when PPC=0 it's a no-op
        // (the bit is RO-as-set). Mask off the change-status
        // (RW1C) bits so we don't accidentally clear them.
        for port in 1..=max_ports {
            let port_off = op_off + OP_PORTSC_BASE + ((port as u64 - 1) * PORT_REGS_STRIDE);
            // SAFETY: identity-mapped MMIO; port range bounded by
            // HCSPARAMS1.MaxPorts.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            let cur = unsafe { mmio.read32(port_off) };
            // Mask change bits AND PED so the PP-set write doesn't
            // double as an accidental "port enabled" write. PED
            // (bit 1) is RW1C; writing 1 disables the port — the
            // pre-fix expression left PED unmasked, so any port the
            // controller already enabled would be torn down by the
            // very write that was supposed to power it. Matches the
            // PORTSC write hygiene in `port_reset_once`.
            let to_write = ((cur & !PORTSC_CHG_MASK) & !PORTSC_PED) | PORTSC_PP;
            // SAFETY: same.
            unsafe {
                mmio.write32(port_off, to_write);
            }
        }
        // xHCI §4.19.4: after asserting PP, give the chipset time
        // to bring VBUS up + detect any attached device. AMD FCH
        // rate-matching hubs (Renoir / Phoenix) take 50-100 ms
        // before CCS asserts on a populated port; the 20 ms budget
        // we used pre-fix caught nothing on real silicon. Poll
        // PORTSC.CCS across every port up to a 150 ms wall-clock
        // bound; exit as soon as any port reports CCS=1, or hit
        // the full window when nothing is attached.
        //
        // Reference: Linux `drivers/usb/host/xhci-hub.c`'s
        // `xhci_hub_control` PORT_RESET path which debounces port
        // status reads against a similar window before reporting
        // GetPortStatus.
        let _ = narf_scheduler::responsive_spin_until(
            || {
                for port in 1..=max_ports {
                    let port_off = op_off + OP_PORTSC_BASE + ((port as u64 - 1) * PORT_REGS_STRIDE);
                    // SAFETY: identity-mapped MMIO; port range
                    // bounded by HCSPARAMS1.MaxPorts.
                    // SAFETY: Valid MMIO bounds or trusted driver environment
                    let v = unsafe { mmio.read32(port_off) };
                    if v & PORTSC_CCS != 0 {
                        return true;
                    }
                }
                false
            },
            narf_time::Deadline::after_ms(150),
        );
        // Log per-port post-PP state so dmesg shows which root-hub
        // ports actually saw VBUS + a device. Distinguishes
        // "PP never asserted" from "PP asserted but nothing
        // attached" — the latter is the Renoir+internal-touchpad
        // hypothesis (TP wired to an internal port that should
        // come up CCS=1 once powered).
        let mut connected = 0u32;
        for port in 1..=max_ports {
            let port_off = op_off + OP_PORTSC_BASE + ((port as u64 - 1) * PORT_REGS_STRIDE);
            // SAFETY: same — bounded by MaxPorts.
            let v = unsafe { mmio.read32(port_off) };
            let pp = (v & PORTSC_PP) != 0;
            let ccs = (v & PORTSC_CCS) != 0;
            let pls = (v & PORTSC_PLS_MASK) >> 5;
            if ccs {
                connected += 1;
            }
            let _ = writeln!(
                narf_console::Writer,
                "  xhci: port {} pp={} ccs={} pls={} portsc={:#010x}",
                port,
                pp as u32,
                ccs as u32,
                pls,
                v,
            );
        }
        let _ = writeln!(
            narf_console::Writer,
            "  xhci: {} of {} root-hub port(s) connected after PP=1",
            connected,
            max_ports,
        );
        // Drain any boot-time PORT_STATUS_CHANGE events the
        // controller posts on the RS-edge (one per port that came
        // up with CCS=1). Brief settle, then a cycle-bit walk over
        // the event ring; advance ERDP past the drained slots and
        // ack USBSTS.EINT + IMAN.IP so the first user-issued
        // command sees a clean interrupt state.
        //
        // Wait for EINT only — pre-fix the predicate also tripped
        // on USBSTS.HCE (Host Controller Error), so an HCE storm
        // during bring-up exited the settle window in microseconds
        // and pretended the controller was happy. HCE is RO; the
        // explicit check below treats HCE as a hard bring-up
        // failure.
        let _ = narf_scheduler::responsive_spin_until(
            // SAFETY: same.
            || unsafe { mmio.read32(op_off + OP_USBSTS) } & USBSTS_EINT != 0,
            narf_time::Deadline::after_ms(50),
        );
        // SAFETY: identity-mapped MMIO.
        let usbsts_after_settle = unsafe { mmio.read32(op_off + OP_USBSTS) };
        if usbsts_after_settle & USBSTS_HCE != 0 {
            let _ = writeln!(
                narf_console::Writer,
                "  xhci: HCE asserted during PP-settle (USBSTS={:#010x}); aborting bring-up",
                usbsts_after_settle,
            );
            return Err(XhciError::NotReady);
        }
        let mut drained_evs = 0usize;
        loop {
            let trb_off = (drained_evs * 16) as u64;
            let er_addr = event_ring.dma_addr().raw() + trb_off;
            // SAFETY: identity-mapped DMA.
            let d3 = unsafe {
                core::ptr::read_volatile(
                    (event_ring).cpu_ptr_at::<u32>((er_addr + 12) - (event_ring).dma_addr().raw()),
                )
            };
            if d3 & TRB_CYCLE_BIT == 0 {
                break;
            }
            drained_evs += 1;
            if drained_evs >= ER_SEG_TRBS {
                break;
            }
        }
        // ERDP must point inside the segment. If the drain consumed
        // the whole segment, wrap to slot 0 — same path `poll_event`
        // takes when the SW dequeue cursor crosses the segment.
        let erdp_slot = if drained_evs >= ER_SEG_TRBS {
            0
        } else {
            drained_evs
        };
        let new_deq_phys = event_ring.dma_addr().raw() + (erdp_slot as u64) * 16;
        let ir0 = rtsoff as u64 + IR_BASE_OFF;
        // SAFETY: identity-mapped MMIO.
        unsafe {
            mmio.write32(ir0 + IR_ERDP_HI, (new_deq_phys >> 32) as u32);
            mmio.write32(ir0 + IR_ERDP_LO, (new_deq_phys as u32) | (ERDP_EHB as u32));
            let cur = mmio.read32(ir0 + IR_IMAN);
            mmio.write32(ir0 + IR_IMAN, cur | IMAN_IP);
            mmio.write32(op_off + OP_USBSTS, USBSTS_EINT);
        }

        // Try MSI-X first, then standard MSI, fall back to legacy INTx via PCI _PRT +
        // IOAPIC programming, fall back to polling if none work.
        // Cap-walking failures, firmware MSI-X disable bits, and
        // platforms whose firmware never enabled MSI-X all land in
        // the MSI/INTx path. PCIe Base Spec §6.1 (MSI-X Capability) +
        // §6.1.4 (INTx Emulation) describe the fallback contract.
        //   <https://pcisig.com/specifications/pciexpress/>
        // Platform (DT) controllers have no PCI MSI/INTx to
        // enable; they run polling until a DT interrupt
        // binding lands (#1061).
        let (msix, irq_vector, irq_mode) = if matches!(device.kind, BusKind::DtPlatform { .. }) {
            (None, None, IrqMode::Polling)
        } else {
            match Self::try_enable_msix(cap, device) {
                Ok((tbl, v)) => (Some(tbl), Some(v), IrqMode::Msix),
                Err(_) => match Self::try_enable_msi(cap, device) {
                    Ok(v) => (None, Some(v), IrqMode::Msi),
                    Err(_) => match Self::try_install_intx(cap, device) {
                        Some(v) => (None, Some(v), IrqMode::Intx),
                        None => (None, None, IrqMode::Polling),
                    },
                },
            }
        };

        // Boxed here: it is handed on twice before it is registered, and a copy
        // on the stack each time is more than a frame may have.
        Ok(Box::new(Self {
            dma,
            mmio,
            caps,
            intel: device.id.vendor == INTEL_VENDOR,
            op_off,
            rts_off: rtsoff as u64,
            db_off: dboff as u64,
            csz_64byte,
            max_psa_size,
            port_protocols,
            l1_ports,
            usb3_min_rev,
            port_siblings,
            dcbaa,
            cmd_ring,
            event_ring,
            _erst: erst,
            _scratch: scratch,
            _scratch_pages: scratch_pages,
            cmd_pcs: IrqSafeSpinLock::new(1),
            cmd_enqueue: IrqSafeSpinLock::new(0),
            // After the boot-time drain, SW state has to match the
            // HW ERDP we just wrote. Pre-fix the drain advanced HW
            // ERDP past `drained_evs` slots but left `er_dequeue=0`
            // / `er_ccs=1`, so the first `poll_event` re-read slot 0
            // (still cycle=1 from the boot PSCE) and reported it as a
            // valid event — turning every drained TRB into a stale
            // duplicate. Initialise SW state from the drain count.
            // If the drain filled the segment (rare on boot, but the
            // loop's outer break is `drained_evs >= ER_SEG_TRBS`),
            // wrap dequeue to 0 and flip CCS to match `poll_event`'s
            // wrap-toggle path; otherwise CCS stays 1 because the
            // drain only stops on the first cycle=0 slot.
            er_ccs: IrqSafeSpinLock::new(if drained_evs >= ER_SEG_TRBS { 0 } else { 1 }),
            er_unpublished: core::sync::atomic::AtomicUsize::new(0),
            er_dequeue: IrqSafeSpinLock::new(if drained_evs >= ER_SEG_TRBS {
                0
            } else {
                drained_evs
            }),
            devices: IrqSafeSpinLock::new(alloc::vec::Vec::new()),
            slots: IrqSafeSpinLock::new(bulk_owner::Slots::new()),
            slots_resetting: core::sync::atomic::AtomicBool::new(false),
            command_completions: IrqSafeSpinLock::new(completion::Commands::new(CMD_RING_TRBS)),
            // Pre-allocate to MAX_DEPTH (64) so the ISR's
            // `push_back` from `demux_one_event` never grows the
            // VecDeque — VecDeque::push_back triggers the
            // Sleepable allocator on growth, which panics from
            // IRQ context. Matches the cap enforced in
            // demux_one_event (line 1814: `if g.len() >= MAX_DEPTH
            // { pop_front; }`). Future events recycle slots
            // without ever realloc'ing.
            cmd_events: IrqSafeSpinLock::new(alloc::collections::VecDeque::with_capacity(64)),
            transfer_events: IrqSafeSpinLock::new(alloc::collections::VecDeque::with_capacity(64)),
            demux_publication: IrqSafeSpinLock::new(()),
            events_overflowed: core::sync::atomic::AtomicU32::new(0),
            stray_events: core::sync::atomic::AtomicU32::new(0),
            timeouts: core::sync::atomic::AtomicU32::new(0),
            recovery_epoch: core::sync::atomic::AtomicU64::new(0),
            running: true,
            msix,
            irq_mode,
            irq_vector,
            id: 0,
            bus_addr: device.addr,
            supervisor_waker: IrqSafeSpinLock::new(None),
            supervisor_kicks: AtomicU64::new(0),
            supervisor_waiters: narf_lib::readiness::WaitQueue::new(),
            port_events: AtomicU64::new(0),
            endpoint_wakers: IrqSafeSpinLock::new(TcbVec::new()),
            cmd_abort_active: core::sync::atomic::AtomicBool::new(false),
            cmd_last_completion: AtomicU64::new(0),
            fatal_error: core::sync::atomic::AtomicBool::new(false),
            quirks,
            function,
            stuck_ports: stuck_ports::StuckPorts::new(),
            sleep: sleep::Sleep::new(),
        }))
    }

    /// Arm interrupter 0 (`IMAN.IE`, `USBCMD.INTE`) and clear PCI
    /// `INTX_DISABLE` if legacy INTx was selected. Called from [`probe`]
    /// only after the ISR is installed and `self` is registered in
    /// `CONTROLLERS`, then drains + acknowledges any event latched
    /// during bring-up so edge-triggered MSI/MSI-X never wedges with
    /// `IMAN.IP=1`.
    fn arm_interrupts(&self, device: &BusDevice, cap: &Cap<BusDeviceCap, Write>) {
        if self.irq_mode == IrqMode::Polling {
            return;
        }
        if self.irq_mode == IrqMode::Intx {
            let _ = narf_bus::pci::clear_command(cap, device, narf_bus::pci::cmd::INTX_DISABLE);
        }
        let ir0 = self.rts_off + IR_BASE_OFF;
        // SAFETY: Valid MMIO bounds or trusted driver environment; `self`
        // is already visible to `xhci_isr` via CONTROLLERS.
        unsafe {
            let iman = self.mmio.read32(ir0 + IR_IMAN);
            self.mmio
                .write32(ir0 + IR_IMAN, (iman & !IMAN_IP) | IMAN_IE);
            let cmd = self.mmio.read32(self.op_off + OP_USBCMD);
            self.mmio
                .write32(self.op_off + OP_USBCMD, cmd | USBCMD_INTE);
        }
        // Drain and acknowledge whatever latched during bring-up, EINT
        // or not, so edge-triggered MSI/MSI-X never wedges with IP=1.
        let _ = irq::service(&InterruptRegs(self), true);
    }

    /// This controller's index (`xhci<N>`); see [`controller_by_id`].
    pub fn id(&self) -> u8 {
        self.id
    }

    /// The number of the current USB frame, which has 11 bits
    /// (`xhci_get_frame`): MFINDEX counts microframes.
    pub fn frame_number(&self) -> u16 {
        // SAFETY: MFINDEX is the first runtime register (xHCI 1.2 §5.5.1), and
        // `rts_off` is where these are in the mapped BAR. Reading it changes
        // nothing.
        let microframes = unsafe { self.mmio.read32(self.rts_off) };
        ((microframes >> 3) & 0x7ff) as u16
    }

    /// Install this controller's supervisor waker so the demux can poke
    /// it on a Port Status Change Event or Interrupt-IN Transfer Event.
    /// Replaces any previous waker.
    pub fn register_supervisor_waker(&self, w: core::task::Waker) {
        *self.supervisor_waker.lock() = Some(w);
    }

    /// Returns `true` when the demux queue holds at least one pending
    /// Transfer Event (e.g. a completed HID Interrupt-IN report).
    pub fn has_pending_transfer_events(&self) -> bool {
        !self.transfer_events.lock().is_empty()
    }

    /// Have `waker` woken whenever a Transfer Event for endpoint `dci` of
    /// `slot_id` is demuxed — from the interrupt handler, or by any poller
    /// that drains the event ring — the completion half of a Linux URB.
    /// Replaces the endpoint's previous waker; it stays registered until
    /// [`Self::clear_endpoint_waker`].
    pub fn set_endpoint_waker(&self, slot_id: u8, dci: u8, waker: &core::task::Waker) {
        let mut g = self.endpoint_wakers.lock();
        if let Some(e) = g.iter_mut().find(|e| e.0 == slot_id && e.1 == dci) {
            if !e.2.will_wake(waker) {
                e.2 = waker.clone();
            }
            return;
        }
        g.push((slot_id, dci, waker.clone()));
    }

    /// Drop endpoint `dci` of `slot_id`'s completion waker.
    pub fn clear_endpoint_waker(&self, slot_id: u8, dci: u8) {
        let stale = {
            let mut wakers = self.endpoint_wakers.lock();
            wakers
                .iter()
                .position(|e| e.0 == slot_id && e.1 == dci)
                .map(|index| wakers.swap_remove(index))
        };
        drop(stale);
    }

    /// Whether this controller's events reach the demux from an interrupt
    /// (MSI-X or INTx). Without one, events are seen only when something
    /// polls, and completion wakers fire only then.
    pub fn has_event_interrupt(&self) -> bool {
        self.irq_vector.is_some()
    }

    /// Wake the owner of the endpoint a Transfer Event names.
    fn wake_endpoint(&self, ev: &[u32; 4]) {
        let slot = (ev[3] >> 24) as u8;
        let dci = ((ev[3] >> 16) & 31) as u8;
        let w = self
            .endpoint_wakers
            .lock()
            .iter()
            .find(|e| e.0 == slot && e.1 == dci)
            .map(|e| e.2.clone());
        if let Some(w) = w {
            w.wake_by_ref();
        }
    }

    /// Wake this controller's supervisor if it registered a waker. The
    /// lock is dropped before `wake_by_ref` to keep IRQ-context work
    /// bounded.
    fn wake_supervisor(&self) {
        // Count first: a wait that registers after this load still sees
        // the kick in its recheck.
        self.supervisor_kicks.fetch_add(1, Ordering::SeqCst);
        let w = self.supervisor_waker.lock().clone();
        if let Some(w) = w {
            w.wake_by_ref();
        }
        self.supervisor_waiters.wake(1);
    }

    /// Kick this controller's supervisor: an API caller queued work for
    /// its pumps (Linux `kick_hub_wq`).
    pub fn kick_supervisor(&self) {
        self.wake_supervisor();
    }

    /// Kicks of this controller's supervisor so far.
    pub fn supervisor_kicks(&self) -> u64 {
        self.supervisor_kicks.load(Ordering::SeqCst)
    }

    /// Port Status Change Events demuxed on this controller so far.
    pub fn port_status_events(&self) -> u64 {
        self.port_events.load(Ordering::SeqCst)
    }

    /// Register `waker` under `id` for the next supervisor kick; true when
    /// a kick newer than `seen` already happened (the registration is
    /// then dropped).
    pub(crate) fn arm_supervisor_wait(
        &self,
        id: u64,
        waker: &core::task::Waker,
        seen: u64,
    ) -> bool {
        self.supervisor_waiters
            .arm(id, 1, waker, || {
                u32::from(self.supervisor_kicks.load(Ordering::SeqCst) != seen)
            })
            .is_ready()
    }

    /// Drop the supervisor-kick registration `id`.
    pub(crate) fn disarm_supervisor_wait(&self, id: u64) {
        self.supervisor_waiters.disarm(id);
    }

    /// Walk the controller's MSI-X capability, allocate an IDT
    /// vector + table slot, activate slot 0 for the CPU the interrupt
    /// core chooses, and flip the global MSI-X enable. Returns
    /// `(table, vector)` on success. Failure propagates to the
    /// bring-up path which falls back to INTx (try_install_intx)
    /// then to polling.
    ///
    /// Linux `xhci_try_enable_msi` allocates with `PCI_IRQ_MSIX |
    /// PCI_IRQ_MSI` (no `PCI_IRQ_AFFINITY`) and `request_irq`s vector
    /// 0, so no affinity is given and the core places it.
    fn try_enable_msix(
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
    ) -> Result<(MsixTable, u8), XhciError> {
        let mut msix = enable_msix(cap, device).map_err(|_| XhciError::NoMemory)?;
        let v = narf_interrupts::vector::alloc().map_err(|_| XhciError::NoMemory)?;
        let _ = msix.alloc_vector().ok_or(XhciError::NoMemory)?;
        // Install the IDT handler BEFORE enabling MSI-X so an early
        // vector firing cannot land before xhci_isr is bound.
        narf_interrupts::install_handler_named_domain_once(
            v,
            "xhci",
            xhci_isr_entry,
            DomainId::HOST.raw(),
        );
        // On aarch64 this maps the GIC ITS event (EventID=v) to the
        // chosen CPU's collection.
        // SAFETY: caller holds the BusDeviceCap; we own the MSI-X
        // table (no other writer); we issue this write before the
        // global enable so the device can't fire stale data.
        let _ = unsafe { msix.activate_vector(0, v, None) }.map_err(|_| XhciError::NoMemory)?;
        // SAFETY: cfg-space write to a known cap-list offset.
        unsafe { msix.enable() }.map_err(|_| XhciError::NoMemory)?;
        Ok((msix, v))
    }

    /// Walk the controller's standard MSI capability, allocate an IDT
    /// vector, activate it for the CPU the interrupt core chooses (no
    /// affinity, as `xhci_try_enable_msi`), and enable MSI. Returns the
    /// allocated vector on success.
    #[cfg(target_arch = "x86_64")]
    fn try_enable_msi(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Result<u8, XhciError> {
        let mut cfg = narf_bus::msi::enable_msi(cap, device, 1).map_err(|_| XhciError::NoMemory)?;
        let v = narf_interrupts::vector::alloc().map_err(|_| XhciError::NoMemory)?;
        // Install the IDT handler BEFORE enabling MSI so an early
        // vector firing cannot land before xhci_isr is bound.
        narf_interrupts::install_handler_named_domain_once(
            v,
            "xhci",
            xhci_isr_entry,
            DomainId::HOST.raw(),
        );
        // SAFETY: caller holds the BusDeviceCap; `cfg` was built by
        // `enable_msi` from that live cap and is `&mut`-borrowed here,
        // so no other writer can touch this device's cfg space during
        // the call. The handler is installed above and the message is
        // programmed before the enable bit below, so the device cannot
        // fire into an unbound vector or on a half-programmed
        // address/data pair.
        let _ = unsafe { narf_bus::msi::activate_msi(&mut cfg, v, None) }
            .map_err(|_| XhciError::NoMemory)?;
        // SAFETY: same `cfg` as above — still exclusively owned via the
        // BusDeviceCap; the message address/data were programmed on the
        // preceding line.
        unsafe { narf_bus::msi::enable(&cfg) }.map_err(|_| XhciError::NoMemory)?;
        Ok(v)
    }
    /// aarch64 MSI: only through a host-bridge-internal MSI
    /// controller (BCM2711 `brcmstb`, Pi 4 VL805). Without one
    /// probed, `msi_alloc` refuses and INTx/polling follows; the
    /// GIC ITS doorbell path is not wired here.
    #[cfg(not(target_arch = "x86_64"))]
    fn try_enable_msi(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Result<u8, XhciError> {
        let mut cfg = narf_bus::msi::enable_msi(cap, device, 1).map_err(|_| XhciError::NoMemory)?;
        let alloc = narf_bus::brcmstb::msi_alloc().ok_or(XhciError::NoMemory)?;
        narf_interrupts::install_handler_named_domain_once(
            alloc.vector,
            "xhci",
            xhci_isr_entry,
            DomainId::HOST.raw(),
        );
        // SAFETY: cfg exclusively owned via the cap; handler
        // installed above; message programmed before MSI Enable.
        let programmed =
            unsafe { narf_bus::msi::program_msi_message(&mut cfg, alloc.addr, alloc.data) };
        if programmed.is_err() {
            narf_bus::brcmstb::msi_free(alloc.hwirq);
            return Err(XhciError::NoMemory);
        }
        // SAFETY: same cfg, still exclusively owned.
        unsafe { narf_bus::msi::enable(&cfg) }.map_err(|_| XhciError::NoMemory)?;
        Ok(alloc.vector)
    }

    /// Legacy INTx fallback: read PCI INTERRUPT_PIN, look up the
    /// (bridge, slot, pin) triple in the AML `_PRT` routing
    /// table, allocate an IDT vector, install a fire-counter
    /// handler, and program the IOAPIC redirection-table entry
    /// for the resolved GSI.
    ///
    /// PCI INTx is level-triggered, active-low (PCI Local Bus
    /// Spec §2.2.6). We don't support `_PRT.source` (interrupt
    /// link devices) yet — entries with a named link source
    /// return None and the caller falls through to polling.
    /// Real Ryzen / EDK2 firmware tends to expose direct GSI
    /// _PRT entries (source = NULL), so this covers the common
    /// case.
    ///
    /// The handler is a no-op fire counter — same pattern the
    /// MSI-X path uses, where the actual event-ring drain is
    /// done by the supervisor pump task awaiting `wait_for_irq`.
    /// Returns the allocated vector, or None on any failure.
    #[cfg(target_arch = "x86_64")]
    fn try_install_intx(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Option<u8> {
        let pin = narf_bus::pci::read_intx_pin(cap, device).ok()?;
        if pin == 0 || pin > 4 {
            return None; // device doesn't drive an INTx line
        }
        let slot = match device.kind {
            narf_bus::BusKind::Pcie { addr, .. } => addr.device,
            _ => return None,
        };
        // PCI _PRT pin is 0-based (0=INTA..3=INTD); cfg-space
        // pin is 1-based. Map between them.
        let prt_pin = pin - 1;
        // Today every QEMU q35 bridge AML lives at "\\_SB.PCI0";
        // real consumer BIOSes match this convention, though some Intel systems
        // use "\\_SB_.PC00" or similar. Fall back to scanning all registered routes.
        let route = narf_aml::irq_routing::route_for("\\_SB.PCI0", slot, prt_pin)
            .or_else(|| narf_aml::irq_routing::route_for("\\_SB_.PC00", slot, prt_pin))
            .or_else(|| {
                let mut found = None;
                narf_aml::irq_routing::for_each_route(|r| {
                    if found.is_none() {
                        let r_slot = ((r.entry.address >> 16) & 0xFFFF) as u32;
                        if r_slot as u8 == slot && r.entry.pin == prt_pin {
                            found = Some(r.clone());
                        }
                    }
                });
                found
            })?;
        if route.entry.source.is_some() {
            // Named-link _PRT entry — needs link-device _CRS
            // evaluation to learn the current GSI. Not yet
            // supported.
            return None;
        }
        let gsi = route.entry.source_index;
        let v = narf_interrupts::vector::alloc().ok()?;
        // Real ISR — drains the event ring + acknowledges IP.
        // PCI INTx is level-triggered: without the IMAN.IP write
        // the line stays asserted and the IRQ re-fires forever.
        narf_interrupts::install_handler_named_domain_once(
            v,
            "xhci",
            xhci_isr_entry,
            DomainId::HOST.raw(),
        );
        // Program IOAPIC: PCI INTx is level / active-low.
        // SAFETY: vector + handler set above before the route.
        let ok = unsafe {
            narf_acpi::ioapic::route_gsi_to_vector(
                gsi,
                v,
                0, // dest = BSP
                narf_acpi::ioapic::POLARITY_LOW | narf_acpi::ioapic::TRIGGER_LEVEL,
            )
        };
        if !ok {
            return None;
        }
        Some(v)
    }
    /// aarch64 INTx: route the pin through the host bridge's DT
    /// `interrupt-map` (BCM2711 maps pin A to a GIC SPI) and
    /// unmask it. The line is kept for the kernel's lifetime.
    #[cfg(not(target_arch = "x86_64"))]
    fn try_install_intx(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Option<u8> {
        fn intx_isr(_cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
            xhci_isr();
            narf_interrupts::dispatch::IrqStatus::Handled
        }
        static INTX_LINES: IrqSafeSpinLock<Vec<narf_interrupts::shared_intx::SharedLine>> =
            IrqSafeSpinLock::new(Vec::new());
        let pin = narf_bus::pci::read_intx_pin(cap, device).ok()?;
        if pin == 0 || pin > 4 {
            return None;
        }
        let addr = match device.kind {
            narf_bus::BusKind::Pcie { addr, .. } => addr,
            _ => return None,
        };
        let devfn = (addr.device << 3) | addr.function;
        let action = narf_interrupts::IrqAction {
            name: "xhci-intx",
            cookie: 0,
            handler: intx_isr,
            domain: narf_lib::id::DomainId::HOST,
        };
        // SAFETY: GIC init precedes PCI probes; intx_isr services
        // every registered controller and quiesces IMAN.IP.
        let line = unsafe { narf_bus::brcmstb::request_intx(addr.bus, devfn, pin, action) }.ok()?;
        let vector = line.vector();
        INTX_LINES.lock().push(line);
        Some(vector)
    }

    pub fn version(&self) -> u16 {
        self.caps.hciversion
    }
    /// HCCPARAMS2, 0 at a controller that is older than it (`xhci_gen_setup`).
    fn hcc_params2(&self) -> u32 {
        if self.version() <= 0x100 {
            return 0;
        }
        // SAFETY: identity-mapped MMIO; the capability registers of xHCI 1.1 have it.
        unsafe { self.mmio.read32(CAP_HCCPARAMS2) }
    }
    pub fn max_slots(&self) -> u8 {
        self.caps.max_slots
    }
    pub fn max_ports(&self) -> u8 {
        self.caps.max_ports
    }
    /// The controller's bus address (its PCI function), as probed.
    pub fn bus_addr(&self) -> narf_bus::BusAddr {
        self.bus_addr
    }
    /// `true` when the controller advertises `HCCPARAMS1.CSZ = 1`
    /// (64-byte device + input contexts). Both 32-byte and 64-byte
    /// strides are supported; this accessor is kept for tests +
    /// diagnostics.
    pub fn uses_64byte_contexts(&self) -> bool {
        self.csz_64byte
    }

    /// HCCPARAMS1.MaxPSASize: 0 when the controller cannot do
    /// bulk streams, else the Primary Stream Array entry cap is
    /// `2^(max_psa_size + 1)` (#833). UAS stream negotiation
    /// (`crate::uas::prefer_uas`) takes this value.
    pub fn max_psa_size(&self) -> u8 {
        self.max_psa_size
    }

    /// Stride between adjacent contexts inside an Input or Device
    /// Context page. 32 bytes when `HCCPARAMS1.CSZ=0`, 64 bytes
    /// when `HCCPARAMS1.CSZ=1`. The xHCI 1.2 spec lays out only
    /// the lower 32 bytes of fields in either case — the 64-byte
    /// form pads the upper half with reserved zeros.
    #[inline]
    fn context_stride(&self) -> u64 {
        if self.csz_64byte {
            0x40
        } else {
            0x20
        }
    }
    pub fn is_running(&self) -> bool {
        self.running
    }

    /// Read the PORTSC register for `port` (1-indexed per spec).
    /// Returns `None` for an out-of-range port number.
    /// Major USB version for `port` (2 or 3 typically), or 0 when
    /// the controller didn't expose a Supported Protocol cap that
    /// covers this port. Populated at init by walking xECP.
    pub fn port_protocol(&self, port: u8) -> u8 {
        if (port as usize) < self.port_protocols.len() {
            self.port_protocols[port as usize]
        } else {
            0
        }
    }

    /// The USB 3 root hub's minor version (`xhci_gen_setup`): 2 for a
    /// USB 3.2 host, 1 for 3.1, 0 for 3.0.
    pub fn usb3_minor_rev(&self) -> u8 {
        if self.usb3_min_rev == 0x1 {
            1
        } else {
            self.usb3_min_rev / 0x10
        }
    }

    /// HCCPARAMS1.LTC (`HCC_LTC`): the USB 3 root hub reports LTM support
    /// in its BOS (`xhci_create_usb3x_bos_desc`).
    pub fn ltm_capable(&self) -> bool {
        // SAFETY: identity-mapped MMIO; a read-only capability register.
        unsafe { self.mmio.read32(CAP_HCCPARAMS1) & (1 << 6) != 0 }
    }

    /// The exit latencies from U1 and U2 in the USB 3 root hub's BOS, in
    /// microseconds (`xhci_create_usb3x_bos_desc`). They are zero for a
    /// controller whose links stay out of U1 and U2, so its root hub is not
    /// `lpm_capable`, and no device behind it is.
    pub(crate) fn root_hub_exit_latency_us(&self) -> (u8, u16) {
        if self.lpm_host().is_none() {
            return (0, 0);
        }
        // SAFETY: identity-mapped MMIO; a read-only capability register.
        let p3 = unsafe { self.mmio.read32(CAP_HCSPARAMS3) };
        (p3 as u8, (p3 >> 16) as u16)
    }

    /// Rx / Tx lanes of the link on root port `port`: on a USB 3.1 or
    /// later root hub (`hub_is_superspeedplus`) a SuperSpeed port's PORTLI
    /// RLC / TLC plus one (`xhci_get_ext_port_status`, hub.c
    /// `hub_port_wait_reset`), otherwise one each.
    pub fn port_lanes(&self, port: u8) -> (u8, u8) {
        if self.port_protocol(port) != 3
            || self.usb3_minor_rev() == 0
            || self.portsc(port).is_none()
        {
            return (1, 1);
        }
        let off = self.op_off + OP_PORTSC_BASE + ((port as u64 - 1) * PORT_REGS_STRIDE) + 8;
        // SAFETY: identity-mapped MMIO; `portsc` checked the port range.
        let li = unsafe { self.mmio.read32(off) };
        (
            (((li >> 16) & 0xf) + 1) as u8,
            (((li >> 20) & 0xf) + 1) as u8,
        )
    }

    pub fn portsc(&self, port: u8) -> Option<u32> {
        if port == 0 || port > self.caps.max_ports {
            return None;
        }
        let off = self.op_off + OP_PORTSC_BASE + ((port as u64 - 1) * PORT_REGS_STRIDE);
        // SAFETY: identity-mapped MMIO; port-range checked above.
        Some(unsafe { self.mmio.read32(off) })
    }

    /// Acknowledge root port `port`'s change bits; returns the bits it
    /// cleared. See [`root_port_change_ack`].
    pub fn ack_root_port_changes(&self, port: u8) -> u32 {
        let Some(v) = self.portsc(port) else {
            return 0;
        };
        let Some(write) = root_port_change_ack(v) else {
            return 0;
        };
        let off = self.op_off + OP_PORTSC_BASE + ((port as u64 - 1) * PORT_REGS_STRIDE);
        // SAFETY: identity-mapped MMIO; `portsc` checked the port range.
        unsafe { self.mmio.write32(off, write) };
        write & PORTSC_CHG_MASK
    }

    /// `xhci_set_port_power` (drivers/usb/host/xhci-hub.c): switch root
    /// port `port`'s power with a neutral PORTSC writeback (no change bit
    /// cleared, PED / PR / LWS untouched) carrying PP. PP is writable only
    /// when HCCPARAMS1.PPC is set ([`Self::port_power_switchable`]); on
    /// other controllers the write leaves the port powered, as on Linux.
    /// Returns false for a port the controller does not have.
    pub fn set_port_power(&self, port: u8, on: bool) -> bool {
        let Some(v) = self.portsc(port) else {
            return false;
        };
        let neutral = op::PortStatus::clear_changes_value(v, 0) & !op::PORTSC_LWS;
        let write = if on {
            neutral | PORTSC_PP
        } else {
            neutral & !PORTSC_PP
        };
        let off = self.op_off + OP_PORTSC_BASE + ((port as u64 - 1) * PORT_REGS_STRIDE);
        // SAFETY: identity-mapped MMIO; `portsc` checked the port range.
        unsafe { self.mmio.write32(off, write) };
        if on {
            // Flush the posted write, as xhci_set_port_power reads back.
            let _ = self.portsc(port);
        }
        true
    }

    /// HCCPARAMS1.PPC (`HCC_PPC`): the root ports' power is switchable
    /// (`xhci_common_hub_descriptor` reports `HUB_CHAR_INDV_PORT_LPSM`).
    pub fn port_power_switchable(&self) -> bool {
        // SAFETY: identity-mapped MMIO; a read-only capability register.
        unsafe { self.mmio.read32(CAP_HCCPARAMS1) & (1 << 3) != 0 }
    }

    /// Suspend root port `port` (PLS=U3, wake enables armed;
    /// see [`op::port_suspend_write_value`]). Returns false
    /// when the port has no enabled device in U0/U1/U2.
    /// Caller arms device remote wakeup first
    /// (`SET_FEATURE(DEVICE_REMOTE_WAKEUP)`) when the device
    /// supports it, as Linux `usb_suspend_both` does.
    pub fn root_port_suspend(&self, port: u8) -> bool {
        let Some(v) = self.portsc(port) else {
            return false;
        };
        let Some(write) = op::port_suspend_write_value(v) else {
            return false;
        };
        let off = self.op_off + OP_PORTSC_BASE + ((port as u64 - 1) * PORT_REGS_STRIDE);
        // SAFETY: identity-mapped MMIO; `portsc` checked the range.
        unsafe { self.mmio.write32(off, write) };
        true
    }

    /// Whether root port `port` is suspended (PLS=U3).
    pub fn root_port_suspended(&self, port: u8) -> bool {
        self.portsc(port).is_some_and(op::port_is_suspended)
    }

    /// Whether the device on root port `port`, which this driver suspended,
    /// signals a wakeup, or its link is active again.
    pub(crate) fn root_port_wakes(&self, port: u8) -> bool {
        self.portsc(port).is_some_and(|portsc| {
            op::port_is_active(portsc)
                || op::PortLinkState::from_portsc(portsc) == Some(op::PortLinkState::Resume)
        })
    }

    /// Resume a suspended root port: USB2 ports take resume
    /// signalling (PLS=Resume for 40 ms, USB 2.0 §7.1.7.6)
    /// then U0; USB3 links go straight to U0. Polls within 50 ms
    /// for PED and an active link, which may be in U1 or U2 again
    /// by then. A port that its device wakes is
    /// finished the same way. Idempotent: any other port
    /// reports success without a write.
    pub async fn root_port_resume(&self, port: u8) -> bool {
        let Some(v) = self.portsc(port) else {
            return false;
        };
        if !op::port_is_suspended(v)
            && op::PortLinkState::from_portsc(v) != Some(op::PortLinkState::Resume)
        {
            return true;
        }
        let usb3 = self.port_protocols[port as usize] == 3;
        let off = self.op_off + OP_PORTSC_BASE + ((port as u64 - 1) * PORT_REGS_STRIDE);
        if !usb3 {
            if let Some(write) = op::port_resume_write_value(v, false, true) {
                // SAFETY: identity-mapped MMIO; range checked.
                unsafe { self.mmio.write32(off, write) };
            }
            // USB_RESUME_TIMEOUT.
            Self::settle(40).await;
        }
        // The host ends the signalling: a USB 2 port stays in Resume until
        // software moves it to U0.
        if let Some(cur) = self.portsc(port) {
            if let Some(write) = op::port_resume_write_value(cur, usb3, false) {
                // SAFETY: identity-mapped MMIO; range checked.
                unsafe { self.mmio.write32(off, write) };
            }
        }
        let deadline = narf_time::Deadline::after_ms(50);
        loop {
            if let Some(cur) = self.portsc(port) {
                if cur & PORTSC_PED != 0 && op::port_is_active(cur) {
                    // TRSMRCY.
                    Self::settle(10).await;
                    return true;
                }
            }
            if deadline.expired() {
                return false;
            }
            narf_scheduler::yield_now().await;
        }
    }

    /// `true` if the port currently has a connected device (PORTSC.CCS).
    pub fn port_connected(&self, port: u8) -> bool {
        self.portsc(port).is_some_and(|v| v & PORTSC_CCS != 0)
    }

    /// Enumerate connected ports as a tuple of `(port_id, portsc)`.
    /// USB2 ports first, then USB3, then unknown — matches the
    /// boot-HID-device case (laptop keyboards live behind the
    /// rate-matching hub on USB2 logical ports; trying their USB3
    /// protocol siblings first wastes an enumeration round and can
    /// kick the device into a re-attach loop on some firmwares).
    /// Allocates — fine outside hot paths.
    ///
    /// AMD Renoir-class quirk: when a USB2 device plugs into a
    /// physical receptacle, both the USB2 logical port AND its
    /// USB3 sibling can report CCS=1 — the SuperSpeed PHY sees
    /// voltage on D+/D- and flags "connected" even though link
    /// training never completes (device is FS/HS, not SS).
    /// The USB3 entry then sits at PLS=Polling with PED=0 forever
    /// and Address Device fails on it. Filter that case out: a
    /// USB3 port whose USB2 sibling is ALSO connected is treated
    /// as the spurious entry; the supervisor reaches the real
    /// device through the USB2 sibling instead.
    pub fn connected_ports(&self) -> alloc::vec::Vec<(u8, u32)> {
        let mut usb2 = alloc::vec::Vec::new();
        let mut usb3 = alloc::vec::Vec::new();
        let mut other = alloc::vec::Vec::new();
        // Pre-pass: which USB2 ports report CCS? Used to mute
        // sibling-CCS spurious USB3 entries below.
        let mut usb2_ccs = [false; 256];
        for p in 1..=self.caps.max_ports {
            if self.port_protocol(p) == 2 {
                if let Some(v) = self.portsc(p) {
                    if v & PORTSC_CCS != 0 {
                        usb2_ccs[p as usize] = true;
                    }
                }
            }
        }
        for p in 1..=self.caps.max_ports {
            if let Some(v) = self.portsc(p) {
                if v & PORTSC_CCS != 0 {
                    match self.port_protocol(p) {
                        2 => usb2.push((p, v)),
                        3 => {
                            let sib = self.sibling_port(p);
                            if sib != 0 && usb2_ccs[sib as usize] {
                                // Spurious USB3 connect — the real
                                // device is on the USB2 sibling.
                                continue;
                            }
                            usb3.push((p, v));
                        }
                        _ => other.push((p, v)),
                    }
                }
            }
        }
        usb2.extend(usb3);
        usb2.extend(other);
        usb2
    }

    /// Sibling logical port (paired USB2 ↔ USB3 entry from the
    /// Supported Protocol Capability) for `port`. Returns 0 when
    /// there's no sibling (single-protocol controller, or `port`
    /// outside any cap's range).
    pub fn sibling_port(&self, port: u8) -> u8 {
        let i = port as usize;
        if i < self.port_siblings.len() {
            self.port_siblings[i]
        } else {
            0
        }
    }

    /// Drive `port` through reset. Per xHCI 1.2 §4.19.5 this
    /// transitions an attached device into Default state. The
    /// PORTSC change bits at [17..23] are RW1C — preserve the
    /// RO/RW fields below them when writing back. Returns the
    /// post-reset PORTSC value.
    pub async fn port_reset(&self, port: u8) -> Result<u32, XhciError> {
        if port == 0 || port > self.caps.max_ports {
            return Err(XhciError::BadPort);
        }
        let off = self.op_off + OP_PORTSC_BASE + ((port as u64 - 1) * PORT_REGS_STRIDE);
        // SAFETY: identity-mapped MMIO; port-range checked above.
        let cur = unsafe { self.mmio.read32(off) };
        if cur & PORTSC_CCS == 0 {
            return Err(XhciError::BadPort);
        }
        // CCS-stable debounce. Bound by raw TSC wall-clock instead
        // of the timer wheel — yield_now() between samples uses the
        // executor's self-wake path (sets slot.awake directly via
        // cx.waker()) and bypasses timer_wheel::register entirely.
        // The wheel path was suspected of failing to deliver wakes
        // back to the USB supervisor on real HW; yield_now is the
        // minimum-dependency wait primitive available.
        let debounce_deadline = narf_time::Deadline::after_ms(100);
        loop {
            // SAFETY: same MMIO region.
            let v = unsafe { self.mmio.read32(off) };
            if v & PORTSC_CCS == 0 {
                return Err(XhciError::BadPort);
            }
            if debounce_deadline.expired() {
                break;
            }
            narf_scheduler::yield_now().await;
        }
        self.port_reset_once(port, off).await
    }

    /// One reset attempt. Spec-compliant single-shot per xHCI 1.2
    /// §4.19.5: assert PR, wait for PR to self-clear + PRC to set,
    /// ack PRC, verify PED is set (USB2) or PED + PLS=U0 (USB3),
    /// then wait TRSTRCY (USB 2.0 §7.1.7.3 / §9.2.6.2) before the
    /// caller drives the next bus transaction.
    async fn port_reset_once(&self, port: u8, off: u64) -> Result<u32, XhciError> {
        // SAFETY: identity-mapped MMIO; off bounded by caller.
        let cur = unsafe { self.mmio.read32(off) };
        // A USB3 port in Inactive/ComplianceMode needs a warm
        // reset (WPR) to retrain the link; a hot reset (PR) never
        // brings it to PED/U0 (Linux xhci-hub.c, #3747). The write
        // is neutral: no change bit cleared, PED/PR/LWS not echoed.
        let kind = op::port_reset_kind(cur, self.port_protocols[port as usize] == 3);
        let to_write = op::port_reset_write_value(cur, kind);
        // SAFETY: same.
        unsafe {
            self.mmio.write32(off, to_write);
        }
        // Wait for PR to clear AND PRC to set (§4.19.5). 250 ms
        // outer bound; yield between samples via the executor's
        // self-wake path (bypasses timer wheel).
        let pr_deadline = narf_time::Deadline::after_ms(250);
        loop {
            if pr_deadline.expired() {
                break;
            }
            // SAFETY: same.
            let v = unsafe { self.mmio.read32(off) };
            if op::port_reset_complete(v, kind) {
                // Ack PRC + CSC together. CSC (RW1C, bit 17) latches
                // on the connect that triggered this reset; leaving
                // it asserted livelocks a level-triggered INTx
                // routing forever because every IMAN.IP write
                // immediately re-asserts (xHCI 1.2 §5.4.8 + Linux
                // `drivers/usb/host/xhci-hub.c:xhci_clear_port_change_bit`,
                // which W1Cs every change bit it observes set). PEC
                // gets the same treatment in case the port toggled
                // PED across the reset.
                //
                // The writeback must not carry PED: it is RW1C and the
                // reset just set it, so echoing it disables the port
                // the controller enabled (`xhci_port_state_to_neutral`).
                let ack = op::PortStatus::clear_changes_value(
                    v,
                    PORTSC_PRC | PORTSC_CSC | PORTSC_PEC | op::PORTSC_WRC,
                );
                // SAFETY: same.
                unsafe {
                    self.mmio.write32(off, ack);
                }
                // PED / PLS settle. 50 ms outer bound.
                let proto = self.port_protocols[port as usize];
                let ped_deadline = narf_time::Deadline::after_ms(50);
                loop {
                    if ped_deadline.expired() {
                        return Err(XhciError::PortResetTimeout);
                    }
                    // SAFETY: same.
                    let post = unsafe { self.mmio.read32(off) };
                    let ped = post & PORTSC_PED != 0;
                    let pls = (post & PORTSC_PLS_MASK) >> 5;
                    let ok = match proto {
                        3 => ped && pls == 0,
                        _ => ped,
                    };
                    if ok {
                        // TRSTRCY (USB 2.0 §7.1.7.3 / §9.2.6.2):
                        // ≥10 ms quiet between PR clear and the
                        // first SETUP, plus the 40 ms of margin
                        // Linux `hub_port_reset` adds for devices
                        // that ignore SET_ADDRESS right at the
                        // boundary (the hub-class reset in
                        // `hub.rs` waits the same 50 ms).
                        Self::settle(PORT_RESET_RECOVERY_MS).await;
                        return Ok(post);
                    }
                    narf_scheduler::yield_now().await;
                }
            }
            narf_scheduler::yield_now().await;
        }
        Err(XhciError::PortResetTimeout)
    }

    /// Quiet period on the bus. Yields through the executor's
    /// self-wake path against a TSC deadline — the same wheel-bypass
    /// wait `port_reset` and `await_event` use — and touches no
    /// hardware register.
    async fn settle(ms: u64) {
        let deadline = narf_time::Deadline::after_ms(ms);
        while !deadline.expired() {
            narf_scheduler::yield_now().await;
        }
    }

    /// Ring the host-controller's Command Ring doorbell. Stream-id /
    /// DB Target both 0 per §5.6 for command-ring kicks.
    fn ring_command_doorbell(&self) {
        // SAFETY: identity-mapped MMIO; doorbell array sized to
        // (MAX_SLOTS + 1) * 4 bytes — entry 0 always exists.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            self.mmio.write32(self.db_off, DB_HC_COMMAND);
        }
    }

    /// Queue a Configure Endpoint command, once nobody else is queueing one.
    /// On an error it was not queued, and its Input Context is the caller's.
    async fn submit_configuration(&self, input: u64, dword3: u32) -> Result<u64, XhciError> {
        let patience = narf_time::Deadline::after_ms(250);
        loop {
            match self.submit_command_record(input as u32, (input >> 32) as u32, 0, dword3) {
                Err(XhciError::NotReady) if !patience.expired() => {
                    narf_scheduler::yield_now().await;
                }
                result => return result,
            }
        }
    }

    /// Enqueue a 4-dword TRB at the command ring's enqueue pointer
    /// with the current cycle bit, then ring the command doorbell.
    /// `dword3_no_cycle` must already include the TRB Type field
    /// (bits[15:10]) but should NOT carry the cycle bit — the
    /// helper adds it.
    fn submit_command_record(
        &self,
        dword0: u32,
        dword1: u32,
        dword2: u32,
        dword3_no_cycle: u32,
    ) -> Result<u64, XhciError> {
        // Serialize publication with HCE recovery too. A nested boot pump can
        // see HCE clear before reset finishes and attempt Enable Slot; it must
        // fail without touching a ring whose indices recovery is resetting.
        let _slots = self.lock_slots()?;
        let mut enq_g = self.cmd_enqueue.lock();
        let mut pcs_g = self.cmd_pcs.lock();
        let entry = if *enq_g >= CMD_RING_TRBS - 1 {
            0
        } else {
            *enq_g
        };
        let pointer = self.cmd_ring.dma_addr().raw() + (entry * 16) as u64;
        self.command_completions
            .lock()
            .reserve(entry, pointer, (dword3_no_cycle >> 24) as u8)
            .map_err(|_| XhciError::CmdRingFull)?;
        // Audit F-39: when we hit the Link TRB at slot N-1, publish
        // it with the *current* PCS so the controller follows it,
        // then wrap enq=0 and toggle PCS so the next normal TRB we
        // write also matches the post-link consumer cycle.
        if *enq_g >= CMD_RING_TRBS - 1 {
            let link_addr = self.cmd_ring.dma_addr().raw() + ((CMD_RING_TRBS - 1) * 16) as u64;
            let link_d3 = (TRB_TYPE_LINK << TRB_TYPE_SHIFT) | TRB_TC | (*pcs_g & TRB_CYCLE_BIT);
            // SAFETY: identity-mapped DMA, in-page; only the cycle
            // bit + TC bit need rewriting — the address dwords were
            // planted at init time and don't change.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            unsafe {
                core::ptr::write_volatile(
                    (self.cmd_ring)
                        .cpu_mut_ptr_at::<u32>((link_addr + 12) - (self.cmd_ring).dma_addr().raw()),
                    link_d3,
                );
            }
            self.cmd_ring.sync((CMD_RING_TRBS - 1) * 16, 16);
            device_dma_barrier();
            *enq_g = 0;
            *pcs_g ^= TRB_CYCLE_BIT;
        }

        let trb_off = (*enq_g * 16) as u64;
        let trb_addr = self.cmd_ring.dma_addr().raw() + trb_off;
        let dword3 = dword3_no_cycle | (*pcs_g & TRB_CYCLE_BIT);
        // Write the data dwords first, then publish dword3 (which
        // carries the cycle bit) so the controller can't observe a
        // half-written TRB.
        // SAFETY: identity-mapped DMA page; trb_off in-range.
        unsafe {
            core::ptr::write_volatile(
                (self.cmd_ring)
                    .cpu_mut_ptr_at::<u32>((trb_addr) - (self.cmd_ring).dma_addr().raw()),
                dword0,
            );
            core::ptr::write_volatile(
                (self.cmd_ring)
                    .cpu_mut_ptr_at::<u32>((trb_addr + 4) - (self.cmd_ring).dma_addr().raw()),
                dword1,
            );
            core::ptr::write_volatile(
                (self.cmd_ring)
                    .cpu_mut_ptr_at::<u32>((trb_addr + 8) - (self.cmd_ring).dma_addr().raw()),
                dword2,
            );
        }
        self.cmd_ring.sync(trb_off as usize, 16);
        device_dma_barrier();
        // SAFETY: same.
        unsafe {
            core::ptr::write_volatile(
                (self.cmd_ring)
                    .cpu_mut_ptr_at::<u32>((trb_addr + 12) - (self.cmd_ring).dma_addr().raw()),
                dword3,
            );
        }
        self.cmd_ring.sync(trb_off as usize, 16);
        device_dma_barrier();
        *enq_g += 1;
        drop(enq_g);
        drop(pcs_g);
        // While an abort stops the ring the TRB stays queued; the
        // abort's restart rings the doorbell (Linux `xhci_ring_cmd_db`
        // returns early unless the ring state is Running).
        if !self.cmd_abort_active.load(Ordering::Acquire) {
            self.ring_command_doorbell();
        }
        Ok(trb_addr)
    }

    /// Poll the Event Ring for the next event whose cycle matches
    /// the consumer cycle state. Returns the four TRB dwords and
    /// advances the software dequeue pointer; ERDP follows every half
    /// segment and at the end of a drain (`publish_dequeue`).
    /// Spec § 4.9.4.
    fn poll_event(&self) -> Option<[u32; 4]> {
        let mut deq_g = self.er_dequeue.lock();
        let mut ccs_g = self.er_ccs.lock();
        let trb_off = (*deq_g * 16) as u64;
        let trb_addr = self.event_ring.dma_addr().raw() + trb_off;
        self.event_ring.sync(trb_off as usize, 16);
        // SAFETY: identity-mapped DMA page; deq in-range.
        let d3 = unsafe {
            core::ptr::read_volatile(
                (self.event_ring)
                    .cpu_ptr_at::<u32>((trb_addr + 12) - (self.event_ring).dma_addr().raw()),
            )
        };
        if (d3 & TRB_CYCLE_BIT) != *ccs_g {
            return None;
        }
        device_dma_barrier();
        // SAFETY: same.
        let d0 = unsafe {
            core::ptr::read_volatile(
                (self.event_ring)
                    .cpu_ptr_at::<u32>((trb_addr) - (self.event_ring).dma_addr().raw()),
            )
        };
        // SAFETY: same.
        let d1 = unsafe {
            core::ptr::read_volatile(
                (self.event_ring)
                    .cpu_ptr_at::<u32>((trb_addr + 4) - (self.event_ring).dma_addr().raw()),
            )
        };
        // SAFETY: same.
        let d2 = unsafe {
            core::ptr::read_volatile(
                (self.event_ring)
                    .cpu_ptr_at::<u32>((trb_addr + 8) - (self.event_ring).dma_addr().raw()),
            )
        };
        *deq_g += 1;
        if *deq_g >= ER_SEG_TRBS {
            *deq_g = 0;
            *ccs_g ^= TRB_CYCLE_BIT;
        }
        // ERDP is written once per drain with EHB cleared
        // (`publish_dequeue`), and every half segment without it so the
        // controller sees the room (Linux `xhci_handle_events`).
        let unpublished = self.er_unpublished.fetch_add(1, Ordering::AcqRel) + 1;
        if unpublished >= ER_SEG_TRBS / 2 {
            self.write_erdp(*deq_g, false);
        }
        Some([d0, d1, d2, d3])
    }

    /// Write ERDP with dequeue index `deq`, clearing EHB when
    /// `clear_ehb` (Linux `xhci_update_erst_dequeue`). Caller holds the
    /// event-ring dequeue lock.
    fn write_erdp(&self, deq: usize, clear_ehb: bool) {
        self.er_unpublished.store(0, Ordering::Release);
        let new_deq_phys = self.event_ring.dma_addr().raw() + (deq as u64) * 16;
        let ehb = if clear_ehb { ERDP_EHB as u32 } else { 0 };
        let ir0 = self.rts_off + IR_BASE_OFF;
        // SAFETY: identity-mapped MMIO.
        unsafe {
            self.mmio
                .write32(ir0 + IR_ERDP_HI, (new_deq_phys >> 32) as u32);
            self.mmio
                .write32(ir0 + IR_ERDP_LO, (new_deq_phys as u32) | ehb);
        }
    }

    /// End of a drain: publish the dequeue pointer and clear EHB so the
    /// controller may interrupt again.
    fn publish_dequeue(&self) {
        let deq_g = self.er_dequeue.lock();
        self.write_erdp(*deq_g, true);
    }

    /// Snapshot USBSTS and clear any RW1C error bits, returning a
    /// human-readable suffix when something concerning is set.
    /// Called from the cmd-completion error path so a CmdFailed
    /// surfaces *why* in the log rather than just the bare
    /// completion code. Defensive: HSE / HCE are fatal-class
    /// signals from the controller (PCIe fault, internal HC error)
    /// — surface them via the log so a future debugger can spot
    /// "controller fell over" vs "device misbehaved".
    #[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
    fn snapshot_usbsts_diagnostics(&self) -> Option<&'static str> {
        // SAFETY: identity-mapped MMIO; OP_USBSTS within bounds.
        let s = unsafe { self.mmio.read32(self.op_off + OP_USBSTS) };
        let mut clear = 0u32;
        let label = if s & USBSTS_HSE != 0 {
            clear |= USBSTS_HSE;
            Some("USBSTS.HSE (host system error)")
        } else if s & USBSTS_HCE != 0 {
            // HCE is RO; clearing requires HCRST. We can only log.
            Some("USBSTS.HCE (internal controller error)")
        } else if s & USBSTS_HCH != 0 {
            Some("USBSTS.HCH (controller halted)")
        } else if s & USBSTS_CNR != 0 {
            Some("USBSTS.CNR (controller not ready)")
        } else {
            None
        };
        if clear != 0 {
            // SAFETY: same; HSE is RW1C, write-back to clear.
            unsafe {
                self.mmio.write32(self.op_off + OP_USBSTS, clear);
            }
        }
        label
    }

    /// Demux one Event Ring entry into the per-class queues. Used
    /// by both the ISR drain and the `await_event` path so a
    /// command/transfer event the wait isn't interested in still
    /// gets stashed for whichever waiter does want it. Returns the
    /// event so direct callers can also inspect.
    fn demux_one_event(&self) -> Option<[u32; 4]> {
        let ev = self.demux_next();
        if ev.is_none() && self.er_unpublished.load(Ordering::Acquire) != 0 {
            // A task drained the ring: it ends the drain the interrupt
            // handler would have ended.
            self.publish_dequeue();
        }
        ev
    }

    /// Demux one event without ending the drain (the interrupt handler
    /// writes ERDP once after its whole drain).
    fn demux_next(&self) -> Option<[u32; 4]> {
        // No await/pump/slot reservation occurs under this short IRQ-safe
        // guard. Ring locks release before devices/latches; no reverse order.
        let publication = self.demux_publication.lock();
        let ev = self.poll_event()?;
        self.route_event(ev, publication);
        Some(ev)
    }

    /// Publish one event taken off the ring: latch it into its owner,
    /// route a Port Status Change to the supervisor, queue it for a
    /// waiter, or drop it. `publication` is the demux reservation held
    /// since the event was popped.
    fn route_event(&self, ev: [u32; 4], publication: narf_lib::sync::IrqSafeSpinLockGuard<'_, ()>) {
        if self.sleep.take_stopped(&ev) {
            return;
        }
        // Short, blocking ownership locks are deliberate: falling back to
        // the lossy queues on another CPU's lock contention loses live TDs.
        // poll_event released its ring locks before this call. No await or
        // reservation-lock acquisition occurs while devices is held.
        if self.latch_owned_event(ev) {
            drop(publication);
            if (ev[3] & TRB_TYPE_MASK) >> TRB_TYPE_SHIFT == TRB_TYPE_TRANSFER_EVENT {
                self.wake_endpoint(&ev);
            }
            return;
        }
        let ty = (ev[3] & TRB_TYPE_MASK) >> TRB_TYPE_SHIFT;
        // Route Port Status Change Events (xHCI 1.2 §6.4.2.3, TRB
        // type 34) to the USB supervisor. Pre-fix the `_ =>` arm
        // below silently dropped these so a hot-plug attach landing
        // while the supervisor was parked never produced a wake;
        // the user had to wait for the next 100 ms pump pause to
        // expire before re-scanning PORTSC. Bump the counter
        // first (so a polling consumer can detect missed events
        // by snapshot-and-compare) then poke the registered
        // supervisor waker.
        if ty == TRB_TYPE_PORT_STATUS_CHANGE {
            USB_PSCE_EVENTS.fetch_add(1, core::sync::atomic::Ordering::Release);
            self.port_events.fetch_add(1, Ordering::SeqCst);
            // The counter publication is ordered already. Invoke arbitrary
            // registered wakers after releasing the demux reservation.
            drop(publication);
            self.wake_supervisor();
            return;
        }
        if ty == TRB_TYPE_TRANSFER_EVENT && unowned_transfer_route(&ev) == EventRoute::Drop {
            // No control TD owns it, and nothing takes EP0 events from
            // the shared queue: queued, it would sit there until slot
            // reclaim and keep the supervisor's wait from ever parking.
            self.stray_events.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let queue: &IrqSafeSpinLock<alloc::collections::VecDeque<[u32; 4]>> = match ty {
            t if t == TRB_TYPE_CMD_COMPLETION => &self.cmd_events,
            t if t == TRB_TYPE_TRANSFER_EVENT => &self.transfer_events,
            _ => return,
        };
        let mut g = queue.lock();
        if event_wait::enqueue(&mut g, ev) {
            self.events_overflowed.fetch_add(1, Ordering::Relaxed);
        }
        drop(g);
        drop(publication);
        if ty == TRB_TYPE_TRANSFER_EVENT {
            self.wake_endpoint(&ev);
            self.wake_supervisor();
        }
    }

    /// Route `ev` exactly as if the demux had just popped it off the
    /// event ring (fixtures inject events a live controller would post).
    #[cfg(feature = "kernel-test")]
    pub(crate) fn __test_route_event(&self, ev: [u32; 4]) {
        let publication = self.demux_publication.lock();
        self.route_event(ev, publication);
    }

    /// Transfer Events for `slot_id` waiting in the shared queue.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn __test_queued_transfer_events(&self, slot_id: u8) -> usize {
        self.transfer_events
            .lock()
            .iter()
            .filter(|event| event[3] >> 24 == u32::from(slot_id))
            .count()
    }

    fn latch_owned_event(&self, event: event_wait::Event) -> bool {
        let kind = (event[3] & TRB_TYPE_MASK) >> TRB_TYPE_SHIFT;
        if kind == TRB_TYPE_CMD_COMPLETION {
            if (event[2] >> 24) as u8 != cmd_abort::CC_COMMAND_RING_STOPPED {
                let origin = u64::from(event[0]) | u64::from(event[1]) << 32;
                self.cmd_last_completion
                    .store(origin & !15, Ordering::Release);
            }
            return self.command_completions.lock().record(event);
        }
        if kind != TRB_TYPE_TRANSFER_EVENT {
            return false;
        }
        let slot = (event[3] >> 24) as u8;
        let dci = ((event[3] >> 16) & 31) as u8;
        let mut devices = self.devices.lock();
        let Some(device) = devices.get_mut(usize::from(slot)).and_then(Option::as_mut) else {
            return false;
        };
        if dci == 1 {
            return device.control.record(slot, event);
        }
        if !(2..=31).contains(&dci) {
            return false;
        }
        device
            .eps
            .get_mut(usize::from(dci - 2))
            .and_then(Option::as_mut)
            .is_some_and(|endpoint| {
                // Isochronous endpoints latch into their own pool
                // (#885, #2060); every other non-control endpoint
                // uses the bulk state. The kind is fixed at
                // configure time, so exactly one of the two can
                // hold a pending TD for this endpoint.
                if endpoint.kind.is_isochronous() {
                    endpoint.isoch.record(event)
                } else if let Some(streams) = endpoint.streams.as_mut() {
                    // Streamed bulk (#833): the event names no
                    // stream, so the pool routes by TRB pointer.
                    streams.owners.record(event)
                } else {
                    endpoint.bulk.record(event)
                }
            })
    }

    fn take_matching_event(
        &self,
        predicate: &mut dyn FnMut(&event_wait::Event) -> bool,
    ) -> Result<Option<event_wait::Event>, XhciError> {
        if let Some(event) = self
            .command_completions
            .lock()
            .take_matching(predicate)
            .map_err(|_| XhciError::CmdFailed(0xFB))?
        {
            return Ok(Some(event));
        }
        {
            let mut devices = self.devices.lock();
            for device in devices.iter_mut().flatten() {
                if let Some(event) = device
                    .control
                    .take_matching(predicate)
                    .map_err(bulk_error)?
                {
                    return Ok(Some(event));
                }
                for endpoint in device.eps.iter_mut().flatten() {
                    if let Some(event) =
                        endpoint.bulk.take_matching(predicate).map_err(bulk_error)?
                    {
                        return Ok(Some(event));
                    }
                    if let Some(event) = endpoint
                        .isoch
                        .take_matching(predicate)
                        .map_err(bulk_error)?
                    {
                        return Ok(Some(event));
                    }
                    if let Some(streams) = endpoint.streams.as_mut() {
                        if let Some(event) = streams
                            .owners
                            .take_matching(predicate)
                            .map_err(bulk_error)?
                        {
                            return Ok(Some(event));
                        }
                    }
                }
            }
        }
        for queue in [&self.cmd_events, &self.transfer_events] {
            if let Some(event) = event_wait::take_matching(&mut queue.lock(), predicate) {
                return Ok(Some(event));
            }
        }
        Ok(None)
    }

    /// Drain queued events of either class into a closure until the
    /// predicate matches. Resolves audit #11: the ISR can populate
    /// the queue between submit and await without the sync waiter
    /// timing out, because the await reads the queue (not the
    /// raw event ring directly).
    ///
    /// `wait` selects the deadline class (`event_wait::Wait`); all are
    /// 250 ms while this loop re-polls instead of sleeping.
    async fn await_event(
        &self,
        wait: event_wait::Wait,
        mut predicate: impl FnMut(&[u32; 4]) -> bool,
    ) -> Result<[u32; 4], XhciError> {
        let deadline = narf_time::Deadline::after_ms(wait.timeout_ms());
        loop {
            match event_wait::poll_batch(
                || self.take_matching_event(&mut predicate),
                || self.demux_one_event().is_some(),
                || deadline.expired(),
            ) {
                Ok(Some(event)) => return Ok(event),
                Ok(None) => {}
                Err(event_wait::PollError::TimedOut) => {
                    if wait != event_wait::Wait::Transfer {
                        self.timeouts.fetch_add(1, Ordering::Relaxed);
                    }
                    return Err(XhciError::CmdTimeout);
                }
                Err(event_wait::PollError::Source(error)) => return Err(error),
            }
            // Wheel-bypass: yield_now self-wakes via cx.waker(),
            // bypassing timer_wheel::register entirely. The
            // previous `wait_for_irq_until(v, after_ms(10))` was
            // wheel-based and observed not to fire wakers for the
            // USB supervisor task on real HW even though the same
            // wheel works for the panel paint task — same workaround
            // pattern as port_reset and supervisor enumeration polling.
            // Trade-off: CPU is busier (re-polls every executor
            // round vs. parked-then-irq), but the outer `wait`
            // deadline still bounds the busy phase. Other tasks
            // make progress via 10 ms preemption.
            narf_scheduler::yield_now().await;
            let _ = self.irq_vector; // unused while wheel is suspect
        }
    }

    /// Await a Command Completion Event for a submitted command
    /// TRB (`command` is the phys address `submit_command_record`
    /// returned). On timeout the waiter abandons its receipt (#884)
    /// and the command ring is aborted (`handle_command_timeout`):
    /// the controller stops executing the command, the abandoned
    /// commands on the ring become No Ops, and the ring restarts, so
    /// the entries are released by their completions instead of
    /// wedging the ring. Only `CmdTimeout` abandons — a consumed
    /// event already released the receipt, and other errors leave the
    /// receipt for the recovery paths to clear.
    async fn await_command_event(
        &self,
        command: u64,
        predicate: impl FnMut(&[u32; 4]) -> bool,
    ) -> Result<[u32; 4], XhciError> {
        match self.await_event(event_wait::Wait::Command, predicate).await {
            Ok(event) => Ok(event),
            Err(XhciError::CmdTimeout) => {
                let kind = self.command_trb_type(command);
                self.retire_command_receipt(command);
                self.handle_command_timeout(command, kind).await;
                Err(XhciError::CmdTimeout)
            }
            Err(error) => Err(error),
        }
    }

    /// TRB type of the command published at `command` (read before any
    /// No Op rewrite).
    fn command_trb_type(&self, command: u64) -> u32 {
        let Some(offset) = command
            .checked_sub(self.cmd_ring.dma_addr().raw())
            .filter(|&offset| {
                offset % 16 == 0
                    && offset
                        .checked_add(16)
                        .is_some_and(|end| end <= self.cmd_ring.len() as u64)
            })
        else {
            return 0;
        };
        // SAFETY: checked aligned TRB extent in this controller's owned ring;
        // the device address is never dereferenced as a CPU pointer.
        let d3 = unsafe { core::ptr::read_volatile(self.cmd_ring.cpu_ptr_at::<u32>(offset + 12)) };
        (d3 & TRB_TYPE_MASK) >> TRB_TYPE_SHIFT
    }

    /// A command did not complete within its wait: abort the command
    /// ring so the controller stops executing it and the commands
    /// queued behind it can run (Linux `xhci_handle_command_timeout`).
    /// A second waiter timing out during an abort leaves it to the
    /// first: its abandoned command is turned into a No Op by that
    /// abort, or by the next timeout if it was queued later.
    async fn handle_command_timeout(&self, command: u64, kind: u32) {
        // A controller already marked dead is reset by its supervisor;
        // aborting again would only stall its waiters.
        if self.fatal_error.load(Ordering::Acquire) {
            return;
        }
        if self
            .cmd_abort_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let outcome = cmd_abort::handle_timeout(&CommandRingAbort { xhci: self }, kind).await;
        self.cmd_abort_active.store(false, Ordering::Release);
        if self.timeouts.load(Ordering::Relaxed) <= TIMEOUT_REPORT_LIMIT {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  xhci{}: command trb={:#x} type={} timed out: command ring {:?}",
                self.id,
                command,
                kind,
                outcome
            );
        }
    }

    /// Write CRCR with Command Abort. CRCR's pointer field is ignored
    /// while the ring runs, but some controllers need all 64 bits
    /// written, and if the ring stops between the two halves the
    /// pointer takes effect, so it names the command the ring is
    /// executing (Linux `xhci_abort_cmd_ring` keeps it valid the same
    /// way): if it is abandoned it becomes a No Op before the restart.
    fn write_command_abort(&self) {
        let ring = self.cmd_ring.dma_addr().raw();
        let last = self.cmd_last_completion.load(Ordering::Acquire);
        let mut head = if last >= ring && last < ring + (CMD_RING_TRBS * 16) as u64 {
            ((last - ring) / 16) as usize + 1
        } else {
            0
        };
        if head >= CMD_RING_TRBS - 1 {
            head = 0;
        }
        let (enqueue, pcs) = {
            let enq_g = self.cmd_enqueue.lock();
            let pcs_g = self.cmd_pcs.lock();
            (*enq_g, *pcs_g)
        };
        let enqueue = if enqueue >= CMD_RING_TRBS - 1 {
            0
        } else {
            enqueue
        };
        let pointer = ring + (head * 16) as u64;
        let cycle = if head == enqueue {
            pcs & TRB_CYCLE_BIT
        } else {
            // SAFETY: `pointer` names a TRB of the identity-mapped
            // command ring page.
            let d3 = unsafe {
                core::ptr::read_volatile(
                    (self.cmd_ring)
                        .cpu_ptr_at::<u32>((pointer + 12) - (self.cmd_ring).dma_addr().raw()),
                )
            };
            d3 & TRB_CYCLE_BIT
        };
        // SAFETY: identity-mapped MMIO; CRCR is a 64-bit operational
        // register written low dword first, as `bring_up` does.
        unsafe {
            self.mmio.write32(
                self.op_off + OP_CRCR,
                (pointer as u32 & !0x3F) | CRCR_CA | (cycle & CRCR_RCS),
            );
            self.mmio
                .write32(self.op_off + OP_CRCR + 4, (pointer >> 32) as u32);
        }
    }

    /// Rewrite every abandoned command still on the ring as a No Op
    /// Command TRB, keeping its cycle bit (Linux `trb_to_noop`), so the
    /// restarted ring completes it instead of executing it.
    fn noop_abandoned_commands(&self) -> usize {
        // Serialize with command publication (`submit_command_record`
        // takes the enqueue lock before the receipts).
        let _enq_g = self.cmd_enqueue.lock();
        let entries = self.command_completions.lock().abandoned_entries();
        let ring = self.cmd_ring.dma_addr().raw();
        for &entry in &entries {
            let trb = ring + (entry * 16) as u64;
            // SAFETY: identity-mapped DMA; `entry` is a data TRB of the
            // command ring the controller is stopped on.
            unsafe {
                let d3 = core::ptr::read_volatile(
                    (self.cmd_ring)
                        .cpu_ptr_at::<u32>((trb + 12) - (self.cmd_ring).dma_addr().raw()),
                );
                for offset in [0u64, 4, 8] {
                    core::ptr::write_volatile(
                        (self.cmd_ring).cpu_mut_ptr_at::<u32>(
                            (trb + offset) - (self.cmd_ring).dma_addr().raw(),
                        ),
                        0,
                    );
                }
                self.cmd_ring.sync(entry * 16, 16);
                device_dma_barrier();
                core::ptr::write_volatile(
                    (self.cmd_ring)
                        .cpu_mut_ptr_at::<u32>((trb + 12) - (self.cmd_ring).dma_addr().raw()),
                    (cmd_abort::TRB_NO_OP_COMMAND << TRB_TYPE_SHIFT) | (d3 & TRB_CYCLE_BIT),
                );
            }
            self.cmd_ring.sync(entry * 16, 16);
            device_dma_barrier();
        }
        entries.len()
    }

    /// Abandon the command-ring receipt for `command` and purge any
    /// already-queued CCE naming it. The entry stays reserved until
    /// the controller's completion for it (normal, Command Aborted or
    /// No Op) arrives; `record` swallows that completion.
    fn retire_command_receipt(&self, command: u64) {
        self.command_completions.lock().retire_pointer(command);
        self.cmd_events
            .lock()
            .retain(|event| !event_wait::command_pointer_matches(event, command));
    }

    /// Issue an Enable Slot command (§4.6.3) and wait for the
    /// completion event. Returns the assigned slot id (1..=MaxSlots)
    /// on success.
    pub async fn enable_slot(&self) -> Result<u8, XhciError> {
        // If the controller wedged itself (HCE), attempt a soft
        // re-init before submitting the command. HCE is RO and only
        // clears on HCRST — without recovery the doorbell write
        // below has no effect and we'd time out later.
        // `soft_recover` refuses while any slot is reserved; with
        // live devices the recovery path is `recover_controller`,
        // driven by the supervisor (it invalidates every binding),
        // so this call failing `NotReady` under reservations is the
        // honest outcome, not a wedge.
        if self.usbsts() & USBSTS_HCE != 0 {
            self.soft_recover()?;
        }
        // Enable Slot TRB (§6.4.3.2): all dwords 0 except TRB Type.
        let trb_type = TRB_TYPE_ENABLE_SLOT_CMD << TRB_TYPE_SHIFT;
        let command = self.submit_command_record(0, 0, 0, trb_type)?;
        let ev = self
            .await_command_event(command, |event| {
                bulk_owner::command_pointer_matches(event, command)
            })
            .await?;
        // CCE layout (§6.4.2.2):
        //   dword0..1 = command-TRB phys addr
        //   dword2[31:24] = completion code
        //   dword3[31:24] = slot id
        let ccode = ((ev[2] >> 24) & 0xFF) as u8;
        if ccode != 1 {
            return Err(XhciError::CmdFailed(ccode));
        }
        let slot_id = ((ev[3] >> 24) & 0xFF) as u8;
        // A new usb_device: its `urbnum` starts over (usb_alloc_dev).
        crate::usb_sysfs_ext::reset_urbnum(self.id, slot_id);
        Ok(slot_id)
    }

    /// Disable Slot command (xHCI §4.6.4) — releases the slot's
    /// device context back to the controller's free pool. Called
    /// from the HID enumeration cleanup path when any post-
    /// enable_slot step (Address Device, GET_DESCRIPTOR,
    /// SET_CONFIGURATION, …) fails. Best-effort: an internal
    /// failure here is logged via the returned error but the
    /// caller should ignore it because the original failure is
    /// what matters.
    pub async fn disable_slot(&self, slot_id: u8) -> Result<(), XhciError> {
        if slot_id == 0 || slot_id > self.caps.max_slots {
            return Err(XhciError::CmdFailed(0xFD));
        }
        {
            let mut slots = self.lock_slots()?;
            slots.retire(slot_id);
            let mut devices = self.devices.lock();
            if let Some(device) = devices
                .get_mut(usize::from(slot_id))
                .and_then(Option::as_mut)
            {
                device.generation = 0;
                device.endpoint_configuration = true;
                device.changing = changing::Changing::ALL;
            }
        }
        let d3 = (TRB_TYPE_DISABLE_SLOT_CMD << TRB_TYPE_SHIFT) | (u32::from(slot_id) << 24);
        let command = self.submit_command_record(0, 0, 0, d3)?;
        let ev = self
            .await_command_event(command, |event| {
                bulk_owner::command_matches(event, slot_id, command)
            })
            .await?;
        let ccode = ((ev[2] >> 24) & 0xFF) as u8;
        if ccode != 1 {
            return Err(XhciError::CmdFailed(ccode));
        }
        Ok(())
    }

    /// Drop every queued event that names `slot_id` from the two
    /// lossy demux queues. Retained receipts (command completions,
    /// per-endpoint/control latches inside `Device`) are NOT touched
    /// — they belong to operations whose waiters key on exact TRB
    /// pointers, and they die with the `Device` when it is dropped.
    fn purge_slot_events(&self, slot_id: u8) {
        for queue in [&self.cmd_events, &self.transfer_events] {
            queue.lock().retain(|event| {
                let ty = (event[3] & TRB_TYPE_MASK) >> TRB_TYPE_SHIFT;
                !((ty == TRB_TYPE_TRANSFER_EVENT || ty == TRB_TYPE_CMD_COMPLETION)
                    && event[3] >> 24 == u32::from(slot_id))
            });
        }
        // The slot's endpoint owners went with its device: a waker left
        // here would be woken by the next occupant's completions (Linux
        // kills a device's URBs, completion handlers included, before
        // its slot is freed). Dropped after the lock is released.
        let stale: Vec<(u8, u8, core::task::Waker)> = {
            let mut wakers = self.endpoint_wakers.lock();
            let mut stale = Vec::new();
            let mut index = 0;
            while index < wakers.len() {
                if wakers[index].0 == slot_id {
                    stale.push(wakers.swap_remove(index));
                } else {
                    index += 1;
                }
            }
            stale
        };
        drop(stale);
    }

    /// Endpoint completion wakers registered for `slot_id`.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn __test_endpoint_wakers(&self, slot_id: u8) -> usize {
        self.endpoint_wakers
            .lock()
            .iter()
            .filter(|entry| entry.0 == slot_id)
            .count()
    }

    /// Reclaim a disabled slot so its id can be handed out again —
    /// the explicit stop/drain/removal API the ownership model in
    /// `bulk_owner` has always required before slot reuse.
    ///
    /// Preconditions (all verified, in order):
    ///   1. The slot is retired, i.e. `disable_slot` has completed
    ///      for it. That command's completion is the hardware
    ///      quiescence proof: the controller no longer fetches the
    ///      slot's contexts or rings.
    ///   2. The retained `Device` entry is still present with
    ///      generation 0 (the state `disable_slot` leaves behind).
    ///
    /// The reclaim then: drains the hardware event ring (so no
    /// in-ring event for this slot can be demuxed after its DMA is
    /// freed), zeroes the slot's DCBAA entry, drops the `Device`
    /// (releasing the device/input contexts, control ring + data
    /// page and every endpoint ring + buffer — including the state
    /// of any TD that was still posted when the device vanished;
    /// its token fails as stale from here on), purges the slot's
    /// queued events, and only then returns the slot id to the
    /// allocatable pool.
    ///
    /// A later Address Device for this id runs under a fresh
    /// generation from the monotonic controller-global counter, so
    /// no handle issued for the previous occupant can ever match
    /// the new one. Reclaiming a live, unknown or already-reclaimed
    /// slot is refused and changes nothing.
    pub fn reclaim_slot(&self, slot_id: u8) -> Result<(), XhciError> {
        if slot_id == 0 || slot_id > self.caps.max_slots {
            return Err(XhciError::CmdFailed(0xFD));
        }
        {
            let slots = self.lock_slots()?;
            if !slots.is_retired(slot_id) {
                return Err(XhciError::NotReady);
            }
        }
        // Move anything the ISR/demux has not yet lifted out of the
        // hardware ring into the software queues, where the purge
        // below can see it. A disabled slot produces no new events,
        // so after this drain the slot is event-quiet.
        self.drain_events();

        let mut slots = self.lock_slots()?;
        // Re-check under the lock that performs the reclaim: a
        // racing reclaim of the same slot must lose here.
        if !slots.is_retired(slot_id) {
            return Err(XhciError::NotReady);
        }
        let device = {
            let mut devices = self.devices.lock();
            let entry = devices
                .get_mut(usize::from(slot_id))
                .ok_or(XhciError::CmdFailed(0xFD))?;
            if let Some(present) = entry.as_ref() {
                if present.generation != 0 {
                    // The entry never passed through
                    // `disable_slot`'s invalidation — not ours to
                    // reclaim.
                    return Err(XhciError::NotReady);
                }
            }
            // Zero the DCBAA entry before any context page is
            // freed, so no retained pointer names released memory.
            // The slot is disabled; the controller does not read
            // this entry for a disabled slot, and the write also
            // orders the free for any observer of the array. The
            // zeroing is unconditional: a slot whose Address Device
            // failed after DCBAA publication has no `Device` entry
            // but may still have a stale entry here.
            // SAFETY: DCBAA is a retained 256-entry page and
            // `slot_id <= max_slots < 256` is in range.
            unsafe {
                core::ptr::write_volatile(
                    self.dcbaa.cpu_mut_ptr_at::<u64>(u64::from(slot_id) * 8),
                    0,
                );
            }
            self.dcbaa.sync(usize::from(slot_id) * 8, 8);
            device_dma_barrier();
            entry.take()
        };
        self.purge_slot_events(slot_id);
        let reclaimed = slots.reclaim(slot_id).map_err(bulk_error);
        drop(slots);
        // Only this value still names the slot's DMA pages, now that its
        // DCBAA entry is zero, so they are given back with nothing locked.
        drop(device);
        reclaimed
    }

    /// Canonical enqueue cursor for an endpoint ring: a cursor on
    /// the Link TRB slot canonicalizes to the ring start under the
    /// toggled cycle bit — the same rule `bulk_stop::Plan` applies
    /// for the Stop profile.
    fn canonical_cursor(entries: usize, enqueue: usize, cycle: u32) -> (usize, u32) {
        if enqueue + 1 == entries {
            (0, cycle ^ 1)
        } else {
            (enqueue, cycle)
        }
    }

    /// Command TRB words for the endpoint commands (Reset Endpoint
    /// / Set TR Dequeue Pointer): dword 0..1 carry the dequeue
    /// pointer (bit 0 = Dequeue Cycle State), dword 3 the type /
    /// slot / DCI. The command-ring cycle bit is patched in by
    /// `submit_command_record`, exactly as for the `bulk_stop`
    /// coordinator's commands.
    fn endpoint_command_words(kind: u32, slot_id: u8, dci: u8, dequeue: u64) -> [u32; 4] {
        [
            dequeue as u32,
            (dequeue >> 32) as u32,
            0,
            (kind << TRB_TYPE_SHIFT) | (u32::from(slot_id) << 24) | (u32::from(dci) << 16),
        ]
    }

    /// Isoch TRB words (xHCI 1.2 §6.4.1.3, Table 6-49): d0/d1 are
    /// the 64-bit Data Buffer Pointer, d2 is the Transfer Length
    /// (bits 16:0; TD Size / Interrupter Target stay 0 for a
    /// single-packet one-shot), d3 packs the producer cycle bit,
    /// IOC, TRB Type 5 (Isoch), and SIA so the controller
    /// schedules in the next available frame. TBC (bits 7-8),
    /// TLBPC (bits 16-19), and Frame ID (bits 20-30) all stay 0.
    /// Kept pure so the in-kernel harness can pin the encoding
    /// without a controller.
    fn isoch_trb_words(phys: u64, len: u32, pcs: u32) -> [u32; 4] {
        [
            phys as u32,
            (phys >> 32) as u32,
            len,
            (TRB_TYPE_ISOCH << TRB_TYPE_SHIFT) | TRB_IOC | TRB_SIA | (pcs & TRB_CYCLE_BIT),
        ]
    }

    /// Read back one endpoint's output-context state + TR Dequeue
    /// Pointer under the caller's claim — the Stop profile's
    /// context step, shared with halt recovery.
    fn endpoint_context_snapshot(
        &self,
        slot_id: u8,
        generation: u64,
        dci: u8,
    ) -> Result<(u8, u64), XhciError> {
        let devices = self.devices.lock();
        let device = devices
            .get(usize::from(slot_id))
            .and_then(Option::as_ref)
            .ok_or(XhciError::CmdFailed(0xfd))?;
        if device.generation != generation || !device.endpoint_configuration {
            return Err(XhciError::CmdFailed(0xfd));
        }
        Ok(self.read_endpoint_context(device, dci))
    }

    /// Raw output-context read of one endpoint's state + TR Dequeue
    /// Pointer. `dci` must be 1..=31. Without a preceding command
    /// completion the value is only a snapshot (diagnostics); the
    /// recovery coordinators call it through
    /// `endpoint_context_snapshot`, under their claim.
    fn read_endpoint_context(&self, device: &Device, dci: u8) -> (u8, u64) {
        let offset = usize::from(dci) * self.context_stride() as usize;
        device._device_ctx.sync(offset, 16);
        device_dma_barrier();
        // SAFETY: the output Device Context is a retained 4 KiB
        // page; DCI <= 31 and the 32/64-byte context stride keep
        // `offset + 16` in range. The xHC updated the context
        // before the exact command completion this readback follows.
        let (state, dequeue) = unsafe {
            (
                core::ptr::read_volatile(device._device_ctx.cpu_ptr_at::<u32>(offset as u64)),
                core::ptr::read_volatile(device._device_ctx.cpu_ptr_at::<u64>(offset as u64 + 8)),
            )
        };
        ((state & 7) as u8, dequeue)
    }

    /// Recover a halted endpoint — the recovery the spec's bulk
    /// profile has always carved out as separate work ("Halted
    /// endpoint/device reset, EP0 cancellation and stalled-device
    /// CLEAR_FEATURE recovery remain separate").
    ///
    /// Runs the hardware sequence: Reset Endpoint (Halted → Stopped
    /// without touching the transfer ring), readback proving the
    /// endpoint Stopped, then Set TR Dequeue Pointer to the
    /// canonical enqueue cursor (everything before the cursor is
    /// consumed-or-discarded; nothing is replayed), a second
    /// readback proving Stopped at exactly that dequeue, and a
    /// purge of the endpoint's queued Transfer Events so the
    /// retained TD's late completion can never alias a future
    /// transfer.
    ///
    /// Covers EP0 (DCI 1; claim state in `Device::control`, released
    /// via `ControlState::force_reset` only at commit, after the
    /// hardware proof), bulk endpoints (claim state in the
    /// endpoint's `bulk_owner`, quarantined via
    /// `begin_halt_recovery`), and streamed bulk endpoints (#833:
    /// every stream TD quarantined, one Set TR Dequeue Pointer per
    /// usable stream ring). Interrupt and isochronous endpoints
    /// are refused — their submission paths retain no token state
    /// to quarantine, and this coordinator does not guess at their
    /// ownership.
    ///
    /// Discipline mirrors `stop_bulk`: claim first, publish second;
    /// once claimed, any error leaves the claim in place (the
    /// endpoint stays terminally busy) rather than reopening a
    /// possibly-live ring. On success, a retained TD's token is
    /// stale — its completion can never arrive and validation
    /// rejects it — and the data toggles restart from the canonical
    /// cursor; the device-side half of a stall is the caller's
    /// `USBDevice::clear_endpoint_halt` (CLEAR_FEATURE) job.
    pub async fn reset_endpoint(
        &self,
        slot_id: u8,
        generation: u64,
        dci: u8,
    ) -> Result<(), XhciError> {
        if slot_id == 0 || slot_id > self.caps.max_slots || dci == 0 || dci > 31 {
            return Err(XhciError::CmdFailed(0xfd));
        }
        enum Claim {
            Control,
            Bulk(Option<bulk_owner::StopIdentity>),
            /// Streamed bulk (#833): every retained stream TD is
            /// quarantined, and each usable stream ring gets its
            /// own Set TR Dequeue Pointer to its canonical cursor.
            Streams(alloc::vec::Vec<bulk_owner::StopIdentity>),
        }
        // One stream ring's recovery target: (stream, dequeue
        // target, canonical enqueue, canonical cycle).
        type StreamTarget = (u32, u64, usize, u32);
        let _user = self.begin_operation().await;
        // Claim the slot's configuration window and capture the ring
        // cursor(s), before any command is published.
        let (claim, target, new_enq, new_pcs, stream_targets) = {
            let mut devices = self.devices.lock();
            let device = match devices
                .get_mut(usize::from(slot_id))
                .and_then(Option::as_mut)
            {
                Some(device) if generation != 0 && device.generation == generation => device,
                _ => return Err(XhciError::CmdFailed(0xfd)),
            };
            if device.endpoint_configuration {
                return Err(XhciError::NotReady);
            }
            let mut stream_targets: alloc::vec::Vec<StreamTarget> = alloc::vec::Vec::new();
            let (ring, enq, pcs, claim) = if dci == 1 {
                (
                    device.ctrl_tr.dma_addr().raw(),
                    device.ctrl_enq,
                    device.ctrl_pcs,
                    Claim::Control,
                )
            } else {
                let ep = device
                    .eps
                    .get_mut(usize::from(dci - 2))
                    .and_then(Option::as_mut)
                    .ok_or(XhciError::CmdFailed(0xfa))?;
                // Interrupt endpoints qualify since their TDs may carry a
                // bulk receipt (`begin_interrupt_in`/`_out`): the same
                // owner state is quarantined, and an `arm_interrupt_in`
                // TRB holds no receipt to quarantine.
                if !matches!(
                    ep.kind,
                    EndpointKind::BulkIn
                        | EndpointKind::BulkOut
                        | EndpointKind::InterruptIn
                        | EndpointKind::InterruptOut
                ) {
                    return Err(XhciError::CmdFailed(0xf8));
                }
                if let Some(streams) = ep.streams.as_mut() {
                    let identities = streams
                        .owners
                        .begin_halt_recovery(generation)
                        .map_err(bulk_error)?;
                    for stream in 1..=streams.usable {
                        let idx = stream as usize;
                        let (s_enq, s_pcs) = Self::canonical_cursor(
                            CTRL_TR_TRBS,
                            streams.enq[idx],
                            streams.pcs[idx],
                        );
                        let s_target = (streams.rings[idx].dma_addr().raw() + (s_enq as u64) * 16)
                            | u64::from(s_pcs & 1);
                        stream_targets.push((stream, s_target, s_enq, s_pcs));
                    }
                    (0, 0, 0, Claim::Streams(identities))
                } else {
                    let identity = ep
                        .bulk
                        .begin_halt_recovery(generation)
                        .map_err(bulk_error)?;
                    (
                        ep.tr.dma_addr().raw(),
                        ep.enq,
                        ep.pcs,
                        Claim::Bulk(identity),
                    )
                }
            };
            let (new_enq, new_pcs) = Self::canonical_cursor(CTRL_TR_TRBS, enq, pcs);
            let target = (ring + (new_enq as u64) * 16) | u64::from(new_pcs & 1);
            device.endpoint_configuration = true;
            device.changing = changing::Changing::these([dci]);
            (claim, target, new_enq, new_pcs, stream_targets)
        };

        // Reset Endpoint, then prove Stopped from the readback.
        let reset = <Self as bulk_stop::Bus>::command(
            self,
            Self::endpoint_command_words(TRB_TYPE_RESET_ENDPOINT_CMD, slot_id, dci, 0),
        )
        .await;
        if let Err(error) = reset {
            // It was not halted (Context State Error), or the command could
            // not be queued. Either way nothing was done.
            if matches!(error, XhciError::CmdFailed(19)) || bulk_stop::Bus::not_sent(self, &error) {
                let mut devices = self.devices.lock();
                if let Some(device) = devices
                    .get_mut(usize::from(slot_id))
                    .and_then(Option::as_mut)
                    .filter(|device| device.generation == generation)
                {
                    let ep = match dci {
                        1 => None,
                        _ => device
                            .eps
                            .get_mut(usize::from(dci - 2))
                            .and_then(Option::as_mut),
                    };
                    match (&claim, ep) {
                        (Claim::Bulk(Some(identity)), Some(ep)) => {
                            let _ = ep.bulk.cancel_stop(*identity);
                        }
                        (Claim::Streams(identities), Some(ep)) => {
                            if let Some(streams) = ep.streams.as_mut() {
                                for identity in identities {
                                    let _ = streams.owners.cancel_stop(*identity);
                                }
                            }
                        }
                        _ => {}
                    }
                    device.endpoint_configuration = false;
                }
            }
            return Err(error);
        }
        let (state, _) = self.endpoint_context_snapshot(slot_id, generation, dci)?;
        if state != 3 {
            return Err(XhciError::CmdFailed(0xf8));
        }
        if stream_targets.is_empty() {
            // Set TR Dequeue Pointer to the canonical cursor, then
            // prove Stopped at exactly that dequeue.
            <Self as bulk_stop::Bus>::command(
                self,
                Self::endpoint_command_words(TRB_TYPE_SET_TR_DEQUEUE_CMD, slot_id, dci, target),
            )
            .await?;
            let (state, dequeue) = self.endpoint_context_snapshot(slot_id, generation, dci)?;
            if state != 3 || dequeue != target {
                return Err(XhciError::CmdFailed(0xf8));
            }
        } else {
            // Streamed endpoint: one Set TR Dequeue Pointer per
            // usable stream ring, naming the stream in dword 2,
            // each proven from its Stream Context readback
            // (dequeue | SCT_FOR_TRB).
            for (stream, s_target, _, _) in &stream_targets {
                let mut words = Self::endpoint_command_words(
                    TRB_TYPE_SET_TR_DEQUEUE_CMD,
                    slot_id,
                    dci,
                    *s_target,
                );
                words[2] = stream << 16;
                <Self as bulk_stop::Bus>::command(self, words).await?;
                let (state, _) = self.endpoint_context_snapshot(slot_id, generation, dci)?;
                if state != 3 {
                    return Err(XhciError::CmdFailed(0xf8));
                }
                let dequeue = {
                    let devices = self.devices.lock();
                    let device = devices
                        .get(usize::from(slot_id))
                        .and_then(Option::as_ref)
                        .ok_or(XhciError::CmdFailed(0xfd))?;
                    let ep = device
                        .eps
                        .get(usize::from(dci - 2))
                        .and_then(Option::as_ref)
                        .ok_or(XhciError::CmdFailed(0xfa))?;
                    let streams = ep.streams.as_ref().ok_or(XhciError::CmdFailed(0xfa))?;
                    let off = u64::from(*stream) * streams::STREAM_CTX_BYTES as u64;
                    streams.psa.sync(off as usize, 16);
                    device_dma_barrier();
                    // SAFETY: stream was validated against the
                    // array at claim; its context is in the page.
                    unsafe { core::ptr::read_volatile(streams.psa.cpu_ptr_at::<u64>(off)) }
                };
                if dequeue != s_target | 2 {
                    return Err(XhciError::CmdFailed(0xf8));
                }
            }
        }
        // Purge the endpoint's queued Transfer Events, re-verifying
        // the claim first (the Stop profile's order).
        self.endpoint_context_snapshot(slot_id, generation, dci)?;
        self.transfer_events.lock().retain(|event| {
            !(((event[3] & TRB_TYPE_MASK) >> TRB_TYPE_SHIFT) == TRB_TYPE_TRANSFER_EVENT
                && event[3] >> 24 == u32::from(slot_id)
                && (event[3] >> 16) & 0x1f == u32::from(dci))
        });
        // Commit: release the retained claim state and publish the
        // canonical cursor(s) as the ring software position(s).
        {
            let mut devices = self.devices.lock();
            let device = match devices
                .get_mut(usize::from(slot_id))
                .and_then(Option::as_mut)
            {
                Some(device) if device.generation == generation => device,
                _ => return Err(XhciError::CmdFailed(0xfd)),
            };
            match claim {
                Claim::Control => {
                    device.control.force_reset();
                    device.ctrl_enq = new_enq;
                    device.ctrl_pcs = new_pcs;
                }
                Claim::Bulk(identity) => {
                    let ep = device
                        .eps
                        .get_mut(usize::from(dci - 2))
                        .and_then(Option::as_mut)
                        .ok_or(XhciError::CmdFailed(0xfa))?;
                    ep.bulk.finish_halt_recovery(identity).map_err(bulk_error)?;
                    ep.enq = new_enq;
                    ep.pcs = new_pcs;
                }
                Claim::Streams(identities) => {
                    let ep = device
                        .eps
                        .get_mut(usize::from(dci - 2))
                        .and_then(Option::as_mut)
                        .ok_or(XhciError::CmdFailed(0xfa))?;
                    let streams = ep.streams.as_mut().ok_or(XhciError::CmdFailed(0xfa))?;
                    streams
                        .owners
                        .finish_halt_recovery(&identities)
                        .map_err(bulk_error)?;
                    for (stream, _, s_enq, s_pcs) in &stream_targets {
                        streams.enq[*stream as usize] = *s_enq;
                        streams.pcs[*stream as usize] = *s_pcs;
                    }
                }
            }
            device.endpoint_configuration = false;
        }
        Ok(())
    }

    /// Command and control-stage waits that have expired on this
    /// controller since bring-up (monotonic, wraps).
    pub(crate) fn timeout_count(&self) -> u32 {
        self.timeouts.load(Ordering::Relaxed)
    }

    /// Drain at most one ring capacity, retaining owned command/transfer
    /// completions. Counting must never bypass demux publication/ownership.
    pub fn drain_events(&self) -> usize {
        let mut n = 0;
        for _ in 0..ER_SEG_TRBS {
            if self.demux_one_event().is_none() {
                break;
            }
            n += 1;
        }
        n
    }

    /// Decode PORTSC.Speed for `port`. Returns `None` if the field
    /// holds a reserved value (or the port is out of range).
    pub fn port_speed(&self, port: u8) -> Option<PortSpeed> {
        let v = self.portsc(port)?;
        // PORTSC bits[10:13] (§5.4.8 Table 5-27).
        let speed_field = (v >> 10) & 0xF;
        PortSpeed::from_portsc_speed(speed_field)
    }

    /// Issue the Address Device command (§4.6.5) for `slot_id`
    /// against the *root-hub* `port` (xHCI 1.2 §4.5.2: a downstream
    /// device's Root Hub Port Number is always the chipset port the
    /// path *originates* from, regardless of how many hubs it
    /// transits). Equivalent to `address_device_with(slot_id, port,
    /// speed, Topology::ROOT)` — for devices reached through one or
    /// more USB hubs use `address_device_with` directly.
    pub async fn address_device(
        &self,
        slot_id: u8,
        port: u8,
        speed: PortSpeed,
    ) -> Result<u8, XhciError> {
        self.address_device_with(slot_id, port, speed, Topology::ROOT)
            .await
    }

    /// Issue the Address Device command (§4.6.5) for `slot_id`,
    /// programming the Slot Context with the supplied `topology`.
    /// Use `Topology::ROOT` for a device on the root hub (port-only
    /// addressing); supply the full hub-walk + parent-TT info for
    /// devices behind one or more USB hubs. Allocates a Device
    /// Context + Input Context + Control Transfer Ring, programs
    /// the Slot + EP0 contexts per §4.3.3, and waits for the Command
    /// Completion Event. Returns the slot id on success and stashes
    /// the per-slot state in `self.devices`.
    ///
    /// Handles both 32-byte (CSZ=0) and 64-byte (CSZ=1) contexts —
    /// the per-context stride is `0x20` or `0x40` respectively, but
    /// the field layout *within* each context is identical (the
    /// 64-byte form just pads the upper half).
    pub async fn address_device_with(
        &self,
        slot_id: u8,
        port: u8,
        speed: PortSpeed,
        topology: Topology,
    ) -> Result<u8, XhciError> {
        if slot_id == 0 || slot_id > self.caps.max_slots {
            return Err(XhciError::CmdFailed(0xFD));
        }
        if port == 0 || port > self.caps.max_ports {
            return Err(XhciError::BadPort);
        }

        let generation = next_device_generation()?;
        self.lock_slots()?
            .begin(slot_id, generation)
            .map_err(bulk_error)?;
        let mut claim = AddressAttempt {
            controller: self,
            slot: slot_id,
            generation,
            published: false,
        };
        // Existing slot ownership is retained until explicit stop/drain/removal
        // is implemented. Readdress may never replace EP0 or endpoint DMA.
        if self
            .devices
            .lock()
            .get(usize::from(slot_id))
            .is_some_and(Option::is_some)
        {
            return Err(XhciError::NotReady);
        }

        // §6.2.5 Input Context layout. Per-context stride is 32 or
        // 64 bytes depending on HCCPARAMS1.CSZ. Worst case (CSZ=1):
        // 64 (Input Control) + 64 (Slot) + 64 × 31 (EP) = 2112 bytes
        // — still fits in one 4 KiB page.
        let input =
            dma_alloc_coherent(&self.dma, 4096, DomainId::HOST).map_err(|_| XhciError::NoMemory)?;
        let dev_ctx =
            dma_alloc_coherent(&self.dma, 4096, DomainId::HOST).map_err(|_| XhciError::NoMemory)?;
        let ctrl_tr =
            dma_alloc_coherent(&self.dma, 4096, DomainId::HOST).map_err(|_| XhciError::NoMemory)?;
        let ctrl_data =
            dma_alloc_coherent(&self.dma, 4096, DomainId::HOST).map_err(|_| XhciError::NoMemory)?;

        // SAFETY: fresh owned 4 KiB CPU mappings; zero before planting Link.
        unsafe {
            core::ptr::write_bytes(input.cpu_mut_ptr::<u8>(), 0, 4096);
            core::ptr::write_bytes(dev_ctx.cpu_mut_ptr::<u8>(), 0, 4096);
            core::ptr::write_bytes(ctrl_tr.cpu_mut_ptr::<u8>(), 0, 4096);
            core::ptr::write_bytes(ctrl_data.cpu_mut_ptr::<u8>(), 0, 4096);
        }
        let input_phys = input.dma_addr().raw();
        let dev_ctx_phys = dev_ctx.dma_addr().raw();
        let ctrl_tr_phys = ctrl_tr.dma_addr().raw();
        // Plant a Link TRB at the last slot of the control transfer
        // ring so ctrl_enqueue can wrap (audit #1 — same fix as the
        // per-EP ring above). Cycle bit starts at 0; ctrl_pcs starts
        // at 1 and toggles each wrap.
        let ctrl_link_off = ((CTRL_TR_TRBS - 1) * 16) as u64;
        let ctrl_link_addr = ctrl_tr_phys + ctrl_link_off;
        let ctrl_link_d3 = (TRB_TYPE_LINK << TRB_TYPE_SHIFT) | TRB_TC;
        // SAFETY: identity-mapped DMA; offset in-page.
        unsafe {
            core::ptr::write_volatile(
                (ctrl_tr).cpu_mut_ptr_at::<u32>((ctrl_link_addr) - (ctrl_tr).dma_addr().raw()),
                ctrl_tr_phys as u32,
            );
            core::ptr::write_volatile(
                (ctrl_tr).cpu_mut_ptr_at::<u32>((ctrl_link_addr + 4) - (ctrl_tr).dma_addr().raw()),
                (ctrl_tr_phys >> 32) as u32,
            );
            core::ptr::write_volatile(
                (ctrl_tr).cpu_mut_ptr_at::<u32>((ctrl_link_addr + 8) - (ctrl_tr).dma_addr().raw()),
                0,
            );
            core::ptr::write_volatile(
                (ctrl_tr).cpu_mut_ptr_at::<u32>((ctrl_link_addr + 12) - (ctrl_tr).dma_addr().raw()),
                ctrl_link_d3,
            );
        }

        // Input Control Context (§6.2.5.1):
        //   dword0 = D-mask (drop), dword1 = A-mask (add).
        //   We add Slot (A0=1) + EP0 (A1=1).
        //
        // Slot Context (§6.2.2):
        //   dword0 bits[19:0] = Route String (0 — root port)
        //         bits[20:23] = Speed
        //         bit  [27]   = MTT (0 — high-speed-only multi-TT)
        //         bit  [28]   = Hub (0 — not a hub)
        //         bits[31:27] = Context Entries (1, only EP0 set)
        //   dword1 bits[15:0]  = Max Exit Latency (0)
        //         bits[23:16] = Root Hub Port Number (port)
        //         bits[31:24] = Number of Ports (0)
        //   dword2/3 = TT info / interrupter target / device address
        //              (engine fills device address after AddrDev).
        //
        // EP0 Context (§6.2.3):
        //   dword0 bits[16:18] = Interval (0)
        //   dword1 bits[1:0]   = Error Count (3 — typical default)
        //         bits[5:3]   = Endpoint Type (4 = Control)
        //         bits[15:8]  = Max Burst Size (0)
        //         bits[31:16] = Max Packet Size
        //   dword2/3 = TR Dequeue Pointer (low/high) | DCS
        //   dword4 bits[15:0]  = Average TRB Length (8 for Control)
        //         bits[31:16] = Max ESIT Payload Lo (0)

        let cs = self.context_stride();
        let input_ctrl = input_phys; // always at offset 0
        let slot_ctx = input_phys + cs; // immediately after Input Control
        let ep0_ctx = input_phys + cs * 2; // EP0 = DCI 1, indexed from Slot
                                           // Equivalent computation is `input_phys
                                           // + cs + cs * dci` with dci=1.

        // Input Control Context — A0 (Slot) + A1 (EP0).
        // SAFETY: identity-mapped DMA; offsets in-page.
        unsafe {
            core::ptr::write_volatile(
                (input).cpu_mut_ptr_at::<u32>((input_ctrl + 4) - (input).dma_addr().raw()),
                (1 << 0) | (1 << 1),
            );
        }

        // Slot Context dword0 + dword1 + dword2 (xHCI 1.2 §6.2.2).
        //   dword0[19:0]  Route String — 4-bit per hop down a hub
        //                 chain (§4.5.2). 0 for a root-hub device.
        //   dword0[23:20] Speed (Table 6-7: 1=FS, 2=LS, 3=HS,
        //                 4=SS, 5=SSP).
        //   dword0[25]    MTT — set for an LS/FS device behind a
        //                 multi-TT high-speed hub (`Topology::mtt`).
        //   dword0[26]    Hub — 1 if this device is a USB hub. Set
        //                 separately via Configure Endpoint after the
        //                 hub descriptor is read (`mark_as_hub`).
        //   dword0[31:27] Context Entries — DCI of the highest
        //                 valid endpoint (1 here = EP0 only).
        //   dword1[15:0]  Max Exit Latency (0).
        //   dword1[23:16] Root Hub Port Number — the chipset port
        //                 the path originates from, even for a
        //                 device behind a multi-level hub chain.
        //   dword1[31:24] Number of Ports (0 for non-hubs).
        //   dword2[7:0]   TT Hub Slot ID — slot of the parent
        //                 high-speed hub for an LS/FS device behind
        //                 it; 0 otherwise.
        //   dword2[15:8]  TT Port Number on the parent hub.
        //   dword2[17:16] TT Think Time — 0 here; it describes a
        //                 high-speed hub's own TT (`mark_as_hub`).
        let slot_d0 = (1u32 << 27)              // Context Entries = 1
                    | ((speed as u32) << 20)    // Speed
                    | (if topology.mtt { slot::SLOT_CTX_MTT_BIT } else { 0 })
                    | ((topology.route_string & ROUTE_STRING_MASK) as u32); // Route String
        let slot_d1 = (port as u32) << 16; // Root Hub Port Number
        let slot_d2 =
            (topology.parent_hub_slot_id as u32) | ((topology.parent_hub_port as u32) << 8);
        // SAFETY: same.
        unsafe {
            core::ptr::write_volatile(
                (input).cpu_mut_ptr_at::<u32>((slot_ctx) - (input).dma_addr().raw()),
                slot_d0,
            );
            core::ptr::write_volatile(
                (input).cpu_mut_ptr_at::<u32>((slot_ctx + 4) - (input).dma_addr().raw()),
                slot_d1,
            );
            core::ptr::write_volatile(
                (input).cpu_mut_ptr_at::<u32>((slot_ctx + 8) - (input).dma_addr().raw()),
                slot_d2,
            );
        }

        // EP0 Context — Control endpoint, default MaxPacketSize.
        let mps = speed.default_max_packet();
        let ep0_d1 = (3 << 1)                    // Error Count = 3
                   | (4 << 3)                    // EP Type = Control
                   | ((mps as u32) << 16); // Max Packet Size
                                           // TR Dequeue Pointer = ctrl_tr_phys, DCS = 1.
        let trdp_lo = (ctrl_tr_phys as u32) | 1;
        let trdp_hi = (ctrl_tr_phys >> 32) as u32;
        // SAFETY: same.
        unsafe {
            core::ptr::write_volatile(
                (input).cpu_mut_ptr_at::<u32>((ep0_ctx + 4) - (input).dma_addr().raw()),
                ep0_d1,
            );
            core::ptr::write_volatile(
                (input).cpu_mut_ptr_at::<u32>((ep0_ctx + 8) - (input).dma_addr().raw()),
                trdp_lo,
            );
            core::ptr::write_volatile(
                (input).cpu_mut_ptr_at::<u32>((ep0_ctx + 12) - (input).dma_addr().raw()),
                trdp_hi,
            );
            core::ptr::write_volatile(
                (input).cpu_mut_ptr_at::<u32>((ep0_ctx + 16) - (input).dma_addr().raw()),
                8u32,
            ); // Avg TRB Len
        }

        input.sync(0, input.len());
        dev_ctx.sync(0, dev_ctx.len());
        ctrl_tr.sync(0, ctrl_tr.len());
        ctrl_data.sync(0, ctrl_data.len());
        device_dma_barrier();
        // DCBAA publication is already a hardware-visible ownership boundary.
        let mut retained = bulk_owner::CommandDma::new((input, dev_ctx, ctrl_tr, ctrl_data));
        retained.publish();
        claim.published = true;
        // SAFETY: validated slot <= MaxSlots fits this retained DCBAA page.
        unsafe {
            core::ptr::write_volatile(
                self.dcbaa.cpu_mut_ptr_at::<u64>(u64::from(slot_id) * 8),
                dev_ctx_phys,
            );
        }
        self.dcbaa.sync(usize::from(slot_id) * 8, 8);
        device_dma_barrier();

        // Address Device — single BSR=0 call (xHCI 1.2 §4.6.5).
        // Earlier code did a two-phase BSR=1-then-BSR=0 dance as a
        // speculative quirk. That turned out to be the cause of the
        // USB Transaction Error (CmdFailed 4) on real Renoir
        // hardware: per §4.6.5 the Input Context is consumed during
        // Address Device processing, so feeding the same Input
        // Context to a second Address Device (BSR=0) after BSR=1
        // leaves the controller using stale state and SET_ADDRESS
        // lands mid-bus. The spec only requires the BSR=1 dance
        // when the device firmware can't tolerate a SET_ADDRESS at
        // attach time (rare); plain BSR=0 is the documented default.
        //
        // TRB layout (§6.4.3.4):
        //   dword0/1 = Input Context phys (low/high)
        //   dword2 = reserved
        //   dword3 = TRB Type | Slot ID << 24
        let trb_type = TRB_TYPE_ADDRESS_DEVICE_CMD << TRB_TYPE_SHIFT;
        let dword3 = trb_type | (u32::from(slot_id) << 24);
        let command =
            self.submit_command_record(input_phys as u32, (input_phys >> 32) as u32, 0, dword3)?;
        let ev = self
            .await_command_event(command, |event| {
                bulk_owner::command_matches(event, slot_id, command)
            })
            .await?;
        let ccode = (ev[2] >> 24) as u8;
        if ccode != 1 {
            return Err(XhciError::CmdFailed(ccode));
        }
        // Block scope: the slot-table and device-table guards must not be
        // part of this future's state across the settle await below.
        {
            let slots = self.lock_slots()?;
            if !slots.matches(slot_id, generation) {
                return Err(XhciError::NotReady);
            }
            let (input, dev_ctx, ctrl_tr, ctrl_data) = retained.complete();

            // Slot is now Addressed. Stash the per-slot state.
            let dev = Device {
                generation,
                endpoint_configuration: false,
                changing: changing::Changing::ALL,
                control: bulk_owner::ControlState::new(),
                slot_id,
                port,
                speed,
                topology,
                max_packet_ep0: mps,
                _device_ctx: dev_ctx,
                ctrl_tr,
                ctrl_pcs: 1,
                ctrl_enq: 0,
                ctrl_data,
                eps: alloc::vec::Vec::new(),
            };
            let mut g = self.devices.lock();
            let need = (slot_id as usize) + 1;
            while g.len() < need {
                g.push(None);
            }
            g[slot_id as usize] = Some(dev);
            drop(g);
            drop(slots);
            // input drops here — the Address Device command consumed
            // its contents during processing.
            let _ = input;
        }
        // SET_ADDRESS recovery (USB 2.0 §9.2.6.3: the device gets
        // 2 ms before it must answer at the new address). Linux
        // `hub_port_init` sleeps 10 ms after `hub_set_address`
        // ("let the SET_ADDRESS settle"); the first descriptor read
        // follows immediately, so the delay lives here.
        Self::settle(SET_ADDRESS_RECOVERY_MS).await;
        Ok(slot_id)
    }

    /// Evaluate Context Command (§4.6.7 / §6.4.3.6) — refresh the
    /// EP0 Max Packet Size after GET_DESCRIPTOR returns the device's
    /// real `bMaxPacketSize0`. Audit F-22 + F-23: we initially seed
    /// EP0 with the smallest legal MPS for the speed (8 for FS), then
    /// fix it up here once the device tells us the true value.
    ///
    /// Input Context layout (§6.2.3.3, Evaluate Context variant):
    ///   - Input Control: A0=0 (Slot not modified), A1=1 (EP0 add).
    ///   - Slot Context: ignored (A0=0) but xHC reads dword0..1 anyway
    ///     for some implementations — populate from current Device
    ///     Context to be safe.
    ///   - EP0 Context dword1: bits[31:16] = new Max Packet Size.
    ///
    /// Idempotent: if `new_mps` matches the cached value, returns Ok
    /// without bothering the controller.
    /// Re-issue Evaluate Context (xHCI 1.2 §4.6.7) to flip the
    /// device's Slot Context into "is a USB hub" state once we've
    /// read the Hub Class Descriptor. Per §6.2.2 the controller
    /// uses the Hub bit + Number of Ports to size internal hub
    /// state for Transaction-Translator routing on LS/FS devices
    /// behind it; without this flip the controller may refuse to
    /// address downstream devices.
    ///
    /// Input Context layout:
    ///   - A0=1 (Slot context valid), all other A bits = 0.
    ///   - Slot dword0: re-stamped with current Speed + Context
    ///     Entries, plus the Hub bit (`1<<26`) and optional MTT
    ///     bit (`1<<25`).
    ///   - Slot dword1: re-stamped with Root Hub Port Number plus
    ///     Number of Ports in bits[31:24].
    ///   - Slot dword2: preserves the parent Transaction Translator
    ///     metadata for a low/full-speed hub behind a high-speed hub.
    fn begin_context(&self, slot: u8) -> Result<EndpointConfiguration<'_>, XhciError> {
        let mut devices = self.devices.lock();
        let device = devices
            .get_mut(usize::from(slot))
            .and_then(Option::as_mut)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        if device.generation == 0 {
            return Err(XhciError::CmdFailed(0xFD));
        }
        if device.endpoint_configuration || device.control.active() {
            return Err(XhciError::NotReady);
        }
        device.endpoint_configuration = true;
        device.changing = changing::Changing::ALL;
        Ok(EndpointConfiguration {
            controller: self,
            slot,
            generation: device.generation,
            published: false,
        })
    }

    async fn evaluate_input(
        &self,
        input: DmaBuffer,
        claim: &mut EndpointConfiguration<'_>,
    ) -> Result<(), XhciError> {
        self.submit_input_context(input, claim, TRB_TYPE_EVAL_CONTEXT_CMD)
            .await
    }

    /// Submit an Input Context command (`trb_type`: Evaluate Context or
    /// Configure Endpoint) for the claimed slot and await its completion.
    async fn submit_input_context(
        &self,
        input: DmaBuffer,
        claim: &mut EndpointConfiguration<'_>,
        trb_type: u32,
    ) -> Result<(), XhciError> {
        let input_phys = input.dma_addr().raw();
        input.sync(0, input.len());
        device_dma_barrier();
        let mut retained = bulk_owner::CommandDma::new(input);
        retained.publish();
        claim.published = true;
        let d3 = (trb_type << TRB_TYPE_SHIFT) | (u32::from(claim.slot) << 24);
        let command =
            self.submit_command_record(input_phys as u32, (input_phys >> 32) as u32, 0, d3)?;
        let ev = self
            .await_command_event(command, |event| {
                bulk_owner::command_matches(event, claim.slot, command)
            })
            .await?;
        let code = (ev[2] >> 24) as u8;
        if code != 1 {
            return Err(XhciError::CmdFailed(code));
        }
        let mut devices = self.devices.lock();
        let device = devices
            .get_mut(usize::from(claim.slot))
            .and_then(Option::as_mut)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        if device.generation != claim.generation {
            return Err(XhciError::CmdFailed(0xFD));
        }
        device.endpoint_configuration = false;
        claim.published = false;
        drop(retained.complete());
        Ok(())
    }

    /// `xhci_update_hub_device`: tell the controller `slot_id` is a hub —
    /// Hub, MTT, Number of Ports and (for a high-speed hub) TT Think Time
    /// in its slot context. Evaluate Context ignores these fields (it
    /// evaluates only Interrupter Target and Max Exit Latency, xHCI 1.2
    /// §4.6.7), so, as Linux does on every xHC newer than 0.96, copy the
    /// current slot context, set the hub fields, zero the slot state and
    /// issue Configure Endpoint with A0 alone.
    pub async fn mark_as_hub(
        &self,
        slot_id: u8,
        num_ports: u8,
        multi_tt: bool,
        tt_think_time: u8,
    ) -> Result<(), XhciError> {
        self.change_slot_context(slot_id, TRB_TYPE_CONFIGURE_ENDPOINT_CMD, |speed, words| {
            words[0] |= slot::SLOT_CTX_HUB_BIT;
            if multi_tt {
                words[0] |= slot::SLOT_CTX_MTT_BIT;
            } else {
                words[0] &= !slot::SLOT_CTX_MTT_BIT;
            }
            words[1] = (words[1] & 0x00FF_FFFF) | (u32::from(num_ports) << 24);
            words[2] &= !(0x3 << 16);
            if matches!(speed, PortSpeed::High) {
                words[2] |= (u32::from(tt_think_time) & 0x3) << 16;
            }
            true
        })
        .await
    }

    /// Give the controller the current slot context of `slot_id` with a
    /// `change`, by the command `trb_type`. Nothing is sent if `change` says
    /// that there is none.
    async fn change_slot_context(
        &self,
        slot_id: u8,
        trb_type: u32,
        change: impl FnOnce(PortSpeed, &mut [u32; 4]) -> bool,
    ) -> Result<(), XhciError> {
        if slot_id == 0 || slot_id > self.caps.max_slots {
            return Err(XhciError::CmdFailed(0xFD));
        }
        let mut claim = self.begin_context(slot_id)?;
        let (speed, mut words) = {
            let g = self.devices.lock();
            let d = g
                .get(slot_id as usize)
                .and_then(|x| x.as_ref())
                .ok_or(XhciError::CmdFailed(0xFD))?;
            d._device_ctx.sync(0, 16);
            device_dma_barrier();
            let mut words = [0u32; 4];
            for (index, word) in words.iter_mut().enumerate() {
                // SAFETY: the retained output context covers these four dwords.
                *word = unsafe {
                    core::ptr::read_volatile(d._device_ctx.cpu_ptr_at::<u32>((index * 4) as u64))
                };
            }
            (d.speed, words)
        };
        if !change(speed, &mut words) {
            return Ok(());
        }

        let input =
            dma_alloc_coherent(&self.dma, 4096, DomainId::HOST).map_err(|_| XhciError::NoMemory)?;
        let input_phys = input.dma_addr().raw();
        // SAFETY: identity-mapped DMA, 4 KiB contiguous, just allocated.
        unsafe {
            core::ptr::write_bytes(input.cpu_mut_ptr::<u8>(), 0, 4096);
        }
        let slot_ctx = input_phys + self.context_stride();

        // Add Slot only (A0=1), drop mask 0, slot state zeroed
        // (`slot_ctx->dev_state = 0`).
        // SAFETY: identity-mapped DMA; all offsets are inside the page.
        unsafe {
            core::ptr::write_volatile(input.cpu_mut_ptr_at::<u32>(4), 1 << 0);
            for (index, value) in [words[0], words[1], words[2], 0].into_iter().enumerate() {
                core::ptr::write_volatile(
                    (input).cpu_mut_ptr_at::<u32>(
                        (slot_ctx + index as u64 * 4) - (input).dma_addr().raw(),
                    ),
                    value,
                );
            }
        }
        dma_wmb();

        self.submit_input_context(input, &mut claim, trb_type).await
    }

    pub async fn evaluate_context_ep0_mps(
        &self,
        slot_id: u8,
        new_mps: u16,
    ) -> Result<(), XhciError> {
        if slot_id == 0 || slot_id > self.caps.max_slots {
            return Err(XhciError::CmdFailed(0xFD));
        }
        // Snapshot current cached MPS + speed under the devices lock.
        let (cur_mps, speed, port) = {
            let g = self.devices.lock();
            let d = g
                .get(slot_id as usize)
                .and_then(|x| x.as_ref())
                .ok_or(XhciError::CmdFailed(0xFD))?;
            if d.generation == 0 {
                return Err(XhciError::CmdFailed(0xFD));
            }
            (d.max_packet_ep0, d.speed, d.port)
        };
        if cur_mps == new_mps {
            return Ok(());
        }

        let mut claim = self.begin_context(slot_id)?;
        let input =
            dma_alloc_coherent(&self.dma, 4096, DomainId::HOST).map_err(|_| XhciError::NoMemory)?;
        let input_phys = input.dma_addr().raw();
        // SAFETY: identity-mapped DMA, 4 KiB contiguous, just allocated.
        unsafe {
            core::ptr::write_bytes(input.cpu_mut_ptr::<u8>(), 0, 4096);
        }
        let cs = self.context_stride();
        let input_ctrl = input_phys;
        let slot_ctx = input_phys + cs;
        let ep0_ctx = input_phys + cs * 2;

        // Add EP0 only (A1=1, A0=0). Drop mask = 0.
        // SAFETY: identity-mapped, in-page.
        unsafe {
            core::ptr::write_volatile(
                (input).cpu_mut_ptr_at::<u32>((input_ctrl + 4) - (input).dma_addr().raw()),
                1 << 1,
            );
        }
        // Re-populate Slot Context dword0/1 (Context Entries=1 + Speed
        // + Root Hub Port) so an xHC that snapshots them sees a sane
        // shape even though A0=0.
        let slot_d0 = (1u32 << 27) | ((speed as u32) << 20);
        let slot_d1 = (port as u32) << 16;
        // SAFETY: same.
        unsafe {
            core::ptr::write_volatile(
                (input).cpu_mut_ptr_at::<u32>((slot_ctx) - (input).dma_addr().raw()),
                slot_d0,
            );
            core::ptr::write_volatile(
                (input).cpu_mut_ptr_at::<u32>((slot_ctx + 4) - (input).dma_addr().raw()),
                slot_d1,
            );
        }
        // EP0 dword1 with the new MPS. Other EP0 fields (TR Dequeue
        // Pointer, Avg TRB Length) are ignored by Evaluate Context per
        // spec — the controller only consumes the MPS field for this
        // command. Keep the EP-Type/Error-Count bits set so an xHC
        // that requires a fully-formed EP context is still happy.
        let ep0_d1 = (3 << 1) | (4 << 3) | ((new_mps as u32) << 16);
        // SAFETY: same.
        unsafe {
            core::ptr::write_volatile(
                (input).cpu_mut_ptr_at::<u32>((ep0_ctx + 4) - (input).dma_addr().raw()),
                ep0_d1,
            );
        }
        dma_wmb();

        self.evaluate_input(input, &mut claim).await?;
        // Update cache.
        {
            let mut g = self.devices.lock();
            if let Some(Some(d)) = g.get_mut(slot_id as usize) {
                d.max_packet_ep0 = new_mps;
            }
        }
        Ok(())
    }

    /// Ring the slot's doorbell. Dword layout (§5.6):
    /// bits[7:0] = DB Target (DCI), bits[31:16] = Stream ID.
    fn ring_slot_doorbell(&self, slot_id: u8, dci: u32) {
        self.ring_slot_doorbell_stream(slot_id, dci, 0);
    }

    /// Ring the slot's doorbell for one stream of a bulk endpoint
    /// (#833): DB Target (DCI) in bits [7:0], Stream ID in bits
    /// [31:16] (xHCI 1.2 §5.6, Linux `DB_STREAM`).
    fn ring_slot_doorbell_stream(&self, slot_id: u8, dci: u32, stream_id: u32) {
        let off = self.db_off + (slot_id as u64) * 4;
        self.sleep.ring(|| {
            // SAFETY: identity-mapped MMIO; slot_id < MaxSlots so the
            // doorbell array entry exists.
            unsafe {
                self.mmio
                    .write32(off, streams::doorbell_word(dci, stream_id));
            }
        });
    }

    /// Enqueue a TRB on the control transfer ring of `slot_id` and
    /// publish the cycle bit. Returns the in-page byte offset of the
    /// TRB (caller uses this to match a Transfer Event back to a
    /// specific TRB).
    fn ctrl_enqueue(
        &self,
        slot_id: u8,
        d0: u32,
        d1: u32,
        d2: u32,
        d3_no_cycle: u32,
    ) -> Result<u64, XhciError> {
        let mut g = self.devices.lock();
        let dev = g
            .get_mut(slot_id as usize)
            .and_then(|s| s.as_mut())
            .ok_or(XhciError::CmdFailed(0xFC))?;
        if !dev.control.active() || dev.generation == 0 {
            return Err(XhciError::NotReady);
        }
        if dev.ctrl_enq == CTRL_TR_TRBS - 1 {
            // Wrap: re-stamp the Link TRB with current cycle, reset
            // enq, toggle pcs. Same shape as ep_enqueue_normal's
            // wrap branch.
            let link_off = ((CTRL_TR_TRBS - 1) * 16) as u64;
            let link_addr = dev.ctrl_tr.dma_addr().raw() + link_off;
            let link_d3 =
                (TRB_TYPE_LINK << TRB_TYPE_SHIFT) | TRB_TC | (dev.ctrl_pcs & TRB_CYCLE_BIT);
            // SAFETY: identity-mapped DMA, offset in-page.
            unsafe {
                core::ptr::write_volatile(
                    (dev.ctrl_tr)
                        .cpu_mut_ptr_at::<u32>((link_addr + 12) - (dev.ctrl_tr).dma_addr().raw()),
                    link_d3,
                );
            }
            dev.ctrl_tr.sync(link_off as usize, 16);
            device_dma_barrier();
            dev.ctrl_enq = 0;
            dev.ctrl_pcs ^= 1;
        }
        let trb_off = (dev.ctrl_enq * 16) as u64;
        let trb_addr = dev.ctrl_tr.dma_addr().raw() + trb_off;
        if (d3_no_cycle & TRB_TYPE_MASK) >> TRB_TYPE_SHIFT == TRB_TYPE_SETUP_STAGE {
            // The Setup TRB requests no event; one against it is an
            // error that must end the TD (retained, never lossy).
            dev.control.expect_setup(trb_addr).map_err(bulk_error)?;
        } else if d3_no_cycle & TRB_IOC != 0 {
            dev.control.expect(trb_addr).map_err(bulk_error)?;
        }
        let d3 = d3_no_cycle | (dev.ctrl_pcs & TRB_CYCLE_BIT);
        // SAFETY: identity-mapped DMA; offset in-page.
        unsafe {
            core::ptr::write_volatile(
                (dev.ctrl_tr).cpu_mut_ptr_at::<u32>((trb_addr) - (dev.ctrl_tr).dma_addr().raw()),
                d0,
            );
            core::ptr::write_volatile(
                (dev.ctrl_tr)
                    .cpu_mut_ptr_at::<u32>((trb_addr + 4) - (dev.ctrl_tr).dma_addr().raw()),
                d1,
            );
            core::ptr::write_volatile(
                (dev.ctrl_tr)
                    .cpu_mut_ptr_at::<u32>((trb_addr + 8) - (dev.ctrl_tr).dma_addr().raw()),
                d2,
            );
        }
        dev.ctrl_tr.sync(trb_off as usize, 16);
        device_dma_barrier();
        // SAFETY: same.
        unsafe {
            core::ptr::write_volatile(
                (dev.ctrl_tr)
                    .cpu_mut_ptr_at::<u32>((trb_addr + 12) - (dev.ctrl_tr).dma_addr().raw()),
                d3,
            );
        }
        dev.ctrl_tr.sync(trb_off as usize, 16);
        device_dma_barrier();
        dev.ctrl_enq += 1;
        Ok(trb_off)
    }

    /// Match the Transfer Event generated by one specific TRB in a
    /// control-transfer TD.  A control TD has separate Data and Status
    /// Stage TRBs; both can request an event, so matching only slot + EP0
    /// would let the status event from transfer N complete transfer N+1.
    /// Stage waits use `control_td_event_matches`, which adds the
    /// Setup-stage failure rule on top of this identity check.
    pub(crate) fn control_transfer_event_matches(t: &[u32; 4], slot_id: u8, trb_phys: u64) -> bool {
        let xfer = TRB_TYPE_TRANSFER_EVENT << TRB_TYPE_SHIFT;
        let want_slot = (slot_id as u32) << 24;
        let want_ep = (DCI_CONTROL_EP) << 16;
        let event_trb = (t[0] as u64) | ((t[1] as u64) << 32);
        (t[3] & TRB_TYPE_MASK) == xfer
            && t[3] & (1 << 2) == 0
            && (t[3] & 0xFF00_0000) == want_slot
            && (t[3] & 0x001F_0000) == want_ep
            && (event_trb & !0xFu64) == trb_phys
    }

    /// Whether a Transfer Event ends the control-stage wait for
    /// `stage_trb`: either that TRB's own event, or a failure reported
    /// against the TD's Setup Stage TRB. The Setup TRB requests no event,
    /// so the only events that name it are errors — a failed SETUP
    /// transaction (USB Transaction Error) or a stall the xHC attributes
    /// to the TRB it was executing. Linux `process_ctrl_td` ends the TD
    /// on an error event against any of its TRBs; before this, such an
    /// event matched no waiter and surfaced as a timeout with EP0 halted.
    pub(crate) fn control_td_event_matches(
        t: &[u32; 4],
        slot_id: u8,
        stage_trb: u64,
        setup_trb: u64,
    ) -> bool {
        if Self::control_transfer_event_matches(t, slot_id, stage_trb) {
            return true;
        }
        let code = (t[2] >> 24) as u8;
        code != 1 && code != 13 && Self::control_transfer_event_matches(t, slot_id, setup_trb)
    }

    /// Result of one control-stage Transfer Event. Success (1) always
    /// passes; Short Packet (13) only where the caller allows it (an IN
    /// data stage that returned fewer bytes than requested).
    fn control_stage_status(event: &[u32; 4], short_ok: bool) -> Result<(), XhciError> {
        let code = (event[2] >> 24) as u8;
        if code == 1 || (short_ok && code == 13) {
            Ok(())
        } else {
            Err(XhciError::CmdFailed(code))
        }
    }

    /// Completion codes that leave EP0 Halted on the xHC: Babble (3),
    /// USB Transaction Error (4), Stall (6).
    const fn control_failure_halts(code: u8) -> bool {
        matches!(code, 3 | 4 | 6)
    }

    /// A control transfer that completed with a halting code (Babble 3,
    /// USB Transaction Error 4, Stall 6) leaves EP0 Halted on the xHC and
    /// its software claim busy, so every later request on the device
    /// would fail `NotReady`. Linux recovers with Reset Endpoint + Set TR
    /// Dequeue (`xhci_handle_halted_endpoint`); `reset_endpoint` does both
    /// and releases the claim. Other failures leave EP0 running.
    async fn recover_halted_control(&self, slot_id: u8, generation: u64, code: u8) {
        if Self::control_failure_halts(code) {
            let _ = self
                .reset_endpoint(slot_id, generation, DCI_CONTROL_EP as u8)
                .await;
        }
    }

    /// Terminal bookkeeping shared by `control_in` / `control_out`: a
    /// halting completion code runs halted-endpoint recovery, a stage
    /// timeout cancels the still-published TD. Either way EP0 is usable
    /// for the next request once the recovery proves the pipe stopped.
    async fn settle_control_failure(&self, slot_id: u8, generation: u64, error: XhciError) {
        match error {
            XhciError::CmdFailed(code) => {
                self.recover_halted_control(slot_id, generation, code).await
            }
            XhciError::CmdTimeout => self.cancel_timed_out_control(slot_id, generation).await,
            _ => {}
        }
    }

    /// Cancel a control TD whose stage wait expired. The TD is still
    /// published and its claim still busy; without this every later
    /// request on the device fails `NotReady`. Linux: `usb_kill_urb` →
    /// `xhci_urb_dequeue` (Stop Endpoint) → `xhci_handle_cmd_stop_ep` /
    /// `xhci_invalidate_cancelled_tds` (Set TR Dequeue Pointer), with a
    /// halted endpoint routed to Reset Endpoint. Best-effort like
    /// `retire_timed_out_isoch`: a failed cancel keeps the claim closed
    /// rather than reopening a possibly-live ring, and the timeout stays
    /// the reported error.
    async fn cancel_timed_out_control(&self, slot_id: u8, generation: u64) {
        let report = self.timeouts.load(Ordering::Relaxed) <= TIMEOUT_REPORT_LIMIT;
        if report {
            self.report_control_timeout(slot_id, generation);
        }
        let result = control_cancel::run(&ControlCancel {
            xhci: self,
            slot: slot_id,
            generation,
        })
        .await;
        if report {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  xhci{}: slot {} control timeout cancel: {:?}",
                self.id,
                slot_id,
                result
            );
        }
    }

    /// Cold path, timeout only: what the controller knows about the TD
    /// that never completed. EP0 state Running (1) with no event means
    /// the device kept NAKing; Halted (2), or an event below, means the
    /// transfer errored and its event was not attributed to the waiter.
    fn report_control_timeout(&self, slot_id: u8, generation: u64) {
        use core::fmt::Write as _;
        let usbsts = self.usbsts();
        let (context, port, receipts) = {
            let devices = self.devices.lock();
            match devices.get(usize::from(slot_id)).and_then(Option::as_ref) {
                Some(device) if device.generation == generation => (
                    Some(self.read_endpoint_context(device, DCI_CONTROL_EP as u8)),
                    device.port,
                    device.control.receipts(),
                ),
                _ => (None, 0, [None; 3]),
            }
        };
        // Copy the unmatched events out before printing: the console
        // must not run under the IRQ-safe queue lock.
        let mut unmatched = [[0u32; 4]; 4];
        let mut count = 0;
        for event in self.transfer_events.lock().iter() {
            if event[3] >> 24 == u32::from(slot_id) {
                if count < unmatched.len() {
                    unmatched[count] = *event;
                }
                count += 1;
            }
        }
        let _ = writeln!(
            narf_console::Writer,
            "  xhci{}: slot {} control timeout: ep0 (state, dequeue)={:x?} usbsts={:#x} portsc={:x?} overflowed={}",
            self.id,
            slot_id,
            context,
            usbsts,
            self.portsc(port),
            self.events_overflowed.load(Ordering::Relaxed),
        );
        for (name, receipt) in ["setup", "stage", "stage"].iter().zip(receipts) {
            if let Some((pointer, event)) = receipt {
                let _ = writeln!(
                    narf_console::Writer,
                    "  xhci{}: slot {}   {} trb={:#x} event={:x?}",
                    self.id,
                    slot_id,
                    name,
                    pointer,
                    event
                );
            }
        }
        let _ = writeln!(
            narf_console::Writer,
            "  xhci{}: slot {}   unmatched transfer events={} first={:x?}",
            self.id,
            slot_id,
            count,
            &unmatched[..count.min(unmatched.len())]
        );
    }

    fn begin_control(&self, slot_id: u8, generation: u64) -> Result<(u64, u64, usize), XhciError> {
        let mut devices = self.devices.lock();
        let device = devices
            .get_mut(usize::from(slot_id))
            .and_then(Option::as_mut)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        if device.endpoint_configuration {
            return Err(XhciError::NotReady);
        }
        device
            .control
            .begin(device.generation, generation)
            .map_err(bulk_error)?;
        Ok((
            device.ctrl_data.dma_addr().raw(),
            device.ctrl_tr.dma_addr().raw(),
            device.ctrl_data.cpu_mut_ptr::<u8>() as usize,
        ))
    }

    fn ring_control(&self, slot_id: u8, generation: u64) -> Result<(), XhciError> {
        let devices = self.devices.lock();
        let device = devices
            .get(usize::from(slot_id))
            .and_then(Option::as_ref)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        if generation == 0 || device.generation != generation || !device.control.active() {
            return Err(XhciError::CmdFailed(0xFD));
        }
        device_dma_barrier();
        self.ring_slot_doorbell(slot_id, DCI_CONTROL_EP);
        // The control URB is queued (usb_hcd_submit_urb's urbnum): one
        // count for the whole SETUP / DATA / STATUS TD.
        crate::usb_sysfs_ext::count_urb(self.id, slot_id);
        Ok(())
    }

    fn sync_control(&self, slot_id: u8, generation: u64, length: usize) -> Result<(), XhciError> {
        let devices = self.devices.lock();
        let device = devices
            .get(usize::from(slot_id))
            .and_then(Option::as_ref)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        if device.generation != generation || !device.control.active() {
            return Err(XhciError::CmdFailed(0xFD));
        }
        device.ctrl_data.sync(0, length);
        device_dma_barrier();
        Ok(())
    }

    fn complete_control(&self, slot_id: u8, generation: u64) -> Result<(), XhciError> {
        let mut devices = self.devices.lock();
        let device = devices
            .get_mut(usize::from(slot_id))
            .and_then(Option::as_mut)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        device
            .control
            .complete(device.generation, generation)
            .map_err(bulk_error)
    }

    /// Issue a control IN transfer with no OUT data stage and read
    /// the device-supplied bytes into `out`. Builds a Setup Stage
    /// (IDT, TRT=IN) + Data Stage (IN) + Status Stage (OUT) on the
    /// control transfer ring (§4.11.2.2), rings the slot's
    /// doorbell at DCI 1, and waits for a Transfer Event with IOC.
    ///
    /// `bm_request_type` / `b_request` / `w_value` / `w_index` /
    /// `w_length` carry the standard 8-byte SETUP packet (§9.3).
    /// `out` length must equal `w_length`.
    pub async fn control_in(
        &self,
        slot_id: u8,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        out: &mut [u8],
    ) -> Result<usize, XhciError> {
        let generation = self
            .device_generation(slot_id)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        self.control_in_generation(
            slot_id,
            generation,
            bm_request_type,
            b_request,
            w_value,
            w_index,
            out,
        )
        .await
    }

    /// `usb_control_msg`: a `USB_QUIRK_DELAY_CTRL_MSG` device gets 200 ms
    /// before its next control message.
    async fn linger_after_control(&self, slot_id: u8, generation: u64) {
        let quirks = crate::usb_quirks::of((self.id, slot_id, generation));
        if quirks & crate::usb_quirks::flags::DELAY_CTRL_MSG != 0 {
            narf_time::sleep_ms(200).await;
        }
    }

    #[allow(clippy::too_many_arguments)] // SETUP fields plus retained slot generation.
    pub async fn control_in_generation(
        &self,
        slot_id: u8,
        generation: u64,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        out: &mut [u8],
    ) -> Result<usize, XhciError> {
        self.control_in_limited(
            slot_id,
            generation,
            bm_request_type,
            b_request,
            w_value,
            w_index,
            out,
            ControlLimit::Stages,
        )
        .await
    }

    /// [`Self::control_in_generation`] that takes no longer than `limit` lets it.
    #[allow(clippy::too_many_arguments)] // SETUP fields, slot generation and limit.
    pub(crate) async fn control_in_limited(
        &self,
        slot_id: u8,
        generation: u64,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        out: &mut [u8],
        limit: ControlLimit,
    ) -> Result<usize, XhciError> {
        let result = self
            .control_in_transfer(
                slot_id,
                generation,
                bm_request_type,
                b_request,
                w_value,
                w_index,
                out,
                limit,
            )
            .await;
        if let Err(error) = result {
            self.settle_control_failure(slot_id, generation, error)
                .await;
        }
        self.linger_after_control(slot_id, generation).await;
        result
    }

    #[allow(clippy::too_many_arguments)] // SETUP fields, slot generation and limit.
    async fn control_in_transfer(
        &self,
        slot_id: u8,
        generation: u64,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        out: &mut [u8],
        limit: ControlLimit,
    ) -> Result<usize, XhciError> {
        if !control_request_is_in(bm_request_type) {
            // Internal call-site contract violation: a control-IN
            // transfer must set the USB SETUP direction bit.
            return Err(XhciError::CmdFailed(0xF8));
        }
        if out.len() > 4096 {
            return Err(XhciError::CmdFailed(0xF9));
        }
        let _user = self.begin_operation().await;
        let w_length = out.len() as u16;
        // Audit F-45: reuse the per-slot persistent control-data
        // buffer instead of alloc_coherent every call. The buffer
        // lives in the Device struct and is freed when the slot is
        // disabled. 4 KiB is enough for any descriptor we fetch
        // (max wTotalLength capped at 4096 by the kbd path).
        let (data_phys, ctrl_tr_phys, data_cpu) = self.begin_control(slot_id, generation)?;
        // Zero so a stale buffer can't be confused with the device
        // response on a short read.
        // SAFETY: identity-mapped DMA page; persistent and 4 KiB.
        unsafe {
            core::ptr::write_bytes(data_cpu as *mut u8, 0, 4096);
        }

        self.sync_control(slot_id, generation, 4096)?;

        // ── Setup Stage TRB (§6.4.1.2.1) ──────────────────────────
        // dword0 = bmRequestType | bRequest << 8 | wValue << 16
        // dword1 = wIndex | wLength << 16
        // dword2 = transfer length (always 8 for SETUP)
        // dword3 = TRB Type=2 | TRT | IDT | IOC=0
        let setup_d0 =
            (bm_request_type as u32) | ((b_request as u32) << 8) | ((w_value as u32) << 16);
        let setup_d1 = (w_index as u32) | ((w_length as u32) << 16);
        let setup_d2 = 8u32;
        let trt = if w_length > 0 {
            TRT_IN_DATA
        } else {
            TRT_NO_DATA
        };
        let setup_d3 = (TRB_TYPE_SETUP_STAGE << TRB_TYPE_SHIFT) | TRB_IDT | (trt << 16);
        let setup_trb =
            ctrl_tr_phys + self.ctrl_enqueue(slot_id, setup_d0, setup_d1, setup_d2, setup_d3)?;

        // ── Data Stage TRB (§6.4.1.2.2) ───────────────────────────
        // dword0/1 = data buffer phys
        // dword2 = TRB Transfer Length (low 17 bits)
        // dword3 = TRB Type=3 | DIR=IN | IOC=1.  We deliberately
        // request both the Data and Status completion events: the data
        // event carries its residual byte count, while draining the
        // status event prevents it leaking into the next control TD.
        let data_trb = if w_length > 0 {
            let data_d3 = (TRB_TYPE_DATA_STAGE << TRB_TYPE_SHIFT) | TRB_DIR_IN | TRB_IOC;
            Some(
                ctrl_tr_phys
                    + self.ctrl_enqueue(
                        slot_id,
                        data_phys as u32,
                        (data_phys >> 32) as u32,
                        w_length as u32,
                        data_d3,
                    )?,
            )
        } else {
            None
        };

        // ── Status Stage TRB (§6.4.1.2.3) ─────────────────────────
        // dword3 = TRB Type=4 | DIR opposite of data stage | IOC=1
        // For an IN data stage the status stage is OUT (DIR=0).
        // For NO_DATA the status stage is IN (DIR=1).
        let status_dir = if w_length > 0 { 0 } else { TRB_DIR_IN };
        let status_d3 = (TRB_TYPE_STATUS_STAGE << TRB_TYPE_SHIFT) | status_dir | TRB_IOC;
        let status_trb = ctrl_tr_phys + self.ctrl_enqueue(slot_id, 0, 0, 0, status_d3)?;

        // Ring the slot's control-EP doorbell.
        self.ring_control(slot_id, generation)?;

        let data_ev = if let Some(data_trb) = data_trb {
            Some(
                self.await_control_stage(slot_id, generation, limit, |t| {
                    Self::control_td_event_matches(t, slot_id, data_trb, setup_trb)
                })
                .await?,
            )
        } else {
            None
        };
        if let Some(ev) = data_ev {
            // Completion code 1 = Success, 13 = Short Packet (also
            // OK for Get Descriptor when the device reports fewer
            // bytes than the request asked for). A failure reported
            // against the Setup TRB ends the TD here as well.
            Self::control_stage_status(&ev, true)?;
        }
        let status_ev = self
            .await_control_stage(slot_id, generation, limit, |t| {
                Self::control_td_event_matches(t, slot_id, status_trb, setup_trb)
            })
            .await?;
        Self::control_stage_status(&status_ev, false)?;
        // Transfer Length residue lives in dword2[23:0]. Bytes
        // actually transferred = w_length - residue.
        let residue = data_ev.unwrap_or(status_ev)[2] & 0x00FF_FFFF;
        if residue > u32::from(w_length) {
            return Err(XhciError::CmdFailed(0xFB));
        }
        let xferred = (u32::from(w_length) - residue) as usize;
        self.sync_control(slot_id, generation, usize::from(w_length))?;

        // Copy data buffer → out.
        let copy = xferred.min(out.len());
        for (i, slot) in out[..copy].iter_mut().enumerate() {
            // SAFETY: `data_phys` is this slot's identity-mapped DMA
            // page; `i < copy ≤ xferred ≤ w_length ≤ 4096` keeps the
            // byte read inside that page, aligned for a `u8`.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            *slot = unsafe { core::ptr::read_volatile((data_cpu as *mut u8).add(i)) };
        }
        self.complete_control(slot_id, generation)?;
        Ok(xferred)
    }

    /// Issue a host-to-device control transfer with an OUT data
    /// stage (USB 2.0 §9.3 / xHCI 1.2 §6.4.1.2). Mirror of
    /// [`Self::control_in`]: SETUP TRB, optional Data Stage TRB
    /// (DIR=OUT), Status Stage TRB (DIR=IN), then await Transfer
    /// Event. `data` may be empty for class requests that pack
    /// everything into the SETUP packet's wValue/wIndex fields.
    /// Returns the bytes the controller acknowledged delivering.
    pub async fn control_out(
        &self,
        slot_id: u8,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data: &[u8],
    ) -> Result<usize, XhciError> {
        let generation = self
            .device_generation(slot_id)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        self.control_out_generation(
            slot_id,
            generation,
            bm_request_type,
            b_request,
            w_value,
            w_index,
            data,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)] // SETUP fields plus retained slot generation.
    pub async fn control_out_generation(
        &self,
        slot_id: u8,
        generation: u64,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data: &[u8],
    ) -> Result<usize, XhciError> {
        self.control_out_limited(
            slot_id,
            generation,
            bm_request_type,
            b_request,
            w_value,
            w_index,
            data,
            ControlLimit::Stages,
        )
        .await
    }

    /// [`Self::control_out_generation`] that takes no longer than `limit` lets it.
    #[allow(clippy::too_many_arguments)] // SETUP fields, slot generation and limit.
    pub(crate) async fn control_out_limited(
        &self,
        slot_id: u8,
        generation: u64,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data: &[u8],
        limit: ControlLimit,
    ) -> Result<usize, XhciError> {
        let setup = (bm_request_type, b_request, w_value, w_index);
        if let Some(change) = crate::usb3_lpm::Change::of(self, slot_id, generation, setup) {
            // Boxed: few requests come here, and the others need not pay for it.
            return alloc::boxed::Box::pin(change.request(self, limit)).await;
        }
        self.control_out_as_is(
            slot_id,
            generation,
            bm_request_type,
            b_request,
            w_value,
            w_index,
            data,
            limit,
        )
        .await
    }

    /// [`Self::control_out_limited`] for a request that leaves U1 and U2 alone.
    #[allow(clippy::too_many_arguments)] // SETUP fields, slot generation and limit.
    pub(crate) async fn control_out_as_is(
        &self,
        slot_id: u8,
        generation: u64,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data: &[u8],
        limit: ControlLimit,
    ) -> Result<usize, XhciError> {
        let result = self
            .control_out_transfer(
                slot_id,
                generation,
                bm_request_type,
                b_request,
                w_value,
                w_index,
                data,
                limit,
            )
            .await;
        if let Err(error) = result {
            self.settle_control_failure(slot_id, generation, error)
                .await;
        }
        self.linger_after_control(slot_id, generation).await;
        result
    }

    #[allow(clippy::too_many_arguments)] // SETUP fields, slot generation and limit.
    async fn control_out_transfer(
        &self,
        slot_id: u8,
        generation: u64,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data: &[u8],
        limit: ControlLimit,
    ) -> Result<usize, XhciError> {
        if control_request_is_in(bm_request_type) {
            // Internal call-site contract violation: a control-OUT
            // transfer must clear the USB SETUP direction bit.
            return Err(XhciError::CmdFailed(0xF8));
        }
        if data.len() > 4096 {
            return Err(XhciError::CmdFailed(0xF9));
        }
        let _user = self.begin_operation().await;
        let w_length = data.len() as u16;
        let (data_phys, ctrl_tr_phys, data_cpu) = self.begin_control(slot_id, generation)?;
        // Stage caller's bytes into the persistent control-data
        // buffer (audit F-45). Zero the prefix first so a stale
        // tail can't leak into a subsequent transfer.
        // SAFETY: identity-mapped DMA page; ≤ 4 KiB.
        unsafe {
            core::ptr::write_bytes(data_cpu as *mut u8, 0, 4096);
            for (i, b) in data.iter().enumerate() {
                core::ptr::write_volatile((data_cpu as *mut u8).add(i), *b);
            }
        }

        self.sync_control(slot_id, generation, 4096)?;

        // ── Setup Stage TRB ───────────────────────────────────────
        let setup_d0 =
            (bm_request_type as u32) | ((b_request as u32) << 8) | ((w_value as u32) << 16);
        let setup_d1 = (w_index as u32) | ((w_length as u32) << 16);
        let setup_d2 = 8u32;
        let trt = if w_length > 0 {
            TRT_OUT_DATA
        } else {
            TRT_NO_DATA
        };
        let setup_d3 = (TRB_TYPE_SETUP_STAGE << TRB_TYPE_SHIFT) | TRB_IDT | (trt << 16);
        let setup_trb =
            ctrl_tr_phys + self.ctrl_enqueue(slot_id, setup_d0, setup_d1, setup_d2, setup_d3)?;

        // ── Data Stage TRB (DIR=OUT) ──────────────────────────────
        let data_trb = if w_length > 0 {
            let data_d3 = (TRB_TYPE_DATA_STAGE << TRB_TYPE_SHIFT) | TRB_IOC; // DIR bit clear = OUT
            Some(
                ctrl_tr_phys
                    + self.ctrl_enqueue(
                        slot_id,
                        data_phys as u32,
                        (data_phys >> 32) as u32,
                        w_length as u32,
                        data_d3,
                    )?,
            )
        } else {
            None
        };

        // ── Status Stage TRB ──────────────────────────────────────
        // For an OUT data stage, status stage is IN (DIR=1). For
        // NO_DATA the status stage is also IN.
        let status_d3 = (TRB_TYPE_STATUS_STAGE << TRB_TYPE_SHIFT) | TRB_DIR_IN | TRB_IOC;
        let status_trb = ctrl_tr_phys + self.ctrl_enqueue(slot_id, 0, 0, 0, status_d3)?;

        self.ring_control(slot_id, generation)?;

        let data_ev = if let Some(data_trb) = data_trb {
            Some(
                self.await_control_stage(slot_id, generation, limit, |t| {
                    Self::control_td_event_matches(t, slot_id, data_trb, setup_trb)
                })
                .await?,
            )
        } else {
            None
        };
        if let Some(ev) = data_ev {
            Self::control_stage_status(&ev, false)?;
        }
        let status_ev = self
            .await_control_stage(slot_id, generation, limit, |t| {
                Self::control_td_event_matches(t, slot_id, status_trb, setup_trb)
            })
            .await?;
        Self::control_stage_status(&status_ev, false)?;
        let residue = data_ev.unwrap_or(status_ev)[2] & 0x00FF_FFFF;
        if residue > u32::from(w_length) {
            return Err(XhciError::CmdFailed(0xFB));
        }
        self.complete_control(slot_id, generation)?;
        Ok((u32::from(w_length) - residue) as usize)
    }

    /// Fetch the complete 18-byte USB Device Descriptor (§9.6.1) for
    /// an Addressed slot.
    ///
    /// USB 2.0 requires a host to obtain the first eight descriptor
    /// bytes before it knows a full-speed device's EP0 packet size.
    /// Refresh the EP0 context from `bMaxPacketSize0` first, then read
    /// the complete descriptor.  Returning an 8-byte prefix here would
    /// silently turn the VID/PID fields at offsets 8..12 into zeros and
    /// route a composite device to the wrong class driver.
    pub async fn get_device_descriptor(&self, slot_id: u8) -> Result<[u8; 18], XhciError> {
        let generation = self
            .device_generation(slot_id)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        self.get_device_descriptor_generation(slot_id, generation)
            .await
    }

    pub(crate) async fn get_device_descriptor_generation(
        &self,
        slot_id: u8,
        generation: u64,
    ) -> Result<[u8; 18], XhciError> {
        const HEADER_LEN: usize = 8;
        const DESCRIPTOR_LEN: usize = 18;

        let mut header = [0u8; HEADER_LEN];
        let header_len = self
            .control_in_generation(
                slot_id,
                generation,
                0x80,                               // bmRequestType: IN, Standard, Device
                USB_REQ_GET_DESCRIPTOR,             // bRequest
                (USB_DESC_TYPE_DEVICE as u16) << 8, // wValue: descriptor type | index
                0,                                  // wIndex
                &mut header,
            )
            .await?;
        if header_len != HEADER_LEN
            || header[0] as usize != DESCRIPTOR_LEN
            || header[1] != USB_DESC_TYPE_DEVICE
        {
            return Err(XhciError::CmdFailed(0xFB));
        }

        let (speed, current_mps) = {
            let devices = self.devices.lock();
            let device = devices
                .get(slot_id as usize)
                .and_then(|entry| entry.as_ref())
                .ok_or(XhciError::CmdFailed(0xFD))?;
            (device.speed, device.max_packet_ep0)
        };
        let actual_mps = speed
            .ep0_max_packet_from_descriptor(header[7])
            .ok_or(XhciError::CmdFailed(0xFB))?;
        if actual_mps != current_mps {
            self.evaluate_context_ep0_mps(slot_id, actual_mps).await?;
        }

        let mut buf = [0u8; 18];
        let n = self
            .control_in_generation(
                slot_id,
                generation,
                0x80,                               // bmRequestType: IN, Standard, Device
                USB_REQ_GET_DESCRIPTOR,             // bRequest
                (USB_DESC_TYPE_DEVICE as u16) << 8, // wValue: descriptor type | index
                0,                                  // wIndex
                &mut buf,
            )
            .await?;
        if n != DESCRIPTOR_LEN
            || buf[0] as usize != DESCRIPTOR_LEN
            || buf[1] != USB_DESC_TYPE_DEVICE
        {
            return Err(XhciError::CmdFailed(0xFB));
        }
        Ok(buf)
    }

    /// Live functional fixtures hold recycled hardware slots allocated until
    /// they obtain a generation the production Address path can own. This
    /// never reclaims or clears a retired software reservation.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn test_address_slot_unused(&self, slot_id: u8) -> bool {
        slot_id <= self.caps.max_slots && self.slots.lock().is_unused(slot_id)
    }

    pub fn device_generation(&self, slot_id: u8) -> Option<u64> {
        self.devices
            .lock()
            .get(slot_id as usize)?
            .as_ref()
            .map(|device| device.generation)
            .filter(|generation| *generation != 0)
    }

    /// Look up a previously-addressed device by slot id.
    pub fn device_info(&self, slot_id: u8) -> Option<(u8, PortSpeed, u16)> {
        let g = self.devices.lock();
        let d = g.get(slot_id as usize)?.as_ref()?;
        Some((d.port, d.speed, d.max_packet_ep0))
    }

    /// Route assigned by Address Device, used for a SuperSpeed hub's SET_HUB_DEPTH.
    pub(crate) fn slot_route_string(&self, slot_id: u8) -> Option<Route> {
        let devices = self.devices.lock();
        Some(
            devices
                .get(slot_id as usize)?
                .as_ref()?
                .topology
                .route_string,
        )
    }

    /// First addressed slot id bound to `root_port` whose retained
    /// topology has exactly `route_string`, or `None`. Root-hub
    /// devices have route 0; a hub's downstream child is identified
    /// by the route `Topology::for_downstream` computed at address
    /// time. The supervisor's detach path uses this to map a
    /// (root port, route) pair back to the slot to tear down.
    pub fn slot_for_route(&self, root_port: u8, route_string: Route) -> Option<u8> {
        let g = self.devices.lock();
        for (idx, slot) in g.iter().enumerate() {
            if let Some(d) = slot {
                if d.port == root_port
                    && d.generation != 0
                    && d.topology.route_string == route_string
                {
                    return Some(idx as u8);
                }
            }
        }
        None
    }

    /// First addressed slot id bound to `port`, or `None` if no slot
    /// is currently bound. Used by test cleanup to recycle stale port
    /// bindings left over by prior tests.
    pub fn slot_for_port(&self, port: u8) -> Option<u8> {
        let g = self.devices.lock();
        for (idx, slot) in g.iter().enumerate() {
            if let Some(d) = slot {
                if d.port == port && d.generation != 0 {
                    return Some(idx as u8);
                }
            }
        }
        None
    }

    /// Fetch the 9-byte Configuration Descriptor header (§9.6.3) for
    /// `cfg_index` (typically 0). To read the full configuration tree
    /// (interface + endpoint descriptors), call again with a buffer
    /// sized to `wTotalLength` from the header.
    pub async fn get_config_descriptor(
        &self,
        slot_id: u8,
        cfg_idx: u8,
        out: &mut [u8],
    ) -> Result<usize, XhciError> {
        let generation = self
            .device_generation(slot_id)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        self.get_config_descriptor_generation(slot_id, generation, cfg_idx, out)
            .await
    }

    pub(crate) async fn get_config_descriptor_generation(
        &self,
        slot_id: u8,
        generation: u64,
        cfg_idx: u8,
        out: &mut [u8],
    ) -> Result<usize, XhciError> {
        // wValue = (descriptor_type << 8) | descriptor_index. Type
        // 2 = CONFIGURATION (§9.4 Table 9-5).
        let w_value = (2u16 << 8) | (cfg_idx as u16);
        self.control_in_generation(
            slot_id,
            generation,
            0x80, // bmRequestType: IN, Standard, Device
            USB_REQ_GET_DESCRIPTOR,
            w_value,
            0,
            out,
        )
        .await
    }

    /// Issue Configure Endpoint (§4.6.6) for `slot_id`, programming
    /// the supplied `endpoints` into the slot's Input Context. The
    /// engine reads the input context and copies updates into the
    /// device context.
    ///
    /// Spec note: Configure Endpoint with the Deconfigure (DC) bit
    /// clear is the typical flow — caller-supplied add-mask covers
    /// every endpoint listed in `endpoints`. Stage-5 cut: caller
    /// must include EP0 (Slot Context A0) is left untouched; we
    /// only flip A bits for the endpoints they pass.
    pub async fn configure_endpoints(
        &self,
        slot_id: u8,
        endpoints: &[EndpointConfig],
    ) -> Result<(), XhciError> {
        let generation = self
            .device_generation(slot_id)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        self.configure_endpoints_generation(slot_id, generation, endpoints)
            .await
    }

    /// Configure endpoints with xHCI bulk streams (#833 UAS):
    /// `usable_streams[i]` is the usable stream-ID count
    /// (`1..=usable_streams[i]`) for `endpoints[i]`, 0 for a plain
    /// endpoint ring. A streamed endpoint must be bulk on a
    /// SuperSpeed slot; its Primary Stream Context Array, per-stream
    /// rings and DMA pages are allocated here and retained in the
    /// endpoint state, the Endpoint Context carries MaxPStreams +
    /// LSA with the TR Dequeue Pointer referencing the array
    /// (Linux `xhci_setup_streams_ep_input_ctx`), and TDs ride it
    /// through [`Self::begin_bulk_stream_in`] /
    /// [`Self::begin_bulk_stream_out`]. Refused before any command
    /// is published when the controller's MaxPSASize cannot hold
    /// the array, so the caller can fall back (UAS → BOT).
    pub async fn configure_endpoints_streamed(
        &self,
        slot_id: u8,
        endpoints: &[EndpointConfig],
        usable_streams: &[u32],
    ) -> Result<(), XhciError> {
        if endpoints.len() != usable_streams.len() {
            return Err(XhciError::CmdFailed(0xFB));
        }
        let generation = self
            .device_generation(slot_id)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        self.configure_endpoints_inner(slot_id, generation, endpoints, Some(usable_streams))
            .await
    }

    pub(crate) async fn configure_endpoints_generation(
        &self,
        slot_id: u8,
        generation: u64,
        endpoints: &[EndpointConfig],
    ) -> Result<(), XhciError> {
        self.configure_endpoints_inner(slot_id, generation, endpoints, None)
            .await
    }

    async fn configure_endpoints_inner(
        &self,
        slot_id: u8,
        generation: u64,
        endpoints: &[EndpointConfig],
        usable_streams: Option<&[u32]>,
    ) -> Result<(), XhciError> {
        if endpoints.is_empty() {
            return Ok(());
        }
        // The controller refuses an endpoint whose interval is too short for
        // the exit latency of the slot.
        let paused = crate::usb3_lpm::pause(self, slot_id, generation).await?;
        let result = self
            .add_endpoints(slot_id, generation, endpoints, usable_streams)
            .await;
        if let Some(paused) = paused {
            paused.end(self).await;
        }
        result
    }

    async fn add_endpoints(
        &self,
        slot_id: u8,
        generation: u64,
        endpoints: &[EndpointConfig],
        usable_streams: Option<&[u32]>,
    ) -> Result<(), XhciError> {
        let _user = self.begin_operation().await;

        let mut seen = 0u32;
        for ep in endpoints {
            let dci = ep.dci();
            if !(2..=31).contains(&dci) || seen & (1u32 << dci) != 0 {
                return Err(XhciError::CmdFailed(0xFB));
            }
            seen |= 1u32 << dci;
        }
        let (speed, existing_max) = {
            let mut devices = self.devices.lock();
            let device = devices
                .get_mut(slot_id as usize)
                .and_then(Option::as_mut)
                .ok_or(XhciError::CmdFailed(0xFD))?;
            if generation == 0 || device.generation != generation {
                return Err(XhciError::CmdFailed(0xFD));
            }
            if device.control.active()
                || device.endpoint_configuration
                || endpoints.iter().any(|ep| {
                    let dci = ep.dci();
                    !(2..=31).contains(&dci)
                        || device
                            .eps
                            .get(dci.saturating_sub(2) as usize)
                            .is_some_and(Option::is_some)
                })
            {
                return Err(XhciError::NotReady);
            }
            device.endpoint_configuration = true;
            device.changing = changing::Changing::these(endpoints.iter().map(|ep| ep.dci()));
            let existing_max = device
                .eps
                .iter()
                .flatten()
                .map(|ep| ep.dci as u32)
                .max()
                .unwrap_or(1);
            (device.speed, existing_max)
        };
        let mut claim = EndpointConfiguration {
            controller: self,
            slot: slot_id,
            generation,
            published: false,
        };

        // Allocate Input Context (4 KiB, zeroed). Layout matches
        // address_device — Input Control at 0, Slot Ctx at one
        // stride, per-EP Ctx at `stride * (1 + dci - 1)` =
        // `stride * dci`. The stride is 32 or 64 depending on CSZ.
        let input =
            dma_alloc_coherent(&self.dma, 4096, DomainId::HOST).map_err(|_| XhciError::NoMemory)?;
        let input_phys = input.dma_addr().raw();
        // SAFETY: identity-mapped DMA; fresh 4 KiB page.
        unsafe {
            core::ptr::write_bytes(input.cpu_mut_ptr::<u8>(), 0, 4096);
        }

        // Build per-endpoint state + the Input Control + per-EP
        // contexts. The transfer rings live in `EndpointState`
        // values that we move into `dev.eps` after the command
        // succeeds.
        let mut new_eps: alloc::vec::Vec<EndpointState> =
            alloc::vec::Vec::with_capacity(endpoints.len());
        let mut add_mask: u32 = 0;

        // Add Slot Context (A0) so the engine refreshes Context
        // Entries — required when adding endpoints past EP0.
        // §4.6.6 step 1.
        add_mask |= 1 << 0;

        // Need to compute the new "Context Entries" value: highest
        // DCI in use + 1, capped at 31. Default-control = DCI 1.
        let mut max_dci = existing_max;
        let quirks = crate::usb_quirks::of((self.id, slot_id, generation));

        for (ep_index, mut ep) in endpoints.iter().copied().enumerate() {
            // usb_parse_endpoint's LINEAR_*_INTR_BINTERVAL fix.
            crate::usb_quirks::fix_endpoint(quirks, speed, &mut ep);
            let dci = ep.dci();
            if !(2..=31).contains(&dci) {
                return Err(XhciError::CmdFailed(0xFB));
            }
            // SS slot with a companion: burst/mult/ESIT from
            // the companion, not the USB 2.0 product. A
            // companion on a non-SS slot is a descriptor-walk
            // bug and refuses rather than being ignored.
            let params = context_params(speed, ep, self.hcc_params2(), self.intel)
                .ok_or(XhciError::CmdFailed(0xFB))?;
            max_dci = max_dci.max(dci as u32);
            add_mask |= 1 << dci;
            let usable = usable_streams.map_or(0, |counts| counts[ep_index]);
            if usable != 0
                && (!matches!(ep.kind, EndpointKind::BulkIn | EndpointKind::BulkOut)
                    || !matches!(speed, PortSpeed::Super | PortSpeed::SuperPlus)
                    || usable > 255)
            {
                return Err(XhciError::CmdFailed(0xFB));
            }
            let stream_state = if usable != 0 {
                // Used by every task that has a tag, freed by the detach.
                Some(narf_lib::sync::with_shared_alloc(|| {
                    alloc_stream_endpoint(&self.dma, usable, self.max_psa_size)
                })?)
            } else {
                None
            };

            // All transfers that an isochronous endpoint has in flight fit in its ring.
            let ring_trbs = if ep.kind.is_isochronous() {
                burst::ring_trbs(params.max_esit_payload as usize)
            } else {
                CTRL_TR_TRBS
            };
            let ring_bytes = burst::ring_bytes(ring_trbs);
            let tr = dma_alloc_coherent(&self.dma, ring_bytes, DomainId::HOST)
                .map_err(|_| XhciError::NoMemory)?;
            let tr_phys = tr.dma_addr().raw();
            let window = u64::from(burst::WINDOW);
            if tr_phys % window + ring_bytes as u64 > window {
                return Err(XhciError::NoMemory);
            }
            // SAFETY: same.
            unsafe {
                core::ptr::write_bytes(tr.cpu_mut_ptr::<u8>(), 0, ring_bytes);
            }
            // Plant a Link TRB at the last slot pointing back
            // to slot 0 with TC=1. Cycle bit starts at 0 (the
            // producer's pcs starts at 1; first time we cross the
            // Link, hardware sees Cycle=0 matching its initial CCS
            // expectation, follows the link, and toggles. We toggle
            // pcs in lockstep on the producer side).
            let link_trb_off = ((ring_trbs - 1) * 16) as u64;
            let link_addr = tr_phys + link_trb_off;
            let link_d3 = (TRB_TYPE_LINK << TRB_TYPE_SHIFT) | TRB_TC; // TC=1, cycle=0
                                                                      // SAFETY: identity-mapped DMA, offset checked.
            unsafe {
                core::ptr::write_volatile(
                    (tr).cpu_mut_ptr_at::<u32>((link_addr) - (tr).dma_addr().raw()),
                    tr_phys as u32,
                );
                core::ptr::write_volatile(
                    (tr).cpu_mut_ptr_at::<u32>((link_addr + 4) - (tr).dma_addr().raw()),
                    (tr_phys >> 32) as u32,
                );
                core::ptr::write_volatile(
                    (tr).cpu_mut_ptr_at::<u32>((link_addr + 8) - (tr).dma_addr().raw()),
                    0,
                );
                core::ptr::write_volatile(
                    (tr).cpu_mut_ptr_at::<u32>((link_addr + 12) - (tr).dma_addr().raw()),
                    link_d3,
                );
            }
            // Persistent per-EP DMA scratch. One page; bulk_in /
            // bulk_out reuse this instead of allocating on every
            // call (audit #14: drop-then-reuse races with delayed
            // DMA writes when the IOMMU is on).
            let dma_buf = dma_alloc_coherent(&self.dma, 4096, DomainId::HOST)
                .map_err(|_| XhciError::NoMemory)?;

            // One DMA page per isoch pipeline slot (#2060), so
            // concurrent isoch TDs on one endpoint never stage
            // into the same page. Non-isochronous endpoints leave
            // the slots empty; their bulk/interrupt paths keep
            // using `dma_buf`.
            let mut isoch_bufs: [Option<DmaBuffer>; ISOCH_PIPELINE_DEPTH] =
                [None, None, None, None];
            if ep.kind.is_isochronous() {
                // A SuperSpeed endpoint sends several bursts in an interval. The TRBs of
                // the TD keep to the 64 KiB boundaries ([`burst::Td`]).
                let interval = params.max_esit_payload as usize;
                for slot in isoch_bufs.iter_mut() {
                    let bytes = interval.max(4096).next_power_of_two();
                    let buffer = dma_alloc_coherent(&self.dma, bytes, DomainId::HOST)
                        .map_err(|_| XhciError::NoMemory)?;
                    *slot = Some(buffer);
                }
            }

            // EP context at `cs + cs * dci` = `cs * (1 + dci)`. cs
            // = 32 (CSZ=0) or 64 (CSZ=1).
            let cs = self.context_stride();
            let ep_ctx = input_phys + cs * (1 + dci as u64);
            let mut ep_d0 = ((params.mult as u32) << 8)
                | ((params.interval as u32) << 16)
                | (((params.max_esit_payload >> 16) & 0xff) << 24);
            if let Some(streams) = &stream_state {
                ep_d0 |= ep_context_max_pstreams_field(streams.max_pstreams) | streams::EP_CTX_LSA;
            }
            let ep_d1 = ((params.error_count as u32) << 1)
                | (ep.kind.ep_type() << 3)
                | ((params.max_burst as u32) << 8)
                | ((params.max_packet as u32) << 16);
            // A streamed endpoint's TR Dequeue Pointer references
            // the Primary Stream Context Array itself, with no
            // DCS bit (Linux `xhci_setup_streams_ep_input_ctx`
            // writes the bare array DMA address); a plain endpoint
            // references its transfer ring with DCS=1.
            let dequeue_ptr = match &stream_state {
                Some(streams) => streams.psa.dma_addr().raw(),
                None => tr_phys | 1,
            };
            let trdp_lo = dequeue_ptr as u32;
            let trdp_hi = (dequeue_ptr >> 32) as u32;
            // Average TRB length — spec recommends `max_packet / 2`
            // for bulk; 8 for control. We use 8 as a safe default
            // for everything except isoch.
            let avg_trb = match ep.kind {
                EndpointKind::IsochIn | EndpointKind::IsochOut => params.max_esit_payload,
                EndpointKind::InterruptIn | EndpointKind::InterruptOut => {
                    u32::from(params.max_packet)
                }
                _ => 8u32,
            };
            let ep_d4 =
                avg_trb.min(u32::from(u16::MAX)) | ((params.max_esit_payload & 0xffff) << 16);
            // SAFETY: identity-mapped DMA; offset in-page.
            unsafe {
                core::ptr::write_volatile(
                    (input).cpu_mut_ptr_at::<u32>((ep_ctx) - (input).dma_addr().raw()),
                    ep_d0,
                );
                core::ptr::write_volatile(
                    (input).cpu_mut_ptr_at::<u32>((ep_ctx + 4) - (input).dma_addr().raw()),
                    ep_d1,
                );
                core::ptr::write_volatile(
                    (input).cpu_mut_ptr_at::<u32>((ep_ctx + 8) - (input).dma_addr().raw()),
                    trdp_lo,
                );
                core::ptr::write_volatile(
                    (input).cpu_mut_ptr_at::<u32>((ep_ctx + 12) - (input).dma_addr().raw()),
                    trdp_hi,
                );
                core::ptr::write_volatile(
                    (input).cpu_mut_ptr_at::<u32>((ep_ctx + 16) - (input).dma_addr().raw()),
                    ep_d4,
                );
            }
            tr.sync(0, tr.len());
            new_eps.push(EndpointState {
                bulk: bulk_owner::State::new(),
                streams: stream_state,
                isoch: bulk_owner::IsochPool::new(),
                isoch_bufs,
                dci,
                max_packet: params.max_packet,
                kind: ep.kind,
                config: endpoints[ep_index],
                tr,
                ring_trbs,
                dma_buf,
                pcs: 1,
                enq: 0,
            });
        }

        // Slot Context: per xHCI §4.6.6 step 1, copy ALL Slot
        // Context dwords from the running Device Context into the
        // Input Slot Context, then update Context Entries
        // (dword0 bits[31:27]) to reflect the new max DCI. Pre-fix
        // (audit F-31) only copied dword0/1 — leaving dword2/3
        // (TT info, interrupter target, USB device address) zeroed,
        // which the engine writes back to the Device Context after
        // command processing. On real hardware that wipes the
        // assigned device address and leaves the slot in Default
        // state, breaking later control transfers.
        let slot_context = {
            let devices = self.devices.lock();
            let device = devices
                .get(usize::from(slot_id))
                .and_then(Option::as_ref)
                .ok_or(XhciError::CmdFailed(0xFD))?;
            if device.generation != generation {
                return Err(XhciError::NotReady);
            }
            device._device_ctx.sync(0, 16);
            device_dma_barrier();
            let mut words = [0u32; 4];
            for (index, word) in words.iter_mut().enumerate() {
                // SAFETY: the retained output context covers these four dwords.
                *word = unsafe {
                    core::ptr::read_volatile(
                        device._device_ctx.cpu_ptr_at::<u32>((index * 4) as u64),
                    )
                };
            }
            words
        };
        let slot_ctx_off = input_phys + self.context_stride();
        // Copy the full Slot Context (4 dwords; bytes 0..16). The
        // remainder of the per-context stride is reserved/RsvdZ
        // and was zeroed by the page-zero above.
        // SAFETY: identity-mapped DMA on both ends; both regions
        // owned and 4 KiB.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            for off in 0..4u64 {
                let v = slot_context[off as usize];
                core::ptr::write_volatile(
                    (input)
                        .cpu_mut_ptr_at::<u32>((slot_ctx_off + off * 4) - (input).dma_addr().raw()),
                    v,
                );
            }
            // Refresh Context Entries with the new max DCI.
            let d0 = core::ptr::read_volatile(
                (input).cpu_ptr_at::<u32>((slot_ctx_off) - (input).dma_addr().raw()),
            );
            let new_d0 = (d0 & !(0x1Fu32 << 27)) | (max_dci << 27);
            core::ptr::write_volatile(
                (input).cpu_mut_ptr_at::<u32>((slot_ctx_off) - (input).dma_addr().raw()),
                new_d0,
            );
        }

        // Input Control Context: dword1 = add mask.
        // SAFETY: identity-mapped DMA.
        unsafe {
            core::ptr::write_volatile(input.cpu_mut_ptr_at::<u32>(4), add_mask);
        }

        // Issue Configure Endpoint (§6.4.3.5): same TRB shape as
        // Address Device, different Type.
        let trb_type = TRB_TYPE_CONFIGURE_ENDPOINT_CMD << TRB_TYPE_SHIFT;
        let dword3 = trb_type | ((slot_id as u32) << 24);
        input.sync(0, input.len());
        device_dma_barrier();
        // Once the command is published, cancellation/timeout cannot free
        // its Input Context or endpoint rings. Keep them retained until
        // an exact terminal completion permits adoption into the slot.
        let mut retained = bulk_owner::CommandDma::new((input, new_eps));
        let command_trb = self.submit_configuration(input_phys, dword3).await?;
        retained.publish();
        claim.published = true;
        let ev = self
            .await_command_event(command_trb, |event| {
                bulk_owner::command_matches(event, slot_id, command_trb)
            })
            .await?;
        let ccode = ((ev[2] >> 24) & 0xFF) as u8;
        if ccode != 1 {
            return Err(XhciError::CmdFailed(ccode));
        }

        // Stash the endpoint states on the slot. Sized so a vec
        // index of `dci - 2` works.
        let mut g = self.devices.lock();
        let dev = g
            .get_mut(slot_id as usize)
            .and_then(|s| s.as_mut())
            .ok_or(XhciError::CmdFailed(0xFC))?;
        if dev.generation != generation || !dev.endpoint_configuration {
            return Err(XhciError::NotReady);
        }
        // The originating command's Success event proves the Input Context
        // was consumed; endpoint DMA remains retained in dev.eps.
        let (input, new_eps) = retained.complete();
        // A usbfs program, a class driver or the enumeration configures the
        // endpoints, and the interrupt and every other user read the table.
        narf_lib::sync::with_shared_alloc(|| {
            for ep in new_eps {
                let dci = ep.dci as usize;
                let need = dci.saturating_sub(2) + 1;
                while dev.eps.len() < need {
                    dev.eps.push(None);
                }
                dev.eps[dci - 2] = Some(ep);
            }
        });
        dev.endpoint_configuration = false;
        claim.published = false;
        let _ = input;
        Ok(())
    }

    /// Issue Configure Endpoint (§4.6.6) with the Drop Context flags of
    /// `dcis` set, the inverse of [`Self::configure_endpoints_generation`]:
    /// Linux `usb_hcd_alloc_bandwidth` drops the old alternate setting's
    /// endpoints before adding the new one's (`xhci_drop_endpoint`).
    ///
    /// Every listed endpoint must be configured and idle: a retained bulk
    /// or isochronous TD still owns its ring and DMA page, so the drop is
    /// refused with `NotReady` rather than freeing memory the controller
    /// may write. An armed interrupt TRB is not retained and is discarded
    /// with the endpoint, as the controller discards it.
    pub(crate) async fn drop_endpoints_generation(
        &self,
        slot_id: u8,
        generation: u64,
        dcis: &[u8],
    ) -> Result<(), XhciError> {
        if dcis.is_empty() {
            return Ok(());
        }
        let _user = self.begin_operation().await;
        let mut drop_mask = 0u32;
        for &dci in dcis {
            if !(2..=31).contains(&dci) || drop_mask & (1u32 << dci) != 0 {
                return Err(XhciError::CmdFailed(0xFB));
            }
            drop_mask |= 1u32 << dci;
        }
        let max_dci = {
            let mut devices = self.devices.lock();
            let device = devices
                .get_mut(slot_id as usize)
                .and_then(Option::as_mut)
                .ok_or(XhciError::CmdFailed(0xFD))?;
            if generation == 0 || device.generation != generation {
                return Err(XhciError::CmdFailed(0xFD));
            }
            let busy = dcis.iter().any(|&dci| {
                match device
                    .eps
                    .get(usize::from(dci - 2))
                    .and_then(Option::as_ref)
                {
                    None => true,
                    Some(ep) => {
                        ep.bulk.active()
                            || ep.isoch.active()
                            || ep.streams.as_ref().is_some_and(StreamEndpoint::active)
                    }
                }
            });
            if device.control.active() || device.endpoint_configuration || busy {
                return Err(XhciError::NotReady);
            }
            device.endpoint_configuration = true;
            device.changing = changing::Changing::these(dcis.iter().copied());
            device
                .eps
                .iter()
                .flatten()
                .map(|ep| u32::from(ep.dci))
                .filter(|&dci| drop_mask & (1u32 << dci) == 0)
                .max()
                .unwrap_or(1)
        };
        let mut claim = EndpointConfiguration {
            controller: self,
            slot: slot_id,
            generation,
            published: false,
        };
        let input =
            dma_alloc_coherent(&self.dma, 4096, DomainId::HOST).map_err(|_| XhciError::NoMemory)?;
        let input_phys = input.dma_addr().raw();
        // SAFETY: identity-mapped DMA; fresh 4 KiB page.
        unsafe {
            core::ptr::write_bytes(input.cpu_mut_ptr::<u8>(), 0, 4096);
        }
        // The Slot Context is copied whole and its Context Entries lowered
        // to the highest endpoint that remains, as on the add path (F-31).
        let slot_context = {
            let devices = self.devices.lock();
            let device = devices
                .get(usize::from(slot_id))
                .and_then(Option::as_ref)
                .ok_or(XhciError::CmdFailed(0xFD))?;
            if device.generation != generation {
                return Err(XhciError::NotReady);
            }
            device._device_ctx.sync(0, 16);
            device_dma_barrier();
            let mut words = [0u32; 4];
            for (index, word) in words.iter_mut().enumerate() {
                // SAFETY: the retained output context covers these four dwords.
                *word = unsafe {
                    core::ptr::read_volatile(
                        device._device_ctx.cpu_ptr_at::<u32>((index * 4) as u64),
                    )
                };
            }
            words
        };
        let slot_ctx_off = self.context_stride();
        // SAFETY: identity-mapped DMA; every offset lies in the zeroed page.
        unsafe {
            for (index, word) in slot_context.iter().enumerate() {
                let value = if index == 0 {
                    (word & !(0x1Fu32 << 27)) | (max_dci << 27)
                } else {
                    *word
                };
                core::ptr::write_volatile(
                    input.cpu_mut_ptr_at::<u32>(slot_ctx_off + index as u64 * 4),
                    value,
                );
            }
            // Input Control Context: dword0 = drop flags, dword1 = add
            // flags (A0 so the engine refreshes Context Entries).
            core::ptr::write_volatile(input.cpu_mut_ptr_at::<u32>(0), drop_mask);
            core::ptr::write_volatile(input.cpu_mut_ptr_at::<u32>(4), 1);
        }
        let trb_type = TRB_TYPE_CONFIGURE_ENDPOINT_CMD << TRB_TYPE_SHIFT;
        let dword3 = trb_type | ((slot_id as u32) << 24);
        input.sync(0, input.len());
        device_dma_barrier();
        let mut retained = bulk_owner::CommandDma::new(input);
        let command_trb = self.submit_configuration(input_phys, dword3).await?;
        retained.publish();
        claim.published = true;
        let ev = self
            .await_command_event(command_trb, |event| {
                bulk_owner::command_matches(event, slot_id, command_trb)
            })
            .await?;
        let ccode = ((ev[2] >> 24) & 0xFF) as u8;
        if ccode != 1 {
            return Err(XhciError::CmdFailed(ccode));
        }
        let input = retained.complete();
        let dropped: alloc::vec::Vec<EndpointState> = {
            let mut devices = self.devices.lock();
            let device = devices
                .get_mut(slot_id as usize)
                .and_then(Option::as_mut)
                .ok_or(XhciError::CmdFailed(0xFC))?;
            if device.generation != generation || !device.endpoint_configuration {
                return Err(XhciError::NotReady);
            }
            let dropped = dcis
                .iter()
                .filter_map(|&dci| device.eps.get_mut(usize::from(dci - 2))?.take())
                .collect();
            device.endpoint_configuration = false;
            dropped
        };
        claim.published = false;
        // Transfer Events the dropped endpoints posted before the command
        // name rings that no longer exist; no poller may consume them.
        self.transfer_events.lock().retain(|event| {
            let slot = (event[3] >> 24) as u8;
            let dci = ((event[3] >> 16) & 0x1F) as u8;
            slot != slot_id || drop_mask & (1u32 << dci) == 0
        });
        for &dci in dcis {
            self.clear_endpoint_waker(slot_id, dci);
        }
        // The Success event proves the controller released the rings.
        drop(dropped);
        drop(input);
        Ok(())
    }

    /// Enqueue a single Normal TRB on the bulk endpoint at `dci`
    /// pointing at `phys`+`len`, with IOC set so the engine fires
    /// a Transfer Event on completion.
    fn ep_enqueue_normal(
        &self,
        slot_id: u8,
        dci: u8,
        phys: u64,
        len: u32,
    ) -> Result<(), XhciError> {
        let mut devices = self.devices.lock();
        let device = devices
            .get_mut(slot_id as usize)
            .and_then(Option::as_mut)
            .ok_or(XhciError::CmdFailed(0xFC))?;
        if device.is_changing(dci) {
            return Err(XhciError::NotReady);
        }
        let ep = device
            .eps
            .get_mut(dci_ep_index(dci)?)
            .and_then(Option::as_mut)
            .ok_or(XhciError::CmdFailed(0xFA))?;
        if ep.bulk.active() || ep.streams.is_some() {
            // A streamed endpoint's ring is its stream array; the
            // plain ring is never rung (#833).
            return Err(XhciError::NotReady);
        }
        enqueue_normal_on(&ep.tr, &mut ep.pcs, &mut ep.enq, phys, len);
        Ok(())
    }

    /// Submit a single iso-OUT transfer (host→device, e.g. UAC PCM
    /// playback packet). Caller's `data` is staged into the TD's
    /// own per-transfer DMA page from the endpoint's pool
    /// (#2060); controller picks the next available frame and
    /// ships it. Waits for the Transfer Event so the caller knows
    /// the packet was sent.
    ///
    /// For *continuous* streaming the eventual ring layer pre-stages
    /// many iso TRBs and doesn't wait per-packet; this one-shot
    /// variant is the building block + the path the test smokes
    /// exercise.
    ///
    /// Completion identity (#885): the wait pointer-matches the
    /// originating Isoch TRB (not just type + slot + DCI), up to
    /// [`ISOCH_PIPELINE_DEPTH`] TDs may be in flight per endpoint
    /// at once, each in its own per-transfer DMA page (#2060),
    /// and a timeout retires the posted TRB (Stop Endpoint + Set
    /// TR Dequeue Pointer) before the timeout is reported, so a
    /// late completion can never alias the next transfer. The
    /// stop retires the whole pipeline, not just this TD.
    pub async fn isoch_out(&self, slot_id: u8, dci: u8, data: &[u8]) -> Result<usize, XhciError> {
        if data.is_empty() || data.len() > burst::MAX_INTERVAL {
            return Err(XhciError::CmdFailed(0xF9));
        }
        let generation = self
            .device_generation(slot_id)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        let token = self.begin_isoch_out(slot_id, dci, generation, data)?;
        match self.wait_isoch_out(&token).await {
            Ok(n) => Ok(n),
            Err(error) => {
                // Unless its last event ended it already, which leaves nothing to stop.
                self.retire_timed_out_isoch(&token).await;
                Err(error)
            }
        }
    }

    /// Submit a single iso-IN transfer (device→host, e.g. UVC
    /// frame packet, UAC mic capture packet). Posts a receive
    /// buffer + waits for the Transfer Event; returns bytes
    /// received into `out`.
    ///
    /// Same completion-identity contract as [`Xhci::isoch_out`]:
    /// pointer-matched wait, up to [`ISOCH_PIPELINE_DEPTH`] TDs in
    /// flight per endpoint in per-transfer DMA pages, and Stop +
    /// Set TR Dequeue retirement of the posted TRB on timeout
    /// (#885, #2060).
    pub async fn isoch_in(&self, slot_id: u8, dci: u8, out: &mut [u8]) -> Result<usize, XhciError> {
        if out.is_empty() || out.len() > burst::MAX_INTERVAL {
            return Err(XhciError::CmdFailed(0xF9));
        }
        let generation = self
            .device_generation(slot_id)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        let token = self.begin_isoch_in(slot_id, dci, generation, out.len())?;
        match self.wait_isoch_in(&token, out).await {
            Ok(n) => Ok(n),
            Err(error) => {
                // Unless its last event ended it already, which leaves nothing to stop.
                self.retire_timed_out_isoch(&token).await;
                Err(error)
            }
        }
    }

    /// Retire an isoch TD that timed out or failed: Stop Endpoint + Set TR Dequeue
    /// Pointer, queued-event purge, claim release — the same
    /// coordinator as [`Xhci::stop_bulk`]. Without it the posted
    /// Isoch TRB stays live, still pointing at its per-transfer
    /// DMA page, and its late completion would satisfy the next
    /// transfer's wait (#885). The stop retires the whole
    /// pipeline, not just this TD (Set TR Dequeue moves the
    /// dequeue past every posted TD, #2060). Best-effort by
    /// design: a failed stop keeps the endpoint claim closed
    /// (`NotReady` on the next call) rather than risking silent
    /// misattribution, and the timeout stays the reported error.
    async fn retire_timed_out_isoch(&self, token: &IsochToken) {
        let _ = self.stop_isoch(token).await;
    }

    /// Begin one bounded isoch TD. Mirrors [`Xhci::begin_bulk`]:
    /// the endpoint retains the TD's per-transfer DMA page until
    /// the exact originating Isoch TRB completes; dropping the
    /// receipt is not a cancellation or permission to overwrite
    /// that page. Up to [`ISOCH_PIPELINE_DEPTH`] TDs may be in
    /// flight on one endpoint at once, each staging in its own
    /// page (#2060); a begin while every pool slot is in flight
    /// is `NotReady` before touching any page or the ring.
    fn begin_isoch(
        &self,
        slot_id: u8,
        dci: u8,
        generation: u64,
        direction: BulkDirection,
        length: usize,
        data: &[u8],
    ) -> Result<IsochToken, XhciError> {
        if !(2..=31).contains(&dci)
            || !(1..=burst::MAX_INTERVAL).contains(&length)
            || (direction == BulkDirection::Out && data.len() != length)
        {
            return Err(XhciError::CmdFailed(0xF9));
        }
        let version = self.version();
        let token = {
            let mut devices = self.devices.lock();
            let device = devices
                .get_mut(slot_id as usize)
                .and_then(Option::as_mut)
                .ok_or(XhciError::CmdFailed(0xFD))?;
            if generation == 0 || device.generation != generation {
                return Err(XhciError::CmdFailed(0xFD));
            }
            if device.is_changing(dci) {
                return Err(XhciError::NotReady);
            }
            let speed = device.speed;
            let ep = device
                .eps
                .get_mut(usize::from(dci - 2))
                .and_then(Option::as_mut)
                .ok_or(XhciError::CmdFailed(0xFA))?;
            let expected = match direction {
                BulkDirection::In => EndpointKind::IsochIn,
                BulkDirection::Out => EndpointKind::IsochOut,
            };
            if ep.kind != expected {
                return Err(XhciError::CmdFailed(0xF8));
            }
            let max_burst = ep
                .config
                .companion
                .map_or(0, |companion| companion.max_burst);
            let bursts = if version < 0x100 {
                0
            } else {
                let packets = length.div_ceil(usize::from(ep.max_packet).max(1));
                burst::trb_bits(speed, max_burst, packets as u32)
            };
            let max_packet = ep.max_packet;
            let EndpointState {
                isoch,
                isoch_bufs,
                tr,
                ring_trbs,
                pcs,
                enq,
                ..
            } = ep;
            // Claim a free pipeline slot first: its page is the
            // one this TD stages in, so two concurrent begins can
            // never share a page. `begin_on` re-checks the slot
            // is free, so this advisory pick cannot race a
            // concurrent begin under the same devices lock.
            let slot = isoch.free_slot().ok_or(XhciError::NotReady)?;
            let dma = isoch_bufs
                .get(slot)
                .and_then(Option::as_ref)
                .ok_or(XhciError::NotReady)?;
            if length > dma.len() {
                return Err(XhciError::CmdFailed(0xF9));
            }
            isoch
                .begin_on(
                    slot,
                    bulk_owner::Endpoint {
                        generation,
                        slot: slot_id,
                        dci,
                        stream: 0,
                    },
                    direction,
                    length,
                    || {
                        // SAFETY: the ownership claim is recorded before this closure;
                        // this slot's buffer is owned by this TD alone and holds length.
                        unsafe {
                            if direction == BulkDirection::In {
                                core::ptr::write_bytes(dma.cpu_mut_ptr::<u8>(), 0, length);
                            } else {
                                core::ptr::copy_nonoverlapping(
                                    data.as_ptr(),
                                    dma.cpu_mut_ptr::<u8>(),
                                    length,
                                );
                            }
                        }
                        dma.sync(0, length);
                        device_dma_barrier();
                        let td = burst::Td {
                            phys: dma.dma_addr().raw(),
                            len: length as u32,
                            max_packet,
                            version,
                            bursts,
                            input: direction == BulkDirection::In,
                        };
                        enqueue_isoch_on(tr, *ring_trbs, pcs, enq, &td)
                    },
                )
                .map_err(bulk_error)?
        };
        {
            let devices = self.devices.lock();
            let device = devices
                .get(usize::from(slot_id))
                .and_then(Option::as_ref)
                .ok_or(XhciError::CmdFailed(0xFD))?;
            let ep = device
                .eps
                .get(usize::from(dci - 2))
                .and_then(Option::as_ref)
                .ok_or(XhciError::CmdFailed(0xFA))?;
            ep.isoch
                .validate(device.generation, &token)
                .map_err(bulk_error)?;
            self.ring_slot_doorbell(slot_id, u32::from(dci));
        }
        crate::usb_sysfs_ext::count_urb(self.id, slot_id);
        Ok(token)
    }

    /// Submit an iso-IN TD without imposing a receive timeout.
    pub fn begin_isoch_in(
        &self,
        slot_id: u8,
        dci: u8,
        generation: u64,
        length: usize,
    ) -> Result<IsochToken, XhciError> {
        self.begin_isoch(slot_id, dci, generation, BulkDirection::In, length, &[])
    }

    /// Stage and submit an iso-OUT TD with retained scratch ownership.
    pub fn begin_isoch_out(
        &self,
        slot_id: u8,
        dci: u8,
        generation: u64,
        data: &[u8],
    ) -> Result<IsochToken, XhciError> {
        self.begin_isoch(
            slot_id,
            dci,
            generation,
            BulkDirection::Out,
            data.len(),
            data,
        )
    }

    /// Explicit cancellation of a retained isoch TD. A successful return
    /// proves Stop + Set TR Dequeue completion and output-context readback;
    /// errors/cancellation keep the endpoint/page and slot claim closed.
    pub async fn stop_isoch(&self, token: &IsochToken) -> Result<(), XhciError> {
        let _user = self.begin_operation().await;
        bulk_stop::run(self, token).await
    }

    fn validate_isoch(&self, token: &IsochToken) -> Result<(), XhciError> {
        let devices = self.devices.lock();
        let device = devices
            .get(usize::from(token.slot()))
            .and_then(Option::as_ref)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        let ep = device
            .eps
            .get(usize::from(token.endpoint() - 2))
            .and_then(Option::as_ref)
            .ok_or(XhciError::CmdFailed(0xFA))?;
        ep.isoch
            .validate(device.generation, token)
            .map_err(bulk_error)
    }

    fn complete_isoch(
        &self,
        token: &IsochToken,
        event: &[u32; 4],
        out: Option<&mut [u8]>,
    ) -> Result<Option<usize>, XhciError> {
        let mut devices = self.devices.lock();
        let device = devices
            .get_mut(usize::from(token.slot()))
            .and_then(Option::as_mut)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        let ep = device
            .eps
            .get_mut(usize::from(token.endpoint() - 2))
            .and_then(Option::as_mut)
            .ok_or(XhciError::CmdFailed(0xFA))?;
        let EndpointState {
            isoch, isoch_bufs, ..
        } = ep;
        // The copy-out source is this TD's own pipeline-slot page
        // (#2060): the token's TRB pointer names the slot, so a
        // concurrent TD's completion can never read this TD's
        // page. A token with no slot is stale, not a page to guess.
        let slot = isoch.slot_of(token).ok_or(XhciError::CmdFailed(0xFD))?;
        let dma = isoch_bufs
            .get(slot)
            .and_then(Option::as_ref)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        isoch
            .complete_isoch(device.generation, token, event, |length| {
                if let Some(out) = out {
                    dma.sync(0, token.length());
                    device_dma_barrier();
                    // SAFETY: the exact terminal event retires device writes;
                    // caller capacity is checked before removing any event.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            dma.cpu_ptr::<u8>(),
                            out.as_mut_ptr(),
                            length,
                        );
                    }
                }
            })
            .map_err(bulk_error)
    }

    /// Poll an already-published iso-IN TD without waiting (the shape of
    /// [`Self::poll_bulk_in`]): `Ok(None)` keeps the TD and its page
    /// staged; `Ok(Some(n))` retires it with `n` bytes copied to `out`.
    pub fn poll_isoch_in(
        &self,
        token: &IsochToken,
        out: &mut [u8],
    ) -> Result<Option<usize>, XhciError> {
        if token.direction() != BulkDirection::In || out.len() < token.length() {
            return Err(XhciError::CmdFailed(0xF9));
        }
        self.validate_isoch(token)?;
        match event_wait::poll_batch(
            || self.take_matching_event(&mut |event| token.matches(event)),
            || self.demux_one_event().is_some(),
            || false,
        ) {
            Ok(Some(event)) => self.complete_isoch(token, &event, Some(out)),
            Ok(None) => Ok(None),
            Err(event_wait::PollError::Source(error)) => Err(error),
            Err(event_wait::PollError::TimedOut) => Err(XhciError::CmdTimeout),
        }
    }

    pub(crate) async fn wait_isoch_in(
        &self,
        token: &IsochToken,
        out: &mut [u8],
    ) -> Result<usize, XhciError> {
        if token.direction() != BulkDirection::In || out.len() < token.length() {
            return Err(XhciError::CmdFailed(0xF9));
        }
        self.validate_isoch(token)?;
        let event = self
            .await_event(event_wait::Wait::Transfer, |event| token.matches(event))
            .await?;
        self.complete_isoch(token, &event, Some(out))?
            .ok_or(XhciError::NotReady)
    }

    pub(crate) async fn wait_isoch_out(&self, token: &IsochToken) -> Result<usize, XhciError> {
        if token.direction() != BulkDirection::Out {
            return Err(XhciError::CmdFailed(0xF8));
        }
        self.validate_isoch(token)?;
        let event = self
            .await_event(event_wait::Wait::Transfer, |event| token.matches(event))
            .await?;
        self.complete_isoch(token, &event, None)?
            .ok_or(XhciError::NotReady)
    }

    /// Begin one bounded bulk TD. The endpoint retains its DMA page until
    /// the exact originating TRB completes; dropping the receipt is not a
    /// cancellation or permission to overwrite that page.
    ///
    /// `interrupt` posts the same Normal TD on an interrupt endpoint: xHCI
    /// moves bulk and interrupt data with identical TRBs (§4.11.2.2), so an
    /// interrupt URB gets the bulk receipt's exact completion and stop.
    ///
    /// `stream` is the xHCI stream ID for a streamed bulk endpoint
    /// (#833): 0 posts on the plain endpoint ring and is refused on
    /// a streamed endpoint, whose ring is its stream array; a
    /// nonzero ID posts on that stream's ring, stages in that
    /// stream's DMA page, and rings the doorbell with the stream
    /// ID. One TD per stream may be in flight; distinct streams
    /// proceed concurrently. A stream's TD may carry up to
    /// [`MAX_STREAM_TD`] bytes, any other one page.
    #[allow(clippy::too_many_arguments)]
    fn begin_bulk(
        &self,
        slot_id: u8,
        dci: u8,
        generation: u64,
        direction: BulkDirection,
        length: usize,
        data: &[u8],
        interrupt: bool,
        new_urb: bool,
        stream: u32,
    ) -> Result<BulkToken, XhciError> {
        let longest = if stream == 0 { 4096 } else { MAX_STREAM_TD };
        if !(2..=31).contains(&dci)
            || length > longest
            || (length == 0 && direction == BulkDirection::In)
            || (direction == BulkDirection::Out && data.len() != length)
        {
            return Err(XhciError::CmdFailed(0xF9));
        }
        // Allocated before the device table is locked, and what it replaces
        // is freed after: declared first, so dropped last.
        let mut larger = if length > 4096 && self.stream_scratch(slot_id, dci, stream) < length {
            Some(stream_scratch_for(&self.dma, length)?)
        } else {
            None
        };
        let token = {
            let mut devices = self.devices.lock();
            let device = devices
                .get_mut(slot_id as usize)
                .and_then(Option::as_mut)
                .ok_or(XhciError::CmdFailed(0xFD))?;
            if generation == 0 || device.generation != generation {
                return Err(XhciError::CmdFailed(0xFD));
            }
            if device.is_changing(dci) {
                return Err(XhciError::NotReady);
            }
            let ep = device
                .eps
                .get_mut(usize::from(dci - 2))
                .and_then(Option::as_mut)
                .ok_or(XhciError::CmdFailed(0xFA))?;
            let expected = match (direction, interrupt) {
                (BulkDirection::In, false) => EndpointKind::BulkIn,
                (BulkDirection::Out, false) => EndpointKind::BulkOut,
                (BulkDirection::In, true) => EndpointKind::InterruptIn,
                (BulkDirection::Out, true) => EndpointKind::InterruptOut,
            };
            if ep.kind != expected {
                return Err(XhciError::CmdFailed(0xF8));
            }
            if stream == 0 {
                if ep.streams.is_some() {
                    return Err(XhciError::NotReady);
                }
                let EndpointState {
                    bulk,
                    tr,
                    dma_buf,
                    pcs,
                    enq,
                    ..
                } = ep;
                bulk.begin(
                    bulk_owner::Endpoint {
                        generation,
                        slot: slot_id,
                        dci,
                        stream: 0,
                    },
                    direction,
                    length,
                    || {
                        // SAFETY: the ownership claim is recorded before this closure;
                        // a single endpoint owns this page, and length is <= 4096.
                        unsafe {
                            if direction == BulkDirection::In {
                                core::ptr::write_bytes(dma_buf.cpu_mut_ptr::<u8>(), 0, length);
                            } else {
                                core::ptr::copy_nonoverlapping(
                                    data.as_ptr(),
                                    dma_buf.cpu_mut_ptr::<u8>(),
                                    length,
                                );
                            }
                        }
                        dma_buf.sync(0, length);
                        device_dma_barrier();
                        enqueue_normal_on(tr, pcs, enq, dma_buf.dma_addr().raw(), length as u32)
                    },
                )
                .map_err(bulk_error)?
            } else {
                if interrupt {
                    return Err(XhciError::CmdFailed(0xF8));
                }
                let streams = ep.streams.as_mut().ok_or(XhciError::CmdFailed(0xFA))?;
                if stream > streams.usable {
                    return Err(XhciError::CmdFailed(0xF9));
                }
                let StreamEndpoint {
                    owners,
                    rings,
                    dma_bufs,
                    pcs,
                    enq,
                    ..
                } = streams;
                let idx = stream as usize;
                let ring = &rings[idx];
                let dma_buf = &mut dma_bufs[idx];
                if larger.as_ref().map_or(dma_buf.len(), DmaBuffer::len) < length {
                    return Err(XhciError::NoMemory);
                }
                let pcs = &mut pcs[idx];
                let enq = &mut enq[idx];
                owners
                    .begin_on(
                        stream,
                        bulk_owner::Endpoint {
                            generation,
                            slot: slot_id,
                            dci,
                            stream,
                        },
                        direction,
                        length,
                        || {
                            // No TD of this stream names its buffer now.
                            if let Some(larger) = larger.as_mut() {
                                core::mem::swap(dma_buf, larger);
                            }
                            // SAFETY: the stream's ownership claim is
                            // recorded before this closure; this
                            // stream alone owns its buffer, which holds
                            // `length` bytes (checked above).
                            unsafe {
                                if direction == BulkDirection::In {
                                    core::ptr::write_bytes(dma_buf.cpu_mut_ptr::<u8>(), 0, length);
                                } else {
                                    core::ptr::copy_nonoverlapping(
                                        data.as_ptr(),
                                        dma_buf.cpu_mut_ptr::<u8>(),
                                        length,
                                    );
                                }
                            }
                            dma_buf.sync(0, length);
                            device_dma_barrier();
                            enqueue_normal_on(
                                ring,
                                pcs,
                                enq,
                                dma_buf.dma_addr().raw(),
                                length as u32,
                            )
                        },
                    )
                    .map_err(bulk_error)?
            }
        };
        {
            let devices = self.devices.lock();
            let device = devices
                .get(usize::from(slot_id))
                .and_then(Option::as_ref)
                .ok_or(XhciError::CmdFailed(0xFD))?;
            let ep = device
                .eps
                .get(usize::from(dci - 2))
                .and_then(Option::as_ref)
                .ok_or(XhciError::CmdFailed(0xFA))?;
            if stream == 0 {
                ep.bulk
                    .validate(device.generation, &token)
                    .map_err(bulk_error)?;
            } else {
                ep.streams
                    .as_ref()
                    .ok_or(XhciError::CmdFailed(0xFA))?
                    .owners
                    .validate(device.generation, &token)
                    .map_err(bulk_error)?;
            }
            self.ring_slot_doorbell_stream(slot_id, u32::from(dci), stream);
        }
        if new_urb {
            crate::usb_sysfs_ext::count_urb(self.id, slot_id);
        }
        Ok(token)
    }

    /// Bytes stream `stream` of endpoint `dci` can stage now; 0 without one.
    fn stream_scratch(&self, slot_id: u8, dci: u8, stream: u32) -> usize {
        let devices = self.devices.lock();
        devices
            .get(usize::from(slot_id))
            .and_then(Option::as_ref)
            .and_then(|device| device.eps.get(usize::from(dci - 2))?.as_ref())
            .and_then(|ep| ep.streams.as_ref()?.dma_bufs.get(stream as usize))
            .map_or(0, DmaBuffer::len)
    }

    /// Post one page-sized TD of a URB its submitter has already counted
    /// (usbfs splits a URB into TDs, [`crate::usbfs::engine`]): the TD
    /// moves data but is not a URB of its own, so `urbnum` stays put.
    #[allow(clippy::too_many_arguments)] // TD shape plus retained slot generation.
    pub(crate) fn begin_urb_td(
        &self,
        slot_id: u8,
        dci: u8,
        generation: u64,
        direction: BulkDirection,
        length: usize,
        data: &[u8],
        interrupt: bool,
    ) -> Result<BulkToken, XhciError> {
        self.begin_bulk(
            slot_id, dci, generation, direction, length, data, interrupt, false, 0,
        )
    }

    /// Submit a bulk-IN TD without imposing a receive timeout.
    pub fn begin_bulk_in(
        &self,
        slot_id: u8,
        dci: u8,
        generation: u64,
        length: usize,
    ) -> Result<BulkToken, XhciError> {
        self.begin_bulk(
            slot_id,
            dci,
            generation,
            BulkDirection::In,
            length,
            &[],
            false,
            true,
            0,
        )
    }

    /// Submit one interrupt-IN TD with a bulk receipt: polled with
    /// [`Self::poll_bulk_in`] and cancelled with [`Self::stop_bulk`]. Not
    /// for an endpoint a driver drives with [`Self::arm_interrupt_in`].
    pub fn begin_interrupt_in(
        &self,
        slot_id: u8,
        dci: u8,
        generation: u64,
        length: usize,
    ) -> Result<BulkToken, XhciError> {
        self.begin_bulk(
            slot_id,
            dci,
            generation,
            BulkDirection::In,
            length,
            &[],
            true,
            true,
            0,
        )
    }

    /// Submit one interrupt-OUT TD with a bulk receipt, the mirror of
    /// [`Self::begin_interrupt_in`].
    pub fn begin_interrupt_out(
        &self,
        slot_id: u8,
        dci: u8,
        generation: u64,
        data: &[u8],
    ) -> Result<BulkToken, XhciError> {
        self.begin_bulk(
            slot_id,
            dci,
            generation,
            BulkDirection::Out,
            data.len(),
            data,
            true,
            true,
            0,
        )
    }

    /// Whether endpoint `dci` of `slot_id` reads back Halted (Endpoint
    /// Context EP State 2, §6.2.3): a STALL, babble or transaction error
    /// stopped it, and [`Self::reset_endpoint`] must run before it moves
    /// data again.
    pub fn endpoint_halted(&self, slot_id: u8, generation: u64, dci: u8) -> bool {
        self.endpoint_state(slot_id, generation, dci) == Some(2)
    }

    /// The EP State of an endpoint (xHCI 1.2 Table 6-8).
    fn endpoint_state(&self, slot_id: u8, generation: u64, dci: u8) -> Option<u8> {
        let devices = self.devices.lock();
        devices
            .get(usize::from(slot_id))
            .and_then(Option::as_ref)
            .filter(|device| device.generation == generation && (1..=31).contains(&dci))
            .map(|device| self.read_endpoint_context(device, dci).0)
    }

    /// Whether a command about the slot or its endpoints is under way, for which
    /// requests on its default pipe and further commands wait.
    pub(crate) fn slot_is_changing(&self, slot_id: u8) -> bool {
        self.devices
            .lock()
            .get(usize::from(slot_id))
            .and_then(Option::as_ref)
            .is_some_and(|device| device.endpoint_configuration)
    }

    /// The bytes that a bulk transfer had moved when the device stalled it.
    pub(crate) fn stalled_after(&self, slot_id: u8, dci: u8) -> usize {
        self.devices
            .lock()
            .get(usize::from(slot_id))
            .and_then(Option::as_ref)
            .and_then(|device| device.eps.get(dci_ep_index(dci).ok()?)?.as_ref())
            .map_or(0, |ep| ep.bulk.stalled_after())
    }

    /// Have an endpoint start over at DATA0, as the device does after
    /// CLEAR_FEATURE(ENDPOINT_HALT) (`xhci_endpoint_reset`).
    /// [`Self::reset_endpoint`] does that for a halted one; the controller
    /// takes no Reset Endpoint for any other, which is dropped and added again.
    /// Waits for others' use of the slot.
    pub async fn restart_endpoint(
        &self,
        slot_id: u8,
        generation: u64,
        dci: u8,
    ) -> Result<(), XhciError> {
        let patience = narf_time::Deadline::after_ms(2_000);
        loop {
            let result = if self.endpoint_halted(slot_id, generation, dci) {
                self.reset_endpoint(slot_id, generation, dci).await
            } else {
                self.reconfigure_endpoint(slot_id, generation, dci).await
            };
            match result {
                Err(XhciError::NotReady) if !patience.expired() => {
                    narf_scheduler::yield_now().await;
                }
                result => return result,
            }
        }
    }

    /// Drop an idle endpoint and add it again.
    async fn reconfigure_endpoint(
        &self,
        slot_id: u8,
        generation: u64,
        dci: u8,
    ) -> Result<(), XhciError> {
        let config = {
            let devices = self.devices.lock();
            let ep = devices
                .get(usize::from(slot_id))
                .and_then(Option::as_ref)
                .filter(|device| device.generation == generation)
                .ok_or(XhciError::CmdFailed(0xFD))?
                .eps
                .get(dci_ep_index(dci)?)
                .and_then(Option::as_ref)
                .ok_or(XhciError::CmdFailed(0xFA))?;
            if ep.streams.is_some() {
                return Err(XhciError::CmdFailed(0xF8));
            }
            ep.config
        };
        self.drop_endpoints_generation(slot_id, generation, &[dci])
            .await?;
        let patience = narf_time::Deadline::after_ms(2_000);
        loop {
            let added = self
                .configure_endpoints_generation(slot_id, generation, &[config])
                .await;
            match added {
                // It must not stay away because of a control transfer.
                Err(XhciError::NotReady) if !patience.expired() => {
                    narf_scheduler::yield_now().await;
                }
                added => return added,
            }
        }
    }

    /// The kind of endpoint `dci` of `slot_id` in its current generation,
    /// or `None` when that endpoint is not configured on the controller.
    /// Every endpoint context (DCI 2..=31) the controller has configured
    /// for `slot_id` at `generation`.
    pub fn configured_dcis(&self, slot_id: u8, generation: u64) -> Vec<u8> {
        let devices = self.devices.lock();
        let Some(device) = devices.get(usize::from(slot_id)).and_then(Option::as_ref) else {
            return Vec::new();
        };
        if device.generation != generation {
            return Vec::new();
        }
        device.eps.iter().flatten().map(|ep| ep.dci).collect()
    }

    pub fn endpoint_kind(&self, slot_id: u8, generation: u64, dci: u8) -> Option<EndpointKind> {
        let devices = self.devices.lock();
        let device = devices.get(usize::from(slot_id))?.as_ref()?;
        if device.generation != generation {
            return None;
        }
        let ep = device.eps.get(dci_ep_index(dci).ok()?)?.as_ref()?;
        Some(ep.kind)
    }

    /// Stage and submit a bulk-OUT TD with retained scratch ownership.
    pub fn begin_bulk_out(
        &self,
        slot_id: u8,
        dci: u8,
        generation: u64,
        data: &[u8],
    ) -> Result<BulkToken, XhciError> {
        self.begin_bulk(
            slot_id,
            dci,
            generation,
            BulkDirection::Out,
            data.len(),
            data,
            false,
            true,
            0,
        )
    }

    /// Submit a bulk-IN TD on stream `stream` of a streamed bulk
    /// endpoint (#833 UAS status/data pipes; the stream ID is the
    /// UAS tag). Polled with [`Self::poll_bulk_in`], cancelled with
    /// [`Self::stop_bulk`] — the token carries its stream, so the
    /// plain poll/stop paths route to the stream's owner.
    pub fn begin_bulk_stream_in(
        &self,
        slot_id: u8,
        dci: u8,
        generation: u64,
        stream: u32,
        length: usize,
    ) -> Result<BulkToken, XhciError> {
        self.begin_bulk(
            slot_id,
            dci,
            generation,
            BulkDirection::In,
            length,
            &[],
            false,
            true,
            stream,
        )
    }

    /// Submit a bulk-OUT TD on stream `stream` of a streamed bulk
    /// endpoint (#833 UAS data-out pipe), the mirror of
    /// [`Self::begin_bulk_stream_in`].
    pub fn begin_bulk_stream_out(
        &self,
        slot_id: u8,
        dci: u8,
        generation: u64,
        stream: u32,
        data: &[u8],
    ) -> Result<BulkToken, XhciError> {
        self.begin_bulk(
            slot_id,
            dci,
            generation,
            BulkDirection::Out,
            data.len(),
            data,
            false,
            true,
            stream,
        )
    }

    /// Stream geometry of endpoint `dci` of `slot_id` at
    /// `generation`: `(usable, entries, max_pstreams)`, or `None`
    /// when the endpoint is not configured with streams.
    pub fn endpoint_stream_info(
        &self,
        slot_id: u8,
        generation: u64,
        dci: u8,
    ) -> Option<(u32, u32, u8)> {
        let devices = self.devices.lock();
        let device = devices.get(usize::from(slot_id))?.as_ref()?;
        if device.generation != generation {
            return None;
        }
        let ep = device.eps.get(dci_ep_index(dci).ok()?)?.as_ref()?;
        ep.streams
            .as_ref()
            .map(|streams| (streams.usable, streams.entries, streams.max_pstreams))
    }

    /// Explicit cancellation of a retained bulk TD. A successful return
    /// proves Stop + Set TR Dequeue completion and output-context readback;
    /// errors/cancellation keep the endpoint/page and slot claim closed.
    pub async fn stop_bulk(&self, token: &BulkToken) -> Result<(), XhciError> {
        let _user = self.begin_operation().await;
        bulk_stop::run(self, token).await
    }

    /// Take a bulk TD off its endpoint, whether that runs
    /// ([`Self::stop_bulk`]) or has halted ([`Self::reset_endpoint`]). Waits
    /// for others' use of the slot.
    pub async fn retire_bulk(&self, token: &BulkToken) -> Result<(), XhciError> {
        const STOPPED: u8 = 3;
        let (slot, generation, dci) = (token.slot(), token.generation(), token.endpoint());
        let patience = narf_time::Deadline::after_ms(2_000);
        // A controller may take some time to say Running after the doorbell
        // (`xhci_handle_cmd_stop_ep`).
        let starting = narf_time::Deadline::after_ms(100);
        loop {
            let halted = self.endpoint_halted(slot, generation, dci);
            let result = if halted {
                self.reset_endpoint(slot, generation, dci).await
            } else {
                self.stop_bulk(token).await
            };
            match result {
                Err(error)
                    if !patience.expired()
                        && (matches!(error, XhciError::NotReady)
                            || self.endpoint_halted(slot, generation, dci) != halted
                            || (matches!(error, XhciError::CmdFailed(0xFB))
                                && !starting.expired()
                                && self.endpoint_state(slot, generation, dci)
                                    == Some(STOPPED))) =>
                {
                    narf_scheduler::yield_now().await;
                }
                result => return result,
            }
        }
    }

    fn validate_bulk(&self, token: &BulkToken) -> Result<(), XhciError> {
        let devices = self.devices.lock();
        let device = devices
            .get(usize::from(token.slot()))
            .and_then(Option::as_ref)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        let ep = device
            .eps
            .get(usize::from(token.endpoint() - 2))
            .and_then(Option::as_ref)
            .ok_or(XhciError::CmdFailed(0xFA))?;
        if token.stream() == 0 {
            ep.bulk
                .validate(device.generation, token)
                .map_err(bulk_error)
        } else {
            ep.streams
                .as_ref()
                .ok_or(XhciError::CmdFailed(0xFA))?
                .owners
                .validate(device.generation, token)
                .map_err(bulk_error)
        }
    }

    fn complete_bulk(
        &self,
        token: &BulkToken,
        event: &[u32; 4],
        out: Option<&mut [u8]>,
    ) -> Result<Option<usize>, XhciError> {
        let mut devices = self.devices.lock();
        let device = devices
            .get_mut(usize::from(token.slot()))
            .and_then(Option::as_mut)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        let ep = device
            .eps
            .get_mut(usize::from(token.endpoint() - 2))
            .and_then(Option::as_mut)
            .ok_or(XhciError::CmdFailed(0xFA))?;
        if token.stream() == 0 {
            let EndpointState { bulk, dma_buf, .. } = ep;
            bulk.complete(device.generation, token, event, |length| {
                if let Some(out) = out {
                    dma_buf.sync(0, token.length());
                    device_dma_barrier();
                    // SAFETY: the exact terminal event retires device writes;
                    // caller capacity is checked before removing any event.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            dma_buf.cpu_ptr::<u8>(),
                            out.as_mut_ptr(),
                            length,
                        );
                    }
                }
            })
            .map_err(bulk_error)
        } else {
            let streams = ep.streams.as_mut().ok_or(XhciError::CmdFailed(0xFA))?;
            let StreamEndpoint {
                owners, dma_bufs, ..
            } = streams;
            let dma_buf = &dma_bufs[token.stream() as usize];
            owners
                .complete(device.generation, token, event, |length| {
                    if let Some(out) = out {
                        dma_buf.sync(0, token.length());
                        device_dma_barrier();
                        // SAFETY: the exact terminal event retires
                        // device writes to this stream's page;
                        // caller capacity is checked before
                        // removing any event.
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                dma_buf.cpu_ptr::<u8>(),
                                out.as_mut_ptr(),
                                length,
                            );
                        }
                    }
                })
                .map_err(bulk_error)
        }
    }

    fn poll_bulk(
        &self,
        token: &BulkToken,
        out: Option<&mut [u8]>,
    ) -> Result<Option<usize>, XhciError> {
        self.validate_bulk(token)?;
        match event_wait::poll_batch(
            || self.take_matching_event(&mut |event| token.matches(event)),
            || self.demux_one_event().is_some(),
            || false,
        ) {
            Ok(Some(event)) => self.complete_bulk(token, &event, out),
            Ok(None) => Ok(None),
            Err(event_wait::PollError::Source(error)) => Err(error),
            Err(event_wait::PollError::TimedOut) => Err(XhciError::CmdTimeout),
        }
    }

    /// Poll an already-published receive. None preserves the TD and page.
    pub fn poll_bulk_in(
        &self,
        token: &BulkToken,
        out: &mut [u8],
    ) -> Result<Option<usize>, XhciError> {
        if token.direction() != BulkDirection::In || out.len() < token.length() {
            return Err(XhciError::CmdFailed(0xF9));
        }
        self.poll_bulk(token, Some(out))
    }

    /// Poll an already-published transmit. USB completion is not a WLAN ACK.
    pub fn poll_bulk_out(&self, token: &BulkToken) -> Result<Option<usize>, XhciError> {
        if token.direction() != BulkDirection::Out {
            return Err(XhciError::CmdFailed(0xF8));
        }
        self.poll_bulk(token, None)
    }

    pub(crate) async fn wait_bulk_in(
        &self,
        token: &BulkToken,
        out: &mut [u8],
    ) -> Result<usize, XhciError> {
        if token.direction() != BulkDirection::In || out.len() < token.length() {
            return Err(XhciError::CmdFailed(0xF9));
        }
        self.validate_bulk(token)?;
        let event = self
            .await_event(event_wait::Wait::Transfer, |event| token.matches(event))
            .await?;
        self.complete_bulk(token, &event, Some(out))?
            .ok_or(XhciError::NotReady)
    }

    pub(crate) async fn wait_bulk_out(&self, token: &BulkToken) -> Result<usize, XhciError> {
        if token.direction() != BulkDirection::Out {
            return Err(XhciError::CmdFailed(0xF8));
        }
        self.validate_bulk(token)?;
        let event = self
            .await_event(event_wait::Wait::Transfer, |event| token.matches(event))
            .await?;
        self.complete_bulk(token, &event, None)?
            .ok_or(XhciError::NotReady)
    }

    /// Compatibility receive wait. A timeout retains endpoint ownership;
    /// persistent receivers should use begin_bulk_in + poll_bulk_in instead.
    pub async fn bulk_in(&self, slot_id: u8, dci: u8, out: &mut [u8]) -> Result<usize, XhciError> {
        let generation = self
            .device_generation(slot_id)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        let token = self.begin_bulk_in(slot_id, dci, generation, out.len())?;
        self.wait_bulk_in(&token, out).await
    }

    /// Wait for the end of `token`, polled by `poll`, until `deadline`. One
    /// that has not ended by then is taken off its endpoint, which can be
    /// used again.
    async fn finish_bulk_by(
        &self,
        token: &BulkToken,
        deadline: narf_time::Deadline,
        mut poll: impl FnMut(&Self) -> Result<Option<usize>, XhciError>,
    ) -> Result<usize, XhciError> {
        loop {
            if let Some(moved) = poll(self)? {
                return Ok(moved);
            }
            if deadline.expired() {
                let _ = self.retire_bulk(token).await;
                return Err(XhciError::CmdTimeout);
            }
            narf_scheduler::yield_now().await;
        }
    }

    /// [`Self::bulk_in`] for a transfer that may take until `deadline`.
    pub async fn bulk_in_by(
        &self,
        slot_id: u8,
        dci: u8,
        out: &mut [u8],
        deadline: narf_time::Deadline,
    ) -> Result<usize, XhciError> {
        let generation = self
            .device_generation(slot_id)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        let token = self.begin_bulk_in(slot_id, dci, generation, out.len())?;
        self.finish_bulk_by(&token, deadline, |x| x.poll_bulk_in(&token, out))
            .await
    }

    /// [`Self::bulk_out`] for a transfer that may take until `deadline`.
    pub async fn bulk_out_by(
        &self,
        slot_id: u8,
        dci: u8,
        data: &[u8],
        deadline: narf_time::Deadline,
    ) -> Result<usize, XhciError> {
        let generation = self
            .device_generation(slot_id)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        let token = self.begin_bulk_out(slot_id, dci, generation, data)?;
        self.finish_bulk_by(&token, deadline, |x| x.poll_bulk_out(&token))
            .await
    }

    /// Stage one Normal TRB on an interrupt-IN endpoint and ring the
    /// doorbell, without waiting for completion. Used to pre-arm
    /// interrupt-IN polling: the controller starts polling the
    /// device on the EP's bInterval cadence, and a Transfer Event
    /// gets posted whenever the device returns data. The supervisor
    /// task drives this by alternating `arm_interrupt_in` →
    /// `wait_for_irq` → `poll_interrupt_in` per cycle. Returns the
    /// staged DMA buffer phys for inspection (caller need not use).
    pub fn arm_interrupt_in(&self, slot_id: u8, dci: u8, len: u32) -> Result<u64, XhciError> {
        if len == 0 || len > 4096 {
            return Err(XhciError::CmdFailed(0xF9));
        }
        // Zero the prefix so a stale page doesn't masquerade as
        // device data, and clean it so a dirty line cannot later
        // be evicted over the device's report (#886).
        let phys = self.with_ep_dma_buf(slot_id, dci, EndpointKind::InterruptIn, |dma_buf| {
            // SAFETY: identity-mapped DMA page; bounds-checked above.
            unsafe {
                core::ptr::write_bytes(dma_buf.cpu_mut_ptr::<u8>(), 0, len as usize);
            }
            dma_buf.sync(0, len as usize);
            device_dma_barrier();
            dma_buf.dma_addr().raw()
        })?;
        self.ep_enqueue_normal(slot_id, dci, phys, len)?;
        self.ring_slot_doorbell(slot_id, dci as u32);
        crate::usb_sysfs_ext::count_urb(self.id, slot_id);
        Ok(phys)
    }

    /// Non-blocking interrupt-IN poll: drains *one* matching Transfer
    /// Event from the demux queue (without re-enqueueing or waiting),
    /// reads the bytes the controller wrote into the EP DMA buffer,
    /// and stages a fresh Normal TRB so the next report arrives. The
    /// caller must have armed the endpoint with `arm_interrupt_in`
    /// at least once before the first call.
    ///
    /// Returns:
    /// - `Ok(Some(n))` — `n` bytes received; a fresh TRB is now armed
    /// - `Ok(None)`    — no event pending; nothing to do
    /// - `Err(e)`      — controller-side error
    ///
    /// This is the right shape for an interrupt-IN endpoint: the
    /// controller may take an indefinite amount of time to deliver
    /// the next report (a HID kbd with SET_IDLE only sends on state
    /// change), so the synchronous `bulk_in` 250 ms timeout
    /// model would either fire CmdTimeout on every idle cycle or
    /// block the supervisor for far too long.
    pub fn poll_interrupt_in(
        &self,
        slot_id: u8,
        dci: u8,
        out: &mut [u8],
    ) -> Result<Option<usize>, XhciError> {
        if out.is_empty() || out.len() > 4096 {
            return Err(XhciError::CmdFailed(0xF9));
        }
        let xfer = TRB_TYPE_TRANSFER_EVENT << TRB_TYPE_SHIFT;
        let want_slot = (slot_id as u32) << 24;
        let want_ep = (dci as u32) << 16;
        // Drain the ring into queues so any event already posted
        // since the last poll lands in transfer_events.
        while self.demux_one_event().is_some() {}
        // Try to pop one matching event (no waiting).
        let ev = {
            let mut g = self.transfer_events.lock();
            let pos = g.iter().position(|t| {
                (t[3] & TRB_TYPE_MASK) == xfer
                    && (t[3] & 0xFF00_0000) == want_slot
                    && (t[3] & 0x001F_0000) == want_ep
            });
            match pos {
                Some(p) => match g.remove(p) {
                    Some(e) => e,
                    None => return Ok(None),
                },
                None => return Ok(None),
            }
        };
        let ccode = ((ev[2] >> 24) & 0xFF) as u8;
        if ccode != 1 && ccode != 13 {
            // Re-arm before bailing so a transient device error
            // doesn't permanently silence the endpoint.
            let _ = self.arm_interrupt_in(slot_id, dci, out.len() as u32);
            return Err(XhciError::CmdFailed(ccode));
        }
        let residue = ev[2] & 0x00FF_FFFF;
        let xferred = (out.len() as u32).saturating_sub(residue) as usize;
        let copy = xferred.min(out.len());
        // Invalidate the posted range before the CPU reads the
        // report — the bulk path's `complete_bulk` discipline (#886).
        self.with_ep_dma_buf(slot_id, dci, EndpointKind::InterruptIn, |dma_buf| {
            dma_buf.sync(0, out.len());
            device_dma_barrier();
            // SAFETY: `dma_buf` is this endpoint's identity-mapped
            // DMA page; `copy ≤ out.len() ≤ 4096` keeps the read
            // inside that page, aligned for a `u8`.
            unsafe {
                core::ptr::copy_nonoverlapping(dma_buf.cpu_ptr::<u8>(), out.as_mut_ptr(), copy);
            }
        })?;
        // Re-arm for the next report.
        self.arm_interrupt_in(slot_id, dci, out.len() as u32)?;
        Ok(Some(xferred))
    }

    /// Whether a transfer of the endpoint ended and its owner has not seen that
    /// yet.
    fn has_transfer_event(&self, slot_id: u8, dci: u8) -> bool {
        while self.demux_one_event().is_some() {}
        let from = u32::from(slot_id) << 24 | u32::from(dci) << 16;
        let events = self.transfer_events.lock();
        events
            .iter()
            .any(|event| event[3] & (0xff00_0000 | 0x001f_0000) == from)
    }

    /// Stage one Normal TRB on an interrupt-OUT endpoint carrying
    /// `data` and ring the doorbell, without waiting for
    /// completion. The mirror of [`Xhci::arm_interrupt_in`] for the
    /// host-to-device direction: HID class drivers with an output
    /// channel (FIDO/CTAPHID) stage one report per call and learn
    /// of completion through [`Xhci::poll_interrupt_out`]. The
    /// payload is copied into the endpoint's DMA page and cleaned
    /// to the point of coherency before the TRB is published, the
    /// bulk path's `begin_bulk` discipline (#886).
    pub fn arm_interrupt_out(&self, slot_id: u8, dci: u8, data: &[u8]) -> Result<(), XhciError> {
        if data.is_empty() || data.len() > 4096 {
            return Err(XhciError::CmdFailed(0xF9));
        }
        let phys = self.with_ep_dma_buf(slot_id, dci, EndpointKind::InterruptOut, |dma_buf| {
            // SAFETY: identity-mapped DMA page; `data.len() ≤ 4096`
            // keeps the write inside that page, aligned for a `u8`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    data.as_ptr(),
                    dma_buf.cpu_mut_ptr::<u8>(),
                    data.len(),
                );
            }
            dma_buf.sync(0, data.len());
            device_dma_barrier();
            dma_buf.dma_addr().raw()
        })?;
        self.ep_enqueue_normal(slot_id, dci, phys, data.len() as u32)?;
        self.ring_slot_doorbell(slot_id, dci as u32);
        crate::usb_sysfs_ext::count_urb(self.id, slot_id);
        Ok(())
    }

    /// Non-blocking interrupt-OUT completion poll: drains one
    /// matching Transfer Event and reports how many of the
    /// `len` staged bytes the device consumed.
    ///
    /// Returns:
    /// - `Ok(Some(n))` — the staged TRB completed; `n` bytes sent
    /// - `Ok(None)`    — no completion event pending yet
    /// - `Err(e)`      — controller/device-side error (the TRB is
    ///   consumed either way; there is nothing to re-arm)
    pub fn poll_interrupt_out(
        &self,
        slot_id: u8,
        dci: u8,
        len: u32,
    ) -> Result<Option<usize>, XhciError> {
        if len == 0 || len > 4096 {
            return Err(XhciError::CmdFailed(0xF9));
        }
        let xfer = TRB_TYPE_TRANSFER_EVENT << TRB_TYPE_SHIFT;
        let want_slot = (slot_id as u32) << 24;
        let want_ep = (dci as u32) << 16;
        while self.demux_one_event().is_some() {}
        let ev = {
            let mut g = self.transfer_events.lock();
            let pos = g.iter().position(|t| {
                (t[3] & TRB_TYPE_MASK) == xfer
                    && (t[3] & 0xFF00_0000) == want_slot
                    && (t[3] & 0x001F_0000) == want_ep
            });
            match pos {
                Some(p) => match g.remove(p) {
                    Some(e) => e,
                    None => return Ok(None),
                },
                None => return Ok(None),
            }
        };
        let ccode = ((ev[2] >> 24) & 0xFF) as u8;
        if ccode != 1 && ccode != 13 {
            return Err(XhciError::CmdFailed(ccode));
        }
        let residue = ev[2] & 0x00FF_FFFF;
        Ok(Some((len).saturating_sub(residue) as usize))
    }

    /// Resolve an endpoint's persistent DMA buffer and run `f` on
    /// it while the device table is locked, so staging, cache
    /// maintenance, and the phys lookup cannot interleave with a
    /// reconfiguration. Validation: slot present, endpoint present,
    /// DCI in 2..=31, no configuration in flight, kind matches,
    /// and no bulk TD owns the page.
    fn with_ep_dma_buf<R>(
        &self,
        slot_id: u8,
        dci: u8,
        kind: EndpointKind,
        f: impl FnOnce(&DmaBuffer) -> R,
    ) -> Result<R, XhciError> {
        let g = self.devices.lock();
        let dev = g
            .get(slot_id as usize)
            .and_then(|s| s.as_ref())
            .ok_or(XhciError::CmdFailed(0xFC))?;
        let idx = (dci as usize).saturating_sub(2);
        let ep = dev
            .eps
            .get(idx)
            .and_then(|s| s.as_ref())
            .ok_or(XhciError::CmdFailed(0xFA))?;
        if !(2..=31).contains(&dci)
            || dev.is_changing(dci)
            || ep.kind != kind
            || ep.bulk.active()
            || ep.isoch.active()
            || ep.streams.is_some()
        {
            return Err(XhciError::NotReady);
        }
        Ok(f(&ep.dma_buf))
    }

    /// Compatibility transmit wait. Error or cancellation does not reopen
    /// the endpoint page; no Stop Endpoint/drain contract is implied.
    pub async fn bulk_out(&self, slot_id: u8, dci: u8, data: &[u8]) -> Result<usize, XhciError> {
        let generation = self
            .device_generation(slot_id)
            .ok_or(XhciError::CmdFailed(0xFD))?;
        let token = self.begin_bulk_out(slot_id, dci, generation, data)?;
        self.wait_bulk_out(&token).await
    }
}

static NEXT_DEVICE_GENERATION: AtomicU64 = AtomicU64::new(1);

/// The PORTSC write that acknowledges the change bits set in `portsc`,
/// or `None` when none needs acknowledging.
///
/// The controller raises a Port Status Change Event only when a change
/// bit goes from 0 to 1 (xHCI 1.2 §4.19.2), so every change the
/// supervisor has seen is cleared — Linux's ClearPortFeature(C_*) →
/// `xhci_clear_port_change_bit`. The write leaves the port neutral
/// (`xhci_port_state_to_neutral`): PED and PR are never echoed, and the
/// link state is not written (LWS stays clear).
pub(crate) fn root_port_change_ack(portsc: u32) -> Option<u32> {
    let changes = portsc & PORTSC_CHG_MASK;
    if changes == 0 {
        return None;
    }
    Some(op::PortStatus::clear_changes_value(portsc, changes) & !op::PORTSC_LWS)
}

/// Where a Transfer Event no owner latched goes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum EventRoute {
    /// The shared queue, for `poll_interrupt_in` / `take_matching_event`.
    Queue,
    /// Dropped: nothing can consume it.
    Drop,
}

/// Route of a Transfer Event that no owner latched. EP0 (DCI 1)
/// events belong to control TDs, whose receipts latch them: one that
/// no receipt claims (a late event for a completed or cancelled TD, or
/// for a slot without a device) can never be taken, as Linux
/// `handle_tx_event` drops an event that matches no queued TD.
/// Interrupt, bulk and isochronous events stay queued for their pumps.
pub(crate) fn unowned_transfer_route(event: &[u32; 4]) -> EventRoute {
    if (event[3] >> 16) & 0x1f == DCI_CONTROL_EP {
        EventRoute::Drop
    } else {
        EventRoute::Queue
    }
}

fn next_device_generation() -> Result<u64, XhciError> {
    NEXT_DEVICE_GENERATION
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            value.checked_add(1).filter(|next| *next != u64::MAX)
        })
        .map_err(|_| XhciError::NotReady)
}

/// Order device-visible DMA, including devices outside ARM's inner-shareable
/// CPU domain. Cache maintenance remains owned by the host-controller API.
fn device_dma_barrier() {
    narf_arch::barrier::dma_mb();
}

fn bulk_error(error: bulk_owner::Error) -> XhciError {
    match error {
        bulk_owner::Error::Busy | bulk_owner::Error::Exhausted => XhciError::NotReady,
        bulk_owner::Error::Stale => XhciError::CmdFailed(0xFD),
        bulk_owner::Error::BadLength => XhciError::CmdFailed(0xF9),
        bulk_owner::Error::Malformed => XhciError::CmdFailed(0xFB),
        bulk_owner::Error::Completion(code) => XhciError::CmdFailed(code),
    }
}

/// xHCI adapter for the EP0 timeout-cancellation coordinator
/// (`control_cancel::run`), bound to one slot generation.
struct ControlCancel<'a> {
    xhci: &'a Xhci,
    slot: u8,
    generation: u64,
}
impl control_cancel::Bus for ControlCancel<'_> {
    type Error = XhciError;
    fn claim(&self) -> Result<control_cancel::Plan, XhciError> {
        let mut devices = self.xhci.devices.lock();
        let device = match devices
            .get_mut(usize::from(self.slot))
            .and_then(Option::as_mut)
        {
            Some(device) if self.generation != 0 && device.generation == self.generation => device,
            _ => return Err(XhciError::CmdFailed(0xfd)),
        };
        if device.endpoint_configuration {
            return Err(XhciError::NotReady);
        }
        device
            .control
            .begin_cancel(device.generation, self.generation)
            .map_err(bulk_error)?;
        let (enqueue, cycle) =
            Xhci::canonical_cursor(CTRL_TR_TRBS, device.ctrl_enq, device.ctrl_pcs);
        let target =
            (device.ctrl_tr.dma_addr().raw() + (enqueue as u64) * 16) | u64::from(cycle & 1);
        device.endpoint_configuration = true;
        device.changing = changing::Changing::these([DCI_CONTROL_EP as u8]);
        Ok(control_cancel::Plan {
            slot: self.slot,
            generation: self.generation,
            target,
            enqueue,
            cycle,
        })
    }
    async fn command(&self, words: [u32; 4]) -> Result<u8, XhciError> {
        match <Xhci as bulk_stop::Bus>::command(self.xhci, words).await {
            Ok(()) => Ok(1),
            // A real completion code is the coordinator's to judge; the
            // 0xF0+ range is this driver's own synthetic failures.
            Err(XhciError::CmdFailed(code)) if code < 0xf0 => Ok(code),
            Err(error) => Err(error),
        }
    }
    fn context(&self, plan: &control_cancel::Plan) -> Result<bulk_stop::Context, XhciError> {
        let (state, dequeue) = self.xhci.endpoint_context_snapshot(
            plan.slot,
            plan.generation,
            DCI_CONTROL_EP as u8,
        )?;
        Ok(bulk_stop::Context { state, dequeue })
    }
    fn commit(&self, plan: control_cancel::Plan) -> Result<(), XhciError> {
        // Re-verify the claim, then purge EP0's queued events. The demux
        // publication lock ordered every forced event before the command
        // completions this follows; the quarantine held the rest.
        self.xhci
            .endpoint_context_snapshot(plan.slot, plan.generation, DCI_CONTROL_EP as u8)?;
        self.xhci.transfer_events.lock().retain(|event| {
            !(((event[3] & TRB_TYPE_MASK) >> TRB_TYPE_SHIFT) == TRB_TYPE_TRANSFER_EVENT
                && event[3] >> 24 == u32::from(plan.slot)
                && (event[3] >> 16) & 0x1f == DCI_CONTROL_EP)
        });
        let mut devices = self.xhci.devices.lock();
        let device = match devices
            .get_mut(usize::from(plan.slot))
            .and_then(Option::as_mut)
        {
            Some(device) if device.generation == plan.generation => device,
            _ => return Err(XhciError::CmdFailed(0xfd)),
        };
        device.control.force_reset();
        device.ctrl_enq = plan.enqueue;
        device.ctrl_pcs = plan.cycle;
        device.endpoint_configuration = false;
        Ok(())
    }
}

/// xHCI adapter for the command-ring abort coordinator
/// (`cmd_abort::handle_timeout`).
struct CommandRingAbort<'a> {
    xhci: &'a Xhci,
}
impl cmd_abort::Bus for CommandRingAbort<'_> {
    fn ring_running(&self) -> bool {
        // SAFETY: identity-mapped MMIO; CRCR reads return CRR (the
        // pointer field reads as zero).
        unsafe { self.xhci.mmio.read32(self.xhci.op_off + OP_CRCR) & CRCR_CRR != 0 }
    }
    fn write_abort(&self) {
        self.xhci.write_command_abort();
    }
    fn take_ring_stopped(&self) -> bool {
        self.xhci.drain_events();
        self.xhci.command_completions.lock().take_ring_stopped()
    }
    fn noop_abandoned(&self) -> usize {
        self.xhci.noop_abandoned_commands()
    }
    fn restart(&self) {
        if self.xhci.command_completions.lock().active() {
            self.xhci.ring_command_doorbell();
        }
    }
    fn fatal(&self) {
        self.xhci
            .request_recovery("command ring did not stop or a Stop Endpoint timed out");
    }
    fn now_ms(&self) -> u64 {
        narf_time::wall::monotonic_ns() / 1_000_000
    }
    async fn pause(&self) {
        narf_scheduler::yield_now().await;
    }
}

/// [`Xhci::slots_resetting`] for the length of a controller reset, on every
/// way out of it.
struct SlotsResetting<'a>(&'a core::sync::atomic::AtomicBool);
impl<'a> SlotsResetting<'a> {
    /// Close the slot table and unlock it. Whoever has it locked before this is
    /// through with it, and nobody is let in after.
    fn begin<T>(
        slots: narf_lib::sync::IrqSafeSpinLockGuard<'_, T>,
        flag: &'a core::sync::atomic::AtomicBool,
    ) -> Self {
        flag.store(true, Ordering::Release);
        drop(slots);
        Self(flag)
    }
}
impl Drop for SlotsResetting<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Take `lock`; `None` between the two ends of a [`SlotsResetting`].
fn lock_unless_resetting<'a, T>(
    lock: &'a IrqSafeSpinLock<T>,
    resetting: &core::sync::atomic::AtomicBool,
) -> Option<narf_lib::sync::IrqSafeSpinLockGuard<'a, T>> {
    let guard = lock.lock();
    (!resetting.load(Ordering::Acquire)).then_some(guard)
}

struct AddressAttempt<'a> {
    controller: &'a Xhci,
    slot: u8,
    generation: u64,
    published: bool,
}
impl Drop for AddressAttempt<'_> {
    fn drop(&mut self) {
        if !self.published {
            self.controller
                .slots
                .lock()
                .release_unpublished(self.slot, self.generation);
        }
    }
}

struct EndpointConfiguration<'a> {
    controller: &'a Xhci,
    slot: u8,
    generation: u64,
    published: bool,
}
impl Drop for EndpointConfiguration<'_> {
    fn drop(&mut self) {
        // Before publication ordinary errors release the claim. After it,
        // the command may still own the retained Input Context and rings.
        if !self.published {
            let mut devices = self.controller.devices.lock();
            if let Some(device) = devices
                .get_mut(usize::from(self.slot))
                .and_then(Option::as_mut)
            {
                if device.generation == self.generation {
                    device.endpoint_configuration = false;
                }
            }
        }
    }
}

/// Endpoint-array index for a DCI. xHCI §4.8.1 encodes
/// DCI = (endpoint number × 2) + (1 if IN else 0); DCI 1 is the
/// default control endpoint (its state lives on the device, not in
/// `eps`), so transfer endpoints are DCI 2..=31 and `eps` is
/// indexed `dci - 2`. A raw `saturating_sub(2)` would silently map
/// DCI 0 — and DCI 1 — onto DCI 2's ring state and doorbell
/// target instead of failing (#886 F4). Rejected with the same
/// invalid-argument code `begin_bulk` uses for an out-of-range DCI.
fn dci_ep_index(dci: u8) -> Result<usize, XhciError> {
    if (2..=31).contains(&dci) {
        Ok(usize::from(dci - 2))
    } else {
        Err(XhciError::CmdFailed(0xF9))
    }
}

/// Plant the Link TRB closing a fresh transfer ring: slot
/// `CTRL_TR_TRBS-1` points back to slot 0 with TC=1 and cycle 0
/// (the producer's pcs starts at 1; crossing the link toggles
/// both sides in lockstep — see `enqueue_normal_on`).
fn plant_link_trb(tr: &DmaBuffer) {
    let tr_phys = tr.dma_addr().raw();
    let link_off = ((CTRL_TR_TRBS - 1) * 16) as u64;
    let link_d3 = (TRB_TYPE_LINK << TRB_TYPE_SHIFT) | TRB_TC;
    // SAFETY: identity-mapped DMA, offset in the ring page.
    unsafe {
        core::ptr::write_volatile(tr.cpu_mut_ptr_at::<u32>(link_off), tr_phys as u32);
        core::ptr::write_volatile(
            tr.cpu_mut_ptr_at::<u32>(link_off + 4),
            (tr_phys >> 32) as u32,
        );
        core::ptr::write_volatile(tr.cpu_mut_ptr_at::<u32>(link_off + 8), 0);
        core::ptr::write_volatile(tr.cpu_mut_ptr_at::<u32>(link_off + 12), link_d3);
    }
}

/// Allocate one bulk endpoint's stream state (#833): the Primary
/// Stream Context Array plus a transfer ring and DMA page per
/// stream ID. Stream contexts for usable IDs point at their rings
/// with SCT_FOR_TRB + DCS (Linux `xhci_alloc_stream_info`); the
/// reserved ID 0 and IDs past `usable` stay zeroed so the
/// controller errors on them instead of waiting on an empty ring.
/// Refused (`CmdFailed(0xFB)`) when `usable` cannot be planned
/// against the controller's MaxPSASize — before anything is
/// published, so the caller falls back cleanly.
fn alloc_stream_endpoint(
    dma: &DmaDevice,
    usable: u32,
    max_psa_size: u8,
) -> Result<StreamEndpoint, XhciError> {
    let plan =
        streams::plan_stream_alloc(usable, max_psa_size).ok_or(XhciError::CmdFailed(0xFB))?;
    let entries = plan.entries;
    // The array is `entries * 16` bytes; allocate a whole page so
    // the base keeps the 64-byte alignment stream contexts want
    // and the tail stays zeroed.
    let psa = dma_alloc_coherent(dma, 4096, DomainId::HOST).map_err(|_| XhciError::NoMemory)?;
    // SAFETY: identity-mapped DMA; fresh 4 KiB page.
    unsafe {
        core::ptr::write_bytes(psa.cpu_mut_ptr::<u8>(), 0, 4096);
    }
    let mut rings = alloc::vec::Vec::with_capacity(entries as usize);
    let mut dma_bufs = alloc::vec::Vec::with_capacity(entries as usize);
    for stream in 0..entries {
        let ring =
            dma_alloc_coherent(dma, 4096, DomainId::HOST).map_err(|_| XhciError::NoMemory)?;
        // SAFETY: identity-mapped DMA; fresh 4 KiB page.
        unsafe {
            core::ptr::write_bytes(ring.cpu_mut_ptr::<u8>(), 0, 4096);
        }
        plant_link_trb(&ring);
        ring.sync(0, ring.len());
        if stream >= 1 && stream <= usable {
            let entry = streams::stream_ctx_entry(ring.dma_addr().raw(), true)
                .ok_or(XhciError::CmdFailed(0xFB))?;
            let off = u64::from(stream) * streams::STREAM_CTX_BYTES as u64;
            // SAFETY: `stream < entries <= 256`, so the 16-byte
            // entry lies inside the array page.
            unsafe {
                for (i, word) in entry.iter().enumerate() {
                    core::ptr::write_volatile(
                        psa.cpu_mut_ptr_at::<u32>(off + (i * 4) as u64),
                        *word,
                    );
                }
            }
        }
        rings.push(ring);
        dma_bufs
            .push(dma_alloc_coherent(dma, 4096, DomainId::HOST).map_err(|_| XhciError::NoMemory)?);
    }
    psa.sync(0, psa.len());
    device_dma_barrier();
    Ok(StreamEndpoint {
        max_pstreams: plan.max_pstreams,
        entries,
        usable,
        psa,
        owners: bulk_owner::StreamPool::new(entries),
        rings,
        dma_bufs,
        pcs: alloc::vec![1; entries as usize],
        enq: alloc::vec![0; entries as usize],
    })
}

/// The longest TD of one stream: the most a TRB carries, and the largest
/// logical block a disk may have. A command for such a disk has one data TD.
const MAX_STREAM_TD: usize = 64 * 1024;

/// A stream's scratch for a TD of `length` bytes, within one 64 KiB window
/// as a TRB's buffer must be (xHCI §6.4.1).
#[inline(never)]
fn stream_scratch_for(dma: &DmaDevice, length: usize) -> Result<DmaBuffer, XhciError> {
    let buf = dma_alloc_coherent(dma, length.next_power_of_two(), DomainId::HOST)
        .map_err(|_| XhciError::NoMemory)?;
    if (buf.dma_addr().raw() as usize % MAX_STREAM_TD) + length > MAX_STREAM_TD {
        return Err(XhciError::NoMemory);
    }
    Ok(buf)
}

fn enqueue_normal_on(tr: &DmaBuffer, pcs: &mut u32, enq: &mut usize, phys: u64, len: u32) -> u64 {
    // Slot CTRL_TR_TRBS-1 is the Link TRB planted at ring
    // construction. When enq reaches it, follow the link:
    // re-update the Link TRB's cycle bit so hardware can
    // see it as "valid + toggle" on its next dequeue, reset
    // enq to 0, toggle pcs, then write the new Normal TRB
    // at slot 0 with the toggled cycle.
    if *enq == CTRL_TR_TRBS - 1 {
        // Re-stamp the Link TRB with the *current* cycle so
        // the engine consumes it. Without this, a Link TRB
        // written at construction with cycle=0 stays valid
        // forever (engine reads it once, follows it, but
        // subsequent wraps need fresh cycle bits).
        let link_off = ((CTRL_TR_TRBS - 1) * 16) as u64;
        let link_d3 = (TRB_TYPE_LINK << TRB_TYPE_SHIFT) | TRB_TC | (*pcs & TRB_CYCLE_BIT);
        // SAFETY: identity-mapped DMA, offset in-page.
        unsafe {
            core::ptr::write_volatile(tr.cpu_mut_ptr_at::<u32>(link_off + 12), link_d3);
        }
        tr.sync(link_off as usize, 16);
        device_dma_barrier();
        *enq = 0;
        *pcs ^= 1;
    }
    let trb_off = (*enq * 16) as u64;
    let trb_addr = tr.dma_addr().raw() + trb_off;
    let d3 = (TRB_TYPE_NORMAL << TRB_TYPE_SHIFT) | TRB_IOC | (*pcs & TRB_CYCLE_BIT);
    // SAFETY: identity-mapped DMA; offset in-page.
    unsafe {
        core::ptr::write_volatile(tr.cpu_mut_ptr_at::<u32>(trb_off), phys as u32);
        core::ptr::write_volatile(tr.cpu_mut_ptr_at::<u32>(trb_off + 4), (phys >> 32) as u32);
        core::ptr::write_volatile(tr.cpu_mut_ptr_at::<u32>(trb_off + 8), len);
    }
    tr.sync(trb_off as usize, 16);
    device_dma_barrier();
    // SAFETY: same.
    unsafe {
        core::ptr::write_volatile(tr.cpu_mut_ptr_at::<u32>(trb_off + 12), d3);
    }
    tr.sync(trb_off as usize, 16);
    device_dma_barrier();
    *enq += 1;
    trb_addr
}

/// Enqueue an Isoch TRB on a transfer ring. Same ring + link-wrap
/// logic as [`enqueue_normal_on`]; differs only in the TRB type
/// (5 = Isoch, xHCI 1.2 §6.4.1.3 Table 6-49) and the SIA bit set
/// so the controller schedules in the next available frame instead
/// of waiting for a host-specified Frame ID. `bursts` has TBC and
/// TLBPC ([`burst::trb_bits`]). Returns the addresses of the TD's TRBs: a Transfer
/// Event for this transfer points back at one of them (§6.4.2.1), which is
/// what the isoch owner state pointer-matches on (#885).
///
/// A TD of several TRBs is the controller's all at once: the cycle bit of its first TRB
/// is written last (`giveback_first_trb`). A Link TRB within it has the chain bit. The ring
/// has `trbs` TRBs.
fn enqueue_isoch_on(
    tr: &DmaBuffer,
    trbs: usize,
    pcs: &mut u32,
    enq: &mut usize,
    td: &burst::Td,
) -> bulk_owner::Posted {
    let hand_over = |offset: u64, word: u32| {
        // SAFETY: identity-mapped DMA; every offset is of a TRB of the ring.
        unsafe {
            core::ptr::write_volatile(tr.cpu_mut_ptr_at::<u32>(offset + 12), word);
        }
        tr.sync(offset as usize, 16);
        device_dma_barrier();
    };
    let ring = tr.dma_addr().raw();
    let link_off = ((trbs - 1) * 16) as u64;
    let mut posted = bulk_owner::Posted {
        ring: (ring, ring + link_off),
        ..Default::default()
    };
    let mut first = None;
    for (index, words) in td.trbs().enumerate() {
        // The last slot is the Link TRB planted at ring
        // construction; same wrap rule as the Normal path.
        if *enq == trbs - 1 {
            let chain = if index == 0 { 0 } else { TRB_CH };
            let cycle = *pcs & TRB_CYCLE_BIT;
            hand_over(
                link_off,
                (TRB_TYPE_LINK << TRB_TYPE_SHIFT) | TRB_TC | chain | cycle,
            );
            *enq = 0;
            *pcs ^= 1;
        }
        let trb_off = (*enq * 16) as u64;
        let trb_addr = ring + trb_off;
        // SAFETY: identity-mapped DMA; the offset is of a TRB of the ring.
        unsafe {
            core::ptr::write_volatile(tr.cpu_mut_ptr_at::<u32>(trb_off), words[0]);
            core::ptr::write_volatile(tr.cpu_mut_ptr_at::<u32>(trb_off + 4), words[1]);
            core::ptr::write_volatile(tr.cpu_mut_ptr_at::<u32>(trb_off + 8), words[2]);
        }
        tr.sync(trb_off as usize, 16);
        device_dma_barrier();
        let last_word = words[3] | (*pcs & TRB_CYCLE_BIT);
        if index == 0 {
            first = Some((trb_off, last_word));
            (posted.first, posted.head) = (trb_addr, words[2] & burst::LENGTH);
        } else {
            hand_over(trb_off, last_word);
        }
        if words[3] & TRB_CH == 0 {
            posted.last = trb_addr;
        } else {
            posted.before += 1;
        }
        *enq += 1;
    }
    if let Some((offset, word)) = first {
        hand_over(offset, word);
    }
    posted
}

/// xHCI controller handle. Wrapped in `Arc` so callers can hold a
/// reference to the controller WITHOUT holding the outer registry
/// lock across MMIO, command waits, or port enumeration. The
/// previous design (`IrqSafeSpinLock<Option<Xhci>>` + `with_controller`
/// invoked the closure inside the lock) serialized every operation
/// through one mutex AND disabled interrupts on the holder — port
/// reset (~5-10 ms debounce) + enable_slot (250 ms timeout) +
/// address_device (250 ms timeout) all ran with the lock held, so
/// a busy supervisor cycle could pin the lock for multiple seconds
/// and any concurrent caller (status panel, ISR, sibling pump) was
/// blocked. Switching to Arc lets the lock cover only the brief
/// "clone the handle" window; sub-resource serialization happens
/// at the per-resource inner locks the `Xhci` struct already owns
/// (`cmd_enqueue`, `cmd_pcs`, `cmd_events`, `transfer_events`,
/// `er_dequeue`, `er_ccs`).
static CONTROLLERS: IrqSafeSpinLock<Vec<Arc<Xhci>>> = IrqSafeSpinLock::new(Vec::new());

/// Most xHCI controllers one machine drives (`xhci0`..). Probe refuses
/// controllers beyond it rather than aliasing their registries.
pub const MAX_CONTROLLERS: usize = 8;

/// One registry per controller, indexed by [`Xhci::id`]. Slot IDs and
/// root-port numbers are only unique within a controller, so every
/// slot- or port-keyed binding registry is split this way: a binding's
/// controller is the registry it lives in.
pub struct PerController<T>([IrqSafeSpinLock<T>; MAX_CONTROLLERS]);

impl<T> core::fmt::Debug for PerController<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PerController")
    }
}

impl<T> PerController<T> {
    pub const fn new(locks: [IrqSafeSpinLock<T>; MAX_CONTROLLERS]) -> Self {
        Self(locks)
    }

    /// The registry of controller `id`. An out-of-range id (never
    /// produced by probe) maps to the last registry rather than
    /// panicking.
    pub fn of(&self, id: u8) -> &IrqSafeSpinLock<T> {
        &self.0[usize::from(id).min(MAX_CONTROLLERS - 1)]
    }

    /// Every controller's registry with its id.
    pub fn each(&self) -> impl Iterator<Item = (u8, &IrqSafeSpinLock<T>)> {
        self.0.iter().enumerate().map(|(i, l)| (i as u8, l))
    }
}

/// `PerController<Vec<T>>` with every registry empty.
#[macro_export]
#[doc(hidden)]
macro_rules! per_controller_vec {
    () => {
        $crate::xhci::PerController::new(
            [const { narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new()) };
                $crate::xhci::MAX_CONTROLLERS],
        )
    };
}

/// Hook the USB supervisor installs once it starts, so a controller
/// probed later still gets its own supervisor. Read and written only
/// under the [`CONTROLLERS`] lock, so no controller is missed between
/// the supervisor's snapshot and its hook installation.
static ON_CONTROLLER_BOUND: IrqSafeSpinLock<Option<ControllerHook>> = IrqSafeSpinLock::new(None);

/// Run once for each controller bound after the supervisor started.
type ControllerHook = fn(Arc<Xhci>);

/// Install the hook run for every controller bound from now on, and
/// return the controllers already bound (which the caller starts
/// itself). Called once by the supervisor initcall.
pub(crate) fn on_controller_bound(hook: ControllerHook) -> Vec<Arc<Xhci>> {
    let controllers = CONTROLLERS.lock();
    *ON_CONTROLLER_BOUND.lock() = Some(hook);
    controllers.clone()
}

pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    if CONTROLLERS.lock().iter().any(|c| c.bus_addr == device.addr) {
        return Ok(());
    }
    // The class-match backstop matches *every* device with PCI
    // base class 0x0C (Serial Bus) — that includes SMBus
    // (subclass 0x05, e.g. AMD FCH 1022:790b), CAN, GPIB, IPMI,
    // etc., not just USB host controllers. Reject anything that
    // isn't specifically USB-xHCI here so we don't try to drive
    // a non-USB device's BAR as xHCI MMIO.
    //
    // Exception: the explicit (vendor, device) match arms above
    // bind by ID without consulting class, so QEMU's xhci-pci
    // model (which sometimes reports class=0) still binds.
    // PCI class triple is (class << 16) | (subclass << 8) | prog_if.
    let class = ((device.id.class >> 16) & 0xFF) as u8;
    let subclass = ((device.id.class >> 8) & 0xFF) as u8;
    let prog_if = (device.id.class & 0xFF) as u8;
    let is_xhci_class =
        class == PCI_CLASS_SERIAL_BUS && subclass == PCI_SUBCLASS_USB && prog_if == PCI_PROGIF_XHCI;
    let is_explicit_match = matches!(
        (device.id.vendor, device.id.device),
        (QEMU_XHCI_VENDOR, QEMU_XHCI_DEVICE)
            | (VIA_VENDOR, VIA_VL805)
            | (AMD_VENDOR, AMD_PHX_15B9)
            | (AMD_VENDOR, AMD_PHX_15BA)
            | (AMD_VENDOR, AMD_PHX_15C0)
            | (AMD_VENDOR, AMD_PHX_15C1)
            | (INTEL_VENDOR, INTEL_ADL_PCH_XHCI)
            | (INTEL_VENDOR, INTEL_ADL_TCSS_XHCI),
    );
    if !is_xhci_class && !is_explicit_match {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    // VL805 firmware load (Pi 4): the PCIe host's PERST# pulse
    // dropped the firmware on boards without an EEPROM, and
    // the VideoCore reloads it on `NOTIFY_XHCI_RESET` — Linux
    // `quirk_rpi4_vl805`, a PCI final fixup ahead of xHCI
    // probe. No notifier registered (non-Pi machine, ACPI
    // boot) is a no-op; a failed notify is logged and
    // bring-up decides, as Linux's fixup ignores the result.
    if narf_bus::vl805::is_vl805(device.id.vendor, device.id.device) {
        use core::fmt::Write as _;
        let outcome = narf_bus::vl805::init_vl805(&device);
        let _ = writeln!(
            narf_console::Writer,
            "  xhci: VL805 firmware {:?} at {:?}",
            outcome,
            device.addr
        );
    }
    // Wake the function out of D3hot and restore any BARs reset by
    // NoSoftRst- (e.g. Intel TBT4 xHCI) before enabling MMIO decode.
    narf_bus::pci::prepare_memory_probe(&cap, &device)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    narf_bus::dma::configure(&device).map_err(|_| narf_bus::ProbeError::BadDevice)?;
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE
            | narf_bus::pci::cmd::BUS_MASTER
            | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // SAFETY: caller-authority.
    let dev = match unsafe { Xhci::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(e) => {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  xhci: {:04x}:{:04x} at {:?} bring-up failed: {:?}",
                device.id.vendor,
                device.id.device,
                device.addr,
                e
            );
            return Err(narf_bus::ProbeError::BadDevice);
        }
    };
    register_controller(dev, &device, &cap)
}

/// Register a brought-up controller: assign its `xhci<N>` id,
/// publish it to the supervisor, arm interrupts, record the
/// bound driver and PM handlers. Shared by the PCI probe and
/// the platform (DT) probe DWC3 host mode fronts (#1061).
fn register_controller(
    mut dev: Box<Xhci>,
    device: &BusDevice,
    cap: &Cap<BusDeviceCap, Write>,
) -> Result<(), narf_bus::ProbeError> {
    let (controller, name, hook) = {
        let mut controllers = CONTROLLERS.lock();
        if controllers.len() >= MAX_CONTROLLERS {
            return Err(narf_bus::ProbeError::BadDevice);
        }
        let id = controllers.len() as u8;
        dev.id = id;
        let controller: Arc<Xhci> = Arc::from(dev);
        controllers.push(controller.clone());
        let hook = *ON_CONTROLLER_BOUND.lock();
        (controller, alloc::format!("xhci{id}"), hook)
    };
    IS_PROBED.store(true, core::sync::atomic::Ordering::Release);
    controller.arm_interrupts(device, cap);
    {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  xhci{}: {:04x}:{:04x} at {:?} irq={} vec={:?} ports={}",
            controller.id(),
            device.id.vendor,
            device.id.device,
            device.addr,
            controller.irq_mode.as_str(),
            controller.irq_vector,
            controller.max_ports(),
        );
    }
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: name.clone(),
        kind: narf_drivers::BoundKind::UsbHost,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::UsbHost.default_domain(),
    });
    register_pm(&name, &controller, device, cap);
    // xhci_ext_cap_init: devices behind vendor extended capabilities.
    ext_caps::ext_cap_init(device, &controller);
    if let Some(hook) = hook {
        hook(controller);
    }
    Ok(())
}

/// Platform (DT) xHCI probe: the register window is an SoC
/// `reg` window, not a PCI BAR — DWC3 host mode fronts this
/// (#1061). The controller registers exactly like a PCI one
/// and the USB supervisor enumerates it; interrupts run in
/// polling mode until a DT interrupt binding lands. Class
/// triple is USB xHCI (0x0C/0x03/0x30); vendor/device are 0,
/// as for other non-PCI transports. `usb3_lpm_capable` is the
/// property `usb3-lpm-capable` (`xhci_plat_probe`).
pub fn probe_platform(
    base: u64,
    len: u64,
    usb3_lpm_capable: bool,
) -> Result<(), narf_bus::ProbeError> {
    let device = BusDevice {
        addr: BusAddr::Mmio(narf_memory::PhysAddr::new(base)),
        id: DeviceId {
            vendor: 0,
            device: 0,
            class: 0x0c_03_30,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::DtPlatform {
            base: narf_memory::PhysAddr::new(base),
            len,
        },
    };
    if CONTROLLERS.lock().iter().any(|c| c.bus_addr == device.addr) {
        return Ok(());
    }
    let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    // SAFETY: the DT node is the claiming driver's exclusive
    // claim and `base`/`len` are its firmware-described
    // register window.
    let claim = unsafe { narf_bus::claim_mmio(base, len, "xhci-hcd") }
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // SAFETY: caller owns the window exclusively (above).
    let mut dev = unsafe { Xhci::bring_up_mmio(&device, &cap, claim.region()) }
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    if usb3_lpm_capable {
        dev.quirks.usb3_lpm = Some(lpm::LpmHost::Plain);
    }
    register_controller(dev, &device, &cap)?;
    claim.keep();
    Ok(())
}

/// Register the controller's system sleep (Linux `usb_hcd_pci_pm_ops`). A
/// PCI controller sleeps in D3 behind the PCI layer and may wake the system
/// from there by default (`usb_hcd_pci_probe`: `device_wakeup_enable`).
fn register_pm(
    name: &str,
    controller: &Arc<Xhci>,
    device: &BusDevice,
    cap: &Cap<BusDeviceCap, Write>,
) {
    let pm = |pci| {
        TcbArc::new(sleep::ControllerPm {
            xhci: controller.clone(),
            device: *device,
            pci,
        })
    };
    if matches!(device.kind, BusKind::Pcie { .. }) {
        let pci = narf_power::pci_pm::PciDevPm::new(*cap, *device);
        // A function without PME cannot wake; that is no error.
        let _ = narf_bus::wakeup::device_set_wakeup_enable(cap, device, true);
        let pm = pm(Some(pci.clone()));
        narf_power::pci_pm::register_pci_driver_pm(name, pci, pm);
    } else {
        narf_power::device_pm::register_device_pm_ops(name, pm(None));
    }
}

pub fn register_pci_driver() {
    // Explicit (vendor, device) matches — highest specificity. The
    // bus picks these over the class-match backstop when both fire.
    let exact: &[(&'static str, u16, u16)] = &[
        ("xhci-qemu", QEMU_XHCI_VENDOR, QEMU_XHCI_DEVICE),
        ("xhci-vl805", VIA_VENDOR, VIA_VL805),
        ("xhci-amd-15b9", AMD_VENDOR, AMD_PHX_15B9),
        ("xhci-amd-15ba", AMD_VENDOR, AMD_PHX_15BA),
        ("xhci-amd-15c0", AMD_VENDOR, AMD_PHX_15C0),
        ("xhci-amd-15c1", AMD_VENDOR, AMD_PHX_15C1),
        ("xhci-adl-pch", INTEL_VENDOR, INTEL_ADL_PCH_XHCI),
        ("xhci-adl-tcss", INTEL_VENDOR, INTEL_ADL_TCSS_XHCI),
    ];
    for (name, v, d) in exact.iter().copied() {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name,
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: v,
                device: d,
            },
            probe,
        });
    }
    // Class-match backstop: class 0x0C (Serial Bus) catches every
    // USB host controller. The probe function checks the prog-if
    // byte against PCI_PROGIF_XHCI before binding so we don't try
    // to drive an EHCI / UHCI / OHCI controller as xHCI. The
    // bus's `MatchKind::Class` only inspects the high byte of the
    // class triple, so finer-grained filtering happens at probe
    // time.
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "xhci-class",
        kind: narf_bus::MatchKind::Class {
            class: PCI_CLASS_SERIAL_BUS,
            mask: 0xFF,
        },
        probe,
    });
}

/// Lock-free probe-status flag: true once any controller is bound —
/// set once when probe succeeds, never cleared in production
/// (xhci doesn't unbind today). Diagnostics MUST read this rather
/// than locking the controller registry, because the USB HID supervisor
/// holds controllers for tens of ms during port attach on real silicon
/// and IrqSafeSpinLock disables IF on the waiter — a status-panel
/// paint that locks the registry freezes the entire CPU until the
/// supervisor releases.
pub static IS_PROBED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn is_probed() -> bool {
    IS_PROBED.load(core::sync::atomic::Ordering::Acquire)
}

/// Monotonic counter of Port Status Change Events (TRB Type 34 —
/// xHCI 1.2 §6.4.2.3) the demux has observed. The USB supervisor
/// uses the high watermark to notice "something changed on a root
/// hub port" without polling PORTSC on every iteration. Bumped
/// from `demux_one_event`; consumers compare against a snapshot.
///
/// Pre-fix the demux dropped PSCE on the floor (`_ =>` arm), so a
/// hot-plug attach landing while the supervisor was parked never
/// woke anything — the user had to wait for the next 100 ms pump
/// pause to expire. With the counter in place the supervisor can
/// also `wake_by_ref` the cached waker (see `USB_SUPERVISOR_WAKER`)
/// for an immediate re-poll.
pub static USB_PSCE_EVENTS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Every bound controller, in probe order (`xhci0`, `xhci1`, ...). The
/// registry lock is held only for the clone.
pub fn controllers() -> Vec<Arc<Xhci>> {
    CONTROLLERS.lock().clone()
}

/// The controller with index `id` ([`Xhci::id`]) — what every class
/// binding uses to reach its own device. Slot IDs and port numbers are
/// only unique within one controller.
pub fn controller_by_id(id: u8) -> Option<Arc<Xhci>> {
    CONTROLLERS.lock().get(usize::from(id)).cloned()
}

/// The first bound controller. Only for callers with no device context
/// (diagnostics, status counters); anything acting on a device must use
/// its binding's controller via [`controller_by_id`].
pub fn first_controller() -> Option<Arc<Xhci>> {
    CONTROLLERS.lock().first().cloned()
}

/// xHCI ISR — runs in IRQ context.
///
/// Per controller, in Linux's `xhci_irq` order (`irq::service`): skip
/// a controller whose USBSTS.EINT is clear (shared line), treat
/// HCE/HSE as fatal, acknowledge EINT and IMAN.IP before draining (an
/// event posted during the drain pends a new interrupt), drain at most
/// `irq::MAX_EVENTS_PER_IRQ` events, then write ERDP once with EHB
/// cleared. The supervisor pump still inspects device state via
/// `pump_all`, which is what produces user-visible HID events.
/// IRQ entry declared HOST (#4011 S4): the ISR drains the
/// HOST-labelled event rings of every controller.
fn xhci_isr_entry(_cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    xhci_isr();
    narf_interrupts::dispatch::IrqStatus::Handled
}

fn xhci_isr() {
    // Brief Arc clone, then drop the registry lock — the ISR no
    // longer races the supervisor for the outer mutex. Each
    // demux/poll/ack step takes its own per-resource inner lock
    // as needed; that's the right granularity for a shared
    // controller handle.
    // The vector may be shared (INTx) and the handler has no context,
    // so service every controller; one with nothing pending returns
    // from the demux at once, and the IMAN write only clears IP.
    // Iterate under the registry lock rather than cloning the list:
    // the ISR must not allocate.
    let controllers = CONTROLLERS.lock();
    for xhci in controllers.iter() {
        service_interrupt(xhci);
    }
}

fn service_interrupt(xhci: &Xhci) {
    // In D3 every register reads as all ones, which would look fatal.
    if xhci.sleep.asleep() {
        return;
    }
    // Demux into the per-class queues so any waiter (await_event) sees
    // its event regardless of whether the ISR or the waiter dequeued it
    // from the ring (audit #11), acknowledging in Linux's order
    // (`irq::service`).
    let _ = irq::service(&InterruptRegs(xhci), false);
}

/// Interrupter 0 of one controller, for `irq::service`.
struct InterruptRegs<'a>(&'a Xhci);
impl irq::Regs for InterruptRegs<'_> {
    fn usbsts(&self) -> u32 {
        self.0.usbsts()
    }
    fn clear_usbsts(&self, bits: u32) {
        // SAFETY: identity-mapped MMIO; USBSTS change bits are RW1C, so
        // only `bits` clear.
        unsafe { self.0.mmio.write32(self.0.op_off + OP_USBSTS, bits) }
    }
    fn iman(&self) -> u32 {
        // SAFETY: identity-mapped MMIO.
        unsafe { self.0.mmio.read32(self.0.rts_off + IR_BASE_OFF + IR_IMAN) }
    }
    fn write_iman(&self, value: u32) {
        // SAFETY: identity-mapped MMIO.
        unsafe {
            self.0
                .mmio
                .write32(self.0.rts_off + IR_BASE_OFF + IR_IMAN, value)
        }
    }
    fn demux(&self) -> bool {
        self.0.demux_next().is_some()
    }
    fn finish(&self) {
        self.0.publish_dequeue();
    }
    fn fatal(&self, _usbsts: u32) {
        // Interrupt context: no console output; the supervisor resets
        // the controller (Linux `xhci_halt` / `xhci_hc_died`).
        self.0.fatal_error.store(true, Ordering::Release);
        self.0.wake_supervisor();
    }
}
