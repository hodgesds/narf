// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! SD Host Controller — clean-room.
//!
//! Reference: **"SD Host Controller Simplified Specification"
//! Version 3.00**, SD Association (free PDF, sdcard.org). Section
//! numbers in comments below refer to this spec. The SD Physical
//! Layer Simplified Specification (also free) covers the protocol
//! sequence (CMD0 / CMD8 / ACMD41 / CMD2 / CMD3 / CMD7 / CMD17 /
//! CMD24).
//!   <https://www.sdcard.org/downloads/pls/>
//!
//! ## Layout
//!
//! BAR0 is the SDHCI MMIO window. The first 0x100 bytes are the
//! standard register block:
//!
//! | offset | name              | width |
//! |--------|-------------------|-------|
//! | 0x00   | SDMA System Addr  | u32   |
//! | 0x04   | Block Size        | u16   |
//! | 0x06   | Block Count       | u16   |
//! | 0x08   | Argument          | u32   |
//! | 0x0C   | Transfer Mode     | u16   |
//! | 0x0E   | Command           | u16   |
//! | 0x10   | Response 0..3     | u32×4 |
//! | 0x20   | Buffer Data Port  | u32   |
//! | 0x24   | Present State     | u32   |
//! | 0x28   | Host Control 1    | u8    |
//! | 0x29   | Power Control     | u8    |
//! | 0x2A   | Block Gap Control | u8    |
//! | 0x2B   | Wakeup Control    | u8    |
//! | 0x2C   | Clock Control     | u16   |
//! | 0x2E   | Timeout Control   | u8    |
//! | 0x2F   | Software Reset    | u8    |
//! | 0x30   | Normal Int Status | u16   |
//! | 0x32   | Error Int Status  | u16   |
//! | 0x40   | Capabilities      | u64   |
//!
//! Stage cut: bring up the host controller, supply a 400 kHz init
//! clock, run the SD identification sequence (CMD0 / CMD8 /
//! ACMD41 with S18R / CMD2 / CMD3 / CMD7), then negotiate the data
//! path (#837): raise the SD clock to the 25 MHz default-speed
//! maximum from the Capabilities base clock, switch the card + host
//! to a 4-bit bus (ACMD51 SCR probe, ACMD6 SET_BUS_WIDTH), and serve
//! multi-block CMD18 / CMD25 transfers — SDMA / ADMA2 through a
//! host-owned coherent bounce buffer when the Capabilities say the
//! host can, PIO multi-block otherwise. Single-block CMD17 / CMD24
//! PIO (`read_block` / `write_block`) remains for 1-block callers.
//!
//! UHS-I (#838): when the card reports S18A in its ACMD41 OCR and
//! the host Capabilities report 1.8 V support, the driver issues
//! CMD11 and runs the Linux `sdhci_do_start_signal_voltage_switch`
//! sequence (stop SD clock, DAT[3:0] == 0 check, HOST_CONTROL2
//! 1.8 V signalling enable, 5 ms settle, restart clock, DAT[3:0]
//! == 1 check), then queries the card's UHS modes with CMD6
//! (check) and switches to the best mode the card, the host
//! Capabilities_1, and the base clock all admit (SDR104 > DDR50 >
//! SDR50 > SDR25; SDR12-only cards stay at 3.3 V default speed),
//! executing CMD19 tuning where the mode needs it. A voltage-switch
//! failure power-cycles the card and re-runs identification +
//! negotiation without UHS, so the card stays usable at 3.3 V.
//!
//! eMMC (#827): a card that does not answer APP_CMD is identified
//! as eMMC instead (CMD1 / CMD2 / CMD3 / CMD7 / CMD8 SEND_EXT_CSD;
//! see `emmc`), and published as `emmc0` with its boot and
//! general-purpose partitions.
//!
//! What stays out: eMMC HS200/HS400; 3.3 V High-Speed 50 MHz (CMD6
//! switch-function at 3.3 V) is a follow-on, not part of this data
//! path; CMD6 driver-strength / current-limit selection is not
//! programmed (cards stay at their default); re-tuning (SDHCI
//! Capabilities re-tuning modes/timer) is not wired — tuning runs
//! once at bring-up.
//!
//! Card detect (#836): an empty slot at probe is not a failure —
//! the controller installs with no card known, and a Stage::Late
//! poll task (`spawn_card_poll_task`, 500 ms cadence, mirroring
//! RTSX) reconciles the Present State card level with the known
//! card: identify-on-insert, teardown-on-remove. The Card
//! Insertion / Card Removal interrupt status bits (§2.2.18) are
//! enabled and acknowledged, but the Present State level is
//! authoritative — `cmd()`'s blanket NIS clear can wipe an edge
//! before the poller sees it.
//!
//! Interrupt-driven completion (#3565, Pi EMMC2): the DT probe
//! binds the host's GIC SPI and, once bring-up's polled identify
//! is done, unmasks the Normal/Error Interrupt *Signal* Enables
//! (§2.2.18/§2.2.19 companion registers at 0x38/0x3A) and the GIC
//! line. The handler is the Linux `sdhci_irq` shape: read the
//! combined status, write it back to clear the level source (an
//! uncleared level line storms), and latch the bits in
//! [`IrqState`] for the waiter. Every status wait in the core
//! (`wait_status`) consumes latched-or-hardware bits exactly
//! once, so the PCI probe — no handler, signal enables masked —
//! keeps the identical polled datapath, and a DT host whose IRQ
//! fails to bind degrades to polling rather than failing probe.
//! Multi-block transfers already program Auto-CMD12, which is
//! also Linux's `SDHCI_QUIRK_MULTIBLOCK_READ_ACMD12` mitigation
//! for the BCM2711 spurious post-read interrupt.
//!
//! DT DMA (#3565): a DT host's DMA is admitted only inside its
//! bus `dma-ranges` window ([`DmaConstraint::Window`], parsed by
//! the fdt translator): bounce/table allocations are masked to
//! the window's CPU end, verified inside it, and programmed at
//! translated bus addresses. Allocation failure (e.g. no frames
//! below the Pi 4 EMMC2 window's 1 GiB CPU end yet) falls back
//! to PIO exactly as an ADMA allocation failure does on PCI.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_bus::{map_bar, BusDevice, BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, Write};
use narf_io::{DmaBuffer, DmaDirection};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::req_gate::ReqGate;
use narf_drivers_storage_core::sd_proto::{R1Status, Scr, SwitchStatus};
use narf_drivers_storage_core::sd_proto::{ACMD41_S18R, OCR_S18A};

// SDHCI is a PCI class 0x08 / subclass 0x05 device. Each silicon
// vendor has its own VID/DID, but the class triple is universally
// matched by the "SD host" backstop. We list the most common
// QEMU + real-hardware ids explicitly so the bus probe can pick
// them by name.

/// "Generic" SD Host Controller PCI class triple (08:05:01 —
/// SDHCI). Matched as a class backstop.
pub const SDHCI_PCI_CLASS: u8 = 0x08;
pub const SDHCI_PCI_SUBCLASS: u8 = 0x05;

/// Standard register offsets (SDHCI 3.00 §2).
const REG_SDMA_ADDR: u64 = 0x00;
const REG_BLOCK_SIZE: u64 = 0x04;
const REG_BLOCK_COUNT: u64 = 0x06;
const REG_ARGUMENT: u64 = 0x08;
const REG_TRANSFER_MODE: u64 = 0x0C;
const REG_COMMAND: u64 = 0x0E;
const REG_RESPONSE_0: u64 = 0x10;
const REG_BUFFER_PORT: u64 = 0x20;
const REG_PRESENT_STATE: u64 = 0x24;
const REG_HOST_CONTROL_1: u64 = 0x28;
const REG_POWER_CONTROL: u64 = 0x29;
const REG_CLOCK_CONTROL: u64 = 0x2C;
const REG_TIMEOUT_CTRL: u64 = 0x2E;
const REG_SOFT_RESET: u64 = 0x2F;
const REG_NORMAL_INT_STS: u64 = 0x30;
const REG_ERROR_INT_STS: u64 = 0x32;
const REG_NORMAL_INT_EN: u64 = 0x34;
const REG_ERROR_INT_EN: u64 = 0x36;
/// Normal / Error Interrupt *Signal* Enable (§2.2.18/§2.2.19
/// companions; Linux `SDHCI_SIGNAL_ENABLE` at 0x38, the combined
/// 32-bit status/enable/signal layout the in-tree SDIO driver's
/// `regs.rs` pins). Status bits set under the 0x34/0x36 enables
/// regardless; these gate assertion of the interrupt line.
const REG_NORMAL_INT_SIGNAL_EN: u64 = 0x38;
const REG_ERROR_INT_SIGNAL_EN: u64 = 0x3A;
const REG_CAPABILITIES: u64 = 0x40;
const REG_ADMA_ERROR: u64 = 0x54;
const REG_ADMA_ADDR: u64 = 0x58;
const REG_ADMA_ADDR_HI: u64 = 0x5C;
const REG_HOST_VERSION: u64 = 0xFE;
/// Host Control 2 (§2.2.15; bit values shared with
/// `drivers/sdio/src/sdhci/regs.rs`, same SDHCI lineage).
const REG_HOST_CONTROL_2: u64 = 0x3E;
/// Capabilities 1 — the high dword of the 64-bit Capabilities
/// register (§2.2.25): UHS mode support + re-tuning fields.
const REG_CAPABILITIES_1: u64 = 0x44;

// Capabilities register bits (§2.2.24; bit values shared with
// `drivers/sdio/src/sdhci/regs.rs`, same SDHCI lineage).
const CAPS_CLOCK_BASE_MASK: u32 = 0x0000_FF00; // v3.00+ base clock, bits [15:8], MHz.
const CAPS_CLOCK_BASE_SHIFT: u32 = 8;
const CAPS_CLOCK_BASE_MASK_V2: u32 = 0x0000_3F00; // spec ≤ 2.00, bits [13:8].
const CAPS_CAN_DO_ADMA2: u32 = 0x0008_0000;
const CAPS_CAN_DO_SDMA: u32 = 0x0040_0000;
const CAPS_CAN_64BIT: u32 = 0x1000_0000;
/// Capabilities bit 26 — the host can supply 1.8 V signalling
/// (SDHCI 3.00 §2.2.24; Linux `SDHCI_CAN_VDD_180`, gated by
/// `sdhci_do_start_signal_voltage_switch`'s `SDHCI_SIGNALING_180`).
const CAPS_CAN_VDD_180: u32 = 0x0400_0000;

// Capabilities 1 bits (§2.2.25; bit values shared with
// `drivers/sdio/src/sdhci/regs.rs`).
/// Host supports UHS SDR50 (Capabilities bit 32).
const CAPS1_SUPPORT_SDR50: u32 = 0x0000_0001;
/// Host supports UHS SDR104 (Capabilities bit 33).
const CAPS1_SUPPORT_SDR104: u32 = 0x0000_0002;
/// Host supports UHS DDR50 (Capabilities bit 34).
const CAPS1_SUPPORT_DDR50: u32 = 0x0000_0004;
/// "Use Tuning for SDR50" (Capabilities bit 45): SDR50 needs
/// CMD19 tuning on this host (Linux `SDHCI_SDR50_NEEDS_TUNING`).
const CAPS1_TUNING_SDR50: u32 = 0x0000_2000;

// Host Control 2 bits (§2.2.15; bit values shared with
// `drivers/sdio/src/sdhci/regs.rs`).
/// UHS Mode Select field, bits [2:0].
const HC2_UHS_MASK: u16 = 0x0007;
/// 1.8 V Signalling Enable, bit 3.
const HC2_VDD_180: u16 = 0x0008;
/// Execute Tuning, bit 6.
const HC2_EXEC_TUNING: u16 = 0x0040;
/// Sampling Clock Select / tuned clock, bit 7.
const HC2_TUNED_CLK: u16 = 0x0080;

// Host version (low byte of REG_HOST_VERSION): 0 = 1.00, 1 = 2.00,
// 2 = 3.00, 3 = 4.00.
const SPEC_200: u8 = 1;
const SPEC_300: u8 = 2;

// Host Control 1 bits (§2.2.8).
const HC_4BIT_BUS: u8 = 1 << 1;
const HC_DMA_MASK: u8 = 0x18;
const HC_DMA_SDMA: u8 = 0x00;
const HC_DMA_ADMA32: u8 = 0x10;
const HC_DMA_ADMA64: u8 = 0x18;

// ADMA2 descriptor constants (SDHCI 3.00 §1.13; values shared with
// `drivers/sdio/src/sdhci/adma.rs`, same Linux lineage).
/// ADMA2 descriptor size, 32-bit table (8 bytes).
const ADMA_DESC_SIZE_32: usize = 8;
/// ADMA2 descriptor size, 64-bit table (12 bytes).
const ADMA_DESC_SIZE_64: usize = 12;
/// Attribute: TRAN + Valid (`ADMA2_TRAN_VALID`).
const ADMA_ATTR_TRAN_VALID: u16 = 0x21;
/// Attribute: NOP + End + Valid (terminating descriptor).
const ADMA_ATTR_NOP_END_VALID: u16 = 0x03;
/// SDMA buffer boundary the driver programs (512 KiB, boundary
/// argument 7 — `SDHCI_DEFAULT_BOUNDARY_ARG` in sdio regs).
const SDMA_BOUNDARY_SIZE: u64 = 512 * 1024;
const SDMA_BOUNDARY_ARG: u16 = 7;

/// SD clock targets.
const INIT_CLOCK_HZ: u32 = 400_000;
/// Default-speed maximum (SD Physical Layer Spec: default-speed
/// mode runs to 25 MHz; above that the card needs the UHS-I switch
/// in `negotiate_uhs`, or the 3.3 V high-speed switch follow-on).
const DATA_CLOCK_HZ: u32 = 25_000_000;

/// UHS-I voltage-switch waits (Linux
/// `sdhci_do_start_signal_voltage_switch` `usleep_range` values;
/// the simplified SD spec leaves §4.2.4.2 timing blank).
/// 5 ms after enabling 1.8 V signalling, before restarting the
/// SD clock; 1 ms after restarting it, before the DAT[3:0] check.
const VOLTAGE_SWITCH_SETTLE_MS: u64 = 5;
const VOLTAGE_SWITCH_DAT_MS: u64 = 1;
/// Power-cycle wait in the voltage-switch failure path (Linux:
/// "Wait for 1ms as per the spec").
const POWER_CYCLE_MS: u64 = 1;

/// CMD19 tuning (Linux `sdhci_execute_tuning`,
/// `MAX_TUNING_LOOP`): the host may ask for up to 40 CMD19s, and
/// the total time the card spends responding must stay under
/// 150 ms (SDHCI spec; Linux `timeout = 150`).
const TUNING_MAX_LOOPS: usize = 40;
const TUNING_BUDGET_MS: u64 = 150;
/// CMD19 tuning-block length in bytes (SD Physical Layer Spec
/// §4.2.4.5; fixed, CMD16 not required).
const TUNING_BLOCK_LEN: usize = 64;
/// Largest divisor the 10-bit divider field encodes (spec 3.00+).
const MAX_DIV_SPEC_300: u32 = 2046;
/// Largest divisor for spec ≤ 2.00.
const MAX_DIV_SPEC_200: u32 = 256;

/// Bytes moved through the DMA bounce buffer per chunk (64 blocks —
/// the same 32 KiB `MAX_TRANSFER` the SDIO DMA engine uses).
const DMA_CHUNK_BYTES: usize = 32 * 1024;
/// Blocks per multi-block chunk (DMA or PIO): bounds one command's
/// polled wait and keeps a chunk inside one bounce buffer.
const CHUNK_BLOCKS: usize = DMA_CHUNK_BYTES / 512;
/// ADMA descriptor-table allocation: 8 descriptor slots at the
/// widest (64-bit) size — one TRAN + terminator are used per chunk.
const ADMA_TABLE_BYTES: usize = 8 * ADMA_DESC_SIZE_64;

// Software-reset bits (§2.2.16): write-1 self-clearing.
const SRST_ALL: u8 = 1 << 0;
const SRST_CMD: u8 = 1 << 1;
const SRST_DAT: u8 = 1 << 2;

// Clock control bits (§2.2.14).
const CLK_INTERNAL_EN: u16 = 1 << 0; // Internal clock enable.
const CLK_INTERNAL_STABLE: u16 = 1 << 1;
const CLK_SD_EN: u16 = 1 << 2; // SD-clock to card output.

// Power control bits (§2.2.10).
const POWER_ON: u8 = 1 << 0;
const POWER_3V3: u8 = 0b111 << 1; // 3.3V

// Present state bits (§2.2.9).
const PSTATE_CMD_INHIBIT: u32 = 1 << 0;
const PSTATE_DAT_INHIBIT: u32 = 1 << 1;
/// DAT Line Signal Level, bits [23:20] — the live level of
/// DAT[3:0], read by the voltage-switch sequence (Linux
/// `SDHCI_DATA_LVL_MASK`, shift 20).
const PSTATE_DAT_LVL_MASK: u32 = 0x00F0_0000;
const PSTATE_DAT_LVL_SHIFT: u32 = 20;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const PSTATE_BUFFER_READ_EN: u32 = 1 << 11;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const PSTATE_BUFFER_WRITE_EN: u32 = 1 << 10;
const PSTATE_CARD_INSERTED: u32 = 1 << 16;
// Card State Stable (§2.2.9): set when the card-detect pin level
// has settled — the controller's own debounce. A card is only
// identified once inserted AND stable.
const PSTATE_CARD_STATE_STABLE: u32 = 1 << 17;

// Normal interrupt status bits (§2.2.18).
const NIS_CMD_COMPLETE: u16 = 1 << 0;
const NIS_TRANSFER_COMPLETE: u16 = 1 << 1;
const NIS_DMA_INTERRUPT: u16 = 1 << 3;
const NIS_BUFFER_WRITE_READY: u16 = 1 << 4;
const NIS_BUFFER_READ_READY: u16 = 1 << 5;
// Card Insertion / Card Removal (§2.2.18) — the present-change
// edges. Bit values cross-checked against the in-tree SDIO
// driver's copy of the same register (`INT_CARD_INSERT` /
// `INT_CARD_REMOVE` in `drivers/sdio/src/sdhci/regs.rs`, same
// SDHCI lineage).
const NIS_CARD_INSERTION: u16 = 1 << 6;
const NIS_CARD_REMOVAL: u16 = 1 << 7;
const NIS_ERROR: u16 = 1 << 15;

// Error interrupt status bits (§2.2.19).
const EIS_ADMA_ERROR: u16 = 1 << 9;

/// Normal-status bits the IRQ handler services, hence the signal
/// enable mask (Linux `SDHCI_INT_ENABLE_MASK` restricted to the
/// sources this core consumes: command/transfer/DMA/buffer-ready
/// completions, card insertion/removal, and the error summary).
/// Deliberately excluded: Block Gap (bit 2, unused), Card
/// Interrupt (bit 8, the SDIO level source — clearing its status
/// bit does not deassert it, so signalling it would storm on a
/// storage host), and Retuning (bit 12, re-tuning not wired).
const NIS_SIGNAL_MASK: u16 = NIS_CMD_COMPLETE
    | NIS_TRANSFER_COMPLETE
    | NIS_DMA_INTERRUPT
    | NIS_BUFFER_WRITE_READY
    | NIS_BUFFER_READ_READY
    | NIS_CARD_INSERTION
    | NIS_CARD_REMOVAL
    | NIS_ERROR;
/// Error-status bits the handler services (§2.2.19 bits 0..=10:
/// command timeout/CRC/end-bit/index, data timeout/CRC/end-bit,
/// current limit, Auto-CMD12, ADMA, tuning; Linux
/// `SDHCI_INT_ERROR_MASK`).
const EIS_SIGNAL_MASK: u16 = 0x07FF;

/// Interrupt status latched by the IRQ handler for the waiter —
/// the Linux `sdhci_irq` contract (read status, clear the level
/// source, hand the bits to the completion path) reduced to one
/// atomic word: Normal status in the low half, Error status in
/// the high half. The handler only latches; exactly one waiter
/// consumes each bit (`take`), and the polled path consumes the
/// same bits from hardware instead, so no completion is seen
/// twice or lost between the two.
#[derive(Debug, Default)]
pub struct IrqState {
    pending: AtomicU32,
    deliveries: AtomicU64,
}

impl IrqState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Latch one handler delivery. Returns whether any status was
    /// pending (the handler's `IRQ_HANDLED` / `IRQ_NONE`).
    pub fn latch(&self, nis: u16, eis: u16) -> bool {
        if nis == 0 && eis == 0 {
            return false;
        }
        self.pending
            .fetch_or(u32::from(nis) | (u32::from(eis) << 16), Ordering::AcqRel);
        self.deliveries.fetch_add(1, Ordering::AcqRel);
        true
    }

    /// Handler deliveries latched so far (diagnostics).
    pub fn deliveries(&self) -> u64 {
        self.deliveries.load(Ordering::Acquire)
    }

    /// Drop every latched bit (command issue / IRQ enable: stale
    /// status from before must not complete the next wait).
    pub fn clear(&self) {
        self.pending.store(0, Ordering::Release);
    }

    /// Whether any of `want` (Normal-status bits) is latched.
    pub fn contains(&self, want: u16) -> bool {
        self.pending.load(Ordering::Acquire) & u32::from(want) != 0
    }

    /// Consume the `want` Normal-status bits; when the error
    /// summary is among them and latched, consume the Error
    /// status with it, so the waiter reports the handler's error
    /// bits even though the handler already cleared hardware.
    /// Bits outside `want` stay latched for their own waiter
    /// (e.g. Buffer Ready latched during the command wait).
    pub fn take(&self, want: u16) -> (u16, u16) {
        loop {
            let cur = self.pending.load(Ordering::Acquire);
            let nis = (cur as u16) & want;
            let take_error = nis & NIS_ERROR != 0;
            let eis = if take_error { (cur >> 16) as u16 } else { 0 };
            let remove = u32::from(nis) | if take_error { 0xFFFF_0000 } else { 0 };
            if remove == 0 {
                return (0, 0);
            }
            if self
                .pending
                .compare_exchange_weak(cur, cur & !remove, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return (nis, eis);
            }
        }
    }
}

/// Where a host's DMA buffers may live.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DmaConstraint {
    /// PCI host: the mode's own DMA mask is the only bound.
    Unconstrained,
    /// DT host inside its bus `dma-ranges` window: allocations
    /// must land in the window's CPU range and are programmed at
    /// translated bus addresses.
    Window(narf_firmware_fdt::DmaRange),
    /// DMA not admitted (DT host without a parsed window, or the
    /// legacy Arasan host): PIO only.
    PioOnly,
}

// Command response types (§2.2.6).
const RESP_NONE: u16 = 0b00;
const RESP_136: u16 = 0b01;
const RESP_48: u16 = 0b10;
const RESP_48_BUSY: u16 = 0b11;

// Command flags (§2.2.6 cont).
const CMD_CRC_EN: u16 = 1 << 3;
const CMD_INDEX_EN: u16 = 1 << 4;
const CMD_DATA_PRES: u16 = 1 << 5;

// Transfer mode bits (§2.2.5). BLOCK_COUNT_EN + MULTI_BLOCK are
// wired by the RPMB path (CMD18/CMD25 with a CMD23 pre-defined
// count); AUTO_CMD12 stays off there — the CMD23 count terminates
// the transfer, so no CMD12 is issued (JESD84-B51 §6.6.7.1/§6.6.8.1).
// (TM_DMA is live again: main's #837 datapath sets it for DMA
// transfers; the RPMB base had it unused.)
const TM_DMA: u16 = 1 << 0;
const TM_BLOCK_COUNT_EN: u16 = 1 << 1;
const TM_AUTO_CMD12: u16 = 1 << 2;
const TM_DATA_DIR_READ: u16 = 1 << 4;
const TM_MULTI_BLOCK: u16 = 1 << 5;

/// SD command index → encoded register write per §2.2.6.
fn make_cmd(idx: u8, resp_kind: u16, has_data: bool) -> u16 {
    let mut v = (idx as u16) << 8 | resp_kind;
    // CRC + index check are required for most R1/R3/R6 paths; the
    // spec says they're enabled per response-type table 2-19.
    match resp_kind {
        RESP_136 => v |= CMD_CRC_EN,
        RESP_48 => v |= CMD_CRC_EN | CMD_INDEX_EN,
        RESP_48_BUSY => v |= CMD_CRC_EN | CMD_INDEX_EN,
        _ => {}
    }
    if has_data {
        v |= CMD_DATA_PRES;
    }
    v
}

/// Transfer Mode bits for a multi-block command with a CMD23
/// pre-defined block count: multi-block select + block-count
/// enable, Auto-CMD12 off — the CMD23 count terminates the
/// transfer, so no CMD12 is issued (JESD84-B51 §6.6.7.1/§6.6.8.1).
/// Single-block commands pass `false` and get no extra bits.
const fn multi_block_tm(multi: bool) -> u16 {
    if multi {
        TM_BLOCK_COUNT_EN | TM_MULTI_BLOCK
    } else {
        0
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SdhciError {
    BarMapFailed,
    /// Software reset never cleared within the spin budget.
    ResetTimeout,
    /// No card is known — the slot is empty, the card was removed,
    /// or identify has not run yet.
    NoCard,
    /// CMD line stayed busy past CMD_INHIBIT.
    CmdInhibitTimeout,
    /// CMD didn't complete within the bounded poll.
    CmdTimeout,
    /// Hardware reported an error in Error Int Status.
    DeviceError(u16),
    /// Buffer ready never asserted on a PIO transfer.
    PioStall,
    /// Caller-supplied buffer is the wrong size.
    BadLength,
    /// The internal clock never reported stable after a divider
    /// change (SD clock still enabled at the requested divider —
    /// see [`Sdhci::set_clock`]).
    ClockTimeout,
    /// The controller reported an ADMA error; the value is the
    /// ADMA Error Status register (§2.2.21).
    AdmaError(u16),
    /// A DMA transfer never reached Transfer Complete.
    DmaTimeout,
    /// CMD11 was rejected with an R1 error: the card never started
    /// the voltage switch and is still at 3.3 V — no recovery is
    /// needed, UHS is simply skipped.
    VoltageSwitchRejected,
    /// The voltage switch failed after CMD11 was accepted (a DAT
    /// line check failed, or CMD11 itself timed out): the card's
    /// signalling state is unknown, so the caller must power-cycle
    /// the card and re-identify (Linux returns `-EAGAIN` here and
    /// the core retries with S18R = 0).
    VoltageSwitchFailed,
    /// CMD19 tuning never completed (Execute Tuning stayed set past
    /// the loop/budget limit, or the tuned-clock bit never set).
    TuningFailed,
    /// The card did not answer APP_CMD (CMD55): it is not an SD
    /// card. The caller falls through to the eMMC sequence.
    NotSdCard,
    /// CMD13 reported SWITCH_ERROR after a SWITCH (CMD6): the
    /// device refused the requested EXT_CSD change.
    SwitchError,
    /// EXT_CSD could not be parsed, or no capacity could be
    /// determined from EXT_CSD + CSD together.
    BadExtCsd,
}

/// Host data-path DMA mode, selected from Capabilities at bring-up
/// (same selection rule as `drivers/sdio/src/sdhci/adma.rs`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DmaMode {
    /// Single-address SDMA with a 32-bit system address.
    Sdma,
    /// ADMA2, 32-bit descriptors.
    Adma32,
    /// ADMA2, 12-byte 64-bit descriptors.
    Adma64,
}

impl DmaMode {
    pub const fn is_adma(self) -> bool {
        matches!(self, Self::Adma32 | Self::Adma64)
    }
    pub const fn desc_size(self) -> usize {
        match self {
            Self::Adma64 => ADMA_DESC_SIZE_64,
            _ => ADMA_DESC_SIZE_32,
        }
    }
    /// Bus-address mask the bounce buffer must fit under (64-bit
    /// only for 64-bit ADMA).
    pub const fn dma_mask(self) -> u64 {
        match self {
            Self::Adma64 => u64::MAX,
            _ => u32::MAX as u64,
        }
    }
    /// HOST_CONTROL DMA select for this mode.
    pub const fn host_control(self) -> u8 {
        match self {
            Self::Sdma => HC_DMA_SDMA,
            Self::Adma32 => HC_DMA_ADMA32,
            Self::Adma64 => HC_DMA_ADMA64,
        }
    }
}

/// DMA mode selection from the host spec version + Capabilities
/// (Linux `sdhci_setup_host` DMA flags, as in sdio `adma::select`):
/// ADMA2 from spec ≥ 2.00 + `CAPS_CAN_DO_ADMA2`, 64-bit when
/// `CAPS_CAN_64BIT`; SDMA from `CAPS_CAN_DO_SDMA` on a host without
/// 64-bit addressing (a 64-bit host without v4 mode has no 32-bit
/// SDMA address register); ADMA preferred over SDMA. `None` keeps
/// PIO.
pub const fn select_dma_mode(spec_version: u8, caps: u32) -> Option<DmaMode> {
    let bits64 = caps & CAPS_CAN_64BIT != 0;
    if spec_version >= SPEC_200 && caps & CAPS_CAN_DO_ADMA2 != 0 {
        return Some(if bits64 {
            DmaMode::Adma64
        } else {
            DmaMode::Adma32
        });
    }
    if caps & CAPS_CAN_DO_SDMA != 0 && !bits64 {
        return Some(DmaMode::Sdma);
    }
    None
}

/// UHS-I bus speed mode (SD Physical Layer Spec §4.2.4 /
/// Table 4-10, Function Group 1 access mode; Linux
/// `UHS_*_BUS_SPEED` + `SD_MODE_UHS_*`).
///
/// The `u8` values are the CMD6 Function Group 1 function numbers
/// (0 = SDR12, 1 = SDR25, 2 = SDR50, 3 = SDR104, 4 = DDR50) and
/// double as the HOST_CONTROL2 UHS Mode Select values (§2.2.15) —
/// the two encodings agree by spec design.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UhsMode {
    Sdr12,
    Sdr25,
    Sdr50,
    Sdr104,
    Ddr50,
}

impl UhsMode {
    /// CMD6 Function Group 1 function number (== HOST_CONTROL2
    /// UHS Mode Select value).
    pub const fn function(self) -> u8 {
        match self {
            Self::Sdr12 => 0,
            Self::Sdr25 => 1,
            Self::Sdr50 => 2,
            Self::Sdr104 => 3,
            Self::Ddr50 => 4,
        }
    }

    /// Maximum SD clock for the mode (SD Physical Layer Spec
    /// §4.2.4 / Linux `UHS_*_MAX_DTR`): SDR12 25 MHz, SDR25
    /// 50 MHz, SDR50 100 MHz, SDR104 208 MHz, DDR50 50 MHz.
    pub const fn max_clock_hz(self) -> u32 {
        match self {
            Self::Sdr12 => 25_000_000,
            Self::Sdr25 => 50_000_000,
            Self::Sdr50 => 100_000_000,
            Self::Sdr104 => 208_000_000,
            Self::Ddr50 => 50_000_000,
        }
    }

    /// HOST_CONTROL2 UHS Mode Select value for this mode.
    pub const fn host_control2(self) -> u16 {
        self.function() as u16
    }

    /// Whether the mode needs CMD19 tuning on this host (Linux
    /// `sdhci_execute_tuning`): SDR104 always; SDR50 / DDR50
    /// only when the host reports "Use Tuning for SDR50"
    /// (Capabilities bit 45). SDR12 / SDR25 use fixed sampling.
    pub const fn needs_tuning(self, caps1_tuning_sdr50: bool) -> bool {
        match self {
            Self::Sdr104 => true,
            Self::Sdr50 | Self::Ddr50 => caps1_tuning_sdr50,
            Self::Sdr12 | Self::Sdr25 => false,
        }
    }
}

/// CMD6 (SWITCH_FUNC) argument (SD Physical Layer Spec §4.3.10;
/// Linux `drivers/mmc/core/sd_ops.c` `mmc_sd_switch` lineage):
/// bit 31 is the mode (0 = check, 1 = switch), each function
/// group occupies 4 bits (group 1 in [3:0], group 2 in [7:4],
/// …), and every group except the target keeps 0xF ("no change").
/// `group` is 0-based: 0 selects function group 1 ([3:0]),
/// 1 selects function group 2 ([7:4]).
pub const fn cmd6_arg(switch: bool, group: u8, value: u8) -> u32 {
    let mode = if switch { 1u32 << 31 } else { 0 };
    let shift = (group as u32) * 4;
    let others = 0x00FF_FFFFu32 & !(0xFu32 << shift);
    mode | others | ((value as u32 & 0xF) << shift)
}

/// Pick the best UHS-I mode the card, the host, and the base clock
/// all admit (Linux `sd_update_bus_speed_mode` preference order:
/// SDR104 > DDR50 > SDR50 > SDR25).
///
/// `card_support` is the CMD6 status[13] Function Group 1
/// bitmask; `caps1` is the Capabilities_1 register; `base_hz` is
/// the host base clock. A mode is admitted only when the card
/// reports it, the host Capabilities_1 reports it (SDR25 needs no
/// Capabilities_1 bit — it is the baseline 1.8 V mode of a v3.00+
/// host), and the base clock can actually reach the mode's maximum
/// rate (a slower clock would make the mode no faster than the one
/// below it). SDR12 is never picked: it runs at the same 25 MHz as
/// default speed, so switching voltage for it buys nothing.
/// Returns `None` when no UHS mode is admissible — the caller
/// stays at 3.3 V default speed.
pub const fn select_uhs_mode(card_support: u8, caps1: u32, base_hz: u32) -> Option<UhsMode> {
    // SDR104: card bit 3 + host bit + 208 MHz base.
    if card_support & (1 << 3) != 0
        && caps1 & CAPS1_SUPPORT_SDR104 != 0
        && base_hz >= UhsMode::Sdr104.max_clock_hz()
    {
        return Some(UhsMode::Sdr104);
    }
    // DDR50: card bit 4 + host bit + 50 MHz base.
    if card_support & (1 << 4) != 0
        && caps1 & CAPS1_SUPPORT_DDR50 != 0
        && base_hz >= UhsMode::Ddr50.max_clock_hz()
    {
        return Some(UhsMode::Ddr50);
    }
    // SDR50: card bit 2 + host bit + 100 MHz base.
    if card_support & (1 << 2) != 0
        && caps1 & CAPS1_SUPPORT_SDR50 != 0
        && base_hz >= UhsMode::Sdr50.max_clock_hz()
    {
        return Some(UhsMode::Sdr50);
    }
    // SDR25: card bit 1 + 50 MHz base (no host Capabilities_1 bit).
    if card_support & (1 << 1) != 0 && base_hz >= UhsMode::Sdr25.max_clock_hz() {
        return Some(UhsMode::Sdr25);
    }
    None
}

/// Clock divider for `target_hz` from `base_hz` (Linux
/// `sdhci_calc_clk`, as in sdio `host.rs::clock_divisor`): the
/// divided clock is `base / divisor`, so the divisor is
/// `ceil(base / target)`, rounded up to an even number on spec
/// 3.00+ (every even divisor is representable) or a power of two
/// on spec ≤ 2.00. Returns 1 when the base already meets the
/// target (divider 1 = base clock, the minimum the field holds).
pub const fn clock_divisor(base_hz: u32, target_hz: u32, spec_300: bool) -> u32 {
    if target_hz == 0 || base_hz <= target_hz {
        return 1;
    }
    let div = base_hz.div_ceil(target_hz);
    if spec_300 {
        // `.min()` is not const on the pinned toolchain, so clamp by hand.
        let d = div.next_multiple_of(2);
        if d < MAX_DIV_SPEC_300 {
            d
        } else {
            MAX_DIV_SPEC_300
        }
    } else {
        let d = div.next_power_of_two();
        if d < MAX_DIV_SPEC_200 {
            d
        } else {
            MAX_DIV_SPEC_200
        }
    }
}

/// Encode a divisor into the CLOCK_CONTROL divider field (10-bit
/// split encoding: low 8 bits in [15:8], high 2 bits in [7:6]).
/// The field holds `divisor / 2` ("divide by 2*d" encoding).
pub const fn clock_control_word(divisor: u32) -> u16 {
    let d = (divisor >> 1) as u16;
    ((d & 0xFF) << 8) | ((d >> 8) & 0x03) << 6
}

/// Write one ADMA2 descriptor into `table` at `index` (same layout
/// as sdio `adma::write_desc`: little-endian attribute, length,
/// low address, high address for 64-bit descriptors). A length of
/// 65536 encodes as 0.
pub fn write_adma_desc(
    table: &mut [u8],
    index: usize,
    desc_size: usize,
    addr: u64,
    len: usize,
    attr: u16,
) -> Result<(), SdhciError> {
    let at = index * desc_size;
    let desc = table
        .get_mut(at..at + desc_size)
        .ok_or(SdhciError::BadLength)?;
    if desc_size == ADMA_DESC_SIZE_32 && addr > u64::from(u32::MAX) {
        return Err(SdhciError::BadLength);
    }
    desc[0..2].copy_from_slice(&attr.to_le_bytes());
    desc[2..4].copy_from_slice(&(len as u16).to_le_bytes());
    desc[4..8].copy_from_slice(&(addr as u32).to_le_bytes());
    if desc_size == ADMA_DESC_SIZE_64 {
        desc[8..12].copy_from_slice(&((addr >> 32) as u32).to_le_bytes());
    }
    Ok(())
}

/// Read one ADMA2 descriptor back (attribute, length, address);
/// `len` 0 means 65536 for a TRAN descriptor. Test/fixture use.
pub fn read_adma_desc(table: &[u8], index: usize, desc_size: usize) -> Option<(u16, u16, u64)> {
    let at = index * desc_size;
    let desc = table.get(at..at + desc_size)?;
    let attr = u16::from_le_bytes([desc[0], desc[1]]);
    let len = u16::from_le_bytes([desc[2], desc[3]]);
    let mut addr = u64::from(u32::from_le_bytes([desc[4], desc[5], desc[6], desc[7]]));
    if desc_size == ADMA_DESC_SIZE_64 {
        addr |= u64::from(u32::from_le_bytes([desc[8], desc[9], desc[10], desc[11]])) << 32;
    }
    Some((attr, len, addr))
}

/// Host-owned DMA buffers for one controller: a coherent bounce
/// buffer every DMA data command goes through (caller slices are
/// ordinary kernel memory, never handed to the device — the sdio
/// `Engine` pattern) plus, for ADMA, the descriptor table. The
/// bounce buffer is page-aligned, so the ADMA align-buffer path is
/// never taken; a chunk is one segment, one TRAN descriptor.
pub struct DmaEngine {
    mode: DmaMode,
    /// Descriptor table (ADMA only); absent for SDMA.
    table: Option<DmaBuffer>,
    bounce: DmaBuffer,
    /// Device-visible (bus) addresses: the physical addresses
    /// translated through the host's `dma-ranges` window, or the
    /// physical addresses themselves when unconstrained. The
    /// descriptor table's *contents* likewise carry `bounce_bus`.
    bounce_bus: u64,
    table_bus: Option<u64>,
}

impl core::fmt::Debug for DmaEngine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DmaEngine")
            .field("mode", &self.mode)
            .field("bounce_len", &self.bounce.len())
            .finish_non_exhaustive()
    }
}

impl DmaEngine {
    /// Allocate the bounce buffer (and the ADMA table) below the
    /// mode's DMA mask and, for a windowed DT host, inside the
    /// `dma-ranges` CPU window. `Err` means "this mode cannot be
    /// used" — the caller falls back (ADMA → SDMA → PIO). A
    /// buffer outside the window is refused, never programmed:
    /// the device would address memory it cannot reach.
    pub fn new(mode: DmaMode, constraint: DmaConstraint) -> Result<Self, ()> {
        Self::new_for(&narf_io::DmaDevice::coherent(), mode, constraint)
    }

    pub fn new_for(
        dma: &narf_io::DmaDevice,
        mode: DmaMode,
        constraint: DmaConstraint,
    ) -> Result<Self, ()> {
        let window = match constraint {
            DmaConstraint::Unconstrained => None,
            DmaConstraint::Window(w) if dma.iommu_domain().is_none() => Some(w),
            DmaConstraint::Window(_) => None,
            DmaConstraint::PioOnly => return Err(()),
        };
        let mask = match window {
            Some(w) => mode.dma_mask().min(w.cpu_end_mask()),
            None => mode.dma_mask(),
        };
        // Bus address for an allocated buffer, verified inside
        // the window when there is one.
        let bus = |phys: u64, len: u64| -> Result<u64, ()> {
            match window {
                Some(w) => w.translate_cpu(phys, len).ok_or(()),
                None => Ok(phys),
            }
        };
        let table = if mode.is_adma() {
            let t = dma
                .alloc_coherent_masked(ADMA_TABLE_BYTES, DomainId::DRIVER_1, mask)
                .map_err(|_| ())?;
            if t.dma_addr().raw() & 0x7 != 0 || t.len() < ADMA_TABLE_BYTES {
                return Err(());
            }
            Some(t)
        } else {
            None
        };
        let bounce = dma
            .alloc_coherent_masked(DMA_CHUNK_BYTES, DomainId::DRIVER_1, mask)
            .map_err(|_| ())?;
        if bounce.len() < DMA_CHUNK_BYTES
            || bounce.dma_addr().raw() & 0x3 != 0
            || bounce
                .dma_addr()
                .raw()
                .checked_add(DMA_CHUNK_BYTES as u64 - 1)
                .is_none_or(|end| end > mask)
        {
            return Err(());
        }
        let bounce_bus = bus(bounce.dma_addr().raw(), DMA_CHUNK_BYTES as u64)?;
        let table_bus = match &table {
            Some(t) => Some(bus(t.dma_addr().raw(), ADMA_TABLE_BYTES as u64)?),
            None => None,
        };
        Ok(Self {
            mode,
            table,
            bounce,
            bounce_bus,
            table_bus,
        })
    }

    pub fn mode(&self) -> DmaMode {
        self.mode
    }

    /// Bus address of the bounce buffer (what the device is
    /// programmed with; translated on a windowed DT host).
    pub fn bounce_addr(&self) -> u64 {
        self.bounce_bus
    }

    /// Bus address of the descriptor table, if ADMA.
    pub fn table_addr(&self) -> Option<u64> {
        self.table_bus
    }

    /// Build the single-segment ADMA table for a chunk at the
    /// bounce address: one TRAN descriptor + a NOP/END terminator.
    /// Callers must fence (SeqCst) after this before the ADMA
    /// address / COMMAND register writes, so the descriptor stores
    /// are visible to the device.
    pub fn build_table(&mut self, len: usize) -> Result<(), SdhciError> {
        // Take the bounce address first: holding `self.table` mutably
        // while calling `self.bounce_addr()` is an E0502 borrow error.
        let addr = self.bounce_addr();
        let Some(table) = self.table.as_mut() else {
            return Err(SdhciError::BadLength);
        };
        let desc_size = self.mode.desc_size();
        let slice = table.as_mut_slice();
        write_adma_desc(slice, 0, desc_size, addr, len, ADMA_ATTR_TRAN_VALID)?;
        write_adma_desc(slice, 1, desc_size, 0, 0, ADMA_ATTR_NOP_END_VALID)?;
        Ok(())
    }

    /// Descriptor `index` of the current table (tests/diagnostics).
    pub fn descriptor(&self, index: usize) -> Option<(u16, u16, u64)> {
        let table = self.table.as_ref()?;
        read_adma_desc(table.as_slice(), index, self.mode.desc_size())
    }
}

/// Negotiated data-path profile, for diagnostics and tests.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DataPath {
    /// SD clock actually programmed, in Hz.
    pub clock_hz: u32,
    /// Negotiated bus width: 1 or 4.
    pub bus_width: u8,
    /// DMA mode admitted at bring-up; `None` is PIO.
    pub dma_mode: Option<DmaMode>,
    /// UHS-I mode negotiated at bring-up; `None` is default speed
    /// at 3.3 V signalling.
    pub uhs_mode: Option<UhsMode>,
}

impl DataPath {
    /// The identification profile: 400 kHz, 1-bit, PIO, 3.3 V.
    pub const fn identification() -> Self {
        Self {
            clock_hz: INIT_CLOCK_HZ,
            bus_width: 1,
            dma_mode: None,
            uhs_mode: None,
        }
    }
}

/// One multi-block chunk's payload: a read destination or a write
/// source, exactly `blocks * 512` bytes. The chunk fns only read
/// from a write payload, so `write_blocks` passes its caller slice
/// straight through with no per-chunk copy.
enum ChunkIo<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
}

impl<'a> ChunkIo<'a> {
    const fn is_read(&self) -> bool {
        matches!(self, Self::Read(_))
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SdCard {
    /// Card RCA (relative card address) negotiated via CMD3.
    pub rca: u16,
    /// CID register read via CMD2 (response 136).
    pub cid: [u32; 4],
    /// Response from CMD8 — non-zero implies SD spec ≥ 2.0 (the
    /// card supports CMD8 and matches our voltage check).
    pub if_cond_match: bool,
    /// CCS bit from ACMD41 — 1 = SDHC/SDXC (block-addressed),
    /// 0 = SDSC (byte-addressed).
    pub ccs: bool,
    /// S18A bit from the ACMD41 OCR (bit 24) — the card accepts a
    /// switch to 1.8 V signalling (SD Physical Layer Spec
    /// §4.2.4.1). The gate for CMD11: a card that reports 0 here
    /// must never be sent CMD11.
    pub s18a: bool,
    /// Card capacity in 512-byte blocks.
    pub capacity_blocks: u64,
}

/// What one card-detect service step decided (#836).
/// Registration / unregistration happens outside the request gate,
/// mirroring RTSX's `SlotAction`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CardDetectAction {
    /// A card was inserted and identified; publish it.
    Inserted(SdCard),
    /// A previously published card was removed; unpublish it.
    /// Carries the removed card's identity so a stale removal
    /// cannot unregister a newer card published in the meantime.
    Removed(SdCard),
}

/// Register-access seam for the SDHCI register file.
///
/// All hardware access goes through this trait: production uses
/// [`MmioTransport`] over the BAR0 [`MmioRegion`]; kernel-test
/// fixtures model the register file + card behind the same seam
/// (the `RtsxTransport` pattern from the sibling RTSX driver), so
/// the whole identify → publish conversation runs without silicon.
pub trait SdhciTransport: Send + Sync + core::fmt::Debug {
    /// The core programmed the SD clock to `hz` (0 = unknown).
    /// Front-ends with a write delay tied to the SD clock
    /// (`sdhci_iproc_writel`'s four-clock delay at identification
    /// speed) track it here; plain apertures ignore it.
    fn clock_changed(&self, _hz: u32) {}
    /// Read the 8-bit register at BAR0 `offset`.
    fn read8(&self, offset: u64) -> u8;
    /// Read the 16-bit register at BAR0 `offset`.
    fn read16(&self, offset: u64) -> u16;
    /// Read the 32-bit register at BAR0 `offset`.
    fn read32(&self, offset: u64) -> u32;
    /// Write the 8-bit register at BAR0 `offset`.
    fn write8(&self, offset: u64, value: u8);
    /// Write the 16-bit register at BAR0 `offset`.
    fn write16(&self, offset: u64, value: u16);
    /// Write the 32-bit register at BAR0 `offset`.
    fn write32(&self, offset: u64, value: u32);
}

/// Production [`SdhciTransport`]: the controller's BAR0 MMIO window.
#[derive(Debug)]
struct MmioTransport {
    region: MmioRegion,
}

impl SdhciTransport for MmioTransport {
    fn read8(&self, offset: u64) -> u8 {
        // SAFETY: offsets are the SDHCI register block (§2) inside
        // the BAR0 window `bring_up` mapped; the controller is
        // exclusively owned by this driver.
        unsafe { self.region.read8(offset) }
    }
    fn read16(&self, offset: u64) -> u16 {
        // SAFETY: same as `read8`.
        unsafe { self.region.read16(offset) }
    }
    fn read32(&self, offset: u64) -> u32 {
        // SAFETY: same as `read8`.
        unsafe { self.region.read32(offset) }
    }
    fn write8(&self, offset: u64, value: u8) {
        // SAFETY: same as `read8`.
        unsafe { self.region.write8(offset, value) }
    }
    fn write16(&self, offset: u64, value: u16) {
        // SAFETY: same as `read8`.
        unsafe { self.region.write16(offset, value) }
    }
    fn write32(&self, offset: u64, value: u32) {
        // SAFETY: same as `read8`.
        unsafe { self.region.write32(offset, value) }
    }
}

pub struct Sdhci {
    dma_device: narf_io::DmaDevice,
    io: alloc::sync::Arc<dyn SdhciTransport>,
    pub card: IrqSafeSpinLock<Option<SdCard>>,
    /// Negotiated data-path profile (identification profile until
    /// `negotiate_data_path` runs). Short critical sections only —
    /// never held across a register wait.
    path: IrqSafeSpinLock<DataPath>,
    /// DMA engine admitted at bring-up (bounce buffer + ADMA
    /// table). Locked only for the short prepare/complete phases
    /// of a transfer — never across the completion poll.
    dma: IrqSafeSpinLock<Option<DmaEngine>>,
    /// Identified eMMC card, if the slot holds eMMC rather than SD.
    /// Exactly one of `card` / `emmc` is filled by `bring_up`.
    pub emmc: IrqSafeSpinLock<Option<emmc::EmmcCard>>,
    /// PARTITION_CONFIG access value the card is currently switched
    /// to (0 = user area). Only meaningful when `emmc` is filled;
    /// updated only after a SWITCH verifies via CMD13.
    pub emmc_access: IrqSafeSpinLock<u8>,
    /// Serialises polled SD transfers across callers. Spun on WITHOUT
    /// masking interrupts — see [`crate::req_gate::ReqGate`] for why
    /// this replaces holding `CONTROLLER` across a multi-block PIO
    /// loop (each block issues polled commands with 100 ms–1 s
    /// deadlines; the aggregate hold scales with the block count).
    req_gate: AtomicBool,
    /// `broken-cd` (Pi 4 EMMC2): no card-detect pin, so the slot
    /// counts as populated and identification decides.
    broken_cd: bool,
    /// Where this host's DMA buffers may live (see
    /// [`DmaConstraint`]): PCI unconstrained, DT windowed by its
    /// bus `dma-ranges`, or PIO-only.
    dma_constraint: DmaConstraint,
    /// Status latched by the IRQ handler (DT hosts with a bound
    /// line; inert on the polled PCI path). Shared with the
    /// handler through the DT probe's cookie context.
    irq: alloc::sync::Arc<IrqState>,
    /// The signal enables have been unmasked for a bound IRQ
    /// line, so PM resume must restore them (and suspend must
    /// mask them) rather than leaving the host polled.
    irq_active: AtomicBool,
}

impl core::fmt::Debug for Sdhci {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sdhci")
            .field("probed_card", &self.card.lock().is_some())
            .field("data_path", &*self.path.lock())
            .field("probed_emmc", &self.emmc.lock().is_some())
            .finish_non_exhaustive()
    }
}

impl Sdhci {
    /// Bring up the host controller: software reset, supply 400 kHz
    /// init clock, set 3.3V, and — if a card is present — run the
    /// identification sequence: SD first, eMMC when the card does
    /// not answer APP_CMD (`identify_any`).
    ///
    /// An empty slot is NOT a failure (#836): the controller
    /// installs with no card known, and the card-detect poll task
    /// identifies a card inserted later. Likewise a card that fails
    /// identify at bring-up leaves the slot empty (logged here) for
    /// the poll to retry, instead of bricking the slot. Only
    /// controller failures (BAR map, reset timeout) fail bring-up.
    /// Returns the controller; the identified card, if any, is in
    /// `me.card` (SD) or `me.emmc` (eMMC) — exactly one of the
    /// two slots is filled on success.
    ///
    /// # Safety
    /// Caller owns BAR0 exclusively for the duration of init.
    pub unsafe fn bring_up(
        device: &BusDevice,
        cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<Self, SdhciError> {
        // SAFETY: caller-asserted.
        let mmio = unsafe { map_bar(device, 0) }.map_err(|_| SdhciError::BarMapFailed)?;

        // AMD FCH SDHCI quirk: on Renoir / Phoenix / older FCH parts
        // (1022:7906 / 1022:1611 / 1022:1612 / 1022:14CC / 1022:14E7
        // and friends), SRST_ALL does NOT self-clear from certain
        // sticky DATA-line states. The controller hangs the bring-up
        // path with a ResetTimeout. Linux works around this in
        // `drivers/mmc/host/sdhci-pci-core.c:amd_sdhci_reset` with a
        // full PCI power-state cycle BEFORE the soft reset — we do
        // the same here, scoped to AMD vendor.
        //
        // D3hot is sufficient; D3cold (which Linux uses) would need
        // ACPI _PS3/_PS0 power-resource manipulation that NARF
        // doesn't wire today. D3hot clears the controller's volatile
        // state without dropping the link, and is enough on the AMD
        // FCH parts in practice.
        if device.id.vendor == 0x1022 {
            // Power-cycle errors are non-fatal — fall through to the
            // soft-reset attempt regardless. The user-visible signal
            // is "no PM cap" (CapNotPresent), which can happen on
            // QEMU's emulated SDHCI.
            if let Err(e) = narf_bus::pci::pm_d3hot_cycle(cap, device) {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "  sdhci: AMD pre-reset PM cycle skipped: {:?}",
                    e,
                );
            }
        }

        let dma = narf_bus::dma::configure_masked(device, u64::MAX)
            .map_err(|_| SdhciError::BarMapFailed)?;
        Self::bring_up_transport_for(
            dma,
            alloc::sync::Arc::new(MmioTransport { region: mmio }),
            false,
            DmaConstraint::Unconstrained,
        )
    }

    /// Bring up over an already-mapped register window: the DT
    /// platform probe's entry (`dt`), sharing every step after the
    /// PCI-specific BAR map and AMD pre-reset cycle above.
    pub fn bring_up_transport(
        io: alloc::sync::Arc<dyn SdhciTransport>,
        broken_cd: bool,
        dma_constraint: DmaConstraint,
    ) -> Result<Self, SdhciError> {
        Self::bring_up_transport_for(
            narf_io::DmaDevice::coherent(),
            io,
            broken_cd,
            dma_constraint,
        )
    }

    pub fn bring_up_transport_for(
        dma_device: narf_io::DmaDevice,
        io: alloc::sync::Arc<dyn SdhciTransport>,
        broken_cd: bool,
        dma_constraint: DmaConstraint,
    ) -> Result<Self, SdhciError> {
        let me = Sdhci {
            dma_device,
            io,
            card: IrqSafeSpinLock::new(None),
            path: IrqSafeSpinLock::new(DataPath::identification()),
            dma: IrqSafeSpinLock::new(None),
            emmc: IrqSafeSpinLock::new(None),
            emmc_access: IrqSafeSpinLock::new(0),
            req_gate: AtomicBool::new(false),
            broken_cd,
            dma_constraint,
            irq: alloc::sync::Arc::new(IrqState::new()),
            irq_active: AtomicBool::new(false),
        };

        // 1. Software reset — Reset All (§3.6).
        me.io.write8(REG_SOFT_RESET, SRST_ALL);
        // responsive_spin_until ticks sleep_pumps every ~4096 iters
        // so the FB cursor / serial drain stay alive during the
        // reset. SDHCI 4.20 §3.6 says SRST_ALL self-clears within
        // 100 ms on a healthy controller.
        let done = narf_scheduler::responsive_spin_until(
            || me.io.read8(REG_SOFT_RESET) & SRST_ALL == 0,
            narf_time::Deadline::after_ms(100),
        );
        if !done {
            return Err(SdhciError::ResetTimeout);
        }

        // 2. Power-on at 3.3V.
        me.io.write8(REG_POWER_CONTROL, POWER_3V3 | POWER_ON);

        // 3. Internal clock enable + supply 400 kHz init clock.
        //    `set_clock` derives the divider from the Capabilities
        //    base clock (or the legacy 0x80 divider when the base
        //    is unknown) and always enables the SD clock — the
        //    stable timeout is ignored here exactly as before, so
        //    a slow controller still comes up.
        let _ = me.set_clock(INIT_CLOCK_HZ);

        // 4. Default DTOCV = 0xE (max timeout).
        me.io.write8(REG_TIMEOUT_CTRL, 0x0E);

        // 5. Enable normal + error interrupt status reporting
        //    (the status bits only set when enabled), with the
        //    signal enables masked: bring-up polls, and the DT
        //    probe unmasks signalling only after the IRQ line is
        //    bound (`enable_irq_completion`). Masking explicitly
        //    also quiesces a line firmware left asserted.
        me.restore_interrupt_enables();

        // 6. Card-present check. An empty slot is not a failure:
        //    install the controller with no card known — the
        //    card-detect poll identifies a later insertion (#836).
        //    Power and the init clock stay up across the empty slot
        //    (powering the slot down is #839 PM policy, not detect).
        let pstate = me.io.read32(REG_PRESENT_STATE);
        if me.broken_cd || pstate & PSTATE_CARD_INSERTED != 0 {
            // 7. Run the identification sequence: SD first, eMMC when
            // the card does not answer APP_CMD. A failure here
            // leaves the slot empty for the card-detect poll to
            // retry — a reseat is an insertion, and the poll owns
            // retries from here on.
            //
            // SAFETY: `me.io` is the SDHCI register window set up
            // above and `identify_any` runs here at bring-up under
            // exclusive ownership, satisfying its single-call
            // ownership precondition (it delegates to
            // `identify_sequence`, whose other call sites are
            // resume re-identification, #839, and the voltage-switch
            // recovery path after a power cycle; re-probes go through
            // the request gate instead — see `service_card_slot`),
            // with no transfer in flight.
            match unsafe { me.identify_any() } {
                Ok(()) => {
                    // Negotiate the data path (clock raise, bus
                    // width, DMA) — SD only: the SD ACMD6 / CMD6
                    // switch-function sequence must never run
                    // against an eMMC card (eMMC CMD6 is SWITCH,
                    // a different command with EXT_CSD side
                    // effects). Best-effort by design: any step
                    // that fails leaves the identification profile
                    // in place and the card stays usable.
                    if me.card.lock().is_some() {
                        me.negotiate_data_path();
                    }
                }
                Err(e) => {
                    use core::fmt::Write as _;
                    let _ = writeln!(
                        narf_console::Writer,
                        "  sdhci: identify failed at bring-up: {:?} — slot left empty, card-detect poll will retry",
                        e,
                    );
                }
            }
        }
        Ok(me)
    }

    /// Wait for both CMD_INHIBIT and (when issuing a data-bearing
    /// command) DAT_INHIBIT to clear.
    fn wait_idle(&self, with_data: bool) -> Result<(), SdhciError> {
        let mask = if with_data {
            PSTATE_CMD_INHIBIT | PSTATE_DAT_INHIBIT
        } else {
            PSTATE_CMD_INHIBIT
        };
        // responsive_spin_until keeps cursor/FB/serial alive on a
        // stuck controller. SDHCI 4.20 §3.7: any in-flight command
        // must complete within the data-timeout window programmed
        // in REG_TIMEOUT_CTRL. 1 s is a comfortable upper bound for
        // the longest plausible card response.
        let done = narf_scheduler::responsive_spin_until(
            || self.io.read32(REG_PRESENT_STATE) & mask == 0,
            narf_time::Deadline::after_ms(1_000),
        );
        if done {
            Ok(())
        } else {
            Err(SdhciError::CmdInhibitTimeout)
        }
    }

    /// The IRQ latch shared with the DT probe's handler.
    pub fn irq_state(&self) -> alloc::sync::Arc<IrqState> {
        self.irq.clone()
    }

    /// Unmask interrupt signalling for a bound IRQ line: clear
    /// any stale status (hardware + latch), then write the
    /// signal-enable masks. The caller unmasks the GIC line
    /// after this returns, so the first assertion the handler
    /// sees is a real completion, never bring-up residue.
    pub fn enable_irq_completion(&self) {
        self.irq_active.store(true, Ordering::Release);
        self.clear_status();
        self.io.write16(REG_NORMAL_INT_SIGNAL_EN, NIS_SIGNAL_MASK);
        self.io.write16(REG_ERROR_INT_SIGNAL_EN, EIS_SIGNAL_MASK);
    }

    /// Mask interrupt signalling without forgetting the bound
    /// line (PM suspend / power-off): the handler stays
    /// installed, the source cannot assert, and
    /// [`Self::restore_interrupt_enables`] re-arms it on resume.
    pub fn mask_signal_enables(&self) {
        self.io.write16(REG_NORMAL_INT_SIGNAL_EN, 0);
        self.io.write16(REG_ERROR_INT_SIGNAL_EN, 0);
    }

    /// Status enables on, signal enables per the bound-line
    /// state. Bring-up and PM resume share this so a resumed DT
    /// host returns to IRQ-driven completion instead of silently
    /// staying polled after the reset cleared the registers.
    pub fn restore_interrupt_enables(&self) {
        self.io.write16(REG_NORMAL_INT_EN, 0xFFFF);
        self.io.write16(REG_ERROR_INT_EN, 0xFFFF);
        if self.irq_active.load(Ordering::Acquire) {
            self.io.write16(REG_NORMAL_INT_SIGNAL_EN, NIS_SIGNAL_MASK);
            self.io.write16(REG_ERROR_INT_SIGNAL_EN, EIS_SIGNAL_MASK);
        } else {
            self.mask_signal_enables();
        }
    }

    /// Clear all interrupt status, hardware and latched
    /// (write-1-to-clear, §2.2.18/§2.2.19).
    fn clear_status(&self) {
        self.irq.clear();
        self.io.write16(REG_NORMAL_INT_STS, 0xFFFF);
        self.io.write16(REG_ERROR_INT_STS, 0xFFFF);
    }

    /// Consume the `want` Normal-status bits from wherever they
    /// landed — the handler's latch, the hardware register
    /// (polled path, or a bit the handler has not taken yet), or
    /// both — exactly once. Returns the consumed Normal bits
    /// and, when the error summary was among them, the Error
    /// status that came with it. Bits outside `want` are left
    /// for their own waiter.
    fn take_status(&self, want: u16) -> (u16, u16) {
        let (mut nis, mut eis) = self.irq.take(want);
        let got = self.io.read16(REG_NORMAL_INT_STS) & want;
        if got != 0 {
            self.io.write16(REG_NORMAL_INT_STS, got);
            nis |= got;
            if got & NIS_ERROR != 0 {
                eis |= self.io.read16(REG_ERROR_INT_STS);
                self.io.write16(REG_ERROR_INT_STS, 0xFFFF);
            }
        }
        (nis, eis)
    }

    /// Wait up to `timeout_ms` for any of `want` (Normal-status
    /// bits, normally including [`NIS_ERROR`]) and consume what
    /// arrived. `None` on timeout. The spin observes the latch
    /// and the hardware register alike, so IRQ-driven and
    /// polled hosts share this path; `responsive_spin_until`
    /// keeps the sleep pumps ticking either way.
    fn wait_status(&self, want: u16, timeout_ms: u64) -> Option<(u16, u16)> {
        let done = narf_scheduler::responsive_spin_until(
            || self.irq.contains(want) || self.io.read16(REG_NORMAL_INT_STS) & want != 0,
            narf_time::Deadline::after_ms(timeout_ms),
        );
        done.then(|| self.take_status(want))
    }

    /// Issue a command + poll until cmd-complete.
    /// Returns the 32-bit response (low 32 bits for R1/R3/R6/R7;
    /// for R2, callers read all four response registers via
    /// `read_response_136`). Thin wrapper over [`Self::cmd_inner`]
    /// for commands with no data phase of their own.
    // Wide signature mirrors the SDHCI command/transfer register set
    // (idx, arg, response kind, data flag, transfer mode, block size/count).
    #[allow(clippy::too_many_arguments)]
    fn cmd(
        &self,
        idx: u8,
        arg: u32,
        resp_kind: u16,
        has_data: bool,
        transfer: u16,
        block_size: u16,
        block_cnt: u16,
    ) -> Result<u32, SdhciError> {
        self.cmd_inner(
            idx, arg, resp_kind, has_data, transfer, block_size, block_cnt,
        )
    }

    /// Issue a command + poll until cmd-complete, programming the
    /// block size / count / transfer-mode registers first when the
    /// command carries data. Returns the 32-bit response. The data
    /// phase (PIO drain or DMA completion wait) is the caller's job
    /// — `cmd` is this same function for commands whose data phase
    /// is handled elsewhere, and multi-block transfers call it
    /// directly so they can run their own data phase afterwards.
    // Wide signature mirrors the SDHCI command/transfer register set
    // (idx, arg, response kind, data flag, transfer mode, block size/count).
    #[allow(clippy::too_many_arguments)]
    fn cmd_inner(
        &self,
        idx: u8,
        arg: u32,
        resp_kind: u16,
        has_data: bool,
        transfer: u16,
        block_size: u16,
        block_cnt: u16,
    ) -> Result<u32, SdhciError> {
        self.wait_idle(has_data)?;
        // Clear status bits, hardware and latched, so a stale
        // completion cannot satisfy this command's wait.
        self.clear_status();
        // Program block size / count first when there's data.
        if has_data {
            self.io.write16(REG_BLOCK_SIZE, block_size);
            self.io.write16(REG_BLOCK_COUNT, block_cnt);
            self.io.write16(REG_TRANSFER_MODE, transfer);
        }
        self.io.write32(REG_ARGUMENT, arg);
        self.io
            .write16(REG_COMMAND, make_cmd(idx, resp_kind, has_data));
        // Wait for command-complete (or error), IRQ-latched or
        // polled. 1 s wall-clock budget is comfortably above the
        // longest plausible single-command latency. Data-phase
        // bits (Buffer Ready / Transfer Complete) are not in the
        // want mask, so they survive for the data path.
        let Some((nis, eis)) = self.wait_status(NIS_CMD_COMPLETE | NIS_ERROR, 1_000) else {
            return Err(SdhciError::CmdTimeout);
        };
        if nis & NIS_ERROR != 0 {
            return Err(SdhciError::DeviceError(eis));
        }
        let r0 = self.io.read32(REG_RESPONSE_0);
        Ok(r0)
    }

    /// Read all four 32-bit response slots (R2 / CID / CSD).
    fn read_response_136(&self) -> [u32; 4] {
        let mut r = [0u32; 4];
        for (i, slot) in r.iter_mut().enumerate() {
            // `REG_RESPONSE_0 + i*4` for `i` in 0..4 covers the four
            // contiguous 32-bit response registers (R2 / CID / CSD).
            *slot = self.io.read32(REG_RESPONSE_0 + (i as u64) * 4);
        }
        r
    }

    /// Run the SD identification sequence.
    ///
    /// # Safety
    /// MMIO ownership; called at bring-up (exclusive ownership),
    /// again on resume re-identification (#839), after a power cycle
    /// by the voltage-switch recovery path, and on card re-probe
    /// (callers hold the request gate — see `service_card_slot`),
    /// never concurrently, with no transfer in flight. The init clock
    /// precondition holds at bring-up (the controller is still at the
    /// ≤400 kHz init clock) and in the voltage-switch recovery path
    /// (which restarts the init clock first); a card-detect re-probe
    /// runs at the clock #837's negotiation left behind, so dropping
    /// back to the init clock before re-probe is a follow-up, not
    /// done here.
    unsafe fn identify_sequence(&self) -> Result<SdCard, SdhciError> {
        // CMD0 (GO_IDLE_STATE) — no response.
        let _ = self.cmd(0, 0, RESP_NONE, false, 0, 0, 0)?;

        // CMD8 (SEND_IF_COND) — checks SD spec ≥ 2.0 + voltage.
        // Argument: 0x1AA = (3.3V supplied) | (check pattern 0xAA).
        // R7 response. Cards that don't support it fail with timeout
        // — we treat that as if_cond_match=false.
        let if_cond_match = match self.cmd(8, 0x1AA, RESP_48, false, 0, 0, 0) {
            Ok(r) => (r & 0xFF) == 0xAA,
            Err(_) => false,
        };

        // APP_CMD probe: an eMMC card does not implement APP_CMD, so
        // a timeout here means "not SD" — the caller falls through
        // to the eMMC sequence instead of failing the probe. (This is
        // the SD/MMC discriminator: SD cards answer CMD55, eMMC
        // cards ignore it.)
        if self.cmd(55, 0, RESP_48, false, 0, 0, 0).is_err() {
            return Err(SdhciError::NotSdCard);
        }
        // ACMD41 (SD_SEND_OP_COND): repeat CMD55 + CMD41 until
        // the response's busy bit (bit 31) is set.
        let mut acmd41_arg = 0x4000_0000u32; // HCS=1 (host supports SDHC).
                                             // S18R=1: ask the card whether it accepts a switch to
                                             // 1.8 V signalling (SD Physical Layer Spec §4.2.4.1; Linux
                                             // sets it whenever the host supports a UHS-I mode). Inert
                                             // for cards that do not support the switch — they answer
                                             // S18A=0 and the driver never sends CMD11.
        acmd41_arg |= ACMD41_S18R;
        if if_cond_match {
            acmd41_arg |= 0x0030_0000;
        } // 3.3V window.
        let mut ocr = 0u32;
        for _ in 0..1_000u32 {
            // CMD55 (APP_CMD).
            let _ = self.cmd(55, 0, RESP_48, false, 0, 0, 0)?;
            ocr = self.cmd(41, acmd41_arg, RESP_48, false, 0, 0, 0)?;
            if ocr & 0x8000_0000 != 0 {
                break;
            }
            for _ in 0..10_000 {
                core::hint::spin_loop();
            }
        }
        if ocr & 0x8000_0000 == 0 {
            return Err(SdhciError::CmdTimeout);
        }
        let ccs = ocr & 0x4000_0000 != 0;
        let s18a = ocr & OCR_S18A != 0;

        // CMD2 (ALL_SEND_CID) — 136-bit response.
        let _ = self.cmd(2, 0, RESP_136, false, 0, 0, 0)?;
        let cid = self.read_response_136();

        // CMD3 (SEND_RELATIVE_ADDR) — RCA in R6 high half.
        let r6 = self.cmd(3, 0, RESP_48, false, 0, 0, 0)?;
        let rca = (r6 >> 16) as u16;

        // CMD9 (SEND_CSD) — 136-bit response. Addressed by RCA in Standby state.
        let _ = self.cmd(9, (rca as u32) << 16, RESP_136, false, 0, 0, 0)?;
        let csd_raw = self.read_response_136();
        let csd = crate::sd_proto::Csd::parse_shifted(&csd_raw).unwrap_or_default();
        let capacity_blocks = csd.capacity_bytes / 512;

        // CMD7 (SELECT/DESELECT_CARD) — move card to TRAN state so
        // subsequent CMD17/24 are accepted.
        let _ = self.cmd(7, (rca as u32) << 16, RESP_48_BUSY, false, 0, 0, 0)?;

        // Set block size to 512 (CMD16). SDHC ignores this for block
        // addressing but sending it is harmless.
        let _ = self.cmd(16, 512, RESP_48, false, 0, 0, 0)?;

        Ok(SdCard {
            rca,
            cid,
            if_cond_match,
            ccs,
            s18a,
            capacity_blocks,
        })
    }

    /// Base clock in Hz from the Capabilities register (spec 3.00+:
    /// bits [15:8] × 1 MHz; spec ≤ 2.00: bits [13:8] × 1 MHz).
    /// 0 when the controller reports no base clock.
    fn caps_base_clock_hz(caps: u32, spec_version: u8) -> u32 {
        let mhz = if spec_version >= SPEC_300 {
            (caps & CAPS_CLOCK_BASE_MASK) >> CAPS_CLOCK_BASE_SHIFT
        } else {
            (caps & CAPS_CLOCK_BASE_MASK_V2) >> CAPS_CLOCK_BASE_SHIFT
        };
        mhz * 1_000_000
    }

    /// Program the SD clock to at most `target_hz` from the
    /// Capabilities base clock: stop the SD clock, write the
    /// divider + internal-clock enable, wait up to 150 ms for the
    /// stable bit (SDHCI 4.20 §2.2.14 cap), then enable the SD
    /// clock. Returns the actual programmed rate — 0 when the base
    /// clock is unknown (the legacy 0x80 divider is programmed
    /// instead, targeting ≤ 400 kHz across the typical 25–100 MHz
    /// range). `Err(ClockTimeout)` means the stable bit never
    /// asserted; the SD clock is still enabled at the requested
    /// divider, exactly as the original init code did — callers
    /// that need a confirmed rate treat the error as "rate
    /// unconfirmed" and fall back.
    pub fn set_clock(&self, target_hz: u32) -> Result<u32, SdhciError> {
        // Capabilities + spec version are read-only registers, so
        // they are read fresh here rather than snapshotted.
        let caps = self.io.read32(REG_CAPABILITIES);
        let spec_version = (self.io.read16(REG_HOST_VERSION) & 0xFF) as u8;
        let base_hz = Self::caps_base_clock_hz(caps, spec_version);
        let (div_word, actual) = if base_hz == 0 {
            // No base clock reported: the legacy safe divider
            // (divisor 256) from the original bring-up.
            (clock_control_word(256), 0)
        } else {
            let div = clock_divisor(base_hz, target_hz, spec_version >= SPEC_300);
            (clock_control_word(div), base_hz / div)
        };
        // Full-word write: divider + internal enable, SD clock
        // stopped while the divider changes.
        self.io
            .write16(REG_CLOCK_CONTROL, div_word | CLK_INTERNAL_EN);
        // responsive_spin_until keeps cursor/FB/serial alive while
        // waiting for the internal clock to stabilise.
        let stable = narf_scheduler::responsive_spin_until(
            || self.io.read16(REG_CLOCK_CONTROL) & CLK_INTERNAL_STABLE != 0,
            narf_time::Deadline::after_ms(150),
        );
        let v = self.io.read16(REG_CLOCK_CONTROL);
        self.io.write16(REG_CLOCK_CONTROL, v | CLK_SD_EN);
        // Front-end write-delay tracking: the programmed rate when
        // known, else the identification-speed ceiling the legacy
        // divider targets.
        self.io.clock_changed(if actual != 0 {
            actual
        } else {
            target_hz.min(400_000)
        });
        if stable {
            Ok(actual)
        } else {
            Err(SdhciError::ClockTimeout)
        }
    }

    /// The negotiated data-path profile (identification profile
    /// until `negotiate_data_path` runs).
    pub fn data_path(&self) -> DataPath {
        *self.path.lock()
    }

    /// Issue an application command: CMD55 (APP_CMD, addressed by
    /// RCA) followed by `idx` with `arg`. Returns `idx`'s response.
    fn app_cmd(&self, idx: u8, arg: u32, rca: u16) -> Result<u32, SdhciError> {
        let _ = self.cmd(55, (rca as u32) << 16, RESP_48, false, 0, 0, 0)?;
        self.cmd(idx, arg, RESP_48, false, 0, 0, 0)
    }

    /// Read the card's SCR via ACMD51 (SEND_SCR, 8-byte data block).
    /// The card must already be selected (CMD7 done — ACMD6/51 are
    /// only valid in transfer state).
    fn read_scr(&self) -> Result<Scr, SdhciError> {
        let rca = self.card.lock().ok_or(SdhciError::NoCard)?.rca;
        let _ = self.cmd(55, (rca as u32) << 16, RESP_48, false, 0, 0, 0)?;
        let r = self.cmd(51, 0, RESP_48, true, TM_DATA_DIR_READ, 8, 1)?;
        if (R1Status { raw: r }).has_error() {
            // The value is the R1 status low half, not an EIS code.
            return Err(SdhciError::DeviceError(r as u16));
        }
        let mut bytes = [0u8; 8];
        self.read_data_pio(&mut bytes)?;
        Ok(Scr::parse(&bytes))
    }

    /// Drain a short PIO data block (multiple of 4 bytes) from the
    /// Buffer Data Port after its command completed: wait for
    /// buffer-read-ready, read the words, wait for transfer
    /// complete. Used for the 8-byte SCR (ACMD51).
    fn read_data_pio(&self, out: &mut [u8]) -> Result<(), SdhciError> {
        if out.is_empty() || out.len() % 4 != 0 {
            return Err(SdhciError::BadLength);
        }
        let Some((nis, eis)) = self.wait_status(NIS_BUFFER_READ_READY | NIS_ERROR, 1_000) else {
            return Err(SdhciError::PioStall);
        };
        if nis & NIS_ERROR != 0 {
            return Err(SdhciError::DeviceError(eis));
        }
        for chunk in out.chunks_mut(4) {
            let w = self.io.read32(REG_BUFFER_PORT);
            chunk.copy_from_slice(&w.to_le_bytes()[..chunk.len()]);
        }
        let Some((nis, eis)) = self.wait_status(NIS_TRANSFER_COMPLETE | NIS_ERROR, 1_000) else {
            return Err(SdhciError::PioStall);
        };
        if nis & NIS_ERROR != 0 {
            return Err(SdhciError::DeviceError(eis));
        }
        Ok(())
    }

    /// Spin for `ms` milliseconds while ticking the sleep pumps
    /// (the `responsive_spin_until(|| false, …)` delay pattern the
    /// SDIO stack uses for its microsecond delays).
    fn sleep_ms(ms: u64) {
        let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_ms(ms));
    }

    /// Issue CMD6 (SWITCH_FUNC) and read back the 64-byte switch
    /// status (SD Physical Layer Spec §4.3.10; Linux
    /// `mmc_sd_switch`). `switch` selects mode 1 (install the
    /// function) vs mode 0 (query); `group` is the 0-based function
    /// group (0 = access mode / bus speed), `value` the function.
    /// The card must be selected (CMD7 done).
    fn cmd6_status(&self, switch: bool, group: u8, value: u8) -> Result<SwitchStatus, SdhciError> {
        let arg = cmd6_arg(switch, group, value);
        // Block size 64 + the SDMA boundary field, as Linux
        // programs `SDHCI_MAKE_BLKSZ(7, 64)` for its 64-byte
        // switch/tuning transfers.
        let blksz = ((SDMA_BOUNDARY_ARG & 0x7) << 12) | 64;
        let r = self.cmd(6, arg, RESP_48, true, TM_DATA_DIR_READ, blksz, 1)?;
        if (R1Status { raw: r }).has_error() {
            return Err(SdhciError::DeviceError(r as u16));
        }
        let mut bytes = [0u8; 64];
        self.read_data_pio(&mut bytes)?;
        Ok(SwitchStatus::parse(&bytes))
    }

    /// Power-cycle the card after a failed voltage switch (Linux
    /// failure arm): POWER_ON off, 1 ms, POWER_ON on, preserving
    /// the 3.3 V field. Returns the recovery-required error.
    fn voltage_switch_power_cycle(&self) -> SdhciError {
        // The I/O rail returns to 3.3 V with the card (#1053);
        // best-effort here — the switch already failed.
        let _ = dt::set_vqmmc_uv(3_300_000);
        let pwr = self.io.read8(REG_POWER_CONTROL);
        self.io.write8(REG_POWER_CONTROL, pwr & !POWER_ON);
        Self::sleep_ms(POWER_CYCLE_MS);
        self.io.write8(REG_POWER_CONTROL, pwr | POWER_ON);
        SdhciError::VoltageSwitchFailed
    }

    /// Run the 1.8 V signalling switch on the host side, after
    /// CMD11 was accepted (Linux
    /// `sdhci_do_start_signal_voltage_switch`, 1.8 V arm): stop
    /// the SD clock, check DAT[3:0] == 0, enable 1.8 V signalling
    /// in HOST_CONTROL2, wait 5 ms, restart the SD clock, wait
    /// 1 ms, check DAT[3:0] == 1.
    ///
    /// POWER_CONTROL is deliberately untouched: the card supply
    /// stays 3.3 V (the SD card's operating range is 2.7–3.6 V).
    /// The 1.8 V signalling rail is the controller's own
    /// HOST_CONTROL2-switched rail, plus — where the board
    /// declares a `vqmmc-supply` (#1053) — that regulator, asked
    /// for 1.8 V before the host bit flips so the rail actually
    /// follows; on boards without one (AMD FCH, Pi 4) the switch
    /// is exactly this register dance. On failure the card is
    /// power-cycled by
    /// `voltage_switch_power_cycle` and `VoltageSwitchFailed` is
    /// returned; the caller must re-identify.
    fn switch_signal_voltage(&self) -> Result<(), SdhciError> {
        use core::fmt::Write as _;
        // Stop the SD clock, keeping the divider + internal clock.
        let clk = self.io.read16(REG_CLOCK_CONTROL);
        self.io.write16(REG_CLOCK_CONTROL, clk & !CLK_SD_EN);
        // The card drives DAT[3:0] low after accepting CMD11.
        let pstate = self.io.read32(REG_PRESENT_STATE);
        if (pstate & PSTATE_DAT_LVL_MASK) >> PSTATE_DAT_LVL_SHIFT != 0 {
            let _ = writeln!(
                narf_console::Writer,
                "  sdhci: DAT lines not low after CMD11; power-cycling",
            );
            return Err(self.voltage_switch_power_cycle());
        }
        // Ask the declared I/O rail for 1.8 V first (#1053): a
        // rail that cannot reach it fails the switch before the
        // host bit flips, instead of signalling at a voltage
        // the rail never reached.
        if dt::set_vqmmc_uv(1_800_000).is_err() {
            let _ = writeln!(
                narf_console::Writer,
                "  sdhci: vqmmc-supply refused 1.8 V; power-cycling",
            );
            return Err(self.voltage_switch_power_cycle());
        }
        // Enable 1.8 V signalling.
        let ctrl2 = self.io.read16(REG_HOST_CONTROL_2);
        self.io.write16(REG_HOST_CONTROL_2, ctrl2 | HC2_VDD_180);
        // Wait 5 ms for the rail to settle.
        Self::sleep_ms(VOLTAGE_SWITCH_SETTLE_MS);
        // The enable must have stuck.
        let ctrl2 = self.io.read16(REG_HOST_CONTROL_2);
        if ctrl2 & HC2_VDD_180 == 0 {
            let _ = writeln!(
                narf_console::Writer,
                "  sdhci: 1.8 V signalling enable did not stick; power-cycling",
            );
            return Err(self.voltage_switch_power_cycle());
        }
        // Restart the SD clock and wait 1 ms.
        let clk = self.io.read16(REG_CLOCK_CONTROL);
        self.io.write16(REG_CLOCK_CONTROL, clk | CLK_SD_EN);
        Self::sleep_ms(VOLTAGE_SWITCH_DAT_MS);
        // Completion is checked by DAT[3:0] high (SD Physical
        // Layer Spec §4.2.4.1: any bit may be checked; Linux
        // requires all four).
        let pstate = self.io.read32(REG_PRESENT_STATE);
        if (pstate & PSTATE_DAT_LVL_MASK) == PSTATE_DAT_LVL_MASK {
            return Ok(());
        }
        let _ = writeln!(
            narf_console::Writer,
            "  sdhci: DAT lines not high after 1.8 V switch; power-cycling",
        );
        Err(self.voltage_switch_power_cycle())
    }

    /// Program the HOST_CONTROL2 UHS Mode Select field for `mode`,
    /// preserving the 1.8 V signalling enable and the tuning bits.
    fn set_uhs_host_mode(&self, mode: UhsMode) {
        let ctrl2 = self.io.read16(REG_HOST_CONTROL_2);
        self.io.write16(
            REG_HOST_CONTROL_2,
            (ctrl2 & !HC2_UHS_MASK) | mode.host_control2(),
        );
    }

    /// Execute CMD19 tuning for `mode` (Linux
    /// `sdhci_execute_tuning`): set Execute Tuning in
    /// HOST_CONTROL2, issue CMD19 (64-byte tuning block) until the
    /// host clears Execute Tuning or the 40-iteration / 150 ms
    /// budget is spent, then require the tuned-clock bit. Modes
    /// that do not need tuning return `Ok` immediately. On failure
    /// Execute Tuning + Tuned Clock are cleared (fixed sampling)
    /// and `TuningFailed` is returned.
    fn execute_tuning(&self, mode: UhsMode, caps1: u32) -> Result<(), SdhciError> {
        use core::fmt::Write as _;
        if !mode.needs_tuning(caps1 & CAPS1_TUNING_SDR50 != 0) {
            return Ok(());
        }
        let ctrl2 = self.io.read16(REG_HOST_CONTROL_2);
        self.io.write16(REG_HOST_CONTROL_2, ctrl2 | HC2_EXEC_TUNING);
        let budget = narf_time::Deadline::after_ms(TUNING_BUDGET_MS);
        let mut tuned = false;
        for _ in 0..TUNING_MAX_LOOPS {
            // CMD19: R1 + 64-byte tuning block, PIO, DMA off,
            // multi-block off — the block-size register carries
            // the boundary field as for CMD6.
            let blksz = ((SDMA_BOUNDARY_ARG & 0x7) << 12) | 64;
            let ok = matches!(
                self.cmd(19, 0, RESP_48, true, TM_DATA_DIR_READ, blksz, 1),
                Ok(r) if !(R1Status { raw: r }).has_error()
            );
            if ok {
                let mut block = [0u8; TUNING_BLOCK_LEN];
                if self.read_data_pio(&mut block).is_ok() {
                    let ctrl2 = self.io.read16(REG_HOST_CONTROL_2);
                    if ctrl2 & HC2_EXEC_TUNING == 0 {
                        tuned = ctrl2 & HC2_TUNED_CLK != 0;
                        break;
                    }
                }
            }
            if budget.expired() {
                break;
            }
        }
        if tuned {
            return Ok(());
        }
        // Fall back to fixed sampling: clear both tuning bits.
        let ctrl2 = self.io.read16(REG_HOST_CONTROL_2);
        self.io.write16(
            REG_HOST_CONTROL_2,
            ctrl2 & !(HC2_EXEC_TUNING | HC2_TUNED_CLK),
        );
        let _ = writeln!(
            narf_console::Writer,
            "  sdhci: tuning failed for {:?}; fixed sampling",
            mode,
        );
        Err(SdhciError::TuningFailed)
    }

    /// Negotiate UHS-I after the bus-width step (Linux
    /// `mmc_sd_init_uhs_card` order: bus width, then mode select,
    /// then bus-speed switch, then tuning).
    ///
    /// Returns `Ok` for every outcome except a voltage-switch
    /// failure that needs a power-cycle + re-identification, which
    /// is `Err(VoltageSwitchFailed)` (the card was already
    /// power-cycled by `switch_signal_voltage` /
    /// `voltage_switch_power_cycle`).
    fn negotiate_uhs(
        &self,
        caps: u32,
        caps1: u32,
        spec_version: u8,
        base_hz: u32,
        path: &mut DataPath,
    ) -> Result<(), SdhciError> {
        use core::fmt::Write as _;
        // Gates: v3.00+ host, 1.8 V-capable host, a base clock to
        // raise from, and a card that accepts the switch (S18A).
        // Any gate closed leaves the card at 3.3 V default speed.
        if spec_version < SPEC_300 || caps & CAPS_CAN_VDD_180 == 0 || base_hz == 0 {
            return Ok(());
        }
        let s18a = self.card.lock().map(|c| c.s18a).unwrap_or(false);
        if !s18a {
            return Ok(());
        }
        // 1. CMD11: the card starts the voltage switch on an R1.
        match self.cmd(11, 0, RESP_48, false, 0, 0, 0) {
            Ok(r) if !(R1Status { raw: r }).has_error() => {}
            Ok(_) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  sdhci: CMD11 rejected; staying 3.3 V",
                );
                return Ok(());
            }
            Err(_) => {
                // No response to CMD11: the spec says power-cycle
                // (SD Physical Layer Spec §4.2.4.4).
                let _ = writeln!(
                    narf_console::Writer,
                    "  sdhci: CMD11 timed out; power-cycling",
                );
                return Err(self.voltage_switch_power_cycle());
            }
        }
        // 2. Host-side switch (clock stop, DAT checks, 1.8 V
        // enable, clock restart). Failure already power-cycled.
        self.switch_signal_voltage()?;
        // 3. CMD6 check: which UHS modes does the card offer at
        // 1.8 V? (At 3.3 V the SDR50/SDR104/DDR50 bits read 0 —
        // Linux queries only after the switch for this reason.)
        let support = match self.cmd6_status(false, 0, 0) {
            Ok(status) => status.group1_support(),
            Err(_) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  sdhci: CMD6 query failed; staying SDR12 at 1.8 V",
                );
                path.uhs_mode = Some(UhsMode::Sdr12);
                return Ok(());
            }
        };
        let Some(mode) = select_uhs_mode(support, caps1, base_hz) else {
            // No mode above SDR12 is admissible (SDR12-only card,
            // or the base clock cannot reach SDR25): stay in the
            // post-switch default, SDR12 at 1.8 V.
            path.uhs_mode = Some(UhsMode::Sdr12);
            return Ok(());
        };
        // 4. CMD6 switch to the mode; on rejection fall back to
        // SDR25, then to the SDR12 the switch already left us in.
        let mut settled = mode;
        match self.cmd6_status(true, 0, mode.function()) {
            Ok(status) if status.group1_function() == mode.function() => {}
            _ => match self.cmd6_status(true, 0, UhsMode::Sdr25.function()) {
                Ok(status) if status.group1_function() == UhsMode::Sdr25.function() => {
                    settled = UhsMode::Sdr25;
                }
                _ => {
                    settled = UhsMode::Sdr12;
                }
            },
        }
        // 5. Host side: UHS mode bits, then the mode clock
        // (Linux `sd_set_bus_speed_mode`: switch, timing, clock).
        // A clock that cannot be confirmed leaves the UHS state
        // unproven — power-cycle and re-identify at 3.3 V rather
        // than serve I/O at an unconfirmed rate.
        self.set_uhs_host_mode(settled);
        match self.set_clock(settled.max_clock_hz()) {
            Ok(actual) if actual != 0 => path.clock_hz = actual,
            _ => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  sdhci: UHS clock raise unconfirmed; power-cycling",
                );
                return Err(self.voltage_switch_power_cycle());
            }
        }
        // 6. Tuning where the mode needs it. A tuning failure in
        // SDR50/SDR104 falls back to SDR25 (re-switch + re-clock,
        // confirmed by the status read); DDR50 keeps fixed
        // sampling with a warning, as Linux does. If even the
        // SDR25 re-switch cannot be confirmed, the card is left in
        // an untuned high mode — power-cycle and re-identify at
        // 3.3 V instead of serving I/O on an unproven sampling
        // point.
        if settled.needs_tuning(caps1 & CAPS1_TUNING_SDR50 != 0) {
            match self.execute_tuning(settled, caps1) {
                Ok(()) => {}
                Err(_) if settled == UhsMode::Ddr50 => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  sdhci: DDR50 tuning failed; fixed sampling",
                    );
                }
                Err(_) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  sdhci: tuning failed; falling back to SDR25",
                    );
                    let confirmed = matches!(
                        self.cmd6_status(true, 0, UhsMode::Sdr25.function()),
                        Ok(status) if status.group1_function() == UhsMode::Sdr25.function()
                    );
                    if !confirmed {
                        return Err(self.voltage_switch_power_cycle());
                    }
                    self.set_uhs_host_mode(UhsMode::Sdr25);
                    match self.set_clock(UhsMode::Sdr25.max_clock_hz()) {
                        Ok(actual) if actual != 0 => path.clock_hz = actual,
                        _ => {
                            let _ = writeln!(
                                narf_console::Writer,
                                "  sdhci: SDR25 fallback clock unconfirmed; power-cycling",
                            );
                            return Err(self.voltage_switch_power_cycle());
                        }
                    }
                    settled = UhsMode::Sdr25;
                }
            }
        }
        path.uhs_mode = Some(settled);
        let _ = writeln!(
            narf_console::Writer,
            "  sdhci: UHS-I {:?} at {} kHz",
            settled,
            path.clock_hz / 1000,
        );
        Ok(())
    }

    /// Negotiate the post-identification data path, in the order
    /// Linux's `mmc_sd_init_card` uses: raise the clock, then
    /// read the SCR and widen the bus, then negotiate UHS-I, then
    /// admit DMA. Best-effort throughout — any step that fails
    /// logs and leaves the identification profile for that
    /// dimension in place, so the card stays usable at 400 kHz /
    /// 1-bit / PIO. A voltage-switch failure is the one exception:
    /// it power-cycles the card and re-runs identification +
    /// negotiation without UHS (see `negotiate_data_path_inner`).
    /// Returns the negotiated profile and records it on the
    /// controller.
    pub fn negotiate_data_path(&self) -> DataPath {
        use core::fmt::Write as _;
        let (path, needs_recovery) = self.negotiate_data_path_inner(true);
        if !needs_recovery {
            return path;
        }
        // Recovery: the card was already power-cycled. Bring it
        // back at 3.3 V: clear the 1.8 V signalling enable,
        // restart the init clock, re-identify, and negotiate the
        // data path without UHS.
        let ctrl2 = self.io.read16(REG_HOST_CONTROL_2);
        self.io.write16(REG_HOST_CONTROL_2, ctrl2 & !HC2_VDD_180);
        let _ = self.set_clock(INIT_CLOCK_HZ);
        // SAFETY: same MMIO ownership as the bring-up call; the
        // power cycle returned the card to idle, and this runs
        // exactly once for this failure, never concurrently with
        // another identify or transfer.
        match unsafe { self.identify_sequence() } {
            Ok(card) => {
                *self.card.lock() = Some(card);
                let (path, _) = self.negotiate_data_path_inner(false);
                let _ = writeln!(
                    narf_console::Writer,
                    "  sdhci: recovered at 3.3 V after voltage-switch failure",
                );
                path
            }
            Err(e) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  sdhci: re-identify after voltage-switch failure failed: {:?}",
                    e,
                );
                path
            }
        }
    }

    /// The negotiate steps shared by the first attempt (with UHS)
    /// and the post-failure recovery (without). Returns the profile
    /// plus whether the caller must run the recovery path.
    fn negotiate_data_path_inner(&self, try_uhs: bool) -> (DataPath, bool) {
        use core::fmt::Write as _;
        // Capabilities + spec version are read-only registers.
        let caps = self.io.read32(REG_CAPABILITIES);
        let caps1 = self.io.read32(REG_CAPABILITIES_1);
        let spec_version = (self.io.read16(REG_HOST_VERSION) & 0xFF) as u8;
        let base_hz = Self::caps_base_clock_hz(caps, spec_version);
        let mut path = DataPath::identification();

        // 1. Clock raise to the 25 MHz default-speed maximum.
        if base_hz == 0 {
            let _ = writeln!(
                narf_console::Writer,
                "  sdhci: no base clock in Capabilities; staying at 400 kHz",
            );
        } else {
            match self.set_clock(DATA_CLOCK_HZ) {
                Ok(actual) if actual != 0 => path.clock_hz = actual,
                Ok(_) => {}
                Err(_) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  sdhci: clock raise failed; restoring 400 kHz",
                    );
                    let _ = self.set_clock(INIT_CLOCK_HZ);
                }
            }
        }

        // 2. Bus width: SCR probe, then ACMD6 + host control.
        match self.read_scr() {
            Ok(scr) if scr.supports_4bit() => {
                let rca = self.card.lock().map(|c| c.rca).unwrap_or(0);
                match self.app_cmd(6, 2, rca) {
                    Ok(r) if !(R1Status { raw: r }).has_error() => {
                        let hc = self.io.read8(REG_HOST_CONTROL_1);
                        self.io.write8(REG_HOST_CONTROL_1, hc | HC_4BIT_BUS);
                        path.bus_width = 4;
                    }
                    _ => {
                        let _ = writeln!(
                            narf_console::Writer,
                            "  sdhci: ACMD6 4-bit switch rejected; staying 1-bit",
                        );
                    }
                }
            }
            Ok(_) => {}
            Err(_) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  sdhci: SCR read failed; staying 1-bit",
                );
            }
        }

        // 3. UHS-I: CMD11 voltage switch + CMD6 mode switch +
        // CMD19 tuning. A failure here either leaves the card at
        // 3.3 V (rejection) or needs the recovery path.
        if try_uhs {
            if let Err(e) = self.negotiate_uhs(caps, caps1, spec_version, base_hz, &mut path) {
                debug_assert_eq!(e, SdhciError::VoltageSwitchFailed);
                return (path, true);
            }
        }

        // 4. DMA admission: ADMA preferred, SDMA, else PIO.
        // Guarded by `is_none` so a recovery re-negotiation never
        // admits a second engine over the first.
        if self.dma_constraint != DmaConstraint::PioOnly && self.dma.lock().is_none() {
            if let Some(mode) = select_dma_mode(spec_version, caps) {
                match DmaEngine::new_for(&self.dma_device, mode, self.dma_constraint) {
                    Ok(engine) => {
                        *self.dma.lock() = Some(engine);
                        path.dma_mode = Some(mode);
                    }
                    Err(()) => {
                        // ADMA allocation failure falls back to SDMA
                        // when the caps allow it on a 32-bit host.
                        if mode.is_adma()
                            && caps & CAPS_CAN_DO_SDMA != 0
                            && caps & CAPS_CAN_64BIT == 0
                        {
                            if let Ok(engine) = DmaEngine::new_for(
                                &self.dma_device,
                                DmaMode::Sdma,
                                self.dma_constraint,
                            ) {
                                *self.dma.lock() = Some(engine);
                                path.dma_mode = Some(DmaMode::Sdma);
                            }
                        }
                        if path.dma_mode.is_none() {
                            let _ = writeln!(
                                narf_console::Writer,
                                "  sdhci: DMA buffers unavailable; PIO data path",
                            );
                        }
                    }
                }
            }
        }

        {
            *self.path.lock() = path;
        }
        let _ = writeln!(
            narf_console::Writer,
            "  sdhci: data path {} kHz, {}-bit, {:?}, UHS {:?}",
            path.clock_hz / 1000,
            path.bus_width,
            path.dma_mode,
            path.uhs_mode,
        );
        (path, false)
    }

    /// Set (or clear) the HOST_CONTROL DMA select for a transfer.
    /// PIO transfers clear it — the select is meaningless without
    /// TRNS_DMA, and a stale ADMA select would misdirect the next
    /// DMA transfer's address programming.
    fn set_dma_select(&self, mode: Option<DmaMode>) {
        let hc = self.io.read8(REG_HOST_CONTROL_1);
        let sel = mode.map(|m| m.host_control()).unwrap_or(0);
        self.io
            .write8(REG_HOST_CONTROL_1, (hc & !HC_DMA_MASK) | sel);
    }

    /// Wait for a data transfer to complete after its command
    /// completed. `sdma_next` is `Some` for an SDMA transfer: on a
    /// DMA interrupt (512 KiB boundary) the SDMA address is
    /// reprogrammed to the next boundary and the wait continues
    /// (Linux `sdhci_data_irq` boundary restart).
    fn wait_transfer_complete(&self, mut sdma_next: Option<&mut u64>) -> Result<(), SdhciError> {
        loop {
            let Some((nis, eis)) =
                self.wait_status(NIS_TRANSFER_COMPLETE | NIS_ERROR | NIS_DMA_INTERRUPT, 1_000)
            else {
                return Err(SdhciError::DmaTimeout);
            };
            if nis & NIS_ERROR != 0 {
                if eis & EIS_ADMA_ERROR != 0 {
                    let aerr = self.io.read32(REG_ADMA_ERROR) as u16;
                    return Err(SdhciError::AdmaError(aerr));
                }
                return Err(SdhciError::DeviceError(eis));
            }
            if nis & NIS_TRANSFER_COMPLETE != 0 {
                return Ok(());
            }
            // DMA interrupt only: the SDMA boundary restart.
            // Reborrow each iteration: moving `sdma_next` out
            // here would make the next loop iteration an E0382
            // use of a moved value. The address arithmetic is on
            // the bus address the device sees, so a translated
            // DT window restarts at its own 512 KiB boundaries.
            if let Some(next) = sdma_next.as_deref_mut() {
                *next = (*next & !(SDMA_BOUNDARY_SIZE - 1)) + SDMA_BOUNDARY_SIZE;
                self.io.write32(REG_SDMA_ADDR, *next as u32);
            }
            // Keep waiting for transfer complete.
        }
    }

    /// Wait for the Buffer Data Port to be ready for one PIO block.
    fn wait_buffer_ready(&self, read: bool) -> Result<(), SdhciError> {
        let want = if read {
            NIS_BUFFER_READ_READY
        } else {
            NIS_BUFFER_WRITE_READY
        };
        let Some((nis, eis)) = self.wait_status(want | NIS_ERROR, 1_000) else {
            return Err(SdhciError::PioStall);
        };
        if nis & NIS_ERROR != 0 {
            return Err(SdhciError::DeviceError(eis));
        }
        Ok(())
    }

    /// Reset the CMD + DAT lines after a failed DMA transfer
    /// (best-effort: a stuck reset never fails the transfer that
    /// already failed) and latch the controller to PIO for the
    /// rest of the boot — the Linux ADMA-error fallback.
    fn dma_failed_fallback_pio(&self) {
        self.io.write8(REG_SOFT_RESET, SRST_CMD | SRST_DAT);
        let _ = narf_scheduler::responsive_spin_until(
            || self.io.read8(REG_SOFT_RESET) & (SRST_CMD | SRST_DAT) == 0,
            narf_time::Deadline::after_ms(100),
        );
        *self.dma.lock() = None;
        self.path.lock().dma_mode = None;
        self.set_dma_select(None);
    }

    /// One multi-block PIO chunk (2..=CHUNK_BLOCKS blocks) via
    /// CMD18 (read) or CMD25 (write) with Block Count Enable +
    /// Auto-CMD12.
    fn transfer_pio_chunk(
        &self,
        lba: u32,
        blocks: usize,
        mut io: ChunkIo<'_>,
        ccs: bool,
    ) -> Result<(), SdhciError> {
        let arg = if ccs { lba } else { lba.saturating_mul(512) };
        let read = io.is_read();
        let (idx, tm) = if read {
            (18, TM_DATA_DIR_READ)
        } else {
            (25, 0)
        };
        let tm = tm | TM_BLOCK_COUNT_EN | TM_AUTO_CMD12 | TM_MULTI_BLOCK;
        self.set_dma_select(None);
        let _ = self.cmd_inner(idx, arg, RESP_48, true, tm, 512, blocks as u16)?;
        for b in 0..blocks {
            self.wait_buffer_ready(read)?;
            let off = b * 512;
            match &mut io {
                ChunkIo::Read(out) => {
                    for i in 0..128usize {
                        let w = self.io.read32(REG_BUFFER_PORT);
                        out[off + i * 4..off + i * 4 + 4].copy_from_slice(&w.to_le_bytes());
                    }
                }
                ChunkIo::Write(data) => {
                    for i in 0..128usize {
                        let w = u32::from_le_bytes([
                            data[off + i * 4],
                            data[off + i * 4 + 1],
                            data[off + i * 4 + 2],
                            data[off + i * 4 + 3],
                        ]);
                        self.io.write32(REG_BUFFER_PORT, w);
                    }
                }
            }
        }
        self.wait_transfer_complete(None)
    }

    /// Prepare one DMA chunk: copy write data into the bounce
    /// buffer, sync it for the device, build the ADMA table.
    /// Returns the mode + bounce/table addresses. The engine lock
    /// is held only for this short phase.
    fn dma_prepare_chunk(
        &self,
        len: usize,
        write_data: Option<&[u8]>,
    ) -> Result<(DmaMode, u64, Option<u64>), SdhciError> {
        use core::sync::atomic::{compiler_fence, Ordering};
        let mut guard = self.dma.lock();
        let engine = guard.as_mut().ok_or(SdhciError::BadLength)?;
        let mode = engine.mode();
        if let Some(data) = write_data {
            engine.bounce.as_mut_slice()[..len].copy_from_slice(&data[..len]);
        }
        compiler_fence(Ordering::SeqCst);
        engine.bounce.sync_for_device(
            0,
            len,
            if write_data.is_some() {
                DmaDirection::ToDevice
            } else {
                DmaDirection::FromDevice
            },
        );
        compiler_fence(Ordering::SeqCst);
        let bounce_addr = engine.bounce_addr();
        let table_addr = if mode.is_adma() {
            engine.build_table(len)?;
            // Descriptor stores must be visible before the
            // ADMA-address / COMMAND register writes.
            core::sync::atomic::fence(Ordering::SeqCst);
            engine.table_addr()
        } else {
            None
        };
        Ok((mode, bounce_addr, table_addr))
    }

    /// Complete one DMA chunk: sync the bounce buffer for the CPU
    /// and copy read data out. Short engine-lock phase.
    fn dma_complete_chunk(&self, len: usize, read_out: Option<&mut [u8]>) {
        use core::sync::atomic::{compiler_fence, Ordering};
        let mut guard = self.dma.lock();
        let Some(engine) = guard.as_mut() else {
            return;
        };
        compiler_fence(Ordering::SeqCst);
        engine.bounce.sync_for_cpu(
            0,
            len,
            if read_out.is_some() {
                DmaDirection::FromDevice
            } else {
                DmaDirection::ToDevice
            },
        );
        compiler_fence(Ordering::SeqCst);
        if let Some(out) = read_out {
            out[..len].copy_from_slice(&engine.bounce.as_slice()[..len]);
        }
    }

    /// One multi-block DMA chunk (2..=CHUNK_BLOCKS blocks) via
    /// CMD18/CMD25 with TRNS_DMA. Programs the SDMA address or the
    /// ADMA table address + HOST_CONTROL select before issuing the
    /// command, then waits for transfer complete (restarting SDMA
    /// at 512 KiB boundaries).
    fn transfer_dma_chunk(
        &self,
        lba: u32,
        blocks: usize,
        io: &mut ChunkIo<'_>,
        ccs: bool,
    ) -> Result<(), SdhciError> {
        let arg = if ccs { lba } else { lba.saturating_mul(512) };
        let len = blocks * 512;
        let read = io.is_read();
        let (mode, bounce_addr, table_addr) = self.dma_prepare_chunk(
            len,
            match &io {
                ChunkIo::Read(_) => None,
                ChunkIo::Write(data) => Some(*data),
            },
        )?;
        // Program the DMA address + host select before COMMAND.
        if mode.is_adma() {
            let table = table_addr.ok_or(SdhciError::BadLength)?;
            self.io.write32(REG_ADMA_ADDR, table as u32);
            if mode == DmaMode::Adma64 {
                self.io.write32(REG_ADMA_ADDR_HI, (table >> 32) as u32);
            }
        } else {
            self.io.write32(REG_SDMA_ADDR, bounce_addr as u32);
        }
        self.set_dma_select(Some(mode));
        let (idx, tm) = if read {
            (18, TM_DATA_DIR_READ)
        } else {
            (25, 0)
        };
        let tm = tm | TM_DMA | TM_BLOCK_COUNT_EN | TM_AUTO_CMD12 | TM_MULTI_BLOCK;
        // SDMA boundary value: the controller stops at 512 KiB
        // boundaries (Block Size register field); program it with
        // the block size, as Linux `sdhci_set_block_info` does.
        let blksz = ((SDMA_BOUNDARY_ARG & 0x7) << 12) | 512;
        if let Err(e) = self.cmd_inner(idx, arg, RESP_48, true, tm, blksz, blocks as u16) {
            self.dma_failed_fallback_pio();
            return Err(e);
        }
        let mut sdma_next = bounce_addr;
        let wait = self.wait_transfer_complete(if mode == DmaMode::Sdma {
            Some(&mut sdma_next)
        } else {
            None
        });
        match wait {
            Ok(()) => {
                self.dma_complete_chunk(
                    len,
                    match &mut *io {
                        ChunkIo::Read(out) => Some(out),
                        ChunkIo::Write(_) => None,
                    },
                );
                Ok(())
            }
            Err(e) => {
                self.dma_failed_fallback_pio();
                Err(e)
            }
        }
    }

    /// One multi-block chunk (2..=CHUNK_BLOCKS blocks): DMA when an
    /// engine is admitted, PIO otherwise. A failed DMA chunk resets
    /// the data lines, latches PIO, and retries once via PIO — the
    /// card error underneath (if any) then surfaces from the PIO
    /// attempt instead of the DMA machinery.
    fn transfer_chunk(
        &self,
        lba: u32,
        blocks: usize,
        mut io: ChunkIo<'_>,
        ccs: bool,
    ) -> Result<(), SdhciError> {
        if self.dma.lock().is_some() {
            // Borrow `io` for the DMA attempt so the PIO fallback
            // below can still take it by value (moving it into the
            // DMA call was an E0382 use-after-move).
            match self.transfer_dma_chunk(lba, blocks, &mut io, ccs) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    // DMA failed and latched PIO (or the command
                    // itself failed before any data moved): retry
                    // once via PIO so a DMA-engine fault does not
                    // fail an otherwise servable transfer. A card
                    // error fails identically on the retry.
                    if self.dma.lock().is_some() {
                        return Err(e);
                    }
                    return self.transfer_pio_chunk(lba, blocks, io, ccs);
                }
            }
        }
        self.transfer_pio_chunk(lba, blocks, io, ccs)
    }

    /// Read `out.len() / 512` blocks starting at `lba` (CMD18
    /// multi-block chunks, CMD17 for a trailing single block).
    /// `lba` is the block number for SDHC cards; for SDSC cards
    /// (`ccs=0`) it is pre-multiplied by 512 per chunk, as in
    /// `read_block`.
    pub fn read_blocks(&self, lba: u32, out: &mut [u8]) -> Result<(), SdhciError> {
        if out.is_empty() || out.len() % 512 != 0 {
            return Err(SdhciError::BadLength);
        }
        let n_blocks = out.len() / 512;
        let ccs = self.card.lock().ok_or(SdhciError::NoCard)?.ccs;
        let mut done = 0usize;
        while done < n_blocks {
            let chunk = (n_blocks - done).min(CHUNK_BLOCKS);
            let chunk_lba = lba.checked_add(done as u32).ok_or(SdhciError::BadLength)?;
            let range = done * 512..(done + chunk) * 512;
            if chunk == 1 {
                let mut block = [0u8; 512];
                self.read_block(chunk_lba, &mut block)?;
                out[range].copy_from_slice(&block);
            } else {
                self.transfer_chunk(chunk_lba, chunk, ChunkIo::Read(&mut out[range]), ccs)?;
            }
            done += chunk;
        }
        Ok(())
    }

    /// Write `data.len() / 512` blocks starting at `lba` (CMD25
    /// multi-block chunks, CMD24 for a trailing single block).
    pub fn write_blocks(&self, lba: u32, data: &[u8]) -> Result<(), SdhciError> {
        if data.is_empty() || data.len() % 512 != 0 {
            return Err(SdhciError::BadLength);
        }
        let n_blocks = data.len() / 512;
        let ccs = self.card.lock().ok_or(SdhciError::NoCard)?.ccs;
        let mut done = 0usize;
        while done < n_blocks {
            let chunk = (n_blocks - done).min(CHUNK_BLOCKS);
            let chunk_lba = lba.checked_add(done as u32).ok_or(SdhciError::BadLength)?;
            let range = done * 512..(done + chunk) * 512;
            if chunk == 1 {
                let mut block = [0u8; 512];
                block.copy_from_slice(&data[range.clone()]);
                self.write_block(chunk_lba, &block)?;
            } else {
                self.transfer_chunk(chunk_lba, chunk, ChunkIo::Write(&data[range]), ccs)?;
            }
            done += chunk;
        }
        Ok(())
    }

    /// Run card identification, storing the result in the matching
    /// slot: the SD sequence first; when the card does not answer
    /// APP_CMD (CMD55) it is not an SD card, so reset and run the
    /// eMMC sequence instead (`emmc::identify_emmc_sequence`).
    /// Exactly one of `card` / `emmc` is filled on success.
    ///
    /// # Safety
    /// MMIO ownership; called only once at bring-up (or once per
    /// fixture install in tests).
    pub(crate) unsafe fn identify_any(&self) -> Result<(), SdhciError> {
        // SAFETY: `identify_sequence` requires exclusive MMIO ownership
        // and a single call at bring-up. Both are part of `identify_any`'s
        // own safety contract, upheld by its callers: `bring_up` owns
        // BAR0 exclusively and runs this once, and fixture installs run
        // it once per installed controller.
        match unsafe { self.identify_sequence() } {
            Ok(card) => {
                *self.card.lock() = Some(card);
                Ok(())
            }
            Err(SdhciError::NotSdCard) => {
                // SAFETY: `identify_emmc_sequence` requires the same
                // exclusive-MMIO, single-call contract as the SD
                // sequence above, discharged by `identify_any`'s
                // callers; reaching this arm means the SD probe failed
                // with `NotSdCard`, so the card is not SD and the eMMC
                // sequence is the correct fallback.
                let emmc = unsafe { self.identify_emmc_sequence() }?;
                *self.emmc.lock() = Some(emmc);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Read a single 512-byte block via PIO. `lba` is the block
    /// number for SDHC cards; for SDSC cards (`ccs=0`) it's
    /// pre-multiplied by 512 to produce a byte address.
    pub fn read_block(&self, lba: u32, out: &mut [u8; 512]) -> Result<(), SdhciError> {
        let card = self.card.lock().ok_or(SdhciError::NoCard)?;
        let arg = if card.ccs { lba } else { lba * 512 };
        self.read_pio_block(17, arg, false, out)
    }

    /// Issue a single-block read command (`idx` — CMD17 for a card
    /// block, CMD8 for SEND_EXT_CSD) and drain its 512-byte data
    /// block from the Buffer Data Port. `arg` is the command
    /// argument as the card expects it: a block address for
    /// sector-addressed cards, a byte address otherwise.
    ///
    /// With `multi`, the command is a multi-block command with a
    /// CMD23 pre-defined block count (`idx` — CMD18): the Transfer
    /// Mode selects multi-block + block-count-enable and leaves
    /// Auto-CMD12 off, so the CMD23 count terminates the transfer
    /// and no CMD12 is issued (JESD84-B51 §6.6.7.1). The transfer
    /// itself is still one 512-byte block — this lane only ever
    /// pre-defines a count of 1.
    fn read_pio_block(
        &self,
        idx: u8,
        arg: u32,
        multi: bool,
        out: &mut [u8; 512],
    ) -> Result<(), SdhciError> {
        // Data-direction read.
        let tm = TM_DATA_DIR_READ | multi_block_tm(multi);
        let _ = self.cmd(idx, arg, RESP_48, true, tm, 512, 1)?;

        // Wait for buffer-read-ready, then drain 512 / 4 = 128
        // u32 words from the buffer port. 1 s budget covers the
        // worst plausible read latency.
        let Some((nis, eis)) = self.wait_status(NIS_BUFFER_READ_READY | NIS_ERROR, 1_000) else {
            return Err(SdhciError::PioStall);
        };
        if nis & NIS_ERROR != 0 {
            return Err(SdhciError::DeviceError(eis));
        }
        for i in 0..128usize {
            let w = self.io.read32(REG_BUFFER_PORT);
            let bytes = w.to_le_bytes();
            out[i * 4..i * 4 + 4].copy_from_slice(&bytes);
        }
        // Wait for transfer-complete. 1 s wall-clock budget.
        let Some((nis, eis)) = self.wait_status(NIS_TRANSFER_COMPLETE | NIS_ERROR, 1_000) else {
            return Err(SdhciError::PioStall);
        };
        if nis & NIS_ERROR != 0 {
            return Err(SdhciError::DeviceError(eis));
        }
        Ok(())
    }

    /// Write a single 512-byte block via PIO. Mirror of `read_block`.
    pub fn write_block(&self, lba: u32, data: &[u8; 512]) -> Result<(), SdhciError> {
        let card = self.card.lock().ok_or(SdhciError::NoCard)?;
        let arg = if card.ccs { lba } else { lba * 512 };
        self.write_pio_block(24, arg, false, data)
    }

    /// Issue a single-block write command (`idx`, CMD24) and push
    /// its 512-byte data block through the Buffer Data Port. `arg`
    /// follows the same addressing rule as `read_pio_block`.
    ///
    /// With `multi`, the command is a multi-block command with a
    /// CMD23 pre-defined block count (`idx` — CMD25); see
    /// `read_pio_block` for the Transfer Mode rule.
    fn write_pio_block(
        &self,
        idx: u8,
        arg: u32,
        multi: bool,
        data: &[u8; 512],
    ) -> Result<(), SdhciError> {
        let _ = self.cmd(idx, arg, RESP_48, true, multi_block_tm(multi), 512, 1)?;

        // Wait for buffer-write-ready, push 128 u32 words.
        // 1 s wall-clock budget.
        let Some((nis, eis)) = self.wait_status(NIS_BUFFER_WRITE_READY | NIS_ERROR, 1_000) else {
            return Err(SdhciError::PioStall);
        };
        if nis & NIS_ERROR != 0 {
            return Err(SdhciError::DeviceError(eis));
        }
        for i in 0..128usize {
            let bytes: [u8; 4] = [
                data[i * 4],
                data[i * 4 + 1],
                data[i * 4 + 2],
                data[i * 4 + 3],
            ];
            let w = u32::from_le_bytes(bytes);
            self.io.write32(REG_BUFFER_PORT, w);
        }
        let Some((nis, eis)) = self.wait_status(NIS_TRANSFER_COMPLETE | NIS_ERROR, 1_000) else {
            return Err(SdhciError::PioStall);
        };
        if nis & NIS_ERROR != 0 {
            return Err(SdhciError::DeviceError(eis));
        }
        Ok(())
    }

    // ── Card detect (#836) ───────────────────────────────────────

    /// Present-state card level: inserted AND debounced (Card
    /// State Stable, §2.2.9). The stable bit is the controller's
    /// own debounce — only once it is set has the detect pin
    /// settled, so a bouncing insertion cannot start an identify.
    /// A controller that never sets the stable bit (spec quirk)
    /// would never identify; that is a quirk to handle when real
    /// hardware shows it, as the AMD reset quirk in `bring_up`.
    pub fn card_inserted(&self) -> bool {
        if self.broken_cd {
            return true;
        }
        let pstate = self.io.read32(REG_PRESENT_STATE);
        pstate & (PSTATE_CARD_INSERTED | PSTATE_CARD_STATE_STABLE)
            == (PSTATE_CARD_INSERTED | PSTATE_CARD_STATE_STABLE)
    }

    /// Acknowledge any pending present-change interrupt status
    /// (Card Insertion / Card Removal, §2.2.18, write-1-to-clear)
    /// and return which edges were pending. The edges are a hint
    /// only: `cmd()`'s blanket NIS clear can wipe one before the
    /// poller sees it, so the Present State level — not the edge —
    /// decides the transition in `service_card_slot`.
    fn ack_card_events(&self) -> u16 {
        // Latched (IRQ host) or hardware (polled host) edges.
        self.take_status(NIS_CARD_INSERTION | NIS_CARD_REMOVAL).0
    }

    /// One card-detect service step: reconcile `card` with the
    /// physical slot. On insertion (level says present + stable,
    /// no card known) this re-runs the identification sequence and
    /// returns `Inserted` for the caller to publish; on removal it
    /// quiesces the command/data lines, drops the known card, and
    /// returns `Removed` for the caller to unpublish. A failed
    /// re-identify leaves the slot empty and publishes nothing —
    /// the next poll retries (the RTSX `SlotState::Error`
    /// behaviour).
    ///
    /// Runs under the request gate (via `with_controller`), so no
    /// transfer is in flight while the card state changes, and the
    /// gate is what serialises this against `read_block` /
    /// `write_block` (which see `card == None` and fail `NoCard`
    /// once the card is dropped).
    fn service_card_slot(&self) -> Option<CardDetectAction> {
        // Acknowledge any present-change edges first; the level
        // below is authoritative.
        let _edges = self.ack_card_events();
        if self.emmc.lock().is_some() {
            // Soldered, and no SD card: the sequence below would reset it.
            return None;
        }
        if self.card_inserted() {
            if self.card.lock().is_some() {
                return None;
            }
            // SAFETY: MMIO ownership; called on card re-probe
            // under the request gate, never concurrently — see
            // `identify_sequence`.
            match unsafe { self.identify_sequence() } {
                Ok(card) => {
                    *self.card.lock() = Some(card);
                    Some(CardDetectAction::Inserted(card))
                }
                Err(_) => None,
            }
        } else if let Some(removed) = self.card.lock().take() {
            // Quiesce the lines a torn transfer may have left
            // inhibited; best-effort — the next insertion's
            // identify surfaces a timeout if a line stays stuck.
            // (Linux resets CMD/DAT on the same path.)
            self.io.write8(REG_SOFT_RESET, SRST_CMD | SRST_DAT);
            let _ = narf_scheduler::responsive_spin_until(
                || self.io.read8(REG_SOFT_RESET) & (SRST_CMD | SRST_DAT) == 0,
                narf_time::Deadline::after_ms(100),
            );
            Some(CardDetectAction::Removed(removed))
        } else {
            None
        }
    }
}

// ── Driver-match registration ────────────────────────────────────────

/// Slot for the live host controller produced by `probe`. Held only
/// long enough to read the installed device's address
/// (`probed_sdhci`) — NEVER across a transfer, whose polled SD
/// commands run 100 ms–1 s deadlines per block. See
/// [`crate::req_gate`] for the livelock this prevents.
static CONTROLLER: IrqSafeSpinLock<Option<Sdhci>> = IrqSafeSpinLock::new(None);

/// The probed host controller, WITHOUT holding `CONTROLLER` for the
/// caller's use of it.
///
/// `CONTROLLER` is taken only long enough to read the address of the
/// installed device, then released, so a multi-block PIO loop runs
/// with interrupts enabled.
///
/// # Why the reference stays valid
///
/// The `Option` is written exactly once: [`probe`] returns early when
/// a controller is already installed, and nothing ever stores `None`
/// back. The `Sdhci` therefore is never moved, replaced or dropped
/// after its single install, so a shared reference to it stays valid
/// for the rest of the boot. `smoke_sdhci_device_address_is_stable`
/// pins that invariant, because it is the kind of assumption a later
/// "support hot-unplug" change would silently invalidate. There is no
/// `&mut` path into the slot at all — every `Sdhci` method takes
/// `&self` (card state lives behind its own inner lock).
///
/// Card hotplug (#836) does NOT touch this slot: insertion and
/// removal only toggle `Sdhci::card` behind its own lock, never the
/// `CONTROLLER` cell — the controller stays installed for the life
/// of the boot and this address-stability invariant still holds.
/// The smoke test above pins exactly that.
fn probed_sdhci() -> Option<&'static Sdhci> {
    let ptr: *const Sdhci = {
        let g = CONTROLLER.lock();
        match g.as_ref() {
            Some(d) => d as *const Sdhci,
            None => return None,
        }
    };
    // SAFETY: install-once, never-moved, never-dropped — see above.
    Some(unsafe { &*ptr })
}

/// The installed controller's address, or `None` before probe. Test
/// hook for the install-once invariant `probed_sdhci` relies on.
#[doc(hidden)]
pub fn dbg_device_addr() -> Option<usize> {
    CONTROLLER
        .lock()
        .as_ref()
        .map(|d| d as *const Sdhci as usize)
}

pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    use core::fmt::Write as _;
    // Class match catches all of class 0x08 (system peripheral).
    // Filter to subclass 0x05 (SD host controller) here. A
    // non-SDHCI system peripheral is a decline, not a failure:
    // this driver never engaged the device, so the dispatcher
    // may fall through to another candidate (bus spec §9.3).
    let subclass = ((device.id.class >> 8) & 0xFF) as u8;
    if subclass != SDHCI_PCI_SUBCLASS {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    if CONTROLLER.lock().is_some() {
        return Ok(());
    }
    // Attach the requester before enabling DMA; bring-up negotiates
    // the hardware mask and retains the same default domain.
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
    // SAFETY: caller-authority over BAR0.
    let dev = match unsafe { Sdhci::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(e) => {
            // Surface the specific bring-up failure mode so a real-HW
            // "BadDevice" trace tells us whether it's BAR map / reset
            // timeout / etc. instead of the generic bus log line.
            let _ = writeln!(
                narf_console::Writer,
                "  sdhci: {:04x}:{:04x} bring_up failed: {:?}",
                device.id.vendor,
                device.id.device,
                e,
            );
            return Err(narf_bus::ProbeError::BadDevice);
        }
    };
    *CONTROLLER.lock() = Some(dev);

    let is_emmc = publish_installed();

    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from(if is_emmc { "emmc0" } else { "sd0" }),
        kind: narf_drivers::BoundKind::Block,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Block.default_domain(),
    });
    // #839: join the device_pm suspend/resume fan-out (idempotent
    // on the name, so a re-probe re-registers the same handlers).
    pm::register();
    Ok(())
}

/// Publish whatever `bring_up` identified — an SD card as `sdhci0`
/// or an eMMC as `emmc0` — after the controller is installed.
/// Returns true when an eMMC was published.
///
/// The card identity is copied out of its slot before publishing:
/// publishing runs a partition scan, and the scan performs block
/// I/O through `with_controller`, which re-locks `CONTROLLER` —
/// holding any controller lock across the scan would deadlock on
/// this non-reentrant spinlock. (The old probe code held
/// `CONTROLLER` across `publish_card`; that could only have
/// survived because no card was present at probe time on the
/// machines exercised so far.)
fn publish_installed() -> bool {
    let Some(ctrl) = probed_sdhci() else {
        return false;
    };
    // Copy both out in their own statements: an `if let` scrutinee's
    // guard lives to the end of the whole if/else chain, so matching on
    // `ctrl.card.lock()` held the card lock across `publish_card`, whose
    // partition scan reads through `read_blocks` and takes it again.
    let emmc = ctrl.emmc.lock().as_ref().copied();
    let card = ctrl.card.lock().as_ref().copied();
    if let Some(emmc) = emmc {
        emmc::publish_emmc(&emmc);
        true
    } else if let Some(card) = card {
        publish_card_if_current(card);
        false
    } else {
        false
    }
}

/// Publish an identified card as the `sdhci0` block device and scan
/// it for partitions, registering `sdhci0p<N>` children — the same
/// publication contract MSC / AHCI / NVMe follow (#834). A card
/// whose CSD decoded to zero blocks is never published; a card with
/// no readable partition table (blank card, superfloppy layout)
/// just keeps its bare whole-disk entry, so the scan is
/// best-effort and its error is dropped, exactly as at the other
/// call sites.
fn publish_card(capacity_blocks: u64) {
    if capacity_blocks == 0 {
        return;
    }
    let block_dev = alloc::sync::Arc::new(SdhciBlockDevice { capacity_blocks });
    narf_block::registry::register_block_device("sdhci0", block_dev.clone());
    let _ = narf_block::partition::scan_and_register_partitions(block_dev, "sdhci0");
}

/// Withdraw `sdhci0` and its `sdhci0p<N>` children from the block
/// registry — the removal half of `publish_card`. Children first:
/// they borrow the card's I/O path.
fn unpublish_card() {
    let children: Vec<&'static str> = narf_block::registry::block_devices()
        .iter()
        .filter(|e| e.parent == Some("sdhci0"))
        .map(|e| e.name)
        .collect();
    for child in children {
        narf_block::registry::unregister_block_device(child);
    }
    narf_block::registry::unregister_block_device("sdhci0");
}

/// Serialises block-registry publication/withdrawal of `sdhci0`
/// (#3940). Publishing runs a partition scan whose LBA 0 read takes
/// the request gate, so publication can never hold that gate; this
/// separate gate (spun on without masking interrupts, like
/// [`ReqGate`]) is what orders a publish against a concurrent
/// unpublish — e.g. the card poll observing a removal in the window
/// between a resume dropping the request gate and publishing the
/// card it found. Lock order is publish gate → request gate (the
/// scan's read); nothing takes them in the reverse order.
static PUBLISH_GATE: AtomicBool = AtomicBool::new(false);

/// Identity of the card currently published as `sdhci0`, if any.
/// Touched only under [`PUBLISH_GATE`], and only briefly — never
/// held across the partition scan.
static PUBLISHED_CARD: IrqSafeSpinLock<Option<SdCard>> = IrqSafeSpinLock::new(None);

/// Publish `card` as `sdhci0` (+ partitions) unless it is stale:
/// the controller no longer holds that card identity (removed or
/// swapped after the caller decided to publish), or that identity
/// is already published. A different previously published card is
/// withdrawn first. Must be called WITHOUT the request gate held —
/// the partition scan re-enters `with_controller` (#3940).
fn publish_card_if_current(card: SdCard) {
    let _publish_gate = ReqGate::acquire(&PUBLISH_GATE);
    if let Some(published) = *PUBLISHED_CARD.lock() {
        if pm::card_identity_matches(&published, &card) {
            return;
        }
    }
    let current = probed_sdhci().and_then(|ctrl| *ctrl.card.lock());
    match current {
        Some(current) if pm::card_identity_matches(&current, &card) => {}
        // Stale decision: the binding moved on before we could
        // publish. Whoever owns the current binding publishes it.
        _ => return,
    }
    if PUBLISHED_CARD.lock().is_some() {
        unpublish_card();
    }
    publish_card(card.capacity_blocks);
    *PUBLISHED_CARD.lock() = Some(card);
}

/// Withdraw `sdhci0` (+ partitions) for `card`, unless a different
/// card has been published since — a stale removal must not
/// unregister its successor. A `None` published identity still
/// withdraws: fixture paths publish through bare `publish_card`,
/// and withdrawing an absent registration is a no-op.
fn unpublish_card_if_current(card: SdCard) {
    let _publish_gate = ReqGate::acquire(&PUBLISH_GATE);
    if let Some(published) = *PUBLISHED_CARD.lock() {
        if !pm::card_identity_matches(&published, &card) {
            return;
        }
    }
    unpublish_card();
    *PUBLISHED_CARD.lock() = None;
}

/// Apply the block-registry work a resume deferred past the
/// request-gate drop (#3940). Callers must not hold the gate.
fn apply_resume_action(action: pm::ResumeAction) {
    match action {
        pm::ResumeAction::None => {}
        pm::ResumeAction::Publish(card) => publish_card_if_current(card),
        pm::ResumeAction::Unpublish(card) => unpublish_card_if_current(card),
    }
}

/// Service the global controller's slot once, performing any block
/// registry registration/unregistration the service step produced.
/// Called from the card-poll task; a card already inserted at probe
/// time is identified by `bring_up` instead, so this is purely the
/// post-boot detect path.
pub fn poll_card_slot() {
    // Not I/O (#3940): the poll must neither refresh the idle
    // timer (it runs every 500 ms, which kept the 5 s idle gate
    // from ever firing) nor ungate a runtime-gated controller
    // (that would power-cycle the card on every poll). While
    // gated it simply does not service the slot; the next ungate
    // re-identifies and reconciles.
    let action = with_controller_inner(|ctrl| ctrl.service_card_slot(), false).flatten();
    match action {
        Some(CardDetectAction::Inserted(card)) => publish_card_if_current(card),
        Some(CardDetectAction::Removed(card)) => unpublish_card_if_current(card),
        None => {}
    }
}

/// Spawn the card-detect poll task (Stage::Late; production wiring
/// lives in the storage facade). This driver has no IRQ handler
/// registered, so it polls the Present State card level on a 500 ms
/// cadence instead — the same trade RTSX's `spawn_card_poll_task`
/// makes (Linux learns about insertion from the Card Insertion /
/// Card Removal interrupt status, §2.2.18, which this driver
/// enables and acknowledges but has no handler for).
pub fn spawn_card_poll_task() {
    narf_scheduler::spawn_stackful(async {
        loop {
            poll_card_slot();
            narf_time::sleep_cycles(narf_time::ns_to_cycles(500_000_000)).await;
        }
    });
}

struct SdhciBlockDevice {
    capacity_blocks: u64,
}

impl narf_block::registry::BlockDeviceSync for SdhciBlockDevice {
    // NOTE (#841): flush/capabilities/write_fua are intentionally
    // the trait defaults. This driver binds SD memory cards only,
    // and the SD protocol exposes no host-visible volatile-write-
    // cache flush: a write is durable once the card leaves
    // programming state, so the no-op flush is the write-through
    // treatment, not a vacuous advertisement — and default
    // write_fua (write + flush) is sound for the same reason.
    fn lba_size(&self) -> u32 {
        512
    }

    fn capacity(&self) -> u64 {
        self.capacity_blocks
    }

    /// A card in a slot; soldered eMMC is `EmmcBlockDevice`.
    fn topology(&self) -> narf_block::BlockTopology {
        narf_block::BlockTopology {
            external: true,
            ..Default::default()
        }
    }

    fn read(
        &self,
        lba: u64,
        n_blocks: u16,
        out: &mut [u8],
    ) -> Result<(), narf_block::registry::BlockIoError> {
        if n_blocks == 0 {
            return Ok(());
        }
        let needed = n_blocks as usize * 512;
        if out.len() < needed {
            return Err(narf_block::registry::BlockIoError::BufferTooSmall);
        }
        let max_lba = self.capacity_blocks.saturating_sub(n_blocks as u64);
        if lba > max_lba {
            return Err(narf_block::registry::BlockIoError::OutOfRange);
        }
        // `read_blocks` takes the block LBA and translates the
        // start address once per chunk (block address for SDHC,
        // byte address for SDSC); the card auto-increments within
        // a CMD18, so the whole request is one multi-block call
        // chain, not a command per block.
        let start =
            u32::try_from(lba).map_err(|_| narf_block::registry::BlockIoError::OutOfRange)?;
        with_controller(|ctrl| {
            ctrl.read_blocks(start, &mut out[..needed])
                .map_err(|_| narf_block::registry::BlockIoError::DriverError)?;
            Ok(())
        })
        .unwrap_or(Err(narf_block::registry::BlockIoError::DriverError))
    }

    fn write(
        &self,
        lba: u64,
        n_blocks: u16,
        data: &[u8],
    ) -> Result<(), narf_block::registry::BlockIoError> {
        if n_blocks == 0 {
            return Ok(());
        }
        let needed = n_blocks as usize * 512;
        if data.len() < needed {
            return Err(narf_block::registry::BlockIoError::BufferTooSmall);
        }
        let max_lba = self.capacity_blocks.saturating_sub(n_blocks as u64);
        if lba > max_lba {
            return Err(narf_block::registry::BlockIoError::OutOfRange);
        }

        let start =
            u32::try_from(lba).map_err(|_| narf_block::registry::BlockIoError::OutOfRange)?;
        with_controller(|ctrl| {
            ctrl.write_blocks(start, &data[..needed])
                .map_err(|_| narf_block::registry::BlockIoError::DriverError)?;
            Ok(())
        })
        .unwrap_or(Err(narf_block::registry::BlockIoError::DriverError))
    }
}

pub fn register_pci_driver() {
    // Class-match backstop covers every SDHCI implementation. The
    // probe itself filters to subclass 0x05 (SD host controller)
    // since MatchKind::Class only checks the base class byte.
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "sdhci",
        kind: narf_bus::MatchKind::Class {
            class: SDHCI_PCI_CLASS,
            mask: 0xFF,
        },
        probe,
    });
}

pub fn is_probed() -> bool {
    CONTROLLER.lock().is_some()
}

/// Run `f` against the probed controller, if any.
///
/// Holds the device's request gate — not the `CONTROLLER` spinlock —
/// for the duration of `f`, so a multi-block PIO closure waits out
/// its 100 ms–1 s per-command polls with interrupts enabled while
/// still excluding every other user of the controller. Callers must
/// not re-enter `with_controller` from inside `f` — the gate is not
/// reentrant.
pub fn with_controller<R>(f: impl FnOnce(&Sdhci) -> R) -> Option<R> {
    with_controller_inner(f, true)
}

/// `with_controller` with the caller's I/O-ness made explicit.
/// `is_io` callers (block I/O and friends) ungate a runtime-gated
/// controller and refresh the idle timer; the card-detect poll
/// (`is_io == false`) does neither (#3940) and is refused while
/// gated instead of power-cycling the card to look at the slot.
fn with_controller_inner<R>(f: impl FnOnce(&Sdhci) -> R, is_io: bool) -> Option<R> {
    let ctrl = probed_sdhci()?;
    // #839: a system-suspended controller refuses new I/O; a transfer
    // already past this check holds the request gate the suspend
    // handler waits on, and completes before the suspend proceeds.
    if pm::is_system_suspended() {
        return None;
    }
    let (r, action) = {
        let _gate = ReqGate::acquire(&ctrl.req_gate);
        // #839: re-check under the gate — the idle monitor may have
        // gated the controller after the suspend check; ungate
        // (re-init + re-identify + verify) before touching the
        // hardware, and fail the I/O if the ungate fails.
        let action = if pm::is_runtime_gated() {
            if !is_io {
                return None;
            }
            pm::resume_locked(ctrl).ok()?
        } else {
            pm::ResumeAction::None
        };
        let r = f(ctrl);
        if is_io {
            pm::mark_busy();
        }
        (r, action)
    };
    // #3940: any publish/unpublish the ungate decided happens only
    // now, with the request gate dropped — publishing scans
    // partitions through `with_controller`, which re-acquires it.
    apply_resume_action(action);
    Some(r)
}

/// Test hook: install a controller built on a fixture
/// [`SdhciTransport`], with no card identified yet — the fixture
/// then runs the real `identify_sequence` against its modelled
/// register file. Mirrors the RTSX driver's `__install_for_test`.
#[cfg(any(test, feature = "kernel-test"))]
pub fn __install_for_test(transport: alloc::sync::Arc<dyn SdhciTransport>) {
    *CONTROLLER.lock() = Some(Sdhci {
        dma_device: narf_io::DmaDevice::coherent(),
        io: transport,
        card: IrqSafeSpinLock::new(None),
        path: IrqSafeSpinLock::new(DataPath::identification()),
        dma: IrqSafeSpinLock::new(None),
        emmc: IrqSafeSpinLock::new(None),
        emmc_access: IrqSafeSpinLock::new(0),
        req_gate: AtomicBool::new(false),
        broken_cd: false,
        dma_constraint: DmaConstraint::Unconstrained,
        irq: alloc::sync::Arc::new(IrqState::new()),
        irq_active: AtomicBool::new(false),
    });
}

/// Test hook: drop the installed controller (fixture teardown), so
/// a fixture's controller never leaks into later suites.
#[cfg(any(test, feature = "kernel-test"))]
pub fn __reset_for_test() {
    *CONTROLLER.lock() = None;
    *PUBLISHED_CARD.lock() = None;
}

mod emmc;

/// RPMB authenticated-frame protocol on the eMMC driver.
mod rpmb;

pub use self::rpmb::RpmbError;

#[cfg(any(test, feature = "kernel-test"))]
mod fixture_tests;

/// Device power management: system suspend/resume + runtime idle
/// gating (#839). The logic lives here so the data-path / init
/// regions of this file stay untouched by the PM lane.
pub mod pm;

/// The hosts in the ACPI tables of Intel chips.
pub mod acpi;

/// Devicetree platform probe (`brcm,bcm2711-emmc2` /
/// `brcm,bcm2835-sdhci`, Raspberry Pi SD-card root).
pub mod dt;
