// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/realtek/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Realtek RTL8168 / RTL8111 family driver — PCIe Gigabit Ethernet
//! controller used on a wide swathe of consumer / laptop boards
//! (including the user's AMD Ryzen 7 PRO 8840HS Phoenix laptop).
//!
//! Linux-parity port of `drivers/net/ethernet/realtek/r8169_main.c`
//! for the 8168 family (26 gigabit MAC revision programs from
//! /usr/src/linux, Linux 7.3-rc4): probe/open follow `rtl_init_one`
//! and `rtl8169_up` (OOB hand-over, reset, MAC, DASH, PHY, the full
//! `rtl_hw_start`), the datapath is MSI-X + a NAPI-style pump with
//! asynchronous TX completion, RX follows `rtl_rx`, TX offloads follow
//! `rtl8169_tso_csum_v2` / `rtl8169_features_check`, and PM follows
//! `rtl8169_down` / `rtl8169_up` / `rtl_shutdown`. The register
//! conversations live in `crate::rtl8168::{mac, gphy}`; see
//! drivers/net/specification/spec.md §3.2 for the surface and the
//! remaining LINUX-GAPs. RX VLAN stripping stays OFF (NARF's
//! `Frame::rx_meta` has no VLAN-tag field).
//!
//! ## Reference
//!
//! Realtek "RTL8111B/RTL8168B Integrated Gigabit Ethernet Controller
//! for PCI Express Applications — Registers Datasheet" Rev. 1.0
//! (26 January 2006, Track ID JATR-1076-21). Public document; the
//! "B" revision register layout is the on-wire layout every later
//! 81xx variant inherits as its baseline (newer revisions add bits
//! / capabilities, but offset 0x00..0xEF stays put).
//!
//! Register surface used here (`offset`, `name`, `description`):
//!
//! | offset | name     | description                                |
//! |--------|----------|--------------------------------------------|
//! | 0x00   | IDR0..5  | MAC address (byte-readable, 4-byte writes) |
//! | 0x20   | TNPDS    | TX normal-priority desc base (64-bit)      |
//! | 0x37   | CR       | Command — RST/RE/TE                        |
//! | 0x38   | TPPoll   | TX priority polling — NPQ doorbell         |
//! | 0x3C   | IMR      | Interrupt Mask (16-bit)                    |
//! | 0x3E   | ISR      | Interrupt Status (16-bit, w1c)             |
//! | 0x40   | TCR      | TX config — MXDMA / IFG                    |
//! | 0x44   | RCR      | RX config — accept-mask / MXDMA / RXFTH    |
//! | 0x50   | 9346CR   | Config-register write-lock latch           |
//! | 0x6C   | PHYStatus| PHY status — LinkSts at bit 1              |
//! | 0xDA   | RMS      | RX max packet size (14-bit)                |
//! | 0xE0   | C+CR     | C+ Command — VLAN/csum offload toggles     |
//! | 0xE4   | RDSAR    | RX desc base (64-bit, 256-byte aligned)    |
//! | 0xEC   | MTPS     | Max TX packet size, units of 128 bytes     |
//!
//! Descriptor format (16 bytes each, native-endian; per datasheet
//! §6.1.1 Tables 51 + 55):
//!
//! ```text
//!   word0:  flags (OWN/EOR/FS/LS/...) | frame_length[15:0]
//!   word1:  VLAN tag bits + v2 offload fields (MSS / csum bits /
//!           TCPHO) — see `crate::features` for the layout
//!   word2:  buffer phys addr  low  32 bits
//!   word3:  buffer phys addr  high 32 bits
//! ```
//!
//! Bring-up sequence per §7 "Driver Programming Note": program C+CR
//! first, then CR (TE|RE), then the rest. RST is self-clearing.

use core::sync::atomic::{compiler_fence, AtomicBool, AtomicU64, Ordering};

use alloc::sync::Arc;

use crate::features::RegFile as _;
use narf_clk::Clock;
use narf_ipc::{channel, Consumer, Producer};
use narf_net::iface::STACK_REGISTERS_MC_GROUPS;
use narf_net::{Frame, TxMeta, RX_RING_N, TX_RING_N};
// Driver-runtime abstraction — same import shape works for the
// kernel runtime (`feature = "kernel"`, default) and a future
// userspace runtime (`feature = "userspace"`). See
// `narf-driver-runtime` for the rationale + the cap-mediated
// userspace plumbing roadmap.
use narf_driver_runtime::{
    map_bar, BusDevice, BusDeviceCap, Cap, DmaBuffer, DomainId, Lock as IrqSafeSpinLock,
    MmioRegion, Write,
};

// ── PCI ids ─────────────────────────────────────────────────────────

/// Vendor: Realtek Semiconductor Corp.
pub const RTL_VENDOR: u16 = 0x10EC;
/// RTL8168/RTL8111 — the wired Gigabit family. Ships on most modern
/// Realtek-equipped boards regardless of internal sub-revision; the
/// PCI ID stays fixed across B/C/D/E/F/G/H/I sub-rev cuts.
pub const RTL_DEV_8168: u16 = 0x8168;

// ── Register offsets ────────────────────────────────────────────────

const REG_TNPDS: u64 = 0x20;
const REG_CR: u64 = 0x37;
const REG_TPPOLL: u64 = 0x38;
const REG_IMR: u64 = 0x3C;
const REG_ISR: u64 = 0x3E;
const REG_TCR: u64 = 0x40;
const REG_RCR: u64 = 0x44;
const REG_9346CR: u64 = 0x50;
const REG_PHYSTAT: u64 = 0x6C;
const REG_RMS: u64 = 0xDA;
const REG_RDSAR: u64 = 0xE4;
const REG_MTPS: u64 = 0xEC;

// CR bits.
const CR_TE: u8 = 1 << 2;
const CR_RE: u8 = 1 << 3;
const CR_RST: u8 = 1 << 4;

// TPPoll bits.
const TPPOLL_NPQ: u8 = 1 << 6;

// 9346CR (config-write lock). Bits 7:6 = EEM. 00=normal, 11=config-
// register write-enable.
const EEM_NORMAL: u8 = 0x00;
const EEM_CONFIG_WRITE: u8 = 0xC0;

// RCR bits.
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const RCR_AAP: u32 = 1 << 0; // Accept All (promiscuous)
const RCR_APM: u32 = 1 << 1; // Accept Physical Match
const RCR_AM: u32 = 1 << 2; // Accept Multicast
const RCR_AB: u32 = 1 << 3; // Accept Broadcast
                            // MXDMA[10:8] = 0b111 = unlimited, RXFTH[15:13] = 0b111 = no threshold.
const RCR_MXDMA_UNLIMITED: u32 = 0b111 << 8;
const RCR_RXFTH_NONE: u32 = 0b111 << 13;

// TCR bits. MXDMA[10:8] = 0b111 = unlimited; IFG default = 0b011 at
// bits 25:24 (96 ns at 1 Gbps — IEEE 802.3 minimum).
const TCR_MXDMA_UNLIMITED: u32 = 0b111 << 8;
const TCR_IFG_STD: u32 = 0b11 << 24;

// ISR / IMR bits we actually wire.
const INT_LINKCHG: u16 = 1 << 5;

// PHYStatus bits (same layout as the 8125 family: Linux `enum
// rtl_register_content` — bit 7 TBI_Enable, bit 6 TxFlowCtrl,
// bit 5 RxFlowCtrl, bit 4 _1000bpsF, bit 3 _100bps, bit 2
// _10bps, bit 1 LinkStatus, bit 0 FullDup). On this 1G-ceiling
// part the byte is the exact rate — no multigig rate hides
// behind the 1000M bit, so no PHY read is needed to report it.
pub const PHYSTAT_LINKSTS: u8 = 1 << 1;
pub const PHYSTAT_FULLDUP: u8 = 1 << 0;
const PHYSTAT_10BPS: u8 = 1 << 2;
const PHYSTAT_100BPS: u8 = 1 << 3;
const PHYSTAT_1000BPSF: u8 = 1 << 4;

// TX descriptor flags (word0 high bits).
const TXD_OWN: u32 = 1 << 31;
const TXD_EOR: u32 = 1 << 30;
const TXD_FS: u32 = 1 << 29;
const TXD_LS: u32 = 1 << 28;

// TX offload bits — canonical definitions live in
// `crate::features` (corrected placement: v2 GTSENV/GTTCPHO in
// word0, MSS/csum bits/TCPHO in word1). Re-exported here so
// existing users of these names keep compiling. The previous
// in-tree comments placed the v2 bits in word1, which was wrong
// and would have corrupted the MSS field; see `features.rs`.
/// Historic spelling of [`TD1_IPV4_CS`].
pub use crate::features::TD1_IPV4_CS as TD1_IPv4_CS;
pub use crate::features::{
    TD0_IP_CS, TD0_MSS_SHIFT, TD0_TCP_CS, TD0_UDP_CS, TD1_GTSENV4, TD1_GTSENV6, TD1_IPV4_CS,
    TD1_MSS_SHIFT, TD1_TCP_CS, TD1_UDP_CS, TD_LSO,
};

// RX status bits in word0 returned by hardware after a received
// frame. Source: Linux r8169_main.c; IPFail/UDPFail/TCPFail in
// the RX descriptor. The previous in-tree "OK" bits (RX_IPOK /
// RX_TCPOK / RX_UDPOK, bits 5/6/7) were frame-length bits, not
// protocol bits, and are deleted; decode through
// [`Desc::rx_csum_result`], which uses the PID/fail rule.
pub use crate::features::{
    RX_FAIL_IP as RX_IPFAIL, RX_FAIL_TCP as RX_TCPFAIL, RX_FAIL_UDP as RX_UDPFAIL,
};
pub use crate::features::{RX_PID_TCP, RX_PID_UDP};

/// RX checksum verification result decoded from `Desc.flags_len` on
/// a chip-returned RX descriptor.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RxCsumResult {
    /// Hardware did not compute a checksum for this frame.
    None,
    /// Hardware computed and verified the checksum — no errors.
    Ok,
    /// Hardware detected a checksum error.
    Fail,
}

// RX descriptor flags (word0 high bits).
const RXD_OWN: u32 = 1 << 31;
const RXD_EOR: u32 = 1 << 30;
const RXD_LS: u32 = 1 << 28;
// Frame length lives in word0 bits[13:0] in the *status* layout
// (after the NIC clears OWN). It overlaps the BufferSize field of the
// command layout but is read after the NIC has flipped OWN to 0.

// RX status bits (Linux `enum rtl_register_content` RxStatusDesc,
// r8169_main.c:533-536, and `enum rtl_desc_bit`).
const RXD_FS: u32 = 1 << 29;
const RX_RWT: u32 = 1 << 22;
const RX_RES: u32 = 1 << 21;
const RX_RUNT: u32 = 1 << 20;
const RX_CRC: u32 = 1 << 19;
/// `ETH_FCS_LEN`.
const ETH_FCS_LEN: usize = 4;
/// `ETH_HLEN`: an Ethernet header (two MACs + EtherType).
const ETH_HLEN: usize = 14;

/// Free-running TX ring cursors (Linux `cur_tx` / `dirty_tx`): slot =
/// cursor % RING_LEN; `cur - dirty` frames are in flight.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct TxCursor {
    cur: u32,
    dirty: u32,
}

impl TxCursor {
    fn in_flight(&self) -> usize {
        self.cur.wrapping_sub(self.dirty) as usize
    }
}

/// How one TX frame goes on the wire (see `RtlNic::tx_plan`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct TxPlan {
    /// Descriptor offload words (opts1 extras, opts2).
    words: crate::features::OffloadWords,
    /// Software checksum to finish on the copy: `(kind, transport offset)`.
    sw_csum: Option<(narf_net::L4CsumKind, usize)>,
    /// Zero-pad the frame to this length (0 = none).
    pad_to: usize,
    /// IPv6 TSO header rewrite for the copy (`tcp_v6_gso_csum_prep`,
    /// see [`crate::features::ipv6_tso_csum_prep`]).
    v6_tso_prep: Option<[(usize, u8); 4]>,
}

/// Why `rtl_rx` drops a chip-returned descriptor.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum RxDrop {
    /// `RxRES`: counted in `rx_errors`, plus `rx_length_errors` for
    /// RWT/RUNT and `rx_crc_errors` for CRC.
    Error { length: bool, crc: bool },
    /// Not both FirstFrag and LastFrag.
    Fragment,
    /// Shorter than `ETH_HLEN + ETH_FCS_LEN`: not even an Ethernet
    /// header once the FCS is stripped. Linux `rtl_rx` releases the
    /// descriptor without delivering it; NARF also counts it in
    /// `rx_dropped` so the drop stays visible.
    Runt,
}

/// `rtl_rx`'s drop decision for a status word, in Linux's check order.
fn rx_drop_reason(status: u32) -> Option<RxDrop> {
    if status & RX_RES != 0 {
        return Some(RxDrop::Error {
            length: status & (RX_RWT | RX_RUNT) != 0,
            crc: status & RX_CRC != 0,
        });
    }
    // `pkt_size < ETH_HLEN + ETH_FCS_LEN` is checked before the
    // fragment test, as in `rtl_rx`.
    if ((status & 0x3fff) as usize) < ETH_HLEN + ETH_FCS_LEN {
        return Some(RxDrop::Runt);
    }
    if status & (RXD_FS | RXD_LS) != (RXD_FS | RXD_LS) {
        return Some(RxDrop::Fragment);
    }
    None
}

/// The deliverable length (`pkt_size` minus the FCS) for a status
/// word, or `None` when `rtl_rx` drops it.
fn rx_classify(status: u32) -> Option<usize> {
    match rx_drop_reason(status) {
        Some(_) => None,
        None => Some(((status & 0x3fff) as usize - ETH_FCS_LEN).min(RX_BUF_LEN)),
    }
}

// ── Sizing constants ────────────────────────────────────────────────

/// Descriptor count per ring. Datasheet §2.1 caps each ring at 1024
/// descriptors; 256 is plenty for a Stage-4 driver and lands a full
/// ring (256 * 16 = 4096 bytes) inside one `alloc_coherent` page.
pub const RING_LEN: usize = 256;
const RING_BYTES: usize = RING_LEN * 16;

/// TX watchdog timeout (Linux `dev->watchdog_timeo` is 5 s by
/// default — see the `transmit_irq_async` note; igc's supervisor
/// uses the same 5 s): a TX descriptor posted longer ago than this
/// with OWN still set is a wedged ring, not congestion.
const TX_TIMEOUT_NS: u64 = 5_000_000_000;

/// RX buffer size. Linux sizes every RX buffer on this family to
/// `R8169_RX_BUF_SIZE` (16 KiB − 1) and programs RMS to the
/// buffer bound, independent of MTU; jumbo frames are therefore
/// receivable even while the interface MTU stays 1500 (see the
/// module header on the MTU/offload trade-off).
pub const RX_BUF_LEN: usize = 16383;

/// TX slot buffer size: one slot must hold the largest frame this
/// driver will transmit — the chip's jumbo tagged frame, capped
/// here at 16 KiB (the family buffer bound).
pub const TX_BUF_LEN: usize = 16384;

// MTPS units are 128 bytes; MTPS == 0 is reserved/illegal per
// §2.21. The bring-up value is computed from the chip's jumbo
// frame size (per-version override for VER_31..33), not a fixed
// constant, so no `MTPS_DEFAULT` remains.
// Max RX packet length (RMS register, 14-bit): the buffer bound
// 16383, matching Linux's `rtl_set_rx_max_size`.

/// True when any posted TX descriptor has waited longer than
/// `timeout` cycles with OWN still set — the ring is wedged (igc
/// `Queue::stalled` shape, per-slot so a later post cannot mask
/// an older stuck one). Factored pure so the fixture pins the
/// decision the watchdog uses.
fn tx_stalled(posted_at: &[u64; RING_LEN], now: u64, timeout: u64) -> bool {
    posted_at
        .iter()
        .any(|&posted| posted != 0 && now.saturating_sub(posted) > timeout)
}

/// Clear a slot's post time only if it still holds the stamp this
/// post recorded: a later post to the same slot (after wraparound)
/// must not have its stamp wiped by the earlier post's completion.
fn tx_note_completed(posted_at: &mut [u64; RING_LEN], slot: usize, stamped: u64) {
    if posted_at[slot] == stamped {
        posted_at[slot] = 0;
    }
}

// ── Errors ──────────────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NicError {
    BarMapFailed,
    NoMemory,
    /// Frame outside [1, chip max frame].
    FrameTooLong,
    /// `transmit` couldn't find a free TX descriptor.
    TxRingFull,
    /// `transmit` polled too long for OWN to clear.
    TxTimeout,
    /// `recover` polled too long for CR.RST to self-clear.
    ResetTimeout,
    /// MSI-X table couldn't be brought up.
    MsixSetup,
    /// The device is suspended for system suspend (issue #793):
    /// the datapath gates refuse TX and RX while suspended.
    Suspended,
    /// The requested TX offload cannot be programmed for this
    /// frame (unparseable transport header, SCTP, MSS/offset
    /// overflow, or TSO on a chip that cannot take it).
    UnsupportedOffload,
    /// TxConfig read all-ones at probe: the function does not answer
    /// (Linux `rtl_init_one` fails with `-EIO`, r8169_main.c:5631).
    DeviceGone,
    /// The XID matches no known chip (Linux `rtl_init_one` fails with
    /// `-ENODEV`, r8169_main.c:5646).
    UnknownChip,
    /// A revision-specific MAC program, PCI operation or required MAC patch failed.
    MacConfiguration,
    /// The controller has not finished its asynchronous open yet.
    NotUp,
}

// ── Descriptor in-memory shape ──────────────────────────────────────

#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default)]
pub struct Desc {
    /// Bits [31..14] are flags (OWN/EOR/FS/LS/... in TX; OWN/EOR/... +
    /// frame length in RX status), bits [13..0] are buffer size or
    /// frame length depending on direction.
    pub flags_len: u32,
    pub vlan: u32,
    pub addr_lo: u32,
    pub addr_hi: u32,
}
const _: () = assert!(core::mem::size_of::<Desc>() == 16);

// ── Descriptor offload builders ─────────────────────────────────────

impl Desc {
    /// Build a TX descriptor from pre-computed offload words (see
    /// `crate::features::v1_csum_words` / `v2_tso_words` and kin).
    /// `flags_len` carries OWN | FS | LS | length plus the
    /// word0 offload bits; `vlan` carries the word1 offload bits
    /// (MSS / csum bits / TCPHO / VLAN-insert field).
    pub fn tx_with_offload(
        addr_lo: u32,
        addr_hi: u32,
        len: u16,
        words: crate::features::OffloadWords,
    ) -> Self {
        Desc {
            flags_len: TXD_OWN | TXD_FS | TXD_LS | (len as u32) | words.word0,
            vlan: words.word1,
            addr_lo,
            addr_hi,
        }
    }

    /// Decode the RX checksum result from a chip-returned
    /// descriptor, using the Linux PID/fail rule (see
    /// `crate::features::rx_csum_decode`): a checksum is trusted
    /// only when exactly one protocol-ID bit is set and no fail
    /// bit is set. The previous in-tree decode read bits 5/6/7
    /// as protocol-OK bits; those bits are frame-length bits, so
    /// it misclassified length-dependent frames.
    pub fn rx_csum_result(&self) -> RxCsumResult {
        let decoded = crate::features::rx_csum_decode(self.flags_len);
        if decoded.l4_ok {
            RxCsumResult::Ok
        } else if self.flags_len & (RX_IPFAIL | RX_TCPFAIL | RX_UDPFAIL) != 0 {
            RxCsumResult::Fail
        } else {
            RxCsumResult::None
        }
    }
}

// ── Driver state ────────────────────────────────────────────────────

/// A live RTL8168/RTL8111 Gigabit Ethernet controller. Holds the
/// MMIO mapping, the descriptor rings, and the RX buffer pool.
pub struct RtlNic {
    mmio: MmioRegion,
    /// TX descriptor ring DMA buffer (`RING_LEN * 16` bytes).
    tx_ring: DmaBuffer,
    /// Persistent per-slot TX frame buffers (audit #4 — pre-fix
    /// every tx()/tx_async() did `alloc_coherent(4096)` per
    /// frame and dropped it on return). Pool length matches
    /// RING_LEN so slot index trivially keys into the pool.
    tx_pool: alloc::vec::Vec<DmaBuffer>,
    /// TX ring cursors (Linux `cur_tx` / `dirty_tx`).
    tx_head: IrqSafeSpinLock<TxCursor>,
    /// Cycle counter at which each TX slot was posted (`0` = no
    /// descriptor outstanding). The watchdog treats an aged entry
    /// as a wedged ring. Stamped by `transmit` /
    /// `transmit_irq_async` after the doorbell, cleared when the
    /// slot's OWN bit clears.
    tx_posted_at: IrqSafeSpinLock<[u64; RING_LEN]>,
    /// TX stall recoveries (Linux `tx_timeout_count`): incremented
    /// by the watchdog supervisor when it fires `recover()` on a
    /// ring stalled 5 s, mirroring igc's `tx_timeouts`.
    tx_timeouts: AtomicU64,
    /// Controller resets performed by [`RtlNic::recover`].
    tx_resets: AtomicU64,
    /// `dev->stats.rx_errors` (RxRES descriptors).
    rx_errors: AtomicU64,
    /// `dev->stats.rx_length_errors` (RWT/RUNT, fragmented frames).
    rx_length_errors: AtomicU64,
    /// `dev->stats.rx_crc_errors`.
    rx_crc_errors: AtomicU64,
    /// `dev->stats.rx_dropped` (fragments, runts, allocation failure).
    rx_dropped: AtomicU64,
    /// Set while [`RtlNic::recover`] owns the reset sequence: TX
    /// posts fail fast instead of racing the ring reprogram (a post
    /// landing mid-reset could be zeroed with the stale ring or
    /// never rung).
    recovering: AtomicBool,
    /// TX ring epoch, advanced by [`RtlNic::recover`] on every
    /// recovery. A `transmit` whose OWN poll straddles a reset sees
    /// OWN clear because the reset zeroed the ring — not because
    /// its frame went out. The epoch distinguishes a real
    /// completion from a reset, so that caller reports `TxTimeout`
    /// instead of a success it did not earn.
    tx_epoch: AtomicU64,
    /// RX descriptor ring DMA buffer (`RING_LEN * 16` bytes).
    rx_ring: DmaBuffer,
    /// The tally-counter dump buffer (`tp->counters`, 64 bytes).
    counters: DmaBuffer,
    /// One DMA buffer per RX descriptor. Kept alive for the lifetime
    /// of the driver — descriptor `i` always points at `rx_pool[i]`.
    rx_pool: alloc::vec::Vec<DmaBuffer>,
    /// Driver-side RX consumer cursor.
    rx_head: IrqSafeSpinLock<u32>,
    /// Current station address (`dev->dev_addr`): chosen by
    /// `rtl_init_mac_address` during open, changed by set-mac.
    mac: IrqSafeSpinLock<[u8; 6]>,
    /// Permanent address (`dev->perm_addr`), restored at shutdown.
    perm_mac: IrqSafeSpinLock<[u8; 6]>,
    /// Bus authority kept for the PCI operations Linux performs after
    /// probe (bus master in `rtl8169_up`, ASPM link state). `None` in
    /// the register-model fixtures.
    bus: Option<(Cap<BusDeviceCap, Write>, BusDevice)>,
    /// Probe-time TxConfig (the XID the firmware lookup keys on).
    txcfg: u32,
    /// `tp->cp_cmd`: probe-time `CPlusCmd & CPCMD_MASK` plus the RX
    /// checksum feature (RX VLAN strip stays off; see module docs).
    cp_cmd: u16,
    /// `tp->dash_type`.
    dash_type: crate::rtl8168::mac::DashType,
    /// `tp->dash_enabled`.
    dash_enabled: bool,
    /// `tp->aspm_manageable`: the OS disabled link L1 (or the vendor
    /// flagged ASPM safe), so chip-side ASPM may be enabled.
    aspm_manageable: AtomicBool,
    /// `tp->clk`: the clock that some boards give the chip from outside.
    clk: IrqSafeSpinLock<Option<Clock>>,
    /// The receive filter `rtl_set_rx_mode` programs.
    rx_mode: IrqSafeSpinLock<crate::rtl8168::mac::RxMode>,
    /// Set once the asynchronous open (`rtl8169_up`) has completed.
    up: AtomicBool,
    /// `tp->tc_offset.inited`: the tally counters were reset at open.
    counters_inited: AtomicBool,
    /// `netdev_warn_once` latch for "ASPM disabled on Tx timeout".
    aspm_off_logged: AtomicBool,
    /// Configured pause (`rtl8169_get/set_pauseparam`): autoneg
    /// plus the rx/tx advertisement. Default is the long-standing
    /// Pause | Asym_Pause advertisement (`phy_support_asym_pause`).
    pause: IrqSafeSpinLock<narf_net::nic::Pause>,
    /// Pause advertisement withdrawn for jumbo (`rtl_jumbo_config`
    /// drops Pause / Asym_Pause for good once the MTU goes jumbo,
    /// "Chip doesn't support pause in jumbo mode"). While set the
    /// effective advertisement is no pause whatever `pause` holds;
    /// a later `set_pauseparam` stores but does not re-advertise,
    /// matching Linux never re-adding it on the jumbo path.
    pause_withdrawn: AtomicBool,
    /// The pump channel halves, handed to the pumps when open completes.
    pump_halves: IrqSafeSpinLock<Option<PumpHalves>>,
    /// Weak self-reference, so `&self` callbacks (the TX watchdog) can
    /// spawn the asynchronous reset.
    self_ref: IrqSafeSpinLock<Option<alloc::sync::Weak<RtlNic>>>,
    /// Decoded MAC version (`RTL_GIGA_MAC_VER_*` number) from the
    /// TxConfig XID at bring-up, or `None` when the XID matches
    /// no known table entry (Linux then treats the chip as
    /// csum-v2-capable by default).
    pub mac_version: Option<u32>,
    /// Whether this chip uses the v2 TX offload layout (word0
    /// GTSENV/GTTCPHO, word1 MSS/csum/TCPHO). False for VER_02..06
    /// and VER_10..17; true otherwise, including unknown XIDs.
    pub csum_v2: bool,
    /// Programmed interface MTU, the source of truth for
    /// `Interface::mtu` / `HwNic::mtu` and the offload
    /// advertisement (#1276). Starts at 1500; the
    /// [`RtlMtuControl`] hook is the only writer after
    /// bring-up, and only after validating + programming the
    /// switch — so the stored value always matches hardware.
    mtu: IrqSafeSpinLock<u32>,
    /// Last WoL option set programmed via [`RtlNic::set_wol_opts`].
    wol_opts: IrqSafeSpinLock<crate::features::WolOpts>,
    /// Link state cached by [`RtlNic::refresh_link_state`]. The live
    /// carrier is PHYStatus, sampled by the interrupt pump on LinkChg
    /// and republished into iface metadata (issue #791); the
    /// `Interface` / `HwNic` views read it live.
    pub link_up: bool,
    /// Set by `suspend`, cleared by `resume`: the datapath gates
    /// refuse TX and RX while this is set (issue #793).
    suspended: AtomicBool,
    /// Keeps the receive pump off the device while `suspend`, `resume` and
    /// the like reprogram it, on whatever CPUs the two run.
    poll_gate: narf_net::napi::PollGate,
    /// IDT vector wired to MSI-X entry 0, when MSI-X is enabled.
    irq_vector: IrqSafeSpinLock<Option<u8>>,
    /// Live MSI-X table — kept alive so the device's MSI-X enable
    /// stays sticky.
    msix: IrqSafeSpinLock<Option<narf_bus::MsixTable>>,
    /// Live MSI configuration when MSI-X was unavailable.
    msi: IrqSafeSpinLock<Option<narf_bus::msi::MsiConfig>>,
    /// PCI address of the function this instance drives. Probe
    /// refuses a second bind of the same address (issue #795): two
    /// `RtlNic`s for one chip would drive one set of rings.
    pub addr: narf_bus::BusAddr,
    /// Interface name `publish_netdev_with_context` assigned this
    /// instance (`eth%d`). Per-instance (i40e/igc pattern): the old
    /// module-level `R8169_IFNAME` static could only name one NIC.
    ifname: crate::publish::IfName,

    // IPC integration
    pub rx_ipc_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    pub tx_ipc_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
}

// SAFETY: `RtlNic` is only `!Send` because of the raw MMIO/DMA pointers it
// wraps (`MmioRegion`, `DmaBuffer`). Those regions are owned exclusively by
// this instance and remain valid for its whole lifetime, so the owning value
// may be moved to and accessed from another CPU without aliasing them.
unsafe impl Send for RtlNic {}
// SAFETY: every field mutated after bring-up (TX/RX cursors, IPC rings) is
// guarded by an `IrqSafeSpinLock`; the post-init read-only fields (`mmio`,
// `mac`, the descriptor rings/pools) are not written through `&self`, so
// concurrent `&RtlNic` access from multiple CPUs/IRQ contexts is data-race free.
unsafe impl Sync for RtlNic {}

impl core::fmt::Debug for RtlNic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RtlNic")
            .field("mac", &*self.mac.lock())
            .field("link_up", &self.link_up)
            .field("irq_vector", &self.irq_vector())
            .finish_non_exhaustive()
    }
}

impl RtlNic {
    /// Probe half of Linux's `rtl_init_one` (r8169_main.c:5595), up to
    /// but not including `rtl_hw_initialize`: map BAR2, refuse a dead
    /// function (TxConfig all-ones, `-EIO`) or an unknown XID
    /// (`-ENODEV`), apply Linux's ASPM L1 policy, detect DASH, capture
    /// `cp_cmd`, `rtl_init_rxcfg`, mask + ack interrupts, and allocate
    /// the rings. Bus mastering stays off (Linux enables it only in
    /// `rtl8169_up`, after the chip reset — commit bb41c13c05c2); the
    /// rest of probe and `rtl8169_up` run asynchronously in
    /// [`RtlNic::open`], because `rtl8168ep_stop_cmac` may wait seconds.
    ///
    /// # Safety
    /// Caller owns the device's BAR + cfg windows exclusively for
    /// the duration of init.
    pub unsafe fn bring_up(
        device: &BusDevice,
        cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<Arc<Self>, NicError> {
        use crate::rtl8168::mac;
        let dma =
            narf_bus::dma::configure_masked(device, u64::MAX).map_err(|_| NicError::NoMemory)?;
        // RTL8168 lays its operational registers in BAR2 (MMIO);
        // BAR0 is the legacy I/O alias. We always take the MMIO BAR.
        // SAFETY: caller-asserted exclusive ownership.
        let mmio = unsafe { map_bar(device, 2) }.map_err(|_| NicError::BarMapFailed)?;
        // SAFETY: identity-mapped MMIO, exclusively owned.
        let txcfg = unsafe { mmio.read32(REG_TCR) };
        if txcfg == u32::MAX {
            return Err(NicError::DeviceGone);
        }
        let ver = crate::features::mac_version_from_xid(txcfg).ok_or(NicError::UnknownChip)?;
        if !mac::hw_config_ported(ver) {
            return Err(NicError::UnknownChip);
        }
        let mac_version = Some(ver);
        let csum_v2 = crate::features::supports_csum_v2(mac_version);
        let mut regs = crate::features::MmioRegs(&mmio);
        // "Disable ASPM L1 as that cause random device stop working
        // problems as well as full system hangs" unless the vendor
        // flagged it safe (r8169_main.c:5666-5673). NARF clears L1 in
        // the function's own Link Control; `aspm_manageable` follows
        // the outcome, as Linux's follows `pci_disable_link_state`.
        // SAFETY: as above.
        let aspm_manageable = if unsafe { mac::aspm_is_safe(&mut regs, ver) } {
            true
        } else {
            narf_bus::pci_express::clear_and_set_link_control(cap, device, LNKCTL_ASPM_L1, 0)
                .is_ok()
        };
        let dash_type = mac::dash_type(ver);
        // SAFETY: as above.
        let dash_enabled = unsafe { mac::dash_enabled(&mut regs, ver, dash_type) };
        // `tp->cp_cmd = RTL_R16(tp, CPlusCmd) & CPCMD_MASK`, then
        // `rtl8169_set_features` adds RxChkSum (RX VLAN stays off).
        // SAFETY: as above.
        let cp_cmd = crate::features::cplus_cmd(
            unsafe { mmio.read16(crate::features::REG_CPLUSCR) },
            false,
            true,
        );
        // SAFETY: as above.
        unsafe {
            mac::init_rxcfg(&mut regs, ver);
            mac::irq_mask_and_ack(&mut regs);
        }

        // Rings + buffer pools. `alloc_coherent` returns zeroed
        // pages: every descriptor starts host-owned.
        let tx_ring = dma
            .alloc_coherent(RING_BYTES, DomainId::DRIVER_0)
            .map_err(|_| NicError::NoMemory)?;
        let rx_ring = dma
            .alloc_coherent(RING_BYTES, DomainId::DRIVER_0)
            .map_err(|_| NicError::NoMemory)?;
        let mut rx_pool: alloc::vec::Vec<DmaBuffer> = alloc::vec::Vec::with_capacity(RING_LEN);
        for _ in 0..RING_LEN {
            rx_pool.push(
                dma.alloc_coherent(RX_BUF_LEN, DomainId::DRIVER_0)
                    .map_err(|_| NicError::NoMemory)?,
            );
        }
        let mut tx_pool: alloc::vec::Vec<DmaBuffer> = alloc::vec::Vec::with_capacity(RING_LEN);
        for _ in 0..RING_LEN {
            tx_pool.push(
                dma.alloc_coherent(TX_BUF_LEN, DomainId::DRIVER_0)
                    .map_err(|_| NicError::NoMemory)?,
            );
        }

        let counters = dma
            .alloc_coherent(64, DomainId::DRIVER_0)
            .map_err(|_| NicError::NoMemory)?;
        let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
        let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();

        let rtl = Arc::new(Self {
            counters,
            mmio,
            tx_ring,
            tx_pool,
            tx_head: IrqSafeSpinLock::new(TxCursor::default()),
            tx_posted_at: IrqSafeSpinLock::new([0; RING_LEN]),
            tx_timeouts: AtomicU64::new(0),
            tx_resets: AtomicU64::new(0),
            rx_errors: AtomicU64::new(0),
            rx_length_errors: AtomicU64::new(0),
            rx_crc_errors: AtomicU64::new(0),
            rx_dropped: AtomicU64::new(0),
            recovering: AtomicBool::new(false),
            tx_epoch: AtomicU64::new(0),
            rx_ring,
            rx_pool,
            rx_head: IrqSafeSpinLock::new(0),
            mac: IrqSafeSpinLock::new([0; 6]),
            perm_mac: IrqSafeSpinLock::new([0; 6]),
            bus: Some((*cap, *device)),
            txcfg,
            cp_cmd,
            dash_type,
            dash_enabled,
            aspm_manageable: AtomicBool::new(aspm_manageable),
            clk: IrqSafeSpinLock::new(None),
            rx_mode: IrqSafeSpinLock::new(default_rx_mode(ver)),
            up: AtomicBool::new(false),
            counters_inited: AtomicBool::new(false),
            aspm_off_logged: AtomicBool::new(false),
            pause: IrqSafeSpinLock::new(narf_net::nic::Pause {
                autoneg: true,
                rx: true,
                tx: true,
            }),
            pause_withdrawn: AtomicBool::new(false),
            pump_halves: IrqSafeSpinLock::new(Some((rx_prod, tx_cons))),
            self_ref: IrqSafeSpinLock::new(None),
            mac_version,
            csum_v2,
            mtu: IrqSafeSpinLock::new(1500),
            wol_opts: IrqSafeSpinLock::new(crate::features::WolOpts::NONE),
            link_up: false,
            suspended: AtomicBool::new(false),
            poll_gate: narf_net::napi::PollGate::new(),
            irq_vector: IrqSafeSpinLock::new(None),
            msix: IrqSafeSpinLock::new(None),
            msi: IrqSafeSpinLock::new(None),
            addr: device.addr,
            ifname: crate::publish::IfName::new(),
            rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
            tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
        });
        *rtl.self_ref.lock() = Some(Arc::downgrade(&rtl));
        Ok(rtl)
    }

    /// The MAC version, known after [`RtlNic::bring_up`]; the DMA-ring
    /// fixtures use VER_17 and the register models cover all 26 revisions.
    fn ver(&self) -> u32 {
        self.mac_version.unwrap_or(0)
    }

    /// The current station address.
    pub fn mac(&self) -> [u8; 6] {
        *self.mac.lock()
    }

    /// The address the chip shows at probe, before the reset of
    /// [`RtlNic::open`]; all zeros when it shows no valid one. Only the
    /// choice of the interface name (`ifname=`) goes by it.
    fn probed_mac(&self) -> [u8; 6] {
        let mut regs = crate::features::MmioRegs(&self.mmio);
        // SAFETY: probe owns BAR2 exclusively; the open has not started.
        let (addr, _) =
            unsafe { crate::rtl8168::mac::init_mac_address(&mut regs, self.ver(), || [0; 6]) };
        addr
    }

    /// Whether the asynchronous open has completed.
    pub fn is_up(&self) -> bool {
        self.up.load(Ordering::Acquire)
    }

    /// The rest of Linux's probe after `rtl_init_rxcfg` /
    /// `rtl8169_irq_mask_and_ack` (r8169_main.c:5703-5810) followed by
    /// `rtl8169_up` (:5022): `rtl_hw_initialize` (OOB hand-over),
    /// `rtl_hw_reset`, `rtl_init_mac_address`, the feature write,
    /// `rtl_set_d3_pll_down`, `rtl8168_driver_start`; then
    /// `rtl8168_driver_start` again, bus master on, the PHY program,
    /// and `rtl_reset_work` (cleanup + RX re-arm + `rtl_hw_start`).
    /// Errors leave the device unpublished.
    pub async fn open(&self) -> Result<(), NicError> {
        use crate::rtl8168::mac;
        let ver = self.ver();
        let mut regs = crate::features::MmioRegs(&self.mmio);
        // SAFETY: this controller owns BAR2 exclusively; the open
        // future is the only accessor until `up` is published.
        unsafe { mac::hw_initialize(&mut regs, ver, mac::STOP_CMAC_POLL) }.await;
        // SAFETY: as above.
        if !unsafe { mac::hw_reset(&mut regs) } {
            // Linux logs and carries on (`rtl_loop_wait` only warns).
            log_line(format_args!(
                "  r8169: chip reset did not self-clear at probe"
            ));
        }
        // SAFETY: as above.
        let (addr, random) = unsafe {
            mac::init_mac_address(&mut regs, ver, || {
                mac::random_ether_addr(narf_time::now_cycles())
            })
        };
        if random {
            log_line(format_args!(
                "  r8169: can't read MAC address, setting random one"
            ));
        }
        // SAFETY: as above.
        unsafe { mac::rar_set(&mut regs, ver, addr) };
        *self.mac.lock() = addr;
        *self.perm_mac.lock() = addr;
        // SAFETY: as above.
        unsafe {
            // rtl8169_set_features: C+ command with RxChkSum.
            regs.write16(crate::features::REG_CPLUSCR, self.cp_cmd);
            mac::pci_commit(&regs);
            // rtl_set_d3_pll_down(tp, true) with DASH disabled, (false)
            // with it enabled (r8169_main.c:5763-5768).
            mac::set_d3_pll_down(&mut regs, ver, !self.dash_enabled);
            // Probe tail: rtl8168_driver_start (r8169_main.c:5810).
            mac::driver_start(&mut regs, ver, self.dash_type, self.dash_enabled);
        }
        // rtl_open: request_irq. Before the reset so rtl_hw_start
        // programs the interrupt mask.
        if let Err(e) = self.alloc_irq() {
            log_line(format_args!(
                "  r8169: MSI-X unavailable ({:?}); polling",
                e
            ));
        }
        self.up_path().await
    }

    /// `rtl8169_up` (r8169_main.c:5022): `rtl8168_driver_start`, bus
    /// master on, PHY power-up + table + soft reset, `rtl_reset_work`,
    /// `phy_start`. Shared by open and resume.
    async fn up_path(&self) -> Result<(), NicError> {
        let ver = self.ver();
        let mut regs = crate::features::MmioRegs(&self.mmio);
        // SAFETY: this controller owns BAR2; the datapath is down.
        unsafe {
            crate::rtl8168::mac::driver_start(&mut regs, ver, self.dash_type, self.dash_enabled)
        };
        // rtl8169_up: pci_set_master — only now, after the reset.
        if let Some((cap, device)) = &self.bus {
            narf_bus::pci::set_command(
                cap,
                device,
                narf_bus::pci::cmd::MEM_SPACE
                    | narf_bus::pci::cmd::BUS_MASTER
                    | narf_bus::pci::cmd::INTX_DISABLE,
            )
            .map_err(|_| NicError::DeviceGone)?;
        }
        // phy_init_hw is a no-op for the rtlgen PHY (no soft_reset /
        // config_init op); phy_resume powers it up (BMCR.PDOWN clear +
        // rtlgen_resume's 20 ms). Linux's probe and close leave the PHY
        // suspended, so a warm reboot can hand it over powered down.
        let gphy = ver >= 40;
        if gphy {
            // SAFETY: as above.
            if let Err(e) = unsafe { crate::rtl8168::gphy::resume(&mut regs) }.await {
                log_line(format_args!("  r8169: PHY resume failed: {:?}", e));
            }
        }
        // rtl8169_init_phy: the per-revision PHY table. A failed step is
        // logged, not fatal (the registers it reached stay programmed).
        if let Err(e) = crate::rtl8168::configure_phy_8168(&self.mmio, self.mac_version, self.txcfg)
        {
            log_line(format_args!(
                "  r8169: PHY table aborted: {:?}; continuing",
                e
            ));
        }
        if gphy {
            // ... then genphy_soft_reset so the table takes effect.
            // SAFETY: as above.
            if let Err(e) = unsafe { crate::rtl8168::gphy::soft_reset(&mut regs) }.await {
                log_line(format_args!("  r8169: PHY soft reset failed: {:?}", e));
            }
        }
        self.reset_work().await?;
        // rtl8169_init_counter_offsets: VER_19+ reset the tally counters
        // at first open.
        if ver >= 19 && !self.counters_inited.swap(true, Ordering::AcqRel) {
            // SAFETY: as above; `counters` is a coherent 64-byte buffer.
            let _ = unsafe {
                crate::rtl8168::mac::do_counters(
                    &mut regs,
                    self.counters.dma_addr().raw(),
                    crate::rtl8168::mac::COUNTER_RESET,
                )
            };
        }
        // phy_start: autoneg with phylib's advertisement.
        if gphy {
            self.config_aneg();
        }
        self.up.store(true, Ordering::Release);
        Ok(())
    }

    /// The pause actually advertised: the configured policy, or
    /// no pause once jumbo withdrew it.
    fn effective_pause(&self) -> narf_net::nic::Pause {
        let pause = *self.pause.lock();
        if self.pause_withdrawn.load(Ordering::Acquire) {
            narf_net::nic::Pause {
                autoneg: pause.autoneg,
                rx: false,
                tx: false,
            }
        } else {
            pause
        }
    }

    /// `rtl8169_set_pauseparam`: store the policy and restart
    /// autoneg with the new advertisement when the PHY window is
    /// reachable (`config_aneg` gates VER_40+; pre-VER_40 keeps
    /// the firmware advertisement, the existing LINUX-GAP there).
    /// Forced (non-autoneg) pause has no phylib path on this
    /// driver: autoneg off is accepted only to disable pause.
    fn set_pause(&self, pause: narf_net::nic::Pause) -> Result<(), i32> {
        if !pause.autoneg && (pause.rx || pause.tx) {
            return Err(22);
        }
        *self.pause.lock() = pause;
        if self.is_up() {
            self.config_aneg();
        }
        Ok(())
    }

    /// `phy_start_aneg` for this chip's PHY (VER_40+, OCP window):
    /// EEE per `rtl_supports_eee`, pause unless withdrawn for jumbo.
    /// LINUX-GAP: pre-VER_40 PHYs (PHYAR / 8168dp windows) keep the
    /// advertisement firmware left, as before.
    fn config_aneg(&self) {
        if self.ver() < 40 {
            return;
        }
        let eee = crate::features::eee_supported(self.ver());
        let pause = self.effective_pause();
        let mut regs = crate::features::MmioRegs(&self.mmio);
        // SAFETY: this controller owns BAR2; PHY access is serialised
        // by its callers (open, MTU change, resume).
        if let Err(e) = unsafe { crate::rtl8168::gphy::config_aneg(&mut regs, eee, pause) } {
            log_line(format_args!("  r8169: PHY autoneg setup failed: {:?}", e));
        }
    }

    /// The `rtl_hw_start` configuration for the current software state.
    fn hw_start_cfg(&self) -> crate::rtl8168::mac::HwStart {
        crate::rtl8168::mac::HwStart {
            ver: self.ver(),
            func: self.bus.as_ref().map(|(_, d)| pci_function(d)).unwrap_or(0),
            cp_cmd: self.cp_cmd,
            aspm_manageable: self.aspm_manageable.load(Ordering::Acquire),
            mtu: *self.mtu.lock(),
            tx_ring: self.tx_ring.dma_addr().raw(),
            rx_ring: self.rx_ring.dma_addr().raw(),
            rx_mode: *self.rx_mode.lock(),
            irq_mask: if self.irq_vector().is_some() {
                IRQ_MASK
            } else {
                0
            },
            cmac_window: crate::rtl8168::mac::STOP_CMAC_POLL,
        }
    }

    /// Re-arm every RX descriptor (`rtl8169_mark_to_asic` over the
    /// ring, as `rtl_reset_work` does): OWN | buffer size, RingEnd on
    /// the last slot, buffer address from the pool.
    fn prime_rx_ring(&self) {
        let rx_ring_phys = self.rx_ring.dma_addr().raw();
        for (i, buf) in self.rx_pool.iter().enumerate().take(RING_LEN) {
            let buf_phys = buf.dma_addr().raw();
            let mut flags = RXD_OWN | (RX_BUF_LEN as u32 & 0x3FFF);
            if i == RING_LEN - 1 {
                flags |= RXD_EOR;
            }
            let d = Desc {
                flags_len: flags,
                vlan: 0,
                addr_lo: buf_phys as u32,
                addr_hi: (buf_phys >> 32) as u32,
            };
            // SAFETY: coherent DMA ring page; i < RING_LEN.
            unsafe {
                core::ptr::write_volatile(
                    (self.rx_ring).cpu_mut_ptr_at::<Desc>(
                        (rx_ring_phys + (i * 16) as u64) - (self.rx_ring).dma_addr().raw(),
                    ),
                    d,
                );
            }
        }
        compiler_fence(Ordering::SeqCst);
    }

    /// `rtl_alloc_irq` (r8169_main.c:5322): one vector, trying the
    /// interrupt types Linux allows for this version in Linux's order
    /// (`pci_alloc_irq_vectors(.., PCI_IRQ_ALL_TYPES)`: MSI-X, then MSI,
    /// then INTx; VER_02..17 are INTx-only), with no affinity: the
    /// interrupt core places the vector at `request_irq`.
    ///
    /// LINUX-GAP: NARF's bus layer has no PCI INTx routing for drivers,
    /// so an INTx-only chip (or a failed MSI-X + MSI) leaves the pump on
    /// its 1 ms polled cadence.
    fn alloc_irq(&self) -> Result<u8, NicError> {
        for kind in irq_kinds(self.ver()) {
            let r = match kind {
                IrqKind::MsiX => self.alloc_msix(),
                IrqKind::Msi => self.alloc_msi(),
                IrqKind::Intx => Err(NicError::MsixSetup),
            };
            if let Ok(v) = r {
                *self.irq_vector.lock() = Some(v);
                return Ok(v);
            }
        }
        Err(NicError::MsixSetup)
    }

    /// One MSI-X vector: table entry 0.
    fn alloc_msix(&self) -> Result<u8, NicError> {
        let (cap, device) = self.bus.as_ref().ok_or(NicError::MsixSetup)?;
        let mut table = narf_bus::enable_msix(cap, device).map_err(|_| NicError::MsixSetup)?;
        let v = narf_interrupts::vector::alloc().map_err(|_| NicError::MsixSetup)?;
        let _ = table.alloc_vector().ok_or(NicError::MsixSetup)?;
        // SAFETY: caller-authority over the device (probe's cap).
        unsafe { table.activate_vector(0, v, None) }.map_err(|_| NicError::MsixSetup)?;
        // SAFETY: same.
        unsafe { table.enable() }.map_err(|_| NicError::MsixSetup)?;
        *self.msix.lock() = Some(table);
        Ok(v)
    }

    /// One MSI vector (`pci_enable_msi` shape).
    fn alloc_msi(&self) -> Result<u8, NicError> {
        let (cap, device) = self.bus.as_ref().ok_or(NicError::MsixSetup)?;
        let mut cfg = narf_bus::msi::enable_msi(cap, device, 1).map_err(|_| NicError::MsixSetup)?;
        let v = narf_interrupts::vector::alloc().map_err(|_| NicError::MsixSetup)?;
        // SAFETY: probe's cap grants exclusive config authority.
        unsafe { narf_bus::msi::activate_msi(&mut cfg, v, None) }
            .map_err(|_| NicError::MsixSetup)?;
        // SAFETY: same.
        unsafe { narf_bus::msi::enable(&cfg) }.map_err(|_| NicError::MsixSetup)?;
        *self.msi.lock() = Some(cfg);
        Ok(v)
    }

    /// `r8169_phylink_handler`'s link-up arm (r8169_main.c:4959):
    /// `rtl_enable_tx_lpi(tp, phydev->enable_tx_lpi)` — MAC TX LPI on
    /// when EEE was negotiated for this link. LINUX-GAP:
    /// `rtl_link_chg_patch` (VER_34..38 only) is not ported.
    fn link_up_hook(&self, sample: &crate::publish::LinkSample) {
        let ver = self.ver();
        if ver < 40 {
            return;
        }
        let mut regs = crate::features::MmioRegs(&self.mmio);
        // SAFETY: this controller owns BAR2.
        unsafe {
            use crate::rtl8168::gphy;
            let adv = gphy::ocp_read(&mut regs, gphy::OCP_EEE_ADV).unwrap_or(0);
            let lp = gphy::ocp_read(&mut regs, gphy::OCP_EEE_LPABLE).unwrap_or(0);
            let full = sample.duplex == Some(narf_net::iface::LinkDuplex::Full);
            let on = gphy::eee_active(adv, lp, sample.speed_mbps.unwrap_or(0), full);
            crate::rtl8168::mac::enable_tx_lpi(&mut regs, ver, on);
        }
    }

    /// `rtl8169_update_counters` (r8169_main.c:1928): dump the hardware
    /// tally counters — only while the receiver is enabled and the chip
    /// answers ("Some chips are unable to dump tally counters when the
    /// receiver is disabled. If 0xff chip may be in a PCI power-save
    /// state."). `None` when no dump was taken.
    pub fn tally(&self) -> Option<crate::rtl8168::mac::Tally> {
        // SAFETY: identity-mapped MMIO.
        let cmd = unsafe { self.mmio.read8(REG_CR) };
        if cmd & CR_RE == 0 || cmd == 0xff {
            return None;
        }
        let mut regs = crate::features::MmioRegs(&self.mmio);
        // SAFETY: this controller owns BAR2; `counters` is coherent.
        let ok = unsafe {
            crate::rtl8168::mac::do_counters(
                &mut regs,
                self.counters.dma_addr().raw(),
                crate::rtl8168::mac::COUNTER_DUMP,
            )
        };
        if !ok {
            return None;
        }
        let mut b = [0u8; 64];
        // SAFETY: coherent 64-byte buffer the chip just wrote.
        unsafe {
            core::ptr::copy_nonoverlapping(self.counters.cpu_ptr::<u8>(), b.as_mut_ptr(), 64)
        };
        Some(crate::rtl8168::mac::Tally::from_bytes(&b))
    }

    /// The bound interrupt vector, if MSI-X came up.
    pub fn irq_vector(&self) -> Option<u8> {
        *self.irq_vector.lock()
    }

    /// Post one Ethernet frame (Linux `rtl8169_start_xmit`,
    /// r8169_main.c:4552): build the descriptor, hand it to the chip
    /// and ring the doorbell — no waiting. Completion is reaped
    /// asynchronously by [`RtlNic::reap_tx`] from the interrupt pump,
    /// so many frames can be in flight. `TxRingFull` when every slot is
    /// still owned by the chip.
    pub fn transmit(&self, frame: &[u8], meta: &TxMeta) -> Result<(), NicError> {
        if self.suspended.load(Ordering::Acquire) {
            return Err(NicError::Suspended);
        }
        if frame.is_empty() || frame.len() > self.max_frame() as usize {
            return Err(NicError::FrameTooLong);
        }
        // Fail fast while recovery owns the reset sequence: a post
        // landing mid-reset could be zeroed with the stale ring.
        // TxRingFull is the honest signal — the ring is not
        // accepting posts right now, and the caller retries.
        if self.recovering.load(Ordering::Acquire) {
            return Err(NicError::TxRingFull);
        }
        if !self.is_up() {
            return Err(NicError::NotUp);
        }
        // Offload plan first (Linux `rtl8169_features_check` +
        // `rtl8169_tso_csum_v2`): no descriptor or buffer is touched for
        // a frame the chip cannot take.
        let plan = self.tx_plan(frame, meta)?;
        let len = frame.len().max(plan.pad_to);
        // Persistent per-slot buffer (audit #4); index by slot.
        let mut head_g = self.tx_head.lock();
        // `rtl_tx_slots_avail` (r8169_main.c:4529): a slot is reused only
        // after `rtl_tx` reaped it.
        if head_g.in_flight() >= RING_LEN {
            return Err(NicError::TxRingFull);
        }
        let slot = head_g.cur as usize % RING_LEN;
        let phys = self.tx_pool[slot].dma_addr().raw();
        let ring_phys = self.tx_ring.dma_addr().raw();
        let desc_addr = ring_phys + (slot * 16) as u64;
        // The slot must be ours before its buffer is overwritten: an OWN
        // descriptor is still in flight (ring full from the host's POV).
        // SAFETY: identity-mapped DMA ring; slot < RING_LEN.
        let cur_flags = unsafe {
            core::ptr::read_volatile(
                (self.tx_ring).cpu_ptr_at::<u32>((desc_addr) - (self.tx_ring).dma_addr().raw()),
            )
        };
        if cur_flags & TXD_OWN != 0 {
            return Err(NicError::TxRingFull);
        }
        // SAFETY: coherent DMA buffer of TX_BUF_LEN >= max_frame bytes,
        // host-owned (OWN clear); `len <= TX_BUF_LEN`.
        let buf = unsafe {
            core::slice::from_raw_parts_mut(self.tx_pool[slot].cpu_mut_ptr_at::<u8>(0), len)
        };
        buf[..frame.len()].copy_from_slice(frame);
        // `__skb_put_padto`: zero pad (VER_34 quirk only).
        buf[frame.len()..].fill(0);
        if let Some(patch) = plan.v6_tso_prep {
            // `tcp_v6_gso_csum_prep` on the copy (`tx_plan` proved every
            // offset lies inside `frame`); the caller's frame is untouched.
            for (off, value) in patch {
                buf[off] = value;
            }
        }
        if let Some((kind, tcpho)) = plan.sw_csum {
            // `skb_checksum_help` on the copy (the stack seeded the
            // pseudo-header sum; `tx_plan` proved the field fits).
            let _ = crate::features::sw_l4_checksum(buf, kind, tcpho);
        }
        let mut d = Desc::tx_with_offload(phys as u32, (phys >> 32) as u32, len as u16, plan.words);
        if slot == RING_LEN - 1 {
            d.flags_len |= TXD_EOR;
        }
        // The NIC sees OWN=1 once we publish word0; the addr/len
        // fields must already be visible (Linux `dma_wmb` before
        // `opts1 |= DescOwn | FirstFrag`, r8169_main.c:4597).
        // SAFETY: identity-mapped DMA ring.
        unsafe {
            core::ptr::write_volatile(
                (self.tx_ring)
                    .cpu_mut_ptr_at::<u32>((desc_addr + 4) - (self.tx_ring).dma_addr().raw()),
                d.vlan,
            );
            core::ptr::write_volatile(
                (self.tx_ring)
                    .cpu_mut_ptr_at::<u32>((desc_addr + 8) - (self.tx_ring).dma_addr().raw()),
                d.addr_lo,
            );
            core::ptr::write_volatile(
                (self.tx_ring)
                    .cpu_mut_ptr_at::<u32>((desc_addr + 12) - (self.tx_ring).dma_addr().raw()),
                d.addr_hi,
            );
        }
        compiler_fence(Ordering::SeqCst);
        // Post time for the watchdog (see `tx_stalled`), stamped under
        // `tx_head` and before OWN is published: once the chip can see
        // the descriptor it may complete it at once, and `reap_tx`
        // (which clears the stamp under the same lock) must find the
        // stamp already there. Stamped after the unlock, a reap that
        // ran in between would leave a stale stamp on an idle slot and
        // the watchdog would fire a false TX timeout 5 s later.
        self.tx_posted_at.lock()[slot] = narf_time::now_cycles();
        // SAFETY: same.
        unsafe {
            core::ptr::write_volatile(
                (self.tx_ring).cpu_mut_ptr_at::<u32>((desc_addr) - (self.tx_ring).dma_addr().raw()),
                d.flags_len,
            );
        }
        compiler_fence(Ordering::SeqCst);
        head_g.cur = head_g.cur.wrapping_add(1);
        let avail = RING_LEN - head_g.in_flight();
        drop(head_g);
        // `door_bell || stop_queue` (r8169_main.c:4608-4614): ring unless
        // the producer has more of the same burst coming, and always
        // when the ring is about to stop accepting posts.
        if !meta.more || avail < TX_STOP_THRS {
            self.doorbell();
        }
        Ok(())
    }

    /// `rtl8169_doorbell` (r8169_main.c:4543): NPQ on the 8168.
    fn doorbell(&self) {
        // SAFETY: identity-mapped MMIO.
        unsafe { self.mmio.write8(REG_TPPOLL, TPPOLL_NPQ) };
    }

    /// `rtl_tx` (r8169_main.c:4702): reap every completed descriptor
    /// from `dirty` up to the first one the chip still owns, clearing
    /// its watchdog stamp; then the "8168 hack" — if frames remain in
    /// flight, kick the doorbell again ("TxPoll requests are lost when
    /// the Tx packets are too close"). Returns the number reaped.
    pub fn reap_tx(&self) -> usize {
        let mut g = self.tx_head.lock();
        let ring = self.tx_ring.dma_addr().raw();
        let mut done = 0;
        while g.dirty != g.cur {
            let slot = g.dirty as usize % RING_LEN;
            // SAFETY: coherent DMA ring; slot < RING_LEN.
            let status = unsafe {
                core::ptr::read_volatile((self.tx_ring).cpu_ptr_at::<u32>(
                    (ring + (slot * 16) as u64) - (self.tx_ring).dma_addr().raw(),
                ))
            };
            if status & TXD_OWN != 0 {
                break;
            }
            self.tx_posted_at.lock()[slot] = 0;
            g.dirty = g.dirty.wrapping_add(1);
            done += 1;
        }
        let more = g.dirty != g.cur;
        drop(g);
        if done > 0 && more {
            self.doorbell();
        }
        done
    }

    /// Frames posted and not yet reaped.
    pub fn tx_in_flight(&self) -> usize {
        self.tx_head.lock().in_flight()
    }

    /// The descriptor offload words for `frame`, Linux's
    /// `rtl8169_features_check` (r8169_main.c:4655) and
    /// `rtl8169_tso_csum_v2` / `_v1` (:4451-4527) decisions:
    /// - TSO: v2 chips put GTSENV + transport offset in opts1 and the
    ///   MSS alone in opts2 ([`crate::features::v2_tso_words`]);
    ///   an offset beyond GTTCPHO_MAX or an MSS beyond 0x7ff cannot be
    ///   offloaded (Linux drops TSO and software-segments; NARF has no
    ///   driver GSO, so the frame is refused — LINUX-GAP). An IPv6
    ///   frame also gets `tcp_v6_gso_csum_prep` on the slot copy
    ///   (`TxPlan::v6_tso_prep`); one that is not TCP is refused.
    ///   v1 chips segment IPv4 only (no TSO6 in Linux): IPv6 TSO is
    ///   refused there, while TSO stays advertised as Linux keeps
    ///   `NETIF_F_TSO`.
    /// - L4 checksum: frames shorter than ETH_ZLEN, offsets beyond
    ///   TCPHO_MAX (v2), every VER_34 frame and every IPv6 frame on a
    ///   v1 chip (no NETIF_F_IPV6_CSUM there) are checksummed in
    ///   software (`skb_checksum_help`) and sent without offload.
    /// - Plain frames carry only the VLAN insert field, padded to
    ///   `rtl_quirk_packet_padto`.
    fn tx_plan(&self, frame: &[u8], meta: &TxMeta) -> Result<TxPlan, NicError> {
        let vlan = crate::features::tx_vlan_word(meta.vlan_tag);
        let plain = crate::features::OffloadWords {
            word0: 0,
            word1: vlan,
        };
        if let Some(mss) = meta.tso_mss {
            if mss == 0 || mss > crate::features::MSS_MAX {
                return Err(NicError::UnsupportedOffload);
            }
            let info =
                crate::features::parse_transport(frame).ok_or(NicError::UnsupportedOffload)?;
            let words = if self.csum_v2 {
                crate::features::v2_tso_words(info.ip, mss, info.offset, meta.vlan_tag)
            } else if info.ip == crate::features::IpVersion::V4 {
                crate::features::v1_tso_words(mss, meta.vlan_tag)
            } else {
                // The v1 engine parses IPv4 only (`rtl8169_tso_csum_v1`
                // reads `ip_hdr`); Linux gives v1 chips no TSO6.
                None
            }
            .ok_or(NicError::UnsupportedOffload)?;
            let v6_tso_prep = if info.ip == crate::features::IpVersion::V6 {
                Some(
                    crate::features::ipv6_tso_csum_prep(frame, &info)
                        .ok_or(NicError::UnsupportedOffload)?,
                )
            } else {
                None
            };
            return Ok(TxPlan {
                words,
                sw_csum: None,
                pad_to: 0,
                v6_tso_prep,
            });
        }
        if let Some(kind) = meta.csum_l4 {
            let info =
                crate::features::parse_transport(frame).ok_or(NicError::UnsupportedOffload)?;
            // v1 chips checksum IPv4 only (`rtl8169_tso_csum_v1` reads
            // `ip_hdr`; Linux sets NETIF_F_IPV6_CSUM only on csum-v2
            // chips), so an IPv6 frame there is finished in software,
            // as Linux's stack does without that feature.
            let v1_ipv6 = !self.csum_v2 && info.ip == crate::features::IpVersion::V6;
            if v1_ipv6
                || crate::features::csum_needs_software(
                    frame.len(),
                    info.offset,
                    self.csum_v2,
                    self.ver(),
                )
            {
                let field = match kind {
                    narf_net::L4CsumKind::Tcp => info.offset as usize + 16,
                    narf_net::L4CsumKind::Udp => info.offset as usize + 6,
                    narf_net::L4CsumKind::Sctp => return Err(NicError::UnsupportedOffload),
                };
                if field + 2 > frame.len() {
                    return Err(NicError::UnsupportedOffload);
                }
                return Ok(TxPlan {
                    words: plain,
                    sw_csum: Some((kind, info.offset as usize)),
                    pad_to: crate::features::quirk_packet_padto(self.ver()),
                    v6_tso_prep: None,
                });
            }
            let words = if self.csum_v2 {
                crate::features::v2_csum_words(kind, info.ip, info.offset, meta.vlan_tag)
            } else {
                crate::features::v1_csum_words(kind, meta.vlan_tag)
            }
            .ok_or(NicError::UnsupportedOffload)?;
            return Ok(TxPlan {
                words,
                sw_csum: None,
                pad_to: 0,
                v6_tso_prep: None,
            });
        }
        Ok(TxPlan {
            words: plain,
            sw_csum: None,
            pad_to: crate::features::quirk_packet_padto(self.ver()),
            v6_tso_prep: None,
        })
    }

    /// Pop one received frame off the RX ring. Returns `Some(buf)`
    /// when a descriptor's OWN bit reads 0 (NIC handed it back) and
    /// `None` when the ring head is still NIC-owned.
    pub fn receive(&self) -> Option<alloc::vec::Vec<u8>> {
        self.receive_with_meta().map(|(buf, _)| buf)
    }

    /// Like [`RtlNic::receive`], plus the chip's RX checksum
    /// verification result decoded from the returned descriptor.
    ///
    /// Linux `rtl_rx` (r8169_main.c:4764), per descriptor: stop at an
    /// OWN descriptor; drop `RxRES` error frames (counting
    /// `rx_errors`, `rx_length_errors` for RWT/RUNT, `rx_crc_errors`
    /// for CRC — NARF has no `NETIF_F_RXALL`); drop runts shorter than
    /// `ETH_HLEN + ETH_FCS_LEN`; strip the 4-byte FCS
    /// (no `NETIF_F_RXFCS`); drop any frame not both FirstFrag and
    /// LastFrag ("seen as a symptom of over-mtu sized frames",
    /// `rx_dropped` + `rx_length_errors`); then copy the frame out.
    /// Every consumed descriptor is re-armed (`rtl8169_mark_to_asic`)
    /// whether delivered or dropped. Dropped descriptors are skipped,
    /// so the call returns the next good frame or `None`.
    pub fn receive_with_meta(&self) -> Option<(alloc::vec::Vec<u8>, RxCsumResult)> {
        if self.suspended.load(Ordering::Acquire) {
            return None;
        }
        // `napi_disable` in `rtl8169_cleanup`: the RX path stays off the
        // ring while a reset rewrites it, and before open completes.
        if self.recovering.load(Ordering::Acquire) || !self.is_up() {
            return None;
        }
        let mut head_g = self.rx_head.lock();
        for _ in 0..RING_LEN {
            let slot = (*head_g) as usize % RING_LEN;
            let desc_addr = self.rx_ring.dma_addr().raw() + (slot * 16) as u64;
            // SAFETY: coherent DMA ring; slot < RING_LEN.
            let status = unsafe {
                core::ptr::read_volatile(
                    (self.rx_ring).cpu_ptr_at::<u32>((desc_addr) - (self.rx_ring).dma_addr().raw()),
                )
            };
            if status & RXD_OWN != 0 {
                return None;
            }
            // dma_rmb: read nothing else from the descriptor or buffer
            // until OWN is known clear.
            compiler_fence(Ordering::SeqCst);
            let out = rx_classify(status).map(|len| {
                let mut v = alloc::vec::Vec::with_capacity(len);
                // SAFETY: the slot's coherent buffer holds at least
                // `RX_BUF_LEN >= len` bytes the chip has written and
                // handed back (OWN clear); `v` has capacity `len`.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.rx_pool[slot].cpu_ptr::<u8>(),
                        v.as_mut_ptr(),
                        len,
                    );
                    v.set_len(len);
                }
                (
                    v,
                    Desc {
                        flags_len: status,
                        vlan: 0,
                        addr_lo: 0,
                        addr_hi: 0,
                    }
                    .rx_csum_result(),
                )
            });
            match rx_drop_reason(status) {
                Some(RxDrop::Error { length, crc }) => {
                    self.rx_errors.fetch_add(1, Ordering::Relaxed);
                    if length {
                        self.rx_length_errors.fetch_add(1, Ordering::Relaxed);
                    }
                    if crc {
                        self.rx_crc_errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Some(RxDrop::Fragment) => {
                    self.rx_dropped.fetch_add(1, Ordering::Relaxed);
                    self.rx_length_errors.fetch_add(1, Ordering::Relaxed);
                }
                Some(RxDrop::Runt) => {
                    self.rx_dropped.fetch_add(1, Ordering::Relaxed);
                }
                None => {}
            }
            self.rearm_rx(slot);
            *head_g = (*head_g + 1) % (RING_LEN as u32);
            if let Some(frame) = out {
                return Some(frame);
            }
        }
        None
    }

    /// `rtl8169_mark_to_asic` for one slot: opts2 = 0, then OWN |
    /// buffer size, keeping RingEnd on the last slot.
    fn rearm_rx(&self, slot: usize) {
        let buf_phys = self.rx_pool[slot].dma_addr().raw();
        let desc_addr = self.rx_ring.dma_addr().raw() + (slot * 16) as u64;
        let mut flags = RXD_OWN | (RX_BUF_LEN as u32 & 0x3FFF);
        if slot == RING_LEN - 1 {
            flags |= RXD_EOR;
        }
        // SAFETY: coherent DMA ring; slot < RING_LEN. opts2 and the
        // address go first, then (after the fence) the OWN word.
        unsafe {
            core::ptr::write_volatile(
                (self.rx_ring)
                    .cpu_mut_ptr_at::<u32>((desc_addr + 4) - (self.rx_ring).dma_addr().raw()),
                0,
            );
            core::ptr::write_volatile(
                (self.rx_ring)
                    .cpu_mut_ptr_at::<u32>((desc_addr + 8) - (self.rx_ring).dma_addr().raw()),
                buf_phys as u32,
            );
            core::ptr::write_volatile(
                (self.rx_ring)
                    .cpu_mut_ptr_at::<u32>((desc_addr + 12) - (self.rx_ring).dma_addr().raw()),
                (buf_phys >> 32) as u32,
            );
            compiler_fence(Ordering::SeqCst);
            core::ptr::write_volatile(
                (self.rx_ring).cpu_mut_ptr_at::<u32>((desc_addr) - (self.rx_ring).dma_addr().raw()),
                flags,
            );
        }
        compiler_fence(Ordering::SeqCst);
    }

    /// RX error/drop counters: `(rx_errors, rx_length_errors,
    /// rx_crc_errors, rx_dropped)` (Linux `dev->stats` fields `rtl_rx`
    /// and the RX pump maintain).
    pub fn rx_error_counters(&self) -> (u64, u64, u64, u64) {
        (
            self.rx_errors.load(Ordering::Relaxed),
            self.rx_length_errors.load(Ordering::Relaxed),
            self.rx_crc_errors.load(Ordering::Relaxed),
            self.rx_dropped.load(Ordering::Relaxed),
        )
    }

    /// Program a validated MTU switch on live hardware (Linux
    /// `rtl8169_change_mtu` shape, minus the pieces NARF does
    /// not have): Config bits via `apply_jumbo_config` under
    /// the 9346CR unlock, MTPS from the override when present
    /// (VER_31..33 only — other versions keep the bring-up
    /// jumbo-max MTPS, which already covers any MTU up to the
    /// version max). RMS is NOT touched: it stays at the 16383
    /// buffer bound, which covers every MTU up to the version
    /// max, and Linux's change_mtu does not touch it either
    /// (`rtl_set_rx_max_size` runs at hw-start only). Rings are
    /// NOT resized: RX buffers (16383) and TX slots (16384)
    /// already cover the version max. The EEE idle timer is NOT
    /// touched: Linux's change_mtu writes it only for VER_46/48
    /// (OCP, no in-tree path) and VER_61+ (the 8125 family,
    /// separate drivers). Pause capabilities need phylink,
    /// which NARF does not have; PCIe read-request size is
    /// never programmed in-tree.
    /// `rtl_jumbo_config`'s `pcie_set_readrq(tp->pci_dev, readrq)`
    /// (r8169_main.c:2622-2655): 4096 bytes, or 512 with a jumbo MTU on
    /// VER_17..26, on every GMII-capable (all 8168) PCIe chip.
    fn program_readrq(&self, jumbo: bool) {
        if let Some((cap, device)) = &self.bus {
            let _ = narf_bus::pci_express::set_readrq(cap, device, readrq_for(self.ver(), jumbo));
        }
    }

    fn program_mtu(&self, program: crate::features::MtuProgram) {
        // SAFETY: probe-time controller owns the BAR exclusively;
        // the hook runs on that same controller.
        unsafe {
            self.mmio.write8(REG_9346CR, EEM_CONFIG_WRITE);
            let mut regs = crate::features::MmioRegs(&self.mmio);
            crate::features::apply_jumbo_config(
                &mut regs,
                self.mac_version.unwrap_or(0),
                program.jumbo,
            );
            if let Some(mtps) = program.config.mtps_override {
                self.mmio.write8(REG_MTPS, mtps);
            }
            self.mmio.write8(REG_9346CR, EEM_NORMAL);
        }
        self.program_readrq(program.jumbo);
        // "Chip doesn't support pause in jumbo mode": withdraw Pause /
        // Asym_Pause and restart autoneg (rtl_jumbo_config,
        // r8169_main.c:2652-2661). Linux never re-adds them.
        if program.jumbo && !self.pause_withdrawn.swap(true, Ordering::AcqRel) {
            self.config_aneg();
        }
    }

    /// `rtl_set_mac_address` → `rtl_rar_set` (r8169_main.c:2559-2587):
    /// program the station address into MAC0/MAC4 so the APM unicast
    /// filter matches it.
    pub fn set_mac(&self, addr: [u8; 6]) {
        let mut regs = crate::features::MmioRegs(&self.mmio);
        // SAFETY: this controller owns BAR2.
        unsafe { crate::rtl8168::mac::rar_set(&mut regs, self.ver(), addr) };
        *self.mac.lock() = addr;
    }

    /// `rtl_set_rx_mode` (r8169_main.c:2830): recompute the filter and,
    /// once the controller is up, program MAR0+4 / MAR0 / RxConfig.
    pub fn set_rx_filter(&self, promisc: bool, allmulti: bool, multicast: &[[u8; 6]]) {
        let mode = rx_mode_for(self.ver(), promisc, allmulti, multicast);
        *self.rx_mode.lock() = mode;
        if self.is_up() {
            let mut regs = crate::features::MmioRegs(&self.mmio);
            // SAFETY: this controller owns BAR2.
            unsafe { crate::rtl8168::mac::set_rx_mode(&mut regs, self.ver(), &mode) };
        }
    }

    /// Largest frame this chip may transmit: its jumbo tagged
    /// frame, capped by the TX slot buffer size.
    pub fn max_frame(&self) -> u32 {
        max_tagged_frame(self.mac_version).min(TX_BUF_LEN as u32)
    }

    /// EEE LPI capabilities for this chip's MAC version (Linux's
    /// `rtl8169_get_lpi_caps` shape; unknown version → none).
    pub fn eee_caps(&self) -> crate::features::EeeCaps {
        crate::features::eee_lpi_caps(self.mac_version.unwrap_or(0))
    }

    /// Live EEE status for ethtool GEEE (Linux phylib
    /// `genphy_c45_ethtool_get_eee` over the emulated AN MMD
    /// registers): advertised from OCP_EEE_ADV (7.60), partner
    /// from OCP_EEE_LPABLE (7.61), active/tx_lpi from the same
    /// `eee_active` rule the link-up hook programs TX LPI with.
    /// Pre-VER_40 parts have no OCP EEE window here and report
    /// all-zero, matching `eee_caps` (EEE unsupported below
    /// VER_34; VER_34..39 advertisement programming is the
    /// gphy path's, not sampled here).
    pub fn eee_status(&self) -> narf_net::nic::EeeStatus {
        if self.ver() < 40 {
            return narf_net::nic::EeeStatus::default();
        }
        let mut regs = crate::features::MmioRegs(&self.mmio);
        // SAFETY: this controller owns BAR2.
        let (adv, lp) = unsafe {
            use crate::rtl8168::gphy;
            (
                gphy::ocp_read(&mut regs, gphy::OCP_EEE_ADV).unwrap_or(0),
                gphy::ocp_read(&mut regs, gphy::OCP_EEE_LPABLE).unwrap_or(0),
            )
        };
        let sample = r8169_link_sample(self.phy_status());
        let full = sample.duplex == Some(narf_net::iface::LinkDuplex::Full);
        let active = sample.carrier
            && crate::rtl8168::gphy::eee_active(adv, lp, sample.speed_mbps.unwrap_or(0), full);
        narf_net::nic::EeeStatus {
            advertised: eee_modes_from_adv_word(adv),
            partner: eee_modes_from_adv_word(lp),
            active,
            tx_lpi: active,
        }
    }

    /// Program Wake-on-LAN options (Linux's `__rtl8169_set_wol`
    /// shape, via `crate::features::apply_wol`). Config registers
    /// are unlocked for the sequence and re-locked after. On
    /// 8168evl (VER_34) the magic step is performed through the
    /// ERI accessor before the Config writes, matching Linux's
    /// magic-first order, so the return is `None` (no pending
    /// step) for every version.
    pub fn set_wol_opts(
        &self,
        opts: crate::features::WolOpts,
    ) -> Result<crate::features::WolPendingMagic, NicError> {
        if !opts.is_valid() {
            return Err(NicError::UnsupportedOffload);
        }
        let (magic, pme) = wol_regs_for(self.ver());
        // SAFETY: bring_up owns the BAR; `set_wol_opts` is called
        // only on the live controller, whose MMIO is exclusively
        // owned by this instance.
        unsafe {
            self.mmio.write8(REG_9346CR, EEM_CONFIG_WRITE);
            let mut regs = crate::features::MmioRegs(&self.mmio);
            // Linux programs the magic step first
            // (`__rtl8169_set_wol`); the ERI half lands here, so
            // `apply_wol`'s `Eri0dc` pending below is already
            // performed and maps to `None`. The ERI and Config
            // registers are independent, but matching Linux's
            // order costs nothing.
            if let crate::features::WolMagic::Eri0dc = magic {
                if opts.contains(crate::features::WolOpts::MAGIC) {
                    crate::features::eri_set_bits(
                        &mut regs,
                        crate::features::ERI_MAGIC_ADDR,
                        crate::features::ERI_MAGIC_PACKET_V2,
                    );
                } else {
                    crate::features::eri_clear_bits(
                        &mut regs,
                        crate::features::ERI_MAGIC_ADDR,
                        crate::features::ERI_MAGIC_PACKET_V2,
                    );
                }
            }
            let pending = crate::features::apply_wol(&mut regs, opts, magic, pme);
            let pending = match pending {
                crate::features::WolPendingMagic::Eri0dc(_) => {
                    crate::features::WolPendingMagic::None
                }
                other => other,
            };
            self.mmio.write8(REG_9346CR, EEM_NORMAL);
            *self.wol_opts.lock() = opts;
            // Without DASH the D3 PLL may power down only when no wake
            // source needs it (`rtl_set_d3_pll_down(tp, !wolopts)`).
            if !self.dash_enabled {
                crate::rtl8168::mac::set_d3_pll_down(&mut regs, self.ver(), opts.0 == 0);
            }
            Ok(pending)
        }
    }

    /// Last WoL option set programmed via [`RtlNic::set_wol_opts`].
    pub fn wol_opts(&self) -> crate::features::WolOpts {
        *self.wol_opts.lock()
    }

    /// Read the PHY-status register. Useful for tests; bit 1 = link.
    pub fn phy_status(&self) -> u8 {
        // SAFETY: identity-mapped MMIO.
        unsafe { self.mmio.read8(REG_PHYSTAT) }
    }

    /// Read + write-1-clear the ISR. The IRQ handler / async waiter
    /// path uses this to drain pending events before re-arming.
    pub fn ack_isr(&self) -> u16 {
        // SAFETY: identity-mapped MMIO.
        let s = unsafe { self.mmio.read16(REG_ISR) };
        // Datasheet §2.6: write 1 to clear.
        // SAFETY: same.
        unsafe {
            self.mmio.write16(REG_ISR, s);
        }
        s
    }

    /// TX stall recoveries (Linux `tx_timeout_count`).
    pub fn tx_timeouts(&self) -> u64 {
        self.tx_timeouts.load(Ordering::Relaxed)
    }

    /// Controller resets performed by [`RtlNic::recover`].
    pub fn tx_resets(&self) -> u64 {
        self.tx_resets.load(Ordering::Relaxed)
    }

    /// One watchdog pass, synchronously (the fixture): the core
    /// watchdog's check, then the reset if it fired. Returns true
    /// when recovery fired and succeeded.
    fn check_tx_watchdog_at(&self, now: u64) -> bool {
        use narf_net::watchdog::NetdevWatchdog;
        if !self.tx_timed_out(now) {
            return false;
        }
        self.tx_timeouts.fetch_add(1, Ordering::Relaxed);
        narf_scheduler::block_on_spin(self.recover()).is_ok()
    }

    /// TX-timeout recovery (Linux `rtl8169_tx_timeout` -> `rtl_task` ->
    /// `rtl_reset_work`): the full `rtl8169_cleanup` + RX re-arm +
    /// `rtl_hw_start`. The TX cursor is reset — descriptors posted
    /// before the reset never complete. A reset that never
    /// self-clears reports `ResetTimeout` and leaves the device
    /// stopped; a concurrent recovery reports `TxRingFull` without
    /// touching the device.
    pub async fn recover(&self) -> Result<(), NicError> {
        if self.recovering.swap(true, Ordering::AcqRel) {
            return Err(NicError::TxRingFull);
        }
        // Advance the TX epoch before the reset: any `transmit`
        // whose OWN poll straddles the reset sees OWN clear because
        // the reset zeroed the ring, not because its frame went out
        // — the epoch lets it report `TxTimeout` instead of a
        // success it did not earn.
        self.tx_epoch.fetch_add(1, Ordering::Release);
        // `rtl8169_cleanup` disables NAPI first, `rtl_reset_work` enables it
        // again once the rings are fresh.
        let _stopped = self.poll_gate.stop();
        let result = self.reset_work().await;
        self.recovering.store(false, Ordering::Release);
        if result.is_ok() {
            self.tx_resets.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    /// `rtl_task`'s TX-timeout arm (r8169_main.c:4876-4897): a chip
    /// whose TxConfig reads all-ones is not accessible — Linux resets the
    /// secondary bus to revive it; otherwise ASPM L0s and L1 are
    /// disabled on the link ("ASPM compatibility issues are a typical
    /// reason for tx timeouts") and the full reset runs.
    ///
    /// LINUX-GAP: NARF has no `pci_reset_bus`; a dead chip is logged and
    /// left alone instead of reset into a powered-off function.
    pub async fn tx_timeout_work(&self) {
        // SAFETY: identity-mapped MMIO.
        if device_gone_txcfg(unsafe { self.mmio.read32(REG_TCR) }) {
            log_line(format_args!(
                "  r8169: TX timeout on an inaccessible chip; no bus reset"
            ));
            return;
        }
        if let Some((cap, device)) = &self.bus {
            if narf_bus::pci_express::clear_and_set_link_control(
                cap,
                device,
                TX_TIMEOUT_ASPM_OFF,
                0,
            )
            .is_ok()
                && !self.aspm_off_logged.swap(true, Ordering::AcqRel)
            {
                log_line(format_args!("  r8169: ASPM disabled on Tx timeout"));
            }
        }
        let _ = self.recover().await;
    }

    /// `rtl_reset_work` (r8169_main.c:4299): `rtl8169_cleanup` (mask +
    /// ack, RX close, RXDV gate + FIFO drain, `rtl_hw_reset`), clear
    /// the TX ring and cursors, re-arm every RX descriptor, then the
    /// full `rtl_hw_start`.
    async fn reset_work(&self) -> Result<(), NicError> {
        let ver = self.ver();
        let mut regs = crate::features::MmioRegs(&self.mmio);
        // SAFETY: this controller owns BAR2; `recovering` / `up` gate
        // the datapath while the reset runs.
        let cleared = unsafe { crate::rtl8168::mac::cleanup(&mut regs, ver) };
        if !cleared {
            return Err(NicError::ResetTimeout);
        }
        // rtl8169_tx_clear + rtl8169_init_ring_indexes: a stale OWN bit
        // would make a fresh post look ring-full.
        // SAFETY: coherent DMA ring via the kernel direct map.
        unsafe {
            for i in 0..RING_BYTES {
                core::ptr::write_volatile(self.tx_ring.cpu_mut_ptr_at::<u8>(i as u64), 0);
            }
        }
        *self.tx_head.lock() = TxCursor::default();
        *self.rx_head.lock() = 0;
        self.tx_posted_at.lock().fill(0);
        self.prime_rx_ring();
        let cfg = self.hw_start_cfg();
        // RTL8411B's RX fix contains MAC instructions, imported as external
        // firmware rather than committed as a source array. Own the small copy
        // throughout the async program; a missing patch leaves the NIC stopped.
        let patch = if ver == 44 {
            Some(self.mac_patch_8411b()?)
        } else {
            None
        };
        // SAFETY: as above; the rings named in `cfg` are primed.
        let result = unsafe {
            crate::rtl8168::mac::hw_start(&mut regs, &cfg, patch.as_deref(), |_, op| {
                match op {
                    crate::rtl8168::mac::PlatformOp::ClockRequest(enable) => {
                        let (cap, device) = self
                            .bus
                            .as_ref()
                            .ok_or(crate::rtl8168::mac::HwConfigError::PciConfiguration)?;
                        // PCI_EXP_LNKCTL_CLKREQ_EN is Link Control bit 8.
                        narf_bus::pci_express::clear_and_set_link_control(
                            cap,
                            device,
                            if enable { 0 } else { 1 << 8 },
                            if enable { 1 << 8 } else { 0 },
                        )
                        .map(|_| ())
                        .map_err(|_| crate::rtl8168::mac::HwConfigError::PciConfiguration)
                    }
                    crate::rtl8168::mac::PlatformOp::MacFirmware => {
                        crate::rtl8168::load_8168_firmware(
                            &mut crate::phy_access::PhyAccess::new(&self.mmio),
                            self.txcfg,
                        );
                        Ok(())
                    }
                }
            })
        }
        .await;
        if let Err(error) = result {
            self.up.store(false, Ordering::Release);
            crate::publish::publish_link(self.ifname(), crate::publish::LinkSample::DOWN);
            log_line(format_args!(
                "  r8169: MAC version {} setup failed: {:?}",
                ver, error
            ));
            return Err(NicError::MacConfiguration);
        }
        // rtl_hw_start → rtl_jumbo_config → pcie_set_readrq.
        self.program_readrq(cfg.mtu > 1500);
        crate::publish::publish_link(self.ifname(), r8169_link_sample(self.phy_status()));
        Ok(())
    }

    fn mac_patch_8411b(&self) -> Result<alloc::vec::Vec<u8>, NicError> {
        let result = (|| {
            let auth = narf_firmware::trusted_loader_authority()?.derive().ok()?;
            let cap = narf_firmware::open(crate::rtl8168::mac::MAC_PATCH_NAME, &auth).ok()?;
            let view = narf_firmware::view_of(&cap).ok()?;
            if view.bytes.len() != crate::rtl8168::mac::MAC_PATCH_LEN {
                return None;
            }
            let mut bytes = alloc::vec::Vec::new();
            bytes.try_reserve_exact(view.bytes.len()).ok()?;
            bytes.extend_from_slice(view.bytes);
            Some(bytes)
        })();
        result.ok_or_else(|| {
            self.up.store(false, Ordering::Release);
            crate::publish::publish_link(self.ifname(), crate::publish::LinkSample::DOWN);
            log_line(format_args!(
                "  r8169: RTL8411B requires {} ({} bytes); NIC remains stopped",
                crate::rtl8168::mac::MAC_PATCH_NAME,
                crate::rtl8168::mac::MAC_PATCH_LEN,
            ));
            NicError::MacConfiguration
        })
    }

    /// Re-evaluate the link state from PHYStatus. Returns the new
    /// `link_up` value and stamps it into `self.link_up`.
    pub fn refresh_link_state(&mut self) -> bool {
        // SAFETY: identity-mapped MMIO.
        let phystat = unsafe { self.mmio.read8(REG_PHYSTAT) };
        let up = phystat & PHYSTAT_LINKSTS != 0;
        self.link_up = up;
        up
    }

    /// System suspend (Linux `rtl8169_suspend` → `rtl8169_net_suspend`
    /// → `rtl8169_down`, r8169_main.c:4997-5205). A second suspend is a
    /// no-op success.
    pub fn suspend(&self) -> Result<(), NicError> {
        if self.suspended.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        if self.is_up() {
            let _stopped = self.poll_gate.stop();
            run_sync(self.down());
        }
        if let Some(clk) = self.clk_of_sleep() {
            clk.disable_unprepare();
        }
        crate::publish::publish_link(self.ifname(), crate::publish::LinkSample::DOWN);
        Ok(())
    }

    /// The outside clock, if it stops in a sleep: a chip that may wake the
    /// system needs it.
    fn clk_of_sleep(&self) -> Option<Clock> {
        self.clk.lock().clone().filter(|_| self.wol_opts().0 == 0)
    }

    /// System resume (Linux `rtl8169_resume`, r8169_main.c:5207):
    /// `rtl_init_rxcfg` ("Some chip versions may truncate packets
    /// without this initialization"), `rtl_rar_set`, `__rtl8169_set_wol`
    /// with the saved options, then the whole `rtl8169_up` — after
    /// D3cold/S3 the chip is at reset defaults, so nothing is assumed to
    /// have survived. Resuming a running device is a no-op success.
    pub fn resume(&self) -> Result<(), NicError> {
        if !self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        if let Some(clk) = self.clk_of_sleep() {
            let _ = clk.prepare_enable();
        }
        let _stopped = self.poll_gate.stop();
        let ver = self.ver();
        let mut regs = crate::features::MmioRegs(&self.mmio);
        // SAFETY: this controller owns BAR2.
        unsafe {
            crate::rtl8168::mac::init_rxcfg(&mut regs, ver);
            crate::rtl8168::mac::rar_set(&mut regs, ver, self.mac());
        }
        let _ = self.set_wol_opts(self.wol_opts());
        self.suspended.store(false, Ordering::Release);
        let r = run_sync(self.up_path());
        crate::publish::publish_link(self.ifname(), r8169_link_sample(self.phy_status()));
        r
    }

    /// `rtl8169_down` (r8169_main.c:4997): stop the datapath, clear bus
    /// mastering, `rtl8169_cleanup`, `rtl_disable_exit_l1`,
    /// `rtl_prepare_power_down` (with WoL armed: keep accepting
    /// broadcast/multicast/my-phys and open the RXDV gate,
    /// `rtl_wol_enable_rx`), and tell the OOB firmware the driver
    /// stopped unless WoL needs it (`rtl8168_driver_stop`).
    ///
    /// LINUX-GAP: the tally-counter dump is not done, nor
    /// `phy_speed_down` before the RTL8168G.
    pub async fn down(&self) {
        let ver = self.ver();
        self.up.store(false, Ordering::Release);
        if let Some((cap, device)) = &self.bus {
            let _ = narf_bus::pci::clear_command(cap, device, narf_bus::pci::cmd::BUS_MASTER);
        }
        let mut regs = crate::features::MmioRegs(&self.mmio);
        let wol = self.wol_opts().0 != 0;
        // SAFETY: this controller owns BAR2; `up` is down.
        unsafe {
            crate::rtl8168::mac::pci_commit(&regs);
            let _ = crate::rtl8168::mac::cleanup(&mut regs, ver);
            crate::rtl8168::mac::disable_exit_l1(&mut regs, ver);
            if wol {
                if ver >= 40 {
                    // `config_aneg` of `up_path` is the way back.
                    let _ = crate::rtl8168::gphy::speed_down(&mut regs, false);
                }
                crate::rtl8168::mac::wol_enable_rx(&mut regs, ver);
            }
        }
        if self.dash_type != crate::rtl8168::mac::DashType::None && !wol {
            // SAFETY: as above.
            unsafe {
                crate::rtl8168::mac::driver_stop(
                    &mut regs,
                    ver,
                    self.dash_type,
                    self.dash_enabled,
                    crate::rtl8168::mac::STOP_CMAC_POLL,
                )
            }
            .await;
        }
    }

    /// `rtl_shutdown` (r8169_main.c:5256): `rtl8169_net_suspend`, then
    /// restore the permanent MAC address.
    ///
    /// LINUX-GAP: `pci_prepare_to_sleep` on power-off is not done (the
    /// bus layer owns PCI power states).
    pub fn shutdown(&self) {
        if self.is_up() {
            let _stopped = self.poll_gate.stop();
            run_sync(self.down());
        }
        let mut regs = crate::features::MmioRegs(&self.mmio);
        // SAFETY: this controller owns BAR2.
        unsafe { crate::rtl8168::mac::rar_set(&mut regs, self.ver(), *self.perm_mac.lock()) };
    }
}

impl RtlNic {
    /// This instance's published interface name (`eth%d`), or `""`
    /// before probe publishes it. Per-instance state (i40e/igc
    /// pattern); the pumps and the registry adapter read the name
    /// off the device they serve, never a module-level static.
    pub fn ifname(&self) -> &'static str {
        self.ifname.get()
    }
}

// ── Driver-match registration ────────────────────────────────────────

/// Every probed controller, by probe order. The index is the cookie
/// the kernel-side stack's send path resolves through
/// [`r8169_send_frame`] — the i40e `CONTROLLERS` pattern, so a
/// second RTL8168 on the same machine probes, binds, and carries
/// traffic instead of being dropped by a singleton slot (issue
/// #795). The vec never shrinks, so a live controller's cookie
/// stays valid for the kernel lifetime.
static CONTROLLERS: IrqSafeSpinLock<alloc::vec::Vec<Arc<RtlNic>>> =
    IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// `SendCtxFn` registered with `narf_net::iface` at probe time. Routes
/// the kernel-side TCP stack's outbound frames through
/// `RtlNic::transmit`; the cookie is the controller's index in
/// `CONTROLLERS`. The `Arc` is cloned out rather than holding the
/// IRQ-masking `CONTROLLERS` lock across `transmit` (same reasoning
/// as e1000's send path).
fn r8169_send_frame(cookie: u64, frame: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
    let ctrl = controller(cookie as usize).ok_or(())?;
    ctrl.transmit(frame, &meta).map_err(|_| ())
}

/// Decode a PHYStatus byte into a publication sample. The byte
/// carries the full rate on this 1G-ceiling part (10/100/1000
/// bits + duplex), so speed and duplex are reported from it
/// directly (issue #790) — unlike the multigig family, no rate
/// hides behind the 1000M bit and no PHY read is needed.
fn r8169_link_sample(status: u8) -> crate::publish::LinkSample {
    // An all-ones read is a function in D3cold / surprise-removed, not a
    // 1000 Mb/s full-duplex link: TBI_Enable (bit 7) never reads 1 on
    // these copper parts (Linux's 0xff "PCI power-save state" guard,
    // `rtl8169_update_counters`, r8169_main.c:1929-1935).
    if status == 0xff || status & PHYSTAT_LINKSTS == 0 {
        return crate::publish::LinkSample::DOWN;
    }
    let speed_mbps = if status & PHYSTAT_1000BPSF != 0 {
        Some(1000)
    } else if status & PHYSTAT_100BPS != 0 {
        Some(100)
    } else if status & PHYSTAT_10BPS != 0 {
        Some(10)
    } else {
        None
    };
    crate::publish::LinkSample {
        carrier: true,
        speed_mbps,
        duplex: Some(if status & PHYSTAT_FULLDUP != 0 {
            narf_net::iface::LinkDuplex::Full
        } else {
            narf_net::iface::LinkDuplex::Half
        }),
        // PHYStatus reports no media state; r8169 parts are fixed
        // copper, not caged modules (issue #791).
        media_available: None,
        phy_type: None,
        phy_type_name: None,
    }
}

impl narf_power::device_pm::DevicePmOps for RtlNic {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.suspend()
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.resume()
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
}

/// Probe entry — installed via `bus::register_pci_driver`. A second
/// probe of the SAME function is a no-op success (the old idempotent
/// behaviour): the bus re-walks devices, and rebuilding a second
/// `RtlNic` for the same silicon would let two instances drive one
/// chip's rings. A second FUNCTION binds as a new instance instead
/// of being dropped (issue #795).
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    if CONTROLLERS.lock().iter().any(|c| c.addr == device.addr) {
        return Ok(());
    }
    // "Get the *optional* external "ether_clk" used on some boards". The chip
    // needs it before the first access.
    let clk = narf_clk::lookup_named("ether_clk").ok();
    if clk
        .as_ref()
        .is_some_and(|clk| clk.prepare_enable().is_err())
    {
        return Err(narf_bus::ProbeError::BadDevice);
    }
    let result = probe_clocked(device, cap, clk.clone());
    if let (Err(_), Some(clk)) = (&result, clk) {
        clk.disable_unprepare();
    }
    result
}

/// [`probe`], once `clk` runs.
fn probe_clocked(
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
    clk: Option<Clock>,
) -> Result<(), narf_bus::ProbeError> {
    narf_bus::pci::prepare_memory_probe(&cap, &device)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // MEM_SPACE to map BAR2; INTX_DISABLE silences the legacy line.
    // BUS_MASTER is left to `RtlNic::open`, after the chip reset
    // (Linux `rtl8169_up`, commit bb41c13c05c2): a chip a previous
    // owner left receiving must not DMA into stale ring addresses.
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;

    // SAFETY: `bring_up` programs the controller's BARs; the
    // `cap`+`device` pair handed to us by the PCI probe grants exclusive
    // configuration authority over exactly this device.
    let dev = match unsafe { RtlNic::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(e) => {
            log_line(format_args!("  r8169: probe failed: {:?}", e));
            return Err(narf_bus::ProbeError::BadDevice);
        }
    };
    *dev.clk.lock() = clk;

    // Retain before any ring DMA address reaches the device; the
    // index is this instance's send-path cookie (see `CONTROLLERS`).
    let index = {
        let mut g = CONTROLLERS.lock();
        g.push(dev.clone());
        g.len() - 1
    };

    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from("r8169"),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });

    // The rest of probe and `rtl8169_up` wait on the chip (the OOB
    // hand-over can take seconds), so they run as a task; the netdev
    // is published once the controller is up. Its name is taken here:
    // Linux's probe ends with `register_netdev`, so the ports are numbered
    // in probe order, whichever open ends first.
    let probed_mac = dev.probed_mac();
    let reserved = narf_net::iface::reserve_ethernet_name(probed_mac);
    // `.shutdown = rtl_shutdown`: quiesce the chip and restore the
    // permanent MAC before reboot / power-off (idempotent by name).
    narf_power::system::register_shutdown_hook("r8169", shutdown_all);
    narf_scheduler::spawn(async move {
        match dev.open().await {
            Ok(()) => {
                // An `ifname=` goes by the address that the open settled on.
                let name = if dev.mac() == probed_mac {
                    reserved
                } else {
                    narf_net::iface::release_reserved_name(reserved);
                    "eth%d"
                };
                publish_controller(&dev, index, name);
            }
            Err(e) => {
                narf_net::iface::release_reserved_name(reserved);
                log_line(format_args!("  r8169: open failed: {:?}", e));
            }
        }
    });
    Ok(())
}

/// Publish an opened controller to the stack as `name` (reserved at probe,
/// or `eth%d`) and start its pumps.
fn publish_controller(dev: &Arc<RtlNic>, index: usize, name: &str) {
    // Publish to the kernel-side stack (issue #784): the name + carrier
    // metadata via the shared helper, keyed by the `CONTROLLERS` index so
    // each port's send path resolves to its own NIC (i40e pattern).
    let name = crate::publish::publish_named_netdev(
        name,
        dev.mac(),
        index as u64,
        r8169_send_frame,
        r8169_link_sample(dev.phy_status()),
    );
    dev.ifname.set(name);

    // Device-PM registration (#793): system suspend fans out through
    // `RtlNic::suspend` / `RtlNic::resume` via the `DevicePmOps` impl.
    narf_power::device_pm::register_device_pm_ops(dev.ifname(), dev.clone());

    // Stage-4 registry (cap-gated)
    let auth = match narf_net::trusted_net_authority() {
        Some(a) => a.derive().ok(),
        None => None,
    };
    if let Some(auth) = auth {
        let _ = narf_net::registry().register(
            &auth,
            Rtl8168Nic {
                nic: dev.clone(),
                name: "eth3",
            },
        );
    }

    // Runtime MTU switch (#1276): install the DeviceControl hook and
    // publish the initial (MTU 1500) offload advertisement.
    let name = dev.ifname();
    let _ = narf_net::iface::set_device_control(
        name,
        Arc::new(RtlMtuControl {
            controller: dev.clone(),
            name,
        }),
    );
    let initial = crate::features::mtu_transition(dev.mac_version, 1500)
        .map(offloads_for_program)
        .unwrap_or(narf_net::OffloadCapabilities {
            tx_checksum: true,
            rx_checksum: true,
            max_tso_bytes: TX_BUF_LEN as u32,
            vlan_insert: true,
        });
    narf_net::iface::set_offloads(name, initial);

    // The device's single RX/TX pump pair, fed by the channel pair
    // whose other halves occupy the `rx_ipc_ring`/`tx_ipc_ring` slots
    // (igc's discipline).
    let halves = dev.pump_halves.lock().take();
    if let Some((rx_prod, tx_cons)) = halves {
        spawn_pumps(dev.clone(), rx_prod, tx_cons);
    }
}

/// Where `__rtl8169_set_wol` (r8169_main.c:1717-1760) programs the
/// magic-packet and PME bits for an 8168 MAC version: ERI 0x0dc
/// MagicPacket_v2 on every evl-up part (VER_34..=52 except 39),
/// Config3.MagicPacket otherwise; Config1.PMEnable on VER_02..06,
/// Config2.PME_SIGNAL (bit 5) on VER_34, VER_37 and VER_39..LAST, none
/// otherwise.
fn wol_regs_for(ver: u32) -> (crate::features::WolMagic, crate::features::WolPmeReg) {
    let magic = if crate::rtl8168::mac::is_8168evl_up(ver) {
        crate::features::WolMagic::Eri0dc
    } else {
        crate::features::WolMagic::Config3Bit
    };
    let pme = match ver {
        2..=6 => crate::features::WolPmeReg::Config1,
        34 | 37 | 39.. => crate::features::WolPmeReg::Config2PmeSignal,
        _ => crate::features::WolPmeReg::None,
    };
    (magic, pme)
}

/// Drive a chip future to completion from a synchronous PM / shutdown
/// callback: the halting bridge (`block_on`, idles between interrupts)
/// outside an executor poll, the spinning one inside (AGENTS.md bridge
/// rules: `block_on` must never run inside a poll).
fn run_sync<F: core::future::Future>(fut: F) -> F::Output {
    if narf_scheduler::current_task_id() == narf_scheduler::TaskId::NONE {
        narf_scheduler::block_on(fut)
    } else {
        narf_scheduler::block_on_spin(fut)
    }
}

/// `rtl_shutdown` for every bound controller (reboot / power-off hook).
fn shutdown_all() {
    let all: alloc::vec::Vec<Arc<RtlNic>> = CONTROLLERS.lock().clone();
    for c in all {
        c.shutdown();
    }
}

/// One console line (driver diagnostics on probe/open failures).
fn log_line(args: core::fmt::Arguments<'_>) {
    use core::fmt::Write as _;
    let _ = writeln!(narf_console::Writer, "{}", args);
}

/// PCI function number of `device` (CSI accesses carry it).
fn pci_function(device: &BusDevice) -> u32 {
    match device.addr {
        narf_bus::BusAddr::Pcie(a) => a.function as u32,
        narf_bus::BusAddr::Mmio(_) => 0,
    }
}

/// The Max_Read_Request_Size `rtl_jumbo_config` asks for: 512 bytes
/// with a jumbo MTU on VER_17..26, 4096 otherwise (r8169_main.c:2625).
const fn readrq_for(ver: u32, jumbo: bool) -> u32 {
    if jumbo && ver >= 17 && ver <= 26 {
        512
    } else {
        4096
    }
}

/// PCI interrupt types, in `pci_alloc_irq_vectors`' preference order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum IrqKind {
    MsiX,
    Msi,
    Intx,
}

/// The interrupt types `rtl_alloc_irq` (r8169_main.c:5322-5340) allows
/// for a MAC version: `PCI_IRQ_INTX` on VER_02..17, `PCI_IRQ_ALL_TYPES`
/// (MSI-X, MSI, INTx) otherwise.
fn irq_kinds(ver: u32) -> &'static [IrqKind] {
    match ver {
        2..=17 => &[IrqKind::Intx],
        _ => &[IrqKind::MsiX, IrqKind::Msi, IrqKind::Intx],
    }
}

/// The two pump channel halves `bring_up` creates.
type PumpHalves = (Producer<Frame, RX_RING_N>, Consumer<Frame, TX_RING_N>);

/// `PCI_EXP_LNKCTL_ASPM_L1` — Link Control bit 1.
const LNKCTL_ASPM_L1: u16 = 0x0002;

/// `PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L0S` as Link Control bits 1:0,
/// what `rtl_task` disables on a TX timeout.
const TX_TIMEOUT_ASPM_OFF: u16 = 0x0003;

/// A TxConfig read of all-ones: the function no longer answers (Linux
/// `rtl_task`'s `RTL_R32(tp, TxConfig) == ~0`, `rtl_init_one`'s `-EIO`).
const fn device_gone_txcfg(txcfg: u32) -> bool {
    txcfg == u32::MAX
}

/// `tp->irq_mask` (`rtl_set_irq_mask`, r8169_main.c:5314): RxOK |
/// RxErr | TxOK | TxErr | LinkChg.
const IRQ_MASK: u16 = 0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0020;

/// The receive filter at open. LINUX-GAP: Linux builds the hash from
/// the device's multicast list, which on an up interface always holds
/// the stack's own groups (IPv6 all-nodes / solicited-node, IGMP
/// all-hosts) and those of sockets. NARF's stack does not register all
/// of them (`STACK_REGISTERS_MC_GROUPS`), so a hash built from the list
/// would filter some; the driver therefore accepts all multicast
/// (`IFF_ALLMULTI`'s program) until it does.
pub(crate) fn default_rx_mode(ver: u32) -> crate::rtl8168::mac::RxMode {
    crate::rtl8168::mac::rx_mode(ver, false, true, &[])
}

fn spawn_pumps(
    device: Arc<RtlNic>,
    rx_prod: Producer<Frame, RX_RING_N>,
    tx_cons: Consumer<Frame, TX_RING_N>,
) {
    // NAPI polls on the CPU that takes the interrupt.
    let pump = r8169_napi_pump(device.clone(), rx_prod);
    match device.irq_vector() {
        Some(vector) => {
            narf_interrupts::irq_thread::spawn_irq_thread(vector, pump);
        }
        None => {
            narf_scheduler::spawn_with_spec(pump, narf_net::napi::polled_pump_spec());
        }
    }

    let d2 = device.clone();
    narf_scheduler::spawn(async move {
        r8169_tx_pump(d2, tx_cons).await;
    });

    // `dev_watchdog`: a timer every `watchdog_timeo` (5 s) that queues
    // the reset when a transmit is stuck; it stops with the device.
    let weak: alloc::sync::Weak<dyn narf_net::watchdog::NetdevWatchdog> =
        Arc::downgrade(&device) as _;
    narf_net::watchdog::DevWatchdog::start_for_device(weak, TX_TIMEOUT_NS);
}

/// `rtl8169_poll`'s budget (`NAPI_POLL_WEIGHT`).
const NAPI_BUDGET: usize = 64;

/// How long the pump sleeps on the interrupt before re-sampling the
/// link anyway (a lost LinkChg must not wedge carrier state).
const IDLE_WAIT_MS: u64 = 1000;

/// `R8169_TX_STOP_THRS` (`MAX_SKB_FRAGS + 1`, r8169_main.c:77): below
/// this many free slots Linux stops the queue and rings the doorbell.
const TX_STOP_THRS: usize = 18;

/// The interrupt + NAPI loop (Linux `rtl8169_interrupt` →
/// `rtl8169_poll`, r8169_main.c:4850-4922): read and acknowledge the
/// interrupt status; on LinkChg re-sample the link; reap TX
/// completions (`rtl_tx`); receive up to the budget (`rtl_rx`); when the
/// budget was not exhausted, sleep until the next interrupt instead of
/// polling. A function that reads all-ones is treated as gone.
async fn r8169_napi_pump(device: Arc<RtlNic>, mut rx_prod: Producer<Frame, RX_RING_N>) {
    let mut last_sample = r8169_link_sample(device.phy_status());
    let mut resample = true;
    loop {
        // Arm the wait before acknowledging: an event landing after the
        // ack raises a fresh message that resolves this waiter.
        let waiter = device.irq_vector().map(|v| {
            narf_interrupts::wait_for_irq_until(v, narf_time::Deadline::after_ms(IDLE_WAIT_MS))
        });
        // Out while a reset, suspend or resume runs on another CPU: those
        // rewrite the rings and use the same OCP window.
        let Some(pass) = device.poll_gate.enter() else {
            narf_time::sleep_ms(1).await;
            continue;
        };
        if device.suspended.load(Ordering::Acquire) {
            // Asleep: the registers do not answer until the resume, whose
            // first interrupt ends this wait.
            drop(pass);
            match waiter {
                Some(w) => {
                    let _ = w.await;
                }
                None => narf_time::sleep_ms(1).await,
            }
            resample = true;
            continue;
        }
        let status = device.ack_isr();
        if status == 0xffff {
            // `(status & 0xffff) == 0xffff` -> IRQ_NONE: not our chip
            // any more (surprise removal / D3cold).
            if last_sample.carrier {
                last_sample = crate::publish::LinkSample::DOWN;
                crate::publish::publish_link(device.ifname(), last_sample);
            }
            drop(pass);
            narf_time::sleep_ms(IDLE_WAIT_MS).await;
            continue;
        }
        if resample || status & INT_LINKCHG != 0 {
            let sample = r8169_link_sample(device.phy_status());
            if sample != last_sample {
                if sample.carrier {
                    device.link_up_hook(&sample);
                }
                last_sample = sample;
                crate::publish::publish_link(device.ifname(), sample);
            }
            resample = false;
        }
        device.reap_tx();
        let mut work = 0;
        while work < NAPI_BUDGET {
            let Some((pkt, csum)) = device.receive_with_meta() else {
                break;
            };
            work += 1;
            deliver_rx(&device, &mut rx_prod, pkt, csum);
        }
        drop(pass);
        if work == NAPI_BUDGET {
            // Budget exhausted: poll again before sleeping.
            drop(waiter);
            narf_scheduler::yield_now().await;
            continue;
        }
        match waiter {
            Some(w) => {
                if w.await.is_err() {
                    // Idle timeout: re-sample the link next pass.
                    resample = true;
                }
            }
            None => {
                // LINUX-GAP polled fallback (no MSI-X / MSI; NARF has no
                // driver INTx routing): 1 ms cadence.
                narf_time::sleep_ms(1).await;
                resample = true;
            }
        }
    }
}

/// Hand one received frame to the stack (and the ring mirror).
fn deliver_rx(
    device: &RtlNic,
    rx_prod: &mut Producer<Frame, RX_RING_N>,
    pkt: alloc::vec::Vec<u8>,
    csum: RxCsumResult,
) {
    // An allocation failure drops the frame and counts it, as `rtl_rx`
    // does when `napi_alloc_skb` fails (r8169_main.c:4816-4820).
    let Ok(dma_buf) = narf_io::alloc_staging(pkt.len(), DomainId::DRIVER_0) else {
        device.rx_dropped.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let mut frame = Frame::new(dma_buf, pkt.len() as u32);
    frame.payload_mut().copy_from_slice(&pkt);
    // RX checksum verification from the descriptor: only `Ok` marks
    // the checksums verified; `Fail` and `None` both leave the flags
    // clear so the stack re-checks.
    let mut rx_meta = narf_net::RxMeta::default();
    if csum == RxCsumResult::Ok {
        rx_meta.csum_l3 = true;
        rx_meta.csum_l4 = true;
    }
    frame.set_rx_meta(rx_meta);
    // RX fan-out (issue #784): an attached ring consumer gets a
    // pristine pre-dispatch copy; the original goes to the kernel
    // stack in place. The mirror is non-blocking.
    let name = device.ifname();
    crate::publish::dispatch_rx(
        name,
        &mut frame,
        crate::publish::rx_mirror_attached(name),
        |mirror| {
            let _ = rx_prod.try_send(mirror);
        },
    );
}

async fn r8169_tx_pump(device: Arc<RtlNic>, mut tx_cons: Consumer<Frame, TX_RING_N>) {
    while let Ok(frame) = tx_cons.recv().await {
        let _ = device.transmit(frame.payload(), &TxMeta::plain());
    }
}

/// The core transmit watchdog's view of the device (`dev_watchdog` +
/// `rtl8169_tx_timeout` → `rtl_task`'s reset).
impl narf_net::watchdog::NetdevWatchdog for RtlNic {
    /// A TX descriptor waited past `TX_TIMEOUT_NS` with carrier up and no
    /// recovery in progress.
    fn tx_timed_out(&self, now: u64) -> bool {
        if self.recovering.load(Ordering::Acquire) || !self.is_up() {
            return false;
        }
        if !r8169_link_sample(self.phy_status()).carrier {
            return false;
        }
        let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
        tx_stalled(&self.tx_posted_at.lock(), now, timeout)
    }

    /// Count the timeout and schedule the reset (Linux
    /// `rtl8169_tx_timeout` -> `rtl_schedule_task`): the reset waits on
    /// the chip, so it runs as its own task.
    fn tx_timeout(&self) {
        self.tx_timeouts.fetch_add(1, Ordering::Relaxed);
        let me = self.self_ref.lock().as_ref().and_then(|w| w.upgrade());
        if let Some(nic) = me {
            narf_scheduler::spawn(async move {
                nic.tx_timeout_work().await;
            });
        }
    }
}

/// Register the driver with the bus's match table. Single match —
/// `(0x10EC, 0x8168)` covers the entire RTL8168 / RTL8111 family
/// since Realtek keeps the PCI ID stable across silicon revisions.
pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "r8169",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: RTL_VENDOR,
            device: RTL_DEV_8168,
        },
        probe,
    });
}

/// One probed port, as the net stack sees it.
///
/// This owns its `Arc<RtlNic>` rather than looking the controller up
/// in a module-level static. That is what makes multiple ports work:
/// `Interface::rx_ring` / `tx_ring` return references borrowed from
/// `&self`, so an interface with no storage of its own has to hand
/// back a `static` — and every instance would then share one pair of
/// rings, with the second port's frames landing in the first port's
/// queue (i40e's `I40eNicIface` pattern).
#[derive(Debug)]
pub struct Rtl8168Nic {
    /// This port's controller; the rings are borrowed out of it.
    nic: Arc<RtlNic>,
    /// Pre-publish fallback name, used by [`narf_net::Interface::name`]
    /// before probe publishes the dynamic `eth%d` name.
    name: &'static str,
}

/// `OffloadCapabilities` matching a validated MTU program: TX
/// checksum + TSO follow the program; RX checksum and VLAN
/// insertion are never touched by Linux's `fix_features` rules
/// and stay advertised. TSO and TX checksum stay advertised on
/// csum-v1 chips too, as Linux keeps `NETIF_F_TSO` / `NETIF_F_IP_CSUM`
/// there: `tx_plan` finishes IPv6 checksums in software and refuses
/// IPv6 TSO, which the v1 engine cannot segment (no `NETIF_F_TSO6`).
fn offloads_for_program(program: crate::features::MtuProgram) -> narf_net::OffloadCapabilities {
    narf_net::OffloadCapabilities {
        tx_checksum: program.tx_checksum,
        rx_checksum: true,
        max_tso_bytes: if program.tso { TX_BUF_LEN as u32 } else { 0 },
        vlan_insert: true,
    }
}

/// Current (TX checksum, TSO) advertisement for `nic`, derived from
/// its programmed MTU (Linux `rtl8169_fix_features` rules, via
/// `features::mtu_transition`). A stored MTU that somehow fails
/// validation withdraws TX offload (fail-closed — unreachable, since
/// the hook only stores validated values).
fn current_tx_offloads(nic: &RtlNic) -> (bool, bool) {
    let mtu = *nic.mtu.lock();
    crate::features::mtu_transition(nic.mac_version, mtu)
        .map(|p| (p.tx_checksum, p.tso))
        .unwrap_or((false, false))
}

/// Linux `EINVAL` for a rejected MTU (see `netlink_route.rs`).
const EINVAL: i32 = 22;

/// `iface::DeviceControl` for the r8169 family — the driver side of
/// `ndo_change_mtu`, `ndo_set_mac_address` and `ndo_set_rx_mode`. A
/// proposed MTU validates against the version range, programs the
/// hardware switch and republishes the offload advertisement; a new
/// station address is programmed with `rtl_rar_set`; promiscuous /
/// all-multicast / the multicast list are programmed with
/// `rtl_set_rx_mode`. A rejected MTU (`EINVAL`) leaves registry
/// metadata and hardware unchanged (the `configure_device` contract:
/// the hook runs before commit). The hook compares against the
/// controller's programmed state, not the registry's, so a commit that
/// lost a race to a rebind self-heals on the next request.
#[derive(Debug)]
pub struct RtlMtuControl {
    controller: Arc<RtlNic>,
    name: &'static str,
}

impl narf_net::iface::DeviceControl for RtlMtuControl {
    fn nic(&self) -> Option<&dyn narf_net::nic::NicControl> {
        Some(self)
    }
    fn configure(&self, config: &narf_net::iface::DeviceConfig) -> Result<(), i32> {
        let nic = &self.controller;
        // MTU first: a rejected MTU (`-EINVAL`) changes nothing.
        if config.mtu != *nic.mtu.lock() {
            let program =
                crate::features::mtu_transition(nic.mac_version, config.mtu).map_err(|_| EINVAL)?;
            nic.program_mtu(program);
            *nic.mtu.lock() = program.mtu;
            narf_net::iface::set_offloads(self.name, offloads_for_program(program));
        }
        // ndo_set_mac_address (`rtl_set_mac_address`): the stack has
        // validated the address (`eth_prepare_mac_addr_change`); the
        // driver programs the RX unicast filter.
        if config.mac != nic.mac() {
            nic.set_mac(config.mac);
        }
        // ndo_set_rx_mode (`rtl_set_rx_mode`).
        let multicast: alloc::vec::Vec<[u8; 6]> = config
            .addresses
            .iter()
            .filter(|a| !a.unicast)
            .map(|a| a.addr)
            .collect();
        nic.set_rx_filter(config.promiscuous, config.all_multicast, &multicast);
        Ok(())
    }
}

/// The receive filter for a stack request: Linux's `rtl_set_rx_mode`
/// computation, with all-multicast forced while the stack's own groups
/// are not in the list (LINUX-GAP, see [`default_rx_mode`]). The RTL8126
/// and RTL8127 use it too.
pub(crate) fn rx_mode_for(
    ver: u32,
    promisc: bool,
    allmulti: bool,
    multicast: &[[u8; 6]],
) -> crate::rtl8168::mac::RxMode {
    crate::rtl8168::mac::rx_mode(
        ver,
        promisc,
        allmulti || !STACK_REGISTERS_MC_GROUPS,
        multicast,
    )
}

impl narf_net::Interface for Rtl8168Nic {
    fn name(&self) -> &str {
        // The dynamic `eth%d` name once published (issue #784); the
        // old frame-ring name before probe gets that far.
        let n = self.nic.ifname();
        if n.is_empty() {
            self.name
        } else {
            n
        }
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.mac()
    }
    fn mtu(&self) -> u32 {
        *self.nic.mtu.lock()
    }
    fn link_up(&self) -> bool {
        self.nic.is_up() && r8169_link_sample(self.nic.phy_status()).carrier
    }
    fn offloads(&self) -> narf_net::OffloadCapabilities {
        // The TSO byte cap is the TX slot buffer: a TSO packet is
        // one frame copied into one slot. (Whether the chip takes
        // the v2 or v1 descriptor layout is a controller property,
        // not an interface capability; v1 chips refuse IPv6 TSO in
        // `tx_plan`, as Linux gives them no TSO6.) TX offload follows the
        // programmed MTU (#1276); RX checksum + VLAN insertion
        // are never withdrawn by the fix_features rules.
        let mtu = *self.nic.mtu.lock();
        crate::features::mtu_transition(self.nic.mac_version, mtu)
            .map(offloads_for_program)
            .unwrap_or(narf_net::OffloadCapabilities {
                tx_checksum: false,
                rx_checksum: true,
                max_tso_bytes: 0,
                vlan_insert: true,
            })
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        // Ring consumer attached: enable the RX mirror (e1000's
        // `rx_mirror_enabled` moment), keyed by this port's own
        // published name.
        crate::publish::note_rx_mirror_attached(self.nic.ifname());
        &self.nic.rx_ipc_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.nic.tx_ipc_ring
    }
}

/// AN MMD EEE advertisement word (7.60/7.61, `features::EEE_ADV_*`)
/// to native LINK_* modes for ethtool: 100TX -> LINK_100_FULL,
/// 1000T -> LINK_1000_FULL. Higher speeds belong to the
/// multi-gig families' own control surfaces, not r8169's.
fn eee_modes_from_adv_word(word: u16) -> u32 {
    let mut modes = 0;
    if word & crate::features::EEE_ADV_100TX != 0 {
        modes |= narf_net::nic::LINK_100_FULL;
    }
    if word & crate::features::EEE_ADV_1000T != 0 {
        modes |= narf_net::nic::LINK_1000_FULL;
    }
    modes
}

/// EEE modes this chip can advertise, from its LPI caps
/// (Linux `rtl8169_get_lpi_caps`): none below VER_34, so
/// ethtool must not claim EEE there (the NicControl default
/// would, from supported_link_modes alone).
fn eee_supported_modes_for(caps: crate::features::EeeCaps) -> u32 {
    let mut modes = 0;
    if caps.fd_100 {
        modes |= narf_net::nic::LINK_100_FULL;
    }
    if caps.fd_1000 {
        modes |= narf_net::nic::LINK_1000_FULL;
    }
    modes
}

/// The ethtool limits r8169 honestly reports: one queue, fixed
/// rings, gigabit link modes, WoL `WAKE_ANY`, no RSS/channels.
fn r8169_ethtool_bounds() -> narf_net::nic::SettingsBounds {
    narf_net::nic::SettingsBounds {
        max_queues: 1,
        rx_ring: narf_net::nic::RingBounds {
            min: RING_LEN as u32,
            max: RING_LEN as u32,
            multiple: 1,
        },
        tx_ring: narf_net::nic::RingBounds {
            min: RING_LEN as u32,
            max: RING_LEN as u32,
            multiple: 1,
        },
        coalesce_max: 0,
        rss_key_len: 0,
        rss_indirection_len: 0,
        link_modes: 0x1f,
        forced_link_modes: 0x0f,
        forced_rejects_eee: false,
        wake_modes: u32::from(crate::features::WolOpts::ANY.0),
        other_channels: None,
    }
}

/// SWOL `wolopts` validation: only the `WAKE_ANY` set Linux
/// `rtl8169_set_wol` accepts (no WAKE_MAGICSECURE/SecureOn).
pub(crate) fn wol_opts_from_ethtool(wolopts: u32) -> Option<crate::features::WolOpts> {
    if wolopts & !u32::from(crate::features::WolOpts::ANY.0) != 0 {
        return None;
    }
    Some(crate::features::WolOpts(wolopts as u8))
}

/// Ethtool statistics rows for r8169: the hardware tally dump
/// (Linux `rtl8169_get_ethtool_stats` over `rtl8169_update_counters`)
/// plus the software RX error counters `rtl_rx` maintains. A missing
/// tally (receiver disabled / chip in PCI power-save, where Linux
/// skips the dump) reports the tally rows as zero rather than
/// fabricating or failing the whole surface; the software rows are
/// always live.
fn r8169_statistics(
    tally: Option<crate::rtl8168::mac::Tally>,
    rx_sw: (u64, u64, u64, u64),
) -> alloc::vec::Vec<narf_net::nic::Statistic> {
    let t = tally.unwrap_or_default();
    let (rx_errors, rx_length_errors, rx_crc_errors, rx_dropped) = rx_sw;
    [
        ("tx_packets", t.tx_packets),
        ("rx_packets", t.rx_packets),
        ("tx_errors", t.tx_errors),
        ("rx_errors", u64::from(t.rx_errors) + rx_errors),
        ("rx_missed", u64::from(t.rx_missed)),
        ("align_errors", u64::from(t.align_errors)),
        ("tx_one_collision", u64::from(t.tx_one_collision)),
        ("tx_multi_collision", u64::from(t.tx_multi_collision)),
        ("rx_unicast", t.rx_unicast),
        ("rx_broadcast", t.rx_broadcast),
        ("rx_multicast", u64::from(t.rx_multicast)),
        ("tx_aborted", u64::from(t.tx_aborted)),
        ("tx_underrun", u64::from(t.tx_underrun)),
        ("rx_length_errors", rx_length_errors),
        ("rx_crc_errors", rx_crc_errors),
        ("rx_dropped", rx_dropped),
    ]
    .into_iter()
    .map(|(name, value)| narf_net::nic::Statistic {
        name: alloc::string::String::from(name),
        value,
    })
    .collect()
}

/// Ethtool control surface (tracker #3751 remainder 1): r8169 had
/// no `NicControl` at all, so GWOL/SWOL answered -EOPNOTSUPP even
/// though the WoL programming (`set_wol_opts`/`wol_opts`, Linux
/// `__rtl8169_set_wol`/`rtl8169_get_wol`) exists. This wires WoL
/// honestly: `supported` is `WolOpts::ANY` (WAKE_PHY/UCAST/MCAST/
/// BCAST/MAGIC, the set Linux reports), `wolopts` is the last
/// programmed set. Statistics are wired from the tally dump;
/// settings keep the trait default (-EOPNOTSUPP), EEE
/// status/supported modes are wired below, and
/// runtime PM stays gated on Daniel's r8169 runtime-PM call.
impl narf_net::nic::NicControl for RtlMtuControl {
    fn channels_supported(&self) -> bool {
        false
    }
    fn rss_supported(&self) -> bool {
        // RSS is 8127-only, as in Linux; this is the gigabit part.
        false
    }
    fn fixed_rings(&self) -> Option<(u32, u32)> {
        Some((RING_LEN as u32, RING_LEN as u32))
    }
    fn supported_link_modes(&self) -> u32 {
        // 10/100 half+full, 1000 full (native LINK_* bits 0..=4).
        0x1f
    }
    fn bounds(&self) -> narf_net::nic::SettingsBounds {
        r8169_ethtool_bounds()
    }
    fn eee_supported_modes(&self) -> u32 {
        eee_supported_modes_for(self.controller.eee_caps())
    }
    fn eee_status(&self) -> Result<narf_net::nic::EeeStatus, i32> {
        Ok(self.controller.eee_status())
    }
    fn wol(&self) -> Result<narf_net::nic::WolInfo, i32> {
        Ok(narf_net::nic::WolInfo {
            supported: u32::from(crate::features::WolOpts::ANY.0),
            wolopts: u32::from(self.controller.wol_opts().0),
            sopass: [0; 6],
        })
    }
    /// Linux `rtl8169_get_pauseparam`: the effective (post-jumbo
    /// withdrawal) advertisement.
    fn pause_status(&self) -> Result<narf_net::nic::Pause, i32> {
        Ok(self.controller.effective_pause())
    }
    fn set_pauseparam(&self, pause: narf_net::nic::Pause) -> Result<(), i32> {
        self.controller.set_pause(pause)
    }
    fn statistics(&self) -> Result<alloc::vec::Vec<narf_net::nic::Statistic>, i32> {
        Ok(r8169_statistics(
            self.controller.tally(),
            self.controller.rx_error_counters(),
        ))
    }
    fn set_wol(&self, wol: narf_net::nic::WolInfo) -> Result<(), i32> {
        let opts = wol_opts_from_ethtool(wol.wolopts).ok_or(22)?;
        self.controller.set_wol_opts(opts).map_err(|_| 5)?;
        // `__rtl8169_set_wol`: with it the bus arms PME in D3.
        if let Some((cap, device)) = &self.controller.bus {
            let _ = narf_bus::wakeup::device_set_wakeup_enable(cap, device, wol.wolopts != 0);
        }
        Ok(())
    }
}

impl crate::HwNic for Rtl8168Nic {
    fn name(&self) -> &'static str {
        let n = self.nic.ifname();
        if n.is_empty() {
            self.name
        } else {
            n
        }
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.mac()
    }
    fn mtu(&self) -> u32 {
        *self.nic.mtu.lock()
    }
    fn link_up(&self) -> bool {
        self.nic.is_up() && r8169_link_sample(self.nic.phy_status()).carrier
    }
    fn model(&self) -> crate::NicModel {
        crate::NicModel::RealtekRtl8168
    }
    fn caps(&self) -> crate::NicCaps {
        let (tx_checksum, tso) = current_tx_offloads(&self.nic);
        let mut caps = crate::NicCaps::RX_CSUM | crate::NicCaps::VLAN_TAGGING;
        if tx_checksum {
            caps = caps | crate::NicCaps::TX_CSUM;
        }
        if tso {
            caps = caps | crate::NicCaps::TSO;
        }
        caps
    }
    fn ring_capacity(&self) -> usize {
        RING_LEN
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        <Self as narf_net::Interface>::rx_ring(self)
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        <Self as narf_net::Interface>::tx_ring(self)
    }
}

/// Largest tagged frame a chip of this MAC version may transmit:
/// its jumbo MTU as a frame, plus one VLAN tag. Unknown version
/// takes Linux's 9K default.
fn max_tagged_frame(version: Option<u32>) -> u32 {
    let ver = version.unwrap_or(0);
    crate::features::frame_for_mtu(crate::features::jumbo_max_mtu(ver)) + 4
}

/// Number of probed controllers (issue #795).
pub fn instance_count() -> usize {
    CONTROLLERS.lock().len()
}

/// `true` once at least one controller has been probed.
pub fn is_probed() -> bool {
    !CONTROLLERS.lock().is_empty()
}

/// The probed controller at `index`, if it exists. The index is the
/// cookie probe assigned (see `CONTROLLERS`); it is stable for the
/// kernel lifetime because the vec never shrinks.
pub fn controller(index: usize) -> Option<Arc<RtlNic>> {
    CONTROLLERS.lock().get(index).cloned()
}

/// Test-side accessor: run `f` against the probed controller at
/// `index` (i40e shape).
pub fn with_controller<R>(index: usize, f: impl FnOnce(&RtlNic) -> R) -> Option<R> {
    CONTROLLERS.lock().get(index).map(|a| f(a))
}

#[cfg(any(test, feature = "builtin"))]
mod tests {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use narf_io::alloc_coherent;

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::{
        channel, tx_note_completed, tx_stalled, Desc, DmaBuffer, DomainId, Frame, IrqSafeSpinLock,
        MmioRegion, RtlNic, TxMeta, CR_RE, CR_TE, RCR_AB, RCR_AM, RCR_APM, RCR_MXDMA_UNLIMITED,
        RCR_RXFTH_NONE, REG_CR, REG_IMR, REG_RCR, REG_RDSAR, REG_RMS, REG_TCR, REG_TNPDS,
        RING_BYTES, RING_LEN, RXD_EOR, RXD_OWN, RX_BUF_LEN, RX_RING_N, TCR_IFG_STD,
        TCR_MXDMA_UNLIMITED, TX_BUF_LEN, TX_RING_N, TX_TIMEOUT_NS,
    };

    #[cfg(target_arch = "x86_64")]
    fn smoke_r8169_link_sample_decodes() -> TestResult {
        use super::{
            r8169_link_sample, PHYSTAT_1000BPSF, PHYSTAT_100BPS, PHYSTAT_10BPS, PHYSTAT_FULLDUP,
            PHYSTAT_LINKSTS,
        };
        use narf_net::iface::LinkDuplex;
        // The bytes are built from the PHYStatus map in this
        // file (0x6C: bit 1 LinkSts, bit 0 FullDup, bit 2 10M,
        // bit 3 100M, bit 4 1000M): only those bits prove a rate.
        let up_1g = r8169_link_sample(PHYSTAT_LINKSTS | PHYSTAT_FULLDUP | PHYSTAT_1000BPSF);
        if !up_1g.carrier
            || up_1g.speed_mbps != Some(1000)
            || up_1g.duplex != Some(LinkDuplex::Full)
        {
            return TestResult::Fail("r8169 1G full-duplex PHYStatus word decoded wrong");
        }
        let up_100h = r8169_link_sample(PHYSTAT_LINKSTS | PHYSTAT_100BPS);
        if !up_100h.carrier
            || up_100h.speed_mbps != Some(100)
            || up_100h.duplex != Some(LinkDuplex::Half)
        {
            return TestResult::Fail("r8169 100M half-duplex PHYStatus word decoded wrong");
        }
        let up_10 = r8169_link_sample(PHYSTAT_LINKSTS | PHYSTAT_FULLDUP | PHYSTAT_10BPS);
        if up_10.speed_mbps != Some(10) {
            return TestResult::Fail("r8169 10M PHYStatus word decoded wrong");
        }
        // Link up with no speed bit: carrier is real, the rate
        // is not proven — never a guessed rate.
        let up_norate = r8169_link_sample(PHYSTAT_LINKSTS | PHYSTAT_FULLDUP);
        if !up_norate.carrier || up_norate.speed_mbps.is_some() {
            return TestResult::Fail("r8169 link-up without a speed bit must not guess a rate");
        }
        // Every speed bit without LinkSts must not read as up.
        let no_link =
            r8169_link_sample(PHYSTAT_FULLDUP | PHYSTAT_1000BPSF | PHYSTAT_100BPS | PHYSTAT_10BPS);
        if no_link.carrier || no_link.speed_mbps.is_some() {
            return TestResult::Fail("r8169 PHYStatus without LinkSts must read as down");
        }
        if r8169_link_sample(0) != crate::publish::LinkSample::DOWN {
            return TestResult::Fail("r8169 zero PHYStatus must read as DOWN");
        }
        TestResult::Pass
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("drivers/net/r8169", smoke_r8169_link_sample_decodes);

    fn smoke_r8169_ethtool_wol_surface() -> TestResult {
        use super::{r8169_ethtool_bounds, wol_opts_from_ethtool};
        let b = r8169_ethtool_bounds();
        // WAKE_PHY|UCAST|MCAST|BCAST|MAGIC = 0x2f, gigabit modes,
        // one queue, fixed rings, no RSS.
        if b.wake_modes != 0x2f
            || b.link_modes != 0x1f
            || b.max_queues != 1
            || b.rx_ring.min != RING_LEN as u32
            || b.rx_ring.max != RING_LEN as u32
            || b.rss_key_len != 0
            || b.other_channels.is_some()
        {
            return TestResult::Fail("r8169 ethtool bounds wrong");
        }
        match wol_opts_from_ethtool(0x20) {
            Some(o) if o.contains(crate::features::WolOpts::MAGIC) => {}
            _ => return TestResult::Fail("WAKE_MAGIC must map to WolOpts::MAGIC"),
        }
        // WAKE_MAGICSECURE (1<<6) and WAKE_FILTER (1<<4) are not
        // in the Linux r8169 supported set.
        if wol_opts_from_ethtool(1 << 6).is_some() || wol_opts_from_ethtool(1 << 4).is_some() {
            return TestResult::Fail("unsupported WAKE bits accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_ethtool_wol_surface);

    fn smoke_r8169_ethtool_eee_modes() -> TestResult {
        use super::{eee_modes_from_adv_word, eee_supported_modes_for};
        use crate::features::{eee_lpi_caps, EEE_ADV_1000T, EEE_ADV_100TX};
        // 7.60/7.61 words -> native modes.
        if eee_modes_from_adv_word(0) != 0
            || eee_modes_from_adv_word(EEE_ADV_100TX) != narf_net::nic::LINK_100_FULL
            || eee_modes_from_adv_word(EEE_ADV_100TX | EEE_ADV_1000T)
                != narf_net::nic::LINK_100_FULL | narf_net::nic::LINK_1000_FULL
        {
            return TestResult::Fail("EEE adv word mode mapping wrong");
        }
        // Supported modes follow the MAC version: none pre-VER_34
        // (and the VER_37/39 carve-outs), 100+1000 from VER_40.
        if eee_supported_modes_for(eee_lpi_caps(17)) != 0
            || eee_supported_modes_for(eee_lpi_caps(37)) != 0
            || eee_supported_modes_for(eee_lpi_caps(40))
                != narf_net::nic::LINK_100_FULL | narf_net::nic::LINK_1000_FULL
        {
            return TestResult::Fail("EEE supported modes by version wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_ethtool_eee_modes);

    fn smoke_r8169_ethtool_statistics() -> TestResult {
        use super::r8169_statistics;
        let tally = crate::rtl8168::mac::Tally {
            tx_packets: 11,
            rx_packets: 13,
            tx_errors: 2,
            rx_errors: 3,
            rx_missed: 4,
            align_errors: 5,
            tx_one_collision: 6,
            tx_multi_collision: 7,
            rx_unicast: 8,
            rx_broadcast: 9,
            rx_multicast: 10,
            tx_aborted: 1,
            tx_underrun: 2,
        };
        let rows = r8169_statistics(Some(tally), (100, 101, 102, 103));
        let get = |name: &str| rows.iter().find(|r| r.name == name).map(|r| r.value);
        if rows.len() != 16
            || get("tx_packets") != Some(11)
            || get("rx_packets") != Some(13)
            || get("rx_errors") != Some(103)
            || get("rx_missed") != Some(4)
            || get("rx_length_errors") != Some(101)
            || get("rx_crc_errors") != Some(102)
            || get("rx_dropped") != Some(103)
        {
            return TestResult::Fail("r8169 ethtool statistics rows wrong");
        }
        // No tally dump (receiver disabled): tally rows zero,
        // software rows still live.
        let rows = r8169_statistics(None, (1, 2, 3, 4));
        let get = |name: &str| rows.iter().find(|r| r.name == name).map(|r| r.value);
        if get("tx_packets") != Some(0) || get("rx_errors") != Some(1) {
            return TestResult::Fail("r8169 statistics without tally wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_ethtool_statistics);

    fn smoke_r8169_tx_stall_detection() -> TestResult {
        let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
        let mut posted = [0u64; RING_LEN];
        if tx_stalled(&posted, 1_000_000, timeout) {
            return TestResult::Fail("r8169 idle TX ring reported stalled");
        }
        let now = 10_000_000u64;
        posted[5] = now;
        if tx_stalled(&posted, now + timeout, timeout) {
            return TestResult::Fail("r8169 TX stall fired at exactly the timeout");
        }
        if !tx_stalled(&posted, now + timeout + 1, timeout) {
            return TestResult::Fail("r8169 TX stall did not fire past the timeout");
        }
        // A second, later post does not mask the older stuck one...
        posted[6] = now + 100;
        if !tx_stalled(&posted, now + timeout + 1, timeout) {
            return TestResult::Fail("r8169 later TX post masked the stuck descriptor");
        }
        // ...and completing the oldest clears the stall once nothing
        // aged remains.
        tx_note_completed(&mut posted, 5, now);
        if tx_stalled(&posted, now + timeout + 1, timeout) {
            return TestResult::Fail("r8169 TX stall survived completing the stuck slot");
        }
        // A completion stamped for a different post leaves the
        // current post's stamp alone.
        tx_note_completed(&mut posted, 6, now);
        if posted[6] == 0 {
            return TestResult::Fail("r8169 completion cleared a different post's stamp");
        }
        tx_note_completed(&mut posted, 6, now + 100);
        if tx_stalled(&posted, now + timeout + 1, timeout) {
            return TestResult::Fail("r8169 empty TX ring reported stalled");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_tx_stall_detection);

    /// Fake RTL8168 for the TX-timeout fixture: a 4 KiB MMIO backing
    /// page plus a sleep-pump that emulates the two hardware
    /// behaviours recovery depends on — CR.RST self-clear
    /// (datasheet §2.3 Table 3) and TX descriptor completion (OWN
    /// clear) once the test arms it. Built from the spec (register
    /// offsets, reset semantics), never from the implementation's
    /// constants.
    static FIXTURE_MMIO: AtomicU64 = AtomicU64::new(0);
    static FIXTURE_COMPLETE_TX: AtomicBool = AtomicBool::new(false);
    static FIXTURE_PUMP_REGISTERED: AtomicBool = AtomicBool::new(false);

    fn fixture_pump() {
        let base = FIXTURE_MMIO.load(Ordering::Acquire);
        if base == 0 {
            return;
        }
        // SAFETY: fixture-owned fake MMIO; base is published by the
        // fixture and cleared on drop. The backing page is 4 KiB, so
        // every register offset below is in bounds.
        unsafe {
            let cr = core::ptr::read_volatile((base + super::REG_CR) as *const u8);
            if cr & super::CR_RST != 0 {
                core::ptr::write_volatile((base + super::REG_CR) as *mut u8, cr & !super::CR_RST);
            }
            if FIXTURE_COMPLETE_TX.load(Ordering::Acquire) {
                let tnpds_lo =
                    core::ptr::read_volatile((base + super::REG_TNPDS) as *const u32) as u64;
                let tnpds_hi =
                    core::ptr::read_volatile((base + super::REG_TNPDS + 4) as *const u32) as u64;
                let ring = (tnpds_hi << 32) | tnpds_lo;
                if ring != 0 {
                    for slot in 0..super::RING_LEN {
                        let desc = narf_memory::PhysAddr::new(
                            ring + (slot * core::mem::size_of::<Desc>()) as u64,
                        );
                        // SAFETY: fixture-owned DMA ring; slot bounded.
                        let word0 = desc.kernel_ptr::<u32>();
                        if core::ptr::read_volatile(word0) & super::TXD_OWN != 0 {
                            let word0_mut = desc.kernel_mut_ptr::<u32>();
                            let flags = core::ptr::read_volatile(word0_mut);
                            core::ptr::write_volatile(word0_mut, flags & !super::TXD_OWN);
                        }
                    }
                }
            }
        }
    }

    struct TxTimeoutFixture {
        device: RtlNic,
        _mmio_mem: DmaBuffer,
    }

    impl TxTimeoutFixture {
        fn new() -> Self {
            // 4 KiB fake BAR2 (register window is 0x00..0xEF).
            let mut mem = alloc_coherent(4096, DomainId::DRIVER_0).unwrap();
            mem.as_mut_slice().fill(0);
            let csr = MmioRegion {
                phys: mem.phys_addr(),
                virt: mem.as_mut_ptr() as u64,
                len: mem.len() as u64,
                kind: narf_bus::BarKind::Mmio32 {
                    prefetchable: false,
                },
            };
            // SAFETY: fixture-owned MMIO backing.
            unsafe {
                csr.write8(super::REG_PHYSTAT, super::PHYSTAT_LINKSTS);
            }
            FIXTURE_MMIO.store(csr.virt, Ordering::Release);
            if !FIXTURE_PUMP_REGISTERED.swap(true, Ordering::AcqRel) {
                narf_scheduler::sleep_pumps::register_nested_only(fixture_pump);
            }
            let tx_ring = alloc_coherent(RING_BYTES, DomainId::DRIVER_0).unwrap();
            let rx_ring = alloc_coherent(RING_BYTES, DomainId::DRIVER_0).unwrap();
            let mut tx_pool = alloc::vec::Vec::with_capacity(RING_LEN);
            for _ in 0..RING_LEN {
                tx_pool.push(alloc_coherent(TX_BUF_LEN, DomainId::DRIVER_0).unwrap());
            }
            let mut rx_pool = alloc::vec::Vec::with_capacity(RING_LEN);
            for _ in 0..RING_LEN {
                rx_pool.push(alloc_coherent(RX_BUF_LEN, DomainId::DRIVER_0).unwrap());
            }
            let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
            let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();
            let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
            let device = RtlNic {
                counters: alloc_coherent(64, DomainId::DRIVER_0).unwrap(),
                mmio: csr,
                tx_ring,
                tx_pool,
                tx_head: IrqSafeSpinLock::new(super::TxCursor::default()),
                tx_posted_at: IrqSafeSpinLock::new([0; RING_LEN]),
                tx_timeouts: AtomicU64::new(0),
                tx_resets: AtomicU64::new(0),
                rx_errors: AtomicU64::new(0),
                rx_length_errors: AtomicU64::new(0),
                rx_crc_errors: AtomicU64::new(0),
                rx_dropped: AtomicU64::new(0),
                recovering: AtomicBool::new(false),
                tx_epoch: AtomicU64::new(0),
                rx_ring,
                rx_pool,
                rx_head: IrqSafeSpinLock::new(0),
                mac: IrqSafeSpinLock::new(mac),
                perm_mac: IrqSafeSpinLock::new(mac),
                bus: None,
                txcfg: 0x380 << 20,
                cp_cmd: 0x0020,
                dash_type: crate::rtl8168::mac::DashType::None,
                dash_enabled: false,
                aspm_manageable: AtomicBool::new(false),
                clk: IrqSafeSpinLock::new(None),
                rx_mode: IrqSafeSpinLock::new(super::default_rx_mode(17)),
                up: AtomicBool::new(true),
                counters_inited: AtomicBool::new(false),
                aspm_off_logged: AtomicBool::new(false),
                pause: IrqSafeSpinLock::new(narf_net::nic::Pause {
                    autoneg: true,
                    rx: true,
                    tx: true,
                }),
                pause_withdrawn: AtomicBool::new(false),
                pump_halves: IrqSafeSpinLock::new(None),
                self_ref: IrqSafeSpinLock::new(None),
                mac_version: Some(17),
                csum_v2: false,
                mtu: IrqSafeSpinLock::new(1500),
                wol_opts: IrqSafeSpinLock::new(crate::features::WolOpts::NONE),
                link_up: true,
                suspended: AtomicBool::new(false),
                poll_gate: narf_net::napi::PollGate::new(),
                irq_vector: IrqSafeSpinLock::new(None),
                msix: IrqSafeSpinLock::new(None),
                msi: IrqSafeSpinLock::new(None),
                // Fixture-owned MMIO backing is this instance's address;
                // no second fixture shares it, so the probe-time
                // duplicate-bind refusal can never fire here.
                addr: narf_bus::BusAddr::Mmio(mem.phys_addr()),
                ifname: crate::publish::IfName::new(),
                rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
                tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
            };
            // Bring-up register program (steps 4–5c), minus the IRQ
            // install and the PHY table: C+CR, CR, TX/RX rings.
            let tx_phys = device.tx_ring.dma_addr().raw();
            let rx_ring_phys = device.rx_ring.dma_addr().raw();
            // SAFETY: fixture-owned fake MMIO.
            unsafe {
                let mut regs = crate::features::MmioRegs(&device.mmio);
                crate::features::apply_cplus(&mut regs, false, true);
                device.mmio.write8(REG_CR, CR_TE | CR_RE);
                device.mmio.write32(REG_TNPDS, tx_phys as u32);
                device.mmio.write32(REG_TNPDS + 4, (tx_phys >> 32) as u32);
                device
                    .mmio
                    .write32(REG_TCR, TCR_MXDMA_UNLIMITED | TCR_IFG_STD);
                device
                    .mmio
                    .write8(super::REG_9346CR, super::EEM_CONFIG_WRITE);
                let mut regs = crate::features::MmioRegs(&device.mmio);
                let ver = device.mac_version.unwrap_or(0);
                let jumbo = crate::features::jumbo_config(ver, true);
                crate::features::apply_jumbo_config(&mut regs, ver, true);
                let tagged_max = super::max_tagged_frame(device.mac_version);
                let mtps = jumbo
                    .mtps_override
                    .unwrap_or_else(|| crate::features::mtps_for_frame(tagged_max));
                device.mmio.write8(super::REG_MTPS, mtps);
                device.mmio.write8(super::REG_9346CR, super::EEM_NORMAL);
            }
            // Prime the RX descriptors from the pool (bring-up step 5b).
            for (i, buf) in device.rx_pool.iter().enumerate().take(RING_LEN) {
                let buf_phys = buf.dma_addr().raw();
                let mut flags = RXD_OWN | (RX_BUF_LEN as u32 & 0x3FFF);
                if i == RING_LEN - 1 {
                    flags |= RXD_EOR;
                }
                let d = Desc {
                    flags_len: flags,
                    vlan: 0,
                    addr_lo: buf_phys as u32,
                    addr_hi: (buf_phys >> 32) as u32,
                };
                // SAFETY: fixture-owned DMA ring.
                unsafe {
                    core::ptr::write_volatile(
                        (device.rx_ring).cpu_mut_ptr_at::<Desc>(
                            (rx_ring_phys + (i * 16) as u64) - (device.rx_ring).dma_addr().raw(),
                        ),
                        d,
                    );
                }
            }
            // SAFETY: fixture-owned fake MMIO.
            unsafe {
                device.mmio.write32(REG_RDSAR, rx_ring_phys as u32);
                device
                    .mmio
                    .write32(REG_RDSAR + 4, (rx_ring_phys >> 32) as u32);
                device.mmio.write16(REG_RMS, RX_BUF_LEN as u16);
                device.mmio.write32(
                    REG_RCR,
                    RCR_APM | RCR_AM | RCR_AB | RCR_MXDMA_UNLIMITED | RCR_RXFTH_NONE,
                );
                device.mmio.write16(REG_IMR, 0);
            }
            core::mem::drop(rx_prod);
            core::mem::drop(tx_cons);
            Self {
                device,
                _mmio_mem: mem,
            }
        }
    }

    impl Drop for TxTimeoutFixture {
        fn drop(&mut self) {
            FIXTURE_COMPLETE_TX.store(false, Ordering::Release);
            FIXTURE_MMIO.store(0, Ordering::Release);
        }
    }

    fn smoke_r8169_tx_timeout_recovery_fixture() -> TestResult {
        let fixture = TxTimeoutFixture::new();
        let device = &fixture.device;
        let frame = [0xAAu8; 64];
        // 1. Stall: the fake device never completes the descriptor.
        // The post itself succeeds — Linux's start_xmit never waits for
        // completion (the old expectation, a failing post, pinned NARF's
        // former 250 ms synchronous spin) — and nothing is reaped.
        if device.transmit(&frame, &TxMeta::plain()).is_err() {
            return TestResult::Fail("r8169 TX post failed on an idle ring");
        }
        if device.reap_tx() != 0 || device.tx_in_flight() != 1 {
            return TestResult::Fail("r8169 TX reaped a descriptor the device still owns");
        }
        let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
        let posted = device.tx_posted_at.lock()[0];
        if posted == 0 {
            return TestResult::Fail("r8169 TX post did not stamp a post time");
        }
        // 2. The watchdog does not fire inside the grace period...
        if device.check_tx_watchdog_at(posted + timeout) {
            return TestResult::Fail("r8169 watchdog fired at exactly the timeout");
        }
        if device.tx_resets() != 0 || device.tx_timeouts() != 0 {
            return TestResult::Fail("r8169 watchdog counted a recovery it did not fire");
        }
        // ...but fires past it, resets the controller, and the ring
        // comes back.
        if !device.check_tx_watchdog_at(posted + timeout + 1) {
            return TestResult::Fail("r8169 watchdog did not fire past the timeout");
        }
        if device.tx_timeouts() != 1 || device.tx_resets() != 1 {
            return TestResult::Fail("r8169 watchdog recovery was not counted");
        }
        // The recovery advanced the TX epoch exactly once, so a
        // `transmit` whose OWN poll straddled the reset cannot
        // mistake the zeroed ring for a completion.
        if device.tx_epoch.load(Ordering::Relaxed) != 1 {
            return TestResult::Fail("r8169 recovery did not advance the TX epoch");
        }
        // SAFETY: fixture-owned fake MMIO.
        unsafe {
            let tnpds_lo = device.mmio.read32(REG_TNPDS) as u64;
            let tnpds_hi = device.mmio.read32(REG_TNPDS + 4) as u64;
            if (tnpds_hi << 32) | tnpds_lo != device.tx_ring.dma_addr().raw() {
                return TestResult::Fail("r8169 recovery left a stale TX ring base");
            }
            if device.mmio.read8(REG_CR) & (CR_TE | CR_RE) != (CR_TE | CR_RE) {
                return TestResult::Fail("r8169 recovery left TX/RX disabled");
            }
            if device.mmio.read32(REG_TCR) & TCR_MXDMA_UNLIMITED == 0 {
                return TestResult::Fail("r8169 recovery left TCR unprogrammed");
            }
            let rdsar_lo = device.mmio.read32(REG_RDSAR) as u64;
            let rdsar_hi = device.mmio.read32(REG_RDSAR + 4) as u64;
            if (rdsar_hi << 32) | rdsar_lo != device.rx_ring.dma_addr().raw() {
                return TestResult::Fail("r8169 recovery left a stale RX ring base");
            }
        }
        if tx_stalled(&device.tx_posted_at.lock(), posted + timeout + 1, timeout) {
            return TestResult::Fail("r8169 TX stall survived the recovery");
        }
        // 3. Traffic resumes: with the fake device completing
        // descriptors again, a fresh post completes and is reaped.
        FIXTURE_COMPLETE_TX.store(true, Ordering::Release);
        if device.tx_in_flight() != 0 || device.transmit(&frame, &TxMeta::plain()).is_err() {
            return TestResult::Fail("r8169 TX did not resume after recovery");
        }
        let reaped = narf_scheduler::responsive_spin_until(
            || device.reap_tx() > 0 || device.tx_in_flight() == 0,
            narf_time::Deadline::after_ms(250),
        );
        if !reaped || device.tx_in_flight() != 0 {
            return TestResult::Fail("r8169 TX completion was not reaped");
        }
        // The completed frame cleared its post time, so nothing
        // aged remains for the watchdog to fire on.
        if device.check_tx_watchdog_at(narf_time::now_cycles()) {
            return TestResult::Fail("r8169 watchdog fired on an empty ring");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_tx_timeout_recovery_fixture);

    fn smoke_r8169_tx_many_in_flight() -> TestResult {
        let fixture = TxTimeoutFixture::new();
        let device = &fixture.device;
        let frame = [0x55u8; 60];
        // A wedged device: every post stays in flight until the ring is
        // full (rtl_tx_slots_avail == 0 -> refused, never overwritten).
        for i in 0..RING_LEN {
            if device.transmit(&frame, &TxMeta::plain()).is_err() {
                return TestResult::Fail("r8169 TX refused a post with free slots");
            }
            if device.tx_in_flight() != i + 1 {
                return TestResult::Fail("r8169 TX in-flight count mismatch");
            }
        }
        if device.transmit(&frame, &TxMeta::plain()) != Err(super::NicError::TxRingFull) {
            return TestResult::Fail("r8169 TX overran a full ring");
        }
        // The device drains: rtl_tx reaps every completed descriptor.
        FIXTURE_COMPLETE_TX.store(true, Ordering::Release);
        let mut total = 0;
        let _ = narf_scheduler::responsive_spin_until(
            || {
                total += device.reap_tx();
                total == RING_LEN
            },
            narf_time::Deadline::after_ms(250),
        );
        if total != RING_LEN || device.tx_in_flight() != 0 {
            return TestResult::Fail("r8169 TX did not reap the whole ring");
        }
        // No stamp remains for the watchdog.
        if super::tx_stalled(&device.tx_posted_at.lock(), u64::MAX, 0) {
            return TestResult::Fail("r8169 reaped slots kept their watchdog stamps");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_tx_many_in_flight);

    fn smoke_r8169_wol_registers_by_version() -> TestResult {
        use crate::features::{WolMagic, WolPmeReg};
        // VER_51 is evl-up: ERI 0x0dc magic, Config2.PME_SIGNAL (the old
        // table gave it Config3.MagicPacket + Config2 bit 0 — the
        // VER_34-only ERI rule and a wrong bit, r8169_main.c:1720, 1752).
        if super::wol_regs_for(51) != (WolMagic::Eri0dc, WolPmeReg::Config2PmeSignal) {
            return TestResult::Fail("VER_51 WoL registers are not Linux's");
        }
        if super::wol_regs_for(34) != (WolMagic::Eri0dc, WolPmeReg::Config2PmeSignal)
            || super::wol_regs_for(39) != (WolMagic::Config3Bit, WolPmeReg::Config2PmeSignal)
            || super::wol_regs_for(37) != (WolMagic::Eri0dc, WolPmeReg::Config2PmeSignal)
            || super::wol_regs_for(25) != (WolMagic::Config3Bit, WolPmeReg::None)
            || super::wol_regs_for(4) != (WolMagic::Config3Bit, WolPmeReg::Config1)
        {
            return TestResult::Fail("8168 WoL register table mismatch");
        }
        // PME_SIGNAL is Config2 bit 5 and only bit 5 moves.
        let mut regs = crate::features::RegLog::new();
        // SAFETY: RegLog fixture.
        unsafe {
            use crate::features::RegFile as _;
            regs.write8(crate::features::REG_CONFIG2, 0x81);
            let _ = crate::features::apply_wol(
                &mut regs,
                crate::features::WolOpts::MAGIC,
                WolMagic::Eri0dc,
                WolPmeReg::Config2PmeSignal,
            );
        }
        match regs.last_write_to(crate::features::REG_CONFIG2) {
            Some(w) if w.value == 0xa1 => {}
            _ => return TestResult::Fail("PME_SIGNAL did not set Config2 bit 5 alone"),
        }
        let mut off = crate::features::RegLog::new();
        // SAFETY: RegLog fixture.
        unsafe {
            use crate::features::RegFile as _;
            off.write8(crate::features::REG_CONFIG2, 0xa1);
            let _ = crate::features::apply_wol(
                &mut off,
                crate::features::WolOpts::NONE,
                WolMagic::Eri0dc,
                WolPmeReg::Config2PmeSignal,
            );
        }
        match off.last_write_to(crate::features::REG_CONFIG2) {
            Some(w) if w.value == 0x81 => {}
            _ => return TestResult::Fail("PME_SIGNAL was not cleared with no wake source"),
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_wol_registers_by_version);

    fn smoke_r8169_suspend_resume_reprograms() -> TestResult {
        let fixture = TxTimeoutFixture::new();
        let d = &fixture.device;
        // The clock from outside, which the probe turned on.
        let rate = alloc::sync::Arc::new(narf_clk::FixedClock::new(25_000_000));
        let clk = narf_clk::Clock::from_provider(rate, alloc::vec::Vec::new());
        let _ = clk.prepare_enable();
        *d.clk.lock() = Some(clk.clone());
        // A posted frame and an RX ring the chip owns.
        if d.transmit(&[0u8; 60], &TxMeta::plain()).is_err() {
            return TestResult::Fail("r8169 fixture post failed");
        }
        // Suspend = rtl8169_down: the datapath stops and the chip is
        // reset (cleanup); TX/RX are refused while suspended.
        if d.suspend().is_err() || d.is_up() || clk.is_enabled() {
            return TestResult::Fail("r8169 suspend did not take the device down");
        }
        if d.transmit(&[0u8; 60], &TxMeta::plain()) != Err(super::NicError::Suspended) {
            return TestResult::Fail("r8169 accepted TX while suspended");
        }
        // `dev_watchdog` leaves a stopped device alone, whatever is posted.
        *d.tx_posted_at.lock() = [1; super::RING_LEN];
        if narf_net::watchdog::NetdevWatchdog::tx_timed_out(d, u64::MAX) {
            return TestResult::Fail("r8169 watchdog fired while suspended");
        }
        // Simulate D3cold: the ring bases and RxConfig are lost.
        // SAFETY: fixture-owned fake MMIO.
        unsafe {
            d.mmio.write32(super::REG_TNPDS, 0);
            d.mmio.write32(super::REG_RDSAR, 0);
            d.mmio.write32(super::REG_RCR, 0);
        }
        // Resume = rtl_init_rxcfg + rtl_rar_set + rtl8169_up: everything
        // is programmed again and the datapath comes back.
        if d.resume().is_err() || !d.is_up() || d.tx_in_flight() != 0 || !clk.is_enabled() {
            return TestResult::Fail("r8169 resume did not bring the device back up");
        }
        // SAFETY: as above.
        let (tx, rx, rcr) = unsafe {
            (
                d.mmio.read32(super::REG_TNPDS) as u64,
                d.mmio.read32(super::REG_RDSAR) as u64,
                d.mmio.read32(super::REG_RCR),
            )
        };
        if tx != d.tx_ring.dma_addr().raw() & 0xffff_ffff
            || rx != d.rx_ring.dma_addr().raw() & 0xffff_ffff
        {
            return TestResult::Fail("r8169 resume did not reprogram the ring bases");
        }
        // Linux rtl_init_rxcfg (r8169_main.c:2594), VER_17:
        // RX_FIFO_THRESH (7 << 13) | RX_DMA_BURST (7 << 8) + accept bits.
        if rcr != 0x0000_e700 | 0x0e {
            return TestResult::Fail("r8169 resume did not reprogram RxConfig");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_suspend_resume_reprograms);

    fn smoke_r8169_open_policy_constants() -> TestResult {
        // rtl_set_irq_mask (r8169_main.c:5314): RxOK | RxErr | TxOK |
        // TxErr | LinkChg = 0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0020.
        if super::IRQ_MASK != 0x002f {
            return TestResult::Fail("r8169 IRQ mask is not Linux's rtl_set_irq_mask");
        }
        // PCI_EXP_LNKCTL_ASPM_L1 is Link Control bit 1.
        if super::LNKCTL_ASPM_L1 != 0x0002 {
            return TestResult::Fail("ASPM L1 link-control bit mismatch");
        }
        // LINUX-GAP pin: the open-time filter accepts all multicast
        // (all-ones MAR, AcceptMulticast) because NARF's stack does not
        // register its own groups; closing the gap must change this.
        let m = super::default_rx_mode(51);
        if m.accept != 0x0e || m.mar0 != !0 || m.mar4 != !0 {
            return TestResult::Fail("r8169 default RX filter is not accept-all-multicast");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_open_policy_constants);

    fn smoke_r8169_irq_type_order() -> TestResult {
        use super::IrqKind;
        // rtl_alloc_irq: VER_51 may use any type, MSI-X first, then MSI,
        // then INTx (PCI_IRQ_ALL_TYPES).
        if super::irq_kinds(51) != [IrqKind::MsiX, IrqKind::Msi, IrqKind::Intx] {
            return TestResult::Fail("VER_51 IRQ type order is not MSI-X, MSI, INTx");
        }
        // VER_02..17 are INTx-only (no MSI attempt).
        if super::irq_kinds(17) != [IrqKind::Intx] || super::irq_kinds(4) != [IrqKind::Intx] {
            return TestResult::Fail("pre-VER_18 chips must be INTx-only");
        }
        // Without bus authority (the fixtures) no interrupt type comes up
        // and the pump stays on its polled fallback.
        let fixture = TxTimeoutFixture::new();
        if fixture.device.alloc_irq().is_ok() || fixture.device.irq_vector().is_some() {
            return TestResult::Fail("IRQ allocated without bus authority");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_irq_type_order);

    fn smoke_r8169_readrq_policy() -> TestResult {
        // rtl_jumbo_config: readrq = 4096, or 512 when jumbo on
        // VER_17..26 (r8169_main.c:2625-2629).
        if super::readrq_for(51, false) != 4096 || super::readrq_for(51, true) != 4096 {
            return TestResult::Fail("VER_51 MRRS must be 4096 at every MTU");
        }
        if super::readrq_for(17, true) != 512 || super::readrq_for(26, true) != 512 {
            return TestResult::Fail("VER_17..26 jumbo MRRS must be 512");
        }
        if super::readrq_for(26, false) != 4096 || super::readrq_for(28, true) != 4096 {
            return TestResult::Fail("MRRS 512 must apply to jumbo VER_17..26 only");
        }
        // The encoding Linux writes for those sizes.
        if narf_bus::pci_express::readrq_field(4096) != Some(0x5000)
            || narf_bus::pci_express::readrq_field(512) != Some(0x2000)
        {
            return TestResult::Fail("MRRS encoding mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_readrq_policy);

    /// Hand RX slot `slot` back to the host with `status` (OWN clear)
    /// and `len` payload bytes `0, 1, 2, ...` in its buffer.
    fn fixture_rx_complete(device: &RtlNic, slot: usize, status: u32, len: usize) {
        for i in 0..len {
            // SAFETY: fixture-owned coherent buffer of RX_BUF_LEN bytes.
            unsafe {
                core::ptr::write_volatile(
                    device.rx_pool[slot].cpu_mut_ptr_at::<u8>(i as u64),
                    i as u8,
                )
            };
        }
        let desc = device.rx_ring.dma_addr().raw() + (slot * 16) as u64;
        // SAFETY: fixture-owned DMA ring.
        unsafe {
            core::ptr::write_volatile(
                (device.rx_ring).cpu_mut_ptr_at::<u32>((desc) - (device.rx_ring).dma_addr().raw()),
                status,
            )
        };
    }

    fn fixture_rx_owned(device: &RtlNic, slot: usize) -> bool {
        let desc = device.rx_ring.dma_addr().raw() + (slot * 16) as u64;
        // SAFETY: fixture-owned DMA ring.
        let w = unsafe {
            core::ptr::read_volatile(
                (device.rx_ring).cpu_ptr_at::<u32>((desc) - (device.rx_ring).dma_addr().raw()),
            )
        };
        w & RXD_OWN != 0 && w & 0x3fff == RX_BUF_LEN as u32
    }

    fn smoke_r8169_rx_rtl_rx_rules() -> TestResult {
        // Status bits from Linux: FirstFrag bit 29, LastFrag bit 28,
        // RxRES bit 21, RxRUNT bit 20, RxCRC bit 19, PID0 (TCP) bit 17
        // (r8169_main.c:533-536, 546-552, 591-598).
        const FS: u32 = 1 << 29;
        const LS: u32 = 1 << 28;
        const RES: u32 = 1 << 21;
        const CRC: u32 = 1 << 19;
        const PID_TCP: u32 = 1 << 17;
        let fixture = TxTimeoutFixture::new();
        let d = &fixture.device;
        fixture_rx_complete(d, 0, FS | LS | 64, 64);
        // rtl_rx strips the 4-byte FCS: 64 on the wire -> 60 delivered.
        match d.receive_with_meta() {
            Some((pkt, _)) if pkt.len() == 60 && pkt[59] == 59 && pkt[0] == 0 => {}
            _ => return TestResult::Fail("r8169 RX did not strip the FCS"),
        }
        if !fixture_rx_owned(d, 0) {
            return TestResult::Fail("r8169 RX did not re-arm the delivered slot");
        }
        // Error, fragment and runt descriptors are dropped (and re-armed)
        // and the next good frame is delivered.
        fixture_rx_complete(d, 1, RES | CRC | FS | LS | 64, 64);
        fixture_rx_complete(d, 2, LS | 100, 100);
        // 17 bytes: one short of ETH_HLEN + ETH_FCS_LEN.
        fixture_rx_complete(d, 3, FS | LS | 17, 17);
        fixture_rx_complete(d, 4, FS | LS | PID_TCP | 70, 70);
        match d.receive_with_meta() {
            Some((pkt, csum)) if pkt.len() == 66 && csum == super::RxCsumResult::Ok => {}
            _ => return TestResult::Fail("r8169 RX did not skip drops to the next good frame"),
        }
        for slot in 1..=4 {
            if !fixture_rx_owned(d, slot) {
                return TestResult::Fail("r8169 RX left a consumed slot host-owned");
            }
        }
        // (rx_errors, rx_length_errors, rx_crc_errors, rx_dropped):
        // RxRES+CRC -> errors 1, crc 1; fragment -> dropped 1, length 1;
        // runt -> dropped 1.
        if d.rx_error_counters() != (1, 1, 1, 2) {
            return TestResult::Fail("r8169 RX error counters mismatch");
        }
        // Slot 5 is still NIC-owned: nothing more.
        if d.receive_with_meta().is_some() {
            return TestResult::Fail("r8169 RX delivered a NIC-owned slot");
        }
        // Pure rules: anything shorter than ETH_HLEN + ETH_FCS_LEN (18)
        // never reaches allocation; 18 delivers a bare 14-byte header.
        if super::rx_classify(FS | LS | 4).is_some()
            || super::rx_classify(FS | LS | 17).is_some()
            || super::rx_classify(FS | LS | 18) != Some(14)
        {
            return TestResult::Fail("r8169 RX runt boundary mismatch");
        }
        // A runt is a runt before it is a fragment (rtl_rx's order).
        if super::rx_drop_reason(LS | 10) != Some(super::RxDrop::Runt) {
            return TestResult::Fail("r8169 RX runt/fragment check order mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_rx_rtl_rx_rules);

    fn smoke_r8169_set_mac_and_rx_filter() -> TestResult {
        let fixture = TxTimeoutFixture::new();
        let d = &fixture.device;
        // rtl_rar_set: MAC0 = le32(bytes 0..4), MAC4 = le16(bytes 4..6).
        d.set_mac([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        // SAFETY: fixture-owned fake MMIO.
        let (mac0, mac4) = unsafe { (d.mmio.read32(0x00), d.mmio.read32(0x04)) };
        if mac0 != 0x3322_1102
            || mac4 != 0x0000_5544
            || d.mac() != [0x02, 0x11, 0x22, 0x33, 0x44, 0x55]
        {
            return TestResult::Fail("r8169 set_mac did not program MAC0/MAC4");
        }
        // SAFETY: as above.
        if unsafe { d.mmio.read8(0x50) } != 0x00 {
            return TestResult::Fail("r8169 set_mac left Cfg9346 unlocked");
        }
        // Promiscuous: AcceptAllPhys | AcceptMyPhys | AcceptMulticast |
        // AcceptBroadcast in RxConfig's accept field, rest preserved.
        // SAFETY: as above.
        unsafe { d.mmio.write32(0x44, 0x0000_cf00) };
        d.set_rx_filter(true, false, &[]);
        // SAFETY: as above.
        if unsafe { d.mmio.read32(0x44) } != 0x0000_cf0f {
            return TestResult::Fail("r8169 promiscuous filter mismatch");
        }
        // Back to normal with a multicast list: LINUX-GAP keeps the
        // all-ones hash (NARF's stack groups are not in the list).
        d.set_rx_filter(false, false, &[[0x01, 0x00, 0x5e, 0, 0, 0xfb]]);
        // SAFETY: as above.
        let (rcr, mar0, mar4) = unsafe {
            (
                d.mmio.read32(0x44),
                d.mmio.read32(0x08),
                d.mmio.read32(0x0c),
            )
        };
        if rcr != 0x0000_cf0e || mar0 != !0 || mar4 != !0 {
            return TestResult::Fail(
                "r8169 multicast filter is not the allmulti LINUX-GAP program",
            );
        }
        // The Linux hash itself is reachable once the gap closes
        // (smoke_r8169_rx_mode_hash pins its values).
        if super::STACK_REGISTERS_MC_GROUPS {
            return TestResult::Fail(
                "STACK_REGISTERS_MC_GROUPS flipped without updating this test",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_set_mac_and_rx_filter);

    fn smoke_r8169_device_gone_and_timeout_policy() -> TestResult {
        // All-ones PHYStatus is a dead function, not a 1G link.
        if super::r8169_link_sample(0xff) != crate::publish::LinkSample::DOWN {
            return TestResult::Fail("r8169 all-ones PHYStatus read as link up");
        }
        if !super::device_gone_txcfg(u32::MAX) || super::device_gone_txcfg(0x0300_0780) {
            return TestResult::Fail("r8169 TxConfig device-gone rule mismatch");
        }
        // rtl_task disables PCIE_LINK_STATE_L1 | PCIE_LINK_STATE_L0S.
        if super::TX_TIMEOUT_ASPM_OFF != 0x0003 {
            return TestResult::Fail("r8169 TX-timeout ASPM mask mismatch");
        }
        // The RX path stays off the ring while a reset owns it.
        let fixture = TxTimeoutFixture::new();
        let d = &fixture.device;
        fixture_rx_complete(d, 0, (1 << 29) | (1 << 28) | 64, 64);
        d.recovering.store(true, Ordering::Release);
        if d.receive_with_meta().is_some() {
            return TestResult::Fail("r8169 RX consumed the ring during a reset");
        }
        d.recovering.store(false, Ordering::Release);
        if d.receive_with_meta().is_none() {
            return TestResult::Fail("r8169 RX did not resume after the reset");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/r8169",
        smoke_r8169_device_gone_and_timeout_policy
    );

    /// Ethernet + IPv4 (IHL 5) + TCP frame of `len` bytes.
    fn ipv4_tcp_frame(len: usize) -> alloc::vec::Vec<u8> {
        let mut f = alloc::vec![0u8; len];
        f[12] = 0x08;
        f[13] = 0x00;
        f[14] = 0x45;
        f[23] = 6;
        f
    }

    fn smoke_r8169_tx_offload_plan() -> TestResult {
        use super::{NicError, TxPlan};
        let mut fixture = TxTimeoutFixture::new();
        fixture.device.mac_version = Some(51);
        fixture.device.csum_v2 = true;
        let d = &fixture.device;
        // IPv6 TSO, MSS 536 (Linux rtl8169_tso_csum_v2): opts1 = GTSENV6
        // (bit 25) | transport offset 54 << 18; opts2 = 536 << 18 only.
        // The frame is built as the stack builds it: payload_len = the
        // TCP length (146), checksum = the full-length pseudo seed.
        let src = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let mut v6 = alloc::vec![0u8; 200];
        v6[12] = 0x86;
        v6[13] = 0xdd;
        v6[14] = 0x60;
        v6[18..20].copy_from_slice(&146u16.to_be_bytes());
        v6[20] = 6;
        v6[22..38].copy_from_slice(&src);
        v6[38..54].copy_from_slice(&dst);
        v6[54 + 12] = 0x50;
        let full = narf_net::pkt_ipv6::pseudo_seed(src, dst, 6, 146);
        v6[54 + 16..54 + 18].copy_from_slice(&full.to_be_bytes());
        match d.tx_plan(&v6, &TxMeta::with_tso(536)) {
            Ok(TxPlan {
                words,
                sw_csum: None,
                v6_tso_prep: Some(_),
                ..
            }) if words.word0 == (1 << 25) | (54 << 18) && words.word1 == 536 << 18 => {}
            _ => {
                return TestResult::Fail("r8169 IPv6 TSO words are not Linux's (MSS only in opts2)")
            }
        }
        // IPv4 TSO needs no header rewrite.
        match d.tx_plan(&ipv4_tcp_frame(200), &TxMeta::with_tso(536)) {
            Ok(TxPlan {
                v6_tso_prep: None, ..
            }) => {}
            _ => return TestResult::Fail("r8169 IPv4 TSO planned an IPv6 header rewrite"),
        }
        // IPv6 TSO of a non-TCP frame cannot be prepared: refused.
        let mut v6_udp = v6.clone();
        v6_udp[20] = 17;
        if d.tx_plan(&v6_udp, &TxMeta::with_tso(536)) != Err(NicError::UnsupportedOffload) {
            return TestResult::Fail("r8169 accepted IPv6 TSO of a UDP frame");
        }
        // A 54-byte TCP ACK: features_check withdraws HW csum below
        // ETH_ZLEN, so the driver finishes it in software.
        let ack = ipv4_tcp_frame(54);
        match d.tx_plan(&ack, &TxMeta::with_csum(narf_net::L4CsumKind::Tcp)) {
            Ok(TxPlan {
                words,
                sw_csum: Some((narf_net::L4CsumKind::Tcp, 34)),
                pad_to: 0,
                v6_tso_prep: None,
            }) if words.word0 == 0 && words.word1 == 0 => {}
            _ => return TestResult::Fail("r8169 short-frame csum was not sent to software"),
        }
        // A 100-byte frame keeps the v2 hardware checksum: IPv4_CS (29) |
        // TCP_CS (30) | 34 << 18.
        let big = ipv4_tcp_frame(100);
        match d.tx_plan(&big, &TxMeta::with_csum(narf_net::L4CsumKind::Tcp)) {
            Ok(TxPlan {
                words,
                sw_csum: None,
                ..
            }) if words.word1 == (1 << 29) | (1 << 30) | (34 << 18) => {}
            _ => return TestResult::Fail("r8169 v2 hardware csum words mismatch"),
        }
        // End to end: the short ACK goes out with its checksum field
        // filled and no csum bits in opts2.
        FIXTURE_COMPLETE_TX.store(true, Ordering::Release);
        let mut ack = ack;
        ack[34 + 16] = 0x12;
        ack[34 + 17] = 0x34;
        if d.transmit(&ack, &TxMeta::with_csum(narf_net::L4CsumKind::Tcp))
            .is_err()
        {
            return TestResult::Fail("r8169 short csum frame did not transmit");
        }
        // SAFETY: fixture-owned DMA memory.
        let (field, opts2) = unsafe {
            let b = d.tx_pool[0].cpu_ptr_at::<u8>(0);
            let field = [
                core::ptr::read_volatile(b.add(50)),
                core::ptr::read_volatile(b.add(51)),
            ];
            let desc = d.tx_ring.dma_addr().raw();
            let opts2 = core::ptr::read_volatile(
                (d.tx_ring).cpu_ptr_at::<u32>((desc + 4) - (d.tx_ring).dma_addr().raw()),
            );
            (field, opts2)
        };
        if field == [0x12, 0x34] || opts2 & ((1 << 29) | (1 << 30)) != 0 {
            return TestResult::Fail("r8169 short csum frame was not finished in software");
        }
        // End to end IPv6 TSO (tcp_v6_gso_csum_prep): the slot copy has
        // payload_len 0 and the zero-length pseudo seed; the caller's
        // frame keeps the stack's values.
        let slot = d.tx_head.lock().cur as usize % RING_LEN;
        if d.transmit(&v6, &TxMeta::with_tso(536)).is_err() {
            return TestResult::Fail("r8169 IPv6 TSO frame did not transmit");
        }
        // SAFETY: fixture-owned DMA memory.
        let (plen, csum) = unsafe {
            let b = d.tx_pool[slot].cpu_ptr_at::<u8>(0);
            (
                [
                    core::ptr::read_volatile(b.add(18)),
                    core::ptr::read_volatile(b.add(19)),
                ],
                [
                    core::ptr::read_volatile(b.add(54 + 16)),
                    core::ptr::read_volatile(b.add(54 + 17)),
                ],
            )
        };
        let zero = narf_net::pkt_ipv6::pseudo_seed(src, dst, 6, 0);
        if plen != [0, 0] || csum != zero.to_be_bytes() {
            return TestResult::Fail("r8169 IPv6 TSO copy is not tcp_v6_gso_csum_prep'd");
        }
        if v6[18..20] != 146u16.to_be_bytes() || v6[54 + 16..54 + 18] != full.to_be_bytes() {
            return TestResult::Fail("r8169 IPv6 TSO modified the caller's frame");
        }

        // csum-v1 chip (VER_17): the engine parses IPv4 only
        // (rtl8169_tso_csum_v1 reads ip_hdr; Linux sets IPV6_CSUM and
        // TSO6 only when rtl_chip_supports_csum_v2).
        fixture.device.mac_version = Some(17);
        fixture.device.csum_v2 = false;
        let d = &fixture.device;
        // IPv6/TCP frame seeded by the stack for checksum offload.
        let src = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let mut v6 = alloc::vec![0xabu8; 100];
        v6[12] = 0x86;
        v6[13] = 0xdd;
        v6[14..54].fill(0);
        v6[14] = 0x60;
        v6[18..20].copy_from_slice(&46u16.to_be_bytes());
        v6[20] = 6;
        v6[22..38].copy_from_slice(&src);
        v6[38..54].copy_from_slice(&dst);
        v6[54..74].fill(0);
        v6[54 + 12] = 0x50;
        let seed = narf_net::pkt_ipv6::pseudo_seed(src, dst, 6, 46);
        v6[54 + 16..54 + 18].copy_from_slice(&seed.to_be_bytes());
        // Checksum: software path, no IP/TCP csum bits.
        match d.tx_plan(&v6, &TxMeta::with_csum(narf_net::L4CsumKind::Tcp)) {
            Ok(TxPlan {
                words,
                sw_csum: Some((narf_net::L4CsumKind::Tcp, 54)),
                ..
            }) if words.word0 == 0 && words.word1 == 0 => {}
            _ => return TestResult::Fail("r8169 v1 IPv6 csum was not sent to software"),
        }
        // TSO: refused (no TSO6 on v1), while IPv4 keeps LSO.
        if d.tx_plan(&v6, &TxMeta::with_tso(536)) != Err(NicError::UnsupportedOffload) {
            return TestResult::Fail("r8169 v1 accepted IPv6 TSO");
        }
        match d.tx_plan(&ipv4_tcp_frame(200), &TxMeta::with_tso(536)) {
            Ok(TxPlan { words, .. }) if words.word0 == crate::features::TD_LSO | (536 << 16) => {}
            _ => return TestResult::Fail("r8169 v1 IPv4 TSO words mismatch"),
        }
        // IPv4 keeps the v1 hardware checksum (IP_CS | TCP_CS in opts1).
        match d.tx_plan(
            &ipv4_tcp_frame(100),
            &TxMeta::with_csum(narf_net::L4CsumKind::Tcp),
        ) {
            Ok(TxPlan {
                words,
                sw_csum: None,
                ..
            }) if words.word0 == crate::features::TD0_IP_CS | crate::features::TD0_TCP_CS => {}
            _ => return TestResult::Fail("r8169 v1 IPv4 hardware csum words mismatch"),
        }
        // End to end: the copy carries the finished checksum and opts1
        // no v1 csum/LSO bits.
        let slot = d.tx_head.lock().cur as usize % RING_LEN;
        if d.transmit(&v6, &TxMeta::with_csum(narf_net::L4CsumKind::Tcp))
            .is_err()
        {
            return TestResult::Fail("r8169 v1 IPv6 csum frame did not transmit");
        }
        // SAFETY: fixture-owned DMA memory.
        let (field, opts1) = unsafe {
            let b = d.tx_pool[slot].cpu_ptr_at::<u8>(0);
            let field = [
                core::ptr::read_volatile(b.add(54 + 16)),
                core::ptr::read_volatile(b.add(54 + 17)),
            ];
            let desc = d.tx_ring.dma_addr().raw() + (slot * 16) as u64;
            let opts1 = core::ptr::read_volatile(
                (d.tx_ring).cpu_ptr_at::<u32>((desc) - (d.tx_ring).dma_addr().raw()),
            );
            (field, opts1)
        };
        let mut body = v6[54..].to_vec();
        body[16] = 0;
        body[17] = 0;
        let want = narf_net::pkt_ipv6::pseudo_checksum(src, dst, 6, &body);
        let v1_bits = crate::features::TD0_IP_CS
            | crate::features::TD0_TCP_CS
            | crate::features::TD0_UDP_CS
            | crate::features::TD_LSO;
        if field != want.to_be_bytes() || opts1 & v1_bits != 0 {
            return TestResult::Fail("r8169 v1 IPv6 csum frame was not finished in software");
        }
        // Capabilities: like Linux (NETIF_F_TSO and IP_CSUM on v1),
        // TX checksum and TSO stay advertised; IPv6 is handled above.
        let Ok(program) = crate::features::mtu_transition(Some(17), 1500) else {
            return TestResult::Fail("VER_17 rejected MTU 1500");
        };
        let v1 = super::offloads_for_program(program);
        if !v1.tx_checksum || v1.max_tso_bytes != TX_BUF_LEN as u32 {
            return TestResult::Fail("r8169 v1 offload advertisement dropped TSO or csum");
        }
        if super::current_tx_offloads(d) != (true, true) {
            return TestResult::Fail("r8169 v1 caps lost TSO");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_tx_offload_plan);
}
