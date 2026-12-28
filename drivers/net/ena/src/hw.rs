// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2015-2021 Amazon.com, Inc. or its affiliates. All rights reserved.
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_regs_defs.h
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_admin_defs.h
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_common_defs.h
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_eth_io_defs.h
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_pci_id_tbl.h
// Modified 2026-12-24: rewritten in Rust for NARF; the shared-memory
// structures are encoded and decoded field by field.
// Linux kernel credits: see LICENSES.md.

//! What the adapter reads and writes: registers, admin commands and their
//! answers, events, and the transmit and receive descriptors. Everything in
//! memory is little-endian.

/// `PCI_VENDOR_ID_AMAZON`.
pub const VENDOR_AMAZON: u16 = 0x1D0F;
/// `ena_pci_tbl`: the reserved id, the physical and virtual functions, and
/// the two that announce device-memory queues.
pub const DEVICES: [u16; 5] = [0x0051, 0x0EC2, 0x1EC2, 0xEC20, 0xEC21];
/// `ENA_REG_BAR` and `ENA_MEM_BAR`.
pub const REG_BAR: u8 = 0;
pub const MEM_BAR: u8 = 2;
/// Set in the PCI revision by a device whose registers are read directly
/// (`ENA_MMIO_DISABLE_REG_READ`).
pub const REVISION_NO_READLESS: u8 = 1;

/// `ENA_COMMON_SPEC_VERSION_{MAJOR,MINOR}`.
pub const SPEC_VERSION: u16 = 2 << 8;
/// `MIN_ENA_CTRL_VER`: 0.0.1.
pub const MIN_CONTROLLER_VERSION: u32 = 1;

pub mod reg {
    //! Offsets in the register BAR (`ENA_REGS_*_OFF`).
    pub const VERSION: u32 = 0x0;
    pub const CONTROLLER_VERSION: u32 = 0x4;
    pub const CAPS: u32 = 0x8;
    pub const AQ_BASE_LO: u32 = 0x10;
    pub const AQ_BASE_HI: u32 = 0x14;
    pub const AQ_CAPS: u32 = 0x18;
    pub const ACQ_BASE_LO: u32 = 0x20;
    pub const ACQ_BASE_HI: u32 = 0x24;
    pub const ACQ_CAPS: u32 = 0x28;
    pub const AQ_DB: u32 = 0x2C;
    pub const AENQ_CAPS: u32 = 0x34;
    pub const AENQ_BASE_LO: u32 = 0x38;
    pub const AENQ_BASE_HI: u32 = 0x3C;
    pub const AENQ_HEAD_DB: u32 = 0x40;
    pub const INTR_MASK: u32 = 0x4C;
    pub const DEV_CTL: u32 = 0x54;
    pub const DEV_STS: u32 = 0x58;
    pub const MMIO_REG_READ: u32 = 0x5C;
    pub const MMIO_RESP_LO: u32 = 0x60;
    pub const MMIO_RESP_HI: u32 = 0x64;
}

/// `DEV_CTL`.
pub const CTL_RESET: u32 = 1;
pub const CTL_REASON_SHIFT: u32 = 28;
/// `DEV_STS`.
pub const STS_READY: u32 = 1;
pub const STS_RESET_IN_PROGRESS: u32 = 0x8;
/// `INTR_MASK`: the admin interrupt.
pub const ADMIN_INTR_MASK: u32 = 1;

/// The `CAPS` register.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Caps(pub u32);

impl Caps {
    /// How long a reset step may take, in milliseconds.
    pub fn reset_timeout_ms(self) -> u64 {
        u64::from(self.0 >> 1 & 0x1F) * 100
    }
    pub fn dma_width(self) -> u32 {
        self.0 >> 8 & 0xFF
    }
    /// How long an admin command may take, zero when the device has no
    /// opinion.
    pub fn admin_timeout_ms(self) -> u64 {
        u64::from(self.0 >> 16 & 0xF) * 100
    }
}

/// `enum ena_regs_reset_reason_types`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ResetReason {
    Normal = 0,
    KeepAliveTimeout = 1,
    AdminTimeout = 2,
    MissTxCompletion = 3,
    InvalidRxReqId = 4,
    InvalidTxReqId = 5,
    TooManyRxDescs = 6,
    InitError = 7,
    InvalidState = 8,
    OsNetdevWatchdog = 10,
    Shutdown = 11,
    UserTrigger = 12,
    Generic = 13,
    MissInterrupt = 14,
    RxDescriptorMalformed = 16,
}

impl ResetReason {
    const ALL: [Self; 15] = [
        Self::Normal,
        Self::KeepAliveTimeout,
        Self::AdminTimeout,
        Self::MissTxCompletion,
        Self::InvalidRxReqId,
        Self::InvalidTxReqId,
        Self::TooManyRxDescs,
        Self::InitError,
        Self::InvalidState,
        Self::OsNetdevWatchdog,
        Self::Shutdown,
        Self::UserTrigger,
        Self::Generic,
        Self::MissInterrupt,
        Self::RxDescriptorMalformed,
    ];
    pub fn from_code(code: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|r| *r as u32 == code)
    }
}

// ── bytes ─────────────────────────────────────────────────────────────

pub fn get16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
pub fn get32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
/// A 64-bit counter kept as a low and a high word.
pub fn get64(b: &[u8], at: usize) -> u64 {
    u64::from(get32(b, at)) | u64::from(get32(b, at + 4)) << 32
}
pub fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
pub fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
/// `struct ena_common_mem_addr`: 48 address bits and 16 reserved ones.
pub fn put_addr(b: &mut [u8], at: usize, addr: u64) {
    put32(b, at, addr as u32);
    put16(b, at + 4, (addr >> 32) as u16);
    put16(b, at + 6, 0);
}
pub fn get_addr(b: &[u8], at: usize) -> u64 {
    u64::from(get32(b, at)) | u64::from(get16(b, at + 4)) << 32
}

// ── admin queue ───────────────────────────────────────────────────────

/// Bytes in a submission, completion or event entry.
pub const ADMIN_ENTRY: usize = 64;
pub type Entry = [u8; ADMIN_ENTRY];
/// `ENA_ADMIN_QUEUE_DEPTH` and `ENA_ASYNC_QUEUE_DEPTH`.
pub const ADMIN_DEPTH: usize = 32;
pub const AENQ_DEPTH: usize = 16;

/// `enum ena_admin_aq_opcode`.
pub mod opcode {
    pub const CREATE_SQ: u8 = 1;
    pub const DESTROY_SQ: u8 = 2;
    pub const CREATE_CQ: u8 = 3;
    pub const DESTROY_CQ: u8 = 4;
    pub const GET_FEATURE: u8 = 8;
    pub const SET_FEATURE: u8 = 9;
    pub const GET_STATS: u8 = 11;
}

/// `enum ena_admin_aq_feature_id`.
pub mod feature {
    pub const DEVICE_ATTRIBUTES: u8 = 1;
    pub const MAX_QUEUES_NUM: u8 = 2;
    pub const HW_HINTS: u8 = 3;
    pub const LLQ: u8 = 4;
    pub const MAX_QUEUES_EXT: u8 = 7;
    pub const RSS_HASH_FUNCTION: u8 = 10;
    pub const STATELESS_OFFLOAD: u8 = 11;
    pub const RSS_INDIRECTION: u8 = 12;
    pub const MTU: u8 = 14;
    pub const RSS_HASH_INPUT: u8 = 18;
    pub const INTERRUPT_MODERATION: u8 = 20;
    pub const AENQ_CONFIG: u8 = 26;
    pub const LINK_CONFIG: u8 = 27;
    pub const HOST_ATTR: u8 = 28;
}

/// Flags of the command header: the phase, and that the control buffer is
/// elsewhere in memory.
pub const AQ_PHASE: u8 = 1;
pub const AQ_CTRL_INDIRECT: u8 = 4;
/// `enum ena_admin_aq_completion_status`.
pub const STATUS_SUCCESS: u8 = 0;
pub const STATUS_ALLOCATION: u8 = 1;
pub const STATUS_BAD_OPCODE: u8 = 2;
pub const STATUS_UNSUPPORTED: u8 = 3;
pub const STATUS_MALFORMED: u8 = 4;
pub const STATUS_ILLEGAL: u8 = 5;
pub const STATUS_BUSY: u8 = 7;

/// Where a command's control buffer descriptor and feature fields sit, and
/// where the answer to a feature query starts.
pub const CTRL_BUF: usize = 4;
pub const FEATURE_ID: usize = 17;
pub const FEATURE_VERSION: usize = 18;
pub const FEATURE_DATA: usize = 20;
pub const RESPONSE_DATA: usize = 8;

/// A command with nothing but its opcode.
pub fn command(op: u8) -> Entry {
    let mut e = [0; ADMIN_ENTRY];
    e[2] = op;
    e
}

/// A feature command. `buf` is the control buffer's bus address and length.
pub fn feature_command(op: u8, id: u8, version: u8, buf: Option<(u64, u32)>) -> Entry {
    let mut e = command(op);
    e[FEATURE_ID] = id;
    e[FEATURE_VERSION] = version;
    if let Some((addr, len)) = buf {
        e[3] = AQ_CTRL_INDIRECT;
        put32(&mut e, CTRL_BUF, len);
        put_addr(&mut e, CTRL_BUF + 4, addr);
    }
    e
}

/// Where an I/O submission queue lives (`ena_admin_placement_policy_type`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Placement {
    /// In memory; the device fetches descriptors.
    Host,
    /// In the device's memory BAR; the driver pushes them (LLQ).
    Device,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Direction {
    Tx,
    Rx,
}

impl Direction {
    fn code(self) -> u8 {
        (if self == Self::Tx { 1 } else { 2 }) << 5
    }
    /// Bytes in a submission descriptor and in a completion descriptor.
    pub fn entry_sizes(self) -> (usize, usize) {
        match self {
            Self::Tx => (TX_DESC, TX_CDESC),
            Self::Rx => (RX_DESC, RX_CDESC),
        }
    }
}

/// `ena_admin_aq_create_sq_cmd`. `base` is ignored for a device queue.
pub fn create_sq(dir: Direction, place: Placement, cq: u16, depth: u16, base: u64) -> Entry {
    let mut e = command(opcode::CREATE_SQ);
    e[4] = dir.code();
    // Completions are written per descriptor (`COMPLETION_POLICY_DESC`).
    e[6] = if place == Placement::Host { 1 } else { 3 };
    e[7] = 1; // Physically contiguous.
    put16(&mut e, 8, cq);
    put16(&mut e, 10, depth);
    if place == Placement::Host {
        put_addr(&mut e, 12, base);
    }
    e
}

/// `ena_admin_acq_create_sq_resp_desc`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CreatedSq {
    pub idx: u16,
    pub doorbell: u32,
    /// Offset of the descriptors in the memory BAR, for a device queue.
    pub llq_descs: u32,
}

impl CreatedSq {
    pub fn decode(e: &Entry) -> Self {
        Self {
            idx: get16(e, 8),
            doorbell: get32(e, 12),
            llq_descs: get32(e, 16),
        }
    }
}

pub fn destroy_sq(idx: u16, dir: Direction) -> Entry {
    let mut e = command(opcode::DESTROY_SQ);
    put16(&mut e, 4, idx);
    e[6] = dir.code();
    e
}

/// `ena_admin_aq_create_cq_cmd`, with its interrupt on.
pub fn create_cq(dir: Direction, depth: u16, vector: u32, base: u64) -> Entry {
    let mut e = command(opcode::CREATE_CQ);
    e[4] = 1 << 5;
    e[5] = (dir.entry_sizes().1 / 4) as u8;
    put16(&mut e, 6, depth);
    put32(&mut e, 8, vector);
    put_addr(&mut e, 12, base);
    e
}

/// `ena_admin_acq_create_cq_resp_desc`. A zero offset is a register the
/// device does without.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CreatedCq {
    pub idx: u16,
    pub numa_node: u32,
    pub head_doorbell: u32,
    pub unmask: u32,
}

impl CreatedCq {
    pub fn decode(e: &Entry) -> Self {
        Self {
            idx: get16(e, 8),
            numa_node: get32(e, 12),
            head_doorbell: get32(e, 16),
            unmask: get32(e, 20),
        }
    }
}

pub fn destroy_cq(idx: u16) -> Entry {
    let mut e = command(opcode::DESTROY_CQ);
    put16(&mut e, 4, idx);
    e
}

/// `ena_admin_aq_get_stats_cmd` for the whole function, such as
/// `ENA_ADMIN_GET_STATS_TYPE_ENI`, about `ENA_ADMIN_ETH_TRAFFIC`.
pub fn get_stats(kind: u8) -> Entry {
    let mut e = command(opcode::GET_STATS);
    e[16] = kind;
    e[17] = 1;
    put16(&mut e, 22, 0xFFFF);
    e
}
pub const STATS_ENI: u8 = 2;
/// `ENA_ADMIN_ENI_STATS` in the device's capabilities.
pub const CAPABILITY_ENI_STATS: u32 = 1;

/// `ena_admin_device_attr_feature_desc`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceAttr {
    pub impl_id: u32,
    pub version: u32,
    pub features: u32,
    pub capabilities: u32,
    pub mac: [u8; 6],
    pub max_mtu: u32,
}

impl DeviceAttr {
    pub fn decode(d: &[u8]) -> Self {
        let mut mac = [0; 6];
        mac.copy_from_slice(&d[24..30]);
        Self {
            impl_id: get32(d, 0),
            version: get32(d, 4),
            features: get32(d, 8),
            capabilities: get32(d, 12),
            mac,
            max_mtu: get32(d, 32),
        }
    }
    /// The feature that sets which queue a hash belongs to.
    pub fn has_indirection(&self) -> bool {
        self.supports(feature::RSS_INDIRECTION)
    }
    /// `ena_com_get_cap` for what the instance's allowances refused.
    pub fn has_eni_stats(&self) -> bool {
        self.capabilities & CAPABILITY_ENI_STATS != 0
    }
    pub fn has_hash_fields(&self) -> bool {
        self.supports(feature::RSS_HASH_INPUT)
    }
    pub fn supports(&self, id: u8) -> bool {
        // The attributes themselves are always there
        // (`ena_com_check_supported_feature_id`).
        id == feature::DEVICE_ATTRIBUTES || self.features >> id & 1 != 0
    }
}

/// How many queues there may be and how deep, from either form of the
/// feature.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct QueueLimits {
    pub tx_sqs: u32,
    pub tx_cqs: u32,
    pub rx_sqs: u32,
    pub rx_cqs: u32,
    pub tx_sq_depth: u32,
    pub tx_cq_depth: u32,
    pub rx_sq_depth: u32,
    pub rx_cq_depth: u32,
    pub max_header: u32,
    pub tx_descs: u16,
    pub rx_descs: u16,
}

/// `ENA_FEATURE_MAX_QUEUE_EXT_VER`.
pub const MAX_QUEUES_EXT_VERSION: u8 = 1;

impl QueueLimits {
    /// `ena_admin_queue_ext_feature_desc`, unless it is of another version.
    pub fn decode_ext(d: &[u8]) -> Option<Self> {
        if d[0] != MAX_QUEUES_EXT_VERSION {
            return None;
        }
        let at = |i: usize| get32(d, 4 + i * 4);
        Some(Self {
            tx_sqs: at(0),
            tx_cqs: at(1),
            rx_sqs: at(2),
            rx_cqs: at(3),
            tx_sq_depth: at(4),
            tx_cq_depth: at(5),
            rx_sq_depth: at(6),
            rx_cq_depth: at(7),
            max_header: at(8),
            tx_descs: get16(d, 40),
            rx_descs: get16(d, 42),
        })
    }
    /// `ena_admin_queue_feature_desc`: one limit for both directions.
    pub fn decode(d: &[u8]) -> Self {
        let at = |i: usize| get32(d, i * 4);
        Self {
            tx_sqs: at(0),
            rx_sqs: at(0),
            tx_sq_depth: at(1),
            rx_sq_depth: at(1),
            tx_cqs: at(2),
            rx_cqs: at(2),
            tx_cq_depth: at(3),
            rx_cq_depth: at(3),
            max_header: at(6),
            tx_descs: get16(d, 28),
            rx_descs: get16(d, 30),
        }
    }
}

/// `ena_admin_feature_offload_desc`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Offloads {
    pub tx: u32,
    pub rx: u32,
}

impl Offloads {
    pub const TX_L3_V4: u32 = 1;
    pub const TX_L4_V4_PARTIAL: u32 = 1 << 1;
    pub const TX_L4_V6_PARTIAL: u32 = 1 << 3;
    pub const TSO_V4: u32 = 1 << 5;
    pub const TSO_V6: u32 = 1 << 6;
    pub const RX_L4_V4: u32 = 1 << 1;
    pub const RX_L4_V6: u32 = 1 << 2;
    pub const RX_HASH: u32 = 1 << 3;

    pub fn decode(d: &[u8]) -> Self {
        Self {
            tx: get32(d, 0),
            rx: get32(d, 4),
        }
    }
    /// The device finishes a checksum the stack started.
    pub fn tx_checksum(self, ipv6: bool) -> bool {
        self.tx
            & if ipv6 {
                Self::TX_L4_V6_PARTIAL
            } else {
                Self::TX_L4_V4_PARTIAL
            }
            != 0
    }
    pub fn tso(self) -> bool {
        let both = Self::TSO_V4 | Self::TSO_V6;
        self.tx & both == both
    }
    pub fn rx_checksum(self) -> bool {
        self.rx & (Self::RX_L4_V4 | Self::RX_L4_V6) != 0
    }
}

/// `ena_admin_ena_hw_hints`: timeouts in milliseconds.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Hints {
    pub mmio_read: u16,
    pub driver_watchdog: u16,
    pub missing_tx: u16,
    pub missed_tx_threshold: u16,
    pub admin: u16,
    pub netdev_watchdog: u16,
    pub max_tx_sgl: u16,
    pub max_rx_sgl: u16,
}

/// `ENA_HW_HINTS_NO_TIMEOUT`.
pub const HINT_NO_TIMEOUT: u16 = 0xFFFF;

impl Hints {
    pub fn decode(d: &[u8]) -> Self {
        let at = |i: usize| get16(d, i * 2);
        Self {
            mmio_read: at(0),
            driver_watchdog: at(1),
            missing_tx: at(2),
            missed_tx_threshold: at(3),
            admin: at(4),
            netdev_watchdog: at(5),
            max_tx_sgl: at(6),
            max_rx_sgl: at(7),
        }
    }
}

/// `ena_admin_get_feature_link_desc`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkInfo {
    pub speed_mbps: u32,
    /// `ENA_ADMIN_LINK_SPEED_*`.
    pub supported: u32,
    pub autoneg: bool,
    pub full_duplex: bool,
}

impl LinkInfo {
    pub fn decode(d: &[u8]) -> Self {
        let flags = get32(d, 8);
        Self {
            speed_mbps: get32(d, 0),
            supported: get32(d, 4),
            autoneg: flags & 1 != 0,
            full_duplex: flags & 2 != 0,
        }
    }
}

// ── device-memory queues (LLQ) ────────────────────────────────────────

/// `ena_admin_feature_llq_desc` as the device reports it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LlqFeature {
    pub max_queues: u32,
    pub max_depth: u32,
    pub header_location: u16,
    pub entry_size: u16,
    pub descs_before_header: u16,
    pub stride: u16,
    pub accel_flags: u16,
    /// Bytes the device takes in one burst.
    pub max_burst: u16,
}

/// `ENA_ADMIN_INLINE_HEADER`.
pub const LLQ_INLINE_HEADER: u16 = 1;
/// `ENA_ADMIN_LIST_ENTRY_SIZE_{128B,192B,256B}`.
const LLQ_ENTRY_128: u16 = 1;
const LLQ_ENTRY_192: u16 = 2;
const LLQ_ENTRY_256: u16 = 4;
/// `ENA_ADMIN_LLQ_NUM_DESCS_BEFORE_HEADER_{1,2,4,8}`: the bit is the count.
const LLQ_DESCS_2: u16 = 2;
/// `ENA_ADMIN_{SINGLE,MULTIPLE}_DESC_PER_ENTRY`.
const LLQ_SINGLE: u16 = 1;
const LLQ_MULTIPLE: u16 = 2;
/// `ENA_ADMIN_DISABLE_META_CACHING` and `ENA_ADMIN_LIMIT_TX_BURST`.
const ACCEL_NO_META_CACHE: u16 = 1;
const ACCEL_LIMIT_BURST: u16 = 2;

impl LlqFeature {
    pub fn decode(d: &[u8]) -> Self {
        Self {
            max_queues: get32(d, 0),
            max_depth: get32(d, 4),
            header_location: get16(d, 8),
            entry_size: get16(d, 12),
            descs_before_header: get16(d, 16),
            stride: get16(d, 20),
            accel_flags: get16(d, 28),
            max_burst: get16(d, 30),
        }
    }
    /// The device takes 256-byte entries.
    pub fn large_entries(&self) -> bool {
        self.entry_size & LLQ_ENTRY_256 != 0
    }
}

/// `struct ena_com_llq_info`: the layout both sides agreed on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LlqLayout {
    pub entry_size: usize,
    pub descs_before_header: usize,
    pub descs_per_entry: usize,
    pub no_meta_cache: bool,
    /// Entries between two doorbells at most, zero for no limit.
    pub burst: u16,
    stride: u16,
}

impl LlqLayout {
    /// `ena_com_config_llq_info`: the wanted layout where the device has it,
    /// else what it has.
    pub fn negotiate(f: &LlqFeature, large: bool) -> Option<Self> {
        if f.header_location & LLQ_INLINE_HEADER == 0 {
            return None;
        }
        let stride = [LLQ_MULTIPLE, LLQ_SINGLE]
            .into_iter()
            .find(|s| f.stride & s != 0)?;
        let wanted = if large { LLQ_ENTRY_256 } else { LLQ_ENTRY_128 };
        let entry_size = match [wanted, LLQ_ENTRY_128, LLQ_ENTRY_192, LLQ_ENTRY_256]
            .into_iter()
            .find(|s| f.entry_size & s != 0)?
        {
            LLQ_ENTRY_128 => 128,
            LLQ_ENTRY_192 => 192,
            _ => 256,
        };
        let before = [LLQ_DESCS_2, 1, 4, 8]
            .into_iter()
            .find(|n| f.descs_before_header & n != 0)?;
        let burst = if f.accel_flags & ACCEL_LIMIT_BURST != 0 {
            f.max_burst / if large { 256 } else { 128 }
        } else {
            0
        };
        Some(Self {
            entry_size,
            descs_before_header: usize::from(before),
            descs_per_entry: if stride == LLQ_MULTIPLE {
                entry_size / TX_DESC
            } else {
                1
            },
            no_meta_cache: f.accel_flags & ACCEL_NO_META_CACHE != 0,
            burst,
            stride,
        })
    }

    /// `ena_com_set_llq`.
    pub fn command(&self) -> Entry {
        let mut e = feature_command(opcode::SET_FEATURE, feature::LLQ, 0, None);
        let d = &mut e[FEATURE_DATA..];
        put16(d, 10, LLQ_INLINE_HEADER);
        put16(
            d,
            14,
            match self.entry_size {
                128 => LLQ_ENTRY_128,
                192 => LLQ_ENTRY_192,
                _ => LLQ_ENTRY_256,
            },
        );
        put16(d, 18, self.descs_before_header as u16);
        put16(d, 22, self.stride);
        put16(d, 28, ACCEL_NO_META_CACHE | ACCEL_LIMIT_BURST);
        e
    }

    /// Header bytes that fit behind the descriptors of a packet's first
    /// entry.
    pub fn max_header(&self) -> usize {
        self.entry_size - self.descs_before_header * TX_DESC
    }
}

// ── receive-side scaling ──────────────────────────────────────────────

/// `ENA_RX_RSS_TABLE_LOG_SIZE`.
pub const RSS_TABLE_LOG: u16 = 7;
pub const RSS_TABLE: usize = 1 << RSS_TABLE_LOG;
/// `ENA_HASH_KEY_SIZE`.
pub const RSS_KEY: usize = 40;
/// `ENA_ADMIN_TOEPLITZ` and `ENA_ADMIN_CRC32`; the feature has a bit each.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum HashFunction {
    Toeplitz = 1,
    Crc32 = 2,
}

/// The packet kinds whose hashed fields are chosen
/// (`enum ena_admin_flow_hash_proto`), and how many the table holds.
pub mod flow {
    pub const TCP4: usize = 0;
    pub const UDP4: usize = 1;
    pub const TCP6: usize = 2;
    pub const UDP6: usize = 3;
    pub const IP4: usize = 4;
    pub const IP6: usize = 5;
    pub const IP4_FRAG: usize = 6;
    pub const NOT_IP: usize = 7;
    pub const COUNT: usize = 16;
}

/// `enum ena_admin_flow_hash_fields`.
pub mod hash_field {
    pub const L2_DA: u16 = 1;
    pub const L2_SA: u16 = 2;
    pub const L3_DA: u16 = 4;
    pub const L3_SA: u16 = 8;
    pub const L4_DP: u16 = 0x10;
    pub const L4_SP: u16 = 0x20;
    pub const L2: u16 = L2_DA | L2_SA;
    pub const L3: u16 = L3_DA | L3_SA;
    pub const L4: u16 = L4_DP | L4_SP;
}

/// `ena_com_set_default_hash_ctrl`.
pub const DEFAULT_HASH_FIELDS: [u16; 8] = [
    hash_field::L3 | hash_field::L4,
    hash_field::L3 | hash_field::L4,
    hash_field::L3 | hash_field::L4,
    hash_field::L3 | hash_field::L4,
    hash_field::L3,
    hash_field::L3,
    hash_field::L3,
    hash_field::L2,
];

/// Bytes in `ena_admin_feature_rss_hash_control`: supported, selected and
/// two reserved sets of [`flow::COUNT`] entries.
pub const HASH_CONTROL: usize = flow::COUNT * 4 * 4;
/// `ena_admin_feature_rss_flow_hash_control`: the key's length in words, a
/// reserved word, the key.
pub const HASH_KEY_BUF: usize = 8 + RSS_KEY;
/// `ena_admin_feature_rss_flow_hash_input`: sort L3 and L4 pairs.
pub const HASH_SORT: u16 = 1 << 1 | 1 << 2;

// ── host information ──────────────────────────────────────────────────

/// Bytes in `struct ena_admin_host_info`.
pub const HOST_INFO: usize = 196;

/// `struct ena_admin_host_info`: who drives the device.
pub fn host_info(bdf: u16, cpus: u16, release: &str, version: u32) -> [u8; HOST_INFO] {
    let mut h = [0; HOST_INFO];
    // The device knows the systems Amazon ports the driver to; this one
    // behaves as Linux's does.
    put32(&mut h, 0, 1);
    let name = b"NARF";
    h[4..4 + name.len()].copy_from_slice(name);
    let n = release.len().min(31);
    h[136..136 + n].copy_from_slice(&release.as_bytes()[..n]);
    put32(&mut h, 168, version);
    put32(&mut h, 172, DRIVER_VERSION);
    put16(&mut h, 184, SPEC_VERSION);
    put16(&mut h, 186, bdf);
    put16(&mut h, 188, cpus);
    put32(&mut h, 192, DRIVER_FEATURES);
    h
}

/// 2.1.0, the interface revision this driver follows (`DRV_MODULE_GEN_*`).
const DRIVER_VERSION: u32 = 2 | 1 << 8;
/// Received data may start inside its buffer, moderation follows the
/// traffic, and RSS can be configured (`ENA_ADMIN_HOST_INFO_*`).
const DRIVER_FEATURES: u32 = 1 << 1 | 1 << 2 | 1 << 4;

// ── events ────────────────────────────────────────────────────────────

/// `enum ena_admin_aenq_group`.
pub mod event {
    pub const LINK_CHANGE: u16 = 0;
    pub const FATAL_ERROR: u16 = 1;
    pub const WARNING: u16 = 2;
    pub const NOTIFICATION: u16 = 3;
    pub const KEEP_ALIVE: u16 = 4;
    /// The groups this driver listens to.
    pub const ALL: u32 =
        1 << LINK_CHANGE | 1 << FATAL_ERROR | 1 << WARNING | 1 << NOTIFICATION | 1 << KEEP_ALIVE;
}
/// `ENA_ADMIN_UPDATE_HINTS`.
pub const NOTIFY_HINTS: u16 = 2;
/// Where an event's own data starts.
pub const EVENT_DATA: usize = 16;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Link(bool),
    Fatal,
    Warning,
    Hints(Hints),
    /// The device's drop counts, in and out.
    KeepAlive {
        rx_drops: u64,
        tx_drops: u64,
    },
    Other(u16),
}

impl Event {
    pub fn decode(e: &Entry) -> Self {
        let d = &e[EVENT_DATA..];
        match get16(e, 0) {
            event::LINK_CHANGE => Self::Link(get32(d, 0) & 1 != 0),
            event::FATAL_ERROR => Self::Fatal,
            event::WARNING => Self::Warning,
            event::NOTIFICATION if get16(e, 2) == NOTIFY_HINTS => Self::Hints(Hints::decode(d)),
            event::KEEP_ALIVE => Self::KeepAlive {
                rx_drops: get64(d, 0),
                tx_drops: get64(d, 8),
            },
            group => Self::Other(group),
        }
    }
}

// ── transmit descriptors ──────────────────────────────────────────────

pub const TX_DESC: usize = 16;
pub const TX_CDESC: usize = 8;
pub const RX_DESC: usize = 16;
pub const RX_CDESC: usize = 16;

/// Shared by data and meta descriptors.
const TX_META: u32 = 1 << 23;
#[cfg(any(test, feature = "kernel-test"))]
const TX_PHASE: u32 = 1 << 24;
const TX_FIRST: u32 = 1 << 26;
const TX_LAST: u32 = 1 << 27;
const TX_COMPLETE: u32 = 1 << 28;

/// `enum ena_eth_io_l3_proto_index` and `_l4_`.
pub const L3_IPV4: u8 = 8;
pub const L3_IPV6: u8 = 11;
pub const L4_TCP: u8 = 12;
pub const L4_UDP: u8 = 13;

/// What a packet asks of the device (`struct ena_com_tx_ctx`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TxOffload {
    pub l3: u8,
    pub l4: u8,
    pub dont_fragment: bool,
    pub tso: bool,
    pub l3_csum: bool,
    pub l4_csum: bool,
    /// The checksum field already holds the pseudo header's sum.
    pub l4_partial: bool,
}

/// `struct ena_com_tx_meta`: where the headers are.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TxHeaders {
    pub mss: u16,
    pub l3_offset: u8,
    pub l3_len: u8,
    /// In 32-bit words.
    pub l4_words: u8,
}

/// The data descriptor of a packet, which NARF's frames, being contiguous,
/// need one of.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TxDesc {
    pub addr: u64,
    pub len: u16,
    /// Header bytes at the front of the packet.
    pub header_len: u8,
    pub req_id: u16,
    pub offload: TxOffload,
    /// No meta descriptor goes before it.
    pub first: bool,
}

impl TxDesc {
    pub fn encode(&self, phase: bool) -> [u8; TX_DESC] {
        let o = self.offload;
        let mut len_ctrl = u32::from(self.len)
            | u32::from(phase) << 24
            | TX_LAST
            | TX_COMPLETE
            | u32::from(self.req_id >> 10 & 0x3F) << 16;
        if self.first {
            len_ctrl |= TX_FIRST;
        }
        let meta = u32::from(self.req_id & 0x3FF) << 22
            | u32::from(o.l3 & 0xF)
            | u32::from(o.dont_fragment) << 4
            | u32::from(o.tso) << 7
            | u32::from(o.l4 & 0x1F) << 8
            | u32::from(o.l3_csum) << 13
            | u32::from(o.l4_csum) << 14
            | u32::from(o.l4_partial) << 17;
        let mut d = [0; TX_DESC];
        put32(&mut d, 0, len_ctrl);
        put32(&mut d, 4, meta);
        put32(&mut d, 8, self.addr as u32);
        put32(
            &mut d,
            12,
            (self.addr >> 32) as u32 & 0xFFFF | u32::from(self.header_len) << 24,
        );
        d
    }

    #[cfg(any(test, feature = "kernel-test"))]
    pub fn decode(d: &[u8]) -> (Self, bool) {
        let (ctrl, meta, hi) = (get32(d, 0), get32(d, 4), get32(d, 12));
        let desc = Self {
            addr: u64::from(get32(d, 8)) | u64::from(hi & 0xFFFF) << 32,
            len: ctrl as u16,
            header_len: (hi >> 24) as u8,
            req_id: (meta >> 22 | (ctrl >> 16 & 0x3F) << 10) as u16,
            offload: TxOffload {
                l3: meta as u8 & 0xF,
                l4: (meta >> 8) as u8 & 0x1F,
                dont_fragment: meta & 1 << 4 != 0,
                tso: meta & 1 << 7 != 0,
                l3_csum: meta & 1 << 13 != 0,
                l4_csum: meta & 1 << 14 != 0,
                l4_partial: meta & 1 << 17 != 0,
            },
            first: ctrl & TX_FIRST != 0,
        };
        (desc, ctrl & TX_PHASE != 0)
    }
}

impl TxHeaders {
    /// `ena_com_create_meta`: an extended meta descriptor the device keeps
    /// for the packets that follow.
    pub fn encode(&self, phase: bool) -> [u8; TX_DESC] {
        let mut d = [0; TX_DESC];
        let ctrl = TX_META
            | 1 << 14
            | u32::from(self.mss >> 10 & 0xF) << 16
            | 1 << 20
            | 1 << 21
            | u32::from(phase) << 24
            | TX_FIRST;
        put32(&mut d, 0, ctrl);
        put32(
            &mut d,
            8,
            u32::from(self.l3_len)
                | u32::from(self.l3_offset) << 8
                | u32::from(self.l4_words & 0x3F) << 16
                | u32::from(self.mss & 0x3FF) << 22,
        );
        d
    }

    /// The headers a meta descriptor describes, with its phase; `None` for a
    /// data descriptor.
    #[cfg(any(test, feature = "kernel-test"))]
    pub fn decode(d: &[u8]) -> Option<(Self, bool)> {
        let (ctrl, word) = (get32(d, 0), get32(d, 8));
        (ctrl & TX_META != 0).then(|| {
            let h = Self {
                mss: (word >> 22 | (ctrl >> 16 & 0xF) << 10) as u16,
                l3_len: word as u8,
                l3_offset: (word >> 8) as u8,
                l4_words: (word >> 16) as u8 & 0x3F,
            };
            (h, ctrl & TX_PHASE != 0)
        })
    }
}

/// Where a transmit completion's flags are; bit 0 is the phase.
pub const TX_CDESC_FLAGS: usize = 3;

// ── receive descriptors ───────────────────────────────────────────────

/// `struct ena_eth_io_rx_desc` for one buffer.
pub fn rx_desc(addr: u64, len: u16, req_id: u16, phase: bool) -> [u8; RX_DESC] {
    let mut d = [0; RX_DESC];
    put16(&mut d, 0, len);
    // First, last, and completion requested.
    d[3] = u8::from(phase) | 1 << 2 | 1 << 3 | 1 << 4;
    put16(&mut d, 4, req_id);
    put32(&mut d, 8, addr as u32);
    put16(&mut d, 12, (addr >> 32) as u16);
    d
}

/// The status word of a receive completion.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RxStatus(pub u32);

impl RxStatus {
    pub fn l3(self) -> u8 {
        self.0 as u8 & 0x1F
    }
    pub fn l4(self) -> u8 {
        (self.0 >> 8) as u8 & 0x1F
    }
    pub fn l3_error(self) -> bool {
        self.0 & 1 << 13 != 0
    }
    pub fn l4_error(self) -> bool {
        self.0 & 1 << 14 != 0
    }
    pub fn fragment(self) -> bool {
        self.0 & 1 << 15 != 0
    }
    pub fn l4_checked(self) -> bool {
        self.0 & 1 << 16 != 0
    }
    pub fn phase(self) -> bool {
        self.0 & 1 << 24 != 0
    }
    pub fn first(self) -> bool {
        self.0 & 1 << 26 != 0
    }
    pub fn last(self) -> bool {
        self.0 & 1 << 27 != 0
    }
}

/// `struct ena_eth_io_rx_cdesc_base`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RxCompletion {
    pub status: RxStatus,
    pub len: u16,
    pub req_id: u16,
    pub hash: u32,
    /// Where the data starts in the first buffer.
    pub offset: u8,
}

impl RxCompletion {
    pub fn decode(d: &[u8]) -> Self {
        Self {
            status: RxStatus(get32(d, 0)),
            len: get16(d, 4),
            req_id: get16(d, 6),
            hash: get32(d, 8),
            offset: d[14],
        }
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub fn encode(&self) -> [u8; RX_CDESC] {
        let mut d = [0; RX_CDESC];
        put32(&mut d, 0, self.status.0);
        put16(&mut d, 4, self.len);
        put16(&mut d, 6, self.req_id);
        put32(&mut d, 8, self.hash);
        d[14] = self.offset;
        d
    }
}

/// `ena_com_update_intr_reg`: both delays in device units, and whether the
/// interrupt may come again.
pub fn intr_control(rx: u16, tx: u16, unmask: bool) -> u32 {
    u32::from(rx & 0x7FFF) | u32::from(tx & 0x7FFF) << 15 | u32::from(unmask) << 30
}

/// `ENA_ETH_IO_NUMA_NODE_CFG_REG`: the node a queue is served from.
pub fn numa_config(node: u8) -> u32 {
    1 << 31 | u32::from(node)
}
