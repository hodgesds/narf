//! The abstract Atlantic hardware interface — Linux `atlantic/aq_hw.h`
//! and `atlantic/aq_hw_utils.c`.
//!
//! Everything a backend needs to know about the NIC lives in [`AqHw`]
//! (`struct aq_hw_s`, which carries `struct aq_nic_cfg_s` the way
//! Linux's `aq_hw->aq_nic_cfg` points at it). Every backend implements
//! [`HwOps`] (`struct aq_hw_ops`); every firmware generation implements
//! [`FwOps`] (`struct aq_fw_ops`). The board table in `pci.rs` picks the
//! `&'static dyn HwOps` at probe and `HwOps::hw_prepare` picks the
//! `&'static dyn FwOps` from the firmware version, exactly as
//! `aq_pci_probe_get_hw_by_id` / `hw_atl_utils_initfw` /
//! `hw_atl2_utils_initfw` do.
//!
//! ## Optional ops
//!
//! Linux leaves an op NULL when a backend lacks it and the core tests
//! the pointer (`if (self->aq_hw_ops->hw_set_fc) ...`). Here every op
//! has a default body that refuses with [`NicError::NotSupported`]
//! (`-EOPNOTSUPP`), and [`HwOps::supports`] / [`FwOps::supports`]
//! answer the pointer test: each backend lists exactly the ops its
//! Linux table sets. Later lanes fill bodies without touching the
//! traits.
//!
//! ## Register access
//!
//! Every backend (`hw_atl` A0/B0/B1, `hw_atl2`) and every register
//! accessor is written against [`RegIo`], not against `MmioRegion`
//! directly, so the kernel-test fixtures drive the whole register
//! conversation through a spec-built fake device while the live path
//! uses the real BAR. [`AqHw`] itself implements [`RegIo`] with Linux's
//! `aq_hw_read_reg` unplug detection (an all-ones read re-checked at
//! `hw_alive_check_addr` sets [`AQ_HW_FLAG_ERR_UNPLUG`]).

// The register helpers, flag bits and trait surface are shared by the
// later lanes; not every item has a caller yet.
#![allow(dead_code)]

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_driver_runtime::MmioRegion;

use crate::ring::{AqRing, AqRingParam};

// ── Errors ──────────────────────────────────────────────────────────

/// Linux errno values the Atlantic code paths return (positive, the
/// NARF `Err(95)` convention).
pub const EPERM: i32 = 1;
pub const EIO: i32 = 5;
pub const ENXIO: i32 = 6;
pub const ENOMEM: i32 = 12;
pub const EBUSY: i32 = 16;
pub const ENODEV: i32 = 19;
pub const EINVAL: i32 = 22;
pub const ENOSPC: i32 = 28;
pub const ERANGE: i32 = 34;
pub const ETIME: i32 = 62;
pub const ENOSR: i32 = 63;
pub const EOPNOTSUPP: i32 = 95;
pub const ETIMEDOUT: i32 = 110;
pub const EREMOTEIO: i32 = 121;
// The RX-filter paths (`aq_filters.c`, `hw_atl*_hw_*filter*`).
pub const ENOENT: i32 = 2;
pub const EEXIST: i32 = 17;
pub const EBADRQC: i32 = 56;
pub const EMSGSIZE: i32 = 90;

/// Driver error. Each variant maps to the errno Linux returns on the
/// same path ([`NicError::errno`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NicError {
    BarMapFailed,
    NoMemory,
    /// Frame outside [1, chip max frame].
    FrameTooLong,
    /// `transmit` couldn't find a free TX descriptor (`NETDEV_TX_BUSY`).
    TxRingFull,
    /// `transmit` polled too long for the descriptor-DD writeback.
    TxTimeout,
    /// MSI-X table couldn't be brought up.
    MsixSetup,
    /// The firmware did not answer a handshake in time (`-ETIMEDOUT`).
    FwTimeout,
    /// The firmware reported a boot failure (`-EIO`).
    FwFailed,
    /// The firmware boot handshake reports no firmware present.
    NoFirmware,
    /// The permanent MAC read back invalid.
    BadMac,
    /// The op is NULL in this backend's Linux table (`-EOPNOTSUPP`).
    NotSupported,
    /// `-EINVAL`.
    Invalid,
    /// `-EIO` (`AQ_HW_FLAG_ERR_HW`).
    Io,
    /// `-ENXIO` (`AQ_HW_FLAG_ERR_UNPLUG`, bad head pointer).
    Unplugged,
    /// `-EBUSY`.
    Busy,
    /// `-ENOSPC`.
    NoSpace,
    /// `-ERANGE`.
    Range,
    /// `-ENODEV`.
    NoDevice,
    /// `-EREMOTEIO`.
    RemoteIo,
    /// `-ENOENT` (`aq_del_fvlan_by_vlan`: no VLAN rule for the id).
    NoEntry,
    /// `-EEXIST` (`aq_check_rule`: the same filter is already set).
    Exists,
    /// `-EBADRQC` (`hw_multicast_list_set`: more addresses than filters).
    BadRqc,
    /// `-EMSGSIZE` (`aq_get_rxnfc_all_rules`: `rule_cnt` too small).
    MsgSize,
    /// `-ETIME` (the MIF RAM semaphore could not be forced,
    /// `hw_atl_utils_fw_downld_dwords`; the A2 shared-buffer
    /// transaction counter never settled).
    Time,
    /// `-1` (`-EPERM`): the bare `return -1` paths
    /// (`hw_atl_utils_fw_rpc_call` without `ATL_HW_CHIP_MIPS`).
    Perm,
    /// `-ENODEV` (`dev_open` on a detached device).
    /// Catch-all with a message.
    Other(&'static str),
}

impl NicError {
    /// The positive errno Linux returns for this error.
    pub const fn errno(self) -> i32 {
        match self {
            NicError::BarMapFailed => EIO,
            NicError::NoMemory => ENOMEM,
            NicError::FrameTooLong => EINVAL,
            NicError::TxRingFull => EBUSY,
            NicError::TxTimeout => ETIMEDOUT,
            NicError::MsixSetup => ENOSPC,
            NicError::FwTimeout => ETIMEDOUT,
            NicError::FwFailed => EIO,
            NicError::NoFirmware => EOPNOTSUPP,
            NicError::BadMac => EINVAL,
            NicError::NotSupported => EOPNOTSUPP,
            NicError::Invalid => EINVAL,
            NicError::Io => EIO,
            NicError::Unplugged => ENXIO,
            NicError::Busy => EBUSY,
            NicError::NoSpace => ENOSPC,
            NicError::Range => ERANGE,
            NicError::NoDevice => ENODEV,
            NicError::RemoteIo => EREMOTEIO,
            NicError::NoEntry => ENOENT,
            NicError::Exists => EEXIST,
            NicError::BadRqc => EBADRQC,
            NicError::MsgSize => EMSGSIZE,
            NicError::Time => ETIME,
            NicError::Perm => EPERM,
            NicError::Other(_) => EIO,
        }
    }
}

/// Result of every op (`int` returning ops in Linux).
pub type AqResult<T = ()> = core::result::Result<T, NicError>;

// ── Register I/O ────────────────────────────────────────────────────

/// Minimal 32-bit register access for the Atlantic register file.
pub(crate) trait RegIo {
    fn read32(&self, offset: u64) -> u32;
    fn write32(&self, offset: u64, value: u32);

    /// 64-bit read (`readq` on `op64bit` parts). The default is
    /// `lo_hi_readq`: the low word first, which latches the high word
    /// of a counter pair.
    fn read64(&self, offset: u64) -> u64 {
        let lo = self.read32(offset);
        let hi = self.read32(offset + 4);
        u64::from(lo) | (u64::from(hi) << 32)
    }

    /// Read-modify-write of a bitfield: set the masked bits to
    /// `value` (already shifted into place).
    fn rmw32(&self, offset: u64, mask: u32, value: u32) {
        let cur = self.read32(offset);
        self.write32(offset, (cur & !mask) | (value & mask));
    }

    /// Set one bit.
    fn set_bit(&self, offset: u64, bit: u32) {
        self.rmw32(offset, bit, bit);
    }

    /// Clear one bit.
    fn clear_bit(&self, offset: u64, bit: u32) {
        self.rmw32(offset, bit, 0);
    }
}

impl RegIo for MmioRegion {
    fn read32(&self, offset: u64) -> u32 {
        // SAFETY: identity-mapped MMIO; the caller owns the BAR.
        unsafe { MmioRegion::read32(self, offset) }
    }

    fn write32(&self, offset: u64, value: u32) {
        // SAFETY: identity-mapped MMIO; the caller owns the BAR.
        unsafe { MmioRegion::write32(self, offset, value) }
    }

    fn read64(&self, offset: u64) -> u64 {
        // SAFETY: identity-mapped MMIO; the caller owns the BAR.
        unsafe { MmioRegion::read64(self, offset) }
    }
}

/// The live register window: Linux's `aq_hw->mmio` (`ioremap` of the
/// first MEM BAR, `aq_pci_probe`).
pub(crate) struct AqMmio(pub(crate) MmioRegion);

// SAFETY: `MmioRegion` is an identity-mapped device window; its raw
// pointer is the only reason auto `Send` is not derived, and the window
// is not thread-affine.
unsafe impl Send for AqMmio {}
// SAFETY: every access is a volatile device-register load/store, safe
// to issue concurrently from several cores (the chip serialises them).
unsafe impl Sync for AqMmio {}

impl RegIo for AqMmio {
    fn read32(&self, offset: u64) -> u32 {
        RegIo::read32(&self.0, offset)
    }
    fn write32(&self, offset: u64, value: u32) {
        RegIo::write32(&self.0, offset, value)
    }
    fn read64(&self, offset: u64) -> u64 {
        RegIo::read64(&self.0, offset)
    }
}

/// `aq_hw_write_reg_bit`: write `val` into the field `msk` at
/// `shift`. Like Linux, `val << shift` is not re-masked, the write is
/// skipped when the register would not change, and a full-width mask
/// writes `val` without reading.
pub(crate) fn write_reg_bit<R: RegIo + ?Sized>(r: &R, addr: u32, msk: u32, shift: u32, val: u32) {
    if msk != !0 {
        let old = r.read32(u64::from(addr));
        let new = (old & !msk) | (val << shift);
        if old != new {
            r.write32(u64::from(addr), new);
        }
    } else {
        r.write32(u64::from(addr), val);
    }
}

/// `aq_hw_read_reg_bit`: the field `msk` at `shift`.
pub(crate) fn read_reg_bit<R: RegIo + ?Sized>(r: &R, addr: u32, msk: u32, shift: u32) -> u32 {
    (r.read32(u64::from(addr)) & msk) >> shift
}

/// `aq_hw_read_reg`: one 32-bit register.
pub(crate) fn read_reg<R: RegIo + ?Sized>(r: &R, addr: u32) -> u32 {
    r.read32(u64::from(addr))
}

/// `aq_hw_write_reg`: one 32-bit register.
pub(crate) fn write_reg<R: RegIo + ?Sized>(r: &R, addr: u32, val: u32) {
    r.write32(u64::from(addr), val);
}

/// `aq_hw_read_reg64` on a non-`op64bit` part (`lo_hi_readq`).
pub(crate) fn read_reg64<R: RegIo + ?Sized>(r: &R, addr: u32) -> u64 {
    let lo = r.read32(u64::from(addr));
    let hi = r.read32(u64::from(addr) + 4);
    u64::from(lo) | (u64::from(hi) << 32)
}

/// `aq_hw_write_reg64` on a non-`op64bit` part (`lo_hi_writeq`).
pub(crate) fn write_reg64<R: RegIo + ?Sized>(r: &R, addr: u32, val: u64) {
    r.write32(u64::from(addr), val as u32);
    r.write32(u64::from(addr) + 4, (val >> 32) as u32);
}

// ── Linux constants ─────────────────────────────────────────────────
// `aq_common.h` / `aq_cfg.h` / `aq_hw.h` / `aq_nic.h` / … come from
// lane llh's `defs.rs` under their Linux names.

pub(crate) use crate::defs::*;

/// `AQ_VLAN_MAX_FILTERS` as an array length.
pub const AQ_VLAN_FILTERS: usize = AQ_VLAN_MAX_FILTERS as usize;
/// `AQ_HW_MULTICAST_ADDRESS_MAX` as an array length.
pub const AQ_HW_MC_MAX: usize = AQ_HW_MULTICAST_ADDRESS_MAX as usize;
/// `AQ_HW_QUEUES_MAX` as an array length.
pub const AQ_HW_QUEUES: usize = AQ_HW_QUEUES_MAX as usize;
/// `AQ_CFG_TCS_MAX` as an array length.
pub const AQ_CFG_TCS: usize = AQ_CFG_TCS_MAX as usize;
/// `AQ_CFG_VECS_MAX` as an array length.
pub const AQ_CFG_VECS: usize = AQ_CFG_VECS_MAX as usize;

// `IFF_*` netdev flags the rx-mode path reads (`uapi/linux/if.h`).
pub const IFF_UP: u32 = 0x1;
pub const IFF_BROADCAST: u32 = 0x2;
pub const IFF_PROMISC: u32 = 0x100;
pub const IFF_ALLMULTI: u32 = 0x200;
pub const IFF_MULTICAST: u32 = 0x1000;
/// `IFF_UNICAST_FLT` (`netdevice.h` private flag; NARF-local bit).
pub const IFF_UNICAST_FLT: u32 = 1 << 13;

/// Ethernet header / FCS lengths (`ETH_HLEN`, `ETH_FCS_LEN`).
pub const ETH_HLEN: u32 = 14;
pub const ETH_FCS_LEN: u32 = 4;

/// Netdev feature bits the caps tables name, at their Linux
/// `NETIF_F_*_BIT` positions (`linux/netdev_features.h`) — the numbering
/// `narf_net::iface::set_hw_features` and the ethtool feature strings
/// use, so the driver's feature words cross the framework unchanged.
pub mod netif_f {
    pub const SG: u64 = 1 << 0;
    pub const HW_CSUM: u64 = 1 << 3;
    pub const HW_VLAN_CTAG_TX: u64 = 1 << 7;
    pub const HW_VLAN_CTAG_RX: u64 = 1 << 8;
    pub const HW_VLAN_CTAG_FILTER: u64 = 1 << 9;
    pub const GRO: u64 = 1 << 14;
    pub const LRO: u64 = 1 << 15;
    pub const TSO: u64 = 1 << 16;
    pub const TSO6: u64 = 1 << 20;
    pub const GSO_PARTIAL: u64 = 1 << 28;
    pub const GSO_UDP_L4: u64 = 1 << 33;
    pub const NTUPLE: u64 = 1 << 38;
    pub const RXHASH: u64 = 1 << 39;
    pub const RXCSUM: u64 = 1 << 40;
    pub const HW_TC: u64 = 1 << 49;
}

// ── aq_hw.h types ───────────────────────────────────────────────────

/// `enum aq_tc_mode`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AqTcMode {
    Invalid,
    /// `AQ_TC_MODE_8TCS` (hardware value 0).
    Tcs8,
    /// `AQ_TC_MODE_4TCS` (hardware value 1).
    Tcs4,
}

impl AqTcMode {
    /// The value Linux programs (`hw_atl_tpb_tps_tx_tc_mode_set`).
    pub const fn hw_value(self) -> u32 {
        match self {
            AqTcMode::Tcs4 => 1,
            _ => 0,
        }
    }
}

/// `struct aq_fc_info`: requested and current flow control
/// (`AQ_NIC_FC_*`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AqFcInfo {
    pub req: u32,
    pub cur: u32,
}

/// `struct aq_rss_parameters` (`aq_rss.h`).
#[derive(Copy, Clone, Debug)]
pub struct AqRssParameters {
    pub base_cpu_number: u16,
    pub indirection_table_size: u16,
    pub hash_secret_key_size: u16,
    pub hash_secret_key: [u32; AQ_CFG_RSS_HASHKEY_SIZE as usize / 4],
    pub indirection_table: [u8; AQ_CFG_RSS_INDIRECTION_TABLE_MAX as usize],
}

impl Default for AqRssParameters {
    fn default() -> Self {
        Self {
            base_cpu_number: 0,
            indirection_table_size: 0,
            hash_secret_key_size: 0,
            hash_secret_key: [0; AQ_CFG_RSS_HASHKEY_SIZE as usize / 4],
            indirection_table: [0; AQ_CFG_RSS_INDIRECTION_TABLE_MAX as usize],
        }
    }
}

/// `struct aq_hw_caps_s` — every field, in Linux order.
#[derive(Copy, Clone, Debug)]
pub struct AqHwCaps {
    /// `NETIF_F_*` bits ([`netif_f`]).
    pub hw_features: u64,
    /// `AQ_NIC_RATE_*` bits.
    pub link_speed_msk: u64,
    pub hw_priv_flags: u32,
    pub media_type: u32,
    pub rxds_max: u32,
    pub txds_max: u32,
    pub rxds_min: u32,
    pub txds_min: u32,
    pub txhwb_alignment: u32,
    pub irq_mask: u32,
    pub vecs: u32,
    pub mtu: u32,
    pub mac_regs_count: u32,
    pub hw_alive_check_addr: u32,
    pub msix_irqs: u8,
    pub tcs_max: u8,
    pub rxd_alignment: u8,
    pub rxd_size: u8,
    pub txd_alignment: u8,
    pub txd_size: u8,
    pub tx_rings: u8,
    pub rx_rings: u8,
    pub flow_control: bool,
    pub is_64_dma: bool,
    pub op64bit: bool,
    pub quirks: u32,
    pub priv_data_len: u32,
}

/// `struct aq_hw_link_status_s`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AqHwLinkStatus {
    pub mbps: u32,
    pub full_duplex: bool,
    pub lp_link_speed_msk: u32,
    pub lp_flow_control: u32,
}

/// `struct aq_stats_s`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AqStats {
    pub brc: u64,
    pub btc: u64,
    pub uprc: u64,
    pub mprc: u64,
    pub bprc: u64,
    pub erpt: u64,
    pub uptc: u64,
    pub mptc: u64,
    pub bptc: u64,
    pub erpr: u64,
    pub mbtc: u64,
    pub bbtc: u64,
    pub mbrc: u64,
    pub bbrc: u64,
    pub ubrc: u64,
    pub ubtc: u64,
    pub dpc: u64,
    pub dma_pkt_rc: u64,
    pub dma_pkt_tc: u64,
    pub dma_oct_rc: u64,
    pub dma_oct_tc: u64,
}

/// `enum hal_atl_utils_fw_state_e` (`hw_atl_utils.h`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FwState {
    /// `MPI_DEINIT` (0).
    Deinit,
    /// `MPI_RESET` (1).
    Reset,
    /// `MPI_INIT` (2).
    Init,
    /// `MPI_POWER` (4).
    Power,
}

impl FwState {
    /// The MPI state-field value.
    pub const fn value(self) -> u32 {
        match self {
            FwState::Deinit => 0,
            FwState::Reset => 1,
            FwState::Init => 2,
            FwState::Power => 4,
        }
    }
}

/// `struct aq_rx_filter_vlan` / `aq_rx_filter_l2` / `aq_rx_filter_l3l4`
/// (`hw_atl_utils.h`, lane llh's `utils_defs.rs`).
pub(crate) use crate::hw_atl::utils_defs::{
    aq_rx_filter_l2 as AqRxFilterL2, aq_rx_filter_l3l4 as AqRxFilterL3l4,
    aq_rx_filter_vlan as AqRxFilterVlan,
};

/// `enum aq_rx_filter_type` (`aq_filters.h`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AqRxFilterType {
    Ethertype,
    Vlan,
    L3l4,
}

// ── aq_nic_cfg_s ────────────────────────────────────────────────────

/// `struct aq_nic_cfg_s` — every field, in Linux order. Linux keeps it
/// in `struct aq_nic_s` and points `aq_hw->aq_nic_cfg` at it; here it
/// lives in [`AqHw::cfg`] and the NIC reaches it through
/// `aq_nic_get_cfg`.
#[derive(Clone, Debug)]
pub struct AqNicCfg {
    pub aq_hw_caps: &'static AqHwCaps,
    pub features: u64,
    /// RX ring size, descriptors.
    pub rxds: u32,
    /// TX ring size, descriptors.
    pub txds: u32,
    /// Allocated RX/TX vectors.
    pub vecs: u32,
    pub link_irq_vec: u32,
    pub irq_type: u32,
    pub itr: u32,
    pub rx_itr: u16,
    pub tx_itr: u16,
    pub rxpageorder: u32,
    pub num_rss_queues: u32,
    pub mtu: u32,
    pub fc: AqFcInfo,
    pub link_speed_msk: u32,
    pub wol: u32,
    pub is_vlan_rx_strip: bool,
    pub is_vlan_tx_insert: bool,
    pub is_vlan_force_promisc: bool,
    pub is_mc_list_enabled: bool,
    pub mc_list_count: u16,
    pub is_autoneg: bool,
    pub is_polling: bool,
    pub is_rss: bool,
    pub is_lro: bool,
    pub is_qos: bool,
    pub is_ptp: bool,
    pub is_media_detect: bool,
    pub downshift_counter: i32,
    pub tc_mode: AqTcMode,
    pub priv_flags: u32,
    pub tcs: u8,
    pub prio_tc_map: [u8; 8],
    pub tc_max_rate: [u32; AQ_CFG_TCS],
    pub tc_min_rate_msk: u32,
    pub tc_min_rate: [u32; AQ_CFG_TCS],
    pub aq_rss: AqRssParameters,
    pub eee_speeds: u32,
}

impl AqNicCfg {
    /// The zeroed `aq_nic_cfg_s` `netdev_priv` hands Linux, with the
    /// board caps pointer set (`aq_pci_probe_get_hw_by_id`).
    pub fn new(caps: &'static AqHwCaps) -> Self {
        Self {
            aq_hw_caps: caps,
            features: 0,
            rxds: 0,
            txds: 0,
            vecs: 0,
            link_irq_vec: 0,
            irq_type: AQ_HW_IRQ_INVALID,
            itr: 0,
            rx_itr: 0,
            tx_itr: 0,
            rxpageorder: 0,
            num_rss_queues: 0,
            mtu: 0,
            fc: AqFcInfo::default(),
            link_speed_msk: 0,
            wol: 0,
            is_vlan_rx_strip: false,
            is_vlan_tx_insert: false,
            is_vlan_force_promisc: false,
            is_mc_list_enabled: false,
            mc_list_count: 0,
            is_autoneg: false,
            is_polling: false,
            is_rss: false,
            is_lro: false,
            is_qos: false,
            is_ptp: false,
            is_media_detect: false,
            downshift_counter: 0,
            tc_mode: AqTcMode::Tcs8,
            priv_flags: 0,
            tcs: 0,
            prio_tc_map: [0; 8],
            tc_max_rate: [0; AQ_CFG_TCS],
            tc_min_rate_msk: 0,
            tc_min_rate: [0; AQ_CFG_TCS],
            aq_rss: AqRssParameters::default(),
            eee_speeds: 0,
        }
    }

    /// `AQ_NIC_CFG_RING_PER_TC`.
    pub const fn ring_per_tc(&self) -> u32 {
        match self.tc_mode {
            AqTcMode::Tcs4 => 8,
            _ => 4,
        }
    }

    /// `AQ_NIC_CFG_TCVEC2RING`.
    pub const fn tcvec2ring(&self, tc: u32, vec: u32) -> u32 {
        tc * self.ring_per_tc() + vec
    }
}

// ── aq_hw_s ─────────────────────────────────────────────────────────

/// Backend-private state (`aq_hw->priv`, sized by
/// `aq_hw_caps_s::priv_data_len`).
#[derive(Debug, Default)]
pub enum AqHwPriv {
    #[default]
    None,
    /// `struct hw_atl2_priv` (`hw_atl2_internal.h`).
    Atl2(alloc::boxed::Box<crate::hw_atl2::internal::hw_atl2_priv>),
}

/// `struct aq_hw_s`: the hardware state every op takes.
pub struct AqHw {
    /// `atomic_t flags` (`AQ_HW_FLAG_*`).
    pub flags: AtomicU32,
    pub rbl_enabled: bool,
    /// `aq_nic_cfg` (owned here, see [`AqNicCfg`]).
    pub cfg: AqNicCfg,
    /// `aq_fw_ops`, set by `HwOps::hw_prepare`.
    pub fw_ops: Option<&'static dyn FwOps>,
    /// `mmio`.
    mmio: Arc<dyn RegIo + Send + Sync>,
    pub aq_link_status: AqHwLinkStatus,
    /// `struct hw_atl_utils_mbox mbox` (FW1x/FW2x mailbox image).
    pub mbox: alloc::boxed::Box<crate::hw_atl::utils_defs::hw_atl_utils_mbox>,
    /// `struct hw_atl_stats_s last_stats`.
    pub last_stats: crate::hw_atl::utils_defs::hw_atl_stats_s,
    pub curr_stats: AqStats,
    pub speed: u64,
    pub itr_tx: u32,
    pub itr_rx: u32,
    /// `ATL_HW_CHIP_*` bits.
    pub chip_features: u32,
    pub fw_ver_actual: u32,
    pub dpc: AtomicU32,
    pub mbox_addr: u32,
    pub rpc_addr: u32,
    pub settings_addr: u32,
    pub rpc_tid: u32,
    /// `struct hw_atl_utils_fw_rpc rpc`.
    pub rpc: alloc::boxed::Box<crate::hw_atl::utils_defs::hw_atl_utils_fw_rpc>,
    pub ptp_clk_offset: i64,
    pub clk_select: i8,
    pub phy_id: u16,
    /// `priv`.
    pub priv_data: AqHwPriv,
}

impl core::fmt::Debug for AqHw {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AqHw")
            .field("flags", &self.flags.load(Ordering::Relaxed))
            .field("chip_features", &self.chip_features)
            .field("fw_ver_actual", &self.fw_ver_actual)
            .field("aq_link_status", &self.aq_link_status)
            .finish_non_exhaustive()
    }
}

impl AqHw {
    /// The `kzalloc`'d `aq_hw_s` `aq_pci_probe` builds: `aq_nic_cfg`
    /// pointed at the board caps, `clk_select = -1`, and `priv`
    /// allocated when the caps carry `priv_data_len`.
    pub fn new(mmio: Arc<dyn RegIo + Send + Sync>, caps: &'static AqHwCaps) -> Self {
        let priv_data = if caps.priv_data_len != 0 {
            AqHwPriv::Atl2(alloc::boxed::Box::default())
        } else {
            AqHwPriv::None
        };
        Self {
            flags: AtomicU32::new(0),
            rbl_enabled: false,
            cfg: AqNicCfg::new(caps),
            fw_ops: None,
            mmio,
            aq_link_status: AqHwLinkStatus::default(),
            mbox: alloc::boxed::Box::new(crate::hw_atl::utils_defs::hw_atl_utils_mbox::ZERO),
            last_stats: crate::hw_atl::utils_defs::hw_atl_stats_s::ZERO,
            curr_stats: AqStats::default(),
            speed: 0,
            itr_tx: 0,
            itr_rx: 0,
            chip_features: 0,
            fw_ver_actual: 0,
            dpc: AtomicU32::new(0),
            mbox_addr: 0,
            rpc_addr: 0,
            settings_addr: 0,
            rpc_tid: 0,
            rpc: alloc::boxed::Box::new(crate::hw_atl::utils_defs::hw_atl_utils_fw_rpc::ZERO),
            ptp_clk_offset: 0,
            clk_select: -1,
            phy_id: 0,
            priv_data,
        }
    }

    /// `aq_hw->aq_nic_cfg->aq_hw_caps`.
    pub fn caps(&self) -> &'static AqHwCaps {
        self.cfg.aq_hw_caps
    }

    /// `self->aq_fw_ops`; refuses with `NotSupported` before
    /// `hw_prepare` chose one (Linux would dereference NULL).
    pub fn fw(&self) -> AqResult<&'static dyn FwOps> {
        self.fw_ops.ok_or(NicError::NotSupported)
    }

    /// The raw register window (no unplug detection).
    pub(crate) fn mmio(&self) -> &Arc<dyn RegIo + Send + Sync> {
        &self.mmio
    }

    /// `ATL_HW_IS_CHIP_FEATURE(hw, f)`.
    pub fn is_chip_feature(&self, feature: u32) -> bool {
        self.chip_features & feature != 0
    }

    /// `aq_utils_obj_set(&hw->flags, mask)`.
    pub fn flags_set(&self, mask: u32) {
        self.flags.fetch_or(mask, Ordering::AcqRel);
    }

    /// `aq_utils_obj_clear(&hw->flags, mask)`.
    pub fn flags_clear(&self, mask: u32) {
        self.flags.fetch_and(!mask, Ordering::AcqRel);
    }

    /// `aq_utils_obj_test(&hw->flags, mask)`.
    pub fn flags_test(&self, mask: u32) -> bool {
        self.flags.load(Ordering::Acquire) & mask != 0
    }

    /// `aq_hw_err_from_flags`: `-ENXIO` once unplugged, `-EIO` on a
    /// hardware error, else success.
    pub fn err_from_flags(&self) -> AqResult {
        if self.flags_test(AQ_HW_FLAG_ERR_UNPLUG) {
            return Err(NicError::Unplugged);
        }
        if self.flags_test(AQ_HW_FLAG_ERR_HW) {
            return Err(NicError::Io);
        }
        Ok(())
    }

    /// `aq_hw_num_tcs`.
    pub fn num_tcs(&self) -> u32 {
        match self.cfg.tc_mode {
            AqTcMode::Tcs8 => 8,
            AqTcMode::Tcs4 => 4,
            AqTcMode::Invalid => 1,
        }
    }

    /// `aq_hw_q_per_tc`.
    pub fn q_per_tc(&self) -> u32 {
        match self.cfg.tc_mode {
            AqTcMode::Tcs8 => 4,
            AqTcMode::Tcs4 => 8,
            AqTcMode::Invalid => 4,
        }
    }

    /// `aq_hw_read_reg64`: `readq` on `op64bit` parts, else
    /// `lo_hi_readq`.
    pub fn read_reg64(&self, addr: u32) -> u64 {
        if self.caps().op64bit {
            self.mmio.read64(u64::from(addr))
        } else {
            read_reg64(self, addr)
        }
    }

    /// `aq_hw_write_reg64` (`lo_hi_writeq`).
    pub fn write_reg64(&self, addr: u32, val: u64) {
        write_reg64(self, addr, val);
    }
}

/// [`AqHw`] is a register window with Linux's `aq_hw_read_reg` unplug
/// detection: an all-ones value whose `hw_alive_check_addr` re-read is
/// also all-ones marks the device unplugged.
impl RegIo for AqHw {
    fn read32(&self, offset: u64) -> u32 {
        let value = self.mmio.read32(offset);
        if value == u32::MAX
            && self.mmio.read32(u64::from(self.caps().hw_alive_check_addr)) == u32::MAX
        {
            self.flags_set(AQ_HW_FLAG_ERR_UNPLUG);
        }
        value
    }

    fn write32(&self, offset: u64, value: u32) {
        self.mmio.write32(offset, value);
    }
}

// ── struct aq_hw_ops ────────────────────────────────────────────────

/// One `struct aq_hw_ops` member, for [`HwOps::supports`] (Linux's
/// "is the op NULL" test).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HwOp {
    RingTxXmit,
    RingRxReceive,
    RingRxFill,
    RingTxHeadUpdate,
    SetMacAddress,
    SoftReset,
    Prepare,
    Reset,
    Init,
    Start,
    Stop,
    RingTxInit,
    RingTxStart,
    RingTxStop,
    RingRxInit,
    RingRxStart,
    RingRxStop,
    IrqEnable,
    IrqDisable,
    IrqRead,
    PacketFilterSet,
    FilterL3l4Set,
    FilterL3l4Clear,
    FilterL2Set,
    FilterL2Clear,
    FilterVlanSet,
    FilterVlanCtrl,
    MulticastListSet,
    InterruptModerationSet,
    RssSet,
    RssHashSet,
    TcRateLimitSet,
    GetRegs,
    GetHwStats,
    GetFwVersion,
    SetOffload,
    RingHwtsRxFill,
    RingHwtsRxReceive,
    GetPtpTs,
    AdjClockFreq,
    AdjSysClock,
    SetSysClock,
    TsToSysClock,
    GpioPulse,
    ExttsGpioEnable,
    EnablePtp,
    GetSyncTs,
    RxExtractTs,
    ExtractHwts,
    RingTxPtpGetTs,
    TxPtpRingInit,
    RxPtpRingInit,
    GetClkSel,
    SetFc,
    SetLoopback,
    GetMacTemp,
    ReadModuleEeprom,
}

/// `struct aq_hw_ops`. Every op defaults to the NULL-pointer refusal
/// ([`NicError::NotSupported`]); [`HwOps::supports`] mirrors the
/// backend's Linux table.
pub trait HwOps: Sync {
    /// Linux table name (`hw_atl_ops_b0`, `hw_atl2_ops`, …).
    fn name(&self) -> &'static str;

    /// Whether the Linux table sets `op`.
    fn supports(&self, op: HwOp) -> bool;

    fn hw_ring_tx_xmit(&self, _hw: &mut AqHw, _ring: &mut AqRing, _frags: u32) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_ring_rx_receive(&self, _hw: &mut AqHw, _ring: &mut AqRing) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_ring_rx_fill(&self, _hw: &mut AqHw, _ring: &mut AqRing, _sw_tail_old: u32) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_ring_tx_head_update(&self, _hw: &mut AqHw, _ring: &mut AqRing) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_set_mac_address(&self, _hw: &mut AqHw, _mac: &[u8; 6]) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_soft_reset(&self, _hw: &mut AqHw) -> AqResult {
        Err(NicError::NotSupported)
    }
    /// `hw_prepare(self, &fw_ops)`: pick and init the firmware ops;
    /// sets [`AqHw::fw_ops`] and returns them.
    fn hw_prepare(&self, _hw: &mut AqHw) -> AqResult<&'static dyn FwOps> {
        Err(NicError::NotSupported)
    }
    fn hw_reset(&self, _hw: &mut AqHw) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_init(&self, _hw: &mut AqHw, _mac: &[u8; 6]) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_start(&self, _hw: &mut AqHw) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_stop(&self, _hw: &mut AqHw) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_ring_tx_init(
        &self,
        _hw: &mut AqHw,
        _ring: &mut AqRing,
        _param: &AqRingParam,
    ) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_ring_tx_start(&self, _hw: &mut AqHw, _ring: &mut AqRing) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_ring_tx_stop(&self, _hw: &mut AqHw, _ring: &mut AqRing) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_ring_rx_init(
        &self,
        _hw: &mut AqHw,
        _ring: &mut AqRing,
        _param: &AqRingParam,
    ) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_ring_rx_start(&self, _hw: &mut AqHw, _ring: &mut AqRing) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_ring_rx_stop(&self, _hw: &mut AqHw, _ring: &mut AqRing) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_irq_enable(&self, _hw: &mut AqHw, _mask: u64) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_irq_disable(&self, _hw: &mut AqHw, _mask: u64) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_irq_read(&self, _hw: &mut AqHw) -> AqResult<u64> {
        Err(NicError::NotSupported)
    }
    fn hw_packet_filter_set(&self, _hw: &mut AqHw, _packet_filter: u32) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_filter_l3l4_set(&self, _hw: &mut AqHw, _data: &AqRxFilterL3l4) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_filter_l3l4_clear(&self, _hw: &mut AqHw, _data: &AqRxFilterL3l4) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_filter_l2_set(&self, _hw: &mut AqHw, _data: &AqRxFilterL2) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_filter_l2_clear(&self, _hw: &mut AqHw, _data: &AqRxFilterL2) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_filter_vlan_set(
        &self,
        _hw: &mut AqHw,
        _vlans: &[AqRxFilterVlan; AQ_VLAN_FILTERS],
    ) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_filter_vlan_ctrl(&self, _hw: &mut AqHw, _enable: bool) -> AqResult {
        Err(NicError::NotSupported)
    }
    /// `hw_multicast_list_set(self, ar_mac[AQ_HW_MULTICAST_ADDRESS_MAX], count)`.
    fn hw_multicast_list_set(
        &self,
        _hw: &mut AqHw,
        _ar_mac: &[[u8; 6]; AQ_HW_MC_MAX],
        _count: u32,
    ) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_interrupt_moderation_set(&self, _hw: &mut AqHw) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_rss_set(&self, _hw: &mut AqHw, _rss: &AqRssParameters) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_rss_hash_set(&self, _hw: &mut AqHw, _rss: &AqRssParameters) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_tc_rate_limit_set(&self, _hw: &mut AqHw) -> AqResult {
        Err(NicError::NotSupported)
    }
    /// `hw_get_regs(self, caps, regs_buff)`: fills
    /// `caps.mac_regs_count` words.
    fn hw_get_regs(&self, _hw: &mut AqHw, _caps: &AqHwCaps, _regs: &mut [u32]) -> AqResult {
        Err(NicError::NotSupported)
    }
    /// `hw_get_hw_stats`: the backend's `curr_stats` (`NULL` → `None`).
    fn hw_get_hw_stats(&self, _hw: &mut AqHw) -> Option<AqStats> {
        None
    }
    fn hw_get_fw_version(&self, _hw: &mut AqHw) -> u32 {
        0
    }
    /// `hw_set_offload(self, aq_nic_cfg)` — the cfg is `hw.cfg`.
    fn hw_set_offload(&self, _hw: &mut AqHw) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_ring_hwts_rx_fill(&self, _hw: &mut AqHw, _ring: &mut AqRing) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_ring_hwts_rx_receive(&self, _hw: &mut AqHw, _ring: &mut AqRing) -> AqResult {
        Err(NicError::NotSupported)
    }
    /// `hw_get_ptp_ts(self, &stamp)`.
    fn hw_get_ptp_ts(&self, _hw: &mut AqHw) -> u64 {
        0
    }
    fn hw_adj_clock_freq(&self, _hw: &mut AqHw, _ppb: i32) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_adj_sys_clock(&self, _hw: &mut AqHw, _delta: i64) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_set_sys_clock(&self, _hw: &mut AqHw, _time: u64, _ts: u64) -> AqResult {
        Err(NicError::NotSupported)
    }
    /// `hw_ts_to_sys_clock(self, ts, &time)`.
    fn hw_ts_to_sys_clock(&self, _hw: &mut AqHw, _ts: u64) -> AqResult<u64> {
        Err(NicError::NotSupported)
    }
    fn hw_gpio_pulse(
        &self,
        _hw: &mut AqHw,
        _index: u32,
        _clk_sel: u32,
        _start: u64,
        _period: u32,
        _hightime: u32,
    ) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_extts_gpio_enable(
        &self,
        _hw: &mut AqHw,
        _index: u32,
        _channel: u32,
        _enable: bool,
    ) -> AqResult {
        Err(NicError::NotSupported)
    }
    /// `enable_ptp(self, param, enable)` (void in Linux).
    fn enable_ptp(&self, _hw: &mut AqHw, _param: u32, _enable: bool) {}
    /// `hw_get_sync_ts(self, &ts)`.
    fn hw_get_sync_ts(&self, _hw: &mut AqHw) -> AqResult<u64> {
        Err(NicError::NotSupported)
    }
    /// `rx_extract_ts(self, p, len, &timestamp)`: returns the
    /// timestamp-trailer length to strip.
    fn rx_extract_ts(&self, _hw: &mut AqHw, _p: &[u8], _timestamp: &mut u64) -> u16 {
        0
    }
    /// `extract_hwts(self, p, len, &timestamp)`.
    fn extract_hwts(&self, _hw: &mut AqHw, _p: &[u8]) -> AqResult<u64> {
        Err(NicError::NotSupported)
    }
    /// `hw_ring_tx_ptp_get_ts(ring)` (no `aq_hw_s` in Linux).
    fn hw_ring_tx_ptp_get_ts(&self, _ring: &AqRing) -> u64 {
        0
    }
    fn hw_tx_ptp_ring_init(&self, _hw: &mut AqHw, _ring: &mut AqRing) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_rx_ptp_ring_init(&self, _hw: &mut AqHw, _ring: &mut AqRing) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_get_clk_sel(&self, _hw: &mut AqHw) -> u32 {
        0
    }
    fn hw_set_fc(&self, _hw: &mut AqHw, _fc: u32, _tc: u32) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn hw_set_loopback(&self, _hw: &mut AqHw, _mode: u32, _enable: bool) -> AqResult {
        Err(NicError::NotSupported)
    }
    /// `hw_get_mac_temp(self, &temp)`, millidegrees C.
    fn hw_get_mac_temp(&self, _hw: &mut AqHw) -> AqResult<u32> {
        Err(NicError::NotSupported)
    }
    /// `hw_read_module_eeprom(self, dev_addr, reg_start_addr, len, data)`
    /// — `len` is `data.len()`.
    fn hw_read_module_eeprom(
        &self,
        _hw: &mut AqHw,
        _dev_addr: u8,
        _reg_start_addr: u8,
        _data: &mut [u8],
    ) -> AqResult {
        Err(NicError::NotSupported)
    }
}

// ── struct aq_fw_ops ────────────────────────────────────────────────

/// One `struct aq_fw_ops` member, for [`FwOps::supports`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FwOp {
    Init,
    Deinit,
    Reset,
    Renegotiate,
    GetMacPermanent,
    SetLinkSpeed,
    SetState,
    UpdateLinkStatus,
    UpdateStats,
    GetMacTemp,
    GetPhyTemp,
    GetFlowControl,
    SetFlowControl,
    LedControl,
    SetPhyloopback,
    SetPower,
    SendFwRequest,
    EnablePtp,
    AdjustPtp,
    SetEeeRate,
    GetEeeRate,
    SetDownshift,
    SetMediaDetect,
    GetLinkCapabilities,
    SendMacsecReq,
    ReadModuleEeprom,
}

/// `struct aq_fw_ops`. Same NULL-op convention as [`HwOps`].
pub trait FwOps: Sync {
    /// Linux table name (`aq_fw_1x_ops`, `aq_fw_2x_ops`, `aq_a2_fw_ops`).
    fn name(&self) -> &'static str;

    /// Whether the Linux table sets `op`.
    fn supports(&self, op: FwOp) -> bool;

    fn init(&self, _hw: &mut AqHw) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn deinit(&self, _hw: &mut AqHw) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn reset(&self, _hw: &mut AqHw) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn renegotiate(&self, _hw: &mut AqHw) -> AqResult {
        Err(NicError::NotSupported)
    }
    /// `get_mac_permanent(self, mac)`.
    fn get_mac_permanent(&self, _hw: &mut AqHw) -> AqResult<[u8; 6]> {
        Err(NicError::NotSupported)
    }
    /// `set_link_speed(self, speed)` — `AQ_NIC_RATE_*` mask.
    fn set_link_speed(&self, _hw: &mut AqHw, _speed: u32) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn set_state(&self, _hw: &mut AqHw, _state: FwState) -> AqResult {
        Err(NicError::NotSupported)
    }
    /// `update_link_status`: refreshes `hw.aq_link_status`.
    fn update_link_status(&self, _hw: &mut AqHw) -> AqResult {
        Err(NicError::NotSupported)
    }
    /// `update_stats`: refreshes `hw.curr_stats`.
    fn update_stats(&self, _hw: &mut AqHw) -> AqResult {
        Err(NicError::NotSupported)
    }
    /// `get_mac_temp(self, &temp)`, millidegrees C.
    fn get_mac_temp(&self, _hw: &mut AqHw) -> AqResult<i32> {
        Err(NicError::NotSupported)
    }
    /// `get_phy_temp(self, &temp)`, millidegrees C.
    fn get_phy_temp(&self, _hw: &mut AqHw) -> AqResult<i32> {
        Err(NicError::NotSupported)
    }
    /// `get_flow_control(self, &fcmode)`: the negotiated `AQ_NIC_FC_*`.
    fn get_flow_control(&self, _hw: &mut AqHw) -> AqResult<u32> {
        Err(NicError::NotSupported)
    }
    fn set_flow_control(&self, _hw: &mut AqHw) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn led_control(&self, _hw: &mut AqHw, _mode: u32) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn set_phyloopback(&self, _hw: &mut AqHw, _mode: u32, _enable: bool) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn set_power(&self, _hw: &mut AqHw, _power_state: u32, _mac: &[u8; 6]) -> AqResult {
        Err(NicError::NotSupported)
    }
    /// `send_fw_request(self, fw_req, size)`: the packed
    /// `struct hw_fw_request_iface` bytes.
    fn send_fw_request(&self, _hw: &mut AqHw, _fw_req: &[u8]) -> AqResult {
        Err(NicError::NotSupported)
    }
    /// `enable_ptp(self, enable)` (void in Linux).
    fn enable_ptp(&self, _hw: &mut AqHw, _enable: bool) {}
    /// `adjust_ptp(self, adj)` (void in Linux).
    fn adjust_ptp(&self, _hw: &mut AqHw, _adj: u64) {}
    fn set_eee_rate(&self, _hw: &mut AqHw, _speed: u32) -> AqResult {
        Err(NicError::NotSupported)
    }
    /// `get_eee_rate(self, &rate, &supported_rates)`.
    fn get_eee_rate(&self, _hw: &mut AqHw) -> AqResult<(u32, u32)> {
        Err(NicError::NotSupported)
    }
    fn set_downshift(&self, _hw: &mut AqHw, _counter: u32) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn set_media_detect(&self, _hw: &mut AqHw, _enable: bool) -> AqResult {
        Err(NicError::NotSupported)
    }
    fn get_link_capabilities(&self, _hw: &mut AqHw) -> u32 {
        0
    }
    /// `send_macsec_req(self, msg, resp)`: the packed
    /// `struct macsec_msg_fw_request` / `macsec_msg_fw_response` bytes.
    fn send_macsec_req(&self, _hw: &mut AqHw, _msg: &[u8], _resp: &mut [u8]) -> AqResult {
        Err(NicError::NotSupported)
    }
    /// `read_module_eeprom(self, dev_addr, reg_start_addr, len, data)`.
    fn read_module_eeprom(
        &self,
        _hw: &mut AqHw,
        _dev_addr: u8,
        _reg_start_addr: u8,
        _data: &mut [u8],
    ) -> AqResult {
        Err(NicError::NotSupported)
    }
}
