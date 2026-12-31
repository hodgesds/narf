// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/igc/. See LICENSES.md.

//! Intel I225/I226 native Ethernet driver.
//! Protocol reference: ~/git/linux ecd997b0189a, drivers/net/ethernet/intel/igc.
//! Advanced queues, checked offloads and DMA ownership through completion/reset.

pub const IGC_VENDOR: u16 = 0x8086;

/// I225-LM (LAN-on-motherboard variant).
pub const IGC_I225_LM: u16 = 0x15F2;
/// I225-V (consumer variant).
pub const IGC_I225_V: u16 = 0x15F3;
/// I225-IT (industrial-temp).
pub const IGC_I225_IT: u16 = 0x0D9F;
/// I225-I (server / iLM).
pub const IGC_I225_I: u16 = 0x15F8;
/// I220-V (1 GbE Foxville-Lite).
pub const IGC_I220_V: u16 = 0x15F7;
/// I225-K — NUC / embedded.
pub const IGC_I225_K: u16 = 0x3100;
/// I225-K2 — NUC stepping.
pub const IGC_I225_K2: u16 = 0x3101;
/// I225-LMVP — vPro stepping.
pub const IGC_I225_LMVP: u16 = 0x5502;
/// I225 blank NVM — boot fallback.
pub const IGC_I225_BLANK_NVM: u16 = 0x15FD;
/// I226-LM (LAN-on-motherboard).
pub const IGC_I226_LM: u16 = 0x125B;
/// I226-V.
pub const IGC_I226_V: u16 = 0x125C;
/// I226-IT.
pub const IGC_I226_IT: u16 = 0x125D;
/// I226-K — NUC / embedded.
pub const IGC_I226_K: u16 = 0x3102;
/// I226-LMVP — vPro stepping.
pub const IGC_I226_LMVP: u16 = 0x5503;
/// I226 blank NVM — boot fallback.
pub const IGC_I226_BLANK_NVM: u16 = 0x125F;
/// I221-V (1 GbE).
pub const IGC_I221_V: u16 = 0x125E;

pub const SRRCTL_DESCTYPE_ADV_ONEBUF: u32 = 1 << 25;
pub const IMS_TXDW: u32 = 1 << 0;
pub const IMS_LSC: u32 = 1 << 2;
pub const IMS_RXO: u32 = 1 << 6;
pub const IMS_RXDMT0: u32 = 1 << 4;
pub const IMS_RXT0: u32 = 1 << 7;
pub const IMS_DEFAULT: u32 = IMS_TXDW | IMS_LSC | IMS_RXO | IMS_RXDMT0 | IMS_RXT0;
pub const IMS_DOUTSYNC: u32 = 1 << 28;
pub const IMS_DRSTA: u32 = 1 << 30;
/// Causes for the MSI-X "other" vector (Linux `igc_irq_enable`). Queue
/// causes are routed through IVAR; leaving them in IMS as well would
/// raise the administrative vector for ordinary traffic.
pub const IMS_MSIX_OTHER: u32 = IMS_LSC | IMS_DOUTSYNC | IMS_DRSTA;
pub const GPIE_NSICR: u32 = 1 << 0;
pub const GPIE_MULTIPLE_MSIX: u32 = 1 << 4;
pub const GPIE_EIAME: u32 = 1 << 30;
pub const GPIE_PBA: u32 = 1 << 31;
pub const IGC_ADVTXD_DTYP_DATA: u32 = 0x0030_0000;
/// Advanced TX context descriptor type (bits[21:20] = 0b10).
pub const IGC_ADVTXD_DTYP_CTXT: u32 = 0x0020_0000;
pub const IGC_ADVTXD_DCMD_DEXT: u32 = 1 << 29;
pub const IGC_ADVTXD_DCMD_RS: u32 = 1 << 27;
pub const IGC_ADVTXD_DCMD_IFCS: u32 = 1 << 25;
pub const IGC_ADVTXD_DCMD_EOP: u32 = 1 << 24;
/// TSE — TCP Segmentation Enable (bit 31 of cmd_type_len).
pub const IGC_ADVTXD_DCMD_TSE: u32 = 1 << 31;
/// PAYLEN shift — payload length sits at bits[31:14] of olinfo_status.
pub const IGC_ADVTXD_PAYLEN_SHIFT: u32 = 14;
/// Insert IP checksum (bit 8 of olinfo_status POPTS field).
pub const IGC_TXD_POPTS_IXSM: u32 = 0x0100;
/// Insert TCP/UDP checksum (bit 9 of olinfo_status POPTS field).
pub const IGC_TXD_POPTS_TXSM: u32 = 0x0200;
/// MAC length shift in vlan_macip_lens (bits[18:9]).
pub const IGC_ADVTXD_MACLEN_SHIFT: u32 = 9;
/// TUCMD: IPv4 packet.
pub const IGC_ADVTXD_TUCMD_IPV4: u32 = 0x400;
/// TUCMD: L4 type = TCP.
pub const IGC_ADVTXD_TUCMD_L4T_TCP: u32 = 0x800;
/// L4 length shift in mss_l4len_idx (bits[15:8]).
pub const IGC_ADVTXD_L4LEN_SHIFT: u32 = 8;
/// MSS shift in mss_l4len_idx (bits[31:16]).
pub const IGC_ADVTXD_MSS_SHIFT: u32 = 16;

/// Advanced TX context descriptor. Precedes the data descriptor for
/// TSO; carries MSS / L4len / TUCMD. Layout mirrors igc_base.h.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default)]
pub struct AdvTxCtxtDesc {
    pub vlan_macip_lens: u32,
    pub launch_time: u32,
    pub type_tucmd_mlhl: u32,
    pub mss_l4len_idx: u32,
}

/// Advanced TX data descriptor. Replaces the legacy 8-byte descriptor
/// on igc hardware when DEXT is set. Used for both plain sends and TSO.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default)]
pub struct AdvTxDataDesc {
    pub buffer_addr: u64,
    pub cmd_type_len: u32,
    pub olinfo_status: u32,
}

// ── Descriptor offload impl blocks ──────────────────────────────────

impl AdvTxCtxtDesc {
    /// Build a TSO context descriptor for an IPv4/TCP frame.
    pub fn new_tso_v4(mac_len: u8, ip_len: u8, l4_len: u8, mss: u16) -> Self {
        let vlan_macip_lens = (ip_len as u32) | ((mac_len as u32) << IGC_ADVTXD_MACLEN_SHIFT);
        let type_tucmd_mlhl = IGC_ADVTXD_DCMD_DEXT
            | IGC_ADVTXD_DTYP_CTXT
            | IGC_ADVTXD_TUCMD_IPV4
            | IGC_ADVTXD_TUCMD_L4T_TCP;
        let mss_l4len_idx =
            ((l4_len as u32) << IGC_ADVTXD_L4LEN_SHIFT) | ((mss as u32) << IGC_ADVTXD_MSS_SHIFT);
        AdvTxCtxtDesc {
            vlan_macip_lens,
            launch_time: 0,
            type_tucmd_mlhl,
            mss_l4len_idx,
        }
    }
}

impl AdvTxDataDesc {
    /// Build a data descriptor with IP + TCP/UDP checksum offload.
    pub fn with_csum(addr: u64, len: u16) -> Self {
        let cmd_type_len = (len as u32)
            | IGC_ADVTXD_DTYP_DATA
            | IGC_ADVTXD_DCMD_DEXT
            | IGC_ADVTXD_DCMD_RS
            | IGC_ADVTXD_DCMD_IFCS
            | IGC_ADVTXD_DCMD_EOP;
        let olinfo_status =
            ((len as u32) << IGC_ADVTXD_PAYLEN_SHIFT) | IGC_TXD_POPTS_IXSM | IGC_TXD_POPTS_TXSM;
        AdvTxDataDesc {
            buffer_addr: addr,
            cmd_type_len,
            olinfo_status,
        }
    }

    /// Build a data descriptor with TSO enabled. The hardware segments
    /// using the MSS from the preceding context descriptor.
    pub fn with_tso(addr: u64, len: u16, _mss: u16) -> Self {
        let cmd_type_len = (len as u32)
            | IGC_ADVTXD_DTYP_DATA
            | IGC_ADVTXD_DCMD_DEXT
            | IGC_ADVTXD_DCMD_RS
            | IGC_ADVTXD_DCMD_IFCS
            | IGC_ADVTXD_DCMD_EOP
            | IGC_ADVTXD_DCMD_TSE;
        let olinfo_status =
            ((len as u32) << IGC_ADVTXD_PAYLEN_SHIFT) | IGC_TXD_POPTS_IXSM | IGC_TXD_POPTS_TXSM;
        AdvTxDataDesc {
            buffer_addr: addr,
            cmd_type_len,
            olinfo_status,
        }
    }
}

use crate::{
    hardware::{self, Registers},
    packet::{MAX_MTU, MAX_TSO},
    queue::{Queue, COUNT},
};
use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use narf_bus::{enable_msix, map_bar_control, BusDevice, BusDeviceCap, MmioRegion, MsixTable};
use narf_capabilities::{Cap, CapError, CapOp, Write};
use narf_ipc::{channel, Consumer, Producer};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbVec};
use narf_lib::waker_list::WakerList;
use narf_net::{Frame, OffloadCapabilities, TxMeta, RX_RING_N, TX_RING_N};

const STOPPED: u8 = 0;
const RUNNING: u8 = 1;
const CHANGING: u8 = 2;
const SUSPENDED: u8 = 3;
const FAILED: u8 = 4;
const ADMIN_DOWN: u8 = 5;
const REMOVED: u8 = 6;
#[path = "control.rs"]
pub(crate) mod control;
const OFFLOADS: OffloadCapabilities = OffloadCapabilities {
    tx_checksum: true,
    rx_checksum: true,
    max_tso_bytes: MAX_TSO as u32,
    vlan_insert: true,
    ..OffloadCapabilities::NONE
};

pub use crate::protocol::IgcError;

struct Check;
impl CapOp<BusDeviceCap, Write> for Check {
    type Output = ();
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<(), CapError> {
        Ok(())
    }
}

fn pci_current<T>(
    cap: &Cap<BusDeviceCap, Write>,
    operation: impl FnOnce() -> T,
) -> Result<T, IgcError> {
    struct Access<F>(F);
    impl<T, F: FnOnce() -> T> CapOp<BusDeviceCap, Write> for Access<F> {
        type Output = T;
        fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
            Ok(self.0())
        }
    }
    cap.invoke(Access(operation))
        .map_err(|_| IgcError::BarMapFailed)
}

#[derive(Clone, Copy, Debug)]
struct Hardware {
    mmio: MmioRegion,
    cap: Cap<BusDeviceCap, Write>,
}
struct RegisterAccess<'a> {
    hw: &'a Hardware,
    reg: u64,
    value: Option<u32>,
}
struct PcieStatusAccess<'a>(&'a BusDevice);
impl CapOp<BusDeviceCap, Write> for PcieStatusAccess<'_> {
    type Output = Result<narf_bus::pci_express::PcieStatus, narf_bus::pci_express::PcieCapError>;
    fn execute(self, cap: &Cap<BusDeviceCap, Write>) -> Result<Self::Output, CapError> {
        // Retain the current PCI invocation across the capability-list walk
        // and reads; read_status alone checks only a previously live grant.
        Ok(narf_bus::pci_express::read_status(&cap.derive()?, self.0))
    }
}

struct DmaSnoopingAccess<'a>(&'a BusDevice);
pub(crate) trait PcieConfig {
    fn read(&self, offset: u16) -> Result<u32, IgcError>;
    fn write(&self, offset: u16, value: u32) -> Result<(), IgcError>;
}
struct DeviceConfig<'a> {
    cap: &'a Cap<BusDeviceCap, Write>,
    device: &'a BusDevice,
}
impl PcieConfig for DeviceConfig<'_> {
    fn read(&self, offset: u16) -> Result<u32, IgcError> {
        narf_bus::pci::read_config32(self.cap, self.device, offset)
            .map_err(|_| IgcError::BarMapFailed)
    }
    fn write(&self, offset: u16, value: u32) -> Result<(), IgcError> {
        narf_bus::pci::write_config32(self.cap, self.device, offset, value)
            .map_err(|_| IgcError::BarMapFailed)
    }
}

pub(crate) fn require_dma_snooping(
    config: &impl PcieConfig,
    express_offset: u64,
) -> Result<(u16, u16), IgcError> {
    if !(0x40..=0xf4).contains(&express_offset) || express_offset % 4 != 0 {
        return Err(IgcError::Other("PCIe Device Control unavailable"));
    }
    let offset = (express_offset + 8) as u16;
    let before = config.read(offset)?;
    if before == u32::MAX {
        return Err(IgcError::Other("PCIe device unavailable"));
    }
    // alloc_coherent supplies cached memory. Do not allow this endpoint to
    // opt out of interconnect cache snooping. Preserve all other controls.
    const NO_SNOOP_ENABLE: u16 = 0x0800;
    let control = before as u16;
    let wanted = control & !NO_SNOOP_ENABLE;
    if wanted != control {
        // The upper half is Device Status (RW1C): write zeros there rather
        // than acknowledging errors observed in `before`.
        config.write(offset, u32::from(wanted))?;
    }
    let after = config.read(offset)?;
    if after == u32::MAX || after as u16 != wanted {
        return Err(IgcError::Other("PCIe DMA snooping readback failed"));
    }
    Ok((control, after as u16))
}

impl CapOp<BusDeviceCap, Write> for DmaSnoopingAccess<'_> {
    type Output = Result<(u16, u16), IgcError>;
    fn execute(self, cap: &Cap<BusDeviceCap, Write>) -> Result<Self::Output, CapError> {
        let configure = || {
            // SAFETY: the live device invocation encloses the bounded
            // capability walk and every subsequent configuration access.
            let offset =
                unsafe { narf_bus::pci_cap::find_cap(self.0, narf_bus::pci_express::PCIE_CAP_ID) }
                    .map_err(|_| IgcError::BarMapFailed)?
                    .ok_or(IgcError::Other("PCIe Device Control unavailable"))?;
            require_dma_snooping(
                &DeviceConfig {
                    cap,
                    device: self.0,
                },
                offset,
            )
        };
        Ok(configure())
    }
}

pub(crate) fn configure_dma_snooping(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<(u16, u16), IgcError> {
    // read/write_config32 check a prior grant only; invoke must enclose
    // the complete read/modify/write/readback operation.
    cap.invoke(DmaSnoopingAccess(device))
        .map_err(|_| IgcError::BarMapFailed)?
}

fn verify_memory_only(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Result<(), IgcError> {
    use narf_bus::pci::cmd::{BUS_MASTER, INTX_DISABLE, MEM_SPACE};
    let command = narf_bus::pci::read_command(cap, device).map_err(|_| IgcError::BarMapFailed)?;
    if command == u16::MAX
        || command & (BUS_MASTER | MEM_SPACE | INTX_DISABLE) != MEM_SPACE | INTX_DISABLE
    {
        return Err(IgcError::Other("PCI memory-only setup rejected"));
    }
    Ok(())
}

impl CapOp<BusDeviceCap, Write> for RegisterAccess<'_> {
    type Output = u32;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<u32, CapError> {
        assert!(self.reg % 4 == 0 && self.reg + 4 <= self.hw.mmio.len);
        // SAFETY: live exclusive device capability is checked by invoke;
        // alignment and mapped bounds are checked above.
        unsafe {
            if let Some(value) = self.value {
                self.hw.mmio.write32(self.reg, value);
                Ok(0)
            } else {
                Ok(self.hw.mmio.read32(self.reg))
            }
        }
    }
}
impl Registers for Hardware {
    fn read(&self, reg: u64) -> u32 {
        self.cap
            .invoke(RegisterAccess {
                hw: self,
                reg,
                value: None,
            })
            .unwrap_or(u32::MAX)
    }
    fn write(&self, reg: u64, value: u32) {
        let _ = self.cap.invoke(RegisterAccess {
            hw: self,
            reg,
            value: Some(value),
        });
    }
    fn wait(&self, us: u64, ready: impl FnMut() -> bool) -> bool {
        hardware::wait_until(us, ready)
    }
    fn delay(&self, us: u64) {
        let deadline = narf_time::Deadline::after_us(us);
        narf_scheduler::responsive_spin_until(|| deadline.expired(), deadline);
    }
    fn note(&self, message: &'static str) {
        use core::fmt::Write;
        let _ = writeln!(narf_console::Writer, "[igc] {message}");
    }
}

/// Cumulative diagnostics. Hardware counters are clear-on-read and sampled
/// only by the maintenance worker, so snapshots never clear another reader.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IgcStats {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub crc_errors: u64,
    pub missed_packets: u64,
    pub rx_drops: u64,
    pub tx_rejected: u64,
    pub resets: u64,
    /// TX stall recoveries (Linux `tx_timeout_count`): the supervisor
    /// recovers a queue stalled 5s, mirroring `ndo_tx_timeout` + the TX
    /// hang detection that increment Linux's counter.
    pub tx_timeouts: u64,
}

#[derive(Clone, Debug)]
struct Config {
    mac: [u8; 6],
    /// Linux `dev->perm_addr`: the probe-time RAL0 address from NVM.
    /// `set_mac` rewrites `mac` (and RAL0) but never this, so
    /// `ETHTOOL_GPERMADDR` keeps returning the factory address.
    permanent_mac: [u8; 6],
    mtu: u32,
    promiscuous: bool,
    all_multicast: bool,
    multicast: Vec<[u8; 6]>,
    unicast: Vec<[u8; 6]>,
}

#[derive(Debug)]
pub struct Igc {
    hw: Hardware,
    device: BusDevice,
    /// Per-device DMA scope from `narf_bus::dma::configure`
    /// (#4015), cloned into every queue (and queue resize).
    dma: narf_io::DmaDevice,
    config: IrqSafeSpinLock<Config>,
    mtu: AtomicU32,
    queues: crate::queue_set::QueueSet,
    ptp: IrqSafeSpinLock<crate::ptp::ClockState>,
    phc_index: core::sync::atomic::AtomicI32,
    counters: IrqSafeSpinLock<crate::counters::Counters>,
    queue_history: IrqSafeSpinLock<[[u64; 10]; 4]>,
    /// Linux `msg_enable` (ETHTOOL_GMSGLVL/SMSGLVL). Default is
    /// DEFAULT_MSG_ENABLE = NETIF_MSG_DRV | NETIF_MSG_PROBE | NETIF_MSG_LINK.
    msglevel: IrqSafeSpinLock<u32>,
    /// Linux private flags (ETHTOOL_GPFLAGS/SPFLAGS): bit 0 `legacy-rx`
    /// (stored only; no datapath consumer in Linux igc either), bit 1
    /// `reverse-tsn-txq-prio` (reverses TXARB under an active TSN schedule).
    priv_flags: IrqSafeSpinLock<u32>,
    /// UDP RSS L4 hashing (Linux IGC_FLAG_RSS_FIELD_IPV4/6_UDP), set via
    /// ETHTOOL_SRXFH. Off by default, matching Linux igc_setup_mrqc.
    rss_udp: IrqSafeSpinLock<(bool, bool)>,
    /// PCI Revision ID (config offset 8, low byte), for the ethtool regs
    /// version word. Read once at bring-up; 0 when the config read fails.
    pci_revision: u8,
    schedule: IrqSafeSpinLock<crate::traffic::Schedule>,
    flows: IrqSafeSpinLock<Vec<narf_net::nic::FlowRule>>,
    merge: IrqSafeSpinLock<crate::merge::Merge>,
    quarantine: IrqSafeSpinLock<Vec<Arc<Vec<Arc<Queue>>>>>,
    settings: IrqSafeSpinLock<narf_net::nic::Settings>,
    ifname: crate::publish::IfName,
    cookie: u64,
    removed: AtomicBool,
    /// Tasks parked until the device goes away (`until_removed`): the
    /// receive pumps and the transmit consumer, which otherwise sleep on
    /// their interrupt or ring alone.
    removal_wakers: WakerList,
    /// The maintenance worker while it sleeps out its watchdog period, and
    /// whether something asked for a pass sooner (an admin or recovery
    /// request, a TX timestamp, the link-change interrupt) — Linux's
    /// `mod_timer(&adapter->watchdog_timer, jiffies + 1)`.
    maint_waker: IrqSafeSpinLock<Option<core::task::Waker>>,
    maint_kicked: AtomicBool,
    admin_up: AtomicBool,
    recovery_requested: AtomicBool,
    completion_autopsy_pending: AtomicBool,
    pub(crate) irq_routes: Vec<IrqRoute>,
    /// `coalesce_us` as last programmed, for the receive tasks' dynamic
    /// moderation (Linux `rx_itr_setting`), read without the settings lock.
    itr_setting: AtomicU32,
    /// Bumped whenever EITR is reprogrammed, so a receive task drops the
    /// interval it last wrote.
    itr_epoch: AtomicU32,
    /// Negotiated speed as last published, 0 while unknown.
    link_mbps: AtomicU32,
    state: AtomicU8,
    active: AtomicUsize,
    control_busy: AtomicBool,
    stats: IrqSafeSpinLock<IgcStats>,
    msix: IrqSafeSpinLock<Option<MsixTable>>,
    saved_pci: narf_bus::pci::SavedPciConfig,
    published_link: IrqSafeSpinLock<crate::publish::LinkSample>,
    /// `adapter->xdp_prog`: the native XDP program (`igc_xdp_set_prog`).
    xdp_prog: XdpProgSlot,
    /// `netdev->xdp_features`: [`igc_xdp_features`], read lock-free by a
    /// redirect into this device (`__xdp_enqueue`).
    xdp_features: AtomicU64,
    /// Administrative vector; queue completions use `irq_routes` when available.
    pub irq_vector: Option<u8>,
    pub rx_ipc_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    pub tx_ipc_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
}

struct Operation<'a>(&'a AtomicUsize);
impl Drop for Operation<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
struct ControlLease<'a>(&'a AtomicBool);
impl Drop for ControlLease<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

// Failed initialization retains all DMA and BAR ownership. A failed reset
// cannot prove that the controller has stopped touching its old rings.
static RETAINED: IrqSafeSpinLock<TcbVec<TcbArc<Igc>>> = IrqSafeSpinLock::new(TcbVec::new());
static NEXT_COOKIE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
#[derive(Clone, Copy, Debug)]
pub(crate) struct IrqRoute {
    vector: u8,
    index: u8,
}
/// Hardware bound to each kernel vector, with the EIMS bits its handler
/// must restore. EIAM auto-masks every MSI-X vector when it fires: queue
/// vectors are re-armed by their pump after polling, while nothing else
/// services the administrative vector, so its handler re-arms it itself
/// (Linux `igc_msix_other`).
static ISR_HW: [IrqSafeSpinLock<Option<(Hardware, u32)>>; 256] =
    [const { IrqSafeSpinLock::new(None) }; 256];
/// EIMS bits the handler for MSI-X entry `index` re-arms on its own.
pub const fn isr_rearm_mask(index: u8) -> u32 {
    if index == 0 {
        1
    } else {
        0
    }
}
/// Linux `igc_irq_enable` (MSI-X): unmask the `vectors` routed MSI-X
/// vectors in EIMS and the link/other causes in IMS. A device with no
/// routes polls and has nothing to unmask.
pub(crate) fn irq_enable(r: &impl Registers, vectors: usize) {
    if vectors == 0 {
        return;
    }
    r.write(0x1524, (1u32 << vectors) - 1);
    r.write(0x1508, IMS_MSIX_OTHER);
}
/// [`irq_enable`], then fire every routed vector once through EICS (as
/// Linux `igc_tx_timeout` kicks its rings): a pump whose interrupt was
/// consumed while it could not poll would otherwise leave the frames that
/// interrupt announced in the ring until the next one arrives.
pub(crate) fn irq_resume(r: &impl Registers, vectors: usize) {
    irq_enable(r, vectors);
    if vectors != 0 {
        r.write(0x1520, (1u32 << vectors) - 1);
    }
}
/// Acknowledge one MSI-X vector: clear the legacy causes (ICR is
/// clear-on-read under GPIE.NSICR), then restore the EIMS bits this
/// handler owns.
pub(crate) fn service_vector(r: &impl Registers, rearm: u32) -> u32 {
    let icr = r.read(0x1500);
    if rearm != 0 {
        r.write(0x1524, rearm);
    }
    icr
}
fn igc_isr(cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    let vector = cookie as usize & 255;
    let bound = *ISR_HW[vector].lock();
    if let Some((hw, rearm)) = bound {
        // `igc_msix_other` / `igc_intr`: a link change re-runs the watchdog
        // at once (`mod_timer(&adapter->watchdog_timer, jiffies + 1)`).
        if service_vector(&hw, rearm) & IMS_LSC != 0 {
            MAINT_KICKS[vector].store(true, Ordering::Release);
            let w = MAINT_WAKERS[vector].lock().clone();
            if let Some(w) = w {
                w.wake_by_ref();
            }
        }
    }
    narf_interrupts::dispatch::IrqStatus::Handled
}

/// Per vector: the maintenance worker of the device the vector belongs to,
/// and whether a link-change interrupt asked it for a pass.
static MAINT_WAKERS: [IrqSafeSpinLock<Option<core::task::Waker>>; 256] =
    [const { IrqSafeSpinLock::new(None) }; 256];
static MAINT_KICKS: [AtomicBool; 256] = [const { AtomicBool::new(false) }; 256];
fn queue_cpu(queue: usize) -> u32 {
    let online = narf_scheduler::online_cpu_set().mask();
    online
        .nth(queue % online.count().max(1))
        .map_or(0, |cpu| cpu as u32)
}

impl Igc {
    /// Run `f` until it completes or the device is removed (`None`).
    async fn until_removed<F: core::future::Future>(&self, f: F) -> Option<F::Output> {
        let mut f = core::pin::pin!(f);
        core::future::poll_fn(|cx| {
            if self.removed.load(Ordering::Acquire) {
                return core::task::Poll::Ready(None);
            }
            self.removal_wakers.add(cx.waker());
            // Registered before the re-check: `remove` sets the flag, then
            // wakes every registered waiter.
            if self.removed.load(Ordering::Acquire) {
                return core::task::Poll::Ready(None);
            }
            f.as_mut().poll(cx).map(Some)
        })
        .await
    }

    /// Ask the maintenance worker for a pass now (`igc_watchdog` re-armed
    /// for the next jiffy). Safe from interrupt context.
    pub(crate) fn kick_maintenance(&self) {
        self.maint_kicked.store(true, Ordering::Release);
        let w = self.maint_waker.lock().clone();
        if let Some(w) = w {
            w.wake_by_ref();
        }
    }

    /// Whether maintenance has time-critical work that a 2 s watchdog
    /// would delay: a TX timestamp in flight or undelivered (Linux takes
    /// these from the TS interrupt, `igc_ptp_tx_work`), or frame preemption
    /// on (its verify handshake and responses run on a 10 ms clock, as
    /// `ethtool_mmsv`'s verify timer does).
    fn maintenance_hurried(&self) -> bool {
        let ptp = self.ptp.lock();
        if ptp.pending.iter().any(Option::is_some) || !ptp.events.is_empty() {
            return true;
        }
        drop(ptp);
        self.merge.lock().config.enabled
    }

    /// Sleep until the next maintenance pass: 10 ms while
    /// [`Self::maintenance_hurried`], else Linux's `igc_watchdog` period,
    /// `round_jiffies(jiffies + 2 * HZ)`, cut short by a kick.
    async fn maintenance_sleep(&self) {
        if self.maintenance_hurried() {
            narf_time::sleep_cycles(narf_time::ns_to_cycles(10_000_000)).await;
            return;
        }
        let expires =
            narf_time::timer::round_jiffies(narf_time::timer::jiffies() + 2 * narf_time::timer::HZ);
        let mut sleep = narf_time::sleep_until_jiffies(expires, 0);
        let wait = core::future::poll_fn(|cx| {
            *self.maint_waker.lock() = Some(cx.waker().clone());
            for r in &self.irq_routes {
                *MAINT_WAKERS[r.vector as usize].lock() = Some(cx.waker().clone());
            }
            let mut kicked = self.maint_kicked.swap(false, Ordering::AcqRel);
            for r in &self.irq_routes {
                kicked |= MAINT_KICKS[r.vector as usize].swap(false, Ordering::AcqRel);
            }
            if kicked {
                return core::task::Poll::Ready(());
            }
            core::future::Future::poll(core::pin::Pin::new(&mut sleep), cx)
        });
        let _ = self.until_removed(wait).await;
        self.maint_waker.lock().take();
        for r in &self.irq_routes {
            MAINT_WAKERS[r.vector as usize].lock().take();
        }
    }

    /// Wake every task parked in [`Self::until_removed`].
    pub(crate) fn wake_removal_waiters(&self) {
        self.removal_wakers.wake_all();
    }

    /// Initialize a single exclusively owned PCI function.
    ///
    /// # Safety
    /// Caller owns BAR0 and the PCI function exclusively.
    pub unsafe fn bring_up(
        device: &BusDevice,
        cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<TcbArc<Self>, IgcError> {
        pci_current(cap, || Self::bring_up_current(device, cap))?
    }

    fn bring_up_current(
        device: &BusDevice,
        cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<TcbArc<Self>, IgcError> {
        narf_bus::pci::prepare_memory_probe(cap, device).map_err(|_| IgcError::BarMapFailed)?;
        // SAFETY: caller's exclusive ownership contract.
        let mmio = unsafe { map_bar_control(device, 0) }.map_err(|_| IgcError::BarMapFailed)?;
        if mmio.len < 0x20000 {
            return Err(IgcError::BarMapFailed);
        }
        narf_bus::pci::set_command(
            cap,
            device,
            narf_bus::pci::cmd::MEM_SPACE | narf_bus::pci::cmd::INTX_DISABLE,
        )
        .map_err(|_| IgcError::BarMapFailed)?;
        verify_memory_only(cap, device)?;
        let hw = Hardware { mmio, cap: *cap };
        if let Err(error) = hardware::reset(&hw, 4) {
            let _ = core::fmt::write(
                &mut narf_console::Writer,
                format_args!(
                    "[igc] reset failed at {:?}: BAR0={:#x} command={:x?} power={:?} upstream={:x?}\n",
                    device.addr,
                    mmio.phys.raw(),
                    narf_bus::pci::read_command(cap, device),
                    narf_bus::pci::power_state(cap, device),
                    narf_bus::pci::upstream_bridge_commands(device),
                ),
            );
            return Err(error);
        }
        let mac = hardware::read_mac(&hw)?;
        // PCI Revision ID is config-space offset 8, low byte.
        let pci_revision = narf_bus::pci::read_config32(cap, device, 8)
            .map(|v| v as u8)
            .unwrap_or(0);
        // Per-device DMA scoping before any ring allocation
        // (#4015): under per-domain translation this attaches the
        // function to its (group-shared) default domain; a device
        // that cannot be scoped refuses probe instead of DMAing
        // physical addresses.
        let dma = narf_bus::dma::configure(device)
            .map_err(|_| IgcError::Other("DMA configure failed"))?;
        let mut queues = Vec::new();
        let count = narf_scheduler::online_cpu_set().len().clamp(1, 4) as usize;
        for _ in 0..count {
            queues.push(Arc::new(Queue::new_for(dma.clone())?));
        }
        let rss = narf_net::rss::RssConfig::standard(count, 128);
        let (msix, irq_routes) = Self::try_enable_msix(cap, device).unwrap_or((None, Vec::new()));
        let irq_vector = irq_routes.first().map(|r| r.vector);
        let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
        let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();
        let controller = TcbArc::new(Self {
            hw,
            device: *device,
            dma,
            config: IrqSafeSpinLock::new(Config {
                mac,
                permanent_mac: mac,
                mtu: 1500,
                promiscuous: false,
                all_multicast: true,
                multicast: Vec::new(),
                unicast: Vec::new(),
            }),
            mtu: AtomicU32::new(1500),
            queues: crate::queue_set::QueueSet::new(queues, &rss),
            ptp: IrqSafeSpinLock::new(crate::ptp::ClockState::new()),
            phc_index: core::sync::atomic::AtomicI32::new(-1),
            counters: IrqSafeSpinLock::new(crate::counters::Counters::new()),
            queue_history: IrqSafeSpinLock::new([[0; 10]; 4]),
            msglevel: IrqSafeSpinLock::new(0x7),
            priv_flags: IrqSafeSpinLock::new(0),
            rss_udp: IrqSafeSpinLock::new((false, false)),
            pci_revision,
            schedule: IrqSafeSpinLock::new(
                crate::traffic::Schedule::validate(Default::default(), count, 0).unwrap(),
            ),
            flows: IrqSafeSpinLock::new(Vec::new()),
            merge: IrqSafeSpinLock::new(crate::merge::Merge::new()),
            quarantine: IrqSafeSpinLock::new(Vec::new()),
            settings: IrqSafeSpinLock::new(narf_net::nic::Settings {
                rx_entries: COUNT as u32,
                tx_entries: COUNT as u32,
                channels: count as u16,
                // Linux `IGC_DEFAULT_ITR`: dynamic, conservative.
                coalesce_us: 3,
                rss,
                link: narf_net::nic::LinkSettings {
                    advertised: if matches!(device.id.device, IGC_I220_V | IGC_I221_V) {
                        0x1f
                    } else {
                        0x3f
                    },
                    ..Default::default()
                },
                pause: Default::default(),
                eee: false,
                wake: 0,
            }),
            ifname: crate::publish::IfName::new(),
            cookie: NEXT_COOKIE.fetch_add(1, Ordering::Relaxed),
            removed: AtomicBool::new(false),
            removal_wakers: WakerList::new(),
            maint_waker: IrqSafeSpinLock::new(None),
            maint_kicked: AtomicBool::new(false),
            admin_up: AtomicBool::new(true),
            recovery_requested: AtomicBool::new(false),
            completion_autopsy_pending: AtomicBool::new(false),
            irq_routes,
            itr_setting: AtomicU32::new(0),
            itr_epoch: AtomicU32::new(0),
            link_mbps: AtomicU32::new(0),
            state: AtomicU8::new(STOPPED),
            active: AtomicUsize::new(0),
            control_busy: AtomicBool::new(false),
            stats: IrqSafeSpinLock::new(IgcStats::default()),
            saved_pci: narf_bus::pci::save_config(cap, device)
                .map_err(|_| IgcError::BarMapFailed)?,
            msix: IrqSafeSpinLock::new(msix),
            published_link: IrqSafeSpinLock::new(crate::publish::LinkSample::DOWN),
            xdp_prog: XdpProgSlot::new(),
            xdp_features: AtomicU64::new(igc_xdp_features(false)),
            irq_vector,
            rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
            tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
        });
        // Retain before any ring DMA address reaches the device.
        RETAINED.lock().push(controller.clone());
        for route in &controller.irq_routes {
            *ISR_HW[route.vector as usize].lock() =
                Some((controller.hw, isr_rearm_mask(route.index)));
            narf_interrupts::dispatch::install_handler_named_domain(
                route.vector,
                "igc",
                u64::from(route.vector),
                igc_isr,
                9,
            );
        }
        if let Err(error) = controller.start() {
            controller.state.store(FAILED, Ordering::Release);
            let _ = hardware::quiesce(&controller.hw, count);
            return Err(error);
        }
        spawn_pumps(controller.clone(), rx_prod, tx_cons);
        Ok(controller)
    }

    fn try_enable_msix(
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
    ) -> Result<(Option<MsixTable>, Vec<IrqRoute>), IgcError> {
        let mut table = enable_msix(cap, device).map_err(|_| IgcError::BarMapFailed)?;
        let mut routes = Vec::new();
        for i in 0..table.size().min(5) {
            table.alloc_vector().ok_or(IgcError::BarMapFailed)?;
            let vector = match narf_interrupts::vector::alloc() {
                Ok(v) => v,
                Err(_) => {
                    for r in &routes {
                        let r: &IrqRoute = r;
                        let _ = narf_interrupts::vector::free(r.vector);
                    }
                    return Err(IgcError::BarMapFailed);
                }
            };
            routes.push(IrqRoute {
                vector,
                index: i as u8,
            });
        }
        if routes.is_empty() {
            return Err(IgcError::BarMapFailed);
        }
        Ok((Some(table), routes))
    }
    fn name(&self) -> &'static str {
        self.ifname.get()
    }
    /// Every queue, for a configuration path; a queue's poll and transmit
    /// paths reach it through `self.queues` alone.
    fn queues(&self) -> Arc<Vec<Arc<Queue>>> {
        self.queues.all()
    }
    /// Return a frame no ring took to the pool of the queue it was built
    /// for, exactly as that queue's completion would (`Queue::recycle`).
    fn give_back(&self, frame: Frame) {
        if let Some(queue) = self.queues.get(usize::from(frame.queue())) {
            queue.recycle(frame.into_parts().0);
        }
    }
    /// Each queue's own TX pool, in queue order, for the stack's zero-copy
    /// acquire: a frame is built in the pool of the queue it is sent on.
    fn tx_pools(&self) -> Vec<TcbArc<narf_io::pool::DmaPool>> {
        self.queues().iter().map(|q| q.tx_pool().clone()).collect()
    }
    /// The CPU queue `q`'s MSI-X vector is delivered to, where its receive
    /// pump runs (Linux NAPI polls on the CPU that took the interrupt). The
    /// interrupt core placed the vector (`igc_request_msix` sets no
    /// affinity); without one the queue is polled on a CPU of its own.
    fn queue_cpu_of(&self, q: usize) -> u32 {
        if let Some(cpu) = self
            .route(q)
            .and_then(|r| narf_interrupts::affinity::irq_effective_cpu(r.vector))
        {
            return cpu as u32;
        }
        queue_cpu(q)
    }
    fn route(&self, q: usize) -> Option<IrqRoute> {
        if self.irq_routes.is_empty() {
            None
        } else {
            self.irq_routes
                .get(if self.irq_routes.len() == 1 {
                    0
                } else {
                    1 + q % (self.irq_routes.len() - 1)
                })
                .copied()
        }
    }
    fn operation(&self) -> Result<Operation<'_>, IgcError> {
        // SeqCst orders the two-atomic stop/entry handshake on both arches.
        // Stop cannot observe zero while an entrant still observes RUNNING.
        self.active.fetch_add(1, Ordering::SeqCst);
        let guard = Operation(&self.active);
        if self.removed.load(Ordering::Acquire)
            || self.state.load(Ordering::SeqCst) != RUNNING
            || self.hw.cap.invoke(Check).is_err()
        {
            return Err(IgcError::Other("controller unavailable"));
        }
        if self.hw.read(8) == u32::MAX {
            self.state.store(FAILED, Ordering::Release);
            return Err(IgcError::Other("PCI function unavailable"));
        }
        Ok(guard)
    }

    /// [`Igc::operation`] for queue `q`'s poll and transmit paths. The entry
    /// is counted on the queue's own slot, so no device-wide word is written
    /// per packet; `stop` waits for these as for `operation`s, as `igc_down`
    /// disables each queue's NAPI and transmit.
    fn queue_operation(&self, q: usize) -> Result<crate::queue_set::QueueEntry<'_>, IgcError> {
        // SeqCst: the stop/entry handshake of `operation`, per queue.
        let entry = self.queues.enter(q);
        if self.removed.load(Ordering::Acquire)
            || self.state.load(Ordering::SeqCst) != RUNNING
            || self.hw.cap.invoke(Check).is_err()
        {
            return Err(IgcError::Other("controller unavailable"));
        }
        if self.hw.read(8) == u32::MAX {
            self.state.store(FAILED, Ordering::Release);
            return Err(IgcError::Other("PCI function unavailable"));
        }
        Ok(entry)
    }

    /// No packet operation, device-wide or on any queue, is in flight.
    fn quiescent(&self) -> bool {
        self.active.load(Ordering::SeqCst) == 0 && self.queues.idle()
    }

    fn control(&self) -> Result<ControlLease<'_>, IgcError> {
        if self.control_busy.swap(true, Ordering::Acquire) {
            return Err(IgcError::Other("hardware control busy"));
        }
        Ok(ControlLease(&self.control_busy))
    }

    // Lifecycle methods execute without queue/config/global spinlock guards.
    fn stop(&self) -> Result<(), IgcError> {
        self.state
            .compare_exchange(RUNNING, CHANGING, Ordering::SeqCst, Ordering::SeqCst)
            .map_err(|_| IgcError::Other("controller busy"))?;
        if !self.hw.wait(100_000, || self.quiescent()) {
            self.state.store(RUNNING, Ordering::Release);
            // EIAM masked each queue vector as it fired. A pump that ran
            // while the state read CHANGING found its queue unavailable and
            // ended without `igc_ring_irq_enable` (`rx_napi_done`), so its
            // vector stays masked and nothing wakes that pump again. A
            // completed stop leaves this to `start` (`configure_interrupts`);
            // an abandoned one must unmask the vectors itself.
            irq_resume(&self.hw, self.irq_routes.len());
            return Err(IgcError::Other("active packet operation"));
        }
        if let Err(error) = hardware::quiesce(&self.hw, self.queues().len()) {
            self.state.store(FAILED, Ordering::Release);
            return Err(error);
        }
        for q in self.queues().iter() {
            q.reclaim();
        }
        self.sample_counters();
        self.save_clock();
        self.merge.lock().reset();
        *self.published_link.lock() = crate::publish::LinkSample::DOWN;
        crate::publish::publish_link(self.name(), crate::publish::LinkSample::DOWN);
        Ok(())
    }

    fn start(&self) -> Result<(), IgcError> {
        pci_current(&self.hw.cap, || self.start_current())?
    }

    fn start_current(&self) -> Result<(), IgcError> {
        self.apply_pci_quirks()?;
        if self.removed.load(Ordering::Acquire) {
            return Err(IgcError::Other("device removed"));
        }
        if let Some(table) = self.msix.lock().as_mut() {
            for route in &self.irq_routes {
                // `igc_request_msix`: `request_irq` with no affinity hint;
                // the interrupt core places each vector (a reset re-writes
                // it for the CPU it already has).
                // SAFETY: device and allocated MSI-X entries are exclusively owned.
                unsafe { table.activate_vector(u16::from(route.index), route.vector, None) }
                    .map_err(|_| IgcError::BarMapFailed)?;
                *ISR_HW[route.vector as usize].lock() =
                    Some((self.hw, isr_rearm_mask(route.index)));
            }
            // SAFETY: all reserved entries have valid routes.
            unsafe { table.enable() }.map_err(|_| IgcError::BarMapFailed)?;
        }
        let settings = self.settings.lock().clone();
        hardware::setup_phy_policy(
            &self.hw,
            matches!(self.device.id.device, IGC_I220_V | IGC_I221_V),
            &settings.link,
            settings.pause,
            settings.eee,
        )?;
        self.counters
            .lock()
            .sample(&self.hw, self.num_queues(), true);
        let (mac, mtu) = {
            let c = self.config.lock();
            (c.mac, c.mtu)
        };
        // Packet-buffer allocation/filter/RSS configuration precedes queue
        // activation. Preparation leaves queue enables and RX/TX tails empty.
        hardware::configure(&self.hw, mac, mtu, &self.settings.lock().rss);
        self.apply_filters();
        // Prepare every ring before globally enabling receive/transmit.
        for (q, queue) in self.queues().iter().enumerate() {
            hardware::queue_sized(
                &self.hw,
                q,
                queue.tx_ring.dma_addr().raw(),
                queue.rx_ring.dma_addr().raw(),
                queue.counts().0,
                queue.counts().1,
            )?;
        }
        self.restore_clock()?;
        let now = crate::ptp::read(&self.hw)?;
        // Read the private flags before taking the schedule lock: the
        // reverse flag is applied by Schedule::apply, and taking the locks
        // in the other order would invert with set_priv_flags.
        let reverse_txq_prio = *self.priv_flags.lock() & 0x2 != 0;
        let mut schedule = self.schedule.lock();
        *schedule =
            crate::traffic::Schedule::validate(schedule.config.clone(), self.num_queues(), now)
                .map_err(|_| IgcError::Other("invalid schedule"))?;
        let mut effective = schedule.clone();
        if self.merge.lock().config.enabled && !effective.active() {
            effective.config.preemptible_queues = 1;
        }
        effective.apply(
            &self.hw,
            self.num_queues(),
            matches!(
                self.device.id.device,
                IGC_I226_LM
                    | IGC_I226_V
                    | IGC_I226_IT
                    | IGC_I226_K
                    | IGC_I226_LMVP
                    | IGC_I226_BLANK_NVM
            ),
            reverse_txq_prio,
        );
        for (q, queue) in self.queues().iter().enumerate() {
            // Reject permanently closed queues during the configuration
            // transition too; never post DMA that cannot finish in any cycle.
            queue.set_gate_closed(
                !effective.config.gates.is_empty()
                    && effective.windows[q].0 == effective.windows[q].1,
            );
        }
        drop(schedule);
        self.configure_interrupts();
        if self.removed.load(Ordering::Acquire) {
            return Err(IgcError::Other("device removed"));
        }
        let queues = self.queues();
        let mut rx_counts = [0; 4];
        for (q, queue) in queues.iter().enumerate() {
            rx_counts[q] = queue.counts().1;
        }
        // All ring bases, handlers and retained allocations precede BME.
        // Global engines must run before QUEUE_ENABLE can acknowledge.
        let activation = hardware::activate_queues(&self.hw, &rx_counts[..queues.len()], || {
            // set_command repeats this walk; doing it here first reports
            // when firmware left a port above the NIC unable to forward its
            // DMA and MSI-X (the physical I225 completion stall).
            let enabled = narf_bus::pci::enable_upstream_bridges(&self.device);
            if enabled != 0 {
                use core::fmt::Write;
                let _ = writeln!(
                    narf_console::Writer,
                    "[igc] {} enabled forwarding on {enabled} upstream bridge(s): {:x?}",
                    self.name(),
                    narf_bus::pci::upstream_bridge_commands(&self.device)
                );
            }
            narf_bus::pci::set_command(&self.hw.cap, &self.device, narf_bus::pci::cmd::BUS_MASTER)
                .map_err(|_| IgcError::BarMapFailed)?;
            let command = narf_bus::pci::read_command(&self.hw.cap, &self.device)
                .map_err(|_| IgcError::BarMapFailed)?;
            use narf_bus::pci::cmd::{BUS_MASTER, INTX_DISABLE, MEM_SPACE};
            if command == u16::MAX
                || command & (BUS_MASTER | MEM_SPACE | INTX_DISABLE)
                    != BUS_MASTER | MEM_SPACE | INTX_DISABLE
            {
                return Err(IgcError::Other("PCI DMA enable rejected"));
            }
            Ok(())
        });
        if let Err(error) = activation {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "[igc] queue activation failed {error:?}: pci={:x?} status={:#x} rctl={:#x} tctl={:#x}",
                narf_bus::pci::read_command(&self.hw.cap, &self.device),
                self.hw.read(8),
                self.hw.read(0x100),
                self.hw.read(0x400),
            );
            return Err(error);
        }
        self.mtu.store(mtu, Ordering::Release);
        self.state.store(RUNNING, Ordering::Release);
        Ok(())
    }

    /// Linux `igc_ring_irq_enable` → `igc_update_ring_itr`, run by a queue's
    /// receive task as it re-arms the vector: fold the work done since the
    /// last re-arm into the vector's interval and write EITR only when it
    /// changes. `state` is (EITR epoch, interval, counters at last update).
    fn moderate(&self, route: IrqRoute, queue: &Queue, state: &mut (u32, u32, crate::itr::Work)) {
        let Some(conservative) = crate::itr::dynamic_mode(self.itr_setting.load(Ordering::Acquire))
        else {
            return;
        };
        let epoch = self.itr_epoch.load(Ordering::Acquire);
        if state.0 != epoch {
            // EITR was reprogrammed to its start value by a reset.
            *state = (epoch, crate::itr::START_ITR, state.2);
        }
        let s = queue.statistics();
        let now = crate::itr::Work {
            rx_packets: s[5],
            rx_bytes: s[6],
            tx_packets: s[1],
            tx_bytes: s[2],
        };
        let last = state.2;
        let work = crate::itr::Work {
            rx_packets: now.rx_packets.saturating_sub(last.rx_packets),
            rx_bytes: now.rx_bytes.saturating_sub(last.rx_bytes),
            tx_packets: now.tx_packets.saturating_sub(last.tx_packets),
            tx_bytes: now.tx_bytes.saturating_sub(last.tx_bytes),
        };
        state.2 = now;
        let speed = match self.link_mbps.load(Ordering::Acquire) {
            0 => None,
            mbps => Some(mbps),
        };
        let next = crate::itr::ring_itr(state.1, speed, conservative, work);
        if next != state.1 {
            state.1 = next;
            self.hw
                .write(0x1680 + u64::from(route.index) * 4, crate::itr::eitr(next));
        }
    }

    fn configure_interrupts(&self) {
        if self.irq_routes.is_empty() {
            return;
        }
        self.hw.write(
            0x1514,
            GPIE_NSICR | GPIE_MULTIPLE_MSIX | GPIE_EIAME | GPIE_PBA,
        );
        for i in 0..2 {
            let mut ivar = 0u32;
            for side in 0..2 {
                let q = i * 2 + side;
                if q < self.queues().len() {
                    let route = self.route(q).unwrap();
                    let byte = u32::from(route.index) | 0x80;
                    ivar |= (byte | (byte << 8)) << (side * 16);
                }
            }
            self.hw.write(0x1700 + i as u64 * 4, ivar);
        }
        self.hw.write(0x1740, 0x8000);
        let coalesce = self.settings.lock().coalesce_us;
        // Dynamic modes start at `IGC_START_ITR` and are moved by each
        // queue's receive task (`igc_update_ring_itr`); otherwise the
        // interval is fixed.
        let value = if crate::itr::dynamic_mode(coalesce).is_some() {
            crate::itr::eitr(crate::itr::START_ITR)
        } else {
            ((coalesce * 1000 / 256) & 0x7ffc) | (1 << 31)
        };
        self.itr_setting.store(coalesce, Ordering::Release);
        self.itr_epoch.fetch_add(1, Ordering::AcqRel);
        for r in &self.irq_routes {
            self.hw.write(0x1680 + u64::from(r.index) * 4, value);
        }
        let mask = (1u32 << self.irq_routes.len()) - 1;
        self.hw.write(0x152c, mask);
        self.hw.write(0x1530, mask);
        irq_enable(&self.hw, self.irq_routes.len());
    }
    pub fn mac(&self) -> [u8; 6] {
        self.config.lock().mac
    }
    pub fn mtu(&self) -> u32 {
        self.mtu.load(Ordering::Acquire)
    }
    pub fn ready(&self) -> bool {
        self.state.load(Ordering::Acquire) == RUNNING
    }
    pub fn link_sample(&self) -> crate::publish::LinkSample {
        if !self.ready() {
            return crate::publish::LinkSample::DOWN;
        }
        let status = self.hw.read(8);
        if status == u32::MAX || status & 2 == 0 {
            return crate::publish::LinkSample::DOWN;
        }
        decode_link(status)
    }
    pub fn link_up(&self) -> bool {
        self.link_sample().carrier
    }
    pub fn stats(&self) -> IgcStats {
        let mut stats = *self.stats.lock();
        // Each queue counts its own drops and refusals (Linux per-ring
        // stats, summed by `igc_update_stats`).
        let (rx_drops, tx_rejected) = self.queues.totals();
        stats.rx_drops += rx_drops;
        stats.tx_rejected += tx_rejected;
        stats
    }
    pub fn num_queues(&self) -> usize {
        self.queues.count()
    }

    /// Copy a borrowed frame into a buffer of the queue it will be posted
    /// on ([`Queue::tx_copy`]). An empty pool whose ring already holds every
    /// frame it can is a full ring: the frame is refused as one would be.
    fn copy_for_queue(&self, bytes: &[u8], timing: narf_net::TxTiming) -> Result<Frame, IgcError> {
        let q = timing
            .queue
            .map_or_else(|| self.queues.select(bytes), usize::from);
        let queue = self.queues.get(q).ok_or(IgcError::QueueTooSmall)?;
        match queue.tx_copy(bytes) {
            Ok(mut frame) => {
                frame.set_tx_timing(timing);
                Ok(frame)
            }
            Err(crate::queue::TxCopyRefusal::Exhausted) => {
                self.queues.note_tx_rejected(q);
                Err(IgcError::QueueTooSmall)
            }
            Err(crate::queue::TxCopyRefusal::Invalid) => Err(IgcError::QueueTooSmall),
        }
    }
    pub fn tx(&self, bytes: &[u8], meta: &TxMeta) -> Result<(), IgcError> {
        let frame = self.copy_for_queue(bytes, Default::default())?;
        self.submit_frame(frame, *meta)
    }
    /// Borrowed frames are copied; only submit_frame transfers DMA ownership.
    pub fn tx_frame(&self, frame: &Frame) -> Result<(), IgcError> {
        let owned = self.copy_for_queue(frame.payload(), frame.tx_timing())?;
        self.submit_frame(owned, frame.tx_meta())
    }
    pub fn submit_frame(&self, frame: Frame, meta: TxMeta) -> Result<(), IgcError> {
        self.submit_frame_on(frame, meta, None)
    }
    /// `queue` is the stack's choice for a backpressure-aware sender (Linux
    /// `skb->queue_mapping`); such a frame is refused with
    /// [`IgcError::TxBusy`] instead of using the stopped queue's reserve.
    /// The ring `frame` goes to.
    fn tx_queue_for(
        &self,
        frame: &Frame,
        queue: Option<usize>,
        timing: narf_net::TxTiming,
    ) -> Result<usize, IgcError> {
        let q = queue.unwrap_or_else(|| {
            timing
                .queue
                .map_or_else(|| self.queues.select(frame.payload()), usize::from)
        });
        if q >= self.num_queues() {
            return Err(IgcError::QueueTooSmall);
        }
        Ok(q)
    }
    /// The launch-time / timestamp options of a frame for ring `q`:
    /// everything else `submit_frame_on` decides before the frame is posted.
    /// The descriptor options for a frame on ring `q`, and whether its
    /// hardware timestamp was taken. `igc_xmit_frame_ring`: with
    /// `IGC_RING_FLAG_TX_HWTSTAMP` and `SKBTX_HW_TSTAMP`,
    /// `igc_request_tx_tstamp` claims a timestamp register; a frame that
    /// finds none free, or TX timestamping off, still leaves, unstamped
    /// (`tx_hwtstamp_skipped` counts the busy case).
    fn tx_options(
        &self,
        q: usize,
        backpressure: bool,
        timing: narf_net::TxTiming,
    ) -> Result<(crate::queue::TxOptions, bool), IgcError> {
        let mut options = crate::queue::TxOptions {
            backpressure,
            ..Default::default()
        };
        if let Some(time) = timing.launch_time_ns {
            let now = {
                let _clock = self.ptp.lock();
                crate::ptp::read(&self.hw)?
            };
            options.launch = Some(self.schedule.lock().launch(q, time, now)?);
        }
        let mut stamped = false;
        if let Some(cookie) = timing.timestamp_cookie {
            let reserved = self
                .ptp
                .lock()
                .reserve(q, cookie, narf_time::monotonic_ns());
            if let Ok(command) = reserved {
                options.command = command;
                stamped = true;
                // The timestamp is collected by maintenance, which now runs
                // on its fast clock until it is delivered.
                self.kick_maintenance();
            }
        }
        Ok((options, stamped))
    }
    fn submit_frame_on(
        &self,
        frame: Frame,
        meta: TxMeta,
        queue: Option<usize>,
    ) -> Result<(), IgcError> {
        self.submit_frame_requeue(frame, meta, queue)
            .map_err(|(error, frame)| {
                if let Some(frame) = frame {
                    self.give_back(frame);
                }
                error
            })
    }
    /// [`Self::submit_frame_on`] that hands back, untouched, a frame refused
    /// with [`IgcError::TxBusy`] (`igc_xmit_frame_ring`'s `NETDEV_TX_BUSY`
    /// leaves the skb to the caller); every other error consumes it.
    // The refused frame comes back by value (no allocation on the busy path).
    #[allow(clippy::result_large_err)]
    fn submit_frame_requeue(
        &self,
        frame: Frame,
        meta: TxMeta,
        queue: Option<usize>,
    ) -> Result<(), (IgcError, Option<Frame>)> {
        // An error before the frame reaches a ring gives its buffer back to
        // the queue it was built for (`Frame::queue`), as `post_options`
        // does for the errors it returns; dropping it shrank that queue's
        // zero-copy pool.
        let timing = frame.tx_timing();
        let q = match self.tx_queue_for(&frame, queue, timing) {
            Ok(q) => q,
            Err(error) => {
                self.give_back(frame);
                return Err((error, None));
            }
        };
        // An operation on ring `q` alone (`igc_xmit_frame` takes only that
        // ring's transmit lock).
        let _operation = match self.queue_operation(q) {
            Ok(operation) => operation,
            Err(error) => {
                self.give_back(frame);
                return Err((error, None));
            }
        };
        let (options, stamped) = match self.tx_options(q, queue.is_some(), timing) {
            Ok(options) => options,
            Err(error) => {
                self.give_back(frame);
                return Err((error, None));
            }
        };
        // This reference keeps the request alive across the post, however
        // fast the frame completes.
        let tstamp = frame.tx_tstamp().cloned();
        let result = match self.queues.get(q) {
            Some(queue) => {
                queue.post_options_requeue(&self.hw, q, frame, meta, self.mtu(), options)
            }
            None => {
                self.give_back(frame);
                Err((IgcError::QueueTooSmall, None))
            }
        };
        match &result {
            Err((error, _)) => {
                if stamped {
                    self.ptp.lock().pending[q] = None;
                }
                if *error != IgcError::TxBusy {
                    self.queues.note_tx_rejected(q);
                }
            }
            Ok(()) => {
                if let Some(tstamp) = tstamp {
                    if stamped {
                        // `skb_shinfo(skb)->tx_flags |= SKBTX_IN_PROGRESS`:
                        // maintenance delivers (or fails) the reserved cookie
                        // after the frame completes, so the request outlives
                        // the frame.
                        tstamp.set_in_progress();
                        tstamp.keep();
                    }
                    // `igc_tx_map`: `skb_tx_timestamp(skb)` once the
                    // descriptors are written.
                    tstamp.skb_tx_timestamp();
                }
            }
        }
        result
    }
    pub fn rx_drain_frames(&self, budget: usize) -> Vec<Frame> {
        let Ok(_operation) = self.operation() else {
            return Vec::new();
        };
        let mut frames = Vec::new();
        for (q, queue) in self.queues().iter().enumerate() {
            let (mut batch, drops) = queue.receive(&self.hw, q, self.mtu(), budget);
            self.queues.note_rx_drops(q, drops);
            narf_net::iface::note_rx_drop(self.name(), drops);
            frames.append(&mut batch);
        }
        frames
    }
    pub fn rx_recv_frame(&self) -> Option<Frame> {
        let _operation = self.operation().ok()?;
        for (q, queue) in self.queues().iter().enumerate() {
            let (frames, drops) = queue.receive(&self.hw, q, self.mtu(), 1);
            self.queues.note_rx_drops(q, drops);
            if let Some(frame) = frames.into_iter().next() {
                return Some(frame);
            }
        }
        None
    }
    pub fn rx(&self, output: &mut [u8]) -> usize {
        let Some(frame) = self.rx_recv_frame() else {
            return 0;
        };
        if output.len() < frame.len() as usize {
            return 0;
        }
        let n = frame.len() as usize;
        output[..n].copy_from_slice(frame.payload());
        n
    }
    /// Explicit reset; callers may retry after errors, but failed DMA fences
    /// retain all storage and keep the interface down.
    pub fn recover(&self) -> Result<(), IgcError> {
        let _control = self.control()?;
        if self
            .state
            .compare_exchange(FAILED, CHANGING, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            self.stop()?;
        }
        if !self.hw.wait(100_000, || self.quiescent()) {
            self.state.store(FAILED, Ordering::Release);
            return Err(IgcError::Other("packet operation did not stop"));
        }
        self.reset_and_start()
    }
    fn reset_and_start(&self) -> Result<(), IgcError> {
        self.restart(|| ())
    }
    /// [`Self::reset_and_start`] with `after_reset` between the two.
    fn restart(&self, after_reset: impl FnOnce()) -> Result<(), IgcError> {
        self.cancel_timestamps(125);
        let result = pci_current(&self.hw.cap, || {
            narf_bus::pci::prepare_memory_probe(&self.hw.cap, &self.device)
                .map_err(|_| IgcError::BarMapFailed)?;
            let mut saved = self.saved_pci;
            saved.command = (saved.command & !narf_bus::pci::cmd::BUS_MASTER)
                | narf_bus::pci::cmd::MEM_SPACE
                | narf_bus::pci::cmd::INTX_DISABLE;
            narf_bus::pci::restore_config(&self.hw.cap, &self.device, &saved)
                .map_err(|_| IgcError::BarMapFailed)?;
            verify_memory_only(&self.hw.cap, &self.device)?;
            let closed = self
                .queues()
                .iter()
                .enumerate()
                .filter(|(_, q)| q.xsk().is_some_and(|s| s.is_closed()))
                .map(|(q, _)| q)
                .collect::<Vec<_>>();
            if self.completion_autopsy_pending.load(Ordering::Acquire) {
                let queues = self.queues();
                // A parked PCI Command is not the DMA fence. Require the
                // hardware drain before reading payloads, even if recovery
                // entered from FAILED and bypassed the normal stop() path.
                hardware::quiesce(&self.hw, queues.len())?;
                self.completion_autopsy_pending
                    .store(false, Ordering::Release);
                for (q, queue) in queues.iter().enumerate() {
                    // SAFETY: lifecycle excludes packet operations; the DMA
                    // drain succeeded, and reset/start has not run yet.
                    let evidence = unsafe { queue.quiesced_writeback_snapshot() };
                    use core::fmt::Write;
                    let _ = writeln!(
                        narf_console::Writer,
                        "[igc] q{q} after DMA drain, before reset: {evidence:x?} sw={:x?}",
                        queue.statistics(),
                    );
                }
            }
            hardware::reset_queues(&self.hw, self.queues().as_slice())?;
            for q in closed {
                narf_net::bypass::classifier::release_native(self.name(), q as u32);
            }
            self.stats.lock().resets += 1;
            after_reset();
            self.start()
        })
        .and_then(|result| result);
        if result.is_err() {
            let _ = hardware::quiesce(&self.hw, self.queues().len());
            self.state.store(FAILED, Ordering::Release);
        }
        result
    }

    pub fn set_mtu(&self, mtu: u32) -> Result<(), IgcError> {
        let _control = self.control()?;
        self.change_mtu(mtu)
    }
    fn change_mtu(&self, mtu: u32) -> Result<(), IgcError> {
        let tsn = self.schedule.lock().active();
        let preemption = self.merge.lock().config.enabled;
        if mtu > 1500 && (tsn || preemption || self.queues().iter().any(|q| q.xsk().is_some())) {
            return Err(IgcError::Other(
                "MTU incompatible with active queue offload",
            ));
        }
        if !(68..=MAX_MTU).contains(&mtu) {
            return Err(IgcError::Other("MTU outside 68..9216"));
        }
        self.stop()?;
        let old = self.config.lock().mtu;
        self.config.lock().mtu = mtu;
        if let Err(error) = self.reset_and_start() {
            // A later recovery must restore the configuration the registry
            // still reports, rather than completing a rejected transaction.
            self.config.lock().mtu = old;
            return Err(error);
        }
        Ok(())
    }
    pub fn set_mac(&self, mac: [u8; 6]) -> Result<(), IgcError> {
        let _control = self.control()?;
        self.change_mac(mac)
    }
    fn change_mac(&self, mac: [u8; 6]) -> Result<(), IgcError> {
        if !hardware::valid_mac(mac) {
            return Err(IgcError::Other("invalid unicast address"));
        }
        let _operation = self.operation()?;
        let mut config = self.config.lock();
        config.mac = mac;
        hardware::write_mac(&self.hw, mac);
        self.hw.flush();
        Ok(())
    }
    pub fn set_receive_mode(
        &self,
        promiscuous: bool,
        all_multicast: bool,
        multicast: &[[u8; 6]],
    ) -> Result<(), IgcError> {
        let _control = self.control()?;
        if multicast.iter().any(|a| a[0] & 1 == 0) {
            return Err(IgcError::Other("non-multicast filter address"));
        }
        let _operation = self.operation()?;
        let mut c = self.config.lock();
        c.promiscuous = promiscuous;
        c.all_multicast = all_multicast;
        c.multicast.clear();
        c.multicast.extend_from_slice(multicast);
        drop(c);
        self.apply_filters();
        Ok(())
    }
    fn apply_filters(&self) {
        let c = self.config.lock();
        let mut table = [0u32; 128];
        for addr in &c.multicast {
            let hash = (u16::from(addr[4]) >> 4) | (u16::from(addr[5]) << 4);
            table[usize::from(hash >> 5)] |= 1 << (hash & 31);
        }
        for (i, word) in table.iter().enumerate() {
            self.hw.write(0x5200 + i as u64 * 4, *word);
        }
        let mut rctl = self.hw.read(0x100) & !0x18;
        for slot in 1..16 {
            let addr = c.unicast.get(slot - 1).copied().unwrap_or([0; 6]);
            self.hw.write(
                0x5400 + slot as u64 * 8,
                u32::from_le_bytes([addr[0], addr[1], addr[2], addr[3]]),
            );
            self.hw.write(
                0x5404 + slot as u64 * 8,
                u32::from_le_bytes([addr[4], addr[5], 0, if addr == [0; 6] { 0 } else { 0x80 }]),
            );
        }
        if c.promiscuous {
            rctl |= 0x18;
        }
        if c.unicast.len() > 15 {
            rctl |= 8;
        }
        if c.all_multicast {
            rctl |= 0x10;
        }
        crate::traffic::flows(&self.hw, &self.flows.lock(), c.unicast.len() + 1);
        if self.merge.lock().config.enabled {
            self.hw.write(0x5478, 0);
            self.hw.write(0x547c, 0x90000000);
        }
        self.hw.write(0x100, rctl);
        self.hw.flush();
    }

    fn maintain(&self) {
        let Ok(_operation) = self.operation() else {
            return;
        };
        for (q, queue) in self.queues().iter().enumerate() {
            queue.flush(&self.hw, q);
            queue.reclaim();
            // The periodic wake pass: covers a completion reclaimed by a
            // sender, which cannot resume other connections itself.
            queue.txq().run_wakeups();
            // A queue stopped for a second has frames that do not
            // complete: say so once a second, long before the 5 s watchdog
            // (which also needs carrier) would.
            let second = narf_time::ns_to_cycles(1_000_000_000);
            if let Some(cycles) = queue
                .txq()
                .stopped_too_long(narf_time::now_cycles(), second)
            {
                if narf_net::txq::report_allowed() {
                    let pending = queue.statistics()[4];
                    let _ = core::fmt::write(
                        &mut narf_console::Writer,
                        format_args!(
                            "[igc] {} q{} TX queue stopped {} ms: pending={} busy={} restarts={} waiters={} carrier={}\n",
                            self.name(),
                            q,
                            narf_time::cycles_to_ns(cycles) / 1_000_000,
                            pending,
                            queue.txq().busy(),
                            queue.txq().restarts(),
                            queue.txq().waiters(),
                            self.link_up()
                        ),
                    );
                }
            }
        }
        self.sample_counters();
        {
            let mut clock = self.ptp.lock();
            clock.collect(&self.hw, narf_time::monotonic_ns());
        }
        self.deliver_timestamps();
        let events = self.queues().iter().fold(0, |e, q| e | q.merge_events());
        let (verify, response) = {
            let mut m = self.merge.lock();
            let result = m.tick(narf_time::monotonic_ns(), self.link_up(), events);
            m.apply(
                &self.hw,
                self.num_queues(),
                self.schedule.lock().config.preemptible_queues,
            );
            result
        };
        for kind in [if verify { 1 } else { 0 }, if response { 2 } else { 0 }] {
            if kind != 0 {
                let _ = self.queues()[0].post_smd(&self.hw, kind);
            }
        }
    }

    fn sample_counters(&self) {
        if self.hw.read(8) == u32::MAX {
            return;
        }
        let mut counters = self.counters.lock();
        let (crc, missed, fifo) = counters.sample(&self.hw, self.num_queues(), false);
        let missed = crate::counters::publish_rx_errors(self.name(), crc, missed, fifo);
        let mut stats = self.stats.lock();
        stats.crc_errors += crc;
        stats.missed_packets += missed;
        stats.rx_packets = counters.value(0x4074);
        stats.tx_packets = counters.value(0x4080);
        stats.rx_bytes = counters.value(0x4088);
        stats.tx_bytes = counters.value(0x4090);
    }

    /// Capture the first stalled completion before recovery destroys it.
    /// No added packet/IRQ logging or cache maintenance on live DMA buffers.
    fn dump_completion_state(&self) {
        use core::fmt::Write;
        let Ok(_operation) = self.operation() else {
            return;
        };
        let _ = writeln!(
            narf_console::Writer,
            "[igc] {} first TX timeout: ctrl={:#x} status={:#x}",
            self.name(),
            self.hw.read(0),
            self.hw.read(8),
        );
        if let Ok(Ok(status)) = self.hw.cap.invoke(PcieStatusAccess(&self.device)) {
            let _ = writeln!(
                narf_console::Writer,
                "[igc] PCIe device_control={:#x} device_status={:#x}",
                status.device_control,
                status.device_status,
            );
        }
        // Whether the path to the root forwards this NIC's writes, and
        // whether any of its MSI-X messages ever reached a CPU.
        let _ = writeln!(
            narf_console::Writer,
            "[igc] upstream bridge commands: {:x?}",
            narf_bus::pci::upstream_bridge_commands(&self.device)
        );
        for route in &self.irq_routes {
            let _ = writeln!(
                narf_console::Writer,
                "[igc] msix entry {} vector {} fired {}",
                route.index,
                route.vector,
                narf_interrupts::dispatch::fire_count(route.vector)
            );
        }
        for (q, queue) in self.queues().iter().enumerate() {
            let snapshot = queue.completion_snapshot();
            let offset = q as u64 * 0x40;
            let _ = writeln!(
                narf_console::Writer,
                "[igc] q{q} TX dma={:#x} cpu={:#x} next={} clean={} end={:?} words={:08x?} hw_head={} hw_tail={} ctl={:#x} wb_addr={:#x}:{:08x} dma_ctl={:#x}",
                snapshot.tx_dma,
                snapshot.tx_cpu,
                snapshot.tx_next,
                snapshot.tx_clean,
                snapshot.tx_end,
                snapshot.tx_words,
                self.hw.read(0xe010 + offset),
                self.hw.read(0xe018 + offset),
                self.hw.read(0xe028 + offset),
                self.hw.read(0xe03c + offset),
                self.hw.read(0xe038 + offset),
                self.hw.read(0xe014 + offset),
            );
            let _ = writeln!(
                narf_console::Writer,
                "[igc] q{q} RX dma={:#x} cpu={:#x} head={} words={:08x?} hw_head={} hw_tail={} ctl={:#x} srrctl={:#x} dma_ctl={:#x}",
                snapshot.rx_dma,
                snapshot.rx_cpu,
                snapshot.rx_head,
                snapshot.rx_words,
                self.hw.read(0xc010 + offset),
                self.hw.read(0xc018 + offset),
                self.hw.read(0xc028 + offset),
                self.hw.read(0xc00c + offset),
                self.hw.read(0xc014 + offset),
            );
            let _ = writeln!(
                narf_console::Writer,
                "[igc] q{q} CPU mappings: TX={:x?} RX={:x?}",
                snapshot.tx_mapping,
                snapshot.rx_mapping,
            );
        }
    }

    fn set_pme(&self, enabled: bool) -> Result<(), IgcError> {
        self.hw
            .cap
            .invoke(Check)
            .map_err(|_| IgcError::BarMapFailed)?;
        // SAFETY: this driver exclusively owns this live PCI function.
        if let Some(off) = unsafe { narf_bus::pci_cap::find_cap(&self.device, 1) }
            .map_err(|_| IgcError::BarMapFailed)?
        {
            let at = (off + 4) as u16;
            let v = narf_bus::pci::read_config32(&self.hw.cap, &self.device, at)
                .map_err(|_| IgcError::BarMapFailed)?;
            // PME_Status is W1C; clear the old event while changing PME_Enable.
            narf_bus::pci::write_config32(
                &self.hw.cap,
                &self.device,
                at,
                (v & !0x8100) | 0x8000 | if enabled { 0x100 } else { 0 },
            )
            .map_err(|_| IgcError::BarMapFailed)?;
        } else if enabled {
            return Err(IgcError::Other("PCI wake capability absent"));
        }
        Ok(())
    }
    fn apply_pci_quirks(&self) -> Result<(), IgcError> {
        // start() runs before queue enable, including recovery/resume after
        // PCI state restoration. Fail closed if coherent DMA cannot be set.
        let (before, after) = configure_dma_snooping(&self.hw.cap, &self.device)?;
        if before != after {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "[igc] {} PCIe DMA snooping: device_control={before:#06x}->{after:#06x}",
                self.name(),
            );
        }
        self.set_pme(false)?;
        if matches!(
            self.device.id.device,
            IGC_I226_LM
                | IGC_I226_V
                | IGC_I226_IT
                | IGC_I226_K
                | IGC_I226_LMVP
                | IGC_I226_BLANK_NVM
        ) {
            // Linux igc_probe disables ASPM L1.2 on I226 to avoid packet
            // loss. Clear both PCI-PM and ASPM L1.2 enable at the endpoint;
            // the link cannot enter L1.2 when either endpoint disables it.
            let read_cap = self.hw.cap.derive().map_err(|_| IgcError::BarMapFailed)?;
            if let Some(cap) = narf_bus::pci_cap_ext::find_cap(&read_cap, &self.device, 0x1e)
                .map_err(|_| IgcError::BarMapFailed)?
            {
                let offset = (cap.offset + 8) as u16;
                let ctl = narf_bus::pci::read_config32(&self.hw.cap, &self.device, offset)
                    .map_err(|_| IgcError::BarMapFailed)?;
                narf_bus::pci::write_config32(&self.hw.cap, &self.device, offset, ctl & !5)
                    .map_err(|_| IgcError::BarMapFailed)?;
            }
        }
        hardware::disarm_wake(&self.hw);
        Ok(())
    }
}

impl narf_net::iface::DeviceControl for Igc {
    fn nic(&self) -> Option<&dyn narf_net::nic::NicControl> {
        Some(self)
    }
    fn unicast_filter(&self) -> bool {
        true
    }
    fn configure(&self, desired: &narf_net::iface::DeviceConfig) -> Result<(), i32> {
        let _control = self.control().map_err(|_| 16)?;
        if !(68..=MAX_MTU).contains(&desired.mtu)
            || !hardware::valid_mac(desired.mac)
            || desired
                .addresses
                .iter()
                .any(|a| a.unicast == (a.addr[0] & 1 != 0))
        {
            return Err(22);
        }
        let unicast = desired.addresses.iter().filter(|a| a.unicast).count();
        crate::traffic::validate_flows(&self.flows.lock(), self.num_queues(), unicast)?;
        if self.merge.lock().config.enabled
            && unicast
                + self
                    .flows
                    .lock()
                    .iter()
                    .filter(|f| f.destination_mac.is_some())
                    .count()
                > 14
        {
            return Err(28);
        }
        let tsn = self.schedule.lock().active();
        let preemption = self.merge.lock().config.enabled;
        // `igc_change_mtu`: "Jumbo frames not supported with XDP" (-EINVAL).
        if desired.mtu > 1500
            && (self.xdp_enabled()
                || tsn
                || preemption
                || self.queues().iter().any(|q| q.xsk().is_some()))
        {
            return Err(22);
        }
        let old = self.config.lock().clone();
        let next = Config {
            mac: desired.mac,
            permanent_mac: old.permanent_mac,
            mtu: desired.mtu,
            promiscuous: desired.promiscuous,
            all_multicast: desired.all_multicast,
            multicast: desired
                .addresses
                .iter()
                .filter(|a| !a.unicast)
                .map(|a| a.addr)
                .collect(),
            unicast: desired
                .addresses
                .iter()
                .filter(|a| a.unicast)
                .map(|a| a.addr)
                .collect(),
        };
        let running = self.ready();
        if !running && self.state.load(Ordering::Acquire) != ADMIN_DOWN {
            return Err(16);
        }
        if old.mtu != next.mtu {
            if running {
                self.stop().map_err(|_| 5)?;
            }
            *self.config.lock() = next;
            if self.reset_and_start().is_err() {
                *self.config.lock() = old;
                return Err(5);
            }
            if !running {
                self.stop().map_err(|_| 5)?;
                self.state.store(ADMIN_DOWN, Ordering::Release);
            }
        } else {
            let _operation = self.clock_operation().map_err(|_| 19)?;
            *self.config.lock() = next;
            hardware::write_mac(&self.hw, desired.mac);
            self.apply_filters();
            if self.hw.cap.invoke(Check).is_err() || self.hw.read(8) == u32::MAX {
                *self.config.lock() = old;
                self.state.store(FAILED, Ordering::Release);
                return Err(19);
            }
        }

        Ok(())
    }
}

/// The transmit-queue contract (`narf_net::txq`): four rings whose geometry
/// each `Queue` reports, flows mapped by the RSS function the receive side
/// uses, and frames offered with `TxBusy` instead of a drop.
impl narf_net::txq::TxBackpressure for Igc {
    fn tx_queue_count(&self) -> u16 {
        self.num_queues() as u16
    }
    fn tx_queue(&self, q: u16) -> Option<TcbArc<narf_net::txq::TxQueue>> {
        self.queues
            .get(usize::from(q))
            .map(|queue| queue.txq().clone())
    }
    fn tx_select_queue(&self, frame: &[u8]) -> u16 {
        self.queues.select(frame) as u16
    }
    fn tx_link_speed_mbps(&self) -> u32 {
        self.link_sample().speed_mbps.unwrap_or(0)
    }
    fn try_xmit(&self, q: u16, frame: Frame, meta: TxMeta) -> Result<(), narf_net::txq::TxRefusal> {
        self.submit_frame_on(frame, meta, Some(usize::from(q)))
            .map_err(|e| match e {
                IgcError::TxBusy => narf_net::txq::TxRefusal::Busy,
                _ => narf_net::txq::TxRefusal::Dropped,
            })
    }
    /// `dev_hard_start_xmit` → `igc_xmit_frame_ring` for a frame the qdisc
    /// dequeued: `NETDEV_TX_BUSY` (the queue stopped, or the frame needs
    /// more descriptors than are free) leaves the frame with the caller,
    /// untouched, and `dev_requeue_skb` puts it back at the head of the
    /// qdisc. Every other error frees it (`NETDEV_TX_OK` after `out_drop`).
    fn try_xmit_requeue(
        &self,
        q: u16,
        frame: Frame,
        meta: TxMeta,
    ) -> Result<(), (narf_net::txq::TxRefusal, Option<Frame>)> {
        self.submit_frame_requeue(frame, meta, Some(usize::from(q)))
            .map_err(|(e, frame)| match e {
                IgcError::TxBusy => (narf_net::txq::TxRefusal::Busy, frame),
                _ => (narf_net::txq::TxRefusal::Dropped, None),
            })
    }
    fn try_xmit_copy(
        &self,
        q: u16,
        bytes: &[u8],
        meta: TxMeta,
        charge: Option<narf_net::txq::TxCharge>,
    ) -> Result<(), narf_net::txq::TxRefusal> {
        let queue = self
            .queues
            .get(usize::from(q))
            .ok_or(narf_net::txq::TxRefusal::Dropped)?;
        // The stack copies only when its zero-copy acquire found this
        // queue's pool empty. The copy goes into the same pool; when that is
        // still empty and the ring already holds every frame it can, the
        // queue is full: stop it (`NETDEV_TX_BUSY`) and let the completion
        // that returns a buffer wake it, as a full descriptor ring does.
        let mut frame = match queue.tx_copy(bytes) {
            Ok(frame) => frame,
            Err(crate::queue::TxCopyRefusal::Exhausted) => {
                queue.txq().refused();
                return Err(narf_net::txq::TxRefusal::Busy);
            }
            Err(crate::queue::TxCopyRefusal::Invalid) => {
                return Err(narf_net::txq::TxRefusal::Dropped)
            }
        };
        if let Some(charge) = charge {
            frame.set_tx_charge(charge);
        }
        self.try_xmit(q, frame, meta)
    }
}

impl narf_power::device_pm::DevicePmOps for Igc {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        let _control = self
            .control()
            .map_err(|_| narf_power::device_pm::DevicePmError::Busy)?;
        if self.ready() {
            self.stop()
                .map_err(|_| narf_power::device_pm::DevicePmError::Busy)?;
        } else if self.state.load(Ordering::Acquire) != ADMIN_DOWN {
            return Err(narf_power::device_pm::DevicePmError::Busy);
        }
        let flags = self.settings.lock().wake;
        let result = hardware::wake(&self.hw, flags).and_then(|wake| self.set_pme(wake));
        if result.is_err() {
            let _ = self.reset_and_start();
            return Err(narf_power::device_pm::DevicePmError::DriverError);
        }
        self.state.store(SUSPENDED, Ordering::Release);
        hardware::release_control(&self.hw);
        Ok(())
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        let control = self
            .control()
            .map_err(|_| narf_power::device_pm::DevicePmError::Busy)?;
        self.state
            .compare_exchange(SUSPENDED, CHANGING, Ordering::SeqCst, Ordering::SeqCst)
            .map_err(|_| narf_power::device_pm::DevicePmError::Busy)?;
        // The start clears the wake status, and the stack may answer the
        // packet at once: read it before, deliver it after.
        let mut woke = None;
        self.restart(|| {
            let mut memory = [core::mem::MaybeUninit::uninit(); hardware::WUPM_BYTES];
            woke = hardware::wake_packet(&self.hw, &mut memory).map(|packet| packet.to_vec());
        })
        .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)?;
        if !self.admin_up.load(Ordering::Acquire) {
            self.stop()
                .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)?;
            self.state.store(ADMIN_DOWN, Ordering::Release);
            return Ok(());
        }
        drop(control);
        if let Some(mut packet) = woke {
            crate::publish::deliver_rx(self.name(), &mut packet);
        }
        Ok(())
    }
}

/// Arena-backed `DevicePmOps` handle; the controller stays driver-private.
struct IgcPm(TcbArc<Igc>);

impl narf_power::device_pm::DevicePmOps for IgcPm {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        narf_power::device_pm::DevicePmOps::suspend(self.0.as_ref())
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        narf_power::device_pm::DevicePmOps::resume(self.0.as_ref())
    }
}

pub(crate) fn decode_link(status: u32) -> crate::publish::LinkSample {
    use narf_net::iface::LinkDuplex;
    if status == u32::MAX || status & 2 == 0 {
        return crate::publish::LinkSample::DOWN;
    }
    let speed = if status & 0x80 != 0 {
        if status & 0x400000 != 0 {
            2500
        } else {
            1000
        }
    } else if status & 0x40 != 0 {
        100
    } else {
        10
    };
    crate::publish::LinkSample::up(
        Some(speed),
        Some(if status & 1 != 0 {
            LinkDuplex::Full
        } else {
            LinkDuplex::Half
        }),
    )
}

pub fn igc_ifname() -> &'static str {
    with_controller(|c| c.name()).unwrap_or("")
}
pub fn is_probed() -> bool {
    with_controller(Igc::ready).unwrap_or(false)
}
pub fn with_controller<R>(f: impl FnOnce(&Igc) -> R) -> Option<R> {
    let c = RETAINED
        .lock()
        .iter()
        .find(|c| !c.removed.load(Ordering::Acquire) && !c.name().is_empty())
        .cloned();
    c.map(|c| f(&c))
}
fn by_cookie(cookie: u64) -> Option<TcbArc<Igc>> {
    RETAINED
        .lock()
        .iter()
        .find(|c| c.cookie == cookie && !c.removed.load(Ordering::Acquire))
        .cloned()
}
fn send_copy(cookie: u64, frame: &[u8], meta: TxMeta) -> Result<(), ()> {
    by_cookie(cookie)
        .ok_or(())?
        .tx(frame, &meta)
        .map_err(|_| ())
}
fn send_owned(cookie: u64, frame: Frame, meta: TxMeta) -> Result<(), ()> {
    by_cookie(cookie)
        .ok_or(())?
        .submit_frame(frame, meta)
        .map_err(|_| ())
}
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    // One controller is supported; never report a second function as bound.
    if RETAINED
        .lock()
        .iter()
        .any(|c| c.device.addr == device.addr && !c.removed.load(Ordering::Acquire))
    {
        return Err(narf_bus::ProbeError::BadDevice);
    }
    // SAFETY: PCI match framework grants exclusive function ownership.
    let controller = match unsafe { Igc::bring_up(&device, &cap) } {
        Ok(controller) => controller,
        Err(error) => {
            let _ = pci_current(&cap, || {
                narf_bus::pci::clear_command(
                    &cap,
                    &device,
                    narf_bus::pci::cmd::BUS_MASTER | narf_bus::pci::cmd::MEM_SPACE,
                )
            });
            let _ = core::fmt::write(
                &mut narf_console::Writer,
                format_args!(
                    "[igc] {:04x}:{:04x} probe failed: {:?}\n",
                    device.id.vendor, device.id.device, error
                ),
            );
            return Err(narf_bus::ProbeError::BadDevice);
        }
    };
    let name = crate::publish::publish_netdev_with_context(
        controller.mac(),
        controller.cookie,
        send_copy,
        controller.link_sample(),
    );
    narf_net::iface::set_offloads(&name, OFFLOADS);
    narf_net::iface::enable_zero_copy_tx_context(
        &name,
        controller.cookie,
        send_owned,
        controller.tx_pools(),
        0,
        true,
    );
    enable_receive_coalescing(&name);
    narf_net::iface::set_tx_backpressure(&name, controller.clone());
    controller.ifname.set(name);
    let clock = narf_time::phc::register(narf_lib::sync::shared_arc(control::PhcDevice(
        TcbArc::downgrade(&controller),
    )));
    controller.phc_index.store(clock as i32, Ordering::Release);
    narf_filesystem::devfs_ptp::register();
    for q in controller.queues().iter() {
        q.set_owner(controller.name());
    }
    // `igc_netdev_ops.ndo_bpf` / `.ndo_xdp_xmit` and the `xdp_features`
    // `igc_probe` set, registered with the netdev (`register_netdev`).
    let _ = narf_net::bypass::classifier::register_xdp_device(
        controller.name(),
        Arc::new(IgcXdp(TcbArc::downgrade(&controller))),
    );
    let _ = core::fmt::write(
        &mut narf_console::Writer,
        format_args!(
            "[igc] {} MAC {:02x?}, {} queues, IRQ {:?}\n",
            controller.name(),
            controller.mac(),
            controller.num_queues(),
            controller.irq_vector
        ),
    );
    narf_net::iface::set_device_control(controller.name(), controller.clone());
    if let Some(iface) = narf_net::iface::lookup(controller.name()) {
        // The stack does not yet maintain a complete IPv6 multicast join
        // list. Make the initial all-multicast policy explicit in IFF_ALLMULTI;
        // an administrator can subsequently install a selective group list.
        let _ = narf_net::iface::dev_set_allmulti(iface.net_ns_id, iface.ifindex, 1);
    }
    // `igc_probe`: a function that can wake starts with the magic packet on.
    let _ = narf_bus::wakeup::device_set_wakeup_enable(&cap, &device, true);
    if narf_bus::wakeup::device_may_wakeup(&device) {
        controller.settings.lock().wake = crate::wake::WAKE_MAGIC;
    }
    narf_power::device_pm::register_device_pm_ops(
        controller.name(),
        TcbArc::new(IgcPm(controller.clone())),
    );
    narf_bus::pcie_recovery::register_error_callback(controller.device.addr, controller.clone());
    narf_net::iface::set_open_stop(controller.name(), admin_hook);
    let bus_info = match device.addr {
        narf_bus::BusAddr::Pcie(pci) => alloc::format!("{pci:?}"),
        narf_bus::BusAddr::Mmio(_) => alloc::string::String::new(),
    };
    narf_net::iface::set_driver_info(controller.name(), "igc", Some("0.1.0"), bus_info);
    // Firmware version for ETHTOOL_GDRVINFO (Linux igc_ethtool_get_drvinfo):
    // best-effort; a failed NVM/PHY read leaves the field blank and never
    // fails probe.
    if let Some(fw) = crate::hardware::fw_version(&controller.hw) {
        narf_net::iface::set_driver_fw_version(controller.name(), fw);
    }
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from(name_for(device.id.device)),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });
    if let Some(auth) = narf_net::trusted_net_authority().and_then(|a| a.derive().ok()) {
        let _ = narf_net::registry().register(&auth, IgcInterface(controller.clone()));
    }
    Ok(())
}

#[derive(Debug)]
pub struct IgcNic;
impl narf_net::Interface for IgcNic {
    fn name(&self) -> &'static str {
        let name = igc_ifname();
        if name.is_empty() {
            "igc"
        } else {
            name
        }
    }
    fn mac(&self) -> [u8; 6] {
        with_controller(Igc::mac).unwrap_or([0; 6])
    }
    fn mtu(&self) -> u32 {
        with_controller(Igc::mtu).unwrap_or(1500)
    }
    fn link_up(&self) -> bool {
        with_controller(Igc::link_up).unwrap_or(false)
    }
    fn offloads(&self) -> OffloadCapabilities {
        OFFLOADS
    }
    fn num_rx_queues(&self) -> u16 {
        with_controller(Igc::num_queues).unwrap_or(1) as u16
    }
    fn num_tx_queues(&self) -> u16 {
        <Self as narf_net::Interface>::num_rx_queues(self)
    }
    fn rss(&self) -> Option<narf_net::rss::RssConfig> {
        with_controller(|c| c.settings.lock().rss.clone())
    }
    fn queue_affinity(&self, _: u16) -> narf_net::rss::QueueAffinity {
        narf_net::rss::QueueAffinity {
            core: 0,
            irq: with_controller(|c| c.irq_vector).flatten(),
        }
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        static RING: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> =
            IrqSafeSpinLock::new(None);
        with_controller(|c| {
            let mut ring = RING.lock();
            if ring.is_none() {
                *ring = c.rx_ipc_ring.lock().take();
                if ring.is_some() {
                    crate::publish::note_rx_mirror_attached(igc_ifname());
                }
            }
        });
        &RING
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        static RING: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> =
            IrqSafeSpinLock::new(None);
        with_controller(|c| {
            let mut ring = RING.lock();
            if ring.is_none() {
                *ring = c.tx_ipc_ring.lock().take();
            }
        });
        &RING
    }
}
impl crate::HwNic for IgcNic {
    fn name(&self) -> &'static str {
        let name = igc_ifname();
        if name.is_empty() {
            "igc"
        } else {
            name
        }
    }
    fn mac(&self) -> [u8; 6] {
        <Self as narf_net::Interface>::mac(self)
    }
    fn mtu(&self) -> u32 {
        <Self as narf_net::Interface>::mtu(self)
    }
    fn link_up(&self) -> bool {
        <Self as narf_net::Interface>::link_up(self)
    }
    fn model(&self) -> crate::NicModel {
        crate::NicModel::IntelIgc
    }
    fn caps(&self) -> crate::NicCaps {
        crate::NicCaps::TX_CSUM
            | crate::NicCaps::RX_CSUM
            | crate::NicCaps::TSO
            | crate::NicCaps::RSS
            | crate::NicCaps::VLAN_TAGGING
            | crate::NicCaps::MULTICAST_HASH
            | crate::NicCaps::PROMISC
    }
    fn ring_capacity(&self) -> usize {
        COUNT - 1
    }
    fn num_rx_queues(&self) -> u16 {
        <Self as narf_net::Interface>::num_rx_queues(self)
    }
    fn num_tx_queues(&self) -> u16 {
        <Self as narf_net::Interface>::num_tx_queues(self)
    }
    fn rss(&self) -> Option<narf_net::rss::RssConfig> {
        <Self as narf_net::Interface>::rss(self)
    }
    fn queue_affinity(&self, q: u16) -> narf_net::rss::QueueAffinity {
        <Self as narf_net::Interface>::queue_affinity(self, q)
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        <Self as narf_net::Interface>::rx_ring(self)
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        <Self as narf_net::Interface>::tx_ring(self)
    }
}

#[derive(Debug)]
struct IgcInterface(TcbArc<Igc>);
impl narf_net::Interface for IgcInterface {
    fn name(&self) -> &str {
        self.0.name()
    }
    fn mac(&self) -> [u8; 6] {
        self.0.mac()
    }
    fn mtu(&self) -> u32 {
        self.0.mtu()
    }
    fn link_up(&self) -> bool {
        self.0.link_up()
    }
    fn offloads(&self) -> OffloadCapabilities {
        OFFLOADS
    }
    fn num_rx_queues(&self) -> u16 {
        self.0.num_queues() as u16
    }
    fn num_tx_queues(&self) -> u16 {
        self.0.num_queues() as u16
    }
    fn rss(&self) -> Option<narf_net::rss::RssConfig> {
        Some(self.0.settings.lock().rss.clone())
    }
    fn queue_affinity(&self, q: u16) -> narf_net::rss::QueueAffinity {
        narf_net::rss::QueueAffinity {
            core: self.0.queue_cpu_of(q as usize),
            irq: self.0.route(q as usize).map(|r| r.vector),
        }
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        crate::publish::note_rx_mirror_attached(self.0.name());
        &self.0.rx_ipc_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.0.tx_ipc_ring
    }
}
/// Linux `igc_probe` leaves `NETIF_F_GRO` set in `netdev->features` and
/// `igc_clean_rx_irq` hands every frame to `napi_gro_receive`. Each queue's
/// pump is pinned to one CPU and flushes that CPU's coalescer when its ring
/// drains, so in-order TCP segments reach the stack as one large segment
/// instead of one protocol pass, one ACK decision and one reader wake each.
pub(crate) fn enable_receive_coalescing(name: &str) -> bool {
    narf_net::iface::set_software_gro(name, true)
}
fn admin_hook(name: &str, up: bool) {
    let c = RETAINED
        .lock()
        .iter()
        .find(|c| c.name() == name && !c.removed.load(Ordering::Acquire))
        .cloned();
    if let Some(c) = c {
        c.request_admin(up);
    }
}
fn remove(device: BusDevice, _: Cap<BusDeviceCap, Write>) {
    let c = RETAINED
        .lock()
        .iter()
        .find(|c| c.device.addr == device.addr && !c.removed.load(Ordering::Acquire))
        .cloned();
    if let Some(c) = c {
        c.remove();
    }
}
/// The task specs of a queue's receive pump and of its deferral task, on
/// the queue's CPU `cpu`.
pub(crate) fn rx_task_specs(
    cpu: u32,
) -> (narf_scheduler::TaskSpec, Option<narf_scheduler::TaskSpec>) {
    let pump = narf_net::napi::rx_pump_spec(cpu);
    (pump, narf_net::napi::rx_deferral_spec(cpu))
}

/// `igc_poll`'s cleaning of queue `q`: reclaim its transmit completions,
/// then clean at most [`narf_net::napi::DEFAULT_BUDGET`] receive
/// descriptors. Returns the frames for the stack and the descriptors
/// dropped.
pub(crate) fn napi_clean(
    queue: &Queue,
    hw: &impl Registers,
    q: usize,
    mtu: u32,
    xdp: Option<&Arc<dyn XdpProgram>>,
) -> (Vec<Frame>, u64) {
    queue.poll_xsk(hw, q, mtu);
    queue.receive_xdp(hw, q, mtu, narf_net::napi::DEFAULT_BUDGET as usize, xdp)
}

/// `igc_ring_irq_enable`: re-enable the queue's MSI-X vector `index` (its
/// EIMS bit; EIAM masked it when it fired). Returns whether the ring holds
/// work, so a descriptor that completed before the vector was enabled
/// again is polled rather than left until the next interrupt.
pub(crate) fn napi_complete(queue: Option<&Queue>, hw: &impl Registers, index: Option<u8>) -> bool {
    if let Some(index) = index {
        hw.write(0x1524, 1u32 << index);
    }
    queue.is_some_and(|queue| queue.pending_rx())
}

/// One NAPI poll of queue `q` (`igc_poll` up to its budget check): clean
/// the queue, hand its frames to the stack, and resume the connections its
/// transmit completions freed. Returns the packets cleaned and whether the
/// ring still holds work.
/// What one receive task keeps across its polls: its queue, its interface
/// and whether the interface's mirror is attached, each re-read only after
/// it changed.
#[derive(Debug)]
struct RxPollState {
    queue: crate::queue_set::QueueHandle,
    iface: narf_net::iface::RxHandle,
    mirror: crate::publish::RxMirrorState,
}

impl RxPollState {
    fn new(rx: &Igc, q: usize) -> Self {
        Self {
            queue: rx.queues.handle(q),
            iface: narf_net::iface::RxHandle::new(rx.name()),
            mirror: crate::publish::RxMirrorState::new(),
        }
    }
}

fn rx_napi_poll(
    rx: &Igc,
    q: usize,
    producer: &IrqSafeSpinLock<Producer<Frame, RX_RING_N>>,
    state: &mut RxPollState,
) -> (u32, bool) {
    // The clean is one operation on this queue alone; a reconfiguration
    // waits for it (as `napi_disable` waits for a running poll), so the
    // queue the handle holds cannot change under it.
    let op = rx.queue_operation(q);
    // Only a reset replaces the queue; the handle re-reads it only then.
    let queue = state.queue.current(&rx.queues).cloned();
    // `igc_xdp_run_prog`: `READ_ONCE(adapter->xdp_prog)` once for the clean.
    let xdp = rx.xdp_prog.get();
    let (frames, drops) = match (op.as_ref(), queue.as_ref()) {
        (Ok(_), Some(queue)) => {
            let (f, drops) = napi_clean(queue, &rx.hw, q, rx.mtu(), xdp.as_ref());
            rx.queues.note_rx_drops(q, drops);
            if drops != 0 {
                narf_net::iface::note_rx_drop(rx.name(), drops);
            }
            (f, drops)
        }
        _ => (Vec::new(), 0),
    };
    drop(op);
    // The descriptors' RSS types behind a native program's frames.
    let rss = match (xdp.as_ref(), queue.as_ref()) {
        (Some(_), Some(queue)) => queue.take_xdp_rss(),
        _ => Vec::new(),
    };
    // Bounded by the poll's budget.
    let processed = (frames.len() as u64 + drops) as u32;
    if !frames.is_empty() {
        // One interface lookup and one mirror check for the whole poll;
        // frame and byte counts are folded in when the batch ends.
        let name = rx.name();
        let mirrored = state.mirror.attached(name);
        // The pumps start while the controller is built, before probe
        // publishes the netdev: a handle made then holds the empty
        // unpublished name. Follow the name the driver has now, so frames
        // reach the stack with their device (`skb->dev`).
        if state.iface.name() != name {
            state.iface = narf_net::iface::RxHandle::new(name);
        }
        let mut batch = state.iface.batch();
        // The ring whose XDP_TX descriptors wait for this clean's single
        // tail write (`igc_finalize_xdp`).
        let mut xdp_tx = None;
        for (i, frame) in frames.into_iter().enumerate() {
            use narf_net::bypass::classifier::XdpAction;
            crate::publish::mirror_rx(&frame, mirrored, |f| {
                let _ = producer.lock().try_send(f);
            });
            // A native program (`igc_xdp_run_prog`) when one is installed;
            // else the interface's generic (`XDP_MODE_SKB`) program, which
            // the stack never runs for this driver's frames.
            let (action, mut frame) =
                rx_xdp_verdict(xdp.as_ref(), name, frame, rss.get(i).copied());
            if action == XdpAction::Tx {
                // The transmit completion recycles it.
                let sent = if xdp.is_some() {
                    rx.xdp_xmit_back(frame).map(|q| xdp_tx = Some(q))
                } else {
                    // `generic_xdp_tx`: the device's ordinary transmit.
                    rx.submit_frame(frame, TxMeta::plain())
                };
                if sent.is_err() {
                    narf_net::bypass::classifier::count_xdp_tx_drop();
                }
                continue;
            }
            let timestamp = frame.rx_meta().timestamp_ns;
            match action {
                // A generic program's cpumap redirect keeps the skb (and its
                // fields), delivered here: NARF's stack does not steer it.
                XdpAction::Pass => batch.receive(frame.payload_mut(), timestamp),
                XdpAction::RedirectCpu { .. } if xdp.is_none() => {
                    batch.receive(frame.payload_mut(), timestamp)
                }
                _ => native_redirect(
                    name,
                    frame.payload_mut(),
                    action,
                    timestamp,
                    xdp.is_some(),
                    q as u32,
                ),
            }
            // Dispatch copied what it keeps, so the buffer re-arms a slot on
            // a later poll instead of going back to the page allocator
            // (Linux `igc_reuse_rx_page`).
            if let Some(queue) = queue.as_ref() {
                queue.recycle(frame.into_parts().0);
            }
        }
        if let Some(q) = xdp_tx {
            rx.xdp_flush(q);
        }
    }
    if let Some(queue) = queue.as_ref() {
        // The wake pass, once per poll: this poll reclaimed the queue's
        // transmit completions (`poll_xsk`), so resume the connections that
        // were waiting for them. No queue lock is held here.
        queue.txq().run_wakeups();
        // Replace RX buffers a consumer kept, here in task context and
        // never inside `receive`.
        queue.replenish_rx();
    }
    let pending = match rx.queue_operation(q) {
        Ok(_op) => queue.as_ref().is_some_and(|queue| queue.pending_rx()),
        Err(_) => false,
    };
    (processed, pending)
}

/// `igc_poll` once a poll left queue `q`'s ring empty: `napi_complete_done`
/// and `igc_ring_irq_enable`, which sets the vector's interval from the work
/// since it was last set and then re-enables the vector. Returns whether
/// the ring holds work again.
fn rx_napi_done(
    rx: &Igc,
    q: usize,
    route: Option<IrqRoute>,
    itr: &mut (u32, u32, crate::itr::Work),
) -> bool {
    let Ok(_op) = rx.queue_operation(q) else {
        return false;
    };
    let queue = rx.queues.get(q);
    if let (Some(r), Some(queue)) = (route, queue.as_ref()) {
        rx.moderate(r, queue, itr);
    }
    napi_complete(queue.as_deref(), &rx.hw, route.map(|r| r.index))
}

fn spawn_pumps(
    device: TcbArc<Igc>,
    rx_prod: Producer<Frame, RX_RING_N>,
    mut tx_cons: Consumer<Frame, TX_RING_N>,
) {
    use narf_net::napi::{deferral_run, softirq_run, SoftirqEnd, SoftirqHandoff};
    let producer = Arc::new(IrqSafeSpinLock::new(rx_prod));
    for q in 0..4 {
        // Linux NAPI: a queue is polled in softirq context on the CPU its
        // vector interrupts, so its ring, its transmit completions and the
        // flows RSS steers to it stay on one core. Each interrupt gives the
        // pump one bounded run ahead of the tasks there; work left after it
        // goes to the queue's deferral task (ksoftirqd), which shares the
        // CPU with them.
        let (spec, deferral) = rx_task_specs(device.queue_cpu_of(q));
        let handoff = Arc::new(SoftirqHandoff::new());
        let deferral_task = deferral.is_some();
        if let Some(deferral) = deferral {
            let rx = device.clone();
            let producer = producer.clone();
            let handoff = handoff.clone();
            narf_scheduler::spawn_with_spec(
                async move {
                    let mut state = RxPollState::new(&rx, q);
                    while rx.until_removed(handoff.taken()).await.is_some() {
                        let poll = || rx_napi_poll(&rx, q, &producer, &mut state);
                        deferral_run(poll, &handoff, narf_time::monotonic_ns).await;
                    }
                },
                deferral,
            );
        }
        let rx = device.clone();
        let producer = producer.clone();
        narf_scheduler::spawn_with_spec(
            async move {
                // This vector's interval and the queue's work counters when
                // it was last set (`igc_update_ring_itr` state).
                let mut itr = (u32::MAX, crate::itr::START_ITR, crate::itr::Work::default());
                let mut state = RxPollState::new(&rx, q);
                while !rx.removed.load(Ordering::Acquire) {
                    let route = rx.route(q);
                    // NAPI: the queue's interrupt alone schedules the next
                    // run (`igc_msix_ring` → `napi_schedule`); no timer.
                    // Taken before the run re-enables the vector, so an
                    // interrupt after that wakes this task.
                    let waiter = route.map(|r| narf_interrupts::wait_for_irq(r.vector));
                    let end = softirq_run(
                        || rx_napi_poll(&rx, q, &producer, &mut state),
                        || rx_napi_done(&rx, q, route, &mut itr),
                        &handoff,
                        narf_time::monotonic_ns,
                    )
                    .await;
                    if end == SoftirqEnd::Deferred {
                        if deferral_task {
                            // The vector stays masked while the deferral
                            // task polls; the next run completes the queue.
                            let _ = rx.until_removed(handoff.returned()).await;
                        } else {
                            let poll = || rx_napi_poll(&rx, q, &producer, &mut state);
                            deferral_run(poll, &handoff, narf_time::monotonic_ns).await;
                        }
                        continue;
                    }
                    // The ring is empty and the vector re-armed: Linux
                    // `napi_complete_done` flushes GRO here, so a coalesced
                    // burst is never held waiting for a segment that may not
                    // come. A no-op when this CPU holds no flows.
                    narf_net::tcp_stack::gro_flush();
                    match waiter {
                        Some(w) => {
                            let _ = rx.until_removed(w).await;
                        }
                        None => narf_time::sleep_cycles(narf_time::ns_to_cycles(1_000_000)).await,
                    }
                }
            },
            spec,
        );
    }
    // The frame-ring transmit consumer and the maintenance worker have no
    // queue locality: frames are steered to a queue by flow hash after this
    // task takes them, and maintenance touches device-wide state. Both run
    // wherever the scheduler has room instead of on the boot CPU, where
    // they competed with queue 0's receive pump.
    let tx = device.clone();
    narf_scheduler::spawn_with_spec(
        async move {
            while !tx.removed.load(Ordering::Acquire) {
                // The ring alone wakes it (Linux transmits synchronously from
                // `ndo_start_xmit`; nothing polls), or the device's removal.
                let result = tx.until_removed(tx_cons.recv()).await;
                match result {
                    Some(Ok(frame)) => {
                        if !tx.removed.load(Ordering::Acquire) {
                            let meta = frame.tx_meta();
                            let _ = tx.submit_frame(frame, meta);
                        }
                    }
                    Some(Err(_)) => break,
                    None => {}
                }
            }
        },
        narf_scheduler::TaskSpec::kernel_any(),
    );
    // `dev_watchdog`: a timer every `watchdog_timeo` (5 s) that queues the
    // reset when a queue's transmit is stuck; it stops with the device.
    let weak: narf_lib::tcb_arena::TcbWeak<dyn narf_net::watchdog::NetdevWatchdog> =
        TcbArc::downgrade(&device) as _;
    narf_net::watchdog::DevWatchdog::start_for_device(weak, IGC_TX_TIMEOUT_NS);
    narf_scheduler::spawn_with_spec(
        async move {
            while !device.removed.load(Ordering::Acquire) {
                device.maintain_admin();
                if device.recovery_requested.swap(false, Ordering::AcqRel) {
                    let _ = device.recover();
                }
                device.maintain();
                let link = device.link_sample();
                let last = *device.published_link.lock();
                if link != last {
                    if let Ok(_control) = device.control() {
                        if let Ok(_op) = device.operation() {
                            let pause = device.settings.lock().pause;
                            let _ = hardware::update_pause(&device.hw, pause, device.mtu());
                            if device.schedule.lock().active() || device.merge.lock().config.enabled
                            {
                                crate::traffic::adjust_offset(&device.hw);
                            }
                        }
                    }
                    crate::publish::publish_link(device.name(), link);
                    device
                        .link_mbps
                        .store(link.speed_mbps.unwrap_or(0), Ordering::Release);
                    *device.published_link.lock() = link;
                }
                device.maintenance_sleep().await;
            }
        },
        narf_scheduler::TaskSpec::kernel_any(),
    );
}

/// `dev->watchdog_timeo`: a queue whose transmit waited this long with
/// carrier up is wedged.
const IGC_TX_TIMEOUT_NS: u64 = 5_000_000_000;

/// The core transmit watchdog's view of the device (`dev_watchdog` +
/// `igc_tx_timeout` → `igc_reset_task`).
impl narf_net::watchdog::NetdevWatchdog for Igc {
    /// A queue's transmit waited past `IGC_TX_TIMEOUT_NS` with carrier up.
    fn tx_timed_out(&self, now: u64) -> bool {
        if self.removed.load(Ordering::Acquire) || !self.link_sample().carrier {
            return false;
        }
        let timeout = narf_time::ns_to_cycles(IGC_TX_TIMEOUT_NS);
        self.queues().iter().any(|q| q.stalled(now, timeout))
    }

    /// Count the timeout (the first one dumps the completion state for the
    /// autopsy) and reset the transmit path (task context).
    fn tx_timeout(&self) {
        let first = {
            let mut stats = self.stats.lock();
            stats.tx_timeouts += 1;
            stats.tx_timeouts == 1
        };
        if first {
            self.completion_autopsy_pending
                .store(true, Ordering::Release);
            self.dump_completion_state();
        }
        let _ = self.recover();
    }
}

/// Every Intel device id this driver claims. Kept as a single
/// `const` so the `register_pci_driver` loop and the match-table
/// smoke test see the same list (no drift between code + test).
pub const SUPPORTED_DEVICE_IDS: &[u16] = &[
    IGC_I225_LM,
    IGC_I225_V,
    IGC_I225_IT,
    IGC_I225_I,
    IGC_I220_V,
    IGC_I225_K,
    IGC_I225_K2,
    IGC_I225_LMVP,
    IGC_I225_BLANK_NVM,
    IGC_I226_LM,
    IGC_I226_V,
    IGC_I226_IT,
    IGC_I226_K,
    IGC_I226_LMVP,
    IGC_I226_BLANK_NVM,
    IGC_I221_V,
];

pub fn register_pci_driver() {
    for did in SUPPORTED_DEVICE_IDS.iter().copied() {
        narf_bus::driver_match::register_remove(name_for(did), remove);
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: name_for(did),
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: IGC_VENDOR,
                device: did,
            },
            probe,
        });
    }
}

fn name_for(did: u16) -> &'static str {
    match did {
        IGC_I225_LM => "igc-i225-lm",
        IGC_I225_V => "igc-i225-v",
        IGC_I225_IT => "igc-i225-it",
        IGC_I225_I => "igc-i225-i",
        IGC_I220_V => "igc-i220-v",
        IGC_I225_K => "igc-i225-k",
        IGC_I225_K2 => "igc-i225-k2",
        IGC_I225_LMVP => "igc-i225-lmvp",
        IGC_I225_BLANK_NVM => "igc-i225-blank-nvm",
        IGC_I226_LM => "igc-i226-lm",
        IGC_I226_V => "igc-i226-v",
        IGC_I226_IT => "igc-i226-it",
        IGC_I226_K => "igc-i226-k",
        IGC_I226_LMVP => "igc-i226-lmvp",
        IGC_I226_BLANK_NVM => "igc-i226-blank-nvm",
        IGC_I221_V => "igc-i221-v",
        _ => "igc",
    }
}

/// Finish an XDP action only after packet/queue locks have released.
/// `native` is a program from the device's native slot (`igc_xdp_run_prog`);
/// otherwise the program is the interface's generic one, run here for the
/// stack, and its redirect is the stack's (`xdp_do_generic_redirect`).
pub(crate) fn native_redirect(
    name: &str,
    bytes: &mut [u8],
    action: narf_net::bypass::classifier::XdpAction,
    timestamp: Option<u64>,
    native: bool,
    queue: u32,
) {
    use narf_net::bypass::classifier::{self, XdpAction};
    match action {
        // cpu_map_enqueue of the converted frame: the CPU's cpumap thread
        // builds the skb without the driver's fields. NARF's igc buffers have
        // no XDP headroom to convert in place, so the xdp_frame is a copy.
        XdpAction::RedirectCpu { cpu } if native => {
            let dev_rx = narf_net::iface::port_of(name).unwrap_or(0);
            let queued = classifier::xdp_frame_copy(&classifier::XdpFrame::linear(bytes), dev_rx)
                .ok_or(-12)
                .and_then(|f| classifier::cpu_map_enqueue(cpu, f));
            if queued.is_err() {
                classifier::count_xdp_tx_drop();
            }
        }
        XdpAction::Pass | XdpAction::RedirectCpu { .. } => {
            narf_net::iface::on_native_rx_timestamped(name, bytes, timestamp)
        }
        XdpAction::Tx => {
            if narf_net::iface::send_on(name, bytes).is_err() {
                classifier::count_xdp_tx_drop();
            }
        }
        // xdp_do_redirect + xdp_do_flush (Linux `igc_xdp_run_prog`): the
        // target needs native `ndo_xdp_xmit` (`__xdp_enqueue`: -EOPNOTSUPP
        // without NETDEV_XDP_ACT_NDO_XMIT), never its ordinary send hook.
        XdpAction::Redirect { ifindex } if native => {
            if classifier::xdp_redirect(ifindex, bytes).is_err() {
                classifier::count_xdp_tx_drop();
            }
        }
        // `xdp_do_generic_redirect`: `xdp_ok_fwd_dev`, then the target's
        // ordinary transmit (`generic_xdp_tx`); no XDP features needed.
        XdpAction::Redirect { ifindex } => {
            if classifier::xdp_do_generic_redirect(ifindex, name, bytes).is_err() {
                classifier::count_xdp_tx_drop();
            }
        }
        // dev_map_enqueue_multi (native) / dev_map_redirect_multi
        // (generic): the ports that pass is_valid_dst / xdp_ok_fwd_dev.
        XdpAction::Broadcast => {
            let mut ports = [0u32; classifier::MAX_XDP_BROADCAST_PORTS];
            let (n, exclude) = classifier::take_xdp_broadcast(&mut ports);
            let ingress = if exclude {
                narf_net::iface::port_of(name)
            } else {
                None
            };
            if !native {
                classifier::xdp_do_generic_redirect_multi(&ports[..n], ingress, name, bytes);
                return;
            }
            let frame = classifier::XdpFrame::linear(bytes);
            for t in classifier::xdp_do_redirect_multi(&ports[..n], ingress, bytes.len(), false) {
                classifier::xdp_do_flush(&t, core::slice::from_ref(&frame));
            }
        }
        // __xsk_map_redirect → xsk_rcv (copy mode) for a frame on the
        // page path, xsk_generic_rcv for the stack's; a refusal is a drop.
        XdpAction::RedirectXsk { id } => {
            if classifier::xsk_rcv(id, name, queue, bytes).is_err() {
                classifier::count_xdp_tx_drop();
            }
        }
        XdpAction::Drop | XdpAction::Aborted => {}
    }
}

// ── XDP (igc_xdp.c, igc_main.c `igc_bpf` / `igc_xdp_xmit`) ──────────

use narf_net::bypass::classifier::{XdpFrame, XdpProgInfo, XdpProgram};

const EINVAL: i32 = 22;
const EBUSY: i32 = 16;
const ENODEV: i32 = 19;
const EOPNOTSUPP: i32 = 95;
const ENETDOWN: i32 = 100;
/// `ETH_DATA_LEN`.
const ETH_DATA_LEN: u32 = 1500;
/// `XDP_XMIT_FLAGS_MASK`.
const XDP_XMIT_FLAGS_MASK: u32 = narf_net::bypass::classifier::XDP_XMIT_FLUSH;

/// `netdev->xdp_features`: `igc_probe` sets `NETDEV_XDP_ACT_BASIC |
/// NETDEV_XDP_ACT_REDIRECT | NETDEV_XDP_ACT_XSK_ZEROCOPY`;
/// `igc_xdp_set_prog` adds `NETDEV_XDP_ACT_NDO_XMIT | _NDO_XMIT_SG`
/// (`xdp_features_set_redirect_target(dev, true)`) while a program is
/// installed and clears them when it is removed.
pub(crate) const fn igc_xdp_features(prog: bool) -> u64 {
    use narf_net::bypass::classifier::{
        NETDEV_XDP_ACT_BASIC, NETDEV_XDP_ACT_NDO_XMIT, NETDEV_XDP_ACT_NDO_XMIT_SG,
        NETDEV_XDP_ACT_REDIRECT, NETDEV_XDP_ACT_XSK_ZEROCOPY,
    };
    let base = NETDEV_XDP_ACT_BASIC | NETDEV_XDP_ACT_REDIRECT | NETDEV_XDP_ACT_XSK_ZEROCOPY;
    if prog {
        base | NETDEV_XDP_ACT_NDO_XMIT | NETDEV_XDP_ACT_NDO_XMIT_SG
    } else {
        base
    }
}

/// `igc_get_tx_ring(adapter, cpu)`: the transmit ring XDP uses on `cpu`,
/// `cpu` folded into `num_tx_queues`.
pub(crate) const fn igc_get_tx_ring(cpu: usize, num_tx_queues: usize) -> usize {
    if num_tx_queues == 0 {
        0
    } else {
        cpu % num_tx_queues
    }
}

/// `adapter->xdp_prog`, swapped by `igc_xdp_set_prog` (`xchg`) and read
/// once per clean (`READ_ONCE`). A clean that read a program finishes with
/// it, as Linux's RCU-protected read does.
pub(crate) struct XdpProgSlot(IrqSafeSpinLock<Option<Arc<dyn XdpProgram>>>);

impl XdpProgSlot {
    const fn new() -> Self {
        Self(IrqSafeSpinLock::new(None))
    }
    pub(crate) fn get(&self) -> Option<Arc<dyn XdpProgram>> {
        self.0.lock().clone()
    }
    fn replace(&self, prog: Option<Arc<dyn XdpProgram>>) -> Option<Arc<dyn XdpProgram>> {
        core::mem::replace(&mut *self.0.lock(), prog)
    }
}

impl core::fmt::Debug for XdpProgSlot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = self
            .0
            .lock()
            .as_ref()
            .map(|p| alloc::string::String::from(p.name()));
        f.debug_tuple("XdpProgSlot").field(&name).finish()
    }
}

/// `__igc_xdp_run_prog` → `bpf_prog_run_xdp` on a received frame. Linux
/// gives the program `IGC_SKB_PAD` of headroom in the RX page; NARF's RX
/// buffers start the frame at the DMA address (or after the timestamp
/// header) with no XDP headroom, so the program runs over the frame through
/// the slice entry, whose staging buffer gives a resizing program headroom
/// and tailroom. The packet is the frame's first `len` bytes afterwards,
/// with the descriptor's receive metadata kept ([`xdp_run_on_frame`]).
pub(crate) fn igc_xdp_run_prog(
    prog: &Arc<dyn XdpProgram>,
    name: &str,
    frame: Frame,
) -> (narf_net::bypass::classifier::XdpAction, Frame) {
    igc_xdp_run_prog_rss(prog, name, frame, 0)
}

/// One cleaned frame's XDP verdict in `rx_napi_poll`. `rss` is the frame's
/// entry from `Queue::take_xdp_rss`. On an AF_XDP zero-copy
/// queue the native program already ran on the UMEM buffer, and a frame it
/// passed was copied out for the stack (`igc_clean_rx_irq_zc` →
/// `igc_construct_skb_zc`), marked `Some(None)`: it goes up as is, since
/// Linux runs the program once per frame. Other frames run the native
/// program ([`igc_xdp_run_prog_rss`]) or, without one, the interface's
/// generic program.
pub(crate) fn rx_xdp_verdict(
    xdp: Option<&Arc<dyn XdpProgram>>,
    name: &str,
    frame: Frame,
    rss: Option<Option<u8>>,
) -> (narf_net::bypass::classifier::XdpAction, Frame) {
    match (xdp, rss) {
        (Some(_), Some(None)) => (narf_net::bypass::classifier::XdpAction::Pass, frame),
        (Some(prog), rss) => igc_xdp_run_prog_rss(prog, name, frame, rss.flatten().unwrap_or(0)),
        (None, _) => xdp_run_on_frame(frame, |bytes| {
            narf_net::bypass::classifier::run_xdp(name, bytes)
        }),
    }
}

/// [`igc_xdp_run_prog`] for a frame whose descriptor reported RSS type
/// `rss` (`igc_rss_type`): the program's `bpf_xdp_metadata_rx_*` calls reach
/// `igc_xdp_metadata_ops` ([`igc_xdp_rx_meta`]).
pub(crate) fn igc_xdp_run_prog_rss(
    prog: &Arc<dyn XdpProgram>,
    name: &str,
    frame: Frame,
    rss: u8,
) -> (narf_net::bypass::classifier::XdpAction, Frame) {
    let m = frame.rx_meta();
    let meta = igc_xdp_rx_meta(m.rx_hash, rss, m.timestamp_ns);
    xdp_run_on_frame(frame, |bytes| {
        narf_net::bypass::classifier::bpf_prog_run_xdp_slice_meta(prog, name, bytes, &meta)
    })
}

/// `igc_xdp_rss_type[IGC_RSS_TYPE_MAX_TABLE]`: the descriptor's RSS type as
/// `enum xdp_rss_hash_type` (types 10..15 are reserved: `XDP_RSS_TYPE_NONE`).
pub(crate) const IGC_XDP_RSS_TYPE: [u32; 16] = {
    use narf_net::bypass::xdp_buff::*;
    [
        XDP_RSS_TYPE_L2,
        XDP_RSS_TYPE_L4_IPV4_TCP,
        XDP_RSS_TYPE_L3_IPV4,
        XDP_RSS_TYPE_L4_IPV6_TCP,
        XDP_RSS_TYPE_L3_IPV6_EX,
        XDP_RSS_TYPE_L3_IPV6,
        XDP_RSS_TYPE_L4_IPV6_TCP_EX,
        XDP_RSS_TYPE_L4_IPV4_UDP,
        XDP_RSS_TYPE_L4_IPV6_UDP,
        XDP_RSS_TYPE_L4_IPV6_UDP_EX,
        XDP_RSS_TYPE_NONE,
        XDP_RSS_TYPE_NONE,
        XDP_RSS_TYPE_NONE,
        XDP_RSS_TYPE_NONE,
        XDP_RSS_TYPE_NONE,
        XDP_RSS_TYPE_NONE,
    ]
};

/// `igc_xdp_metadata_ops` for one descriptor: `igc_xdp_rx_hash` (the RSS
/// hash and `igc_xdp_rss_type[igc_rss_type(rx_desc)]`; NARF's igc always has
/// `NETIF_F_RXHASH` on) and `igc_xdp_rx_timestamp` (the inline timestamp
/// header, `-ENODATA` without `IGC_RXDADV_STAT_TSIP`); igc has no
/// `xmo_rx_vlan_tag` (`-EOPNOTSUPP`).
pub(crate) fn igc_xdp_rx_meta(
    hash: u32,
    rss: u8,
    timestamp_ns: Option<u64>,
) -> narf_net::bypass::xdp_buff::XdpRxMeta {
    use narf_net::bypass::xdp_buff::{XdpMetaVal, XdpRxMeta};
    XdpRxMeta {
        hash: XdpMetaVal::Value((hash, IGC_XDP_RSS_TYPE[usize::from(rss & 0xF)])),
        timestamp: timestamp_ns.map_or(XdpMetaVal::NoData, XdpMetaVal::Value),
        vlan_tag: XdpMetaVal::Unsupported,
    }
}

/// Run an XDP program over a received frame's bytes and keep the frame's
/// first `len` bytes. The receive metadata outlives the run, as in Linux
/// `igc_clean_rx_irq`: the program runs before the skb exists, and on
/// `XDP_PASS` `igc_construct_skb` attaches the timestamp header
/// (`ctx.rx_ts`) and `igc_process_skb_fields` the descriptor's hash,
/// checksum and VLAN; a generic (`XDP_MODE_SKB`) program runs on an skb
/// that already carries them. `Frame::payload_mut` resets the metadata, so
/// it is saved around the run.
fn xdp_run_on_frame(
    mut frame: Frame,
    run: impl FnOnce(&mut [u8]) -> (narf_net::bypass::classifier::XdpAction, usize),
) -> (narf_net::bypass::classifier::XdpAction, Frame) {
    let meta = frame.rx_meta();
    let (action, len) = run(frame.payload_mut());
    frame.truncate(len as u32);
    frame.set_rx_meta(meta);
    (action, frame)
}

/// The XDP transmit options: a plain data frame whose tail write waits
/// for the flush (`igc_flush_tx_descriptors`).
fn xdp_tx_meta() -> TxMeta {
    TxMeta {
        more: true,
        ..TxMeta::plain()
    }
}

impl Igc {
    /// `igc_xdp_is_enabled`.
    pub(crate) fn xdp_enabled(&self) -> bool {
        self.xdp_prog.get().is_some()
    }

    /// `igc_xdp_set_prog` (`igc_bpf`, `XDP_SETUP_PROG`), under the control
    /// lease as Linux runs it under rtnl, which also serializes it with
    /// `configure`'s MTU change (`igc_change_mtu`). A jumbo MTU refuses any
    /// change with `-EOPNOTSUPP` ("Jumbo frames not supported").
    ///
    /// Linux disables every RX/TX ring and its NAPI around the swap when a
    /// program comes or goes (`need_update`) because `igc_rx_offset`
    /// changes the RX buffer layout (XDP headroom). NARF's RX buffers keep
    /// one layout with or without a program, so the rings are not
    /// restarted; a clean reads the program once and finishes with the one
    /// it read, as Linux's replace path (no `need_update`) does.
    fn xdp_set_prog(&self, prog: Option<Arc<dyn XdpProgram>>) -> Result<(), i32> {
        let _control = self.control().map_err(|_| EBUSY)?;
        if self.mtu() > ETH_DATA_LEN {
            return Err(EOPNOTSUPP);
        }
        let attach = prog.is_some();
        // old_prog = xchg(&adapter->xdp_prog, prog); bpf_prog_put(old_prog).
        drop(self.xdp_prog.replace(prog));
        // xdp_features_set_redirect_target(dev, true) /
        // xdp_features_clear_redirect_target(dev) → xdp_set_features_flag:
        // NETDEV_XDP_FEAT_CHANGE when the features changed on a registered
        // device.
        let features = igc_xdp_features(attach);
        if self.xdp_features.swap(features, Ordering::AcqRel) != features && !self.name().is_empty()
        {
            narf_net::netdev_genl::notify_xdp_feat_change(self.name());
        }
        Ok(())
    }

    /// `igc_xdp_xmit_back`: an `XDP_TX` frame goes out, without a copy, on
    /// `igc_get_tx_ring(adapter, cpu)`, its tail write left to
    /// [`Self::xdp_flush`] (`igc_finalize_xdp`). Returns the ring.
    fn xdp_xmit_back(&self, frame: Frame) -> Result<usize, IgcError> {
        let q = igc_get_tx_ring(narf_lib::percpu::current_cpu(), self.num_queues());
        let _operation = match self.queue_operation(q) {
            Ok(operation) => operation,
            Err(error) => {
                self.give_back(frame);
                return Err(error);
            }
        };
        let Some(queue) = self.queues.get(q) else {
            self.give_back(frame);
            return Err(IgcError::QueueTooSmall);
        };
        queue.post_options(
            &self.hw,
            q,
            frame,
            xdp_tx_meta(),
            MAX_MTU,
            Default::default(),
        )?;
        Ok(q)
    }

    /// `igc_finalize_xdp` → `igc_flush_tx_descriptors` for ring `q`.
    fn xdp_flush(&self, q: usize) {
        if let Ok(_operation) = self.queue_operation(q) {
            if let Some(queue) = self.queues.get(q) {
                queue.flush(&self.hw, q);
            }
        }
    }

    /// `igc_xdp_xmit` (`ndo_xdp_xmit`): `-ENETDOWN` without carrier,
    /// `-EINVAL` for a flag outside `XDP_XMIT_FLAGS_MASK`; then each frame
    /// on `igc_get_tx_ring(adapter, cpu)` until one does not fit
    /// (`igc_xdp_init_tx_descriptor`'s `-EBUSY`), the tail written once
    /// with `XDP_XMIT_FLUSH`. Returns how many frames were taken.
    ///
    /// NARF has no owned `xdp_frame` to map, so each frame (head and frags)
    /// is copied into one buffer of the ring's pool and posted as a plain
    /// data frame; Linux maps the head and each frag as its own descriptor.
    fn xdp_xmit(&self, frames: &[XdpFrame<'_>], flags: u32) -> Result<u32, i32> {
        if !self.published_link.lock().carrier {
            return Err(ENETDOWN);
        }
        if flags & !XDP_XMIT_FLAGS_MASK != 0 {
            return Err(EINVAL);
        }
        let q = igc_get_tx_ring(narf_lib::percpu::current_cpu(), self.num_queues());
        let _operation = self.queue_operation(q).map_err(|_| ENETDOWN)?;
        let queue = self.queues.get(q).ok_or(ENETDOWN)?;
        let mut nxmit = 0;
        for frame in frames {
            let linear;
            let bytes = if frame.has_frags() {
                linear = frame.to_vec();
                &linear[..]
            } else {
                frame.data
            };
            let Ok(copy) = queue.tx_copy(bytes) else {
                break;
            };
            if queue
                .post_options(
                    &self.hw,
                    q,
                    copy,
                    xdp_tx_meta(),
                    MAX_MTU,
                    Default::default(),
                )
                .is_err()
            {
                break;
            }
            nxmit += 1;
        }
        if flags & narf_net::bypass::classifier::XDP_XMIT_FLUSH != 0 {
            queue.flush(&self.hw, q);
        }
        Ok(nxmit)
    }

    /// `free_netdev`'s reference on the program: dropped at removal,
    /// whatever `dev_xdp_uninstall` managed.
    pub(crate) fn xdp_release(&self) {
        drop(self.xdp_prog.replace(None));
        self.xdp_features
            .store(igc_xdp_features(false), Ordering::Release);
    }
}

/// The device's `ndo_bpf` (`igc_bpf`) and `ndo_xdp_xmit` (`igc_xdp_xmit`),
/// registered with the netdev at probe and dropped at removal. Holds the
/// controller weakly: the registry outlives a removed device until
/// `remove` unregisters it.
#[derive(Debug)]
pub(crate) struct IgcXdp(narf_lib::tcb_arena::TcbWeak<Igc>);

impl narf_net::bypass::classifier::XdpDevice for IgcXdp {
    /// `igc_bpf` → `igc_xdp_set_prog` for `XDP_SETUP_PROG`.
    fn xdp_setup(&self, prog: Option<XdpProgInfo>) -> Result<(), i32> {
        let igc = self.0.upgrade().ok_or(ENODEV)?;
        igc.xdp_set_prog(prog.map(|p| p.prog))
    }
    /// `igc_bpf`'s default: any other command is `-EOPNOTSUPP`.
    fn xdp_setup_hw(&self, _prog: Option<XdpProgInfo>) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }
    fn xdp_xmit(&self, frames: &[XdpFrame<'_>], flags: u32) -> Result<u32, i32> {
        let igc = self.0.upgrade().ok_or(ENETDOWN)?;
        igc.xdp_xmit(frames, flags)
    }
    fn xdp_features(&self) -> u64 {
        self.0
            .upgrade()
            .map_or(0, |igc| igc.xdp_features.load(Ordering::Acquire))
    }
    /// `netdev->xdp_metadata_ops = &igc_xdp_metadata_ops`: `xmo_rx_hash` and
    /// `xmo_rx_timestamp`.
    fn xdp_rx_metadata_features(&self) -> u64 {
        narf_net::bypass::xdp_buff::NETDEV_XDP_RX_METADATA_TIMESTAMP
            | narf_net::bypass::xdp_buff::NETDEV_XDP_RX_METADATA_HASH
    }
}
