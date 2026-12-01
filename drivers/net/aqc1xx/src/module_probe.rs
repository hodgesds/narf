//! Loadable-module build of the AQC1xx family: the AQC113 (`hw_atl2`)
//! bring-up and a copy-mode datapath through the device C ABI.
//!
//! The module links only KSYMTAB imports (no kernel crates, no
//! allocator), so it shares the driver's register layer and nothing
//! above it: `regio.rs` (`aq_hw_{read,write}_reg*`), the complete
//! `hw_atl` / `hw_atl2` llh accessors and register maps, and the
//! `hw_atl2` / `aq_*.h` constants. Every step below calls those
//! Linux-named accessors in the order `aq_pci_probe` → `aq_nic_ndev_register`
//! → `aq_ndev_open` reaches them on an AQC113:
//!
//! - `pci_enable_device` + the BAR scan (first MEM BAR in 0..4 longer
//!   than `ATL_REGS_SIZE`);
//! - `hw_atl2_utils_soft_reset` (MIF reboot handshake);
//! - `aq_a2_fw_init` (filter caps, `link_control` ACTIVE, MTU, finish
//!   ack) and `aq_a2_fw_get_mac_permanent`;
//! - `hw_atl2_hw_init`: launch time, TX path, RX path with
//!   `hw_atl2_hw_init_new_rx_filters`, the MAC filter, `set_link_speed`
//!   + `set_state(MPI_INIT)`, `hw_atl2_hw_qos_set` for one TC without
//!   PTP, `rpf_new_enable`, the interrupt control word;
//! - ring 0: `hw_atl_b0_hw_ring_{tx,rx}_init`, `aq_ring_rx_fill`,
//!   `hw_atl_b0_hw_ring_{tx,rx}_start`, `hw_atl_b0_hw_start`, then the
//!   rx mode `__dev_open` programs (`hw_atl2_hw_packet_filter_set` with
//!   broadcast + multicast);
//! - TX through the B0 descriptor (`hw_atl_b0_hw_ring_tx_xmit`), RX and
//!   TX completion in a periodic poller (`aq_ring_rx_clean`,
//!   `hw_atl_b0_hw_ring_tx_head_update`), the link from the firmware's
//!   `link_status` (`aq_a2_fw_update_link_status`).
//!
//! Not in the module build (named gaps, not ABI limits): the `hw_atl`
//! A0/B0/B1 family (FW 1.x / 2.x mailbox bring-up) is registered but
//! its probe refuses with `-EOPNOTSUPP`; RSS, offloads, TC/QoS beyond
//! one TC, PTP, MACsec, ethtool and PM are built-in only. Duplication
//! with the built-in driver is the bring-up *sequence* only; the
//! sequences in `hw_atl2/{utils,fw,hw}.rs` that are already written over
//! `&dyn RegIo` could move to module-buildable files to remove it.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::defs::{
    AQ_CFG_RX_FRAME_MAX, AQ_DEVICE_ID_0001, AQ_DEVICE_ID_AQC100, AQ_DEVICE_ID_AQC100S,
    AQ_DEVICE_ID_AQC107, AQ_DEVICE_ID_AQC107S, AQ_DEVICE_ID_AQC108, AQ_DEVICE_ID_AQC108S,
    AQ_DEVICE_ID_AQC109, AQ_DEVICE_ID_AQC109S, AQ_DEVICE_ID_AQC111, AQ_DEVICE_ID_AQC111S,
    AQ_DEVICE_ID_AQC112, AQ_DEVICE_ID_AQC112S, AQ_DEVICE_ID_AQC113, AQ_DEVICE_ID_AQC113C,
    AQ_DEVICE_ID_AQC113CA, AQ_DEVICE_ID_AQC113CS, AQ_DEVICE_ID_AQC113DEV, AQ_DEVICE_ID_AQC114CS,
    AQ_DEVICE_ID_AQC115C, AQ_DEVICE_ID_AQC116C, AQ_DEVICE_ID_D100, AQ_DEVICE_ID_D107,
    AQ_DEVICE_ID_D108, AQ_DEVICE_ID_D109, AQ_NIC_RATE_100M, AQ_NIC_RATE_10G, AQ_NIC_RATE_10M,
    AQ_NIC_RATE_1G, AQ_NIC_RATE_2G5, AQ_NIC_RATE_5G, PCI_VENDOR_ID_AQUANTIA,
};
use crate::hw::{read_reg_bit, write_reg, RegIo};
use crate::hw_atl::llh;
use crate::hw_atl::llh_internal::{
    RDM_DESCDEN_ADR, RDM_DESCDEN_MSK, RDM_DESCDEN_SHIFT, TDM_DESCDEN_ADR, TDM_DESCDEN_MSK,
    TDM_DESCDEN_SHIFT,
};
use crate::hw_atl2::internal::{
    HW_ATL2_ACTION_ASSIGN_TC, HW_ATL2_ACTION_DROP, HW_ATL2_ART_TOTAL_ENTRIES,
    HW_ATL2_FW_SM_ACT_RSLVR, HW_ATL2_MAC_MAX, HW_ATL2_MAC_UC, HW_ATL2_MTU_JUMBO,
    HW_ATL2_RPF_L2_PROMISC_OFF_INDEX, HW_ATL2_RPF_PCP_TO_TC_INDEX, HW_ATL2_RPF_RSS_HASH_TYPE_ALL,
    HW_ATL2_RPF_TAG_ALLMC_MASK, HW_ATL2_RPF_TAG_BASE_UC, HW_ATL2_RPF_TAG_PCP_MASK,
    HW_ATL2_RPF_TAG_PCP_OFFSET, HW_ATL2_RPF_TAG_UC_MASK, HW_ATL2_RPF_TAG_UNTAG_MASK,
    HW_ATL2_RPF_TAG_VLAN_MASK, HW_ATL2_RPF_VLAN_PROMISC_OFF_INDEX, HW_ATL2_RXBUF_MAX,
    HW_ATL2_TXBUF_MAX, HW_ATL_MCAST_FLT_ANY_TO_HOST,
};
use crate::hw_atl2::llh as llh2;
use crate::hw_atl2::llh_internal as llh2_internal;

// ── geometry ────────────────────────────────────────────────────────

/// Ring sizes (multiples of 8; the ring length register holds size / 8).
const TX_RING_LEN: usize = 64;
const RX_RING_LEN: usize = 128;
/// `AQ_CFG_RX_FRAME_MAX`: one 2 KiB buffer per slot, both directions.
const BUF_LEN: usize = AQ_CFG_RX_FRAME_MAX as usize;
/// `HW_ATL2_TXD_SIZE` / `HW_ATL2_RXD_SIZE`.
const DESC_LEN: usize = 16;
/// Largest frame the copy path sends (no LSO / multi-descriptor here).
const TX_FRAME_MAX: usize = 1518;
/// Device states retained while the module text is live (no allocator).
const MAX_DEVICES: usize = 8;

// `struct link_options_s` (hw_atl2_utils.h), the bits `set_link_speed`
// + `set_state(MPI_INIT)` write.
const LO_LINK_UP: u32 = 1 << 0;
const LO_RATE_10M: u32 = 1 << 8;
const LO_RATE_100M: u32 = 1 << 9;
const LO_RATE_1G: u32 = 1 << 10;
const LO_RATE_2P5G: u32 = 1 << 11;
const LO_RATE_N2P5G: u32 = 1 << 12;
const LO_RATE_5G: u32 = 1 << 13;
const LO_RATE_N5G: u32 = 1 << 14;
const LO_RATE_10G: u32 = 1 << 15;
const LO_PAUSE_RX: u32 = 1 << 24;
const LO_PAUSE_TX: u32 = 1 << 25;

// `fw_interface_in` / `fw_interface_out` dword offsets (hw_atl2_utils.h).
const IN_MTU: i32 = 0;
const IN_MAC: i32 = 2;
const IN_LINK_CONTROL: i32 = 4;
const IN_LINK_OPTIONS: i32 = 6;
const OUT_TRANSACTION: i32 = 0;
const OUT_LINK_STATUS: i32 = 5;
const OUT_FILTER_CAPS: i32 = 477;
/// `AQ_HOST_MODE_ACTIVE`.
const AQ_HOST_MODE_ACTIVE: u32 = 1;
/// `AQ_A2_FW_READ_TRY_MAX`.
const AQ_A2_FW_READ_TRY_MAX: u32 = 1000;

// `hw_atl2_utils.c` boot register bits.
const AQ_A2_FW_BOOT_REQ_REBOOT: u32 = 1 << 0;
const AQ_A2_BOOT_STARTED: u32 = 1 << 24;
const AQ_A2_FW_BOOT_FAILED_MASK: u32 = (1 << 27) | (1 << 28) | (1 << 29);
const AQ_A2_FW_BOOT_COMPLETE_MASK: u32 = AQ_A2_FW_BOOT_FAILED_MASK | (1 << 31);
const HW_ATL2_MCP_HOST_REQ_INT_READY: u32 = 1 << 0;

// B0 descriptor bits (hw_atl_b0_internal.h / hw_atl_b0.c).
const TXD_CTL_DESC_TYPE_TXD: u32 = 0x0000_0001;
const TXD_CTL_CMD_WB: u32 = 1 << 27;
const TXD_CTL_EOP: u32 = 0x0020_0000;
const RXD_WB_STAT_DD: u32 = 1 << 0;
const RXD_WB_STAT_EOP: u32 = 1 << 1;

/// `aq_hw_atl2_igcr_table_[AQ_HW_IRQ_MSIX][0]`: one vector, polled.
const IGCR_MSIX_1VEC: u32 = 0x2000_0022;
/// `hw_alive_check_addr`: always readable; the delay primitive waits on
/// an impossible condition there.
const ALIVE_CHECK: u64 = 0x10;

// PCI command-register bits.
const PCI_CMD_MEM_SPACE: u16 = 1 << 1;
const PCI_CMD_BUS_MASTER: u16 = 1 << 2;

unsafe extern "C" {
    fn narf_monotonic_ns() -> u64;
    fn narf_printk(ptr: *const u8, len: usize) -> i32;
    /// KSYMTAB export (`modules/src/kabi.rs`). `probe` is a `ModuleProbeFn`
    /// address: `extern "C" fn(dev_token: u64, reserved: u64) -> i32`.
    fn narf_register_pci_driver(
        name: *const u8,
        name_len: usize,
        vendor: u16,
        device: u16,
        probe: usize,
    ) -> i32;
    fn narf_pci_prepare_probe(dev: u64) -> i32;
    fn narf_pci_enable(dev: u64, cmd_bits: u16) -> i32;
    fn narf_bar_len(dev: u64, bar: u64, out_len: *mut u64) -> i32;
    fn narf_bar_map(dev: u64, bar_idx: u8) -> u64;
    fn narf_mmio_read32(dev: u64, bar: u64, off: u64, out: *mut u32) -> i32;
    fn narf_mmio_write32(dev: u64, bar: u64, off: u64, value: u32) -> i32;
    fn narf_mmio_wait32(
        dev: u64,
        bar: u64,
        off: u64,
        mask: u32,
        expected: u32,
        timeout_ns: u64,
    ) -> i32;
    fn narf_dma_alloc(dev: u64, len: usize) -> u64;
    fn narf_dma_addr(dev: u64, dma: u64, off: u64, out: *mut u64) -> i32;
    fn narf_dma_write(dev: u64, dma: u64, off: u64, src: *const u8, len: usize) -> i32;
    fn narf_dma_read(dev: u64, dma: u64, off: u64, dst: *mut u8, len: usize) -> i32;
    fn narf_dma_retain_on_teardown(dev: u64, retain: u32) -> i32;
    fn narf_spawn_poller(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_netif_register_with_context(
        dev: u64,
        mac: *const u8,
        tx_callback: usize,
        out_ifindex: *mut u32,
    ) -> i32;
    fn narf_netif_rx(dev: u64, ifindex: u32, frame: *mut u8, len: usize) -> i32;
    fn narf_netif_set_link(dev: u64, ifindex: u32, up: u32) -> i32;
}

fn log(msg: &str) {
    // SAFETY: `msg` is a live `&str` for the call's duration.
    unsafe {
        let _ = narf_printk(msg.as_ptr(), msg.len());
    }
}

// ── per-device state ────────────────────────────────────────────────

struct DeviceState {
    dev_token: AtomicU64,
    bar: AtomicU64,
    tx_ring: AtomicU64,
    rx_ring: AtomicU64,
    ifindex: AtomicU32,
    /// `sw_tail` / `sw_head` of TX ring 0.
    tx_tail: AtomicU32,
    tx_head: AtomicU32,
    /// `sw_head` of RX ring 0.
    rx_head: AtomicU32,
    link_up: AtomicBool,
    tx_busy: AtomicBool,
    ready: AtomicBool,
    tx_bufs: [AtomicU64; TX_RING_LEN],
    tx_addrs: [AtomicU64; TX_RING_LEN],
    rx_bufs: [AtomicU64; RX_RING_LEN],
    rx_addrs: [AtomicU64; RX_RING_LEN],
}

impl DeviceState {
    const fn new() -> Self {
        Self {
            dev_token: AtomicU64::new(0),
            bar: AtomicU64::new(0),
            tx_ring: AtomicU64::new(0),
            rx_ring: AtomicU64::new(0),
            ifindex: AtomicU32::new(0),
            tx_tail: AtomicU32::new(0),
            tx_head: AtomicU32::new(0),
            rx_head: AtomicU32::new(0),
            link_up: AtomicBool::new(false),
            tx_busy: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            tx_bufs: [const { AtomicU64::new(0) }; TX_RING_LEN],
            tx_addrs: [const { AtomicU64::new(0) }; TX_RING_LEN],
            rx_bufs: [const { AtomicU64::new(0) }; RX_RING_LEN],
            rx_addrs: [const { AtomicU64::new(0) }; RX_RING_LEN],
        }
    }
}

// Slots are never recycled while the module text is live, so a stale
// callback cannot resolve to a replacement device's DMA buffers.
static DEVICES: [DeviceState; MAX_DEVICES] = [const { DeviceState::new() }; MAX_DEVICES];

fn device_state(token: u64) -> Option<&'static DeviceState> {
    if token == 0 {
        return None;
    }
    DEVICES
        .iter()
        .find(|s| s.dev_token.load(Ordering::Acquire) == token)
}

fn reserve_device(token: u64) -> Result<&'static DeviceState, i32> {
    if token == 0 {
        return Err(-22);
    }
    for state in &DEVICES {
        match state
            .dev_token
            .compare_exchange(0, token, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => return Ok(state),
            Err(existing) if existing == token => return Err(-16),
            Err(_) => {}
        }
    }
    Err(-28)
}

// ── the register window ─────────────────────────────────────────────

/// `aq_hw->mmio` through the ABI. An all-ones read is passed through
/// (Linux's unplug flag is the built-in `AqHw`'s; the module stops on
/// the failed handshakes instead).
#[derive(Debug, Clone, Copy)]
struct ModuleRegs {
    dev: u64,
    bar: u64,
}

impl RegIo for ModuleRegs {
    fn read32(&self, off: u64) -> u32 {
        let mut value = u32::MAX;
        // SAFETY: Atlantic register offsets; the kernel validates the
        // opaque context and the BAR bounds.
        let _ = unsafe { narf_mmio_read32(self.dev, self.bar, off, &mut value) };
        value
    }
    fn write32(&self, off: u64, value: u32) {
        // SAFETY: as `read32`.
        let _ = unsafe { narf_mmio_write32(self.dev, self.bar, off, value) };
    }
}

impl ModuleRegs {
    /// A responsive delay (the ABI services the sleep pumps while it
    /// waits on a condition that never holds).
    fn delay_us(&self, us: u64) {
        // SAFETY: deadline-bounded wait on a readable register.
        let _ = unsafe {
            narf_mmio_wait32(
                self.dev,
                self.bar,
                ALIVE_CHECK,
                0,
                1,
                us.saturating_mul(1000),
            )
        };
    }

    /// `readx_poll_timeout_atomic(.., cond, sleep_us, timeout_us)`.
    fn poll(&self, sleep_us: u64, timeout_us: u64, mut cond: impl FnMut() -> bool) -> bool {
        // SAFETY: pointer-free clock read.
        let deadline = unsafe { narf_monotonic_ns() }.saturating_add(timeout_us * 1000);
        loop {
            if cond() {
                return true;
            }
            // SAFETY: as above.
            if unsafe { narf_monotonic_ns() } >= deadline {
                return cond();
            }
            self.delay_us(sleep_us);
        }
    }
}

// ── hw_atl2 firmware interface ──────────────────────────────────────

fn sh_in_get(regs: &ModuleRegs, dword: i32) -> u32 {
    let mut v = [0u32; 1];
    llh2::mif_shared_buf_get(regs, dword, &mut v, 1);
    v[0]
}

fn sh_in_write(regs: &ModuleRegs, dword: i32, value: u32) {
    llh2::mif_shared_buf_write(regs, dword, &[value], 1);
}

fn sh_out_read(regs: &ModuleRegs, dword: i32) -> u32 {
    let mut v = [0u32; 1];
    llh2::mif_shared_buf_read(regs, dword, &mut v, 1);
    v[0]
}

/// `hw_atl2_shared_buffer_finish_ack`: HOST_FINISHED_WRITE, then MCP
/// finished-read clear within `timeout_us` (100 µs polls).
fn finish_ack(regs: &ModuleRegs, timeout_us: u64) -> bool {
    llh2::mif_host_finished_write_set(regs, 1);
    regs.poll(100, timeout_us, || {
        llh2::mif_mcp_finished_read_get(regs) == 0
    })
}

/// `hw_atl2_shared_buffer_read_block`: the transaction-counter guard
/// (halves equal and unchanged across the read), at most
/// `AQ_A2_FW_READ_TRY_MAX` counter reads, 1 ms apart.
fn read_out_block(regs: &ModuleRegs, offset: i32, out: &mut [u32]) -> bool {
    let stable = |t: u32| (t & 0xFFFF) == (t >> 16);
    let mut cnt = 0;
    loop {
        let tid1 = loop {
            let t = sh_out_read(regs, OUT_TRANSACTION);
            cnt += 1;
            if cnt > AQ_A2_FW_READ_TRY_MAX {
                return false;
            }
            if stable(t) {
                break t;
            }
            regs.delay_us(1000);
        };
        for (i, w) in out.iter_mut().enumerate() {
            *w = sh_out_read(regs, offset + i as i32);
        }
        let tid2 = sh_out_read(regs, OUT_TRANSACTION);
        cnt += 1;
        if cnt > AQ_A2_FW_READ_TRY_MAX {
            return false;
        }
        if stable(tid2) && (tid1 & 0xFFFF) == (tid2 & 0xFFFF) {
            return true;
        }
    }
}

/// `hw_atl2_utils_soft_reset`: clear host-req-int, REBOOT, BOOT_STARTED
/// within 200 ms, boot complete (or a host-boot request) within 2 s,
/// then refuse the failure bits and "No FW detected".
fn hw_atl2_utils_soft_reset(regs: &ModuleRegs) -> Result<(), i32> {
    llh2::mif_host_req_int_clr(regs, 0x01);
    llh2::mif_mcp_boot_reg_set(regs, AQ_A2_FW_BOOT_REQ_REBOOT);
    if !regs.poll(1000, 200_000, || {
        let s = llh2::mif_mcp_boot_reg_get(regs);
        s != u32::MAX && s & AQ_A2_BOOT_STARTED != 0
    }) {
        log("aqc1xx(.ko): Boot code hanged\n");
        return Err(-110);
    }
    if !regs.poll(1000, 2_000_000, || {
        llh2::mif_mcp_boot_reg_get(regs) & AQ_A2_FW_BOOT_COMPLETE_MASK != 0
            || llh2::mif_host_req_int_get(regs) & HW_ATL2_MCP_HOST_REQ_INT_READY != 0
    }) {
        log("aqc1xx(.ko): FW Restart timed out\n");
        return Err(-110);
    }
    if llh2::mif_mcp_boot_reg_get(regs) & AQ_A2_FW_BOOT_FAILED_MASK != 0 {
        log("aqc1xx(.ko): FW Restart failed\n");
        return Err(-5);
    }
    if llh2::mif_host_req_int_get(regs) & HW_ATL2_MCP_HOST_REQ_INT_READY != 0 {
        log("aqc1xx(.ko): No FW detected. Dynamic FW load not implemented\n");
        return Err(-95);
    }
    Ok(())
}

/// The `hw_atl2_priv` fields the module needs from
/// `hw_atl2_utils_get_filter_caps`.
#[derive(Debug, Clone, Copy)]
struct FilterBases {
    l2_filters_base_index: u32,
    art_base_index: u32,
    art_count: u32,
}

/// `aq_a2_fw_init`: `hw_atl2_utils_get_filter_caps` (L2 base clamped to
/// `HW_ATL2_MAC_UC` when out of range; ART base/count = resolver table
/// base/count * 8, count `HW_ATL2_ART_TOTAL_ENTRIES` when 0), then
/// `link_control.mode = ACTIVE`, `mtu = HW_ATL2_MTU_JUMBO` and the
/// 5-second finish ack.
fn aq_a2_fw_init(regs: &ModuleRegs) -> Result<FilterBases, i32> {
    let mut caps = [0u32; 3];
    if !read_out_block(regs, OUT_FILTER_CAPS, &mut caps) {
        return Err(-62);
    }
    let d0 = caps[0].to_le_bytes();
    let d2 = caps[2].to_le_bytes();
    let mut l2 = u32::from(d0[0] & 0x3F);
    if l2 >= HW_ATL2_MAC_MAX {
        l2 = HW_ATL2_MAC_UC;
    }
    let art_base_index = u32::from(d2[2]) * 8;
    let mut art_count = u32::from(d2[3]) * 8;
    if art_count == 0 {
        art_count = HW_ATL2_ART_TOTAL_ENTRIES;
    }
    let link_control = sh_in_get(regs, IN_LINK_CONTROL);
    sh_in_write(
        regs,
        IN_LINK_CONTROL,
        (link_control & !0xF) | AQ_HOST_MODE_ACTIVE,
    );
    let _ = sh_in_get(regs, IN_MTU);
    sh_in_write(regs, IN_MTU, HW_ATL2_MTU_JUMBO);
    if !finish_ack(regs, 5_000_000) {
        log("aqc1xx(.ko): hw_atl2_shared_buffer_finish_ack\n");
        return Err(-110);
    }
    Ok(FilterBases {
        l2_filters_base_index: l2,
        art_base_index,
        art_count,
    })
}

/// The `hw_atl2_caps_*` link-speed mask of a device id.
const fn link_speed_msk(device: u16) -> u32 {
    let r_2g5 = AQ_NIC_RATE_2G5 | AQ_NIC_RATE_1G | AQ_NIC_RATE_100M | AQ_NIC_RATE_10M;
    match device {
        AQ_DEVICE_ID_AQC115C => r_2g5,
        AQ_DEVICE_ID_AQC116C => AQ_NIC_RATE_1G | AQ_NIC_RATE_100M | AQ_NIC_RATE_10M,
        _ => AQ_NIC_RATE_10G | AQ_NIC_RATE_5G | r_2g5,
    }
}

/// `aq_a2_fw_set_link_speed` (`a2_link_speed_mask2fw`, link up) then
/// `aq_a2_fw_set_state(MPI_INIT)` with EEE off and flow control
/// `AQ_CFG_FC_MODE` (RX | TX), each with its finish ack.
fn aq_a2_fw_link_up(regs: &ModuleRegs, speed: u32) {
    let rates = LO_RATE_10G
        | LO_RATE_5G
        | LO_RATE_N5G
        | LO_RATE_2P5G
        | LO_RATE_N2P5G
        | LO_RATE_1G
        | LO_RATE_100M
        | LO_RATE_10M;
    let mut lo = (sh_in_get(regs, IN_LINK_OPTIONS) | LO_LINK_UP) & !rates & !(0x7 << 5);
    for (rate, bits) in [
        (AQ_NIC_RATE_10G, LO_RATE_10G),
        (AQ_NIC_RATE_5G, LO_RATE_5G | LO_RATE_N5G),
        (AQ_NIC_RATE_2G5, LO_RATE_2P5G | LO_RATE_N2P5G),
        (AQ_NIC_RATE_1G, LO_RATE_1G),
        (AQ_NIC_RATE_100M, LO_RATE_100M),
        (AQ_NIC_RATE_10M, LO_RATE_10M),
    ] {
        if speed & rate != 0 {
            lo |= bits;
        }
    }
    sh_in_write(regs, IN_LINK_OPTIONS, lo);
    let _ = finish_ack(regs, 100_000);
    // MPI_INIT: link up, EEE rate bits cleared (bits 16..20), pause RX+TX.
    let lo =
        (sh_in_get(regs, IN_LINK_OPTIONS) | LO_LINK_UP | LO_PAUSE_RX | LO_PAUSE_TX) & !(0x1F << 16);
    sh_in_write(regs, IN_LINK_OPTIONS, lo);
    let _ = finish_ack(regs, 100_000);
}

/// `hw_atl2_act_rslvr_table_set`: the ART semaphore (10 ms), the record,
/// release.
fn act_rslvr_table_set(regs: &ModuleRegs, location: u8, tag: u32, mask: u32, action: u32) {
    if regs.poll(1, 10_000, || {
        llh::reg_glb_cpu_sem_get(regs, HW_ATL2_FW_SM_ACT_RSLVR) == 1
    }) {
        llh2::rpf_act_rslvr_record_set(regs, location, tag, mask, action);
        llh::reg_glb_cpu_sem_set(regs, 1, HW_ATL2_FW_SM_ACT_RSLVR);
    }
}

/// `hw_atl2_hw_init_new_rx_filters` for one TC (every PCP on TC 0).
fn hw_atl2_hw_init_new_rx_filters(regs: &ModuleRegs, f: &FilterBases) {
    let art_last_sec = core::cmp::min(f.art_base_index / 8 + f.art_count / 8, 16);
    let art_first_sec = core::cmp::min(f.art_base_index / 8, 16);
    let mut art_mask = ((1u32 << art_last_sec) - 1) - ((1u32 << art_first_sec) - 1);
    if art_mask == 0 {
        art_mask = 0xFFFF;
    }
    let sections = llh2::rpf_act_rslvr_section_en_get(regs) | art_mask;
    llh2::rpf_act_rslvr_section_en_set(regs, sections);
    llh2::rpf_l3_v6_v4_select_set(regs, 1);
    llh2::rpfl2_uc_flr_tag_set(regs, HW_ATL2_RPF_TAG_BASE_UC, f.l2_filters_base_index);
    llh2::rpfl2_bc_flr_tag_set(regs, HW_ATL2_RPF_TAG_BASE_UC);
    let at = |off: u32| f.art_base_index.wrapping_add(off) as u8;
    act_rslvr_table_set(
        regs,
        at(HW_ATL2_RPF_L2_PROMISC_OFF_INDEX),
        0,
        HW_ATL2_RPF_TAG_UC_MASK | HW_ATL2_RPF_TAG_ALLMC_MASK,
        HW_ATL2_ACTION_DROP,
    );
    act_rslvr_table_set(
        regs,
        at(HW_ATL2_RPF_VLAN_PROMISC_OFF_INDEX),
        0,
        HW_ATL2_RPF_TAG_VLAN_MASK | HW_ATL2_RPF_TAG_UNTAG_MASK,
        HW_ATL2_ACTION_DROP,
    );
    for i in 0..8u32 {
        act_rslvr_table_set(
            regs,
            at(HW_ATL2_RPF_PCP_TO_TC_INDEX + i),
            i << HW_ATL2_RPF_TAG_PCP_OFFSET,
            HW_ATL2_RPF_TAG_PCP_MASK,
            u32::from(HW_ATL2_ACTION_ASSIGN_TC(0) as u16),
        );
    }
}

/// `hw_atl2_hw_init` for one vector, one TC, no RSS / PTP / offloads.
fn hw_atl2_hw_init(regs: &ModuleRegs, f: &FilterBases, mac: [u8; 6], speed: u32) {
    llh2::init_launchtime(regs);

    // hw_atl2_hw_init_tx_path (AQ_TC_MODE_8TCS = 0).
    llh::tpb_tps_tx_tc_mode_set(regs, 0);
    llh::thm_lso_tcp_flag_of_first_pkt_set(regs, 0x0FF6);
    llh::thm_lso_tcp_flag_of_middle_pkt_set(regs, 0x0FF6);
    llh::thm_lso_tcp_flag_of_last_pkt_set(regs, 0x0F7F);
    llh::tdm_tx_desc_wr_wb_irq_en_set(regs, 1);
    llh::tdm_tx_dca_en_set(regs, 0);
    llh::tdm_tx_dca_mode_set(regs, 0);
    llh::tpb_tx_path_scp_ins_en_set(regs, 1);
    llh2::tpb_tx_buf_clk_gate_en_set(regs, 0);
    if llh2::phi_ext_tag_get(regs) != 0 {
        llh2::tdm_tx_data_read_req_limit_set(regs, 0x7F);
        llh2::tdm_tx_desc_read_req_limit_set(regs, 0x0F);
    }

    // hw_atl2_hw_init_rx_path (RSS off: rss control 1 = 0).
    llh::rpb_rpf_rx_traf_class_mode_set(regs, 0);
    llh::rpb_rx_flow_ctl_mode_set(regs, 1);
    llh2::rpf_rss_hash_type_set(regs, HW_ATL2_RPF_RSS_HASH_TYPE_ALL);
    llh::reg_rx_flr_rss_control1set(regs, 0);
    for i in (0..HW_ATL2_MAC_MAX).rev() {
        llh::rpfl2_uc_flr_en_set(regs, u32::from(i == f.l2_filters_base_index), i);
        llh::rpfl2unicast_flr_act_set(regs, 1, i);
    }
    llh::reg_rx_flr_mcst_flr_msk_set(regs, 0);
    llh::reg_rx_flr_mcst_flr_set(regs, HW_ATL_MCAST_FLT_ANY_TO_HOST, 0);
    llh::rpf_vlan_outer_etht_set(regs, 0x88A8);
    llh::rpf_vlan_inner_etht_set(regs, 0x8100);
    llh::rpf_vlan_prom_mode_en_set(regs, 1);
    llh::rpf_vlan_accept_untagged_packets_set(regs, 1);
    llh::rpf_vlan_untagged_act_set(regs, 1);
    hw_atl2_hw_init_new_rx_filters(regs, f);
    llh::rdm_rx_desc_wr_wb_irq_en_set(regs, 1);
    llh::rpfl2broadcast_flr_act_set(regs, 1);
    llh::rpfl2broadcast_count_threshold_set(regs, 0xFFFF & (!0u32 / 256));
    llh::rdm_rx_dca_en_set(regs, 0);
    llh::rdm_rx_dca_mode_set(regs, 0);

    // hw_atl2_hw_mac_addr_set.
    let h = (u32::from(mac[0]) << 8) | u32::from(mac[1]);
    let l = (u32::from(mac[2]) << 24)
        | (u32::from(mac[3]) << 16)
        | (u32::from(mac[4]) << 8)
        | u32::from(mac[5]);
    let location = f.l2_filters_base_index;
    llh::rpfl2_uc_flr_en_set(regs, 0, location);
    llh::rpfl2unicast_dest_addresslsw_set(regs, l, location);
    llh::rpfl2unicast_dest_addressmsw_set(regs, h, location);
    llh::rpfl2unicast_flr_act_set(regs, 1, location);
    llh2::rpfl2_uc_flr_tag_set(regs, HW_ATL2_RPF_TAG_BASE_UC, location);
    llh::rpfl2_uc_flr_en_set(regs, 1, location);

    aq_a2_fw_link_up(regs, speed);

    // hw_atl2_hw_qos_set: one TC, no PTP, FC FULL.
    llh::tps_tx_pkt_shed_desc_rate_curr_time_res_set(regs, 0);
    llh::tps_tx_pkt_shed_desc_rate_lim_set(regs, 0xA);
    llh::tps_tx_pkt_shed_desc_vm_arb_mode_set(regs, 0);
    let (tx, rx) = (HW_ATL2_TXBUF_MAX, HW_ATL2_RXBUF_MAX);
    llh::tpb_tx_pkt_buff_size_per_tc_set(regs, tx, 0);
    llh::tpb_tx_buff_hi_threshold_per_tc_set(regs, tx * 32 * 66 / 100, 0);
    llh::tpb_tx_buff_lo_threshold_per_tc_set(regs, tx * 32 * 50 / 100, 0);
    llh::rpb_rx_pkt_buff_size_per_tc_set(regs, rx, 0);
    llh::rpb_rx_buff_hi_threshold_per_tc_set(regs, rx * 32 * 66 / 100, 0);
    llh::rpb_rx_buff_lo_threshold_per_tc_set(regs, rx * 32 * 50 / 100, 0);
    llh::rpb_rx_xoff_en_per_tc_set(regs, 1, 0);
    for prio in 0..8 {
        llh::rpf_rpb_user_priority_tc_map_set(regs, prio, 0);
    }
    // hw_atl2_hw_queue_to_tc_map_set (8 TCs x 4 queues).
    llh2::tpb_tx_tc_q_rand_map_en_set(regs, 1);
    // RX: 3 bits per queue at q*4, 8 queues a register; TX: at q*8, 4 a
    // register (HW_ATL2_{RX,TX}_Q_TC_MAP_{ADR,SHIFT}).
    for q in (0..32u32).step_by(8) {
        let (tc0, tc1) = (q / 4, q / 4 + 1);
        write_reg(
            regs,
            llh2_internal::RX_Q_TC_MAP_ADR(q),
            tc1 * 0x1111_0000 + tc0 * 0x1111,
        );
    }
    for tc in 0..8u32 {
        write_reg(
            regs,
            llh2_internal::TX_Q_TC_MAP_ADR(tc * 4),
            tc * 0x0101_0101,
        );
    }

    llh2::rpf_new_enable_set(regs, 1);

    // Interrupts: MSI-X, one vector; never enabled (the poller drives
    // the rings, as the built-in driver's polling mode does).
    llh::reg_irq_glb_ctl_set(regs, IGCR_MSIX_1VEC);
    llh::itr_irq_msk_clearlsw_set(regs, u32::MAX);
}

// ── ring 0 ──────────────────────────────────────────────────────────

fn dma_address(dev: u64, handle: u64) -> Result<u64, i32> {
    let mut address = 0u64;
    // SAFETY: `handle` belongs to `dev`; the output is a writable local.
    let rc = unsafe { narf_dma_addr(dev, handle, 0, &mut address) };
    if rc == 0 && address != 0 {
        Ok(address)
    } else {
        Err(if rc == 0 { -5 } else { rc })
    }
}

/// An RX descriptor (`hw_atl_rxd_s`): data buffer, no header buffer.
fn rx_descriptor(address: u64) -> [u8; DESC_LEN] {
    let mut desc = [0u8; DESC_LEN];
    desc[..8].copy_from_slice(&address.to_le_bytes());
    desc
}

/// A one-buffer TX descriptor (`hw_atl_b0_hw_ring_tx_xmit`): ctl = len
/// << 4 | TXD | EOP | WB, ctl2 = len << 14.
fn tx_descriptor(address: u64, len: usize) -> [u8; DESC_LEN] {
    let mut desc = [0u8; DESC_LEN];
    let len = len as u32;
    desc[..8].copy_from_slice(&address.to_le_bytes());
    let ctl = (len << 4) | TXD_CTL_DESC_TYPE_TXD | TXD_CTL_EOP | TXD_CTL_CMD_WB;
    desc[8..12].copy_from_slice(&ctl.to_le_bytes());
    desc[12..].copy_from_slice(&(len << 14).to_le_bytes());
    desc
}

/// Allocate and program ring 0 (`hw_atl_b0_hw_ring_tx_init` /
/// `_rx_init`, `aq_ring_rx_fill`, `_tx_start` / `_rx_start`), then
/// `hw_atl_b0_hw_start` and bus mastering.
fn init_rings(state: &DeviceState, regs: &ModuleRegs) -> Result<(), i32> {
    let dev = regs.dev;
    // SAFETY: allocations stay with the device context until teardown.
    let tx_ring = unsafe { narf_dma_alloc(dev, TX_RING_LEN * DESC_LEN) };
    // SAFETY: as above.
    let rx_ring = unsafe { narf_dma_alloc(dev, RX_RING_LEN * DESC_LEN) };
    if tx_ring == 0 || rx_ring == 0 {
        return Err(-12);
    }
    let tx_pa = dma_address(dev, tx_ring)?;
    let rx_pa = dma_address(dev, rx_ring)?;
    for slot in 0..TX_RING_LEN {
        // SAFETY: one persistent copy buffer per slot.
        let buffer = unsafe { narf_dma_alloc(dev, BUF_LEN) };
        if buffer == 0 {
            return Err(-12);
        }
        state.tx_bufs[slot].store(buffer, Ordering::Relaxed);
        state.tx_addrs[slot].store(dma_address(dev, buffer)?, Ordering::Relaxed);
    }
    for slot in 0..RX_RING_LEN {
        // SAFETY: as above.
        let buffer = unsafe { narf_dma_alloc(dev, BUF_LEN) };
        if buffer == 0 {
            return Err(-12);
        }
        let address = dma_address(dev, buffer)?;
        let desc = rx_descriptor(address);
        // SAFETY: the slot lies inside the RX ring allocation.
        if unsafe {
            narf_dma_write(
                dev,
                rx_ring,
                (slot * DESC_LEN) as u64,
                desc.as_ptr(),
                DESC_LEN,
            )
        } != 0
        {
            return Err(-5);
        }
        state.rx_bufs[slot].store(buffer, Ordering::Relaxed);
        state.rx_addrs[slot].store(address, Ordering::Relaxed);
    }
    // SAFETY: the allocations belong to this context; retention precedes DMA.
    if unsafe { narf_dma_retain_on_teardown(dev, 1) } != 0 {
        return Err(-5);
    }

    // hw_atl_b0_hw_ring_tx_init (queue 0, vector 0, CPU 0).
    llh::reg_tx_dma_desc_base_addresslswset(regs, tx_pa as u32, 0);
    llh::reg_tx_dma_desc_base_addressmswset(regs, (tx_pa >> 32) as u32, 0);
    llh::tdm_tx_desc_len_set(regs, (TX_RING_LEN / 8) as u32, 0);
    llh::reg_tx_dma_desc_tail_ptr_set(regs, 0, 0);
    llh::tdm_tx_desc_wr_wb_threshold_set(regs, 0, 0);
    llh::itr_irq_map_tx_set(regs, 0, 0);
    llh::itr_irq_map_en_tx_set(regs, 1, 0);
    llh::tdm_cpu_id_set(regs, 0, 0);
    llh::tdm_tx_desc_dca_en_set(regs, 0, 0);

    // hw_atl_b0_hw_ring_rx_init.
    llh::rdm_rx_desc_en_set(regs, 0, 0);
    llh::rdm_rx_desc_head_splitting_set(regs, 0, 0);
    llh::reg_rx_dma_desc_base_addresslswset(regs, rx_pa as u32, 0);
    llh::reg_rx_dma_desc_base_addressmswset(regs, (rx_pa >> 32) as u32, 0);
    llh::rdm_rx_desc_len_set(regs, (RX_RING_LEN / 8) as u32, 0);
    llh::rdm_rx_desc_data_buff_size_set(regs, AQ_CFG_RX_FRAME_MAX / 1024, 0);
    llh::rdm_rx_desc_head_buff_size_set(regs, 0, 0);
    llh::rdm_rx_desc_head_splitting_set(regs, 0, 0);
    llh::rpo_rx_desc_vlan_stripping_set(regs, 0, 0);
    llh::itr_irq_map_rx_set(regs, 0, 0);
    llh::itr_irq_map_en_rx_set(regs, 1, 0);
    llh::rdm_cpu_id_set(regs, 0, 0);
    llh::rdm_rx_desc_dca_en_set(regs, 0, 0);
    llh::rdm_rx_head_dca_en_set(regs, 0, 0);
    llh::rdm_rx_pld_dca_en_set(regs, 0, 0);

    // aq_ring_rx_fill: every slot but one is the device's.
    llh::reg_rx_dma_desc_tail_ptr_set(regs, (RX_RING_LEN - 1) as u32, 0);

    state.tx_ring.store(tx_ring, Ordering::Relaxed);
    state.rx_ring.store(rx_ring, Ordering::Relaxed);
    state.tx_tail.store(0, Ordering::Relaxed);
    state.tx_head.store(0, Ordering::Relaxed);
    state.rx_head.store(0, Ordering::Relaxed);

    // SAFETY: the rings and buffers are programmed and retained.
    if unsafe { narf_pci_enable(dev, PCI_CMD_BUS_MASTER) } != 0 {
        return Err(-5);
    }

    // aq_vec_start → _ring_{tx,rx}_start, then hw_atl_b0_hw_start.
    llh::tdm_tx_desc_en_set(regs, 1, 0);
    llh::rdm_rx_desc_en_set(regs, 1, 0);
    llh::tpb_tx_buff_en_set(regs, 1);
    llh::rpb_rx_buff_en_set(regs, 1);

    // __dev_open's rx mode: hw_atl2_hw_packet_filter_set(IFF_BROADCAST |
    // IFF_MULTICAST) — the L2-promiscuous ART record stays DROP, L2
    // promiscuous off, all-multicast filter 0 on, broadcast on.
    llh::rpfl2promiscuous_mode_en_set(regs, 0);
    llh::rpfl2multicast_flr_en_set(regs, 1, 0);
    llh::rpfl2broadcast_en_set(regs, 1);
    Ok(())
}

// ── datapath ────────────────────────────────────────────────────────

/// `hw_atl_b0_hw_ring_tx_head_update` + `aq_ring_tx_clean`: free the
/// slots the device has consumed. `false` on an implausible head (the
/// device is gone).
fn tx_clean(state: &DeviceState, regs: &ModuleRegs) -> bool {
    let hw_head = llh::tdm_tx_desc_head_ptr_get(regs, 0);
    if hw_head as usize >= TX_RING_LEN {
        return false;
    }
    state.tx_head.store(hw_head, Ordering::Release);
    true
}

fn transmit_frame(state: &DeviceState, frame: &[u8]) -> i32 {
    if frame.is_empty() || frame.len() > TX_FRAME_MAX || !state.ready.load(Ordering::Acquire) {
        return -90;
    }
    if state
        .tx_busy
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return -11;
    }
    let rc = transmit_locked(state, frame);
    state.tx_busy.store(false, Ordering::Release);
    rc
}

/// `aq_nic_xmit` for one linear frame: copy into the tail slot, post the
/// descriptor, `hw_atl_b0_hw_tx_ring_tail_update`; `-EBUSY` when the
/// ring is full (`aq_ring_avail_dx` == 0).
fn transmit_locked(state: &DeviceState, frame: &[u8]) -> i32 {
    let dev = state.dev_token.load(Ordering::Acquire);
    let regs = ModuleRegs {
        dev,
        bar: state.bar.load(Ordering::Acquire),
    };
    let ring = state.tx_ring.load(Ordering::Acquire);
    let tail = state.tx_tail.load(Ordering::Relaxed) as usize % TX_RING_LEN;
    let next = (tail + 1) % TX_RING_LEN;
    if next == state.tx_head.load(Ordering::Acquire) as usize {
        if !tx_clean(state, &regs) {
            return -6;
        }
        if next == state.tx_head.load(Ordering::Acquire) as usize {
            return -16;
        }
    }
    let buffer = state.tx_bufs[tail].load(Ordering::Relaxed);
    let address = state.tx_addrs[tail].load(Ordering::Relaxed);
    if dev == 0 || ring == 0 || buffer == 0 || address == 0 {
        return -19;
    }
    // SAFETY: the frame is borrowed for this callback; the destination is
    // the persistent buffer of `tail`.
    if unsafe { narf_dma_write(dev, buffer, 0, frame.as_ptr(), frame.len()) } != 0 {
        return -5;
    }
    let desc = tx_descriptor(address, frame.len());
    // SAFETY: `tail` is bounded by the ring length.
    if unsafe { narf_dma_write(dev, ring, (tail * DESC_LEN) as u64, desc.as_ptr(), DESC_LEN) } != 0
    {
        return -5;
    }
    llh::reg_tx_dma_desc_tail_ptr_set(&regs, next as u32, 0);
    state.tx_tail.store(next as u32, Ordering::Release);
    0
}

extern "C" fn net_tx(dev_token: u64, frame: *const u8, len: usize) -> i32 {
    if frame.is_null() {
        return -22;
    }
    let Some(state) = device_state(dev_token) else {
        return -19;
    };
    // SAFETY: the kernel net bridge lends exactly `len` readable bytes for
    // this synchronous callback.
    transmit_frame(state, unsafe { core::slice::from_raw_parts(frame, len) })
}

/// `aq_ring_rx_clean` for single-buffer frames (`hw_atl_b0_hw_ring_rx_receive`'s
/// DD / EOP / length), re-arming each slot (`aq_ring_rx_fill`) and moving
/// the tail behind it. Multi-descriptor frames are dropped.
fn rx_clean(state: &DeviceState, regs: &ModuleRegs) -> i32 {
    let dev = regs.dev;
    let ring = state.rx_ring.load(Ordering::Acquire);
    let ifindex = state.ifindex.load(Ordering::Acquire);
    if ring == 0 || ifindex == 0 {
        return -19;
    }
    // DMA initialises exactly the prefix handed to the stack.
    let mut frame = core::mem::MaybeUninit::<[u8; BUF_LEN]>::uninit();
    let frame_ptr = frame.as_mut_ptr().cast::<u8>();
    for _ in 0..RX_RING_LEN {
        let head = state.rx_head.load(Ordering::Relaxed) as usize % RX_RING_LEN;
        let mut wb = [0u8; 4];
        // SAFETY: dword 2 of the slot (status | pkt_len) is in the ring.
        if unsafe { narf_dma_read(dev, ring, (head * DESC_LEN + 8) as u64, wb.as_mut_ptr(), 4) }
            != 0
        {
            return -5;
        }
        let w = u32::from_le_bytes(wb);
        if w & RXD_WB_STAT_DD == 0 {
            break;
        }
        let len = (w >> 16) as usize;
        if w & RXD_WB_STAT_EOP != 0 && (14..=BUF_LEN).contains(&len) {
            let buffer = state.rx_bufs[head].load(Ordering::Relaxed);
            // SAFETY: `len` is bounded by the slot buffer.
            if unsafe { narf_dma_read(dev, buffer, 0, frame_ptr, len) } != 0 {
                return -5;
            }
            // SAFETY: `frame[..len]` is initialised and writable for this
            // synchronous delivery; `ifindex` belongs to `dev`.
            let _ = unsafe { narf_netif_rx(dev, ifindex, frame_ptr, len) };
        }
        let desc = rx_descriptor(state.rx_addrs[head].load(Ordering::Relaxed));
        // SAFETY: re-arm the consumed slot.
        if unsafe { narf_dma_write(dev, ring, (head * DESC_LEN) as u64, desc.as_ptr(), DESC_LEN) }
            != 0
        {
            return -5;
        }
        llh::reg_rx_dma_desc_tail_ptr_set(regs, head as u32, 0);
        state
            .rx_head
            .store(((head + 1) % RX_RING_LEN) as u32, Ordering::Release);
    }
    0
}

/// `aq_a2_fw_update_link_status` → the carrier.
fn link_update(state: &DeviceState, regs: &ModuleRegs) {
    let rate = (sh_out_read(regs, OUT_LINK_STATUS) >> 4) & 0xF;
    // AQ_A2_FW_LINK_RATE_10M (1) .. _10G (6); anything else is down.
    let up = (1..=6).contains(&rate);
    if state.link_up.swap(up, Ordering::AcqRel) != up {
        // SAFETY: the interface belongs to this device context.
        let _ = unsafe {
            narf_netif_set_link(
                regs.dev,
                state.ifindex.load(Ordering::Acquire),
                u32::from(up),
            )
        };
    }
}

/// The polling timer (`aq_nic_polling_timer_cb` → `aq_vec_poll`) plus the
/// service task's link refresh.
extern "C" fn datapath_poll(dev_token: u64) -> i32 {
    let Some(state) = device_state(dev_token) else {
        return -19;
    };
    if !state.ready.load(Ordering::Acquire) {
        return -19;
    }
    let regs = ModuleRegs {
        dev: dev_token,
        bar: state.bar.load(Ordering::Acquire),
    };
    if !tx_clean(state, &regs) {
        state.ready.store(false, Ordering::Release);
        return -6;
    }
    link_update(state, &regs);
    rx_clean(state, &regs)
}

// ── probe ───────────────────────────────────────────────────────────

/// `aq_pci_probe`'s BAR scan: the first of BARs 0..4 the kernel maps (a
/// MEM BAR with a base); one no longer than `ATL_REGS_SIZE` (24) is
/// `-EIO`, as is having none.
fn map_mmio(dev: u64) -> Result<u64, i32> {
    for bar in 0..4u8 {
        // SAFETY: BAR mapping on the call-gated context.
        let mapped = unsafe { narf_bar_map(dev, bar) };
        if mapped == 0 {
            continue;
        }
        let mut len = 0u64;
        // SAFETY: `len` is writable; `mapped` is this context's handle.
        if unsafe { narf_bar_len(dev, mapped, &mut len) } != 0 || len <= 24 {
            return Err(-5);
        }
        return Ok(mapped);
    }
    Err(-5)
}

/// The AQC113-family probe for device id `device`.
fn probe_atl2(dev_token: u64, device: u16) -> i32 {
    match probe_device(dev_token, link_speed_msk(device)) {
        Ok(()) => 0,
        Err(errno) => errno,
    }
}

/// C-ABI probe thunk for the `hw_atl` family: not in the module build.
extern "C" fn probe_atl(_dev_token: u64, _reserved: u64) -> i32 {
    log("aqc1xx(.ko): hw_atl (AQC100-112, D-series) bring-up is built-in only\n");
    -95
}

/// Per-device-id thunks carry the link-speed mask (the ABI passes no
/// device id to the probe).
macro_rules! atl2_probe {
    ($name:ident, $did:expr) => {
        extern "C" fn $name(dev_token: u64, _reserved: u64) -> i32 {
            probe_atl2(dev_token, $did)
        }
    };
}

/// `aq_pci_probe` + the first `aq_ndev_open` for one AQC113-family
/// function with the board's `link_speed_msk`.
fn probe_device(dev_token: u64, speed: u32) -> Result<(), i32> {
    let state = reserve_device(dev_token)?;
    // pci_enable_device: decode and mastering parked first.
    // SAFETY: C-ABI export on the token this probe was invoked with.
    if unsafe { narf_pci_prepare_probe(dev_token) } != 0 {
        return Err(-5);
    }
    let bar = map_mmio(dev_token)?;
    // SAFETY: the BAR is mapped; mastering stays off until the rings exist.
    if unsafe { narf_pci_enable(dev_token, PCI_CMD_MEM_SPACE) } != 0 {
        return Err(-5);
    }
    let regs = ModuleRegs {
        dev: dev_token,
        bar,
    };
    // aq_nic_ndev_register → aq_nic_hw_prepare: hw_soft_reset +
    // hw_prepare (hw_atl2_utils_initfw → aq_a2_fw_init).
    hw_atl2_utils_soft_reset(&regs)?;
    let filters = aq_a2_fw_init(&regs)?;
    // aq_a2_fw_get_mac_permanent (memory order of mac_address).
    let w0 = sh_in_get(&regs, IN_MAC).to_le_bytes();
    let w1 = sh_in_get(&regs, IN_MAC + 1).to_le_bytes();
    let mut mac = [w0[0], w0[1], w0[2], w0[3], w1[0], w1[1]];
    let valid = mac[0] & 1 == 0 && mac.iter().any(|&b| b != 0) && !(mac[0] | mac[1] | mac[2] == 0);
    if !valid {
        // "MAC is invalid, will use random." (eth_hw_addr_random)
        // SAFETY: pointer-free clock read.
        let t = unsafe { narf_monotonic_ns() }.to_le_bytes();
        mac = [(t[0] & 0xFE) | 0x02, t[1], t[2], t[3], t[4], t[5]];
    }
    // aq_ndev_open → aq_nic_init: hw_reset (MIF reboot + fw init again).
    hw_atl2_utils_soft_reset(&regs)?;
    let _ = filters;
    let filters = aq_a2_fw_init(&regs)?;
    hw_atl2_hw_init(&regs, &filters, mac, speed);
    state.bar.store(bar, Ordering::Release);
    init_rings(state, &regs)?;
    state.ready.store(true, Ordering::Release);

    let mut ifindex = 0u32;
    // SAFETY: `mac` / `ifindex` are live locals; `net_tx` stays mapped until
    // the context is torn down before the module text is unmapped.
    if unsafe {
        narf_netif_register_with_context(dev_token, mac.as_ptr(), net_tx as usize, &mut ifindex)
    } != 0
        || ifindex == 0
    {
        return Err(-5);
    }
    state.ifindex.store(ifindex, Ordering::Release);
    // SAFETY: `datapath_poll` is module text until teardown.
    if unsafe { narf_spawn_poller(dev_token, datapath_poll as usize, dev_token) } != 0 {
        return Err(-5);
    }
    log("aqc1xx(.ko): AQC113 copy-mode netif live\n");
    Ok(())
}

atl2_probe!(probe_aqc113dev, AQ_DEVICE_ID_AQC113DEV);
atl2_probe!(probe_aqc113, AQ_DEVICE_ID_AQC113);
atl2_probe!(probe_aqc113cs, AQ_DEVICE_ID_AQC113CS);
atl2_probe!(probe_aqc114cs, AQ_DEVICE_ID_AQC114CS);
atl2_probe!(probe_aqc113c, AQ_DEVICE_ID_AQC113C);
atl2_probe!(probe_aqc115c, AQ_DEVICE_ID_AQC115C);
atl2_probe!(probe_aqc113ca, AQ_DEVICE_ID_AQC113CA);
atl2_probe!(probe_aqc116c, AQ_DEVICE_ID_AQC116C);

/// Register every `aq_pci_tbl` id (in Linux order) with its probe.
pub fn register() {
    let ids: [(u16, &[u8], usize); 25] = [
        (AQ_DEVICE_ID_0001, b"aqc107", probe_atl as usize),
        (AQ_DEVICE_ID_D100, b"aqc100", probe_atl as usize),
        (AQ_DEVICE_ID_D107, b"aqc107", probe_atl as usize),
        (AQ_DEVICE_ID_D108, b"aqc108", probe_atl as usize),
        (AQ_DEVICE_ID_D109, b"aqc109", probe_atl as usize),
        (AQ_DEVICE_ID_AQC100, b"aqc100", probe_atl as usize),
        (AQ_DEVICE_ID_AQC107, b"aqc107", probe_atl as usize),
        (AQ_DEVICE_ID_AQC108, b"aqc108", probe_atl as usize),
        (AQ_DEVICE_ID_AQC109, b"aqc109", probe_atl as usize),
        (AQ_DEVICE_ID_AQC111, b"aqc111", probe_atl as usize),
        (AQ_DEVICE_ID_AQC112, b"aqc112", probe_atl as usize),
        (AQ_DEVICE_ID_AQC100S, b"aqc100", probe_atl as usize),
        (AQ_DEVICE_ID_AQC107S, b"aqc107", probe_atl as usize),
        (AQ_DEVICE_ID_AQC108S, b"aqc108", probe_atl as usize),
        (AQ_DEVICE_ID_AQC109S, b"aqc109", probe_atl as usize),
        (AQ_DEVICE_ID_AQC111S, b"aqc111", probe_atl as usize),
        (AQ_DEVICE_ID_AQC112S, b"aqc112", probe_atl as usize),
        (
            AQ_DEVICE_ID_AQC113DEV,
            b"aqc113dev",
            probe_aqc113dev as usize,
        ),
        (AQ_DEVICE_ID_AQC113CS, b"aqc113cs", probe_aqc113cs as usize),
        (AQ_DEVICE_ID_AQC114CS, b"aqc114cs", probe_aqc114cs as usize),
        (AQ_DEVICE_ID_AQC113, b"aqc113", probe_aqc113 as usize),
        (AQ_DEVICE_ID_AQC113C, b"aqc113c", probe_aqc113c as usize),
        (AQ_DEVICE_ID_AQC115C, b"aqc115c", probe_aqc115c as usize),
        (AQ_DEVICE_ID_AQC113CA, b"aqc113ca", probe_aqc113ca as usize),
        (AQ_DEVICE_ID_AQC116C, b"aqc116c", probe_aqc116c as usize),
    ];
    for (device, name, probe) in ids {
        // SAFETY: each name is a 'static byte string; each probe is an
        // `extern "C" fn(u64, u64) -> i32` in module text.
        unsafe {
            narf_register_pci_driver(
                name.as_ptr(),
                name.len(),
                PCI_VENDOR_ID_AQUANTIA,
                device,
                probe,
            );
        }
    }
}

/// The kernel stops callbacks before exit. A device whose rings may still
/// be in use keeps its DMA quarantined (`narf_dma_retain_on_teardown`
/// stays set unless the descriptor engines are off).
#[unsafe(no_mangle)]
pub extern "C" fn narf_module_exit() {
    for state in &DEVICES {
        state.ready.store(false, Ordering::Release);
        let dev = state.dev_token.load(Ordering::Acquire);
        let bar = state.bar.load(Ordering::Acquire);
        if dev == 0 || bar == 0 {
            continue;
        }
        let regs = ModuleRegs { dev, bar };
        // aq_vec_stop + hw_atl_b0_hw_stop's ring half.
        llh::tdm_tx_desc_en_set(&regs, 0, 0);
        llh::rdm_rx_desc_en_set(&regs, 0, 0);
        llh::tpb_tx_buff_en_set(&regs, 0);
        llh::rpb_rx_buff_en_set(&regs, 0);
        let tx_on = read_reg_bit(
            &regs,
            TDM_DESCDEN_ADR(0),
            TDM_DESCDEN_MSK,
            TDM_DESCDEN_SHIFT,
        );
        let rx_on = read_reg_bit(
            &regs,
            RDM_DESCDEN_ADR(0),
            RDM_DESCDEN_MSK,
            RDM_DESCDEN_SHIFT,
        );
        if tx_on == 0 && rx_on == 0 {
            // SAFETY: both descriptor engines report disabled.
            let _ = unsafe { narf_dma_retain_on_teardown(dev, 0) };
        }
    }
}
