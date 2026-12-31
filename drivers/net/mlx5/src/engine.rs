// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ConnectX-4/4 Lx/5/5 Ex/6/6 Dx physical-function engine over the KABI.
//!
//! The engine follows Linux `mlx5_core` + `mlx5e` bring-up for one Ethernet
//! port with one polled channel. Command-interface rules come from
//! `drivers/net/ethernet/mellanox/mlx5/core/cmd.c` (`mlx5_cmd_init`,
//! `cmd_work_handler`, `mlx5_copy_to_msg`/`mlx5_copy_from_msg`), the bring-up
//! order from `main.c` (`mlx5_function_enable`, `mlx5_function_open`,
//! `handle_hca_cap`, `set_hca_ctrl`, `mlx5_core_set_issi`), firmware pages
//! from `pagealloc.c` (`give_pages`, `reclaim_pages`, `req_pages_handler`),
//! events from `eq.c`, queues from `en_main.c` / `en_common.c` / `en/params.c`
//! and the datapath from `en_tx.c` / `en/txrx.h` (`mlx5e_notify_hw`) and
//! `wq.h` (`mlx5_cqwq_get_cqe`). It is written against
//! `crate::platform` only, so the built-in build can adopt it later.
//!
//! DMA contract: every buffer handed to the device (command queue page,
//! firmware pages, EQ/CQ/SQ/RQ rings, doorbell records, packet buffers) is
//! pinned for the controller's lifetime and on every failure exit. Only a
//! command mailbox whose command the device has handed back is freed.

pub mod ifc;

use crate::platform::{self, map_bar, mmio_len, scheduler, time::Deadline, BusDevice, Lock};
use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::mem::ManuallyDrop;
use core::sync::atomic::{fence, AtomicBool, AtomicU32, Ordering};
use ifc::{be16, be32, put_be32, put_be64};

macro_rules! log {
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        let _ = writeln!(crate::platform::console::Writer, $($arg)*);
    }};
}

// ── Bounds (lib/tout.c defaults and engine limits) ─────────────────────

/// `MLX5_TO_FW_PRE_INIT_TIMEOUT_MS`.
const PRE_INIT_TIMEOUT_MS: u64 = 120_000;
/// `MLX5_TO_FW_INIT_MS`.
const FW_INIT_TIMEOUT_MS: u64 = 2_000;
/// `MLX5_TO_CMD_MS`: one command.
const CMD_TIMEOUT_MS: u64 = 60_000;
/// Whole probe, including the firmware pre-init wait.
const BRINGUP_BUDGET_MS: u64 = 300_000;
/// Carrier is sampled at most once per second.
const LINK_POLL_MS: u64 = 1_000;
/// `MLX5_TO_RECLAIM_PAGES_MS` (lib/tout.c).
const RECLAIM_PAGES_TIMEOUT_MS: u64 = 5_000;
/// MANAGE_PAGES entries per command: 16 inline bytes plus eight 512-byte
/// mailbox blocks of `pas[]`.
pub const MAX_PAGES_PER_CMD: usize = 512;
/// Firmware pages are allocated in 256 KiB chunks.
const PAGE_CHUNK: usize = 64;
/// Refuse firmware page grants past 4 GiB.
const MAX_FW_PAGES: usize = 1 << 20;
/// `MAX_RECLAIM_NPAGES` (pagealloc.c).
const MAX_RECLAIM: i32 = 50_000;
/// 64 async entries plus `MLX5_NUM_SPARE_EQE` (0x80), rounded up.
const LOG_EQ_SIZE: u8 = 8;
const EQ_BUDGET: usize = 64;
pub const LOG_SQ_SIZE: u8 = 10;
pub const LOG_RQ_SIZE: u8 = 10;
pub const LOG_CQ_SIZE: u8 = 10;
const SQ_SIZE: usize = 1 << LOG_SQ_SIZE;
const RQ_SIZE: usize = 1 << LOG_RQ_SIZE;
const CQ_SIZE: usize = 1 << LOG_CQ_SIZE;
pub const RX_BUF_LEN: usize = 2048;
const TX_BUF_LEN: usize = 2048;
const MTU: u16 = 1500;
/// `MLX5E_SW2HW_MTU`: MTU + ETH_HLEN + VLAN_HLEN + ETH_FCS_LEN.
pub const HW_MTU: u16 = MTU + 14 + 4 + 4;
/// Largest frame accepted for transmit (no FCS).
pub const MAX_TX_FRAME: usize = MTU as usize + 14 + 4;
/// Worst-case inline header: two VLAN tags, 60-byte IPv4 header and a
/// 60-byte TCP header.
const MAX_INLINE: usize = 14 + 8 + 60 + 60;
/// Doorbell-record page layout.
const DB_TX_CQ: usize = 0;
const DB_RX_CQ: usize = 64;
const DB_SQ: usize = 128;
const DB_RQ: usize = 192;
/// Error lines printed per kind before going quiet.
const ERROR_REPORTS: u32 = 8;
/// `set_driver_version_in.driver_version` (Linux sends
/// "Linux,mlx5_core,<kernel version>").
const DRIVER_VERSION: &str = concat!("narf,mlx5,", env!("CARGO_PKG_VERSION"));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mlx5Error {
    BarMapFailed,
    BarTooSmall,
    BusMasterFailed,
    MmioFailed,
    FwInitTimeout,
    CmdIfRev(u32),
    CmdqLayout,
    DmaAlloc,
    DmaAlign,
    CmdTimeout,
    CmdDelivery(u8),
    CmdStatus {
        opcode: u16,
        status: u8,
        syndrome: u32,
    },
    Unsupported(&'static str),
    BadOutput,
    BadMac,
    PageLimit,
    ControllerFailed,
    NoDatapath,
    TxBusy,
    FrameTooLarge,
}

// ── Pinned DMA ─────────────────────────────────────────────────────────

/// A coherent buffer the device may address. No Drop: firmware can keep a
/// handed-out address after any command, including a timeout, and this
/// driver has no reset-and-drain proof. Only `free_completed` releases one.
struct Dma {
    buf: ManuallyDrop<platform::DmaBuffer>,
    len: usize,
}

impl Dma {
    fn alloc(device: &BusDevice, len: usize) -> Result<Self, Mlx5Error> {
        let buf = platform::alloc_dma(device, len).map_err(|()| Mlx5Error::DmaAlloc)?;
        let dma = Self {
            buf: ManuallyDrop::new(buf),
            len,
        };
        dma.zero(0, len);
        Ok(dma)
    }
    /// Allocate and require 4 KiB alignment (adapter page size).
    fn alloc_pages(device: &BusDevice, len: usize) -> Result<Self, Mlx5Error> {
        let dma = Self::alloc(device, len)?;
        if dma.bus() & 0xfff != 0 {
            // Never handed to the device.
            dma.free_completed();
            return Err(Mlx5Error::DmaAlign);
        }
        Ok(dma)
    }
    fn bus(&self) -> u64 {
        self.buf.dma_addr().raw()
    }
    fn bus_at(&self, off: usize) -> u64 {
        self.buf.dma_addr_at(off as u64).raw()
    }
    fn base(&self) -> usize {
        self.buf.cpu_ptr::<u8>() as usize
    }
    fn range(&self, off: usize, n: usize) -> *mut u8 {
        assert!(
            off <= self.len && n <= self.len - off,
            "DMA access out of bounds"
        );
        (self.base() + off) as *mut u8
    }
    fn write(&self, off: usize, data: &[u8]) {
        let dst = self.range(off, data.len());
        // SAFETY: bounds checked above; the buffer is live and pinned, and
        // the caller owns these bytes (not yet published to the device).
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len()) };
    }
    fn read(&self, off: usize, out: &mut [u8]) {
        let src = self.range(off, out.len());
        // SAFETY: bounds checked above; the device handed these bytes back
        // (ownership was checked and acquired by the caller).
        unsafe { core::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), out.len()) };
    }
    fn zero(&self, off: usize, n: usize) {
        let dst = self.range(off, n);
        // SAFETY: bounds checked above; live pinned buffer owned by the caller.
        unsafe { core::ptr::write_bytes(dst, 0, n) };
    }
    fn read_u8(&self, off: usize) -> u8 {
        let src = self.range(off, 1);
        // SAFETY: in-bounds byte that the device may update concurrently.
        unsafe { core::ptr::read_volatile(src) }
    }
    fn write_u8(&self, off: usize, value: u8) {
        let dst = self.range(off, 1);
        // SAFETY: in-bounds byte of a live pinned buffer.
        unsafe { core::ptr::write_volatile(dst, value) };
    }
    /// Store a big-endian doorbell-record word.
    fn write_be32(&self, off: usize, value: u32) {
        assert_eq!(off % 4, 0);
        let dst = self.range(off, 4).cast::<u32>();
        // SAFETY: aligned, in-bounds word of the pinned doorbell page.
        unsafe { core::ptr::write_volatile(dst, value.to_be()) };
    }
    fn free_completed(self) {
        ManuallyDrop::into_inner(self.buf).free_completed();
    }
}

// Try-only gates: never wait on one.
struct Busy<'a>(&'a AtomicBool);
impl<'a> Busy<'a> {
    fn enter(flag: &'a AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self(flag))
    }
}
impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

// ── State ──────────────────────────────────────────────────────────────

/// One command-queue entry with its own lock and token. Linux `cmd.c`
/// (`mlx5_cmd_init`, `cmd_work_handler`) gives regular commands entries
/// `0..max_reg_cmds` (`max_reg_cmds = (1 << log_sz) - 1`) and reserves the
/// last entry, under its own `pages_sem`, for MANAGE_PAGES, so firmware
/// can ask for pages while a regular command is still outstanding. This
/// engine issues one regular command at a time in entry 0.
struct CmdSlot {
    /// The pinned command-queue page both slots live in.
    page: Arc<Dma>,
    /// `idx << log_stride` (`get_inst`).
    offset: usize,
    /// `1 << idx` for the `cmd_dbell` register.
    doorbell: u32,
    token: u8,
}

#[derive(Default)]
struct Pages {
    /// Pins every firmware-page chunk for the controller's lifetime.
    _chunks: Vec<Dma>,
    free: Vec<u64>,
    given: BTreeSet<u64>,
    /// The function QUERY_PAGES named for the startup pages.
    function: u16,
}

struct EventQueue {
    buf: Dma,
    eqn: u8,
    cc: u32,
}

struct CompletionQueue {
    buf: Dma,
    cqn: u32,
    cc: u32,
    db: usize,
}

impl CompletionQueue {
    /// `mlx5_cqwq_get_cqe`: the entry at `cc` if software owns it.
    fn peek(&self, cc: u32) -> Option<[u8; ifc::CQE_SIZE]> {
        let off = (cc as usize & (CQ_SIZE - 1)) * ifc::CQE_SIZE;
        let owner = self.buf.read_u8(off + ifc::CQE_OP_OWN) & 1;
        if u32::from(owner) != (cc >> LOG_CQ_SIZE) & 1 {
            return None;
        }
        // dma_rmb(): read the entry only after its ownership.
        fence(Ordering::Acquire);
        let mut cqe = [0u8; ifc::CQE_SIZE];
        self.buf.read(off, &mut cqe);
        Some(cqe)
    }
}

/// TX queue health (`MLX5E_SQ_STATE_RECOVERING` and a stopped queue).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SqHealth {
    Ready,
    /// An error CQE was seen; recovery runs once every WQE has flushed.
    Recovering,
    /// Recovery failed with a firmware status: TX stays stopped while RX,
    /// events and carrier keep running (Linux leaves the txq disabled).
    Stopped,
}

#[derive(Clone, Copy, Default)]
struct WqeInfo {
    wqebbs: u8,
    frame: bool,
    bytes: u32,
}

struct Datapath {
    uar: u32,
    db: Dma,
    sq: Dma,
    sqn: u32,
    sq_pc: u16,
    sq_cc: u16,
    sq_health: SqHealth,
    wqe_info: Vec<WqeInfo>,
    tx_bufs: Dma,
    tx_cq: CompletionQueue,
    /// Pinned RQ ring (its WQEs are written once and reused in place).
    rq: Dma,
    rqn: u32,
    rq_pc: u16,
    rx_bufs: Dma,
    rx_cq: CompletionQueue,
    lkey: u32,
    inline_mode: u8,
}

impl Datapath {
    /// `mlx5e_post_nop`: pad to the ring edge so a WQE stays contiguous.
    fn post_nop(&mut self) {
        let pi = usize::from(self.sq_pc) & (SQ_SIZE - 1);
        let mut wqe = [0u8; ifc::WQEBB];
        put_be32(&mut wqe, 0, (u32::from(self.sq_pc) << 8) | ifc::OPCODE_NOP);
        put_be32(&mut wqe, 4, (self.sqn << 8) | 1);
        self.sq.write(pi * ifc::WQEBB, &wqe);
        self.wqe_info[pi] = WqeInfo {
            wqebbs: 1,
            frame: false,
            bytes: 0,
        };
        self.sq_pc = self.sq_pc.wrapping_add(1);
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct LinkState {
    pub up: bool,
    pub speed_mbps: Option<u32>,
}

/// Capabilities the engine depends on.
#[derive(Clone, Copy, Debug)]
struct Caps {
    wqe_inline_cap: u8,
}

pub struct Mlx5 {
    device: BusDevice,
    bar: platform::MmioRegion,
    bar_len: u64,
    /// Regular commands: entry 0.
    cmd: Lock<Option<CmdSlot>>,
    /// MANAGE_PAGES: the last entry. Never held while taking `cmd`.
    page_cmd: Lock<Option<CmdSlot>>,
    failed: AtomicBool,
    bringup_deadline: Lock<Option<Deadline>>,
    pages: Lock<Pages>,
    /// The command that undoes each step of the bring-up, last step last.
    undo: Lock<Vec<Vec<u8>>>,
    eq: Lock<Option<EventQueue>>,
    uar: AtomicU32,
    datapath: Lock<Option<Datapath>>,
    link: Lock<LinkState>,
    next_link_poll: Lock<Option<Deadline>>,
    mac: Lock<[u8; 6]>,
    tx_capacity: AtomicU32,
    drain_busy: AtomicBool,
    service_busy: AtomicBool,
    events_busy: AtomicBool,
    health_dumped: AtomicBool,
    tx_errors: AtomicU32,
    rx_errors: AtomicU32,
}

impl core::fmt::Debug for Mlx5 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Mlx5")
            .field("token", &self.device.token)
            .field("failed", &self.access_failed())
            .finish_non_exhaustive()
    }
}

/// Big-endian device register value from a 32-bit MMIO read.
fn from_be_reg(raw: u32) -> u32 {
    u32::from_be_bytes(raw.to_le_bytes())
}

/// 32-bit MMIO value that lands `value` big-endian on the bus.
fn to_be_reg(value: u32) -> u32 {
    u32::from_le_bytes(value.to_be_bytes())
}

/// Header bytes the WQE must carry inline for `mode` (`mlx5e_calc_min_inline`).
pub fn min_inline_len(frame: &[u8], mode: u8) -> usize {
    const ETH_HLEN: usize = 14;
    const MIN_L2: usize = ETH_HLEN + 4; // MLX5E_MIN_INLINE
    if mode == ifc::INLINE_NONE {
        return 0;
    }
    let mut net = ETH_HLEN;
    let mut ethertype = if frame.len() >= ETH_HLEN {
        be16(frame, 12)
    } else {
        0
    };
    let mut tagged = false;
    for _ in 0..2 {
        if (ethertype == 0x8100 || ethertype == 0x88a8) && frame.len() >= net + 4 {
            ethertype = be16(frame, net + 2);
            net += 4;
            tagged = true;
        }
    }
    let l2 = net.max(MIN_L2);
    // Transport offset (IPv4 without options limit, IPv6 without extension headers).
    let (l4, proto) = match ethertype {
        0x0800 if frame.len() >= net + 20 => {
            let ihl = usize::from(frame[net] & 0x0f) * 4;
            (Some(net + ihl.max(20)), frame[net + 9])
        }
        0x86dd if frame.len() >= net + 40 => (Some(net + 40), frame[net + 6]),
        _ => (None, 0),
    };
    let hlen = match mode {
        ifc::INLINE_IP => l4.unwrap_or(l2),
        ifc::INLINE_TCP_UDP => {
            let end = l4.map(|l4| match proto {
                6 if frame.len() >= l4 + 20 => l4 + usize::from(frame[l4 + 12] >> 4) * 4,
                17 => l4 + 8,
                _ => l4,
            });
            match end {
                Some(end) => end,
                None if !tagged => MIN_L2,
                None => net,
            }
        }
        _ => l2,
    };
    hlen.min(frame.len()).min(MAX_INLINE)
}

/// WQE size in 16-byte data segments for an `ihs`-byte inline header and
/// `rest` gathered bytes.
pub fn wqe_ds(ihs: usize, rest: usize) -> usize {
    let inline = if ihs > ifc::INLINE_HDR_START {
        (ihs - ifc::INLINE_HDR_START).div_ceil(ifc::WQE_DS)
    } else {
        0
    };
    2 + inline + usize::from(rest > 0)
}

/// Worst-case WQE basic blocks for an inline mode.
fn max_wqebbs(mode: u8) -> usize {
    let ihs = match mode {
        ifc::INLINE_NONE => 0,
        ifc::INLINE_L2 => 14 + 8,
        ifc::INLINE_IP => 14 + 8 + 60,
        _ => MAX_INLINE,
    };
    wqe_ds(ihs, 1).div_ceil(4)
}

impl Mlx5 {
    /// Bring the PF up and leave one Ethernet channel running.
    ///
    /// # Safety
    /// The caller owns the PCI function and all of its BAR/DMA grants for
    /// the controller's lifetime.
    pub unsafe fn bring_up(device: &BusDevice) -> Result<Arc<Self>, Mlx5Error> {
        // SAFETY: probe owns the device; BAR0 holds the init segment and UARs.
        let bar = unsafe { map_bar(device, 0) }.map_err(|()| Mlx5Error::BarMapFailed)?;
        let bar_len = mmio_len(&bar).unwrap_or(0);
        if bar_len < 0x2000 {
            return Err(Mlx5Error::BarTooSmall);
        }
        device.enable().map_err(|_| Mlx5Error::BusMasterFailed)?;
        let dev = Arc::new(Self {
            device: BusDevice {
                token: device.token,
                vendor: device.vendor,
                device: device.device,
                function: device.function,
            },
            bar,
            bar_len,
            cmd: Lock::new(None),
            page_cmd: Lock::new(None),
            failed: AtomicBool::new(false),
            bringup_deadline: Lock::new(Some(Deadline::after_ms(BRINGUP_BUDGET_MS))),
            pages: Lock::new(Pages::default()),
            undo: Lock::new(Vec::new()),
            eq: Lock::new(None),
            uar: AtomicU32::new(0),
            datapath: Lock::new(None),
            link: Lock::new(LinkState::default()),
            next_link_poll: Lock::new(None),
            mac: Lock::new([0; 6]),
            tx_capacity: AtomicU32::new(0),
            drain_busy: AtomicBool::new(false),
            service_busy: AtomicBool::new(false),
            events_busy: AtomicBool::new(false),
            health_dumped: AtomicBool::new(false),
            tx_errors: AtomicU32::new(0),
            rx_errors: AtomicU32::new(0),
        });
        let result = dev.run_bringup();
        *dev.bringup_deadline.lock() = None;
        match result {
            Ok(()) => Ok(dev),
            Err(error) => {
                // Everything handed to the device stays pinned (no Drop).
                dev.failed.store(true, Ordering::Release);
                Err(error)
            }
        }
    }

    pub fn mac(&self) -> [u8; 6] {
        *self.mac.lock()
    }

    pub fn link_state(&self) -> LinkState {
        *self.link.lock()
    }

    pub fn tx_capacity(&self) -> u32 {
        self.tx_capacity.load(Ordering::Acquire)
    }

    pub fn access_failed(&self) -> bool {
        self.bar.failed() || self.failed.load(Ordering::Acquire)
    }

    fn fail(&self, why: &str) {
        if !self.failed.swap(true, Ordering::AcqRel) {
            log!("mlx5: {why}; controller stopped");
        }
    }

    fn read_be(&self, off: u64) -> u32 {
        // SAFETY: `off` names a 32-bit register of the init segment in BAR0.
        from_be_reg(unsafe { self.bar.read32(off) })
    }

    fn write_be(&self, off: u64, value: u32) {
        // SAFETY: `off` names a 32-bit doorbell/init-segment register in BAR0.
        unsafe { self.bar.write32(off, to_be_reg(value)) };
    }

    fn uar_base(&self) -> u64 {
        u64::from(self.uar.load(Ordering::Acquire)) * 4096
    }

    /// Remember the command that takes the last step back.
    fn undo_with(&self, input: Vec<u8>) {
        self.undo.lock().push(input);
    }

    fn remaining_budget(&self, ms: u64) -> Deadline {
        let deadline = Deadline::after_ms(ms);
        let bringup_deadline = *self.bringup_deadline.lock();
        match bringup_deadline {
            Some(budget) => core::cmp::min(deadline, budget),
            None => deadline,
        }
    }

    // ── Bring-up ─────────────────────────────────────────────────────

    fn run_bringup(&self) -> Result<(), Mlx5Error> {
        // mlx5_function_enable
        self.wait_fw_init(PRE_INIT_TIMEOUT_MS, "pre-initializing")?;
        self.cmd_init()?;
        self.wait_fw_init(FW_INIT_TIMEOUT_MS, "initializing")?;
        self.required("ENABLE_HCA", &ifc::enable_hca(), 0x10)?;
        self.set_issi()?;
        self.satisfy_startup_pages(ifc::PAGES_BOOT)?;
        // mlx5_function_open
        let (reg, outlen) =
            ifc::access_reg(ifc::REG_HOST_ENDIANNESS, true, &ifc::host_endianness_reg());
        self.required("ACCESS_REG(HOST_ENDIANNESS)", &reg, outlen)?;
        let driver_version = self.set_hca_cap()?;
        self.satisfy_startup_pages(ifc::PAGES_INIT)?;
        self.required("INIT_HCA", &ifc::init_hca(), 0x10)?;
        self.undo_with(ifc::teardown_hca());
        if driver_version {
            self.set_driver_version()?;
        }
        let caps = self.query_hca_caps()?;
        // mlx5e_build_nic_netdev / mlx5_query_min_inline
        let (query, outlen) = ifc::query_nic_vport_context();
        let vport = self.required("QUERY_NIC_VPORT_CONTEXT", &query, outlen)?;
        let mac = ifc::vport_permanent_mac(&vport);
        if mac == [0; 6] || mac[0] & 1 != 0 {
            return Err(Mlx5Error::BadMac);
        }
        *self.mac.lock() = mac;
        let inline_mode = match caps.wqe_inline_cap {
            ifc::CAP_INLINE_VPORT_CONTEXT => match ifc::vport_min_inline(&vport) {
                mode @ ifc::INLINE_NONE..=ifc::INLINE_TCP_UDP => mode,
                _ => ifc::INLINE_L2,
            },
            ifc::CAP_INLINE_NOT_REQUIRED => ifc::INLINE_NONE,
            _ => ifc::INLINE_L2,
        };
        // mlx5_load: UAR and the async EQ.
        let uar =
            ifc::out_object(&self.required("ALLOC_UAR", &ifc::alloc(ifc::OP_ALLOC_UAR), 0x10)?);
        self.undo_with(ifc::destroy(ifc::OP_DEALLOC_UAR, uar));
        if (u64::from(uar) + 1) * 4096 > self.bar_len {
            return Err(Mlx5Error::BarTooSmall);
        }
        self.uar.store(uar, Ordering::Release);
        self.create_eq(uar)?;
        // mlx5e_create_mdev_resources
        let pd =
            ifc::out_object(&self.required("ALLOC_PD", &ifc::alloc(ifc::OP_ALLOC_PD), 0x10)?);
        self.undo_with(ifc::destroy(ifc::OP_DEALLOC_PD, pd));
        let td = ifc::out_object(&self.required(
            "ALLOC_TRANSPORT_DOMAIN",
            &ifc::alloc(ifc::OP_ALLOC_TRANSPORT_DOMAIN),
            0x10,
        )?);
        self.undo_with(ifc::destroy(ifc::OP_DEALLOC_TRANSPORT_DOMAIN, td));
        let mkey_in = ifc::create_mkey_pa(pd);
        let lkey = ifc::mkey_from(&mkey_in, &self.required("CREATE_MKEY", &mkey_in, 0x10)?);
        // mlx5_mkey_to_idx
        self.undo_with(ifc::destroy(ifc::OP_DESTROY_MKEY, lkey >> 8));
        let tisn = ifc::out_object(&self.required("CREATE_TIS", &ifc::create_tis(td), 0x10)?);
        self.undo_with(ifc::destroy(ifc::OP_DESTROY_TIS, tisn));
        // mlx5e_nic_enable: the port is marked administratively down
        // (mlx5e_modify_admin_state, result ignored) before its MTU is set.
        let (reg, outlen) = ifc::access_reg(ifc::REG_PAOS, true, &ifc::paos_reg(ifc::PORT_DOWN));
        self.optional("ACCESS_REG(PAOS down)", &reg, outlen)?;
        // mlx5e_set_mtu: PMTU is required, the vport MTU is best effort.
        let (reg, outlen) = ifc::access_reg(ifc::REG_PMTU, true, &ifc::pmtu_reg(HW_MTU));
        self.required("ACCESS_REG(PMTU)", &reg, outlen)?;
        self.optional(
            "MODIFY_NIC_VPORT_CONTEXT(mtu)",
            &ifc::modify_vport_mtu(HW_MTU),
            0x10,
        )?;
        self.create_channel(uar, pd, tisn, lkey, inline_mode, caps)?;
        self.create_steering(mac, td)?;
        // mlx5e_vport_context_update: own unicast address and allmulti.
        self.optional(
            "MODIFY_NIC_VPORT_CONTEXT(uc list)",
            &ifc::modify_vport_uc_list(mac),
            0x10,
        )?;
        self.optional(
            "MODIFY_NIC_VPORT_CONTEXT(promisc)",
            &ifc::modify_vport_promisc(true),
            0x10,
        )?;
        // mlx5e_open: administrative up, result ignored as in Linux.
        let (reg, outlen) = ifc::access_reg(ifc::REG_PAOS, true, &ifc::paos_reg(ifc::PORT_UP));
        self.optional("ACCESS_REG(PAOS up)", &reg, outlen)?;
        let max = max_wqebbs(inline_mode);
        let capacity = SQ_SIZE / (2 * max - 1) - 1;
        self.tx_capacity.store(capacity as u32, Ordering::Release);
        match self.refresh_link() {
            Ok(()) | Err(Mlx5Error::CmdStatus { .. }) => {}
            Err(error) => return Err(error),
        }
        *self.next_link_poll.lock() = Some(Deadline::after_ms(LINK_POLL_MS));
        let fw = self.read_be(ifc::ISEG_FW_REV);
        let sub = self.read_be(ifc::ISEG_CMDIF_REV_FW_SUB) & 0xffff;
        log!(
            "mlx5: {:02x?} firmware {}.{}.{:04} uar {uar} sqn {:#x} inline mode {inline_mode}",
            mac,
            fw & 0xffff,
            fw >> 16,
            sub,
            self.datapath.lock().as_ref().map_or(0, |dp| dp.sqn),
        );
        Ok(())
    }

    // ── System sleep ─────────────────────────────────────────────────

    /// `mlx5_suspend` → `mlx5_unload_one`: close the port, destroy what the
    /// bring-up made, tear the HCA down, take the firmware's pages back and
    /// disable the function. The caller keeps every other path out. A
    /// firmware that does not follow leaves the controller failed, with its
    /// memory pinned.
    pub fn suspend(&self) -> Result<(), Mlx5Error> {
        let result = self.unload();
        if let Err(error) = result {
            self.report_failure("suspend", error);
            self.fail("the HCA did not shut down");
        }
        *self.link.lock() = LinkState::default();
        result
    }

    fn unload(&self) -> Result<(), Mlx5Error> {
        if self.access_failed() {
            return Err(Mlx5Error::ControllerFailed);
        }
        // mlx5e_nic_disable: mlx5e_close.
        let (reg, outlen) = ifc::access_reg(ifc::REG_PAOS, true, &ifc::paos_reg(ifc::PORT_DOWN));
        self.optional("ACCESS_REG(PAOS down)", &reg, outlen)?;
        let datapath = self.datapath.lock().take();
        let mut eq = None;
        loop {
            let Some(input) = self.undo.lock().pop() else {
                break;
            };
            let opcode = ifc::opcode_of(&input);
            if opcode == ifc::OP_DESTROY_EQ {
                // mlx5_pagealloc_stop: no more events from here.
                eq = self.eq.lock().take();
            }
            if opcode == ifc::OP_TEARDOWN_HCA {
                // Without it the device may still use its memory.
                self.required("TEARDOWN_HCA", &input, 0x10)?;
            } else {
                self.optional("a destroy command", &input, 0x10)?;
            }
        }
        // mlx5_function_disable.
        self.reclaim_startup_pages()?;
        self.required("DISABLE_HCA", &ifc::disable_hca(), 0x10)?;
        // The device holds no address any more (mlx5_cmd_disable).
        let command_page = self.cmd.lock().take().map(|slot| slot.page);
        drop(self.page_cmd.lock().take());
        if let Some(page) = command_page.and_then(|page| Arc::try_unwrap(page).ok()) {
            page.free_completed();
        }
        if let Some(eq) = eq {
            eq.buf.free_completed();
        }
        if let Some(dp) = datapath {
            for dma in [
                dp.db,
                dp.sq,
                dp.tx_bufs,
                dp.tx_cq.buf,
                dp.rq,
                dp.rx_bufs,
                dp.rx_cq.buf,
            ] {
                dma.free_completed();
            }
        }
        Ok(())
    }

    /// `mlx5_reclaim_startup_pages`: ask until the firmware holds none. It
    /// has the time limit again after each answer with a page. A page that it
    /// keeps stays pinned and is never handed out again.
    fn reclaim_startup_pages(&self) -> Result<(), Mlx5Error> {
        let mut deadline = Deadline::after_ms(RECLAIM_PAGES_TIMEOUT_MS);
        loop {
            let (function, held) = {
                let pages = self.pages.lock();
                (pages.function, pages.given.len())
            };
            if held == 0 {
                return Ok(());
            }
            self.reclaim_pages(function, held.min(MAX_PAGES_PER_CMD))?;
            if self.firmware_pages() < held {
                deadline = Deadline::after_ms(RECLAIM_PAGES_TIMEOUT_MS);
            } else if deadline.expired() {
                log!("mlx5: firmware did not return {held} pages");
                self.pages.lock().given.clear();
                return Ok(());
            }
        }
    }

    /// `mlx5_resume` → `mlx5_load_one`: the whole bring-up again.
    pub fn resume(&self) -> Result<(), Mlx5Error> {
        if self.access_failed() {
            return Err(Mlx5Error::ControllerFailed);
        }
        *self.bringup_deadline.lock() = Some(Deadline::after_ms(BRINGUP_BUDGET_MS));
        let result = self.run_bringup();
        *self.bringup_deadline.lock() = None;
        if result.is_err() {
            self.fail("resume failed");
        }
        result
    }

    /// `wait_fw_init`: poll `initializing` bit 31 within `ms` and the budget.
    fn wait_fw_init(&self, ms: u64, state: &str) -> Result<(), Mlx5Error> {
        let deadline = self.remaining_budget(ms);
        let ready = scheduler::responsive_spin_until(
            || self.bar.failed() || self.read_be(ifc::ISEG_INITIALIZING) >> 31 == 0,
            deadline,
        );
        if self.bar.failed() {
            return Err(Mlx5Error::MmioFailed);
        }
        if !ready {
            log!("mlx5: firmware stuck {state}");
            return Err(Mlx5Error::FwInitTimeout);
        }
        Ok(())
    }

    /// `mlx5_cmd_init` + `mlx5_cmd_enable`: entry 0 for regular commands
    /// and the last entry for MANAGE_PAGES, both polled.
    fn cmd_init(&self) -> Result<(), Mlx5Error> {
        let rev = self.read_be(ifc::ISEG_CMDIF_REV_FW_SUB) >> 16;
        if rev != ifc::CMD_IF_REV {
            log!(
                "mlx5: command interface revision {rev}, expected {}",
                ifc::CMD_IF_REV
            );
            return Err(Mlx5Error::CmdIfRev(rev));
        }
        let layout = self.read_be(ifc::ISEG_CMDQ_ADDR_L_SZ) & 0xff;
        let log_sz = (layout >> 4) & 0xf;
        let log_stride = layout & 0xf;
        // Linux refuses more than MLX5_MAX_COMMANDS entries and a queue
        // larger than one adapter page, so every entry, the page slot
        // included, lies inside the 4 KiB page allocated below. A one-entry
        // queue leaves no page slot (max_reg_cmds would be 0), and an entry
        // is 64 bytes (`struct mlx5_cmd_layout`).
        if log_sz == 0
            || 1u32 << log_sz > ifc::MAX_COMMANDS
            || log_sz + log_stride > 12
            || log_stride < 6
        {
            log!("mlx5: unsupported command queue layout {layout:#x}");
            return Err(Mlx5Error::CmdqLayout);
        }
        let page = Dma::alloc_pages(&self.device, 4096)?;
        let bus = page.bus();
        // Writing the low address with bits 9:8 clear selects
        // MLX5_NIC_IFC_FULL (driver-owned NIC interface).
        self.write_be(ifc::ISEG_CMDQ_ADDR_H, (bus >> 32) as u32);
        self.write_be(ifc::ISEG_CMDQ_ADDR_L_SZ, bus as u32);
        fence(Ordering::SeqCst);
        if self.bar.failed() {
            // The page may have reached the device; it stays pinned
            // (`Dma` has no Drop, so leaving scope does not free it).
            return Err(Mlx5Error::MmioFailed);
        }
        let page = Arc::new(page);
        let page_idx = (1usize << log_sz) - 1;
        *self.cmd.lock() = Some(CmdSlot {
            page: Arc::clone(&page),
            offset: 0,
            doorbell: 1,
            token: 0,
        });
        *self.page_cmd.lock() = Some(CmdSlot {
            page,
            offset: page_idx << log_stride,
            doorbell: 1 << page_idx,
            token: 0,
        });
        Ok(())
    }

    /// Execute one command (`cmd_exec` → `cmd_work_handler` in polling
    /// mode). MANAGE_PAGES always uses the page slot (`pages_queue =
    /// is_manage_pages(in)` in `cmd.c`); everything else uses entry 0.
    fn exec(&self, input: &[u8], outlen: usize) -> Result<Vec<u8>, Mlx5Error> {
        if ifc::opcode_of(input) == ifc::OP_MANAGE_PAGES {
            self.exec_slot(&self.page_cmd, input, outlen, false)
        } else {
            self.exec_slot(&self.cmd, input, outlen, true)
        }
    }

    /// Run `input` in one command slot and wait for it. While a regular
    /// command waits (`serve_pages`), the EQ is polled and PAGE_REQUEST is
    /// answered through the page slot: firmware may hold a command until it
    /// has the pages it asked for. The page slot's own wait never polls the
    /// EQ, so page handling is not re-entered.
    fn exec_slot(
        &self,
        slot: &Lock<Option<CmdSlot>>,
        input: &[u8],
        outlen: usize,
        serve_pages: bool,
    ) -> Result<Vec<u8>, Mlx5Error> {
        if self.access_failed() {
            return Err(Mlx5Error::ControllerFailed);
        }
        let opcode = ifc::opcode_of(input);
        let nin = ifc::blocks_for(input.len());
        let nout = ifc::blocks_for(outlen);
        // Allocate outside the command lock.
        let mbox = if nin + nout > 0 {
            Some(Dma::alloc_pages(
                &self.device,
                (nin + nout) * ifc::BLOCK_STRIDE,
            )?)
        } else {
            None
        };
        let mut guard = slot.lock();
        let Some(cmd) = guard.as_mut() else {
            // Not yet handed to the device.
            if let Some(mbox) = mbox {
                mbox.free_completed();
            }
            return Err(Mlx5Error::ControllerFailed);
        };
        cmd.token = cmd.token.wrapping_add(1);
        if cmd.token == 0 {
            cmd.token = 1;
        }
        let token = cmd.token;
        if let Some(mbox) = &mbox {
            // mlx5_copy_to_msg / alloc_cmd_box chains.
            for i in 0..nin + nout {
                let block = i * ifc::BLOCK_STRIDE;
                let (index, last) = if i < nin {
                    (i, i + 1 == nin)
                } else {
                    (i - nin, i + 1 == nin + nout)
                };
                if i < nin {
                    let start = ifc::INLINE_DATA + i * ifc::BLOCK_DATA;
                    let end = (start + ifc::BLOCK_DATA).min(input.len());
                    mbox.write(block, &input[start..end]);
                }
                let mut tail = [0u8; 16];
                let next = if last {
                    0
                } else {
                    mbox.bus_at(block + ifc::BLOCK_STRIDE)
                };
                put_be64(&mut tail, 0, next);
                put_be32(&mut tail, 8, index as u32);
                tail[ifc::BLOCK_TOKEN - ifc::BLOCK_NEXT] = token;
                mbox.write(block + ifc::BLOCK_NEXT, &tail);
            }
        }
        let mut lay = [0u8; ifc::LAY_LEN];
        lay[ifc::LAY_TYPE] = ifc::CMD_XPORT_PCI;
        put_be32(&mut lay, ifc::LAY_INLEN, input.len() as u32);
        let inline = input.len().min(ifc::INLINE_DATA);
        lay[ifc::LAY_IN..ifc::LAY_IN + inline].copy_from_slice(&input[..inline]);
        if let Some(mbox) = &mbox {
            if nin > 0 {
                put_be64(&mut lay, ifc::LAY_IN_PTR, mbox.bus());
            }
            if nout > 0 {
                put_be64(
                    &mut lay,
                    ifc::LAY_OUT_PTR,
                    mbox.bus_at(nin * ifc::BLOCK_STRIDE),
                );
            }
        }
        put_be32(&mut lay, ifc::LAY_OUTLEN, outlen as u32);
        lay[ifc::LAY_TOKEN] = token;
        let entry: &Dma = &cmd.page;
        let base = cmd.offset;
        entry.write(base, &lay[..ifc::LAY_STATUS_OWN]);
        fence(Ordering::Release);
        // CMD_OWNER_HW last, then wmb() before the doorbell.
        entry.write_u8(base + ifc::LAY_STATUS_OWN, 1);
        fence(Ordering::SeqCst);
        self.write_be(ifc::ISEG_CMD_DBELL, cmd.doorbell);
        let deadline = self.remaining_budget(CMD_TIMEOUT_MS);
        let owned = || entry.read_u8(base + ifc::LAY_STATUS_OWN) & 1 != 0;
        let done = scheduler::responsive_spin_until(
            || {
                if self.bar.failed() || !owned() {
                    return true;
                }
                if serve_pages {
                    self.poll_page_events();
                }
                self.bar.failed() || !owned()
            },
            deadline,
        );
        if !done || owned() {
            // The device still owns the entry and its mailboxes: pin them
            // forever (`Dma` has no Drop, so not calling `free_completed`
            // leaves them allocated) and never issue another command.
            drop(guard);
            self.failed.store(true, Ordering::Release);
            log!("mlx5: command {opcode:#x} timed out; controller abandoned");
            return Err(Mlx5Error::CmdTimeout);
        }
        fence(Ordering::Acquire);
        let delivery = entry.read_u8(base + ifc::LAY_STATUS_OWN) >> 1;
        let mut out = vec![0u8; outlen];
        if delivery == 0 {
            let inline = outlen.min(ifc::INLINE_DATA);
            entry.read(base + ifc::LAY_OUT, &mut out[..inline]);
            if let Some(mbox) = &mbox {
                for j in 0..nout {
                    let start = ifc::INLINE_DATA + j * ifc::BLOCK_DATA;
                    let end = (start + ifc::BLOCK_DATA).min(outlen);
                    mbox.read((nin + j) * ifc::BLOCK_STRIDE, &mut out[start..end]);
                }
            }
        }
        // The device handed the entry back: its mailboxes are free.
        if let Some(mbox) = mbox {
            mbox.free_completed();
        }
        drop(guard);
        if delivery != 0 {
            return Err(Mlx5Error::CmdDelivery(delivery));
        }
        let (status, syndrome) = ifc::out_status(&out);
        if status != 0 {
            return Err(Mlx5Error::CmdStatus {
                opcode,
                status,
                syndrome,
            });
        }
        Ok(out)
    }

    /// A command bring-up cannot continue without.
    fn required(&self, what: &str, input: &[u8], outlen: usize) -> Result<Vec<u8>, Mlx5Error> {
        self.exec(input, outlen).map_err(|error| {
            self.report_failure(what, error);
            error
        })
    }

    /// A best-effort command: a firmware status is logged and tolerated.
    fn optional(
        &self,
        what: &str,
        input: &[u8],
        outlen: usize,
    ) -> Result<Option<Vec<u8>>, Mlx5Error> {
        match self.exec(input, outlen) {
            Ok(out) => Ok(Some(out)),
            Err(Mlx5Error::CmdStatus {
                status, syndrome, ..
            }) => {
                log!("mlx5: {what} not applied (status {status:#x} syndrome {syndrome:#x})");
                Ok(None)
            }
            Err(error) => {
                self.report_failure(what, error);
                Err(error)
            }
        }
    }

    /// `mlx5_cmd_check` + the health buffer (bounded, only if nonzero).
    fn report_failure(&self, what: &str, error: Mlx5Error) {
        log!("mlx5: {what} failed: {error:?}");
        if matches!(
            error,
            Mlx5Error::CmdStatus { .. } | Mlx5Error::CmdDelivery(_) | Mlx5Error::CmdTimeout
        ) {
            self.dump_health();
        }
    }

    fn dump_health(&self) {
        if self.health_dumped.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut words = [0u32; ifc::HEALTH_DWORDS as usize];
        for (i, word) in words.iter_mut().enumerate() {
            *word = self.read_be(ifc::ISEG_HEALTH + 4 * i as u64);
        }
        if words.iter().all(|&w| w == 0) || self.bar.failed() {
            return;
        }
        // health_buffer.synd is byte 0x3d.
        let synd = (words[15] >> 16) & 0xff;
        log!("mlx5: health synd {synd:#x} buffer {words:08x?}");
    }

    /// `mlx5_core_set_issi`. The SQ/RQ/TIR objects this engine creates need
    /// ISSI 1, so ISSI-0-only firmware is refused.
    fn set_issi(&self) -> Result<(), Mlx5Error> {
        let (query, outlen) = ifc::query_issi();
        let supported = match self.exec(&query, outlen) {
            Ok(out) => ifc::supported_issi(&out),
            Err(Mlx5Error::CmdStatus { .. }) => 0,
            Err(error) => {
                self.report_failure("QUERY_ISSI", error);
                return Err(error);
            }
        };
        if supported & (1 << 1) == 0 {
            log!("mlx5: firmware supports ISSI {supported:#x}; ISSI 1 required");
            return Err(Mlx5Error::Unsupported("ISSI 1"));
        }
        self.required("SET_ISSI", &ifc::set_issi(1), 0x10)?;
        Ok(())
    }

    /// `mlx5_satisfy_startup_pages`.
    fn satisfy_startup_pages(&self, op_mod: u16) -> Result<(), Mlx5Error> {
        let out = self.required("QUERY_PAGES", &ifc::query_pages(op_mod), 0x10)?;
        let (function, npages) = ifc::query_pages_out(&out);
        if npages < 0 {
            return Err(Mlx5Error::BadOutput);
        }
        self.pages.lock().function = function;
        self.give_pages(function, npages as usize, false)
    }

    /// Take `n` pinned 4 KiB pages from the pool, allocating chunks as needed.
    fn take_free_pages(&self, n: usize) -> Result<Vec<u64>, Mlx5Error> {
        loop {
            {
                let mut pages = self.pages.lock();
                if pages.given.len() + n > MAX_FW_PAGES {
                    return Err(Mlx5Error::PageLimit);
                }
                if pages.free.len() >= n {
                    let at = pages.free.len() - n;
                    return Ok(pages.free.split_off(at));
                }
            }
            // Allocate outside the pool lock.
            let chunk = Dma::alloc_pages(&self.device, PAGE_CHUNK * 4096)?;
            let base = chunk.bus();
            let mut pages = self.pages.lock();
            pages
                .free
                .extend((0..PAGE_CHUNK).map(|i| base + (i as u64) * 4096));
            pages._chunks.push(chunk);
        }
    }

    /// `give_pages`, batched by mailbox capacity. `event` marks a firmware
    /// PAGE_REQUEST (at runtime or during a waiting bring-up command), whose
    /// firmware failures are ignored as in Linux.
    fn give_pages(&self, function: u16, n: usize, event: bool) -> Result<(), Mlx5Error> {
        let mut remaining = n;
        while remaining > 0 {
            let batch = remaining.min(MAX_PAGES_PER_CMD);
            let pas = match self.take_free_pages(batch) {
                Ok(pas) => pas,
                Err(error) if event => {
                    log!("mlx5: cannot give {remaining} firmware pages: {error:?}");
                    // page_notify_fail
                    let input = ifc::manage_pages(ifc::PAGES_CANT_GIVE, function, 0, &[]);
                    return match self.exec(&input, 0x10) {
                        Ok(_) | Err(Mlx5Error::CmdStatus { .. }) => Ok(()),
                        Err(error) => Err(error),
                    };
                }
                Err(error) => return Err(error),
            };
            let input = ifc::manage_pages(ifc::PAGES_GIVE, function, batch as u32, &pas);
            match self.exec(&input, 0x10) {
                Ok(_) => {
                    let mut pages = self.pages.lock();
                    pages.given.extend(pas.iter().copied());
                }
                Err(error @ Mlx5Error::CmdStatus { .. }) => {
                    // Firmware refused them; they never left the pool.
                    self.pages.lock().free.extend_from_slice(&pas);
                    if event {
                        log!("mlx5: firmware refused {batch} pages: {error:?}");
                        return Ok(());
                    }
                    self.report_failure("MANAGE_PAGES(give)", error);
                    return Err(error);
                }
                Err(error) => {
                    // Unknown ownership: the pages stay pinned outside the pool.
                    self.report_failure("MANAGE_PAGES(give)", error);
                    return Err(error);
                }
            }
            remaining -= batch;
        }
        Ok(())
    }

    /// `reclaim_pages` for a firmware request; returned pages go back to
    /// the pinned pool.
    fn reclaim_pages(&self, function: u16, n: usize) -> Result<(), Mlx5Error> {
        let mut remaining = n;
        while remaining > 0 {
            let batch = remaining.min(MAX_PAGES_PER_CMD);
            let input = ifc::manage_pages(ifc::PAGES_TAKE, function, batch as u32, &[]);
            let out = match self.exec(&input, 0x10 + batch * 8) {
                Ok(out) => out,
                Err(error @ Mlx5Error::CmdStatus { .. }) => {
                    log!("mlx5: firmware refused page reclaim: {error:?}");
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
            let claimed = ifc::manage_pages_out_count(&out) as usize;
            if claimed > batch {
                log!("mlx5: firmware returned {claimed} pages, asked {batch}");
                return Err(Mlx5Error::BadOutput);
            }
            let mut pages = self.pages.lock();
            for i in 0..claimed {
                // Already masked to the 4 KiB page (MLX5_U64_4K_PAGE_MASK).
                let page = ifc::manage_pages_out_page(&out, i);
                if pages.given.remove(&page) {
                    pages.free.push(page);
                } else {
                    log!("mlx5: firmware returned unknown page {page:#x}");
                }
            }
            drop(pages);
            if claimed == 0 {
                break;
            }
            remaining -= claimed;
        }
        Ok(())
    }

    /// Pages firmware currently holds (diagnostics and tests).
    pub fn firmware_pages(&self) -> usize {
        self.pages.lock().given.len()
    }

    /// `set_hca_cap` → `handle_hca_cap` for the general capability.
    /// Returns the current capability's `driver_version` bit, which Linux
    /// reads from the same cached copy in `mlx5_set_driver_version`.
    fn set_hca_cap(&self) -> Result<bool, Mlx5Error> {
        let (query, outlen) = ifc::query_hca_cap(ifc::CAP_GENERAL, ifc::CAP_GET_CUR);
        let cur = self.required("QUERY_HCA_CAP(general cur)", &query, outlen)?;
        let (query, outlen) = ifc::query_hca_cap(ifc::CAP_GENERAL, ifc::CAP_GET_MAX);
        let max = self.required("QUERY_HCA_CAP(general max)", &query, outlen)?;
        let cap = ifc::handled_hca_cap(&cur[ifc::CAP_OFFSET..], &max[ifc::CAP_OFFSET..]);
        self.required("SET_HCA_CAP", &ifc::set_hca_cap(&cap), 0x10)?;
        Ok(ifc::get(&cur[ifc::CAP_OFFSET..], 0, ifc::hca::DRIVER_VERSION) != 0)
    }

    /// `mlx5_set_driver_version`, sent only when the capability advertises
    /// it. Linux ignores the result; a timeout is still terminal here.
    fn set_driver_version(&self) -> Result<(), Mlx5Error> {
        match self.exec(&ifc::set_driver_version(DRIVER_VERSION), 0x10) {
            Ok(_) => Ok(()),
            Err(error @ Mlx5Error::CmdTimeout) => {
                self.report_failure("SET_DRIVER_VERSION", error);
                Err(error)
            }
            Err(error) => {
                log!("mlx5: SET_DRIVER_VERSION not applied: {error:?}");
                Ok(())
            }
        }
    }

    /// `mlx5_query_hca_caps` for the capabilities this engine uses.
    fn query_hca_caps(&self) -> Result<Caps, Mlx5Error> {
        let (query, outlen) = ifc::query_hca_cap(ifc::CAP_GENERAL, ifc::CAP_GET_CUR);
        let cur = self.required("QUERY_HCA_CAP(general cur)", &query, outlen)?;
        let (query, outlen) = ifc::query_hca_cap(ifc::CAP_GENERAL, ifc::CAP_GET_MAX);
        self.required("QUERY_HCA_CAP(general max)", &query, outlen)?;
        let gen = &cur[ifc::CAP_OFFSET..];
        if ifc::get(gen, 0, ifc::hca::PORT_TYPE) != ifc::PORT_TYPE_ETH {
            return Err(Mlx5Error::Unsupported("non-Ethernet port"));
        }
        if ifc::get(gen, 0, ifc::hca::NIC_FLOW_TABLE) == 0 {
            return Err(Mlx5Error::Unsupported("NIC flow table"));
        }
        if ifc::get(gen, 0, ifc::hca::ETH_NET_OFFLOADS) == 0 {
            return Err(Mlx5Error::Unsupported("Ethernet offload caps"));
        }
        if ifc::get(gen, 0, ifc::hca::LOG_MAX_WQ_SZ) < u64::from(LOG_SQ_SIZE.max(LOG_RQ_SIZE))
            || ifc::get(gen, 0, ifc::hca::LOG_MAX_CQ_SZ) < u64::from(LOG_CQ_SIZE)
            || ifc::get(gen, 0, ifc::hca::LOG_MAX_EQ_SZ) < u64::from(LOG_EQ_SIZE)
        {
            return Err(Mlx5Error::Unsupported("queue sizes"));
        }
        let (query, outlen) = ifc::query_hca_cap(ifc::CAP_ETHERNET_OFFLOADS, ifc::CAP_GET_CUR);
        let eth = self.required("QUERY_HCA_CAP(eth cur)", &query, outlen)?;
        let (query, outlen) = ifc::query_hca_cap(ifc::CAP_ETHERNET_OFFLOADS, ifc::CAP_GET_MAX);
        self.required("QUERY_HCA_CAP(eth max)", &query, outlen)?;
        Ok(Caps {
            wqe_inline_cap: ifc::get(&eth[ifc::CAP_OFFSET..], 0, ifc::ETH_WQE_INLINE_MODE) as u8,
        })
    }

    /// `create_map_eq` for the async EQ (owner bits start at 1).
    fn create_eq(&self, uar: u32) -> Result<(), Mlx5Error> {
        let entries = 1usize << LOG_EQ_SIZE;
        let buf = Dma::alloc_pages(&self.device, entries * ifc::EQE_SIZE)?;
        for i in 0..entries {
            buf.write_u8(i * ifc::EQE_SIZE + ifc::EQE_OWNER, 1);
        }
        let pages = entries * ifc::EQE_SIZE / 4096;
        let input = ifc::create_eq(uar, LOG_EQ_SIZE, buf.bus(), pages, ifc::EVENT_MASK);
        let out = self.required("CREATE_EQ", &input, 0x10)?;
        let eqn = ifc::eq_number(&out);
        self.undo_with(ifc::destroy_eq(eqn));
        *self.eq.lock() = Some(EventQueue { buf, eqn, cc: 0 });
        Ok(())
    }

    fn create_cq(
        &self,
        uar: u32,
        eqn: u8,
        db: &Dma,
        db_off: usize,
    ) -> Result<CompletionQueue, Mlx5Error> {
        let buf = Dma::alloc_pages(&self.device, CQ_SIZE * ifc::CQE_SIZE)?;
        for i in 0..CQ_SIZE {
            buf.write_u8(i * ifc::CQE_SIZE + ifc::CQE_OP_OWN, ifc::CQE_INIT_OP_OWN);
        }
        let pages = CQ_SIZE * ifc::CQE_SIZE / 4096;
        let input = ifc::create_cq(LOG_CQ_SIZE, uar, eqn, db.bus_at(db_off), buf.bus(), pages);
        let cqn = ifc::out_object(&self.required("CREATE_CQ", &input, 0x10)?);
        self.undo_with(ifc::destroy(ifc::OP_DESTROY_CQ, cqn));
        Ok(CompletionQueue {
            buf,
            cqn,
            cc: 0,
            db: db_off,
        })
    }

    /// `mlx5e_open_channel` for one TX and one RX queue.
    #[allow(clippy::too_many_arguments)]
    fn create_channel(
        &self,
        uar: u32,
        pd: u32,
        tisn: u32,
        lkey: u32,
        inline_mode: u8,
        caps: Caps,
    ) -> Result<(), Mlx5Error> {
        let eqn = self.eq.lock().as_ref().map_or(0, |eq| eq.eqn);
        let db = Dma::alloc_pages(&self.device, 4096)?;
        let tx_cq = self.create_cq(uar, eqn, &db, DB_TX_CQ)?;
        let rx_cq = self.create_cq(uar, eqn, &db, DB_RX_CQ)?;

        let sq = Dma::alloc_pages(&self.device, SQ_SIZE * ifc::WQEBB)?;
        let tx_bufs = Dma::alloc(&self.device, SQ_SIZE * TX_BUF_LEN)?;
        let sq_in = ifc::create_sq(&ifc::SqParams {
            cqn: tx_cq.cqn,
            tisn,
            pd,
            uar,
            dbr: db.bus_at(DB_SQ),
            log_size: LOG_SQ_SIZE,
            base: sq.bus(),
            pages: SQ_SIZE * ifc::WQEBB / 4096,
            min_inline: (caps.wqe_inline_cap == ifc::CAP_INLINE_VPORT_CONTEXT)
                .then_some(inline_mode),
        });
        let sqn = ifc::out_object(&self.required("CREATE_SQ", &sq_in, 0x10)?);
        self.undo_with(ifc::destroy(ifc::OP_DESTROY_SQ, sqn));
        self.required(
            "MODIFY_SQ(RST->RDY)",
            &ifc::modify_sq(sqn, ifc::STATE_RST, ifc::STATE_RDY),
            0x10,
        )?;

        let rq = Dma::alloc_pages(&self.device, RQ_SIZE * 16)?;
        let rx_bufs = Dma::alloc(&self.device, RQ_SIZE * RX_BUF_LEN)?;
        for i in 0..RQ_SIZE {
            // struct mlx5_wqe_data_seg
            let mut seg = [0u8; 16];
            put_be32(&mut seg, 0, RX_BUF_LEN as u32);
            put_be32(&mut seg, 4, lkey);
            put_be64(&mut seg, 8, rx_bufs.bus_at(i * RX_BUF_LEN));
            rq.write(i * 16, &seg);
        }
        let rq_in = ifc::create_rq(&ifc::RqParams {
            cqn: rx_cq.cqn,
            pd,
            dbr: db.bus_at(DB_RQ),
            log_size: LOG_RQ_SIZE,
            base: rq.bus(),
            pages: RQ_SIZE * 16 / 4096,
        });
        let rqn = ifc::out_object(&self.required("CREATE_RQ", &rq_in, 0x10)?);
        self.undo_with(ifc::destroy(ifc::OP_DESTROY_RQ, rqn));
        self.required(
            "MODIFY_RQ(RST->RDY)",
            &ifc::modify_rq(rqn, ifc::STATE_RST, ifc::STATE_RDY),
            0x10,
        )?;
        // mlx5e_post_rx_wqes: the whole cyclic RQ, then the doorbell record.
        let rq_pc = RQ_SIZE as u16;
        fence(Ordering::Release);
        db.write_be32(DB_RQ + ifc::RCV_DBR, u32::from(rq_pc));

        *self.datapath.lock() = Some(Datapath {
            uar,
            db,
            sq,
            sqn,
            sq_pc: 0,
            sq_cc: 0,
            sq_health: SqHealth::Ready,
            wqe_info: vec![WqeInfo::default(); SQ_SIZE],
            tx_bufs,
            tx_cq,
            rq,
            rqn,
            rq_pc,
            rx_bufs,
            rx_cq,
            lkey,
            inline_mode,
        });
        Ok(())
    }

    /// Direct TIR plus one NIC RX table: own unicast, broadcast and all
    /// multicast forward to the TIR; anything else misses and is dropped.
    fn create_steering(&self, mac: [u8; 6], td: u32) -> Result<(), Mlx5Error> {
        let rqn = self.datapath.lock().as_ref().map_or(0, |dp| dp.rqn);
        let tirn = ifc::out_object(&self.required(
            "CREATE_TIR",
            &ifc::create_tir_direct(td, rqn),
            0x10,
        )?);
        self.undo_with(ifc::destroy(ifc::OP_DESTROY_TIR, tirn));
        let table = ifc::out_object(&self.required(
            "CREATE_FLOW_TABLE",
            &ifc::create_flow_table(2),
            0x10,
        )?);
        // mlx5_destroy_flow_table: the root goes first, after every group.
        self.undo_with(ifc::destroy_flow_table(table));
        self.undo_with(ifc::disconnect_flow_table_root());
        let full = ifc::out_object(&self.required(
            "CREATE_FLOW_GROUP(dmac)",
            &ifc::create_flow_group(table, 0, 1, [0xff; 6]),
            0x10,
        )?);
        self.undo_with(ifc::destroy_flow_group(table, full));
        let multicast = ifc::out_object(&self.required(
            "CREATE_FLOW_GROUP(multicast)",
            &ifc::create_flow_group(table, 2, 2, [1, 0, 0, 0, 0, 0]),
            0x10,
        )?);
        self.undo_with(ifc::destroy_flow_group(table, multicast));
        for (index, group, dmac) in [
            (0, full, mac),
            (1, full, [0xff; 6]),
            (2, multicast, [1, 0, 0, 0, 0, 0]),
        ] {
            self.required(
                "SET_FLOW_TABLE_ENTRY",
                &ifc::set_fte_to_tir(table, group, index, dmac, tirn),
                0x10,
            )?;
            self.undo_with(ifc::delete_fte(table, index));
        }
        self.required(
            "SET_FLOW_TABLE_ROOT",
            &ifc::set_flow_table_root(table),
            0x10,
        )?;
        Ok(())
    }

    // ── Runtime ──────────────────────────────────────────────────────

    /// Post one frame (`mlx5e_sq_xmit_wqe` + `mlx5e_notify_hw`).
    pub fn transmit(&self, frame: &[u8]) -> Result<(), Mlx5Error> {
        if self.access_failed() {
            return Err(Mlx5Error::ControllerFailed);
        }
        if frame.len() > MAX_TX_FRAME {
            return Err(Mlx5Error::FrameTooLarge);
        }
        let mut guard = self.datapath.lock();
        let dp = guard.as_mut().ok_or(Mlx5Error::NoDatapath)?;
        if dp.sq_health != SqHealth::Ready {
            return Err(Mlx5Error::TxBusy);
        }
        let ihs = min_inline_len(frame, dp.inline_mode);
        let rest = frame.len() - ihs;
        let ds = wqe_ds(ihs, rest);
        let wqebbs = ds.div_ceil(4);
        let pi = usize::from(dp.sq_pc) & (SQ_SIZE - 1);
        let pad = if SQ_SIZE - pi < wqebbs {
            SQ_SIZE - pi
        } else {
            0
        };
        let used = usize::from(dp.sq_pc.wrapping_sub(dp.sq_cc));
        if SQ_SIZE - used < pad + wqebbs {
            return Err(Mlx5Error::TxBusy);
        }
        for _ in 0..pad {
            dp.post_nop();
        }
        let pi = usize::from(dp.sq_pc) & (SQ_SIZE - 1);
        let slot = pi * TX_BUF_LEN;
        dp.tx_bufs.write(slot, frame);
        let mut wqe = [0u8; 4 * ifc::WQEBB];
        // mlx5_wqe_ctrl_seg
        put_be32(&mut wqe, 0, (u32::from(dp.sq_pc) << 8) | ifc::OPCODE_SEND);
        put_be32(&mut wqe, 4, (dp.sqn << 8) | ds as u32);
        wqe[ifc::CTRL_FM_CE_SE] = ifc::CTRL_CQ_UPDATE;
        // mlx5_wqe_eth_seg with the inline header
        let eth = ifc::WQE_DS;
        if ihs > 0 {
            wqe[eth + ifc::ETH_INLINE_SZ..eth + ifc::ETH_INLINE_SZ + 2]
                .copy_from_slice(&(ihs as u16).to_be_bytes());
            let start = eth + ifc::ETH_INLINE_START;
            wqe[start..start + ihs].copy_from_slice(&frame[..ihs]);
        }
        if rest > 0 {
            // mlx5_wqe_data_seg for the bytes after the inline header
            let data = (ds - 1) * ifc::WQE_DS;
            put_be32(&mut wqe, data, rest as u32);
            put_be32(&mut wqe, data + 4, dp.lkey);
            put_be64(&mut wqe, data + 8, dp.tx_bufs.bus_at(slot + ihs));
        }
        dp.sq.write(pi * ifc::WQEBB, &wqe[..wqebbs * ifc::WQEBB]);
        dp.wqe_info[pi] = WqeInfo {
            wqebbs: wqebbs as u8,
            frame: true,
            bytes: frame.len() as u32,
        };
        dp.sq_pc = dp.sq_pc.wrapping_add(wqebbs as u16);
        // mlx5e_notify_hw: dma_wmb, doorbell record, wmb, BlueFlame write.
        fence(Ordering::Release);
        dp.db.write_be32(DB_SQ + ifc::SND_DBR, u32::from(dp.sq_pc));
        fence(Ordering::SeqCst);
        let bf = u64::from(dp.uar) * 4096 + ifc::UAR_BF;
        // SAFETY: the BlueFlame register of our UAR page; the two halves
        // carry the control segment's bytes in memory order (mlx5_write64).
        unsafe {
            self.bar
                .write32(bf, u32::from_le_bytes([wqe[0], wqe[1], wqe[2], wqe[3]]));
            self.bar
                .write32(bf + 4, u32::from_le_bytes([wqe[4], wqe[5], wqe[6], wqe[7]]));
        }
        Ok(())
    }

    /// Drain up to `budget` completions from each CQ. TX completions,
    /// successful or not, retire their WQEs and are reported in one batch;
    /// each CQ's consumer record is written once per drain.
    pub fn drain_datapath(&self, budget: usize) -> usize {
        let Some(_busy) = Busy::enter(&self.drain_busy) else {
            return 0;
        };
        if self.access_failed() {
            return 0;
        }
        let (tx_handled, packets, bytes) = self.drain_tx(budget);
        let rx_handled = self.drain_rx(budget);
        if packets != 0 {
            if let Err(error) = platform::network::tx_complete(self.device.token, packets, bytes) {
                log!("mlx5: TX completion accounting failed ({error})");
                self.failed.store(true, Ordering::Release);
            }
        }
        tx_handled + rx_handled
    }

    fn drain_tx(&self, budget: usize) -> (usize, u32, u64) {
        let mut guard = self.datapath.lock();
        let Some(dp) = guard.as_mut() else {
            return (0, 0, 0);
        };
        let (mut handled, mut packets, mut bytes) = (0usize, 0u32, 0u64);
        while handled < budget {
            let Some(cqe) = dp.tx_cq.peek(dp.tx_cq.cc) else {
                break;
            };
            let opcode = cqe[ifc::CQE_OP_OWN] >> 4;
            let counter = be16(&cqe, ifc::CQE_WQE_COUNTER);
            if opcode == ifc::CQE_REQ_ERR {
                if dp.sq_health == SqHealth::Ready {
                    dp.sq_health = SqHealth::Recovering;
                }
                if self.tx_errors.fetch_add(1, Ordering::Relaxed) < ERROR_REPORTS {
                    log!(
                        "mlx5: TX error CQE sqn {:#x} wqe {counter:#x} syndrome {:#x} vendor {:#x}",
                        dp.sqn,
                        cqe[ifc::CQE_SYNDROME],
                        cqe[ifc::CQE_VENDOR_SYND]
                    );
                }
            } else if opcode != ifc::CQE_REQ {
                log!("mlx5: unexpected TX CQE opcode {opcode:#x}");
            }
            // mlx5e_poll_tx_cq: retire every WQE up to the reported one.
            let mut steps = 0;
            loop {
                if dp.sq_cc == dp.sq_pc || steps > SQ_SIZE {
                    drop(guard);
                    self.fail("TX completion names unposted work");
                    return (handled, packets, bytes);
                }
                let last = dp.sq_cc == counter;
                let info = dp.wqe_info[usize::from(dp.sq_cc) & (SQ_SIZE - 1)];
                dp.sq_cc = dp.sq_cc.wrapping_add(u16::from(info.wqebbs.max(1)));
                if info.frame {
                    packets += 1;
                    bytes += u64::from(info.bytes);
                }
                steps += 1;
                if last {
                    break;
                }
            }
            dp.tx_cq.cc = dp.tx_cq.cc.wrapping_add(1);
            handled += 1;
        }
        if handled != 0 {
            // mlx5_cqwq_update_db_record
            fence(Ordering::Release);
            dp.db.write_be32(dp.tx_cq.db, dp.tx_cq.cc & 0xff_ffff);
        }
        (handled, packets, bytes)
    }

    fn drain_rx(&self, budget: usize) -> usize {
        // Deliver without the datapath lock: the stack may transmit from
        // the receive upcall. Only this (gated) drain touches RX state.
        let (mut cc, rx_base) = {
            let guard = self.datapath.lock();
            match guard.as_ref() {
                Some(dp) => (dp.rx_cq.cc, dp.rx_bufs.base()),
                None => return 0,
            }
        };
        let mut handled = 0;
        while handled < budget {
            let cqe = {
                let guard = self.datapath.lock();
                match guard.as_ref() {
                    Some(dp) => dp.rx_cq.peek(cc),
                    None => None,
                }
            };
            let Some(cqe) = cqe else {
                break;
            };
            let opcode = cqe[ifc::CQE_OP_OWN] >> 4;
            match opcode {
                ifc::CQE_RESP_SEND..=ifc::CQE_RESP_SEND_INV => {
                    let index = usize::from(be16(&cqe, ifc::CQE_WQE_COUNTER)) & (RQ_SIZE - 1);
                    let len = be32(&cqe, ifc::CQE_BYTE_CNT) as usize;
                    if (14..=RX_BUF_LEN).contains(&len) {
                        // SAFETY: the CQE handed RQ slot `index` back to the
                        // driver; it stays pinned and is not reposted until
                        // this drain advances the RQ producer below.
                        let frame = unsafe {
                            core::slice::from_raw_parts_mut(
                                (rx_base + index * RX_BUF_LEN) as *mut u8,
                                len,
                            )
                        };
                        platform::network::deliver(self.device.token, frame);
                    }
                }
                _ => {
                    if self.rx_errors.fetch_add(1, Ordering::Relaxed) < ERROR_REPORTS {
                        log!(
                            "mlx5: RX CQE opcode {opcode:#x} syndrome {:#x} vendor {:#x}",
                            cqe[ifc::CQE_SYNDROME],
                            cqe[ifc::CQE_VENDOR_SYND]
                        );
                    }
                }
            }
            cc = cc.wrapping_add(1);
            handled += 1;
        }
        if handled != 0 {
            let mut guard = self.datapath.lock();
            if let Some(dp) = guard.as_mut() {
                dp.rx_cq.cc = cc;
                // Return CQ space before handing the RQ slots back.
                fence(Ordering::Release);
                dp.db.write_be32(dp.rx_cq.db, cc & 0xff_ffff);
                dp.rq_pc = dp.rq_pc.wrapping_add(handled as u16);
                fence(Ordering::Release);
                dp.db.write_be32(DB_RQ + ifc::RCV_DBR, u32::from(dp.rq_pc));
            }
        }
        handled
    }

    /// Poll-context work: events (page requests), TX recovery and carrier.
    pub fn service(&self) {
        let Some(_busy) = Busy::enter(&self.service_busy) else {
            return;
        };
        if self.access_failed() {
            return;
        }
        self.poll_page_events();
        self.recover_sq();
        self.poll_link();
    }

    /// Drain the async EQ and serve PAGE_REQUEST (`req_pages_handler` /
    /// `pages_work_handler`) through the MANAGE_PAGES slot. Called from the
    /// poller and from a regular command's wait (which holds `cmd`), and
    /// never re-entered: the page slot's wait does not come back here. It
    /// never takes `cmd` or `datapath`; it holds the EQ lock only while
    /// reading entries, then takes `pages` and `page_cmd`, which no holder
    /// of either keeps while waiting on another lock. Lock order is
    /// therefore `cmd` → `eq` / `pages` / `page_cmd`, never the reverse.
    fn poll_page_events(&self) {
        let Some(_busy) = Busy::enter(&self.events_busy) else {
            return;
        };
        if self.access_failed() {
            return;
        }
        let mut requests: Vec<(u16, i32)> = Vec::new();
        {
            let mut guard = self.eq.lock();
            let Some(eq) = guard.as_mut() else {
                return;
            };
            let mut handled = 0;
            while handled < EQ_BUDGET {
                let off = (eq.cc as usize & ((1 << LOG_EQ_SIZE) - 1)) * ifc::EQE_SIZE;
                let owner = eq.buf.read_u8(off + ifc::EQE_OWNER) & 1;
                if u32::from(owner) != (eq.cc >> LOG_EQ_SIZE) & 1 {
                    break;
                }
                fence(Ordering::Acquire);
                let mut eqe = [0u8; ifc::EQE_SIZE];
                eq.buf.read(off, &mut eqe);
                match eqe[ifc::EQE_TYPE] {
                    ifc::EVENT_PAGE_REQUEST => requests.push((
                        be16(&eqe, ifc::EQE_PAGE_FUNC_ID),
                        be32(&eqe, ifc::EQE_PAGE_NUM) as i32,
                    )),
                    // Carrier is resampled by the 1 s poll.
                    ifc::EVENT_PORT_CHANGE => {}
                    kind @ (ifc::EVENT_CQ_ERROR
                    | ifc::EVENT_WQ_CATAS_ERROR
                    | ifc::EVENT_WQ_INVAL_REQ_ERROR
                    | ifc::EVENT_WQ_ACCESS_ERROR) => {
                        log!(
                            "mlx5: queue error event {kind:#x} object {:#x}",
                            be32(&eqe, 0x20)
                        );
                        self.failed.store(true, Ordering::Release);
                    }
                    _ => {}
                }
                eq.cc = eq.cc.wrapping_add(1);
                handled += 1;
            }
            if handled != 0 {
                // eq_update_ci without arming: the EQ is polled.
                let value = (eq.cc & 0xff_ffff) | (u32::from(eq.eqn) << 24);
                self.write_be(self.uar_base() + ifc::UAR_EQ_DOORBELL_NOARM, value);
            }
        }
        for (function, npages) in requests {
            // req_pages_handler / pages_work_handler
            let result = if npages > 0 {
                self.give_pages(function, npages as usize, true)
            } else if npages < 0 {
                self.reclaim_pages(function, npages.max(-MAX_RECLAIM).unsigned_abs() as usize)
            } else {
                Ok(())
            };
            if let Err(error) = result {
                log!("mlx5: firmware page request {npages} failed: {error:?}");
            }
        }
    }

    /// `mlx5e_tx_reporter_err_cqe_recover`: once every outstanding WQE has
    /// flushed, ask firmware for the SQ state (`mlx5_core_query_sq_state`,
    /// transobj.c). Only an SQ in ERR is moved ERR → RST → RDY
    /// (`mlx5e_health_sq_to_ready`, en/health.c) and restarts its counters
    /// (`mlx5e_reset_txqsq_cc_pc`); otherwise only the recovery mark is
    /// cleared and the counters, already equal, carry on as the hardware's
    /// do. A firmware status on any of these commands leaves TX stopped;
    /// only a timeout or delivery failure stops the device.
    fn recover_sq(&self) {
        let sqn = {
            let guard = self.datapath.lock();
            match guard.as_ref() {
                Some(dp) if dp.sq_health == SqHealth::Recovering && dp.sq_cc == dp.sq_pc => dp.sqn,
                _ => return,
            }
        };
        let (query, outlen) = ifc::query_sq(sqn);
        let state = match self.exec(&query, outlen) {
            Ok(out) => ifc::query_sq_state(&out),
            Err(error) => {
                self.recovery_failed("QUERY_SQ", error);
                return;
            }
        };
        let reset = state == ifc::STATE_ERR;
        if reset {
            for (what, current, next) in [
                ("MODIFY_SQ(ERR->RST)", ifc::STATE_ERR, ifc::STATE_RST),
                ("MODIFY_SQ(RST->RDY)", ifc::STATE_RST, ifc::STATE_RDY),
            ] {
                if let Err(error) = self.exec(&ifc::modify_sq(sqn, current, next), 0x10) {
                    self.recovery_failed(what, error);
                    return;
                }
            }
        }
        let mut guard = self.datapath.lock();
        if let Some(dp) = guard.as_mut() {
            if reset {
                dp.sq_pc = 0;
                dp.sq_cc = 0;
                dp.wqe_info.fill(WqeInfo::default());
                dp.db.write_be32(DB_SQ + ifc::SND_DBR, 0);
            }
            dp.sq_health = SqHealth::Ready;
        }
        drop(guard);
        if reset {
            log!("mlx5: TX queue recovered");
        } else {
            log!("mlx5: TX queue in state {state} after an error completion; resumed");
        }
    }

    fn recovery_failed(&self, what: &str, error: Mlx5Error) {
        self.report_failure(what, error);
        if let Mlx5Error::CmdStatus { .. } = error {
            // Linux leaves the queue disabled when recovery fails.
            let mut guard = self.datapath.lock();
            if let Some(dp) = guard.as_mut() {
                dp.sq_health = SqHealth::Stopped;
            }
            log!("mlx5: TX queue left stopped");
        } else {
            self.fail("TX queue recovery failed");
        }
    }

    /// At most one carrier sample per second. A failed sample keeps the last
    /// good one; only a terminal command timeout withdraws the carrier.
    pub fn poll_link(&self) {
        if self.access_failed() {
            return;
        }
        {
            let mut next = self.next_link_poll.lock();
            if next.is_some_and(|deadline| !deadline.expired()) {
                return;
            }
            *next = Some(Deadline::after_ms(LINK_POLL_MS));
        }
        if let Err(error @ Mlx5Error::CmdTimeout) = self.refresh_link() {
            self.report_failure("QUERY_VPORT_STATE", error);
            *self.link.lock() = LinkState::default();
        }
    }

    /// `mlx5e_update_carrier` (QUERY_VPORT_STATE) and PTYS for the speed.
    fn refresh_link(&self) -> Result<(), Mlx5Error> {
        let (query, outlen) = ifc::query_vport_state();
        let up = ifc::vport_state_up(&self.exec(&query, outlen)?);
        let previous = self.link_state();
        let speed_mbps = if !up {
            None
        } else if previous.up && previous.speed_mbps.is_some() {
            previous.speed_mbps
        } else {
            let (reg, outlen) = ifc::access_reg(ifc::REG_PTYS, false, &ifc::ptys_query_reg());
            match self.exec(&reg, outlen) {
                Ok(out) => {
                    let (ext, oper) = ifc::ptys_oper(&out[0x10..]);
                    ifc::ptys_speed_mbps(ext, oper)
                }
                Err(Mlx5Error::CmdStatus { .. }) => None,
                Err(error) => return Err(error),
            }
        };
        *self.link.lock() = LinkState { up, speed_mbps };
        Ok(())
    }
}
