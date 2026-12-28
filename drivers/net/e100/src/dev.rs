// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright(c) 1999 - 2006 Intel Corporation.
// Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/intel/e100.c
// Modified 2026-12-22: rewritten in Rust; receive buffers are reused in
// place instead of being handed to the stack.
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! One 8255x: its rings, its filters and its way up and down.
//!
//! Commands, transmits among them, are blocks in a ring that the command
//! unit walks until it meets the suspend bit, which always sits in the newest
//! one. Received frames land behind descriptors in a second ring; the one
//! before the last free descriptor stops the receive unit, so the driver can
//! hand back descriptors without racing it.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};

use narf_bus::pci::{self, SavedPciConfig};
use narf_bus::{BusAddr, BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_drivers_net_core::publish::{IfName, LinkSample};
use narf_io::DmaBuffer;
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::iface::LinkDuplex;
use narf_power::pci_intx::Intx;
use narf_power::pci_wake::{PciWake, SleepState};
use narf_scheduler::{responsive_spin_until, sleep_pumps};
use narf_time::Deadline;

use crate::chip::{self, mii, msleep, udelay, Chip, ChipError};
use crate::hw::{self, cb, eeprom, rfd, scb, Config, Dump, Loopback, Mac};

/// Every address the chip takes is 32 bits.
const DMA_MASK: u64 = 0xFFFF_FFFF;
/// `params.cbs.count`.
pub const COMMANDS: usize = 128;
/// `params.rfds.count`.
pub const RFDS: usize = 256;
/// Command blocks a transmit leaves for configuration.
const RESERVED: usize = 2;
/// Bytes from the FIFO before transmission starts, in quadwords; the chip
/// raises it on underrun.
const TX_THRESHOLD: u8 = 0xE0;
/// How long the mailbox may take a command in when nothing else waits.
const PATIENT_US: u64 = 100_000;
/// As long when interrupts are off: the command stays queued instead.
const BRIEF_US: u64 = 200;
/// `E100_WATCHDOG_PERIOD`, also the transmit timeout.
pub const WATCHDOG_MS: u64 = 2_000;

/// The receive unit (`enum ru_state`).
const RU_STOPPED: u8 = 0;
const RU_RUNNING: u8 = 1;
const RU_SUSPENDED: u8 = 2;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum E100Error {
    NoMemory,
    Registers,
    Chip(ChipError),
    /// The MAC address in the EEPROM is not a station address.
    BadMac,
    /// The microcode an 82551 cannot do without is not there, or refused.
    Microcode,
    /// Another reconfiguration never finished.
    Busy,
    Pci,
}

impl From<ChipError> for E100Error {
    fn from(e: ChipError) -> Self {
        Self::Chip(e)
    }
}

/// `count` DMA slots of `stride` bytes each, below 4 GiB. They need not be
/// contiguous, so no allocation is large.
#[derive(Debug)]
struct Slots {
    chunks: Vec<DmaBuffer>,
    stride: usize,
    per_chunk: usize,
}

impl Slots {
    const CHUNK: usize = 16 * 1024;

    fn new(dma: &narf_io::DmaDevice, count: usize, stride: usize) -> Option<Self> {
        let per_chunk = Self::CHUNK / stride;
        let chunks = (0..count.div_ceil(per_chunk))
            .map(|_| narf_io::dma_alloc_coherent(dma, Self::CHUNK, DomainId::DRIVER_0).ok())
            .collect::<Option<_>>()?;
        Some(Self {
            chunks,
            stride,
            per_chunk,
        })
    }

    fn slot(&self, i: usize) -> Slot<'_> {
        Slot {
            buf: &self.chunks[i / self.per_chunk],
            at: i % self.per_chunk * self.stride,
            len: self.stride,
        }
    }
}

/// A range of device-shared memory.
#[derive(Copy, Clone, Debug)]
struct Slot<'a> {
    buf: &'a DmaBuffer,
    at: usize,
    len: usize,
}

impl Slot<'_> {
    fn dma(&self) -> u32 {
        // Below 4 GiB by `DMA_MASK`.
        (self.buf.dma_addr().raw() + self.at as u64) as u32
    }
    fn ptr(&self, off: usize, len: usize) -> *mut u8 {
        assert!(off + len <= self.len, "e100: slot access out of range");
        self.buf.cpu_mut_ptr_at::<u8>((self.at + off) as u64)
    }
    fn read16(&self, off: usize) -> u16 {
        // SAFETY: `ptr` checked the range, which lies in a live DMA buffer;
        // offsets of 16-bit fields are even. The device may write
        // concurrently, hence volatile.
        u16::from_le(unsafe { self.ptr(off, 2).cast::<u16>().read_volatile() })
    }
    fn write16(&self, off: usize, v: u16) {
        // SAFETY: as in `read16`; the driver owns the field it writes.
        unsafe { self.ptr(off, 2).cast::<u16>().write_volatile(v.to_le()) }
    }
    fn write32(&self, off: usize, v: u32) {
        // SAFETY: as in `write16`, at a multiple of four.
        unsafe { self.ptr(off, 4).cast::<u32>().write_volatile(v.to_le()) }
    }
    fn put(&self, off: usize, data: &[u8]) {
        // SAFETY: `ptr` checked the destination; the device does not touch
        // this part until the driver publishes it, and `data` is elsewhere.
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr(off, data.len()), data.len());
        }
    }
    fn get(&self, off: usize, out: &mut [u8]) {
        // SAFETY: `ptr` checked the source; the device is done writing it.
        unsafe {
            core::ptr::copy_nonoverlapping(self.ptr(off, out.len()), out.as_mut_ptr(), out.len());
        }
    }
}

/// Bytes the `dump` command stores.
pub const DUMP_LEN: usize = 596;

/// Offsets in the shared page: self-test result, counters, register dump.
mod shared {
    pub const SELFTEST: usize = 0;
    pub const STATS: usize = 16;
    pub const DUMP: usize = 128;
    pub const LEN: usize = 1024;
}

/// The command ring (`cb_to_use`, `cb_to_clean`, `cuc_cmd`).
#[derive(Debug)]
struct Commands {
    next: usize,
    clean: usize,
    free: usize,
    /// Where the command unit has to be started; `None` while it only needs
    /// resuming.
    start_at: Option<usize>,
    /// A block the mailbox did not take in yet.
    unsent: bool,
    /// When each transmit was queued, 0 for other commands.
    queued_at: Box<[u64]>,
}

impl Commands {
    fn new() -> Self {
        Self {
            next: 0,
            clean: 0,
            free: COMMANDS,
            start_at: Some(0),
            unsent: false,
            queued_at: alloc::vec![0; COMMANDS].into(),
        }
    }
    fn reset(&mut self) {
        self.next = 0;
        self.clean = 0;
        self.free = COMMANDS;
        self.start_at = Some(0);
        self.unsent = false;
        self.queued_at.fill(0);
    }
}

/// What the receive filters should let through, and the address.
#[derive(Clone, Debug, Default)]
pub struct Filter {
    pub mac: [u8; 6],
    pub promiscuous: bool,
    pub all_multicast: bool,
    pub multicast: Vec<[u8; 6]>,
}

/// Link policy and the state the periodic service derives from the link.
#[derive(Copy, Clone, Debug, Default)]
struct Link {
    /// Autonegotiation is off (`mii.force_media`).
    forced: bool,
    full_duplex: bool,
    adaptive_ifs: u8,
    /// ICH at 10 Mb/s half duplex: a NOP before every transmit or it hangs.
    ich_10h: bool,
}

/// Counters the chip keeps between dumps, and the driver's own.
#[derive(Copy, Clone, Debug, Default)]
pub struct Totals {
    pub dump: DumpTotals,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_over_length: u64,
}

/// [`Dump`] summed since probe.
#[derive(Copy, Clone, Debug, Default)]
pub struct DumpTotals {
    pub tx_max_collisions: u64,
    pub tx_late_collisions: u64,
    pub tx_underruns: u64,
    pub tx_lost_crs: u64,
    pub tx_deferred: u64,
    pub tx_single_collisions: u64,
    pub tx_multiple_collisions: u64,
    pub tx_total_collisions: u64,
    pub rx_crc: u64,
    pub rx_alignment: u64,
    pub rx_resource: u64,
    pub rx_overrun: u64,
    pub rx_cdt: u64,
    pub rx_short: u64,
    pub tx_pause: u64,
    pub rx_pause: u64,
    pub rx_fc_unsupported: u64,
    pub tx_tco: u64,
    pub rx_tco: u64,
}

impl DumpTotals {
    fn add(&mut self, d: &Dump) {
        self.tx_max_collisions += u64::from(d.tx_max_collisions);
        self.tx_late_collisions += u64::from(d.tx_late_collisions);
        self.tx_underruns += u64::from(d.tx_underruns);
        self.tx_lost_crs += u64::from(d.tx_lost_crs);
        self.tx_deferred += u64::from(d.tx_deferred);
        self.tx_single_collisions += u64::from(d.tx_single_collisions);
        self.tx_multiple_collisions += u64::from(d.tx_multiple_collisions);
        self.tx_total_collisions += u64::from(d.tx_total_collisions);
        self.rx_crc += u64::from(d.rx_crc);
        self.rx_alignment += u64::from(d.rx_alignment);
        self.rx_resource += u64::from(d.rx_resource);
        self.rx_overrun += u64::from(d.rx_overrun);
        self.rx_cdt += u64::from(d.rx_cdt);
        self.rx_short += u64::from(d.rx_short);
        self.tx_pause += u64::from(d.tx_pause);
        self.rx_pause += u64::from(d.rx_pause);
        self.rx_fc_unsupported += u64::from(d.rx_fc_unsupported);
        self.tx_tco += u64::from(d.tx_tco);
        self.rx_tco += u64::from(d.rx_tco);
    }
}

/// An owner flag taken without a lock, so its holder may wait and call out.
#[derive(Debug, Default)]
struct Claim(AtomicBool);

struct Claimed<'a>(&'a Claim);

impl Claim {
    fn try_take(&self) -> Option<Claimed<'_>> {
        // Lazily: a `Claimed` dropped here would free the holder's claim.
        (!self.0.swap(true, Ordering::Acquire)).then(|| Claimed(self))
    }
}

impl Drop for Claimed<'_> {
    fn drop(&mut self) {
        self.0 .0.store(false, Ordering::Release);
    }
}

/// Losing the race for a claim must leave it with its holder.
#[cfg(any(test, feature = "kernel-test"))]
pub fn __claim_excludes_for_test() -> bool {
    let c = Claim::default();
    let held = c.try_take();
    let excluded = held.is_some() && c.try_take().is_none() && c.try_take().is_none();
    drop(held);
    excluded && c.try_take().is_some()
}

/// The right to take the device up or down. The waits under it run no task
/// that could want it too.
struct Gate<'a> {
    _claim: Claimed<'a>,
    _block: sleep_pumps::NestedBlock,
}

#[derive(Debug)]
pub struct E100 {
    pub addr: BusAddr,
    pub device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
    pub chip: Chip,
    pub ich: bool,
    pub mac: Mac,
    pub revision: u8,
    pub permanent_mac: [u8; 6],
    eeprom: IrqSafeSpinLock<Vec<u16>>,
    ucode: Option<Box<[u8; hw::UCODE_WORDS * 4]>>,

    shared: DmaBuffer,
    cbs: Slots,
    tx_bufs: Slots,
    rfds: Slots,

    commands: IrqSafeSpinLock<Commands>,
    /// Held by whoever empties the receive ring.
    receiving: Claim,
    /// Next descriptor to look at; the stop sits two before it.
    rx_next: AtomicUsize,
    ru: AtomicU8,

    /// Held across bring-up, take-down and the periodic service.
    gate: Claim,
    up: AtomicBool,
    /// It should be up: a start that failed is tried again.
    wanted: AtomicBool,
    filter: IrqSafeSpinLock<Filter>,
    link: IrqSafeSpinLock<Link>,
    sample: IrqSafeSpinLock<LinkSample>,
    totals: IrqSafeSpinLock<Totals>,
    pub wol_magic: AtomicBool,
    pub tx_timeouts: AtomicU64,

    pub ifname: IfName,
    irq: IrqSafeSpinLock<Option<Intx>>,
    vector: AtomicU8,
    saved: IrqSafeSpinLock<Option<SavedPciConfig>>,
    wake: IrqSafeSpinLock<Option<PciWake>>,
}

impl E100 {
    /// `e100_probe` up to the point where the device could be opened: reset,
    /// EEPROM, PHY, address. Memory decoding is on, bus mastering is turned
    /// on after the reset, since a chip left running would use it.
    pub fn new(
        device: BusDevice,
        cap: Cap<BusDeviceCap, Write>,
        mmio: narf_bus::MmioRegion,
        revision: u8,
        ich: bool,
    ) -> Result<Arc<Self>, E100Error> {
        let dma_device =
            narf_bus::dma::configure_masked(&device, DMA_MASK).map_err(|_| E100Error::Pci)?;
        let mac = Mac::new(revision, ich);
        let chip = Chip::new(mmio).ok_or(E100Error::Registers)?;
        chip.reset();
        pci::set_command(&cap, &device, pci::cmd::BUS_MASTER).map_err(|_| E100Error::Pci)?;
        let eeprom = chip.eeprom_load()?;
        chip.phy_init(&eeprom, ich, mac, false)?;
        let mut address = [0u8; 6];
        for (b, w) in address.chunks_exact_mut(2).zip(&eeprom) {
            b.copy_from_slice(&w.to_le_bytes());
        }
        if address[0] & 1 != 0 || address == [0; 6] {
            return Err(E100Error::BadMac);
        }
        let wol = mac >= Mac::D101_A4 && eeprom[eeprom::ID] & eeprom::ID_WOL != 0;
        let ucode = Self::ucode(mac, ich)?;
        let e = || E100Error::NoMemory;
        Ok(Arc::new(Self {
            addr: device.addr,
            device,
            cap,
            chip,
            ich,
            mac,
            revision,
            permanent_mac: address,
            eeprom: IrqSafeSpinLock::new(eeprom),
            ucode,
            shared: dma_device
                .alloc_coherent(shared::LEN, DomainId::DRIVER_0)
                .map_err(|_| e())?,
            cbs: Slots::new(&dma_device, COMMANDS, hw::CB_BYTES.next_multiple_of(64))
                .ok_or_else(e)?,
            tx_bufs: Slots::new(&dma_device, COMMANDS, 2048).ok_or_else(e)?,
            rfds: Slots::new(&dma_device, RFDS, 2048).ok_or_else(e)?,
            commands: IrqSafeSpinLock::new(Commands::new()),
            receiving: Claim::default(),
            rx_next: AtomicUsize::new(0),
            ru: AtomicU8::new(RU_STOPPED),
            gate: Claim::default(),
            up: AtomicBool::new(false),
            wanted: AtomicBool::new(false),
            filter: IrqSafeSpinLock::new(Filter {
                mac: address,
                ..Filter::default()
            }),
            link: IrqSafeSpinLock::new(Link::default()),
            sample: IrqSafeSpinLock::new(LinkSample::DOWN),
            totals: IrqSafeSpinLock::new(Totals::default()),
            wol_magic: AtomicBool::new(wol),
            tx_timeouts: AtomicU64::new(0),
            ifname: IfName::default(),
            irq: IrqSafeSpinLock::new(None),
            vector: AtomicU8::new(0),
            saved: IrqSafeSpinLock::new(None),
            wake: IrqSafeSpinLock::new(None),
        }))
    }

    /// `e100_request_firmware`.
    fn ucode(mac: Mac, ich: bool) -> Result<Option<Box<[u8; hw::UCODE_WORDS * 4]>>, E100Error> {
        let Some((name, required)) = mac.ucode(ich) else {
            return Ok(None);
        };
        let code = narf_firmware::trusted_loader_authority()
            .and_then(|a| a.derive().ok())
            .and_then(|auth| narf_firmware::open(name, &auth).ok())
            .and_then(|blob| hw::patch_ucode(narf_firmware::view_of(&blob).ok()?.bytes));
        match code {
            Some(code) => Ok(Some(Box::new(code))),
            None if required => {
                narf_console::write_str(&alloc::format!("  e100: needs \"{name}\"\n"));
                Err(E100Error::Microcode)
            }
            None => Ok(None),
        }
    }

    pub fn is_up(&self) -> bool {
        self.up.load(Ordering::Acquire)
    }
    pub fn vector(&self) -> Option<u8> {
        Some(self.vector.load(Ordering::Acquire)).filter(|v| *v != 0)
    }
    pub fn link_sample(&self) -> LinkSample {
        *self.sample.lock()
    }
    pub fn station_address(&self) -> [u8; 6] {
        self.filter.lock().mac
    }
    pub fn eeprom(&self) -> Vec<u16> {
        self.eeprom.lock().clone()
    }

    /// Install the interrupt handler; `false` leaves the device polled.
    /// `cookie` is what `handler` finds the device by.
    pub fn attach_irq(
        &self,
        cookie: u64,
        handler: fn(u64) -> narf_interrupts::dispatch::IrqStatus,
    ) -> bool {
        let action = narf_interrupts::IrqAction {
            name: "e100",
            cookie,
            handler,
            domain: DomainId::DRIVER_0,
        };
        let Some(irq) = Intx::request(&self.cap, &self.device, action) else {
            return false;
        };
        self.vector.store(irq.vector(), Ordering::Release);
        *self.irq.lock() = Some(irq);
        true
    }

    fn enter(&self) -> Result<Gate<'_>, E100Error> {
        let mut claim = None;
        responsive_spin_until(
            || {
                claim = self.gate.try_take();
                claim.is_some()
            },
            Deadline::after_ms(5_000),
        );
        Ok(Gate {
            _claim: claim.ok_or(E100Error::Busy)?,
            _block: sleep_pumps::block_nested(),
        })
    }

    // ── command ring ──────────────────────────────────────────────

    /// `e100_exec_cb`: queue `command` with `body`. `None`: no free block.
    fn queue(&self, c: &mut Commands, command: u16, body: &[u8]) -> Option<usize> {
        if c.free == 0 {
            return None;
        }
        let i = c.next;
        let slot = self.cbs.slot(i);
        let last = self.cbs.slot((i + COMMANDS - 1) % COMMANDS);
        slot.put(cb::BODY, body);
        slot.write16(cb::STATUS, 0);
        // The new block must stop the command unit before the one ahead of
        // it stops doing so.
        fence(Ordering::Release);
        slot.write16(cb::COMMAND, command | cb::S);
        fence(Ordering::SeqCst);
        last.write16(cb::COMMAND, last.read16(cb::COMMAND) & !cb::S);
        fence(Ordering::SeqCst);
        c.next = (i + 1) % COMMANDS;
        c.free -= 1;
        c.queued_at[i] = 0;
        c.unsent = true;
        self.kick(c, BRIEF_US);
        Some(i)
    }

    /// Get the command unit to run what is queued. A mailbox still busy
    /// leaves that to the next command or poll.
    fn kick(&self, c: &mut Commands, patience_us: u64) {
        if !c.unsent {
            return;
        }
        let sent = match c.start_at {
            Some(i) => self
                .chip
                .exec(scb::CUC_START, self.cbs.slot(i).dma(), patience_us),
            None => self.chip.exec(scb::CUC_RESUME, 0, patience_us),
        };
        if sent.is_ok() {
            c.start_at = None;
            c.unsent = false;
        }
    }

    /// `e100_tx_clean`: free the blocks the chip finished.
    fn reclaim(&self, c: &mut Commands) {
        while c.free < COMMANDS {
            let slot = self.cbs.slot(c.clean);
            if slot.read16(cb::STATUS) & cb::COMPLETE == 0 {
                break;
            }
            fence(Ordering::Acquire);
            slot.write16(cb::STATUS, 0);
            c.queued_at[c.clean] = 0;
            c.clean = (c.clean + 1) % COMMANDS;
            c.free += 1;
        }
    }

    /// Free finished blocks and retry a start the mailbox refused.
    pub fn service_commands(&self) {
        let mut c = self.commands.lock();
        if self.is_up() {
            self.reclaim(&mut c);
            self.kick(&mut c, BRIEF_US);
        }
    }

    /// `e100_xmit_frame`. A full ring drains at wire speed, so wait for the
    /// block of one frame.
    pub fn transmit(&self, frame: &[u8]) -> Result<(), ()> {
        if frame.is_empty() || frame.len() > hw::MAX_FRAME {
            return Err(());
        }
        let mut sent = Err(());
        responsive_spin_until(
            || {
                let mut c = self.commands.lock();
                if !self.is_up() {
                    return true;
                }
                self.reclaim(&mut c);
                if c.free <= RESERVED {
                    self.kick(&mut c, BRIEF_US);
                    return false;
                }
                self.queue_frame(&mut c, frame);
                sent = Ok(());
                true
            },
            Deadline::after_ms(20),
        );
        if sent.is_ok() {
            let mut t = self.totals.lock();
            t.tx_packets += 1;
            t.tx_bytes += frame.len() as u64;
        }
        sent
    }

    fn queue_frame(&self, c: &mut Commands, frame: &[u8]) {
        if self.link.lock().ich_10h {
            let _ = self.chip.exec(scb::CUC_NOP, 0, BRIEF_US);
            udelay(1);
        }
        let i = c.next;
        let data = self.tx_bufs.slot(i);
        data.put(0, frame);
        let body = hw::tcb(
            self.cbs.slot(i).dma(),
            data.dma(),
            frame.len() as u16,
            TX_THRESHOLD,
        );
        // Completions only have to come before the ring is full: delay them
        // where the chip can, and force one in sixteen.
        let mut command = cb::TX | cb::TX_SF;
        if self.mac >= Mac::D101_A4 {
            command |= cb::CID;
        }
        if self.mac < Mac::D101_A4 || (c.free - 1) % 16 == 0 {
            command |= cb::I;
        }
        if self.queue(c, command, &body).is_some() {
            c.queued_at[i] = narf_time::now_cycles().max(1);
        }
    }

    /// A transmit has waited for `timeout` counter cycles.
    pub fn transmit_stuck(&self, now: u64, timeout: u64) -> bool {
        let mut c = self.commands.lock();
        if !self.is_up() || !self.link_sample().carrier {
            return false;
        }
        self.reclaim(&mut c);
        let at = c.queued_at[c.clean];
        c.free < COMMANDS && at != 0 && now.wrapping_sub(at) > timeout
    }

    // ── filters and configuration ─────────────────────────────────

    /// `e100_configure`.
    fn queue_config(&self, c: &mut Commands, loopback: Loopback) {
        let link = *self.link.lock();
        let filter = self.filter.lock();
        let config = Config {
            mac: self.mac,
            mii: self.chip.phy().has_mii(),
            adaptive_ifs: link.adaptive_ifs,
            force_full_duplex: link.forced && link.full_duplex,
            promiscuous: filter.promiscuous,
            all_multicast: filter.all_multicast || filter.multicast.len() > hw::MAX_MULTICAST,
            loopback,
        };
        drop(filter);
        let _ = self.queue(c, cb::CONFIG, &config.encode());
    }

    /// `e100_set_multicast_list`.
    fn queue_filter(&self, c: &mut Commands) {
        self.queue_config(c, Loopback::None);
        let mut body = [0u8; 2 + hw::MAX_MULTICAST * 6];
        let mut len = 0;
        for a in self.filter.lock().multicast.iter().take(hw::MAX_MULTICAST) {
            body[2 + len..8 + len].copy_from_slice(a);
            len += 6;
        }
        body[..2].copy_from_slice(&(len as u16).to_le_bytes());
        let _ = self.queue(c, cb::MULTI, &body[..2 + len]);
    }

    /// Replace the filters. A device that is down takes them when it comes
    /// up.
    pub fn set_filter(&self, filter: Filter) {
        // The ring lock orders concurrent changes, the snapshot included.
        let mut c = self.commands.lock();
        let moved = {
            let mut f = self.filter.lock();
            let moved = f.mac != filter.mac;
            *f = filter;
            moved
        };
        if !self.is_up() {
            return;
        }
        self.reclaim(&mut c);
        if moved {
            let mac = self.station_address();
            let _ = self.queue(&mut c, cb::IAADDR, &mac);
        }
        self.queue_filter(&mut c);
    }

    // ── receive ring ──────────────────────────────────────────────

    fn arm(&self, i: usize) {
        let r = self.rfds.slot(i);
        r.write16(rfd::STATUS, 0);
        r.write16(rfd::COMMAND, 0);
        r.write32(rfd::LINK, self.rfds.slot((i + 1) % RFDS).dma());
        r.write32(rfd::RBD, u32::MAX);
        r.write16(rfd::ACTUAL, 0);
        r.write16(rfd::SIZE, rfd::DATA_LEN as u16);
    }

    /// Descriptor `i` ends the ring: the receive unit stops there without
    /// filling it.
    fn stop_at(&self, i: usize) {
        let r = self.rfds.slot(i);
        r.write16(rfd::SIZE, 0);
        fence(Ordering::SeqCst);
        r.write16(rfd::COMMAND, r.read16(rfd::COMMAND) | cb::EL);
        fence(Ordering::SeqCst);
    }

    fn stop_before(next: usize) -> usize {
        (next + RFDS - 2) % RFDS
    }

    /// `e100_start_receiver`, from descriptor `i`.
    fn start_receiver(&self, i: usize) {
        self.ru.store(RU_RUNNING, Ordering::Release);
        let at = self.rfds.slot(i).dma();
        if self.chip.exec(scb::RUC_START, at, BRIEF_US).is_err() {
            self.ru.store(RU_SUSPENDED, Ordering::Release);
        }
    }

    /// `e100_rx_clean`: pass at most `budget` frames to `deliver` where they
    /// lie, and give their descriptors back. Returns how many descriptors
    /// were taken and whether to look again. A caller that comes while
    /// another one is at it gets nothing.
    pub fn receive(&self, budget: usize, mut deliver: impl FnMut(&mut [u8])) -> (u32, bool) {
        // The stack may wait below. A task polled on top of that could take
        // the device down, which waits for this claim.
        let _block = sleep_pumps::block_nested();
        let Some(_claim) = self.receiving.try_take() else {
            return (0, false);
        };
        if !self.is_up() {
            return (0, false);
        }
        let first = self.rx_next.load(Ordering::Relaxed);
        let mut at = first;
        let mut taken = 0;
        let (mut packets, mut bytes, mut over_length) = (0u64, 0u64, 0u64);
        while taken < budget {
            let r = self.rfds.slot(at);
            let status = r.read16(rfd::STATUS);
            // The unit may have stopped here while its interrupt was off,
            // even after filling the descriptor when it saw the size change
            // back but not yet the end bit.
            if r.read16(rfd::COMMAND) & cb::EL != 0
                && self.ru.load(Ordering::Acquire) == RU_RUNNING
                && self.chip.status() & hw::RUS_NO_RES != 0
            {
                self.ru.store(RU_SUSPENDED, Ordering::Release);
            }
            if status & cb::COMPLETE == 0 {
                break;
            }
            fence(Ordering::Acquire);
            let len = usize::from(r.read16(rfd::ACTUAL) & 0x3FFF);
            if len > hw::MAX_FRAME {
                over_length += 1;
            } else if status & cb::OK != 0 && len >= 14 {
                packets += 1;
                bytes += len as u64;
                // SAFETY: the slot holds `DATA + DATA_LEN` bytes and more,
                // `len` fits; the chip completed the descriptor and gets it
                // back only below, and `receiving` keeps others out.
                deliver(unsafe { core::slice::from_raw_parts_mut(r.ptr(rfd::DATA, len), len) });
            }
            self.arm(at);
            at = (at + 1) % RFDS;
            taken += 1;
        }
        if taken != 0 {
            // Move the end of the ring: the new one first.
            let old = Self::stop_before(first);
            self.stop_at(Self::stop_before(at));
            let r = self.rfds.slot(old);
            r.write16(rfd::COMMAND, r.read16(rfd::COMMAND) & !cb::EL);
            fence(Ordering::SeqCst);
            r.write16(rfd::SIZE, rfd::DATA_LEN as u16);
            fence(Ordering::SeqCst);
            self.rx_next.store(at, Ordering::Relaxed);
            let mut t = self.totals.lock();
            t.rx_packets += packets;
            t.rx_bytes += bytes;
            t.rx_over_length += over_length;
        }
        if taken == budget {
            return (taken as u32, true);
        }
        // Restart only with the ring clean, or the unit could overtake
        // `rx_next`.
        let stopped = self.ru.load(Ordering::Acquire) == RU_SUSPENDED;
        if stopped {
            self.chip.ack(hw::STAT_RNR);
            self.start_receiver(at);
        }
        (taken as u32, stopped)
    }

    /// `napi_complete_done`: let the device interrupt again, if there is a
    /// handler to tell.
    pub fn unmask(&self) {
        let _c = self.commands.lock();
        if self.is_up() && self.vector().is_some() {
            self.chip.set_irq(true);
        }
    }

    /// `e100_intr`: whether the interrupt was this device's.
    pub fn interrupt(&self) -> bool {
        let causes = self.chip.take_causes();
        if causes == 0 {
            return false;
        }
        if causes & hw::STAT_RNR != 0 {
            let _ = self.ru.compare_exchange(
                RU_RUNNING,
                RU_SUSPENDED,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
        self.chip.set_irq(false);
        true
    }

    // ── up and down ───────────────────────────────────────────────

    /// `e100_up`.
    pub fn bring_up(&self) -> Result<(), E100Error> {
        let gate = self.enter()?;
        self.wanted.store(true, Ordering::Release);
        self.up_locked(&gate)
    }

    fn up_locked(&self, _: &Gate<'_>) -> Result<(), E100Error> {
        if self.is_up() {
            return Ok(());
        }
        let r = self.start(Loopback::None);
        if r.is_err() {
            self.chip.reset();
            return r;
        }
        {
            let mut c = self.commands.lock();
            self.up.store(true, Ordering::Release);
            // Whatever changed since `start` configured the chip.
            self.queue_filter(&mut c);
        }
        self.start_receiver(0);
        self.unmask();
        Ok(())
    }

    /// Reset the chip and both rings, then `e100_hw_init`. The interrupt
    /// stays masked and the receive unit stopped.
    fn start(&self, loopback: Loopback) -> Result<(), E100Error> {
        self.commands.lock().reset();
        for i in 0..COMMANDS {
            let slot = self.cbs.slot(i);
            slot.write32(cb::STATUS, 0);
            slot.write32(cb::LINK, self.cbs.slot((i + 1) % COMMANDS).dma());
        }
        for i in 0..RFDS {
            self.arm(i);
        }
        self.stop_at(Self::stop_before(0));
        self.rx_next.store(0, Ordering::Relaxed);
        self.ru.store(RU_SUSPENDED, Ordering::Release);

        self.chip.reset();
        let shared = self.shared();
        shared.write32(shared::SELFTEST, 0);
        shared.write32(shared::SELFTEST + 4, u32::MAX);
        self.chip.self_test(shared.dma(), || {
            let mut b = [0u8; 8];
            shared.get(shared::SELFTEST, &mut b);
            let [s, r] = [0, 4].map(|i| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]));
            (s, r)
        })?;
        let eeprom = self.eeprom();
        let forced = self.link.lock().forced;
        self.chip.phy_init(&eeprom, self.ich, self.mac, forced)?;
        for base in [scb::CUC_LOAD_BASE, scb::RUC_LOAD_BASE] {
            self.chip.exec(base, 0, PATIENT_US)?;
        }
        if let Some(code) = &self.ucode {
            self.load_ucode(code)?;
        }
        {
            let mut c = self.commands.lock();
            self.queue_config(&mut c, loopback);
            let mac = self.station_address();
            let _ = self.queue(&mut c, cb::IAADDR, &mac);
        }
        shared.write32(shared::STATS + self.mac.dump_complete_at(), 0);
        let stats = shared.dma() + shared::STATS as u32;
        self.chip.exec(scb::CUC_DUMP_ADDR, stats, PATIENT_US)?;
        self.chip.exec(scb::CUC_DUMP_RESET, 0, PATIENT_US)?;
        self.chip.set_irq(false);
        Ok(())
    }

    /// `e100_load_ucode_wait`. The block ends the command unit's list, so
    /// the next one starts it anew.
    fn load_ucode(&self, code: &[u8; hw::UCODE_WORDS * 4]) -> Result<(), E100Error> {
        let i = self
            .queue(&mut self.commands.lock(), cb::UCODE | cb::EL, code)
            .ok_or(E100Error::Microcode)?;
        let slot = self.cbs.slot(i);
        let done = responsive_spin_until(
            || slot.read16(cb::STATUS) & cb::COMPLETE != 0,
            Deadline::after_ms(500),
        );
        self.chip.ack(0xFF);
        {
            let mut c = self.commands.lock();
            c.start_at = Some(c.next);
        }
        if done && slot.read16(cb::STATUS) & cb::OK != 0 {
            Ok(())
        } else {
            Err(E100Error::Microcode)
        }
    }

    /// `e100_down`: stop the datapath and the chip.
    fn down_locked(&self, _: &Gate<'_>) {
        {
            let _c = self.commands.lock();
            self.up.store(false, Ordering::Release);
        }
        // A poll that saw the device up is still handing out frames.
        while !responsive_spin_until(
            || self.receiving.try_take().is_some(),
            Deadline::after_ms(1_000),
        ) {}
        self.chip.reset();
        self.ru.store(RU_STOPPED, Ordering::Release);
        *self.sample.lock() = LinkSample::DOWN;
    }

    /// `e100_tx_timeout_task`. A start that fails is left to
    /// [`Self::service`].
    pub fn recover(&self) {
        let Ok(gate) = self.enter() else { return };
        if self.is_up() {
            self.down_locked(&gate);
            let _ = self.up_locked(&gate);
        }
    }

    /// What a failed restart leaves behind.
    #[cfg(any(test, feature = "kernel-test"))]
    pub fn __fail_restart_for_test(&self) -> Result<(), E100Error> {
        let gate = self.enter()?;
        self.down_locked(&gate);
        Ok(())
    }

    fn shared(&self) -> Slot<'_> {
        Slot {
            buf: &self.shared,
            at: 0,
            len: shared::LEN,
        }
    }

    // ── periodic service ──────────────────────────────────────────

    /// `e100_watchdog`, every [`WATCHDOG_MS`]: follow the link, collect the
    /// counters, and apply the workarounds that depend on both. Returns the
    /// link when it changed. A device whose last start failed is started
    /// again: Linux waits for the administrator to do that, and an
    /// interface here has no such switch.
    pub fn service(&self) -> Option<LinkSample> {
        let gate = Gate {
            _claim: self.gate.try_take()?,
            _block: sleep_pumps::block_nested(),
        };
        if !self.is_up() && (!self.wanted.load(Ordering::Acquire) || self.up_locked(&gate).is_err())
        {
            return None;
        }
        let link = self.read_link();
        let changed = {
            let mut s = self.sample.lock();
            core::mem::replace(&mut *s, link) != link
        };
        // Run a poll even when no frame comes: it restarts a stopped
        // receive unit.
        if self.vector().is_some() {
            self.chip.software_irq();
        }
        let dump = self.collect_counters();

        let mbps = link.speed_mbps.unwrap_or(10);
        let half = link.duplex == Some(LinkDuplex::Half);
        let respaced = {
            let mut l = self.link.lock();
            l.ich_10h = self.ich && mbps == 10 && half;
            let old = l.adaptive_ifs;
            if let Some(d) = dump.filter(|_| half) {
                l.adaptive_ifs = hw::adapt_ifs(old, d.tx_good, d.tx_total_collisions, mbps);
            }
            l.adaptive_ifs != old
        };
        let mut c = self.commands.lock();
        self.reclaim(&mut c);
        if self.mac <= Mac::D100_C {
            // The 82557's receiver can lock up; a multicast command frees it.
            self.queue_filter(&mut c);
        } else if respaced {
            self.queue_config(&mut c, Loopback::None);
        }
        self.kick(&mut c, BRIEF_US);
        drop(c);
        changed.then_some(link)
    }

    /// `e100_update_stats`: the counters dumped since the last call, if they
    /// have arrived; the next dump is started.
    fn collect_counters(&self) -> Option<Dump> {
        let shared = self.shared();
        let complete = shared::STATS + self.mac.dump_complete_at();
        let mut word = [0u8; 4];
        shared.get(complete, &mut word);
        let mut dump = None;
        if u32::from_le_bytes(word) == hw::DUMP_RESET_COMPLETE {
            fence(Ordering::Acquire);
            let mut b = [0u8; hw::DUMP_BYTES];
            shared.get(shared::STATS, &mut b);
            shared.write32(complete, 0);
            let d = Dump::decode(&b, self.mac);
            self.totals.lock().dump.add(&d);
            self.note_errors(&d);
            dump = Some(d);
        }
        let _ = self.chip.exec(scb::CUC_DUMP_RESET, 0, BRIEF_US);
        dump
    }

    /// The interface counters `e100_update_stats` derives.
    fn note_errors(&self, d: &Dump) {
        use narf_net::iface;
        let name = self.ifname.get();
        if name.is_empty() {
            return;
        }
        let note = |f: fn(&str, u64), n: u32| {
            if n != 0 {
                f(name, u64::from(n));
            }
        };
        note(iface::note_tx_aborted_errors, d.tx_max_collisions);
        note(iface::note_tx_carrier_errors, d.tx_lost_crs);
        note(iface::note_tx_errors, d.tx_max_collisions + d.tx_lost_crs);
        note(iface::note_collisions, d.tx_total_collisions);
        note(iface::note_rx_crc_error, d.rx_crc);
        note(iface::note_rx_overrun, d.rx_overrun);
        note(iface::note_rx_missed, d.rx_resource);
        note(
            iface::note_rx_errors,
            d.rx_alignment + d.rx_short + d.rx_cdt,
        );
    }

    /// Everything counted so far.
    pub fn totals(&self) -> Totals {
        *self.totals.lock()
    }

    // ── link ──────────────────────────────────────────────────────

    /// `mii_link_ok` and the outcome `mii_ethtool_gset` derives.
    fn read_link(&self) -> LinkSample {
        let c = &self.chip;
        // The link bit latches low; the second read is current.
        c.mdio_read(mii::BMSR);
        let bmsr = c.mdio_read(mii::BMSR);
        if bmsr == 0xFFFF || bmsr & mii::BMSR_LSTATUS == 0 {
            return LinkSample::DOWN;
        }
        let (mbps, full) = self.negotiated(bmsr);
        self.link.lock().full_duplex = full;
        let duplex = if full {
            LinkDuplex::Full
        } else {
            LinkDuplex::Half
        };
        LinkSample::up(Some(mbps), Some(duplex))
    }

    /// Speed and full duplex: negotiated, or forced in `BMCR`.
    pub fn negotiated(&self, bmsr: u16) -> (u32, bool) {
        let c = &self.chip;
        let bmcr = c.mdio_read(mii::BMCR);
        if bmcr & mii::BMCR_ANENABLE == 0 {
            let mbps = if bmcr & mii::BMCR_SPEED100 != 0 {
                100
            } else {
                10
            };
            return (mbps, bmcr & mii::BMCR_FULLDPLX != 0);
        }
        let partner = if bmsr & mii::BMSR_ANEGCOMPLETE != 0 {
            c.mdio_read(mii::LPA)
        } else {
            0
        };
        let common = c.mdio_read(mii::ADVERTISE) & partner;
        if common & (mii::ADVERTISE_100FULL | mii::ADVERTISE_100HALF) != 0 {
            (100, common & mii::ADVERTISE_100FULL != 0)
        } else {
            (10, common & mii::ADVERTISE_10FULL != 0)
        }
    }

    /// `e100_set_link_ksettings` with `mii_ethtool_set_link_ksettings`:
    /// negotiate with `advertise` bits, or force `(mbps, full)`.
    pub fn set_link(&self, wanted: Result<u16, (u32, bool)>) -> Result<(), E100Error> {
        let _gate = self.enter()?;
        let c = &self.chip;
        c.mdio_write(mii::BMCR, mii::BMCR_RESET);
        {
            let mut l = self.link.lock();
            l.forced = wanted.is_err();
            if let Err((_, full)) = wanted {
                l.full_duplex = full;
            }
        }
        match wanted {
            Ok(modes) => {
                let old = c.mdio_read(mii::ADVERTISE);
                let new = old & !(mii::ADVERTISE_ALL | mii::ADVERTISE_100BASE4) | modes;
                if new != old {
                    c.mdio_write(mii::ADVERTISE, new);
                }
                let bmcr = c.mdio_read(mii::BMCR);
                c.mdio_write(mii::BMCR, bmcr | mii::BMCR_ANENABLE | mii::BMCR_ANRESTART);
            }
            Err((mbps, full)) => {
                let old = c.mdio_read(mii::BMCR);
                let mut new =
                    old & !(mii::BMCR_ANENABLE | mii::BMCR_SPEED100 | mii::BMCR_FULLDPLX | 0x40);
                if mbps == 100 {
                    new |= mii::BMCR_SPEED100;
                }
                if full {
                    new |= mii::BMCR_FULLDPLX;
                }
                if new != old {
                    c.mdio_write(mii::BMCR, new);
                }
            }
        }
        self.reconfigure();
        Ok(())
    }

    /// Queue the configuration again after something it depends on changed.
    fn reconfigure(&self) {
        let mut c = self.commands.lock();
        if self.is_up() {
            self.reclaim(&mut c);
            self.queue_config(&mut c, Loopback::None);
        }
    }

    // ── ethtool ───────────────────────────────────────────────────

    /// The register file the `dump` command stores (`e100_dump`).
    pub fn register_dump(&self) -> [u8; DUMP_LEN] {
        let shared = self.shared();
        let mut out = [0u8; DUMP_LEN];
        shared.put(shared::DUMP, &out);
        let at = shared.dma() + shared::DUMP as u32;
        {
            let mut c = self.commands.lock();
            if !self.is_up() {
                return out;
            }
            self.reclaim(&mut c);
            let _ = self.queue(&mut c, cb::DUMP, &at.to_le_bytes());
        }
        msleep(10);
        shared.get(shared::DUMP, &mut out);
        out
    }

    /// `e100_set_eeprom`: store `data` at byte `offset` and correct the
    /// checksum.
    pub fn write_eeprom(&self, offset: usize, data: &[u8]) -> Result<(), E100Error> {
        let _gate = self.enter()?;
        let mut words = self.eeprom();
        let last = words.len() - 1;
        let mut bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        bytes
            .get_mut(offset..offset + data.len())
            .filter(|_| offset + data.len() <= last * 2)
            .ok_or(E100Error::Registers)?
            .copy_from_slice(data);
        for (i, b) in bytes.chunks_exact(2).enumerate().take(last) {
            let w = u16::from_le_bytes([b[0], b[1]]);
            if words[i] != w {
                words[i] = w;
                self.chip.eeprom_write(last + 1, i, w);
            }
        }
        let sum = words[..last].iter().fold(0u16, |s, w| s.wrapping_add(*w));
        words[last] = eeprom::SUM.wrapping_sub(sum);
        self.chip.eeprom_write(last + 1, last, words[last]);
        *self.eeprom.lock() = words;
        Ok(())
    }

    /// `e100_diag_test`, the offline part: self-test, MAC and PHY loopback.
    /// The link goes down for its duration.
    pub fn diagnose(&self) -> Result<[bool; 3], E100Error> {
        let gate = self.enter()?;
        let was_up = self.is_up();
        if was_up {
            self.down_locked(&gate);
        }
        // A bring-up that gets past the self-test passes it.
        let own = !matches!(
            self.start(Loopback::None),
            Err(E100Error::Chip(ChipError::SelfTest))
        );
        // PHY loopback does not work on the ICH.
        let phy = if self.ich {
            Loopback::Mac
        } else {
            Loopback::Phy
        };
        let results = [own, self.loopback(Loopback::Mac), self.loopback(phy)];
        self.chip.reset();
        if was_up {
            self.up_locked(&gate)?;
        }
        Ok(results)
    }

    /// `e100_loopback_test`: one frame of ones must come back whole.
    fn loopback(&self, mode: Loopback) -> bool {
        const LEN: usize = 1500;
        let mut frame = alloc::vec![0; LEN];
        self.rfds.slot(0).put(rfd::DATA, &frame);
        frame.fill(0xFF);
        if self.start(mode).is_err() {
            return false;
        }
        let bmcr = self.chip.mdio_read(mii::BMCR);
        if mode == Loopback::Phy {
            self.chip.mdio_write(mii::BMCR, mii::BMCR_LOOPBACK);
        }
        self.start_receiver(0);
        self.queue_frame(&mut self.commands.lock(), &frame);
        msleep(10);
        self.rfds.slot(0).get(rfd::DATA, &mut frame);
        self.chip.mdio_write(mii::BMCR, bmcr);
        frame.iter().all(|b| *b == 0xFF)
    }

    // ── power ─────────────────────────────────────────────────────

    /// `e100_asf`: the board's management firmware listens on the wire.
    fn asf(&self) -> bool {
        let words = self.eeprom.lock();
        let word = |i: usize| words.get(i).copied().unwrap_or(0);
        (0x1050..=0x1057).contains(&self.device.id.device)
            && word(eeprom::CONFIG_ASF) & eeprom::ASF != 0
            && word(eeprom::CONFIG_ASF) & eeprom::GCL == 0
            && word(eeprom::SMBUS_ADDR) & 0xFF != 0xFE
    }

    /// The board should wake the machine.
    pub fn wakes(&self) -> bool {
        self.wol_magic.load(Ordering::Acquire) || self.asf()
    }

    /// Find the way from this device's PME# to a system wake-up and open it.
    /// `None` when there is none: the firmware names no wake event for the
    /// slot, or does not allow it from `sleep`.
    fn open_wake(&self, sleep: SleepState) -> Option<PciWake> {
        let mut wake = PciWake::discover(&self.cap, self.device).ok()?;
        wake.arm(sleep, pci::pme::WakeState::D3Hot).ok()?;
        Some(wake)
    }

    /// Before a system suspend, while firmware can still be asked.
    pub fn prepare_wake(&self, sleep: SleepState) {
        if self.wakes() {
            let wake = self.open_wake(sleep);
            *self.wake.lock() = wake;
        }
    }

    /// After the resume that followed [`Self::prepare_wake`].
    pub fn close_wake(&self) {
        let wake = self.wake.lock().take();
        if let Some(mut wake) = wake {
            if wake.disarm().is_err() {
                wake.quarantine();
            }
        }
    }

    /// `__e100_shutdown`: stop, and leave the PHY able to hear a wake-up
    /// frame when one is wanted. A reset chip accepts magic packets.
    fn quiesce(&self) -> Result<(), E100Error> {
        let gate = self.enter()?;
        self.wanted.store(false, Ordering::Release);
        if self.is_up() {
            self.down_locked(&gate);
        }
        if self.wakes() && self.chip.phy().is_82552() {
            let v = self.chip.mdio_read(chip::SMARTSPEED);
            self.chip
                .mdio_write(chip::SMARTSPEED, v | chip::REV_ANEG | chip::ANEG_NOW);
        }
        pci::clear_command(&self.cap, &self.device, pci::cmd::BUS_MASTER)
            .map_err(|_| E100Error::Pci)?;
        Ok(())
    }

    /// The 82557 has no power management.
    fn set_power(&self, state: pci::PciPowerState) {
        if matches!(pci::power_state(&self.cap, &self.device), Ok(Some(_))) {
            let _ = pci::set_power_state(&self.cap, &self.device, state);
        }
    }

    /// `e100_shutdown`: `power_off` tells a reboot from S5, from where the
    /// device may wake the machine again.
    pub fn shutdown(&self, power_off: bool) {
        if self.quiesce().is_err() || !power_off {
            return;
        }
        if self.wakes() {
            if let Some(wake) = self.open_wake(SleepState::S5) {
                let _ = wake.keep_armed_through_poweroff();
            }
        }
        self.set_power(pci::PciPowerState::D3Hot);
    }

    pub fn suspend(&self) -> Result<(), E100Error> {
        let saved = self
            .quiesce()
            .and_then(|()| pci::save_config(&self.cap, &self.device).map_err(|_| E100Error::Pci));
        match saved {
            Ok(saved) => *self.saved.lock() = Some(saved),
            Err(e) => {
                // Nobody resumes a device that did not suspend.
                let _ = pci::set_command(&self.cap, &self.device, pci::cmd::BUS_MASTER);
                let _ = self.bring_up();
                return Err(e);
            }
        }
        self.set_power(pci::PciPowerState::D3Hot);
        Ok(())
    }

    pub fn resume(&self) -> Result<(), E100Error> {
        let (cap, dev) = (&self.cap, &self.device);
        self.set_power(pci::PciPowerState::D0);
        let saved = self.saved.lock().take();
        if let Some(saved) = saved {
            pci::restore_config(cap, dev, &saved).map_err(|_| E100Error::Pci)?;
        }
        self.chip.reset();
        pci::set_command(cap, dev, pci::cmd::BUS_MASTER).map_err(|_| E100Error::Pci)?;
        if self.chip.phy().is_82552() {
            let v = self.chip.mdio_read(chip::SMARTSPEED);
            self.chip.mdio_write(chip::SMARTSPEED, v & !chip::REV_ANEG);
        }
        self.bring_up()
    }
}
