// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath9k/. See LICENSES.md.

use super::super::btcoex::concurrent::{self, tests::Fixture as MciPowerFixture};
use super::*;
use alloc::{collections::BTreeMap, sync::Arc, vec, vec::Vec};
use core::cell::{Cell, RefCell};
use narf_capabilities::{Cap, CapError, CapOp, Write};
use narf_kernel_test::{kernel_test_in, TestResult};

const LOCAL: [u8; 6] = [2, 1, 2, 3, 4, 5];

/// A parked AR9300 MAC with coherent DMA regions, both receive FIFOs and
/// the queue-0 FIFO observed at their push registers.
struct Model {
    registers: RefCell<BTreeMap<u64, u32>>,
    regions: RefCell<Vec<(u64, usize, usize)>>,
    master: Cell<bool>,
    now: Cell<u64>,
    hp: RefCell<Vec<u32>>,
    lp: RefCell<Vec<u32>>,
    pushed: RefCell<Vec<u32>>,
    status_tail: Cell<usize>,
    released: RefCell<Vec<DmaBuffer>>,
    signal: RefCell<Option<Arc<crate::ath9k::irq::Signal>>>,
    delivered: RefCell<Vec<bool>>,
    writes: RefCell<Vec<(u64, u32)>>,
    fail_write: Cell<Option<u64>>,
    antenna: RefCell<Option<super::super::antenna::Binding>>,
    mci_power: RefCell<Option<MciPowerFixture>>,
    mci_pci: Cell<Option<Cap<narf_bus::BusDeviceCap, Write>>>,
    ps: RefCell<Option<Arc<crate::ath9k::ps::Grant>>>,
    ps_base: RefCell<Option<Arc<crate::ath9k::ar9003::ps::Base>>>,
    ps_bound: Cell<bool>,
    ps_sleeping: Cell<bool>,
    ps_failed: Cell<bool>,
    station_env: RefCell<Option<Arc<crate::ath9k::station::tests::Env>>>,
}

impl Model {
    fn new() -> Self {
        Self {
            registers: RefCell::new(BTreeMap::from([
                (CR, 0),
                (QTXE, 0),
                (QSTS, 0),
                (DIAG, RX_PARK),
                (irq::IER, 0),
            ])),
            regions: RefCell::new(Vec::new()),
            master: Cell::new(false),
            now: Cell::new(0),
            hp: RefCell::new(Vec::new()),
            lp: RefCell::new(Vec::new()),
            pushed: RefCell::new(Vec::new()),
            status_tail: Cell::new(0),
            released: RefCell::new(Vec::new()),
            signal: RefCell::new(None),
            delivered: RefCell::new(Vec::new()),
            writes: RefCell::new(Vec::new()),
            fail_write: Cell::new(None),
            antenna: RefCell::new(None),
            mci_power: RefCell::new(None),
            mci_pci: Cell::new(None),
            ps: RefCell::new(None),
            ps_base: RefCell::new(None),
            ps_bound: Cell::new(false),
            ps_sleeping: Cell::new(false),
            ps_failed: Cell::new(false),
            station_env: RefCell::new(None),
        }
    }
    fn reg(&self, register: u64) -> u32 {
        self.registers.borrow().get(&register).copied().unwrap_or(0)
    }
    fn set(&self, register: u64, value: u32) {
        self.registers.borrow_mut().insert(register, value);
    }
    fn mci_bus<T>(&self, action: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        self.mci_pci
            .get()
            .ok_or(Error::Access)?
            .invoke(CurrentMci(action))
            .map_err(|_| Error::Access)?
    }
    fn mci_admit<T>(&self, action: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        let snapshot = self
            .mci_power
            .borrow()
            .as_ref()
            .map(|f| f.power.words().map(|words| (f.grant.clone(), words)))
            .transpose()?;
        let Some((grant, words)) = snapshot else {
            return action();
        };
        self.ps_access(|| {
            grant
                .invoke(|| {
                    Ok(self.mci_bus(|| {
                        if words
                            .iter()
                            .any(|&(register, value)| self.reg(register) != value)
                        {
                            return Err(Error::Descriptor);
                        }
                        action()
                    }))
                })
                .map_err(|_| Error::Access)?
        })
    }
    fn write_register(&self, register: u64, value: u32) -> Result<(), Error> {
        if self.fail_write.get() == Some(register) {
            return Err(Error::Access);
        }
        self.writes.borrow_mut().push((register, value));
        match register {
            0x0074 => self.hp.borrow_mut().push(value),
            0x0078 => self.lp.borrow_mut().push(value),
            QTXDP => self.pushed.borrow_mut().push(value),
            CR if value & CR_RXD != 0 => self.set(CR, 0),
            CR => self.set(CR, if value == 0 { CR_RXE } else { value }),
            0x4028 => self.set(register, self.reg(register) & !value),
            0x704c => {
                self.set(register, value);
                self.set(0x7044, if value & 1 != 0 { 2 } else { 4 });
            }
            _ => self.set(register, value),
        }
        Ok(())
    }
    fn pointer(&self, address: u32, length: usize) -> *mut u8 {
        let address = u64::from(address);
        let regions = self.regions.borrow();
        let &(bus, cpu, _) = regions
            .iter()
            .find(|&&(bus, _, len)| address >= bus && address + length as u64 <= bus + len as u64)
            .expect("device access inside an owned region");
        (cpu + (address - bus) as usize) as *mut u8
    }
    fn put(&self, address: u32, value: u32) {
        // SAFETY: device-side write inside a live model region.
        unsafe { (self.pointer(address, 4) as *mut u32).write_volatile(value.to_le()) }
    }
    fn get(&self, address: u32) -> u32 {
        // SAFETY: device-side read inside a live model region.
        u32::from_le(unsafe { (self.pointer(address, 4) as *const u32).read_volatile() })
    }
    /// The device completes the queue-0 frame into the status ring.
    fn complete(&self, ok: bool) {
        let tail = self.status_tail.get();
        let entry = self.reg(Q_STATUS_RING_START) + (tail * TXS_BYTES) as u32;
        let words = [
            (0x168c << 16) | (1 << 15) | 9,
            0x0005_0000,
            0,
            if ok { 1 } else { 0x2 | (10 << 8) },
            1234,
            0,
            0,
            0x2a00_0000,
            1 | (7 << 1),
        ];
        for (index, word) in words.iter().enumerate() {
            self.put(entry + index as u32 * 4, *word);
        }
        self.status_tail.set((tail + 1) % TS_ENTRIES);
    }
    /// The device fills the head buffer of a receive FIFO.
    fn receive(&self, high: bool, frame: &[u8], more: bool) {
        let address = if high {
            self.hp.borrow_mut().remove(0)
        } else {
            self.lp.borrow_mut().remove(0)
        };
        let length = frame.len() + 4;
        let payload = self.pointer(address + RXS_BYTES as u32, length);
        for (index, byte) in frame.iter().chain(&[0xde, 0xad, 0xbe, 0xef]).enumerate() {
            // SAFETY: payload extent inside the posted buffer.
            unsafe { payload.add(index).write_volatile(*byte) }
        }
        self.put(address, 0x168c << 16);
        self.put(address + 4, 0x1b << 24);
        self.put(address + 8, length as u32 | if more { 0x1000 } else { 0 });
        self.put(address + 20, 0x3000_0000);
        self.put(address + 44, 3);
    }
    /// Device-authored raw EDMA metadata; no shared Mpdu interface change.
    fn antenna_receive(
        &self,
        high: bool,
        frame: &[u8],
        ctl: [u8; 3],
        antenna: u8,
        more: bool,
        status: u32,
    ) {
        let address = if high {
            self.hp.borrow()[0]
        } else {
            self.lp.borrow()[0]
        };
        self.receive(high, frame, more);
        self.put(
            address + 4,
            u32::from_le_bytes([ctl[0], ctl[1], ctl[2], 0x1b]),
        );
        self.put(address + 16, u32::from(antenna & 7) << 8);
        self.put(address + 44, status);
    }
}

impl Port for &Model {
    fn ps_request(&self) -> Option<crate::ath9k::ps::Request> {
        self.ps_base.borrow().as_ref().map(|base| base.request())
    }
    fn ps_grant(&self) -> Option<Arc<crate::ath9k::ps::Grant>> {
        self.ps.borrow().clone()
    }
    fn bind_ps(&self, source: &Arc<crate::ath9k::ps::Grant>) -> Result<(), Error> {
        if self
            .ps
            .borrow()
            .as_ref()
            .is_none_or(|old| !Arc::ptr_eq(old, source))
        {
            return Err(Error::Access);
        }
        source.check()?;
        self.mci_admit(|| {
            self.ps_bound.set(true);
            Ok(())
        })
    }
    fn network_sleep(&self) -> Result<(), Error> {
        self.enter_ps()
    }
    fn mci_network_sleep(&self) -> Result<Option<crate::ath9k::ar9003::ps::NetworkSleep>, Error> {
        if !self.ps_sleeping.get() {
            return Ok(None);
        }
        if self.ps_failed.get() || !self.ps_bound.get() {
            return Err(Error::Access);
        }
        let source = self.ps.borrow().clone().ok_or(Error::Access)?;
        crate::ath9k::ar9003::ps::NetworkSleep::observe(source, *self).map(Some)
    }
    fn mci_concurrent(&self, enabled: bool) -> Result<bool, Error> {
        let mut fixture = self.mci_power.borrow_mut();
        let Some(fixture) = fixture.as_mut() else {
            return Ok(false);
        };
        fixture.power.transition(*self, &fixture.grant, enabled)?;
        Ok(true)
    }
    fn ar9003_antenna(&self) -> Option<super::super::antenna::Binding> {
        self.antenna.borrow().clone()
    }
    fn tx_chainmask(&self) -> u8 {
        self.mci_power
            .borrow()
            .as_ref()
            .map_or(7, |fixture| fixture.base.tx_chainmask)
    }
    fn transmit_allowed(&self) -> Result<(), Error> {
        self.mci_admit(|| Ok(()))
    }
    fn access<T>(
        &self,
        active: bool,
        operation: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        if self.master.get() != active {
            return Err(Error::Access);
        }
        self.mci_admit(operation)
    }
    fn read(&self, register: u64) -> Result<u32, Error> {
        self.mci_admit(|| Ok(self.reg(register)))
    }
    fn write(&self, register: u64, value: u32) -> Result<(), Error> {
        self.mci_admit(|| self.write_register(register, value))
    }
    fn allocate(&self, bytes: usize) -> Result<DmaBuffer, Error> {
        let memory = narf_io::alloc_coherent_masked(
            bytes,
            narf_lib::id::DomainId::DRIVER_0,
            u64::from(u32::MAX),
        )
        .map_err(|_| Error::Memory)?;
        self.regions.borrow_mut().push((
            memory.dma_addr().raw(),
            memory.cpu_mut_ptr::<u8>() as usize,
            memory.len(),
        ));
        Ok(memory)
    }
    fn master(&self, enabled: bool) -> Result<(), Error> {
        self.master.set(enabled);
        Ok(())
    }
    fn now_us(&self) -> u64 {
        self.now.get()
    }
    fn delay_us(&self, us: u64) {
        self.now.set(self.now.get() + us);
    }
    fn release(&self, buffers: Vec<DmaBuffer>) {
        self.released.borrow_mut().extend(buffers);
    }
    fn interrupt(&self) -> Option<Arc<crate::ath9k::irq::Signal>> {
        self.signal.borrow().clone()
    }
    fn deliver(&self, enabled: bool) -> Result<(), Error> {
        self.delivered.borrow_mut().push(enabled);
        Ok(())
    }
}

struct CurrentMci<F>(F);
impl<T, F: FnOnce() -> Result<T, Error>> CapOp<narf_bus::BusDeviceCap, Write> for CurrentMci<F> {
    type Output = Result<T, Error>;
    fn execute(self, _: &Cap<narf_bus::BusDeviceCap, Write>) -> Result<Self::Output, CapError> {
        Ok((self.0)())
    }
}
impl concurrent::Raw for Model {
    fn read(&self, register: u64) -> Result<u32, Error> {
        self.mci_bus(|| Ok(self.reg(register)))
    }
    fn write(&self, register: u64, value: u32) -> Result<(), Error> {
        self.mci_bus(|| self.write_register(register, value))
    }
}

fn outbound() -> Vec<u8> {
    let mut frame = vec![0x59; 64];
    frame[..2].copy_from_slice(&[8, 1]);
    frame[4..10].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    frame[10..16].copy_from_slice(&LOCAL);
    frame[22..24].copy_from_slice(&[0x30, 0]);
    frame
}

/// A shared MCI link for a chip without the MCI capability: the packet
/// engine never routes MCI interrupts for it.
fn no_mci_link() -> SharedMciLink {
    let mut btcoex = super::super::btcoex::Btcoex::new(super::super::Chip::Ar9300);
    super::super::btcoex::init_scheme(&mut btcoex, true, 0);
    super::super::btcoex::init_mci(&mut btcoex);
    Arc::new(narf_lib::sync::IrqSafeSpinLock::new(
        super::super::btcoex::MciLink::new(btcoex, None),
    ))
}

fn received() -> Vec<u8> {
    let mut frame = outbound();
    frame[1] = 2;
    frame
}

fn check_packet_path(model: &Model) -> Result<(), &'static str> {
    // SAFETY: isolated model begins parked; no physical controller is touched.
    let mut packet =
        unsafe { Packet::prepare(model, LOCAL, no_mci_link()) }.map_err(|_| "prepare fault")?;
    let start = model.reg(Q_STATUS_RING_START);
    if start == 0
        || model.reg(Q_STATUS_RING_END) != start + 16 * 36
        || model.reg(DATABUF_SIZE) != 4048
        || model.master.get()
    {
        return Err("status ring / RX buffer size programming differs");
    }
    packet.start().map_err(|_| "start fault")?;
    if model.hp.borrow().len() != 4
        || model.lp.borrow().len() != 8
        || !model.master.get()
        || model.reg(DIAG) & RX_PARK != 0
        || !model.writes.borrow().contains(&(CR, 0))
    {
        return Err("ath_edma_start_recv sequence differs");
    }
    let id = packet.submit(&outbound(), 0).map_err(|_| "submit fault")?;
    let pushed = *model.pushed.borrow().last().ok_or("no QTXDP push")?;
    let txc: [u32; 32] = core::array::from_fn(|i| model.get(pushed + 4 * i as u32));
    if txc[0] != (0x168c << 16) | 0xc000 | 0x17
        || txc[2] == 0
        || txc[3] != 64 << 16
        || txc[11] != 68 | (63 << 16) | 0x100_0000
        || (txc[18] >> 2) & 7 != 7
        || txc[19] != 0x2000_0000
        || model.writes.borrow().iter().any(|&(r, _)| r == QTXE)
    {
        return Err("ar9003_txc of the legacy frame differs");
    }
    if !matches!(packet.delivery(), Ok(None)) {
        return Err("delivery reported before AR_TxDone");
    }
    model.complete(true);
    match packet.delivery() {
        Ok(Some(d)) if d.id == id && d.delivered && d.bytes == outbound() => {}
        _ => return Err("status-ring completion not delivered"),
    }
    if model.get(start + 8 * 4) != 0 {
        return Err("consumed status entry not cleared");
    }
    packet
        .submit(&outbound(), 0)
        .map_err(|_| "second submit fault")?;
    model.complete(false);
    match packet.delivery() {
        Ok(Some(d)) if !d.delivered => {}
        _ => return Err("excessive retries delivered"),
    }
    // HP is serviced before LP; the consumed buffer is fed back.
    model.receive(false, &received(), false);
    let mut high = received();
    high[30] = 0x11;
    model.receive(true, &high, false);
    match packet.receive() {
        Ok(step) if step.consumed && step.frame.as_ref().is_some_and(|f| f.bytes() == high) => {}
        _ => return Err("HP FIFO frame not received first"),
    }
    match packet.receive() {
        Ok(step) if step.frame.as_ref().is_some_and(|f| f.bytes() == received()) => {}
        _ => return Err("LP FIFO frame not received"),
    }
    if model.hp.borrow().len() != 4 || model.lp.borrow().len() != 8 {
        return Err("consumed buffers not re-posted");
    }
    // A multi-buffer chain and its continuation are dropped.
    model.receive(false, &received(), true);
    model.receive(false, &received()[..40], false);
    model.receive(false, &received(), false);
    for expected in [false, false, true] {
        match packet.receive() {
            Ok(step) if step.consumed && step.frame.is_some() == expected => {}
            _ => return Err("rs_more chain handling differs"),
        }
    }
    if !matches!(packet.receive(), Ok(step) if !step.consumed) {
        return Err("idle FIFO reported a buffer");
    }
    // The HP FIFO never runs empty, and the LP one still gets every other turn.
    for _ in 0..RX_LP {
        model.receive(false, &received(), false);
    }
    for _ in 0..2 * RX_LP {
        if model.hp.borrow().len() == RX_HP {
            model.receive(true, &high, false);
        }
        if !matches!(packet.receive(), Ok(step) if step.consumed) {
            return Err("busy FIFO reported no buffer");
        }
    }
    if model.lp.borrow().len() != RX_LP {
        return Err("a busy HP FIFO held back the LP one");
    }
    while matches!(packet.receive(), Ok(step) if step.consumed) {}
    // A two-series rate-control frame: 11 Mbps x2 then 1 Mbps x4.
    let series = crate::ath9k::rates::Series {
        rates: [3, 0, 0, 0],
        tries: [2, 4, 0, 0],
        basic: 0,
    };
    packet
        .submit_rates(&outbound(), series)
        .map_err(|_| "rate submit fault")?;
    let pushed = *model.pushed.borrow().last().ok_or("no QTXDP push")?;
    let txc: [u32; 32] = core::array::from_fn(|i| model.get(pushed + 4 * i as u32));
    if txc[13] & 0xff_0000 != (2 << 16) | (4 << 20)
        || txc[14] & 0xffff != 0x18 | (0x1b << 8)
        || (txc[18] >> 7) & 7 != 7
        || packet.idle_admissible()
    {
        return Err("rate series not carried into ctl13/14/18");
    }
    model.complete(true);
    if !matches!(packet.delivery(), Ok(Some(d)) if d.delivered) || !packet.idle_admissible() {
        return Err("rate-control frame not delivered");
    }
    // MSI service: causes read, IER killed, RXEOL masked until the end.
    *model.signal.borrow_mut() = Some(crate::ath9k::irq::Signal::new());
    if !matches!(packet.enable_interrupts(), Ok(true)) || packet.interrupt().is_none() {
        return Err("interrupts not enabled with an installed vector");
    }
    model.set(0x4038, 2);
    model.set(0x7044, 2);
    model.set(0x80, 0x12);
    model.set(0xc0, 0x12);
    match packet.service_begin() {
        Ok(Some(e)) if e.rx_lp && e.rx_eol && model.reg(irq::IER) == 0 => {}
        _ => return Err("service_begin decode/kill differs"),
    }
    if model.reg(irq::IMR) != irq::STATION_IMR & !irq::RX_EOL_ORN {
        return Err("RXEOL|RXORN not masked during service");
    }
    packet.service_end().map_err(|_| "service_end fault")?;
    if model.reg(irq::IMR) != irq::STATION_IMR || model.reg(irq::IER) != 1 {
        return Err("service_end did not restore the mask");
    }
    model.set(0x4038, 0);
    model.set(0x80, 0);
    model.set(0xc0, 0);
    packet.stop().map_err(|_| "stop fault")?;
    if !packet.reclaimed()
        || packet.phase() != Phase::Stopped
        || model.master.get()
        || model.released.borrow().len() != 16
        || model.delivered.borrow().as_slice() != [true, false]
    {
        return Err("terminal stop did not reclaim every allocation");
    }
    Ok(())
}

fn smoke_ath9k_ar9300_edma_packet_owner_tx_rx_and_stop() -> TestResult {
    let model = Model::new();
    match check_packet_path(&model) {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}

fn check_interrupts() -> Result<(), &'static str> {
    let model = Model::new();
    let port = &model;
    model.set(0x40a4, 0x5064_0000);
    let mask = irq::enable(&port, true, false).map_err(|_| "enable fault")?;
    if model.reg(irq::IMR) != 0x8180_0175
        || model.reg(0xac) != 0x00c1_0000
        || model.reg(0xa4) != 1
        || model.reg(0xa8) != 1
        || model.reg(0x2c) != (2000 << 16) | 500
        || model.reg(0x40a4) & 1 == 0
        || model.reg(0x40d4) != 7
        || model.reg(irq::IER) != 1
        || mask.imr != irq::STATION_IMR
    {
        return Err("EDMA station interrupt programming differs");
    }
    model.set(0x4038, 2);
    model.set(0x7044, 2);
    model.set(0x80, 0x41);
    model.set(0xc0, 0x41);
    let events = irq::cause(&port, mask.imr, false)
        .map_err(|_| "cause fault")?
        .ok_or("pending cause lost")?;
    if !events.rx_hp || events.rx_lp || !events.tx || events.reset() {
        return Err("ar9003_hw_get_isr RX/TX decode differs");
    }
    model.set(0x80, 0x0080_0000);
    model.set(0xc0, 0x0080_0000);
    model.set(0x8c, 0x0001_0000);
    model.set(0xa7c0, 0x1f);
    let events = irq::cause(&port, mask.imr, false)
        .map_err(|_| "cause fault")?
        .ok_or("watchdog cause lost")?;
    if events.bb_watchdog != Some(0x1f) || !events.reset() || model.reg(0xa7c0) != 0x17 {
        return Err("BB watchdog not read and reported for chip reset");
    }
    model.set(0x4038, 0);
    model.set(0x80, 0);
    model.set(0x4028, 0x1000);
    let events = irq::cause(&port, mask.imr, false)
        .map_err(|_| "cause fault")?
        .ok_or("sync cause lost")?;
    if !events.fatal
        || !model
            .writes
            .borrow()
            .ends_with(&[(0x4000, 0x100), (0x4000, 0), (0x4028, 0x1000)])
    {
        return Err("completion timeout not pulsed and reported fatal");
    }
    model.set(0x4028, 0);
    if !matches!(irq::cause(&port, mask.imr, false), Ok(None)) {
        return Err("idle cause reported");
    }
    // MCI routing: the async MCI bit reports only when MCI is enabled.
    if irq::INT_MCI != 0x200 {
        return Err("INT_MCI is not 0x200");
    }
    model.set(0x4038, 0x80);
    let events = irq::cause(&port, mask.imr, true)
        .map_err(|_| "cause fault (mci)")?
        .ok_or("mci cause lost")?;
    if !events.mci {
        return Err("async MCI bit not reported with MCI enabled");
    }
    let events = irq::cause(&port, mask.imr, false)
        .map_err(|_| "cause fault (mci off)")?
        .ok_or("mci cause lost (off)")?;
    if events.mci {
        return Err("async MCI bit reported with MCI disabled");
    }
    // MCI enabled: the async-cause mask carries the MCI bit, so the
    // engine can ever signal (`mac.c::__ath9k_hw_enable_interrupts`).
    let mask = irq::enable(&port, true, true).map_err(|_| "enable fault (mci)")?;
    if model.reg(0x403c) != 0x82 || model.reg(0x4030) != 0x82 || !mask.mci {
        return Err("async MCI bit not programmed with MCI enabled");
    }
    Ok(())
}

fn check_mci_service_begin() -> Result<(), &'static str> {
    let model = Model::new();
    // A live MCI link: AR9462 scheme + the 512-byte DMA ring, the
    // engine as `mci::setup` leaves it (ring filled, ready, awake).
    let mut dma = (&model)
        .allocate(mci::MCI_DMA_BUF_BYTES)
        .map_err(|_| "MCI DMA allocation failed")?;
    let dma_addr = dma.dma_addr().raw() as u32;
    dma.as_mut_slice().fill(mci::MCI_GPM_RSVD_PATTERN);
    let mut btcoex = super::super::btcoex::Btcoex::new(super::super::Chip::Ar9462);
    super::super::btcoex::init_scheme(&mut btcoex, true, super::super::HW_CAP_MCI);
    super::super::btcoex::init_mci(&mut btcoex);
    btcoex.mci.gpm_buf.fill(mci::MCI_GPM_RSVD_PATTERN);
    btcoex.mci.ready = true;
    btcoex.mci.gpm_len = mci::MCI_GPM_MAX_ENTRY as u32;
    btcoex.mci.bt_state = mci::BtState::Awake;
    let link = Arc::new(narf_lib::sync::IrqSafeSpinLock::new(
        super::super::btcoex::MciLink::new(btcoex, Some(Arc::new(dma))),
    ));
    // SAFETY: isolated model begins parked; no physical controller is touched.
    let mut packet =
        unsafe { Packet::prepare(&model, LOCAL, link.clone()) }.map_err(|_| "prepare fault")?;
    packet.start().map_err(|_| "start fault")?;
    *model.signal.borrow_mut() = Some(crate::ath9k::irq::Signal::new());
    if !matches!(packet.enable_interrupts(), Ok(true)) || packet.interrupt().is_none() {
        return Err("interrupts not enabled");
    }
    // The MCI async mask was programmed (the engine can ever signal).
    if model.reg(0x403c) != 0x82 {
        return Err("async MCI bit not programmed with MCI enabled");
    }
    // BT posts a coex-agent version query in GPM slot 0.
    model.set(0x4038, 0x80); // ASYNC_CAUSE: MCI bit
    model.set(mci::AR_BTCOEX_CTRL, mci::AR_BTCOEX_CTRL_MCI_MODE_EN);
    model.set(
        mci::AR_MCI_INTERRUPT_RX_MSG_RAW,
        mci::AR_MCI_INTERRUPT_RX_MSG_GPM,
    );
    let gpm = dma_addr + mci::MCI_GPM_DMA_OFFSET as u32;
    model.put(gpm, 0);
    model.put(
        gpm + 4,
        (mci::GpmSubtype::CoexAgent as u32) | ((mci::GpmCoexOpcode::VersionQuery as u32) << 8),
    );
    model.put(gpm + 8, 0);
    model.put(gpm + 12, 0);
    model.set(mci::AR_MCI_GPM_1, 1 << mci::AR_MCI_GPM_WRITE_PTR_S);
    let writes_before = model.writes.borrow().len();
    match packet.service_begin() {
        Ok(Some(events)) if events.mci => {}
        _ => return Err("service_begin did not route the MCI interrupt"),
    }
    // The version query was answered (a GPM send reached COMMAND0) and
    // the walked slot was recycled.
    if !model.writes.borrow()[writes_before..]
        .iter()
        .any(|&(r, _)| r == mci::AR_MCI_COMMAND0)
    {
        return Err("MCI version query was not answered");
    }
    if link.lock().btcoex.mci.gpm_buf[mci::MCI_GPM_COEX_B_GPM_TYPE] != mci::MCI_GPM_RSVD_PATTERN {
        return Err("walked GPM slot was not recycled");
    }
    // BT requests a calibration window in GPM slot 1 while awake: the
    // request closes the generation (Linux queues `RESET_TYPE_MCI`).
    let gpm = gpm + 16;
    model.put(gpm, 0);
    model.put(gpm + 4, mci::GpmSubtype::BtCalReq as u32);
    model.put(gpm + 8, 0);
    model.put(gpm + 12, 0);
    model.set(mci::AR_MCI_GPM_1, 2 << mci::AR_MCI_GPM_WRITE_PTR_S);
    model.set(
        mci::AR_MCI_INTERRUPT_RX_MSG_RAW,
        mci::AR_MCI_INTERRUPT_RX_MSG_GPM,
    );
    model.set(0x4038, 0x80);
    match packet.service_begin() {
        Err(Error::Access) if packet.phase() == Phase::Failed => {}
        _ => return Err("BT calibration request did not close the generation"),
    }
    Ok(())
}

fn smoke_ath9k_ar9300_edma_mci_service_begin() -> TestResult {
    match check_mci_service_begin() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}

fn smoke_ath9k_ar9300_edma_interrupt_mask_and_cause() -> TestResult {
    match check_interrupts() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}

/// In-place `ath_reset`: a FATAL cause queues a reset instead of closing
/// the owner; `ath_prepare_reset` stops RX/TX with every allocation kept,
/// the chip reset wipes the MAC, and `ath_complete_reset` re-feeds the same
/// buffers, re-writes BSSID/AID and re-enables interrupts, after which RX
/// and TX run again on the retained rings.
fn check_in_place_reset() -> Result<(), &'static str> {
    const AP: [u8; 6] = [2, 0, 0, 0, 0, 1];
    let model = Model::new();
    // SAFETY: isolated model begins parked; no physical controller is touched.
    let mut packet =
        unsafe { Packet::prepare(&model, LOCAL, no_mci_link()) }.map_err(|_| "prepare fault")?;
    let start = model.reg(Q_STATUS_RING_START);
    packet.start().map_err(|_| "start fault")?;
    packet
        .set_peer(Some((AP, 5)), 9)
        .map_err(|_| "peer fault")?;
    *model.signal.borrow_mut() = Some(crate::ath9k::irq::Signal::new());
    if !matches!(packet.enable_interrupts(), Ok(true)) {
        return Err("interrupts not enabled");
    }
    let mut posted: Vec<u32> = model
        .hp
        .borrow()
        .iter()
        .chain(model.lp.borrow().iter())
        .copied()
        .collect();
    posted.sort_unstable();
    let id = packet.submit(&outbound(), 0).map_err(|_| "submit fault")?;
    // ATH9K_INT_FATAL (PCIe completion timeout sync cause).
    model.set(0x7044, 2);
    model.set(0x4038, 0);
    model.set(0x80, 0);
    model.set(0xc0, 0);
    model.set(0x4028, 0x1000);
    if packet.service_begin().is_ok() || packet.reset_request() != Some(ResetType::FatalInt) {
        return Err("FATAL did not queue RESET_TYPE_FATAL_INT");
    }
    model.set(0x4028, 0);
    if packet.pause_for_reset() != Ok(Some(id))
        || model.master.get()
        || model.reg(irq::IER) & 1 != 0
        || model.reg(CR) & CR_RXE != 0
        || !model.released.borrow().is_empty()
        || packet.reclaimed()
        || packet.paused_port().is_none()
    {
        return Err("ath_prepare_reset did not stop DMA while keeping storage");
    }
    // ath9k_hw_chip_reset: the MAC loses its ring, FIFO, BSSID and IRQ state.
    for register in [
        Q_STATUS_RING_START,
        Q_STATUS_RING_END,
        DATABUF_SIZE,
        0x8008,
        0x800c,
        irq::IMR,
    ] {
        model.set(register, 0);
    }
    model.hp.borrow_mut().clear();
    model.lp.borrow_mut().clear();
    model.status_tail.set(0);
    packet
        .resume_after_reset()
        .map_err(|_| "ath_complete_reset fault")?;
    let mut reposted: Vec<u32> = model
        .hp
        .borrow()
        .iter()
        .chain(model.lp.borrow().iter())
        .copied()
        .collect();
    reposted.sort_unstable();
    if model.reg(Q_STATUS_RING_START) != start
        || model.reg(DATABUF_SIZE) != 4048
        || reposted != posted
        || !model.master.get()
        || model.reg(DIAG) & RX_PARK != 0
        || model.reg(0x8008) != u32::from_le_bytes([AP[0], AP[1], AP[2], AP[3]])
        || model.reg(irq::IER) != 1
        || model.reg(irq::IMR) != irq::STATION_IMR
        || packet.reset_request().is_some()
        || packet.phase() != Phase::Running
    {
        return Err("ath_complete_reset did not restart the retained engines");
    }
    model.receive(true, &received(), false);
    match packet.receive() {
        Ok(step) if step.frame.as_ref().is_some_and(|f| f.bytes() == received()) => {}
        _ => return Err("RX did not restart"),
    }
    let next = packet
        .submit(&outbound(), 0)
        .map_err(|_| "post-reset submit")?;
    model.complete(true);
    if !matches!(packet.delivery(), Ok(Some(d)) if d.id == next && d.delivered) {
        return Err("TX did not restart on the reset status ring");
    }
    model.set(0x80, 0);
    model.set(0xc0, 0);
    packet.stop().map_err(|_| "stop fault")?;
    if !packet.reclaimed() || model.released.borrow().len() != 16 {
        return Err("terminal stop after reset did not reclaim");
    }
    Ok(())
}

fn smoke_ath9k_ar9300_in_place_reset_keeps_rings_and_restarts_rx_tx() -> TestResult {
    match check_in_place_reset() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}

/// AR9462 WoW on an associated AR9003 station: `ath9k_suspend` switches
/// the interrupt mask to BMISS and holds service without closing the
/// generation; `ath9k_resume` restores the saved mask and queues the
/// RX-inactivity in-place reset, which restarts RX on the retained rings
/// with the association intact.
fn check_wow_station() -> Result<(), &'static str> {
    use crate::ath9k::station::{self, tests::Env, Dispatch, Radio};
    use core::sync::atomic::{AtomicBool, AtomicU64};
    const AP: [u8; 6] = [2, 0, 0, 0, 0, 1];
    let model = Model::new();
    // SAFETY: isolated model begins parked; no physical controller is touched.
    let packet =
        unsafe { Packet::prepare(&model, LOCAL, no_mci_link()) }.map_err(|_| "prepare fault")?;
    *model.signal.borrow_mut() = Some(crate::ath9k::irq::Signal::new());
    let env = Arc::new(Env {
        now: AtomicU64::new(1_000),
        entropy: AtomicBool::new(true),
    });
    let mut radio: Radio<&Model, Arc<Env>, Dispatch<&Model>> =
        Radio::new(Dispatch::from(packet), LOCAL, -100, env.clone());
    radio.start().map_err(|_| "station start")?;
    radio.__test_open(narf_wireless::association::ObservedBss {
        bss: narf_wireless::association::Bss {
            bssid: AP,
            ssid: b"narf-ar9462".to_vec(),
            channel: 1,
            band: None,
            signal_dbm: Some(-40),
            capability: 1,
            beacon_interval: 100,
            information_elements: Vec::new(),
        },
        ap_rsne: None,
        ap_rsnxe: None,
        rates: 0xf,
        basic_rates: 0x3,
    });
    if radio.wow_admissible() != Some(AP) {
        return Err("associated station not WoW-admissible");
    }
    if radio.wow_suspend() != Ok(AP)
        || model.reg(irq::IMR) != irq::WOW_IMR
        || model.reg(irq::IER) != 1
        || radio.poll() != Err(station::Error::Busy)
        || radio.ready()
        || radio.terminal()
        || radio.peer() != Some(AP)
    {
        return Err("ath9k_suspend did not arm BMISS-only and hold the generation");
    }
    env.now.store(60_000, core::sync::atomic::Ordering::Release);
    radio.wow_resume().map_err(|_| "ath9k_resume fault")?;
    if model.reg(irq::IMR) != irq::STATION_IMR
        || radio.reset_pending() != Some(station::ResetType::RxInactive)
        || radio.terminal()
    {
        return Err("ath9k_resume did not restore the mask and queue the RX restart");
    }
    if radio.pause_for_reset() != Ok(station::ResetType::RxInactive) || model.master.get() {
        return Err("in-place reset after WoW did not pause");
    }
    for register in [
        Q_STATUS_RING_START,
        Q_STATUS_RING_END,
        DATABUF_SIZE,
        irq::IMR,
    ] {
        model.set(register, 0);
    }
    model.hp.borrow_mut().clear();
    model.lp.borrow_mut().clear();
    model.status_tail.set(0);
    radio
        .resume_after_reset()
        .map_err(|_| "in-place reset after WoW did not resume")?;
    if radio.terminal()
        || radio.peer() != Some(AP)
        || !radio.ready()
        || model.hp.borrow().len() != 4
        || model.lp.borrow().len() != 8
        || !model.master.get()
        || model.reg(irq::IMR) != irq::STATION_IMR
    {
        return Err("WoW resume lost the generation or RX did not restart");
    }
    radio.stop().map_err(|_| "stop")?;
    Ok(())
}

fn smoke_ath9k_ar9462_wow_suspend_resume_keeps_generation() -> TestResult {
    match check_wow_station() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}

kernel_test_in!(
    "drivers/wireless/ath9k/ar9003",
    smoke_ath9k_ar9462_wow_suspend_resume_keeps_generation
);
kernel_test_in!(
    "drivers/wireless/ath9k/ar9003",
    smoke_ath9k_ar9300_edma_packet_owner_tx_rx_and_stop
);
kernel_test_in!(
    "drivers/wireless/ath9k/ar9003",
    smoke_ath9k_ar9300_in_place_reset_keeps_rings_and_restarts_rx_tx
);
kernel_test_in!(
    "drivers/wireless/ath9k/ar9003",
    smoke_ath9k_ar9300_edma_interrupt_mask_and_cause
);
kernel_test_in!(
    "drivers/wireless/ath9k/ar9003",
    smoke_ath9k_ar9300_edma_mci_service_begin
);

mod mci_duty;

/// These are actual posted EDMA buffers and Packet::receive, not scanner
/// callbacks. The format-only N48A marker grants no physical RF measurement.
fn smoke_ath9k_ar9485_native_edma_observations_follow_descriptor_admission() -> TestResult {
    use super::super::antenna::{
        self,
        tests::{device, fixture, history},
    };
    let run = || -> Result<(), &'static str> {
        let (profile, grant, _) = fixture(device(), 0xc0).map_err(|_| "qualification fixture")?;
        let model = Model::new();
        model.set(0x9e28, 0x13ef_0200);
        model.set(0x8058, 1);
        let shared = antenna::Shared::new(profile);
        let binding = shared
            .bind(&&model, grant, profile)
            .map_err(|_| "antenna bind")?;
        *model.antenna.borrow_mut() = Some(binding);
        // SAFETY: isolated parked RAM target, sole retained coherent owner.
        let mut packet =
            unsafe { Packet::prepare(&model, LOCAL, no_mci_link()) }.map_err(|_| "prepare")?;
        packet.start().map_err(|_| "start")?;
        let frame = received();
        let empty = packet.receive().map_err(|_| "empty descriptor")?;
        if empty.consumed || empty.frame.is_some() || history(&shared) != (0, 0, true) {
            return Err("unfinished descriptor supplied an observation");
        }
        // CRC failure, a split start and its continuation cannot contribute.
        for (ant, more, status) in [
            (1, false, 1),
            (2, true, 3),
            (3, false, 3),
            (4, false, 0x10003),
        ] {
            model.antenna_receive(true, &frame, [40, 20, 0x18], ant, more, status);
            let step = packet.receive().map_err(|_| "rejected receive")?;
            if !step.consumed || step.frame.is_some() || history(&shared) != (0, 0, true) {
                return Err("rejected/split EDMA supplied antenna observation");
            }
        }
        for ant in [1, 2, 3] {
            model.antenna_receive(ant != 2, &frame, [40, 20, 0x18], ant, false, 3);
            if packet
                .receive()
                .map_err(|_| "admitted receive")?
                .frame
                .is_none()
            {
                return Err("valid native frame lost descriptor admission");
            }
        }
        if history(&shared) != (3, 0, true) || model.reg(0x8058) != 3 {
            return Err("validated sidecar was not applied once before descriptor repost");
        }
        // Three valid samples already counted. Negative raw RSSI0x80 must
        // not advance the source window, despite valid descriptor admission.
        model.antenna_receive(true, &frame, [0x80, 20, 0x18], 3, false, 3);
        packet.receive().map_err(|_| "signed native observation")?;
        for _ in 0..508 {
            model.antenna_receive(true, &frame, [40, 20, 0x18], 3, false, 3);
            packet.receive().map_err(|_| "native scan window")?;
        }
        if model.reg(0x9e28) != 0x13ef_0200 {
            return Err("negative/duplicate/rejected sidecar advanced scanner window");
        }
        model.antenna_receive(true, &frame, [40, 20, 0x18], 3, false, 3);
        packet.receive().map_err(|_| "native decision")?;
        if model.reg(0x9e28) != 0x0def_0200 {
            return Err(
                "native RSSI_ctl/config bits did not compose literal LNA/gain/bias decision",
            );
        }
        packet.stop().map_err(|_| "stop")?;
        if history(&shared) != (3, 0, false) {
            return Err("DMA stop retained live observations");
        }
        Ok(())
    };
    run().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/ath9k/ar9485/antenna",
    smoke_ath9k_ar9485_native_edma_observations_follow_descriptor_admission
);

fn smoke_ath9k_ar9485_native_edma_revoked_qualification_keeps_dma_owned() -> TestResult {
    use super::super::antenna::{
        self,
        tests::{device, fixture, history},
    };
    let run = || -> Result<(), &'static str> {
        let (profile, grant, cap) = fixture(device(), 0xc0).map_err(|_| "qualification fixture")?;
        let model = Model::new();
        model.set(0x9e28, 0x13ef_0200);
        model.set(0x8058, 1);
        let shared = antenna::Shared::new(profile);
        *model.antenna.borrow_mut() = Some(
            shared
                .bind(&&model, grant, profile)
                .map_err(|_| "binding")?,
        );
        // SAFETY: isolated parked RAM target, sole retained coherent owner.
        let mut packet =
            unsafe { Packet::prepare(&model, LOCAL, no_mci_link()) }.map_err(|_| "prepare")?;
        packet.start().map_err(|_| "start")?;
        let address = model.hp.borrow()[0];
        model.antenna_receive(true, &received(), [40, 20, 0x18], 1, false, 3);
        let writes = model.writes.borrow().len();
        cap.revoke();
        if !matches!(packet.receive(), Err(Error::Access))
            || packet.phase() != Phase::Failed
            || packet.reset_request() != Some(ResetType::Calibration)
            || model.get(address + 44) != 3
            || model.hp.borrow().len() != RX_HP - 1
            || !model.released.borrow().is_empty()
            || model.writes.borrow().len() != writes
            || history(&shared) != (0, 0, false)
        {
            return Err(
                "revoked observer cleared/reposted DMA, wrote hardware or committed history",
            );
        }
        // The failed generation deliberately retains all published buffers.
        // This fixture does not assert physical cleanup under a dead record.
        drop(packet);
        if !model.released.borrow().is_empty() {
            return Err("failed owner released uncertain DMA");
        }
        Ok(())
    };
    run().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}

fn smoke_ath9k_ar9565_native_edma_default_antenna_requires_current_source_and_valid_status(
) -> TestResult {
    use super::super::antenna::{
        self,
        tests::{device, fixture, history},
    };
    let run = || -> Result<(), &'static str> {
        let id = narf_bus::DeviceId {
            device: 0x0036,
            ..device()
        };
        let (profile, grant, cap) = fixture(id, 0).map_err(|_| "N65A native antenna fixture")?;
        let model = Model::new();
        model.set(0x9e28, 0x126f0600);
        model.set(0x8058, 1);
        let shared = antenna::Shared::new(profile);
        *model.antenna.borrow_mut() = Some(
            shared
                .bind(&&model, grant, profile)
                .map_err(|_| "N65A native binding")?,
        );
        // SAFETY: isolated parked RAM EDMA target, no physical radio proof.
        let mut packet = unsafe { Packet::prepare(&model, LOCAL, no_mci_link()) }
            .map_err(|_| "N65A native packet")?;
        packet.start().map_err(|_| "N65A native start")?;
        let frame = received();
        model.antenna_receive(true, &frame, [40, 20, 0x18], 2, false, 1);
        packet.receive().map_err(|_| "N65A CRC rejection")?;
        if history(&shared) != (0, 0, true) || model.reg(0x8058) != 1 {
            return Err("rejected native EDMA status advanced default antenna");
        }
        for _ in 0..3 {
            model.antenna_receive(true, &frame, [40, 20, 0x18], 2, false, 3);
            if packet
                .receive()
                .map_err(|_| "N65A admitted native observation")?
                .frame
                .is_none()
            {
                return Err("N65A valid legacy frame lost native admission");
            }
        }
        if history(&shared) != (2, 0, true)
            || model.reg(0x8058) != 2
            || model.reg(0x9e28) != 0x126f0600
        {
            return Err("N65A default tracker ran group2 scan/manual BT mutation");
        }
        cap.revoke();
        model.antenna_receive(true, &frame, [40, 20, 0x18], 3, false, 3);
        if packet.receive().is_ok() || !model.released.borrow().is_empty() || history(&shared).2 {
            return Err("N65A source loss reposted/freed DMA or kept RX antenna authority");
        }
        Ok(())
    };
    run().map_or_else(TestResult::Fail, |_| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/ath9k/ar9003",
    smoke_ath9k_ar9565_native_edma_default_antenna_requires_current_source_and_valid_status
);
kernel_test_in!(
    "drivers/wireless/ath9k/ar9485/antenna",
    smoke_ath9k_ar9485_native_edma_revoked_qualification_keeps_dma_owned
);

/// Use the existing resettable controller model and production pause/MAC
/// tail/resume paths. Modeled register loss is the same explicit event as
/// check_in_place_reset; this proves no physical PCI/PHY calibration fact.
fn smoke_ath9k_ar9485_controller_reset_restores_saved_default_and_retained_history() -> TestResult {
    use super::super::antenna::{
        self,
        tests::{device, factory, fixture, history, sampled_history},
        Qualified,
    };
    let run = || -> Result<(), &'static str> {
        let (image, identity) = factory(0xc0);
        let (profile, grant, _) = fixture(device(), 0xc0).map_err(|_| "reset fixture")?;
        let model = Model::new();
        let raw = &model;
        model.set(0x9e28, 0x13ef_0200);
        model.set(0x8058, 1);
        let shared = antenna::Shared::new(profile);
        let old = shared
            .bind(&raw, grant.clone(), profile)
            .map_err(|_| "reset bind")?;
        *model.antenna.borrow_mut() = Some(old.clone());
        // SAFETY: isolated parked RAM controller, sole coherent DMA owner.
        let mut packet = unsafe { Packet::prepare(&model, identity.mac, no_mci_link()) }
            .map_err(|_| "reset prepare")?;
        let ring = model.reg(Q_STATUS_RING_START);
        packet.start().map_err(|_| "reset start")?;
        let mut posted: Vec<u32> = model
            .hp
            .borrow()
            .iter()
            .chain(model.lp.borrow().iter())
            .copied()
            .collect();
        posted.sort_unstable();
        for ant in [1, 2, 3, 1, 2] {
            model.antenna_receive(true, &received(), [40, 20, 0x18], ant, false, 3);
            if packet
                .receive()
                .map_err(|_| "reset history RX")?
                .frame
                .is_none()
            {
                return Err("reset valid descriptor rejected");
            }
        }
        if history(&shared) != (3, 2, true) || model.reg(0x8058) != 3 {
            return Err("reset lacked actual selected default/mismatch history");
        }
        let before = sampled_history(&shared);
        let pending = model.hp.borrow()[0];
        model.antenna_receive(true, &received(), [40, 20, 0x18], 7, false, 3);
        if packet.pause_for_reset() != Ok(None)
            || model.master.get()
            || history(&shared) != (3, 2, false)
            || sampled_history(&shared) != before
            || model.get(pending + 44) != 0
            || !model.released.borrow().is_empty()
        {
            return Err("reset pause consumed old metadata, lost history or released DMA");
        }
        let qualified = Qualified::new(&raw, &grant);
        let saved = qualified
            .capture_default()
            .map_err(|_| "save actual default")?;
        // Existing controller-model reset event: hardware drops ring/FIFO,
        // default and MAC state. Fresh PHY/board base is modeled explicitly.
        for reg in [
            Q_STATUS_RING_START,
            Q_STATUS_RING_END,
            DATABUF_SIZE,
            0x8008,
            0x800c,
            irq::IMR,
            0x8058,
        ] {
            model.set(reg, 0);
        }
        model.hp.borrow_mut().clear();
        model.lp.borrow_mut().clear();
        model.status_tail.set(0);
        model.set(0xa20c, 1);
        model.set(0x9e28, 0x13ef_0200);
        let (same, fresh, _) =
            fixture(device(), 0xc0).map_err(|_| "fresh reset qualification fixture")?;
        let qualified = Qualified::new(&raw, &fresh);
        qualified
            .prepare_mac(&identity, &image, identity.mac, false, Some(saved))
            .map_err(|_| "saved default reset tail")?;
        if saved != 3 || model.reg(0x8058) != 3 || sampled_history(&shared) != before {
            return Err("reset tail changed logical history or lost actual default");
        }
        let next = shared
            .bind(&raw, fresh, same)
            .map_err(|_| "fresh reset bind")?;
        *model.antenna.borrow_mut() = Some(next);
        if old.resume(&raw) != Err(Error::State) {
            return Err("old reset binding adopted fresh installed state");
        }
        packet.resume_after_reset().map_err(|_| "reset resume")?;
        let mut reposted: Vec<u32> = model
            .hp
            .borrow()
            .iter()
            .chain(model.lp.borrow().iter())
            .copied()
            .collect();
        reposted.sort_unstable();
        if reposted != posted
            || model.reg(Q_STATUS_RING_START) != ring
            || history(&shared) != (3, 2, true)
            || sampled_history(&shared) != before
            || !model.released.borrow().is_empty()
        {
            return Err("reset resume replaced DMA or reset retained scanner/default history");
        }
        let empty = packet.receive().map_err(|_| "discarded old prefix")?;
        if empty.consumed || empty.frame.is_some() || sampled_history(&shared) != before {
            return Err("old completed metadata replayed after reset");
        }
        model.antenna_receive(false, &received(), [40, 20, 0x18], 2, false, 3);
        packet.receive().map_err(|_| "post-reset RX")?;
        if history(&shared) != (2, 0, true) || model.reg(0x8058) != 2 {
            return Err("post-reset third mismatch lost original source counter");
        }
        packet.stop().map_err(|_| "reset terminal stop")?;
        if !packet.reclaimed() || history(&shared) != (2, 0, false) {
            return Err("reset terminal stop did not close observation/DMA owner");
        }
        Ok(())
    };
    run().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/ath9k/ar9485/antenna",
    smoke_ath9k_ar9485_controller_reset_restores_saved_default_and_retained_history
);
