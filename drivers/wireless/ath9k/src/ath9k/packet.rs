// SPDX-License-Identifier: ISC
// Linux driver family: drivers/net/wireless/ath/ath9k/. See LICENSES.md.

/*
 * Copyright (c) 2008-2011 Atheros Communications Inc.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
//! Retained AR9285 non-EDMA ownership. Rings end in NULL, never self-link.
use super::descriptor::{self, Mpdu, TxStatus, WORDS};
#[cfg(feature = "module")]
use crate::ath9k::platform::compat::{narf_io, narf_scheduler, narf_time};
use alloc::vec::Vec;
use narf_io::DmaBuffer;
const STRIDE: usize = 128; // a96-byte descriptor never straddles a4KiB boundary.
const _: () = assert!(descriptor::BYTES <= STRIDE && 4096 % STRIDE == 0);
const RX_DEPTH: usize = 8;
const _: () = assert!(RX_DEPTH <= super::station::RX_STEP);
const TX_DEPTH: usize = 2;
const RXDP: u64 = 0xc;
const CR: u64 = 8;
const QTXDP: u64 = 0x800;
const QTXE: u64 = 0x840;
const QTXD: u64 = 0x880;
const QSTS: u64 = 0xa00;
const DIAG: u64 = 0x8048;
const RX_PARK: u32 = 0x0200_0020;
/// `reg.h::AR_RX_FILTER`; `ath_stoprecv` clears it before RX DMA stop.
const RX_FILTER: u64 = 0x803c;
/// Station filter (`mac::peer_clocked`): UCAST|MCAST|BCAST|BEACON.
pub(super) const RX_FILTER_STATION: u32 = 0x17;
/// Monitor filter (`ath_calcrxfilter` for a monitor opmode with
/// FIF_CONTROL): UCAST|MCAST|BCAST|CONTROL|BEACON|PROM|PROBEREQ.
pub(super) const RX_FILTER_MONITOR: u32 = 0x7f;
/// `reg.h::AR_PCU_MISC` with `AR_PCU_FORCE_QUIET_COLL | AR_PCU_CLEAR_VMF`.
const PCU_MISC: u64 = 0x8120;
const PCU_QUIET: u32 = 0x0004_0000 | 0x0100_0000;
/// `reg.h::AR_DIAG_FORCE_CH_IDLE_HIGH`.
const DIAG_IDLE_HIGH: u32 = 0x0100_0000;
/// `reg.h::AR_D_GBL_IFS_MISC` / `AR_D_GBL_IFS_MISC_IGNORE_BACKOFF`.
const IFS_MISC: u64 = 0x10f0;
const IGNORE_BACKOFF: u32 = 0x1000_0000;
/// `ATH9K_NUM_TX_QUEUES`; `AR_Q_TXD_M` covers all ten DCUs.
const QUEUES: u64 = 10;
/// `hw.h::AH_RX_STOP_DMA_TIMEOUT / AH_TIME_QUANTUM` polls of 10 us.
const RX_STOP_POLLS: u32 = 1000;
/// `mac.c::ath9k_hw_abort_tx_dma` per-QCU `maxdelay` polls (full-rate channel).
const TX_ABORT_POLLS: u32 = 1000;
/// `reg.h::AR_MACMISC` / `AR_DMADBG_7` (RX DMA hang observation).
const MACMISC: u64 = 0x0058;
const DMADBG_7: u64 = 0x00fc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Error {
    State,
    Busy,
    Access,
    Address,
    Memory,
    Descriptor,
    Packet,
    Timeout,
}

#[path = "packet/periodic.rs"]
mod periodic_owner;
#[cfg(feature = "kernel-test")]
#[path = "packet/tests.rs"]
pub(super) mod tests;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    Prepared,
    Running,
    Failed,
    Stopped,
}
pub(super) trait Port {
    /// MAC clock of the prepared chip (`ath9k_hw_set_clockrate`).
    fn mac_clock(&self) -> super::mac::Clock {
        super::mac::Clock::Ofdm2g
    }
    /// Factory `txMask` used for `set11nChainSel`; single-chain by default.
    fn tx_chainmask(&self) -> u8 {
        1
    }
    /// One AR9287 long-calibration step (`ar9287_hw_olc_temp_compensation`)
    /// under the current physical source; other profiles have none.
    fn long_calibration(&self) -> Result<Option<i32>, Error> {
        Err(Error::State)
    }
    /// Actual fresh calibrated physical owner. RXD has no channel field.
    fn frequency_mhz(&self) -> u16 {
        2412
    }
    /// `channels::bit` mask of the primaries this owner may retune to.
    fn channel_mask(&self) -> u64 {
        1
    }
    fn geometry(&self) -> super::channel_width::Geometry {
        super::channel_width::Geometry::from_frequency_dual(self.frequency_mhz())
            .expect("prepared physical primary")
    }
    /// Private exact AR9485 RX continuation. Unknown ports cannot fabricate
    /// antenna ownership from advertised capabilities or register offsets.
    fn ar9003_antenna(&self) -> Option<super::ar9003::antenna::Binding> {
        None
    }
    fn manual_scope(&self) -> Option<alloc::sync::Arc<super::ar9003::antenna::manual::Latch>> {
        None
    }
    fn ar9003_ani_bound(&self) -> bool {
        false
    }
    fn ar9003_ani_service(&self, _eligible: bool) -> Result<(), Error> {
        Ok(())
    }
    fn ar9003_ani_beacon(&self, _rssi: i8) {}
    fn ar9003_ani_epoch(&self) {}
    /// A calibrated AR9462/AR9565 power transition, before MCI publishes
    /// concurrent priorities. `false` means this port has no such measured
    /// native program; no register/flag authority is inferred from RSSI.
    fn mci_concurrent(&self, _enabled: bool) -> Result<bool, Error> {
        Ok(false)
    }
    /// The native retained record encloses the whole timed coexistence
    /// operation, including priority writes after a power transition.
    fn coex_access<T>(
        &self,
        active: bool,
        action: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.access(active, action)
    }
    fn ps_request(&self) -> Option<super::ps::Request> {
        self.ht_grant().map(|base| super::ps::request(&base))
    }
    /// A private current N46S observation, never a caller-supplied sleep bit.
    fn mci_network_sleep(&self) -> Result<Option<super::ar9003::ps::NetworkSleep>, Error> {
        Ok(None)
    }
    fn periodic_grant(&self) -> Option<alloc::sync::Arc<super::periodic::Grant>> {
        None
    }
    fn bind_periodic(
        &self,
        _source: &alloc::sync::Arc<super::periodic::Grant>,
    ) -> Result<(), Error> {
        Err(Error::State)
    }
    fn periodic_initial(
        &self,
    ) -> Result<
        (
            super::calibration::Report,
            Option<super::calibration::wide::WideReport>,
        ),
        Error,
    > {
        Err(Error::State)
    }
    fn periodic_read(&self, _register: u64) -> Result<u32, Error> {
        Err(Error::State)
    }
    fn periodic_write(&self, _register: u64, _value: u32) -> Result<(), Error> {
        Err(Error::State)
    }
    fn periodic_install(&self, _live: super::periodic::Live) -> Result<(), Error> {
        Err(Error::State)
    }
    fn periodic_failed(&self) {}
    /// True only after actual current P/native dynamic receipt validation.
    /// Default profiles retain exact original initial coefficient checks.
    fn periodic_current(&self) -> Result<bool, Error> {
        Ok(false)
    }
    fn ps_grant(&self) -> Option<alloc::sync::Arc<super::ps::Grant>> {
        None
    }
    /// Actual bound/current S1 program, not an advertised desired setting.
    /// Qualified ISR kill/resume may hold IER0 or1; ordinary HT stays IER0.
    fn station_ps_current(&self) -> Result<bool, Error> {
        Ok(false)
    }
    fn bind_ps(&self, _grant: &alloc::sync::Arc<super::ps::Grant>) -> Result<(), Error> {
        Err(Error::State)
    }
    fn network_sleep(&self) -> Result<(), Error> {
        Err(Error::State)
    }
    fn tx_ba_grant(&self) -> Option<alloc::sync::Arc<super::tx_ba::Grant>> {
        None
    }
    fn ht_grant(&self) -> Option<alloc::sync::Arc<super::ht::Grant>> {
        None
    }
    fn rx_ba_grant(&self) -> Option<alloc::sync::Arc<super::rx_ba::Grant>> {
        None
    }
    fn qos_grant(&self) -> Option<alloc::sync::Arc<super::qos::Grant>> {
        None
    }
    fn transmit_allowed(&self) -> Result<(), Error>;
    /// Actual CPU payload/descriptor access occurs in current device invocation.
    fn access<T>(
        &self,
        active: bool,
        operation: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error>;
    fn read(&self, register: u64) -> Result<u32, Error>;
    fn write(&self, register: u64, value: u32) -> Result<(), Error>;
    fn allocate(&self, bytes: usize) -> Result<DmaBuffer, Error>;
    fn master(&self, enabled: bool) -> Result<(), Error>;
    fn now_us(&self) -> u64;
    /// Linux `udelay` between DMA-stop polls.
    fn delay_us(&self, us: u64) {
        narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_us(us));
    }
    /// Receive every packet allocation after a quiescence proof. The native
    /// port frees them; a model may retain them to observe late device access.
    fn release(&self, buffers: Vec<DmaBuffer>) {
        drop(buffers);
    }
    /// The flush-read proof needs PCIe ordering: a read completion may pass
    /// earlier posted DMA writes only with Relaxed Ordering enabled.
    fn ordered(&self) -> bool {
        true
    }
    /// Wake source when this function's MSI vector is installed. `None`
    /// keeps the owner on scheduled polling (no INTx route is claimed).
    fn interrupt(&self) -> Option<alloc::sync::Arc<super::irq::Signal>> {
        None
    }
    /// Open (or close) message delivery after (or before) the chip masks.
    fn deliver(&self, _enabled: bool) -> Result<(), Error> {
        Ok(())
    }
}
struct Memory(DmaBuffer);
impl Memory {
    fn address(&self) -> u32 {
        self.0.dma_addr().raw() as u32
    }
    fn sync(&self) {
        self.0.sync(0, self.0.len());
        narf_driver_macros::barrier::dma_mb();
    }
    fn word(&self, byte: usize) -> Result<u32, Error> {
        if byte & 3 != 0 || byte.checked_add(4).is_none_or(|end| end > self.0.len()) {
            return Err(Error::Address);
        }
        // SAFETY: complete aligned dword in this owned CPU map, never DMA cast.
        Ok(u32::from_le(unsafe {
            self.0.cpu_ptr_at::<u32>(byte as u64).read_volatile()
        }))
    }
    fn put(&self, byte: usize, value: u32) -> Result<(), Error> {
        if byte & 3 != 0 || byte.checked_add(4).is_none_or(|end| end > self.0.len()) {
            return Err(Error::Address);
        }
        // SAFETY: checked owned CPU map; caller owns descriptor mutation phase.
        unsafe {
            self.0
                .cpu_mut_ptr_at::<u32>(byte as u64)
                .write_volatile(value.to_le());
        }
        Ok(())
    }
    fn words(&self, slot: usize) -> Result<[u32; WORDS], Error> {
        let start = slot.checked_mul(STRIDE).ok_or(Error::Address)?;
        let mut result = [0; WORDS];
        for (word, value) in result.iter_mut().enumerate() {
            *value = self.word(start + word * 4)?;
        }
        Ok(result)
    }
    fn put_words(&self, slot: usize, words: &[u32; WORDS]) -> Result<(), Error> {
        let start = slot.checked_mul(STRIDE).ok_or(Error::Address)?;
        for (word, value) in words.iter().copied().enumerate() {
            self.put(start + word * 4, value)?;
        }
        Ok(())
    }
    fn write_bytes(&self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() > self.0.len() {
            return Err(Error::Address);
        }
        for (index, value) in bytes.iter().copied().enumerate() {
            // SAFETY: validated byte extent in this retained CPU allocation.
            unsafe {
                self.0
                    .cpu_mut_ptr_at::<u8>(index as u64)
                    .write_volatile(value);
            }
        }
        Ok(())
    }
    fn bytes(&self, length: usize) -> Result<Vec<u8>, Error> {
        if length > self.0.len() {
            return Err(Error::Address);
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(length).map_err(|_| Error::Memory)?;
        for index in 0..length {
            // SAFETY: complete payload extent in retained CPU map after sync.
            bytes.push(unsafe { self.0.cpu_ptr_at::<u8>(index as u64).read_volatile() });
        }
        Ok(bytes)
    }
}
struct Storage {
    tx: Memory,
    rx: Memory,
    tx_bytes: Vec<Memory>,
    rx_bytes: Vec<Memory>,
    retired_tx: Option<Memory>,
}
impl Storage {
    fn allocate(port: &impl Port) -> Result<Self, Error> {
        let mut blocks: Vec<Memory> = Vec::new();
        for length in [TX_DEPTH * STRIDE, RX_DEPTH * STRIDE]
            .into_iter()
            .chain(core::iter::repeat_n(descriptor::MAX_MPDU + 2, TX_DEPTH))
            .chain(core::iter::repeat_n(descriptor::RX_BYTES, RX_DEPTH))
        {
            let buffer = port.allocate(length)?;
            let address = buffer.dma_addr().raw();
            if buffer.len() < length
                || address == 0
                || address & 127 != 0
                || address
                    .checked_add(buffer.len() as u64 - 1)
                    .is_none_or(|end| end > u64::from(u32::MAX))
                || blocks.iter().any(|old| {
                    address < u64::from(old.address()) + old.0.len() as u64
                        && u64::from(old.address()) < address + buffer.len() as u64
                })
            {
                return Err(Error::Address);
            }
            blocks.push(Memory(buffer));
        }
        let mut blocks = blocks.into_iter();
        Ok(Self {
            tx: blocks.next().ok_or(Error::Memory)?,
            rx: blocks.next().ok_or(Error::Memory)?,
            tx_bytes: blocks.by_ref().take(TX_DEPTH).collect(),
            rx_bytes: blocks.collect(),
            retired_tx: None,
        })
    }
    /// Grow only under a current v4 source and a completely idle TX owner.
    /// Retain the old QTXDP-reachable ring until the final full DMA proof.
    fn expand(&mut self, port: &impl Port, depth: usize) -> Result<(), Error> {
        if depth <= self.tx_bytes.len() {
            return Ok(());
        }
        if depth > super::tx_ba::MAX_MEMBERS || self.retired_tx.is_some() {
            return Err(Error::State);
        }
        let mut fresh: Vec<Memory> = Vec::new();
        for length in core::iter::once(depth * STRIDE).chain(core::iter::repeat_n(
            descriptor::MAX_MPDU + 2,
            depth - self.tx_bytes.len(),
        )) {
            let buffer = port.allocate(length)?;
            let address = buffer.dma_addr().raw();
            if buffer.len() < length
                || address == 0
                || address & 127 != 0
                || address
                    .checked_add(buffer.len() as u64 - 1)
                    .is_none_or(|end| end > u64::from(u32::MAX))
                || core::iter::once(&self.tx)
                    .chain(core::iter::once(&self.rx))
                    .chain(self.tx_bytes.iter())
                    .chain(self.rx_bytes.iter())
                    .chain(fresh.iter())
                    .any(|old| {
                        address < u64::from(old.address()) + old.0.len() as u64
                            && u64::from(old.address()) < address + buffer.len() as u64
                    })
            {
                return Err(Error::Address);
            }
            fresh.push(Memory(buffer));
        }
        let mut fresh = fresh.into_iter();
        let ring = fresh.next().ok_or(Error::Memory)?;
        for slot in 0..depth {
            ring.put_words(slot, &[0; WORDS])?;
        }
        ring.sync();
        self.retired_tx = Some(core::mem::replace(&mut self.tx, ring));
        self.tx_bytes.extend(fresh);
        Ok(())
    }
}
struct Pending {
    slot: usize,
    id: u64,
    length: usize,
    group: bool,
    words: [u32; WORDS],
    deadline: u64,
    original: Vec<u8>,
    dma: Vec<u8>,
    queue: u64,
}
struct PairPending {
    slots: Vec<usize>,
    id: u64,
    words: Vec<[u32; WORDS]>,
    originals: Vec<Vec<u8>>,
    dma: Vec<Vec<u8>>,
    seq: Vec<u16>,
    deadline: u64,
}
pub(super) struct PairDelivery {
    pub id: u64,
    pub originals: Vec<Vec<u8>>,
    pub acked: Vec<bool>,
    pub feedback: super::rates::Feedback,
}
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Delivery {
    pub id: u64,
    pub delivered: bool,
    pub bytes: Vec<u8>,
    pub feedback: super::rates::Feedback,
}
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ReceiveStep {
    pub consumed: bool,
    pub frame: Option<Mpdu>,
}
pub(super) struct Packet<P: Port> {
    port: P,
    storage: Option<Storage>,
    phase: Phase,
    published: bool,
    local: [u8; 6],
    serial: u64,
    next_tx: usize,
    pending: Option<Pending>,
    pair: Option<PairPending>,
    head: usize,
    tail: usize,
    held: Option<usize>,
    next_rx: [Option<usize>; RX_DEPTH],
    ht: Option<super::ht::Profile>,
    slot_us: u32,
    edca: Option<u32>,
    qos: Option<super::qos::Profile>,
    ba: bool,
    tx_ba: bool,
    monitor: bool,
    reclaimed: bool,
    ps: Option<alloc::sync::Arc<super::ps::Grant>>,
    ps_irq_created: bool,
    irq: Option<super::irq::Mask>,
    full_imr: u32,
    periodic: Option<super::periodic::Owner>,
    periodic_checked: bool,
}
impl<P: Port> core::fmt::Debug for Packet<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ar9285Packet")
            .field("phase", &self.phase)
            .field("published", &self.published)
            .finish_non_exhaustive()
    }
}
impl<P: Port> Drop for Packet<P> {
    fn drop(&mut self) {
        if self.published {
            core::mem::forget(self.storage.take());
        }
    }
}
impl<P: Port> Packet<P> {
    /// # Safety
    /// The same serialized owner identified and calibrated this AR9285, reset
    /// the complete key cache and configured legacy station MAC/queue0 while
    /// BME, RX, all TX queues and IRQ delivery remained off. No inherited DMA
    /// may refer to these fresh mappings. No other actor can start the engines.
    pub(super) unsafe fn prepare(port: P, local: [u8; 6]) -> Result<Self, Error> {
        let frequency = port.frequency_mhz();
        if !(2412..=2472).contains(&frequency) || (frequency - 2412) % 5 != 0 {
            return Err(Error::Packet);
        }
        if local[0] & 1 != 0 || local == [0; 6] {
            return Err(Error::Packet);
        }
        if port.read(CR)? & 4 != 0
            || port.read(QTXE)? & 0x3ff != 0
            || port.read(0x24)? & 1 != 0
            || port.read(DIAG)? & RX_PARK != RX_PARK
        {
            return Err(Error::State);
        }
        let storage = Storage::allocate(&port)?;
        let mut next_rx = [None; RX_DEPTH];
        port.access(false, || {
            for slot in 0..TX_DEPTH {
                storage.tx.put_words(slot, &[0; WORDS])?;
            }
            for (slot, next) in next_rx.iter_mut().enumerate() {
                *next = (slot + 1 < RX_DEPTH).then_some(slot + 1);
                let link = next.map_or(0, |index| {
                    u64::from(storage.rx.address()) + (index * STRIDE) as u64
                });
                let words = descriptor::receive_descriptor(
                    u64::from(storage.rx_bytes[slot].address()),
                    link,
                )
                .map_err(|_| Error::Descriptor)?;
                storage.rx.put_words(slot, &words)?;
                storage.rx_bytes[slot].sync();
            }
            storage.rx.sync();
            storage.tx.sync();
            Ok(())
        })?;
        Ok(Self {
            port,
            storage: Some(storage),
            phase: Phase::Prepared,
            published: false,
            local,
            serial: 0,
            next_tx: 0,
            pending: None,
            pair: None,
            head: 0,
            tail: RX_DEPTH - 1,
            held: None,
            next_rx,
            ht: None,
            slot_us: 20,
            edca: None,
            qos: None,
            ba: false,
            tx_ba: false,
            monitor: false,
            reclaimed: false,
            ps: None,
            ps_irq_created: false,
            irq: None,
            full_imr: 0,
            periodic: None,
            periodic_checked: false,
        })
    }
    /// [`Self::prepare`] in a stack frame of its own, with the port and the
    /// owner on the heap: a caller that has just built the port has no room for
    /// more copies of it.
    ///
    /// # Safety
    /// As for [`Self::prepare`].
    #[inline(never)]
    pub(super) unsafe fn prepare_boxed(
        port: alloc::boxed::Box<P>,
        local: [u8; 6],
    ) -> Result<alloc::boxed::Box<Self>, Error> {
        // SAFETY: the caller keeps the same promise.
        unsafe { Self::prepare(*port, local) }.map(alloc::boxed::Box::new)
    }
    pub(super) fn phase(&self) -> Phase {
        self.phase
    }
    /// True only after the terminal stop proved every RX/TX DMA engine idle
    /// with bus mastering off and released the packet allocations.
    pub(super) fn reclaimed(&self) -> bool {
        self.reclaimed
    }
    pub(super) fn idle_admissible(&self) -> bool {
        self.phase == Phase::Running && self.pending.is_none() && self.pair.is_none()
    }
    pub(super) fn check_transmit(&self) -> Result<(), Error> {
        self.port.transmit_allowed()?;
        if self.ht.is_some()
            && (self.port.read(0x1030)? != 8 * 44
                || self.port.read(0x1070)? != self.slot_us * 44
                || self.port.read(0x8014)? & 0x3fff_3fff != (64 * 44) | ((48 * 44) << 16)
                || self.port.read(0x801c)? & 0x7f != 43)
        {
            return Err(Error::Descriptor);
        }
        if let Some(word) = self.edca {
            if self.port.read(0x1040)? != word || self.port.read(0x10c0)? != 0 {
                return Err(Error::Descriptor);
            }
        }
        if let Some(profile) = self.qos {
            self.port.qos_grant().ok_or(Error::Access)?.check()?;
            super::mac::check_data_queues(&self.port, &profile.words())?;
        }
        if self.ba {
            self.port
                .rx_ba_grant()
                .ok_or(Error::Access)?
                .readback(&self.port)?;
        }
        if self.tx_ba {
            self.port
                .tx_ba_grant()
                .ok_or(Error::Access)?
                .readback(&self.port)?;
        }
        if (self.ba || self.tx_ba || self.monitor)
            && self.port.read(0x803c)?
                != (if self.monitor {
                    RX_FILTER_MONITOR
                } else {
                    RX_FILTER_STATION
                }) | if self.ba { 0x400 } else { 0 }
        {
            return Err(Error::Descriptor);
        }
        self.port.access(self.phase != Phase::Prepared, || Ok(()))
    }
    pub(super) fn geometry(&self) -> super::channel_width::Geometry {
        self.port.geometry()
    }
    pub(super) fn frequency_mhz(&self) -> u16 {
        self.port.frequency_mhz()
    }
    pub(super) fn channel_mask(&self) -> u64 {
        self.port.channel_mask()
    }
    pub(super) fn channel(&self) -> u8 {
        super::channels::channel(self.frequency_mhz()).unwrap_or(0)
    }
    pub(super) fn ht_grant(&self) -> Option<alloc::sync::Arc<super::ht::Grant>> {
        self.port.ht_grant()
    }
    pub(super) fn rx_ba_grant(&self) -> Option<alloc::sync::Arc<super::rx_ba::Grant>> {
        self.port.rx_ba_grant()
    }
    pub(super) fn ps_grant(&self) -> Option<alloc::sync::Arc<super::ps::Grant>> {
        self.port.ps_grant()
    }
    pub(super) fn enable_ps(
        &mut self,
        source: &alloc::sync::Arc<super::ps::Grant>,
    ) -> Result<(), Error> {
        if let Some(bound) = &self.ps {
            if !alloc::sync::Arc::ptr_eq(bound, source) {
                return Err(Error::State);
            }
            source.check()?;
        }
        if self.phase != Phase::Running
            || self.ht.is_none()
            || self.pending.is_some()
            || self.pair.is_some()
            || self
                .port
                .ps_grant()
                .is_none_or(|current| !alloc::sync::Arc::ptr_eq(&current, source))
        {
            return Err(Error::State);
        }
        source.readback(&self.port)?;
        self.port.bind_ps(source)?;
        self.ps = Some(source.clone());
        if self.irq.is_none() {
            self.irq = Some(super::irq::enable(&self.port, true, false)?);
            if self.qos.is_some() {
                super::irq::data_queues(&self.port)?;
            }
            self.full_imr = self.irq.ok_or(Error::State)?.imr;
            self.ps_irq_created = true;
        }
        Ok(())
    }
    pub(super) fn ps_receive_on(&self) -> Result<(), Error> {
        self.ps.as_ref().ok_or(Error::State)?.check()?;
        let old = self.port.read(DIAG)?;
        self.port.write(DIAG, old & !RX_PARK)?;
        if self.port.read(DIAG)? & RX_PARK != 0 {
            return Err(Error::Descriptor);
        }
        Ok(())
    }
    pub(super) fn ps_timers(&mut self, plan: super::ps::tim::Plan) -> Result<(), Error> {
        self.ps.as_ref().ok_or(Error::State)?.readback(&self.port)?;
        for (register, value) in plan.registers {
            self.port.write(register, value)?;
            if self.port.read(register)? != value {
                return Err(Error::Descriptor);
            }
        }
        let rssi = (self.port.read(0x8018)? & !0xff00) | (10 << 8);
        self.port.write(0x8018, rssi)?;
        let mode = self.port.read(0x8240)? | 0x31;
        self.port.write(0x8240, mode)?;
        if self.port.read(0x8018)? != rssi || self.port.read(0x8240)? != mode {
            return Err(Error::Descriptor);
        }
        let mask = super::irq::power_save(&self.port, self.irq.ok_or(Error::State)?, true)?;
        self.full_imr = mask.imr;
        self.irq = Some(mask);
        Ok(())
    }
    pub(super) fn ps_awake_mode(&mut self) -> Result<(), Error> {
        self.ps_receive_on()?;
        let mode = self.port.read(0x8240)? & !0x31;
        self.port.write(0x8240, mode)?;
        if self.port.read(0x8240)? != mode {
            return Err(Error::Descriptor);
        }
        let mask = super::irq::power_save(&self.port, self.irq.ok_or(Error::State)?, false)?;
        if self.ps_irq_created {
            super::irq::kill(&self.port, false)?;
            self.irq = None;
            self.ps_irq_created = false;
        } else {
            self.full_imr = mask.imr;
            self.irq = Some(mask);
        }
        Ok(())
    }
    pub(super) fn ps_sleep(&mut self) -> Result<(), Error> {
        if self.phase != Phase::Running || self.pending.is_some() || self.pair.is_some() {
            return Err(Error::Busy);
        }
        // held is the completed RX tail retained against descriptor prefetch,
        // not a pending packet. Keep its mapping/rearm ownership through sleep;
        // Radio drained RX and native sleep still proves QCU/RX-abort/RTC state.
        self.check_transmit()?;
        self.ps.as_ref().ok_or(Error::State)?.check()?;
        self.port.network_sleep()
    }
    pub(super) fn ps_tsf(&self) -> Result<u64, Error> {
        self.ps.as_ref().ok_or(Error::State)?.check()?;
        for _ in 0..8 {
            let high = self.port.read(0x8050)?;
            let low = self.port.read(0x804c)?;
            if self.port.read(0x8050)? == high {
                return Ok((u64::from(high) << 32) | u64::from(low));
            }
        }
        Err(Error::Descriptor)
    }
    pub(super) fn submit_ps(
        &mut self,
        frame: &[u8],
        ap: [u8; 6],
        aid: u16,
        basic: usize,
    ) -> Result<u64, Error> {
        let source = self.ps.clone().ok_or(Error::State)?;
        let local = self.local;
        self.submit_inner(frame, |address| {
            descriptor::transmit_ps(frame, local, ap, aid, address, basic, &source)
        })
    }
    pub(super) fn tx_ba_grant(&self) -> Option<alloc::sync::Arc<super::tx_ba::Grant>> {
        self.port.tx_ba_grant()
    }
    pub(super) fn enable_tx_ba(
        &mut self,
        grant: &alloc::sync::Arc<super::tx_ba::Grant>,
    ) -> Result<(), Error> {
        if self.phase != Phase::Running
            || self.ht.is_none()
            || self.pending.is_some()
            || self.pair.is_some()
            || self.tx_ba
            || self
                .port
                .tx_ba_grant()
                .is_none_or(|g| !alloc::sync::Arc::ptr_eq(&g, grant))
        {
            return Err(Error::State);
        }
        grant.check()?;
        self.phase = Phase::Failed;
        self.port.transmit_allowed()?;
        let old = 0x17 | if self.ba { 0x400 } else { 0 };
        if self.port.read(0x803c)? != old {
            return Err(Error::Descriptor);
        }
        grant.readback(&self.port)?;
        if grant.members() > TX_DEPTH {
            for queue in 0..QUEUES {
                if !self.tx_idle(queue)? {
                    return Err(Error::Descriptor);
                }
            }
            let storage = self.storage.as_mut().ok_or(Error::State)?;
            grant.invoke(|| {
                self.port
                    .access(true, || storage.expand(&self.port, grant.members()))
            })?;
        }
        self.tx_ba = true;
        self.phase = Phase::Running;
        Ok(())
    }
    pub(super) fn qos_grant(&self) -> Option<alloc::sync::Arc<super::qos::Grant>> {
        self.port.qos_grant()
    }
    pub(super) fn qos(&self) -> Option<super::qos::Profile> {
        self.qos
    }
    /// `ath9k_conf_tx` for the three additional ACs on their own QCU/DCU,
    /// under the measured N85Q program. BE/queue0 was already programmed by
    /// [`Self::set_ht`] and must read back unchanged.
    pub(super) fn enable_qos(
        &mut self,
        grant: &alloc::sync::Arc<super::qos::Grant>,
        profile: super::qos::Profile,
    ) -> Result<(), Error> {
        if self.phase != Phase::Running
            || self.ht.is_none()
            || self.qos.is_some()
            || self.pending.is_some()
            || self.pair.is_some()
            || self
                .port
                .qos_grant()
                .is_none_or(|g| !alloc::sync::Arc::ptr_eq(&g, grant))
            || self
                .port
                .ht_grant()
                .is_none_or(|g| !alloc::sync::Arc::ptr_eq(&g, grant.base()))
        {
            return Err(Error::State);
        }
        let words = profile.words();
        if self.edca != Some(words[0]) {
            return Err(Error::Packet);
        }
        grant.check()?;
        self.phase = Phase::Failed;
        self.port.transmit_allowed()?;
        for queue in 1..4u64 {
            super::mac::data_queue(&self.port, queue, words[queue as usize])?;
        }
        if self.irq.is_some() {
            super::irq::data_queues(&self.port)?;
        }
        super::mac::check_data_queues(&self.port, &words)?;
        self.qos = Some(profile);
        self.phase = Phase::Running;
        Ok(())
    }
    pub(super) fn enable_rx_ba(
        &mut self,
        grant: &alloc::sync::Arc<super::rx_ba::Grant>,
    ) -> Result<(), Error> {
        if self.phase != Phase::Running
            || self.ht.is_none()
            || self.ba
            || self.pending.is_some()
            || self.pair.is_some()
            || self
                .port
                .rx_ba_grant()
                .is_none_or(|g| !alloc::sync::Arc::ptr_eq(&g, grant))
        {
            return Err(Error::State);
        }
        grant.check()?;
        self.phase = Phase::Failed;
        self.port.transmit_allowed()?;
        let old = 0x17;
        if self.port.read(0x803c)? != old {
            return Err(Error::Descriptor);
        }
        self.port.write(0x803c, old | 0x400)?;
        grant.readback(&self.port)?;
        self.ba = true;
        self.phase = Phase::Running;
        Ok(())
    }
    pub(super) fn set_ht(&mut self, profile: super::ht::Profile) -> Result<(), Error> {
        if profile.geometry() != self.geometry() {
            return Err(Error::State);
        }
        if self.phase != Phase::Running || self.pending.is_some() || self.ht.is_some() {
            return Err(Error::State);
        }
        let grant = self.port.ht_grant().ok_or(Error::Access)?;
        if profile.mcs() & !grant.mcs() != 0 {
            return Err(Error::Packet);
        }
        let be = profile.be();
        self.phase = Phase::Failed;
        self.port.transmit_allowed()?;
        grant.readback(&self.port)?;
        super::mac::edca(&self.port, be)?;
        grant.readback(&self.port)?;
        self.ht = Some(profile);
        self.edca =
            Some(u32::from(be.cw_min()) | u32::from(be.cw_max()) << 10 | u32::from(be.aifsn) << 20);
        self.phase = Phase::Running;
        Ok(())
    }
    pub(super) fn ht_profile(&self) -> Option<super::ht::Profile> {
        self.ht
    }
    pub(super) fn observe_ht(
        &mut self,
        offer: &narf_wireless::association::phy::Offer,
        ies: &[u8],
        basic: usize,
    ) -> Result<(), Error> {
        if self.phase != Phase::Running {
            return Err(Error::State);
        }
        self.check_transmit()?;
        self.ht = Some(self.ht.ok_or(Error::State)?.observe(offer, ies, basic)?);
        if let Some(profile) = self.qos {
            if super::qos::Profile::parse(ies)? != profile {
                return Err(Error::Packet);
            }
        }
        Ok(())
    }
    pub(super) fn set_peer(
        &mut self,
        peer: Option<([u8; 6], u16)>,
        slot_us: u32,
    ) -> Result<(), Error> {
        if self.phase != Phase::Running || self.pending.is_some() {
            return Err(Error::State);
        }
        self.phase = Phase::Failed;
        self.port.transmit_allowed()?;
        super::mac::peer_clocked(&self.port, peer, slot_us, self.port.mac_clock())?;
        self.slot_us = slot_us;
        self.phase = Phase::Running;
        Ok(())
    }
    pub(super) fn start(&mut self) -> Result<(), Error> {
        if self.phase != Phase::Prepared {
            return Err(Error::State);
        }
        self.phase = Phase::Failed;
        self.port.transmit_allowed()?;
        let storage = self.storage.as_ref().ok_or(Error::State)?;
        self.port.access(false, || {
            for slot in 0..RX_DEPTH {
                let next = if slot + 1 < RX_DEPTH {
                    u64::from(storage.rx.address()) + ((slot + 1) * STRIDE) as u64
                } else {
                    0
                };
                let expected = descriptor::receive_descriptor(
                    u64::from(storage.rx_bytes[slot].address()),
                    next,
                )
                .map_err(|_| Error::Descriptor)?;
                storage.rx.sync();
                if storage.rx.words(slot)? != expected {
                    return Err(Error::Descriptor);
                }
            }
            Ok(())
        })?;
        // Retention starts before the first address write, including a failed
        // posted write. BME is enabled only after the owned RX list is named.
        self.published = true;
        self.port.write(RXDP, storage.rx.address())?;
        if self.port.read(RXDP)? != storage.rx.address() {
            return Err(Error::Descriptor);
        }
        self.port.master(true)?;
        self.port.write(CR, 4)?;
        let diag = self.port.read(DIAG)?;
        self.port.write(DIAG, diag & !RX_PARK)?;
        if self.port.read(CR)? & 4 == 0
            || self.port.read(DIAG)? & RX_PARK != 0
            || self.port.read(0x24)? & 1 != 0
        {
            return Err(Error::Descriptor);
        }
        self.phase = Phase::Running;
        Ok(())
    }
    pub(super) fn submit(&mut self, frame: &[u8], rate: usize) -> Result<u64, Error> {
        let local = self.local;
        let copy = if frame.get(1).is_some_and(|flag| flag & 0x10 != 0) {
            Some(
                descriptor::ps_unmark(frame, self.ps.as_ref().ok_or(Error::State)?)
                    .map_err(|_| Error::Packet)?,
            )
        } else {
            None
        };
        // `ieee80211_nullfunc_get` puts a QoS Null frame on `IEEE80211_AC_VO`.
        let queue = if self.qos.is_some() && frame.first() == Some(&0xc8) {
            super::qos::queue(7)
        } else {
            0
        };
        self.submit_queue(frame, queue, |address| {
            descriptor::transmit(copy.as_deref().unwrap_or(frame), local, address, rate)
        })
    }
    pub(super) fn submit_rates(
        &mut self,
        frame: &[u8],
        series: super::rates::Series,
    ) -> Result<u64, Error> {
        let local = self.local;
        let copy = if frame.get(1).is_some_and(|flag| flag & 0x10 != 0) {
            Some(
                descriptor::ps_unmark(frame, self.ps.as_ref().ok_or(Error::State)?)
                    .map_err(|_| Error::Packet)?,
            )
        } else {
            None
        };
        self.submit_inner(frame, |address| {
            descriptor::transmit_series(copy.as_deref().unwrap_or(frame), local, address, series)
        })
    }
    pub(super) fn submit_ba_response(&mut self, frame: &[u8], rate: usize) -> Result<u64, Error> {
        if !self.ba {
            return Err(Error::State);
        }
        let local = self.local;
        self.submit_inner(frame, |address| {
            descriptor::transmit_ba_response(frame, local, address, rate)
        })
    }
    pub(super) fn submit_delba(&mut self, frame: &[u8], rate: usize) -> Result<u64, Error> {
        if !self.ba {
            return Err(Error::State);
        }
        let local = self.local;
        self.submit_inner(frame, |address| {
            descriptor::transmit_delba(frame, local, address, rate)
        })
    }
    pub(super) fn submit_ht(&mut self, frame: &[u8], mcs: u8, basic: usize) -> Result<u64, Error> {
        if self.ht.is_none()
            || mcs > 7
            || self
                .port
                .ht_grant()
                .is_none_or(|g| g.mcs() & (1 << mcs) == 0)
        {
            return Err(Error::Packet);
        }
        let local = self.local;
        let profile = self.ht.ok_or(Error::State)?;
        // QoS DATA leaves on its AC's QCU only under the N85Q program.
        let tids = if self.qos.is_some() { 7 } else { 0 };
        let queue = if self.qos.is_some() && frame.first() == Some(&0x88) && frame.len() > 24 {
            super::qos::queue(frame[24] & 7)
        } else {
            0
        };
        let copy = if frame.get(1).is_some_and(|flag| flag & 0x10 != 0) {
            Some(
                descriptor::ps_unmark(frame, self.ps.as_ref().ok_or(Error::State)?)
                    .map_err(|_| Error::Packet)?,
            )
        } else {
            None
        };
        self.submit_queue(frame, queue, |address| {
            descriptor::transmit_ht_tid(
                copy.as_deref().unwrap_or(frame),
                local,
                address,
                mcs,
                basic,
                profile,
                tids,
            )
        })
    }
    pub(super) fn submit_sender_action(
        &mut self,
        frame: &[u8],
        basic: usize,
    ) -> Result<u64, Error> {
        if !self.tx_ba {
            return Err(Error::State);
        }
        let local = self.local;
        self.submit_inner(frame, |address| {
            super::descriptor::transmit_sender_action(frame, local, address, basic)
        })
    }
    pub(super) fn submit_bar(&mut self, frame: &[u8], basic: usize) -> Result<u64, Error> {
        if !self.tx_ba {
            return Err(Error::State);
        }
        let local = self.local;
        self.submit_inner(frame, |address| {
            super::descriptor::transmit_bar(frame, local, address, basic)
        })
    }
    pub(super) fn submit_aggregate(
        &mut self,
        frames: &[Vec<u8>],
        mcs: u8,
        basic: usize,
        permit: super::tx_ba::AggregatePermit,
    ) -> Result<u64, Error> {
        if self.phase != Phase::Running || !self.tx_ba {
            return Err(Error::State);
        }
        if self.pending.is_some() || self.pair.is_some() {
            return Err(Error::Busy);
        }
        let storage = self.storage.as_ref().ok_or(Error::State)?;
        if frames.len() != permit.count || frames.len() > storage.tx_bytes.len() {
            return Err(Error::State);
        }
        let slots: Vec<usize> = (0..frames.len())
            .map(|offset| (self.next_tx + offset) % storage.tx_bytes.len())
            .collect();
        let payloads: Vec<u64> = slots
            .iter()
            .map(|s| u64::from(storage.tx_bytes[*s].address()))
            .collect();
        let descriptors: Vec<u64> = slots
            .iter()
            .map(|s| u64::from(storage.tx.address()) + (*s * STRIDE) as u64)
            .collect();
        let copies: Option<Vec<Vec<u8>>> = if frames
            .iter()
            .any(|frame| frame.get(1).is_some_and(|flag| flag & 0x10 != 0))
        {
            let source = self.ps.as_ref().ok_or(Error::State)?;
            Some(
                frames
                    .iter()
                    .map(|frame| descriptor::ps_unmark(frame, source).map_err(|_| Error::Packet))
                    .collect::<Result<_, _>>()?,
            )
        } else {
            None
        };
        let words = descriptor::transmit_aggregate(
            copies.as_deref().unwrap_or(frames),
            self.local,
            descriptor::AggregateAddresses {
                payloads: &payloads,
                descriptors: &descriptors,
            },
            mcs,
            basic,
            self.ht.ok_or(Error::State)?,
            permit,
        )
        .map_err(|_| Error::Packet)?;
        let dma: Vec<Vec<u8>> = frames
            .iter()
            .map(|frame| descriptor::dma_bytes(frame).map_err(|_| Error::Packet))
            .collect::<Result<_, _>>()?;
        let originals = frames.to_vec();
        let id = self.serial.checked_add(1).ok_or(Error::State)?;
        let deadline = self
            .port
            .now_us()
            .checked_add(1_000_000)
            .ok_or(Error::Timeout)?;
        self.phase = Phase::Failed;
        self.check_transmit()?;
        if self.ps.is_some() {
            self.ps_receive_on()?;
        }
        if self.port.read(QTXE)? & 1 != 0 || self.port.read(QSTS)? & 3 != 0 {
            return Err(Error::Descriptor);
        }
        self.port.access(true, || {
            for i in 0..frames.len() {
                storage.tx_bytes[slots[i]].write_bytes(&dma[i])?;
                storage.tx_bytes[slots[i]].sync();
                storage.tx.put_words(slots[i], &words[i])?;
            }
            storage.tx.sync();
            Ok(())
        })?;
        self.serial = id;
        self.pair = Some(PairPending {
            slots: slots.clone(),
            id,
            words,
            originals,
            dma,
            seq: permit.seq[..permit.count].to_vec(),
            deadline,
        });
        let address = storage.tx.address() + (slots[0] * STRIDE) as u32;
        self.port.write(QTXDP, address)?;
        if self.port.read(QTXDP)? != address {
            return Err(Error::Descriptor);
        }
        self.port.transmit_allowed()?;
        self.port.write(QTXE, 1)?;
        self.phase = Phase::Running;
        Ok(id)
    }
    pub(super) fn pair_delivery(&mut self) -> Result<Option<PairDelivery>, Error> {
        if self.phase != Phase::Running {
            return Err(Error::State);
        }
        let Some(p) = self.pair.as_ref() else {
            return Ok(None);
        };
        let storage = self.storage.as_ref().ok_or(Error::State)?;
        self.phase = Phase::Failed;
        self.check_transmit()?;
        let result = self.port.access(true, || {
            storage.tx.sync();
            if storage
                .tx
                .word(*p.slots.last().ok_or(Error::State)? * STRIDE + descriptor::TX_DONE * 4)?
                & 1
                == 0
            {
                if self.port.now_us() >= p.deadline {
                    return Err(Error::Timeout);
                }
                return Ok(None);
            }
            storage.tx.sync();
            let words: Vec<[u32; WORDS]> = p
                .slots
                .iter()
                .map(|slot| storage.tx.words(*slot))
                .collect::<Result<_, _>>()?;
            for (i, w) in words.iter().enumerate() {
                if w[..14] != p.words[i][..14] {
                    return Err(Error::Descriptor);
                }
                storage.tx_bytes[p.slots[i]].sync();
                if storage.tx_bytes[p.slots[i]].bytes(p.dma[i].len())? != p.dma[i] {
                    return Err(Error::Descriptor);
                }
            }
            if self.port.read(QTXE)? & 1 != 0 || self.port.read(QSTS)? & 3 != 0 {
                if self.port.now_us() >= p.deadline {
                    return Err(Error::Timeout);
                }
                return Ok(None);
            }
            let (acked, feedback) =
                descriptor::aggregate_status(&words[0], words.last().ok_or(Error::State)?, &p.seq)
                    .map_err(|_| Error::Descriptor)?;
            Ok(Some(PairDelivery {
                id: p.id,
                originals: p.originals.clone(),
                acked,
                feedback,
            }))
        })?;
        if result.is_some() {
            self.next_tx = (self.next_tx + p.slots.len()) % storage.tx_bytes.len();
            self.pair = None;
        }
        self.phase = Phase::Running;
        Ok(result)
    }
    fn submit_inner(
        &mut self,
        frame: &[u8],
        encode: impl FnOnce(u64) -> Result<[u32; WORDS], descriptor::Error>,
    ) -> Result<u64, Error> {
        self.submit_queue(frame, 0, encode)
    }
    fn submit_queue(
        &mut self,
        frame: &[u8],
        queue: u64,
        encode: impl FnOnce(u64) -> Result<[u32; WORDS], descriptor::Error>,
    ) -> Result<u64, Error> {
        if queue != 0 && self.qos.is_none() || queue > 3 {
            return Err(Error::State);
        }
        if self.phase != Phase::Running {
            return Err(Error::State);
        }
        if self.pending.is_some() || self.pair.is_some() {
            return Err(Error::Busy);
        }
        let slot = self.next_tx;
        let storage = self.storage.as_ref().ok_or(Error::State)?;
        let mut words =
            encode(u64::from(storage.tx_bytes[slot].address())).map_err(|_| Error::Packet)?;
        // `xmit.c::ath_buf_set_rate`: multi-chain parts select their chains;
        // the single-chain encoding is left byte-identical.
        let chains = self.port.tx_chainmask();
        if chains != 1 {
            descriptor::select_chains(&mut words, chains).map_err(|_| Error::Packet)?;
        }
        let dma = descriptor::dma_bytes(frame).map_err(|_| Error::Packet)?;
        self.phase = Phase::Failed;
        self.check_transmit()?;
        if self.ps.is_some() {
            self.ps_receive_on()?;
        }
        if self.port.read(QTXE)? & 0xf != 0
            || self.port.read(QSTS)? & 3 != 0
            || self.qos.is_some() && !self.data_queues_idle()?
        {
            // No Pending owner exists here. A live queue is ambiguous DMA,
            // not reusable credit after restoring a policy or status word.
            return Err(Error::Descriptor);
        }
        let id = self.serial.checked_add(1).ok_or(Error::State)?;
        let deadline = self
            .port
            .now_us()
            .checked_add(1_000_000)
            .ok_or(Error::Timeout)?;
        self.phase = Phase::Failed;
        self.port.access(true, || {
            storage.tx_bytes[slot].write_bytes(&dma)?;
            storage.tx_bytes[slot].sync();
            storage.tx.put_words(slot, &words)?;
            storage.tx.sync();
            Ok(())
        })?;
        self.serial = id;
        self.pending = Some(Pending {
            slot,
            id,
            length: dma.len(),
            group: frame[4] & 1 != 0,
            words,
            deadline,
            original: frame.to_vec(),
            dma,
            queue,
        });
        let txdp = QTXDP + queue * 4;
        self.port
            .write(txdp, storage.tx.address() + (slot * STRIDE) as u32)?;
        if self.port.read(txdp)? != storage.tx.address() + (slot * STRIDE) as u32 {
            return Err(Error::Descriptor);
        }
        self.port.transmit_allowed()?;
        self.port.write(QTXE, 1 << queue)?;
        self.phase = Phase::Running;
        Ok(id)
    }
    pub(super) fn delivery(&mut self) -> Result<Option<Delivery>, Error> {
        if self.phase != Phase::Running {
            return Err(Error::State);
        }
        let Some(pending) = self.pending.as_ref() else {
            return Ok(None);
        };
        let storage = self.storage.as_ref().ok_or(Error::State)?;
        self.phase = Phase::Failed;
        self.check_transmit()?;
        let delivery = self.port.access(true, || {
            storage.tx.sync();
            let done = storage
                .tx
                .word(pending.slot * STRIDE + descriptor::TX_DONE * 4)?;
            if done & 1 == 0 {
                if self.port.now_us() >= pending.deadline {
                    return Err(Error::Timeout);
                }
                return Ok(None);
            }
            // Completion is the device's ownership release. Acquire it before
            // fetching the other status words or payload, including on ARM.
            storage.tx.sync();
            let words = storage.tx.words(pending.slot)?;
            if words[..14] != pending.words[..14] {
                return Err(Error::Descriptor);
            }
            let result = if pending.original.first() == Some(&0x84) {
                descriptor::bar_status(&words, &pending.original)
            } else {
                descriptor::transmit_status(&words, pending.group)
            }
            .map_err(|_| Error::Descriptor)?;
            if result == TxStatus::Pending {
                if self.port.now_us() >= pending.deadline {
                    return Err(Error::Timeout);
                }
                return Ok(None);
            }
            if self.port.read(QTXE)? & (1 << pending.queue) != 0
                || self.port.read(QSTS + pending.queue * 4)? & 3 != 0
            {
                if self.port.now_us() >= pending.deadline {
                    return Err(Error::Timeout);
                }
                return Ok(None);
            }
            storage.tx_bytes[pending.slot].sync();
            if storage.tx_bytes[pending.slot].bytes(pending.length)? != pending.dma {
                return Err(Error::Descriptor);
            }
            Ok(Some(Delivery {
                id: pending.id,
                delivered: result == TxStatus::Delivered,
                bytes: pending.original.clone(),
                feedback: descriptor::transmit_feedback(&words).map_err(|_| Error::Descriptor)?,
            }))
        })?;
        if delivery.is_some() {
            self.pending = None;
            self.next_tx = (self.next_tx + 1) % TX_DEPTH;
        }
        self.phase = Phase::Running;
        Ok(delivery)
    }
    pub(super) fn receive(&mut self) -> Result<ReceiveStep, Error> {
        if self.phase != Phase::Running {
            return Err(Error::State);
        }
        let slot = self.head;
        // Keep the last processed descriptor held until a successor completes;
        // Linux's buf_hold prevents descriptor prefetch from racing rearm.
        if self.held == Some(slot) {
            return Ok(ReceiveStep {
                consumed: false,
                frame: None,
            });
        }
        let storage = self.storage.as_ref().ok_or(Error::State)?;
        self.phase = Phase::Failed;
        self.check_transmit()?;
        let (consumed, frame) = self.port.access(true, || {
            storage.rx.sync();
            if storage.rx.word(slot * STRIDE + descriptor::RX_DONE * 4)? & 1 == 0 {
                return Ok((false, None));
            }
            // Read the terminal ownership bit before the DMA status snapshot.
            storage.rx.sync();
            let words = storage.rx.words(slot)?;
            let next = self.next_rx[slot].ok_or(Error::Descriptor)?;
            let expected = u64::from(storage.rx.address()) + (next * STRIDE) as u64;
            if u64::from(words[0]) != expected
                || words[1] != storage.rx_bytes[slot].address()
                || words[2] != 0
                || words[3] != descriptor::RX_BYTES as u32
            {
                return Err(Error::Descriptor);
            }
            let length = (words[5] & 0xfff) as usize;
            if length > descriptor::RX_BYTES {
                return Err(Error::Descriptor);
            }
            storage.rx_bytes[slot].sync();
            let payload = storage.rx_bytes[slot].bytes(length)?;
            let frame = if self.monitor {
                descriptor::receive_monitor(&words, &payload)
            } else if let Some(source) = &self.ps {
                descriptor::receive_ps(
                    &words,
                    &payload,
                    self.ht.ok_or(Error::State)?,
                    self.ba,
                    source,
                )
            } else if self.ba {
                descriptor::receive_ba(&words, &payload, self.ht.ok_or(Error::State)?)
            } else if let Some(profile) = self.ht {
                descriptor::receive_profile(&words, &payload, profile)
            } else {
                descriptor::receive(&words, &payload)
            }
            .map_err(|_| Error::Descriptor)?;
            if let Some(held) = self.held {
                let reset =
                    descriptor::receive_descriptor(u64::from(storage.rx_bytes[held].address()), 0)
                        .map_err(|_| Error::Descriptor)?;
                storage.rx.put_words(held, &reset)?;
                storage.rx_bytes[held].sync();
                storage.rx.sync();
                // Complete the fresh descriptor before linking the old tail.
                storage.rx.put(
                    self.tail * STRIDE,
                    storage.rx.address() + (held * STRIDE) as u32,
                )?;
                storage.rx.sync();
                self.port.write(CR, 4)?;
            }
            Ok((true, frame))
        })?;
        if consumed {
            self.head = self.next_rx[slot].ok_or(Error::Descriptor)?;
            if let Some(held) = self.held {
                self.next_rx[held] = None;
                self.next_rx[self.tail] = Some(held);
                self.tail = held;
            }
            self.held = Some(slot);
        }
        self.phase = Phase::Running;
        Ok(ReceiveStep { consumed, frame })
    }
    /// Switch the receive filter between the station and monitor profiles
    /// (`ath9k_hw_setrxfilter`), verified by readback. Capture decode
    /// follows the same flag, so a frame can never be station-admitted
    /// under the promiscuous filter or captured under the station one.
    pub(super) fn set_monitor_filter(&mut self, monitor: bool) -> Result<(), Error> {
        if self.phase != Phase::Running || self.pending.is_some() || self.pair.is_some() {
            return Err(Error::State);
        }
        if self.monitor == monitor {
            return Ok(());
        }
        let filter = (if monitor {
            RX_FILTER_MONITOR
        } else {
            RX_FILTER_STATION
        }) | if self.ba { 0x400 } else { 0 };
        self.phase = Phase::Failed;
        self.port.write(RX_FILTER, filter)?;
        if self.port.read(RX_FILTER)? != filter {
            return Err(Error::Descriptor);
        }
        self.monitor = monitor;
        self.phase = Phase::Running;
        Ok(())
    }
    /// Program the Linux station interrupt mask and open MSI delivery once
    /// the rings run. Without an installed vector the owner stays polled.
    pub(super) fn enable_interrupts(&mut self) -> Result<bool, Error> {
        if self.phase != Phase::Running || self.irq.is_some() {
            return Err(Error::State);
        }
        if self.port.interrupt().is_none() {
            return Ok(false);
        }
        self.phase = Phase::Failed;
        let ht = self.port.ht_grant().is_some();
        let mask = super::irq::enable(&self.port, ht, true)?;
        self.irq = Some(mask);
        self.full_imr = mask.imr;
        self.port.deliver(true)?;
        self.phase = Phase::Running;
        Ok(true)
    }
    /// `ar9002_hw_calibrate` long-calibration continuation of a running owner
    /// with no transmission in flight.
    pub(super) fn long_calibration(&mut self) -> Result<Option<i32>, Error> {
        if self.phase != Phase::Running {
            return Err(Error::State);
        }
        if self.pending.is_some() || self.pair.is_some() {
            return Err(Error::Busy);
        }
        self.port.long_calibration()
    }
    /// The wake source, only while chip interrupts are programmed.
    pub(super) fn interrupt(&self) -> Option<alloc::sync::Arc<super::irq::Signal>> {
        self.irq.and_then(|_| self.port.interrupt())
    }
    /// `ath_isr` bottom half: read/clear causes and kill IER until
    /// [`Self::service_end`]. FATAL (HOST1 fatal/PERR or completion timeout)
    /// closes this owner, the native counterpart of Linux's chip reset.
    pub(super) fn service_begin(&mut self) -> Result<Option<super::irq::Events>, Error> {
        let Some(mask) = self.irq else {
            return Ok(None);
        };
        if self.phase != Phase::Running {
            return Err(Error::State);
        }
        let events = super::irq::cause(&self.port, mask.imr)?;
        super::irq::kill(&self.port, mask.msi)?;
        let Some(events) = events else {
            return Ok(None);
        };
        if events.fatal {
            self.phase = Phase::Failed;
            return Err(Error::Access);
        }
        if events.rx_eol && mask.imr & super::irq::RX_EOL_ORN != 0 {
            // ath_isr: drop RXEOL|RXORN until the RX tasklet ran.
            let imr = mask.imr & !super::irq::RX_EOL_ORN;
            self.port.write(super::irq::IMR, imr)?;
            self.irq = Some(super::irq::Mask { imr, ..mask });
        }
        Ok(Some(events))
    }
    /// `ath9k_tasklet` tail: restore RXEOL|RXORN once RX was serviced, then
    /// `ath9k_hw_resume_interrupts`.
    pub(super) fn service_end(&mut self) -> Result<(), Error> {
        let Some(mut mask) = self.irq else {
            return Ok(());
        };
        if self.phase != Phase::Running {
            return Err(Error::State);
        }
        if mask.imr != self.full_imr {
            self.port.write(super::irq::IMR, self.full_imr)?;
            mask.imr = self.full_imr;
            self.irq = Some(mask);
        }
        super::irq::resume(&self.port, mask)
    }

    /// `mac.c::ath9k_hw_stopdmarecv` (AR_CR_RXD and an RXE poll).
    fn stop_receive(&self) -> Result<(), Error> {
        let diag = self.port.read(DIAG)?;
        self.port.write(DIAG, diag | RX_PARK)?;
        self.port.write(RX_FILTER, 0)?;
        // DMA observation line 8 / misc observation bus 1 for DMADBG_7.
        self.port.write(MACMISC, (8 << 5) | (1 << 15))?;
        self.port.write(CR, 0x20)?;
        let mut last = 0;
        for _ in 0..RX_STOP_POLLS {
            if self.port.read(CR)? & 4 == 0 {
                return Ok(());
            }
            // Pre-AR9300 MAC hang signature: two consecutive 0x1c0 states.
            // Linux reports `reset` and `ath_stoprecv` returns false.
            let status = self.port.read(DMADBG_7)? & 0x7f0;
            if status == 0x1c0 && status == last {
                return Err(Error::Timeout);
            }
            last = status;
            self.port.delay_us(10);
        }
        Err(Error::Timeout)
    }
    /// The additional data QCUs (1..3) have no pending frame.
    fn data_queues_idle(&self) -> Result<bool, Error> {
        for queue in 1..4 {
            if self.port.read(QSTS + queue * 4)? & 3 != 0 {
                return Ok(false);
            }
        }
        Ok(true)
    }
    /// `mac.c::ath9k_hw_numtxpending(q) == 0`.
    fn tx_idle(&self, queue: u64) -> Result<bool, Error> {
        Ok(self.port.read(QSTS + queue * 4)? & 3 == 0 && self.port.read(QTXE)? & (1 << queue) == 0)
    }
    /// `mac.c::ath9k_hw_abort_tx_dma`: disable every DCU, force quiet
    /// collision/idle channel and ignore backoff, then poll each QCU up to
    /// `maxdelay` times with 5 us between polls. The terminal owner keeps
    /// AR_Q_TXD set instead of Linux's final re-enable write.
    fn abort_transmit(&self) -> Result<(), Error> {
        self.port.write(QTXD, 0x3ff)?;
        let misc = self.port.read(PCU_MISC)?;
        self.port.write(PCU_MISC, misc | PCU_QUIET)?;
        let diag = self.port.read(DIAG)?;
        self.port.write(DIAG, diag | DIAG_IDLE_HIGH)?;
        let ifs = self.port.read(IFS_MISC)?;
        self.port.write(IFS_MISC, ifs | IGNORE_BACKOFF)?;
        let mut idle = true;
        for queue in 0..QUEUES {
            let mut drained = false;
            for poll in 0..TX_ABORT_POLLS {
                if poll != 0 {
                    self.port.delay_us(5);
                }
                if self.tx_idle(queue)? {
                    drained = true;
                    break;
                }
            }
            idle &= drained;
        }
        let misc = self.port.read(PCU_MISC)?;
        self.port.write(PCU_MISC, misc & !PCU_QUIET)?;
        let diag = self.port.read(DIAG)?;
        self.port.write(DIAG, diag & !DIAG_IDLE_HIGH)?;
        let ifs = self.port.read(IFS_MISC)?;
        self.port.write(IFS_MISC, ifs & !IGNORE_BACKOFF)?;
        if idle {
            Ok(())
        } else {
            Err(Error::Timeout)
        }
    }
    /// After verified BME-off, these non-posted BAR reads order behind any
    /// earlier device-originated posted DMA write (PCIe completions never pass
    /// posted requests), so idle engines here prove no outstanding access.
    fn quiescent(&self) -> Result<bool, Error> {
        if !self.port.ordered() {
            return Ok(false);
        }
        if self.port.read(CR)? & 4 != 0 || self.port.read(DIAG)? & RX_PARK != RX_PARK {
            return Ok(false);
        }
        for queue in 0..QUEUES {
            if !self.tx_idle(queue)? {
                return Ok(false);
            }
        }
        Ok(self.port.read(0x24)? & 1 == 0)
    }
    /// Close every independent packet gate, trying the PCI gate even if BAR
    /// access failed. Engines are stopped with bus mastering still on, as in
    /// Linux `ath_stoprecv`/`ath_drain_all_txq`, so in-flight descriptors can
    /// finish. Only a complete stop plus post-BME-off idle proof releases the
    /// rings and buffers; otherwise they stay pinned for the rest of the boot.
    pub(super) fn stop(&mut self) -> Result<(), Error> {
        if self.phase == Phase::Stopped {
            return Err(Error::State);
        }
        self.phase = Phase::Stopped;
        let rx = self.stop_receive();
        let tx = self.abort_transmit();
        let irq = super::irq::kill(&self.port, self.irq.is_some_and(|m| m.msi)).and(
            // An armed vector is torn down even if chip interrupts were
            // never enabled (start failed before `enable_interrupts`).
            if self.irq.take().is_some() || self.port.interrupt().is_some() {
                self.port.deliver(false)
            } else {
                Ok(())
            },
        );
        let master = self.port.master(false);
        rx.and(tx).and(irq).and(master)?;
        if !self.quiescent()? {
            return Err(Error::Timeout);
        }
        self.reclaim();
        Ok(())
    }
    fn reclaim(&mut self) {
        self.pending = None;
        self.pair = None;
        self.held = None;
        if let Some(storage) = self.storage.take() {
            let mut buffers = Vec::new();
            let Storage {
                tx,
                rx,
                tx_bytes,
                rx_bytes,
                retired_tx,
            } = storage;
            buffers.push(tx.0);
            buffers.push(rx.0);
            buffers.extend(retired_tx.into_iter().map(|memory| memory.0));
            buffers.extend(tx_bytes.into_iter().map(|m| m.0));
            buffers.extend(rx_bytes.into_iter().map(|m| m.0));
            self.port.release(buffers);
        }
        self.published = false;
        self.reclaimed = true;
    }
}
