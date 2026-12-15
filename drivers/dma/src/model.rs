// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A model DMA controller for fixtures: a private 64 KiB bus
//! address space, a peripheral FIFO, and three completion styles
//! (finish inside `start`, finish on [`Model::fire`] like an
//! interrupt, or fail). It counts every hook the core calls so
//! smokes can check the core's side of the contract.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::dmatest::{TestBuf, TestMemory};
use crate::engine::{DmaDevice, HwDesc, Provider, Started, Xlate};
use crate::types::{Direction, DmaError, Transfer};

/// Base bus address of the model's memory.
pub const BASE: u64 = 0x4000_0000;
/// Size of the model's memory.
pub const SIZE: usize = 64 * 1024;

/// How `start` behaves.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    /// Do the transfer inside `start` ([`Started::Done`]).
    Sync = 0,
    /// Record it and wait for [`Model::fire`].
    Irq = 1,
    /// Fail the next `start` with [`DmaError::Transfer`], then
    /// behave as `Sync`.
    FailOnce = 2,
    /// Copy, then flip one byte of the destination (a broken
    /// engine, for dmatest's mismatch path).
    Corrupt = 3,
}

/// Hook counters.
#[derive(Debug, Default)]
pub struct Counters {
    /// `start` calls.
    pub starts: AtomicU32,
    /// `stop` calls.
    pub stops: AtomicU32,
    /// `alloc_chan` calls.
    pub allocs: AtomicU32,
    /// `free_chan` calls.
    pub frees: AtomicU32,
    /// Last request line set (`u32::MAX`: none).
    pub request: AtomicU32,
}

/// The model controller.
#[derive(Debug)]
pub struct Model {
    mode: AtomicU8,
    mem: IrqSafeSpinLock<Vec<u8>>,
    next_alloc: AtomicU32,
    /// Bytes written to the peripheral (MemToDev), in order.
    pub fifo_out: IrqSafeSpinLock<Vec<u8>>,
    running: IrqSafeSpinLock<Vec<Option<Transfer>>>,
    /// Hook counters.
    pub counters: Counters,
}

impl Model {
    /// A model with `channels` channels in `mode`.
    pub fn new(channels: u32, mode: Mode) -> Arc<Self> {
        Arc::new(Self {
            mode: AtomicU8::new(mode as u8),
            mem: IrqSafeSpinLock::new(vec![0u8; SIZE]),
            next_alloc: AtomicU32::new(0),
            fifo_out: IrqSafeSpinLock::new(Vec::new()),
            running: IrqSafeSpinLock::new((0..channels).map(|_| None).collect()),
            counters: Counters {
                request: AtomicU32::new(u32::MAX),
                ..Counters::default()
            },
        })
    }

    /// Change the completion style.
    pub fn set_mode(&self, mode: Mode) {
        self.mode.store(mode as u8, Ordering::SeqCst);
    }

    fn mode(&self) -> Mode {
        match self.mode.load(Ordering::SeqCst) {
            1 => Mode::Irq,
            2 => Mode::FailOnce,
            3 => Mode::Corrupt,
            _ => Mode::Sync,
        }
    }

    fn off(addr: u64, len: u64) -> Result<usize, DmaError> {
        let o = addr.checked_sub(BASE).ok_or(DmaError::Transfer)?;
        if o + len > SIZE as u64 {
            return Err(DmaError::Transfer);
        }
        Ok(o as usize)
    }

    /// CPU write into model memory.
    pub fn write(&self, addr: u64, data: &[u8]) {
        if let Ok(o) = Self::off(addr, data.len() as u64) {
            self.mem.lock()[o..o + data.len()].copy_from_slice(data);
        }
    }

    /// CPU read from model memory.
    pub fn read(&self, addr: u64, out: &mut [u8]) {
        if let Ok(o) = Self::off(addr, out.len() as u64) {
            out.copy_from_slice(&self.mem.lock()[o..o + out.len()]);
        }
    }

    /// Perform `t` against model memory (one lap for cyclic).
    fn execute(&self, t: &Transfer, corrupt: bool) -> Result<(), DmaError> {
        let mut mem = self.mem.lock();
        match t {
            Transfer::Memcpy { dst, src, len } => {
                let (d, s) = (Self::off(*dst, *len)?, Self::off(*src, *len)?);
                mem.copy_within(s..s + *len as usize, d);
                if corrupt {
                    mem[d] ^= 0xff;
                }
            }
            Transfer::Memset { dst, value, len } => {
                let d = Self::off(*dst, *len)?;
                mem[d..d + *len as usize].fill(*value);
            }
            Transfer::SlaveSg {
                segments,
                direction,
                ..
            } => {
                for s in segments {
                    let o = Self::off(s.addr, s.len)?;
                    match direction {
                        Direction::MemToDev => self
                            .fifo_out
                            .lock()
                            .extend_from_slice(&mem[o..o + s.len as usize]),
                        _ => {
                            for (i, b) in mem[o..o + s.len as usize].iter_mut().enumerate() {
                                *b = i as u8;
                            }
                        }
                    }
                }
            }
            Transfer::Cyclic { .. } => {}
        }
        Ok(())
    }

    /// The "interrupt": finish channel `ch`'s running transfer (or
    /// signal one period of a cyclic one) and report it to `dev`.
    pub fn fire(&self, dev: &DmaDevice, ch: u32) {
        let t = self.running.lock().get(ch as usize).cloned().flatten();
        let Some(t) = t else { return };
        if t.is_cyclic() {
            dev.period_elapsed(ch);
            return;
        }
        let res = self.execute(&t, false);
        if let Some(slot) = self.running.lock().get_mut(ch as usize) {
            *slot = None;
        }
        dev.complete(ch, res);
    }

    /// Whether channel `ch` has a transfer running.
    pub fn busy(&self, ch: u32) -> bool {
        self.running
            .lock()
            .get(ch as usize)
            .is_some_and(|s| s.is_some())
    }
}

impl Provider for Model {
    fn prepare(&self, _ch: u32, xfer: &Transfer) -> Result<HwDesc, DmaError> {
        Ok(Box::new(xfer.clone()))
    }

    fn start(&self, ch: u32, desc: &mut HwDesc) -> Result<Started, DmaError> {
        self.counters.starts.fetch_add(1, Ordering::SeqCst);
        let t = desc
            .downcast_ref::<Transfer>()
            .ok_or(DmaError::Invalid)?
            .clone();
        match self.mode() {
            Mode::Sync => Ok(Started::Done(self.execute(&t, false))),
            Mode::Corrupt => Ok(Started::Done(self.execute(&t, true))),
            Mode::FailOnce => {
                self.set_mode(Mode::Sync);
                Err(DmaError::Transfer)
            }
            Mode::Irq => {
                if let Some(slot) = self.running.lock().get_mut(ch as usize) {
                    *slot = Some(t);
                }
                Ok(Started::Running)
            }
        }
    }

    fn stop(&self, ch: u32) {
        self.counters.stops.fetch_add(1, Ordering::SeqCst);
        if let Some(slot) = self.running.lock().get_mut(ch as usize) {
            *slot = None;
        }
    }

    fn alloc_chan(&self, _ch: u32) -> Result<(), DmaError> {
        self.counters.allocs.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn free_chan(&self, _ch: u32) {
        self.counters.frees.fetch_add(1, Ordering::SeqCst);
    }

    fn set_request(&self, _ch: u32, request: u32) -> Result<(), DmaError> {
        self.counters.request.store(request, Ordering::SeqCst);
        Ok(())
    }

    fn pause(&self, _ch: u32) -> Result<(), DmaError> {
        Ok(())
    }

    fn resume(&self, _ch: u32) -> Result<(), DmaError> {
        Ok(())
    }

    fn residue(&self, _ch: u32, desc: &HwDesc) -> Option<u64> {
        desc.downcast_ref::<Transfer>().map(|t| t.len() / 2)
    }

    /// Two cells: `<channel request>`; one cell: `<request>` on any
    /// channel.
    fn xlate(&self, args: &[u32]) -> Result<Xlate, DmaError> {
        match args {
            [ch, req] => Ok(Xlate {
                channel: Some(*ch),
                request: Some(*req),
            }),
            [req] => Ok(Xlate {
                channel: None,
                request: Some(*req),
            }),
            _ => Err(DmaError::BadSpecifier),
        }
    }
}

struct ModelBuf {
    model: Arc<Model>,
    addr: u64,
    len: usize,
}

impl TestBuf for ModelBuf {
    fn addr(&self) -> u64 {
        self.addr
    }
    fn len(&self) -> usize {
        self.len
    }
    fn write(&self, off: usize, data: &[u8]) {
        self.model.write(self.addr + off as u64, data);
    }
    fn read(&self, off: usize, out: &mut [u8]) {
        self.model.read(self.addr + off as u64, out);
    }
}

/// [`TestMemory`] carving buffers out of a model's address space
/// (a bump allocator; buffers are never reused).
#[derive(Debug)]
pub struct ModelMemory(pub Arc<Model>);

impl TestMemory for ModelMemory {
    fn alloc(&self, len: usize) -> Option<Box<dyn TestBuf>> {
        let start = self.0.next_alloc.fetch_add(len as u32, Ordering::SeqCst) as usize;
        if start + len > SIZE {
            return None;
        }
        Some(Box::new(ModelBuf {
            model: self.0.clone(),
            addr: BASE + start as u64,
            len,
        }))
    }
}
