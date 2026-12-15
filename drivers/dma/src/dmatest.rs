// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.4-rc5): drivers/dma/dmatest.c.
//   https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/dma/dmatest.c
// Linux kernel credits: see LICENSES.md.

//! Memory-to-memory self-test for any MEMCPY/MEMSET channel
//! (Linux `dmatest`).
//!
//! Each iteration picks a length and source/destination offsets
//! inside two test buffers from a seeded generator, fills the
//! source with a position-dependent pattern and the destination
//! with a poison byte, runs one transaction, then checks three
//! regions of the destination: the bytes before the window and
//! after it must still be poison (no overrun or underrun), and the
//! window must hold the copied pattern (or the memset value). The
//! first mismatch's iteration and offset are reported, as
//! dmatest's "dstbuf mismatch" lines are.
//!
//! Memory comes from a [`TestMemory`] so the same client runs
//! against real coherent DMA buffers ([`CoherentMemory`]) or a
//! provider model's address space in fixtures.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::client::Channel;
use crate::types::{Caps, DmaError, DmaStatus};

/// A buffer the DMA engine can reach and the CPU can read back.
pub trait TestBuf {
    /// Bus address of byte 0.
    fn addr(&self) -> u64;
    /// Length in bytes.
    fn len(&self) -> usize;
    /// Whether the buffer is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// CPU write at `off`.
    fn write(&self, off: usize, data: &[u8]);
    /// CPU read at `off`.
    fn read(&self, off: usize, out: &mut [u8]);
}

/// Allocator of [`TestBuf`]s.
pub trait TestMemory {
    /// A buffer of `len` bytes, or `None` when out of memory.
    fn alloc(&self, len: usize) -> Option<Box<dyn TestBuf>>;
}

/// Test parameters (dmatest's module parameters).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Params {
    /// Transactions to run (`iterations`).
    pub iterations: u32,
    /// Size of the source and destination buffers
    /// (`test_buf_size`).
    pub buf_len: usize,
    /// Generator seed, so a failure replays.
    pub seed: u32,
    /// Run memset instead of memcpy (`dmatest=1`).
    pub memset: bool,
    /// Polls of `tx_status` before an iteration counts as timed
    /// out (`timeout`).
    pub polls: u64,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            iterations: 32,
            buf_len: 16 * 1024,
            seed: 0x6d61_6463,
            memset: false,
            polls: 10_000_000,
        }
    }
}

/// What a run found.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Report {
    /// Iterations that ran to a verdict.
    pub runs: u32,
    /// Iterations whose result or bytes were wrong.
    pub failures: u32,
    /// Iterations that did not finish within the poll budget.
    pub timeouts: u32,
    /// First bad byte: iteration and destination offset.
    pub first_mismatch: Option<(u32, usize)>,
    /// Last error a prep, submit or the transfer itself returned.
    pub last_error: Option<DmaError>,
}

impl Report {
    /// No failures and no timeouts.
    pub fn passed(&self) -> bool {
        self.runs > 0 && self.failures == 0 && self.timeouts == 0
    }
}

const POISON: u8 = 0xa5;

/// dmatest's `gen_src_value`-like pattern: the low byte of the
/// index mixed with the iteration so stale data from an earlier
/// iteration never matches.
fn pattern(iter: u32, i: usize) -> u8 {
    (i as u8) ^ (iter as u8).wrapping_mul(0x3b) ^ 0x5c
}

struct Rng(u32);

impl Rng {
    fn next(&mut self) -> u32 {
        // xorshift32
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            self.next() as usize % n
        }
    }
}

/// Run the self-test on `chan`. The channel must offer MEMCPY (or
/// MEMSET when `params.memset`).
pub fn run(chan: &Channel, mem: &dyn TestMemory, params: &Params) -> Result<Report, DmaError> {
    let need = if params.memset {
        Caps::MEMSET
    } else {
        Caps::MEMCPY
    };
    if !chan.caps().contains(need) {
        return Err(DmaError::Unsupported);
    }
    if params.buf_len < 2 {
        return Err(DmaError::Invalid);
    }
    let src = mem.alloc(params.buf_len).ok_or(DmaError::NoMemory)?;
    let dst = mem.alloc(params.buf_len).ok_or(DmaError::NoMemory)?;
    let mut rng = Rng(params.seed | 1);
    let mut report = Report::default();
    let max_len = (params.buf_len as u64).min(chan.max_segment()) as usize;
    let mut srcbuf = vec![0u8; params.buf_len];
    let mut got = vec![0u8; params.buf_len];

    for iter in 0..params.iterations {
        let len = 1 + rng.below(max_len);
        let src_off = rng.below(params.buf_len - len + 1);
        let dst_off = rng.below(params.buf_len - len + 1);
        let value = rng.next() as u8;

        for (i, b) in srcbuf.iter_mut().enumerate() {
            *b = pattern(iter, i);
        }
        src.write(0, &srcbuf);
        dst.write(0, &vec![POISON; params.buf_len]);

        let prep = if params.memset {
            chan.prep_memset(dst.addr() + dst_off as u64, value, len as u64)
        } else {
            chan.prep_memcpy(
                dst.addr() + dst_off as u64,
                src.addr() + src_off as u64,
                len as u64,
            )
        };
        let cookie = match prep.and_then(|d| d.submit()) {
            Ok(c) => c,
            Err(e) => {
                report.failures += 1;
                report.last_error = Some(e);
                continue;
            }
        };
        chan.issue_pending()?;
        let status = chan.wait_spin(cookie, params.polls)?;
        if status == DmaStatus::InProgress {
            report.timeouts += 1;
            chan.terminate_all()?;
            continue;
        }
        report.runs += 1;
        if status != DmaStatus::Complete {
            report.failures += 1;
            report.last_error = Some(chan.tx_error(cookie).unwrap_or(DmaError::Transfer));
            continue;
        }

        dst.read(0, &mut got);
        let bad = got.iter().enumerate().position(|(i, &b)| {
            let want = if i < dst_off || i >= dst_off + len {
                POISON
            } else if params.memset {
                value
            } else {
                srcbuf[src_off + (i - dst_off)]
            };
            b != want
        });
        if let Some(off) = bad {
            report.failures += 1;
            if report.first_mismatch.is_none() {
                report.first_mismatch = Some((iter, off));
            }
        }
    }
    Ok(report)
}

/// [`TestMemory`] over coherent DMA buffers from `narf_io`.
#[derive(Debug, Default)]
pub struct CoherentMemory;

struct CoherentBuf(RefCell<Option<narf_io::DmaBuffer>>, u64, usize);

impl TestBuf for CoherentBuf {
    fn addr(&self) -> u64 {
        self.1
    }
    fn len(&self) -> usize {
        self.2
    }
    fn write(&self, off: usize, data: &[u8]) {
        if let Some(b) = self.0.borrow_mut().as_mut() {
            b.as_mut_slice()[off..off + data.len()].copy_from_slice(data);
        }
    }
    fn read(&self, off: usize, out: &mut [u8]) {
        if let Some(b) = self.0.borrow().as_ref() {
            out.copy_from_slice(&b.as_slice()[off..off + out.len()]);
        }
    }
}

impl Drop for CoherentBuf {
    fn drop(&mut self) {
        if let Some(b) = self.0.borrow_mut().take() {
            narf_io::free_coherent(b);
        }
    }
}

impl TestMemory for CoherentMemory {
    fn alloc(&self, len: usize) -> Option<Box<dyn TestBuf>> {
        let buf = narf_io::alloc_coherent(len, narf_lib::id::DomainId::DRIVER_0).ok()?;
        let addr = buf.dma_addr().raw();
        Some(Box::new(CoherentBuf(RefCell::new(Some(buf)), addr, len)))
    }
}

/// Run [`run`] on every channel of every registered device that can
/// take an exclusive hold and offers the needed capability; one
/// report per tested channel, named by device and index.
pub fn run_all(
    mem: &dyn TestMemory,
    params: &Params,
) -> Vec<(alloc::string::String, u32, Result<Report, DmaError>)> {
    let need = if params.memset {
        Caps::MEMSET
    } else {
        Caps::MEMCPY
    };
    let mut out = Vec::new();
    for dev in crate::engine::devices() {
        if !dev.info().caps.contains(need) {
            continue;
        }
        for ch in 0..dev.info().channels {
            let Ok(chan) = crate::client::request_by_name(&dev.info().name, ch) else {
                continue;
            };
            out.push((dev.info().name.clone(), ch, run(&chan, mem, params)));
        }
    }
    out
}
