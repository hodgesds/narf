// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Retained, fixed IGT AVC picture test. Physical codec acceptance is separate
//! from this module's packet, storage and completion models.
use super::*;
use crate::amdgpu_navi48_interrupts::{Observer, Source};
use decode_words as d;

/// Per-phase work counters for `prove_decode_inner` (#1965): the
/// AVC prove_decode dominates its suite under TCG (~25 s/decode)
/// and CI logs carried no per-phase split. These count the work
/// each phase actually does — pages zeroed, message/IB words
/// written, completion poll iterations, checksum pages read,
/// guard/IB readback words — so a profile run can attribute the
/// time instead of guessing between the Fake model, the zeroing
/// loop, and the checksum scan. Cumulative across calls; read
/// via [`prove_decode_phase_counts`]. Batched adds only (one per
/// page/phase), never per word, so the counters do not become
/// the cost they measure.
pub static PROVE_DECODE_ZERO_PAGES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub static PROVE_DECODE_WRITE_WORDS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub static PROVE_DECODE_POLL_ITERS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub static PROVE_DECODE_CHECKSUM_PAGES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub static PROVE_DECODE_READBACK_WORDS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Snapshot of the #1965 phase counters, in declaration order:
/// (zero_pages, write_words, poll_iters, checksum_pages,
/// readback_words).
pub fn prove_decode_phase_counts() -> (u64, u64, u64, u64, u64) {
    use core::sync::atomic::Ordering;
    (
        PROVE_DECODE_ZERO_PAGES.load(Ordering::Relaxed),
        PROVE_DECODE_WRITE_WORDS.load(Ordering::Relaxed),
        PROVE_DECODE_POLL_ITERS.load(Ordering::Relaxed),
        PROVE_DECODE_CHECKSUM_PAGES.load(Ordering::Relaxed),
        PROVE_DECODE_READBACK_WORDS.load(Ordering::Relaxed),
    )
}

/// Per-call delta between two [`prove_decode_phase_counts`]
/// snapshots, same field order. Saturating: counters only grow,
/// so a backwards pair (concurrent call interleaving) reads as
/// zero rather than wrapping.
pub fn prove_decode_phase_delta(
    before: (u64, u64, u64, u64, u64),
    after: (u64, u64, u64, u64, u64),
) -> (u64, u64, u64, u64, u64) {
    (
        after.0.saturating_sub(before.0),
        after.1.saturating_sub(before.1),
        after.2.saturating_sub(before.2),
        after.3.saturating_sub(before.3),
        after.4.saturating_sub(before.4),
    )
}

/// The dominant work phase of one `prove_decode` call (#1965):
/// which phase's counter is largest, and its share of the total
/// in permille. The per-call delta log already prints raw counts;
/// naming the dominant phase is the attribution the profile run
/// actually reads ("zeroing dominates" vs "polling dominates"
/// point at different fixes). Ties resolve to the earliest phase
/// in declaration order; an all-zero delta has no dominant phase.
pub fn prove_decode_dominant_phase(
    delta: (u64, u64, u64, u64, u64),
) -> Option<(&'static str, u32)> {
    let phases = [
        ("zero_pages", delta.0),
        ("write_words", delta.1),
        ("poll_iters", delta.2),
        ("checksum_pages", delta.3),
        ("readback_words", delta.4),
    ];
    let total: u64 = phases.iter().map(|(_, n)| *n).sum();
    if total == 0 {
        return None;
    }
    let (name, count) = phases
        .iter()
        .copied()
        .reduce(|best, phase| if phase.1 > best.1 { phase } else { best })
        .unwrap();
    Some((name, (count.saturating_mul(1000) / total) as u32))
}

impl<I: Io + Send> Engine<I> {
    pub(super) async fn prove_decode(
        &mut self,
        observer: &mut impl Observer,
    ) -> Result<DecodeProof, Error> {
        if self.state != State::IbVerified || self.decode_result.is_some() {
            return Err(Error::Busy);
        }
        let prior = self
            .ib_result
            .ok_or(Error::Busy)?
            .map_err(|_| Error::Busy)?;
        if self.seq != prior.fence.sequence || self.reg(RPTR)? != self.wptr {
            return Err(Error::Busy);
        }
        if self.decode_memory.is_none() {
            self.decode_memory = Some(
                self.ib_pool
                    .reserve(d::BYTES)
                    .map_err(|_| Error::Allocation)?,
            );
        }
        d::validate(self.decode_memory.as_ref().unwrap().address())?;
        self.state = State::DecodeTesting;
        self.decode_result = Some(Err(Error::Busy));
        self.decode_memory.as_mut().unwrap().publish();
        let counts_before = prove_decode_phase_counts();
        let result = self
            .prove_decode_inner(observer)
            .await
            .and_then(|proof| self.access(|_, _| Ok(proof)));
        // #1965: the counters' consumer — one log line per call
        // with this call's per-phase work, so a CI/profile run
        // log carries the split the issue asked for instead of a
        // bare ~25 s/decode total.
        {
            use core::fmt::Write as _;
            let d = prove_decode_phase_delta(counts_before, prove_decode_phase_counts());
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: prove_decode phases zero_pages={} write_words={} poll_iters={} checksum_pages={} readback_words={} dominant={} ({} permille)",
                d.0,
                d.1,
                d.2,
                d.3,
                d.4,
                prove_decode_dominant_phase(d).map_or("none", |(name, _)| name),
                prove_decode_dominant_phase(d).map_or(0, |(_, share)| share)
            );
        }
        self.state = match result {
            Ok(_) => State::DecodeVerified,
            Err(e) => State::Failed(e),
        };
        self.decode_result = Some(result);
        result
    }
    fn decode_bytes(&mut self, map: MmioRegion, at: u64, bytes: &[u8]) -> Result<(), Error> {
        PROVE_DECODE_WRITE_WORDS.fetch_add(
            bytes.len().div_ceil(4) as u64,
            core::sync::atomic::Ordering::Relaxed,
        );
        self.access(|io, l| {
            for (i, word) in bytes.chunks(4).enumerate() {
                let mut value = [0; 4];
                value[..word.len()].copy_from_slice(word);
                io.memory_write(map, at + i as u64 * 4, u32::from_le_bytes(value));
            }
            flush(io, l)
        })
    }
    async fn prove_decode_inner(
        &mut self,
        observer: &mut impl Observer,
    ) -> Result<DecodeProof, Error> {
        let memory = self.decode_memory.as_ref().ok_or(Error::Busy)?;
        let (map, base) = (memory.mapping(), memory.address());
        let create = d::ib(base, d::Phase::Create)?;
        let decode = d::ib(base, d::Phase::Decode)?;
        let destroy = d::ib(base, d::Phase::Destroy)?;
        // Every output starts at zero. Only hardware can produce the nonzero
        // reference checksum; stale picture data cannot satisfy this run.
        // #1965 reduction: bulk-fill in 256 KiB chunks with one
        // access/flush/delay per chunk instead of 1024 word writes
        // plus a flush and delay per page (~4.2M writes total).
        for chunk in (0..d::BYTES).step_by(256 * 1024) {
            let pages = ((d::BYTES - chunk) / 4096).min(64);
            PROVE_DECODE_ZERO_PAGES.fetch_add(pages, core::sync::atomic::Ordering::Relaxed);
            self.access(|io, l| {
                for page in (chunk..chunk + pages * 4096).step_by(4096) {
                    let value = if d::GUARDS.contains(&page) {
                        d::GUARD
                    } else {
                        0
                    };
                    io.memory_fill(map, page, 1024, value);
                }
                flush(io, l)
            })?;
            self.io.delay(1).await;
        }
        for (at, bytes) in [
            (d::CREATE_MSG, d::CREATE_MSG_BYTES),
            (d::DECODE_MSG, d::DECODE_MSG_BYTES),
            (
                d::DECODE_MSG + d::DECODE_MSG_BYTES.len() as u64,
                d::AVC_BYTES,
            ),
            (d::DESTROY_MSG, d::DESTROY_MSG_BYTES),
            (d::FEEDBACK, d::FEEDBACK_BYTES),
            (d::SCALING, d::SCALING_BYTES),
            (d::BITSTREAM, d::STREAM),
        ] {
            self.decode_bytes(map, at, bytes)?;
        }
        for (at, words) in [
            (d::CREATE_IB, &create),
            (d::DECODE_IB, &decode),
            (d::DESTROY_IB, &destroy),
        ] {
            PROVE_DECODE_WRITE_WORDS
                .fetch_add(words.len() as u64, core::sync::atomic::Ordering::Relaxed);
            self.access(|io, l| {
                for (i, &word) in words.iter().enumerate() {
                    io.memory_write(map, at + i as u64 * 4, word);
                }
                flush(io, l)
            })?;
        }
        let sample = observer
            .sample(Source::Vcn0)
            .await
            .map_err(Error::Interrupts)?;
        self.seq = self.seq.wrapping_add(1).max(1);
        let sequence = self.seq;
        let mut frame = [0; 24];
        frame[..3].copy_from_slice(&[0xb, 0x7f000, 0]);
        for (i, offset) in [d::CREATE_IB, d::DECODE_IB, d::DESTROY_IB]
            .into_iter()
            .enumerate()
        {
            let at = base + offset;
            frame[3 + i * 5..8 + i * 5].copy_from_slice(&[2, 0, at as u32, (at >> 32) as u32, 43]);
        }
        let at = self.memory.address() + FENCE;
        frame[18..].copy_from_slice(&[3, at as u32, (at >> 32) as u32, sequence, 4, 1]);
        let start = self.wptr;
        let next = self.emit(&frame)?;
        let mut complete = false;
        for _ in 0..20_000 {
            PROVE_DECODE_POLL_ITERS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let pointer = self.reg(RPTR)?;
            proof_pointer(pointer, start, next)?;
            let fence = self.completed_job()? == sequence;
            let irq = observer.observed(sample).await.map_err(Error::Interrupts)?;
            if pointer == next && fence && irq {
                complete = true;
                break;
            }
            self.io.delay(50).await;
        }
        if !complete {
            return Err(Error::Timeout);
        }
        let mut sum = 0u64;
        for chunk in (0..d::TARGET_BYTES).step_by(256 * 1024) {
            let pages = ((d::TARGET_BYTES - chunk) / 4096).min(64);
            PROVE_DECODE_CHECKSUM_PAGES.fetch_add(pages, core::sync::atomic::Ordering::Relaxed);
            sum += self.access(|io, l| {
                flush(io, l)?;
                Ok(io.memory_sum(map, d::TARGET + chunk, pages * 1024))
            })?;
            self.io.delay(1).await;
        }
        self.fence_guards(next)?;
        for guard in d::GUARDS {
            PROVE_DECODE_READBACK_WORDS.fetch_add(1024, core::sync::atomic::Ordering::Relaxed);
            self.access(|io, l| {
                flush(io, l)?;
                for at in (guard..guard + 4096).step_by(4) {
                    if io.memory_read(map, at) != d::GUARD {
                        return Err(Error::Readback);
                    }
                }
                Ok(())
            })?;
        }
        for (at, expected) in [
            (d::CREATE_IB, &create),
            (d::DECODE_IB, &decode),
            (d::DESTROY_IB, &destroy),
        ] {
            PROVE_DECODE_READBACK_WORDS.fetch_add(1024, core::sync::atomic::Ordering::Relaxed);
            self.access(|io, l| {
                flush(io, l)?;
                for n in 0..1024 {
                    if io.memory_read(map, at + n * 4)
                        != expected.get(n as usize).copied().unwrap_or(0)
                    {
                        return Err(Error::Readback);
                    }
                }
                Ok(())
            })?;
        }
        if !observer.observed(sample).await.map_err(Error::Interrupts)? {
            return Err(Error::Timeout);
        }
        if sum != d::EXPECTED_SUM {
            return Err(Error::DecodeChecksum(sum));
        }
        Ok(DecodeProof {
            completion: InterruptProof {
                fence: Proof {
                    sequence,
                    read_pointer: next,
                },
                msi_verified: sample.vector.is_some(),
            },
            output_sum: sum,
        })
    }
}

#[cfg(feature = "kernel-test")]
mod phase_delta_tests {
    use super::{prove_decode_dominant_phase, prove_decode_phase_delta};
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_prove_decode_phase_delta() -> TestResult {
        if prove_decode_phase_delta((1, 2, 3, 4, 5), (11, 22, 33, 44, 55)) != (10, 20, 30, 40, 50) {
            return TestResult::Fail("phase delta mismatch");
        }
        // Backwards pair saturates to zero, never wraps.
        if prove_decode_phase_delta((10, 0, 0, 0, 0), (3, 0, 0, 0, 0)) != (0, 0, 0, 0, 0) {
            return TestResult::Fail("phase delta must saturate");
        }
        if prove_decode_dominant_phase((0, 0, 0, 0, 0)).is_some()
            || prove_decode_dominant_phase((10, 30, 60, 0, 0)) != Some(("poll_iters", 600))
            || prove_decode_dominant_phase((50, 50, 0, 0, 0)) != Some(("zero_pages", 500))
        {
            return TestResult::Fail("dominant phase attribution drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("gpu/vcn-navi48", smoke_prove_decode_phase_delta);
}
