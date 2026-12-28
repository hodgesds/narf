// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// The stream states follow the sound core's PCM contract, for which Linux's
// is sound/core/pcm_native.c.
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! PCM streams of the plain bus masters: one cyclic buffer per stream, an
//! interrupt per period, and a register that tells the position.
//!
//! A driver implements [`Engine`]. [`open`] then hands out leases that keep
//! the buffer and count the frames, and the driver's interrupt handler calls
//! [`interrupt`] so that no lap of the buffer goes uncounted.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_drivers_sound::format::{ChannelCount, HwParams, SampleFormat, SampleRate};
use narf_drivers_sound::hardware::{PcmCapabilities, PcmHardware};
use narf_drivers_sound::SoundError;
use narf_lib::sync::IrqSafeSpinLock;
use narf_time::Deadline;

use crate::native_pcm::Ring;

/// How much longer than what is queued a drain may take.
const DRAIN_GRACE_MS: u64 = 500;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Trigger {
    Start,
    /// Halt for good: the next start is after a prepare.
    Stop,
    /// Halt, to go on from the same place.
    Pause,
    Resume,
}

/// Buffer sizes a stream takes, in bytes.
#[derive(Copy, Clone, Debug)]
pub struct Limits {
    pub period: (u32, u32),
    /// A period is a multiple of this.
    pub align: u32,
    pub periods: (u32, u32),
    pub buffer: (u32, u32),
    /// The highest address that the device reaches.
    pub dma_mask: u64,
    /// The CPU's caches must not hold any of the buffer.
    pub noncoherent: bool,
}

impl Limits {
    fn check(&self, params: HwParams) -> Result<(), SoundError> {
        let (period, bytes) = Ring::sizes(params)?;
        let within = |v: usize, (lo, hi): (u32, u32)| (lo as usize..=hi as usize).contains(&v);
        if within(period, self.period)
            && period % self.align.max(1) as usize == 0
            && within(params.periods as usize, self.periods)
            && within(bytes, self.buffer)
        {
            Ok(())
        } else {
            Err(SoundError::InvalidParams)
        }
    }

    /// These limits for the sound core.
    pub fn capabilities(
        &self,
        formats: Vec<SampleFormat>,
        rates: Vec<SampleRate>,
        channels: Vec<ChannelCount>,
    ) -> PcmCapabilities {
        // What is possible with the largest and with the smallest frame. The
        // core narrows it down by the bytes, once the frame is known.
        let sizes = || {
            formats.iter().flat_map(|format| {
                let sample = format.bytes_per_sample() as u32;
                channels.iter().map(move |c| u32::from(c.count()) * sample)
            })
        };
        let small = sizes().min().unwrap_or(1);
        let large = sizes().max().unwrap_or(1);
        PcmCapabilities {
            period_frames: (self.period.0.div_ceil(large), self.period.1 / small),
            period_bytes: self.period,
            periods: self.periods,
            buffer_bytes: self.buffer,
            period_byte_alignment: self.align,
            batch: false,
            formats,
            rates,
            channels,
        }
    }
}

/// One stream's software side.
#[derive(Debug)]
pub struct Stream {
    capture: bool,
    claimed: bool,
    ring: Option<Ring>,
    /// The DMA has run since the last prepare.
    started: bool,
    /// Where the hardware was, in bytes from the buffer's start, and when.
    position: usize,
    sampled: u64,
}

impl Stream {
    pub const fn new(capture: bool) -> Self {
        Self {
            capture,
            claimed: false,
            ring: None,
            started: false,
            position: 0,
            sampled: 0,
        }
    }

    pub fn is_open(&self) -> bool {
        self.claimed
    }

    /// The buffer, once there are parameters.
    pub fn ring(&self) -> Option<&Ring> {
        self.ring.as_ref()
    }

    /// Where the hardware was last seen, in bytes from the buffer's start.
    pub fn position(&self) -> usize {
        self.position
    }
}

/// A controller with [`Stream`]s. A stream's lock is held, and interrupts are
/// off, in every call that takes a [`Ring`]; the others may wait.
pub trait Engine: Send + Sync + core::fmt::Debug + 'static {
    fn dma(&self) -> narf_io::DmaDevice;
    fn stream(&self, index: usize) -> &IrqSafeSpinLock<Stream>;
    fn limits(&self, index: usize) -> Limits;
    /// A stream was opened or closed.
    fn claim(&self, _index: usize, _open: bool) -> Result<(), SoundError> {
        Ok(())
    }
    /// Set the converters up. The stream is halted.
    fn configure(&self, index: usize, params: &HwParams) -> Result<(), SoundError>;
    /// Undo [`Engine::configure`].
    fn release(&self, index: usize);
    /// What a prepare has to wait for, before [`Engine::prepare`].
    fn settle(&self, _index: usize, _params: &HwParams) -> Result<(), SoundError> {
        Ok(())
    }
    /// Point the halted DMA at the start of the buffer.
    fn prepare(&self, index: usize, ring: &Ring) -> Result<(), SoundError>;
    fn trigger(&self, index: usize, ring: &Ring, trigger: Trigger) -> Result<(), SoundError>;
    /// The hardware's place, in bytes from the start of the buffer. It must
    /// not go back except by starting over.
    fn position(&self, index: usize, ring: &Ring) -> usize;
    /// The time, in cycles of the timestamp counter. A model whose streams
    /// play when a test says so has its own.
    fn now(&self) -> u64 {
        narf_time::now_cycles()
    }
}

/// Bring a running stream's counts up to date.
fn update<E: Engine + ?Sized>(engine: &E, index: usize, s: &mut Stream) {
    let Some(ring) = s.ring.as_mut().filter(|ring| ring.running) else {
        return;
    };
    let position = engine.position(index, ring) % ring.bytes;
    // A sample is not a frame: the hardware may be between two channels.
    let position = position - position % ring.frame_bytes;
    let now = engine.now();
    let elapsed = now.wrapping_sub(s.sampled);
    // One lap at the stream's own rate.
    let lap_ns = ring.bytes as u64 * 1_000_000_000
        / (u64::from(ring.params.rate.hz()) * ring.frame_bytes as u64);
    let lap = narf_time::wall::ns_to_cycles(lap_ns).max(1);
    if !ring.free_running && elapsed >= lap {
        // Nobody looked for a whole lap: what played cannot be told from a
        // replay.
        ring.xrun = true;
        halt(engine, index, s);
        return;
    }
    let bytes = ring.bytes as u64;
    let mut delta = ((position + ring.bytes - s.position) % ring.bytes) as u64;
    if ring.free_running {
        let expected = (u128::from(elapsed) * u128::from(bytes) / u128::from(lap)) as u64;
        delta += (expected.saturating_sub(delta) + bytes / 2) / bytes * bytes;
    }
    s.position = position;
    s.sampled = now;
    let from = ring.hardware;
    ring.hardware += delta;
    if !s.capture && !ring.free_running {
        // The hardware comes round to what it has played: let it find
        // silence there.
        for byte in from..ring.hardware {
            // SAFETY: the offset is within the buffer, and the hardware has
            // left this part of it.
            unsafe {
                ring.data
                    .cpu_mut_ptr::<u8>()
                    .add((byte % bytes) as usize)
                    .write_volatile(ring.params.format.silence());
            }
        }
        ring.sync((from % bytes) as usize, delta as usize);
    }
    let behind = ring.hardware.saturating_sub(ring.application);
    if (s.capture && behind > bytes)
        || (!s.capture && !ring.free_running && ring.hardware >= ring.application)
    {
        ring.xrun = true;
        halt(engine, index, s);
    }
}

/// Stop the DMA; the stream needs a prepare to go on.
fn halt<E: Engine + ?Sized>(engine: &E, index: usize, s: &mut Stream) {
    if let Some(ring) = s.ring.as_mut() {
        if ring.prepared {
            // An engine that will not stop is not written to again before
            // its next prepare, which halts it first.
            let _ = engine.trigger(index, ring, Trigger::Stop);
        }
        ring.running = false;
        ring.prepared = false;
    }
}

/// A period ended, or may have: call this from the interrupt handler.
pub fn interrupt<E: Engine + ?Sized>(engine: &E, index: usize) {
    update(engine, index, &mut engine.stream(index).lock());
}

/// Halt a stream for good, as before a power transition that the sound core
/// did not announce.
pub fn stop<E: Engine + ?Sized>(engine: &E, index: usize) {
    halt(engine, index, &mut engine.stream(index).lock());
}

/// The one lease on a stream.
#[derive(Debug)]
struct Lease<E: Engine> {
    engine: Arc<E>,
    index: usize,
    capture: bool,
}

/// Lease a stream.
pub fn open<E: Engine>(engine: &Arc<E>, index: usize) -> Result<Box<dyn PcmHardware>, SoundError> {
    let capture = {
        let mut s = engine.stream(index).lock();
        if s.claimed {
            return Err(SoundError::DeviceBusy);
        }
        s.claimed = true;
        s.capture
    };
    if let Err(e) = engine.claim(index, true) {
        engine.stream(index).lock().claimed = false;
        return Err(e);
    }
    Ok(Box::new(Lease {
        engine: Arc::clone(engine),
        index,
        capture,
    }))
}

impl<E: Engine> Lease<E> {
    /// Work on the stream with its counts up to date.
    fn with<R>(
        &self,
        f: impl FnOnce(&E, &mut Stream) -> Result<R, SoundError>,
    ) -> Result<R, SoundError> {
        let mut s = self.engine.stream(self.index).lock();
        update(&*self.engine, self.index, &mut s);
        f(&self.engine, &mut s)
    }

    /// Halt the stream and give everything back that `configure` took.
    fn clear(&mut self) {
        let old = {
            let mut s = self.engine.stream(self.index).lock();
            halt(&*self.engine, self.index, &mut s);
            s.ring.take()
        };
        if old.is_some() {
            self.engine.release(self.index);
        }
    }
}

fn ring(s: &mut Stream) -> Result<&mut Ring, SoundError> {
    s.ring.as_mut().ok_or(SoundError::BadState)
}

impl<E: Engine> PcmHardware for Lease<E> {
    fn configure(&mut self, params: HwParams) -> Result<(), SoundError> {
        let limits = self.engine.limits(self.index);
        limits.check(params)?;
        self.clear();
        let mut ring = Ring::allocate_for(&self.engine.dma(), params, limits.dma_mask)?;
        ring.noncoherent = limits.noncoherent;
        self.engine.configure(self.index, &params)?;
        self.engine.stream(self.index).lock().ring = Some(ring);
        Ok(())
    }

    fn prepare(&mut self) -> Result<(), SoundError> {
        let params = {
            let mut s = self.engine.stream(self.index).lock();
            halt(&*self.engine, self.index, &mut s);
            ring(&mut s)?.params
        };
        self.engine.settle(self.index, &params)?;
        let mut s = self.engine.stream(self.index).lock();
        s.position = 0;
        s.started = false;
        let ring = ring(&mut s)?;
        ring.reset();
        let prepared = self.engine.prepare(self.index, ring);
        ring.prepared = prepared.is_ok();
        prepared
    }

    fn start(&mut self) -> Result<(), SoundError> {
        let mut s = self.engine.stream(self.index).lock();
        s.sampled = self.engine.now();
        let trigger = if s.started {
            Trigger::Resume
        } else {
            Trigger::Start
        };
        let ring = ring(&mut s)?;
        if !ring.prepared || ring.running || ring.xrun {
            return Err(SoundError::BadState);
        }
        self.engine.trigger(self.index, ring, trigger)?;
        ring.running = true;
        s.started = true;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), SoundError> {
        let mut s = self.engine.stream(self.index).lock();
        halt(&*self.engine, self.index, &mut s);
        Ok(())
    }

    fn pause(&mut self, paused: bool) -> Result<(), SoundError> {
        if !paused {
            return self.start();
        }
        let index = self.index;
        self.with(|engine, s| {
            let ring = ring(s)?;
            if ring.xrun {
                // It has stopped by itself, maybe just now: there is nothing
                // to pause, and nothing in the way of a system sleep. Going
                // on is what fails.
                return Ok(());
            }
            if !ring.running {
                return Err(SoundError::BadState);
            }
            engine.trigger(index, ring, Trigger::Pause)?;
            ring.running = false;
            Ok(())
        })
    }

    fn reset(&mut self) -> Result<(), SoundError> {
        self.with(|_, s| {
            let ring = ring(s)?;
            ring.application = ring.hardware;
            Ok(())
        })
    }

    fn free_running(&mut self, enabled: bool) -> Result<(), SoundError> {
        self.with(|_, s| {
            ring(s)?.free_running = enabled;
            Ok(())
        })
    }

    fn overwrite(&mut self, frame: u64, data: &[u8]) -> Result<(), SoundError> {
        if self.capture {
            return Err(SoundError::BadState);
        }
        ring(&mut self.engine.stream(self.index).lock())?.overwrite(frame, data)
    }

    fn pointer(&self) -> u64 {
        self.with(|_, s| ring(s).map(|r| r.hardware / r.frame_bytes as u64))
            .unwrap_or(0)
    }

    fn write(&mut self, data: &[u8]) -> Result<usize, SoundError> {
        if self.capture {
            return Err(SoundError::BadState);
        }
        self.with(|_, s| ring(s)?.write(data))
    }

    fn read(&mut self, data: &mut [u8]) -> Result<usize, SoundError> {
        if !self.capture {
            return Err(SoundError::BadState);
        }
        let index = self.index;
        self.with(|engine, s| {
            let from = ring(s)?.application;
            let count = ring(s)?.read(data)?;
            // The hardware may have come round while the bytes were copied.
            update(engine, index, s);
            let ring = ring(s)?;
            if ring.xrun || ring.hardware.saturating_sub(from) > ring.bytes as u64 {
                ring.xrun = true;
                halt(engine, index, s);
                return Err(SoundError::BadState);
            }
            Ok(count)
        })
    }

    fn drain(&mut self) -> Result<(), SoundError> {
        if self.capture {
            return self.stop();
        }
        let queued_ms = self.with(|_, s| {
            let ring = ring(s)?;
            let queued = ring.application.saturating_sub(ring.hardware);
            let rate = u64::from(ring.params.rate.hz()) * ring.frame_bytes as u64;
            Ok(queued * 1000 / rate)
        })?;
        let deadline = Deadline::after_ms(queued_ms + DRAIN_GRACE_MS);
        let mut result = Err(SoundError::BadState);
        let done = || {
            let state = self.with(|_, s| {
                let ring = ring(s)?;
                if ring.hardware >= ring.application {
                    Ok(true)
                } else if ring.running {
                    Ok(false)
                } else {
                    Err(SoundError::BadState)
                }
            });
            match state {
                Ok(false) => false,
                state => {
                    result = state.map(|_| ());
                    true
                }
            }
        };
        let _ = narf_scheduler::responsive_spin_until(done, deadline);
        self.stop()?;
        result
    }
}

impl<E: Engine> Drop for Lease<E> {
    fn drop(&mut self) {
        self.clear();
        let _ = self.engine.claim(self.index, false);
        self.engine.stream(self.index).lock().claimed = false;
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    //! Streams on an engine whose position the test moves.

    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    #[derive(Debug)]
    struct Fake {
        streams: [IrqSafeSpinLock<Stream>; 2],
        position: AtomicUsize,
        configured: AtomicUsize,
        refuse: AtomicBool,
        clock: AtomicU64,
        triggers: IrqSafeSpinLock<Vec<Trigger>>,
    }

    impl Fake {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                streams: [
                    IrqSafeSpinLock::new(Stream::new(false)),
                    IrqSafeSpinLock::new(Stream::new(true)),
                ],
                position: AtomicUsize::new(0),
                configured: AtomicUsize::new(0),
                refuse: AtomicBool::new(false),
                clock: AtomicU64::new(0),
                triggers: IrqSafeSpinLock::new(Vec::new()),
            })
        }
        fn at(&self, position: usize) {
            self.position.store(position, Ordering::Release);
        }
        fn wait_ms(&self, ms: u64) {
            let cycles = narf_time::wall::ns_to_cycles(ms * 1_000_000);
            self.clock.fetch_add(cycles, Ordering::AcqRel);
        }
        fn triggers(&self) -> Vec<Trigger> {
            core::mem::take(&mut self.triggers.lock())
        }
    }

    impl Engine for Fake {
        fn dma(&self) -> narf_io::DmaDevice {
            narf_io::DmaDevice::coherent()
        }
        fn stream(&self, index: usize) -> &IrqSafeSpinLock<Stream> {
            &self.streams[index]
        }
        fn limits(&self, _: usize) -> Limits {
            Limits {
                period: (64, 65536),
                align: 4,
                periods: (2, 8),
                buffer: (4096, 65536),
                dma_mask: u64::from(u32::MAX),
                noncoherent: false,
            }
        }
        fn configure(&self, _: usize, _: &HwParams) -> Result<(), SoundError> {
            if self.refuse.load(Ordering::Acquire) {
                return Err(SoundError::InvalidParams);
            }
            self.configured.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }
        fn release(&self, _: usize) {
            self.configured.fetch_sub(1, Ordering::AcqRel);
        }
        fn prepare(&self, _: usize, _: &Ring) -> Result<(), SoundError> {
            self.at(0);
            Ok(())
        }
        fn trigger(&self, _: usize, _: &Ring, trigger: Trigger) -> Result<(), SoundError> {
            self.triggers.lock().push(trigger);
            Ok(())
        }
        fn position(&self, _: usize, _: &Ring) -> usize {
            self.position.load(Ordering::Acquire)
        }
        fn now(&self) -> u64 {
            self.clock.load(Ordering::Acquire)
        }
    }

    /// Four periods of 1024 frames, which last 743 ms.
    fn params(format: SampleFormat) -> HwParams {
        HwParams {
            format,
            rate: SampleRate::R5512,
            channels: ChannelCount::Stereo,
            period_size: 1024,
            periods: 4,
        }
    }

    macro_rules! ok {
        ($e:expr) => {
            match $e {
                Ok(v) => v,
                Err(_) => return TestResult::Fail(concat!("failed: ", stringify!($e))),
            }
        };
    }

    fn smoke_cyclic_playback() -> TestResult {
        let fake = Fake::new();
        let mut pcm = ok!(open(&fake, 0));
        kt_assert!(open(&fake, 0).is_err());
        let p = params(SampleFormat::U8);
        for bad in [
            HwParams { periods: 1, ..p },
            HwParams { periods: 9, ..p },
            HwParams {
                period_size: 31,
                ..p
            },
        ] {
            kt_assert_eq!(pcm.configure(bad), Err(SoundError::InvalidParams));
        }
        ok!(pcm.configure(p));
        kt_assert!(pcm.start().is_err());
        ok!(pcm.prepare());
        // The whole buffer and no more.
        kt_assert_eq!(pcm.write(&[7; 10000]), Ok(8192));
        kt_assert_eq!(pcm.write(&[7; 2]), Ok(0));
        ok!(pcm.start());
        kt_assert!(pcm.start().is_err());
        // Between two channels of a frame.
        fake.at(2049);
        kt_assert_eq!(pcm.pointer(), 1024);
        let played = {
            let s = fake.streams[0].lock();
            let Some(ring) = s.ring() else {
                return TestResult::Fail("no buffer");
            };
            // SAFETY: both offsets are within the 8192-byte buffer.
            unsafe {
                let p = ring.data.cpu_ptr::<u8>();
                (p.add(2047).read_volatile(), p.add(2048).read_volatile())
            }
        };
        kt_assert_eq!(played, (0x80, 7));
        // The interrupt counts too, so the hardware may wrap.
        kt_assert_eq!(pcm.write(&[7; 2048]), Ok(2048));
        fake.at(8190);
        interrupt(&*fake, 0);
        fake.at(1000);
        kt_assert_eq!(pcm.pointer(), 4596);
        ok!(pcm.pause(true));
        fake.at(1500);
        kt_assert_eq!(pcm.pointer(), 4596);
        kt_assert!(pcm.pause(true).is_err());
        ok!(pcm.pause(false));
        kt_assert_eq!(pcm.pointer(), 4846);
        // Nothing left to play: the stream stops and wants a prepare. A
        // pause that comes too late does no harm.
        fake.at(2048);
        kt_assert_eq!(pcm.pointer(), 5120);
        ok!(pcm.pause(true));
        kt_assert!(pcm.pause(false).is_err());
        kt_assert_eq!(
            fake.triggers(),
            [
                Trigger::Start,
                Trigger::Pause,
                Trigger::Resume,
                Trigger::Stop
            ]
        );
        kt_assert!(pcm.write(&[7; 2]).is_err());
        ok!(pcm.prepare());
        kt_assert_eq!(pcm.pointer(), 0);
        ok!(pcm.drain());
        // What configure took comes back, also when the next one fails.
        fake.refuse.store(true, Ordering::Release);
        kt_assert!(pcm.configure(p).is_err());
        kt_assert_eq!(fake.configured.load(Ordering::Acquire), 0);
        fake.refuse.store(false, Ordering::Release);
        ok!(pcm.configure(p));
        drop(pcm);
        kt_assert_eq!(fake.configured.load(Ordering::Acquire), 0);
        kt_assert!(!fake.streams[0].lock().is_open());
        TestResult::Pass
    }
    kernel_test_in!("audio", smoke_cyclic_playback);

    fn smoke_cyclic_capture() -> TestResult {
        let fake = Fake::new();
        let mut pcm = ok!(open(&fake, 1));
        ok!(pcm.configure(params(SampleFormat::S16LE)));
        ok!(pcm.prepare());
        ok!(pcm.start());
        kt_assert!(pcm.write(&[0; 4]).is_err());
        let mut out = [0; 4096];
        kt_assert_eq!(pcm.read(&mut out), Ok(0));
        fake.at(4099);
        kt_assert_eq!(pcm.read(&mut out), Ok(4096));
        kt_assert_eq!(pcm.read(&mut out), Ok(0));
        // Free-running streams leave overruns to the sound core.
        ok!(pcm.free_running(true));
        fake.at(16380);
        kt_assert_eq!(pcm.pointer(), 4095);
        // One frame more than the buffer holds is waiting.
        fake.at(4100);
        kt_assert_eq!(pcm.pointer(), 5121);
        kt_assert!(pcm.read(&mut out).is_err());
        ok!(pcm.stop());
        TestResult::Pass
    }
    kernel_test_in!("audio", smoke_cyclic_capture);

    /// A position does not tell how often the hardware came round, so the
    /// time does. A lap of the buffer is 743 ms.
    fn smoke_cyclic_laps() -> TestResult {
        let fake = Fake::new();
        let mut pcm = ok!(open(&fake, 1));
        ok!(pcm.configure(params(SampleFormat::U8)));
        ok!(pcm.prepare());
        // The time before the start does not count, nor that of a pause.
        fake.wait_ms(5000);
        ok!(pcm.start());
        fake.at(4096);
        fake.wait_ms(740);
        kt_assert_eq!(pcm.pointer(), 2048);
        ok!(pcm.pause(true));
        fake.wait_ms(5000);
        ok!(pcm.pause(false));
        kt_assert_eq!(pcm.read(&mut [0; 4096]), Ok(4096));
        // Samples may be lost now, and the program is told.
        fake.wait_ms(744);
        kt_assert_eq!(pcm.pointer(), 2048);
        kt_assert!(pcm.read(&mut [0; 2]).is_err());
        kt_assert!(pcm.start().is_err());

        // Playback that goes round for the sound core: three laps and a half.
        let fake = Fake::new();
        let mut pcm = ok!(open(&fake, 0));
        ok!(pcm.configure(params(SampleFormat::U8)));
        ok!(pcm.free_running(true));
        ok!(pcm.prepare());
        ok!(pcm.start());
        fake.at(4096);
        fake.wait_ms(2600);
        kt_assert_eq!(pcm.pointer(), 3 * 4096 + 2048);
        TestResult::Pass
    }
    kernel_test_in!("audio", smoke_cyclic_laps);

    fn smoke_cyclic_limits() -> TestResult {
        let limits = Fake::new().limits(0);
        let caps = limits.capabilities(
            alloc::vec![SampleFormat::U8, SampleFormat::S16LE],
            alloc::vec![SampleRate::R8000],
            alloc::vec![ChannelCount::Mono, ChannelCount::Stereo],
        );
        kt_assert_eq!(caps.period_frames, (16, 65536));
        kt_assert_eq!(caps.period_bytes, (64, 65536));
        kt_assert_eq!(caps.buffer_bytes, (4096, 65536));
        kt_assert_eq!(caps.period_byte_alignment, 4);
        TestResult::Pass
    }
    kernel_test_in!("audio", smoke_cyclic_limits);
}
