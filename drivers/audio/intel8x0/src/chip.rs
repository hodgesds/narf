// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2000 Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - sound/pci/intel8x0.c (streams, snd_intel8x0_mixer,
//   intel8x0_measure_ac97_clock, power management) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/intel8x0.c
// Modified 2026-12-24: rewritten in Rust, with the position taken from the
// Modified 2026-12-26: retain requester-scoped DMA contexts for audio rings.
// descriptor in use rather than from counted interrupts.
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.

//! The streams and the codecs of one controller.
//!
//! A stream walks a circle of 32 descriptors, each of which is one period of
//! the buffer, and halts at the last valid one. That one is kept 31 ahead of
//! the one in use, by whoever looks at the stream next: the interrupt, or
//! the sound core asking for the position.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{fence, AtomicBool, AtomicU8, Ordering};

use narf_drivers_audio_ac97::{
    delay_us, flag, rate, regs as ac97, sample_rates, scap, sleep_ms, Bus, BusOps, CardBus, Codec,
    Link, Template, Want, DOUBLE_RATE_SLOTS,
};
use narf_drivers_audio_core::cyclic::{self, Engine, Limits, Stream, Trigger};
use narf_drivers_audio_core::native_pcm::Ring;
use narf_drivers_sound::format::{ChannelCount, HwParams, SampleFormat, SampleRate};
use narf_drivers_sound::SoundError;
use narf_interrupts::IrqStatus;
use narf_lib::sync::IrqSafeSpinLock;

use crate::link::{LinkError, Registers};
use crate::quirks;
use crate::regs::{self, ali, global, stream, Family, MAX_STREAMS};

const LAST: u8 = stream::DESCRIPTORS as u8 - 1;
/// "Interrupt when done", in a descriptor's second word.
const DESCRIPTOR_INTERRUPT: u32 = 1 << 31;

/// Why a card did not come up.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ChipError {
    Link(LinkError),
    /// The first codec is not a sound codec, or does not work.
    Codec(narf_drivers_audio_ac97::Error),
}

/// A stream's place in its circle of descriptors.
#[derive(Copy, Clone, Debug)]
struct Dma {
    /// Bytes in a period, and periods in the buffer.
    period: usize,
    periods: usize,
    /// The descriptor that was in use, and the one the hardware stops at.
    civ: u8,
    lvi: u8,
    /// Their periods.
    at: usize,
    ahead: usize,
    /// How far into the period the hardware was.
    done: usize,
    /// The register counts samples of `1 << shift` bytes.
    shift: u32,
}

impl Dma {
    /// Fill in descriptor `index` for `period`, without its first `skip`
    /// bytes.
    fn describe(&self, ring: &Ring, index: u8, period: usize, skip: usize) {
        let address = ring.data.dma_addr_at((period * self.period + skip) as u64);
        let len = ((self.period - skip) >> self.shift) as u32;
        // SAFETY: 32 descriptors of eight bytes are within the 4 KiB list,
        // and the index is one of theirs; the hardware reads this one only
        // after it becomes valid.
        unsafe {
            let at = ring.bdl.cpu_mut_ptr::<u32>().add(usize::from(index) * 2);
            // The buffer is below 4 GiB: see `limits`.
            at.write_volatile((address.raw() as u32).to_le());
            at.add(1)
                .write_volatile((DESCRIPTOR_INTERRUPT | len).to_le());
        }
        if ring.noncoherent {
            ring.bdl.sync(usize::from(index) * 8, 8);
        }
    }

    /// The hardware got to descriptor `civ`: hand it the ones it has left.
    fn advance(&mut self, ring: &Ring, civ: u8) -> bool {
        let steps = civ.wrapping_sub(self.civ) & LAST;
        for _ in 0..steps {
            self.at = (self.at + 1) % self.periods;
            self.ahead = (self.ahead + 1) % self.periods;
            self.lvi = (self.lvi + 1) & LAST;
            self.describe(ring, self.lvi, self.ahead, 0);
        }
        if steps != 0 {
            self.civ = civ;
            self.done = 0;
        }
        steps != 0
    }

    fn position(&self) -> usize {
        (self.at * self.period + self.done) % (self.period * self.periods)
    }
}

#[derive(Debug)]
pub struct Chip {
    regs: Arc<Registers>,
    pub bus: CardBus,
    /// How many codecs there are, sound codecs or not.
    codecs: usize,
    streams: [IrqSafeSpinLock<Stream>; MAX_STREAMS],
    dma: [IrqSafeSpinLock<Dma>; MAX_STREAMS],
    /// The most channels of the analogue output.
    channels: u8,
    /// The analogue output takes 20-bit samples.
    wide: bool,
    /// What the streams' converters take, as [`rate`] bits.
    rates: [u32; MAX_STREAMS],
    /// Every register access leaves a virtual machine.
    emulated: bool,
    /// The Intel 440MX.
    uncached: bool,
    asleep: AtomicBool,
    sdm: AtomicU8,
}

/// The codec bus's number for each stream, which is its place in [`wants`].
fn bus_stream(family: Family, stream: usize) -> Option<usize> {
    match (family, stream) {
        (_, regs::PCM_OUT) => Some(0),
        (_, regs::PCM_IN) => Some(1),
        (_, regs::MIC) => Some(2),
        (Family::Ich4, regs::ICH4_SPDIF) => Some(3),
        (Family::Ich4, regs::ICH4_PCM_IN2) => Some(4),
        (Family::Ich4, regs::ICH4_MIC2) => Some(5),
        (Family::Nforce | Family::Ali, regs::SPDIF) => Some(3),
        _ => None,
    }
}

/// The slots that the streams would like (`ac97_pcm_defs`).
fn wants(regs: &Registers) -> Vec<Want> {
    use narf_drivers_audio_ac97::regs::slot;
    const FRONT: u16 = slot::PCM_LEFT | slot::PCM_RIGHT;
    let one = |capture, spdif, slots| Want {
        capture,
        spdif,
        exclusive: true,
        slots,
        double_slots: 0,
    };
    let surround = slot::PCM_CENTER | slot::PCM_SLEFT | slot::PCM_SRIGHT | slot::LFE;
    let mut wants = alloc::vec![
        Want {
            double_slots: DOUBLE_RATE_SLOTS,
            ..one(false, false, FRONT | surround)
        },
        one(true, false, FRONT),
        one(true, false, slot::MIC),
    ];
    if regs.own_spdif {
        wants.push(one(false, true, slot::SPDIF_LEFT2 | slot::SPDIF_RIGHT2));
        if regs.family == Family::Ich4 {
            wants.push(one(true, false, FRONT));
            wants.push(one(true, false, slot::MIC));
        }
    }
    wants
}

/// Do `f`, and tell when it was done. `None` if it took so long that the time
/// says little about it: the CPU did something else meanwhile, or the
/// hypervisor did.
fn timed<R>(f: impl FnOnce() -> R) -> Option<(u64, R)> {
    /// Half a percent of what [`Chip::measure_clock`] plays.
    const STEADY_NS: u64 = 250_000;
    let before = narf_time::monotonic_ns();
    let result = f();
    let after = narf_time::monotonic_ns();
    (after - before <= STEADY_NS).then_some((after, result))
}

/// The bit clock that makes 48000 Hz come out as `frames` in `us`, or
/// `None` for a measurement that cannot be right.
pub(crate) fn clock_from(frames: u64, us: u64) -> Option<u32> {
    let hz = (frames * 1_000_000).checked_div(us)?;
    match hz {
        ..40_000 | 60_000.. => None,
        // Two boards that are known to exist.
        40_501..41_500 => Some(41_000),
        43_601..44_600 => Some(44_100),
        47_500..=48_500 => Some(48_000),
        _ => Some((48_000 * 48_000 / hz) as u32),
    }
}

impl Chip {
    /// Reset the controller, bring its codecs up and find out what the card
    /// can do. The interrupt handler goes in afterwards.
    pub fn bring_up(regs: Registers, uncached: bool) -> Result<Self, ChipError> {
        let regs = Arc::new(regs);
        let result = Self::probe(&regs, uncached);
        if result.is_err() {
            regs.abandon();
        }
        result
    }

    fn probe(regs: &Arc<Registers>, uncached: bool) -> Result<Self, ChipError> {
        regs.reset(None).map_err(ChipError::Link)?;
        let codecs = regs.find_codecs();
        let ich4 = regs.family == Family::Ich4;
        // The ALi does not work well with variable rates.
        let link = Link {
            no_vra: regs.family == Family::Ali,
            dra: regs.family != Family::Ali,
            ..Link::STANDARD
        };
        let mut bus = Bus::new(link);
        for num in 0..codecs {
            let template = Template {
                num: num as u8,
                // The ICH4 has converters' worth of inputs for a second
                // codec, which it can tell from the first's. Linux has the
                // streams for it but does not tell its slot allocator.
                scaps: if ich4 { scap::INDEP_SDIN } else { 0 },
                subsystem: regs.subsystem,
            };
            let ops: Arc<dyn BusOps> = regs.clone();
            match Codec::bring_up(ops, link, template) {
                Ok(codec) => bus.insert(num, codec),
                Err(error) if num == 0 => return Err(ChipError::Codec(error)),
                // Likely a modem.
                Err(_) => {}
            }
        }
        if let Some(first) = bus.codec_mut(0) {
            let _ = first.tune_board(quirks::BOARDS);
        }
        bus.assign(&wants(regs));

        let front = bus.stream(0).copied().unwrap_or_default();
        let has = |slot| front.slots & slot != 0;
        let eight = bus.codec(0).is_some_and(|c| c.flags & flag::HAS_8CH != 0);
        let channels = match (has(ac97::slot::PCM_SLEFT), has(ac97::slot::LFE)) {
            (true, true) if eight => 8,
            (true, true) => 6,
            (true, false) => 4,
            _ => 2,
        };
        let mut rates = [0; MAX_STREAMS];
        for (i, rates) in rates.iter_mut().enumerate() {
            if let Some(s) = bus_stream(regs.family, i).and_then(|s| bus.stream(s)) {
                *rates = s.rates;
            }
        }
        if regs.family == Family::Nforce && regs.own_spdif {
            rates[regs::SPDIF] &= rate::R48000;
        }
        let status = regs.io.read32(global::STATUS);
        let chip = Self {
            codecs,
            streams: core::array::from_fn(|i| {
                let playback = i == regs::PCM_OUT || Some(i) == regs.family.spdif_stream();
                IrqSafeSpinLock::new(Stream::new(!playback))
            }),
            dma: [const { IrqSafeSpinLock::new(Dma::new()) }; MAX_STREAMS],
            channels,
            wide: ich4 && status & global::SAMPLE_CAP == global::SAMPLE_16_20,
            rates,
            emulated: quirks::emulated(regs.subsystem),
            uncached,
            asleep: AtomicBool::new(false),
            sdm: AtomicU8::new(0),
            bus: CardBus::new(bus),
            regs: Arc::clone(regs),
        };
        if ich4 {
            chip.steer_inputs();
        }
        chip.route_spdif();
        if let Some(clock) = quirks::clock(regs.subsystem) {
            let _ = chip.bus.with(|bus| bus.set_clock(clock));
        } else if !chip.emulated {
            chip.measure_clock();
        }
        regs.report_troubles();
        Ok(chip)
    }

    /// Tell the ICH4 which codec each pair of inputs listens to.
    fn steer_inputs(&self) {
        let first = self.regs.input(0) << global::SDM_INPUT1_SHIFT;
        let second = self
            .bus
            .with(|bus| {
                let taken = bus.stream(4).map_or([0; 4], |s| *s.slots_by_codec());
                taken.iter().skip(1).position(|slots| *slots != 0)
            })
            .ok()
            .flatten()
            .map_or(0, |i| self.regs.input((i + 1).min(2)));
        let io = &self.regs.io;
        let sdm = io.read8(global::SDM) & !global::SDM_INPUTS_MASK;
        io.write8(
            global::SDM,
            sdm | global::SDM_STEER | first | second << global::SDM_INPUT2_SHIFT,
        );
    }

    /// The ICH4 sends its digital stream in slots 10 and 11.
    fn route_spdif(&self) {
        if self.regs.family == Family::Ich4 && self.regs.own_spdif {
            self.regs.update(
                global::CONTROL,
                global::SPDIF_MASK,
                global::SPDIF_SLOTS_10_11,
            );
            let _ = self.bus.with(|bus| {
                bus.codec_mut(0)
                    .map(|c| c.update_bits(ac97::EXTENDED_STATUS, 3 << 4, 3 << 4))
            });
        }
    }

    pub fn family(&self) -> Family {
        self.regs.family
    }

    pub fn own_spdif(&self) -> bool {
        self.regs.own_spdif
    }

    /// Whether some codec has converters for the stream.
    pub fn has_stream(&self, index: usize) -> bool {
        self.rates[index] != 0
    }

    // ── what the streams take ───────────────────────────────────────

    pub fn stream_rates(&self, index: usize) -> Vec<SampleRate> {
        sample_rates(self.rates[index])
    }

    pub fn stream_formats(&self, index: usize) -> Vec<SampleFormat> {
        let mut formats = alloc::vec![SampleFormat::S16LE];
        if index == regs::PCM_OUT && self.wide {
            formats.push(SampleFormat::S32LE);
        }
        formats
    }

    pub fn stream_channels(&self, index: usize) -> Vec<ChannelCount> {
        let most = if index == regs::PCM_OUT {
            self.channels
        } else {
            2
        };
        [
            ChannelCount::Stereo,
            ChannelCount::Quad,
            ChannelCount::Surround51,
            ChannelCount::Surround71,
        ]
        .into_iter()
        .filter(|c| c.count() <= most)
        .collect()
    }

    pub fn supports(&self, params: &HwParams) -> bool {
        // The rear channels' slots carry the second frame at a double rate.
        params.rate.hz() <= 48000 || params.channels == ChannelCount::Stereo
    }

    // ── stream registers ────────────────────────────────────────────

    fn base(&self, index: usize) -> u16 {
        self.regs.family.streams()[index].base
    }

    /// Set the halted stream up to start `from` bytes into the buffer.
    fn program(&self, index: usize, ring: &Ring, from: usize) {
        let periods = ring.params.periods as usize;
        let period = ring.bytes / periods;
        let at = from / period;
        let done = from % period;
        let dma = Dma {
            period,
            periods,
            civ: 0,
            lvi: LAST,
            at,
            ahead: (at + usize::from(LAST)) % periods,
            done,
            shift: if self.regs.family == Family::Sis {
                0
            } else if ring.params.format == SampleFormat::S16LE {
                1
            } else {
                2
            },
        };
        for i in 0..=LAST {
            let skip = if i == 0 { done } else { 0 };
            dma.describe(ring, i, (at + usize::from(i)) % periods, skip);
        }
        fence(Ordering::SeqCst);
        *self.dma[index].lock() = dma;
        let (base, io) = (self.base(index), &self.regs.io);
        io.write32(base + stream::BDBAR, ring.bdl.dma_addr().raw() as u32);
        io.write8(base + stream::LVI, LAST);
        io.write8(base + stream::CIV, 0);
        io.write8(base + self.regs.family.status_reg(), stream::SR_CLEAR);
    }

    /// How many channels, and how wide samples, go out on the link
    /// (`snd_intel8x0_setup_pcm_out`).
    fn set_output(&self, params: &HwParams) {
        let double = params.rate.hz() > 48000;
        let channels = if double { 4 } else { params.channels.count() };
        let pick = |four, six, eight| match channels {
            4 => four,
            6 => six,
            8 => eight,
            _ => 0,
        };
        match self.regs.family {
            Family::Ali => self.regs.update(
                ali::SCR,
                ali::SCR_CHANNELS_MASK,
                pick(ali::SCR_CHANNELS_4, ali::SCR_CHANNELS_6, 0),
            ),
            Family::Sis => self.regs.update(
                global::CONTROL,
                global::SIS_CHANNELS_MASK,
                pick(global::SIS_CHANNELS_4, global::SIS_CHANNELS_6, 0),
            ),
            family => {
                let mask = global::CHANNELS_MASK | global::PCM_20BIT;
                let mut value = pick(global::CHANNELS_4, global::CHANNELS_6, global::CHANNELS_8);
                if family == Family::Nforce && value != 0 {
                    // From two channels at rest, so that the first sample is
                    // the front left one's.
                    self.regs.update(global::CONTROL, mask, 0);
                    sleep_ms(50);
                    if self.asleep.load(Ordering::Acquire) {
                        return;
                    }
                }
                if family == Family::Ich4 && params.format != SampleFormat::S16LE {
                    value |= global::PCM_20BIT;
                }
                self.regs.update(global::CONTROL, mask, value);
            }
        }
    }

    fn run(&self, index: usize, trigger: Trigger, interrupt: bool) {
        let (base, io) = (self.base(index), &self.regs.io);
        let enable = if interrupt { stream::CR_INTERRUPT } else { 0 };
        if self.regs.family == Family::Ali {
            return self.run_ali(index, trigger);
        }
        match trigger {
            Trigger::Start | Trigger::Resume => {
                io.write8(base + stream::CR, enable | stream::CR_RUN);
            }
            Trigger::Pause => io.write8(base + stream::CR, enable),
            Trigger::Stop => {
                io.write8(base + stream::CR, 0);
                let status = base + self.regs.family.status_reg();
                // It ends the transfer it is in.
                for _ in 0..1000 {
                    if io.read8(status) & stream::SR_HALTED != 0 {
                        break;
                    }
                    delay_us(1);
                }
                let _ = self.regs.reset_stream(base);
            }
        }
    }

    /// The ALi starts its streams from one register.
    fn run_ali(&self, index: usize, trigger: Trigger) {
        let (base, io) = (self.base(index), &self.regs.io);
        let slot = (base - ali::STREAMS) / 0x10;
        let (run, pause) = (1u32 << slot, 1u32 << (slot + 16));
        match trigger {
            Trigger::Start | Trigger::Resume => {
                if index == regs::PCM_OUT || index == regs::SPDIF {
                    // Empty the FIFO, for the channels to start together.
                    // The shift is by bits, as in Linux.
                    let fifo = ali::FIFOCR[usize::from(slot / 4)];
                    let shift = slot % 4;
                    self.regs.update(fifo, 0xff << shift, 0x83 << shift);
                }
                io.write8(base + stream::CR, stream::CR_INTERRUPT);
                self.regs.update(ali::DMACR, run | pause, run);
            }
            Trigger::Stop | Trigger::Pause => {
                self.regs.update(ali::DMACR, pause, pause);
                io.write8(base + stream::CR, 0);
                for _ in 0..1000 {
                    if io.read8(base + stream::CR) == 0 {
                        break;
                    }
                    delay_us(1);
                }
                if trigger == Trigger::Pause {
                    return;
                }
                let _ = self.regs.reset_stream(base);
                let status = io.read8(base + stream::SR);
                io.write8(base + stream::SR, status | 0x1e);
                let pending = io.read32(ali::INTERRUPTSR);
                let mine = self.regs.family.streams()[index].int;
                io.write32(ali::INTERRUPTSR, pending & mine);
            }
        }
    }

    // ── interrupt ───────────────────────────────────────────────────

    /// Serve the interrupt line, which the controller may share.
    pub fn interrupt(&self) -> IrqStatus {
        if self.asleep.load(Ordering::Acquire) {
            return IrqStatus::None;
        }
        let io = &self.regs.io;
        let at = if self.regs.family == Family::Ali {
            ali::INTERRUPTSR
        } else {
            global::STATUS
        };
        let status = io.read32(at);
        if status == u32::MAX {
            return IrqStatus::None;
        }
        let streams = self.regs.family.streams();
        let ours = streams.iter().fold(0, |bits, s| bits | s.int);
        if status & ours == 0 {
            if status != 0 {
                io.write32(at, status);
                // Some nForce boards have interrupts that nobody owns up to.
                if self.regs.family == Family::Nforce {
                    return IrqStatus::Handled;
                }
            }
            return IrqStatus::None;
        }
        for (i, s) in streams.iter().enumerate() {
            if status & s.int == 0 {
                continue;
            }
            // First, so that a period that ends meanwhile interrupts again.
            let sr = s.base + self.regs.family.status_reg();
            io.write8(sr, io.read8(sr) & stream::SR_CLEAR);
            cyclic::interrupt(self, i);
        }
        io.write32(at, status & ours);
        IrqStatus::Handled
    }

    // ── clock ───────────────────────────────────────────────────────

    /// Play 50 ms of silence, and see how much of it was taken: some boards
    /// clock their codec with something else than the 24.576 MHz it wants.
    fn measure_clock(&self) {
        let params = HwParams {
            format: SampleFormat::S16LE,
            rate: SampleRate::R48000,
            channels: ChannelCount::Stereo,
            period_size: 4096,
            periods: 2,
        };
        let Ok(mut ring) = Ring::allocate_for(&self.regs.dma, params, u64::from(u32::MAX)) else {
            return;
        };
        ring.noncoherent = self.uncached;
        ring.reset();
        let set = self.bus.with(|bus| {
            bus.codec_mut(0)
                .map(|c| c.set_rate(ac97::PCM_FRONT_DAC_RATE, 48000))
        });
        if !matches!(set, Ok(Some(Ok(())))) {
            return;
        }
        let mut implausible = 0;
        for _ in 0..10 {
            self.program(regs::PCM_OUT, &ring, 0);
            // Without interrupts, for which there is no handler yet.
            let played = timed(|| self.run(regs::PCM_OUT, Trigger::Start, false))
                .and_then(|(start, ())| {
                    sleep_ms(50);
                    let sample = || timed(|| self.position(regs::PCM_OUT, &ring));
                    let (end, bytes) = (0..10).find_map(|_| sample())?;
                    Some(((end - start) / 1000, bytes))
                })
                // Later, the position may be one of the next lap.
                .filter(|(us, _)| *us < 100_000);
            self.run(regs::PCM_OUT, Trigger::Stop, false);
            let Some((us, bytes)) = played else {
                continue;
            };
            if let Some(clock) = clock_from((bytes / ring.frame_bytes) as u64, us) {
                let _ = self.bus.with(|bus| bus.set_clock(clock));
                return;
            }
            implausible += 1;
            if implausible == 3 {
                return;
            }
            sleep_ms(300);
        }
    }

    /// The bit clock that converter rates are set by.
    pub fn clock(&self) -> u32 {
        self.bus
            .with(|bus| bus.link.clock)
            .unwrap_or(Link::STANDARD.clock)
    }

    // ── sleep ───────────────────────────────────────────────────────

    pub fn suspend(&self) {
        for i in 0..self.regs.family.streams().len() {
            // The sound core pauses its own. Whatever still runs is told
            // that it lost its place.
            if self.streams[i].lock().ring().is_some_and(|r| r.running) {
                cyclic::stop(self, i);
            }
        }
        self.bus.suspend();
        if self.regs.family == Family::Ich4 {
            self.sdm
                .store(self.regs.io.read8(global::SDM), Ordering::Release);
        }
        self.asleep.store(true, Ordering::Release);
        self.regs.function.save();
    }

    /// Everything off, and hands off from here on: programs may still have
    /// streams open (`snd_intel8x0_free`).
    pub fn disconnect(&self) {
        self.asleep.store(true, Ordering::Release);
        // Whoever is at a stream right now is done with it after this, and
        // nobody starts one again.
        for i in 0..self.regs.family.streams().len() {
            cyclic::stop(self, i);
        }
        self.bus.disconnect();
        self.regs.quiet();
    }

    fn switch_ali_spdif(&self, on: bool) {
        let value = if on { ali::IF_SPDIF_OUT } else { 0 };
        self.regs.update(ali::INTERFACECR, ali::IF_SPDIF_OUT, value);
    }

    pub fn resume(&self) -> bool {
        self.regs.function.restore();
        let reset = self.regs.reset(Some(self.codecs));
        if self.regs.family == Family::Ich4 {
            self.regs
                .io
                .write8(global::SDM, self.sdm.load(Ordering::Acquire));
        }
        self.asleep.store(false, Ordering::Release);
        if self.regs.family == Family::Ali && self.streams[regs::SPDIF].lock().is_open() {
            // The reset has left the analogue streams on alone.
            self.switch_ali_spdif(true);
        }
        // Codecs put their registers back, the slots included.
        self.bus.resume();
        self.route_spdif();
        for i in 0..self.regs.family.streams().len() {
            let params = self.streams[i].lock().ring().map(|r| r.params);
            let Some(params) = params else {
                continue;
            };
            if i == regs::PCM_OUT {
                self.set_output(&params);
            }
            let s = self.streams[i].lock();
            if let Some(ring) = s.ring().filter(|r| r.prepared && !r.running) {
                // Go on where it was paused.
                self.program(i, ring, s.position());
            }
        }
        reset.is_ok()
    }

    /// `/proc/asound/cardN/intel8x0`.
    pub fn proc_text(&self) -> alloc::string::String {
        use core::fmt::Write as _;
        let mut out = alloc::string::String::from("Intel8x0\n\n");
        let family = self.regs.family;
        if family == Family::Ali || self.asleep.load(Ordering::Acquire) {
            return out;
        }
        let io = &self.regs.io;
        let (control, status) = (io.read32(global::CONTROL), io.read32(global::STATUS));
        let _ = writeln!(out, "Global control        : {control:#010x}");
        let _ = writeln!(out, "Global status         : {status:#010x}");
        if family == Family::Ich4 {
            let _ = writeln!(
                out,
                "SDM                   : {:#010x}",
                io.read32(global::SDM)
            );
        }
        out.push_str("AC'97 codecs ready    :");
        let mut any = false;
        for (bit, name) in family
            .ready_bits()
            .iter()
            .zip(["primary", "secondary", "tertiary"])
        {
            if status & bit != 0 {
                any = true;
                let _ = write!(out, " {name}");
            }
        }
        out.push_str(if any { "\n" } else { " none\n" });
        if matches!(family, Family::Ich4 | Family::Sis) {
            let _ = writeln!(
                out,
                "AC'97 codecs SDIN     : {} {} {}",
                self.regs.input(0),
                self.regs.input(1),
                self.regs.input(2)
            );
        }
        out
    }
}

impl Dma {
    const fn new() -> Self {
        Self {
            period: 1,
            periods: 1,
            civ: 0,
            lvi: 0,
            at: 0,
            ahead: 0,
            done: 0,
            shift: 0,
        }
    }
}

impl Engine for Chip {
    fn dma(&self) -> narf_io::DmaDevice {
        self.regs.dma.clone()
    }
    fn stream(&self, index: usize) -> &IrqSafeSpinLock<Stream> {
        &self.streams[index]
    }

    fn limits(&self, _index: usize) -> Limits {
        // A period must fit the 16-bit count: of bytes on the SiS, of
        // samples elsewhere.
        let buffer = if self.regs.family == Family::Sis {
            64 * 1024
        } else {
            128 * 1024
        };
        Limits {
            period: (32, buffer / 2),
            align: 4,
            periods: (2, 1024),
            buffer: (4096, buffer),
            dma_mask: u64::from(u32::MAX),
            noncoherent: self.uncached,
        }
    }

    fn claim(&self, index: usize, open: bool) -> Result<(), SoundError> {
        // Waking up comes to it too.
        let awake = !self.asleep.load(Ordering::Acquire);
        if self.regs.family == Family::Ali && index == regs::SPDIF && awake {
            self.switch_ali_spdif(open);
        }
        Ok(())
    }

    fn configure(&self, index: usize, params: &HwParams) -> Result<(), SoundError> {
        let at = bus_stream(self.regs.family, index).ok_or(SoundError::NoSuchDevice)?;
        let hz = params.rate.hz();
        if !self.supports(params) {
            return Err(SoundError::InvalidParams);
        }
        self.bus.with(|bus| {
            let slots = if hz > 48000 {
                DOUBLE_RATE_SLOTS
            } else {
                bus.stream(at).map_or(0, |s| s.slots)
            };
            bus.open_stream(at, hz, slots, false)?;
            if index == regs::PCM_OUT && !self.regs.own_spdif {
                // The digital output plays the same. It does not take every
                // rate that the converters do.
                if let Some(codec) = bus.codec_mut(0) {
                    let _ = codec.set_rate(ac97::SPDIF, hz);
                }
            }
            Ok(())
        })?
    }

    fn release(&self, index: usize) {
        if let Some(at) = bus_stream(self.regs.family, index) {
            self.bus.close_stream(at);
        }
    }

    fn settle(&self, index: usize, params: &HwParams) -> Result<(), SoundError> {
        if self.asleep.load(Ordering::Acquire) {
            return Err(SoundError::BadState);
        }
        if index == regs::PCM_OUT {
            self.set_output(params);
        }
        Ok(())
    }

    fn prepare(&self, index: usize, ring: &Ring) -> Result<(), SoundError> {
        if self.asleep.load(Ordering::Acquire) {
            return Err(SoundError::BadState);
        }
        self.program(index, ring, 0);
        Ok(())
    }

    fn trigger(&self, index: usize, _ring: &Ring, trigger: Trigger) -> Result<(), SoundError> {
        if self.asleep.load(Ordering::Acquire) {
            return Err(SoundError::BadState);
        }
        self.run(index, trigger, true);
        Ok(())
    }

    fn position(&self, index: usize, ring: &Ring) -> usize {
        let (base, io) = (self.base(index), &self.regs.io);
        let left_at = base + self.regs.family.left_reg();
        let mut dma = self.dma[index].lock();
        // The two registers change on their own: look until they agree.
        let mut sample = None;
        for _ in 0..10 {
            let civ = io.read8(base + stream::CIV) & LAST;
            let left = io.read16(left_at);
            if left == 0 {
                // Between two descriptors, or halted at the last.
                let status = io.read8(base + self.regs.family.status_reg());
                if status & stream::SR_HALTED != 0 && civ == dma.lvi {
                    sample = Some((civ, 0));
                    break;
                }
                delay_us(10);
                continue;
            }
            if civ != io.read8(base + stream::CIV) & LAST {
                continue;
            }
            // An emulated controller that plays as it is asked would never
            // give the same answer twice.
            if self.emulated || left == io.read16(left_at) {
                sample = Some((civ, left));
                break;
            }
        }
        let Some((civ, left)) = sample else {
            return dma.position();
        };
        let fresh = dma.advance(ring, civ);
        if fresh {
            fence(Ordering::SeqCst);
            // This also sets a stream off again that halted at the last.
            io.write8(base + stream::LVI, dma.lvi);
        }
        let left = usize::from(left) << dma.shift;
        // The count may be the next descriptor's already.
        dma.done = dma.done.max(dma.period.saturating_sub(left));
        dma.position()
    }

    fn now(&self) -> u64 {
        self.regs.function.now()
    }
}
