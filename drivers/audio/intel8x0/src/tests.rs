// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// The register behaviour follows Intel's ICH and ICH4 datasheets and what
// Linux v6.8 sound/pci/intel8x0.c expects of the other chipsets.
// Linux kernel credits: see LICENSES.md.

//! The driver on a model of the controller, which plays the samples that
//! its descriptors lead to.

use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_drivers_audio_ac97::model::Chip as Codec;
use narf_drivers_audio_ac97::{regs as ac97, BusOps};
use narf_drivers_audio_core::cyclic::Engine;
use narf_drivers_audio_core::pci_card::RegisterIo;
use narf_drivers_sound::format::{ChannelCount, HwParams, SampleFormat, SampleRate};
use narf_drivers_sound::hardware::PcmDevice;
use narf_drivers_sound::SoundError;
use narf_interrupts::IrqStatus;
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::chip::{Chip, ChipError};
use crate::link::{Function, LinkError, Registers};
use crate::pci::Card;
use crate::regs::{self, ali, global, stream, Family};

/// A board without anything special, on a virtual machine: no clock
/// measurement.
const QEMU: (u16, u16) = (0x1af4, 0x1100);

/// One bus master's own state.
#[derive(Clone, Debug, Default)]
struct Master {
    list: u32,
    civ: u8,
    lvi: u8,
    /// Without the halted bit.
    sr: u8,
    cr: u8,
    halted: bool,
    /// Bytes left of the descriptor, and where it is.
    left: u32,
    at: u32,
    moved: Vec<u8>,
}

#[derive(Debug)]
struct State {
    masters: [Master; 6],
    /// Everything that is not a bus master's.
    plain: [u8; 256],
    /// Every value of the global control register.
    controls: Vec<u32>,
    timeout: bool,
    last_input: u8,
    slept: bool,
    ali_answer: u16,
}

struct Model {
    family: Family,
    /// By serial input. A codec answers at the number of its place among
    /// those that are there, or, if `crossed`, the other way round.
    codecs: [Option<Arc<Codec>>; 3],
    crossed: bool,
    state: IrqSafeSpinLock<State>,
    /// Bytes that a sample count unit stands for, on the analogue output.
    wide: AtomicBool,
    /// Plays by the clock, so many frames a second, if not 0.
    hertz: AtomicU32,
    played_until: AtomicU64,
}

impl core::fmt::Debug for Model {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Model")
            .field("family", &self.family)
            .finish_non_exhaustive()
    }
}

fn memory<T>(address: u32) -> *mut T {
    narf_memory::PhysAddr::new(u64::from(address)).kernel_mut_ptr::<T>()
}

impl Model {
    fn new(family: Family, codecs: [Option<Codec>; 3]) -> Arc<Self> {
        Arc::new(Self::plain(family, codecs))
    }

    fn plain(family: Family, codecs: [Option<Codec>; 3]) -> Self {
        Self {
            family,
            codecs: codecs.map(|c| c.map(Arc::new)),
            crossed: false,
            state: IrqSafeSpinLock::new(State {
                masters: core::array::from_fn(|_| Master {
                    halted: true,
                    ..Master::default()
                }),
                plain: [0; 256],
                controls: Vec::new(),
                timeout: false,
                last_input: 0,
                slept: false,
                ali_answer: 0,
            }),
            wide: AtomicBool::new(false),
            hertz: AtomicU32::new(0),
            played_until: AtomicU64::new(0),
        }
    }

    fn unit(&self, index: usize) -> u32 {
        match self.family {
            Family::Sis => 1,
            _ if index == regs::PCM_OUT && self.wide.load(Ordering::Acquire) => 4,
            _ => 2,
        }
    }

    /// Read descriptor `civ`.
    fn load(&self, m: &mut Master, index: usize) {
        // SAFETY: the driver's descriptor list, which lives as long as the
        // stream is set up; 32 descriptors of 8 bytes.
        let (at, len) = unsafe {
            let d = memory::<u32>(m.list).add(usize::from(m.civ) * 2);
            (d.read_volatile(), d.add(1).read_volatile())
        };
        m.at = at;
        m.left = (len & 0xffff) * self.unit(index);
    }

    /// Move `bytes` through a stream that runs.
    fn play(&self, index: usize, bytes: usize) {
        let mut s = self.state.lock();
        self.advance(&mut s.masters[index], index, bytes);
    }

    fn advance(&self, m: &mut Master, index: usize, mut bytes: usize) {
        let capture = !(index == regs::PCM_OUT || Some(index) == self.family.spdif_stream());
        while bytes != 0 && !m.halted {
            let n = bytes.min(m.left as usize);
            for i in 0..n {
                let at = memory::<u8>(m.at + i as u32);
                // SAFETY: within the buffer that the descriptor describes.
                unsafe {
                    if capture {
                        at.write_volatile(m.moved.len() as u8);
                        m.moved.push(0);
                    } else {
                        m.moved.push(at.read_volatile());
                    }
                }
            }
            bytes -= n;
            m.at += n as u32;
            m.left -= n as u32;
            if m.left != 0 {
                continue;
            }
            m.sr |= stream::SR_COMPLETE;
            if m.civ == m.lvi {
                m.sr |= stream::SR_LAST;
                m.halted = true;
            } else {
                m.civ = (m.civ + 1) & 31;
                self.load(m, index);
            }
        }
    }

    fn moved(&self, index: usize) -> Vec<u8> {
        core::mem::take(&mut self.state.lock().masters[index].moved)
    }

    fn plain32(&self, at: u16) -> u32 {
        let s = self.state.lock();
        let at = usize::from(at);
        u32::from_le_bytes(core::array::from_fn(|i| s.plain[at + i]))
    }

    /// The stream that a register belongs to, and the offset in its block.
    fn master(&self, at: u16) -> Option<(usize, u16)> {
        let streams = self.family.streams();
        let index = streams
            .iter()
            // The global registers start right after the last one's.
            .position(|s| (s.base..s.base + 0x0c).contains(&at))?;
        let mut offset = at - streams[index].base;
        if self.family == Family::Sis {
            offset = match offset {
                stream::SR => stream::PICB,
                stream::PICB => stream::SR,
                other => other,
            };
        }
        Some((index, offset))
    }

    fn catch_up(&self) {
        let hertz = u64::from(self.hertz.load(Ordering::Acquire));
        if hertz == 0 {
            return;
        }
        let now = narf_time::monotonic_ns();
        let before = self.played_until.load(Ordering::Acquire);
        let frames = (now - before) * hertz / 1_000_000_000;
        self.played_until
            .store(before + frames * 1_000_000_000 / hertz, Ordering::Release);
        self.play(regs::PCM_OUT, frames as usize * 4);
    }

    fn interrupts(&self, s: &State) -> u32 {
        let mut bits = 0;
        for (m, at) in s.masters.iter().zip(self.family.streams()) {
            if m.sr & stream::SR_COMPLETE != 0 && m.cr & stream::CR_INTERRUPT != 0 {
                bits |= at.int;
            }
        }
        bits
    }

    fn global_status(&self) -> u32 {
        let s = self.state.lock();
        let control = u32::from_le_bytes(core::array::from_fn(|i| s.plain[0x2c + i]));
        let mut status = self.interrupts(&s);
        if control & (global::NO_COLD_RESET | global::LINK_OFF) == global::NO_COLD_RESET {
            for (codec, bit) in self.codecs.iter().zip(self.family.ready_bits()) {
                if codec.is_some() {
                    status |= bit;
                }
            }
        }
        if s.timeout {
            status |= global::READ_TIMEOUT;
        }
        if self.family == Family::Ich4 {
            status |= global::SAMPLE_16_20;
        }
        status
    }

    /// The codec that answers at number `num`, and its serial input.
    fn codec(&self, num: usize) -> Option<(u8, &Arc<Codec>)> {
        let mut there: Vec<_> = (0u8..)
            .zip(&self.codecs)
            .filter_map(|(i, c)| Some((i, c.as_ref()?)))
            .collect();
        if self.crossed {
            there.reverse();
        }
        there.get(num).copied()
    }

    /// Sleep takes the state of everything.
    fn lose_power(&self) {
        let mut s = self.state.lock();
        s.plain = [0; 256];
        for m in &mut s.masters {
            *m = Master {
                halted: true,
                moved: core::mem::take(&mut m.moved),
                ..Master::default()
            };
        }
        for codec in self.codecs.iter().flatten() {
            codec.lose_power();
        }
    }
}

/// The bus master window.
#[derive(Debug)]
struct Io(Arc<Model>);

impl RegisterIo for Io {
    fn read8(&self, at: u16) -> u8 {
        let model = &self.0;
        model.catch_up();
        if model.family != Family::Ali {
            if (global::STATUS..global::STATUS + 4).contains(&at) {
                return model.global_status().to_le_bytes()[usize::from(at - global::STATUS)];
            }
            if at == global::SDM {
                let s = model.state.lock();
                return s.plain[usize::from(at)] & !3 | s.last_input;
            }
        } else if at == ali::CSPSR {
            return ali::CSPSR_CODEC_READY | ali::CSPSR_READ_OK | ali::CSPSR_WRITE_OK;
        }
        let Some((index, offset)) = model.master(at) else {
            return model.state.lock().plain[usize::from(at)];
        };
        let unit = model.unit(index);
        let s = model.state.lock();
        let m = &s.masters[index];
        match offset {
            stream::CIV => m.civ,
            stream::LVI => m.lvi,
            stream::SR => m.sr | if m.halted { stream::SR_HALTED } else { 0 },
            stream::PICB => (m.left / unit) as u8,
            0x09 => ((m.left / unit) >> 8) as u8,
            stream::CR => m.cr,
            _ => 0,
        }
    }

    fn read16(&self, at: u16) -> u16 {
        // The SiS has its count where the status is elsewhere.
        if let Some((index, stream::PICB)) = self.0.master(at) {
            self.0.catch_up();
            let s = self.0.state.lock();
            return (s.masters[index].left / self.0.unit(index)) as u16;
        }
        if self.0.family == Family::Ali && at == ali::SPR {
            return self.0.state.lock().ali_answer;
        }
        u16::from_le_bytes([self.read8(at), self.read8(at + 1)])
    }

    fn read32(&self, at: u16) -> u32 {
        if self.0.family == Family::Ali && at == ali::INTERRUPTSR {
            let s = self.0.state.lock();
            return self.0.interrupts(&s);
        }
        u32::from_le_bytes(core::array::from_fn(|i| self.read8(at + i as u16)))
    }

    fn write8(&self, at: u16, value: u8) {
        let model = &self.0;
        model.catch_up();
        let Some((index, offset)) = model.master(at) else {
            model.state.lock().plain[usize::from(at)] = value;
            return;
        };
        let mut s = model.state.lock();
        let m = &mut s.masters[index];
        match offset {
            stream::LVI => {
                m.lvi = value & 31;
                if m.halted && m.cr & stream::CR_RUN != 0 && m.sr & stream::SR_LAST != 0 {
                    m.halted = false;
                    m.civ = (m.civ + 1) & 31;
                    model.load(m, index);
                }
            }
            stream::SR => m.sr &= !(value & stream::SR_CLEAR),
            stream::CR if value & stream::CR_RESET != 0 => {
                *m = Master {
                    halted: true,
                    moved: core::mem::take(&mut m.moved),
                    ..Master::default()
                };
            }
            stream::CR => {
                m.cr = value;
                if model.family == Family::Ali {
                    return;
                }
                let run = value & stream::CR_RUN != 0;
                if run && m.left == 0 {
                    model.load(m, index);
                }
                m.halted = !run;
            }
            _ => {}
        }
    }

    fn write16(&self, at: u16, value: u16) {
        if self.0.family == Family::Ali && at == ali::CPR_ADDR {
            let num = usize::from(value & ali::CPR_SECONDARY != 0);
            let reg = value as u8 & 0x7f;
            let Some((_, codec)) = self.0.codec(num) else {
                return;
            };
            if value & ali::CPR_READ != 0 {
                self.0.state.lock().ali_answer = codec.read(0, reg);
            } else {
                let data = u16::from_le_bytes([self.read8(ali::CPR), self.read8(ali::CPR + 1)]);
                codec.write(0, reg, data);
            }
            return;
        }
        for (i, byte) in value.to_le_bytes().into_iter().enumerate() {
            self.write8(at + i as u16, byte);
        }
    }

    fn write32(&self, at: u16, value: u32) {
        let model = &self.0;
        if let Some((index, stream::BDBAR)) = model.master(at) {
            model.state.lock().masters[index].list = value;
            return;
        }
        if model.family == Family::Ali {
            match at {
                ali::INTERRUPTSR => return,
                ali::DMACR => {
                    let mut s = model.state.lock();
                    for (index, m) in s.masters[..4].iter_mut().enumerate() {
                        let run = value >> index & 1 != 0 && value >> (index + 16) & 1 == 0;
                        if run && m.left == 0 {
                            model.load(m, index);
                        }
                        m.halted = !run;
                    }
                }
                _ => {}
            }
        } else if at == global::STATUS {
            let mut s = model.state.lock();
            if value & global::READ_TIMEOUT != 0 {
                s.timeout = false;
            }
            return;
        } else if at == global::CONTROL {
            model.state.lock().controls.push(value);
            let value = value & !global::WARM_RESET;
            for (i, byte) in value.to_le_bytes().into_iter().enumerate() {
                model.state.lock().plain[usize::from(at) + i] = byte;
            }
            return;
        }
        for (i, byte) in value.to_le_bytes().into_iter().enumerate() {
            model.state.lock().plain[usize::from(at) + i] = byte;
        }
    }
}

/// The codecs' window.
#[derive(Debug)]
struct Codecs(Arc<Model>);

impl RegisterIo for Codecs {
    fn read16(&self, at: u16) -> u16 {
        let found = self.0.codec(usize::from(at / 0x80));
        let mut s = self.0.state.lock();
        let Some((input, codec)) = found else {
            s.timeout = true;
            return 0xffff;
        };
        s.last_input = input;
        codec.read(0, (at & 0x7f) as u8)
    }
    fn write16(&self, at: u16, value: u16) {
        if let Some((_, codec)) = self.0.codec(usize::from(at / 0x80)) {
            codec.write(0, (at & 0x7f) as u8, value);
        }
    }
    fn read8(&self, _: u16) -> u8 {
        0xff
    }
    fn read32(&self, _: u16) -> u32 {
        u32::MAX
    }
    fn write8(&self, _: u16, _: u8) {}
    fn write32(&self, _: u16, _: u32) {}
}

struct Pci(Arc<Model>);

impl Function for Pci {
    fn spdif_interrupt(&self, on: bool) {
        self.0.state.lock().plain[0xff] = u8::from(on);
    }
    fn save(&self) {
        self.0.state.lock().slept = true;
    }
    fn restore(&self) {
        self.0.state.lock().slept = false;
    }
    /// Streams play when a test says so, and no time passes in between.
    fn now(&self) -> u64 {
        0
    }
}

fn bring_up(model: &Arc<Model>, board: (u16, u16)) -> Result<Card, ChipError> {
    let codecs = (model.family != Family::Ali)
        .then(|| Box::new(Codecs(model.clone())) as Box<dyn RegisterIo>);
    let registers = Registers::new(
        model.family,
        board,
        codecs,
        Box::new(Io(model.clone())),
        Box::new(Pci(model.clone())),
    );
    Chip::bring_up(registers, false).map(|chip| Card::new(Arc::new(chip), "Intel 82801AA-ICH"))
}

/// Unwrap, or fail the test.
macro_rules! ok {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(_) => return TestResult::Fail(concat!("failed: ", stringify!($e))),
        }
    };
}

/// The codec of QEMU's card.
fn sigmatel() -> Codec {
    Codec::plain(0x8384_7600)
}

fn analog(id: u32) -> Codec {
    Codec::open(id).six_channels()
}

const fn params(rate: SampleRate, period_size: u32, periods: u32) -> HwParams {
    HwParams {
        format: SampleFormat::S16LE,
        rate,
        channels: ChannelCount::Stereo,
        period_size,
        periods,
    }
}

fn pattern(from: usize, n: usize) -> Vec<u8> {
    (from..from + n).map(|i| (i * 7 + i / 251) as u8).collect()
}

/// QEMU's card: play through every descriptor more than once, with a number
/// of periods that does not divide 32.
fn smoke_intel8x0_playback() -> TestResult {
    let model = Model::new(Family::Intel, [Some(sigmatel()), None, None]);
    let card = ok!(bring_up(&model, QEMU));
    let info = card.info();
    kt_assert_eq!((info.driver, info.id), ("ICH", "I82801AAICH"));
    // Linux gives every codec a microphone channel, "MIC ADC".
    kt_assert_eq!((info.playback_count, info.capture_count), (1, 2));
    let caps = card.capabilities(false);
    kt_assert_eq!(caps.rates, [SampleRate::R48000]);
    kt_assert_eq!(caps.channels, [ChannelCount::Stereo]);
    kt_assert_eq!(caps.formats, [SampleFormat::S16LE]);
    kt_assert_eq!(card.chip.interrupt(), IrqStatus::None);

    let mut pcm = ok!(card.open(false, 0));
    kt_assert_eq!(card.open(false, 0).err(), Some(SoundError::DeviceBusy));
    kt_assert_eq!(card.open(false, 1).err(), Some(SoundError::NoSuchDevice));
    ok!(pcm.configure(params(SampleRate::R48000, 700, 3)));
    ok!(pcm.prepare());
    let buffer = 700 * 4 * 3;
    let mut sent = 0;
    let mut heard = Vec::new();
    kt_assert_eq!(pcm.write(&pattern(0, buffer)), Ok(buffer));
    sent += buffer;
    ok!(pcm.start());
    // Uneven steps, and an interrupt whenever a period ends: 40 laps.
    let mut interrupts = 0;
    while heard.len() < buffer * 40 {
        model.play(regs::PCM_OUT, 1108);
        heard.extend(model.moved(regs::PCM_OUT));
        if card.chip.interrupt() == IrqStatus::Handled {
            interrupts += 1;
        }
        kt_assert_eq!(pcm.pointer(), heard.len() as u64 / 4);
        let room = heard.len() + buffer - sent;
        let more = pattern(sent, room);
        kt_assert_eq!(pcm.write(&more), Ok(room));
        sent += room;
    }
    kt_assert!(heard == pattern(0, heard.len()));
    kt_assert!(interrupts >= 118);

    // A pause keeps the place.
    ok!(pcm.pause(true));
    model.play(regs::PCM_OUT, 4096);
    kt_assert!(model.moved(regs::PCM_OUT).is_empty());
    let at = pcm.pointer();
    ok!(pcm.pause(false));
    model.play(regs::PCM_OUT, 400);
    kt_assert_eq!(pcm.pointer(), at + 100);
    kt_assert!(model.moved(regs::PCM_OUT) == pattern(at as usize * 4, 400));

    // Nothing more comes: it stops by itself, and needs a prepare.
    model.play(regs::PCM_OUT, buffer - 400);
    let _ = card.chip.interrupt();
    kt_assert!(model.state.lock().masters[regs::PCM_OUT].halted);
    kt_assert!(pcm.write(&[0; 4]).is_err());
    ok!(pcm.prepare());
    kt_assert_eq!(pcm.pointer(), 0);
    drop(pcm);
    let _ = ok!(card.open(false, 0));
    TestResult::Pass
}
kernel_test_in!("intel8x0", smoke_intel8x0_playback);

/// Nobody looks for longer than the descriptors last: the hardware halts,
/// and is set off again.
fn smoke_intel8x0_late_service() -> TestResult {
    let model = Model::new(Family::Intel, [Some(sigmatel()), None, None]);
    let card = ok!(bring_up(&model, QEMU));
    let mut pcm = ok!(card.open(true, 0));
    // 32 descriptors are 32 KiB, eight laps of the buffer.
    ok!(pcm.configure(params(SampleRate::R48000, 256, 4)));
    ok!(pcm.prepare());
    ok!(pcm.free_running(true));
    ok!(pcm.start());
    model.play(regs::PCM_IN, 1024 * 40);
    kt_assert_eq!(model.moved(regs::PCM_IN).len(), 1024 * 32);
    kt_assert!(model.state.lock().masters[regs::PCM_IN].halted);
    let before = pcm.pointer();
    kt_assert_eq!(before % 1024, 0);
    kt_assert!(!model.state.lock().masters[regs::PCM_IN].halted);
    model.play(regs::PCM_IN, 512);
    kt_assert_eq!(pcm.pointer() % 1024, 128);
    let mut samples = [0; 512];
    ok!(pcm.reset());
    model.play(regs::PCM_IN, 512);
    kt_assert_eq!(pcm.read(&mut samples), Ok(512));
    let first = samples[0];
    kt_assert!(samples
        .iter()
        .enumerate()
        .all(|(i, s)| *s == first.wrapping_add(i as u8)));
    TestResult::Pass
}
kernel_test_in!("intel8x0", smoke_intel8x0_late_service);

/// Six channels, 20 bits, a second codec and the digital output.
fn smoke_intel8x0_ich4() -> TestResult {
    let mut model = Model::plain(
        Family::Ich4,
        [Some(analog(0x414c_4760)), Some(analog(0x414c_4760)), None],
    );
    model.crossed = true;
    let model = Arc::new(model);
    let card = ok!(bring_up(&model, QEMU));
    let info = card.info();
    kt_assert_eq!(info.driver, "ICH4");
    kt_assert_eq!(card.pcm_devices(false), Some(alloc::vec![0, 4]));
    let capture = card.pcm_devices(true).unwrap_or_default();
    kt_assert!(capture.contains(&0) && capture.contains(&3));
    // The first codec is on the second input, and the other way round.
    kt_assert_eq!(model.state.lock().plain[0x80] & 0xf8, 0x18);
    let caps = card.capabilities(false);
    kt_assert_eq!(caps.channels.last(), Some(&ChannelCount::Surround51));
    kt_assert!(caps.formats.contains(&SampleFormat::S32LE));
    kt_assert!(caps.rates.contains(&SampleRate::R44100));
    kt_assert_eq!(
        model.plain32(global::CONTROL) & global::SPDIF_MASK,
        global::SPDIF_SLOTS_10_11
    );

    let mut pcm = ok!(card.open(false, 0));
    model.wide.store(true, Ordering::Release);
    let wide = HwParams {
        format: SampleFormat::S32LE,
        channels: ChannelCount::Surround51,
        ..params(SampleRate::R44100, 512, 4)
    };
    kt_assert_eq!(card.sample_bits(false, 0, &wide), Some(20));
    ok!(pcm.configure(wide));
    ok!(pcm.prepare());
    let bits = global::CHANNELS_MASK | global::PCM_20BIT;
    kt_assert_eq!(
        model.plain32(global::CONTROL) & bits,
        global::CHANNELS_6 | global::PCM_20BIT
    );
    let Some((_, first)) = model.codec(0) else {
        return TestResult::Fail("no codec");
    };
    kt_assert_eq!(first.get(ac97::PCM_FRONT_DAC_RATE), 44100);
    kt_assert_eq!(pcm.write(&pattern(0, 24 * 2048)), Ok(24 * 2048));
    ok!(pcm.start());
    model.play(regs::PCM_OUT, 24 * 600);
    kt_assert_eq!(pcm.pointer(), 600);
    kt_assert!(model.moved(regs::PCM_OUT) == pattern(0, 24 * 600));

    // The digital output runs beside it.
    let mut digital = ok!(card.open(false, 4));
    ok!(digital.configure(params(SampleRate::R48000, 512, 4)));
    ok!(digital.prepare());
    kt_assert_eq!(digital.write(&pattern(9, 8192)), Ok(8192));
    ok!(digital.start());
    model.play(regs::ICH4_SPDIF, 4096);
    kt_assert_eq!(digital.pointer(), 1024);
    kt_assert_eq!(pcm.pointer(), 600);
    kt_assert_eq!(card.chip.interrupt(), IrqStatus::Handled);
    kt_assert_eq!(card.chip.interrupt(), IrqStatus::None);
    kt_assert_eq!(
        card.pcm_name(false, 4).as_deref(),
        Some("Intel 82801AA-ICH - IEC958")
    );
    let text = card.proc_text("intel8x0").unwrap_or_default();
    kt_assert!(text.contains("codecs ready    : primary secondary\n"));
    kt_assert!(text.contains("codecs SDIN     : 1 0 0\n"));
    kt_assert!(card
        .proc_files()
        .contains(&"codec97#0/ac97#0-1+regs".to_string()));

    // Each codec's converter for recording has the same slots, and the
    // controller has a stream for each.
    let slow = params(SampleRate::R22050, 512, 4);
    let mut mine = ok!(card.open(true, 0));
    ok!(mine.configure(slow));
    let mut other = ok!(card.open(true, 3));
    ok!(other.configure(params(SampleRate::R44100, 512, 4)));
    let Some((_, second)) = model.codec(1) else {
        return TestResult::Fail("no second codec");
    };
    kt_assert_eq!(first.get(ac97::PCM_LR_ADC_RATE), 22050);
    kt_assert_eq!(second.get(ac97::PCM_LR_ADC_RATE), 44100);
    drop(mine);
    ok!(ok!(card.open(true, 0)).configure(slow));
    TestResult::Pass
}
kernel_test_in!("intel8x0", smoke_intel8x0_ich4);

/// The SiS counts bytes, in the other register, and has its own channel bits.
fn smoke_intel8x0_sis() -> TestResult {
    let model = Model::new(Family::Sis, [Some(analog(0x414c_4760)), None, None]);
    let card = ok!(bring_up(&model, QEMU));
    kt_assert_eq!(model.plain32(global::SIS_UNMUTE) & 1, 1);
    kt_assert_eq!(card.capabilities(false).buffer_bytes.1, 65536);
    let mut pcm = ok!(card.open(false, 0));
    let six = HwParams {
        channels: ChannelCount::Surround51,
        ..params(SampleRate::R48000, 512, 4)
    };
    ok!(pcm.configure(six));
    ok!(pcm.prepare());
    kt_assert_eq!(
        model.plain32(global::CONTROL) & global::SIS_CHANNELS_MASK,
        global::SIS_CHANNELS_6
    );
    kt_assert_eq!(pcm.write(&pattern(0, 12 * 2048)), Ok(12 * 2048));
    ok!(pcm.start());
    model.play(regs::PCM_OUT, 12 * 700);
    kt_assert_eq!(card.chip.interrupt(), IrqStatus::Handled);
    kt_assert_eq!(pcm.pointer(), 700);
    kt_assert!(model.moved(regs::PCM_OUT) == pattern(0, 12 * 700));
    TestResult::Pass
}
kernel_test_in!("intel8x0", smoke_intel8x0_sis);

fn smoke_intel8x0_nforce() -> TestResult {
    let codec = || [Some(analog(0x414c_4760)), None, None];
    let model = Model::new(Family::Nforce, codec());
    let card = ok!(bring_up(&model, QEMU));
    kt_assert_eq!(card.info().driver, "NFORCE");
    kt_assert_eq!(card.pcm_devices(false), Some(alloc::vec![0, 2]));
    kt_assert_eq!(model.state.lock().plain[0xff], 1);
    kt_assert_eq!(
        card.device_capabilities(false, 2).rates,
        [SampleRate::R48000]
    );
    // Two channels first, then six.
    let mut pcm = ok!(card.open(false, 0));
    ok!(pcm.configure(HwParams {
        channels: ChannelCount::Surround51,
        ..params(SampleRate::R48000, 512, 4)
    }));
    model.state.lock().controls.clear();
    ok!(pcm.prepare());
    let steps: Vec<u32> = model
        .state
        .lock()
        .controls
        .iter()
        .map(|c| c & global::CHANNELS_MASK)
        .collect();
    kt_assert_eq!(steps, [0, global::CHANNELS_6]);

    // The ASUS KN8 has no use for the stream of its own.
    let model = Model::new(Family::Nforce, codec());
    let card = ok!(bring_up(&model, (0x147b, 0x1c1a)));
    kt_assert_eq!(card.info().driver, "ICH");
    kt_assert_eq!(card.pcm_devices(false), Some(alloc::vec![0]));
    kt_assert_eq!(model.state.lock().plain[0xff], 0);
    TestResult::Pass
}
kernel_test_in!("intel8x0", smoke_intel8x0_nforce);

/// The ALi has a command port to its codecs, and one register that starts
/// its streams.
fn smoke_intel8x0_ali() -> TestResult {
    let model = Model::new(Family::Ali, [Some(analog(0x414c_4760)), None, None]);
    let card = ok!(bring_up(&model, QEMU));
    kt_assert_eq!(card.mixer_name().as_deref(), Some("Realtek ALC655 rev 0"));
    // At its fixed rate only.
    kt_assert_eq!(card.capabilities(false).rates, [SampleRate::R48000]);
    let mut pcm = ok!(card.open(false, 0));
    ok!(pcm.configure(params(SampleRate::R48000, 512, 4)));
    ok!(pcm.prepare());
    kt_assert_eq!(pcm.write(&pattern(0, 8192)), Ok(8192));
    ok!(pcm.start());
    model.play(regs::PCM_OUT, 3000);
    kt_assert_eq!(card.chip.interrupt(), IrqStatus::Handled);
    kt_assert_eq!(pcm.pointer(), 750);
    ok!(pcm.pause(true));
    kt_assert_eq!(model.plain32(ali::DMACR), 0x2_0002);
    ok!(pcm.pause(false));
    model.play(regs::PCM_OUT, 1000);
    kt_assert_eq!(pcm.pointer(), 1000);
    kt_assert!(model.moved(regs::PCM_OUT) == pattern(0, 4000));
    let digital = ok!(card.open(false, 2));
    kt_assert!(model.plain32(ali::INTERFACECR) & ali::IF_SPDIF_OUT != 0);
    ok!(pcm.pause(true));
    card.chip.suspend();
    model.lose_power();
    kt_assert!(card.chip.resume());
    kt_assert!(model.plain32(ali::INTERFACECR) & ali::IF_SPDIF_OUT != 0);
    drop(digital);
    kt_assert!(model.plain32(ali::INTERFACECR) & ali::IF_SPDIF_OUT == 0);
    TestResult::Pass
}
kernel_test_in!("intel8x0", smoke_intel8x0_ali);

/// A paused stream goes on after a sleep that lost every register.
fn smoke_intel8x0_sleep() -> TestResult {
    let model = Model::new(Family::Ich4, [Some(analog(0x414c_4760)), None, None]);
    let card = ok!(bring_up(&model, QEMU));
    let volume = card
        .controls()
        .into_iter()
        .find(|c| {
            card.control_wire(*c)
                .is_some_and(|w| w.name.as_deref() == Some("PCM Playback Volume"))
        })
        .ok_or(());
    let volume = ok!(volume);
    let loud = narf_drivers_sound::mixer::ControlValue::Integer {
        left: 31,
        right: 31,
    };
    ok!(card.set_control(volume, loud));
    let mut pcm = ok!(card.open(false, 0));
    ok!(pcm.configure(params(SampleRate::R44100, 700, 3)));
    ok!(pcm.prepare());
    kt_assert_eq!(pcm.write(&pattern(0, 8400)), Ok(8400));
    ok!(pcm.start());
    model.play(regs::PCM_OUT, 3600);
    ok!(pcm.pause(true));
    let sdm = model.state.lock().plain[0x80];

    card.chip.suspend();
    kt_assert!(model.state.lock().slept);
    kt_assert_eq!(card.chip.interrupt(), IrqStatus::None);
    kt_assert!(pcm.pause(false).is_err());
    model.lose_power();
    kt_assert!(card.chip.resume());
    kt_assert!(!model.state.lock().slept);

    kt_assert_eq!(model.state.lock().plain[0x80], sdm);
    let Some((_, codec)) = model.codec(0) else {
        return TestResult::Fail("no codec");
    };
    kt_assert_eq!(codec.get(ac97::PCM_FRONT_DAC_RATE), 44100);
    kt_assert_eq!(codec.get(ac97::PCM) & 0x1f1f, 0);
    ok!(pcm.pause(false));
    model.play(regs::PCM_OUT, 4000);
    kt_assert_eq!(card.chip.interrupt(), IrqStatus::Handled);
    kt_assert_eq!(pcm.pointer(), 1900);
    kt_assert!(model.moved(regs::PCM_OUT) == pattern(0, 7600));
    // And around the end of the buffer, through the descriptor that was
    // shortened.
    let mut sent = 8400;
    for _ in 0..40 {
        let n = 2800 / 4 * 4;
        kt_assert_eq!(pcm.write(&pattern(sent, n)), Ok(n));
        sent += n;
        model.play(regs::PCM_OUT, n);
        let _ = card.chip.interrupt();
    }
    kt_assert_eq!(pcm.pointer(), 1900 + 700 * 40);
    kt_assert!(model.moved(regs::PCM_OUT) == pattern(7600, 2800 * 40));
    TestResult::Pass
}
kernel_test_in!("intel8x0", smoke_intel8x0_sleep);

/// A program that still has the card open when its driver is let go of does
/// not get to the hardware any more.
fn smoke_intel8x0_disconnect() -> TestResult {
    let model = Model::new(Family::Nforce, [Some(analog(0x414c_4760)), None, None]);
    let card = ok!(bring_up(&model, QEMU));
    let control = ok!(card.controls().first().copied().ok_or(()));
    let value = ok!(card.get_control(control));
    let mut pcm = ok!(card.open(false, 0));
    let p = params(SampleRate::R44100, 700, 3);
    ok!(pcm.configure(p));
    ok!(pcm.prepare());
    kt_assert_eq!(pcm.write(&pattern(0, 8400)), Ok(8400));
    ok!(pcm.start());
    card.chip.disconnect();
    model.play(regs::PCM_OUT, 4096);
    kt_assert!(model.moved(regs::PCM_OUT).is_empty());
    kt_assert_eq!(model.state.lock().plain[0xff], 0);

    // The next driver's work.
    model.lose_power();
    let before = model.state.lock().plain;
    kt_assert_eq!(card.chip.interrupt(), IrqStatus::None);
    kt_assert!(pcm.pause(false).is_err());
    kt_assert!(pcm.prepare().is_err());
    kt_assert!(pcm.configure(p).is_err());
    kt_assert!(card.set_control(control, value).is_err());
    kt_assert!(card.get_control(control).is_err());
    drop(pcm);
    kt_assert!(model.state.lock().plain == before);
    TestResult::Pass
}
kernel_test_in!("intel8x0", smoke_intel8x0_disconnect);

/// No codec, a modem codec only, and boards with a known fault.
fn smoke_intel8x0_boards() -> TestResult {
    let model = Model::new(Family::Intel, [None, None, None]);
    kt_assert_eq!(
        bring_up(&model, QEMU).err(),
        Some(ChipError::Link(LinkError::NoCodec))
    );
    kt_assert_eq!(model.plain32(global::CONTROL) & global::NO_COLD_RESET, 0);

    // The ThinkPad R32 must not have a cold reset.
    let model = Model::new(Family::Intel, [Some(sigmatel()), None, None]);
    Io(model.clone()).write32(global::CONTROL, global::NO_COLD_RESET);
    model.state.lock().controls.clear();
    model.hertz.store(48000, Ordering::Release);
    model
        .played_until
        .store(narf_time::monotonic_ns(), Ordering::Release);
    let card = ok!(bring_up(&model, (0x1014, 0x051f)));
    let controls = core::mem::take(&mut model.state.lock().controls);
    kt_assert!(controls.iter().all(|c| c & global::NO_COLD_RESET != 0));
    kt_assert!(controls.iter().any(|c| c & global::WARM_RESET != 0));
    kt_assert_eq!(card.chip.clock(), 48000);

    // A known clock is not measured: the model does not play.
    let model = Model::new(Family::Intel, [Some(analog(0x4144_5360)), None, None]);
    let card = ok!(bring_up(&model, (0x0e11, 0x008a)));
    kt_assert_eq!(card.chip.clock(), 41000);
    ok!(card
        .chip
        .configure(regs::PCM_OUT, &params(SampleRate::R48000, 1024, 4)));
    let Some((_, codec)) = model.codec(0) else {
        return TestResult::Fail("no codec");
    };
    kt_assert_eq!(codec.get(ac97::PCM_FRONT_DAC_RATE), 41000);
    TestResult::Pass
}
kernel_test_in!("intel8x0", smoke_intel8x0_boards);

/// A codec that is clocked with something else than it should be.
fn smoke_intel8x0_clock() -> TestResult {
    let model = Model::new(Family::Intel, [Some(sigmatel()), None, None]);
    model.hertz.store(44100, Ordering::Release);
    model
        .played_until
        .store(narf_time::monotonic_ns(), Ordering::Release);
    let card = ok!(bring_up(&model, (0x1234, 0x5678)));
    kt_assert_eq!(card.chip.clock(), 44100);
    // The rate register that makes 48000 Hz of it.
    kt_assert!(card.chip.bus.controls().count() > 10);

    use crate::chip::clock_from;
    kt_assert_eq!(clock_from(2400, 50_000), Some(48_000));
    kt_assert_eq!(clock_from(2050, 50_000), Some(41_000));
    kt_assert_eq!(clock_from(2205, 50_000), Some(44_100));
    kt_assert_eq!(clock_from(2300, 50_000), Some(50_086));
    kt_assert_eq!(clock_from(1900, 50_000), None);
    kt_assert_eq!(clock_from(3000, 50_000), None);
    kt_assert_eq!(clock_from(2400, 0), None);
    TestResult::Pass
}
kernel_test_in!("intel8x0", smoke_intel8x0_clock);

/// The card of the machine, if it has one: QEMU's.
fn smoke_intel8x0_live() -> TestResult {
    match crate::pci::live_test() {
        Ok(true) => TestResult::Pass,
        Ok(false) => TestResult::Skip("no such card"),
        Err(what) => TestResult::Fail(what),
    }
}
kernel_test_in!("intel8x0", smoke_intel8x0_live);
