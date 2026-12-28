// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// The register behaviour follows the AudioPCI ES1370 and ES1371 datasheets
// and what Linux v6.8 sound/pci/ens1370.c expects of the chips.
// Linux kernel credits: see LICENSES.md.

//! The driver on a model of the chips, which plays and records the buffers
//! that its registers point to.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_drivers_audio_ac97::model::Chip as Codec;
use narf_drivers_audio_ac97::{regs as ac97, BusOps};
use narf_drivers_audio_core::pci_card::RegisterIo;
use narf_drivers_sound::format::{ChannelCount, HwParams, SampleFormat, SampleRate};
use narf_drivers_sound::hardware::PcmDevice;
use narf_drivers_sound::mixer::{ControlId, ControlValue};
use narf_drivers_sound::SoundError;
use narf_interrupts::IrqStatus;
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::chip::{Chip, ChipError};
use crate::link::{Platform, Registers};
use crate::pci::Card;
use crate::regs::{
    self, codec, control, src, status, Identity, ADC, ALL_ENABLES, CHANNEL, DAC1, DAC2,
};

/// One channel's own state.
#[derive(Clone, Debug, Default)]
struct Channel {
    frame: u32,
    /// The last word of the buffer, and the byte that comes next.
    last: u32,
    at: usize,
    count: u32,
    /// Bytes of a frame that are done, and frames until the interrupt.
    part: usize,
    left: u32,
    moved: Vec<u8>,
}

#[derive(Debug, Default)]
struct State {
    control: u32,
    serial: u32,
    status: u32,
    page: u32,
    channels: [Channel; 3],
    pending: u32,
    phantom: u32,
    channel_status: u32,
    /// The AK4531's registers, and for how many looks it is busy.
    ak4531: [u8; 32],
    busy: u32,
    /// The converter: its memory, the last command, and its clock, which
    /// goes on with each look.
    memory: Vec<u16>,
    command: u32,
    ticks: u32,
    stuck: bool,
    /// The codec: its answer, and how many looks away it is.
    answer: u16,
    away: u32,
    /// Commands that came at the wrong time.
    lost: usize,
    /// Looks at the control register since the last command.
    looks: u32,
    slept_ms: u64,
    saved: bool,
}

struct Model {
    id: Identity,
    codec: Option<Codec>,
    state: IrqSafeSpinLock<State>,
}

impl core::fmt::Debug for Model {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Model").field("id", &self.id).finish()
    }
}

fn frame_bytes(serial: u32, index: usize) -> usize {
    let mode = serial >> CHANNEL[index].mode_shift & 3;
    1 << ((mode & 1) + (mode >> 1))
}

impl Model {
    fn new(vendor: u16, device: u16, revision: u8, codec: Option<Codec>) -> Arc<Self> {
        Self::on_board(vendor, device, revision, codec, (0x1274, device))
    }

    fn on_board(
        vendor: u16,
        device: u16,
        revision: u8,
        codec: Option<Codec>,
        board: (u16, u16),
    ) -> Arc<Self> {
        Arc::new(Self {
            id: Identity {
                vendor,
                device,
                revision,
                board,
            },
            codec,
            state: IrqSafeSpinLock::new(State {
                memory: alloc::vec![0; 128],
                ..State::default()
            }),
        })
    }

    fn es1370() -> Arc<Self> {
        Self::new(0x1274, 0x5000, 0, None)
    }

    /// Move `bytes` through a channel, if it runs.
    fn play(&self, index: usize, bytes: usize) {
        let mut state = self.state.lock();
        let s = &mut *state;
        let bits = &CHANNEL[index];
        if s.control & bits.enable == 0 || s.serial & bits.pause != 0 {
            return;
        }
        let frame = frame_bytes(s.serial, index);
        let c = &mut s.channels[index];
        for _ in 0..bytes {
            let address = u64::from(c.frame) + c.at as u64;
            let at = narf_memory::PhysAddr::new(address).kernel_mut_ptr::<u8>();
            // SAFETY: within the buffer that the driver programmed.
            unsafe {
                if bits.capture {
                    at.write_volatile(c.moved.len() as u8);
                    c.moved.push(0);
                } else {
                    c.moved.push(at.read_volatile());
                }
            }
            c.at = (c.at + 1) % ((c.last as usize + 1) * 4);
            c.part += 1;
            if c.part < frame {
                continue;
            }
            c.part = 0;
            c.left -= 1;
            if c.left == 0 {
                c.left = c.count + 1;
                if s.serial & bits.interrupt != 0 {
                    s.pending |= bits.pending;
                }
            }
        }
    }

    fn moved(&self, index: usize) -> Vec<u8> {
        core::mem::take(&mut self.state.lock().channels[index].moved)
    }

    /// The channel and whether its size is meant, for a paged register.
    fn paged(page: u32, at: u16) -> Option<(usize, bool)> {
        (0..3).find_map(|i| {
            let c = &CHANNEL[i];
            (c.page == page && (at == c.frame || at == c.size)).then_some((i, at == c.size))
        })
    }

    fn lose_power(&self) {
        let mut s = self.state.lock();
        let moved = s.channels.each_mut().map(|c| core::mem::take(&mut c.moved));
        *s = State {
            memory: alloc::vec![0; 128],
            saved: s.saved,
            ..State::default()
        };
        for (channel, moved) in s.channels.iter_mut().zip(moved) {
            channel.moved = moved;
        }
        if let Some(codec) = &self.codec {
            codec.lose_power();
        }
    }

    /// The converter shows its state to whoever asked for it: two looks at
    /// each, and every command keeps it busy for one.
    fn converter(&self, s: &mut State) -> u32 {
        s.ticks += 1;
        let at = (s.command >> src::ADDRESS_SHIFT) as usize;
        let mut value = s.command & (src::KEEP | 0x7f << src::ADDRESS_SHIFT);
        value |= u32::from(s.memory[at]);
        if s.stuck || s.ticks == 1 {
            value |= src::BUSY;
        }
        if s.command & src::STATE != 0 && s.ticks & 2 != 0 {
            value |= src::STATE;
        }
        value
    }
}

#[derive(Debug)]
struct Io(Arc<Model>);

impl RegisterIo for Io {
    fn read32(&self, at: u16) -> u32 {
        let model = &*self.0;
        let mut state = model.state.lock();
        let s = &mut *state;
        match at {
            regs::CONTROL => {
                s.looks += 1;
                s.control
            }
            regs::STATUS => {
                s.busy = s.busy.saturating_sub(1);
                let busy = if s.busy != 0 { status::CODEC_BUSY } else { 0 };
                let interrupt = if s.pending != 0 { status::INTERRUPT } else { 0 };
                s.pending | interrupt | busy
            }
            regs::SRC => model.converter(s),
            regs::AC97_CODEC => {
                s.away = s.away.saturating_sub(1);
                match s.away {
                    3.. => codec::BUSY,
                    1..=2 => 0,
                    // The EV1938 is ready before the answer is.
                    0 if model.id.is_ev1938() && s.looks < 100 => codec::READY | 0xdead,
                    0 => codec::READY | u32::from(s.answer),
                }
            }
            regs::CHANNEL_STATUS => s.channel_status,
            regs::SERIAL => s.serial,
            0x24..0x30 => s.channels[usize::from(at - 0x24) / 4].count,
            0x30..0x40 => match Model::paged(s.page, at) {
                Some((i, true)) => (s.channels[i].at as u32 / 4) << 16 | s.channels[i].last,
                Some((i, false)) => s.channels[i].frame,
                None => 0,
            },
            _ => 0,
        }
    }

    fn write32(&self, at: u16, value: u32) {
        let model = &*self.0;
        let mut state = model.state.lock();
        let s = &mut *state;
        match at {
            regs::CONTROL => {
                for (i, bits) in CHANNEL.iter().enumerate() {
                    if value & !s.control & bits.enable != 0 {
                        s.channels[i].left = s.channels[i].count + 1;
                    }
                }
                s.control = value;
            }
            regs::STATUS => s.status = value,
            regs::MEM_PAGE => s.page = value,
            regs::SERIAL => {
                s.serial = value;
                for bits in &CHANNEL {
                    if value & bits.interrupt == 0 {
                        s.pending &= !bits.pending;
                    }
                }
            }
            regs::SRC => {
                if value & src::WRITE != 0 {
                    s.memory[(value >> src::ADDRESS_SHIFT) as usize] = value as u16;
                }
                // Enabled with nothing sensible in its memory, it hangs.
                if value & src::DISABLE == 0 && s.memory[usize::from(src::DAC1)] == 0 {
                    s.stuck = true;
                }
                s.command = value;
                s.ticks = 0;
            }
            regs::AC97_CODEC => {
                let magic = value & codec::EV1938 != 0;
                // The state must have been seen just now, for the first time
                // in this cycle.
                let safe = s.command & src::STATE != 0 && s.ticks & 3 == 2;
                let started = s.command & src::DISABLE == 0 && !s.stuck;
                let reg = (value >> codec::ADDRESS_SHIFT) as u8 & 0x7f;
                if value != 0 && (!safe || !started || magic != model.id.is_ev1938()) {
                    s.lost += 1;
                    return;
                }
                let Some(chip) = &model.codec else {
                    s.away = u32::MAX;
                    return;
                };
                if value & codec::READ != 0 {
                    s.answer = chip.read(0, reg);
                    s.away = 6;
                    s.looks = 0;
                } else {
                    chip.write(0, reg, value as u16);
                    s.away = 4;
                }
            }
            regs::CHANNEL_STATUS => s.channel_status = value,
            0x24..0x30 => s.channels[usize::from(at - 0x24) / 4].count = value & 0xffff,
            0x30..0x40 => match Model::paged(s.page, at) {
                Some((i, true)) => {
                    s.channels[i].last = value & 0xffff;
                    s.channels[i].at = (value >> 16) as usize * 4;
                    s.channels[i].part = 0;
                }
                Some((i, false)) => s.channels[i].frame = value,
                None if at == regs::PHANTOM_FRAME => s.phantom = value,
                None => {}
            },
            _ => {}
        }
    }

    fn write16(&self, at: u16, value: u16) {
        let mut s = self.0.state.lock();
        if at == regs::AK4531_CODEC && self.0.id.is_es1370() {
            if s.busy > 1 {
                s.lost += 1;
            }
            s.ak4531[usize::from(value >> 8) & 31] = value as u8;
            s.busy = 4;
        }
    }

    fn read8(&self, _: u16) -> u8 {
        0
    }
    fn read16(&self, _: u16) -> u16 {
        0
    }
    fn write8(&self, _: u16, _: u8) {}
}

struct System(Arc<Model>);

impl Platform for System {
    fn save(&self) {
        self.0.state.lock().saved = true;
    }
    fn restore(&self) {
        self.0.state.lock().saved = false;
    }
    fn sleep_ms(&self, ms: u64) {
        self.0.state.lock().slept_ms += ms;
    }
    /// Streams play when a test says so, and no time passes in between.
    fn now(&self) -> u64 {
        0
    }
}

fn bring_up(model: &Arc<Model>) -> Result<Card, ChipError> {
    let regs = Registers::new(
        Box::new(Io(model.clone())),
        Box::new(System(model.clone())),
        model.id,
    );
    Chip::bring_up(regs).map(|chip| Card::new(Arc::new(chip)))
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

fn find(card: &Card, name: &str, index: u32) -> Result<ControlId, ()> {
    let wanted = |c: &ControlId| {
        card.control_wire(*c)
            .is_some_and(|w| w.name.as_deref() == Some(name) && w.index == index)
    };
    card.controls().into_iter().find(wanted).ok_or(())
}

fn smoke_ens1370_playback() -> TestResult {
    let model = Model::es1370();
    let card = ok!(bring_up(&model));
    let info = card.info();
    kt_assert_eq!((info.driver, info.name), ("ENS1370", "Ensoniq AudioPCI"));
    kt_assert_eq!(card.pcm_devices(false), Some(alloc::vec![0, 1]));
    kt_assert_eq!(card.pcm_devices(true), Some(alloc::vec![0]));
    kt_assert_eq!(card.pcm_name(false, 1).as_deref(), Some("ES1370 DAC1"));
    {
        let s = model.state.lock();
        kt_assert_eq!(s.lost, 0);
        kt_assert!(s.phantom != 0 && s.phantom % 16 == 0);
        kt_assert_eq!(s.control, control::CODEC_ON | 174 << control::DIVISOR_SHIFT);
    }
    kt_assert_eq!(card.chip.interrupt(), IrqStatus::None);

    let mut pcm = ok!(card.open(false, 0));
    kt_assert_eq!(card.open(false, 0).err(), Some(SoundError::DeviceBusy));
    kt_assert_eq!(card.open(true, 1).err(), Some(SoundError::NoSuchDevice));
    kt_assert!(pcm.configure(params(SampleRate::R48000, 700, 3)).is_err());
    ok!(pcm.configure(params(SampleRate::R44100, 700, 3)));
    ok!(pcm.prepare());
    let buffer = 700 * 4 * 3;
    kt_assert_eq!(pcm.write(&pattern(0, buffer)), Ok(buffer));
    ok!(pcm.start());
    kt_assert_eq!(
        model.state.lock().control & control::DIVISOR_MASK,
        30 << control::DIVISOR_SHIFT
    );
    // Uneven steps, and an interrupt whenever a period ends: 20 laps.
    let (mut sent, mut interrupts, mut heard) = (buffer, 0, Vec::new());
    while heard.len() < buffer * 20 {
        model.play(DAC2, 1108);
        heard.extend(model.moved(DAC2));
        if card.chip.interrupt() == IrqStatus::Handled {
            interrupts += 1;
            kt_assert_eq!(card.chip.interrupt(), IrqStatus::None);
        }
        kt_assert_eq!(pcm.pointer(), heard.len() as u64 / 4);
        let room = heard.len() + buffer - sent;
        kt_assert_eq!(pcm.write(&pattern(sent, room)), Ok(room));
        sent += room;
    }
    kt_assert!(heard == pattern(0, heard.len()));
    kt_assert_eq!(interrupts, heard.len() / 2800);

    ok!(pcm.pause(true));
    model.play(DAC2, 4096);
    kt_assert!(model.moved(DAC2).is_empty());
    ok!(pcm.pause(false));
    model.play(DAC2, 400);
    kt_assert!(model.moved(DAC2) == pattern(heard.len(), 400));

    // The other DAC, in 8 bits: one period is all of the buffer.
    let mut other = ok!(card.open(false, 1));
    ok!(other.configure(HwParams {
        format: SampleFormat::U8,
        channels: ChannelCount::Mono,
        ..params(SampleRate::R22050, 1000, 1)
    }));
    ok!(other.prepare());
    kt_assert_eq!(other.write(&pattern(3, 1000)), Ok(1000));
    ok!(other.start());
    kt_assert_eq!(
        model.state.lock().control & control::DAC1_RATE_MASK,
        2 << control::DAC1_RATE_SHIFT
    );
    model.play(DAC1, 601);
    kt_assert!(model.moved(DAC1) == pattern(3, 601));
    // The chip counts words.
    kt_assert_eq!(other.pointer(), 600);
    drop(other);
    let enables = CHANNEL[DAC1].enable | CHANNEL[DAC2].enable;
    kt_assert_eq!(model.state.lock().control & enables, CHANNEL[DAC2].enable);
    drop(pcm);
    kt_assert_eq!(model.state.lock().control & enables, 0);
    TestResult::Pass
}
kernel_test_in!("ens137x", smoke_ens1370_playback);

/// DAC2 and the ADC of the ES1370 have one clock.
fn smoke_ens1370_shared_clock() -> TestResult {
    let model = Model::es1370();
    let card = ok!(bring_up(&model));
    let (fast, slow) = (
        params(SampleRate::R44100, 512, 4),
        params(SampleRate::R11025, 512, 4),
    );
    let mut play = ok!(card.open(false, 0));
    ok!(play.configure(fast));
    kt_assert!(card.supports(true, 0, &fast));
    kt_assert!(!card.supports(true, 0, &slow));
    // DAC1 has its own.
    kt_assert!(card.supports(false, 1, &slow));
    let mut record = ok!(card.open(true, 0));
    kt_assert_eq!(record.configure(slow).err(), Some(SoundError::DeviceBusy));
    ok!(record.configure(fast));
    ok!(record.prepare());
    ok!(record.start());
    drop(play);
    kt_assert!(!card.supports(false, 0, &slow));

    model.play(ADC, 2048 + 40);
    kt_assert_eq!(card.chip.interrupt(), IrqStatus::Handled);
    kt_assert_eq!(record.pointer(), 522);
    let mut samples = [0; 2088];
    kt_assert_eq!(record.read(&mut samples), Ok(2088));
    kt_assert!(samples.iter().enumerate().all(|(i, s)| *s == i as u8));
    // The ADC has no pause of its own.
    ok!(record.pause(true));
    kt_assert_eq!(model.state.lock().control & CHANNEL[ADC].enable, 0);
    ok!(record.pause(false));
    model.play(ADC, 100);
    kt_assert_eq!(record.pointer(), 547);
    kt_assert_eq!(record.read(&mut samples[..100]), Ok(100));
    kt_assert_eq!(samples[0], 2088u32 as u8);
    drop(record);
    kt_assert!(card.supports(false, 0, &slow));
    // A stream that is open and no more has no say, and what the sound core
    // takes on its own is something that the card does.
    let _idle = ok!(card.open(true, 0));
    let mut play = ok!(card.open(false, 0));
    ok!(play.configure(slow));
    drop(play);
    ok!(ok!(card.open(false, 0)).configure(card.default_params(false)));
    TestResult::Pass
}
kernel_test_in!("ens137x", smoke_ens1370_shared_clock);

fn smoke_ens1370_mixer() -> TestResult {
    let model = Model::es1370();
    let card = ok!(bring_up(&model));
    kt_assert_eq!(card.mixer_name().as_deref(), Some("Asahi Kasei AK4531"));
    kt_assert_eq!(card.controls().len(), 43);
    {
        let s = model.state.lock();
        kt_assert!(s.ak4531[..15].iter().all(|v| *v == 0x9f));
        kt_assert_eq!((s.ak4531[0x0f], s.ak4531[0x16]), (0x87, 0x03));
    }
    let master = ok!(find(&card, "Master Playback Volume", 0));
    let info = ok!(card.control_info(master));
    kt_assert_eq!((info.value_max, info.channels), (31, 2));
    kt_assert_eq!(
        card.control_tlv(master),
        Ok(alloc::vec![1, 8, (-6200i32) as u32, 200])
    );
    kt_assert_eq!(card.get_control(master), Ok(ControlValue::integer(0, 0)));
    ok!(card.set_control(master, ControlValue::integer(31, 20)));
    kt_assert_eq!(card.get_control(master), Ok(ControlValue::integer(31, 20)));
    // Still muted.
    kt_assert_eq!(model.state.lock().ak4531[..2], [0x80, 0x8b]);
    let switch = ok!(find(&card, "Master Playback Switch", 0));
    kt_assert!(ok!(card.control_info(switch)).is_boolean);
    ok!(card.set_control(switch, ControlValue::integer(1, 1)));
    kt_assert_eq!(model.state.lock().ak4531[..2], [0x00, 0x0b]);
    kt_assert_eq!(
        card.set_control(master, ControlValue::integer(32, 0)),
        Err(SoundError::OutOfRange)
    );

    // Two channels in one register, and a route with four.
    let second = ok!(find(&card, "PCM Playback Switch", 1));
    ok!(card.set_control(second, ControlValue::integer(1, 0)));
    kt_assert_eq!(model.state.lock().ak4531[0x10], 0x40);
    let route = ok!(find(&card, "Line Capture Route", 0));
    kt_assert_eq!(ok!(card.control_info(route)).channels, 4);
    let value = ControlValue::integers(&[1, 0, 1, 1]);
    ok!(card.set_control(route, value));
    kt_assert_eq!(card.get_control(route), Ok(value));
    kt_assert_eq!(model.state.lock().ak4531[0x12..0x14], [0x18, 0x08]);
    kt_assert!(card
        .set_control(route, ControlValue::integer(1, 1))
        .is_err());

    let jack = ok!(find(&card, "PCM 0 Output also on Line-In Jack", 0));
    kt_assert_eq!(card.control_wire(jack).and_then(|w| w.iface), Some(0));
    ok!(card.set_control(jack, ControlValue::integer(1, 1)));
    kt_assert!(model.state.lock().control & control::XCTL0 != 0);
    let text = card.proc_text("audiopci").unwrap_or_default();
    kt_assert!(text.contains("Line In to AOUT  : on\n"));
    let text = card.proc_text("ak4531").unwrap_or_default();
    kt_assert!(text.contains("MIC gain           : +30dB\n"));
    kt_assert_eq!(model.state.lock().lost, 0);
    TestResult::Pass
}
kernel_test_in!("ens137x", smoke_ens1370_mixer);

/// The converter resamples, and the codec hears commands at the right time
/// only.
fn smoke_ens1371_rates() -> TestResult {
    let model = Model::new(0x1274, 0x1371, 2, Some(Codec::plain(0x8384_7600)));
    let card = ok!(bring_up(&model));
    kt_assert_eq!(card.info().driver, "ENS1371");
    kt_assert_eq!(
        card.mixer_name().as_deref(),
        Some("SigmaTel STAC9700,83,84")
    );
    {
        let s = model.state.lock();
        kt_assert_eq!((s.lost, s.stuck), (0, false));
        kt_assert_eq!(s.slept_ms, 800);
        kt_assert_eq!(s.command & src::KEEP, 0);
        kt_assert_eq!(s.memory[usize::from(src::VOL_DAC1)], 1 << 12);
    }
    let word = |at: u8| model.state.lock().memory[usize::from(at)];

    let mut pcm = ok!(card.open(false, 0));
    ok!(pcm.configure(params(SampleRate::R44100, 512, 4)));
    // 44100 / 3000 in 15 bits of fraction is 0x7599a.
    kt_assert_eq!(word(src::DAC1 + src::INT_REGS), 0x3800);
    kt_assert_eq!(word(src::DAC1 + src::VFREQ_FRAC), 0x599a);
    ok!(pcm.prepare());
    kt_assert_eq!(model.state.lock().control & control::BYPASS_DAC1, 0);
    ok!(pcm.configure(params(SampleRate::R48000, 512, 4)));
    ok!(pcm.prepare());
    kt_assert!(model.state.lock().control & control::BYPASS_DAC1 != 0);
    kt_assert_eq!(pcm.write(&pattern(0, 8192)), Ok(8192));
    ok!(pcm.start());
    model.play(DAC1, 2048);
    kt_assert_eq!(card.chip.interrupt(), IrqStatus::Handled);
    kt_assert_eq!(pcm.pointer(), 512);
    kt_assert!(model.moved(DAC1) == pattern(0, 2048));

    // Fourteen steps for 44100: 15 would be odd. A long filter is cut.
    let mut record = ok!(card.open(true, 0));
    ok!(record.configure(params(SampleRate::R44100, 512, 4)));
    kt_assert_eq!(word(src::ADC + src::TRUNC_N), 14 << 4);
    kt_assert_eq!(word(src::VOL_ADC), 14 << 8);
    let step = (48000 << 15) / 44100 * 14;
    kt_assert_eq!(word(src::ADC + src::VFREQ_FRAC), (step & 0x7fff) as u16);
    kt_assert_eq!(
        word(src::ADC + src::INT_REGS) & 0xfc00,
        (step >> 5) as u16 & 0xfc00
    );
    // Eight kilohertz: two steps, 41 taps.
    ok!(record.configure(params(SampleRate::R8000, 512, 4)));
    kt_assert_eq!(word(src::ADC + src::TRUNC_N), 0x8000 | 39 << 9 | 2 << 4);

    let Some(codec) = &model.codec else {
        return TestResult::Fail("no codec");
    };
    let volume = ok!(find(&card, "Master Playback Volume", 0));
    ok!(card.set_control(volume, ControlValue::integer(31, 31)));
    kt_assert_eq!(codec.get(ac97::MASTER) & 0x1f1f, 0);
    kt_assert_eq!(model.state.lock().lost, 0);
    TestResult::Pass
}
kernel_test_in!("ens137x", smoke_ens1371_rates);

/// What the later chips and certain boards have.
fn smoke_ens1373_controls() -> TestResult {
    let codec = Codec::open(0x5452_4123).six_channels();
    let board = (0x1274, 0x2000);
    let model = Model::on_board(0x1274, 0x5880, 2, Some(codec), board);
    let card = ok!(bring_up(&model));
    {
        let s = model.state.lock();
        kt_assert_eq!(s.lost, 0);
        kt_assert!(s.status & status::AC97_RESET != 0);
        kt_assert_eq!(s.status & status::REAR_MASK, status::REAR_COPY);
        kt_assert_eq!(s.channel_status, 0x0200_8200);
    }
    // The codec has a digital output as well.
    let _ = ok!(find(&card, "IEC958 Playback Switch", 0));
    let switch = ok!(find(&card, "IEC958 Playback Switch", 1));
    ok!(card.set_control(switch, ControlValue::integer(1, 1)));
    {
        let s = model.state.lock();
        kt_assert!(s.control & control::SPDIF_THRU != 0);
        kt_assert!(s.status & status::SPDIF_ON != 0);
    }
    let copy = ok!(find(&card, "AC97 2ch->4ch Copy Switch", 0));
    kt_assert_eq!(card.get_control(copy), Ok(ControlValue::integer(1, 1)));
    ok!(card.set_control(copy, ControlValue::integer(0, 0)));
    kt_assert_eq!(
        model.state.lock().status & status::REAR_MASK,
        status::REAR_OWN
    );
    let line = ok!(find(&card, "Line In->Rear Out Switch", 0));
    ok!(card.set_control(line, ControlValue::integer(1, 1)));
    kt_assert!(model.state.lock().control & control::LINE_TO_REAR != 0);

    // A stream's status goes out while one is open, the default otherwise.
    let default = ok!(find(&card, "IEC958 Playback Default", 1));
    let stream = ok!(find(&card, "IEC958 Playback PCM Stream", 1));
    kt_assert_eq!(card.control_wire(stream).and_then(|w| w.iface), Some(3));
    let sent = || model.state.lock().channel_status;
    ok!(card.set_control(stream, ControlValue::iec958(&[6, 0x82, 0, 2])));
    kt_assert_eq!(sent(), 0x0200_8200);
    ok!(card.set_control(default, ControlValue::iec958(&[4, 0x82, 0, 2])));
    kt_assert_eq!(sent(), 0x0200_8204);
    let pcm = ok!(card.open(false, 0));
    ok!(card.set_control(stream, ControlValue::iec958(&[6, 0x82, 0, 2])));
    kt_assert_eq!(sent(), 0x0200_8206);
    drop(pcm);
    let _pcm = ok!(card.open(false, 1));
    kt_assert_eq!(sent(), 0x0200_8204);
    kt_assert_eq!(
        card.get_control(stream),
        Ok(ControlValue::iec958(&[4, 0x82, 0, 2]))
    );
    TestResult::Pass
}
kernel_test_in!("ens137x", smoke_ens1373_controls);

fn smoke_ens137x_boards() -> TestResult {
    // The EV1938 wants its bit, and time to answer. This one has an
    // amplifier.
    let codec = Codec::plain(0x8384_7600);
    let model = Model::on_board(0x1102, 0x8938, 0, Some(codec), (0x1102, 0x8938));
    let card = ok!(bring_up(&model));
    kt_assert_eq!(
        card.mixer_name().as_deref(),
        Some("SigmaTel STAC9700,83,84")
    );
    kt_assert!(model.state.lock().control & control::AMPLIFIER != 0);
    kt_assert!(find(&card, "IEC958 Playback Default", 0).is_err());

    // Without a codec there is no card, and the chip is left off.
    let model = Model::new(0x1274, 0x1371, 8, None);
    kt_assert!(matches!(bring_up(&model).err(), Some(ChipError::Codec(_))));
    kt_assert_eq!(model.state.lock().control, 0);
    TestResult::Pass
}
kernel_test_in!("ens137x", smoke_ens137x_boards);

/// Paused streams go on after a sleep that lost every register.
fn smoke_ens137x_sleep() -> TestResult {
    let codec = Codec::plain(0x8384_7600);
    let model = Model::new(0x1274, 0x5880, 2, Some(codec));
    let card = ok!(bring_up(&model));
    let volume = ok!(find(&card, "PCM Playback Volume", 0));
    ok!(card.set_control(volume, ControlValue::integer(31, 31)));
    let mut play = ok!(card.open(false, 0));
    ok!(play.configure(params(SampleRate::R44100, 700, 3)));
    ok!(play.prepare());
    kt_assert_eq!(play.write(&pattern(0, 8400)), Ok(8400));
    ok!(play.start());
    let mut record = ok!(card.open(true, 0));
    ok!(record.configure(params(SampleRate::R22050, 512, 4)));
    ok!(record.prepare());
    ok!(record.start());
    model.play(DAC1, 3600);
    model.play(ADC, 1000);
    ok!(play.pause(true));
    ok!(record.pause(true));
    let word = |at: u8| model.state.lock().memory[usize::from(at)];
    let steps = [src::DAC1, src::ADC].map(|base| word(base + src::VFREQ_FRAC));

    card.chip.suspend();
    kt_assert!(model.state.lock().saved);
    // What is changed now counts later, and starts nothing by then.
    let joystick = control::JOYSTICK_ON;
    card.chip.regs.update_control(joystick, joystick);
    kt_assert_eq!(card.chip.interrupt(), IrqStatus::None);
    kt_assert!(play.pause(false).is_err());
    kt_assert!(record.pause(false).is_err());
    model.lose_power();
    kt_assert!(card.chip.resume());

    kt_assert_eq!(
        [src::DAC1, src::ADC].map(|base| word(base + src::VFREQ_FRAC)),
        steps
    );
    kt_assert_eq!(model.state.lock().channel_status, 0x0200_8200);
    let Some(codec) = &model.codec else {
        return TestResult::Fail("no codec");
    };
    kt_assert_eq!(codec.get(ac97::PCM) & 0x1f1f, 0);
    kt_assert_eq!(
        model.state.lock().control & (ALL_ENABLES | joystick),
        joystick
    );
    ok!(play.pause(false));
    ok!(record.pause(false));
    model.play(DAC1, 4000);
    model.play(ADC, 1000);
    kt_assert_eq!(card.chip.interrupt(), IrqStatus::Handled);
    kt_assert_eq!((play.pointer(), record.pointer()), (1900, 500));
    kt_assert!(model.moved(DAC1) == pattern(0, 7600));
    let mut samples = [0; 2000];
    kt_assert_eq!(record.read(&mut samples), Ok(2000));
    kt_assert!(samples.iter().enumerate().all(|(i, s)| *s == i as u8));
    kt_assert_eq!(model.state.lock().lost, 0);
    TestResult::Pass
}
kernel_test_in!("ens137x", smoke_ens137x_sleep);

/// A program that still has the card open when its driver is let go of does
/// not get to the hardware any more.
fn smoke_ens137x_disconnect() -> TestResult {
    let codec = || Some(Codec::plain(0x8384_7600));
    for model in [Model::es1370(), Model::new(0x1274, 0x5880, 2, codec())] {
        let card = ok!(bring_up(&model));
        let control = ok!(card.controls().first().copied().ok_or(()));
        let value = ok!(card.get_control(control));
        let mut pcm = ok!(card.open(false, 0));
        let p = params(SampleRate::R44100, 700, 3);
        ok!(pcm.configure(p));
        ok!(pcm.prepare());
        kt_assert_eq!(pcm.write(&pattern(0, 8400)), Ok(8400));
        ok!(pcm.start());
        card.chip.disconnect();
        {
            let s = model.state.lock();
            kt_assert_eq!((s.control & ALL_ENABLES, s.serial), (0, 0));
        }

        // The next driver's work.
        let theirs = control::JOYSTICK_ON;
        model.state.lock().control = theirs;
        kt_assert_eq!(card.chip.interrupt(), IrqStatus::None);
        kt_assert!(pcm.pause(false).is_err());
        kt_assert!(pcm.prepare().is_err());
        kt_assert!(pcm.configure(p).is_err());
        let _ = card.set_control(control, value);
        drop(pcm);
        let s = model.state.lock();
        kt_assert_eq!((s.control, s.serial), (theirs, 0));
    }
    TestResult::Pass
}
kernel_test_in!("ens137x", smoke_ens137x_disconnect);

/// The card of the machine, if it has one: QEMU's.
fn smoke_ens137x_live() -> TestResult {
    match crate::pci::live_test() {
        Ok(true) => TestResult::Pass,
        Ok(false) => TestResult::Skip("no such card"),
        Err(what) => TestResult::Fail(what),
    }
}
kernel_test_in!("ens137x", smoke_ens137x_live);
