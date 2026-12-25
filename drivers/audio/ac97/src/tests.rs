// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// The register behaviour follows the AC'97 2.3 specification and what
// Linux v6.8 sound/pci/ac97/ac97_codec.c expects of the chips.
// Linux kernel credits: see LICENSES.md.

//! Codec smokes against a chip model: a register file in which each bit
//! can be written or is fixed.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::bus::{Bus, Want, DOUBLE_RATE_SLOTS};
use crate::codec::{conv, flag, rate, scap, BusOps, Codec, Error, Link, Template};
use crate::control::{Db, Info, Shape, Value};
use crate::ids;
use crate::model::Chip;
use crate::regs::{self, caps, ea, ei, pd, slot};
use crate::tune::{Board, Tune};

fn bring_up(chip: Chip) -> Result<(Arc<Chip>, Codec), Error> {
    bring_up_on(chip, Link::STANDARD, Template::default())
}

fn bring_up_on(chip: Chip, link: Link, t: Template) -> Result<(Arc<Chip>, Codec), Error> {
    let chip = Arc::new(chip);
    let codec = Codec::bring_up(chip.clone(), link, t)?;
    let _ = chip.take_writes();
    Ok((chip, codec))
}

/// Unwrap a bring-up, or fail the test.
macro_rules! up {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("the codec did not come up"),
        }
    };
}

fn get(c: &mut Codec, name: &str) -> Option<[i32; 2]> {
    let i = c.find(name)?;
    match c.get_control(i) {
        Ok(Value::Pair(v)) => Some(v),
        _ => None,
    }
}

fn set(c: &mut Codec, name: &str, v: [i32; 2]) -> Result<bool, Error> {
    let i = c.find(name).ok_or(Error::NoControl)?;
    c.set_control(i, Value::Pair(v))
}

fn smoke_ac97_names() -> TestResult {
    kt_assert_eq!(ids::name(0x8384_7609), "SigmaTel STAC9721,23");
    kt_assert_eq!(ids::name(0x414c_4781), "Realtek ALC658D");
    kt_assert_eq!(ids::name(0x4352_5935), "Cirrus Logic CS4299 rev 5");
    kt_assert_eq!(ids::name(0x4144_5399), "Analog Devices id 99");
    kt_assert_eq!(ids::name(0x4142_4301), "0x41424301 ABC");
    TestResult::Pass
}
kernel_test_in!("ac97", smoke_ac97_names);

fn smoke_ac97_absent_and_modem() -> TestResult {
    let absent = bring_up_on(
        Chip::plain(0x8384_7600),
        Link::STANDARD,
        Template {
            num: 1,
            ..Template::default()
        },
    );
    kt_assert_eq!(absent.err(), Some(Error::NoCodec));
    // A modem has no record gain.
    let modem = Chip::plain(0x5349_4c22).writable(regs::REC_GAIN, 0);
    kt_assert_eq!(bring_up(modem).err(), Some(Error::NotAudio));
    TestResult::Pass
}
kernel_test_in!("ac97", smoke_ac97_absent_and_modem);

fn smoke_ac97_plain_mixer() -> TestResult {
    let (chip, mut c) = up!(bring_up(Chip::plain(0x8384_7600)));
    kt_assert_eq!(c.name(), "SigmaTel STAC9700,83,84");
    kt_assert_eq!(c.component(), "AC97a:83847600");
    kt_assert_eq!(c.rates[conv::FRONT_DAC], rate::R48000);
    // Loud and quiet are the right way round, and everything starts muted.
    kt_assert_eq!(chip.get(regs::MASTER), 0x9f1f);
    kt_assert_eq!(get(&mut c, "Master Playback Volume"), Some([0, 0]));
    kt_assert_eq!(get(&mut c, "Master Playback Switch"), Some([0, 0]));
    let i = c.find("Master Playback Volume").unwrap_or(usize::MAX);
    kt_assert_eq!(
        c.control_info(i),
        Some(Info {
            shape: Shape::Integer(31),
            channels: 2,
            read_only: false
        })
    );
    kt_assert_eq!(c.controls()[i].db, Some(Db::new(-4650, 150)));
    kt_assert_eq!(set(&mut c, "Master Playback Volume", [31, 20]), Ok(true));
    kt_assert_eq!(set(&mut c, "Master Playback Volume", [31, 20]), Ok(false));
    kt_assert_eq!(set(&mut c, "Master Playback Switch", [1, 0]), Ok(true));
    kt_assert_eq!(chip.get(regs::MASTER), 0x000b);
    kt_assert_eq!(
        set(&mut c, "Master Playback Volume", [32, 0]),
        Err(Error::Invalid)
    );
    kt_assert_eq!(
        set(&mut c, "Master Playback Volume", [-1, 0]),
        Err(Error::Invalid)
    );
    // One mono volume, and a boost beside it.
    kt_assert_eq!(set(&mut c, "Mic Playback Volume", [31, 0]), Ok(true));
    kt_assert_eq!(get(&mut c, "Mic Playback Volume"), Some([31, 31]));
    kt_assert_eq!(set(&mut c, "Mic Boost (+20dB)", [1, 1]), Ok(true));
    kt_assert_eq!(chip.get(regs::MIC), 0x8040);
    // Two channels of an enumeration: line in left, CD right.
    kt_assert_eq!(set(&mut c, "Capture Source", [4, 1]), Ok(true));
    kt_assert_eq!(chip.get(regs::REC_SEL), 0x0401);
    kt_assert_eq!(get(&mut c, "Capture Source"), Some([4, 1]));
    kt_assert_eq!(set(&mut c, "Capture Source", [8, 0]), Err(Error::Invalid));
    // Capture counts gain, not attenuation.
    kt_assert_eq!(set(&mut c, "Capture Volume", [15, 0]), Ok(true));
    kt_assert_eq!(chip.get(regs::REC_GAIN) & 0x0f0f, 0x0f00);
    // What the chip has not.
    for name in [
        "Headphone Playback Volume",
        "Surround Playback Volume",
        "IEC958 Playback Switch",
        "Tone Control - Bass",
    ] {
        kt_assert!(c.find(name).is_none());
    }
    TestResult::Pass
}
kernel_test_in!("ac97", smoke_ac97_plain_mixer);

/// Every chip in the table comes up, and each of its controls takes its
/// whole range and nothing else.
fn smoke_ac97_every_chip() -> TestResult {
    for e in ids::CODECS {
        let id = e.id;
        let Ok((_, mut c)) = bring_up(Chip::open(id)) else {
            return TestResult::Fail("a chip did not come up");
        };
        for i in 0..c.controls().len() {
            let Some(info) = c.control_info(i) else {
                return TestResult::Fail("a control without a type");
            };
            if info.shape == Shape::Status {
                kt_assert!(matches!(c.get_control(i), Ok(Value::Status(_))));
                let set = c.set_control(i, Value::Status([0x04, 0x82, 0, 0x02]));
                kt_assert_eq!(set == Err(Error::ReadOnly), info.read_only);
                continue;
            }
            let max = info.shape.max();
            kt_assert!(max > 0);
            for v in [max, 0, max / 2] {
                kt_assert!(c.set_control(i, Value::Pair([v; 2])).is_ok());
                let got = c.get_control(i);
                if got != Ok(Value::Pair([v; 2])) {
                    use core::fmt::Write as _;
                    let _ = writeln!(
                        narf_console::Writer,
                        "  {id:08x} {}: {v} became {got:?}",
                        c.controls()[i].name,
                    );
                    return TestResult::Fail("a control did not keep its value");
                }
            }
            kt_assert_eq!(
                c.set_control(i, Value::Pair([max + 1; 2])),
                Err(Error::Invalid)
            );
        }
        c.suspend();
        c.resume();
    }
    TestResult::Pass
}
kernel_test_in!("ac97", smoke_ac97_every_chip);

fn smoke_ac97_rates() -> TestResult {
    let (chip, mut c) = up!(bring_up(Chip::plain(0x414b_4d02).six_channels()));
    let all = rate::R8000
        | rate::R11025
        | rate::R16000
        | rate::R22050
        | rate::R32000
        | rate::R44100
        | rate::R48000
        | rate::CONTINUOUS;
    kt_assert_eq!(c.rates[conv::FRONT_DAC], all);
    kt_assert_eq!(c.rates[conv::LFE_DAC], all);
    kt_assert_eq!(c.rates[conv::MIC_ADC], rate::R48000);
    kt_assert_eq!(
        c.rates[conv::SPDIF],
        rate::R32000 | rate::R44100 | rate::R48000
    );
    kt_assert!(chip.get(regs::EXTENDED_STATUS) & ea::VRA != 0);
    kt_assert_eq!(c.set_rate(regs::PCM_FRONT_DAC_RATE, 22050), Ok(()));
    kt_assert_eq!(chip.get(regs::PCM_FRONT_DAC_RATE), 22050);
    kt_assert_eq!(
        c.set_rate(regs::PCM_FRONT_DAC_RATE, 96000),
        Err(Error::Invalid)
    );
    // The digital output is off while its rate changes, then on.
    let _ = chip.take_writes();
    kt_assert_eq!(c.set_rate(regs::SPDIF, 32000), Ok(()));
    kt_assert_eq!(chip.get(regs::SPDIF) & 0x3000, 0x3000);
    kt_assert!(chip.get(regs::EXTENDED_STATUS) & ea::SPDIF != 0);
    let writes = chip.take_writes();
    kt_assert_eq!(writes.last().map(|w| w.0), Some(regs::EXTENDED_STATUS));
    kt_assert_eq!(c.set_rate(regs::SPDIF, 22050), Err(Error::Invalid));
    kt_assert!(chip.get(regs::EXTENDED_STATUS) & ea::SPDIF == 0);

    // A fixed-rate chip, and a clock that is off.
    let (_, c) = up!(bring_up(Chip::plain(0x8384_7600)));
    kt_assert_eq!(c.rates[conv::ADC], rate::R48000);
    let link = Link {
        clock: 41000,
        ..Link::STANDARD
    };
    let chip = Chip::plain(0x414b_4d02).six_channels();
    let (chip, mut c) = up!(bring_up_on(chip, link, Template::default()));
    kt_assert_eq!(c.set_rate(regs::PCM_FRONT_DAC_RATE, 48000), Ok(()));
    kt_assert_eq!(chip.get(regs::PCM_FRONT_DAC_RATE), 41000);
    TestResult::Pass
}
kernel_test_in!("ac97", smoke_ac97_rates);

fn smoke_ac97_double_rate() -> TestResult {
    let chip = Chip::plain(0x414b_4d02)
        .six_channels()
        .with(regs::EXTENDED_ID, ei::VRA | ei::DRA)
        .writable(regs::GENERAL_PURPOSE, 0xaf80);
    let link = Link {
        dra: true,
        ..Link::STANDARD
    };
    let (chip, c) = up!(bring_up_on(chip, link, Template::default()));
    kt_assert!(c.flags & flag::DOUBLE_RATE != 0);
    kt_assert!(c.rates[conv::FRONT_DAC] & rate::R96000 != 0);
    let mut bus = Bus::new(link);
    bus.insert(0, c);
    bus.assign(&[Want {
        capture: false,
        spdif: false,
        exclusive: true,
        slots: slot::PCM_LEFT | slot::PCM_RIGHT,
        double_slots: DOUBLE_RATE_SLOTS,
    }]);
    let s = *match bus.stream(0) {
        Some(s) => s,
        None => return TestResult::Fail("no stream"),
    };
    kt_assert!(s.double_rate());
    kt_assert!(s.rates & rate::R96000 != 0);
    kt_assert_eq!(bus.open_stream(0, 96000, DOUBLE_RATE_SLOTS, false), Ok(()));
    kt_assert_eq!(chip.get(regs::PCM_FRONT_DAC_RATE), 48000);
    kt_assert!(chip.get(regs::EXTENDED_STATUS) & ea::DRA != 0);
    kt_assert_eq!(chip.get(regs::GENERAL_PURPOSE) & 0x0c00, 0x0400);
    bus.close_stream(0);
    // Back to a single rate.
    let front = slot::PCM_LEFT | slot::PCM_RIGHT;
    kt_assert_eq!(bus.open_stream(0, 44100, front, false), Ok(()));
    kt_assert!(chip.get(regs::EXTENDED_STATUS) & ea::DRA == 0);
    kt_assert_eq!(chip.get(regs::GENERAL_PURPOSE) & 0x0c00, 0);
    TestResult::Pass
}
kernel_test_in!("ac97", smoke_ac97_double_rate);

/// The three streams of an Intel controller.
fn wants() -> [Want; 3] {
    let front = slot::PCM_LEFT | slot::PCM_RIGHT;
    let playback = Want {
        capture: false,
        spdif: false,
        exclusive: true,
        slots: front | slot::PCM_CENTER | slot::PCM_SLEFT | slot::PCM_SRIGHT | slot::LFE,
        double_slots: 0,
    };
    let capture = Want {
        capture: true,
        slots: front,
        ..playback
    };
    [
        playback,
        capture,
        Want {
            slots: slot::MIC,
            ..capture
        },
    ]
}

fn smoke_ac97_slots() -> TestResult {
    let (chip, c) = up!(bring_up(Chip::plain(0x414b_4d02).six_channels()));
    let mut bus = Bus::new(Link::STANDARD);
    bus.insert(0, c);
    bus.assign(&wants());
    let slots = |b: &Bus, i: usize| b.stream(i).map(|s| s.slots);
    kt_assert_eq!(slots(&bus, 0), Some(0x03d8));
    kt_assert_eq!(slots(&bus, 1), Some(0x0018));
    kt_assert_eq!(slots(&bus, 2), Some(0x0040));
    kt_assert_eq!(bus.stream(2).map(|s| s.rates), Some(rate::R48000));
    // A stereo stream leaves the other converters alone.
    let _ = chip.take_writes();
    kt_assert_eq!(bus.open_stream(0, 44100, 0x0018, false), Ok(()));
    kt_assert_eq!(chip.take_writes(), [(regs::PCM_FRONT_DAC_RATE, 44100)]);
    kt_assert_eq!(bus.open_stream(0, 44100, 0x0018, false), Err(Error::Busy));
    bus.close_stream(0);
    kt_assert_eq!(bus.open_stream(0, 32000, 0x03d8, true), Ok(()));
    for reg in [
        regs::PCM_FRONT_DAC_RATE,
        regs::PCM_SURR_DAC_RATE,
        regs::PCM_LFE_DAC_RATE,
    ] {
        kt_assert_eq!(chip.get(reg), 32000);
    }
    kt_assert!(chip.get(regs::EXTENDED_STATUS) & ea::SPDIF != 0);
    // The stream of the other direction is its own.
    kt_assert_eq!(bus.open_stream(1, 48000, 0x0018, false), Ok(()));
    kt_assert_eq!(
        bus.open_stream(1, 48000, 0x0040, false),
        Err(Error::Invalid)
    );

    // Two stereo codecs: the second one is the surround pair, and only one
    // can record on a common input.
    let (_, first) = up!(bring_up(Chip::plain(0x8384_7600)));
    let second = Chip::plain(0x8384_7600)
        .with(regs::EXTENDED_ID, 1 << 14 | ei::AMAP | ei::VRA)
        .writable(regs::PCM_FRONT_DAC_RATE, 0xffff)
        .writable(regs::EXTENDED_STATUS, 0x7c3f);
    let (chip, second) = up!(bring_up(second));
    kt_assert_eq!(second.addr, 1);
    let mut bus = Bus::new(Link::STANDARD);
    bus.insert(0, first);
    bus.insert(1, second);
    bus.assign(&wants());
    kt_assert_eq!(slots(&bus, 0), Some(0x0198));
    kt_assert_eq!(slots(&bus, 1), Some(0x0018));
    // Slots 7 and 8 are the second codec's front converter.
    kt_assert_eq!(bus.open_stream(0, 48000, 0x0198, false), Ok(()));
    kt_assert_eq!(chip.get(regs::PCM_FRONT_DAC_RATE), 48000);
    TestResult::Pass
}
kernel_test_in!("ac97", smoke_ac97_slots);

fn smoke_ac97_spdif_status() -> TestResult {
    let (chip, mut c) = up!(bring_up(Chip::plain(0x414b_4d02).six_channels()));
    kt_assert_eq!(chip.get(regs::SPDIF) & 0x0fff, 0x0a20);
    let i = c.find("IEC958 Playback Default").unwrap_or(usize::MAX);
    kt_assert_eq!(c.get_control(i), Ok(Value::Status([0x00, 0x82, 0, 0x02])));
    kt_assert_eq!(set(&mut c, "IEC958 Playback Switch", [1, 1]), Ok(true));
    let _ = chip.take_writes();
    // Consumer, data, copyright asserted, 44.1 kHz.
    kt_assert_eq!(
        c.set_control(i, Value::Status([0x02, 0x82, 0, 0])),
        Ok(true)
    );
    kt_assert_eq!(chip.get(regs::SPDIF), 0x0826);
    // The output was off for the change.
    let status: Vec<bool> = chip
        .take_writes()
        .iter()
        .filter(|w| w.0 == regs::EXTENDED_STATUS)
        .map(|w| w.1 & ea::SPDIF != 0)
        .collect();
    kt_assert_eq!(status, [false, true]);
    // Professional, 48 kHz, 50/15 µs emphasis.
    kt_assert_eq!(c.set_control(i, Value::Status([0x8d, 0, 0, 0])), Ok(true));
    kt_assert_eq!(chip.get(regs::SPDIF), 0x2009);
    let mask = c.find("IEC958 Playback Pro Mask").unwrap_or(usize::MAX);
    kt_assert_eq!(c.get_control(mask), Ok(Value::Status([0xcf, 0, 0, 0])));
    kt_assert_eq!(
        c.set_control(mask, Value::Status([0; 4])),
        Err(Error::ReadOnly)
    );
    TestResult::Pass
}
kernel_test_in!("ac97", smoke_ac97_spdif_status);

fn smoke_ac97_suspend_resume() -> TestResult {
    let (chip, mut c) = up!(bring_up(Chip::plain(0x414b_4d02).six_channels()));
    kt_assert_eq!(set(&mut c, "Master Playback Volume", [31, 31]), Ok(true));
    kt_assert_eq!(set(&mut c, "Master Playback Switch", [1, 1]), Ok(true));
    kt_assert_eq!(c.set_rate(regs::PCM_FRONT_DAC_RATE, 44100), Ok(()));
    kt_assert_eq!(c.set_rate(regs::SPDIF, 48000), Ok(()));
    let before = chip.registers();
    c.suspend();
    kt_assert_eq!(chip.get(regs::MASTER), 0x9f1f);
    let off = pd::PR6 | pd::PR2 | pd::PR1 | pd::PR0 | pd::EAPD;
    kt_assert_eq!(chip.get(regs::POWERDOWN) & 0xff00, off);
    let _ = chip.take_writes();
    // A change meanwhile waits for the resume.
    kt_assert_eq!(set(&mut c, "PCM Playback Volume", [31, 31]), Ok(true));
    kt_assert!(chip.take_writes().is_empty());
    kt_assert_eq!(get(&mut c, "PCM Playback Volume"), Some([31, 31]));
    // The machine takes the power away.
    chip.lose_power();
    c.resume();
    let after = chip.registers();
    for i in 0..64 {
        if i == usize::from(regs::PCM / 2) {
            kt_assert_eq!(after[i] & 0x1f1f, 0);
        } else {
            kt_assert_eq!(before[i], after[i]);
        }
    }
    kt_assert_eq!(set(&mut c, "PCM Playback Volume", [0, 0]), Ok(true));
    kt_assert_eq!(chip.get(regs::PCM) & 0x1f1f, 0x1f1f);
    TestResult::Pass
}
kernel_test_in!("ac97", smoke_ac97_suspend_resume);

fn smoke_ac97_virtual_master() -> TestResult {
    let (chip, mut c) = up!(bring_up(Chip::plain(0x4943_4551).six_channels()));
    kt_assert_eq!(get(&mut c, "Master Playback Volume"), Some([31, 31]));
    kt_assert_eq!(set(&mut c, "Front Playback Volume", [31, 25]), Ok(true));
    kt_assert_eq!(set(&mut c, "Front Playback Switch", [1, 1]), Ok(true));
    kt_assert_eq!(set(&mut c, "Surround Playback Volume", [4, 4]), Ok(true));
    kt_assert_eq!(chip.get(regs::MASTER), 0x0006);
    // Ten steps down; what is below stays at the bottom.
    kt_assert_eq!(set(&mut c, "Master Playback Volume", [21, 21]), Ok(true));
    kt_assert_eq!(chip.get(regs::MASTER), 0x0a10);
    kt_assert_eq!(chip.get(regs::SURROUND_MASTER) & 0x1f1f, 0x1f1f);
    kt_assert_eq!(get(&mut c, "Front Playback Volume"), Some([31, 25]));
    kt_assert_eq!(set(&mut c, "Master Playback Switch", [0, 0]), Ok(true));
    kt_assert!(chip.get(regs::MASTER) & 0x8000 != 0);
    kt_assert_eq!(get(&mut c, "Front Playback Switch"), Some([1, 1]));
    kt_assert_eq!(set(&mut c, "Master Playback Switch", [1, 1]), Ok(true));
    kt_assert_eq!(set(&mut c, "Master Playback Volume", [31, 31]), Ok(true));
    kt_assert_eq!(chip.get(regs::MASTER), 0x0006);
    TestResult::Pass
}
kernel_test_in!("ac97", smoke_ac97_virtual_master);

fn smoke_ac97_jacks() -> TestResult {
    // An ALC650 of revision F: the line and microphone jacks turn into
    // outputs with the channel mode.
    let chip = Chip::open(0x414c_4720).with(regs::ALC650_REVISION, 0x20);
    let (chip, mut c) = up!(bring_up(chip));
    kt_assert_eq!(c.id, regs::id::ALC650F);
    kt_assert_eq!(c.name(), "Realtek ALC650F");
    let multich = |c: &Chip| c.get(regs::ALC650_MULTICH) >> 9 & 3;
    kt_assert_eq!(multich(&chip), 0);
    kt_assert_eq!(set(&mut c, "Channel Mode", [1, 1]), Ok(true));
    kt_assert_eq!(multich(&chip), 1);
    kt_assert_eq!(set(&mut c, "Channel Mode", [2, 2]), Ok(true));
    kt_assert_eq!(multich(&chip), 3);
    kt_assert_eq!(chip.get(regs::ALC650_GPIO_STATUS) & 0x100, 0);
    kt_assert_eq!(set(&mut c, "Surround Jack Mode", [1, 1]), Ok(true));
    kt_assert_eq!(multich(&chip), 0);
    kt_assert!(!c.surround_slots_swapped());
    kt_assert_eq!(set(&mut c, "Swap Surround Slot", [1, 1]), Ok(true));
    kt_assert!(c.surround_slots_swapped());
    TestResult::Pass
}
kernel_test_in!("ac97", smoke_ac97_jacks);

/// Three AD18xx codecs share one address and are told apart by a select
/// register.
struct AdChain {
    chip: Chip,
    pcm: IrqSafeSpinLock<[u16; 3]>,
}

impl BusOps for AdChain {
    fn read(&self, num: u8, reg: u8) -> u16 {
        self.chip.read(num, reg)
    }
    fn write(&self, num: u8, reg: u8, value: u16) {
        self.chip.write(num, reg, value);
        if reg == regs::PCM {
            let select = self.chip.get(regs::AD_SERIAL_CFG);
            let mut pcm = self.pcm.lock();
            for (i, bit) in [1 << 12, 1 << 14, 1 << 13].into_iter().enumerate() {
                if select & bit != 0 {
                    pcm[i] = value;
                }
            }
        }
    }
}

fn smoke_ac97_ad18xx_chain() -> TestResult {
    let chain = Arc::new(AdChain {
        chip: Chip::open(regs::id::AD1881A).with(regs::EXTENDED_ID, ei::VRA),
        pcm: IrqSafeSpinLock::new([0; 3]),
    });
    let mut c = up!(Codec::bring_up(
        chain.clone(),
        Link::STANDARD,
        Template::default()
    ));
    kt_assert!(c.flags & flag::AD_MULTI != 0);
    let both = scap::SURROUND_DAC | scap::CENTER_LFE_DAC;
    kt_assert_eq!(c.scaps & both, both);
    kt_assert_eq!(set(&mut c, "Surround Playback Volume", [31, 0]), Ok(true));
    kt_assert_eq!(set(&mut c, "LFE Playback Volume", [31, 31]), Ok(true));
    let want = [0x9f1f, 0x801f, 0x9f00];
    kt_assert_eq!(*chain.pcm.lock(), want);
    // All of them listen again.
    kt_assert_eq!(chain.chip.get(regs::AD_SERIAL_CFG) & 0x7000, 0x7000);
    c.suspend();
    chain.chip.lose_power();
    *chain.pcm.lock() = [0; 3];
    c.resume();
    kt_assert_eq!(*chain.pcm.lock(), want);
    TestResult::Pass
}
kernel_test_in!("ac97", smoke_ac97_ad18xx_chain);

fn smoke_ac97_board_tuning() -> TestResult {
    const BOARDS: &[Board] = &[
        Board::new(0x1014, 0x0200, "other codec", Tune::SwapHeadphone).with_codec(1),
        Board::new(0x1014, 0x0200, "laptop", Tune::HeadphoneOnly).masked(0xff00),
        Board::new(0x1014, 0x0300, "led", Tune::MuteLed),
    ];
    let board = |device| Template {
        subsystem: (0x1014, device),
        ..Template::default()
    };
    let chip = || {
        Chip::plain(0x4943_4511)
            .with(regs::RESET, caps::HEADPHONE)
            .writable(regs::HEADPHONE, 0x9f1f)
    };
    let (hw, mut c) = up!(bring_up_on(chip(), Link::STANDARD, board(0x0234)));
    kt_assert!(c.find("Headphone Playback Volume").is_some());
    kt_assert_eq!(c.tune_board(BOARDS).map(|b| b.name), Some("laptop"));
    kt_assert!(c.find("Headphone Playback Volume").is_none());
    kt_assert_eq!(set(&mut c, "Master Playback Volume", [31, 31]), Ok(true));
    kt_assert_eq!(set(&mut c, "Master Playback Switch", [1, 1]), Ok(true));
    kt_assert_eq!(hw.get(regs::HEADPHONE), 0);

    let (hw, mut c) = up!(bring_up_on(chip(), Link::STANDARD, board(0x0300)));
    kt_assert_eq!(c.tune_board(BOARDS).map(|b| b.name), Some("led"));
    kt_assert!(c.find("External Amplifier").is_none());
    kt_assert!(hw.get(regs::POWERDOWN) & pd::EAPD != 0);
    kt_assert_eq!(set(&mut c, "Master Playback Switch", [1, 1]), Ok(true));
    kt_assert!(hw.get(regs::POWERDOWN) & pd::EAPD == 0);

    let (_, mut c) = up!(bring_up_on(chip(), Link::STANDARD, board(0x0400)));
    kt_assert!(c.tune_board(BOARDS).is_none());
    kt_assert!(c.tune(Tune::SwapHeadphone));
    kt_assert!(c.find("Line-Out Playback Volume").is_some());
    kt_assert!(!c.tune(Tune::AlcJack));
    kt_assert_eq!(Tune::parse("hp_mute_led"), Some(Tune::HeadphoneMuteLed));
    kt_assert_eq!(Tune::parse("loud"), None);
    // An amplifier that is on when the bit is set.
    let (hw, mut c) = up!(bring_up_on(chip(), Link::STANDARD, board(0)));
    kt_assert_eq!(get(&mut c, "External Amplifier"), Some([1, 1]));
    kt_assert!(c.tune(Tune::InvertEapd));
    kt_assert!(hw.get(regs::POWERDOWN) & pd::EAPD != 0);
    kt_assert_eq!(get(&mut c, "External Amplifier"), Some([1, 1]));
    TestResult::Pass
}
kernel_test_in!("ac97", smoke_ac97_board_tuning);

fn smoke_ac97_proc_text() -> TestResult {
    let (_, mut c) = up!(bring_up(Chip::plain(0x414b_4d02).six_channels()));
    kt_assert_eq!(c.proc_name(), "ac97#0-0");
    let text = c.proc_text();
    for line in [
        "0-0/0: Asahi Kasei AK4543\n",
        "DAC resolution   : 16-bit\n",
        "3D enhancement   : No 3D Stereo Enhancement\n",
        "Extended ID      : codec=0 rev=0 LDAC SDAC CDAC DSA=0 SPDIF VRA\n",
        "PCM Surr DAC     : ",
        "SPDIF Control    : Consumer PCM Copyright Category=0x22 Generation=1 Rate=48kHz\n",
    ] {
        kt_assert!(text.contains(line));
    }
    let regs_text = c.proc_regs();
    kt_assert_eq!(regs_text.lines().count(), 64);
    kt_assert!(regs_text.contains("0:7c = 414b\n"));
    TestResult::Pass
}
kernel_test_in!("ac97", smoke_ac97_proc_text);
