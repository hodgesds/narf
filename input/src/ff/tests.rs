// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Force-feedback slots, and the timing and mixing of effects on hardware
//! without memory for them.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::code::*;
use super::*;

fn run(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    match body() {
        Ok(()) => TestResult::Pass,
        Err(what) => TestResult::Fail(what),
    }
}

fn check(holds: bool, what: &'static str) -> Result<(), &'static str> {
    holds.then_some(()).ok_or(what)
}

/// The result of a future none of whose awaits wait here.
fn now<T>(future: impl Future<Output = Result<T, FfError>>) -> Result<T, FfError> {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => Err(FfError::TIMED_OUT),
    }
}

/// A driver that notes what it is told, and can refuse to erase.
struct Recorder {
    uploads: IrqSafeSpinLock<Vec<(FfEffect, bool)>>,
    plays: IrqSafeSpinLock<Vec<(u16, i32)>>,
    stuck: AtomicBool,
}

impl Recorder {
    fn new() -> Self {
        Self {
            uploads: IrqSafeSpinLock::new(Vec::new()),
            plays: IrqSafeSpinLock::new(Vec::new()),
            stuck: AtomicBool::new(false),
        }
    }

    fn take_plays(&self) -> Vec<(u16, i32)> {
        core::mem::take(&mut *self.plays.lock())
    }
}

impl FfDriver for Recorder {
    fn upload<'a>(&'a self, effect: FfEffect, old: Option<FfEffect>) -> FfFuture<'a> {
        self.uploads.lock().push((effect, old.is_some()));
        Box::pin(core::future::ready(Ok(())))
    }

    fn erase<'a>(&'a self, _id: u16) -> FfFuture<'a> {
        let refused = self.stuck.load(Ordering::Relaxed);
        Box::pin(core::future::ready(if refused {
            Err(FfError(5))
        } else {
            Ok(())
        }))
    }

    fn playback(&self, id: u16, value: i32) {
        self.plays.lock().push((id, value));
    }

    fn set_gain(&self, gain: u16) {
        self.plays.lock().push((FF_GAIN, i32::from(gain)));
    }
}

fn device(codes: &[u16], slots: u16) -> (FfDevice, Arc<Recorder>) {
    let mut caps = DeviceCaps::new();
    for code in codes {
        caps.add_ff(*code);
    }
    let driver = Arc::new(Recorder::new());
    (FfDevice::new(&mut caps, slots, driver.clone()), driver)
}

fn with_id(mut effect: FfEffect, id: i16) -> FfEffect {
    effect.set_id(id);
    effect
}

fn smoke_ff_effect_layout() -> TestResult {
    run(|| {
        let effect = FfEffect::rumble(0x1111, 0x2222, 0x3333, 0x4444);
        let mut want = [0u8; 48];
        for (at, value) in [
            (0, 0x50u16),
            (2, 0xffff),
            (10, 0x3333),
            (12, 0x4444),
            (16, 0x1111),
            (18, 0x2222),
        ] {
            want[at..at + 2].copy_from_slice(&value.to_ne_bytes());
        }
        check(effect.as_bytes() == &want, "a rumble effect")?;
        let effect = FfEffect::periodic(
            FF_SINE,
            -2,
            1000,
            Envelope {
                attack_length: 1,
                attack_level: 2,
                fade_length: 3,
                fade_level: 4,
            },
        );
        let bytes = effect.as_bytes();
        check(bytes[16..18] == 0x5au16.to_ne_bytes(), "waveform")?;
        check(bytes[20..22] == (-2i16).to_ne_bytes(), "magnitude")?;
        check(bytes[26..28] == 1u16.to_ne_bytes(), "attack_length")?;
        check(bytes[32..34] == 4u16.to_ne_bytes(), "fade_level")
    })
}
kernel_test_in!("input/ff", smoke_ff_effect_layout);

fn smoke_ff_slots_and_owners() -> TestResult {
    run(|| {
        let (ff, driver) = device(&[FF_RUMBLE, FF_GAIN], 2);
        let rumble = FfEffect::rumble(1, 2, 0, 0);
        check(now(ff.upload(rumble, 1)) == Ok(0), "first slot")?;
        check(now(ff.upload(rumble, 2)) == Ok(1), "second slot")?;
        check(
            now(ff.upload(rumble, 1)) == Err(FfError::NO_SPACE),
            "no third slot",
        )?;
        check(
            now(ff.upload(with_id(rumble, 1), 1)) == Err(FfError::ACCESS),
            "someone else's slot",
        )?;
        check(
            now(ff.upload(with_id(rumble, 7), 1)) == Err(FfError::INVALID),
            "no such slot",
        )?;
        check(now(ff.upload(with_id(rumble, 0), 1)) == Ok(0), "replace")?;
        check(
            driver.uploads.lock().last().is_some_and(|(_, old)| *old),
            "the driver is told what is replaced",
        )?;
        let sine = FfEffect::periodic(FF_SINE, 1, 0, Envelope::default());
        check(
            now(ff.upload(sine, 1)) == Err(FfError::INVALID),
            "an effect the device lacks",
        )?;

        ff.event(1, 3);
        ff.event(5, 1);
        ff.event(FF_GAIN, 0x8000);
        ff.event(FF_GAIN, 0x1_0000);
        check(
            driver.take_plays() == [(1, 3), (FF_GAIN, 0x8000)],
            "only stored effects and sane gains reach the driver",
        )?;

        check(now(ff.erase(1, 1)) == Err(FfError::ACCESS), "not mine")?;
        check(now(ff.erase(-1, 1)) == Err(FfError::INVALID), "erase -1")?;
        driver.stuck.store(true, Ordering::Relaxed);
        check(now(ff.erase(1, 2)) == Err(FfError(5)), "driver refuses")?;
        ff.event(1, 1);
        check(
            driver.take_plays() == [(1, 0), (1, 1)],
            "erase stops it, a refused erase keeps it",
        )?;
        driver.stuck.store(false, Ordering::Relaxed);
        check(now(ff.erase(1, 2)) == Ok(()), "erase")?;
        ff.event(1, 1);
        check(driver.take_plays() == [(1, 0)], "gone after the erase")?;

        check(now(ff.upload(rumble, 2)) == Ok(1), "slot free again")?;
        check(
            now(async {
                ff.flush(1).await;
                Ok(())
            })
            .is_ok(),
            "flush",
        )?;
        ff.event(0, 1);
        ff.event(1, 1);
        check(
            driver.take_plays() == [(0, 0), (1, 1)],
            "a flush takes that client's effects alone",
        )?;

        // Both slots taken, and one client closes: the next upload finds its
        // slot, erased by then.
        check(now(ff.upload(rumble, 3)) == Ok(0), "the other slot")?;
        check(now(ff.upload(rumble, 4)) == Err(FfError::NO_SPACE), "full")?;
        check(!ff.disown(9), "a client without effects leaves none")?;
        check(ff.disown(3), "one with effects does")?;
        let _ = driver.take_plays();
        check(now(ff.upload(rumble, 4)) == Ok(0), "room at once")?;
        check(driver.take_plays() == [(0, 0)], "stopped and erased first")?;
        check(ff.disown(4), "it closes too")?;
        driver.stuck.store(true, Ordering::Relaxed);
        check(
            now(async {
                ff.flush_closed().await;
                Ok(())
            })
            .is_ok(),
            "the driver refuses to erase it",
        )?;
        driver.stuck.store(false, Ordering::Relaxed);
        check(
            now(ff.upload(rumble, 5)) == Ok(0),
            "nobody could erase it any more, so the slot is free",
        )
    })
}
kernel_test_in!("input/ff", smoke_ff_slots_and_owners);

fn smoke_ff_rumble_on_periodic_hardware() -> TestResult {
    run(|| {
        let (ff, driver) = device(&[FF_PERIODIC, FF_SINE], 1);
        let rumble = FfEffect::rumble(0x9000, 0x6000, 100, 5);
        check(now(ff.upload(rumble, 1)) == Ok(0), "rumble is offered")?;
        let (got, _) = *driver.uploads.lock().last().ok_or("no upload")?;
        check(
            got.kind() == FF_PERIODIC && got.waveform() == FF_SINE,
            "as a sine",
        )?;
        check(got.periodic_magnitude() == 0x4000, "magnitude")?;
        check(
            got.replay_length_ms() == 100 && got.replay_delay_ms() == 5,
            "same timing",
        )
    })
}
kernel_test_in!("input/ff", smoke_ff_rumble_on_periodic_hardware);

fn smoke_ff_memless_timing() -> TestResult {
    run(|| {
        // Two plays of 100 ms, each after 20 ms, from t = 1000.
        let mut mixer = Mixer::new();
        mixer.upload(
            0,
            with_id(FfEffect::rumble(0x4000, 0x2000, 100, 20), 0),
            1000,
        );
        check(mixer.playback(0, 2, 1000).is_none(), "delay first")?;
        check(mixer.next_at == Some(1020), "wake for the start")?;
        check(mixer.play(1020) == Some((0x4000, 0x2000)), "start")?;
        check(mixer.next_at == Some(1120), "wake for the end")?;
        check(mixer.play(1120) == Some((0, 0)), "pause")?;
        check(mixer.next_at == Some(1140), "second time round")?;
        check(mixer.play(1140) == Some((0x4000, 0x2000)), "again")?;
        check(mixer.play(1240) == Some((0, 0)), "end")?;
        check(
            mixer.next_at.is_none() && mixer.play(1300).is_none(),
            "nothing more to do",
        )?;

        // One without a length plays until it is stopped.
        mixer.upload(1, with_id(FfEffect::rumble(1, 2, 0, 0), 1), 2000);
        check(mixer.playback(1, 1, 2000) == Some((1, 2)), "endless")?;
        let _ = mixer.play(2001);
        check(mixer.next_at.is_none(), "no timer for it")?;
        check(mixer.playback(1, 0, 2500) == Some((0, 0)), "stop")?;
        // Stopping one that is not running says nothing to the hardware.
        check(mixer.playback(1, 0, 2600).is_none(), "stop twice")?;

        // Replaced by one with a delay, and stopped during that.
        check(mixer.playback(1, 1, 3000) == Some((1, 2)), "endless again")?;
        mixer.upload(1, with_id(FfEffect::rumble(3, 4, 0, 50), 1), 3010);
        check(mixer.playback(1, 0, 3020) == Some((0, 0)), "motors off")?;

        // Played again after a delay, and stopped during that. The next play
        // is not taken for the stop.
        check(mixer.playback(1, 1, 4000).is_none(), "delay")?;
        check(mixer.play(4050) == Some((3, 4)), "start")?;
        check(mixer.playback(1, 1, 4100).is_none(), "delay again")?;
        check(
            mixer.playback(1, 0, 4110) == Some((0, 0)),
            "stopped at once",
        )?;
        mixer.upload(1, with_id(FfEffect::rumble(5, 6, 0, 0), 1), 4120);
        check(mixer.playback(1, 1, 4130) == Some((5, 6)), "the next play")
    })
}
kernel_test_in!("input/ff", smoke_ff_memless_timing);

fn smoke_ff_memless_mix_gain_and_envelope() -> TestResult {
    run(|| {
        let mut mixer = Mixer::new();
        mixer.upload(0, with_id(FfEffect::rumble(0xc000, 0x1000, 0, 0), 0), 0);
        mixer.upload(1, with_id(FfEffect::rumble(0x8000, 0x1000, 0, 0), 1), 0);
        let _ = mixer.playback(0, 1, 0);
        check(
            mixer.playback(1, 1, 0) == Some((0xffff, 0x2000)),
            "levels add up to the most the motors do",
        )?;
        check(mixer.set_gain(0, 5) == Some((0, 0)), "gain 0")?;
        check(
            mixer.set_gain(0xffff, 6) == Some((0xffff, 0x2000)),
            "full gain",
        )?;
        let _ = mixer.playback(0, 0, 7);
        let _ = mixer.playback(1, 0, 7);

        // In over 100 ms from half strength, out over the last 100 of 400.
        let shaped = FfEffect::periodic(
            FF_SQUARE,
            0x7fff,
            400,
            Envelope {
                attack_length: 100,
                attack_level: 0x4000,
                fade_length: 100,
                fade_level: 0,
            },
        );
        mixer.upload(2, with_id(shaped, 2), 1000);
        let half = 0x4000 * 0xffff / 0x7fff;
        check(
            mixer.playback(2, 1, 1000) == Some((half as u16, half as u16)),
            "attack level",
        )?;
        check(mixer.next_at == Some(1050), "refreshed every 50 ms")?;
        let _ = mixer.play(1050);
        check(
            mixer.play(1100) == Some((0xffff, 0xffff)),
            "full strength after the attack",
        )?;
        check(mixer.next_at == Some(1300), "steady until the fade")?;
        let _ = mixer.play(1300);
        let faded = mixer.play(1350).ok_or("the fade needs an update")?;
        check(faded.0 > 0x7000 && faded.0 < 0x9000, "half way out")?;
        check(mixer.next_at == Some(1400), "then the end")?;
        check(mixer.play(1400) == Some((0, 0)), "silence")
    })
}
kernel_test_in!("input/ff", smoke_ff_memless_mix_gain_and_envelope);

fn smoke_ff_memless_timer_stops_effect() -> TestResult {
    struct Motors(IrqSafeSpinLock<Vec<(u16, u16)>>);
    impl RumbleSink for Motors {
        fn rumble(&self, strong: u16, weak: u16) {
            self.0.lock().push((strong, weak));
        }
    }
    run(|| {
        let motors = Arc::new(Motors(IrqSafeSpinLock::new(Vec::new())));
        let mut caps = DeviceCaps::new();
        let ff = Memless::attach(&mut caps, motors.clone());
        check(
            [FF_RUMBLE, FF_PERIODIC, FF_SINE, FF_SQUARE, FF_GAIN]
                .iter()
                .all(|code| caps.ffbit.get(*code)),
            "advertised effects",
        )?;
        check(ff.max_effects() == 16, "16 slots")?;
        let id = now(ff.upload(FfEffect::rumble(7, 9, 20, 0), 1)).map_err(|_| "upload")?;
        ff.event(id as u16, 1);
        check(*motors.0.lock() == [(7, 9)], "on at once")?;
        // The real timer ends it.
        let deadline = narf_time::monotonic_ns() + 2_000_000_000;
        while motors.0.lock().len() < 2 && narf_time::monotonic_ns() < deadline {
            narf_time::timer::run_timer_softirq();
            core::hint::spin_loop();
        }
        let stopped = *motors.0.lock() == [(7, 9), (0, 0)];
        check(stopped, "off by itself")
    })
}
kernel_test_in!("input/ff", smoke_ff_memless_timer_stops_effect);
