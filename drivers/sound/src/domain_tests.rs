// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A card that its driver registers in the audio domain, used and let go of
//! with the rights of a system call.

use super::*;
use crate::mixer::{ControlId, ControlKind};
use core::sync::atomic::{AtomicU8, Ordering};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_scheduler::domain_scope::BuiltinDomainScope;

static LISTED_IN: AtomicU8 = AtomicU8::new(0);
static STARTED_IN: AtomicU8 = AtomicU8::new(0);
static CLOSED_IN: AtomicU8 = AtomicU8::new(0);
static REMOVED_IN: AtomicU8 = AtomicU8::new(0);

fn note(place: &AtomicU8) {
    place.store(narf_arch::current_domain_byte(), Ordering::Release);
}

/// Keeps something in its driver's own memory.
#[derive(Debug)]
struct Card(Box<u32>);

impl PcmDevice for Card {
    fn controls(&self) -> Vec<ControlId> {
        note(&LISTED_IN);
        (0..*self.0)
            .map(|index| ControlId {
                index,
                kind: ControlKind::HdmiJack,
            })
            .collect()
    }
    fn open(&self, _capture: bool, _device: u32) -> Result<Box<dyn PcmHardware>, SoundError> {
        Ok(Box::new(Stream))
    }
}

impl Drop for Card {
    fn drop(&mut self) {
        note(&REMOVED_IN);
    }
}

#[derive(Debug)]
struct Stream;

impl PcmHardware for Stream {
    fn configure(&mut self, _params: HwParams) -> Result<(), SoundError> {
        Ok(())
    }
    fn prepare(&mut self) -> Result<(), SoundError> {
        Ok(())
    }
    fn start(&mut self) -> Result<(), SoundError> {
        note(&STARTED_IN);
        Ok(())
    }
    fn stop(&mut self) -> Result<(), SoundError> {
        Ok(())
    }
    fn pointer(&self) -> u64 {
        0
    }
    fn write(&mut self, samples: &[u8]) -> Result<usize, SoundError> {
        Ok(samples.len())
    }
    fn read(&mut self, _out: &mut [u8]) -> Result<usize, SoundError> {
        Ok(0)
    }
    fn drain(&mut self) -> Result<(), SoundError> {
        Ok(())
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        note(&CLOSED_IN);
    }
}

fn smoke_sound_card_runs_in_the_audio_domain() -> TestResult {
    for place in [&LISTED_IN, &STARTED_IN, &CLOSED_IN, &REMOVED_IN] {
        place.store(0, Ordering::Release);
    }
    let _caller = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
    let card = {
        let _driver = BuiltinDomainScope::enter(SOUND);
        let own = Card(Box::new(2));
        let id: &'static str = Box::leak(String::from("Crossing").into_boxed_str());
        crate::register_hardware_card(
            crate::CardInfo {
                index: 0,
                driver: "domain-test",
                id,
                name: id,
                playback_count: 1,
                capture_count: 0,
            },
            narf_lib::sync::shared_arc(own),
        )
    };
    let sound = SOUND.raw();
    let verdict = used(card, sound);
    crate::unregister_hardware_card(card);
    if let Err(why) = verdict {
        return TestResult::Fail(why);
    }
    if REMOVED_IN.load(Ordering::Acquire) != sound {
        return TestResult::Fail("a card was dropped outside the audio domain");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/sound/domain",
    smoke_sound_card_runs_in_the_audio_domain
);

fn used(card: u32, sound: u8) -> Result<(), &'static str> {
    let info = crate::list_cards()
        .into_iter()
        .find(|info| info.index == card)
        .ok_or("the card is not listed")?;
    if !narf_memory::is_shared(info.id.as_bytes()) || !narf_memory::is_shared(info.name.as_bytes())
    {
        return Err("the name of a card is the driver's memory");
    }
    let controls = crate::mixer(card)
        .map_err(|_| "the card has no mixer")?
        .list_controls();
    if controls.len() != 2 || LISTED_IN.load(Ordering::Acquire) != sound {
        return Err("a card was asked outside the audio domain");
    }
    if !narf_memory::is_shared(controls.as_slice()) {
        return Err("what a card answers is the driver's memory");
    }
    let mut stream = crate::open_playback(card, 0).map_err(|_| "the card does not open")?;
    stream
        .hw_params(crate::default_hw_params(card, false).map_err(|_| "no parameters")?)
        .and_then(|()| stream.prepare())
        .and_then(|()| stream.start())
        .map_err(|_| "the stream does not start")?;
    drop(stream);
    if STARTED_IN.load(Ordering::Acquire) != sound || CLOSED_IN.load(Ordering::Acquire) != sound {
        return Err("a stream ran or closed outside the audio domain");
    }
    Ok(())
}
