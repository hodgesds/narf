// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `snd-dummy`: the opt-in virtual sound card (Linux
//! `sound/drivers/dummy.c`, "Dummy soundcard (/dev/null)").
//!
//! Linux registers a dummy card only when the module is loaded (its
//! `enable` array defaults to one card), so a phantom card never
//! appears unasked and never steals default-device selection from
//! real hardware. NARF is built-in only, so the equivalent opt-in is
//! the kernel command line: `snd_dummy.enable=1` (the built-in form
//! of Linux's `snd_dummy.enable` module parameter; `=y`/`=true`/
//! `=on` also count, the last token wins). Without it nothing here
//! registers. Registration happens from the Late audio initcall,
//! after the hardware PCI drivers have had their probe, so even
//! opted in the dummy normally takes a later card index than a real
//! controller.
//!
//! PCM behaviour follows Linux's timer-driven dummy: there is no
//! DMA and no sample storage. The hardware pointer is a pure
//! function of elapsed monotonic time at the configured rate
//! (Linux's hrtimer/systimer `dummy_*_pointer`, fractional-frame
//! exact), playback writes are discarded, capture reads silence,
//! `prepare` rewinds the pointer to zero, stop/pause freeze it and
//! start resumes from the frozen position. The ALSA core above
//! this backend derives period wakeups, avail and xruns from that
//! pointer exactly as it does for a DMA backend.
//!
//! Disclosed subsets of Linux's default model, imposed by the
//! sound core's finite format/rate sets: Linux offers
//! `U8 | S16_LE`, a continuous 5500..=48000 Hz rate range and
//! `pcm_devs`/`pcm_substreams`/`midi_devs` parameters (defaults
//! 1/8/2, the MIDI devices being rawmidi). NARF's `SampleFormat`
//! has no U8 and its `SampleRate` is a fixed table, so this card
//! offers S16_LE at 44.1/48 kHz, one PCM device with one substream
//! per direction (the card registry's lease model), and no MIDI
//! device (there is no rawmidi core yet). The geometry limits are
//! Linux's: buffer at most `MAX_BUFFER_SIZE` (64 KiB), period at
//! least `MIN_PERIOD_SIZE` (64 bytes), 1..=1024 periods, 1..=2
//! channels.

use alloc::{boxed::Box, vec};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::format::{ChannelCount, HwParams, SampleFormat, SampleRate};
use crate::hardware::{PcmCapabilities, PcmDevice, PcmHardware};
use crate::{CardInfo, SoundError};

/// Linux `MAX_BUFFER_SIZE`.
const MAX_BUFFER_BYTES: u32 = 64 * 1024;
/// Linux `MIN_PERIOD_SIZE`, in bytes.
const MIN_PERIOD_BYTES: u32 = 64;
/// Linux `USE_PERIODS_MAX`.
const MAX_PERIODS: u32 = 1024;

/// Whether `cmdline` opts the dummy card in: the last
/// `snd_dummy.enable=<value>` token decides, with Linux's boolean
/// spellings (`1`/`y`/`yes`/`true`/`on`, case-insensitive). A bare
/// `snd_dummy.enable` token does not count, as a Linux module
/// parameter needs its value.
pub fn enabled_from_cmdline(cmdline: &str) -> bool {
    let mut enabled = false;
    for token in cmdline.split_ascii_whitespace() {
        if let Some(value) = token.strip_prefix("snd_dummy.enable=") {
            enabled = ["1", "y", "yes", "true", "on"]
                .iter()
                .any(|spelling| value.eq_ignore_ascii_case(spelling));
        }
    }
    enabled
}

static REGISTERED: AtomicBool = AtomicBool::new(false);

/// Register the dummy card if the live kernel command line opted
/// in. Called from the Late audio initcall, after the hardware
/// drivers' probe registration.
pub fn register_from_cmdline() -> Option<u32> {
    register_if_enabled(narf_boot::cmdline())
}

/// Register the dummy card if `cmdline` opted in. Returns the card
/// index when this call registered it. Idempotent: a second call
/// (or a command line without the opt-in) registers nothing, so
/// the card can never appear twice or unasked.
pub fn register_if_enabled(cmdline: &str) -> Option<u32> {
    if !enabled_from_cmdline(cmdline) {
        return None;
    }
    if REGISTERED.swap(true, Ordering::AcqRel) {
        return None;
    }
    // Linux snd_card_new(driver="Dummy", id, shortname="Dummy",
    // longname="Dummy 1") and one PCM ("Dummy PCM") with playback
    // and capture substreams.
    Some(crate::register_hardware_card(
        CardInfo {
            index: 0,
            driver: "Dummy",
            id: "Dummy",
            name: "Dummy",
            playback_count: 1,
            capture_count: 1,
        },
        narf_lib::sync::shared_arc(DummyCard),
    ))
}

/// The dummy card backend: one PCM device, one claimable substream
/// per direction.
#[derive(Debug)]
pub struct DummyCard;

impl DummyCard {
    fn capabilities() -> PcmCapabilities {
        PcmCapabilities {
            formats: vec![SampleFormat::S16LE],
            rates: vec![SampleRate::R44100, SampleRate::R48000],
            channels: vec![ChannelCount::Mono, ChannelCount::Stereo],
            // MIN_PERIOD_SIZE is in bytes; the smallest frame here
            // is mono S16 (2 bytes), so 32 frames is the floor the
            // byte limit imposes, and configure() enforces the
            // byte form for every channel count.
            period_frames: (MIN_PERIOD_BYTES / 2, MAX_BUFFER_BYTES / 2),
            period_bytes: PcmCapabilities::ANY_BYTES,
            periods: (1, MAX_PERIODS),
            buffer_bytes: (MIN_PERIOD_BYTES, MAX_BUFFER_BYTES),
            period_byte_alignment: 1,
            batch: false,
        }
    }
}

impl PcmDevice for DummyCard {
    fn capabilities(&self, _capture: bool) -> PcmCapabilities {
        Self::capabilities()
    }

    fn long_name(&self) -> Option<alloc::string::String> {
        Some(alloc::string::String::from("Dummy 1"))
    }

    fn pcm_name(&self, _capture: bool, _device: u32) -> Option<alloc::string::String> {
        Some(alloc::string::String::from("Dummy PCM"))
    }

    fn open(&self, capture: bool, device: u32) -> Result<Box<dyn PcmHardware>, SoundError> {
        if device != 0 {
            return Err(SoundError::NoSuchDevice);
        }
        // The registry lease model is one substream per direction
        // (Linux allows pcm_substreams=8; see the module docs).
        // The claim is released by the stream's Drop.
        if claim_flag(capture).swap(true, Ordering::AcqRel) {
            return Err(SoundError::DeviceBusy);
        }
        Ok(Box::new(DummyStream {
            capture,
            params: None,
            prepared: false,
            running_since_ns: None,
            base_frames: 0,
            _claim: ClaimGuard {
                flag: claim_flag(capture),
            },
        }))
    }
}

// The per-direction claim flags are statics so a lease's Drop can
// release its claim without holding the card Arc (PcmDevice::open
// takes &self, so the lease cannot own the backend). There is at
// most one dummy card, so two flags for the life of the kernel is
// the whole cost.
fn claim_flag(capture: bool) -> &'static AtomicBool {
    static FLAGS: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];
    &FLAGS[capture as usize]
}

#[derive(Debug)]
struct ClaimGuard {
    flag: &'static AtomicBool,
}

impl Drop for ClaimGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

/// One dummy substream: a timer, not a DMA engine.
#[derive(Debug)]
struct DummyStream {
    capture: bool,
    params: Option<HwParams>,
    prepared: bool,
    /// Monotonic ns at the last start, while running.
    running_since_ns: Option<u64>,
    /// Frames already elapsed before the current run segment
    /// (the frozen pointer while stopped or paused).
    base_frames: u64,
    /// Held only for its Drop, which releases the per-direction
    /// claim; never read.
    _claim: ClaimGuard,
}

impl DummyStream {
    /// Frames elapsed at `now_ns`: the frozen base plus, while
    /// running, the exact fractional-frame advance Linux's
    /// hrtimer pointer computes (`elapsed * rate / 1e9`, kept in
    /// u128 so a long run cannot overflow).
    fn pointer_at(&self, now_ns: u64) -> u64 {
        let Some(params) = self.params else {
            return 0;
        };
        let mut frames = self.base_frames;
        if let Some(since) = self.running_since_ns {
            let elapsed = now_ns.saturating_sub(since) as u128;
            frames += (elapsed * params.rate.hz() as u128 / 1_000_000_000) as u64;
        }
        frames
    }

    fn freeze(&mut self) {
        self.base_frames = self.pointer_at(narf_time::monotonic_ns());
        self.running_since_ns = None;
    }
}

impl PcmHardware for DummyStream {
    fn configure(&mut self, params: HwParams) -> Result<(), SoundError> {
        let caps = DummyCard::capabilities();
        let frame_bytes = params.channels.count() as u32 * params.format.bytes_per_sample() as u32;
        let period_bytes = params.period_size.saturating_mul(frame_bytes);
        let buffer_bytes = period_bytes.saturating_mul(params.periods);
        if !caps.formats.contains(&params.format)
            || !caps.rates.contains(&params.rate)
            || !caps.channels.contains(&params.channels)
            || period_bytes < MIN_PERIOD_BYTES
            || !(1..=MAX_PERIODS).contains(&params.periods)
            || buffer_bytes > MAX_BUFFER_BYTES
        {
            return Err(SoundError::InvalidParams);
        }
        self.params = Some(params);
        self.prepared = false;
        self.running_since_ns = None;
        self.base_frames = 0;
        Ok(())
    }

    fn prepare(&mut self) -> Result<(), SoundError> {
        if self.params.is_none() {
            return Err(SoundError::BadState);
        }
        // Linux dummy_pcm_prepare rewinds the timer position.
        self.base_frames = 0;
        self.running_since_ns = None;
        self.prepared = true;
        Ok(())
    }

    fn start(&mut self) -> Result<(), SoundError> {
        if !self.prepared {
            return Err(SoundError::BadState);
        }
        if self.running_since_ns.is_none() {
            self.running_since_ns = Some(narf_time::monotonic_ns());
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<(), SoundError> {
        self.freeze();
        Ok(())
    }

    fn pause(&mut self, paused: bool) -> Result<(), SoundError> {
        if paused {
            self.freeze();
            Ok(())
        } else {
            self.start()
        }
    }

    fn pointer(&self) -> u64 {
        self.pointer_at(narf_time::monotonic_ns())
    }

    fn write(&mut self, samples: &[u8]) -> Result<usize, SoundError> {
        if self.capture {
            return Err(SoundError::BadState);
        }
        // /dev/null: every byte is consumed; the pointer, not a
        // ring, paces the writer through the ALSA core's avail.
        Ok(samples.len())
    }

    fn read(&mut self, out: &mut [u8]) -> Result<usize, SoundError> {
        if !self.capture {
            return Err(SoundError::BadState);
        }
        // Silence, at whatever rate the pointer advances.
        out.fill(0);
        Ok(out.len())
    }

    fn drain(&mut self) -> Result<(), SoundError> {
        // Nothing is queued in the device: the samples the core
        // still counts as queued drain as the pointer advances,
        // which the core's drain wait already observes. Stopping
        // here would freeze the pointer short of the appl pointer
        // and hang that wait, so drain only marks the stream
        // unprepared once the core calls stop after it.
        Ok(())
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn snd_dummy_opt_in_gate() -> TestResult {
        // Absent, disabled and bare forms never register; the
        // last enable token wins, as a module parameter would.
        for cmdline in [
            "",
            "root=/dev/vda quiet",
            "snd_dummy.enable",
            "snd_dummy.enable=0",
            "snd_dummy.enable=n",
            "snd_dummy.enable=1 snd_dummy.enable=0",
            "snd_dummy.enable=bogus",
        ] {
            if enabled_from_cmdline(cmdline) {
                return TestResult::Fail("dummy enabled without an opt-in");
            }
        }
        for cmdline in [
            "snd_dummy.enable=1",
            "quiet snd_dummy.enable=y",
            "snd_dummy.enable=0 snd_dummy.enable=true",
            "snd_dummy.enable=ON",
        ] {
            if !enabled_from_cmdline(cmdline) {
                return TestResult::Fail("dummy opt-in not recognised");
            }
        }
        // Registration without the opt-in is a no-op, so the card
        // cannot appear unasked even if the initcall runs.
        if register_if_enabled("quiet").is_some() {
            return TestResult::Fail("dummy registered without opt-in");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/sound", snd_dummy_opt_in_gate);

    fn snd_dummy_timer_pointer() -> TestResult {
        let card = DummyCard;
        let mut stream = match card.open(false, 0) {
            Ok(stream) => stream,
            Err(_) => return TestResult::Fail("dummy playback open failed"),
        };
        // A second lease on the same direction is busy; the other
        // direction and a bogus device behave as ALSA expects.
        if card.open(false, 0).is_ok() {
            return TestResult::Fail("dummy playback claimed twice");
        }
        if card.open(true, 1).is_ok() {
            return TestResult::Fail("dummy device 1 exists");
        }
        let params = HwParams {
            format: SampleFormat::S16LE,
            rate: SampleRate::R48000,
            channels: ChannelCount::Stereo,
            period_size: 1024,
            periods: 4,
        };
        if stream.configure(params).is_err() || stream.prepare().is_err() {
            return TestResult::Fail("dummy configure/prepare failed");
        }
        if stream.pointer() != 0 {
            return TestResult::Fail("dummy pointer not rewound by prepare");
        }
        // Writes are discarded whole; reads on playback refuse.
        if stream.write(&[0u8; 4096]) != Ok(4096) {
            return TestResult::Fail("dummy write not consumed");
        }
        let mut buf = [0xffu8; 64];
        if stream.read(&mut buf).is_ok() {
            return TestResult::Fail("dummy playback read accepted");
        }
        // The pointer is time, not data: it advances at the rate
        // while running and freezes on stop/pause.
        if stream.start().is_err() {
            return TestResult::Fail("dummy start failed");
        }
        let deadline = narf_time::monotonic_ns() + 50_000_000;
        while narf_time::monotonic_ns() < deadline && stream.pointer() < 480 {
            core::hint::spin_loop();
        }
        let running = stream.pointer();
        if running < 480 {
            return TestResult::Fail("dummy pointer did not advance at 48 kHz");
        }
        if stream.stop().is_err() {
            return TestResult::Fail("dummy stop failed");
        }
        let frozen = stream.pointer();
        if frozen < running {
            return TestResult::Fail("dummy pointer rewound on stop");
        }
        // Capture reads silence.
        let mut capture = match card.open(true, 0) {
            Ok(stream) => stream,
            Err(_) => return TestResult::Fail("dummy capture open failed"),
        };
        if capture.configure(params).is_err() || capture.prepare().is_err() {
            return TestResult::Fail("dummy capture configure failed");
        }
        let mut silence = [0xffu8; 128];
        if capture.read(&mut silence) != Ok(128) || silence.iter().any(|b| *b != 0) {
            return TestResult::Fail("dummy capture is not silence");
        }
        // Geometry outside Linux's limits refuses.
        let mut bad = params;
        bad.periods = MAX_PERIODS + 1;
        if capture.configure(bad).is_ok() {
            return TestResult::Fail("dummy accepted too many periods");
        }
        bad = params;
        bad.period_size = 8;
        if capture.configure(bad).is_ok() {
            return TestResult::Fail("dummy accepted a sub-minimum period");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/sound", snd_dummy_timer_pointer);
}

/// snd-dummy reference-consumer PCM start core: the stream must be open,
/// the rate must be a standard audio rate, the period must be non-zero, and
/// starting an already-running timer is idempotent. This is the consumer
/// the .ko reference slice drives through SND_OP ops.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SndDummyPcmInput {
    /// open.
    pub open: bool,
    /// rate hz.
    pub rate_hz: u32,
    /// period frames.
    pub period_frames: u32,
    /// timer running.
    pub timer_running: bool,
}

/// Outcome of the timer-paced PCM start decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SndDummyPcmDecision {
    /// StartTimer.
    StartTimer,
    /// AlreadyRunning.
    AlreadyRunning,
    /// RefuseClosed.
    RefuseClosed,
    /// RefuseRate.
    RefuseRate,
    /// RefusePeriod.
    RefusePeriod,
}

/// Decide the snd dummy pcm outcome. Rules are ordered: the first matching
/// guard wins, so refusal and deferral states take precedence over the
/// admitting outcome.
#[allow(dead_code)]
pub fn decide_snd_dummy_pcm(input: SndDummyPcmInput) -> SndDummyPcmDecision {
    if !input.open {
        return SndDummyPcmDecision::RefuseClosed;
    }
    if !(input.rate_hz == 8000
        || input.rate_hz == 16000
        || input.rate_hz == 32000
        || input.rate_hz == 44100
        || input.rate_hz == 48000
        || input.rate_hz == 96000
        || input.rate_hz == 192000)
    {
        return SndDummyPcmDecision::RefuseRate;
    }
    if input.period_frames == 0 {
        return SndDummyPcmDecision::RefusePeriod;
    }
    if input.timer_running {
        return SndDummyPcmDecision::AlreadyRunning;
    }
    SndDummyPcmDecision::StartTimer
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn snd_dummy_pcm_decision_code(decision: SndDummyPcmDecision) -> u32 {
    match decision {
        SndDummyPcmDecision::StartTimer => 0,
        SndDummyPcmDecision::AlreadyRunning => 1,
        SndDummyPcmDecision::RefuseClosed => 2,
        SndDummyPcmDecision::RefuseRate => 3,
        SndDummyPcmDecision::RefusePeriod => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn snd_dummy_pcm_is_refusal(decision: SndDummyPcmDecision) -> bool {
    matches!(
        decision,
        SndDummyPcmDecision::RefuseClosed
            | SndDummyPcmDecision::RefuseRate
            | SndDummyPcmDecision::RefusePeriod
    )
}

#[cfg(feature = "kernel-test")]
mod snd_dummy_pcm_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_snd_dummy_pcm_wave3700() -> TestResult {
        if decide_snd_dummy_pcm(SndDummyPcmInput {
            open: false,
            rate_hz: 48000,
            period_frames: 1024,
            timer_running: false,
        }) != SndDummyPcmDecision::RefuseClosed
        {
            return TestResult::Fail("snd-dummy-pcm decision wrong");
        }
        if decide_snd_dummy_pcm(SndDummyPcmInput {
            open: true,
            rate_hz: 12345,
            period_frames: 1024,
            timer_running: false,
        }) != SndDummyPcmDecision::RefuseRate
        {
            return TestResult::Fail("snd-dummy-pcm decision wrong");
        }
        if decide_snd_dummy_pcm(SndDummyPcmInput {
            open: true,
            rate_hz: 48000,
            period_frames: 0,
            timer_running: false,
        }) != SndDummyPcmDecision::RefusePeriod
        {
            return TestResult::Fail("snd-dummy-pcm decision wrong");
        }
        if decide_snd_dummy_pcm(SndDummyPcmInput {
            open: true,
            rate_hz: 48000,
            period_frames: 1024,
            timer_running: true,
        }) != SndDummyPcmDecision::AlreadyRunning
        {
            return TestResult::Fail("snd-dummy-pcm decision wrong");
        }
        if decide_snd_dummy_pcm(SndDummyPcmInput {
            open: true,
            rate_hz: 48000,
            period_frames: 1024,
            timer_running: false,
        }) != SndDummyPcmDecision::StartTimer
        {
            return TestResult::Fail("snd-dummy-pcm decision wrong");
        }
        if snd_dummy_pcm_decision_code(SndDummyPcmDecision::StartTimer) != 0 {
            return TestResult::Fail("snd-dummy-pcm decision code wrong");
        }
        if !snd_dummy_pcm_is_refusal(SndDummyPcmDecision::RefuseClosed) {
            return TestResult::Fail("snd-dummy-pcm refusal class wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/sound/src", smoke_snd_dummy_pcm_wave3700);
}
