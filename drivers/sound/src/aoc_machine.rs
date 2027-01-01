// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ASoC machine/PCM + CS35L41 codec/protection for panther
//! (Pixel 7 D4, #5731 design splits 2+3; split 1, AoC
//! boot/IPC, is [`crate::aoc_panther`]).
//!
//! Evidence [image, via #5731 design]: `sound-aoc` DAI links;
//! amps `cirrus,cs35l41@0/@1` on SPI at 25 MHz, boost-peak
//! 3500 mA, boost-ind 1000 nH, boost-cap 30 uF,
//! hibernate-enable, `right-channel-amp` on @1 only, VA/VP
//! supplies, reset/IRQ GPIOs, Samsung SPI controller-data
//! (feedback-delay 1, chip-select-mode 1). DT boost values
//! are ceilings to enforce, never exceed.
//!
//! What stays [unknown] and is never invented here: the
//! CS35L41 register map, the AoC PCM wire format, and the
//! sourced format/rate set. Register access is refused
//! until wiring attests an Exynos SPI seam with a sourced
//! register map; PCM negotiation accepts only combinations
//! wiring supplies as sourced; payloads stay opaque frame
//! counts, never decoded samples.
//!
//! Safety posture, per the design's non-negotiables:
//! - speaker damage is the failure mode: the volume ceiling
//!   defaults derated, and raising it requires per-device
//!   calibration present *and* protection active. There is
//!   no unprotected full-scale output path in this module:
//!   every volume request is clamped to the live ceiling
//!   and the applied value is reported back;
//! - a protection trip mutes both amps and latches until
//!   the fault clears and wiring explicitly re-arms;
//! - calibration (`speaker.cal`) is per-device extracted,
//!   digest-checked, never committed; absent or mismatched
//!   calibration means the disclosed derated ceiling (the
//!   community firmware-default path), not full scale;
//! - hotword is refused always (#5731 lean: off/excluded);
//!   USB/BT audio DAI links (HFP/SCO) are a named remainder,
//!   refused by name rather than half-modelled.

use alloc::vec::Vec;

use crate::aoc_panther::{Aoc, AocState};
use crate::format::{ChannelCount, HwParams, SampleFormat, SampleRate};

/// DT compatible of the panther speaker amps [image].
pub const CS35L41_COMPATIBLE: &str = "cirrus,cs35l41";
/// Amp SPI clock, Hz [image] (25 MHz).
pub const CS35L41_SPI_HZ: u32 = 25_000_000;
/// DT boost-peak ceiling, mA [image].
pub const CS35L41_BOOST_PEAK_MA: u32 = 3_500;
/// DT boost inductance, nH [image].
pub const CS35L41_BOOST_IND_NH: u32 = 1_000;
/// DT boost capacitance, uF [image].
pub const CS35L41_BOOST_CAP_UF: u32 = 30;
/// Volume ceiling (permille of full scale) with calibration
/// absent and/or protection inactive: the disclosed
/// derated default. Policy, not a hardware constant.
pub const DERATED_CEILING_PERMILLE: u16 = 250;
/// Volume ceiling (permille) reachable only with
/// calibration present and protection active.
pub const CALIBRATED_CEILING_PERMILLE: u16 = 1_000;

/// One amp's DT shape, as presented for admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cs35l41DtNode<'a> {
    /// Node compatible; must be [`CS35L41_COMPATIBLE`].
    pub compatible: &'a str,
    /// SPI chip-select / unit address (0 or 1).
    pub chip_select: u8,
    /// SPI clock, Hz.
    pub spi_hz: u32,
    /// DT boost-peak, mA.
    pub boost_peak_ma: u32,
    /// DT boost inductance, nH.
    pub boost_ind_nh: u32,
    /// DT boost capacitance, uF.
    pub boost_cap_uf: u32,
    /// `hibernate-enable` present.
    pub hibernate_enable: bool,
    /// `right-channel-amp` present (@1 only [image]).
    pub right_channel_amp: bool,
    /// VA and VP supplies both bound.
    pub supplies_bound: bool,
    /// Reset and IRQ GPIOs both bound.
    pub gpios_bound: bool,
    /// Samsung SPI controller-data feedback-delay [image: 1].
    pub spi_feedback_delay: u32,
    /// Samsung SPI controller-data chip-select-mode [image: 1].
    pub spi_chip_select_mode: u32,
}

/// Why amp admission refused; every variant fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cs35l41AdmitError {
    /// Compatible is not `cirrus,cs35l41`.
    WrongCompatible,
    /// Chip-select is not 0/1, or the pair is not exactly
    /// one left (@0) and one right (@1) amp.
    ChannelMismatch,
    /// SPI clock or controller-data differs from evidence.
    SpiMismatch,
    /// A boost value exceeds its DT ceiling, or is zero.
    BoostMismatch,
    /// Hibernate, supplies, or GPIOs missing from the node.
    FeatureMismatch,
}

/// Admit the panther amp pair against [image] evidence.
/// Boost values at or below the DT ceilings admit (a board
/// may derate); anything above refuses — DT is a ceiling,
/// never a target to exceed.
pub fn admit_amps(
    left: &Cs35l41DtNode<'_>,
    right: &Cs35l41DtNode<'_>,
) -> Result<(), Cs35l41AdmitError> {
    for (node, want_cs, want_right) in [(left, 0u8, false), (right, 1u8, true)] {
        if node.compatible != CS35L41_COMPATIBLE {
            return Err(Cs35l41AdmitError::WrongCompatible);
        }
        if node.chip_select != want_cs || node.right_channel_amp != want_right {
            return Err(Cs35l41AdmitError::ChannelMismatch);
        }
        if node.spi_hz != CS35L41_SPI_HZ
            || node.spi_feedback_delay != 1
            || node.spi_chip_select_mode != 1
        {
            return Err(Cs35l41AdmitError::SpiMismatch);
        }
        if node.boost_peak_ma == 0
            || node.boost_peak_ma > CS35L41_BOOST_PEAK_MA
            || node.boost_ind_nh == 0
            || node.boost_ind_nh > CS35L41_BOOST_IND_NH
            || node.boost_cap_uf == 0
            || node.boost_cap_uf > CS35L41_BOOST_CAP_UF
        {
            return Err(Cs35l41AdmitError::BoostMismatch);
        }
        if !node.hibernate_enable || !node.supplies_bound || !node.gpios_bound {
            return Err(Cs35l41AdmitError::FeatureMismatch);
        }
    }
    Ok(())
}

/// A `sound-aoc` DAI link the machine can open. USB/BT and
/// hotword links exist as variants only so they can be
/// refused by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaiLink {
    /// Stereo speaker playback through the CS35L41 pair.
    SpeakerPlayback,
    /// Microphone capture (same AoC DAI path, design lean:
    /// both directions in the machine slice).
    MicCapture,
    /// USB audio DAI link. Named remainder.
    UsbAudio,
    /// Bluetooth audio / HFP-SCO DAI link. Named remainder,
    /// depends on the BT lane.
    BluetoothAudio,
    /// Always-on hotword capture. Refused always.
    Hotword,
}

/// Stream lifecycle, ALSA-shaped: open, hw_params, prepare,
/// start, stop, xrun recovery through prepare again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamState {
    /// Opened, no hw_params yet.
    Open,
    /// hw_params negotiated.
    Configured,
    /// Prepared; may start.
    Prepared,
    /// Running.
    Running,
    /// Stopped; may re-prepare or close.
    Stopped,
    /// Under/overrun, protection trip, or AoC generation
    /// change: prepare is required before running again.
    Xrun,
}

/// Why a machine/codec operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineError {
    /// AoC not running (firmware/GSA gate not passed).
    AocNotRunning,
    /// Stream stamped with a pre-reset AoC generation.
    StaleGeneration,
    /// DAI link is a named remainder (USB/BT audio).
    LinkUnsupported,
    /// Hotword link requested. Off by policy, always.
    HotwordRefused,
    /// Format/rate/channels outside the sourced set wiring
    /// supplied; negotiation never invents support.
    ParamsUnsourced,
    /// Operation needs a different stream state.
    BadState,
    /// No stream with that id.
    UnknownStream,
    /// Speaker protection tripped; output is muted/latched.
    ProtectionTripped,
    /// Register access without a sourced Exynos SPI seam
    /// and CS35L41 register map.
    RegisterMapUnsourced,
    /// Hibernate requested while a stream is live.
    Busy,
}

/// One negotiated PCM stream. Frame counts only: the AoC
/// wire format is [unknown], so samples are never decoded
/// or synthesised here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcmStream {
    /// Stream id.
    pub id: u64,
    /// DAI link this stream rides.
    pub link: DaiLink,
    /// Lifecycle state.
    pub state: StreamState,
    /// Negotiated parameters, once configured.
    pub params: Option<HwParams>,
    /// AoC generation the stream was opened under.
    pub generation: u64,
    /// Frames moved since prepare (pointer model).
    pub frames_moved: u64,
    /// Xruns observed on this stream.
    pub xruns: u64,
}

/// A sourced PCM parameter combination. Wiring supplies the
/// set from sourced evidence; anything outside it refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourcedParams {
    /// Sample format.
    pub format: SampleFormat,
    /// Sample rate.
    pub rate: SampleRate,
    /// Channel count.
    pub channels: ChannelCount,
}

/// Per-device speaker calibration descriptor from the
/// extractor (`speaker.cal`). The blob never enters this
/// model or the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpeakerCalibration {
    /// Blob size in bytes.
    pub size: u64,
    /// Digest recorded at extraction time.
    pub expected_digest: [u8; 32],
    /// Digest of the blob actually presented.
    pub actual_digest: [u8; 32],
}

/// The machine + codec model: DAI links, PCM streams, amp
/// protection/volume state. Wiring drives real AoC IPC and
/// SPI through the gates this layer enforces.
#[derive(Debug)]
pub struct AocMachine {
    streams: Vec<PcmStream>,
    next_id: u64,
    sourced: Vec<SourcedParams>,
    calibrated: bool,
    protection_active: bool,
    protection_tripped: bool,
    fault_present: bool,
    volume_permille: u16,
    hibernating: bool,
    boost_peak_ma: u32,
}

impl AocMachine {
    /// A machine with no streams, derated ceiling, amps
    /// awake, protection not yet armed. `sourced` is the
    /// format/rate/channel set wiring attests from sourced
    /// evidence; empty means every negotiation refuses.
    pub fn new(sourced: Vec<SourcedParams>) -> Self {
        Self {
            streams: Vec::new(),
            next_id: 1,
            sourced,
            calibrated: false,
            protection_active: false,
            protection_tripped: false,
            fault_present: false,
            volume_permille: 0,
            hibernating: false,
            boost_peak_ma: CS35L41_BOOST_PEAK_MA,
        }
    }

    /// Live streams.
    pub fn streams(&self) -> &[PcmStream] {
        &self.streams
    }

    /// Whether calibration is loaded and digest-verified.
    pub const fn calibrated(&self) -> bool {
        self.calibrated
    }

    /// Whether speaker protection is armed.
    pub const fn protection_active(&self) -> bool {
        self.protection_active
    }

    /// Whether protection has tripped and latched mute.
    pub const fn protection_tripped(&self) -> bool {
        self.protection_tripped
    }

    /// Whether the amps are hibernating.
    pub const fn hibernating(&self) -> bool {
        self.hibernating
    }

    /// Current applied volume, permille of full scale.
    pub const fn volume_permille(&self) -> u16 {
        self.volume_permille
    }

    /// The live volume ceiling: calibrated only when
    /// calibration is present *and* protection is armed and
    /// untripped; derated otherwise. A trip drops the
    /// ceiling to zero (muted) until re-armed.
    pub const fn volume_ceiling_permille(&self) -> u16 {
        if self.protection_tripped {
            0
        } else if self.calibrated && self.protection_active {
            CALIBRATED_CEILING_PERMILLE
        } else {
            DERATED_CEILING_PERMILLE
        }
    }

    /// Load per-device calibration. Absent, empty, or
    /// digest-mismatched calibration is not an error: it
    /// leaves the disclosed derated ceiling in force (the
    /// firmware-default path). Returns whether calibration
    /// is now in force.
    pub fn load_calibration(&mut self, cal: Option<&SpeakerCalibration>) -> bool {
        self.calibrated = matches!(
            cal,
            Some(c) if c.size > 0 && c.expected_digest == c.actual_digest
        );
        if self.volume_permille > self.volume_ceiling_permille() {
            self.volume_permille = self.volume_ceiling_permille();
        }
        self.calibrated
    }

    /// Arm or disarm speaker protection. Disarming drops
    /// the ceiling to derated immediately and clamps volume
    /// to it: no unprotected full-scale path exists.
    pub fn set_protection_active(&mut self, active: bool) {
        self.protection_active = active;
        if self.volume_permille > self.volume_ceiling_permille() {
            self.volume_permille = self.volume_ceiling_permille();
        }
    }

    /// Request a volume; returns the applied volume after
    /// clamping to the live ceiling. Requests above the
    /// ceiling are never honoured silently at full scale:
    /// the caller sees exactly what was applied.
    pub fn set_volume(&mut self, permille: u16) -> u16 {
        self.volume_permille = permille.min(self.volume_ceiling_permille());
        self.volume_permille
    }

    /// Program the boost peak; clamped to the DT ceiling.
    /// Returns the applied value.
    pub fn set_boost_peak_ma(&mut self, ma: u32) -> u32 {
        self.boost_peak_ma = ma.min(CS35L41_BOOST_PEAK_MA);
        self.boost_peak_ma
    }

    /// Applied boost peak, mA.
    pub const fn boost_peak_ma(&self) -> u32 {
        self.boost_peak_ma
    }

    /// Protection trip (over-current / thermal / excursion
    /// fault from wiring): mute, latch, and xrun every
    /// running playback stream. Capture is unaffected.
    pub fn protection_trip(&mut self) {
        self.protection_tripped = true;
        self.fault_present = true;
        self.volume_permille = 0;
        for s in &mut self.streams {
            if s.link == DaiLink::SpeakerPlayback && s.state == StreamState::Running {
                s.state = StreamState::Xrun;
                s.xruns += 1;
            }
        }
    }

    /// Wiring reports the fault condition itself cleared.
    /// The latch stays until [`Self::rearm_protection`].
    pub fn clear_fault(&mut self) {
        self.fault_present = false;
    }

    /// Re-arm after a trip. Refused while the fault is
    /// still present; volume stays at zero until the caller
    /// raises it again under the restored ceiling.
    pub fn rearm_protection(&mut self) -> Result<(), MachineError> {
        if self.fault_present {
            return Err(MachineError::ProtectionTripped);
        }
        self.protection_tripped = false;
        Ok(())
    }

    /// Register access seam. Refused until wiring attests
    /// both an Exynos SPI controller and a sourced CS35L41
    /// register map; this model invents neither.
    pub fn register_access(
        &self,
        exynos_spi_present: bool,
        register_map_sourced: bool,
    ) -> Result<(), MachineError> {
        if exynos_spi_present && register_map_sourced {
            Ok(())
        } else {
            Err(MachineError::RegisterMapUnsourced)
        }
    }

    /// Open a stream on a DAI link. The AoC must be running;
    /// the stream is stamped with its generation so a reset
    /// invalidates it. Hotword refuses always; USB/BT links
    /// refuse as named remainders.
    pub fn open(&mut self, aoc: &Aoc, link: DaiLink) -> Result<u64, MachineError> {
        match link {
            DaiLink::Hotword => return Err(MachineError::HotwordRefused),
            DaiLink::UsbAudio | DaiLink::BluetoothAudio => {
                return Err(MachineError::LinkUnsupported)
            }
            DaiLink::SpeakerPlayback | DaiLink::MicCapture => {}
        }
        if aoc.state() != AocState::Running {
            return Err(MachineError::AocNotRunning);
        }
        let id = self.next_id;
        self.next_id += 1;
        self.streams.push(PcmStream {
            id,
            link,
            state: StreamState::Open,
            params: None,
            generation: aoc.generation(),
            frames_moved: 0,
            xruns: 0,
        });
        Ok(id)
    }

    fn stream_mut(&mut self, id: u64) -> Result<&mut PcmStream, MachineError> {
        self.streams
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or(MachineError::UnknownStream)
    }

    fn check_generation(&self, aoc: &Aoc, id: u64) -> Result<(), MachineError> {
        let s = self
            .streams
            .iter()
            .find(|s| s.id == id)
            .ok_or(MachineError::UnknownStream)?;
        if aoc.state() != AocState::Running {
            return Err(MachineError::AocNotRunning);
        }
        if s.generation != aoc.generation() {
            return Err(MachineError::StaleGeneration);
        }
        Ok(())
    }

    /// Negotiate hw_params. The format/rate/channel triple
    /// must be in the sourced set; period geometry must be
    /// non-zero. Anything else refuses whole.
    pub fn hw_params(&mut self, aoc: &Aoc, id: u64, params: HwParams) -> Result<(), MachineError> {
        self.check_generation(aoc, id)?;
        let sourced = self.sourced.iter().any(|s| {
            s.format == params.format && s.rate == params.rate && s.channels == params.channels
        });
        if !sourced || params.period_size == 0 || params.periods == 0 {
            return Err(MachineError::ParamsUnsourced);
        }
        let s = self.stream_mut(id)?;
        if !matches!(s.state, StreamState::Open | StreamState::Configured) {
            return Err(MachineError::BadState);
        }
        s.params = Some(params);
        s.state = StreamState::Configured;
        Ok(())
    }

    /// Prepare: from Configured, Stopped, or Xrun (the xrun
    /// recovery path). Wakes the amps from hibernate.
    pub fn prepare(&mut self, aoc: &Aoc, id: u64) -> Result<(), MachineError> {
        self.check_generation(aoc, id)?;
        let s = self.stream_mut(id)?;
        if !matches!(
            s.state,
            StreamState::Configured | StreamState::Stopped | StreamState::Xrun
        ) {
            return Err(MachineError::BadState);
        }
        s.frames_moved = 0;
        s.state = StreamState::Prepared;
        self.hibernating = false;
        Ok(())
    }

    /// Start a prepared stream. Playback refuses while
    /// protection is tripped (muted latch).
    pub fn start(&mut self, aoc: &Aoc, id: u64) -> Result<(), MachineError> {
        self.check_generation(aoc, id)?;
        let tripped = self.protection_tripped;
        let s = self.stream_mut(id)?;
        if s.state != StreamState::Prepared {
            return Err(MachineError::BadState);
        }
        if s.link == DaiLink::SpeakerPlayback && tripped {
            return Err(MachineError::ProtectionTripped);
        }
        s.state = StreamState::Running;
        Ok(())
    }

    /// Stop a running stream.
    pub fn stop(&mut self, id: u64) -> Result<(), MachineError> {
        let s = self.stream_mut(id)?;
        if s.state != StreamState::Running {
            return Err(MachineError::BadState);
        }
        s.state = StreamState::Stopped;
        Ok(())
    }

    /// Move frames on a running stream (pointer model).
    /// Returns total frames moved since prepare.
    pub fn move_frames(&mut self, aoc: &Aoc, id: u64, frames: u64) -> Result<u64, MachineError> {
        self.check_generation(aoc, id)?;
        let s = self.stream_mut(id)?;
        if s.state != StreamState::Running {
            return Err(MachineError::BadState);
        }
        s.frames_moved = s.frames_moved.saturating_add(frames);
        Ok(s.frames_moved)
    }

    /// Report an under/overrun: the stream stops moving
    /// until prepare runs again.
    pub fn xrun(&mut self, id: u64) -> Result<(), MachineError> {
        let s = self.stream_mut(id)?;
        if s.state != StreamState::Running {
            return Err(MachineError::BadState);
        }
        s.state = StreamState::Xrun;
        s.xruns += 1;
        Ok(())
    }

    /// Close a stream in any state.
    pub fn close(&mut self, id: u64) -> Result<(), MachineError> {
        let pos = self
            .streams
            .iter()
            .position(|s| s.id == id)
            .ok_or(MachineError::UnknownStream)?;
        self.streams.remove(pos);
        Ok(())
    }

    /// Hibernate the amps. Refused while any stream is
    /// prepared or running; prepare wakes them.
    pub fn hibernate(&mut self) -> Result<(), MachineError> {
        if self
            .streams
            .iter()
            .any(|s| matches!(s.state, StreamState::Prepared | StreamState::Running))
        {
            return Err(MachineError::Busy);
        }
        self.hibernating = true;
        Ok(())
    }
}

impl Default for AocMachine {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use alloc::vec;

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;
    use crate::aoc_panther::{
        admit, AocConfig, AocDmaBinding, AocDtNode, AocFirmware, AOC_ACPM_CHANNEL, AOC_BLK_BASE,
        AOC_BLK_SIZE, AOC_BLOCK_THRESHOLD, AOC_COMPATIBLE, AOC_MAX_PENDING_MSGS, AOC_REQ_BASE,
        AOC_RESERVED_BASE, AOC_RESERVED_SIZE, AOC_S2MPU_BASE, AOC_SSMT_BASE, AOC_SSMT_SIZE,
    };

    fn amp(cs: u8) -> Cs35l41DtNode<'static> {
        Cs35l41DtNode {
            compatible: CS35L41_COMPATIBLE,
            chip_select: cs,
            spi_hz: CS35L41_SPI_HZ,
            boost_peak_ma: CS35L41_BOOST_PEAK_MA,
            boost_ind_nh: CS35L41_BOOST_IND_NH,
            boost_cap_uf: CS35L41_BOOST_CAP_UF,
            hibernate_enable: true,
            right_channel_amp: cs == 1,
            supplies_bound: true,
            gpios_bound: true,
            spi_feedback_delay: 1,
            spi_chip_select_mode: 1,
        }
    }

    fn running_aoc() -> Aoc {
        let node = AocDtNode {
            compatible: AOC_COMPATIBLE,
            blk: (AOC_BLK_BASE, AOC_BLK_SIZE),
            req_base: AOC_REQ_BASE,
            s2mpu_base: AOC_S2MPU_BASE,
            ssmt: (AOC_SSMT_BASE, AOC_SSMT_SIZE),
            reserved: (AOC_RESERVED_BASE, AOC_RESERVED_SIZE),
            reserved_no_map: true,
            mailbox_names: &["aoc2ap", "aoc_f1_ap"],
            acpm_channel: AOC_ACPM_CHANNEL,
            gsa_enabled: true,
            chre_supported: true,
            hotword_supported: true,
            max_pending_msgs: AOC_MAX_PENDING_MSGS,
            block_threshold: AOC_BLOCK_THRESHOLD,
            iommu_group: Some("samsung,iommu-group"),
            has_watchdog_irq: true,
        };
        let config: AocConfig = admit(&node).expect("admit");
        let mut aoc = Aoc::new(config);
        let fw = AocFirmware {
            size: 1024,
            expected_digest: [7; 32],
            actual_digest: [7; 32],
        };
        aoc.verify_firmware(Some(&fw), AocDmaBinding::SysMmuGroup)
            .expect("fw");
        aoc.complete_gsa_handshake(true).expect("gsa");
        aoc
    }

    fn machine() -> AocMachine {
        AocMachine::new(vec![
            SourcedParams {
                format: SampleFormat::S16LE,
                rate: SampleRate::R48000,
                channels: ChannelCount::Stereo,
            },
            SourcedParams {
                format: SampleFormat::S16LE,
                rate: SampleRate::R16000,
                channels: ChannelCount::Mono,
            },
        ])
    }

    fn playback_params() -> HwParams {
        HwParams {
            format: SampleFormat::S16LE,
            rate: SampleRate::R48000,
            channels: ChannelCount::Stereo,
            period_size: 480,
            periods: 4,
        }
    }

    fn smoke_amp_admission() -> TestResult {
        if admit_amps(&amp(0), &amp(1)).is_err() {
            return TestResult::Fail("panther amp pair refused");
        }
        let mut over = amp(0);
        over.boost_peak_ma = CS35L41_BOOST_PEAK_MA + 1;
        if admit_amps(&over, &amp(1)) != Err(Cs35l41AdmitError::BoostMismatch) {
            return TestResult::Fail("boost above DT ceiling admitted");
        }
        let mut wrong = amp(0);
        wrong.right_channel_amp = true;
        if admit_amps(&wrong, &amp(1)) != Err(Cs35l41AdmitError::ChannelMismatch) {
            return TestResult::Fail("right-channel on @0 admitted");
        }
        let mut slow = amp(1);
        slow.spi_hz = 1_000_000;
        if admit_amps(&amp(0), &slow) != Err(Cs35l41AdmitError::SpiMismatch) {
            return TestResult::Fail("wrong SPI clock admitted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/sound/aoc_machine", smoke_amp_admission);

    fn smoke_volume_ceiling() -> TestResult {
        let mut m = machine();
        // No calibration, no protection: derated, clamped.
        if m.set_volume(1_000) != DERATED_CEILING_PERMILLE {
            return TestResult::Fail("unprotected full scale applied");
        }
        // Calibration alone does not raise the ceiling.
        let cal = SpeakerCalibration {
            size: 64,
            expected_digest: [3; 32],
            actual_digest: [3; 32],
        };
        if !m.load_calibration(Some(&cal)) || m.set_volume(1_000) != DERATED_CEILING_PERMILLE {
            return TestResult::Fail("calibration without protection raised ceiling");
        }
        // Calibration + protection: full ceiling reachable.
        m.set_protection_active(true);
        if m.set_volume(1_000) != CALIBRATED_CEILING_PERMILLE {
            return TestResult::Fail("calibrated+protected ceiling not reachable");
        }
        // Disarming protection clamps back immediately.
        m.set_protection_active(false);
        if m.volume_permille() != DERATED_CEILING_PERMILLE {
            return TestResult::Fail("disarm left volume above derated ceiling");
        }
        // Digest-mismatched calibration: derated, disclosed.
        let bad = SpeakerCalibration {
            actual_digest: [9; 32],
            ..cal
        };
        m.set_protection_active(true);
        if m.load_calibration(Some(&bad)) || m.volume_ceiling_permille() != DERATED_CEILING_PERMILLE
        {
            return TestResult::Fail("mismatched calibration raised ceiling");
        }
        if m.set_boost_peak_ma(9_999) != CS35L41_BOOST_PEAK_MA {
            return TestResult::Fail("boost not clamped to DT");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/sound/aoc_machine", smoke_volume_ceiling);

    fn smoke_pcm_lifecycle() -> TestResult {
        let aoc = running_aoc();
        let mut m = machine();
        if m.open(&aoc, DaiLink::Hotword) != Err(MachineError::HotwordRefused) {
            return TestResult::Fail("hotword link admitted");
        }
        if m.open(&aoc, DaiLink::BluetoothAudio) != Err(MachineError::LinkUnsupported) {
            return TestResult::Fail("BT link not refused by name");
        }
        let id = match m.open(&aoc, DaiLink::SpeakerPlayback) {
            Ok(id) => id,
            Err(_) => return TestResult::Fail("playback open refused"),
        };
        let mut unsourced = playback_params();
        unsourced.rate = SampleRate::R192000;
        if m.hw_params(&aoc, id, unsourced) != Err(MachineError::ParamsUnsourced) {
            return TestResult::Fail("unsourced rate negotiated");
        }
        if m.hw_params(&aoc, id, playback_params()).is_err()
            || m.prepare(&aoc, id).is_err()
            || m.start(&aoc, id).is_err()
            || m.move_frames(&aoc, id, 960) != Ok(960)
        {
            return TestResult::Fail("playback lifecycle broken");
        }
        // Xrun stops movement until prepare.
        if m.xrun(id).is_err() || m.move_frames(&aoc, id, 1) != Err(MachineError::BadState) {
            return TestResult::Fail("xrun stream kept moving");
        }
        if m.prepare(&aoc, id).is_err() || m.start(&aoc, id).is_err() {
            return TestResult::Fail("xrun recovery broken");
        }
        // Capture rides the same machine.
        let mic = match m.open(&aoc, DaiLink::MicCapture) {
            Ok(id) => id,
            Err(_) => return TestResult::Fail("capture open refused"),
        };
        let mic_params = HwParams {
            format: SampleFormat::S16LE,
            rate: SampleRate::R16000,
            channels: ChannelCount::Mono,
            period_size: 160,
            periods: 4,
        };
        if m.hw_params(&aoc, mic, mic_params).is_err() {
            return TestResult::Fail("capture params refused");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/sound/aoc_machine", smoke_pcm_lifecycle);

    fn smoke_protection_trip_and_hibernate() -> TestResult {
        let aoc = running_aoc();
        let mut m = machine();
        m.set_protection_active(true);
        let id = m.open(&aoc, DaiLink::SpeakerPlayback).expect("open");
        m.hw_params(&aoc, id, playback_params()).expect("params");
        m.prepare(&aoc, id).expect("prepare");
        if m.hibernate() != Err(MachineError::Busy) {
            return TestResult::Fail("hibernate with prepared stream admitted");
        }
        m.start(&aoc, id).expect("start");
        m.set_volume(200);
        m.protection_trip();
        if m.volume_permille() != 0 || m.volume_ceiling_permille() != 0 {
            return TestResult::Fail("trip did not mute");
        }
        if m.rearm_protection() != Err(MachineError::ProtectionTripped) {
            return TestResult::Fail("rearm with fault present admitted");
        }
        m.clear_fault();
        if m.rearm_protection().is_err() || m.prepare(&aoc, id).is_err() {
            return TestResult::Fail("rearm/prepare after trip broken");
        }
        m.close(id).expect("close");
        if m.hibernate().is_err() || !m.hibernating() {
            return TestResult::Fail("hibernate with no streams refused");
        }
        if m.register_access(false, true) != Err(MachineError::RegisterMapUnsourced)
            || m.register_access(true, false) != Err(MachineError::RegisterMapUnsourced)
            || m.register_access(true, true).is_err()
        {
            return TestResult::Fail("register seam gate wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/sound/aoc_machine",
        smoke_protection_trip_and_hibernate
    );
}
