// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AoC boot/IPC model for panther (Pixel 7 D4, #5731 first slice).
//!
//! Evidence: panther MP dtbo + gs201 base DTB parse [image, via
//! #5731 design]: `google,aoc@19000000` with regs blk_aoc
//! `0x19000000+0x1000000`, aoc_req `0x181d0000`, aoc_s2mpu
//! `0x1a0b0000`, ssmt_aoc `0x1a060000+0x5000`; reserved
//! `aoc@94000000+0x3000000` no-map; mailboxes `aoc2ap` /
//! `aoc_f1_ap`; ACPM IPC channel 13; `gsa-enabled`,
//! `chre-supported`, `hotword-supported`;
//! `channel-max-pending-msgs=0x80`,
//! `block-channel-threshold=0x40`; SysMMU group
//! `samsung,iommu-group`; a watchdog IRQ.
//!
//! This is slice 1 of the design split on #5731 (AoC boot/IPC).
//! The ASoC machine/PCM slice and the CS35L41 codec/protection
//! slice are named remainders, as is Exynos SPI. Nothing here
//! invents the GSA/Trusty handshake or the AoC IPC message
//! formats: both are [unknown] from DT alone, so boot refuses
//! until wiring supplies sourced protocol evidence, and mailbox
//! payloads are opaque bounded messages, never decoded.
//!
//! Safety posture, per the design's non-negotiables:
//! - firmware is a per-device extracted blob (`aoc.bin` from the
//!   rootfs, never committed); absent, oversized, or
//!   digest-mismatched firmware means no boot attempt at all;
//! - DMA binds only through the SysMMU policy (#5680); a
//!   passthrough binding is refused, never a default;
//! - the reserved AoC region stays no-map: this model holds no
//!   AP mapping of AoC private memory;
//! - hotword is off (Daniel-call lean on #5731): a DT that
//!   advertises `hotword-supported` is admitted, but enabling
//!   hotword is refused in this slice, always.

use alloc::vec::Vec;

/// DT compatible of the panther AoC node [image].
pub const AOC_COMPATIBLE: &str = "google,aoc";
/// blk_aoc reg base [image].
pub const AOC_BLK_BASE: u64 = 0x1900_0000;
/// blk_aoc reg size [image].
pub const AOC_BLK_SIZE: u64 = 0x0100_0000;
/// aoc_req reg base [image].
pub const AOC_REQ_BASE: u64 = 0x181d_0000;
/// aoc_s2mpu reg base [image].
pub const AOC_S2MPU_BASE: u64 = 0x1a0b_0000;
/// ssmt_aoc reg base [image].
pub const AOC_SSMT_BASE: u64 = 0x1a06_0000;
/// ssmt_aoc reg size [image].
pub const AOC_SSMT_SIZE: u64 = 0x5000;
/// Reserved AoC memory base [image]; no-map, never AP-mapped.
pub const AOC_RESERVED_BASE: u64 = 0x9400_0000;
/// Reserved AoC memory size [image].
pub const AOC_RESERVED_SIZE: u64 = 0x0300_0000;
/// ACPM IPC channel for AoC [image].
pub const AOC_ACPM_CHANNEL: u32 = 13;
/// `channel-max-pending-msgs` [image].
pub const AOC_MAX_PENDING_MSGS: u32 = 0x80;
/// `block-channel-threshold` [image]: at or above this many
/// pending messages the channel applies backpressure.
pub const AOC_BLOCK_THRESHOLD: u32 = 0x40;

/// A DT node shape presented for admission. Mailbox and IRQ
/// presence is boolean/name data because phandles resolve
/// against the merged tree at wiring time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AocDtNode<'a> {
    /// Node compatible; must be [`AOC_COMPATIBLE`].
    pub compatible: &'a str,
    /// blk_aoc (base, size).
    pub blk: (u64, u64),
    /// aoc_req base.
    pub req_base: u64,
    /// aoc_s2mpu base.
    pub s2mpu_base: u64,
    /// ssmt_aoc (base, size).
    pub ssmt: (u64, u64),
    /// Reserved region (base, size).
    pub reserved: (u64, u64),
    /// Reserved region carries `no-map`.
    pub reserved_no_map: bool,
    /// Mailbox names, in DT order.
    pub mailbox_names: &'a [&'a str],
    /// ACPM IPC channel.
    pub acpm_channel: u32,
    /// `gsa-enabled` present.
    pub gsa_enabled: bool,
    /// `chre-supported` present.
    pub chre_supported: bool,
    /// `hotword-supported` present. Admitted, never enabled.
    pub hotword_supported: bool,
    /// `channel-max-pending-msgs`.
    pub max_pending_msgs: u32,
    /// `block-channel-threshold`.
    pub block_threshold: u32,
    /// SysMMU group compatible, if bound in DT.
    pub iommu_group: Option<&'a str>,
    /// Watchdog IRQ present.
    pub has_watchdog_irq: bool,
}

/// Why admission refused a node; every variant fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AocAdmitError {
    /// Compatible is not `google,aoc`.
    WrongCompatible,
    /// A reg window differs from the panther evidence.
    RegMismatch,
    /// Reserved region differs, or is not no-map.
    ReservedMismatch,
    /// Mailbox set is not exactly `aoc2ap` + `aoc_f1_ap`.
    MailboxMismatch,
    /// ACPM channel is not 13.
    AcpmChannelMismatch,
    /// `gsa-enabled` / `chre-supported` shape unexpected.
    FeatureMismatch,
    /// Pending-msg bounds differ from the DT evidence, or the
    /// block threshold is not below the maximum.
    ChannelBoundsMismatch,
    /// No SysMMU group binding; DMA would be unmediated.
    MissingIommuGroup,
    /// No watchdog IRQ; a hung AoC would be undetectable.
    MissingWatchdogIrq,
}

/// Admitted panther AoC configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AocConfig {
    /// Pending-message ceiling from DT.
    pub max_pending_msgs: u32,
    /// Backpressure threshold from DT.
    pub block_threshold: u32,
    /// DT advertises hotword. Recorded so the refusal to
    /// enable it is explicit, not an oversight.
    pub hotword_advertised: bool,
}

/// Admit a panther AoC DT node against the [image] evidence.
/// Unknown shapes refuse; nothing is defaulted.
pub fn admit(node: &AocDtNode<'_>) -> Result<AocConfig, AocAdmitError> {
    if node.compatible != AOC_COMPATIBLE {
        return Err(AocAdmitError::WrongCompatible);
    }
    if node.blk != (AOC_BLK_BASE, AOC_BLK_SIZE)
        || node.req_base != AOC_REQ_BASE
        || node.s2mpu_base != AOC_S2MPU_BASE
        || node.ssmt != (AOC_SSMT_BASE, AOC_SSMT_SIZE)
    {
        return Err(AocAdmitError::RegMismatch);
    }
    if node.reserved != (AOC_RESERVED_BASE, AOC_RESERVED_SIZE) || !node.reserved_no_map {
        return Err(AocAdmitError::ReservedMismatch);
    }
    if node.mailbox_names != ["aoc2ap", "aoc_f1_ap"] {
        return Err(AocAdmitError::MailboxMismatch);
    }
    if node.acpm_channel != AOC_ACPM_CHANNEL {
        return Err(AocAdmitError::AcpmChannelMismatch);
    }
    if !node.gsa_enabled || !node.chre_supported {
        return Err(AocAdmitError::FeatureMismatch);
    }
    if node.max_pending_msgs != AOC_MAX_PENDING_MSGS
        || node.block_threshold != AOC_BLOCK_THRESHOLD
        || node.block_threshold >= node.max_pending_msgs
    {
        return Err(AocAdmitError::ChannelBoundsMismatch);
    }
    if node.iommu_group != Some("samsung,iommu-group") {
        return Err(AocAdmitError::MissingIommuGroup);
    }
    if !node.has_watchdog_irq {
        return Err(AocAdmitError::MissingWatchdogIrq);
    }
    Ok(AocConfig {
        max_pending_msgs: node.max_pending_msgs,
        block_threshold: node.block_threshold,
        hotword_advertised: node.hotword_supported,
    })
}

/// How the AoC DMA binding was established. Passthrough exists
/// as a variant only so it can be refused by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AocDmaBinding {
    /// Bound through the SysMMU policy (#5680).
    SysMmuGroup,
    /// Unmediated DMA. Refused: never a default.
    Passthrough,
}

/// A firmware blob descriptor from the per-device extractor.
/// The blob itself never enters this model or the tree; the
/// extractor supplies size and digests, wiring supplies bytes
/// to hardware only after [`Aoc::verify_firmware`] passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AocFirmware {
    /// Blob size in bytes.
    pub size: u64,
    /// Digest recorded at extraction time.
    pub expected_digest: [u8; 32],
    /// Digest of the blob actually presented at boot.
    pub actual_digest: [u8; 32],
}

/// Boot/IPC state. `Running` is reachable only through the
/// evidence-gated GSA step; there is no path that skips it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AocState {
    /// Not booted; no firmware verified.
    Off,
    /// Firmware verified, GSA handshake not yet attempted.
    FirmwareVerified,
    /// GSA handshake complete on sourced evidence; IPC open.
    Running,
    /// Watchdog fired or IPC timed out; reset required before
    /// any further IPC. Pending messages are invalidated.
    ResetRequired,
}

/// Why a boot or IPC operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AocError {
    /// No firmware presented (extraction absent): no boot.
    FirmwareAbsent,
    /// Firmware empty or larger than the reserved region.
    FirmwareSize,
    /// Presented blob does not match the extracted digest.
    FirmwareDigestMismatch,
    /// DMA binding is passthrough; refused by policy.
    DmaPassthroughRefused,
    /// GSA handshake protocol not sourced yet; boot stops here
    /// rather than guessing a Trusty conversation.
    GsaProtocolUnsourced,
    /// Operation needs a different state than the current one.
    WrongState,
    /// Hotword enable requested. Off by policy in this slice.
    HotwordRefused,
    /// Channel at the block threshold: backpressure, retry
    /// after acknowledgements drain pending messages.
    ChannelBackpressure,
    /// Channel at the pending ceiling: message refused.
    ChannelSaturated,
    /// Acknowledgement for an unknown message id.
    UnknownMessage,
}

/// One pending opaque IPC message. Payloads are not decoded:
/// the wire format is [unknown] until sourced.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pending {
    id: u64,
    sent_ms: u64,
    payload_len: usize,
}

/// The AoC boot/IPC model: admission config plus state,
/// generation, and the bounded mailbox channel.
#[derive(Debug)]
pub struct Aoc {
    config: AocConfig,
    state: AocState,
    /// Bumped on every reset; messages and sensor streams
    /// stamped with an older generation are stale.
    generation: u64,
    pending: Vec<Pending>,
    next_id: u64,
    watchdog_events: u64,
}

impl Aoc {
    /// A powered-off AoC from an admitted config.
    pub fn new(config: AocConfig) -> Self {
        Self {
            config,
            state: AocState::Off,
            generation: 0,
            pending: Vec::new(),
            next_id: 1,
            watchdog_events: 0,
        }
    }

    /// Current state.
    pub const fn state(&self) -> AocState {
        self.state
    }

    /// Current generation (reset count).
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Pending IPC messages awaiting acknowledgement.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Watchdog IRQs observed since construction.
    pub const fn watchdog_events(&self) -> u64 {
        self.watchdog_events
    }

    /// Hotword is off by policy; enabling it is refused even
    /// when DT advertises support. Always-on mic is a Daniel
    /// call that has not been made (lean: off, #5731).
    pub fn set_hotword(&mut self, enable: bool) -> Result<(), AocError> {
        if enable {
            return Err(AocError::HotwordRefused);
        }
        Ok(())
    }

    /// Verify extracted firmware and the DMA binding. Any
    /// failure leaves the AoC `Off`: absent/corrupt firmware
    /// means no boot attempt, per the design exit criteria.
    pub fn verify_firmware(
        &mut self,
        firmware: Option<&AocFirmware>,
        dma: AocDmaBinding,
    ) -> Result<(), AocError> {
        if self.state != AocState::Off {
            return Err(AocError::WrongState);
        }
        if dma == AocDmaBinding::Passthrough {
            return Err(AocError::DmaPassthroughRefused);
        }
        let firmware = firmware.ok_or(AocError::FirmwareAbsent)?;
        if firmware.size == 0 || firmware.size > AOC_RESERVED_SIZE {
            return Err(AocError::FirmwareSize);
        }
        if firmware.expected_digest != firmware.actual_digest {
            return Err(AocError::FirmwareDigestMismatch);
        }
        self.state = AocState::FirmwareVerified;
        Ok(())
    }

    /// Attempt the GSA/Trusty handshake. `protocol_sourced` is
    /// wiring's attestation that the handshake is implemented
    /// from sourced evidence; until then boot stops at
    /// `FirmwareVerified` and IPC stays closed. This model
    /// does not invent the conversation.
    pub fn complete_gsa_handshake(&mut self, protocol_sourced: bool) -> Result<(), AocError> {
        if self.state != AocState::FirmwareVerified {
            return Err(AocError::WrongState);
        }
        if !protocol_sourced {
            return Err(AocError::GsaProtocolUnsourced);
        }
        self.state = AocState::Running;
        Ok(())
    }

    /// Queue one opaque IPC message. Backpressure at the DT
    /// block threshold, refusal at the pending ceiling; the
    /// returned id is what [`Self::acknowledge`] drains.
    pub fn send(&mut self, payload_len: usize, now_ms: u64) -> Result<u64, AocError> {
        if self.state != AocState::Running {
            return Err(AocError::WrongState);
        }
        let pending = self.pending.len() as u32;
        if pending >= self.config.max_pending_msgs {
            return Err(AocError::ChannelSaturated);
        }
        if pending >= self.config.block_threshold {
            return Err(AocError::ChannelBackpressure);
        }
        let id = self.next_id;
        self.next_id += 1;
        self.pending.push(Pending {
            id,
            sent_ms: now_ms,
            payload_len,
        });
        Ok(id)
    }

    /// Acknowledge one pending message, draining backpressure.
    pub fn acknowledge(&mut self, id: u64) -> Result<usize, AocError> {
        let pos = self
            .pending
            .iter()
            .position(|p| p.id == id)
            .ok_or(AocError::UnknownMessage)?;
        Ok(self.pending.remove(pos).payload_len)
    }

    /// Advance time: a message pending longer than
    /// `timeout_ms` means the AoC is wedged; the channel
    /// enters `ResetRequired` instead of serving stale IPC.
    /// Returns true if this tick tripped the timeout.
    pub fn tick(&mut self, now_ms: u64, timeout_ms: u64) -> bool {
        if self.state != AocState::Running {
            return false;
        }
        let wedged = self
            .pending
            .iter()
            .any(|p| now_ms.saturating_sub(p.sent_ms) > timeout_ms);
        if wedged {
            self.enter_reset_required();
        }
        wedged
    }

    /// Watchdog IRQ: count it and require reset recovery.
    pub fn on_watchdog_irq(&mut self) {
        self.watchdog_events += 1;
        if self.state == AocState::Running {
            self.enter_reset_required();
        }
    }

    fn enter_reset_required(&mut self) {
        self.state = AocState::ResetRequired;
        self.pending.clear();
    }

    /// Reset recovery: back to `Off`, generation bumped so
    /// every pre-reset message/stream stamp is stale. Firmware
    /// must be re-verified before the next boot.
    pub fn reset(&mut self) -> Result<(), AocError> {
        if self.state != AocState::ResetRequired {
            return Err(AocError::WrongState);
        }
        self.state = AocState::Off;
        self.generation += 1;
        self.pending.clear();
        Ok(())
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn panther_node() -> AocDtNode<'static> {
        AocDtNode {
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
        }
    }

    fn firmware() -> AocFirmware {
        AocFirmware {
            size: 1024 * 1024,
            expected_digest: [7; 32],
            actual_digest: [7; 32],
        }
    }

    fn running() -> Option<Aoc> {
        let cfg = admit(&panther_node()).ok()?;
        let mut aoc = Aoc::new(cfg);
        aoc.verify_firmware(Some(&firmware()), AocDmaBinding::SysMmuGroup)
            .ok()?;
        aoc.complete_gsa_handshake(true).ok()?;
        Some(aoc)
    }

    fn smoke_aoc_admission() -> TestResult {
        if admit(&panther_node()).is_err() {
            return TestResult::Fail("panther node refused");
        }
        let mut n = panther_node();
        n.reserved_no_map = false;
        if admit(&n) != Err(AocAdmitError::ReservedMismatch) {
            return TestResult::Fail("mappable reserved region admitted");
        }
        let mut n = panther_node();
        n.mailbox_names = &["aoc2ap"];
        if admit(&n) != Err(AocAdmitError::MailboxMismatch) {
            return TestResult::Fail("missing mailbox admitted");
        }
        let mut n = panther_node();
        n.iommu_group = None;
        if admit(&n) != Err(AocAdmitError::MissingIommuGroup) {
            return TestResult::Fail("unmediated DMA admitted");
        }
        let mut n = panther_node();
        n.block_threshold = n.max_pending_msgs;
        if admit(&n) != Err(AocAdmitError::ChannelBoundsMismatch) {
            return TestResult::Fail("degenerate channel bounds admitted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/sound/aoc_panther", smoke_aoc_admission);

    fn smoke_aoc_firmware_gate() -> TestResult {
        let cfg = match admit(&panther_node()) {
            Ok(c) => c,
            Err(_) => return TestResult::Fail("admit"),
        };
        let mut aoc = Aoc::new(cfg);
        if aoc.verify_firmware(None, AocDmaBinding::SysMmuGroup) != Err(AocError::FirmwareAbsent)
            || aoc.state() != AocState::Off
        {
            return TestResult::Fail("absent firmware booted");
        }
        let mut bad = firmware();
        bad.actual_digest = [9; 32];
        if aoc.verify_firmware(Some(&bad), AocDmaBinding::SysMmuGroup)
            != Err(AocError::FirmwareDigestMismatch)
            || aoc.state() != AocState::Off
        {
            return TestResult::Fail("corrupt firmware booted");
        }
        if aoc.verify_firmware(Some(&firmware()), AocDmaBinding::Passthrough)
            != Err(AocError::DmaPassthroughRefused)
        {
            return TestResult::Fail("passthrough DMA admitted");
        }
        if aoc
            .verify_firmware(Some(&firmware()), AocDmaBinding::SysMmuGroup)
            .is_err()
        {
            return TestResult::Fail("good firmware refused");
        }
        if aoc.complete_gsa_handshake(false) != Err(AocError::GsaProtocolUnsourced)
            || aoc.state() != AocState::FirmwareVerified
            || aoc.send(4, 0) != Err(AocError::WrongState)
        {
            return TestResult::Fail("unsourced GSA opened IPC");
        }
        if aoc.set_hotword(true) != Err(AocError::HotwordRefused) {
            return TestResult::Fail("hotword enabled");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/sound/aoc_panther", smoke_aoc_firmware_gate);

    fn smoke_aoc_channel_backpressure() -> TestResult {
        let mut aoc = match running() {
            Some(a) => a,
            None => return TestResult::Fail("running"),
        };
        let mut first = 0;
        for i in 0..AOC_BLOCK_THRESHOLD {
            match aoc.send(8, 100) {
                Ok(id) => {
                    if i == 0 {
                        first = id;
                    }
                }
                Err(_) => return TestResult::Fail("send below threshold refused"),
            }
        }
        if aoc.send(8, 100) != Err(AocError::ChannelBackpressure) {
            return TestResult::Fail("no backpressure at threshold");
        }
        if aoc.acknowledge(first).is_err() || aoc.send(8, 100).is_err() {
            return TestResult::Fail("ack did not drain backpressure");
        }
        if aoc.acknowledge(first) != Err(AocError::UnknownMessage) {
            return TestResult::Fail("double ack admitted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/sound/aoc_panther", smoke_aoc_channel_backpressure);

    fn smoke_aoc_timeout_reset_recovery() -> TestResult {
        let mut aoc = match running() {
            Some(a) => a,
            None => return TestResult::Fail("running"),
        };
        if aoc.send(8, 1_000).is_err() {
            return TestResult::Fail("send");
        }
        if aoc.tick(1_500, 1_000) {
            return TestResult::Fail("early timeout");
        }
        if !aoc.tick(2_001, 1_000) || aoc.state() != AocState::ResetRequired {
            return TestResult::Fail("wedged IPC not detected");
        }
        if aoc.pending_len() != 0 || aoc.send(8, 2_002) != Err(AocError::WrongState) {
            return TestResult::Fail("stale IPC served after wedge");
        }
        let gen = aoc.generation();
        if aoc.reset().is_err() || aoc.state() != AocState::Off || aoc.generation() != gen + 1 {
            return TestResult::Fail("reset recovery");
        }
        aoc.on_watchdog_irq();
        if aoc.watchdog_events() != 1 {
            return TestResult::Fail("watchdog not counted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/sound/aoc_panther",
        smoke_aoc_timeout_reset_recovery
    );
}
