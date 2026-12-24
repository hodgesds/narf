// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! kvmclock + steal-time production and TSC offset/scaling.
//!
//! Guest half already exists: `memory/src/kvm_pv.rs` consumes
//! steal time (version protocol, `preempted` byte CAS for
//! PV_TLB_FLUSH) when NARF runs under KVM. This module is the
//! host half of the same protocols, so a Linux guest — or NARF
//! in NARF — sees the pages it expects:
//!
//! - `pvclock_vcpu_time_info` (32 bytes, packed; Linux
//!   `arch/x86/include/asm/pvclock-abi.h`), registered by the
//!   guest via `MSR_KVM_SYSTEM_TIME_NEW` (legacy
//!   `MSR_KVM_SYSTEM_TIME` likewise), updated under the version
//!   seqlock protocol: version odd while writing, even when
//!   stable, guest retries on odd/changed.
//! - `pvclock_wall_clock` (12 bytes) via `MSR_KVM_WALL_CLOCK_NEW`.
//! - `struct kvm_steal_time` (64 bytes, `asm/kvm_para.h`) via
//!   `MSR_KVM_STEAL_TIME`: host accumulates descheduled time in
//!   `steal`, sets `KVM_VCPU_PREEMPTED` while the vCPU is out,
//!   and honours the guest's `KVM_VCPU_FLUSH_TLB` CAS by
//!   reporting it on the next schedule-in so the backend flushes
//!   the guest TLB before entry.
//!
//! The pages themselves live in guest memory (memslots); this
//! module produces the byte images and the update protocol. The
//! backend copies them to the registered GPA on entry/exit and
//! on clock updates. Nothing here reads a hardware clock: the
//! caller supplies host TSC and system time, which keeps the
//! maths fixture-testable.

use crate::abi::{get_u32, get_u64, put_u32, put_u64};

/// `PVCLOCK_TSC_STABLE_BIT`: guest may use the TSC as a stable
/// clocksource (no migration to a different TSC frequency).
pub const PVCLOCK_TSC_STABLE_BIT: u8 = 1 << 0;
/// `PVCLOCK_GUEST_STOPPED`: guest was stopped (suspend); time
/// may have jumped.
pub const PVCLOCK_GUEST_STOPPED: u8 = 1 << 1;

/// `kvm_steal_time.preempted` bits (asm/kvm_para.h), matching
/// the guest-side constants in `memory/src/kvm_pv.rs`.
pub const KVM_VCPU_PREEMPTED: u8 = 1 << 0;
pub const KVM_VCPU_FLUSH_TLB: u8 = 1 << 1;

/// `struct pvclock_vcpu_time_info` image (32 bytes, packed).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct PvclockVcpuTimeInfo {
    pub version: u32,
    pub pad0: u32,
    pub tsc_timestamp: u64,
    pub system_time: u64,
    pub tsc_to_system_mul: u32,
    pub tsc_shift: i8,
    pub flags: u8,
    pub pad: [u8; 2],
}

impl PvclockVcpuTimeInfo {
    pub const SIZE: usize = 32;

    pub fn write_to(&self, buf: &mut [u8]) {
        put_u32(buf, 0, self.version);
        put_u32(buf, 4, self.pad0);
        put_u64(buf, 8, self.tsc_timestamp);
        put_u64(buf, 16, self.system_time);
        put_u32(buf, 24, self.tsc_to_system_mul);
        buf[28] = self.tsc_shift as u8;
        buf[29] = self.flags;
        buf[30] = self.pad[0];
        buf[31] = self.pad[1];
    }

    pub fn read_from(buf: &[u8]) -> Self {
        Self {
            version: get_u32(buf, 0),
            pad0: get_u32(buf, 4),
            tsc_timestamp: get_u64(buf, 8),
            system_time: get_u64(buf, 16),
            tsc_to_system_mul: get_u32(buf, 24),
            tsc_shift: buf[28] as i8,
            flags: buf[29],
            pad: [buf[30], buf[31]],
        }
    }

    /// Guest-side read, mirroring the Linux pvclock protocol:
    /// system time at `tsc`, or `None` if the page was mid-update
    /// (odd version) — the guest retries in that case.
    pub fn system_time_at(&self, tsc: u64) -> Option<u64> {
        if self.version & 1 != 0 {
            return None;
        }
        let delta = tsc.wrapping_sub(self.tsc_timestamp);
        let shifted = if self.tsc_shift >= 0 {
            delta << self.tsc_shift
        } else {
            delta >> (-self.tsc_shift)
        };
        let ns = ((shifted as u128 * self.tsc_to_system_mul as u128) >> 32) as u64;
        Some(self.system_time.wrapping_add(ns))
    }
}

/// `struct pvclock_wall_clock` image (12 bytes, packed).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct PvclockWallClock {
    pub version: u32,
    pub sec: u32,
    pub nsec: u32,
}

impl PvclockWallClock {
    pub const SIZE: usize = 12;

    pub fn write_to(&self, buf: &mut [u8]) {
        put_u32(buf, 0, self.version);
        put_u32(buf, 4, self.sec);
        put_u32(buf, 8, self.nsec);
    }
}

/// TSC frequency conversion for the pvclock page and for the
/// backend's TSC scaling (VMCS TSC multiplier / AMD TSC ratio).
///
/// `tsc_to_system_mul`/`tsc_shift` follow the pvclock
/// convention: `ns = ((tsc_delta shifted) * mul) >> 32`, with
/// the shift chosen so `mul` keeps full 32-bit precision.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TscScaling {
    pub tsc_to_system_mul: u32,
    pub tsc_shift: i8,
}

impl TscScaling {
    /// Scaling for a host TSC running at `tsc_khz`.
    /// Returns `None` for a zero/absurd frequency rather than
    /// producing a page that makes guest time run backwards.
    pub fn from_tsc_khz(tsc_khz: u32) -> Option<Self> {
        if tsc_khz == 0 {
            return None;
        }
        // ns per tick = 1e6 / tsc_khz. We want
        // (delta << shift) * mul >> 32 == delta * 1e6 / tsc_khz.
        // mul is rounded up so exact tick counts (3 ticks at
        // 3 GHz = 1 ns) do not floor to one less, and it is
        // normalised into [2^30, 2^32): normalising further up
        // would force the delta shift negative and lose low
        // bits on small deltas for fast TSCs.
        let mut shift: i32 = 0;
        let mut mul: u128 = (1_000_000u128 << 32).div_ceil(tsc_khz as u128);
        while mul >= (1u128 << 32) {
            mul = (mul + 1) >> 1;
            shift += 1;
        }
        while mul < (1u128 << 30) {
            mul <<= 1;
            shift -= 1;
        }
        if !(-32..32).contains(&shift) {
            return None;
        }
        Some(Self {
            tsc_to_system_mul: mul as u32,
            // pvclock applies the shift to the delta before the
            // multiply; normalising mul up by 2^k is compensated
            // by shifting the delta down by k, which is exactly
            // the `shift` accumulated above.
            tsc_shift: shift as i8,
        })
    }

    pub fn delta_ns(&self, tsc_delta: u64) -> u64 {
        let shifted = if self.tsc_shift >= 0 {
            tsc_delta << self.tsc_shift
        } else {
            tsc_delta >> (-self.tsc_shift)
        };
        ((shifted as u128 * self.tsc_to_system_mul as u128) >> 32) as u64
    }
}

/// Per-vCPU TSC state the backend programs into VMCS/VMCB:
/// guest TSC = scaled host TSC + offset. `KVM_SET_TSC_KHZ`
/// sets the guest frequency; the offset is chosen so the guest
/// TSC does not jump when the frequency changes.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TscState {
    /// Guest TSC frequency set by the VMM; 0 = host frequency.
    pub guest_tsc_khz: u32,
    /// Offset added after scaling (VMCS TSC offset / VMCB
    /// tsc_offset).
    pub offset: i64,
}

impl TscState {
    pub fn set_guest_khz(&mut self, khz: u32, host_tsc: u64, guest_tsc_now: u64) {
        // Rebase the offset so guest time is continuous across
        // the frequency change. Scaling itself is the backend's
        // multiplier; at this layer we record the request and
        // the continuity offset in guest ticks.
        self.offset = guest_tsc_now as i64 - host_tsc as i64;
        self.guest_tsc_khz = khz;
    }
}

/// Evidence that the host TSC is stable enough to promise a
/// guest (`KVM_FEATURE_CLOCKSOURCE_STABLE_BIT` /
/// `PVCLOCK_TSC_STABLE_BIT`, #4171 item 3): a platform check
/// sampled TSCs across CPUs and found them monotonic within a
/// bounded skew at a known frequency. The record is the gate:
/// without one, a VMM setting `KVM_CLOCK_TSC_STABLE` is an
/// assertion this kernel has not verified, and the guest must
/// not be told to trust cross-vCPU TSC reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StableTscEvidence {
    /// CPUs the check sampled (must cover more than one: a
    /// single CPU is trivially monotonic with itself).
    pub cpus_sampled: u32,
    /// Samples taken per CPU.
    pub samples_per_cpu: u32,
    /// Worst cross-CPU skew observed, in TSC ticks.
    pub max_skew_ticks: u64,
    /// Platform TSC frequency the check ran at (kHz); zero
    /// means unknown, and unknown frequency is not evidence.
    pub host_tsc_khz: u32,
    /// True when any sample pair went backwards across CPUs.
    /// One backwards step voids the whole record.
    pub saw_backwards: bool,
}

/// Skew ceiling for a stable claim: 1ms of TSC ticks at the
/// recorded frequency. Linux's stable-TSC promise is that
/// cross-CPU reads do not go backwards by more than the
/// pvclock update granularity; a millisecond is the bound a
/// guest clocksource can absorb without a visible step.
pub const STABLE_SKEW_CEILING_NS: u64 = 1_000_000;

impl StableTscEvidence {
    /// Whether this record supports a stable claim: at least
    /// two CPUs, at least two samples each (one sample cannot
    /// show monotonicity), known frequency, nothing backwards,
    /// and skew within [`STABLE_SKEW_CEILING_NS`].
    pub const fn supports_claim(&self) -> bool {
        if self.cpus_sampled < 2
            || self.samples_per_cpu < 2
            || self.host_tsc_khz == 0
            || self.saw_backwards
        {
            return false;
        }
        // skew_ticks / khz = skew in ms; compare in ns without
        // floating point: ticks * 1e6 / khz <= ceiling_ns.
        let skew_ns = (self.max_skew_ticks as u128 * 1_000_000) / self.host_tsc_khz as u128;
        skew_ns <= STABLE_SKEW_CEILING_NS as u128
    }
}

/// Per-VM kvmclock state: the offset `KVM_SET_CLOCK` installs
/// and the version counter every pvclock page shares.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct VmClock {
    /// Guest system time (ns) at the anchor instant
    /// (`host_ns_at_set` / `host_tsc_at_set`).
    pub clock_ns: u64,
    pub host_tsc_at_set: u64,
    /// Host monotonic time (ns) at which `clock_ns` was
    /// valid, so `KVM_GET_CLOCK` ticks with the host clock
    /// between SETs. `None` until the bridge anchors the VM
    /// at creation or a clock ioctl supplies a time; reads
    /// before that return the stored value, never a
    /// fabricated epoch.
    pub host_ns_at_set: Option<u64>,
    /// Realtime (ns since epoch) at the SET instant, when
    /// the VMM supplied `KVM_CLOCK_REALTIME`. The wall-clock
    /// page is the epoch at `system_time == 0`, i.e. this
    /// minus `clock_ns`; without it the wall page is zero
    /// (epoch at VM-clock zero, ticking but unset).
    pub realtime_ns_at_set: Option<u64>,
    /// Whether `host_tsc_at_set` came from a SET carrying
    /// `KVM_CLOCK_HOST_TSC`. A bare zero anchor is ambiguous
    /// (never supplied vs. supplied as 0), and
    /// `KVM_GET_CLOCK` must only claim the host-TSC field
    /// when the VMM actually anchored it.
    pub host_tsc_valid: bool,
    pub version: u32,
    /// VMM asserted `KVM_CLOCK_TSC_STABLE` on the last SET.
    /// An assertion, not evidence: the guest-facing stable
    /// promises (pvclock flag, CPUID stable bit) additionally
    /// require [`StableTscEvidence`] — see
    /// [`VmClock::stable_claimable`].
    pub tsc_stable: bool,
    /// Recorded cross-vCPU TSC monotonicity evidence, when a
    /// platform check has actually run one. `None` is the
    /// honest default and keeps every stable claim masked.
    pub stable_evidence: Option<StableTscEvidence>,
    /// A vCPU was stopped (`KVM_MP_STATE_STOPPED`, suspend)
    /// and resumed since the last `KVM_SET_CLOCK`. While set,
    /// pvclock pages carry `PVCLOCK_GUEST_STOPPED` so the
    /// guest knows wall/system time may have jumped and
    /// re-syncs instead of trusting the pre-stop epoch. The
    /// VMM re-anchors with `KVM_SET_CLOCK` on resume (QEMU
    /// does), which clears it — a fresh epoch needs no
    /// stopped warning.
    pub guest_stopped: bool,
}

impl VmClock {
    pub fn set_clock(&mut self, clock_ns: u64, host_tsc: u64) {
        self.set_clock_at(clock_ns, host_tsc, None);
    }

    /// `KVM_SET_CLOCK` with the host monotonic instant the
    /// dispatch ran at: `clock_ns` is the guest time at
    /// `now_ns`, and later reads advance from there.
    pub fn set_clock_at(&mut self, clock_ns: u64, host_tsc: u64, now_ns: Option<u64>) {
        self.clock_ns = clock_ns;
        self.host_tsc_at_set = host_tsc;
        self.host_ns_at_set = now_ns;
        // A new guest epoch invalidates any realtime anchor
        // from the previous one; the caller re-supplies it
        // via `set_realtime` when the SET carried one.
        self.realtime_ns_at_set = None;
        // Likewise the host-TSC anchor: a SET without
        // KVM_CLOCK_HOST_TSC passes 0 here and must not leave
        // a stale claim behind; the caller re-marks validity
        // when the flag was present.
        self.host_tsc_valid = false;
        // A SET is a fresh epoch (the resume re-anchor):
        // the stopped warning has done its job.
        self.guest_stopped = false;
        // Bump by 2: version stays even in the stored image;
        // the odd intermediate is produced during page writes.
        self.version = self.version.wrapping_add(2);
    }

    /// Mark that a vCPU resumed from `KVM_MP_STATE_STOPPED`:
    /// subsequent pvclock production carries
    /// `PVCLOCK_GUEST_STOPPED` until the next SET_CLOCK.
    pub fn mark_guest_stopped(&mut self) {
        self.guest_stopped = true;
        // Move the version so a guest bracketing the resume
        // update cannot accept a torn pre/post-stop page.
        self.bump_version();
    }

    /// Record platform TSC-stability evidence. Recording a
    /// record that does not support a claim is allowed (it is
    /// still the audit trail); it just never unmasks one.
    pub fn record_stable_evidence(&mut self, evidence: StableTscEvidence) {
        self.stable_evidence = Some(evidence);
    }

    /// Whether the guest may be promised a stable TSC: the
    /// VMM asserted it *and* recorded evidence supports it.
    /// Either alone is insufficient — assertion without
    /// evidence is unverified, evidence without assertion
    /// overrides a VMM that knows its TSC is unstable.
    pub fn stable_claimable(&self) -> bool {
        self.tsc_stable && self.stable_evidence.is_some_and(|e| e.supports_claim())
    }

    /// Record the realtime anchor of the last SET
    /// (`KVM_CLOCK_REALTIME`): realtime ns at the instant
    /// `clock_ns` was valid.
    pub fn set_realtime(&mut self, realtime_ns: u64) {
        self.realtime_ns_at_set = Some(realtime_ns);
    }

    /// Anchor a never-set clock at VM creation (guest time
    /// starts at `clock_ns`, normally 0, and ticks from
    /// `now_ns`), matching Linux where `KVM_GET_CLOCK`
    /// before any SET reports time since VM creation. A
    /// clock already anchored or set is left alone.
    pub fn anchor(&mut self, now_ns: u64) {
        if self.host_ns_at_set.is_none() {
            self.host_ns_at_set = Some(now_ns);
        }
    }

    /// Guest time (ns) at host monotonic `now_ns`. With no
    /// anchor there is no honest elapsed time, so the
    /// stored value is returned unchanged; the caller
    /// anchors on first observation (see `anchor`).
    pub fn clock_at_ns(&self, now_ns: u64) -> u64 {
        match self.host_ns_at_set {
            Some(anchor) => self.clock_ns.wrapping_add(now_ns.saturating_sub(anchor)),
            None => self.clock_ns,
        }
    }

    /// Realtime (ns since epoch) at host monotonic
    /// `now_ns`, for `KVM_GET_CLOCK`'s realtime field:
    /// the SET anchor advanced by the same elapsed time
    /// the guest clock advanced. `None` when the VMM
    /// never supplied `KVM_CLOCK_REALTIME` — the field
    /// and its flag then stay clear rather than reporting
    /// a fabricated epoch. `now_ns` 0 (no time supplied,
    /// fixtures) reads back the anchor itself.
    pub fn realtime_at_ns(&self, now_ns: u64) -> Option<u64> {
        let anchor_realtime = self.realtime_ns_at_set?;
        let elapsed = match (self.host_ns_at_set, now_ns) {
            (Some(anchor), now) if now != 0 => now.saturating_sub(anchor),
            _ => 0,
        };
        Some(anchor_realtime.wrapping_add(elapsed))
    }

    /// Host TSC at host monotonic `now_ns`, for
    /// `KVM_GET_CLOCK`'s host_tsc field: the SET anchor
    /// advanced at the platform TSC frequency. `None`
    /// unless the VMM anchored the TSC
    /// (`KVM_CLOCK_HOST_TSC`) *and* the platform supplied
    /// a frequency — without either, any value would be
    /// invented. `now_ns` 0 reads back the anchor itself.
    pub fn host_tsc_at_ns(&self, now_ns: u64, host_tsc_khz: u32) -> Option<u64> {
        if !self.host_tsc_valid || host_tsc_khz == 0 {
            return None;
        }
        let elapsed_ns = match (self.host_ns_at_set, now_ns) {
            (Some(anchor), now) if now != 0 => now.saturating_sub(anchor),
            _ => 0,
        };
        let elapsed_ticks = (u128::from(elapsed_ns) * u128::from(host_tsc_khz) / 1_000_000) as u64;
        Some(self.host_tsc_at_set.wrapping_add(elapsed_ticks))
    }

    pub fn clock_at(&self, host_tsc: u64, scaling: TscScaling) -> u64 {
        let delta = host_tsc.wrapping_sub(self.host_tsc_at_set);
        self.clock_ns.wrapping_add(scaling.delta_ns(delta))
    }

    /// Build the pvclock page image for one vCPU. The caller
    /// writes it to the registered GPA under the version
    /// protocol: first the same image with `version | 1`, a
    /// barrier, then this image. [`Self::page_images`] returns
    /// both so the ordering cannot be forgotten.
    pub fn page_image(
        &self,
        host_tsc: u64,
        guest_tsc: u64,
        scaling: TscScaling,
    ) -> PvclockVcpuTimeInfo {
        PvclockVcpuTimeInfo {
            version: self.version,
            pad0: 0,
            // The guest reads its own TSC (host + offset);
            // system_time is anchored on the host TSC.
            tsc_timestamp: guest_tsc,
            system_time: self.clock_at(host_tsc, scaling),
            tsc_to_system_mul: scaling.tsc_to_system_mul,
            tsc_shift: scaling.tsc_shift,
            // The pvclock stable bit is a guest-facing
            // promise, gated on evidence (#4171), not on the
            // VMM's assertion alone.
            flags: (if self.stable_claimable() {
                PVCLOCK_TSC_STABLE_BIT
            } else {
                0
            }) | (if self.guest_stopped {
                PVCLOCK_GUEST_STOPPED
            } else {
                0
            }),
            pad: [0; 2],
        }
    }

    pub fn page_images(
        &self,
        host_tsc: u64,
        guest_tsc: u64,
        scaling: TscScaling,
    ) -> (PvclockVcpuTimeInfo, PvclockVcpuTimeInfo) {
        let stable = self.page_image(host_tsc, guest_tsc, scaling);
        let mut updating = stable;
        updating.version |= 1;
        (updating, stable)
    }

    /// Advance the shared version counter for one page
    /// production. Every production must move the version:
    /// reusing it would let a guest snapshot bracket an
    /// update with equal even versions and accept torn
    /// fields. Stays even in the stable image.
    pub fn bump_version(&mut self) {
        self.version = self.version.wrapping_add(2);
    }

    /// Wall-clock page images (updating, stable): epoch at
    /// `system_time == 0` (see `realtime_ns_at_set`), under
    /// the same version protocol as the pvclock page.
    pub fn wall_clock_images(&self) -> (PvclockWallClock, PvclockWallClock) {
        let epoch0 = self
            .realtime_ns_at_set
            .map(|r| r.saturating_sub(self.clock_ns))
            .unwrap_or(0);
        let stable = PvclockWallClock {
            version: self.version,
            sec: (epoch0 / 1_000_000_000) as u32,
            nsec: (epoch0 % 1_000_000_000) as u32,
        };
        let mut updating = stable;
        updating.version |= 1;
        (updating, stable)
    }
}

/// Host-side steal-time accounting for one vCPU. The byte image
/// is `struct kvm_steal_time` (64 bytes); only the first 17
/// bytes are defined, the rest is padding the guest must not
/// interpret.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct StealTime {
    pub steal_ns: u64,
    pub version: u32,
    pub preempted: u8,
    /// Host timestamp (ns) when the vCPU was scheduled out.
    descheduled_at_ns: Option<u64>,
}

impl StealTime {
    pub const SIZE: usize = 64;

    /// vCPU scheduled out: mark preempted so guest shootdowns
    /// take the PV_TLB_FLUSH CAS path instead of IPI-ing a CPU
    /// that is not running.
    pub fn schedule_out(&mut self, now_ns: u64) {
        self.preempted |= KVM_VCPU_PREEMPTED;
        // Idempotent: a second schedule-out without an
        // intervening schedule-in (nested preemption
        // notification, residency re-checkout) must not move
        // the deschedule timestamp forward and lose the
        // stolen time already accrued (#4171).
        if self.descheduled_at_ns.is_none() {
            self.descheduled_at_ns = Some(now_ns);
            self.version = self.version.wrapping_add(2);
        }
    }

    /// vCPU scheduled back in. Returns `true` if the guest
    /// requested a TLB flush while it was out
    /// (`KVM_VCPU_FLUSH_TLB` set by the guest CAS, observed in
    /// `guest_preempted_byte` read back from guest memory) —
    /// the backend must flush the guest TLB before entry.
    pub fn schedule_in(&mut self, now_ns: u64, guest_preempted_byte: u8) -> bool {
        if let Some(out_at) = self.descheduled_at_ns.take() {
            self.steal_ns = self.steal_ns.wrapping_add(now_ns.saturating_sub(out_at));
        }
        let flush_requested = guest_preempted_byte & KVM_VCPU_FLUSH_TLB != 0;
        self.preempted = 0;
        self.version = self.version.wrapping_add(2);
        flush_requested
    }

    pub fn write_to(&self, buf: &mut [u8]) {
        put_u64(buf, 0, self.steal_ns);
        put_u32(buf, 8, self.version);
        put_u32(buf, 12, 0); // flags
        buf[16] = self.preempted;
        for b in &mut buf[17..Self::SIZE] {
            *b = 0;
        }
    }

    pub fn read_from(buf: &[u8]) -> Self {
        Self {
            steal_ns: get_u64(buf, 0),
            version: get_u32(buf, 8),
            preempted: buf[16],
            descheduled_at_ns: None,
        }
    }
}

const _: () = {
    assert!(core::mem::size_of::<PvclockVcpuTimeInfo>() == 32);
    assert!(core::mem::size_of::<PvclockWallClock>() == 12);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaling_3ghz_is_one_third_ns_per_tick() {
        // 3 GHz TSC: 3 ticks per ns.
        let s = TscScaling::from_tsc_khz(3_000_000).unwrap();
        assert_eq!(s.delta_ns(3_000_000), 1_000_000);
        assert_eq!(s.delta_ns(3), 1);
        assert_eq!(s.delta_ns(0), 0);
    }

    #[test]
    fn scaling_rejects_zero_frequency() {
        assert!(TscScaling::from_tsc_khz(0).is_none());
    }

    #[test]
    fn pvclock_page_round_trip_and_guest_read() {
        let scaling = TscScaling::from_tsc_khz(3_000_000).unwrap();
        let mut clock = VmClock::default();
        clock.set_clock(1_000_000_000, 3_000_000_000);
        let (updating, stable) = clock.page_images(3_000_000_000, 3_000_000_000, scaling);
        assert_eq!(updating.version & 1, 1);
        assert_eq!(stable.version & 1, 0);
        // Mid-update page: guest must retry, not read torn time.
        assert_eq!(updating.system_time_at(3_000_000_000), None);
        // 3M ticks later = 1ms later.
        assert_eq!(stable.system_time_at(3_003_000_000), Some(1_001_000_000));
        let mut buf = [0u8; PvclockVcpuTimeInfo::SIZE];
        stable.write_to(&mut buf);
        assert_eq!(PvclockVcpuTimeInfo::read_from(&buf), stable);
    }

    #[test]
    fn get_clock_ticks_from_anchor_and_set() {
        // Never anchored: stored value, no fabricated epoch.
        let mut clock = VmClock::default();
        assert_eq!(clock.clock_at_ns(9_000_000), 0);
        // Anchored at creation: ticks from the anchor.
        clock.anchor(1_000_000);
        assert_eq!(clock.clock_at_ns(1_000_000), 0);
        assert_eq!(clock.clock_at_ns(2_500_000), 1_500_000);
        // Re-anchoring does not move a live clock.
        clock.anchor(9_000_000);
        assert_eq!(clock.clock_at_ns(2_500_000), 1_500_000);
        // SET installs a new guest epoch at the dispatch
        // instant; reads advance from there, and a read
        // stamped before the anchor never runs backwards.
        clock.set_clock_at(5_000_000_000, 123, Some(10_000_000));
        assert_eq!(clock.clock_at_ns(10_000_000), 5_000_000_000);
        assert_eq!(clock.clock_at_ns(11_250_000), 5_001_250_000);
        assert_eq!(clock.clock_at_ns(9_000_000), 5_000_000_000);
        assert_eq!(clock.host_tsc_at_set, 123);
    }

    #[test]
    fn wall_clock_is_epoch_at_system_time_zero() {
        let mut clock = VmClock::default();
        // No realtime supplied: zero epoch, still versioned.
        let (updating, stable) = clock.wall_clock_images();
        assert_eq!((stable.sec, stable.nsec), (0, 0));
        assert_eq!(updating.version & 1, 1);
        // SET clock 2.5s with realtime 1_700_000_002.5s: the
        // wall page is the epoch 1_700_000_000.0, and the
        // guest adds system_time back to reach realtime.
        clock.set_clock_at(2_500_000_000, 0, Some(10_000_000));
        clock.set_realtime(1_700_000_002_500_000_000);
        let (_, stable) = clock.wall_clock_images();
        assert_eq!((stable.sec, stable.nsec), (1_700_000_000, 0));
        // A fresh SET without realtime clears the anchor.
        clock.set_clock_at(0, 0, Some(20_000_000));
        let (_, stable) = clock.wall_clock_images();
        assert_eq!((stable.sec, stable.nsec), (0, 0));
        // Production bumps the version by 2, staying even.
        let v = clock.version;
        clock.bump_version();
        assert_eq!(clock.version, v.wrapping_add(2));
        assert_eq!(clock.version & 1, 0);
    }

    #[test]
    fn get_clock_realtime_and_host_tsc_need_anchors() {
        let mut clock = VmClock::default();
        // Nothing supplied: neither field is claimable.
        assert_eq!(clock.realtime_at_ns(10_000_000), None);
        assert_eq!(clock.host_tsc_at_ns(10_000_000, 3_000_000), None);
        // SET at t=10ms with both anchors: guest 2.5s,
        // realtime epoch+2.5s, host TSC 9e9 at 3 GHz.
        clock.set_clock_at(2_500_000_000, 9_000_000_000, Some(10_000_000));
        clock.set_realtime(1_700_000_002_500_000_000);
        // Anchor alone is not validity: the flag must have
        // been present (host.rs marks it).
        assert_eq!(clock.host_tsc_at_ns(12_500_000, 3_000_000), None);
        clock.host_tsc_valid = true;
        // 2.5ms later both fields advance by 2.5ms
        // (7.5M ticks at 3 GHz); no-time reads the anchors.
        assert_eq!(
            clock.realtime_at_ns(12_500_000),
            Some(1_700_000_002_502_500_000)
        );
        assert_eq!(
            clock.host_tsc_at_ns(12_500_000, 3_000_000),
            Some(9_007_500_000)
        );
        assert_eq!(clock.realtime_at_ns(0), Some(1_700_000_002_500_000_000));
        assert_eq!(clock.host_tsc_at_ns(0, 3_000_000), Some(9_000_000_000));
        // Unknown platform frequency: host_tsc unclaimable
        // even with a valid anchor.
        assert_eq!(clock.host_tsc_at_ns(12_500_000, 0), None);
        // A fresh SET without the flags clears both claims.
        clock.set_clock_at(0, 0, Some(20_000_000));
        assert_eq!(clock.realtime_at_ns(21_000_000), None);
        assert_eq!(clock.host_tsc_at_ns(21_000_000, 3_000_000), None);
    }

    #[test]
    fn guest_stopped_flag_rides_pvclock_until_set_clock() {
        let scaling = TscScaling::from_tsc_khz(3_000_000).unwrap();
        let mut clock = VmClock::default();
        clock.set_clock(1_000_000, 3_000_000);
        clock.tsc_stable = true;
        // Assertion alone does not unmask the stable bit:
        // evidence is the gate (#4171).
        let img = clock.page_image(3_000_000, 3_000_000, scaling);
        assert_eq!(img.flags & PVCLOCK_TSC_STABLE_BIT, 0);
        clock.record_stable_evidence(StableTscEvidence {
            cpus_sampled: 4,
            samples_per_cpu: 16,
            max_skew_ticks: 3_000,
            host_tsc_khz: 3_000_000,
            saw_backwards: false,
        });
        let img = clock.page_image(3_000_000, 3_000_000, scaling);
        assert_eq!(img.flags, PVCLOCK_TSC_STABLE_BIT);
        // Resume from STOPPED: both bits, version moved.
        let v = clock.version;
        clock.mark_guest_stopped();
        assert_eq!(clock.version, v.wrapping_add(2));
        let img = clock.page_image(3_000_000, 3_000_000, scaling);
        assert_eq!(img.flags, PVCLOCK_TSC_STABLE_BIT | PVCLOCK_GUEST_STOPPED);
        // SET_CLOCK is a fresh epoch: warning clears.
        clock.set_clock(2_000_000, 6_000_000);
        let img = clock.page_image(6_000_000, 6_000_000, scaling);
        assert_eq!(img.flags & PVCLOCK_GUEST_STOPPED, 0);
    }

    #[test]
    fn stable_evidence_gate_refuses_weak_records() {
        let good = StableTscEvidence {
            cpus_sampled: 8,
            samples_per_cpu: 32,
            max_skew_ticks: 30_000,
            host_tsc_khz: 3_000_000,
            saw_backwards: false,
        };
        assert!(good.supports_claim());
        // One CPU, one sample, unknown frequency, a backwards
        // step, and skew over the 1ms ceiling each void it.
        assert!(!StableTscEvidence {
            cpus_sampled: 1,
            ..good
        }
        .supports_claim());
        assert!(!StableTscEvidence {
            samples_per_cpu: 1,
            ..good
        }
        .supports_claim());
        assert!(!StableTscEvidence {
            host_tsc_khz: 0,
            ..good
        }
        .supports_claim());
        assert!(!StableTscEvidence {
            saw_backwards: true,
            ..good
        }
        .supports_claim());
        assert!(!StableTscEvidence {
            max_skew_ticks: 30_000_000,
            ..good
        }
        .supports_claim());
        // Evidence without the VMM assertion claims nothing.
        let mut clock = VmClock::default();
        clock.record_stable_evidence(good);
        assert!(!clock.stable_claimable());
        clock.tsc_stable = true;
        assert!(clock.stable_claimable());
    }

    #[test]
    fn steal_time_accumulates_and_reports_flush_request() {
        let mut st = StealTime::default();
        st.schedule_out(1_000);
        assert_eq!(st.preempted & KVM_VCPU_PREEMPTED, KVM_VCPU_PREEMPTED);
        // Guest CAS-ed FLUSH_TLB into the byte while we were out.
        let flush = st.schedule_in(4_500, KVM_VCPU_PREEMPTED | KVM_VCPU_FLUSH_TLB);
        assert!(flush);
        assert_eq!(st.steal_ns, 3_500);
        assert_eq!(st.preempted, 0);
        // Second deschedule without a flush request.
        st.schedule_out(10_000);
        assert!(!st.schedule_in(11_000, KVM_VCPU_PREEMPTED));
        assert_eq!(st.steal_ns, 4_500);
        let mut buf = [0xffu8; StealTime::SIZE];
        st.write_to(&mut buf);
        assert_eq!(StealTime::read_from(&buf).steal_ns, 4_500);
        assert!(buf[17..].iter().all(|&b| b == 0));
    }

    #[test]
    fn tsc_frequency_change_keeps_guest_time_continuous() {
        let mut tsc = TscState::default();
        tsc.set_guest_khz(2_000_000, 9_000_000, 5_000_000);
        assert_eq!(tsc.guest_tsc_khz, 2_000_000);
        assert_eq!(tsc.offset, -4_000_000);
    }
}

/// KVM clock get/set decision (#4171 item 5; Linux `kvm_get_clock` /
/// `kvm_set_clock`, virt/kvm/kvm_main.c + x86.c): KVM_GET_CLOCK
/// reports guest clock, flags (TSC_STABLE, REALTIME, HOST_TSC), and
/// optionally realtime/host_tsc when the VMM asked. Claiming
/// REALTIME/HOST_TSC without supplying the values, or TSC_STABLE
/// without cross-vCPU monotonicity evidence, is the honesty gap
/// #4171 names.
pub const KVM_CLOCK_TSC_STABLE: u32 = 1 << 0;
pub const KVM_CLOCK_REALTIME: u32 = 1 << 1;
pub const KVM_CLOCK_HOST_TSC: u32 = 1 << 2;
pub const KVM_CLOCK_FLAGS_KNOWN: u32 =
    KVM_CLOCK_TSC_STABLE | KVM_CLOCK_REALTIME | KVM_CLOCK_HOST_TSC;

#[derive(Clone, Copy, Debug, Default)]
pub struct KvmClockFacts {
    /// Guest clock (ns since guest epoch).
    pub clock_ns: u64,
    /// Host realtime (ns) if the platform supplied it.
    pub realtime_ns: Option<u64>,
    /// Host TSC value paired with realtime.
    pub host_tsc: Option<u64>,
    /// Cross-vCPU monotonicity evidence for TSC_STABLE.
    pub tsc_stable_proven: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvmClockReport {
    pub clock_ns: u64,
    pub flags: u32,
    pub realtime_ns: u64,
    pub host_tsc: u64,
}

/// Build a KVM_GET_CLOCK report honouring the request flags: only
/// report REALTIME/HOST_TSC when both requested and available;
/// TSC_STABLE only with evidence.
pub fn kvm_get_clock_report(facts: KvmClockFacts, requested_flags: u32) -> KvmClockReport {
    let mut flags = 0u32;
    let mut realtime_ns = 0u64;
    let mut host_tsc = 0u64;
    if facts.tsc_stable_proven {
        flags |= KVM_CLOCK_TSC_STABLE;
    }
    if requested_flags & KVM_CLOCK_REALTIME != 0 {
        if let Some(realtime) = facts.realtime_ns {
            flags |= KVM_CLOCK_REALTIME;
            realtime_ns = realtime;
        }
    }
    if requested_flags & KVM_CLOCK_HOST_TSC != 0 {
        if let (Some(_), Some(tsc)) = (facts.realtime_ns, facts.host_tsc) {
            flags |= KVM_CLOCK_HOST_TSC;
            host_tsc = tsc;
        }
    }
    KvmClockReport {
        clock_ns: facts.clock_ns,
        flags,
        realtime_ns,
        host_tsc,
    }
}

/// KVM_SET_CLOCK admission: unknown flags refused, realtime requires
/// the REALTIME flag (a bare realtime value is ignored by Linux and
/// must not silently re-epoch the guest), and moving the guest clock
/// backwards is refused unless it is the initial set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvmSetClockVerdict {
    Admit,
    RefuseUnknownFlags(u32),
    RefuseBackwards,
    RefuseRealtimeWithoutFlag,
}

pub fn kvm_set_clock_verdict(
    current_clock_ns: u64,
    new_clock_ns: u64,
    flags: u32,
    realtime_supplied: bool,
    initial_set: bool,
) -> KvmSetClockVerdict {
    let unknown = flags & !KVM_CLOCK_FLAGS_KNOWN;
    if unknown != 0 {
        return KvmSetClockVerdict::RefuseUnknownFlags(unknown);
    }
    if realtime_supplied && flags & KVM_CLOCK_REALTIME == 0 {
        return KvmSetClockVerdict::RefuseRealtimeWithoutFlag;
    }
    if !initial_set && new_clock_ns < current_clock_ns {
        return KvmSetClockVerdict::RefuseBackwards;
    }
    KvmSetClockVerdict::Admit
}

/// pvclock stable-bit claim decision (#4171 item 3):
/// KVM_FEATURE_CLOCKSOURCE_STABLE_BIT may be claimed only when the
/// guest clock is TSC-stable *and* every vCPU's pvclock page is
/// produced from the same epoch. Otherwise the guest must keep
/// using the version-checked slow path.
pub const fn kvm_stable_bit_claimable(tsc_stable_proven: bool, single_epoch: bool) -> bool {
    tsc_stable_proven && single_epoch
}

/// Guest TSC frequency wiring (#4171 item 4): platform frequency if
/// supplied, else calibrated, else unknown (pvclock page not
/// produced). The source is named so calibration-dependence is
/// visible, not hidden.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestTscFreqSource {
    Platform(u64),
    Calibrated(u64),
    Unknown,
}

pub fn guest_tsc_freq(
    platform_khz: Option<u64>,
    calibrated_khz: Option<u64>,
) -> GuestTscFreqSource {
    match (platform_khz, calibrated_khz) {
        (Some(khz), _) if khz > 0 => GuestTscFreqSource::Platform(khz),
        (_, Some(khz)) if khz > 0 => GuestTscFreqSource::Calibrated(khz),
        _ => GuestTscFreqSource::Unknown,
    }
}

#[cfg(test)]
mod wave3_kvm_clock_tests {
    use super::*;

    #[test]
    fn get_clock_honesty() {
        let facts = KvmClockFacts {
            clock_ns: 1000,
            realtime_ns: None,
            host_tsc: None,
            tsc_stable_proven: false,
        };
        let report = kvm_get_clock_report(facts, KVM_CLOCK_REALTIME | KVM_CLOCK_HOST_TSC);
        assert_eq!(report.flags, 0);
        assert_eq!(report.realtime_ns, 0);
        let facts = KvmClockFacts {
            realtime_ns: Some(5000),
            host_tsc: Some(999),
            tsc_stable_proven: true,
            ..facts
        };
        let report = kvm_get_clock_report(facts, KVM_CLOCK_REALTIME | KVM_CLOCK_HOST_TSC);
        assert_eq!(
            report.flags,
            KVM_CLOCK_TSC_STABLE | KVM_CLOCK_REALTIME | KVM_CLOCK_HOST_TSC
        );
        assert_eq!(report.host_tsc, 999);
    }

    #[test]
    fn set_clock_matrix() {
        assert_eq!(
            kvm_set_clock_verdict(1000, 2000, 0, false, false),
            KvmSetClockVerdict::Admit
        );
        assert_eq!(
            kvm_set_clock_verdict(2000, 1000, 0, false, false),
            KvmSetClockVerdict::RefuseBackwards
        );
        assert_eq!(
            kvm_set_clock_verdict(2000, 1000, 0, false, true),
            KvmSetClockVerdict::Admit
        );
        assert_eq!(
            kvm_set_clock_verdict(0, 1000, 0, true, true),
            KvmSetClockVerdict::RefuseRealtimeWithoutFlag
        );
    }

    #[test]
    fn stable_bit_and_freq_source() {
        assert!(kvm_stable_bit_claimable(true, true));
        assert!(!kvm_stable_bit_claimable(true, false));
        assert_eq!(
            guest_tsc_freq(Some(2_000_000), Some(1_900_000)),
            GuestTscFreqSource::Platform(2_000_000)
        );
        assert_eq!(
            guest_tsc_freq(None, Some(1_900_000)),
            GuestTscFreqSource::Calibrated(1_900_000)
        );
        assert_eq!(guest_tsc_freq(None, None), GuestTscFreqSource::Unknown);
    }
}

/// Pause/resume production of `PVCLOCK_GUEST_STOPPED` (#4171 item 3).
/// Linux sets the flag on the first pvclock page produced after a
/// guest was stopped (suspend/pause) so the guest knows time may have
/// jumped, then clears it. A pause that never resumes produces no
/// page; a resume without a pause sets nothing. The ledger is the
/// state the backend's page producer consumes once per resume.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GuestPauseLedger {
    paused_at_ns: Option<u64>,
    stopped_pending: bool,
    pub total_paused_ns: u64,
    pub pauses: u64,
}

impl GuestPauseLedger {
    /// Record a pause; idempotent (nested pause keeps first stamp).
    pub fn pause(&mut self, now_ns: u64) {
        if self.paused_at_ns.is_none() {
            self.paused_at_ns = Some(now_ns);
            self.pauses = self.pauses.wrapping_add(1);
        }
    }
    /// Record a resume; returns paused duration charged (0 if not paused).
    pub fn resume(&mut self, now_ns: u64) -> u64 {
        match self.paused_at_ns.take() {
            Some(at) => {
                let d = now_ns.saturating_sub(at);
                self.total_paused_ns = self.total_paused_ns.wrapping_add(d);
                self.stopped_pending = true;
                d
            }
            None => 0,
        }
    }
    pub const fn is_paused(&self) -> bool {
        self.paused_at_ns.is_some()
    }
    /// Flags for the next pvclock page: consumes the pending
    /// GUEST_STOPPED bit exactly once, OR-ing caller flags (stable).
    pub fn take_page_flags(&mut self, base_flags: u8) -> u8 {
        let mut f = base_flags & PVCLOCK_TSC_STABLE_BIT;
        if self.stopped_pending {
            f |= PVCLOCK_GUEST_STOPPED;
            self.stopped_pending = false;
        }
        f
    }
}

/// Mid-run steal charging (#4171 item 2): host preemption of the VMM
/// thread while a vCPU is inside `KVM_RUN` is charged from scheduler
/// residency intervals, not only at run exit/entry. Intervals are
/// charged once; overlapping/duplicate notifications and intervals
/// wholly inside an already-charged span add nothing, and an interval
/// still open at query time charges up to `now` without closing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StealResidencyLedger {
    charged_until_ns: u64,
    open_since_ns: Option<u64>,
    pub steal_ns: u64,
}

impl StealResidencyLedger {
    pub fn preempted(&mut self, now_ns: u64) {
        if self.open_since_ns.is_none() {
            self.open_since_ns = Some(now_ns.max(self.charged_until_ns));
        }
    }
    /// Close an open preemption, charging [open, now) once.
    pub fn resumed(&mut self, now_ns: u64) -> u64 {
        match self.open_since_ns.take() {
            Some(open) => {
                let end = now_ns.max(open);
                let d = end.saturating_sub(open.max(self.charged_until_ns));
                self.steal_ns = self.steal_ns.wrapping_add(d);
                self.charged_until_ns = self.charged_until_ns.max(end);
                d
            }
            None => 0,
        }
    }
    /// Charge a completed interval directly (notifier batching);
    /// the part already charged is not double-counted.
    pub fn charge_interval(&mut self, start_ns: u64, end_ns: u64) -> u64 {
        if end_ns <= start_ns {
            return 0;
        }
        let eff = start_ns.max(self.charged_until_ns);
        if end_ns <= eff {
            return 0;
        }
        let d = end_ns - eff;
        self.steal_ns = self.steal_ns.wrapping_add(d);
        self.charged_until_ns = end_ns;
        d
    }
    pub const fn is_preempted(&self) -> bool {
        self.open_since_ns.is_some()
    }
}

/// PV_EOI claim gate (#4171 item 6): the feature bit may be claimed
/// only when both the MSR dispatch honours `MSR_KVM_PV_EOI_EN` and an
/// in-kernel LAPIC EOI path consumes the guest's EOI write. Either
/// half alone would strand EOIs.
pub const fn pv_eoi_claimable(msr_dispatch: bool, lapic_eoi_wired: bool) -> bool {
    msr_dispatch && lapic_eoi_wired
}

#[cfg(test)]
mod lane8_clock_tests {
    use super::*;
    #[test]
    fn guest_stopped_once_per_resume() {
        let mut l = GuestPauseLedger::default();
        assert_eq!(
            l.take_page_flags(PVCLOCK_TSC_STABLE_BIT),
            PVCLOCK_TSC_STABLE_BIT
        );
        l.pause(100);
        l.pause(150);
        assert!(l.is_paused());
        assert_eq!(l.resume(400), 300);
        assert_eq!(l.resume(500), 0);
        assert_eq!(l.take_page_flags(0), PVCLOCK_GUEST_STOPPED);
        assert_eq!(l.take_page_flags(0), 0);
        assert_eq!(l.total_paused_ns, 300);
        assert_eq!(l.pauses, 1);
    }
    #[test]
    fn steal_intervals_charge_once() {
        let mut s = StealResidencyLedger::default();
        s.preempted(100);
        s.preempted(120);
        assert_eq!(s.resumed(250), 150);
        assert_eq!(s.resumed(300), 0);
        assert_eq!(s.charge_interval(200, 400), 150);
        assert_eq!(s.charge_interval(0, 400), 0);
        assert_eq!(s.charge_interval(500, 450), 0);
        assert_eq!(s.steal_ns, 300);
    }
    #[test]
    fn pv_eoi_gate() {
        assert!(pv_eoi_claimable(true, true));
        assert!(!pv_eoi_claimable(true, false));
        assert!(!pv_eoi_claimable(false, true));
    }
}

/// PV feature claim matrix (#4171 item 6): every claimed
/// KVM_FEATURE_* bit needs both its dispatch honoured and its
/// consumer wired; either half alone is refused by name.
/// This is the single table CPUID construction consults, so a
/// feature cannot be claimed by one path and stranded by
/// another.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PvFeatureFacts {
    pub pvclock_dispatch: bool,
    pub steal_dispatch: bool,
    pub pv_eoi_dispatch: bool,
    pub lapic_eoi_wired: bool,
    pub pv_unhalt_dispatch: bool,
    pub pv_tlb_flush_dispatch: bool,
    pub pv_send_ipi_dispatch: bool,
    pub poll_control_dispatch: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PvFeature {
    Clocksource,
    StealTime,
    PvEoi,
    PvUnhalt,
    PvTlbFlush,
    PvSendIpi,
    PollControl,
}

pub const fn pv_feature_claimable(feature: PvFeature, f: PvFeatureFacts) -> bool {
    match feature {
        PvFeature::Clocksource => f.pvclock_dispatch,
        PvFeature::StealTime => f.steal_dispatch,
        PvFeature::PvEoi => pv_eoi_claimable(f.pv_eoi_dispatch, f.lapic_eoi_wired),
        PvFeature::PvUnhalt => f.pv_unhalt_dispatch,
        PvFeature::PvTlbFlush => f.pv_tlb_flush_dispatch,
        PvFeature::PvSendIpi => f.pv_send_ipi_dispatch,
        PvFeature::PollControl => f.poll_control_dispatch,
    }
}

#[cfg(test)]
mod pv_feature_matrix_tests {
    use super::*;
    #[test]
    fn eoi_needs_both_halves() {
        let f = PvFeatureFacts {
            pvclock_dispatch: true,
            pv_eoi_dispatch: true,
            ..PvFeatureFacts::default()
        };
        assert!(pv_feature_claimable(PvFeature::Clocksource, f));
        assert!(!pv_feature_claimable(PvFeature::PvEoi, f));
        let f = PvFeatureFacts {
            lapic_eoi_wired: true,
            ..f
        };
        assert!(pv_feature_claimable(PvFeature::PvEoi, f));
    }
}
