// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md. The role-switch shape
// (usb_role_switch / TCPM data-role decisions driving DWC3
// PRTCAP host/device/none) follows Linux
// `drivers/usb/roles/` and `drivers/usb/dwc3/core.c`
// (`dwc3_set_prtcap`); no register sequence is copied here.

//! DWC3 host-role / OTG seam for GS201 (issue #5682 remainder,
//! tracker #5676): the fail-closed role-switch state machine
//! that sits *above* the merged gadget glue
//! ([`super::dwc3_exynos`], #5724).
//!
//! What shipped before this module: gadget CDC-ACM+NCM under
//! the labelled, sunsetted restricted-pool exception (D0/D1,
//! gadget only), host role refused outright, MAX77759 Type-C
//! readout + OTG-boost-denied lean (#5686). This module is the
//! seam a silicon lane validates, not a host bring-up:
//!
//! - **Role switch is a state machine, not a flag.** A role
//!   request produces an ordered step plan (quiesce → DMA
//!   block/detach → PRTCAP → DMA attach → VBUS → start). The
//!   caller executes one step at a time and reports done/failed
//!   against the transition generation; stale completions from
//!   a superseded transition refuse.
//! - **Rollback ends detached, never resumed.** Any step
//!   failure (or a detach mid-transition) rolls the completed
//!   steps back in reverse with their undo steps and lands in
//!   [`SwitchState::Detached`] with VBUS off and DMA blocked.
//!   The previous role is *not* silently resumed: re-entry is a
//!   fresh request against fresh TCPC evidence. That is the
//!   fail-closed choice — a half-switched port enumerating as
//!   the old role is worse than a dark port.
//! - **Host mode has four independent gates**, all default
//!   closed ([`HostGate::default`]): translated DMA authorised
//!   (SysMMU policy, `narf_io::sysmmu` `Consumer::Dwc3Host` —
//!   the gadget restricted pool and identity DMA are refused
//!   by name), VBUS boost authorised (MAX77759 evidence gate,
//!   `power::max77759::BoostGate`), USBDRD PHY host-mode
//!   semantics proven, and the wrapper power domain verified
//!   on by readback (#5679). No gate is settable from
//!   Devicetree or by the driver for itself; board/policy code
//!   sets each leg when its evidence lands. Today every leg is
//!   false on panther, so host requests refuse — that is the
//!   intended state, stated in the refusal, not hidden.
//! - **VBUS sequencing is ordered in the plan**: boost is
//!   enabled only after host DMA is attached, and disabled
//!   before PRTCAP leaves host on the way back to gadget.
//!   There is no API here that sources VBUS outside a host
//!   transition, and no charger-current surface at all.
//! - **Ambiguous/accessory TCPC readouts are no role.**
//!   [`TcpcSnapshot::data_role`] maps anything that is not a
//!   clean sink/source decision to [`TypecDataRole::None`];
//!   the switch never guesses from contradictory CC/power
//!   encodings (the MAX77759 decoder already refuses to).
//!
//! Silicon validation is unrun: the phone is not unlocked, no
//! PHY/PRTCAP/VBUS register is programmed by this module, and
//! the step executor is the caller's (fixture-proven here).

extern crate alloc;

use alloc::vec::Vec;

use super::dwc3_exynos::TypecDataRole;

/// A TCPC snapshot as the switch consumes it. The MAX77759
/// driver fills this from its `TypecReadout` decode (#5686);
/// this crate deliberately does not depend on the power crate,
/// so the seam is plain data with the ambiguity carried
/// explicitly instead of pre-collapsed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TcpcSnapshot {
    /// Decoded data role, if the decoder could decide one.
    pub role: TypecDataRole,
    /// CC/power encodings disagreed: no role may be picked.
    pub ambiguous: bool,
    /// Audio/debug accessory: no USB data role.
    pub accessory: bool,
    /// VBUS present on the connector.
    pub vbus_present: bool,
    /// We are sourcing VBUS.
    pub sourcing_vbus: bool,
    /// We are sinking VBUS.
    pub sinking_vbus: bool,
}

impl TcpcSnapshot {
    /// Nothing attached, nothing sourced or sunk.
    pub const DETACHED: Self = Self {
        role: TypecDataRole::None,
        ambiguous: false,
        accessory: false,
        vbus_present: false,
        sourcing_vbus: false,
        sinking_vbus: false,
    };

    /// The data role the switch may act on. Ambiguous,
    /// accessory, and sourcing+sinking snapshots collapse to
    /// [`TypecDataRole::None`] — fail closed, never a guess.
    pub fn data_role(&self) -> TypecDataRole {
        if self.ambiguous || self.accessory || (self.sourcing_vbus && self.sinking_vbus) {
            return TypecDataRole::None;
        }
        match self.role {
            // A host claim without sourcing, or a device claim
            // while sourcing, contradicts the power role.
            TypecDataRole::Host if self.sinking_vbus => TypecDataRole::None,
            TypecDataRole::Device if self.sourcing_vbus => TypecDataRole::None,
            role => role,
        }
    }
}

/// How host DMA would be addressed. Only [`Self::Translated`]
/// can ever authorise host mode; the other two exist so the
/// refusal names them instead of collapsing into a boolean.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum HostDmaMode {
    /// No DMA authorised (default).
    #[default]
    Denied,
    /// The D0/D1 gadget restricted pool. Never host: the
    /// exception's sunset/scope (#5680) is gadget-only, and a
    /// host master choosing its own buffers is exactly what
    /// the pool cannot contain.
    RestrictedPool,
    /// Identity / passthrough DMA. Never, for any role.
    Identity,
    /// Translated through an attached domain authorised by
    /// SysMMU policy (`Consumer::Dwc3Host` with cited
    /// translation evidence). The only host path.
    Translated,
}

/// The four host-mode evidence legs. All default `false`;
/// each is set by whoever validated it, never from DT and
/// never by this driver for itself.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct HostGate {
    /// DMA mode in effect; must be [`HostDmaMode::Translated`].
    pub dma: HostDmaMode,
    /// MAX77759 OTG boost authorised (`BoostGate` plan
    /// produced against live gauge/charger/role evidence).
    pub vbus_boost_authorised: bool,
    /// USBDRD PHY host-mode programming semantics proven from
    /// cited vendor source / silicon. Unknown today: the
    /// gadget glue records the PHY and never programs it.
    pub phy_host_proven: bool,
    /// Wrapper power domain verified on by readback (#5679);
    /// "bootloader left it on" without readback does not count.
    pub power_domain_verified: bool,
}

/// Why a role request refused. Every variant is fail-closed:
/// the port stays (or goes) detached/gadget as it was, and no
/// step plan is issued.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A transition is already in flight; finish or abort it
    /// first. Role requests never preempt a half-switched port.
    TransitionInFlight,
    /// Requested role contradicts the TCPC snapshot (e.g. host
    /// while the partner is sourcing, device while we source).
    RoleContradictsTcpc,
    /// Host DMA is denied / restricted-pool / identity.
    HostDmaNotTranslated(HostDmaMode),
    /// MAX77759 boost evidence gate has not authorised VBUS.
    VbusBoostNotAuthorised,
    /// PHY host-mode semantics unproven.
    PhyHostUnproven,
    /// Power domain not verified on.
    PowerDomainUnverified,
    /// Completion reported for a superseded generation.
    StaleGeneration,
    /// Step completion reported with no transition in flight.
    NoTransition,
}

impl HostGate {
    /// Whether host mode may be planned at all, and if not,
    /// which leg refused first (DMA, boost, PHY, power — in
    /// that order, so the boot log names the outermost gap).
    pub fn authorise_host(&self) -> Result<(), Refusal> {
        if self.dma != HostDmaMode::Translated {
            return Err(Refusal::HostDmaNotTranslated(self.dma));
        }
        if !self.vbus_boost_authorised {
            return Err(Refusal::VbusBoostNotAuthorised);
        }
        if !self.phy_host_proven {
            return Err(Refusal::PhyHostUnproven);
        }
        if !self.power_domain_verified {
            return Err(Refusal::PowerDomainUnverified);
        }
        Ok(())
    }
}

/// One executable step of a transition (or its rollback). The
/// executor is the caller's hardware code; this module owns
/// ordering and rollback, not registers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Stop gadget endpoints, reset enumeration state.
    QuiesceGadget,
    /// Start the gadget (PRTCAP=device already set, DMA attached).
    StartGadget,
    /// Stop host controller, disconnect downstream devices.
    StopHost,
    /// Start the host controller (VBUS already sourced).
    StartHost,
    /// Block DMA at the translation unit: nothing passes.
    BlockDma,
    /// Detach the gadget DMA domain / release pool grant.
    DetachGadgetDma,
    /// Attach gadget DMA (restricted pool, D0/D1 exception).
    AttachGadgetDma,
    /// Detach the host DMA domain (after [`Step::BlockDma`]).
    DetachHostDma,
    /// Attach the translated host DMA domain.
    AttachHostDma,
    /// PRTCAP = host.
    SetPrtcapHost,
    /// PRTCAP = device.
    SetPrtcapDevice,
    /// PRTCAP = none (rollback / detach resting state).
    SetPrtcapNone,
    /// Source VBUS via MAX77759 OTG boost (gated plan only).
    EnableVbusBoost,
    /// Stop sourcing VBUS. Never gated.
    DisableVbusBoost,
}

impl Step {
    /// The step that undoes this one during rollback, if any.
    /// Undo always moves toward the detached resting state
    /// (VBUS off, DMA blocked/detached, PRTCAP none), never
    /// back into the previous role.
    pub const fn undo(self) -> Option<Step> {
        Some(match self {
            Step::StartGadget | Step::QuiesceGadget => Step::QuiesceGadget,
            Step::StartHost | Step::StopHost => Step::StopHost,
            Step::AttachGadgetDma => Step::DetachGadgetDma,
            Step::AttachHostDma => Step::DetachHostDma,
            Step::DetachGadgetDma | Step::DetachHostDma | Step::BlockDma => Step::BlockDma,
            Step::SetPrtcapHost | Step::SetPrtcapDevice | Step::SetPrtcapNone => {
                Step::SetPrtcapNone
            }
            Step::EnableVbusBoost | Step::DisableVbusBoost => Step::DisableVbusBoost,
        })
    }
}

const GADGET_TO_HOST: &[Step] = &[
    Step::QuiesceGadget,
    Step::BlockDma,
    Step::DetachGadgetDma,
    Step::SetPrtcapHost,
    Step::AttachHostDma,
    // VBUS only after host DMA is attached and translated.
    Step::EnableVbusBoost,
    Step::StartHost,
];

const HOST_TO_GADGET: &[Step] = &[
    Step::StopHost,
    // VBUS off before PRTCAP leaves host.
    Step::DisableVbusBoost,
    Step::BlockDma,
    Step::DetachHostDma,
    Step::SetPrtcapDevice,
    Step::AttachGadgetDma,
    Step::StartGadget,
];

const DETACHED_TO_HOST: &[Step] = &[
    Step::SetPrtcapHost,
    Step::AttachHostDma,
    Step::EnableVbusBoost,
    Step::StartHost,
];

const DETACHED_TO_GADGET: &[Step] = &[
    Step::SetPrtcapDevice,
    Step::AttachGadgetDma,
    Step::StartGadget,
];

const GADGET_TO_DETACHED: &[Step] = &[
    Step::QuiesceGadget,
    Step::BlockDma,
    Step::DetachGadgetDma,
    Step::SetPrtcapNone,
];

const HOST_TO_DETACHED: &[Step] = &[
    Step::StopHost,
    Step::DisableVbusBoost,
    Step::BlockDma,
    Step::DetachHostDma,
    Step::SetPrtcapNone,
];

/// Resting / in-flight state of the switch.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SwitchState {
    /// PRTCAP none, VBUS off, DMA blocked. Birth state and
    /// the state every failure returns to.
    Detached,
    /// Gadget running.
    Gadget,
    /// Host running, VBUS sourced.
    Host,
    /// Executing a transition plan.
    Transitioning,
    /// Executing a rollback plan toward [`Self::Detached`].
    RollingBack,
}

#[derive(Clone, Debug)]
struct Transition {
    to: TypecDataRole,
    steps: &'static [Step],
    next: usize,
    generation: u64,
}

#[derive(Clone, Debug)]
struct Rollback {
    steps: Vec<Step>,
    next: usize,
    generation: u64,
}

/// The role-switch state machine. One per DWC3 port.
#[derive(Clone, Debug)]
pub struct RoleSwitch {
    state: SwitchState,
    transition: Option<Transition>,
    rollback: Option<Rollback>,
    generation: u64,
}

impl Default for RoleSwitch {
    fn default() -> Self {
        Self::new()
    }
}

impl RoleSwitch {
    /// Born detached: PRTCAP none until a role is requested
    /// against TCPC evidence.
    pub const fn new() -> Self {
        Self {
            state: SwitchState::Detached,
            transition: None,
            rollback: None,
            generation: 0,
        }
    }

    pub const fn state(&self) -> SwitchState {
        self.state
    }

    /// Current transition generation. Completions must name
    /// it; a completion from an older plan refuses.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    fn resting_role(&self) -> Option<TypecDataRole> {
        match self.state {
            SwitchState::Detached => Some(TypecDataRole::None),
            SwitchState::Gadget => Some(TypecDataRole::Device),
            SwitchState::Host => Some(TypecDataRole::Host),
            SwitchState::Transitioning | SwitchState::RollingBack => None,
        }
    }

    /// Request `role` against a fresh TCPC `snapshot` and the
    /// host evidence `gate`. On success returns the first step
    /// to execute (or `None` if already in that role); drive
    /// the rest with [`Self::step_done`] / [`Self::step_failed`].
    ///
    /// Gadget requests need the snapshot to agree we are the
    /// device (or detached-then-cabled handled by the caller
    /// re-requesting on attach); host requests additionally
    /// need every [`HostGate`] leg. Detach (`None`) is always
    /// allowed from a resting state — stopping must not depend
    /// on evidence.
    pub fn request(
        &mut self,
        role: TypecDataRole,
        snapshot: &TcpcSnapshot,
        gate: &HostGate,
    ) -> Result<Option<Step>, Refusal> {
        let from = self.resting_role().ok_or(Refusal::TransitionInFlight)?;
        if from == role {
            return Ok(None);
        }
        if role != TypecDataRole::None && snapshot.data_role() != role {
            return Err(Refusal::RoleContradictsTcpc);
        }
        if role == TypecDataRole::Host {
            gate.authorise_host()?;
        }
        let steps = match (from, role) {
            (TypecDataRole::Device, TypecDataRole::Host) => GADGET_TO_HOST,
            (TypecDataRole::Host, TypecDataRole::Device) => HOST_TO_GADGET,
            (TypecDataRole::None, TypecDataRole::Host) => DETACHED_TO_HOST,
            (TypecDataRole::None, TypecDataRole::Device) => DETACHED_TO_GADGET,
            (TypecDataRole::Device, TypecDataRole::None) => GADGET_TO_DETACHED,
            (TypecDataRole::Host, TypecDataRole::None) => HOST_TO_DETACHED,
            _ => return Ok(None),
        };
        self.generation = self.generation.wrapping_add(1);
        self.transition = Some(Transition {
            to: role,
            steps,
            next: 0,
            generation: self.generation,
        });
        self.state = SwitchState::Transitioning;
        Ok(Some(steps[0]))
    }

    /// Report the current step executed. Returns the next step,
    /// or `None` when the transition completed and the switch
    /// rests in the requested role.
    pub fn step_done(&mut self, generation: u64) -> Result<Option<Step>, Refusal> {
        if let Some(rb) = &mut self.rollback {
            if generation != rb.generation {
                return Err(Refusal::StaleGeneration);
            }
            rb.next += 1;
            if rb.next < rb.steps.len() {
                return Ok(Some(rb.steps[rb.next]));
            }
            self.rollback = None;
            self.state = SwitchState::Detached;
            return Ok(None);
        }
        let tr = self.transition.as_mut().ok_or(Refusal::NoTransition)?;
        if generation != tr.generation {
            return Err(Refusal::StaleGeneration);
        }
        tr.next += 1;
        if tr.next < tr.steps.len() {
            return Ok(Some(tr.steps[tr.next]));
        }
        let to = tr.to;
        self.transition = None;
        self.state = match to {
            TypecDataRole::None => SwitchState::Detached,
            TypecDataRole::Device => SwitchState::Gadget,
            TypecDataRole::Host => SwitchState::Host,
        };
        Ok(None)
    }

    /// Report the current step failed (or abort mid-transition,
    /// e.g. cable removed): roll the completed steps back in
    /// reverse and land detached. Returns the first rollback
    /// step; drive it with [`Self::step_done`]. A failure with
    /// nothing completed still issues the safe-state steps
    /// (VBUS off, DMA blocked, PRTCAP none) — the executor may
    /// have partially applied the failed step.
    pub fn step_failed(&mut self, generation: u64) -> Result<Option<Step>, Refusal> {
        if self.rollback.is_some() {
            // Rollback steps are best-effort safe-state moves;
            // a failed one is recorded by the caller and the
            // rollback continues — it never re-enters a role.
            return self.step_done(generation);
        }
        let tr = self.transition.take().ok_or(Refusal::NoTransition)?;
        if generation != tr.generation {
            self.transition = Some(tr);
            return Err(Refusal::StaleGeneration);
        }
        let mut steps: Vec<Step> = Vec::new();
        // Undo the failed step first (it may be half-applied),
        // then completed steps in reverse, de-duplicated in
        // sequence so VBUS-off / DMA-block run once.
        let failed = tr.steps[tr.next.min(tr.steps.len() - 1)];
        let push = |steps: &mut Vec<Step>, step: Step| {
            if steps.last() != Some(&step) {
                steps.push(step);
            }
        };
        if let Some(undo) = failed.undo() {
            push(&mut steps, undo);
        }
        for step in tr.steps[..tr.next].iter().rev() {
            if let Some(undo) = step.undo() {
                push(&mut steps, undo);
            }
        }
        // Safe-state floor, whatever the plan was.
        for step in [Step::DisableVbusBoost, Step::BlockDma, Step::SetPrtcapNone] {
            if !steps.contains(&step) {
                steps.push(step);
            }
        }
        self.generation = self.generation.wrapping_add(1);
        let first = steps.first().copied();
        self.rollback = Some(Rollback {
            steps,
            next: 0,
            generation: self.generation,
        });
        self.state = SwitchState::RollingBack;
        Ok(first)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host_snapshot() -> TcpcSnapshot {
        TcpcSnapshot {
            role: TypecDataRole::Host,
            ambiguous: false,
            accessory: false,
            vbus_present: true,
            sourcing_vbus: true,
            sinking_vbus: false,
        }
    }

    fn device_snapshot() -> TcpcSnapshot {
        TcpcSnapshot {
            role: TypecDataRole::Device,
            ambiguous: false,
            accessory: false,
            vbus_present: true,
            sourcing_vbus: false,
            sinking_vbus: true,
        }
    }

    fn open_gate() -> HostGate {
        HostGate {
            dma: HostDmaMode::Translated,
            vbus_boost_authorised: true,
            phy_host_proven: true,
            power_domain_verified: true,
        }
    }

    /// Drive a transition to completion, recording steps.
    fn drive(sw: &mut RoleSwitch, first: Option<Step>) -> Vec<Step> {
        let mut log = Vec::new();
        let mut step = first;
        while let Some(s) = step {
            log.push(s);
            step = sw.step_done(sw.generation()).expect("step done");
        }
        log
    }

    #[test]
    fn host_gate_defaults_closed_and_names_each_leg() {
        assert_eq!(
            HostGate::default().authorise_host(),
            Err(Refusal::HostDmaNotTranslated(HostDmaMode::Denied))
        );
        for dma in [HostDmaMode::RestrictedPool, HostDmaMode::Identity] {
            let gate = HostGate { dma, ..open_gate() };
            assert_eq!(
                gate.authorise_host(),
                Err(Refusal::HostDmaNotTranslated(dma)),
                "pool/identity DMA must never authorise host"
            );
        }
        let mut gate = open_gate();
        gate.vbus_boost_authorised = false;
        assert_eq!(gate.authorise_host(), Err(Refusal::VbusBoostNotAuthorised));
        gate = open_gate();
        gate.phy_host_proven = false;
        assert_eq!(gate.authorise_host(), Err(Refusal::PhyHostUnproven));
        gate = open_gate();
        gate.power_domain_verified = false;
        assert_eq!(gate.authorise_host(), Err(Refusal::PowerDomainUnverified));
        assert_eq!(open_gate().authorise_host(), Ok(()));
    }

    #[test]
    fn ambiguous_and_contradictory_snapshots_are_no_role() {
        let mut snap = host_snapshot();
        snap.ambiguous = true;
        assert_eq!(snap.data_role(), TypecDataRole::None);
        snap = host_snapshot();
        snap.sinking_vbus = true;
        assert_eq!(snap.data_role(), TypecDataRole::None);
        snap = device_snapshot();
        snap.sourcing_vbus = true;
        assert_eq!(snap.data_role(), TypecDataRole::None);
        snap = host_snapshot();
        snap.accessory = true;
        assert_eq!(snap.data_role(), TypecDataRole::None);
        assert_eq!(TcpcSnapshot::DETACHED.data_role(), TypecDataRole::None);
    }

    #[test]
    fn gadget_host_gadget_round_trip_orders_vbus_and_dma() {
        let mut sw = RoleSwitch::new();
        let first = sw
            .request(
                TypecDataRole::Device,
                &device_snapshot(),
                &HostGate::default(),
            )
            .expect("gadget request needs no host gate");
        drive(&mut sw, first);
        assert_eq!(sw.state(), SwitchState::Gadget);

        let first = sw
            .request(TypecDataRole::Host, &host_snapshot(), &open_gate())
            .expect("host request with all legs");
        let log = drive(&mut sw, first);
        assert_eq!(sw.state(), SwitchState::Host);
        let pos = |s: Step| log.iter().position(|&x| x == s).expect("step present");
        assert!(pos(Step::QuiesceGadget) < pos(Step::SetPrtcapHost));
        assert!(pos(Step::BlockDma) < pos(Step::DetachGadgetDma));
        assert!(pos(Step::AttachHostDma) < pos(Step::EnableVbusBoost));
        assert!(pos(Step::EnableVbusBoost) < pos(Step::StartHost));

        let first = sw
            .request(
                TypecDataRole::Device,
                &device_snapshot(),
                &HostGate::default(),
            )
            .expect("back to gadget");
        let log = drive(&mut sw, first);
        assert_eq!(sw.state(), SwitchState::Gadget);
        let pos = |s: Step| log.iter().position(|&x| x == s).expect("step present");
        assert!(pos(Step::StopHost) < pos(Step::DisableVbusBoost));
        assert!(pos(Step::DisableVbusBoost) < pos(Step::SetPrtcapDevice));
        assert!(pos(Step::DetachHostDma) < pos(Step::AttachGadgetDma));
    }

    #[test]
    fn host_request_refuses_without_gate_or_tcpc_agreement() {
        let mut sw = RoleSwitch::new();
        assert_eq!(
            sw.request(TypecDataRole::Host, &host_snapshot(), &HostGate::default()),
            Err(Refusal::HostDmaNotTranslated(HostDmaMode::Denied))
        );
        assert_eq!(sw.state(), SwitchState::Detached);
        assert_eq!(
            sw.request(TypecDataRole::Host, &device_snapshot(), &open_gate()),
            Err(Refusal::RoleContradictsTcpc)
        );
        let mut ambiguous = host_snapshot();
        ambiguous.ambiguous = true;
        assert_eq!(
            sw.request(TypecDataRole::Host, &ambiguous, &open_gate()),
            Err(Refusal::RoleContradictsTcpc)
        );
        assert_eq!(sw.state(), SwitchState::Detached);
    }

    #[test]
    fn failure_at_any_step_rolls_back_to_detached() {
        // Fail each gadget->host step in turn; rollback must
        // end detached, source no VBUS at rest, and never
        // resume the gadget role silently.
        for fail_at in 0..GADGET_TO_HOST.len() {
            let mut sw = RoleSwitch::new();
            let first = sw
                .request(
                    TypecDataRole::Device,
                    &device_snapshot(),
                    &HostGate::default(),
                )
                .expect("gadget");
            drive(&mut sw, first);
            let mut step = sw
                .request(TypecDataRole::Host, &host_snapshot(), &open_gate())
                .expect("host");
            for _ in 0..fail_at {
                step = sw.step_done(sw.generation()).expect("step");
            }
            assert!(step.is_some());
            let rollback_first = sw.step_failed(sw.generation()).expect("rollback");
            assert_eq!(sw.state(), SwitchState::RollingBack);
            // No new role may preempt rollback.
            assert_eq!(
                sw.request(TypecDataRole::Device, &device_snapshot(), &open_gate()),
                Err(Refusal::TransitionInFlight)
            );
            let log = drive(&mut sw, rollback_first);
            assert_eq!(sw.state(), SwitchState::Detached, "fail_at={fail_at}");
            assert!(log.contains(&Step::DisableVbusBoost), "fail_at={fail_at}");
            assert!(log.contains(&Step::BlockDma), "fail_at={fail_at}");
            assert!(log.contains(&Step::SetPrtcapNone), "fail_at={fail_at}");
            assert!(!log.contains(&Step::StartGadget), "fail_at={fail_at}");
            assert!(!log.contains(&Step::StartHost), "fail_at={fail_at}");
            assert!(!log.contains(&Step::EnableVbusBoost), "fail_at={fail_at}");
        }
    }

    #[test]
    fn stale_generation_and_detach_always_allowed() {
        let mut sw = RoleSwitch::new();
        let first = sw
            .request(
                TypecDataRole::Device,
                &device_snapshot(),
                &HostGate::default(),
            )
            .expect("gadget");
        assert!(first.is_some());
        assert_eq!(
            sw.step_done(sw.generation().wrapping_add(1)),
            Err(Refusal::StaleGeneration)
        );
        drive(&mut sw, first);
        // Detach needs no TCPC agreement and no gate.
        let first = sw
            .request(
                TypecDataRole::None,
                &TcpcSnapshot::DETACHED,
                &HostGate::default(),
            )
            .expect("detach");
        drive(&mut sw, first);
        assert_eq!(sw.state(), SwitchState::Detached);
        // Already detached: no plan.
        assert_eq!(
            sw.request(
                TypecDataRole::None,
                &TcpcSnapshot::DETACHED,
                &HostGate::default()
            ),
            Ok(None)
        );
        assert_eq!(sw.step_done(sw.generation()), Err(Refusal::NoTransition));
    }
}
