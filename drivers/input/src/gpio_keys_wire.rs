// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux sources for the shape mirrored here:
// - drivers/input/keyboard/gpio_keys.c (GPL-2.0): pinctrl
//   default state applied at probe, both-edges IRQ per
//   button, debounce, evdev key device, wakeup-source.
// - drivers/pinctrl/samsung/pinctrl-exynos-arm64.c
//   (GPL-2.0): alive-bank per-pin wakeup EINTs.
// Modified for NARF.

//! `gpio-keys` pinmux/EINT/evdev wiring plan and register
//! sequencing (Refs #5685, tracker #5676).
//!
//! [`plan_wiring`] turns the admitted buttons
//! ([`crate::gpio_keys::admit`]) plus the parsed GS201
//! controllers into a whole, fail-closed wiring plan:
//! every `pinctrl-0` state resolved to its owning
//! controller and audited as one co-applied set, every
//! button on a known wakeup-EINT bank whose DT interrupt
//! list is per-pin, every button pin covered by a state
//! that does not contradict the EINT function, and every
//! controller window large enough for the registers the
//! plan touches. Anything else refuses with the reason
//! named; no pin, IRQ or register value is invented.
//!
//! [`configure`] then sequences the hardware over the
//! `narf_pinctrl::gs201::Mmio` seam (fixture register
//! files in tests, mapped windows in
//! [`crate::gpio_keys_dt`]): apply the pinmux states,
//! configure each button EINT both-edges and masked, ack
//! stale pending, read the probe-time pin levels the
//! consumer state machines need. Unmasking is a separate
//! step ([`set_masked`]) so the caller can register the
//! evdev device and request the GIC lines first; a
//! failure anywhere leaves every EINT masked.
//!
//! Named remainder: PMU wakeup-mask programming (the PMU
//! window base is not described anywhere in-tree, so
//! wake-from-suspend arming is not claimed; suspend
//! masks the EINTs instead), plain combined-interrupt
//! GPIO EINT banks (refused, not demultiplexed here),
//! silicon validation. Silicon UNRUN.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use narf_input::evdev::{bus, DeviceCaps, InputId};
use narf_pinctrl::gs201::{
    audit_pin_states, wakeup_eint_index, Controller, ControllerDesc, DtController, EintKind,
    Error as PinctrlError, GpioKeys, Mmio, PinAuditError, PinState, Trigger, FUNC_EINT,
};

use crate::gpio_keys::{admit, power_key_source, AdmitError, AdmittedKey, PowerKeySource};

/// Why wiring was refused. Every variant is a refusal to
/// guess: the buttons stay bound and unarmed, no evdev
/// device is registered, and no register is written
/// before the plan validates whole.
#[derive(Debug)]
pub enum WireError {
    /// Consumer admission refused the node.
    Admit(AdmitError),
    /// `pinctrl-names` does not name `pinctrl-0` the
    /// default state; applying it as default would guess.
    NotDefaultState,
    /// A `pinctrl-0` phandle resolves to no state.
    UnresolvedState {
        /// Phandle that did not resolve.
        phandle: u32,
    },
    /// A `pinctrl-0` phandle resolves to states on two
    /// controllers; which one owns it is ambiguous.
    AmbiguousState {
        /// Phandle claimed twice.
        phandle: u32,
    },
    /// The co-applied pinmux states conflict or name an
    /// unknown pin.
    Audit(PinAuditError),
    /// Button's controller base is not a known GS201
    /// controller, so its register geometry is unknown.
    UnknownController {
        /// Controller base from the DT.
        base: u64,
    },
    /// Button's bank has no static table entry.
    UnknownBank {
        /// Bank name from the DT.
        bank: String,
    },
    /// Bank is not a wakeup-EINT bank. Plain
    /// combined-interrupt GPIO EINTs are a named
    /// remainder, refused rather than demultiplexed by
    /// guesswork.
    UnsupportedEint {
        /// Bank name from the DT.
        bank: String,
    },
    /// Pin outside the bank's pin count.
    InvalidPin {
        /// Bank name from the DT.
        bank: String,
        /// Pin from the DT.
        pin: u32,
    },
    /// Bank interrupt list is not one GIC interrupt per
    /// pin, so `interrupts[pin]` would not name this
    /// button's line.
    IrqCountMismatch {
        /// Bank name from the DT.
        bank: String,
        /// Interrupts listed in the DT.
        listed: usize,
        /// Pins on the bank.
        pins: u8,
    },
    /// No wakeup-EINT index for the button pin.
    NoWakeupIndex {
        /// Bank name from the DT.
        bank: String,
        /// Pin from the DT.
        pin: u32,
    },
    /// No resolved pinmux state covers the button pin;
    /// its pull/drive would be whatever the bootloader
    /// left, undescribed.
    PinNotInState {
        /// Bank name from the DT.
        bank: String,
        /// Pin from the DT.
        pin: u32,
    },
    /// A covering state sets a pin function other than
    /// EINT; applying it and then overriding to EINT
    /// would contradict the description.
    StateFunctionNotEint {
        /// State name from the DT.
        state: String,
        /// Function the state states.
        function: u32,
    },
    /// Controller `reg` window smaller than the registers
    /// the plan touches.
    WindowTooSmall {
        /// Controller base from the DT.
        base: u64,
        /// Window size from the DT.
        size: u64,
        /// Bytes the plan needs.
        needed: u64,
    },
    /// A register operation refused during sequencing.
    Pinctrl(PinctrlError),
    /// No MMIO window was supplied for a planned
    /// controller.
    MissingWindow {
        /// Controller base with no window.
        base: u64,
    },
}

impl From<PinctrlError> for WireError {
    fn from(e: PinctrlError) -> Self {
        WireError::Pinctrl(e)
    }
}

/// One button in the wiring plan.
#[derive(Debug, Clone)]
pub struct PlannedKey {
    /// The admitted button.
    pub admitted: AdmittedKey,
    /// DT path of the bank node; interrupt `pin` of that
    /// node is this button's GIC line.
    pub bank_path: String,
    /// Wakeup-EINT index (PMU wakeup-mask numbering),
    /// recorded for the wakeup-arming remainder.
    pub wakeup_eint: u32,
}

/// One pinmux state plus the controller that owns it.
#[derive(Debug, Clone)]
pub struct PlannedState {
    /// Owning controller base.
    pub controller_base: u64,
    /// The state to apply.
    pub state: PinState,
}

/// One controller the plan touches.
#[derive(Debug, Clone, Copy)]
pub struct PlannedController {
    /// Static register geometry.
    pub desc: &'static ControllerDesc,
    /// DT `reg` window size.
    pub size: u64,
}

/// The whole wiring plan: validated before any register
/// is written.
#[derive(Debug, Clone)]
pub struct WiringPlan {
    /// Buttons in DT order.
    pub keys: Vec<PlannedKey>,
    /// Pinmux states in `pinctrl-0` order.
    pub states: Vec<PlannedState>,
    /// Controllers touched, in first-use order.
    pub controllers: Vec<PlannedController>,
    /// Where the power key comes from (`NotGpio` on
    /// panther: PMIC-owned, never wired here).
    pub power: PowerKeySource,
}

impl WiringPlan {
    /// Whether any button is a `wakeup-source`. Wakeup
    /// arming itself is the named PMU remainder; this
    /// only reports what the description asks for.
    pub fn any_wakeup_source(&self) -> bool {
        self.keys.iter().any(|k| k.admitted.wakeup_source)
    }

    /// Admitted buttons in DT order, for the consumer.
    pub fn admitted(&self) -> Vec<AdmittedKey> {
        self.keys.iter().map(|k| k.admitted.clone()).collect()
    }
}

/// Build the wiring plan from a parsed `gpio-keys` node
/// and the parsed GS201 controllers. Pure: no register
/// access, so a refusal here has touched nothing.
pub fn plan_wiring(
    described: &GpioKeys,
    controllers: &[DtController],
) -> Result<WiringPlan, WireError> {
    let admitted = admit(described, controllers).map_err(WireError::Admit)?;
    if let Some(first) = described.pinctrl_names.first() {
        if first != "default" {
            return Err(WireError::NotDefaultState);
        }
    }

    // Resolve every pinctrl-0 state to its owning
    // controller, exactly once.
    let mut states: Vec<PlannedState> = Vec::new();
    for phandle in &described.pinctrl_0 {
        let mut found: Option<PlannedState> = None;
        for ctrl in controllers {
            for state in &ctrl.states {
                if state.phandle == Some(*phandle) {
                    if found.is_some() {
                        return Err(WireError::AmbiguousState { phandle: *phandle });
                    }
                    found = Some(PlannedState {
                        controller_base: ctrl.base,
                        state: state.clone(),
                    });
                }
            }
        }
        states.push(found.ok_or(WireError::UnresolvedState { phandle: *phandle })?);
    }
    let audit_set: Vec<PinState> = states.iter().map(|s| s.state.clone()).collect();
    audit_pin_states(&audit_set).map_err(WireError::Audit)?;

    let mut planned_controllers: Vec<PlannedController> = Vec::new();
    let mut plan_controller = |base: u64, controllers: &[DtController]| {
        if planned_controllers.iter().any(|c| c.desc.base == base) {
            return Ok(());
        }
        let dt = controllers
            .iter()
            .find(|c| c.base == base)
            .ok_or(WireError::UnknownController { base })?;
        let desc = dt.desc.ok_or(WireError::UnknownController { base })?;
        if desc.base != base {
            return Err(WireError::UnknownController { base });
        }
        planned_controllers.push(PlannedController {
            desc,
            size: dt.size,
        });
        Ok(())
    };
    for state in &states {
        plan_controller(state.controller_base, controllers)?;
    }

    let mut keys: Vec<PlannedKey> = Vec::new();
    for key in admitted {
        plan_controller(key.controller_base, controllers)?;
        let dt = controllers
            .iter()
            .find(|c| c.base == key.controller_base)
            .ok_or(WireError::UnknownController {
                base: key.controller_base,
            })?;
        let bank = dt
            .banks
            .iter()
            .find(|b| b.name == key.bank)
            .ok_or_else(|| WireError::UnknownBank {
                bank: key.bank.clone(),
            })?;
        let desc = bank.desc.ok_or_else(|| WireError::UnknownBank {
            bank: key.bank.clone(),
        })?;
        if desc.eint != EintKind::Wakeup || !dt.wakeup_eint {
            return Err(WireError::UnsupportedEint {
                bank: key.bank.clone(),
            });
        }
        let pin = u8::try_from(key.pin).map_err(|_| WireError::InvalidPin {
            bank: key.bank.clone(),
            pin: key.pin,
        })?;
        if pin >= desc.nr_pins {
            return Err(WireError::InvalidPin {
                bank: key.bank.clone(),
                pin: key.pin,
            });
        }
        if bank.nr_interrupts != usize::from(desc.nr_pins) {
            return Err(WireError::IrqCountMismatch {
                bank: key.bank.clone(),
                listed: bank.nr_interrupts,
                pins: desc.nr_pins,
            });
        }
        let wakeup_eint =
            wakeup_eint_index(&key.bank, pin).ok_or_else(|| WireError::NoWakeupIndex {
                bank: key.bank.clone(),
                pin: key.pin,
            })?;
        // Pinmux coverage: a state on this controller must
        // name the pin, and must not state a non-EINT
        // function for it.
        let mut covered = false;
        for planned in &states {
            if planned.controller_base != key.controller_base {
                continue;
            }
            if planned
                .state
                .pins
                .iter()
                .any(|p| p.bank == key.bank && p.pin == pin)
            {
                covered = true;
                if let Some(function) = planned.state.function {
                    if function != FUNC_EINT {
                        return Err(WireError::StateFunctionNotEint {
                            state: planned.state.name.clone(),
                            function,
                        });
                    }
                }
            }
        }
        if !covered {
            return Err(WireError::PinNotInState {
                bank: key.bank.clone(),
                pin: key.pin,
            });
        }
        keys.push(PlannedKey {
            admitted: key,
            bank_path: bank.path.clone(),
            wakeup_eint,
        });
    }

    // Window sizes: bank registers plus the EINT windows
    // the plan touches must fit the described `reg`.
    for planned in &planned_controllers {
        let mut needed: u64 = 0;
        for bank in planned.desc.banks {
            let touched = states.iter().any(|s| {
                s.controller_base == planned.desc.base
                    && s.state.pins.iter().any(|p| p.bank == bank.name)
            }) || keys.iter().any(|k| {
                k.admitted.controller_base == planned.desc.base && k.admitted.bank == bank.name
            });
            if !touched {
                continue;
            }
            needed = needed.max(u64::from(bank.pctl_offset) + 0x20);
            if let Some(off) = bank.eint_offset {
                // EPEND is the last EINT window (0xa00).
                needed = needed.max(0xa00 + u64::from(off) + 4);
            }
        }
        if planned.size < needed {
            return Err(WireError::WindowTooSmall {
                base: planned.desc.base,
                size: planned.size,
                needed,
            });
        }
    }

    Ok(WiringPlan {
        keys,
        states,
        controllers: planned_controllers,
        power: power_key_source(described),
    })
}

/// MMIO windows for the planned controllers, keyed by
/// controller base. The runtime supplies mapped windows;
/// tests supply fixture register files.
pub struct WindowSet {
    windows: Vec<(u64, Box<dyn Mmio + Send>)>,
}

impl core::fmt::Debug for WindowSet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WindowSet")
            .field("windows", &self.windows.len())
            .finish()
    }
}

impl WindowSet {
    /// An empty set; add one window per planned
    /// controller.
    pub fn new() -> Self {
        Self {
            windows: Vec::new(),
        }
    }

    /// Add the window for controller `base`.
    pub fn add(&mut self, base: u64, window: Box<dyn Mmio + Send>) {
        self.windows.push((base, window));
    }

    fn controller(&mut self, planned: &PlannedController) -> Result<Controller<'_>, WireError> {
        let window = self
            .windows
            .iter_mut()
            .find(|(base, _)| *base == planned.desc.base)
            .map(|(_, w)| w)
            .ok_or(WireError::MissingWindow {
                base: planned.desc.base,
            })?;
        Ok(Controller::new(planned.desc, &mut **window))
    }

    fn planned<'p>(
        &self,
        plan: &'p WiringPlan,
        base: u64,
    ) -> Result<&'p PlannedController, WireError> {
        plan.controllers
            .iter()
            .find(|c| c.desc.base == base)
            .ok_or(WireError::MissingWindow { base })
    }
}

impl Default for WindowSet {
    fn default() -> Self {
        Self::new()
    }
}

/// Apply the plan's pinmux states, configure every button
/// EINT both-edges and masked, ack stale pending, and
/// read the probe-time raw pin levels in DT order. On
/// error every EINT the plan names is masked again
/// before returning, so a partial configure never leaves
/// a live interrupt behind.
pub fn configure(plan: &WiringPlan, windows: &mut WindowSet) -> Result<Vec<bool>, WireError> {
    match configure_inner(plan, windows) {
        Ok(levels) => Ok(levels),
        Err(e) => {
            let _ = set_masked(plan, windows, true);
            Err(e)
        }
    }
}

fn configure_inner(plan: &WiringPlan, windows: &mut WindowSet) -> Result<Vec<bool>, WireError> {
    for planned in &plan.states {
        let owner = *windows.planned(plan, planned.controller_base)?;
        windows.controller(&owner)?.apply_state(&planned.state)?;
    }
    for key in &plan.keys {
        let owner = *windows.planned(plan, key.admitted.controller_base)?;
        let mut ctrl = windows.controller(&owner)?;
        let pin = key.admitted.pin as u8;
        // eint_configure masks first, then sets trigger +
        // EINT function; ack drops any edge latched while
        // the pinmux state was being applied.
        ctrl.eint_configure(&key.admitted.bank, pin, Trigger::EdgeBoth)?;
        ctrl.eint_ack(&key.admitted.bank, pin)?;
    }
    read_levels(plan, windows)
}

/// Read every button's raw pin level in DT order.
pub fn read_levels(plan: &WiringPlan, windows: &mut WindowSet) -> Result<Vec<bool>, WireError> {
    let mut levels = Vec::with_capacity(plan.keys.len());
    for key in &plan.keys {
        let owner = *windows.planned(plan, key.admitted.controller_base)?;
        let ctrl = windows.controller(&owner)?;
        levels.push(ctrl.gpio_read(&key.admitted.bank, key.admitted.pin as u8)?);
    }
    Ok(levels)
}

/// Mask or unmask every button EINT. Masking is the
/// suspend/failure direction and is attempted for every
/// key even if one refuses.
pub fn set_masked(
    plan: &WiringPlan,
    windows: &mut WindowSet,
    masked: bool,
) -> Result<(), WireError> {
    let mut first_err: Option<WireError> = None;
    for key in &plan.keys {
        let result = (|| {
            let owner = *windows.planned(plan, key.admitted.controller_base)?;
            let mut ctrl = windows.controller(&owner)?;
            let pin = key.admitted.pin as u8;
            if masked {
                ctrl.eint_mask(&key.admitted.bank, pin)?;
            } else {
                // Ack before unmask so a stale latched edge
                // does not fire as a phantom press; a real
                // held button is already in the consumer's
                // probe/resume levels.
                ctrl.eint_ack(&key.admitted.bank, pin)?;
                ctrl.eint_unmask(&key.admitted.bank, pin)?;
            }
            Ok::<(), WireError>(())
        })();
        if let Err(e) = result {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Ack one button's EINT pending bit (IRQ handler path).
/// Out-of-range indices refuse instead of panicking.
pub fn ack_key(plan: &WiringPlan, windows: &mut WindowSet, index: usize) -> Result<(), WireError> {
    let key = plan.keys.get(index).ok_or(WireError::InvalidPin {
        bank: String::new(),
        pin: index as u32,
    })?;
    let owner = *windows.planned(plan, key.admitted.controller_base)?;
    let mut ctrl = windows.controller(&owner)?;
    ctrl.eint_ack(&key.admitted.bank, key.admitted.pin as u8)?;
    Ok(())
}

/// Evdev capabilities for the wired device: one `EV_KEY`
/// code per admitted button, host bus, no invented
/// vendor/product identity. No `EV_REP`: the description
/// carries no repeat property and Linux gpio-keys only
/// enables softrepeat when asked.
pub fn evdev_caps(plan: &WiringPlan) -> DeviceCaps {
    let mut caps = DeviceCaps::new();
    caps.set_identity(
        "gpio-keys",
        "gpio-keys/input0",
        "",
        InputId::new(bus::HOST, 0, 0, 0),
    );
    for key in &plan.keys {
        caps.add_key(key.admitted.code);
    }
    caps
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;
    use narf_pinctrl::gs201::{controller_by_base, DtBank, GpioKey};

    /// Fixture register file: 0x1000 bytes of u32s.
    #[derive(Debug)]
    struct Fixture {
        regs: Vec<u32>,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                regs: vec![0; 0x400],
            }
        }
    }

    impl Mmio for Fixture {
        fn read32(&self, offset: u32) -> u32 {
            self.regs[(offset / 4) as usize]
        }
        fn write32(&mut self, offset: u32, value: u32) {
            self.regs[(offset / 4) as usize] = value;
        }
    }

    fn dt_controller(base: u64, bank: &str, bank_phandle: u32, nr_irqs: usize) -> DtController {
        let desc = controller_by_base(base).unwrap();
        let bank_desc = desc.banks.iter().find(|b| b.name == bank).unwrap();
        DtController {
            node: alloc::format!("pinctrl@{base:x}"),
            path: alloc::format!("/pinctrl@{base:x}"),
            base,
            size: 0x1000,
            phandle: Some(1),
            wakeup_eint: true,
            nr_interrupts: 0,
            banks: vec![DtBank {
                name: bank.to_string(),
                path: alloc::format!("/pinctrl@{base:x}/{bank}"),
                phandle: Some(bank_phandle),
                gpio_cells: Some(2),
                interrupt_cells: Some(3),
                nr_interrupts: nr_irqs,
                desc: Some(bank_desc),
            }],
            states: vec![],
            desc: Some(desc),
        }
    }

    fn state(name: &str, phandle: u32, pin_ref: &str, function: u32, pud: u32) -> PinState {
        PinState {
            name: name.to_string(),
            phandle: Some(phandle),
            pins: vec![narf_pinctrl::gs201::parse_pin_ref(pin_ref).unwrap()],
            function: Some(function),
            pud: Some(pud),
            drv: Some(0),
            value: None,
            con_pdn: None,
            pud_pdn: None,
        }
    }

    /// Panther shape: volume-down gpa10-1 (alive), volume-up
    /// gpa8-5 (far-alive), key states function 15.
    fn panther() -> (GpioKeys, Vec<DtController>) {
        let mut alive = dt_controller(0x180d_0000, "gpa10", 102, 2);
        alive.states = vec![
            state("key-voldown", 42, "gpa10-1", 15, 3),
            state("key-power", 44, "gpa10-0", 15, 3),
        ];
        let mut far = dt_controller(0x180e_0000, "gpa8", 111, 8);
        far.states = vec![state("key-volup", 43, "gpa8-5", 15, 0)];
        let described = GpioKeys {
            keys: vec![
                GpioKey {
                    label: Some("gpio-keys: KEY_VOLUMEDOWN".to_string()),
                    code: Some(114),
                    gpio_phandle: 102,
                    pin: 1,
                    flags: 15,
                    wakeup_source: true,
                    debounce_ms: None,
                },
                GpioKey {
                    label: Some("gpio-keys: KEY_VOLUMEUP".to_string()),
                    code: Some(115),
                    gpio_phandle: 111,
                    pin: 5,
                    flags: 15,
                    wakeup_source: true,
                    debounce_ms: None,
                },
            ],
            pinctrl_names: vec!["default".to_string()],
            pinctrl_0: vec![42, 43, 44],
        };
        (described, vec![alive, far])
    }

    #[test]
    fn panther_plan_wires_both_volume_keys() {
        let (described, controllers) = panther();
        let plan = plan_wiring(&described, &controllers).unwrap();
        assert_eq!(plan.keys.len(), 2);
        assert_eq!(plan.keys[0].wakeup_eint, 43);
        assert_eq!(plan.keys[1].wakeup_eint, 61);
        assert_eq!(plan.keys[0].bank_path, "/pinctrl@180d0000/gpa10");
        assert_eq!(plan.keys[1].bank_path, "/pinctrl@180e0000/gpa8");
        assert_eq!(plan.states.len(), 3);
        assert_eq!(plan.controllers.len(), 2);
        assert!(plan.any_wakeup_source());
        assert_eq!(plan.power, PowerKeySource::NotGpio);
        let caps = evdev_caps(&plan);
        assert_eq!(caps.name, "gpio-keys");
        assert!(caps.keybit.get(114));
        assert!(caps.keybit.get(115));
        assert!(!caps.keybit.get(116), "power is PMIC, not advertised");
    }

    #[test]
    fn configure_applies_pinmux_eint_and_reads_levels() {
        let (described, controllers) = panther();
        let plan = plan_wiring(&described, &controllers).unwrap();
        let mut windows = WindowSet::new();
        // Idle active-low buttons read high: preset DAT bits
        // through a shared fixture the test keeps handles to
        // via re-reading after configure is not possible, so
        // preset by configuring over preloaded windows.
        let mut alive = Fixture::new();
        let gpa10 = controller_by_base(0x180d_0000)
            .unwrap()
            .banks
            .iter()
            .find(|b| b.name == "gpa10")
            .unwrap();
        alive.regs[((gpa10.pctl_offset + 4) / 4) as usize] = 0b11;
        windows.add(0x180d_0000, Box::new(alive));
        let mut far = Fixture::new();
        let gpa8 = controller_by_base(0x180e_0000)
            .unwrap()
            .banks
            .iter()
            .find(|b| b.name == "gpa8")
            .unwrap();
        far.regs[((gpa8.pctl_offset + 4) / 4) as usize] = 1 << 5;
        windows.add(0x180e_0000, Box::new(far));

        let levels = configure(&plan, &mut windows).unwrap();
        assert_eq!(levels, vec![true, true], "idle high, not held");

        // EINT masked after configure; unmask clears EMASK.
        set_masked(&plan, &mut windows, false).unwrap();
        let levels = read_levels(&plan, &mut windows).unwrap();
        assert_eq!(levels, vec![true, true]);
        ack_key(&plan, &mut windows, 0).unwrap();
        assert!(ack_key(&plan, &mut windows, 99).is_err());
        set_masked(&plan, &mut windows, true).unwrap();
    }

    #[test]
    fn plan_refuses_unwirable_descriptions() {
        let (described, controllers) = panther();

        // Unresolved state phandle.
        let mut d = described.clone();
        d.pinctrl_0 = vec![42, 999];
        assert!(matches!(
            plan_wiring(&d, &controllers),
            Err(WireError::UnresolvedState { phandle: 999 })
        ));

        // pinctrl-0 not named default.
        let mut d = described.clone();
        d.pinctrl_names = vec!["sleep".to_string()];
        assert!(matches!(
            plan_wiring(&d, &controllers),
            Err(WireError::NotDefaultState)
        ));

        // No state covers volume-up.
        let mut d = described.clone();
        d.pinctrl_0 = vec![42];
        assert!(matches!(
            plan_wiring(&d, &controllers),
            Err(WireError::PinNotInState { .. })
        ));

        // Interrupt list not per-pin.
        let mut c = controllers.clone();
        c[1].banks[0].nr_interrupts = 1;
        assert!(matches!(
            plan_wiring(&described, &c),
            Err(WireError::IrqCountMismatch { .. })
        ));

        // Covering state states a non-EINT function.
        let mut c = controllers.clone();
        c[0].states[0].function = Some(0);
        assert!(matches!(
            plan_wiring(&described, &c),
            Err(WireError::StateFunctionNotEint { .. })
        ));

        // Conflicting co-applied states.
        let mut c = controllers.clone();
        c[0].states
            .push(state("key-voldown-alt", 45, "gpa10-1", 15, 0));
        let mut d = described.clone();
        d.pinctrl_0 = vec![42, 43, 45];
        assert!(matches!(plan_wiring(&d, &c), Err(WireError::Audit(_))));

        // Window smaller than the EINT registers.
        let mut c = controllers.clone();
        c[0].size = 0x100;
        assert!(matches!(
            plan_wiring(&described, &c),
            Err(WireError::WindowTooSmall { .. })
        ));
    }
}
