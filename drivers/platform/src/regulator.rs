// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Regulator framework core (issue #1053, slice 1).
//!
//! Drivers used to assume rails exist: SDHCI flipped its signalling
//! bit and hoped the I/O rail followed, PHY power was firmware's
//! problem, USB VBUS was always on. This is the consumer/provider
//! core those drivers ask instead, shaped after Linux's regulator
//! framework (`drivers/regulator/`): providers register a rail
//! with constraints, consumers resolve it by supply name and
//! enable/disable refcounted, voltage requests are intersected
//! with the board constraints before the provider sees them.
//!
//! Slice 1 is the core plus `regulator-fixed` (always-on or
//! switched fixed rail). Remainder: DT `*-supply` resolution at
//! probe, PMIC providers over I2C/SPMI, SCMI voltage-domain
//! provider (#1051), and the first consumers (SD/eMMC I/O voltage,
//! Ethernet PHY power, USB VBUS, panel/backlight).

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RegulatorError {
    /// No rail registered under that supply name.
    NotFound,
    /// A rail with that name is already registered.
    Duplicate,
    /// Constraints or request are empty/inverted.
    InvalidRange,
    /// Requested voltage lies outside the board constraints.
    OutOfRange,
    /// Disable without a matching enable.
    UnbalancedDisable,
    /// Provider refused (bus error, unsupported operation).
    Provider,
}

/// Board constraints for one rail (Linux `regulator_init_data`
/// constraints): the voltage window consumers may ask for, and
/// whether the rail must never turn off.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Constraints {
    pub min_uv: u32,
    pub max_uv: u32,
    /// Never disable the provider, whatever consumers do.
    pub always_on: bool,
    /// Enable at registration (firmware left it on / boot needs it).
    pub boot_on: bool,
}

impl Constraints {
    pub const fn fixed(uv: u32) -> Self {
        Self {
            min_uv: uv,
            max_uv: uv,
            always_on: false,
            boot_on: false,
        }
    }

    fn validate(&self) -> Result<(), RegulatorError> {
        if self.min_uv == 0 || self.min_uv > self.max_uv {
            return Err(RegulatorError::InvalidRange);
        }
        Ok(())
    }
}

/// A rail provider: fixed, PMIC, SCMI voltage domain, GPIO-switched.
pub trait RegulatorProvider: Send {
    fn enable(&mut self) -> Result<(), RegulatorError>;
    fn disable(&mut self) -> Result<(), RegulatorError>;
    /// Set output within `[min_uv, max_uv]`, returning the actual
    /// voltage chosen. Providers with discrete steps pick the
    /// lowest step inside the window.
    fn set_voltage_uv(&mut self, min_uv: u32, max_uv: u32) -> Result<u32, RegulatorError>;
    fn voltage_uv(&self) -> u32;
    fn is_enabled(&self) -> bool;
}

/// `regulator-fixed`: a rail at one voltage, optionally switched.
/// The first provider on most boards and the fixture provider here.
#[derive(Debug)]
pub struct FixedRegulator {
    uv: u32,
    enabled: bool,
    /// Switch callback stand-in: counts transitions so tests (and
    /// later a GPIO consumer) can see the rail actually toggled.
    pub transitions: u32,
}

impl FixedRegulator {
    pub const fn new(uv: u32, boot_enabled: bool) -> Self {
        Self {
            uv,
            enabled: boot_enabled,
            transitions: 0,
        }
    }
}

impl RegulatorProvider for FixedRegulator {
    fn enable(&mut self) -> Result<(), RegulatorError> {
        if !self.enabled {
            self.enabled = true;
            self.transitions += 1;
        }
        Ok(())
    }

    fn disable(&mut self) -> Result<(), RegulatorError> {
        if self.enabled {
            self.enabled = false;
            self.transitions += 1;
        }
        Ok(())
    }

    fn set_voltage_uv(&mut self, min_uv: u32, max_uv: u32) -> Result<u32, RegulatorError> {
        if (min_uv..=max_uv).contains(&self.uv) {
            Ok(self.uv)
        } else {
            Err(RegulatorError::OutOfRange)
        }
    }

    fn voltage_uv(&self) -> u32 {
        self.uv
    }

    fn is_enabled(&self) -> bool {
        self.enabled
    }
}

/// Opaque consumer handle to a registered rail.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RegulatorId(usize);

struct Entry {
    name: String,
    provider: Box<dyn RegulatorProvider>,
    constraints: Constraints,
    enable_count: u32,
}

impl core::fmt::Debug for Entry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Entry")
            .field("name", &self.name)
            .field("constraints", &self.constraints)
            .field("enable_count", &self.enable_count)
            .finish_non_exhaustive()
    }
}

/// The rail registry. One per system in production (behind the
/// platform lock the probe path owns); a plain value here so the
/// core is fixture-testable without globals.
#[derive(Debug, Default)]
pub struct RegulatorRegistry {
    entries: Vec<Entry>,
}

impl RegulatorRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a rail under its supply name (the DT `*-supply`
    /// stem, e.g. `"vqmmc"`). `boot_on`/`always_on` rails are
    /// enabled at registration; a provider that refuses that
    /// enable fails the registration rather than registering a
    /// rail that is silently off.
    pub fn register(
        &mut self,
        name: &str,
        mut provider: Box<dyn RegulatorProvider>,
        constraints: Constraints,
    ) -> Result<RegulatorId, RegulatorError> {
        constraints.validate()?;
        if self.entries.iter().any(|e| e.name == name) {
            return Err(RegulatorError::Duplicate);
        }
        if constraints.boot_on || constraints.always_on {
            provider.enable()?;
        }
        self.entries.push(Entry {
            name: String::from(name),
            provider,
            constraints,
            enable_count: 0,
        });
        Ok(RegulatorId(self.entries.len() - 1))
    }

    /// Resolve a supply name to a consumer handle.
    pub fn get(&self, name: &str) -> Result<RegulatorId, RegulatorError> {
        self.entries
            .iter()
            .position(|e| e.name == name)
            .map(RegulatorId)
            .ok_or(RegulatorError::NotFound)
    }

    fn entry_mut(&mut self, id: RegulatorId) -> Result<&mut Entry, RegulatorError> {
        self.entries.get_mut(id.0).ok_or(RegulatorError::NotFound)
    }

    fn entry(&self, id: RegulatorId) -> Result<&Entry, RegulatorError> {
        self.entries.get(id.0).ok_or(RegulatorError::NotFound)
    }

    /// Refcounted enable: the provider is enabled on the 0→1 edge
    /// only, so two consumers sharing a rail cannot turn it off
    /// under each other.
    pub fn enable(&mut self, id: RegulatorId) -> Result<(), RegulatorError> {
        let entry = self.entry_mut(id)?;
        if entry.enable_count == 0 && !entry.constraints.always_on {
            entry.provider.enable()?;
        }
        entry.enable_count += 1;
        Ok(())
    }

    /// Refcounted disable: the provider is disabled on the 1→0
    /// edge, unless the rail is `always_on`. Unbalanced disables
    /// are an error, never a silent underflow.
    pub fn disable(&mut self, id: RegulatorId) -> Result<(), RegulatorError> {
        let entry = self.entry_mut(id)?;
        if entry.enable_count == 0 {
            return Err(RegulatorError::UnbalancedDisable);
        }
        entry.enable_count -= 1;
        if entry.enable_count == 0 && !entry.constraints.always_on {
            entry.provider.disable()?;
        }
        Ok(())
    }

    pub fn is_enabled(&self, id: RegulatorId) -> Result<bool, RegulatorError> {
        let entry = self.entry(id)?;
        Ok(entry.enable_count > 0 || entry.constraints.always_on || entry.provider.is_enabled())
    }

    pub fn enable_count(&self, id: RegulatorId) -> Result<u32, RegulatorError> {
        Ok(self.entry(id)?.enable_count)
    }

    /// Request a voltage window. The window is intersected with
    /// the board constraints first; an empty intersection is
    /// refused before the provider is touched, so a consumer can
    /// never ask a rail outside what the board allows.
    pub fn set_voltage_uv(
        &mut self,
        id: RegulatorId,
        min_uv: u32,
        max_uv: u32,
    ) -> Result<u32, RegulatorError> {
        if min_uv == 0 || min_uv > max_uv {
            return Err(RegulatorError::InvalidRange);
        }
        let entry = self.entry_mut(id)?;
        let lo = min_uv.max(entry.constraints.min_uv);
        let hi = max_uv.min(entry.constraints.max_uv);
        if lo > hi {
            return Err(RegulatorError::OutOfRange);
        }
        entry.provider.set_voltage_uv(lo, hi)
    }

    pub fn voltage_uv(&self, id: RegulatorId) -> Result<u32, RegulatorError> {
        Ok(self.entry(id)?.provider.voltage_uv())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry_with_vqmmc() -> (RegulatorRegistry, RegulatorId) {
        let mut reg = RegulatorRegistry::new();
        let id = reg
            .register(
                "vqmmc",
                Box::new(FixedRegulator::new(1_800_000, false)),
                Constraints {
                    min_uv: 1_700_000,
                    max_uv: 1_950_000,
                    always_on: false,
                    boot_on: false,
                },
            )
            .expect("register");
        (reg, id)
    }

    #[test]
    fn enable_is_refcounted_and_unbalanced_disable_refuses() {
        let (mut reg, id) = registry_with_vqmmc();
        assert_eq!(reg.get("vqmmc"), Ok(id));
        assert_eq!(reg.get("vmmc"), Err(RegulatorError::NotFound));
        assert!(!reg.is_enabled(id).unwrap());
        reg.enable(id).unwrap();
        reg.enable(id).unwrap();
        assert!(reg.is_enabled(id).unwrap());
        reg.disable(id).unwrap();
        assert!(reg.is_enabled(id).unwrap()); // second consumer holds it
        reg.disable(id).unwrap();
        assert!(!reg.is_enabled(id).unwrap());
        assert_eq!(reg.disable(id), Err(RegulatorError::UnbalancedDisable));
    }

    #[test]
    fn voltage_requests_are_clamped_to_board_constraints() {
        let (mut reg, id) = registry_with_vqmmc();
        // Inside the window: fixed rail answers its voltage.
        assert_eq!(reg.set_voltage_uv(id, 1_800_000, 1_800_000), Ok(1_800_000));
        // Overlapping window intersects to a range containing 1.8 V.
        assert_eq!(reg.set_voltage_uv(id, 1_600_000, 1_900_000), Ok(1_800_000));
        // 3.3 V on a 1.8 V rail: refused before the provider.
        assert_eq!(
            reg.set_voltage_uv(id, 3_300_000, 3_300_000),
            Err(RegulatorError::OutOfRange)
        );
        assert_eq!(
            reg.set_voltage_uv(id, 2_000_000, 1_000_000),
            Err(RegulatorError::InvalidRange)
        );
        assert_eq!(reg.voltage_uv(id), Ok(1_800_000));
    }

    #[test]
    fn always_on_and_duplicate_and_bad_constraints() {
        let mut reg = RegulatorRegistry::new();
        let id = reg
            .register(
                "vdd_core",
                Box::new(FixedRegulator::new(900_000, false)),
                Constraints {
                    always_on: true,
                    ..Constraints::fixed(900_000)
                },
            )
            .expect("register");
        assert!(reg.is_enabled(id).unwrap());
        reg.enable(id).unwrap();
        reg.disable(id).unwrap();
        assert!(reg.is_enabled(id).unwrap()); // always_on survives
        assert_eq!(
            reg.register(
                "vdd_core",
                Box::new(FixedRegulator::new(900_000, false)),
                Constraints::fixed(900_000),
            ),
            Err(RegulatorError::Duplicate)
        );
        assert_eq!(
            reg.register(
                "bad",
                Box::new(FixedRegulator::new(0, false)),
                Constraints::fixed(0),
            ),
            Err(RegulatorError::InvalidRange)
        );
    }
}

// ── Device-tree binding surface (#1053 remainder) ────────────────

/// Extract the consumer supply name from a DT property name:
/// `vmmc-supply` → `vmmc`, `phy-supply` → `phy` (Linux regulator
/// binding convention). Rejects non-supply properties, an empty
/// supply name, and names with characters a DT property cannot
/// carry in this position.
pub fn supply_name_from_property(property: &str) -> Option<&str> {
    let name = property.strip_suffix("-supply")?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(name)
}

/// `regulator-fixed` DT properties (Linux
/// `Documentation/devicetree/bindings/regulator/fixed-regulator.yaml`):
/// the subset the fixed provider needs at probe.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FixedRegulatorProps {
    pub microvolt: u32,
    pub always_on: bool,
    pub boot_on: bool,
    pub startup_delay_us: u32,
}

impl FixedRegulatorProps {
    /// Lower to board constraints; a zero microvolt rail is a
    /// board-description error, not a 0 V regulator.
    pub fn constraints(self) -> Result<Constraints, RegulatorError> {
        if self.microvolt == 0 {
            return Err(RegulatorError::InvalidRange);
        }
        Ok(Constraints {
            min_uv: self.microvolt,
            max_uv: self.microvolt,
            always_on: self.always_on,
            boot_on: self.boot_on,
        })
    }

    pub fn provider(self) -> FixedRegulator {
        FixedRegulator::new(self.microvolt, self.boot_on)
    }
}

#[cfg(test)]
mod dt_binding_tests {
    use super::*;

    #[test]
    fn supply_property_names_parse() {
        assert_eq!(supply_name_from_property("vmmc-supply"), Some("vmmc"));
        assert_eq!(supply_name_from_property("phy-supply"), Some("phy"));
        assert_eq!(supply_name_from_property("vbus-supply"), Some("vbus"));
        assert_eq!(supply_name_from_property("-supply"), None);
        assert_eq!(supply_name_from_property("regulator-name"), None);
        assert_eq!(supply_name_from_property("vmmc supply"), None);
    }

    #[test]
    fn fixed_props_lower_to_constraints() {
        let props = FixedRegulatorProps {
            microvolt: 3_300_000,
            always_on: false,
            boot_on: true,
            startup_delay_us: 100,
        };
        let constraints = props.constraints().expect("constraints");
        assert_eq!(constraints.min_uv, 3_300_000);
        assert!(constraints.boot_on && !constraints.always_on);
        assert!(props.provider().is_enabled());

        let bad = FixedRegulatorProps {
            microvolt: 0,
            ..props
        };
        assert_eq!(bad.constraints(), Err(RegulatorError::InvalidRange));
    }
}

// ── Discrete-step voltage selection (#1053) ──────────────────────

/// A provider with discrete voltage steps (PMIC buck/LDO): pick
/// the lowest step inside the requested window, the Linux
/// `regulator_list_voltage`/`set_voltage` selection rule. Steps
/// are `min_uv + n * step_uv` up to `max_uv`. `None` when no step
/// lands in `[want_min_uv, want_max_uv]` intersected with the
/// board constraints — never round outside the window.
pub fn select_step_voltage(
    constraints: Constraints,
    step_uv: u32,
    want_min_uv: u32,
    want_max_uv: u32,
) -> Option<u32> {
    if step_uv == 0 || constraints.validate().is_err() {
        return None;
    }
    let lo = constraints.min_uv.max(want_min_uv);
    let hi = constraints.max_uv.min(want_max_uv);
    if lo > hi {
        return None;
    }
    // First step at or above `lo`.
    let offset = lo - constraints.min_uv;
    let steps = offset.div_ceil(step_uv);
    let chosen = constraints
        .min_uv
        .checked_add(steps.checked_mul(step_uv)?)?;
    (chosen <= hi).then_some(chosen)
}

#[cfg(test)]
mod regulator_step_select_tests {
    use super::*;

    #[test]
    fn step_selection_stays_in_window() {
        let c = Constraints {
            min_uv: 800_000,
            max_uv: 1_200_000,
            always_on: false,
            boot_on: false,
        };
        // Steps every 25 mV from 800 mV: 1.0 V window picks 1.0 V.
        assert_eq!(
            select_step_voltage(c, 25_000, 990_000, 1_050_000),
            Some(1_000_000)
        );
        // Window between steps: refuse, do not round out.
        assert_eq!(select_step_voltage(c, 25_000, 1_001_000, 1_024_000), None);
        // Window clipped by constraints.
        assert_eq!(select_step_voltage(c, 25_000, 0, 810_000), Some(800_000));
        assert_eq!(select_step_voltage(c, 0, 0, 2_000_000), None);
    }
}
