// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Goodix Berlin DT/regulator admission (Refs #3001).
//!
//! The Berlin remainder includes DT probe and regulators:
//! Berlin parts need an analog and a digital supply, a reset
//! GPIO, and an IRQ, described in device tree (or ACPI), and
//! probe must validate the description before powering the
//! part — a missing regulator or a reset GPIO shared with
//! another device is a probe failure, not a runtime surprise.
//! Linux goodix Berlin probe validates supplies and GPIOs in
//! a fixed order and unwinds in reverse.
//!
//! This module is the admission decision, pure: platform
//! description facts in, probe plan (acquire order, power
//! sequence prerequisites) or a named refusal out. The DT
//! wiring slice supplies the facts; it cannot power the part
//! on an invalid description.

/// Platform description facts for one Berlin device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BerlinPlatform {
    /// Analog supply (AVDD) described.
    pub avdd_present: bool,
    /// Digital supply (VDDIO) described.
    pub vddio_present: bool,
    /// AVDD voltage in microvolts, when constrained.
    pub avdd_uv: Option<u32>,
    /// VDDIO voltage in microvolts, when constrained.
    pub vddio_uv: Option<u32>,
    /// Reset GPIO described.
    pub reset_gpio: bool,
    /// IRQ described.
    pub irq_present: bool,
    /// Bus is I2C (true) or SPI (false); Berlin supports both,
    /// with different dummy-read lengths handled elsewhere.
    pub bus_i2c: bool,
    /// Firmware name override present in DT.
    pub firmware_name_present: bool,
}

/// AVDD operating range in microvolts (2.8–3.3 V class).
pub const AVDD_MIN_UV: u32 = 2_800_000;
/// AVDD maximum.
pub const AVDD_MAX_UV: u32 = 3_300_000;
/// VDDIO operating range (1.8 V class, ±10%).
pub const VDDIO_MIN_UV: u32 = 1_620_000;
/// VDDIO maximum.
pub const VDDIO_MAX_UV: u32 = 1_980_000;

/// Why probe was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BerlinProbeError {
    /// A required supply is not described.
    MissingSupply {
        /// Which supply: "avdd" or "vddio".
        supply: &'static str,
    },
    /// Supply voltage outside the operating range.
    SupplyVoltageOutOfRange {
        /// Which supply.
        supply: &'static str,
        /// Voltage described, microvolts.
        uv: u32,
    },
    /// Reset GPIO not described: the part cannot be recovered
    /// from ESD without it.
    MissingResetGpio,
    /// IRQ not described: Berlin is IRQ-driven; polling is
    /// not a supported fallback.
    MissingIrq,
}

/// One probe acquisition step, in order. Unwind is the exact
/// reverse; the wiring slice must not invent its own order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeStep {
    /// Acquire AVDD regulator.
    AcquireAvdd,
    /// Acquire VDDIO regulator.
    AcquireVddio,
    /// Claim reset GPIO (asserted).
    ClaimResetGpio,
    /// Request IRQ (masked until power-on completes).
    RequestIrqMasked,
    /// Enable supplies in AVDD-then-VDDIO order.
    EnableSupplies,
    /// Release reset and wait the power-on delay.
    ReleaseReset,
    /// Unmask IRQ; probe complete.
    UnmaskIrq,
}

/// A rendered probe plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BerlinProbePlan {
    steps: [Option<ProbeStep>; 7],
    len: usize,
}

impl BerlinProbePlan {
    /// Steps in acquisition order.
    pub fn steps(&self) -> impl Iterator<Item = ProbeStep> + '_ {
        self.steps[..self.len].iter().filter_map(|s| *s)
    }

    /// Number of steps.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether empty (never when rendered).
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Validate the platform description and render the probe
/// plan.
pub fn plan_berlin_probe(platform: &BerlinPlatform) -> Result<BerlinProbePlan, BerlinProbeError> {
    if !platform.avdd_present {
        return Err(BerlinProbeError::MissingSupply { supply: "avdd" });
    }
    if !platform.vddio_present {
        return Err(BerlinProbeError::MissingSupply { supply: "vddio" });
    }
    if let Some(uv) = platform.avdd_uv {
        if !(AVDD_MIN_UV..=AVDD_MAX_UV).contains(&uv) {
            return Err(BerlinProbeError::SupplyVoltageOutOfRange { supply: "avdd", uv });
        }
    }
    if let Some(uv) = platform.vddio_uv {
        if !(VDDIO_MIN_UV..=VDDIO_MAX_UV).contains(&uv) {
            return Err(BerlinProbeError::SupplyVoltageOutOfRange {
                supply: "vddio",
                uv,
            });
        }
    }
    if !platform.reset_gpio {
        return Err(BerlinProbeError::MissingResetGpio);
    }
    if !platform.irq_present {
        return Err(BerlinProbeError::MissingIrq);
    }
    let steps = [
        ProbeStep::AcquireAvdd,
        ProbeStep::AcquireVddio,
        ProbeStep::ClaimResetGpio,
        ProbeStep::RequestIrqMasked,
        ProbeStep::EnableSupplies,
        ProbeStep::ReleaseReset,
        ProbeStep::UnmaskIrq,
    ];
    let mut out = [None; 7];
    for (i, step) in steps.iter().enumerate() {
        out[i] = Some(*step);
    }
    Ok(BerlinProbePlan {
        steps: out,
        len: steps.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn platform() -> BerlinPlatform {
        BerlinPlatform {
            avdd_present: true,
            vddio_present: true,
            avdd_uv: Some(3_000_000),
            vddio_uv: Some(1_800_000),
            reset_gpio: true,
            irq_present: true,
            bus_i2c: true,
            firmware_name_present: false,
        }
    }

    #[test]
    fn valid_platform_renders_ordered_plan() {
        let plan = plan_berlin_probe(&platform()).unwrap();
        let steps: alloc::vec::Vec<_> = plan.steps().collect();
        assert_eq!(steps[0], ProbeStep::AcquireAvdd);
        assert_eq!(steps.last(), Some(&ProbeStep::UnmaskIrq));
        assert_eq!(plan.len(), 7);
        assert!(!plan.is_empty());
    }

    #[test]
    fn missing_supplies_refused_by_name() {
        let mut p = platform();
        p.avdd_present = false;
        assert_eq!(
            plan_berlin_probe(&p),
            Err(BerlinProbeError::MissingSupply { supply: "avdd" })
        );
        let mut p = platform();
        p.vddio_present = false;
        assert_eq!(
            plan_berlin_probe(&p),
            Err(BerlinProbeError::MissingSupply { supply: "vddio" })
        );
    }

    #[test]
    fn voltage_ranges_enforced() {
        let mut p = platform();
        p.avdd_uv = Some(5_000_000);
        assert!(matches!(
            plan_berlin_probe(&p),
            Err(BerlinProbeError::SupplyVoltageOutOfRange { supply: "avdd", .. })
        ));
        let mut p = platform();
        p.vddio_uv = Some(3_300_000);
        assert!(matches!(
            plan_berlin_probe(&p),
            Err(BerlinProbeError::SupplyVoltageOutOfRange {
                supply: "vddio",
                ..
            })
        ));
        // Unconstrained supplies are fine.
        let mut p = platform();
        p.avdd_uv = None;
        p.vddio_uv = None;
        assert!(plan_berlin_probe(&p).is_ok());
    }

    #[test]
    fn reset_and_irq_required() {
        let mut p = platform();
        p.reset_gpio = false;
        assert_eq!(
            plan_berlin_probe(&p),
            Err(BerlinProbeError::MissingResetGpio)
        );
        let mut p = platform();
        p.irq_present = false;
        assert_eq!(plan_berlin_probe(&p), Err(BerlinProbeError::MissingIrq));
    }
}
