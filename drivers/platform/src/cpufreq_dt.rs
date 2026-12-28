// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2012 Freescale Semiconductor, Inc.
// Copyright (C) 2014 Linaro.
// Viresh Kumar <viresh.kumar@linaro.org>
// Copyright (C) 2019, Nicolas Saenz Julienne <nsaenzjulienne@suse.de>
// Linux sources for portions of this file:
// - drivers/cpufreq/cpufreq-dt.c, cpufreq-dt-platdev.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/cpufreq/cpufreq-dt.c
// - drivers/cpufreq/raspberrypi-cpufreq.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/cpufreq/raspberrypi-cpufreq.c
// - drivers/opp/core.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/opp/core.c
//   Original authors: Nishanth Menon, Romit Dasgupta, Kevin Hilman
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28.

//! cpufreq-dt: CPUs with a clock and, mostly, a voltage of their own, and a table of
//! operating points in the devicetree.
//!
//! The clock is the first of the `clocks` of a CPU, the regulator its `cpu-supply`.
//! Both come from whoever registered them with `narf_clk` and `narf_regulator`: fixed
//! clocks, the clocks of SCMI firmware, those of the Raspberry Pi's firmware, and
//! what modules bring. A machine whose clock controller has no driver gets no
//! policies.
//!
//! The Raspberry Pi has no operating points in its devicetree. Its firmware says from
//! where to where the clock goes, and looks after the voltage (`raspberrypi-cpufreq`).

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_bus::of_cpu;
use narf_bus::opp::{OppData, OppTable, Supply};
use narf_clk::{Clock, ClockError};
use narf_firmware_fdt as fdt;
use narf_lib::cpumask::CpuMask;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::cpufreq_policy::{
    self, CpuFreqError, CpuPolicy, Driver, Flags, Frequency, PolicyOps, Setup,
    DEFAULT_TRANSITION_LATENCY_NS,
};
use narf_power::energy_model::opp::{self, CpuGroup};
use narf_regulator::{Regulator, RegulatorError};

use crate::bcm2835_mbox::{ClockId, FIRMWARE_CLOCKS_COMPATIBLE};

/// `allowlist`: machines that have always had this driver, most of them with
/// `operating-points`. `samsung,exynos5800` is there without the big.LITTLE
/// switcher, which only exists for 32 bits.
const ALLOWED: &[&str] = &[
    "allwinner,sun4i-a10",
    "allwinner,sun5i-a10s",
    "allwinner,sun5i-a13",
    "allwinner,sun5i-r8",
    "allwinner,sun6i-a31",
    "allwinner,sun6i-a31s",
    "allwinner,sun7i-a20",
    "allwinner,sun8i-a23",
    "allwinner,sun8i-a83t",
    "allwinner,sun8i-h3",
    "apm,xgene-shadowcat",
    "arm,integrator-ap",
    "arm,integrator-cp",
    "hisilicon,hi3660",
    "fsl,imx27",
    "fsl,imx51",
    "fsl,imx53",
    "marvell,berlin",
    "marvell,pxa250",
    "marvell,pxa270",
    "samsung,exynos3250",
    "samsung,exynos4210",
    "samsung,exynos5250",
    "samsung,exynos5800",
    "renesas,emev2",
    "renesas,r7s72100",
    "renesas,r8a73a4",
    "renesas,r8a7740",
    "renesas,r8a7742",
    "renesas,r8a7743",
    "renesas,r8a7744",
    "renesas,r8a7745",
    "renesas,r8a7778",
    "renesas,r8a7779",
    "renesas,r8a7790",
    "renesas,r8a7791",
    "renesas,r8a7792",
    "renesas,r8a7793",
    "renesas,r8a7794",
    "renesas,sh73a0",
    "rockchip,rk2928",
    "rockchip,rk3036",
    "rockchip,rk3066a",
    "rockchip,rk3066b",
    "rockchip,rk3188",
    "rockchip,rk3228",
    "rockchip,rk3288",
    "rockchip,rk3328",
    "rockchip,rk3366",
    "rockchip,rk3368",
    "rockchip,rk3399",
    "spacemit,k1",
    "st-ericsson,u8500",
    "st-ericsson,u8540",
    "st-ericsson,u9500",
    "st-ericsson,u9540",
    "starfive,jh7110",
    "starfive,jh7110s",
    "ti,omap2",
    "ti,omap4",
    "ti,omap5",
    "xlnx,zynq-7000",
    "xlnx,zynqmp",
];

/// `blocklist`: machines with `operating-points-v2` whose CPUs have a driver of their
/// own.
const BLOCKED: &[&str] = &[
    "airoha,an7583",
    "airoha,en7581",
    "allwinner,sun50i-a100",
    "allwinner,sun50i-h6",
    "allwinner,sun50i-h616",
    "allwinner,sun50i-h618",
    "allwinner,sun50i-h700",
    "apple,arm-platform",
    "arm,vexpress",
    "calxeda,highbank",
    "calxeda,ecx-2000",
    "fsl,imx7ulp",
    "fsl,imx7d",
    "fsl,imx7s",
    "fsl,imx8mq",
    "fsl,imx8mm",
    "fsl,imx8mn",
    "fsl,imx8mp",
    "marvell,armadaxp",
    "mediatek,mt2701",
    "mediatek,mt2712",
    "mediatek,mt7622",
    "mediatek,mt7623",
    "mediatek,mt8167",
    "mediatek,mt817x",
    "mediatek,mt8173",
    "mediatek,mt8176",
    "mediatek,mt8183",
    "mediatek,mt8186",
    "mediatek,mt8365",
    "mediatek,mt8516",
    "nvidia,tegra20",
    "nvidia,tegra30",
    "nvidia,tegra114",
    "nvidia,tegra124",
    "nvidia,tegra186",
    "nvidia,tegra194",
    "nvidia,tegra210",
    "nvidia,tegra234",
    "qcom,apq8096",
    "qcom,milos",
    "qcom,msm8909",
    "qcom,msm8996",
    "qcom,msm8998",
    "qcom,qcm2290",
    "qcom,qcm6490",
    "qcom,qcs404",
    "qcom,qcs8300",
    "qcom,qdu1000",
    "qcom,sa8155p",
    "qcom,sa8540p",
    "qcom,sa8775p",
    "qcom,sc7180",
    "qcom,sc7280",
    "qcom,sc8180x",
    "qcom,sc8280xp",
    "qcom,sdm670",
    "qcom,sdm845",
    "qcom,sdx75",
    "qcom,sm6115",
    "qcom,sm6125",
    "qcom,sm6150",
    "qcom,sm6350",
    "qcom,sm6375",
    "qcom,sm7125",
    "qcom,sm7225",
    "qcom,sm7325",
    "qcom,sm8150",
    "qcom,sm8250",
    "qcom,sm8350",
    "qcom,sm8450",
    "qcom,sm8550",
    "qcom,sm8650",
    "st,stih407",
    "st,stih410",
    "st,stih418",
    "ti,am33xx",
    "ti,am43",
    "ti,dra7",
    "ti,omap3",
    "ti,am625",
    "ti,am62a7",
    "ti,am62d2",
    "ti,am62l3",
    "ti,am62p5",
    "qcom,ipq5210",
    "qcom,ipq5332",
    "qcom,ipq5424",
    "qcom,ipq6018",
    "qcom,ipq8064",
    "qcom,ipq8074",
    "qcom,ipq9574",
    "qcom,ipq9650",
    "qcom,apq8064",
    "qcom,msm8974",
    "qcom,msm8960",
];

/// `rockchip,rk3399` in [`ALLOWED`]: each policy has governor tunables of its own.
const GOVERNOR_PER_POLICY: &str = "rockchip,rk3399";

/// `RASPBERRYPI_FREQ_INTERVAL`.
const RASPBERRYPI_INTERVAL: u64 = 100_000_000;

/// Why there is no driver.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    /// `-EPROBE_DEFER`: a clock or a regulator that the CPUs need may still come.
    Deferred,
    /// The devicetree does not describe the CPUs well enough.
    Refused(&'static str),
}

/// An operating point as the hardware needs it.
#[derive(Copy, Clone, Debug)]
struct Point {
    hz: u64,
    supply: Supply,
}

/// What the hardware does.
#[derive(Copy, Clone, Debug, Default)]
struct Now {
    /// `current_opp`, by its frequency. `None` before the first change.
    point: Option<u64>,
    /// `current_rate_single_clk`.
    rate: u64,
    /// The regulator is enabled.
    enabled: bool,
}

/// CPUs whose frequency changes together (`struct private_data`).
#[derive(Debug)]
struct Group {
    of: CpuGroup,
    clock: Clock,
    regulator: Option<Regulator>,
    /// The points that can be used, ascending.
    points: Vec<Point>,
    frequencies: Vec<Frequency>,
    now: IrqSafeSpinLock<Now>,
}

impl Group {
    /// The part of `dt_cpufreq_early_init` after the table is there.
    fn new(of: CpuGroup, clock: Clock, regulator: Option<Regulator>) -> Result<Self, DtError> {
        let (mut points, mut frequencies) = (Vec::new(), Vec::new());
        for opp in of.table.opps().into_iter().filter(|opp| opp.available) {
            let supply = opp.supplies.first().copied().unwrap_or_default();
            if let Some(regulator) = &regulator {
                if opp.supplies.len() > 1 {
                    return Err(DtError::Refused("multiple regulators are not supported"));
                }
                if supply.u_volt == 0 {
                    return Err(DtError::Refused(
                        "opp-microvolt missing although OPP managing regulators",
                    ));
                }
                // `_opp_supported_by_regulators`.
                let range = regulator.constraints();
                if supply.u_volt_max < u64::from(range.min_uv)
                    || supply.u_volt_min > u64::from(range.max_uv)
                {
                    let _ = of.table.disable(opp.freq());
                    continue;
                }
            }
            points.push(Point {
                hz: opp.freq(),
                supply,
            });
            // `dev_pm_opp_init_cpufreq_table`.
            frequencies.push(Frequency {
                khz: u32::try_from(opp.freq() / 1000).unwrap_or(0),
                data: 0,
                boost: opp.turbo,
            });
        }
        if points.is_empty() {
            return Err(DtError::Refused("OPP table can't be empty"));
        }
        Ok(Self {
            of,
            clock,
            regulator,
            points,
            frequencies,
            now: IrqSafeSpinLock::new(Now::default()),
        })
    }

    /// `_find_freq_ceil`.
    fn point_at(&self, hz: u64) -> Option<Point> {
        self.points.iter().find(|point| point.hz >= hz).copied()
    }

    /// `_opp_config_regulator_single`: the voltage of `point`, or the nearest one that
    /// it bears.
    fn set_voltage(&self, point: &Point, now: &Now) -> Result<(), RegulatorError> {
        let Some(regulator) = &self.regulator else {
            return Ok(());
        };
        let supply = &point.supply;
        let [min, target, max] = [supply.u_volt_min, supply.u_volt, supply.u_volt_max]
            .map(|uv| u32::try_from(uv).unwrap_or(u32::MAX));
        // `regulator_set_voltage_triplet`.
        if regulator.set_voltage_uv(target, max).is_err() {
            regulator.set_voltage_uv(min, max)?;
        }
        // Not before the voltage is set: that breaks some that the boot loader enabled.
        if !now.enabled {
            if let Err(error) = regulator.enable() {
                say(format_args!("Failed to enable regulator: {error:?}"));
            }
        }
        Ok(())
    }

    /// `dev_pm_opp_set_rate` and `_set_opp`: the voltage goes up before the clock, and
    /// down after it. One caller at a time.
    fn set_rate(&self, hz: u64) -> Result<(), CpuFreqError> {
        let rate = match self.clock.round_rate(hz) {
            Ok(rate) if rate != 0 => rate,
            _ => hz,
        };
        let point = self.point_at(rate).ok_or(CpuFreqError::Io)?;
        let mut now = *self.now.lock();
        // `_find_current_opp`.
        let before = now.point.unwrap_or_else(|| {
            let running = self.clock.rate().ok();
            let running = running.and_then(|rate| self.point_at(rate));
            running.unwrap_or(self.points[0]).hz
        });
        if rate == now.rate && before == point.hz && now.enabled {
            return Ok(());
        }
        let done = self.change(&point, rate, before > point.hz, &mut now);
        *self.now.lock() = now;
        done
    }

    fn change(
        &self,
        point: &Point,
        rate: u64,
        down: bool,
        now: &mut Now,
    ) -> Result<(), CpuFreqError> {
        if !down {
            self.set_voltage(point, now).map_err(|_| CpuFreqError::Io)?;
        }
        self.clock.set_rate(rate).map_err(|_| CpuFreqError::Io)?;
        now.rate = rate;
        if down {
            self.set_voltage(point, now).map_err(|_| CpuFreqError::Io)?;
        }
        now.enabled = true;
        now.point = Some(point.hz);
        Ok(())
    }
}

// ── The driver ─────────────────────────────────────────────────────

/// `dt_cpufreq_driver`.
#[derive(Debug)]
pub struct CpufreqDt {
    groups: Vec<Arc<Group>>,
    governor_per_policy: bool,
}

impl Driver for CpufreqDt {
    fn name(&self) -> &'static str {
        "cpufreq-dt"
    }

    fn flags(&self) -> Flags {
        Flags {
            initial_check: true,
            light_offline: true,
            governor_per_policy: self.governor_per_policy,
            ..Flags::default()
        }
    }

    /// `cpufreq_init`.
    fn init(&self, cpu: u32) -> Result<Setup, CpuFreqError> {
        let mut groups = self.groups.iter();
        let group = groups
            .find(|group| group.of.cpus.contains(cpu as usize))
            .ok_or(CpuFreqError::NoSuchCpu)?;
        let latency = group.of.table.max_clock_latency_ns();
        Ok(Setup {
            cpus: group.of.cpus,
            table: group.frequencies.clone(),
            range: (0, 0),
            transition_latency_ns: match u32::try_from(latency) {
                Ok(0) => DEFAULT_TRANSITION_LATENCY_NS,
                Ok(latency) => latency,
                Err(_) => u32::MAX,
            },
            transition_delay_us: 0,
            any_cpu: true,
            fast_switch: false,
            suspend_khz: u32::try_from(group.of.table.suspend_freq() / 1000).unwrap_or(0),
            boost: false,
            ops: Box::new(Ops(group.clone())),
        })
    }
}

struct Ops(Arc<Group>);

impl PolicyOps for Ops {
    /// `cpufreq_generic_get`.
    fn get(&self, _cpu: u32) -> u32 {
        let khz = self.0.clock.rate().unwrap_or(0) / 1000;
        u32::try_from(khz).unwrap_or(0)
    }

    /// `set_target`.
    fn target(&self, _cpu: u32, to: Frequency) -> Result<(), CpuFreqError> {
        self.0.set_rate(u64::from(to.khz) * 1000)
    }

    /// `cpufreq_register_em_with_opp`.
    fn register_energy_model(&self, policy: &CpuPolicy) {
        let of = &self.0.of;
        // Whether there is a model is up to the devicetree.
        let _ = opp::register(
            policy.cpu(),
            policy.related(),
            &of.table,
            of.coefficient,
            Some(cpufreq_policy::set_inefficient),
        );
    }
}

// ── What the devicetree says ───────────────────────────────────────

/// `clk_get(cpu_dev, NULL)`: the first clock of the node at `path`.
fn first_clock(blob: &[u8], path: &str) -> Result<Clock, ClockError> {
    let clocks = crate::mailbox::property(blob, path, "clocks").ok_or(ClockError::NotFound)?;
    let parsed = narf_clk::parse_dt_clocks(&clocks, None, |provider| {
        narf_clk::dt_provider_cells(blob, provider)
    })?;
    narf_clk::resolve_dt_clock_index(&parsed, 0)
}

/// `find_supply_name` and `dev_pm_opp_set_regulators`. Old devicetrees have the
/// `cpu0-supply` of the first CPU.
fn supply_of(blob: &[u8], group: &CpuGroup) -> Result<Option<Regulator>, DtError> {
    let names: &[&str] = match group.cpu {
        0 => &["cpu0", "cpu"],
        _ => &["cpu"],
    };
    for name in names {
        match narf_regulator::resolve_dt_supply(blob, &group.path, name) {
            Ok(regulator) => return Ok(Some(regulator)),
            Err(RegulatorError::NotFound) => {}
            Err(RegulatorError::Deferred) => return Err(DtError::Deferred),
            Err(_) => return Err(DtError::Refused("failed to set regulators")),
        }
    }
    Ok(None)
}

fn clock_error(error: ClockError) -> DtError {
    match error {
        ClockError::Deferred => DtError::Deferred,
        _ => DtError::Refused("failed to get clk"),
    }
}

/// `of_machine_device_match`.
fn is_machine(blob: &[u8], machines: &[&str]) -> bool {
    let compatible = fdt::root_props(blob).and_then(|props| of_cpu::prop(props, "compatible"));
    compatible.is_some_and(|compatible| {
        let mut machines = machines.iter();
        machines.any(|machine| fdt::compatible_matches(compatible, machine))
    })
}

/// `cpufreq_dt_platdev_init`: whether the machine of `blob` wants this driver.
/// `first` is the path of the node of the first CPU.
fn is_wanted(blob: &[u8], first: Option<&str>) -> bool {
    let points = |path| crate::mailbox::property(blob, path, "operating-points-v2");
    let has_points = || first.and_then(points).is_some();
    is_machine(blob, ALLOWED) || (has_points() && !is_machine(blob, BLOCKED))
}

/// `raspberrypi_cpufreq_probe`: the operating points of the clock that the firmware of
/// a Raspberry Pi has for its CPUs. `None` on another machine.
fn raspberrypi(blob: &[u8], present: &CpuMask) -> Result<Option<Group>, DtError> {
    let mut provider = None;
    fdt::for_each_compatible(blob, FIRMWARE_CLOCKS_COMPATIBLE, |_, props, _| {
        provider = provider.or(fdt::prop_phandle(props));
    });
    let Some(provider) = provider else {
        return Ok(None);
    };
    let clock = narf_clk::lookup(provider, &[ClockId::Arm.raw()]).map_err(clock_error)?;
    let bound = |hz: u64| -> Result<u64, DtError> {
        let hz = clock.round_rate(hz).map_err(clock_error)?;
        Ok(hz.div_ceil(RASPBERRYPI_INTERVAL))
    };
    let table = OppTable::new();
    for step in bound(0)?.max(1)..=bound(u64::MAX)? {
        table
            .add_dynamic(OppData::freq(step * RASPBERRYPI_INTERVAL, 0))
            .map_err(|_| DtError::Refused("the firmware's clock has no range"))?;
    }
    let of = CpuGroup {
        cpu: 0,
        path: alloc::string::String::new(),
        // Nothing says otherwise, so they all share the clock.
        cpus: *present,
        table,
        coefficient: None,
    };
    Group::new(of, clock, None).map(Some)
}

impl CpufreqDt {
    /// `dt_cpufreq_probe` for the CPUs `present` of the devicetree `blob`. `logical`
    /// gives the CPU of an affinity. `Ok(None)` if the machine is not one for this
    /// driver. All CPUs have to be there, or none gets a policy.
    pub fn new(
        blob: &[u8],
        present: &CpuMask,
        logical: &dyn Fn(u32) -> Option<u32>,
    ) -> Result<Option<Self>, DtError> {
        let found = opp::devicetree_groups(blob, logical);
        let first = found.first().map(|group| group.path.as_str());
        let mut groups = Vec::new();
        if is_wanted(blob, first) {
            narf_clk::register_dt_fixed_clocks(blob);
            let mut covered = CpuMask::new();
            for of in found {
                let regulator = supply_of(blob, &of)?;
                let clock = first_clock(blob, &of.path).map_err(clock_error)?;
                covered |= of.cpus;
                groups.push(Arc::new(Group::new(of, clock, regulator)?));
            }
            if !present.is_subset_of(&covered) {
                return Err(DtError::Refused("OPP table can't be empty"));
            }
        } else if let Some(group) = raspberrypi(blob, present)? {
            groups.push(Arc::new(group));
        } else {
            return Ok(None);
        }
        Ok(Some(Self {
            groups,
            governor_per_policy: is_machine(blob, &[GOVERNOR_PER_POLICY]),
        }))
    }
}

/// `dev_err` and `dev_warn`.
fn say(what: core::fmt::Arguments<'_>) {
    let _ = writeln!(narf_console::Writer, "  cpufreq-dt: {what}");
}

/// The driver of this machine.
#[cfg(target_arch = "aarch64")]
mod live {
    use alloc::format;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicBool, Ordering};

    use narf_bus::of_cpu;
    use narf_init::InitResult;
    use narf_lib::cpumask::CpuMask;
    use narf_power::cpufreq_policy;

    use super::{first_clock, say, CpufreqDt, DtError};
    use crate::scmi::perf::logical_cpu;

    /// The driver is registered, or never will be.
    static SETTLED: AtomicBool = AtomicBool::new(false);

    /// Register the driver if the machine is one for it. True if it was registered.
    fn probe(blob: &[u8]) -> bool {
        let present = CpuMask::first_n(narf_lib::smp::cpu_count() as usize);
        let driver = CpufreqDt::new(blob, &present, &logical_cpu);
        if matches!(driver, Err(DtError::Deferred)) {
            // Somebody may bring what is missing.
            return false;
        }
        SETTLED.store(true, Ordering::Release);
        match driver {
            Ok(Some(driver)) => match cpufreq_policy::register_driver(Arc::new(driver)) {
                Ok(()) => return true,
                Err(error) => say(format_args!("failed register driver: {error:?}")),
            },
            Err(DtError::Refused(why)) => say(format_args!("{why}")),
            Ok(None) | Err(DtError::Deferred) => {}
        }
        false
    }

    /// [`probe`] again, after new drivers had their devices.
    fn probe_deferred() -> usize {
        let blob = of_cpu::boot_blob().filter(|_| !SETTLED.load(Ordering::Acquire));
        usize::from(blob.is_some_and(probe))
    }

    /// The rates of the clocks of the CPUs, for their capacities
    /// (`topology_parse_cpu_capacity`).
    fn read_clock_rates(blob: &[u8]) {
        let mut rates = Vec::new();
        narf_clk::register_dt_fixed_clocks(blob);
        of_cpu::for_each_cpu(blob, |node| {
            let Some(cpu) = node.aff().and_then(logical_cpu) else {
                return;
            };
            let clock = first_clock(blob, &format!("/cpus/{}", node.name));
            if let Ok(rate) = clock.and_then(|clock| clock.rate()) {
                rates.push((cpu as usize, u32::try_from(rate / 1000).unwrap_or(0)));
            }
        });
        narf_filesystem::sysfs::arch_topology::set_clock_rates(&rates);
    }

    /// Once the drivers of the clocks and regulators are there, and before the CPUs
    /// get their policies.
    pub(crate) fn init() -> InitResult {
        let Some(blob) = of_cpu::boot_blob() else {
            return InitResult::NotPresent;
        };
        read_clock_rates(blob);
        let registered = probe(blob);
        if !SETTLED.load(Ordering::Acquire) {
            narf_bus::register_deferred_probe("cpufreq-dt", probe_deferred);
        }
        match registered {
            true => InitResult::Ok,
            false => InitResult::NotPresent,
        }
    }
}
#[cfg(target_arch = "aarch64")]
pub(crate) use live::init;

#[cfg(feature = "kernel-test")]
#[path = "cpufreq_dt_tests.rs"]
mod tests;
