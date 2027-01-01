// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture smokes for GS201 regulators + power domains
//! (#5736): DT census against a panther-shaped tree, locked
//! bootloader-owned rails, the fail-closed ACPM seam, and the
//! refcounted domain model against mock primitives. Voltage
//! windows and ids in fixtures are test inputs, not silicon
//! operating points — nothing here asserts what real hardware
//! runs at.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_regulator::{RegulatorError, RegulatorProvider as _};

use super::*;

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Panther-shaped fixture: both PMICs on ACPM buses, a DVFS
/// buck, a consumer-referenced LDO, an unreferenced LDO, a
/// boot-on LDO, a non-rail MFD child, nested disp/dpu domains,
/// `hsi0` with `power-down-ok`, a disabled domain, and a
/// consumer naming a supply + two domains.
fn panther_tree() -> Vec<u8> {
    let one = be(&[1]);
    let zero = be(&[0]);
    let bus0_reg = be(&[0x1810_0000, 0x1000]);
    let bus1_reg = be(&[0x1811_0000, 0x1000]);
    let ipc_reg = be(&[0x1821_0000, 0x1000]);
    let pmic12_reg = be(&[0x1f]);
    let pmic13_reg = be(&[0x2f]);
    let (min_a, max_a) = (be(&[500_000]), be(&[1_000_000]));
    let (min_b, max_b) = (be(&[1_700_000]), be(&[1_900_000]));
    let mode1 = be(&[1]);
    let ph_buck1 = be(&[0x0057_3611]);
    let ph_ldo7 = be(&[0x0057_3612]);
    let ph_ldo25 = be(&[0x0057_3613]);
    let ph_buck2 = be(&[0x0057_3621]);
    let ph_ldo5 = be(&[0x0057_3622]);
    let ph_disp = be(&[0x0057_3631]);
    let ph_dpu = be(&[0x0057_3632]);
    let ph_hsi0 = be(&[0x0057_3633]);
    let ph_aoc = be(&[0x0057_3634]);
    let cal = be(&[0x111]);
    let cmu = be(&[0x222]);
    let need_smc = be(&[1]);
    let pd_ok = be(&[3]);
    let disp_reg = be(&[0x1806_2000, 0x20]);
    let dpu_reg = be(&[0x1806_2020, 0x20]);
    let hsi0_reg = be(&[0x1806_2040, 0x20]);
    let aoc_reg = be(&[0x1806_2060, 0x20]);
    let supply = be(&[0x0057_3612]);
    let consumer_pds = be(&[0x0057_3632, 0x0057_3633]);

    let g12_children = [
        TreeNode {
            name: "buck1",
            props: &[
                ("regulator-name", b"gs201-test-buck1\0"),
                ("schematic-name", b"VDD_MIF\0"),
                ("regulator-min-microvolt", &min_a[..]),
                ("regulator-max-microvolt", &max_a[..]),
                ("regulator-always-on", &[][..]),
                ("regulator-initial-mode", &mode1[..]),
                ("phandle", &ph_buck1[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "ldo7",
            props: &[
                ("regulator-name", b"gs201-test-ldo7\0"),
                ("schematic-name", b"VDD_HSI\0"),
                ("regulator-min-microvolt", &min_b[..]),
                ("regulator-max-microvolt", &max_b[..]),
                ("phandle", &ph_ldo7[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "ldo25",
            props: &[
                ("regulator-name", b"gs201-test-ldo25\0"),
                ("schematic-name", b"TSP_DVDD\0"),
                ("regulator-min-microvolt", &min_b[..]),
                ("regulator-max-microvolt", &max_b[..]),
                ("phandle", &ph_ldo25[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "rtc@0",
            props: &[("compatible", b"fixture,rtc\0")],
            children: &[],
        },
    ];
    let g13_children = [
        TreeNode {
            name: "buck2",
            props: &[
                ("regulator-name", b"gs201-test-g13-buck2\0"),
                ("schematic-name", b"VDD_G3D\0"),
                ("regulator-min-microvolt", &min_a[..]),
                ("regulator-max-microvolt", &max_a[..]),
                ("regulator-always-on", &[][..]),
                ("phandle", &ph_buck2[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "ldo5",
            props: &[
                ("regulator-name", b"gs201-test-g13-ldo5\0"),
                ("schematic-name", b"PROX\0"),
                ("regulator-min-microvolt", &min_b[..]),
                ("regulator-max-microvolt", &max_b[..]),
                ("regulator-boot-on", &[][..]),
                ("phandle", &ph_ldo5[..]),
            ],
            children: &[],
        },
    ];
    let dpu = [TreeNode {
        name: "dpu@18062020",
        props: &[
            ("compatible", b"samsung,exynos-pd\0"),
            ("reg", &dpu_reg[..]),
            ("#power-domain-cells", &zero[..]),
            ("cal_id", &cal[..]),
            ("need_smc", &need_smc[..]),
            ("phandle", &ph_dpu[..]),
        ],
        children: &[],
    }];
    build_rooted(
        &[("#address-cells", &one[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "acpm_mfd_bus@18100000",
                props: &[
                    ("compatible", b"google,i2c-acpm\0"),
                    ("reg", &bus0_reg[..]),
                    ("#address-cells", &one[..]),
                    ("#size-cells", &zero[..]),
                ],
                children: &[TreeNode {
                    name: "s2mpg12mfd@1f",
                    props: &[
                        ("compatible", b"samsung,s2mpg12mfd\0"),
                        ("reg", &pmic12_reg[..]),
                    ],
                    children: &g12_children,
                }],
            },
            TreeNode {
                name: "acpm_mfd_bus@18110000",
                props: &[
                    ("compatible", b"google,i2c-acpm\0"),
                    ("reg", &bus1_reg[..]),
                    ("#address-cells", &one[..]),
                    ("#size-cells", &zero[..]),
                ],
                children: &[TreeNode {
                    name: "s2mpg13mfd@2f",
                    props: &[
                        ("compatible", b"samsung,s2mpg13mfd\0"),
                        ("reg", &pmic13_reg[..]),
                    ],
                    children: &g13_children,
                }],
            },
            TreeNode {
                name: "acpm_ipc@18210000",
                props: &[
                    ("compatible", b"google,gs-acpm-ipc\0"),
                    ("reg", &ipc_reg[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "disp@18062000",
                props: &[
                    ("compatible", b"samsung,exynos-pd\0"),
                    ("reg", &disp_reg[..]),
                    ("#power-domain-cells", &zero[..]),
                    ("cal_id", &cal[..]),
                    ("cmu_id", &cmu[..]),
                    ("need_smc", &need_smc[..]),
                    ("phandle", &ph_disp[..]),
                ],
                children: &dpu,
            },
            TreeNode {
                name: "hsi0@18062040",
                props: &[
                    ("compatible", b"samsung,exynos-pd\0"),
                    ("reg", &hsi0_reg[..]),
                    ("#power-domain-cells", &zero[..]),
                    ("power-down-ok", &pd_ok[..]),
                    ("phandle", &ph_hsi0[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "aoc@18062060",
                props: &[
                    ("compatible", b"samsung,exynos-pd\0"),
                    ("reg", &aoc_reg[..]),
                    ("#power-domain-cells", &zero[..]),
                    ("status", b"disabled\0"),
                    ("phandle", &ph_aoc[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "consumer@0",
                props: &[
                    ("vdd-supply", &supply[..]),
                    ("power-domains", &consumer_pds[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "fixed@0",
                props: &[
                    ("compatible", b"regulator-fixed\0"),
                    ("regulator-name", b"gs201-test-fixed\0"),
                ],
                children: &[],
            },
        ],
    )
}

fn smoke_gs201_power_census() -> TestResult {
    let census = match probe_dt(&panther_tree()) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("panther-shaped tree censuses"),
    };
    if census.pmics.len() != 2 || census.pmics.iter().any(|p| !p.on_acpm_bus) {
        return TestResult::Fail("both PMICs on ACPM buses");
    }
    if census.rails.len() != 5 || census.always_on() != 2 || census.boot_on() != 1 {
        return TestResult::Fail("rail census counts (rtc child excluded)");
    }
    if census.neither() != 2 || census.fixed_regulators != 1 {
        return TestResult::Fail("neither/fixed counts");
    }
    if census.acpm_ipc.is_none() || census.acpm_buses.len() != 2 {
        return TestResult::Fail("ACPM nodes censused");
    }
    let buck1 = &census.rails[0];
    if !buck1.dvfs_owned() || buck1.initial_mode != Some(1) || buck1.kind != RailKind::Buck {
        return TestResult::Fail("buck1 dvfs/mode/kind");
    }
    let ldo7 = census
        .rails
        .iter()
        .find(|r| r.name == "gs201-test-ldo7")
        .unwrap();
    if ldo7.consumer_refs != 1 {
        return TestResult::Fail("supply consumer ref counted");
    }
    if census.power_domains.len() != 4 {
        return TestResult::Fail("domain census count");
    }
    let dpu = census
        .power_domains
        .iter()
        .find(|d| d.name == "dpu")
        .unwrap();
    let disp = census
        .power_domains
        .iter()
        .find(|d| d.name == "disp")
        .unwrap();
    if dpu.parent != census.power_domains.iter().position(|d| d.name == "disp") {
        return TestResult::Fail("dpu nested under disp");
    }
    if disp.cal_id != Some(0x111) || disp.need_smc != Some(1) || dpu.consumer_refs != 1 {
        return TestResult::Fail("vendor props raw, pd consumer ref");
    }
    let hsi0 = census
        .power_domains
        .iter()
        .find(|d| d.name == "hsi0")
        .unwrap();
    if hsi0.power_down_ok != Some(3) || hsi0.consumer_refs != 1 {
        return TestResult::Fail("hsi0 power-down-ok");
    }
    let aoc = census
        .power_domains
        .iter()
        .find(|d| d.name == "aoc")
        .unwrap();
    if aoc.status_ok {
        return TestResult::Fail("aoc disabled");
    }
    // Default evidence: every rail locked.
    if census.locked(&Evidence::default()) != census.rails.len() {
        return TestResult::Fail("all rails locked by default");
    }
    // A non-GS201 tree refuses rather than censusing empty.
    let one = be(&[1]);
    let empty = build_rooted(&[("#address-cells", &one[..])], &[]);
    if parse_dt(&empty) != Err(DtError::NotGs201Power) {
        return TestResult::Fail("empty tree is NotGs201Power");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/gs201_power", smoke_gs201_power_census);

fn rail(
    name: &str,
    schematic: Option<&str>,
    always_on: bool,
    boot_on: bool,
    consumer_refs: u32,
) -> RailDesc {
    RailDesc {
        chip: Chip::S2mpg12,
        path: alloc::format!("/fixture/{name}"),
        node_name: String::from(name),
        name: String::from(name),
        schematic_name: schematic.map(String::from),
        subsys_name: None,
        kind: RailKind::Ldo,
        phandle: None,
        min_uv: Some(1_700_000),
        max_uv: Some(1_900_000),
        always_on,
        boot_on,
        initial_mode: None,
        consumer_refs,
        status_ok: true,
    }
}

fn smoke_gs201_power_lock_classification() -> TestResult {
    let full = Evidence {
        acpm_transport: true,
        class_approved: true,
    };
    // DVFS, always-on, boot-on, unknown-consumer stay locked
    // even with every evidence leg set.
    if rail("a", Some("VDD_CPUCL2"), false, false, 3).lock_reason(&full)
        != Some(LockReason::DvfsOwned)
        || rail("b", None, true, false, 3).lock_reason(&full) != Some(LockReason::AlwaysOn)
        || rail("c", None, false, true, 3).lock_reason(&full) != Some(LockReason::BootOn)
        || rail("d", None, false, false, 0).lock_reason(&full) != Some(LockReason::UnknownConsumer)
    {
        return TestResult::Fail("hard locks hold under full evidence");
    }
    let candidate = rail("e", Some("VDD_HSI"), false, false, 1);
    if candidate.lock_reason(&Evidence::default()) != Some(LockReason::NoTransport)
        || candidate.lock_reason(&Evidence {
            acpm_transport: true,
            class_approved: false,
        }) != Some(LockReason::ClassNotApproved)
        || candidate.lock_reason(&full).is_some()
    {
        return TestResult::Fail("evidence legs gate controllability");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_power",
    smoke_gs201_power_lock_classification
);

#[derive(Debug)]
struct MockTransport {
    log: IrqSafeSpinLock<Vec<String>>,
}

impl Default for MockTransport {
    fn default() -> Self {
        Self {
            log: IrqSafeSpinLock::new(Vec::new()),
        }
    }
}

impl MockTransport {
    fn log(&self) -> Vec<String> {
        self.log.lock().clone()
    }
}

impl AcpmPmicTransport for MockTransport {
    fn read_rail(&self, rail: &RailDesc) -> Result<RailReadback, TransportError> {
        self.log.lock().push(alloc::format!("read {}", rail.name));
        Ok(RailReadback {
            enabled: true,
            voltage_uv: Some(1_800_000),
        })
    }
    fn set_enabled(&self, rail: &RailDesc, on: bool) -> Result<(), TransportError> {
        self.log
            .lock()
            .push(alloc::format!("set_enabled {} {on}", rail.name));
        Ok(())
    }
    fn set_voltage_uv(
        &self,
        rail: &RailDesc,
        min_uv: u32,
        _max_uv: u32,
    ) -> Result<u32, TransportError> {
        self.log
            .lock()
            .push(alloc::format!("set_voltage {} {min_uv}", rail.name));
        Ok(min_uv)
    }
}

fn smoke_gs201_power_locked_provider() -> TestResult {
    let transport = Arc::new(MockTransport::default());
    let provider = Gs201RailProvider::new(
        rail("locked-ldo", Some("TSP_DVDD"), false, false, 0),
        Evidence::default(),
        Some(transport.clone()),
    );
    // Enable records intent, touches nothing.
    if provider.enable().is_err() || !transport.log().is_empty() {
        return TestResult::Fail("locked enable touches nothing");
    }
    if provider.disable() != Err(RegulatorError::BootloaderOwned)
        || provider.set_voltage_uv(1_700_000, 1_900_000) != Err(RegulatorError::BootloaderOwned)
    {
        return TestResult::Fail("locked disable/voltage refuse distinctly");
    }
    if !transport.log().is_empty() || provider.voltage_uv() != 0 {
        return TestResult::Fail("no transport calls, voltage unknown");
    }
    if !provider.is_enabled() {
        return TestResult::Fail("locked rail stands bootloader-on");
    }
    // Read-only probe reads, never writes.
    match provider.probe_readonly() {
        Ok(readback) if readback.voltage_uv == Some(1_800_000) => {}
        _ => return TestResult::Fail("probe readback"),
    }
    if transport.log().as_slice() != ["read locked-ldo"] || provider.voltage_uv() != 1_800_000 {
        return TestResult::Fail("probe is read-only");
    }
    // No transport: probe fails closed.
    let bare = Gs201RailProvider::new(
        rail("bare", None, true, false, 0),
        Evidence::default(),
        None,
    );
    if bare.probe_readonly() != Err(RegulatorError::Unavailable) {
        return TestResult::Fail("no-transport probe unavailable");
    }
    let census = Census {
        rails: alloc::vec![rail("x", None, false, false, 1)],
        ..Census::default()
    };
    let results = probe_readonly(&census, None);
    if results[0].1 != Err(TransportError::Unavailable) {
        return TestResult::Fail("census probe without transport unavailable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_power",
    smoke_gs201_power_locked_provider
);

fn smoke_gs201_power_controllable_provider() -> TestResult {
    let full = Evidence {
        acpm_transport: true,
        class_approved: true,
    };
    let transport = Arc::new(MockTransport::default());
    let provider = Gs201RailProvider::new(
        rail("hsi", Some("VDD_HSI"), false, false, 1),
        full,
        Some(transport.clone()),
    );
    if provider.enable().is_err()
        || provider.set_voltage_uv(1_800_000, 1_900_000) != Ok(1_800_000)
        || provider.disable().is_err()
    {
        return TestResult::Fail("controllable rail delegates");
    }
    if transport.log().as_slice()
        != [
            "set_enabled hsi true",
            "set_voltage hsi 1800000",
            "set_enabled hsi false",
        ]
    {
        return TestResult::Fail("transport call order");
    }
    // Evidence claims a transport that is not there: fail
    // closed, never pretend.
    let lying = Gs201RailProvider::new(rail("hsi2", None, false, false, 1), full, None);
    if lying.enable() != Err(RegulatorError::Unavailable)
        || lying.disable() != Err(RegulatorError::Unavailable)
        || lying.set_voltage_uv(1_800_000, 1_800_000) != Err(RegulatorError::Unavailable)
    {
        return TestResult::Fail("missing transport fails closed");
    }
    // NoTransport seam refuses everything.
    if NoTransport.read_rail(&rail("y", None, false, false, 1)) != Err(TransportError::Unavailable)
    {
        return TestResult::Fail("NoTransport refuses");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_power",
    smoke_gs201_power_controllable_provider
);

fn smoke_gs201_power_register_rails() -> TestResult {
    let census = match probe_dt(&panther_tree()) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("fixture censuses"),
    };
    let report = register_rails(&census, Evidence::default(), None);
    if report.locked != 5 || report.controllable != 0 || report.refused_no_range != 0 {
        return TestResult::Fail("all fixture rails locked, none refused");
    }
    if report.registered + report.already != 5 {
        return TestResult::Fail("rails registered (or already)");
    }
    // Consumers resolve the boot-on rail and are refused
    // distinctly on disable; the always-on rail never drops.
    let boot = match narf_regulator::lookup_by_name("gs201-test-g13-ldo5") {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("boot-on rail resolves"),
    };
    if boot.enable().is_err() {
        return TestResult::Fail("boot-on enable records intent");
    }
    if boot.disable() != Err(RegulatorError::BootloaderOwned) {
        return TestResult::Fail("boot-on disable refused bootloader-owned");
    }
    let always = match narf_regulator::lookup(0x0057_3611) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("always-on rail resolves by phandle"),
    };
    if always.enable().is_err() || always.disable().is_err() || !always.is_enabled() {
        return TestResult::Fail("always-on rail never drops");
    }
    if always.set_voltage_exact_uv(750_000) != Err(RegulatorError::BootloaderOwned) {
        return TestResult::Fail("always-on voltage refused");
    }
    // Re-registration is idempotent.
    let again = register_rails(&census, Evidence::default(), None);
    if again.registered != 0 || again.already != 5 {
        return TestResult::Fail("re-register idempotent");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_power",
    smoke_gs201_power_register_rails
);

fn pd(name: &str, parent: Option<usize>, power_down_ok: Option<u32>, status_ok: bool) -> PdDesc {
    PdDesc {
        name: String::from(name),
        path: alloc::format!("/fixture/{name}"),
        phandle: None,
        reg: None,
        parent,
        cal_id: None,
        cmu_id: None,
        need_smc: Some(1),
        skip_idle_ip: false,
        power_down_ok,
        consumer_refs: 0,
        status_ok,
    }
}

/// disp(0) -> dpu(1), hsi0(2, power-down-ok), aoc(3, disabled).
fn pd_tree(policy: PdPolicy) -> PowerDomains {
    PowerDomains::new(
        alloc::vec![
            pd("disp", None, None, true),
            pd("dpu", Some(0), None, true),
            pd("hsi0", None, Some(3), true),
            pd("aoc", None, None, false),
        ],
        policy,
    )
    .unwrap()
}

#[derive(Debug)]
struct MockTransition {
    log: IrqSafeSpinLock<Vec<String>>,
    on: IrqSafeSpinLock<Vec<String>>,
    stuck: bool,
}

impl Default for MockTransition {
    fn default() -> Self {
        Self {
            log: IrqSafeSpinLock::new(Vec::new()),
            on: IrqSafeSpinLock::new(Vec::new()),
            stuck: false,
        }
    }
}

impl MockTransition {
    fn log(&self) -> Vec<String> {
        self.log.lock().clone()
    }
}

impl PdTransition for MockTransition {
    fn power_on(&self, pd: &PdDesc) -> Result<(), PdError> {
        self.log.lock().push(alloc::format!("on {}", pd.name));
        if !self.stuck {
            self.on.lock().push(pd.name.clone());
        }
        Ok(())
    }
    fn power_off(&self, pd: &PdDesc) -> Result<(), PdError> {
        self.log.lock().push(alloc::format!("off {}", pd.name));
        self.on.lock().retain(|n| n != &pd.name);
        Ok(())
    }
    fn status(&self, pd: &PdDesc) -> Result<PdState, PdError> {
        Ok(if self.on.lock().contains(&pd.name) {
            PdState::On
        } else {
            PdState::Off
        })
    }
}

fn smoke_gs201_power_pd_fail_closed() -> TestResult {
    let tree = pd_tree(PdPolicy::FailClosed);
    // No primitive: power-up refuses, refcounts untouched.
    if tree.power_up(1, None, PdEvidence::default(), 4) != Err(PdError::TransitionUnavailable)
        || tree.refcount(0) != 0
        || tree.refcount(1) != 0
    {
        return TestResult::Fail("fail-closed power-up");
    }
    // Primitive present but not evidenced: still refuses.
    let mock = MockTransition::default();
    if tree.power_up(1, Some(&mock), PdEvidence::default(), 4)
        != Err(PdError::TransitionUnavailable)
        || !mock.log().is_empty()
    {
        return TestResult::Fail("unevidenced primitive never called");
    }
    // Disabled domain refuses even with evidence.
    let evidenced = PdEvidence {
        primitive_evidenced: true,
        gating_approved: true,
    };
    if tree.power_up(3, Some(&mock), evidenced, 4) != Err(PdError::Disabled) {
        return TestResult::Fail("disabled domain refuses");
    }
    if tree.power_up(99, Some(&mock), evidenced, 4) != Err(PdError::NotFound)
        || tree.power_down(1, Some(&mock), evidenced, 4) != Err(PdError::UnbalancedPowerDown)
    {
        return TestResult::Fail("not-found / unbalanced refuse");
    }
    // AssumeBootloaderOn: explicit assumption, queryable, and
    // power-down still refuses to gate.
    let assumed = pd_tree(PdPolicy::AssumeBootloaderOn);
    if assumed.power_up(1, None, PdEvidence::default(), 4).is_err()
        || !assumed.is_assumed_on(0)
        || !assumed.is_assumed_on(1)
        || assumed.refcount(1) != 1
    {
        return TestResult::Fail("assume-bootloader-on records assumption");
    }
    if assumed.power_down(1, None, PdEvidence::default(), 4) != Err(PdError::GatingRefused)
        || assumed.refcount(1) != 1
    {
        return TestResult::Fail("assumed-on domain never gates, count kept");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_power",
    smoke_gs201_power_pd_fail_closed
);

fn smoke_gs201_power_pd_ordering_and_gating() -> TestResult {
    let evidenced = PdEvidence {
        primitive_evidenced: true,
        gating_approved: true,
    };
    let tree = pd_tree(PdPolicy::FailClosed);
    let mock = MockTransition::default();
    // Parent before child; second holder re-transitions nothing.
    if tree.power_up(1, Some(&mock), evidenced, 4).is_err()
        || tree.power_up(1, Some(&mock), evidenced, 4).is_err()
    {
        return TestResult::Fail("power-up dpu twice");
    }
    if mock.log().as_slice() != ["on disp", "on dpu"] || tree.refcount(0) != 2 {
        return TestResult::Fail("parent-first, refcounted");
    }
    // One release: still held, nothing gates.
    if tree.power_down(1, Some(&mock), evidenced, 4).is_err() || mock.log().len() != 2 {
        return TestResult::Fail("held domain stays up");
    }
    // Last release would gate disp/dpu, which state no
    // power-down-ok: refused whole, counts unchanged.
    if tree.power_down(1, Some(&mock), evidenced, 4) != Err(PdError::GatingRefused)
        || tree.refcount(1) != 1
        || tree.refcount(0) != 1
    {
        return TestResult::Fail("gating without power-down-ok refused");
    }
    // hsi0 states power-down-ok: with evidence it gates.
    if tree.power_up(2, Some(&mock), evidenced, 4).is_err()
        || tree.power_down(2, Some(&mock), evidenced, 4).is_err()
        || tree.refcount(2) != 0
    {
        return TestResult::Fail("hsi0 gates with evidence");
    }
    if mock.log().as_slice() != ["on disp", "on dpu", "on hsi0", "off hsi0"] {
        return TestResult::Fail("transition order log");
    }
    // Without gating approval, hsi0 refuses too.
    let no_gating = PdEvidence {
        primitive_evidenced: true,
        gating_approved: false,
    };
    if tree.power_up(2, Some(&mock), no_gating, 4).is_err()
        || tree.power_down(2, Some(&mock), no_gating, 4) != Err(PdError::GatingRefused)
        || tree.refcount(2) != 1
    {
        return TestResult::Fail("gating needs approval evidence");
    }
    // Bounded poll: a stuck domain times out as an error and
    // the started parent is rolled back.
    let stuck_tree = pd_tree(PdPolicy::FailClosed);
    let stuck = MockTransition {
        stuck: true,
        ..MockTransition::default()
    };
    if stuck_tree.power_up(1, Some(&stuck), evidenced, 3) != Err(PdError::Timeout)
        || stuck_tree.refcount(0) != 0
        || stuck_tree.refcount(1) != 0
    {
        return TestResult::Fail("status poll timeout rolls back");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_power",
    smoke_gs201_power_pd_ordering_and_gating
);

fn smoke_gs201_power_panther_census_shape() -> TestResult {
    // Synthetic census at the design counts: 80 rails
    // (53 always-on, 2 boot-on, 25 neither), 22 domains.
    let mut rails = Vec::new();
    let mut index = 0usize;
    for (chip, bucks, ldos) in [(Chip::S2mpg12, 10, 28), (Chip::S2mpg13, 14, 28)] {
        for (kind, count) in [(RailKind::Buck, bucks), (RailKind::Ldo, ldos)] {
            for _ in 0..count {
                let mut r = rail(
                    &alloc::format!("rail{index}"),
                    None,
                    index < panther::ALWAYS_ON,
                    (panther::ALWAYS_ON..panther::ALWAYS_ON + panther::BOOT_ON).contains(&index),
                    0,
                );
                r.chip = chip;
                r.kind = kind;
                rails.push(r);
                index += 1;
            }
        }
    }
    let census = Census {
        pmics: alloc::vec![
            PmicDesc {
                chip: Chip::S2mpg12,
                path: String::from("/acpm_mfd_bus@18100000/s2mpg12mfd@1f"),
                phandle: None,
                reg: None,
                on_acpm_bus: true,
                status_ok: true,
            },
            PmicDesc {
                chip: Chip::S2mpg13,
                path: String::from("/acpm_mfd_bus@18110000/s2mpg13mfd@2f"),
                phandle: None,
                reg: None,
                on_acpm_bus: true,
                status_ok: true,
            },
        ],
        rails,
        power_domains: (0..panther::POWER_DOMAINS)
            .map(|i| pd(&alloc::format!("pd{i}"), None, None, true))
            .collect(),
        ..Census::default()
    };
    if !census.check_panther_census().is_empty() {
        return TestResult::Fail("design-count census matches evidence");
    }
    if census.locked(&Evidence::default()) != panther::RAILS {
        return TestResult::Fail("every rail locked under default evidence");
    }
    // A short census reports mismatches instead of passing.
    let short = Census::default();
    if short.check_panther_census().is_empty() {
        return TestResult::Fail("short census mismatches");
    }
    // Validation refuses duplicates and inverted windows.
    let mut dup = census.clone();
    dup.rails[1].name = dup.rails[0].name.clone();
    if dup.validate() != Err(DtError::DuplicateRail) {
        return TestResult::Fail("duplicate rail name refused");
    }
    let mut inverted = census.clone();
    inverted.rails[0].min_uv = Some(2_000_000);
    inverted.rails[0].max_uv = Some(1_000_000);
    if inverted.validate() != Err(DtError::BadRail) {
        return TestResult::Fail("inverted window refused");
    }
    // Cyclic domain parents refuse the tree whole.
    let cyclic = PowerDomains::new(
        alloc::vec![pd("a", Some(1), None, true), pd("b", Some(0), None, true)],
        PdPolicy::FailClosed,
    );
    if cyclic.is_ok() {
        return TestResult::Fail("cyclic parents refused");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_power",
    smoke_gs201_power_panther_census_shape
);

/// Fixture encoding: words are test inputs proving routing,
/// not an S2MP encoding claim.
#[derive(Debug)]
struct FixtureEncoding;

impl PmicEncoding for FixtureEncoding {
    fn encode_read(
        &self,
        _rail: &RailDesc,
    ) -> Result<crate::gs201_acpm::AcpmMessage, TransportError> {
        Ok(crate::gs201_acpm::AcpmMessage {
            words: alloc::vec![1],
            response_words: 2,
        })
    }
    fn decode_read(
        &self,
        _rail: &RailDesc,
        response: &crate::gs201_acpm::AcpmResponse,
    ) -> Result<RailReadback, TransportError> {
        Ok(RailReadback {
            enabled: response.words.first() == Some(&1),
            voltage_uv: response.words.get(1).copied(),
        })
    }
    fn encode_set_enabled(
        &self,
        _rail: &RailDesc,
        on: bool,
    ) -> Result<crate::gs201_acpm::AcpmMessage, TransportError> {
        Ok(crate::gs201_acpm::AcpmMessage {
            words: alloc::vec![2, u32::from(on)],
            response_words: 0,
        })
    }
    fn encode_set_voltage(
        &self,
        _rail: &RailDesc,
        min_uv: u32,
        _max_uv: u32,
    ) -> Result<crate::gs201_acpm::AcpmMessage, TransportError> {
        Ok(crate::gs201_acpm::AcpmMessage {
            words: alloc::vec![3, min_uv],
            response_words: 1,
        })
    }
    fn decode_set_voltage(
        &self,
        _rail: &RailDesc,
        response: &crate::gs201_acpm::AcpmResponse,
    ) -> Result<u32, TransportError> {
        response
            .words
            .first()
            .copied()
            .ok_or(TransportError::Refused)
    }
}

#[derive(Debug)]
struct FixtureSeamTransport {
    log: IrqSafeSpinLock<Vec<(u32, Vec<u32>)>>,
}

impl crate::gs201_acpm::AcpmTransport for FixtureSeamTransport {
    fn transact(
        &self,
        channel: u32,
        message: &crate::gs201_acpm::AcpmMessage,
    ) -> Result<crate::gs201_acpm::AcpmResponse, crate::gs201_acpm::AcpmError> {
        self.log.lock().push((channel, message.words.clone()));
        Ok(crate::gs201_acpm::AcpmResponse {
            words: match message.words.first() {
                Some(1) => alloc::vec![1, 1_800_000],
                Some(3) => alloc::vec![message.words[1]],
                _ => Vec::new(),
            },
        })
    }
}

fn smoke_gs201_power_seam_adapter() -> TestResult {
    use crate::gs201_acpm::{AcpmCensus, AcpmSeam, ChannelUse};
    let census = AcpmCensus {
        channels: alloc::vec![ChannelUse {
            path: String::from("/fixture-pmic"),
            compatible: None,
            channel: 5,
        }],
        ..AcpmCensus::default()
    };
    let rail = rail("fixture-ldo", Some("VDD_HSI"), false, false, 1);
    // Mock encoding + proven seam + stated channel: routing
    // and decoding work end to end.
    let transport = SeamPmicTransport::new(
        AcpmSeam::new(
            census.clone(),
            Some(FixtureSeamTransport {
                log: IrqSafeSpinLock::new(Vec::new()),
            }),
            true,
        ),
        FixtureEncoding,
        Some(5),
    );
    match transport.read_rail(&rail) {
        Ok(readback) if readback.enabled && readback.voltage_uv == Some(1_800_000) => {}
        _ => return TestResult::Fail("seam adapter readback"),
    }
    if transport.set_enabled(&rail, true).is_err()
        || transport.set_voltage_uv(&rail, 1_800_000, 1_900_000) != Ok(1_800_000)
    {
        return TestResult::Fail("seam adapter writes route");
    }
    // Production shape: unproven encoding refuses before a
    // message exists, whatever the seam would do.
    let production = SeamPmicTransport::new(
        AcpmSeam::<crate::gs201_acpm::NoTransport>::new(census.clone(), None, false),
        UnprovenEncoding,
        None,
    );
    if production.read_rail(&rail) != Err(TransportError::Unavailable)
        || production.set_enabled(&rail, false) != Err(TransportError::Unavailable)
        || production.set_voltage_uv(&rail, 1_800_000, 1_900_000)
            != Err(TransportError::Unavailable)
    {
        return TestResult::Fail("production adapter refuses all");
    }
    // Encoding present but channel unevidenced: still
    // unavailable, nothing sent.
    let no_channel = SeamPmicTransport::new(
        AcpmSeam::new(
            census.clone(),
            Some(FixtureSeamTransport {
                log: IrqSafeSpinLock::new(Vec::new()),
            }),
            true,
        ),
        FixtureEncoding,
        None,
    );
    if no_channel.read_rail(&rail) != Err(TransportError::Unavailable) {
        return TestResult::Fail("no channel refuses");
    }
    // Unknown channel maps to unavailable, not a guess.
    let wrong_channel = SeamPmicTransport::new(
        AcpmSeam::new(
            census,
            Some(FixtureSeamTransport {
                log: IrqSafeSpinLock::new(Vec::new()),
            }),
            true,
        ),
        FixtureEncoding,
        Some(7),
    );
    if wrong_channel.read_rail(&rail) != Err(TransportError::Unavailable) {
        return TestResult::Fail("unknown channel unavailable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_power",
    smoke_gs201_power_seam_adapter
);
