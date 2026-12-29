// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-driver smoke tests for `narf-drivers-platform`.

#![cfg(target_arch = "x86_64")]

extern crate alloc;

use narf_kernel_test::{kernel_test_in, TestResult};

// ── SMBus ──────────────────────────────────────────────────────────

fn smoke_smbus_class_match_registered() -> TestResult {
    use crate::smbus;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    smbus::register_pci_driver();
    let regs = registered_pci_drivers();
    let has = regs.iter().any(|m| {
        matches!(
            m.kind,
            MatchKind::Class {
                class: 0x0C,
                mask: 0xFF
            }
        )
    });
    if !has {
        return TestResult::Fail("smbus class match missing");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/smbus", smoke_smbus_class_match_registered);

fn smoke_smbus_probe_declines_wrong_subclass() -> TestResult {
    // #842: the smbus entry is a base-class match (0x0C, Serial Bus
    // Controller), so `probe` is offered every 0x0C function — USB
    // (subclass 0x03), FireWire (0x00), IPMI (0x07), … A wrong
    // subclass is an identity mismatch, not a broken device: the
    // ProbeError contract (bus spec §9.3) requires the
    // `NotForThisDriver` decline so `probe_all` falls through to
    // the next candidate. Pre-fix this returned `BadDevice`, a
    // terminal error that stops the walk, so this smoke fails on
    // the unfixed tree. The decline precedes any device access, so
    // a synthetic device suffices.
    use crate::smbus;
    use narf_bus::{BusAddr, BusDevice, BusDeviceCap, BusKind, DeviceId, PcieAddr, ProbeError};
    use narf_capabilities::Cap;
    use narf_memory::PhysAddr;
    let addr = PcieAddr::new(0, 0, 0x1F, 3);
    let dev = BusDevice {
        addr: BusAddr::Pcie(addr),
        id: DeviceId {
            vendor: smbus::SMBUS_VENDOR,
            device: smbus::SMBUS_ICH9_DEV,
            // The ICH9 SMBus function's slot and IDs, one subclass
            // byte different: class 0x0C, subclass 0x03 (USB).
            class: 0x0C0300,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie {
            addr,
            cfg_phys: PhysAddr::new(0),
        },
    };
    let cap =
        Cap::<BusDeviceCap, narf_capabilities::Write>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
    match smbus::probe(dev, cap) {
        Err(ProbeError::NotForThisDriver) => TestResult::Pass,
        Err(ProbeError::BadDevice) => {
            TestResult::Fail("smbus: wrong subclass declined as BadDevice, not NotForThisDriver")
        }
        Err(_) => TestResult::Fail("smbus: wrong subclass rejected with the wrong error"),
        Ok(_) => TestResult::Fail("smbus: probe must not claim a wrong-subclass device"),
    }
}
kernel_test_in!(
    "drivers/platform/smbus",
    smoke_smbus_probe_declines_wrong_subclass
);

fn smoke_smbus_probe_accepts_smbus_device() -> TestResult {
    // Positive half of #842: a device whose subclass IS 0x05 must
    // not be declined — the probe proceeds to bring-up and binds.
    // Runs against the machine's real SMBus function (on QEMU q35
    // the ICH9 SMBus, 8086:2930 at 00:1f.3 — the function the boot
    // walk binds); Skips where no 0x0C/0x05 function is enumerated.
    use crate::smbus;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{devices, BusDeviceCap, ProbeError};
    use narf_capabilities::Cap;
    // SAFETY: the kernel-test harness runs post-boot, so the
    // allocator is online and the bootloader handoff is complete;
    // `ECAM_DEFAULT_BASE` is QEMU q35's known-good ECAM window and
    // the enumerator only reads config space (rejecting all-1s),
    // so re-running init here is sound. (Same pattern as the VMD
    // enumeration smoke in drivers/storage.)
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let Some(dev) = devs.iter().find(|d| {
        ((d.id.class >> 16) & 0xFF) as u8 == smbus::SMBUS_PCI_CLASS
            && ((d.id.class >> 8) & 0xFF) as u8 == smbus::SMBUS_PCI_SUBCLASS
    }) else {
        return TestResult::Skip("no SMBus controller enumerated on this machine");
    };
    let cap =
        Cap::<BusDeviceCap, narf_capabilities::Write>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
    match smbus::probe(*dev, cap) {
        Ok(()) => TestResult::Pass,
        Err(ProbeError::NotForThisDriver) => {
            TestResult::Fail("smbus: probe declined a real SMBus device")
        }
        Err(_) => TestResult::Fail("smbus: probe of a real SMBus device failed"),
    }
}
kernel_test_in!(
    "drivers/platform/smbus",
    smoke_smbus_probe_accepts_smbus_device
);

fn smoke_smbus_pec_capability() -> TestResult {
    // #2752: Linux i801 gives FEATURE_SMBUS_PEC to ICH4 and later
    // only; the class match can also bind non-Intel SMBus functions,
    // whose register files have no AUX_CTL, so they get no PEC.
    use crate::smbus::{host_has_pec, SMBUS_ICH9_DEV, SMBUS_PCH_DEV, SMBUS_VENDOR};
    if !host_has_pec(SMBUS_VENDOR, SMBUS_ICH9_DEV) || !host_has_pec(SMBUS_VENDOR, SMBUS_PCH_DEV) {
        return TestResult::Fail("ICH9 / PCH SMBus hosts must check PEC in hardware");
    }
    if host_has_pec(SMBUS_VENDOR, 0x2483) || host_has_pec(SMBUS_VENDOR, 0x2413) {
        return TestResult::Fail("ICH3 and older have no hardware PEC");
    }
    if host_has_pec(0x1022, SMBUS_ICH9_DEV) {
        return TestResult::Fail("a non-Intel SMBus function must not get PEC");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/smbus", smoke_smbus_pec_capability);

fn smoke_asus_wmi_fan_curve_interpolate() -> TestResult {
    let curve = crate::asus_wmi::FanCurve::new((40, 20), (60, 40), (75, 70), (90, 100));
    if curve.interpolate(30) != 20 {
        return TestResult::Fail("below lowest point should cap at lowest pct");
    }
    if curve.interpolate(50) != 30 {
        return TestResult::Fail("linear interpolation failed (40..60)");
    }
    if curve.interpolate(100) != 100 {
        return TestResult::Fail("above highest point should cap at highest pct");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-platform", smoke_asus_wmi_fan_curve_interpolate);

fn smoke_acer_wmi_keycode_decode() -> TestResult {
    use narf_input::KeyCode;
    if crate::acer_wmi::acer_keycode(0x01) != Some(KeyCode::WLan) {
        return TestResult::Fail("0x01 should be WLan");
    }
    if crate::acer_wmi::acer_keycode(0x48) != Some(KeyCode::VolumeUp) {
        return TestResult::Fail("0x48 should be VolumeUp");
    }
    if crate::acer_wmi::acer_keycode(0x9999).is_some() {
        return TestResult::Fail("0x9999 should be None");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-platform", smoke_acer_wmi_keycode_decode);

fn smoke_alienware_wmi_guids_valid() -> TestResult {
    if crate::wmi_vendors::guid_str_to_bytes(crate::alienware_wmi::WMAX_CONTROL_GUID).is_none() {
        return TestResult::Fail("WMAX_CONTROL_GUID is invalid");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-platform", smoke_alienware_wmi_guids_valid);

fn smoke_system76_acpi_hid_valid() -> TestResult {
    if crate::system76_acpi::SYSTEM76_ACPI_HID.len() < 7 {
        return TestResult::Fail("System76 HID is invalid");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-platform", smoke_system76_acpi_hid_valid);

fn smoke_surface_acpi_hid_valid() -> TestResult {
    if crate::surface_acpi::SURFACE_BUTTON_HID.len() < 7 {
        return TestResult::Fail("Surface HID is invalid");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-platform", smoke_surface_acpi_hid_valid);

fn smoke_acpi_ec_discovery() -> TestResult {
    use crate::ec;
    if ec::with_ec(|_| {}).is_some() {
        TestResult::Pass
    } else {
        TestResult::Skip("ACPI EC not found (not a laptop config?)")
    }
}
kernel_test_in!("drivers/platform/ec", smoke_acpi_ec_discovery);

/// The installed EC must never move, be replaced, or be dropped.
///
/// `ec::probed_ec` reads the EC's address under the `GLOBAL_EC` lock,
/// releases the lock, and hands out a `&'static AcpiEc` used for whole
/// EC transactions — which is what lets the waits for the EC
/// run with interrupts enabled instead of masking them machine-wide.
/// That is only sound because `init` installs the EC exactly once and
/// nothing ever stores `None` back. A later "re-init the EC on resume"
/// change would invalidate it silently, leaving a data race reachable
/// only under a live SCI burst — so assert it directly: a repeat
/// `init()` must be refused and must not move the installed EC.
fn smoke_acpi_ec_address_is_stable() -> TestResult {
    use crate::ec;
    let before = match ec::dbg_ec_addr() {
        Some(a) => a,
        None => return TestResult::Skip("ACPI EC not initialized"),
    };
    // A repeat init must early-return, not rebuild (or even rewrite)
    // the installed EC.
    ec::init();
    match ec::dbg_ec_addr() {
        Some(a) if a == before => {}
        Some(_) => return TestResult::Fail("re-init MOVED the installed EC"),
        None => return TestResult::Fail("re-init removed the installed EC"),
    }
    // And the unlocked accessor must hand back exactly that EC.
    match ec::probed_ec().map(|ec| ec as *const _ as usize) {
        Some(a) if a == before => TestResult::Pass,
        Some(_) => TestResult::Fail("probed_ec disagrees with the installed address"),
        None => TestResult::Fail("probed_ec lost the installed EC"),
    }
}
kernel_test_in!("drivers/platform/ec", smoke_acpi_ec_address_is_stable);

// ── ACPI thermal fixtures ──────────────────────────────────────
//
// Hand-encoded AML (the encoder idiom of aml's own e2e tests),
// appended to the boot namespace under unique names — no reset, so
// the real namespace and sibling fixtures are untouched. The
// fixture zone's `_TMP` reads a mutable Name (TMPV) the test
// rewrites through a fixture SETT method; the fixture fan's
// `_FSL`/`_ON`/`_OFF` Store their effect into Names the test reads
// back. The whole sense → decide → actuate loop is therefore driven
// and observed through the public AML surface, exactly as on real
// firmware.

/// PkgLength + NameString(`\SEG`) + body wrapper for Device /
/// ThermalZone terms (ExtOpPrefix + ext op).
fn fx_wrap(ext_op: u8, seg: &[u8; 4], inside: &[u8]) -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    // PkgLength counts the PkgLength field itself.
    let rest = 1 + 4 + inside.len(); // NameString (root + seg) + inside
    let value = if rest + 1 < 64 { rest + 1 } else { rest + 2 };
    let mut v = Vec::new();
    v.push(0x5B); // ExtOpPrefix
    v.push(ext_op);
    if value < 64 {
        v.push(value as u8);
    } else {
        v.push(0x40 | (value as u8 & 0x0F));
        v.push((value >> 4) as u8);
    }
    v.push(b'\\');
    v.extend_from_slice(seg);
    v.extend_from_slice(inside);
    v
}

/// MethodOp with a single-byte PkgLength (all fixture methods are
/// small enough).
fn fx_method(seg: &[u8; 4], flags: u8, body: &[u8]) -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let value = 1 + 4 + 1 + body.len(); // PkgLength counts itself
    let mut v = Vec::new();
    v.push(0x14); // MethodOp
    v.push(value as u8);
    v.extend_from_slice(seg);
    v.push(flags);
    v.extend_from_slice(body);
    v
}

/// Name(seg, WordPrefix value).
fn fx_name_word(seg: &[u8; 4], value: u16) -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let mut v = Vec::new();
    v.push(0x08); // NameOp
    v.extend_from_slice(seg);
    v.push(0x0B); // WordPrefix
    v.extend_from_slice(&value.to_le_bytes());
    v
}

/// Name(seg, BytePrefix value).
fn fx_name_byte(seg: &[u8; 4], value: u8) -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let mut v = Vec::new();
    v.push(0x08); // NameOp
    v.extend_from_slice(seg);
    v.push(0x0A); // BytePrefix
    v.push(value);
    v
}

/// Name(seg, 0) via ZeroOp.
#[cfg(feature = "kernel-test")]
fn fx_name_zero(seg: &[u8; 4]) -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let mut v = Vec::new();
    v.push(0x08); // NameOp
    v.extend_from_slice(seg);
    v.push(0x00); // ZeroOp
    v
}

/// NameString `\A.B` (root + DualNamePrefix + two segs).
fn fx_ref2(a: &[u8; 4], b: &[u8; 4]) -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let mut v = Vec::new();
    v.push(b'\\');
    v.push(0x2E); // DualNamePrefix
    v.extend_from_slice(a);
    v.extend_from_slice(b);
    v
}

/// Method body `Return(\ZONE.TMPV)`.
fn fx_tmp_body(zone: &[u8; 4]) -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let mut v = Vec::new();
    v.push(0xA4); // ReturnOp
    v.extend_from_slice(&fx_ref2(zone, b"TMPV"));
    v
}

/// ThermalZone(TZ98) { TMPV=3132, _TMP, _CRT=3732, _PSV=3532 } —
/// 3132 deciK = 40.05 C, _CRT 100.05 C, _PSV 80.05 C.
fn fx_zone98() -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let mut inside = Vec::new();
    inside.extend_from_slice(&fx_name_word(b"TMPV", 3132));
    inside.extend_from_slice(&fx_method(b"_TMP", 0, &fx_tmp_body(b"TZ98")));
    inside.extend_from_slice(&fx_name_word(b"_CRT", 3732));
    inside.extend_from_slice(&fx_name_word(b"_PSV", 3532));
    fx_wrap(0x85, b"TZ98", &inside)
}

/// ThermalZone(TZ99) { TMPV, _TMP, SETT, _CRT=3732, _AC0=3332 } —
/// deliberately NO _PSV: the bridge maps warn ← _AC0 (60.05 C),
/// the retired platform duplicate would have used _CRT − 10 C
/// (90.05 C), so the Warm step at 70.05 C distinguishes them. _AL0 binds
/// the zone to FAN9.
/// Plus Device(FAN9) { _HID="PNP0C0B", FANL=0xFF, FONS=0, _FIF,
/// _ON, _OFF, _FSL } with observable actuation state.
#[cfg(feature = "kernel-test")]
fn fx_zone99_fan9() -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let mut zone = Vec::new();
    zone.extend_from_slice(&fx_name_word(b"TMPV", 3132));
    zone.extend_from_slice(&fx_method(b"_TMP", 0, &fx_tmp_body(b"TZ99")));
    // Method(SETT, 1) { Store(Arg0, \TZ99.TMPV) }
    let mut sett = Vec::new();
    sett.push(0x70); // StoreOp
    sett.push(0x68); // Arg0
    sett.extend_from_slice(&fx_ref2(b"TZ99", b"TMPV"));
    zone.extend_from_slice(&fx_method(b"SETT", 1, &sett));
    zone.extend_from_slice(&fx_name_word(b"_CRT", 3732));
    zone.extend_from_slice(&fx_name_word(b"_AC0", 3332));
    // Name(_AL0, Package { \FAN9 })
    zone.push(0x08);
    zone.extend_from_slice(b"_AL0");
    zone.extend_from_slice(&[0x12, 7, 1]);
    zone.extend_from_slice(b"\\FAN9");
    let mut blob = fx_wrap(0x85, b"TZ99", &zone);

    let mut fan = Vec::new();
    // Name(_HID, "PNP0C0B")
    fan.push(0x08);
    fan.extend_from_slice(b"_HID");
    fan.push(0x0D); // StringPrefix
    fan.extend_from_slice(b"PNP0C0B");
    fan.push(0x00);
    fan.extend_from_slice(&fx_name_byte(b"FANL", 0xFF));
    fan.extend_from_slice(&fx_name_zero(b"FONS"));
    // Method(_FIF, 0) { Return(Package { 0, 1, 0, 0 }) } — the
    // spec _FIF shape (ACPI 6.5 §11.3.1.1): Revision 0,
    // FineGrainControl 1 (so _FSL takes a Level in 0..=100, a
    // percentage of maximum speed, §11.3.1.3), StepSize 0 (no
    // recommended step declared), LowSpeedNotificationSupport 0.
    // (The previous body returned the Integer 1 — not a well-formed
    // _FIF result; only the retired probe's "any _FIF that evaluates
    // counts as fine-grained, on an invented 10-step ladder" fiction
    // ever read a ladder into it.)
    fan.extend_from_slice(&fx_method(
        b"_FIF",
        0,
        &[
            0xA4, // ReturnOp
            0x12, // PackageOp
            0x06, // PkgLength (counts the PkgLength byte itself)
            0x04, // NumElements
            0x00, // Revision = 0
            0x01, // FineGrainControl = 1
            0x00, // StepSize = 0
            0x00, // LowSpeedNotificationSupport = 0
        ],
    ));
    // Method(_ON, 0) { Store(1, \FAN9.FONS) }
    let mut on = Vec::new();
    on.push(0x70);
    on.push(0x01); // OneOp
    on.extend_from_slice(&fx_ref2(b"FAN9", b"FONS"));
    fan.extend_from_slice(&fx_method(b"_ON_", 0, &on));
    // Method(_OFF, 0) { Store(0, \FAN9.FONS) }
    let mut off = Vec::new();
    off.push(0x70);
    off.push(0x00); // ZeroOp
    off.extend_from_slice(&fx_ref2(b"FAN9", b"FONS"));
    fan.extend_from_slice(&fx_method(b"_OFF", 0, &off));
    // Method(_FSL, 1) { Store(Arg0, \FAN9.FANL) }
    let mut fsl = Vec::new();
    fsl.push(0x70);
    fsl.push(0x68); // Arg0
    fsl.extend_from_slice(&fx_ref2(b"FAN9", b"FANL"));
    fan.extend_from_slice(&fx_method(b"_FSL", 1, &fsl));
    blob.extend_from_slice(&fx_wrap(0x82, b"FAN9", &fan));
    blob
}

/// Production gets the thermal registry from power's Stage::PostCore
/// `thermal-registry` initcall. A sibling power smoke ends with
/// `thermal::__test_reset()`, so re-init here only if a reset landed
/// first — the power crate's own test idiom.
fn ensure_thermal_registry() {
    if !narf_power::thermal::has_active_cooling() {
        narf_power::thermal::init();
    }
}

/// Read an Integer Name node back out of the namespace.
fn fx_name_int(path: &str) -> Option<u64> {
    match narf_aml::find_node(path).and_then(|n| n.value) {
        Some(narf_aml::NameValue::Integer(v)) => Some(v),
        _ => None,
    }
}

/// (temp_milli, state) of a registered generic-registry zone.
fn snap_zone(path: &str) -> Option<(i32, narf_power::thermal::ThermalState)> {
    narf_power::thermal::zones_snapshot()
        .into_iter()
        .find(|(n, _, _)| n == path)
        .map(|(_, t, s)| (t, s))
}

fn smoke_acpi_thermal_discovery() -> TestResult {
    // Zone-count assertion against a fixture namespace (#915): the
    // previous body asserted nothing — `zone_count() >= 0` is true
    // for a `usize` even with the registry never initialised, which
    // is how the dead loop shipped unnoticed.
    let blob = fx_zone98();
    if narf_aml::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("fixture ThermalZone parse failed");
    }
    // The ACPI layer must enumerate the fixture zone...
    let zones = narf_power::acpi_thermal::enumerate();
    let zone = match zones.iter().find(|z| z.path == "\\TZ98") {
        Some(z) => z,
        None => return TestResult::Fail("enumerate() missed the fixture zone"),
    };
    // ...with its trip points modelled (TZ98: _CRT 100.05 C,
    // _PSV 80.05 C).
    let trips = zone.trip_points();
    if trips.critical_milli_c != Some(100_050) || trips.passive_milli_c != Some(80_050) {
        return TestResult::Fail("fixture zone trip points modelled wrong");
    }
    // The bridge must land it in the generic registry, and the
    // registry's zone count must grow by exactly the bridge's count.
    ensure_thermal_registry();
    let cap = narf_power::bootstrap_thermal_authority();
    let before = narf_power::thermal::zone_count();
    let n = narf_power::acpi_thermal::register_with_generic_registry(&cap);
    if n == 0 {
        return TestResult::Fail("bridge registered no zones (fixture zone should be new)");
    }
    if narf_power::thermal::zone_count() != before + n {
        return TestResult::Fail("zone_count did not grow by the bridge's registered count");
    }
    if snap_zone("\\TZ98").is_none() {
        return TestResult::Fail("fixture zone missing from the generic registry");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/thermal", smoke_acpi_thermal_discovery);

#[cfg(feature = "kernel-test")]
fn smoke_thermal_loop_end_to_end() -> TestResult {
    use narf_power::thermal::ThermalState;

    // (1) Composition: power's registry initcall is registered at a
    // stage ordered before the Stage::Subsys producers. This is the
    // #907 regression oracle — with the initcall absent (or moved
    // to Subsys, where frame's registration order runs platform's
    // producers first), registration in a real boot fails
    // NotInitialised and the loop is dead.
    let postcore = narf_init::registered_names(narf_init::Stage::PostCore);
    if !postcore.contains(&"thermal-registry") {
        return TestResult::Fail("thermal-registry initcall missing at Stage::PostCore");
    }
    let subsys = narf_init::registered_names(narf_init::Stage::Subsys);
    if subsys.contains(&"thermal-registry") {
        return TestResult::Fail("thermal-registry must not sit at Stage::Subsys");
    }

    // A registry without the level an earlier smoke asked of all devices.
    narf_power::thermal::__test_reset();
    narf_power::thermal::init();

    // (2) Fixture namespace: TZ99 + FAN9 (see fx_zone99_fan9).
    // SAFETY: serialized smoke; the scope restores the live namespace.
    let _namespace = unsafe { narf_aml::__test_namespace_scope() };
    let blob = fx_zone99_fan9();
    if narf_aml::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("fixture zone/fan parse failed");
    }

    // (3) Producers, in boot order (platform registers acpi-thermal
    // before acpi-fan). thermal::init also spawns the poll task; it
    // samples the same fixture state, so it cannot disturb the
    // assertions below — every actuation is a pure function of the
    // current fixture temperature.
    crate::thermal::init();
    crate::fan::init();

    // Prime one sample: temperature lands, state stays Normal, and
    // the fan is untouched (no crossing → no actuation).
    let _ = narf_power::acpi_thermal::sample_all();
    match snap_zone("\\TZ99") {
        Some((40_050, ThermalState::Normal)) => {}
        _ => return TestResult::Fail("fixture zone not sampling as Normal at 40.05 C"),
    }
    if fx_name_int("\\FAN9.FONS") != Some(0) || fx_name_int("\\FAN9.FANL") != Some(0xFF) {
        return TestResult::Fail("fan actuated before any crossing");
    }

    // (4) Warm crossing: SETT 3432 deciK = 70.05 C. With the
    // bridge's warn ← _AC0 mapping (60.05 C) this is Warm; under the
    // retired duplicate's _CRT − 10 C warn (90.05 C) it would stay
    // Normal and the fan would never move — this step pins the
    // unification (#910), not just the loop.
    // The fixture fan is fine-grained (§11.3.1.1) and its _FIF declares no
    // StepSize: it has 100 states of one percent, and each reading above
    // _AC0 takes it one further (step_wise). AcpiFan maps that to _ON plus
    // _FSL with the percentage (§11.3.1.3).
    if narf_aml::eval::evaluate_method("\\TZ99.SETT", &[narf_aml::Value::Integer(3432)]).is_err() {
        return TestResult::Fail("fixture SETT method failed");
    }
    let _ = narf_power::acpi_thermal::sample_all();
    match snap_zone("\\TZ99") {
        Some((70_050, ThermalState::Warm)) => {}
        _ => return TestResult::Fail("70.05 C did not classify Warm (bridge warn mapping?)"),
    }
    if fx_name_int("\\FAN9.FONS") != Some(1) {
        return TestResult::Fail("Warm crossing did not turn the fan on (_ON)");
    }
    let first = fx_name_int("\\FAN9.FANL");
    let _ = narf_power::acpi_thermal::sample_all();
    let second = fx_name_int("\\FAN9.FANL");
    // The monitor may have read the zone as well.
    if !first.is_some_and(|l| (1..100).contains(&l)) || second <= first {
        return TestResult::Fail("each reading above _AC0 must take the fan a step up");
    }

    // (5) Critical crossing: 3832 deciK = 110.05 C ≥ _CRT. The machine is
    // asked to shut down; the worker that would do it is held.
    use narf_power::orderly;
    orderly::__hold_worker_for_test(true);
    orderly::__reset_for_test();
    let hot =
        narf_aml::eval::evaluate_method("\\TZ99.SETT", &[narf_aml::Value::Integer(3832)]).is_ok();
    let _ = narf_power::acpi_thermal::sample_all();
    let critical = snap_zone("\\TZ99");
    let asked = orderly::pending();

    // (6) Back to Normal: 3132 deciK = 40.05 C. State 0 → _OFF.
    // Leaves the fixture in the Normal band so the lingering poll
    // task idles at level 0.
    let _ = narf_aml::eval::evaluate_method("\\TZ99.SETT", &[narf_aml::Value::Integer(3132)]);
    let _ = narf_power::acpi_thermal::sample_all();
    orderly::__reset_for_test();
    orderly::__hold_worker_for_test(false);
    if !hot || critical != Some((110_050, ThermalState::Critical)) {
        return TestResult::Fail("110.05 C did not classify Critical");
    }
    if asked != Some(orderly::OrderlyReason::HwProtection) {
        return TestResult::Fail("reaching _CRT did not ask for a protection shutdown");
    }
    match snap_zone("\\TZ99") {
        Some((40_050, ThermalState::Normal)) => {}
        _ => return TestResult::Fail("return to 40.05 C did not classify Normal"),
    }
    if fx_name_int("\\FAN9.FONS") != Some(0) {
        return TestResult::Fail("Normal crossing did not turn the fan off (_OFF)");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
kernel_test_in!("drivers/platform/thermal", smoke_thermal_loop_end_to_end);

// ── Vendor fan controls ──────────────────────────────────────────
//
// The vendor laptop fan controls (ThinkPad HFSP EC field, ASUS fan
// boost) are no cooling devices, as in Linux: a hot zone leaves the
// fan to the embedded controller. These fixtures observe the vendor
// wire writes in fixture firmware, in the fx_zone99_fan9 idiom: the
// expected values are the vendor protocols' own (thinkpad_acpi.c fan
// levels 0..=7 + full-speed; asus-wmi.c DEVID_FAN_BOOST 0x00110018
// with mode values 0/1/2 via DEVS 0x53564544).

/// Absolute path of the ThinkPad fan-level EC field, and its byte
/// offset inside the EC window (`dsdt.dsl:5201`).
const THINKPAD_HFSP_PATH: &str = r"\_SB.PCI0.LPC0.EC0.HFSP";
const THINKPAD_HFSP_OFFSET: usize = 0x2F;

/// Read back the last fan level `set_fan_level` wrote, via the same
/// `oregion::read_field` path production reads go through.
fn fx_hfsp_level() -> Option<u64> {
    narf_aml::oregion::read_field(THINKPAD_HFSP_PATH).ok()
}

fn smoke_thinkpad_fan_is_left_to_the_ec() -> TestResult {
    use narf_aml::oregion::{
        register_field, register_region, FieldInfo, OpRegionInfo, RegionSpace,
    };
    use narf_memory::frame::alloc_frame;

    // Frame-backed stand-in for the EC window: the QEMU test VM has
    // no ThinkPad EC, so the HFSP field is registered at its real
    // path, bit offset (0x2F * 8), and access kind (ByteAcc) against
    // a 256-byte SystemMemory region — the field shape is the real
    // firmware's (`Field (ECOR, ByteAcc, NoLock, Preserve)`); only
    // the backing store is a test frame. 0xAA is a sentinel the
    // vendor ladder can never produce (its values are 0..=7 and
    // 255), so "never written" is observable.
    let frame = match alloc_frame() {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("alloc_frame"),
    };
    let phys = frame.start_address();
    let addr = phys.raw();
    // SAFETY: the frame is exclusively ours; seed the HFSP byte.
    unsafe {
        phys.kernel_mut_ptr::<u8>()
            .add(THINKPAD_HFSP_OFFSET)
            .write(0xAA);
    }
    register_region(OpRegionInfo {
        path: alloc::string::String::from(r"\_SB.PCI0.LPC0.EC0.ECRM").into(),
        space: RegionSpace::SystemMemory,
        offset: addr,
        length: 0x100,
    });
    register_field(FieldInfo {
        path: alloc::string::String::from(THINKPAD_HFSP_PATH).into(),
        region_path: alloc::string::String::from(r"\_SB.PCI0.LPC0.EC0.ECRM").into(),
        bit_offset: (THINKPAD_HFSP_OFFSET * 8) as u64,
        bit_length: 8,
        access_kind: 1, // ByteAcc
        update_rule: 0, // Preserve
        lock_rule: false,
        index_field: None,
        bank_field: None,
    });
    // The field stays registered: the frame is never freed.
    if fx_hfsp_level() != Some(0xAA) {
        return TestResult::Fail("fixture HFSP sentinel missing");
    }
    'steps: {
        crate::thinkpad_acpi::__test_reset();
        ensure_thermal_registry();
        let cap = narf_power::bootstrap_thermal_authority();
        if narf_power::thermal::install_active_cooling(&cap, narf_power::thermal::StepPolicy)
            .is_err()
        {
            break 'steps TestResult::Fail("install_active_cooling rejected a live cap");
        }
        let zone = match narf_power::thermal::register_zone(&cap, "TZTP", 70_000, 90_000) {
            Ok(id) => id,
            Err(_) => break 'steps TestResult::Fail("register_zone rejected a live cap"),
        };

        // Warm, critical, normal: the EC goes on controlling the fan.
        for milli_c in [75_000, 95_000, 50_000] {
            let _ = narf_power::thermal::record_temp(zone, milli_c);
        }
        if fx_hfsp_level() != Some(0xAA) {
            break 'steps TestResult::Fail("a thermal zone took the fan from the EC");
        }
        // The control itself: a level, full speed, and back to the firmware.
        use crate::thinkpad_acpi::{set_fan_level, FanLevel};
        for (level, wire) in [
            (FanLevel::L5, 5),
            (FanLevel::FullSpeed, 255),
            (FanLevel::Auto, 0),
        ] {
            set_fan_level(level);
            if fx_hfsp_level() != Some(wire) {
                break 'steps TestResult::Fail("set_fan_level wrote the wrong HFSP value");
            }
        }
        TestResult::Pass
    }
}
kernel_test_in!(
    "drivers/platform/thermal",
    smoke_thinkpad_fan_is_left_to_the_ec
);

/// Fixture ASUS WMI device: Names LSTM/LSTD/LSTC/LSTZ (sentinel 0xEE)
/// and `Method(WMAA, 3)` shaped like a real ATKD `WMNB`: it splits the
/// Arg2 `struct bios_args` buffer with `CreateDWordField(Arg2, ...)`
/// into IIA0..IIA4, then records Arg1 (method id) → LSTM, IIA0 (devid)
/// → LSTD, IIA1 (ctrl) → LSTC and `IIA2 | IIA3 | IIA4` → LSTZ, and
/// returns `One`, the firmware's "done". Paired with
/// `__test_install_guid` for the ASUS WMI GUID it models the ATKD
/// method surface `asus_wmi::set_devstate` invokes. 0xEE never occurs
/// in the recorded values (DEVS 0x53564544, devid 0x00110018,
/// ctrl 0..=2, zero padding), so "never written" is observable.
fn fx_atk9() -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let mut inside = Vec::new();
    for name in [b"LSTM", b"LSTD", b"LSTC", b"LSTZ"] {
        inside.extend_from_slice(&fx_name_byte(name, 0xEE));
    }
    let mut body = Vec::new();
    body.push(0x70); // Store(Arg1, \ATK9.LSTM)
    body.push(0x69);
    body.extend_from_slice(&fx_ref2(b"ATK9", b"LSTM"));
    // CreateDWordField(Arg2, 4 * i, IIAi) for i in 0..5
    for (i, field) in [b"IIA0", b"IIA1", b"IIA2", b"IIA3", b"IIA4"]
        .iter()
        .enumerate()
    {
        body.extend_from_slice(&[0x8A, 0x6A, 0x0A, 4 * i as u8]);
        body.extend_from_slice(*field);
    }
    for (field, name) in [(b"IIA0", b"LSTD"), (b"IIA1", b"LSTC")] {
        body.push(0x70); // StoreOp
        body.extend_from_slice(field);
        body.extend_from_slice(&fx_ref2(b"ATK9", name));
    }
    // Store(Or(Or(IIA2, IIA3), IIA4), \ATK9.LSTZ)
    body.extend_from_slice(&[0x70, 0x7D, 0x7D]);
    body.extend_from_slice(b"IIA2IIA3");
    body.push(0x00);
    body.extend_from_slice(b"IIA4");
    body.push(0x00);
    body.extend_from_slice(&fx_ref2(b"ATK9", b"LSTZ"));
    body.push(0xA4); // ReturnOp
    body.push(0x01); // OneOp
                     // MethodOp with a two-byte PkgLength (the body is over 58 bytes).
    let value = 2 + 4 + 1 + body.len();
    let mut method = alloc::vec![0x14, 0x40 | (value as u8 & 0x0F), (value >> 4) as u8];
    method.extend_from_slice(b"WMAA");
    method.push(3); // three arguments
    method.extend_from_slice(&body);
    inside.extend_from_slice(&method);
    fx_wrap(0x82, b"ATK9", &inside)
}

fn smoke_asus_fan_boost_mode_on_the_wire() -> TestResult {
    let blob = fx_atk9();
    if narf_aml::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("fixture ATK9 parse failed");
    }
    let guid = match crate::wmi_vendors::guid_str_to_bytes(crate::asus_wmi::ASUS_WMI_GUID) {
        Some(g) => g,
        None => return TestResult::Fail("ASUS WMI GUID did not encode"),
    };
    narf_aml::wmi::__test_install_guid(guid, "\\ATK9", *b"AA");
    if fx_name_int("\\ATK9.LSTC") != Some(0xEE) {
        return TestResult::Fail("fixture ATK9 sentinel missing");
    }
    crate::asus_wmi::__test_reset();
    // A DEVS call (method id 0x53564544) whose bios_args carry
    // ASUS_WMI_DEVID_FAN_BOOST_MODE (0x00110018) in arg0, ctrl 0 in arg1
    // and zeros after them (asus_wmi_set_devstate →
    // asus_wmi_evaluate_method3). The fixture reads them through
    // CreateDWordField(Arg2, ...), as WMNB does.
    use crate::asus_wmi::{set_fan_boost_mode, FanBoostMode};
    let _ = set_fan_boost_mode(FanBoostMode::Normal);
    if fx_name_int("\\ATK9.LSTM") != Some(u64::from(crate::asus_wmi::METHODID_DEVS)) {
        return TestResult::Fail("fan boost write did not use DEVS (0x53564544)");
    }
    if fx_name_int("\\ATK9.LSTD") != Some(0x0011_0018) {
        return TestResult::Fail("fan boost write carried the wrong devid");
    }
    if fx_name_int("\\ATK9.LSTZ") != Some(0) {
        return TestResult::Fail("bios_args arg2..arg4 must be zero");
    }
    if fx_name_int("\\ATK9.LSTC") != Some(0) {
        return TestResult::Fail("Normal must be ctrl 0");
    }
    let _ = set_fan_boost_mode(FanBoostMode::Overboost);
    if fx_name_int("\\ATK9.LSTC") != Some(1) {
        return TestResult::Fail("Overboost must be ctrl 1");
    }
    let _ = set_fan_boost_mode(FanBoostMode::Silent);
    if fx_name_int("\\ATK9.LSTC") != Some(2) {
        return TestResult::Fail("Silent must be ctrl 2");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/thermal",
    smoke_asus_fan_boost_mode_on_the_wire
);

fn smoke_ec_sci_dispatch_notifies_subscribers() -> TestResult {
    use crate::ec;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    ec::__test_reset_sci();

    // Synthetic GPE event: install a subscriber that records when an
    // unclaimed-GPE notification fires, then synthesise the dispatch
    // path directly. Going through the SCI vector would require a
    // live IOAPIC route that QEMU doesn't always provide for the
    // FADT-supplied SCI_INT, so we exercise the dispatcher entry
    // point — which is also what `init_sci()` installs as the IRQ
    // handler.
    let saw = Arc::new(AtomicBool::new(false));
    let count = Arc::new(AtomicU64::new(0));
    let saw_c = saw.clone();
    let count_c = count.clone();
    ec::subscribe_platform_event(move |ev| {
        count_c.fetch_add(1, Ordering::Release);
        if let ec::PlatformEvent::PowerButton = ev {
            saw_c.store(true, Ordering::Release);
        }
    });

    // Verify the dispatcher's bookkeeping increments. We can't
    // simulate PM1 status without poking the chipset, so this test
    // exercises only the counter path; PM1 dispatch is covered when
    // the kernel-test harness actually fires the SCI on real
    // hardware.
    let before = ec::sci_fire_count();
    ec::dispatch_sci();
    let after = ec::sci_fire_count();
    if after != before + 1 {
        return TestResult::Fail("sci_fire_count did not increment");
    }
    let _ = saw;
    let _ = count;
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/ec",
    smoke_ec_sci_dispatch_notifies_subscribers
);

/// Verify `dispatch_sci` is truly alloc-free when called from simulated
/// IRQ context. The `AllocContext::Sleepable` debug assert fires on
/// any `slab::alloc` call while `in_irq_depth > 0`, so this test would
/// **panic** (not return Fail) if the ISR path allocates.
///
/// This is the regression test for the Wave-23 fix — ensures the
/// deferred-drain design holds under repeated SCI fires.
#[cfg(target_arch = "x86_64")]
fn smoke_ec_dispatch_sci_from_irq_context() -> TestResult {
    use crate::ec;
    use narf_lib::context::{enter_irq, exit_irq};

    ec::__test_reset_sci();

    // Fire dispatch_sci 8 times from simulated IRQ context.
    // If any path inside dispatch_sci allocates from the sleepable
    // heap, the debug_assert_consistent() check in slab::alloc
    // will panic (which is visible as a test panic, not a Fail).
    for _ in 0..8 {
        enter_irq();
        ec::dispatch_sci();
        exit_irq();
    }

    // Counters should have advanced.
    if ec::sci_fire_count() < 8 {
        return TestResult::Fail("sci_fire_count did not advance across 8 simulated IRQ fires");
    }

    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "drivers/platform/ec",
    smoke_ec_dispatch_sci_from_irq_context
);

#[cfg(target_arch = "x86_64")]
fn smoke_ec_handle_gpe_unclaimed_notifies() -> TestResult {
    use crate::ec;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};

    ec::__test_reset_sci();
    let last = Arc::new(AtomicU32::new(0));
    let l = last.clone();
    ec::subscribe_platform_event(move |ev| {
        if let ec::PlatformEvent::UnclaimedGpe(n) = ev {
            l.store(n, Ordering::Release);
        }
    });
    // Pick a GPE bit unlikely to have any AML _Lxx/_Exx method
    // wired by QEMU's stock DSDT (we want the fall-through
    // unclaimed path). 0x42 is reserved territory on every QEMU
    // board.
    ec::__test_handle_gpe(0x42);
    if last.load(Ordering::Acquire) != 0x42 {
        return TestResult::Fail("UnclaimedGpe(0x42) was not notified");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "drivers/platform/ec",
    smoke_ec_handle_gpe_unclaimed_notifies
);

#[cfg(target_arch = "x86_64")]
fn smoke_ec_handle_gpe_routes_through_dispatch() -> TestResult {
    // `handle_gpe` routes every GPE through `narf_aml::gpe::dispatch`:
    // a native handler registered for the GPE runs and no
    // `UnclaimedGpe` notification fires. The shared handler table is
    // reset before and after so no other smoke sees this registration.
    use crate::ec;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};

    static HITS: AtomicU32 = AtomicU32::new(0);

    fn native_handler(gpe: u32) {
        if gpe == 0x42 {
            HITS.fetch_add(1, Ordering::Relaxed);
        }
    }

    ec::__test_reset_sci();
    narf_aml::gpe::__reset_for_test();
    HITS.store(0, Ordering::Relaxed);
    let unclaimed = Arc::new(AtomicU32::new(0));
    let u = unclaimed.clone();
    ec::subscribe_platform_event(move |ev| {
        if let ec::PlatformEvent::UnclaimedGpe(n) = ev {
            u.store(n, Ordering::Release);
        }
    });

    narf_aml::gpe::register_native_handler(0x42, native_handler);
    ec::__test_handle_gpe(0x42);

    let hits = HITS.load(Ordering::Acquire);
    let unclaimed = unclaimed.load(Ordering::Acquire);
    narf_aml::gpe::__reset_for_test();
    if hits != 1 {
        return TestResult::Fail("native GPE handler not called exactly once via handle_gpe");
    }
    if unclaimed != 0 {
        return TestResult::Fail("UnclaimedGpe fired despite a registered native handler");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "drivers/platform/ec",
    smoke_ec_handle_gpe_routes_through_dispatch
);

#[cfg(target_arch = "x86_64")]
fn smoke_ec_synthetic_gpe_block_walk() -> TestResult {
    // Verify the bit-walk arithmetic in dispatch_gpe_block by
    // injecting a synthetic status-byte array. base_gsi=0,
    // status[0]=0b0000_0010 + status[1]=0b0001_0000 means GPEs
    // 1 and 12 fired. Both should land in handle_gpe and (since
    // no AML method exists for either) emit UnclaimedGpe with
    // the correct GPE numbers.
    use crate::ec;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::Ordering;

    ec::__test_reset_sci();
    let seen = Arc::new(narf_lib::sync::IrqSafeSpinLock::new(Vec::<u32>::new()));
    let s = seen.clone();
    ec::subscribe_platform_event(move |ev| {
        if let ec::PlatformEvent::UnclaimedGpe(n) = ev {
            s.lock().push(n);
        }
    });
    // status[8] = 0b0000_1100 → bits 2 and 3 set in byte 8
    // → gpe_num = 0 + 8*8 + 2 = 0x42 and = 0x43. Both are
    // unclaimed in QEMU's stock DSDT (no \_GPE._L42/_E42 etc).
    ec::__test_dispatch_synthetic_block(0, &[0, 0, 0, 0, 0, 0, 0, 0, 0b0000_1100]);
    let g = seen.lock();
    if g.len() != 2 {
        return TestResult::Fail("expected 2 unclaimed-gpe events");
    }
    if !g.contains(&0x42) {
        return TestResult::Fail("expected UnclaimedGpe(0x42)");
    }
    if !g.contains(&0x43) {
        return TestResult::Fail("expected UnclaimedGpe(0x43)");
    }
    let _ = Ordering::Release; // keep import alive
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("drivers/platform/ec", smoke_ec_synthetic_gpe_block_walk);

/// Simulated-EC port conversation feeding the thermal loop (#915
/// remainder). The platform/power harnesses had no simulated EC
/// to drive: `narf_aml::ec::FakeEcIo` existed but shortcut the
/// port conversation (direct memory access, no IBF/OBF phasing).
/// This smoke drives the full ACPI 6.5 §12.3 conversation through
/// the fake's phased methods — RD_EC/WR_EC/QR_EC with IBF/OBF
/// transitions asserted at each step — then feeds the EC-read
/// temperature into the thermal registry and asserts the
/// governor classification. It pins the harness, not production:
/// production EC reads still go through real port I/O; what this
/// proves is that a simulated EC can drive the thermal decision
/// path end to end in tests. The fake's temperature encoding
/// (one EC byte = one degree C) is a fixture choice, not a claim
/// about any real EC's register layout.
fn smoke_simulated_ec_conversation_feeds_thermal() -> TestResult {
    use narf_aml::ec::{
        FakeEcIo, CMD_QR_EC, CMD_RD_EC, CMD_WR_EC, STATUS_IBF, STATUS_OBF, STATUS_SCI_EVT,
    };
    use narf_power::thermal::ThermalState;

    // (1) Seed: EC temperature register 0x60 reads 75.
    let mut fake = FakeEcIo::new();
    fake.set_mem(0x60, 75);

    // (2) RD_EC conversation, mirroring the driver's wait
    // sequence: IBF clear → write cmd → drain → IBF clear →
    // write addr → drain → OBF set → read data.
    if fake.read_status() & STATUS_IBF != 0 {
        return TestResult::Fail("fresh fake must start with IBF clear");
    }
    if !fake.write_cmd(CMD_RD_EC) {
        return TestResult::Fail("RD_EC command rejected");
    }
    if fake.read_status() & STATUS_IBF == 0 {
        return TestResult::Fail("command write must set IBF");
    }
    if !fake.drain_input() {
        return TestResult::Fail("command drain rejected");
    }
    if fake.read_status() & STATUS_IBF != 0 {
        return TestResult::Fail("drain must clear IBF");
    }
    if !fake.write_data(0x60) {
        return TestResult::Fail("address write rejected");
    }
    if !fake.drain_input() {
        return TestResult::Fail("address drain rejected");
    }
    if fake.read_status() & STATUS_OBF == 0 {
        return TestResult::Fail("address drain must set OBF");
    }
    match fake.read_data() {
        Some(75) => {}
        _ => return TestResult::Fail("RD_EC conversation read wrong temperature"),
    }

    // (3) WR_EC conversation: store a fan-duty byte, read it
    // back through a fresh RD_EC conversation.
    if !fake.write_cmd(CMD_WR_EC) || !fake.drain_input() {
        return TestResult::Fail("WR_EC command rejected");
    }
    if !fake.write_data(0x61) || !fake.drain_input() {
        return TestResult::Fail("WR_EC address rejected");
    }
    if !fake.write_data(0x2A) || !fake.drain_input() {
        return TestResult::Fail("WR_EC value rejected");
    }
    if !fake.write_cmd(CMD_RD_EC) || !fake.drain_input() {
        return TestResult::Fail("read-back command rejected");
    }
    if !fake.write_data(0x61) || !fake.drain_input() {
        return TestResult::Fail("read-back address rejected");
    }
    match fake.read_data() {
        Some(0x2A) => {}
        _ => return TestResult::Fail("WR_EC value did not land in EC memory"),
    }

    // (4) QR_EC conversation: two queued queries, SCI set until
    // the queue drains, then an empty-queue query reads 0.
    fake.queue_query(0x08);
    fake.queue_query(0xA0);
    if fake.read_status() & STATUS_SCI_EVT == 0 {
        return TestResult::Fail("queued queries must set SCI_EVT");
    }
    for want in [0x08u8, 0xA0] {
        if !fake.write_cmd(CMD_QR_EC) || !fake.drain_input() {
            return TestResult::Fail("QR_EC command rejected");
        }
        match fake.read_data() {
            Some(q) if q == want => {}
            _ => return TestResult::Fail("QR_EC delivered wrong query byte"),
        }
    }
    if fake.read_status() & STATUS_SCI_EVT != 0 {
        return TestResult::Fail("SCI_EVT must clear once the queue drains");
    }
    if !fake.write_cmd(CMD_QR_EC) || !fake.drain_input() {
        return TestResult::Fail("empty-queue QR_EC rejected");
    }
    match fake.read_data() {
        Some(0) => {}
        _ => return TestResult::Fail("empty-queue QR_EC must read 0"),
    }

    // (5) Protocol violations are rejected, each isolated on a
    // fresh fake so one violation cannot mask another.
    let mut bad = FakeEcIo::new();
    if bad.read_data().is_some() {
        return TestResult::Fail("read with OBF clear must return None");
    }
    if bad.write_data(0x00) {
        return TestResult::Fail("data write with no transaction must fail");
    }
    if !bad.write_cmd(CMD_RD_EC) {
        return TestResult::Fail("violation-probe command rejected");
    }
    if bad.write_cmd(CMD_RD_EC) {
        return TestResult::Fail("command write while IBF set must fail");
    }
    let mut bad2 = FakeEcIo::new();
    if bad2.write_cmd(0xFF) {
        return TestResult::Fail("unknown command must fail");
    }

    // (6) Thermal tail: the EC-read 75 C drives the registry
    // classification, the same path record_temp feeds in the
    // vendor-fan smokes.
    ensure_thermal_registry();
    let cap = narf_power::bootstrap_thermal_authority();
    if narf_power::thermal::install_active_cooling(&cap, narf_power::thermal::StepPolicy).is_err() {
        return TestResult::Fail("install_active_cooling rejected a live cap");
    }
    let zone = match narf_power::thermal::register_zone(&cap, "TZEC", 70_000, 90_000) {
        Ok(id) => id,
        Err(_) => return TestResult::Fail("register_zone rejected a live cap"),
    };
    match narf_power::thermal::record_temp(zone, 40_000) {
        Ok(ThermalState::Normal) => {}
        _ => return TestResult::Fail("40 C did not classify Normal"),
    }
    match narf_power::thermal::record_temp(zone, 75_000) {
        Ok(ThermalState::Warm) => {}
        _ => return TestResult::Fail("EC-read 75 C did not classify Warm"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/ec",
    smoke_simulated_ec_conversation_feeds_thermal
);

fn smoke_lid_subscriber_install_and_reset() -> TestResult {
    use crate::lid;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, Ordering};

    lid::__test_reset();
    let fired = Arc::new(AtomicBool::new(false));
    let f = fired.clone();
    lid::subscribe(move |_| {
        f.store(true, Ordering::Release);
    });
    // Without a real LID device + EC events firing in QEMU, we only
    // verify the subscriber registry accepts installs and the reset
    // path is idempotent. Cross-check that double-reset doesn't
    // panic — historical pattern after revoke storms.
    lid::__test_reset();
    if fired.load(Ordering::Acquire) {
        return TestResult::Fail("subscriber fired without an event");
    }
    if !lid::lids().is_empty() {
        return TestResult::Fail("__test_reset did not drain lids");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/lid",
    smoke_lid_subscriber_install_and_reset
);

fn smoke_buttons_inject_dispatches_to_subscribers() -> TestResult {
    use crate::buttons::{
        __test_inject, __test_reset, power_press_count, sleep_press_count, subscribe_any,
        subscribe_power, subscribe_sleep, Button,
    };
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU8, Ordering};

    __test_reset();
    let any_n = Arc::new(AtomicU8::new(0));
    let pwr_n = Arc::new(AtomicU8::new(0));
    let slp_n = Arc::new(AtomicU8::new(0));

    let a = any_n.clone();
    subscribe_any(move |_| {
        a.fetch_add(1, Ordering::Release);
    });
    let p = pwr_n.clone();
    subscribe_power(move |b| {
        if matches!(b, Button::Power) {
            p.fetch_add(1, Ordering::Release);
        }
    });
    let s = slp_n.clone();
    subscribe_sleep(move |b| {
        if matches!(b, Button::Sleep) {
            s.fetch_add(1, Ordering::Release);
        }
    });

    __test_inject(Button::Power);
    __test_inject(Button::Sleep);
    __test_inject(Button::Power);

    if power_press_count() != 2 {
        return TestResult::Fail("power_press_count != 2");
    }
    if sleep_press_count() != 1 {
        return TestResult::Fail("sleep_press_count != 1");
    }
    if any_n.load(Ordering::Acquire) != 3 {
        return TestResult::Fail("subscribe_any did not see all 3 presses");
    }
    if pwr_n.load(Ordering::Acquire) != 2 {
        return TestResult::Fail("subscribe_power miscount");
    }
    if slp_n.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("subscribe_sleep miscount");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/buttons",
    smoke_buttons_inject_dispatches_to_subscribers
);

// ── Platform backlight smokes retired (#949) ──────────────────────
// The platform crate's parallel `_BCL`/`_BCM`/`_BQC` registry
// (BacklightPanel + cap-gated set_percent) was deleted; the single
// ACPI brightness owner is narf_drivers_backlight::acpi_video,
// whose ladder snap is covered by that crate's
// smoke_acpi_video_bcm_snap.

// ── Battery (AML-driven) ───────────────────────────────────────────

fn smoke_battery_init_walks_aml_namespace_without_panic() -> TestResult {
    // Smoke: `battery::init()` must complete without panic on a
    // namespace that may or may not contain PNP0C0A devices.
    // Under QEMU's stock DSDT there's no battery, so the walk
    // returns an empty vec and `init()` is a no-op. Locks down
    // the contract that init handles "no batteries" gracefully —
    // important because every real laptop boot calls init() and
    // a regression would crash the bring-up before the FB
    // status panel paints.
    crate::battery::init();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/battery",
    smoke_battery_init_walks_aml_namespace_without_panic
);

// ── AC adapter ─────────────────────────────────────────────────────

fn smoke_ac_adapter_init_walks_aml_namespace_without_panic() -> TestResult {
    crate::ac_adapter::init();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/ac_adapter",
    smoke_ac_adapter_init_walks_aml_namespace_without_panic
);

// ── TPM ────────────────────────────────────────────────────────────

fn smoke_tpm_init_default() -> TestResult {
    use crate::tpm;
    tpm::__reset_for_test();
    tpm::try_init_default();
    // Probe doesn't require a TPM to exist; if one isn't present,
    // we just want the no-op path to not panic.
    if tpm::is_present() {
        // Sanity: kind() should match what probe surfaced.
        let k = tpm::kind();
        if k.is_none() {
            return TestResult::Fail("tpm present but kind() = None");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/tpm", smoke_tpm_init_default);

fn smoke_tpm_pcr_extend_request_bytes() -> TestResult {
    use crate::tpm;
    // PCR 4 (the measured-boot PCR) + a digest of distinct bytes so
    // any transposition in the frame shows up in the diff.
    let digest: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
        0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D,
        0x1E, 0x1F,
    ];
    let buf = tpm::build_pcr_extend_request(4, &digest);
    // The exact frame a real TPM accepts for TPM2_PCR_Extend
    // (Part 3 §22.2), matching the reference encoding in
    // drivers/tpm/src/tpm2/commands.rs::pcr_extend:
    //   tag TPM_ST_SESSIONS, TPM_RS_PW session (authSize 9),
    //   TPML_DIGEST_VALUES { count 1, { SHA256, digest } }.
    // The hand-rolled frame this replaced used TPM_ST_NO_SESSIONS
    // with authorizationSize 0 and is rejected with TPM_RC_VALUE
    // on silicon (#937).
    let expected: [u8; 65] = [
        0x80, 0x02, // tag = TPM_ST_SESSIONS
        0x00, 0x00, 0x00, 0x41, // commandSize = 65
        0x00, 0x00, 0x01, 0x82, // cc = TPM_CC_PCR_Extend
        0x00, 0x00, 0x00, 0x04, // pcrHandle = 4
        0x00, 0x00, 0x00, 0x09, // authorizationSize = 9
        0x40, 0x00, 0x00, 0x09, // sessionHandle = TPM_RS_PW
        0x00, 0x00, // nonceSize = 0
        0x00, // sessionAttributes = 0
        0x00, 0x00, // hmacSize = 0
        0x00, 0x00, 0x00, 0x01, // TPML_DIGEST_VALUES.count = 1
        0x00, 0x0B, // hashAlg = TPM_ALG_SHA256
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
        0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D,
        0x1E, 0x1F, // digest
    ];
    if buf.as_slice() != expected.as_slice() {
        return TestResult::Fail("platform pcr_extend frame != reference encoding");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/tpm", smoke_tpm_pcr_extend_request_bytes);
// ── TPM CRB probe core (#939) ───────────────────────────────────
//
// The probe sequence in `crate::tpm` runs against a `CrbRegs`
// register window so it can be driven against a firmware-shaped
// model of the control area. `FakeCrbRegs` is that model: a flat
// register file plus two firmware behaviours (locality grant on
// request; a floating bus reads back all-ones). Before #939 the
// only TPM fixture was the no-TPM smoke above — no fixture
// modelled a CRB control area at all, which is how the inverted
// buffer contract shipped untested.

struct FakeCrbRegs {
    regs: core::cell::RefCell<alloc::vec::Vec<u32>>,
    writes: core::cell::RefCell<alloc::vec::Vec<(u64, u32)>>,
    grant_locality: core::cell::Cell<bool>,
    floating: core::cell::Cell<bool>,
}

impl FakeCrbRegs {
    fn new() -> Self {
        Self {
            regs: core::cell::RefCell::new(alloc::vec![0; 1024]),
            writes: core::cell::RefCell::new(alloc::vec::Vec::new()),
            grant_locality: core::cell::Cell::new(true),
            floating: core::cell::Cell::new(false),
        }
    }
    fn set32(&self, offset: u64, value: u32) {
        self.regs.borrow_mut()[(offset / 4) as usize] = value;
    }
    fn get32(&self, offset: u64) -> u32 {
        self.regs.borrow()[(offset / 4) as usize]
    }
}

impl crate::tpm::CrbRegs for FakeCrbRegs {
    fn rd32(&self, offset: u64) -> u32 {
        if self.floating.get() {
            return u32::MAX;
        }
        // Firmware behaviour: once the host requests locality via
        // LOC_CTRL, LOC_STATE reads back locAssigned.
        if offset == crate::tpm::REG_LOC_STATE
            && self.grant_locality.get()
            && self.get32(crate::tpm::REG_LOC_CTRL) & crate::tpm::LOC_CTRL_REQ_ACCESS != 0
        {
            return crate::tpm::LOC_STATE_LOC_ASSIGNED;
        }
        self.get32(offset)
    }
    fn wr32(&self, offset: u64, value: u32) {
        self.writes.borrow_mut().push((offset, value));
        self.set32(offset, value);
    }
    fn rd8(&self, offset: u64) -> u8 {
        // Byte lanes of the 32-bit register file, little-endian —
        // present so the fake satisfies the full `CrbRegs`
        // surface; the probe-core fixtures don't exercise the
        // TIS byte path (the register-level device model in
        // `crate::tpm_fixture` does).
        let word = self.rd32(offset & !3);
        (word >> ((offset & 3) * 8)) as u8
    }
    fn wr8(&self, offset: u64, value: u8) {
        let aligned = offset & !3;
        let shift = (offset & 3) * 8;
        let word = self.get32(aligned);
        self.set32(
            aligned,
            (word & !(0xFF << shift)) | ((value as u32) << shift),
        );
    }
}

fn smoke_tpm_crb_probe_firmware_shaped_control_area() -> TestResult {
    use crate::tpm;
    let regs = FakeCrbRegs::new();
    // Firmware-shaped CRB control area: INTF_ID advertises CRB
    // (type 0, version 1) and — the normal, expected state — the
    // CMD_*/RSP_* buffer registers are all ZERO, because they are
    // host-programmed (PTP §6). The pre-#939 probe read them as
    // firmware-published and returned NoCommandBuffer on exactly
    // this shape, so CRB probe could never succeed on real fTPM
    // hardware.
    regs.set32(tpm::REG_INTERFACE_ID, 0x10);
    match tpm::identify(&regs) {
        Ok(tpm::TpmKind::Crb) => {}
        _ => return TestResult::Fail("firmware-shaped CRB area not identified as CRB"),
    }
    let cmd_phys: u64 = 0x2000_0000;
    let rsp_phys: u64 = 0x2000_1000;
    if tpm::crb_acquire_and_program(
        &regs,
        cmd_phys,
        4096,
        rsp_phys,
        4096,
        narf_time::Deadline::after_ms(750),
    )
    .is_err()
    {
        return TestResult::Fail("CRB bring-up failed on a firmware-shaped control area");
    }
    // The host must have PROGRAMMED all six buffer registers with
    // its own buffers — the exact inversion of the old contract.
    if regs.get32(tpm::REG_CRB_CMD_SIZE) != 4096 {
        return TestResult::Fail("CMD_SIZE was not programmed");
    }
    if regs.get32(tpm::REG_CRB_CMD_LO) != cmd_phys as u32 {
        return TestResult::Fail("CMD_PA_LO was not programmed");
    }
    if regs.get32(tpm::REG_CRB_CMD_HI) != 0 {
        return TestResult::Fail("CMD_PA_HI was not programmed");
    }
    if regs.get32(tpm::REG_CRB_RSP_SIZE) != 4096 {
        return TestResult::Fail("RSP_SIZE was not programmed");
    }
    if regs.get32(tpm::REG_CRB_RSP_LO) != rsp_phys as u32 {
        return TestResult::Fail("RSP_PA_LO was not programmed");
    }
    if regs.get32(tpm::REG_CRB_RSP_HI) != 0 {
        return TestResult::Fail("RSP_PA_HI was not programmed");
    }
    // Locality was requested before any programming happened.
    let writes = regs.writes.borrow();
    match writes.first() {
        Some(&(off, val)) if off == tpm::REG_LOC_CTRL && val == tpm::LOC_CTRL_REQ_ACCESS => {}
        _ => return TestResult::Fail("first write was not the LOC_CTRL locality request"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-crb-firmware",
    smoke_tpm_crb_probe_firmware_shaped_control_area
);

fn smoke_tpm_crb_probe_absent_window_fails_clean() -> TestResult {
    use crate::tpm;
    // Floating bus (absent device): every read is all-ones.
    let floating = FakeCrbRegs::new();
    floating.floating.set(true);
    if tpm::identify(&floating) != Err(tpm::TpmError::NotPresent) {
        return TestResult::Fail("floating window not reported NotPresent");
    }
    // Silent window: every read is zero.
    let silent = FakeCrbRegs::new();
    if tpm::identify(&silent) != Err(tpm::TpmError::NotPresent) {
        return TestResult::Fail("silent window not reported NotPresent");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-crb-absent",
    smoke_tpm_crb_probe_absent_window_fails_clean
);

fn smoke_tpm_crb_probe_garbage_interface_fails_clean() -> TestResult {
    use crate::tpm;
    // Undefined interface type — the PTP defines 0x0 (CRB) and 0xF
    // (TIS) only. The pre-#939 probe guessed CRB here.
    let undef = FakeCrbRegs::new();
    undef.set32(tpm::REG_INTERFACE_ID, 0x3);
    if tpm::identify(&undef) != Err(tpm::TpmError::NotPresent) {
        return TestResult::Fail("undefined interface type not rejected");
    }
    // A TIS claim with no DID_VID behind it is not a device.
    let tis_no_vid = FakeCrbRegs::new();
    tis_no_vid.set32(tpm::REG_INTERFACE_ID, 0xF);
    if tpm::identify(&tis_no_vid) != Err(tpm::TpmError::NotPresent) {
        return TestResult::Fail("TIS claim without DID_VID not rejected");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-crb-garbage",
    smoke_tpm_crb_probe_garbage_interface_fails_clean
);

fn smoke_tpm_tis_identification_still_works() -> TestResult {
    use crate::tpm;
    let regs = FakeCrbRegs::new();
    regs.set32(tpm::REG_INTERFACE_ID, 0xF);
    regs.set32(tpm::REG_TIS_DID_VID, 0x15D1_0001);
    if tpm::identify(&regs) != Ok(tpm::TpmKind::Tis) {
        return TestResult::Fail("TIS part with a sane DID_VID not identified");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm-tis-identify",
    smoke_tpm_tis_identification_still_works
);

fn smoke_tpm_crb_probe_locality_never_granted() -> TestResult {
    use crate::tpm;
    let regs = FakeCrbRegs::new();
    // Same firmware-shaped INTF_ID as the firmware fixture:
    // type 0 (CRB), version 1 → 0x10.
    regs.set32(tpm::REG_INTERFACE_ID, 0x10);
    regs.grant_locality.set(false);
    // Short deadline: this fixture pins the bounded-failure shape,
    // not production's 750 ms TIMEOUT_A budget.
    match tpm::crb_acquire_and_program(
        &regs,
        0x2000_0000,
        4096,
        0x2000_1000,
        4096,
        narf_time::Deadline::after_ms(1),
    ) {
        Err(tpm::TpmError::LocalityTimeout) => TestResult::Pass,
        _ => TestResult::Fail("ungranted locality did not time out cleanly"),
    }
}
kernel_test_in!(
    "drivers/platform/tpm-crb-locality",
    smoke_tpm_crb_probe_locality_never_granted
);

fn smoke_tpm_pcr_extend_response_validation() -> TestResult {
    use crate::tpm::validate_pcr_extend_response;
    use narf_tpm::{types::TpmRc, TpmError};
    // Negative fixture (#937): malformed/truncated extend responses
    // fail clean with a typed error — no panic, no silent success.
    // (a) Empty / header-truncated.
    for short in [&[][..], &[0x80u8, 0x02][..], &[0u8; 9][..]] {
        match validate_pcr_extend_response(short) {
            Err(TpmError::BadResponse) => {}
            _ => return TestResult::Fail("truncated extend response not BadResponse"),
        }
    }
    // (b) Header whose declared size overruns the buffer.
    let mut lying = [0u8; 10];
    lying[0..2].copy_from_slice(&0x8002u16.to_be_bytes());
    lying[2..6].copy_from_slice(&65u32.to_be_bytes());
    match validate_pcr_extend_response(&lying) {
        Err(TpmError::BadResponse) => {}
        _ => return TestResult::Fail("size-overrun extend response not BadResponse"),
    }
    // (c) TPM rejection: TPM_RC_VALUE (0x184) — the response a real
    // TPM gave the old malformed encoding — surfaces as Rc(Value).
    // The pre-fix platform path discarded the response unread and
    // reported this as success.
    let mut rejected = [0u8; 10];
    rejected[0..2].copy_from_slice(&0x8002u16.to_be_bytes());
    rejected[2..6].copy_from_slice(&10u32.to_be_bytes());
    rejected[6..10].copy_from_slice(&0x184u32.to_be_bytes());
    match validate_pcr_extend_response(&rejected) {
        Err(TpmError::Rc(TpmRc::Value)) => {}
        _ => return TestResult::Fail("TPM_RC_VALUE extend response not Rc(Value)"),
    }
    // (d) A complete success response (header + parameterSize +
    // session area, as a sessions-tagged extend returns) passes.
    let mut ok = [0u8; 23];
    ok[0..2].copy_from_slice(&0x8002u16.to_be_bytes());
    ok[2..6].copy_from_slice(&23u32.to_be_bytes());
    if validate_pcr_extend_response(&ok).is_err() {
        return TestResult::Fail("success extend response rejected");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/tpm",
    smoke_tpm_pcr_extend_response_validation
);

// ── AMD AOAC ───────────────────────────────────────────────────────

/// IP-index → bit-position table: each IP's 2-bit field starts at
/// `2 * (index % 16)` within its register word.
fn smoke_aoac_ip_bit_positions() -> TestResult {
    use crate::amd_aoac::AoacIp;

    // UsbXhci0 is index 0 → bit 0.
    if AoacIp::UsbXhci0.bit_pos() != 0 {
        return TestResult::Fail("UsbXhci0 bit_pos should be 0");
    }
    // UsbXhci1 is index 1 → bit 2.
    if AoacIp::UsbXhci1.bit_pos() != 2 {
        return TestResult::Fail("UsbXhci1 bit_pos should be 2");
    }
    // Spi is index 15 → bit 30.
    if AoacIp::Spi.bit_pos() != 30 {
        return TestResult::Fail("Spi (index 15) bit_pos should be 30");
    }
    // GpuVga is index 5 → bit 10.
    if AoacIp::GpuVga.bit_pos() != 10 {
        return TestResult::Fail("GpuVga (index 5) bit_pos should be 10");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/amd_aoac", smoke_aoac_ip_bit_positions);

/// Exhaustive match over AoacIp variants — compile-time insurance
/// that no arm is silently unreachable.
fn smoke_aoac_ip_enum_exhaustive() -> TestResult {
    use crate::amd_aoac::AoacIp;

    let all = [
        AoacIp::UsbXhci0,
        AoacIp::UsbXhci1,
        AoacIp::UsbOhci,
        AoacIp::Sata,
        AoacIp::Nvme,
        AoacIp::GpuVga,
        AoacIp::Acp,
        AoacIp::Sdio0,
        AoacIp::Sdio1,
        AoacIp::I2c0,
        AoacIp::I2c1,
        AoacIp::I2c2,
        AoacIp::I2c3,
        AoacIp::Uart0,
        AoacIp::Uart1,
        AoacIp::Spi,
    ];
    for ip in all {
        let _n = match ip {
            AoacIp::UsbXhci0 => 0u8,
            AoacIp::UsbXhci1 => 1,
            AoacIp::UsbOhci => 2,
            AoacIp::Sata => 3,
            AoacIp::Nvme => 4,
            AoacIp::GpuVga => 5,
            AoacIp::Acp => 6,
            AoacIp::Sdio0 => 7,
            AoacIp::Sdio1 => 8,
            AoacIp::I2c0 => 9,
            AoacIp::I2c1 => 10,
            AoacIp::I2c2 => 11,
            AoacIp::I2c3 => 12,
            AoacIp::Uart0 => 13,
            AoacIp::Uart1 => 14,
            AoacIp::Spi => 15,
        };
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/amd_aoac", smoke_aoac_ip_enum_exhaustive);

/// aoac_set_d3 writes the correct bit pattern for USB XHCI0.
///
/// Uses a fake 8-byte register block redirected via `__test_redirect`.
/// `on = true` must write 0b00 into bits [1:0] of AOAC_DEV_D3_CTL_0.
/// `on = false` must write 0b01 into bits [1:0].
fn smoke_aoac_set_d3_usb_xhci_bit_pattern() -> TestResult {
    use crate::amd_aoac::{self, AoacIp, AoacState};

    // Allocate 16 bytes to cover both CTL and STATE register words.
    let mut regs = [0u32; 4];
    let base = regs.as_mut_ptr() as u64;
    // Offset layout inside the fake block (mirroring amd_aoac offsets
    // relative to FCH_MMIO_BASE):
    //   AOAC_DEV_D3_CTL_0  = 0x9C → for the fake we map it as index 0.
    //   AOAC_DEV_D3_CTL_1  = 0xA0 → index 1.
    //   AOAC_DEV_D3_STATE_0= 0xA4 → index 2.
    //   AOAC_DEV_D3_STATE_1= 0xA8 → index 3.
    //
    // The fake base is passed directly to __test_redirect; the driver
    // adds its register offsets on top, so we need the fake buffer
    // to start at `base - 0x9C` so that `base + 0x9C` lands at
    // regs[0].  Adjust accordingly.
    let fake_base = base.wrapping_sub(0x9C);
    amd_aoac::__test_redirect(fake_base);

    // Request D0 (on = true) for UsbXhci0.
    if amd_aoac::aoac_set_d3(AoacIp::UsbXhci0, true).is_err() {
        amd_aoac::__test_reset();
        return TestResult::Fail("aoac_set_d3(D0) failed unexpectedly");
    }
    // Bits [1:0] of CTL_0 (regs[0]) must be 0b00.
    if regs[0] & 0b11 != 0b00 {
        amd_aoac::__test_reset();
        return TestResult::Fail("D0 request should clear bits [1:0]");
    }

    // Request D3hot (on = false) for UsbXhci0.
    if amd_aoac::aoac_set_d3(AoacIp::UsbXhci0, false).is_err() {
        amd_aoac::__test_reset();
        return TestResult::Fail("aoac_set_d3(D3hot) failed unexpectedly");
    }
    // Bits [1:0] of CTL_0 must be 0b01.
    if regs[0] & 0b11 != 0b01 {
        amd_aoac::__test_reset();
        return TestResult::Fail("D3hot request should write 0b01 into bits [1:0]");
    }

    // Read-back: pre-seed STATE register with D3hot encoding and
    // verify aoac_get_state returns D3hot.
    regs[2] = 0b01; // AOAC_DEV_D3_STATE_0 bits [1:0] = D3hot
    let state = crate::amd_aoac::aoac_get_state(AoacIp::UsbXhci0);
    if state != AoacState::D3hot {
        amd_aoac::__test_reset();
        return TestResult::Fail("aoac_get_state did not decode D3hot correctly");
    }

    amd_aoac::__test_reset();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/amd_aoac",
    smoke_aoac_set_d3_usb_xhci_bit_pattern
);

/// FCH base-address resolution: detect_soc() must return a known
/// variant on Renoir (family 0x17) and Phoenix (family 0x19) and
/// Unknown on any non-AMD host.
fn smoke_aoac_fch_base_soc_detect() -> TestResult {
    use crate::amd_aoac::{detect_soc, AmdSoc};

    let soc = detect_soc();
    // On non-AMD hosts (QEMU defaults to Intel or AMD Zen depending on
    // the -cpu flag) we accept any valid variant — this is a no-panic
    // smoke, not a "must be Renoir" assertion.
    match soc {
        AmdSoc::Renoir | AmdSoc::Phoenix | AmdSoc::Unknown => {}
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/amd_aoac", smoke_aoac_fch_base_soc_detect);

// ── AMD ASF ────────────────────────────────────────────────────────

/// ASF message header encode: wire_addr and encode() produce the
/// correct byte layout.
fn smoke_asf_message_header_encode() -> TestResult {
    use crate::amd_asf::AsfMessage;

    let msg = AsfMessage::new(0x2C, 0x04, 0x01, alloc::vec![0xDE, 0xAD]);
    // wire_addr = addr << 1.
    if msg.wire_addr() != 0x58 {
        return TestResult::Fail("wire_addr() should be addr<<1");
    }
    let enc = match msg.encode() {
        Some(v) => v,
        None => return TestResult::Fail("encode() returned None for short payload"),
    };
    // encode() layout: [body_len, netfn, cmd, payload…]
    // body = netfn + cmd + 2 payload bytes = 4 bytes.
    if enc[0] != 4 {
        return TestResult::Fail("length prefix should be 4");
    }
    if enc[1] != 0x04 {
        return TestResult::Fail("netfn byte mismatch");
    }
    if enc[2] != 0x01 {
        return TestResult::Fail("ipmi_cmd byte mismatch");
    }
    if enc[3] != 0xDE || enc[4] != 0xAD {
        return TestResult::Fail("payload bytes mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/amd_asf", smoke_asf_message_header_encode);

// ── WMI vendors ────────────────────────────────────────────────────

/// Dell event-payload decoder — Fn-key id table.
/// Verifies the core decode_dell_event() paths used at runtime.
#[cfg(target_arch = "x86_64")]
fn smoke_wmi_vendors_dell_event_decoder() -> TestResult {
    use crate::wmi_vendors::{decode_dell_event, DellEvent};

    // Mute (audio) key: type=0x0000, code=0x0109.
    // Reference: dell-wmi-base.c `KE_KEY, 0x0109, { KEY_MUTE }`.
    // Layout: word[0]=len, word[1]=event_type, word[2]=code.
    let buf_mute: [u8; 6] = [
        2, 0, // word[0] = len=2 (2 extra words after this)
        0x00, 0x00, // word[1] = event_type 0x0000
        0x09, 0x01, // word[2] = code 0x0109
    ];
    match decode_dell_event(&buf_mute) {
        Some(DellEvent::FnFunctionKey { id: 0x0109 }) => {}
        other => {
            let _ = other;
            return TestResult::Fail("dell audio-mute code 0x0109 not decoded as FnFunctionKey");
        }
    }

    // Mic-mute: code 0x0150 — always decoded as MicMute regardless of type.
    // Reference: dell-wmi-base.c `KE_KEY, 0x0150, { KEY_MICMUTE }`.
    let buf_micmute: [u8; 6] = [
        2, 0, 0x10, 0x00, // event_type 0x0010
        0x50, 0x01, // code 0x0150
    ];
    match decode_dell_event(&buf_micmute) {
        Some(DellEvent::MicMute) => {}
        _ => return TestResult::Fail("dell mic-mute code 0x0150 not decoded as MicMute"),
    }

    // Brightness down: type=0x0010, code=0x0057.
    // Reference: dell-wmi-base.c `KE_KEY, 0x57, { KEY_BRIGHTNESSDOWN }`.
    let buf_bright: [u8; 6] = [
        2, 0, 0x10, 0x00, // event_type 0x0010
        0x57, 0x00, // code 0x0057
    ];
    match decode_dell_event(&buf_bright) {
        Some(DellEvent::FnFunctionKey { id: 0x0057 }) => {}
        _ => return TestResult::Fail("dell brightness-down code 0x0057 not decoded"),
    }

    // Tablet-mode: type=0x0011, code=0xe070.
    // Reference: dell-wmi-base.c line 447 — SW_TABLET_MODE, !buffer[0].
    let buf_tablet: [u8; 8] = [
        3, 0, // len=3
        0x11, 0x00, // event_type 0x0011
        0x70, 0xe0, // code 0xe070
        0x00, 0x00, // word[3] = 0 → entering tablet mode (on=true)
    ];
    match decode_dell_event(&buf_tablet) {
        Some(DellEvent::TabletMode { on: true }) => {}
        _ => return TestResult::Fail("dell tablet-mode entry not decoded"),
    }

    // Truncated payload should return None.
    match decode_dell_event(&[0x02, 0x00]) {
        None => {}
        _ => return TestResult::Fail("truncated dell payload should return None"),
    }

    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "drivers/platform/wmi_vendors",
    smoke_wmi_vendors_dell_event_decoder
);

/// HP event-payload decoder — event id and data parsing.
#[cfg(target_arch = "x86_64")]
fn smoke_wmi_vendors_hp_event_decoder() -> TestResult {
    use crate::wmi_vendors::{decode_hp_event, HpEvent};

    // HPWMI_WIRELESS (0x05): 8-byte payload.
    // Reference: hp-wmi.c `case HPWMI_WIRELESS`.
    let buf_wireless: [u8; 8] = [
        0x05, 0x00, 0x00, 0x00, // event_id = 5
        0x00, 0x00, 0x00, 0x00, // event_data = 0
    ];
    match decode_hp_event(&buf_wireless) {
        Some(HpEvent::WlanToggle) => {}
        _ => return TestResult::Fail("HP wireless event not decoded as WlanToggle"),
    }

    // HPWMI_BEZEL_BUTTON (0x04) with key_code 0x270 (mic mute).
    // Reference: hp-wmi.c keymap `{ KE_KEY, 0x270, { KEY_MICMUTE } }`.
    let buf_bezel: [u8; 8] = [
        0x04, 0x00, 0x00, 0x00, // event_id = 4 (BEZEL_BUTTON)
        0x70, 0x02, 0x00, 0x00, // event_data = 0x270
    ];
    match decode_hp_event(&buf_bezel) {
        Some(HpEvent::BezelButton { key_code: 0x270 }) => {}
        _ => return TestResult::Fail("HP bezel button key_code 0x270 not decoded"),
    }

    // 16-byte payload: event_data is at offset 8, not offset 4.
    // Reference: hp-wmi.c lines 1102–1105.
    let mut buf16 = [0u8; 16];
    buf16[0] = 0x04; // event_id = HPWMI_BEZEL_BUTTON
    buf16[8] = 0x03; // event_data at offset 8 = 0x03 (BrightnessDown)
    match decode_hp_event(&buf16) {
        Some(HpEvent::BezelButton { key_code: 0x03 }) => {}
        _ => return TestResult::Fail("HP 16-byte payload: event_data not read from offset 8"),
    }

    // Camera toggle open (event_data 0xfe).
    let buf_cam: [u8; 8] = [
        0x1A, 0x00, 0x00, 0x00, // event_id = 0x1A (CAMERA_TOGGLE)
        0xfe, 0x00, 0x00, 0x00, // event_data = 0xfe
    ];
    match decode_hp_event(&buf_cam) {
        Some(HpEvent::CameraToggle { open: true }) => {}
        _ => return TestResult::Fail("HP camera open (0xfe) not decoded"),
    }

    // Truncated payload → None.
    match decode_hp_event(&[0x04, 0x00, 0x00]) {
        None => {}
        _ => return TestResult::Fail("HP truncated payload should return None"),
    }

    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "drivers/platform/wmi_vendors",
    smoke_wmi_vendors_hp_event_decoder
);

/// Lenovo tablet-mode toggle decoder (YMC GUID).
/// Reference: ymc.c sparse keymap — 0x01=laptop, 0x02–0x04=tablet.
#[cfg(target_arch = "x86_64")]
fn smoke_wmi_vendors_lenovo_tablet_mode() -> TestResult {
    use crate::wmi_vendors::{decode_lenovo_ymc_event, LenovoEvent};

    // Code 0x01 → laptop mode (on=false).
    let buf_laptop = 1u32.to_le_bytes();
    match decode_lenovo_ymc_event(&buf_laptop) {
        Some(LenovoEvent::TabletMode { on: false }) => {}
        _ => return TestResult::Fail("Lenovo YMC 0x01 should decode as TabletMode{on:false}"),
    }

    // Code 0x02 → tablet mode (on=true).
    let buf_tablet = 2u32.to_le_bytes();
    match decode_lenovo_ymc_event(&buf_tablet) {
        Some(LenovoEvent::TabletMode { on: true }) => {}
        _ => return TestResult::Fail("Lenovo YMC 0x02 should decode as TabletMode{on:true}"),
    }

    // Code 0x03 (tent mode) → tablet (on=true).
    let buf_tent = 3u32.to_le_bytes();
    match decode_lenovo_ymc_event(&buf_tent) {
        Some(LenovoEvent::TabletMode { on: true }) => {}
        _ => return TestResult::Fail("Lenovo YMC 0x03 (tent) should be TabletMode{on:true}"),
    }

    // Code 0x04 (stand mode) → tablet (on=true).
    let buf_stand = 4u32.to_le_bytes();
    match decode_lenovo_ymc_event(&buf_stand) {
        Some(LenovoEvent::TabletMode { on: true }) => {}
        _ => return TestResult::Fail("Lenovo YMC 0x04 (stand) should be TabletMode{on:true}"),
    }

    // Unknown code.
    let buf_unknown = 0xFFu32.to_le_bytes();
    match decode_lenovo_ymc_event(&buf_unknown) {
        Some(LenovoEvent::Unknown { raw: 0xFF }) => {}
        _ => {
            return TestResult::Fail("Lenovo YMC unknown code should produce LenovoEvent::Unknown")
        }
    }

    // Truncated.
    match decode_lenovo_ymc_event(&[0x01]) {
        None => {}
        _ => return TestResult::Fail("Lenovo YMC truncated payload should return None"),
    }

    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "drivers/platform/wmi_vendors",
    smoke_wmi_vendors_lenovo_tablet_mode
);

/// Vendor detection: guid_str_to_bytes parses known GUIDs and
/// init() returns UnknownVendor when no vendor GUID is in the registry.
#[cfg(target_arch = "x86_64")]
fn smoke_wmi_vendors_detection_no_guid() -> TestResult {
    use crate::wmi_vendors::{__test_reset, guid_str_to_bytes, init, WmiVendorError};

    // guid_str_to_bytes must round-trip for the five known GUIDs.
    let guids = [
        "8D9DDCBC-A997-11DA-B012-B622A1EF5492",
        "9DBB5994-A997-11DA-B012-B622A1EF5492",
        "95F24279-4D7B-4334-9387-ACCDC67EF61C",
        "5FB7F034-2C63-45E9-BE91-3D44E2C707E4",
        "21494638-4391-4287-94B2-DDF09FE4A7AA",
        "06129D99-6083-4164-81AD-F092F9D773A6",
    ];
    for g in guids {
        if guid_str_to_bytes(g).is_none() {
            return TestResult::Fail("guid_str_to_bytes returned None for a known GUID");
        }
    }

    // Malformed GUID.
    if guid_str_to_bytes("not-a-guid").is_some() {
        return TestResult::Fail("guid_str_to_bytes accepted a malformed string");
    }

    // With an empty WMI registry (no enumerate_guids call) init()
    // should return NoGuids.
    __test_reset();
    match init() {
        Err(WmiVendorError::NoGuids) => {}
        _ => return TestResult::Fail("init() should return NoGuids when GUID registry is empty"),
    }

    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "drivers/platform/wmi_vendors",
    smoke_wmi_vendors_detection_no_guid
);

// ── wmi_core ──────────────────────────────────────────────────────────

/// WMI block decode: GUID parse + object ID + flags.
/// Verifies the shared `wmi_core::guid_to_bytes` round-trips a known GUID
/// and that `decode_wdg` correctly unpacks a synthetic _WDG buffer.
fn smoke_wmi_core_guid_and_wdg_decode() -> TestResult {
    use crate::wmi_core::guid_to_bytes;
    use narf_aml::wmi::{decode_wdg, WDG_FLAG_EVENT};

    // Known Dell WMI descriptor GUID must parse successfully.
    let bytes = guid_to_bytes("8D9DDCBC-A997-11DA-B012-B622A1EF5492");
    if bytes.is_none() {
        return TestResult::Fail("wmi_core::guid_to_bytes failed for Dell descriptor GUID");
    }

    // Craft a minimal 20-byte _WDG buffer: one descriptor.
    //   GUID = [0u8; 16], object_id = b"AA", instance=1, flags=WDG_FLAG_EVENT.
    let mut wdg = [0u8; 20];
    wdg[16] = b'A';
    wdg[17] = b'A';
    wdg[18] = 1; // instance_count
    wdg[19] = WDG_FLAG_EVENT;

    let descs = decode_wdg(&wdg);
    match descs {
        Ok(ref v) if v.len() == 1 => {
            if !v[0].is_event() {
                return TestResult::Fail("WDG descriptor flag WDG_FLAG_EVENT not detected");
            }
            if v[0].object_id != [b'A', b'A'] {
                return TestResult::Fail("WDG descriptor object_id mismatch");
            }
        }
        _ => return TestResult::Fail("decode_wdg failed on valid 20-byte buffer"),
    }

    // Notification ID field — bad length should error.
    let short = [0u8; 7];
    if decode_wdg(&short).is_ok() {
        return TestResult::Fail("decode_wdg should reject non-multiple-of-20 length");
    }

    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/wmi_core",
    smoke_wmi_core_guid_and_wdg_decode
);

/// WMI method invocation argument encoding.
/// Verifies `wmi_core::build_wmi_args` produces the correct three-arg layout.
fn smoke_wmi_core_method_arg_encode() -> TestResult {
    use crate::wmi_core::build_wmi_args;

    let guid = [0xABu8; 16];
    let args = build_wmi_args(0, 42, &guid);

    // Arg0 = integer 0 (instance).
    match &args[0] {
        narf_aml::Value::Integer(0) => {}
        _ => return TestResult::Fail("Arg0 should be Integer(0) for instance"),
    }
    // Arg1 = integer 42 (method_id).
    match &args[1] {
        narf_aml::Value::Integer(42) => {}
        _ => return TestResult::Fail("Arg1 should be Integer(42) for method_id"),
    }
    // Arg2 = Buffer(16 bytes of GUID).
    match &args[2] {
        narf_aml::Value::Buffer(b) if b.len() == 16 && b[0] == 0xAB => {}
        _ => return TestResult::Fail("Arg2 should be Buffer(16-byte GUID)"),
    }

    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/wmi_core",
    smoke_wmi_core_method_arg_encode
);

// ── thinkpad_acpi ──────────────────────────────────────────────────────

/// ThinkPad HKEY 0x1004 → KEY_BRIGHTNESSUP.
/// Reference: thinkpad_acpi.c hotkey_map for 0x1004 (BRIGHTNESSUP).
fn smoke_thinkpad_hkey_0x1004_brightness_up() -> TestResult {
    use crate::thinkpad_acpi::{decode_hkey_event, hkey_to_keycode, HkeyEvent};
    use narf_input::KeyCode;

    let ev = decode_hkey_event(0x1004);
    match ev {
        HkeyEvent::FnKey { code: 0x1004 } => {}
        _ => return TestResult::Fail("0x1004 should decode as FnKey{0x1004}"),
    }
    match hkey_to_keycode(0x1004) {
        Some(KeyCode::BrightnessUp) => {}
        _ => return TestResult::Fail("0x1004 should map to KeyCode::BrightnessUp"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/thinkpad_acpi",
    smoke_thinkpad_hkey_0x1004_brightness_up
);

/// ThinkPad HKEY 0x1004/0x1005 reach the input ring end to end.
/// #954 (c): the decode maps to BrightnessUp/Down (smoke above) and
/// the production notify path (`handle_hkey_notify`, registered on
/// the HKEY device by `thinkpad_acpi::init`) pushes the press +
/// release pair into the global input ring — the same ring the
/// brightness-key Notify handler emits into. HKEY emits events only
/// and never steps the panel: the video Notify handler is the sole
/// in-kernel stepper.
fn smoke_thinkpad_hkey_brightness_reaches_input_ring() -> TestResult {
    use crate::thinkpad_acpi::{handle_hkey_notify, hotkey_count};
    use alloc::vec::Vec;
    use narf_input::KeyCode;

    narf_input::init_global_ring(64);
    narf_input::__reset_global_ring_for_test();

    let before = hotkey_count();
    handle_hkey_notify(0x1004);
    if hotkey_count() != before + 1 {
        return TestResult::Fail("HKEY 0x1004 did not dispatch");
    }
    let mut got = Vec::new();
    while let Some(ev) = narf_input::pop_key() {
        got.push((ev.code, ev.pressed));
    }
    if got
        != [
            (KeyCode::BrightnessUp, true),
            (KeyCode::BrightnessUp, false),
        ]
    {
        return TestResult::Fail("HKEY 0x1004 did not emit BrightnessUp press+release");
    }

    handle_hkey_notify(0x1005);
    let mut got = Vec::new();
    while let Some(ev) = narf_input::pop_key() {
        got.push((ev.code, ev.pressed));
    }
    if got
        != [
            (KeyCode::BrightnessDown, true),
            (KeyCode::BrightnessDown, false),
        ]
    {
        return TestResult::Fail("HKEY 0x1005 did not emit BrightnessDown press+release");
    }

    narf_input::__reset_global_ring_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/thinkpad_acpi",
    smoke_thinkpad_hkey_brightness_reaches_input_ring
);

/// ThinkPad dock-in / dock-out HKEY decode.
fn smoke_thinkpad_dock_hkey_decode() -> TestResult {
    use crate::thinkpad_acpi::{decode_hkey_event, HkeyEvent};

    match decode_hkey_event(0x4010) {
        HkeyEvent::DockIn => {}
        _ => return TestResult::Fail("0x4010 should decode as DockIn"),
    }
    match decode_hkey_event(0x4011) {
        HkeyEvent::DockOut => {}
        _ => return TestResult::Fail("0x4011 should decode as DockOut"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/thinkpad_acpi",
    smoke_thinkpad_dock_hkey_decode
);

// ── dell_laptop ────────────────────────────────────────────────────────

/// Dell SMBIOS class/select/cmd encode (4-byte header).
/// Verifies `DellSmbiosCmd::encode` matches the Linux `struct dell_smbios_call_in`.
fn smoke_dell_smbios_cmd_encode() -> TestResult {
    use crate::dell_laptop::DellSmbiosCmd;

    // The buffer is the real `calling_interface_buffer` layout
    // (dell-smbios.h): u16 class, u16 select, u32 input[4],
    // u32 output[4] — 36 bytes. The previous version of this smoke
    // pinned a 16-byte `(class << 8) | select` packed shape that
    // no Dell firmware implements; see the correction note on
    // DellSmbiosCmd.
    let cmd = DellSmbiosCmd::new(17, 3);
    let buf = cmd.encode();
    if buf.len() != 36 {
        return TestResult::Fail("DellSmbiosCmd should encode to 36 bytes");
    }
    if u16::from_le_bytes(buf[0..2].try_into().unwrap()) != 17 {
        return TestResult::Fail("DellSmbiosCmd class field mismatch");
    }
    if u16::from_le_bytes(buf[2..4].try_into().unwrap()) != 3 {
        return TestResult::Fail("DellSmbiosCmd select field mismatch");
    }
    // Inputs and the output area should be zero for a default command.
    if buf[4..36].iter().any(|&b| b != 0) {
        return TestResult::Fail("DellSmbiosCmd default inputs/outputs should be zero");
    }
    // Input words land at byte offset 4, in order.
    let mut cmd2 = DellSmbiosCmd::new(4, 0);
    cmd2.input = [0x02C6, 2, 0, 0];
    let buf2 = cmd2.encode();
    if u32::from_le_bytes(buf2[4..8].try_into().unwrap()) != 0x02C6
        || u32::from_le_bytes(buf2[8..12].try_into().unwrap()) != 2
    {
        return TestResult::Fail("DellSmbiosCmd input word offsets wrong");
    }
    // decode_response reads the output words at offset 20.
    let mut resp = [0u8; 36];
    resp[20..24].copy_from_slice(&7u32.to_le_bytes());
    resp[32..36].copy_from_slice(&9u32.to_le_bytes());
    let (o0, _, _, o3) = DellSmbiosCmd::decode_response(&resp);
    if o0 != 7 || o3 != 9 {
        return TestResult::Fail("DellSmbiosCmd decode_response offsets wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/dell_laptop", smoke_dell_smbios_cmd_encode);

/// Dell WMI event 0xE040 → KEY_KBDILLUMUP.
/// Reference: dell-wmi-base.c `KE_KEY, 0xE040, { KEY_KBDILLUMUP }`.
fn smoke_dell_wmi_event_0xe040_kbdillumup() -> TestResult {
    use crate::dell_laptop::{decode_dell_wmi_event, DellWmiEvent};

    let buf: [u8; 6] = [
        2, 0, 0x10, 0x00, // event_type 0x0010
        0x40, 0xE0, // code 0xE040 LE
    ];
    match decode_dell_wmi_event(&buf) {
        Some(DellWmiEvent::KbdIllumUp) => {}
        _ => return TestResult::Fail("Dell WMI code 0xE040 should decode as KbdIllumUp"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/dell_laptop",
    smoke_dell_wmi_event_0xe040_kbdillumup
);

// ── hp_wmi ─────────────────────────────────────────────────────────────

/// HP WMI wireless command type — verify type constant against
/// `hp-wmi.c::enum hp_wmi_commandtype`: the wireless query is
/// 0x05. (0x07, the value this smoke previously pinned, is the
/// *battery* query in hp-wmi.c.)
fn smoke_hp_wmi_command_wireless_type() -> TestResult {
    use crate::hp_wmi::HpWmiCommand;

    if HpWmiCommand::Wireless as u32 != 0x05 {
        return TestResult::Fail("HpWmiCommand::Wireless should have value 0x05");
    }
    if HpWmiCommand::Battery as u32 != 0x07 {
        return TestResult::Fail("HpWmiCommand::Battery should have value 0x07");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/hp_wmi",
    smoke_hp_wmi_command_wireless_type
);

/// HP WMI wireless state decode from response buffer.
fn smoke_hp_wmi_wireless_state_decode() -> TestResult {
    use crate::hp_wmi::decode_wireless_state;

    // The wireless word is four per-radio bytes (hp-wmi.c
    // hp_wmi_get_sw_state masks 0x200 << (radio * 8)); "powered"
    // is bit 0 of each radio's byte. Word 0x00000003: wifi byte
    // 0x03 → powered; bluetooth / wwan bytes are 0 → unpowered.
    // (The previous expectation — bits 0/1/2 of the word — read
    // wifi's POWER_SOFT bit as "bluetooth".)
    let buf = [0x03u8, 0x00, 0x00, 0x00, 0, 0, 0, 0];
    let state = match decode_wireless_state(&buf) {
        Some(s) => s,
        None => return TestResult::Fail("decode_wireless_state returned None"),
    };
    if !state.wifi {
        return TestResult::Fail("wifi should be true (byte 0 POWER_STATE)");
    }
    if state.bluetooth {
        return TestResult::Fail("bluetooth should be false (byte 1 is 0)");
    }
    if state.wwan {
        return TestResult::Fail("wwan should be false (byte 2 is 0)");
    }
    // All three radios powered: each byte has POWER_STATE set.
    let buf_all = [0x01u8, 0x01, 0x01, 0x00, 0, 0, 0, 0];
    let state_all = match decode_wireless_state(&buf_all) {
        Some(s) => s,
        None => return TestResult::Fail("decode_wireless_state returned None (all)"),
    };
    if !state_all.wifi || !state_all.bluetooth || !state_all.wwan {
        return TestResult::Fail("all radios should be powered when each byte has bit 0 set");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/hp_wmi",
    smoke_hp_wmi_wireless_state_decode
);

// ── asus_wmi ───────────────────────────────────────────────────────────

/// ASUS hotkey 0x39 → KEY_VOLUMEDOWN.
/// Reference: asus-nb-wmi.c keymap entry 0x39.
fn smoke_asus_hotkey_0x39_volumedown() -> TestResult {
    use crate::asus_wmi::asus_keycode;
    use narf_input::KeyCode;

    match asus_keycode(0x39) {
        Some(KeyCode::VolumeDown) => {}
        _ => return TestResult::Fail("ASUS hotkey 0x39 should map to KeyCode::VolumeDown"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/asus_wmi",
    smoke_asus_hotkey_0x39_volumedown
);

/// ASUS ROG fan curve 4-point setpoint interpolation.
fn smoke_asus_fan_curve_interpolate() -> TestResult {
    use crate::asus_wmi::FanCurve;

    let curve = FanCurve::new((30, 10), (50, 30), (70, 60), (90, 100));

    // Below lowest point → lowest pct.
    if curve.interpolate(20) != 10 {
        return TestResult::Fail("temp below min should return min fan pct (10)");
    }
    // Above highest point → 100%.
    if curve.interpolate(95) != 100 {
        return TestResult::Fail("temp above max should return 100");
    }
    // Midpoint between (50,30) and (70,60): temp=60 → pct=45.
    let mid = curve.interpolate(60);
    if mid != 45 {
        return TestResult::Fail("midpoint interpolation mismatch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/asus_wmi",
    smoke_asus_fan_curve_interpolate
);

// ── ideapad_laptop ─────────────────────────────────────────────────────

/// IdeaPad VPC index 0x2 (camera state) — constant value.
fn smoke_ideapad_vpc_camera_index() -> TestResult {
    use crate::ideapad_laptop::VPC_IDX_CAMERA;

    if VPC_IDX_CAMERA != 0x2 {
        return TestResult::Fail("VPC_IDX_CAMERA must be 0x2 per ideapad-laptop.c");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/ideapad_laptop",
    smoke_ideapad_vpc_camera_index
);

/// IdeaPad performance mode 1=Balanced / 2=Performance round-trip.
fn smoke_ideapad_perf_mode_round_trip() -> TestResult {
    use crate::ideapad_laptop::{__test_reset, perf_mode, set_perf_mode, PerfMode};

    __test_reset();
    if perf_mode() != PerfMode::Balanced {
        return TestResult::Fail("default perf mode should be Balanced(1)");
    }
    set_perf_mode(PerfMode::Performance);
    if perf_mode() != PerfMode::Performance {
        return TestResult::Fail("set_perf_mode(Performance) not stored");
    }
    set_perf_mode(PerfMode::Quiet);
    if perf_mode() != PerfMode::Quiet {
        return TestResult::Fail("set_perf_mode(Quiet) not stored");
    }
    __test_reset();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/ideapad_laptop",
    smoke_ideapad_perf_mode_round_trip
);

// ── samsung_laptop ─────────────────────────────────────────────────────

/// Samsung SABI invocation header encode.
/// Verifies the magic bytes and class/function fields.
fn smoke_samsung_sabi_header_encode() -> TestResult {
    use crate::samsung_laptop::{SabiCmd, SABI_MAGIC};

    let cmd = SabiCmd {
        class: 0x08,
        function: 0x13,
        data0: 0xDEAD_BEEF,
    };
    let buf = cmd.encode();

    // Bytes 0–1: SABI_MAGIC (0x5AA5 LE).
    let magic = u16::from_le_bytes([buf[0], buf[1]]);
    if magic != SABI_MAGIC {
        return TestResult::Fail("SABI magic bytes incorrect");
    }
    // Byte 2: class.
    if buf[2] != 0x08 {
        return TestResult::Fail("SABI class byte incorrect");
    }
    // Byte 3: function.
    if buf[3] != 0x13 {
        return TestResult::Fail("SABI function byte incorrect");
    }
    // Bytes 4–7: data0 LE.
    let data0 = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    if data0 != 0xDEAD_BEEF {
        return TestResult::Fail("SABI data0 bytes incorrect");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/samsung_laptop",
    smoke_samsung_sabi_header_encode
);

// ── registry ───────────────────────────────────────────────────────────

/// Vendor-detect: match by manufacturer string → OemVendor route.
fn smoke_registry_vendor_detect_from_mfr() -> TestResult {
    use crate::registry::OemVendor;

    // LENOVO → ThinkPad (tentative; AML refinement not run in unit test).
    if OemVendor::from_manufacturer("LENOVO") != OemVendor::ThinkPad {
        return TestResult::Fail("LENOVO should map to OemVendor::ThinkPad");
    }
    // Dell variant with "Inc." suffix.
    if OemVendor::from_manufacturer("Dell Inc.") != OemVendor::Dell {
        return TestResult::Fail("Dell Inc. should map to OemVendor::Dell");
    }
    // HP with leading "HP " space.
    if OemVendor::from_manufacturer("HP Laptop") != OemVendor::Hp {
        return TestResult::Fail("HP Laptop should map to OemVendor::Hp");
    }
    // ASUS.
    if OemVendor::from_manufacturer("ASUSTeK COMPUTER INC.") != OemVendor::Asus {
        return TestResult::Fail("ASUSTeK should map to OemVendor::Asus");
    }
    // Samsung.
    if OemVendor::from_manufacturer("SAMSUNG ELECTRONICS CO., LTD.") != OemVendor::Samsung {
        return TestResult::Fail("SAMSUNG should map to OemVendor::Samsung");
    }
    // Unknown.
    if OemVendor::from_manufacturer("Acme Corp") != OemVendor::Unknown {
        return TestResult::Fail("Unknown manufacturer should map to OemVendor::Unknown");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/registry",
    smoke_registry_vendor_detect_from_mfr
);

// ── Intel MEI / HECI ────────────────────────────────────────────────

fn smoke_mei_pci_match_table() -> TestResult {
    use crate::mei;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    mei::register_pci_driver();
    let regs = registered_pci_drivers();
    for did in mei::SUPPORTED_DEVICE_IDS
        .iter()
        .chain(mei::HDCP_GATED_DEVICE_IDS)
        .copied()
    {
        let found = regs.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice {
                vendor: mei::MEI_VENDOR, device,
            } if device == did)
        });
        if !found {
            return TestResult::Fail("mei PCI match table missing a device id");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/mei", smoke_mei_pci_match_table);

fn smoke_mei_claims_ms03_heci1_only() -> TestResult {
    use crate::mei;
    // 00:16.0 on the MS-03 is 8086:e370 (Panther Lake H), which
    // Linux's mei_me_pci_tbl carries.
    if !mei::is_supported_device(mei::MEI_DEV_PTL_H) || mei::MEI_DEV_PTL_H != 0xE370 {
        return TestResult::Fail("mei does not claim the MS-03's HECI-1");
    }
    // 00:18.0 is 8086:e35d. It is a HECI-class function but is not in
    // Linux's table and nothing binds it there; claiming it would be
    // us inventing support we have not reasoned about.
    if mei::is_supported_device(0xE35D) {
        return TestResult::Fail("mei claimed 8086:e35d, which Linux does not");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/mei", smoke_mei_claims_ms03_heci1_only);

fn smoke_mei_register_layout() -> TestResult {
    use crate::mei;
    if mei::REG_H_CB_WW != 0x00
        || mei::REG_H_CSR != 0x04
        || mei::REG_ME_CB_RW != 0x08
        || mei::REG_ME_CSR_HA != 0x0C
    {
        return TestResult::Fail("HECI register offsets wrong");
    }
    if mei::H_RST != 0x10 || mei::H_RDY != 0x08 || mei::H_IG != 0x04 {
        return TestResult::Fail("H_CSR control bits wrong");
    }
    if mei::ME_RDY_HRA != 0x08 || mei::ME_RST_HRA != 0x10 {
        return TestResult::Fail("ME_CSR_HA bits wrong");
    }
    if mei::H_CSR_IE_MASK != (mei::H_IE | mei::H_D0I3C_IE) {
        return TestResult::Fail("H_CSR_IE_MASK wrong");
    }
    if mei::PCI_CFG_HFS_1 != 0x40 || mei::PCI_CFG_HFS_2 != 0x48 {
        return TestResult::Fail("firmware-status config offsets wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/mei", smoke_mei_register_layout);

fn smoke_mei_filled_slots_wraps() -> TestResult {
    use crate::mei;
    // The circular-buffer pointers are free-running u8 counters.
    // `write - read` must wrap, or every wrap of the write pointer
    // past 0xFF reports a nonsense slot count.
    //
    // Depth 0x20, read pointer at 0xFE, write pointer at 0x02: four
    // slots are filled.
    let csr = (0x20u32 << 24) | (0x02u32 << 16) | (0xFEu32 << 8);
    if mei::host_filled_slots(csr) != 4 {
        return TestResult::Fail("filled_slots did not wrap across 0xFF");
    }
    if mei::host_buffer_depth(csr) != 0x20 {
        return TestResult::Fail("buffer depth decoded wrong");
    }
    // Equal pointers mean empty, not full.
    let empty = (0x20u32 << 24) | (0x11u32 << 16) | (0x11u32 << 8);
    if mei::host_filled_slots(empty) != 0 {
        return TestResult::Fail("equal pointers should read as empty");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/mei", smoke_mei_filled_slots_wraps);

fn smoke_mei_msg_hdr_round_trip() -> TestResult {
    use crate::mei::MeiMsgHdr;
    let hdr = MeiMsgHdr {
        me_addr: 0x07,
        host_addr: 0x21,
        length: 0x1F5,
        extended: false,
        dma_ring: false,
        internal: true,
        msg_complete: true,
    };
    let w = hdr.to_u32();
    if MeiMsgHdr::from_u32(w) != hdr {
        return TestResult::Fail("header did not round-trip");
    }
    // Field placement: me_addr in 7:0, host_addr in 15:8, length in
    // 24:16, msg_complete in bit 31.
    if w & 0xFF != 0x07 || (w >> 8) & 0xFF != 0x21 {
        return TestResult::Fail("address fields in the wrong bits");
    }
    if (w >> 16) & 0x1FF != 0x1F5 {
        return TestResult::Fail("length field in the wrong bits");
    }
    if w & (1 << 31) == 0 {
        return TestResult::Fail("msg_complete is not bit 31");
    }
    // Length is 9 bits; anything wider must be truncated rather than
    // bleeding into the flag bits above it.
    let wide = MeiMsgHdr::bus_message(0xFFFF).to_u32();
    if wide & 0xF000_0000 != (1u32 << 31) {
        return TestResult::Fail("an over-long length corrupted the flag bits");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/mei", smoke_mei_msg_hdr_round_trip);

fn smoke_mei_hbm_constants() -> TestResult {
    use crate::mei;
    if mei::HOST_START_REQ_CMD != 0x01 || mei::HOST_START_RES_CMD != 0x81 {
        return TestResult::Fail("HOST_START command ids wrong");
    }
    if mei::HOST_ENUM_REQ_CMD != 0x04 || mei::HOST_ENUM_RES_CMD != 0x84 {
        return TestResult::Fail("HOST_ENUM command ids wrong");
    }
    // A response is the request with bit 7 set.
    if mei::HOST_START_RES_CMD != mei::HOST_START_REQ_CMD | mei::MEI_HBM_CMD_RES_MSK {
        return TestResult::Fail("response mask does not relate req to res");
    }
    if mei::HBM_MAJOR_VERSION != 2 || mei::HBM_MINOR_VERSION != 2 {
        return TestResult::Fail("HBM version wrong");
    }
    if mei::data_to_slots(0) != 0 || mei::data_to_slots(1) != 1 || mei::data_to_slots(4) != 1 {
        return TestResult::Fail("data_to_slots does not round up");
    }
    if mei::data_to_slots(5) != 2 {
        return TestResult::Fail("data_to_slots did not round 5 bytes up to 2 slots");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/mei", smoke_mei_hbm_constants);

fn smoke_mei_version_response_decode() -> TestResult {
    use crate::mei::{HbmVersionResponse, HOST_START_RES_CMD};
    // struct hbm_version is { minor, major } — minor first.
    let buf = [HOST_START_RES_CMD, 1, 2, 2];
    let v = match HbmVersionResponse::parse(&buf) {
        Some(v) => v,
        None => return TestResult::Fail("well-formed response rejected"),
    };
    if !v.host_version_supported || v.me_major != 2 || v.me_minor != 2 {
        return TestResult::Fail("version response decoded wrong");
    }
    // A response carrying someone else's opcode is not ours.
    if HbmVersionResponse::parse(&[0x84, 1, 2, 2]).is_some() {
        return TestResult::Fail("accepted a response with the wrong opcode");
    }
    if HbmVersionResponse::parse(&[HOST_START_RES_CMD, 1, 2]).is_some() {
        return TestResult::Fail("accepted a short response");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/mei", smoke_mei_version_response_decode);

// ── Intel DTT (proc_thermal) ────────────────────────────────────────

fn smoke_proc_thermal_pci_match_table() -> TestResult {
    use crate::proc_thermal as pt;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    pt::register_pci_driver();
    let regs = registered_pci_drivers();
    for did in pt::SUPPORTED_DEVICE_IDS.iter().copied() {
        let found = regs.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice {
                vendor: pt::DTT_VENDOR, device,
            } if device == did)
        });
        if !found {
            return TestResult::Fail("proc_thermal match table missing a device id");
        }
    }
    // The MS-03's 00:04.0.
    if !pt::is_supported_device(pt::DTT_DEV_PTL) || pt::DTT_DEV_PTL != 0xB01D {
        return TestResult::Fail("proc_thermal does not claim the MS-03's DTT");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/proc_thermal",
    smoke_proc_thermal_pci_match_table
);

fn smoke_proc_thermal_device_ids_are_unique() -> TestResult {
    use crate::proc_thermal as pt;
    // Linux defines NVL_S_THERMAL and ARL_S_THERMAL as the same
    // 0xAD03. Listing both would register two match entries for one
    // device, so the table must carry each id once.
    let ids = pt::SUPPORTED_DEVICE_IDS;
    for (i, a) in ids.iter().enumerate() {
        for b in ids.iter().skip(i + 1) {
            if a == b {
                return TestResult::Fail("duplicate device id in the DTT table");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/proc_thermal",
    smoke_proc_thermal_device_ids_are_unique
);

fn smoke_proc_thermal_mmio_fields() -> TestResult {
    use crate::proc_thermal as pt;
    // Four fields share the dword at 0x5820 and are told apart only
    // by shift and mask; a transposed shift silently reads the wrong
    // one.
    if pt::FIELD_THRES_0.reg != 0x5820 || pt::FIELD_THRES_0.shift != 8 {
        return TestResult::Fail("THRES_0 field wrong");
    }
    if pt::FIELD_INT_ENABLE_0.reg != 0x5820 || pt::FIELD_INT_ENABLE_0.shift != 15 {
        return TestResult::Fail("INT_ENABLE_0 field wrong");
    }
    if pt::FIELD_THRES_1.shift != 16 || pt::FIELD_INT_ENABLE_1.shift != 23 {
        return TestResult::Fail("THRES_1 / INT_ENABLE_1 fields wrong");
    }
    // TjMax is bits 23:16 of 0x599c, not the whole register.
    if pt::FIELD_TJMAX.reg != 0x599C || pt::FIELD_TJMAX.shift != 16 || pt::FIELD_TJMAX.mask != 0xFF
    {
        return TestResult::Fail("TJMAX field wrong");
    }
    if pt::FIELD_TJMAX.extract(0x0064_0000) != 100 {
        return TestResult::Fail("TJMAX extraction wrong");
    }
    // PKG_TEMP is the low byte of a different register.
    if pt::FIELD_PKG_TEMP.reg != 0x5978 || pt::FIELD_PKG_TEMP.shift != 0 {
        return TestResult::Fail("PKG_TEMP field wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/proc_thermal",
    smoke_proc_thermal_mmio_fields
);

fn smoke_proc_thermal_feature_masks() -> TestResult {
    use crate::proc_thermal as pt;
    // Panther Lake's mask from proc_thermal_pci_ids[].
    let ptl = pt::features_for(pt::DTT_DEV_PTL);
    let expect = pt::FEATURE_RAPL
        | pt::FEATURE_DLVR
        | pt::FEATURE_DVFS
        | pt::FEATURE_MSI_SUPPORT
        | pt::FEATURE_WT_HINT
        | pt::FEATURE_POWER_FLOOR
        | pt::FEATURE_PTC
        | pt::FEATURE_SOC_POWER_SLIDER;
    if ptl != expect {
        return TestResult::Fail("Panther Lake feature mask wrong");
    }
    // Panther Lake has no FIVR — Alder Lake does. Confusing the two
    // would have the driver look for an RFIM mailbox that isn't there.
    if ptl & pt::FEATURE_FIVR != 0 {
        return TestResult::Fail("Panther Lake should not advertise FIVR");
    }
    if pt::features_for(pt::DTT_DEV_ADL) & pt::FEATURE_FIVR == 0 {
        return TestResult::Fail("Alder Lake should advertise FIVR");
    }
    if pt::features_for(0xFFFF) != 0 {
        return TestResult::Fail("an unknown id should have no features");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/proc_thermal",
    smoke_proc_thermal_feature_masks
);

// ── Intel VSEC / PMT ────────────────────────────────────────────────

fn smoke_intel_vsec_pci_match_table() -> TestResult {
    use crate::intel_vsec as vs;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    vs::register_pci_driver();
    let regs = registered_pci_drivers();
    for did in vs::SUPPORTED_DEVICE_IDS.iter().copied() {
        let found = regs.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice {
                vendor: vs::VSEC_VENDOR, device,
            } if device == did)
        });
        if !found {
            return TestResult::Fail("intel_vsec match table missing a device id");
        }
    }
    // The MS-03's 00:0a.0.
    if !vs::is_supported_device(vs::VSEC_DEV_PTL) || vs::VSEC_DEV_PTL != 0xB07D {
        return TestResult::Fail("intel_vsec does not claim the MS-03's PMT function");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/intel_vsec",
    smoke_intel_vsec_pci_match_table
);

fn smoke_intel_vsec_header_decode() -> TestResult {
    use crate::intel_vsec as vs;
    // PCI_DVSEC_HEADER1: vid[15:0], rev[19:16], len[31:20].
    let h1 = 0x0201_8086u32;
    if vs::dvsec_header1_vid(h1) != 0x8086 {
        return TestResult::Fail("DVSEC vendor id decoded wrong");
    }
    if vs::dvsec_header1_rev(h1) != 1 {
        return TestResult::Fail("DVSEC revision decoded wrong");
    }
    if vs::dvsec_header1_len(h1) != 0x020 {
        return TestResult::Fail("DVSEC length decoded wrong");
    }
    // VNDR header packs id/rev/len the same way, minus the vendor id.
    let hv = 0x0301_0002u32;
    if vs::vndr_header_id(hv) != 0x0002 || vs::vndr_header_rev(hv) != 1 {
        return TestResult::Fail("VNDR header decoded wrong");
    }
    if vs::vndr_header_len(hv) != 0x030 {
        return TestResult::Fail("VNDR length decoded wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/intel_vsec",
    smoke_intel_vsec_header_decode
);

fn smoke_intel_vsec_table_offset_keeps_low_bits_clear() -> TestResult {
    use crate::intel_vsec as vs;
    // The table dword packs the BAR index into bits 2:0 and the byte
    // offset into 31:3. The offset is *not* shifted down — it is the
    // dword with the BAR index masked off — so an implementation that
    // shifts would divide every offset by eight.
    let table = 0x0001_2348u32; // offset 0x12348, BAR 0
    if vs::table_bar(table) != 0 {
        return TestResult::Fail("BAR index decoded wrong");
    }
    if vs::table_offset(table) != 0x0001_2348 {
        return TestResult::Fail("table offset was shifted when it should not be");
    }
    let with_bar = 0x0001_2340u32 | 0x2; // offset 0x12340, BAR 2
    if vs::table_bar(with_bar) != 2 {
        return TestResult::Fail("BAR index 2 decoded wrong");
    }
    if vs::table_offset(with_bar) != 0x0001_2340 {
        return TestResult::Fail("BAR index leaked into the offset");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/intel_vsec",
    smoke_intel_vsec_table_offset_keeps_low_bits_clear
);

fn smoke_intel_vsec_feature_ids() -> TestResult {
    use crate::intel_vsec as vs;
    // Linux maps a feature id to its capability bit with BIT(id), so
    // id 1 is telemetry and id 3 is crashlog.
    if vs::cap_bit_for_id(1) != vs::VSEC_CAP_TELEMETRY {
        return TestResult::Fail("feature id 1 is telemetry");
    }
    if vs::cap_bit_for_id(3) != vs::VSEC_CAP_CRASHLOG {
        return TestResult::Fail("feature id 3 is crashlog");
    }
    if vs::feature_name(1) != "telemetry" || vs::feature_name(3) != "crashlog" {
        return TestResult::Fail("feature names wrong");
    }
    // An id past the named range must not alias onto a real bit.
    if vs::cap_bit_for_id(40) != 0 {
        return TestResult::Fail("an out-of-range id should have no capability bit");
    }
    if vs::EXT_CAP_ID_DVSEC != 0x0023 || vs::EXT_CAP_ID_VNDR != 0x000B {
        return TestResult::Fail("extended capability ids wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/intel_vsec", smoke_intel_vsec_feature_ids);

fn smoke_intel_pmt_telemetry_decode() -> TestResult {
    use crate::intel_pmt as pmt;
    // access=2 (BARID), type=0 (PUNIT), size field 0x40 dwords
    // -> 256 bytes / 32 samples. GUID + packed BAR2 base 0x1000.
    let words = [(0x40u32 << 12) | 0x2, 0x1000_0000, 0x1002];
    let Some(e) = pmt::decode_entry(words, 0x800) else {
        return TestResult::Fail("valid telemetry entry refused");
    };
    if e.access_type != pmt::ACCESS_BARID
        || e.telem_type != pmt::TelemType::Punit
        || e.guid != pmt::CLIENT_FIXED_BLOCK_GUID
        || e.size != 256
        || e.sample_count() != 32
        || e.disc_offset != 0x800
    {
        return TestResult::Fail("telemetry header decoded wrong");
    }
    // BARID base resolves only in its own BAR, address masked.
    if e.sample_base_in_bar(2) != Some(0x1000) || e.sample_base_in_bar(0).is_some() {
        return TestResult::Fail("ACCESS_BARID base resolution wrong");
    }
    // Sample bounds: last sample fits, one past and BAR overrun don't.
    if e.sample_range(2, 0x2000, 31, 1) != Some((0x10f8, 8))
        || e.sample_range(2, 0x2000, 32, 1).is_some()
        || e.sample_range(2, 0x1008, 1, 1).is_some()
        || e.sample_range(2, 0x2000, 0, 33).is_some()
    {
        return TestResult::Fail("telemetry sample bounds wrong");
    }
    // Reserved shapes Linux skips: zero size, access 0xF.
    if pmt::decode_entry([0x2, 1, 0], 0).is_some()
        || pmt::decode_entry([(0x40 << 12) | 0xF, 1, 0], 0).is_some()
    {
        return TestResult::Fail("reserved telemetry entry must be skipped");
    }
    // Type field: 2 = PUNIT_FIXED, unknown values recorded raw.
    let fixed = pmt::decode_entry([(0x10 << 12) | (2 << 4), 7, 0x400], 0);
    if fixed.map(|e| e.telem_type) != Some(pmt::TelemType::PunitFixed)
        || pmt::TelemType::from_raw(9) != pmt::TelemType::Unknown(9)
    {
        return TestResult::Fail("telemetry type decode wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/intel_pmt",
    smoke_intel_pmt_telemetry_decode
);

// ── Power-service composition (#868) ───────────────────────────────

/// Park-step hook for the composition smoke: model a wake source
/// firing while the CPU is parked. Latching on the first step
/// means the park loop observes the event before its first real
/// halt — the harness arms no periodic clockevent on this path,
/// so a real halt could sleep past the idle-kill (the hazard
/// `s2idle`'s bounded test entry documents).
#[cfg(feature = "kernel-test")]
fn composition_park_step_latch() {
    narf_power::s2idle::note_wake_event(narf_power::s2idle::WakeSource::TestInjected);
}

/// Registered wrapper for the composition smoke. The body's
/// isolation reset clears the `device_pm` registry — but that
/// registry is probe-owned global state (every driver registers at
/// probe, e.g. AHCI's #932 entry), not composition state, and later
/// smokes in the same boot read it. Snapshot it before the body
/// runs and hand it back afterwards, whatever the body returns.
fn smoke_power_state_freeze_end_to_end() -> TestResult {
    let saved = narf_power::device_pm::registered_devices();
    // SAFETY: this serialized composition smoke owns PM registration and
    // drives every spawned transition terminal before restoring live hooks.
    #[cfg(feature = "kernel-test")]
    let _async_registry = unsafe { narf_power::system_pm::__test_registry_scope() };
    #[cfg(feature = "kernel-test")]
    let result = smoke_power_state_freeze_end_to_end_body();
    #[cfg(not(feature = "kernel-test"))]
    let result = TestResult::Skip("requires scoped async-PM kernel fixture");
    narf_power::s2idle::__test_reset();
    narf_power::device_pm::__reset_for_test();
    for entry in &saved {
        match &entry.ops {
            Some(ops) => narf_power::device_pm::register_device_pm_ops(&entry.name, ops.clone()),
            None => {
                narf_power::device_pm::register_device_pm(&entry.name, entry.suspend, entry.resume)
            }
        }
    }
    result
}

#[cfg(feature = "kernel-test")]
struct CompositionAsyncPm {
    entered: alloc::sync::Arc<core::sync::atomic::AtomicUsize>,
    resumed: alloc::sync::Arc<core::sync::atomic::AtomicUsize>,
    allow: alloc::sync::Arc<core::sync::atomic::AtomicBool>,
}

#[cfg(feature = "kernel-test")]
impl narf_power::system_pm::AsyncSystemPm for CompositionAsyncPm {
    fn prepare_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        alloc::boxed::Box::pin(async { Err(narf_power::device_pm::DevicePmError::DriverError) })
    }
    fn prepare_suspend_target<'a>(
        &'a self,
        _target: narf_power::system_pm::SystemSleepState,
    ) -> narf_power::system_pm::SystemPmFuture<'a> {
        alloc::boxed::Box::pin(async {
            use core::sync::atomic::Ordering;
            self.entered.fetch_add(1, Ordering::AcqRel);
            core::future::poll_fn(|cx| {
                if self.allow.load(Ordering::Acquire) {
                    core::task::Poll::Ready(Ok(()))
                } else {
                    cx.waker().wake_by_ref();
                    core::task::Poll::Pending
                }
            })
            .await
        })
    }
    fn resume_from_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        alloc::boxed::Box::pin(async {
            self.resumed
                .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
            Ok(())
        })
    }
}

#[cfg(feature = "kernel-test")]
fn drive_composition_until(done: impl Fn() -> bool) -> bool {
    for _ in 0..16 {
        if done() {
            return true;
        }
        // Keep existing Stage::Late work and scheduler initialization intact.
        // This bounded executor round never halts or resets any task queue.
        narf_scheduler::poll_one_round_nested();
    }
    done()
}

#[cfg(feature = "kernel-test")]
fn smoke_power_state_freeze_end_to_end_body() -> TestResult {
    use narf_power::service;

    if !narf_power::s2idle::s2idle_supported() {
        return TestResult::Skip("s2idle not offered on this platform");
    }

    // Reset every surface the composition touches, so the fixture
    // measures the composition and not boot residue. The
    // `device_pm` clear is the exception that proves the rule: the
    // registry belongs to the drivers' probes, so the wrapper
    // above snapshots it first and restores it on the way out.
    service::__reset_for_test();
    narf_power::suspend::__test_reset();
    narf_power::s2idle::__test_reset();
    narf_power::device_pm::__reset_for_test();
    narf_power::sleep_request::__test_reset_sleep_request_hook();

    // Fail-closed first: with no consumer installed, a store of a
    // supported state must be refused ENODEV — never silently
    // dropped (the posture #877's review pinned).
    narf_power::sysfs_bridge::populate_power_state();
    let root = narf_filesystem::sysfs::get_root();
    let kobj = match root.get_child("power") {
        Some(k) => k,
        None => return TestResult::Fail("/sys/power kobject missing after populate"),
    };
    narf_power::s2idle::__test_arm_s2idle();
    match kobj.attr_store("state", b"freeze\n") {
        Some(Err(narf_filesystem::FsError::NoDevice)) => {}
        _ => return TestResult::Fail("unwired freeze store was not refused with NoDevice"),
    }

    // The real composition root: platform executor + sleep-request
    // hook + providers + event subscriptions.
    crate::power_service::init();
    if !narf_power::sleep_request::sleep_request_hook_installed() {
        return TestResult::Fail("composition did not install the sleep-request hook");
    }

    let entered = alloc::sync::Arc::new(core::sync::atomic::AtomicUsize::new(0));
    let resumed = alloc::sync::Arc::new(core::sync::atomic::AtomicUsize::new(0));
    narf_power::system_pm::register_async_system_pm(
        "platform-composition-test",
        narf_lib::tcb_arena::TcbArc::new(CompositionAsyncPm {
            entered: entered.clone(),
            resumed: resumed.clone(),
            allow: alloc::sync::Arc::new(core::sync::atomic::AtomicBool::new(true)),
        }),
    );

    // Model the wake source.
    narf_power::s2idle::__test_set_park_step_hook(Some(composition_park_step_latch));

    // The userspace write — `echo freeze > /sys/power/state` at
    // the sysfs model layer (the VFS write → store dispatch above
    // it is covered by the filesystem sysfs e2e tests).
    match kobj.attr_store("state", b"freeze\n") {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("freeze store refused with the composition installed"),
    }
    // The write only queues: the Freeze action pending (bit 2),
    // one freeze request counted, nothing executed in the writer's
    // context.
    if service::pending_actions() != 4 {
        return TestResult::Fail("freeze store did not queue the Freeze action");
    }
    if service::stats().freeze_requests != 1 {
        return TestResult::Fail("service did not count the freeze request");
    }

    // The platform executor queues an owned async coordinator. Drive that
    // actual task to terminal completion before inspecting park/wake state.
    if service::pump_pending() != 1 {
        return TestResult::Fail("pump did not execute the queued freeze");
    }
    let Some(request) = crate::power_service::last_sleep_request() else {
        return TestResult::Fail("freeze executor retained no observable request");
    };
    if !drive_composition_until(|| request.result().is_some())
        || request.result() != Some(Ok(()))
        || entered.load(core::sync::atomic::Ordering::Acquire) != 1
        || resumed.load(core::sync::atomic::Ordering::Acquire) != 1
    {
        return TestResult::Fail("spawned freeze skipped async hooks or did not report completion");
    }
    let s = narf_power::s2idle::stats();
    if s.parks != 1 || s.wakes != 1 || s.last_exit != narf_power::s2idle::ParkExit::WakeEvent {
        return TestResult::Fail("freeze did not park and wake exactly once");
    }
    if narf_power::suspend::current_phase() != narf_power::SuspendPhase::Idle {
        return TestResult::Fail("phase did not return to Idle after the freeze cycle");
    }

    // `mem` is s2idle here: S3 is not armed. A request that was queued
    // before the state went away, and the actions of the lid and the
    // buttons, end at the executor: no task, no hook, no device.
    match kobj.attr_store("state", b"mem\n") {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("mem store refused with the composition installed"),
    }
    if service::pending_actions() != 4 {
        return TestResult::Fail("mem did not queue the variant mem_sleep names");
    }
    narf_power::s2idle::__test_reset();
    for action in [
        narf_power::service::PowerAction::Freeze,
        narf_power::service::PowerAction::Suspend,
    ] {
        service::request_action(action);
        if service::pump_pending() != 1 {
            return TestResult::Fail("pump did not hand the queued action to the executor");
        }
        let refused = crate::power_service::last_sleep_request()
            .is_some_and(|r| r.result() == Some(Err(narf_power::SuspendError::NotImplemented)));
        if !refused || entered.load(core::sync::atomic::Ordering::Acquire) != 1 {
            return TestResult::Fail("a state that cannot be entered was not refused at once");
        }
    }
    for state in [&b"freeze\n"[..], b"mem\n"] {
        if kobj.attr_store("state", state) != Some(Err(narf_filesystem::FsError::InvalidData)) {
            return TestResult::Fail("a store of an unavailable state was not EINVAL");
        }
    }
    if service::pending_actions() != 0 {
        return TestResult::Fail("a refused store queued an action");
    }

    // Clean up the test seams. The composition itself stays
    // installed — that is the production state.
    narf_power::s2idle::__test_set_park_step_hook(None);
    narf_power::s2idle::__test_reset();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/power-service",
    smoke_power_state_freeze_end_to_end
);

#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
fn smoke_spawned_sleep_rechecks_captured_invoke_after_pending_prepare() -> TestResult {
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use narf_capabilities::{Cap, Invoke};
    use narf_power::{service::PowerAction, suspend::SuspendError};
    if narf_power::suspend::current_phase() != narf_power::SuspendPhase::Idle {
        return TestResult::Fail("prior test left a live system-PM transition");
    }
    // SAFETY: serialized fixture; cleanup below drives the actual task
    // terminal before this scope restores probe-owned asynchronous hooks.
    let _registry = unsafe { narf_power::system_pm::__test_registry_scope() };
    let entered = alloc::sync::Arc::new(AtomicUsize::new(0));
    let resumed = alloc::sync::Arc::new(AtomicUsize::new(0));
    let allow = alloc::sync::Arc::new(AtomicBool::new(false));
    narf_power::system_pm::register_async_system_pm(
        "held-composition-test",
        narf_lib::tcb_arena::TcbArc::new(CompositionAsyncPm {
            entered: entered.clone(),
            resumed: resumed.clone(),
            allow: allow.clone(),
        }),
    );
    let cap = Cap::<narf_power::Power, Invoke>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    narf_power::s2idle::__test_arm_s2idle();
    let request = crate::power_service::schedule_sleep(PowerAction::Freeze, cap);
    struct Cleanup {
        cap: Cap<narf_power::Power, Invoke>,
        allow: alloc::sync::Arc<AtomicBool>,
        request: alloc::sync::Arc<crate::power_service::SleepRequest>,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if self.cap.is_live() {
                self.cap.revoke();
            }
            self.allow.store(true, Ordering::Release);
            let _ = drive_composition_until(|| self.request.result().is_some());
            narf_power::s2idle::__test_reset();
        }
    }
    let _cleanup = Cleanup {
        cap,
        allow: allow.clone(),
        request: request.clone(),
    };
    if !drive_composition_until(|| entered.load(Ordering::Acquire) == 1)
        || request.result().is_some()
        || narf_power::suspend::current_phase() != narf_power::SuspendPhase::FreezingUserspace
    {
        return TestResult::Fail("spawned task did not retain the Pending preparation owner");
    }
    let parks = narf_power::s2idle::stats().parks;
    cap.revoke();
    allow.store(true, Ordering::Release);
    if !drive_composition_until(|| request.result().is_some())
        || request.result() != Some(Err(SuspendError::AuthorityRevoked))
        || narf_power::s2idle::stats().parks != parks
        || resumed.load(Ordering::Acquire) != 1
        || narf_power::suspend::current_phase() != narf_power::SuspendPhase::Idle
    {
        return TestResult::Fail(
            "Pending sleep task replaced its revoked Invoke cap or lost rollback",
        );
    }
    // A cap invalid before admission produces an observable refusal without
    // spawning preparation, and the earlier request's Arc stays unchanged.
    let refused = crate::power_service::schedule_sleep(PowerAction::Freeze, cap);
    if refused.result() != Some(Err(SuspendError::AuthorityRevoked))
        || request.result() != Some(Err(SuspendError::AuthorityRevoked))
        || entered.load(Ordering::Acquire) != 1
    {
        return TestResult::Fail(
            "invalid admission became queued success or overwrote an older request",
        );
    }
    TestResult::Pass
}
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
kernel_test_in!(
    "drivers/platform/power-service",
    smoke_spawned_sleep_rechecks_captured_invoke_after_pending_prepare
);

// ── Intel HID events (filter + virtual buttons) ──────────────────
//
// Fixtures drive the full firmware conversation through the
// driver's MethodBus seam: a scripted bus answers the AML methods
// with spec-shaped values and records the call order, and the
// published side is read back from the real global input ring.

use crate::intel_hid::{
    bind_filter, bind_vbtn, button_array_dmi_matches, tablet_policy, DmiInfo, MethodBus,
    TabletPolicy,
};
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use narf_input::{sw, InputEvent, KeyCode, KeyEvent, Modifiers, SwitchEvent};

/// Scripted `MethodBus`: per-method queues of integer results,
/// per-method exec outcomes, and a full call log. Unscripted
/// evaluations fail (`None`), unscripted execs fail (`false`) —
/// the failure shapes real firmware presents.
#[derive(Default)]
struct ScriptedBus {
    mask: u64,
    evals: Vec<(&'static str, VecDeque<Option<u64>>)>,
    execs: Vec<(&'static str, bool)>,
    log: Vec<String>,
}

impl ScriptedBus {
    fn script_eval(&mut self, name: &'static str, results: &[Option<u64>]) {
        self.evals.push((name, results.iter().copied().collect()));
    }
    fn script_exec(&mut self, name: &'static str, ok: bool) {
        self.execs.push((name, ok));
    }
    fn eval_result(&mut self, name: &str) -> Option<u64> {
        for (n, q) in &mut self.evals {
            if *n == name {
                return q.pop_front().unwrap_or(None);
            }
        }
        None
    }
    fn log_index(&self, entry: &str) -> Option<usize> {
        self.log.iter().position(|e| e == entry)
    }
    fn log_count(&self, entry: &str) -> usize {
        self.log.iter().filter(|e| *e == entry).count()
    }
}

impl MethodBus for ScriptedBus {
    fn dsm_fn_mask(&mut self, _path: &str) -> u64 {
        self.log.push(String::from("dsm-mask"));
        self.mask
    }
    fn eval_fn(&mut self, _path: &str, _mask: u64, _dsm_fn: u8, name: &str) -> Option<u64> {
        self.log.push(format!("eval-fn:{name}"));
        self.eval_result(name)
    }
    fn exec_fn(&mut self, _path: &str, _mask: u64, _dsm_fn: u8, name: &str, arg: u64) -> bool {
        self.log.push(format!("exec-fn:{name}({arg})"));
        self.execs
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, ok)| *ok)
            .unwrap_or(false)
    }
    fn eval_named(&mut self, _path: &str, name: &str) -> Option<u64> {
        self.log.push(format!("eval:{name}"));
        self.eval_result(name)
    }
    fn call_named(&mut self, _path: &str, name: &str) -> bool {
        self.log.push(format!("call:{name}"));
        true
    }
}

fn ih_reset() {
    narf_input::init_global_ring(64);
    narf_input::__reset_global_ring_for_test();
    crate::intel_hid::__reset_switch_state_for_test();
}

fn ih_drain() -> Vec<InputEvent> {
    let mut out = Vec::new();
    while let Some(ev) = narf_input::pop_global() {
        out.push(ev);
    }
    out
}

fn ih_key(code: KeyCode, pressed: bool) -> InputEvent {
    InputEvent::Key(KeyEvent {
        code,
        pressed,
        modifiers: Modifiers::EMPTY,
    })
}

fn ih_pulse(code: KeyCode) -> Vec<InputEvent> {
    alloc::vec![ih_key(code, true), ih_key(code, false)]
}

fn ih_switch(code: u16, on: bool) -> InputEvent {
    InputEvent::Switch(SwitchEvent { code, on })
}

fn ih_dmi(vendor: &str, product: &str, chassis_type: u8) -> DmiInfo {
    DmiInfo {
        manufacturer: String::from(vendor),
        product_name: String::from(product),
        chassis_type,
    }
}

/// A complete, healthy bind conversation for a filter device
/// with the array advertised via HEBC v2 and no switch policy.
fn ih_bind_plain_filter(bus: &mut ScriptedBus) -> Option<crate::intel_hid::Device> {
    bus.script_eval("HDMM", &[Some(0)]);
    bus.script_eval("HEBC", &[Some(0x6_0000)]);
    bus.script_eval("BTNC", &[Some(0x25)]);
    bus.script_eval("BTNL", &[Some(0)]);
    bus.script_exec("HDSM", true);
    bus.script_exec("BTNE", true);
    bind_filter(bus, "\\_SB.HIDF", &ih_dmi("Dell Inc.", "XPS 13 9300", 9))
}

fn smoke_intel_hid_filter_bind_conversation() -> TestResult {
    ih_reset();
    let mut bus = ScriptedBus {
        mask: 0x3FE,
        ..Default::default()
    };
    let dev = match ih_bind_plain_filter(&mut bus) {
        Some(d) => d,
        None => return TestResult::Fail("healthy filter conversation refused the bind"),
    };
    if dev.kind != crate::intel_hid::DeviceKind::Filter {
        return TestResult::Fail("bound device is not the filter kind");
    }
    if !dev.array_present {
        return TestResult::Fail("HEBC v2 0x60000 did not mark the array present");
    }
    if dev.mask != 0x3FE {
        return TestResult::Fail("device did not retain the _DSM function mask");
    }
    // HEBC v2 hit must short-circuit: exactly one HEBC evaluation.
    if bus.log_count("eval-fn:HEBC") != 1 {
        return TestResult::Fail("HEBC evaluated again after a v2 hit");
    }
    // The conversation runs in protocol order:
    // mask -> HDMM -> HEBC -> HDSM -> BTNC -> BTNE -> BTNL.
    let order = [
        "dsm-mask",
        "eval-fn:HDMM",
        "eval-fn:HEBC",
        "exec-fn:HDSM(1)",
        "eval:BTNC",
        "exec-fn:BTNE(37)",
        "eval-fn:BTNL",
    ];
    let mut prev: Option<usize> = None;
    for entry in order {
        let idx = match bus.log_index(entry) {
            Some(i) => i,
            None => return TestResult::Fail("bind conversation missed a protocol step"),
        };
        if let Some(p) = prev {
            if idx <= p {
                return TestResult::Fail("bind conversation steps out of order");
            }
        }
        prev = Some(idx);
    }
    // BTNE(37) above also pins that BTNC's capability (0x25 = 37)
    // is what gets handed back. No switch policy -> nothing
    // published at bind, no VGBS read.
    if bus.log_index("eval-fn:VGBS").is_some() {
        return TestResult::Fail("VGBS read despite the switch policy being off");
    }
    if !ih_drain().is_empty() {
        return TestResult::Fail("bind published input events");
    }
    if crate::intel_hid::tablet_mode().is_some() {
        return TestResult::Fail("tablet state published by a policy-off device");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/intel-hid-bind",
    smoke_intel_hid_filter_bind_conversation
);

fn smoke_intel_hid_bind_rejections() -> TestResult {
    ih_reset();
    // Non-simple HDMM mode -> refused.
    let mut bus = ScriptedBus::default();
    bus.script_eval("HDMM", &[Some(1)]);
    if bind_filter(
        &mut bus,
        "\\_SB.HIDF",
        &ih_dmi("Dell Inc.", "XPS 13 9300", 9),
    )
    .is_some()
    {
        return TestResult::Fail("bind accepted a non-simple HDMM mode");
    }
    // HDMM missing entirely -> refused.
    let mut bus = ScriptedBus::default();
    if bind_filter(
        &mut bus,
        "\\_SB.HIDF",
        &ih_dmi("Dell Inc.", "XPS 13 9300", 9),
    )
    .is_some()
    {
        return TestResult::Fail("bind accepted a device with no HDMM");
    }
    // HDSM enable failure -> refused (probe failure in the
    // reference), and the array arming must not run afterwards.
    let mut bus = ScriptedBus::default();
    bus.script_eval("HDMM", &[Some(0)]);
    bus.script_eval("HEBC", &[Some(0x6_0000)]);
    bus.script_exec("HDSM", false);
    if bind_filter(
        &mut bus,
        "\\_SB.HIDF",
        &ih_dmi("Dell Inc.", "XPS 13 9300", 9),
    )
    .is_some()
    {
        return TestResult::Fail("bind accepted a failed HDSM enable");
    }
    if bus.log_index("eval:BTNC").is_some() {
        return TestResult::Fail("array arming ran after the HDSM failure");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/intel-hid-bind-reject",
    smoke_intel_hid_bind_rejections
);

fn smoke_intel_hid_hdem_hotkeys() -> TestResult {
    ih_reset();
    // Array-less filter: hotkeys arrive only via Notify(0xC0) +
    // HDEM indices.
    let mut bus = ScriptedBus::default();
    bus.script_eval("HDMM", &[Some(0)]);
    bus.script_eval("HEBC", &[None, None]);
    bus.script_eval("BTNL", &[Some(0)]);
    bus.script_exec("HDSM", true);
    bus.script_eval(
        "HDEM",
        &[
            Some(17),
            Some(20),
            Some(16),
            Some(8),
            Some(9),
            Some(1),
            None,
        ],
    );
    let mut dev = match bind_filter(
        &mut bus,
        "\\_SB.HIDF",
        &ih_dmi("Dell Inc.", "XPS 13 9300", 9),
    ) {
        Some(d) => d,
        None => return TestResult::Fail("array-less filter bind refused"),
    };
    if dev.array_present {
        return TestResult::Fail("array marked present without HEBC or DMI support");
    }
    // The scripted HDEM queue above is consumed in order:
    // 17/20/16/8/9 map to keys, 1 (LSuper) is deliberately
    // unmapped in the reference keymap, and the final evaluation
    // failure must be tolerated silently.
    let expect: [Vec<InputEvent>; 7] = [
        ih_pulse(KeyCode::VolumeUp),
        ih_pulse(KeyCode::BrightnessDown),
        ih_pulse(KeyCode::Mute),
        ih_pulse(KeyCode::RfKill),
        ih_pulse(KeyCode::Power),
        Vec::new(),
        Vec::new(),
    ];
    for want in expect {
        dev.notify(&mut bus, 0xC0);
        if ih_drain() != want {
            return TestResult::Fail("HDEM index published the wrong events");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/intel-hid-hdem",
    smoke_intel_hid_hdem_hotkeys
);

fn smoke_intel_hid_array_buttons() -> TestResult {
    ih_reset();
    let mut bus = ScriptedBus::default();
    let mut dev = match ih_bind_plain_filter(&mut bus) {
        Some(d) => d,
        None => return TestResult::Fail("array filter bind refused"),
    };
    // Press codes pulse; the odd release codes are KE_IGNORE.
    let steps: [(u64, Vec<InputEvent>); 8] = [
        (0xC4, ih_pulse(KeyCode::VolumeUp)),
        (0xC5, Vec::new()),
        (0xC2, ih_pulse(KeyCode::LeftMeta)),
        (0xC8, ih_pulse(KeyCode::RotateLockToggle)),
        (0xC9, Vec::new()),
        (0xCE, ih_pulse(KeyCode::Power)),
        (0xCF, Vec::new()),
        (0xC1, Vec::new()), // not an array code: logged, nothing published
    ];
    for (code, want) in steps {
        dev.notify(&mut bus, code);
        if ih_drain() != want {
            return TestResult::Fail("array notify published the wrong events");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/intel-hid-array",
    smoke_intel_hid_array_buttons
);

fn smoke_intel_hid_no_array_power_pair() -> TestResult {
    ih_reset();
    let mut bus = ScriptedBus::default();
    bus.script_eval("HDMM", &[Some(0)]);
    bus.script_eval("HEBC", &[None, None]);
    bus.script_eval("BTNL", &[Some(0)]);
    bus.script_exec("HDSM", true);
    let mut dev = match bind_filter(
        &mut bus,
        "\\_SB.HIDF",
        &ih_dmi("Dell Inc.", "XPS 13 9300", 9),
    ) {
        Some(d) => d,
        None => return TestResult::Fail("array-less filter bind refused"),
    };
    // Without the array, 0xCE/0xCF are a real press/release pair —
    // NOT a pulse.
    dev.notify(&mut bus, 0xCE);
    if ih_drain().as_slice() != [ih_key(KeyCode::Power, true)] {
        return TestResult::Fail("no-array power press was not a bare press");
    }
    dev.notify(&mut bus, 0xCF);
    if ih_drain().as_slice() != [ih_key(KeyCode::Power, false)] {
        return TestResult::Fail("no-array power release was not a bare release");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/intel-hid-power-pair",
    smoke_intel_hid_no_array_power_pair
);

fn smoke_intel_hid_tablet_at_probe() -> TestResult {
    ih_reset();
    // Subscriber surface records through a plain fn pointer.
    static SEEN: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
    fn record(on: bool) {
        SEEN.store(if on { 2 } else { 1 }, core::sync::atomic::Ordering::SeqCst);
    }
    crate::intel_hid::subscribe_tablet_mode(record);

    let mut bus = ScriptedBus::default();
    bus.script_eval("HDMM", &[Some(0)]);
    bus.script_eval("HEBC", &[None, None]);
    bus.script_eval("VGBS", &[Some(0x40)]); // bit 6 set: NOT tablet mode
    bus.script_eval("BTNL", &[Some(0)]);
    bus.script_exec("HDSM", true);
    let dmi = ih_dmi("HP", "HP Spectre x360 Convertible 15-df0xxx", 31);
    let mut dev = match bind_filter(&mut bus, "\\_SB.HIDF", &dmi) {
        Some(d) => d,
        None => return TestResult::Fail("allow-listed filter bind refused"),
    };
    if dev.policy != TabletPolicy::AtProbe || !dev.switches_live {
        return TestResult::Fail("allow-listed model did not arm switches at probe");
    }
    // The initial VGBS state is published at bind.
    if ih_drain().as_slice() != [ih_switch(sw::SW_TABLET_MODE, false)] {
        return TestResult::Fail("bind did not publish the initial VGBS tablet state");
    }
    if crate::intel_hid::tablet_mode() != Some(false) {
        return TestResult::Fail("cached tablet state disagrees with VGBS at bind");
    }
    if SEEN.load(core::sync::atomic::Ordering::SeqCst) != 1 {
        return TestResult::Fail("tablet subscriber not fired at bind");
    }
    // Notify edges move the switch; a repeat of the same state is
    // not re-published.
    dev.notify(&mut bus, 0xCC);
    if ih_drain().as_slice() != [ih_switch(sw::SW_TABLET_MODE, true)] {
        return TestResult::Fail("0xCC did not publish tablet-on");
    }
    if SEEN.load(core::sync::atomic::Ordering::SeqCst) != 2 {
        return TestResult::Fail("tablet subscriber not fired on 0xCC");
    }
    dev.notify(&mut bus, 0xCC);
    if !ih_drain().is_empty() {
        return TestResult::Fail("duplicate tablet-on state was re-published");
    }
    dev.notify(&mut bus, 0xCD);
    if ih_drain().as_slice() != [ih_switch(sw::SW_TABLET_MODE, false)] {
        return TestResult::Fail("0xCD did not publish tablet-off");
    }
    if crate::intel_hid::tablet_mode() != Some(false) {
        return TestResult::Fail("cached tablet state wrong after 0xCD");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/intel-hid-tablet",
    smoke_intel_hid_tablet_at_probe
);

fn smoke_intel_hid_tablet_at_event() -> TestResult {
    ih_reset();
    let mut bus = ScriptedBus::default();
    bus.script_eval("HDMM", &[Some(0)]);
    bus.script_eval("HEBC", &[None, None]);
    bus.script_eval("BTNL", &[Some(0)]);
    bus.script_exec("HDSM", true);
    // Generic vendor, convertible chassis: at-event policy.
    let dmi = ih_dmi("Generic OEM", "Convertible X", 31);
    let mut dev = match bind_filter(&mut bus, "\\_SB.HIDF", &dmi) {
        Some(d) => d,
        None => return TestResult::Fail("convertible filter bind refused"),
    };
    if dev.policy != TabletPolicy::AtEvent || dev.switches_live {
        return TestResult::Fail("convertible did not take the at-event policy");
    }
    if bus.log_index("eval-fn:VGBS").is_some() {
        return TestResult::Fail("at-event policy read VGBS at bind");
    }
    if crate::intel_hid::tablet_mode().is_some() || !ih_drain().is_empty() {
        return TestResult::Fail("at-event device published before its first event");
    }
    // First switch event arms the surface and publishes.
    dev.notify(&mut bus, 0xCC);
    if !dev.switches_live {
        return TestResult::Fail("first switch event did not arm the surface");
    }
    if ih_drain().as_slice() != [ih_switch(sw::SW_TABLET_MODE, true)] {
        return TestResult::Fail("first switch event did not publish tablet-on");
    }

    // A policy-off device never publishes switch state.
    ih_reset();
    let mut bus2 = ScriptedBus::default();
    let mut dev2 = match ih_bind_plain_filter(&mut bus2) {
        Some(d) => d,
        None => return TestResult::Fail("policy-off filter bind refused"),
    };
    dev2.notify(&mut bus2, 0xCC);
    if !ih_drain().is_empty() || crate::intel_hid::tablet_mode().is_some() {
        return TestResult::Fail("policy-off device published a tablet event");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/intel-hid-tablet-at-event",
    smoke_intel_hid_tablet_at_event
);

fn smoke_intel_hid_vbtn_conversation() -> TestResult {
    ih_reset();
    let mut bus = ScriptedBus::default();
    bus.script_eval("VGBS", &[Some(0x00)]); // bit 6 clear: tablet mode
    let mut dev = bind_vbtn(&mut bus, "\\_SB.VBTN");
    // Bind order: VBDL load first, then the VGBS state read; the
    // initial tablet state publishes at bind.
    match (bus.log_index("call:VBDL"), bus.log_index("eval:VGBS")) {
        (Some(vb), Some(vg)) if vb < vg => {}
        _ => return TestResult::Fail("vbtn bind did not run VBDL before the VGBS read"),
    }
    if !dev.switches_live {
        return TestResult::Fail("vbtn switches not live despite VGBS evaluating");
    }
    if ih_drain().as_slice() != [ih_switch(sw::SW_TABLET_MODE, true)] {
        return TestResult::Fail("vbtn bind did not publish the VGBS tablet state");
    }
    // Buttons pulse; every notify is followed by a VBDL reload.
    dev.notify(&mut bus, 0xC4);
    if ih_drain() != ih_pulse(KeyCode::VolumeUp) {
        return TestResult::Fail("vbtn volume-up notify did not pulse");
    }
    if bus.log_count("call:VBDL") != 2 {
        return TestResult::Fail("VBDL not re-run after a vbtn notify");
    }
    // Dock + tablet switch pair.
    dev.notify(&mut bus, 0xCA);
    if ih_drain().as_slice() != [ih_switch(sw::SW_DOCK, true)] {
        return TestResult::Fail("0xCA did not publish dock-on");
    }
    if crate::intel_hid::docked() != Some(true) {
        return TestResult::Fail("cached dock state wrong after 0xCA");
    }
    dev.notify(&mut bus, 0xCB);
    if ih_drain().as_slice() != [ih_switch(sw::SW_DOCK, false)] {
        return TestResult::Fail("0xCB did not publish dock-off");
    }
    dev.notify(&mut bus, 0xCD);
    if ih_drain().as_slice() != [ih_switch(sw::SW_TABLET_MODE, false)] {
        return TestResult::Fail("vbtn 0xCD did not publish tablet-off");
    }
    dev.notify(&mut bus, 0xC1);
    if !ih_drain().is_empty() {
        return TestResult::Fail("unknown vbtn event published input");
    }

    // A vbtn whose VGBS does not evaluate keeps its switches
    // dark but its buttons live.
    ih_reset();
    let mut bus2 = ScriptedBus::default();
    let mut dev2 = bind_vbtn(&mut bus2, "\\_SB.VBTN");
    if dev2.switches_live {
        return TestResult::Fail("vbtn switches live without a VGBS method");
    }
    dev2.notify(&mut bus2, 0xCC);
    if !ih_drain().is_empty() || crate::intel_hid::tablet_mode().is_some() {
        return TestResult::Fail("switch-less vbtn published a tablet event");
    }
    dev2.notify(&mut bus2, 0xCE);
    if ih_drain() != ih_pulse(KeyCode::Power) {
        return TestResult::Fail("switch-less vbtn lost its power button");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/intel-hid-vbtn",
    smoke_intel_hid_vbtn_conversation
);

fn smoke_intel_hid_dmi_policy_tables() -> TestResult {
    // VGBS allow-list -> at-probe, regardless of chassis.
    if tablet_policy(&ih_dmi("HP", "HP Spectre x360 Convertible 15-df0xxx", 9))
        != TabletPolicy::AtProbe
    {
        return TestResult::Fail("allow-listed HP did not take at-probe");
    }
    if tablet_policy(&ih_dmi("Microsoft Corporation", "Surface Go", 32)) != TabletPolicy::AtProbe {
        return TestResult::Fail("allow-listed Surface Go did not take at-probe");
    }
    if tablet_policy(&ih_dmi("Dell Inc.", "Dell 16 Plus 2-in-1 DB06250", 9))
        != TabletPolicy::AtProbe
    {
        return TestResult::Fail("allow-listed Dell did not take at-probe");
    }
    // Convertible / detachable chassis -> at-event.
    if tablet_policy(&ih_dmi("Generic OEM", "Convertible X", 31)) != TabletPolicy::AtEvent {
        return TestResult::Fail("chassis 31 did not take at-event");
    }
    if tablet_policy(&ih_dmi("Generic OEM", "Detachable Y", 32)) != TabletPolicy::AtEvent {
        return TestResult::Fail("chassis 32 did not take at-event");
    }
    // Plain laptop chassis -> off.
    if tablet_policy(&ih_dmi("Generic OEM", "Laptop Z", 9)) != TabletPolicy::Off {
        return TestResult::Fail("chassis 9 did not take off");
    }
    // Button-array DMI table.
    if !button_array_dmi_matches(&ih_dmi("Microsoft Corporation", "Surface Go 4", 32)) {
        return TestResult::Fail("Surface Go 4 missing from the array table");
    }
    if !button_array_dmi_matches(&ih_dmi("HP", "HP ProBook x360 440 G1", 31)) {
        return TestResult::Fail("ProBook x360 missing from the array table");
    }
    if !button_array_dmi_matches(&ih_dmi("Wacom Co.,Ltd", "Wacom MobileStudio Pro 13", 32)) {
        return TestResult::Fail("MobileStudio Pro missing from the array table");
    }
    if !button_array_dmi_matches(&ih_dmi("LENOVO", "ThinkPad X1 Tablet Gen 2", 32)) {
        return TestResult::Fail("X1 Tablet Gen 2 missing from the array table");
    }
    if button_array_dmi_matches(&ih_dmi("Dell Inc.", "XPS 13 9300", 9)) {
        return TestResult::Fail("unlisted model matched the array table");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/intel-hid-dmi",
    smoke_intel_hid_dmi_policy_tables
);
// ── #1086: vendor WMI completion fixtures ────────────────────────
//
// Simulated-firmware conversations for the method-invocation paths
// the decode-only smokes never reached. Each fixture is a hand-
// encoded AML device whose WMxx method records its argument into a
// Name (read back through the namespace) and returns a canned
// reply, so the full driver → narf_aml::wmi::invoke_method → AML →
// fixture → reply-decode conversation runs exactly as on real
// firmware. The expected wire bytes are pinned against the vendor
// protocol sources (hp-wmi.c, dell-smbios.h, Lenovo's deployment
// guide), never against what the driver happens to send — the
// request buffers are asserted as literals.

/// PkgLength bytes for a package whose post-PkgLength content is
/// `rest` bytes (single-byte form below 64, two-byte above).
fn fx_pkglen(rest: usize) -> alloc::vec::Vec<u8> {
    let v1 = rest + 1;
    if v1 < 64 {
        alloc::vec![v1 as u8]
    } else {
        let v = rest + 2;
        alloc::vec![0x40 | (v as u8 & 0x0F), (v >> 4) as u8]
    }
}

/// A Buffer term (`BufferOp`, BytePrefix size, data).
fn fx_buffer_term(data: &[u8]) -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let mut v = Vec::new();
    v.push(0x11); // BufferOp
    v.extend_from_slice(&fx_pkglen(2 + data.len()));
    v.push(0x0A); // BytePrefix
    v.push(data.len() as u8);
    v.extend_from_slice(data);
    v
}

/// Name(seg, Buffer(data)).
fn fx_name_buffer(seg: &[u8; 4], data: &[u8]) -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let mut v = Vec::new();
    v.push(0x08); // NameOp
    v.extend_from_slice(seg);
    v.extend_from_slice(&fx_buffer_term(data));
    v
}

/// Name(seg, "str").
fn fx_name_string(seg: &[u8; 4], s: &str) -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let mut v = Vec::new();
    v.push(0x08); // NameOp
    v.extend_from_slice(seg);
    v.push(0x0D); // StringPrefix
    v.extend_from_slice(s.as_bytes());
    v.push(0x00);
    v
}

/// Method body: `Store(Arg2, \DEV.LAST); Return(\DEV.REPL)`.
fn fx_wmi_method_body(dev: &[u8; 4]) -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let mut body = Vec::new();
    body.push(0x70); // StoreOp
    body.push(0x6A); // Arg2
    body.extend_from_slice(&fx_ref2(dev, b"LAST"));
    body.push(0xA4); // ReturnOp
    body.extend_from_slice(&fx_ref2(dev, b"REPL"));
    body
}

/// A fixture WMI device: `LAST` (zeroed buffer of `last_len`),
/// `REPL` (the canned reply buffer), and `WMAA` (3-arg method)
/// recording Arg2 and returning REPL.
fn fx_wmi_device(dev: &[u8; 4], last_len: usize, repl: &[u8]) -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let mut inside = Vec::new();
    inside.extend_from_slice(&fx_name_buffer(b"LAST", &alloc::vec![0u8; last_len]));
    inside.extend_from_slice(&fx_name_buffer(b"REPL", repl));
    inside.extend_from_slice(&fx_method(b"WMAA", 3, &fx_wmi_method_body(dev)));
    fx_wrap(0x82, dev, &inside) // DeviceOp
}

/// Read a Buffer Name back out of the namespace.
fn fx_name_buf(path: &str) -> Option<alloc::vec::Vec<u8>> {
    match narf_aml::find_node(path).and_then(|n| n.value) {
        Some(narf_aml::NameValue::Buffer(b)) => Some(b.into_iter().collect()),
        _ => None,
    }
}

/// Read a String Name back out of the namespace.
fn fx_name_str(path: &str) -> Option<alloc::string::String> {
    match narf_aml::find_node(path).and_then(|n| n.value) {
        Some(narf_aml::NameValue::String(s)) => Some(s.to_string()),
        _ => None,
    }
}

// ── Mic-mute identity ─────────────────────────────────────────────

/// The mic-mute key keeps its own identity on every vendor path
/// (previously Dell/HP/ASUS/ThinkPad all reported speaker Mute).
fn smoke_micmute_key_identity() -> TestResult {
    use narf_input::KeyCode;

    if KeyCode::from_evdev(248) != KeyCode::MicMute {
        return TestResult::Fail("evdev 248 should decode as MicMute (KEY_MICMUTE)");
    }
    if KeyCode::MicMute == KeyCode::Mute {
        return TestResult::Fail("MicMute must be distinct from Mute");
    }
    // HP bezel 0x270 (hp-wmi.c keymap: KEY_MICMUTE).
    if crate::hp_wmi::hp_keycode(0x270) != Some(KeyCode::MicMute) {
        return TestResult::Fail("HP bezel 0x270 should be MicMute");
    }
    // ASUS 0x33 (asus-nb-wmi.c: KEY_F20, the mic-mute binding).
    if crate::asus_wmi::asus_keycode(0x33) != Some(KeyCode::MicMute) {
        return TestResult::Fail("ASUS 0x33 should be MicMute");
    }
    // ThinkPad HKEY 0x100B (thinkpad_acpi.c: KEY_MICMUTE).
    if crate::thinkpad_acpi::hkey_to_keycode(0x100B) != Some(KeyCode::MicMute) {
        return TestResult::Fail("ThinkPad HKEY 0x100B should be MicMute");
    }
    // Dell: the decoder yields the dedicated MicMute variant for
    // code 0x0150 (both the wmi_vendors and dell_laptop decoders),
    // and the handlers map that variant to KeyCode::MicMute.
    let payload: [u8; 6] = [2, 0, 0x10, 0x00, 0x50, 0x01];
    match crate::wmi_vendors::decode_dell_event(&payload) {
        Some(crate::wmi_vendors::DellEvent::MicMute) => {}
        _ => return TestResult::Fail("Dell 0x0150 should decode as DellEvent::MicMute"),
    }
    match crate::dell_laptop::decode_dell_wmi_event(&payload) {
        Some(crate::dell_laptop::DellWmiEvent::MicMute) => {}
        _ => return TestResult::Fail("Dell 0x0150 should decode as DellWmiEvent::MicMute"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/wmi1086", smoke_micmute_key_identity);

// ── HP BIOS query conversation ────────────────────────────────────

/// `bios_args` layout + `encode_outsize_for_pvsz` table, pinned
/// against hp-wmi.c (pure — no fixture namespace needed).
fn smoke_hp_bios_args_layout() -> TestResult {
    use crate::hp_wmi::{build_bios_args, encode_outsize_for_pvsz, HpWmiCommand, HpWmiVerb};

    // encode_outsize_for_pvsz: 0→1, 1..=4→2, 5..=128→3,
    // 129..=1024→4, 1025..=4096→5, >4096 invalid.
    let table = [
        (0usize, Some(1u32)),
        (4, Some(2)),
        (5, Some(3)),
        (128, Some(3)),
        (129, Some(4)),
        (1024, Some(4)),
        (1025, Some(5)),
        (4096, Some(5)),
        (4097, None),
    ];
    for (size, want) in table {
        if encode_outsize_for_pvsz(size) != want {
            return TestResult::Fail("encode_outsize_for_pvsz table mismatch");
        }
    }
    // bios_args for a WRITE of value 1 to the thermal-profile
    // commandtype: signature "SECU" 0x55434553, command=2,
    // commandtype=0x1C, datasize=4, data=1.
    let args = match build_bios_args(
        HpWmiVerb::Write,
        HpWmiCommand::ThermalProfile,
        &[1, 0, 0, 0],
    ) {
        Some(a) => a,
        None => return TestResult::Fail("build_bios_args rejected a 4-byte input"),
    };
    let want: [u8; 20] = [
        0x53, 0x45, 0x43, 0x55, // 0x55434553 LE
        0x02, 0x00, 0x00, 0x00, // command = WRITE
        0x1C, 0x00, 0x00, 0x00, // commandtype = THERMAL_PROFILE
        0x04, 0x00, 0x00, 0x00, // datasize
        0x01, 0x00, 0x00, 0x00, // data
    ];
    if args != want {
        return TestResult::Fail("bios_args byte layout mismatch");
    }
    if build_bios_args(HpWmiVerb::Read, HpWmiCommand::Wireless, &[0; 5]).is_some() {
        return TestResult::Fail("build_bios_args should reject >4-byte inputs");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/wmi1086", smoke_hp_bios_args_layout);

/// The canned rfkill2 state block the HP fixture firmware returns:
/// three devices (masking-defeating — a one-device table would let
/// an offset bug pass). Bytes [0..4] double as the thermal read
/// payload in the shared reply: 2 = Performance.
fn fx_rfkill2_payload() -> [u8; 128] {
    let mut p = [0u8; 128];
    p[0] = 0x02; // thermal payload word low byte (rest zero)
    p[4] = 0xAA; // unknown bytes — the decoder must skip these
    p[5] = 0xBB;
    p[6] = 0xCC;
    p[7] = 3; // device count
              // Device 0 @16: wifi, power 0x0F → powered, unblocked.
    p[16] = 0;
    p[17] = 1;
    p[18..20].copy_from_slice(&0x8086u16.to_le_bytes());
    p[20..22].copy_from_slice(&0x2723u16.to_le_bytes());
    p[22..24].copy_from_slice(&0x8086u16.to_le_bytes());
    p[24..26].copy_from_slice(&0x0084u16.to_le_bytes());
    p[26] = 0; // rfkill_id
    p[27] = 0x0F; // power
                  // Device 1 @32: bluetooth, power 0x0C → soft-blocked.
    p[32] = 1;
    p[33] = 1;
    p[34..36].copy_from_slice(&0x8087u16.to_le_bytes());
    p[36..38].copy_from_slice(&0x0029u16.to_le_bytes());
    p[42] = 1;
    p[43] = 0x0C;
    // Device 2 @48: wwan, power 0x05 → hard-blocked.
    p[48] = 2;
    p[49] = 2;
    p[50..52].copy_from_slice(&0x413Cu16.to_le_bytes());
    p[52..54].copy_from_slice(&0x81D7u16.to_le_bytes());
    p[58] = 2;
    p[59] = 0x05;
    p
}

/// HP profile set/get + rfkill2 refresh, end-to-end through the
/// fixture firmware at \HPF1.
fn smoke_hp_wmi_method_conversations() -> TestResult {
    use crate::hp_wmi::{decode_rfkill2_state, ThermalProfile};

    crate::wmi_vendors::__test_reset();
    crate::hp_wmi::__test_reset();
    crate::rfkill::__test_reset();
    crate::platform_profile::__test_reset();

    // Pure decode of the rfkill2 block (layout from hp-wmi.c).
    let payload = fx_rfkill2_payload();
    let devs = match decode_rfkill2_state(&payload) {
        Some(d) => d,
        None => return TestResult::Fail("rfkill2 decode returned None"),
    };
    if devs.len() != 3 {
        return TestResult::Fail("rfkill2 decode should yield 3 devices");
    }
    if devs[0].radio_type != 0 || devs[0].vendor_id != 0x8086 || devs[0].product_id != 0x2723 {
        return TestResult::Fail("rfkill2 device 0 fields wrong");
    }
    let wifi_power = devs[0].power_state();
    if wifi_power.sw_blocked || wifi_power.hw_blocked {
        return TestResult::Fail("rfkill2 wifi (0x0F) should be unblocked");
    }
    if !devs[1].power_state().sw_blocked || devs[1].power_state().hw_blocked {
        return TestResult::Fail("rfkill2 bluetooth (0x0C) should be soft-blocked only");
    }
    if !devs[2].power_state().hw_blocked {
        return TestResult::Fail("rfkill2 wwan (0x05) should be hard-blocked");
    }

    // Fixture firmware: \HPF1.WMAA records Arg2, returns
    // bios_return{0,0} + the rfkill2 block.
    let mut repl = alloc::vec![0u8; 8];
    repl.extend_from_slice(&payload);
    let blob = fx_wmi_device(b"HPF1", 20, &repl);
    if narf_aml::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("HP fixture device parse failed");
    }
    let bios_bytes = match crate::wmi_vendors::guid_str_to_bytes(crate::hp_wmi::HP_WMI_BIOS_GUID) {
        Some(b) => b,
        None => return TestResult::Fail("HP BIOS GUID parse failed"),
    };
    narf_aml::wmi::__test_install_guid(bios_bytes, "\\HPF1", *b"AA");

    // (1) Thermal SET: the request buffer the firmware received
    // must be the exact bios_args for WRITE/THERMAL_PROFILE/1.
    if !crate::hp_wmi::set_thermal_profile(ThermalProfile::CoolSense) {
        return TestResult::Fail("set_thermal_profile failed against fixture");
    }
    let want_set: [u8; 20] = [
        0x53, 0x45, 0x43, 0x55, 0x02, 0x00, 0x00, 0x00, 0x1C, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x00,
    ];
    match fx_name_buf("\\HPF1.LAST") {
        Some(b) if b == want_set => {}
        _ => return TestResult::Fail("firmware did not receive the pinned bios_args for SET"),
    }

    // (2) Thermal GET: a real firmware read — the reply payload
    // word is 2, so the profile must come back Performance and
    // refresh the cache (the old code had no GET at all).
    match crate::hp_wmi::get_thermal_profile() {
        Ok(ThermalProfile::Performance) => {}
        _ => return TestResult::Fail("get_thermal_profile should read Performance from fixture"),
    }
    if crate::hp_wmi::thermal_profile() != ThermalProfile::Performance {
        return TestResult::Fail("thermal cache not refreshed by GET");
    }

    // (3) rfkill2 refresh: request is READ/WIRELESS2 with
    // datasize 1; all three devices land in the rfkill core with
    // the right Linux state values (1 unblocked, 0 soft, 2 hard).
    // The first refresh registers them, which writes each state back
    // (`rfkill_register` of a persistent switch).
    for _ in 0..2 {
        match crate::hp_wmi::refresh_rfkill2() {
            Ok(3) => {}
            _ => return TestResult::Fail("refresh_rfkill2 should publish 3 devices"),
        }
    }
    let want_rfkill2: [u8; 20] = [
        0x53, 0x45, 0x43, 0x55, 0x01, 0x00, 0x00, 0x00, 0x1B, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    match fx_name_buf("\\HPF1.LAST") {
        Some(b) if b == want_rfkill2 => {}
        _ => return TestResult::Fail("firmware did not receive the pinned bios_args for RFKILL2"),
    }
    let mut seen = alloc::vec::Vec::new();
    for i in 0..crate::rfkill::radio_count() {
        if let (Some(name), Some(state)) =
            (crate::rfkill::radio_name(i), crate::rfkill::radio_state(i))
        {
            seen.push((name, state.state_value()));
        }
    }
    let expect = [("hp-wifi", 1u32), ("hp-bluetooth", 0u32), ("hp-wwan", 2u32)];
    for (name, want) in expect {
        match seen.iter().find(|(n, _)| n.as_str() == name) {
            Some((_, got)) if *got == want => {}
            _ => return TestResult::Fail("rfkill core state wrong after rfkill2 refresh"),
        }
    }
    if seen.iter().any(|(n, _)| n.as_str() == "hp-gps") {
        return TestResult::Fail("a radio that the firmware does not report was registered");
    }

    crate::wmi_vendors::__test_reset();
    crate::hp_wmi::__test_reset();
    crate::rfkill::__test_reset();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/wmi1086",
    smoke_hp_wmi_method_conversations
);

/// HP firmware error replies must surface as errors, not data:
/// a nonzero `bios_return.return_code`, and a truncated reply.
fn smoke_hp_wmi_error_replies() -> TestResult {
    crate::wmi_vendors::__test_reset();
    crate::hp_wmi::__test_reset();

    let bios_bytes = match crate::wmi_vendors::guid_str_to_bytes(crate::hp_wmi::HP_WMI_BIOS_GUID) {
        Some(b) => b,
        None => return TestResult::Fail("HP BIOS GUID parse failed"),
    };

    // return_code = 5 (HPWMI_RET_INVALID_PARAMETERS).
    let mut repl = alloc::vec![0u8; 12];
    repl[4..8].copy_from_slice(&5u32.to_le_bytes());
    let blob = fx_wmi_device(b"HPF2", 20, &repl);
    if narf_aml::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("HP error fixture parse failed");
    }
    narf_aml::wmi::__test_install_guid(bios_bytes, "\\HPF2", *b"AA");
    match crate::hp_wmi::get_thermal_profile() {
        Err(crate::hp_wmi::HpWmiError::Firmware(5)) => {}
        _ => return TestResult::Fail("nonzero return_code should surface as Firmware(5)"),
    }

    // Truncated reply (shorter than the bios_return header).
    narf_aml::wmi::__reset_for_test();
    let blob3 = fx_wmi_device(b"HPF3", 20, &[0u8; 4]);
    if narf_aml::__parse_body_for_test(&blob3, "\\").is_err() {
        return TestResult::Fail("HP truncated fixture parse failed");
    }
    narf_aml::wmi::__test_install_guid(bios_bytes, "\\HPF3", *b"AA");
    match crate::hp_wmi::get_thermal_profile() {
        Err(crate::hp_wmi::HpWmiError::BadReply) => {}
        _ => return TestResult::Fail("truncated reply should surface as BadReply"),
    }

    crate::wmi_vendors::__test_reset();
    crate::hp_wmi::__test_reset();
    TestResult::Pass
}
kernel_test_in!("drivers/platform/wmi1086", smoke_hp_wmi_error_replies);

// ── Dell SMBIOS-via-WMI ───────────────────────────────────────────

/// `Name(seg, Buffer(size) { init })`: a WordPrefix-sized buffer
/// (bigger than `fx_buffer_term`'s byte size), zero past `init`.
fn fx_name_sized_buffer(seg: &[u8; 4], size: u16, init: &[u8]) -> alloc::vec::Vec<u8> {
    let mut v = alloc::vec![0x08]; // NameOp
    v.extend_from_slice(seg);
    v.push(0x11); // BufferOp
    v.extend_from_slice(&fx_pkglen(3 + init.len()));
    v.push(0x0B); // WordPrefix
    v.extend_from_slice(&size.to_le_bytes());
    v.extend_from_slice(init);
    v
}

/// Dell WMI descriptor block (`struct descriptor`): "DELL", " WMI",
/// interface version 1, `size`, hotfix 1.
fn fx_dell_descriptor(size: u32) -> [u8; 20] {
    let mut d = [0u8; 20];
    d[0..4].copy_from_slice(b"DELL");
    d[4..8].copy_from_slice(b" WMI");
    d[8..12].copy_from_slice(&1u32.to_le_bytes());
    d[12..16].copy_from_slice(&size.to_le_bytes());
    d[16..20].copy_from_slice(&1u32.to_le_bytes());
    d
}

/// A fixture Dell WMI device carrying both GUIDs' methods: `WMAA`
/// (SMBIOS, object id AA) records Arg2 into `LAST` (a `last_len`
/// buffer) and returns `REPL` (`repl_len` bytes, `repl_init` first);
/// `WQBB` (descriptor, object id BB) returns `DESC`. Installs both
/// GUIDs on it.
fn fx_dell_smbios_device(
    dev: &[u8; 4],
    desc: &[u8],
    last_len: u16,
    repl_len: u16,
    repl_init: &[u8],
) -> Result<(), &'static str> {
    use alloc::vec::Vec;
    let mut inside = Vec::new();
    inside.extend_from_slice(&fx_name_sized_buffer(b"LAST", last_len, &[]));
    inside.extend_from_slice(&fx_name_sized_buffer(b"REPL", repl_len, repl_init));
    inside.extend_from_slice(&fx_name_buffer(b"DESC", desc));
    inside.extend_from_slice(&fx_method(b"WMAA", 3, &fx_wmi_method_body(dev)));
    let mut wq = alloc::vec![0xA4]; // Return(\DEV.DESC)
    wq.extend_from_slice(&fx_ref2(dev, b"DESC"));
    inside.extend_from_slice(&fx_method(b"WQBB", 1, &wq));
    let blob = fx_wrap(0x82, dev, &inside); // DeviceOp
    if narf_aml::__parse_body_for_test(&blob, "\\").is_err() {
        return Err("Dell fixture device parse failed");
    }
    let path = alloc::format!("\\{}", core::str::from_utf8(dev).unwrap_or("????"));
    for (guid, id) in [
        (crate::dell_laptop::DELL_WMI_SMBIOS_GUID, *b"AA"),
        (crate::dell_laptop::DELL_WMI_DESCRIPTOR_GUID, *b"BB"),
    ] {
        let bytes = crate::wmi_vendors::guid_str_to_bytes(guid).ok_or("Dell GUID parse failed")?;
        narf_aml::wmi::__test_install_guid(bytes, &path, id);
    }
    Ok(())
}

/// Dell application registration (class 17 / select 3) end-to-end:
/// the firmware at \DLF1 must receive the exact
/// calling-interface buffer Dell documents, at the descriptor's size
/// (`run_smbios_call`: `std` then a zeroed `ext`, no u64 header).
fn smoke_dell_wmi_registration() -> TestResult {
    use crate::dell_laptop::{smbios_wmi_probe, wmi_events_set_enabled};
    crate::wmi_vendors::__test_reset();
    crate::dell_laptop::__test_reset();

    // No SMBIOS GUID installed → transport unavailable.
    if smbios_wmi_probe().is_ok() {
        return TestResult::Fail("probe without GUIDs should fail");
    }
    match wmi_events_set_enabled(true) {
        Err(None) => {}
        _ => return TestResult::Fail("registration without GUID should be Err(None)"),
    }

    if let Err(e) = fx_dell_smbios_device(b"DLF1", &fx_dell_descriptor(4096), 4096, 4096, &[]) {
        return TestResult::Fail(e);
    }
    if smbios_wmi_probe() != Ok(4096) {
        return TestResult::Fail("probe should bind with the descriptor's 4096-byte size");
    }
    match wmi_events_set_enabled(true) {
        Ok(()) => {}
        _ => return TestResult::Fail("registration should succeed against fixture (out0=0)"),
    }
    // The exact 36 bytes: class 17, select 3, inputs
    // [0x10000, 0x51534554, 0, 1], zeroed output area — then zeros
    // to 4096.
    let mut want = alloc::vec![0u8; 4096];
    want[0] = 17;
    want[2] = 3;
    want[4..8].copy_from_slice(&0x10000u32.to_le_bytes());
    want[8..12].copy_from_slice(&0x51534554u32.to_le_bytes());
    want[16..20].copy_from_slice(&1u32.to_le_bytes());
    match fx_name_buf("\\DLF1.LAST") {
        Some(b) if b == want => {}
        _ => return TestResult::Fail("firmware did not receive the pinned 4096-byte buffer"),
    }

    crate::wmi_vendors::__test_reset();
    crate::dell_laptop::__test_reset();
    TestResult::Pass
}
kernel_test_in!("drivers/platform/wmi1086", smoke_dell_wmi_registration);

/// Dell registration failure: firmware answers with output[0] != 0.
fn smoke_dell_wmi_registration_error() -> TestResult {
    crate::wmi_vendors::__test_reset();
    crate::dell_laptop::__test_reset();

    let mut repl = [0u8; 24];
    repl[20..24].copy_from_slice(&5u32.to_le_bytes()); // output[0] = 5
    if let Err(e) = fx_dell_smbios_device(b"DLF2", &fx_dell_descriptor(4096), 4096, 4096, &repl) {
        return TestResult::Fail(e);
    }
    if crate::dell_laptop::smbios_wmi_probe().is_err() {
        return TestResult::Fail("probe should bind");
    }
    match crate::dell_laptop::wmi_events_set_enabled(true) {
        Err(Some(5)) => {}
        _ => return TestResult::Fail("registration should surface firmware output[0]=5"),
    }

    crate::wmi_vendors::__test_reset();
    crate::dell_laptop::__test_reset();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/wmi1086",
    smoke_dell_wmi_registration_error
);

/// The Dell transport refuses what Linux refuses: a descriptor with a
/// bad signature or a size under the calling buffer does not bind,
/// and a reply shorter than the input buffer is no answer
/// (`wmidev_invoke_method` `min_size`, -ENODATA).
fn smoke_dell_wmi_descriptor_and_short_reply() -> TestResult {
    use crate::dell_laptop::{b1_has_acpi_wmi, SmbiosWmiProbeError};
    use crate::dell_laptop::{parse_descriptor, smbios_wmi_probe, wmi_events_set_enabled};
    crate::wmi_vendors::__test_reset();
    crate::dell_laptop::__test_reset();

    let mut bad = fx_dell_descriptor(4096);
    bad[4..8].copy_from_slice(b"WMI ");
    if parse_descriptor(&bad).is_some()
        || parse_descriptor(&fx_dell_descriptor(4096)[..19]).is_some()
    {
        return TestResult::Fail("a bad object signature or a short block must not parse");
    }
    // parse_b1_table: handle 0xB100, length >= 12, flags0 bit 1.
    let mut b1 = [0u8; 12];
    b1[4] = 0x02;
    if !b1_has_acpi_wmi(0xB100, &b1)
        || b1_has_acpi_wmi(0xB101, &b1)
        || b1_has_acpi_wmi(0xB100, &b1[..11])
        || b1_has_acpi_wmi(0xB100, &[0u8; 12])
    {
        return TestResult::Fail("B1 table gate does not match parse_b1_table");
    }

    if let Err(e) = fx_dell_smbios_device(b"DLF3", &bad, 4096, 4096, &[]) {
        return TestResult::Fail(e);
    }
    if smbios_wmi_probe() != Err(SmbiosWmiProbeError::BadDescriptor) {
        return TestResult::Fail("a bad descriptor signature must fail the probe");
    }
    crate::wmi_vendors::__test_reset();

    if let Err(e) = fx_dell_smbios_device(b"DLF4", &fx_dell_descriptor(32), 4096, 4096, &[]) {
        return TestResult::Fail(e);
    }
    if smbios_wmi_probe() != Err(SmbiosWmiProbeError::BadSize(32)) {
        return TestResult::Fail("a size under 36 bytes must fail the probe");
    }
    crate::wmi_vendors::__test_reset();

    // A 36-byte reply to a 4096-byte call.
    if let Err(e) = fx_dell_smbios_device(b"DLF5", &fx_dell_descriptor(4096), 4096, 36, &[]) {
        return TestResult::Fail(e);
    }
    if smbios_wmi_probe().is_err() {
        return TestResult::Fail("probe should bind");
    }
    if wmi_events_set_enabled(true) != Err(None) {
        return TestResult::Fail("a reply shorter than the input buffer must be no answer");
    }

    crate::wmi_vendors::__test_reset();
    crate::dell_laptop::__test_reset();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/wmi1086",
    smoke_dell_wmi_descriptor_and_short_reply
);

// ── IdeaPad VPC profile conversation ──────────────────────────────

/// MethodOp with a pre-encoded NameString (for multi-segment
/// names like VMCCMD = `VMCC` + `MD__`).
fn fx_method2(name: &[u8], flags: u8, body: &[u8]) -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let value = 1 + name.len() + 1 + body.len(); // PkgLength counts itself
    let mut v = Vec::new();
    v.push(0x14); // MethodOp
    v.push(value as u8);
    v.extend_from_slice(name);
    v.push(flags);
    v.extend_from_slice(body);
    v
}

/// Multi-segment NameString for `VMCCMD` / `VMCSET`:
/// MultiNamePrefix, count=2, two padded NameSegs.
fn fx_multiname(a: &[u8; 4], b: &[u8; 4]) -> alloc::vec::Vec<u8> {
    let mut v = alloc::vec![0x2F, 0x02];
    v.extend_from_slice(a);
    v.extend_from_slice(b);
    v
}

/// IdeaPad VPC2004 fixture at \VPC9: `_HID = "VPC2004"`, a PERF
/// register Name, `VMCCMD(1) → PERF`, `VMCSET(2) { PERF = Arg1 }`.
/// The methods ignore the register index (only PERF is modelled —
/// the profile register, VPC 0x3B, is the conversation under test).
fn fx_vpc9() -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let mut inside = Vec::new();
    inside.extend_from_slice(&fx_name_string(b"_HID", "VPC2004"));
    inside.extend_from_slice(&fx_name_byte(b"PERF", 1)); // Balanced
                                                         // Method(VMCCMD, 1) { Return(\VPC9.PERF) }
    let mut rd = Vec::new();
    rd.push(0xA4);
    rd.extend_from_slice(&fx_ref2(b"VPC9", b"PERF"));
    inside.extend_from_slice(&fx_method2(&fx_multiname(b"VMCC", b"MD__"), 1, &rd));
    // Method(VMCSET, 2) { Store(Arg1, \VPC9.PERF) }
    let mut wr = Vec::new();
    wr.push(0x70); // StoreOp
    wr.push(0x69); // Arg1
    wr.extend_from_slice(&fx_ref2(b"VPC9", b"PERF"));
    inside.extend_from_slice(&fx_method2(&fx_multiname(b"VMCS", b"ET__"), 2, &wr));
    fx_wrap(0x82, b"VPC9", &inside)
}

/// IdeaPad platform-profile get/set through the VPC fixture: the
/// GET is a real firmware read (the old code never read PERF back),
/// and the profile surface rides the same conversation.
fn smoke_ideapad_vpc_profile_conversation() -> TestResult {
    use crate::ideapad_laptop::PerfMode;
    use crate::platform_profile::PlatformProfile as P;

    crate::ideapad_laptop::__test_reset();
    crate::platform_profile::__test_reset();

    let blob = fx_vpc9();
    if narf_aml::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("VPC fixture parse failed");
    }
    crate::ideapad_laptop::init();

    // Firmware read: PERF starts at 1 (Balanced).
    match crate::ideapad_laptop::read_perf_mode() {
        Some(PerfMode::Balanced) => {}
        _ => return TestResult::Fail("read_perf_mode should read Balanced from the fixture"),
    }
    // The profile surface reads through the same firmware path.
    match crate::platform_profile::current() {
        Some(P::Balanced) => {}
        _ => return TestResult::Fail("platform_profile::current should be Balanced"),
    }
    // Set Performance through the surface → PERF register is 2.
    if !crate::platform_profile::set(P::Performance) {
        return TestResult::Fail("platform_profile::set(Performance) failed");
    }
    if fx_name_int("\\VPC9.PERF") != Some(2) {
        return TestResult::Fail("VMCSET did not land Performance (2) in the fixture register");
    }
    match crate::ideapad_laptop::read_perf_mode() {
        Some(PerfMode::Performance) => {}
        _ => return TestResult::Fail("read_perf_mode should read Performance back"),
    }
    // A profile outside the backend's choices is refused before
    // any firmware call.
    if crate::platform_profile::set(P::LowPower) {
        return TestResult::Fail("set(LowPower) should be refused (not in choices)");
    }
    if fx_name_int("\\VPC9.PERF") != Some(2) {
        return TestResult::Fail("refused set should not touch the fixture register");
    }

    crate::ideapad_laptop::__test_reset();
    crate::platform_profile::__test_reset();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/wmi1086",
    smoke_ideapad_vpc_profile_conversation
);

// ── Think-LMI protocol ────────────────────────────────────────────

/// Fixture think-lmi method device: `LAST` string Name + `WMAA`
/// recording Arg2 and returning the canned status string.
fn fx_lmi_device(dev: &[u8; 4], status: &str) -> alloc::vec::Vec<u8> {
    use alloc::vec::Vec;
    let mut inside = Vec::new();
    inside.extend_from_slice(&fx_name_string(b"LAST", ""));
    let mut body = Vec::new();
    body.push(0x70); // StoreOp
    body.push(0x6A); // Arg2
    body.extend_from_slice(&fx_ref2(dev, b"LAST"));
    body.push(0xA4); // ReturnOp
    body.push(0x0D); // StringPrefix
    body.extend_from_slice(status.as_bytes());
    body.push(0x00);
    inside.extend_from_slice(&fx_method(b"WMAA", 3, &body));
    fx_wrap(0x82, dev, &inside)
}

/// Think-LMI string composition + the set conversation, pinned
/// against Lenovo's deployment guide forms.
fn smoke_think_lmi_set_conversation() -> TestResult {
    use crate::think_lmi::{compose_opcode_password_arg, compose_password_arg, TlmiAuth};

    crate::wmi_vendors::__test_reset();

    // Pure composition pins (Lenovo deployment guide).
    if crate::think_lmi::compose_set_arg("WakeOnLAN", "Disable", None) != "WakeOnLAN,Disable;" {
        return TestResult::Fail("no-password set string wrong");
    }
    let auth = TlmiAuth::new("pswd");
    if crate::think_lmi::compose_set_arg("WakeOnLAN", "Disable", Some(&auth))
        != "WakeOnLAN,Disable,pswd,ascii,us;"
    {
        return TestResult::Fail("legacy-password set string wrong");
    }
    if compose_opcode_password_arg("pw!") != "WmiOpcodePasswordAdmin:pw!;" {
        return TestResult::Fail("opcode password string wrong");
    }
    if compose_password_arg("pop", "oldpop", "newpop", &auth) != "pop,oldpop,newpop,ascii,us;" {
        return TestResult::Fail("set-password string wrong");
    }
    // Return-string mapping (think-lmi.c tlmi_errs).
    if crate::think_lmi::map_return_status("Success") != Ok(()) {
        return TestResult::Fail("Success should map to Ok");
    }
    if crate::think_lmi::map_return_status("Access Denied")
        != Err(crate::think_lmi::TlmiError::AccessDenied)
    {
        return TestResult::Fail("Access Denied mapping wrong");
    }

    // The conversation: install the SET class at \LMI1, stage a
    // change, and read back exactly what the firmware received.
    let blob = fx_lmi_device(b"LMI1", "Success");
    if narf_aml::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("think-lmi fixture parse failed");
    }
    let set_bytes = match crate::wmi_vendors::guid_str_to_bytes(
        crate::think_lmi::LENOVO_SET_BIOS_SETTINGS_GUID,
    ) {
        Some(b) => b,
        None => return TestResult::Fail("SET GUID parse failed"),
    };
    narf_aml::wmi::__test_install_guid(set_bytes, "\\LMI1", *b"AA");
    let class = match narf_aml::wmi::list_guids()
        .into_iter()
        .find(|g| g.device_path == "\\LMI1")
    {
        Some(c) => c,
        None => return TestResult::Fail("installed SET class not found"),
    };
    match crate::think_lmi::__test_set_with_class(&class, "WakeOnLAN", "Disable", None) {
        Ok(()) => {}
        _ => return TestResult::Fail("set against fixture should succeed"),
    }
    match fx_name_str("\\LMI1.LAST") {
        Some(s) if s == "WakeOnLAN,Disable;" => {}
        _ => return TestResult::Fail("firmware did not receive the pinned set string"),
    }
    match crate::think_lmi::__test_set_with_class(&class, "WakeOnLAN", "Enable", Some(&auth)) {
        Ok(()) => {}
        _ => return TestResult::Fail("authenticated set against fixture should succeed"),
    }
    match fx_name_str("\\LMI1.LAST") {
        Some(s) if s == "WakeOnLAN,Enable,pswd,ascii,us;" => {}
        _ => return TestResult::Fail("firmware did not receive the pinned authenticated string"),
    }

    // Error surface: firmware answers "Access Denied".
    let blob2 = fx_lmi_device(b"LMI2", "Access Denied");
    if narf_aml::__parse_body_for_test(&blob2, "\\").is_err() {
        return TestResult::Fail("think-lmi error fixture parse failed");
    }
    narf_aml::wmi::__test_install_guid(set_bytes, "\\LMI2", *b"AA");
    let class2 = match narf_aml::wmi::list_guids()
        .into_iter()
        .find(|g| g.device_path == "\\LMI2")
    {
        Some(c) => c,
        None => return TestResult::Fail("installed error class not found"),
    };
    match crate::think_lmi::__test_set_with_class(&class2, "WakeOnLAN", "Disable", None) {
        Err(crate::think_lmi::TlmiError::AccessDenied) => {}
        _ => return TestResult::Fail("Access Denied reply should map to TlmiError::AccessDenied"),
    }

    crate::wmi_vendors::__test_reset();
    TestResult::Pass
}
kernel_test_in!("drivers/platform/wmi1086", smoke_think_lmi_set_conversation);

/// Think-LMI enumeration over two `Lenovo_BiosSetting` instances
/// (multi-instance — a single-instance fixture would let an
/// instance-indexing bug pass).
fn smoke_think_lmi_enumeration() -> TestResult {
    use alloc::vec::Vec;

    crate::wmi_vendors::__test_reset();

    // Pure parse pins first.
    match crate::think_lmi::parse_setting("WakeOnLAN,Enable,Disable") {
        Some(s)
            if s.name == "WakeOnLAN"
                && s.current_value == "Enable"
                && s.possible_values.len() == 1 => {}
        _ => return TestResult::Fail("parse_setting wrong for WakeOnLAN record"),
    }
    if crate::think_lmi::parse_setting("").is_some() {
        return TestResult::Fail("parse_setting should reject an empty record");
    }

    // \LMI3 with WQAA(1): instance 0 → S0, instance 1 → S1.
    let mut inside = Vec::new();
    inside.extend_from_slice(&fx_name_buffer(b"S0__", b"WakeOnLAN,Enable,Disable"));
    inside.extend_from_slice(&fx_name_buffer(b"S1__", b"Camera,Enable,Disable"));
    let mut body = Vec::new();
    // If (LEqual(Arg0, 1)) { Return(\LMI3.S1__) }
    let mut if_stmt = alloc::vec![
        0xA0, // IfOp
        16,   // PkgLength: itself + predicate(4) + return(11)
        0x93, // LEqualOp
        0x68, // Arg0
        0x0A, // BytePrefix
        0x01, 0xA4, // ReturnOp
    ];
    if_stmt.extend_from_slice(&fx_ref2(b"LMI3", b"S1__"));
    body.extend_from_slice(&if_stmt);
    body.push(0xA4); // ReturnOp
    body.extend_from_slice(&fx_ref2(b"LMI3", b"S0__"));
    inside.extend_from_slice(&fx_method(b"WQAA", 1, &body));
    let blob = fx_wrap(0x82, b"LMI3", &inside);
    if narf_aml::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("think-lmi enumeration fixture parse failed");
    }
    let setting_bytes =
        match crate::wmi_vendors::guid_str_to_bytes(crate::think_lmi::LENOVO_BIOS_SETTING_GUID) {
            Some(b) => b,
            None => return TestResult::Fail("BIOS_SETTING GUID parse failed"),
        };
    narf_aml::wmi::__test_install_guid_multi(setting_bytes, "\\LMI3", *b"AA", 2);

    let settings = match crate::think_lmi::enumerate_settings() {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("enumerate_settings failed against fixture"),
    };
    if settings.len() != 2 {
        return TestResult::Fail("enumerate_settings should yield both instances");
    }
    if settings[0].name != "WakeOnLAN" || settings[0].current_value != "Enable" {
        return TestResult::Fail("instance 0 setting wrong");
    }
    if settings[1].name != "Camera" || settings[1].current_value != "Enable" {
        return TestResult::Fail("instance 1 setting wrong (instance indexing?)");
    }
    if settings[0].possible_values != alloc::vec![alloc::string::String::from("Disable")] {
        return TestResult::Fail("possible_values parse wrong");
    }

    crate::wmi_vendors::__test_reset();
    TestResult::Pass
}
kernel_test_in!("drivers/platform/wmi1086", smoke_think_lmi_enumeration);

// ── Userspace surfaces (sysfs) ────────────────────────────────────

static FX_RFKILL_BLOCKED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

fn fx_rfkill_set_block(blocked: bool) -> bool {
    FX_RFKILL_BLOCKED.store(blocked, core::sync::atomic::Ordering::Release);
    true
}

/// rfkill sysfs: /sys/class/rfkill/rfkill0/{name,type,state,soft,hard}
/// read + store round-trips, and the airplane toggle.
fn smoke_rfkill_sysfs_surface() -> TestResult {
    use core::sync::atomic::Ordering;

    crate::rfkill::__test_reset();
    narf_filesystem::sysfs::__reset_for_test();
    FX_RFKILL_BLOCKED.store(false, Ordering::Release);

    let idx = crate::rfkill::register_radio(
        "fx-wlan",
        crate::rfkill::RadioType::Wlan,
        Some(fx_rfkill_set_block),
    );
    crate::rfkill::publish_sysfs();

    let root = narf_filesystem::sysfs::sysfs_root();
    let kobj = root
        .get_child("class")
        .and_then(|c| c.get_child("rfkill"))
        .and_then(|c| c.get_child("rfkill0"));
    let kobj = match kobj {
        Some(k) => k,
        None => return TestResult::Fail("rfkill0 kobject missing"),
    };
    let show = |attr: &str| kobj.attr_show(attr).unwrap_or_default();
    if show("name").trim() != "fx-wlan" {
        return TestResult::Fail("rfkill name attr wrong");
    }
    if show("type").trim() != "wlan" {
        return TestResult::Fail("rfkill type attr wrong");
    }
    if show("state").trim() != "1" || show("soft").trim() != "0" || show("hard").trim() != "0" {
        return TestResult::Fail("rfkill initial state should be unblocked (1/0/0)");
    }
    // Store soft=1 → the vendor switch runs and state flips to 0.
    match kobj.attr_store("soft", b"1") {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("rfkill soft store(1) failed"),
    }
    if !FX_RFKILL_BLOCKED.load(Ordering::Acquire) {
        return TestResult::Fail("rfkill soft store did not drive the vendor switch");
    }
    if show("state").trim() != "0" {
        return TestResult::Fail("rfkill state should be 0 (soft-blocked) after store");
    }
    // The airplane toggle: all radios blocked → toggle unblocks.
    crate::rfkill::toggle_all();
    if FX_RFKILL_BLOCKED.load(Ordering::Acquire) {
        return TestResult::Fail("toggle_all should have unblocked the radio");
    }
    match crate::rfkill::radio_state(idx) {
        Some(s) if s.state_value() == 1 => {}
        _ => return TestResult::Fail("radio state should be unblocked after toggle"),
    }
    // `state` takes the state itself, 0 or 1.
    if !matches!(kobj.attr_store("state", b"0\n"), Some(Ok(())))
        || show("soft") != "1\n"
        || !matches!(kobj.attr_store("state", b"1\n"), Some(Ok(())))
        || show("soft") != "0\n"
        || !matches!(kobj.attr_store("state", b"2\n"), Some(Err(_)))
    {
        return TestResult::Fail("rfkill state store");
    }
    // Malformed store is refused.
    match kobj.attr_store("soft", b"bogus") {
        Some(Err(_)) => {}
        _ => return TestResult::Fail("rfkill soft store should reject non-0/1 input"),
    }

    crate::rfkill::__test_reset();
    narf_filesystem::sysfs::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/platform/wmi1086", smoke_rfkill_sysfs_surface);

/// `rfkill_dev_attrs` and `rfkill_dev_uevent`: the reasons of a hard block, a
/// radio whose firmware keeps the soft block, and a uevent with the radio's
/// variables when it comes, changes and goes.
fn smoke_rfkill_persistent_reasons_and_uevents() -> TestResult {
    use crate::rfkill::{self, RadioState, RadioType};
    use narf_filesystem::uevent::{UeventAction, UeventReader};

    rfkill::__test_reset();
    narf_filesystem::sysfs::__reset_for_test();
    FX_RFKILL_BLOCKED.store(false, core::sync::atomic::Ordering::Release);
    rfkill::publish_sysfs();
    let result = (|| {
        let class = narf_filesystem::sysfs::class_register("rfkill");
        let show = |radio: &str, attr: &str| {
            let dir = class.get_child(radio)?;
            dir.attr_show(attr)
        };
        let mut reader = UeventReader::new();
        // What the events of one radio since the last look say of it.
        let mut events = |radio: &str| {
            let path = alloc::format!("/class/rfkill/{radio}");
            reader
                .drain(64)
                .into_iter()
                .filter(|e| e.devpath.as_str() == path && e.subsystem.as_str() == "rfkill")
                .map(|e| {
                    let vars: Vec<_> = e
                        .extras
                        .iter()
                        .filter(|(k, _)| k.as_str().starts_with("RFKILL_"))
                        .map(|(k, v)| alloc::format!("{}={}", k.as_str(), v.as_str()))
                        .collect();
                    (e.action, vars.join(" "))
                })
                .collect::<Vec<_>>()
        };
        let vars = |name: &str, kind: &str, state: u32, reasons: &str| {
            alloc::format!(
                "RFKILL_NAME={name} RFKILL_TYPE={kind} RFKILL_STATE={state} \
                 RFKILL_HW_BLOCK_REASON={reasons}"
            )
        };

        let plain = rfkill::register_radio("fx-wlan", RadioType::Wlan, Some(fx_rfkill_set_block));
        if (plain, show("rfkill0", "index").as_deref()) != (0, Some("0\n"))
            || show("rfkill0", "persistent").as_deref() != Some("0\n")
            || show("rfkill0", "hard_block_reasons").as_deref() != Some("0x0\n")
        {
            return Err("the attributes of a new radio");
        }
        if events("rfkill0") != [(UeventAction::Add, vars("fx-wlan", "wlan", 1, "0x0"))] {
            return Err("no add event with the radio's variables");
        }

        // A soft block is reported before the switch returns.
        let _ = rfkill::set_soft_block(plain, true);
        let _ = rfkill::set_soft_block(plain, true);
        if events("rfkill0") != [(UeventAction::Change, vars("fx-wlan", "wlan", 0, "0x0"))] {
            return Err("a soft block, and not its repetition, is one change event");
        }
        let _ = rfkill::set_soft_block(plain, false);
        let _ = events("rfkill0");

        // Two reasons for a hard block. A driver reports them from anywhere,
        // so a task sends the event.
        rfkill::set_hard_block(plain, true);
        rfkill::set_hard_block_reason(plain, true, rfkill::HARD_BLOCK_NOT_OWNER);
        if show("rfkill0", "hard_block_reasons").as_deref() != Some("0x3\n") {
            return Err("the reasons of a hard block");
        }
        rfkill::set_hard_block(plain, false);
        if show("rfkill0", "hard_block_reasons").as_deref() != Some("0x2\n")
            || show("rfkill0", "hard").as_deref() != Some("1\n")
        {
            return Err("a hard block ended with a reason left");
        }
        let want = (UeventAction::Change, vars("fx-wlan", "wlan", 2, "0x2"));
        let end = narf_time::Deadline::after_ms(2_000);
        let mut seen = Vec::new();
        while !seen.contains(&want) && !end.expired() {
            let _ = narf_scheduler::poll_one_round();
            seen.extend(events("rfkill0"));
        }
        if seen.last() != Some(&want) {
            return Err("a hard block, or its reasons, did not reach the change event");
        }
        rfkill::set_hard_block_reason(plain, false, rfkill::HARD_BLOCK_NOT_OWNER);
        if show("rfkill0", "hard").as_deref() != Some("0\n") {
            return Err("a hard block outlived its last reason");
        }

        // The type follows a radio whose block the firmware kept.
        let kept = rfkill::register_persistent_radio(
            "fx-kept",
            RadioType::Wlan,
            None,
            RadioState {
                soft_blocked: true,
                hard_blocked: true,
            },
        );
        if kept != 1
            || show("rfkill1", "persistent").as_deref() != Some("1\n")
            || show("rfkill1", "state").as_deref() != Some("2\n")
            || show("rfkill1", "hard_block_reasons").as_deref() != Some("0x1\n")
            || show("rfkill0", "soft").as_deref() != Some("1\n")
            || !FX_RFKILL_BLOCKED.load(core::sync::atomic::Ordering::Acquire)
        {
            return Err("a radio that is persistent");
        }

        let _ = events("rfkill1");
        rfkill::unregister_radio(kept);
        if class.get_child("rfkill1").is_some()
            || events("rfkill1") != [(UeventAction::Remove, vars("fx-kept", "wlan", 2, "0x1"))]
        {
            return Err("a radio that went stayed in sysfs, or went without an event");
        }
        Ok(())
    })();
    rfkill::__test_reset();
    narf_filesystem::sysfs::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/platform/rfkill",
    smoke_rfkill_persistent_reasons_and_uevents
);

static FX_INDEXED_SWITCH: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<(usize, bool)>> =
    narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new());
fn fx_indexed_switch(idx: usize, blocked: bool) -> bool {
    FX_INDEXED_SWITCH.lock().push((idx, blocked));
    true
}

/// Poll a file future once.
fn poll_once<T>(
    mut future: narf_filesystem::FsFuture<'_, T>,
) -> core::task::Poll<Result<T, narf_filesystem::FsError>> {
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    future.as_mut().poll(&mut cx)
}

/// `/dev/rfkill` as `net/rfkill/core.c` serves it: ADD per radio on open,
/// CHANGE/DEL as states move, writes per index and per type, a hard block
/// reported but never cleared from userspace, V1-sized reads, EINVAL for
/// malformed writes, and an empty queue that does not complete a read.
fn smoke_dev_rfkill_events_and_control() -> TestResult {
    use crate::rfkill::{self, RadioType};
    use crate::rfkill_dev::{encode, OP_ADD, OP_CHANGE, OP_CHANGE_ALL, OP_DEL, TYPE_ALL};
    use core::task::Poll;
    use narf_filesystem::{FileOps, FsError, POLL_IN, POLL_OUT};

    rfkill::__test_reset();
    FX_INDEXED_SWITCH.lock().clear();
    let wlan = rfkill::register_radio_indexed("fx-phy0", RadioType::Wlan, fx_indexed_switch);
    let bt = rfkill::register_radio("fx-bt", RadioType::Bluetooth, None);
    let reader = rfkill::open_reader();
    let next = |reader: &crate::rfkill_dev::RfkillFile| {
        let mut buf = [0u8; 16];
        match poll_once(reader.read(0, &mut buf)) {
            Poll::Ready(Ok(n)) => Some(buf[..n].to_vec()),
            _ => None,
        }
    };
    let write = |reader: &crate::rfkill_dev::RfkillFile, event: &[u8]| match poll_once(
        reader.write(0, event),
    ) {
        Poll::Ready(result) => result,
        Poll::Pending => Err(FsError::Busy),
    };
    // Readable, and not writable meanwhile (`rfkill_fop_poll`).
    if reader.poll_readiness() != POLL_IN {
        return TestResult::Fail("poll with an event waiting");
    }
    // Until a program sets RFKILL_IOCTL_MAX_SIZE it gets the first version
    // of the event, 8 bytes, whatever it asks for.
    if next(&reader) != Some(encode(wlan as u32, 1, OP_ADD, false, false)[..8].to_vec()) {
        return TestResult::Fail("the first read, or its size");
    }
    if reader.set_max_size(7).is_ok()
        || reader.set_max_size(256).is_ok()
        || reader.set_max_size(9).is_err()
    {
        return TestResult::Fail("RFKILL_IOCTL_MAX_SIZE limits");
    }
    if next(&reader) != Some(encode(bt as u32, 2, OP_ADD, false, false).to_vec())
        || next(&reader).is_some()
        || reader.poll_readiness() != POLL_OUT
    {
        return TestResult::Fail("open did not queue exactly one ADD per radio");
    }
    // CHANGE on the wlan radio drives its indexed switch and is reported.
    if write(&reader, &encode(wlan as u32, 1, OP_CHANGE, true, false)) != Ok(9)
        || *FX_INDEXED_SWITCH.lock() != [(wlan, true)]
        || reader.poll_readiness() & POLL_IN == 0
        || next(&reader) != Some(encode(wlan as u32, 1, OP_CHANGE, true, false).to_vec())
    {
        return TestResult::Fail("RFKILL_OP_CHANGE");
    }
    // A type mismatch changes nothing; CHANGE_ALL with TYPE_ALL unblocks
    // the wlan radio and reports only what changed.
    let _ = write(&reader, &encode(wlan as u32, 2, OP_CHANGE, false, false));
    if next(&reader).is_some() {
        return TestResult::Fail("CHANGE applied across radio types");
    }
    if write(&reader, &encode(0, TYPE_ALL, OP_CHANGE_ALL, false, false)) != Ok(9)
        || next(&reader) != Some(encode(wlan as u32, 1, OP_CHANGE, false, false).to_vec())
        || next(&reader).is_some()
    {
        return TestResult::Fail("RFKILL_OP_CHANGE_ALL");
    }
    // A hard block from the platform is reported (with its reason) and a
    // userspace write cannot clear it.
    rfkill::set_hard_block(bt, true);
    let _ = write(&reader, &encode(bt as u32, 2, OP_CHANGE, false, false));
    if next(&reader) != Some(encode(bt as u32, 2, OP_CHANGE, false, true).to_vec())
        || !rfkill::radio_state(bt).is_some_and(|s| s.hard_blocked)
    {
        return TestResult::Fail("hard block not reported or cleared by userspace");
    }
    // Malformed writes.
    if write(&reader, &encode(wlan as u32, 1, OP_ADD, true, false)) != Err(FsError::InvalidData)
        || write(&reader, &[0; 6]) != Err(FsError::InvalidData)
        || write(&reader, &encode(wlan as u32, 9, OP_CHANGE, true, false))
            != Err(FsError::InvalidData)
    {
        return TestResult::Fail("malformed write accepted");
    }
    // An 8-byte (RFKILL_EVENT_SIZE_V1) read gets the V1 event.
    rfkill::unregister_radio(wlan);
    let mut v1 = [0u8; 8];
    match poll_once(reader.read(0, &mut v1)) {
        Poll::Ready(Ok(8)) if v1[..] == encode(wlan as u32, 1, OP_DEL, false, false)[..8] => {}
        _ => return TestResult::Fail("DEL event, or the V1-sized read"),
    }
    // A later open sees only the live radio; the index is not reused.
    let late = rfkill::open_reader();
    let _ = late.set_max_size(9);
    let again = rfkill::register_radio_indexed("fx-phy1", RadioType::Wlan, fx_indexed_switch);
    if next(&late) != Some(encode(bt as u32, 2, OP_ADD, false, true).to_vec())
        || again == wlan
        || next(&late) != Some(encode(again as u32, 1, OP_ADD, false, false).to_vec())
    {
        return TestResult::Fail("reader opened after DEL, or index reuse");
    }
    // A radio that comes while its type is blocked as a whole is blocked
    // before a reader that opens now is told of it; another type is not.
    let _ = write(&late, &encode(0, 1, OP_CHANGE_ALL, true, false));
    let blocked = rfkill::register_radio("fx-phy2", RadioType::Wlan, None);
    let gps = rfkill::register_radio("fx-gps", RadioType::Gps, None);
    drop(rfkill::open_reader());
    if !rfkill::radio_state(blocked).is_some_and(|s| s.soft_blocked)
        || rfkill::radio_state(gps).is_some_and(|s| s.soft_blocked)
    {
        return TestResult::Fail("a new radio does not follow the state of its type");
    }
    // A reader that does not read keeps the oldest events: beyond
    // MAX_RFKILL_EVENT the new ones are dropped.
    let slow = rfkill::open_reader();
    let _ = slow.set_max_size(9);
    let listed = 4;
    for round in 0..1100u32 {
        rfkill::set_hard_block(gps, round % 2 == 0);
    }
    let mut events = Vec::new();
    while let Some(event) = next(&slow) {
        events.push(event);
    }
    if events.len() != 1001
        || events[listed - 1] != encode(gps as u32, 6, OP_ADD, false, false)
        || events[listed] != encode(gps as u32, 6, OP_CHANGE, false, true)
    {
        return TestResult::Fail("a full event queue");
    }
    rfkill::__test_reset();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/rfkill",
    smoke_dev_rfkill_events_and_control
);

/// Radios come from drivers of several domains, and a write to
/// `/dev/rfkill` runs in a domain of its own. The registry, a reader and
/// its queue have to be shared memory whoever made or grew them.
fn smoke_rfkill_memory_is_shared_across_domains() -> TestResult {
    use crate::rfkill::{self, RadioType};
    use narf_lib::id::DomainId;
    use narf_scheduler::domain_scope::NestedDomainScope;

    rfkill::__test_reset();
    let (reader, radios) = {
        let _scope = NestedDomainScope::enter(DomainId::DRIVER_0);
        let first = rfkill::register_radio("fx-domain-0", RadioType::Wlan, None);
        let reader = rfkill::open_reader();
        // Grow the queue far past what the open made room for.
        for round in 0..64 {
            rfkill::set_hard_block(first, round % 2 == 0);
        }
        (reader, first)
    };
    {
        let _scope = NestedDomainScope::enter(DomainId::DRIVER_3);
        for _ in 0..8 {
            let idx = rfkill::register_radio("fx-domain-3", RadioType::Bluetooth, None);
            let _ = rfkill::set_soft_block(idx, true);
            rfkill::unregister_radio(idx);
        }
    }
    let shared = reader.__is_shared() && rfkill::__is_shared();
    let named = rfkill::radio_name(radios);
    drop(reader);
    rfkill::__test_reset();
    if !shared {
        return TestResult::Fail("a radio or a reader's queue belongs to one domain");
    }
    if named.as_deref() != Some("fx-domain-0") {
        return TestResult::Fail("the radio's name");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/rfkill",
    smoke_rfkill_memory_is_shared_across_domains
);

static FX_PROFILE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);

fn fx_profile_get() -> Option<crate::platform_profile::PlatformProfile> {
    use crate::platform_profile::PlatformProfile as P;
    Some(
        match FX_PROFILE.load(core::sync::atomic::Ordering::Acquire) {
            0 => P::Quiet,
            2 => P::Performance,
            _ => P::Balanced,
        },
    )
}

fn fx_profile_set(p: crate::platform_profile::PlatformProfile) -> bool {
    use crate::platform_profile::PlatformProfile as P;
    FX_PROFILE.store(
        match p {
            P::Quiet => 0,
            P::Performance => 2,
            _ => 1,
        },
        core::sync::atomic::Ordering::Release,
    );
    true
}

/// Platform-profile sysfs: /sys/firmware/acpi/platform_profile{,_choices}
/// read + store round-trips and the Fn-P cycle wrap.
fn smoke_platform_profile_sysfs_surface() -> TestResult {
    use crate::platform_profile::PlatformProfile as P;
    use core::sync::atomic::Ordering;

    crate::platform_profile::__test_reset();
    narf_filesystem::sysfs::__reset_for_test();
    FX_PROFILE.store(1, Ordering::Release);

    const CHOICES: &[P] = &[P::Quiet, P::Balanced, P::Performance];
    if !crate::platform_profile::register_backend(crate::platform_profile::ProfileBackend {
        name: "fx-test",
        choices: CHOICES,
        get: fx_profile_get,
        set: fx_profile_set,
    }) {
        return TestResult::Fail("fx backend registration failed");
    }
    crate::platform_profile::publish_sysfs();

    let root = narf_filesystem::sysfs::sysfs_root();
    let acpi = root.get_child("firmware").and_then(|f| f.get_child("acpi"));
    let acpi = match acpi {
        Some(a) => a,
        None => return TestResult::Fail("/sys/firmware/acpi kobject missing"),
    };
    let show = |attr: &str| acpi.attr_show(attr).unwrap_or_default();
    if show("platform_profile_choices").trim() != "quiet balanced performance" {
        return TestResult::Fail("platform_profile_choices wrong");
    }
    if show("platform_profile").trim() != "balanced" {
        return TestResult::Fail("platform_profile should read balanced");
    }
    match acpi.attr_store("platform_profile", b"performance\n") {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("platform_profile store(performance) failed"),
    }
    if FX_PROFILE.load(Ordering::Acquire) != 2 {
        return TestResult::Fail("backend did not receive the performance set");
    }
    // Cycle from Performance wraps to the first choice (Quiet) —
    // the Fn-P behaviour.
    match crate::platform_profile::cycle() {
        Some(P::Quiet) => {}
        _ => return TestResult::Fail("cycle should wrap Performance → Quiet"),
    }
    // Unknown names and out-of-choices names are refused.
    match acpi.attr_store("platform_profile", b"bogus\n") {
        Some(Err(_)) => {}
        _ => return TestResult::Fail("platform_profile store should reject unknown names"),
    }
    match acpi.attr_store("platform_profile", b"low-power\n") {
        Some(Err(_)) => {}
        _ => return TestResult::Fail("platform_profile store should reject out-of-choices names"),
    }

    crate::platform_profile::__test_reset();
    narf_filesystem::sysfs::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/wmi1086",
    smoke_platform_profile_sysfs_surface
);

// ── Platform thermal suspend/resume (#916) ──────────────────────────

/// Fake cooling device for the #916 smokes. `lose_state` models
/// firmware forgetting the `_FSL` level across S3: the applied
/// level drops to 0 without any driver call, so a resume handler
/// that fails to re-assert leaves the fan at 0 and the smoke
/// fails — a no-op resume cannot pass by accident.
#[derive(Debug)]
struct FakeFan916 {
    level: core::sync::atomic::AtomicU8,
    calls: core::sync::atomic::AtomicU8,
}

impl FakeFan916 {
    fn new() -> Self {
        Self {
            level: core::sync::atomic::AtomicU8::new(0),
            calls: core::sync::atomic::AtomicU8::new(0),
        }
    }

    fn level(&self) -> u8 {
        self.level.load(core::sync::atomic::Ordering::SeqCst)
    }

    fn calls(&self) -> u8 {
        self.calls.load(core::sync::atomic::Ordering::SeqCst)
    }

    fn lose_state(&self) {
        self.level.store(0, core::sync::atomic::Ordering::SeqCst);
    }
}

impl narf_power::thermal::CoolingDevice for FakeFan916 {
    fn name(&self) -> &'static str {
        "fake-fan-916"
    }

    fn set_level(&self, level: u8) {
        self.level
            .store(level, core::sync::atomic::Ordering::SeqCst);
        self.calls
            .fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    }
}

/// Fake cooling device modelling AcpiFan's cached on/off flag
/// (#1223): `_ON` is issued only on an off→on transition of the
/// driver's cache, while firmware powering the fan off across S3
/// changes hardware state only — the cache still says on until
/// the resume path resets it. The fixture below fails on the
/// unfixed tree (resume re-asserts the level but never
/// re-issues `_ON`) and passes with the reset in place. The
/// reset implementation mirrors AcpiFan's override line for line;
/// the production code under test is the resume wiring itself
/// (reset fan-out before re-assert), which runs through the
/// real `thermal_pm` handler and `power::thermal` registry.
#[derive(Debug)]
struct FakeFan1223 {
    /// Driver's cached on/off belief (mirrors AcpiFan's `on`).
    cached_on: core::sync::atomic::AtomicBool,
    /// Hardware power state (mirrors firmware's fan power).
    hw_on: core::sync::atomic::AtomicBool,
    /// Count of `_ON` edges issued.
    on_calls: core::sync::atomic::AtomicU8,
    /// Count of `_FSL` re-evaluations (level drives while on).
    fsl_calls: core::sync::atomic::AtomicU8,
    level: core::sync::atomic::AtomicU8,
}

impl FakeFan1223 {
    fn new() -> Self {
        Self {
            cached_on: core::sync::atomic::AtomicBool::new(false),
            hw_on: core::sync::atomic::AtomicBool::new(false),
            on_calls: core::sync::atomic::AtomicU8::new(0),
            fsl_calls: core::sync::atomic::AtomicU8::new(0),
            level: core::sync::atomic::AtomicU8::new(0),
        }
    }

    fn on_calls(&self) -> u8 {
        self.on_calls.load(core::sync::atomic::Ordering::SeqCst)
    }

    fn fsl_calls(&self) -> u8 {
        self.fsl_calls.load(core::sync::atomic::Ordering::SeqCst)
    }

    fn hw_on(&self) -> bool {
        self.hw_on.load(core::sync::atomic::Ordering::SeqCst)
    }

    fn level(&self) -> u8 {
        self.level.load(core::sync::atomic::Ordering::SeqCst)
    }

    /// Model firmware powering the fan off across S3: hardware
    /// state goes off, the driver's cache is untouched.
    fn lose_power(&self) {
        self.hw_on
            .store(false, core::sync::atomic::Ordering::SeqCst);
    }
}

impl narf_power::thermal::CoolingDevice for FakeFan1223 {
    fn name(&self) -> &'static str {
        "fake-fan-1223"
    }

    fn set_level(&self, level: u8) {
        // Mirror AcpiFan::set_level's transition-only power edge
        // plus per-drive _FSL re-evaluation.
        self.level
            .store(level, core::sync::atomic::Ordering::SeqCst);
        let want_on = level > 0;
        let was_on = self
            .cached_on
            .swap(want_on, core::sync::atomic::Ordering::SeqCst);
        if want_on && !was_on {
            self.on_calls
                .fetch_add(1, core::sync::atomic::Ordering::SeqCst);
            self.hw_on.store(true, core::sync::atomic::Ordering::SeqCst);
        } else if !want_on && was_on {
            self.hw_on
                .store(false, core::sync::atomic::Ordering::SeqCst);
        }
        if want_on {
            self.fsl_calls
                .fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        }
    }

    fn reset_cached_power(&self) {
        // Mirror AcpiFan's override: drop the cache so the next
        // set_level > 0 re-issues _ON.
        self.cached_on
            .store(false, core::sync::atomic::Ordering::SeqCst);
    }
}

/// Snapshot/restore wrapper for the #916 smokes: the `device_pm`
/// registry is probe-owned global state (same reason the
/// power-state-freeze smoke snapshots it), and the thermal
/// registry is left clean afterwards so no fake leaks into later
/// smokes. The body runs against an isolated device_pm registry
/// containing only the platform-thermal entry, so the suspend /
/// resume fan-outs below never touch real drivers' handlers.
fn smoke_thermal_pm_isolated(body: fn() -> TestResult) -> TestResult {
    let saved = narf_power::device_pm::registered_devices();
    let result = body();
    narf_power::device_pm::__reset_for_test();
    for entry in &saved {
        match &entry.ops {
            Some(ops) => narf_power::device_pm::register_device_pm_ops(&entry.name, ops.clone()),
            None => {
                narf_power::device_pm::register_device_pm(&entry.name, entry.suspend, entry.resume)
            }
        }
    }
    narf_power::thermal::__test_reset();
    narf_power::thermal::init();
    result
}

fn smoke_thermal_pm_registered_body() -> TestResult {
    narf_power::device_pm::__reset_for_test();
    crate::thermal_pm::register();
    let found = narf_power::device_pm::registered_devices()
        .iter()
        .any(|e| e.name == crate::thermal_pm::PM_NAME);
    if !found {
        return TestResult::Fail("platform-thermal entry missing after register()");
    }
    TestResult::Pass
}

fn smoke_thermal_pm_registered() -> TestResult {
    smoke_thermal_pm_isolated(smoke_thermal_pm_registered_body)
}
kernel_test_in!("drivers/platform/thermal-pm", smoke_thermal_pm_registered);

fn smoke_thermal_pm_resume_reasserts_level_body() -> TestResult {
    use alloc::sync::Arc;
    narf_power::thermal::__test_reset();
    narf_power::thermal::init();
    let cap = narf_power::bootstrap_thermal_authority();
    let fan = Arc::new(FakeFan916::new());
    if narf_power::thermal::register_cooling_device(&cap, fan.clone()).is_err() {
        return TestResult::Fail("register_cooling_device rejected a live cap");
    }
    let zone = match narf_power::thermal::register_zone(&cap, "TZ0", 70_000, 90_000) {
        Ok(id) => id,
        Err(_) => return TestResult::Fail("register_zone rejected a live cap"),
    };
    narf_power::device_pm::__reset_for_test();
    crate::thermal_pm::register();
    // Drive a Warm crossing through the governor: Normal → Warm
    // maps to level 128 under the default StepPolicy.
    let _ = narf_power::thermal::record_temp(zone, 75_000);
    if fan.level() != 128 {
        return TestResult::Fail("governor Warm crossing did not drive fan to 128");
    }
    // Suspend fan-out (only our entry is registered), then model
    // firmware S3 amnesia.
    let _ = narf_power::device_pm::suspend_all_devices();
    fan.lose_state();
    if fan.level() != 0 {
        return TestResult::Fail("lose_state model broken: fan level not forgotten");
    }
    // Resume must re-assert 128. A no-op resume leaves 0, so this
    // smoke fails on the unfixed tree.
    let report = narf_power::device_pm::resume_all_devices();
    if !report.ok() {
        return TestResult::Fail("resume fan-out reported failures");
    }
    if fan.level() != 128 {
        return TestResult::Fail("resume did not re-assert cooling level 128");
    }
    TestResult::Pass
}

fn smoke_thermal_pm_resume_reasserts_level() -> TestResult {
    smoke_thermal_pm_isolated(smoke_thermal_pm_resume_reasserts_level_body)
}
kernel_test_in!(
    "drivers/platform/thermal-pm",
    smoke_thermal_pm_resume_reasserts_level
);

fn smoke_thermal_pm_resume_without_level_is_quiet_body() -> TestResult {
    use alloc::sync::Arc;
    narf_power::thermal::__test_reset();
    narf_power::thermal::init();
    let cap = narf_power::bootstrap_thermal_authority();
    let fan = Arc::new(FakeFan916::new());
    if narf_power::thermal::register_cooling_device(&cap, fan.clone()).is_err() {
        return TestResult::Fail("register_cooling_device rejected a live cap");
    }
    narf_power::device_pm::__reset_for_test();
    crate::thermal_pm::register();
    // No level ever driven: resume must succeed without touching
    // any device (no spurious set_level(0)).
    let _ = narf_power::device_pm::suspend_all_devices();
    let report = narf_power::device_pm::resume_all_devices();
    if !report.ok() {
        return TestResult::Fail("resume fan-out reported failures with no level set");
    }
    if fan.calls() != 0 {
        return TestResult::Fail("resume drove a device despite no level ever set");
    }
    TestResult::Pass
}

fn smoke_thermal_pm_resume_without_level_is_quiet() -> TestResult {
    smoke_thermal_pm_isolated(smoke_thermal_pm_resume_without_level_is_quiet_body)
}
kernel_test_in!(
    "drivers/platform/thermal-pm",
    smoke_thermal_pm_resume_without_level_is_quiet
);

fn smoke_thermal_pm_resume_reissues_fan_on_body() -> TestResult {
    use alloc::sync::Arc;
    narf_power::thermal::__test_reset();
    narf_power::thermal::init();
    let cap = narf_power::bootstrap_thermal_authority();
    let fan = Arc::new(FakeFan1223::new());
    if narf_power::thermal::register_cooling_device(&cap, fan.clone()).is_err() {
        return TestResult::Fail("register_cooling_device rejected a live cap");
    }
    let zone = match narf_power::thermal::register_zone(&cap, "TZ0", 70_000, 90_000) {
        Ok(id) => id,
        Err(_) => return TestResult::Fail("register_zone rejected a live cap"),
    };
    narf_power::device_pm::__reset_for_test();
    crate::thermal_pm::register();
    // Warm crossing drives 128: one _ON edge, one _FSL evaluation.
    let _ = narf_power::thermal::record_temp(zone, 75_000);
    if fan.level() != 128 || fan.on_calls() != 1 || fan.fsl_calls() != 1 || !fan.hw_on() {
        return TestResult::Fail("governor Warm crossing did not drive fan on at 128");
    }
    // Suspend fan-out, then model firmware powering the fan off
    // across S3 while the driver's cache still says on.
    let _ = narf_power::device_pm::suspend_all_devices();
    fan.lose_power();
    if fan.hw_on() {
        return TestResult::Fail("lose_power model broken: hardware fan still on");
    }
    // Resume must reset the cache and re-assert: a second _ON edge
    // plus a second _FSL evaluation. On the unfixed tree the
    // re-assert sees the cache still on, so _ON stays at 1 while
    // the hardware fan stays off.
    let report = narf_power::device_pm::resume_all_devices();
    if !report.ok() {
        return TestResult::Fail("resume fan-out reported failures");
    }
    if fan.on_calls() != 2 {
        return TestResult::Fail("resume did not re-issue _ON after S3 power-off");
    }
    if fan.fsl_calls() != 2 || fan.level() != 128 || !fan.hw_on() {
        return TestResult::Fail("resume did not re-assert level 128 with fan on");
    }
    TestResult::Pass
}

fn smoke_thermal_pm_resume_reissues_fan_on() -> TestResult {
    smoke_thermal_pm_isolated(smoke_thermal_pm_resume_reissues_fan_on_body)
}
kernel_test_in!(
    "drivers/platform/thermal-pm",
    smoke_thermal_pm_resume_reissues_fan_on
);

fn smoke_thermal_pm_resume_level_zero_issues_no_on_body() -> TestResult {
    use alloc::sync::Arc;
    narf_power::thermal::__test_reset();
    narf_power::thermal::init();
    let cap = narf_power::bootstrap_thermal_authority();
    let fan = Arc::new(FakeFan1223::new());
    if narf_power::thermal::register_cooling_device(&cap, fan.clone()).is_err() {
        return TestResult::Fail("register_cooling_device rejected a live cap");
    }
    let zone = match narf_power::thermal::register_zone(&cap, "TZ0", 70_000, 90_000) {
        Ok(id) => id,
        Err(_) => return TestResult::Fail("register_zone rejected a live cap"),
    };
    narf_power::device_pm::__reset_for_test();
    crate::thermal_pm::register();
    // Warm then Normal: the fan goes on (one _ON edge) and back
    // off, leaving last driven level 0.
    let _ = narf_power::thermal::record_temp(zone, 75_000);
    let _ = narf_power::thermal::record_temp(zone, 60_000);
    if fan.level() != 0 || fan.on_calls() != 1 || fan.hw_on() {
        return TestResult::Fail("Warm→Normal did not drive fan back off");
    }
    // Suspend + resume with last level 0: the reset must not
    // conjure an _ON edge — set_level(0) stays quiet.
    let _ = narf_power::device_pm::suspend_all_devices();
    let report = narf_power::device_pm::resume_all_devices();
    if !report.ok() {
        return TestResult::Fail("resume fan-out reported failures");
    }
    if fan.on_calls() != 1 || fan.level() != 0 || fan.hw_on() {
        return TestResult::Fail("resume with level 0 issued a spurious fan power edge");
    }
    TestResult::Pass
}

fn smoke_thermal_pm_resume_level_zero_issues_no_on() -> TestResult {
    smoke_thermal_pm_isolated(smoke_thermal_pm_resume_level_zero_issues_no_on_body)
}
kernel_test_in!(
    "drivers/platform/thermal-pm",
    smoke_thermal_pm_resume_level_zero_issues_no_on
);

// ── Power-service snapshot: shared _BIX/_BIF info path ─────────────
// Refs #2725: the fused snapshot reads through the same
// `BatteryDevice::info()` (_BIX first, _BIF fallback) as sysfs;
// these tests pin the `power` → `narf_acpi` info conversion that
// bridges the two shapes.

fn smoke_power_service_info_conversion_bix() -> TestResult {
    use crate::power_service::power_info_to_acpi_info;
    use narf_acpi::battery::{BatteryTech, PowerUnit};
    use narf_power::battery::BatteryInfo as PowerInfo;

    let info = PowerInfo {
        revision: 0,
        power_unit: 0,
        design_capacity: 50_000,
        last_full_charge: 47_000,
        technology: 1,
        design_voltage: 12_000,
        design_capacity_warning: 5_000,
        design_capacity_low: 2_500,
        cycle_count: 312,
        measurement_accuracy: 80_000,
        max_sampling_time_ms: 60_000,
        min_sampling_time_ms: 1_000,
        max_averaging_interval_ms: 60_000,
        min_averaging_interval_ms: 1_000,
        capacity_granularity_1: 100,
        capacity_granularity_2: 100,
        model_number: "Model-X".into(),
        serial_number: "SN-12345".into(),
        battery_type: "LIon".into(),
        oem_info: "ACME-OEM".into(),
    };
    let out = power_info_to_acpi_info(&info);
    if out.power_unit != PowerUnit::MilliWatt {
        return TestResult::Fail("power_unit 0 must map to MilliWatt");
    }
    if out.technology != BatteryTech::Secondary {
        return TestResult::Fail("technology 1 must map to Secondary");
    }
    if out.design_capacity != 50_000
        || out.last_full_capacity != 47_000
        || out.design_voltage_mv != 12_000
        || out.design_capacity_warning != 5_000
        || out.design_capacity_low != 2_500
    {
        return TestResult::Fail("_BIX-sourced numeric fields must convert losslessly");
    }
    if out.model_number != "Model-X"
        || out.serial_number != "SN-12345"
        || out.battery_type != "LIon"
        || out.oem_info != "ACME-OEM"
    {
        return TestResult::Fail("_BIX-sourced string fields must convert losslessly");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/power-service",
    smoke_power_service_info_conversion_bix
);

fn smoke_power_service_info_conversion_bif() -> TestResult {
    use crate::power_service::power_info_to_acpi_info;
    use narf_acpi::battery::{BatteryState, BatteryStatus, BatteryTech, PowerUnit};
    use narf_power::battery::BatteryInfo as PowerInfo;

    // A _BIF-sourced info: _BIX-only fields unknown, mA units,
    // primary technology, and an unknown design capacity.
    let info = PowerInfo {
        revision: 0,
        power_unit: 1,
        design_capacity: 0xFFFF_FFFF,
        last_full_charge: 47_000,
        technology: 0,
        design_voltage: 12_000,
        design_capacity_warning: 5_000,
        design_capacity_low: 2_500,
        cycle_count: 0xFFFF_FFFF,
        measurement_accuracy: 0xFFFF_FFFF,
        max_sampling_time_ms: 0xFFFF_FFFF,
        min_sampling_time_ms: 0xFFFF_FFFF,
        max_averaging_interval_ms: 0xFFFF_FFFF,
        min_averaging_interval_ms: 0xFFFF_FFFF,
        capacity_granularity_1: 100,
        capacity_granularity_2: 100,
        model_number: "Model-X".into(),
        serial_number: "SN-12345".into(),
        battery_type: "LIon".into(),
        oem_info: "ACME-OEM".into(),
    };
    let out = power_info_to_acpi_info(&info);
    if out.power_unit != PowerUnit::MilliAmp {
        return TestResult::Fail("power_unit 1 must map to MilliAmp");
    }
    if out.technology != BatteryTech::Primary {
        return TestResult::Fail("technology 0 must map to Primary");
    }
    // The unknown design-capacity sentinel passes through intact
    // (the `narf_acpi` shape reads 0xFFFFFFFF as unknown too).
    if out.design_capacity != 0xFFFF_FFFF {
        return TestResult::Fail("unknown design_capacity sentinel must survive conversion");
    }
    if out.last_full_capacity != 47_000 {
        return TestResult::Fail("_BIF-sourced last_full_capacity must survive conversion");
    }
    // The snapshot's percent math on the converted pair: a
    // _BIF-only battery at half charge reads 50%, not None.
    let state = BatteryState {
        status: BatteryStatus(BatteryStatus::DISCHARGING),
        present_rate: 1_000,
        remaining_capacity: 23_500,
        present_voltage_mv: 11_200,
    };
    match state.percent_remaining(&out) {
        Some(50) => {}
        _ => {
            return TestResult::Fail("converted _BIF info + _BST state must yield 50% remaining");
        }
    }
    // Saturating conversion: absurd u64 values clamp to u32::MAX
    // instead of wrapping.
    let mut huge = info.clone();
    huge.design_capacity = u64::MAX;
    if power_info_to_acpi_info(&huge).design_capacity != u32::MAX {
        return TestResult::Fail("u64::MAX design_capacity must saturate to u32::MAX");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/power-service",
    smoke_power_service_info_conversion_bif
);

// ── ec_hotkeys ───────────────────────────────────────────────────────

/// Dispatch one query byte through the `_Qxx` registry exactly the
/// way `ec::handle_ec_gpe` does: invoke the registered Rust handler
/// if there is one, otherwise do nothing. The AML `_Qxx` evaluation
/// in `handle_ec_gpe` is unconditional and runs after this gate, so
/// a byte with no Rust handler still reaches its firmware method.
fn ec_hotkeys_dispatch_via_registry(idx: u8) {
    if let Some(h) = narf_aml::ec_events::lookup_qxx_handler(idx) {
        h(idx);
    }
}

/// A foreign `_Qxx` handler standing in for another subsystem's
/// claim (e.g. an AC/battery driver's `_Q41`).
static FOREIGN_Q41_FIRED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

fn foreign_q41_handler(_idx: u8) {
    FOREIGN_Q41_FIRED.store(true, core::sync::atomic::Ordering::Release);
}

fn ec_hotkeys_reset_all() {
    narf_aml::ec_events::__reset_for_test();
    crate::ec_hotkeys::__test_reset();
    narf_input::init_global_ring(64);
    narf_input::__reset_global_ring_for_test();
}

/// #2764: `init()` registers the dispatcher for exactly the mapped
/// default-table indices — no catch-all over all 256 bytes. The
/// 18 default entries are claimed; battery/AC-range bytes (0x41,
/// the ACPI-recommended AC event code, 0x33) and the range edges
/// (0x00, 0xFF) have no handler, so `handle_ec_gpe` drops them on
/// the Rust side exactly like Linux drops an unhandled query byte.
fn smoke_ec_hotkeys_init_registers_only_mapped_indices() -> TestResult {
    use narf_aml::ec_events::lookup_qxx_handler;

    ec_hotkeys_reset_all();
    crate::ec_hotkeys::init();

    let mut registered = 0;
    for idx in 0u16..256 {
        if lookup_qxx_handler(idx as u8).is_some() {
            registered += 1;
        }
    }
    if registered != 18 {
        return TestResult::Fail("init() should register exactly the 18 default-table indices");
    }
    for &idx in &[0x10u8, 0x11, 0x20, 0x22, 0x30, 0x31, 0x32, 0x80, 0x82] {
        if lookup_qxx_handler(idx).is_none() {
            return TestResult::Fail("a default-table index has no registered handler");
        }
    }
    for &idx in &[0x00u8, 0x33, 0x41, 0x7F, 0xFF] {
        if lookup_qxx_handler(idx).is_some() {
            return TestResult::Fail("an unmapped query byte has a registered handler");
        }
    }

    ec_hotkeys_reset_all();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/ec-hotkeys",
    smoke_ec_hotkeys_init_registers_only_mapped_indices
);

/// #2764: unmapped query bytes are dropped — no input event, no
/// `KeyCode::Unknown` pair. Dispatched through the registry (the
/// production gate), a battery/AC byte such as 0x41 never reaches
/// `on_query` at all; invoked directly, `on_query` still drops it
/// and counts it as unmapped instead of pushing.
fn smoke_ec_hotkeys_unmapped_byte_dropped_no_input() -> TestResult {
    use crate::ec_hotkeys::{__test_inject, fire_count, init, unmapped_count};

    ec_hotkeys_reset_all();
    init();

    for &idx in &[0x41u8, 0x33, 0x7F, 0xFF] {
        ec_hotkeys_dispatch_via_registry(idx);
    }
    if fire_count() != 0 || unmapped_count() != 0 {
        return TestResult::Fail("registry dispatch of unmapped bytes must not reach on_query");
    }
    if narf_input::pop_key().is_some() {
        return TestResult::Fail("unmapped query bytes produced an input event");
    }

    // Defense in depth: even a direct on_query call for an unmapped
    // byte drops it instead of pushing KeyCode::Unknown.
    __test_inject(0x41);
    if fire_count() != 0 {
        return TestResult::Fail("dropped unmapped byte counted as a fire");
    }
    if unmapped_count() != 1 {
        return TestResult::Fail("dropped unmapped byte was not counted as unmapped");
    }
    if narf_input::pop_key().is_some() {
        return TestResult::Fail("direct on_query of an unmapped byte produced an input event");
    }

    ec_hotkeys_reset_all();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/ec-hotkeys",
    smoke_ec_hotkeys_unmapped_byte_dropped_no_input
);

/// #2764: legitimate hotkey behaviour is preserved — a mapped
/// query byte still produces its press+release pair exactly as
/// before, dispatched through the registry like production.
fn smoke_ec_hotkeys_mapped_byte_press_release() -> TestResult {
    use crate::ec_hotkeys::{fire_count, init};
    use alloc::vec::Vec;
    use narf_input::KeyCode;

    ec_hotkeys_reset_all();
    init();

    ec_hotkeys_dispatch_via_registry(0x10);
    let mut got = Vec::new();
    while let Some(ev) = narf_input::pop_key() {
        got.push((ev.code, ev.pressed));
    }
    if got
        != [
            (KeyCode::BrightnessDown, true),
            (KeyCode::BrightnessDown, false),
        ]
    {
        return TestResult::Fail("0x10 did not emit BrightnessDown press+release");
    }

    ec_hotkeys_dispatch_via_registry(0x22);
    let mut got = Vec::new();
    while let Some(ev) = narf_input::pop_key() {
        got.push((ev.code, ev.pressed));
    }
    if got != [(KeyCode::VolumeUp, true), (KeyCode::VolumeUp, false)] {
        return TestResult::Fail("0x22 did not emit VolumeUp press+release");
    }
    if fire_count() != 2 {
        return TestResult::Fail("mapped dispatches did not count as fires");
    }

    ec_hotkeys_reset_all();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/ec-hotkeys",
    smoke_ec_hotkeys_mapped_byte_press_release
);

/// #2764: the bridge never steals a slot another subsystem owns.
/// A foreign handler on 0x41 survives both `init()` and an OEM
/// `register_ec_hotkey` for the same byte, keeps its events, and
/// produces no input event; a vendor claim on a free byte (0x50)
/// still registers and dispatches end to end.
fn smoke_ec_hotkeys_no_steal_foreign_slot() -> TestResult {
    use crate::ec_hotkeys::{fire_count, init, register_ec_hotkey};
    use alloc::vec::Vec;
    use core::sync::atomic::Ordering;
    use narf_aml::ec_events::{lookup_qxx_handler, register_qxx_handler, unregister_qxx_handler};
    use narf_input::KeyCode;

    ec_hotkeys_reset_all();
    FOREIGN_Q41_FIRED.store(false, Ordering::Release);
    register_qxx_handler(0x41, foreign_q41_handler);

    // init() must not clobber the foreign handler.
    init();
    if !lookup_qxx_handler(0x41)
        .is_some_and(|f| core::ptr::fn_addr_eq(f, foreign_q41_handler as fn(u8)))
    {
        return TestResult::Fail("init() stole the foreign _Q41 handler");
    }
    ec_hotkeys_dispatch_via_registry(0x41);
    if !FOREIGN_Q41_FIRED.load(Ordering::Acquire) {
        return TestResult::Fail("foreign _Q41 handler did not fire after init()");
    }
    if fire_count() != 0 || narf_input::pop_key().is_some() {
        return TestResult::Fail("foreign _Q41 byte leaked into the input ring");
    }

    // An OEM hotkey registration for the same byte must not steal
    // it either, and must leave no latent bridge claim behind.
    register_ec_hotkey(0x41, KeyCode::Mute);
    if !lookup_qxx_handler(0x41)
        .is_some_and(|f| core::ptr::fn_addr_eq(f, foreign_q41_handler as fn(u8)))
    {
        return TestResult::Fail("register_ec_hotkey stole the foreign _Q41 handler");
    }
    unregister_qxx_handler(0x41);
    if lookup_qxx_handler(0x41).is_some() {
        return TestResult::Fail("register_ec_hotkey left a latent bridge claim on _Q41");
    }
    ec_hotkeys_dispatch_via_registry(0x41);
    if fire_count() != 0 || narf_input::pop_key().is_some() {
        return TestResult::Fail("unregistered _Q41 byte produced an input event");
    }

    // A vendor claim on a free byte still works end to end.
    register_ec_hotkey(0x50, KeyCode::Mute);
    if lookup_qxx_handler(0x50).is_none() {
        return TestResult::Fail("register_ec_hotkey did not register the free _Q50 slot");
    }
    ec_hotkeys_dispatch_via_registry(0x50);
    let mut got = Vec::new();
    while let Some(ev) = narf_input::pop_key() {
        got.push((ev.code, ev.pressed));
    }
    if got != [(KeyCode::Mute, true), (KeyCode::Mute, false)] {
        return TestResult::Fail("vendor-claimed 0x50 did not emit Mute press+release");
    }

    ec_hotkeys_reset_all();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/ec-hotkeys",
    smoke_ec_hotkeys_no_steal_foreign_slot
);

// ── Alder Lake admission (#3828 slice A) ───────────────────────────

fn smoke_intel_adl_admission_registered() -> TestResult {
    use crate::intel_adl_admission;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    intel_adl_admission::register_pci_driver();
    let regs = registered_pci_drivers();
    for admission in intel_adl_admission::ADMISSIONS {
        let has = regs.iter().any(|m| {
            m.name == "intel_adl_admission"
                && matches!(
                    m.kind,
                    MatchKind::VendorDevice { vendor, device }
                        if vendor == intel_adl_admission::ADMISSION_VENDOR
                            && device == admission.device
                )
        });
        if !has {
            return TestResult::Fail("adl admission match missing for a claimed ID");
        }
    }
    // Already-claimed census IDs must not be re-claimed here: host
    // 4601 (igen6), GT1 46a3/46b3 (GPU), PMT 467d (intel_vsec).
    for claimed in [0x4601u16, 0x46A3, 0x46B3, 0x467D] {
        if intel_adl_admission::admission_for(claimed).is_some() {
            return TestResult::Fail("adl admission re-claims an already-driven ID");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/intel-adl-admission",
    smoke_intel_adl_admission_registered
);

fn smoke_intel_adl_admission_refuses_bind() -> TestResult {
    // Admission is identification only: every claimed ID is refused
    // with its reason, and a foreign ID declines as NotForThisDriver
    // so the probe walk falls through. The refusal precedes any
    // device access, so synthetic devices suffice.
    use crate::intel_adl_admission;
    use narf_bus::{BusAddr, BusDevice, BusDeviceCap, BusKind, DeviceId, PcieAddr, ProbeError};
    use narf_capabilities::Cap;
    use narf_memory::PhysAddr;
    let mk = |vendor: u16, device: u16, class: u32| BusDevice {
        addr: BusAddr::Pcie(PcieAddr::new(0, 0, 0x0A, 0)),
        id: DeviceId {
            vendor,
            device,
            class,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie {
            addr: PcieAddr::new(0, 0, 0x0A, 0),
            cfg_phys: PhysAddr::new(0),
        },
    };
    // (device, class triple from pci.ids / hardware probes)
    for (did, class) in [
        (intel_adl_admission::DEV_GNA_ADL, 0x088000u32),
        (intel_adl_admission::DEV_SHARED_SRAM_ADL, 0x050000),
        (intel_adl_admission::DEV_ESPI_ADL, 0x060100),
    ] {
        let cap = Cap::<BusDeviceCap, narf_capabilities::Write>::bootstrap_with(
            &crate::creator::creator(),
        )
        .expect("creator-gated mint (#1538)");
        match intel_adl_admission::probe(mk(intel_adl_admission::ADMISSION_VENDOR, did, class), cap)
        {
            Err(ProbeError::NotDriven(reason)) => {
                let Some(admission) = intel_adl_admission::admission_for(did) else {
                    return TestResult::Fail("adl admission entry vanished");
                };
                if reason != admission.refusal {
                    return TestResult::Fail("adl admission refused with the wrong reason");
                }
            }
            Err(_) => return TestResult::Fail("adl admission refused with the wrong error"),
            Ok(()) => {
                return TestResult::Fail("adl admission must not bind an unimplemented device")
            }
        }
    }
    let cap =
        Cap::<BusDeviceCap, narf_capabilities::Write>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
    match intel_adl_admission::probe(mk(0x8086, 0x467D, 0x118000), cap) {
        Err(ProbeError::NotForThisDriver) => TestResult::Pass,
        _ => TestResult::Fail("adl admission must decline the PMT function to intel_vsec"),
    }
}
kernel_test_in!(
    "drivers/platform/intel-adl-admission",
    smoke_intel_adl_admission_refuses_bind
);

fn smoke_espi_acpi_base_decode() -> TestResult {
    use crate::intel_adl_admission as adm;
    // Firmware-programmed ACPIBASE 0x1800 (low bits are enable /
    // reserved and masked off by & 0xff80, Linux lpc_ich).
    let Some(b) = adm::decode_acpi_bases(0x0000_1801, 0xfe00_0002) else {
        return TestResult::Fail("valid ACPIBASE refused");
    };
    if b.pmbase != 0x1800
        || b.pmc() != Some(0x1808)
        || b.gpe0() != Some(0x1828)
        || b.smi() != Some(0x1830)
        || b.tco() != Some(0x1860)
        || b.acpi_ctrl_pmcbase_raw != 0xfe00_0002
    {
        return TestResult::Fail("ACPI window decode wrong");
    }
    // Uninitialized base: windows are None, not port 0x28 etc.
    let Some(z) = adm::decode_acpi_bases(0, 0) else {
        return TestResult::Fail("zero ACPIBASE must decode");
    };
    if z.pmbase != 0 || z.gpe0().is_some() || z.tco().is_some() {
        return TestResult::Fail("uninitialized ACPIBASE must yield no windows");
    }
    // Non-responding function.
    if adm::decode_acpi_bases(u32::MAX, 0).is_some() {
        return TestResult::Fail("all-ones ACPIBASE must be refused");
    }
    if adm::ACPIBASE_CFG != 0x40 || adm::ACPICTRL_PMCBASE_CFG != 0x44 {
        return TestResult::Fail("lpc_ich config offsets drifted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/intel-adl-admission",
    smoke_espi_acpi_base_decode
);
