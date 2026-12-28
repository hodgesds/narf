// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::{vec, vec::Vec};
use narf_aml::Value;
use narf_bus::{BusAddr, BusDevice, DeviceId, PcieAddr};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_memory::PhysAddr;

fn bounded_codec_and_single_execution() -> TestResult {
    let large = Value::Package(narf_aml::shared_vec_of([
        Value::Integer(2),
        Value::Package(narf_aml::shared_vec_of((0..150).map(Value::Integer))),
        Value::String("board".into()),
        Value::Buffer(narf_aml::shared_vec_of([1, 2, 3])),
    ]));
    let bytes = match encode(&large) {
        Ok(bytes) => bytes,
        Err(_) => return TestResult::Fail("EWRD-sized AML tree rejected"),
    };
    let expected = abi::Value::Package(vec![
        abi::Value::Integer(2),
        abi::Value::Package((0..150).map(abi::Value::Integer).collect()),
        abi::Value::String("board".into()),
        abi::Value::Buffer(vec![1, 2, 3]),
    ]);
    let mut executions = 0;
    let result = abi::fetch(abi::ACPI, |out, len, needed| {
        executions += 1;
        if len < bytes.len() {
            return -28;
        }
        // SAFETY: fetch supplies the full writable output and needed local.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
            *needed = bytes.len();
        }
        0
    });
    if executions != 1
        || result
            .ok()
            .flatten()
            .as_deref()
            .and_then(|b| abi::decode(b).ok())
            != Some(expected)
    {
        return TestResult::Fail("large firmware result changed or executed more than once");
    }
    let mut malformed = bytes.clone();
    malformed[4] = 1;
    if abi::decode(&malformed).is_ok() || abi::decode(&bytes[..bytes.len() - 1]).is_ok() {
        return TestResult::Fail("reserved bits or truncated payload accepted");
    }
    malformed = bytes.clone();
    malformed.extend_from_slice(&[0]);
    if abi::decode(&malformed).is_ok() {
        return TestResult::Fail("trailing payload accepted");
    }
    malformed = vec![0; abi::QUAD];
    malformed[..8].copy_from_slice(&3u64.to_le_bytes());
    malformed[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
    if abi::decode(&malformed).is_ok()
        || encode(&Value::Package(narf_aml::shared_vec_of(
            core::iter::repeat_n(Value::Integer(0), abi::MAX_NODES),
        )))
        .is_ok()
        || encode(&Value::Buffer(narf_aml::shared_vec_of(
            core::iter::repeat_n(0, abi::MAX_PAYLOAD + 1),
        )))
        .is_ok()
    {
        return TestResult::Fail("firmware node/payload budget ignored");
    }
    let mut deep = Value::Integer(1);
    for _ in 0..=abi::MAX_DEPTH {
        deep = Value::Package(narf_aml::shared_vec_of([deep]));
    }
    if encode(&deep).is_ok() {
        return TestResult::Fail("firmware depth budget ignored");
    }
    executions = 0;
    if abi::fetch(abi::ACPI, |_, _, needed| {
        executions += 1;
        // SAFETY: fetch owns needed for the call.
        unsafe {
            *needed = abi::MAX_AML_BYTES + 1;
        }
        -28
    }) != Err(-28)
        || executions != 1
    {
        return TestResult::Fail("short buffer retried firmware execution");
    }
    TestResult::Pass
}
kernel_test_in!("modules/pci-firmware", bounded_codec_and_single_execution);

struct Config {
    _bytes: Vec<u8>,
    ptr: *mut u8,
    phys: PhysAddr,
}
impl Config {
    fn new() -> Self {
        let mut bytes = vec![0; 8192];
        let ptr = ((bytes.as_mut_ptr() as usize + 4095) & !4095) as *mut u8;
        let phys = PhysAddr::from_kernel_ptr(ptr);
        Self {
            _bytes: bytes,
            ptr,
            phys,
        }
    }
    fn device(&self, slot: u8) -> BusDevice {
        let addr = PcieAddr::new(0x7f34, 0, slot, 0);
        BusDevice {
            addr: BusAddr::Pcie(addr),
            kind: BusKind::Pcie {
                addr,
                cfg_phys: self.phys,
            },
            id: DeviceId {
                vendor: 0x8086,
                device: 0x2725,
                class: 0x028000,
                subsystem_vendor: 0,
                subsystem_id: 0,
            },
        }
    }
}

struct Restore(Vec<BusDevice>);
impl Drop for Restore {
    fn drop(&mut self) {
        for token in [TOKEN, TOKEN + 1] {
            narf_bus::driver_match::__remove_module_device_for_test(token);
        }
        narf_bus::registry::install(core::mem::take(&mut self.0));
    }
}
const OWNER: u64 = 0x7f34_aa00;
const TOKEN: u64 = 0x7f34_bb00;

fn package(op: &[u8], payload: &[u8]) -> Vec<u8> {
    let length = payload.len() + 2;
    let mut bytes = op.to_vec();
    bytes.extend_from_slice(&[0x40 | (length as u8 & 15), (length >> 4) as u8]);
    bytes.extend_from_slice(payload);
    bytes
}
fn firmware() -> Vec<u8> {
    let mut endpoint = b"EP00\x08_ADR\x00\x08SEEN\x00".to_vec();
    // Method(WRDS) { Add(SEEN, One, SEEN); Return(Package(0,42)) }.
    // Use the Power facade's strict evaluator's supported arithmetic.
    let mut method = b"WRDS\x00\x72SEEN\x01SEEN\xa4".to_vec();
    method.extend_from_slice(&package(&[0x12], &[2, 0, 0x0a, 42]));
    endpoint.extend_from_slice(&package(&[0x14], &method));
    endpoint.extend_from_slice(&package(&[0x14], b"WGDS\x00\x5b\x34"));
    endpoint.extend_from_slice(&package(&[0x14], b"_DSM\x04\xa4\x6a"));
    let mut root =
        b"ZMF0\x08_HID\x0dPNP0A08\x00\x08_SEG\x0b\x34\x7f\x08_BBN\x00\x08WRDS\x0a\x63".to_vec();
    root.extend_from_slice(&package(&[0x5b, 0x82], &endpoint));
    package(&[0x5b, 0x82], &root)
}
fn publish(response: Response) -> Result<Option<abi::Value>, i32> {
    let bytes = abi::fetch(abi::ACPI, |out, len, needed| {
        // SAFETY: fetch supplies live separate bounded output ranges.
        unsafe { response.publish(out, len, needed) }
    })?;
    bytes.map(|b| abi::decode(&b).map_err(|_| -5)).transpose()
}

fn native_endpoint() -> Result<(), &'static str> {
    let _restore = Restore(narf_bus::registry::devices());
    // SAFETY: serialized kernel fixtures; no query outlives the scopes.
    let _namespace = unsafe { narf_aml::__test_namespace_scope() };
    narf_aml::__parse_body_for_test(&firmware(), "\\").map_err(|_| "firmware fixture parse")?;
    let endpoint = Config::new();
    let missing = Config::new();
    // SAFETY: owned aligned config windows outlive this scope.
    let _ecam = unsafe {
        narf_bus::ecam::__test_windows(&[
            (endpoint.phys, endpoint.ptr, 4096),
            (missing.phys, missing.ptr, 4096),
        ])
    };
    let device = endpoint.device(0);
    let absent = missing.device(1);
    narf_bus::registry::install(vec![device, absent]);
    let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let absent_cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    narf_bus::driver_match::__install_module_pci_device_for_test(OWNER, TOKEN, device, cap);
    narf_bus::driver_match::__install_module_pci_device_for_test(
        OWNER,
        TOKEN + 1,
        absent,
        absent_cap,
    );
    let power = narf_power::bootstrap_power_authority();
    // SAFETY: serialized fixture, with no PM wake lease or surviving facade.
    let _authority = unsafe { narf_power::pci_firmware::__test_platform_authority_scope(&power) }
        .map_err(|_| "platform grant")?;
    if query(OWNER + 1, TOKEN, abi::ACPI, 1).err() != Some(-19)
        || query(OWNER, TOKEN + 9, abi::UEFI, 1).err() != Some(-19)
    {
        return Err("foreign token executed firmware");
    }
    let response = query(OWNER, TOKEN, abi::ACPI, 1).map_err(|errno| match errno {
        -5 => "exact endpoint firmware execution failed",
        -13 => "exact endpoint authority failed",
        -19 => "exact endpoint context unavailable",
        -76 => "exact endpoint companion ambiguous",
        _ => "exact endpoint query",
    })?;
    if publish(response)
        != Ok(Some(abi::Value::Package(vec![
            abi::Value::Integer(0),
            abi::Value::Integer(42),
        ])))
        || narf_aml::eval::strict::evaluate_object("\\ZMF0.EP00.SEEN", &[]) != Ok(Value::Integer(1))
        || publish(query(OWNER, TOKEN + 1, abi::ACPI, 1).map_err(|_| "absent endpoint query")?)
            != Ok(None)
        || publish(query(OWNER, TOKEN, abi::ACPI, 4).map_err(|_| "absent table query")?) != Ok(None)
        || query(OWNER, TOKEN, abi::ACPI, 3).err() != Some(-5)
        || publish(query(OWNER, TOKEN, abi::DSM_INTEL_WIFI, 7).map_err(|_| "DSM query")?)
            != Ok(Some(abi::Value::Integer(7)))
    {
        return Err("exact identity, one execution, absent table or DSM result changed");
    }
    let response = query(OWNER, TOKEN, abi::ACPI, 1).map_err(|_| "pre-retirement query")?;
    narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
    let replacement = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    narf_bus::driver_match::__install_module_pci_device_for_test(OWNER, TOKEN, device, replacement);
    let mut out = [0xa5; 64];
    let mut needed = usize::MAX;
    // SAFETY: separate live writable locals.
    if unsafe { response.publish(out.as_mut_ptr(), out.len(), &mut needed) } != -19
        || needed != usize::MAX
        || out != [0xa5; 64]
    {
        return Err("retired grant published into replacement context");
    }
    replacement.revoke();
    if query(OWNER, TOKEN, abi::ACPI, 1).err() != Some(-19) {
        return Err("revoked endpoint queried firmware");
    }
    power.revoke();
    if query(OWNER, TOKEN + 1, abi::ACPI, 4).err() != Some(-13) {
        return Err("missing endpoint bypassed revoked platform grant");
    }
    Ok(())
}
fn pci_firmware_preserves_exact_authority_and_terminal_publication() -> TestResult {
    native_endpoint().map_or_else(TestResult::Fail, |_| TestResult::Pass)
}
kernel_test_in!(
    "modules/pci-firmware",
    pci_firmware_preserves_exact_authority_and_terminal_publication
);

fn export_rejects_unknown_catalog_and_unowned_devices() -> TestResult {
    use crate::kabi::narf_pci_firmware_query as call;
    let mut out = [0; 32];
    let mut needed = 0;
    // SAFETY: all non-null pointers refer to live writable locals; invalid
    // pointers/lengths are deliberately rejected before dereference.
    let invalid = unsafe {
        call(TOKEN, abi::ACPI, 1, core::ptr::null_mut(), 32, &mut needed) == -22
            && call(
                TOKEN,
                abi::ACPI,
                1,
                out.as_mut_ptr(),
                32,
                core::ptr::null_mut(),
            ) == -22
            && call(TOKEN, abi::ACPI, 0, out.as_mut_ptr(), 32, &mut needed) == -22
            && call(TOKEN, abi::ACPI, 13, out.as_mut_ptr(), 32, &mut needed) == -22
            && call(
                TOKEN,
                abi::DSM_INTEL_WIFI,
                256,
                out.as_mut_ptr(),
                32,
                &mut needed,
            ) == -22
            && call(TOKEN, abi::UEFI, 18, out.as_mut_ptr(), 32, &mut needed) == -22
            && call(
                TOKEN,
                abi::UEFI,
                1,
                out.as_mut_ptr(),
                abi::MAX_VARIABLE_BYTES + 1,
                &mut needed,
            ) == -22
            && call(TOKEN, abi::ACPI, 1, out.as_mut_ptr(), 32, &mut needed) == -19
    };
    let denied = crate::manifest::Manifest::default();
    if !invalid || crate::symbols::resolve("narf_pci_firmware_query", None, &denied).is_ok() {
        return TestResult::Fail(
            "firmware KABI accepted invalid arguments, foreign token or missing BusDevice",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/pci-firmware",
    export_rejects_unknown_catalog_and_unowned_devices
);
