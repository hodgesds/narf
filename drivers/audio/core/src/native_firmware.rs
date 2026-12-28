// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Resolve PCI devices through the ACPI namespace without guessing a laptop model.
use alloc::{format, string::String, vec::Vec};
use narf_aml::{NameValue, Value};
use narf_bus::{BusDevice, BusKind};

pub fn value(path: &str) -> Option<Value> {
    fn convert(v: NameValue) -> Option<Value> {
        Some(match v {
            NameValue::Integer(v) => Value::Integer(v),
            NameValue::String(v) => Value::String(v),
            NameValue::Buffer(v) => Value::Buffer(v),
            NameValue::Package(v) => Value::Package(
                narf_aml::try_shared_vec_of(v.into_iter().map(|item| convert(item).ok_or(())))
                    .ok()?,
            ),
            _ => return None,
        })
    }
    narf_aml::find_node(path)
        .and_then(|n| n.value)
        .and_then(convert)
        .or_else(|| narf_aml::eval::evaluate_method(path, &[]).ok())
}
fn integer(path: &str) -> Option<u64> {
    match value(path)? {
        Value::Integer(v) => Some(v),
        _ => None,
    }
}
/// Match root segment/bus and each bridge's secondary bus before the endpoint.
/// This disambiguates identical device/function numbers on different buses.
pub fn pci_path(device: &BusDevice) -> Option<String> {
    let BusKind::Pcie { addr: target, .. } = device.kind else {
        return None;
    };
    let paths = narf_aml::list_all_device_paths();
    let devices = narf_bus::devices();
    let mut pending = Vec::new();
    for path in &paths {
        let hid = narf_aml::device_hid(path);
        if matches!(hid.as_deref(), Some("PNP0A03" | "PNP0A08"))
            && integer(&format!("{path}._SEG")).unwrap_or(0) == target.segment as u64
        {
            pending.push((
                path.clone(),
                integer(&format!("{path}._BBN")).unwrap_or(0) as u8,
                0u8,
            ));
        }
    }
    while let Some((parent, bus, depth)) = pending.pop() {
        if depth >= 16 {
            continue;
        }
        for path in &paths {
            if path.rsplit_once('.').map(|x| x.0) != Some(parent.as_str()) {
                continue;
            }
            let Some(adr) = integer(&format!("{path}._ADR")) else {
                continue;
            };
            if adr & !0x1f_0007 != 0 {
                continue;
            }
            let slot = (adr >> 16) as u8;
            let function = adr as u8;
            if bus == target.bus && slot == target.device && function == target.function {
                return Some(path.clone());
            }
            for bridge in &devices {
                if let BusKind::Pcie { addr, cfg_phys } = bridge.kind {
                    if addr.segment == target.segment
                        && addr.bus == bus
                        && addr.device == slot
                        && addr.function == function
                        && bridge.id.class >> 8 == 0x0604
                    {
                        // SAFETY: read-only snapshot of enumerated PCI bridge config.
                        let Some(pointer) = narf_bus::ecam::ptr_for(cfg_phys, 0x18) else {
                            continue;
                        };
                        // SAFETY: Pointer addresses the bus-number dword of an enumerated bridge's mapped ECAM.
                        let buses = unsafe { pointer.cast::<u32>().read_volatile() };
                        let secondary = (buses >> 8) as u8;
                        let subordinate = (buses >> 16) as u8;
                        if secondary > bus && target.bus >= secondary && target.bus <= subordinate {
                            pending.push((path.clone(), secondary, depth + 1));
                        }
                    }
                }
            }
        }
    }
    None
}

pub fn acp_dmic_present(device: &BusDevice) -> bool {
    let Some(parent) = pci_path(device) else {
        return false;
    };
    let wov = integer(&format!("{parent}._WOV"));
    if wov == Some(0) {
        return false;
    }
    narf_aml::list_all_device_paths().iter().any(|path| {
        if path.rsplit_once('.').map(|x| x.0) != Some(parent.as_str())
            || integer(&format!("{path}._ADR")) != Some(2)
        {
            return false;
        }
        let Some(Value::Package(dsd)) = value(&format!("{path}._DSD")) else {
            return false;
        };
        dsd_has_dmic(&dsd)
    })
}

/// RT1316 BQ filter parameters from firmware (Linux
/// `rt1316_sdw_parse_dt`: `realtek,bq-params-cnt` +
/// `realtek,bq-params` device properties on the SoundWire slave
/// node). The ACP binding has no per-slave ACPI handle, so the
/// slave nodes are found by scanning the ACP function's ACPI
/// subtree for a `_DSD` carrying both properties; exactly one
/// such node must exist. No node, several nodes, a count that
/// disagrees with the array, or a length that is not a whole
/// number of `(reg_lo, reg_hi, data)` triples all read as no
/// parameters — the Linux `bq_params_cnt == 0` case, never a
/// guessed tuning.
pub fn rt1316_bq_params(device: &BusDevice) -> Vec<u8> {
    let Some(parent) = pci_path(device) else {
        return Vec::new();
    };
    let prefix = format!("{parent}.");
    let mut found: Option<Vec<u8>> = None;
    for path in narf_aml::list_all_device_paths() {
        if !path.starts_with(&prefix) {
            continue;
        }
        let Some(Value::Package(dsd)) = value(&format!("{path}._DSD")) else {
            continue;
        };
        let Some(params) = dsd_bq_params(&dsd) else {
            continue;
        };
        if found.is_some() {
            // Two property nodes under one ACP function: which
            // amp each tunes is unknowable from here.
            return Vec::new();
        }
        found = Some(params);
    }
    found.unwrap_or_default()
}

/// Extract validated BQ triples from one `_DSD` package, if it
/// carries both Realtek properties under the standard
/// device-properties UUID. The array may be a buffer or a
/// package of byte-valued integers (the two ACPI encodings of a
/// `u8` array property); the count may be an integer or a
/// one-element package of one.
fn dsd_bq_params(dsd: &[Value]) -> Option<Vec<u8>> {
    let mut cnt: Option<u64> = None;
    let mut params: Option<Vec<u8>> = None;
    for pair in dsd.chunks_exact(2) {
        let (Value::Buffer(uuid), Value::Package(properties)) = (&pair[0], &pair[1]) else {
            continue;
        };
        if uuid.as_slice()
            != [
                0x14, 0xd8, 0xff, 0xda, 0xba, 0x6e, 0x8c, 0x4d, 0x8a, 0x91, 0xbc, 0x9b, 0xbf, 0x4a,
                0xa3, 0x01,
            ]
        {
            continue;
        }
        for entry in properties {
            let Value::Package(kv) = entry else {
                continue;
            };
            let [Value::String(key), value] = kv.as_slice() else {
                continue;
            };
            match key.as_str() {
                "realtek,bq-params-cnt" => {
                    cnt = match value {
                        Value::Integer(v) => Some(*v),
                        Value::Package(items) => match items.as_slice() {
                            [Value::Integer(v)] => Some(*v),
                            _ => return None,
                        },
                        _ => return None,
                    };
                }
                "realtek,bq-params" => {
                    params = Some(match value {
                        Value::Buffer(bytes) => bytes.iter().copied().collect(),
                        Value::Package(items) => {
                            let mut bytes = Vec::with_capacity(items.len());
                            for item in items {
                                let Value::Integer(v) = item else {
                                    return None;
                                };
                                bytes.push(u8::try_from(*v).ok()?);
                            }
                            bytes
                        }
                        _ => return None,
                    });
                }
                _ => {}
            }
        }
    }
    let params = params?;
    if cnt? != params.len() as u64 || params.len() % 3 != 0 {
        return None;
    }
    Some(params)
}

fn dsd_has_dmic(dsd: &[Value]) -> bool {
    dsd.chunks_exact(2).any(|pair| match (&pair[0], &pair[1]) {
        // Standard ACPI device-properties UUID, in ACPI buffer byte order.
        (Value::Buffer(uuid), Value::Package(properties))
            if uuid.as_slice()
                == [
                    0x14, 0xd8, 0xff, 0xda, 0xba, 0x6e, 0x8c, 0x4d, 0x8a, 0x91, 0xbc, 0x9b, 0xbf,
                    0x4a, 0xa3, 0x01,
                ] =>
        {
            properties.iter().any(|entry| match entry {
                Value::Package(p) => matches!(p.as_slice(),
                    [Value::String(key), Value::Integer(2)] if key == "acp-audio-device-type"),
                _ => false,
            })
        }
        _ => false,
    })
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn native_acp_dmic_properties() -> TestResult {
        let mut properties = alloc::vec![
            Value::Buffer(narf_aml::shared_vec_of([
                0x14, 0xd8, 0xff, 0xda, 0xba, 0x6e, 0x8c, 0x4d, 0x8a, 0x91, 0xbc, 0x9b, 0xbf, 0x4a,
                0xa3, 0x01,
            ])),
            Value::Package(narf_aml::shared_vec_of([Value::Package(
                narf_aml::shared_vec_of([
                    Value::String(narf_aml::SharedString::from("acp-audio-device-type")),
                    Value::Integer(2),
                ])
            )])),
        ];
        if !dsd_has_dmic(&properties) {
            return TestResult::Fail("standard DMIC property");
        }
        properties[0] = Value::Buffer(narf_aml::shared_vec_of([0; 16]));
        if dsd_has_dmic(&properties) || dsd_has_dmic(&properties[..1]) {
            return TestResult::Fail("foreign UUID/malformed _DSD must not enable capture");
        }
        TestResult::Pass
    }
    kernel_test_in!("audio/acp63", native_acp_dmic_properties);

    fn dsd_bq_params_extraction() -> TestResult {
        let uuid = || {
            Value::Buffer(narf_aml::shared_vec_of([
                0x14, 0xd8, 0xff, 0xda, 0xba, 0x6e, 0x8c, 0x4d, 0x8a, 0x91, 0xbc, 0x9b, 0xbf, 0x4a,
                0xa3, 0x01,
            ]))
        };
        let dsd = |cnt: Value, params: Value| {
            alloc::vec![
                uuid(),
                Value::Package(narf_aml::shared_vec_of([
                    Value::Package(narf_aml::shared_vec_of([
                        Value::String(narf_aml::SharedString::from("realtek,bq-params-cnt")),
                        cnt,
                    ])),
                    Value::Package(narf_aml::shared_vec_of([
                        Value::String(narf_aml::SharedString::from("realtek,bq-params")),
                        params,
                    ])),
                ])),
            ]
        };
        // Buffer encoding, count agreeing, whole triples.
        let good = dsd(
            Value::Integer(6),
            Value::Buffer(narf_aml::shared_vec_of([
                0x04, 0x30, 0xa0, 0x10, 0xc0, 0x5a,
            ])),
        );
        if dsd_bq_params(&good) != Some(alloc::vec![0x04, 0x30, 0xa0, 0x10, 0xc0, 0x5a]) {
            return TestResult::Fail("BQ buffer property extraction");
        }
        // Package-of-integers encoding, packaged count.
        let packaged = dsd(
            Value::Package(narf_aml::shared_vec_of([Value::Integer(3)])),
            Value::Package(narf_aml::shared_vec_of([
                Value::Integer(0x04),
                Value::Integer(0x30),
                Value::Integer(0xa0),
            ])),
        );
        if dsd_bq_params(&packaged) != Some(alloc::vec![0x04, 0x30, 0xa0]) {
            return TestResult::Fail("BQ package property extraction");
        }
        // Count disagreement, partial triple, oversized element,
        // and a foreign UUID all fail closed.
        let bad_cnt = dsd(
            Value::Integer(3),
            Value::Buffer(narf_aml::shared_vec_of([1, 2, 3, 4, 5, 6])),
        );
        let partial = dsd(
            Value::Integer(4),
            Value::Buffer(narf_aml::shared_vec_of([1, 2, 3, 4])),
        );
        let oversized = dsd(
            Value::Integer(3),
            Value::Package(narf_aml::shared_vec_of([
                Value::Integer(0x100),
                Value::Integer(0),
                Value::Integer(0),
            ])),
        );
        let mut foreign = good.clone();
        foreign[0] = Value::Buffer(narf_aml::shared_vec_of([0; 16]));
        if dsd_bq_params(&bad_cnt).is_some()
            || dsd_bq_params(&partial).is_some()
            || dsd_bq_params(&oversized).is_some()
            || dsd_bq_params(&foreign).is_some()
        {
            return TestResult::Fail("malformed BQ properties must fail closed");
        }
        TestResult::Pass
    }
    kernel_test_in!("audio/acp63", dsd_bq_params_extraction);
}
