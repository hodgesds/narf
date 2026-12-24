//! `_OSC` negotiation tests: the pure handshake against scripted
//! firmware answers, then end to end against synthetic PCI roots whose
//! `_OSC` grants everything, keeps AER, fails, is missing, or withholds
//! PCIe Capability control.
//!
//! Linux reference: drivers/acpi/pci_root.c (`acpi_pci_osc_control_set`,
//! `acpi_pci_query_osc`) and drivers/acpi/bus.c (`acpi_run_osc`).

use super::*;
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

fn result(value: Result<(), &'static str>) -> TestResult {
    match value {
        Ok(()) => TestResult::Pass,
        Err(error) => TestResult::Fail(error),
    }
}

fn smoke_pci_osc_negotiation_decisions() -> TestResult {
    result((|| {
        let all = NARF_REQUEST;
        // Firmware echoes the request: one query, one commit, full grant.
        let mut calls = Vec::new();
        let granted = negotiate_with(
            |q, s, c| {
                calls.push((q, s, c));
                Ok((u32::from(q), c))
            },
            NARF_SUPPORT,
            all,
        );
        if granted != OscOutcome::Granted(all) {
            return Err("echoing firmware must grant the full request");
        }
        if calls != [(true, NARF_SUPPORT, all), (false, NARF_SUPPORT, all)] {
            return Err("expected one query then one commit with the same mask");
        }

        // Firmware keeps AER: the query shrinks once, then is stable,
        // and the commit asks only for what was offered.
        let mut commits = Vec::new();
        let no_aer = negotiate_with(
            |q, _, c| {
                if !q {
                    commits.push(c);
                }
                let keep = c & !control::AER;
                let st = if q && keep != c {
                    status::CAPABILITIES_MASKED
                } else {
                    0
                };
                Ok((st, keep))
            },
            NARF_SUPPORT,
            all,
        );
        if no_aer != OscOutcome::Granted(all & !control::AER) {
            return Err("firmware keeping AER must grant the rest");
        }
        if commits != [all & !control::AER] {
            return Err("the commit must ask only for the offered mask");
        }

        // No PCIe Capability control on offer: no commit, firmware keeps it.
        let refused = negotiate_with(
            |q, _, c| {
                if !q {
                    return Err(RunError::Failed);
                }
                Ok((status::CAPABILITIES_MASKED, c & !control::PCIE_CAPABILITY))
            },
            NARF_SUPPORT,
            all,
        );
        if refused != OscOutcome::Refused(all & !control::PCIE_CAPABILITY) {
            return Err("an offer without PCIe Capability control must not commit");
        }
        if refused.control() != 0 {
            return Err("a refusal must leave the OS no control");
        }

        // Request, UUID and revision errors fail the query.
        for st in [
            status::REQUEST_ERROR,
            status::INVALID_UUID,
            status::INVALID_REVISION,
        ] {
            if negotiate_with(|_, _, c| Ok((st, c)), NARF_SUPPORT, all) != OscOutcome::Failed {
                return Err("an error bit on the query must fail");
            }
        }
        // On a commit only an unrecognized UUID fails; masked or
        // request-error bits leave the returned grant in force
        // (Linux `acpi_osc_error_check`).
        for st in [
            status::CAPABILITIES_MASKED,
            status::REQUEST_ERROR,
            status::INVALID_REVISION,
        ] {
            let commit_err = negotiate_with(
                |q, _, c| Ok((if q { 0 } else { st }, c & !control::LTR)),
                NARF_SUPPORT,
                all,
            );
            if commit_err != OscOutcome::Granted(all & !control::LTR) {
                return Err("a commit error bit other than UUID must keep the grant");
            }
        }
        let uuid_commit = negotiate_with(
            |q, _, c| Ok((if q { 0 } else { status::INVALID_UUID }, c)),
            NARF_SUPPORT,
            all,
        );
        if uuid_commit != OscOutcome::Failed {
            return Err("an unrecognized UUID on the commit must fail");
        }

        // A missing method and an evaluation failure.
        if negotiate_with(|_, _, _| Err(RunError::Absent), NARF_SUPPORT, all) != OscOutcome::Absent
        {
            return Err("no _OSC must read as absent");
        }
        if negotiate_with(|_, _, _| Err(RunError::Failed), NARF_SUPPORT, all) != OscOutcome::Failed
        {
            return Err("an evaluation failure must read as failed");
        }

        // Firmware answering with bits the OS never asked for gets them
        // dropped; a commit can't widen the grant either.
        let widened = negotiate_with(|q, _, _| Ok((u32::from(q), u32::MAX)), NARF_SUPPORT, all);
        if widened != OscOutcome::Granted(all) {
            return Err("unrequested bits must never reach the grant");
        }

        // Firmware that keeps shrinking reaches zero.
        let mut left = all;
        let drained = negotiate_with(
            |_, _, c| {
                left = c & (c - 1);
                Ok((status::CAPABILITIES_MASKED, left))
            },
            NARF_SUPPORT,
            all,
        );
        // Linux: nothing left to commit counts as a success (no
        // `no_aspm`), with no control granted.
        if drained != OscOutcome::Granted(0) {
            return Err("an offer drained to zero must succeed with nothing granted");
        }
        // pcie_ports=compat asks for nothing: one query, no commit.
        let mut commits = 0;
        let compat = negotiate_with(
            |q, _, c| {
                commits += u32::from(!q);
                Ok((u32::from(q), c))
            },
            NARF_SUPPORT,
            0,
        );
        if compat != OscOutcome::Granted(0) || commits != 0 {
            return Err("an empty request must query only");
        }

        if !status_ok(true, status::CAPABILITIES_MASKED)
            || status_ok(true, status::REQUEST_ERROR)
            || !status_ok(false, status::REQUEST_ERROR | status::CAPABILITIES_MASKED)
            || status_ok(false, status::INVALID_UUID)
        {
            return Err("status checks drifted from acpi_osc_error_check");
        }

        // Bus range from _CRS: the last bus descriptor with a length,
        // ending at min + length - 1 whatever its Max field says.
        let word =
            |min: u16, max: u16, length: u16| crate::resource::ResourceItem::AddressSpace16 {
                kind: 2,
                flags: 0x0c,
                type_flags: 0,
                granularity: 0,
                min,
                max,
                translation: 0,
                length,
            };
        let crs = [
            word(0, 0xff, 0x40),
            word(0x80, 0x80, 0),
            word(0x10, 0x10, 0x20),
        ];
        if bus_range_from_crs(&crs) != Some((0x10, 0x2f)) {
            return Err("bus range must come from the last non-empty descriptor");
        }
        if bus_range_from_crs(&[word(0, 0xff, 0)]).is_some() {
            return Err("a zero-length bus range must not count");
        }
        Ok(())
    })())
}
kernel_test_in!("aml/pci-osc", smoke_pci_osc_negotiation_decisions);

// ── AML fixture ────────────────────────────────────────────────────

fn package(op: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = op.to_vec();
    let length = body.len() + if body.len() + 1 < 64 { 1 } else { 2 };
    if length < 64 {
        out.push(length as u8);
    } else {
        out.extend_from_slice(&[0x40 | (length & 15) as u8, (length >> 4) as u8]);
    }
    out.extend_from_slice(body);
    out
}
fn device(name: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut inner = name.to_vec();
    inner.extend_from_slice(body);
    package(&[0x5b, 0x82], &inner)
}
fn method(name: &[u8; 4], argc: u8, code: &[u8]) -> Vec<u8> {
    let mut body = name.to_vec();
    body.push(argc);
    body.extend_from_slice(code);
    package(&[0x14], &body)
}
fn buffer(bytes: &[u8]) -> Vec<u8> {
    let mut body = alloc::vec![0x0a, bytes.len() as u8];
    body.extend_from_slice(bytes);
    package(&[0x11], &body)
}
fn name(name: &[u8; 4], value: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![0x08];
    out.extend_from_slice(name);
    out.extend_from_slice(value);
    out
}

/// `CreateDWordField(Arg3, 0, CDW1)` and `CreateDWordField(Arg3, 8, CDW3)`.
fn osc_fields() -> Vec<u8> {
    let mut code = Vec::new();
    for (index, field) in [(0u8, b"CDW1"), (8, b"CDW3")] {
        code.extend_from_slice(&[0x8a, 0x6b, 0x0a, index]);
        code.extend_from_slice(field);
    }
    code
}
/// `And(CDW3, ~bit, CDW3)`.
fn clear_cdw3(bit: u32) -> Vec<u8> {
    let mut code = alloc::vec![0x7b];
    code.extend_from_slice(b"CDW3");
    code.push(0x0c);
    code.extend_from_slice(&(!bit).to_le_bytes());
    code.extend_from_slice(b"CDW3");
    code
}
/// `Or(CDW1, bits, CDW1)`.
fn set_cdw1(bits: u8) -> Vec<u8> {
    let mut code = alloc::vec![0x7d];
    code.extend_from_slice(b"CDW1");
    code.extend_from_slice(&[0x0a, bits]);
    code.extend_from_slice(b"CDW1");
    code
}
const RETURN_ARG3: [u8; 2] = [0xa4, 0x6b];

fn fixture() -> Vec<u8> {
    let mut aml = Vec::new();

    // R0: grants whatever it is asked; _CRS bus range 0x00..=0x7f.
    let mut crs = alloc::vec![0x88, 0x0d, 0x00, 0x02, 0x0c, 0x00];
    for v in [0u16, 0x0000, 0x007f, 0x0000, 0x0080] {
        crs.extend_from_slice(&v.to_le_bytes());
    }
    crs.extend_from_slice(&[0x79, 0x00]);
    let mut body = name(b"_CRS", &buffer(&crs));
    body.extend(method(b"_OSC", 4, &RETURN_ARG3));
    aml.extend(device(b"R0__", &body));

    // R1: keeps AER. If (And(CDW3, 0x08)) { clear it; flag "masked" }.
    let mut code = osc_fields();
    let mut pred = alloc::vec![0x7b];
    pred.extend_from_slice(b"CDW3");
    pred.extend_from_slice(&[0x0a, 0x08, 0x00]);
    pred.extend(clear_cdw3(control::AER));
    pred.extend(set_cdw1(status::CAPABILITIES_MASKED as u8));
    code.extend(package(&[0xa0], &pred));
    code.extend_from_slice(&RETURN_ARG3);
    aml.extend(device(b"R1__", &method(b"_OSC", 4, &code)));

    // R2: reports an _OSC failure.
    let mut code = osc_fields();
    code.extend(set_cdw1(status::REQUEST_ERROR as u8));
    code.extend_from_slice(&RETURN_ARG3);
    aml.extend(device(b"R2__", &method(b"_OSC", 4, &code)));

    // R3: no _OSC; segment 1, _BBN 0x40, no _CRS.
    let mut body = name(b"_SEG", &[0x01]);
    body.extend(name(b"_BBN", &[0x0a, 0x40]));
    aml.extend(device(b"R3__", &body));

    // R4: withholds PCIe Capability control.
    let mut code = osc_fields();
    code.extend(clear_cdw3(control::PCIE_CAPABILITY));
    code.extend(set_cdw1(status::CAPABILITIES_MASKED as u8));
    code.extend_from_slice(&RETURN_ARG3);
    aml.extend(device(b"R4__", &method(b"_OSC", 4, &code)));
    aml
}

fn smoke_pci_osc_aml_roots() -> TestResult {
    // SAFETY: serialized scoped namespace fixture; RAM-only methods.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        crate::__parse_body_for_test(&fixture(), "\\").map_err(|_| "fixture parse")?;

        // Namespace paths drop a NameSeg's trailing `_` padding: Device
        // `R0__` is `\R0`.
        let r0 = negotiate_root("\\R0", NARF_REQUEST).ok_or("R0 skipped")?;
        if r0.outcome != OscOutcome::Granted(NARF_REQUEST) {
            return Err("R0 must grant the full request");
        }
        if (r0.segment, r0.bus_start, r0.bus_end) != (0, 0x00, 0x7f) {
            return Err("R0 must take its bus range from _CRS");
        }

        let r1 = negotiate_root("\\R1", NARF_REQUEST).ok_or("R1 skipped")?;
        if r1.outcome != OscOutcome::Granted(NARF_REQUEST & !control::AER) {
            return Err("R1 must grant everything but AER");
        }
        if (r1.bus_start, r1.bus_end) != (0, 0xff) {
            return Err("R1 has no _CRS or _BBN: bus 0 up to 255");
        }

        if negotiate_root("\\R2", NARF_REQUEST)
            .ok_or("R2 skipped")?
            .outcome
            != OscOutcome::Failed
        {
            return Err("R2's error bit must fail the negotiation");
        }

        let r3 = negotiate_root("\\R3", NARF_REQUEST).ok_or("R3 skipped")?;
        if r3.outcome != OscOutcome::Absent {
            return Err("R3 has no _OSC");
        }
        if (r3.segment, r3.bus_start, r3.bus_end) != (1, 0x40, 0xff) {
            return Err("R3 must fall back to _SEG and _BBN");
        }

        let r4 = negotiate_root("\\R4", NARF_REQUEST).ok_or("R4 skipped")?;
        if r4.outcome != OscOutcome::Refused(NARF_REQUEST & !control::PCIE_CAPABILITY) {
            return Err("R4 must be refused for withholding PCIe Capability control");
        }
        Ok(())
    })())
}
kernel_test_in!("aml/pci-osc", smoke_pci_osc_aml_roots);
