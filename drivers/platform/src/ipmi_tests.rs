// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke for the KCS system interface against a BMC model, the
//! interface discovery decoders and the IPMI OpRegion handler.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_aml::oregion::{
    FieldAccessAttrib, OpRegionInfo, RegionSpace, SerialAccess, IPMI_BUFFER_SIZE,
};
use narf_aml::resource::ResourceItem;
use narf_firmware_smbios::SmbiosIpmiDevice;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

/// The BMC side of a KCS interface, answering at once (IBF never
/// stays set).
#[derive(Default)]
struct ModelState {
    state: u8,
    obf: bool,
    out: u8,
    req: Vec<u8>,
    write_end: bool,
    rsp: Vec<u8>,
    rsp_pos: usize,
    requests: Vec<Vec<u8>>,
    /// WRITE_STARTs to answer with the ERROR state.
    inject_errors: u32,
    aborts: u32,
    abort_phase: u8,
    absent: bool,
}

struct Model(IrqSafeSpinLock<ModelState>);

impl Default for Model {
    fn default() -> Self {
        Self(IrqSafeSpinLock::new(ModelState::default()))
    }
}

/// The BMC's answer to a request (NetFn/LUN, command, data...).
fn respond(req: &[u8]) -> Vec<u8> {
    let netfn = req[0] >> 2;
    let cmd = req[1];
    let head = |cc: u8| vec![(netfn | 1) << 2, cmd, cc];
    match (netfn, cmd) {
        // Get Device ID: device 0x20, revision 1, firmware 2.15.
        (0x06, 0x01) => {
            let mut r = head(0);
            r.extend_from_slice(&[0x20, 0x81, 0x02, 0x15, 0x02, 0x9F]);
            r
        }
        // An OEM command that echoes its data.
        (0x30, 0x42) => {
            let mut r = head(0);
            r.extend_from_slice(&req[2..]);
            r
        }
        // A command the BMC times out internally.
        (0x0A, 0x10) => head(IPMI_CC_TIMEOUT),
        // A BMC answering with the wrong command code.
        _ => vec![(netfn | 1) << 2, cmd.wrapping_add(1), 0],
    }
}

impl KcsIo for Arc<Model> {
    fn status(&self) -> u8 {
        let m = self.0.lock();
        if m.absent {
            return 0xFF;
        }
        (m.state << 6) | u8::from(m.obf)
    }

    fn command(&self, code: u8) {
        let mut m = self.0.lock();
        match code {
            KCS_WRITE_START if m.inject_errors > 0 => {
                m.inject_errors -= 1;
                m.state = 3;
            }
            KCS_WRITE_START => {
                m.state = STATE_WRITE;
                m.req.clear();
                m.write_end = false;
            }
            KCS_WRITE_END => m.write_end = true,
            KCS_GET_STATUS_ABORT => {
                m.aborts += 1;
                m.state = STATE_WRITE;
                m.abort_phase = 1;
            }
            _ => {}
        }
    }

    fn data_in(&self) -> u8 {
        let mut m = self.0.lock();
        m.obf = false;
        m.out
    }

    fn data_out(&self, value: u8) {
        let mut m = self.0.lock();
        if m.abort_phase == 1 {
            // The abort's status byte.
            m.state = STATE_READ;
            m.out = 0;
            m.obf = true;
            m.abort_phase = 2;
            return;
        }
        if m.abort_phase == 2 && value == KCS_READ_BYTE {
            m.state = STATE_IDLE;
            m.out = 0;
            m.obf = true;
            m.abort_phase = 0;
            return;
        }
        match m.state {
            STATE_WRITE => {
                m.req.push(value);
                if m.write_end {
                    let req = core::mem::take(&mut m.req);
                    m.rsp = respond(&req);
                    m.requests.push(req);
                    m.state = STATE_READ;
                    m.out = m.rsp[0];
                    m.rsp_pos = 1;
                    m.obf = true;
                }
            }
            STATE_READ if value == KCS_READ_BYTE => {
                if m.rsp_pos < m.rsp.len() {
                    m.out = m.rsp[m.rsp_pos];
                    m.rsp_pos += 1;
                } else {
                    m.state = STATE_IDLE;
                    m.out = 0;
                }
                m.obf = true;
            }
            _ => {}
        }
    }
}

fn check(ok: bool, what: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(what)
}

fn region() -> OpRegionInfo {
    OpRegionInfo {
        path: narf_lib::tcb_arena::TcbString::copy_from_str("\\_SB.BMC0.IPMR"),
        space: RegionSpace::Ipmi,
        offset: 0,
        length: 0x10000,
    }
}

fn write_access(address: u64) -> SerialAccess {
    SerialAccess {
        write: true,
        address,
        attrib: FieldAccessAttrib::default(),
    }
}

fn discovery() -> Result<(), &'static str> {
    let io = |min: u16| ResourceItem::Io {
        info: 1,
        min,
        max: min,
        alignment: 1,
        length: 1,
    };
    check(
        ports_from_resources(&[io(0xCA2), io(0xCA3)])
            == Some(PortKcs {
                base: 0xCA2,
                spacing: 1,
            }),
        "_CRS with two byte ports",
    )?;
    check(
        ports_from_resources(&[
            ResourceItem::FixedIo {
                base: 0xCA8,
                length: 1,
            },
            ResourceItem::FixedIo {
                base: 0xCAC,
                length: 1,
            },
        ]) == Some(PortKcs {
            base: 0xCA8,
            spacing: 4,
        }),
        "_CRS spacing from the second port",
    )?;
    check(
        ports_from_resources(&[io(0xCA2)])
            == Some(PortKcs {
                base: 0xCA2,
                spacing: 1,
            }),
        "_CRS with one port uses byte spacing",
    )?;
    check(ports_from_resources(&[]).is_none(), "_CRS with no ports")?;

    let rec = |interface_type: u8, base_address: u64, base_modifier: u8| SmbiosIpmiDevice {
        interface_type,
        base_address,
        base_modifier,
        ..SmbiosIpmiDevice::ZERO
    };
    check(
        ports_from_smbios(&rec(1, 0xCA3, 0x40))
            == Some(PortKcs {
                base: 0xCA2,
                spacing: 4,
            }),
        "type 38 I/O with 32-bit spacing",
    )?;
    check(
        ports_from_smbios(&rec(1, 0xCA3, 0x10))
            == Some(PortKcs {
                base: 0xCA3,
                spacing: 1,
            }),
        "type 38 odd address bit",
    )?;
    check(
        ports_from_smbios(&rec(1, 0xCA2, 0))
            == Some(PortKcs {
                base: 0xCA2,
                spacing: 1,
            }),
        "short type 38 record is I/O",
    )?;
    check(
        ports_from_smbios(&rec(1, 0xFED4_0000, 0x80)).is_none(),
        "memory-mapped KCS refused",
    )?;
    check(ports_from_smbios(&rec(3, 0xE5, 0)).is_none(), "BT refused")?;
    check(
        ports_from_smbios(&rec(1, 0, 0)).is_none(),
        "zero address refused",
    )?;
    Ok(())
}

fn transactions(model: &Arc<Model>, bmc: &Bmc) -> Result<(), &'static str> {
    // Get Device ID: completion code, then the identity.
    let id = bmc
        .request(0x06, 0x01, &[])
        .map_err(|_| "Get Device ID failed")?;
    check(
        id.data == [0, 0x20, 0x81, 0x02, 0x15, 0x02, 0x9F],
        "Get Device ID response",
    )?;
    check(
        model.0.lock().requests.last() == Some(&vec![0x18, 0x01]),
        "request bytes on the wire",
    )?;

    // A BMC that comes up in the error state is aborted and retried.
    model.0.lock().inject_errors = 1;
    check(bmc.request(0x06, 0x01, &[]).is_ok(), "retry after abort")?;
    check(model.0.lock().aborts == 1, "one abort")?;
    // One that never leaves it is given up on.
    model.0.lock().inject_errors = 3;
    check(
        bmc.request(0x06, 0x01, &[]) == Err(KcsError::Hosed),
        "hosed after the retries",
    )?;
    {
        let mut m = model.0.lock();
        m.inject_errors = 0;
        m.state = STATE_IDLE;
        m.obf = false;
    }
    check(
        bmc.request(0x32, 0x00, &[]).map(|r| r.data) == Ok(vec![IPMI_CC_UNSPECIFIED]),
        "mismatched response becomes 0xFF",
    )?;
    Ok(())
}

fn opregion(model: &Arc<Model>) -> Result<(), &'static str> {
    // OEM request: NetFn 0x30, command 0x42, two data bytes.
    let mut b = vec![0u8; IPMI_BUFFER_SIZE];
    b[1] = 2;
    b[2] = 0xAA;
    b[3] = 0xBB;
    region_handler(&region(), write_access(0x3042), &mut b).map_err(|_| "OEM write failed")?;
    check(
        b[..5] == [ACPI_IPMI_OK, 3, 0, 0xAA, 0xBB],
        "OEM response buffer",
    )?;
    check(
        model.0.lock().requests.last() == Some(&vec![0xC0, 0x42, 0xAA, 0xBB]),
        "OEM request on the wire",
    )?;

    // A lone timeout completion code is the timeout status.
    let mut b = vec![0u8; IPMI_BUFFER_SIZE];
    region_handler(&region(), write_access(0x0A10), &mut b).map_err(|_| "timeout write failed")?;
    check(b[0] == ACPI_IPMI_TIMEOUT, "timeout status")?;
    // A garbled response is "unknown".
    let mut b = vec![0u8; IPMI_BUFFER_SIZE];
    region_handler(&region(), write_access(0x3200), &mut b).map_err(|_| "bad write failed")?;
    check(b[0] == ACPI_IPMI_UNKNOWN, "unknown status")?;

    // Reads are not part of the protocol; nor is an over-long request.
    let mut b = vec![0u8; IPMI_BUFFER_SIZE];
    let read = SerialAccess {
        write: false,
        ..write_access(0x0601)
    };
    check(
        region_handler(&region(), read, &mut b).is_err(),
        "read refused",
    )?;
    b[1] = 65;
    check(
        region_handler(&region(), write_access(0x0601), &mut b).is_err(),
        "over-long request refused",
    )?;
    Ok(())
}

fn smoke_ipmi_kcs_and_opregion() -> TestResult {
    let r = (|| {
        discovery()?;
        let absent = Arc::new(Model::default());
        absent.0.lock().absent = true;
        let mut rsp = [0u8; 8];
        check(
            kcs_transaction(&absent, &[0x18, 0x01], &mut rsp) == Err(KcsError::NotPresent),
            "all-ones status is no BMC",
        )?;

        let model = Arc::new(Model::default());
        let bmc = Arc::new(Bmc::new(Box::new(model.clone())));
        transactions(&model, &bmc)?;
        let previous = __set_bmc_for_test(Some(bmc));
        let r = opregion(&model);
        __set_bmc_for_test(previous);
        r
    })();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

kernel_test_in!("drivers-platform-ipmi", smoke_ipmi_kcs_and_opregion);
