// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for UCSI's USB Power Delivery objects: GET_PDOS (its encoding,
//! the second read past four PDOs, the feature bit, PPM errors), the
//! partner's PDOs read once per PD connection, and the connector's and
//! partner's `pd<N>` objects, capabilities and links through connect and
//! disconnect.
//!
//! Expected values follow `drivers/usb/typec/ucsi/ucsi.c`
//! (`ucsi_read_pdos`, `ucsi_get_pdos`, `ucsi_get_pd_caps`,
//! `ucsi_register_device_pdos`, `ucsi_register_partner_pdos`,
//! `ucsi_unregister_partner`) and `drivers/usb/typec/ucsi/ucsi.h`.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_drivers_extcon::typec::usb_power_delivery::{
    typec_partner_usb_power_delivery, typec_port_usb_power_delivery, UsbPowerDelivery,
};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::typec_devices::UCSI_PWR_OPMODE_PD;
use crate::ucsi_pd::{objects, ucsi_cmd_get_pdos, UcsiPdos, UCSI_CAP_PDO_DETAILS};

const PPM: &str = "\\_SB.UPDT";

/// `PDO_FIXED(5000, 3000, DUAL_ROLE | USB_COMM | DATA_SWAP)`.
const SRC_FIXED_5V: u32 = 0x2601_912c;
/// `PDO_FIXED(9000, 3000, 0)`.
const SRC_FIXED_9V: u32 = 0x0002_d12c;
/// `PDO_VAR(5000, 20000, 3000)`.
const SRC_VAR: u32 = 0x9901_912c;
/// `PDO_PPS_APDO(3300, 21000, 3000)`.
const SRC_PPS: u32 = 0xc1a4_213c;
/// `PDO_FIXED(5000, 900, HIGHER_CAP)`.
const SNK_FIXED_5V: u32 = 0x1001_905a;

/// A PPM answering GET_PDOS from per-recipient, per-role lists (`None`:
/// a PPM error) and refusing every other command.
struct Pdos {
    writes: Vec<u64>,
    cci: u32,
    reply: Vec<u8>,
    /// `[partner][source]`.
    lists: [[Option<Vec<u32>>; 2]; 2],
}

impl Transport for Pdos {
    fn version(&mut self) -> Result<u16, Error> {
        Ok(0x0120)
    }
    fn cci(&mut self) -> Result<u32, Error> {
        Ok(self.cci)
    }
    fn message(&mut self, data: &mut [u8]) -> Result<(), Error> {
        data.copy_from_slice(&self.reply[..data.len()]);
        Ok(())
    }
    fn control(&mut self, command: u64) -> Result<(), Error> {
        self.writes.push(command);
        if command & 0xff == 4 {
            self.cci = ACK_COMPLETE;
            return Ok(());
        }
        if command & 0xff != 0x10 {
            self.cci = COMPLETE | NOT_SUPPORTED;
            return Ok(());
        }
        let partner = ((command >> 23) & 1) as usize;
        let offset = ((command >> 24) & 0xff) as usize;
        // NUM_PDOS is bits 33:32; bit 34 is SRC_PDOS, decoded below.
        let num = ((command >> 32) & 0x3) as usize + 1;
        let source = ((command >> 34) & 1) as usize;
        match &self.lists[partner][source] {
            None => self.cci = COMPLETE | ERROR,
            Some(list) => {
                let end = (offset + num).min(list.len());
                self.reply = list[offset.min(end)..end]
                    .iter()
                    .flat_map(|p| p.to_le_bytes())
                    .collect();
                self.cci = COMPLETE | ((self.reply.len() as u32) << 8);
            }
        }
        Ok(())
    }
}

fn ppm(features: u16) -> Ppm<Pdos> {
    let mut ppm = Ppm::new(Pdos {
        writes: Vec::new(),
        cci: 0,
        reply: Vec::new(),
        lists: Default::default(),
    })
    .unwrap();
    ppm.healthy = true;
    ppm.features = features;
    ppm
}

/// The GET_PDOS commands of a read, without their ACKs.
fn get_pdos_writes(ppm: &Ppm<Pdos>) -> Vec<u64> {
    ppm.io
        .writes
        .iter()
        .copied()
        .filter(|w| w & 0xff == 0x10)
        .collect()
}

/// `ucsi_read_pdos`' command, `ucsi_get_pdos`' second read when four came
/// back, nothing without `UCSI_CAP_PDO_DETAILS`, and a PPM error on either
/// read failing the whole read.
fn smoke_ucsi_get_pdos() -> TestResult {
    let r = (|| {
        // UCSI_COMMAND(GET_PDOS) | CONNECTOR_NUMBER(1) | NUM_PDOS(3) |
        // SRC_PDOS, then PDO_OFFSET(4) | NUM_PDOS(2).
        if ucsi_cmd_get_pdos(1, false, 0, 4, true) != 0x7_0001_0010
            || ucsi_cmd_get_pdos(1, false, 4, 3, true) != 0x6_0401_0010
            || ucsi_cmd_get_pdos(2, true, 0, 4, false) != 0x3_0082_0010
        {
            return Err("GET_PDOS encoding wrong");
        }
        let mut p = ppm(0);
        p.io.lists[0][1] = Some(vec![SRC_FIXED_5V]);
        if narf_scheduler::block_on_spin(p.get_pdos(1, false, true)) != Ok(Some(Vec::new()))
            || !p.io.writes.is_empty()
        {
            return Err("no PDO details must read nothing");
        }

        let six = vec![
            SRC_FIXED_5V,
            SRC_FIXED_9V,
            SRC_FIXED_9V,
            SRC_FIXED_9V,
            SRC_VAR,
            SRC_PPS,
        ];
        let mut p = ppm(UCSI_CAP_PDO_DETAILS);
        p.io.lists[0][1] = Some(six.clone());
        if narf_scheduler::block_on_spin(p.get_pdos(1, false, true)) != Ok(Some(six))
            || get_pdos_writes(&p)
                != [
                    ucsi_cmd_get_pdos(1, false, 0, 4, true),
                    ucsi_cmd_get_pdos(1, false, 4, 3, true),
                ]
        {
            return Err("six PDOs must take two reads");
        }

        let mut p = ppm(UCSI_CAP_PDO_DETAILS);
        let four = vec![SRC_FIXED_5V, SRC_FIXED_9V, SRC_VAR, SRC_PPS];
        p.io.lists[0][1] = Some(four.clone());
        if narf_scheduler::block_on_spin(p.get_pdos(1, false, true)) != Ok(Some(four))
            || get_pdos_writes(&p).len() != 2
        {
            return Err("four PDOs must still try the rest");
        }

        let mut p = ppm(UCSI_CAP_PDO_DETAILS);
        p.io.lists[1][0] = Some(vec![SNK_FIXED_5V]);
        if narf_scheduler::block_on_spin(p.get_pdos(2, true, false)) != Ok(Some(vec![SNK_FIXED_5V]))
            || get_pdos_writes(&p) != [ucsi_cmd_get_pdos(2, true, 0, 4, false)]
        {
            return Err("partner sink PDOs wrong");
        }
        if narf_scheduler::block_on_spin(p.get_pdos(2, false, false)) != Ok(None) || !p.healthy {
            return Err("a PPM error must leave the PDOs unread and the PPM usable");
        }
        Ok(())
    })();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers/usbpd/ucsi-pd", smoke_ucsi_get_pdos);

/// The partner's PDOs are read when a connection reaches a PD contract
/// (source, then sink), once per connection, forgotten at disconnect, and
/// a failed source read skips the sink read.
fn smoke_ucsi_partner_pdos_per_connection() -> TestResult {
    let r = (|| {
        let mut p = ppm(UCSI_CAP_PDO_DETAILS);
        p.io.lists[1][1] = Some(vec![SRC_FIXED_5V, SRC_PPS]);
        p.io.lists[1][0] = Some(vec![SNK_FIXED_5V]);
        let mut port = Connector::new(PPM, 1);
        port.connected = true;
        port.power_mode = 1;
        narf_scheduler::block_on_spin(p.refresh_details(&mut port, (false, 0)))
            .map_err(|_| "refresh failed")?;
        if port.partner_pdos.is_some() || !get_pdos_writes(&p).is_empty() {
            return Err("no PD contract, no partner PDOs");
        }
        port.power_mode = UCSI_PWR_OPMODE_PD;
        narf_scheduler::block_on_spin(p.refresh_details(&mut port, (true, 1)))
            .map_err(|_| "refresh failed")?;
        let want = UcsiPdos {
            source: Some(vec![SRC_FIXED_5V, SRC_PPS]),
            sink: Some(vec![SNK_FIXED_5V]),
        };
        if port.partner_pdos.as_ref() != Some(&want)
            || get_pdos_writes(&p)
                != [
                    ucsi_cmd_get_pdos(1, true, 0, 4, true),
                    ucsi_cmd_get_pdos(1, true, 0, 4, false),
                ]
        {
            return Err("partner PDOs not read source then sink");
        }
        narf_scheduler::block_on_spin(p.refresh_details(&mut port, (true, UCSI_PWR_OPMODE_PD)))
            .map_err(|_| "refresh failed")?;
        if get_pdos_writes(&p).len() != 2 {
            return Err("partner PDOs read twice in one connection");
        }
        port.connected = false;
        narf_scheduler::block_on_spin(p.refresh_details(&mut port, (true, UCSI_PWR_OPMODE_PD)))
            .map_err(|_| "refresh failed")?;
        if port.partner_pdos.is_some() {
            return Err("disconnect must forget the partner PDOs");
        }
        p.io.lists[1][1] = None;
        port.connected = true;
        narf_scheduler::block_on_spin(p.refresh_details(&mut port, (false, 0)))
            .map_err(|_| "refresh failed")?;
        if port.partner_pdos
            != Some(UcsiPdos {
                source: None,
                sink: None,
            })
            || get_pdos_writes(&p).len() != 3
        {
            return Err("a failed source read must skip the sink read");
        }
        Ok(())
    })();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/usbpd/ucsi-pd",
    smoke_ucsi_partner_pdos_per_connection
);

fn reset() {
    crate::ucsi::__reset_for_test();
    narf_drivers_extcon::class::__reset_for_test();
    narf_drivers_extcon::typec_class::__reset_for_test();
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

fn children(pd: &UsbPowerDelivery, caps: &str) -> Vec<String> {
    pd.kobject()
        .get_child(caps)
        .map(|n| sorted(n.child_names()))
        .unwrap_or_default()
}

fn same(a: Option<Arc<UsbPowerDelivery>>, b: &Arc<UsbPowerDelivery>) -> bool {
    a.is_some_and(|a| Arc::ptr_eq(&a, b))
}

/// The connector's `pd<N>` with the PPM's PD revision, its source and
/// sink capabilities and the port's link, once; a PD partner's own object
/// with its capabilities and link, gone at disconnect; a failed partner
/// source read leaving an object with no capabilities and no link, a
/// failed sink read one with source capabilities and no link.
fn smoke_ucsi_pd_objects_follow_connection() -> TestResult {
    reset();
    let r = (|| {
        let mut c = Connector::new(PPM, 1);
        c.available = true;
        c.ppm_version = 0x0120;
        c.ppm_features = UCSI_CAP_PDO_DETAILS;
        c.typec_version = 0x0120;
        c.pd_version = 0x0300;
        c.capability = (1 << 2) | (1 << 5) | (1 << 6);
        c.port_pdos = UcsiPdos {
            source: Some(vec![SRC_FIXED_5V]),
            sink: Some(vec![SNK_FIXED_5V, SRC_VAR]),
        };
        crate::ucsi::publish_for_test(&c);
        let typec = crate::ucsi::typec_for_test(PPM, 1).ok_or("UCSI connector not created")?;
        let (pd, partner) = objects(&typec);
        let pd = pd.ok_or("connector has no PD object")?;
        if partner.is_some()
            || pd.name() != "pd0"
            || pd.kobject().attr_show("revision").as_deref() != Some("3.0\n")
            || pd.kobject().attr_show("version").is_some()
            || sorted(pd.kobject().child_names()) != ["sink-capabilities", "source-capabilities"]
            || children(&pd, "source-capabilities") != ["1:fixed_supply"]
            || children(&pd, "sink-capabilities") != ["1:fixed_supply", "2:variable_supply"]
            || !same(typec_port_usb_power_delivery(&typec), &pd)
        {
            return Err("connector PD object, capabilities or port link wrong");
        }
        crate::ucsi::publish_for_test(&c);
        if !objects(&typec).0.is_some_and(|p| Arc::ptr_eq(&p, &pd)) {
            return Err("connector PD object registered twice");
        }

        c.connected = true;
        c.partner_type = 2;
        c.power_mode = UCSI_PWR_OPMODE_PD;
        c.partner_pdos = Some(UcsiPdos {
            source: Some(vec![SRC_FIXED_5V, SRC_PPS]),
            sink: Some(vec![SNK_FIXED_5V]),
        });
        crate::ucsi::publish_for_test(&c);
        let ppd = objects(&typec).1.ok_or("PD partner has no PD object")?;
        if ppd.name() != "pd1"
            || ppd.kobject().get_symlink("device").as_deref() != Some("../../port0-partner")
            || children(&ppd, "source-capabilities") != ["1:fixed_supply", "2:programmable_supply"]
            || children(&ppd, "sink-capabilities") != ["1:fixed_supply"]
            || !same(typec_partner_usb_power_delivery(&typec), &ppd)
        {
            return Err("partner PD object, capabilities or link wrong");
        }

        c.connected = false;
        c.power_mode = 1;
        c.partner_pdos = None;
        crate::ucsi::publish_for_test(&c);
        if objects(&typec).1.is_some()
            || ppd.is_registered()
            || typec_partner_usb_power_delivery(&typec).is_some()
            || !pd.is_registered()
            || !same(typec_port_usb_power_delivery(&typec), &pd)
        {
            return Err("disconnect must remove the partner's object only");
        }

        // A failed source read: the object, no capabilities, no link.
        c.connected = true;
        c.power_mode = UCSI_PWR_OPMODE_PD;
        c.partner_pdos = Some(UcsiPdos {
            source: None,
            sink: None,
        });
        crate::ucsi::publish_for_test(&c);
        let failed = objects(&typec).1.ok_or("partner object missing")?;
        if failed.name() != "pd1"
            || !failed.kobject().child_names().is_empty()
            || typec_partner_usb_power_delivery(&typec).is_some()
        {
            return Err("a failed source read must stop before the capabilities");
        }

        // A failed sink read: source capabilities, no link.
        c.connected = false;
        c.partner_pdos = None;
        crate::ucsi::publish_for_test(&c);
        c.connected = true;
        c.partner_pdos = Some(UcsiPdos {
            source: Some(vec![SRC_FIXED_5V]),
            sink: None,
        });
        crate::ucsi::publish_for_test(&c);
        let half = objects(&typec).1.ok_or("partner object missing")?;
        if sorted(half.kobject().child_names()) != ["source-capabilities"]
            || typec_partner_usb_power_delivery(&typec).is_some()
        {
            return Err("a failed sink read must stop before the link");
        }
        Ok(())
    })();
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/usbpd/ucsi-pd",
    smoke_ucsi_pd_objects_follow_connection
);
