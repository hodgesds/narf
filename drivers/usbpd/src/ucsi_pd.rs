// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB Power Delivery objects of UCSI connectors and their partners.
//!
//! Each connector gets a `pd<N>` object when it first registers, with the
//! PPM's PD revision. Its source and sink capabilities are the
//! connector's own PDOs, read at init. The port links to it. A partner
//! under a PD contract gets its own object under the partner, once per
//! connection, with the partner's source and sink PDOs. The partner links
//! to it. At disconnect the partner's link and object go before the
//! partner's alternate modes, its cable and the partner itself.
//!
//! The PDOs come from GET_PDOS, four at a time ([`UCSI_MAX_PDOS`]), up to
//! seven, only with [`UCSI_CAP_PDO_DETAILS`] ([`crate::ucsi::Ppm`] reads
//! them). A role with no PDOs has no capabilities directory. A failed
//! read leaves the connector's capabilities for that role out. For the
//! partner it stops the registration there, as in Linux: a failed source
//! read leaves the object with no capabilities and no link; a failed sink
//! read leaves the source capabilities and no link.
//!
//! Linux ref: `drivers/usb/typec/ucsi/ucsi.c` (`ucsi_read_pdos`,
//! `ucsi_get_pdos`, `ucsi_get_pd_caps`, `ucsi_register_device_pdos`,
//! `ucsi_register_partner_pdos`, `ucsi_unregister_partner_pdos`,
//! `ucsi_unregister_partner`, `ucsi_register_port`,
//! `ucsi_pwr_opmode_change`, `ucsi_handle_connector_change`).
//!
//! LINUX-GAP: the partner's PDOs are read when its PD contract is seen.
//! Linux reads them one second later, from a partner task. The PPM's
//! Get PDOs answer is the same either way. Neither reads them again for
//! the same connection.

extern crate alloc;

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use narf_drivers_extcon::typec::devices::TypecRole;
use narf_drivers_extcon::typec::usb_power_delivery::{
    typec_partner_set_usb_power_delivery, typec_partner_usb_power_delivery_register,
    typec_port_set_usb_power_delivery, usb_power_delivery_register,
    usb_power_delivery_register_capabilities, usb_power_delivery_unregister,
    usb_power_delivery_unregister_capabilities, UsbPowerDelivery, UsbPowerDeliveryCapabilities,
    UsbPowerDeliveryDesc,
};
use narf_drivers_extcon::typec::TypecConnector;
use narf_lib::sync::IrqSafeSpinLock;

use crate::ucsi::Connector;

/// `UCSI_GET_PDOS`.
pub(crate) const UCSI_GET_PDOS: u64 = 0x10;
/// `UCSI_MAX_PDOS`: the PDOs one GET_PDOS returns.
pub(crate) const UCSI_MAX_PDOS: usize = 4;
/// `UCSI_CAP_PDO_DETAILS`.
pub const UCSI_CAP_PDO_DETAILS: u16 = 1 << 4;

/// One recipient's PDOs, per role (`ucsi_get_pdos`): the PDOs read (empty
/// without [`UCSI_CAP_PDO_DETAILS`]), or `None` when GET_PDOS failed or
/// was not sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UcsiPdos {
    pub source: Option<Vec<u32>>,
    pub sink: Option<Vec<u32>>,
}

/// `GET_PDOS` for connector `number`: `partner` or the connector, `source`
/// or sink PDOs, `num` of them from `offset` (`ucsi_read_pdos`).
pub(crate) const fn ucsi_cmd_get_pdos(
    number: u8,
    partner: bool,
    offset: usize,
    num: usize,
    source: bool,
) -> u64 {
    UCSI_GET_PDOS
        | (number as u64) << 16
        | (partner as u64) << 23
        | (offset as u64) << 24
        | ((num as u64).saturating_sub(1)) << 32
        | if source { 1 << 34 } else { 0 }
}

/// The PD objects of one connector (`ucsi_connector.pd`,
/// `.port_source_caps`, `.port_sink_caps`, `.partner_pd`,
/// `.partner_source_caps`, `.partner_sink_caps`).
#[derive(Debug, Default)]
struct UcsiPd {
    pd: Option<Arc<UsbPowerDelivery>>,
    port_source_caps: Option<Arc<UsbPowerDeliveryCapabilities>>,
    port_sink_caps: Option<Arc<UsbPowerDeliveryCapabilities>>,
    partner_pd: Option<Arc<UsbPowerDelivery>>,
    partner_source_caps: Option<Arc<UsbPowerDeliveryCapabilities>>,
    partner_sink_caps: Option<Arc<UsbPowerDeliveryCapabilities>>,
}

type Entry = (Weak<TypecConnector>, UcsiPd);

static PDS: IrqSafeSpinLock<Vec<Entry>> = IrqSafeSpinLock::new(Vec::new());

/// Run `f` on the connector's entry (created on first use).
fn with_entry<R>(typec: &Arc<TypecConnector>, f: impl FnOnce(&mut UcsiPd) -> R) -> R {
    let mut pds = PDS.lock();
    pds.retain(|(w, _)| w.strong_count() > 0);
    let key = Arc::downgrade(typec);
    let i = match pds.iter().position(|(w, _)| w.ptr_eq(&key)) {
        Some(i) => i,
        None => {
            pds.push((key, UcsiPd::default()));
            pds.len() - 1
        }
    };
    f(&mut pds[i].1)
}

/// `ucsi_get_pd_caps`' registration: capabilities for a role whose PDOs
/// were read, none for a role without PDOs.
fn register_caps(
    pd: &Arc<UsbPowerDelivery>,
    role: TypecRole,
    pdos: &[u32],
) -> Result<Option<Arc<UsbPowerDeliveryCapabilities>>, i64> {
    if pdos.is_empty() {
        return Ok(None);
    }
    usb_power_delivery_register_capabilities(pd, role, pdos).map(Some)
}

/// `ucsi_register_device_pdos`: the connector's object, its capabilities
/// and the port's link, once.
pub fn ucsi_register_device_pdos(typec: &Arc<TypecConnector>, c: &Connector) {
    if with_entry(typec, |e| e.pd.is_some()) {
        return;
    }
    let pd = usb_power_delivery_register(
        None,
        UsbPowerDeliveryDesc {
            revision: c.pd_version,
            version: 0,
        },
    );
    let source = c
        .port_pdos
        .source
        .as_deref()
        .and_then(|p| register_caps(&pd, TypecRole::Source, p).ok().flatten());
    let sink = c
        .port_pdos
        .sink
        .as_deref()
        .and_then(|p| register_caps(&pd, TypecRole::Sink, p).ok().flatten());
    with_entry(typec, |e| {
        e.pd = Some(pd.clone());
        e.port_source_caps = source;
        e.port_sink_caps = sink;
    });
    let _ = typec_port_set_usb_power_delivery(typec, Some(&pd));
}

/// `ucsi_register_partner_pdos`: once per connection, after the partner's
/// PDOs are read, the partner's object, its source then sink capabilities
/// and the partner's link. A failed read stops it there.
pub fn ucsi_register_partner_pdos(typec: &Arc<TypecConnector>, c: &Connector) {
    let Some(pdos) = c.partner_pdos.as_ref() else {
        return;
    };
    if with_entry(typec, |e| e.partner_pd.is_some()) {
        return;
    }
    let desc = UsbPowerDeliveryDesc {
        revision: c.pd_version,
        version: 0,
    };
    let Ok(pd) = typec_partner_usb_power_delivery_register(typec, desc) else {
        return;
    };
    with_entry(typec, |e| e.partner_pd = Some(pd.clone()));
    let Some(Ok(source)) = pdos
        .source
        .as_deref()
        .map(|p| register_caps(&pd, TypecRole::Source, p))
    else {
        return;
    };
    with_entry(typec, |e| e.partner_source_caps = source);
    let Some(Ok(sink)) = pdos
        .sink
        .as_deref()
        .map(|p| register_caps(&pd, TypecRole::Sink, p))
    else {
        return;
    };
    with_entry(typec, |e| e.partner_sink_caps = sink);
    let _ = typec_partner_set_usb_power_delivery(typec, Some(&pd));
}

/// `ucsi_unregister_partner`'s first steps: the partner's link, then its
/// sink and source capabilities and its object.
pub fn ucsi_unregister_partner_pdos(typec: &Arc<TypecConnector>) {
    let _ = typec_partner_set_usb_power_delivery(typec, None);
    let (sink, source, pd) = with_entry(typec, |e| {
        (
            e.partner_sink_caps.take(),
            e.partner_source_caps.take(),
            e.partner_pd.take(),
        )
    });
    if let Some(cap) = sink {
        usb_power_delivery_unregister_capabilities(&cap);
    }
    if let Some(cap) = source {
        usb_power_delivery_unregister_capabilities(&cap);
    }
    if let Some(pd) = pd {
        usb_power_delivery_unregister(&pd);
    }
}

/// The connector's and partner's objects, for smokes.
#[cfg(feature = "kernel-test")]
pub(crate) fn objects(
    typec: &Arc<TypecConnector>,
) -> (Option<Arc<UsbPowerDelivery>>, Option<Arc<UsbPowerDelivery>>) {
    with_entry(typec, |e| (e.pd.clone(), e.partner_pd.clone()))
}
