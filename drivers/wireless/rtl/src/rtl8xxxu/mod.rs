// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtl8xxxu/. See LICENSES.md.

//! Realtek RTL8XXXU USB WiFi family driver — NARF port.
//!
//! Covers the following chip families:
//!
//! | Chip      | USB ID (native)   | 802.11 |
//! |-----------|-------------------|--------|
//! | RTL8188EU | 0x0BDA:0x8179     | n 1x1  |
//! | RTL8192EU | 0x0BDA:0x818B     | n 2x2  |
//! | RTL8723BU | 0x0BDA:0xB720     | n 1x1 + BT |
//! | RTL8821CU | 0x0BDA:0xC811     | ac 1x1 |
//! | RTL8822BU | 0x0BDA:0xB82C     | ac 2x2 |
//!
//! Plus ≥ 15 rebranded (TP-Link, D-Link, ASUS, Edimax, …) variants.
//!
//! ## Runtime scope
//!
//! The retained RTL8188EU probe powers and identifies the chip, selects
//! descriptor-derived USB endpoints, loads authenticated firmware, installs
//! FIFO/MAC/BB/RF tables and performs checked post-table LC/full IQK. MAC
//! TX/RX remain closed until signed board qualification and deployment policy
//! admit the retained channel1 station service. That service binds native USB,
//! Open/WPA2 MLME, retained shared RSNA/software CCMP and Narf-Ring Ethernet.
//! No real board qualification artifact is supplied by this software port.
//! Other matched families remain detection-only. Legacy register/descriptor
//! helpers are diagnostics, not proof of working transport for those chips.
//!
//! ## References (GPL-2.0-or-later)
//!
//! - `drivers/net/wireless/realtek/rtl8xxxu/` (Linux v6.13)
//! - `drivers/net/wireless/realtek/rtw88/` (register layout cross-ref)

#![allow(dead_code)]

mod ba_sessions;
pub mod btcoex;
mod calibration;
mod calibration_regs;
pub mod ccmp_runtime;
mod channel_runtime;
pub mod device_init;
pub mod efuse;
pub mod firmware_transport;
pub mod fw;
mod gen2_interface;
mod gen2_radio;
mod gen2_station;
mod ht_runtime;
pub mod interface;
pub mod intr;
pub mod mac;
pub mod management_runtime;
pub mod packet_codec;
pub mod packet_transport;
pub mod phy;
pub mod phy_tables;
pub mod power_policy;
mod probe_runtime;
mod ps_null;
mod radio_init;
pub mod rate;
pub mod rate_adaptation;
pub mod receive_runtime;
pub mod regs;
pub mod rtl8188e;
pub mod rtl8192e;
pub mod rtl8192e_admission;
pub mod rtl8192e_init;
mod rtl8192e_iqk;
pub mod rtl8192e_packet;
mod rtl8192e_phy;
pub mod rtl8192e_policy;
mod rtl8192e_power;
mod rtl8192e_ra;
mod rtl8192e_radio;
mod rtl8192e_tables;
pub mod rtl8723b;
mod rtl8723b_admission;
pub mod rtl8723b_init;
mod rtl8723b_iqk;
mod rtl8723b_packet;
mod rtl8723b_phy;
mod rtl8723b_policy;
mod rtl8723b_power;
mod rtl8723b_radio;
mod rtl8723b_tables;
pub mod rtl8821c;
pub mod rtl8822b;
pub mod rx;
pub mod security_runtime;
pub mod service_runtime;
pub mod station_runtime;
#[cfg(feature = "builtin")]
mod system_sleep;
pub mod usb;
#[cfg(feature = "module")]
pub mod usb_kabi;
mod wmm_runtime;

pub use ht_runtime::Request as Ht20Request;
pub use ht_runtime::Request as Ht40Request;
pub use regs::{ChipFamily, RTL8XXXU_VENDOR};

// ── MLME scaffold ───────────────────────────────────────────────────
//
// For auth/assoc frame building we reuse the iwlwifi MLME structures
// from the sibling module. The 802.11 management frame wire format is
// chip-independent; only the TX submission path differs between
// iwlwifi (PCIe UMAC cmd) and rtl8xxxu (bulk-OUT with TxDesc header).

#[cfg(feature = "builtin")]
pub use narf_drivers_wireless_iwlwifi::iwlwifi::mlme::{
    auth_algorithm, build_assoc_request, build_assoc_request_rsn, build_open_auth_body,
    parse_beacon, parse_beacon_to_bss, AssocParams, AssocParamsRsn, AssocResponseFields,
    AuthResponse, BeaconInfo, BssDescriptor, ScanRequest,
};

/// The static VID/PID match table for all RTL8XXXU chip families.
///
/// Combines `REALTEK_USB_IDS` (Realtek-vendor primary IDs) with
/// `REBRANDED_IDS` (TP-Link, D-Link, ASUS, Edimax, etc.) so the
/// class registry fires for any supported dongle regardless of the
/// USB vendor label on the packaging.
///
/// Linux analogue: `struct usb_device_id rtl8xxxu_dev_table[]` in
/// `drivers/net/wireless/realtek/rtl8xxxu/rtl8xxxu_core.c` (~L7942).
/// RTL8821CU (0bda:c811 and the rest of `rtw8821cu.c::rtw_8821cu_id_table`)
/// and RTL8822BU (0bda:b82c and the rest of
/// `rtw8822bu.c::rtw_8822bu_id_table`) are bound by rtw88
/// (`rtw88::usb_driver`), as in Linux; they are not listed here.
// `RTL8XXXU_USB_IDS` moved to `narf_drivers_wireless_rtl_usb` (shared with rtw88).
#[cfg(feature = "builtin")]
pub use crate::platform::rtl_usb::RTL8XXXU_USB_IDS;

/// USB class probe function. Called by the class registry when a
/// newly-enumerated USB device matches `RTL8XXXU_USB_IDS`. Stores
/// the `Arc<USBDevice>` in the global device table and logs the
/// chip family. RTL8188EU and RTL8192EU start a retained async
/// factory/power/firmware/table owner; RTL8192EU then waits for its signed
/// record and deployment policy. Other families remain detection-only.
///
/// Linux analogue: `rtl8xxxu_probe` in
/// `drivers/net/wireless/realtek/rtl8xxxu/rtl8xxxu_core.c` (~L7692).
#[cfg(feature = "builtin")]
pub fn rtl8xxxu_probe(
    device: alloc::sync::Arc<crate::platform::usb::USBDevice>,
    _hub_port: Option<(u8, u8)>,
) -> Result<(), narf_drivers_usb::class_registry::UsbProbeError> {
    use narf_drivers_usb::class_registry::UsbProbeError;

    let vid = device.vendor_id();
    let pid = device.product_id();
    let family = regs::ChipFamily::from_usb_id(vid, pid);

    if family == regs::ChipFamily::Unknown {
        return Err(UsbProbeError::UnsupportedVariant);
    }

    // Store the device Arc in the global registry so the driver's
    // async init task can find it.
    let firmware = alloc::sync::Arc::new(firmware_transport::Owner::new(
        firmware_transport::UsbControl::new(alloc::sync::Arc::clone(&device)),
        family,
    ));
    {
        let mut g = DEVICES.lock();
        if g.iter()
            .any(|d| alloc::sync::Arc::ptr_eq(&d.device, &device))
        {
            // Already registered (e.g. double-probe after hub reset).
            return Ok(());
        }
        g.push(Rtl8xxxuDevice {
            device: alloc::sync::Arc::clone(&device),
            family,
            firmware: firmware.clone(),
        });
    }

    use core::fmt::Write as _;
    let _ = writeln!(
        crate::platform::console::Writer,
        "  rtl8xxxu: {:04x}:{:04x} {} slot={}",
        vid,
        pid,
        family.name(),
        device.slot_id()
    );
    start(family, firmware);
    Ok(())
}

/// The rest of `rtl8xxxu_probe`, shared with `rtl.ko`'s USB binding: the
/// family's retained factory/power/firmware owner and, once separately
/// admitted, its station. Other families stay detection-only.
pub(crate) fn start(
    family: regs::ChipFamily,
    firmware: alloc::sync::Arc<firmware_transport::Owner<firmware_transport::UsbControl>>,
) {
    use core::fmt::Write as _;
    if family == regs::ChipFamily::Rtl8188eu {
        let _ = writeln!(
            crate::platform::console::Writer,
            "  rtl8188eu:   firmware required at /firmware/rtlwifi/rtl8188eufw.bin"
        );
        // Initialization futures contain calibration/attachment state well
        // beyond this probe. Retain it on the heap before scheduler transfer.
        crate::platform::scheduler::spawn(alloc::boxed::Box::pin(async move {
            let result = firmware.wait_initialize_registered().await;
            use core::fmt::Write as _;
            let _ = writeln!(
                crate::platform::console::Writer,
                "  rtl8188eu: firmware attempt {:?}",
                result
            );
            if result.is_ok() {
                if let Some(factory) = firmware.factory() {
                    let _ = writeln!(
                        crate::platform::console::Writer,
                        "  rtl8188eu:   calibration required at /firmware/{}",
                        power_policy::Calibration::asset_name(factory),
                    );
                }
                if !still_bound(&firmware) {
                    return;
                }
                let service = interface::wait_attach(firmware.clone()).await;
                let _ = writeln!(
                    crate::platform::console::Writer,
                    "  rtl8188eu: channel1 station service {:?}",
                    service
                );
            }
        }));
    } else if family == regs::ChipFamily::Rtl8192eu {
        let _ = writeln!(
            crate::platform::console::Writer,
            "  rtl8192eu:   firmware required at /firmware/rtlwifi/rtl8192eu_nic.bin"
        );
        crate::platform::scheduler::spawn(alloc::boxed::Box::pin(async move {
            let result = firmware.wait_initialize_registered().await;
            use core::fmt::Write as _;
            let _ = writeln!(
                crate::platform::console::Writer,
                "  rtl8192eu: firmware attempt {:?}",
                result
            );
            if result.is_err() {
                return;
            }
            if let Some(factory) = firmware.factory_8192e() {
                let _ = writeln!(
                    crate::platform::console::Writer,
                    "  {}:   signed record required at /firmware/{}",
                    factory.identity.name(),
                    rtl8192e_policy::Calibration::asset_name(&factory),
                );
            }
            // Unprovisioned (no record/policy/authority) stays unadmitted.
            let admitted = rtl8192e_admission::wait_admit(firmware.clone()).await;
            let _ = writeln!(
                crate::platform::console::Writer,
                "  rtl8192eu: admission {:?}",
                admitted.as_ref().map(|a| a.permission)
            );
            let Ok(admitted) = admitted else {
                return;
            };
            if !still_bound(&firmware) {
                return;
            }
            // Netdev publication only after admission (RTL8188EU order).
            let (authority, grant) = gen2_radio::Authority::from_8192e(admitted);
            let device = gen2_interface::attach(firmware.clone(), authority, grant).await;
            let _ = writeln!(
                crate::platform::console::Writer,
                "  rtl8192eu: station {:?}",
                device.as_ref().map(|_| ())
            );
        }));
    } else if family == regs::ChipFamily::Rtl8723bu {
        let _ = writeln!(
            crate::platform::console::Writer,
            "  rtl8723bu:   firmware required at /firmware/rtlwifi/rtl8723bu_nic.bin"
        );
        crate::platform::scheduler::spawn(alloc::boxed::Box::pin(async move {
            let result = firmware.wait_initialize_registered().await;
            use core::fmt::Write as _;
            let _ = writeln!(
                crate::platform::console::Writer,
                "  rtl8723bu: firmware attempt {:?}",
                result
            );
            if result.is_err() {
                return;
            }
            if let Some(factory) = firmware.factory_8723b() {
                let _ = writeln!(
                    crate::platform::console::Writer,
                    "  rtl8723bu:   signed record required at /firmware/{}",
                    rtl8723b_policy::Calibration::asset_name(&factory),
                );
            }
            // Unprovisioned (no record/policy/authority) stays unadmitted.
            let admitted = rtl8723b_admission::wait_admit(firmware.clone()).await;
            let _ = writeln!(
                crate::platform::console::Writer,
                "  rtl8723bu: admission {:?}",
                admitted.as_ref().map(|a| a.permission)
            );
            let Ok(admitted) = admitted else {
                return;
            };
            if !still_bound(&firmware) {
                return;
            }
            let (authority, grant) = gen2_radio::Authority::from_8723b(admitted);
            let device = gen2_interface::attach(firmware.clone(), authority, grant).await;
            let _ = writeln!(
                crate::platform::console::Writer,
                "  rtl8723bu: station {:?}",
                device.as_ref().map(|_| ())
            );
        }));
    }
}

/// Entry for one bound RTL8XXXU device in the global registry.
#[derive(Debug)]
pub struct Rtl8xxxuDevice {
    pub device: alloc::sync::Arc<crate::platform::usb::USBDevice>,
    pub family: regs::ChipFamily,
    pub firmware: alloc::sync::Arc<firmware_transport::Owner<firmware_transport::UsbControl>>,
}

/// Global registry of bound RTL8XXXU USB-WiFi devices.
pub static DEVICES: crate::platform::lib::sync::IrqSafeSpinLock<alloc::vec::Vec<Rtl8xxxuDevice>> =
    crate::platform::lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// Whether this exact firmware owner is still the bound one. A USB
/// disconnect removes its `DEVICES` entry first, so an initialization
/// or admission task that outlives the disconnect (or a sleep
/// re-enumeration) refuses to attach/publish the stale function; the
/// fresh probe's own owner passes.
pub(crate) fn still_bound(
    firmware: &alloc::sync::Arc<firmware_transport::Owner<firmware_transport::UsbControl>>,
) -> bool {
    DEVICES
        .lock()
        .iter()
        .any(|entry| alloc::sync::Arc::ptr_eq(&entry.firmware, firmware))
}

/// USB disconnect (`rtl8xxxu_disconnect`): remove the function's
/// `DEVICES` entry, fail its firmware owner so pending
/// initialization/admission waits stop, withdraw its published station
/// (releasing the attach singleton) and unregister the netdev, so a
/// replug or a sleep re-enumeration probes and attaches fresh.
/// Idempotent; other controllers/slots are untouched. Synchronous and
/// panic-free, per the `UsbUnbindFn` contract: the station close is
/// admission-only, and any in-flight USB work fails against the
/// reclaimed slot generation.
#[cfg(feature = "builtin")]
fn rtl8xxxu_unbind(controller: u8, slot_id: u8) -> Result<(), ()> {
    let removed = {
        let mut devices = DEVICES.lock();
        devices
            .iter()
            .position(|entry| {
                entry.device.controller_id() == controller && entry.device.slot_id() == slot_id
            })
            .map(|index| devices.swap_remove(index))
    };
    if let Some(entry) = removed {
        entry
            .firmware
            .runtime_failed(firmware_transport::Error::Cancelled);
    }
    for name in [
        interface::withdraw_active(controller, slot_id),
        gen2_interface::withdraw_active(controller, slot_id),
    ]
    .into_iter()
    .flatten()
    {
        unpublish(&name);
    }
    Ok(())
}
/// Take a station's netdev out of the registries `attach` entered.
#[cfg(feature = "builtin")]
fn unpublish(name: &str) {
    narf_wireless::registry::unregister(name);
    crate::platform::net::registry().unregister(name);
    crate::platform::net::iface::unregister(name);
}

/// Entry point registered by `drivers/wireless/src/lib.rs`.
#[cfg(feature = "builtin")]
pub fn register() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Subsys, "rtl8xxxu-usb-ids", || {
        let _ = narf_drivers_wireless_iwlwifi::iwlwifi::mlme::build_open_auth_body; // force link

        // Register with the USB class-driver registry so any
        // RTL8XXXU dongle that enumerates on xHCI is handed to
        // rtl8xxxu_probe automatically.
        //
        // Linux analogue: `module_usb_driver(rtl8xxxu_driver)` in
        // `drivers/net/wireless/realtek/rtl8xxxu/rtl8xxxu_core.c`
        // (~L8068), which calls `usb_register_driver`.
        let _ = narf_drivers_usb::class_registry::register_class_driver_with_unbind(
            "rtl8xxxu",
            RTL8XXXU_USB_IDS,
            rtl8xxxu_probe,
            rtl8xxxu_unbind,
        );
        // System sleep: administrative park on prepare, fresh-init wake
        // (or the re-enumeration re-probe) on resume; no WoWLAN exists
        // in this family to arm for any target (`system_sleep.rs`).
        system_sleep::register();
        InitResult::Ok
    });
}

// ──────────────────────────────────────────────────────────────────────
// Bring-up orchestrator
//
// Walks a transport through every step needed to make the chip ready
// for association: power-on → FW upload → MAC init → PHY init →
// RF init → IQK → LC cal → channel set → RX enable.
//
// This is the "bring-up" entry point real hardware will eventually
// call once the USB stack delivers the device to `rtl8xxxu_probe`.
// Smokes call it against `FakeUsbTransport` to verify the full
// register-write order.
// ──────────────────────────────────────────────────────────────────────

/// Errors from the bring-up sequence.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BringUpError {
    /// Transport-level failure in one of the register pokes.
    Transport(usb::TransportError),
    /// FW download failed (checksum, plan, poll, etc).
    FwDownload(fw::FwDlError),
    /// Caller asked for a chip family this routine doesn't support yet.
    UnsupportedChip(regs::ChipFamily),
    /// Channel argument outside the chip's valid range.
    BadChannel(u8),
    /// The synchronous helper has no verified full radio/station lifecycle.
    NotImplemented,
}

impl From<usb::TransportError> for BringUpError {
    fn from(e: usb::TransportError) -> Self {
        BringUpError::Transport(e)
    }
}

/// Retired synchronous all-in-one bring-up. The old implementation ignored
/// table-write errors and IQK results and enabled RX before a complete MAC
/// lifecycle. Live probe initialization now uses `firmware_transport::Owner`
/// and the separately admitted retained station service.
pub fn bring_up_8188eu<T: usb::Rtl8xxxuTransport>(
    _transport: &T,
    _fw_payload: &[u8],
    channel: u8,
) -> Result<usize, BringUpError> {
    if !rtl8188e::channel_valid(channel) {
        return Err(BringUpError::BadChannel(channel));
    }
    Err(BringUpError::NotImplemented)
}

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests;

#[cfg(any(test, feature = "kernel-test"))]
mod firmware_transport_tests;

#[cfg(feature = "kernel-test")]
mod management_tests;

#[cfg(feature = "kernel-test")]
mod rate_adaptation_tests;

#[cfg(feature = "kernel-test")]
mod rtl8192e_tests;

#[cfg(feature = "kernel-test")]
mod rtl8192e_packet_tests;

#[cfg(feature = "kernel-test")]
mod rtl8192e_ra_tests;

#[cfg(feature = "kernel-test")]
mod rtl8723b_tests;
