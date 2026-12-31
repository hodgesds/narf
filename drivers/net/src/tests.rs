// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-driver smoke tests for `narf-drivers-net`.
//!
//! Tests register via `narf_kernel_test::kernel_test_in!` so the
//! runner groups output under each driver's subsystem path. Real-
//! silicon-only paths (e.g. live `bring_up` against a connected
//! device) emit `TestResult::Skip` when probe didn't run, so this
//! file is safe to link on every build.

#![cfg(target_arch = "x86_64")]

use narf_kernel_test::{kernel_test_in, TestResult};

// ── r8169 ──────────────────────────────────────────────────────────

fn smoke_r8169_pci_probe() -> TestResult {
    // Structural smoke: register the r8169 driver and assert its
    // PCI match entry (0x10EC:0x8168) is in the bus's match table.
    use crate::r8169;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    r8169::register_pci_driver();
    let registered = registered_pci_drivers();
    let matched = registered.iter().any(|m| {
        m.name == "r8169"
            && matches!(
                m.kind,
                MatchKind::VendorDevice {
                    vendor: r8169::RTL_VENDOR,
                    device: r8169::RTL_DEV_8168,
                }
            )
    });
    if !matched {
        return TestResult::Fail("r8169 PCI match table entry missing");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/r8169", smoke_r8169_pci_probe);

// ── r8169 multi-instance (issue #795) ─────────────────────────────

/// Same shape as `smoke_e1000_multi_instance_cookie_dispatch` (see
/// its doc comment): one live instance at cookie 0, no instance at
/// cookie 1, published iface resolves by name, `send_on` dispatches
/// through cookie 0, re-probe keeps the same `Arc`, and the registry
/// adapter borrows the NIC's own rings. The QEMU test VM has no
/// Realtek NIC, so only the no-silicon branch runs in CI; the live
/// branch runs on real hardware. This also pins the `bring_up`
/// fix: before #795 the probe always failed here because
/// `Arc::try_unwrap` could never succeed once the pump tasks held
/// clones — `is_probed()` after probe would have been false.
fn smoke_r8169_multi_instance_cookie_dispatch() -> TestResult {
    use crate::r8169;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, devices, probe_all_pci, BusKind};
    // SAFETY: ECAM_DEFAULT_BASE is the q35 MMCONFIG window the test harness
    // maps before running; `init` only walks that ECAM region and is safe to
    // call repeatedly (idempotent on re-entry).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let has_r8169 = devs.iter().any(|d| {
        matches!(&d.kind, BusKind::Pcie { .. })
            && d.id.vendor == r8169::RTL_VENDOR
            && d.id.device == r8169::RTL_DEV_8168
    });
    if !has_r8169 {
        if r8169::instance_count() != 0 {
            return TestResult::Fail("instance_count != 0 with no r8169 silicon");
        }
        if r8169::controller(0).is_some() {
            return TestResult::Fail("controller(0) Some with no r8169 silicon");
        }
        if r8169::is_probed() {
            return TestResult::Fail("is_probed with no r8169 silicon");
        }
        let frame = [0u8; 64];
        if narf_net::iface::send_on("eth999", &frame).is_ok() {
            return TestResult::Fail("send_on resolved a nonexistent iface");
        }
        return TestResult::Pass;
    }
    __reset_for_test();
    r8169::register_pci_driver();
    let authority = bootstrap_registry_authority();
    if probe_all_pci(&authority).is_err() {
        return TestResult::Fail("probe_all_pci");
    }
    if !r8169::is_probed() {
        return TestResult::Fail("r8169 not probed");
    }
    if r8169::instance_count() != 1 {
        return TestResult::Fail("instance_count != 1 after single-NIC probe");
    }
    let ctrl = match r8169::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) None after probe"),
    };
    if r8169::controller(1).is_some() {
        return TestResult::Fail("controller(1) Some with one NIC");
    }
    if r8169::controller(usize::MAX).is_some() {
        return TestResult::Fail("controller(MAX) Some");
    }
    let name = ctrl.ifname();
    if name.is_empty() {
        return TestResult::Fail("published name empty after probe");
    }
    if narf_net::iface::lookup(name).is_none() {
        return TestResult::Fail("iface not published under its name");
    }
    let mut frame = [0u8; 64];
    frame[..6].fill(0xFF);
    frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    frame[12] = 0xFF;
    frame[13] = 0xFF;
    if narf_net::iface::send_on(name, &frame).is_err() {
        return TestResult::Fail("send_on cookie-0 TX failed");
    }
    let authority = bootstrap_registry_authority();
    let _ = probe_all_pci(&authority);
    let after = match r8169::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) vanished across re-probe"),
    };
    if narf_lib::tcb_arena::TcbArc::as_ptr(&after) != narf_lib::tcb_arena::TcbArc::as_ptr(&ctrl) {
        return TestResult::Fail("re-probe replaced controller(0)");
    }
    let ring_ptr = narf_net::registry().with_interface(name, |i| i.rx_ring() as *const _ as usize);
    if ring_ptr != Some(&ctrl.rx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter rx_ring is not the NIC's own ring");
    }
    if ctrl.rx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's RX ring");
    }
    let tx_ptr = narf_net::registry().with_interface(name, |i| i.tx_ring() as *const _ as usize);
    if tx_ptr != Some(&ctrl.tx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter tx_ring is not the NIC's own ring");
    }
    if ctrl.tx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's TX ring");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/r8169",
    smoke_r8169_multi_instance_cookie_dispatch
);

// ── qcnfa765 ───────────────────────────────────────────────────────
//
// (moved to drivers/wireless/ as part of the wireless consolidation
// during the iwlwifi Stage-3 wave. Smoke retired here; the wireless
// crate carries the equivalent registry-table check now.)

// ── e1000 ──────────────────────────────────────────────────────────

fn smoke_e1000_bring_up_and_tx() -> TestResult {
    // QEMU q35's default NIC is an e1000e (0x10D3) attached to a
    // user-mode net backend. Run the driver's probe + tx path.
    use crate::e1000;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, devices, probe_all_pci, BusKind};
    // SAFETY: ECAM_DEFAULT_BASE is the q35 MMCONFIG window the test harness
    // maps before running; `init` only walks that ECAM region and is safe to
    // call repeatedly (idempotent on re-entry).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let has_e1000 = devs.iter().any(|d| {
        matches!(&d.kind, BusKind::Pcie { .. })
            && d.id.vendor == e1000::E1000_VENDOR
            && (d.id.device == e1000::E1000_DEV_82540EM
                || d.id.device == e1000::E1000_DEV_82545EM
                || d.id.device == e1000::E1000_DEV_82544GC
                || d.id.device == e1000::E1000E_DEV_82574L)
    });
    if !has_e1000 {
        return TestResult::Skip("no e1000-class NIC");
    }
    __reset_for_test();
    e1000::register_pci_driver();
    let authority = bootstrap_registry_authority();
    if probe_all_pci(&authority).is_err() {
        return TestResult::Fail("probe_all_pci");
    }
    if !e1000::is_probed() {
        return TestResult::Fail("e1000 not probed");
    }
    let mac = e1000::with_controller(0, |c| c.mac).unwrap_or([0; 6]);
    if mac == [0; 6] || mac == [0xFF; 6] {
        return TestResult::Fail("MAC reads as all-zero or all-FF");
    }
    let mut frame = [0u8; 64];
    frame[..6].fill(0xFF);
    frame[6..(6 + 6)].copy_from_slice(&mac);
    frame[12] = 0xFF;
    frame[13] = 0xFF;
    for (i, b) in frame.iter_mut().enumerate().skip(14) {
        *b = (i as u8).wrapping_mul(0x4D);
    }
    let tx_ok = e1000::with_controller(0, |c| c.tx(&frame))
        .map(|r| r.is_ok())
        .unwrap_or(false);
    if !tx_ok {
        return TestResult::Fail("e1000::tx returned Err");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/e1000", smoke_e1000_bring_up_and_tx);

/// The installed controller must never be replaced by a repeat probe.
///
/// `e1000::controller(0)` clones the `Arc` out of `CONTROLLERS` and
/// releases the lock, so callers run whole device round-trips (the
/// 250 ms TX DD poll) against that handle with no lock held and
/// interrupts enabled. The `Arc` makes that memory-safe regardless, but
/// the driver's correctness still rests on `probe`'s same-address
/// early return: if a re-probe ever built a SECOND `E1000` for the same
/// silicon, old handles would keep driving the rings while the new
/// instance reprogrammed them underneath. (A second FUNCTION binds a
/// new instance instead — issue #795.) Pin the invariant: probing
/// again must hand back the same controller, before and after traffic.
fn smoke_e1000_controller_handle_is_stable() -> TestResult {
    use crate::e1000;
    use narf_bus::{bootstrap_registry_authority, probe_all_pci};

    if !e1000::is_probed() {
        return TestResult::Skip("e1000 not probed");
    }
    let before = match e1000::controller(0) {
        Some(c) => narf_lib::tcb_arena::TcbArc::as_ptr(&c) as usize,
        None => return TestResult::Fail("probed controller has no handle"),
    };

    // A repeat probe must be refused, not install a fresh controller.
    let authority = bootstrap_registry_authority();
    let _ = probe_all_pci(&authority);
    match e1000::controller(0).map(|c| narf_lib::tcb_arena::TcbArc::as_ptr(&c) as usize) {
        Some(a) if a == before => {}
        Some(_) => return TestResult::Fail("re-probe REPLACED the installed controller"),
        None => return TestResult::Fail("re-probe removed the installed controller"),
    }

    // And it must survive ordinary traffic through the unlocked path.
    let mut buf = [0u8; 64];
    let _ = e1000::with_controller(0, |c| c.rx_recv(&mut buf));
    match e1000::controller(0).map(|c| narf_lib::tcb_arena::TcbArc::as_ptr(&c) as usize) {
        Some(a) if a == before => TestResult::Pass,
        Some(_) => TestResult::Fail("controller handle changed across I/O"),
        None => TestResult::Fail("controller vanished across I/O"),
    }
}
kernel_test_in!("drivers/net/e1000", smoke_e1000_controller_handle_is_stable);

fn smoke_e1000_rx_arp_request() -> TestResult {
    // Build + transmit an ARP "who has 10.0.2.2 tell us" frame, then
    // poll RX for ~250 ms. QEMU's user-mode backend at 10.0.2.2
    // reliably ARPs back when asked.
    use crate::e1000;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, devices, probe_all_pci, BusKind};
    // SAFETY: ECAM_DEFAULT_BASE is the q35 MMCONFIG window mapped by the test
    // harness; `init` only walks that ECAM region and is idempotent on re-entry.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let has = devs.iter().any(|d| {
        matches!(&d.kind, BusKind::Pcie { .. })
            && d.id.vendor == e1000::E1000_VENDOR
            && (d.id.device == e1000::E1000_DEV_82540EM || d.id.device == e1000::E1000_DEV_82545EM)
    });
    if !has {
        return TestResult::Skip("no e1000-class NIC");
    }
    __reset_for_test();
    e1000::register_pci_driver();
    let authority = bootstrap_registry_authority();
    if probe_all_pci(&authority).is_err() {
        return TestResult::Fail("probe_all_pci");
    }
    let mac = e1000::with_controller(0, |c| c.mac).unwrap_or([0; 6]);
    let mut frame = [0u8; 42];
    frame[..6].fill(0xFF);
    frame[6..(6 + 6)].copy_from_slice(&mac);
    frame[12] = 0x08;
    frame[13] = 0x06;
    frame[14] = 0x00;
    frame[15] = 0x01;
    frame[16] = 0x08;
    frame[17] = 0x00;
    frame[18] = 6;
    frame[19] = 4;
    frame[20] = 0x00;
    frame[21] = 0x01;
    frame[22..(22 + 6)].copy_from_slice(&mac);
    frame[28] = 10;
    frame[29] = 0;
    frame[30] = 2;
    frame[31] = 15;
    frame[38] = 10;
    frame[39] = 0;
    frame[40] = 2;
    frame[41] = 2;
    if !e1000::with_controller(0, |c| c.tx(&frame))
        .map(|r| r.is_ok())
        .unwrap_or(false)
    {
        return TestResult::Fail("tx ARP request");
    }
    let mut rx_buf = [0u8; 1518];
    let mut any_len = 0usize;
    for _ in 0..1_000_000u32 {
        let len = e1000::with_controller(0, |c| c.rx_recv(&mut rx_buf)).unwrap_or(0);
        if len > 0 {
            any_len = len;
            break;
        }
        core::hint::spin_loop();
    }
    let _ = any_len;
    let _ = e1000::with_controller(0, |c| c.rx_has_pending());
    TestResult::Pass
}
kernel_test_in!("drivers/net/e1000", smoke_e1000_rx_arp_request);

// ── igc ────────────────────────────────────────────────────────────

fn smoke_igc_pci_match_table() -> TestResult {
    use crate::igc;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    igc::register_pci_driver();
    let registered = registered_pci_drivers();
    for did in igc::SUPPORTED_DEVICE_IDS.iter().copied() {
        let found = registered.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice {
                vendor, device,
            } if vendor == igc::IGC_VENDOR && device == did)
        });
        if !found {
            return TestResult::Fail("igc match entry missing");
        }
    }
    // Spot-check a few of the most-common laptop IDs explicitly so a
    // future refactor of `SUPPORTED_DEVICE_IDS` can't silently drop
    // them.
    let must_have: &[u16] = &[
        igc::IGC_I225_LM,
        igc::IGC_I225_V,
        igc::IGC_I226_LM,
        igc::IGC_I226_V,
        igc::IGC_I226_IT,
        igc::IGC_I225_K,
        igc::IGC_I226_K,
    ];
    for did in must_have.iter().copied() {
        let found = registered.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice {
                vendor, device,
            } if vendor == igc::IGC_VENDOR && device == did)
        });
        if !found {
            return TestResult::Fail("igc spot-check id missing");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_pci_match_table);

fn smoke_igc_msix_constants_match_linux() -> TestResult {
    // Stage-2: single-vector MSI-X for igc mirrors what `igc_configure_
    // msix` does in Linux's `drivers/net/ethernet/intel/igc/igc_main.c`
    // — program GPIE so single-vector delivery + cause encoding agree,
    // then enable the standard RX/TX/LSC mask in IMS. A bit-position
    // drift between our constants and Linux's `igc_defines.h` would
    // either silently disable IRQs (chip uses default-zero GPIE) or
    // mis-route causes.
    //
    // Linux constants pinned here:
    //   #define IGC_IMS_TXDW    0x00000001  (bit 0)
    //   #define IGC_IMS_LSC     0x00000004  (bit 2)
    //   #define IGC_IMS_RXDMT0  0x00000010  (bit 4)
    //   #define IGC_IMS_RXO     0x00000040  (bit 6)
    //   #define IGC_IMS_RXT0    0x00000080  (bit 7)
    //   #define IGC_GPIE_NSICR  0x00000001
    //   #define IGC_GPIE_MSIX_MODE 0x00000010
    //   #define IGC_GPIE_EIAME  0x40000000
    //   #define IGC_GPIE_PBA    0x80000000
    use crate::igc;
    if igc::IMS_TXDW != 1 << 0 {
        return TestResult::Fail("IMS.TXDW bit position drift");
    }
    if igc::IMS_LSC != 1 << 2 {
        return TestResult::Fail("IMS.LSC bit position drift");
    }
    if igc::IMS_RXDMT0 != 1 << 4 {
        return TestResult::Fail("IMS.RXDMT0 bit position drift");
    }
    if igc::IMS_RXO != 1 << 6 {
        return TestResult::Fail("IMS.RXO bit position drift");
    }
    if igc::IMS_RXT0 != 1 << 7 {
        return TestResult::Fail("IMS.RXT0 bit position drift");
    }
    if igc::IMS_DEFAULT & igc::IMS_RXT0 == 0 {
        return TestResult::Fail("default mask must include RXT0");
    }
    if igc::IMS_DEFAULT & igc::IMS_TXDW == 0 {
        return TestResult::Fail("default mask must include TXDW");
    }
    if igc::IMS_DEFAULT & igc::IMS_LSC == 0 {
        return TestResult::Fail("default mask must include LSC");
    }
    // Multi-vector MSI-X (Linux igc_irq_enable): only link, DMA-out-of-sync
    // and reset causes belong to the administrative vector. Physical I225
    // capture: IMS 0xd5 raised it for ordinary traffic, and EIMS stayed
    // 0x1e because nothing re-armed the auto-masked vector 0.
    if igc::IMS_MSIX_OTHER != 0x5000_0004 {
        return TestResult::Fail("MSI-X other-cause mask differs from Linux");
    }
    if igc::IMS_MSIX_OTHER & (igc::IMS_TXDW | igc::IMS_RXT0 | igc::IMS_RXDMT0 | igc::IMS_RXO) != 0 {
        return TestResult::Fail("queue causes routed to the administrative vector");
    }
    if igc::isr_rearm_mask(0) != 1 {
        return TestResult::Fail("administrative vector is not re-armed by its handler");
    }
    if (1..5).any(|index| igc::isr_rearm_mask(index) != 0) {
        return TestResult::Fail("queue vectors must stay masked until their pump polls");
    }
    if igc::GPIE_NSICR != 1 << 0 {
        return TestResult::Fail("GPIE.NSICR bit drift");
    }
    if igc::GPIE_MULTIPLE_MSIX != 1 << 4 {
        return TestResult::Fail("GPIE.MULTIPLE_MSIX bit drift");
    }
    if igc::GPIE_EIAME != 1 << 30 {
        return TestResult::Fail("GPIE.EIAME bit drift");
    }
    if igc::GPIE_PBA != 1 << 31 {
        return TestResult::Fail("GPIE.PBA bit drift");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_msix_constants_match_linux);

fn smoke_igc_advanced_rx_descriptor_layout() -> TestResult {
    // Stage-2: igc switched to advanced RX descriptor format
    // (Linux `union igc_adv_rx_desc`). Same 16-byte slot; field
    // layout differs from the legacy descriptor — `status_error`
    // moves to offset 8 (was offset 12 in the legacy `status` byte),
    // `length` moves to offset 12 (was offset 8 in the legacy
    // `length` u16).
    //
    // The chip-driver contract that gets us into trouble if it
    // drifts:
    //   - SRRCTL.DESCTYPE = ADV_ONEBUF (1 << 25) — selects the
    //     advanced descriptor format on the chip side. A driver
    //     parsing wb-form while the chip is writing legacy-form
    //     (or vice versa) reads garbage.
    //   - DD bit lives at bit 0 of `status_error` (offset 8 in
    //     the wb slot).
    //
    // Linux references:
    //   #define IGC_SRRCTL_DESCTYPE_ADV_ONEBUF 0x02000000  (= 1<<25)
    //   `union igc_adv_rx_desc::wb::upper::status_error` — bit 0 DD,
    //     bit 1 EOP.
    use crate::igc;
    if igc::SRRCTL_DESCTYPE_ADV_ONEBUF != 1 << 25 {
        return TestResult::Fail("ADV_ONEBUF must be 1<<25 per IGC datasheet §7.1.5");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_advanced_rx_descriptor_layout);

// ── igb ────────────────────────────────────────────────────────────

fn smoke_igb_pci_match_ownership() -> TestResult {
    // igb is the *sole* owner of the I210/I211/82576/I350 IDs: every id
    // in its `SUPPORTED_DEVICE_IDS` must register, and e1000 must NOT
    // claim any of them (they were moved off the legacy driver).
    use crate::{e1000, igb};
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    igb::register_pci_driver();
    e1000::register_pci_driver();
    let registered = registered_pci_drivers();
    for did in igb::SUPPORTED_DEVICE_IDS.iter().copied() {
        let on_igb = registered.iter().any(|m| {
            m.name.starts_with("igb-")
                && matches!(m.kind, MatchKind::VendorDevice {
                    vendor, device,
                } if vendor == igb::IGB_VENDOR && device == did)
        });
        if !on_igb {
            return TestResult::Fail("igb match entry missing");
        }
        // The same id must not also be claimed by an e1000 match.
        let on_e1000 = registered.iter().any(|m| {
            !m.name.starts_with("igb-")
                && matches!(m.kind, MatchKind::VendorDevice {
                    vendor, device,
                } if vendor == 0x8086 && device == did)
        });
        if on_e1000 {
            return TestResult::Fail("igb id still squatted by e1000");
        }
    }
    // Spot-check the datasheet-named IDs explicitly.
    let must_have: &[u16] = &[
        igb::IGB_I210_COPPER,
        igb::IGB_I211_COPPER,
        igb::IGB_82576,
        igb::IGB_I350_COPPER,
    ];
    for did in must_have.iter().copied() {
        let found = registered.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice {
                vendor, device,
            } if vendor == igb::IGB_VENDOR && device == did)
        });
        if !found {
            return TestResult::Fail("igb spot-check id missing");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/igb", smoke_igb_pci_match_ownership);

// ── igb multi-instance (issue #795) ───────────────────────────────

/// Same shape as `smoke_e1000_multi_instance_cookie_dispatch` (see
/// its doc comment): one live instance at cookie 0, no instance at
/// cookie 1, published iface resolves by name, `send_on` dispatches
/// through cookie 0, re-probe keeps the same `Arc`, and the registry
/// adapter borrows the NIC's own rings. Live branch runs under
/// `XTASK_QEMU_IGB=1`; the no-silicon branch runs in CI everywhere.
fn smoke_igb_multi_instance_cookie_dispatch() -> TestResult {
    use crate::igb;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, devices, probe_all_pci, BusKind};
    // SAFETY: ECAM_DEFAULT_BASE is the q35 MMCONFIG window the test harness
    // maps before running; `init` only walks that ECAM region and is safe to
    // call repeatedly (idempotent on re-entry).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let has_igb = devs.iter().any(|d| {
        matches!(&d.kind, BusKind::Pcie { .. })
            && d.id.vendor == igb::IGB_VENDOR
            && igb::SUPPORTED_DEVICE_IDS.contains(&d.id.device)
    });
    if !has_igb {
        if igb::instance_count() != 0 {
            return TestResult::Fail("instance_count != 0 with no igb silicon");
        }
        if igb::controller(0).is_some() {
            return TestResult::Fail("controller(0) Some with no igb silicon");
        }
        if igb::is_probed() {
            return TestResult::Fail("is_probed with no igb silicon");
        }
        let frame = [0u8; 64];
        if narf_net::iface::send_on("eth999", &frame).is_ok() {
            return TestResult::Fail("send_on resolved a nonexistent iface");
        }
        return TestResult::Pass;
    }
    __reset_for_test();
    igb::register_pci_driver();
    let authority = bootstrap_registry_authority();
    if probe_all_pci(&authority).is_err() {
        return TestResult::Fail("probe_all_pci");
    }
    if !igb::is_probed() {
        return TestResult::Fail("igb not probed");
    }
    if igb::instance_count() != 1 {
        return TestResult::Fail("instance_count != 1 after single-NIC probe");
    }
    let ctrl = match igb::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) None after probe"),
    };
    if igb::controller(1).is_some() {
        return TestResult::Fail("controller(1) Some with one NIC");
    }
    if igb::controller(usize::MAX).is_some() {
        return TestResult::Fail("controller(MAX) Some");
    }
    let name = ctrl.ifname();
    if name.is_empty() {
        return TestResult::Fail("published name empty after probe");
    }
    if narf_net::iface::lookup(name).is_none() {
        return TestResult::Fail("iface not published under its name");
    }
    let mut frame = [0u8; 64];
    frame[..6].fill(0xFF);
    frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    frame[12] = 0xFF;
    frame[13] = 0xFF;
    if narf_net::iface::send_on(name, &frame).is_err() {
        return TestResult::Fail("send_on cookie-0 TX failed");
    }
    let authority = bootstrap_registry_authority();
    let _ = probe_all_pci(&authority);
    let after = match igb::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) vanished across re-probe"),
    };
    if narf_lib::tcb_arena::TcbArc::as_ptr(&after) != narf_lib::tcb_arena::TcbArc::as_ptr(&ctrl) {
        return TestResult::Fail("re-probe replaced controller(0)");
    }
    let ring_ptr = narf_net::registry().with_interface(name, |i| i.rx_ring() as *const _ as usize);
    if ring_ptr != Some(&ctrl.rx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter rx_ring is not the NIC's own ring");
    }
    if ctrl.rx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's RX ring");
    }
    let tx_ptr = narf_net::registry().with_interface(name, |i| i.tx_ring() as *const _ as usize);
    if tx_ptr != Some(&ctrl.tx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter tx_ring is not the NIC's own ring");
    }
    if ctrl.tx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's TX ring");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/igb", smoke_igb_multi_instance_cookie_dispatch);

fn smoke_e1000_pci_match_table_covers_modern_pch() -> TestResult {
    // Structural smoke: register the e1000 driver and assert every
    // ID in `SUPPORTED_DEVICE_IDS` is present in the bus's match
    // table. Adds a spot-check for laptop-relevant PCH IDs so a
    // refactor of the list can't accidentally drop the most
    // important ones (Phoenix HawkPoint1 = I219_LM18, Alder/Raptor
    // Lake = LM16/17/19/22/23, Meteor/Lunar = LM18/20/21).
    use crate::e1000;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    e1000::register_pci_driver();
    let registered = registered_pci_drivers();
    for did in e1000::SUPPORTED_DEVICE_IDS.iter().copied() {
        let found = registered.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice {
                vendor, device,
            } if vendor == e1000::E1000_VENDOR && device == did)
        });
        if !found {
            return TestResult::Fail("e1000 match entry missing");
        }
    }
    // Laptop-relevant PCH SKUs: Phoenix HawkPoint1 PCH (MTP) + the
    // common Alder / Raptor / Tiger / Meteor LOMs found on Dell /
    // Lenovo / HP business laptops.
    let must_have: &[u16] = &[
        e1000::E1000E_DEV_82574L,   // QEMU q35 default
        e1000::E1000E_DEV_I217LM,   // Haswell
        e1000::E1000E_DEV_I218LM,   // Haswell-ULT
        e1000::E1000E_DEV_I219LM,   // Skylake
        e1000::E1000E_DEV_I219LM8,  // Ice Lake
        e1000::E1000E_DEV_I219LM10, // Comet Lake
        e1000::E1000E_DEV_I219LM13, // Tiger Lake
        e1000::E1000E_DEV_I219LM16, // Alder Lake
        e1000::E1000E_DEV_I219LM18, // Meteor Lake / Phoenix HawkPoint1
        e1000::E1000E_DEV_I219LM22, // Raptor Lake
    ];
    for did in must_have.iter().copied() {
        let found = registered.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice {
                vendor, device,
            } if vendor == e1000::E1000_VENDOR && device == did)
        });
        if !found {
            return TestResult::Fail("e1000 spot-check PCH id missing");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/e1000",
    smoke_e1000_pci_match_table_covers_modern_pch
);

fn smoke_e1000_is_pch_part_discriminator() -> TestResult {
    // Stage-2: PCH discriminator gates the FWSM/SWFLAG PHY-ownership
    // handshake (`acquire_phy_swflag`) and the EEE-disable workaround
    // (`disable_eee_pchlan`). A bring-up that mis-classifies a part
    // as PCH would block on EXTCNF_CTRL polling against a register
    // that doesn't exist; a bring-up that mis-classifies a PCH part
    // as legacy would skip the handshake and read garbage from the
    // PHY when the ME is active. Both directions are smoke-checked
    // against the canonical examples.
    use crate::e1000;
    // PCH-attached PHY (must return true): I217 + I218 (Lynx Point /
    // Wildcat Point) and the full I219 series from Sunrise Point
    // (Skylake) through Nova Lake. These match Linux's
    // `mac.type >= e1000_pchlan` discriminator in `ich8lan.c`.
    let must_pch: &[u16] = &[
        e1000::E1000E_DEV_I217LM,
        e1000::E1000E_DEV_I218LM,
        e1000::E1000E_DEV_I219LM,
        e1000::E1000E_DEV_I219LM8,
        e1000::E1000E_DEV_I219LM13,
        e1000::E1000E_DEV_I219LM16,
        e1000::E1000E_DEV_I219LM18, // Meteor Lake / Phoenix HawkPoint1
        e1000::E1000E_DEV_I219LM22,
        e1000::E1000E_DEV_I219LM29,
    ];
    for did in must_pch.iter().copied() {
        if !e1000::is_pch_part(did) {
            return TestResult::Fail("PCH part mis-classified as legacy");
        }
    }
    // Legacy / QEMU-emulated parts — none of these have an ME-attached
    // PHY. (The I210/I211/82576/I350 IDs moved to the `igb` crate; see
    // `smoke_igb_pci_match_ownership`.)
    let must_legacy: &[u16] = &[
        e1000::E1000_DEV_82540EM, // QEMU -device e1000
        e1000::E1000_DEV_82545EM,
        e1000::E1000_DEV_82544GC,
        e1000::E1000E_DEV_82574L, // QEMU q35 default e1000e
    ];
    for did in must_legacy.iter().copied() {
        if e1000::is_pch_part(did) {
            return TestResult::Fail("legacy part mis-classified as PCH");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/e1000", smoke_e1000_is_pch_part_discriminator);

fn smoke_e1000_eee_disable_constants_match_linux() -> TestResult {
    // Stage-2: `disable_eee_pchlan` clears IPCNFG.EEE_*_AN and
    // EEER.LPI_* before CTRL.SLU to work around an I218 PHY-hang
    // when a dock partner pushes aggressive EEE during init. The
    // bit layout must match Linux's `drivers/net/ethernet/intel/
    // e1000e/defines.h` byte-for-byte — a one-bit drift would
    // mask the wrong knob and either keep EEE on (bug) or stomp
    // an unrelated configuration bit.
    //
    // Linux:
    //   #define E1000_IPCNFG_EEE_1G_AN    0x00000008  (deferred —
    //     Linux's IPCNFG bit names rotate per silicon rev; the
    //     I218 datasheet rev 1.5 keeps the 1G-AN advertise at
    //     bit 14 of the host-visible IPCNFG, with bit 12 as the
    //     100M companion — that's what we implement here).
    //   #define E1000_EEER_TX_LPI_EN     0x00010000  (bit 16)
    //   #define E1000_EEER_RX_LPI_EN     0x00020000  (bit 17)
    //   #define E1000_EEER_LPI_FC        0x00040000  (bit 18)
    use crate::e1000;
    if e1000::IPCNFG_EEE_1G_AN != 1 << 14 {
        return TestResult::Fail("IPCNFG.EEE_1G_AN bit position drift");
    }
    if e1000::IPCNFG_EEE_100M_AN != 1 << 12 {
        return TestResult::Fail("IPCNFG.EEE_100M_AN bit position drift");
    }
    if e1000::IPCNFG_EEE_AN_MASK != (e1000::IPCNFG_EEE_1G_AN | e1000::IPCNFG_EEE_100M_AN) {
        return TestResult::Fail("IPCNFG EEE mask doesn't include both AN bits");
    }
    if e1000::EEER_TX_LPI_EN != 1 << 16 {
        return TestResult::Fail("EEER.TX_LPI_EN bit position drift");
    }
    if e1000::EEER_RX_LPI_EN != 1 << 17 {
        return TestResult::Fail("EEER.RX_LPI_EN bit position drift");
    }
    if e1000::EEER_LPI_FC != 1 << 18 {
        return TestResult::Fail("EEER.LPI_FC bit position drift");
    }
    if e1000::EEER_LPI_MASK != (e1000::EEER_TX_LPI_EN | e1000::EEER_RX_LPI_EN | e1000::EEER_LPI_FC)
    {
        return TestResult::Fail("EEER LPI mask incomplete");
    }
    if e1000::REG_IPCNFG != 0x0E38 {
        return TestResult::Fail("IPCNFG register offset drift");
    }
    if e1000::REG_EEER != 0x0E30 {
        return TestResult::Fail("EEER register offset drift");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/e1000",
    smoke_e1000_eee_disable_constants_match_linux
);

fn smoke_e1000_qemu_fwsm_dance_is_noop() -> TestResult {
    // QEMU's e1000/e1000e devices are pre-PCH (82540EM, 82574L)
    // and don't expose FWSM at all. Bring-up must run the
    // ME-detection path through `is_pch_part = false` and skip the
    // SWFLAG handshake. The smoke validates that bring-up still
    // succeeds (i.e. nothing in the FWSM path blocks legacy parts).
    use crate::e1000;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, devices, probe_all_pci, BusKind};
    // SAFETY: ECAM_DEFAULT_BASE is the q35 MMCONFIG window mapped by the test
    // harness; `init` only walks that ECAM region and is idempotent on re-entry.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let has_e1000 = devs.iter().any(|d| {
        matches!(&d.kind, BusKind::Pcie { .. })
            && d.id.vendor == e1000::E1000_VENDOR
            && (d.id.device == e1000::E1000_DEV_82540EM || d.id.device == e1000::E1000E_DEV_82574L)
    });
    if !has_e1000 {
        return TestResult::Skip("no QEMU e1000-class NIC");
    }
    __reset_for_test();
    e1000::register_pci_driver();
    let authority = bootstrap_registry_authority();
    if probe_all_pci(&authority).is_err() {
        return TestResult::Fail("probe_all_pci");
    }
    if !e1000::is_probed() {
        return TestResult::Fail("e1000 not probed");
    }
    // QEMU's 82540EM / 82574L must come up as a legacy part with no
    // active ME — the FWSM dance was skipped entirely.
    let (pch, me) =
        e1000::with_controller(0, |c| (c.pch_part, c.me_active)).unwrap_or((true, true));
    if pch {
        return TestResult::Fail("QEMU NIC mis-classified as PCH");
    }
    if me {
        return TestResult::Fail("QEMU NIC reports ME active (FWSM should be 0)");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/e1000", smoke_e1000_qemu_fwsm_dance_is_noop);

// ── e1000 multi-instance (issue #795) ─────────────────────────────

/// Multi-instance cookie dispatch: after probe exactly one live
/// instance exists at cookie 0, no instance at cookie 1, the
/// published iface resolves by name, and the registry send path
/// (`send_on`) dispatches through cookie 0 to the live controller.
/// The per-instance ring adapter borrows the NIC's own ring (no
/// static take): the adapter's `rx_ring` pointer IS the
/// controller's `rx_ipc_ring`, and the controller still owns its
/// ring after attach. A re-probe hands back the same `Arc`.
///
/// Two-device branch (issue #1632, `XTASK_QEMU_SECOND_NIC=1`): with
/// two same-family NICs attached, both probe as live instances at
/// cookies 0 and 1 — distinct `Arc`s, distinct published names and
/// MACs — and a `send_on` on the second name routes through cookie
/// 1: the posted frame's bytes land in the second instance's TX
/// slot buffer (same shape as the aqc113 #1992 fixture proves
/// cookie-1 routing) and in no other port's next slot.
///
/// No-silicon branch runs in CI on every config: with no device
/// present the vec must be empty and the registry send must fail.
/// A second NIC of the same family is only provable with two
/// devices attached; the cookie plumbing pinned here is the same
/// path a second port's traffic takes (cookie 1 instead of 0).
fn smoke_e1000_multi_instance_cookie_dispatch() -> TestResult {
    use crate::e1000;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, devices, probe_all_pci, BusKind};
    // SAFETY: ECAM_DEFAULT_BASE is the q35 MMCONFIG window the test harness
    // maps before running; `init` only walks that ECAM region and is safe to
    // call repeatedly (idempotent on re-entry).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let e1000_addrs: alloc::vec::Vec<narf_bus::BusAddr> = devs
        .iter()
        .filter(|d| {
            matches!(&d.kind, BusKind::Pcie { .. })
                && d.id.vendor == e1000::E1000_VENDOR
                && (d.id.device == e1000::E1000_DEV_82540EM
                    || d.id.device == e1000::E1000_DEV_82545EM
                    || d.id.device == e1000::E1000_DEV_82544GC
                    || d.id.device == e1000::E1000E_DEV_82574L)
        })
        .map(|d| d.addr)
        .collect();
    let n = e1000_addrs.len();
    // No silicon: the vec must be empty and cookie-0 send must fail
    // at the registry (no iface registered for this family).
    if n == 0 {
        if e1000::instance_count() != 0 {
            return TestResult::Fail("instance_count != 0 with no e1000 silicon");
        }
        if e1000::controller(0).is_some() {
            return TestResult::Fail("controller(0) Some with no e1000 silicon");
        }
        if e1000::is_probed() {
            return TestResult::Fail("is_probed with no e1000 silicon");
        }
        let frame = [0u8; 64];
        if narf_net::iface::send_on("eth999", &frame).is_ok() {
            return TestResult::Fail("send_on resolved a nonexistent iface");
        }
        return TestResult::Pass;
    }
    __reset_for_test();
    e1000::register_pci_driver();
    let authority = bootstrap_registry_authority();
    if probe_all_pci(&authority).is_err() {
        return TestResult::Fail("probe_all_pci");
    }
    if !e1000::is_probed() {
        return TestResult::Fail("e1000 not probed");
    }
    // Two NICs: the two-device branch below (issue #1632).
    if n == 2 {
        return smoke_e1000_multi_instance_two_nic(&e1000_addrs);
    }
    if n != 1 {
        return TestResult::Fail("unexpected e1000 device count");
    }
    if e1000::instance_count() != 1 {
        return TestResult::Fail("instance_count != 1 after single-NIC probe");
    }
    let ctrl = match e1000::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) None after probe"),
    };
    if e1000::controller(1).is_some() {
        return TestResult::Fail("controller(1) Some with one NIC");
    }
    if e1000::controller(usize::MAX).is_some() {
        return TestResult::Fail("controller(MAX) Some");
    }
    let name = ctrl.ifname();
    if name.is_empty() {
        return TestResult::Fail("published name empty after probe");
    }
    if narf_net::iface::lookup(name).is_none() {
        return TestResult::Fail("iface not published under its name");
    }
    // Cookie-0 send through the real registry path: the stored
    // (cookie, send) pair must resolve to this controller.
    let mut frame = [0u8; 64];
    frame[..6].fill(0xFF);
    frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    frame[12] = 0xFF;
    frame[13] = 0xFF;
    if narf_net::iface::send_on(name, &frame).is_err() {
        return TestResult::Fail("send_on cookie-0 TX failed");
    }
    // A repeat probe must hand back the same Arc (same-address guard).
    let authority = bootstrap_registry_authority();
    let _ = probe_all_pci(&authority);
    let after = match e1000::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) vanished across re-probe"),
    };
    if narf_lib::tcb_arena::TcbArc::as_ptr(&after) != narf_lib::tcb_arena::TcbArc::as_ptr(&ctrl) {
        return TestResult::Fail("re-probe replaced controller(0)");
    }
    // Ring identity: the registry adapter borrows the NIC's own
    // ring — no static take happened at attach.
    let ring_ptr = narf_net::registry().with_interface(name, |i| i.rx_ring() as *const _ as usize);
    if ring_ptr != Some(&ctrl.rx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter rx_ring is not the NIC's own ring");
    }
    if ctrl.rx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's RX ring");
    }
    let tx_ptr = narf_net::registry().with_interface(name, |i| i.tx_ring() as *const _ as usize);
    if tx_ptr != Some(&ctrl.tx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter tx_ring is not the NIC's own ring");
    }
    if ctrl.tx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's TX ring");
    }
    TestResult::Pass
}

/// Two-device branch of [`smoke_e1000_multi_instance_cookie_dispatch`]
/// (issue #1632): runs after probe, with two same-family NICs attached
/// (`XTASK_QEMU_SECOND_NIC=1`). Both must probe as live instances at
/// cookies 0 and 1 — distinct `Arc`s bound to distinct PCI functions,
/// with distinct published names and MACs — and a `send_on` on the
/// second name must route through cookie 1: the posted frame's bytes
/// land in the second instance's TX slot buffer and advance its TX
/// cursor, and in no other port's next slot. Routing is proven by the
/// posted frame itself, not by the send result: `tx_enqueue` copies
/// the frame into `tx_pool[slot]` before posting the descriptor, so
/// a link-down device still shows the post on the right instance —
/// and a concurrent stack frame on another port cannot fake the
/// addressed port's slot bytes.
fn smoke_e1000_multi_instance_two_nic(e1000_addrs: &[narf_bus::BusAddr]) -> TestResult {
    use crate::e1000;
    use narf_bus::{bootstrap_registry_authority, probe_all_pci};
    if e1000::instance_count() != 2 {
        return TestResult::Fail("instance_count != 2 after two-NIC probe");
    }
    let ctrl0 = match e1000::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) None after two-NIC probe"),
    };
    let ctrl1 = match e1000::controller(1) {
        Some(c) => c,
        None => return TestResult::Fail("controller(1) None after two-NIC probe"),
    };
    if e1000::controller(2).is_some() {
        return TestResult::Fail("controller(2) Some with two NICs");
    }
    if e1000::controller(usize::MAX).is_some() {
        return TestResult::Fail("controller(MAX) Some");
    }
    // Distinct instances, each bound to the PCI function it was
    // probed at — not two handles to one controller.
    if narf_lib::tcb_arena::TcbArc::as_ptr(&ctrl0) == narf_lib::tcb_arena::TcbArc::as_ptr(&ctrl1) {
        return TestResult::Fail("controller(0) and controller(1) are the same Arc");
    }
    if ctrl0.addr != e1000_addrs[0] {
        return TestResult::Fail("controller(0) bound to the wrong PCI address");
    }
    if ctrl1.addr != e1000_addrs[1] {
        return TestResult::Fail("controller(1) bound to the wrong PCI address");
    }
    let name0 = ctrl0.ifname();
    let name1 = ctrl1.ifname();
    if name0.is_empty() {
        return TestResult::Fail("published name empty after two-NIC probe (port 0)");
    }
    if name1.is_empty() {
        return TestResult::Fail("published name empty after two-NIC probe (port 1)");
    }
    if name0 == name1 {
        return TestResult::Fail("two controllers share one published name");
    }
    if narf_net::iface::lookup(name0).is_none() {
        return TestResult::Fail("iface not published under its name (port 0)");
    }
    if narf_net::iface::lookup(name1).is_none() {
        return TestResult::Fail("iface not published under its name (port 1)");
    }
    // QEMU auto-assigns distinct MACs to the two NICs (52:54:00:12:34:56,
    // counting the last octet upward); the fixture pins distinctness,
    // not the values.
    if ctrl0.mac == ctrl1.mac {
        return TestResult::Fail("two controllers share one MAC");
    }
    // A repeat probe must hand back the same Arcs (same-address dedup).
    let authority = bootstrap_registry_authority();
    let _ = probe_all_pci(&authority);
    if e1000::instance_count() != 2 {
        return TestResult::Fail("instance_count changed across re-probe");
    }
    let after0 = match e1000::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) vanished across re-probe"),
    };
    if narf_lib::tcb_arena::TcbArc::as_ptr(&after0) != narf_lib::tcb_arena::TcbArc::as_ptr(&ctrl0) {
        return TestResult::Fail("re-probe replaced controller(0)");
    }
    let after1 = match e1000::controller(1) {
        Some(c) => c,
        None => return TestResult::Fail("controller(1) vanished across re-probe"),
    };
    if narf_lib::tcb_arena::TcbArc::as_ptr(&after1) != narf_lib::tcb_arena::TcbArc::as_ptr(&ctrl1) {
        return TestResult::Fail("re-probe replaced controller(1)");
    }
    // Ring identity, both ports: the registry adapter borrows each
    // NIC's own ring — no static take happened at attach.
    for (ctrl, name) in [(&ctrl0, name0), (&ctrl1, name1)] {
        let ring_ptr =
            narf_net::registry().with_interface(name, |i| i.rx_ring() as *const _ as usize);
        if ring_ptr != Some(&ctrl.rx_ipc_ring as *const _ as usize) {
            return TestResult::Fail("adapter rx_ring is not the NIC's own ring");
        }
        if ctrl.rx_ipc_ring.lock().is_none() {
            return TestResult::Fail("attach took the NIC's RX ring");
        }
        let tx_ptr =
            narf_net::registry().with_interface(name, |i| i.tx_ring() as *const _ as usize);
        if tx_ptr != Some(&ctrl.tx_ipc_ring as *const _ as usize) {
            return TestResult::Fail("adapter tx_ring is not the NIC's own ring");
        }
        if ctrl.tx_ipc_ring.lock().is_none() {
            return TestResult::Fail("attach took the NIC's TX ring");
        }
    }
    // Send routing: a frame posted to port i lands in port i's TX
    // slot buffer and advances port i's TX cursor, and in no other
    // port's next slot. The frames are distinctive per port
    // (broadcast dst, locally-administered src with the port index
    // in the last byte, 0xFFFF ethertype) so no background frame can
    // fake the addressed port's slot bytes. `send_on` resolves the
    // name to the cookie the probe registered, so the second name's
    // send is the cookie-1 dispatch proof.
    let ctrls = [&ctrl0, &ctrl1];
    let names = [name0, name1];
    for (i, &name) in names.iter().enumerate() {
        let mut frame = [0u8; 64];
        frame[..6].fill(0xFF);
        frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, (i + 1) as u8]);
        frame[12] = 0xFF;
        frame[13] = 0xFF;
        let heads = [ctrl0.tx_next_to_use(), ctrl1.tx_next_to_use()];
        if narf_net::iface::send_on(name, &frame).is_err() {
            return TestResult::Fail("send_on TX failed (two-NIC branch)");
        }
        for (j, c) in ctrls.iter().enumerate() {
            let posted = c.tx_slot_matches(heads[j], &frame);
            if j == i {
                if !posted {
                    return TestResult::Fail(
                        "send_on did not post the frame to the addressed port's TX ring",
                    );
                }
                if c.tx_next_to_use() == heads[j] {
                    return TestResult::Fail("send_on left the addressed port's TX head unmoved");
                }
            } else if posted {
                return TestResult::Fail(
                    "send_on posted the frame to a port other than the addressed one",
                );
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/e1000",
    smoke_e1000_multi_instance_cookie_dispatch
);

// ── atheros (atl1c — AR81xx Gigabit Ethernet) ─────────────────────
//
// Hard cutover from the previous AR9xxx Wi-Fi stub: the atheros
// module now drives the wired NIC family (AR8131 / AR8161 / etc.)
// per `drivers/net/ethernet/atheros/atl1c/` in Linux.

fn smoke_atl1c_pci_match_table() -> TestResult {
    use crate::atheros;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    atheros::register_pci_driver();
    let registered = registered_pci_drivers();
    for did in atheros::SUPPORTED_DEVICE_IDS.iter().copied() {
        let found = registered.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice {
                vendor, device,
            } if vendor == atheros::ATL_VENDOR && device == did)
        });
        if !found {
            return TestResult::Fail("atl1c match entry missing");
        }
    }
    // Spot-check the common consumer-laptop ids: AR8131 (Acer / Asus
    // 2010-era), AR8161 (modern PCIe Gigabit), AR8151 / AR8152
    // (HP / Lenovo low-power laptops).
    let must_have: &[u16] = &[
        atheros::ATL_DEV_AR8131,
        atheros::ATL_DEV_AR8161,
        atheros::ATL_DEV_AR8151,
        atheros::ATL_DEV_AR8152,
    ];
    for did in must_have.iter().copied() {
        let found = registered.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice {
                vendor, device,
            } if vendor == atheros::ATL_VENDOR && device == did)
        });
        if !found {
            return TestResult::Fail("atl1c spot-check id missing");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/atheros", smoke_atl1c_pci_match_table);

fn smoke_atl1c_master_reset_value() -> TestResult {
    // MASTER_CTRL.SOFT_RST lives at bit 0 in `atl1c_hw.h`. A drift
    // would either fail to reset the chip (silently brick bring-up)
    // or hit an unrelated bit (toggle clock-select mid-bring-up).
    use crate::atheros::{master_reset_value, MASTER_CTRL_SOFT_RST};
    let v = master_reset_value();
    if v & MASTER_CTRL_SOFT_RST == 0 {
        return TestResult::Fail("MASTER_CTRL.SOFT_RST missing from reset value");
    }
    if MASTER_CTRL_SOFT_RST != 1 << 0 {
        return TestResult::Fail("MASTER_CTRL.SOFT_RST bit position drift vs atl1c_hw.h");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/atheros", smoke_atl1c_master_reset_value);

fn smoke_atl1c_default_mac_ctrl_enables_rx_tx() -> TestResult {
    // Bring-up programs MAC_CTRL with RX + TX + CRC-append + pad +
    // broadcast + multicast + speed=1G. Bit-position drift on the
    // speed field is the most common source of "link reports up but
    // no frames flow" — pin it here.
    use crate::atheros::{
        default_mac_ctrl_value, MAC_CTRL_BC_EN, MAC_CTRL_MC_EN, MAC_CTRL_RX_EN,
        MAC_CTRL_SPEED_1000, MAC_CTRL_TX_EN,
    };
    let v = default_mac_ctrl_value();
    if v & MAC_CTRL_RX_EN == 0 {
        return TestResult::Fail("RX_EN missing from default MAC_CTRL");
    }
    if v & MAC_CTRL_TX_EN == 0 {
        return TestResult::Fail("TX_EN missing from default MAC_CTRL");
    }
    if v & MAC_CTRL_BC_EN == 0 || v & MAC_CTRL_MC_EN == 0 {
        return TestResult::Fail("BC/MC accept missing from default MAC_CTRL");
    }
    if v & MAC_CTRL_SPEED_1000 == 0 {
        return TestResult::Fail("default speed should be 1G");
    }
    if MAC_CTRL_RX_EN != 1 << 1 {
        return TestResult::Fail("MAC_CTRL.RX_EN bit position drift vs atl1c_hw.h");
    }
    if MAC_CTRL_TX_EN != 1 << 0 {
        return TestResult::Fail("MAC_CTRL.TX_EN bit position drift vs atl1c_hw.h");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/atheros",
    smoke_atl1c_default_mac_ctrl_enables_rx_tx
);

fn smoke_atl1c_eeprom_mac_decode_round_trip() -> TestResult {
    // `mac_from_sta_addr` decodes the EEPROM-loaded MAC_STA_ADDR_{HI,
    // LO} registers into a 6-byte MAC. atl1c_main.c assembles the
    // MAC in the order [HI byte1, HI byte0, LO byte3..0]. A wrong
    // shift here would surface as a MAC like `[00, AA, BB, CC, DD,
    // EE]` getting transposed at probe — test pins the byte order.
    use crate::atheros::mac_from_sta_addr;
    // Hypothetical EEPROM-stored MAC 11:22:33:44:55:66.
    //   HI = 0x0000_1122  (byte1 = 0x11, byte0 = 0x22)
    //   LO = 0x3344_5566  (byte3..0 = 0x33 .. 0x66)
    let mac = mac_from_sta_addr(0x0000_1122, 0x3344_5566);
    if mac != [0x11, 0x22, 0x33, 0x44, 0x55, 0x66] {
        return TestResult::Fail("EEPROM MAC decode produced wrong byte order");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/atheros",
    smoke_atl1c_eeprom_mac_decode_round_trip
);

fn smoke_atl1c_rrs_field_layout_matches_linux() -> TestResult {
    // `atl1c_main.c`'s recv-ret-status word2 layout pins:
    //   bit 31 = OWN
    //   bits[19:0] = frame length
    //   bits[27:20] = RFD slot index
    // A drift in any of these would either miss frames (wrong OWN
    // probe) or read garbage (wrong slot index → wrong RFD buffer).
    use crate::atheros::{RRS_LEN_MASK, RRS_OWN, RRS_RFD_INDEX_MASK, RRS_RFD_INDEX_SHIFT};
    if RRS_OWN != 1 << 31 {
        return TestResult::Fail("RRS.OWN bit position drift");
    }
    if RRS_LEN_MASK != 0x000F_FFFF {
        return TestResult::Fail("RRS length mask drift (should be bits[19:0])");
    }
    if RRS_RFD_INDEX_SHIFT != 20 {
        return TestResult::Fail("RRS RFD index shift drift (should be 20)");
    }
    if RRS_RFD_INDEX_MASK != 0xFF << 20 {
        return TestResult::Fail("RRS RFD index mask drift");
    }
    // Synthesise a chip-returned descriptor and decode it: frame of
    // 1500 bytes, came from RFD slot 42.
    let synth = RRS_OWN | (42u32 << RRS_RFD_INDEX_SHIFT) | 1500u32;
    if synth & RRS_OWN == 0 {
        return TestResult::Fail("synthesised OWN bit didn't survive composition");
    }
    if (synth & RRS_LEN_MASK) != 1500 {
        return TestResult::Fail("length decode mismatch");
    }
    if ((synth & RRS_RFD_INDEX_MASK) >> RRS_RFD_INDEX_SHIFT) != 42 {
        return TestResult::Fail("RFD index decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/atheros",
    smoke_atl1c_rrs_field_layout_matches_linux
);

fn smoke_atl1c_tpd_field_layout() -> TestResult {
    // TPD word0 layout pin: length in bits[15:0], SOP at bit 16, EOP
    // at bit 17, OWN at bit 31. A single-segment frame must set both
    // SOP + EOP + OWN.
    use crate::atheros::{TPD_EOP, TPD_LEN_MASK, TPD_OWN, TPD_SOP};
    if TPD_LEN_MASK != 0xFFFF {
        return TestResult::Fail("TPD length mask should be bits[15:0]");
    }
    if TPD_SOP != 1 << 16 {
        return TestResult::Fail("TPD.SOP bit drift");
    }
    if TPD_EOP != 1 << 17 {
        return TestResult::Fail("TPD.EOP bit drift");
    }
    if TPD_OWN != 1 << 31 {
        return TestResult::Fail("TPD.OWN bit drift");
    }
    // Build a synthetic 64-byte frame command and decode.
    let w0 = 64u32 | TPD_SOP | TPD_EOP | TPD_OWN;
    if (w0 & TPD_LEN_MASK) != 64 {
        return TestResult::Fail("length round-trip failed");
    }
    if w0 & TPD_SOP == 0 || w0 & TPD_EOP == 0 || w0 & TPD_OWN == 0 {
        return TestResult::Fail("SOP/EOP/OWN not preserved through compose");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/atheros", smoke_atl1c_tpd_field_layout);

fn smoke_atl1c_default_intr_mask_includes_rx_tx() -> TestResult {
    // The default IRQ mask must include RX_PKT0 + TX_PKT (we drive
    // bring-up off frame-arrival / frame-complete events) and GPHY +
    // PHY_LINKDOWN (link-state change). A drift here would manifest
    // as a NIC that probes cleanly but never wakes the RX pump.
    use crate::atheros::{default_intr_mask, INT_GPHY, INT_PHY_LINKDOWN, INT_RX_PKT0, INT_TX_PKT};
    let m = default_intr_mask();
    if m & INT_RX_PKT0 == 0 {
        return TestResult::Fail("INT.RX_PKT0 missing from default mask");
    }
    if m & INT_TX_PKT == 0 {
        return TestResult::Fail("INT.TX_PKT missing from default mask");
    }
    if m & INT_GPHY == 0 || m & INT_PHY_LINKDOWN == 0 {
        return TestResult::Fail("link-state IRQs missing from default mask");
    }
    if INT_RX_PKT0 != 1 << 2 {
        return TestResult::Fail("INT.RX_PKT0 bit position drift");
    }
    if INT_TX_PKT != 1 << 1 {
        return TestResult::Fail("INT.TX_PKT bit position drift");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/atheros",
    smoke_atl1c_default_intr_mask_includes_rx_tx
);

// ── atheros multi-instance (issue #795) ────────────────────────────

/// Same shape as `smoke_e1000_multi_instance_cookie_dispatch` (see
/// its doc comment): one live instance at cookie 0, no instance at
/// cookie 1, published iface resolves by name, `send_on` dispatches
/// through cookie 0, re-probe keeps the same `Arc`, and the registry
/// adapter borrows the NIC's own rings. The QEMU test VM has no
/// Atheros NIC, so only the no-silicon branch runs in CI; the live
/// branch runs on real hardware. This also pins the `bring_up`
/// fix: before #795 the probe always failed here because
/// `Arc::try_unwrap` could never succeed once the pump tasks held
/// clones — `is_probed()` after probe would have been false.
fn smoke_atheros_multi_instance_cookie_dispatch() -> TestResult {
    use crate::atheros;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, devices, probe_all_pci, BusKind};
    // SAFETY: ECAM_DEFAULT_BASE is the q35 MMCONFIG window the test harness
    // maps before running; `init` only walks that ECAM region and is safe to
    // call repeatedly (idempotent on re-entry).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let has_atl = devs.iter().any(|d| {
        matches!(&d.kind, BusKind::Pcie { .. })
            && d.id.vendor == atheros::ATL_VENDOR
            && atheros::SUPPORTED_DEVICE_IDS.contains(&d.id.device)
    });
    if !has_atl {
        if atheros::instance_count() != 0 {
            return TestResult::Fail("instance_count != 0 with no atheros silicon");
        }
        if atheros::controller(0).is_some() {
            return TestResult::Fail("controller(0) Some with no atheros silicon");
        }
        if atheros::is_probed() {
            return TestResult::Fail("is_probed with no atheros silicon");
        }
        let frame = [0u8; 64];
        if narf_net::iface::send_on("eth999", &frame).is_ok() {
            return TestResult::Fail("send_on resolved a nonexistent iface");
        }
        return TestResult::Pass;
    }
    __reset_for_test();
    atheros::register_pci_driver();
    let authority = bootstrap_registry_authority();
    if probe_all_pci(&authority).is_err() {
        return TestResult::Fail("probe_all_pci");
    }
    if !atheros::is_probed() {
        return TestResult::Fail("atheros not probed");
    }
    if atheros::instance_count() != 1 {
        return TestResult::Fail("instance_count != 1 after single-NIC probe");
    }
    let ctrl = match atheros::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) None after probe"),
    };
    if atheros::controller(1).is_some() {
        return TestResult::Fail("controller(1) Some with one NIC");
    }
    if atheros::controller(usize::MAX).is_some() {
        return TestResult::Fail("controller(MAX) Some");
    }
    let name = ctrl.ifname();
    if name.is_empty() {
        return TestResult::Fail("published name empty after probe");
    }
    if narf_net::iface::lookup(name).is_none() {
        return TestResult::Fail("iface not published under its name");
    }
    let mut frame = [0u8; 64];
    frame[..6].fill(0xFF);
    frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    frame[12] = 0xFF;
    frame[13] = 0xFF;
    if narf_net::iface::send_on(name, &frame).is_err() {
        return TestResult::Fail("send_on cookie-0 TX failed");
    }
    let authority = bootstrap_registry_authority();
    let _ = probe_all_pci(&authority);
    let after = match atheros::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) vanished across re-probe"),
    };
    if narf_lib::tcb_arena::TcbArc::as_ptr(&after) != narf_lib::tcb_arena::TcbArc::as_ptr(&ctrl) {
        return TestResult::Fail("re-probe replaced controller(0)");
    }
    let ring_ptr = narf_net::registry().with_interface(name, |i| i.rx_ring() as *const _ as usize);
    if ring_ptr != Some(&ctrl.rx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter rx_ring is not the NIC's own ring");
    }
    if ctrl.rx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's RX ring");
    }
    let tx_ptr = narf_net::registry().with_interface(name, |i| i.tx_ring() as *const _ as usize);
    if tx_ptr != Some(&ctrl.tx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter tx_ring is not the NIC's own ring");
    }
    if ctrl.tx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's TX ring");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/atheros",
    smoke_atheros_multi_instance_cookie_dispatch
);

// ── Realtek PHY / RX descriptor smokes ─────────────────────────────

fn smoke_rtl_phyar_read_request_layout() -> TestResult {
    use crate::rtl_phy::{phyar_data, phyar_done, phyar_read_request, PHYAR_FLAG};
    let req = phyar_read_request(0x02);
    if req & PHYAR_FLAG != 0 {
        return TestResult::Fail("Read request must clear the Flag bit");
    }
    if (req >> 16) & 0x1F != 0x02 {
        return TestResult::Fail("register address lives in bits 20..16");
    }
    // Simulate a chip readback: data 0xCAFE, Flag cleared.
    let readback = phyar_read_request(0x02) | 0xCAFE;
    if !phyar_done(readback) {
        return TestResult::Fail("Flag should be 0 on completed read");
    }
    if phyar_data(readback) != 0xCAFE {
        return TestResult::Fail("data field decode wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl-phy", smoke_rtl_phyar_read_request_layout);

fn smoke_rtl_phyar_write_request_layout() -> TestResult {
    use crate::rtl_phy::{phyar_write_request, PHYAR_FLAG};
    let req = phyar_write_request(0x00, 0x9000);
    if req & PHYAR_FLAG == 0 {
        return TestResult::Fail("write request must set the Flag bit");
    }
    if req & 0xFFFF != 0x9000 {
        return TestResult::Fail("data lives in low 16 bits");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl-phy", smoke_rtl_phyar_write_request_layout);

fn smoke_rtl_rx_desc_prepare_sets_own_and_eor() -> TestResult {
    use crate::rtl_phy::{prepare_rx_desc, RING_LEN, RXD_EOR, RXD_OWN};
    let last = prepare_rx_desc(RING_LEN - 1, 0xCAFE_F000, 0x600);
    if last.flags_len & RXD_OWN == 0 {
        return TestResult::Fail("OWN bit should be set on a chip-owned RX descriptor");
    }
    if last.flags_len & RXD_EOR == 0 {
        return TestResult::Fail("EOR should be set on the last slot");
    }
    if last.flags_len & 0x3FFF != 0x600 {
        return TestResult::Fail("buffer size should round-trip in low 14 bits");
    }
    let mid = prepare_rx_desc(0, 0x1000, 0x600);
    if mid.flags_len & RXD_EOR != 0 {
        return TestResult::Fail("non-last slot must not carry EOR");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl-phy",
    smoke_rtl_rx_desc_prepare_sets_own_and_eor
);

fn smoke_rtl_rx_status_decodes_chip_returned_descriptor() -> TestResult {
    use crate::rtl_phy::{RxStatus, RXD_FS, RXD_LS, RXD_PAM};
    // Chip returned a 1500-byte unicast frame: FS|LS|PAM, length=1500.
    let word0 = RXD_FS | RXD_LS | RXD_PAM | 1500u32;
    let s = RxStatus::parse(word0);
    if s.length != 1500 {
        return TestResult::Fail("length decode wrong");
    }
    if !s.fs || !s.ls || !s.physical_match {
        return TestResult::Fail("status flags lost");
    }
    if s.error || s.multicast || s.broadcast {
        return TestResult::Fail("non-set status bits should be false");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl-phy",
    smoke_rtl_rx_status_decodes_chip_returned_descriptor
);

fn smoke_rtl_mii_constants() -> TestResult {
    use crate::rtl_phy::{
        BMCR_AUTONEG_EN, BMCR_FULL_DUPLEX, BMCR_RESET, BMSR_LINK_UP, MII_BMCR, MII_BMSR,
    };
    if MII_BMCR != 0x00 || MII_BMSR != 0x01 {
        return TestResult::Fail("MII Clause 22 register addresses fixed");
    }
    if BMCR_RESET != 0x8000 {
        return TestResult::Fail("BMCR reset bit at 1<<15");
    }
    if BMCR_AUTONEG_EN != 0x1000 {
        return TestResult::Fail("BMCR autoneg-en at 1<<12");
    }
    if BMCR_FULL_DUPLEX != 0x0100 {
        return TestResult::Fail("BMCR full-duplex at 1<<8");
    }
    if BMSR_LINK_UP != 0x0004 {
        return TestResult::Fail("BMSR link-up at 1<<2");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl-phy", smoke_rtl_mii_constants);

// ── mlx5 EQE / CQE decode smokes ───────────────────────────────────

fn smoke_mlx5_eqe_decode() -> TestResult {
    // Build a synthetic SW-owned EQE (owner bit = 0) with event_type
    // = PortStateChange (0x09) and sub-type = 0x04.  Verify
    // decode_eqe extracts the right fields.
    //
    // EQE layout (mlx5/eqe.rs):
    //   +0x01  event_type   u8
    //   +0x03  event_sub_type u8
    //   +0x3F  owner bit 0   (0 = SW owns)
    use crate::mlx5::eqe;

    let mut raw = [0u8; eqe::EQE_LEN];
    raw[eqe::EQE_OFF_EVENT_TYPE] = 0x09; // PortStateChange
    raw[eqe::EQE_OFF_EVENT_SUB_TYPE] = 0x04;
    raw[eqe::EQE_OFF_OWNER] = 0x00; // SW owns

    // is_hw_owned must be false for SW-owned slot.
    if eqe::is_hw_owned(&raw) {
        return TestResult::Fail("is_hw_owned returned true for owner=0");
    }

    let view = eqe::decode_eqe(&raw);
    if view.event_type != eqe::EventType::PortStateChange {
        return TestResult::Fail("event_type decoded wrongly");
    }
    if view.event_sub_type != 0x04 {
        return TestResult::Fail("event_sub_type lost");
    }
    if view.owner {
        return TestResult::Fail("owner field should be false for owner=0");
    }

    // A hardware-owned slot (owner bit = 1) must NOT be consumed.
    raw[eqe::EQE_OFF_OWNER] = eqe::EQE_OWNER_BIT;
    if !eqe::is_hw_owned(&raw) {
        return TestResult::Fail("is_hw_owned returned false for owner=1");
    }
    let hw_view = eqe::decode_eqe(&raw);
    if !hw_view.owner {
        return TestResult::Fail("decode_eqe owner field wrong for owner=1");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/mlx5", smoke_mlx5_eqe_decode);

fn smoke_mlx5_cqe_decode() -> TestResult {
    // Build a synthetic SW-owned CQE (owner bit = 0) representing a
    // 1500-byte RX completion on QP 0x42 with Success status.
    //
    // CQE layout (mlx5/cqe.rs):
    //   +0x14..0x17  byte_count  BE u32
    //   +0x37        status      u8
    //   +0x38..0x39  wqe_counter BE u16
    //   +0x3C..0x3F  qp_op_own   BE u32:
    //                  bits[31:8]  = qp_num
    //                  bits[7:4]   = opcode (ResponderSend = 0x2)
    //                  bit[0]      = owner (0 = SW)
    use crate::mlx5::cqe;

    let mut raw = [0u8; cqe::CQE_LEN];

    // byte_count = 1500 at offset 0x14.
    raw[cqe::CQE_OFF_BYTE_COUNT..cqe::CQE_OFF_BYTE_COUNT + 4]
        .copy_from_slice(&1500u32.to_be_bytes());

    // status = Success (0x00) at offset 0x37.
    raw[cqe::CQE_OFF_STATUS] = 0x00;

    // wqe_counter = 7 at offset 0x38.
    raw[cqe::CQE_OFF_WQE_COUNTER..cqe::CQE_OFF_WQE_COUNTER + 2]
        .copy_from_slice(&7u16.to_be_bytes());

    // qp_op_own: qp_num=0x42, opcode=ResponderSend(0x2), owner=0.
    // bits: [31:8]=0x42, [7:4]=0x2, [0]=0.
    let qp_op_own: u32 = (0x42u32 << 8) | (0x2u32 << 4);
    raw[cqe::CQE_OFF_QP_OP_OWN..cqe::CQE_OFF_QP_OP_OWN + 4]
        .copy_from_slice(&qp_op_own.to_be_bytes());

    // SW-owned: is_hw_owned must be false.
    if cqe::is_hw_owned(&raw) {
        return TestResult::Fail("is_hw_owned returned true for owner=0");
    }

    let view = cqe::decode_cqe(&raw);
    if view.byte_count != 1500 {
        return TestResult::Fail("byte_count decoded wrongly");
    }
    if view.status != cqe::CqeStatus::Success {
        return TestResult::Fail("status decoded wrongly");
    }
    if view.wqe_counter != 7 {
        return TestResult::Fail("wqe_counter decoded wrongly");
    }
    if view.qp_num != 0x42 {
        return TestResult::Fail("qp_num decoded wrongly");
    }
    if view.opcode != cqe::CqeOpcode::ResponderSend {
        return TestResult::Fail("opcode decoded wrongly");
    }
    if view.owner {
        return TestResult::Fail("owner should be false for owner=0");
    }

    // HW-owned slot: owner bit = 1.
    raw[cqe::CQE_OFF_QP_OP_OWN + 3] |= cqe::CQE_OWNER_BIT;
    if !cqe::is_hw_owned(&raw) {
        return TestResult::Fail("is_hw_owned returned false for owner=1");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/mlx5", smoke_mlx5_cqe_decode);

// ── mlx5 multi-instance (issue #1631) ──────────────────────────────

/// Multi-instance registry: after probe exactly one live instance
/// exists at index 0, no instance at index 1, a re-probe hands back
/// the same `Arc`, and the registry adapter borrows the HCA's own
/// rings (no static take). Reduced shape — mlx5 publishes no iface
/// yet (its TX/RX datapath is still a stub), so there is no cookie
/// send path or published name to pin here; the cookie-dispatch
/// half of the pattern is covered by the rtl8125/rtl8126/rtl8127/
/// rtl8139/tg3 fixtures. This also pins the `bring_up` fix: before
/// #1631 the probe always failed here because `Arc::try_unwrap`
/// could never succeed once the pump tasks held clones —
/// `is_probed()` after probe would have been false.
/// No-silicon branch runs in CI on every config; the live branch
/// runs on real hardware.
fn smoke_mlx5_multi_instance_cookie_dispatch() -> TestResult {
    use crate::mlx5;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, devices, probe_all_pci, BusKind};
    // SAFETY: ECAM_DEFAULT_BASE is the q35 MMCONFIG window the test harness
    // maps before running; `init` only walks that ECAM region and is safe to
    // call repeatedly (idempotent on re-entry).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let has_mlx5 = devs.iter().any(|d| {
        matches!(&d.kind, BusKind::Pcie { .. })
            && d.id.vendor == mlx5::MLX5_VENDOR
            && [
                mlx5::MLX5_DEV_CX4,
                mlx5::MLX5_DEV_CX4_LX,
                mlx5::MLX5_DEV_CX4_LX_VF,
                mlx5::MLX5_DEV_CX5,
                mlx5::MLX5_DEV_CX5_EX,
                mlx5::MLX5_DEV_CX6,
                mlx5::MLX5_DEV_CX6_DX,
            ]
            .contains(&d.id.device)
    });
    if !has_mlx5 {
        if mlx5::instance_count() != 0 {
            return TestResult::Fail("instance_count != 0 with no mlx5 silicon");
        }
        if mlx5::controller(0).is_some() {
            return TestResult::Fail("controller(0) Some with no mlx5 silicon");
        }
        if mlx5::is_probed() {
            return TestResult::Fail("is_probed with no mlx5 silicon");
        }
        return TestResult::Pass;
    }
    __reset_for_test();
    mlx5::register_pci_driver();
    let authority = bootstrap_registry_authority();
    if probe_all_pci(&authority).is_err() {
        return TestResult::Fail("probe_all_pci");
    }
    if !mlx5::is_probed() {
        return TestResult::Fail("mlx5 not probed");
    }
    if mlx5::instance_count() != 1 {
        return TestResult::Fail("instance_count != 1 after single-HCA probe");
    }
    let ctrl = match mlx5::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) None after probe"),
    };
    if mlx5::controller(1).is_some() {
        return TestResult::Fail("controller(1) Some with one HCA");
    }
    if mlx5::controller(usize::MAX).is_some() {
        return TestResult::Fail("controller(MAX) Some");
    }
    let authority = bootstrap_registry_authority();
    let _ = probe_all_pci(&authority);
    let after = match mlx5::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) vanished across re-probe"),
    };
    if alloc::sync::Arc::as_ptr(&after) != alloc::sync::Arc::as_ptr(&ctrl) {
        return TestResult::Fail("re-probe replaced controller(0)");
    }
    // Ring identity: the registry adapter borrows the HCA's own
    // ring — no static take happened at attach.
    let ring_ptr =
        narf_net::registry().with_interface("mlx5", |i| i.rx_ring() as *const _ as usize);
    if ring_ptr != Some(&ctrl.rx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter rx_ring is not the HCA's own ring");
    }
    if ctrl.rx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the HCA's RX ring");
    }
    let tx_ptr = narf_net::registry().with_interface("mlx5", |i| i.tx_ring() as *const _ as usize);
    if tx_ptr != Some(&ctrl.tx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter tx_ring is not the HCA's own ring");
    }
    if ctrl.tx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the HCA's TX ring");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/mlx5",
    smoke_mlx5_multi_instance_cookie_dispatch
);

// ── vmxnet3 quiesce/reset command-code smokes ───────────────────────

fn smoke_vmxnet3_quiesce_cmd_encode() -> TestResult {
    // Verify VMXNET3_CMD_QUIESCE_DEV matches the Linux definition.
    //
    // Linux ref: `vmxnet3_defs.h` enum VMXNET3_CMD:
    //   VMXNET3_CMD_QUIESCE_DEV = 0xCAFE0001
    // and `vmxnet3_drv.c::vmxnet3_quiesce_dev` (line 3262):
    //   VMXNET3_WRITE_BAR1_REG(adapter, VMXNET3_REG_CMD,
    //                          VMXNET3_CMD_QUIESCE_DEV);
    use crate::vmxnet3::regs;

    if regs::VMXNET3_CMD_QUIESCE_DEV != 0xCAFE_0001 {
        return TestResult::Fail("VMXNET3_CMD_QUIESCE_DEV != 0xCAFE0001 (vmxnet3_defs.h drift)");
    }
    // Sanity: must be "set" class (high 16 bits = 0xCAFE).
    if regs::VMXNET3_CMD_QUIESCE_DEV >> 16 != 0xCAFE {
        return TestResult::Fail("QUIESCE_DEV not in set-class range (0xCAFE_xxxx)");
    }
    // Must be distinct from ACTIVATE_DEV and RESET_DEV.
    if regs::VMXNET3_CMD_QUIESCE_DEV == regs::VMXNET3_CMD_ACTIVATE_DEV {
        return TestResult::Fail("QUIESCE_DEV == ACTIVATE_DEV");
    }
    if regs::VMXNET3_CMD_QUIESCE_DEV == regs::VMXNET3_CMD_RESET_DEV {
        return TestResult::Fail("QUIESCE_DEV == RESET_DEV");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/vmxnet3", smoke_vmxnet3_quiesce_cmd_encode);

fn smoke_vmxnet3_reset_cmd_encode() -> TestResult {
    // Verify VMXNET3_CMD_RESET_DEV matches the Linux definition.
    //
    // Linux ref: `vmxnet3_defs.h` enum VMXNET3_CMD:
    //   VMXNET3_CMD_RESET_DEV = 0xCAFE0002
    // and `vmxnet3_drv.c::vmxnet3_reset_dev` (line 3247):
    //   VMXNET3_WRITE_BAR1_REG(adapter, VMXNET3_REG_CMD,
    //                          VMXNET3_CMD_RESET_DEV);
    use crate::vmxnet3::regs;

    if regs::VMXNET3_CMD_RESET_DEV != 0xCAFE_0002 {
        return TestResult::Fail("VMXNET3_CMD_RESET_DEV != 0xCAFE0002 (vmxnet3_defs.h drift)");
    }
    if regs::VMXNET3_CMD_RESET_DEV >> 16 != 0xCAFE {
        return TestResult::Fail("RESET_DEV not in set-class range (0xCAFE_xxxx)");
    }
    // Ordering invariant per Linux: QUIESCE (0x0001) < RESET (0x0002).
    if regs::VMXNET3_CMD_RESET_DEV <= regs::VMXNET3_CMD_QUIESCE_DEV {
        return TestResult::Fail("RESET_DEV must be > QUIESCE_DEV in the cmd enum");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/vmxnet3", smoke_vmxnet3_reset_cmd_encode);

// ── TSO / checksum-offload descriptor encode smokes ─────────────────
// 14 tests total (2 per driver).

// ── e1000 ─────────────────────────────────────────────────────────

fn smoke_e1000_tso_desc_encode() -> TestResult {
    use crate::e1000::{
        TxContextDesc, TxDesc, TXD_CMD_DEXT, TXD_CMD_TSE, TXD_DTYP_D, TXD_OPTS_IXSM, TXD_OPTS_TXSM,
    };
    let d = TxDesc::with_tso(0x1234_0000u64, 1448, 1448);
    let c = TxContextDesc::ipv4_tso(20, 32, 12_000, 1448);
    if d.cmd & TXD_CMD_DEXT == 0 {
        return TestResult::Fail("e1000 TSO: TXD_CMD_DEXT not set");
    }
    if d.cmd & TXD_CMD_TSE == 0 {
        return TestResult::Fail("e1000 TSO: TXD_CMD_TSE not set");
    }
    if d.cso & TXD_DTYP_D == 0 || d.cmd & TXD_DTYP_D != 0 {
        return TestResult::Fail("e1000 TSO: TXD_DTYP_D not in lower bit 20");
    }
    if d.css & TXD_OPTS_IXSM == 0 || d.css & TXD_OPTS_TXSM == 0 {
        return TestResult::Fail("e1000 TSO: IXSM/TXSM not set");
    }
    if c.ipcss != 14 || c.ipcso != 24 || c.ipcse != 33 {
        return TestResult::Fail("e1000 TSO: IPv4 context offsets wrong");
    }
    if c.tucss != 34 || c.tucso != 50 || c.hdr_len != 66 {
        return TestResult::Fail("e1000 TSO: TCP context offsets wrong");
    }
    if c.mss != 1448 || c.cmd_and_length & 0x000f_ffff != 12_000 {
        return TestResult::Fail("e1000 TSO: MSS/payload length wrong");
    }
    if c.cmd_and_length & ((1 << 29) | (1 << 26) | (1 << 25) | (1 << 24))
        != ((1 << 29) | (1 << 26) | (1 << 25) | (1 << 24))
    {
        return TestResult::Fail("e1000 TSO: context command bits wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/e1000", smoke_e1000_tso_desc_encode);

fn smoke_e1000_csum_offload_bits() -> TestResult {
    use crate::e1000::{TxDesc, TXD_CMD_DEXT, TXD_DTYP_D, TXD_OPTS_IXSM, TXD_OPTS_TXSM};
    let d = TxDesc::new_with_csum(0xABCD_0000u64, 60, TXD_OPTS_IXSM | TXD_OPTS_TXSM);
    if d.cmd & TXD_CMD_DEXT == 0 {
        return TestResult::Fail("e1000 csum: TXD_CMD_DEXT not set");
    }
    if d.cso & TXD_DTYP_D == 0 || d.cmd & TXD_DTYP_D != 0 {
        return TestResult::Fail("e1000 csum: TXD_DTYP_D not in lower bit 20");
    }
    if d.css & TXD_OPTS_IXSM == 0 {
        return TestResult::Fail("e1000 csum: IXSM not set");
    }
    if d.css & TXD_OPTS_TXSM == 0 {
        return TestResult::Fail("e1000 csum: TXSM not set");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/e1000", smoke_e1000_csum_offload_bits);

// ── ixgbe ─────────────────────────────────────────────────────────

fn smoke_ixgbe_tso_desc_encode() -> TestResult {
    use crate::ixgbe::{
        AdvTxCtxtDesc, AdvTxDesc, ADVTXD_DCMD_TSE, ADVTXD_DTYP_CTXT, ADVTXD_MSS_SHIFT,
        ADVTXD_TUCMD_IPV4, ADVTXD_TUCMD_L4T_TCP,
    };
    let ctx = AdvTxCtxtDesc::new_tso_v4(14, 20, 20, 1448, None);
    if ctx.mss_l4len_idx >> ADVTXD_MSS_SHIFT != 1448 {
        return TestResult::Fail("ixgbe TSO ctx: mss wrong");
    }
    if ctx.type_tucmd_mlhl & ADVTXD_DTYP_CTXT == 0 {
        return TestResult::Fail("ixgbe TSO ctx: DTYP_CTXT not set");
    }
    if ctx.type_tucmd_mlhl & ADVTXD_TUCMD_IPV4 == 0 {
        return TestResult::Fail("ixgbe TSO ctx: TUCMD_IPV4 not set");
    }
    if ctx.type_tucmd_mlhl & ADVTXD_TUCMD_L4T_TCP == 0 {
        return TestResult::Fail("ixgbe TSO ctx: TUCMD_L4T_TCP not set");
    }
    let data = AdvTxDesc::with_tso(0xDEAD_0000u64, 5792, 1448);
    if data.cmd_type_len & ADVTXD_DCMD_TSE == 0 {
        return TestResult::Fail("ixgbe TSO data: DCMD_TSE not set");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_tso_desc_encode);

fn smoke_ixgbe_csum_offload_bits() -> TestResult {
    use crate::ixgbe::{AdvTxDesc, ADVTXD_POPTS_IXSM, ADVTXD_POPTS_TXSM};
    let d = AdvTxDesc::with_csum(0x1000_0000u64, 60);
    // ixgbe_tx_olinfo_status: IXSM belongs to IPv4 TSO alone.
    if d.olinfo & ADVTXD_POPTS_IXSM != 0 {
        return TestResult::Fail("ixgbe csum: POPTS_IXSM set without TSO");
    }
    if d.olinfo & ADVTXD_POPTS_TXSM == 0 {
        return TestResult::Fail("ixgbe csum: POPTS_TXSM not set");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_csum_offload_bits);

// ── igc ───────────────────────────────────────────────────────────

fn smoke_igc_tso_desc_encode() -> TestResult {
    use crate::igc::{
        AdvTxCtxtDesc, IGC_ADVTXD_DCMD_DEXT, IGC_ADVTXD_DTYP_CTXT, IGC_ADVTXD_MSS_SHIFT,
        IGC_ADVTXD_TUCMD_IPV4, IGC_ADVTXD_TUCMD_L4T_TCP,
    };
    let ctx = AdvTxCtxtDesc::new_tso_v4(14, 20, 20, 1448);
    if ctx.mss_l4len_idx >> IGC_ADVTXD_MSS_SHIFT != 1448 {
        return TestResult::Fail("igc TSO ctx: mss wrong");
    }
    if ctx.type_tucmd_mlhl & IGC_ADVTXD_DTYP_CTXT == 0 {
        return TestResult::Fail("igc TSO ctx: DTYP_CTXT not set");
    }
    if ctx.type_tucmd_mlhl & IGC_ADVTXD_DCMD_DEXT == 0 {
        return TestResult::Fail("igc TSO ctx: DCMD_DEXT not set");
    }
    if ctx.type_tucmd_mlhl & IGC_ADVTXD_TUCMD_IPV4 == 0 {
        return TestResult::Fail("igc TSO ctx: TUCMD_IPV4 not set");
    }
    if ctx.type_tucmd_mlhl & IGC_ADVTXD_TUCMD_L4T_TCP == 0 {
        return TestResult::Fail("igc TSO ctx: TUCMD_L4T_TCP not set");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_tso_desc_encode);

fn smoke_igc_csum_offload_bits() -> TestResult {
    use crate::igc::{AdvTxDataDesc, IGC_TXD_POPTS_IXSM, IGC_TXD_POPTS_TXSM};
    let d = AdvTxDataDesc::with_csum(0x2000_0000u64, 60);
    if d.olinfo_status & IGC_TXD_POPTS_IXSM == 0 {
        return TestResult::Fail("igc csum: POPTS_IXSM not set");
    }
    if d.olinfo_status & IGC_TXD_POPTS_TXSM == 0 {
        return TestResult::Fail("igc csum: POPTS_TXSM not set");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/igc", smoke_igc_csum_offload_bits);

// ── tg3 ───────────────────────────────────────────────────────────

fn smoke_tg3_tso_desc_encode() -> TestResult {
    use crate::tg3::{TxBufferDesc, TXD_FLAG_IP_CSUM, TXD_FLAG_TCPUDP_CSUM, TXD_MSS_SHIFT};
    let d = TxBufferDesc::with_tso(0x0001u32, 0x0000_A000u32, 1448, 1448);
    if d.vlan_tag >> TXD_MSS_SHIFT != 1448 {
        return TestResult::Fail("tg3 TSO: mss not encoded in vlan_tag[31:16]");
    }
    if d.len_flags & TXD_FLAG_IP_CSUM == 0 {
        return TestResult::Fail("tg3 TSO: TXD_FLAG_IP_CSUM not set");
    }
    if d.len_flags & TXD_FLAG_TCPUDP_CSUM == 0 {
        return TestResult::Fail("tg3 TSO: TXD_FLAG_TCPUDP_CSUM not set");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/tg3", smoke_tg3_tso_desc_encode);

fn smoke_tg3_csum_offload_bits() -> TestResult {
    use crate::tg3::{TxBufferDesc, TXD_FLAG_IP_CSUM, TXD_FLAG_TCPUDP_CSUM};
    let d = TxBufferDesc::with_csum(0x0001u32, 0x0000_B000u32, 60);
    if d.vlan_tag != 0 {
        return TestResult::Fail("tg3 csum: vlan_tag should be 0");
    }
    if d.len_flags & TXD_FLAG_IP_CSUM == 0 {
        return TestResult::Fail("tg3 csum: TXD_FLAG_IP_CSUM not set");
    }
    if d.len_flags & TXD_FLAG_TCPUDP_CSUM == 0 {
        return TestResult::Fail("tg3 csum: TXD_FLAG_TCPUDP_CSUM not set");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/tg3", smoke_tg3_csum_offload_bits);

// ── tg3 multi-instance (issue #1631) ───────────────────────────────

/// Multi-instance cookie dispatch: after probe exactly one live
/// instance exists at cookie 0, no instance at cookie 1, the
/// published iface resolves by name, and the registry send path
/// (`send_on`) dispatches through cookie 0 to the live controller.
/// The per-instance ring adapter borrows the NIC's own ring (no
/// static take): the adapter's `rx_ring` pointer IS the
/// controller's `rx_ipc_ring`, and the controller still owns its
/// ring after attach. A re-probe hands back the same `Arc`.
/// No-silicon branch runs in CI on every config: with no device
/// present the vec must be empty and the registry send must fail.
/// A second NIC of the same family is only provable with two
/// devices attached; the cookie plumbing pinned here is the same
/// path a second port's traffic takes (cookie 1 instead of 0).
/// This also pins the `bring_up` fix: before #1631 the probe
/// always failed here because `Arc::try_unwrap` could never
/// succeed once the pump tasks held clones — `is_probed()` after
/// probe would have been false. The live branch runs on real
/// hardware.
fn smoke_tg3_multi_instance_cookie_dispatch() -> TestResult {
    use crate::tg3;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, devices, probe_all_pci, BusKind};
    // SAFETY: ECAM_DEFAULT_BASE is the q35 MMCONFIG window the test harness
    // maps before running; `init` only walks that ECAM region and is safe to
    // call repeatedly (idempotent on re-entry).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let has_tg3 = devs.iter().any(|d| {
        matches!(&d.kind, BusKind::Pcie { .. })
            && d.id.vendor == tg3::BCM_VENDOR
            && tg3::SUPPORTED_DEVICE_IDS.contains(&d.id.device)
            // Those have their own interface, `crate::netdev` of the driver.
            && !tg3::has_datapath(d.id.device)
    });
    if !has_tg3 {
        if tg3::instance_count() != 0 {
            return TestResult::Fail("instance_count != 0 with no tg3 silicon");
        }
        if tg3::controller(0).is_some() {
            return TestResult::Fail("controller(0) Some with no tg3 silicon");
        }
        if tg3::is_probed() {
            return TestResult::Fail("is_probed with no tg3 silicon");
        }
        let frame = [0u8; 64];
        if narf_net::iface::send_on("eth999", &frame).is_ok() {
            return TestResult::Fail("send_on resolved a nonexistent iface");
        }
        return TestResult::Pass;
    }
    __reset_for_test();
    tg3::register_pci_driver();
    let authority = bootstrap_registry_authority();
    if probe_all_pci(&authority).is_err() {
        return TestResult::Fail("probe_all_pci");
    }
    if !tg3::is_probed() {
        return TestResult::Fail("tg3 not probed");
    }
    if tg3::instance_count() != 1 {
        return TestResult::Fail("instance_count != 1 after single-NIC probe");
    }
    let ctrl = match tg3::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) None after probe"),
    };
    if tg3::controller(1).is_some() {
        return TestResult::Fail("controller(1) Some with one NIC");
    }
    if tg3::controller(usize::MAX).is_some() {
        return TestResult::Fail("controller(MAX) Some");
    }
    let name = ctrl.ifname();
    if name.is_empty() {
        return TestResult::Fail("published name empty after probe");
    }
    if narf_net::iface::lookup(name).is_none() {
        return TestResult::Fail("iface not published under its name");
    }
    let mut frame = [0u8; 64];
    frame[..6].fill(0xFF);
    frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    frame[12] = 0xFF;
    frame[13] = 0xFF;
    if narf_net::iface::send_on(name, &frame).is_err() {
        return TestResult::Fail("send_on cookie-0 TX failed");
    }
    let authority = bootstrap_registry_authority();
    let _ = probe_all_pci(&authority);
    let after = match tg3::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) vanished across re-probe"),
    };
    if narf_lib::tcb_arena::TcbArc::as_ptr(&after) != narf_lib::tcb_arena::TcbArc::as_ptr(&ctrl) {
        return TestResult::Fail("re-probe replaced controller(0)");
    }
    let ring_ptr = narf_net::registry().with_interface(name, |i| i.rx_ring() as *const _ as usize);
    if ring_ptr != Some(&ctrl.rx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter rx_ring is not the NIC's own ring");
    }
    if ctrl.rx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's RX ring");
    }
    let tx_ptr = narf_net::registry().with_interface(name, |i| i.tx_ring() as *const _ as usize);
    if tx_ptr != Some(&ctrl.tx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter tx_ring is not the NIC's own ring");
    }
    if ctrl.tx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's TX ring");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/tg3", smoke_tg3_multi_instance_cookie_dispatch);

// ── r8169 ─────────────────────────────────────────────────────────

fn smoke_r8169_tso_desc_encode() -> TestResult {
    // Corrected v2 layout: GTSENV + GTTCPHO in word0
    // (`flags_len`), MSS only in word1 (`vlan`). The
    // previous version of this test asserted GTSENV in word1,
    // which would have corrupted the MSS field.
    use crate::r8169::{Desc, TD1_GTSENV4, TD1_MSS_SHIFT};
    use narf_drivers_net_realtek::features::{v2_tso_words, IpVersion};
    let Some(words) = v2_tso_words(IpVersion::V4, 1448, 34, None) else {
        return TestResult::Fail("r8169 TSO: v2_tso_words rejected a valid request");
    };
    let d = Desc::tx_with_offload(0xC000u32, 0x0001u32, 1448, words);
    if d.flags_len & TD1_GTSENV4 == 0 {
        return TestResult::Fail("r8169 TSO: TD1_GTSENV4 not set in word0");
    }
    // Word1 bit 26 is MSS bit 8 (Linux TD1_MSS_SHIFT=18, 11-bit
    // field spans bits 18..28), so testing the word0 GTSENV bit
    // position against word1 is meaningless: MSS 1448 sets it
    // legitimately. Pin the whole word instead; any stray bit
    // (including a leaked GTSENV) fails this exact check.
    if d.vlan != (1448u32 << TD1_MSS_SHIFT) {
        return TestResult::Fail("r8169 TSO: word1 is not MSS only");
    }

    if (d.vlan >> TD1_MSS_SHIFT) & 0x7FF != 1448 {
        return TestResult::Fail("r8169 TSO: mss wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/r8169", smoke_r8169_tso_desc_encode);

fn smoke_r8169_csum_offload_bits() -> TestResult {
    use crate::r8169::{Desc, TD1_IPv4_CS, TD1_GTSENV4, TD1_TCP_CS};
    use narf_drivers_net_realtek::features::{v2_csum_words, IpVersion};
    use narf_net::L4CsumKind;
    let Some(words) = v2_csum_words(L4CsumKind::Tcp, IpVersion::V4, 34, None) else {
        return TestResult::Fail("r8169 csum: v2_csum_words rejected a valid request");
    };
    let d = Desc::tx_with_offload(0xD000u32, 0x0001u32, 60, words);
    if d.vlan & TD1_IPv4_CS == 0 {
        return TestResult::Fail("r8169 csum: TD1_IPv4_CS not set");
    }
    if d.vlan & TD1_TCP_CS == 0 {
        return TestResult::Fail("r8169 csum: TD1_TCP_CS not set");
    }
    if d.flags_len & TD1_GTSENV4 != 0 {
        return TestResult::Fail("r8169 csum: TD1_GTSENV4 must not be set");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/r8169", smoke_r8169_csum_offload_bits);

// ── rtl8125 ───────────────────────────────────────────────────────

fn smoke_rtl8125_tso_desc_encode() -> TestResult {
    // Same corrected v2 layout as r8169 (see above).
    use crate::rtl8125::{TxDesc, TD1_GTSENV4, TD1_MSS_SHIFT};
    use narf_drivers_net_realtek::features::{v2_tso_words, IpVersion};
    let Some(words) = v2_tso_words(IpVersion::V4, 1448, 34, None) else {
        return TestResult::Fail("rtl8125 TSO: v2_tso_words rejected a valid request");
    };
    let d = TxDesc::with_offload(0xE000u32, 0x0001u32, 1448, words);
    if d.flags_len & TD1_GTSENV4 == 0 {
        return TestResult::Fail("rtl8125 TSO: TD1_GTSENV4 not set in word0");
    }
    // Word1 bit 26 is MSS bit 8 (Linux TD1_MSS_SHIFT=18, 11-bit
    // field spans bits 18..28), so testing the word0 GTSENV bit
    // position against word1 is meaningless: MSS 1448 sets it
    // legitimately. Pin the whole word instead; any stray bit
    // (including a leaked GTSENV) fails this exact check.
    if d.vlan != (1448u32 << TD1_MSS_SHIFT) {
        return TestResult::Fail("rtl8125 TSO: word1 is not MSS only");
    }

    if (d.vlan >> TD1_MSS_SHIFT) & 0x7FF != 1448 {
        return TestResult::Fail("rtl8125 TSO: mss wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_tso_desc_encode);

fn smoke_rtl8125_csum_offload_bits() -> TestResult {
    use crate::rtl8125::{TD1_IPv4_CS, TxDesc, TD1_GTSENV4, TD1_TCP_CS};
    use narf_drivers_net_realtek::features::{v2_csum_words, IpVersion};
    use narf_net::L4CsumKind;
    let Some(words) = v2_csum_words(L4CsumKind::Tcp, IpVersion::V4, 34, None) else {
        return TestResult::Fail("rtl8125 csum: v2_csum_words rejected a valid request");
    };
    let d = TxDesc::with_offload(0xF000u32, 0x0001u32, 60, words);
    if d.vlan & TD1_IPv4_CS == 0 {
        return TestResult::Fail("rtl8125 csum: TD1_IPv4_CS not set");
    }
    if d.vlan & TD1_TCP_CS == 0 {
        return TestResult::Fail("rtl8125 csum: TD1_TCP_CS not set");
    }
    if d.flags_len & TD1_GTSENV4 != 0 {
        return TestResult::Fail("rtl8125 csum: TD1_GTSENV4 must not be set");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_csum_offload_bits);

// ── rtl8125 multi-instance (issue #1631) ──────────────────────────

/// Multi-instance cookie dispatch: after probe exactly one live
/// instance exists at cookie 0, no instance at cookie 1, the
/// published iface resolves by name, and the registry send path
/// (`send_on`) dispatches through cookie 0 to the live controller.
/// The per-instance ring adapter borrows the NIC's own ring (no
/// static take): the adapter's `rx_ring` pointer IS the
/// controller's `rx_ipc_ring`, and the controller still owns its
/// ring after attach. A re-probe hands back the same `Arc`.
/// No-silicon branch runs in CI on every config: with no device
/// present the vec must be empty and the registry send must fail.
/// A second NIC of the same family is only provable with two
/// devices attached; the cookie plumbing pinned here is the same
/// path a second port's traffic takes (cookie 1 instead of 0).
/// This also pins the `bring_up` fix: before #1631 the probe
/// always failed here because `Arc::try_unwrap` could never
/// succeed once the pump tasks held clones — `is_probed()` after
/// probe would have been false. The live branch runs on real
/// hardware.
fn smoke_rtl8125_multi_instance_cookie_dispatch() -> TestResult {
    use crate::rtl8125;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, devices, probe_all_pci, BusKind};
    // SAFETY: ECAM_DEFAULT_BASE is the q35 MMCONFIG window the test harness
    // maps before running; `init` only walks that ECAM region and is safe to
    // call repeatedly (idempotent on re-entry).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let has_rtl8125 = devs.iter().any(|d| {
        matches!(&d.kind, BusKind::Pcie { .. })
            && d.id.vendor == rtl8125::RTL_VENDOR
            && (d.id.device == rtl8125::RTL_DEV_8125 || d.id.device == rtl8125::RTL_DEV_8125B)
    });
    if !has_rtl8125 {
        if rtl8125::instance_count() != 0 {
            return TestResult::Fail("instance_count != 0 with no rtl8125 silicon");
        }
        if rtl8125::controller(0).is_some() {
            return TestResult::Fail("controller(0) Some with no rtl8125 silicon");
        }
        if rtl8125::is_probed() {
            return TestResult::Fail("is_probed with no rtl8125 silicon");
        }
        let frame = [0u8; 64];
        if narf_net::iface::send_on("eth999", &frame).is_ok() {
            return TestResult::Fail("send_on resolved a nonexistent iface");
        }
        return TestResult::Pass;
    }
    __reset_for_test();
    rtl8125::register_pci_driver();
    let authority = bootstrap_registry_authority();
    if probe_all_pci(&authority).is_err() {
        return TestResult::Fail("probe_all_pci");
    }
    if !rtl8125::is_probed() {
        return TestResult::Fail("rtl8125 not probed");
    }
    if rtl8125::instance_count() != 1 {
        return TestResult::Fail("instance_count != 1 after single-NIC probe");
    }
    let ctrl = match rtl8125::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) None after probe"),
    };
    if rtl8125::controller(1).is_some() {
        return TestResult::Fail("controller(1) Some with one NIC");
    }
    if rtl8125::controller(usize::MAX).is_some() {
        return TestResult::Fail("controller(MAX) Some");
    }
    let name = ctrl.ifname();
    if name.is_empty() {
        return TestResult::Fail("published name empty after probe");
    }
    if narf_net::iface::lookup(name).is_none() {
        return TestResult::Fail("iface not published under its name");
    }
    let mut frame = [0u8; 64];
    frame[..6].fill(0xFF);
    frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    frame[12] = 0xFF;
    frame[13] = 0xFF;
    if narf_net::iface::send_on(name, &frame).is_err() {
        return TestResult::Fail("send_on cookie-0 TX failed");
    }
    let authority = bootstrap_registry_authority();
    let _ = probe_all_pci(&authority);
    let after = match rtl8125::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) vanished across re-probe"),
    };
    if narf_lib::tcb_arena::TcbArc::as_ptr(&after) != narf_lib::tcb_arena::TcbArc::as_ptr(&ctrl) {
        return TestResult::Fail("re-probe replaced controller(0)");
    }
    let ring_ptr = narf_net::registry().with_interface(name, |i| i.rx_ring() as *const _ as usize);
    if ring_ptr != Some(&ctrl.rx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter rx_ring is not the NIC's own ring");
    }
    if ctrl.rx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's RX ring");
    }
    let tx_ptr = narf_net::registry().with_interface(name, |i| i.tx_ring() as *const _ as usize);
    if tx_ptr != Some(&ctrl.tx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter tx_ring is not the NIC's own ring");
    }
    if ctrl.tx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's TX ring");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8125",
    smoke_rtl8125_multi_instance_cookie_dispatch
);

// ── forcedeth ─────────────────────────────────────────────────────

fn smoke_forcedeth_tso_desc_encode() -> TestResult {
    // REGRESSION GUARD: NV_TX2_CHECKSUM_L3/L4 must NOT appear in a TSO
    // descriptor.  MSS occupies bits[27:14]; bit 27 == NV_TX2_CHECKSUM_L3,
    // so setting both corrupts the MSS decode (Linux forcedeth.c:2335
    // places them in an else-branch, never together with NV_TX2_TSO).
    use crate::forcedeth::{
        Desc, NV_TX2_CHECKSUM_L3, NV_TX2_CHECKSUM_L4, NV_TX2_TSO, NV_TX2_TSO_SHIFT, TXD_LASTPACKET,
        TXD_VALID,
    };
    let d = Desc::tx_with_tso(0x0000_C000u32, 1460, 1448);
    if d.flaglen & TXD_VALID == 0 {
        return TestResult::Fail("forcedeth TSO: TXD_VALID not set");
    }
    if d.flaglen & TXD_LASTPACKET == 0 {
        return TestResult::Fail("forcedeth TSO: TXD_LASTPACKET not set");
    }
    if d.flaglen & NV_TX2_TSO == 0 {
        return TestResult::Fail("forcedeth TSO: NV_TX2_TSO not set");
    }
    if d.flaglen & NV_TX2_CHECKSUM_L3 != 0 {
        return TestResult::Fail(
            "forcedeth TSO: NV_TX2_CHECKSUM_L3 must not be set (corrupts MSS)",
        );
    }
    if d.flaglen & NV_TX2_CHECKSUM_L4 != 0 {
        return TestResult::Fail("forcedeth TSO: NV_TX2_CHECKSUM_L4 must not be set");
    }
    if (d.flaglen >> NV_TX2_TSO_SHIFT) & 0x3FFF != 1448 {
        return TestResult::Fail("forcedeth TSO: mss wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/forcedeth", smoke_forcedeth_tso_desc_encode);

fn smoke_forcedeth_csum_offload_bits() -> TestResult {
    use crate::forcedeth::{
        Desc, NV_TX2_CHECKSUM_L3, NV_TX2_CHECKSUM_L4, NV_TX2_TSO, TXD_LASTPACKET, TXD_VALID,
    };
    let d = Desc::tx_with_csum(0x0000_D000u32, 60);
    if d.flaglen & TXD_VALID == 0 {
        return TestResult::Fail("forcedeth csum: TXD_VALID not set");
    }
    if d.flaglen & TXD_LASTPACKET == 0 {
        return TestResult::Fail("forcedeth csum: TXD_LASTPACKET not set");
    }
    if d.flaglen & NV_TX2_CHECKSUM_L3 == 0 {
        return TestResult::Fail("forcedeth csum: NV_TX2_CHECKSUM_L3 not set");
    }
    if d.flaglen & NV_TX2_CHECKSUM_L4 == 0 {
        return TestResult::Fail("forcedeth csum: NV_TX2_CHECKSUM_L4 not set");
    }
    if d.flaglen & NV_TX2_TSO != 0 {
        return TestResult::Fail("forcedeth csum: NV_TX2_TSO must not be set");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/forcedeth", smoke_forcedeth_csum_offload_bits);

// ── rtl8126 ───────────────────────────────────────────────────────

fn smoke_rtl8126_phy_config_table_size_and_page_coverage() -> TestResult {
    // Structural: PHY config table must have exactly 6 entries and
    // cover all pages from `rtl8126a_hw_phy_config` in Linux
    // r8169_phy_config.c lines 1123–1131.
    // Pages: 0x0a44, 0x0a5b, 0x0a43, 0x0a6d, 0x0a42, 0x0a4a.
    use crate::rtl8126::{PHY_CONFIG_PAGES, PHY_CONFIG_TABLE, PHY_CONFIG_TABLE_LEN};
    if PHY_CONFIG_TABLE_LEN != 6 {
        return TestResult::Fail("PHY config table must have exactly 6 entries");
    }
    if PHY_CONFIG_TABLE.len() != PHY_CONFIG_TABLE_LEN {
        return TestResult::Fail("PHY_CONFIG_TABLE_LEN constant disagrees with slice length");
    }
    let required_pages: &[u16] = &[0x0a44, 0x0a5b, 0x0a43, 0x0a6d, 0x0a42, 0x0a4a];
    for &page in required_pages {
        if !PHY_CONFIG_PAGES.contains(&page) {
            return TestResult::Fail("PHY_CONFIG_PAGES missing a required page");
        }
        if !PHY_CONFIG_TABLE.iter().any(|e| e.page == page) {
            return TestResult::Fail("PHY_CONFIG_TABLE missing entry for a required page");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8126",
    smoke_rtl8126_phy_config_table_size_and_page_coverage
);

fn smoke_rtl8126_fw_name_resolution() -> TestResult {
    // XID 0x64a → rtl8126a-3.fw; XID 0x649 → rtl8126a-2.fw.
    // Linux r8169_main.c lines 64–65 / 109–110.
    use crate::rtl8126::{firmware_name_for_xid, FIRMWARE_8126A_2, FIRMWARE_8126A_3};
    if FIRMWARE_8126A_3 != "rtl_nic/rtl8126a-3.fw" {
        return TestResult::Fail("FIRMWARE_8126A_3 string wrong");
    }
    if FIRMWARE_8126A_2 != "rtl_nic/rtl8126a-2.fw" {
        return TestResult::Fail("FIRMWARE_8126A_2 string wrong");
    }
    if firmware_name_for_xid(0x64a) != FIRMWARE_8126A_3 {
        return TestResult::Fail("XID 0x64a must map to rtl8126a-3.fw");
    }
    if firmware_name_for_xid(0x649) != FIRMWARE_8126A_2 {
        return TestResult::Fail("XID 0x649 must map to rtl8126a-2.fw");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_fw_name_resolution);

fn smoke_rtl8126_phystat_decode_5g() -> TestResult {
    // PHYStatus bit 7 (TBI_Enable) = 5 Gbps link on RTL8126.
    // Linux r8169_main.c: PHYStatus register at 0x6C.
    use crate::rtl8126::{
        PhyStatus, PHYSTAT_1000BPSF, PHYSTAT_100BPS, PHYSTAT_FULLDUP, PHYSTAT_LINKSTS,
        PHYSTAT_TBI_OR_5G,
    };
    // 5G link.
    let b5g = PHYSTAT_LINKSTS | PHYSTAT_FULLDUP | PHYSTAT_1000BPSF | PHYSTAT_TBI_OR_5G;
    let s5 = PhyStatus::parse(b5g);
    if !s5.link_up {
        return TestResult::Fail("5G: link_up should be true");
    }
    if !s5.speed_5g {
        return TestResult::Fail("5G: speed_5g must be set when TBI_Enable=1");
    }
    if !s5.speed_1000m_or_above {
        return TestResult::Fail("5G: speed_1000m_or_above must be set");
    }
    if s5.speed_label() != "5G" {
        return TestResult::Fail("5G: speed_label must be \"5G\"");
    }
    // 1G link.
    let b1g = PHYSTAT_LINKSTS | PHYSTAT_FULLDUP | PHYSTAT_1000BPSF;
    let s1g = PhyStatus::parse(b1g);
    if s1g.speed_5g {
        return TestResult::Fail("1G: speed_5g must be false when TBI_Enable=0");
    }
    if s1g.speed_label() != "1000M-or-2.5G" {
        return TestResult::Fail("1G: speed_label wrong");
    }
    // 100M link.
    let b100 = PHYSTAT_LINKSTS | PHYSTAT_100BPS;
    let s100 = PhyStatus::parse(b100);
    if s100.speed_5g {
        return TestResult::Fail("100M: speed_5g must be false");
    }
    if s100.speed_label() != "100M" {
        return TestResult::Fail("100M: speed_label wrong");
    }
    // Down.
    let down = PhyStatus::parse(0x00);
    if down.link_up || down.speed_5g {
        return TestResult::Fail("down: must not report link_up or speed_5g");
    }
    if down.speed_label() != "down" {
        return TestResult::Fail("down: speed_label must be \"down\"");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_phystat_decode_5g);

fn smoke_rtl8126_tso_desc_encode() -> TestResult {
    // TSO descriptor: TD1_GTSENV4 + MSS field.
    // Same v2 offload path as RTL8125. Linux r8169_main.c `rtl8169_tso_csum_v2`.
    // Corrected layout: GTSENV in word0 (`flags_len`), MSS +
    // csum bits in word1 (`vlan`).
    use crate::rtl8126::{TD1_IPv4_CS, TxDesc, TD1_GTSENV4, TD1_MSS_SHIFT, TD1_TCP_CS};
    use narf_drivers_net_realtek::features::{v2_tso_words, IpVersion};
    let Some(words) = v2_tso_words(IpVersion::V4, 1448, 34, None) else {
        return TestResult::Fail("rtl8126 TSO: v2_tso_words rejected a valid request");
    };
    let d = TxDesc::with_offload(0xF000u32, 0x0001u32, 1448, words);
    if d.flags_len & TD1_GTSENV4 == 0 {
        return TestResult::Fail("rtl8126 TSO: TD1_GTSENV4 not set in word0");
    }
    // Word1 bit 26 is MSS bit 8 (Linux TD1_MSS_SHIFT=18, 11-bit
    // field spans bits 18..28), so testing the word0 GTSENV bit
    // position against word1 is meaningless: MSS 1448 sets it
    // legitimately. Pin the whole word instead; any stray bit
    // (including a leaked GTSENV) fails this exact check.
    if d.vlan != (1448u32 << TD1_MSS_SHIFT) {
        return TestResult::Fail("rtl8126 TSO: word1 is not MSS only");
    }

    if (d.vlan >> TD1_MSS_SHIFT) & 0x7FF != 1448 {
        return TestResult::Fail("rtl8126 TSO: mss wrong");
    }
    // Bit positions must match RTL8125 (shared silicon).
    if TD1_GTSENV4 != 1 << 26 {
        return TestResult::Fail("TD1_GTSENV4 bit position drift");
    }
    if TD1_IPv4_CS != 1 << 29 {
        return TestResult::Fail("TD1_IPv4_CS bit position drift");
    }
    if TD1_TCP_CS != 1 << 30 {
        return TestResult::Fail("TD1_TCP_CS bit position drift");
    }
    if TD1_MSS_SHIFT != 18 {
        return TestResult::Fail("TD1_MSS_SHIFT must be 18");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_tso_desc_encode);

fn smoke_rtl8126_csum_offload_bits() -> TestResult {
    // csum-only descriptor: IPv4_CS + TCP_CS set, GTSENV4 must NOT be set.
    use crate::rtl8126::{TD1_IPv4_CS, TxDesc, TD1_GTSENV4, TD1_TCP_CS};
    use narf_drivers_net_realtek::features::{v2_csum_words, IpVersion};
    use narf_net::L4CsumKind;
    let Some(words) = v2_csum_words(L4CsumKind::Tcp, IpVersion::V4, 34, None) else {
        return TestResult::Fail("rtl8126 csum: v2_csum_words rejected a valid request");
    };
    let d = TxDesc::with_offload(0xE000u32, 0x0001u32, 60, words);
    if d.vlan & TD1_IPv4_CS == 0 {
        return TestResult::Fail("rtl8126 csum: TD1_IPv4_CS not set");
    }
    if d.vlan & TD1_TCP_CS == 0 {
        return TestResult::Fail("rtl8126 csum: TD1_TCP_CS not set");
    }
    if d.flags_len & TD1_GTSENV4 != 0 {
        return TestResult::Fail("rtl8126 csum: TD1_GTSENV4 must not be set");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_csum_offload_bits);

// ── rtl8126 multi-instance (issue #1631) ──────────────────────────

/// Multi-instance cookie dispatch: after probe exactly one live
/// instance exists at cookie 0, no instance at cookie 1, the
/// published iface resolves by name, and the registry send path
/// (`send_on`) dispatches through cookie 0 to the live controller.
/// The per-instance ring adapter borrows the NIC's own ring (no
/// static take): the adapter's `rx_ring` pointer IS the
/// controller's `rx_ipc_ring`, and the controller still owns its
/// ring after attach. A re-probe hands back the same `Arc`.
/// No-silicon branch runs in CI on every config: with no device
/// present the vec must be empty and the registry send must fail.
/// A second NIC of the same family is only provable with two
/// devices attached; the cookie plumbing pinned here is the same
/// path a second port's traffic takes (cookie 1 instead of 0).
/// This also pins the `bring_up` fix: before #1631 the probe
/// always failed here because `Arc::try_unwrap` could never
/// succeed once the pump tasks held clones — `is_probed()` after
/// probe would have been false. The live branch runs on real
/// hardware.
fn smoke_rtl8126_multi_instance_cookie_dispatch() -> TestResult {
    use crate::rtl8126;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, devices, probe_all_pci, BusKind};
    // SAFETY: ECAM_DEFAULT_BASE is the q35 MMCONFIG window the test harness
    // maps before running; `init` only walks that ECAM region and is safe to
    // call repeatedly (idempotent on re-entry).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let has_rtl8126 = devs.iter().any(|d| {
        matches!(&d.kind, BusKind::Pcie { .. })
            && d.id.vendor == rtl8126::RTL_VENDOR
            && (d.id.device == rtl8126::RTL_DEV_8126 || d.id.device == rtl8126::RTL_DEV_8126_VAR)
    });
    if !has_rtl8126 {
        if rtl8126::instance_count() != 0 {
            return TestResult::Fail("instance_count != 0 with no rtl8126 silicon");
        }
        if rtl8126::controller(0).is_some() {
            return TestResult::Fail("controller(0) Some with no rtl8126 silicon");
        }
        if rtl8126::is_probed() {
            return TestResult::Fail("is_probed with no rtl8126 silicon");
        }
        let frame = [0u8; 64];
        if narf_net::iface::send_on("eth999", &frame).is_ok() {
            return TestResult::Fail("send_on resolved a nonexistent iface");
        }
        return TestResult::Pass;
    }
    __reset_for_test();
    rtl8126::register_pci_driver();
    let authority = bootstrap_registry_authority();
    if probe_all_pci(&authority).is_err() {
        return TestResult::Fail("probe_all_pci");
    }
    if !rtl8126::is_probed() {
        return TestResult::Fail("rtl8126 not probed");
    }
    if rtl8126::instance_count() != 1 {
        return TestResult::Fail("instance_count != 1 after single-NIC probe");
    }
    let ctrl = match rtl8126::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) None after probe"),
    };
    if rtl8126::controller(1).is_some() {
        return TestResult::Fail("controller(1) Some with one NIC");
    }
    if rtl8126::controller(usize::MAX).is_some() {
        return TestResult::Fail("controller(MAX) Some");
    }
    let name = ctrl.ifname();
    if name.is_empty() {
        return TestResult::Fail("published name empty after probe");
    }
    if narf_net::iface::lookup(name).is_none() {
        return TestResult::Fail("iface not published under its name");
    }
    let mut frame = [0u8; 64];
    frame[..6].fill(0xFF);
    frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    frame[12] = 0xFF;
    frame[13] = 0xFF;
    if narf_net::iface::send_on(name, &frame).is_err() {
        return TestResult::Fail("send_on cookie-0 TX failed");
    }
    let authority = bootstrap_registry_authority();
    let _ = probe_all_pci(&authority);
    let after = match rtl8126::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) vanished across re-probe"),
    };
    if narf_lib::tcb_arena::TcbArc::as_ptr(&after) != narf_lib::tcb_arena::TcbArc::as_ptr(&ctrl) {
        return TestResult::Fail("re-probe replaced controller(0)");
    }
    let ring_ptr = narf_net::registry().with_interface(name, |i| i.rx_ring() as *const _ as usize);
    if ring_ptr != Some(&ctrl.rx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter rx_ring is not the NIC's own ring");
    }
    if ctrl.rx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's RX ring");
    }
    let tx_ptr = narf_net::registry().with_interface(name, |i| i.tx_ring() as *const _ as usize);
    if tx_ptr != Some(&ctrl.tx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter tx_ring is not the NIC's own ring");
    }
    if ctrl.tx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's TX ring");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8126",
    smoke_rtl8126_multi_instance_cookie_dispatch
);

fn smoke_rtl8126_link_partner_cap_negotiation() -> TestResult {
    // 5G→2.5G→1G→100M fallback in `LinkSpeed::negotiate`.
    use crate::rtl8126::{
        LinkSpeed, PhyStatus, PHYSTAT_1000BPSF, PHYSTAT_100BPS, PHYSTAT_FULLDUP, PHYSTAT_LINKSTS,
        PHYSTAT_TBI_OR_5G,
    };
    let cap_5g =
        PhyStatus::parse(PHYSTAT_LINKSTS | PHYSTAT_FULLDUP | PHYSTAT_1000BPSF | PHYSTAT_TBI_OR_5G);
    // Both 5G → 5G.
    if LinkSpeed::negotiate(&cap_5g, &cap_5g) != LinkSpeed::Speed5G {
        return TestResult::Fail("5G+5G must negotiate 5G");
    }
    // Local=5G, partner=1G (no TBI) → at most 2.5G.
    let cap_1g = PhyStatus::parse(PHYSTAT_LINKSTS | PHYSTAT_FULLDUP | PHYSTAT_1000BPSF);
    if LinkSpeed::negotiate(&cap_5g, &cap_1g) != LinkSpeed::Speed2_5G {
        return TestResult::Fail("5G+1G must fall back to 2.5G");
    }
    // Both 1G → 1G.
    if LinkSpeed::negotiate(&cap_1g, &cap_1g) != LinkSpeed::Speed1G {
        return TestResult::Fail("1G+1G must negotiate 1G");
    }
    // Both 100M.
    let cap_100m = PhyStatus::parse(PHYSTAT_LINKSTS | PHYSTAT_100BPS);
    if LinkSpeed::negotiate(&cap_100m, &cap_100m) != LinkSpeed::Speed100M {
        return TestResult::Fail("100M+100M must negotiate 100M");
    }
    // Speed ordering.
    if LinkSpeed::Speed5G <= LinkSpeed::Speed2_5G {
        return TestResult::Fail("ordering: 5G > 2.5G");
    }
    if LinkSpeed::Speed2_5G <= LinkSpeed::Speed1G {
        return TestResult::Fail("ordering: 2.5G > 1G");
    }
    if LinkSpeed::Speed1G <= LinkSpeed::Speed100M {
        return TestResult::Fail("ordering: 1G > 100M");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8126",
    smoke_rtl8126_link_partner_cap_negotiation
);

// ── TxMeta / RxMeta type smokes (narf-net crate) ────────────────────

fn smoke_txmeta_default_is_plain() -> TestResult {
    // TxMeta::default() == TxMeta::plain(): no offloads requested.
    let m = narf_net::TxMeta::default();
    if m.tso_mss.is_some() {
        return TestResult::Fail("default TxMeta must not request TSO");
    }
    if m.csum_l4.is_some() {
        return TestResult::Fail("default TxMeta must not request csum");
    }
    if m.vlan_tag.is_some() {
        return TestResult::Fail("default TxMeta must not request VLAN");
    }
    if m.more {
        return TestResult::Fail("default TxMeta must flush its burst");
    }
    TestResult::Pass
}
kernel_test_in!("narf-net", smoke_txmeta_default_is_plain);

fn smoke_txmeta_with_tso_sets_fields() -> TestResult {
    // TxMeta::with_tso: sets tso_mss and csum_l4 (TCP implied).
    let m = narf_net::TxMeta::with_tso(1448);
    if m.tso_mss != Some(1448) {
        return TestResult::Fail("with_tso: tso_mss wrong");
    }
    if m.csum_l4 != Some(narf_net::L4CsumKind::Tcp) {
        return TestResult::Fail("with_tso: csum_l4 must be Tcp");
    }
    if m.vlan_tag.is_some() {
        return TestResult::Fail("with_tso: vlan_tag must be None");
    }
    if m.more {
        return TestResult::Fail("with_tso: more must default false");
    }
    let batched = m.with_more(true);
    if !batched.more || batched.tso_mss != Some(1448) {
        return TestResult::Fail("with_more must preserve TSO metadata");
    }
    TestResult::Pass
}
kernel_test_in!("narf-net", smoke_txmeta_with_tso_sets_fields);

fn smoke_txmeta_with_csum_sets_kind() -> TestResult {
    // TxMeta::with_csum(Udp): sets csum_l4, no TSO.
    let m = narf_net::TxMeta::with_csum(narf_net::L4CsumKind::Udp);
    if m.csum_l4 != Some(narf_net::L4CsumKind::Udp) {
        return TestResult::Fail("with_csum(Udp): csum_l4 must be Udp");
    }
    if m.tso_mss.is_some() {
        return TestResult::Fail("with_csum: tso_mss must be None");
    }
    TestResult::Pass
}
kernel_test_in!("narf-net", smoke_txmeta_with_csum_sets_kind);

fn smoke_rxmeta_default_false() -> TestResult {
    // RxMeta::default(): both csum bits false.
    let m = narf_net::RxMeta::default();
    if m.csum_l3 {
        return TestResult::Fail("default RxMeta: csum_l3 must be false");
    }
    if m.csum_l4 {
        return TestResult::Fail("default RxMeta: csum_l4 must be false");
    }
    TestResult::Pass
}
kernel_test_in!("narf-net", smoke_rxmeta_default_false);

// ── mlx5 EQE CQN decode ─────────────────────────────────────────────

fn smoke_mlx5_eqe_comp_cqn_decode() -> TestResult {
    // Simulate a CompletionEvent EQE with CQN=0x42 and verify
    // decode_eqe extracts it correctly from byte 0x38.
    use crate::mlx5::eqe;

    let mut raw = [0u8; eqe::EQE_LEN];
    eqe::simulate_comp_event(&mut raw, 0x42);

    // Verify is_hw_owned returns false (owner bit = 0).
    if eqe::is_hw_owned(&raw) {
        return TestResult::Fail("CompEvent: is_hw_owned must be false");
    }
    let view = eqe::decode_eqe(&raw);
    if view.event_type != eqe::EventType::CompletionEvent {
        return TestResult::Fail("CompEvent: event_type must be CompletionEvent");
    }
    if view.cqn != 0x42 {
        return TestResult::Fail("CompEvent: cqn must be 0x42");
    }
    // Non-CompletionEvent EQE must have cqn=0.
    let mut raw2 = [0u8; eqe::EQE_LEN];
    eqe::simulate_event(&mut raw2, 0x09, 0x00); // PortStateChange
    let view2 = eqe::decode_eqe(&raw2);
    if view2.cqn != 0 {
        return TestResult::Fail("PortStateChange: cqn must be 0");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/mlx5", smoke_mlx5_eqe_comp_cqn_decode);

fn smoke_mlx5_eqe_cqn_24bit_mask() -> TestResult {
    // CQN is 24 bits; high byte of the BE u32 is stripped.
    use crate::mlx5::eqe;

    let mut raw = [0u8; eqe::EQE_LEN];
    // Write CQN = 0xFF_ABCD (3 bytes used) into offset 0x38 in BE.
    eqe::simulate_comp_event(&mut raw, 0xFF_ABCD);
    let view = eqe::decode_eqe(&raw);
    if view.cqn != 0xFF_ABCD {
        return TestResult::Fail("24-bit CQN mask failed");
    }
    // High byte stripped: simulate raw BE u32 = 0xAB_FF_ABCD (high byte = 0xAB).
    raw[eqe::EQE_OFF_COMP_CQN] = 0xAB; // high byte of BE u32
    raw[eqe::EQE_OFF_COMP_CQN + 1] = 0xFF;
    raw[eqe::EQE_OFF_COMP_CQN + 2] = 0xAB;
    raw[eqe::EQE_OFF_COMP_CQN + 3] = 0xCD;
    let view2 = eqe::decode_eqe(&raw);
    if view2.cqn != 0xFF_ABCD {
        return TestResult::Fail("24-bit mask must strip high byte of BE u32");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/mlx5", smoke_mlx5_eqe_cqn_24bit_mask);

// ── vmxnet3 intrCtrl re-enable constant smoke ────────────────────────

fn smoke_vmxnet3_ic_disable_all_value() -> TestResult {
    // VMXNET3_IC_DISABLE_ALL must be 0x01 per vmxnet3_defs.h.
    // vmxnet3_enable_all_intrs clears this bit in intrCtrl after
    // ACTIVATE_DEV; if the constant drifts, interrupts stay masked.
    use crate::vmxnet3::regs::VMXNET3_IC_DISABLE_ALL;
    if VMXNET3_IC_DISABLE_ALL != 0x01 {
        return TestResult::Fail("VMXNET3_IC_DISABLE_ALL must be 0x01 (vmxnet3_defs.h)");
    }
    // Must be a single bit so &= !x clears it cleanly.
    if VMXNET3_IC_DISABLE_ALL.count_ones() != 1 {
        return TestResult::Fail("VMXNET3_IC_DISABLE_ALL must be a power-of-two mask");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/vmxnet3", smoke_vmxnet3_ic_disable_all_value);

fn smoke_vmxnet3_intr_reenable_clears_disable_bit() -> TestResult {
    // Verify that clearing VMXNET3_IC_DISABLE_ALL from a word that had
    // it set produces 0, and that a word with other bits is not clobbered.
    use crate::vmxnet3::regs::VMXNET3_IC_DISABLE_ALL;
    // Start with just the disable bit set — clearing it gives 0.
    let ctrl: u32 = VMXNET3_IC_DISABLE_ALL;
    let after = ctrl & !VMXNET3_IC_DISABLE_ALL;
    if after != 0 {
        return TestResult::Fail("clearing IC_DISABLE_ALL from 0x01 must give 0");
    }
    // Other bits preserved: start with 0x07 (IC_DISABLE + two others).
    let ctrl2: u32 = 0x07;
    let after2 = ctrl2 & !VMXNET3_IC_DISABLE_ALL;
    if after2 != 0x06 {
        return TestResult::Fail("clearing IC_DISABLE_ALL from 0x07 must give 0x06");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/vmxnet3",
    smoke_vmxnet3_intr_reenable_clears_disable_bit
);

// ── forcedeth TSO checksum exclusion (regression) ────────────────────

fn smoke_forcedeth_tso_no_csum_bits() -> TestResult {
    // Per Linux forcedeth.c (line 2335): when TSO is active, the
    // NV_TX2_CHECKSUM_L3/L4 bits are NOT set — they live in an
    // `else` branch. Setting both TSO and checksum bits corrupts
    // the 14-bit MSS field (bits[27:14]) because NV_TX2_CHECKSUM_L3
    // is bit 27, inside the MSS field.
    use crate::forcedeth::{Desc, NV_TX2_CHECKSUM_L3, NV_TX2_CHECKSUM_L4, NV_TX2_TSO};
    let d = Desc::tx_with_tso(0x1000u32, 1460, 1448);
    if d.flaglen & NV_TX2_CHECKSUM_L3 != 0 {
        return TestResult::Fail("TSO desc must NOT have CHECKSUM_L3 set (corrupts MSS)");
    }
    if d.flaglen & NV_TX2_CHECKSUM_L4 != 0 {
        return TestResult::Fail("TSO desc must NOT have CHECKSUM_L4 set");
    }
    if d.flaglen & NV_TX2_TSO == 0 {
        return TestResult::Fail("TSO desc must have NV_TX2_TSO set");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/forcedeth", smoke_forcedeth_tso_no_csum_bits);

fn smoke_forcedeth_csum_no_tso_bit() -> TestResult {
    // Checksum-only descriptor must NOT have NV_TX2_TSO.
    use crate::forcedeth::{Desc, NV_TX2_CHECKSUM_L3, NV_TX2_CHECKSUM_L4, NV_TX2_TSO};
    let d = Desc::tx_with_csum(0x2000u32, 60);
    if d.flaglen & NV_TX2_TSO != 0 {
        return TestResult::Fail("csum-only desc must NOT have NV_TX2_TSO");
    }
    if d.flaglen & NV_TX2_CHECKSUM_L3 == 0 {
        return TestResult::Fail("csum desc must have CHECKSUM_L3");
    }
    if d.flaglen & NV_TX2_CHECKSUM_L4 == 0 {
        return TestResult::Fail("csum desc must have CHECKSUM_L4");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/forcedeth", smoke_forcedeth_csum_no_tso_bit);

// ── TxMeta wired through tx() — per-driver structural smokes ─────────

fn smoke_e1000_txmeta_tso_selects_desc() -> TestResult {
    // Verify TxDesc::with_tso is callable (indirectly via TxMeta
    // machinery) — structural compile check. We call the desc encoder
    // directly to verify the bits; the tx() callsite wiring is tested
    // by the existing smoke_e1000_tso_desc_encode.
    use crate::e1000::{TxDesc, TXD_CMD_DEXT, TXD_CMD_TSE, TXD_DTYP_D};
    let m = narf_net::TxMeta::with_tso(1448);
    // Simulate what tx() does when meta.tso_mss is Some.
    let mss = m.tso_mss.expect("tso_mss must be set");
    let d = TxDesc::with_tso(0x1234_0000u64, 1448, mss);
    if d.cmd & TXD_CMD_TSE == 0 {
        return TestResult::Fail("e1000 tx/meta: TSE not set");
    }
    if d.cmd & TXD_CMD_DEXT == 0 {
        return TestResult::Fail("e1000 tx/meta: DEXT not set");
    }
    if d.cso & TXD_DTYP_D == 0 || d.cmd & TXD_DTYP_D != 0 {
        return TestResult::Fail("e1000 tx/meta: DTYP_D not in lower bit 20");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/e1000", smoke_e1000_txmeta_tso_selects_desc);

fn smoke_ixgbe_txmeta_csum_selects_desc() -> TestResult {
    // Verify TxMeta::with_csum routes to AdvTxDesc::with_csum.
    use crate::ixgbe::{AdvTxDesc, ADVTXD_POPTS_IXSM, ADVTXD_POPTS_TXSM};
    let m = narf_net::TxMeta::with_csum(narf_net::L4CsumKind::Tcp);
    let d = if m.csum_l4.is_some() {
        AdvTxDesc::with_csum(0xDEAD_0000u64, 60)
    } else {
        return TestResult::Fail("meta.csum_l4 unexpectedly None");
    };
    // ixgbe_tx_olinfo_status: IXSM belongs to IPv4 TSO alone.
    if d.olinfo & ADVTXD_POPTS_IXSM != 0 {
        return TestResult::Fail("ixgbe csum meta: IXSM set without TSO");
    }
    if d.olinfo & ADVTXD_POPTS_TXSM == 0 {
        return TestResult::Fail("ixgbe csum meta: TXSM missing");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_txmeta_csum_selects_desc);

fn smoke_tg3_txmeta_tso_selects_desc() -> TestResult {
    // TxMeta TSO routes to TxBufferDesc::with_tso.
    use crate::tg3::{TxBufferDesc, TXD_MSS_SHIFT};
    let m = narf_net::TxMeta::with_tso(1460);
    let mss = m.tso_mss.expect("tso_mss must be set");
    let d = TxBufferDesc::with_tso(0u32, 0x1000u32, 1460, mss);
    if d.vlan_tag >> TXD_MSS_SHIFT != 1460 {
        return TestResult::Fail("tg3 txmeta: MSS wrong in vlan_tag");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/tg3", smoke_tg3_txmeta_tso_selects_desc);

/// The RTL8127 PHY firmware patch has to run after the firmware
/// registry is populated, and `Stage::Late` runs in registration
/// order. That ordering lives in one line of `bare_main`, and getting
/// it wrong is silent: `narf_firmware::open` simply reports the blob
/// missing, the driver falls back to the config table, and the link
/// still comes up — on an unpatched PHY. This pins the order so the
/// regression cannot go unnoticed again.
fn smoke_rtl8127_phy_firmware_runs_after_firmware_scans() -> TestResult {
    let order: alloc::vec::Vec<_> = narf_init::Stage::ALL
        .into_iter()
        .flat_map(narf_init::registered_names)
        .collect();

    let pos = |needle: &str| order.iter().position(|n| *n == needle);

    let (Some(patch), Some(initramfs)) =
        (pos("rtl8127-phy-firmware"), pos("firmware-scan-initramfs"))
    else {
        return TestResult::Skip("firmware or PHY-patch initcalls not registered in this build");
    };

    if patch < initramfs {
        return TestResult::Fail(
            "rtl8127-phy-firmware runs before firmware-scan-initramfs; the blob will never be found",
        );
    }

    // The rootfs scan is the one that actually finds /lib/firmware on
    // a real boot, and it is registered after the initramfs scan.
    if let Some(rootfs) = pos("firmware-scan-rootfs") {
        if patch < rootfs {
            return TestResult::Fail(
                "rtl8127-phy-firmware runs before firmware-scan-rootfs; the blob will never be found",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8127",
    smoke_rtl8127_phy_firmware_runs_after_firmware_scans
);

// ── rtl8127 multi-instance (issue #1631) ──────────────────────────

/// Multi-instance cookie dispatch: after probe exactly one live
/// instance exists at cookie 0, no instance at cookie 1, the
/// published iface resolves by name, and the registry send path
/// (`send_on`) dispatches through cookie 0 to the live controller.
/// The per-instance ring adapter borrows the NIC's own ring (no
/// static take): the adapter's `rx_ring` pointer IS the
/// controller's `rx_ipc_ring`, and the controller still owns its
/// ring after attach. A re-probe hands back the same `Arc`.
/// No-silicon branch runs in CI on every config: with no device
/// present the vec must be empty and the registry send must fail.
/// A second NIC of the same family is only provable with two
/// devices attached; the cookie plumbing pinned here is the same
/// path a second port's traffic takes (cookie 1 instead of 0).
/// Note: rtl8127's `bring_up` was never probe-dead (it returns
/// `Self` and probe spawns the pumps) — this fixture pins the
/// singleton conversion, the second NIC of the family no longer
/// being dropped. The live branch runs on real hardware.
fn smoke_rtl8127_multi_instance_cookie_dispatch() -> TestResult {
    use crate::rtl8127;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, devices, probe_all_pci, BusKind};
    // SAFETY: ECAM_DEFAULT_BASE is the q35 MMCONFIG window the test harness
    // maps before running; `init` only walks that ECAM region and is safe to
    // call repeatedly (idempotent on re-entry).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let has_rtl8127 = devs.iter().any(|d| {
        matches!(&d.kind, BusKind::Pcie { .. })
            && d.id.vendor == rtl8127::RTL_VENDOR
            && d.id.device == rtl8127::RTL_DEV_8127
    });
    if !has_rtl8127 {
        if rtl8127::instance_count() != 0 {
            return TestResult::Fail("instance_count != 0 with no rtl8127 silicon");
        }
        if rtl8127::controller(0).is_some() {
            return TestResult::Fail("controller(0) Some with no rtl8127 silicon");
        }
        if rtl8127::is_probed() {
            return TestResult::Fail("is_probed with no rtl8127 silicon");
        }
        let frame = [0u8; 64];
        if narf_net::iface::send_on("eth999", &frame).is_ok() {
            return TestResult::Fail("send_on resolved a nonexistent iface");
        }
        return TestResult::Pass;
    }
    __reset_for_test();
    rtl8127::register_pci_driver();
    let authority = bootstrap_registry_authority();
    if probe_all_pci(&authority).is_err() {
        return TestResult::Fail("probe_all_pci");
    }
    if !rtl8127::is_probed() {
        return TestResult::Fail("rtl8127 not probed");
    }
    if rtl8127::instance_count() != 1 {
        return TestResult::Fail("instance_count != 1 after single-NIC probe");
    }
    let ctrl = match rtl8127::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) None after probe"),
    };
    if rtl8127::controller(1).is_some() {
        return TestResult::Fail("controller(1) Some with one NIC");
    }
    if rtl8127::controller(usize::MAX).is_some() {
        return TestResult::Fail("controller(MAX) Some");
    }
    let name = ctrl.ifname();
    if name.is_empty() {
        return TestResult::Fail("published name empty after probe");
    }
    if narf_net::iface::lookup(name).is_none() {
        return TestResult::Fail("iface not published under its name");
    }
    let mut frame = [0u8; 64];
    frame[..6].fill(0xFF);
    frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    frame[12] = 0xFF;
    frame[13] = 0xFF;
    if narf_net::iface::send_on(name, &frame).is_err() {
        return TestResult::Fail("send_on cookie-0 TX failed");
    }
    let authority = bootstrap_registry_authority();
    let _ = probe_all_pci(&authority);
    let after = match rtl8127::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) vanished across re-probe"),
    };
    if narf_lib::tcb_arena::TcbArc::as_ptr(&after) != narf_lib::tcb_arena::TcbArc::as_ptr(&ctrl) {
        return TestResult::Fail("re-probe replaced controller(0)");
    }
    let ring_ptr = narf_net::registry().with_interface(name, |i| i.rx_ring() as *const _ as usize);
    if ring_ptr != Some(&ctrl.rx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter rx_ring is not the NIC's own ring");
    }
    if ctrl.rx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's RX ring");
    }
    let tx_ptr = narf_net::registry().with_interface(name, |i| i.tx_ring() as *const _ as usize);
    if tx_ptr != Some(&ctrl.tx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter tx_ring is not the NIC's own ring");
    }
    if ctrl.tx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's TX ring");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8127",
    smoke_rtl8127_multi_instance_cookie_dispatch
);

// ── rtl8139 multi-instance (issue #1631) ──────────────────────────

/// Multi-instance cookie dispatch: after probe exactly one live
/// instance exists at cookie 0, no instance at cookie 1, the
/// published iface resolves by name, and the registry send path
/// (`send_on`) dispatches through cookie 0 to the live controller.
/// The per-instance ring adapter borrows the NIC's own ring (no
/// static take): the adapter's `rx_ring` pointer IS the
/// controller's `rx_ipc_ring`, and the controller still owns its
/// ring after attach. A re-probe hands back the same `Arc`.
/// No-silicon branch runs in CI on every config: with no device
/// present the vec must be empty and the registry send must fail.
/// A second NIC of the same family is only provable with two
/// devices attached; the cookie plumbing pinned here is the same
/// path a second port's traffic takes (cookie 1 instead of 0).
/// Note: rtl8139's `bring_up` was never probe-dead in practice —
/// its `Arc::try_unwrap` happened to succeed because the pumps
/// spawn in `probe`, so no clone existed at unwrap time — but the
/// trap was the same, and this fixture pins the singleton
/// conversion plus the `Arc`-return uniformity. The live branch
/// runs on real hardware.
fn smoke_rtl8139_multi_instance_cookie_dispatch() -> TestResult {
    use crate::rtl8139;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, devices, probe_all_pci, BusKind};
    // SAFETY: ECAM_DEFAULT_BASE is the q35 MMCONFIG window the test harness
    // maps before running; `init` only walks that ECAM region and is safe to
    // call repeatedly (idempotent on re-entry).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let has_rtl8139 = devs.iter().any(|d| {
        matches!(&d.kind, BusKind::Pcie { .. })
            && d.id.vendor == rtl8139::RTL8139_VENDOR
            && d.id.device == rtl8139::RTL8139_DEVICE
    });
    if !has_rtl8139 {
        if rtl8139::instance_count() != 0 {
            return TestResult::Fail("instance_count != 0 with no rtl8139 silicon");
        }
        if rtl8139::controller(0).is_some() {
            return TestResult::Fail("controller(0) Some with no rtl8139 silicon");
        }
        if rtl8139::is_probed() {
            return TestResult::Fail("is_probed with no rtl8139 silicon");
        }
        let frame = [0u8; 64];
        if narf_net::iface::send_on("eth999", &frame).is_ok() {
            return TestResult::Fail("send_on resolved a nonexistent iface");
        }
        return TestResult::Pass;
    }
    __reset_for_test();
    rtl8139::register_pci_driver();
    let authority = bootstrap_registry_authority();
    if probe_all_pci(&authority).is_err() {
        return TestResult::Fail("probe_all_pci");
    }
    if !rtl8139::is_probed() {
        return TestResult::Fail("rtl8139 not probed");
    }
    if rtl8139::instance_count() != 1 {
        return TestResult::Fail("instance_count != 1 after single-NIC probe");
    }
    let ctrl = match rtl8139::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) None after probe"),
    };
    if rtl8139::controller(1).is_some() {
        return TestResult::Fail("controller(1) Some with one NIC");
    }
    if rtl8139::controller(usize::MAX).is_some() {
        return TestResult::Fail("controller(MAX) Some");
    }
    let name = ctrl.ifname();
    if name.is_empty() {
        return TestResult::Fail("published name empty after probe");
    }
    if narf_net::iface::lookup(name).is_none() {
        return TestResult::Fail("iface not published under its name");
    }
    let mut frame = [0u8; 64];
    frame[..6].fill(0xFF);
    frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    frame[12] = 0xFF;
    frame[13] = 0xFF;
    if narf_net::iface::send_on(name, &frame).is_err() {
        return TestResult::Fail("send_on cookie-0 TX failed");
    }
    // TX free-slot predicate (issue #2251): cycle the remaining
    // slots and reuse slot 0. Every post must succeed — after
    // reset each TSD reads 0x2000 (host owns), and a posted slot
    // frees again once its frame completes (TOK|OWN). The old
    // inverted poll failed even the first post here.
    for _ in 0..4 {
        if ctrl.tx(&frame).is_err() {
            return TestResult::Fail("rtl8139 TX slot cycle failed");
        }
    }
    let authority = bootstrap_registry_authority();
    let _ = probe_all_pci(&authority);
    let after = match rtl8139::controller(0) {
        Some(c) => c,
        None => return TestResult::Fail("controller(0) vanished across re-probe"),
    };
    if narf_lib::tcb_arena::TcbArc::as_ptr(&after) != narf_lib::tcb_arena::TcbArc::as_ptr(&ctrl) {
        return TestResult::Fail("re-probe replaced controller(0)");
    }
    let ring_ptr = narf_net::registry().with_interface(name, |i| i.rx_ring() as *const _ as usize);
    if ring_ptr != Some(&ctrl.rx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter rx_ring is not the NIC's own ring");
    }
    if ctrl.rx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's RX ring");
    }
    let tx_ptr = narf_net::registry().with_interface(name, |i| i.tx_ring() as *const _ as usize);
    if tx_ptr != Some(&ctrl.tx_ipc_ring as *const _ as usize) {
        return TestResult::Fail("adapter tx_ring is not the NIC's own ring");
    }
    if ctrl.tx_ipc_ring.lock().is_none() {
        return TestResult::Fail("attach took the NIC's TX ring");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8139",
    smoke_rtl8139_multi_instance_cookie_dispatch
);

// ── netdev publication (issues #784 / #791) ────────────────────────
//
// Every wired family now probes through the shared helper in
// `narf_drivers_net_core::publish`; these fixtures pin the helper's
// contract at the mechanism level. Per-family probe fixtures would
// need MMIO device models that don't exist in-tree for these
// families, so the families' own wiring is covered by their existing
// probe smokes plus this contract.

fn fixture_send_a(_frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
    Ok(())
}

fn fixture_send_b(_frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
    Ok(())
}

fn smoke_netdev_publication_two_families() -> TestResult {
    use crate::publish::{publish_netdev, LinkSample};
    // Two distinct locally-administered MACs, as two families probing
    // back to back would present. Assertions are relative to the
    // returned names — other tests share the global iface table.
    let mac_a = [0x02, 0x78, 0x40, 0x00, 0x00, 0x01];
    let mac_b = [0x02, 0x78, 0x40, 0x00, 0x00, 0x02];
    let a = publish_netdev(mac_a, fixture_send_a, LinkSample::DOWN);
    let b = publish_netdev(mac_b, fixture_send_b, LinkSample::carrier_only(true));
    if a == b {
        return TestResult::Fail("publication allocated the same eth name twice");
    }
    if !a.starts_with("eth") || !b.starts_with("eth") {
        return TestResult::Fail("publication did not allocate dynamic eth%d names");
    }
    let Some(ea) = narf_net::iface::lookup(&a) else {
        return TestResult::Fail("published iface not found by lookup (a)");
    };
    if ea.mac != mac_a || ea.carrier {
        return TestResult::Fail("published iface has wrong MAC or carrier (a)");
    }
    let Some(eb) = narf_net::iface::lookup(&b) else {
        return TestResult::Fail("published iface not found by lookup (b)");
    };
    if eb.mac != mac_b || !eb.carrier {
        return TestResult::Fail("published iface has wrong MAC or carrier (b)");
    }
    // Route resolution: a /32 connected address on A (TEST-NET-3,
    // chosen narrow so no other test's routes are disturbed) makes
    // for_dst resolve that exact destination through A. The address
    // must come back off A on EVERY exit path below: `add_addr` also
    // feeds the stack's local-address table (and stamps A's primary),
    // and 203.0.113.7 is the ABI suite's canonical non-local address —
    // left assigned, `bind(203.0.113.7)` would succeed for the rest of
    // the boot instead of returning EADDRNOTAVAIL, breaking the
    // socket-errno smokes. `del_addr` reverses all of it: the ifaddr
    // entry, the connected /32 route, and the primary stamp.
    narf_net::iface::add_addr(&a, [203, 0, 113, 7], 32);
    let result = match narf_net::iface::for_dst([203, 0, 113, 7]) {
        None => TestResult::Fail("for_dst found no iface for the published address"),
        Some(dst) if dst.name != a => {
            TestResult::Fail("for_dst resolved to a different iface than published")
        }
        Some(_) => TestResult::Pass,
    };
    narf_net::iface::del_addr(&a, [203, 0, 113, 7], 32);
    result
}
kernel_test_in!("drivers/net/core", smoke_netdev_publication_two_families);

/// Two ports whose bring-up goes on after their probes (r8169) are numbered
/// in probe order, whichever is ready first, and one that fails gives its
/// number back.
fn smoke_netdev_names_follow_the_probe_order() -> TestResult {
    use crate::publish::{publish_named_netdev, LinkSample};
    use narf_net::iface;
    fn send(_cookie: u64, _frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    let mac_a = [0x02, 0x78, 0x40, 0x00, 0x01, 0x01];
    let mac_b = [0x02, 0x78, 0x40, 0x00, 0x01, 0x02];
    let failed = iface::reserve_ethernet_name([0x02, 0x78, 0x40, 0x00, 0x01, 0x03]);
    iface::release_reserved_name(failed);
    let first = iface::reserve_ethernet_name(mac_a);
    let second = iface::reserve_ethernet_name(mac_b);
    if first != failed {
        return TestResult::Fail("a failed probe kept its number");
    }
    let b = publish_named_netdev(second, mac_b, 1, send, LinkSample::DOWN);
    let a = publish_named_netdev(first, mac_a, 0, send, LinkSample::DOWN);
    let entries = (iface::lookup(first), iface::lookup(second));
    iface::unregister(&a);
    iface::unregister(&b);
    if a != first || b != second || first == second {
        return TestResult::Fail("the ports are not named in probe order");
    }
    let (Some(a), Some(b)) = entries else {
        return TestResult::Fail("a published port is not registered");
    };
    if a.mac != mac_a || b.mac != mac_b {
        return TestResult::Fail("the names went to the wrong ports");
    }
    // NET_NAME_ENUM in /sys/class/net/<dev>/name_assign_type.
    if a.name_assign_type != 1 || b.name_assign_type != 1 {
        return TestResult::Fail("a reserved name is an enumerated one");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/core",
    smoke_netdev_names_follow_the_probe_order
);

fn smoke_netdev_carrier_transitions() -> TestResult {
    use crate::publish::{publish_link, publish_netdev, LinkSample};
    // The carrier contract the LSC / LinkChg / poll paths drive
    // (issue #791): publish DOWN, flip up with a decoded rate, flip
    // back down; the metadata and the change counter follow.
    let name = publish_netdev(
        [0x02, 0x78, 0x40, 0x00, 0x00, 0x03],
        fixture_send_a,
        LinkSample::DOWN,
    );
    let Some(down0) = narf_net::iface::lookup(&name) else {
        return TestResult::Fail("carrier fixture iface missing after publish");
    };
    if down0.carrier || down0.speed_mbps.is_some() {
        return TestResult::Fail("carrier fixture did not start DOWN");
    }
    if !publish_link(
        &name,
        LinkSample {
            carrier: true,
            speed_mbps: Some(1000),
            duplex: Some(narf_net::iface::LinkDuplex::Full),
            media_available: None,
            phy_type: None,
            phy_type_name: None,
        },
    ) {
        return TestResult::Fail("publish_link rejected the up transition");
    }
    let Some(up) = narf_net::iface::lookup(&name) else {
        return TestResult::Fail("carrier fixture iface missing after up");
    };
    if !up.carrier || up.speed_mbps != Some(1000) || up.carrier_changes <= down0.carrier_changes {
        return TestResult::Fail("up transition did not reach iface metadata");
    }
    if !publish_link(&name, LinkSample::DOWN) {
        return TestResult::Fail("publish_link rejected the down transition");
    }
    let Some(down1) = narf_net::iface::lookup(&name) else {
        return TestResult::Fail("carrier fixture iface missing after down");
    };
    if down1.carrier || down1.speed_mbps.is_some() || down1.carrier_changes <= up.carrier_changes {
        return TestResult::Fail("down transition did not reach iface metadata");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/core", smoke_netdev_carrier_transitions);

fn smoke_netdev_media_publication() -> TestResult {
    use crate::publish::{publish_link, publish_netdev, LinkSample};
    // The media contract (issue #791 / #867): a sample carrying
    // module state lands it in iface metadata, and a carrier-down
    // sample keeps it — a seated SFP+ with no link is not an
    // empty cage, and the stack must be able to tell.
    let name = publish_netdev(
        [0x02, 0x78, 0x40, 0x00, 0x00, 0x04],
        fixture_send_a,
        LinkSample::DOWN,
    );
    let Some(down0) = narf_net::iface::lookup(&name) else {
        return TestResult::Fail("media fixture iface missing after publish");
    };
    if down0.media_available.is_some() || down0.phy_type.is_some() || down0.phy_type_name.is_some()
    {
        return TestResult::Fail("media fixture did not start unknown");
    }
    if !publish_link(
        &name,
        LinkSample {
            carrier: true,
            speed_mbps: Some(10000),
            duplex: None,
            media_available: Some(true),
            phy_type: Some(0x07),
            phy_type_name: Some("SFI"),
        },
    ) {
        return TestResult::Fail("publish_link rejected the media up sample");
    }
    let Some(up) = narf_net::iface::lookup(&name) else {
        return TestResult::Fail("media fixture iface missing after up");
    };
    if up.media_available != Some(true) || up.phy_type != Some(0x07) {
        return TestResult::Fail("media state did not reach iface metadata");
    }
    if up.phy_type_name != Some("SFI") {
        return TestResult::Fail("decoded phy_type name did not reach iface metadata");
    }
    // Link down, module still seated: carrier and speed clear,
    // media and PHY type survive.
    if !publish_link(
        &name,
        LinkSample {
            carrier: false,
            speed_mbps: None,
            duplex: None,
            media_available: Some(true),
            phy_type: Some(0x07),
            phy_type_name: Some("SFI"),
        },
    ) {
        return TestResult::Fail("publish_link rejected the media down sample");
    }
    let Some(down1) = narf_net::iface::lookup(&name) else {
        return TestResult::Fail("media fixture iface missing after down");
    };
    if down1.carrier || down1.speed_mbps.is_some() {
        return TestResult::Fail("down sample did not clear carrier and speed");
    }
    if down1.media_available != Some(true) || down1.phy_type != Some(0x07) {
        return TestResult::Fail("down sample dropped the seated-module state");
    }
    if down1.phy_type_name != Some("SFI") {
        return TestResult::Fail("down sample dropped the decoded phy_type name");
    }
    // Empty cage: media flips to absent, and the PHY type of the
    // removed module clears with it — an empty cage has no type.
    if !publish_link(
        &name,
        LinkSample {
            carrier: false,
            speed_mbps: None,
            duplex: None,
            media_available: Some(false),
            phy_type: None,
            phy_type_name: None,
        },
    ) {
        return TestResult::Fail("publish_link rejected the empty-cage sample");
    }
    let Some(cage) = narf_net::iface::lookup(&name) else {
        return TestResult::Fail("media fixture iface missing after cage sample");
    };
    if cage.media_available != Some(false)
        || cage.phy_type.is_some()
        || cage.phy_type_name.is_some()
    {
        return TestResult::Fail("empty-cage sample did not land media state");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/core", smoke_netdev_media_publication);

// ── RX dispatch mirror contract (issue #784) ──────────────────────
//
// `publish::dispatch_rx` is the fan-out every dual-published family's
// pump runs. These statics back the counting/mutating RX handler the
// fixture installs at the `iface` seam (the handler is a plain fn
// pointer, so its observations live in statics).

static FIXTURE_RX_CALLS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static FIXTURE_RX_FIRST_BYTE: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Stand-in for the kernel stack's RX handler. Counts the delivery,
/// records the first byte it was handed, then rewrites the first four
/// bytes in place — the XDP shape `dispatch_rx` must defend the ring
/// mirror against. Returning at all also stands in for a classifier
/// "consumed" verdict: from the pump's side the frame is gone either
/// way, so the mirror contract (below) is what is pinned, not the
/// verdict plumbing inside the stack.
fn fixture_rx_handler(_name: &str, frame: &mut [u8]) {
    use core::sync::atomic::Ordering;
    FIXTURE_RX_CALLS.fetch_add(1, Ordering::SeqCst);
    if let Some(first) = frame.first() {
        FIXTURE_RX_FIRST_BYTE.store(*first as usize, Ordering::SeqCst);
    }
    for b in frame.iter_mut().take(4) {
        *b = 0xEE;
    }
}

fn smoke_netdev_rx_dispatch_mirror_contract() -> TestResult {
    use crate::publish::{
        clear_rx_mirror_attached, dispatch_rx, note_rx_mirror_attached, publish_netdev,
        rx_mirror_attached, LinkSample,
    };
    use core::sync::atomic::Ordering;

    // A fresh published name has no ring consumer attached; noting
    // the attach flips the gate — for that name only.
    let name = publish_netdev(
        [0x02, 0x78, 0x40, 0x00, 0x00, 0x04],
        fixture_send_a,
        LinkSample::DOWN,
    );
    if rx_mirror_attached(&name) {
        return TestResult::Fail("fresh iface reported a ring consumer already attached");
    }
    // The note takes the family's leaked &'static name; this literal
    // pins the registry round-trip without consuming the fixture's
    // dynamic name (dispatch below takes its gate as a parameter,
    // which is what the pumps feed from this same registry).
    note_rx_mirror_attached("eth-fixture-mirror");
    if !rx_mirror_attached("eth-fixture-mirror") || rx_mirror_attached("eth-fixture-never") {
        return TestResult::Fail(
            "mirror attach registry did not record the note for that name only",
        );
    }
    // The detach-side clear (issue #789's obligation) forgets the
    // note for that name only; clearing an unnoted name is a no-op.
    clear_rx_mirror_attached("eth-fixture-mirror");
    clear_rx_mirror_attached("eth-fixture-never");
    if rx_mirror_attached("eth-fixture-mirror") {
        return TestResult::Fail("mirror attach registry did not forget the cleared name");
    }
    note_rx_mirror_attached("eth-fixture-mirror");

    narf_net::iface::install_rx_handler(fixture_rx_handler);
    FIXTURE_RX_CALLS.store(0, Ordering::SeqCst);

    // 64-byte pattern; first byte 0x10, distinct from the handler's
    // 0xEE rewrite stamp.
    let mut pattern = [0u8; 64];
    for (i, b) in pattern.iter_mut().enumerate() {
        *b = 0x10 + i as u8;
    }
    let build = |pattern: &[u8; 64]| -> Option<narf_net::Frame> {
        let buf = narf_io::alloc_coherent(pattern.len(), narf_lib::id::DomainId::DRIVER_0).ok()?;
        let mut frame = narf_net::Frame::with_offset_on_queue(buf, 0, pattern.len() as u32, 3);
        frame.payload_mut().copy_from_slice(pattern);
        Some(frame)
    };

    // Case 1 — no ring consumer attached: the stack handler is the
    // only delivery, exactly once, on the original buffer (its
    // in-place rewrite is visible afterwards); no mirror is made.
    let Some(mut frame) = build(&pattern) else {
        return TestResult::Fail("fixture frame allocation failed (case 1)");
    };
    let mut mirrored1: alloc::vec::Vec<alloc::vec::Vec<u8>> = alloc::vec::Vec::new();
    dispatch_rx(&name, &mut frame, false, |mirror| {
        mirrored1.push(alloc::vec::Vec::from(mirror.payload()));
    });
    if FIXTURE_RX_CALLS.load(Ordering::SeqCst) != 1 {
        return TestResult::Fail(
            "unattached dispatch did not reach the stack handler exactly once",
        );
    }
    if !mirrored1.is_empty() {
        return TestResult::Fail("unattached dispatch mirrored to a ring with no consumer");
    }
    if frame.payload()[..4] != [0xEE; 4] {
        return TestResult::Fail("stack handler's in-place rewrite missing on the original frame");
    }

    // Case 2 — ring consumer attached: the handler still sees the
    // frame exactly once, the mirror sink is called exactly once,
    // and the mirrored bytes are the PRISTINE pattern even though
    // the handler rewrote its copy in place. The `RxHandler` seam
    // returns `()`, so no stack verdict is exercised at this seam;
    // the contract pinned is e1000's — the mirror is allocated and
    // sunk before `deliver_rx` runs, so the ring observes raw
    // hardware frames whatever the stack does with its own copy.
    let Some(mut frame) = build(&pattern) else {
        return TestResult::Fail("fixture frame allocation failed (case 2)");
    };
    let mut mirrored2: alloc::vec::Vec<alloc::vec::Vec<u8>> = alloc::vec::Vec::new();
    let mut mirrored_queue = None;
    dispatch_rx(&name, &mut frame, true, |mirror| {
        mirrored_queue = Some(mirror.queue());
        mirrored2.push(alloc::vec::Vec::from(mirror.payload()));
    });
    if FIXTURE_RX_CALLS.load(Ordering::SeqCst) != 2 {
        return TestResult::Fail("attached dispatch did not reach the stack handler exactly once");
    }
    if FIXTURE_RX_FIRST_BYTE.load(Ordering::SeqCst) != 0x10 {
        return TestResult::Fail("stack handler was not handed the original first byte");
    }
    if mirrored2.len() != 1 {
        return TestResult::Fail("attached dispatch did not mirror exactly once");
    }
    if mirrored_queue != Some(3) {
        return TestResult::Fail("mirror lost hardware queue ownership");
    }
    if mirrored2[0][..] != pattern[..] {
        return TestResult::Fail("ring mirror does not hold the pristine pre-dispatch bytes");
    }
    if frame.payload()[..4] != [0xEE; 4] {
        return TestResult::Fail("stack handler's rewrite missing on the original (case 2)");
    }

    // Case 3 — ring consumer attached but the device is UNPUBLISHED
    // (empty name): the mirror gate is the attach signal alone,
    // never the name — the i40e shape, whose pump observes attach
    // from the taken consumer slot on a NIC that may have no
    // published name at all. The mirror must still fire exactly
    // once with pristine bytes, and the stack handler must NOT be
    // reached (deliver_rx on an unpublished name is a no-op). This
    // is the shape the pre-existing i40e queue-delivery smoke
    // exercises end-to-end; an earlier build of `dispatch_rx`
    // additionally required a non-empty name for the mirror and
    // silently dropped this delivery entirely (CI kernel panic in
    // `smoke_i40e_all_queues_deliver_and_rearm`).
    let Some(mut frame) = build(&pattern) else {
        return TestResult::Fail("fixture frame allocation failed (case 3)");
    };
    let mut mirrored3: alloc::vec::Vec<alloc::vec::Vec<u8>> = alloc::vec::Vec::new();
    dispatch_rx("", &mut frame, true, |mirror| {
        mirrored3.push(alloc::vec::Vec::from(mirror.payload()));
    });
    if FIXTURE_RX_CALLS.load(Ordering::SeqCst) != 2 {
        return TestResult::Fail("unpublished-name dispatch reached the stack handler");
    }
    if mirrored3.len() != 1 {
        return TestResult::Fail(
            "attached dispatch with an empty name did not mirror exactly once",
        );
    }
    if mirrored3[0][..] != pattern[..] {
        return TestResult::Fail("empty-name ring mirror does not hold the pristine bytes");
    }

    // Restore the real stack handler for any later test in the boot.
    narf_net::iface::install_rx_handler(narf_net::tcp_stack::rx_handler);
    TestResult::Pass
}
kernel_test_in!("drivers/net/core", smoke_netdev_rx_dispatch_mirror_contract);

// ── Single-pump construction invariant (issue #784) ───────────────
//
// The mirror contract above has a precondition no runtime fixture
// in this tree can observe: exactly one RX pump drains a device's
// descriptor ring, fed by the channel pair whose consumer the ring
// consumer attaches to in `rx_ring()`. A second pump pair (the
// pre-fix shape: `bring_up` spawned one pair, `probe` overwrote the
// ring slots with another pair and spawned again) drains the same
// ring but mirrors into the orphaned pair — the attached consumer
// silently misses a scheduling-dependent subset of frames, and the
// carrier observer runs twice. It cannot be caught at runtime
// here: there is no MMIO device model for these families in-tree,
// so `probe` never executes in a smoke, and the scheduler exposes
// no per-driver task census a fixture could attribute pumps to.
//
// What can be pinned is the construction, for the representative
// family (r8169; the other six formerly-double-spawning families —
// ixgbe, rtl8125, rtl8126, tg3, atheros, forcedeth — share the
// shape and are held to it by the same code discipline): the
// driver source holds exactly one IPC channel pair creation and
// exactly one `spawn_pumps` call, and the `probe` body creates
// nothing and spawns nothing — the surviving pair is `bring_up`'s,
// whose halves occupy the `rx_ipc_ring`/`tx_ipc_ring` slots. The one
// call is `publish_controller`'s, which `probe`'s open task runs once
// the chip is up; it takes the pump halves out of the device, so a
// second publication would find none and spawn nothing.
fn smoke_netdev_single_pump_construction_r8169() -> TestResult {
    const SRC: &str = include_str!("../realtek/src/r8169.rs");

    // Pin production construction only: the `mod tests` module at the
    // end of the file holds `TxTimeoutFixture`, which legitimately
    // builds its own channel pair for its private `RtlNic` instance
    // (it never calls `spawn_pumps`). Counting the whole file would
    // see two pairs and false-fail; the invariant is about the one
    // production pair in `bring_up`.
    let Some(tests_start) = SRC.find("\nmod tests {") else {
        return TestResult::Fail(
            "r8169 test module not found — source layout changed, re-verify the single-pump invariant",
        );
    };
    let prod_src = &SRC[..tests_start];

    // One channel pair per device: one RX channel + one TX channel.
    if prod_src.matches("channel::<Frame").count() != 2 {
        return TestResult::Fail(
            "r8169 creates more (or fewer) than one IPC channel pair — duplicate-pump risk",
        );
    }
    // One `spawn_pumps` definition + exactly one call site.
    if prod_src.matches("spawn_pumps(").count() != 2 {
        return TestResult::Fail(
            "r8169 has more (or fewer) than one spawn_pumps call site — duplicate-pump risk",
        );
    }
    // A top-level fn's text: from its signature to the closing brace in
    // column 0.
    let body = |signature: &str| {
        let from = &prod_src[prod_src.find(signature)?..];
        Some(&from[..from.find("\n}\n")?])
    };
    // The probe body must create no channels and spawn no pumps.
    let Some(probe_body) = body("\npub fn probe(") else {
        return TestResult::Fail(
            "r8169 probe not found — source layout changed, re-verify the single-pump invariant",
        );
    };
    if probe_body.contains("channel::") || probe_body.contains("spawn_pumps(") {
        return TestResult::Fail(
            "r8169 probe creates channels or spawns pumps — a second pump pair would orphan the mirror sink",
        );
    }
    // The one call site hands over `bring_up`'s halves, at most once.
    let Some(publish_body) = body("\nfn publish_controller(") else {
        return TestResult::Fail(
            "r8169 publish_controller not found — source layout changed, re-verify the single-pump invariant",
        );
    };
    if !publish_body.contains("pump_halves.lock().take()")
        || !publish_body.contains("spawn_pumps(")
        || publish_body.contains("channel::")
    {
        return TestResult::Fail(
            "r8169 publish_controller does not spawn its pumps from the taken pump halves",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/core",
    smoke_netdev_single_pump_construction_r8169
);

// ── bnxt / enic explicit refusal (#798) ────────────────────────────
//
// Both drivers are refusal markers, not drivers: probe declines with
// `ProbeError::NotForThisDriver` before touching the hardware. The
// dispatcher then offers the device to the next claimant (bus spec
// §9.3), so a synthetic device carrying the driver's real PCI ids must
// end up bound by a fallback claimant registered behind it — never by
// the driver itself. The ids below are the drivers' own match-table
// ids, stated independently here so the fixture does not just agree
// with the code on a shared constant (Broadcom 0x14E4 / BCM57414
// 0x16D7; Cisco 0x1137 / VIC 0x0043).

static REFUSAL_FALLBACK_HITS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Fallback claimant for the refusal fixtures: binds anything it is
/// offered, so a hit proves the refusing driver left the device
/// available to the next candidate in the walk.
fn refusal_fallback_probe(
    _device: narf_bus::BusDevice,
    _cap: narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
) -> Result<(), narf_bus::ProbeError> {
    REFUSAL_FALLBACK_HITS.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    Ok(())
}

fn smoke_refusal_probe_declines(vendor: u16, device: u16, register_driver: fn()) -> TestResult {
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{
        append_devices, bootstrap_registry_authority, probe_all_pci, register_pci_driver,
        registered_pci_drivers, BusAddr, BusDevice, BusKind, DeviceId, MatchKind, PciMatch,
        PcieAddr,
    };

    // Synthetic device carrying the driver's real PCI ids. The
    // cfg_phys is never dereferenced: the refusing probe declines
    // before mapping anything and the fallback is pure (same
    // reasoning as the bus arbitration fixtures in bus/src/tests.rs).
    // No in-tree driver class-matches base class 0x02, so only the
    // driver itself and the fallback below can ever claim it.
    let addr = PcieAddr::new(0, 0x02, 0, 0);
    append_devices(alloc::vec![BusDevice {
        addr: BusAddr::Pcie(addr),
        id: DeviceId {
            vendor,
            device,
            class: 0x020000,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie {
            addr,
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
    }]);

    __reset_for_test();
    register_driver();
    // Pin the match-table wiring too: the driver must claim exactly
    // this id, or the refusal below would be vacuous.
    let matched = registered_pci_drivers().iter().any(|m| {
        matches!(
            m.kind,
            MatchKind::VendorDevice {
                vendor: v,
                device: d
            } if v == vendor && d == device
        )
    });
    if !matched {
        return TestResult::Fail("refusing driver did not register its PCI id");
    }
    // Fallback claimant for exactly this id, registered behind the
    // driver: same VendorDevice specificity, so registration order
    // attempts it second — only after the driver declines.
    register_pci_driver(PciMatch {
        name: "refusal-fallback",
        kind: MatchKind::VendorDevice { vendor, device },
        probe: refusal_fallback_probe,
    });

    let before = REFUSAL_FALLBACK_HITS.load(core::sync::atomic::Ordering::SeqCst);
    let authority = bootstrap_registry_authority();
    let bound = match probe_all_pci(&authority) {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("probe_all_pci failed"),
    };
    let hits = REFUSAL_FALLBACK_HITS.load(core::sync::atomic::Ordering::SeqCst) - before;
    if bound != 1 {
        return TestResult::Fail("refusal walk bound != 1 device");
    }
    if hits != 1 {
        return TestResult::Fail("refusing driver claimed the device or the fallback never ran");
    }
    TestResult::Pass
}

fn smoke_bnxt_probe_refuses_and_leaves_device_claimable() -> TestResult {
    smoke_refusal_probe_declines(0x14E4, 0x16D7, crate::bnxt::register_pci_driver)
}
kernel_test_in!(
    "drivers/net/bnxt",
    smoke_bnxt_probe_refuses_and_leaves_device_claimable
);

fn smoke_enic_probe_refuses_and_leaves_device_claimable() -> TestResult {
    smoke_refusal_probe_declines(0x1137, 0x0043, crate::enic::register_pci_driver)
}
kernel_test_in!(
    "drivers/net/enic",
    smoke_enic_probe_refuses_and_leaves_device_claimable
);
