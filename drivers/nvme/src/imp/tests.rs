// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-driver smoke tests for `narf-drivers-nvme`. Tests register
//! via `narf_kernel_test::kernel_test_in!` so the runner groups
//! output under `drivers/nvme`.

#![cfg(target_arch = "x86_64")]

use narf_kernel_test::{kernel_test_in, TestResult};

/// Run with the minimal hardware profile. Poll the actual production future,
/// without mutating controller state or requiring a scheduler task. Before the
/// fix, this poll never returned on a machine without an NVMe controller.
fn smoke_nvme_aer_supervisor_parks_without_controllers() -> TestResult {
    use core::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    if super::controller_count() != 0 {
        return TestResult::Skip("requires the no-NVMe minimal hardware profile");
    }
    let mut supervisor = pin!(super::aer_supervisor_task());
    let mut context = Context::from_waker(Waker::noop());
    match supervisor.as_mut().poll(&mut context) {
        Poll::Pending => TestResult::Pass,
        Poll::Ready(()) => {
            TestResult::Fail("AER supervisor must remain live for later controllers")
        }
    }
}
kernel_test_in!(
    "drivers/nvme",
    smoke_nvme_aer_supervisor_parks_without_controllers
);

fn smoke_nvme_samsung_pci_matches() -> TestResult {
    // Structural smoke: register the NVMe driver and verify the
    // Samsung PM9A1 / 970 EVO / 990 PRO VID/DID entries plus the
    // QEMU pair plus the class-match backstop are all in the
    // bus's match table. Real-silicon binding only happens on a
    // host with a Samsung NVMe drive (the user's Ryzen 7 PRO
    // 8840HS reference laptop has a PM9A1), so the always-on bit
    // is the structural assertion that registration shipped.
    use crate as nvme;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    nvme::register_pci_driver();
    let regs = registered_pci_drivers();
    let want: &[(u16, u16)] = &[
        (nvme::QEMU_NVME_VENDOR, nvme::QEMU_NVME_DEVICE),
        (nvme::SAMSUNG_VENDOR, nvme::SAMSUNG_PM9A1),
        (nvme::SAMSUNG_VENDOR, nvme::SAMSUNG_970EVO),
        (nvme::SAMSUNG_VENDOR, nvme::SAMSUNG_990PRO),
    ];
    for (v, d) in want.iter().copied() {
        let found = regs.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice {
                vendor, device,
            } if vendor == v && device == d)
        });
        if !found {
            return TestResult::Fail("missing nvme VID/DID match");
        }
    }
    let class_match = regs.iter().any(|m| {
        matches!(
            m.kind,
            MatchKind::ClassFull {
                class: 0x01,
                subclass: 0x08,
                prog_if: 0x02,
            }
        )
    });
    if !class_match {
        return TestResult::Fail("nvme class-match backstop missing");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_samsung_pci_matches);

fn smoke_nvme_cap_register_decode() -> TestResult {
    use super::NvmeCaps;
    // CAP layout: MQES[0..=15], DSTRD[32..=35], MPSMIN[48..=51],
    // MPSMAX[52..=55]. Craft a value with MQES=0x3FF, DSTRD=2,
    // MPSMIN=0, MPSMAX=4 and check the decoder.
    // MPSMIN=0 occupies bits[51:48] and contributes nothing to `raw`.
    let raw: u64 = 0x3FF | (2u64 << 32) | (4u64 << 52);
    let c = NvmeCaps::from_raw(raw);
    if c.mqes != 0x3FF || c.dstrd != 2 || c.mpsmin != 0 || c.mpsmax != 4 {
        return TestResult::Fail("NvmeCaps::from_raw decoded wrong");
    }
    if c.doorbell_stride() != 16 {
        return TestResult::Fail("doorbell stride mis-computed (4 << 2 = 16)");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_cap_register_decode);

fn smoke_nvme_probe_stub_surfaces_not_implemented() -> TestResult {
    use super::{Controller, NvmeError};
    use narf_capabilities::{Cap, Write};
    let mut ctrl = Controller::new(0x8000_0000);
    let cap: Cap<narf_bus::BusDeviceCap, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    match ctrl.probe(&cap) {
        Err(NvmeError::NotImplemented) => {}
        _ => return TestResult::Fail("probe should surface NotImplemented"),
    }
    let mut bad = Controller::new(0);
    if bad.probe(&cap) != Err(NvmeError::BadBar) {
        return TestResult::Fail("zero BAR should surface BadBar");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme",
    smoke_nvme_probe_stub_surfaces_not_implemented
);

fn smoke_nvme_admin_identify_controller() -> TestResult {
    // End-to-end NVMe admin-queue bring-up against the QEMU NVMe
    // device (vendor 0x1B36 / device 0x0010).
    use super::Controller;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    // SAFETY: ECAM is identity-mapped; bus::init is idempotent.
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let nvme_dev = devs.iter().find(|d| {
        matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
    });
    let Some(dev) = nvme_dev.copied() else {
        return TestResult::Skip("no QEMU NVMe controller in this flavour");
    };
    let authority = bootstrap_registry_authority();
    let (_handle, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed for NVMe"),
    };
    let mut ctrl = Controller::from_device(dev);
    if let Err(e) = ctrl.bring_up(&dev_cap) {
        let _ = e;
        return TestResult::Fail("Controller::bring_up failed");
    }
    if !ctrl.is_ready() {
        return TestResult::Fail("controller didn't transition to ready");
    }
    let id = match ctrl.identify() {
        Some(i) => i,
        None => return TestResult::Fail("identify snapshot missing"),
    };
    if id.vid != 0x1B36 {
        return TestResult::Fail("identify VID mismatch");
    }
    if &id.mn[..4] != b"QEMU" {
        return TestResult::Fail("identify MN does not start with 'QEMU'");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_admin_identify_controller);

/// End-to-end admin passthrough: run Identify Controller through
/// `Controller::admin_passthrough` (the path `/dev/nvme0`'s
/// `NVME_IOCTL_ADMIN_CMD` handler drives) and confirm the controller
/// DMAs the 4-KiB identify page into the caller's buffer with status 0.
/// This proves the smartctl / nvme-cli datapath, not just the internal
/// identify snapshot.
fn smoke_nvme_admin_passthrough_identify() -> TestResult {
    use super::{admin, Controller};
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    // SAFETY: ECAM is identity-mapped; bus::init is idempotent.
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let nvme_dev = devs.iter().find(|d| {
        matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
    });
    let Some(dev) = nvme_dev.copied() else {
        return TestResult::Skip("no QEMU NVMe controller in this flavour");
    };
    let authority = bootstrap_registry_authority();
    let (_handle, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed for NVMe"),
    };
    let mut ctrl = Controller::from_device(dev);
    if ctrl.bring_up(&dev_cap).is_err() {
        return TestResult::Fail("Controller::bring_up failed");
    }

    // Identify Controller (opcode 0x06, CNS=1) — a 4-KiB controller→host
    // transfer. Build it the way the char-device handler does: fields
    // only; PRPs are programmed by admin_passthrough from its own buffer.
    let cmd = admin::identify_controller(0, 0);
    let mut buf = alloc::vec![0u8; 4096];
    let outcome = match ctrl.admin_passthrough(&cmd, &mut buf) {
        Ok(o) => o,
        Err(_) => return TestResult::Fail("admin_passthrough returned a driver error"),
    };
    if outcome.status != 0 {
        return TestResult::Fail("Identify passthrough completed with nonzero NVMe status");
    }
    // Model Number lives at offset 24 (40 bytes) of Identify Controller;
    // QEMU reports "QEMU NVMe Ctrl".
    if &buf[24..28] != b"QEMU" {
        return TestResult::Fail("passthrough identify page MN does not start with 'QEMU'");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_admin_passthrough_identify);

/// The controller's Commands Supported and Effects log decides which I/O
/// commands need no privilege: QEMU lists Read and Write as supported, and
/// no vendor command.
fn smoke_nvme_effects_log() -> TestResult {
    use super::chardev::{EFFECTS_CSUPP, EFFECTS_LBCC};
    use super::Controller;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    // SAFETY: ECAM is identity-mapped; bus::init is idempotent.
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let nvme_dev = devs.iter().find(|d| {
        matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
    });
    let Some(dev) = nvme_dev.copied() else {
        return TestResult::Skip("no QEMU NVMe controller in this flavour");
    };
    let authority = bootstrap_registry_authority();
    let (_handle, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed for NVMe"),
    };
    let mut ctrl = Controller::from_device(dev);
    // As after a log that never came: bring-up forgets it.
    ctrl.io_effects = Some(alloc::vec::Vec::new());
    if ctrl.bring_up(&dev_cap).is_err() {
        return TestResult::Fail("Controller::bring_up failed");
    }
    if ctrl
        .identify
        .is_none_or(|i| i.lpa & super::LPA_CMD_EFFECTS_LOG == 0)
    {
        return TestResult::Skip("this QEMU has no command effects log");
    }
    if ctrl.io_command_effects(0x02) != EFFECTS_CSUPP {
        return TestResult::Fail("Read must be supported and change nothing");
    }
    if ctrl.io_command_effects(0x01) != EFFECTS_CSUPP | EFFECTS_LBCC {
        return TestResult::Fail("Write must be supported and change blocks");
    }
    if ctrl.io_command_effects(0xc0) & EFFECTS_CSUPP != 0 {
        return TestResult::Fail("a vendor command must not be listed as supported");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_effects_log);

fn smoke_nvme_io_round_trip() -> TestResult {
    // End-to-end NVMe I/O: bring up, create one I/O queue pair,
    // write a 512-byte pattern at LBA 0, read it back, compare.
    use super::Controller;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    use narf_io::alloc_coherent;
    use narf_lib::id::DomainId;
    // SAFETY: kernel-test runs at boot with the allocator online and the
    // memory map parsed; ECAM_DEFAULT_BASE is the standard x86_64 ECAM
    // window base, identity-mapped. `init` is idempotent (last call wins).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let nvme_dev = devs.iter().find(|d| {
        matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
    });
    let Some(dev) = nvme_dev.copied() else {
        return TestResult::Skip("no QEMU NVMe controller");
    };
    let authority = bootstrap_registry_authority();
    let (_h, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed"),
    };
    let mut ctrl = Controller::from_device(dev);
    if ctrl.bring_up(&dev_cap).is_err() {
        return TestResult::Fail("Controller::bring_up failed");
    }
    if ctrl.create_io_queue().is_err() {
        return TestResult::Fail("Controller::create_io_queue failed");
    }
    if ctrl.lba_bytes != 512 {
        return TestResult::Fail("expected 512-byte LBAs on QEMU default");
    }
    if ctrl.nsze == 0 {
        return TestResult::Fail("namespace reported zero size");
    }
    let buf = match alloc_coherent(4096, DomainId::DRIVER_0) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("alloc_coherent failed"),
    };
    let phys = buf.dma_addr().raw();
    // SAFETY: identity-mapped DMA buffer.
    unsafe {
        for i in 0..512usize {
            core::ptr::write_volatile(
                (narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>()).add(i),
                (i as u8) ^ 0xA5,
            );
        }
    }
    if ctrl.write_lba(0, 1, &buf).is_err() {
        return TestResult::Fail("write_lba(0) failed");
    }
    // SAFETY: still our identity-mapped DMA buffer.
    unsafe {
        for i in 0..4096usize {
            core::ptr::write_volatile(
                (narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>()).add(i),
                0,
            );
        }
    }
    if ctrl.read_lba(0, 1, &buf).is_err() {
        return TestResult::Fail("read_lba(0) failed");
    }
    for i in 0..512usize {
        // SAFETY: `phys` is the 4096-byte identity-mapped DMA buffer the
        // controller just wrote via `read_lba`; `i` < 512 stays in-bounds.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let v = unsafe {
            core::ptr::read_volatile((narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>()).add(i))
        };
        let expected = (i as u8) ^ 0xA5;
        if v != expected {
            return TestResult::Fail("read-back pattern mismatch");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_io_round_trip);

fn smoke_nvme_io_multipage_round_trip() -> TestResult {
    // 8-KiB transfer (16 LBAs at 512 B) across a 2-page PRP-list:
    // exercises the PRP1 + PRP2 = pages[1] short-list path. Ensures
    // the controller correctly DMA-reads/writes both pages.
    use super::Controller;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    use narf_io::alloc_coherent;
    use narf_lib::id::DomainId;
    // SAFETY: kernel-test runs at boot with the allocator online and the
    // memory map parsed; ECAM_DEFAULT_BASE is the standard x86_64 ECAM
    // window base, identity-mapped. `init` is idempotent (last call wins).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let nvme_dev = devs.iter().find(|d| {
        matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
    });
    let Some(dev) = nvme_dev.copied() else {
        return TestResult::Skip("no QEMU NVMe controller");
    };
    let authority = bootstrap_registry_authority();
    let (_h, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed"),
    };
    let mut ctrl = Controller::from_device(dev);
    if ctrl.bring_up(&dev_cap).is_err() {
        return TestResult::Fail("Controller::bring_up failed");
    }
    if ctrl.create_io_queue().is_err() {
        return TestResult::Fail("Controller::create_io_queue failed");
    }
    if ctrl.lba_bytes != 512 {
        return TestResult::Skip("non-512B LBAs (test assumes 8KiB == 16 LBAs)");
    }

    // Allocate two coherent pages — they don't have to be physically
    // contiguous, which is exactly what PRP-list buys us.
    let page_a = match alloc_coherent(4096, DomainId::DRIVER_0) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("alloc_coherent page A"),
    };
    let page_b = match alloc_coherent(4096, DomainId::DRIVER_0) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("alloc_coherent page B"),
    };
    // Stamp a page-distinct pattern across both pages so a swapped /
    // truncated DMA shows up as a mismatch. Use volatile so the
    // compiler can't elide writes to memory the controller will
    // observe.
    // SAFETY: `page_a`/`page_b` are freshly-allocated 4096-byte
    // identity-mapped coherent DMA pages we own exclusively; every
    // `i` < 4096 keeps both writes inside their respective page.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        let pa = page_a.cpu_mut_ptr::<u8>();
        let pb = page_b.cpu_mut_ptr::<u8>();
        for i in 0..4096usize {
            core::ptr::write_volatile(pa.add(i), (i as u8).wrapping_add(0x11));
            core::ptr::write_volatile(pb.add(i), (i as u8).wrapping_add(0xC3));
        }
    }
    let pages = [page_a.phys_addr(), page_b.phys_addr()];

    // Write 16 LBAs (8 KiB) at LBA 1024 — far enough from LBA 0/1
    // that the existing single-page round-trip's footprint isn't in
    // play.
    if ctrl.write_lba_pages(1024, 16, &pages).is_err() {
        return TestResult::Fail("write_lba_pages failed");
    }
    // Zero both pages, then read back — anything the controller
    // returns has to match what we wrote.
    // SAFETY: same two 4096-byte identity-mapped DMA pages, still owned
    // exclusively here; every `i` < 4096 keeps both writes in-bounds.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        let pa = page_a.cpu_mut_ptr::<u8>();
        let pb = page_b.cpu_mut_ptr::<u8>();
        for i in 0..4096usize {
            core::ptr::write_volatile(pa.add(i), 0);
            core::ptr::write_volatile(pb.add(i), 0);
        }
    }
    if ctrl.read_lba_pages(1024, 16, &pages).is_err() {
        return TestResult::Fail("read_lba_pages failed");
    }
    for i in 0..4096usize {
        // SAFETY: same two 4096-byte identity-mapped DMA pages the
        // controller just refilled via `read_lba_pages`; `i` < 4096 keeps
        // both reads inside their respective page.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            let pa = page_a.cpu_ptr::<u8>();
            let pb = page_b.cpu_ptr::<u8>();
            if core::ptr::read_volatile(pa.add(i)) != (i as u8).wrapping_add(0x11) {
                return TestResult::Fail("page A read-back mismatch");
            }
            if core::ptr::read_volatile(pb.add(i)) != (i as u8).wrapping_add(0xC3) {
                return TestResult::Fail("page B read-back mismatch");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_io_multipage_round_trip);

fn smoke_nvme_block_device_async_round_trip() -> TestResult {
    // Async-trait round-trip: route a `BlockOp::Write` + `BlockOp::Read`
    // through `NvmeBlockDevice` (the `block::BlockDevice` impl) and
    // confirm we get back the bytes we wrote. Exercises the
    // cap-resolution path that the VFS / filesystem stack will use.
    use super::{Controller, NvmeBlockDevice};
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    use narf_block::{BlockDevice, BlockOp, BlockRequest, QosHint};
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    use narf_io::{alloc_coherent, register_with_cap};
    use narf_lib::id::DomainId;

    // SAFETY: kernel-test runs at boot with the allocator online and the
    // memory map parsed; ECAM_DEFAULT_BASE is the standard x86_64 ECAM
    // window base, identity-mapped. `init` is idempotent (last call wins).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let nvme_dev = devices()
        .iter()
        .find(|d| {
            matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
        })
        .copied();
    let Some(dev) = nvme_dev else {
        return TestResult::Skip("no QEMU NVMe controller");
    };
    let authority = bootstrap_registry_authority();
    let (_h, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed"),
    };

    // The other smoke tests in this file talk to a stack-local
    // `Controller` and toggle `CC.EN` during their bring-up, which
    // resets the QEMU NVMe device and orphans whatever I/O queue
    // probe registered. Install a fresh `Controller` here
    // unconditionally so we own a live I/O-queue pair against the
    // device's *current* state.
    {
        let mut ctrl = Controller::from_device(dev);
        if ctrl.bring_up(&dev_cap).is_err() {
            return TestResult::Fail("Controller::bring_up failed");
        }
        // Preferred queue setup (#928): negotiate + MSI-X pairs,
        // falling back to the single polled pair. Either way the
        // block-layer I/O below runs through the routed submission
        // path (`nvm_io_dma` → IRQ when a vector exists).
        if ctrl.create_io_queues_preferred(&dev_cap).is_err() {
            return TestResult::Fail("Controller::create_io_queues_preferred failed");
        }
        // `install_controller` leaks the previous slot rather than
        // dropping it, so any reference an I/O path might still hold
        // stays valid — see its doc comment.
        super::install_controller(ctrl);
    }

    // Build a 4-KiB DMA buffer, hand it to the I/O registry to mint a
    // `Cap<DmaBuffer, Write>` (the cap's slot.index is what
    // `narf_io::resolve_cap` keys on).
    let buf = match alloc_coherent(4096, DomainId::DRIVER_0) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("alloc_coherent failed"),
    };
    let phys = buf.dma_addr().raw();
    // Write a sentinel pattern through the identity map.
    // SAFETY: alloc_coherent returns a live identity-mapped DMA page.
    unsafe {
        for i in 0..512usize {
            core::ptr::write_volatile(
                (narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>()).add(i),
                (i as u8).wrapping_mul(0x37),
            );
        }
    }
    let write_cap = register_with_cap(buf);
    // Downgrade Write→Read so the cap matches BlockRequest::buffer's type.
    // `derive` narrows the live write cap to the `Read` subset (SEC-B5,
    // #1293: `Cap::mint` is crate-private to `capabilities/`), so the
    // read cap aliases the same valid DMA-buffer slot with strictly
    // fewer rights.
    let read_cap = match write_cap.derive::<narf_capabilities::Read>() {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("derive Read from live write cap failed"),
    };

    let dev = NvmeBlockDevice;

    // Drive the future to completion by hand. On an IRQ-driven queue only
    // the queue's handler reaps the CQ (the waiter never polls it, as in
    // Linux), so interrupts are enabled for the round trip: the handler
    // publishes the completion and the poll loop below sees it.
    struct IrqsOn;
    impl Drop for IrqsOn {
        fn drop(&mut self) {
            // SAFETY: counterpart to the enable below; the kernel-test
            // runner expects IRQs masked between tests.
            unsafe { narf_arch::disable_interrupts() };
        }
    }
    // SAFETY: APIC initialised; the queues' MSIs land in our IDT vectors.
    unsafe { narf_arch::enable_interrupts() };
    let _irqs = IrqsOn;
    fn poll_once<F: Future>(mut f: F) -> Option<F::Output> {
        unsafe fn no_clone(_: *const ()) -> RawWaker {
            RawWaker::new(core::ptr::null(), &VTAB)
        }
        unsafe fn no_op(_: *const ()) {}
        const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
        // SAFETY: vtable holds null-pointer-clean stubs.
        let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTAB)) };
        let mut ctx = Context::from_waker(&waker);
        // SAFETY: f is owned + pinned to a stack temporary.
        let mut pinned = unsafe { Pin::new_unchecked(&mut f) };
        let deadline = narf_time::Deadline::after_ms(5_000);
        loop {
            match pinned.as_mut().poll(&mut ctx) {
                Poll::Ready(v) => return Some(v),
                Poll::Pending if deadline.expired() => return None,
                Poll::Pending => core::hint::spin_loop(),
            }
        }
    }

    let write_req = BlockRequest {
        op: BlockOp::Write { fua: false },
        lba: 0,
        blocks: 1,
        buffer: read_cap,
        qos: QosHint::Latency,
        user_tag: 0xC0FFEE,
    };
    let comp = match poll_once(dev.submit(write_req)) {
        Some(c) => c,
        None => return TestResult::Fail("submit(Write) returned Pending"),
    };
    if comp.user_tag != 0xC0FFEE {
        return TestResult::Fail("write completion lost user_tag");
    }
    if comp.result.is_err() {
        return TestResult::Fail("submit(Write) returned an error");
    }

    // Zero the buffer so the read-back has something to overwrite.
    // SAFETY: same identity-mapped DMA page.
    unsafe {
        for i in 0..4096usize {
            core::ptr::write_volatile(
                (narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>()).add(i),
                0,
            );
        }
    }

    let read_req = BlockRequest {
        op: BlockOp::Read,
        lba: 0,
        blocks: 1,
        buffer: read_cap,
        qos: QosHint::Latency,
        user_tag: 0xBEEF,
    };
    let comp = match poll_once(dev.submit(read_req)) {
        Some(c) => c,
        None => return TestResult::Fail("submit(Read) returned Pending"),
    };
    if comp.user_tag != 0xBEEF {
        return TestResult::Fail("read completion lost user_tag");
    }
    if comp.result.is_err() {
        return TestResult::Fail("submit(Read) returned an error");
    }

    for i in 0..512usize {
        // SAFETY: same DMA page; bounded read.
        let v = unsafe {
            core::ptr::read_volatile((narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>()).add(i))
        };
        let expected = (i as u8).wrapping_mul(0x37);
        if v != expected {
            return TestResult::Fail("async-trait read-back pattern mismatch");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_block_device_async_round_trip);

fn smoke_nvme_io_msix_irq_driven() -> TestResult {
    // End-to-end IRQ-driven NVMe I/O: bring up, enable MSI-X with
    // one vector wired to a fresh IDT slot, create the I/O queue
    // with IEN=1, do a write+read round trip, assert IRQ dispatch
    // observed ≥1 MSI delivery.
    use super::{Controller, IoOpcode};
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    use narf_io::alloc_coherent;
    use narf_lib::id::DomainId;
    // SAFETY: kernel-test runs at boot with the allocator online and the
    // memory map parsed; ECAM_DEFAULT_BASE is the standard x86_64 ECAM
    // window base, identity-mapped. `init` is idempotent (last call wins).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let nvme_dev = devs.iter().find(|d| {
        matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
    });
    let Some(dev) = nvme_dev.copied() else {
        return TestResult::Skip("no QEMU NVMe controller");
    };
    let authority = bootstrap_registry_authority();
    let (_h, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed"),
    };
    let mut ctrl = Controller::from_device(dev);
    if ctrl.bring_up(&dev_cap).is_err() {
        return TestResult::Fail("Controller::bring_up failed");
    }
    // Request a single queue pair here — this smoke validates the
    // MSI-X + multi-queue plumbing end-to-end against a real device,
    // but the IRQ-count assertion below is per-vector and easier to
    // reason about with one queue. The multi-queue grant is
    // covered by `smoke_nvme_multi_queue_granted` below.
    let granted = match ctrl.create_io_queues_msix(&dev_cap, 1) {
        Ok(g) => g,
        Err(_) => return TestResult::Fail("create_io_queues_msix failed"),
    };
    if granted == 0 {
        return TestResult::Fail("create_io_queues_msix granted zero queues");
    }
    let v = ctrl
        .irq_vector
        .expect("irq_vector populated by create_io_queues_msix");
    // SAFETY: APIC is initialised; MSI lands in our IDT vector.
    unsafe {
        narf_arch::enable_interrupts();
    }
    let baseline = narf_interrupts::fire_count(v);
    let buf = match alloc_coherent(4096, DomainId::DRIVER_0) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("alloc_coherent failed"),
    };
    let phys = buf.dma_addr().raw();
    // SAFETY: identity-mapped DMA page.
    unsafe {
        for i in 0..512usize {
            core::ptr::write_volatile(
                (narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>()).add(i),
                (i as u8).wrapping_mul(7),
            );
        }
    }
    if ctrl
        .submit_io_irq(IoOpcode::Write as u8, 1, 1, &buf)
        .is_err()
    {
        return TestResult::Fail("submit_io_irq(Write) failed");
    }
    // SAFETY: same.
    unsafe {
        for i in 0..4096usize {
            core::ptr::write_volatile(
                (narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>()).add(i),
                0,
            );
        }
    }
    if ctrl
        .submit_io_irq(IoOpcode::Read as u8, 1, 1, &buf)
        .is_err()
    {
        return TestResult::Fail("submit_io_irq(Read) failed");
    }
    for i in 0..512usize {
        // SAFETY: `phys` is the live identity-mapped 4-KiB DMA page from
        // `alloc_coherent`; `i < 512` stays well within the page, so
        // `phys+i` is a valid, aligned `u8` to read back.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let v = unsafe {
            core::ptr::read_volatile((narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>()).add(i))
        };
        if v != (i as u8).wrapping_mul(7) {
            return TestResult::Fail("IRQ-driven read-back pattern mismatch");
        }
    }
    let after = narf_interrupts::fire_count(v);
    // SAFETY: counterpart to the enable_interrupts above.
    unsafe {
        narf_arch::disable_interrupts();
    }
    if after <= baseline {
        return TestResult::Fail("IRQ dispatch fire_count never advanced");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_io_msix_irq_driven);

fn smoke_nvme_multi_queue_granted() -> TestResult {
    if !narf_lib::smp::is_online(1) {
        // I/O queue pairs scale with the online CPU count; a 1-vCPU
        // boot (NARF_QEMU_SMP=1) legitimately grants a single pair.
        return TestResult::Skip(
            "needs >= 2 vCPUs for multiple I/O queue pairs; NARF_QEMU_SMP shrinks the count",
        );
    }
    // Validates the NVMe Set Features (FID 0x07, Number of Queues)
    // round trip + multi-queue create path against the QEMU NVMe
    // emulation. The host requests `NVME_MAX_IO_QUEUE_PAIRS` pairs;
    // QEMU grants up to its `-num-queues` (default 64), so the
    // assertion is that we got at least 2 pairs — anything past 1
    // proves the multi-queue plumbing works.
    use super::{host_io_queue_pairs, Controller};
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    // SAFETY: ECAM is identity-mapped; bus::init is idempotent.
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let nvme_dev = devices()
        .iter()
        .find(|d| {
            matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
        })
        .copied();
    let Some(dev) = nvme_dev else {
        return TestResult::Skip("no QEMU NVMe controller");
    };
    let authority = bootstrap_registry_authority();
    let (_h, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed"),
    };
    let mut ctrl = Controller::from_device(dev);
    if ctrl.bring_up(&dev_cap).is_err() {
        return TestResult::Fail("Controller::bring_up failed");
    }
    // Standalone Set Features round-trip first — confirms the CDW0
    // response decode is right before we depend on it for queue
    // creation.
    match ctrl.submit_set_features_n_queues(host_io_queue_pairs()) {
        Ok((nsqa, ncqa)) => {
            if nsqa == 0 || ncqa == 0 {
                return TestResult::Fail("Set Features granted zero queues");
            }
        }
        Err(_) => return TestResult::Fail("submit_set_features_n_queues failed"),
    }
    // Re-issue Set Features inside `create_io_queues_msix` (idempotent
    // — the controller treats repeated FID=7 as a re-request); then
    // creates the queue pairs.
    let granted = match ctrl.create_io_queues_msix(&dev_cap, host_io_queue_pairs()) {
        Ok(g) => g,
        Err(_) => return TestResult::Fail("create_io_queues_msix failed"),
    };
    if granted < 2 {
        return TestResult::Fail("expected at least 2 I/O queue pairs from QEMU");
    }
    if ctrl.io_queue_count() != granted {
        return TestResult::Fail("io_queue_count() != granted");
    }
    if ctrl.irq_vector.is_none() {
        return TestResult::Fail("irq_vector should be populated post-msix");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_multi_queue_granted);

fn smoke_nvme_probe_wires_msix_irq_datapath() -> TestResult {
    // Probe-equivalent composition (#928): bring_up +
    // create_io_queues_preferred, then production I/O through
    // read_lba / write_lba must complete via the IRQ path — MSI
    // fire_count advances on the queues' vectors — and the per-CPU
    // queue map must keep one submitting CPU on one queue when more
    // than one pair was granted. The polled path stays covered by the
    // create_io_queue smokes.
    use super::Controller;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    use narf_io::alloc_coherent;
    use narf_lib::id::DomainId;
    // SAFETY: kernel-test runs at boot with the allocator online and the
    // memory map parsed; ECAM_DEFAULT_BASE is the standard x86_64 ECAM
    // window base, identity-mapped. `init` is idempotent (last call wins).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let nvme_dev = devices()
        .iter()
        .find(|d| {
            matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
        })
        .copied();
    let Some(dev) = nvme_dev else {
        return TestResult::Skip("no QEMU NVMe controller");
    };
    let authority = bootstrap_registry_authority();
    let (_h, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed"),
    };
    let mut ctrl = Controller::from_device(dev);
    if ctrl.bring_up(&dev_cap).is_err() {
        return TestResult::Fail("Controller::bring_up failed");
    }
    let granted = match ctrl.create_io_queues_preferred(&dev_cap) {
        Ok(g) => g,
        Err(_) => return TestResult::Fail("create_io_queues_preferred failed"),
    };
    if granted == 0 || ctrl.io_queue_count() != granted {
        return TestResult::Fail("io_queue_count() != granted");
    }
    if ctrl.io_irq_vectors().len() != granted {
        return TestResult::Fail("expected one IRQ vector per granted queue pair");
    }
    let vectors: alloc::vec::Vec<u8> = ctrl.io_irq_vectors().to_vec();
    // SAFETY: APIC is initialised; MSI lands in our IDT vectors.
    unsafe {
        narf_arch::enable_interrupts();
    }
    let baseline: alloc::vec::Vec<u64> = vectors
        .iter()
        .map(|v| narf_interrupts::fire_count(*v))
        .collect();
    let buf = match alloc_coherent(4096, DomainId::DRIVER_0) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("alloc_coherent failed"),
    };
    let phys = buf.dma_addr().raw();
    // Eight write+read round trips through the production
    // read_lba/write_lba path: 16 submissions, on this CPU's queue.
    for round in 0..8u8 {
        // SAFETY: identity-mapped DMA page.
        unsafe {
            for i in 0..512usize {
                core::ptr::write_volatile(
                    (narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>()).add(i),
                    (i as u8).wrapping_mul(7).wrapping_add(round),
                );
            }
        }
        if ctrl.write_lba(1, 1, &buf).is_err() {
            return TestResult::Fail("write_lba via IRQ path failed");
        }
        // SAFETY: same.
        unsafe {
            for i in 0..4096usize {
                core::ptr::write_volatile(
                    (narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>()).add(i),
                    0,
                );
            }
        }
        if ctrl.read_lba(1, 1, &buf).is_err() {
            return TestResult::Fail("read_lba via IRQ path failed");
        }
        for i in 0..512usize {
            // SAFETY: `phys` is the live identity-mapped 4-KiB DMA page from
            // `alloc_coherent`; `i < 512` stays well within the page.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            let v = unsafe {
                core::ptr::read_volatile(
                    (narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>()).add(i),
                )
            };
            if v != (i as u8).wrapping_mul(7).wrapping_add(round) {
                return TestResult::Fail("IRQ-path read-back pattern mismatch");
            }
        }
    }
    let mut advanced = 0usize;
    for (i, v) in vectors.iter().enumerate().take(granted) {
        if narf_interrupts::fire_count(*v) > baseline[i] {
            advanced += 1;
        }
    }
    // SAFETY: counterpart to the enable_interrupts above.
    unsafe {
        narf_arch::disable_interrupts();
    }
    if advanced == 0 {
        return TestResult::Fail("no IRQ vector saw an MSI delivery on the IRQ path");
    }
    // Dispatch is per CPU (Linux `blk_mq_map_queue`): one submitting CPU
    // drives one queue, so exactly its vector advances.
    if advanced != 1 {
        return TestResult::Fail("per-CPU dispatch did not keep one CPU on one queue");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_probe_wires_msix_irq_datapath);

fn smoke_nvme_submit_io_irq_async_round_trip() -> TestResult {
    // Await `submit_io_irq_async` from a sync test context via a
    // manual poll loop (same no-op-waker shape as the block-device
    // async smoke): the future parks on `wait_for_irq` and resolves
    // when the MSI lands — no `block_on`, no executor needed. The
    // begin/await/finish split is what makes this possible without
    // holding any lock across the await.
    use super::{Controller, IoOpcode};
    use core::future::Future;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    use narf_io::alloc_coherent;
    use narf_lib::id::DomainId;
    // SAFETY: kernel-test runs at boot with the allocator online and the
    // memory map parsed; ECAM_DEFAULT_BASE is the standard x86_64 ECAM
    // window base, identity-mapped. `init` is idempotent (last call wins).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let nvme_dev = devices()
        .iter()
        .find(|d| {
            matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
        })
        .copied();
    let Some(dev) = nvme_dev else {
        return TestResult::Skip("no QEMU NVMe controller");
    };
    let authority = bootstrap_registry_authority();
    let (_h, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed"),
    };
    let mut ctrl = Controller::from_device(dev);
    if ctrl.bring_up(&dev_cap).is_err() {
        return TestResult::Fail("Controller::bring_up failed");
    }
    if ctrl.create_io_queues_msix(&dev_cap, 1).is_err() {
        return TestResult::Fail("create_io_queues_msix failed");
    }
    // SAFETY: APIC is initialised; MSI lands in our IDT vector.
    unsafe {
        narf_arch::enable_interrupts();
    }
    let buf = match alloc_coherent(4096, DomainId::DRIVER_0) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("alloc_coherent failed"),
    };
    let phys = buf.dma_addr().raw();
    // SAFETY: identity-mapped DMA page.
    unsafe {
        for i in 0..512usize {
            core::ptr::write_volatile(
                (narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>()).add(i),
                (i as u8).wrapping_mul(11),
            );
        }
    }
    // Poll a future to completion, bounded at 5 s. The no-op waker
    // never wakes us — each poll re-checks `fire_count`, so the MSI
    // resolves the wait on the next poll after delivery.
    fn poll_until<F: Future>(f: F) -> Option<F::Output> {
        unsafe fn no_clone(_: *const ()) -> RawWaker {
            RawWaker::new(core::ptr::null(), &VTAB)
        }
        unsafe fn no_op(_: *const ()) {}
        const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
        // SAFETY: vtable holds null-pointer-clean stubs.
        let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTAB)) };
        let mut ctx = Context::from_waker(&waker);
        let mut pinned = core::pin::pin!(f);
        let deadline = narf_time::Deadline::after_ms(5_000);
        loop {
            match pinned.as_mut().poll(&mut ctx) {
                Poll::Ready(v) => return Some(v),
                Poll::Pending => {
                    if deadline.expired() {
                        return None;
                    }
                    core::hint::spin_loop();
                }
            }
        }
    }
    let r = poll_until(ctrl.submit_io_irq_async(IoOpcode::Write as u8, 1, 1, &buf));
    let Some(r) = r else {
        return TestResult::Fail("submit_io_irq_async(Write) never resolved");
    };
    if r.is_err() {
        return TestResult::Fail("submit_io_irq_async(Write) failed");
    }
    // SAFETY: same identity-mapped DMA page.
    unsafe {
        for i in 0..4096usize {
            core::ptr::write_volatile(
                (narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>()).add(i),
                0,
            );
        }
    }
    let r = poll_until(ctrl.submit_io_irq_async(IoOpcode::Read as u8, 1, 1, &buf));
    let Some(r) = r else {
        return TestResult::Fail("submit_io_irq_async(Read) never resolved");
    };
    if r.is_err() {
        return TestResult::Fail("submit_io_irq_async(Read) failed");
    }
    for i in 0..512usize {
        // SAFETY: `phys` is the live identity-mapped 4-KiB DMA page from
        // `alloc_coherent`; `i < 512` stays well within the page.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let v = unsafe {
            core::ptr::read_volatile((narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>()).add(i))
        };
        if v != (i as u8).wrapping_mul(11) {
            return TestResult::Fail("async IRQ read-back pattern mismatch");
        }
    }
    // SAFETY: counterpart to the enable_interrupts above.
    unsafe {
        narf_arch::disable_interrupts();
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_submit_io_irq_async_round_trip);

fn smoke_nvme_aer_event_decode_unit() -> TestResult {
    // Pure decoder check, no device needed: the AER completion word
    // (CQE cmd_specific, NVMe Base Spec 2.0c §5.2 CDW0 layout) is a
    // namespace-change event only for type Notice (0x02) with
    // information Namespace Attribute Changed (0x00). The values
    // come from the spec table + Linux `NVME_AER_NOTICE_NS_CHANGED`,
    // not from the driver's own constants.
    use super::admin::async_event_is_ns_change;
    // type 2, info 0x00 → rescan.
    if !async_event_is_ns_change(0x0000_0002) {
        return TestResult::Fail("Notice + NS-attribute-changed should trigger a rescan");
    }
    // Log-page byte must not affect the decode.
    if !async_event_is_ns_change(0x0200_0002) {
        return TestResult::Fail("log-page byte should not affect the decode");
    }
    // Same type, firmware-activation info (0x01) → no rescan.
    if async_event_is_ns_change(0x0000_0102) {
        return TestResult::Fail("Notice + firmware activation should not trigger a rescan");
    }
    // Same type, telemetry-log-changed info (0x02) → no rescan.
    if async_event_is_ns_change(0x0000_0202) {
        return TestResult::Fail("Notice + telemetry change should not trigger a rescan");
    }
    // SMART / Health status (0x01) with info 0x00 → no rescan.
    if async_event_is_ns_change(0x0000_0001) {
        return TestResult::Fail("SMART event should not trigger a rescan");
    }
    // Error status (0x00) → no rescan.
    if async_event_is_ns_change(0x0000_0000) {
        return TestResult::Fail("error event should not trigger a rescan");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_aer_event_decode_unit);

fn smoke_nvme_rescan_no_change_qemu() -> TestResult {
    // Rescan against the static QEMU controller: no namespace
    // change is possible without a hot-attach, so the rescan must
    // report `Ok(false)` and leave the registered set untouched.
    // (A live namespace-change event cannot be synthesised on
    // QEMU from the harness — no QMP — so the event→rescan wiring
    // is covered by the decode unit test + the supervisor path;
    // this pins the no-change half + the scan itself.)
    use super::Controller;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    // SAFETY: kernel-test runs at boot with the allocator online and the
    // memory map parsed; ECAM_DEFAULT_BASE is the standard x86_64 ECAM
    // window base, identity-mapped. `init` is idempotent (last call wins).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let nvme_dev = devices()
        .iter()
        .find(|d| {
            matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
        })
        .copied();
    let Some(dev) = nvme_dev else {
        return TestResult::Skip("no QEMU NVMe controller");
    };
    let authority = bootstrap_registry_authority();
    let (_h, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed"),
    };
    let mut ctrl = Controller::from_device(dev);
    if ctrl.bring_up(&dev_cap).is_err() {
        return TestResult::Fail("Controller::bring_up failed");
    }
    let before = ctrl.namespaces().len();
    match ctrl.rescan_namespaces() {
        Ok(false) => {}
        Ok(true) => {
            return TestResult::Fail("rescan reported a change on a static QEMU controller");
        }
        Err(_) => return TestResult::Fail("rescan_namespaces failed"),
    }
    if ctrl.namespaces().len() != before {
        return TestResult::Fail("rescan changed the namespace set without reporting it");
    }
    // A recorded block size that is out of date is a change, and reaches the
    // gate-free data path's snapshot too.
    let Some(ns) = ctrl.namespaces.first_mut() else {
        return TestResult::Skip("the QEMU controller has no namespace");
    };
    let lba_bytes = ns.lba_bytes;
    ns.lba_bytes = lba_bytes * 2;
    ctrl.io_path_dirty = false;
    ctrl.geometry_unknown = true;
    if !matches!(ctrl.rescan_namespaces(), Ok(true)) {
        return TestResult::Fail("rescan did not report a changed block size");
    }
    if ctrl.namespaces()[0].lba_bytes != lba_bytes {
        return TestResult::Fail("rescan did not correct the block size");
    }
    if !ctrl.io_path_dirty || ctrl.geometry_unknown {
        return TestResult::Fail("rescan must refresh the data path and settle the geometry");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_rescan_no_change_qemu);

fn smoke_nvme_queue_map_follows_irq_affinity() -> TestResult {
    // `nvme_pci_map_queues` → `blk_mq_map_hw_queues`: every CPU of a
    // queue's interrupt affinity submits on that queue, a CPU in no mask
    // keeps the cleared entry (queue 0), and a queue whose interrupt has
    // no affinity sends the whole map to `blk_mq_map_queues`: group `q %
    // nr_masks` per queue, every possible CPU on queue 0 without groups.
    use super::req::{blk_mq_map_hw_queues_on, blk_mq_map_queues_on, queue_irq_offset};
    use narf_lib::cpumask::CpuMask;
    let mask = |cpus: &[usize]| cpus.iter().copied().collect::<CpuMask>();
    let possible = CpuMask::first_n(8);
    let masks = [mask(&[0, 1, 2]), mask(&[3, 4, 5]), mask(&[6])];
    let no_groups = |_: usize| -> Option<alloc::vec::Vec<CpuMask>> { None };
    let map = blk_mq_map_hw_queues_on(&possible, 3, |q| masks.get(q).copied(), no_groups);
    let got: alloc::vec::Vec<usize> = (0..8).map(|c| map.queue_of(c)).collect();
    if got != [0, 0, 0, 1, 1, 1, 2, 0] {
        return TestResult::Fail("blk_mq_map_hw_queues must follow each vector's mask");
    }
    if map.queue_of(64) != 0 {
        return TestResult::Fail("a CPU past nr_cpu_ids must keep the cleared entry");
    }
    let groups = |n: usize| (n == 3).then(|| alloc::vec![mask(&[0, 1, 2, 3]), mask(&[4, 5, 6, 7])]);
    let fallback = blk_mq_map_hw_queues_on(&possible, 3, |q| (q != 1).then(|| masks[q]), groups);
    let got: alloc::vec::Vec<usize> = (0..8).map(|c| fallback.queue_of(c)).collect();
    // Two groups for three queues: queue 2 takes group 0 again.
    if got != [2, 2, 2, 2, 1, 1, 1, 1] {
        return TestResult::Fail("a vector without affinity must fall back to blk_mq_map_queues");
    }
    let flat = blk_mq_map_queues_on(&possible, 4, None);
    if (0..8).any(|c| flat.queue_of(c) != 0) {
        return TestResult::Fail("blk_mq_map_queues without groups must map every CPU to queue 0");
    }
    if queue_irq_offset(1) != 0 || queue_irq_offset(2) != 1 {
        return TestResult::Fail("queue_irq_offset: the admin vector offsets only with > 1 vector");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_queue_map_follows_irq_affinity);

fn smoke_nvme_calc_irq_sets_matches_linux() -> TestResult {
    // `nvme_calc_irq_sets`: no interrupt left for queues → one default
    // queue; one interrupt or no write queues → one combined set; write
    // queues leave at least one read queue.
    use super::{nvme_calc_irq_sets_for, nvme_irq_affinity};
    let sets = |write: u32, nrirqs: u32| {
        let mut affd = nvme_irq_affinity();
        nvme_calc_irq_sets_for(write, &mut affd, nrirqs);
        (affd.nr_sets, affd.set_size[0], affd.set_size[1])
    };
    let cases = [
        ((0, 0), (1, 1, 0)),
        ((0, 1), (1, 1, 0)),
        ((0, 8), (1, 8, 0)),
        ((3, 1), (1, 1, 0)),
        ((3, 8), (2, 3, 5)),
        ((8, 8), (2, 7, 1)),
        ((9, 4), (2, 3, 1)),
    ];
    for ((write, nrirqs), want) in cases {
        if sets(write, nrirqs) != want {
            return TestResult::Fail("nvme_calc_irq_sets differs from Linux");
        }
    }
    if nvme_irq_affinity().pre_vectors != 1 {
        return TestResult::Fail("the admin vector must be nvme_setup_irqs' pre-vector");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_calc_irq_sets_matches_linux);

fn smoke_nvme_irq_placement_matches_linux_qemu() -> TestResult {
    // The installed controller's vectors as Linux `nvme_setup_irqs`
    // places them: the admin vector unmanaged, each I/O vector managed
    // with a mask that holds its CPU, and every possible CPU submitting on
    // a queue whose interrupt is spread over it.
    use narf_interrupts::affinity::{
        irq_effective_cpu, irq_get_affinity, irqd_affinity_is_managed,
    };
    let Some((admin, io, map)) = super::with_controller(|c| {
        let possible = narf_lib::smp::possible_mask();
        let map: alloc::vec::Vec<(usize, usize)> = possible
            .iter()
            .map(|cpu| (cpu, c.io_queue_of_cpu(cpu)))
            .collect();
        (c.admin_irq_vector(), c.io_irq_vectors().to_vec(), map)
    }) else {
        return TestResult::Skip("no NVMe controller");
    };
    let Some(admin) = admin else {
        return TestResult::Skip("the controller has no admin vector");
    };
    if irqd_affinity_is_managed(admin) {
        return TestResult::Fail("the admin vector must be unmanaged (a pre-vector)");
    }
    if io.is_empty() || io.contains(&admin) {
        return TestResult::Skip("the I/O queues have no vectors of their own");
    }
    for &v in &io {
        if !irqd_affinity_is_managed(v) {
            return TestResult::Fail("an I/O vector is not managed");
        }
        if let Some(cpu) = irq_effective_cpu(v) {
            if !irq_get_affinity(v).contains(cpu) {
                return TestResult::Fail("an I/O vector landed outside its managed mask");
            }
        }
    }
    for (cpu, q) in map {
        let Some(&v) = io.get(q) else {
            return TestResult::Fail("a CPU maps to a queue that does not exist");
        };
        if !irq_get_affinity(v).contains(cpu) {
            return TestResult::Fail(
                "a CPU submits on a queue whose interrupt is not spread to it",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_irq_placement_matches_linux_qemu);

fn smoke_nvme_params_typed_round_trip() -> TestResult {
    // Drive the typed driver-parameter surface end-to-end.
    use super::{LogLevel, NvmeUpdate, PARAMS};
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, devices, probe_all_pci, BusKind};
    use narf_capabilities::{Cap, Write};
    use narf_drivers::DriverHandle;
    // SAFETY: kernel-test runs at boot with the allocator online and the
    // memory map parsed; ECAM_DEFAULT_BASE is the standard x86_64 ECAM
    // window base, identity-mapped. `init` is idempotent (last call wins).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let has_nvme = devs.iter().any(|d| {
        matches!(&d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
    });
    if !has_nvme {
        return TestResult::Skip("no QEMU NVMe controller");
    }
    __reset_for_test();
    PARAMS.__reset_for_test();
    super::register_pci_driver();
    let authority = bootstrap_registry_authority();
    if probe_all_pci(&authority).is_err() {
        return TestResult::Fail("probe_all_pci failed");
    }
    if !PARAMS.is_installed() {
        return TestResult::Fail("PARAMS not installed by probe");
    }
    let driver_cap: Cap<DriverHandle, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read_cap: Cap<DriverHandle, narf_capabilities::Read> = match driver_cap.derive() {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("Read derivation from Write failed"),
    };
    let snap = match PARAMS.read(&read_cap) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("PARAMS.read failed"),
    };
    if snap.identify_vid != 0x1B36 {
        return TestResult::Fail("snapshot.identify_vid mismatch");
    }
    if snap.lba_bytes != 512 {
        return TestResult::Fail("snapshot.lba_bytes != 512");
    }
    if snap.log_level != LogLevel::Info {
        return TestResult::Fail("snapshot.log_level default != Info");
    }
    if PARAMS
        .write(&driver_cap, NvmeUpdate::SetLogLevel(LogLevel::Debug))
        .is_err()
    {
        return TestResult::Fail("PARAMS.write failed");
    }
    let snap2 = PARAMS.read(&read_cap).expect("re-read");
    if snap2.log_level != LogLevel::Debug {
        return TestResult::Fail("Update::SetLogLevel did not stick");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_params_typed_round_trip);

// ── NVMe-MI message framing smokes ─────────────────────────────────

fn smoke_mi_nmh_round_trip() -> TestResult {
    use super::mi::{Nmh, MET_OUT_OF_BAND, NMIMT_MI_COMMAND};
    let nmh = Nmh {
        mctp_ic: true,
        command_slot: false,
        response: false,
        nmimt: NMIMT_MI_COMMAND,
        met: MET_OUT_OF_BAND,
    };
    let bytes = nmh.encode();
    let back = Nmh::decode(&bytes);
    if back != nmh {
        return TestResult::Fail("NMH round-trip mismatch");
    }
    if bytes[0] & 0x80 == 0 {
        return TestResult::Fail("MCTP IC bit should be at byte 0 bit 7");
    }
    if (bytes[1] >> 4) != NMIMT_MI_COMMAND {
        return TestResult::Fail("NMIMT lives in byte 1 high nibble");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/mi", smoke_mi_nmh_round_trip);

fn smoke_mi_mic_crc32_matches_known_vector() -> TestResult {
    use super::mi::mic;
    // CRC-32/Ethernet of "123456789" is 0xCBF43926 (well-known).
    let r = mic(b"123456789");
    if r != 0xCBF4_3926 {
        return TestResult::Fail("CRC-32/Ethernet test vector mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/mi", smoke_mi_mic_crc32_matches_known_vector);

fn smoke_mi_build_and_decode_command_round_trip() -> TestResult {
    use super::mi::{
        build_command, decode_message, read_data_structure, Nmh, DTYPE_CONTROLLER_LIST,
        MI_OPCODE_READ_DATA_STRUCTURE, NMIMT_MI_COMMAND,
    };
    let nmh = Nmh {
        mctp_ic: true,
        nmimt: NMIMT_MI_COMMAND,
        ..Default::default()
    };
    let body = read_data_structure(DTYPE_CONTROLLER_LIST, 0x0042);
    let frame = build_command(nmh, &body);
    // 4 (NMH) + 12 (opcode + 2 cdw header) + 4 (MIC) = 20 bytes.
    if frame.len() != 20 {
        return TestResult::Fail("expected 20-byte minimal NVMe-MI command");
    }
    let (back_nmh, back_body) = decode_message(&frame).expect("decode");
    if back_nmh != nmh {
        return TestResult::Fail("NMH decode mismatch");
    }
    if back_body.opcode != MI_OPCODE_READ_DATA_STRUCTURE {
        return TestResult::Fail("opcode lost");
    }
    let dtype = (back_body.cdw0 & 0xFF) as u8;
    let cid = (back_body.cdw0 >> 16) as u16;
    if dtype != DTYPE_CONTROLLER_LIST {
        return TestResult::Fail("DTYPE lives in CDW0[7:0]");
    }
    if cid != 0x0042 {
        return TestResult::Fail("controller id lives in CDW0[31:16]");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme/mi",
    smoke_mi_build_and_decode_command_round_trip
);

fn smoke_mi_bad_mic_rejected() -> TestResult {
    use super::mi::{
        build_command, decode_message, read_data_structure, MiError, Nmh, NMIMT_MI_COMMAND,
    };
    let nmh = Nmh {
        mctp_ic: true,
        nmimt: NMIMT_MI_COMMAND,
        ..Default::default()
    };
    let mut frame = build_command(nmh, &read_data_structure(0, 0));
    let last = frame.len() - 1;
    frame[last] = frame[last].wrapping_add(1);
    match decode_message(&frame) {
        Err(MiError::BadMic) => TestResult::Pass,
        _ => TestResult::Fail("tampered MIC must be rejected"),
    }
}
kernel_test_in!("drivers/nvme/mi", smoke_mi_bad_mic_rejected);

fn smoke_mi_subsystem_health_status_poll_clear_bit() -> TestResult {
    use super::mi::{subsystem_health_status_poll, MI_OPCODE_NVM_SUBSYSTEM_HEALTH_STATUS_POLL};
    let cmd = subsystem_health_status_poll(true);
    if cmd.opcode != MI_OPCODE_NVM_SUBSYSTEM_HEALTH_STATUS_POLL {
        return TestResult::Fail("opcode 0x01 expected");
    }
    if cmd.cdw1 & (1 << 31) == 0 {
        return TestResult::Fail("Clear Status flag lives at CDW1 bit 31");
    }
    let cmd2 = subsystem_health_status_poll(false);
    if cmd2.cdw1 != 0 {
        return TestResult::Fail("CDW1 should be zero when Clear Status not requested");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme/mi",
    smoke_mi_subsystem_health_status_poll_clear_bit
);

fn smoke_mi_subsystem_health_parse() -> TestResult {
    use super::mi::SubsystemHealth;
    // 8-byte response data: NSS=0x02 (CFS), warnings=0x10, temp=0x2A,
    // pct_used=0x05, composite controller status (LE) = 0x0007.
    let buf = [0x02u8, 0x10, 0x2A, 0x05, 0x07, 0x00, 0x00, 0x00];
    let h = SubsystemHealth::parse(&buf).expect("parse");
    if h.nss != 0x02 || h.smart_warnings != 0x10 {
        return TestResult::Fail("NSS / warning byte mismatch");
    }
    if h.composite_temperature != 0x2A || h.percentage_used != 0x05 {
        return TestResult::Fail("temperature / wear byte mismatch");
    }
    if h.composite_controller_status != 0x0007 {
        return TestResult::Fail("CCS LE decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/mi", smoke_mi_subsystem_health_parse);

// ── NVMe admin-command builder smokes ──────────────────────────────

fn smoke_admin_sqe_cdw0_packs_opcode_and_cid() -> TestResult {
    use super::admin::{AdminSqe, OPC_IDENTIFY};
    let mut sqe = AdminSqe::new(OPC_IDENTIFY);
    sqe.cid = 0x1234;
    let cdw0 = sqe.cdw0();
    if (cdw0 & 0xFF) != OPC_IDENTIFY as u32 {
        return TestResult::Fail("opcode lives in CDW0[7:0]");
    }
    if (cdw0 >> 16) != 0x1234 {
        return TestResult::Fail("CID lives in CDW0[31:16]");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme/admin",
    smoke_admin_sqe_cdw0_packs_opcode_and_cid
);

fn smoke_admin_sqe_encode_is_64_bytes() -> TestResult {
    use super::admin::AdminSqe;
    let sqe = AdminSqe::new(0x06);
    let bytes = sqe.encode();
    if bytes.len() != 64 {
        return TestResult::Fail("SQE wire form is 64 bytes per Base 2.0c §3.3.3");
    }
    // CDW0 LE byte 0 should equal opcode 0x06.
    if bytes[0] != 0x06 {
        return TestResult::Fail("CDW0 LE byte 0 should carry opcode");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/admin", smoke_admin_sqe_encode_is_64_bytes);

fn smoke_admin_format_nvm_cdw10_layout() -> TestResult {
    use super::admin::{format_nvm, OPC_FORMAT_NVM, SES_CRYPTO_ERASE};
    let sqe = format_nvm(7, 1, 0x03, SES_CRYPTO_ERASE);
    if sqe.opcode != OPC_FORMAT_NVM {
        return TestResult::Fail("opcode = 0x80 for Format NVM");
    }
    if sqe.nsid != 1 {
        return TestResult::Fail("NSID lost");
    }
    // CDW10[3:0] = LBAF, CDW10[11:9] = SES.
    if (sqe.cdw10 & 0x0F) != 0x03 {
        return TestResult::Fail("LBAF should be in CDW10 low nibble");
    }
    if ((sqe.cdw10 >> 9) & 0x07) != SES_CRYPTO_ERASE as u32 {
        return TestResult::Fail("SES should be at CDW10 bits 11..9");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/admin", smoke_admin_format_nvm_cdw10_layout);

fn smoke_admin_sanitize_block_erase_layout() -> TestResult {
    use super::admin::{sanitize, OPC_SANITIZE, SANACT_BLOCK_ERASE};
    let sqe = sanitize(11, SANACT_BLOCK_ERASE, true, 0, false, 0xDEAD_BEEF);
    if sqe.opcode != OPC_SANITIZE {
        return TestResult::Fail("opcode = 0x84 for Sanitize");
    }
    if (sqe.cdw10 & 0x07) != SANACT_BLOCK_ERASE as u32 {
        return TestResult::Fail("SANACT lives in CDW10[2:0]");
    }
    if (sqe.cdw10 & (1 << 3)) == 0 {
        return TestResult::Fail("AUSE bit should be set");
    }
    if sqe.cdw11 != 0xDEAD_BEEF {
        return TestResult::Fail("overwrite pattern goes in CDW11");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme/admin",
    smoke_admin_sanitize_block_erase_layout
);

fn smoke_admin_sanitize_status_log_decode() -> TestResult {
    use super::admin::{
        get_sanitize_status_log, SanitizeStatus, SanitizeStatusLog, LID_SANITIZE_STATUS,
        OPC_GET_LOG_PAGE,
    };
    // Builder: Get Log Page, LID 0x81, controller NSID, 512 B.
    let sqe = get_sanitize_status_log(7, 0x1000);
    if sqe.opcode != OPC_GET_LOG_PAGE
        || sqe.cdw10 & 0xff != LID_SANITIZE_STATUS as u32
        || sqe.nsid != 0xFFFF_FFFF
        || (sqe.cdw10 >> 16) & 0xffff != 127
    {
        return TestResult::Fail("sanitize status log SQE layout wrong");
    }
    // In-progress at half progress, block-erase CDW10, estimates.
    let mut buf = [0u8; 512];
    buf[0..2].copy_from_slice(&32768u16.to_le_bytes());
    buf[2..4].copy_from_slice(&1u16.to_le_bytes());
    buf[4..8].copy_from_slice(&2u32.to_le_bytes());
    buf[8..12].copy_from_slice(&60u32.to_le_bytes());
    buf[24..28].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let Some(log) = SanitizeStatusLog::decode(&buf) else {
        return TestResult::Fail("sanitize status log refused");
    };
    if log.progress != 32768
        || log.status != SanitizeStatus::InProgress
        || log.sanitize_cdw10 != 2
        || log.est_block_erase_s != 60
        || log.est_crypto_erase_no_dealloc_s != 0xFFFF_FFFF
    {
        return TestResult::Fail("sanitize status log fields wrong");
    }
    // Status values 0/2/3 and a reserved value; short buffer.
    for (raw, want) in [
        (0u16, SanitizeStatus::NeverSanitized),
        (2, SanitizeStatus::CompletedSuccess),
        (3, SanitizeStatus::CompletedFailed),
        (5, SanitizeStatus::Reserved(5)),
    ] {
        buf[2..4].copy_from_slice(&raw.to_le_bytes());
        if SanitizeStatusLog::decode(&buf).map(|l| l.status) != Some(want) {
            return TestResult::Fail("sanitize status value decode wrong");
        }
    }
    if SanitizeStatusLog::decode(&buf[..27]).is_some() {
        return TestResult::Fail("truncated sanitize log accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/admin", smoke_admin_sanitize_status_log_decode);

fn smoke_admin_ana_log_decode() -> TestResult {
    use super::admin::{get_ana_log, AnaLog, AnaState, LID_ANA, OPC_GET_LOG_PAGE};
    // Builder: Get Log Page, LID 0x0C, controller NSID, caller numd.
    let sqe = get_ana_log(3, 0x2000, 255);
    if sqe.opcode != OPC_GET_LOG_PAGE
        || sqe.cdw10 & 0xff != LID_ANA as u32
        || sqe.nsid != 0xFFFF_FFFF
        || (sqe.cdw10 >> 16) & 0xffff != 255
    {
        return TestResult::Fail("ANA log SQE layout wrong");
    }
    // Two groups: group 1 optimized with NSIDs 1,2; group 2
    // inaccessible with NSID 3. Header 16 B, descriptors 32 B each.
    let mut buf = alloc::vec![0u8; 16 + (32 + 8) + (32 + 4)];
    buf[0..8].copy_from_slice(&9u64.to_le_bytes());
    buf[8..10].copy_from_slice(&2u16.to_le_bytes());
    let g1 = 16;
    buf[g1..g1 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[g1 + 4..g1 + 8].copy_from_slice(&2u32.to_le_bytes());
    buf[g1 + 8..g1 + 16].copy_from_slice(&4u64.to_le_bytes());
    buf[g1 + 16] = 1;
    buf[g1 + 32..g1 + 36].copy_from_slice(&1u32.to_le_bytes());
    buf[g1 + 36..g1 + 40].copy_from_slice(&2u32.to_le_bytes());
    let g2 = g1 + 40;
    buf[g2..g2 + 4].copy_from_slice(&2u32.to_le_bytes());
    buf[g2 + 4..g2 + 8].copy_from_slice(&1u32.to_le_bytes());
    buf[g2 + 16] = 3;
    buf[g2 + 32..g2 + 36].copy_from_slice(&3u32.to_le_bytes());
    let Some(log) = AnaLog::decode(&buf) else {
        return TestResult::Fail("ANA log refused");
    };
    if log.change_count != 9
        || log.groups.len() != 2
        || log.groups[0].group_id != 1
        || log.groups[0].change_count != 4
        || log.groups[0].state != AnaState::Optimized
        || !log.groups[0].state.is_accessible()
        || log.groups[0].nsids != [1, 2]
        || log.groups[1].state != AnaState::Inaccessible
        || log.groups[1].state.is_accessible()
        || log.group_for_nsid(3).map(|g| g.group_id) != Some(2)
        || log.group_for_nsid(99).is_some()
    {
        return TestResult::Fail("ANA log fields wrong");
    }
    // Truncations refuse: short header, cut descriptor, cut NSID
    // list, and a namespace count that overruns the buffer.
    if AnaLog::decode(&buf[..15]).is_some()
        || AnaLog::decode(&buf[..40]).is_some()
        || AnaLog::decode(&buf[..buf.len() - 1]).is_some()
    {
        return TestResult::Fail("truncated ANA log accepted");
    }
    buf[g1 + 4..g1 + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    if AnaLog::decode(&buf).is_some() {
        return TestResult::Fail("ANA log with overrunning nnsids accepted");
    }
    // Reserved state kept raw; zero groups is a valid empty log.
    buf[g1 + 4..g1 + 8].copy_from_slice(&2u32.to_le_bytes());
    buf[g1 + 16] = 0x77;
    if AnaLog::decode(&buf).map(|l| l.groups[0].state) != Some(AnaState::Reserved(0x77)) {
        return TestResult::Fail("reserved ANA state not kept raw");
    }
    let mut empty = [0u8; 16];
    empty[0..8].copy_from_slice(&1u64.to_le_bytes());
    if AnaLog::decode(&empty).map(|l| l.groups.len()) != Some(0) {
        return TestResult::Fail("empty ANA log refused");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/admin", smoke_admin_ana_log_decode);

fn smoke_admin_get_log_page_smart_layout() -> TestResult {
    use super::admin::{get_smart_log, LID_SMART_HEALTH, OPC_GET_LOG_PAGE};
    let sqe = get_smart_log(2, 0xCAFE_F000_0000_0000);
    if sqe.opcode != OPC_GET_LOG_PAGE {
        return TestResult::Fail("opcode = 0x02 for Get Log Page");
    }
    if sqe.nsid != 0xFFFF_FFFF {
        return TestResult::Fail("SMART log uses controller-wide NSID 0xFFFF_FFFF");
    }
    // CDW10[7:0] = LID, CDW10[31:16] = NUMDL.
    if (sqe.cdw10 & 0xFF) != LID_SMART_HEALTH as u32 {
        return TestResult::Fail("LID should be in CDW10 low byte");
    }
    if (sqe.cdw10 >> 16) != 127 {
        return TestResult::Fail("NUMDL should encode 512-byte transfer (numd=127)");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/admin", smoke_admin_get_log_page_smart_layout);

fn smoke_admin_set_features_number_of_queues() -> TestResult {
    use super::admin::{set_features_number_of_queues, FID_NUMBER_OF_QUEUES, OPC_SET_FEATURES};
    let sqe = set_features_number_of_queues(0, 7, 5);
    if sqe.opcode != OPC_SET_FEATURES {
        return TestResult::Fail("opcode = 0x09 for Set Features");
    }
    if (sqe.cdw10 & 0xFF) != FID_NUMBER_OF_QUEUES as u32 {
        return TestResult::Fail("FID = 0x07");
    }
    if (sqe.cdw11 & 0xFFFF) != 7 {
        return TestResult::Fail("NSQR lives in CDW11[15:0]");
    }
    if (sqe.cdw11 >> 16) != 5 {
        return TestResult::Fail("NCQR lives in CDW11[31:16]");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme/admin",
    smoke_admin_set_features_number_of_queues
);

fn smoke_admin_smart_log_round_trip() -> TestResult {
    use super::admin::{encode_smart_log, SmartLog};
    let s = SmartLog {
        critical_warning: 0x02,
        composite_temperature_k: 313,
        available_spare: 100,
        available_spare_threshold: 10,
        percentage_used: 5,
        power_on_hours: 1234,
        unsafe_shutdowns: 7,
        media_errors: 0,
    };
    let buf = encode_smart_log(s);
    let back = SmartLog::parse(&buf).expect("parse");
    if back != s {
        return TestResult::Fail("SMART log round-trip mismatch");
    }
    if back.composite_temperature_c() != 313 - 273 {
        return TestResult::Fail("Kelvin → Celsius conversion wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/admin", smoke_admin_smart_log_round_trip);

fn smoke_admin_set_features_boot_partition_wp_layout() -> TestResult {
    use super::admin::{set_features_boot_partition_wp, FID_BOOT_PARTITION_WRITE_PROTECTION};
    let sqe = set_features_boot_partition_wp(0, 1, 0x02);
    if (sqe.cdw10 & 0xFF) != FID_BOOT_PARTITION_WRITE_PROTECTION as u32 {
        return TestResult::Fail("FID = 0x1A for Boot Partition WP");
    }
    if (sqe.cdw11 & 0x07) != 0x02 {
        return TestResult::Fail("BPWPS lives in CDW11[2:0]");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme/admin",
    smoke_admin_set_features_boot_partition_wp_layout
);

fn smoke_executor_minimal_spawn() -> TestResult {
    // Minimal: spawn one task that completes immediately.
    // Must `init` first to drop any stale tasks left in the
    // queue by earlier kernel-test work — without that, our
    // spawn-then-run_until_empty would also try to drive
    // those zombies and could hang on a parked-forever one.
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, Ordering};
    narf_scheduler::__reset_queues_for_test();
    let done = Arc::new(AtomicBool::new(false));
    let done_c = done.clone();
    narf_scheduler::spawn(async move {
        done_c.store(true, Ordering::Release);
    });
    narf_scheduler::run_until_empty();
    if !done.load(Ordering::Acquire) {
        return TestResult::Fail("single-task spawn didn't complete");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_executor_minimal_spawn);

// ── Stage-11 admin queue + namespace management smokes ─────────────

fn smoke_admin_identify_controller_data_parse() -> TestResult {
    // Unit-decode: build a minimal IDENTIFY CONTROLLER buffer with
    // known field values, parse with IdentifyControllerData::parse,
    // confirm all fields round-trip.
    use super::admin::{encode_identify_controller, IdentifyControllerData};
    let mut mn = [b' '; 40];
    mn[..4].copy_from_slice(b"QEMU");
    let d = IdentifyControllerData {
        vid: 0x1B36,
        ssvid: 0x1B36,
        sn: *b"SN1234567890ABCD1234",
        mn,
        fr: *b"1.0.0   ",
        mdts: 5,
        cntlid: 0x0001,
        oacs: 0x0006, // Format NVM + FW activate
        acl: 3,
        aerl: 3,
        frmw: 0x02,
        npss: 4,
        apsta: 1,
        sanicap: 0x3,
        anatt: 0,
        anacap: 0,
        sqes: 0x66, // min=6, max=6
        cqes: 0x44,
        nn: 1,
        oncs: 0x000c,
    };
    let buf = encode_identify_controller(&d);
    let back = match IdentifyControllerData::parse(&buf) {
        Some(b) => b,
        None => return TestResult::Fail("parse returned None"),
    };
    if back.vid != 0x1B36 {
        return TestResult::Fail("vid mismatch");
    }
    if back.mdts != 5 {
        return TestResult::Fail("mdts mismatch");
    }
    if back.aerl != 3 {
        return TestResult::Fail("aerl mismatch");
    }
    if back.nn != 1 {
        return TestResult::Fail("nn mismatch");
    }
    if !back.supports_format_nvm() {
        return TestResult::Fail("OACS bit 1 should indicate Format NVM support");
    }
    if &back.mn[..4] != b"QEMU" {
        return TestResult::Fail("mn prefix mismatch");
    }
    if back.npss != 4 || !back.supports_apst() || !back.supports_sanitize() || back.supports_ana() {
        return TestResult::Fail("npss/apsta/sanicap/anacap round-trip mismatch");
    }
    // Literal wire fixture at Linux nvme_id_ctrl offsets, independent of
    // encode_identify_controller: a round-trip alone cannot catch a
    // shared wrong offset (oacs was read at 260, npss at 295).
    let mut raw = [0u8; 4096];
    raw[256..258].copy_from_slice(&0x0002u16.to_le_bytes()); // oacs: Format
    raw[258] = 7; // acl
    raw[259] = 3; // aerl
    raw[260] = 0x11; // frmw
    raw[263] = 4; // npss
    raw[265] = 1; // apsta
    raw[328..332].copy_from_slice(&0x2u32.to_le_bytes()); // sanicap: block erase
    raw[343] = 0x1f; // anacap
    raw[516..520].copy_from_slice(&2u32.to_le_bytes()); // nn
    raw[520..522].copy_from_slice(&0x000cu16.to_le_bytes()); // oncs
    let lit = match IdentifyControllerData::parse(&raw) {
        Some(b) => b,
        None => return TestResult::Fail("literal parse returned None"),
    };
    if lit.oacs != 2
        || lit.acl != 7
        || lit.aerl != 3
        || lit.frmw != 0x11
        || lit.npss != 4
        || !lit.supports_apst()
        || !lit.supports_sanitize()
        || !lit.supports_ana()
        || lit.nn != 2
        || lit.oncs != 0xc
    {
        return TestResult::Fail("literal nvme_id_ctrl offsets mismatch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme/admin",
    smoke_admin_identify_controller_data_parse
);

fn smoke_admin_identify_namespace_data_parse() -> TestResult {
    // Build an IDENTIFY NAMESPACE buffer with two LBAF entries and
    // active format = index 1 (4 KiB LBAs), confirm decode.
    use super::admin::{encode_identify_namespace, IdentifyNamespaceData, LbaFormat};
    let mut d = IdentifyNamespaceData {
        nsze: 131072, // 64 MiB at 512 B/sector
        ncap: 131072,
        nuse: 4096,
        nsfeat: 0,
        nlbaf: 1,    // 2 formats (zero-based)
        flbas: 0x01, // active = LBAF[1] (4 KiB)
        mc: 0,
        dpc: 0,
        dps: 0,
        lbaf: [LbaFormat::default(); 16],
    };
    // LBAF[0]: 512 B, best perf.
    d.lbaf[0] = LbaFormat {
        ms: 0,
        lbads: 9,
        rp: 0,
    }; // 1<<9 = 512
       // LBAF[1]: 4 KiB, good perf.
    d.lbaf[1] = LbaFormat {
        ms: 0,
        lbads: 12,
        rp: 1,
    }; // 1<<12 = 4096
    let buf = encode_identify_namespace(&d);
    let back = match IdentifyNamespaceData::parse(&buf) {
        Some(b) => b,
        None => return TestResult::Fail("parse returned None"),
    };
    if back.nsze != 131072 {
        return TestResult::Fail("nsze mismatch");
    }
    if back.ncap != 131072 {
        return TestResult::Fail("ncap mismatch");
    }
    if back.active_lbaf_index() != 1 {
        return TestResult::Fail("active lbaf index should be 1");
    }
    if back.lba_bytes() != 4096 {
        return TestResult::Fail("active lba_bytes should be 4096");
    }
    if back.lbaf[0].lba_bytes() != 512 {
        return TestResult::Fail("LBAF[0] should be 512 B");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme/admin",
    smoke_admin_identify_namespace_data_parse
);

fn smoke_admin_get_features_cdw10_layout() -> TestResult {
    // Verify that get_features encodes FID + SEL into CDW10 correctly.
    // SEL=0x01 (Default), FID=0x07 (Number of Queues).
    use super::admin::{get_features, FID_NUMBER_OF_QUEUES, OPC_GET_FEATURES};
    let sqe = get_features(3, FID_NUMBER_OF_QUEUES, 0x01);
    if sqe.opcode != OPC_GET_FEATURES {
        return TestResult::Fail("opcode = 0x0A for Get Features");
    }
    if (sqe.cdw10 & 0xFF) != FID_NUMBER_OF_QUEUES as u32 {
        return TestResult::Fail("FID should be in CDW10[7:0]");
    }
    if ((sqe.cdw10 >> 8) & 0x07) != 0x01 {
        return TestResult::Fail("SEL should be in CDW10[10:8]");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/admin", smoke_admin_get_features_cdw10_layout);

fn smoke_admin_set_features_power_management_layout() -> TestResult {
    // Power state 3, workload hint 2 → CDW11 = (wh<<5)|ps.
    use super::admin::{set_features_power_management, FID_POWER_MANAGEMENT, OPC_SET_FEATURES};
    let sqe = set_features_power_management(0, 3, 2);
    if sqe.opcode != OPC_SET_FEATURES {
        return TestResult::Fail("opcode should be 0x09");
    }
    if (sqe.cdw10 & 0xFF) != FID_POWER_MANAGEMENT as u32 {
        return TestResult::Fail("FID = 0x02 for Power Management");
    }
    if (sqe.cdw11 & 0x1F) != 3 {
        return TestResult::Fail("PS should be in CDW11[4:0]");
    }
    if ((sqe.cdw11 >> 5) & 0x07) != 2 {
        return TestResult::Fail("WH should be in CDW11[7:5]");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme/admin",
    smoke_admin_set_features_power_management_layout
);

fn smoke_admin_set_features_async_event_config_layout() -> TestResult {
    // AEC bitmap: bits 0+1+2 set → CDW11 = 0x07.
    use super::admin::{set_features_async_event_config, FID_ASYNC_EVENT_CONFIG, OPC_SET_FEATURES};
    let sqe = set_features_async_event_config(0, 0x07);
    if sqe.opcode != OPC_SET_FEATURES {
        return TestResult::Fail("opcode should be 0x09");
    }
    if (sqe.cdw10 & 0xFF) != FID_ASYNC_EVENT_CONFIG as u32 {
        return TestResult::Fail("FID = 0x0B for Async Event Config");
    }
    if sqe.cdw11 != 0x07 {
        return TestResult::Fail("AEC bitmap should be in CDW11");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme/admin",
    smoke_admin_set_features_async_event_config_layout
);

fn smoke_admin_async_event_completion_decode() -> TestResult {
    // Verify AsyncEventCompletion::from_cdw0 bit-extracts correctly.
    // Type=1 (SMART), info=0x02 (spare below threshold), log=0x02.
    use super::admin::AsyncEventCompletion;
    // CDW0: type=1, info=0x02 at bits[15:8], log=0x02 at bits[31:24].
    let cdw0: u32 = (0x02u32 << 24) | (0x02u32 << 8) | 0x01;
    let ev = AsyncEventCompletion::from_cdw0(cdw0);
    if ev.event_type != 0x01 {
        return TestResult::Fail("event_type should be 0x01 (SMART/Health)");
    }
    if ev.event_info != 0x02 {
        return TestResult::Fail("event_info should be 0x02");
    }
    if ev.log_page_id != 0x02 {
        return TestResult::Fail("log_page_id should be 0x02 (SMART Health log)");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme/admin",
    smoke_admin_async_event_completion_decode
);

fn smoke_admin_identify_namespace_list_builder() -> TestResult {
    // Structural: identify_namespace_list(CNS=0x02) SQE layout.
    use super::admin::{identify_namespace_list, CNS_NAMESPACE_LIST, OPC_IDENTIFY};
    let sqe = identify_namespace_list(5, 0x0000_0001, 0xDEAD_BEEF_0000_0000);
    if sqe.opcode != OPC_IDENTIFY {
        return TestResult::Fail("opcode should be 0x06 for Identify");
    }
    if (sqe.cdw10 & 0xFF) as u8 != CNS_NAMESPACE_LIST {
        return TestResult::Fail("CNS should be 0x02 for Namespace List");
    }
    if sqe.nsid != 0x0000_0001 {
        return TestResult::Fail("start_nsid should be in NSID field");
    }
    if sqe.prp1 != 0xDEAD_BEEF_0000_0000 {
        return TestResult::Fail("PRP1 should carry the DMA address");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme/admin",
    smoke_admin_identify_namespace_list_builder
);

fn smoke_admin_ns_enumerate_qemu() -> TestResult {
    // End-to-end: bring up the QEMU NVMe controller, enumerate
    // active namespaces, confirm NSID=1 is in the list.
    use super::Controller;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    // SAFETY: kernel-test runs at boot with the allocator online and the
    // memory map parsed; ECAM_DEFAULT_BASE is the standard x86_64 ECAM
    // window base, identity-mapped. `init` is idempotent (last call wins).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let nvme_dev = devices()
        .iter()
        .find(|d| {
            matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
        })
        .copied();
    let Some(dev) = nvme_dev else {
        return TestResult::Skip("no QEMU NVMe controller");
    };
    let authority = bootstrap_registry_authority();
    let (_h, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed"),
    };
    let mut ctrl = Controller::from_device(dev);
    if ctrl.bring_up(&dev_cap).is_err() {
        return TestResult::Fail("bring_up failed");
    }
    let nsids = match ctrl.enumerate_namespaces() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("enumerate_namespaces failed"),
    };
    if !nsids.contains(&1) {
        return TestResult::Fail("NSID=1 should be in active namespace list");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_admin_ns_enumerate_qemu);

fn smoke_admin_get_set_features_power_qemu() -> TestResult {
    // End-to-end: bring up, Get Features PM to read current PS,
    // Set Features PM back to PS=0, confirm no error.
    use super::admin::FID_POWER_MANAGEMENT;
    use super::Controller;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    // SAFETY: kernel-test runs at boot with the allocator online and the
    // memory map parsed; ECAM_DEFAULT_BASE is the standard x86_64 ECAM
    // window base, identity-mapped. `init` is idempotent (last call wins).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let nvme_dev = devices()
        .iter()
        .find(|d| {
            matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
        })
        .copied();
    let Some(dev) = nvme_dev else {
        return TestResult::Skip("no QEMU NVMe controller");
    };
    let authority = bootstrap_registry_authority();
    let (_h, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed"),
    };
    let mut ctrl = Controller::from_device(dev);
    if ctrl.bring_up(&dev_cap).is_err() {
        return TestResult::Fail("bring_up failed");
    }
    // Get current PM feature (SEL=0 = Current). This is the
    // load-bearing check — Get Features PM is mandatory per NVMe
    // 1.4 §5.21.1.2.
    let _current_ps = match ctrl.get_features(FID_POWER_MANAGEMENT, 0) {
        Ok(v) => v & 0x1F, // bits[4:0] = power state
        Err(_) => return TestResult::Fail("get_features(PM) failed"),
    };
    // QEMU's NVMe emulation (qemu/hw/nvme) does not implement Set
    // Features PM — it returns "Invalid Field in Command" (SC=0x02)
    // because PM is in QEMU's per-feature dispatch table as
    // read-only. Real silicon honours the write. Treat a Set-side
    // error as Skip rather than Fail since the controller is the
    // bug, not our encoder. Reference: QEMU `hw/nvme/ctrl.c`
    // `nvme_set_feature` switch — no NVME_POWER_MANAGEMENT case.
    if ctrl.set_features_power_management(0).is_err() {
        return TestResult::Skip("QEMU NVMe doesn't implement Set Features PM (real HW does)");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_admin_get_set_features_power_qemu);

fn smoke_admin_aer_post_qemu() -> TestResult {
    // End-to-end: bring-up posts the AERs itself (#928) — on QEMU
    // `QEMU_AER_POST_COUNT` (3) outstanding; real silicon gets AERL+1
    // clamped to the admin queue's cap (#1618, `aer_post_count`, unit
    // tested in `tests_cid`) — and the controller stays coherent with
    // them outstanding: the admin queue's CID-aware submit must not
    // mistake a (future) AER completion for an admin command's CQE.
    //
    // NVMe Base Spec 2.0c §5.2: the controller takes up to AERL+1
    // AER requests outstanding, and the spec-recommended floor is ≥4.
    // QEMU completes AERs past the ones it accepts with "Asynchronous
    // Event Request Limit Exceeded", so the controller may land a stray
    // error completion in the admin CQ. The fixture proves the admin
    // queue holds 4 more AERs at once by asserting the SQ occupancy
    // rises by exactly 4 after posting them on top of bring-up's 3;
    // coherence is then checked on the I/O path (`read_lba`, whose CQ
    // is separate) as well as on the admin path (IDENTIFY through the
    // CID-aware submit). The QEMU NVMe emulation does not fire async
    // events, so the drain stays empty with only bring-up's 3
    // outstanding; the rescan-on-event half is covered by
    // `smoke_nvme_rescan_no_change_qemu` + the decode unit test below.
    use super::Controller;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    use narf_io::alloc_coherent;
    use narf_lib::id::DomainId;
    // SAFETY: kernel-test runs at boot with the allocator online and the
    // memory map parsed; ECAM_DEFAULT_BASE is the standard x86_64 ECAM
    // window base, identity-mapped. `init` is idempotent (last call wins).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let nvme_dev = devices()
        .iter()
        .find(|d| {
            matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
        })
        .copied();
    let Some(dev) = nvme_dev else {
        return TestResult::Skip("no QEMU NVMe controller");
    };
    let authority = bootstrap_registry_authority();
    let (_h, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed"),
    };
    let mut ctrl = Controller::from_device(dev);
    if ctrl.bring_up(&dev_cap).is_err() {
        return TestResult::Fail("bring_up failed");
    }
    // Bring-up posted the AERs: QEMU keeps `QEMU_AER_POST_COUNT` (3)
    // outstanding.
    if ctrl.aer_outstanding() != super::QEMU_AER_POST_COUNT as usize {
        return TestResult::Fail("bring_up should post QEMU_AER_POST_COUNT AERs on QEMU");
    }
    if ctrl.create_io_queue().is_err() {
        return TestResult::Fail("create_io_queue failed");
    }
    // Bring-up sanity on the admin path with the AERs outstanding
    // (uncompleted, so no AER CQE sits at the CQ head): IDENTIFY must
    // complete through the CID-aware submit.
    match ctrl.identify_namespace_typed(1) {
        Ok(ns) => {
            if ns.nsze == 0 {
                return TestResult::Fail("NSZE is 0 after bring-up");
            }
        }
        Err(_) => return TestResult::Fail("identify_namespace_typed failed after bring-up"),
    }
    // No event fired: the drain stays empty and the AER count is
    // unchanged (drain + repost is net-zero).
    if ctrl.drain_aer() != 0 {
        return TestResult::Fail("drain_aer returned non-zero with no events");
    }
    if ctrl.aer_outstanding() != super::QEMU_AER_POST_COUNT as usize {
        return TestResult::Fail("AER count changed across an empty drain");
    }
    // Spec §5.2 floor: 4 more AERs outstanding at once, on top of
    // bring-up's 3 — the admin queue's full cap (`AER_POST_COUNT`, 7).
    let before = ctrl.admin_sq_occupancy();
    if ctrl.post_aer_commands(4).is_err() {
        return TestResult::Fail("post_aer_commands failed");
    }
    let after = ctrl.admin_sq_occupancy();
    if after != before + 4 {
        return TestResult::Fail("admin SQ occupancy did not rise by 4 after posting 4 AERs");
    }
    // The controller remains functional with 7 AERs outstanding —
    // verify on the I/O path (separate CQ, see header comment).
    let buf = match alloc_coherent(4096, DomainId::DRIVER_0) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("alloc_coherent failed"),
    };
    if ctrl.read_lba(0, 1, &buf).is_err() {
        return TestResult::Fail("read_lba failed with 7 AERs outstanding");
    }
    // Best-effort tidy-up: consume any surplus-AER error completion
    // QEMU landed in the admin CQ. No assertion on the drained count —
    // whether the 4th AER completed already is QEMU's timing, not spec.
    let _ = ctrl.drain_aer();
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_admin_aer_post_qemu);

fn smoke_wait_for_irq_through_executor() -> TestResult {
    // Validates the full executor + waker + wait_for_irq +
    // dispatch::on_irq chain end-to-end without depending on
    // hardware MSI delivery.
    //
    // Spawns task A that awaits a fresh vector, then task B
    // that synthetically fires the vector via on_irq. The
    // second task's on_irq increments fire_count + wakes
    // task A's installed waker. run_until_empty drives both.
    //
    // No bounded timeout — a hang here would be a real bug.
    // `init()` first to drop stale zombie tasks from earlier
    // smokes (otherwise run_until_empty waits on them too).
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, Ordering};

    narf_scheduler::__reset_queues_for_test();
    let v = match narf_interrupts::vector::alloc() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("vector::alloc"),
    };
    let done = Arc::new(AtomicBool::new(false));
    let done_c = done.clone();
    narf_scheduler::spawn(async move {
        let _ = narf_interrupts::wait_for_irq(v).await;
        done_c.store(true, Ordering::Release);
    });
    narf_scheduler::spawn(async move {
        narf_interrupts::on_irq(v);
    });
    narf_scheduler::run_until_empty();
    if !done.load(Ordering::Acquire) {
        return TestResult::Fail("first task didn't wake from synthetic IRQ");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_wait_for_irq_through_executor);

// ── Stage-12 data-path coverage smokes ─────────────────────────────

fn smoke_nvme_prp_list_three_pages() -> TestResult {
    // End-to-end PRP-list (>2 pages) write+read round trip.
    //
    // Allocates three independent 4-KiB DMA pages and writes 24 LBAs
    // (12 KiB) at LBA 1536, then reads them back. The three-page
    // transfer exercises the `pages.len() > 2` branch in
    // `nvm_io_multipage`: PRP1=pages[0], PRP2=phys of a freshly
    // allocated PRP-list page that holds pages[1] and pages[2] as
    // 8-byte LE entries.
    //
    // NVMe Base Spec 2.0c §4.1.2: for a PRP list, PRP2 contains the
    // physical address of the first PRP-list page, which in turn
    // contains the physical addresses of the remaining data pages
    // (pages[1..]) in order.
    use super::Controller;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    use narf_io::alloc_coherent;
    use narf_lib::id::DomainId;
    // SAFETY: kernel-test runs at boot with the allocator online and the
    // memory map parsed; ECAM_DEFAULT_BASE is the standard x86_64 ECAM
    // window base, identity-mapped. `init` is idempotent (last call wins).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let nvme_dev = devs.iter().find(|d| {
        matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
    });
    let Some(dev) = nvme_dev.copied() else {
        return TestResult::Skip("no QEMU NVMe controller");
    };
    let authority = bootstrap_registry_authority();
    let (_h, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed"),
    };
    let mut ctrl = Controller::from_device(dev);
    if ctrl.bring_up(&dev_cap).is_err() {
        return TestResult::Fail("Controller::bring_up failed");
    }
    if ctrl.create_io_queue().is_err() {
        return TestResult::Fail("Controller::create_io_queue failed");
    }
    if ctrl.lba_bytes != 512 {
        return TestResult::Skip("non-512B LBAs: test assumes 12KiB == 24 LBAs");
    }
    // Three independent pages — they need not be contiguous. Use a
    // per-page stamp so a truncated DMA is detectable.
    let page_a = match alloc_coherent(4096, DomainId::DRIVER_0) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("alloc_coherent page A"),
    };
    let page_b = match alloc_coherent(4096, DomainId::DRIVER_0) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("alloc_coherent page B"),
    };
    let page_c = match alloc_coherent(4096, DomainId::DRIVER_0) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("alloc_coherent page C"),
    };
    // Stamp distinct patterns via volatile writes so the compiler
    // doesn't elide them.
    // SAFETY: `page_a/b/c` are the three live identity-mapped 4-KiB DMA
    // pages from `alloc_coherent`; `i < 4096` keeps every `add(i)` inside
    // its page, so each is a valid, aligned `u8` to write.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        let pa = page_a.cpu_mut_ptr::<u8>();
        let pb = page_b.cpu_mut_ptr::<u8>();
        let pc = page_c.cpu_mut_ptr::<u8>();
        for i in 0..4096usize {
            core::ptr::write_volatile(pa.add(i), (i as u8).wrapping_add(0xAA));
            core::ptr::write_volatile(pb.add(i), (i as u8).wrapping_add(0xBB));
            core::ptr::write_volatile(pc.add(i), (i as u8).wrapping_add(0xCC));
        }
    }
    let pages = [page_a.phys_addr(), page_b.phys_addr(), page_c.phys_addr()];
    // Write 24 LBAs (12 KiB) at LBA 1536, well clear of the
    // single-page (LBA 0) and two-page (LBA 1024, 16 blocks) smokes
    // and within the 2048-sector QEMU test image (1536+24=1560 ≤ 2048).
    if ctrl.write_lba_pages(1536, 24, &pages).is_err() {
        return TestResult::Fail("write_lba_pages (3 pages) failed");
    }
    // Zero all three pages, then read back.
    // SAFETY: same three live identity-mapped 4-KiB DMA pages; `i < 4096`
    // keeps every `add(i)` in-page, so each is a valid, aligned `u8` to
    // zero.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        let pa = page_a.cpu_mut_ptr::<u8>();
        let pb = page_b.cpu_mut_ptr::<u8>();
        let pc = page_c.cpu_mut_ptr::<u8>();
        for i in 0..4096usize {
            core::ptr::write_volatile(pa.add(i), 0);
            core::ptr::write_volatile(pb.add(i), 0);
            core::ptr::write_volatile(pc.add(i), 0);
        }
    }
    if ctrl.read_lba_pages(1536, 24, &pages).is_err() {
        return TestResult::Fail("read_lba_pages (3 pages) failed");
    }
    for i in 0..4096usize {
        // SAFETY: same three live identity-mapped 4-KiB DMA pages; `i < 4096`
        // keeps every `add(i)` in-page, so each is a valid, aligned `u8` to
        // read back.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            let pa = page_a.cpu_ptr::<u8>();
            let pb = page_b.cpu_ptr::<u8>();
            let pc = page_c.cpu_ptr::<u8>();
            if core::ptr::read_volatile(pa.add(i)) != (i as u8).wrapping_add(0xAA) {
                return TestResult::Fail("page A read-back mismatch (PRP list 3-page)");
            }
            if core::ptr::read_volatile(pb.add(i)) != (i as u8).wrapping_add(0xBB) {
                return TestResult::Fail("page B read-back mismatch (PRP list 3-page)");
            }
            if core::ptr::read_volatile(pc.add(i)) != (i as u8).wrapping_add(0xCC) {
                return TestResult::Fail("page C read-back mismatch (PRP list 3-page)");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_prp_list_three_pages);

fn smoke_nvme_completion_phase_tag_unit() -> TestResult {
    // Unit-level validation of the CQ phase-tag protocol without
    // needing a live controller.
    //
    // NVMe Base Spec 2.0c §4.6 (Completion Queue Entry): the phase
    // tag bit (CQE.Status[0]) flips every time the CQ wraps. The
    // controller initialises all CQEs to phase=0, and the host
    // starts expecting phase=1 for the first valid completion. When
    // `cq_head` wraps to 0 the host inverts its expected phase.
    //
    // We build a synthetic in-memory CQ buffer and drive the phase-
    // flip manually, confirming:
    //   a) A CQE whose status phase-bit matches `expected_phase` is
    //      treated as valid.
    //   b) A CQE whose status phase-bit differs is treated as pending
    //      (not yet written by the controller).
    //   c) After the ring wraps, the phase inverts and the next lap's
    //      completions are accepted.
    //
    // Reference: Linux drivers/nvme/host/pci.c:nvme_cqe_pending +
    // nvme_update_cq_head (phase ^= 1 on wrap-around).
    use alloc::vec;

    // Depth-4 CQ: 4 × 16-byte entries = 64 bytes.
    const DEPTH: usize = 4;
    // Each CQE is 16 bytes; status sits at byte offset 14 (u16 LE).
    // We only need to model the phase bit — everything else is zero.
    let mut cq: alloc::vec::Vec<u8> = vec![0u8; DEPTH * 16];

    // Helper: write the status word (phase bit only) for entry `i`.
    let set_phase = |buf: &mut alloc::vec::Vec<u8>, i: usize, phase: u8| {
        // status at offset 14 in each 16-byte CQE.
        let off = i * 16 + 14;
        buf[off] = phase & 1; // status low byte holds the phase bit
        buf[off + 1] = 0;
    };

    // Helper: read the phase bit from entry `i`.
    let get_phase = |buf: &alloc::vec::Vec<u8>, i: usize| -> u8 { (buf[i * 16 + 14]) & 1 };

    // Controller starts with all entries phase=0. Host expects
    // phase=1 (the first lap). Mark entries 0..3 as valid (phase=1).
    let mut expected_phase: u8 = 1;
    let mut cq_head: usize = 0;

    for i in 0..DEPTH {
        set_phase(&mut cq, i, 1); // controller writes phase=1
    }

    // Consume all 4 entries in the first lap.
    for _i in 0..DEPTH {
        let entry_phase = get_phase(&cq, cq_head);
        if entry_phase != expected_phase {
            return TestResult::Fail("first-lap entry should match expected_phase=1");
        }
        cq_head += 1;
        if cq_head == DEPTH {
            cq_head = 0;
            expected_phase ^= 1; // wrap: phase flips to 0
        }
    }
    if cq_head != 0 || expected_phase != 0 {
        return TestResult::Fail("after first lap: head should be 0, phase should be 0");
    }

    // Second lap: controller fills entries with phase=0.
    for i in 0..DEPTH {
        set_phase(&mut cq, i, 0);
    }
    for _i in 0..DEPTH {
        let entry_phase = get_phase(&cq, cq_head);
        if entry_phase != expected_phase {
            return TestResult::Fail("second-lap entry should match expected_phase=0");
        }
        cq_head += 1;
        if cq_head == DEPTH {
            cq_head = 0;
            expected_phase ^= 1; // wrap: phase flips back to 1
        }
    }
    if cq_head != 0 || expected_phase != 1 {
        return TestResult::Fail("after second lap: head should be 0, phase should be 1");
    }

    // Pending-entry check: if the controller hasn't written a new
    // entry yet (stale phase from prior lap), the host must not
    // consume it. Plant a stale phase=1 entry when we're expecting
    // phase=0 and verify we detect it as pending (mismatch).
    set_phase(&mut cq, 0, 1); // stale: matches last-lap phase, not current
    if get_phase(&cq, 0) == expected_phase {
        // expected_phase is 1 here after two full laps — so this
        // is actually valid. Let's reset expected to 0 to test the
        // "not yet valid" path.
        expected_phase = 0;
    }
    // Now expected_phase=0 but entry 0 has phase=1 → mismatch → pending.
    if get_phase(&cq, 0) == expected_phase {
        return TestResult::Fail("stale-phase entry should NOT match expected_phase=0");
    }
    // Confirm a freshly-written entry (phase=0) is detected as valid.
    set_phase(&mut cq, 0, 0);
    if get_phase(&cq, 0) != expected_phase {
        return TestResult::Fail("fresh phase=0 entry should match expected_phase=0");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_completion_phase_tag_unit);

// ── AER drain + per-queue lock smokes ─────────────────────────────
//
// The AER drain smoke validates that `drain_aer` returns 0 on a
// controller without any queued completions (post-bring-up, before
// any async events have fired). The per-queue lock smoke confirms
// that `io_queue_lock_count()` == `io_queue_count()` after queue
// creation, proving the two vecs are kept in sync.

fn smoke_nvme_aer_drain_dispatch() -> TestResult {
    // After bring-up, before any async events, drain_aer must return
    // 0 — the admin CQ has no pending completions with the right
    // phase tag. If it returns > 0, something is unexpectedly present
    // in the admin CQ, which is a structural error in the bring-up.
    use super::Controller;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    // SAFETY: kernel-test runs at boot with the allocator online and the
    // memory map parsed; ECAM_DEFAULT_BASE is the standard x86_64 ECAM
    // window base, identity-mapped. `init` is idempotent (last call wins).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let nvme_dev = devices()
        .iter()
        .find(|d| {
            matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
        })
        .copied();
    let Some(dev) = nvme_dev else {
        return TestResult::Skip("no QEMU NVMe controller");
    };
    let authority = bootstrap_registry_authority();
    let (_h, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed"),
    };
    let mut ctrl = Controller::from_device(dev);
    if ctrl.bring_up(&dev_cap).is_err() {
        return TestResult::Fail("Controller::bring_up failed");
    }
    // After a clean bring-up the admin CQ has no pending AER completions.
    // drain_aer should return 0. If it returns non-zero, the admin CQ
    // contains stale/unexpected completions — a bring-up bug.
    let drained = ctrl.drain_aer();
    if drained != 0 {
        return TestResult::Fail("drain_aer returned non-zero after clean bring-up");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_aer_drain_dispatch);

fn smoke_nvme_per_queue_lock_count_matches() -> TestResult {
    // After `create_io_queue`, the queue's tag space is sized from the
    // depth CAP.MQES allowed (`depth - 1` tags, all free), within Linux's
    // `io_queue_depth` bounds.
    use super::Controller;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    // SAFETY: kernel-test runs at boot with the allocator online and the
    // memory map parsed; ECAM_DEFAULT_BASE is the standard x86_64 ECAM
    // window base, identity-mapped. `init` is idempotent (last call wins).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let nvme_dev = devices()
        .iter()
        .find(|d| {
            matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
        })
        .copied();
    let Some(dev) = nvme_dev else {
        return TestResult::Skip("no QEMU NVMe controller");
    };
    let authority = bootstrap_registry_authority();
    let (_h, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed"),
    };
    let mut ctrl = Controller::from_device(dev);
    if ctrl.bring_up(&dev_cap).is_err() {
        return TestResult::Fail("Controller::bring_up failed");
    }
    if ctrl.create_io_queue().is_err() {
        return TestResult::Fail("Controller::create_io_queue failed");
    }
    let q = &ctrl.io_queues()[0];
    if q.tag_count() != q.depth as usize - 1 || q.free_tags() != q.tag_count() {
        return TestResult::Fail("a fresh queue must have depth-1 tags, all free");
    }
    if q.depth < 2 || q.depth > super::mq::IO_QUEUE_DEPTH_MAX {
        return TestResult::Fail("queue depth outside Linux io_queue_depth bounds");
    }
    if ctrl.io_queue_count() == 0 {
        return TestResult::Fail("io_queue_count should be > 0 after create_io_queue");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_per_queue_lock_count_matches);

// ── Security Send / Security Receive / Opal Discovery smokes ───────
//
// NVMe Base 2.0c §5.25 (Security Send, opcode 0x81) and §5.26
// (Security Receive, opcode 0x82).  TCG Opal SSC v2.02 §3.1.1 for
// the L0 Discovery 0 wire format.
//
// Linux GPL-2.0-or-later refs:
//   drivers/nvme/host/core.c:nvme_sec_submit (CDW10/CDW11 encoding)
//   block/sed-opal.c:opal_discovery0_end (L0 discovery walk)
//   block/opal_proto.h (d0_header, d0_features, d0_locking_features)

fn smoke_security_send_sqe_encoding() -> TestResult {
    // Verify Security Send (opcode 0x81) SQE CDW10 / CDW11 layout.
    //
    // NVMe Base 2.0c §5.25, table 226:
    //   CDW10[31:24] = SECP, CDW10[23:8] = SPSP, CDW10[7:0] = reserved
    //   CDW11        = TL (Transfer Length in bytes)
    //
    // Linux ref (GPL-2.0-or-later): drivers/nvme/host/core.c:nvme_sec_submit:
    //   cmd.common.cdw10 = cpu_to_le32(((u32)secp)<<24 | ((u32)spsp)<<8)
    //   cmd.common.cdw11 = cpu_to_le32(len)
    use super::admin::{security_send, OPC_SECURITY_SEND, SECP_TCG_OPAL, SPSP_L0_DISCOVERY};

    let sqe = security_send(
        0,
        SECP_TCG_OPAL,
        SPSP_L0_DISCOVERY,
        512,
        0xDEAD_BEEF_0000_0000,
    );

    if sqe.opcode != OPC_SECURITY_SEND {
        return TestResult::Fail("Security Send opcode must be 0x81");
    }
    let secp_enc = ((sqe.cdw10 >> 24) & 0xFF) as u8;
    if secp_enc != SECP_TCG_OPAL {
        return TestResult::Fail("SECP must be in CDW10[31:24]");
    }
    let spsp_enc = ((sqe.cdw10 >> 8) & 0xFFFF) as u16;
    if spsp_enc != SPSP_L0_DISCOVERY {
        return TestResult::Fail("SPSP must be in CDW10[23:8]");
    }
    if (sqe.cdw10 & 0xFF) != 0 {
        return TestResult::Fail("CDW10[7:0] must be zero (reserved)");
    }
    if sqe.cdw11 != 512 {
        return TestResult::Fail("CDW11 must carry transfer length");
    }
    if sqe.prp1 != 0xDEAD_BEEF_0000_0000 {
        return TestResult::Fail("PRP1 must carry the DMA buffer address");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/admin", smoke_security_send_sqe_encoding);

fn smoke_security_receive_sqe_encoding() -> TestResult {
    // Verify Security Receive (opcode 0x82) SQE CDW10 / CDW11 layout.
    //
    // NVMe Base 2.0c §5.26: same CDW shape as Security Send; CDW11 carries
    // AL (Allocation Length) instead of TL.
    //
    // Linux ref (GPL-2.0-or-later): drivers/nvme/host/core.c:nvme_sec_submit
    use super::admin::{security_receive, OPC_SECURITY_RECEIVE, SECP_TCG_OPAL, SPSP_L0_DISCOVERY};

    let al: u32 = 2048;
    let sqe = security_receive(
        1,
        SECP_TCG_OPAL,
        SPSP_L0_DISCOVERY,
        al,
        0xCAFE_F000_0000_0000,
    );

    if sqe.opcode != OPC_SECURITY_RECEIVE {
        return TestResult::Fail("Security Receive opcode must be 0x82");
    }
    let secp_enc = ((sqe.cdw10 >> 24) & 0xFF) as u8;
    if secp_enc != SECP_TCG_OPAL {
        return TestResult::Fail("SECP must be in CDW10[31:24]");
    }
    let spsp_enc = ((sqe.cdw10 >> 8) & 0xFFFF) as u16;
    if spsp_enc != SPSP_L0_DISCOVERY {
        return TestResult::Fail("SPSP must be in CDW10[23:8]");
    }
    if (sqe.cdw10 & 0xFF) != 0 {
        return TestResult::Fail("CDW10[7:0] must be zero (reserved)");
    }
    if sqe.cdw11 != al {
        return TestResult::Fail("CDW11 must carry allocation length");
    }
    if sqe.prp1 != 0xCAFE_F000_0000_0000 {
        return TestResult::Fail("PRP1 must carry the DMA buffer address");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/admin", smoke_security_receive_sqe_encoding);

fn smoke_opal_discovery_header_decode() -> TestResult {
    // Decode an L0 Discovery 0 buffer built from a known TCG test vector.
    // Covers FC_TPER (0x0001), FC_LOCKING (0x0002), FC_OPALV200 (0x0203)
    // — the minimum set Opal 2.00 drives must advertise.
    //
    // FCodes and feature byte layouts from TCG Opal SSC v2.02 §3.1.1 /
    // TCG Storage Architecture Core Spec v2.01 §3.3.5.
    //
    // Linux ref (GPL-2.0-or-later):
    //   block/sed-opal.c:opal_discovery0_end,
    //   block/opal_proto.h:d0_header / d0_tper_features / d0_locking_features
    use super::admin::{encode_opal_discovery, OpalDiscovery, FC_LOCKING, FC_OPALV200, FC_TPER};

    // TPer features byte: sync=bit0, async=bit1 => 0x03.
    let tper_feat: &[u8] = &[
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    // Locking features byte: LockingSupported=bit0|LockingEnabled=bit1|Locked=bit2 => 0x07.
    let locking_feat: &[u8] = &[
        0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    // Opal v2.00: baseComID=0x0008 (BE u16), numComIDs=0x0001 (BE u16).
    let opalv200_feat: &[u8] = &[
        0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let features: &[(u16, &[u8])] = &[
        (FC_TPER, tper_feat),
        (FC_LOCKING, locking_feat),
        (FC_OPALV200, opalv200_feat),
    ];
    let buf = encode_opal_discovery(1, features);
    let disc = match OpalDiscovery::parse(&buf) {
        Some(d) => d,
        None => return TestResult::Fail("OpalDiscovery::parse returned None"),
    };

    if disc.revision != 1 {
        return TestResult::Fail("discovery revision should be 1");
    }
    if !disc.tper_supported {
        return TestResult::Fail("FC_TPER descriptor not found");
    }
    if !disc.tper_sync {
        return TestResult::Fail("TPer sync bit (feat[0] bit 0) should be set");
    }
    if !disc.tper_async {
        return TestResult::Fail("TPer async bit (feat[0] bit 1) should be set");
    }
    if !disc.locking_supported {
        return TestResult::Fail("FC_LOCKING descriptor not found");
    }
    if !disc.locking_enabled {
        return TestResult::Fail("LockingEnabled bit should be set");
    }
    if !disc.locked {
        return TestResult::Fail("Locked bit should be set");
    }
    if disc.opal_v200_base_comid != 0x0008 {
        return TestResult::Fail("FC_OPALV200 baseComID should be 0x0008");
    }
    if disc.opal_v200_num_comids != 0x0001 {
        return TestResult::Fail("FC_OPALV200 numComIDs should be 0x0001");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/admin", smoke_opal_discovery_header_decode);

fn smoke_security_send_receive_round_trip_qemu() -> TestResult {
    // End-to-end Security Send + Security Receive against QEMU NVMe.
    //
    // Most QEMU builds lack OPAL support and will reject the command
    // with CommandFailed; those cases Skip rather than Fail.
    //
    // Linux ref (GPL-2.0-or-later): drivers/nvme/host/core.c:nvme_sec_submit
    use super::{Controller, NvmeError};
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};

    // SAFETY: kernel-test runs at boot with the allocator online and the
    // memory map parsed; ECAM_DEFAULT_BASE is the standard x86_64 ECAM
    // window base, identity-mapped. `init` is idempotent (last call wins).
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let nvme_dev = devices()
        .iter()
        .find(|d| {
            matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
        })
        .copied();
    let Some(dev) = nvme_dev else {
        return TestResult::Skip("no QEMU NVMe controller");
    };
    let authority = bootstrap_registry_authority();
    let (_h, dev_cap) = match claim_device_cap(&authority, dev.addr) {
        Ok(ok) => ok,
        Err(_) => return TestResult::Fail("claim_device_cap failed"),
    };
    let mut ctrl = Controller::from_device(dev);
    if ctrl.bring_up(&dev_cap).is_err() {
        return TestResult::Fail("Controller::bring_up failed");
    }

    let payload = alloc::vec![0u8; 512];
    match ctrl.security_send(
        super::admin::SECP_TCG_OPAL,
        super::admin::SPSP_L0_DISCOVERY,
        &payload,
    ) {
        Ok(()) => {}
        Err(NvmeError::CommandFailed { .. }) => {
            return TestResult::Skip("QEMU NVMe rejected Security Send (no OPAL support)");
        }
        Err(_) => return TestResult::Fail("security_send returned unexpected error"),
    }

    let mut recv_buf = alloc::vec![0u8; 512];
    match ctrl.security_receive(
        super::admin::SECP_TCG_OPAL,
        super::admin::SPSP_L0_DISCOVERY,
        &mut recv_buf,
    ) {
        Ok(n) => {
            if n == 0 {
                return TestResult::Fail("security_receive returned 0 bytes");
            }
        }
        Err(NvmeError::CommandFailed { .. }) => {
            return TestResult::Skip("QEMU NVMe rejected Security Receive");
        }
        Err(_) => return TestResult::Fail("security_receive returned unexpected error"),
    }

    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_security_send_receive_round_trip_qemu);

/// The installed controller slot must never move, be replaced by a
/// re-probe, or be dropped.
///
/// `controller_at` copies the slot's `&'static` reference out
/// under the CONTROLLERS lock, releases the lock, and then uses that
/// reference for the whole transfer — which is what lets an NVMe
/// round-trip (up to a 5 s CQ poll) run with interrupts enabled
/// instead of livelocking every other CPU on an IRQ-masking spinlock.
/// That is only sound because `probe` installs the slot exactly once
/// and nothing ever stores `None` back; the one sanctioned
/// replacement path, `install_controller`, leaks the old slot instead
/// of dropping it.
///
/// This is precisely the sort of assumption a later "support
/// hot-unplug" or "re-probe on reset" change invalidates silently,
/// leaving a use-after-free reachable only under load. Assert it
/// directly: probing again must not move the slot, and the address
/// must stay put across I/O through the unlocked path.
fn smoke_nvme_controller_slot_is_stable() -> TestResult {
    use crate as nvme;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, probe_all_pci};

    // SAFETY: identity-mapped QEMU ECAM region.
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    if !nvme::is_probed() {
        return TestResult::Skip("NVMe not probed");
    }
    let before = match nvme::dbg_slot_addr() {
        Some(a) => a,
        None => return TestResult::Fail("probed controller has no slot address"),
    };

    // A repeat probe must be refused, not re-install a fresh slot.
    let authority = bootstrap_registry_authority();
    let _ = probe_all_pci(&authority);
    match nvme::dbg_slot_addr() {
        Some(a) if a == before => {}
        Some(_) => return TestResult::Fail("re-probe MOVED the installed controller slot"),
        None => return TestResult::Fail("re-probe removed the installed controller slot"),
    }

    // And it must survive ordinary traffic through the unlocked path.
    // The I/O result itself is irrelevant here (earlier smokes may
    // have reset the device's queues); only the address matters.
    //
    // When an earlier smoke did orphan the installed queues, this read
    // is a genuine command timeout followed by the reset + replay — which
    // must not move the slot either. Only the wait is shortened: the
    // production 30 s budget would be spent in full on a completion that
    // cannot come.
    use narf_block::BlockDeviceSync;
    let mut sector = [0u8; 512];
    super::IO_TIMEOUT_MS_FOR_TEST.store(500, core::sync::atomic::Ordering::Release);
    let _ = nvme::NvmeBlockSync.read(0, 1, &mut sector);
    super::IO_TIMEOUT_MS_FOR_TEST.store(0, core::sync::atomic::Ordering::Release);
    match nvme::dbg_slot_addr() {
        Some(a) if a == before => TestResult::Pass,
        Some(_) => TestResult::Fail("controller slot moved across a read"),
        None => TestResult::Fail("controller slot vanished across a read"),
    }
}
kernel_test_in!("drivers/nvme", smoke_nvme_controller_slot_is_stable);

// ── PRP construction / transfer limits (model tests) ────────────────
//
// `prp::setup_prps` is checked against a software model of the
// controller's side of the PRP walk (NVMe Base 2.0c §4.1.1): PRP1 may
// carry a page offset, every later entry is page aligned, PRP2 is a data
// pointer when at most one more page remains and a list pointer
// otherwise, and the last slot of a full list page chains to the next
// list page when more than one page of data remains.

/// Walk the data pointer the way a controller does and return the
/// `(address, length)` segments it would transfer.
fn model_walk_prps(
    prp1: u64,
    prp2: u64,
    len: usize,
    lists: &[u64],
    list_dma: &[u64],
) -> Result<alloc::vec::Vec<(u64, usize)>, &'static str> {
    use super::prp::{NVME_CTRL_PAGE_SIZE as PAGE, PRPS_PER_PAGE};
    let mut segs = alloc::vec::Vec::new();
    let first = core::cmp::min(len, PAGE - (prp1 as usize & (PAGE - 1)));
    segs.push((prp1, first));
    let mut rem = len - first;
    if rem == 0 {
        return Ok(segs);
    }
    if rem <= PAGE {
        if prp2 as usize & (PAGE - 1) != 0 {
            return Err("PRP2 data pointer not page aligned");
        }
        segs.push((prp2, rem));
        return Ok(segs);
    }
    let mut list = list_dma
        .iter()
        .position(|&d| d == prp2)
        .ok_or("PRP2 is not a list page")?;
    let mut idx = 0usize;
    loop {
        let entry = lists[list * PRPS_PER_PAGE + idx];
        if idx == PRPS_PER_PAGE - 1 && rem > PAGE {
            list = list_dma
                .iter()
                .position(|&d| d == entry)
                .ok_or("chain entry is not a list page")?;
            idx = 0;
            continue;
        }
        if entry as usize & (PAGE - 1) != 0 {
            return Err("PRP list entry not page aligned");
        }
        let take = core::cmp::min(rem, PAGE);
        segs.push((entry, take));
        rem -= take;
        idx += 1;
        if rem == 0 {
            return Ok(segs);
        }
    }
}

/// The walked segments must tile `addr .. addr + len` exactly, in order.
fn segs_cover(segs: &[(u64, usize)], addr: u64, len: usize) -> bool {
    let mut at = addr;
    for &(a, l) in segs {
        if a != at || l == 0 {
            return false;
        }
        at += l as u64;
    }
    at == addr + len as u64
}

fn smoke_nvme_prp_setup_matches_controller_walk() -> TestResult {
    use super::prp::{prp_list_pages_needed, setup_prps, PRPS_PER_PAGE};
    const LIST_PAGES: usize = 3;
    let list_dma: [u64; LIST_PAGES] = [0x7000_0000, 0x7000_5000, 0x7001_2000];
    let mut lists = alloc::vec![0u64; LIST_PAGES * PRPS_PER_PAGE];
    // Offsets: page aligned, sector aligned, and the last dword of a page.
    for off in [0u64, 0x200, 0xFFC] {
        for len in [
            4usize,
            512,
            4096,
            4096 + 4,
            8192,
            12 * 1024,
            16 * 1024, // standard GPT entry array
            128 * 1024,
            1 << 20,
            2 << 20,
            (2 << 20) + 4096,
            4 << 20,
            (4 << 20) - 4096 + 4,
        ] {
            let addr = 0x1_2340_0000 + off;
            lists.fill(0);
            let need = prp_list_pages_needed(addr, len);
            let pair = match setup_prps(addr, len, &mut lists, &list_dma) {
                Ok(p) => p,
                Err(_) => return TestResult::Fail("setup_prps rejected a valid buffer"),
            };
            if pair.list_pages != need {
                return TestResult::Fail("list page count disagrees with prp_list_pages_needed");
            }
            if pair.prp1 != addr {
                return TestResult::Fail("PRP1 must be the buffer start");
            }
            match model_walk_prps(pair.prp1, pair.prp2, len, &lists, &list_dma) {
                Ok(segs) if segs_cover(&segs, addr, len) => {}
                Ok(_) => return TestResult::Fail("controller walk does not tile the buffer"),
                Err(why) => return TestResult::Fail(why),
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_prp_setup_matches_controller_walk);

fn smoke_nvme_prp_page_crossing_and_errors() -> TestResult {
    use super::prp::{setup_prps, PrpError, PRPS_PER_PAGE};
    let mut one = alloc::vec![0u64; PRPS_PER_PAGE];
    let dma = [0x9000_0000u64];
    // One page, aligned: PRP2 unused.
    let Ok(p) = setup_prps(0x10_0000, 4096, &mut one, &dma) else {
        return TestResult::Fail("setup_prps rejected a valid buffer");
    };
    if p.prp2 != 0 || p.list_pages != 0 {
        return TestResult::Fail("aligned 4 KiB transfer must use PRP1 only");
    }
    // 4 KiB starting mid-page crosses into the next page: PRP2 = data.
    let Ok(p) = setup_prps(0x10_0200, 4096, &mut one, &dma) else {
        return TestResult::Fail("setup_prps rejected a valid buffer");
    };
    if p.prp2 != 0x10_1000 || p.list_pages != 0 {
        return TestResult::Fail("page-crossing 4 KiB transfer must put page 2 in PRP2");
    }
    // 512 B ending exactly at the page end stays in PRP1.
    let Ok(p) = setup_prps(0x10_0E00, 512, &mut one, &dma) else {
        return TestResult::Fail("setup_prps rejected a valid buffer");
    };
    if p.prp2 != 0 {
        return TestResult::Fail("transfer ending on the page boundary needs no PRP2");
    }
    // Three pages: PRP2 is the list, entries are pages 2 and 3.
    let Ok(p) = setup_prps(0x10_0000, 12 * 1024, &mut one, &dma) else {
        return TestResult::Fail("setup_prps rejected a valid buffer");
    };
    if p.prp2 != dma[0] || one[0] != 0x10_1000 || one[1] != 0x10_2000 {
        return TestResult::Fail("3-page transfer list layout wrong");
    }
    // Misaligned 2 MiB still fits one list page (512 entries, no chain).
    if setup_prps(0x10_0200, 2 << 20, &mut one, &dma)
        .map(|p| p.list_pages)
        .ok()
        != Some(1)
    {
        return TestResult::Fail("misaligned 2 MiB must fit one list page");
    }
    if setup_prps(0x10_0000, 0, &mut one, &dma) != Err(PrpError::Empty) {
        return TestResult::Fail("zero length must be rejected");
    }
    if setup_prps(0x10_0002, 512, &mut one, &dma) != Err(PrpError::Misaligned) {
        return TestResult::Fail("PRP1 must be dword aligned");
    }
    if setup_prps(0x10_0000, (2 << 20) + 8192, &mut one, &dma) != Err(PrpError::ListTooSmall) {
        return TestResult::Fail("a transfer needing a chained list page must be refused");
    }
    if setup_prps(u64::MAX - 4095, 8192, &mut one, &dma) != Err(PrpError::Overflow) {
        return TestResult::Fail("address overflow must be rejected");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_prp_page_crossing_and_errors);

fn smoke_nvme_mdts_and_page_size_limits() -> TestResult {
    use super::prp::{host_page_supported, max_transfer_bytes, NVME_HOST_MAX_TRANSFER};
    // MDTS is a power of two in CAP.MPSMIN units (Linux nvme_mps_to_sectors).
    let cases: &[(u8, u8, u32)] = &[
        (0, 0, NVME_HOST_MAX_TRANSFER), // no limit → host cap
        (1, 0, 8 * 1024),
        (5, 0, 128 * 1024),
        (7, 0, 512 * 1024), // QEMU default
        (8, 0, 1024 * 1024),
        (9, 0, 2 * 1024 * 1024),
        (10, 0, NVME_HOST_MAX_TRANSFER), // clamped
        (5, 1, 256 * 1024),              // 8 KiB minimum page
        (25, 0, NVME_HOST_MAX_TRANSFER), // shift overflow
    ];
    for &(mdts, mpsmin, want) in cases {
        if max_transfer_bytes(mdts, mpsmin) != want {
            return TestResult::Fail("max_transfer_bytes disagrees with MDTS << (12 + MPSMIN)");
        }
    }
    if !host_page_supported(0) || host_page_supported(1) || host_page_supported(4) {
        return TestResult::Fail("only CAP.MPSMIN = 0 admits the 4 KiB host page");
    }
    let caps = super::NvmeCaps::from_raw((0x3Cu64 << 24) | (1u64 << 48));
    if caps.to != 0x3C || caps.mpsmin != 1 || caps.ready_timeout_ms() != 61 * 500 {
        return TestResult::Fail("CAP.TO / MPSMIN decode wrong");
    }
    if super::NvmeCaps::from_raw(0).ready_timeout_ms() != 5_000 {
        return TestResult::Fail("CAP.TO = 0 must keep the 5 s floor");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_mdts_and_page_size_limits);

fn smoke_nvme_namespace_format_decode() -> TestResult {
    use super::prp::decode_namespace_format;
    let mut id = [0u8; 384];
    id[0..8].copy_from_slice(&1_000_215_216u64.to_le_bytes());
    // LBAF0 = 512 B, LBAF1 = 4 KiB, LBAF2 = 512 B + 8 B metadata,
    // LBAF3 = 8 KiB, LBAF17 = 4 KiB (reachable only via FLBAS bits 6:5).
    id[128 + 2] = 9;
    id[132 + 2] = 12;
    id[136..138].copy_from_slice(&8u16.to_le_bytes());
    id[136 + 2] = 9;
    id[140 + 2] = 16;
    id[144 + 2] = 17;
    id[128 + 17 * 4 + 2] = 12;
    let at = |flbas: u8| {
        let mut b = id;
        b[26] = flbas;
        decode_namespace_format(&b)
    };
    let f = at(0);
    if f.nsze != 1_000_215_216 || f.lba_bytes != 512 || !f.usable {
        return TestResult::Fail("512 B format decode wrong");
    }
    let f = at(1);
    if f.lba_bytes != 4096 || !f.usable {
        return TestResult::Fail("4 KiB format decode wrong");
    }
    if at(2).usable || at(2).metadata_bytes != 8 {
        return TestResult::Fail("a metadata format must be unusable");
    }
    // An LBA larger than the host page is a format like any other, up to
    // the block layer's 64 KiB.
    if at(3).lba_bytes != 65536 || !at(3).usable {
        return TestResult::Fail("64 KiB format decode wrong");
    }
    if at(4).usable {
        return TestResult::Fail("an LBA above 64 KiB must be unusable");
    }
    // FLBAS = 0x21: low nibble 1, bits 6:5 = 01 → index 0x11 = 17.
    let f = at(0x21);
    if f.lba_bytes != 4096 || !f.usable {
        return TestResult::Fail("FLBAS bits 6:5 must extend the format index");
    }
    // Bit 4 (extended metadata) is not part of the index.
    if at(0x10).lba_bytes != 512 {
        return TestResult::Fail("FLBAS bit 4 must not change the index");
    }
    if decode_namespace_format(&id[..100]).usable {
        return TestResult::Fail("a truncated page must be unusable");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_namespace_format_decode);

fn smoke_nvme_sync_chunking_bounds() -> TestResult {
    use super::nvme_sync_chunk_blocks as chunk;
    // 128 KiB scratch, QEMU MDTS (512 KiB), 512 B LBAs → 256 blocks.
    if chunk(128 * 1024, 512 * 1024, 512) != 256 {
        return TestResult::Fail("scratch must bound the chunk");
    }
    // MDTS 8 KiB → 16 blocks of 512 B, 2 blocks of 4 KiB.
    if chunk(128 * 1024, 8 * 1024, 512) != 16 || chunk(128 * 1024, 8 * 1024, 4096) != 2 {
        return TestResult::Fail("MDTS must bound the chunk");
    }
    // One-page fallback scratch still moves one 4 KiB block.
    if chunk(4096, 512 * 1024, 4096) != 1 {
        return TestResult::Fail("one-page scratch must move one 4 KiB block");
    }
    if chunk(128 * 1024, 512 * 1024, 65536) != 2 {
        return TestResult::Fail("64 KiB blocks must fill the scratch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_sync_chunking_bounds);

/// Multi-page I/O against QEMU's NVMe: a 300-LBA (150 KiB) registry
/// write + read through `NvmeBlockSync` (two scratch chunks, each a PRP
/// list), a 16 KiB read (the size of a standard GPT entry array), a
/// read into a buffer at a 512-byte offset (PRP1 with a page offset),
/// and the MDTS refusal. Uses LBA 1700..2000, inside the first MiB the
/// kernel-test btrfs image never allocates.
fn smoke_nvme_multipage_io_qemu() -> TestResult {
    use super::{Controller, IoOpcode, NvmeBlockSync, NvmeError};
    use narf_block::BlockDeviceSync;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, BusKind};
    use narf_io::alloc_coherent;
    use narf_lib::id::DomainId;

    // SAFETY: kernel-test runs at boot with the allocator online;
    // ECAM_DEFAULT_BASE is QEMU q35's identity-mapped ECAM window.
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let Some(dev) = devices()
        .iter()
        .find(|d| {
            matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
        })
        .copied()
    else {
        return TestResult::Skip("no QEMU NVMe controller");
    };
    let authority = bootstrap_registry_authority();
    let Ok((_h, dev_cap)) = claim_device_cap(&authority, dev.addr) else {
        return TestResult::Fail("claim_device_cap failed");
    };
    {
        let mut ctrl = Controller::from_device(dev);
        if ctrl.bring_up(&dev_cap).is_err() || ctrl.create_io_queue().is_err() {
            return TestResult::Fail("bring-up failed");
        }
        if ctrl.lba_bytes != 512 {
            return TestResult::Skip("test assumes 512 B LBAs");
        }
        // QEMU's default MDTS is 7 (512 KiB at MPSMIN = 0).
        if ctrl.max_transfer_bytes() != 512 * 1024 {
            return TestResult::Fail("QEMU MDTS=7 must give a 512 KiB max transfer");
        }
        // One block past MDTS is refused before anything is submitted.
        let big = match alloc_coherent(1 << 20, DomainId::DRIVER_0) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("alloc 1 MiB"),
        };
        if ctrl.nvm_io_at(IoOpcode::Read as u8, 0, 1025, &big, 0)
            != Err(NvmeError::ExceedsMaxTransfer)
        {
            return TestResult::Fail("a transfer past MDTS must be refused");
        }
        // A buffer shorter than the transfer is refused.
        if ctrl.nvm_io_at(IoOpcode::Read as u8, 0, 8, &big, (1 << 20) - 512)
            != Err(NvmeError::BadTransfer)
        {
            return TestResult::Fail("a short buffer must be refused");
        }
        super::install_controller(ctrl);
    }

    const LBA: u64 = 1700;
    const N: u16 = 300;
    let pattern = |i: usize| (i as u8).wrapping_mul(31) ^ (i >> 9) as u8;
    let data: alloc::vec::Vec<u8> = (0..N as usize * 512).map(pattern).collect();
    if NvmeBlockSync.write(LBA, N, &data).is_err() {
        return TestResult::Fail("300-LBA NvmeBlockSync write failed");
    }
    let mut back = alloc::vec![0u8; N as usize * 512];
    if NvmeBlockSync.read(LBA, N, &mut back).is_err() {
        return TestResult::Fail("300-LBA NvmeBlockSync read failed");
    }
    if back != data {
        return TestResult::Fail("300-LBA read-back mismatch");
    }
    let mut gpt_sized = alloc::vec![0u8; 16 * 1024];
    if NvmeBlockSync.read(LBA + 10, 32, &mut gpt_sized).is_err() {
        return TestResult::Fail("16 KiB (32-LBA) read failed");
    }
    if gpt_sized[..] != data[10 * 512..42 * 512] {
        return TestResult::Fail("16 KiB read-back mismatch");
    }

    // PRP1 with a page offset: read 24 LBAs into a buffer at +0x200.
    let buf = match alloc_coherent(16 * 1024, DomainId::DRIVER_0) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("alloc 16 KiB"),
    };
    let r = super::controller_at(0)
        .map(|mut c| c.nvm_io_at(IoOpcode::Read as u8, LBA, 24, &buf, 0x200));
    if r != Some(Ok(())) {
        return TestResult::Fail("offset read failed");
    }
    // SAFETY: `buf` is a live 16 KiB coherent buffer the controller
    // filled; 0x200 + 24 * 512 ≤ 16 KiB.
    let got = unsafe { core::slice::from_raw_parts(buf.cpu_ptr::<u8>().add(0x200), 24 * 512) };
    if got != &data[..24 * 512] {
        return TestResult::Fail("offset read-back mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_multipage_io_qemu);

/// Linux `nvme_create_cq`: `vector = dev->num_vecs == 1 ? 0 : qid`. A
/// one-entry MSI-X table must put the first I/O CQ on IV 0; IV 1 is an
/// Invalid Interrupt Vector there and Create I/O CQ fails.
fn smoke_nvme_single_msix_entry_uses_iv0() -> TestResult {
    use super::first_io_cq_vector;
    if first_io_cq_vector(1) != 0 || first_io_cq_vector(0) != 0 {
        return TestResult::Fail("one-entry MSI-X table must use IV 0 for the I/O CQ");
    }
    if first_io_cq_vector(2) != 1 || first_io_cq_vector(64) != 1 {
        return TestResult::Fail("multi-entry table keeps IV = qid");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme", smoke_nvme_single_msix_entry_uses_iv0);

/// A bring-up that fails after CC.EN=1 (here: Identify Controller) must
/// leave the controller stopped before its queues are freed — Linux
/// `nvme_dev_disable` → `nvme_disable_ctrl`, `pci_free_irq_vectors`,
/// `pci_disable_device`: CC.EN=0, CSTS.RDY=0, MSI-X off, bus mastering off.
/// Before the fix the error path returned with CC.EN=1 and the live
/// controller's ASQ/ACQ/Identify pages already back in the allocator.
fn smoke_nvme_failed_bring_up_disables_controller() -> TestResult {
    use super::{Controller, NvmeError, CC_EN, CSTS_RDY, FAIL_IDENTIFY_FOR_TEST, REG_CC, REG_CSTS};
    use core::sync::atomic::Ordering;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{bootstrap_registry_authority, claim_device_cap, devices, map_bar, BusKind};
    // SAFETY: ECAM is identity-mapped; bus::init is idempotent.
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let Some(dev) = devices().iter().copied().find(|d| {
        matches!(d.kind, BusKind::Pcie { .. }) && d.id.vendor == 0x1B36 && d.id.device == 0x0010
    }) else {
        return TestResult::Skip("no QEMU NVMe controller in this flavour");
    };
    let authority = bootstrap_registry_authority();
    let Ok((_handle, dev_cap)) = claim_device_cap(&authority, dev.addr) else {
        return TestResult::Fail("claim_device_cap failed for NVMe");
    };
    let mut ctrl = Controller::from_device(dev);
    FAIL_IDENTIFY_FOR_TEST.store(true, Ordering::Release);
    let r = ctrl.bring_up(&dev_cap);
    FAIL_IDENTIFY_FOR_TEST.store(false, Ordering::Release);
    if !matches!(r, Err(NvmeError::IdentifyFailed { .. })) {
        return TestResult::Fail("injected Identify failure did not fail bring_up");
    }
    // SAFETY: BAR0 of the claimed QEMU NVMe; aligned register reads.
    let Ok(bar) = (unsafe { map_bar(&dev, 0) }) else {
        return TestResult::Fail("map BAR0");
    };
    // SAFETY: as above.
    let (cc, csts) = unsafe { (bar.read32(REG_CC), bar.read32(REG_CSTS)) };
    let cmd = narf_bus::pci::read_command(&dev_cap, &dev).unwrap_or(0xffff);
    let msix_on = narf_bus::msix::enable_msix(&dev_cap, &dev)
        .map(|t| t.is_enabled())
        .unwrap_or(false);
    let ok = cc & CC_EN == 0
        && csts & CSTS_RDY == 0
        && cmd & narf_bus::pci::cmd::BUS_MASTER == 0
        && !msix_on
        && !ctrl.is_ready();
    // Leave the device as the other smokes expect: brought up.
    let mut again = Controller::from_device(dev);
    if again.bring_up(&dev_cap).is_err() {
        return TestResult::Fail("controller did not come back after the failed bring-up");
    }
    if !ok {
        return TestResult::Fail("failed bring-up left the controller live (EN/RDY/BME/MSI-X)");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme",
    smoke_nvme_failed_bring_up_disables_controller
);
