// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use narf_capabilities::{Cap, Write};
use narf_kernel_test::{kernel_test_in, TestResult};

/// QEMU pci-testdev's optional RAM-backed 64-bit BAR2 exercises the same
/// KVM memory-slot registration that aborts for an enabled VFIO BAR probe.
/// Run with -device pci-testdev,membar=256M,membar-backed=on.
fn live_decoded_ram_bar_survives_sizing() -> TestResult {
    let Some(device) = crate::devices()
        .into_iter()
        .find(|d| d.id.vendor == 0x1b36 && d.id.device == 0x0005)
    else {
        return TestResult::Skip("QEMU pci-testdev RAM-backed BAR fixture absent");
    };
    // This fixture has no driver, queues, DMA or IRQ handlers. The smoke
    // exclusively owns its configuration and enables decoding deliberately.
    let cap = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let Ok(before) = crate::pci::read_command(&cap, &device) else {
        return TestResult::Fail("fixture Command read failed");
    };
    let (Ok(low), Ok(high)) = (
        crate::pci::read_config32(&cap, &device, 0x18),
        crate::pci::read_config32(&cap, &device, 0x1c),
    ) else {
        return TestResult::Fail("fixture BAR2 read failed");
    };
    let flags =
        crate::pci::cmd::IO_SPACE | crate::pci::cmd::MEM_SPACE | crate::pci::cmd::BUS_MASTER;
    if crate::pci::set_command(&cap, &device, flags).is_err() {
        return TestResult::Fail("fixture Command enable failed");
    }
    // SAFETY: this unbound, non-DMA test fixture is owned exclusively here.
    let result = unsafe { read_bar(&device, 2) };
    let command_after = crate::pci::read_command(&cap, &device);
    let low_after = crate::pci::read_config32(&cap, &device, 0x18);
    let high_after = crate::pci::read_config32(&cap, &device, 0x1c);
    let restored = crate::pci::clear_command(&cap, &device, u16::MAX).is_ok()
        && crate::pci::set_command(&cap, &device, before).is_ok();
    if !restored
        || command_after != Ok(before | flags)
        || low_after != Ok(low)
        || high_after != Ok(high)
    {
        return TestResult::Fail("live BAR or Command value was not restored");
    }
    match result {
        Ok(bar)
            if matches!(bar.kind, BarKind::Mmio64 { prefetchable: true })
                && bar.size == 0x1000_0000
                && bar.phys.raw() == (u64::from(high) << 32 | u64::from(low & !15)) =>
        {
            TestResult::Pass
        }
        _ => TestResult::Fail("live 256 MiB BAR2 decode mismatch"),
    }
}
kernel_test_in!("bus/bar/vfio", live_decoded_ram_bar_survives_sizing);

/// #4016: MmioRegion bounds. Checked accessors refuse out-of-region
/// offsets without touching memory; subregions enforce the narrower
/// bound. The region is backed by an owned RAM frame so in-bounds
/// accesses are safe.
fn mmio_region_bounds_enforced() -> TestResult {
    let Ok(frame) = narf_memory::alloc_pages_on(0, 0) else {
        return TestResult::Skip("frame allocator drained");
    };
    let phys = frame.start_address();
    // SAFETY: the frame is exclusively owned; RAM claim + write-back map.
    let window = unsafe { narf_memory::ioremap_cap::claim_ram_window(phys.raw(), 0x1000) };
    let Ok(window) = window else {
        narf_memory::free_pages(frame, 0);
        return TestResult::Fail("RAM window claim refused");
    };
    // SAFETY: exclusive frame, write-back.
    let mapping = unsafe {
        narf_memory::ioremap::ioremap_window(&window, narf_memory::ioremap::MmioAttrs::WriteBack)
    };
    let Ok(mapping) = mapping else {
        narf_memory::free_pages(frame, 0);
        return TestResult::Fail("RAM window mapping failed");
    };
    let region = MmioRegion {
        phys,
        virt: mapping.va(),
        len: 0x100,
        kind: BarKind::Mmio64 {
            prefetchable: false,
        },
    };
    // SAFETY: in-bounds accesses hit the owned frame via the direct map.
    let in_bounds = unsafe {
        region.write32(0xFC, 0xCAFE_F00D);
        region.read32(0xFC)
    };
    if in_bounds != 0xCAFE_F00D || !region.contains(0xFC, 4) || region.contains(0xFD, 4) {
        // SAFETY: no access through the mapping is outstanding.
        unsafe { narf_memory::ioremap::iounmap(mapping) };
        narf_memory::free_pages(frame, 0);
        return TestResult::Fail("in-bounds MmioRegion access failed");
    }
    // SAFETY: out-of-bounds checked accesses must not touch memory.
    let refused = unsafe {
        region.try_read32(0x100).is_none()
            && !region.try_write32(0x100, 1)
            && region.try_read32(0xFC) == Some(0xCAFE_F00D)
    };
    let sub = region.subregion(0x80, 0x80);
    let sub_ok = matches!(&sub, Some(s) if s.len == 0x80 && s.phys.raw() == phys.raw() + 0x80)
        && region.subregion(0x80, 0x81).is_none()
        && region.subregion(0, 0).is_none();
    // SAFETY: no access through the mapping is outstanding.
    unsafe { narf_memory::ioremap::iounmap(mapping) };
    narf_memory::free_pages(frame, 0);
    if !refused || !sub_ok {
        return TestResult::Fail("MmioRegion bounds not enforced");
    }
    TestResult::Pass
}
kernel_test_in!("bus/bar", mmio_region_bounds_enforced);

/// The platform form refuses what `map_bar` refuses: a device window over
/// System RAM, an empty one, and one that wraps.
fn claim_mmio_refuses_ram_and_empty_windows() -> TestResult {
    let Ok(frame) = narf_memory::alloc_pages_on(0, 0) else {
        return TestResult::Skip("frame allocator drained");
    };
    let phys = frame.start_address().raw();
    // SAFETY: the test owns the frame; every claim here is to be refused.
    let (over_ram, empty, wrapping) = unsafe {
        (
            crate::claim_mmio(phys, 0x1000, "ram"),
            crate::claim_mmio(phys, 0, "empty"),
            crate::claim_mmio(u64::MAX - 0xFFF, 0x2000, "wrapping"),
        )
    };
    narf_memory::free_pages(frame, 0);
    if over_ram.is_ok() {
        return TestResult::Fail("a register window over System RAM was mapped");
    }
    if empty.is_ok() || wrapping.is_ok() {
        return TestResult::Fail("an empty or wrapping window was mapped");
    }
    TestResult::Pass
}
kernel_test_in!("bus/bar", claim_mmio_refuses_ram_and_empty_windows);

/// A physical range that no device of a test machine decodes. The tests that
/// map it never touch it.
const NOBODYS: u64 = 0xF_FFF0_0000;

/// `devm_ioremap_resource`: the second driver gets nothing and learns who is
/// there. A probe that failed gives the window back, and one that bound its
/// device keeps it. A shared mapping neither asks nor keeps anybody out.
fn a_register_window_has_one_driver() -> TestResult {
    let claim = |offset: u64, len: u64, holder: &str| {
        // SAFETY: nothing decodes the range, and it is never accessed.
        unsafe { crate::claim_mmio(NOBODYS + offset, len, holder) }
    };
    let Ok(first) = claim(0, 0x200, "first") else {
        return TestResult::Fail("a free register window was refused");
    };
    let region = first.region();
    if region.phys.raw() != NOBODYS || region.len != 0x200 || region.virt == NOBODYS {
        return TestResult::Fail("the claim maps something else");
    }
    // Ports 0x200 bytes apart share a page, and nothing else.
    let Ok(neighbour) = claim(0x200, 0x200, "neighbour") else {
        return TestResult::Fail("the next window in the page was refused");
    };
    for (offset, len) in [(0, 0x200), (0x1FC, 4), (0x100, 0x1000)] {
        match claim(offset, len, "second") {
            Err(BarError::Busy(holder)) if holder.as_str() == "first" => {}
            Err(_) => return TestResult::Fail("a conflict does not name the holder"),
            Ok(_) => return TestResult::Fail("two drivers got one register window"),
        }
    }
    // SAFETY: as above.
    if unsafe { crate::map_mmio_shared(NOBODYS, 0x200) }.is_err() {
        return TestResult::Fail("a shared mapping was refused");
    }
    // The first probe fails after its claim.
    drop(first);
    let Ok(second) = claim(0, 0x200, "second") else {
        return TestResult::Fail("a failed probe kept its register window");
    };
    drop(neighbour);
    drop(second);
    // SAFETY: as above.
    let firmware = unsafe { crate::claim_firmware(NOBODYS, 0x200, "firmware") };
    if firmware.is_err() || claim(0, 4, "after").is_ok() {
        return TestResult::Fail("a window in firmware memory was not reserved");
    }
    TestResult::Pass
}
kernel_test_in!("bus/bar", a_register_window_has_one_driver);
