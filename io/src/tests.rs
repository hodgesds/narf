// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-crate smoke tests for `narf-io`.

use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_io_dma_alloc_free() -> TestResult {
    // alloc_coherent returns a page-aligned nonzero phys address with
    // the requested (rounded) length; drop returns the storage.
    use crate::{alloc_coherent, free_coherent};
    use narf_lib::id::DomainId;
    use narf_memory::PAGE_SIZE;

    let buf = match alloc_coherent(256, DomainId::DRIVER_0) {
        Ok(b) => b,
        Err(_) => return TestResult::Skip("frame allocator unavailable in this flavour"),
    };
    if buf.dma_addr().raw() == 0 {
        return TestResult::Fail("DMA buffer phys addr is zero");
    }
    if buf.dma_addr().raw() & (PAGE_SIZE - 1) != 0 {
        return TestResult::Fail("DMA buffer phys addr not page-aligned");
    }
    if buf.len() != PAGE_SIZE as usize {
        return TestResult::Fail("DMA buffer length not rounded to a page");
    }
    if buf.domain() != DomainId::DRIVER_0 {
        return TestResult::Fail("DMA buffer domain mismatch");
    }
    free_coherent(buf);
    TestResult::Pass
}
kernel_test_in!("io", smoke_io_dma_alloc_free);

fn smoke_io_dma_alloc_coherent_masked() -> TestResult {
    // Linux `dma_set_coherent_mask(DMA_BIT_MASK(32))` + `dma_alloc_coherent`:
    // every byte of the buffer must be addressable under the mask.
    use crate::{alloc_coherent_masked, free_coherent, IoError};
    use narf_lib::id::DomainId;

    const DMA32: u64 = 0xffff_ffff;
    for len in [1usize, 4096, 4097, 64 * 1024, 512 * 1024] {
        let buf = match alloc_coherent_masked(len, DomainId::DRIVER_0, DMA32) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("DMA32 coherent allocation failed"),
        };
        let first = buf.dma_addr().raw();
        let last = first + buf.len() as u64 - 1;
        let zeroed = buf.as_slice().iter().all(|&b| b == 0);
        free_coherent(buf);
        if last > DMA32 {
            return TestResult::Fail("masked coherent buffer extends above the mask");
        }
        if !zeroed {
            return TestResult::Fail("masked coherent buffer not zero-filled");
        }
    }
    // Negative: no RAM lies at or below 1 MiB - 1 in the buddy, so the
    // allocation must fail rather than fall back to an unmasked frame.
    match alloc_coherent_masked(4096, DomainId::DRIVER_0, 0x000f_ffff) {
        Err(IoError::NoMemory) => {}
        Ok(b) => {
            free_coherent(b);
            return TestResult::Fail("masked allocation ignored an unsatisfiable mask");
        }
        Err(_) => return TestResult::Fail("unsatisfiable mask returned the wrong error"),
    }
    // u64::MAX is the unmasked path.
    match alloc_coherent_masked(4096, DomainId::DRIVER_0, u64::MAX) {
        Ok(b) => free_coherent(b),
        Err(_) => return TestResult::Fail("u64::MAX mask allocation failed"),
    }
    TestResult::Pass
}
kernel_test_in!("io", smoke_io_dma_alloc_coherent_masked);

fn smoke_io_dma_alloc_coherent_masked_unzeroed() -> TestResult {
    // The unzeroed variant keeps the mask contract; contents are
    // unspecified, so the fixture only checks the overwrite contract
    // its callers rely on (write in full, read back) plus the mask.
    use crate::{alloc_coherent_masked_unzeroed, free_coherent, IoError};
    use narf_lib::id::DomainId;

    const DMA32: u64 = 0xffff_ffff;
    let mut buf = match alloc_coherent_masked_unzeroed(2048, DomainId::DRIVER_0, DMA32) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("DMA32 unzeroed allocation failed"),
    };
    if buf.dma_addr().raw() + buf.len() as u64 - 1 > DMA32 {
        free_coherent(buf);
        return TestResult::Fail("unzeroed buffer extends above the mask");
    }
    for (i, b) in buf.as_mut_slice().iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let ok = buf
        .as_slice()
        .iter()
        .enumerate()
        .all(|(i, &b)| b == (i % 251) as u8);
    free_coherent(buf);
    if !ok {
        return TestResult::Fail("unzeroed buffer overwrite did not read back");
    }
    // Negative: an unsatisfiable mask still fails, never falls back.
    match alloc_coherent_masked_unzeroed(4096, DomainId::DRIVER_0, 0x000f_ffff) {
        Err(IoError::NoMemory) => {}
        Ok(b) => {
            free_coherent(b);
            return TestResult::Fail("unzeroed allocation ignored an unsatisfiable mask");
        }
        Err(_) => return TestResult::Fail("unsatisfiable mask returned the wrong error"),
    }
    TestResult::Pass
}
kernel_test_in!("io", smoke_io_dma_alloc_coherent_masked_unzeroed);

fn smoke_io_dma_cap_bootstrap() -> TestResult {
    // Exercises Wave-2 cap table + Wave-3a DmaBuffer: bootstrap a
    // Cap<DmaBuffer, Write>, confirm it's live, revoke, confirm dead.
    use crate::DmaBuffer;
    use narf_capabilities::{Cap, CapError, CapType, Write};

    if DmaBuffer::KIND as u32 != narf_capabilities::CapKind::DmaBuffer as u32 {
        return TestResult::Fail("DmaBuffer::KIND not DmaBuffer");
    }

    let cap: Cap<DmaBuffer, Write> =
        Cap::<DmaBuffer, Write>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
    if !cap.is_live() {
        return TestResult::Fail("fresh DmaBuffer cap not live");
    }
    if cap.check_live().is_err() {
        return TestResult::Fail("check_live on fresh DmaBuffer cap failed");
    }
    let clone = cap;
    cap.revoke();
    match clone.check_live() {
        Err(CapError::Revoked) => {}
        Ok(_) => return TestResult::Fail("DmaBuffer cap still live after revoke"),
        Err(_) => return TestResult::Fail("DmaBuffer cap reported wrong error"),
    }
    TestResult::Pass
}
kernel_test_in!("io", smoke_io_dma_cap_bootstrap);

fn smoke_io_iommu_stub_map_unmap() -> TestResult {
    // Wave-3a IOMMU stub: construct a context, map a DmaBuffer, unmap.
    use crate::{alloc_coherent, IoError, IommuContext};
    use narf_lib::id::DomainId;

    let dom = DomainId::DRIVER_1;
    let buf = match alloc_coherent(4096, dom) {
        Ok(b) => b,
        Err(_) => return TestResult::Skip("frame allocator unavailable in this flavour"),
    };

    let ctx = IommuContext::new(dom);
    if ctx.domain() != dom {
        return TestResult::Fail("IommuContext domain mismatch");
    }
    if ctx.mapping_count() != 0 {
        return TestResult::Fail("fresh context not empty");
    }

    if ctx.map(&buf, 0x1000_0000).is_err() {
        return TestResult::Fail("stub map returned error");
    }
    if ctx.mapping_count() != 1 {
        return TestResult::Fail("mapping count not bumped");
    }

    let other = match alloc_coherent(4096, DomainId::DRIVER_2) {
        Ok(b) => b,
        Err(_) => return TestResult::Skip("frame allocator exhausted mid-test"),
    };
    match ctx.map(&other, 0x2000_0000) {
        Err(IoError::DomainMismatch) => {}
        _ => return TestResult::Fail("cross-domain map should have rejected"),
    }

    if ctx.unmap(0x1000_0000, 4096).is_err() {
        return TestResult::Fail("stub unmap returned error");
    }
    if ctx.mapping_count() != 0 {
        return TestResult::Fail("mapping count not decremented");
    }

    match ctx.unmap(0x1000_0000, 4096) {
        Err(IoError::NotMapped) => {}
        _ => return TestResult::Fail("unmap of empty context should fail"),
    }

    TestResult::Pass
}
kernel_test_in!("io", smoke_io_iommu_stub_map_unmap);

// ── IOMMU detection + identity-map ───────────────────────────────

fn smoke_iommu_initial_state_is_disabled_or_identity() -> TestResult {
    // Whatever the boot policy landed in must be self-consistent:
    // PerDomain implies a backend, Blocked implies the entry
    // gates refuse, identity implies the passthrough opt-in.
    use crate::iommu;
    match iommu::mode() {
        iommu::IommuMode::Disabled | iommu::IommuMode::Identity => TestResult::Pass,
        iommu::IommuMode::PerDomain => {
            if iommu::backend().is_some() {
                TestResult::Pass
            } else {
                TestResult::Fail("PerDomain mode active without backend")
            }
        }
        iommu::IommuMode::Blocked => {
            if iommu::dma_blocked() && iommu::bus_mastering_refused() {
                TestResult::Pass
            } else {
                TestResult::Fail("Blocked mode without entry gates")
            }
        }
    }
}
kernel_test_in!(
    "io/iommu",
    smoke_iommu_initial_state_is_disabled_or_identity
);

fn smoke_iommu_blocked_refuses_dma_entry() -> TestResult {
    // Fail-closed entry: in Blocked, mapping, unscoped coherent
    // allocation, domain attach/map and bus mastering all refuse;
    // teardown unmap still works. The single backend bring-up
    // claim lifts the gates once, and only once.
    use crate::iommu;
    use narf_lib::id::DomainId;
    iommu::__force_blocked_for_test();
    let domain = iommu::IommuDomain::new(7);
    let refused = iommu::dma_blocked()
        && iommu::bus_mastering_refused()
        && !iommu::mode().identity_dma_allowed()
        && iommu::map_phys(0x1000).is_err()
        && iommu::iommu_map(
            iommu::Bdf::new(0, 1, 0),
            0,
            0x1000,
            4096,
            iommu::IommuPerms::READ_WRITE,
        )
        .is_err()
        && domain.attach(iommu::Bdf::new(0, 1, 0)).is_err()
        && domain
            .map(0, 0x1000, 4096, iommu::IommuPerms::READ_WRITE)
            .is_err()
        && crate::alloc_coherent(256, DomainId::DRIVER_0).is_err()
        && crate::dma_alloc_coherent(&crate::DmaDevice::coherent(), 256, DomainId::DRIVER_0)
            .is_err()
        && iommu::device_dma_blocked(iommu::Bdf::new(0, 1, 0))
        && iommu::unmap_iova(0x1000).is_ok()
        && iommu::iommu_unmap(iommu::Bdf::new(0, 1, 0), 0x1000, 4096).is_ok();
    if !refused {
        iommu::__reset_for_test();
        return TestResult::Fail("Blocked mode let DMA entry through");
    }
    // Backend bring-up claim: exempts only the claimant requester
    // while held, single-use; every other requester stays refused.
    let claimant = iommu::Bdf::new(0, 5, 0);
    let other = iommu::Bdf::new(0, 6, 0);
    if !iommu::claim_backend_bringup(claimant)
        || iommu::dma_blocked_for(claimant)
        || !iommu::dma_blocked_for(other)
        || !iommu::dma_blocked()
        || iommu::bus_mastering_refused_for(Some(claimant))
        || !iommu::bus_mastering_refused_for(Some(other))
        || !iommu::bus_mastering_refused()
        || iommu::claim_backend_bringup(other)
    {
        iommu::__reset_for_test();
        return TestResult::Fail("backend bring-up claim did not scope to the claimant");
    }
    iommu::release_backend_bringup();
    if !iommu::dma_blocked() || iommu::claim_backend_bringup(claimant) {
        iommu::__reset_for_test();
        return TestResult::Fail("backend bring-up claim was reusable after release");
    }
    iommu::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("io/iommu", smoke_iommu_blocked_refuses_dma_entry);

fn smoke_iommu_force_identity_makes_map_passthrough() -> TestResult {
    // Force identity mode in the test fixture (so this passes
    // even on a boot path that didn't bring up real IVRS/DMAR
    // tables) and verify map_phys is a pure pass-through.
    use crate::iommu;

    let prev_mode = iommu::mode();
    iommu::__force_identity_for_test();
    let pass_through = iommu::map_phys(0xCAFE_F000)
        .map(|x| x == 0xCAFE_F000)
        .unwrap_or(false);
    let unmap_through = iommu::unmap_iova(0xCAFE_F000)
        .map(|x| x == 0xCAFE_F000)
        .unwrap_or(false);
    if !pass_through {
        iommu::__reset_for_test();
        return TestResult::Fail("identity map_phys must be a pass-through");
    }
    if !unmap_through {
        iommu::__reset_for_test();
        return TestResult::Fail("identity unmap_iova must be a pass-through");
    }
    iommu::__reset_for_test();
    // Restore prior mode hint by re-running a no-op. (We can't
    // perfectly restore without re-running init, but follow-on
    // tests reset themselves explicitly.)
    let _ = prev_mode;
    TestResult::Pass
}
kernel_test_in!("io/iommu", smoke_iommu_force_identity_makes_map_passthrough);

fn smoke_iommu_double_init_rejected() -> TestResult {
    // The second call to init must report AlreadyInitialised
    // without flipping mode back through Disabled.
    use crate::iommu;
    iommu::__reset_for_test();
    iommu::__force_identity_for_test();
    match iommu::init() {
        Err(iommu::IommuInitError::AlreadyInitialised) => {
            iommu::__reset_for_test();
            TestResult::Pass
        }
        _ => {
            iommu::__reset_for_test();
            TestResult::Fail("double init must return AlreadyInitialised")
        }
    }
}
kernel_test_in!("io/iommu", smoke_iommu_double_init_rejected);

fn smoke_iommu_context_map_returns_identity_iova() -> TestResult {
    // Allocate a coherent buffer, force-identity the IOMMU, map
    // it through an IommuContext — the returned IOVA must equal
    // the buffer's host-physical address (identity mode).
    use crate::iommu;
    use crate::{alloc_coherent, free_coherent, IommuContext};
    use narf_lib::id::DomainId;

    let dom = DomainId::DRIVER_0;
    let buf = match alloc_coherent(256, dom) {
        Ok(b) => b,
        Err(_) => return TestResult::Skip("frame allocator unavailable"),
    };
    let phys = buf.dma_addr().raw();

    iommu::__force_identity_for_test();
    let ctx = IommuContext::new(dom);
    let iova = match ctx.map(&buf, 0) {
        Ok(v) => v,
        Err(_) => {
            iommu::__reset_for_test();
            free_coherent(buf);
            return TestResult::Fail("map under identity mode returned Err");
        }
    };
    if iova != phys {
        iommu::__reset_for_test();
        free_coherent(buf);
        return TestResult::Fail("identity-mode IOVA must equal the buffer phys");
    }
    if ctx.unmap(iova, buf.len()).is_err() {
        iommu::__reset_for_test();
        free_coherent(buf);
        return TestResult::Fail("identity-mode unmap returned Err");
    }
    if ctx.mapping_count() != 0 {
        iommu::__reset_for_test();
        free_coherent(buf);
        return TestResult::Fail("mapping count not reset after unmap");
    }

    iommu::__reset_for_test();
    free_coherent(buf);
    TestResult::Pass
}
kernel_test_in!("io/iommu", smoke_iommu_context_map_returns_identity_iova);

fn smoke_iommu_init_no_tables_returns_no_tables_parsed() -> TestResult {
    // With both IVRS and DMAR un-parsed, init must report
    // NoTablesParsed (so callers know to parse first).
    // We can only verify this when the real boot path didn't
    // already populate the parser caches; otherwise the
    // condition is unreachable in tests.
    use crate::iommu;
    iommu::__reset_for_test();
    if narf_acpi::is_ivrs_known() || narf_acpi::is_dmar_known() {
        return TestResult::Skip("ACPI tables already parsed in this boot");
    }
    // Default policy: no backend is fail-closed, not an error
    // the caller can shrug off into identity DMA. Only the
    // `iommu=pt` opt-in keeps the NoTablesParsed error path.
    match iommu::init() {
        Ok(iommu::IommuMode::Blocked) if iommu::per_domain_requested_in(narf_boot::cmdline()) => {
            iommu::__reset_for_test();
            TestResult::Pass
        }
        Err(iommu::IommuInitError::NoTablesParsed)
            if !iommu::per_domain_requested_in(narf_boot::cmdline()) =>
        {
            TestResult::Pass
        }
        other => {
            iommu::__reset_for_test();
            let _ = other;
            TestResult::Fail(
                "init without tables must fail closed (or NoTablesParsed under iommu=pt)",
            )
        }
    }
}
kernel_test_in!(
    "io/iommu",
    smoke_iommu_init_no_tables_returns_no_tables_parsed
);

fn smoke_ioremap_direct_round_trip() -> TestResult {
    // Allocate a frame, scribble a sentinel through the identity
    // map, ioremap it as WriteBack-cached memory, read the
    // sentinel back through the new VA.
    //
    // Note: this exercises `narf_memory::ioremap`, not anything inside
    // `narf-io`. It lives here because the verification harness groups
    // it with the rest of the IO smokes; the underlying surface belongs
    // to memory/. If memory grows its own per-crate tests this should
    // migrate again.
    use core::sync::atomic::{compiler_fence, Ordering};
    use narf_memory::frame::alloc_frame;
    use narf_memory::ioremap::{self, MmioAttrs};

    let frame = match alloc_frame() {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("alloc_frame"),
    };
    let phys = frame.start_address().raw();
    const SENTINEL: u64 = 0xCAFE_BABE_DEAD_BEEF;
    // SAFETY: identity-mapped low-RAM frame; we own it.
    unsafe {
        core::ptr::write_volatile(
            narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u64>(),
            SENTINEL,
        );
    }
    compiler_fence(Ordering::SeqCst);

    // SAFETY: phys is a frame we just got from alloc_frame.
    let m = match unsafe { ioremap::ioremap(phys, 4096, MmioAttrs::WriteBack) } {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("ioremap returned err"),
    };
    if m.virt == 0 {
        // SAFETY: m came from ioremap, but virt is invalid.
        unsafe {
            ioremap::iounmap(m);
        }
        return TestResult::Fail("ioremap returned virt=0");
    }
    // SAFETY: ioremap's contract guarantees the VA is now mapped.
    let v = unsafe { core::ptr::read_volatile(m.virt as *const u64) };
    let ok = v == SENTINEL;
    // SAFETY: paired with ioremap.
    unsafe {
        ioremap::iounmap(m);
    }
    if !ok {
        return TestResult::Fail("ioremap'd VA didn't read back the sentinel");
    }
    TestResult::Pass
}
kernel_test_in!("io", smoke_ioremap_direct_round_trip);

fn smoke_io_register_with_cap_resolves() -> TestResult {
    // Round-trip: alloc a buffer, register it with the cap-table,
    // confirm the returned cap resolves back to the same physical
    // address, then unregister and confirm the cap is dead.
    use crate::{alloc_coherent, register_with_cap, resolve_cap, unregister};
    use narf_capabilities::CapError;
    use narf_lib::id::DomainId;

    let buf = match alloc_coherent(256, DomainId::DRIVER_0) {
        Ok(b) => b,
        Err(_) => return TestResult::Skip("frame allocator unavailable"),
    };
    let phys = buf.dma_addr().raw();
    let cap = register_with_cap(buf);

    if !cap.is_live() {
        return TestResult::Fail("cap not live after register_with_cap");
    }

    let resolved = match resolve_cap(&cap) {
        Some(b) => b,
        None => return TestResult::Fail("resolve_cap returned None"),
    };
    if resolved.dma_addr().raw() != phys {
        return TestResult::Fail("resolve_cap returned wrong buffer");
    }
    if resolved.slot_index() != Some(cap.slot().index) {
        return TestResult::Fail("buffer slot_index doesn't match cap slot");
    }

    // Drop the resolved Arc so unregister can free the buffer.
    drop(resolved);
    let cap_copy = cap;
    unregister(cap);
    match cap_copy.check_live() {
        Err(CapError::Revoked) => {}
        Ok(_) => return TestResult::Fail("cap still live after unregister"),
        Err(_) => return TestResult::Fail("cap reported wrong error"),
    }
    TestResult::Pass
}
kernel_test_in!("io", smoke_io_register_with_cap_resolves);

/// Registry growth and teardown churn: many buffers registered at
/// once (storage pre-reserved outside the registry lock), resolved,
/// then unregistered (entries dropped outside it). Every cap must
/// resolve to its own buffer throughout.
fn smoke_io_registry_churn_pre_reserved() -> TestResult {
    use crate::{alloc_coherent, register_with_cap, resolve_cap, unregister};
    use narf_lib::id::DomainId;
    let mut caps = alloc::vec::Vec::new();
    for _ in 0..64 {
        let buf = match alloc_coherent(256, DomainId::DRIVER_0) {
            Ok(b) => b,
            Err(_) => return TestResult::Skip("frame allocator unavailable"),
        };
        caps.push(register_with_cap(buf));
    }
    for cap in &caps {
        match resolve_cap(cap) {
            Some(b) if b.slot_index() == Some(cap.slot().index) => {}
            _ => return TestResult::Fail("registry churn lost a buffer"),
        }
    }
    for cap in caps {
        unregister(cap);
    }
    TestResult::Pass
}
kernel_test_in!("io", smoke_io_registry_churn_pre_reserved);

// ── deep io coverage ──────────────────────────────────────────────

fn smoke_io_error_variants_distinct() -> TestResult {
    use crate::IoError;
    let all = [
        IoError::NoMemory,
        IoError::DomainMismatch,
        IoError::OutOfIova,
        IoError::NotMapped,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("IoError variants collapsed");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("io", smoke_io_error_variants_distinct);

fn smoke_io_coherency_variants_distinct() -> TestResult {
    use crate::Coherency;
    if Coherency::Coherent == Coherency::Streaming {
        return TestResult::Fail("Coherency variants collapsed");
    }
    TestResult::Pass
}
kernel_test_in!("io", smoke_io_coherency_variants_distinct);

fn smoke_io_dma_buffer_accessors() -> TestResult {
    // alloc_coherent rounds requests up to a power-of-two page count and
    // backs them with that many physically-contiguous frames.
    use crate::{alloc_coherent, free_coherent, Coherency, IoError};
    use narf_lib::id::DomainId;
    let buf = match alloc_coherent(3000, DomainId::DRIVER_0) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("alloc_coherent failed"),
    };
    // 3000 rounds up to one page.
    if buf.len() != 4096 {
        return TestResult::Fail("sub-page len wasn't page-rounded");
    }
    // A multi-page request now SUCCEEDS with a contiguous buffer: 64 KiB
    // rounds to an order-4 block, so len == 65536.
    match alloc_coherent(64 * 1024, DomainId::DRIVER_0) {
        Ok(big) => {
            if big.len() != 64 * 1024 {
                return TestResult::Fail("64 KiB alloc len != 65536");
            }
            if big.dma_addr().raw() & (narf_memory::PAGE_SIZE - 1) != 0 {
                return TestResult::Fail("multi-page buffer not page-aligned");
            }
            free_coherent(big);
        }
        Err(_) => return TestResult::Fail("64 KiB contiguous alloc rejected"),
    }
    // Above MAX_DMA_ORDER (order 10 = 4 MiB) rejects with NoMemory: 8 MiB rounds
    // up to order 11, which the order check refuses regardless of free memory.
    match alloc_coherent(8 << 20, DomainId::DRIVER_0) {
        Err(IoError::NoMemory) => {}
        _ => return TestResult::Fail("8 MiB alloc (over MAX_DMA_ORDER) didn't reject"),
    }
    match alloc_coherent(0, DomainId::DRIVER_0) {
        Err(IoError::NoMemory) => {}
        _ => return TestResult::Fail("zero-len alloc didn't reject"),
    }
    if buf.is_empty() {
        return TestResult::Fail("is_empty true for sized buffer");
    }
    if buf.coherency() != Coherency::Coherent {
        return TestResult::Fail("coherency() didn't reflect construction");
    }
    if buf.domain() != DomainId::DRIVER_0 {
        return TestResult::Fail("domain() didn't reflect construction");
    }
    if buf.dma_addr().raw() == 0 {
        return TestResult::Fail("phys_addr is zero — frame allocator misfire?");
    }
    if buf.slot_index().is_some() {
        return TestResult::Fail("slot_index Some before register");
    }
    let _ = buf.as_ptr();
    let _ = buf.as_mut_ptr();
    TestResult::Pass
}
kernel_test_in!("io", smoke_io_dma_buffer_accessors);

fn smoke_io_dma_buffer_as_slice_round_trip() -> TestResult {
    use crate::alloc_coherent;
    use narf_lib::id::DomainId;
    let mut buf = match alloc_coherent(128, DomainId::DRIVER_0) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("alloc"),
    };
    {
        let s = buf.as_mut_slice();
        for (i, b) in s.iter_mut().enumerate().take(128) {
            *b = (i & 0xFF) as u8;
        }
    }
    {
        let s = buf.as_slice();
        for (i, b) in s.iter().enumerate().take(128) {
            if *b != (i & 0xFF) as u8 {
                return TestResult::Fail("as_slice readback mismatched write");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("io", smoke_io_dma_buffer_as_slice_round_trip);

fn smoke_io_unknown_resolve_returns_none() -> TestResult {
    use crate::resolve;
    if resolve(u32::MAX).is_some() {
        return TestResult::Fail("resolve(MAX) returned Some");
    }
    TestResult::Pass
}
kernel_test_in!("io", smoke_io_unknown_resolve_returns_none);

// ── deep io/iommu coverage ─────────────────────────────────────────

fn smoke_iommu_vendor_repr_pins_discriminants() -> TestResult {
    use crate::iommu::IommuVendor;
    if IommuVendor::None as u8 != 0 {
        return TestResult::Fail("None discriminant drifted from 0");
    }
    if IommuVendor::AmdVi as u8 != 1 {
        return TestResult::Fail("AmdVi drifted from 1");
    }
    if IommuVendor::IntelVtd as u8 != 2 {
        return TestResult::Fail("IntelVtd drifted from 2");
    }
    let all = [IommuVendor::None, IommuVendor::AmdVi, IommuVendor::IntelVtd];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("IommuVendor collapsed");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu", smoke_iommu_vendor_repr_pins_discriminants);

fn smoke_iommu_mode_variants_distinct() -> TestResult {
    use crate::iommu::IommuMode;
    let all = [
        IommuMode::Disabled,
        IommuMode::Identity,
        IommuMode::PerDomain,
        IommuMode::Blocked,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("IommuMode variants collapsed");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu", smoke_iommu_mode_variants_distinct);

fn smoke_iommu_init_error_variants_distinct() -> TestResult {
    use crate::iommu::IommuInitError;
    let all = [
        IommuInitError::AlreadyInitialised,
        IommuInitError::NoTablesParsed,
        IommuInitError::NoIommusFound,
        IommuInitError::DeadMmio,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("IommuInitError variants collapsed");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu", smoke_iommu_init_error_variants_distinct);

fn smoke_iommu_accessors_match_state_after_reset() -> TestResult {
    use crate::iommu::{__reset_for_test, is_active, mode, vendor, IommuMode, IommuVendor};
    __reset_for_test();
    // After a reset the IOMMU is reported as Disabled / None / not active.
    if mode() != IommuMode::Disabled {
        return TestResult::Fail("mode != Disabled after reset");
    }
    if vendor() != IommuVendor::None {
        return TestResult::Fail("vendor != None after reset");
    }
    if is_active() {
        return TestResult::Fail("is_active() should be false after reset");
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu", smoke_iommu_accessors_match_state_after_reset);

fn smoke_iommu_unit_count_zero_after_reset() -> TestResult {
    use crate::iommu::{__reset_for_test, unit_count};
    __reset_for_test();
    if unit_count() != 0 {
        return TestResult::Fail("unit_count != 0 after reset");
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu", smoke_iommu_unit_count_zero_after_reset);

fn smoke_iommu_force_identity_sets_active_and_identity_mode() -> TestResult {
    use crate::iommu::{__force_identity_for_test, __reset_for_test, is_active, mode, IommuMode};
    __reset_for_test();
    __force_identity_for_test();
    if mode() != IommuMode::Identity {
        return TestResult::Fail("force_identity didn't set mode = Identity");
    }
    if !is_active() {
        return TestResult::Fail("is_active() should be true after force_identity");
    }
    __reset_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "io/iommu",
    smoke_iommu_force_identity_sets_active_and_identity_mode
);

fn smoke_iommu_caps_default_zero_after_reset() -> TestResult {
    use crate::iommu::{__reset_for_test, caps};
    __reset_for_test();
    let c = caps();
    if c.vendor != 0 || c.raw_caps_lo != 0 || c.raw_caps_hi != 0 {
        return TestResult::Fail("caps() didn't zero after reset");
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu", smoke_iommu_caps_default_zero_after_reset);

// ── IommuDomain + iommu_map (per-device IOVA API) ────────────────

fn smoke_iommu_bdf_pack_unpack() -> TestResult {
    use crate::iommu::Bdf;
    let b = Bdf::new(0xAB, 0x1F, 0x07);
    if b.bus() != 0xAB {
        return TestResult::Fail("bus round-trip mismatch");
    }
    if b.devfn() != ((0x1F << 3) | 0x07) {
        return TestResult::Fail("devfn round-trip mismatch");
    }
    if b.raw() != ((0xAB << 8) | (0x1F << 3) | 0x07) {
        return TestResult::Fail("raw packing drift");
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu", smoke_iommu_bdf_pack_unpack);

fn smoke_iommu_perms_bit_layout() -> TestResult {
    use crate::iommu::IommuPerms;
    if IommuPerms::NONE.bits() != 0 {
        return TestResult::Fail("NONE != 0");
    }
    if IommuPerms::READ.bits() != 0b01 {
        return TestResult::Fail("READ bit drift");
    }
    if IommuPerms::WRITE.bits() != 0b10 {
        return TestResult::Fail("WRITE bit drift");
    }
    if (IommuPerms::READ | IommuPerms::WRITE) != IommuPerms::READ_WRITE {
        return TestResult::Fail("READ|WRITE != READ_WRITE");
    }
    if !IommuPerms::READ_WRITE.read() || !IommuPerms::READ_WRITE.write() {
        return TestResult::Fail("RW predicate mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu", smoke_iommu_perms_bit_layout);

fn smoke_iommu_domain_identity_map_unmap() -> TestResult {
    use crate::iommu::{Bdf, IommuDomain, IommuPerms, __force_identity_for_test, __reset_for_test};
    __reset_for_test();
    __force_identity_for_test();
    let dom = IommuDomain::new(0x10);
    if dom.domain_id() != 0x10 {
        __reset_for_test();
        return TestResult::Fail("domain id mismatch");
    }
    if dom.mapping_count() != 0 {
        __reset_for_test();
        return TestResult::Fail("fresh domain has mappings");
    }
    let bdf = Bdf::new(0, 1, 0);
    if dom.attach(bdf).is_err() {
        __reset_for_test();
        return TestResult::Fail("attach failed");
    }
    if dom.device_count() != 1 {
        __reset_for_test();
        return TestResult::Fail("device count != 1 after attach");
    }
    let phys: u64 = 0xCAFE_F000;
    let iova = match dom.map(0, phys, 4096, IommuPerms::READ_WRITE) {
        Ok(v) => v,
        Err(_) => {
            __reset_for_test();
            return TestResult::Fail("identity map failed");
        }
    };
    if iova != phys {
        __reset_for_test();
        return TestResult::Fail("identity map didn't return phys");
    }
    if dom.mapping_count() != 1 {
        __reset_for_test();
        return TestResult::Fail("mapping count not bumped");
    }
    if dom.unmap(iova, 4096).is_err() {
        __reset_for_test();
        return TestResult::Fail("unmap failed");
    }
    if dom.mapping_count() != 0 {
        __reset_for_test();
        return TestResult::Fail("mapping count not decremented");
    }
    if dom.detach(bdf).is_err() {
        __reset_for_test();
        return TestResult::Fail("detach failed");
    }
    __reset_for_test();
    TestResult::Pass
}
kernel_test_in!("io/iommu", smoke_iommu_domain_identity_map_unmap);

fn smoke_iommu_domain_rejects_zero_len_and_no_perms() -> TestResult {
    use crate::iommu::{IommuDomain, IommuPerms, __force_identity_for_test, __reset_for_test};
    __reset_for_test();
    __force_identity_for_test();
    let dom = IommuDomain::new(0);
    if dom.map(0, 0x1000, 0, IommuPerms::READ_WRITE).is_ok() {
        __reset_for_test();
        return TestResult::Fail("zero-len map should fail");
    }
    if dom.map(0, 0x1000, 4096, IommuPerms::NONE).is_ok() {
        __reset_for_test();
        return TestResult::Fail("no-perms map should fail");
    }
    __reset_for_test();
    TestResult::Pass
}
kernel_test_in!("io/iommu", smoke_iommu_domain_rejects_zero_len_and_no_perms);

fn smoke_iommu_map_free_function_identity() -> TestResult {
    use crate::iommu::{
        __force_identity_for_test, __reset_for_test, iommu_map, iommu_unmap, Bdf, IommuPerms,
    };
    __reset_for_test();
    __force_identity_for_test();
    let bdf = Bdf::new(0, 0x1F, 0x3);
    let phys = 0x1234_5000u64;
    let iova = match iommu_map(bdf, 0, phys, 4096, IommuPerms::READ_WRITE) {
        Ok(v) => v,
        Err(_) => {
            __reset_for_test();
            return TestResult::Fail("iommu_map identity failed");
        }
    };
    if iova != phys {
        __reset_for_test();
        return TestResult::Fail("iommu_map identity != phys");
    }
    if iommu_unmap(bdf, iova, 4096).is_err() {
        __reset_for_test();
        return TestResult::Fail("iommu_unmap failed");
    }
    __reset_for_test();
    TestResult::Pass
}
kernel_test_in!("io/iommu", smoke_iommu_map_free_function_identity);

fn smoke_iommu_mode_resolution_priority() -> TestResult {
    // Identity mode is the only mode `init` can establish; the
    // dispatch order is AmdVi > IntelVtd > None. This pins the
    // assertion that vendor priority survives init.
    use crate::iommu::{__force_identity_for_test, __reset_for_test, vendor, IommuVendor};
    __reset_for_test();
    __force_identity_for_test();
    if vendor() != IommuVendor::AmdVi {
        __reset_for_test();
        return TestResult::Fail("force-identity must select AmdVi");
    }
    __reset_for_test();
    if vendor() != IommuVendor::None {
        return TestResult::Fail("reset must clear vendor to None");
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu", smoke_iommu_mode_resolution_priority);

fn smoke_iommu_primary_mmio_base_zero_after_reset() -> TestResult {
    // primary_mmio_base must zero after reset and reflect the
    // IOMMU's MMIO when init succeeds. We can only assert the
    // zero half from tests; the live half is covered by the boot
    // path's diagnostic print.
    use crate::iommu::{__reset_for_test, primary_mmio_base};
    __reset_for_test();
    if primary_mmio_base() != 0 {
        return TestResult::Fail("primary_mmio_base() != 0 after reset");
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu", smoke_iommu_primary_mmio_base_zero_after_reset);

fn smoke_iommu_attach_detach_free_functions() -> TestResult {
    use crate::iommu::{
        __force_identity_for_test, __reset_for_test, attach, detach, Bdf, IommuDomain,
    };
    __reset_for_test();
    __force_identity_for_test();
    let dom = IommuDomain::new(0x33);
    let bdf = Bdf::new(0x12, 0x05, 0x2);
    if attach(&dom, bdf).is_err() {
        __reset_for_test();
        return TestResult::Fail("attach free-fn failed");
    }
    if dom.device_count() != 1 {
        __reset_for_test();
        return TestResult::Fail("device count != 1");
    }
    if detach(&dom, bdf).is_err() {
        __reset_for_test();
        return TestResult::Fail("detach free-fn failed");
    }
    if dom.device_count() != 0 {
        __reset_for_test();
        return TestResult::Fail("device count != 0 after detach");
    }
    // Double-detach must error.
    if detach(&dom, bdf).is_ok() {
        __reset_for_test();
        return TestResult::Fail("double-detach should error");
    }
    __reset_for_test();
    TestResult::Pass
}
kernel_test_in!("io/iommu", smoke_iommu_attach_detach_free_functions);

fn io_dma_sync_keeps_cpu_data_and_clamps_ranges() -> TestResult {
    use crate::{alloc_coherent, free_coherent};
    use narf_lib::id::DomainId;
    let Ok(buf) = alloc_coherent(8192, DomainId::DRIVER_0) else {
        return TestResult::Fail("alloc");
    };
    // SAFETY: the buffer is 8 KiB and exclusively ours.
    unsafe {
        for i in 0..8192 {
            buf.cpu_mut_ptr_at::<u8>(i).write_volatile(i as u8);
        }
    }
    buf.sync(0, 8192);
    buf.sync(100, 1); // unaligned single byte
    buf.sync(8000, 1 << 20); // clamped to the buffer
    buf.sync(9000, 10); // empty after clamping
                        // SAFETY: as above.
    let intact = (0..8192).all(|i| unsafe { buf.cpu_ptr_at::<u8>(i).read_volatile() } == i as u8);
    free_coherent(buf);
    if intact {
        TestResult::Pass
    } else {
        TestResult::Fail("data changed by cache maintenance")
    }
}
kernel_test_in!("io", io_dma_sync_keeps_cpu_data_and_clamps_ranges);

/// Registering and unregistering a payload per I/O keeps the object table
/// and the registry bounded by the live objects, not by the I/O count: an
/// unregistered index is released and reused under a greater generation,
/// and the cap of the unregistered payload fails `check_live` and resolves
/// to nothing — also once its index names the next payload.
fn smoke_io_registry_bounded_by_live_objects() -> TestResult {
    use crate::sg::PageList;
    use crate::{register_pages_with_cap, registry_len, resolve_pages_cap, unregister_pages};
    use narf_capabilities::object_table;
    use narf_lib::id::DomainId;
    use narf_memory::frame::{alloc_frame, free_frame};

    let frame = match alloc_frame() {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("alloc_frame"),
    };
    let page = frame.start_address();
    let list = |len: usize| PageList::new(alloc::vec![page], len, DomainId::DRIVER_0).unwrap();

    // Warm up: the first registration may take a fresh index.
    let first = register_pages_with_cap(list(512));
    unregister_pages(first);
    let objects = object_table::len();
    let slots = registry_len();

    // A stale cap never comes back.
    let stale = register_pages_with_cap(list(1024));
    let stale_index = stale.slot().index;
    unregister_pages(stale);
    if stale.check_live().is_ok() || resolve_pages_cap(&stale).is_some() {
        free_frame(frame);
        return TestResult::Fail("an unregistered page-list cap still resolves");
    }
    let next = register_pages_with_cap(list(2048));
    let reused = next.slot().index == stale_index;
    if stale.check_live().is_ok() || resolve_pages_cap(&stale).is_some() {
        free_frame(frame);
        return TestResult::Fail("a stale cap resolves to the payload that reused its index");
    }
    if reused && next.slot().generation <= stale.slot().generation {
        free_frame(frame);
        return TestResult::Fail("a reused index did not advance its generation");
    }
    if resolve_pages_cap(&next).is_none_or(|l| l.len() != 2048) {
        free_frame(frame);
        return TestResult::Fail("the live cap does not resolve to its own payload");
    }
    unregister_pages(next);

    // A million payloads, a handful of slots.
    for i in 0..1_000_000usize {
        let cap = register_pages_with_cap(list(4096));
        if i % 100_000 == 0 && resolve_pages_cap(&cap).is_none() {
            free_frame(frame);
            return TestResult::Fail("a fresh cap does not resolve");
        }
        unregister_pages(cap);
    }
    let grew_objects = object_table::len().saturating_sub(objects);
    let grew_slots = registry_len().saturating_sub(slots);
    free_frame(frame);
    // Other CPUs may register objects of their own meanwhile; a per-I/O
    // leak would show as a million.
    if grew_objects > 64 || grew_slots > 64 {
        return TestResult::Fail("a payload per I/O grew the object table or the registry");
    }
    TestResult::Pass
}
kernel_test_in!("io", smoke_io_registry_bounded_by_live_objects);

/// Per-domain mode: an unmapped page list yields no segment (never a
/// physical address), `DmaDevice::map_sg` maps it to IOVAs, and a
/// domain-less device is refused. Also the unzeroed scoped allocator.
fn smoke_io_sg_perdomain_fail_closed() -> TestResult {
    use crate::iommu::{self, Bdf, PageTableFormat};
    use crate::iommu_model::ModelIommu;
    use crate::sg::PageList;
    use crate::{dma_alloc_coherent_unzeroed, DmaDevice, IoError};
    use narf_lib::id::DomainId;
    use narf_memory::frame::{alloc_frame, free_frame};

    static MODEL: ModelIommu = ModelIommu::new(PageTableFormat::AmdV1);
    let frame = match alloc_frame() {
        Ok(f) => f,
        Err(_) => return TestResult::Skip("frame allocator unavailable"),
    };
    let page = frame.start_address();
    if MODEL.install().is_err() {
        free_frame(frame);
        return TestResult::Fail("enable_per_domain refused");
    }
    let check = (|| -> Result<(), &'static str> {
        let mut list =
            PageList::new(alloc::vec![page], 4096, DomainId::DRIVER_0).map_err(|_| "list")?;
        if list.dma_addr(0).is_some() || !list.segments().is_empty() || list.is_mapped() {
            return Err("unmapped list handed out a physical segment in PerDomain");
        }
        if DmaDevice::coherent().map_sg(&mut list) != Err(IoError::NotMapped) {
            return Err("domain-less device mapped an sg list in PerDomain");
        }
        let domain = iommu::default_domain(Bdf::new(0x7c, 0, 0)).map_err(|_| "domain")?;
        let dev = DmaDevice::coherent()
            .with_pci()
            .with_iommu_domain(domain.clone());
        dev.map_sg(&mut list).map_err(|_| "map_sg")?;
        let segs = list.segments();
        if !list.is_mapped()
            || segs.len() != 1
            || segs[0].dma == page.raw()
            || domain.translate(segs[0].dma).map(|(p, _)| p) != Some(page.raw())
        {
            return Err("mapped segment is not an IOVA for the frame");
        }
        drop(list);
        if domain.mapping_count() != 0 {
            return Err("list drop left the sg mapping live");
        }
        let buf = dma_alloc_coherent_unzeroed(&dev, 4096, DomainId::DRIVER_0)
            .map_err(|_| "unzeroed scoped alloc")?;
        if buf.dma_addr().raw() == buf.phys_addr().raw() {
            return Err("unzeroed scoped buffer carries a physical dma_addr");
        }
        drop(buf);
        Ok(())
    })();
    iommu::__reset_for_test();
    MODEL.clear();
    free_frame(frame);
    match check {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("io", smoke_io_sg_perdomain_fail_closed);
