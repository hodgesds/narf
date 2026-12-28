// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// NARF requester DMA and GEM/VM contracts: io/src/iommu.rs and
// drivers/gpu/src/{amdgpu_gem,amdgpu_vm}.rs, revision 6ea169acad35,
// https://github.com/hodgesds/narf.
// Linux reference: drivers/gpu/drm/amd/amdgpu/{amdgpu_ttm,amdgpu_vm_pt}.c
// at b90c984d615e; see LICENSES.md#linux-kernel-credits.

//! Exercise the production GPU mapping paths with non-identity DMA.
use super::*;
use crate::amdgpu_gem::{try_placement, GemObject, GemState};
use crate::amdgpu_vm::{self as vm, Mapping, VmState};
use narf_io::iommu::{self, Bdf, IommuDomain, IommuPerms, PageTableFormat};
use narf_io::iommu_model::ModelIommu;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_memory::PAGE_SIZE;

const CARD: u32 = 0xfa17_0301;
const VA: u64 = 0x1_0000_0000;
const FLAGS: u32 = uapi::AMDGPU_VM_PAGE_READABLE
    | uapi::AMDGPU_VM_PAGE_WRITEABLE
    | uapi::AMDGPU_VM_PAGE_EXECUTABLE;
static MODEL: ModelIommu = ModelIommu::new(PageTableFormat::AmdV1);

struct Fixture {
    vm: VmState,
    gem: GemState,
    object: narf_lib::tcb_arena::TcbArc<GemObject>,
    handle: u32,
    domain: Arc<IommuDomain>,
}

fn translated(f: impl FnOnce(&Fixture) -> Result<(), &'static str>) -> TestResult {
    // Prepare CPU shadow tables before entering translated mode. They are
    // not published to hardware; the unrelated seed keeps their leaf alive
    // while each production mapping path edits the adjacent test range.
    let gem = GemState::for_card(CARD);
    let Some(gate) = try_placement(CARD) else {
        return TestResult::Fail("placement gate unavailable");
    };
    let Ok((handle, object)) = gem.create_kernel_system(3 * PAGE_SIZE, &gate) else {
        return TestResult::Fail("GEM allocation failed");
    };
    drop(gate);
    let space = VmState::for_card(CARD);
    let seed = Mapping {
        va: VA + 31 * PAGE_SIZE,
        size: PAGE_SIZE,
        gem_handle: 0,
        offset: 0,
        vm_flags: FLAGS,
    };
    if space
        .materialise(&seed, &|_| Some((0x2000_0000, PAGE_SIZE)), true, 0)
        .is_err()
    {
        return TestResult::Fail("page-table preparation failed");
    }
    let fixture = Fixture {
        vm: space,
        gem,
        object,
        handle,
        domain: Arc::new(IommuDomain::new(0x7a01)),
    };
    if MODEL.install().is_err() {
        iommu::__reset_for_test();
        return TestResult::Fail("model IOMMU installation failed");
    }
    let bdf = Bdf::new(0x73, 0, 0);
    let result = (|| {
        fixture
            .domain
            .attach(bdf)
            .map_err(|_| "requester attach failed")?;
        fixture
            .object
            .__map_dma_for_test(&fixture.domain)
            .map_err(|_| "requester map failed")?;
        {
            let placement = fixture.object.placement();
            for index in 0..3 {
                let offset = index * PAGE_SIZE;
                let cpu = placement.locate(offset).ok_or("missing CPU backing")?.0;
                let dma = placement.gpu_at(offset).ok_or("missing device address")?;
                if dma == cpu
                    || fixture.domain.translate(dma) != Some((cpu, IommuPerms::READ_WRITE))
                    || placement.gpu_run(offset) != Some((dma, PAGE_SIZE))
                {
                    return Err("fixture needs distinct CPU addresses and nonadjacent IOVAs");
                }
                if placement.gpu_run(offset + 17) != Some((dma + 17, PAGE_SIZE - 17)) {
                    return Err("device run crossed a page gap or lost its byte offset");
                }
            }
        }
        f(&fixture)
    })();
    // Mappings, exact backing leases and the model domain stay alive together
    // until all GPU mappings disappear. Strict invalidation runs before reset.
    let domain = fixture.domain.clone();
    drop(fixture);
    let detached = domain.detach(bdf);
    drop(domain);
    iommu::__reset_for_test();
    MODEL.clear();
    match result {
        Ok(()) if detached.is_ok() => TestResult::Pass,
        Ok(()) => TestResult::Fail("requester detach failed"),
        Err(error) => TestResult::Fail(error),
    }
}

fn check(f: &Fixture, address: u64, offset: u64, pages: u64) -> Result<(), &'static str> {
    let placement = f.object.placement();
    for index in 0..pages {
        let offset = offset + index * PAGE_SIZE;
        let cpu = placement.locate(offset).ok_or("missing CPU page")?.0;
        let dma = placement.gpu_at(offset).ok_or("missing mapped page")?;
        let pte =
            f.vm.leaf_entry(address + index * PAGE_SIZE)
                .ok_or("missing GPU PTE")?;
        if pte & 0x0000_ffff_ffff_f000 != dma
            || pte & (vm::PTE_VALID | vm::PTE_SYSTEM | vm::PTE_SNOOPED)
                != vm::PTE_VALID | vm::PTE_SYSTEM | vm::PTE_SNOOPED
            || f.domain.translate(pte & 0x0000_ffff_ffff_f000)
                != Some((cpu, IommuPerms::READ_WRITE))
        {
            return Err("GPU PTE bypassed its requester mapping");
        }
    }
    Ok(())
}

fn gem_va_uses_requester_iovas_at_buffer_offsets() -> TestResult {
    translated(|f| {
        let mut bytes = [0u8; 40];
        bytes[0..4].copy_from_slice(&f.handle.to_le_bytes());
        bytes[8..12].copy_from_slice(&uapi::AMDGPU_VA_OP_MAP.to_le_bytes());
        bytes[12..16].copy_from_slice(&FLAGS.to_le_bytes());
        bytes[16..24].copy_from_slice(&VA.to_le_bytes());
        bytes[24..32].copy_from_slice(&PAGE_SIZE.to_le_bytes());
        bytes[32..40].copy_from_slice(&(2 * PAGE_SIZE).to_le_bytes());
        vm::dispatch(
            0xc028_6448,
            bytes.as_mut_ptr() as usize,
            &f.vm,
            &f.gem,
            None,
        )
        .map_err(|_| "GEM_VA ioctl failed")?;
        check(f, VA, PAGE_SIZE, 2)
    })
}
kernel_test_in!(
    "drivers/gpu/amdgpu/dma",
    gem_va_uses_requester_iovas_at_buffer_offsets
);

fn kernel_gem_mapping_uses_requester_iovas() -> TestResult {
    translated(|f| {
        let gate = try_placement(CARD).ok_or("placement gate unavailable")?;
        f.vm.map_kernel_object(&gate, f.handle, f.object.clone(), VA, FLAGS)
            .map_err(|_| "kernel-object mapping failed")?;
        check(f, VA, 0, 3)
    })
}
kernel_test_in!(
    "drivers/gpu/amdgpu/dma",
    kernel_gem_mapping_uses_requester_iovas
);

fn moved_gem_mapping_rewrites_requester_iovas() -> TestResult {
    translated(|f| {
        let mapping = Mapping {
            va: VA,
            size: 3 * PAGE_SIZE,
            gem_handle: f.handle,
            offset: 0,
            vm_flags: FLAGS,
        };
        f.vm.materialise(
            &mapping,
            &|offset| Some((0x3000_0000 + offset, mapping.size - offset)),
            true,
            0,
        )
        .map_err(|_| "old mapping failed")?;
        f.vm.prepare_move(&mapping)
            .map_err(|_| "move preparation failed")?;
        f.vm.rewrite(&mapping, &f.object.placement(), 0);
        check(f, VA, 0, 3)
    })
}
kernel_test_in!(
    "drivers/gpu/amdgpu/dma",
    moved_gem_mapping_rewrites_requester_iovas
);
