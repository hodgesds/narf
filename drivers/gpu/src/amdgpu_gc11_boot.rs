//! Shared GC11 constants and PSP-loaded RLC initialization, grounded in
//! gfx_v11_0_constants_init/rlc_resume. Selection remains version-gated by
//! the device owner; KFD VMIDs are not admitted by this graphics-only path.
use crate::amdgpu_gfx::Gfx11Sequence;
use crate::amdgpu_mes_hw::{grbm_select, GRBM_GFX_CNTL};
pub(crate) fn constants(gc0: u32, gc1: u32) -> Gfx11Sequence {
    let mut seq = Gfx11Sequence::default();
    for vmid in 0..8 {
        seq.write(gc1, GRBM_GFX_CNTL, grbm_select(0, 0, 0, vmid));
        seq.write(gc1, 0x9e4, 0xc00c); // SH_MEM_CONFIG: 64-bit, unaligned, prefetch 3
        if vmid != 0 {
            seq.write(gc1, 0x9e3, 0x20001000);
        }
    }
    seq.write(gc1, GRBM_GFX_CNTL, 0);
    for vmid in 1..16 {
        for reg in [
            0x20a0 + 2 * vmid,
            0x20a1 + 2 * vmid,
            0x20c0 + vmid,
            0x20d0 + vmid,
        ] {
            seq.write(gc0, reg, 0);
        }
    }
    seq.write(gc0, 0x1e4e, 7); // CP_MAX_CONTEXT: eight contexts
    seq.write(gc0, 0x1deb, 1); // CP_DEVICE_ID
    seq
}
pub(crate) fn csib(gc1: u32, gpu_address: u64, dwords: u32) -> Option<Gfx11Sequence> {
    if gpu_address & 3 != 0 || gpu_address >= 1 << 48 || dwords == 0 || dwords > 1024 {
        return None;
    }
    let mut seq = Gfx11Sequence::default();
    seq.write(gc1, 0x988, (gpu_address >> 32) as u32);
    seq.write(gc1, 0x987, gpu_address as u32);
    seq.write(gc1, 0x989, dwords);
    Some(seq)
}
#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn shader_apertures_and_gds_are_initialized() -> TestResult {
        let seq = constants(0x4980, 0x28000);
        if seq.writes_to(0x28000, 0x9e4) != [0xc00c; 8]
            || seq.writes_to(0x28000, 0x9e3) != [0x20001000; 7]
            || seq.writes_to(0x28000, GRBM_GFX_CNTL).last() != Some(&0)
            || !seq.writes_to(0x4980, 0x20a0).is_empty()
        {
            return TestResult::Fail("shader apertures, selection restore or kernel GDS access");
        }
        for vmid in 1..16 {
            for reg in [
                0x20a0 + 2 * vmid,
                0x20a1 + 2 * vmid,
                0x20c0 + vmid,
                0x20d0 + vmid,
            ] {
                if seq.writes_to(0x4980, reg) != [0] {
                    return TestResult::Fail("user VMID retained GDS access");
                }
            }
        }
        let seq = csib(0x28000, 0x80_01234000, 960).unwrap();
        if seq.writes_to(0x28000, 0x988) != [0x80]
            || seq.writes_to(0x28000, 0x987) != [0x1234000]
            || seq.writes_to(0x28000, 0x989) != [960]
            || csib(0, 3, 960).is_some()
        {
            return TestResult::Fail("CSIB address or size encoding");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/phoenix-boot",
        shader_apertures_and_gds_are_initialized
    );
}
