// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Graphics-GT and RCS0 MMIO workarounds, separate from saved LRC state.
//!
//! MIT Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad: xe_wa.c gt_was /
//! engine_was, xe_tuning.c, xe_hw_engine.c and xe_gt_mcr.c. Media GT and
//! non-render engine admission require their own initialization tables.

use crate::{
    intel_gpu_aux::MmioWindow,
    intel_gpu_context::{ContextError, ContextSeed},
    intel_gpu_gt::GtPlatform,
    intel_gpu_hwconfig::HardwareConfig,
    intel_gpu_topology::GtTopology,
};
use alloc::vec::Vec;
use core::task::Poll;

const MISCCPCTL: u64 = 0x9424;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RegisterError {
    Identity,
    ComputeMode,
    Context(ContextError),
    Unavailable,
    Timeout,
    Verify(u64),
}

/// xe_wa.c Wa_16023105232, graphics GT arm. GuC must save the per-engine
/// RING_PSMI_CTL only on IPs where the host installs this workaround.
pub(crate) const fn disable_rc_sema_idle_msg(graphics: u16) -> bool {
    matches!(graphics, 2001..=3001)
}

/// Physical graphics engines covered by xe_wa_oob.rules Wa_16023105232.
/// All currently admitted IPs in this range also require Wa_14025941587.
pub(crate) const fn adjust_ring_idle_delay(graphics: u16) -> bool {
    matches!(graphics, 2001..=3005)
}

pub(crate) const RING_IDLEDLY: u32 = 0x23c;
const IDLE_DELAY: u32 = (1 << 21) - 1;
const INHIBIT_SWITCH_UNTIL_PREEMPTED: u32 = 1 << 31;

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use core::cell::{Cell, RefCell};
    use narf_kernel_test::{kernel_test_in, TestResult};

    struct Window {
        regs: RefCell<BTreeMap<u64, u32>>,
        writes: RefCell<Vec<(u64, u32)>>,
        reject: Cell<u64>,
        unavailable: Cell<u64>,
        selector: u64,
        dss: u32,
    }
    impl MmioWindow for Window {
        fn read32(&self, reg: u64) -> u32 {
            assert_ne!(reg, 0xe420, "DG2 CACHE_MODE_SS readback is forbidden");
            if reg == self.unavailable.get() {
                return u32::MAX;
            }
            if matches!(reg, 0xe7c8 | 0xe7cc | 0xe530) {
                assert_eq!(self.regs.borrow().get(&self.selector), Some(&self.dss));
            }
            *self.regs.borrow().get(&reg).unwrap_or(&0xa5a55a5a)
        }
        fn write32(&self, reg: u64, value: u32) {
            self.writes.borrow_mut().push((reg, value));
            if reg == self.reject.get() {
                return;
            }
            let mut regs = self.regs.borrow_mut();
            let old = *regs.get(&reg).unwrap_or(&0xa5a55a5a);
            let masked = matches!(
                reg,
                0x20ec
                    | 0x83b4
                    | 0xe48c
                    | 0xe18c
                    | 0xe4f4
                    | 0xe5f0
                    | 0xe420
                    | 0xe49c
                    | 0xe4f0
                    | 0x20d4
                    | 0xe194
                    | 0xe4c4
                    | 0xe5f4
                    | 0x2050
                    | 0x220d4
                    | 0x22050
                    | 0x3ee0d4
                    | 0x3ee050
                    | 0x1c0d4
                    | 0x1c050
                    | 0x1e0d4
                    | 0x1e050
                    | 0x260d4
                    | 0x26050
                    | 0x14800
                    | 0x14804
            );
            regs.insert(
                reg,
                if masked {
                    (old & !(value >> 16)) | (value & (value >> 16))
                } else {
                    value
                },
            );
        }
    }
    fn fixture(
        platform: GtPlatform,
        device: u16,
        release: u32,
        step: u32,
        flat: bool,
        live: u32,
    ) -> (Window, RegisterInit) {
        let modern = !platform.is_gen12() && !platform.is_dg2();
        let first = live.trailing_zeros();
        let dss = 0x80000000
            | if modern {
                (first / 8) << 8 | (first % 8)
            } else {
                (first / 8) << 27 | (first % 8) << 24
            };
        let window = Window {
            regs: RefCell::new(BTreeMap::from([
                (0xfd0, 1),
                (0xfd4, 0x80000101),
                (0xfdc, 0x81000000),
                (0x913c, live),
                (0x9144, 0),
                (0x9134, 1),
                (0x9114, 0x10),
                (0x9118, 4),
                (
                    0xd8c,
                    (if platform == GtPlatform::Battlemage {
                        20
                    } else {
                        12
                    }) << 22
                        | release << 14
                        | step,
                ),
                (0x8800, u32::from(flat)),
            ])),
            writes: RefCell::new(Vec::new()),
            reject: Cell::new(0),
            unavailable: Cell::new(0),
            selector: if modern { 0xfd4 } else { 0xfdc },
            dss,
        };
        let topology = GtTopology::read(&window, platform).unwrap();
        let bytes = [1u32, 1, 4, 70, 1, 32]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let config = HardwareConfig::parse(bytes).unwrap();
        let init = RegisterInit::new(&window, platform, device, &topology, &config, 10).unwrap();
        (window, init)
    }

    fn smoke_global_register_dg2_subplatform_vectors() -> TestResult {
        for (platform, device, g10, g11) in [
            (GtPlatform::Alchemist, 0x56a0, true, false),
            (GtPlatform::Alchemist, 0x56a5, false, true),
            (GtPlatform::Alchemist, 0x56a3, false, false),
            (GtPlatform::ArcticSoundM, 0x56c0, true, false),
            (GtPlatform::ArcticSoundM, 0x56c1, false, true),
            (GtPlatform::ArcticSoundM, 0x56c2, true, false),
        ] {
            let (w, init) = fixture(platform, device, 55, 0, false, 1 << 18);
            w.regs.borrow_mut().insert(0xe7cc, 0x12345678);
            assert_eq!(init.poll(&w, 11), Poll::Ready(Ok(None)));
            let r = w.regs.borrow();
            assert_eq!(r[&0xfdc], 0x81000000);
            assert_eq!((r[&0xfd0], r[&0xfd8]), (0x02000000, 0x02000000));
            assert_eq!(r[&0xe7cc], if g11 { 0x16b45658 } else { 0x16b45678 });
            assert_eq!(
                r[&0xe7c8],
                0xa5a55a5a | if g11 { 0x40008000 } else { 0x40000000 }
            );
            assert_eq!(r[&0xe5f0], (0xa5a55a5a & !0x3808) | 8);
            assert_eq!(r[&0xe18c], 0xa5a55a5a | 0x201);
            assert_eq!(r[&0xe90c], 0xa5a55a5a & !0x60000000);
            assert_eq!(w.writes.borrow().contains(&(0xe420, 0x00080008)), g11);
            assert_eq!(r.contains_key(&0x9434), g10);
            assert_eq!(r.contains_key(&0x9524), g10);
            for reg in [0xcf2c, 0xcf30, 0xcf34, 0xcf38] {
                assert_eq!(r[&reg], 0xa5a55a5a | 8);
            }
            assert!(w.writes.borrow().contains(&(0xfdc, 0x90000000))); // MSLICE2
            assert!(w.writes.borrow().contains(&(0xfdc, 0xa0000000))); // L3 group4
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gt_registers",
        smoke_global_register_dg2_subplatform_vectors
    );

    fn smoke_firmware_locked_misccpctl() -> TestResult {
        use crate::intel_gpu::Generation;
        use crate::intel_gpu_gt::Gen12Platform;

        let adlp = GtPlatform::Gen12(Gen12Platform::AlderLakeP);
        for (platform, device) in [(adlp, 0x46b3), (GtPlatform::Alchemist, 0x56a0)] {
            let (w, init) = fixture(platform, device, 0, 0, false, 1);
            w.regs.borrow_mut().insert(0x9424, 0xabcd_0002);
            w.reject.set(0x9424);
            assert!(matches!(init.poll(&w, 11), Poll::Ready(Ok(_))));
            assert!(w.writes.borrow().contains(&(0x9424, 0xabcd_0000)));
            assert_eq!(w.read32(0x9424), 0xabcd_0002);
        }

        // The RMW still needs a readable value to preserve unrelated bits.
        let (w, init) = fixture(adlp, 0x46b3, 0, 0, false, 1);
        w.unavailable.set(0x9424);
        assert_eq!(
            init.poll(&w, 11),
            Poll::Ready(Err(RegisterError::Unavailable))
        );
        assert!(!w.writes.borrow().iter().any(|&(reg, _)| reg == 0x9424));

        // Meteor Lake A0 uses the same register with a verified workaround.
        let mtl = GtPlatform::Integrated(Generation::MeteorLake);
        let (w, init) = fixture(mtl, 0x7d55, 70, 0, false, 1);
        w.regs.borrow_mut().insert(0x9424, 2);
        w.reject.set(0x9424);
        assert_eq!(
            init.poll(&w, 11),
            Poll::Ready(Err(RegisterError::Verify(0x9424)))
        );
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gt_registers",
        smoke_firmware_locked_misccpctl
    );

    fn smoke_global_register_dg1_platform_workarounds_are_exact() -> TestResult {
        let platform = GtPlatform::Gen12(crate::intel_gpu_gt::Gen12Platform::Dg1);
        let (w, init) = fixture(platform, 0x4905, 10, 0, false, 1 << 5);
        w.regs.borrow_mut().extend([(0x9528, 0), (0x94e4, 0)]);
        assert_eq!(init.poll(&w, 11), Poll::Ready(Ok(None)));
        let regs = w.regs.borrow();
        assert_eq!(regs[&0x9528], 1 << 9);
        assert_eq!(regs[&0x94e4], 1 << 19);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gt_registers",
        smoke_global_register_dg1_platform_workarounds_are_exact
    );

    fn smoke_global_register_dg2_vram_requires_stable_owned_layout() -> TestResult {
        struct Capture<'a> {
            window: &'a Window,
            unstable: bool,
            reads: Cell<u32>,
        }
        impl MmioWindow for Capture<'_> {
            fn read32(&self, reg: u64) -> u32 {
                let value = self.window.read32(reg);
                if reg == 0x4910 {
                    let reads = self.reads.get();
                    self.reads.set(reads + 1);
                    if self.unstable && reads != 0 {
                        return value ^ 0x100;
                    }
                }
                value
            }
            fn write32(&self, reg: u64, value: u32) {
                self.window.write32(reg, value);
            }
        }
        // xe_vram.c: tile0 8 GiB, 64 MiB stolen tail, preceding 32 MiB CCS.
        let gsm = (8u64 << 30) - (64 << 20);
        let ccs = gsm - (32 << 20);
        for failure in 0..3 {
            let (window, init) = fixture(GtPlatform::Alchemist, 0x56a0, 55, 0, false, 1 << 18);
            window.regs.borrow_mut().extend([
                (0x1083a0, 8 << 8),
                (0x4910, ((ccs / 65536) << 8) as u32),
                (0x108104, (gsm >> 32) as u32),
                (0x108100, gsm as u32),
            ]);
            if failure == 1 {
                window.unavailable.set(0x4910);
            }
            let capture = Capture {
                window: &window,
                unstable: failure == 2,
                reads: Cell::new(0),
            };
            let Poll::Ready(Ok(registers)) = init.poll(&capture, 11) else {
                panic!("optional VRAM refusal must preserve qualified system execution");
            };
            assert_eq!(capture.reads.get(), 2);
            if failure == 0 {
                let registers = registers.expect("stable qualified tile0 capture");
                assert!(matches!(
                    registers,
                    crate::intel_gpu_vram::VramRegisters::Dg2(_)
                ));
                assert_eq!(
                    crate::intel_gpu_vram::VramLayout::from_registers(registers)
                        .unwrap()
                        .usable,
                    ccs
                );
            } else {
                assert_eq!(registers, None);
            }
            // The explicit selector has no bearing on GAM implicit capture,
            // and its prior value remains restored after all workarounds.
            assert_eq!(window.regs.borrow()[&0xfdc], 0x81000000);
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gt_registers",
        smoke_global_register_dg2_vram_requires_stable_owned_layout
    );

    fn smoke_global_register_xelpg_stepping_vectors() -> TestResult {
        for (release, step, clock, atomic) in [
            (70, 0, true, true),
            (71, 3, true, true),
            (71, 4, false, true),
            (74, 0, false, false),
        ] {
            let (w, init) = fixture(
                GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake),
                0x7d55,
                release,
                step,
                false,
                1 << 18,
            );
            assert!(matches!(init.poll(&w, 11), Poll::Ready(Ok(_))));
            let r = w.regs.borrow();
            assert_eq!(r.contains_key(&0x9424), clock);
            assert_eq!(r.contains_key(&0xe5f0), atomic);
            assert_eq!(r[&0xe49c], 0xa5a55a5a | 0x200);
            assert_eq!(r[&0xe4f4], 0xa5a55a5a | 2);
            assert_eq!(r[&0xcf30], 0xa5a55a5a | 8);
            assert_eq!(r[&0x8718], 0xa5a55a5a | 0x800000);
            assert_eq!((r[&0xfd4], r[&0xfd0]), (0x80000101, 1));
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gt_registers",
        smoke_global_register_xelpg_stepping_vectors
    );

    fn smoke_global_register_xe2_fuse_and_ip_vectors() -> TestResult {
        for (release, flat, live, gap) in [
            (1, true, 1, false),
            (2, false, 1 | (1 << 16), true),
            (1, false, 1 << 8, true),
        ] {
            let (w, init) = fixture(GtPlatform::Battlemage, 0xe20b, release, 0, flat, live);
            assert!(init
                .engines()
                .contains(crate::intel_gpu_engine::Engine::Bcs8));
            let Poll::Ready(Ok(Some(vram))) = init.poll(&w, 11) else {
                return TestResult::Fail("BMG did not capture local-memory registers");
            };
            let crate::intel_gpu_vram::VramRegisters::Xe2(vram) = vram else {
                panic!("Xe2 register profile")
            };
            assert_eq!(vram.ccs_lower & 1 != 0, flat);
            let r = w.regs.borrow();
            assert_eq!(r.contains_key(&0xb0c8), release == 1);
            if release == 1 {
                assert_eq!(r[&0xb0c8], 0x11111a5a);
            }
            assert_eq!(r.contains_key(&0x8828), flat);
            assert_eq!(r.contains_key(&0xb104), flat);
            assert_eq!(r.contains_key(&0xe5f4), gap);
            assert_eq!(
                r[&0xe7c8],
                0xa5a55a5a | if release == 1 { 0x04002000 } else { 0x2000 }
            );
            assert_eq!(r[&0xe7cc], 0xa5a55a5a | 0x9000);
            assert_eq!(r[&0xe48c], 0xa5a55a5a | 0x200);
            assert_eq!(r[&0x20d4], 0xa5a55a5a | 0xc080);
            assert_eq!(r[&0x3ee0d4], 0xa5a55a5a | 0xc080);
            assert_eq!(r[&0x3ee050], 0xa5a55a5a | 0x1000);
            assert_eq!(r[&0xe4c4], 0xa5a55a5a | 0x1040);
            assert_eq!(r[&0xb158], 0xa5a5587f);
            assert_eq!(r[&0x4148], 0xa5a55a50);
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gt_registers",
        smoke_global_register_xe2_fuse_and_ip_vectors
    );

    fn smoke_engine_idle_delay_clock_bounds_and_preservation() -> TestResult {
        // Literal vectors from xe_gt_clock.c and the 640ns MAXCNT unit.
        // Vary the CTC shift independently of the crystal selector.
        let reserved = 0x4420_0000;
        for (rpm, delay, maxcnt, expected) in [
            (0x06, 0, 100, 8),                           // 24 MHz
            (0x08, 0, 100, 13),                          // 19.2 MHz
            (0x12, 0, 100, 13),                          // 38.4 MHz
            (0x1e, 0, 100, 8),                           // 25 MHz
            (0x18, 0x8000_000e, 100, 14),                // inhibit alone
            (0x18, 14, 100, 14),                         // already valid
            (0x18, 20, 20, 19),                          // exactly at cap
            (0x10, 0, 8, 12),                            // minimum rounds past cap
            (0x10, 0, 7, 10),                            // cap wins over minimum
            (0x18, 0x8000_0010, 0, 0),                   // unprogrammed cap
            (0x10, 0x001f_ffff, 0x000f_ffff, 1_610_621), // full-width fields
        ] {
            let (w, init) = fixture(GtPlatform::Battlemage, 0xe20b, 2, 0, false, 1);
            w.regs.borrow_mut().extend([
                (0xd00, rpm),
                (0x223c, reserved | delay),
                (0x2054, 0x7ff0_0000 | maxcnt),
            ]);
            assert!(matches!(init.poll(&w, 11), Poll::Ready(Ok(_))));
            assert_eq!(w.read32(0x223c), reserved | expected);
            assert_eq!(w.read32(0x2054), 0x7ff0_0000 | maxcnt);
            assert_eq!(
                w.writes.borrow().iter().any(|&(reg, _)| reg == 0x223c),
                expected != delay
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gt_registers",
        smoke_engine_idle_delay_clock_bounds_and_preservation
    );

    fn smoke_engine_idle_delay_failure_and_previous_ip() -> TestResult {
        // An unavailable later copy engine must fail preflight before RCS0
        // is changed. A rejected write releases the selector and semaphore.
        for (unavailable, reject, rpm, error) in [
            (0xd00, 0, 0, RegisterError::Unavailable),
            (0, 0, 0x20, RegisterError::Unavailable),
            (0x3ee054, 0, 0, RegisterError::Unavailable),
            (0x3ee23c, 0, 0, RegisterError::Unavailable),
            (0, 0x223c, 0, RegisterError::Verify(0x223c)),
        ] {
            let (w, init) = fixture(GtPlatform::Battlemage, 0xe20b, 1, 0, false, 1);
            w.regs
                .borrow_mut()
                .extend([(0xd00, rpm), (0x223c, 0), (0x2054, 100)]);
            w.unavailable.set(unavailable);
            w.reject.set(reject);
            assert_eq!(init.poll(&w, 11), Poll::Ready(Err(error)));
            assert_eq!(w.read32(0x223c), 0);
            assert_eq!(
                w.writes.borrow().iter().any(|&(reg, _)| reg == 0x223c),
                reject == 0x223c
            );
            assert_eq!(w.read32(0xfd4), 0x8000_0101);
            assert_eq!(w.writes.borrow().last(), Some(&(0xfd0, 1)));
        }
        let platform = GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake);
        let (w, init) = fixture(platform, 0x7d55, 70, 0, false, 1);
        w.unavailable.set(0xd00);
        assert_eq!(init.poll(&w, 11), Poll::Ready(Ok(None)));
        assert!(!w.writes.borrow().iter().any(|&(reg, _)| reg == 0x223c));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gt_registers",
        smoke_engine_idle_delay_failure_and_previous_ip
    );

    fn smoke_global_multi_ccs_partition_requires_posted_write_proof() -> TestResult {
        for rejected in [0x14800, 0x14804] {
            let platform = GtPlatform::Battlemage;
            let (w, _) = fixture(platform, 0xe20b, 1, 0, false, 1);
            w.regs.borrow_mut().insert(0x9114, 0xf0010);
            w.regs.borrow_mut().insert(rejected, 0);
            let topology = GtTopology::read(&w, platform).unwrap();
            let bytes = [1u32, 1, 4, 70, 1, 32]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect();
            let config = HardwareConfig::parse(bytes).unwrap();
            let init = RegisterInit::with_ccs_mode(&w, platform, 0xe20b, &topology, &config, 10, 2)
                .unwrap();
            assert_eq!(init.compute_configuration(), (15, 2));
            w.reject.set(rejected);
            assert!(
                matches!(init.poll(&w, 11), Poll::Ready(Err(RegisterError::Verify(reg))) if reg == rejected)
            );
            assert_eq!(w.writes.borrow().last(), Some(&(0xfd0, 1)));
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_multi_ccs",
        smoke_global_multi_ccs_partition_requires_posted_write_proof
    );

    // xe_hw_engine.c compute fuses and __xe_gt_apply_ccs_mode(ccs_mode 1).
    fn smoke_global_register_ccs_inventory_and_mode() -> TestResult {
        use crate::intel_gpu_engine::Engine;
        // DG2 quadrants are 8 DSS: CCSn exists iff quadrant n has a DSS.
        for (live, ccs0, multi) in [
            (0x0101_0101, true, true),
            (0x0000_00ff, true, false),
            (0x0000_0100, false, false),
        ] {
            let (w, init) = fixture(GtPlatform::Alchemist, 0x56a0, 0, 0, false, live);
            assert!(!init.engines().contains(Engine::Bcs8));
            assert_eq!(init.engines().contains(Engine::Ccs0), ccs0);
            assert!(matches!(init.poll(&w, 11), Poll::Ready(Ok(None))));
            let writes = w.writes.borrow();
            assert_eq!(writes.contains(&(0x14800, 0x0002_0002)), multi);
            assert_eq!(writes.contains(&(0x14804, 0x0fff_0000)), multi);
            // CCS0 receives the OAG grants only when published.
            assert_eq!(writes.contains(&(0x1a4d0, 0x1000_dafc)), ccs0);
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gt_registers",
        smoke_global_register_ccs_inventory_and_mode
    );

    fn smoke_global_register_wait_and_failure_cleanup() -> TestResult {
        for failure in 0..4 {
            let (w, init) = fixture(GtPlatform::Battlemage, 0xe20b, 1, 0, false, 1);
            if failure == 0 {
                w.regs.borrow_mut().insert(0xfd0, 0);
                for now in 11..15 {
                    assert!(init.poll(&w, now).is_pending());
                }
                assert!(w.writes.borrow().is_empty());
                assert_eq!(
                    init.poll(&w, 50_000_010),
                    Poll::Ready(Err(RegisterError::Timeout))
                );
                assert!(w.writes.borrow().is_empty());
                continue;
            }
            if failure == 1 {
                w.unavailable.set(0xe7cc);
            }
            if failure == 2 {
                // The default sentinel already has DISABLE_TDL_PUSH bit9
                // set. Require an actual change before rejecting the write.
                w.regs.borrow_mut().insert(0xe48c, 0);
                w.reject.set(0xe48c);
            }
            if failure == 3 {
                w.reject.set(0xfd4);
            }
            let error = match failure {
                1 => RegisterError::Unavailable,
                2 => RegisterError::Verify(0xe48c),
                3 => RegisterError::Verify(0xfd4),
                _ => unreachable!(),
            };
            assert_eq!(init.poll(&w, 11), Poll::Ready(Err(error)));
            assert_eq!(w.regs.borrow()[&0xfd4], 0x80000101);
            assert_eq!(w.writes.borrow().last(), Some(&(0xfd0, 1)));
            if failure == 1 {
                assert!(!w.writes.borrow().iter().any(|p| p.0 == 0xb0c8));
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gt_registers",
        smoke_global_register_wait_and_failure_cleanup
    );
}

#[derive(Copy, Clone, Debug)]
enum Target {
    Direct,
    Dss,
    L3,
    Mslice,
    Instance0,
    Implicit,
}

#[derive(Copy, Clone, Debug)]
struct Entry {
    reg: u64,
    clear: u32,
    set: u32,
    masked: bool,
    verify: bool,
    target: Target,
}

/// The enclosing GT owns both forcewake wells and serializes host users.
/// A busy firmware steering semaphore yields without any register mutation.
pub(crate) struct RegisterInit {
    platform: GtPlatform,
    device: u16,
    seed: ContextSeed,
    discontiguous: bool,
    /// Physically present CCS instances (bit n = CCSn).
    compute: u8,
    compute_mode: u8,
    media: crate::intel_gpu_engine::EngineSet,
    media_fuse: Option<u32>,
    deadline: u64,
}

impl RegisterInit {
    #[cfg(feature = "kernel-test")]
    pub(crate) fn new(
        mmio: &impl MmioWindow,
        platform: GtPlatform,
        device: u16,
        topology: &GtTopology,
        config: &HardwareConfig,
        now: u64,
    ) -> Result<Self, RegisterError> {
        Self::with_ccs_mode(mmio, platform, device, topology, config, now, 1)
    }

    pub(crate) fn with_ccs_mode<'a>(
        mmio: &impl MmioWindow,
        platform: GtPlatform,
        device: u16,
        topology: &GtTopology,
        config: impl Into<Option<&'a HardwareConfig>>,
        now: u64,
        mode: u8,
    ) -> Result<Self, RegisterError> {
        if GtPlatform::from_pci(0x8086, device) != Some(platform) {
            return Err(RegisterError::Identity);
        }
        let seed =
            ContextSeed::read(mmio, platform, topology, config).map_err(RegisterError::Context)?;
        // xe_gt_has_discontiguous_dss_groups: include the gap before the
        // first live group, and use the union of render/compute DSS fuses.
        let mut last = None;
        let mut discontiguous = false;
        let live = topology.geometry_dss() | topology.compute_dss();
        for i in 0..if platform.is_xe3_lpg() { 96 } else { 32 } {
            if live & (1u128 << i) == 0 {
                continue;
            }
            let group = i / u32::from(seed.per_group);
            if last != Some(group) {
                discontiguous |= group > last.map_or(0, |v| v + 1);
                last = Some(group);
            }
        }
        let compute = crate::intel_gpu_engine::compute_instances(
            platform,
            topology.geometry_dss() | topology.compute_dss(),
            seed.fuse4,
        );
        if crate::intel_gpu_engine::compute_selection(compute, mode).is_none()
            || (!platform.multiple_ccs() && mode != 1)
        {
            return Err(RegisterError::ComputeMode);
        }
        let media_fuse = if platform.is_gen12() {
            let fuse = mmio.read32(0x9140);
            if fuse == u32::MAX || fuse != mmio.read32(0x9140) {
                return Err(RegisterError::Unavailable);
            }
            Some(fuse)
        } else {
            None
        };
        let media = media_fuse
            .map(crate::intel_gpu_engine::gen12_media)
            .unwrap_or_default();
        Ok(Self {
            platform,
            device,
            seed,
            discontiguous,
            compute,
            compute_mode: mode,
            media,
            media_fuse,
            deadline: now.checked_add(50_000_000).ok_or(RegisterError::Timeout)?,
        })
    }

    pub(crate) fn reset_policy(&self) -> Option<crate::intel_gpu_reset_policy::ResetPolicy> {
        crate::intel_gpu_reset_policy::ResetPolicy::new(
            self.platform,
            self.device,
            self.seed.graphics,
            self.seed.step,
            self.seed.dss,
            self.compute,
            self.engines(),
            self.discontiguous,
        )
    }

    pub(crate) fn engine_policy(
        &self,
    ) -> Result<crate::intel_gpu_nonpriv::EnginePolicy, RegisterError> {
        crate::intel_gpu_nonpriv::EnginePolicy::for_step(
            self.platform,
            self.engines(),
            self.seed.step,
        )
    }

    pub(crate) fn compute_configuration(&self) -> (u8, u8) {
        (self.compute, self.compute_mode)
    }

    pub(crate) fn mert_required(&self) -> bool {
        self.platform == GtPlatform::Battlemage && self.seed.graphics == 2001
    }

    /// RCS0/BCS0 always, BCS8 on BMG, then the selected physical CCSs. Linux
    /// XE2_GFX_FEATURES includes BCS8; read_copy_fuses does not filter BMG.
    pub(crate) fn engines(&self) -> crate::intel_gpu_engine::EngineSet {
        use crate::intel_gpu_engine::{Engine, EngineSet};
        let mut engines = EngineSet::of(&[Engine::Rcs0, Engine::Bcs0]);
        if self.platform.is_xe2() {
            engines = EngineSet::from_bits(engines.bits() | EngineSet::of(&[Engine::Bcs8]).bits());
        }
        let selected = crate::intel_gpu_engine::compute_selection(self.compute, self.compute_mode)
            .expect("validated partition");
        engines = EngineSet::from_bits(engines.bits() | selected.bits() | self.media.bits());
        engines
    }

    /// Ready(Ok(Some)) also returns qualified DG2/Xe2 local-memory layout
    /// registers under the workaround's current awake/steering ownership.
    pub(crate) fn poll(
        &self,
        mmio: &impl MmioWindow,
        now: u64,
    ) -> Poll<Result<Option<crate::intel_gpu_vram::VramRegisters>, RegisterError>> {
        if self
            .media_fuse
            .is_some_and(|fuse| mmio.read32(0x9140) != fuse)
        {
            return Poll::Ready(Err(RegisterError::Identity));
        }
        let modern = !self.platform.is_gen12() && !self.platform.is_dg2();
        if modern {
            let semaphore = mmio.read32(0xfd0);
            if semaphore == u32::MAX {
                return Poll::Ready(Err(RegisterError::Unavailable));
            }
            if semaphore & 1 == 0 {
                // mcr_lock's xe_mmio_wait32 reads once more after expiry: a
                // late poll that is granted the semaphore programs.
                return if now >= self.deadline {
                    Poll::Ready(Err(RegisterError::Timeout))
                } else {
                    Poll::Pending
                };
            }
        }
        let selector = if modern { 0xfd4 } else { 0xfdc };
        let saved = mmio.read32(selector);
        let result = if saved == u32::MAX {
            Err(RegisterError::Unavailable)
        } else {
            // No await or early return can escape the semaphore scope.
            let result = self.apply(mmio, selector);
            mmio.write32(selector, saved);
            result
        };
        if modern {
            mmio.write32(0xfd0, 1);
        }
        Poll::Ready(result)
    }

    fn steer(
        &self,
        mmio: &impl MmioWindow,
        selector: u64,
        target: Target,
    ) -> Result<(), RegisterError> {
        let modern = !self.platform.is_gen12() && !self.platform.is_dg2();
        let (group, instance) = match target {
            Target::Direct | Target::Implicit => return Ok(()),
            Target::Dss => ((self.seed.dss >> 23) & 127, (self.seed.dss >> 16) & 127),
            Target::L3 => ((self.seed.l3 >> 23) & 127, (self.seed.l3 >> 16) & 127),
            Target::Mslice => (u32::from(self.seed.mslice), 0),
            Target::Instance0 => (0, 0),
        };
        if group > 15 || instance > if modern { 15 } else { 7 } {
            return Err(RegisterError::Identity);
        }
        let value = 0x80000000
            | if modern {
                group << 8 | instance
            } else {
                group << 27 | instance << 24
            };
        mmio.write32(selector, value);
        if mmio.read32(selector) != value {
            return Err(RegisterError::Verify(selector));
        }
        Ok(())
    }

    fn apply(
        &self,
        mmio: &impl MmioWindow,
        selector: u64,
    ) -> Result<Option<crate::intel_gpu_vram::VramRegisters>, RegisterError> {
        if self.platform.is_dg2() {
            // DG2 SF/SQIDI implicit ranges use instance two. GAM ranges
            // retain their separate hardware-default instance-one selector.
            mmio.write32(0xfd0, 0x02000000);
            mmio.write32(0xfd8, 0x02000000);
            if mmio.read32(0xfd0) != 0x02000000 || mmio.read32(0xfd8) != 0x02000000 {
                return Err(RegisterError::Verify(0xfd0));
            }
        }
        let mut vram = None;
        if self.platform.is_dg2() {
            // 0x4910 is in DG2's GAM implicit-steering range (xe_gt_mcr.c),
            // independent of the explicit MCR selector. Read all layout
            // words twice; an absent layout merely withholds VRAM while the
            // already-qualified system-memory execution backend remains live.
            let read = || crate::intel_gpu_vram::Dg2VramRegisters {
                tile_range: mmio.read32(0x1083a0),
                ccs_base: mmio.read32(0x4910),
                gsm_base: u64::from(mmio.read32(0x108104)) << 32 | u64::from(mmio.read32(0x108100)),
            };
            let a = read();
            let b = read();
            if a == b && crate::intel_gpu_vram::VramLayout::dg2(a).is_ok() {
                vram = Some(crate::intel_gpu_vram::VramRegisters::Dg2(a));
            }
        } else if self.platform == GtPlatform::Gen12(crate::intel_gpu_gt::Gen12Platform::Dg1) {
            // xe_vram.c: DG1 reads only GSMBASE, as a stable 2x32 pair.
            let read = || crate::intel_gpu_vram::Dg1VramRegisters {
                gsm_base: u64::from(mmio.read32(0x108104)) << 32 | u64::from(mmio.read32(0x108100)),
            };
            let a = read();
            if a == read() && crate::intel_gpu_vram::VramLayout::dg1(a).is_ok() {
                vram = Some(crate::intel_gpu_vram::VramRegisters::Dg1(a));
            }
        }
        let flat = if self.platform.is_headless_integrated() {
            self.steer(mmio, selector, Target::Instance0)?;
            let a = mmio.read32(0x8800);
            let b = mmio.read32(0x8800);
            if a == u32::MAX || b == u32::MAX {
                return Err(RegisterError::Unavailable);
            }
            if a != b {
                return Err(RegisterError::Verify(0x8800));
            }
            a & 1 != 0
        } else if self.platform == GtPlatform::Battlemage {
            self.steer(mmio, selector, Target::Instance0)?;
            let a = mmio.read32(0x8800);
            let b = mmio.read32(0x8800);
            if a == u32::MAX || b == u32::MAX {
                return Err(RegisterError::Unavailable);
            }
            if a != b {
                return Err(RegisterError::Verify(0x8800));
            }
            // xe_vram.c: flat-CCS upper range (MCR), MIRROR_FUSE3, GSMBASE
            // as a stable 2x32 read, and SG_TILE_ADDR_RANGE(0).
            let upper = mmio.read32(0x8804);
            let gsm = || u64::from(mmio.read32(0x108104)) << 32 | u64::from(mmio.read32(0x108100));
            let gsm_base = gsm();
            if gsm_base != gsm() {
                return Err(RegisterError::Verify(0x108100));
            }
            vram = Some(crate::intel_gpu_vram::VramRegisters::Xe2(
                crate::intel_gpu_vram::Xe2VramRegisters {
                    tile_range: mmio.read32(0x1083a0),
                    ccs_lower: a,
                    ccs_upper: upper,
                    fuse3: mmio.read32(0x9118),
                    gsm_base,
                },
            ));
            a & 1 != 0
        } else {
            false
        };
        let mut entries = self.entries(flat);
        self.add_idle_delay_entries(mmio, &mut entries)?;
        // Preflight every readable register before publishing any WA. Masked
        // writes never use the read value; ordinary writes preserve its bits.
        let mut values = Vec::with_capacity(entries.len());
        for entry in &entries {
            self.steer(mmio, selector, entry.target)?;
            let old = if entry.verify || !entry.masked {
                mmio.read32(entry.reg)
            } else {
                0
            };
            if old == u32::MAX {
                return Err(RegisterError::Unavailable);
            }
            values.push(if entry.masked {
                entry.clear << 16 | entry.set
            } else {
                (old & !entry.clear) | entry.set
            });
        }
        for (entry, value) in entries.iter().zip(values) {
            self.steer(mmio, selector, entry.target)?;
            // Selectors always remain multicast for these host writes.
            mmio.write32(entry.reg, value);
            if entry.verify {
                let observed = mmio.read32(entry.reg);
                if observed == u32::MAX || observed & entry.clear != entry.set {
                    return Err(RegisterError::Verify(entry.reg));
                }
            }
        }
        self.engine_policy()?.install(mmio)?;
        Ok(vram)
    }

    /// xe_hw_engine.c::adjust_idledly (Linux 7.4-rc1). The graphics GT is
    /// awake, quiescent, and qualified as a physical function at this point.
    fn add_idle_delay_entries(
        &self,
        mmio: &impl MmioWindow,
        entries: &mut Vec<Entry>,
    ) -> Result<(), RegisterError> {
        if !adjust_ring_idle_delay(self.seed.graphics) {
            return Ok(());
        }
        let read = |reg| match mmio.read32(reg) {
            u32::MAX => Err(RegisterError::Unavailable),
            value => Ok(value),
        };
        // xe_gt_clock.c: eight timestamp-base periods per IDLEDLY tick.
        // The CTC shift used for command-stream timestamps does not apply.
        let tick_ps: u64 = 8 * match (read(crate::intel_gpu_oa::RPM_CONFIG0_REG)? >> 3) & 7 {
            0 => 83_333,
            1 | 2 => 52_083,
            3 => 80_000,
            _ => return Err(RegisterError::Unavailable),
        };
        let min_ticks = 5_000_000u64.div_ceil(tick_ps);
        for engine in self.engines().iter() {
            let base = engine.base();
            let reg = u64::from(base + RING_IDLEDLY);
            let old = read(reg)?;
            let max_wait_ns = u64::from(read(u64::from(base + 0x54))? & 0x000f_ffff) * 640;
            let mut ticks = u64::from(old & IDLE_DELAY).max(min_ticks);
            // Wa_16023105232 has priority over the 5us minimum, including
            // when rounding that minimum up would cross the limit. A zero
            // MAXCNT yields zero ticks. Keep a valid hardware delay intact.
            if ticks * tick_ps >= max_wait_ns * 1000 {
                ticks = max_wait_ns.saturating_sub(1) * 1000 / tick_ps;
            }
            let clear = INHIBIT_SWITCH_UNTIL_PREEMPTED | IDLE_DELAY;
            if old & clear != ticks as u32 {
                entries.push(Entry {
                    reg,
                    clear,
                    set: ticks as u32,
                    masked: false,
                    verify: true,
                    target: Target::Direct,
                });
            }
        }
        Ok(())
    }

    fn entries(&self, flat: bool) -> Vec<Entry> {
        use Target::*;
        let mut entries = Vec::new();
        let mut add = |reg, clear, set, masked, target| {
            entries.push(Entry {
                reg,
                clear,
                set,
                masked,
                // i915 Wa_14015795083: Gen12 and DG2 firmware can lock
                // MISCCPCTL. Still attempt the RMW, but a locked bit is valid.
                verify: reg != MISCCPCTL || !(self.platform.is_gen12() || self.platform.is_dg2()),
                target,
            })
        };
        // Multi-CCS parts: fixed-slice RCU mode and all slices on CCS0
        // (xe_hw_engine_match_fixed_cslice_mode, __xe_gt_apply_ccs_mode).
        if let Some(mode) = crate::intel_gpu_engine::ccs_mode(self.compute, self.compute_mode) {
            add(0x14800, 2, 2, true, Direct);
            add(0x14804, 0xfff, mode & 0xfff, true, Direct);
        }
        match self.platform {
            GtPlatform::Gen12(family) => {
                // WA14011060649, media1200: per-even-VIDEO GT state.
                // The retained reset owner holds every present media well.
                for engine in self
                    .media
                    .iter()
                    .filter(|engine| engine.is_decode() && engine.physical_instance() % 2 == 0)
                {
                    add(
                        u64::from(engine.base()) + 0x3f10,
                        1 << 22,
                        1 << 22,
                        false,
                        Direct,
                    );
                }
                add(0x9550, 0x200, 0x200, false, Dss); // 14011059788
                add(MISCCPCTL, 2, 0, false, Direct); // 14015795083
                add(0xb004, 0x80, 0, false, Direct); // L3 hashing tuning
                add(0x20a0, 0x80000, 0x80000, false, Direct);
                add(0xe4f4, 0x4100, 0x4100, true, Dss);
                add(0xe48c, 0x200, 0x200, true, Dss);
                add(0x20ec, 2, 2, true, Direct);
                add(0xe18c, 0x8001, 0x8001, true, Dss);
                add(0x20e0, 0x4000, 0x4000, true, Direct);
                if family == crate::intel_gpu_gt::Gen12Platform::Dg1 {
                    add(0x9528, 1 << 9, 1 << 9, false, Dss); // 1409420604
                    add(0x94e4, 1 << 19, 1 << 19, false, Direct); // 1408615072
                }
                if matches!(
                    family,
                    crate::intel_gpu_gt::Gen12Platform::TigerLake
                        | crate::intel_gpu_gt::Gen12Platform::AlderLakeP
                ) {
                    add(0x2050, 0x1080, 0x1080, true, Direct);
                }
            }
            // Gen11: no workaround entries modeled yet. The table is
            // per-platform; Gen11's set lands with the GT lanes.
            // Adding nothing is safer than reusing Gen12 entries.
            GtPlatform::Gen11(_) => {}
            // Gen9: no workaround entries modeled yet either. The
            // table is per-platform; Gen9's set lands with the GT
            // lanes. Adding nothing is safer than reusing Gen12
            // entries.
            GtPlatform::Gen9(_) => {}
            GtPlatform::ArcticSoundM | GtPlatform::Alchemist => {
                add(MISCCPCTL, 2, 0, false, Direct); // 14015795083
                if crate::intel_gpu_gt::is_dg2_g10(self.device) {
                    add(0x9434, 0x20000, 0x20000, false, Direct); // 22010523718 G10
                    add(0x9524, 0x10000000, 0x10000000, false, Dss); // 14011006942 G10
                }
                add(0xe90c, 0x60000000, 0, false, Mslice); // 14014830051
                for reg in [0xcf2c, 0xcf30, 0xcf34, 0xcf38] {
                    add(reg, 8, 8, false, Implicit); // 18018781329
                }
                add(0xcf54, 0x1004, 0x1004, false, Implicit); // 1509235366
                add(0xb188, 8, 8, false, L3); // blend-fill tuning
                add(0x8724, 0x40000000, 0x40000000, false, Implicit); // 32B access tuning
                add(0x20ec, 2, 2, true, Direct); // 18019627453
                let g11 = crate::intel_gpu_gt::is_dg2_g11(self.device);
                add(
                    0xe7cc,
                    if g11 { 0x048000f0 } else { 0x04800010 },
                    if g11 { 0x04800050 } else { 0x04800010 },
                    false,
                    Dss,
                );
                add(
                    0xe7c8,
                    if g11 { 0x40008000 } else { 0x40000000 },
                    if g11 { 0x40008000 } else { 0x40000000 },
                    false,
                    Dss,
                );
                add(0x83b4, 0x10, 0x10, true, Direct); // 18017747507
                add(0xe48c, 0x800, 0x800, true, Dss); // 14015227452
                add(0xe18c, 0x201, 0x201, true, Dss); // EBB WA + indirect state tuning
                add(0xe4f4, 0x8000, 0x8000, true, Dss); // 22012856258
                add(0xe5f0, 0x3808, 8, true, Dss); // flush events + typed atomic WA
                if g11 {
                    entries.push(Entry {
                        reg: 0xe420,
                        clear: 8,
                        set: 8,
                        masked: true,
                        verify: false,
                        target: Dss,
                    }); // Wa_14012342262 forbids readback
                }
            }
            GtPlatform::NovaLakeS
            | GtPlatform::WildcatLake
            | GtPlatform::Integrated(crate::intel_gpu::Generation::PantherLake) => {
                // PTL GT lifetime (not hwe.reg_sr / ADS).
                if self.seed.graphics == 3000 && self.seed.step < 4 {
                    add(0x9454, 0x10, 0x10, false, Direct);
                }
                add(0xc50c, 2, 2, false, Direct);
                add(0xb158, 0x3ff, 0x7f, false, Instance0);
                if flat {
                    add(0x8828, 0x840000, 0x800000, false, Instance0);
                    add(0xb104, 0x100000, 0x100000, false, Instance0);
                }
                add(0xb108, 0x10000000, 0x10000000, false, Instance0);
                add(0x4148, 15, 0, false, Instance0);
                // Source engine WAs/tuning: first RCS owns shared state.
                add(0xe194, 0x40, 0x40, true, Dss);
                if self.seed.graphics == 3000 && self.seed.step < 4 {
                    add(0xe48c, 0x200, 0x200, true, Dss);
                    add(0xe18c, 0xc00, 0x400, true, Dss);
                }
                let tdl = 0x1000
                    | if self.seed.graphics == 3000 && self.discontiguous {
                        0x20
                    } else {
                        0
                    };
                add(0xe5f4, tdl, tdl, true, Dss);
                add(0xe4c4, 0x40, 0x40, true, Dss);
                add(0xe4f0, 2, 2, true, Dss);
                add(0xe530, 0x400, 0x400, false, Dss);
                for engine in self.engines().iter() {
                    add(u64::from(engine.base()) + 0xd4, 0x80, 0x80, true, Direct);
                    if disable_rc_sema_idle_msg(self.seed.graphics) {
                        add(
                            u64::from(engine.base()) + 0x50,
                            0x1000,
                            0x1000,
                            true,
                            Direct,
                        );
                    }
                }
            }
            _ if self.platform.is_lnl() => {
                // xe_tuning.c gt_tunings: Xe2 common and LNL RWFLUSHALLEN.
                add(0xb158, 0x3ff, 0x7f, false, Instance0);
                if flat {
                    add(0x8828, 0x840000, 0x800000, false, Instance0);
                    add(0xb104, 0x100000, 0x100000, false, Instance0);
                }
                add(0xb108, 0x10000000, 0x10000000, false, Instance0);
                add(0x4148, 15, 0, false, Instance0);
                add(0xb154, 0x20000, 0x20000, false, Instance0);
                // xe_wa.c engine_was + xe_tuning.c engine_tunings.
                add(0xe7c8, 0x2000, 0x2000, false, Dss);
                add(0xe7cc, 0x9000, 0x9000, false, Dss);
                add(0xe49c, 0x4000, 0x4000, true, Dss);
                add(0xe48c, 0x200, 0x200, true, Dss);
                add(0xe4f0, 2, 2, true, Dss);
                add(0xe4c4, 0x840, 0x840, true, Dss);
                add(0xe194, 0x40, 0x40, true, Dss);
                add(0xe530, 0x400, 0x400, false, Dss);
                for engine in self.engines().iter() {
                    add(
                        u64::from(engine.base()) + 0xd4,
                        0xc080,
                        0xc080,
                        true,
                        Direct,
                    );
                    add(
                        u64::from(engine.base()) + 0x50,
                        0x1000,
                        0x1000,
                        true,
                        Direct,
                    );
                }
            }
            GtPlatform::Integrated(_) => {
                if self.seed.graphics <= 1271 && self.seed.step < 4 {
                    add(MISCCPCTL, 2, 0, false, Direct); // 14015795083 before B0
                }
                add(0xcf30, 8, 8, false, Instance0); // 14018575942
                add(0x8718, 0x800000, 0x800000, false, Instance0); // 22016670082
                add(0xe49c, 0x200, 0x200, true, Dss); // 14017856879
                if self.seed.graphics <= 1271 {
                    add(0xe5f0, 8, 8, true, Dss); // 14015150844
                }
                add(0xe4f4, 2, 2, true, Dss); // 14020495402
                add(0xe18c, 1, 1, true, Dss); // indirect state tuning
            }
            GtPlatform::Battlemage => {
                if self.seed.graphics == 2001 {
                    add(0xb0c8, 0xfffff000, 0x11111000, false, Instance0); // 16025250150
                }
                add(0xb158, 0x3ff, 0x7f, false, Instance0); // L3 timer tuning
                if flat {
                    add(0x8828, 0x840000, 0x800000, false, Instance0); // compression overfetch
                    add(0xb104, 0x100000, 0x100000, false, Instance0);
                }
                add(0xb108, 0x10000000, 0x10000000, false, Instance0);
                add(0x4148, 15, 0, false, Instance0);
                add(0xe48c, 0x200, 0x200, true, Dss); // 18034896535: DISABLE_TDL_PUSH bit9
                add(0xe7cc, 0x9000, 0x9000, false, Dss); // 16018712365 + 14018471104
                add(0xe4f0, 2, 2, true, Dss); // 16018737384
                add(0xe49c, 0x4000, 0x4000, true, Dss); // 14020338487
                let lsc = if self.seed.graphics == 2001 {
                    0x04002000
                } else {
                    0x2000
                };
                add(0xe7c8, lsc, lsc, false, Dss); // 18032247524 + 14019811474 (20.01 only)
                add(0x20d4, 0xc080, 0xc080, true, Direct); // 16021639441 + priority reads
                add(0xe194, 0x40, 0x40, true, Dss); // 14021402888
                add(0xe4c4, 0x1040, 0x1040, true, Dss); // 14021821874 + 13012615864
                if self.discontiguous {
                    add(0xe5f4, 0x20, 0x20, true, Dss); // 18041344222 PF only
                }
                add(0x2050, 0x1000, 0x1000, true, Direct); // 16023105232
                                                           // FOREACH_ENGINE/ENGINE_BASE entries reach BCS0 as well.
                add(0x220d4, 0xc080, 0xc080, true, Direct); // 16021639441 + priority reads
                add(0x22050, 0x1000, 0x1000, true, Direct); // 16023105232
                add(0x3ee0d4, 0xc080, 0xc080, true, Direct); // BCS8 ENGINE_BASE
                add(0x3ee050, 0x1000, 0x1000, true, Direct); // 16023105232
                for engine in crate::intel_gpu_engine::Engine::ALL
                    .into_iter()
                    .filter(|e| e.is_compute())
                    .filter(|e| self.compute & (1 << e.physical_instance()) != 0)
                {
                    add(
                        u64::from(engine.base()) + 0xd4,
                        0xc080,
                        0xc080,
                        true,
                        Direct,
                    );
                    add(
                        u64::from(engine.base()) + 0x50,
                        0x1000,
                        0x1000,
                        true,
                        Direct,
                    );
                }
                add(0xe530, 0x400, 0x400, false, Dss); // AnyHit null-query tuning
            }
        }
        entries
    }
}
