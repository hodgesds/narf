// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RCS default-context commands and non-terminated command-streamer steering.
//!
//! MIT Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad: xe_wa.c lrc_was,
//! xe_tuning.c lrc_tunings, xe_hw_engine_setup_default_lrc_state,
//! xe_gt_mcr.c, xe_gt.c emit_wa_job and xe_lrc.c xe_hpg_svg_state.
//! This seeds context state; it is not the global GT/engine workaround table.

use crate::{
    intel_gpu_aux::MmioWindow, intel_gpu_gt::GtPlatform, intel_gpu_hwconfig::HardwareConfig,
    intel_gpu_topology::GtTopology,
};
use alloc::{vec, vec::Vec};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ContextError {
    Unsupported,
    Unavailable,
    Unstable,
    Topology,
    Hwconfig,
}

#[derive(Copy, Clone, Debug)]
pub(crate) struct ContextSeed {
    platform: GtPlatform,
    pub(crate) dss: u32,
    pub(crate) l3: u32,
    pub(crate) disable_wmtp: bool,
    /// XEHP_FUSE4, sampled stably with MIRROR_FUSE3.
    pub(crate) fuse4: u32,
    pub(crate) graphics: u16,
    pub(crate) step: u8,
    pub(crate) mslice: u8,
    pub(crate) per_group: u8,
}

impl ContextSeed {
    pub(crate) fn read<'a>(
        mmio: &impl MmioWindow,
        platform: GtPlatform,
        topology: &GtTopology,
        config: impl Into<Option<&'a HardwareConfig>>,
    ) -> Result<Self, ContextError> {
        platform.guc().ok_or(ContextError::Unsupported)?;
        if topology.platform() != platform || !topology.has_render() {
            return Err(ContextError::Topology);
        }
        let ip =
            crate::intel_gpu_gt::GraphicsIp::read(mmio, platform).map_err(|error| match error {
                crate::intel_gpu_gt::GraphicsError::Unavailable => ContextError::Unavailable,
                crate::intel_gpu_gt::GraphicsError::Unstable => ContextError::Unstable,
                crate::intel_gpu_gt::GraphicsError::Unsupported => ContextError::Unsupported,
            })?;
        let (graphics, step) = (ip.version, ip.step);
        let config = config.into();
        let slices = config
            .map(|c| c.lookup_u32(1))
            .transpose()
            .map_err(|_| ContextError::Hwconfig)?
            .flatten();
        let subs = config
            .map(|c| c.lookup_u32(70))
            .transpose()
            .map_err(|_| ContextError::Hwconfig)?
            .flatten();
        if platform.is_gen12() {
            let per_group = match (slices, subs) {
                (Some(s), Some(d)) if s != 0 && d != 0 => d.div_ceil(s),
                _ => 6,
            };
            if per_group == 0 || per_group > 8 {
                return Err(ContextError::Hwconfig);
            }
            let first = topology.geometry_dss().trailing_zeros();
            return Ok(Self {
                platform,
                dss: steering(first / per_group, first % per_group)?,
                l3: 0,
                disable_wmtp: true,
                fuse4: 0,
                graphics,
                step,
                mslice: 0,
                per_group: per_group as u8,
            });
        }
        if config.is_none() {
            return Err(ContextError::Hwconfig);
        }
        // xe_gt_mcr.c uses the physical layout maxima, not live DSS counts.
        let per_group = match (slices, subs) {
            (Some(s), Some(d)) if s != 0 && d != 0 => d.div_ceil(s),
            _ => 4,
        };
        if per_group == 0 || per_group > 32 {
            return Err(ContextError::Hwconfig);
        }
        if platform.is_xe3_lpg() {
            // Source says modern GuC must supply physical-layout maxima.
            // Refuse missing values and any live DSS whose exact selector
            // would overflow the source four-bit group/instance fields.
            if !matches!((slices, subs), (Some(s), Some(d)) if s != 0 && d != 0) {
                return Err(ContextError::Hwconfig);
            }
            let live = topology.geometry_dss() | topology.compute_dss();
            for index in 0..96u32 {
                if live & (1u128 << index) != 0
                    && (index >= subs.expect("validated layout")
                        || index / per_group >= slices.expect("validated layout")
                        || index / per_group > 15
                        || index % per_group > 15)
                {
                    return Err(ContextError::Topology);
                }
            }
        }
        let first = (topology.geometry_dss() | topology.compute_dss()).trailing_zeros();
        let dss = steering(first / per_group, first % per_group)?;
        let a = [mmio.read32(0x9114), mmio.read32(0x9118)];
        let b = [mmio.read32(0x9114), mmio.read32(0x9118)];
        if a.contains(&u32::MAX) || b.contains(&u32::MAX) {
            return Err(ContextError::Unavailable);
        }
        if a != b {
            return Err(ContextError::Unstable);
        }
        let l3 = if platform.is_xe2() {
            0 // no L3SQCREG5 tuning on Xe2
        } else {
            let mslices = a[1] & 15;
            if mslices == 0 {
                return Err(ContextError::Topology);
            }
            let slice = mslices.trailing_zeros();
            if platform.is_dg2() {
                let bank = slice * 8;
                steering((bank >> 2) & 7, bank & 3)?
            } else {
                // Bank zero is terminated only for exclusion mask 010b.
                steering(slice, if a[0] & 0x10 != 0 { 0 } else { 2 })?
            }
        };
        Ok(Self {
            platform,
            dss,
            l3,
            disable_wmtp: a[0] & (1 << 20) != 0,
            fuse4: a[0],
            graphics,
            step,
            mslice: (a[1] & 15).trailing_zeros() as u8,
            per_group: per_group as u8,
        })
    }

    /// Direct privileged ring commands, only while priming owns RCS0.
    pub(crate) fn commands(self) -> Vec<u32> {
        if self.platform.is_gen12() {
            // xe_wa.c lrc_was for graphics1200/1210: no XeHP SVG or
            // L3SQCREG5. DG1 adds two platform-specific masked bits.
            let hiz = if self.platform == GtPlatform::Gen12(crate::intel_gpu_gt::Gen12Platform::Dg1)
            {
                0x60006000
            } else {
                0x20002000
            };
            let common3 =
                if self.platform == GtPlatform::Gen12(crate::intel_gpu_gt::Gen12Platform::Dg1) {
                    0x12000200
                } else {
                    0x02000200
                };
            let mut words = vec![
                0, 0x11000007, 0x2580, 0x00060002, 0x7018, hiz, 0x7300, 0x00400040, 0x7304, common3,
            ];
            // Wa16011163337/1604555607: nonmasked FF_MODE2, preserve low16.
            rmw(&mut words, 0x6604, 0xffff0000, 0xe0040000, 0);
            words.extend_from_slice(&[
                0, 0x11080005, 0x600, 0, 0x608, 0, 0x610, 0, 0, 0x11000001, 0x20cc, 0,
            ]);
            return words;
        }
        let mut masked = match self.platform {
            _ if self.platform.is_dg2() => vec![
                (0x6208, 0x00200020), // TBIMR tuning
                (0x7004, 0x08000800), // 18019271663
                (0x703c, 0x00200020), // 18018764978
                (0x7044, 0x00200020), // 14019877138
                (0x731c, 0x40004000), // 16013271637
                (0x83a4, 0xffff4000), // 14014947963
            ],
            _ if self.platform.is_xe3_lpg() => {
                let mut entries = vec![
                    (0x6208, 0x00200020),
                    // xe_tuning.c Windower HW Filtering and Wa_22021007897
                    // share the masked XEHP_COMMON_SLICE_CHICKEN4 register.
                    (0x7300, 0x10201020),
                    (0x731c, 0x20002000),
                ];
                if self.graphics == 3000 && self.step < 4 {
                    entries.extend_from_slice(&[(0x6204, 0x00400040), (0x62a8, 0x02400240)]);
                }
                entries.sort_unstable_by_key(|entry| entry.0);
                entries
            }
            _ if self.platform.is_lnl() => vec![
                (0x6204, 0x00400040),
                (0x6208, 0x00200020),
                (0x7044, 0x04200420),
                (0x83a8, 0x20002000),
                (0x5588, 0x04000400),
                (0x7010, 0x40004000),
                (0x62a8, 0x02400240),
            ],
            GtPlatform::Battlemage => vec![
                (
                    0x6204,
                    if self.graphics == 2001 {
                        0x01400140
                    } else {
                        0x00400040
                    },
                ),
                (0x6208, 0x00200020), // 14021567978
                (0x7044, 0x04200420), // 14019988906, 14019877138
                (0x7300, 0x10001000), // 22021007897
                (0x83a8, 0x20002000), // 14019386621
            ],
            _ => vec![(0x7004, 0x08000800), (0x7044, 0x00200020)],
        };
        if self.graphics == 2001 {
            masked.extend_from_slice(&[
                (0x5588, 0x04000400), // 14020756599
                (0x62a8, 0x02400240), // 14021490052
                (0x7010, 0x40004000), // 18033852989
            ]);
            masked.sort_unstable_by_key(|pair| pair.0);
        }
        if self.platform.is_xe2() && self.disable_wmtp {
            masked.insert(0, (0x2580, 0x00060002));
        }
        let mut words = vec![0, 0x11000000 | (masked.len() as u32 * 2 - 1)];
        for (reg, value) in masked {
            words.extend_from_slice(&[reg, value]);
        }
        if self.platform.is_xe3_lpg() {
            // Linux 7.3-rc4 xe_wa.c Wa_14026781792: disable TE patch control
            // in the golden render context. FF_MODE also carries the two mesh
            // autostrip disables on 30.00 A-stepping. Write the merged mask
            // from a live DSS so the other FF_MODE fields survive capture.
            let bits = if self.graphics == 3000 && self.step < 4 {
                0x18010
            } else {
                0x10
            };
            rmw(&mut words, 0x6210, bits, bits, self.dss);
        } else if self.platform.is_lnl() {
            rmw(&mut words, 0x6210, 0x18000, 0x18000, self.dss);
        } else if self.graphics == 2001 {
            // FF_MODE is NOT a masked register; preserve all unrelated bits.
            rmw(&mut words, 0x6210, 0x03f18000, 0x03f18000, self.dss);
        } else if self.platform != GtPlatform::Battlemage {
            if self.platform.is_dg2() {
                rmw(&mut words, 0x6604, 0x00ff0000, 0x00040000, self.dss);
            }
            rmw(&mut words, 0xb158, 0x3ff, 0x7f, self.l3);
        }
        // Reset all scratch registers and selective-read steering.
        words.extend_from_slice(&[
            0, 0x11080005, 0x600, 0, 0x608, 0, 0x610, 0, 0, 0x11000001, 0x20cc, 0,
        ]);
        // Wa_14019789679 also covers Xe-LPG and Xe2. Omitted headers
        // otherwise let a later context inherit the previous context's state.
        for &(subopcode, size) in if self.platform.is_xe3_lpg() {
            &[][..]
        } else {
            SVG
        } {
            let opcode = if self.graphics >= 2000 && subopcode == 0x100 {
                0 // Xe2 replaces DRAWING_RECTANGLE with pipelined _FAST.
            } else {
                subopcode
            };
            words.push(0x78000000 | u32::from(opcode) << 16 | (size - 2));
            words.resize(words.len() + size as usize - 1, 0);
        }
        words
    }
}

fn steering(group: u32, instance: u32) -> Result<u32, ContextError> {
    if group > 127 || instance > 127 {
        return Err(ContextError::Topology);
    }
    Ok(0x40000000 | group << 23 | instance << 16)
}

fn rmw(words: &mut Vec<u32>, reg: u32, clear: u32, set: u32, steer: u32) {
    // xe_gt.c::emit_wa_job, including CS-relative GPR access. Selective reads
    // target a live instance; the LRR write remains multicast.
    words.extend_from_slice(&[
        0, 0x11000001, 0x20cc, steer, 0x15080001, reg, 0x600, 0, 0x11080003, 0x608, clear, 0x610,
        set, 0x0d000007, 0x08008000, 0x48008401, 0x10200000, 0x18000031, 0x08008000, 0x08008402,
        0x10300000, 0x18000031, 0x15040001, 0x600, reg,
    ]);
}

// xe_lrc.c xe_hpg_svg_state, in hardware save order. Subopcode 0x100 is
// non-pipelined 3DSTATE_DRAWING_RECTANGLE (opcode 1, subopcode 0).
const SVG: &[(u16, u32)] = &[
    (0x15, 11),
    (0x19, 11),
    (0x1a, 11),
    (0x16, 11),
    (0x09, 69),
    (0x55, 5),
    (0x4a, 2),
    (0x56, 3),
    (0x10, 9),
    (0x26, 2),
    (0x2b, 2),
    (0x58, 3),
    (0x1e, 5),
    (0x60, 8),
    (0x61, 8),
    (0x62, 8),
    (0x63, 8),
    (0x12, 4),
    (0x6c, 6),
    (0x81, 2),
    (0x13, 4),
    (0x0f, 2),
    (0x21, 2),
    (0x50, 5),
    (0x6e, 4),
    (0x52, 6),
    (0x0d, 2),
    (0x1b, 9),
    (0x27, 2),
    (0x2c, 2),
    (0x59, 3),
    (0x7c, 3),
    (0x7d, 7),
    (0x7e, 10),
    (0x80, 3),
    (0x1c, 5),
    (0x79, 2),
    (0x1d, 11),
    (0x28, 2),
    (0x2d, 2),
    (0x5a, 3),
    (0x11, 10),
    (0x29, 2),
    (0x2e, 2),
    (0x5b, 3),
    (0x77, 3),
    (0x7b, 10),
    (0x7f, 3),
    (0x7a, 8),
    (0x100, 4),
];

#[cfg(feature = "kernel-test")]
pub(crate) mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use core::cell::Cell;
    use narf_kernel_test::{kernel_test_in, TestResult};

    struct Window {
        regs: BTreeMap<u64, u32>,
        reads: Cell<u32>,
        unstable: bool,
    }
    impl MmioWindow for Window {
        fn read32(&self, offset: u64) -> u32 {
            let reads = self.reads.get();
            self.reads.set(reads + 1);
            // ContextSeed samples XEHP_FUSE4/MIRROR_FUSE3 twice; an unstable
            // window changes MIRROR_FUSE3 in its second sample.
            self.regs.get(&offset).copied().unwrap_or(0)
                ^ if self.unstable && reads >= 2 && offset == 0x9118 {
                    1
                } else {
                    0
                }
        }
        fn write32(&self, _: u64, _: u32) {
            panic!("seed planning wrote hardware");
        }
    }
    fn window() -> Window {
        Window {
            regs: BTreeMap::from([
                (0x913c, 1 << 18),
                (0x9144, 0),
                (0x9134, 1),
                (0x9114, 0x100020),
                (0x9118, 8),
            ]),
            reads: Cell::new(0),
            unstable: false,
        }
    }
    fn hwconfig() -> HardwareConfig {
        let bytes: Vec<_> = [1u32, 1, 4, 70, 1, 32]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        HardwareConfig::parse(bytes).unwrap()
    }

    /// Independent MI interpreter for the source-defined default-state stream.
    /// Registers are the device's live state, not values computed by the driver.
    pub(crate) fn execute(words: &[u32], regs: &mut BTreeMap<u64, u32>) -> (Vec<u32>, usize) {
        let mut i = 0;
        let mut svg = Vec::new();
        while i < words.len() {
            let cmd = words[i];
            if cmd == 0 {
                i += 1;
            } else if cmd & 0xff000000 == 0x11000000 {
                let count = (cmd & 255).div_ceil(2);
                for pair in 0..count as usize {
                    let reg = u64::from(words[i + 1 + pair * 2])
                        + if cmd & 0x80000 != 0 { 0x2000 } else { 0 };
                    let value = words[i + 2 + pair * 2];
                    let masked = matches!(
                        reg,
                        0x2580
                            | 0x7018
                            | 0x7304
                            | 0x5588
                            | 0x6204
                            | 0x6208
                            | 0x62a8
                            | 0x7004
                            | 0x7010
                            | 0x703c
                            | 0x7044
                            | 0x7300
                            | 0x731c
                            | 0x83a4
                            | 0x83a8
                    );
                    let old = regs.get(&reg).copied().unwrap_or(0);
                    regs.insert(
                        reg,
                        if masked {
                            (old & !(value >> 16)) | (value & (value >> 16))
                        } else {
                            value
                        },
                    );
                }
                i += count as usize * 2 + 1;
            } else if cmd == 0x15080001 || cmd == 0x15040001 {
                let src = u64::from(words[i + 1]) + if cmd == 0x15040001 { 0x2000 } else { 0 };
                let dst = u64::from(words[i + 2]) + if cmd == 0x15080001 { 0x2000 } else { 0 };
                let value = regs.get(&src).copied().unwrap_or(0);
                regs.insert(dst, value);
                i += 3;
            } else if cmd == 0x0d000007 {
                assert_eq!(
                    &words[i + 1..i + 9],
                    &[
                        0x08008000, 0x48008401, 0x10200000, 0x18000031, 0x08008000, 0x08008402,
                        0x10300000, 0x18000031,
                    ]
                );
                let value = (regs[&0x2600] & !regs[&0x2608]) | regs[&0x2610];
                regs.insert(0x2600, value);
                i += 9;
            } else if cmd & 0xff000000 == 0x78000000 || cmd & 0xff000000 == 0x79000000 {
                let len = (cmd & 255) as usize + 2;
                assert!(words[i + 1..i + len].iter().all(|word| *word == 0));
                svg.push(cmd);
                i += len;
            } else {
                break;
            }
        }
        (svg, i)
    }

    fn smoke_context_workaround_and_steering_vectors() -> TestResult {
        for platform in [
            GtPlatform::ArcticSoundM,
            GtPlatform::Alchemist,
            GtPlatform::Battlemage,
            GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake),
        ] {
            let mut window = window();
            window.regs.insert(
                0xd8c,
                if platform == GtPlatform::Battlemage {
                    (20 << 22) | (1 << 14)
                } else {
                    (12 << 22) | (70 << 14)
                },
            );
            let topology = GtTopology::read(&window, platform).unwrap();
            let seed = ContextSeed::read(&window, platform, &topology, &hwconfig()).unwrap();
            assert_eq!(seed.dss, 0x41020000); // DSS18 / 8 per physical group
            let words = seed.commands();
            let mut regs = BTreeMap::from([
                (0x6210, 0xa4000001),
                (0xb158, 0xa50003aa),
                (0x6604, 0xa5ff1234),
            ]);
            let (svg, count) = execute(&words, &mut regs);
            assert_eq!(count, words.len());
            assert_eq!(regs[&0x7044] & 0x20, 0x20);
            assert_eq!(
                (regs[&0x2600], regs[&0x2608], regs[&0x2610], regs[&0x20cc]),
                (0, 0, 0, 0)
            );
            if platform == GtPlatform::Battlemage {
                assert_eq!(regs[&0x6210], 0xa7f18001);
                assert_eq!(regs[&0x2580], 2);
                assert_eq!(regs[&0x6204], 0x140);
                assert_eq!(regs[&0x7044], 0x420);
            } else {
                assert_eq!(regs[&0xb158], 0xa500007f);
                assert_eq!(
                    seed.l3,
                    if platform.is_dg2() {
                        0x43000000
                    } else {
                        0x41820000
                    }
                );
                if platform.is_dg2() {
                    assert_eq!(regs[&0x6604], 0xa5041234);
                    assert_eq!(regs[&0x83a4], 0x4000);
                }
            }
            assert_eq!(svg.len(), 50);
            assert_eq!(
                &svg[..5],
                &[0x78150009, 0x78190009, 0x781a0009, 0x78160009, 0x78090043]
            );
            assert_eq!(
                &svg[45..49],
                &[0x78770001, 0x787b0008, 0x787f0001, 0x787a0006]
            );
            assert_eq!(
                svg[49],
                if platform == GtPlatform::Battlemage {
                    0x78000002
                } else {
                    0x79000002
                }
            );
        }
        let mut w = window();
        w.regs.insert(0xd8c, (20 << 22) | (2 << 14));
        let topo = GtTopology::read(&w, GtPlatform::Battlemage).unwrap();
        let words = ContextSeed::read(&w, GtPlatform::Battlemage, &topo, &hwconfig())
            .unwrap()
            .commands();
        let mut regs = BTreeMap::from([(0x6210, 0xa4000001)]);
        let (svg, used) = execute(&words, &mut regs);
        assert_eq!(used, words.len());
        assert_eq!((svg.len(), svg[49]), (50, 0x78000002));
        assert_eq!(regs[&0x6204], 0x40);
        assert_eq!(regs[&0x6210], 0xa4000001);
        assert!(!regs.contains_key(&0x5588) && !regs.contains_key(&0x62a8));
        w.regs.insert(0xd8c, (20 << 22) | (4 << 14));
        assert_eq!(
            ContextSeed::read(&w, GtPlatform::Battlemage, &topo, &hwconfig()).unwrap_err(),
            ContextError::Unsupported
        );
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_context",
        smoke_context_workaround_and_steering_vectors
    );

    fn smoke_gen12_context_hwconfig_absence_and_malformed_refusal() -> TestResult {
        let platform = GtPlatform::Gen12(crate::intel_gpu_gt::Gen12Platform::TigerLake);
        let mut w = window();
        w.regs.insert(0x913c, 0x20);
        w.regs.insert(0x9134, 0xfa);
        w.regs.insert(0xd8c, u32::MAX);
        w.regs.insert(0x9114, u32::MAX);
        w.regs.insert(0x9118, u32::MAX);
        let topo = GtTopology::read(&w, platform).unwrap();
        let seed = ContextSeed::read(&w, platform, &topo, None).unwrap();
        assert_eq!(
            (seed.graphics, seed.per_group, seed.dss),
            (1200, 6, 0x40050000)
        );
        // These tables are syntactically valid KLVs but the singleton values
        // are malformed. They must never choose the absent-table fallback.
        for words in [vec![1u32, 2, 4, 4], vec![70, 2, 6, 6]] {
            let config =
                HardwareConfig::parse(words.into_iter().flat_map(u32::to_le_bytes).collect())
                    .unwrap();
            assert_eq!(
                ContextSeed::read(&w, platform, &topo, &config).unwrap_err(),
                ContextError::Hwconfig
            );
        }
        let mut regs = BTreeMap::from([(0x6604, 0xa5a55aa5)]);
        let (svg, _) = execute(&seed.commands(), &mut regs);
        assert!(svg.is_empty());
        for (reg, value) in [
            (0x2580, 2),
            (0x7018, 0x2000),
            (0x7300, 0x40),
            (0x7304, 0x200),
            (0x6604, 0xe0045aa5),
        ] {
            assert_eq!(regs[&reg], value);
        }
        let dg1 = GtPlatform::Gen12(crate::intel_gpu_gt::Gen12Platform::Dg1);
        let dg1_topology = GtTopology::read(&w, dg1).unwrap();
        let dg1_seed = ContextSeed::read(&w, dg1, &dg1_topology, None).unwrap();
        assert_eq!(dg1_seed.graphics, 1210);
        let mut dg1_regs = BTreeMap::from([(0x7018, 0), (0x7304, 0x1000)]);
        let (svg, _) = execute(&dg1_seed.commands(), &mut dg1_regs);
        assert!(svg.is_empty());
        assert_eq!(dg1_regs[&0x7018], 0x6000);
        assert_eq!(dg1_regs[&0x7304], 0x200);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_context",
        smoke_gen12_context_hwconfig_absence_and_malformed_refusal
    );

    fn smoke_context_seed_refuses_bad_fuses_and_layout() -> TestResult {
        for (reg, value, error) in [
            (0x9118, 0, ContextError::Topology),
            (0x9114, u32::MAX, ContextError::Unavailable),
            (0x9118, u32::MAX, ContextError::Unavailable),
        ] {
            let mut w = window();
            w.regs.insert(reg, value);
            let topo = GtTopology::read(&w, GtPlatform::Alchemist).unwrap();
            assert_eq!(
                ContextSeed::read(&w, GtPlatform::Alchemist, &topo, &hwconfig()).unwrap_err(),
                error
            );
        }
        // GtTopology now samples MIRROR_FUSE3 too (its L3 bank mask), so the
        // fuses change only once the seed's own samples begin.
        let mut w = window();
        let topo = GtTopology::read(&w, GtPlatform::Alchemist).unwrap();
        w.unstable = true;
        w.reads.set(0);
        assert_eq!(
            ContextSeed::read(&w, GtPlatform::Alchemist, &topo, &hwconfig()).unwrap_err(),
            ContextError::Unstable
        );
        for words in [vec![1u32, 2, 4, 4], vec![1u32, 1, 1, 70, 1, 256]] {
            let w = window();
            let topo = GtTopology::read(&w, GtPlatform::Alchemist).unwrap();
            let config =
                HardwareConfig::parse(words.into_iter().flat_map(u32::to_le_bytes).collect())
                    .unwrap();
            assert_eq!(
                ContextSeed::read(&w, GtPlatform::Alchemist, &topo, &config).unwrap_err(),
                ContextError::Hwconfig
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_context",
        smoke_context_seed_refuses_bad_fuses_and_layout
    );
    fn smoke_ptl_96_dss_steering_lrc_literals_and_profile_refusal() -> TestResult {
        let platform = GtPlatform::Integrated(crate::intel_gpu::Generation::PantherLake);
        let config = HardwareConfig::parse(
            [1u32, 1, 12, 70, 1, 96]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect(),
        )
        .unwrap();
        for (release, step) in [(0, 0), (0, 4), (1, 0)] {
            let mut w = window();
            w.regs.extend([
                (0xd8c, 30 << 22 | release << 14 | step),
                (0x913c, 0),
                (0x9144, 0),
                (0x9150, 0),
                (0x9154, 0x80000000),
                (0x9148, 0x80000000),
                (0x914c, 0),
            ]);
            let topology = GtTopology::read(&w, platform).unwrap();
            assert_eq!(
                (topology.geometry_dss(), topology.compute_dss()),
                (1u128 << 95, 1u128 << 63)
            );
            assert_eq!((topology.dss_count(), topology.eu_count()), (2, 2));
            let wire = topology.i915_bytes(false);
            assert_eq!(wire.len(), 125); // header16 + slice1 + DSS12 +96 SIMD16 masks
            assert_eq!(&wire[4..8], &[96, 0, 8, 0]);
            assert_eq!(wire[17 + 7], 0x80);
            assert_eq!(wire[17 + 11], 0x80);
            assert_eq!((wire[29 + 63], wire[29 + 95]), (1, 1));
            let seed = ContextSeed::read(&w, platform, &topology, &config).unwrap();
            assert_eq!((seed.per_group, seed.dss), (8, 0x43870000)); // union's first live DSS63 =>7/7
            let mut regs = BTreeMap::from([(0x6210, 0xa4000001), (0x7300, 0x400), (0x731c, 1)]);
            let words = seed.commands();
            let (svg, used) = execute(&words, &mut regs);
            assert!(svg.is_empty()); // Wa14019789679 ends at graphics20.04
            assert_eq!(used, words.len());
            assert_eq!(
                (regs[&0x6208], regs[&0x7300], regs[&0x731c]),
                (0x20, 0x1420, 0x2001)
            );
            assert_eq!(regs[&0x2580], 2); // source WMTP-disabled fuse
            let early = release == 0 && step < 4;
            assert_eq!(regs[&0x6210], if early { 0xa4018011 } else { 0xa4000011 });
            assert_eq!(
                regs.get(&0x6204).copied().unwrap_or(0),
                if early { 0x40 } else { 0 }
            );
            assert_eq!(
                regs.get(&0x62a8).copied().unwrap_or(0),
                if early { 0x240 } else { 0 }
            );
            assert!(
                !regs.contains_key(&0x7044)
                    && !regs.contains_key(&0x5588)
                    && !regs.contains_key(&0xb158)
            );
            // Sole DSS95 exercises the third word through host and ADS selectors.
            w.regs.insert(0x9148, 0);
            let high = GtTopology::read(&w, platform).unwrap();
            let high_seed = ContextSeed::read(&w, platform, &high, &config).unwrap();
            assert_eq!(high_seed.dss, 0x45870000); //11/7 fits four-bit hardware fields
            let absent = HardwareConfig::parse(
                [7u32, 1, 8]
                    .into_iter()
                    .flat_map(u32::to_le_bytes)
                    .collect(),
            )
            .unwrap();
            assert_eq!(
                ContextSeed::read(&w, platform, &high, &absent).unwrap_err(),
                ContextError::Hwconfig
            );
            let overflow = HardwareConfig::parse(
                [1u32, 1, 24, 70, 1, 96]
                    .into_iter()
                    .flat_map(u32::to_le_bytes)
                    .collect(),
            )
            .unwrap();
            assert_eq!(
                ContextSeed::read(&w, platform, &high, &overflow).unwrap_err(),
                ContextError::Topology
            );
            for gmd in [30 << 22 | 2 << 14, 30 << 22 | 3 << 14, 20 << 22 | 4 << 14] {
                w.regs.insert(0xd8c, gmd);
                assert_eq!(
                    ContextSeed::read(&w, platform, &high, &config).unwrap_err(),
                    ContextError::Unsupported
                );
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_context",
        smoke_ptl_96_dss_steering_lrc_literals_and_profile_refusal
    );
}
