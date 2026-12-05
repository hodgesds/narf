// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2002 ShuChen <shuchen@realtek.com.tw>
// Copyright (c) 2003 - 2007 Francois Romieu <romieu@fr.zoreil.com>
// Copyright (c) a lot of people too. Please respect their work.
// Linux sources for portions of this file:
// - drivers/net/ethernet/realtek/r8169_main.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/realtek/r8169_main.c
//   Original authors: ShuChen, Francois Romieu
// Modified for NARF. Attribution updated 2026-12-04.

//! RTL8168/8111 revision-specific MAC initialization.
//!
//! Reference: /usr/src/linux (Linux 7.3-rc4),
//! drivers/net/ethernet/realtek/r8169_main.c::rtl_hw_config and
//! rtl_hw_start_8168{b,c,cp,d,e,f,g,h,ep}, rtl_hw_start_8411{,_2},
//! rtl_hw_start_8117. Linux r8169 copyright ShuChen, Francois Romieu,
//! and its other contributors. Register tables are programming data;
//! the RTL8411B MAC instruction payload is imported separately at build time.

use super::mac::*;
use crate::features::{
    self, RegFile, ERI_MASK_0001 as M1, ERI_MASK_0011 as M3, ERI_MASK_1111 as MF,
};

const CONFIG1_SPEED_DOWN: u8 = 1 << 4;
const CONFIG1: u64 = 0x52;
const CONFIG3_BEACON_EN: u8 = 1;
const CONFIG5_SPI_EN: u8 = 1 << 3;
const DBG_REG: u64 = 0xd1;
const TXPLA_RST: u32 = 1 << 29;
const PWM_EN: u32 = 1 << 22;

const CP1: &[EphyInfo] = &[
    (0x01, 0, 0x0001),
    (0x02, 0x0800, 0x1000),
    (0x03, 0, 0x0042),
    (0x06, 0x0080, 0),
    (0x07, 0, 0x2000),
];
const C1: &[EphyInfo] = &[(0x02, 0x0800, 0x1000), (0x03, 0, 0x0002), (0x06, 0x0080, 0)];
const C2: &[EphyInfo] = &[(0x01, 0, 0x0001), (0x03, 0x0400, 0x0020)];
const D4: &[EphyInfo] = &[
    (0x0b, 0, 0x0048),
    (0x19, 0x0020, 0x0050),
    (0x0c, 0x0100, 0x0020),
    (0x10, 0x0004, 0),
];
const E1: &[EphyInfo] = &[
    (0x00, 0x0200, 0x0100),
    (0x00, 0, 0x0004),
    (0x06, 0x0002, 0x0001),
    (0x06, 0, 0x0030),
    (0x07, 0, 0x2000),
    (0x00, 0, 0x0020),
    (0x03, 0x5800, 0x2000),
    (0x03, 0, 0x0001),
    (0x01, 0x0800, 0x1000),
    (0x07, 0, 0x4000),
    (0x1e, 0, 0x2000),
    (0x19, 0xffff, 0xfe6c),
    (0x0a, 0, 0x0040),
];
const E2: &[EphyInfo] = &[
    (0x09, 0, 0x0080),
    (0x19, 0, 0x0224),
    (0x00, 0, 0x0004),
    (0x0c, 0x3df0, 0x0200),
];
const F1: &[EphyInfo] = &[
    (0x06, 0x00c0, 0x0020),
    (0x08, 0x0001, 0x0002),
    (0x09, 0, 0x0080),
    (0x19, 0, 0x0224),
    (0x00, 0, 0x0008),
    (0x0c, 0x3df0, 0x0200),
];
const M8411: &[EphyInfo] = &[
    (0x06, 0x00c0, 0x0020),
    (0x0f, 0xffff, 0x5200),
    (0x19, 0, 0x0224),
    (0x00, 0, 0x0008),
    (0x0c, 0x3df0, 0x0200),
];
const G1: &[EphyInfo] = &[
    (0x00, 0x0008, 0),
    (0x0c, 0x3ff0, 0x0820),
    (0x1e, 0, 0x0001),
    (0x19, 0x8000, 0),
];
const G2: &[EphyInfo] = &[
    (0x00, 0x0008, 0),
    (0x0c, 0x3ff0, 0x0820),
    (0x19, 0xffff, 0x7c00),
    (0x1e, 0xffff, 0x20eb),
    (0x0d, 0xffff, 0x1666),
    (0x00, 0xffff, 0x10a3),
    (0x06, 0xffff, 0xf050),
    (0x04, 0, 0x0010),
    (0x1d, 0x4000, 0),
];
const M8411B: &[EphyInfo] = &[
    (0x00, 0x0008, 0),
    (0x0c, 0x37d0, 0x0820),
    (0x1e, 0, 0x0001),
    (0x19, 0x8021, 0),
    (0x1e, 0, 0x2000),
    (0x0d, 0x0100, 0x0200),
    (0x00, 0, 0x0080),
    (0x06, 0, 0x0010),
    (0x04, 0, 0x0010),
    (0x1d, 0, 0x4000),
];
const H1: &[EphyInfo] = &[
    (0x1e, 0x0800, 0x0001),
    (0x1d, 0, 0x0800),
    (0x05, 0xffff, 0x2089),
    (0x06, 0xffff, 0x5881),
    (0x04, 0xffff, 0x854a),
    (0x01, 0xffff, 0x068b),
];
const M8117: &[EphyInfo] = &[(0x19, 0x0040, 0x1100), (0x59, 0x0040, 0x1100)];

/// Linux's PHY-down RX fix is 111 little-endian MAC instructions at 0xf800.
pub(super) const MAC_PATCH_LEN: usize = 222;
pub(super) const MAC_PATCH_NAME: &str = "rtl_nic/rtl8411b-mac-fix.bin";

/// Only gigabit 8168-lineage entries of Linux's rtl_hw_config, not 810x/812x.
pub(super) const fn supported(ver: u32) -> bool {
    matches!(ver, 17..=26 | 28 | 31..=36 | 38 | 40 | 42..=44 | 46 | 48 | 51..=52)
}

unsafe fn fifo<R: RegFile>(r: &mut R, rx: u16, tx: u16, low: u8, high: u8) {
    // SAFETY: the caller owns the MAC's register windows throughout initialization.
    unsafe {
        features::eri_write(r, 0xc8, MF, (u32::from(rx) << 16) | 2);
        features::eri_write(r, 0xe8, MF, (u32::from(tx) << 16) | 6);
        features::eri_write(r, 0xcc, M1, u32::from(low));
        features::eri_write(r, 0xd0, M1, u32::from(high));
    }
}

unsafe fn cp<R: RegFile>(r: &mut R) {
    // SAFETY: exclusive initialization access, as for configure.
    unsafe {
        mod8(r, CONFIG1, 0, CONFIG1_SPEED_DOWN);
        mod8(r, CONFIG3, CONFIG3_BEACON_EN, 0);
    }
}

unsafe fn ef<R: RegFile>(r: &mut R, func: u32, e2: bool) {
    // SAFETY: exclusive initialization access, as for configure.
    unsafe {
        set_def_aspm_entry_latency(r, func);
        if e2 {
            ephy_init(r, E2);
        }
        features::eri_write(r, 0xc0, M3, 0);
        features::eri_write(r, 0xb8, MF, 0);
        features::eri_write(r, 0xc8, MF, 0x0010_0002);
        features::eri_write(r, 0xe8, MF, 0x0010_0006);
        if e2 {
            features::eri_set_bits(r, 0x1d0, 1 << 1);
        }
        reset_packet_filter(r);
        features::eri_set_bits(r, 0x1b0, 1 << 4);
        if !e2 {
            features::eri_set_bits(r, 0x1d0, (1 << 4) | (1 << 1));
        }
        features::eri_write(r, 0xcc, MF, 0x50);
        features::eri_write(r, 0xd0, MF, if e2 { 0x07ff_0060 } else { 0x60 });
    }
}

unsafe fn ef_power<R: RegFile>(r: &mut R) {
    // SAFETY: exclusive initialization access, as for configure.
    unsafe {
        mod8(r, MCU, MCU_NOW_IS_OOB, 0);
        mod8(r, DLLPR, 0, DLLPR_PFM_EN);
        mod32(r, MISC, 0, PWM_EN);
        mod8(r, CONFIG5, CONFIG5_SPI_EN, 0);
    }
}

unsafe fn g<R: RegFile>(r: &mut R, func: u32) {
    // SAFETY: exclusive initialization access, as for configure.
    unsafe {
        fifo(r, 8, 16, 0x38, 0x48);
        set_def_aspm_entry_latency(r, func);
        reset_packet_filter(r);
        features::eri_write(r, 0x2f8, M3, 0x1d8f);
        disable_rxdvgate(r);
        features::eri_write(r, 0xc0, M3, 0);
        features::eri_write(r, 0xb8, M3, 0);
        features::eri_w0w1(r, 0x2fc, 1, 6);
        features::eri_clear_bits(r, 0x1b0, 1 << 12);
        mod8(r, CONFIG3, CONFIG3_RDY_TO_L23, 0);
    }
}

unsafe fn h_power<R: RegFile>(r: &mut R) {
    // SAFETY: exclusive initialization access, as for configure.
    unsafe {
        mod8(r, DLLPR, DLLPR_PFM_EN, 0);
        mod8(r, MISC_1, MISC_1_PFM_D3COLD_EN, 0);
        mod8(r, DLLPR, DLLPR_TX_10M_PS_EN, 0);
        features::eri_clear_bits(r, 0x1b0, 1 << 12);
        mod8(r, CONFIG3, CONFIG3_RDY_TO_L23, 0);
    }
}

unsafe fn saw_counter<R: RegFile>(r: &mut R) -> Result<(), HwConfigError> {
    // Linux phy_read_paged(0xc42, 0x13), via GPHY_OCP (no PHYAR on these chips).
    // SAFETY: exclusive initialization access, as for configure.
    let count = unsafe { super::gphy::ocp_read(r, 0xc426) }.map_err(HwConfigError::Phy)? & 0x3fff;
    if count != 0 {
        // SAFETY: same exclusive access. Preserve the register's upper four bits.
        unsafe {
            mac_ocp_modify(
                r,
                0xd412,
                0x0fff,
                ((16_000_000 / u32::from(count)) & 0xfff) as u16,
            )
        };
    }
    Ok(())
}

unsafe fn h_tail<R: RegFile>(r: &mut R) {
    // SAFETY: exclusive initialization access, as for configure.
    unsafe {
        mac_ocp_modify(r, 0xd420, 0x0fff, 0x047f);
        mac_ocp_write(r, 0xe63e, 1);
        mac_ocp_write(r, 0xe63e, 0);
        mac_ocp_write(r, 0xc094, 0);
        mac_ocp_write(r, 0xc09e, 0);
    }
}

/// Dispatch the gigabit revision programs, in Linux's write/callback order.
///
/// # Safety
/// The caller exclusively owns all register, PHY, PCI and firmware accesses;
/// `platform` must refer to that same PCI function. The patch bytes were obtained
/// through the firmware registry, or are synthetic data in a register-model test.
pub(super) async unsafe fn configure<R: RegFile>(
    r: &mut R,
    cfg: &HwStart,
    patch: Option<&[u8]>,
    platform: &mut impl FnMut(&mut R, PlatformOp) -> Result<(), HwConfigError>,
) -> Result<(), HwConfigError> {
    // SAFETY: the caller's exclusive ownership covers every branch below.
    unsafe {
        match cfg.ver {
            17 => mod8(r, CONFIG3, CONFIG3_BEACON_EN, 0),
            18 => {
                set_def_aspm_entry_latency(r, cfg.func);
                ephy_init(r, CP1);
                cp(r);
                platform(r, PlatformOp::ClockRequest(false))?;
            }
            19 => {
                set_def_aspm_entry_latency(r, cfg.func);
                r.write8(DBG_REG, 0x1e); // 0x06 | FIX_NAK_1 | FIX_NAK_2.
                ephy_init(r, C1);
                cp(r);
                platform(r, PlatformOp::ClockRequest(false))?;
            }
            20 | 21 => {
                set_def_aspm_entry_latency(r, cfg.func);
                ephy_init(r, C2);
                cp(r);
                platform(r, PlatformOp::ClockRequest(false))?;
            }
            22 => {
                set_def_aspm_entry_latency(r, cfg.func);
                cp(r);
                platform(r, PlatformOp::ClockRequest(false))?;
            }
            23 | 24 => {
                set_def_aspm_entry_latency(r, cfg.func);
                mod8(r, CONFIG3, CONFIG3_BEACON_EN, 0);
                if cfg.ver == 24 {
                    r.write8(DBG_REG, 0x20);
                }
            }
            25 | 26 | 31 => {
                set_def_aspm_entry_latency(r, cfg.func);
                platform(r, PlatformOp::ClockRequest(false))?;
            }
            28 => {
                set_def_aspm_entry_latency(r, cfg.func);
                ephy_init(r, D4);
                platform(r, PlatformOp::ClockRequest(true))?;
            }
            32 | 33 => {
                set_def_aspm_entry_latency(r, cfg.func);
                ephy_init(r, E1);
                platform(r, PlatformOp::ClockRequest(false))?;
                mod32(r, MISC, 0, TXPLA_RST);
                mod32(r, MISC, TXPLA_RST, 0);
                mod8(r, CONFIG5, CONFIG5_SPI_EN, 0);
            }
            34 => {
                ef(r, cfg.func, true);
                platform(r, PlatformOp::ClockRequest(false))?;
                ef_power(r);
            }
            35 | 36 | 38 => {
                ef(r, cfg.func, false);
                platform(r, PlatformOp::ClockRequest(false))?;
                ef_power(r);
                if cfg.ver == 38 {
                    mod8(r, CONFIG3, CONFIG3_RDY_TO_L23, 0);
                }
                ephy_init(r, if cfg.ver == 38 { M8411 } else { F1 });
            }
            40 | 42 | 43 => {
                g(r, cfg.func);
                ephy_init(r, if cfg.ver == 40 { G1 } else { G2 });
            }
            44 => {
                // Validate before disabling any patch entry point. No firmware payload in git.
                let patch = patch.ok_or(HwConfigError::MissingMacPatch)?;
                if patch.len() != MAC_PATCH_LEN {
                    return Err(HwConfigError::InvalidMacPatch);
                }
                g(r, cfg.func);
                ephy_init(r, M8411B);
                for addr in (0xfc28..=0xfc36).step_by(2) {
                    mac_ocp_write(r, addr, 0);
                }
                narf_time::sleep_ms(3).await;
                mac_ocp_write(r, 0xfc26, 0);
                for (i, word) in patch.chunks_exact(2).enumerate() {
                    mac_ocp_write(
                        r,
                        0xf800 + 2 * i as u32,
                        u16::from_le_bytes([word[0], word[1]]),
                    );
                }
                mac_ocp_write(r, 0xfc26, 0x8000);
                for (addr, value) in [
                    (0xfc2a, 0x0743),
                    (0xfc2c, 0x0801),
                    (0xfc2e, 0x0be9),
                    (0xfc30, 0x02fd),
                    (0xfc32, 0x0c25),
                    (0xfc34, 0x00a9),
                    (0xfc36, 0x012d),
                ] {
                    mac_ocp_write(r, addr, value);
                }
            }
            46 | 48 => {
                ephy_init(r, H1);
                fifo(r, 8, 16, 0x38, 0x48);
                set_def_aspm_entry_latency(r, cfg.func);
                reset_packet_filter(r);
                features::eri_set_bits(r, 0xdc, 0x001c);
                features::eri_write(r, 0x5f0, M3, 0x4f87);
                disable_rxdvgate(r);
                features::eri_write(r, 0xc0, M3, 0);
                features::eri_write(r, 0xb8, M3, 0);
                h_power(r);
                saw_counter(r)?;
                mac_ocp_modify(r, 0xe056, 0x00f0, 0);
                mac_ocp_modify(r, 0xe052, 0x6000, 0x8008);
                mac_ocp_modify(r, 0xe0d6, 0x01ff, 0x017f);
                h_tail(r);
            }
            51 => hw_start_8168ep_3(r, cfg.func, cfg.cmac_window).await,
            52 => {
                let _ = stop_cmac_8168ep(r, cfg.cmac_window).await;
                ephy_init(r, M8117);
                fifo(r, 8, 16, 0x2f, 0x5f);
                set_def_aspm_entry_latency(r, cfg.func);
                reset_packet_filter(r);
                features::eri_set_bits(r, 0xd4, 0x0010);
                features::eri_write(r, 0x5f0, M3, 0x4f87);
                disable_rxdvgate(r);
                features::eri_write(r, 0xc0, M3, 0);
                features::eri_write(r, 0xb8, M3, 0);
                h_power(r);
                saw_counter(r)?;
                mac_ocp_modify(r, 0xe056, 0x00f0, 0);
                mac_ocp_write(r, 0xea80, 3);
                mac_ocp_modify(r, 0xe052, 0, 9);
                h_tail(r);
                platform(r, PlatformOp::MacFirmware)?;
            }
            _ => return Err(HwConfigError::UnsupportedRevision),
        }
    }
    Ok(())
}

#[cfg(feature = "builtin")]
mod tests {
    use super::*;
    use crate::rtl8168::fake::{Access, Fake8168};
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn config(ver: u32) -> HwStart {
        HwStart {
            ver,
            func: 0,
            cp_cmd: 0x2020,
            aspm_manageable: false,
            mtu: 1500,
            tx_ring: 0x1000,
            rx_ring: 0x2000,
            rx_mode: rx_mode(ver, false, true, &[]),
            irq_mask: 0x2f,
            cmac_window: (10, 3),
        }
    }

    fn platform(r: &mut Fake8168, op: PlatformOp) -> Result<(), HwConfigError> {
        r.log.push(match op {
            PlatformOp::ClockRequest(on) => Access::ClockRequest(on),
            PlatformOp::MacFirmware => Access::MacFirmware,
        });
        Ok(())
    }

    // Synthetic register-model payload; no vendor instructions are stored here.
    fn patch() -> Vec<u8> {
        (0u16..111).flat_map(u16::to_le_bytes).collect()
    }

    fn run(ver: u32) -> Result<Fake8168, HwConfigError> {
        let mut r = Fake8168::new(0);
        let bytes = patch();
        // SAFETY: register model, synthetic patch and logging-only platform callbacks.
        narf_scheduler::block_on_spin(unsafe {
            hw_start(&mut r, &config(ver), Some(&bytes), platform)
        })?;
        Ok(r)
    }

    fn smoke_r8169_all_revision_ephy_programs() -> TestResult {
        // Fixed expected writes from Linux 7.3-rc4 r8169_main.c::rtl_hw_config
        // and its 26 gigabit dispatch entries. Initial EPHY state is zero;
        // repeated register writes remain separate and in source order.
        type Case = (u32, &'static [(u32, u16)]);
        let cases: &[Case] = &[
            (17, &[]),
            (18, &[(1, 1), (2, 0x1000), (3, 0x42), (6, 0), (7, 0x2000)]),
            (19, &[(2, 0x1000), (3, 2), (6, 0)]),
            (20, &[(1, 1), (3, 0x20)]),
            (21, &[(1, 1), (3, 0x20)]),
            (22, &[]),
            (23, &[]),
            (24, &[]),
            (25, &[]),
            (26, &[]),
            (28, &[(0xb, 0x48), (0x19, 0x50), (0xc, 0x20), (0x10, 0)]),
            (31, &[]),
            (
                32,
                &[
                    (0, 0x100),
                    (0, 0x104),
                    (6, 1),
                    (6, 0x31),
                    (7, 0x2000),
                    (0, 0x124),
                    (3, 0x2000),
                    (3, 0x2001),
                    (1, 0x1000),
                    (7, 0x6000),
                    (0x1e, 0x2000),
                    (0x19, 0xfe6c),
                    (0xa, 0x40),
                ],
            ),
            (
                33,
                &[
                    (0, 0x100),
                    (0, 0x104),
                    (6, 1),
                    (6, 0x31),
                    (7, 0x2000),
                    (0, 0x124),
                    (3, 0x2000),
                    (3, 0x2001),
                    (1, 0x1000),
                    (7, 0x6000),
                    (0x1e, 0x2000),
                    (0x19, 0xfe6c),
                    (0xa, 0x40),
                ],
            ),
            (34, &[(9, 0x80), (0x19, 0x224), (0, 4), (0xc, 0x200)]),
            (
                35,
                &[
                    (6, 0x20),
                    (8, 2),
                    (9, 0x80),
                    (0x19, 0x224),
                    (0, 8),
                    (0xc, 0x200),
                ],
            ),
            (
                36,
                &[
                    (6, 0x20),
                    (8, 2),
                    (9, 0x80),
                    (0x19, 0x224),
                    (0, 8),
                    (0xc, 0x200),
                ],
            ),
            (
                38,
                &[
                    (6, 0x20),
                    (0xf, 0x5200),
                    (0x19, 0x224),
                    (0, 8),
                    (0xc, 0x200),
                ],
            ),
            (40, &[(0, 0), (0xc, 0x820), (0x1e, 1), (0x19, 0)]),
            (
                42,
                &[
                    (0, 0),
                    (0xc, 0x820),
                    (0x19, 0x7c00),
                    (0x1e, 0x20eb),
                    (0xd, 0x1666),
                    (0, 0x10a3),
                    (6, 0xf050),
                    (4, 0x10),
                    (0x1d, 0),
                ],
            ),
            (
                43,
                &[
                    (0, 0),
                    (0xc, 0x820),
                    (0x19, 0x7c00),
                    (0x1e, 0x20eb),
                    (0xd, 0x1666),
                    (0, 0x10a3),
                    (6, 0xf050),
                    (4, 0x10),
                    (0x1d, 0),
                ],
            ),
            (
                44,
                &[
                    (0, 0),
                    (0xc, 0x820),
                    (0x1e, 1),
                    (0x19, 0),
                    (0x1e, 0x2001),
                    (0xd, 0x200),
                    (0, 0x80),
                    (6, 0x10),
                    (4, 0x10),
                    (0x1d, 0x4000),
                ],
            ),
            (
                46,
                &[
                    (0x1e, 1),
                    (0x1d, 0x800),
                    (5, 0x2089),
                    (6, 0x5881),
                    (4, 0x854a),
                    (1, 0x68b),
                ],
            ),
            (
                48,
                &[
                    (0x1e, 1),
                    (0x1d, 0x800),
                    (5, 0x2089),
                    (6, 0x5881),
                    (4, 0x854a),
                    (1, 0x68b),
                ],
            ),
            (51, &[(0, 0x80), (0xd, 0x200), (0x19, 0), (0x1e, 0x2000)]),
            // Linux's EPHY accessor masks offset 0x59 to 0x19.
            (52, &[(0x19, 0x1100), (0x19, 0x1100)]),
        ];
        for &(ver, expected) in cases {
            if !hw_config_ported(ver) {
                return TestResult::Fail("missing gigabit revision dispatch");
            }
            let Ok(r) = run(ver) else {
                return TestResult::Fail("revision MAC program failed");
            };
            let actual: Vec<_> = r
                .log
                .iter()
                .filter_map(|a| match a {
                    Access::Ephy(reg, val) => Some((*reg, *val)),
                    _ => None,
                })
                .collect();
            if actual != expected {
                return TestResult::Fail("revision EPHY write sequence differs from Linux");
            }
            let Some(enable) = r.position(Access::Bar(0x37, 1, 0x0c)) else {
                return TestResult::Fail("revision did not enable primed TX/RX rings");
            };
            if r.log
                .iter()
                .enumerate()
                .any(|(i, a)| matches!(a, Access::Ephy(..) | Access::MacFirmware) && i >= enable)
            {
                return TestResult::Fail("revision work ran after TX/RX enable");
            }
            if r.peek(0x50, 1) != 0 || r.peek(0x3c, 2) != 0x2f {
                return TestResult::Fail("revision did not lock config and arm interrupts");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_all_revision_ephy_programs);

    fn smoke_r8169_revision_clock_and_legacy_quirks() -> TestResult {
        for ver in [18, 19, 20, 21, 22, 25, 26, 31, 32, 33, 34, 35, 36, 38] {
            let Ok(r) = run(ver) else {
                return TestResult::Fail("legacy revision setup failed");
            };
            if r.matching(|a| matches!(a, Access::ClockRequest(_))) != [Access::ClockRequest(false)]
            {
                return TestResult::Fail("legacy PCI CLKREQ disable missing or repeated");
            }
        }
        let Ok(d4) = run(28) else {
            return TestResult::Fail("D4 setup failed");
        };
        if d4.matching(|a| matches!(a, Access::ClockRequest(_))) != [Access::ClockRequest(true)] {
            return TestResult::Fail("D4 PCI CLKREQ enable missing");
        }
        let Ok(c1) = run(19) else {
            return TestResult::Fail("C1 setup failed");
        };
        let Ok(cp3) = run(24) else {
            return TestResult::Fail("CP3 setup failed");
        };
        if c1.peek(0xd1, 1) != 0x1e || cp3.peek(0xd1, 1) != 0x20 {
            return TestResult::Fail("C1/CP3 DBG_REG workarounds differ from Linux");
        }
        let Ok(e1) = run(32) else {
            return TestResult::Fail("E1 setup failed");
        };
        let fifo = e1.matching(|a| matches!(a, Access::Bar(0xf0, 4, _)));
        if fifo != [Access::Bar(0xf0, 4, 1 << 29), Access::Bar(0xf0, 4, 0)] {
            return TestResult::Fail("E1 TX FIFO reset pulse missing");
        }
        // Confirm masked EPHY writes preserve bits unrelated to the workaround.
        let mut r = Fake8168::new(0);
        r.set_ephy(2, 0xa855);
        // SAFETY: register model.
        let result =
            narf_scheduler::block_on_spin(unsafe { hw_start(&mut r, &config(18), None, platform) });
        if result.is_err() || r.ephy(2) != 0xb055 {
            return TestResult::Fail("CP1 EPHY workaround overwrote unrelated bits");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/r8169",
        smoke_r8169_revision_clock_and_legacy_quirks
    );

    fn smoke_r8169_revision_fifo_and_power_programs() -> TestResult {
        // Linux's E2/F distinction: b8 is a full-dword write; d0 differs.
        for (ver, d0) in [(34, 0x07ff_0060), (35, 0x60), (36, 0x60), (38, 0x60)] {
            let Ok(r) = run(ver) else {
                return TestResult::Fail("E/F setup failed");
            };
            if r.eri(0, 0xc8) != 0x0010_0002
                || r.eri(0, 0xe8) != 0x0010_0006
                || r.eri(0, 0xcc) != 0x50
                || r.eri(0, 0xd0) != d0
                || r.peek(0xf0, 4) & (1 << 22) == 0
                || r.peek(0xd0, 1) & 0x40 == 0
            {
                return TestResult::Fail("E/F FIFO or PFM/PWM setup mismatch");
            }
            if !r.log.contains(&Access::Eri(0, 0xb8, 0xf, 0)) {
                return TestResult::Fail("E/F b8 write lost its byte mask");
            }
        }
        for ver in [40, 42, 43] {
            let Ok(r) = run(ver) else {
                return TestResult::Fail("G setup failed");
            };
            if r.eri(0, 0xc8) != 0x0008_0002
                || r.eri(0, 0xe8) != 0x0010_0006
                || r.eri(0, 0xcc) != 0x38
                || r.eri(0, 0xd0) != 0x48
                || r.eri(0, 0x2f8) != 0x1d8f
            {
                return TestResult::Fail("G FIFO/pause/RX setup mismatch");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/r8169",
        smoke_r8169_revision_fifo_and_power_programs
    );

    fn smoke_r8169_h_and_8117_measured_saw_counter() -> TestResult {
        for ver in [46, 48, 52] {
            let mut r = Fake8168::new(0);
            r.set_phy_ocp(0xc426, 1000);
            r.set_mac_ocp(0xd412, 0xa123);
            // SAFETY: register model with a literal measurement from the reference formula.
            let result = narf_scheduler::block_on_spin(unsafe {
                hw_start(&mut r, &config(ver), None, platform)
            });
            if result.is_err() || r.mac_ocp(0xd412) != 0xae80 || r.mac_ocp(0xd420) != 0x47f {
                return TestResult::Fail("H/8117 measured timer calibration mismatch");
            }
            let expected_e052 = if ver == 52 { 9 } else { 0x8008 };
            if r.mac_ocp(0xe052) != expected_e052 {
                return TestResult::Fail("H/8117 e052 programs were conflated");
            }
            if ver == 52 {
                let fw = r.position(Access::MacFirmware);
                let tail = r.position(Access::MacOcp(0xc09e, 0));
                let enable = r.position(Access::Bar(0x37, 1, 0x0c));
                if !matches!((tail,fw,enable), (Some(a),Some(b),Some(c)) if a < b && b < c) {
                    return TestResult::Fail("RTL8117 MAC firmware order mismatch");
                }
            }
            let Ok(zero) = run(ver) else {
                return TestResult::Fail("zero SAW count setup failed");
            };
            if zero
                .log
                .iter()
                .any(|a| matches!(a, Access::MacOcp(0xd412, _)))
            {
                return TestResult::Fail("zero SAW count triggered division/programming");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/r8169",
        smoke_r8169_h_and_8117_measured_saw_counter
    );

    fn smoke_r8169_8411b_external_mac_patch() -> TestResult {
        let Ok(r) = run(44) else {
            return TestResult::Fail("RTL8411B external patch setup failed");
        };
        let words: Vec<_> = r
            .log
            .iter()
            .filter_map(|a| match a {
                Access::MacOcp(addr, word) if (0xf800..0xf8de).contains(addr) => {
                    Some((*addr, *word))
                }
                _ => None,
            })
            .collect();
        if words.len() != 111
            || words.first() != Some(&(0xf800, 0))
            || words.last() != Some(&(0xf8dc, 110))
        {
            return TestResult::Fail("RTL8411B patch word count/address/endianness mismatch");
        }
        let clear = r.position(Access::MacOcp(0xfc26, 0));
        let last = r.position(Access::MacOcp(0xf8dc, 110));
        let activate = r.position(Access::MacOcp(0xfc26, 0x8000));
        let entry = r.position(Access::MacOcp(0xfc36, 0x012d));
        let enable = r.position(Access::Bar(0x37, 1, 0x0c));
        if !matches!((clear,last,activate,entry,enable), (Some(a),Some(b),Some(c),Some(d),Some(e)) if a < b && b < c && c < d && d < e)
        {
            return TestResult::Fail("RTL8411B patch activation order mismatch");
        }
        for size in [0, 1, 221, 223, 224] {
            let mut bad = Fake8168::new(0);
            let bytes = alloc::vec![0;size];
            // SAFETY: register model; malformed bytes must be refused before any access.
            let result = narf_scheduler::block_on_spin(unsafe {
                hw_start(&mut bad, &config(44), Some(&bytes), platform)
            });
            if result != Err(HwConfigError::InvalidMacPatch) || !bad.log.is_empty() {
                return TestResult::Fail("malformed RTL8411B patch touched hardware");
            }
        }
        let mut absent = Fake8168::new(0);
        // SAFETY: register model; absent asset must not enable the device.
        let result = narf_scheduler::block_on_spin(unsafe {
            hw_start(&mut absent, &config(44), None, platform)
        });
        if result != Err(HwConfigError::MissingMacPatch) || !absent.log.is_empty() {
            return TestResult::Fail("missing RTL8411B patch touched hardware");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_8411b_external_mac_patch);

    fn smoke_r8169_revision_failures_keep_dma_disabled() -> TestResult {
        for ver in [0, 7, 29, 30, 37, 39, 61, 80] {
            let mut r = Fake8168::new(0);
            // SAFETY: register model.
            let result = narf_scheduler::block_on_spin(unsafe {
                hw_start(&mut r, &config(ver), None, platform)
            });
            if hw_config_ported(ver)
                || result != Err(HwConfigError::UnsupportedRevision)
                || !r.log.is_empty()
            {
                return TestResult::Fail("non-gigabit revision admitted by RTL8168 dispatch");
            }
        }
        let mut pci = Fake8168::new(0);
        // SAFETY: register model with a failed PCI operation.
        let result = narf_scheduler::block_on_spin(unsafe {
            hw_start(&mut pci, &config(18), None, |_, _| {
                Err(HwConfigError::PciConfiguration)
            })
        });
        if result != Err(HwConfigError::PciConfiguration)
            || pci.peek(0x50, 1) != 0
            || pci.peek(0x37, 1) & 0x0c != 0
            || pci.peek(0x3c, 2) != 0
        {
            return TestResult::Fail("failed PCI setup enabled DMA/IRQs or left config unlocked");
        }
        let mut phy = Fake8168::new(0);
        phy.phy_ready = false;
        // SAFETY: register model with a timed-out PHY measurement.
        let result = narf_scheduler::block_on_spin(unsafe {
            hw_start(&mut phy, &config(46), None, platform)
        });
        if result != Err(HwConfigError::Phy(crate::phy_access::PhyError::OcpTimeout))
            || phy.peek(0x50, 1) != 0
            || phy.peek(0x37, 1) & 0x0c != 0
            || phy.peek(0x3c, 2) != 0
        {
            return TestResult::Fail(
                "failed PHY measurement enabled DMA/IRQs or left config unlocked",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/r8169",
        smoke_r8169_revision_failures_keep_dma_disabled
    );
}
