// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2015 Broadcom Corporation
// Linux sources for portions of this file:
// - drivers/char/hw_random/iproc-rng200.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/char/hw_random/iproc-rng200.c
//   Original authors: Broadcom Corporation
// - arch/arm/boot/dts/broadcom/bcm2711.dtsi (GPL-2.0)
//   Node shapes and values mirrored in the fixture tests.
// Modified for NARF. Attribution updated 2026-12-13; registered with
// the hwrng core (drivers/char/hw_random/core.c shape) 2026-12-15;
// SPDX corrected to the upstream file's GPL-2.0-only and its
// copyright line added 2026-12-15.

//! Broadcom iProc RNG200 (`iproc-rng200.c`), the BCM2711 (Pi 4)
//! hardware RNG at `rng@7e104000` (`brcm,bcm2711-rng200`,
//! `reg = <0x7e104000 0x28>`; CPU `0xfe104000` through the `/soc`
//! ranges). The BCM2711 RNG is incompatible with the older
//! `brcm,bcm2835-rng`; that compatible is deliberately not
//! claimed.
//!
//! ## Register map (pinned to `iproc-rng200.c`)
//!
//! | Register | Offset | Pinned fact |
//! |----------|--------|-------------|
//! | RNG_CTRL | +0x00 | RBGEN field mask 0x1fff; enable 1, disable 0 |
//! | RNG_SOFT_RESET | +0x04 | bit 0 |
//! | RBG_SOFT_RESET | +0x08 | bit 0 |
//! | RNG_INT_STATUS | +0x18 | master-fail lockout bit 31, startup-transitions bit 17, NIST-fail bit 5, total-bits bit 0 |
//! | RNG_FIFO_DATA | +0x20 | one random word per read |
//! | RNG_FIFO_COUNT | +0x24 | words available, mask 0xff |
//!
//! Init is Linux's: set RBGEN enable in CTRL. Read is Linux's
//! loop with the wait policy made explicit and bounded by the
//! caller: check the fail bits (master-fail lockout / NIST fail)
//! and restart the block at most once per read, drain FIFO words
//! while the count is nonzero, and stop when the buffer fills or
//! a caller-supplied spin budget runs out; exhaustion returns what
//! was read (possibly zero). A waiting read through the hwrng core
//! sleeps for more words, up to a second of idle time, as Linux's
//! does.
//!
//! ## Trust: through the hwrng core
//!
//! The probed device registers with the hwrng core
//! (`narf_crypto::hwrng`) as `iproc-rng200`, Linux's name, at the
//! default quality (Linux sets none). The core runs [`Rng200::init`]
//! when the source becomes current and [`Rng200::cleanup`] when it
//! stops being current, serves it on `/dev/hwrng`, and its feeder
//! credits the bytes to the CSPRNG pool after the SP 800-90B
//! continuous tests the core applies to every device source. On a
//! Pi 4 (Cortex-A72: no RNDR) this is the only hardware entropy
//! source, so the pool seeds from it as the labelled `HwRng` class
//! (`narf_filesystem::csprng`), never as seed-grade key material.
//! The device also stays in this crate's provider slot
//! ([`provider`]).

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

/// `of_match_table` rows claimed here: the BCM2711 row of
/// `iproc_rng200_of_match`. The STB rows (`brcm,bcm7211-rng200`
/// etc.) are not Pi hardware and are not claimed.
pub const DT_COMPATIBLE: [&str; 1] = ["brcm,bcm2711-rng200"];

const RNG_CTRL: u64 = 0x00;
const RNG_CTRL_RBGEN_MASK: u32 = 0x0000_1fff;
const RNG_CTRL_RBGEN_ENABLE: u32 = 1;
const RNG_CTRL_RBGEN_DISABLE: u32 = 0;
const RNG_SOFT_RESET: u64 = 0x04;
const RBG_SOFT_RESET: u64 = 0x08;
const SOFT_RESET_BIT: u32 = 1;
const RNG_INT_STATUS: u64 = 0x18;
const INT_MASTER_FAIL_LOCKOUT: u32 = 1 << 31;
const INT_NIST_FAIL: u32 = 1 << 5;
const RNG_FIFO_DATA: u64 = 0x20;
const RNG_FIFO_COUNT: u64 = 0x24;
const FIFO_COUNT_MASK: u32 = 0xff;

/// One parsed DT RNG node, `reg` translated to a CPU physical
/// address through ancestor `ranges`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DtRng {
    pub reg: u64,
    pub reg_size: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    NotOurs,
    BadReg,
}

fn path_string(path: &fdt::Path<'_>) -> String {
    let mut out = String::new();
    for i in 0..usize::from(path.depth()) {
        out.push('/');
        out.push_str(path.segment(i).unwrap_or(""));
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// Parse the RNG node at `path` (the bus DT-match probe
/// contract: whole blob + node path).
pub fn parse_node(blob: &[u8], path: &str) -> Result<DtRng, DtError> {
    let mut found: Option<Result<DtRng, DtError>> = None;
    fdt::walk_with_translation(blob, |node_path, props, cells, translator| {
        if found.is_some() || path_string(node_path) != path {
            return;
        }
        found = Some(parse_props(props, cells, translator));
    });
    found.unwrap_or(Err(DtError::NotOurs))
}

fn parse_props(
    props: fdt::PropIter<'_>,
    cells: fdt::Cells,
    translator: &fdt::Translator<'_>,
) -> Result<DtRng, DtError> {
    if fdt::node_status(props) != fdt::Status::Okay {
        return Err(DtError::NotOurs);
    }
    let mut ours = false;
    let mut reg = None;
    for (name, value) in props {
        match name {
            "compatible" => {
                if fdt::compatible_matches(value, DT_COMPATIBLE[0]) {
                    ours = true;
                }
            }
            "reg" => reg = translator.translate_reg(cells, value, 0),
            _ => {}
        }
    }
    if !ours {
        return Err(DtError::NotOurs);
    }
    // The window must cover RNG_FIFO_COUNT (+0x24, 4 bytes).
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= RNG_FIFO_COUNT + 4)
        .ok_or(DtError::BadReg)?;
    Ok(DtRng { reg, reg_size })
}

/// 32-bit MMIO backend. Production is the ioremapped window; the
/// fixture is a register/FIFO model.
pub trait Mmio32: Send + Sync + core::fmt::Debug {
    fn read32(&self, offset: u64) -> u32;
    fn write32(&self, offset: u64, value: u32);
}

/// Production backend over an ioremapped DT window.
#[derive(Debug)]
pub struct RealMmio {
    region: narf_bus::MmioRegion,
}

impl RealMmio {
    /// # Safety
    /// `region` must be this RNG's exclusively-owned register
    /// window, as described by its DT node.
    pub unsafe fn new(region: narf_bus::MmioRegion) -> Self {
        Self { region }
    }
}

impl Mmio32 for RealMmio {
    fn read32(&self, offset: u64) -> u32 {
        // SAFETY: offsets are the pinned RNG registers, inside
        // the window parse_node validated; the probe owns the
        // node exclusively (bus DT-match binds it at most once).
        // FIFO_DATA reads pop the FIFO: that is the read path's
        // whole purpose, and only `read` issues them.
        unsafe { self.region.read32(offset) }
    }
    fn write32(&self, offset: u64, value: u32) {
        // SAFETY: same ownership.
        unsafe { self.region.write32(offset, value) }
    }
}

/// The RNG200 device.
#[derive(Debug)]
pub struct Rng200<I: Mmio32> {
    io: I,
}

impl<I: Mmio32> Rng200<I> {
    pub fn new(io: I) -> Self {
        Self { io }
    }

    fn set_enable(&self, enable: bool) {
        let mut val = self.io.read32(RNG_CTRL);
        val &= !RNG_CTRL_RBGEN_MASK;
        val |= if enable {
            RNG_CTRL_RBGEN_ENABLE
        } else {
            RNG_CTRL_RBGEN_DISABLE
        };
        self.io.write32(RNG_CTRL, val);
    }

    /// Linux `iproc_rng200_init`: enable the RBG.
    pub fn init(&self) {
        self.set_enable(true);
    }

    /// Linux `iproc_rng200_cleanup`: disable the RBG.
    pub fn cleanup(&self) {
        self.set_enable(false);
    }

    /// Linux `iproc_rng200_restart`: disable, clear interrupt
    /// status, pulse both soft resets, re-enable.
    fn restart(&self) {
        self.set_enable(false);
        self.io.write32(RNG_INT_STATUS, 0xffff_ffff);
        let val = self.io.read32(RBG_SOFT_RESET) | SOFT_RESET_BIT;
        self.io.write32(RBG_SOFT_RESET, val);
        let val = self.io.read32(RNG_SOFT_RESET) | SOFT_RESET_BIT;
        self.io.write32(RNG_SOFT_RESET, val);
        let val = self.io.read32(RNG_SOFT_RESET) & !SOFT_RESET_BIT;
        self.io.write32(RNG_SOFT_RESET, val);
        let val = self.io.read32(RBG_SOFT_RESET) & !SOFT_RESET_BIT;
        self.io.write32(RBG_SOFT_RESET, val);
        self.set_enable(true);
    }

    /// Fill as much of `out` as the FIFO yields within
    /// `spin_budget` empty polls; returns bytes written. A
    /// fail-status restarts the block at most once per call
    /// (Linux `MAX_RESETS_PER_READ`); a second fail returns what
    /// was read. Words are stored little-endian, matching
    /// Linux's `*(uint32_t *)buf` on this little-endian SoC; a
    /// trailing partial word consumes a whole FIFO word, also
    /// as Linux does.
    pub fn read(&self, out: &mut [u8], spin_budget: u32) -> usize {
        let mut done = 0usize;
        let mut resets = 0u32;
        let mut spins = 0u32;
        while done < out.len() {
            let status = self.io.read32(RNG_INT_STATUS);
            if status & (INT_MASTER_FAIL_LOCKOUT | INT_NIST_FAIL) != 0 {
                if resets >= 1 {
                    return done;
                }
                self.restart();
                resets += 1;
                continue;
            }
            if self.io.read32(RNG_FIFO_COUNT) & FIFO_COUNT_MASK == 0 {
                if spins >= spin_budget {
                    return done;
                }
                spins += 1;
                core::hint::spin_loop();
                continue;
            }
            spins = 0;
            let word = self.io.read32(RNG_FIFO_DATA).to_le_bytes();
            let take = (out.len() - done).min(4);
            out[done..done + take].copy_from_slice(&word[..take]);
            done += take;
        }
        done
    }
}

/// The hwrng source name (Linux `priv->rng.name`).
pub const HWRNG_NAME: &str = "iproc-rng200";

/// Longest wait for the FIFO in a waiting read (Linux
/// `MAX_IDLE_TIME`, one second of idle time).
const MAX_IDLE_MS: u64 = 1_000;

impl<I: Mmio32> Rng200<I> {
    /// Whether a read can make progress: FIFO words are queued, or a
    /// fail status asks for a restart.
    fn ready(&self) -> bool {
        self.io.read32(RNG_FIFO_COUNT) & FIFO_COUNT_MASK != 0
            || self.io.read32(RNG_INT_STATUS) & (INT_MASTER_FAIL_LOCKOUT | INT_NIST_FAIL) != 0
    }

    /// The hwrng read (Linux `iproc_rng200_read`): drain the FIFO;
    /// with `wait`, wait for more words, up to [`MAX_IDLE_MS`] of
    /// idle time each, until `out` is full or the block stops
    /// delivering (a fail that a restart does not clear).
    pub fn hwrng_read(&self, out: &mut [u8], wait: bool) -> usize {
        let mut done = self.read(out, 0);
        while wait && done < out.len() {
            if !narf_crypto::hwrng::wait_until(&mut || self.ready(), MAX_IDLE_MS) {
                break;
            }
            let n = self.read(&mut out[done..], 0);
            if n == 0 {
                break;
            }
            done += n;
        }
        done
    }

    /// [`Self::hwrng_read`], asleep while the FIFO is empty (Linux
    /// `iproc_rng200_read`'s `usleep_range`).
    async fn hwrng_read_sleeping(&self, out: &mut [u8], wait: bool) -> usize {
        let mut done = self.read(out, 0);
        while wait && done < out.len() {
            if !narf_crypto::hwrng::sleep_until_ready(&mut || self.ready(), MAX_IDLE_MS).await {
                break;
            }
            let n = self.read(&mut out[done..], 0);
            if n == 0 {
                break;
            }
            done += n;
        }
        done
    }
}

impl<I: Mmio32> narf_crypto::hwrng::HwRng for Rng200<I> {
    fn read(&self, buf: &mut [u8], wait: bool) -> Result<usize, narf_crypto::hwrng::HwRngError> {
        Ok(self.hwrng_read(buf, wait))
    }

    fn read_sleeping<'a>(
        &'a self,
        buf: &'a mut [u8],
        wait: bool,
    ) -> narf_crypto::hwrng::HwRngRead<'a> {
        Box::pin(async move { Ok(self.hwrng_read_sleeping(buf, wait).await) })
    }

    fn init(&self) -> Result<(), narf_crypto::hwrng::HwRngError> {
        Rng200::init(self);
        Ok(())
    }

    fn cleanup(&self) {
        Rng200::cleanup(self);
    }
}

/// The probed provider, if any (also registered with the hwrng
/// core, see the module docs).
static PROVIDER: IrqSafeSpinLock<Option<Arc<Rng200<RealMmio>>>> = IrqSafeSpinLock::new(None);

/// The registered RNG200 provider.
pub fn provider() -> Option<Arc<Rng200<RealMmio>>> {
    PROVIDER.lock().clone()
}

/// Register the DT match. Called from this crate's
/// `rng200-bcm2711` `Stage::Subsys` initcall; the
/// `Stage::Device` `probe_all_dt` walk binds enabled nodes.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "iproc-rng200",
        compatible: &DT_COMPATIBLE,
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    use core::fmt::Write as _;
    let dt = parse_node(blob, path).map_err(|e| match e {
        DtError::NotOurs => narf_bus::ProbeError::NotForThisDriver,
        DtError::BadReg => narf_bus::ProbeError::BadDevice,
    })?;
    // SAFETY: the DT node is this driver's exclusive claim (the
    // bus DT-match registry binds a node at most once) and `reg`
    // is the firmware-described register window.
    let region = unsafe {
        narf_memory::ioremap::ioremap(dt.reg, dt.reg_size, narf_memory::ioremap::MmioAttrs::Device)
    }
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let mmio = narf_bus::MmioRegion {
        phys: narf_memory::PhysAddr::new(dt.reg),
        virt: region.va(),
        len: dt.reg_size,
        kind: narf_bus::BarKind::Mmio32 {
            prefetchable: false,
        },
    };
    // SAFETY: mmio is the exclusively-claimed window above.
    let dev = narf_lib::sync::shared_arc(Rng200::new(unsafe { RealMmio::new(mmio) }));
    *PROVIDER.lock() = Some(dev.clone());
    // The core enables the RBG (`init`) when the source becomes
    // current (Linux `devm_hwrng_register`).
    let registered = narf_crypto::hwrng::register(HWRNG_NAME, 0, dev);
    let _ = writeln!(
        narf_console::Writer,
        "  iproc-rng200: {} @ {:#x} (hwrng source {}{})",
        path,
        dt.reg,
        HWRNG_NAME,
        if registered.is_ok() {
            ""
        } else {
            ": registration failed"
        },
    );
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "bcm2711_rng200_tests.rs"]
mod tests;
