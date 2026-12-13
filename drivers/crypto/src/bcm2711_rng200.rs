// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/char/hw_random/iproc-rng200.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/char/hw_random/iproc-rng200.c
//   Original authors: Broadcom Corporation
// - arch/arm/boot/dts/broadcom/bcm2711.dtsi (GPL-2.0)
//   Node shapes and values mirrored in the fixture tests.
// Modified for NARF. Attribution updated 2026-12-13.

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
//! a caller-supplied spin budget runs out. Linux waits up to a
//! second of idle time with sleeps; NARF's entropy consumers are
//! fail-closed and must not park unboundedly in a driver, so the
//! budget is a parameter and exhaustion returns what was read
//! (possibly zero) rather than blocking.
//!
//! ## Trust: deliberately NOT wired into the CSPRNG pool yet
//!
//! The pool's seed ladder (`narf_filesystem::csprng`) has named
//! trust classes — seed-grade architectural, conditioned RDRAND,
//! host-provided virtio-rng — and a new hardware source needs a
//! class decision plus health-test discipline (SP 800-90B, as
//! `narf_crypto::entropy` applies to RNDR/RDSEED) before its
//! bytes may seed anything. That decision is not this slice's to
//! smuggle in. This driver therefore registers the probed device
//! in this crate's provider slot ([`provider`]) and exposes
//! [`Rng200::read`]; nothing consumes it for key material or
//! pool seeding yet. On a Pi 4 (Cortex-A72: no RNDR) this is the
//! only hardware entropy source, so the follow-up matters — it
//! is the named remainder of #3573, not an oversight.

extern crate alloc;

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

/// The probed provider, if any. See the module docs for why
/// nothing seeds from it yet.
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
    let dev = Arc::new(Rng200::new(unsafe { RealMmio::new(mmio) }));
    dev.init();
    let _ = writeln!(
        narf_console::Writer,
        "  iproc-rng200: {} @ {:#x} (provider registered; pool seeding not wired)",
        path,
        dt.reg,
    );
    *PROVIDER.lock() = Some(dev);
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "bcm2711_rng200_tests.rs"]
mod tests;
