// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/mmc/host/sdhci-iproc.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/mmc/host/sdhci-iproc.c
//   Original authors: Broadcom
// - arch/arm/boot/dts/broadcom/bcm2711.dtsi, bcm283x.dtsi (GPL-2.0)
//   Node shapes and values mirrored in the fixture tests.
// Modified for NARF. Attribution updated 2026-12-12.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Devicetree platform probe for the Broadcom iProc SDHCI hosts
//! (Raspberry Pi 4 SD-card root, roadmap item 11).
//!
//! Linux binds these nodes through `sdhci-iproc.c`
//! (`sdhci_iproc_of_match`): `brcm,bcm2711-emmc2` is the Pi 4's
//! SD-card controller (`mmc@7e340000` under `emmc2bus`, whose
//! `ranges` map the bus address to the CPU address `0xfe340000`),
//! and `brcm,bcm2835-sdhci` is the legacy Arasan host
//! (`mmc@7e300000` in `/soc`, CPU `0xfe300000`) — on a Pi 4 that
//! node drives the Wi-Fi SDIO function, not the SD slot. This
//! storage driver therefore binds `bcm2835-sdhci` only when no
//! enabled `bcm2711-emmc2` node exists (pre-Pi-4 boards, where it
//! is the SD slot); with EMMC2 present it declines the node to the
//! SDIO stack (#2984) instead of stealing the Wi-Fi host.
//!
//! Both hosts are 32-bit-only register buses in Linux
//! (`sdhci_iproc_32only_ops` / `sdhci_iproc_bcm2711_ops`):
//! [`Iproc32Transport`] synthesizes the core's 8/16-bit accesses
//! from 32-bit ones, shadows TRANSFER_MODE and BLOCK_SIZE/COUNT
//! until COMMAND, and delays four SD clocks after each write at
//! or below 400 kHz — the same discipline the SDIO crate's
//! `sdhci::port::Ported` applies to its aperture.
//!
//! What this slice does not do, by design:
//! - Clock rate: `clocks` is parsed and required (phandle +
//!   specifier resolved through the provider's `#clock-cells`)
//!   and the probe resolves it through the clock framework
//!   (#1052), prepare/enabling it for the life of the host when
//!   a provider is registered. On the Pi 4 the provider is the
//!   CPRMAN provider registers, resolution can defer: the core
//!   derives its divider from the CAPABILITIES
//!   base clock, which EMMC2 reports, and the firmware leaves
//!   the CPRMAN clock running, as it does for the PL011
//!   console. No clock rate is invented either way.
//! - DMA: the EMMC2 host is admitted inside its bus
//!   `dma-ranges` window (Pi 4: CPU RAM `[0, 1 GiB)` at bus
//!   offset `0xc0000000`, firmware-rewritten per SoC revision —
//!   parsed from the tree, never hardcoded): allocations are
//!   masked to the window, verified inside it, and programmed
//!   at translated bus addresses, with PIO fallback when no
//!   buffer can be placed in the window. A host without a
//!   parsed window, and the legacy Arasan host, stay PIO-only.
//! - Interrupts: resolved through the interrupt-parent chain,
//!   bound `IRQF_NO_AUTOEN` while bring-up polls, then unmasked
//!   (signal enables, then the GIC line) for IRQ-driven
//!   completion: the handler clears the level source and
//!   latches status for the core's waiters (see
//!   [`super::IrqState`]). A bind failure leaves the host
//!   polled, exactly as the PCI probe. Card detect stays
//!   level-polled (Present State is authoritative). The legacy
//!   Arasan host's two-cell BCM2835 intc specifier does not
//!   resolve to a GIC SPI; it binds through the ARMCTRL cascade
//!   (`bcm2835_intc::request_child`, NO_AUTOEN) instead and
//!   stays polled while the child line is masked.

use narf_firmware_fdt as fdt;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

use super::{
    publish_installed, DmaConstraint, IrqState, MmioTransport, Sdhci, SdhciTransport, CONTROLLER,
    REG_BLOCK_COUNT, REG_BLOCK_SIZE, REG_COMMAND, REG_TRANSFER_MODE,
};

/// `sdhci_iproc_of_match` rows this storage driver claims, in
/// Linux table order.
pub const DT_COMPATIBLE: [&str; 2] = ["brcm,bcm2835-sdhci", "brcm,bcm2711-emmc2"];

/// Which iProc host a node is (`bcm2835_data` vs `bcm2711_data`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HostKind {
    Bcm2835,
    Bcm2711Emmc2,
}

impl HostKind {
    fn of_compatible(compatible: &str) -> Option<Self> {
        match compatible {
            "brcm,bcm2835-sdhci" => Some(Self::Bcm2835),
            "brcm,bcm2711-emmc2" => Some(Self::Bcm2711Emmc2),
            _ => None,
        }
    }
}

/// One parsed DT host node, with `reg` already translated to a CPU
/// physical address through ancestor `ranges`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DtHost {
    pub kind: HostKind,
    pub reg: u64,
    pub reg_size: u64,
    /// Raw `interrupts` specifier cells (GIC: `<0 126 4>` for
    /// EMMC2; legacy BCM2835 intc: `<2 30>` for the Arasan host).
    pub interrupts: [u32; 3],
    pub interrupt_cells: usize,
    /// `clocks` provider phandle and first specifier cell
    /// (`BCM2711_CLOCK_EMMC2` / `BCM2835_CLOCK_EMMC` in Linux).
    pub clock_phandle: u32,
    pub clock_specifier: u32,
    /// `vmmc-supply` provider phandle (card power rail, #1053),
    /// when the node declares one.
    pub vmmc_supply: Option<u32>,
    /// `vqmmc-supply` provider phandle (I/O signalling rail,
    /// #1053), when the node declares one. Its voltage follows
    /// the 1.8 V signalling switch.
    pub vqmmc_supply: Option<u32>,
    /// `broken-cd`: no card-detect pin (Pi 4 EMMC2).
    pub broken_cd: bool,
    pub bus_width: Option<u32>,
    /// The bus `dma-ranges` window governing this host's DMA
    /// (nearest ancestor declaring it), if any.
    pub dma_range: Option<fdt::DmaRange>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    NotOurs,
    BadReg,
    BadInterrupts,
    BadClocks,
}

fn cells_of(value: &[u8]) -> impl Iterator<Item = u32> + '_ {
    value
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
}

fn clock_cells(blob: &[u8], phandle: u32) -> Option<u32> {
    let mut out = None;
    fdt::for_phandle(blob, phandle, |_, props, _| {
        out = fdt::prop_u32(props, "#clock-cells");
    });
    out
}

/// Parse the host node at `path` (the bus DT-match probe contract:
/// whole blob + node path).
pub fn parse_node(blob: &[u8], path: &str) -> Result<DtHost, DtError> {
    let mut found: Option<Result<DtHost, DtError>> = None;
    fdt::walk_with_translation(blob, |node_path, props, cells, translator| {
        if found.is_some() {
            return;
        }
        let mut full = alloc::string::String::new();
        for i in 0..node_path.depth() as usize {
            full.push('/');
            full.push_str(node_path.segment(i).unwrap_or(""));
        }
        if full != path {
            return;
        }
        found = Some(parse_props(blob, props, cells, translator).map(|mut host| {
            host.dma_range = translator.dma_range();
            host
        }));
    });
    found.unwrap_or(Err(DtError::NotOurs))
}

fn parse_props(
    blob: &[u8],
    props: fdt::PropIter<'_>,
    cells: fdt::Cells,
    translator: &fdt::Translator<'_>,
) -> Result<DtHost, DtError> {
    if fdt::node_status(props) != fdt::Status::Okay {
        return Err(DtError::NotOurs);
    }
    let mut kind = None;
    let mut reg = None;
    let mut interrupts = None;
    let mut clocks = None;
    let mut broken_cd = false;
    let mut bus_width = None;
    let mut vmmc_supply = None;
    let mut vqmmc_supply = None;
    for (name, value) in props {
        match name {
            "compatible" => {
                fdt::for_each_compatible_string(value, |c| {
                    if kind.is_none() {
                        kind = HostKind::of_compatible(c);
                    }
                });
            }
            "reg" => reg = translator.translate_reg(cells, value, 0),
            "interrupts" => interrupts = Some(value),
            "clocks" => clocks = Some(value),
            "broken-cd" => broken_cd = true,
            "vmmc-supply" => {
                vmmc_supply = narf_regulator::dt_supply_phandle([("vmmc-supply", value)], "vmmc")
            }
            "vqmmc-supply" => {
                vqmmc_supply = narf_regulator::dt_supply_phandle([("vqmmc-supply", value)], "vqmmc")
            }
            "bus-width" if value.len() >= 4 => {
                bus_width = Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
            }
            _ => {}
        }
    }
    let kind = kind.ok_or(DtError::NotOurs)?;
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= 0x100)
        .ok_or(DtError::BadReg)?;
    let raw = interrupts.ok_or(DtError::BadInterrupts)?;
    if raw.is_empty() || raw.len() % 4 != 0 || raw.len() / 4 > 3 {
        return Err(DtError::BadInterrupts);
    }
    let mut specifier = [0u32; 3];
    for (slot, cell) in specifier.iter_mut().zip(cells_of(raw)) {
        *slot = cell;
    }
    let clock_raw = clocks.ok_or(DtError::BadClocks)?;
    let mut clock_iter = cells_of(clock_raw);
    let clock_phandle = clock_iter.next().ok_or(DtError::BadClocks)?;
    // The provider decides how many specifier cells follow; the
    // CPRMAN (`brcm,bcm2711-cprman`) declares one. A provider
    // without `#clock-cells` is malformed, not a 0-cell clock.
    let provider_cells = clock_cells(blob, clock_phandle).ok_or(DtError::BadClocks)?;
    let clock_specifier = if provider_cells == 0 {
        0
    } else {
        clock_iter.next().ok_or(DtError::BadClocks)?
    };
    Ok(DtHost {
        kind,
        reg,
        reg_size,
        interrupts: specifier,
        interrupt_cells: raw.len() / 4,
        clock_phandle,
        clock_specifier,
        vmmc_supply,
        vqmmc_supply,
        broken_cd,
        bus_width,
        // Filled by `parse_node` from the translator, which owns
        // the ancestor walk.
        dma_range: None,
    })
}

/// Whether the blob carries an enabled `brcm,bcm2711-emmc2` node —
/// the Pi 4 shape, where `brcm,bcm2835-sdhci` is the Wi-Fi host.
pub fn has_enabled_emmc2(blob: &[u8]) -> bool {
    let mut found = false;
    fdt::walk_nodes(blob, |_, props| {
        if found || fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        for (name, value) in props {
            if name == "compatible" && fdt::compatible_matches(value, "brcm,bcm2711-emmc2") {
                found = true;
            }
        }
    });
    found
}

#[derive(Debug, Default)]
struct Shadow {
    sd_clock: u32,
    shadow_cmd: u32,
    shadow_blk: u32,
    cmd_shadowed: bool,
    blk_shadowed: bool,
}

/// `sdhci_iproc_32only_ops` / `sdhci_iproc_bcm2711_ops` over the
/// platform aperture.
pub struct Iproc32Transport<T> {
    inner: T,
    shadow: IrqSafeSpinLock<Shadow>,
}

impl<T> core::fmt::Debug for Iproc32Transport<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Iproc32Transport").finish_non_exhaustive()
    }
}

impl<T: SdhciTransport> Iproc32Transport<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            shadow: IrqSafeSpinLock::new(Shadow::default()),
        }
    }

    /// `REG_OFFSET_IN_BITS`.
    const fn shift(offset: u64) -> u32 {
        ((offset << 3) & 0x18) as u32
    }

    /// `sdhci_iproc_writel`: write, then the four-clock delay
    /// while the SD clock is at identification speed.
    fn writel(&self, shadow: &Shadow, value: u32, offset: u64) {
        self.inner.write32(offset, value);
        if shadow.sd_clock <= 400_000 {
            let us = if shadow.sd_clock != 0 {
                u64::from(4_000_000u32.div_ceil(shadow.sd_clock))
            } else {
                10
            };
            let _ =
                narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_us(us));
        }
    }
}

impl<T: SdhciTransport> SdhciTransport for Iproc32Transport<T> {
    fn clock_changed(&self, hz: u32) {
        self.shadow.lock().sd_clock = hz;
    }

    fn read8(&self, offset: u64) -> u8 {
        (self.inner.read32(offset & !3) >> Self::shift(offset)) as u8
    }

    fn read16(&self, offset: u64) -> u16 {
        let shadow = self.shadow.lock();
        let value = if offset == REG_TRANSFER_MODE && shadow.cmd_shadowed {
            shadow.shadow_cmd
        } else if (offset == REG_BLOCK_SIZE || offset == REG_BLOCK_COUNT) && shadow.blk_shadowed {
            shadow.shadow_blk
        } else {
            self.inner.read32(offset & !3)
        };
        (value >> Self::shift(offset)) as u16
    }

    fn read32(&self, offset: u64) -> u32 {
        self.inner.read32(offset)
    }

    fn write8(&self, offset: u64, value: u8) {
        let shadow = self.shadow.lock();
        let old = self.inner.read32(offset & !3);
        let shift = Self::shift(offset);
        let new = (old & !(0xffu32 << shift)) | (u32::from(value) << shift);
        self.writel(&shadow, new, offset & !3);
    }

    fn write16(&self, offset: u64, value: u16) {
        let mut shadow = self.shadow.lock();
        let shift = Self::shift(offset);
        let mask = 0xffffu32 << shift;
        let old = if offset == REG_COMMAND {
            if shadow.blk_shadowed {
                let blk = shadow.shadow_blk;
                shadow.blk_shadowed = false;
                self.writel(&shadow, blk, REG_BLOCK_SIZE);
            }
            shadow.cmd_shadowed = false;
            shadow.shadow_cmd
        } else if (offset == REG_BLOCK_SIZE || offset == REG_BLOCK_COUNT) && shadow.blk_shadowed {
            shadow.shadow_blk
        } else {
            self.inner.read32(offset & !3)
        };
        let new = (old & !mask) | (u32::from(value) << shift);
        if offset == REG_TRANSFER_MODE {
            shadow.shadow_cmd = new;
            shadow.cmd_shadowed = true;
        } else if offset == REG_BLOCK_SIZE || offset == REG_BLOCK_COUNT {
            shadow.shadow_blk = new;
            shadow.blk_shadowed = true;
        } else {
            self.writel(&shadow, new, offset & !3);
        }
    }

    fn write32(&self, offset: u64, value: u32) {
        let shadow = self.shadow.lock();
        self.writel(&shadow, value, offset);
    }
}

/// Bound DT interrupt line, kept for the kernel's lifetime.
static IRQ_LINES: SharedRegistryLock<alloc::vec::Vec<narf_interrupts::shared_intx::SharedLine>> =
    SharedRegistryLock::new(alloc::vec::Vec::new());

/// Bound ARMCTRL child line (legacy Arasan host, NO_AUTOEN).
static LEGACY_IRQ_LINES: SharedRegistryLock<
    alloc::vec::Vec<narf_interrupts::bcm2835_intc::ChildLine>,
> = SharedRegistryLock::new(alloc::vec::Vec::new());

/// Handler context behind the IRQ cookie: the ioremapped
/// register window plus the core's status latch. Boxed once at
/// probe and never moved or dropped, so the cookie pointer is
/// stable for the kernel's lifetime (the controller itself is
/// install-once; a second DT host never binds).
struct IrqCtx {
    va: u64,
    state: alloc::sync::Arc<IrqState>,
}

static IRQ_CTX: IrqSafeSpinLock<Option<alloc::boxed::Box<IrqCtx>>> = IrqSafeSpinLock::new(None);

fn sdhci_irq(cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    // SAFETY: cookie is the probe's boxed `IrqCtx`, kept in
    // `IRQ_CTX` for the kernel's lifetime; `va` is its
    // ioremapped SDHCI window (0x30 = Normal + Error Interrupt
    // Status, one 32-bit access on this 32-bit-only host).
    let ctx = unsafe { &*(cookie as *const IrqCtx) };
    // SAFETY: same ioremapped window as above; 0x30 is the
    // Normal + Error Interrupt Status register.
    let status = unsafe { core::ptr::read_volatile((ctx.va + 0x30) as *const u32) };
    if status == 0 {
        return narf_interrupts::dispatch::IrqStatus::None;
    }
    // Clear the level source before latching (Linux
    // `sdhci_irq`): an uncleared level line re-enters the
    // handler immediately and storms. The waiter consumes the
    // latched bits, so clearing here steals nothing.
    // SAFETY: same window; status registers are write-1-clear.
    unsafe { core::ptr::write_volatile((ctx.va + 0x30) as *mut u32, status) };
    ctx.state.latch(status as u16, (status >> 16) as u16);
    narf_interrupts::dispatch::IrqStatus::Handled
}

/// The DT host's resolved clock, held prepared/enabled for the
/// life of the host; `None` when resolution deferred (the Pi 4
/// CPRMAN has no provider yet) and the firmware clock stands.
static DT_CLOCK: IrqSafeSpinLock<Option<narf_clk::Clock>> = IrqSafeSpinLock::new(None);

/// The DT host's resolved clock, when resolution succeeded.
pub fn dt_clock() -> Option<narf_clk::Clock> {
    DT_CLOCK.lock().clone()
}

/// The DT host's resolved supplies, held enabled for the life
/// of the host (#1053): `vmmc` is the card power rail,
/// `vqmmc` the I/O signalling rail whose voltage follows the
/// 1.8 V switch. `None` where the node declares no rail —
/// firmware state stands, as on the Pi 4.
static DT_VMMC: IrqSafeSpinLock<Option<narf_regulator::Regulator>> = IrqSafeSpinLock::new(None);
static DT_VQMMC: IrqSafeSpinLock<Option<narf_regulator::Regulator>> = IrqSafeSpinLock::new(None);

/// Set the I/O signalling rail to `uv` when the board declares
/// a `vqmmc-supply` (Linux `mmc_regulator_set_vqmmc`): the
/// 1.8 V signalling switch asks for 1.8 V here *before* it
/// flips HOST_CONTROL2, and the power-cycle recovery asks for
/// 3.3 V again, so the rail the host bit assumes actually
/// follows. No declared rail is `Ok` — the host's own switched
/// rail is the whole story on those boards. A declared rail
/// that refuses is an error the switch must not paper over.
pub fn set_vqmmc_uv(uv: u32) -> Result<(), narf_regulator::RegulatorError> {
    let rail = DT_VQMMC.lock().clone();
    match rail {
        Some(rail) => rail.set_voltage_exact_uv(uv).map(|_| ()),
        None => Ok(()),
    }
}

/// Resolve and enable one declared supply at probe. A declared
/// rail whose provider has not registered, or that refuses to
/// enable, fails the probe: running the host unpowered (or at
/// a signalling voltage the rail never reached) corrupts
/// silently, which is the failure #1053 exists to end.
fn enable_supply(
    blob: &[u8],
    phandle: Option<u32>,
) -> Result<Option<narf_regulator::Regulator>, narf_bus::ProbeError> {
    let Some(phandle) = phandle else {
        return Ok(None);
    };
    narf_regulator::register_dt_fixed_regulators(blob);
    let rail = narf_regulator::lookup(phandle).map_err(|_| narf_bus::ProbeError::BadDevice)?;
    rail.enable().map_err(|_| narf_bus::ProbeError::BadDevice)?;
    Ok(Some(rail))
}

/// Register the DT match. The Stage::Device `probe_all_dt` walk
/// binds enabled nodes.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "sdhci-dt",
        compatible: &DT_COMPATIBLE,
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    use core::fmt::Write as _;
    let host = parse_node(blob, path).map_err(|e| match e {
        DtError::NotOurs => narf_bus::ProbeError::NotForThisDriver,
        _ => narf_bus::ProbeError::BadDevice,
    })?;
    if host.kind == HostKind::Bcm2835 && has_enabled_emmc2(blob) {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    if CONTROLLER.lock().is_some() {
        return Ok(());
    }
    // Clock framework (#1052): register the tree's fixed clocks,
    // then resolve and prepare/enable this host's clock. A
    // deferred resolution (Pi 4 CPRMAN) is not fatal: the
    // firmware leaves the clock running and the core derives
    // its divider from CAPABILITIES, exactly as before.
    narf_clk::register_dt_fixed_clocks(blob);
    let clock = narf_clk::lookup_recorded(host.clock_phandle, host.clock_specifier)
        .ok()
        .filter(|clock| clock.prepare_enable().is_ok());
    // Regulator framework (#1053): enable the declared card
    // power and I/O signalling rails before touching the host.
    // Undeclared rails keep firmware state (Pi 4); declared
    // rails that cannot resolve or enable fail the probe.
    let vmmc = enable_supply(blob, host.vmmc_supply)?;
    let vqmmc = match enable_supply(blob, host.vqmmc_supply) {
        Ok(rail) => rail,
        Err(e) => {
            if let Some(rail) = &vmmc {
                let _ = rail.disable();
            }
            return Err(e);
        }
    };
    // SAFETY: the DT node is this driver's exclusive claim (the bus
    // DT-match registry binds a node at most once) and `reg` is the
    // firmware-described register window.
    let region = unsafe {
        narf_memory::ioremap::ioremap(
            host.reg,
            host.reg_size,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    }
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let mmio = narf_bus::MmioRegion {
        phys: narf_memory::PhysAddr::new(host.reg),
        virt: region.va(),
        len: host.reg_size,
        kind: narf_bus::BarKind::Mmio32 {
            prefetchable: false,
        },
    };
    let irq_va = mmio.virt;
    let io = alloc::sync::Arc::new(Iproc32Transport::new(MmioTransport { region: mmio }));
    // DMA admission: EMMC2 inside its parsed `dma-ranges`
    // window only. No window (or the legacy Arasan host, whose
    // DMA quirks this driver does not model) stays PIO — a
    // buffer outside the window would corrupt silently.
    let dma_constraint = match (host.kind, host.dma_range) {
        (HostKind::Bcm2711Emmc2, Some(window)) => DmaConstraint::Window(window),
        _ => DmaConstraint::PioOnly,
    };
    // SAFETY: boot reserved all enabled shared DMA pools in the DTB.
    let (dma, dma_constraint) =
        match unsafe { narf_bus::dma::platform_from_dt(blob, path, u64::MAX) } {
            Ok(dma) => (dma, dma_constraint),
            // An unsupported/missing DMA mapping does not prevent PIO.
            Err(_) => (narf_io::DmaDevice::coherent(), DmaConstraint::PioOnly),
        };
    let dev = match Sdhci::bring_up_transport_for(dma, io.clone(), host.broken_cd, dma_constraint) {
        Ok(d) => d,
        Err(e) => {
            if let Some(clock) = &clock {
                clock.disable_unprepare();
            }
            if let Some(rail) = &vmmc {
                let _ = rail.disable();
            }
            if let Some(rail) = &vqmmc {
                let _ = rail.disable();
            }
            let _ = writeln!(
                narf_console::Writer,
                "  sdhci-dt: {} bring_up failed: {:?}",
                path,
                e,
            );
            return Err(narf_bus::ProbeError::BadDevice);
        }
    };
    // Bind the DT interrupt masked (NO_AUTOEN; bring-up already
    // masked the signal enables and polled), then unmask for
    // IRQ-driven completion: signal enables first (stale status
    // cleared inside), GIC line last, so the handler's first
    // delivery is a real completion. Failure is logged, not
    // fatal: the core's waits consume hardware status too, so
    // an unbound host simply stays polled.
    let cookie = {
        let mut slot = IRQ_CTX.lock();
        let ctx = slot.get_or_insert_with(|| {
            alloc::boxed::Box::new(IrqCtx {
                va: irq_va,
                state: dev.irq_state(),
            })
        });
        &**ctx as *const IrqCtx as u64
    };
    // SAFETY: GIC init precedes Device-stage DT probes; cookie
    // is the boxed context above, live for the kernel's
    // lifetime, and NO_AUTOEN keeps the line masked until the
    // explicit enable below.
    match unsafe {
        narf_interrupts::of_irq::request_of_gic_spi(
            blob, path, 0, "sdhci-dt", cookie, sdhci_irq, true,
        )
    } {
        Ok(line) => {
            dev.enable_irq_completion();
            line.enable();
            IRQ_LINES.lock().push(line);
            let _ = writeln!(
                narf_console::Writer,
                "  sdhci-dt: IRQ-driven completion enabled, DMA {:?}",
                dma_constraint,
            );
        }
        Err(_) => {
            // Legacy Arasan host: two-cell ARMCTRL specifier.
            // SAFETY: same contract as above; cookie is the boxed
            // `IrqCtx` the handler dereferences, and NO_AUTOEN
            // keeps the child masked at the ARMCTRL bank register,
            // so the host stays polled.
            match unsafe {
                narf_interrupts::bcm2835_intc::request_child(
                    blob, path, 0, "sdhci-dt", cookie, sdhci_irq, true,
                )
            } {
                Ok(line) => LEGACY_IRQ_LINES.lock().push(line),
                Err(e) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  sdhci-dt: IRQ not bound ({e:?}); polled completion",
                    );
                }
            }
        }
    }
    *DT_CLOCK.lock() = clock;
    *DT_VMMC.lock() = vmmc;
    *DT_VQMMC.lock() = vqmmc;
    *CONTROLLER.lock() = Some(dev);
    let is_emmc = publish_installed();
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from(if is_emmc { "emmc0" } else { "sd0" }),
        kind: narf_drivers::BoundKind::Block,
        pci_vid: None,
        pci_did: None,
        domain: narf_drivers::BoundKind::Block.default_domain(),
    });
    super::pm::register();
    Ok(())
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "dt_tests.rs"]
mod tests;
