// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCIe link speed / width facts for `/sys/bus/pci/devices/<BDF>/` and
//! `/sys/bus/pci/slots/<N>/`.
//!
//! Linux: `pci_speed_string` and `pcie_link_speed[]` (`drivers/pci/probe.c`),
//! `pcie_get_supported_speeds` / `pcie_get_speed_cap` / `pcie_get_width_cap`
//! and `pcie_bandwidth_available` (`drivers/pci/pci.c`), `pci_configure_ltr`'s
//! `ltr_path` (`drivers/pci/probe.c`), the
//! `PCIE_LNKCAP2_SLS2SPEED` / `PCIE_SPEED2MBS_ENC` decodes
//! (`drivers/pci/pci.h`) and `pci_set_bus_speed` (`drivers/pci/probe.c`).

use crate::device::BusDevice;
use crate::pci_cfg::{self, exp};

/// `enum pci_bus_speed` values for PCIe (`include/linux/pci.h`).
pub const PCIE_SPEED_2_5GT: u8 = 0x14;
pub const PCIE_SPEED_5_0GT: u8 = 0x15;
pub const PCIE_SPEED_8_0GT: u8 = 0x16;
pub const PCIE_SPEED_16_0GT: u8 = 0x17;
pub const PCIE_SPEED_32_0GT: u8 = 0x18;
pub const PCIE_SPEED_64_0GT: u8 = 0x19;
/// `PCI_SPEED_UNKNOWN`.
pub const PCI_SPEED_UNKNOWN: u8 = 0xff;
/// `PCIE_LNK_WIDTH_UNKNOWN`.
pub const PCIE_LNK_WIDTH_UNKNOWN: u8 = 0xff;

/// `pci_speed_string`: indexed by `enum pci_bus_speed`; out-of-table
/// values (including `PCI_SPEED_UNKNOWN`) print "Unknown". The table's
/// reserved holes (0x05..=0x08) are NULL in Linux, which `sysfs_emit("%s")`
/// prints as "(null)".
pub fn speed_string(speed: u8) -> &'static str {
    const STRINGS: [Option<&str>; 26] = [
        Some("33 MHz PCI"),
        Some("66 MHz PCI"),
        Some("66 MHz PCI-X"),
        Some("100 MHz PCI-X"),
        Some("133 MHz PCI-X"),
        None,
        None,
        None,
        None,
        Some("66 MHz PCI-X 266"),
        Some("100 MHz PCI-X 266"),
        Some("133 MHz PCI-X 266"),
        Some("Unknown AGP"),
        Some("1x AGP"),
        Some("2x AGP"),
        Some("4x AGP"),
        Some("8x AGP"),
        Some("66 MHz PCI-X 533"),
        Some("100 MHz PCI-X 533"),
        Some("133 MHz PCI-X 533"),
        Some("2.5 GT/s PCIe"),
        Some("5.0 GT/s PCIe"),
        Some("8.0 GT/s PCIe"),
        Some("16.0 GT/s PCIe"),
        Some("32.0 GT/s PCIe"),
        Some("64.0 GT/s PCIe"),
    ];
    match STRINGS.get(usize::from(speed)) {
        Some(Some(s)) => s,
        Some(None) => "(null)",
        None => "Unknown",
    }
}

/// `pcie_link_speed[]`: a 4-bit Current/Max Link Speed field to
/// `enum pci_bus_speed`.
pub const fn link_speed(field: u32) -> u8 {
    match field & 0xf {
        1 => PCIE_SPEED_2_5GT,
        2 => PCIE_SPEED_5_0GT,
        3 => PCIE_SPEED_8_0GT,
        4 => PCIE_SPEED_16_0GT,
        5 => PCIE_SPEED_32_0GT,
        6 => PCIE_SPEED_64_0GT,
        _ => PCI_SPEED_UNKNOWN,
    }
}

/// `pcie_get_supported_speeds` from raw LNKCAP / LNKCAP2: the SLS vector
/// (bit 0 reserved, kept so the bit defines apply) limited to Max Link
/// Speed, or synthesized from Max Link Speed for a pre-3.0 function.
pub const fn supported_speeds(lnkcap: u32, lnkcap2: u32) -> u8 {
    let max = lnkcap & 0xf;
    // GENMASK(max, 0)
    let limit = if max >= 7 {
        0xff
    } else {
        (1u32 << (max + 1)) - 1
    };
    let speeds = (lnkcap2 & 0xfe & limit) as u8;
    if speeds != 0 {
        return speeds;
    }
    match max {
        2 => 0x04 | 0x02,
        1 => 0x02,
        _ => 0,
    }
}

/// `PCIE_LNKCAP2_SLS2SPEED`: the highest supported speed in an SLS vector.
pub const fn sls_to_speed(speeds: u8) -> u8 {
    if speeds & 0x40 != 0 {
        PCIE_SPEED_64_0GT
    } else if speeds & 0x20 != 0 {
        PCIE_SPEED_32_0GT
    } else if speeds & 0x10 != 0 {
        PCIE_SPEED_16_0GT
    } else if speeds & 0x08 != 0 {
        PCIE_SPEED_8_0GT
    } else if speeds & 0x04 != 0 {
        PCIE_SPEED_5_0GT
    } else if speeds & 0x02 != 0 {
        PCIE_SPEED_2_5GT
    } else {
        PCI_SPEED_UNKNOWN
    }
}

/// Whether `device` is PCI Express (`pci_is_pcie`), the visibility rule of
/// the link attributes (`pcie_dev_attrs_are_visible`).
pub fn is_pcie(device: &BusDevice) -> bool {
    pci_cfg::pcie_cap(device).is_some()
}

/// `pcie_get_speed_cap`: the fastest speed of the function's Supported
/// Link Speeds vector (`PCIE_LNKCAP2_SLS2SPEED(dev->supported_speeds)`),
/// `PCI_SPEED_UNKNOWN` without a PCIe capability.
pub fn speed_cap(device: &BusDevice) -> u8 {
    match (
        pci_cfg::pcie_read32(device, exp::LNKCAP),
        pci_cfg::pcie_read32(device, exp::LNKCAP2),
    ) {
        (Some(lnkcap), Some(lnkcap2)) => sls_to_speed(supported_speeds(lnkcap, lnkcap2)),
        _ => PCI_SPEED_UNKNOWN,
    }
}

/// `pcie_aspm_enabled`: L0s or L1 is on, on both ends of the link above the
/// function.
pub fn aspm_enabled(device: &BusDevice) -> bool {
    /// `PCI_EXP_LNKCTL_ASPMC`.
    const ASPMC: u16 = 3;
    let states = |d: &BusDevice| {
        pci_cfg::pcie_read16(d, exp::LNKCTL)
            .filter(|ctl| *ctl != u16::MAX)
            .map_or(0, |ctl| ctl & ASPMC)
    };
    crate::pci::upstream_bridge(device).is_some_and(|port| states(&port) & states(device) != 0)
}

/// `pcie_get_width_cap`: LNKCAP Maximum Link Width, or
/// `PCIE_LNK_WIDTH_UNKNOWN` when LNKCAP reads 0 (or no PCIe capability).
pub fn width_cap(device: &BusDevice) -> u8 {
    match pci_cfg::pcie_read32(device, exp::LNKCAP) {
        Some(lnkcap) if lnkcap != 0 => ((lnkcap >> 4) & 0x3f) as u8,
        _ => PCIE_LNK_WIDTH_UNKNOWN,
    }
}

/// `PCIE_SPEED2MBS_ENC`: one lane's usable Mb/s after line encoding.
pub const fn speed_mbps(speed: u8) -> u32 {
    match speed {
        PCIE_SPEED_64_0GT => 64000,
        PCIE_SPEED_32_0GT => 32000 * 128 / 130,
        PCIE_SPEED_16_0GT => 16000 * 128 / 130,
        PCIE_SPEED_8_0GT => 8000 * 128 / 130,
        PCIE_SPEED_5_0GT => 5000 * 8 / 10,
        PCIE_SPEED_2_5GT => 2500 * 8 / 10,
        _ => 0,
    }
}

/// `pcie_bandwidth_available`'s fold over `(speed, width)` samples from the
/// device up to the root: a link at or below the narrowest bandwidth seen
/// so far becomes the answer (`!bw || next_bw <= bw`). `(PCI_SPEED_UNKNOWN,
/// PCIE_LNK_WIDTH_UNKNOWN)` for an empty chain.
pub fn narrowest_link(links: impl IntoIterator<Item = (u8, u8)>) -> (u8, u8) {
    let mut found = (PCI_SPEED_UNKNOWN, PCIE_LNK_WIDTH_UNKNOWN);
    let mut bw = 0;
    for (speed, width) in links {
        let next = u32::from(width) * speed_mbps(speed);
        if bw == 0 || next <= bw {
            bw = next;
            found = (speed, width);
        }
    }
    found
}

/// `pcie_bandwidth_available(dev, NULL, &speed, &width)`: the negotiated
/// speed and width (LNKSTA) of the link that limits `device`'s bandwidth,
/// walking `pci_upstream_bridge` to the root. A function without a PCIe
/// capability reads LNKSTA as 0, as `pcie_capability_read_word` returns.
pub fn bandwidth_available(device: &BusDevice) -> (u8, u8) {
    let mut chain = alloc::vec::Vec::new();
    let mut next = Some(*device);
    // A bus number bounds the depth, as in `upstream_bridge_commands`.
    for _ in 0..256 {
        let Some(dev) = next else { break };
        let lnksta = pci_cfg::pcie_read16(&dev, exp::LNKSTA).unwrap_or(0);
        chain.push((link_speed(u32::from(lnksta)), ((lnksta >> 4) & 0x3f) as u8));
        next = crate::pci::upstream_bridge(&dev);
    }
    narrowest_link(chain)
}

/// `pci_configure_ltr`'s `ltr_path` over the chain from a function up to
/// its root port, nearest first: each element is (`PCI_EXP_DEVCAP2_LTR` and
/// `PCI_EXP_DEVCTL2_LTR_EN` both set, the element is a root port). A root
/// port with LTR enabled starts the path; every function below it needs
/// LTR enabled too. A chain that never reaches a root port has none.
pub fn ltr_chain(chain: impl IntoIterator<Item = (bool, bool)>) -> bool {
    for (enabled, root_port) in chain {
        if !enabled {
            return false;
        }
        if root_port {
            return true;
        }
    }
    false
}

/// `pdev->ltr_path` as `pci_configure_ltr` leaves it for LTR the firmware
/// enabled (NARF's PCI core enables none itself): the function and every
/// bridge above it, up to and including the root port, support LTR and
/// have it enabled.
pub fn ltr_path(device: &BusDevice) -> bool {
    let mut chain = alloc::vec::Vec::new();
    let mut next = Some(*device);
    // A bus number bounds the depth, as in `upstream_bridge_commands`.
    for _ in 0..256 {
        let Some(dev) = next else { break };
        let cap = pci_cfg::pcie_read32(&dev, exp::DEVCAP2).unwrap_or(0);
        let ctl = pci_cfg::pcie_read16(&dev, exp::DEVCTL2).unwrap_or(0);
        let root = pci_cfg::pcie_type(&dev) == Some(pci_cfg::port_type::ROOT_PORT);
        chain.push((
            cap & exp::DEVCAP2_LTR != 0 && ctl & exp::DEVCTL2_LTR_EN != 0,
            root,
        ));
        if root {
            break;
        }
        next = crate::pci::upstream_bridge(&dev);
    }
    ltr_chain(chain)
}

/// `max_link_speed`: `pci_speed_string(pcie_get_speed_cap(pdev))`.
pub fn max_link_speed(device: &BusDevice) -> Option<&'static str> {
    let lnkcap = pci_cfg::pcie_read32(device, exp::LNKCAP)?;
    let lnkcap2 = pci_cfg::pcie_read32(device, exp::LNKCAP2)?;
    Some(speed_string(sls_to_speed(supported_speeds(
        lnkcap, lnkcap2,
    ))))
}

/// `max_link_width`: `pcie_get_width_cap` — LNKCAP Maximum Link Width, or
/// `PCIE_LNK_WIDTH_UNKNOWN` (255) when LNKCAP reads 0.
pub fn max_link_width(device: &BusDevice) -> Option<u32> {
    let lnkcap = pci_cfg::pcie_read32(device, exp::LNKCAP)?;
    Some(if lnkcap != 0 {
        (lnkcap >> 4) & 0x3f
    } else {
        u32::from(PCIE_LNK_WIDTH_UNKNOWN)
    })
}

/// `current_link_speed`: `pcie_link_speed[LNKSTA & CLS]`.
pub fn current_link_speed(device: &BusDevice) -> Option<&'static str> {
    let lnksta = pci_cfg::pcie_read16(device, exp::LNKSTA)?;
    Some(speed_string(link_speed(u32::from(lnksta))))
}

/// `current_link_width`: LNKSTA Negotiated Link Width.
pub fn current_link_width(device: &BusDevice) -> Option<u32> {
    let lnksta = pci_cfg::pcie_read16(device, exp::LNKSTA)?;
    Some(u32::from((lnksta >> 4) & 0x3f))
}

/// `pci_set_bus_speed` for the secondary bus of a PCIe bridge: the bus's
/// `max_bus_speed` (`pcie_link_speed[LNKCAP & SLS]`) and `cur_bus_speed`
/// (`pcie_link_speed[LNKSTA & CLS]`, `pcie_update_link_speed`).
pub fn bus_speeds(bridge: &BusDevice) -> (u8, u8) {
    let max = pci_cfg::pcie_read32(bridge, exp::LNKCAP).map_or(PCI_SPEED_UNKNOWN, link_speed);
    let cur = pci_cfg::pcie_read16(bridge, exp::LNKSTA)
        .map_or(PCI_SPEED_UNKNOWN, |s| link_speed(u32::from(s)));
    (max, cur)
}

/// Negotiated-vs-capable link downgrade (#1846). Linux surfaces this
/// only via sysfs current/max pairs; nothing compared them, so a x16
/// GPU training at x1 or Gen4 falling back to Gen1 was invisible.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkDowngrade {
    /// Current Link Speed below Max Link Speed.
    pub speed: bool,
    /// Negotiated Link Width below Maximum Link Width.
    pub width: bool,
}

impl LinkDowngrade {
    pub const fn any(self) -> bool {
        self.speed || self.width
    }
}

/// Pure classifier over raw LNKCAP / LNKSTA. Zero/unknown fields make
/// no claim (a port that reads 0 is absent, not downgraded).
pub const fn classify_downgrade(lnkcap: u32, lnksta: u16) -> LinkDowngrade {
    let max_speed = lnkcap & 0xf;
    let cur_speed = (lnksta as u32) & 0xf;
    let max_width = (lnkcap >> 4) & 0x3f;
    let cur_width = ((lnksta as u32) >> 4) & 0x3f;
    LinkDowngrade {
        speed: max_speed != 0 && cur_speed != 0 && cur_speed < max_speed,
        width: max_width != 0 && cur_width != 0 && cur_width < max_width,
    }
}

/// Downgrade verdict for a live device, or `None` without a PCIe cap.
pub fn link_downgrade(device: &BusDevice) -> Option<LinkDowngrade> {
    let lnkcap = pci_cfg::pcie_read32(device, exp::LNKCAP)?;
    let lnksta = pci_cfg::pcie_read16(device, exp::LNKSTA)?;
    Some(classify_downgrade(lnkcap, lnksta))
}

/// Ports observed training below capability at probe (#1846).
pub static LINK_DOWNGRADE_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
/// Retrain attempts driven at probe for a downgraded link (#1846).
pub static LINK_RETRAIN_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
/// Retrains after which the link trained at full capability.
pub static LINK_RETRAIN_RECOVERED_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Whether a downgraded link is worth one retrain (#1846). A
/// speed or width downgrade at probe is often a marginal first
/// training (firmware trained before clocks/power settled); one
/// retrain before any downstream driver binds is cheap and safe.
/// A second failure is a property of the link, not bad luck —
/// retraining in a loop would flap a working-if-slow link, so
/// `attempts` caps this at one, ever, per port probe.
pub const fn retrain_worthwhile(downgrade: LinkDowngrade, attempts: u32) -> bool {
    downgrade.any() && attempts == 0
}

/// Target Link Speed programming decision (#1846): the Link
/// Control 2 field (bits[3:0], `PCI_EXP_LNKCTL2_TLS`) a request
/// for speed field `requested` (1 = 2.5 GT/s .. 6 = 64 GT/s)
/// programs, and whether a retrain must follow for it to take
/// effect. Nothing in the tree wrote a target speed before, so
/// a link could be retrained (#4363) but never steered.
///
/// Refuses (`None`) a request outside 1..=6 or a speed the link
/// does not advertise in its Supported Link Speeds vector
/// ([`supported_speeds`], already limited to Max Link Speed) —
/// programming an unsupported target is how a working link
/// trains to nothing. `retrain` is set only when the negotiated
/// speed (LNKSTA bits[3:0]) differs from the target: writing
/// the field alone does not renegotiate.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TargetLinkSpeed {
    /// Link Control 2 Target Link Speed field value.
    pub field: u8,
    /// A retrain is required for the target to take effect.
    pub retrain: bool,
}

pub const fn target_link_speed(
    requested: u8,
    lnkcap: u32,
    lnkcap2: u32,
    lnksta: u16,
) -> Option<TargetLinkSpeed> {
    if requested == 0 || requested > 6 {
        return None;
    }
    if supported_speeds(lnkcap, lnkcap2) & (1u8 << requested) == 0 {
        return None;
    }
    Some(TargetLinkSpeed {
        field: requested,
        retrain: (lnksta & 0xf) as u8 != requested,
    })
}

/// Link Control 2 with the Target Link Speed field replaced,
/// every other bit preserved.
pub const fn link_control2_with_target(lnkctl2: u16, field: u8) -> u16 {
    (lnkctl2 & !0x000f) | (field as u16 & 0x000f)
}

/// The highest speed field (1..=6) a link advertises, from its
/// Supported Link Speeds vector — the target a downgraded link is
/// steered back to. `None` when the vector is empty (pre-3.0
/// function with no synthesized speeds, or an absent read).
pub const fn max_supported_speed_field(lnkcap: u32, lnkcap2: u32) -> Option<u8> {
    let speeds = supported_speeds(lnkcap, lnkcap2);
    let mut field = 6u8;
    while field >= 1 {
        if speeds & (1u8 << field) != 0 {
            return Some(field);
        }
        field -= 1;
    }
    None
}

/// Target Link Speed fields programmed at probe (#1846).
pub static LINK_TARGET_SPEED_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Program the Target Link Speed field on a live port (#1846),
/// consuming the [`target_link_speed`] decision: read LNKCAP /
/// LNKCAP2 / LNKSTA, refuse an unsupported request, and RMW
/// LNKCTL2 preserving every other bit (Linux
/// `pcie_capability_clear_and_set_word(dev, PCI_EXP_LNKCTL2,
/// PCI_EXP_LNKCTL2_TLS, speed)` in the link-speed steering path).
/// Returns the decision so the caller knows whether a retrain
/// must follow — writing the field alone does not renegotiate.
/// `None` when the port has no PCIe capability, a register read
/// is absent, or the request is unsupported: the link is left
/// exactly as firmware trained it.
pub fn apply_target_link_speed(device: &BusDevice, requested: u8) -> Option<TargetLinkSpeed> {
    let lnkcap = pci_cfg::pcie_read32(device, exp::LNKCAP)?;
    let lnkcap2 = pci_cfg::pcie_read32(device, exp::LNKCAP2)?;
    let lnksta = pci_cfg::pcie_read16(device, exp::LNKSTA)?;
    let decision = target_link_speed(requested, lnkcap, lnkcap2, lnksta)?;
    let lnkctl2 = pci_cfg::pcie_read16(device, exp::LNKCTL2)?;
    pci_cfg::pcie_write16(
        device,
        exp::LNKCTL2,
        link_control2_with_target(lnkctl2, decision.field),
    );
    LINK_TARGET_SPEED_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    Some(decision)
}

/// Steer a speed-downgraded port back to its maximum supported
/// speed (#1846): the probe path retrained a downgraded link
/// (#4363) but never told it what to train to, so a link whose
/// Target Link Speed firmware left low retrained to the same
/// downgrade. Programs the target and reports whether a retrain
/// is needed for it to take effect.
pub fn steer_to_max_speed(device: &BusDevice) -> Option<TargetLinkSpeed> {
    let lnkcap = pci_cfg::pcie_read32(device, exp::LNKCAP)?;
    let lnkcap2 = pci_cfg::pcie_read32(device, exp::LNKCAP2)?;
    let target = max_supported_speed_field(lnkcap, lnkcap2)?;
    apply_target_link_speed(device, target)
}

// ── LTR latency values + CLKREQ# (#1848) ────────────────────────────
//
// LTR discovery exists in pieces: `ltr_path` above reads the
// DEVCAP2/DEVCTL2 enable chain, and the VMD quirk in
// `device_link.rs` programs one endpoint's latency words. What was
// missing is the value codec itself and the CLKREQ# decision, so no
// platform code could program a latency or enable clock power
// management. Linux refs: `pci_configure_ltr` /
// `pci_ltr_set_max_latency` (drivers/pci/probe.c, pci.c) and
// `pcie_clkpm_enable` (drivers/pci/pcie/aspm.c).

/// One LTR max-latency word (PCIe Base §7.9.3, LTR capability
/// +0x04/+0x06): value bits[9:0], scale bits[12:10], requirement
/// bit 15. The latency is `value * 2^(5*scale)` nanoseconds
/// (scale 0 = 1 ns units, 1 = 32 ns, 2 = 1024 ns, ...).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LtrLatency {
    pub value: u16,
    pub scale: u8,
    pub requirement: bool,
}

impl LtrLatency {
    pub const fn decode(word: u16) -> Self {
        Self {
            value: word & 0x03ff,
            scale: ((word >> 10) & 0x7) as u8,
            requirement: word & 0x8000 != 0,
        }
    }

    pub const fn encode(self) -> u16 {
        (self.value & 0x03ff)
            | (((self.scale & 0x7) as u16) << 10)
            | if self.requirement { 0x8000 } else { 0 }
    }

    /// The latency in nanoseconds, saturating: the largest word
    /// (value 1023, scale 7) is ~3.5e13 ns, past u32.
    pub const fn nanos(self) -> u64 {
        (self.value as u64) << (5 * self.scale as u32)
    }

    /// Encode `ns` as the smallest scale whose value fits the
    /// 10-bit field, rounding up so the programmed tolerance is
    /// never tighter than requested. `None` past the largest
    /// representable latency.
    pub const fn from_nanos(ns: u64, requirement: bool) -> Option<Self> {
        let mut scale = 0u8;
        while scale <= 7 {
            let unit = 1u64 << (5 * scale as u32);
            let value = ns.div_ceil(unit);
            if value <= 0x03ff {
                return Some(Self {
                    value: value as u16,
                    scale,
                    requirement,
                });
            }
            scale += 1;
        }
        None
    }
}

/// `PCI_EXP_LNKCAP_CLKPM` (Link Capabilities bit 18): the link
/// supports clock power management (CLKREQ#).
pub const LNKCAP_CLKPM: u32 = 1 << 18;
/// `PCI_EXP_LNKCTL_CLKREQ_EN` (Link Control bit 8): enable
/// CLKREQ# so the reference clock can stop in L1.
pub const LNKCTL_CLKREQ_EN: u16 = 1 << 8;

/// The CLKREQ# enable decision (Linux `pcie_clkpm_enable`): enable
/// clock power management only when both link ends advertise
/// CLKPM and ASPM L1 is in the programmed ASPM control field —
/// CLKREQ# without L1 buys nothing and some endpoints misbehave
/// with the clock stopped outside L1. Returns the Link Control
/// value to write on the downstream-facing port, or `None` to
/// leave the link untouched.
pub const fn clkreq_enable(
    endpoint_lnkcap: u32,
    bridge_lnkcap: u32,
    bridge_lnkctl: u16,
) -> Option<u16> {
    // ASPM Control bits[1:0]; bit 1 is L1.
    if bridge_lnkctl & 0x2 == 0 {
        return None;
    }
    if endpoint_lnkcap & LNKCAP_CLKPM == 0 || bridge_lnkcap & LNKCAP_CLKPM == 0 {
        return None;
    }
    Some(bridge_lnkctl | LNKCTL_CLKREQ_EN)
}

// ── L1 substates (#1848) ────────────────────────────────────────────
//
// L1 PM Substates extended capability (PCIe Base §7.8.2, ID
// 0x001E; Linux `PCI_L1SS_*` in include/uapi/linux/pci_regs.h):
// Capabilities at +0x04, Control 1 at +0x08, Control 2 at +0x0C.
// The ASPM L1.1 / L1.2 support bits share positions in the
// capability and control registers, so the policy intersection
// is a plain AND, as with ASPM itself.

/// `PCI_L1SS_CAP_ASPM_L1_2` / `PCI_L1SS_CTL1_ASPM_L1_2` (bit 2).
pub const L1SS_ASPM_L1_2: u32 = 1 << 2;
/// `PCI_L1SS_CAP_ASPM_L1_1` / `PCI_L1SS_CTL1_ASPM_L1_1` (bit 3).
pub const L1SS_ASPM_L1_1: u32 = 1 << 3;
/// Both ASPM L1 substate bits.
pub const L1SS_ASPM_MASK: u32 = L1SS_ASPM_L1_2 | L1SS_ASPM_L1_1;

/// The L1-substate enable decision (#1848): which ASPM L1
/// substates to enable in Control 1 on both link ends, from both
/// ends' L1SS Capabilities and the bridge's programmed Link
/// Control. A substate is enabled only when BOTH ends advertise
/// it (Linux `aspm_l1ss_init` intersects the same way) and ASPM
/// L1 is programmed — substates without L1 never enter, and
/// enabling them anyway is how endpoints wedge on clock stop.
/// `None` leaves Control 1 untouched (no L1, or no common
/// substate); PCIPM substates and the timing fields (T_PwrOn,
/// Common_Mode_Restore_Time, LTR threshold) stay firmware's —
/// Linux derives them from platform data NARF does not have yet.
pub const fn l1ss_aspm_enable(
    endpoint_l1ss_cap: u32,
    bridge_l1ss_cap: u32,
    bridge_lnkctl: u16,
) -> Option<u32> {
    // ASPM Control bits[1:0]; bit 1 is L1.
    if bridge_lnkctl & 0x2 == 0 {
        return None;
    }
    if endpoint_l1ss_cap == u32::MAX || bridge_l1ss_cap == u32::MAX {
        return None;
    }
    let common = endpoint_l1ss_cap & bridge_l1ss_cap & L1SS_ASPM_MASK;
    if common == 0 {
        return None;
    }
    Some(common)
}

/// Control 1 with the ASPM L1 substate bits replaced by `enable`,
/// every other bit (PCIPM substates, LTR threshold) preserved.
pub const fn l1ss_ctl1_with_aspm(ctl1: u32, enable: u32) -> u32 {
    (ctl1 & !L1SS_ASPM_MASK) | (enable & L1SS_ASPM_MASK)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn smoke_link_downgrade_classifier() -> TestResult {
        // Gen4 x16 capable (speed 4, width 16), trained Gen4 x16.
        let cap = 4 | (16 << 4);
        if classify_downgrade(cap, (16 << 4) | 4).any() {
            return TestResult::Fail("full-rate link must not flag downgrade");
        }
        // x16 GPU at x1: width only.
        let w = classify_downgrade(cap, (1 << 4) | 4);
        if !w.width || w.speed {
            return TestResult::Fail("x1 on x16 must flag width only");
        }
        // Gen4 falling back to Gen1: speed only.
        let s = classify_downgrade(cap, (16 << 4) | 1);
        if !s.speed || s.width {
            return TestResult::Fail("Gen1 on Gen4 must flag speed only");
        }
        // Absent/zero reads make no claim.
        if classify_downgrade(0, 0).any() || classify_downgrade(cap, 0).any() {
            return TestResult::Fail("zero fields must not flag downgrade");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_link", smoke_link_downgrade_classifier);

    fn smoke_ltr_latency_and_clkreq() -> TestResult {
        // VMD quirk word 0x1003: value 3, scale 4, requirement clear.
        let vmd = LtrLatency::decode(0x1003);
        if vmd.value != 3 || vmd.scale != 4 || vmd.requirement || vmd.encode() != 0x1003 {
            return TestResult::Fail("LTR word decode/encode drift");
        }
        if vmd.nanos() != 3 << 20 {
            return TestResult::Fail("LTR nanos must be value << 5*scale");
        }
        // The value field holds up to 1023, so 1023 ns still fits the
        // 1 ns units of scale 0 (Linux aspm.c `encode_l12_threshold`).
        // 1025 ns needs scale 1 (32 ns units), value ceil(1025/32) = 33,
        // never tighter than requested.
        let exact = LtrLatency::from_nanos(1023, false);
        let enc = LtrLatency::from_nanos(1025, false);
        if exact.map(|l| (l.value, l.scale)) != Some((1023, 0))
            || enc.map(|l| (l.value, l.scale)) != Some((33, 1))
            || enc.map(|l| l.nanos()).unwrap_or(0) < 1025
        {
            return TestResult::Fail("LTR from_nanos must round up at the smallest scale");
        }
        if LtrLatency::from_nanos(u64::MAX, false).is_some() {
            return TestResult::Fail("unrepresentable LTR latency must refuse");
        }
        // CLKREQ#: both ends CLKPM + L1 programmed, else untouched.
        let cap = LNKCAP_CLKPM;
        if clkreq_enable(cap, cap, 0x2) != Some(0x2 | LNKCTL_CLKREQ_EN)
            || clkreq_enable(cap, cap, 0x1).is_some()
            || clkreq_enable(0, cap, 0x2).is_some()
            || clkreq_enable(cap, 0, 0x2).is_some()
        {
            return TestResult::Fail("CLKREQ enable decision drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_link", smoke_ltr_latency_and_clkreq);

    fn smoke_l1ss_aspm_enable() -> TestResult {
        // Both substates plus the PCIPM bits (not ours to enable).
        let both = L1SS_ASPM_MASK | 0x3;
        // Both ends advertise both substates, L1 programmed.
        if l1ss_aspm_enable(both, both, 0x2) != Some(L1SS_ASPM_MASK) {
            return TestResult::Fail("L1SS common substates must enable");
        }
        // Intersection: endpoint L1.1-only enables L1.1 only.
        if l1ss_aspm_enable(L1SS_ASPM_L1_1, both, 0x2) != Some(L1SS_ASPM_L1_1) {
            return TestResult::Fail("L1SS must intersect both ends");
        }
        // No ASPM L1 programmed: substates stay off. Absent cap
        // reads and empty intersections likewise.
        if l1ss_aspm_enable(both, both, 0x1).is_some()
            || l1ss_aspm_enable(u32::MAX, both, 0x2).is_some()
            || l1ss_aspm_enable(0, both, 0x2).is_some()
        {
            return TestResult::Fail("L1SS without L1/common support must refuse");
        }
        // Control 1 RMW preserves PCIPM + threshold bits.
        if l1ss_ctl1_with_aspm(0xffff_ffff, L1SS_ASPM_L1_1) != !L1SS_ASPM_L1_2 {
            return TestResult::Fail("L1SS ctl1 replacement drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_link", smoke_l1ss_aspm_enable);

    fn smoke_retrain_worthwhile() -> TestResult {
        let down = LinkDowngrade {
            speed: true,
            width: false,
        };
        if !retrain_worthwhile(down, 0) || retrain_worthwhile(down, 1) {
            return TestResult::Fail("downgraded link gets exactly one retrain");
        }
        if retrain_worthwhile(LinkDowngrade::default(), 0) {
            return TestResult::Fail("full-rate link must not retrain");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_link", smoke_retrain_worthwhile);

    fn smoke_target_link_speed() -> TestResult {
        // Gen4-capable link (max speed field 4), SLS vector for
        // Gen1..Gen4, currently trained Gen1.
        let lnkcap = 4 | (16 << 4);
        let lnkcap2 = 0b1_1110;
        let up = target_link_speed(4, lnkcap, lnkcap2, (16 << 4) | 1);
        if up
            != Some(TargetLinkSpeed {
                field: 4,
                retrain: true,
            })
        {
            return TestResult::Fail("supported target above current must retrain");
        }
        // Already at target: program the field, no retrain.
        let same = target_link_speed(4, lnkcap, lnkcap2, (16 << 4) | 4);
        if same
            != Some(TargetLinkSpeed {
                field: 4,
                retrain: false,
            })
        {
            return TestResult::Fail("target at current speed must not retrain");
        }
        // Unsupported / out-of-range requests refuse, never clamp
        // silently onto a speed the caller did not ask for.
        if target_link_speed(5, lnkcap, lnkcap2, 1).is_some()
            || target_link_speed(0, lnkcap, lnkcap2, 1).is_some()
            || target_link_speed(7, lnkcap, lnkcap2, 1).is_some()
        {
            return TestResult::Fail("unsupported target speed must refuse");
        }
        if link_control2_with_target(0xfff0, 4) != 0xfff4
            || link_control2_with_target(0x0003, 2) != 0x0002
        {
            return TestResult::Fail("LNKCTL2 target field replacement drift");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_link", smoke_target_link_speed);

    fn smoke_max_supported_speed_field() -> TestResult {
        // Gen4 link, SLS Gen1..Gen4: steer target is Gen4.
        if max_supported_speed_field(4 | (16 << 4), 0b1_1110) != Some(4) {
            return TestResult::Fail("max supported field must be the SLS top bit");
        }
        // Pre-3.0 Gen2 function: synthesized vector tops at Gen2.
        if max_supported_speed_field(2 | (1 << 4), 0) != Some(2) {
            return TestResult::Fail("synthesized speeds must top at max link speed");
        }
        // Absent reads advertise nothing to steer to.
        if max_supported_speed_field(0, 0).is_some()
            || max_supported_speed_field(u32::MAX, 0).is_some()
        {
            return TestResult::Fail("absent link must not advertise a target");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_link", smoke_max_supported_speed_field);
}
