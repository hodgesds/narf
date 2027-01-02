// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Exynos DWC3 glue: the GS201 (Pixel 7 / panther) shape
//! (issue #5682, Wave B D0/D1; tracker #5676).
//!
//! The stock GS201 tree [image: M0 factory-image DTB + panther
//! MP overlay] describes:
//!
//! ```text
//! /usb@11210000  samsung,exynos9-dwusb   okay, clocks aclk/sclk/bus,
//!                phys usb2-phy/usb3-phy, power-domains <hsi0>
//!   /dwc3        synopsys,dwc3           dr_mode=peripheral,
//!                maximum-speed=super-speed-plus (overlay),
//!                memory-region -> xhci_dma@97000000 (4 MiB
//!                shared-dma-pool, no-map), snps,* quirks
//! /phy@11200000  samsung,exynos-usbdrd-phy  okay, #phy-cells=1,
//!                reg windows 0x11200000+0x200, 0x110f0000+0x2800,
//!                0x11100000+0x800, 0x11210000+0x10000
//! connector      usb-c-connector (MAX77759 TCPC overlay):
//!                data-role=dual, power-role=dual,
//!                try-power-role=sink, usb-role-switch
//! ```
//!
//! Nothing here is panther-hardcoded: every fact above is read
//! from the tree at probe (programme §8 — DT-generic binding,
//! M1 #5675 has no board code to lean on yet). The addresses in
//! this header are the fixture's expected values, not constants
//! the driver programs.
//!
//! Policy, from the #5680 SysMMU design and #5679 regulator
//! design, enforced here rather than assumed:
//!
//! - **Fail-closed DMA.** GS201 gives DWC3 no `iommus` at all;
//!   stock confines it to the `xhci_dma` pool by convention.
//!   Gadget DMA runs only under the labelled, time-boxed
//!   restricted-pool exception ([`SUNSET`], D0/D1 only):
//!   buffers only from the DT `memory-region` pool, gadget mode
//!   only, boot-log labelled bypass-risk. Host mode does not
//!   ship under the exception and is refused for this wrapper.
//!   A tree that *does* describe `iommus` is refused too: an
//!   available translation unit must never be bypassed because
//!   the SysMMU backend does not exist yet.
//! - **Bootloader rails/PHY/PD left alone.** The wrapper's
//!   power domain and the USBDRD PHY are recorded, never
//!   toggled or programmed: rail/PD transitions are #5679's
//!   design-first call (bootloader-owned until readback), and
//!   USBDRD PHY register semantics are not established from
//!   the image — inventing them would be worse than stating
//!   the seam. Declared clocks still resolve through the clock
//!   framework and a declared resource that cannot resolve
//!   fails the probe (the existing DWC3 rule).
//! - **Type-C role seam, no charger control.** The MAX77759
//!   TCPC owns CC/PD/charging (#5686); this driver consumes a
//!   data-role decision through [`TypecRoleSource`] and the
//!   `usb_role` switch class. Device role starts the gadget,
//!   none stops it, host role is refused under the pool
//!   exception. The host-role/OTG seam above this glue —
//!   role-switch state machine, evidence gates, rollback —
//!   is [`super::dwc3_otg`]; it plans transitions but
//!   authorises no host mode until its gates' evidence lands.
//!   There is deliberately no VBUS-source or charge-current
//!   API anywhere in this module.
//!
//! Silicon validation is unrun: the phone is not unlocked.
//! Validation here is fixture/model tests over synthetic trees
//! carrying the GS201 shape above.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use narf_firmware_fdt as fdt;

use super::dwc3::DeviceSpeed;
use super::dwc3_core::{DrMode, DtUsb};

/// Wrapper compatible this glue claims (Linux `dwc3-exynos`).
pub const WRAPPER_COMPATIBLE: &str = "samsung,exynos9-dwusb";
/// PHY compatible this glue recognises (Linux
/// `phy-exynos-usbdrd`). Recognised, recorded, not programmed:
/// see the module header.
pub const PHY_COMPATIBLE: &str = "samsung,exynos-usbdrd-phy";
/// Connector compatible carrying the Type-C role description.
pub const CONNECTOR_COMPATIBLE: &str = "usb-c-connector";

/// Sunset gate for the restricted-pool exception (#5680 §6):
/// removed when a DWC3 translation path is proven on silicon,
/// or re-approved with eyes open at the D2 exit review. Host
/// mode never ships under it.
pub const SUNSET: &str = "D2 exit review re-approval or proven DWC3 translation path (#5680)";

/// Smallest restricted pool the gadget accepts: event buffer,
/// TRB rings and NTB/ACM staging for both functions, with
/// headroom. The GS201 pool is 4 MiB.
pub const MIN_POOL_SIZE: u64 = 256 * 1024;

/// Why the Exynos glue refused a tree. Every variant is a
/// fail-closed probe refusal, never a degraded bind.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GlueError {
    /// No `samsung,exynos9-dwusb` wrapper around the core node:
    /// not this glue's device (generic DWC3 handling applies).
    NotExynosWrapper,
    /// `dr_mode` is not `peripheral`: host/OTG does not ship
    /// under the restricted-pool exception.
    HostModeUnderPoolException,
    /// The tree describes `iommus`: a translation unit exists
    /// and must not be bypassed before its backend lands.
    IommuPresentRefuseBypass,
    /// No `memory-region` restricted pool, or it does not
    /// resolve to an enabled `no-map` `shared-dma-pool`.
    NoRestrictedPool,
    /// Pool smaller than [`MIN_POOL_SIZE`].
    PoolTooSmall,
    /// `phys` missing, not usb2+usb3, or the provider is not
    /// the recognised USBDRD PHY.
    BadPhy,
    /// No clocks declared on core or wrapper: a dark port
    /// must not bind (declared-resource rule).
    NoClocks,
}

/// The resolved PHY provider: recorded windows, never
/// programmed by this glue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhyInfo {
    /// Provider node path.
    pub path: String,
    /// `reg` windows `(base, size)` as described.
    pub windows: Vec<(u64, u64)>,
    /// `#phy-cells` of the provider.
    pub phy_cells: u32,
}

/// Type-C connector description from the tree (MAX77759 TCPC
/// overlay shape). Roles are strings in DT; parsed to the
/// decisions this driver may act on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectorInfo {
    /// Connector node path.
    pub path: String,
    /// `data-role`: dual / host / device, as stated.
    pub data_role: Option<String>,
    /// `power-role`: dual / source / sink, as stated.
    pub power_role: Option<String>,
    /// `try-power-role`, as stated.
    pub try_power_role: Option<String>,
    /// `usb-role-switch` present: the connector expects a
    /// role-switch provider (this driver registers one).
    pub usb_role_switch: bool,
}

/// A validated Exynos glue plan: everything probe needs, and
/// the policy decisions already made. Constructing one is the
/// fail-closed gate; probe executes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GluePlan {
    /// Wrapper node path (`/usb@11210000` on GS201).
    pub wrapper_path: String,
    /// Resolved PHY provider.
    pub phy: PhyInfo,
    /// Restricted DMA pool `(base, size)` from `memory-region`.
    pub pool: (u64, u64),
    /// Wrapper/core `power-domains` phandle, recorded only:
    /// bootloader-owned, never toggled here (#5679).
    pub power_domain: Option<u32>,
    /// Connector description, if the tree carries one.
    pub connector: Option<ConnectorInfo>,
    /// Negotiated-speed ceiling from `maximum-speed`.
    pub maximum_speed: Option<DeviceSpeed>,
}

/// Whether `node` sits under the Exynos wrapper this glue
/// claims. Generic `snps,dwc3` trees return `false` and keep
/// the existing host/gadget behaviour untouched.
pub fn is_exynos_wrapper(node: &DtUsb) -> bool {
    node.wrapper_compatible.as_deref() == Some(WRAPPER_COMPATIBLE)
}

/// Validate the Exynos shape and build the glue plan.
/// `blob` resolves phandles (PHY provider, pool, connector).
pub fn plan(blob: &[u8], node: &DtUsb) -> Result<GluePlan, GlueError> {
    if !is_exynos_wrapper(node) {
        return Err(GlueError::NotExynosWrapper);
    }
    if node.dr_mode != DrMode::Peripheral {
        return Err(GlueError::HostModeUnderPoolException);
    }
    if node.has_iommus {
        return Err(GlueError::IommuPresentRefuseBypass);
    }
    if node.clocks.is_none() {
        return Err(GlueError::NoClocks);
    }
    // PHY: usb2-phy + usb3-phy specifiers naming one recognised
    // USBDRD provider. Names and specifier values are DT data;
    // a tree that describes something else is not this glue.
    let names: Vec<&str> = node.phy_names.iter().map(String::as_str).collect();
    if names != ["usb2-phy", "usb3-phy"] || node.phys.len() != 2 {
        return Err(GlueError::BadPhy);
    }
    if node.phys[0].0 != node.phys[1].0 || node.phys[0].1 != 0 || node.phys[1].1 != 1 {
        return Err(GlueError::BadPhy);
    }
    let phy = resolve_phy(blob, node.phys[0].0).ok_or(GlueError::BadPhy)?;
    // Restricted pool: the memory-region must resolve to an
    // enabled no-map shared-dma-pool of usable size.
    let pool_phandle = node.memory_region.ok_or(GlueError::NoRestrictedPool)?;
    let pool = fdt::shared_dma_pool(blob, pool_phandle).ok_or(GlueError::NoRestrictedPool)?;
    if pool.size < MIN_POOL_SIZE {
        return Err(GlueError::PoolTooSmall);
    }
    Ok(GluePlan {
        wrapper_path: node.wrapper_path.clone().unwrap_or_default(),
        phy,
        pool: (pool.addr, pool.size),
        power_domain: node.power_domain,
        connector: find_connector(blob),
        maximum_speed: node.maximum_speed,
    })
}

fn resolve_phy(blob: &[u8], phandle: u32) -> Option<PhyInfo> {
    let mut found = None;
    fdt::for_phandle(blob, phandle, |path, props, cells| {
        let mut compatible = false;
        let mut windows = Vec::new();
        let mut phy_cells = 0;
        let mut status_okay = true;
        for (name, value) in props {
            match name {
                "compatible" => compatible = fdt::compatible_matches(value, PHY_COMPATIBLE),
                "reg" => {
                    let entry = cells.entry_bytes();
                    if entry > 0 {
                        let mut off = 0;
                        while let Some(window) = cells.read_one_reg(value, off) {
                            windows.push(window);
                            off += entry;
                            if off >= value.len() {
                                break;
                            }
                        }
                    }
                }
                "#phy-cells" => {
                    if let Some(bytes) = value.get(..4) {
                        phy_cells = u32::from_be_bytes(bytes.try_into().expect("4 bytes"));
                    }
                }
                "status" => {
                    status_okay = value.split(|&b| b == 0).next() == Some(b"okay".as_slice());
                }
                _ => {}
            }
        }
        if compatible && status_okay && phy_cells == 1 && !windows.is_empty() {
            let mut full = String::new();
            for i in 0..path.depth() as usize {
                full.push('/');
                full.push_str(path.segment(i).unwrap_or(""));
            }
            found = Some(PhyInfo {
                path: full,
                windows,
                phy_cells,
            });
        }
    });
    found
}

fn find_connector(blob: &[u8]) -> Option<ConnectorInfo> {
    let mut found = None;
    fdt::walk_nodes(blob, |path, props| {
        if found.is_some() {
            return;
        }
        let mut info = ConnectorInfo {
            path: String::new(),
            data_role: None,
            power_role: None,
            try_power_role: None,
            usb_role_switch: false,
        };
        let mut matched = false;
        for (name, value) in props {
            let text = || {
                value
                    .split(|&b| b == 0)
                    .next()
                    .and_then(|s| core::str::from_utf8(s).ok())
                    .map(String::from)
            };
            match name {
                "compatible" => matched = fdt::compatible_matches(value, CONNECTOR_COMPATIBLE),
                "data-role" => info.data_role = text(),
                "power-role" => info.power_role = text(),
                "try-power-role" => info.try_power_role = text(),
                "usb-role-switch" => info.usb_role_switch = true,
                _ => {}
            }
        }
        if matched {
            for i in 0..path.depth() as usize {
                info.path.push('/');
                info.path.push_str(path.segment(i).unwrap_or(""));
            }
            found = Some(info);
        }
    });
    found
}

/// A Type-C data-role decision from the TCPC side. The
/// MAX77759 driver (#5686) will produce these from CC/PD
/// state; until then the DT shape (`dr_mode=peripheral`,
/// try-sink connector) is the only source, via
/// [`DtRoleSource`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TypecDataRole {
    /// No cable / no data role: gadget stopped.
    None,
    /// We are the device (UFP): gadget runs. The D0/D1 case.
    Device,
    /// We are the host (DFP): refused under the pool
    /// exception; never a silent host bring-up.
    Host,
}

/// What the glue does with a role decision.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RoleAction {
    /// Start (or keep) the gadget.
    StartGadget,
    /// Stop the gadget; endpoints reset for replug.
    StopGadget,
    /// Refuse: host mode under the restricted-pool exception.
    RefuseHost,
}

pub fn role_action(role: TypecDataRole) -> RoleAction {
    match role {
        TypecDataRole::Device => RoleAction::StartGadget,
        TypecDataRole::None => RoleAction::StopGadget,
        TypecDataRole::Host => RoleAction::RefuseHost,
    }
}

/// The seam a TCPC driver implements. Poll-based: the glue
/// asks at probe and on role-switch requests; interrupt
/// delivery belongs to the MAX77759 lane. No charger, VBUS
/// or PD-contract surface exists here by design.
pub trait TypecRoleSource: Send + Sync {
    fn data_role(&self) -> TypecDataRole;
}

/// Role source from the tree alone: `dr_mode=peripheral`
/// under a dual-role try-sink connector means the board
/// intends to enumerate as a device when cabled. That is the
/// D0/D1 bring-up posture, stated rather than hidden.
#[derive(Copy, Clone, Debug)]
pub struct DtRoleSource {
    pub dr_mode: DrMode,
}

impl TypecRoleSource for DtRoleSource {
    fn data_role(&self) -> TypecDataRole {
        match self.dr_mode {
            DrMode::Peripheral => TypecDataRole::Device,
            DrMode::Host => TypecDataRole::Host,
            DrMode::Otg => TypecDataRole::None,
        }
    }
}

/// Gadget enumeration/replug state (the model a silicon lane
/// validates against a real host): attach → address →
/// configured, suspend/resume around the configured state,
/// with disconnect and role loss resetting to a clean
/// detached state from anywhere (including suspended).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EnumerationState {
    /// No cable / role none / RUN_STOP clear.
    Detached,
    /// Gadget running, host has not assigned an address.
    Attached,
    /// `SET_ADDRESS` done.
    Addressed(u8),
    /// `SET_CONFIGURATION(1)` done: functions live.
    Configured(u8),
    /// Host bus suspend from configured: address and
    /// configuration are retained, functions are quiesced, and
    /// resume restores `Configured` with the same address. A
    /// disconnect from here resets to `Detached` like anywhere
    /// else — a suspended gadget that loses the cable does not
    /// resume into a stale configuration.
    Suspended(u8),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EnumerationEvent {
    /// Role became device / cable attached: gadget started.
    Attach,
    /// Host `SET_ADDRESS`.
    SetAddress(u8),
    /// Host `SET_CONFIGURATION` (0 = unconfigure).
    SetConfiguration(u8),
    /// Cable removed or role lost.
    Disconnect,
    /// Host bus suspend (only from configured in this model:
    /// suspend before configuration is a host protocol error
    /// here, EP0 stalls, state unchanged).
    Suspend,
    /// Host resume signalling.
    Resume,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EnumerationError {
    /// Event not valid in this state (host protocol error;
    /// EP0 stalls, state unchanged).
    InvalidForState,
    /// Address 0 or above 127.
    BadAddress,
    /// Only configuration 1 exists on the composite gadget.
    BadConfiguration,
}

pub fn enumerate(
    state: EnumerationState,
    event: EnumerationEvent,
) -> Result<EnumerationState, EnumerationError> {
    use EnumerationEvent::*;
    use EnumerationState::*;
    match (state, event) {
        (_, Disconnect) => Ok(Detached),
        (Detached, Attach) => Ok(Attached),
        (Attached, SetAddress(addr)) | (Addressed(_), SetAddress(addr)) => {
            if addr == 0 || addr > 127 {
                Err(EnumerationError::BadAddress)
            } else {
                Ok(Addressed(addr))
            }
        }
        (Addressed(addr), SetConfiguration(1)) => Ok(Configured(addr)),
        (Configured(addr), SetConfiguration(0)) => Ok(Addressed(addr)),
        (Configured(addr), SetConfiguration(1)) => Ok(Configured(addr)),
        (Configured(addr), Suspend) => Ok(Suspended(addr)),
        (Suspended(addr), Resume) => Ok(Configured(addr)),
        (_, SetConfiguration(cfg)) if cfg > 1 => Err(EnumerationError::BadConfiguration),
        _ => Err(EnumerationError::InvalidForState),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_decisions_are_fail_closed() {
        assert_eq!(role_action(TypecDataRole::Device), RoleAction::StartGadget);
        assert_eq!(role_action(TypecDataRole::None), RoleAction::StopGadget);
        assert_eq!(role_action(TypecDataRole::Host), RoleAction::RefuseHost);
        assert_eq!(
            DtRoleSource {
                dr_mode: DrMode::Peripheral
            }
            .data_role(),
            TypecDataRole::Device
        );
        assert_eq!(
            DtRoleSource {
                dr_mode: DrMode::Otg
            }
            .data_role(),
            TypecDataRole::None,
            "OTG with no TCPC source does not guess a role"
        );
    }

    #[test]
    fn enumeration_lifecycle_and_replug() {
        let mut s = EnumerationState::Detached;
        assert_eq!(
            enumerate(s, EnumerationEvent::SetAddress(5)),
            Err(EnumerationError::InvalidForState)
        );
        s = enumerate(s, EnumerationEvent::Attach).expect("attach");
        assert_eq!(
            enumerate(s, EnumerationEvent::SetAddress(0)),
            Err(EnumerationError::BadAddress)
        );
        assert_eq!(
            enumerate(s, EnumerationEvent::SetAddress(200)),
            Err(EnumerationError::BadAddress)
        );
        s = enumerate(s, EnumerationEvent::SetAddress(7)).expect("address");
        assert_eq!(
            enumerate(s, EnumerationEvent::SetConfiguration(2)),
            Err(EnumerationError::BadConfiguration)
        );
        s = enumerate(s, EnumerationEvent::SetConfiguration(1)).expect("configure");
        assert_eq!(s, EnumerationState::Configured(7));
        // Unconfigure then reconfigure (host re-enumeration).
        s = enumerate(s, EnumerationEvent::SetConfiguration(0)).expect("unconfigure");
        s = enumerate(s, EnumerationEvent::SetConfiguration(1)).expect("reconfigure");
        // Replug from configured: clean detached, attach again.
        s = enumerate(s, EnumerationEvent::Disconnect).expect("disconnect");
        assert_eq!(s, EnumerationState::Detached);
        s = enumerate(s, EnumerationEvent::Attach).expect("re-attach");
        assert_eq!(s, EnumerationState::Attached);
    }

    #[test]
    fn enumeration_suspend_resume() {
        use EnumerationEvent::*;
        use EnumerationState::*;
        // Suspend only from configured; resume only from suspended.
        for state in [Detached, Attached, Addressed(7)] {
            assert_eq!(
                enumerate(state, Suspend),
                Err(EnumerationError::InvalidForState)
            );
            assert_eq!(
                enumerate(state, Resume),
                Err(EnumerationError::InvalidForState)
            );
        }
        assert_eq!(
            enumerate(Configured(7), Resume),
            Err(EnumerationError::InvalidForState)
        );
        // Suspend retains the address; resume restores configured.
        let s = enumerate(Configured(7), Suspend).expect("suspend");
        assert_eq!(s, Suspended(7));
        // No host protocol moves while suspended, and a second
        // suspend is not a no-op.
        for event in [
            Attach,
            SetAddress(9),
            SetConfiguration(0),
            SetConfiguration(1),
            Suspend,
        ] {
            assert_eq!(
                enumerate(s, event),
                Err(EnumerationError::InvalidForState),
                "{event:?}"
            );
        }
        assert_eq!(enumerate(s, Resume), Ok(Configured(7)));
        // Disconnect while suspended resets clean, never resumes
        // into the stale configuration.
        assert_eq!(enumerate(s, Disconnect), Ok(Detached));
        assert_eq!(
            enumerate(Detached, Resume),
            Err(EnumerationError::InvalidForState)
        );
    }
}
