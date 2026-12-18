// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! iwlwifi.ko KABI monitor hook admission (Refs #2982).
//!
//! Monitor injection is not carried in iwlwifi.ko because the
//! KABI has no monitor TX hook: the module cannot register a
//! monitor interface or inject frames through the kernel
//! boundary. Adding the hook means versioning it — a module
//! built against a KABI without the hook must keep loading
//! (without monitor), a module requiring a newer hook than
//! the kernel provides must refuse cleanly, and the hook's
//! capability bits must be negotiated, not assumed.
//!
//! This module is that negotiation, pure: KABI version +
//! capability comparison between kernel-provided and
//! module-required, and the admission decision for registering
//! the monitor hook. The KABI wiring slice exposes the hook;
//! this decides whether a given module may use it.

/// KABI monitor hook capability bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorCaps(pub u32);

impl MonitorCaps {
    /// Monitor RX capture delivery.
    pub const RX_CAPTURE: u32 = 1 << 0;
    /// Monitor TX injection.
    pub const TX_INJECT: u32 = 1 << 1;
    /// Radiotap header carriage on RX.
    pub const RADIOTAP_RX: u32 = 1 << 2;
    /// Radiotap TX parameter honouring (rate/retries).
    pub const RADIOTAP_TX: u32 = 1 << 3;
    /// Channel setting from monitor mode.
    pub const CHANNEL_SET: u32 = 1 << 4;

    /// Whether all bits in `required` are present.
    pub const fn satisfies(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }

    /// Intersection of two capability sets.
    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

/// KABI version: major changes break, minor changes add.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct KabiVersion {
    /// Major version.
    pub major: u16,
    /// Minor version.
    pub minor: u16,
}

impl KabiVersion {
    /// First KABI version carrying the monitor hook.
    pub const MONITOR_INTRODUCED: Self = Self { major: 2, minor: 1 };
}

/// What the kernel provides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelMonitorOffer {
    /// Kernel KABI version.
    pub version: KabiVersion,
    /// Monitor capabilities the kernel implements.
    pub caps: MonitorCaps,
}

/// What the module requires / can use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleMonitorNeed {
    /// Minimum KABI version the module was built against.
    pub min_version: KabiVersion,
    /// Capabilities the module requires to register monitor.
    pub required_caps: MonitorCaps,
    /// Capabilities the module can use if offered.
    pub optional_caps: MonitorCaps,
    /// Whether monitor support is optional for this module
    /// (load without it) or required (refuse load).
    pub monitor_optional: bool,
}

/// Negotiation outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorNegotiation {
    /// Monitor hook registered with these capabilities.
    Registered {
        /// Negotiated capability set.
        caps: MonitorCaps,
    },
    /// Module loads without monitor support.
    LoadedWithoutMonitor,
    /// Module must refuse to load.
    RefuseLoad {
        /// Reason, for the load log.
        reason: RefuseReason,
    },
}

/// Why loading was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefuseReason {
    /// Kernel KABI major version incompatible.
    MajorVersionMismatch,
    /// Kernel predates the monitor hook and module requires it.
    HookAbsent,
    /// Required capabilities not offered.
    CapsMissing {
        /// Capability bits the kernel lacks.
        missing: u32,
    },
}

/// Negotiate monitor hook registration.
///
/// Rules:
/// - major version mismatch always refuses (the KABI itself
///   is incompatible, monitor or not);
/// - a kernel predating the hook loads the module without
///   monitor when optional, refuses when required;
/// - required caps must be a subset of offered caps;
/// - negotiated caps are required ∪ (optional ∩ offered):
///   the module never gets a capability it did not declare.
pub fn negotiate_monitor(
    kernel: KernelMonitorOffer,
    module: ModuleMonitorNeed,
) -> MonitorNegotiation {
    if kernel.version.major != module.min_version.major {
        return MonitorNegotiation::RefuseLoad {
            reason: RefuseReason::MajorVersionMismatch,
        };
    }
    if kernel.version < KabiVersion::MONITOR_INTRODUCED || kernel.version < module.min_version {
        return if module.monitor_optional {
            MonitorNegotiation::LoadedWithoutMonitor
        } else {
            MonitorNegotiation::RefuseLoad {
                reason: RefuseReason::HookAbsent,
            }
        };
    }
    if !kernel.caps.satisfies(module.required_caps) {
        let missing = module.required_caps.0 & !kernel.caps.0;
        return if module.monitor_optional {
            MonitorNegotiation::LoadedWithoutMonitor
        } else {
            MonitorNegotiation::RefuseLoad {
                reason: RefuseReason::CapsMissing { missing },
            }
        };
    }
    let negotiated =
        MonitorCaps(module.required_caps.0 | module.optional_caps.intersect(kernel.caps).0);
    MonitorNegotiation::Registered { caps: negotiated }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kernel() -> KernelMonitorOffer {
        KernelMonitorOffer {
            version: KabiVersion { major: 2, minor: 3 },
            caps: MonitorCaps(
                MonitorCaps::RX_CAPTURE
                    | MonitorCaps::TX_INJECT
                    | MonitorCaps::RADIOTAP_RX
                    | MonitorCaps::CHANNEL_SET,
            ),
        }
    }

    fn module() -> ModuleMonitorNeed {
        ModuleMonitorNeed {
            min_version: KabiVersion::MONITOR_INTRODUCED,
            required_caps: MonitorCaps(MonitorCaps::RX_CAPTURE | MonitorCaps::TX_INJECT),
            optional_caps: MonitorCaps(MonitorCaps::RADIOTAP_RX | MonitorCaps::RADIOTAP_TX),
            monitor_optional: false,
        }
    }

    #[test]
    fn negotiation_grants_required_plus_offered_optional() {
        match negotiate_monitor(kernel(), module()) {
            MonitorNegotiation::Registered { caps } => {
                assert!(caps.satisfies(MonitorCaps(MonitorCaps::TX_INJECT)));
                assert!(caps.satisfies(MonitorCaps(MonitorCaps::RADIOTAP_RX)));
                // RADIOTAP_TX not offered: not granted.
                assert!(!caps.satisfies(MonitorCaps(MonitorCaps::RADIOTAP_TX)));
                // CHANNEL_SET offered but undeclared: not granted.
                assert!(!caps.satisfies(MonitorCaps(MonitorCaps::CHANNEL_SET)));
            }
            other => panic!("expected registered, got {other:?}"),
        }
    }

    #[test]
    fn old_kernel_optional_vs_required() {
        let mut old = kernel();
        old.version = KabiVersion { major: 2, minor: 0 };
        assert_eq!(
            negotiate_monitor(old, module()),
            MonitorNegotiation::RefuseLoad {
                reason: RefuseReason::HookAbsent
            }
        );
        let mut optional = module();
        optional.monitor_optional = true;
        assert_eq!(
            negotiate_monitor(old, optional),
            MonitorNegotiation::LoadedWithoutMonitor
        );
    }

    #[test]
    fn major_mismatch_always_refuses() {
        let mut other = kernel();
        other.version = KabiVersion { major: 3, minor: 0 };
        let mut optional = module();
        optional.monitor_optional = true;
        assert_eq!(
            negotiate_monitor(other, optional),
            MonitorNegotiation::RefuseLoad {
                reason: RefuseReason::MajorVersionMismatch
            }
        );
    }

    #[test]
    fn missing_required_caps_reported() {
        let mut need = module();
        need.required_caps = MonitorCaps(MonitorCaps::RADIOTAP_TX);
        assert_eq!(
            negotiate_monitor(kernel(), need),
            MonitorNegotiation::RefuseLoad {
                reason: RefuseReason::CapsMissing {
                    missing: MonitorCaps::RADIOTAP_TX
                }
            }
        );
        need.monitor_optional = true;
        assert_eq!(
            negotiate_monitor(kernel(), need),
            MonitorNegotiation::LoadedWithoutMonitor
        );
    }
}
