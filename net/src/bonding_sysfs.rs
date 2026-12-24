// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bonding sysfs attribute value layer (#4074 remainder).
//!
//! The bonding core, LACP PDU codec, and `bonding_masters`
//! landed; the per-bond `/sys/class/net/<bond>/bonding/*`
//! attributes still need their value layer. This module parses
//! and renders those values in Linux `drivers/net/bonding/`
//! terms: mode names/numbers, `miimon`, `xmit_hash_policy`,
//! `fail_over_mac`, and the `bonding_masters` +/- store syntax.
//! Publishing the attributes through the sysfs hook and the
//! balance-tlb/alb datapath remain the remainder.

use alloc::string::String;

/// Bonding mode (Linux `BOND_MODE_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BondMode {
    /// balance-rr (0).
    BalanceRr,
    /// active-backup (1).
    ActiveBackup,
    /// balance-xor (2).
    BalanceXor,
    /// broadcast (3).
    Broadcast,
    /// 802.3ad (4).
    Ieee8023ad,
    /// balance-tlb (5).
    BalanceTlb,
    /// balance-alb (6).
    BalanceAlb,
}

impl BondMode {
    /// Numeric mode value.
    pub const fn number(self) -> u8 {
        match self {
            BondMode::BalanceRr => 0,
            BondMode::ActiveBackup => 1,
            BondMode::BalanceXor => 2,
            BondMode::Broadcast => 3,
            BondMode::Ieee8023ad => 4,
            BondMode::BalanceTlb => 5,
            BondMode::BalanceAlb => 6,
        }
    }

    /// Sysfs name.
    pub const fn name(self) -> &'static str {
        match self {
            BondMode::BalanceRr => "balance-rr",
            BondMode::ActiveBackup => "active-backup",
            BondMode::BalanceXor => "balance-xor",
            BondMode::Broadcast => "broadcast",
            BondMode::Ieee8023ad => "802.3ad",
            BondMode::BalanceTlb => "balance-tlb",
            BondMode::BalanceAlb => "balance-alb",
        }
    }

    /// Parse a mode store: name or number, optional newline.
    pub fn parse(text: &str) -> Option<BondMode> {
        match text.trim() {
            "balance-rr" | "0" => Some(BondMode::BalanceRr),
            "active-backup" | "1" => Some(BondMode::ActiveBackup),
            "balance-xor" | "2" => Some(BondMode::BalanceXor),
            "broadcast" | "3" => Some(BondMode::Broadcast),
            "802.3ad" | "4" => Some(BondMode::Ieee8023ad),
            "balance-tlb" | "5" => Some(BondMode::BalanceTlb),
            "balance-alb" | "6" => Some(BondMode::BalanceAlb),
            _ => None,
        }
    }

    /// Render the mode show: Linux prints `name number`.
    pub fn render(self) -> String {
        alloc::format!("{} {}", self.name(), self.number())
    }

    /// Modes that use ARP monitoring / miimon failover semantics
    /// differently: 802.3ad uses LACP, tlb/alb use load history.
    pub const fn uses_lacp(self) -> bool {
        matches!(self, BondMode::Ieee8023ad)
    }
}

/// `xmit_hash_policy` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XmitHashPolicy {
    /// layer2.
    Layer2,
    /// layer2+3.
    Layer23,
    /// layer3+4.
    Layer34,
    /// encap2+3.
    Encap23,
    /// encap3+4.
    Encap34,
}

impl XmitHashPolicy {
    /// Parse a policy store (name or number).
    pub fn parse(text: &str) -> Option<XmitHashPolicy> {
        match text.trim() {
            "layer2" | "0" => Some(XmitHashPolicy::Layer2),
            "layer2+3" | "1" => Some(XmitHashPolicy::Layer23),
            "layer3+4" | "2" => Some(XmitHashPolicy::Layer34),
            "encap2+3" | "3" => Some(XmitHashPolicy::Encap23),
            "encap3+4" | "4" => Some(XmitHashPolicy::Encap34),
            _ => None,
        }
    }

    /// Sysfs name.
    pub const fn name(self) -> &'static str {
        match self {
            XmitHashPolicy::Layer2 => "layer2",
            XmitHashPolicy::Layer23 => "layer2+3",
            XmitHashPolicy::Layer34 => "layer3+4",
            XmitHashPolicy::Encap23 => "encap2+3",
            XmitHashPolicy::Encap34 => "encap3+4",
        }
    }
}

/// Parse a `miimon` store (milliseconds, 0 disables). Linux
/// caps it at a sane maximum rather than wrapping timers.
pub fn parse_miimon(text: &str) -> Option<u32> {
    let value: u32 = text.trim().parse().ok()?;
    if value > 3_600_000 {
        return None;
    }
    Some(value)
}

/// A `bonding_masters` store: `+bond0` creates, `-bond0`
/// destroys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MastersStore {
    /// Create this bond.
    Create(String),
    /// Destroy this bond.
    Destroy(String),
}

/// Parse a `bonding_masters` store.
pub fn parse_masters_store(text: &str) -> Option<MastersStore> {
    let text = text.trim();
    let (create, name) = match text.strip_prefix('+') {
        Some(name) => (true, name),
        None => (false, text.strip_prefix('-')?),
    };
    if name.is_empty()
        || name.len() > 15
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return None;
    }
    Some(if create {
        MastersStore::Create(String::from(name))
    } else {
        MastersStore::Destroy(String::from(name))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_parse_render() {
        assert_eq!(BondMode::parse("802.3ad"), Some(BondMode::Ieee8023ad));
        assert_eq!(BondMode::parse("1\n"), Some(BondMode::ActiveBackup));
        assert_eq!(BondMode::parse("balance-foo"), None);
        assert_eq!(BondMode::BalanceAlb.render(), "balance-alb 6");
        assert!(BondMode::Ieee8023ad.uses_lacp());
        assert!(!BondMode::BalanceRr.uses_lacp());
    }

    #[test]
    fn hash_policy_and_miimon() {
        assert_eq!(
            XmitHashPolicy::parse("layer3+4"),
            Some(XmitHashPolicy::Layer34)
        );
        assert_eq!(XmitHashPolicy::Encap23.name(), "encap2+3");
        assert_eq!(parse_miimon("100\n"), Some(100));
        assert_eq!(parse_miimon("0"), Some(0));
        assert_eq!(parse_miimon("-5"), None);
        assert_eq!(parse_miimon("99999999"), None);
    }

    #[test]
    fn masters_store() {
        assert_eq!(
            parse_masters_store("+bond0\n"),
            Some(MastersStore::Create(String::from("bond0")))
        );
        assert_eq!(
            parse_masters_store("-bond1"),
            Some(MastersStore::Destroy(String::from("bond1")))
        );
        assert_eq!(parse_masters_store("bond0"), None);
        assert_eq!(parse_masters_store("+"), None);
        assert_eq!(parse_masters_store("+bad/name"), None);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_bonding_sysfs() -> TestResult {
        if BondMode::parse("active-backup") != Some(BondMode::ActiveBackup)
            || parse_masters_store("+bond0").is_none()
        {
            return TestResult::Fail("bonding sysfs values wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/bonding", smoke_bonding_sysfs);
}
