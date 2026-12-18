// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! KABI export gate: ambient exports + shadowing (#4018).
//!
//! The link gate is only as strong as the export table: ambient
//! exports (symbols reachable without a capability) widen it,
//! and a module defining a symbol with an exported name shadows
//! the kernel's for later modules. This module is the gate
//! decision: which undefined symbols a module may resolve, which
//! definitions shadow, and the ambient-export census rule that
//! new ambient exports need an explicit pin with a reason.

use alloc::string::String;
use alloc::vec::Vec;

/// One exported kernel symbol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Export {
    /// Symbol name.
    pub name: String,
    /// Reachable without presenting a capability.
    pub ambient: bool,
    /// Pinned in the ambient census with a reason.
    pub pinned_reason: Option<String>,
}

/// Why a module load was refused at the export gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateError {
    /// Undefined symbol not in the export table.
    Unresolved(String),
    /// Module defines a name the kernel exports (shadowing).
    ShadowsExport(String),
    /// Ambient export without a census pin.
    UnpinnedAmbient(String),
}

/// Check a module's undefined symbols against the export table.
pub fn check_undefined(exports: &[Export], undefined: &[&str]) -> Result<(), GateError> {
    for name in undefined {
        match exports.iter().find(|e| e.name == *name) {
            None => return Err(GateError::Unresolved(String::from(*name))),
            Some(export) if export.ambient && export.pinned_reason.is_none() => {
                return Err(GateError::UnpinnedAmbient(String::from(*name)))
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// Check a module's defined symbols for export shadowing.
pub fn check_defined(exports: &[Export], defined: &[&str]) -> Result<(), GateError> {
    for name in defined {
        if exports.iter().any(|e| e.name == *name) {
            return Err(GateError::ShadowsExport(String::from(*name)));
        }
    }
    Ok(())
}

/// The ambient census: ambient exports lacking a pin. The census
/// gate fails when this is non-empty, so widening the ambient
/// surface is always a reviewed, reasoned change.
pub fn unpinned_ambient(exports: &[Export]) -> Vec<String> {
    exports
        .iter()
        .filter(|e| e.ambient && e.pinned_reason.is_none())
        .map(|e| e.name.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn exports() -> Vec<Export> {
        vec![
            Export {
                name: String::from("narf_printk"),
                ambient: true,
                pinned_reason: Some(String::from("diagnostics")),
            },
            Export {
                name: String::from("narf_dma_alloc"),
                ambient: false,
                pinned_reason: None,
            },
            Export {
                name: String::from("narf_secret"),
                ambient: true,
                pinned_reason: None,
            },
        ]
    }

    #[test]
    fn undefined_gate() {
        let e = exports();
        assert!(check_undefined(&e, &["narf_printk", "narf_dma_alloc"]).is_ok());
        assert_eq!(
            check_undefined(&e, &["narf_missing"]),
            Err(GateError::Unresolved(String::from("narf_missing")))
        );
        assert_eq!(
            check_undefined(&e, &["narf_secret"]),
            Err(GateError::UnpinnedAmbient(String::from("narf_secret")))
        );
    }

    #[test]
    fn shadowing_and_census() {
        let e = exports();
        assert!(check_defined(&e, &["my_helper"]).is_ok());
        assert_eq!(
            check_defined(&e, &["narf_printk"]),
            Err(GateError::ShadowsExport(String::from("narf_printk")))
        );
        assert_eq!(unpinned_ambient(&e), ["narf_secret"]);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_kabi_export_gate() -> TestResult {
        let exports = [Export {
            name: String::from("narf_x"),
            ambient: false,
            pinned_reason: None,
        }];
        if check_undefined(&exports, &["narf_y"]).is_ok() {
            return TestResult::Fail("unresolved symbol admitted");
        }
        TestResult::Pass
    }
    kernel_test_in!("modules/kabi", smoke_kabi_export_gate);
}
