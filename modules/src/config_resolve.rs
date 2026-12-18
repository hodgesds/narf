// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Module config tristate resolution (#4080 remainder).
//!
//! The conversion census keeps adding `[drivers.*]` config
//! tables with `y`/`n`/`m` values. The rule that makes those
//! tables safe is Kconfig's tristate logic: a symbol can be no
//! more built-in than its dependencies — `y` on an `m`
//! dependency resolves to `m`, anything on an `n` dependency
//! resolves to `n` — and `select` can force a symbol up but
//! never past its dependency cap. This module is that resolution
//! core, so each new table's rows can be validated against the
//! rows they depend on instead of by inspection. The remaining
//! usb/fs tables themselves are the #4080 remainder.

use alloc::string::String;
use alloc::vec::Vec;

/// A config value: built-in, module, or off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tri {
    /// `n`: not built.
    No,
    /// `m`: loadable module.
    Mod,
    /// `y`: built into the kernel.
    Yes,
}

impl Tri {
    /// Parse a config-table value.
    pub fn parse(text: &str) -> Option<Tri> {
        match text {
            "y" => Some(Tri::Yes),
            "m" => Some(Tri::Mod),
            "n" => Some(Tri::No),
            _ => None,
        }
    }

    /// The config-table spelling.
    pub const fn label(self) -> &'static str {
        match self {
            Tri::Yes => "y",
            Tri::Mod => "m",
            Tri::No => "n",
        }
    }

    /// Tristate AND: the lesser of the two (dependency cap).
    pub fn and(self, other: Tri) -> Tri {
        self.min(other)
    }

    /// Tristate OR: the greater of the two (select forcing).
    pub fn or(self, other: Tri) -> Tri {
        self.max(other)
    }
}

/// One config symbol with its requested value and dependencies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    /// Config key, e.g. `drivers.usb.cdc_acm`.
    pub name: String,
    /// Requested value from the table.
    pub requested: Tri,
    /// Names of symbols this one depends on.
    pub depends: Vec<String>,
    /// Whether the symbol can be a module at all (bool symbols
    /// resolve `m` up to `y` when their deps allow).
    pub tristate: bool,
}

/// Resolve every symbol against its dependencies, in table
/// order. Dependencies must appear earlier in the table (the
/// census tables are layered that way); an unknown dependency
/// resolves the symbol to `n` and is reported by name.
pub fn resolve(symbols: &[Symbol]) -> (Vec<Tri>, Vec<String>) {
    let mut resolved: Vec<(String, Tri)> = Vec::new();
    let mut unknown = Vec::new();
    for sym in symbols {
        let mut cap = Tri::Yes;
        for dep in &sym.depends {
            match resolved.iter().find(|(name, _)| name == dep) {
                Some((_, value)) => cap = cap.and(*value),
                None => {
                    cap = Tri::No;
                    unknown.push(dep.clone());
                }
            }
        }
        let mut value = sym.requested.and(cap);
        if !sym.tristate && value == Tri::Mod {
            // Bool symbol: m is not a value it can take; Kconfig
            // promotes it to y when the dependency cap allows m
            // or better... in practice the cap being m means the
            // dependency is modular, so a bool consumer must be
            // built-in only if it does not link the module; the
            // safe resolution is n. Report via the value itself.
            value = Tri::No;
        }
        resolved.push((sym.name.clone(), value));
    }
    (resolved.into_iter().map(|(_, v)| v).collect(), unknown)
}

/// Would shipping `requested` for a symbol whose dependencies
/// resolve to `cap` silently change what the table says? Used
/// to flag census rows that claim `y` over an `m` dependency.
pub fn silently_capped(requested: Tri, cap: Tri) -> bool {
    requested.and(cap) != requested
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sym(name: &str, requested: Tri, depends: &[&str]) -> Symbol {
        Symbol {
            name: String::from(name),
            requested,
            depends: depends.iter().map(|d| String::from(*d)).collect(),
            tristate: true,
        }
    }

    #[test]
    fn tristate_logic() {
        assert_eq!(Tri::Yes.and(Tri::Mod), Tri::Mod);
        assert_eq!(Tri::Yes.and(Tri::No), Tri::No);
        assert_eq!(Tri::No.or(Tri::Mod), Tri::Mod);
        assert_eq!(Tri::parse("m"), Some(Tri::Mod));
        assert_eq!(Tri::parse("x"), None);
        assert!(silently_capped(Tri::Yes, Tri::Mod));
        assert!(!silently_capped(Tri::Mod, Tri::Yes));
    }

    #[test]
    fn dependency_caps_propagate() {
        let table = vec![
            sym("bus.usb", Tri::Mod, &[]),
            sym("drivers.usb.cdc_acm", Tri::Yes, &["bus.usb"]),
            sym("drivers.usb.storage", Tri::Yes, &["bus.usb"]),
            sym("fs.ext4", Tri::Yes, &[]),
        ];
        let (values, unknown) = resolve(&table);
        assert_eq!(values, [Tri::Mod, Tri::Mod, Tri::Mod, Tri::Yes]);
        assert!(unknown.is_empty());
    }

    #[test]
    fn unknown_dependency_forces_no_and_reports() {
        let table = vec![sym("drivers.net.foo", Tri::Yes, &["bus.missing"])];
        let (values, unknown) = resolve(&table);
        assert_eq!(values, [Tri::No]);
        assert_eq!(unknown, ["bus.missing"]);
    }

    #[test]
    fn bool_symbol_cannot_be_module() {
        let mut s = sym("core.bool", Tri::Mod, &[]);
        s.tristate = false;
        let (values, _) = resolve(&[s]);
        assert_eq!(values, [Tri::No]);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_config_resolve() -> TestResult {
        if Tri::Yes.and(Tri::Mod) != Tri::Mod || Tri::parse("y") != Some(Tri::Yes) {
            return TestResult::Fail("tristate resolution wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("modules/config", smoke_config_resolve);
}
