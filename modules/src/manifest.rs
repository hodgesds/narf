// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Module manifest.
//!
//! Parsed from the `.modinfo` section's NUL-separated key=value list.
//! Linux ref: `linux/kernel/module/main.c::get_modinfo` (`main.c:1714`)
//! and the MODULE_INFO macro family (`include/linux/module.h:184`).
//!
//! NARF extends modinfo with:
//!   * `kernel_abi=0xHEX` — a 32-bit hash of the running kernel build
//!     that the kernel was compiled with. A module whose kernel_abi
//!     doesn't match is rejected at load time.
//!   * `required_caps=NetIface:Write,DmaRegion:Invoke` — cap requirements
//!     enforced by the relocator when the module imports a cap-typed
//!     export.
//!   * `target_domain=net` — the author's default PKS-isolated placement.
//!     A load-authority holder may override it with `domain=` at load time.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use narf_capabilities::{parse_kind, CapKind};

/// Errors from manifest parsing.
#[derive(Debug, PartialEq, Eq)]
pub enum ManifestError {
    /// `.modinfo` was missing or empty.
    Missing,
    /// `name=` key was absent.
    NameMissing,
    /// `kernel_abi=` didn't match the running kernel.
    AbiMismatch { expected: u32, got: u32 },
    /// `required_caps` mentioned an unknown CapKind.
    UnknownCap(String),
    /// `required_caps` had an entry without the `Kind:Right` shape.
    BadCapSpec(String),
    /// `target_domain` mentioned a domain the kernel doesn't expose.
    UnknownDomain(String),
    /// A `depends=` entry is not a valid module name. `depends=` is
    /// module names only — no version constraints (`foo>=1.2`,
    /// `foo=1.2`) and no characters outside `[A-Za-z0-9_-]`.
    /// Carries the offending entry.
    BadDepends(String),
}

/// True iff `name` is a valid module name for `depends=` (and `name=`):
/// ASCII alphanumeric plus `_` and `-`. Version-looking entries
/// (`foo>=1.2`, `foo=1.2`) and anything else — dots, slashes, spaces —
/// fail. `depends=` is module names only; versioning lives in the
/// whole-table `kernel_abi=` hash and per-symbol CRCs (modprobe design
/// record, §4.1).
pub(crate) fn is_valid_module_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Capability requirement: a kind + a right.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RequiredCap {
    pub kind: CapKind,
    /// One of `Read | Write | Grant | Spend | Invoke`. Stored as the
    /// runtime BITS value matching `narf_capabilities::Rights::BITS`.
    pub right: u32,
}

/// Parsed module manifest.
#[derive(Debug, Default, Clone)]
pub struct Manifest {
    pub name: narf_lib::tcb_arena::TcbString,
    pub version: narf_lib::tcb_arena::TcbString,
    pub license: narf_lib::tcb_arena::TcbString,
    pub author: narf_lib::tcb_arena::TcbString,
    pub description: narf_lib::tcb_arena::TcbString,
    pub depends: narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbString>,
    /// Effective caps after the operator-grant policy
    /// (`crate::operator_grant`): the declared `required_caps=`
    /// request intersected with the ambient allowlist and any
    /// operator grant. The relocator gates imports on this set.
    pub required_caps: narf_lib::tcb_arena::TcbVec<RequiredCap>,
    /// Declared caps the operator-grant policy stripped at load.
    /// Empty until the loader applies the policy; kept for
    /// diagnostics so a `CapMissing` load failure can be explained
    /// as "declared but not granted" rather than "not declared".
    pub denied_caps: narf_lib::tcb_arena::TcbVec<RequiredCap>,
    pub target_domain: narf_lib::tcb_arena::TcbString,
    pub kernel_abi: u32,
    /// All raw key=value pairs preserved for `/sys/module/<name>/.modinfo`.
    pub raw: narf_lib::tcb_arena::TcbVec<(
        narf_lib::tcb_arena::TcbString,
        narf_lib::tcb_arena::TcbString,
    )>,
}

/// Parse one `Kind:Right` cap spec. Shared by the manifest's
/// `required_caps=` request and the operator's `caps=` grant, so the
/// two sides of the policy can never disagree on spelling.
pub(crate) fn parse_cap_spec(spec: &str) -> Result<RequiredCap, ManifestError> {
    let mut parts = spec.splitn(2, ':');
    let kind_s = parts
        .next()
        .ok_or_else(|| ManifestError::BadCapSpec(spec.to_string()))?;
    let right_s = parts
        .next()
        .ok_or_else(|| ManifestError::BadCapSpec(spec.to_string()))?;
    let kind = parse_kind(kind_s).map_err(|_| ManifestError::UnknownCap(kind_s.to_string()))?;
    let right = match right_s {
        "Read" => 0b0_0001u32,
        "Write" => 0b0_0010u32,
        "Grant" => 0b0_0100u32,
        "Spend" => 0b0_1000u32,
        "Invoke" => 0b1_0000u32,
        other => {
            return Err(ManifestError::BadCapSpec(other.to_string()));
        }
    };
    Ok(RequiredCap { kind, right })
}

impl Manifest {
    /// Parse a `.modinfo`-shaped byte slice. Lines are split on
    /// either NUL or LF; ASCII `key=value` pairs are captured.
    ///
    /// Linux's `get_modinfo` walks NUL-separated strings written by
    /// the MODULE_INFO macros at compile time.
    pub fn parse(bytes: &[u8], expected_abi: u32) -> Result<Self, ManifestError> {
        if bytes.is_empty() {
            return Err(ManifestError::Missing);
        }
        let mut out = Manifest::default();
        let mut start = 0usize;
        for i in 0..=bytes.len() {
            let at_end = i == bytes.len();
            let is_sep = !at_end && (bytes[i] == 0 || bytes[i] == b'\n');
            if at_end || is_sep {
                if i > start {
                    let raw = &bytes[start..i];
                    if let Ok(s) = core::str::from_utf8(raw) {
                        if let Some(eq) = s.find('=') {
                            let key = s[..eq].trim();
                            let mut val = s[eq + 1..].trim();
                            // Allow `"quoted"` values.
                            if val.starts_with('"') && val.ends_with('"') && val.len() >= 2 {
                                val = &val[1..val.len() - 1];
                            }
                            out.absorb(key, val)?;
                        }
                    }
                }
                start = i + 1;
            }
        }
        if out.name.is_empty() {
            return Err(ManifestError::NameMissing);
        }
        if out.kernel_abi != expected_abi {
            return Err(ManifestError::AbiMismatch {
                expected: expected_abi,
                got: out.kernel_abi,
            });
        }
        Ok(out)
    }

    fn absorb(&mut self, key: &str, val: &str) -> Result<(), ManifestError> {
        self.raw.push((
            narf_lib::tcb_arena::TcbString::copy_from_str(key),
            narf_lib::tcb_arena::TcbString::copy_from_str(val),
        ));
        match key {
            "name" => self.name = narf_lib::tcb_arena::TcbString::copy_from_str(val),
            "version" => self.version = narf_lib::tcb_arena::TcbString::copy_from_str(val),
            "license" => self.license = narf_lib::tcb_arena::TcbString::copy_from_str(val),
            "author" => self.author = narf_lib::tcb_arena::TcbString::copy_from_str(val),
            "description" => self.description = narf_lib::tcb_arena::TcbString::copy_from_str(val),
            "depends" => {
                let deps: Vec<String> = val
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                for dep in &deps {
                    if !is_valid_module_name(dep) {
                        return Err(ManifestError::BadDepends(dep.clone()));
                    }
                }
                self.depends = deps
                    .iter()
                    .map(|d| narf_lib::tcb_arena::TcbString::copy_from_str(d))
                    .collect();
            }
            "required_caps" => {
                for spec in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    self.required_caps.push(parse_cap_spec(spec)?);
                }
            }
            "target_domain" => {
                self.target_domain = narf_lib::tcb_arena::TcbString::copy_from_str(val)
            }
            "kernel_abi" => {
                let v = val.strip_prefix("0x").unwrap_or(val);
                self.kernel_abi = u32::from_str_radix(v, 16).unwrap_or(0);
            }
            _ => {}
        }
        Ok(())
    }

    /// True iff the manifest declares the given required cap: the union
    /// of declared rights for `kind` must satisfy `right` under the
    /// capabilities subset lattice (`Read` ⊂ `Write`/`Invoke`/`Grant`;
    /// see `crate::symbols::right_satisfies`).
    pub fn has_required_cap(&self, kind: CapKind, right: u32) -> bool {
        let held = self
            .required_caps
            .iter()
            .filter(|c| c.kind == kind)
            .fold(0u32, |acc, c| acc | c.right);
        crate::symbols::right_satisfies(held, right)
    }
}
