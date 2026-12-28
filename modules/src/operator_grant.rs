// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Operator grant policy for loadable modules.
//!
//! Two authority questions the signed image must not answer for itself:
//!
//! 1. **Capabilities.** `required_caps=` in `.modinfo` is a *request*
//!    written by the module author. Before this policy the loader took
//!    it at face value, so a signed module could declare any cap kind
//!    at any right — including `Grant`, which satisfies every export
//!    gate in `symbols::right_satisfies` — and the relocator honoured
//!    it. Now the effective set is the declared set intersected with
//!    (a) a narrow ambient allowlist of ordinary driver-registration
//!    caps and (b) an explicit operator grant: `caps=Kind:Right,...`
//!    in the load parameters (the `CAP_SYS_MODULE` holder's own
//!    words, e.g. a modprobe.d `options` line) or
//!    `modules_caps=<name>:Kind:Right,...` on the kernel command
//!    line. Everything else is stripped before relocation and
//!    recorded in `Manifest::denied_caps`; an import that needed a
//!    stripped cap fails the load with the existing `CapMissing`.
//!
//! 2. **Cross-module confinement.** Module text runs at CPL0/EL1 in
//!    the kernel address space. Only PKS separates one module's image
//!    and domain heap from another's: image and heap pages carry the
//!    domain's protection key and `domain::enter` narrows `IA32_PKRS`
//!    to FRAME + the running domain. Under PCID the image window
//!    (PML4[511]) and the domain-heap slot are shared by every domain
//!    clone, with no backend the pages carry no key at all, and on
//!    aarch64 MTE the heap is tagged but the image is not — it cannot
//!    be: a branch does not carry a tag into the PC, so ADRP-derived
//!    pointers to the module's own rodata/statics carry the untagged
//!    value and a tagged image faults on itself (see
//!    `memory/src/module_text.rs::Prot::leaf_flags`). On those
//!    backends a second module in a *different* domain would be
//!    reachable from the first, so the load is refused unless the
//!    operator explicitly accepts unconfined coexistence
//!    (`allow_unconfined=1` load parameter, `modules_allow_unconfined`
//!    on the command line, or naming the module in `modules_load=`).
//!    Same-domain modules already share fate and are unaffected.
//!
//! What this does not claim: FRAME stays reachable from module code
//! on every backend (`enter` leaves the kernel domain open so exports
//! can be called), and CPL0 code can in principle rewrite the very
//! registers that confine it. This policy removes *ambient*
//! authority and *silent* cross-module exposure; it is not a sandbox
//! for a hostile signed image. Signature verification remains the
//! trust root for what may run at all.

use alloc::vec::Vec;

use narf_capabilities::CapKind;
use narf_lib::id::DomainId;

use crate::manifest::{parse_cap_spec, RequiredCap};

/// Right bits, mirroring `manifest::parse_cap_spec`.
pub const RIGHT_READ: u32 = 0b0_0001;
pub const RIGHT_WRITE: u32 = 0b0_0010;
pub const RIGHT_GRANT: u32 = 0b0_0100;
pub const RIGHT_SPEND: u32 = 0b0_1000;
pub const RIGHT_INVOKE: u32 = 0b1_0000;

/// Cap kinds a module may receive from its own declaration alone, at
/// `Read`/`Write` only. These are the ordinary driver-registration
/// and datapath caps the in-tree `.ko` set declares; anything beyond
/// them — a new kind, or `Grant`/`Spend`/`Invoke` at any kind —
/// needs an operator grant. `Firmware` and `Rng` are read-only here:
/// writing firmware state or the RNG is not ambient authority.
const AMBIENT_WRITE_KINDS: &[CapKind] = &[
    CapKind::BusDevice,
    CapKind::DmaBuffer,
    CapKind::NetIface,
    CapKind::PlatformDriver,
    CapKind::BlockDevice,
    CapKind::FilesystemDriver,
    CapKind::Bluetooth,
    CapKind::HwCrypto,
    CapKind::Clock,
    CapKind::Pwm,
    CapKind::CpufreqDriver,
];

/// Kinds ambient at `Read` only (in addition to the write kinds,
/// whose `Read` is obviously ambient too).
const AMBIENT_READ_KINDS: &[CapKind] = &[CapKind::Firmware, CapKind::Rng];

/// True iff `cap` may be granted from the module's own declaration.
#[must_use]
pub fn ambient_allows(cap: RequiredCap) -> bool {
    match cap.right {
        RIGHT_READ => {
            AMBIENT_WRITE_KINDS.contains(&cap.kind) || AMBIENT_READ_KINDS.contains(&cap.kind)
        }
        RIGHT_WRITE => AMBIENT_WRITE_KINDS.contains(&cap.kind),
        // Grant satisfies every gate, Spend and Invoke are authority
        // over other objects: never ambient, whatever the kind.
        _ => false,
    }
}

/// Split `declared` into (effective, denied) given the operator's
/// explicit grant. A declared cap is effective iff it is ambient or
/// the operator granted that kind at a right satisfying it under the
/// same lattice the export gate uses — so an operator `Write` grant
/// covers a declared `Read`, and only an operator `Grant` covers a
/// declared `Grant`.
#[must_use]
pub fn effective_caps(
    declared: &[RequiredCap],
    operator_granted: &[RequiredCap],
) -> (Vec<RequiredCap>, Vec<RequiredCap>) {
    let mut effective = Vec::new();
    let mut denied = Vec::new();
    for cap in declared {
        let granted = operator_granted
            .iter()
            .filter(|g| g.kind == cap.kind)
            .fold(0u32, |acc, g| acc | g.right);
        if ambient_allows(*cap) || crate::symbols::right_satisfies(granted, cap.right) {
            effective.push(*cap);
        } else {
            denied.push(*cap);
        }
    }
    (effective, denied)
}

/// Parse a comma-separated `Kind:Right,...` operator grant (the
/// `caps=` load parameter value). Empty means no grant.
pub fn parse_grant(spec: &str) -> Result<Vec<RequiredCap>, &'static str> {
    let mut out = Vec::new();
    for entry in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        out.push(parse_cap_spec(entry).map_err(|_| "bad caps= grant entry")?);
    }
    Ok(out)
}

/// Parse the `modules_caps=` command-line value for one module:
/// `<name>:Kind:Right,Kind:Right;<other>:...`, with `*` matching any
/// module name. Entries for other modules are ignored; a malformed
/// entry for *this* module (or `*`) is an error rather than a silent
/// non-grant, so an operator typo fails the load it meant to allow.
pub fn cmdline_grant(value: &str, module_name: &str) -> Result<Vec<RequiredCap>, &'static str> {
    let mut out = Vec::new();
    for group in value.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let Some((name, caps)) = group.split_once(':') else {
            return Err("bad modules_caps= group");
        };
        if name != "*" && name != module_name {
            continue;
        }
        out.extend(parse_grant(caps)?);
    }
    Ok(out)
}

/// Whether the live backend separates one module's image + domain
/// heap from another domain's. Only PKS does (see module docs);
/// PCID clones share the image/heap slots, MTE tags the heap but not
/// the image, and no backend tags nothing.
#[must_use]
pub fn backend_separates_cross_module() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        narf_arch::x86_64::pks::is_active()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Pure cross-module decision, split from the backend probe so the
/// policy is testable on any machine: refuse iff the backend cannot
/// separate, the operator has not accepted unconfined coexistence,
/// and a resident module already occupies a different domain.
#[must_use]
pub fn cross_module_refused(
    separates: bool,
    operator_allows_unconfined: bool,
    resident_domains: &[DomainId],
    new_domain: DomainId,
) -> bool {
    !separates && !operator_allows_unconfined && resident_domains.iter().any(|d| *d != new_domain)
}
