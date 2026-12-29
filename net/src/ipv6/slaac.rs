// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Stateless Address Autoconfiguration — RFC 4862 + RFC 8981.
//!
//! References (public-only):
//! - RFC 4862 — IPv6 Stateless Address Autoconfiguration (S. Thomson,
//!   T. Narten, T. Jinmei, Sep 2007). §4 (overview), §5.3 (creation of
//!   link-local addresses), §5.4 (DAD), §5.5.3 (autonomous address-
//!   configuration), §5.5.4 (state transitions for preferred / valid
//!   lifetimes).
//!   <https://datatracker.ietf.org/doc/html/rfc4862>
//! - RFC 8981 — Temporary Addresses for IPv6 (F. Gont, S. Krishnan,
//!   T. Narten, R. Draves, Feb 2021). §3 (constants), §3.3 (privacy
//!   address generation).
//!   <https://datatracker.ietf.org/doc/html/rfc8981>
//! - RFC 7217 — Stable Privacy-Enhanced IIDs (F. Gont, Apr 2014).
//!   <https://datatracker.ietf.org/doc/html/rfc7217>
//!
//! Two address kinds per autonomous PIO:
//! - Stable: prefix || EUI-64-from-MAC (or RFC-7217 opaque IID).
//! - Temporary: prefix || random IID rotated every ~24h.
//!
//! Both run DAD on creation. The stable one feeds source-address
//! selection's "use the same scope first" rule; the temporary one is
//! preferred for new outbound flows but is left in place until its
//! valid lifetime expires.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use super::addrs::{self, link_local_from_mac, AddrScope, AddrState, Ipv6IfAddr, FOREVER_NS};
use super::ifid;
use super::ndp::RaPrefix;

/// What an advertisement says beside its prefixes.
#[derive(Copy, Clone, Debug, Default)]
pub struct SlaacConfig {
    /// New addresses are used while others are asked for them (RFC 4429).
    pub optimistic: bool,
}

/// Generated address tuple (the caller will install it into the addr
/// registry and run DAD).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlaacAddress {
    pub addr: [u8; 16],
    pub prefix_len: u8,
    pub preferred_lifetime_s: u32,
    pub valid_lifetime_s: u32,
}

/// Drop a tentative link-local at iface-up time.
///
/// Returns the constructed `Ipv6IfAddr` for the caller to install in
/// the registry and trigger DAD on. Idempotent: if a link-local is
/// already bound it is replaced.
pub fn link_local(iface: &str, mac: [u8; 6], now_ns: u64) -> Ipv6IfAddr {
    let addr = link_local_from_mac(mac);
    let entry = Ipv6IfAddr {
        iface: String::from(iface),
        addr,
        prefix_len: 64,
        state: AddrState::Tentative,
        scope: AddrScope::LinkLocal,
        // Link-local lifetimes are infinite (RFC 4291 §2.5.6).
        preferred_deadline_ns: u64::MAX,
        valid_deadline_ns: u64::MAX,
        temporary: false,
    };
    addrs::add(entry.clone());
    let _ = now_ns; // reserved for future DAD timer expansion
    entry
}

/// Process one PIO (Prefix Information Option) from an RA
/// (`addrconf_prefix_rcv`, RFC 4862 §5.5.3): the interface takes a stable
/// address from the prefix, or refreshes the lifetimes of the one it has.
/// Returns that one; it takes no more than `max_addresses` in all. Where
/// `use_tempaddr` asks for them, temporary ones come with it ([`super::tempaddr`]).
///
/// Skipped silently when:
/// - `pio.autonomous == false` (A=0)
/// - `pio.prefix_len != 64` (RFC 7421: SLAAC requires /64)
/// - `pio.preferred_lifetime_s > pio.valid_lifetime_s` (malformed)
/// - The prefix is link-local or multicast (must not be auto-configured
///   this way)
pub fn process_pio(
    iface: &str,
    mac: [u8; 6],
    pio: &RaPrefix,
    cfg: SlaacConfig,
    now_ns: u64,
) -> Vec<SlaacAddress> {
    if !pio.autonomous || !pio.usable() {
        return Vec::new();
    }
    let net_ns_id = addrs::iface_namespace(iface);
    let taken = take_prefix(net_ns_id, iface, mac, pio, cfg, now_ns);
    taken.ok().flatten().into_iter().collect()
}

/// `addrconf_prefix_rcv_add_addr` with the address that `iface` has in the usable prefix
/// `pio`. `None` where that is over and `iface` never had one; an error where `iface` can
/// have none, since the prefix is not one of 64 bits, `iface` has no identifier, or no room.
pub(super) fn take_prefix(
    net_ns_id: u64,
    iface: &str,
    mac: [u8; 6],
    pio: &RaPrefix,
    cfg: SlaacConfig,
    now_ns: u64,
) -> Result<Option<SlaacAddress>, ()> {
    if pio.prefix_len != 64 {
        return Err(());
    }
    let max_addresses = narf_lib::sysctl::ipv6::max_addresses(iface);
    let deadline = |lifetime_s: u32| match lifetime_s {
        u32::MAX => FOREVER_NS,
        s => now_ns.saturating_add(u64::from(s) * 1_000_000_000),
    };
    // With the identifier that the device has for it.
    let mut made = ifid::for_prefix(net_ns_id, iface, mac, &pio.prefix).ok_or(())?;
    if cfg.optimistic {
        made.flags |= addrs::IFA_F_OPTIMISTIC;
    }
    let addr = Ipv6IfAddr {
        iface: String::from(iface),
        addr: made.addr,
        prefix_len: pio.prefix_len,
        // Until DAD passes (`addrs::dad_pass`).
        state: AddrState::Tentative,
        scope: addrs::scope_of(&made.addr),
        preferred_deadline_ns: deadline(pio.preferred_lifetime_s),
        valid_deadline_ns: deadline(pio.valid_lifetime_s),
        temporary: false,
    };
    let taken = SlaacAddress {
        addr: made.addr,
        prefix_len: pio.prefix_len,
        preferred_lifetime_s: pio.preferred_lifetime_s,
        valid_lifetime_s: pio.valid_lifetime_s,
    };
    if !addrs::autoconf_in(net_ns_id, addr, made, max_addresses, now_ns) {
        return if pio.valid_lifetime_s == 0 {
            Ok(None)
        } else {
            Err(())
        };
    }
    // The lifetimes it has now may end before those it had.
    super::timer::arm_at(deadline(pio.preferred_lifetime_s));
    Ok(Some(taken))
}

/// Mark an address as DAD-passed → Preferred.
pub fn dad_passed(iface: &str, addr: &[u8; 16]) {
    addrs::set_state(iface, addr, AddrState::Preferred);
}

/// Another node has the tentative `addr`: see [`addrs::dad_failed_in`].
pub fn dad_failed(iface: &str, addr: &[u8; 16]) {
    addrs::dad_failed_in(addrs::iface_namespace(iface), iface, addr);
}
