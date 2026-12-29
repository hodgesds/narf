// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The interface identifiers of the addresses that a device makes itself
//! (`ipv6_generate_eui64`, `ipv6_generate_stable_address`, net/ipv6/addrconf.c).

use narf_lib::sysctl::ipv6::{self as sysctl, Key};
use narf_lib::sysctl::ipv6_net::{self as net6, NetKey};

use super::{addrs, conf};

/// `ARPHRD_NONE`: a device without a hardware address.
pub(super) fn has_no_address(iface: &str) -> bool {
    crate::tun_pi::noarp_ha(iface).is_some()
        || crate::wireguard::device::noarp_ha(iface).is_some()
        || crate::xfrm::dev::noarp_ha(iface).is_some()
}

/// `ipv6_reserved_interfaceid` (RFC 5453).
pub(super) fn is_reserved(id: &[u8; 8]) -> bool {
    let id = u64::from_be_bytes(*id);
    id == 0 || id & !0x01ff_ffff == 0x0200_5eff_fe00_0000 || id & !0x7f == 0xfdff_ffff_ffff_ff80
}

/// `ipv6_generate_stable_address`: the first 8 bytes of `prefix` and the identifier that
/// RFC 7217 makes for them, the device and the attempt `retry` from the secret of the
/// device or of its namespace; `None` without one.
pub(super) fn stable(
    net_ns_id: u64,
    iface: &str,
    prefix: &[u8; 16],
    retry: u8,
) -> Option<[u8; 16]> {
    let secret =
        sysctl::secret(net_ns_id, Some(iface)).or_else(|| sysctl::secret(net_ns_id, None))?;
    // `dev->perm_addr`.
    let mac = crate::nic::with_control(iface, |nic| nic.permanent_mac())
        .ok()
        .or_else(|| crate::iface::lookup_in(net_ns_id, iface).map(|dev| dev.mac))
        .unwrap_or_default();
    // The secret, the prefix, the hardware address in 32 bytes and the attempt.
    let mut data = [0u8; 64];
    data[..16].copy_from_slice(&secret);
    data[16..24].copy_from_slice(&prefix[..8]);
    data[24..30].copy_from_slice(&mac);
    let retries = net6::get(net_ns_id, NetKey::IdgenRetries);
    for retry in retry..=u8::MAX {
        data[56] = retry;
        let digest = narf_crypto::pbkdf2_sha1::sha1_transform(&data);
        let mut id = [0u8; 8];
        id[..4].copy_from_slice(&digest[0].to_ne_bytes());
        id[4..].copy_from_slice(&digest[1].to_ne_bytes());
        if !is_reserved(&id) {
            return Some(addrs::slaac_compose(prefix, 64, &id));
        }
        if i64::from(retry) >= retries {
            break;
        }
    }
    None
}

/// An address that a device makes for a prefix.
#[derive(Clone, Copy, Debug)]
pub(super) struct Made {
    pub(super) addr: [u8; 16],
    /// `IFA_F_STABLE_PRIVACY` or nothing.
    pub(super) flags: u32,
    /// It ends with the token of the device.
    pub(super) tokenized: bool,
}

/// `addrconf_prefix_rcv`: the address of `iface`, whose hardware address is `mac`, in the
/// advertised `prefix` of 64 bits.
pub(super) fn for_prefix(
    net_ns_id: u64,
    iface: &str,
    mac: [u8; 6],
    prefix: &[u8; 16],
) -> Option<Made> {
    let with_id = |id: &[u8]| {
        let mut addr = *prefix;
        addr[8..].copy_from_slice(id);
        addr
    };
    let token = conf::get(net_ns_id, iface).token;
    if token != [0; 16] {
        return Some(Made {
            addr: with_id(&token[8..]),
            flags: 0,
            tokenized: true,
        });
    }
    let mode = sysctl::device_in(net_ns_id, iface, Key::AddrGenMode);
    // `is_addr_mode_generate_stable`.
    if matches!(
        mode,
        sysctl::GEN_MODE_STABLE_PRIVACY | sysctl::GEN_MODE_RANDOM
    ) {
        if let Some(addr) = stable(net_ns_id, iface, prefix, 0) {
            return Some(Made {
                addr,
                flags: addrs::IFA_F_STABLE_PRIVACY,
                tokenized: false,
            });
        }
    }
    let addr = if has_no_address(iface) {
        // `ipv6_inherit_eui64`.
        with_id(&addrs::link_local_of(net_ns_id, iface)?[8..])
    } else {
        with_id(&addrs::ifid_eui48(iface, mac))
    };
    Some(Made {
        addr,
        flags: 0,
        tokenized: false,
    })
}
