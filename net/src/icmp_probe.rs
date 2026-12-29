// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Extended echo requests (RFC 8335, PROBE), which ask whether a device of this host is
//! there, by its name, its number or an address of it (`icmp_build_probe`, net/ipv4/icmp.c of
//! v7.4). ICMPv4 and ICMPv6 ones are answered while `net.ipv4.icmp_echo_enable_probe` is on.

use narf_lib::sysctl::ipv4_net::{self as sysctl, NetKey};

use crate::iface::{self, NetIfaceSnapshot};
use crate::ipv6::addrs::{self, AddrState};
use crate::{ifaddr, ipv4::Ipv4Addr};

/// `ICMP_EXT_ECHO`, `ICMP_EXT_ECHOREPLY`.
pub const REQUEST: u8 = 42;
pub const REPLY: u8 = 43;
/// `ICMPV6_EXT_ECHO_REQUEST`, `ICMPV6_EXT_ECHO_REPLY`.
pub const REQUEST6: u8 = 160;
pub const REPLY6: u8 = 161;

/// `ICMP_EXT_CODE_MAL_QUERY`, `ICMP_EXT_CODE_NO_IF`.
const MALFORMED: u8 = 1;
const NO_DEVICE: u8 = 2;

/// `ICMP_EXT_ECHOREPLY_*`: the device is up, and has addresses.
const ACTIVE: u8 = 1 << 2;
const HAS_IPV4: u8 = 1 << 1;
const HAS_IPV6: u8 = 1;

/// The device that an Interface Identification Object names, `None` if there is no such one.
type Named = Option<NetIfaceSnapshot>;

/// Whether extended echo requests are answered.
pub(crate) fn is_on(net_ns_id: u64) -> bool {
    sysctl::is_on(net_ns_id, NetKey::IcmpEchoEnableProbe)
}

/// What `request`, an extended echo request from its ICMP header on, is answered with: the
/// code of the reply and the last byte of its header, which stands for the sequence's lower
/// half. The rest is as in the request. `None` if it is not answered.
pub(crate) fn answer(net_ns_id: u64, request: &[u8]) -> Option<(u8, u8)> {
    if !is_on(net_ns_id) {
        return None;
    }
    let (header, rest) = request.split_first_chunk::<8>()?;
    // The L bit: it asks for a device of this host, not for one of a neighbour.
    if header[7] & 1 == 0 {
        return None;
    }
    let Some(named) = named(net_ns_id, rest) else {
        return Some((MALFORMED, 0));
    };
    let Some(dev) = named else {
        return Some((NO_DEVICE, 0));
    };
    let mut state = 0;
    if dev.link_up {
        state |= ACTIVE;
    }
    let more = || dev.name != "lo" && !ifaddr::iface_addrs(&dev.name).is_empty();
    if dev.ipv4 != [0; 4] || more() {
        state |= HAS_IPV4;
    }
    let held = addrs::shown_in(net_ns_id);
    if held.iter().any(|ifa| ifa.addr.iface == dev.name) {
        state |= HAS_IPV6;
    }
    Some((header[1], state))
}

/// The device that the object behind the extension header in `rest` names. `None` if it is
/// malformed.
fn named(net_ns_id: u64, rest: &[u8]) -> Option<Named> {
    const EXTENSION: usize = 4;
    const OBJECT: usize = 4;
    /// `sizeof(struct icmp_ext_echo_iio)`.
    const MOST: usize = 24;
    const BY_NAME: u8 = 1;
    const BY_INDEX: u8 = 2;
    const BY_ADDRESS: u8 = 3;
    const IFNAMSIZ: usize = 16;
    let object = rest.get(EXTENSION..)?;
    let &[high, low, _, kind] = object.first_chunk::<OBJECT>()?;
    let len = usize::from(u16::from_be_bytes([high, low]));
    if len <= OBJECT || len > MOST {
        return None;
    }
    let id = object.get(OBJECT..len)?;
    match kind {
        BY_NAME if id.len() < IFNAMSIZ => {
            let end = id.iter().position(|b| *b == 0).unwrap_or(id.len());
            let name = core::str::from_utf8(&id[..end]).ok();
            Some(name.and_then(|name| iface::dev_get_by_name(net_ns_id, name)))
        }
        BY_INDEX => {
            let index = u32::from_be_bytes(id.try_into().ok()?);
            Some(iface::by_index_in(net_ns_id, index))
        }
        BY_ADDRESS => by_address(net_ns_id, id),
        _ => None,
    }
}

/// `struct icmp_ext_echo_ctype3_hdr`, then the address: `ip_dev_find`, `ipv6_dev_find`.
fn by_address(net_ns_id: u64, id: &[u8]) -> Option<Named> {
    const AFI_IP: u16 = 1;
    const AFI_IP6: u16 = 2;
    let (&[high, low, len, _], addr) = id.split_first_chunk::<4>()?;
    if addr.len() != usize::from(len) {
        return None;
    }
    match u16::from_be_bytes([high, low]) {
        AFI_IP => {
            let addr: [u8; 4] = addr.try_into().ok()?;
            let of_net = |name: &str| iface::lookup_in(net_ns_id, name);
            let mut holders = ifaddr::holders(Ipv4Addr(addr)).into_iter();
            let held = holders.find_map(|name| of_net(&name).filter(|dev| dev.name != "lo"));
            let of_lo = || {
                let own = iface::is_local_addr_in(net_ns_id, addr);
                own.then(|| of_net("lo")).flatten()
            };
            Some(held.or_else(of_lo))
        }
        AFI_IP6 => {
            let addr: [u8; 16] = addr.try_into().ok()?;
            let held = addrs::find_in(net_ns_id, &addr, None);
            let held = held.filter(|ifa| {
                !matches!(ifa.addr.state, AddrState::Tentative | AddrState::Duplicate)
            });
            Some(held.and_then(|ifa| iface::lookup_in(net_ns_id, &ifa.addr.iface)))
        }
        _ => None,
    }
}

/// `icmp_build_probe`: a device is found by its name, its number and its addresses, and the
/// reply says what state it is in. A request that is malformed or for no device is told so;
/// one that is not for this host, or while the setting is off, gets no answer.
#[cfg(any(test, feature = "kernel-test"))]
fn probes_say_what_state_a_device_is_in() -> narf_kernel_test::TestResult {
    use alloc::vec::Vec;
    use narf_kernel_test::TestResult;
    const NET: u64 = 0x7636_00b3;
    const NAME: &str = "probe-a";
    const OWN6: [u8; 16] = [0xfd, 0, 0, 0x7e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    fn discard(_: &[u8], _: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    let run = || {
        let ask_with = |local: u8, kind: u8, id: &[u8]| {
            let mut request = alloc::vec![REQUEST, 0, 0, 0, 0, 7, 5, local, 0x20, 0, 0, 0];
            request.extend_from_slice(&((4 + id.len()) as u16).to_be_bytes());
            request.extend_from_slice(&[3, kind]);
            request.extend_from_slice(id);
            answer(NET, &request)
        };
        let ask = |kind: u8, id: &[u8]| ask_with(1, kind, id);
        let by_addr = |family: u8, addr: &[u8]| -> Vec<u8> {
            let mut id = alloc::vec![0, family, addr.len() as u8, 0];
            id.extend_from_slice(addr);
            id
        };
        if ask(1, NAME.as_bytes()).is_some() {
            return Err("a probe is answered although icmp_echo_enable_probe is off");
        }
        sysctl::set(NET, NetKey::IcmpEchoEnableProbe, 1);
        if ask_with(0, 1, NAME.as_bytes()).is_some() {
            return Err("a probe for a neighbour's device is answered");
        }
        if ask(1, NAME.as_bytes()) != Some((0, 0)) {
            return Err("a device that is down and has no address is not told of as such");
        }
        iface::add_addr(NAME, [10, 78, 0, 1], 24);
        iface::set_link_state(NAME, true);
        let has6 = addrs::shown_in(NET);
        let has6 = u8::from(has6.iter().any(|ifa| ifa.addr.iface == NAME));
        let index = iface::ifindex_of(NAME).unwrap_or(0).to_be_bytes();
        let up = Some((0, ACTIVE | HAS_IPV4 | has6));
        if ask(2, &index) != up || ask(3, &by_addr(1, &[10, 78, 0, 1])) != up {
            return Err("a device is not found by its number or its IPv4 address");
        }
        let config = addrs::Ifa6Config {
            flags: addrs::IFA_F_NODAD,
            ..Default::default()
        };
        if addrs::configure_in(NET, NAME, OWN6, 64, config).is_err() {
            return Err("the device takes no address");
        }
        if ask(3, &by_addr(2, &OWN6)) != Some((0, ACTIVE | HAS_IPV4 | HAS_IPV6)) {
            return Err("a device is not found by its IPv6 address");
        }
        let nobody = [
            ask(1, b"nobody"),
            ask(2, &[0x7f, 0, 0, 0]),
            ask(3, &by_addr(1, &[10, 78, 0, 9])),
        ];
        if nobody != [Some((NO_DEVICE, 0)); 3] {
            return Err("a device that is not there is not told of as such");
        }
        let wrong = [
            ask(1, b""),
            ask(1, &[b'a'; 16]),
            ask(2, &[0; 3]),
            ask(3, &by_addr(1, &[0; 16])),
            ask(3, &by_addr(9, &[0; 4])),
            ask(4, &[0; 4]),
            answer(NET, &[REQUEST, 0, 0, 0, 0, 7, 5, 1]),
        ];
        if wrong != [Some((MALFORMED, 0)); 7] {
            return Err("a malformed probe is not told of as such");
        }
        Ok(())
    };
    crate::create_network_namespace(NET);
    iface::register(NAME, [2, 0, 0, 0, 0x76, 0xb3], discard);
    iface::set_net_ns(NAME, NET);
    let outcome = run();
    iface::unregister(NAME);
    crate::release_network_namespace(NET);
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(any(test, feature = "kernel-test"))]
narf_kernel_test::kernel_test_in!("net/icmp_limit", probes_say_what_state_a_device_is_in);
