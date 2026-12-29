// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/sctp/ipv6.c (sctp_inet6_cmp_addr), net/sctp/bind_addr.c
// (sctp_bind_addr_conflict), net/ipv4/inet_connection_sock.c (inet_rcv_saddr_equal),
// net/ipv6/inet6_hashtables.c (compute_score).
// Linux kernel credits: see LICENSES.md.

//! Where SCTP, DCCP and MPTCP endpoints are, those of AF_INET6 sockets that serve IPv4
//! as well among them: which of them share a port, and whose a packet is.

/// Where an endpoint is: the CID of AF_VSOCK, or an IP address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AltAddr {
    /// A CID, or an IPv4 address; 0 is any.
    Short(u32),
    /// An IPv6 address, never a v4-mapped one; `::` is any.
    V6([u8; 16]),
}

impl Default for AltAddr {
    fn default() -> Self {
        Self::Short(0)
    }
}

impl From<u32> for AltAddr {
    fn from(addr: u32) -> Self {
        Self::Short(addr)
    }
}

impl From<[u8; 16]> for AltAddr {
    /// A v4-mapped address is an IPv4 one.
    fn from(addr: [u8; 16]) -> Self {
        match core::net::Ipv6Addr::from(addr).to_ipv4_mapped() {
            Some(ip) => Self::Short(ip.into()),
            None => Self::V6(addr),
        }
    }
}

impl AltAddr {
    #[must_use]
    pub fn is_any(self) -> bool {
        matches!(self, Self::Short(0)) || self.is_any6()
    }

    fn is_any6(self) -> bool {
        self == Self::V6([0; 16])
    }

    fn is_v6(self) -> bool {
        matches!(self, Self::V6(_))
    }

    /// The address from which a packet to this one goes, an address of the host: the
    /// preferred source of its route.
    #[must_use]
    pub(super) fn source_to(self) -> Self {
        match self {
            Self::Short(ip) if ip >> 24 == 127 => Self::Short(0x7f00_0001),
            to => to,
        }
    }
}

/// What a socket is bound to.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Place {
    pub addr: AltAddr,
    /// An AF_INET6 socket.
    pub inet6: bool,
    /// `sk_ipv6only`.
    pub v6only: bool,
}

/// `sctp_inet6_cmp_addr`, for an AF_INET6 socket.
fn sctp_same(one: AltAddr, two: AltAddr, v6only: bool) -> bool {
    if v6only && one.is_v6() != two.is_v6() {
        return false;
    }
    one.is_any() || two.is_any() || one == two
}

impl Place {
    /// Whether a packet to `to` is for the socket here (`compute_score`, or for `sctp`
    /// `sctp_bind_addr_match`).
    pub fn takes(&self, sctp: bool, to: AltAddr) -> bool {
        if sctp && self.inet6 {
            return sctp_same(self.addr, to, self.v6only);
        }
        match to {
            AltAddr::Short(_) => {
                self.addr == to
                    || self.addr == AltAddr::Short(0)
                    || (self.addr.is_any6() && !self.v6only)
            }
            AltAddr::V6(_) => self.addr == to || self.addr.is_any6(),
        }
    }

    /// Whether the socket here keeps one at `new` off its port (`inet_rcv_saddr_equal`,
    /// or for `sctp` `sctp_bind_addr_conflict`).
    pub fn conflicts(&self, sctp: bool, new: &Self) -> bool {
        if sctp && (self.inet6 || new.inet6) {
            // The AF_INET6 one of the two says, the first if both are.
            let by = if self.inet6 { self } else { new };
            return sctp_same(self.addr, new.addr, by.v6only);
        }
        let any6 = |one: &Self, two: &Self| one.addr.is_any6() && (two.addr.is_v6() || !one.v6only);
        let any4 = |one: &Self, two: &Self| one.addr == AltAddr::Short(0) && !two.addr.is_v6();
        self.addr == new.addr
            || any6(self, new)
            || any6(new, self)
            || any4(self, new)
            || any4(new, self)
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};

    use super::*;

    const LOOP4: AltAddr = AltAddr::Short(0x7f00_0001);
    const ANY4: AltAddr = AltAddr::Short(0);
    const ANY6: AltAddr = AltAddr::V6([0; 16]);
    const LOOP6: AltAddr = AltAddr::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

    fn inet(addr: AltAddr) -> Place {
        Place {
            addr,
            ..Place::default()
        }
    }

    fn inet6(addr: AltAddr) -> Place {
        Place {
            addr,
            inet6: true,
            v6only: false,
        }
    }

    fn only6(addr: AltAddr) -> Place {
        Place {
            v6only: true,
            ..inet6(addr)
        }
    }

    /// Who keeps whom off a port, whichever comes first: for MPTCP and DCCP, and for
    /// SCTP, to which 0.0.0.0 is any address of an AF_INET6 socket.
    fn alt_places_that_share_a_port() -> TestResult {
        let cases = [
            (inet6(ANY6), inet(ANY4), true, true),
            (inet6(ANY6), inet(LOOP4), true, true),
            (inet6(ANY6), inet6(LOOP4), true, true),
            (inet6(ANY6), inet6(LOOP6), true, true),
            (only6(ANY6), inet(ANY4), false, false),
            (only6(ANY6), inet(LOOP4), false, false),
            (only6(ANY6), inet6(LOOP6), true, true),
            (inet6(LOOP6), inet(LOOP4), false, false),
            (inet6(LOOP6), inet(ANY4), false, true),
            (inet6(LOOP4), inet(LOOP4), true, true),
            (inet(LOOP4), inet(AltAddr::Short(0x7f00_0002)), false, false),
        ];
        for (one, two, inet, sctp) in cases {
            kt_assert_eq!(
                (one.addr, two.addr, one.conflicts(false, &two)),
                (one.addr, two.addr, inet)
            );
            kt_assert_eq!(
                (one.addr, two.addr, two.conflicts(false, &one)),
                (one.addr, two.addr, inet)
            );
            kt_assert_eq!(
                (one.addr, two.addr, one.conflicts(true, &two)),
                (one.addr, two.addr, sctp)
            );
            kt_assert_eq!(
                (one.addr, two.addr, two.conflicts(true, &one)),
                (one.addr, two.addr, sctp)
            );
        }
        TestResult::Pass
    }
    kernel_test_in!("net/alt-proto", alt_places_that_share_a_port);

    /// Which packets come to a socket.
    fn alt_places_take_their_packets() -> TestResult {
        let cases = [
            (inet(ANY4), true, false),
            (inet(LOOP4), true, false),
            (inet6(ANY6), true, true),
            (only6(ANY6), false, true),
            (inet6(LOOP6), false, true),
            (inet6(LOOP4), true, false),
        ];
        for (place, ipv4, ipv6) in cases {
            for sctp in [false, true] {
                kt_assert_eq!((place.addr, place.takes(sctp, LOOP4)), (place.addr, ipv4));
                kt_assert_eq!((place.addr, place.takes(sctp, LOOP6)), (place.addr, ipv6));
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("net/alt-proto", alt_places_take_their_packets);
}
