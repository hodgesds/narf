// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/icmp.c (icmp_socket_deliver, ip_icmp_error_rfc4884),
// net/ipv6/icmp.c (icmpv6_notify).
// Linux kernel credits: see LICENSES.md.

//! What raw and ping sockets hear of ICMP and ICMPv6 errors, and what the entries of an
//! error queue say of how the error arrived.

use narf_lib::sync::IrqSafeSpinLock;

/// How an ICMP error arrived: what `ip_cmsg_recv` and `ip6_datagram_recv_ctl` say of an
/// entry of the error queue. `A` is an address of its version of IP.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ErrorRx<A> {
    /// Its destination, an address of this host.
    pub dst: A,
    /// The device that it came in from, 0 if that is not known.
    pub ifindex: u32,
    /// The TTL, or the hop limit.
    pub ttl: u8,
    /// The type of service, or the traffic class.
    pub tos: u8,
    /// `skb->tstamp`: when it arrived, in CLOCK_REALTIME nanoseconds.
    pub tstamp_ns: i64,
    pub hwtstamp_ns: Option<u64>,
    /// After how many bytes of the packet that it quotes extensions follow, as RFC 4884
    /// has them; 0 where the error does not say.
    pub original_len: u16,
    /// How much of the quoted packet is not in what the entry holds.
    pub headers: u16,
}

impl<A> ErrorRx<A> {
    /// `ip_icmp_error_rfc4884`: the `ee_data` of an entry that holds `payload`: where the
    /// extensions of the error begin in that, and whether they are well-formed.
    #[must_use]
    pub fn rfc4884(&self, payload: &[u8]) -> [u8; 4] {
        /// "per rfc 4884: minimal datagram length of 128 bytes".
        const LEAST: u16 = 128;
        /// `struct icmp_ext_hdr`.
        const HEADER: usize = 4;
        const SO_EE_RFC4884_FLAG_INVALID: u8 = 1;
        if self.original_len < LEAST || self.original_len < self.headers {
            return [0; 4];
        }
        let at = self.original_len - self.headers;
        let extensions = payload.get(usize::from(at)..).unwrap_or_default();
        if extensions.len() < HEADER {
            return [0; 4];
        }
        let [low, high] = at.to_ne_bytes();
        match well_formed(extensions) {
            true => [low, high, 0, 0],
            false => [low, high, SO_EE_RFC4884_FLAG_INVALID, 0],
        }
    }

    /// Now, with the stamp of the device.
    pub(crate) fn now(dst: A, ifindex: u32, ttl: u8, tos: u8) -> Self {
        Self {
            dst,
            ifindex,
            ttl,
            tos,
            tstamp_ns: crate::sock_tstamp::now_real_ns(),
            hwtstamp_ns: crate::sock_tstamp::current_rx_hwtstamp(),
            original_len: 0,
            headers: 0,
        }
    }
}

/// `ip_icmp_error_rfc4884_validate`: the checksum and the lengths of the objects of an
/// extension structure.
fn well_formed(extensions: &[u8]) -> bool {
    let version = extensions[0] >> 4;
    if version != 2 {
        return true;
    }
    if extensions[2..4] != [0, 0] && crate::pkt::ip_checksum(extensions) != 0 {
        return false;
    }
    let mut objects = &extensions[4..];
    while !objects.is_empty() {
        let [high, low, _, _, ..] = objects else {
            return false;
        };
        let len = usize::from(u16::from_be_bytes([*high, *low]));
        if len < 4 {
            return false;
        }
        match objects.get(len..) {
            Some(rest) => objects = rest,
            None => return false,
        }
    }
    true
}

/// An ICMP error, and the packet that it quotes.
#[derive(Clone, Copy, Debug)]
pub struct Quoted<'a, A> {
    pub net_ns_id: u64,
    /// Who sent the error.
    pub offender: A,
    pub icmp_type: u8,
    pub icmp_code: u8,
    /// `ee_info`: the MTU of a link, or the pointer to what is wrong.
    pub info: u32,
    /// The packet, from its IP header on, as far as it is quoted.
    pub packet: &'a [u8],
    /// Where what `protocol` sent begins in it: eight bytes of that are there.
    pub transport: usize,
    pub protocol: u8,
    /// Who sent the packet, one of this host.
    pub local: A,
    pub peer: A,
    pub rx: ErrorRx<A>,
}

impl<'a, A> Quoted<'a, A> {
    /// What is quoted of what the protocol sent.
    #[must_use]
    pub fn body(&self) -> &'a [u8] {
        self.packet.get(self.transport..).unwrap_or_default()
    }
}

/// Tells the raw and ping sockets of the userspace layer.
pub type Hook<A> = fn(&Quoted<'_, A>);

/// Tells the TCP socket of the connection with a number that the error ends its
/// handshake.
pub type OpeningHook<A> = fn(u32, &Quoted<'_, A>);

static OPENING4: IrqSafeSpinLock<Option<OpeningHook<[u8; 4]>>> = IrqSafeSpinLock::new(None);
static OPENING6: IrqSafeSpinLock<Option<OpeningHook<[u8; 16]>>> = IrqSafeSpinLock::new(None);

/// Install the hooks for TCP.
pub fn install_opening(ipv4: OpeningHook<[u8; 4]>, ipv6: OpeningHook<[u8; 16]>) {
    *OPENING4.lock() = Some(ipv4);
    *OPENING6.lock() = Some(ipv6);
}

/// `ip_icmp_error` in `tcp_v4_err`: an error about the connection `id`, which is being
/// opened, goes to the error queue of its socket before the connection ends.
pub(crate) fn tell_opening4(id: u32, error: &Quoted<'_, [u8; 4]>) {
    let hook = *OPENING4.lock();
    if let Some(hook) = hook {
        hook(id, error);
    }
}

/// `ipv6_icmp_error` in `tcp_v6_err`.
pub(crate) fn tell_opening6(id: u32, error: &Quoted<'_, [u8; 16]>) {
    let hook = *OPENING6.lock();
    if let Some(hook) = hook {
        hook(id, error);
    }
}

static HOOK4: IrqSafeSpinLock<Option<Hook<[u8; 4]>>> = IrqSafeSpinLock::new(None);
static HOOK6: IrqSafeSpinLock<Option<Hook<[u8; 16]>>> = IrqSafeSpinLock::new(None);

/// Install the hooks for errors of IPv4 and of IPv6.
pub fn install(ipv4: Hook<[u8; 4]>, ipv6: Hook<[u8; 16]>) {
    *HOOK4.lock() = Some(ipv4);
    *HOOK6.lock() = Some(ipv6);
}

/// `raw_icmp_error`, `ping_err`.
pub(crate) fn tell4(error: &Quoted<'_, [u8; 4]>) {
    let hook = *HOOK4.lock();
    if let Some(hook) = hook {
        hook(error);
    }
}

/// `raw6_icmp_error`, `ping_err`.
pub(crate) fn tell6(error: &Quoted<'_, [u8; 16]>) {
    let hook = *HOOK6.lock();
    if let Some(hook) = hook {
        hook(error);
    }
}

// ── Tests ──────────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// `ip_icmp_error_rfc4884`: where the extensions begin behind the payload, for a packet of
/// 128 bytes or more, and whether they are well-formed.
fn smoke_icmp_error_extensions() -> TestResult {
    let rx = |original_len: u16| ErrorRx::<[u8; 4]> {
        original_len,
        headers: 28,
        ..Default::default()
    };
    // 100 bytes of payload, and one MPLS object of eight.
    let mut quoted = [0u8; 112];
    quoted[100] = 2 << 4;
    quoted[104..108].copy_from_slice(&[0, 8, 1, 1]);
    let checksum = crate::pkt::ip_checksum(&quoted[100..]);
    quoted[102..104].copy_from_slice(&checksum.to_be_bytes());
    let [low, high] = 100u16.to_ne_bytes();
    if rx(128).rfc4884(&quoted) != [low, high, 0, 0] {
        return TestResult::Fail("the extensions were not found");
    }
    if rx(0).rfc4884(&quoted) != [0; 4] || rx(124).rfc4884(&quoted) != [0; 4] {
        return TestResult::Fail("an error without a length has extensions");
    }
    if rx(140).rfc4884(&quoted) != [0; 4] {
        return TestResult::Fail("extensions begin behind the end");
    }
    quoted[105] = 9;
    if rx(128).rfc4884(&quoted) != [low, high, 1, 0] {
        return TestResult::Fail("a wrong checksum was not noted");
    }
    quoted[102..104].fill(0);
    if rx(128).rfc4884(&quoted) != [low, high, 1, 0] {
        return TestResult::Fail("an object that is too long was not noted");
    }
    TestResult::Pass
}
kernel_test_in!("net/icmp", smoke_icmp_error_extensions);
