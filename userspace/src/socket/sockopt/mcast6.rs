// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The multicast groups and the anycast addresses that an IPv6 socket asks for
//! (`do_ipv6_setsockopt`, `ipv6_get_msfilter`, net/ipv6/ipv6_sockglue.c; `ip6_mc_source`,
//! `ip6_mc_msfilter`, `inet6_mc_check`, net/ipv6/mcast.c; `ipv6_sock_ac_join`,
//! net/ipv6/anycast.c of v6.17). What a device does with them is `narf_net::ipv6`'s.
//!
//! The routing lock is held over each change, so that the list of the socket and that of
//! the device stay the same: the lock of the options is not held while the device is
//! asked.

use narf_net::ipv6::mcast::{self, Mode};
use narf_net::ipv6::{anycast, route};
use narf_net::rtnl::rtnl_lock;

use super::*;

/// `IPV6_JOIN_ANYCAST`, `IPV6_LEAVE_ANYCAST`.
const IPV6_JOIN_ANYCAST: u32 = 27;
const IPV6_LEAVE_ANYCAST: u32 = 28;
pub(super) const MCAST_BLOCK_SOURCE: u32 = 43;
pub(super) const MCAST_UNBLOCK_SOURCE: u32 = 44;
pub(super) const MCAST_JOIN_SOURCE_GROUP: u32 = 46;
pub(super) const MCAST_LEAVE_SOURCE_GROUP: u32 = 47;
pub(super) const MCAST_MSFILTER: u32 = 48;

/// `sizeof(struct ipv6_mreq)`.
const IPV6_MREQ_LEN: usize = 20;
/// `struct sockaddr_storage`: its size, and where a `sockaddr_in6` has its address.
pub(super) const STORAGE_LEN: usize = 128;
const SIN6_ADDR: usize = 8;
/// `struct group_req` and `struct group_source_req`: the group, and the source.
pub(super) const REQ_GROUP: usize = 8;
pub(super) const REQ_SOURCE: usize = REQ_GROUP + STORAGE_LEN;
pub(super) const GROUP_SOURCE_REQ_LEN: usize = REQ_SOURCE + STORAGE_LEN;
/// `struct group_filter`: the mode, the number of sources, and the sources.
pub(super) const FILTER_MODE: usize = REQ_GROUP + STORAGE_LEN;
pub(super) const FILTER_COUNT: usize = FILTER_MODE + 4;
pub(crate) const FILTER_HEADER: usize = FILTER_COUNT + 4;

/// One `struct ipv6_mc_socklist` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ip6McMembership {
    pub group: [u8; 16],
    pub ifindex: u32,
    /// `sfmode`: whether the socket hears every source but `sources`, or those alone.
    pub mode: Mode,
    pub sources: Vec<[u8; 16]>,
    /// `sl_max`: how many sources there is memory for, 0 where none was ever named.
    pub room: usize,
}

impl Ip6McMembership {
    /// What it takes of `net.core.optmem_max`.
    pub(in crate::socket) fn optmem(&self) -> usize {
        let sources = if self.room == 0 {
            0
        } else {
            sources_size(self.room)
        };
        optmem::IPV6_MC_SOCKLIST + sources
    }

    fn is(&self, group: &[u8; 16], ifindex: u32) -> bool {
        self.group == *group && self.ifindex == ifindex
    }

    /// `inet6_mc_check`.
    fn hears(&self, source: &[u8; 16]) -> bool {
        self.sources.contains(source) == (self.mode == Mode::Include)
    }
}

/// `IP6_SFLSIZE`: `struct ip6_sf_socklist` for `count` sources.
fn sources_size(count: usize) -> usize {
    24 + 16 * count
}

/// `inet6_mc_check`: whether the socket takes a packet from `source` to `group`. The
/// device is not compared.
pub(in crate::socket) fn inet6_mc_check(
    sock: &SocketFile,
    group: &[u8; 16],
    source: &[u8; 16],
) -> bool {
    let o = sock.options.lock();
    match o.ext.ipv6_mc_list.iter().find(|m| m.group == *group) {
        Some(membership) => membership.hears(source),
        None => o.ext.ipv6_mc_all,
    }
}

/// `ipv6_chk_mcast_addr`: whether device `ifindex` of `ns` hears `source` in `group`.
pub(in crate::socket) fn host_joined_v6(
    ns: u64,
    ifindex: u32,
    group: &[u8; 16],
    source: &[u8; 16],
) -> bool {
    ifindex_name(ns, ifindex).is_some_and(|name| mcast::hears(ns, &name, group, Some(source)))
}

/// `ip6_mc_find_idev`, `__ipv6_sock_mc_join`: the device `ifindex` with the kernel's name
/// for it, or with 0 the one that packets for `group` leave through.
fn device_for(ns: u64, group: &[u8; 16], ifindex: u32) -> Option<(u32, String)> {
    let found = if ifindex != 0 {
        ifindex
    } else {
        let routed = match route::lookup_in(ns, group, None) {
            route::NextHop::Direct(iface) | route::NextHop::Gateway { iface, .. } => {
                narf_net::iface::ifindex_of_in(ns, &iface)
            }
            route::NextHop::Unreachable => None,
        };
        routed.or_else(|| route_dev_v6(ns))?
    };
    let name = ifindex_name(ns, found).filter(|_| ifindex_exists(ns, found))?;
    Some((found, name))
}

pub(super) fn result(outcome: Result<(), i32>) -> SocketOpResult {
    match outcome {
        Ok(()) => OK,
        Err(errno) => errno_err(i64::from(errno)),
    }
}

pub(super) const EINVAL: i32 = errno::EINVAL as i32;
pub(super) const ENODEV: i32 = errno::ENODEV as i32;
pub(super) const ENOBUFS: i32 = errno::ENOBUFS as i32;
pub(super) const EADDRINUSE: i32 = errno::EADDRINUSE as i32;
pub(super) const EADDRNOTAVAIL: i32 = errno::EADDRNOTAVAIL as i32;

impl SocketFile {
    /// Those options of `ipv6_set` that are about groups and anycast addresses.
    #[inline(never)]
    pub(super) fn ipv6_set_groups(&self, name: u32, value: &[u8]) -> Option<SocketOpResult> {
        let family = |at: usize| u16::from_ne_bytes([value[at], value[at + 1]]);
        let address = |at: usize| read_in6_at(value, at + SIN6_ADDR);
        let outcome = match name {
            IPV6_ADD_MEMBERSHIP | IPV6_DROP_MEMBERSHIP | IPV6_JOIN_ANYCAST | IPV6_LEAVE_ANYCAST => {
                if value.len() < IPV6_MREQ_LEN {
                    return Some(EINVAL_R);
                }
                let of_group = matches!(name, IPV6_ADD_MEMBERSHIP | IPV6_DROP_MEMBERSHIP);
                if of_group && self.is_tcp() {
                    return Some(errno_err(errno::EPROTO));
                }
                let (addr, ifindex) = (read_in6_at(value, 0), read_u32_at(value, 16));
                let _rtnl = rtnl_lock();
                match name {
                    IPV6_ADD_MEMBERSHIP => self.join_group(&addr, ifindex, Mode::Exclude),
                    IPV6_DROP_MEMBERSHIP => self.leave_group6(&addr, ifindex),
                    IPV6_JOIN_ANYCAST => self.join_anycast(&addr, ifindex),
                    _ => self.leave_anycast(&addr, ifindex),
                }
            }
            MCAST_JOIN_GROUP | MCAST_LEAVE_GROUP => {
                if value.len() < GROUP_REQ_LEN {
                    return Some(EINVAL_R);
                }
                if family(REQ_GROUP) != AF_INET6 {
                    return Some(SocketOpResult::Err(SockError::AddrNotAvail));
                }
                let (group, ifindex) = (address(REQ_GROUP), read_u32_at(value, 0));
                let _rtnl = rtnl_lock();
                if name == MCAST_JOIN_GROUP {
                    self.join_group(&group, ifindex, Mode::Exclude)
                } else {
                    self.leave_group6(&group, ifindex)
                }
            }
            MCAST_BLOCK_SOURCE
            | MCAST_UNBLOCK_SOURCE
            | MCAST_JOIN_SOURCE_GROUP
            | MCAST_LEAVE_SOURCE_GROUP => {
                if value.len() < GROUP_SOURCE_REQ_LEN {
                    return Some(EINVAL_R);
                }
                if family(REQ_GROUP) != AF_INET6 || family(REQ_SOURCE) != AF_INET6 {
                    return Some(SocketOpResult::Err(SockError::AddrNotAvail));
                }
                let (group, source) = (address(REQ_GROUP), address(REQ_SOURCE));
                let ifindex = read_u32_at(value, 0);
                let _rtnl = rtnl_lock();
                self.group_source(name, &group, &source, ifindex)
            }
            MCAST_MSFILTER => {
                if value.len() < FILTER_HEADER {
                    return Some(EINVAL_R);
                }
                if value.len() > narf_filesystem::procfs::sys_net::optmem_max(self.net_ns_id()) {
                    return Some(errno_err(errno::ENOBUFS));
                }
                self.set_group_filter(value)
            }
            _ => return None,
        };
        Some(result(outcome))
    }

    /// `do_ipv6_mcast_group_source`.
    fn group_source(
        &self,
        name: u32,
        group: &[u8; 16],
        source: &[u8; 16],
        ifindex: u32,
    ) -> Result<(), i32> {
        match name {
            MCAST_BLOCK_SOURCE => self.add_source(group, source, ifindex, Mode::Exclude),
            MCAST_UNBLOCK_SOURCE => self.remove_source(group, source, ifindex, Mode::Exclude),
            MCAST_JOIN_SOURCE_GROUP => {
                match self.join_group(group, ifindex, Mode::Include) {
                    // With another source it may be in the group already.
                    Ok(()) | Err(EADDRINUSE) => {}
                    Err(errno) => return Err(errno),
                }
                self.add_source(group, source, ifindex, Mode::Include)
            }
            _ => self.remove_source(group, source, ifindex, Mode::Include),
        }
    }

    /// `sock_kmalloc`: whether the socket may hold `len` bytes more.
    pub(super) fn has_optmem(&self, len: usize) -> bool {
        self.optmem_has_room(&self.options.lock(), len)
    }

    /// `__ipv6_sock_mc_join`: EADDRINUSE for a group that the socket has, ENOMEM without
    /// option memory, then ENODEV, and what the device says.
    fn join_group(&self, group: &[u8; 16], ifindex: u32, mode: Mode) -> Result<(), i32> {
        if !is_multicast_v6(group) {
            return Err(EINVAL);
        }
        let ns = self.net_ns_id();
        {
            let o = self.options.lock();
            let mut list = o.ext.ipv6_mc_list.iter();
            if list.any(|m| m.group == *group && (ifindex == 0 || m.ifindex == ifindex)) {
                return Err(EADDRINUSE);
            }
        }
        if !self.has_optmem(optmem::IPV6_MC_SOCKLIST) {
            return Err(errno::ENOMEM as i32);
        }
        let (found, name) = device_for(ns, group, ifindex).ok_or(ENODEV)?;
        mcast::join(ns, &name, group, mode)?;
        let new = Ip6McMembership {
            group: *group,
            ifindex: found,
            mode,
            sources: Vec::new(),
            room: 0,
        };
        self.options.lock().ext.ipv6_mc_list.insert(0, new);
        Ok(())
    }

    /// `ipv6_sock_mc_drop`: EADDRNOTAVAIL where the socket is not in the group there.
    fn leave_group6(&self, group: &[u8; 16], ifindex: u32) -> Result<(), i32> {
        if !is_multicast_v6(group) {
            return Err(EINVAL);
        }
        let gone = {
            let mut o = self.options.lock();
            let list = &mut o.ext.ipv6_mc_list;
            let at = list
                .iter()
                .position(|m| m.group == *group && (ifindex == 0 || m.ifindex == ifindex));
            list.remove(at.ok_or(EADDRNOTAVAIL)?)
        };
        leave_device(self.net_ns_id(), &gone);
        Ok(())
    }

    /// The membership that `ip6_mc_source` is about, once its mode is `mode`.
    fn membership_in(
        &self,
        group: &[u8; 16],
        ifindex: u32,
        mode: Mode,
    ) -> Result<(Ip6McMembership, String), i32> {
        if !is_multicast_v6(group) {
            return Err(EINVAL);
        }
        let ns = self.net_ns_id();
        let (_, name) = device_for(ns, group, ifindex).ok_or(ENODEV)?;
        let mut found = {
            let o = self.options.lock();
            let mut list = o.ext.ipv6_mc_list.iter();
            let found = list.find(|m| m.group == *group && (ifindex == 0 || m.ifindex == ifindex));
            found.cloned().ok_or(EINVAL)?
        };
        if found.mode == mode {
            return Ok((found, name));
        }
        // Another mode only where the socket has never named a source.
        if found.room != 0 {
            return Err(EINVAL);
        }
        let _ = mcast::add_sources(ns, &name, group, mode, &[], true);
        let _ = mcast::remove_sources(ns, &name, group, found.mode, &[], true);
        found.mode = mode;
        self.keep(&found);
        Ok((found, name))
    }

    /// Have the list of the socket hold `membership` as it is now.
    fn keep(&self, membership: &Ip6McMembership) {
        let mut o = self.options.lock();
        let mut list = o.ext.ipv6_mc_list.iter_mut();
        if let Some(m) = list.find(|m| m.is(&membership.group, membership.ifindex)) {
            m.clone_from(membership);
        }
    }

    /// `ip6_mc_source` with `add`.
    fn add_source(
        &self,
        group: &[u8; 16],
        source: &[u8; 16],
        ifindex: u32,
        mode: Mode,
    ) -> Result<(), i32> {
        /// `IP6_SFBLOCK`: so many more there is memory for each time.
        const BLOCK: usize = 10;
        let (mut found, name) = self.membership_in(group, ifindex, mode)?;
        if found.room != 0 && found.sources.len() >= narf_lib::sysctl::mld::max_msf() {
            return Err(ENOBUFS);
        }
        if found.sources.len() == found.room {
            // The new list is there before the old one goes.
            if !self.has_optmem(sources_size(found.room + BLOCK)) {
                return Err(ENOBUFS);
            }
            found.room += BLOCK;
        }
        let known = found.sources.contains(source);
        if !known {
            found.sources.push(*source);
        }
        self.keep(&found);
        if known {
            return Err(EADDRNOTAVAIL);
        }
        let _ = mcast::add_sources(self.net_ns_id(), &name, group, mode, &[*source], false);
        Ok(())
    }

    /// The same without.
    fn remove_source(
        &self,
        group: &[u8; 16],
        source: &[u8; 16],
        ifindex: u32,
        mode: Mode,
    ) -> Result<(), i32> {
        let (mut found, name) = self.membership_in(group, ifindex, mode)?;
        let at = found.sources.iter().position(|s| s == source);
        let at = at.ok_or(EADDRNOTAVAIL)?;
        if found.sources.len() == 1 && mode == Mode::Include {
            // Nobody left to hear.
            return self.leave_group6(group, ifindex);
        }
        let _ = mcast::remove_sources(self.net_ns_id(), &name, group, mode, &[*source], false);
        found.sources.remove(at);
        self.keep(&found);
        Ok(())
    }

    /// `ipv6_set_mcast_msfilter`, `ip6_mc_msfilter`: other sources instead of all that the
    /// socket has named in the group.
    fn set_group_filter(&self, value: &[u8]) -> Result<(), i32> {
        /// `numsrc >= (4G-140)/128 overflow in 32 bits`.
        const OVERFLOW: u32 = 0x01ff_ffff;
        let count = read_u32_at(value, FILTER_COUNT);
        let n = count as usize;
        if count >= OVERFLOW || n > narf_lib::sysctl::mld::max_msf() {
            return Err(ENOBUFS);
        }
        let sources = value.get(FILTER_HEADER..FILTER_HEADER + n * STORAGE_LEN);
        let sources: Vec<[u8; 16]> = sources
            .ok_or(EINVAL)?
            .chunks_exact(STORAGE_LEN)
            .map(|storage| read_in6_at(storage, SIN6_ADDR))
            .collect();
        let group = read_in6_at(value, REQ_GROUP + SIN6_ADDR);
        let mode = match read_u32_at(value, FILTER_MODE) {
            0 => Mode::Exclude,
            1 => Mode::Include,
            _ => return Err(EINVAL),
        };
        if !is_multicast_v6(&group) {
            return Err(EINVAL);
        }
        let ifindex = read_u32_at(value, 0);
        let _rtnl = rtnl_lock();
        let ns = self.net_ns_id();
        let (_, name) = device_for(ns, &group, ifindex).ok_or(ENODEV)?;
        if mode == Mode::Include && n == 0 {
            return self.leave_group6(&group, ifindex);
        }
        let old = self.membership(&group, ifindex).ok_or(EINVAL)?;
        if n != 0 && !self.has_optmem(sources_size(n)) {
            return Err(ENOBUFS);
        }
        let added = mcast::add_sources(ns, &name, &group, mode, &sources, true);
        if n != 0 {
            added?;
        }
        let _ = mcast::remove_sources(ns, &name, &group, old.mode, &old.sources, true);
        self.keep(&Ip6McMembership {
            mode,
            sources,
            room: n,
            ..old
        });
        Ok(())
    }

    fn membership(&self, group: &[u8; 16], ifindex: u32) -> Option<Ip6McMembership> {
        let o = self.options.lock();
        let mut list = o.ext.ipv6_mc_list.iter();
        list.find(|m| m.is(group, ifindex)).cloned()
    }

    /// Whether the option is a `struct group_filter`, which has no size of its own.
    pub(crate) fn is_group_filter(&self, level: u32, name: u32) -> bool {
        let applies = match level {
            IPPROTO_IP => self.ip_level_applies(),
            IPPROTO_IPV6 => self.domain == AF_INET6,
            _ => false,
        };
        applies && name == MCAST_MSFILTER
    }

    /// `ipv6_get_msfilter`, `ip6_mc_msfget`: the filter of the group that `asked` names,
    /// the first part of a `struct group_filter`, with as many sources as it has room
    /// for.
    pub(super) fn group_filter(&self, asked: &[u8; FILTER_HEADER]) -> Result<Vec<u8>, SockError> {
        let family = u16::from_ne_bytes([asked[REQ_GROUP], asked[REQ_GROUP + 1]]);
        if family != AF_INET6 {
            return Err(SockError::AddrNotAvail);
        }
        let group = read_in6_at(asked, REQ_GROUP + SIN6_ADDR);
        if !is_multicast_v6(&group) {
            return Err(SockError::InvalidArg);
        }
        let found = self.membership(&group, read_u32_at(asked, 0));
        let found = found.ok_or(SockError::AddrNotAvail)?;
        let count = u32::try_from(found.sources.len()).unwrap_or(u32::MAX);
        let mut filter = asked.to_vec();
        filter[FILTER_MODE..FILTER_COUNT].copy_from_slice(&(found.mode as u32).to_ne_bytes());
        filter[FILTER_COUNT..].copy_from_slice(&count.to_ne_bytes());
        let shown = read_u32_at(asked, FILTER_COUNT) as usize;
        for source in found.sources.iter().take(shown) {
            let mut storage = [0; STORAGE_LEN];
            storage[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
            storage[SIN6_ADDR..SIN6_ADDR + 16].copy_from_slice(source);
            filter.extend_from_slice(&storage);
        }
        Ok(filter)
    }

    /// `ipv6_sock_ac_join`: EPERM without CAP_NET_ADMIN over the network namespace.
    fn join_anycast(&self, addr: &[u8; 16], ifindex: u32) -> Result<(), i32> {
        if !self.task_net_admin(crate::handlers::current_task_id()) {
            return Err(errno::EPERM as i32);
        }
        let ns = self.net_ns_id();
        anycast::may_join(ns, ifindex, addr)?;
        if !self.has_optmem(optmem::IPV6_AC_SOCKLIST) {
            return Err(errno::ENOMEM as i32);
        }
        let found = anycast::join_from_socket(ns, ifindex, addr)?;
        self.options
            .lock()
            .ext
            .ipv6_ac_list
            .insert(0, (*addr, found));
        Ok(())
    }

    /// `ipv6_sock_ac_drop`.
    fn leave_anycast(&self, addr: &[u8; 16], ifindex: u32) -> Result<(), i32> {
        let (_, found) = {
            let mut o = self.options.lock();
            let list = &mut o.ext.ipv6_ac_list;
            let at = list
                .iter()
                .position(|(own, on)| own == addr && (ifindex == 0 || *on == ifindex));
            list.remove(at.ok_or(errno::ENOENT as i32)?)
        };
        anycast::leave_from_socket(self.net_ns_id(), found, addr);
        Ok(())
    }

    /// `ipv6_sock_mc_close`, `ipv6_sock_ac_close`: the socket ends.
    pub(in crate::socket) fn release_groups6(&self) {
        let (groups, anycast) = {
            let mut o = self.options.lock();
            (
                core::mem::take(&mut o.ext.ipv6_mc_list),
                core::mem::take(&mut o.ext.ipv6_ac_list),
            )
        };
        let ns = self.net_ns_id();
        for membership in &groups {
            leave_device(ns, membership);
        }
        for (addr, ifindex) in &anycast {
            anycast::leave_from_socket(ns, *ifindex, addr);
        }
    }
}

/// `ip6_mc_leave_src`, `__ipv6_dev_mc_dec`: a socket has left a group. The device may be
/// gone, or have left the group itself.
fn leave_device(ns: u64, gone: &Ip6McMembership) {
    if let Some(name) = ifindex_name(ns, gone.ifindex) {
        let _ = mcast::remove_sources(ns, &name, &gone.group, gone.mode, &gone.sources, true);
        let _ = mcast::leave(ns, &name, &gone.group);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    type Addr = [u8; 16];

    /// `ff02::6d:<last>` and `2001:db8::<last>`.
    fn group(last: u8) -> Addr {
        [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x6d, 0, last]
    }

    fn source(last: u8) -> Addr {
        [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]
    }

    /// A `struct sockaddr_storage` with a `sockaddr_in6`.
    fn storage(addr: &Addr) -> Vec<u8> {
        let mut storage = alloc::vec![0; STORAGE_LEN];
        storage[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
        storage[SIN6_ADDR..SIN6_ADDR + 16].copy_from_slice(addr);
        storage
    }

    /// A `struct group_source_req` for `lo`.
    fn source_req(group: &Addr, source: &Addr) -> Vec<u8> {
        let mut req = alloc::vec![1, 0, 0, 0, 0, 0, 0, 0];
        req.extend_from_slice(&storage(group));
        req.extend_from_slice(&storage(source));
        req
    }

    /// A `struct group_filter` for `lo`, with the mode 0 for all but `sources`.
    fn filter(group: &Addr, mode: u32, count: u32, sources: &[Addr]) -> Vec<u8> {
        let mut filter = alloc::vec![1, 0, 0, 0, 0, 0, 0, 0];
        filter.extend_from_slice(&storage(group));
        filter.extend_from_slice(&mode.to_ne_bytes());
        filter.extend_from_slice(&count.to_ne_bytes());
        for source in sources {
            filter.extend_from_slice(&storage(source));
        }
        filter
    }

    /// 0, or the errno.
    fn set(socket: &SocketFile, name: u32, value: &[u8]) -> i32 {
        match socket.ipv6_set_groups(name, value) {
            Some(SocketOpResult::Ok(_)) => 0,
            Some(SocketOpResult::Err(e)) => e.errno(),
            _ => -1,
        }
    }

    fn mreq(addr: &Addr, ifindex: u32) -> Vec<u8> {
        let mut mreq = addr.to_vec();
        mreq.extend_from_slice(&ifindex.to_ne_bytes());
        mreq
    }

    /// Run `body` with a datagram socket, which has left its groups at the end. There is a
    /// `lo` for it: the tests run before the boot registers that one.
    fn with_socket(body: impl FnOnce(&SocketFile) -> Result<(), &'static str>) -> TestResult {
        let adds_lo = narf_net::iface::lookup_in(0, "lo").is_none();
        if adds_lo {
            narf_net::iface::register_loopback_iface();
        }
        let socket = SocketFile::new(AF_INET6, SOCK_DGRAM);
        let outcome = body(&socket);
        socket.release_groups6();
        if adds_lo {
            narf_net::iface::unregister("lo");
        }
        match outcome {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    }

    /// `do_ipv6_mcast_group_source`, `ip6_mc_source`, `inet6_mc_check`: the errno of each
    /// step, and what the socket and its device hear then.
    fn a_socket_names_the_sources_that_it_hears() -> TestResult {
        with_socket(|socket| {
            let (one, two) = (group(1), group(2));
            let hears = |group: &Addr, last| inet6_mc_check(socket, group, &source(last));
            let on_lo = |group: &Addr, last| mcast::hears(0, "lo", group, Some(&source(last)));
            let req =
                |name, group: &Addr, last| set(socket, name, &source_req(group, &source(last)));
            if req(MCAST_BLOCK_SOURCE, &one, 1) != EINVAL {
                return Err("a source of a group that the socket is not in is blocked");
            }
            if set(socket, IPV6_ADD_MEMBERSHIP, &mreq(&one, 1)) != 0
                || req(MCAST_UNBLOCK_SOURCE, &one, 1) != EADDRNOTAVAIL
                || req(MCAST_BLOCK_SOURCE, &one, 1) != 0
                || req(MCAST_BLOCK_SOURCE, &one, 1) != EADDRNOTAVAIL
            {
                return Err("a source is not blocked once");
            }
            if hears(&one, 1) || !hears(&one, 2) || on_lo(&one, 1) || !on_lo(&one, 2) {
                return Err("the socket hears a source that it has blocked, or no other");
            }
            if req(MCAST_JOIN_SOURCE_GROUP, &one, 3) != EINVAL {
                return Err("a socket that blocks sources may name those that it wants");
            }
            if req(MCAST_UNBLOCK_SOURCE, &one, 1) != 0 || !hears(&one, 1) {
                return Err("a source that is not blocked any more is not heard");
            }
            // The other way round: a group for the sake of its sources.
            if req(MCAST_JOIN_SOURCE_GROUP, &two, 1) != 0
                || req(MCAST_JOIN_SOURCE_GROUP, &two, 2) != 0
                || req(MCAST_JOIN_SOURCE_GROUP, &two, 2) != EADDRNOTAVAIL
            {
                return Err("a group is not joined for one source and another");
            }
            if !hears(&two, 1) || hears(&two, 3) || !on_lo(&two, 2) || on_lo(&two, 3) {
                return Err("another source is heard than those that were asked for");
            }
            if req(MCAST_LEAVE_SOURCE_GROUP, &two, 1) != 0
                || hears(&two, 1)
                || req(MCAST_LEAVE_SOURCE_GROUP, &two, 2) != 0
                || mcast::hears(0, "lo", &two, None)
            {
                return Err("the group is not left with its last source");
            }
            let mut v4 = source_req(&one, &source(1));
            v4[REQ_SOURCE..REQ_SOURCE + 2].copy_from_slice(&AF_INET.to_ne_bytes());
            let short = &source_req(&one, &source(1))[..GROUP_SOURCE_REQ_LEN - 1];
            if set(socket, MCAST_BLOCK_SOURCE, &v4) != EADDRNOTAVAIL
                || set(socket, MCAST_BLOCK_SOURCE, short) != EINVAL
            {
                return Err("a source that is no IPv6 address is taken");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "userspace/socket/mcast6",
        a_socket_names_the_sources_that_it_hears
    );

    /// `ip6_mc_msfilter`, `ip6_mc_msfget`: all sources at once, as many as
    /// `net.ipv6.mld_max_msf` and the option memory of the socket allow.
    fn a_filter_is_set_and_read_as_a_whole() -> TestResult {
        with_socket(|socket| {
            let group = group(3);
            let sources = [source(1), source(2), source(3)];
            let read = |room: u32| -> Result<Vec<u8>, i32> {
                let mut asked = [0; FILTER_HEADER];
                asked.copy_from_slice(&filter(&group, 0, room, &[]));
                socket.group_filter(&asked).map_err(SockError::errno)
            };
            if set(socket, MCAST_MSFILTER, &filter(&group, 0, 1, &sources[..1])) != EINVAL
                || read(1) != Err(EADDRNOTAVAIL)
            {
                return Err("a socket has a filter for a group that it is not in");
            }
            let held = socket.optmem_held();
            if set(socket, IPV6_ADD_MEMBERSHIP, &mreq(&group, 1)) != 0
                || read(4) != Ok(filter(&group, 0, 0, &[]))
            {
                return Err("a group without a filter does not read so");
            }
            if set(socket, MCAST_MSFILTER, &filter(&group, 1, 3, &sources)) != 0
                || read(4) != Ok(filter(&group, 1, 3, &sources))
                || read(1) != Ok(filter(&group, 1, 3, &sources[..1]))
            {
                return Err("a filter does not read as it was set");
            }
            if socket.optmem_held() != held + 56 + 24 + 3 * 16 {
                return Err("the sources do not count as option memory");
            }
            let hears = |last| {
                inet6_mc_check(socket, &group, &source(last))
                    && mcast::hears(0, "lo", &group, Some(&source(last)))
            };
            if !hears(3) || hears(4) {
                return Err("the filter does not count");
            }
            let most = narf_lib::sysctl::mld::max_msf() as u32;
            for (value, errno, why) in [
                (filter(&group, 2, 0, &[]), EINVAL, "a third mode is taken"),
                (
                    filter(&group, 0, 2, &sources[..1]),
                    EINVAL,
                    "a missing source is taken",
                ),
                (
                    filter(&group, 0, most + 1, &[]),
                    ENOBUFS,
                    "too many sources are taken",
                ),
                (
                    filter(&source(1), 0, 0, &[]),
                    EINVAL,
                    "a filter without a group is taken",
                ),
            ] {
                if set(socket, MCAST_MSFILTER, &value) != errno {
                    return Err(why);
                }
            }
            // To hear nobody is to leave.
            if set(socket, MCAST_MSFILTER, &filter(&group, 1, 0, &[])) != 0
                || read(1) != Err(EADDRNOTAVAIL)
                || mcast::hears(0, "lo", &group, None)
                || socket.optmem_held() != held
            {
                return Err("a socket that wants to hear nobody has not left the group");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "userspace/socket/mcast6",
        a_filter_is_set_and_read_as_a_whole
    );

    /// `IPV6_JOIN_ANYCAST`, `IPV6_LEAVE_ANYCAST`: the errno in their order, and that an
    /// address ends with the socket that asked for it.
    fn a_socket_shares_an_address() -> TestResult {
        const CARD: &str = "mcast6-ac";
        let own = |last| {
            let mut addr = source(last);
            addr[7] = 0x6d;
            addr
        };
        narf_net::iface::register(CARD, [0x02, 0, 0, 0, 0x6d, 0x61], |_, _| Ok(()));
        narf_net::ipv6::addrs::add(narf_net::ipv6::addrs::Ipv6IfAddr {
            iface: String::from(CARD),
            addr: own(1),
            prefix_len: 64,
            state: narf_net::ipv6::addrs::AddrState::Preferred,
            scope: narf_net::ipv6::addrs::AddrScope::Global,
            preferred_deadline_ns: u64::MAX,
            valid_deadline_ns: u64::MAX,
            temporary: false,
        });
        let ifindex = narf_net::iface::ifindex_of(CARD).unwrap_or(0);
        let has = |addr: &Addr| anycast::is_for(0, CARD, addr);
        // An address of the host, a shared one too, may be the source of a datagram.
        let named = |socket: &SocketFile, addr: &Addr| socket.check_pktinfo6(addr, ifindex, 0);
        let result = with_socket(|socket| {
            if !socket.task_net_admin(crate::handlers::current_task_id()) {
                return Err("the test may not configure the network");
            }
            let stream = SocketFile::new(AF_INET6, SOCK_STREAM);
            let joined = set(&stream, IPV6_JOIN_ANYCAST, &mreq(&own(9), ifindex));
            stream.release_groups6();
            if joined != 0 || has(&own(9)) || set(socket, IPV6_JOIN_ANYCAST, &own(7)) != EINVAL {
                return Err("a stream socket shares nothing, or too short a value is taken");
            }
            if set(socket, IPV6_JOIN_ANYCAST, &mreq(&own(1), ifindex)) != EINVAL
                || set(socket, IPV6_JOIN_ANYCAST, &mreq(&group(4), ifindex)) != EINVAL
                || set(socket, IPV6_JOIN_ANYCAST, &mreq(&source(7), ifindex)) != EADDRNOTAVAIL
            {
                return Err("an address of the host, a group or another subnet is shared");
            }
            if set(socket, IPV6_LEAVE_ANYCAST, &mreq(&own(7), 0)) != errno::ENOENT as i32
                || set(socket, IPV6_JOIN_ANYCAST, &mreq(&own(7), ifindex)) != 0
                || !has(&own(7))
                || named(socket, &own(7)).is_err()
                || named(socket, &own(6)) != Err(SockError::InvalidArg)
                || set(socket, IPV6_LEAVE_ANYCAST, &mreq(&own(7), 0)) != 0
                || has(&own(7))
            {
                return Err("an address of the subnet is not shared while the socket wants it");
            }
            let _ = set(socket, IPV6_JOIN_ANYCAST, &mreq(&own(8), ifindex));
            Ok(())
        });
        let left = has(&own(8));
        narf_net::iface::unregister(CARD);
        if left && matches!(result, TestResult::Pass) {
            return TestResult::Fail("the address outlasts the socket");
        }
        result
    }
    kernel_test_in!("userspace/socket/mcast6", a_socket_shares_an_address);
}
