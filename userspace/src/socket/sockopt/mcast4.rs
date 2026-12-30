// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The IPv4 multicast groups that a socket asks for (`do_ip_setsockopt`,
//! `ip_get_mcast_msfilter`, net/ipv4/ip_sockglue.c; `ip_mc_join_group`, `ip_mc_source`,
//! `ip_mc_msfilter`, `ip_mc_msfget`, `ip_mc_gsfget`, `ip_mc_sf_allow`, net/ipv4/igmp.c of
//! v7.4). What a device does with them is `narf_net::igmp`'s.
//!
//! The routing lock is held over each change, so that the list of the socket and that of
//! the device stay the same: the lock of the options is not held while the device is
//! asked.

use narf_lib::sysctl::ipv4_net::{self as settings, NetKey};
use narf_net::igmp::{self, Mode};
use narf_net::rtnl::rtnl_lock;

use super::mcast6::{
    result, EADDRINUSE, EADDRNOTAVAIL, EINVAL, ENOBUFS, ENODEV, FILTER_COUNT, FILTER_HEADER,
    FILTER_MODE, GROUP_SOURCE_REQ_LEN, MCAST_BLOCK_SOURCE, MCAST_JOIN_SOURCE_GROUP,
    MCAST_LEAVE_SOURCE_GROUP, MCAST_MSFILTER, MCAST_UNBLOCK_SOURCE, REQ_GROUP, REQ_SOURCE,
    STORAGE_LEN,
};
use super::*;

const IP_UNBLOCK_SOURCE: u32 = 37;
const IP_BLOCK_SOURCE: u32 = 38;
const IP_ADD_SOURCE_MEMBERSHIP: u32 = 39;
const IP_DROP_SOURCE_MEMBERSHIP: u32 = 40;
const IP_MSFILTER: u32 = 41;

/// `sizeof(struct ip_mreq_source)`: the group, the address of the device, and the source.
const IP_MREQ_SOURCE_LEN: usize = 12;
/// `struct ip_msfilter`: the group, the address of the device, the mode, the number of
/// sources, and the sources.
const MSF_MODE: usize = 8;
const MSF_COUNT: usize = 12;
const MSF_HEADER: usize = 16;
/// Where a `sockaddr_in` has its address.
const SIN_ADDR: usize = 4;

type Source = [u8; 4];

/// `struct ip_mreqn`: a group, and the device that is meant, by an address of its or by its
/// number.
#[derive(Clone, Copy, Debug)]
struct Mreq {
    group: u32,
    addr: u32,
    ifindex: u32,
}

/// One `struct ip_mc_socklist` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpMcMembership {
    pub group: u32,
    pub ifindex: u32,
    /// The address that the device was named by.
    pub addr: u32,
    /// `sfmode`: whether the socket hears every source but `sources`, or those alone.
    pub mode: Mode,
    pub sources: Vec<Source>,
    /// `sl_max`: how many sources there is memory for, 0 where none was ever named.
    pub room: usize,
}

impl IpMcMembership {
    /// What it takes of `net.core.optmem_max`.
    pub(in crate::socket) fn optmem(&self) -> usize {
        let sources = if self.room == 0 {
            0
        } else {
            sources_size(self.room)
        };
        optmem::IP_MC_SOCKLIST + sources
    }

    fn is(&self, group: u32, ifindex: u32) -> bool {
        self.group == group && self.ifindex == ifindex
    }

    fn hears(&self, source: Source) -> bool {
        self.sources.contains(&source) == (self.mode == Mode::Include)
    }
}

/// `struct ip_sf_socklist` for `count` sources.
fn sources_size(count: usize) -> usize {
    24 + 4 * count
}

/// `ip_mc_sf_allow`: whether a socket takes a packet from `source` to `group` that arrived
/// on device `dif`: one for a group that it has not joined there while IP_MULTICAST_ALL is
/// set.
pub(in crate::socket) fn ip_mc_sf_allow(
    sock: &SocketFile,
    group: u32,
    source: u32,
    dif: u32,
) -> bool {
    if !is_multicast_v4(group) {
        return true;
    }
    let o = sock.options.lock();
    match o.ext.ip_mc_list.iter().find(|m| m.is(group, dif)) {
        Some(membership) => membership.hears(source.to_be_bytes()),
        None => o.ext.ip_mc_all,
    }
}

/// `ip_check_mc_rcu`: whether device `ifindex` of `ns` hears `source` in `group`.
pub(in crate::socket) fn host_joined_v4(ns: u64, ifindex: u32, group: u32, source: u32) -> bool {
    let (group, source) = (group.to_be_bytes(), source.to_be_bytes());
    ifindex_name(ns, ifindex).is_some_and(|name| igmp::hears(ns, &name, &group, &source))
}

/// `ip_mc_find_dev`: the device that `mreq` means, else the one that packets for the group
/// leave through, with the kernel's name for it.
fn find_dev(ns: u64, mreq: Mreq) -> Option<(u32, String)> {
    let mut ifindex = mreq.ifindex;
    if !ip_mc_find_dev(ns, mreq.group, mreq.addr, &mut ifindex) {
        return None;
    }
    let name = ifindex_name(ns, ifindex)?;
    igmp::is_there(ns, &name).then_some((ifindex, name))
}

impl SocketFile {
    /// Those options of `ip_set` that are about groups.
    #[inline(never)]
    pub(super) fn ip_set_groups(&self, name: u32, value: &[u8]) -> Option<SocketOpResult> {
        let family = |at: usize| u16::from_ne_bytes([value[at], value[at + 1]]);
        let outcome = match name {
            IP_ADD_MEMBERSHIP | IP_DROP_MEMBERSHIP => {
                if self.is_tcp() {
                    return Some(errno_err(errno::EPROTO));
                }
                if value.len() < 8 {
                    return Some(EINVAL_R);
                }
                let mreq = Mreq {
                    group: read_be_u32_at(value, 0),
                    addr: read_be_u32_at(value, 4),
                    ifindex: if value.len() >= 12 {
                        read_u32_at(value, 8)
                    } else {
                        0
                    },
                };
                let _rtnl = rtnl_lock();
                if name == IP_ADD_MEMBERSHIP {
                    self.join_group4(mreq, Mode::Exclude)
                } else {
                    self.leave_group4(mreq)
                }
            }
            IP_BLOCK_SOURCE
            | IP_UNBLOCK_SOURCE
            | IP_ADD_SOURCE_MEMBERSHIP
            | IP_DROP_SOURCE_MEMBERSHIP => {
                if value.len() != IP_MREQ_SOURCE_LEN {
                    return Some(EINVAL_R);
                }
                let mreq = Mreq {
                    group: read_be_u32_at(value, 0),
                    addr: read_be_u32_at(value, 4),
                    ifindex: 0,
                };
                let _rtnl = rtnl_lock();
                self.change_source4(name, mreq, source_at(value, 8))
            }
            IP_MSFILTER => {
                if value.len() < MSF_HEADER {
                    return Some(EINVAL_R);
                }
                if value.len() > narf_filesystem::procfs::sys_net::optmem_max(self.net_ns_id()) {
                    return Some(errno_err(errno::ENOBUFS));
                }
                self.set_msfilter(value)
            }
            MCAST_JOIN_GROUP | MCAST_LEAVE_GROUP => {
                // `ip_mcast_join_leave` (no IS_ICSK check on this path).
                if value.len() < GROUP_REQ_LEN || family(REQ_GROUP) != AF_INET {
                    return Some(EINVAL_R);
                }
                let mreq = Mreq {
                    group: read_be_u32_at(value, REQ_GROUP + SIN_ADDR),
                    addr: 0,
                    ifindex: read_u32_at(value, 0),
                };
                let _rtnl = rtnl_lock();
                if name == MCAST_JOIN_GROUP {
                    self.join_group4(mreq, Mode::Exclude)
                } else {
                    self.leave_group4(mreq)
                }
            }
            MCAST_BLOCK_SOURCE
            | MCAST_UNBLOCK_SOURCE
            | MCAST_JOIN_SOURCE_GROUP
            | MCAST_LEAVE_SOURCE_GROUP => {
                // `do_mcast_group_source`.
                if value.len() != GROUP_SOURCE_REQ_LEN {
                    return Some(EINVAL_R);
                }
                if family(REQ_GROUP) != AF_INET || family(REQ_SOURCE) != AF_INET {
                    return Some(SocketOpResult::Err(SockError::AddrNotAvail));
                }
                let mreq = Mreq {
                    group: read_be_u32_at(value, REQ_GROUP + SIN_ADDR),
                    addr: 0,
                    ifindex: read_u32_at(value, 0),
                };
                let _rtnl = rtnl_lock();
                self.change_source4(name, mreq, source_at(value, REQ_SOURCE + SIN_ADDR))
            }
            MCAST_MSFILTER => {
                if value.len() < FILTER_HEADER {
                    return Some(EINVAL_R);
                }
                if value.len() > narf_filesystem::procfs::sys_net::optmem_max(self.net_ns_id()) {
                    return Some(errno_err(errno::ENOBUFS));
                }
                self.set_group_filter4(value)
            }
            _ => return None,
        };
        Some(result(outcome))
    }

    fn membership4(&self, group: u32, ifindex: u32) -> Option<IpMcMembership> {
        let o = self.options.lock();
        let mut list = o.ext.ip_mc_list.iter();
        list.find(|m| m.is(group, ifindex)).cloned()
    }

    /// Have the list of the socket hold `membership` as it is now.
    fn keep4(&self, membership: &IpMcMembership) {
        let mut o = self.options.lock();
        let mut list = o.ext.ip_mc_list.iter_mut();
        if let Some(m) = list.find(|m| m.is(membership.group, membership.ifindex)) {
            m.clone_from(membership);
        }
    }

    /// `__ip_mc_join_group`: EINVAL, ENODEV, EADDRINUSE for a group that the socket is in on
    /// that device, and ENOBUFS where it is in too many, in this order.
    fn join_group4(&self, mreq: Mreq, mode: Mode) -> Result<(), i32> {
        if !is_multicast_v4(mreq.group) {
            return Err(EINVAL);
        }
        let ns = self.net_ns_id();
        let (ifindex, name) = find_dev(ns, mreq).ok_or(ENODEV)?;
        if self.membership4(mreq.group, ifindex).is_some() {
            return Err(EADDRINUSE);
        }
        let most = settings::get(ns, NetKey::IgmpMaxMemberships);
        let count = self.options.lock().ext.ip_mc_list.len();
        if count as i64 >= i64::from(most) || !self.has_optmem(optmem::IP_MC_SOCKLIST) {
            return Err(ENOBUFS);
        }
        igmp::join(ns, &name, &mreq.group.to_be_bytes(), mode)?;
        let new = IpMcMembership {
            group: mreq.group,
            ifindex,
            addr: mreq.addr,
            mode,
            sources: Vec::new(),
            room: 0,
        };
        self.options.lock().ext.ip_mc_list.insert(0, new);
        Ok(())
    }

    /// `ip_mc_leave_group`: EADDRNOTAVAIL where the socket is not in the group there, and
    /// ENODEV where no device is named and none leads to the group.
    fn leave_group4(&self, mreq: Mreq) -> Result<(), i32> {
        let ns = self.net_ns_id();
        let found = find_dev(ns, mreq);
        if mreq.ifindex == 0 && mreq.addr == 0 && found.is_none() {
            return Err(ENODEV);
        }
        let ifindex = found.map_or(mreq.ifindex, |(ifindex, _)| ifindex);
        let gone = {
            let mut o = self.options.lock();
            let list = &mut o.ext.ip_mc_list;
            let at = list.iter().position(|m| {
                m.group == mreq.group
                    && if ifindex != 0 {
                        m.ifindex == ifindex
                    } else {
                        mreq.addr == 0 || m.addr == mreq.addr
                    }
            });
            list.remove(at.ok_or(EADDRNOTAVAIL)?)
        };
        leave_device(ns, &gone);
        Ok(())
    }

    /// The options about one source, and `ip_mc_source`.
    fn change_source4(&self, option: u32, mreq: Mreq, source: Source) -> Result<(), i32> {
        /// `IP_SFBLOCK`: so many more there is memory for each time.
        const BLOCK: usize = 10;
        let (mode, adds) = match option {
            IP_BLOCK_SOURCE | MCAST_BLOCK_SOURCE => (Mode::Exclude, true),
            IP_UNBLOCK_SOURCE | MCAST_UNBLOCK_SOURCE => (Mode::Exclude, false),
            IP_ADD_SOURCE_MEMBERSHIP | MCAST_JOIN_SOURCE_GROUP => (Mode::Include, true),
            _ => (Mode::Include, false),
        };
        if adds && mode == Mode::Include {
            match self.join_group4(mreq, mode) {
                // With another source it may be in the group already.
                Ok(()) | Err(EADDRINUSE) => {}
                Err(errno) => return Err(errno),
            }
        }
        if !is_multicast_v4(mreq.group) {
            return Err(EINVAL);
        }
        let ns = self.net_ns_id();
        let (ifindex, name) = find_dev(ns, mreq).ok_or(ENODEV)?;
        let mut found = self.membership4(mreq.group, ifindex).ok_or(EINVAL)?;
        let group = mreq.group.to_be_bytes();
        if found.mode != mode {
            // Another mode only where the socket has never named a source.
            if found.room != 0 {
                return Err(EINVAL);
            }
            let _ = igmp::add_sources(ns, &name, &group, mode, &[], true);
            let _ = igmp::remove_sources(ns, &name, &group, found.mode, &[], true);
            found.mode = mode;
            self.keep4(&found);
        }
        let at = found.sources.iter().position(|s| *s == source);
        if !adds {
            let at = at.ok_or(EADDRNOTAVAIL)?;
            if found.sources.len() == 1 && mode == Mode::Include {
                // Nobody left to hear.
                return self.leave_group4(Mreq { ifindex, ..mreq });
            }
            let _ = igmp::remove_sources(ns, &name, &group, mode, &[source], false);
            found.sources.remove(at);
            self.keep4(&found);
            return Ok(());
        }
        if found.room != 0 && found.sources.len() >= settings::igmp_max_msf(ns) {
            return Err(ENOBUFS);
        }
        if found.sources.len() == found.room {
            // The new list is there before the old one goes.
            if !self.has_optmem(sources_size(found.room + BLOCK)) {
                return Err(ENOBUFS);
            }
            found.room += BLOCK;
        }
        if at.is_none() {
            found.sources.push(source);
        }
        self.keep4(&found);
        if at.is_some() {
            return Err(EADDRNOTAVAIL);
        }
        let _ = igmp::add_sources(ns, &name, &group, mode, &[source], false);
        Ok(())
    }

    /// `IP_MSFILTER`.
    fn set_msfilter(&self, value: &[u8]) -> Result<(), i32> {
        let n = read_u32_at(value, MSF_COUNT) as usize;
        if n >= 0x3fff_fffc || n > settings::igmp_max_msf(self.net_ns_id()) {
            return Err(ENOBUFS);
        }
        let sources = value.get(MSF_HEADER..MSF_HEADER + n * 4).ok_or(EINVAL)?;
        let sources = sources.chunks_exact(4).map(|s| source_at(s, 0)).collect();
        let mreq = Mreq {
            group: read_be_u32_at(value, 0),
            addr: read_be_u32_at(value, 4),
            ifindex: 0,
        };
        self.replace_sources4(mreq, read_u32_at(value, MSF_MODE), sources)
    }

    /// `ip_set_mcast_msfilter`, `set_mcast_msfilter`.
    fn set_group_filter4(&self, value: &[u8]) -> Result<(), i32> {
        let n = read_u32_at(value, FILTER_COUNT) as usize;
        if n >= 0x01ff_ffff || n > settings::igmp_max_msf(self.net_ns_id()) {
            return Err(ENOBUFS);
        }
        let list = value.get(FILTER_HEADER..FILTER_HEADER + n * STORAGE_LEN);
        let list = list.ok_or(EINVAL)?;
        let is_inet = |storage: &[u8]| storage[..2] == AF_INET.to_ne_bytes();
        if !is_inet(&value[REQ_GROUP..]) || !list.chunks_exact(STORAGE_LEN).all(is_inet) {
            return Err(EADDRNOTAVAIL);
        }
        let sources = list.chunks_exact(STORAGE_LEN);
        let sources = sources.map(|s| source_at(s, SIN_ADDR)).collect();
        let mreq = Mreq {
            group: read_be_u32_at(value, REQ_GROUP + SIN_ADDR),
            addr: 0,
            ifindex: read_u32_at(value, 0),
        };
        self.replace_sources4(mreq, read_u32_at(value, FILTER_MODE), sources)
    }

    /// `ip_mc_msfilter`: other sources instead of all that the socket has named in the group.
    fn replace_sources4(&self, mreq: Mreq, mode: u32, sources: Vec<Source>) -> Result<(), i32> {
        if !is_multicast_v4(mreq.group) {
            return Err(EINVAL);
        }
        let mode = match mode {
            0 => Mode::Exclude,
            1 => Mode::Include,
            _ => return Err(EINVAL),
        };
        let _rtnl = rtnl_lock();
        let ns = self.net_ns_id();
        let (ifindex, name) = find_dev(ns, mreq).ok_or(ENODEV)?;
        if mode == Mode::Include && sources.is_empty() {
            return self.leave_group4(Mreq { ifindex, ..mreq });
        }
        let old = self.membership4(mreq.group, ifindex).ok_or(EINVAL)?;
        let room = sources.len();
        if room != 0 && !self.has_optmem(sources_size(room)) {
            return Err(ENOBUFS);
        }
        let group = mreq.group.to_be_bytes();
        let added = igmp::add_sources(ns, &name, &group, mode, &sources, true);
        if room != 0 {
            added?;
        }
        let _ = igmp::remove_sources(ns, &name, &group, old.mode, &old.sources, true);
        self.keep4(&IpMcMembership {
            mode,
            sources,
            room,
            ..old
        });
        Ok(())
    }

    /// The size of the fixed part of option `name` of `level`, if that is a filter, which has
    /// no size of its own: `struct group_filter` or `struct ip_msfilter`.
    pub(crate) fn filter_header(&self, level: u32, name: u32) -> Option<usize> {
        if self.is_group_filter(level, name) {
            return Some(FILTER_HEADER);
        }
        let is_one = level == IPPROTO_IP && name == IP_MSFILTER && self.ip_level_applies();
        is_one.then_some(MSF_HEADER)
    }

    /// The filter of the group that `asked` names, the fixed part of the option
    /// ([`Self::filter_header`]), with as many sources as it has room for.
    pub(crate) fn filter(&self, level: u32, asked: &[u8]) -> Result<Vec<u8>, SockError> {
        if level == IPPROTO_IPV6 {
            let mut fixed = [0; FILTER_HEADER];
            fixed.copy_from_slice(asked);
            return self.group_filter(&fixed);
        }
        if asked.len() == MSF_HEADER {
            return self.msfilter(asked);
        }
        self.group_filter4(asked)
    }

    /// `ip_mc_msfget`.
    fn msfilter(&self, asked: &[u8]) -> Result<Vec<u8>, SockError> {
        let mreq = Mreq {
            group: read_be_u32_at(asked, 0),
            addr: read_be_u32_at(asked, 4),
            ifindex: 0,
        };
        if !is_multicast_v4(mreq.group) {
            return Err(SockError::InvalidArg);
        }
        let _rtnl = rtnl_lock();
        let (ifindex, _) = find_dev(self.net_ns_id(), mreq).ok_or(SockError::NoDevice)?;
        let found = self.membership4(mreq.group, ifindex);
        let found = found.ok_or(SockError::AddrNotAvail)?;
        let mut filter = asked.to_vec();
        found.write_head(&mut filter[MSF_MODE..MSF_HEADER]);
        let shown = read_u32_at(asked, MSF_COUNT) as usize;
        for source in found.sources.iter().take(shown) {
            filter.extend_from_slice(source);
        }
        Ok(filter)
    }

    /// `ip_get_mcast_msfilter`, `ip_mc_gsfget`.
    fn group_filter4(&self, asked: &[u8]) -> Result<Vec<u8>, SockError> {
        let group = read_be_u32_at(asked, REQ_GROUP + SIN_ADDR);
        let is_inet = asked[REQ_GROUP..REQ_GROUP + 2] == AF_INET.to_ne_bytes();
        if !is_inet || !is_multicast_v4(group) {
            return Err(SockError::InvalidArg);
        }
        let found = self.membership4(group, read_u32_at(asked, 0));
        let found = found.ok_or(SockError::AddrNotAvail)?;
        let mut filter = asked.to_vec();
        found.write_head(&mut filter[FILTER_MODE..FILTER_HEADER]);
        let shown = read_u32_at(asked, FILTER_COUNT) as usize;
        for source in found.sources.iter().take(shown) {
            let mut storage = [0; STORAGE_LEN];
            storage[..2].copy_from_slice(&AF_INET.to_ne_bytes());
            storage[SIN_ADDR..SIN_ADDR + 4].copy_from_slice(source);
            filter.extend_from_slice(&storage);
        }
        Ok(filter)
    }

    /// `ip_mc_drop_socket`: the socket ends.
    pub(in crate::socket) fn release_groups4(&self) {
        let groups = core::mem::take(&mut self.options.lock().ext.ip_mc_list);
        if groups.is_empty() {
            return;
        }
        let ns = self.net_ns_id();
        for membership in &groups {
            leave_device(ns, membership);
        }
    }
}

impl IpMcMembership {
    /// The mode and the number of sources, as both structures have them.
    fn write_head(&self, out: &mut [u8]) {
        let count = u32::try_from(self.sources.len()).unwrap_or(u32::MAX);
        out[..4].copy_from_slice(&(self.mode as u32).to_ne_bytes());
        out[4..].copy_from_slice(&count.to_ne_bytes());
    }
}

fn source_at(value: &[u8], at: usize) -> Source {
    [value[at], value[at + 1], value[at + 2], value[at + 3]]
}

/// `ip_mc_leave_src`, `ip_mc_dec_group`: a socket has left a group. The device may be gone.
fn leave_device(ns: u64, gone: &IpMcMembership) {
    if let Some(name) = ifindex_name(ns, gone.ifindex) {
        let group = gone.group.to_be_bytes();
        let _ = igmp::remove_sources(ns, &name, &group, gone.mode, &gone.sources, true);
        let _ = igmp::leave(ns, &name, &group);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_net::iface;

    const CARD: &str = "igmpsk0";

    /// 239.1.109.`last`, and the sources 198.51.100.`last`.
    fn group(last: u8) -> [u8; 4] {
        [239, 1, 109, last]
    }

    fn source(last: u8) -> [u8; 4] {
        [198, 51, 100, last]
    }

    /// A `struct sockaddr_storage` with a `sockaddr_in`.
    fn storage(addr: [u8; 4]) -> Vec<u8> {
        let mut storage = alloc::vec![0; STORAGE_LEN];
        storage[..2].copy_from_slice(&AF_INET.to_ne_bytes());
        storage[SIN_ADDR..SIN_ADDR + 4].copy_from_slice(&addr);
        storage
    }

    /// The fixed part of a `struct group_req` for the device `ifindex`.
    fn group_req(ifindex: u32, group: [u8; 4]) -> Vec<u8> {
        let mut req = alloc::vec![0; REQ_GROUP];
        req[..4].copy_from_slice(&ifindex.to_ne_bytes());
        req.extend_from_slice(&storage(group));
        req
    }

    /// A `struct group_filter`, with the mode 0 for all but `sources`.
    fn group_filter(ifindex: u32, mode: u32, count: u32, sources: &[Source]) -> Vec<u8> {
        let mut filter = group_req(ifindex, group(3));
        filter.extend_from_slice(&mode.to_ne_bytes());
        filter.extend_from_slice(&count.to_ne_bytes());
        for source in sources {
            filter.extend_from_slice(&storage(*source));
        }
        filter
    }

    /// 0, or the errno.
    fn set(socket: &SocketFile, name: u32, value: &[u8]) -> i32 {
        match socket.ip_set_groups(name, value) {
            Some(SocketOpResult::Ok(_)) => 0,
            Some(SocketOpResult::Err(e)) => e.errno(),
            _ => -1,
        }
    }

    /// Run `body` with a datagram socket and the number of a device, both of which are gone
    /// at the end.
    fn with_socket(body: impl FnOnce(&SocketFile, u32) -> Result<(), &'static str>) -> TestResult {
        iface::register(CARD, [0x02, 0, 0, 0, 0x6d, 0x64], |_, _| Ok(()));
        let socket = SocketFile::new(AF_INET, SOCK_DGRAM);
        let outcome = match iface::ifindex_of(CARD) {
            Some(ifindex) => body(&socket, ifindex),
            None => Err("no device"),
        };
        socket.release_groups4();
        iface::unregister(CARD);
        match outcome {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    }

    /// `ip_mc_source`, `ip_mc_sf_allow`: the errno of each step, and what the socket and its
    /// device hear then.
    fn a_socket_names_the_sources_that_it_hears() -> TestResult {
        with_socket(|socket, ifindex| {
            let (one, two) = (group(1), group(2));
            let hears = |group: [u8; 4], last| {
                let (group, source) = (u32::from_be_bytes(group), source(last));
                ip_mc_sf_allow(socket, group, u32::from_be_bytes(source), ifindex)
            };
            let on_card = |group: [u8; 4], last| {
                let source = u32::from_be_bytes(source(last));
                host_joined_v4(0, ifindex, u32::from_be_bytes(group), source)
            };
            let req = |name, group: [u8; 4], last| {
                let mut req = group_req(ifindex, group);
                req.extend_from_slice(&storage(source(last)));
                set(socket, name, &req)
            };
            if !hears(one, 1) || on_card(one, 1) {
                return Err("IP_MULTICAST_ALL is not set, or a device hears a group not joined");
            }
            if req(MCAST_BLOCK_SOURCE, one, 1) != EINVAL {
                return Err("a source of a group that the socket is not in is blocked");
            }
            if set(socket, MCAST_JOIN_GROUP, &group_req(ifindex, one)) != 0
                || set(socket, MCAST_JOIN_GROUP, &group_req(ifindex, one)) != EADDRINUSE
                || req(MCAST_UNBLOCK_SOURCE, one, 1) != EADDRNOTAVAIL
                || req(MCAST_BLOCK_SOURCE, one, 1) != 0
                || req(MCAST_BLOCK_SOURCE, one, 1) != EADDRNOTAVAIL
            {
                return Err("a group is not joined, or a source not blocked, once");
            }
            if hears(one, 1) || !hears(one, 2) || on_card(one, 1) || !on_card(one, 2) {
                return Err("the socket hears a source that it has blocked, or no other");
            }
            if req(MCAST_JOIN_SOURCE_GROUP, one, 3) != EINVAL {
                return Err("a socket that blocks sources may name those that it wants");
            }
            if req(MCAST_UNBLOCK_SOURCE, one, 1) != 0 || !hears(one, 1) {
                return Err("a source that is not blocked any more is not heard");
            }
            // The other way round: a group for the sake of its sources.
            if req(MCAST_JOIN_SOURCE_GROUP, two, 1) != 0
                || req(MCAST_JOIN_SOURCE_GROUP, two, 2) != 0
                || req(MCAST_JOIN_SOURCE_GROUP, two, 2) != EADDRNOTAVAIL
            {
                return Err("a group is not joined for one source and another");
            }
            if !hears(two, 1) || hears(two, 3) || !on_card(two, 2) || on_card(two, 3) {
                return Err("another source is heard than those that were asked for");
            }
            if req(MCAST_LEAVE_SOURCE_GROUP, two, 1) != 0
                || hears(two, 1)
                || req(MCAST_LEAVE_SOURCE_GROUP, two, 2) != 0
                || on_card(two, 2)
            {
                return Err("the group is not left with its last source");
            }
            socket.options.lock().ext.ip_mc_all = false;
            if hears(two, 1) || !hears(one, 1) {
                return Err("without IP_MULTICAST_ALL another group is heard than those joined");
            }
            // The options with the address of the device: nobody has this one.
            let mut mreq = one.to_vec();
            mreq.extend_from_slice(&[203, 0, 113, 77]);
            mreq.extend_from_slice(&source(1));
            if set(socket, IP_BLOCK_SOURCE, &mreq) != ENODEV
                || set(socket, IP_ADD_SOURCE_MEMBERSHIP, &mreq) != ENODEV
                || set(socket, IP_UNBLOCK_SOURCE, &mreq[..11]) != EINVAL
            {
                return Err("a device that is not there, or half an address, is taken");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "userspace/socket/mcast4",
        a_socket_names_the_sources_that_it_hears
    );

    /// `ip_mc_msfilter`, `ip_mc_gsfget`: all sources at once, as many as
    /// `net.ipv4.igmp_max_msf` and the option memory of the socket allow, and as many groups
    /// as `net.ipv4.igmp_max_memberships`.
    fn a_filter_is_set_and_read_as_a_whole() -> TestResult {
        with_socket(|socket, ifindex| {
            let sources = [source(1), source(2), source(3)];
            let filter =
                |mode, count, sources: &[Source]| group_filter(ifindex, mode, count, sources);
            let read = |room| {
                let asked = filter(0, room, &[]);
                socket.filter(IPPROTO_IP, &asked).map_err(SockError::errno)
            };
            if set(socket, MCAST_MSFILTER, &filter(0, 1, &sources[..1])) != EINVAL
                || read(1) != Err(EADDRNOTAVAIL)
            {
                return Err("a socket has a filter for a group that it is not in");
            }
            let held = socket.optmem_held();
            if set(socket, MCAST_JOIN_GROUP, &group_req(ifindex, group(3))) != 0
                || read(4) != Ok(filter(0, 0, &[]))
            {
                return Err("a group without a filter does not read so");
            }
            if set(socket, MCAST_MSFILTER, &filter(1, 3, &sources)) != 0
                || read(4) != Ok(filter(1, 3, &sources))
                || read(1) != Ok(filter(1, 3, &sources[..1]))
            {
                return Err("a filter does not read as it was set");
            }
            if socket.optmem_held() != held + 48 + 24 + 3 * 4 {
                return Err("the sources do not count as option memory");
            }
            let most = settings::igmp_max_msf(0) as u32;
            for (value, errno, why) in [
                (filter(2, 0, &[]), EINVAL, "a third mode is taken"),
                (
                    filter(0, 2, &sources[..1]),
                    EINVAL,
                    "a missing source is taken",
                ),
                (
                    filter(0, most + 1, &[]),
                    ENOBUFS,
                    "too many sources are taken",
                ),
            ] {
                if set(socket, MCAST_MSFILTER, &value) != errno {
                    return Err(why);
                }
            }
            // `struct ip_msfilter`, for a device by its address.
            let mut old = group(3).to_vec();
            old.extend_from_slice(&[203, 0, 113, 77]);
            old.extend_from_slice(&1u32.to_ne_bytes());
            old.extend_from_slice(&1u32.to_ne_bytes());
            if set(socket, IP_MSFILTER, &old) != EINVAL {
                return Err("IP_MSFILTER takes a missing source");
            }
            old.extend_from_slice(&source(1));
            if set(socket, IP_MSFILTER, &old) != ENODEV
                || socket.filter_header(IPPROTO_IP, IP_MSFILTER) != Some(16)
                || socket.filter(IPPROTO_IP, &old[..16]) != Err(SockError::NoDevice)
            {
                return Err("IP_MSFILTER takes an address that no device has");
            }
            // To hear nobody is to leave.
            if set(socket, MCAST_MSFILTER, &filter(1, 0, &[])) != 0
                || read(1) != Err(EADDRNOTAVAIL)
                || socket.optmem_held() != held
            {
                return Err("a socket that wants to hear nobody has not left the group");
            }
            let most = settings::get(0, NetKey::IgmpMaxMemberships);
            let join = |last| set(socket, MCAST_JOIN_GROUP, &group_req(ifindex, group(last)));
            if (0..most).any(|n| join(n as u8) != 0) || join(most as u8) != ENOBUFS {
                return Err("a socket is in more groups, or fewer, than it may");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "userspace/socket/mcast4",
        a_filter_is_set_and_read_as_a_whole
    );

    /// `ip_mc_destroy_dev`: the next device of a number has none of the groups of the one
    /// before.
    fn groups_end_with_their_device() -> TestResult {
        with_socket(|socket, ifindex| {
            let joined = || host_joined_v4(0, ifindex, u32::from_be_bytes(group(4)), 1);
            if set(socket, MCAST_JOIN_GROUP, &group_req(ifindex, group(4))) != 0 || !joined() {
                return Err("the group is not joined");
            }
            iface::unregister(CARD);
            iface::register(CARD, [0x02, 0, 0, 0, 0x6d, 0x64], |_, _| Ok(()));
            let again = u32::from_be_bytes(group(4));
            let new = iface::ifindex_of(CARD).unwrap_or(0);
            if joined() || host_joined_v4(0, new, again, 1) {
                return Err("the groups are not those of the device");
            }
            // What a socket does when it leaves a group whose device is gone.
            if set(socket, MCAST_LEAVE_GROUP, &group_req(ifindex, group(4))) != 0 {
                return Err("a group whose device is gone is not left");
            }
            Ok(())
        })
    }
    kernel_test_in!("userspace/socket/mcast4", groups_end_with_their_device);
}
