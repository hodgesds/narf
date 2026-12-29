// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The local ports the kernel hands out, for each network namespace:
//! `net.ipv4.{ip_local_port_range, ip_local_reserved_ports,
//! ip_unprivileged_port_start}` (Linux `net/ipv4/sysctl_net_ipv4.c`) and the
//! three walks over them, of `bind()` (`inet_csk_find_open_port`), of
//! `connect()` (`__inet_hash_connect`) and of UDP (`udp_lib_get_port`). IPv4
//! and IPv6 share all of it, as in Linux.
//!
//! `bind()` to port 0 looks at the ports of the other parity than the lower
//! bound first and `connect()` at those of the same parity, so listeners and
//! outgoing connections keep out of each other's way while there is room.

use crate::tcb_map::TcbMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_lib::errno;
use narf_lib::sync::IrqSafeSpinLock;

use crate::ip_output::{get_random_u32, get_random_u32_below};

/// `inet_init_net`: the range of a namespace nobody configured.
pub const DEFAULT_RANGE: (u16, u16) = (32768, 60999);
/// `PROT_SOCK`, the default of `ip_unprivileged_port_start`.
const PROT_SOCK: u16 = 1024;

/// Ports that are never handed out: ordered, disjoint, inclusive ranges.
type Reserved = Option<Arc<[(u16, u16)]>>;

/// One namespace's settings.
#[derive(Clone, Debug)]
struct Sysctls {
    range: (u16, u16),
    unprivileged_start: u16,
    /// `ip_autobind_reuse`.
    autobind_reuse: bool,
    reserved: Reserved,
}

impl Default for Sysctls {
    fn default() -> Self {
        Self {
            range: DEFAULT_RANGE,
            unprivileged_start: PROT_SOCK,
            autobind_reuse: false,
            reserved: None,
        }
    }
}

/// The namespaces that differ, or once differed, from the defaults.
static SYSCTLS: IrqSafeSpinLock<TcbMap<u64, Sysctls>> = IrqSafeSpinLock::new(TcbMap::new());

fn sysctls(net_ns_id: u64) -> Sysctls {
    SYSCTLS.lock().get(&net_ns_id).cloned().unwrap_or_default()
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    SYSCTLS.lock().remove(&net_ns_id);
}

/// `proc_get_long`: a number in decimal, or in C's notation for hexadecimal
/// or octal.
fn parse_number(word: &str) -> Option<u16> {
    let hex = word.strip_prefix("0x").or_else(|| word.strip_prefix("0X"));
    let (digits, radix) = match (hex, word.strip_prefix('0')) {
        (Some(hex), _) => (hex, 16),
        (None, Some(octal)) if !octal.is_empty() => (octal, 8),
        _ => (word, 10),
    };
    if digits.starts_with('+') {
        return None;
    }
    u16::from_str_radix(digits, radix).ok()
}

/// `proc_dointvec_minmax` into `values`: a write may give fewer numbers than
/// there are, and the rest stay as they were.
fn parse_ints(text: &str, values: &mut [u16], min: u16) -> Result<(), i32> {
    let mut words = text.split_ascii_whitespace();
    for (i, value) in values.iter_mut().enumerate() {
        let word = words.next();
        if word.is_none() && i > 0 {
            break;
        }
        *value = word
            .and_then(parse_number)
            .filter(|v| *v >= min)
            .ok_or(errno::EINVAL as i32)?;
    }
    Ok(())
}

/// `inet_get_local_port_range`: the bounds, both included.
pub fn range(net_ns_id: u64) -> (u16, u16) {
    SYSCTLS
        .lock()
        .get(&net_ns_id)
        .map_or(DEFAULT_RANGE, |s| s.range)
}

/// `ip_local_port_range` read.
pub fn show_range(net_ns_id: u64) -> String {
    let (low, high) = range(net_ns_id);
    format!("{low}\t{high}\n")
}

/// `ipv4_local_port_range`: EINVAL for bounds that are out of order or that
/// reach below `ip_unprivileged_port_start`.
pub fn store_range(net_ns_id: u64, text: &str) -> Result<(), i32> {
    let mut all = SYSCTLS.lock();
    let ns = all.entry(net_ns_id).or_default();
    let mut bounds = [ns.range.0, ns.range.1];
    parse_ints(text, &mut bounds, 1)?;
    let [low, high] = bounds;
    if high < low || low < ns.unprivileged_start {
        return Err(errno::EINVAL as i32);
    }
    ns.range = (low, high);
    Ok(())
}

/// `ip_unprivileged_port_start` read.
pub fn show_unprivileged_start(net_ns_id: u64) -> String {
    format!("{}\n", sysctls(net_ns_id).unprivileged_start)
}

/// `ipv4_privileged_ports`: EINVAL for a value above the lower bound of
/// `ip_local_port_range`.
pub fn store_unprivileged_start(net_ns_id: u64, text: &str) -> Result<(), i32> {
    let mut start = [0u16];
    parse_ints(text, &mut start, 0)?;
    let mut all = SYSCTLS.lock();
    let ns = all.entry(net_ns_id).or_default();
    if ns.range.0 < start[0] {
        return Err(errno::EINVAL as i32);
    }
    ns.unprivileged_start = start[0];
    Ok(())
}

/// `ip_autobind_reuse` read.
pub fn show_autobind_reuse(net_ns_id: u64) -> String {
    format!("{}\n", u8::from(sysctls(net_ns_id).autobind_reuse))
}

/// `ip_autobind_reuse` write: 0 or 1.
pub fn store_autobind_reuse(net_ns_id: u64, text: &str) -> Result<(), i32> {
    let mut on = [0u16];
    parse_ints(text, &mut on, 0)?;
    if on[0] > 1 {
        return Err(errno::EINVAL as i32);
    }
    SYSCTLS.lock().entry(net_ns_id).or_default().autobind_reuse = on[0] == 1;
    Ok(())
}

/// `inet_port_requires_bind_service`.
pub fn requires_bind_service(net_ns_id: u64, port: u16) -> bool {
    port < SYSCTLS
        .lock()
        .get(&net_ns_id)
        .map_or(PROT_SOCK, |s| s.unprivileged_start)
}

/// `ip_local_reserved_ports` read (`proc_do_large_bitmap`).
pub fn show_reserved(net_ns_id: u64) -> String {
    let mut text = String::new();
    for &(first, last) in sysctls(net_ns_id).reserved.iter().flat_map(|r| r.iter()) {
        if !text.is_empty() {
            text.push(',');
        }
        text.push_str(&format!("{first}"));
        if last != first {
            text.push_str(&format!("-{last}"));
        }
    }
    text.push('\n');
    text
}

/// `ip_local_reserved_ports` write (`proc_do_large_bitmap`): a list of ports
/// and ranges such as `8080,9000-9010` replaces the old one, and an empty
/// line clears it.
pub fn store_reserved(net_ns_id: u64, text: &str) -> Result<(), i32> {
    reserve(net_ns_id, text, false)
}

/// A write that goes on behind the start of the file adds to the list.
pub fn append_reserved(net_ns_id: u64, text: &str) -> Result<(), i32> {
    reserve(net_ns_id, text, true)
}

fn reserve(net_ns_id: u64, text: &str, append: bool) -> Result<(), i32> {
    let port = |word: &str| parse_number(word).ok_or(errno::EINVAL as i32);
    let text = text.trim_matches('\n');
    let mut listed = Vec::new();
    if !text.is_empty() {
        for item in text.strip_suffix(',').unwrap_or(text).split([',', '\n']) {
            let (first, last) = match item.split_once('-') {
                Some((first, last)) => (port(first)?, port(last)?),
                None => {
                    let port = port(item)?;
                    (port, port)
                }
            };
            if last < first {
                return Err(errno::EINVAL as i32);
            }
            listed.push((first, last));
        }
    }
    // The new list is made with the lock free, and again if another writer was
    // faster.
    loop {
        let old = {
            let all = SYSCTLS.lock();
            all.get(&net_ns_id).and_then(|ns| ns.reserved.clone())
        };
        let mut listed = listed.clone();
        if append {
            listed.extend(old.iter().flat_map(|old| old.iter()));
        }
        listed.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(listed.len());
        for (first, last) in listed {
            match merged.last_mut() {
                Some(run) if first <= run.1.saturating_add(1) => run.1 = run.1.max(last),
                _ => merged.push((first, last)),
            }
        }
        let new: Option<Arc<[(u16, u16)]>> = (!merged.is_empty()).then(|| Arc::from(merged));
        let mut all = SYSCTLS.lock();
        let ns = all.entry(net_ns_id).or_default();
        let same = match (&ns.reserved, &old) {
            (Some(now), Some(old)) => Arc::ptr_eq(now, old),
            (None, None) => true,
            _ => false,
        };
        if same {
            // The old one is freed behind the lock.
            let replaced = core::mem::replace(&mut ns.reserved, new);
            drop(all);
            drop(replaced);
            return Ok(());
        }
    }
}

/// A set of ports.
#[derive(Debug, Default)]
pub struct PortSet(Vec<u64>);

impl PortSet {
    pub fn insert(&mut self, port: u16) {
        if self.0.is_empty() {
            self.0 = vec![0; (u16::MAX as usize + 1) / 64];
        }
        self.0[usize::from(port) / 64] |= 1 << (port % 64);
    }

    pub fn contains(&self, port: u16) -> bool {
        self.0
            .get(usize::from(port) / 64)
            .is_some_and(|word| (word >> (port % 64)) & 1 != 0)
    }
}

/// `INET_TABLE_PERTURB_SIZE`.
const PORT_PERTURB_SIZE: usize = 1 << 16;
/// `table_perturb` (net/ipv4/inet_hashtables.c): how far each group of
/// destinations has moved through the port range. A destination's place in
/// the range is its keyed hash plus this, so a zeroed table gives nothing
/// away.
static PORT_PERTURB: [AtomicU32; PORT_PERTURB_SIZE] =
    [const { AtomicU32::new(0) }; PORT_PERTURB_SIZE];

/// The ports one socket may be given (`inet_sk_get_local_port_range`).
#[derive(Clone, Debug)]
pub struct LocalPorts {
    low: u32,
    /// The first port after the range.
    end: u32,
    /// The socket narrowed the range itself (IP_LOCAL_PORT_RANGE).
    own: bool,
    autobind_reuse: bool,
    reserved: Reserved,
}

/// How many ports a walk in steps of `step` looks at. In steps of two it
/// stays within an even number of them, so that it keeps its parity when it
/// wraps.
fn walked(ports: u32, step: u32) -> u32 {
    if step == 2 && ports > 1 {
        ports & !1
    } else {
        ports
    }
}

impl LocalPorts {
    /// `sk_range` is the socket's IP_LOCAL_PORT_RANGE, lower bound in the low
    /// half and upper bound in the high half. A bound that is 0 or outside
    /// the namespace's range does not narrow it.
    pub fn of(net_ns_id: u64, sk_range: u32) -> Self {
        let Sysctls {
            range: (mut low, mut high),
            autobind_reuse,
            reserved,
            ..
        } = sysctls(net_ns_id);
        let (sk_low, sk_high) = (sk_range as u16, (sk_range >> 16) as u16);
        if (low..=high).contains(&sk_low) {
            low = sk_low;
        }
        if (low..=high).contains(&sk_high) {
            high = sk_high;
        }
        Self {
            low: u32::from(low),
            end: u32::from(high) + 1,
            own: sk_range != 0,
            autobind_reuse,
            reserved,
        }
    }

    /// `inet_is_local_reserved_port`.
    fn is_reserved(&self, port: u16) -> bool {
        self.reserved.as_ref().is_some_and(|ranges| {
            let next = ranges.partition_point(|&(_, last)| last < port);
            ranges.get(next).is_some_and(|&(first, _)| first <= port)
        })
    }

    /// The first port that is neither reserved nor `taken`, from
    /// `low + offset` on in steps of `step`, and how far the walk got.
    fn walk(
        &self,
        (low, end): (u32, u32),
        offset: u32,
        step: u32,
        taken: &mut impl FnMut(u16) -> bool,
    ) -> Option<(u32, u16)> {
        let ports = walked(end - low, step);
        let mut port = low + offset;
        for i in (0..ports).step_by(step as usize) {
            if port >= end {
                port -= ports;
            }
            let candidate = port as u16;
            if !self.is_reserved(candidate) && !taken(candidate) {
                return Some((i, candidate));
            }
            port += step;
        }
        None
    }

    /// The port of a `bind()` to port 0, Linux `inet_csk_find_open_port`: from
    /// a random one on, the odd offsets into the range before the even ones.
    /// A socket with SO_REUSEADDR (`reuse`) stays in the lower half of the
    /// range as long as there is room.
    ///
    /// `taken` says whether a socket holds a port. With `ip_autobind_reuse`
    /// and no port left it is asked again, with `true`, and then has to let a
    /// port pass that sockets with SO_REUSEADDR share.
    pub fn bind_port(&self, reuse: bool, mut taken: impl FnMut(u16, bool) -> bool) -> Option<u16> {
        self.bind_port_among(reuse, |port| taken(port, false))
            .or_else(|| {
                self.autobind_reuse
                    .then(|| self.bind_port_among(reuse, |port| taken(port, true)))
                    .flatten()
            })
    }

    fn bind_port_among(&self, reuse: bool, mut taken: impl FnMut(u16) -> bool) -> Option<u16> {
        let ports = self.end - self.low;
        if reuse && ports >= 4 {
            let half = self.low + ((ports >> 2) << 1);
            return self
                .bind_port_in((self.low, half), &mut taken)
                .or_else(|| self.bind_port_in((half, self.end), &mut taken));
        }
        self.bind_port_in((self.low, self.end), &mut taken)
    }

    fn bind_port_in(&self, range: (u32, u32), taken: &mut impl FnMut(u16) -> bool) -> Option<u16> {
        let odd = get_random_u32_below(walked(range.1 - range.0, 2)) | 1;
        [odd, odd - 1]
            .into_iter()
            .find_map(|offset| self.walk(range, offset, 2, taken))
            .map(|(_, port)| port)
    }

    /// The port of an active open, Linux `__inet_hash_connect`: from an offset
    /// that belongs to the destination on, the even offsets into the range
    /// before the odd ones. A socket that narrowed the range itself takes
    /// every port in turn. `None` when the range is exhausted for this
    /// destination: `connect()` fails with EADDRNOTAVAIL.
    ///
    /// `port_offset` is the keyed hash of the addresses and the remote port.
    /// Its high half is where the walk starts and its low half selects the
    /// table entry that advances it by a random step, so the ports one peer
    /// sees do not tell the ports used towards another (RFC 6056 §3.3.4).
    pub fn connect_port(
        &self,
        port_offset: u64,
        mut taken: impl FnMut(u16) -> bool,
    ) -> Option<u16> {
        let range = (self.low, self.end);
        let step = if self.own { 1 } else { 2 };
        let ports = walked(self.end - self.low, step);
        let perturb = &PORT_PERTURB[port_offset as usize & (PORT_PERTURB_SIZE - 1)];
        let offset = perturb
            .load(Ordering::Relaxed)
            .wrapping_add((port_offset >> 32) as u32)
            % ports;
        let found = if self.own {
            self.walk(range, offset, 1, &mut taken)
        } else {
            let even = offset & !1;
            self.walk(range, even, 2, &mut taken).or_else(|| {
                (ports > 1)
                    .then(|| self.walk(range, even + 1, 2, &mut taken))
                    .flatten()
            })
        };
        let (i, port) = found?;
        // Resume after this port next time, past a random few when the walk
        // was short.
        let i = i.max(get_random_u32_below(8) * step);
        perturb.fetch_add(i + step, Ordering::Relaxed);
        Some(port)
    }

    /// The port of an unbound UDP socket, Linux `udp_lib_get_port`: from a
    /// random one on, in random odd steps, which reach every port once.
    pub fn udp_port(&self, mut taken: impl FnMut(u16) -> bool) -> Option<u16> {
        let first = (self.low + get_random_u32_below(self.end - self.low)) as u16;
        let step = get_random_u32() as u16 | 1;
        let mut port = first;
        loop {
            if (self.low..self.end).contains(&u32::from(port))
                && !self.is_reserved(port)
                && !taken(port)
            {
                return Some(port);
            }
            port = port.wrapping_add(step);
            if port == first {
                return None;
            }
        }
    }
}
