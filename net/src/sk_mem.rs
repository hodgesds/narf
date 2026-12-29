// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/core/sock.c (__sk_mem_raise_allocated,
// __sk_mem_reduce_allocated, sk_forced_mem_schedule), include/net/sock.h
// (sk_memory_allocated_add, sk_stream_moderate_sndbuf), include/net/proto_memory.h,
// net/ipv4/udp.c (__udp_enqueue_schedule_skb, udp_rmem_release), net/ipv4/tcp.c
// (tcp_enter_memory_pressure, tcp_leave_memory_pressure).

//! What the buffers of all sockets of a protocol may take together.
//!
//! TCP and UDP count the pages that their sockets hold, against the three
//! numbers of `net.ipv4.tcp_mem` and `udp_mem`. Up to the first a socket gets
//! what it asks for. Past the second TCP is under pressure, until it is back
//! under the first: windows and send buffers stop growing. Past the third
//! nobody gets more. Between them a socket gets what its protocol's minimum
//! says (`udp_rmem_min`, `tcp_rmem[0]`, `tcp_wmem[0]`), and a TCP one more if
//! the sockets do not take the limit when all hold as much as it does.
//! ICMP and raw sockets have `SO_RCVBUF` alone, as in Linux (`ping_prot` and
//! `raw_prot` have no `memory_allocated`).
//!
//! The same pages are charged to the memory cgroup of the socket
//! ([`SockMemcg`]). Its `memory.max` ends what a stream may send. What has
//! arrived is charged past it, as Linux does for its softirq
//! (`gfp_memcg_charge`): that ends at `SO_RCVBUF` and the limits above.
//!
//! A socket takes and gives back whole pages, and each CPU gathers up to
//! `net.core.mem_pcpu_rsv` of them before it touches the count of the protocol
//! (`proto_memory_pcpu_drain`), so a packet writes no line that CPUs share. The
//! count is off by as much for each CPU.

use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::sysctl::{core as net_core, ipv4 as ctl, tcp};
use narf_memory::{SockMemcg, PAGE_SIZE};

use crate::per_net::PerNet;

/// `SOCK_MIN_SNDBUF`.
const SOCK_MIN_SNDBUF: usize = 4608;

/// `SKB_FRAG_PAGE_ORDER`: the most that `tcp_sendmsg` asks for at a time, and so
/// the most that a stream gets past every limit because it fills its buffer.
const SEND_CHUNK: usize = 32 * 1024;

/// Protocols that count their memory: indexes into [`Reserve`].
const TCP: usize = 0;
const UDP: usize = 1;
#[cfg(feature = "kernel-test")]
const TEST: usize = 2;

/// `per_cpu_fw_alloc`: pages a CPU has counted, but not yet in
/// [`ProtoMem::allocated`].
#[repr(align(64))]
struct Reserve([AtomicI64; 3]);

static RESERVES: [Reserve; MAX_CPUS] =
    [const { Reserve([const { AtomicI64::new(0) }; 3]) }; MAX_CPUS];

/// The part of `struct proto` that is about memory.
#[derive(Debug)]
pub struct ProtoMem {
    index: usize,
    /// `memory_allocated`, in pages.
    allocated: AtomicI64,
    /// `sysctl_mem`.
    limits: &'static [AtomicU64; 3],
    /// `sk_get_rmem0` and `sk_get_wmem0`: what a socket of a namespace gets under
    /// pressure.
    rmem_min: fn(u64) -> u32,
    wmem_min: fn(u64) -> u32,
    /// `memory_pressure`, for a protocol that has it.
    pressure: Option<Pressure>,
}

#[derive(Debug)]
struct Pressure {
    /// `tcp_memory_pressure`: since when, in milliseconds and never 0; 0 for no
    /// pressure.
    since: AtomicU64,
    /// `sockets_allocated`.
    sockets: Apart,
}

/// A count that every new and every closed socket writes, in a cache line
/// without what is read whenever a socket takes memory (Linux has a
/// `percpu_counter`).
#[derive(Debug)]
#[repr(align(64))]
struct Apart(AtomicI64);

/// `tcp_prot`.
pub static TCP_MEM: ProtoMem = ProtoMem {
    index: TCP,
    allocated: AtomicI64::new(0),
    limits: &ctl::TCP_MEM,
    rmem_min: |net_ns_id| tcp::of(net_ns_id).rmem[0].unsigned(),
    wmem_min: |net_ns_id| tcp::of(net_ns_id).wmem[0].unsigned(),
    pressure: Some(Pressure {
        since: AtomicU64::new(0),
        sockets: Apart(AtomicI64::new(0)),
    }),
};

/// `udp_prot`.
pub static UDP_MEM: ProtoMem = ProtoMem {
    index: UDP,
    allocated: AtomicI64::new(0),
    limits: &ctl::UDP_MEM,
    rmem_min: |_| ctl::UDP_RMEM_MIN.load(Ordering::Relaxed),
    wmem_min: |_| ctl::UDP_WMEM_MIN.load(Ordering::Relaxed),
    pressure: None,
};

fn now_ms() -> u64 {
    narf_scheduler::narf_time::monotonic_ns() / 1_000_000
}

/// `sk_mem_pages`.
fn pages_of(bytes: usize) -> u32 {
    bytes.div_ceil(PAGE_SIZE as usize).min(u32::MAX as usize) as u32
}

impl ProtoMem {
    /// `proto_memory_allocated`: pages held by the sockets.
    pub fn allocated(&self) -> u64 {
        self.allocated.load(Ordering::Relaxed).max(0) as u64
    }

    /// `sk_sockets_allocated_read_positive`; 0 for a protocol that does not
    /// count them.
    pub fn sockets(&self) -> u64 {
        self.pressure
            .as_ref()
            .map_or(0, |p| p.sockets.0.load(Ordering::Relaxed).max(0) as u64)
    }

    /// `sk_prot_mem_limits`.
    fn limit(&self, index: usize) -> i64 {
        self.limits[index]
            .load(Ordering::Relaxed)
            .min(i64::MAX as u64) as i64
    }

    /// Whether the sockets hold more than the hard limit.
    pub fn past_hard_limit(&self) -> bool {
        self.allocated.load(Ordering::Relaxed) > self.limit(2)
    }

    /// Whether the sockets hold less than what gives anyone more.
    pub fn below_low_mark(&self) -> bool {
        self.allocated.load(Ordering::Relaxed) < self.limit(0)
    }

    /// `sk_memory_allocated_add` and `_sub`, and the count then.
    fn add(&self, pages: i64) -> i64 {
        let reserve = &RESERVES[current_cpu() % MAX_CPUS].0[self.index];
        let gathered = reserve.fetch_add(pages, Ordering::Relaxed) + pages;
        if gathered.unsigned_abs() >= u64::from(net_core::MEM_PCPU_RSV.load(Ordering::Relaxed)) {
            let gathered = reserve.swap(0, Ordering::Relaxed);
            self.allocated.fetch_add(gathered, Ordering::Relaxed);
        }
        self.allocated.load(Ordering::Relaxed)
    }

    /// `sk_under_global_memory_pressure`.
    pub fn under_pressure(&self) -> bool {
        self.pressure
            .as_ref()
            .is_some_and(|p| p.since.load(Ordering::Relaxed) != 0)
    }

    /// `tcp_enter_memory_pressure`.
    fn enter_pressure(&self, net_ns_id: u64) {
        let Some(p) = self.pressure.as_ref() else {
            return;
        };
        if p.since.load(Ordering::Relaxed) == 0
            && p.since
                .compare_exchange(0, now_ms().max(1), Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            count(net_ns_id, |c| c.tcp_memory_pressures += 1);
        }
    }

    /// `tcp_leave_memory_pressure`.
    fn leave_pressure(&self, net_ns_id: u64) {
        let Some(p) = self.pressure.as_ref() else {
            return;
        };
        if p.since.load(Ordering::Relaxed) != 0 {
            let since = p.since.swap(0, Ordering::AcqRel);
            if since != 0 {
                let lasted = now_ms().saturating_sub(since);
                count(net_ns_id, |c| c.tcp_memory_pressures_chrono += lasted);
            }
        }
    }

    /// Bring what the CPUs have gathered into the count, for a test that reads
    /// it.
    #[doc(hidden)]
    pub fn __settle_for_test(&self) -> u64 {
        for reserve in &RESERVES {
            let gathered = reserve.0[self.index].swap(0, Ordering::Relaxed);
            self.allocated.fetch_add(gathered, Ordering::Relaxed);
        }
        self.allocated()
    }
}

/// What a socket wants memory for (`SK_MEM_SEND`, `SK_MEM_RECV`).
#[derive(Debug)]
pub enum Want<'a> {
    /// To queue what has arrived. `queued` bytes wait for the reader
    /// (`sk_rmem_alloc`).
    Receive { queued: usize },
    /// To queue `size` more bytes on a stream that has `queued` to send
    /// (`sk_wmem_queued`). When it cannot have them its send buffer shrinks,
    /// unless `locked` says that `SO_SNDBUF` was set, and it gets them this
    /// once if they fill it and are no more than [`SEND_CHUNK`]: the next send
    /// waits for the peer.
    Send {
        queued: usize,
        size: usize,
        sndbuf: &'a mut usize,
        locked: bool,
    },
}

/// The pages that one socket holds for its buffers (`sk_forward_alloc` and what
/// is used of it). They go back when this is dropped.
#[derive(Debug)]
pub struct SkMem {
    proto: &'static ProtoMem,
    memcg: SockMemcg,
    net_ns_id: u64,
    pages: u32,
    /// It is one of [`ProtoMem::sockets`].
    counted: bool,
    /// `sk_bypass_prot_mem`: the pages count for the cgroup alone.
    bypass: bool,
}

/// `sk_alloc`: whether a new socket of namespace `net_ns_id` bypasses the limits of its
/// protocol.
fn bypasses(net_ns_id: u64) -> bool {
    tcp::of(net_ns_id).bypass_prot_mem.is_on()
}

impl SkMem {
    /// A new socket of `proto`, charged to `memcg`.
    pub fn new(proto: &'static ProtoMem, net_ns_id: u64, memcg: SockMemcg) -> Self {
        if let Some(p) = proto.pressure.as_ref() {
            p.sockets.0.fetch_add(1, Ordering::Relaxed);
        }
        Self {
            proto,
            memcg,
            net_ns_id,
            pages: 0,
            counted: true,
            bypass: bypasses(net_ns_id),
        }
    }

    /// Take all that the socket holds; it goes on with nothing.
    pub fn take(&mut self) -> Self {
        Self {
            proto: self.proto,
            memcg: self.memcg.clone(),
            net_ns_id: self.net_ns_id,
            pages: core::mem::take(&mut self.pages),
            counted: core::mem::take(&mut self.counted),
            bypass: self.bypass,
        }
    }

    /// Pages that the socket holds.
    pub fn pages(&self) -> u32 {
        self.pages
    }

    /// The cgroup that they are charged to.
    pub fn memcg(&self) -> SockMemcg {
        self.memcg.clone()
    }

    /// `net` of the socket, which it may get after it was made. It holds nothing yet.
    pub fn set_net_ns(&mut self, net_ns_id: u64) {
        self.net_ns_id = net_ns_id;
        if self.pages == 0 {
            self.bypass = bypasses(net_ns_id);
        }
    }

    /// The socket of a connection that has just been accepted belongs to
    /// `memcg`, whatever it holds by now (`__inet_accept`). Nothing changes for
    /// one that has a cgroup.
    pub fn adopt(&mut self, memcg: SockMemcg) {
        if !self.memcg.is_some() && memcg.charge(self.pages, true) {
            self.memcg = memcg;
        }
    }

    /// The socket is closed, and only its connection goes on (TIME-WAIT, whose
    /// sockets `sockets_allocated` does not have).
    pub(crate) fn uncount(&mut self) {
        if let (true, Some(p)) = (self.counted, self.proto.pressure.as_ref()) {
            p.sockets.0.fetch_sub(1, Ordering::Relaxed);
        }
        self.counted = false;
    }

    /// `tcp_under_memory_pressure`: the protocol or the cgroup is short of
    /// memory.
    pub fn under_pressure(&self) -> bool {
        self.memcg.under_pressure() || (!self.bypass && self.proto.under_pressure())
    }

    /// `__sk_mem_schedule`: hold as many pages as `total` bytes need. `false`,
    /// with nothing changed, when the socket cannot have them.
    #[must_use]
    pub fn hold(&mut self, total: usize, want: Want<'_>) -> bool {
        let need = pages_of(total);
        need <= self.pages || self.raise(need - self.pages, want)
    }

    /// `sk_forced_mem_schedule`: [`Self::hold`] past every limit.
    pub fn hold_anyway(&mut self, total: usize) {
        let missing = pages_of(total).saturating_sub(self.pages);
        if missing != 0 {
            let _ = self.memcg.charge(missing, true);
            if !self.bypass {
                self.proto.add(i64::from(missing));
            }
            self.pages += missing;
        }
    }

    /// `sk_mem_reclaim`: give back the pages that `total` bytes do not need,
    /// but for `keep` of them.
    pub fn release_to(&mut self, total: usize, keep: u32) {
        let need = pages_of(total).max(keep);
        if need < self.pages {
            let spare = self.pages - need;
            self.pages = need;
            self.reduce(spare);
        }
    }

    /// `__sk_mem_reduce_allocated`.
    fn reduce(&self, pages: u32) {
        self.memcg.uncharge(pages);
        if self.bypass {
            return;
        }
        let allocated = self.proto.add(-i64::from(pages));
        if self.proto.under_pressure() && allocated < self.proto.limit(0) {
            self.proto.leave_pressure(self.net_ns_id);
        }
    }

    /// `__sk_mem_raise_allocated`.
    fn raise(&mut self, pages: u32, want: Want<'_>) -> bool {
        let count = i64::from(pages);
        let allocated = (!self.bypass).then(|| self.proto.add(count));
        let arrived = matches!(want, Want::Receive { .. });
        let charged = self.memcg.charge(pages, arrived);
        if !charged || allocated.is_some_and(|all| !self.may_raise(all, pages, &want)) {
            return self.suppress(pages, want, charged);
        }
        self.pages += pages;
        true
    }

    /// Whether the protocol lets the socket have `pages` more, with which it
    /// holds `allocated`.
    fn may_raise(&self, allocated: i64, pages: u32, want: &Want<'_>) -> bool {
        let proto = self.proto;
        if allocated <= proto.limit(0) {
            proto.leave_pressure(self.net_ns_id);
            return true;
        }
        if allocated > proto.limit(1) {
            proto.enter_pressure(self.net_ns_id);
        }
        if allocated > proto.limit(2) {
            return false;
        }
        let (queued, least) = match want {
            Want::Receive { queued } => (*queued, proto.rmem_min),
            Want::Send { queued, .. } => (*queued, proto.wmem_min),
        };
        if queued < least(self.net_ns_id) as usize {
            return true;
        }
        if proto.pressure.is_none() {
            return false;
        }
        if !proto.under_pressure() {
            return true;
        }
        // Those that hold less than the average may go on.
        let mine = i64::from(self.pages) + i64::from(pages);
        let all = (proto.sockets() as i64).saturating_mul(mine);
        proto.limit(2) > all
    }

    /// `suppress_allocation`.
    #[cold]
    fn suppress(&mut self, pages: u32, want: Want<'_>, charged: bool) -> bool {
        if let Want::Send {
            queued,
            size,
            sndbuf,
            locked,
        } = want
        {
            // `sk_stream_moderate_sndbuf`.
            if !locked {
                *sndbuf = (*sndbuf).min(queued / 2).max(SOCK_MIN_SNDBUF);
            }
            if size <= SEND_CHUNK && queued.saturating_add(size) >= *sndbuf {
                if !charged {
                    let _ = self.memcg.charge(pages, true);
                }
                self.pages += pages;
                return true;
            }
        }
        if !self.bypass {
            self.proto.add(-i64::from(pages));
        }
        if charged {
            self.memcg.uncharge(pages);
        }
        false
    }
}

impl Drop for SkMem {
    fn drop(&mut self) {
        if self.pages != 0 {
            self.reduce(self.pages);
        }
        self.uncount();
    }
}

/// The receive queue of a UDP socket: what waits in it, and the pages held for
/// that. Not for a queue that no lock protects.
#[derive(Debug)]
pub struct UdpRmem {
    /// `sk_rmem_alloc`.
    alloc: usize,
    mem: SkMem,
}

impl UdpRmem {
    pub fn new(net_ns_id: u64, memcg: SockMemcg) -> Self {
        Self {
            alloc: 0,
            mem: SkMem::new(&UDP_MEM, net_ns_id, memcg),
        }
    }

    /// `sk_rmem_alloc_get`.
    pub fn bytes(&self) -> usize {
        self.alloc
    }

    /// `__udp_enqueue_schedule_skb`: charge a datagram of `size` bytes that is
    /// about to be queued. `false`, and counted (`UDP_MIB_RCVBUFERRORS` or
    /// `UDP_MIB_MEMERRORS`), when it has to be dropped: more than `rcvbuf` waits
    /// already, or there is no memory. `ipv6` says which counters, those of IPv6
    /// being for what came over it, whatever family the socket has.
    #[must_use]
    pub fn queue(&mut self, size: usize, rcvbuf: usize, ipv6: bool) -> bool {
        // "Always allow at least one packet for small buffer."
        if self.alloc > rcvbuf {
            count(self.mem.net_ns_id, |c| c.udp(ipv6).rcvbuf += 1);
            return false;
        }
        let queued = self.alloc.saturating_add(size);
        if !self.mem.hold(queued, Want::Receive { queued }) {
            count(self.mem.net_ns_id, |c| c.udp(ipv6).mem += 1);
            return false;
        }
        self.alloc = queued;
        true
    }

    /// `udp_skb_destructor`: a datagram of `size` bytes left the queue. A page
    /// stays for the next.
    pub fn release(&mut self, size: usize) {
        self.alloc = self.alloc.saturating_sub(size);
        self.mem.release_to(self.alloc, 1);
    }
}

/// Datagrams dropped at the receive queues of a namespace's UDP sockets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpDrops {
    /// `UDP_MIB_RCVBUFERRORS`.
    pub rcvbuf: u64,
    /// `UDP_MIB_MEMERRORS`.
    pub mem: u64,
}

/// What a namespace counts of the above, for `/proc/net/{snmp,snmp6,netstat}`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemMib {
    pub udp4: UdpDrops,
    pub udp6: UdpDrops,
    /// `LINUX_MIB_TCPMEMORYPRESSURES` and `..._CHRONO`.
    pub tcp_memory_pressures: u64,
    pub tcp_memory_pressures_chrono: u64,
    /// `LINUX_MIB_PRUNECALLED`, `..._RCVPRUNED` and `..._OFOPRUNED`.
    pub tcp_prune_called: u64,
    pub tcp_rcv_pruned: u64,
    pub tcp_ofo_pruned: u64,
    /// `LINUX_MIB_TCPRCVQDROP` and `LINUX_MIB_TCPOFODROP`.
    pub tcp_rcvq_drop: u64,
    pub tcp_ofo_drop: u64,
    /// `LINUX_MIB_TCPABORTONMEMORY`.
    pub tcp_abort_on_memory: u64,
}

impl MemMib {
    /// What of it is in `TcpExt`, by the names of `snmp4_net_list`
    /// (`net/ipv4/proc.c`).
    pub fn tcp_ext(&self) -> [(&'static str, u64); 8] {
        [
            ("PruneCalled", self.tcp_prune_called),
            ("RcvPruned", self.tcp_rcv_pruned),
            ("OfoPruned", self.tcp_ofo_pruned),
            ("TCPMemoryPressures", self.tcp_memory_pressures),
            ("TCPMemoryPressuresChrono", self.tcp_memory_pressures_chrono),
            ("TCPAbortOnMemory", self.tcp_abort_on_memory),
            ("TCPRcvQDrop", self.tcp_rcvq_drop),
            ("TCPOFODrop", self.tcp_ofo_drop),
        ]
    }

    fn udp(&mut self, ipv6: bool) -> &mut UdpDrops {
        if ipv6 {
            &mut self.udp6
        } else {
            &mut self.udp4
        }
    }
}

static MIB: PerNet<MemMib> = PerNet::new(MemMib {
    udp4: UdpDrops { rcvbuf: 0, mem: 0 },
    udp6: UdpDrops { rcvbuf: 0, mem: 0 },
    tcp_memory_pressures: 0,
    tcp_memory_pressures_chrono: 0,
    tcp_prune_called: 0,
    tcp_rcv_pruned: 0,
    tcp_ofo_pruned: 0,
    tcp_rcvq_drop: 0,
    tcp_ofo_drop: 0,
    tcp_abort_on_memory: 0,
});

/// Nothing counts for each packet that is delivered.
#[cold]
pub(crate) fn count(net_ns_id: u64, f: impl FnOnce(&mut MemMib)) {
    f(&mut MIB.of_mut(net_ns_id).lock());
}

/// The counters of namespace `net_ns_id`.
pub fn mib_in(net_ns_id: u64) -> MemMib {
    *MIB.of(net_ns_id).lock()
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    MIB.remove(net_ns_id);
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    static LIMITS: [AtomicU64; 3] = [
        AtomicU64::new(1000),
        AtomicU64::new(2000),
        AtomicU64::new(3000),
    ];
    static PROTO: ProtoMem = ProtoMem {
        index: TEST,
        allocated: AtomicI64::new(0),
        limits: &LIMITS,
        rmem_min: |_| 4096,
        wmem_min: |_| 4096,
        pressure: Some(Pressure {
            since: AtomicU64::new(0),
            sockets: Apart(AtomicI64::new(0)),
        }),
    };

    fn receive(mem: &mut SkMem, pages: usize, queued: usize) -> bool {
        mem.hold(pages * PAGE_SIZE as usize, Want::Receive { queued })
    }

    /// `__sk_mem_raise_allocated` at each of the three limits. Every step is of
    /// more pages than a CPU gathers, so the count is exact.
    fn limits() -> Result<(), &'static str> {
        const FULL: usize = 1 << 20;
        let check = |ok: bool, why| if ok { Ok(()) } else { Err(why) };
        let before = mib_in(0);
        let mut big = SkMem::new(&PROTO, 0, SockMemcg::default());
        let mut small = SkMem::new(&PROTO, 0, SockMemcg::default());
        check(
            receive(&mut big, 900, FULL) && receive(&mut big, 1300, FULL),
            "a socket did not get memory below the pressure mark",
        )?;
        check(!PROTO.under_pressure(), "pressure below its mark")?;
        check(
            receive(&mut big, 2300, FULL) || receive(&mut big, 2300, 0),
            "a socket below its minimum got nothing below the hard limit",
        )?;
        check(PROTO.under_pressure(), "no pressure past its mark")?;
        check(
            receive(&mut small, 300, FULL),
            "a socket that holds less than its share got nothing",
        )?;
        check(
            !receive(&mut big, 2650, FULL) && big.pages() == 2300,
            "a socket that holds more than its share got more under pressure",
        )?;
        check(
            receive(&mut big, 2650, 0),
            "a socket with an empty queue got nothing below the hard limit",
        )?;
        check(
            !receive(&mut small, 700, 0) && PROTO.__settle_for_test() == 2950,
            "memory past the hard limit was given out, or a refusal kept some",
        )?;
        let mut sndbuf = FULL;
        let send = |mem: &mut SkMem, size, sndbuf: &mut usize, locked| {
            mem.hold(
                700 * PAGE_SIZE as usize,
                Want::Send {
                    queued: 8192,
                    size,
                    sndbuf,
                    locked,
                },
            )
        };
        check(
            !send(&mut small, 4096, &mut sndbuf, true) && sndbuf == FULL,
            "a send got memory past the hard limit, or changed SO_SNDBUF",
        )?;
        check(
            !send(&mut small, 2 * SEND_CHUNK, &mut sndbuf, false) && sndbuf == SOCK_MIN_SNDBUF,
            "a send buffer did not shrink, or a large send got all that it asked for",
        )?;
        check(
            send(&mut small, 4096, &mut sndbuf, false),
            "a send that fills its buffer got nothing",
        )?;
        drop(big);
        check(
            !PROTO.under_pressure() && PROTO.__settle_for_test() == 700,
            "the pressure or the count outlived the socket",
        )?;
        small.release_to(0, 0);
        drop(small);
        check(
            PROTO.__settle_for_test() == 0 && PROTO.sockets() == 0,
            "closed sockets still hold memory",
        )?;
        check(
            mib_in(0).tcp_memory_pressures == before.tcp_memory_pressures + 1,
            "TCPMemoryPressures did not count the pressure",
        )
    }

    fn smoke_socket_memory_ends_at_the_protocols_limits() -> TestResult {
        match limits() {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    }
    kernel_test_in!(
        "net/sk_mem",
        smoke_socket_memory_ends_at_the_protocols_limits
    );

    /// `sk_alloc` with `net.core.bypass_prot_mem`: the socket gets more than the protocol
    /// may have, and the protocol does not count it, now or when it goes.
    fn smoke_socket_memory_bypasses_the_protocol() -> TestResult {
        let bypass_prot_mem = &tcp::INITIAL.bypass_prot_mem;
        let before = PROTO.__settle_for_test();
        bypass_prot_mem.set(1);
        let mut mem = SkMem::new(&PROTO, 0, SockMemcg::default());
        bypass_prot_mem.set(0);
        let got = receive(&mut mem, 5000, 1 << 20) && mem.pages() == 5000;
        mem.hold_anyway(6000 * PAGE_SIZE as usize);
        let held = (mem.pages(), PROTO.__settle_for_test());
        drop(mem);
        if !got || held != (6000, before) || PROTO.__settle_for_test() != before {
            return TestResult::Fail("a socket that bypasses the protocol is counted there");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/sk_mem", smoke_socket_memory_bypasses_the_protocol);
}
