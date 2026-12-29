// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: include/net/netns/ipv4.h, net/ipv4/tcp_ipv4.c
// (tcp_sk_init, tcp_set_hashinfo), net/ipv4/tcp.c (tcp_init),
// net/core/net_namespace.c (preinit_net_sysctl) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! `net.ipv4.tcp_*` and those keys of `net.core` that sockets go by, of which each
//! network namespace has its own values (`struct netns_ipv4`, `struct netns_core`).
//!
//! The values live here because the TCP stack in `narf-net` reads them and
//! `narf-userspace` publishes them under `/proc/sys`. A connection keeps the
//! [`Namespace`] it is in, so that a segment takes no lock to read one. What the
//! machine has once (`tcp_mem`, `tcp_max_orphans`) is in [`super::ipv4`].

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::ops::Deref;
use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};

use super::tcp_mib::TcpCounters;
use crate::sync::SharedRegistryLock;
use crate::tcb_arena::TcbArc;

/// One number. It is kept as wide as any of them is in Linux; [`Self::int`] and
/// [`Self::unsigned`] are the C types.
#[derive(Debug)]
pub struct Value(AtomicI64);

impl Value {
    const fn new(value: i64) -> Self {
        Self(AtomicI64::new(value))
    }

    #[inline]
    pub fn get(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }

    /// As an `int`.
    #[inline]
    pub fn int(&self) -> i32 {
        self.get() as i32
    }

    /// As the `u32` that an `int` becomes where Linux compares it with one: a
    /// negative number is a large one.
    #[inline]
    pub fn unsigned(&self) -> u32 {
        self.get() as u32
    }

    /// As an `unsigned long`.
    #[inline]
    pub fn unsigned_long(&self) -> u64 {
        self.get() as u64
    }

    #[inline]
    pub fn is_on(&self) -> bool {
        self.get() != 0
    }

    pub fn set(&self, value: i64) {
        self.0.store(value, Ordering::Relaxed);
    }
}

/// The congestion control algorithms (`tcp_cong_list`), in the order in which Linux
/// registers them.
pub const CONGESTION_CONTROLS: [&str; 3] = ["reno", "cubic", "bbr"];

const CUBIC: usize = 1;

/// `TCP_CONG_NON_RESTRICTED`: a bit for each of [`CONGESTION_CONTROLS`] that anyone may
/// choose. The others take CAP_NET_ADMIN. The machine has it once.
static UNRESTRICTED: AtomicU32 = AtomicU32::new((1 << CONGESTION_CONTROLS.len()) - 1);

/// `tcp_ca_find`: the place in [`CONGESTION_CONTROLS`] of `name`.
pub fn congestion_control_by_name(name: &str) -> Option<usize> {
    CONGESTION_CONTROLS.iter().position(|own| *own == name)
}

/// Whether anyone may choose `algorithm`.
pub fn is_unrestricted(algorithm: usize) -> bool {
    UNRESTRICTED.load(Ordering::Relaxed) & (1 << algorithm) != 0
}

/// The names of the algorithms that anyone may choose
/// (`tcp_get_allowed_congestion_control`).
pub fn unrestricted_names() -> String {
    let mut names = String::new();
    for (algorithm, name) in CONGESTION_CONTROLS.iter().enumerate() {
        if is_unrestricted(algorithm) {
            if !names.is_empty() {
                names.push(' ');
            }
            names.push_str(name);
        }
    }
    names
}

/// `tcp_set_allowed_congestion_control`: anyone may choose the algorithms in `names`,
/// and those alone. `false`, and no change, if one of them is not there.
pub fn set_unrestricted(names: &str) -> bool {
    let mut algorithms = 0;
    for name in names.split(' ').take_while(|name| !name.is_empty()) {
        let Some(algorithm) = congestion_control_by_name(name) else {
            return false;
        };
        algorithms |= 1 << algorithm;
    }
    UNRESTRICTED.store(algorithms, Ordering::Relaxed);
    true
}

/// Why a namespace does not get a [`Tunables::congestion_control`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CongestionControlError {
    /// There is no such algorithm.
    Unknown,
    /// The initial namespace alone may choose a restricted one.
    Restricted,
}

macro_rules! tunables {
    ($($(#[$doc:meta])* $field:ident = $default:expr;)*) => {
        /// What one network namespace has. The names are those of the files, without
        /// `tcp_`.
        #[derive(Debug)]
        pub struct Tunables {
            $($(#[$doc])* pub $field: Value,)*
            /// `tcp_rmem` and `tcp_wmem`: what a socket has for received and for
            /// sent data at least, at first, and at most, in bytes.
            pub rmem: [Value; 3],
            pub wmem: [Value; 3],
            /// `tcp_challenge_timestamp` and `tcp_challenge_count`: the second in
            /// which the last challenge ACK was asked for, and how many more may be
            /// sent in it.
            pub challenge_second: AtomicU64,
            pub challenge_count: AtomicU32,
            /// What `/proc/net/snmp` says of TCP.
            pub mib: TcpCounters,
        }

        impl Tunables {
            /// `tcp_sk_init`, without what depends on the memory of the machine.
            const fn defaults() -> Self {
                Self {
                    $($field: Value::new($default),)*
                    rmem: [Value::new(4096), Value::new(131_072), Value::new(32 << 20)],
                    wmem: [Value::new(4096), Value::new(16_384), Value::new(4 << 20)],
                    challenge_second: AtomicU64::new(u64::MAX),
                    challenge_count: AtomicU32::new(0),
                    mib: TcpCounters::new(),
                }
            }

            /// Every value back where a new namespace has it.
            fn reset(&self) {
                $(self.$field.set($default);)*
            }
        }
    };
}

tunables! {
    /// `net.core.somaxconn`: the most that listen(2) takes for its backlog.
    somaxconn = 4096;
    /// `net.core.txrehash`: what `SO_TXREHASH` is for a new socket.
    txrehash = 1;
    /// `net.core.txq_reselection_ms`: the milliseconds after which a connection chooses
    /// the transmit queue of its device again. 0 has it keep the one it chose.
    txq_reselection_ms = 1000;
    /// `net.core.tstamp_allow_data`: not 0, a socket whose maker had no CAP_NET_RAW
    /// gets the packet back with its transmit timestamp.
    tstamp_allow_data = 1;
    /// `net.core.bypass_prot_mem`: not 0, what a new socket holds is its memory
    /// cgroup's alone and does not count against `tcp_mem` and `udp_mem`.
    bypass_prot_mem = 0;
    /// `tcp_max_syn_backlog`: with [`syncookies`](Self::syncookies) 0, a listener
    /// keeps the last quarter of this many half-open connections for peers that it
    /// knows (`tcp_conn_request`). Set by [`Tunables::size_by`].
    max_syn_backlog = 128;
    /// `tcp_max_tw_buckets`: how many connections a namespace keeps after their end, in
    /// TIME-WAIT or without a socket in FIN-WAIT-2. Set by [`Tunables::size_by`].
    max_tw_buckets = EHASH_MIN as i64 / 2;
    /// `tcp_syncookies`: 0 drops a SYN that finds the SYN queue full, 1 answers it
    /// with a cookie, 2 answers every SYN with one.
    syncookies = 1;
    /// `tcp_abort_on_overflow`: not 0, a handshake that completes while the accept
    /// queue is full is reset, instead of staying half-open to be tried again.
    abort_on_overflow = 0;
    /// `tcp_invalid_ratelimit`: the milliseconds between two answers of one
    /// connection to segments that might be part of an ACK loop. 0 answers each.
    invalid_ratelimit = 500;
    /// `tcp_challenge_ack_limit`: how many challenge ACKs (RFC 5961 §7) go out in a
    /// second, `INT_MAX` for no limit.
    challenge_ack_limit = i32::MAX as i64;
    /// `tcp_window_scaling`, `tcp_timestamps` and `tcp_sack`: whether the option is
    /// offered in a SYN, and taken from one. With 1 for the timestamps, those of each
    /// connection are ahead of the clock by an offset of its own; 2 leaves it out.
    window_scaling = 1;
    timestamps = 1;
    sack = 1;
    /// `tcp_keepalive_time`: the seconds without data after which a connection with
    /// `SO_KEEPALIVE` asks its peer, unless `TCP_KEEPIDLE` says another number.
    keepalive_time = 7200;
    /// `tcp_keepalive_probes`: how often it asks (`TCP_KEEPCNT`).
    keepalive_probes = 9;
    /// `tcp_keepalive_intvl`: the seconds between two times (`TCP_KEEPINTVL`).
    keepalive_intvl = 75;
    /// `tcp_fin_timeout`: the seconds that a connection no process has any more
    /// waits for the peer's FIN (`TCP_LINGER2`).
    fin_timeout = 60;
    /// `tcp_congestion_control`: that of a new socket, by its place in
    /// [`CONGESTION_CONTROLS`]. A new namespace has that of the initial one.
    congestion_control = CUBIC as i64;
    /// `tcp_limit_output_bytes`: the most that one connection may have in a device
    /// queue (TCP Small Queues).
    limit_output_bytes = 4 << 20;
    /// `tcp_retries1`: unanswered retransmissions after which the route is looked up
    /// again and smaller segments are tried.
    retries1 = 3;
    /// `tcp_retries2`: unanswered retransmissions that an established connection
    /// gets, taken as the time they need when the timeout starts at 200 ms and
    /// doubles: 924.6 s for 15.
    retries2 = 15;
    /// `tcp_orphan_retries`: the same for a connection that its application closed;
    /// 0 stands for 8.
    orphan_retries = 0;
    /// `tcp_syn_retries`: how often the SYN of an active open is sent again, unless
    /// `TCP_SYNCNT` says it.
    syn_retries = 6;
    /// `tcp_synack_retries`: how often the SYN-ACK of a passive open is, unless
    /// `TCP_SYNCNT` of the listener says it.
    synack_retries = 5;
    /// `tcp_syn_linear_timeouts`: timeouts of a SYN before the back-off starts.
    syn_linear_timeouts = 4;
    /// `tcp_early_retrans`: 3 and 4 send tail loss probes.
    early_retrans = 3;
    /// `tcp_recovery`: bits of RACK loss detection. 2 keeps its reordering window at
    /// a quarter of the round trip, 4 leaves the count of SACKed segments out of it.
    recovery = 1;
    /// `tcp_ecn`: 1 asks for ECN (RFC 3168), 2 takes it from a peer that asks.
    /// Connections do without it.
    ecn = 2;
    /// `tcp_dsack`: not 0, data that arrived twice is reported to the sender (RFC
    /// 2883).
    dsack = 1;
    /// `tcp_reordering`: how many segments may overtake one before it counts as lost,
    /// until a connection finds more.
    reordering = 3;
    /// `tcp_max_reordering`: the most that a connection may find.
    max_reordering = 300;
    /// `tcp_frto`: not 0, a timeout is tested for having been spurious (RFC 5682).
    frto = 2;
    /// `tcp_thin_linear_timeouts`: no back-off for thin streams, as the socket option
    /// of that name asks for one connection.
    thin_linear_timeouts = 0;
    /// `tcp_rto_min_us` and `tcp_rto_max_ms`: the bounds of the retransmission
    /// timeout of a new connection.
    rto_min_us = 200_000;
    rto_max_ms = 120_000;
    /// `tcp_mtu_probing`: not 0, a connection whose segments never get through tries
    /// smaller ones.
    mtu_probing = 0;
    /// `tcp_base_mss`: the size of those. `tcp_mtu_probe_floor` and `tcp_min_snd_mss` are
    /// the least that it may become, and the second one is the least of all segments.
    base_mss = 1024;
    mtu_probe_floor = 48;
    min_snd_mss = 48;
    /// `tcp_probe_threshold` and `tcp_probe_interval`: how well the largest size that gets
    /// through is to be known, and after how many seconds it is looked for again.
    probe_threshold = 8;
    probe_interval = 600;
    /// `tcp_slow_start_after_idle`: not 0, the congestion window of a connection that
    /// did not send for a while, or does not fill it, gets smaller (RFC 2861).
    slow_start_after_idle = 1;
    /// `tcp_pacing_ss_ratio` and `tcp_pacing_ca_ratio`: how fast a connection sends in
    /// slow start and after it, in percent of a window for each round trip.
    pacing_ss_ratio = 200;
    pacing_ca_ratio = 120;
    /// `tcp_min_rtt_wlen`: for how many seconds the shortest round trip counts.
    min_rtt_wlen = 300;
    /// `tcp_min_tso_segs`, `tcp_tso_rtt_log`: the fewest segments that a device cuts out
    /// of one piece, and the round trip, as a power of two in microseconds, for which
    /// that is as large as the device takes.
    min_tso_segs = 2;
    tso_rtt_log = 9;
    /// `tcp_tso_win_divisor`: which part of the window makes a piece that does not wait
    /// for more room.
    tso_win_divisor = 3;
    /// `tcp_autocorking`: not 0, short writes go together while earlier segments wait in
    /// the device.
    autocorking = 1;
    /// `tcp_retrans_collapse`: not 0, a segment that is sent again takes the small ones
    /// after it along.
    retrans_collapse = 1;
    /// `tcp_stdurg`: not 0, the urgent pointer names the last urgent byte (RFC 1122) and
    /// not the one after it.
    stdurg = 0;
    /// `tcp_migrate_req`: not 0, another listener of a `SO_REUSEPORT` group takes over the
    /// connections of one that stops.
    migrate_req = 0;
    /// `tcp_shrink_window`: not 0, a window with a scale may become smaller than what was
    /// offered before, down to the memory that is there.
    shrink_window = 0;
    /// `tcp_workaround_signed_windows`: not 0, a peer that offers no window scale is
    /// offered 32767 bytes at most: it may take the field for a signed number.
    workaround_signed_windows = 0;
    /// `tcp_app_win`: a connection starts with a window that leaves `1 / 2^app_win` of the
    /// buffer to what waits for the application, and a segment at least; 0 has it be the
    /// whole buffer.
    app_win = 31;
    /// `tcp_rfc1337`: not 0, a reset does not end TIME-WAIT (RFC 1337).
    rfc1337 = 0;
    /// `tcp_tw_reuse`: whether a new connection from here may take over the ends of one in
    /// TIME-WAIT: 0 not, 1 it may, 2 on the loopback device alone. `tcp_tw_reuse_delay`:
    /// how long that one has waited then, in milliseconds.
    tw_reuse = 2;
    tw_reuse_delay = 1000;
    /// `tcp_pingpong_thresh`: how often in a row data of ours follows the peer's at once
    /// until a connection is taken for an interactive one, whose ACKs wait for the next
    /// answer.
    pingpong_thresh = 1;
    /// `tcp_comp_sack_delay_ns`: the longest that an ACK for data past a gap waits for more
    /// of it, in nanoseconds. `tcp_comp_sack_slack_ns`: how much later its timer may fire,
    /// to go with another. Each is an `unsigned long`, kept as its bits
    /// ([`Value::unsigned_long`]).
    comp_sack_delay_ns = 1_000_000;
    comp_sack_slack_ns = 10_000;
    /// `tcp_comp_sack_nr`: how many segments past a gap one ACK stands for at most; 0 has
    /// each acknowledged.
    comp_sack_nr = 44;
    /// `tcp_comp_sack_rtt_percent`: for what part of the round trip such an ACK waits.
    comp_sack_rtt_percent = 33;
    /// `tcp_fwmark_accept`: not 0, a connection to a listener without a mark has that of
    /// its SYN.
    fwmark_accept = 0;
    /// `tcp_early_demux`: not 0, the connection of a segment is looked up before its
    /// route. It is looked up once here, and the outcome is the same.
    early_demux = 1;
    /// `tcp_fack`, `tcp_adv_win_scale` and `tcp_low_latency`: nothing goes by them any
    /// more. The last one is that of the initial namespace everywhere.
    fack = 0;
    adv_win_scale = 1;
    low_latency = 0;
    /// `tcp_moderate_rcvbuf`: not 0, the receive buffer grows with what the
    /// application reads in a round trip.
    moderate_rcvbuf = 1;
    /// `tcp_rcvbuf_low_rtt`: it grows more slowly where the round trip is shorter than so
    /// many microseconds.
    rcvbuf_low_rtt = 1000;
    /// `tcp_no_metrics_save`: not 0, what a connection found out about the path to its
    /// peer is not kept for the next one.
    no_metrics_save = 0;
    /// `tcp_no_ssthresh_metrics_save`: not 0, that goes for its slow start threshold in
    /// any case.
    no_ssthresh_metrics_save = 1;
    /// `tcp_notsent_lowat`: a socket is writable while less than this is unsent,
    /// unless `TCP_NOTSENT_LOWAT` says another number.
    notsent_lowat = u32::MAX as i64;
    /// `tcp_child_ehash_entries`: the size that the table of connections of a
    /// namespace made from this one counts with; 0 for that of the machine.
    child_ehash_entries = 0;
    /// `tcp_ehash_entries`: the size that this namespace counts with, below 0 for
    /// one that it shares with the machine. Set by [`Tunables::size_by`].
    ehash_entries = EHASH_MIN as i64;
}

/// `PAGE_SIZE / sizeof(struct inet_ehash_bucket)`, the least that
/// `alloc_large_system_hash("TCP established")` gives.
const EHASH_MIN: u32 = 512;

impl Tunables {
    /// `(window_scaling, timestamps, sack)`. They gate both directions: on a SYN that
    /// we send an option is offered only if its value allows (`tcp_syn_options`), and
    /// from one that we receive an option is not taken otherwise
    /// (`tcp_parse_options`), so a peer cannot turn on what this host has switched off.
    pub fn options(&self) -> (bool, bool, bool) {
        (
            self.window_scaling.is_on(),
            self.timestamps.is_on(),
            self.sack.is_on(),
        )
    }

    /// The backlog that listen(2) with `backlog` gives (`__sys_listen_socket`).
    pub fn clamp_backlog(&self, backlog: usize) -> usize {
        backlog.min(self.somaxconn.get().max(0) as usize)
    }

    /// [`invalid_ratelimit`](Self::invalid_ratelimit) in nanoseconds.
    pub fn invalid_ratelimit_ns(&self) -> u64 {
        self.invalid_ratelimit.get().max(0) as u64 * 1_000_000
    }

    /// The name of [`congestion_control`](Self::congestion_control).
    pub fn congestion_control_name(&self) -> &'static str {
        let at = self.congestion_control.get() as usize;
        CONGESTION_CONTROLS[at.min(CONGESTION_CONTROLS.len() - 1)]
    }

    /// `tcp_set_default_congestion_control`. What the initial namespace chooses, anyone
    /// may.
    pub fn set_congestion_control(&self, name: &str) -> Result<(), CongestionControlError> {
        let algorithm = congestion_control_by_name(name).ok_or(CongestionControlError::Unknown)?;
        if !is_unrestricted(algorithm) && !core::ptr::eq(self, &INITIAL) {
            return Err(CongestionControlError::Restricted);
        }
        UNRESTRICTED.fetch_or(1 << algorithm, Ordering::Relaxed);
        self.congestion_control.set(algorithm as i64);
        Ok(())
    }

    /// The shift for the windows of a new connection (`tcp_select_initial_window`):
    /// enough for the largest that its buffer may give.
    pub fn window_scale(&self) -> u8 {
        self.window_scale_within(u32::MAX)
    }

    /// [`Self::window_scale`] of a connection that never offers more than `most` bytes
    /// (`window_clamp`).
    pub fn window_scale_within(&self, most: u32) -> u8 {
        let rmem_max = i64::from(super::core::RMEM_MAX.load(Ordering::Relaxed));
        let first = self.rmem[1].get() / 2;
        let space = first.max(self.rmem[2].get()).max(rmem_max);
        let space = space.min(i64::from(most)).max(1);
        // `TCP_MAX_WSCALE`.
        space.ilog2().saturating_sub(15).min(14) as u8
    }

    /// `tcp_set_hashinfo`: what depends on the size of the table of connections. It
    /// is no hash table here and grows as it needs to; the limits are Linux's.
    fn size_by(&self, entries: u32) {
        self.ehash_entries.set(i64::from(entries));
        self.max_tw_buckets.set(i64::from(entries / 2));
        self.max_syn_backlog
            .set(i64::from((entries / 128).max(128)));
    }

    /// `tcp_init`: the most that a socket of the initial namespace has for its data,
    /// with `free` pages for the kernel to give out.
    fn size_buffers_by(&self, free: u64) {
        // `nr_free_buffer_pages() << (PAGE_SHIFT - 7)`.
        let limit = free.saturating_mul(32).min(32 << 20) as i64;
        self.wmem[2].set(limit.clamp(64 * 1024, 4 << 20));
        self.rmem[2].set(limit.max(131_072));
    }
}

/// The initial namespace's.
pub static INITIAL: Tunables = Tunables::defaults();

/// Those of the other namespaces, by id. Read in every protection domain.
static PRIVATE: SharedRegistryLock<BTreeMap<u64, TcbArc<Tunables>>> =
    SharedRegistryLock::new(BTreeMap::new());

/// The [`Tunables`] of one namespace.
#[derive(Clone, Debug)]
pub enum Namespace {
    Initial,
    Private(TcbArc<Tunables>),
}

impl Deref for Namespace {
    type Target = Tunables;

    #[inline]
    fn deref(&self) -> &Tunables {
        match self {
            Self::Initial => &INITIAL,
            Self::Private(tunables) => tunables,
        }
    }
}

/// What a namespace takes, for its maker to be charged.
pub const NAMESPACE_MEMORY: usize = size_of::<Tunables>();

/// The values of namespace `net_ns_id`; for one that is not there, those that it would
/// begin with.
pub fn of(net_ns_id: u64) -> Namespace {
    if net_ns_id == 0 {
        return Namespace::Initial;
    }
    let found = PRIVATE.lock().get(&net_ns_id).cloned();
    Namespace::Private(found.unwrap_or_else(|| made_from(&INITIAL)))
}

/// `tcp_sk_init` for a namespace that is made from one with `creator`.
fn made_from(creator: &Tunables) -> TcbArc<Tunables> {
    let new = Tunables::defaults();
    let host = EHASH_ENTRIES.load(Ordering::Relaxed);
    match creator.child_ehash_entries.unsigned() {
        0 => {
            new.size_by(host);
            new.ehash_entries.set(-i64::from(host));
        }
        entries => new.size_by(entries.next_power_of_two()),
    }
    for (of_new, of_initial) in [(&new.rmem, &INITIAL.rmem), (&new.wmem, &INITIAL.wmem)] {
        for (value, initial) in of_new.iter().zip(of_initial) {
            value.set(initial.get());
        }
    }
    new.congestion_control.set(INITIAL.congestion_control.get());
    TcbArc::new(new)
}

/// Namespace `net_ns_id` begins, made by a task of namespace `creator`.
pub fn init_namespace(net_ns_id: u64, creator: u64) {
    let new = made_from(&of(creator));
    PRIVATE.lock().insert(net_ns_id, new);
}

/// Namespace `net_ns_id` ended.
pub fn remove_namespace(net_ns_id: u64) {
    let old = PRIVATE.lock().remove(&net_ns_id);
    // Freed without the lock.
    drop(old);
}

/// `tcp_hashinfo.ehash_mask + 1` of a machine with this much memory.
static EHASH_ENTRIES: AtomicU32 = AtomicU32::new(EHASH_MIN);

/// `alloc_large_system_hash("TCP established")` with `pages` in the machine: a bucket
/// for each 128 KiB, the memory rounded up to a MiB and the buckets to a power of two,
/// no less than a page of them and no more than 512 Ki.
fn ehash_entries(pages: u64) -> u32 {
    let buckets = pages.next_multiple_of(256) / 32;
    buckets
        .clamp(u64::from(EHASH_MIN), 512 * 1024)
        .next_power_of_two() as u32
}

/// `tcp_init`: give what depends on the memory of the machine its value, with `free`
/// pages for the kernel to give out and `all` in the machine. Returns the size of the
/// table of connections.
pub(super) fn init_by_memory(free: u64, all: u64) -> u32 {
    let entries = ehash_entries(all);
    EHASH_ENTRIES.store(entries, Ordering::Relaxed);
    INITIAL.size_by(entries);
    INITIAL.size_buffers_by(free);
    entries
}

/// What the kernel's own tests run with: a connection has 256 KiB for each direction
/// from its start, so that a test need not wait for the buffers to grow.
pub fn configure_for_tests() {
    INITIAL.rmem[1].set(512 << 10);
    INITIAL.wmem[1].set(256 << 10);
}

/// The values of the initial namespace back where the tests start. Test-only.
pub fn __reset_for_test() {
    INITIAL.reset();
    INITIAL.size_by(EHASH_ENTRIES.load(Ordering::Relaxed));
    let new = Tunables::defaults();
    for (values, defaults) in [(&INITIAL.rmem, &new.rmem), (&INITIAL.wmem, &new.wmem)] {
        for (value, default) in values.iter().zip(defaults) {
            value.set(default.get());
        }
    }
    configure_for_tests();
}

mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    use super::*;

    /// `tcp_set_hashinfo`: what a namespace starts with goes by the table of
    /// connections that its maker's `tcp_child_ehash_entries` gives it, and its buffers
    /// and its congestion control are those of the initial namespace then.
    fn a_new_namespace_starts_with_its_own_values() -> TestResult {
        const MAKER: u64 = 0x7463_7001;
        const NET: u64 = 0x7463_7002;
        init_namespace(MAKER, 0);
        let maker = of(MAKER);
        let shared = maker.ehash_entries.get();
        maker.child_ehash_entries.set(40_000);
        maker.syncookies.set(2);
        init_namespace(NET, MAKER);
        let net = of(NET);
        let sizes = (
            net.ehash_entries.get(),
            net.max_syn_backlog.get(),
            net.max_tw_buckets.get(),
        );
        let cookies = (net.syncookies.get(), INITIAL.syncookies.get());
        net.syncookies.set(0);
        let again = of(NET).syncookies.get();
        let buffers = net.rmem[1].get() == INITIAL.rmem[1].get();
        remove_namespace(NET);
        remove_namespace(MAKER);
        let gone = of(NET).syncookies.get();
        kt_assert!(
            shared < 0,
            "a namespace that shares the table does not say so"
        );
        kt_assert_eq!(sizes, (65_536, 512, 32_768));
        kt_assert!(
            cookies.0 == 1 && cookies.1 != 2,
            "a value came from the maker"
        );
        kt_assert_eq!(again, 0);
        kt_assert!(
            buffers,
            "the buffers are not those of the initial namespace"
        );
        kt_assert_eq!(gone, 1);
        TestResult::Pass
    }
    kernel_test_in!("lib/sysctl/tcp", a_new_namespace_starts_with_its_own_values);

    /// `alloc_large_system_hash` and `tcp_init`, for machines of 32 MiB to 128 GiB with
    /// pages of 4 KiB.
    fn limits_grow_with_the_memory() -> TestResult {
        const MIB: u64 = 256;
        for (mib, entries, syn_backlog) in [
            (32, 512, 128),
            (100, 1024, 128),
            (2048, 16_384, 128),
            (4096, 32_768, 256),
            (16_384, 131_072, 1024),
            (131_072, 524_288, 4096),
        ] {
            let new = Tunables::defaults();
            let table = ehash_entries(mib * MIB);
            new.size_by(table);
            kt_assert_eq!(table, entries);
            kt_assert_eq!(new.max_syn_backlog.get(), syn_backlog);
            kt_assert_eq!(new.max_tw_buckets.get(), i64::from(entries) / 2);
        }
        let small = Tunables::defaults();
        small.size_buffers_by(32 * MIB);
        kt_assert_eq!(small.rmem[2].get(), 262_144);
        kt_assert_eq!(small.wmem[2].get(), 262_144);
        small.size_buffers_by(MIB);
        kt_assert_eq!(small.rmem[2].get(), 131_072);
        kt_assert_eq!(small.wmem[2].get(), 65_536);
        TestResult::Pass
    }
    kernel_test_in!("lib/sysctl/tcp", limits_grow_with_the_memory);

    /// The shift of a window goes by the largest buffer that the connection may get
    /// (`tcp_select_initial_window`).
    fn the_window_scale_covers_the_largest_buffer() -> TestResult {
        let new = Tunables::defaults();
        kt_assert_eq!(new.window_scale(), 10);
        new.rmem[2].set(6 << 20);
        kt_assert_eq!(new.window_scale(), 7);
        new.rmem[1].set(i64::from(i32::MAX));
        kt_assert_eq!(new.window_scale(), 14);
        kt_assert_eq!(new.window_scale_within(262_144), 3);
        kt_assert_eq!(new.window_scale_within(1), 0);
        TestResult::Pass
    }
    kernel_test_in!("lib/sysctl/tcp", the_window_scale_covers_the_largest_buffer);
}
