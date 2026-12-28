// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Cross-subsystem sysctl tunables.
//!
//! Most `/proc/sys` knobs live next to the subsystem that enforces them.
//! These do not, because the two crates involved cannot see each other:
//! `narf-filesystem` owns the procfs registry that presents the knob, and
//! `narf-net` owns the code that must obey it, and neither depends on the
//! other (`frame/src/cross_crate_init.rs` wires them at boot). The existing
//! bridge in `filesystem/src/procfs/net.rs` is a set of read-only
//! fn-pointer hooks — procfs pulling a snapshot *out* of the net stack.
//! A sysctl runs the other way: procfs writes policy that the net stack
//! reads on the datapath.
//!
//! Rather than grow write hooks, the few knobs with that shape live here,
//! in the crate both sides already depend on. Storing them anywhere else
//! risks the split-brain this module exists to prevent: procfs updating one
//! copy while the datapath reads another, so a write to `/proc/sys` reads
//! back correctly and changes nothing.
//!
//! Add to this module only when a knob genuinely spans that boundary.

pub mod tcp_net;

/// `net.core.*` tunables that span the procfs/datapath boundary.
pub mod core {
    use core::sync::atomic::{AtomicU32, Ordering};

    /// `net.core.mem_pcpu_rsv`: how many pages of socket memory a CPU takes or
    /// gives back before it touches the count that all CPUs share. 1 MiB, and
    /// never less.
    pub static MEM_PCPU_RSV: AtomicU32 = AtomicU32::new(MEM_PCPU_RSV_MIN);

    /// `SK_MEMORY_PCPU_RESERVE`.
    pub const MEM_PCPU_RSV_MIN: u32 = 256;

    /// `net/core/default_qdisc` (`proc_do_default_qdisc`,
    /// `net/core/sysctl_net_core.c`): the qdisc `attach_default_qdiscs`
    /// (`net/sched/sch_generic.c`) grafts on a queue with no `tc`-chosen
    /// qdisc. Stored as a code so procfs (which writes the name) and
    /// `narf-net` (which grafts it) share one value; only qdiscs
    /// `net/src/txq.rs` implements have codes, so an unimplemented name
    /// (`cake`, ...) cannot be stored-and-ignored. The boot value
    /// stays `pfifo_fast`, the qdisc attached before this knob was
    /// honoured; writing `fq_codel` or `fq` (both implemented ethernet
    /// qdiscs) makes newly activated default queues take
    /// it, as Linux's sysctl does for devices activated afterwards.
    pub static DEFAULT_QDISC: AtomicU32 = AtomicU32::new(0);

    /// Codes for [`DEFAULT_QDISC`], matching `QdiscKind` discriminants
    /// for the kinds a default may name.
    pub const DEFAULT_QDISC_PFIFO_FAST: u32 = 0;
    pub const DEFAULT_QDISC_PFIFO: u32 = 1;
    pub const DEFAULT_QDISC_FQ_CODEL: u32 = 4;
    pub const DEFAULT_QDISC_FQ: u32 = 5;
    pub const DEFAULT_QDISC_PFIFO_HEAD_DROP: u32 = 6;
    pub const DEFAULT_QDISC_BFIFO: u32 = 7;

    /// The registered name of the stored default qdisc.
    pub fn default_qdisc_name() -> &'static str {
        match DEFAULT_QDISC.load(Ordering::Relaxed) {
            DEFAULT_QDISC_PFIFO => "pfifo",
            DEFAULT_QDISC_FQ_CODEL => "fq_codel",
            DEFAULT_QDISC_FQ => "fq",
            DEFAULT_QDISC_PFIFO_HEAD_DROP => "pfifo_head_drop",
            DEFAULT_QDISC_BFIFO => "bfifo",
            _ => "pfifo_fast",
        }
    }

    /// Store `name` as the default qdisc iff it names an implemented
    /// qdisc; `false` (EINVAL at the procfs surface, as Linux's
    /// `proc_do_default_qdisc` returns for an unregistered name)
    /// otherwise, leaving the stored value untouched.
    pub fn set_default_qdisc(name: &str) -> bool {
        let code = match name {
            "pfifo_fast" => DEFAULT_QDISC_PFIFO_FAST,
            "pfifo" => DEFAULT_QDISC_PFIFO,
            "fq_codel" => DEFAULT_QDISC_FQ_CODEL,
            "fq" => DEFAULT_QDISC_FQ,
            "pfifo_head_drop" => DEFAULT_QDISC_PFIFO_HEAD_DROP,
            "bfifo" => DEFAULT_QDISC_BFIFO,
            _ => return false,
        };
        DEFAULT_QDISC.store(code, Ordering::Relaxed);
        true
    }
}

/// `net.netfilter.nf_conntrack_*` tunables: connection tracking in `narf-net`
/// obeys them.
pub mod conntrack {
    use alloc::collections::BTreeMap;
    use alloc::sync::Arc;
    use core::ops::Deref;
    use core::sync::atomic::{AtomicU32, Ordering};

    use crate::sync::IrqSafeSpinLock;

    /// `nf_conntrack_max`: the most flows one network namespace tracks,
    /// IPv4 and IPv6 together. The network stack's boot sizes it by RAM
    /// (`nf_conntrack_init_start`); this is the least.
    pub static MAX: AtomicU32 = AtomicU32::new(1024);

    /// `nf_conntrack_buckets`: by default as many as [`MAX`]. Tracking has no
    /// hash table to size by it.
    pub static BUCKETS: AtomicU32 = AtomicU32::new(1024);

    /// What each network namespace has a value of its own for
    /// (`nf_tcp_net`, `nf_udp_net` and so on). A timeout is how many seconds a
    /// flow without packets is remembered.
    #[derive(Debug)]
    pub struct Tunables {
        /// `nf_conntrack_checksum`: whether a received packet with a wrong
        /// transport checksum is invalid.
        pub checksum: AtomicU32,
        /// `nf_conntrack_tcp_loose`: whether a connection may be picked up in
        /// the middle.
        pub tcp_loose: AtomicU32,
        /// `nf_conntrack_tcp_be_liberal`: whether a segment out of the window
        /// is the connection's all the same.
        pub tcp_be_liberal: AtomicU32,
        /// `nf_conntrack_tcp_ignore_invalid_rst`: whether a RST from before
        /// what the peer acknowledged is one all the same.
        pub tcp_ignore_invalid_rst: AtomicU32,
        /// `nf_conntrack_tcp_max_retrans`: how often an ACK may come again
        /// before the connection has only
        /// [`tcp_timeout_max_retrans`](Self::tcp_timeout_max_retrans).
        pub tcp_max_retrans: AtomicU32,
        /// `nf_conntrack_generic_timeout`, and so on for each.
        pub generic: AtomicU32,
        pub icmp: AtomicU32,
        pub icmpv6: AtomicU32,
        pub udp: AtomicU32,
        /// `UDP_CT_REPLIED`: a flow that went on for more than an exchange.
        pub udp_stream: AtomicU32,
        pub tcp_syn_sent: AtomicU32,
        pub tcp_syn_recv: AtomicU32,
        pub tcp_established: AtomicU32,
        pub tcp_fin_wait: AtomicU32,
        pub tcp_close_wait: AtomicU32,
        pub tcp_last_ack: AtomicU32,
        pub tcp_time_wait: AtomicU32,
        pub tcp_close: AtomicU32,
        /// `TCP_CONNTRACK_RETRANS`: at most this long for a connection with
        /// `tcp_max_retrans` retransmissions or a closed window.
        pub tcp_timeout_max_retrans: AtomicU32,
        /// `TCP_CONNTRACK_UNACK`: at most this long for one with data that was
        /// not acknowledged, or picked up in the middle with only one side
        /// seen.
        pub tcp_unacknowledged: AtomicU32,
    }

    impl Tunables {
        /// What a new namespace begins with (`nf_conntrack_init_net`).
        const fn defaults() -> Self {
            Self {
                checksum: AtomicU32::new(1),
                tcp_loose: AtomicU32::new(1),
                tcp_be_liberal: AtomicU32::new(0),
                tcp_ignore_invalid_rst: AtomicU32::new(0),
                tcp_max_retrans: AtomicU32::new(3),
                generic: AtomicU32::new(600),
                icmp: AtomicU32::new(30),
                icmpv6: AtomicU32::new(30),
                udp: AtomicU32::new(30),
                udp_stream: AtomicU32::new(120),
                tcp_syn_sent: AtomicU32::new(120),
                tcp_syn_recv: AtomicU32::new(60),
                tcp_established: AtomicU32::new(5 * 24 * 3600),
                tcp_fin_wait: AtomicU32::new(120),
                tcp_close_wait: AtomicU32::new(60),
                tcp_last_ack: AtomicU32::new(30),
                tcp_time_wait: AtomicU32::new(120),
                tcp_close: AtomicU32::new(10),
                tcp_timeout_max_retrans: AtomicU32::new(300),
                tcp_unacknowledged: AtomicU32::new(300),
            }
        }
    }

    /// The initial namespace's.
    pub static INITIAL: Tunables = Tunables::defaults();

    /// Those of the other namespaces, by id, once something asked for them.
    static PRIVATE: IrqSafeSpinLock<BTreeMap<u64, Arc<Tunables>>> =
        IrqSafeSpinLock::new(BTreeMap::new());

    /// The [`Tunables`] of one namespace. Tracking keeps them, so that a
    /// packet takes no lock to read them.
    #[derive(Clone, Debug)]
    pub enum Namespace {
        Initial,
        Private(Arc<Tunables>),
    }

    impl Deref for Namespace {
        type Target = Tunables;

        fn deref(&self) -> &Tunables {
            match self {
                Self::Initial => &INITIAL,
                Self::Private(tunables) => tunables,
            }
        }
    }

    /// The tunables of network namespace `net_ns_id`.
    pub fn of(net_ns_id: u64) -> Namespace {
        if net_ns_id == 0 {
            return Namespace::Initial;
        }
        let mut namespaces = PRIVATE.lock();
        let tunables = namespaces
            .entry(net_ns_id)
            .or_insert_with(|| Arc::new(Tunables::defaults()));
        Namespace::Private(tunables.clone())
    }

    /// Network namespace `net_ns_id` is gone.
    pub fn remove_namespace(net_ns_id: u64) {
        PRIVATE.lock().remove(&net_ns_id);
    }

    /// One of the timeouts, in nanoseconds.
    pub fn timeout_ns(seconds: &AtomicU32) -> u64 {
        u64::from(seconds.load(Ordering::Relaxed)) * 1_000_000_000
    }
}

/// `net.{ipv4,ipv6}.fib_multipath_*`: which of the next hops of a route a packet
/// takes, `narf-net` decides by them.
pub mod multipath {
    use core::sync::atomic::{AtomicU32, Ordering};

    /// `net.ipv4.fib_multipath_hash_policy`, as [`IPV6_HASH_POLICY`]; IPv4 has no
    /// flow label, and 0 is the addresses alone. Linux default 0.
    pub static IPV4_HASH_POLICY: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.fib_multipath_hash_fields`.
    pub static IPV4_HASH_FIELDS: AtomicU32 = AtomicU32::new(DEFAULT_FIELDS);

    /// `net.ipv4.fib_multipath_use_neigh`: give no flow to a next hop whose
    /// neighbour has not answered. Linux default 0.
    pub static IPV4_USE_NEIGH: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.fib_multipath_hash_seed`, for IPv6 too: what the hashes of flows
    /// start from, so that hosts with one seed hash alike. Linux default 0: a
    /// random number of this boot.
    pub static HASH_SEED: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv6.fib_multipath_hash_policy`: the hash of a flow is that of its
    /// addresses, flow label and protocol (0), of its addresses, protocol and
    /// ports (1), as 0 but of what a tunnel carries (2), or of
    /// [`IPV6_HASH_FIELDS`] (3). Linux default 0.
    pub static IPV6_HASH_POLICY: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv6.fib_multipath_hash_fields`.
    pub static IPV6_HASH_FIELDS: AtomicU32 = AtomicU32::new(DEFAULT_FIELDS);

    /// `FIB_MULTIPATH_HASH_FIELD_DEFAULT_MASK`: the addresses and the protocol.
    const DEFAULT_FIELDS: u32 = 0x7;
    /// `FIB_MULTIPATH_HASH_FIELD_ALL_MASK`.
    pub const ALL_FIELDS: u32 = 0xfff;

    /// `fib_multipath_hash_policy` and `fib_multipath_hash_fields` of an address
    /// family.
    pub fn hash_policy(v6: bool) -> (u32, u32) {
        let (policy, fields) = if v6 {
            (&IPV6_HASH_POLICY, &IPV6_HASH_FIELDS)
        } else {
            (&IPV4_HASH_POLICY, &IPV4_HASH_FIELDS)
        };
        (
            policy.load(Ordering::Relaxed),
            fields.load(Ordering::Relaxed),
        )
    }

    pub fn ipv4_uses_neigh() -> bool {
        IPV4_USE_NEIGH.load(Ordering::Relaxed) != 0
    }
}

/// `net.ipv4.*` tunables.
pub mod ipv4 {
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    use crate::sync::IrqSafeSpinLock;

    /// `net.ipv4.ip_forward`, which Linux aliases to
    /// `net.ipv4.conf.all.forwarding`. Non-zero means: route packets that are
    /// not addressed to this host out toward their destination instead of
    /// dropping them. Linux default 0.
    ///
    /// This value is NOT the one the datapath tests. Forwarding is decided
    /// per ingress interface — see [`device_forwarding`] — and writing this
    /// knob propagates to every interface via [`set_all_forwarding`].
    pub static IP_FORWARD: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.conf.default.forwarding`. The value an interface takes when
    /// it has no setting of its own — including one that appears after the
    /// fact, which is how Linux's `devconf_dflt` behaves at device creation.
    pub static IP_FORWARD_DEFAULT: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.conf.all.send_redirects`. Linux's `IN_DEV_TX_REDIRECTS` is
    /// an OR of this and the per-interface value, and both default to 1 --
    /// a router sends redirects unless told not to.
    pub static SEND_REDIRECTS_ALL: AtomicU32 = AtomicU32::new(1);

    /// `net.ipv4.conf.default.send_redirects`.
    pub static SEND_REDIRECTS_DEFAULT: AtomicU32 = AtomicU32::new(1);

    /// `net.ipv4.conf.all.rp_filter`: reverse-path filtering, 0 off, 1
    /// strict, 2 loose (RFC 3704). The device's mode is the larger of this
    /// and its own value (`IN_DEV_RPFILTER` is `IN_DEV_MAXCONF`). Linux
    /// default 0; systemd's `50-default.conf` writes 2.
    pub static RP_FILTER_ALL: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.conf.default.rp_filter`, seeding new devices.
    pub static RP_FILTER_DEFAULT: AtomicU32 = AtomicU32::new(0);

    /// Devices whose own `rp_filter` is not 0, kept under `DEV_CONF`'s lock
    /// so the receive path skips the per-device lookup while every value is
    /// 0 (the Linux default).
    static RP_FILTER_DEVICES: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.conf.all.accept_local`: take packets that have one of this
    /// host's own addresses as their source from a device. On for a device
    /// when this or its own value is (`IN_DEV_ORCONF`). Linux default 0.
    pub static ACCEPT_LOCAL_ALL: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.conf.default.accept_local`, seeding new devices.
    pub static ACCEPT_LOCAL_DEFAULT: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.conf.all.src_valid_mark`: the way back that `rp_filter` asks
    /// for is looked up with the packet's mark. On for a device when this or its
    /// own value is (`IN_DEV_ORCONF`). Linux default 0.
    pub static SRC_VALID_MARK_ALL: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.conf.default.src_valid_mark`, seeding new devices.
    pub static SRC_VALID_MARK_DEFAULT: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.conf.all.route_localnet`: 127.0.0.0/8 is not martian on a
    /// device other than `lo`. On for a device when this or its own value is
    /// (`IN_DEV_ORCONF`). Linux default 0.
    pub static ROUTE_LOCALNET_ALL: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.conf.default.route_localnet`, seeding new devices.
    pub static ROUTE_LOCALNET_DEFAULT: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.conf.all.log_martians`: log packets with impossible
    /// addresses. On for a device when this or its own value is
    /// (`IN_DEV_ORCONF`). Linux default 0.
    pub static LOG_MARTIANS_ALL: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.conf.default.log_martians`, seeding new devices.
    pub static LOG_MARTIANS_DEFAULT: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.conf.all.ignore_routes_with_linkdown`. Kept, and obeyed by
    /// nothing: only the device's own value counts
    /// (`IN_DEV_IGNORE_ROUTES_WITH_LINKDOWN` is `IN_DEV_CONF_GET`).
    pub static IGNORE_LINKDOWN_ALL: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.conf.default.ignore_routes_with_linkdown`, seeding new devices.
    pub static IGNORE_LINKDOWN_DEFAULT: AtomicU32 = AtomicU32::new(0);

    /// Devices whose own `ignore_routes_with_linkdown` is not 0, kept as
    /// [`RP_FILTER_DEVICES`] is.
    static IGNORE_LINKDOWN_DEVICES: AtomicU32 = AtomicU32::new(0);

    /// Count again the devices that have something a packet path asks for.
    fn count_devices(g: &BTreeMap<String, DevConf>) {
        let n = g.values().filter(|d| d.rp_filter != 0).count() as u32;
        RP_FILTER_DEVICES.store(n, Ordering::Release);
        let n = g.values().filter(|d| d.ignore_linkdown != 0).count() as u32;
        IGNORE_LINKDOWN_DEVICES.store(n, Ordering::Release);
    }

    /// Whether a route out of `iface` goes unused while that has no carrier.
    /// Takes no lock while no device is set so (the Linux default).
    pub fn ignores_routes_with_linkdown(iface: &str) -> bool {
        IGNORE_LINKDOWN_DEVICES.load(Ordering::Acquire) != 0
            && device_ignore_linkdown_value(iface) != 0
    }

    /// `IN_DEV_RPFILTER(in_dev)` for `iface`: the larger of `conf.all` and
    /// the device's own `rp_filter` (`IN_DEV_MAXCONF`). 0 means no
    /// reverse-path check.
    pub fn rp_filter_mode(iface: &str) -> u32 {
        let all = RP_FILTER_ALL.load(Ordering::Relaxed);
        if RP_FILTER_DEVICES.load(Ordering::Acquire) == 0
            && RP_FILTER_DEFAULT.load(Ordering::Relaxed) == 0
        {
            return all;
        }
        all.max(device_rp_filter_value(iface))
    }

    /// One interface's `net.ipv4.conf.<dev>.*` values.
    #[derive(Clone, Debug)]
    struct DevConf {
        forwarding: u32,
        send_redirects: u32,
        rp_filter: u32,
        accept_local: u32,
        src_valid_mark: u32,
        route_localnet: u32,
        log_martians: u32,
        ignore_linkdown: u32,
    }

    impl DevConf {
        /// What a new device starts with (`devconf_dflt`).
        fn seeded() -> Self {
            Self {
                forwarding: IP_FORWARD_DEFAULT.load(Ordering::Relaxed),
                send_redirects: SEND_REDIRECTS_DEFAULT.load(Ordering::Relaxed),
                rp_filter: RP_FILTER_DEFAULT.load(Ordering::Relaxed),
                accept_local: ACCEPT_LOCAL_DEFAULT.load(Ordering::Relaxed),
                src_valid_mark: SRC_VALID_MARK_DEFAULT.load(Ordering::Relaxed),
                route_localnet: ROUTE_LOCALNET_DEFAULT.load(Ordering::Relaxed),
                log_martians: LOG_MARTIANS_DEFAULT.load(Ordering::Relaxed),
                ignore_linkdown: IGNORE_LINKDOWN_DEFAULT.load(Ordering::Relaxed),
            }
        }
    }

    /// Per-interface conf, for interfaces that have been seeded. Absent means
    /// "inherit the `conf.default` value".
    static DEV_CONF: IrqSafeSpinLock<BTreeMap<String, DevConf>> =
        IrqSafeSpinLock::new(BTreeMap::new());

    /// `net.ipv4.icmp_echo_ignore_all`. Non-zero means: do not answer ICMP
    /// echo requests at all. Linux default 0 (`icmp_sk_init`,
    /// `net/ipv4/icmp.c`).
    pub static ICMP_ECHO_IGNORE_ALL: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.icmp_echo_ignore_broadcasts`. Non-zero means: do not answer
    /// echo requests addressed to a broadcast or multicast destination.
    /// Linux default 1 — this is the Smurf-amplification guard, so the
    /// secure value is the default and a fresh boot must already enforce it.
    pub static ICMP_ECHO_IGNORE_BROADCASTS: AtomicU32 = AtomicU32::new(1);

    /// `net.ipv4.ip_default_ttl`. The TTL stamped on packets this host
    /// originates. Linux default 64 (`IPDEFTTL`), read through
    /// `ip4_dst_hoplimit()` when the route carries no hoplimit of its own.
    ///
    /// Forwarded packets are unaffected: they keep the sender's TTL, minus
    /// one for this hop.
    pub static IP_DEFAULT_TTL: AtomicU32 = AtomicU32::new(64);

    /// `net.core.somaxconn`. The ceiling `listen(2)` clamps its backlog to.
    /// Linux default 4096 (`SOMAXCONN`).
    pub static SOMAXCONN: AtomicU32 = AtomicU32::new(4096);

    /// The TTL to stamp on a locally-originated packet.
    #[inline]
    pub fn ip_default_ttl() -> u8 {
        // The knob is clamped to 1..=255 on write; saturate defensively so a
        // 0 can never produce a packet that dies on the first hop.
        IP_DEFAULT_TTL.load(Ordering::Relaxed).clamp(1, 255) as u8
    }

    /// Clamp a `listen(2)` backlog to `net.core.somaxconn`, as
    /// `__sys_listen_socket` does before the protocol's own listen runs.
    #[inline]
    pub fn clamp_backlog(backlog: usize) -> usize {
        backlog.min(SOMAXCONN.load(Ordering::Relaxed) as usize)
    }

    /// `net.ipv4.tcp_max_syn_backlog`: with [`TCP_SYNCOOKIES`] 0, a listener
    /// drops further SYNs once its half-open connections leave less than a
    /// quarter of this free (`tcp_conn_request`). With SYN cookies only the
    /// `listen(2)` backlog counts. The procfs default already advertised 256;
    /// that stays the default rather than Linux's memory-derived value.
    pub static TCP_MAX_SYN_BACKLOG: AtomicU32 = AtomicU32::new(256);

    /// `net.ipv4.tcp_abort_on_overflow`. Linux default 0: a handshake that
    /// completes while the accept queue is full stays half-open and is tried
    /// again. Non-zero resets it.
    pub static TCP_ABORT_ON_OVERFLOW: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.tcp_syncookies`. Linux default 1: answer a SYN with a
    /// cookie once a listener's SYN queue is full. 0 drops it, 2 answers
    /// every SYN with a cookie.
    pub static TCP_SYNCOOKIES: AtomicU32 = AtomicU32::new(1);

    /// `net.ipv4.tcp_invalid_ratelimit` in milliseconds. Linux default 500:
    /// the shortest gap between two answers of one connection to segments
    /// that might be part of an ACK loop. 0 answers each.
    pub static TCP_INVALID_RATELIMIT: AtomicU32 = AtomicU32::new(500);

    /// [`TCP_INVALID_RATELIMIT`] in nanoseconds.
    #[inline]
    pub fn tcp_invalid_ratelimit_ns() -> u64 {
        u64::from(TCP_INVALID_RATELIMIT.load(Ordering::Relaxed)) * 1_000_000
    }

    /// `net.ipv4.tcp_challenge_ack_limit`: how many challenge ACKs (RFC 5961
    /// §7) the host sends a second. Linux default `INT_MAX`, no limit.
    pub static TCP_CHALLENGE_ACK_LIMIT: AtomicU32 = AtomicU32::new(i32::MAX as u32);

    /// `net.ipv4.tcp_window_scaling`. Linux default 1.
    pub static TCP_WINDOW_SCALING: AtomicU32 = AtomicU32::new(1);

    /// `net.ipv4.tcp_timestamps`. Linux default 1. Linux also accepts 2,
    /// meaning "on, but without the random per-connection offset"; NARF has
    /// no such offset, so any non-zero value behaves as 1.
    pub static TCP_TIMESTAMPS: AtomicU32 = AtomicU32::new(1);

    /// `net.ipv4.tcp_sack`. Linux default 1.
    pub static TCP_SACK: AtomicU32 = AtomicU32::new(1);

    /// `net.ipv4.tcp_mem` and `net.ipv4.udp_mem`: the pages that all sockets of
    /// the protocol may hold before it is careful, under pressure, and refuses
    /// more. Without a limit until [`init_memory_limits`].
    pub static TCP_MEM: [AtomicU64; 3] = [const { AtomicU64::new(i64::MAX as u64) }; 3];
    pub static UDP_MEM: [AtomicU64; 3] = [const { AtomicU64::new(i64::MAX as u64) }; 3];

    /// `net.ipv4.tcp_rmem[0]` and `tcp_wmem[0]`, `udp_rmem_min` and
    /// `udp_wmem_min`: what a socket may hold when its protocol is past the
    /// first two.
    pub static TCP_RMEM_MIN: AtomicU32 = AtomicU32::new(4096);
    pub static TCP_WMEM_MIN: AtomicU32 = AtomicU32::new(4096);
    pub static UDP_RMEM_MIN: AtomicU32 = AtomicU32::new(4096);
    pub static UDP_WMEM_MIN: AtomicU32 = AtomicU32::new(4096);

    /// `net.ipv4.tcp_max_orphans`: connections that no process has any more and
    /// that still have something to send or to wait for.
    pub static TCP_MAX_ORPHANS: AtomicU32 = AtomicU32::new(4096);

    /// Give the limits that depend on the memory of the machine their defaults
    /// (`tcp_init_mem`, `tcp_init`, `udp_init`), with `free` pages for the
    /// kernel to give out (`nr_free_buffer_pages`) and `all` in the machine.
    pub fn init_memory_limits(free: u64, all: u64) {
        for (limits, share) in [(&TCP_MEM, 16), (&UDP_MEM, 8)] {
            let limit = (free / share).max(128);
            let low = limit / 4 * 3;
            for (value, pages) in limits.iter().zip([low, limit, low * 2]) {
                value.store(pages, Ordering::Relaxed);
            }
        }
        // `alloc_large_system_hash("TCP established")`: a bucket for each
        // 128 KiB, of which there are half as many orphans, and connections in
        // TIME-WAIT.
        let buckets = (all / 32).max(1).next_power_of_two().min(512 * 1024);
        TCP_MAX_ORPHANS.store((buckets / 2) as u32, Ordering::Relaxed);
        super::tcp_net::set_max_tw_buckets((buckets / 2) as u32);
    }

    /// `net.ipv4.tcp_rmem[2]`: the most receive-buffer autotuning may give
    /// one connection (`tcp_rcvbuf_grow`). Linux default 6 MiB.
    pub static TCP_RMEM_MAX: AtomicU32 = AtomicU32::new(6_291_456);

    /// `net.ipv4.tcp_wmem[2]`: the most send-buffer autotuning may give one
    /// connection (`tcp_sndbuf_expand`). Linux default 4 MiB.
    pub static TCP_WMEM_MAX: AtomicU32 = AtomicU32::new(4_194_304);

    /// `net.ipv4.tcp_limit_output_bytes`: the ceiling on what one
    /// connection may leave in a device queue (TCP Small Queues). Linux
    /// default 4 MiB.
    pub static TCP_LIMIT_OUTPUT_BYTES: AtomicU32 = AtomicU32::new(4 << 20);

    /// `net.ipv4.tcp_retries1`: unanswered retransmissions after which the
    /// route is looked up again and the segment size doubted. Default 3.
    pub static TCP_RETRIES1: AtomicU32 = AtomicU32::new(3);

    /// `net.ipv4.tcp_retries2`: unanswered retransmissions an established
    /// connection gets, taken as the time they need when the timeout starts
    /// at 200 ms and doubles. Default 15, which is 924.6 s.
    pub static TCP_RETRIES2: AtomicU32 = AtomicU32::new(15);

    /// `net.ipv4.tcp_orphan_retries`: the same for a connection its
    /// application closed. Default 0, which stands for 8.
    pub static TCP_ORPHAN_RETRIES: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.tcp_syn_retries`: SYN retransmissions of an active open,
    /// unless `TCP_SYNCNT` sets them. Default 6.
    pub static TCP_SYN_RETRIES: AtomicU32 = AtomicU32::new(6);

    /// `net.ipv4.tcp_synack_retries`: SYN-ACK retransmissions of a passive
    /// open, unless the listener's `TCP_SYNCNT` sets them. Default 5.
    pub static TCP_SYNACK_RETRIES: AtomicU32 = AtomicU32::new(5);

    /// `net.ipv4.tcp_syn_linear_timeouts`: SYN timeouts before the back-off
    /// starts, on top of `tcp_syn_retries`. Default 4.
    pub static TCP_SYN_LINEAR_TIMEOUTS: AtomicU32 = AtomicU32::new(4);

    /// `net.ipv4.tcp_early_retrans`: 3 or 4 enables tail loss probes.
    /// Default 3.
    pub static TCP_EARLY_RETRANS: AtomicU32 = AtomicU32::new(3);

    /// `net.ipv4.tcp_recovery`: bits of RACK loss detection. 2 keeps its
    /// reordering window at a quarter of the round trip, 4 leaves the count
    /// of SACKed segments out of it. Default 1.
    pub static TCP_RECOVERY: AtomicU32 = AtomicU32::new(1);

    /// `net.ipv4.tcp_dsack`: non-zero reports data that arrived twice to the
    /// sender (RFC 2883). Default 1.
    pub static TCP_DSACK: AtomicU32 = AtomicU32::new(1);

    /// `net.ipv4.tcp_reordering`: how many segments may overtake one before
    /// it counts as lost, until a connection finds more. Default 3.
    pub static TCP_REORDERING: AtomicU32 = AtomicU32::new(3);

    /// `net.ipv4.tcp_max_reordering`: the most a connection may find.
    /// Default 300.
    pub static TCP_MAX_REORDERING: AtomicU32 = AtomicU32::new(300);

    /// `net.ipv4.tcp_frto`: non-zero tests after a timeout whether it was
    /// spurious (RFC 5682). Default 2.
    pub static TCP_FRTO: AtomicU32 = AtomicU32::new(2);

    /// `net.ipv4.tcp_thin_linear_timeouts`: no back-off for thin streams,
    /// as `TCP_THIN_LINEAR_TIMEOUTS` asks for one connection. Default 0.
    pub static TCP_THIN_LINEAR_TIMEOUTS: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.tcp_rto_min_us`: a new connection's `icsk_rto_min`.
    /// Default 200 ms.
    pub static TCP_RTO_MIN_US: AtomicU32 = AtomicU32::new(200_000);

    /// `net.ipv4.tcp_rto_max_ms`: a new connection's `icsk_rto_max`.
    /// Default 120 s, which is also the most.
    pub static TCP_RTO_MAX_MS: AtomicU32 = AtomicU32::new(120_000);

    /// `net.ipv4.tcp_mtu_probing`: non-zero lets a connection whose
    /// segments never get through try smaller ones. Default 0.
    pub static TCP_MTU_PROBING: AtomicU32 = AtomicU32::new(0);

    /// `net.ipv4.tcp_moderate_rcvbuf`. Linux default 1: grow the receive
    /// buffer to match what the application reads per round trip.
    pub static TCP_MODERATE_RCVBUF: AtomicU32 = AtomicU32::new(1);

    /// The three TCP option knobs, as `(window_scaling, timestamps, sack)`.
    ///
    /// They gate both directions, as in Linux. On a SYN we send, each option
    /// is offered only if its knob allows (`tcp_syn_options`). On a SYN we
    /// receive, an option the knob forbids is ignored rather than negotiated
    /// (`tcp_parse_options` tests them with `!estab`), so a peer cannot turn
    /// on something this host has switched off.
    pub fn tcp_option_defaults() -> (bool, bool, bool) {
        (
            TCP_WINDOW_SCALING.load(Ordering::Relaxed) != 0,
            TCP_TIMESTAMPS.load(Ordering::Relaxed) != 0,
            TCP_SACK.load(Ordering::Relaxed) != 0,
        )
    }

    /// True iff `net.ipv4.ip_forward` (`conf.all.forwarding`) is set.
    ///
    /// Callers deciding whether to forward a packet want
    /// [`device_forwarding`] instead: Linux's `IN_DEV_FORWARD` reads the
    /// ingress device's own value, and `conf.all` reaches the datapath only
    /// by having been propagated into it.
    #[inline]
    pub fn ip_forward() -> bool {
        IP_FORWARD.load(Ordering::Relaxed) != 0
    }

    /// The forwarding setting for `iface`, falling back to
    /// `conf.default.forwarding` when the interface has no value of its own.
    ///
    /// This is the predicate the forwarding path tests. Linux:
    /// `IN_DEV_FORWARD(in_dev)` is `IN_DEV_CONF_GET(in_dev, FORWARDING)` --
    /// the ingress device alone, not ANDed with `conf.all`. `conf.all` is
    /// ANDed in for MC_FORWARDING and BC_FORWARDING, but not for this one.
    pub fn device_forwarding(iface: &str) -> bool {
        device_forwarding_value(iface) != 0
    }

    /// As [`device_forwarding`], but the raw value — what procfs prints.
    pub fn device_forwarding_value(iface: &str) -> u32 {
        let g = DEV_CONF.lock();
        match g.get(iface) {
            Some(d) => d.forwarding,
            None => IP_FORWARD_DEFAULT.load(Ordering::Relaxed),
        }
    }

    /// Set one interface's `conf.<dev>.forwarding`. Affects only that
    /// interface, as writing the per-device key does in Linux.
    pub fn set_device_forwarding(iface: &str, on: bool) {
        let v = u32::from(on);
        let mut g = DEV_CONF.lock();
        match g.get_mut(iface) {
            Some(d) => d.forwarding = v,
            None => {
                let conf = DevConf {
                    forwarding: v,
                    ..DevConf::seeded()
                };
                g.insert(String::from(iface), conf);
            }
        }
    }

    /// True iff this interface may send ICMP Redirects.
    ///
    /// Linux: `IN_DEV_TX_REDIRECTS` is `IN_DEV_ORCONF(SEND_REDIRECTS)` — the
    /// OR of `conf.all` and the interface's own value, unlike forwarding,
    /// which reads the interface alone. So silencing redirects takes clearing
    /// both.
    pub fn device_send_redirects(iface: &str) -> bool {
        if SEND_REDIRECTS_ALL.load(Ordering::Relaxed) != 0 {
            return true;
        }
        device_send_redirects_value(iface) != 0
    }

    /// The raw per-interface `send_redirects` value — what procfs prints.
    pub fn device_send_redirects_value(iface: &str) -> u32 {
        let g = DEV_CONF.lock();
        match g.get(iface) {
            Some(d) => d.send_redirects,
            None => SEND_REDIRECTS_DEFAULT.load(Ordering::Relaxed),
        }
    }

    /// Set one interface's `conf.<dev>.send_redirects`.
    pub fn set_device_send_redirects(iface: &str, on: bool) {
        let v = u32::from(on);
        let mut g = DEV_CONF.lock();
        match g.get_mut(iface) {
            Some(d) => d.send_redirects = v,
            None => {
                let conf = DevConf {
                    send_redirects: v,
                    ..DevConf::seeded()
                };
                g.insert(String::from(iface), conf);
            }
        }
    }

    /// Write `net.ipv4.ip_forward` / `conf.all.forwarding`.
    ///
    /// Linux's `inet_forward_change` (net/ipv4/devinet.c) does not merely
    /// store the value: it stamps `conf.default` and then overwrites EVERY
    /// device's setting. So enabling forwarding globally really does turn it
    /// on everywhere, including on interfaces previously turned off by hand,
    /// and an interface created later inherits it through the default.
    ///
    /// Also as in Linux, the propagation runs only when the value actually
    /// changes — rewriting the current value leaves per-device settings
    /// alone.
    pub fn set_all_forwarding(on: bool) {
        let v = u32::from(on);
        if IP_FORWARD.swap(v, Ordering::Relaxed) == v {
            return;
        }
        IP_FORWARD_DEFAULT.store(v, Ordering::Relaxed);
        let mut g = DEV_CONF.lock();
        for d in g.values_mut() {
            d.forwarding = v;
        }
    }

    /// Give `iface` its starting values, inherited from the `conf.default` keys.
    /// Called when an interface is registered, mirroring Linux seeding a new
    /// `in_device`'s cnf from `devconf_dflt`.
    pub fn init_device_conf(iface: &str) {
        let mut g = DEV_CONF.lock();
        if g.contains_key(iface) {
            return;
        }
        g.insert(String::from(iface), DevConf::seeded());
        count_devices(&g);
    }

    /// The raw per-interface `rp_filter` value — what procfs prints.
    pub fn device_rp_filter_value(iface: &str) -> u32 {
        let g = DEV_CONF.lock();
        match g.get(iface) {
            Some(d) => d.rp_filter,
            None => RP_FILTER_DEFAULT.load(Ordering::Relaxed),
        }
    }

    /// Set one interface's `conf.<dev>.rp_filter`.
    pub fn set_device_rp_filter(iface: &str, v: u32) {
        let mut g = DEV_CONF.lock();
        match g.get_mut(iface) {
            Some(d) => d.rp_filter = v,
            None => {
                let conf = DevConf {
                    rp_filter: v,
                    ..DevConf::seeded()
                };
                g.insert(String::from(iface), conf);
            }
        }
        count_devices(&g);
    }

    /// The raw per-interface `ignore_routes_with_linkdown` value.
    pub fn device_ignore_linkdown_value(iface: &str) -> u32 {
        let g = DEV_CONF.lock();
        match g.get(iface) {
            Some(d) => d.ignore_linkdown,
            None => IGNORE_LINKDOWN_DEFAULT.load(Ordering::Relaxed),
        }
    }

    /// Set one interface's `conf.<dev>.ignore_routes_with_linkdown`.
    pub fn set_device_ignore_linkdown(iface: &str, v: u32) {
        let mut g = DEV_CONF.lock();
        match g.get_mut(iface) {
            Some(d) => d.ignore_linkdown = v,
            None => {
                let conf = DevConf {
                    ignore_linkdown: v,
                    ..DevConf::seeded()
                };
                g.insert(String::from(iface), conf);
            }
        }
        count_devices(&g);
    }

    /// Whether `iface` has settings of its own: from its registration until it
    /// goes.
    pub fn has_device_conf(iface: &str) -> bool {
        DEV_CONF.lock().contains_key(iface)
    }

    /// `IN_DEV_ACCEPT_LOCAL`: `conf.all` or the device's own value.
    pub fn accept_local(iface: &str) -> bool {
        ACCEPT_LOCAL_ALL.load(Ordering::Relaxed) != 0 || device_accept_local_value(iface) != 0
    }

    /// The raw per-interface `accept_local` value, as procfs prints it.
    pub fn device_accept_local_value(iface: &str) -> u32 {
        let g = DEV_CONF.lock();
        match g.get(iface) {
            Some(d) => d.accept_local,
            None => ACCEPT_LOCAL_DEFAULT.load(Ordering::Relaxed),
        }
    }

    /// Set one interface's `conf.<dev>.accept_local`.
    pub fn set_device_accept_local(iface: &str, v: u32) {
        let mut g = DEV_CONF.lock();
        match g.get_mut(iface) {
            Some(d) => d.accept_local = v,
            None => {
                let conf = DevConf {
                    accept_local: v,
                    ..DevConf::seeded()
                };
                g.insert(String::from(iface), conf);
            }
        }
    }

    /// `IN_DEV_SRC_VMARK`: `conf.all` or the device's own value.
    pub fn src_valid_mark(iface: &str) -> bool {
        SRC_VALID_MARK_ALL.load(Ordering::Relaxed) != 0 || device_src_valid_mark_value(iface) != 0
    }

    /// The raw per-interface `src_valid_mark` value, as procfs prints it.
    pub fn device_src_valid_mark_value(iface: &str) -> u32 {
        let g = DEV_CONF.lock();
        match g.get(iface) {
            Some(d) => d.src_valid_mark,
            None => SRC_VALID_MARK_DEFAULT.load(Ordering::Relaxed),
        }
    }

    /// Set one interface's `conf.<dev>.src_valid_mark`.
    pub fn set_device_src_valid_mark(iface: &str, v: u32) {
        let mut g = DEV_CONF.lock();
        match g.get_mut(iface) {
            Some(d) => d.src_valid_mark = v,
            None => {
                let conf = DevConf {
                    src_valid_mark: v,
                    ..DevConf::seeded()
                };
                g.insert(String::from(iface), conf);
            }
        }
    }

    /// `IN_DEV_ROUTE_LOCALNET`: `conf.all` or the device's own value.
    pub fn route_localnet(iface: &str) -> bool {
        ROUTE_LOCALNET_ALL.load(Ordering::Relaxed) != 0 || device_route_localnet_value(iface) != 0
    }

    /// The raw per-interface `route_localnet` value, as procfs prints it.
    pub fn device_route_localnet_value(iface: &str) -> u32 {
        let g = DEV_CONF.lock();
        match g.get(iface) {
            Some(d) => d.route_localnet,
            None => ROUTE_LOCALNET_DEFAULT.load(Ordering::Relaxed),
        }
    }

    /// Set one interface's `conf.<dev>.route_localnet`.
    pub fn set_device_route_localnet(iface: &str, v: u32) {
        let mut g = DEV_CONF.lock();
        match g.get_mut(iface) {
            Some(d) => d.route_localnet = v,
            None => {
                let conf = DevConf {
                    route_localnet: v,
                    ..DevConf::seeded()
                };
                g.insert(String::from(iface), conf);
            }
        }
    }

    /// `IN_DEV_LOG_MARTIANS`: `conf.all` or the device's own value.
    pub fn log_martians(iface: &str) -> bool {
        LOG_MARTIANS_ALL.load(Ordering::Relaxed) != 0 || device_log_martians_value(iface) != 0
    }

    /// The raw per-interface `log_martians` value, as procfs prints it.
    pub fn device_log_martians_value(iface: &str) -> u32 {
        let g = DEV_CONF.lock();
        match g.get(iface) {
            Some(d) => d.log_martians,
            None => LOG_MARTIANS_DEFAULT.load(Ordering::Relaxed),
        }
    }

    /// Set one interface's `conf.<dev>.log_martians`.
    pub fn set_device_log_martians(iface: &str, v: u32) {
        let mut g = DEV_CONF.lock();
        match g.get_mut(iface) {
            Some(d) => d.log_martians = v,
            None => {
                let conf = DevConf {
                    log_martians: v,
                    ..DevConf::seeded()
                };
                g.insert(String::from(iface), conf);
            }
        }
    }

    /// Drop an interface's settings when it goes away.
    pub fn forget_device_conf(iface: &str) {
        let mut g = DEV_CONF.lock();
        g.remove(iface);
        count_devices(&g);
    }

    /// True iff echo requests must be ignored outright.
    #[inline]
    pub fn icmp_echo_ignore_all() -> bool {
        ICMP_ECHO_IGNORE_ALL.load(Ordering::Relaxed) != 0
    }

    /// True iff echo requests to broadcast/multicast must be ignored.
    #[inline]
    pub fn icmp_echo_ignore_broadcasts() -> bool {
        ICMP_ECHO_IGNORE_BROADCASTS.load(Ordering::Relaxed) != 0
    }

    /// Restore both knobs to their Linux defaults. Test-only.
    pub fn __reset_for_test() {
        IP_FORWARD.store(0, Ordering::Relaxed);
        IP_FORWARD_DEFAULT.store(0, Ordering::Relaxed);
        IP_DEFAULT_TTL.store(64, Ordering::Relaxed);
        SOMAXCONN.store(4096, Ordering::Relaxed);
        TCP_MAX_SYN_BACKLOG.store(256, Ordering::Relaxed);
        TCP_SYNCOOKIES.store(1, Ordering::Relaxed);
        TCP_ABORT_ON_OVERFLOW.store(0, Ordering::Relaxed);
        TCP_INVALID_RATELIMIT.store(500, Ordering::Relaxed);
        TCP_CHALLENGE_ACK_LIMIT.store(i32::MAX as u32, Ordering::Relaxed);
        TCP_WINDOW_SCALING.store(1, Ordering::Relaxed);
        TCP_TIMESTAMPS.store(1, Ordering::Relaxed);
        TCP_SACK.store(1, Ordering::Relaxed);
        TCP_RMEM_MAX.store(6_291_456, Ordering::Relaxed);
        TCP_WMEM_MAX.store(4_194_304, Ordering::Relaxed);
        TCP_MODERATE_RCVBUF.store(1, Ordering::Relaxed);
        TCP_LIMIT_OUTPUT_BYTES.store(4 << 20, Ordering::Relaxed);
        TCP_RETRIES1.store(3, Ordering::Relaxed);
        TCP_RETRIES2.store(15, Ordering::Relaxed);
        TCP_ORPHAN_RETRIES.store(0, Ordering::Relaxed);
        TCP_SYN_RETRIES.store(6, Ordering::Relaxed);
        TCP_SYNACK_RETRIES.store(5, Ordering::Relaxed);
        TCP_SYN_LINEAR_TIMEOUTS.store(4, Ordering::Relaxed);
        TCP_EARLY_RETRANS.store(3, Ordering::Relaxed);
        TCP_RECOVERY.store(1, Ordering::Relaxed);
        TCP_DSACK.store(1, Ordering::Relaxed);
        TCP_REORDERING.store(3, Ordering::Relaxed);
        TCP_MAX_REORDERING.store(300, Ordering::Relaxed);
        TCP_FRTO.store(2, Ordering::Relaxed);
        TCP_THIN_LINEAR_TIMEOUTS.store(0, Ordering::Relaxed);
        TCP_RTO_MIN_US.store(200_000, Ordering::Relaxed);
        TCP_RTO_MAX_MS.store(120_000, Ordering::Relaxed);
        TCP_MTU_PROBING.store(0, Ordering::Relaxed);
        SEND_REDIRECTS_ALL.store(1, Ordering::Relaxed);
        SEND_REDIRECTS_DEFAULT.store(1, Ordering::Relaxed);
        RP_FILTER_ALL.store(0, Ordering::Relaxed);
        RP_FILTER_DEFAULT.store(0, Ordering::Relaxed);
        ACCEPT_LOCAL_ALL.store(0, Ordering::Relaxed);
        ACCEPT_LOCAL_DEFAULT.store(0, Ordering::Relaxed);
        SRC_VALID_MARK_ALL.store(0, Ordering::Relaxed);
        SRC_VALID_MARK_DEFAULT.store(0, Ordering::Relaxed);
        ROUTE_LOCALNET_ALL.store(0, Ordering::Relaxed);
        ROUTE_LOCALNET_DEFAULT.store(0, Ordering::Relaxed);
        LOG_MARTIANS_ALL.store(0, Ordering::Relaxed);
        LOG_MARTIANS_DEFAULT.store(0, Ordering::Relaxed);
        DEV_CONF.lock().clear();
        RP_FILTER_DEVICES.store(0, Ordering::Release);
        IGNORE_LINKDOWN_ALL.store(0, Ordering::Relaxed);
        IGNORE_LINKDOWN_DEFAULT.store(0, Ordering::Relaxed);
        IGNORE_LINKDOWN_DEVICES.store(0, Ordering::Release);
        ICMP_ECHO_IGNORE_ALL.store(0, Ordering::Relaxed);
        ICMP_ECHO_IGNORE_BROADCASTS.store(1, Ordering::Relaxed);
    }
}

/// `net.ipv6.conf.{all,default,<dev>}.*` (Linux `ipv6_devconf`): the keys
/// NetworkManager writes for a device it manages. NetworkManager runs its own
/// router discovery and sets the device's `accept_ra` to 0 and
/// `addr_gen_mode` to 1 (none), so the kernel takes no router, route,
/// prefix or address from an RA. The values live here because the IPv6
/// stack in `narf-net` reads them and `narf-filesystem` publishes them.
pub mod ipv6 {
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use core::sync::atomic::{AtomicI32, Ordering};

    use crate::sync::IrqSafeSpinLock;

    /// A per-device IPv6 key.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Key {
        AcceptRa,
        Autoconf,
        UseTempaddr,
        DisableIpv6,
        AddrGenMode,
        HopLimit,
        Mtu,
        Forwarding,
        AcceptRedirects,
        MaxAddresses,
        AcceptDad,
        DadTransmits,
        KeepAddrOnDown,
        IgnoreRoutesWithLinkdown,
    }

    const KEYS: usize = 14;

    impl Key {
        /// Every key, in procfs order.
        pub const ALL: [Key; KEYS] = [
            Key::AcceptRa,
            Key::Autoconf,
            Key::UseTempaddr,
            Key::DisableIpv6,
            Key::AddrGenMode,
            Key::HopLimit,
            Key::Mtu,
            Key::Forwarding,
            Key::AcceptRedirects,
            Key::MaxAddresses,
            Key::AcceptDad,
            Key::DadTransmits,
            Key::KeepAddrOnDown,
            Key::IgnoreRoutesWithLinkdown,
        ];

        /// The file name under `conf/<dev>/`.
        pub fn name(self) -> &'static str {
            match self {
                Key::AcceptRa => "accept_ra",
                Key::Autoconf => "autoconf",
                Key::UseTempaddr => "use_tempaddr",
                Key::DisableIpv6 => "disable_ipv6",
                Key::AddrGenMode => "addr_gen_mode",
                Key::HopLimit => "hop_limit",
                Key::Mtu => "mtu",
                Key::Forwarding => "forwarding",
                Key::AcceptRedirects => "accept_redirects",
                Key::MaxAddresses => "max_addresses",
                Key::AcceptDad => "accept_dad",
                Key::DadTransmits => "dad_transmits",
                Key::KeepAddrOnDown => "keep_addr_on_down",
                Key::IgnoreRoutesWithLinkdown => "ignore_routes_with_linkdown",
            }
        }

        /// The values a write may set (the key's `proc_handler` bounds):
        /// `addrconf_sysctl_addr_gen_mode` takes 0..=3, `hop_limit` is
        /// `proc_dointvec_minmax` 1..=255, `addrconf_sysctl_mtu` starts at
        /// IPV6_MIN_MTU, `addrconf_sysctl_forwarding` is minmax 0..=1,
        /// and the rest are `proc_dointvec`.
        pub fn bounds(self) -> (i32, i32) {
            match self {
                Key::AddrGenMode => (0, 3),
                Key::HopLimit => (1, 255),
                Key::Mtu => (1280, 65535),
                Key::Forwarding => (0, 1),
                _ => (i32::MIN, i32::MAX),
            }
        }

        fn index(self) -> usize {
            self as usize
        }

        /// `ipv6_devconf`'s default, where it is not `ipv6_devconf_dflt`'s.
        const fn linux_default_all(self) -> i32 {
            match self {
                Key::AcceptDad => 0,
                _ => self.linux_default(),
            }
        }

        /// Linux `ipv6_devconf_dflt` defaults.
        const fn linux_default(self) -> i32 {
            match self {
                Key::AcceptRa | Key::Autoconf | Key::AcceptRedirects => 1,
                Key::AcceptDad | Key::DadTransmits => 1,
                Key::UseTempaddr | Key::DisableIpv6 | Key::AddrGenMode | Key::Forwarding => 0,
                Key::KeepAddrOnDown | Key::IgnoreRoutesWithLinkdown => 0,
                Key::HopLimit => 64,
                Key::Mtu => 1280,
                // IPV6_MAX_ADDRESSES.
                Key::MaxAddresses => 16,
            }
        }
    }

    const fn defaults() -> [AtomicI32; KEYS] {
        [
            AtomicI32::new(Key::AcceptRa.linux_default()),
            AtomicI32::new(Key::Autoconf.linux_default()),
            AtomicI32::new(Key::UseTempaddr.linux_default()),
            AtomicI32::new(Key::DisableIpv6.linux_default()),
            AtomicI32::new(Key::AddrGenMode.linux_default()),
            AtomicI32::new(Key::HopLimit.linux_default()),
            AtomicI32::new(Key::Mtu.linux_default()),
            AtomicI32::new(Key::Forwarding.linux_default()),
            AtomicI32::new(Key::AcceptRedirects.linux_default()),
            AtomicI32::new(Key::MaxAddresses.linux_default()),
            AtomicI32::new(Key::AcceptDad.linux_default()),
            AtomicI32::new(Key::DadTransmits.linux_default()),
            AtomicI32::new(Key::KeepAddrOnDown.linux_default()),
            AtomicI32::new(Key::IgnoreRoutesWithLinkdown.linux_default()),
        ]
    }

    static ALL: [AtomicI32; KEYS] = {
        let mut all = defaults();
        all[Key::AcceptDad as usize] = AtomicI32::new(Key::AcceptDad.linux_default_all());
        all
    };
    static DEFAULT: [AtomicI32; KEYS] = defaults();

    /// The values of each interface that has some of its own, by its name.
    static DEV_CONF: IrqSafeSpinLock<BTreeMap<String, [i32; KEYS]>> =
        IrqSafeSpinLock::new(BTreeMap::new());

    /// `conf.all.<key>`.
    pub fn all(key: Key) -> i32 {
        ALL[key.index()].load(Ordering::Relaxed)
    }

    /// Write `conf.all.<key>`. `disable_ipv6` reaches every device, as
    /// `addrconf_disable_ipv6` writes it into each `inet6_dev`;
    /// `forwarding` likewise (`addrconf_sysctl_forwarding` writes
    /// every device's `cnf.forwarding` and the default), and
    /// `ignore_routes_with_linkdown` (`addrconf_fixup_linkdown`).
    pub fn set_all(key: Key, v: i32) {
        ALL[key.index()].store(v, Ordering::Relaxed);
        if matches!(
            key,
            Key::DisableIpv6 | Key::Forwarding | Key::IgnoreRoutesWithLinkdown
        ) {
            DEFAULT[key.index()].store(v, Ordering::Relaxed);
            for values in DEV_CONF.lock().values_mut() {
                values[key.index()] = v;
            }
        }
    }

    /// `conf.default.<key>`, which seeds new devices.
    pub fn default_value(key: Key) -> i32 {
        DEFAULT[key.index()].load(Ordering::Relaxed)
    }

    /// Write `conf.default.<key>`.
    pub fn set_default(key: Key, v: i32) {
        DEFAULT[key.index()].store(v, Ordering::Relaxed);
    }

    fn seeded() -> [i32; KEYS] {
        let mut values = [0; KEYS];
        for key in Key::ALL {
            values[key.index()] = default_value(key);
        }
        values
    }

    /// `<dev>`'s value of `key`, `conf.default`'s for an unseeded device.
    pub fn device(iface: &str, key: Key) -> i32 {
        let g = DEV_CONF.lock();
        match g.get(iface) {
            Some(values) => values[key.index()],
            None => default_value(key),
        }
    }

    /// Write `<dev>`'s `key`.
    pub fn set_device(iface: &str, key: Key, v: i32) {
        let mut g = DEV_CONF.lock();
        match g.get_mut(iface) {
            Some(values) => values[key.index()] = v,
            None => {
                let mut values = seeded();
                values[key.index()] = v;
                g.insert(String::from(iface), values);
            }
        }
    }

    /// Seed `iface` from `conf.default`, its `mtu` from the device's
    /// (`ipv6_add_dev`: `ndev->cnf.mtu6 = dev->mtu`).
    pub fn init_device_conf(iface: &str, mtu: u32) {
        let mut g = DEV_CONF.lock();
        if g.contains_key(iface) {
            return;
        }
        let mut values = seeded();
        values[Key::Mtu.index()] = mtu.min(i32::MAX as u32) as i32;
        g.insert(String::from(iface), values);
    }

    /// Drop `iface`'s values when it goes away.
    pub fn forget_device_conf(iface: &str) {
        DEV_CONF.lock().remove(iface);
    }

    /// `in6_dev->cnf.forwarding`: whether `iface` forwards IPv6
    /// transit packets (#2034). The `ip6_forward` decision reads
    /// this; route lookup + emission are the remaining lane.
    pub fn device_forwarding(iface: &str) -> bool {
        device(iface, Key::Forwarding) != 0
    }

    /// `conf.all.forwarding`: the global forwarding setting.
    pub fn all_forwarding() -> bool {
        all(Key::Forwarding) != 0
    }

    /// `ipv6_accept_ra(idev)`: whether `iface` processes router
    /// advertisements. Forwarding's `accept_ra == 2` hybrid mode
    /// does not arise until the forwarding datapath lands.
    pub fn accept_ra(iface: &str) -> bool {
        device(iface, Key::AcceptRa) != 0
    }

    /// Whether the addresses of `iface` without an end stay when it is set down:
    /// `keep_addr_on_down` for all or, where that is 0, of the device is above 0,
    /// and IPv6 is not disabled for it (`addrconf_ifdown`).
    pub fn keep_addr_on_down(iface: &str) -> bool {
        let keep = match all(Key::KeepAddrOnDown) {
            0 => device(iface, Key::KeepAddrOnDown),
            keep => keep,
        };
        keep > 0 && device(iface, Key::DisableIpv6) == 0
    }

    /// `ip6_ignore_linkdown`: whether IPv6 routes out of `iface` go unused while it
    /// has no carrier.
    pub fn ignores_routes_with_linkdown(iface: &str) -> bool {
        device(iface, Key::IgnoreRoutesWithLinkdown) != 0
    }

    /// `in6_dev->cnf.autoconf`: whether a prefix makes SLAAC addresses.
    pub fn autoconf(iface: &str) -> bool {
        device(iface, Key::Autoconf) != 0
    }

    /// `in6_dev->cnf.use_tempaddr`: above 0, SLAAC adds RFC 8981 temporary
    /// addresses.
    pub fn use_tempaddr(iface: &str) -> i32 {
        device(iface, Key::UseTempaddr)
    }

    /// `in6_dev->cnf.accept_redirects`: whether a router's Redirect changes
    /// the first hop of a destination (RFC 4861 §8.3).
    pub fn accept_redirects(iface: &str) -> bool {
        device(iface, Key::AcceptRedirects) != 0
    }

    /// `in6_dev->cnf.max_addresses`: with this many addresses, `iface` takes
    /// no more from router advertisements; 0 sets no limit.
    pub fn max_addresses(iface: &str) -> i32 {
        device(iface, Key::MaxAddresses)
    }

    /// How many probes duplicate address detection sends on `iface`
    /// (`dad_transmits`, kept in a u8: `ifp->dad_probes`); `None` if it does
    /// not run there: `accept_dad` is below 1 for the device and for all
    /// (`addrconf_dad_begin`).
    pub fn dad_probes(iface: &str) -> Option<u8> {
        (all(Key::AcceptDad) >= 1 || device(iface, Key::AcceptDad) >= 1)
            .then(|| device(iface, Key::DadTransmits) as u8)
    }

    /// Turn RFC 8981 addresses off for `iface`: no random identifier was
    /// free (`ipv6_create_tempaddr` past `regen_max_retry`).
    pub fn give_up_tempaddr(iface: &str) {
        set_device(iface, Key::UseTempaddr, -1);
    }

    /// Every value back at its Linux default. Test-only.
    pub fn __reset_for_test() {
        for key in Key::ALL {
            ALL[key.index()].store(key.linux_default_all(), Ordering::Relaxed);
            DEFAULT[key.index()].store(key.linux_default(), Ordering::Relaxed);
        }
        DEV_CONF.lock().clear();
    }
}
