// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/net/*` — network sysctl keys.
//!
//! Implements the Linux `/proc/sys/net/{core,ipv4,ipv6}` sysctl surface.
//! All values are stored in static atomics so reads/writes are lock-free
//! and safe from any context (including IRQ handlers on the read path,
//! though writes come from userspace).
//!
//! ## Enforced vs. accept-and-store
//!
//! Most keys here are accept-and-store: the value round-trips through
//! `/proc` and nothing consults it. That is not always visible from this
//! crate, because the code that *would* obey a `net.*` key lives in
//! `narf-net`, which cannot see `narf-filesystem` (no dependency either way;
//! `frame::cross_crate_init` bridges them with read-only hooks). A key that
//! must reach the datapath therefore lives in `narf_lib::sysctl`, which both
//! crates depend on — that, not the presence of an atomic here, is what
//! makes one enforced.
//!
//! Enforced, with the code that obeys it:
//!
//! | Key                            | Obeyed by                              |
//! |--------------------------------|----------------------------------------|
//! | `ip_forward`                   | `net::ip_forward::try_forward`         |
//! | `conf/<dev>/forwarding`        | ditto, per ingress interface           |
//! | `conf/<dev>/send_redirects`    | `net::ip_forward` redirect generation  |
//! | `conf/{all,<dev>}/rp_filter`   | `net::tcp_stack` `reverse_path_ok`     |
//! | `conf/{all,<dev>}/src_valid_mark` | `net::tcp_stack` `reverse_path_ok`  |
//! | `conf/{all,<dev>}/accept_local` | `net::ip_local::martian`, ARP input |
//! | `conf/{all,<dev>}/route_localnet` | ditto                                |
//! | `conf/{all,<dev>}/log_martians` | `net::ip_local::handle_martian`        |
//! | `conf/<dev>/ignore_routes_with_linkdown` | `net::route` lookups         |
//! | `ipv6/conf/<dev>/accept_ra`    | `net::ipv6_stack` RA processing        |
//! | `ipv6/conf/<dev>/autoconf`     | ditto, SLAAC on a PIO                  |
//! | `ipv6/conf/<dev>/use_tempaddr` | ditto, RFC 8981 temporary addresses    |
//! | `ipv6/conf/<dev>/max_addresses` | ditto, how many addresses it may add  |
//! | `ipv6/conf/<dev>/accept_redirects` | `net::ipv6::ndp::on_redirect`      |
//! | `ipv6/conf/{all,<dev>}/accept_dad` | `net::ipv6::addrs`: DAD off where both are below 1 (2 is as 1) |
//! | `ipv6/conf/<dev>/dad_transmits` | ditto, how many probes DAD sends      |
//! | `ipv6/conf/{all,<dev>}/keep_addr_on_down` | ditto, when a device is set down |
//! | `ipv6/conf/<dev>/ignore_routes_with_linkdown` | `net::ipv6::route` lookups |
//!
//! `ipv6/conf/*/{disable_ipv6, addr_gen_mode, hop_limit, mtu}` are stored
//! with Linux's bounds and read by nothing yet (`conf/all/disable_ipv6`
//! reaches every device's value, as `addrconf_disable_ipv6` does).
//! | `{ipv4,ipv6}/fib_multipath_hash_{policy,fields}` | `net::multipath`     |
//! | `fib_multipath_use_neigh`      | `net::route`, routes with several next hops |
//! | `fib_multipath_hash_seed`      | `net::multipath`, both address families |
//! | `ip_default_ttl`               | `net::pkt::write_ipv4_header`          |
//! | `icmp_echo_ignore_all`         | `net::icmp_sock::handle_echo_request`  |
//! | `icmp_echo_ignore_broadcasts`  | ditto                                  |
//! | `tcp_window_scaling`           | `net::tcp::options` (SYN + negotiate)  |
//! | `tcp_timestamps`               | ditto                                  |
//! | `tcp_sack`                     | ditto                                  |
//! | `net/core/{r,w}mem_default`    | a new userspace socket that is not TCP |
//! | `net/core/{r,w}mem_max`        | `SO_RCVBUF`, `SO_SNDBUF`               |
//! | `tcp_mem`, `udp_mem`, `net/core/mem_pcpu_rsv` | `net::sk_mem`           |
//! | `tcp_rmem[0]`, `tcp_wmem[0]`, `udp_rmem_min` | ditto                    |
//! | `tcp_rmem[1]`, `tcp_wmem[1]`   | what a new TCP socket says is its `SO_RCVBUF`, `SO_SNDBUF` |
//! | `net/unix/max_dgram_qlen`      | a new AF_UNIX datagram socket          |
//! | `net/core/somaxconn`           | `net::tcp::core::listen_in`            |
//! | `tcp_max_syn_backlog`          | `net::tcp::core` passive open          |
//! | `tcp_retries1`, `tcp_retries2` | `net::tcp::recovery` retransmit timer  |
//! | `tcp_early_retrans`            | ditto, tail loss probes                |
//! | `tcp_frto`                     | ditto, spurious timeouts               |
//! | `tcp_recovery`, `tcp_reordering`, `tcp_max_reordering` | ditto, RACK    |
//! | `tcp_dsack`                    | `net::tcp::core` D-SACKs sent          |
//! | `tcp_orphan_retries`           | `net::tcp::recovery` retransmit timer  |
//! | `tcp_syn_retries`, `tcp_synack_retries`, `tcp_syn_linear_timeouts` | ditto |
//! | `tcp_thin_linear_timeouts`, `tcp_mtu_probing` | ditto                   |
//! | `tcp_rto_min_us`, `tcp_rto_max_ms` | a new connection's RTO bounds      |
//! | `tcp_syncookies`, `tcp_abort_on_overflow` | `net::tcp::core` passive open |
//! | `tcp_invalid_ratelimit`        | `net::tcp::core` segment checks        |
//! | `tcp_challenge_ack_limit`      | ditto                                  |
//! | `net/core/default_qdisc`       | `net::txq` attach-default graft        |
//! | `net/core/optmem_max`          | option memory of a userspace socket    |
//! | `net/netfilter/nf_conntrack_*` | `net::netfilter::conntrack`, a value   |
//! |                                | for each network namespace             |
//!
//! Accept-and-store — the value is kept and returned, and nothing reads it.
//! Named individually because each one previously carried, or still carries,
//! an accessor that reads like a wiring claim:
//!
//! - `tcp_congestion_control` / `tcp_cong_alg_name()` — no caller outside
//!   tests; the TCP stack does not select its algorithm from this.
//! - `ipv6/conf/all/forwarding` / `ipv6_forwarding()` — stored in
//!   `narf_lib::sysctl::ipv6` with the per-device keys (#2034); the
//!   forwarding datapath that reads it is the remaining lane.
//! - `net/netfilter/nf_conntrack_buckets` — connection tracking has a tree
//!   where Linux has a hash table.
//! - everything else registered below.
//!
//! `net.ipv4.{ip_local_port_range, ip_local_reserved_ports,
//! ip_unprivileged_port_start}` differ between network namespaces, which this
//! crate cannot tell apart: `narf-userspace`'s `local_port_files` registers them.
//!
//! ## Write validation
//!
//! Each key's accepted range mirrors the `proc_handler` Linux gives it, and
//! a rejected write is `FsError::InvalidData` → EINVAL, as
//! `proc_dointvec_minmax` returns. The bound is not always 0..=1 even for a
//! key that reads like a boolean: `proc_dou8vec_minmax` defaults to 0..=255
//! when the ctl_table carries no `extra1`/`extra2`, which is how
//! `tcp_timestamps=2` is a valid Linux setting.
//!
//! Linux refs:
//! - `net/ipv4/sysctl_net_ipv4.c` — `ipv4_table[]` ctl_table array
//! - `net/core/sysctl_net_core.c` — `net_core_table[]`
//! - `net/ipv6/addrconf.c`        — `addrconf_sysctl` / `ipv6_defaults`

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use narf_lib::sync::IrqSafeSpinLock;

use super::net::{callers_net_ns_id, resolve_namespace};
use super::sys::{register_sysctl, SysctlEntry};
use super::{register_proc, ProcFile};
use crate::FsError;

// ── net.core atomics ────────────────────────────────────────────────────

// Consulted by `listen(2)` in `narf-net`; see the ICMP knobs below.
pub use narf_lib::sysctl::ipv4::SOMAXCONN;
static NETDEV_MAX_BACKLOG: AtomicU32 = AtomicU32::new(1000);
/// `net.core.rmem_default` and `net.core.wmem_default` (`SK_RMEM_DEFAULT`,
/// `SK_WMEM_DEFAULT`): `SO_RCVBUF` and `SO_SNDBUF` of a new socket, unless it
/// is TCP ([`socket_buffer_defaults`]).
pub static RMEM_DEFAULT: AtomicU32 = AtomicU32::new(212_992);
pub static WMEM_DEFAULT: AtomicU32 = AtomicU32::new(212_992);
/// `net.core.rmem_max` and `net.core.wmem_max`: what an unprivileged
/// `SO_RCVBUF` and `SO_SNDBUF` may ask for. 4 MiB, as Linux since 6.18.
pub static RMEM_MAX: AtomicU32 = AtomicU32::new(4 << 20);
pub static WMEM_MAX: AtomicU32 = AtomicU32::new(4 << 20);
/// `SOCK_MIN_RCVBUF` / `SOCK_MIN_SNDBUF` with the x86_64/arm64 skb size
/// (`2048 + SKB_DATA_ALIGN(sizeof(struct sk_buff))`, and twice that): the
/// least that a socket may have and that the four keys above take.
pub const SOCK_MIN_RCVBUF: u32 = 2304;
pub const SOCK_MIN_SNDBUF: u32 = 4608;
/// `net.core.optmem_max`: the per-socket budget for option and ancillary
/// memory (`sock_kmalloc`), 128 KiB by default as in Linux
/// (`net/core/net_namespace.c`). Read through [`optmem_max`].
pub static OPTMEM_MAX: AtomicU32 = AtomicU32::new(128 * 1024);
static BPF_JIT_ENABLE: AtomicU32 = AtomicU32::new(0);
static BPF_JIT_KALLSYMS: AtomicU32 = AtomicU32::new(0);
// `net/core/default_qdisc` lives in `narf_lib::sysctl::core`: procfs
// writes the name, `net/src/txq.rs` grafts it on default queues at
// activation. Only implemented qdiscs (`pfifo_fast`, `pfifo`,
// `pfifo_head_drop`, `bfifo`, `fq_codel`, `fq`) are accepted; anything else (`cake`, ...) is
// rejected rather than stored-and-ignored, mirroring Linux's
// `proc_do_default_qdisc` (`net/core/sysctl_net_core.c`), which only
// accepts a registered qdisc name.

// ── net.ipv4 atomics ────────────────────────────────────────────────────

/// Consulted by the IPv4 forwarding path in `narf-net`, so it lives in
/// `narf_lib::sysctl` for the same reason the ICMP knobs below do.
pub use narf_lib::sysctl::ipv4::IP_FORWARD;
// Stamped on locally-originated packets by `narf-net`.
pub use narf_lib::sysctl::ipv4::IP_DEFAULT_TTL;
static TCP_KEEPALIVE_TIME: AtomicU32 = AtomicU32::new(7200);
static TCP_KEEPALIVE_INTVL: AtomicU32 = AtomicU32::new(75);
static TCP_KEEPALIVE_PROBES: AtomicU32 = AtomicU32::new(9);
static TCP_FIN_TIMEOUT: AtomicU32 = AtomicU32::new(60);
// Consulted by the passive open in `narf-net` (per-listener SYN-RECEIVED
// bound), so it lives in `narf_lib::sysctl` like the knobs above.
pub use narf_lib::sysctl::ipv4::TCP_ABORT_ON_OVERFLOW;
pub use narf_lib::sysctl::ipv4::TCP_CHALLENGE_ACK_LIMIT;
pub use narf_lib::sysctl::ipv4::TCP_INVALID_RATELIMIT;
pub use narf_lib::sysctl::ipv4::TCP_MAX_SYN_BACKLOG;
pub use narf_lib::sysctl::ipv4::TCP_SYNCOOKIES;
// Consulted by the TCP timers in `narf-net` (`net::tcp::recovery`).
pub use narf_lib::sysctl::ipv4::{
    TCP_DSACK, TCP_EARLY_RETRANS, TCP_FRTO, TCP_MAX_REORDERING, TCP_MTU_PROBING,
    TCP_ORPHAN_RETRIES, TCP_RECOVERY, TCP_REORDERING, TCP_RETRIES1, TCP_RETRIES2, TCP_RTO_MAX_MS,
    TCP_RTO_MIN_US, TCP_SYNACK_RETRIES, TCP_SYN_LINEAR_TIMEOUTS, TCP_SYN_RETRIES,
    TCP_THIN_LINEAR_TIMEOUTS,
};
// Consulted by the TCP option layer in `narf-net`, so these live in
// `narf_lib::sysctl` for the same reason the ICMP and forwarding knobs do.
pub use narf_lib::sysctl::ipv4::TCP_SACK;
pub use narf_lib::sysctl::ipv4::TCP_TIMESTAMPS;
pub use narf_lib::sysctl::ipv4::TCP_WINDOW_SCALING as TCP_WSCALE;
static TCP_ECN: AtomicU32 = AtomicU32::new(2);
static TCP_NO_METRICS_SAVE: AtomicU32 = AtomicU32::new(0);
// tcp_rmem: min / default / max (bytes)
static TCP_RMEM_DEFAULT: AtomicU32 = AtomicU32::new(131072);
// The maxima bound the TCP stack's buffer autotuning, so they live where
// `narf-net` can read them.
pub use narf_lib::sysctl::ipv4::TCP_LIMIT_OUTPUT_BYTES;
pub use narf_lib::sysctl::ipv4::TCP_MODERATE_RCVBUF;
pub use narf_lib::sysctl::ipv4::TCP_RMEM_MAX;
pub use narf_lib::sysctl::ipv4::TCP_WMEM_MAX;
// tcp_wmem: min / default / max (bytes)
static TCP_WMEM_DEFAULT: AtomicU32 = AtomicU32::new(16384);
use narf_lib::sysctl::core::{MEM_PCPU_RSV, MEM_PCPU_RSV_MIN};
// What all sockets of a protocol may hold, and what one may when they hold as
// much: read by `narf-net` wherever a socket takes memory.
use narf_lib::sysctl::ipv4::{
    TCP_MAX_ORPHANS, TCP_MEM, TCP_RMEM_MIN, TCP_WMEM_MIN, UDP_MEM, UDP_RMEM_MIN, UDP_WMEM_MIN,
};
// icmp
//
// These two live in `narf_lib::sysctl` rather than here: the ICMP datapath
// in `narf-net` has to read them on every echo request, and `narf-net` and
// `narf-filesystem` cannot see each other. Keeping a copy here would mean a
// write to `/proc/sys` reading back correctly while the datapath kept
// answering from a second, untouched copy.
use narf_lib::sysctl::ipv4::{ICMP_ECHO_IGNORE_ALL, ICMP_ECHO_IGNORE_BROADCASTS};
use narf_lib::sysctl::multipath;
static ICMP_RATELIMIT: AtomicU32 = AtomicU32::new(1000);
/// `net.unix.max_dgram_qlen` (`unix_net_init`): how many datagrams wait at an
/// AF_UNIX socket before a send has to. A socket keeps the value it was created
/// with. systemd raises it to 512 before it opens any.
pub static UNIX_MAX_DGRAM_QLEN: AtomicU32 = AtomicU32::new(10);

/// Active congestion-control algorithm name. Defaults to "cubic".
/// Valid values: "cubic", "reno", "bbr" (subset of available).
pub static TCP_CONG_ALG: IrqSafeSpinLock<[u8; 16]> =
    IrqSafeSpinLock::new(*b"cubic\0\0\0\0\0\0\0\0\0\0\0");
/// Allowed set for writes (validated at write time).
const AVAILABLE_CONG: &[&str] = &["cubic", "reno", "bbr"];
/// Allowed congestion algorithms (writable subset of available).
static TCP_ALLOWED_CONG: IrqSafeSpinLock<[u8; 32]> =
    IrqSafeSpinLock::new(*b"cubic reno bbr\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");

// ── net.ipv6 atomics ────────────────────────────────────────────────────

static IPV6_BINDV6ONLY: AtomicU32 = AtomicU32::new(0);
// `conf.{all,default,<dev>}.{accept_ra, autoconf, use_tempaddr,
// disable_ipv6, addr_gen_mode, hop_limit, mtu, forwarding,
// accept_redirects, max_addresses}` live in
// `narf_lib::sysctl::ipv6`, where the IPv6 stack reads them.

fn read_i32(v: i32) -> String {
    format!("{v}\n")
}

/// A write to an IPv6 conf key, within the key's `proc_handler` bounds.
fn parse_ipv6_conf(key: narf_lib::sysctl::ipv6::Key, s: &str) -> Result<i32, FsError> {
    let v = s.trim().parse::<i32>().map_err(|_| FsError::InvalidData)?;
    let (min, max) = key.bounds();
    if !(min..=max).contains(&v) {
        return Err(FsError::InvalidData);
    }
    Ok(v)
}

// ── Helpers ──────────────────────────────────────────────────────────────

fn read_cstring_16(slot: &IrqSafeSpinLock<[u8; 16]>) -> String {
    let g = slot.lock();
    let end = g.iter().position(|&b| b == 0).unwrap_or(16);
    core::str::from_utf8(&g[..end]).unwrap_or("?").to_string()
}

fn read_cstring_32(slot: &IrqSafeSpinLock<[u8; 32]>) -> String {
    let g = slot.lock();
    let end = g.iter().position(|&b| b == 0).unwrap_or(32);
    core::str::from_utf8(&g[..end]).unwrap_or("?").to_string()
}

fn write_cstring_16(slot: &IrqSafeSpinLock<[u8; 16]>, val: &str) -> Result<(), FsError> {
    let bytes = val.as_bytes();
    if bytes.len() >= 16 {
        return Err(FsError::InvalidData);
    }
    let mut g = slot.lock();
    *g = [0u8; 16];
    g[..bytes.len()].copy_from_slice(bytes);
    Ok(())
}

fn write_cstring_32(slot: &IrqSafeSpinLock<[u8; 32]>, val: &str) -> Result<(), FsError> {
    let bytes = val.as_bytes();
    if bytes.len() >= 32 {
        return Err(FsError::InvalidData);
    }
    let mut g = slot.lock();
    *g = [0u8; 32];
    g[..bytes.len()].copy_from_slice(bytes);
    Ok(())
}

fn parse_u32(s: &str) -> Result<u32, FsError> {
    s.parse::<u32>().map_err(|_| FsError::InvalidData)
}

fn fmt_u32(v: u32) -> String {
    format!("{}\n", v)
}

fn read_atomic(a: &'static AtomicU32) -> String {
    fmt_u32(a.load(Ordering::Relaxed))
}

fn write_atomic(a: &'static AtomicU32, s: &str) -> Result<(), FsError> {
    let v = parse_u32(s)?;
    a.store(v, Ordering::Relaxed);
    Ok(())
}

/// Write `ip_forward` / `conf.all.forwarding`, which is not a plain store:
/// Linux's `inet_forward_change` stamps `conf.default` and overwrites every
/// interface's setting. See `narf_lib::sysctl::ipv4::set_all_forwarding`.
fn write_all_forwarding(s: &str) -> Result<(), FsError> {
    // `devinet_sysctl_forward` runs `proc_dointvec`: no 0/1 bound, any
    // non-zero means on.
    let v = parse_u32(s)?;
    if v > i32::MAX as u32 {
        return Err(FsError::InvalidData);
    }
    narf_lib::sysctl::ipv4::set_all_forwarding(v != 0);
    Ok(())
}

/// `proc_dou8vec_minmax` — a u8-backed key, rejected with EINVAL outside
/// `[min, max]`.
///
/// Linux defaults the bounds to 0..=255 when the ctl_table carries no
/// `extra1`/`extra2`, which is why several boolean-looking keys accept far
/// more than 0 and 1: `tcp_timestamps` takes 2 ("on, without the random
/// per-connection offset"), and `sysctl -w net.ipv4.tcp_timestamps=2` is a
/// configuration real systems use. Refusing it is an ABI difference, not a
/// stricter-is-safer choice.
fn write_u8_minmax(a: &'static AtomicU32, s: &str, min: u32, max: u32) -> Result<(), FsError> {
    let v = parse_u32(s)?;
    if v < min || v > max {
        return Err(FsError::InvalidData);
    }
    a.store(v, Ordering::Relaxed);
    Ok(())
}

/// `proc_dointvec` / `proc_dointvec_minmax` with `extra1 = SYSCTL_ZERO` — an
/// int-backed key with no upper bound below `INT_MAX`.
///
/// Linux's `proc_dointvec` keys additionally accept negative values and treat
/// any non-zero as set. NARF stores these in a `u32` and answers EINVAL for a
/// negative, which is the one place this surface still diverges; no writer in
/// practice sets a negative here.
fn write_uint_atomic(a: &'static AtomicU32, s: &str) -> Result<(), FsError> {
    let v = parse_u32(s)?;
    if v > i32::MAX as u32 {
        return Err(FsError::InvalidData);
    }
    a.store(v, Ordering::Relaxed);
    Ok(())
}

/// `proc_dointvec_minmax` with `min` as `extra1` and no `extra2`.
fn write_at_least(a: &'static AtomicU32, s: &str, min: u32) -> Result<(), FsError> {
    write_u8_minmax(a, s, min, i32::MAX as u32)
}

/// `nf_conntrack_max` and `nf_conntrack_buckets`: numbers of the host, which the
/// other network namespaces only read (`nf_conntrack_standalone_init_sysctl`).
/// The keys that each namespace has a value of its own for are
/// `narf_userspace::conntrack_sysctl`.
#[derive(Clone, Copy, Debug)]
struct ConntrackSize {
    value: &'static AtomicU32,
    write: fn(&str) -> Result<(), FsError>,
    /// The network namespace that a lookup bound the file to.
    namespace: Option<u64>,
}

impl ConntrackSize {
    fn is_the_hosts(&self) -> bool {
        self.namespace.or_else(callers_net_ns_id) == Some(0)
    }

    fn register(name: &str, value: &'static AtomicU32, write: fn(&str) -> Result<(), FsError>) {
        let file = Self {
            value,
            write,
            namespace: None,
        };
        let path = format!("sys/net/netfilter/nf_conntrack_{name}");
        register_proc(&path, Arc::new(file));
    }
}

impl ProcFile for ConntrackSize {
    fn net_view(&self, target: Option<u64>) -> Option<Arc<dyn ProcFile>> {
        let namespace = Some(resolve_namespace(target)?.id());
        Some(Arc::new(Self { namespace, ..*self }))
    }

    fn read(&self) -> Vec<u8> {
        read_atomic(self.value).into_bytes()
    }

    fn writable(&self) -> bool {
        self.is_the_hosts()
    }

    fn write(&self, buf: &[u8]) -> Result<usize, FsError> {
        if !self.is_the_hosts() {
            return Err(FsError::ReadOnly);
        }
        let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
        (self.write)(text.trim())?;
        Ok(buf.len())
    }
}

/// `net.nf_conntrack_max`, which the initial namespace alone has
/// (`nf_ct_netfilter_table`).
#[derive(Debug)]
struct HostConntrackMax;

impl ProcFile for HostConntrackMax {
    fn net_ns_id(&self) -> Option<u64> {
        Some(0)
    }

    fn read(&self) -> Vec<u8> {
        read_atomic(&narf_lib::sysctl::conntrack::MAX).into_bytes()
    }

    fn writable(&self) -> bool {
        true
    }

    fn write(&self, buf: &[u8]) -> Result<usize, FsError> {
        let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
        write_conntrack_max(text.trim())?;
        Ok(buf.len())
    }
}

/// A key that the initial namespace alone has (`net_core_table`,
/// `ipv4_table`): one for the machine.
#[derive(Clone, Copy, Debug)]
enum HostKey {
    /// `proc_doulongvec_minmax` with three values. A write may give the first
    /// of them alone.
    Pages(&'static [AtomicU64; 3]),
    /// A number from the given one up.
    AtLeast(&'static AtomicU32, u32),
}

impl ProcFile for HostKey {
    fn net_ns_id(&self) -> Option<u64> {
        Some(0)
    }

    fn read(&self) -> Vec<u8> {
        match *self {
            Self::Pages(values) => {
                let [low, pressure, hard] = values.each_ref().map(|v| v.load(Ordering::Relaxed));
                format!("{low}\t{pressure}\t{hard}\n").into_bytes()
            }
            Self::AtLeast(value, _) => read_atomic(value).into_bytes(),
        }
    }

    fn writable(&self) -> bool {
        true
    }

    fn write(&self, buf: &[u8]) -> Result<usize, FsError> {
        let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
        match *self {
            Self::Pages(values) => {
                let mut given = [None; 3];
                for (slot, word) in given.iter_mut().zip(text.split_whitespace()) {
                    *slot = Some(word.parse::<u64>().map_err(|_| FsError::InvalidData)?);
                }
                for (value, pages) in values.iter().zip(given) {
                    if let Some(pages) = pages {
                        value.store(pages, Ordering::Relaxed);
                    }
                }
            }
            Self::AtLeast(value, least) => write_at_least(value, text.trim(), least)?,
        }
        Ok(buf.len())
    }
}

/// `nf_conntrack_max` and `net.nf_conntrack_max`, two names of one value,
/// which is at least 1.
fn write_conntrack_max(s: &str) -> Result<(), FsError> {
    if parse_u32(s)? == 0 {
        return Err(FsError::InvalidData);
    }
    write_uint_atomic(&narf_lib::sysctl::conntrack::MAX, s)
}

/// `nf_conntrack_hash_sysctl`: at least one bucket, and whole pages of them
/// (`nf_ct_alloc_hashtable`).
fn write_conntrack_buckets(s: &str) -> Result<(), FsError> {
    const PER_PAGE: u32 = 4096 / 8;
    let v = parse_u32(s)?;
    if v == 0 || v > i32::MAX as u32 {
        return Err(FsError::InvalidData);
    }
    narf_lib::sysctl::conntrack::BUCKETS.store(v.next_multiple_of(PER_PAGE), Ordering::Relaxed);
    Ok(())
}

/// A key Linux bounds to 0..=1 (`extra1 = SYSCTL_ZERO, extra2 = SYSCTL_ONE`).
fn write_bool_atomic(a: &'static AtomicU32, s: &str) -> Result<(), FsError> {
    write_u8_minmax(a, s, 0, 1)
}

// ── What a network namespace has ─────────────────────────────────────────

/// What the net stack tells about the names of network devices. The registry has
/// the entries of a device under the kernel's own name for it, which never
/// changes and is unique; a program sees the name that the device has in its
/// network namespace.
#[derive(Clone, Copy, Debug)]
pub struct DeviceNames {
    /// The network namespace that the device of a kernel's name is in.
    pub net: fn(&str) -> Option<u64>,
    /// The kernel's name of the device that programs in a network namespace call
    /// this.
    pub key: fn(u64, &str) -> Option<alloc::string::String>,
    /// What programs in a network namespace call the device of a kernel's name.
    pub shown: fn(u64, &str) -> Option<alloc::string::String>,
}

static DEVICE_NAMES: narf_lib::sync::IrqSafeSpinLock<Option<DeviceNames>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Install the hooks that tell of network devices. Idempotent.
pub fn install_device_names(hooks: DeviceNames) {
    *DEVICE_NAMES.lock() = Some(hooks);
}

/// The hooks, copied out so that none runs with their lock held.
fn device_names() -> Option<DeviceNames> {
    *DEVICE_NAMES.lock()
}

fn device_net(key: &str) -> Option<u64> {
    (device_names()?.net)(key)
}

fn callers_net() -> u64 {
    super::net::callers_net_ns_id().unwrap_or(0)
}

/// Whether the entries of the directory `dir`, below `/proc`, are named after
/// network devices.
fn has_devices(dir: &[&str]) -> bool {
    matches!(
        dir,
        ["net", "bonding" | "vlan"] | ["sys", "net", "ipv4" | "ipv6", "conf"]
    )
}

/// The component under which the registry has what a program calls `name` in the
/// directory `dir`; `None` for a name that is no device's any more.
pub(super) fn component_of(dir: &[&str], name: &str) -> Option<alloc::string::String> {
    let own = || Some(alloc::string::String::from(name));
    let Some(hooks) = device_names().filter(|_| has_devices(dir)) else {
        return own();
    };
    let net = callers_net();
    (hooks.key)(net, name).or_else(|| match (hooks.shown)(net, name) {
        Some(shown) if shown != name => None,
        _ => own(),
    })
}

/// What a program sees of the registry's component `name` in the directory `dir`.
pub(super) fn shown_in(dir: &[&str], name: alloc::string::String) -> alloc::string::String {
    if !has_devices(dir) {
        return name;
    }
    let shown = device_names().and_then(|hooks| (hooks.shown)(callers_net(), &name));
    shown.unwrap_or(name)
}

/// Whether the caller's network namespace has what the registry has at `path`:
/// of the directories `conf/<device>` those of its own devices, `all`, `default`
/// and `lo` (`__devinet_sysctl_register` in the `net->sysctls` of the device).
pub(super) fn is_here(path: &[&str]) -> bool {
    let ["sys", "net", "ipv4" | "ipv6", "conf", device, ..] = path else {
        return true;
    };
    match device_net(device) {
        Some(net) if *device != "lo" => net == callers_net(),
        _ => true,
    }
}

/// Linux has these settings once for each network namespace. Here all but the
/// ones of a device (`conf/<device>/`) hold for the machine, and `lo`'s for that
/// of every namespace: only the initial namespace changes those, and a device's
/// are changed from the namespace that the device is in as well. `EPERM`
/// otherwise, as `proc_sys_call_handler` says.
pub(super) fn may_write(device: Option<&str>) -> Result<(), FsError> {
    let net = callers_net();
    let own = |name: &str| name != "lo" && device_net(name) == Some(net);
    if net == 0 || device.is_some_and(own) {
        Ok(())
    } else {
        Err(FsError::OperationNotPermitted)
    }
}

// ── Public accessors (consulted by net stack) ────────────────────────────

/// `net.core.optmem_max` in bytes: what a socket's option memory
/// (`sk_omem_alloc`) stays below, by `sock_kmalloc` and `sk_filter_charge`.
#[inline]
pub fn optmem_max() -> usize {
    OPTMEM_MAX.load(Ordering::Relaxed) as usize
}

/// `net.core.rmem_default` in bytes: the receive buffer a new socket
/// starts with.
#[inline]
pub fn rmem_default() -> usize {
    RMEM_DEFAULT.load(Ordering::Relaxed) as usize
}

/// `net.core.wmem_default` in bytes: the send buffer a new socket starts
/// with.
#[inline]
pub fn wmem_default() -> usize {
    WMEM_DEFAULT.load(Ordering::Relaxed) as usize
}

/// `sk_sndbuf` and `sk_rcvbuf` of a new socket: `net.ipv4.tcp_wmem[1]` and
/// `tcp_rmem[1]` for a TCP one (`tcp_init_sock`), `net.core.wmem_default` and
/// `rmem_default` for any other (`sock_init_data`).
pub fn socket_buffer_defaults(tcp: bool) -> (u32, u32) {
    let (wmem, rmem) = if tcp {
        (&TCP_WMEM_DEFAULT, &TCP_RMEM_DEFAULT)
    } else {
        (&WMEM_DEFAULT, &RMEM_DEFAULT)
    };
    (wmem.load(Ordering::Relaxed), rmem.load(Ordering::Relaxed))
}

/// True iff IP forwarding is globally enabled.
#[inline]
pub fn ip_forward() -> bool {
    narf_lib::sysctl::ipv4::ip_forward()
}

/// `net.ipv6.bindv6only`: what IPV6_V6ONLY of a new IPv6 socket is.
#[inline]
pub fn ipv6_bindv6only() -> bool {
    IPV6_BINDV6ONLY.load(Ordering::Relaxed) != 0
}

/// True iff IPv6 forwarding is globally enabled.
#[inline]
pub fn ipv6_forwarding() -> bool {
    narf_lib::sysctl::ipv6::all_forwarding()
}

/// Current default congestion control algorithm name.
pub fn tcp_cong_alg_name() -> String {
    read_cstring_16(&TCP_CONG_ALG)
}

/// Default TCP options flags (window_scaling, timestamps, sack).
#[inline]
pub fn tcp_option_defaults() -> (bool, bool, bool) {
    narf_lib::sysctl::ipv4::tcp_option_defaults()
}

// ── Registration ─────────────────────────────────────────────────────────

/// Register all `/proc/sys/net/*` sysctl keys.
/// Called once from boot init. Idempotent via `register_proc` semantics.
pub fn register_all() {
    // ── net.core ─────────────────────────────────────────────────────────

    register_sysctl(SysctlEntry {
        path: "net/core/somaxconn",
        read: || read_atomic(&SOMAXCONN),
        write: Some(|s| write_uint_atomic(&SOMAXCONN, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/core/netdev_max_backlog",
        read: || read_atomic(&NETDEV_MAX_BACKLOG),
        write: Some(|s| write_atomic(&NETDEV_MAX_BACKLOG, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/core/rmem_default",
        read: || read_atomic(&RMEM_DEFAULT),
        write: Some(|s| write_at_least(&RMEM_DEFAULT, s, SOCK_MIN_RCVBUF)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/core/rmem_max",
        read: || read_atomic(&RMEM_MAX),
        write: Some(|s| write_at_least(&RMEM_MAX, s, SOCK_MIN_RCVBUF)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/core/wmem_default",
        read: || read_atomic(&WMEM_DEFAULT),
        write: Some(|s| write_at_least(&WMEM_DEFAULT, s, SOCK_MIN_SNDBUF)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/core/wmem_max",
        read: || read_atomic(&WMEM_MAX),
        write: Some(|s| write_at_least(&WMEM_MAX, s, SOCK_MIN_SNDBUF)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/core/optmem_max",
        read: || read_atomic(&OPTMEM_MAX),
        write: Some(|s| write_uint_atomic(&OPTMEM_MAX, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/core/default_qdisc",
        read: || alloc::format!("{}\n", narf_lib::sysctl::core::default_qdisc_name()),
        write: Some(|s| {
            if narf_lib::sysctl::core::set_default_qdisc(s) {
                Ok(())
            } else {
                Err(FsError::InvalidData)
            }
        }),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/core/bpf_jit_enable",
        read: || read_atomic(&BPF_JIT_ENABLE),
        write: Some(|s| write_bool_atomic(&BPF_JIT_ENABLE, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/core/bpf_jit_kallsyms",
        read: || read_atomic(&BPF_JIT_KALLSYMS),
        write: Some(|s| write_bool_atomic(&BPF_JIT_KALLSYMS, s)),
        perms: 0o644,
    });

    // ── net.ipv4 ─────────────────────────────────────────────────────────

    register_sysctl(SysctlEntry {
        path: "net/ipv4/ip_forward",
        read: || read_atomic(&IP_FORWARD),
        write: Some(write_all_forwarding),
        perms: 0o644,
    });
    // Linux presents the same value under both names.
    register_sysctl(SysctlEntry {
        path: "net/ipv4/conf/all/forwarding",
        read: || read_atomic(&IP_FORWARD),
        write: Some(write_all_forwarding),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/conf/all/send_redirects",
        read: || read_atomic(&narf_lib::sysctl::ipv4::SEND_REDIRECTS_ALL),
        write: Some(|s| write_uint_atomic(&narf_lib::sysctl::ipv4::SEND_REDIRECTS_ALL, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/conf/default/send_redirects",
        read: || read_atomic(&narf_lib::sysctl::ipv4::SEND_REDIRECTS_DEFAULT),
        write: Some(|s| write_uint_atomic(&narf_lib::sysctl::ipv4::SEND_REDIRECTS_DEFAULT, s)),
        perms: 0o644,
    });
    // `devinet_conf_proc` is `proc_dointvec`: any int is stored, and every
    // value but 0 and 1 filters loosely (`rpf == 1` is the strict test).
    register_sysctl(SysctlEntry {
        path: "net/ipv4/conf/all/rp_filter",
        read: || read_atomic(&narf_lib::sysctl::ipv4::RP_FILTER_ALL),
        write: Some(|s| write_uint_atomic(&narf_lib::sysctl::ipv4::RP_FILTER_ALL, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/conf/default/rp_filter",
        read: || read_atomic(&narf_lib::sysctl::ipv4::RP_FILTER_DEFAULT),
        write: Some(|s| write_uint_atomic(&narf_lib::sysctl::ipv4::RP_FILTER_DEFAULT, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/conf/all/src_valid_mark",
        read: || read_atomic(&narf_lib::sysctl::ipv4::SRC_VALID_MARK_ALL),
        write: Some(|s| write_uint_atomic(&narf_lib::sysctl::ipv4::SRC_VALID_MARK_ALL, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/conf/default/src_valid_mark",
        read: || read_atomic(&narf_lib::sysctl::ipv4::SRC_VALID_MARK_DEFAULT),
        write: Some(|s| write_uint_atomic(&narf_lib::sysctl::ipv4::SRC_VALID_MARK_DEFAULT, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/conf/all/accept_local",
        read: || read_atomic(&narf_lib::sysctl::ipv4::ACCEPT_LOCAL_ALL),
        write: Some(|s| write_uint_atomic(&narf_lib::sysctl::ipv4::ACCEPT_LOCAL_ALL, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/conf/default/accept_local",
        read: || read_atomic(&narf_lib::sysctl::ipv4::ACCEPT_LOCAL_DEFAULT),
        write: Some(|s| write_uint_atomic(&narf_lib::sysctl::ipv4::ACCEPT_LOCAL_DEFAULT, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/conf/all/route_localnet",
        read: || read_atomic(&narf_lib::sysctl::ipv4::ROUTE_LOCALNET_ALL),
        write: Some(|s| write_uint_atomic(&narf_lib::sysctl::ipv4::ROUTE_LOCALNET_ALL, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/conf/default/route_localnet",
        read: || read_atomic(&narf_lib::sysctl::ipv4::ROUTE_LOCALNET_DEFAULT),
        write: Some(|s| write_uint_atomic(&narf_lib::sysctl::ipv4::ROUTE_LOCALNET_DEFAULT, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/conf/all/log_martians",
        read: || read_atomic(&narf_lib::sysctl::ipv4::LOG_MARTIANS_ALL),
        write: Some(|s| write_uint_atomic(&narf_lib::sysctl::ipv4::LOG_MARTIANS_ALL, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/conf/default/log_martians",
        read: || read_atomic(&narf_lib::sysctl::ipv4::LOG_MARTIANS_DEFAULT),
        write: Some(|s| write_uint_atomic(&narf_lib::sysctl::ipv4::LOG_MARTIANS_DEFAULT, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/conf/all/ignore_routes_with_linkdown",
        read: || read_atomic(&narf_lib::sysctl::ipv4::IGNORE_LINKDOWN_ALL),
        write: Some(|s| write_uint_atomic(&narf_lib::sysctl::ipv4::IGNORE_LINKDOWN_ALL, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/conf/default/ignore_routes_with_linkdown",
        read: || read_atomic(&narf_lib::sysctl::ipv4::IGNORE_LINKDOWN_DEFAULT),
        write: Some(|s| write_uint_atomic(&narf_lib::sysctl::ipv4::IGNORE_LINKDOWN_DEFAULT, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/conf/default/forwarding",
        read: || read_atomic(&narf_lib::sysctl::ipv4::IP_FORWARD_DEFAULT),
        write: Some(|s| write_uint_atomic(&narf_lib::sysctl::ipv4::IP_FORWARD_DEFAULT, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/ip_default_ttl",
        read: || read_atomic(&IP_DEFAULT_TTL),
        // `ip_ttl_min` = 1, `ip_ttl_max` = 255 in sysctl_net_ipv4.c: a TTL of
        // 0 would put packets on the wire that die at the first hop, so Linux
        // refuses it rather than accepting and clamping.
        write: Some(|s| write_u8_minmax(&IP_DEFAULT_TTL, s, 1, 255)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_congestion_control",
        read: || {
            let mut s = read_cstring_16(&TCP_CONG_ALG);
            s.push('\n');
            s
        },
        write: Some(|s| {
            // Validate against available list.
            if !AVAILABLE_CONG.contains(&s) {
                return Err(FsError::InvalidData);
            }
            write_cstring_16(&TCP_CONG_ALG, s)
        }),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_available_congestion_control",
        read: || String::from("cubic reno bbr\n"),
        write: None,
        perms: 0o444,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_allowed_congestion_control",
        read: || {
            let mut s = read_cstring_32(&TCP_ALLOWED_CONG);
            s.push('\n');
            s
        },
        write: Some(|s| {
            // Each space-separated token must be in available list.
            for tok in s.split_whitespace() {
                if !AVAILABLE_CONG.contains(&tok) {
                    return Err(FsError::InvalidData);
                }
            }
            write_cstring_32(&TCP_ALLOWED_CONG, s)
        }),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_keepalive_time",
        read: || read_atomic(&TCP_KEEPALIVE_TIME),
        write: Some(|s| write_atomic(&TCP_KEEPALIVE_TIME, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_keepalive_intvl",
        read: || read_atomic(&TCP_KEEPALIVE_INTVL),
        write: Some(|s| write_atomic(&TCP_KEEPALIVE_INTVL, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_keepalive_probes",
        read: || read_atomic(&TCP_KEEPALIVE_PROBES),
        write: Some(|s| write_atomic(&TCP_KEEPALIVE_PROBES, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_fin_timeout",
        read: || read_atomic(&TCP_FIN_TIMEOUT),
        write: Some(|s| write_atomic(&TCP_FIN_TIMEOUT, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_max_syn_backlog",
        read: || read_atomic(&TCP_MAX_SYN_BACKLOG),
        write: Some(|s| write_atomic(&TCP_MAX_SYN_BACKLOG, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_synack_retries",
        read: || read_atomic(&TCP_SYNACK_RETRIES),
        // `proc_dou8vec_minmax` with no extras — the full u8 range.
        write: Some(|s| write_u8_minmax(&TCP_SYNACK_RETRIES, s, 0, 255)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_retries1",
        read: || read_atomic(&TCP_RETRIES1),
        write: Some(|s| write_u8_minmax(&TCP_RETRIES1, s, 0, 255)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_retries2",
        read: || read_atomic(&TCP_RETRIES2),
        write: Some(|s| write_u8_minmax(&TCP_RETRIES2, s, 0, 255)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_orphan_retries",
        read: || read_atomic(&TCP_ORPHAN_RETRIES),
        write: Some(|s| write_u8_minmax(&TCP_ORPHAN_RETRIES, s, 0, 255)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_syn_linear_timeouts",
        read: || read_atomic(&TCP_SYN_LINEAR_TIMEOUTS),
        // `extra2 = &tcp_syn_linear_timeouts_max` (`MAX_TCP_SYNCNT`).
        write: Some(|s| write_u8_minmax(&TCP_SYN_LINEAR_TIMEOUTS, s, 0, 127)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_early_retrans",
        read: || read_atomic(&TCP_EARLY_RETRANS),
        // `extra2 = SYSCTL_FOUR`.
        write: Some(|s| write_u8_minmax(&TCP_EARLY_RETRANS, s, 0, 4)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_recovery",
        read: || read_atomic(&TCP_RECOVERY),
        write: Some(|s| write_u8_minmax(&TCP_RECOVERY, s, 0, 255)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_dsack",
        read: || read_atomic(&TCP_DSACK),
        write: Some(|s| write_u8_minmax(&TCP_DSACK, s, 0, 255)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_reordering",
        read: || read_atomic(&TCP_REORDERING),
        // `extra2 = &sysctl_tcp_max_reordering`.
        write: Some(|s| {
            let max = TCP_MAX_REORDERING.load(Ordering::Relaxed);
            write_u8_minmax(&TCP_REORDERING, s, 1, max)
        }),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_max_reordering",
        read: || read_atomic(&TCP_MAX_REORDERING),
        write: Some(|s| write_u8_minmax(&TCP_MAX_REORDERING, s, 1, i32::MAX as u32)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_frto",
        read: || read_atomic(&TCP_FRTO),
        write: Some(|s| write_u8_minmax(&TCP_FRTO, s, 0, 255)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_thin_linear_timeouts",
        read: || read_atomic(&TCP_THIN_LINEAR_TIMEOUTS),
        write: Some(|s| write_u8_minmax(&TCP_THIN_LINEAR_TIMEOUTS, s, 0, 255)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_rto_min_us",
        read: || read_atomic(&TCP_RTO_MIN_US),
        // `proc_dointvec_minmax` from 1.
        write: Some(|s| write_u8_minmax(&TCP_RTO_MIN_US, s, 1, i32::MAX as u32)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_rto_max_ms",
        read: || read_atomic(&TCP_RTO_MAX_MS),
        // `proc_dointvec_minmax`, one second to `TCP_RTO_MAX_SEC`.
        write: Some(|s| write_u8_minmax(&TCP_RTO_MAX_MS, s, 1_000, 120_000)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_syncookies",
        read: || read_atomic(&TCP_SYNCOOKIES),
        // `proc_dou8vec_minmax` with no extras.
        write: Some(|s| write_u8_minmax(&TCP_SYNCOOKIES, s, 0, 255)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_syn_retries",
        read: || read_atomic(&TCP_SYN_RETRIES),
        // `extra1`/`extra2`: 1..=`MAX_TCP_SYNCNT`.
        write: Some(|s| write_u8_minmax(&TCP_SYN_RETRIES, s, 1, 127)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_abort_on_overflow",
        read: || read_atomic(&TCP_ABORT_ON_OVERFLOW),
        // `proc_dou8vec_minmax` with no extras.
        write: Some(|s| write_u8_minmax(&TCP_ABORT_ON_OVERFLOW, s, 0, 255)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_invalid_ratelimit",
        read: || read_atomic(&TCP_INVALID_RATELIMIT),
        // `proc_dointvec_ms_jiffies`: milliseconds, none of them negative.
        write: Some(|s| write_uint_atomic(&TCP_INVALID_RATELIMIT, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_challenge_ack_limit",
        read: || read_atomic(&TCP_CHALLENGE_ACK_LIMIT),
        write: Some(|s| write_uint_atomic(&TCP_CHALLENGE_ACK_LIMIT, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_window_scaling",
        read: || read_atomic(&TCP_WSCALE),
        // `proc_dou8vec_minmax` with no extras — the full u8 range.
        write: Some(|s| write_u8_minmax(&TCP_WSCALE, s, 0, 255)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_timestamps",
        read: || read_atomic(&TCP_TIMESTAMPS),
        // `proc_dou8vec_minmax` with no extras — the full u8 range.
        write: Some(|s| write_u8_minmax(&TCP_TIMESTAMPS, s, 0, 255)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_sack",
        read: || read_atomic(&TCP_SACK),
        // `proc_dou8vec_minmax` with no extras — the full u8 range.
        write: Some(|s| write_u8_minmax(&TCP_SACK, s, 0, 255)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_ecn",
        read: || read_atomic(&TCP_ECN),
        write: Some(|s| write_atomic(&TCP_ECN, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_no_metrics_save",
        read: || read_atomic(&TCP_NO_METRICS_SAVE),
        write: Some(|s| write_bool_atomic(&TCP_NO_METRICS_SAVE, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_mtu_probing",
        read: || read_atomic(&TCP_MTU_PROBING),
        // `proc_dou8vec_minmax` with no extras — the full u8 range.
        write: Some(|s| write_u8_minmax(&TCP_MTU_PROBING, s, 0, 255)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_limit_output_bytes",
        read: || read_atomic(&TCP_LIMIT_OUTPUT_BYTES),
        write: Some(|s| write_atomic(&TCP_LIMIT_OUTPUT_BYTES, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_moderate_rcvbuf",
        read: || read_atomic(&TCP_MODERATE_RCVBUF),
        write: Some(|s| write_atomic(&TCP_MODERATE_RCVBUF, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_rmem",
        read: || {
            format!(
                "{}\t{}\t{}\n",
                TCP_RMEM_MIN.load(Ordering::Relaxed),
                TCP_RMEM_DEFAULT.load(Ordering::Relaxed),
                TCP_RMEM_MAX.load(Ordering::Relaxed)
            )
        },
        write: Some(|s| {
            let parts: alloc::vec::Vec<&str> = s.split_whitespace().collect();
            if parts.len() != 3 {
                return Err(FsError::InvalidData);
            }
            let mn = parse_u32(parts[0])?;
            let def = parse_u32(parts[1])?;
            let mx = parse_u32(parts[2])?;
            if mn > def || def > mx {
                return Err(FsError::InvalidData);
            }
            TCP_RMEM_MIN.store(mn, Ordering::Relaxed);
            TCP_RMEM_DEFAULT.store(def, Ordering::Relaxed);
            TCP_RMEM_MAX.store(mx, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/tcp_wmem",
        read: || {
            format!(
                "{}\t{}\t{}\n",
                TCP_WMEM_MIN.load(Ordering::Relaxed),
                TCP_WMEM_DEFAULT.load(Ordering::Relaxed),
                TCP_WMEM_MAX.load(Ordering::Relaxed)
            )
        },
        write: Some(|s| {
            let parts: alloc::vec::Vec<&str> = s.split_whitespace().collect();
            if parts.len() != 3 {
                return Err(FsError::InvalidData);
            }
            let mn = parse_u32(parts[0])?;
            let def = parse_u32(parts[1])?;
            let mx = parse_u32(parts[2])?;
            if mn > def || def > mx {
                return Err(FsError::InvalidData);
            }
            TCP_WMEM_MIN.store(mn, Ordering::Relaxed);
            TCP_WMEM_DEFAULT.store(def, Ordering::Relaxed);
            TCP_WMEM_MAX.store(mx, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/udp_rmem_min",
        read: || read_atomic(&UDP_RMEM_MIN),
        write: Some(|s| write_at_least(&UDP_RMEM_MIN, s, 1)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/udp_wmem_min",
        read: || read_atomic(&UDP_WMEM_MIN),
        write: Some(|s| write_at_least(&UDP_WMEM_MIN, s, 1)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/icmp_echo_ignore_all",
        read: || read_atomic(&ICMP_ECHO_IGNORE_ALL),
        write: Some(|s| write_bool_atomic(&ICMP_ECHO_IGNORE_ALL, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/icmp_echo_ignore_broadcasts",
        read: || read_atomic(&ICMP_ECHO_IGNORE_BROADCASTS),
        write: Some(|s| write_bool_atomic(&ICMP_ECHO_IGNORE_BROADCASTS, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/icmp_ratelimit",
        read: || read_atomic(&ICMP_RATELIMIT),
        write: Some(|s| write_atomic(&ICMP_RATELIMIT, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/unix/max_dgram_qlen",
        read: || read_atomic(&UNIX_MAX_DGRAM_QLEN),
        write: Some(|s| write_uint_atomic(&UNIX_MAX_DGRAM_QLEN, s)),
        perms: 0o644,
    });

    // ── net.ipv6 (conf/all/* + global) ──────────────────────────────────

    // conf/all/* and conf/default/*: one entry per key and table.
    macro_rules! ipv6_conf {
        ($all:literal, $default:literal, $key:expr) => {
            register_sysctl(SysctlEntry {
                path: $all,
                read: || read_i32(narf_lib::sysctl::ipv6::all($key)),
                write: Some(|s| {
                    narf_lib::sysctl::ipv6::set_all($key, parse_ipv6_conf($key, s)?);
                    Ok(())
                }),
                perms: 0o644,
            });
            register_sysctl(SysctlEntry {
                path: $default,
                read: || read_i32(narf_lib::sysctl::ipv6::default_value($key)),
                write: Some(|s| {
                    narf_lib::sysctl::ipv6::set_default($key, parse_ipv6_conf($key, s)?);
                    Ok(())
                }),
                perms: 0o644,
            });
        };
    }
    use narf_lib::sysctl::ipv6::Key as V6;
    ipv6_conf!(
        "net/ipv6/conf/all/accept_ra",
        "net/ipv6/conf/default/accept_ra",
        V6::AcceptRa
    );
    ipv6_conf!(
        "net/ipv6/conf/all/autoconf",
        "net/ipv6/conf/default/autoconf",
        V6::Autoconf
    );
    ipv6_conf!(
        "net/ipv6/conf/all/use_tempaddr",
        "net/ipv6/conf/default/use_tempaddr",
        V6::UseTempaddr
    );
    ipv6_conf!(
        "net/ipv6/conf/all/disable_ipv6",
        "net/ipv6/conf/default/disable_ipv6",
        V6::DisableIpv6
    );
    ipv6_conf!(
        "net/ipv6/conf/all/addr_gen_mode",
        "net/ipv6/conf/default/addr_gen_mode",
        V6::AddrGenMode
    );
    ipv6_conf!(
        "net/ipv6/conf/all/hop_limit",
        "net/ipv6/conf/default/hop_limit",
        V6::HopLimit
    );
    ipv6_conf!(
        "net/ipv6/conf/all/mtu",
        "net/ipv6/conf/default/mtu",
        V6::Mtu
    );
    ipv6_conf!(
        "net/ipv6/conf/all/forwarding",
        "net/ipv6/conf/default/forwarding",
        V6::Forwarding
    );
    ipv6_conf!(
        "net/ipv6/conf/all/accept_redirects",
        "net/ipv6/conf/default/accept_redirects",
        V6::AcceptRedirects
    );
    ipv6_conf!(
        "net/ipv6/conf/all/max_addresses",
        "net/ipv6/conf/default/max_addresses",
        V6::MaxAddresses
    );
    ipv6_conf!(
        "net/ipv6/conf/all/accept_dad",
        "net/ipv6/conf/default/accept_dad",
        V6::AcceptDad
    );
    ipv6_conf!(
        "net/ipv6/conf/all/dad_transmits",
        "net/ipv6/conf/default/dad_transmits",
        V6::DadTransmits
    );
    ipv6_conf!(
        "net/ipv6/conf/all/keep_addr_on_down",
        "net/ipv6/conf/default/keep_addr_on_down",
        V6::KeepAddrOnDown
    );
    ipv6_conf!(
        "net/ipv6/conf/all/ignore_routes_with_linkdown",
        "net/ipv6/conf/default/ignore_routes_with_linkdown",
        V6::IgnoreRoutesWithLinkdown
    );
    register_sysctl(SysctlEntry {
        path: "net/ipv6/bindv6only",
        read: || read_atomic(&IPV6_BINDV6ONLY),
        write: Some(|s| write_bool_atomic(&IPV6_BINDV6ONLY, s)),
        perms: 0o644,
    });

    register_sysctl(SysctlEntry {
        path: "net/ipv4/fib_multipath_hash_policy",
        read: || read_atomic(&multipath::IPV4_HASH_POLICY),
        write: Some(|s| write_u8_minmax(&multipath::IPV4_HASH_POLICY, s, 0, 3)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/fib_multipath_hash_fields",
        read: || read_atomic(&multipath::IPV4_HASH_FIELDS),
        write: Some(|s| write_u8_minmax(&multipath::IPV4_HASH_FIELDS, s, 1, multipath::ALL_FIELDS)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/fib_multipath_use_neigh",
        read: || read_atomic(&multipath::IPV4_USE_NEIGH),
        write: Some(|s| write_u8_minmax(&multipath::IPV4_USE_NEIGH, s, 0, 1)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv4/fib_multipath_hash_seed",
        read: || read_atomic(&multipath::HASH_SEED),
        // `proc_douintvec_minmax`.
        write: Some(|s| write_atomic(&multipath::HASH_SEED, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv6/fib_multipath_hash_policy",
        read: || read_atomic(&multipath::IPV6_HASH_POLICY),
        write: Some(|s| write_u8_minmax(&multipath::IPV6_HASH_POLICY, s, 0, 3)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "net/ipv6/fib_multipath_hash_fields",
        read: || read_atomic(&multipath::IPV6_HASH_FIELDS),
        // `proc_douintvec_minmax`.
        write: Some(|s| write_u8_minmax(&multipath::IPV6_HASH_FIELDS, s, 1, multipath::ALL_FIELDS)),
        perms: 0o644,
    });

    // ── net.netfilter (`nf_ct_sysctl_table`) ─────────────────────────────

    use narf_lib::sysctl::conntrack as ct;
    ConntrackSize::register("max", &ct::MAX, write_conntrack_max);
    ConntrackSize::register("buckets", &ct::BUCKETS, write_conntrack_buckets);
    register_proc("sys/net/nf_conntrack_max", Arc::new(HostConntrackMax));
    let host_keys = [
        (
            "core/mem_pcpu_rsv",
            HostKey::AtLeast(&MEM_PCPU_RSV, MEM_PCPU_RSV_MIN),
        ),
        ("ipv4/tcp_mem", HostKey::Pages(&TCP_MEM)),
        ("ipv4/udp_mem", HostKey::Pages(&UDP_MEM)),
        (
            "ipv4/tcp_max_orphans",
            HostKey::AtLeast(&TCP_MAX_ORPHANS, 0),
        ),
    ];
    for (path, key) in host_keys {
        register_proc(&format!("sys/net/{path}"), Arc::new(key));
    }
}

// ── Tests ────────────────────────────────────────────────────────────────

use super::{lookup_registry, ProcNodeSnapshot};
use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_core_somaxconn_default_4096() -> TestResult {
    register_all();
    let snap = lookup_registry(&["sys", "net", "core", "somaxconn"]);
    match snap {
        Some(ProcNodeSnapshot::File(f)) => {
            let v = f.read();
            let s = core::str::from_utf8(&v).unwrap_or("").trim();
            if s == "4096" {
                TestResult::Pass
            } else {
                TestResult::Fail("somaxconn default not 4096")
            }
        }
        _ => TestResult::Fail("somaxconn not found in registry"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_net",
    smoke_core_somaxconn_default_4096
);

fn smoke_core_somaxconn_write_roundtrip() -> TestResult {
    register_all();
    let snap = lookup_registry(&["sys", "net", "core", "somaxconn"]);
    let ok = match snap {
        Some(ProcNodeSnapshot::File(f)) => {
            // Reset first.
            SOMAXCONN.store(4096, Ordering::Relaxed);
            let wr = f.write(b"256\n");
            if wr.is_err() {
                return TestResult::Fail("write returned error");
            }
            let v = f.read();
            let s = core::str::from_utf8(&v).unwrap_or("").trim();
            s == "256"
        }
        _ => return TestResult::Fail("somaxconn not found"),
    };
    SOMAXCONN.store(4096, Ordering::Relaxed);
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("somaxconn round-trip failed")
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_net",
    smoke_core_somaxconn_write_roundtrip
);

fn smoke_ipv4_ip_forward_0_1() -> TestResult {
    register_all();
    IP_FORWARD.store(0, Ordering::Relaxed);
    let snap = lookup_registry(&["sys", "net", "ipv4", "ip_forward"]);
    let ok = match snap {
        Some(ProcNodeSnapshot::File(f)) => {
            let v0 = f.read();
            let s0 = core::str::from_utf8(&v0).unwrap_or("").trim();
            if s0 != "0" {
                return TestResult::Fail("ip_forward default not 0");
            }
            let _ = f.write(b"1\n");
            let v1 = f.read();
            let s1 = core::str::from_utf8(&v1).unwrap_or("").trim();
            s1 == "1"
        }
        _ => return TestResult::Fail("ip_forward not found"),
    };
    IP_FORWARD.store(0, Ordering::Relaxed);
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("ip_forward toggle failed")
    }
}
kernel_test_in!("filesystem/procfs/sys_net", smoke_ipv4_ip_forward_0_1);

fn smoke_ipv4_ip_default_ttl_write_32() -> TestResult {
    register_all();
    IP_DEFAULT_TTL.store(64, Ordering::Relaxed);
    let snap = lookup_registry(&["sys", "net", "ipv4", "ip_default_ttl"]);
    let ok = match snap {
        Some(ProcNodeSnapshot::File(f)) => {
            let _ = f.write(b"32\n");
            let v = f.read();
            let s = core::str::from_utf8(&v).unwrap_or("").trim();
            s == "32"
        }
        _ => return TestResult::Fail("ip_default_ttl not found"),
    };
    IP_DEFAULT_TTL.store(64, Ordering::Relaxed);
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("ip_default_ttl write failed")
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_net",
    smoke_ipv4_ip_default_ttl_write_32
);

fn smoke_tcp_available_congestion_control_has_cubic_reno() -> TestResult {
    register_all();
    let snap = lookup_registry(&["sys", "net", "ipv4", "tcp_available_congestion_control"]);
    match snap {
        Some(ProcNodeSnapshot::File(f)) => {
            let v = f.read();
            let s = core::str::from_utf8(&v).unwrap_or("");
            if s.contains("cubic") && s.contains("reno") && s.contains("bbr") {
                TestResult::Pass
            } else {
                TestResult::Fail("available_congestion_control missing cubic, reno or bbr")
            }
        }
        _ => TestResult::Fail("tcp_available_congestion_control not found"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_net",
    smoke_tcp_available_congestion_control_has_cubic_reno
);

fn smoke_tcp_congestion_control_write_reno() -> TestResult {
    register_all();
    // Reset to cubic.
    write_cstring_16(&TCP_CONG_ALG, "cubic").ok();
    let snap = lookup_registry(&["sys", "net", "ipv4", "tcp_congestion_control"]);
    let ok = match snap {
        Some(ProcNodeSnapshot::File(f)) => {
            let wr = f.write(b"reno\n");
            if wr.is_err() {
                return TestResult::Fail("write reno returned error");
            }
            let v = f.read();
            let s = core::str::from_utf8(&v).unwrap_or("").trim();
            s == "reno"
        }
        _ => return TestResult::Fail("tcp_congestion_control not found"),
    };
    write_cstring_16(&TCP_CONG_ALG, "cubic").ok();
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("congestion control reno write failed")
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_net",
    smoke_tcp_congestion_control_write_reno
);

fn smoke_tcp_congestion_control_write_bogus_invalid_data() -> TestResult {
    register_all();
    let snap = lookup_registry(&["sys", "net", "ipv4", "tcp_congestion_control"]);
    match snap {
        Some(ProcNodeSnapshot::File(f)) => {
            let result = f.write(b"bogus\n");
            if matches!(result, Err(FsError::InvalidData)) {
                TestResult::Pass
            } else {
                TestResult::Fail("bogus cc did not return InvalidData")
            }
        }
        _ => TestResult::Fail("tcp_congestion_control not found"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_net",
    smoke_tcp_congestion_control_write_bogus_invalid_data
);

fn smoke_default_qdisc_honours_fq_codel_and_rejects_unimplemented() -> TestResult {
    register_all();
    // Restore the boot default whatever earlier tests stored.
    narf_lib::sysctl::core::set_default_qdisc("pfifo_fast");
    let snap = lookup_registry(&["sys", "net", "core", "default_qdisc"]);
    match snap {
        Some(ProcNodeSnapshot::File(f)) => {
            let v = f.read();
            if core::str::from_utf8(&v).unwrap_or("").trim() != "pfifo_fast" {
                return TestResult::Fail("default_qdisc is not pfifo_fast");
            }
            // fq_codel is an implemented ethernet qdisc now: the write
            // is accepted and reads back (the datapath graft is
            // fixture-tested in net/txq).
            if f.write(b"fq_codel\n").is_err() {
                return TestResult::Fail("fq_codel write was rejected");
            }
            let v = f.read();
            if core::str::from_utf8(&v).unwrap_or("").trim() != "fq_codel" {
                return TestResult::Fail("fq_codel did not read back");
            }
            // `fq` (EDT pacing) is implemented too and reads back.
            if f.write(b"fq\n").is_err() {
                return TestResult::Fail("fq write was rejected");
            }
            let v = f.read();
            if core::str::from_utf8(&v).unwrap_or("").trim() != "fq" {
                return TestResult::Fail("fq did not read back");
            }
            // Unimplemented names still fail rather than store-and-ignore,
            // and leave the stored value untouched.
            if !matches!(f.write(b"cake\n"), Err(FsError::InvalidData)) {
                return TestResult::Fail("cake write was accepted");
            }
            if f.write(b"pfifo\n").is_err() {
                return TestResult::Fail("pfifo write was rejected");
            }
            narf_lib::sysctl::core::set_default_qdisc("pfifo_fast");
            TestResult::Pass
        }
        _ => TestResult::Fail("default_qdisc not found"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_net",
    smoke_default_qdisc_honours_fq_codel_and_rejects_unimplemented
);

fn smoke_tcp_rmem_returns_3_int_format() -> TestResult {
    register_all();
    let snap = lookup_registry(&["sys", "net", "ipv4", "tcp_rmem"]);
    match snap {
        Some(ProcNodeSnapshot::File(f)) => {
            let v = f.read();
            let s = core::str::from_utf8(&v).unwrap_or("").trim();
            let parts: alloc::vec::Vec<&str> = s.split_whitespace().collect();
            if parts.len() == 3 && parts.iter().all(|p| p.parse::<u32>().is_ok()) {
                TestResult::Pass
            } else {
                TestResult::Fail("tcp_rmem did not return 3-int format")
            }
        }
        _ => TestResult::Fail("tcp_rmem not found"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_net",
    smoke_tcp_rmem_returns_3_int_format
);

fn smoke_icmp_echo_ignore_all_0_1() -> TestResult {
    register_all();
    ICMP_ECHO_IGNORE_ALL.store(0, Ordering::Relaxed);
    let snap = lookup_registry(&["sys", "net", "ipv4", "icmp_echo_ignore_all"]);
    let ok = match snap {
        Some(ProcNodeSnapshot::File(f)) => {
            let v0 = f.read();
            let s0 = core::str::from_utf8(&v0).unwrap_or("").trim();
            if s0 != "0" {
                return TestResult::Fail("icmp_echo_ignore_all default not 0");
            }
            let _ = f.write(b"1\n");
            let v1 = f.read();
            let s1 = core::str::from_utf8(&v1).unwrap_or("").trim();
            s1 == "1"
        }
        _ => return TestResult::Fail("icmp_echo_ignore_all not found"),
    };
    ICMP_ECHO_IGNORE_ALL.store(0, Ordering::Relaxed);
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("icmp_echo_ignore_all toggle failed")
    }
}
kernel_test_in!("filesystem/procfs/sys_net", smoke_icmp_echo_ignore_all_0_1);

fn smoke_ipv6_conf_all_forwarding_0_1() -> TestResult {
    register_all();
    narf_lib::sysctl::ipv6::__reset_for_test();
    let snap = lookup_registry(&["sys", "net", "ipv6", "conf", "all", "forwarding"]);
    let ok = match snap {
        Some(ProcNodeSnapshot::File(f)) => {
            let v0 = f.read();
            let s0 = core::str::from_utf8(&v0).unwrap_or("").trim();
            if s0 != "0" {
                return TestResult::Fail("ipv6 forwarding default not 0");
            }
            let _ = f.write(b"1\n");
            let v1 = f.read();
            let s1 = core::str::from_utf8(&v1).unwrap_or("").trim();
            s1 == "1"
        }
        _ => return TestResult::Fail("ipv6/conf/all/forwarding not found"),
    };
    narf_lib::sysctl::ipv6::__reset_for_test();
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("ipv6 forwarding toggle failed")
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_net",
    smoke_ipv6_conf_all_forwarding_0_1
);

fn smoke_tcp_syn_retries_default_6() -> TestResult {
    register_all();
    let snap = lookup_registry(&["sys", "net", "ipv4", "tcp_syn_retries"]);
    match snap {
        Some(ProcNodeSnapshot::File(f)) => {
            let v = f.read();
            let s = core::str::from_utf8(&v).unwrap_or("").trim();
            if s == "6" {
                TestResult::Pass
            } else {
                TestResult::Fail("tcp_syn_retries default not 6")
            }
        }
        _ => TestResult::Fail("tcp_syn_retries not found"),
    }
}
kernel_test_in!("filesystem/procfs/sys_net", smoke_tcp_syn_retries_default_6);

/// The limits on answers to unacceptable segments have Linux's defaults,
/// take what Linux takes and reach the net stack.
fn smoke_tcp_invalid_segment_limits() -> TestResult {
    use narf_lib::sysctl::ipv4;
    register_all();
    ipv4::__reset_for_test();
    let result = (|| -> Result<(), &'static str> {
        for (name, default) in [
            ("tcp_invalid_ratelimit", "500"),
            ("tcp_challenge_ack_limit", "2147483647"),
        ] {
            let Some(ProcNodeSnapshot::File(f)) = lookup_registry(&["sys", "net", "ipv4", name])
            else {
                return Err("a limit on answers to segments has no sysctl");
            };
            let shows =
                |want: &str| core::str::from_utf8(&f.read()).is_ok_and(|text| text.trim() == want);
            if !shows(default) {
                return Err("a limit on answers to segments has the wrong default");
            }
            if f.write(b"-1\n").is_ok() || f.write(b"2147483648\n").is_ok() || !shows(default) {
                return Err("a limit outside an int was taken");
            }
            if f.write(b"0\n").is_err() || !shows("0") || f.write(b"20\n").is_err() {
                return Err("a limit within an int was refused");
            }
        }
        if ipv4::tcp_invalid_ratelimit_ns() != 20_000_000 {
            return Err("tcp_invalid_ratelimit is not in milliseconds");
        }
        Ok(())
    })();
    ipv4::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_net",
    smoke_tcp_invalid_segment_limits
);

fn smoke_unix_max_dgram_qlen_rw() -> TestResult {
    register_all();
    let snap = lookup_registry(&["sys", "net", "unix", "max_dgram_qlen"]);
    match snap {
        Some(ProcNodeSnapshot::File(f)) => {
            let saved = UNIX_MAX_DGRAM_QLEN.load(Ordering::Relaxed);
            let _ = f.write(b"1024\n");
            let v = f.read();
            UNIX_MAX_DGRAM_QLEN.store(saved, Ordering::Relaxed);
            let s = core::str::from_utf8(&v).unwrap_or("").trim();
            if s == "1024" {
                TestResult::Pass
            } else {
                TestResult::Fail("max_dgram_qlen readback mismatch")
            }
        }
        _ => TestResult::Fail("max_dgram_qlen not found"),
    }
}
kernel_test_in!("filesystem/procfs/sys_net", smoke_unix_max_dgram_qlen_rw);

/// `net_core_table[]`: each socket buffer key takes what a socket may have at
/// least, and no less.
fn smoke_core_socket_buffer_keys_have_a_minimum() -> TestResult {
    register_all();
    for (name, value, min) in [
        ("rmem_default", &RMEM_DEFAULT, SOCK_MIN_RCVBUF),
        ("rmem_max", &RMEM_MAX, SOCK_MIN_RCVBUF),
        ("wmem_default", &WMEM_DEFAULT, SOCK_MIN_SNDBUF),
        ("wmem_max", &WMEM_MAX, SOCK_MIN_SNDBUF),
    ] {
        let Some(ProcNodeSnapshot::File(f)) = lookup_registry(&["sys", "net", "core", name]) else {
            return TestResult::Fail("a socket buffer key is missing");
        };
        let saved = value.load(Ordering::Relaxed);
        let below = f.write(format!("{}\n", min - 1).as_bytes());
        let kept = value.load(Ordering::Relaxed) == saved;
        let least = f.write(format!("{min}\n").as_bytes());
        let taken = value.swap(saved, Ordering::Relaxed) == min;
        if !matches!(below, Err(FsError::InvalidData)) || !kept {
            return TestResult::Fail("a value below the minimum was taken");
        }
        if least.is_err() || !taken {
            return TestResult::Fail("the minimum was refused");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_net",
    smoke_core_socket_buffer_keys_have_a_minimum
);

// ── Per-interface net.ipv4.conf.<dev>.* ─────────────────────────────────
//
// These cannot be `SysctlEntry`s: that struct carries a `&'static str` path
// and zero-argument read/write fns, so an entry has no way to know which
// interface it belongs to. A `ProcFile` implementation can hold the name,
// and `register_proc` takes a runtime path, so the per-device keys are
// registered directly against the procfs registry instead.
//
// Registration is driven from `narf-net`, which is where interfaces appear,
// through a hook installed in `frame::cross_crate_init` — procfs cannot see
// the net stack to enumerate them itself.

/// Which per-interface key a [`DevConfFile`] serves.
#[derive(Copy, Clone, Debug)]
enum DevKey {
    Forwarding,
    SendRedirects,
    RpFilter,
    AcceptLocal,
    SrcValidMark,
    RouteLocalnet,
    LogMartians,
    IgnoreLinkdown,
}

impl DevKey {
    const ALL: [Self; 8] = [
        DevKey::Forwarding,
        DevKey::SendRedirects,
        DevKey::RpFilter,
        DevKey::AcceptLocal,
        DevKey::SrcValidMark,
        DevKey::RouteLocalnet,
        DevKey::LogMartians,
        DevKey::IgnoreLinkdown,
    ];

    fn name(self) -> &'static str {
        match self {
            DevKey::Forwarding => "forwarding",
            DevKey::SendRedirects => "send_redirects",
            DevKey::RpFilter => "rp_filter",
            DevKey::AcceptLocal => "accept_local",
            DevKey::SrcValidMark => "src_valid_mark",
            DevKey::RouteLocalnet => "route_localnet",
            DevKey::LogMartians => "log_martians",
            DevKey::IgnoreLinkdown => "ignore_routes_with_linkdown",
        }
    }

    fn get(self, iface: &str) -> u32 {
        match self {
            DevKey::Forwarding => narf_lib::sysctl::ipv4::device_forwarding_value(iface),
            DevKey::SendRedirects => narf_lib::sysctl::ipv4::device_send_redirects_value(iface),
            DevKey::RpFilter => narf_lib::sysctl::ipv4::device_rp_filter_value(iface),
            DevKey::AcceptLocal => narf_lib::sysctl::ipv4::device_accept_local_value(iface),
            DevKey::SrcValidMark => narf_lib::sysctl::ipv4::device_src_valid_mark_value(iface),
            DevKey::RouteLocalnet => narf_lib::sysctl::ipv4::device_route_localnet_value(iface),
            DevKey::LogMartians => narf_lib::sysctl::ipv4::device_log_martians_value(iface),
            DevKey::IgnoreLinkdown => narf_lib::sysctl::ipv4::device_ignore_linkdown_value(iface),
        }
    }

    fn set(self, iface: &str, v: u32) {
        match self {
            DevKey::Forwarding => narf_lib::sysctl::ipv4::set_device_forwarding(iface, v != 0),
            DevKey::SendRedirects => {
                narf_lib::sysctl::ipv4::set_device_send_redirects(iface, v != 0)
            }
            DevKey::RpFilter => narf_lib::sysctl::ipv4::set_device_rp_filter(iface, v),
            DevKey::AcceptLocal => narf_lib::sysctl::ipv4::set_device_accept_local(iface, v),
            DevKey::SrcValidMark => narf_lib::sysctl::ipv4::set_device_src_valid_mark(iface, v),
            DevKey::RouteLocalnet => narf_lib::sysctl::ipv4::set_device_route_localnet(iface, v),
            DevKey::LogMartians => narf_lib::sysctl::ipv4::set_device_log_martians(iface, v),
            DevKey::IgnoreLinkdown => narf_lib::sysctl::ipv4::set_device_ignore_linkdown(iface, v),
        }
    }
}

/// `grab_header`: the device of an open file may be gone (-ENOENT).
fn device_is_there(iface: &str) -> Result<(), FsError> {
    if narf_lib::sysctl::ipv4::has_device_conf(iface) {
        Ok(())
    } else {
        Err(FsError::NotFound)
    }
}

#[derive(Debug)]
struct DevConfFile {
    iface: alloc::string::String,
    key: DevKey,
}

impl super::ProcFile for DevConfFile {
    fn read(&self) -> alloc::vec::Vec<u8> {
        let v = self.key.get(&self.iface);
        alloc::format!("{v}\n").into_bytes()
    }

    fn writable(&self) -> bool {
        true
    }

    fn write(&self, buf: &[u8]) -> Result<usize, FsError> {
        may_write(Some(&self.iface))?;
        device_is_there(&self.iface)?;
        let s = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
        let v = parse_u32(s.trim())?;
        // `devinet_conf_proc` is `proc_dointvec`: no 0/1 bound here either.
        if v > i32::MAX as u32 {
            return Err(FsError::InvalidData);
        }
        self.key.set(&self.iface, v);
        Ok(buf.len())
    }
}

/// One `/proc/sys/net/ipv6/conf/<iface>/<key>` file.
#[derive(Debug)]
struct Dev6ConfFile {
    iface: alloc::string::String,
    key: narf_lib::sysctl::ipv6::Key,
}

impl super::ProcFile for Dev6ConfFile {
    fn read(&self) -> alloc::vec::Vec<u8> {
        read_i32(narf_lib::sysctl::ipv6::device(&self.iface, self.key)).into_bytes()
    }

    fn writable(&self) -> bool {
        true
    }

    fn write(&self, buf: &[u8]) -> Result<usize, FsError> {
        may_write(Some(&self.iface))?;
        device_is_there(&self.iface)?;
        let s = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
        let v = parse_ipv6_conf(self.key, s)?;
        narf_lib::sysctl::ipv6::set_device(&self.iface, self.key, v);
        Ok(buf.len())
    }
}

fn dev_conf_path(iface: &str, key: DevKey) -> alloc::string::String {
    let k = key.name();
    alloc::format!("sys/net/ipv4/conf/{iface}/{k}")
}

/// The interface `iface` came (`present`) or went: `devinet_sysctl_register` and
/// `addrconf_sysctl_register`, or their `unregister`.
pub fn dev_conf_event(iface: &str, present: bool) {
    if present {
        register_dev_conf(iface);
        return;
    }
    for family in ["ipv4", "ipv6"] {
        super::unregister_proc(&alloc::format!("sys/net/{family}/conf/{iface}"));
    }
    narf_lib::sysctl::ipv4::forget_device_conf(iface);
    narf_lib::sysctl::ipv6::forget_device_conf(iface);
}

/// Publish `/proc/sys/net/ipv4/conf/<iface>/*` and seed the interface's
/// settings from the matching `conf.default` keys.
pub fn register_dev_conf(iface: &str) {
    narf_lib::sysctl::ipv4::init_device_conf(iface);
    // `ipv6_add_dev`: the device's IPv6 conf, seeded from conf.default.
    // Its `mtu` starts at the Ethernet default until the stack sets it.
    narf_lib::sysctl::ipv6::init_device_conf(iface, 1500);
    for key in narf_lib::sysctl::ipv6::Key::ALL {
        let name = key.name();
        super::register_proc(
            &alloc::format!("sys/net/ipv6/conf/{iface}/{name}"),
            alloc::sync::Arc::new(Dev6ConfFile {
                iface: alloc::string::String::from(iface),
                key,
            }),
        );
    }
    for key in DevKey::ALL {
        super::register_proc(
            &dev_conf_path(iface, key),
            alloc::sync::Arc::new(DevConfFile {
                iface: alloc::string::String::from(iface),
                key,
            }),
        );
    }
}

// The per-device conf keys are not `SysctlEntry`s, so they bypass
// `register_all` and the sysctl plumbing entirely. This checks the file
// really lands in the registry and that reading and writing it moves the
// value the forwarding datapath consults.
fn smoke_conf_dev_forwarding_roundtrip() -> TestResult {
    const DEV: &str = "smoke-conf0";
    register_all();
    narf_lib::sysctl::ipv4::__reset_for_test();
    register_dev_conf(DEV);

    let snap = lookup_registry(&["sys", "net", "ipv4", "conf", DEV, "forwarding"]);
    let f = match snap {
        Some(ProcNodeSnapshot::File(f)) => f,
        _ => {
            narf_lib::sysctl::ipv4::__reset_for_test();
            return TestResult::Fail("conf/<dev>/forwarding not registered");
        }
    };

    // Seeded from conf.default, which the reset put at 0.
    let initial = core::str::from_utf8(&f.read()).unwrap_or("").trim() == "0";
    // A write must reach the value the datapath reads, not just the file.
    let _ = f.write(b"1\n");
    let after_write = narf_lib::sysctl::ipv4::device_forwarding(DEV);
    let reads_back = core::str::from_utf8(&f.read()).unwrap_or("").trim() == "1";
    // A global write that does not CHANGE conf.all propagates nothing, so
    // this interface keeps the 1 set above. Linux gates `inet_forward_change`
    // on `*valp != val` the same way, and the distinction matters: otherwise
    // any write to ip_forward would silently erase per-interface settings.
    // conf.all is still 0 here, so writing 0 is that no-op.
    narf_lib::sysctl::ipv4::set_all_forwarding(false);
    let noop_kept = core::str::from_utf8(&f.read()).unwrap_or("").trim() == "1";

    // A write that does change it propagates into every interface, and is
    // visible through this file: 0 → 1 → 0 ends with the interface off,
    // despite having been set to 1 by hand.
    narf_lib::sysctl::ipv4::set_all_forwarding(true);
    narf_lib::sysctl::ipv4::set_all_forwarding(false);
    let after_global = core::str::from_utf8(&f.read()).unwrap_or("").trim() == "0";
    // `devinet_conf_proc` is `proc_dointvec` with no min/max, so a value
    // above 1 is accepted and any non-zero means on. This case used to
    // assert the opposite, which was NARF's behaviour and not Linux's.
    let accepts_two = f.write(b"2\n").is_ok();
    let two_is_on = narf_lib::sysctl::ipv4::device_forwarding(DEV);

    narf_lib::sysctl::ipv4::__reset_for_test();

    if !initial {
        return TestResult::Fail("conf/<dev>/forwarding did not start at conf.default");
    }
    if !after_write {
        return TestResult::Fail("write did not reach device_forwarding()");
    }
    if !reads_back {
        return TestResult::Fail("conf/<dev>/forwarding did not read back 1");
    }
    if !noop_kept {
        return TestResult::Fail("unchanged global write erased the per-device setting");
    }
    if !after_global {
        return TestResult::Fail("global forwarding write not visible per-device");
    }
    if !accepts_two {
        return TestResult::Fail("conf/<dev>/forwarding rejected 2, which Linux accepts");
    }
    if !two_is_on {
        return TestResult::Fail("conf/<dev>/forwarding=2 did not read as enabled");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_net",
    smoke_conf_dev_forwarding_roundtrip
);

/// `unregister_net_sysctl_table`: a file that is still open when its device goes
/// writes nothing, and the next device of the name starts at `conf.default`.
fn smoke_conf_of_a_gone_device_is_not_written() -> TestResult {
    const DEV: &str = "smoke-gone0";
    register_dev_conf(DEV);
    let open = |family| match lookup_registry(&["sys", "net", family, "conf", DEV, "forwarding"]) {
        Some(ProcNodeSnapshot::File(f)) => Some(f),
        _ => None,
    };
    let (Some(v4), Some(v6)) = (open("ipv4"), open("ipv6")) else {
        dev_conf_event(DEV, false);
        return TestResult::Fail("conf/<dev>/forwarding not registered");
    };
    dev_conf_event(DEV, false);
    let refused = [v4, v6].map(|f| matches!(f.write(b"1\n"), Err(FsError::NotFound)));
    let gone = open("ipv4").is_none() && open("ipv6").is_none();
    let kept = narf_lib::sysctl::ipv4::has_device_conf(DEV);
    dev_conf_event(DEV, false);
    if refused != [true, true] || kept {
        return TestResult::Fail("the conf of a device that is gone was written");
    }
    if !gone {
        return TestResult::Fail("the conf files of a device outlived it");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_net",
    smoke_conf_of_a_gone_device_is_not_written
);

// Write validation must match the `proc_handler` Linux gives each key: the
// accepted range, and EINVAL (FsError::InvalidData) outside it.
//
// The bound is not 0..=1 just because a key reads like a boolean.
// `proc_dou8vec_minmax` defaults to 0..=255 when the ctl_table carries no
// extras, which is why `tcp_timestamps=2` -- "on, without the random
// per-connection offset" -- is a setting real systems use. NARF used to
// answer EINVAL for it.
fn smoke_sysctl_write_ranges_match_linux() -> TestResult {
    register_all();

    let write = |path: &[&str], v: &[u8]| -> Option<bool> {
        match lookup_registry(path) {
            Some(ProcNodeSnapshot::File(f)) => Some(f.write(v).is_ok()),
            _ => None,
        }
    };

    // ip_default_ttl: proc_dou8vec_minmax, ip_ttl_min=1, ip_ttl_max=255.
    let ttl = ["sys", "net", "ipv4", "ip_default_ttl"];
    let ttl_zero = write(&ttl, b"0\n");
    let ttl_big = write(&ttl, b"256\n");
    let ttl_ok = write(&ttl, b"255\n");
    let _ = write(&ttl, b"64\n");

    // tcp_timestamps: proc_dou8vec_minmax with no extras → 0..=255.
    let ts = ["sys", "net", "ipv4", "tcp_timestamps"];
    let ts_two = write(&ts, b"2\n");
    let ts_big = write(&ts, b"256\n");
    let _ = write(&ts, b"1\n");

    // icmp_echo_ignore_all: extras are SYSCTL_ZERO/SYSCTL_ONE → 0..=1.
    let ig = ["sys", "net", "ipv4", "icmp_echo_ignore_all"];
    let ig_two = write(&ig, b"2\n");
    let ig_one = write(&ig, b"1\n");
    let _ = write(&ig, b"0\n");

    // Malformed input is EINVAL everywhere.
    let junk = write(&ttl, b"banana\n");

    if ttl_zero != Some(false) {
        return TestResult::Fail("ip_default_ttl accepted 0; Linux bounds it at 1");
    }
    if ttl_big != Some(false) {
        return TestResult::Fail("ip_default_ttl accepted 256");
    }
    if ttl_ok != Some(true) {
        return TestResult::Fail("ip_default_ttl rejected 255");
    }
    if ts_two != Some(true) {
        return TestResult::Fail("tcp_timestamps rejected 2, which Linux accepts");
    }
    if ts_big != Some(false) {
        return TestResult::Fail("tcp_timestamps accepted 256");
    }
    if ig_two != Some(false) {
        return TestResult::Fail("icmp_echo_ignore_all accepted 2; Linux bounds it at 1");
    }
    if ig_one != Some(true) {
        return TestResult::Fail("icmp_echo_ignore_all rejected 1");
    }
    if junk != Some(false) {
        return TestResult::Fail("a non-numeric sysctl write was accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_net",
    smoke_sysctl_write_ranges_match_linux
);

/// Verify that `register_all()` publishes `/proc/sys/net/ipv4/conf/default/forwarding`,
/// `/proc/sys/net/ipv4/conf/all/forwarding`, and `/proc/sys/net/core/netdev_max_backlog`.
/// Without these, NetworkManager reports "can't read default forwarding value" and
/// systemd-sysctl fails to apply netdev_max_backlog on boot.
fn smoke_default_and_core_sysctls_registered() -> TestResult {
    register_all();
    let default_fwd = lookup_registry(&["sys", "net", "ipv4", "conf", "default", "forwarding"]);
    if !matches!(default_fwd, Some(ProcNodeSnapshot::File(_))) {
        return TestResult::Fail("/proc/sys/net/ipv4/conf/default/forwarding not registered");
    }
    let all_fwd = lookup_registry(&["sys", "net", "ipv4", "conf", "all", "forwarding"]);
    if !matches!(all_fwd, Some(ProcNodeSnapshot::File(_))) {
        return TestResult::Fail("/proc/sys/net/ipv4/conf/all/forwarding not registered");
    }
    let netdev_max = lookup_registry(&["sys", "net", "core", "netdev_max_backlog"]);
    if !matches!(netdev_max, Some(ProcNodeSnapshot::File(_))) {
        return TestResult::Fail("/proc/sys/net/core/netdev_max_backlog not registered");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_net",
    smoke_default_and_core_sysctls_registered
);

/// `net.core.{r,w}mem_default` reach the sockets that take them, and are
/// refused where a socket may not have so little.
fn smoke_core_mem_defaults_reach_sockets() -> TestResult {
    register_all();
    for (name, value, too_small, least) in [
        (
            "rmem_default",
            rmem_default as fn() -> usize,
            b"2303\n",
            b"2304\n",
        ),
        (
            "wmem_default",
            wmem_default as fn() -> usize,
            b"4607\n",
            b"4608\n",
        ),
    ] {
        let Some(ProcNodeSnapshot::File(file)) = lookup_registry(&["sys", "net", "core", name])
        else {
            return TestResult::Fail("net.core.{r,w}mem_default not registered");
        };
        let before = file.read();
        let raised = file.write(b"300000\n").is_ok() && value() == 300_000;
        let bounded =
            file.write(too_small).is_err() && value() == 300_000 && file.write(least).is_ok();
        let restored = file.write(&before).is_ok();
        if !raised || !bounded || !restored {
            return TestResult::Fail("a socket's default buffer did not follow the sysctl");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_net",
    smoke_core_mem_defaults_reach_sockets
);

/// `net.ipv6.conf.{all,default,<dev>}` carries the keys NetworkManager
/// writes for a managed device, each reaching the value the IPv6 stack
/// reads, with the key's write bounds.
fn smoke_ipv6_conf_device_keys_reach_the_stack() -> TestResult {
    use narf_lib::sysctl::ipv6::{self, Key};
    const DEV: &str = "smoke-conf6";
    register_all();
    ipv6::__reset_for_test();
    register_dev_conf(DEV);
    let file = |dev: &str, key: Key| match lookup_registry(&[
        "sys",
        "net",
        "ipv6",
        "conf",
        dev,
        key.name(),
    ]) {
        Some(ProcNodeSnapshot::File(f)) => Some(f),
        _ => None,
    };
    for dev in ["all", "default", DEV] {
        for key in Key::ALL {
            if file(dev, key).is_none() {
                ipv6::__reset_for_test();
                return TestResult::Fail("an ipv6 conf key is not registered");
            }
        }
    }
    let Some(accept_ra) = file(DEV, Key::AcceptRa) else {
        return TestResult::Fail("conf/<dev>/accept_ra is not registered");
    };
    let starts_on = core::str::from_utf8(&accept_ra.read()).unwrap_or("").trim() == "1";
    let _ = accept_ra.write(b"0\n");
    let reached = !ipv6::accept_ra(DEV);
    let gen_mode = file(DEV, Key::AddrGenMode).map(|f| (f.write(b"1\n"), f.write(b"4\n")));
    let hop = file(DEV, Key::HopLimit).map(|f| f.write(b"0\n").is_err());
    let all_off = file("all", Key::DisableIpv6).map(|f| f.write(b"1\n").is_ok());
    let propagated = ipv6::device(DEV, Key::DisableIpv6) == 1;
    ipv6::__reset_for_test();
    if !starts_on {
        return TestResult::Fail("conf/<dev>/accept_ra did not start at conf.default (1)");
    }
    if !reached {
        return TestResult::Fail("writing conf/<dev>/accept_ra did not reach the IPv6 stack");
    }
    if !matches!(gen_mode, Some((Ok(_), Err(_)))) {
        return TestResult::Fail("addr_gen_mode does not take 0..=3 only");
    }
    if hop != Some(true) {
        return TestResult::Fail("hop_limit accepted 0");
    }
    if all_off != Some(true) || !propagated {
        return TestResult::Fail("conf/all/disable_ipv6 did not reach the device");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys-net-ipv6-conf",
    smoke_ipv6_conf_device_keys_reach_the_stack
);

/// The connection-tracking keys of the host are what tracking reads, refuse what
/// Linux refuses, and are only read in another network namespace.
fn smoke_conntrack_keys() -> TestResult {
    use narf_lib::sysctl::conntrack as ct;
    register_all();
    let file = |path: &[&str]| match lookup_registry(path) {
        Some(ProcNodeSnapshot::File(f)) => Some(f),
        _ => None,
    };
    let Some(max) = file(&["sys", "net", "netfilter", "nf_conntrack_max"]) else {
        return TestResult::Fail("nf_conntrack_max is missing");
    };
    let before = ct::MAX.load(Ordering::Relaxed);
    let written = max.write(b"1\n").is_ok() && max.write(b"4294967295\n").is_err();
    let read = max.read();
    ct::MAX.store(before, Ordering::Relaxed);
    if !written || read != b"1\n" {
        return TestResult::Fail("nf_conntrack_max does not take what it should");
    }
    let Some(max) = file(&["sys", "net", "nf_conntrack_max"]) else {
        return TestResult::Fail("net.nf_conntrack_max is missing");
    };
    if max.write(b"0\n").is_ok() || max.read() != read_atomic(&ct::MAX).into_bytes() {
        return TestResult::Fail("net.nf_conntrack_max is not nf_conntrack_max");
    }
    let Some(buckets) = file(&["sys", "net", "netfilter", "nf_conntrack_buckets"]) else {
        return TestResult::Fail("nf_conntrack_buckets is missing");
    };
    let before = ct::BUCKETS.load(Ordering::Relaxed);
    let written = buckets.write(b"513\n").is_ok() && buckets.write(b"0\n").is_err();
    let read = buckets.read();
    ct::BUCKETS.store(before, Ordering::Relaxed);
    if !written || read != b"1024\n" {
        return TestResult::Fail("nf_conntrack_buckets is not in whole pages");
    }
    let elsewhere = ConntrackSize {
        value: &ct::MAX,
        write: write_conntrack_max,
        namespace: Some(0x7566_7901),
    };
    let refused = matches!(elsewhere.write(b"5\n"), Err(FsError::ReadOnly));
    if !refused || elsewhere.perms() != 0o444 {
        return TestResult::Fail("a namespace may change the size of every table");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs/sys_net", smoke_conntrack_keys);
