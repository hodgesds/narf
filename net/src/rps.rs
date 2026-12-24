// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Receive Packet Steering and Receive Flow Steering: Linux
//! `net/core/dev.c` (`get_rps_cpu`, `set_rps_cpu`, `enqueue_to_backlog`,
//! `process_backlog`, `netif_receive_skb_internal`),
//! `net/core/net-sysfs.c` (`store_rps_map`, `show_rps_map`,
//! `store_rps_dev_flow_table_cnt`), `net/core/sysctl_net_core.c`
//! (`rps_sock_flow_sysctl`), `include/net/rps.h` (`rps_record_sock_flow`,
//! `sock_rps_record_flow_hash`) and the flow hash of
//! `net/core/flow_dissector.c` (`skb_get_hash`, `__skb_get_hash`,
//! `__skb_get_hash_symmetric`).
//!
//! * Each `(device, RX queue)` has an `rps_map` (the CPUs of
//!   `queues/rx-<n>/rps_cpus` that are online) and an `rps_dev_flow` table
//!   (`rps_flow_cnt` entries, a power of two, at least 2). The global
//!   `rps_sock_flow_table` has `rps_sock_flow_entries` entries.
//! * `rps_needed` counts the maps and the global table: while it is zero
//!   the receive path does nothing here.
//! * [`get_rps_cpu`]: the queue the driver recorded (an index past
//!   `real_num_rx_queues` stops), nothing to do without a map or flow table,
//!   the hash (`skb_get_hash`: a driver L4 hash as given, anything else
//!   recomputed over the flow keys, 0 stops), RFS when both tables exist (the
//!   CPU that last ran `recvmsg` for the flow, switched to only once the old
//!   CPU's backlog passed the flow's last packet), else the map
//!   (`reciprocal_scale(hash, len)`), an offline CPU stopping.
//! * [`enqueue_to_backlog`]: the CPU's backlog queue (`netdev_max_backlog`
//!   deep, a device that is not running drops), processed by that CPU's
//!   backlog task (`process_backlog`: the receive core without RPS).
//!
//! * [`skb_flow_limit`]: with `flow_limit_cpu_bitmap` set for the enqueueing
//!   CPU, a flow holding more than half of the last `FLOW_LIMIT_HISTORY`
//!   enqueues is dropped once the target backlog is half full.
//! * Accelerated RFS (`CONFIG_RFS_ACCEL`): a driver that registers
//!   [`RxFlowSteer`] (`dev->rx_cpu_rmap` + `ndo_rx_flow_steer`) and has
//!   `NETIF_F_NTUPLE` on gets a hardware filter steering a flow to the RX
//!   queue nearest the CPU RFS picked (`set_rps_cpu`), and expires filters
//!   with [`rps_may_expire_flow`].
//! * `rps_default_mask` (per namespace) seeds the map of every RX queue
//!   created afterwards ([`rx_queue_default_mask`], `rx_queue_add_kobject`);
//!   [`netif_set_real_num_rx_queues`] drops the state of queues a channel
//!   change removed (`rx_queue_release`).
//!
//! NARF has no per-CPU softirq: the backlog of a CPU is drained by a task
//! pinned to it in softirq work class (the pump spec `napi::rx_pump_spec`),
//! woken on the first frame of an empty queue (`napi_schedule_rps`). No
//! scheduler-core change is involved.

extern crate alloc;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use core::task::Waker;

use narf_lib::cpumask::{CpuMask, CPU_MASK_WORDS};
use narf_lib::sync::IrqSafeSpinLock;

use crate::iface::NetIfaceSnapshot;

/// `RPS_NO_CPU`.
pub const RPS_NO_CPU: u32 = 0xffff;
/// `netdev_max_backlog` default (`net.core.netdev_max_backlog`).
pub const NETDEV_MAX_BACKLOG: usize = 1000;
/// `GOLDEN_RATIO_32` (include/linux/hash.h).
const GOLDEN_RATIO_32: u32 = 0x61C8_8647;

const EINVAL: i32 = 22;
const EOVERFLOW: i32 = 75;

const MAX_CPUS: usize = narf_lib::percpu::MAX_CPUS;

/// `hash_32(val, bits)`.
fn hash_32(val: u32, bits: u32) -> u32 {
    if bits == 0 {
        return 0;
    }
    val.wrapping_mul(GOLDEN_RATIO_32) >> (32 - bits)
}

/// `reciprocal_scale(val, ep_ro)`.
pub fn reciprocal_scale(val: u32, ep_ro: u32) -> u32 {
    ((u64::from(val) * u64::from(ep_ro)) >> 32) as u32
}

/// `nr_cpu_ids`.
pub(crate) fn nr_cpu_ids() -> u32 {
    narf_lib::smp::cpu_count().clamp(1, MAX_CPUS as u32)
}

/// `cpu_online`.
fn cpu_online(cpu: u32) -> bool {
    (cpu as usize) < MAX_CPUS && narf_lib::smp::is_online(cpu)
}

/// `net_hotdata.rps_cpu_mask`: `roundup_pow_of_two(nr_cpu_ids) - 1`.
fn rps_cpu_mask() -> u32 {
    nr_cpu_ids().next_power_of_two() - 1
}

// ── Flow hash (`skb_get_hash`) ──────────────────────────────────────────

/// The `struct flow_keys` fields the hash covers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FlowKeys {
    n_proto: u16,
    ip_proto: u8,
    /// 0 none, 4 IPv4, 6 IPv6 (`control.addr_type`).
    addr_type: u8,
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    /// `FLOW_DIS_IS_FRAGMENT` without first fragment: no ports.
    has_ports: bool,
    /// The IPv6 flow label (`FLOW_DISSECTOR_F_STOP_AT_FLOW_LABEL` stops
    /// there when non-zero).
    flow_label: u32,
}

/// `__skb_flow_dissect` over an Ethernet payload starting at `net_off`
/// with `protocol` (host order): VLAN tags, IPv4 / IPv6 and the ports of
/// TCP / UDP / SCTP / UDP-Lite / DCCP. `stop_at_label`:
/// `FLOW_DISSECTOR_F_STOP_AT_FLOW_LABEL`.
fn flow_dissect(frame: &[u8], net_off: usize, protocol: u16, stop_at_label: bool) -> FlowKeys {
    let mut k = FlowKeys::default();
    let mut off = net_off;
    let mut proto = protocol;
    let mut depth = 0;
    while matches!(proto, 0x8100 | 0x88a8) && depth < 8 {
        let Some(tag) = frame.get(off..off + 4) else {
            return k;
        };
        proto = u16::from_be_bytes([tag[2], tag[3]]);
        off += 4;
        depth += 1;
    }
    k.n_proto = proto;
    let l4_off;
    match proto {
        0x0800 => {
            let Some(ip) = frame.get(off..off + 20) else {
                return k;
            };
            let ihl = usize::from(ip[0] & 0x0f) * 4;
            if ip[0] >> 4 != 4 || ihl < 20 {
                return k;
            }
            k.addr_type = 4;
            k.src[..4].copy_from_slice(&ip[12..16]);
            k.dst[..4].copy_from_slice(&ip[16..20]);
            k.ip_proto = ip[9];
            let frag = u16::from_be_bytes([ip[6], ip[7]]);
            // `ip_is_fragment`: only the first fragment carries ports, and
            // the dissector stops at a fragment unless asked otherwise.
            if frag & 0x3fff != 0 {
                return k;
            }
            l4_off = off + ihl;
        }
        0x86dd => {
            let Some(ip) = frame.get(off..off + 40) else {
                return k;
            };
            if ip[0] >> 4 != 6 {
                return k;
            }
            k.addr_type = 6;
            k.src.copy_from_slice(&ip[8..24]);
            k.dst.copy_from_slice(&ip[24..40]);
            k.ip_proto = ip[6];
            k.flow_label = u32::from_be_bytes([0, ip[1] & 0x0f, ip[2], ip[3]]);
            if stop_at_label && k.flow_label != 0 {
                return k;
            }
            l4_off = off + 40;
        }
        _ => return k,
    }
    // TCP, UDP, DCCP, SCTP, UDP-Lite: ports at the start of the header.
    if matches!(k.ip_proto, 6 | 17 | 33 | 132 | 136) {
        if let Some(p) = frame.get(l4_off..l4_off + 4) {
            k.sport = u16::from_be_bytes([p[0], p[1]]);
            k.dport = u16::from_be_bytes([p[2], p[3]]);
            k.has_ports = true;
        }
    }
    k
}

/// `hashrnd`: the boot-random siphash key (`net_get_random_once`).
fn hashrnd() -> [u64; 2] {
    static KEY: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
    static READY: AtomicBool = AtomicBool::new(false);
    if !READY.load(Ordering::Acquire) {
        let mut b = [0u8; 16];
        crate::ip_output::get_random_bytes(&mut b);
        let k0 = u64::from_le_bytes(b[..8].try_into().unwrap());
        let k1 = u64::from_le_bytes(b[8..].try_into().unwrap());
        if KEY[0]
            .compare_exchange(0, k0 | 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            KEY[1].store(k1, Ordering::Release);
        }
        READY.store(true, Ordering::Release);
    }
    [
        KEY[0].load(Ordering::Acquire),
        KEY[1].load(Ordering::Acquire),
    ]
}

/// `__flow_hash_from_keys`: `__flow_hash_consistentify` (the lower
/// address and port first, so both directions hash alike), siphash over
/// the keys, 0 mapped to 1.
fn flow_hash_from_keys(mut k: FlowKeys) -> u32 {
    let alen = match k.addr_type {
        4 => 4,
        6 => 16,
        _ => 0,
    };
    if alen != 0 {
        if k.dst[..alen] < k.src[..alen] {
            core::mem::swap(&mut k.src, &mut k.dst);
        }
        if k.dport < k.sport {
            core::mem::swap(&mut k.sport, &mut k.dport);
        }
    }
    let mut words = Vec::with_capacity(6);
    words.push(
        u64::from(k.n_proto)
            | u64::from(k.ip_proto) << 16
            | u64::from(k.addr_type) << 24
            | u64::from(k.sport) << 32
            | u64::from(k.dport) << 48,
    );
    words.push(u64::from(k.flow_label));
    for chunk in k.src[..alen].chunks(8).chain(k.dst[..alen].chunks(8)) {
        let mut w = [0u8; 8];
        w[..chunk.len()].copy_from_slice(chunk);
        words.push(u64::from_le_bytes(w));
    }
    let hash = crate::ip_output::siphash24(&hashrnd(), &words) as u32;
    if hash == 0 {
        1
    } else {
        hash
    }
}

/// `skb_get_hash`: a driver hash of type L4 (`skb->l4_hash`) is used as
/// given; anything else (none, L2, L3) is recomputed in software over the
/// flow keys (`__skb_get_hash`). Returns the hash and whether it is an L4
/// hash (`skb->l4_hash` after the call).
pub fn skb_get_hash(skb: &crate::rx_core::RxSkb<'_>) -> (u32, bool) {
    if skb.meta.l4_hash() && skb.meta.rx_hash != 0 {
        return (skb.meta.rx_hash, true);
    }
    let k = flow_dissect(&skb.frame, skb.net_off, skb.protocol, true);
    (flow_hash_from_keys(k), k.has_ports)
}

/// `__skb_get_hash_symmetric`: the software flow hash, never the driver's
/// (`flow_keys_dissector_symmetric`).
pub fn skb_get_hash_symmetric(frame: &[u8], net_off: usize, protocol: u16) -> u32 {
    let mut k = flow_dissect(frame, net_off, protocol, false);
    k.flow_label = 0;
    flow_hash_from_keys(k)
}

// ── Tables ──────────────────────────────────────────────────────────────

/// `RPS_NO_FILTER`: no hardware filter steers the flow.
pub const RPS_NO_FILTER: u16 = 0xffff;

/// `struct rps_dev_flow`.
#[derive(Clone, Copy, Debug)]
struct RpsDevFlow {
    cpu: u32,
    /// The accelerated-RFS filter id `ndo_rx_flow_steer` returned.
    filter: u16,
    last_qtail: u32,
    /// The flow's hash while a filter is installed (`CONFIG_RFS_ACCEL`).
    hash: u32,
}

impl RpsDevFlow {
    const EMPTY: Self = Self {
        cpu: RPS_NO_CPU,
        filter: RPS_NO_FILTER,
        last_qtail: 0,
        hash: 0,
    };
}

/// `struct netdev_rx_queue`'s RPS half.
#[derive(Debug, Default)]
struct RxQueue {
    /// `rps_map->cpus`.
    map: Option<Vec<u32>>,
    /// `rps_flow_table` (length a power of two).
    flows: Option<Vec<RpsDevFlow>>,
}

static QUEUES: IrqSafeSpinLock<BTreeMap<(u32, u16), RxQueue>> =
    IrqSafeSpinLock::new(BTreeMap::new());
/// `rps_sock_flow_table->ents` (length a power of two); `None` = no table.
static SOCK_FLOW: IrqSafeSpinLock<Option<Vec<u32>>> = IrqSafeSpinLock::new(None);
/// `rps_needed`: maps installed plus the global table.
static RPS_NEEDED: AtomicUsize = AtomicUsize::new(0);
/// `rfs_needed`: the global table is installed.
static RFS_NEEDED: AtomicBool = AtomicBool::new(false);

/// Whether RPS can steer anything (`static_branch_unlikely(&rps_needed)`).
pub fn rps_needed() -> bool {
    RPS_NEEDED.load(Ordering::Acquire) != 0
}

/// Whether the global socket flow table exists (`rfs_needed`).
pub fn rfs_needed() -> bool {
    RFS_NEEDED.load(Ordering::Relaxed)
}

/// The number of RX queues of `dev` (`real_num_rx_queues`): the driver's
/// channel count, 1 without one.
pub fn real_num_rx_queues(dev: &str) -> u16 {
    crate::nic::with_control(dev, |d| d.settings().map(|s| s.channels.max(1))).unwrap_or(1)
}

/// `bitmap_parse` into a CPU mask of `nbits` bits.
pub(crate) fn bitmap_parse(s: &str, nbits: u32) -> Result<CpuMask, i32> {
    let s = s.split('\n').next().unwrap_or("");
    let chunks: Vec<&str> = s.split(',').collect();
    let max_chunks = nbits.div_ceil(32) as usize;
    let mut words = [0u64; CPU_MASK_WORDS];
    let mut used = 0usize;
    for chunk in chunks.iter().rev() {
        let digits: String = chunk.chars().filter(|c| !c.is_whitespace()).collect();
        if digits.is_empty() {
            continue;
        }
        if digits.chars().any(|c| !c.is_ascii_hexdigit()) {
            return Err(EINVAL);
        }
        if digits.len() > 8 {
            return Err(EOVERFLOW);
        }
        if used >= max_chunks {
            return Err(EOVERFLOW);
        }
        let v = u32::from_str_radix(&digits, 16).map_err(|_| EINVAL)?;
        if used < CPU_MASK_WORDS * 2 {
            words[used / 2] |= u64::from(v) << (32 * (used % 2));
        } else if v != 0 {
            return Err(EOVERFLOW);
        }
        used += 1;
    }
    let valid = CpuMask::first_n(nbits as usize);
    if words.iter().zip(valid.words()).any(|(w, v)| w & !v != 0) {
        return Err(EOVERFLOW);
    }
    Ok(CpuMask::from_words(words))
}

/// `"%*pb\n"` of a CPU mask over `nr_cpu_ids` bits: hex digits, a comma
/// every 32 bits.
fn bitmap_print(mask: &CpuMask) -> String {
    bitmap_print_n(mask, nr_cpu_ids())
}

/// `"%*pb\n"` of a bitmap over `nbits` bits (the `xps_rxqs` form,
/// whose width is the RX queue count, not `nr_cpu_ids`).
pub(crate) fn bitmap_print_n(mask: &CpuMask, nbits: u32) -> String {
    alloc::format!("{}\n", mask.hex(nbits as usize))
}

/// `show_rps_map` for `queues/rx-<queue>/rps_cpus` of device `ifindex`.
pub fn show_rps_map(ifindex: u32, queue: u16) -> String {
    let mask = QUEUES
        .lock()
        .get(&(ifindex, queue))
        .and_then(|q| q.map.as_ref())
        .map_or(CpuMask::EMPTY, |cpus| {
            cpus.iter().map(|&c| c as usize).collect()
        });
    bitmap_print(&mask)
}

/// `store_rps_map` (`netdev_rx_queue_set_rps_mask`): the online CPUs of
/// the mask in order; an empty result removes the map. The caller checks
/// CAP_NET_ADMIN (`-EPERM`).
pub fn store_rps_map(ifindex: u32, queue: u16, buf: &str) -> Result<(), i32> {
    // `rps_cpumask_housekeeping`: NARF isolates no CPUs (no `isolcpus` /
    // `nohz_full` housekeeping masks), so the mask is kept as parsed.
    let mask = bitmap_parse(buf, nr_cpu_ids())?;
    netdev_rx_queue_set_rps_mask(ifindex, queue, &mask);
    Ok(())
}

/// `netdev_rx_queue_set_rps_mask`: the online CPUs of `mask` in order; an
/// empty result removes the map.
fn netdev_rx_queue_set_rps_mask(ifindex: u32, queue: u16, mask: &CpuMask) {
    let cpus: Vec<u32> = mask
        .iter()
        .map(|c| c as u32)
        .filter(|&c| cpu_online(c))
        .collect();
    let map = (!cpus.is_empty()).then_some(cpus);
    let mut g = QUEUES.lock();
    let q = g.entry((ifindex, queue)).or_default();
    let had = q.map.is_some();
    let has = map.is_some();
    q.map = map;
    if has && !had {
        RPS_NEEDED.fetch_add(1, Ordering::AcqRel);
    } else if had && !has {
        RPS_NEEDED.fetch_sub(1, Ordering::AcqRel);
    }
}

/// `show_rps_dev_flow_table_cnt`.
pub fn show_rps_flow_cnt(ifindex: u32, queue: u16) -> String {
    let n = QUEUES
        .lock()
        .get(&(ifindex, queue))
        .and_then(|q| q.flows.as_ref())
        .map_or(0, |f| f.len());
    alloc::format!("{n}\n")
}

/// `store_rps_dev_flow_table_cnt`: `kstrtoul(buf, 0)` (decimal, `0x` hex,
/// `0` octal), rounded up to a power of two, at least 2 entries
/// (`-EINVAL` for 1), 0 removes the table.
pub fn store_rps_flow_cnt(ifindex: u32, queue: u16, buf: &str) -> Result<(), i32> {
    let count = kstrtoul(buf)?;
    let table = if count == 0 {
        None
    } else {
        let mut mask = count - 1;
        while (mask | (mask >> 1)) != mask {
            mask |= mask >> 1;
        }
        if mask == 0 {
            return Err(EINVAL);
        }
        // `mask > (INT_MAX / sizeof(*table) - 1)`.
        if mask > (i32::MAX as u64 / 8 - 1) {
            return Err(EINVAL);
        }
        Some(alloc::vec![RpsDevFlow::EMPTY; (mask + 1) as usize])
    };
    QUEUES.lock().entry((ifindex, queue)).or_default().flows = table;
    Ok(())
}

/// `kstrtoul(s, 0, &v)` with the trailing newline sysfs leaves.
pub(crate) fn kstrtoul(s: &str) -> Result<u64, i32> {
    let s = s.strip_suffix('\n').unwrap_or(s);
    let s = s.strip_prefix('+').unwrap_or(s);
    let (digits, radix) = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (h, 16)
    } else if s.len() > 1 && s.starts_with('0') {
        (&s[1..], 8)
    } else {
        (s, 10)
    };
    if digits.is_empty() {
        return Err(EINVAL);
    }
    u64::from_str_radix(digits, radix).map_err(|_| {
        if digits.chars().all(|c| c.is_digit(radix)) {
            34 // ERANGE
        } else {
            EINVAL
        }
    })
}

/// `/proc/sys/net/core/rps_sock_flow_entries` read: the table size, 0
/// without one.
pub fn sock_flow_entries() -> u32 {
    SOCK_FLOW.lock().as_ref().map_or(0, |t| t.len() as u32)
}

/// `rps_sock_flow_sysctl` write: above `1 << 29` is `-EINVAL`; else
/// rounded up to a power of two, every entry `RPS_NO_CPU` (also when the
/// size did not change); 0 removes the table.
pub fn set_sock_flow_entries(size: i64) -> Result<(), i32> {
    // `proc_dointvec` into an unsigned int: a negative value is huge.
    let size = size as u32;
    let mut g = SOCK_FLOW.lock();
    let had = g.is_some();
    if size == 0 {
        *g = None;
    } else {
        if size > 1 << 29 {
            return Err(EINVAL);
        }
        *g = Some(alloc::vec![RPS_NO_CPU; size.next_power_of_two() as usize]);
    }
    let has = g.is_some();
    drop(g);
    if has && !had {
        RPS_NEEDED.fetch_add(1, Ordering::AcqRel);
        RFS_NEEDED.store(true, Ordering::Release);
    } else if had && !has {
        RPS_NEEDED.fetch_sub(1, Ordering::AcqRel);
        RFS_NEEDED.store(false, Ordering::Release);
    }
    Ok(())
}

/// `sock_rps_record_flow_hash` / `rps_record_sock_flow`: the flow `hash`
/// was last read by a socket on the current CPU.
pub fn sock_rps_record_flow_hash(hash: u32) {
    if hash == 0 || !RFS_NEEDED.load(Ordering::Acquire) {
        return;
    }
    let cpu = narf_lib::percpu::current_cpu() as u32;
    let mut g = SOCK_FLOW.lock();
    if let Some(table) = g.as_mut() {
        let index = (hash as usize) & (table.len() - 1);
        let val = (hash & !rps_cpu_mask()) | cpu;
        if table[index] != val {
            table[index] = val;
        }
    }
}

/// `_sock_rps_delete_flow`: forget the flow `hash`.
pub fn sock_rps_delete_flow(hash: u32) {
    if hash == 0 {
        return;
    }
    if let Some(table) = SOCK_FLOW.lock().as_mut() {
        let index = (hash as usize) & (table.len() - 1);
        table[index] = RPS_NO_CPU;
    }
}

// ── RX queue lifetime (`rx_queue_add_kobject` / `rx_queue_release`) ─────

/// `net->core.rps_default_mask` per namespace (`None` = never written).
static DEFAULT_MASK: IrqSafeSpinLock<BTreeMap<u64, CpuMask>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// `/proc/sys/net/core/rps_default_mask` read (`dump_cpumask` of the mask,
/// or `cpu_none_mask` before one was written).
pub fn show_rps_default_mask(net_ns_id: u64) -> String {
    bitmap_print(
        &DEFAULT_MASK
            .lock()
            .get(&net_ns_id)
            .copied()
            .unwrap_or_default(),
    )
}

/// `rps_default_mask_sysctl` write: `cpumask_parse` (`EINVAL` / `EOVERFLOW`
/// as `bitmap_parse`), then `rps_cpumask_housekeeping` (NARF has no
/// isolated CPUs, so a non-empty mask stays as given).
pub fn store_rps_default_mask(net_ns_id: u64, buf: &str) -> Result<(), i32> {
    let mask = bitmap_parse(buf, nr_cpu_ids())?;
    DEFAULT_MASK.lock().insert(net_ns_id, mask);
    Ok(())
}

/// `rx_queue_default_mask`: a new RX queue `queue` of device `ifindex` in
/// `net_ns_id` takes the namespace's `rps_default_mask` as its map when the
/// mask is not empty. `rx_queue_add_kobject` calls it for every
/// `queues/rx-<n>` it creates (registration, a channel increase).
pub fn rx_queue_default_mask(net_ns_id: u64, ifindex: u32, queue: u16) {
    let mask = DEFAULT_MASK
        .lock()
        .get(&net_ns_id)
        .copied()
        .unwrap_or_default();
    if !mask.is_empty() {
        netdev_rx_queue_set_rps_mask(ifindex, queue, &mask);
    }
}

/// `net_rx_queue_update_kobjects` for a new device that sysfs does not have.
#[inline(never)]
pub(crate) fn register_queues(net_ns_id: u64, ifindex: u32, name: &str) {
    for queue in 0..real_num_rx_queues(name) {
        rx_queue_default_mask(net_ns_id, ifindex, queue);
    }
}

/// `netif_set_real_num_rx_queues(dev, rxq)` after a channel change from
/// `old` to `new` RX queues on device `name`: `net_rx_queue_update_kobjects`
/// releases the queues past `new` (`rx_queue_release` frees their
/// `rps_map` and flow table) and adds the new ones; the sysfs update
/// creates or removes their `queues/rx-<n>` directories (which applies the
/// default mask, [`rx_queue_default_mask`]).
pub fn netif_set_real_num_rx_queues(name: &str, old: u16, new: u16) {
    if old == new {
        return;
    }
    if let Some(ifindex) = crate::iface::ifindex_of(name) {
        let mut g = QUEUES.lock();
        for q in new..old {
            if let Some(rxq) = g.remove(&(ifindex, q)) {
                if rxq.map.is_some() {
                    RPS_NEEDED.fetch_sub(1, Ordering::AcqRel);
                }
            }
        }
    }
    crate::iface::net_sysfs_notify(crate::iface::NetSysfsEvent::Updated(name));
}

// ── Socket side (`sk->sk_rxhash`) ───────────────────────────────────────

/// The hash of the frame the protocol handlers run for on each CPU
/// (`skb->hash` while `tcp_v4_rcv` holds the skb).
static CURRENT_RX_HASH: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

/// `sk->sk_rxhash` by connection id, direct-mapped: a collision only loses
/// a steering hint.
const SK_RXHASH_SLOTS: usize = 4096;
static SK_RXHASH: [AtomicU64; SK_RXHASH_SLOTS] = [const { AtomicU64::new(0) }; SK_RXHASH_SLOTS];

/// The receive core about to run the protocol handlers for a frame with
/// `hash` on this CPU (0 after).
pub(crate) fn set_current_rx_hash(hash: u32) {
    let cpu = narf_lib::percpu::current_cpu().min(MAX_CPUS - 1);
    CURRENT_RX_HASH[cpu].store(hash, Ordering::Relaxed);
}

/// `skb->hash` of the frame whose protocol handlers run on this CPU, for a
/// socket layer outside this crate to save as `sk_rxhash`
/// (`sock_rps_save_rxhash`); 0 when none runs or RFS is off.
pub fn current_rx_hash() -> u32 {
    if !RFS_NEEDED.load(Ordering::Relaxed) {
        return 0;
    }
    let cpu = narf_lib::percpu::current_cpu().min(MAX_CPUS - 1);
    CURRENT_RX_HASH[cpu].load(Ordering::Relaxed)
}

/// `sock_rps_save_rxhash(sk, skb)` for connection `id` while its segment
/// is processed.
pub fn sock_rps_save_rxhash(id: u32) {
    if !RFS_NEEDED.load(Ordering::Relaxed) {
        return;
    }
    let cpu = narf_lib::percpu::current_cpu().min(MAX_CPUS - 1);
    let hash = CURRENT_RX_HASH[cpu].load(Ordering::Relaxed);
    let slot = &SK_RXHASH[id as usize % SK_RXHASH_SLOTS];
    let val = u64::from(id) << 32 | u64::from(hash);
    if slot.load(Ordering::Relaxed) != val {
        slot.store(val, Ordering::Relaxed);
    }
}

/// `sock_rps_record_flow(sk)` for connection `id` (the caller checked
/// `TCP_ESTABLISHED`): record its `sk_rxhash` against this CPU.
pub fn sock_rps_record_flow(id: u32) {
    if !RFS_NEEDED.load(Ordering::Relaxed) {
        return;
    }
    let val = SK_RXHASH[id as usize % SK_RXHASH_SLOTS].load(Ordering::Relaxed);
    if (val >> 32) as u32 == id {
        sock_rps_record_flow_hash(val as u32);
    }
}

// ── Steering ────────────────────────────────────────────────────────────

/// Per-CPU `softnet_data` input queue counters (`input_queue_head` /
/// `input_queue_tail`).
static INPUT_QUEUE_HEAD: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
static INPUT_QUEUE_TAIL: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

/// Where [`get_rps_cpu`] sent a frame: the CPU and, for RFS, the flow
/// table entry (RX queue, slot) whose `last_qtail` the enqueue updates
/// (`*rflowp`; accelerated RFS may have moved it to another queue's table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpsTarget {
    pub cpu: u32,
    flow: Option<(u16, usize)>,
}

impl RpsTarget {
    /// The `(rx queue, slot)` of the RFS flow entry, for tests.
    #[doc(hidden)]
    pub fn __flow(&self) -> Option<(u16, usize)> {
        self.flow
    }
}

// ── Accelerated RFS (`CONFIG_RFS_ACCEL`) ────────────────────────────────

/// A driver's accelerated-RFS hooks.
pub trait RxFlowSteer: Send + Sync {
    /// `cpu_rmap_lookup_index(dev->rx_cpu_rmap, cpu)`: the RX queue whose
    /// interrupt is nearest `cpu`.
    fn rx_cpu_rmap_lookup(&self, cpu: u32) -> u16;
    /// `ndo_rx_flow_steer(dev, skb, rxq_index, flow_id)`: install (or move) a
    /// hardware filter sending the flow of `skb` to RX queue `rxq_index`;
    /// the filter id, or the negative errno the driver returned.
    fn ndo_rx_flow_steer(
        &self,
        skb: &crate::rx_core::RxSkb<'_>,
        rxq_index: u16,
        flow_id: u32,
    ) -> Result<u16, i32>;
}

/// `dev->rx_cpu_rmap` / `netdev_ops->ndo_rx_flow_steer` by ifindex.
static FLOW_STEER: IrqSafeSpinLock<BTreeMap<u32, alloc::sync::Arc<dyn RxFlowSteer>>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// Register (or with `None` remove, `free_irq_cpu_rmap`) the accelerated-RFS
/// hooks of device `ifindex`.
pub fn netif_set_rx_flow_steer(ifindex: u32, steer: Option<alloc::sync::Arc<dyn RxFlowSteer>>) {
    let mut g = FLOW_STEER.lock();
    match steer {
        Some(s) => {
            g.insert(ifindex, s);
        }
        None => {
            g.remove(&ifindex);
        }
    }
}

/// `NETIF_F_NTUPLE_BIT`.
const NETIF_F_NTUPLE: u64 = 1 << 38;

/// `rps_flow_is_active`: the CPU of the entry processed fewer than `10 <<
/// log` packets since the flow's last one.
fn rps_flow_is_active(rflow: &RpsDevFlow, log: u32, cpu: u32) -> bool {
    if cpu >= nr_cpu_ids() || cpu as usize >= MAX_CPUS {
        return false;
    }
    let head = INPUT_QUEUE_HEAD[cpu as usize].load(Ordering::Acquire);
    (head.wrapping_sub(rflow.last_qtail) as i32) < (10i32 << log)
}

/// `rps_may_expire_flow`: whether the driver may remove filter `filter_id`
/// it installed for `flow_id` on RX queue `rxq_index` of `ifindex` — true
/// unless the entry still holds that filter and its flow is active.
pub fn rps_may_expire_flow(ifindex: u32, rxq_index: u16, flow_id: u32, filter_id: u16) -> bool {
    let g = QUEUES.lock();
    let Some(flows) = g.get(&(ifindex, rxq_index)).and_then(|q| q.flows.as_ref()) else {
        return true;
    };
    let log = flows.len().trailing_zeros();
    match flows.get(flow_id as usize) {
        Some(rflow) => !(rflow.filter == filter_id && rps_flow_is_active(rflow, log, rflow.cpu)),
        None => true,
    }
}

/// `set_rps_cpu`: the flow `hash` now goes to `next_cpu`. With accelerated
/// RFS the driver is asked to steer it to the RX queue nearest that CPU
/// (the entry moves to that queue's table); the entry's `last_qtail` is the
/// CPU's current queue head. Returns the entry used (`rflow`).
fn set_rps_cpu(
    dev: &NetIfaceSnapshot,
    skb: &crate::rx_core::RxSkb<'_>,
    rflow: (u16, usize),
    next_cpu: u32,
    hash: u32,
) -> (u16, usize) {
    let ifindex = dev.ifindex;
    let mut rflow = rflow;
    if next_cpu < nr_cpu_ids() && (next_cpu as usize) < MAX_CPUS {
        if let Some(moved) = rfs_accel_steer(dev, skb, rflow, next_cpu, hash) {
            rflow = moved;
        }
        // `rps_input_queue_tail_save(&rflow->last_qtail, head)`.
        let head = INPUT_QUEUE_HEAD[next_cpu as usize].load(Ordering::Acquire);
        let _ = flow_entry(&mut QUEUES.lock(), ifindex, rflow, |f| f.last_qtail = head);
    }
    let _ = flow_entry(&mut QUEUES.lock(), ifindex, rflow, |f| f.cpu = next_cpu);
    rflow
}

/// Run `body` on flow entry `(queue, slot)` of `ifindex` if it exists.
fn flow_entry(
    g: &mut BTreeMap<(u32, u16), RxQueue>,
    ifindex: u32,
    (queue, slot): (u16, usize),
    body: impl FnOnce(&mut RpsDevFlow),
) -> Option<()> {
    let f = g
        .get_mut(&(ifindex, queue))
        .and_then(|q| q.flows.as_mut())
        .and_then(|flows| flows.get_mut(slot))?;
    body(f);
    Some(())
}

/// `set_rps_cpu`'s `CONFIG_RFS_ACCEL` block: `None` when the flow stays
/// where it is (no recorded queue, no `rx_cpu_rmap`, `NETIF_F_NTUPLE` off,
/// already on the right queue, no flow table there, an active filter of
/// another flow or for the same CPU, or the driver refused).
fn rfs_accel_steer(
    dev: &NetIfaceSnapshot,
    skb: &crate::rx_core::RxSkb<'_>,
    rflow: (u16, usize),
    next_cpu: u32,
    hash: u32,
) -> Option<(u16, usize)> {
    let rxq = skb.queue?;
    let steer = FLOW_STEER.lock().get(&dev.ifindex).cloned()?;
    if crate::iface::active_features(&dev.name).unwrap_or(0) & NETIF_F_NTUPLE == 0 {
        return None;
    }
    let rxq_index = steer.rx_cpu_rmap_lookup(next_cpu);
    if rxq_index == rxq {
        return None;
    }
    let (flow_id, tmp, log) = {
        let g = QUEUES.lock();
        let flows = g.get(&(dev.ifindex, rxq_index))?.flows.as_ref()?;
        let log = flows.len().trailing_zeros();
        let flow_id = hash_32(hash, log) as usize;
        (flow_id, flows[flow_id], log)
    };
    if tmp.filter != RPS_NO_FILTER
        && rps_flow_is_active(&tmp, log, tmp.cpu)
        && (hash != tmp.hash || next_cpu == tmp.cpu)
    {
        return None;
    }
    // The driver runs without the table lock held.
    let rc = steer
        .ndo_rx_flow_steer(skb, rxq_index, flow_id as u32)
        .ok()?;
    let mut g = QUEUES.lock();
    let _ = flow_entry(&mut g, dev.ifindex, (rxq_index, flow_id), |f| {
        f.filter = rc;
        f.hash = hash;
    });
    let _ = flow_entry(&mut g, dev.ifindex, rflow, |old| {
        if old.filter == rc {
            old.filter = RPS_NO_FILTER;
        }
    });
    Some((rxq_index, flow_id))
}

/// `get_rps_cpu` for `skb` received on `dev`. `None` = no steering
/// (`-1`): the frame is processed on this CPU at once.
pub fn get_rps_cpu(
    dev: &NetIfaceSnapshot,
    skb: &mut crate::rx_core::RxSkb<'_>,
) -> Option<RpsTarget> {
    // `skb_get_rx_queue`; a queue past `real_num_rx_queues` ("received
    // packet on queue %u, but number of RX queues is %u") has no state here
    // either, so it is not steered.
    let index = skb.queue.unwrap_or(0);
    let (has_flows, map) = {
        let g = QUEUES.lock();
        let q = g.get(&(dev.ifindex, index))?;
        (q.flows.is_some(), q.map.clone())
    };
    if !has_flows && map.is_none() {
        return None;
    }
    let (hash, l4) = skb_get_hash(skb);
    if hash == 0 {
        return None;
    }
    // `__skb_set_sw_hash`: the computed hash now rides on the skb.
    skb.meta.rx_hash = hash;
    skb.meta.rx_hash_type = if l4 {
        crate::RxHashType::L4
    } else {
        crate::RxHashType::None
    };
    if has_flows {
        let ident = SOCK_FLOW
            .lock()
            .as_ref()
            .map(|t| t[(hash as usize) & (t.len() - 1)]);
        if let Some(ident) = ident {
            let cpu_mask = rps_cpu_mask();
            if (ident ^ hash) & !cpu_mask == 0 {
                let next_cpu = ident & cpu_mask;
                let current = QUEUES
                    .lock()
                    .get(&(dev.ifindex, index))
                    .and_then(|q| q.flows.as_ref())
                    .map(|flows| {
                        let slot = hash_32(hash, flows.len().trailing_zeros()) as usize;
                        (slot, flows[slot])
                    });
                if let Some((slot, entry)) = current {
                    let mut tcpu = entry.cpu;
                    let mut rflow = (index, slot);
                    // Switch to the CPU that last read the flow once the old
                    // CPU is unset, offline, or has dequeued past this
                    // flow's last packet (in-order delivery).
                    if tcpu != next_cpu
                        && (tcpu >= nr_cpu_ids()
                            || !cpu_online(tcpu)
                            || (INPUT_QUEUE_HEAD[tcpu as usize]
                                .load(Ordering::Acquire)
                                .wrapping_sub(entry.last_qtail)
                                as i32)
                                >= 0)
                    {
                        tcpu = next_cpu;
                        rflow = set_rps_cpu(dev, skb, rflow, next_cpu, hash);
                    }
                    if tcpu < nr_cpu_ids() && cpu_online(tcpu) {
                        return Some(RpsTarget {
                            cpu: tcpu,
                            flow: Some(rflow),
                        });
                    }
                }
            }
        }
    }
    // `try_rps`.
    let map = map?;
    let tcpu = map[reciprocal_scale(hash, map.len() as u32) as usize];
    cpu_online(tcpu).then_some(RpsTarget {
        cpu: tcpu,
        flow: None,
    })
}

/// One frame waiting in a CPU's backlog: what `__netif_receive_skb` needs.
#[derive(Debug)]
struct BacklogSkb {
    dev: NetIfaceSnapshot,
    name: Option<String>,
    net_ns_id: u64,
    frame: Vec<u8>,
    meta: crate::RxMeta,
    queue: Option<u16>,
}

/// `softnet_data->input_pkt_queue` per CPU, its waker, and whether its
/// backlog task runs.
struct Backlog {
    queue: IrqSafeSpinLock<VecDeque<BacklogSkb>>,
    waker: IrqSafeSpinLock<Option<Waker>>,
    spawned: AtomicBool,
    /// `sd->drop_counters` (`/proc/net/softnet_stat` column 2).
    dropped: AtomicU64,
    /// `sd->processed`: rounds of `__netif_receive_skb_core` on this CPU.
    processed: AtomicU64,
    /// `sd->received_rps`: RPS IPIs this CPU took (`rps_trigger_softirq`).
    received_rps: AtomicU64,
    /// `sd->flow_limit` (`flow_limit_cpu_bitmap`).
    flow_limit: IrqSafeSpinLock<Option<alloc::boxed::Box<SdFlowLimit>>>,
}

static BACKLOGS: [Backlog; MAX_CPUS] = [const {
    Backlog {
        queue: IrqSafeSpinLock::new(VecDeque::new()),
        waker: IrqSafeSpinLock::new(None),
        spawned: AtomicBool::new(false),
        dropped: AtomicU64::new(0),
        processed: AtomicU64::new(0),
        received_rps: AtomicU64::new(0),
        flow_limit: IrqSafeSpinLock::new(None),
    }
}; MAX_CPUS];

/// `__netif_receive_skb_core`'s `__this_cpu_inc(softnet_data.processed)`,
/// once per `another_round`.
pub(crate) fn note_processed() {
    let cpu = narf_lib::percpu::current_cpu().min(MAX_CPUS - 1);
    BACKLOGS[cpu].processed.fetch_add(1, Ordering::Relaxed);
}

// ── Flow limit (`CONFIG_NET_FLOW_LIMIT`) ────────────────────────────────

/// `FLOW_LIMIT_HISTORY` (net/core/dev.h).
const FLOW_LIMIT_HISTORY: usize = 1 << 7;
/// `netdev_flow_limit_table_len`.
static FLOW_LIMIT_TABLE_LEN: AtomicU32 = AtomicU32::new(1 << 12);

/// `struct sd_flow_limit`.
struct SdFlowLimit {
    count: u32,
    log_buckets: u32,
    history_head: usize,
    history: [u16; FLOW_LIMIT_HISTORY],
    buckets: Vec<u8>,
}

/// `skb_flow_limit(skb, qlen, max_backlog)` with the enqueueing CPU's table:
/// past half of `max_backlog`, a flow holding more than half of the last
/// `FLOW_LIMIT_HISTORY` buckets is dropped and counted.
fn skb_flow_limit(hash: u32, qlen: usize, max_backlog: usize) -> bool {
    if qlen < max_backlog >> 1 {
        return false;
    }
    let cpu = narf_lib::percpu::current_cpu().min(MAX_CPUS - 1);
    let mut g = BACKLOGS[cpu].flow_limit.lock();
    let Some(fl) = g.as_mut() else {
        return false;
    };
    let new_flow = hash_32(hash, fl.log_buckets) as usize;
    let old_flow = usize::from(fl.history[fl.history_head]);
    fl.history[fl.history_head] = new_flow as u16;
    fl.history_head = (fl.history_head + 1) & (FLOW_LIMIT_HISTORY - 1);
    if let Some(b) = fl.buckets.get_mut(old_flow) {
        if *b != 0 {
            *b -= 1;
        }
    }
    let Some(b) = fl.buckets.get_mut(new_flow) else {
        return false;
    };
    *b = b.wrapping_add(1);
    if usize::from(*b) > FLOW_LIMIT_HISTORY >> 1 {
        fl.count = fl.count.wrapping_add(1);
        return true;
    }
    false
}

/// `/proc/sys/net/core/flow_limit_cpu_bitmap` read: the CPUs with a table.
pub fn show_flow_limit_cpu_bitmap() -> String {
    let mask: CpuMask = (0..MAX_CPUS)
        .filter(|c| BACKLOGS[*c].flow_limit.lock().is_some())
        .collect();
    bitmap_print(&mask)
}

/// `flow_limit_cpu_sysctl` write: `cpumask_parse`, then every possible CPU
/// in the mask gets a table of `flow_limit_table_len` buckets (one it
/// already has is kept) and every other loses its table.
pub fn store_flow_limit_cpu_bitmap(buf: &str) -> Result<(), i32> {
    let mask = bitmap_parse(buf, nr_cpu_ids())?;
    let len = FLOW_LIMIT_TABLE_LEN.load(Ordering::Relaxed);
    for (cpu, b) in BACKLOGS.iter().enumerate() {
        let want = mask.contains(cpu);
        let mut g = b.flow_limit.lock();
        match (g.is_some(), want) {
            (true, false) => *g = None,
            (false, true) => {
                *g = Some(alloc::boxed::Box::new(SdFlowLimit {
                    count: 0,
                    // `ilog2(netdev_flow_limit_table_len)`.
                    log_buckets: 31 - len.max(1).leading_zeros(),
                    history_head: 0,
                    history: [0; FLOW_LIMIT_HISTORY],
                    buckets: alloc::vec![0; len as usize],
                }))
            }
            _ => {}
        }
    }
    Ok(())
}

/// `/proc/sys/net/core/flow_limit_table_len` read.
pub fn flow_limit_table_len() -> u32 {
    FLOW_LIMIT_TABLE_LEN.load(Ordering::Relaxed)
}

/// `flow_limit_table_len_sysctl` write: a value that is not a power of two
/// is `-EINVAL` and leaves the old one; tables already allocated keep
/// their size.
pub fn set_flow_limit_table_len(len: i64) -> Result<(), i32> {
    // `proc_dointvec` into an unsigned int.
    let len = len as u32;
    if !len.is_power_of_two() {
        return Err(EINVAL);
    }
    FLOW_LIMIT_TABLE_LEN.store(len, Ordering::Relaxed);
    Ok(())
}

/// In tests, backlog tasks are not spawned: the test drains the queues
/// itself ([`__drain_backlogs_for_test`]).
static INLINE_FOR_TEST: AtomicBool = AtomicBool::new(false);

/// `enqueue_to_backlog`: `false` (`NET_RX_DROP`) when the CPU's queue is
/// past `netdev_max_backlog` or [`skb_flow_limit`] drops the flow (counted
/// on the CPU, `cpu_backlog_drop`), or the device is not running
/// (`bad_dev`); every drop counts in the device's `rx_dropped`.
fn enqueue_to_backlog(target: RpsTarget, skb: BacklogSkb, ifindex: u32) -> bool {
    let cpu = target.cpu as usize;
    let b = &BACKLOGS[cpu];
    let qlen = b.queue.lock().len();
    if qlen > NETDEV_MAX_BACKLOG || skb_flow_limit(skb.meta.rx_hash, qlen, NETDEV_MAX_BACKLOG) {
        b.dropped.fetch_add(1, Ordering::Relaxed);
        crate::iface::note_rx_drop(&skb.dev.name, 1);
        return false;
    }
    let mut q = b.queue.lock();
    if q.len() > NETDEV_MAX_BACKLOG {
        drop(q);
        b.dropped.fetch_add(1, Ordering::Relaxed);
        crate::iface::note_rx_drop(&skb.dev.name, 1);
        return false;
    }
    if !skb.dev.link_up {
        drop(q);
        crate::iface::note_rx_drop(&skb.dev.name, 1);
        return false;
    }
    let was_empty = q.is_empty();
    q.push_back(skb);
    // `rps_input_queue_tail_incr` + `rps_input_queue_tail_save`.
    let tail = INPUT_QUEUE_TAIL[cpu]
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1);
    drop(q);
    // `rps_input_queue_tail_save(qtail, tail)` into `*rflowp`.
    if let Some(rflow) = target.flow {
        let _ = flow_entry(&mut QUEUES.lock(), ifindex, rflow, |f| f.last_qtail = tail);
    }
    if was_empty {
        // `napi_schedule_rps`: another CPU's backlog is kicked by an IPI
        // (`net_rps_send_ipi` → `rps_trigger_softirq`, which counts
        // `received_rps` there); this CPU's own is scheduled directly.
        if target.cpu as usize != narf_lib::percpu::current_cpu() {
            b.received_rps.fetch_add(1, Ordering::Relaxed);
        }
        schedule_backlog(target.cpu);
    }
    true
}

/// Wake (spawning on first use) the backlog task of `cpu`.
fn schedule_backlog(cpu: u32) {
    if INLINE_FOR_TEST.load(Ordering::Acquire) {
        return;
    }
    let b = &BACKLOGS[cpu as usize];
    if !b.spawned.swap(true, Ordering::AcqRel) {
        let spec = crate::napi::rx_pump_spec(cpu);
        narf_scheduler::spawn_with_spec(backlog_task(cpu), spec);
        return;
    }
    if let Some(w) = b.waker.lock().take() {
        w.wake();
    }
}

/// `process_backlog` for `cpu`, at most `quota` frames; how many ran.
fn process_backlog(cpu: usize, quota: usize) -> usize {
    let b = &BACKLOGS[cpu];
    let mut done = 0;
    while done < quota {
        let Some(skb) = b.queue.lock().pop_front() else {
            break;
        };
        INPUT_QUEUE_HEAD[cpu].fetch_add(1, Ordering::AcqRel);
        crate::rx_core::netif_receive_skb_core(
            Some(&skb.dev),
            skb.name.as_deref(),
            skb.net_ns_id,
            &skb.frame,
            &skb.meta,
            skb.queue,
        );
        done += 1;
    }
    done
}

/// The backlog task of `cpu`: drain in NAPI-budget polls, yield between
/// them, park when the queue is empty.
async fn backlog_task(cpu: u32) {
    let cpu = cpu as usize;
    loop {
        core::future::poll_fn(|cx| {
            let b = &BACKLOGS[cpu];
            *b.waker.lock() = Some(cx.waker().clone());
            if b.queue.lock().is_empty() {
                core::task::Poll::Pending
            } else {
                core::task::Poll::Ready(())
            }
        })
        .await;
        while process_backlog(cpu, crate::napi::DEFAULT_BUDGET as usize) != 0 {
            narf_scheduler::yield_now().await;
        }
    }
}

/// `netif_receive_skb_internal`'s RPS step for a frame received on `dev`:
/// `true` when the frame went to a CPU's backlog (or was dropped there) and
/// the caller must not process it.
pub fn steer(
    dev: &NetIfaceSnapshot,
    name: Option<&str>,
    net_ns_id: u64,
    skb: &mut crate::rx_core::RxSkb<'_>,
) -> bool {
    if !rps_needed() {
        return false;
    }
    let Some(target) = get_rps_cpu(dev, skb) else {
        return false;
    };
    let backlog = BacklogSkb {
        dev: dev.clone(),
        name: name.map(String::from),
        net_ns_id,
        frame: skb.frame.to_vec(),
        meta: skb.meta,
        queue: skb.queue,
    };
    enqueue_to_backlog(target, backlog, dev.ifindex);
    true
}

/// `/proc/net/softnet_stat`'s per-CPU `(processed, dropped,
/// received_rps)`.
pub fn softnet_stat(cpu: usize) -> (u64, u64, u64) {
    BACKLOGS.get(cpu).map_or((0, 0, 0), |b| {
        (
            b.processed.load(Ordering::Relaxed),
            b.dropped.load(Ordering::Relaxed),
            b.received_rps.load(Ordering::Relaxed),
        )
    })
}

/// `/proc/net/softnet_stat` (`softnet_seq_show`): one line per online CPU,
/// fifteen `%08x` columns — processed, dropped, `time_squeeze` (NARF's
/// pumps have no `net_rx_action` budget squeeze to count: 0), the four
/// retired fastroute counters and `cpu_collision` (0), `received_rps`,
/// the flow-limit count, the backlog length (`input_qlen + process_qlen`;
/// NARF drains straight from the input queue, so `process_qlen` is 0), the
/// CPU and the input and process queue lengths.
pub fn render_softnet_stat() -> String {
    use core::fmt::Write as _;
    let mut out = String::new();
    for (cpu, b) in BACKLOGS
        .iter()
        .enumerate()
        .take((nr_cpu_ids() as usize).min(MAX_CPUS))
    {
        if !cpu_online(cpu as u32) {
            continue;
        }
        let input = b.queue.lock().len() as u32;
        let process = 0u32;
        let flow_limit = b.flow_limit.lock().as_ref().map_or(0, |fl| fl.count);
        let _ = writeln!(
            out,
            "{:08x} {:08x} {:08x} {:08x} {:08x} {:08x} {:08x} {:08x} {:08x} {:08x} {:08x} {:08x} {:08x} {:08x} {:08x}",
            b.processed.load(Ordering::Relaxed) as u32,
            b.dropped.load(Ordering::Relaxed) as u32,
            0u32,
            0u32,
            0u32,
            0u32,
            0u32,
            0u32,
            0u32,
            b.received_rps.load(Ordering::Relaxed) as u32,
            flow_limit,
            input + process,
            cpu as u32,
            input,
            process,
        );
    }
    out
}

/// Forget a device's RX queue state (unregister).
pub(crate) fn remove_device(ifindex: u32) {
    let mut g = QUEUES.lock();
    let keys: Vec<(u32, u16)> = g.keys().copied().filter(|k| k.0 == ifindex).collect();
    for k in keys {
        if let Some(q) = g.remove(&k) {
            if q.map.is_some() {
                RPS_NEEDED.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }
}

/// Tests: keep backlogs for [`__drain_backlogs_for_test`] instead of
/// waking tasks.
#[doc(hidden)]
pub fn __set_inline_for_test(on: bool) {
    INLINE_FOR_TEST.store(on, Ordering::Release);
}

/// Tests: run every CPU's backlog on the calling CPU; `(cpu, frames)` for
/// each non-empty one.
#[doc(hidden)]
pub fn __drain_backlogs_for_test() -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for cpu in 0..MAX_CPUS {
        let n = process_backlog(cpu, usize::MAX);
        if n != 0 {
            out.push((cpu, n));
        }
    }
    out
}

/// Tests: the frames waiting on `cpu`'s backlog.
#[doc(hidden)]
pub fn __backlog_len(cpu: usize) -> usize {
    BACKLOGS.get(cpu).map_or(0, |b| b.queue.lock().len())
}

/// Tests: drop every map and table, the default masks, the flow limits
/// and the accelerated-RFS hooks.
#[doc(hidden)]
pub fn __reset_for_test() {
    QUEUES.lock().clear();
    *SOCK_FLOW.lock() = None;
    RPS_NEEDED.store(0, Ordering::Release);
    RFS_NEEDED.store(false, Ordering::Release);
    DEFAULT_MASK.lock().clear();
    FLOW_STEER.lock().clear();
    FLOW_LIMIT_TABLE_LEN.store(1 << 12, Ordering::Relaxed);
    for b in &BACKLOGS {
        b.queue.lock().clear();
        *b.flow_limit.lock() = None;
    }
}
