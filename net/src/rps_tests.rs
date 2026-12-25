// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RPS / RFS (`net/core/dev.c`, `net/core/net-sysfs.c`,
//! `net/core/sysctl_net_core.c`).
//!
//! Expected values are Linux's: `bitmap_parse` / `%*pb` for `rps_cpus`,
//! `store_rps_dev_flow_table_cnt`'s rounding (at least 2 entries),
//! `rps_sock_flow_sysctl`'s rounding and `1 << 29` bound, `get_rps_cpu`'s
//! map choice by `reciprocal_scale`, `skb_get_hash` keeping a driver L4
//! hash and recomputing anything else, RFS following the CPU of the last
//! `recvmsg`, and the backlog dropping for a device that is not running.
//! Every smoke resets the RPS state before returning, pass or fail: a map
//! left behind would steer every later test's frames into a backlog.

#![allow(dead_code)]

extern crate alloc;

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::iface;
use crate::rps;

const IFACE: &str = "rpstest0";
const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x7b, 0x01];
const LOCAL_IP: [u8; 4] = [10, 0, 124, 1];
const PEER_IP: [u8; 4] = [10, 0, 124, 2];
const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x7b, 0x02];

static TX: narf_lib::sync::IrqSafeSpinLock<Vec<Vec<u8>>> =
    narf_lib::sync::IrqSafeSpinLock::new(Vec::new());

fn discard(frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    TX.lock().push(frame.to_vec());
    Ok(())
}

/// Whether a SYN-ACK to `sport` went out since the last call.
fn answered(sport: u16) -> bool {
    let sent = core::mem::take(&mut *TX.lock());
    sent.iter().any(|f| crate::vlan_tests::synack_to(f, sport))
}

fn setup() -> u32 {
    rps::__reset_for_test();
    rps::__set_inline_for_test(true);
    crate::tcp::core::__reset_for_test();
    crate::route::__reset_for_test();
    crate::ifaddr::__reset_for_test();
    crate::arp_cache::__reset_for_test();
    crate::bypass::__reset_for_test();
    crate::netfilter::__reset_all_for_test();
    iface::register(IFACE, MAC, discard);
    iface::set_link_state(IFACE, true);
    iface::set_iface_ipv4_fields(IFACE, LOCAL_IP, PEER_IP);
    iface::add_addr(IFACE, LOCAL_IP, 24);
    crate::arp_cache::insert(IFACE, PEER_IP, PEER_MAC);
    crate::tcp_stack::init();
    iface::ifindex_of(IFACE).unwrap_or(0)
}

/// Run `body`, then clear every RPS table whatever it returned.
fn isolated(body: impl FnOnce(u32) -> TestResult) -> TestResult {
    let ifindex = setup();
    let r = body(ifindex);
    rps::__reset_for_test();
    let _ = rps::__drain_backlogs_for_test();
    rps::__set_inline_for_test(false);
    iface::set_link_state(IFACE, false);
    r
}

fn this_cpu() -> u32 {
    narf_lib::percpu::current_cpu() as u32
}

/// `"%*pb\n"` of `mask` over `nr_cpu_ids` bits.
fn pb(mask: u64) -> alloc::string::String {
    let n = narf_lib::smp::cpu_count().clamp(1, 64);
    let digits = n.div_ceil(4) as usize;
    let mut s = alloc::string::String::new();
    for i in (0..digits).rev() {
        s.push(char::from_digit(((mask >> (i * 4)) & 0xf) as u32, 16).unwrap());
        if i % 8 == 0 && i != 0 {
            s.push(',');
        }
    }
    s.push('\n');
    s
}

/// A TCP/IPv4 SYN frame from `src:sport` to `dst:dport`.
fn tcp_frame(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
    crate::vlan_tests::syn_to(MAC, src, dst, sport, dport)
}

fn skb_of<'a>(
    frame: &'a [u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
) -> crate::rx_core::RxSkb<'a> {
    let dev = iface::lookup(IFACE);
    crate::rx_core::RxSkb::eth_type_trans(frame, dev.as_ref(), meta, queue)
}

/// `store_rps_map` / `show_rps_map`: the online CPUs of the mask; parse
/// errors from `bitmap_parse`; an empty mask removes the map.
fn smoke_rps_cpus_store_and_show() -> TestResult {
    isolated(|ifindex| {
        if rps::show_rps_map(ifindex, 0) != pb(0) {
            return TestResult::Fail("a queue without a map does not read as an empty mask");
        }
        let me = this_cpu();
        let text = alloc::format!("{:x}\n", 1u64 << me);
        if rps::store_rps_map(ifindex, 0, &text).is_err() || !rps::rps_needed() {
            return TestResult::Fail("storing this CPU's mask failed");
        }
        if rps::show_rps_map(ifindex, 0) != pb(1 << me) {
            return TestResult::Fail("rps_cpus does not read back the stored CPU");
        }
        if rps::store_rps_map(ifindex, 0, "zz") != Err(22) {
            return TestResult::Fail("a non-hex mask must be -EINVAL");
        }
        if rps::store_rps_map(ifindex, 0, "123456789") != Err(75) {
            return TestResult::Fail("a 9-digit chunk must be -EOVERFLOW");
        }
        if rps::store_rps_map(ifindex, 0, "0\n").is_err() || rps::rps_needed() {
            return TestResult::Fail("an empty mask did not remove the map");
        }
        TestResult::Pass
    })
}
kernel_test_in!("net/rps", smoke_rps_cpus_store_and_show);

/// `store_rps_dev_flow_table_cnt`: rounded up to a power of two, one
/// entry is `-EINVAL`, `kstrtoul` base 0; and `rps_sock_flow_sysctl`:
/// rounded up, `1 << 29` the largest, 0 removes.
fn smoke_rps_flow_table_sizes() -> TestResult {
    isolated(|ifindex| {
        for (input, want) in [("3", "4\n"), ("0x10", "16\n"), ("2", "2\n"), ("0", "0\n")] {
            if rps::store_rps_flow_cnt(ifindex, 0, input).is_err()
                || rps::show_rps_flow_cnt(ifindex, 0) != want
            {
                return TestResult::Fail("rps_flow_cnt does not round up as Linux does");
            }
        }
        if rps::store_rps_flow_cnt(ifindex, 0, "1") != Err(22) {
            return TestResult::Fail("a one-entry flow table must be -EINVAL");
        }
        if rps::store_rps_flow_cnt(ifindex, 0, "abc") != Err(22) {
            return TestResult::Fail("a non-number must be -EINVAL");
        }
        if rps::set_sock_flow_entries(100).is_err() || rps::sock_flow_entries() != 128 {
            return TestResult::Fail("rps_sock_flow_entries 100 did not become 128");
        }
        if !rps::rfs_needed() || !rps::rps_needed() {
            return TestResult::Fail("the socket flow table did not enable RFS / RPS");
        }
        if rps::set_sock_flow_entries((1 << 29) + 1) != Err(22)
            || rps::set_sock_flow_entries(-1) != Err(22)
        {
            return TestResult::Fail("a table above 1 << 29 entries must be -EINVAL");
        }
        if rps::set_sock_flow_entries(0).is_err()
            || rps::sock_flow_entries() != 0
            || rps::rfs_needed()
        {
            return TestResult::Fail("0 did not remove the socket flow table");
        }
        TestResult::Pass
    })
}
kernel_test_in!("net/rps", smoke_rps_flow_table_sizes);

/// `skb_get_hash`: a driver L4 hash is used as given; an L3 / unknown one
/// is recomputed over the flow keys (both directions alike, never 0);
/// `__skb_get_hash_symmetric` ignores the driver's hash.
fn smoke_rps_skb_get_hash() -> TestResult {
    let a = tcp_frame(PEER_IP, LOCAL_IP, 40000, 80);
    let b = tcp_frame(LOCAL_IP, PEER_IP, 80, 40000);
    let l4 = crate::RxMeta {
        rx_hash: 0x1234_5678,
        rx_hash_type: crate::RxHashType::L4,
        ..crate::RxMeta::default()
    };
    if rps::skb_get_hash(&skb_of(&a, &l4, None)) != (0x1234_5678, true) {
        return TestResult::Fail("a driver L4 hash was not used as given");
    }
    let l3 = crate::RxMeta {
        rx_hash: 0x1234_5678,
        rx_hash_type: crate::RxHashType::L3,
        ..crate::RxMeta::default()
    };
    let (sw, sw_l4) = rps::skb_get_hash(&skb_of(&a, &l3, None));
    let (none, _) = rps::skb_get_hash(&skb_of(&a, &crate::RxMeta::default(), None));
    let (rev, _) = rps::skb_get_hash(&skb_of(&b, &crate::RxMeta::default(), None));
    if sw == 0x1234_5678 || sw == 0 || !sw_l4 || sw != none || sw != rev {
        return TestResult::Fail(
            "a non-L4 hash was not recomputed consistently in both directions",
        );
    }
    let sym = rps::skb_get_hash_symmetric(&a, crate::pkt::ETH_HDR_LEN, 0x0800);
    let sym_rev = rps::skb_get_hash_symmetric(&b, crate::pkt::ETH_HDR_LEN, 0x0800);
    if sym != sym_rev || sym == 0 {
        return TestResult::Fail("__skb_get_hash_symmetric is not symmetric");
    }
    if rps::reciprocal_scale(0x8000_0000, 2) != 1 || rps::reciprocal_scale(0x7fff_ffff, 2) != 0 {
        return TestResult::Fail("reciprocal_scale does not split the hash space as Linux does");
    }
    TestResult::Pass
}
kernel_test_in!("net/rps", smoke_rps_skb_get_hash);

/// `get_rps_cpu`: no map and no flow table → no steering; the map's CPU
/// otherwise, for the recorded queue only; the computed software hash
/// lands on the skb (`__skb_set_sw_hash`).
fn smoke_rps_get_rps_cpu_map() -> TestResult {
    isolated(|ifindex| {
        let Some(dev) = iface::lookup(IFACE) else {
            return TestResult::Fail("no device");
        };
        let f = tcp_frame(PEER_IP, LOCAL_IP, 40001, 80);
        let meta = crate::RxMeta::default();
        if rps::get_rps_cpu(&dev, &mut skb_of(&f, &meta, Some(0))).is_some() {
            return TestResult::Fail("a queue without RPS state was steered");
        }
        let me = this_cpu();
        let _ = rps::store_rps_map(ifindex, 0, &alloc::format!("{:x}", 1u64 << me));
        let mut skb = skb_of(&f, &meta, Some(0));
        match rps::get_rps_cpu(&dev, &mut skb) {
            Some(t) if t.cpu == me => {}
            _ => return TestResult::Fail("the map's CPU was not chosen"),
        }
        if skb.meta.rx_hash == 0 || !skb.meta.l4_hash() {
            return TestResult::Fail("the software hash was not recorded on the skb");
        }
        if rps::get_rps_cpu(&dev, &mut skb_of(&f, &meta, Some(1))).is_some() {
            return TestResult::Fail("queue 1 used queue 0's map");
        }
        // No recorded queue: `dev->_rx[0]`.
        if rps::get_rps_cpu(&dev, &mut skb_of(&f, &meta, None)).is_none() {
            return TestResult::Fail("an unrecorded queue did not use queue 0");
        }
        TestResult::Pass
    })
}
kernel_test_in!("net/rps", smoke_rps_get_rps_cpu_map);

/// With RPS on, a received frame waits in the chosen CPU's backlog and
/// reaches the stack when that backlog runs (`process_backlog`); a device
/// that is not running drops at `enqueue_to_backlog` and counts
/// `rx_dropped`.
fn smoke_rps_backlog_delivery() -> TestResult {
    isolated(|ifindex| {
        const PORT: u16 = 24130;
        if crate::tcp::core::listen(LOCAL_IP, PORT, 8).is_err() {
            return TestResult::Fail("listen failed");
        }
        let me = this_cpu() as usize;
        let _ = rps::store_rps_map(ifindex, 0, &alloc::format!("{:x}", 1u64 << me));
        let _ = answered(0);
        let mut f = tcp_frame(PEER_IP, LOCAL_IP, 40011, PORT);
        crate::tcp_stack::rx_handler(IFACE, &mut f);
        if rps::__backlog_len(me) != 1 || answered(40011) {
            return TestResult::Fail("the frame did not wait in this CPU's backlog");
        }
        let (processed0, _, rps0) = rps::softnet_stat(me);
        let drained = rps::__drain_backlogs_for_test();
        let (processed1, _, rps1) = rps::softnet_stat(me);
        if drained != [(me, 1)] || processed1 != processed0 + 1 || rps1 < rps0 {
            return TestResult::Fail("process_backlog did not run the frame");
        }
        if !answered(40011) {
            return TestResult::Fail("the backlog did not deliver the SYN to TCP");
        }
        let dropped = |n: &str| {
            iface::snapshot_counters()
                .into_iter()
                .find(|c| c.name == n)
                .map_or(0, |c| c.rx_drop)
        };
        let before = dropped(IFACE);
        iface::set_link_state(IFACE, false);
        let mut f = tcp_frame(PEER_IP, LOCAL_IP, 40012, PORT);
        crate::tcp_stack::rx_handler(IFACE, &mut f);
        if rps::__backlog_len(me) != 0 || dropped(IFACE) != before + 1 {
            return TestResult::Fail("a frame for a down device was not dropped at the backlog");
        }
        TestResult::Pass
    })
}
kernel_test_in!("net/rps", smoke_rps_backlog_delivery);

/// RFS: with both tables, the CPU recorded for the flow's hash
/// (`rps_record_sock_flow`, as `recvmsg` leaves it) wins over the map and
/// is remembered in the queue's flow table.
fn smoke_rfs_steers_to_recorded_cpu() -> TestResult {
    isolated(|ifindex| {
        let Some(dev) = iface::lookup(IFACE) else {
            return TestResult::Fail("no device");
        };
        let me = this_cpu();
        let _ = rps::set_sock_flow_entries(256);
        let _ = rps::store_rps_flow_cnt(ifindex, 0, "64");
        let f = tcp_frame(PEER_IP, LOCAL_IP, 40021, 80);
        let meta = crate::RxMeta {
            rx_hash: 0x00ab_cd00,
            rx_hash_type: crate::RxHashType::L4,
            ..crate::RxMeta::default()
        };
        // No socket recorded the flow and no map: nothing to steer by.
        if rps::get_rps_cpu(&dev, &mut skb_of(&f, &meta, Some(0))).is_some() {
            return TestResult::Fail("an unrecorded flow without a map was steered");
        }
        rps::sock_rps_record_flow_hash(0x00ab_cd00);
        match rps::get_rps_cpu(&dev, &mut skb_of(&f, &meta, Some(0))) {
            Some(t) if t.cpu == me => {}
            _ => return TestResult::Fail("RFS did not steer to the CPU recvmsg ran on"),
        }
        // A different flow in the same socket-table slot whose upper bits
        // differ does not match.
        let other = crate::RxMeta {
            rx_hash: 0x00ab_cd00 ^ 0x8000_0000,
            ..meta
        };
        if rps::get_rps_cpu(&dev, &mut skb_of(&f, &other, Some(0))).is_some() {
            return TestResult::Fail("a hash with other upper bits matched the recorded flow");
        }
        rps::sock_rps_delete_flow(0x00ab_cd00);
        if rps::get_rps_cpu(&dev, &mut skb_of(&f, &meta, Some(0))).is_some() {
            return TestResult::Fail("a deleted flow still steered");
        }
        TestResult::Pass
    })
}
kernel_test_in!("net/rps", smoke_rfs_steers_to_recorded_cpu);

/// The `index`-th (0-based) `%08x` column of `cpu`'s `/proc/net/softnet_stat`
/// line (`softnet_seq_show`; column 12 is the CPU).
fn softnet_column(cpu: u32, index: usize) -> Option<u32> {
    rps::render_softnet_stat().lines().find_map(|line| {
        let cols: Vec<u32> = line
            .split(' ')
            .filter_map(|c| u32::from_str_radix(c, 16).ok())
            .collect();
        (cols.len() == 15 && cols[12] == cpu).then(|| cols[index])
    })
}

/// A frame from the peer with a driver L4 hash, through the metadata entry
/// on RX queue 0.
fn rx_hashed(sport: u16, hash: u32) {
    let mut f = tcp_frame(PEER_IP, LOCAL_IP, sport, 9);
    let meta = crate::RxMeta {
        rx_hash: hash,
        rx_hash_type: crate::RxHashType::L4,
        ..crate::RxMeta::default()
    };
    crate::tcp_stack::rx_handler_meta(None, IFACE, &mut f, &meta, Some(0), false);
}

/// `skb_flow_limit`: with `flow_limit_cpu_bitmap` naming the enqueueing CPU,
/// once the target backlog is half full (`qlen >= max_backlog >> 1`) a flow
/// owning more than `FLOW_LIMIT_HISTORY / 2` (64) of the last 128 history
/// slots is dropped: counted in `drop_counters`, the device's `rx_dropped`
/// and the flow-limit count (`softnet_stat` column 11). Without a table the
/// same frame is queued.
fn smoke_rps_flow_limit_drops_a_dominant_flow() -> TestResult {
    isolated(|ifindex| {
        let me = this_cpu();
        let _ = rps::store_rps_map(ifindex, 0, &alloc::format!("{:x}", 1u64 << me));
        if rps::store_flow_limit_cpu_bitmap(&alloc::format!("{:x}\n", 1u64 << me)).is_err()
            || rps::show_flow_limit_cpu_bitmap() != pb(1 << me)
        {
            return TestResult::Fail("flow_limit_cpu_bitmap did not take this CPU");
        }
        for i in 0..rps::NETDEV_MAX_BACKLOG as u32 / 2 {
            rx_hashed(20000 + i as u16, 0x1000 + i);
        }
        let half = rps::__backlog_len(me as usize);
        if half != rps::NETDEV_MAX_BACKLOG / 2 {
            return TestResult::Fail("the filler frames did not all wait in the backlog");
        }
        let dropped0 = softnet_column(me, 1).unwrap_or(0);
        for _ in 0..64 {
            rx_hashed(30000, 1);
        }
        if rps::__backlog_len(me as usize) != half + 64 {
            return TestResult::Fail("a flow under the limit was dropped");
        }
        rx_hashed(30000, 1);
        if rps::__backlog_len(me as usize) != half + 64
            || softnet_column(me, 10) != Some(1)
            || softnet_column(me, 1) != Some(dropped0 + 1)
        {
            return TestResult::Fail("the 65th frame of one flow was not dropped and counted");
        }
        // Another flow still passes.
        rx_hashed(30001, 2);
        if rps::__backlog_len(me as usize) != half + 65 {
            return TestResult::Fail("the flow limit dropped an unrelated flow");
        }
        if rps::store_flow_limit_cpu_bitmap("0\n").is_err()
            || rps::show_flow_limit_cpu_bitmap() != pb(0)
        {
            return TestResult::Fail("an empty flow_limit_cpu_bitmap kept a table");
        }
        rx_hashed(30000, 1);
        if rps::__backlog_len(me as usize) != half + 66 {
            return TestResult::Fail("without a flow-limit table the frame was dropped");
        }
        if rps::set_flow_limit_table_len(1000) != Err(22) || rps::flow_limit_table_len() != 4096 {
            return TestResult::Fail("a table length that is not a power of two must be -EINVAL");
        }
        if rps::set_flow_limit_table_len(256).is_err() || rps::flow_limit_table_len() != 256 {
            return TestResult::Fail("flow_limit_table_len 256 was refused");
        }
        TestResult::Pass
    })
}
kernel_test_in!("net/rps", smoke_rps_flow_limit_drops_a_dominant_flow);

/// `softnet_seq_show`: a line per online CPU, fifteen `%08x` columns with the
/// CPU in column 12; `processed` counts each `__netif_receive_skb_core`
/// round on the CPU, steered or not; the backlog length is columns 11/13.
fn smoke_rps_softnet_stat_lines() -> TestResult {
    isolated(|_| {
        let me = this_cpu();
        let text = rps::render_softnet_stat();
        let online = (0..narf_lib::smp::cpu_count().min(64))
            .filter(|c| narf_lib::smp::is_online(*c))
            .count();
        if text.lines().count() != online
            || text
                .lines()
                .any(|l| l.split(' ').count() != 15 || l.split(' ').any(|c| c.len() != 8))
        {
            return TestResult::Fail("softnet_stat lines are not fifteen %08x columns per CPU");
        }
        let before = softnet_column(me, 0).unwrap_or(0);
        rx_hashed(30100, 5);
        if softnet_column(me, 0) != Some(before.wrapping_add(1)) {
            return TestResult::Fail("a received frame did not count as processed on this CPU");
        }
        TestResult::Pass
    })
}
kernel_test_in!("net/rps", smoke_rps_softnet_stat_lines);

/// `rps_default_mask` (per namespace): `cpumask_parse`'s errors, `%*pb`
/// read-back, and `rx_queue_default_mask` giving a new queue the mask as
/// its map only in the mask's namespace and only when it is not empty.
fn smoke_rps_default_mask_seeds_new_queues() -> TestResult {
    isolated(|ifindex| {
        let me = this_cpu();
        if rps::show_rps_default_mask(0) != pb(0) {
            return TestResult::Fail("an unset rps_default_mask does not read as cpu_none_mask");
        }
        if rps::store_rps_default_mask(0, "zz") != Err(22)
            || rps::store_rps_default_mask(0, "123456789") != Err(75)
        {
            return TestResult::Fail("rps_default_mask parse errors are not bitmap_parse's");
        }
        rps::rx_queue_default_mask(0, ifindex, 3);
        if rps::show_rps_map(ifindex, 3) != pb(0) || rps::rps_needed() {
            return TestResult::Fail("an empty default mask installed a map");
        }
        if rps::store_rps_default_mask(0, &alloc::format!("{:x}\n", 1u64 << me)).is_err()
            || rps::show_rps_default_mask(0) != pb(1 << me)
        {
            return TestResult::Fail("rps_default_mask does not read back the stored CPU");
        }
        rps::rx_queue_default_mask(77, ifindex, 2);
        if rps::show_rps_map(ifindex, 2) != pb(0) {
            return TestResult::Fail("another namespace's queue took this namespace's mask");
        }
        rps::rx_queue_default_mask(0, ifindex, 3);
        if rps::show_rps_map(ifindex, 3) != pb(1 << me) || !rps::rps_needed() {
            return TestResult::Fail("a new queue did not take rps_default_mask as its map");
        }
        TestResult::Pass
    })
}
kernel_test_in!("net/rps", smoke_rps_default_mask_seeds_new_queues);

/// `dev->_rx` of a namespace's own `lo`: sysfs finds the device, and its queue is
/// not that of another namespace's `lo`, whose ifindex is the same.
fn smoke_rps_queues_of_a_namespace_loopback() -> TestResult {
    const NET: u64 = 0x7270_7331;
    isolated(|_| {
        crate::create_network_namespace(NET);
        let key = iface::sysfs_key(NET, "lo");
        let dev = iface::snapshot_by_sysfs_key(&key);
        let queue = rps::queue_dev(NET, iface::LOOPBACK_IFINDEX);
        let stored = rps::store_rps_flow_cnt(queue, 0, "8");
        let theirs = rps::show_rps_flow_cnt(queue, 0);
        let ours = rps::show_rps_flow_cnt(iface::LOOPBACK_IFINDEX, 0);
        crate::release_network_namespace(NET);
        if !dev.is_some_and(|dev| dev.net_ns_id == NET && dev.name == "lo") {
            return TestResult::Fail("sysfs does not find a namespace's own lo");
        }
        if stored.is_err() || theirs != "8\n" || ours != "0\n" {
            return TestResult::Fail("two namespaces' lo share a receive queue");
        }
        if rps::show_rps_flow_cnt(queue, 0) != "0\n" {
            return TestResult::Fail("the queue outlived its device");
        }
        TestResult::Pass
    })
}
kernel_test_in!("net/rps", smoke_rps_queues_of_a_namespace_loopback);

/// A driver whose channel count `ETHTOOL_SCHANNELS` changes.
#[derive(Debug)]
struct ChannelCtl(core::sync::atomic::AtomicU32);
impl crate::iface::DeviceControl for ChannelCtl {
    fn configure(&self, _: &crate::iface::DeviceConfig) -> Result<(), i32> {
        Ok(())
    }
    fn nic(&self) -> Option<&dyn crate::nic::NicControl> {
        Some(self)
    }
}
impl crate::nic::NicControl for ChannelCtl {
    fn settings(&self) -> crate::nic::Result<crate::nic::Settings> {
        let n = self.0.load(core::sync::atomic::Ordering::Relaxed) as u16;
        Ok(crate::nic::Settings {
            rx_entries: 256,
            tx_entries: 256,
            channels: n,
            coalesce_us: 0,
            rss: crate::rss::RssConfig::standard(usize::from(n), 128),
            link: crate::nic::LinkSettings::default(),
            pause: crate::nic::Pause::default(),
            eee: false,
            wake: 0,
        })
    }
    fn channels(&self) -> crate::nic::Result<crate::nic::Channels> {
        Ok(crate::nic::Channels {
            max_combined: 8,
            combined_count: self.0.load(core::sync::atomic::Ordering::Relaxed),
            ..crate::nic::Channels::default()
        })
    }
    fn set_channels(&self, ch: crate::nic::Channels) -> crate::nic::Result<()> {
        self.0
            .store(ch.combined_count, core::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}

/// `ethtool -L` lowering the RX channel count: the driver's
/// `netif_set_real_num_rx_queues` releases the queues past the new count
/// (`net_rx_queue_update_kobjects` → `rx_queue_release` frees their
/// `rps_map` and flow table), the remaining queues keep theirs.
fn smoke_rps_channel_change_releases_queues() -> TestResult {
    isolated(|ifindex| {
        let me = this_cpu();
        let ctl = alloc::sync::Arc::new(ChannelCtl(core::sync::atomic::AtomicU32::new(4)));
        if !iface::set_device_control(IFACE, ctl.clone()) {
            return TestResult::Fail("could not install the device control");
        }
        if rps::real_num_rx_queues(IFACE) != 4 {
            iface::unregister(IFACE);
            return TestResult::Fail("real_num_rx_queues does not follow the driver's channels");
        }
        let mask = alloc::format!("{:x}", 1u64 << me);
        for q in [0, 3] {
            let _ = rps::store_rps_map(ifindex, q, &mask);
            let _ = rps::store_rps_flow_cnt(ifindex, q, "8");
        }
        let mut cmd = [0u8; 36];
        cmd[0..4].copy_from_slice(&0x3du32.to_ne_bytes());
        cmd[32..36].copy_from_slice(&2u32.to_ne_bytes());
        let r = crate::ethtool::execute(IFACE, &mut cmd);
        // Read through the driver before the device goes: once unregistered
        // it has no `DeviceControl`, and `real_num_rx_queues` falls back to 1.
        let queues = rps::real_num_rx_queues(IFACE);
        let gone =
            rps::show_rps_map(ifindex, 3) == pb(0) && rps::show_rps_flow_cnt(ifindex, 3) == "0\n";
        let kept = rps::show_rps_map(ifindex, 0) == pb(1 << me);
        // A fresh registration for the next smoke (`rps::remove_device`).
        iface::unregister(IFACE);
        if r.is_err() || queues != 2 {
            return TestResult::Fail("ETHTOOL_SCHANNELS did not reach the driver");
        }
        if !gone || !kept {
            return TestResult::Fail("the channel change did not release only the removed queues");
        }
        TestResult::Pass
    })
}
kernel_test_in!("net/rps", smoke_rps_channel_change_releases_queues);

/// A driver with accelerated RFS: every CPU's nearest RX queue is `rmap`;
/// each `ndo_rx_flow_steer` is recorded and answers filter 7.
struct Steer {
    rmap: u16,
    calls: narf_lib::sync::IrqSafeSpinLock<Vec<(u16, u32)>>,
}
impl rps::RxFlowSteer for Steer {
    fn rx_cpu_rmap_lookup(&self, _cpu: u32) -> u16 {
        self.rmap
    }
    fn ndo_rx_flow_steer(
        &self,
        _skb: &crate::rx_core::RxSkb<'_>,
        rxq_index: u16,
        flow_id: u32,
    ) -> Result<u16, i32> {
        self.calls.lock().push((rxq_index, flow_id));
        Ok(7)
    }
}

/// `set_rps_cpu` with `CONFIG_RFS_ACCEL`: once RFS moves a flow to a CPU, a
/// driver with `rx_cpu_rmap`, `ndo_rx_flow_steer` and `NETIF_F_NTUPLE` is
/// asked to steer it to the RX queue nearest that CPU, and the flow's entry
/// moves to that queue's table with the filter id and hash
/// (`rps_may_expire_flow` keeps an active one). Nothing is asked without
/// `NETIF_F_NTUPLE`, for a frame already on that queue, or one whose queue
/// was not recorded.
fn smoke_rfs_accel_steers_to_the_cpus_queue() -> TestResult {
    isolated(|ifindex| {
        let Some(dev) = iface::lookup(IFACE) else {
            return TestResult::Fail("no device");
        };
        let me = this_cpu();
        let _ = rps::set_sock_flow_entries(256);
        let _ = rps::store_rps_flow_cnt(ifindex, 0, "64");
        let _ = rps::store_rps_flow_cnt(ifindex, 1, "64");
        let steer = alloc::sync::Arc::new(Steer {
            rmap: 1,
            calls: narf_lib::sync::IrqSafeSpinLock::new(Vec::new()),
        });
        rps::netif_set_rx_flow_steer(ifindex, Some(steer.clone()));
        let f = tcp_frame(PEER_IP, LOCAL_IP, 40031, 80);
        let meta = |hash| crate::RxMeta {
            rx_hash: hash,
            rx_hash_type: crate::RxHashType::L4,
            ..crate::RxMeta::default()
        };
        let run = |hash, queue| {
            rps::sock_rps_record_flow_hash(hash);
            rps::get_rps_cpu(&dev, &mut skb_of(&f, &meta(hash), queue))
        };
        let r = (|| {
            if run(0x0011_0000, Some(0)).map(|t| t.cpu) != Some(me)
                || !steer.calls.lock().is_empty()
            {
                return TestResult::Fail("a filter was asked for without NETIF_F_NTUPLE");
            }
            iface::set_hw_features(IFACE, 1 << 38, 1 << 38);
            let Some(t) = run(0x0022_0000, Some(0)) else {
                return TestResult::Fail("RFS did not steer the flow");
            };
            let Some((queue, flow_id)) = t.__flow() else {
                return TestResult::Fail("the RFS target has no flow entry");
            };
            if t.cpu != me || queue != 1 || *steer.calls.lock() != [(1, flow_id as u32)] {
                return TestResult::Fail("ndo_rx_flow_steer was not asked for the CPU's queue");
            }
            if rps::rps_may_expire_flow(ifindex, 1, flow_id as u32, 7)
                || !rps::rps_may_expire_flow(ifindex, 1, flow_id as u32, 8)
            {
                return TestResult::Fail("rps_may_expire_flow does not keep the active filter");
            }
            steer.calls.lock().clear();
            if run(0x0033_0000, Some(1)).is_none()
                || run(0x0044_0000, None).is_none()
                || !steer.calls.lock().is_empty()
            {
                return TestResult::Fail("a filter was asked for a frame already on its queue");
            }
            TestResult::Pass
        })();
        iface::set_hw_features(IFACE, 0, 0);
        r
    })
}
kernel_test_in!("net/rps", smoke_rfs_accel_steers_to_the_cpus_queue);

/// A UDP datagram from the peer's `sport` to `LOCAL_IP:dport` (no checksum).
fn udp_frame(sport: u16, dport: u16) -> Vec<u8> {
    use crate::pkt::{set_ipv4_checksum, write_eth_header, write_ipv4_header, ETH_HDR_LEN};
    let mut f = alloc::vec![0u8; ETH_HDR_LEN + 20 + 8 + 4];
    write_eth_header(&mut f, MAC, PEER_MAC, crate::pkt::ETHERTYPE_IPV4);
    write_ipv4_header(
        &mut f[ETH_HDR_LEN..],
        (20 + 8 + 4) as u16,
        crate::pkt::IP_PROTO_UDP,
        PEER_IP,
        LOCAL_IP,
    );
    set_ipv4_checksum(&mut f[ETH_HDR_LEN..ETH_HDR_LEN + 20]);
    let u = ETH_HDR_LEN + 20;
    f[u..u + 2].copy_from_slice(&sport.to_be_bytes());
    f[u + 2..u + 4].copy_from_slice(&dport.to_be_bytes());
    f[u + 4..u + 6].copy_from_slice(&12u16.to_be_bytes());
    f[u + 8..].copy_from_slice(b"rfs!");
    f
}

/// UDP RFS: `__udp_queue_rcv_skb` saves `skb->hash` in a connected socket's
/// `sk_rxhash` (`sock_rps_save_rxhash`), and `recvmsg` records it against
/// the reading CPU (`inet_recvmsg` → `sock_rps_record_flow`), so the flow is
/// then steered there; an unconnected socket records nothing.
fn smoke_rfs_udp_records_connected_flows() -> TestResult {
    isolated(|ifindex| {
        use crate::udp_sock::{self, SocketAddrV4, UdpOptions};
        let Some(dev) = iface::lookup(IFACE) else {
            return TestResult::Fail("no device");
        };
        let me = this_cpu();
        let _ = rps::set_sock_flow_entries(256);
        let _ = rps::store_rps_flow_cnt(ifindex, 0, "64");
        let meta = |hash| crate::RxMeta {
            rx_hash: hash,
            rx_hash_type: crate::RxHashType::L4,
            ..crate::RxMeta::default()
        };
        let rx = |sport, dport, hash| {
            let mut f = udp_frame(sport, dport);
            crate::tcp_stack::rx_handler_meta(None, IFACE, &mut f, &meta(hash), Some(0), false);
        };
        let Ok(connected) =
            udp_sock::udp_bind(SocketAddrV4::new(LOCAL_IP, 24150), UdpOptions::default())
        else {
            return TestResult::Fail("bind failed");
        };
        let Ok(open) =
            udp_sock::udp_bind(SocketAddrV4::new(LOCAL_IP, 24151), UdpOptions::default())
        else {
            udp_sock::udp_close(&connected);
            return TestResult::Fail("bind failed");
        };
        udp_sock::udp_connect(&connected, SocketAddrV4::new(PEER_IP, 41000));
        let steered = |hash| {
            rps::get_rps_cpu(
                &dev,
                &mut skb_of(&tcp_frame(PEER_IP, LOCAL_IP, 1, 2), &meta(hash), Some(0)),
            )
            .map(|t| t.cpu)
        };
        let r = (|| {
            rx(41000, 24150, 0x0055_0000);
            rx(41001, 24151, 0x0066_0000);
            if connected
                .sk_rxhash
                .load(core::sync::atomic::Ordering::Relaxed)
                != 0x0055_0000
                || open.sk_rxhash.load(core::sync::atomic::Ordering::Relaxed) != 0
            {
                return TestResult::Fail("sk_rxhash was not saved for the connected socket only");
            }
            let mut buf = [0u8; 16];
            if udp_sock::udp_recv(&connected, &mut buf).is_err()
                || udp_sock::udp_recv(&open, &mut buf).is_err()
            {
                return TestResult::Fail("the datagrams were not queued");
            }
            if steered(0x0055_0000) != Some(me) {
                return TestResult::Fail("recvmsg on the connected socket did not record its flow");
            }
            if steered(0x0066_0000).is_some() {
                return TestResult::Fail("an unconnected socket recorded a flow");
            }
            TestResult::Pass
        })();
        udp_sock::udp_close(&connected);
        udp_sock::udp_close(&open);
        r
    })
}
kernel_test_in!("net/rps", smoke_rfs_udp_records_connected_flows);
