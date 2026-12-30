// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! XPS / `tx_maxrate` (`net/core/dev.c` `get_xps_queue`,
//! `net/core/net-sysfs.c` `store_xps_map` / `tx_maxrate_store`).
//!
//! Expected values are Linux's: `bitmap_parse` / `%*pb` for
//! `xps_cpus` (over `nr_cpu_ids`) and `xps_rxqs` (over the RX queue
//! count, a wider mask `-EOVERFLOW`), the receive-queue map winning
//! over the CPU map, an unclaimed key falling back (here: `None`),
//! `kstrtouint(buf, 0)` for `tx_maxrate`, and a channel shrink
//! dropping the queues past the new count. Every smoke resets the
//! XPS state before returning, pass or fail: a map left behind would
//! steer every later test's frames.

#![allow(dead_code)]

extern crate alloc;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::iface::DevUid;
use crate::xps;

/// A device number no real interface takes in these smokes.
const DEV: DevUid = DevUid::from_raw(0x5850_5301);

fn isolated(body: impl FnOnce() -> TestResult) -> TestResult {
    xps::__reset_for_test();
    let r = body();
    xps::__reset_for_test();
    r
}

fn this_cpu() -> u32 {
    narf_lib::percpu::current_cpu() as u32
}

/// A frame whose flow hash is stable (`rss::tx_queue_for_frame`).
fn frame(sport: u16) -> [u8; 38] {
    crate::rss::flow_probe_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, sport, 80)
}

/// `netdev_pick_tx`: a frame goes to the queue that its connection is on, if the device has it
/// still, else to one of those for its priority by the hash of the connection, or among those
/// that XPS names, and only without one to that of its addresses.
fn smoke_tx_queue_by_the_hash_of_the_connection() -> TestResult {
    use crate::txq::{TxBackpressure, TxCharge, TxQueue, TxQueueGeometry, TxRefusal, TxSkbInfo};
    /// Eight queues, the upper four for priority 5.
    #[derive(Debug)]
    struct Nic;
    impl TxBackpressure for Nic {
        fn tx_queue_count(&self) -> u16 {
            8
        }
        fn tx_queue(&self, _: u16) -> Option<narf_lib::tcb_arena::TcbArc<TxQueue>> {
            Some(TxQueue::new(TxQueueGeometry {
                ring_len: 256,
                max_frame_descs: 20,
            }))
        }
        fn tx_select_queue(&self, _: &[u8]) -> u16 {
            7
        }
        fn tx_queue_valid_for_priority(&self, q: u16, priority: u32) -> bool {
            (q >= 4) == (priority == 5)
        }
        fn tx_link_speed_mbps(&self) -> u32 {
            0
        }
        fn try_xmit(&self, _: u16, _: crate::Frame, _: crate::TxMeta) -> Result<(), TxRefusal> {
            Ok(())
        }
        fn try_xmit_copy(
            &self,
            _: u16,
            _: &[u8],
            _: crate::TxMeta,
            _: Option<TxCharge>,
        ) -> Result<(), TxRefusal> {
            Ok(())
        }
    }
    let pick = |priority, hash, queue| {
        let info = TxSkbInfo {
            priority,
            hash,
            queue,
            ..Default::default()
        };
        xps::netdev_pick_tx(DEV, &Nic, &frame(1), info)
    };
    isolated(|| {
        if pick(0, 0, None) != 7 {
            return TestResult::Fail("a frame without a hash is not left to the driver");
        }
        // The high bits choose.
        let picked = [0x1000_0000, 0x4000_0000, 0x8000_0000, u32::MAX].map(|h| pick(0, h, None));
        if picked != [0, 1, 2, 3] || pick(5, 0x4000_0000, None) != 5 {
            return TestResult::Fail("the hash does not choose among the queues of the priority");
        }
        if pick(0, u32::MAX, Some(6)) != 6 || pick(0, u32::MAX, Some(8)) != 3 {
            return TestResult::Fail("the queue of the connection does not count");
        }
        let text = alloc::format!("{:x}\n", 1u64 << this_cpu());
        if xps::store_xps_cpus(DEV, 1, &text).is_err()
            || xps::store_xps_cpus(DEV, 2, &text).is_err()
        {
            return TestResult::Fail("storing the maps failed");
        }
        if (pick(0, 1, None), pick(0, u32::MAX, None)) != (1, 2) {
            return TestResult::Fail("the hash does not choose among the queues of XPS");
        }
        TestResult::Pass
    })
}
kernel_test_in!("net/xps", smoke_tx_queue_by_the_hash_of_the_connection);

/// `store_xps_map` / `show_xps_map` (CPUs) and `get_xps_queue`'s CPU
/// map: this CPU steered to queue 2 of 4, an empty mask removes it.
fn smoke_xps_cpus_store_show_and_pick() -> TestResult {
    isolated(|| {
        if xps::xps_needed() || xps::get_xps_queue(DEV, 4, None, &frame(1)).is_some() {
            return TestResult::Fail("unconfigured XPS steers a frame");
        }
        let me = this_cpu();
        let text = alloc::format!("{:x}\n", 1u64 << me);
        if xps::store_xps_cpus(DEV, 2, &text).is_err() || !xps::xps_needed() {
            return TestResult::Fail("storing this CPU's xps_cpus mask failed");
        }
        if !xps::show_xps_cpus(DEV, 2).contains(&alloc::format!("{:x}", 1u64 << me)) {
            return TestResult::Fail("xps_cpus does not read back the stored CPU");
        }
        if xps::get_xps_queue(DEV, 4, None, &frame(1)) != Some(2) {
            return TestResult::Fail("the CPU map did not steer this CPU to queue 2");
        }
        // A single-queue device has no choice: XPS has no effect.
        if xps::get_xps_queue(DEV, 1, None, &frame(1)).is_some() {
            return TestResult::Fail("XPS steered a single-queue device");
        }
        if xps::store_xps_cpus(DEV, 2, "zz") != Err(22) {
            return TestResult::Fail("a non-hex xps_cpus mask must be -EINVAL");
        }
        if xps::store_xps_cpus(DEV, 2, "0\n").is_err() || xps::xps_needed() {
            return TestResult::Fail("an empty xps_cpus mask did not remove the map");
        }
        TestResult::Pass
    })
}
kernel_test_in!("net/xps", smoke_xps_cpus_store_show_and_pick);

/// The receive-queue map wins over the CPU map (`get_xps_queue` tries
/// `XPS_RXQS` first), an unclaimed RX queue falls through to the CPU
/// map, and a mask wider than the RX queue count is `-EOVERFLOW`.
fn smoke_xps_rxqs_wins_over_cpus() -> TestResult {
    isolated(|| {
        let me = this_cpu();
        // CPU map: this CPU -> queue 1. RX map: rx queue 3 -> queue 2.
        if xps::store_xps_cpus(DEV, 1, &alloc::format!("{:x}\n", 1u64 << me)).is_err()
            || xps::store_xps_rxqs(DEV, 2, 4, "8\n").is_err()
            || !xps::xps_rxqs_needed()
        {
            return TestResult::Fail("storing the XPS maps failed");
        }
        if xps::show_xps_rxqs(DEV, 2, 4) != "8\n" {
            return TestResult::Fail("xps_rxqs does not read back over the RX queue count");
        }
        if xps::get_xps_queue(DEV, 4, Some(3), &frame(1)) != Some(2) {
            return TestResult::Fail("the receive-queue map did not win over the CPU map");
        }
        if xps::get_xps_queue(DEV, 4, Some(0), &frame(1)) != Some(1) {
            return TestResult::Fail("an unclaimed RX queue did not fall through to the CPU map");
        }
        if xps::store_xps_rxqs(DEV, 2, 4, "10\n") != Err(75) {
            return TestResult::Fail("an xps_rxqs bit past the RX queues must be -EOVERFLOW");
        }
        TestResult::Pass
    })
}
kernel_test_in!("net/xps", smoke_xps_rxqs_wins_over_cpus);

/// Several queues claiming one CPU: the flow hash picks among them,
/// stably per flow and only ever a claimant
/// (`reciprocal_scale(skb_get_hash(skb), len)`).
fn smoke_xps_hash_among_claimants() -> TestResult {
    isolated(|| {
        let me = this_cpu();
        let text = alloc::format!("{:x}\n", 1u64 << me);
        if xps::store_xps_cpus(DEV, 1, &text).is_err()
            || xps::store_xps_cpus(DEV, 3, &text).is_err()
        {
            return TestResult::Fail("storing the claimant maps failed");
        }
        let mut seen = [false; 4];
        for sport in 1..64u16 {
            let q = xps::get_xps_queue(DEV, 4, None, &frame(sport));
            match q {
                Some(1) | Some(3) => seen[usize::from(q.unwrap())] = true,
                _ => {
                    return TestResult::Fail("the hash picked a queue that does not claim the CPU")
                }
            }
            if xps::get_xps_queue(DEV, 4, None, &frame(sport)) != q {
                return TestResult::Fail("the same flow did not stay on its queue");
            }
        }
        if !seen[1] || !seen[3] {
            return TestResult::Fail("the hash never spread flows over both claimants");
        }
        TestResult::Pass
    })
}
kernel_test_in!("net/xps", smoke_xps_hash_among_claimants);

/// `tx_maxrate_store`'s `kstrtouint(buf, 0)` and the stored value;
/// a channel shrink drops maps and rate limits past the new count.
fn smoke_tx_maxrate_and_channel_shrink() -> TestResult {
    isolated(|| {
        if xps::show_tx_maxrate(DEV, 0) != "0\n" {
            return TestResult::Fail("an unconfigured queue is not unlimited");
        }
        for (text, want) in [("100\n", 100), ("0x64\n", 100), ("0144\n", 100), ("0\n", 0)] {
            if xps::parse_tx_maxrate(text) != Ok(want) {
                return TestResult::Fail("tx_maxrate does not parse as kstrtouint base 0");
            }
        }
        if xps::parse_tx_maxrate("fast\n") != Err(22)
            || xps::parse_tx_maxrate("4294967296\n") != Err(34)
        {
            return TestResult::Fail("a bad tx_maxrate must be -EINVAL / -ERANGE");
        }
        xps::set_tx_maxrate(DEV, 3, 250);
        let me = this_cpu();
        if xps::store_xps_cpus(DEV, 3, &alloc::format!("{:x}\n", 1u64 << me)).is_err() {
            return TestResult::Fail("storing the queue 3 map failed");
        }
        if xps::tx_maxrate(DEV, 3) != 250 || xps::show_tx_maxrate(DEV, 3) != "250\n" {
            return TestResult::Fail("tx_maxrate does not read back");
        }
        xps::netif_set_real_num_tx_queues(DEV, 2);
        if xps::tx_maxrate(DEV, 3) != 0 || xps::xps_needed() {
            return TestResult::Fail("a channel shrink kept a dropped queue's XPS state");
        }
        TestResult::Pass
    })
}
kernel_test_in!("net/xps", smoke_tx_maxrate_and_channel_shrink);
