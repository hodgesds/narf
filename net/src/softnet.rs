// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Frames that software devices hand back to the stack, and the limit on
//! stacked transmits: Linux `net/core/dev.c` (`netif_rx`,
//! `enqueue_to_backlog`, `process_backlog`, `__dev_queue_xmit`'s
//! `dev_xmit_recursion`) and `include/net/gro_cells.h`.
//!
//! A software device receives a frame in the middle of someone else's call:
//! a veth end inside its peer's transmit, a tunnel inside the outer packet's
//! receive. [`netif_rx`] keeps that from nesting. The first frame on a CPU
//! is received at once; a frame that arrives while one is being received
//! waits in the CPU's backlog, and the call that started the round receives
//! it afterwards. The kernel stack a frame needs therefore does not depend
//! on how many devices or headers it goes through, and a frame a caller sends
//! is normally still delivered when the call returns.
//!
//! Nor does it depend on how deep in its own stack that call is: a round runs
//! on the CPU's stack for it ([`narf_memory::softirq_stack`], Linux
//! `do_softirq_own_stack`).
//!
//! One round receives at most [`DEV_WEIGHT`] waiting frames. What is left is
//! received by a task on that CPU (Linux: ksoftirqd), which shares the CPU
//! with the other tasks there.

extern crate alloc;

use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbDeque;
use narf_lib::tcb_arena::TcbVec;

use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::sync::IrqSafeSpinLock;

use crate::iface::{self, DevUid, NetIfaceSnapshot};
use crate::rps::NETDEV_MAX_BACKLOG;
use crate::tun_pi::WriteCharge;
use crate::xfrm::espintcp::Outgoing;

/// `dev_weight` (`net.core.dev_weight`): the waiting frames one round takes.
const DEV_WEIGHT: usize = 64;

/// Where the stack takes over a received frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Entry {
    /// An Ethernet frame, counted on its device
    /// ([`iface::on_native_rx_frame`]).
    Frame,
    /// An Ethernet frame on loopback ([`crate::tcp_stack::rx_handler_meta`]).
    Loopback,
    /// The Ethernet frame a tunnel device built around an inner packet
    /// ([`crate::tcp_stack::rx_handler_meta`]).
    Tunnel,
    /// An Ethernet frame that another device passes on
    /// ([`crate::rx_core::netif_receive_handed`]).
    Handed {
        meta: crate::RxMeta,
        queue: Option<u16>,
        pkt_type: u8,
    },
    /// The Ethernet frame that a file with `IFF_NAPI` wrote to its tun device,
    /// which is counted ([`crate::tun_pi::napi_receive`]).
    Napi {
        offload: crate::gso::Offload,
        queue: Option<u16>,
    },
    /// An IPv6 packet, without a link header.
    Ipv6,
    /// An IP packet an SA decapsulated on an xfrm interface that left the
    /// SA's namespace ([`crate::xfrm::input::rcv_decapsulated`]).
    Decapsulated { csum_unnecessary: bool },
}

/// One waiting frame. The device is looked up again when its turn comes.
#[derive(Debug)]
struct Waiting {
    net_ns_id: u64,
    dev: DevUid,
    entry: Entry,
    frame: Vec<u8>,
    /// What the frame takes of its sender's buffer until it is received.
    charge: Option<WriteCharge>,
}

/// What waits in a backlog.
#[derive(Debug)]
enum Work {
    Frame(Waiting),
    /// An ESP packet for a TCP connection: Linux has a queue of its own for it
    /// (`xfrm_trans_queue_net`), which a tasklet empties, on the same stack.
    EspInTcp(Outgoing),
}

/// `softnet_data->input_pkt_queue` of one CPU.
#[derive(Debug)]
struct Backlog {
    queue: TcbDeque<Work>,
    /// `NAPI_STATE_SCHED`: a call or a task receives this queue. Only that
    /// owner clears it, under the lock and with the queue empty, so a frame
    /// queued while it is set is always received.
    draining: bool,
}

static BACKLOG: [IrqSafeSpinLock<Backlog>; MAX_CPUS] = [const {
    IrqSafeSpinLock::new(Backlog {
        queue: TcbDeque::new(),
        draining: false,
    })
}; MAX_CPUS];

/// `netif_rx`: receive `frame` on `dev`, now or, when this CPU is already
/// receiving a frame this way, as soon as that one is done. `false` when the
/// backlog is past `netdev_max_backlog` and the frame was dropped.
///
/// The security path of a packet around `frame` does not carry over
/// (`skb_scrub_packet`).
pub(crate) fn netif_rx(dev: &NetIfaceSnapshot, frame: Vec<u8>, entry: Entry) -> bool {
    netif_rx_charged(dev, frame, entry, None)
}

/// [`netif_rx`] of a frame that takes `charge` of its sender's buffer until the
/// stack is done with it.
pub(crate) fn netif_rx_charged(
    dev: &NetIfaceSnapshot,
    frame: Vec<u8>,
    entry: Entry,
    charge: Option<WriteCharge>,
) -> bool {
    let _stack = crate::crossing::into_stack();
    // `local_bh_disable`: the task that receives the CPU's backlog keeps the
    // CPU until the round is over.
    let _bh = narf_scheduler::preempt_disable();
    let cpu = current_cpu().min(MAX_CPUS - 1);
    let mut owned = Some((frame, charge));
    let waits = wait_in_backlog(cpu, || {
        let (frame, charge) = owned.take()?;
        narf_memory::debug_assert_shared(frame.as_slice());
        Some(Work::Frame(Waiting {
            net_ns_id: dev.net_ns_id,
            dev: dev.uid,
            entry,
            frame,
            charge,
        }))
    });
    match waits {
        Turn::Waits => return true,
        Turn::Dropped => {
            iface::note_rx_drop(&dev.name, 1);
            return false;
        }
        Turn::Round => {}
    }
    let first = || {
        if let Some((mut frame, charge)) = owned.take() {
            deliver(dev, &mut frame, entry);
            drop(charge);
        }
    };
    if !process_backlog(cpu, first) {
        defer(cpu);
    }
    true
}

/// `xfrm_trans_queue_net`: hand `packet` to its TCP connection, now or, in the
/// middle of a round, when what it receives is done. `false` when the backlog is
/// full and the packet was dropped.
pub(crate) fn queue_esp_in_tcp(packet: Outgoing) -> bool {
    let _stack = crate::crossing::into_stack();
    // `local_bh_disable`
    let _bh = narf_scheduler::preempt_disable();
    let cpu = current_cpu().min(MAX_CPUS - 1);
    let mut owned = Some(packet);
    match wait_in_backlog(cpu, || owned.take().map(Work::EspInTcp)) {
        Turn::Waits => return true,
        Turn::Dropped => return false,
        Turn::Round => {}
    }
    let first = || {
        if let Some(packet) = owned.take() {
            packet.push();
        }
    };
    if !process_backlog(cpu, first) {
        defer(cpu);
    }
    true
}

/// What becomes of the work of a caller.
enum Turn {
    /// The caller has the queue, and does its work in a round of its own.
    Round,
    /// It was added to the queue.
    Waits,
    /// The queue is full.
    Dropped,
}

/// `enqueue_to_backlog`: add `work` to the queue of `cpu`, which the caller is
/// on and stays on, or else take the queue for a round.
fn wait_in_backlog(cpu: usize, work: impl FnOnce() -> Option<Work>) -> Turn {
    let mut backlog = BACKLOG[cpu].lock();
    // The stack for received frames is taken, by a task that empties the queue
    // of another CPU: this work, an answer or an interrupt's, waits for a task
    // of its own.
    let stack_taken = !backlog.draining && narf_memory::softirq_stack::in_use();
    if !backlog.draining && !stack_taken {
        backlog.draining = true;
        return Turn::Round;
    }
    if backlog.queue.len() > NETDEV_MAX_BACKLOG {
        return Turn::Dropped;
    }
    if let Some(work) = work() {
        backlog.queue.push_back(work);
    }
    backlog.draining = true;
    drop(backlog);
    if stack_taken {
        defer(cpu);
    }
    Turn::Waits
}

/// Let `poll` receive what devices have, as a round of this CPU's backlog: for
/// a caller that waits for a frame and looks for it itself. The frames that
/// software devices hand back meanwhile are received before this returns. In
/// Linux the softirq does this while the caller sleeps, on the same stack.
pub(crate) fn poll_devices(poll: impl FnOnce() -> bool) -> bool {
    // `local_bh_disable`
    let _bh = narf_scheduler::preempt_disable();
    let cpu = current_cpu().min(MAX_CPUS - 1);
    let mut any = false;
    if narf_memory::softirq_stack::in_use() {
        // Within a round, which receives what is handed back.
        // SAFETY: preemption is off until this returns, and a poll does not
        // sleep.
        unsafe { narf_memory::softirq_stack::run(|| any = poll()) };
        return any;
    }
    // Set already, it is that of a task which goes on with the queue when it
    // runs again, and finds it as this leaves it.
    let waits = core::mem::replace(&mut BACKLOG[cpu].lock().draining, true);
    if !process_backlog(cpu, || any = poll()) && !waits {
        defer(cpu);
    }
    any
}

/// `process_backlog`: do `first`, then receive up to [`DEV_WEIGHT`] waiting
/// frames, all on the stack that this CPU has for it. `true` when none is left
/// and the queue is released.
fn process_backlog(cpu: usize, first: impl FnOnce()) -> bool {
    let _stack = crate::crossing::into_stack();
    let _bh = narf_scheduler::preempt_disable();
    let mut first = Some(first);
    let mut left = DEV_WEIGHT;
    loop {
        // SAFETY: preemption is off until this returns, and the receive path
        // does not sleep, as in `__do_softirq`.
        unsafe {
            narf_memory::softirq_stack::run(|| {
                if let Some(first) = first.take() {
                    first();
                }
                receive_waiting(cpu, &mut left);
            });
        }
        // Released only here, off that stack: an interrupt that finds the queue
        // free begins a round of its own, for which it should find the stack
        // free too.
        let mut backlog = BACKLOG[cpu].lock();
        backlog.draining = !backlog.queue.is_empty();
        if !backlog.draining || left == 0 {
            return !backlog.draining;
        }
    }
}

/// Receive waiting frames until there is none or `left` is used up.
fn receive_waiting(cpu: usize, left: &mut usize) {
    while *left > 0 {
        // A statement of its own: the lock is free again before the frame is
        // received.
        let next = BACKLOG[cpu].lock().queue.pop_front();
        let Some(work) = next else {
            return;
        };
        *left -= 1;
        let mut waiting = match work {
            Work::Frame(waiting) => waiting,
            Work::EspInTcp(packet) => {
                packet.push();
                continue;
            }
        };
        // `flush_backlog`: a frame does not outlive its device, or follow it
        // into another namespace.
        let dev = iface::lookup_uid(waiting.dev);
        if let Some(dev) = dev.filter(|dev| dev.net_ns_id == waiting.net_ns_id) {
            deliver(&dev, &mut waiting.frame, waiting.entry);
        }
        drop(waiting.charge);
    }
}

/// `wakeup_softirqd`: a task receives what the round left. The queue stays
/// claimed until the task has emptied it.
#[cold]
#[inline(never)]
fn defer(cpu: usize) {
    #[cfg(any(test, feature = "kernel-test"))]
    if kernel_smoke::HOLD.load(core::sync::atomic::Ordering::Acquire) {
        BACKLOG[cpu].lock().draining = false;
        return;
    }
    let spec = crate::napi::rx_deferral_spec(cpu as u32)
        .unwrap_or_else(|| crate::napi::rx_pump_spec(cpu as u32));
    narf_scheduler::spawn_with_spec(
        async move {
            while !process_backlog(cpu, || {}) {
                narf_scheduler::yield_now().await;
            }
        },
        spec,
    );
}

fn deliver(dev: &NetIfaceSnapshot, frame: &mut [u8], entry: Entry) {
    crate::xfrm::input::without_sec_path(|| match entry {
        Entry::Frame => iface::on_native_rx_frame(&dev.name, frame),
        Entry::Loopback => crate::tcp_stack::rx_handler_meta(
            Some(dev),
            &dev.name,
            frame,
            &crate::RxMeta::default(),
            None,
            // The generic XDP program is that of the initial namespace's `lo`:
            // programs go by the name of the device.
            dev.net_ns_id != 0,
        ),
        Entry::Tunnel => {
            crate::tcp_stack::rx_handler_meta(
                Some(dev),
                &dev.name,
                frame,
                &crate::RxMeta::default(),
                None,
                false,
            );
            if dev.software_gro {
                crate::tcp_stack::gro_flush();
            }
        }
        Entry::Handed {
            meta,
            queue,
            pkt_type,
        } => crate::rx_core::netif_receive_handed(dev, frame, &meta, queue, pkt_type),
        Entry::Napi { offload, queue } => {
            crate::tun_pi::napi_receive(dev, frame, &offload, queue);
        }
        Entry::Ipv6 => {
            let _ = crate::ipv6_stack::rx_frame_csum(dev.net_ns_id, &dev.name, frame, false);
        }
        Entry::Decapsulated { csum_unnecessary } => {
            crate::xfrm::input::rcv_decapsulated(dev, frame, csum_unnecessary);
        }
    });
}

// ── Stacked transmits (`dev_xmit_recursion`) ────────────────────────────

/// `XMIT_RECURSION_LIMIT` (net/core/dev.h).
pub(crate) const XMIT_RECURSION_LIMIT: u32 = 8;
/// The stack that a transmit into a further device must leave free: a hardware
/// driver, or the drop path, still runs on top of it.
const XMIT_STACK_RESERVE: usize = 16 * 1024;

const DEPTH_SHARDS: usize = 64;

/// The transmits in progress, as `(context, depth)`. Linux counts per CPU,
/// with bottom halves off; a NARF transmit can be preempted and can move to
/// another CPU, so the count belongs to the task that transmits.
static XMIT_DEPTH: [IrqSafeSpinLock<TcbVec<(u64, u32)>>; DEPTH_SHARDS] =
    [const { IrqSafeSpinLock::new(TcbVec::new()) }; DEPTH_SHARDS];

fn depth_shard(context: u64) -> &'static IrqSafeSpinLock<TcbVec<(u64, u32)>> {
    &XMIT_DEPTH[context as usize % DEPTH_SHARDS]
}

/// The current task, or this CPU when no task runs on it.
fn context() -> u64 {
    match narf_scheduler::current_task_id().raw() {
        0 => (1 << 63) | current_cpu() as u64,
        task => task,
    }
}

/// Whether the stack that this runs on, a task's or the CPU's for received
/// frames, is nearly used up.
fn stack_low() -> bool {
    let marker = 0u8;
    let here = core::ptr::from_ref(&marker) as usize;
    [
        narf_scheduler::stackful::current_stack_range(),
        narf_memory::softirq_stack::bounds(),
    ]
    .into_iter()
    .flatten()
    .any(|(bottom, top)| (bottom..top).contains(&here) && here - bottom < XMIT_STACK_RESERVE)
}

/// One device's `ndo_start_xmit` in progress (`dev_xmit_recursion_inc`).
#[derive(Debug)]
pub(crate) struct XmitRecursion {
    context: u64,
}

impl XmitRecursion {
    /// Start a device's transmit inside those already in progress; `None`
    /// ("Dead loop on virtual device") past [`XMIT_RECURSION_LIMIT`].
    pub(crate) fn enter() -> Option<Self> {
        if stack_low() {
            return None;
        }
        let context = context();
        let mut depths = depth_shard(context).lock();
        match depths.iter().position(|(c, _)| *c == context) {
            Some(at) if depths[at].1 > XMIT_RECURSION_LIMIT => return None,
            Some(at) => depths[at].1 += 1,
            None => depths.push((context, 1)),
        }
        Some(Self { context })
    }
}

impl Drop for XmitRecursion {
    fn drop(&mut self) {
        let mut depths = depth_shard(self.context).lock();
        if let Some(at) = depths.iter().position(|(c, _)| *c == self.context) {
            depths[at].1 -= 1;
            if depths[at].1 == 0 {
                depths.swap_remove(at);
            }
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;
    use crate::netlink_route::link_ops::{rtnl_link_ops_get, LinkReq};

    /// Leave what a round did not receive in the queue instead of handing it
    /// to a task, so that a test sees one round only.
    pub(super) static HOLD: AtomicBool = AtomicBool::new(false);

    const BRIDGE: &str = "softnetbr";
    const VETH_A: &str = "softnet0";
    const VETH_B: &str = "softnet1";

    /// A broadcast frame of an experimental ethertype, for no protocol.
    fn broadcast() -> [u8; 60] {
        let mut frame = [0u8; 60];
        frame[..6].fill(0xff);
        frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0x5f, 1]);
        frame[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
        frame
    }

    fn received() -> u64 {
        [VETH_A, VETH_B]
            .iter()
            .filter_map(|name| iface::lookup(name))
            .map(|dev| dev.stats.rx_packets)
            .sum()
    }

    fn pair() -> Result<(), &'static str> {
        iface::install_native_rx_handler(crate::tcp_stack::rx_handler_native);
        let ops = rtnl_link_ops_get("veth").ok_or("no veth kind")?;
        let req = LinkReq {
            ifname: Some(VETH_A),
            ..LinkReq::default()
        };
        let data = crate::veth_tests::peer_data(VETH_B);
        (ops.newlink)(&req, Some(&data)).map_err(|_| "no veth pair")?;
        iface::set_link_state(VETH_A, true);
        iface::set_link_state(VETH_B, true);
        Ok(())
    }

    fn cleanup() {
        for (kind, name) in [("veth", VETH_A), ("bridge", BRIDGE)] {
            if iface::lookup(name).is_none() {
                continue;
            }
            if let Some(del) = rtnl_link_ops_get(kind).and_then(|ops| ops.dellink) {
                let _ = del(name);
            }
        }
    }

    fn result(run: Result<(), &'static str>) -> TestResult {
        match run {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }

    /// Both ends of a veth pair in one bridge send a broadcast round forever.
    /// The transmit that started it returns after one round's frames.
    fn smoke_netif_rx_bounds_a_frame_that_goes_round() -> TestResult {
        cleanup();
        HOLD.store(true, Ordering::Release);
        let run = (|| -> Result<(), &'static str> {
            pair()?;
            let ops = rtnl_link_ops_get("bridge").ok_or("no bridge kind")?;
            let req = LinkReq {
                ifname: Some(BRIDGE),
                ..LinkReq::default()
            };
            (ops.newlink)(&req, None).map_err(|_| "no bridge")?;
            iface::set_link_state(BRIDGE, true);
            for port in [VETH_A, VETH_B] {
                crate::bridge::add_port(BRIDGE, port).map_err(|_| "no port")?;
            }
            let before = received();
            iface::lookup(VETH_A)
                .ok_or("the veth is gone")?
                .xmit(&broadcast())
                .map_err(|_| "veth transmit")?;
            let rounds = received() - before;
            if rounds < 2 {
                return Err("the frame did not go round");
            }
            // Another transmit meanwhile, a timer's say, runs its own round.
            if rounds > 4 * (DEV_WEIGHT as u64 + 1) {
                return Err("one transmit received more than its rounds' frames");
            }
            Ok(())
        })();
        cleanup();
        for backlog in &BACKLOG {
            let left = {
                let mut backlog = backlog.lock();
                if backlog.draining {
                    TcbDeque::new()
                } else {
                    core::mem::take(&mut backlog.queue)
                }
            };
            drop(left);
        }
        HOLD.store(false, Ordering::Release);
        result(run)
    }
    kernel_test_in!("net/softnet", smoke_netif_rx_bounds_a_frame_that_goes_round);

    /// A frame sent on a veth end has been received when the call returns,
    /// and so has the answer the receiver sends back meanwhile.
    fn smoke_netif_rx_delivers_before_the_sender_returns() -> TestResult {
        cleanup();
        let run = (|| -> Result<(), &'static str> {
            pair()?;
            iface::netdev_rx_handler_register(VETH_B, answer).map_err(|_| "no rx handler")?;
            let count = |name: &str| iface::lookup(name).map_or(0, |dev| dev.stats.rx_packets);
            let before = (count(VETH_A), count(VETH_B));
            iface::lookup(VETH_A)
                .ok_or("the veth is gone")?
                .xmit(&broadcast())
                .map_err(|_| "veth transmit")?;
            let after = (count(VETH_A), count(VETH_B));
            iface::netdev_rx_handler_unregister(VETH_B);
            if after != (before.0 + 1, before.1 + 1) {
                return Err("the frame or its answer was not received in the call");
            }
            Ok(())
        })();
        cleanup();
        result(run)
    }
    kernel_test_in!(
        "net/softnet",
        smoke_netif_rx_delivers_before_the_sender_returns
    );

    /// An rx handler that sends the frame back.
    fn answer(
        dev: &NetIfaceSnapshot,
        frame: &mut [u8],
        _meta: &crate::RxMeta,
        _queue: Option<u16>,
    ) -> iface::RxHandlerResult {
        let _ = dev.xmit(frame);
        iface::RxHandlerResult::Consumed
    }

    static ON_OWN_STACK: AtomicBool = AtomicBool::new(false);
    static SENDER_FOUND: AtomicBool = AtomicBool::new(false);

    /// An rx handler that notes which stack it runs on, and whether a walk of
    /// the callers from there leads to [`send_from`].
    fn note_stack(
        _dev: &NetIfaceSnapshot,
        _frame: &mut [u8],
        _meta: &crate::RxMeta,
        _queue: Option<u16>,
    ) -> iface::RxHandlerResult {
        ON_OWN_STACK.store(narf_memory::softirq_stack::on_it(), Ordering::Release);
        let sender = send_from as usize as u64;
        narf_scheduler::unwind::walk_callers(|address| {
            let found = address.wrapping_sub(sender) < 4096;
            SENDER_FOUND.fetch_or(found, Ordering::Release);
            !found
        });
        iface::RxHandlerResult::Consumed
    }

    /// Send a broadcast on `dev`.
    #[inline(never)]
    fn send_from(dev: &NetIfaceSnapshot) -> bool {
        // Not in tail position, which would leave no frame of this function.
        core::hint::black_box(dev.xmit(&broadcast()).is_ok())
    }

    /// A frame is received on the CPU's stack for that and not on the sender's,
    /// where the sender goes on afterwards, and a walk of the frames leads from
    /// the one to the other.
    fn smoke_netif_rx_receives_on_the_softirq_stack() -> TestResult {
        cleanup();
        let run = (|| -> Result<(), &'static str> {
            pair()?;
            ON_OWN_STACK.store(false, Ordering::Release);
            SENDER_FOUND.store(false, Ordering::Release);
            iface::netdev_rx_handler_register(VETH_B, note_stack).map_err(|_| "no rx handler")?;
            let sent = send_from(&iface::lookup(VETH_A).ok_or("the veth is gone")?);
            let after = narf_memory::softirq_stack::on_it();
            iface::netdev_rx_handler_unregister(VETH_B);
            if !sent {
                return Err("veth transmit");
            }
            if !ON_OWN_STACK.load(Ordering::Acquire) {
                return Err("the frame was received on the sender's stack");
            }
            if after {
                return Err("the sender goes on on the stack for received frames");
            }
            if !SENDER_FOUND.load(Ordering::Acquire) {
                return Err("the walk of the callers does not reach the sender");
            }
            Ok(())
        })();
        cleanup();
        result(run)
    }
    kernel_test_in!("net/softnet", smoke_netif_rx_receives_on_the_softirq_stack);

    /// What a caller that polls receives, it receives on that stack too, and
    /// after it what a software device handed back.
    fn smoke_poll_devices_is_a_round_of_the_backlog() -> TestResult {
        cleanup();
        let run = (|| -> Result<(), &'static str> {
            pair()?;
            let dev = iface::lookup(VETH_A).ok_or("the veth is gone")?;
            let before = received();
            let (mut on_it, mut sent, mut early) = (false, false, false);
            let any = poll_devices(|| {
                on_it = narf_memory::softirq_stack::on_it();
                sent = dev.xmit(&broadcast()).is_ok();
                early = received() != before;
                true
            });
            if !any || !sent {
                return Err("veth transmit");
            }
            if !on_it {
                return Err("the poll ran on the caller's stack");
            }
            if early {
                return Err("a frame was received within the poll");
            }
            if received() != before + 1 {
                return Err("the frame was not received when the poll was over");
            }
            Ok(())
        })();
        cleanup();
        result(run)
    }
    kernel_test_in!("net/softnet", smoke_poll_devices_is_a_round_of_the_backlog);

    const LOOP: &str = "softnetloop";
    static ENTERED: AtomicU32 = AtomicU32::new(0);

    /// A device whose transmit sends on the device itself.
    fn transmit_again(_cookie: u64, frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        ENTERED.fetch_add(1, Ordering::Relaxed);
        iface::lookup(LOOP).ok_or(())?.xmit(frame)
    }

    /// `dev_xmit_recursion`: a transmit that leads back to itself is refused
    /// past `XMIT_RECURSION_LIMIT`, and the next transmit starts from zero.
    fn smoke_xmit_recursion_limit() -> TestResult {
        let mac = [0x02, 0, 0, 0, 0x5f, 2];
        let Ok(name) = iface::try_register_with_context(0, LOOP, mac, 0, transmit_again, 0) else {
            return TestResult::Fail("could not register the device");
        };
        iface::set_link_state(&name, true);
        let run = (|| -> Result<(), &'static str> {
            for _ in 0..2 {
                ENTERED.store(0, Ordering::Relaxed);
                let sent = iface::lookup(&name)
                    .ok_or("the device is gone")?
                    .xmit(&broadcast());
                if sent.is_ok() {
                    return Err("a transmit that never reaches a wire succeeded");
                }
                if ENTERED.load(Ordering::Relaxed) != XMIT_RECURSION_LIMIT + 1 {
                    return Err("the device was not entered 1 + XMIT_RECURSION_LIMIT times");
                }
            }
            Ok(())
        })();
        iface::unregister(&name);
        result(run)
    }
    kernel_test_in!("net/softnet", smoke_xmit_recursion_limit);
}
