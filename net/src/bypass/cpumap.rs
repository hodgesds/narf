// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The cpumap's receive side — Linux `kernel/bpf/cpumap.c`
//! (`cpu_map_enqueue`, `bq_enqueue`, `bq_flush_to_queue`,
//! `cpu_map_kthread_run`) and `net/core/xdp.c`
//! (`__xdp_build_skb_from_frame`).
//!
//! A native driver's `XDP_REDIRECT` into a cpumap hands its `xdp_frame` to
//! the target CPU ([`cpu_map_enqueue`]); that CPU's cpumap thread
//! ([`cpu_map_kthread_run`], a task pinned to the CPU, as Linux's kthread
//! is bound to it) builds the skb from the frame and passes it to the
//! stack. The skb carries what `__xdp_build_skb_from_frame` gives it: the
//! receiving device (`xdpf->dev_rx`) and the protocol — and *not* the
//! driver's checksum verdict, RX hash or recorded RX queue ("Optional SKB
//! info, currently missing"), nor a stripped VLAN tag or hardware
//! timestamp. NARF's skb has no metadata area, so `xdpf->metasize` bytes
//! (`skb_metadata_set`) are not carried.
//!
//! Linux sizes each entry's `ptr_ring` by the map value's `qsize`; NARF
//! has one queue per CPU of [`CPU_MAP_QSIZE`] frames (a full queue drops
//! the frame, `bq_flush_to_queue`'s `xdp_return_frame_rx_napi`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::Waker;
use narf_lib::tcb_arena::TcbDeque;

use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::IrqSafeSpinLock;

use super::xdp_frame::XdpFrameBuf;

/// The frames one CPU's cpumap queue holds (the `qsize` the samples and
/// `xdp-tools` default to).
pub const CPU_MAP_QSIZE: usize = 2048;

/// `CPUMAP_BATCH`: frames one pass of the thread takes.
const CPUMAP_BATCH: usize = 8;

const EINVAL: i32 = 22;

struct CpuQueue {
    queue: IrqSafeSpinLock<TcbDeque<XdpFrameBuf>>,
    waker: IrqSafeSpinLock<Option<Waker>>,
    spawned: AtomicBool,
    /// `stats.drops` of the entry (queue full).
    drops: AtomicU64,
    /// `stats.pass` (frames the thread passed to the stack).
    passed: AtomicU64,
}

static QUEUES: [CpuQueue; MAX_CPUS] = [const {
    CpuQueue {
        queue: IrqSafeSpinLock::new(TcbDeque::new()),
        waker: IrqSafeSpinLock::new(None),
        spawned: AtomicBool::new(false),
        drops: AtomicU64::new(0),
        passed: AtomicU64::new(0),
    }
}; MAX_CPUS];

/// In tests, no thread is spawned: the test drains with
/// [`__drain_for_test`].
static INLINE_FOR_TEST: AtomicBool = AtomicBool::new(false);

/// `cpu_map_enqueue(rcpu, xdpf, dev_rx)` → `bq_enqueue` / `bq_flush_to_queue`:
/// the frame joins CPU `cpu`'s queue and the CPU's thread is woken
/// (`wake_up_process`). `-EINVAL` for a CPU past `nr_cpu_ids` or offline
/// (the map refuses such an entry); a full queue returns the frame
/// (`xdp_return_frame_rx_napi`) and counts a drop, which is not an error to
/// the redirecting driver.
pub fn cpu_map_enqueue(cpu: u32, xdpf: XdpFrameBuf) -> Result<(), i32> {
    let _stack = crate::crossing::into_stack();
    super::xdp_dev::debug_assert_frame_shared(&xdpf);
    let c = cpu as usize;
    if c >= MAX_CPUS || c >= narf_lib::smp::online_count() as usize {
        return Err(-EINVAL);
    }
    let q = &QUEUES[c];
    {
        let mut g = q.queue.lock();
        if g.len() >= CPU_MAP_QSIZE {
            drop(g);
            q.drops.fetch_add(1, Ordering::Relaxed);
            xdpf.xdp_return_frame();
            return Ok(());
        }
        g.push_back(xdpf);
    }
    schedule(cpu);
    Ok(())
}

/// Wake (spawning on first use) CPU `cpu`'s cpumap thread.
fn schedule(cpu: u32) {
    if INLINE_FOR_TEST.load(Ordering::Acquire) {
        return;
    }
    let q = &QUEUES[cpu as usize];
    if !q.spawned.swap(true, Ordering::AcqRel) {
        // A normal-class thread bound to its CPU (`kthread_bind`).
        let mut spec = crate::napi::rx_pump_spec(cpu);
        spec.class = narf_scheduler::SchedClass::Default;
        narf_scheduler::spawn_with_spec(cpu_map_kthread_run(cpu), spec);
        return;
    }
    let w = q.waker.lock().take();
    if let Some(w) = w {
        w.wake();
    }
}

/// `__xdp_build_skb_from_frame` + `netif_receive_skb_list` for one frame:
/// the linear data and frags as one skb on `xdpf->dev_rx`, with no driver
/// fields and no recorded RX queue. A frame whose device went away is
/// returned. The frame is returned once the stack has it.
fn build_and_receive(xdpf: XdpFrameBuf) {
    let Some(dev) = crate::iface::lookup_port(xdpf.dev_rx) else {
        return;
    };
    let mut bytes = xdpf.view().to_vec();
    drop(xdpf);
    let meta = crate::RxMeta::default();
    crate::iface::on_native_rx_meta(&dev.name, &mut bytes, &meta, None);
}

/// One pass of CPU `cpu`'s thread: at most `CPUMAP_BATCH` frames. Returns
/// how many ran.
fn run_batch(cpu: usize) -> usize {
    let _stack = crate::crossing::into_stack();
    let q = &QUEUES[cpu];
    let mut frames: Vec<XdpFrameBuf> = Vec::with_capacity(CPUMAP_BATCH);
    {
        let mut g = q.queue.lock();
        while frames.len() < CPUMAP_BATCH {
            match g.pop_front() {
                Some(f) => frames.push(f),
                None => break,
            }
        }
    }
    let n = frames.len();
    for f in frames {
        build_and_receive(f);
        q.passed.fetch_add(1, Ordering::Relaxed);
    }
    if n != 0 {
        crate::tcp_stack::gro_flush();
    }
    n
}

/// `cpu_map_kthread_run`: wait for frames, take them in batches,
/// `cond_resched` between batches.
async fn cpu_map_kthread_run(cpu: u32) {
    let cpu = cpu as usize;
    loop {
        core::future::poll_fn(|cx| {
            let q = &QUEUES[cpu];
            *q.waker.lock() = Some(cx.waker().clone());
            if q.queue.lock().is_empty() {
                core::task::Poll::Pending
            } else {
                core::task::Poll::Ready(())
            }
        })
        .await;
        while run_batch(cpu) != 0 {
            narf_scheduler::yield_now().await;
        }
    }
}

/// CPU `cpu`'s `(passed, drops)`.
pub fn cpu_map_stats(cpu: usize) -> (u64, u64) {
    QUEUES.get(cpu).map_or((0, 0), |q| {
        (
            q.passed.load(Ordering::Relaxed),
            q.drops.load(Ordering::Relaxed),
        )
    })
}

/// Test-only: stop spawning threads (`true`) and let the test drain.
#[doc(hidden)]
pub fn __set_inline_for_test(on: bool) {
    INLINE_FOR_TEST.store(on, Ordering::Release);
}

/// Test-only: run CPU `cpu`'s queue dry here; how many frames ran.
#[doc(hidden)]
pub fn __drain_for_test(cpu: usize) -> usize {
    let mut n = 0;
    loop {
        let k = run_batch(cpu);
        if k == 0 {
            return n;
        }
        n += k;
    }
}

/// Test-only: CPU `cpu`'s queued frames.
#[doc(hidden)]
pub fn __queued(cpu: usize) -> usize {
    QUEUES.get(cpu).map_or(0, |q| q.queue.lock().len())
}
