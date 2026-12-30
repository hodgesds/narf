// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2015-2021 Amazon.com, Inc. or its affiliates. All rights reserved.
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_xdp.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_xdp.h
// Modified 2026-12-24: rewritten in Rust for NARF; a frame the program sends
// is copied into a transmit buffer instead of being mapped where it is.
// Linux kernel credits: see LICENSES.md.

//! XDP: a program run on each received frame before the stack sees it, and
//! the transmit queues it sends on.
//!
//! With a program installed every receive queue has a transmit queue of its
//! own beside the stack's, so that neither waits for the other.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_net::bypass::classifier::{
    self, XdpAction, XdpDevice, XdpFrame, XdpProgInfo, XdpProgram, NETDEV_XDP_ACT_BASIC,
    NETDEV_XDP_ACT_NDO_XMIT, NETDEV_XDP_ACT_REDIRECT, XDP_XMIT_FLUSH,
};
use narf_net::bypass::xdp_buff::XdpRxMeta;
use narf_net::{iface, TxMeta};

use crate::adapter::{Adapter, Config};
use crate::netdev::{errno, Port, EINVAL, EIO, ENETDOWN, ENODEV, ENXIO};
use crate::ring::TxRing;

/// `ENA_XDP_MAX_MTU`: what is left of a page after the frame's own headers,
/// the room a program may grow it into, and `struct skb_shared_info`.
pub const MAX_MTU: u32 = 4096 - 14 - 4 - 4 - 256 - 320;

/// A program of the device's own.
#[derive(Clone)]
pub struct Program(Arc<dyn XdpProgram>);

impl core::fmt::Debug for Program {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Program").finish_non_exhaustive()
    }
}

/// The program and its counters, for one receive queue.
pub struct QueueXdp {
    program: IrqSafeSpinLock<Option<Arc<dyn XdpProgram>>>,
    pub aborted: AtomicU64,
    pub drop: AtomicU64,
    pub pass: AtomicU64,
    pub tx: AtomicU64,
    pub redirect: AtomicU64,
    pub invalid: AtomicU64,
}

impl Default for QueueXdp {
    fn default() -> Self {
        let zero = || AtomicU64::new(0);
        Self {
            program: IrqSafeSpinLock::new(None),
            aborted: zero(),
            drop: zero(),
            pass: zero(),
            tx: zero(),
            redirect: zero(),
            invalid: zero(),
        }
    }
}

impl core::fmt::Debug for QueueXdp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QueueXdp")
            .field("program", &self.program().is_some())
            .finish_non_exhaustive()
    }
}

impl QueueXdp {
    pub fn program(&self) -> Option<Arc<dyn XdpProgram>> {
        self.program.lock().clone()
    }
    /// Run `program` from now on.
    pub fn give(&self, program: Option<&Program>) {
        *self.program.lock() = program.map(|p| p.0.clone());
    }
}

/// `ena_xdp_legal_queue_count`.
fn queues_suffice(dev: &Adapter, queues: u32) -> bool {
    2 * queues <= u32::from(dev.shape().max_queues)
}

/// `netdev->xdp_features` for `queues` receive queues.
pub fn features(dev: &Adapter, queues: u32) -> u64 {
    if !queues_suffice(dev, queues) {
        return 0;
    }
    let base = NETDEV_XDP_ACT_BASIC | NETDEV_XDP_ACT_REDIRECT;
    if installed(dev) {
        base | NETDEV_XDP_ACT_NDO_XMIT
    } else {
        base
    }
}

/// `ena_xdp_present`.
pub fn installed(dev: &Adapter) -> bool {
    dev.with_config(|c| c.program.is_some())
}

/// `ena_xdp_set`. The adapter checks that the queues and the MTU go with it.
fn install(port: &Port, program: Option<Arc<dyn XdpProgram>>) -> Result<(), i32> {
    let dev = &port.dev;
    let program = program.map(Program);
    let same_queues = program.is_some() == installed(dev);
    let exchange = |c: &mut Config| c.program = program;
    let r = if same_queues {
        dev.adjust(exchange).map(drop)
    } else {
        // The program's own queues come or go with the others.
        dev.reconfigure(exchange)
    };
    port.features_changed();
    r.map_err(errno)
}

/// The queue a processor sends XDP frames on.
fn transmit_queue(dev: &Adapter, index: usize) -> Option<Arc<TxRing>> {
    let queues = usize::from(dev.active()).max(1);
    dev.queues.get(queues + index % queues)?.tx()
}

fn post(dev: &Adapter, ring: &TxRing, bytes: &[u8], more: bool) -> bool {
    let meta = TxMeta {
        more,
        ..TxMeta::plain()
    };
    let shape = dev.shape();
    ring.copy(bytes).is_ok_and(|frame| {
        ring.transmit(
            &*dev.com.bars,
            frame,
            &meta,
            shape.offloads,
            shape.attr.max_mtu,
            false,
        )
        .is_ok()
    })
}

/// The interface's own program, for a device without one of its own
/// (`do_xdp_generic`): what it asks for is the stack's to do.
pub fn generic(port: &Port, name: &str, q: usize, frame: &mut [u8]) -> Option<usize> {
    let (action, len) = classifier::run_xdp(name, frame);
    let bytes = &mut frame[..len];
    let done = match action {
        XdpAction::Pass | XdpAction::RedirectCpu { .. } => return Some(len),
        XdpAction::Drop | XdpAction::Aborted => return None,
        XdpAction::Tx => port.send(bytes, &TxMeta::plain()).is_ok(),
        XdpAction::Redirect { ifindex } => {
            classifier::xdp_do_generic_redirect(ifindex, name, bytes).is_ok()
        }
        XdpAction::RedirectXsk { id } => classifier::xsk_rcv(id, name, q as u32, bytes).is_ok(),
        XdpAction::Broadcast => {
            let (ports, n, ingress) = broadcast(name);
            classifier::xdp_do_generic_redirect_multi(&ports[..n], ingress, name, bytes);
            true
        }
    };
    if !done {
        classifier::count_xdp_tx_drop();
    }
    None
}

/// The interfaces a broadcast goes to, and the one it does not.
fn broadcast(
    name: &str,
) -> (
    [u32; classifier::MAX_XDP_BROADCAST_PORTS],
    usize,
    Option<u32>,
) {
    let mut ports = [0; classifier::MAX_XDP_BROADCAST_PORTS];
    let (n, exclude) = classifier::take_xdp_broadcast(&mut ports);
    let ingress = exclude.then(|| iface::ifindex_of(name)).flatten();
    (ports, n, ingress)
}

/// `ena_xdp_execute`: run `program` on a frame queue `q` received, and do
/// what it says. Returns the frame's length when the stack is to have it.
pub fn execute(
    dev: &Adapter,
    q: usize,
    name: &str,
    program: &Arc<dyn XdpProgram>,
    frame: &mut [u8],
) -> Option<usize> {
    let stats = &dev.queues[q].xdp;
    let count = |c: &AtomicU64| c.fetch_add(1, Ordering::Relaxed);
    // One that did not get there counts as an exception.
    let redirected = |done: bool| {
        count(if done {
            &stats.redirect
        } else {
            &stats.aborted
        });
        done
    };
    let (action, len) =
        classifier::bpf_prog_run_xdp_slice_meta(program, name, frame, &XdpRxMeta::default());
    let bytes = &mut frame[..len];
    let sent = match action {
        XdpAction::Pass => {
            count(&stats.pass);
            return Some(len);
        }
        XdpAction::Drop => {
            count(&stats.drop);
            return None;
        }
        XdpAction::Aborted => {
            count(&stats.aborted);
            return None;
        }
        XdpAction::Tx => {
            count(&stats.tx);
            transmit_queue(dev, q).is_some_and(|ring| post(dev, &ring, bytes, false))
        }
        XdpAction::Redirect { ifindex } => {
            redirected(classifier::xdp_redirect(ifindex, bytes).is_ok())
        }
        XdpAction::RedirectCpu { cpu } => {
            let from = iface::ifindex_of(name).unwrap_or(0);
            let copy = classifier::xdp_frame_copy(&XdpFrame::linear(bytes), from);
            redirected(copy.is_some_and(|f| classifier::cpu_map_enqueue(cpu, f).is_ok()))
        }
        XdpAction::RedirectXsk { id } => {
            redirected(classifier::xsk_rcv(id, name, q as u32, bytes).is_ok())
        }
        XdpAction::Broadcast => {
            count(&stats.redirect);
            let (ports, n, ingress) = broadcast(name);
            let targets =
                classifier::xdp_do_redirect_multi(&ports[..n], ingress, bytes.len(), false);
            let one = XdpFrame::linear(bytes);
            for t in targets {
                classifier::xdp_do_flush(&t, core::slice::from_ref(&one));
            }
            true
        }
    };
    if !sent {
        classifier::count_xdp_tx_drop();
    }
    None
}

/// The device as the XDP core knows it. Holds the port weakly: the registry
/// may outlive a device that was pulled.
#[derive(Debug)]
pub struct EnaXdp(pub narf_lib::tcb_arena::TcbWeak<Port>);

impl XdpDevice for EnaXdp {
    /// `ena_xdp` for `XDP_SETUP_PROG`.
    fn xdp_setup(&self, program: Option<XdpProgInfo>) -> Result<(), i32> {
        let port = self.0.upgrade().ok_or(ENODEV)?;
        install(&port, program.map(|p| p.prog))
    }
    /// Any other command is `-EINVAL`.
    fn xdp_setup_hw(&self, _: Option<XdpProgInfo>) -> Result<(), i32> {
        Err(EINVAL)
    }
    /// `ena_xdp_xmit`.
    fn xdp_xmit(&self, frames: &[XdpFrame<'_>], flags: u32) -> Result<u32, i32> {
        let port = self.0.upgrade().ok_or(ENETDOWN)?;
        let dev = &port.dev;
        if flags & !XDP_XMIT_FLUSH != 0 {
            return Err(EINVAL);
        }
        if !dev.is_up() {
            return Err(ENETDOWN);
        }
        if !installed(dev) {
            return Err(ENXIO);
        }
        let ring = transmit_queue(dev, narf_lib::percpu::current_cpu()).ok_or(EIO)?;
        let mut sent = 0;
        for frame in frames {
            let linear: Vec<u8>;
            let bytes = if frame.has_frags() {
                linear = frame.to_vec();
                &linear
            } else {
                frame.data
            };
            if !post(dev, &ring, bytes, true) {
                break;
            }
            sent += 1;
        }
        if flags & XDP_XMIT_FLUSH != 0 {
            ring.flush(&*dev.com.bars);
        }
        Ok(sent)
    }
    fn xdp_features(&self) -> u64 {
        self.0.upgrade().map_or(0, |p| p.xdp_features())
    }
}
