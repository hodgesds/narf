// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a socket's buffers hold, and the channel IDs it keeps.
//!
//! As in Linux's `net/core/sock.c`, each socket has a send buffer of its
//! own: a send waits while the socket's packets behind the controller's
//! buffer credits reach `SO_SNDBUF`, and a poll finds the socket writable
//! while they are below half of it (`sock_writeable`). `SO_RCVBUF` bounds
//! what waits for the reader (`l2cap_server::RxQueue`), who takes one
//! frame at a time. A new socket has `net.core.{w,r}mem_default`, an RFCOMM
//! one [`RFCOMM_SOCKET_BUFFER`].

use alloc::vec::Vec;

use narf_filesystem::bluetooth::{
    publish_bt_channel_event, BtBuffers, BtChannelReady, BT_SECURITY_MEDIUM, RFCOMM_SOCKET_BUFFER,
};
use narf_filesystem::procfs::sys_net::wmem_default;

use super::{
    find_slot_mut, find_slot_mut_quiet, packet_handle, pump_registered, with_core, Connection,
    PumpCore, PUMPS, TX_PACKET_OVERHEAD,
};
use crate::l2cap::BFrame;
use crate::l2cap_server::{Channel, ChannelService};

/// Most channels one BR/EDR link has open to the kernel's own services
/// (SDP and RFCOMM). No `accept` and no backlog bounds these; a socket's
/// channels are bounded by its backlog alone.
pub(super) const MAX_SERVICE_CHANNELS: usize = 64;

/// Whose send buffer a queued packet counts against.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum TxOwner {
    /// The pump's own answers.
    Pump,
    /// The socket on channel `cid`, and on DLC `dlci` of it for RFCOMM (0
    /// for L2CAP).
    Socket { cid: u16, dlci: u8 },
    /// A socket that has closed since.
    Gone,
}

/// The send buffer of the socket on one channel or DLC.
#[derive(Debug)]
pub(super) struct SocketTx {
    cid: u16,
    dlci: u8,
    /// `SO_SNDBUF`.
    limit: usize,
    /// Charge of the socket's packets in `PumpCore::pending_acl`.
    queued: usize,
    /// A poll finds the socket not writable; a channel event is due once it
    /// does again.
    pub(super) blocked: bool,
}

impl SocketTx {
    fn writable(&self) -> bool {
        self.queued < self.limit / 2
    }
}

/// A socket's frame that waits because the peer has stopped its DLC (Linux
/// `rfcomm_dlc::tx_queue`). It counts against the socket's send buffer.
#[derive(Debug)]
pub(super) struct HeldSend {
    cid: u16,
    dlci: u8,
    frame: BFrame,
}

impl HeldSend {
    fn owner(&self) -> TxOwner {
        TxOwner::Socket {
            cid: self.cid,
            dlci: self.dlci,
        }
    }

    fn charge(&self) -> usize {
        self.frame.payload.len() + TX_PACKET_OVERHEAD
    }
}

/// What a socket tells the pump and does not wait for. While a pump step
/// has the core it is kept, and done when that comes back, in order.
#[derive(Copy, Clone, Debug)]
pub(super) enum SocketRequest {
    /// `SO_SNDBUF` or `SO_RCVBUF` was set.
    Buffers {
        handle: u16,
        cid: u16,
        dlci: u8,
        buffers: BtBuffers,
    },
    /// The socket on a channel, or on DLC `dlci` of it, has closed.
    Close { handle: u16, cid: u16, dlci: u8 },
    /// A socket has closed that was connecting.
    CancelConnect {
        peer: [u8; 7],
        psm: u16,
        le: bool,
        rfcomm: bool,
    },
    /// The socket on a SCO link has closed.
    CloseSco { handle: u16 },
    /// A socket has closed that was connecting a SCO link.
    CancelScoConnect { peer: [u8; 6] },
}

impl SocketRequest {
    /// Whether `self` leaves nothing of `earlier` to be done.
    fn replaces(&self, earlier: &Self) -> bool {
        match (self, earlier) {
            (
                Self::Buffers {
                    handle, cid, dlci, ..
                },
                Self::Buffers {
                    handle: h,
                    cid: c,
                    dlci: d,
                    ..
                },
            ) => (handle, cid, dlci) == (h, c, d),
            _ => false,
        }
    }
}

impl Connection {
    fn find_tx(&self, cid: u16, dlci: u8) -> Option<&SocketTx> {
        self.tx.iter().find(|t| t.cid == cid && t.dlci == dlci)
    }

    /// The send buffer of the socket on (`cid`, `dlci`), new if it has sent
    /// nothing yet.
    fn socket_tx(&mut self, cid: u16, dlci: u8) -> &mut SocketTx {
        let found = self.tx.iter().position(|t| t.cid == cid && t.dlci == dlci);
        let pos = found.unwrap_or_else(|| {
            self.tx.push(SocketTx {
                cid,
                dlci,
                limit: if dlci == 0 {
                    wmem_default()
                } else {
                    RFCOMM_SOCKET_BUFFER
                },
                queued: 0,
                blocked: false,
            });
            self.tx.len() - 1
        });
        &mut self.tx[pos]
    }

    /// Whether the socket on (`cid`, `dlci`) has to wait before it queues
    /// more.
    pub(super) fn tx_full(&self, cid: u16, dlci: u8) -> bool {
        self.find_tx(cid, dlci).is_some_and(|t| t.queued >= t.limit)
    }

    /// Whether something the socket on DLC `dlci` of channel `cid` sent
    /// before waits for the peer.
    pub(super) fn holds_sends(&self, cid: u16, dlci: u8) -> bool {
        self.held_sends
            .iter()
            .any(|s| (s.cid, s.dlci) == (cid, dlci))
    }

    /// A packet of `charge` was queued for `owner`.
    pub(super) fn tx_queue(&mut self, owner: TxOwner, charge: usize) {
        match owner {
            TxOwner::Pump => self.tx_answers += charge,
            TxOwner::Socket { cid, dlci } => {
                let tx = self.socket_tx(cid, dlci);
                tx.queued += charge;
                tx.blocked = !tx.writable();
            }
            TxOwner::Gone => {}
        }
    }

    /// A packet of `charge` queued for `owner` went out. True when that
    /// makes its socket writable again.
    pub(super) fn tx_sent(&mut self, owner: TxOwner, charge: usize) -> bool {
        match owner {
            TxOwner::Pump => self.tx_answers = self.tx_answers.saturating_sub(charge),
            TxOwner::Socket { cid, dlci } => {
                let mut found = self.tx.iter_mut();
                if let Some(tx) = found.find(|t| t.cid == cid && t.dlci == dlci) {
                    tx.queued = tx.queued.saturating_sub(charge);
                    if tx.blocked && tx.writable() {
                        tx.blocked = false;
                        return true;
                    }
                }
            }
            TxOwner::Gone => {}
        }
        false
    }
}

impl PumpCore {
    /// The socket on channel `cid` of the link `handle`, or on DLC `dlci`
    /// of it, is not on it any more: what it queued counts against nobody.
    pub(super) fn forget_socket_tx(&mut self, handle: u16, cid: u16, dlci: Option<u8>) {
        let ours = |c: u16, d: u8| c == cid && dlci.is_none_or(|dlci| d == dlci);
        if let Some(conn) = self.connection_mut(handle) {
            conn.tx.retain(|t| !ours(t.cid, t.dlci));
            conn.held_sends.retain(|s| !ours(s.cid, s.dlci));
        }
        for queued in self.pending_acl.iter_mut() {
            let TxOwner::Socket { cid, dlci } = queued.owner else {
                continue;
            };
            if ours(cid, dlci) && packet_handle(&queued.packet) == handle {
                queued.owner = TxOwner::Gone;
            }
        }
    }

    /// A channel ID for a new channel of ours, like Linux's
    /// `l2cap_alloc_cid`: none that an open channel or an open of ours
    /// uses, nor one whose channel ended under a socket that is still
    /// there, be it with an earlier link that had the same handle. `None`
    /// when there is no such ID.
    pub(super) fn alloc_cid(&mut self, conn_idx: usize) -> Option<u16> {
        let (outbound, ended) = (&self.outbound, &self.ended);
        let Connection {
            handle,
            le,
            channels,
            cid_alloc,
            ..
        } = &mut self.connections[conn_idx];
        let in_use = |cid: u16| {
            channels.iter().any(|c| c.local_cid() == cid)
                || ended.iter().any(|(h, c, _)| (*h, *c) == (*handle, cid))
                || outbound
                    .iter()
                    .any(|o| o.handle == *handle && o.local_cid == cid)
        };
        if *le {
            cid_alloc.alloc_le(in_use)
        } else {
            cid_alloc.alloc_bredr(in_use)
        }
    }

    /// The socket that had (`cid`, `dlci`) has closed: the ID may be used
    /// again, also when its channel had ended before. A DLC that its peer
    /// has closed, and maybe opened again since, is the next `accept`'s.
    pub(super) fn socket_closed(&mut self, handle: u16, cid: u16, dlci: u8) {
        self.ended.retain(|ended| *ended != (handle, cid, dlci));
        if dlci != 0 {
            self.release_dlc_claim(handle, cid, dlci);
        }
    }

    /// Keep `frame`, which the socket on DLC `dlci` of channel `cid` sends,
    /// until its peer takes data again.
    pub(super) fn hold_send(&mut self, conn_idx: usize, cid: u16, dlci: u8, frame: BFrame) {
        let send = HeldSend { cid, dlci, frame };
        let conn = &mut self.connections[conn_idx];
        conn.tx_queue(send.owner(), send.charge());
        conn.held_sends.push(send);
    }

    /// Send what waited for peers that take data again: how many packets
    /// went out. A channel that needs encryption sends nothing without.
    pub(super) fn release_held_sends(&mut self) -> u32 {
        for conn_idx in 0..self.connections.len() {
            let conn = &mut self.connections[conn_idx];
            let handle = conn.handle;
            for send in core::mem::take(&mut conn.held_sends) {
                let conn = &mut self.connections[conn_idx];
                let (open, goes) = match conn.channel_pos(send.cid).map(|pos| &conn.channels[pos]) {
                    Some(Channel::BrEdr(ch)) => match &ch.service {
                        ChannelService::Rfcomm(s) => (
                            s.is_dlc_open(send.dlci),
                            s.peer_takes_data(send.dlci)
                                && (conn.encrypted || ch.sec_level < BT_SECURITY_MEDIUM),
                        ),
                        _ => (false, false),
                    },
                    _ => (false, false),
                };
                if open && !goes {
                    conn.held_sends.push(send);
                    continue;
                }
                // Queued it counts for no less, so nobody is to be woken.
                let _ = conn.tx_sent(send.owner(), send.charge());
                if open {
                    self.queue_acl(handle, false, &send.frame, send.owner());
                }
            }
        }
        self.flush_acl()
    }

    /// What a poll of the socket on (`cid`, `dlci`) finds. `None` when
    /// there is no such channel.
    pub fn channel_ready(&self, handle: u16, cid: u16, dlci: u8) -> Option<BtChannelReady> {
        let conn = self.connections.iter().find(|c| c.handle == handle)?;
        let channel = &conn.channels[conn.channel_pos(cid)?];
        let readable = match channel {
            Channel::BrEdr(ch) => match &ch.service {
                ChannelService::Rfcomm(s) => s.rx_pending(dlci),
                ChannelService::Generic { rx } => !rx.is_empty(),
                ChannelService::Sdp => false,
            },
            Channel::Le(ch) => !ch.rx.is_empty(),
        };
        Some(BtChannelReady {
            readable,
            writable: conn.find_tx(cid, dlci).is_none_or(SocketTx::writable),
        })
    }

    /// Give the socket on (`cid`, `dlci`) the buffer sizes `buffers`; for
    /// a SCO link, whose sends are not queued, `handle` is its own and
    /// `cid` is 0. Whoever a larger send buffer lets go on is woken, and a
    /// larger receive buffer may give an LE peer more credits.
    pub fn set_buffers(&mut self, handle: u16, cid: u16, dlci: u8, buffers: BtBuffers) {
        if cid == 0 {
            if let Some(link) = self.sco_links.iter_mut().find(|l| l.handle == handle) {
                link.rx.set_limit(buffers.rcv);
            }
            return;
        }
        let Some(conn) = self.connection_mut(handle) else {
            return;
        };
        let Some(pos) = conn.channel_pos(cid) else {
            return;
        };
        let mut credits = 0;
        match &mut conn.channels[pos] {
            Channel::Le(ch) => {
                ch.set_rx_limit(buffers.rcv);
                credits = ch.take_top_up();
            }
            Channel::BrEdr(ch) => match &mut ch.service {
                ChannelService::Generic { rx } => rx.set_limit(buffers.rcv),
                ChannelService::Rfcomm(session) => session.set_rx_limit(dlci, buffers.rcv),
                ChannelService::Sdp => return,
            },
        }
        let tx = conn.socket_tx(cid, dlci);
        tx.limit = buffers.snd;
        let wake = tx.blocked && tx.writable();
        tx.blocked = !tx.writable();
        self.grant_le_credits(handle, cid, credits);
        if wake {
            publish_bt_channel_event();
        }
    }

    /// Do what a socket asks for. False when what it closes was not there.
    fn serve(&mut self, request: SocketRequest) -> bool {
        match request {
            SocketRequest::Buffers {
                handle,
                cid,
                dlci,
                buffers,
            } => {
                self.set_buffers(handle, cid, dlci, buffers);
                true
            }
            SocketRequest::Close { handle, cid, dlci } => {
                let open = if dlci == 0 {
                    self.disconnect_channel(handle, cid)
                } else {
                    self.close_rfcomm_dlc(handle, cid, dlci)
                };
                self.socket_closed(handle, cid, dlci);
                open
            }
            SocketRequest::CancelConnect {
                peer,
                psm,
                le,
                rfcomm,
            } => self.cancel_outbound(peer, psm, le, rfcomm),
            SocketRequest::CloseSco { handle } => self.disconnect_sco(handle),
            SocketRequest::CancelScoConnect { peer } => {
                self.cancel_sco_connect(peer);
                true
            }
        }
    }

    /// Do what sockets asked for while a step had the core.
    pub(super) fn serve_all(
        &mut self,
        requests: alloc::vec::Vec<SocketRequest, narf_memory::SharedAlloc>,
    ) {
        for request in requests {
            self.serve(request);
        }
    }
}

/// Have controller `dev`'s pump do `request`: now, or once a step that has
/// the core is over. False when what it closes was not there, or is closed
/// only then.
pub(super) fn ask(dev: u16, request: SocketRequest) -> bool {
    let index = dev as usize;
    loop {
        if let Some(done) = with_core(index, |core| core.serve(request)) {
            return done;
        }
        match find_slot_mut(&mut PUMPS.lock(), index) {
            // It has come back since.
            Some(slot) if slot.core.is_some() => {}
            Some(slot) => {
                slot.requests.retain(|earlier| !request.replaces(earlier));
                slot.requests.push(request);
                return false;
            }
            None => return false,
        }
    }
}

/// What a poll of the socket on (`handle`, `cid`, `dlci`) of controller
/// `dev` finds. `None` when there is no such channel, or a pump step has
/// the core. See `PumpCore::channel_ready`.
pub fn channel_ready(dev: u16, handle: u16, cid: u16, dlci: u8) -> Option<BtChannelReady> {
    reach(dev, |core| core.channel_ready(handle, cid, dlci))
}

/// Set the buffer sizes of the socket on (`handle`, `cid`, `dlci`) of
/// controller `dev`. While a pump step has the core this is left for when
/// that is over. See `PumpCore::set_buffers`.
pub fn set_buffers(dev: u16, handle: u16, cid: u16, dlci: u8, buffers: BtBuffers) {
    ask(
        dev,
        SocketRequest::Buffers {
            handle,
            cid,
            dlci,
            buffers,
        },
    );
}

/// Let `f` look at controller `dev`'s core and take what is there. `None`
/// when there is no pump, or while a step has the core: sockets are told
/// to look again when that is over.
pub(super) fn reach<R>(dev: u16, f: impl FnOnce(&mut PumpCore) -> Option<R>) -> Option<R> {
    // Core state is DRIVER_3 (#4011 S4): socket/mgmt callers nest
    // it here. Payloads taken out are copied to the caller's
    // domain by the read wrappers below, never handed over as
    // DRIVER_3-tagged allocations.
    let _scope =
        narf_scheduler::domain_scope::NestedDomainScope::enter(narf_lib::id::DomainId::DRIVER_3);
    let mut pumps = PUMPS.lock();
    let slot = find_slot_mut_quiet(&mut pumps, dev as usize)?;
    let Some(core) = slot.core.as_mut() else {
        slot.missed = true;
        return None;
    };
    let queued = core.pending_acl.len();
    let found = f(core);
    // Credits for the peer, or word that it may go on, leave with a step.
    let waker = if core.pending_acl.len() > queued {
        slot.waker.clone()
    } else {
        None
    };
    drop(pumps);
    if let Some(waker) = waker {
        waker.wake();
    }
    found
}

/// The next SDU on channel (`handle`, `cid`) of controller `dev`, for one
/// read of its socket; none when nothing waits. `None` when there is no
/// such channel, or while a pump step has the core. See
/// `PumpCore::take_channel_rx`.
pub fn read_channel(dev: u16, handle: u16, cid: u16) -> Option<Vec<Vec<u8>>> {
    reach(dev, |core| core.take_channel_rx(handle, cid, 1)).map(copy_out)
}

/// Copy payloads out of DRIVER_3-tagged core allocations into
/// the caller's domain (the scope in [`reach`] has dropped).
fn copy_out(payloads: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    payloads.iter().map(|p| p.to_vec()).collect()
}

/// [`read_channel`] for the next payload on DLC `dlci`.
pub fn read_rfcomm(dev: u16, handle: u16, cid: u16, dlci: u8) -> Option<Vec<Vec<u8>>> {
    reach(dev, |core| core.take_rfcomm_rx(handle, cid, dlci, 1)).map(copy_out)
}

/// The next frame on the SCO link `handle` of controller `dev`, for one
/// read of its socket; none when nothing waits, or while a pump step has
/// the core. `None` when the link has gone.
pub fn read_sco(dev: u16, handle: u16) -> Option<Vec<Vec<u8>>> {
    reach(dev, |core| Some(core.take_sco_rx(handle, 1)))
        .map(|payloads| payloads.map(copy_out))
        .unwrap_or_else(|| pump_registered(dev).then(Vec::new))
}
