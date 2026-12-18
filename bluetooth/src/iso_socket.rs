// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ISO socket core (#4062 remainder): the `BTPROTO_ISO` socket
//! state machine, address and QoS validation a LE Audio socket
//! needs before the pump datapath can carry SDUs.
//!
//! Linux shape (`net/bluetooth/iso_sock.c`): `SOCK_SEQPACKET`
//! only, bind to a local BD_ADDR + address type, listen for CIS
//! requests or connect to a peer, QoS set via `BT_ISO_QOS`
//! sockopt (CIG/CIS ids, SDU interval, latency, PHY, RTN, max
//! SDU). This module is that decision core: every transition is
//! validated here so the socket layer and the pump agree on what
//! is legal, and illegal sequences fail with the Linux errno
//! shape instead of half-applying.
//!
//! Admission honesty: `socket(AF_BLUETOOTH, SOCK_SEQPACKET,
//! BTPROTO_ISO)` is admitted only once a handler is installed
//! (the BNEP pattern), so no dead socket is advertised before
//! the pump ISO datapath lands. That datapath — CIG/CIS HCI
//! issuance from connect, CIS Established tracking into accept,
//! SDU send/recv over ISO data packets — is the named #4062
//! remainder; the HCI builders (`iso`) and connection registry
//! (`iso_conn`) it will drive already exist.

/// `BTPROTO_ISO` (include/net/bluetooth/bluetooth.h).
pub const BTPROTO_ISO: u32 = 8;

/// BD_ADDR address types (`BDADDR_LE_PUBLIC` / `BDADDR_LE_RANDOM`).
pub const ADDR_TYPE_LE_PUBLIC: u8 = 1;
/// See [`ADDR_TYPE_LE_PUBLIC`].
pub const ADDR_TYPE_LE_RANDOM: u8 = 2;

/// ISO QoS (`struct bt_iso_qos`, include/net/bluetooth/iso.h),
/// range-checked against the HCI limits in [`crate::iso`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsoQos {
    /// CIG identifier, 0..=31.
    pub cig_id: u8,
    /// CIS identifier within the CIG, 0..=31.
    pub cis_id: u8,
    /// SDU interval in microseconds, 255..=0x0F_FFFF.
    pub sdu_interval_us: u32,
    /// Max transport latency in milliseconds, 5..=4000.
    pub latency_ms: u16,
    /// PHY bitmask (bit 0 = 1M, 1 = 2M, 2 = Coded), non-zero.
    pub phy: u8,
    /// Retransmission number, 0..=15.
    pub rtn: u8,
    /// Max SDU size in bytes, 1..=4095.
    pub max_sdu: u16,
}

impl IsoQos {
    /// Whether every field is inside its HCI range. Refusing
    /// locally keeps a bad QoS from half-applying on the
    /// controller (Invalid HCI Command Parameters there).
    pub fn is_valid(&self) -> bool {
        self.cig_id <= 31
            && self.cis_id <= 31
            && (255..=0x0f_ffff).contains(&self.sdu_interval_us)
            && (5..=4000).contains(&self.latency_ms)
            && self.phy != 0
            && self.phy & !0x07 == 0
            && self.rtn <= 15
            && (1..=4095).contains(&self.max_sdu)
    }
}

/// A bound/peer ISO address (`struct sockaddr_iso` essentials).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsoAddr {
    /// BD_ADDR in HCI (little-endian) order; all-zero is the
    /// wildcard bind address only, never a peer.
    pub bdaddr: [u8; 6],
    /// [`ADDR_TYPE_LE_PUBLIC`] or [`ADDR_TYPE_LE_RANDOM`].
    pub addr_type: u8,
}

impl IsoAddr {
    /// Wildcard local address (any controller).
    pub fn any() -> Self {
        Self {
            bdaddr: [0; 6],
            addr_type: ADDR_TYPE_LE_PUBLIC,
        }
    }

    fn type_valid(&self) -> bool {
        matches!(self.addr_type, ADDR_TYPE_LE_PUBLIC | ADDR_TYPE_LE_RANDOM)
    }

    /// Legal bind address: valid type, wildcard allowed.
    pub fn bind_valid(&self) -> bool {
        self.type_valid()
    }

    /// Legal connect peer: valid type and a real BD_ADDR.
    pub fn peer_valid(&self) -> bool {
        self.type_valid() && self.bdaddr != [0; 6]
    }
}

/// Socket lifecycle states (Linux `BT_*` socket states, ISO
/// subset).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsoSockState {
    /// Created, unbound.
    Open,
    /// Bound to a local address.
    Bound,
    /// Listening for CIS requests.
    Listening,
    /// Outbound CIS setup in flight.
    Connecting,
    /// CIS established; SDUs may flow.
    Connected,
    /// Torn down (disconnect/shutdown); no further I/O.
    Closed,
}

/// Failure shape, carrying the Linux errno the socket layer
/// returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsoSockError {
    /// `-EINVAL`: bad address/QoS/argument.
    Invalid,
    /// `-EISCONN`: already connected/connecting.
    AlreadyConnected,
    /// `-ENOTCONN`: I/O or shutdown before connect.
    NotConnected,
    /// `-EALREADY`: listen/bind repeated.
    Already,
    /// `-EMSGSIZE`: SDU larger than the negotiated max.
    MessageTooLarge,
}

impl IsoSockError {
    /// Positive Linux errno.
    pub fn errno(&self) -> i32 {
        match self {
            Self::Invalid => 22,
            Self::AlreadyConnected => 106,
            Self::NotConnected => 107,
            Self::Already => 114,
            Self::MessageTooLarge => 90,
        }
    }
}

/// One ISO socket's decision state. The pump owns handles and
/// queues; this owns legality.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsoSocket {
    state: IsoSockState,
    local: Option<IsoAddr>,
    peer: Option<IsoAddr>,
    qos: Option<IsoQos>,
}

impl Default for IsoSocket {
    fn default() -> Self {
        Self::new()
    }
}

impl IsoSocket {
    /// Fresh `SOCK_SEQPACKET`/`BTPROTO_ISO` socket.
    pub const fn new() -> Self {
        Self {
            state: IsoSockState::Open,
            local: None,
            peer: None,
            qos: None,
        }
    }

    /// Current state.
    pub fn state(&self) -> IsoSockState {
        self.state
    }

    /// Set QoS (`BT_ISO_QOS`). Legal before connect/listen
    /// completes; a connected socket's QoS is the controller's
    /// negotiated set and cannot be rewritten in place.
    pub fn set_qos(&mut self, qos: IsoQos) -> Result<(), IsoSockError> {
        if !qos.is_valid() {
            return Err(IsoSockError::Invalid);
        }
        match self.state {
            IsoSockState::Open | IsoSockState::Bound | IsoSockState::Listening => {
                self.qos = Some(qos);
                Ok(())
            }
            IsoSockState::Connecting | IsoSockState::Connected => {
                Err(IsoSockError::AlreadyConnected)
            }
            IsoSockState::Closed => Err(IsoSockError::NotConnected),
        }
    }

    /// Bind to a local address. Once only.
    pub fn bind(&mut self, addr: IsoAddr) -> Result<(), IsoSockError> {
        if !addr.bind_valid() {
            return Err(IsoSockError::Invalid);
        }
        match self.state {
            IsoSockState::Open => {
                self.local = Some(addr);
                self.state = IsoSockState::Bound;
                Ok(())
            }
            IsoSockState::Closed => Err(IsoSockError::NotConnected),
            _ => Err(IsoSockError::Already),
        }
    }

    /// Listen for inbound CIS requests. Requires bind (Linux
    /// auto-binds some protocols; ISO does not get a wildcard
    /// silently — the controller identity matters for CIS).
    pub fn listen(&mut self) -> Result<(), IsoSockError> {
        match self.state {
            IsoSockState::Bound => {
                self.state = IsoSockState::Listening;
                Ok(())
            }
            IsoSockState::Listening => Err(IsoSockError::Already),
            IsoSockState::Closed => Err(IsoSockError::NotConnected),
            _ => Err(IsoSockError::Invalid),
        }
    }

    /// Begin outbound connect to `peer`. Requires QoS: a CIS
    /// without SDU interval/latency is not a stream the
    /// controller can schedule, and inventing defaults would
    /// misrepresent the LE Audio presentation delay.
    pub fn connect(&mut self, peer: IsoAddr) -> Result<(), IsoSockError> {
        if !peer.peer_valid() {
            return Err(IsoSockError::Invalid);
        }
        match self.state {
            IsoSockState::Open | IsoSockState::Bound => {
                if self.qos.is_none() {
                    return Err(IsoSockError::Invalid);
                }
                self.peer = Some(peer);
                self.state = IsoSockState::Connecting;
                Ok(())
            }
            IsoSockState::Connecting | IsoSockState::Connected => {
                Err(IsoSockError::AlreadyConnected)
            }
            IsoSockState::Listening => Err(IsoSockError::Invalid),
            IsoSockState::Closed => Err(IsoSockError::NotConnected),
        }
    }

    /// Pump reports CIS Established for this socket.
    pub fn established(&mut self) -> Result<(), IsoSockError> {
        match self.state {
            IsoSockState::Connecting => {
                self.state = IsoSockState::Connected;
                Ok(())
            }
            _ => Err(IsoSockError::NotConnected),
        }
    }

    /// Accept-side child socket for an inbound CIS on a listening
    /// socket, already established by the pump.
    pub fn accept_child(&self, peer: IsoAddr) -> Result<Self, IsoSockError> {
        if self.state != IsoSockState::Listening || !peer.peer_valid() {
            return Err(IsoSockError::Invalid);
        }
        Ok(Self {
            state: IsoSockState::Connected,
            local: self.local,
            peer: Some(peer),
            qos: self.qos,
        })
    }

    /// Send admission for one SDU of `len` bytes.
    pub fn send_admission(&self, len: usize) -> Result<(), IsoSockError> {
        if self.state != IsoSockState::Connected {
            return Err(IsoSockError::NotConnected);
        }
        if len == 0 {
            return Err(IsoSockError::Invalid);
        }
        if let Some(qos) = self.qos {
            if len > usize::from(qos.max_sdu) {
                return Err(IsoSockError::MessageTooLarge);
            }
        }
        Ok(())
    }

    /// Receive admission: connected sockets only.
    pub fn recv_admission(&self) -> Result<(), IsoSockError> {
        if self.state == IsoSockState::Connected {
            Ok(())
        } else {
            Err(IsoSockError::NotConnected)
        }
    }

    /// Shutdown/disconnect. Idempotent once closed.
    pub fn shutdown(&mut self) {
        self.state = IsoSockState::Closed;
        self.peer = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn qos() -> IsoQos {
        IsoQos {
            cig_id: 1,
            cis_id: 2,
            sdu_interval_us: 10_000,
            latency_ms: 40,
            phy: 0x02,
            rtn: 2,
            max_sdu: 120,
        }
    }

    fn peer() -> IsoAddr {
        IsoAddr {
            bdaddr: [1, 2, 3, 4, 5, 6],
            addr_type: ADDR_TYPE_LE_PUBLIC,
        }
    }

    #[test]
    fn qos_ranges_are_hci_ranges() {
        assert!(qos().is_valid());
        let mut bad = qos();
        bad.sdu_interval_us = 254;
        assert!(!bad.is_valid());
        bad = qos();
        bad.phy = 0;
        assert!(!bad.is_valid());
        bad = qos();
        bad.max_sdu = 4096;
        assert!(!bad.is_valid());
        bad = qos();
        bad.cig_id = 32;
        assert!(!bad.is_valid());
    }

    #[test]
    fn connect_requires_qos_and_real_peer() {
        let mut s = IsoSocket::new();
        assert_eq!(s.connect(peer()), Err(IsoSockError::Invalid));
        s.set_qos(qos()).unwrap();
        assert_eq!(s.connect(IsoAddr::any()), Err(IsoSockError::Invalid));
        s.connect(peer()).unwrap();
        assert_eq!(s.state(), IsoSockState::Connecting);
        assert_eq!(s.send_admission(10), Err(IsoSockError::NotConnected));
        s.established().unwrap();
        assert!(s.send_admission(120).is_ok());
        assert_eq!(s.send_admission(121), Err(IsoSockError::MessageTooLarge));
        assert_eq!(s.set_qos(qos()), Err(IsoSockError::AlreadyConnected));
    }

    #[test]
    fn listen_accept_child_is_connected() {
        let mut s = IsoSocket::new();
        assert_eq!(s.listen(), Err(IsoSockError::Invalid));
        s.bind(IsoAddr::any()).unwrap();
        s.set_qos(qos()).unwrap();
        s.listen().unwrap();
        let child = s.accept_child(peer()).unwrap();
        assert_eq!(child.state(), IsoSockState::Connected);
        assert!(child.recv_admission().is_ok());
    }

    #[test]
    fn shutdown_is_terminal_and_idempotent() {
        let mut s = IsoSocket::new();
        s.shutdown();
        s.shutdown();
        assert_eq!(s.bind(IsoAddr::any()), Err(IsoSockError::NotConnected));
        assert_eq!(IsoSockError::MessageTooLarge.errno(), 90);
    }
}
