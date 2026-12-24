// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CAN bus frame codec + fault-confinement state (issue #1060,
//! slice 1).
//!
//! CAN was entirely absent: no framework, no controller, no socket
//! surface. This slice is the layer every later piece shares —
//! the frame formats exactly as the Linux-compat ABI presents
//! them (`struct can_frame` / `struct canfd_frame`,
//! `include/uapi/linux/can.h`), DLC↔length conversion, and the
//! ISO 11898 fault-confinement state machine (error-active /
//! error-passive / bus-off) a controller driver drives from its
//! TX/RX error counters. Remainder: an M_CAN-class controller
//! driver and the PF_CAN socket surface.

/// `can_id` flag: extended (29-bit) frame format.
pub const CAN_EFF_FLAG: u32 = 0x8000_0000;
/// `can_id` flag: remote transmission request.
pub const CAN_RTR_FLAG: u32 = 0x4000_0000;
/// `can_id` flag: error frame.
pub const CAN_ERR_FLAG: u32 = 0x2000_0000;
/// Standard (11-bit) identifier mask.
pub const CAN_SFF_MASK: u32 = 0x0000_07ff;
/// Extended (29-bit) identifier mask.
pub const CAN_EFF_MASK: u32 = 0x1fff_ffff;

/// CAN FD frame flags (`canfd_frame.flags`).
pub const CANFD_BRS: u8 = 0x01;
pub const CANFD_ESI: u8 = 0x02;
pub const CANFD_FDF: u8 = 0x04;

pub const CAN_MAX_DLEN: usize = 8;
pub const CANFD_MAX_DLEN: usize = 64;

/// DLC → data length for CAN FD (ISO 11898-1: DLC 9..15 map to
/// 12/16/20/24/32/48/64). Classic CAN DLCs above 8 also carry 8
/// data bytes on the wire.
pub const fn dlc_to_len(dlc: u8) -> usize {
    match dlc {
        0..=8 => dlc as usize,
        9 => 12,
        10 => 16,
        11 => 20,
        12 => 24,
        13 => 32,
        14 => 48,
        _ => 64,
    }
}

/// Data length → smallest DLC that carries it, or `None` above
/// the CAN FD maximum.
pub const fn len_to_dlc(len: usize) -> Option<u8> {
    Some(match len {
        0..=8 => len as u8,
        9..=12 => 9,
        13..=16 => 10,
        17..=20 => 11,
        21..=24 => 12,
        25..=32 => 13,
        33..=48 => 14,
        49..=64 => 15,
        _ => return None,
    })
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CanError {
    /// Identifier outside the standard/extended mask for its format.
    InvalidId,
    /// Payload longer than the frame format carries.
    PayloadTooLong,
    /// Bus is off: transmission refused until recovery.
    BusOff,
    /// Controller refused (queue full, not started, hardware).
    Device,
}

/// One classic CAN frame, ABI-shaped.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CanFrame {
    /// Identifier with EFF/RTR/ERR flags in the top bits.
    pub can_id: u32,
    pub len: u8,
    pub data: [u8; CAN_MAX_DLEN],
}

impl CanFrame {
    pub fn new(id: u32, extended: bool, rtr: bool, data: &[u8]) -> Result<Self, CanError> {
        if data.len() > CAN_MAX_DLEN {
            return Err(CanError::PayloadTooLong);
        }
        let mask = if extended { CAN_EFF_MASK } else { CAN_SFF_MASK };
        if id & !mask != 0 {
            return Err(CanError::InvalidId);
        }
        let mut can_id = id;
        if extended {
            can_id |= CAN_EFF_FLAG;
        }
        if rtr {
            can_id |= CAN_RTR_FLAG;
        }
        let mut frame = Self {
            can_id,
            len: data.len() as u8,
            data: [0; CAN_MAX_DLEN],
        };
        frame.data[..data.len()].copy_from_slice(data);
        Ok(frame)
    }

    pub const fn id(&self) -> u32 {
        self.can_id
            & if self.is_extended() {
                CAN_EFF_MASK
            } else {
                CAN_SFF_MASK
            }
    }

    pub const fn is_extended(&self) -> bool {
        self.can_id & CAN_EFF_FLAG != 0
    }

    pub const fn is_rtr(&self) -> bool {
        self.can_id & CAN_RTR_FLAG != 0
    }

    pub const fn is_error(&self) -> bool {
        self.can_id & CAN_ERR_FLAG != 0
    }

    pub fn payload(&self) -> &[u8] {
        &self.data[..(self.len as usize).min(CAN_MAX_DLEN)]
    }

    /// Serialise as `struct can_frame` (16 bytes): can_id LE,
    /// len, pad, res0, len8_dlc, data.
    pub fn pack(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0..4].copy_from_slice(&self.can_id.to_le_bytes());
        b[4] = self.len;
        b[7] = self.len; // len8_dlc mirrors len for classic frames
        b[8..16].copy_from_slice(&self.data);
        b
    }

    pub fn unpack(b: &[u8; 16]) -> Result<Self, CanError> {
        let can_id = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if b[4] as usize > CAN_MAX_DLEN {
            return Err(CanError::PayloadTooLong);
        }
        let extended = can_id & CAN_EFF_FLAG != 0;
        let mask = if extended { CAN_EFF_MASK } else { CAN_SFF_MASK };
        if can_id & !(mask | CAN_EFF_FLAG | CAN_RTR_FLAG | CAN_ERR_FLAG) != 0 {
            return Err(CanError::InvalidId);
        }
        let mut data = [0u8; CAN_MAX_DLEN];
        data.copy_from_slice(&b[8..16]);
        Ok(Self {
            can_id,
            len: b[4],
            data,
        })
    }
}

/// One CAN FD frame, ABI-shaped.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CanFdFrame {
    pub can_id: u32,
    pub len: u8,
    pub flags: u8,
    pub data: [u8; CANFD_MAX_DLEN],
}

impl CanFdFrame {
    pub fn new(id: u32, extended: bool, flags: u8, data: &[u8]) -> Result<Self, CanError> {
        if data.len() > CANFD_MAX_DLEN {
            return Err(CanError::PayloadTooLong);
        }
        let mask = if extended { CAN_EFF_MASK } else { CAN_SFF_MASK };
        if id & !mask != 0 {
            return Err(CanError::InvalidId);
        }
        let mut frame = Self {
            can_id: id | if extended { CAN_EFF_FLAG } else { 0 },
            len: data.len() as u8,
            flags: flags | CANFD_FDF,
            data: [0; CANFD_MAX_DLEN],
        };
        frame.data[..data.len()].copy_from_slice(data);
        Ok(frame)
    }

    pub fn payload(&self) -> &[u8] {
        &self.data[..(self.len as usize).min(CANFD_MAX_DLEN)]
    }

    /// The DLC this frame's length encodes to on the wire.
    pub fn dlc(&self) -> u8 {
        len_to_dlc(self.len as usize).unwrap_or(15)
    }
}

/// Fault-confinement state (ISO 11898-1 §12).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CanState {
    ErrorActive,
    ErrorPassive,
    BusOff,
}

/// TX/RX error counters and the state they imply. Counter rules
/// are the simplified fault-confinement increments every
/// controller implements in hardware; keeping them here lets the
/// socket layer report state identically across controllers.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FaultConfinement {
    pub tx_errors: u16,
    pub rx_errors: u16,
}

impl FaultConfinement {
    pub const fn state(&self) -> CanState {
        if self.tx_errors >= 256 {
            CanState::BusOff
        } else if self.tx_errors >= 128 || self.rx_errors >= 128 {
            CanState::ErrorPassive
        } else {
            CanState::ErrorActive
        }
    }

    /// A transmit error costs 8 (ISO 11898-1 fault confinement).
    pub fn tx_error(&mut self) {
        self.tx_errors = self.tx_errors.saturating_add(8).min(256);
    }

    /// A successful transmit decrements by 1, floor 0. In bus-off
    /// the counter only clears through [`Self::recover`].
    pub fn tx_success(&mut self) {
        if self.state() != CanState::BusOff {
            self.tx_errors = self.tx_errors.saturating_sub(1);
        }
    }

    pub fn rx_error(&mut self) {
        self.rx_errors = self.rx_errors.saturating_add(1).min(255);
    }

    pub fn rx_success(&mut self) {
        self.rx_errors = self.rx_errors.saturating_sub(1);
    }

    /// Bus-off recovery completed (128 occurrences of 11 recessive
    /// bits observed by the controller): counters reset.
    pub fn recover(&mut self) {
        self.tx_errors = 0;
        self.rx_errors = 0;
    }

    /// Transmission is refused while bus-off; error-passive still
    /// transmits (with passive error flags).
    pub fn may_transmit(&self) -> Result<(), CanError> {
        if self.state() == CanState::BusOff {
            Err(CanError::BusOff)
        } else {
            Ok(())
        }
    }
}

/// The device-class surface a controller driver implements.
/// Receive is poll/IRQ-shaped by the controller; this trait is
/// the transmit/state half the socket layer needs first.
pub trait CanDevice {
    fn transmit(&mut self, frame: &CanFrame) -> Result<(), CanError>;
    fn transmit_fd(&mut self, frame: &CanFdFrame) -> Result<(), CanError>;
    fn state(&self) -> CanState;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dlc_len_tables_round_trip() {
        for dlc in 0..=15u8 {
            assert_eq!(len_to_dlc(dlc_to_len(dlc)), Some(dlc));
        }
        assert_eq!(dlc_to_len(9), 12);
        assert_eq!(dlc_to_len(15), 64);
        assert_eq!(len_to_dlc(65), None);
        assert_eq!(len_to_dlc(13), Some(10));
    }

    #[test]
    fn classic_frame_pack_unpack_and_id_validation() {
        let f = CanFrame::new(0x123, false, false, &[1, 2, 3]).expect("frame");
        assert_eq!(f.id(), 0x123);
        assert!(!f.is_extended() && !f.is_rtr());
        assert_eq!(CanFrame::unpack(&f.pack()), Ok(f));
        assert_eq!(f.payload(), &[1, 2, 3]);

        let ext = CanFrame::new(0x1abc_def0, true, true, &[]).expect("ext");
        assert!(ext.is_extended() && ext.is_rtr());
        assert_eq!(ext.id(), 0x1abc_def0);
        // 0x800 does not fit an 11-bit standard id.
        assert_eq!(
            CanFrame::new(0x800, false, false, &[]),
            Err(CanError::InvalidId)
        );
        assert_eq!(
            CanFrame::new(0x1, false, false, &[0; 9]),
            Err(CanError::PayloadTooLong)
        );
    }

    #[test]
    fn fd_frame_carries_64_bytes_and_dlc() {
        let data = [0x5au8; 64];
        let f = CanFdFrame::new(0x42, false, CANFD_BRS, &data).expect("fd");
        assert_eq!(f.len, 64);
        assert_eq!(f.dlc(), 15);
        assert!(f.flags & CANFD_FDF != 0 && f.flags & CANFD_BRS != 0);
        assert_eq!(f.payload(), &data[..]);
        assert_eq!(
            CanFdFrame::new(0x42, false, 0, &[0; 65]),
            Err(CanError::PayloadTooLong)
        );
    }

    #[test]
    fn fault_confinement_walks_active_passive_busoff() {
        let mut fc = FaultConfinement::default();
        assert_eq!(fc.state(), CanState::ErrorActive);
        for _ in 0..16 {
            fc.tx_error(); // 16*8 = 128
        }
        assert_eq!(fc.state(), CanState::ErrorPassive);
        assert!(fc.may_transmit().is_ok());
        for _ in 0..16 {
            fc.tx_error(); // 256: bus-off
        }
        assert_eq!(fc.state(), CanState::BusOff);
        assert_eq!(fc.may_transmit(), Err(CanError::BusOff));
        fc.tx_success(); // no self-recovery from bus-off
        assert_eq!(fc.state(), CanState::BusOff);
        fc.recover();
        assert_eq!(fc.state(), CanState::ErrorActive);
        assert!(fc.may_transmit().is_ok());
    }
}

// ── CAN_RAW receive filters (Linux struct can_filter) ────────────

/// Inverted-filter flag: lives in the filter's can_id word
/// (Linux `CAN_INV_FILTER`), match when the masked comparison
/// does NOT hold.
pub const CAN_INV_FILTER: u32 = 0x2000_0000;

/// One receive filter, ABI-shaped like Linux `struct can_filter`
/// (`can_id`, `can_mask`). Flag bits (EFF/RTR/ERR) participate
/// only when set in the mask, exactly as in Linux's
/// `can_rcv_filter` comparison.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CanFilter {
    pub can_id: u32,
    pub can_mask: u32,
}

impl CanFilter {
    /// Accept-all filter (mask 0 matches every frame).
    pub const ALL: Self = Self {
        can_id: 0,
        can_mask: 0,
    };

    pub fn matches(&self, frame_id: u32) -> bool {
        let inverted = self.can_id & CAN_INV_FILTER != 0;
        let want = self.can_id & !CAN_INV_FILTER;
        let matched = frame_id & self.can_mask == want & self.can_mask;
        matched != inverted
    }

    pub fn matches_frame(&self, frame: &CanFrame) -> bool {
        self.matches(frame.can_id)
    }
}

/// A socket's filter set: a frame is received when any filter
/// matches; an empty set receives nothing (Linux drops frames
/// for sockets with no filters installed).
pub fn filter_set_matches(filters: &[CanFilter], frame_id: u32) -> bool {
    filters.iter().any(|f| f.matches(frame_id))
}

#[cfg(test)]
mod filter_tests {
    use super::*;

    #[test]
    fn can_raw_filter_semantics() {
        let std = CanFrame::new(0x123, false, false, &[1]).expect("frame");
        let ext = CanFrame::new(0x123, true, false, &[1]).expect("frame");

        assert!(CanFilter::ALL.matches_frame(&std));
        assert!(!filter_set_matches(&[], std.can_id));

        // Id-only mask matches both standard and extended 0x123.
        let id_only = CanFilter {
            can_id: 0x123,
            can_mask: CAN_SFF_MASK,
        };
        assert!(id_only.matches_frame(&std) && id_only.matches_frame(&ext));

        // Adding EFF to the mask distinguishes them.
        let std_only = CanFilter {
            can_id: 0x123,
            can_mask: CAN_SFF_MASK | CAN_EFF_FLAG,
        };
        assert!(std_only.matches_frame(&std));
        assert!(!std_only.matches_frame(&ext));

        // Inverted filter: everything except 0x123.
        let inverted = CanFilter {
            can_id: 0x123 | CAN_INV_FILTER,
            can_mask: CAN_SFF_MASK,
        };
        assert!(!inverted.matches_frame(&std));
        let other = CanFrame::new(0x124, false, false, &[]).expect("frame");
        assert!(inverted.matches_frame(&other));
    }
}

// ── CAN error frames (Linux can.h CAN_ERR_*) ─────────────────────

/// Error-frame classes, carried in the low bits of `can_id`
/// alongside [`CAN_ERR_FLAG`].
pub mod can_err {
    pub const TX_TIMEOUT: u32 = 0x0000_0001;
    pub const LOSTARB: u32 = 0x0000_0002;
    pub const CTRL: u32 = 0x0000_0004;
    pub const PROT: u32 = 0x0000_0008;
    pub const TRX: u32 = 0x0000_0010;
    pub const ACK: u32 = 0x0000_0020;
    pub const BUSOFF: u32 = 0x0000_0040;
    pub const BUSERROR: u32 = 0x0000_0080;
    pub const RESTARTED: u32 = 0x0000_0100;
    /// Mask of every defined class bit.
    pub const CLASS_MASK: u32 = 0x0000_01ff;
}

impl CanFrame {
    /// Build an error frame for `class` (one or more `can_err`
    /// bits); detail bytes follow the Linux layout (data[1] =
    /// lost-arbitration bit, data[2] = controller status,
    /// data[3] = protocol error type, data[4] = location,
    /// data[5] = transceiver status). Unknown class bits refuse.
    pub fn error(class: u32, detail: [u8; CAN_MAX_DLEN]) -> Option<Self> {
        if class == 0 || class & !can_err::CLASS_MASK != 0 {
            return None;
        }
        Some(Self {
            can_id: CAN_ERR_FLAG | class,
            len: CAN_MAX_DLEN as u8,
            data: detail,
        })
    }

    /// Error class bits when this is an error frame.
    pub fn error_class(&self) -> Option<u32> {
        (self.can_id & CAN_ERR_FLAG != 0).then_some(self.can_id & can_err::CLASS_MASK)
    }
}

#[cfg(test)]
mod can_error_frame_tests {
    use super::*;

    #[test]
    fn error_frame_round_trip() {
        let frame = CanFrame::error(can_err::BUSOFF | can_err::CTRL, [0; CAN_MAX_DLEN])
            .expect("error frame");
        assert_eq!(frame.error_class(), Some(can_err::BUSOFF | can_err::CTRL));
        let data = CanFrame::new(0x123, false, false, &[1]).expect("frame");
        assert_eq!(data.error_class(), None);
        assert_eq!(CanFrame::error(0, [0; CAN_MAX_DLEN]), None);
        assert_eq!(CanFrame::error(1 << 20, [0; CAN_MAX_DLEN]), None);
    }
}
