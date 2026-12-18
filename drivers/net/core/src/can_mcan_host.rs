// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! M_CAN controller core (issue #1060).
//!
//! Frame codec, filters, error frames, nominal bit timing
//! and socket options landed earlier; this module is the
//! controller layer: message-RAM layout planning, TX/RX FIFO
//! element codecs, standard/extended filter elements, and
//! the bus-off recovery state machine. Layouts follow the
//! Bosch M_CAN user manual as Linux
//! `drivers/net/can/m_can/m_can.c` programs them. The live
//! probe owns MMIO; this module refuses layouts the hardware
//! would silently truncate.

/// Message RAM sections in the order Linux lays them out.
/// Each section's start address is the previous section's
/// end; every section is word-aligned.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RamSection {
    StandardFilters,
    ExtendedFilters,
    RxFifo0,
    RxFifo1,
    RxBuffers,
    TxEventFifo,
    TxBuffers,
}

/// Element sizes in bytes. Filter elements are one word
/// (standard) or two words (extended); RX/TX buffer elements
/// carry header words plus the data field, whose size the
/// RXESC/TXESC element-size fields select.
pub const STANDARD_FILTER_BYTES: usize = 4;
pub const EXTENDED_FILTER_BYTES: usize = 8;
pub const TX_EVENT_BYTES: usize = 8;

/// Data-field sizes the element-size encoding selects
/// (M_CAN RXESC/TXESC): 8, 12, 16, 20, 24, 32, 48, 64.
pub fn element_data_bytes(size_code: u32) -> Option<usize> {
    match size_code {
        0 => Some(8),
        1 => Some(12),
        2 => Some(16),
        3 => Some(20),
        4 => Some(24),
        5 => Some(32),
        6 => Some(48),
        7 => Some(64),
        _ => None,
    }
}

/// RX buffer element: two header words plus data.
/// TX buffer element: two header words plus data.
pub fn buffer_element_bytes(size_code: u32) -> Option<usize> {
    Some(8 + element_data_bytes(size_code)?)
}

/// Requested message-RAM configuration.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RamConfig {
    pub standard_filters: usize,
    pub extended_filters: usize,
    pub rx_fifo0_elements: usize,
    pub rx_fifo1_elements: usize,
    pub rx_buffers: usize,
    pub tx_event_elements: usize,
    pub tx_buffers: usize,
    /// RXESC/TXESC element-size code for buffer data fields.
    pub element_size_code: u32,
}

/// Why a layout was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RamError {
    /// Section counts exceed the hardware field widths
    /// (filters 128/64, FIFOs 64, buffers 64/32, events 32).
    CountTooLarge,
    /// Total layout exceeds the message RAM the platform
    /// provides.
    RamTooSmall,
    /// Unknown element-size code.
    BadElementSize,
    /// A CAN FD configuration (64-byte elements) on a
    /// controller variant without FD support.
    FdUnsupported,
}

/// Hardware count ceilings (M_CAN SIDFC/XIDFC/RXF0C/RXF1C/
/// RXBC/TXEFC/TXBC field widths).
pub const MAX_STANDARD_FILTERS: usize = 128;
pub const MAX_EXTENDED_FILTERS: usize = 64;
pub const MAX_RX_FIFO_ELEMENTS: usize = 64;
pub const MAX_RX_BUFFERS: usize = 64;
pub const MAX_TX_EVENTS: usize = 32;
pub const MAX_TX_BUFFERS: usize = 32;

/// One placed section: byte offset within message RAM and
/// its byte length.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PlacedSection {
    pub section: RamSection,
    pub offset: usize,
    pub bytes: usize,
}

/// Plan the message-RAM layout. Sections are placed in
/// `RamSection` order with no gaps (every element size is a
/// multiple of four, so alignment is inherent); the plan is
/// refused whole rather than truncated when it does not fit.
pub fn plan_ram(
    config: RamConfig,
    ram_bytes: usize,
    fd_capable: bool,
    out: &mut [PlacedSection],
) -> Result<usize, RamError> {
    if config.standard_filters > MAX_STANDARD_FILTERS
        || config.extended_filters > MAX_EXTENDED_FILTERS
        || config.rx_fifo0_elements > MAX_RX_FIFO_ELEMENTS
        || config.rx_fifo1_elements > MAX_RX_FIFO_ELEMENTS
        || config.rx_buffers > MAX_RX_BUFFERS
        || config.tx_event_elements > MAX_TX_EVENTS
        || config.tx_buffers > MAX_TX_BUFFERS
    {
        return Err(RamError::CountTooLarge);
    }
    let data_bytes =
        element_data_bytes(config.element_size_code).ok_or(RamError::BadElementSize)?;
    if data_bytes > 8 && !fd_capable {
        return Err(RamError::FdUnsupported);
    }
    let buffer_bytes = buffer_element_bytes(config.element_size_code).expect("size checked");
    let sections = [
        (
            RamSection::StandardFilters,
            config.standard_filters * STANDARD_FILTER_BYTES,
        ),
        (
            RamSection::ExtendedFilters,
            config.extended_filters * EXTENDED_FILTER_BYTES,
        ),
        (RamSection::RxFifo0, config.rx_fifo0_elements * buffer_bytes),
        (RamSection::RxFifo1, config.rx_fifo1_elements * buffer_bytes),
        (RamSection::RxBuffers, config.rx_buffers * buffer_bytes),
        (
            RamSection::TxEventFifo,
            config.tx_event_elements * TX_EVENT_BYTES,
        ),
        (RamSection::TxBuffers, config.tx_buffers * buffer_bytes),
    ];
    let total: usize = sections.iter().map(|(_, bytes)| bytes).sum();
    if total > ram_bytes {
        return Err(RamError::RamTooSmall);
    }
    if out.len() < sections.len() {
        return Err(RamError::RamTooSmall);
    }
    let mut offset = 0usize;
    for (i, (section, bytes)) in sections.into_iter().enumerate() {
        out[i] = PlacedSection {
            section,
            offset,
            bytes,
        };
        offset += bytes;
    }
    Ok(sections.len())
}

/// TX buffer element header words (M_CAN TX buffer element):
/// T0 carries ESI/XTD/RTR and the identifier, T1 carries
/// marker, event flag, FD flags and DLC.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TxElementHeader {
    pub identifier: u32,
    pub extended: bool,
    pub remote_request: bool,
    pub error_state_indicator: bool,
    pub marker: u8,
    pub store_tx_event: bool,
    pub fd_format: bool,
    pub bit_rate_switch: bool,
    pub dlc: u8,
}

impl TxElementHeader {
    /// Encode T0/T1. Standard identifiers occupy bits 28:18
    /// of T0; extended identifiers occupy bits 28:0. An
    /// identifier wider than its format is refused.
    pub fn encode(self) -> Option<(u32, u32)> {
        let id_field = if self.extended {
            if self.identifier > 0x1fff_ffff {
                return None;
            }
            self.identifier
        } else {
            if self.identifier > 0x7ff {
                return None;
            }
            self.identifier << 18
        };
        if self.dlc > 15 {
            return None;
        }
        let mut t0 = id_field;
        if self.error_state_indicator {
            t0 |= 1 << 31;
        }
        if self.extended {
            t0 |= 1 << 30;
        }
        if self.remote_request {
            t0 |= 1 << 29;
        }
        let mut t1 = u32::from(self.marker) << 24;
        if self.store_tx_event {
            t1 |= 1 << 23;
        }
        if self.fd_format {
            t1 |= 1 << 21;
        }
        if self.bit_rate_switch {
            t1 |= 1 << 20;
        }
        t1 |= u32::from(self.dlc) << 16;
        Some((t0, t1))
    }

    pub fn decode(t0: u32, t1: u32) -> Self {
        let extended = t0 & (1 << 30) != 0;
        Self {
            identifier: if extended {
                t0 & 0x1fff_ffff
            } else {
                (t0 >> 18) & 0x7ff
            },
            extended,
            remote_request: t0 & (1 << 29) != 0,
            error_state_indicator: t0 & (1 << 31) != 0,
            marker: (t1 >> 24) as u8,
            store_tx_event: t1 & (1 << 23) != 0,
            fd_format: t1 & (1 << 21) != 0,
            bit_rate_switch: t1 & (1 << 20) != 0,
            dlc: ((t1 >> 16) & 0xf) as u8,
        }
    }
}

/// Standard filter element (M_CAN SIDFE): type, action and
/// the two identifier/mask words packed into one word.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StandardFilter {
    /// 0=range, 1=dual ID, 2=classic mask, 3=disabled.
    pub filter_type: u8,
    /// 0=disabled, 1=store FIFO0, 2=store FIFO1, 3=reject,
    /// 4=priority, 5=priority+FIFO0, 6=priority+FIFO1.
    pub action: u8,
    pub id1: u16,
    pub id2: u16,
}

impl StandardFilter {
    pub fn encode(self) -> Option<u32> {
        if self.filter_type > 3 || self.action > 6 || self.id1 > 0x7ff || self.id2 > 0x7ff {
            return None;
        }
        Some(
            (u32::from(self.filter_type) << 30)
                | (u32::from(self.action) << 27)
                | (u32::from(self.id1) << 16)
                | u32::from(self.id2),
        )
    }

    pub fn decode(word: u32) -> Self {
        Self {
            filter_type: (word >> 30) as u8,
            action: ((word >> 27) & 0x7) as u8,
            id1: ((word >> 16) & 0x7ff) as u16,
            id2: (word & 0x7ff) as u16,
        }
    }

    /// Whether the filter accepts a standard identifier,
    /// per its type. Disabled/reject actions never accept
    /// into a FIFO.
    pub fn accepts(self, identifier: u16) -> bool {
        if identifier > 0x7ff || matches!(self.action, 0 | 3) {
            return false;
        }
        match self.filter_type {
            0 => (self.id1..=self.id2).contains(&identifier),
            1 => identifier == self.id1 || identifier == self.id2,
            2 => identifier & self.id2 == self.id1 & self.id2,
            _ => false,
        }
    }
}

/// Bus-off recovery (CAN 2.0 fault confinement + M_CAN CCCR
/// INIT handling): on bus-off the controller sets INIT and
/// stops; recovery requires clearing INIT and observing 128
/// occurrences of 11 recessive bits, which the controller
/// counts internally — the driver's job is to not declare
/// the interface up until the protocol status reports
/// error-active again, and to bound restart attempts so a
/// permanently shorted bus does not spin the restart loop.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BusOffRecovery {
    /// Bus is healthy.
    Active,
    /// Bus-off observed; INIT set by hardware. `attempts`
    /// counts restart cycles already consumed.
    BusOff { attempts: u32 },
    /// INIT cleared; waiting for the recessive-bit sequence
    /// to complete and error counters to reset.
    Recovering { attempts: u32 },
    /// Restart budget exhausted: interface stays down until
    /// an explicit re-open.
    Down,
}

impl BusOffRecovery {
    pub const MAX_RESTART_ATTEMPTS: u32 = 8;

    pub fn on_bus_off(self) -> Self {
        match self {
            Self::Down => Self::Down,
            Self::Recovering { attempts } => Self::BusOff { attempts },
            Self::BusOff { attempts } => Self::BusOff { attempts },
            Self::Active => Self::BusOff { attempts: 0 },
        }
    }

    /// Request a restart from bus-off. Each recovery cycle
    /// consumes one attempt; exhausting the budget parks the
    /// interface Down.
    pub fn request_restart(self) -> Self {
        match self {
            Self::BusOff { attempts } if attempts >= Self::MAX_RESTART_ATTEMPTS => Self::Down,
            Self::BusOff { attempts } => Self::Recovering {
                attempts: attempts + 1,
            },
            other => other,
        }
    }

    /// Protocol status reports error-active: recovery done,
    /// attempt budget restored.
    pub fn on_error_active(self) -> Self {
        match self {
            Self::Recovering { .. } | Self::BusOff { .. } => Self::Active,
            other => other,
        }
    }

    pub fn is_up(self) -> bool {
        matches!(self, Self::Active)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> RamConfig {
        RamConfig {
            standard_filters: 8,
            extended_filters: 4,
            rx_fifo0_elements: 16,
            rx_fifo1_elements: 0,
            rx_buffers: 0,
            tx_event_elements: 8,
            tx_buffers: 8,
            element_size_code: 0,
        }
    }

    #[test]
    fn ram_layout_is_contiguous_and_bounded() {
        let mut out = [PlacedSection {
            section: RamSection::StandardFilters,
            offset: 0,
            bytes: 0,
        }; 7];
        let count = plan_ram(config(), 4096, false, &mut out).unwrap();
        assert_eq!(count, 7);
        let mut expected_offset = 0;
        for placed in &out {
            assert_eq!(placed.offset, expected_offset);
            expected_offset += placed.bytes;
        }
        // 8*4 + 4*8 + 16*16 + 0 + 0 + 8*8 + 8*16 = 512.
        assert_eq!(expected_offset, 512);
        assert_eq!(
            plan_ram(config(), 256, false, &mut out),
            Err(RamError::RamTooSmall)
        );
        let mut too_many = config();
        too_many.tx_buffers = MAX_TX_BUFFERS + 1;
        assert_eq!(
            plan_ram(too_many, 1 << 20, true, &mut out),
            Err(RamError::CountTooLarge)
        );
        let mut fd = config();
        fd.element_size_code = 7;
        assert_eq!(
            plan_ram(fd, 1 << 20, false, &mut out),
            Err(RamError::FdUnsupported)
        );
        assert!(plan_ram(fd, 1 << 20, true, &mut out).is_ok());
    }

    #[test]
    fn tx_element_and_filter_codecs() {
        let header = TxElementHeader {
            identifier: 0x123,
            extended: false,
            remote_request: false,
            error_state_indicator: false,
            marker: 0x5a,
            store_tx_event: true,
            fd_format: false,
            bit_rate_switch: false,
            dlc: 8,
        };
        let (t0, t1) = header.encode().unwrap();
        assert_eq!(TxElementHeader::decode(t0, t1), header);
        let wide = TxElementHeader {
            identifier: 0x800,
            ..header
        };
        assert_eq!(wide.encode(), None);

        let filter = StandardFilter {
            filter_type: 2,
            action: 1,
            id1: 0x100,
            id2: 0x700,
        };
        let word = filter.encode().unwrap();
        assert_eq!(StandardFilter::decode(word), filter);
        assert!(filter.accepts(0x123));
        assert!(!filter.accepts(0x223));
        let reject = StandardFilter {
            action: 3,
            ..filter
        };
        assert!(!reject.accepts(0x123));
    }

    #[test]
    fn bus_off_recovery_budget() {
        let mut state = BusOffRecovery::Active.on_bus_off();
        assert!(!state.is_up());
        for _ in 0..BusOffRecovery::MAX_RESTART_ATTEMPTS {
            state = state.request_restart();
            assert!(matches!(state, BusOffRecovery::Recovering { .. }));
            state = state.on_bus_off();
        }
        assert_eq!(state.request_restart(), BusOffRecovery::Down);
        assert_eq!(BusOffRecovery::Down.on_bus_off(), BusOffRecovery::Down);

        let recovered = BusOffRecovery::Active
            .on_bus_off()
            .request_restart()
            .on_error_active();
        assert!(recovered.is_up());
    }
}
