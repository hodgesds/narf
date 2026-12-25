// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Grounded PQI admission shapes for the smartpqi datapath
//! programme (#3955), slice 1.
//!
//! Sources, named in-tree (`smartpqi.rs` references
//! `linux/drivers/scsi/smartpqi/`): Linux
//! `drivers/scsi/smartpqi/smartpqi.h` / `smartpqi_init.c`
//! (admin-queue creation, operational IQ/OQ creation IUs).
//! PQI mode is entered through the legacy SIS interface
//! (`sis_get_pqi_capabilities` in Linux); the SIS register
//! sequence and the config-table walk are deliberately NOT
//! encoded here until a transport slice owns mode transition
//! end to end. Probe still declines without touching hardware;
//! nothing is invented.
//!
//! What this slice pins is the queue-creation admission
//! contract: element lengths cross in 16-byte units
//! (`element_length = PQI_*_ELEMENT_LENGTH / 16` in Linux),
//! element arrays and index addresses are host DMA addresses,
//! and a queue is created only through a general-admin IU on
//! the admin queue — operational queues never self-create.

/// Element length unit: PQI queue element lengths are reported
/// in 16-byte units in create-IQ/OQ IUs.
pub const ELEMENT_LENGTH_UNIT: u16 = 16;

/// Encode an element byte length for a create-queue IU; `None`
/// when it is not a whole number of units or overflows the
/// 16-bit field.
pub const fn element_length_units(bytes: u16) -> Option<u16> {
    if bytes == 0 || bytes % ELEMENT_LENGTH_UNIT != 0 {
        return None;
    }
    Some(bytes / ELEMENT_LENGTH_UNIT)
}

/// One operational queue creation request, as the general-admin
/// IU carries it (queue id, element array DMA address, consumer
/// index DMA address, element count, element length units).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueCreate {
    pub queue_id: u16,
    pub element_array_addr: u64,
    pub index_addr: u64,
    pub num_elements: u16,
    pub element_bytes: u16,
}

impl QueueCreate {
    /// Admission: non-zero DMA addresses (a zero element array
    /// is a host bug firmware would fault on), a power-of-two
    /// element count (index wrap arithmetic assumes it), and an
    /// element length expressible in PQI units.
    pub const fn admits_create(&self) -> bool {
        self.element_array_addr != 0
            && self.index_addr != 0
            && self.num_elements >= 2
            && self.num_elements.is_power_of_two()
            && element_length_units(self.element_bytes).is_some()
    }
}

/// Bring-up order the transport must follow, mirroring Linux
/// `pqi_ctrl_init`: SIS capabilities (mode transition), admin
/// queues, operational queues, event queue, then device scan.
/// Skipping the admin queue is not a shortcut: operational
/// queue creation IUs travel on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BringUpStage {
    SisCapabilities,
    AdminQueues,
    OperationalQueues,
    EventQueue,
    DeviceScan,
}

impl BringUpStage {
    pub const fn next(self) -> Option<Self> {
        match self {
            Self::SisCapabilities => Some(Self::AdminQueues),
            Self::AdminQueues => Some(Self::OperationalQueues),
            Self::OperationalQueues => Some(Self::EventQueue),
            Self::EventQueue => Some(Self::DeviceScan),
            Self::DeviceScan => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn element_length_units_are_16_byte() {
        assert_eq!(element_length_units(64), Some(4));
        assert_eq!(element_length_units(63), None);
        assert_eq!(element_length_units(0), None);
    }

    #[test]
    fn queue_create_admission() {
        let create = QueueCreate {
            queue_id: 1,
            element_array_addr: 0x10_0000,
            index_addr: 0x20_0000,
            num_elements: 256,
            element_bytes: 64,
        };
        assert!(create.admits_create());
        assert!(!QueueCreate {
            num_elements: 250,
            ..create
        }
        .admits_create());
        assert!(!QueueCreate {
            element_array_addr: 0,
            ..create
        }
        .admits_create());
    }

    #[test]
    fn bring_up_order_is_admin_before_operational() {
        assert_eq!(
            BringUpStage::SisCapabilities.next(),
            Some(BringUpStage::AdminQueues)
        );
        assert_eq!(BringUpStage::DeviceScan.next(), None);
    }
}
