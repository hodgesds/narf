// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fingerprint transport selection (issue #924).
//!
//! With USB, SPI and I2C shapes all describable, something
//! must decide which transport a given reader binds to and
//! refuse cleanly when the board does not provide that bus.
//! That decision, plus the capability split that follows from
//! it, is this module.

/// Transport a reader is attached over.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ReaderTransport {
    Usb,
    Spi,
    I2c,
}

/// What the board provides.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct BoardBuses {
    pub usb: bool,
    pub spi: bool,
    pub i2c: bool,
}

/// Where matching happens for this reader class.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MatchLocation {
    /// Templates and matching on-chip; host ferries commands.
    InSensor,
    /// Host receives images and owns templates/matching.
    OnHost,
}

/// A described reader.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReaderDescription {
    pub transport: ReaderTransport,
    pub match_location: MatchLocation,
    /// Interrupt line present (finger-detect without polling).
    pub has_irq: bool,
}

/// Binding decision.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BindDecision {
    Bind {
        transport: ReaderTransport,
        /// Poll for finger presence when no IRQ line exists.
        poll_for_finger: bool,
    },
    /// The board does not provide the described bus.
    BusAbsent,
}

pub fn bind(reader: ReaderDescription, board: BoardBuses) -> BindDecision {
    let present = match reader.transport {
        ReaderTransport::Usb => board.usb,
        ReaderTransport::Spi => board.spi,
        ReaderTransport::I2c => board.i2c,
    };
    if !present {
        return BindDecision::BusAbsent;
    }
    BindDecision::Bind {
        transport: reader.transport,
        // USB readers signal via interrupt endpoint; SPI/I2C
        // readers without an IRQ line must be polled.
        poll_for_finger: reader.transport != ReaderTransport::Usb && !reader.has_irq,
    }
}

/// Whether template data ever reaches the host. Match-on-host
/// means the host side owns template storage and its
/// protection; match-in-sensor never exposes templates.
pub fn host_sees_templates(reader: ReaderDescription) -> bool {
    reader.match_location == MatchLocation::OnHost
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reader(t: ReaderTransport, irq: bool) -> ReaderDescription {
        ReaderDescription {
            transport: t,
            match_location: MatchLocation::InSensor,
            has_irq: irq,
        }
    }

    #[test]
    fn binding_requires_the_bus() {
        let board = BoardBuses {
            usb: true,
            spi: false,
            i2c: true,
        };
        assert_eq!(
            bind(reader(ReaderTransport::Spi, true), board),
            BindDecision::BusAbsent
        );
        assert_eq!(
            bind(reader(ReaderTransport::I2c, false), board),
            BindDecision::Bind {
                transport: ReaderTransport::I2c,
                poll_for_finger: true
            }
        );
        assert_eq!(
            bind(reader(ReaderTransport::Usb, false), board),
            BindDecision::Bind {
                transport: ReaderTransport::Usb,
                poll_for_finger: false
            }
        );
    }

    #[test]
    fn template_exposure_follows_match_location() {
        let mut r = reader(ReaderTransport::Usb, true);
        assert!(!host_sees_templates(r));
        r.match_location = MatchLocation::OnHost;
        assert!(host_sees_templates(r));
    }
}
