// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SPI/I2C fingerprint reader binding and conversation
//! lifecycle (issue #924).
//!
//! Transport selection and the SPI/I2C wire framing landed
//! earlier; this module is the reader lifecycle above them:
//! probe/bind decisions from board description, the
//! enroll/verify conversation state machine, and the
//! template-handling rule that separates match-on-chip
//! readers (templates never leave the sensor) from
//! match-on-host readers (templates are host data and must
//! be wiped on unbind). No bus transfers happen here — the
//! live driver supplies them — so every transition is
//! fixture-testable before a board exists.

/// Transport a reader is attached over.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Transport {
    Usb,
    Spi,
    I2c,
}

/// How the board describes the reader. A reader with no
/// board description is never probed blindly: clocking an
/// arbitrary SPI chip-select or I2C address to look for a
/// fingerprint sensor would disturb whatever actually lives
/// there.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BoardDescription {
    pub transport: Transport,
    /// SPI chip-select index, when SPI.
    pub spi_chip_select: Option<u8>,
    /// I2C 7-bit address, when I2C.
    pub i2c_address: Option<u8>,
    /// Interrupt GPIO described: without it the driver must
    /// poll, which is supported but recorded so power
    /// management knows the reader cannot wake the host.
    pub has_interrupt: bool,
    /// Match-on-chip: templates stay inside the sensor.
    pub match_on_chip: bool,
}

/// Why binding was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BindError {
    /// No board description for this transport.
    Undescribed,
    /// SPI reader without a chip-select, or I2C reader
    /// without a valid 7-bit address.
    MissingBusAddress,
    /// The bus itself is absent on this board.
    BusAbsent,
    /// A reader is already bound; one biometric device per
    /// seat is the policy the session layer assumes.
    AlreadyBound,
}

/// Buses the board actually provides.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct BoardBuses {
    pub usb: bool,
    pub spi: bool,
    pub i2c: bool,
}

/// Validate a board description against the buses present.
/// USB readers enumerate themselves and need no address;
/// SPI/I2C readers need both the bus and their address on
/// it, described — never guessed.
pub fn validate_binding(
    description: Option<BoardDescription>,
    buses: BoardBuses,
    already_bound: bool,
) -> Result<BoardDescription, BindError> {
    if already_bound {
        return Err(BindError::AlreadyBound);
    }
    let description = description.ok_or(BindError::Undescribed)?;
    let bus_present = match description.transport {
        Transport::Usb => buses.usb,
        Transport::Spi => buses.spi,
        Transport::I2c => buses.i2c,
    };
    if !bus_present {
        return Err(BindError::BusAbsent);
    }
    match description.transport {
        Transport::Usb => Ok(description),
        Transport::Spi => {
            if description.spi_chip_select.is_none() {
                return Err(BindError::MissingBusAddress);
            }
            Ok(description)
        }
        Transport::I2c => match description.i2c_address {
            // 7-bit, excluding reserved ranges.
            Some(addr) if (0x08..=0x77).contains(&addr) => Ok(description),
            _ => Err(BindError::MissingBusAddress),
        },
    }
}

/// Conversation phases for enroll and verify. Enrollment
/// needs several captures of the same finger; verify needs
/// one. A capture that fails quality checks restarts the
/// current capture, not the whole conversation, up to a
/// retry bound after which the conversation aborts so a
/// stuck sensor cannot hold the session forever.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Conversation {
    Idle,
    Enrolling {
        captures_done: u32,
        captures_needed: u32,
        retries: u32,
    },
    Verifying {
        retries: u32,
    },
    /// Template committed (enroll) or match decided
    /// (verify); the caller reads the outcome and returns
    /// to Idle.
    Complete,
    /// Aborted: retry bound hit, transport error, or user
    /// cancel. No partial template is ever committed.
    Aborted,
}

impl Conversation {
    pub const MAX_CAPTURE_RETRIES: u32 = 5;
    /// Captures a usable enrollment template needs.
    pub const ENROLL_CAPTURES: u32 = 4;

    pub fn begin_enroll(self) -> Option<Self> {
        match self {
            Self::Idle => Some(Self::Enrolling {
                captures_done: 0,
                captures_needed: Self::ENROLL_CAPTURES,
                retries: 0,
            }),
            _ => None,
        }
    }

    pub fn begin_verify(self) -> Option<Self> {
        match self {
            Self::Idle => Some(Self::Verifying { retries: 0 }),
            _ => None,
        }
    }

    /// A capture passed quality checks.
    pub fn on_capture_good(self) -> Option<Self> {
        match self {
            Self::Enrolling {
                captures_done,
                captures_needed,
                ..
            } => {
                if captures_done + 1 >= captures_needed {
                    Some(Self::Complete)
                } else {
                    Some(Self::Enrolling {
                        captures_done: captures_done + 1,
                        captures_needed,
                        retries: 0,
                    })
                }
            }
            Self::Verifying { .. } => Some(Self::Complete),
            _ => None,
        }
    }

    /// A capture failed quality checks (partial print, too
    /// fast, wet finger): retry the capture within the
    /// bound, then abort.
    pub fn on_capture_poor(self) -> Option<Self> {
        match self {
            Self::Enrolling {
                captures_done,
                captures_needed,
                retries,
            } => {
                if retries >= Self::MAX_CAPTURE_RETRIES {
                    Some(Self::Aborted)
                } else {
                    Some(Self::Enrolling {
                        captures_done,
                        captures_needed,
                        retries: retries + 1,
                    })
                }
            }
            Self::Verifying { retries } => {
                if retries >= Self::MAX_CAPTURE_RETRIES {
                    Some(Self::Aborted)
                } else {
                    Some(Self::Verifying {
                        retries: retries + 1,
                    })
                }
            }
            _ => None,
        }
    }

    pub fn abort(self) -> Self {
        match self {
            Self::Idle => Self::Idle,
            _ => Self::Aborted,
        }
    }

    /// Return to Idle from a terminal state; a conversation
    /// in flight must abort first so its partial state is
    /// never silently dropped.
    pub fn finish(self) -> Option<Self> {
        match self {
            Self::Complete | Self::Aborted => Some(Self::Idle),
            _ => None,
        }
    }
}

/// Template handling on unbind and on user removal.
/// Match-on-chip templates never existed on the host, so
/// there is nothing to wipe and nothing to export;
/// match-on-host templates are biometric data the host must
/// wipe, and export is refused in both cases — templates
/// are not portable between readers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TemplateDisposition {
    /// Nothing host-side exists.
    NothingOnHost,
    /// Host template must be zeroised before the memory is
    /// released.
    WipeHostTemplate,
}

pub fn template_disposition(match_on_chip: bool) -> TemplateDisposition {
    if match_on_chip {
        TemplateDisposition::NothingOnHost
    } else {
        TemplateDisposition::WipeHostTemplate
    }
}

/// Whether the reader can wake the host for a finger press:
/// only with a described interrupt. Polling readers are
/// powered down with the session and cannot be a wake
/// source, which the power layer must know.
pub fn can_wake_host(description: BoardDescription) -> bool {
    description.has_interrupt
}

/// Power sequencing for SPI/I2C readers: the sensor needs
/// its rail up and a settle delay before the first bus
/// transaction, and the bus must be quiesced before the
/// rail drops. The probe drives GPIO/regulator and delays;
/// this is the legal order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PowerSequence {
    Off,
    RailUp,
    Settled,
    Active,
    Quiesced,
}

impl PowerSequence {
    /// Settle time after rail-up before the first transfer,
    /// in milliseconds (conservative across the sensor
    /// families the framing modules describe).
    pub const SETTLE_MS: u32 = 10;

    pub fn rail_up(self) -> Option<Self> {
        match self {
            Self::Off => Some(Self::RailUp),
            _ => None,
        }
    }

    pub fn settled(self, waited_ms: u32) -> Option<Self> {
        match self {
            Self::RailUp if waited_ms >= Self::SETTLE_MS => Some(Self::Settled),
            _ => None,
        }
    }

    pub fn activate(self) -> Option<Self> {
        match self {
            Self::Settled => Some(Self::Active),
            _ => None,
        }
    }

    pub fn quiesce(self) -> Option<Self> {
        match self {
            Self::Active => Some(Self::Quiesced),
            _ => None,
        }
    }

    pub fn rail_down(self) -> Option<Self> {
        match self {
            Self::Quiesced | Self::RailUp | Self::Settled => Some(Self::Off),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spi_reader() -> BoardDescription {
        BoardDescription {
            transport: Transport::Spi,
            spi_chip_select: Some(1),
            i2c_address: None,
            has_interrupt: true,
            match_on_chip: true,
        }
    }

    #[test]
    fn binding_requires_description_and_bus() {
        let buses = BoardBuses {
            usb: true,
            spi: true,
            i2c: false,
        };
        assert!(validate_binding(Some(spi_reader()), buses, false).is_ok());
        assert_eq!(
            validate_binding(None, buses, false),
            Err(BindError::Undescribed)
        );
        assert_eq!(
            validate_binding(Some(spi_reader()), buses, true),
            Err(BindError::AlreadyBound)
        );
        let no_cs = BoardDescription {
            spi_chip_select: None,
            ..spi_reader()
        };
        assert_eq!(
            validate_binding(Some(no_cs), buses, false),
            Err(BindError::MissingBusAddress)
        );
        let i2c_reader = BoardDescription {
            transport: Transport::I2c,
            spi_chip_select: None,
            i2c_address: Some(0x28),
            ..spi_reader()
        };
        assert_eq!(
            validate_binding(Some(i2c_reader), buses, false),
            Err(BindError::BusAbsent)
        );
        let reserved = BoardDescription {
            i2c_address: Some(0x02),
            ..i2c_reader
        };
        let buses_i2c = BoardBuses { i2c: true, ..buses };
        assert_eq!(
            validate_binding(Some(reserved), buses_i2c, false),
            Err(BindError::MissingBusAddress)
        );
    }

    #[test]
    fn enroll_and_verify_conversations() {
        let mut convo = Conversation::Idle.begin_enroll().unwrap();
        for _ in 0..Conversation::ENROLL_CAPTURES - 1 {
            convo = convo.on_capture_good().unwrap();
            assert!(matches!(convo, Conversation::Enrolling { .. }));
        }
        convo = convo.on_capture_good().unwrap();
        assert_eq!(convo, Conversation::Complete);
        assert_eq!(convo.finish(), Some(Conversation::Idle));

        // Poor captures retry within the bound, then abort;
        // no partial template commits.
        let mut convo = Conversation::Idle.begin_verify().unwrap();
        for _ in 0..Conversation::MAX_CAPTURE_RETRIES {
            convo = convo.on_capture_poor().unwrap();
            assert!(matches!(convo, Conversation::Verifying { .. }));
        }
        assert_eq!(convo.on_capture_poor(), Some(Conversation::Aborted));

        // A good capture resets the retry count during enroll.
        let convo = Conversation::Idle.begin_enroll().unwrap();
        let convo = convo.on_capture_poor().unwrap();
        let convo = convo.on_capture_good().unwrap();
        assert_eq!(
            convo,
            Conversation::Enrolling {
                captures_done: 1,
                captures_needed: Conversation::ENROLL_CAPTURES,
                retries: 0
            }
        );
        assert_eq!(convo.finish(), None);
        assert_eq!(convo.abort(), Conversation::Aborted);
    }

    #[test]
    fn template_and_power_rules() {
        assert_eq!(
            template_disposition(true),
            TemplateDisposition::NothingOnHost
        );
        assert_eq!(
            template_disposition(false),
            TemplateDisposition::WipeHostTemplate
        );
        assert!(can_wake_host(spi_reader()));
        assert!(!can_wake_host(BoardDescription {
            has_interrupt: false,
            ..spi_reader()
        }));

        let state = PowerSequence::Off.rail_up().unwrap();
        assert_eq!(state.settled(5), None);
        let state = state.settled(10).unwrap().activate().unwrap();
        assert_eq!(state.rail_down(), None);
        let state = state.quiesce().unwrap();
        assert_eq!(state.rail_down(), Some(PowerSequence::Off));
    }
}
