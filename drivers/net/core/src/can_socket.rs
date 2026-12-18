// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PF_CAN socket options (issue #1060).
//!
//! The socket surface is the CAN remainder alongside the
//! controller. Socket options have policy: FD frames need an
//! FD-capable interface, receive-own needs loopback, error
//! filter needs the error-frame path. This decision validates
//! options before the socket layer applies them.

/// CAN_RAW socket options (Linux can/raw.h numbering).
pub const CAN_RAW_FILTER: u32 = 1;
pub const CAN_RAW_ERR_FILTER: u32 = 2;
pub const CAN_RAW_LOOPBACK: u32 = 3;
pub const CAN_RAW_RECV_OWN_MSGS: u32 = 4;
pub const CAN_RAW_FD_FRAMES: u32 = 5;
pub const CAN_RAW_JOIN_FILTERS: u32 = 6;

/// Interface capabilities options are checked against.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CanInterfaceCaps {
    pub fd_capable: bool,
    pub error_frames: bool,
}

/// Current socket option state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CanSocketOptions {
    pub loopback: bool,
    pub recv_own_msgs: bool,
    pub fd_frames: bool,
    pub join_filters: bool,
    pub err_filter: u32,
}

impl Default for CanSocketOptions {
    fn default() -> Self {
        Self {
            // Linux defaults: loopback on, the rest off.
            loopback: true,
            recv_own_msgs: false,
            fd_frames: false,
            join_filters: false,
            err_filter: 0,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OptionError {
    UnknownOption,
    /// FD frames on a classic-only interface.
    FdNotCapable,
    /// Receive-own without loopback can never deliver.
    RecvOwnNeedsLoopback,
    /// Error filter on an interface without error frames.
    NoErrorFrames,
}

/// Apply one boolean option, validating against caps and the
/// resulting state. Returns the new state; the old state is
/// untouched on error.
pub fn set_bool_option(
    state: CanSocketOptions,
    caps: CanInterfaceCaps,
    option: u32,
    value: bool,
) -> Result<CanSocketOptions, OptionError> {
    let mut next = state;
    match option {
        CAN_RAW_LOOPBACK => next.loopback = value,
        CAN_RAW_RECV_OWN_MSGS => next.recv_own_msgs = value,
        CAN_RAW_FD_FRAMES => {
            if value && !caps.fd_capable {
                return Err(OptionError::FdNotCapable);
            }
            next.fd_frames = value;
        }
        CAN_RAW_JOIN_FILTERS => next.join_filters = value,
        _ => return Err(OptionError::UnknownOption),
    }
    if next.recv_own_msgs && !next.loopback {
        return Err(OptionError::RecvOwnNeedsLoopback);
    }
    Ok(next)
}

/// Apply an error-filter mask.
pub fn set_err_filter(
    state: CanSocketOptions,
    caps: CanInterfaceCaps,
    mask: u32,
) -> Result<CanSocketOptions, OptionError> {
    if mask != 0 && !caps.error_frames {
        return Err(OptionError::NoErrorFrames);
    }
    Ok(CanSocketOptions {
        err_filter: mask,
        ..state
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn option_policy() {
        let caps = CanInterfaceCaps {
            fd_capable: false,
            error_frames: true,
        };
        let s = CanSocketOptions::default();
        assert!(s.loopback);
        assert_eq!(
            set_bool_option(s, caps, CAN_RAW_FD_FRAMES, true),
            Err(OptionError::FdNotCapable)
        );
        let s = set_bool_option(s, caps, CAN_RAW_RECV_OWN_MSGS, true).expect("recv own");
        assert_eq!(
            set_bool_option(s, caps, CAN_RAW_LOOPBACK, false),
            Err(OptionError::RecvOwnNeedsLoopback)
        );
        assert_eq!(
            set_bool_option(s, caps, 99, true),
            Err(OptionError::UnknownOption)
        );
        assert!(set_err_filter(s, caps, 0x1FF).is_ok());
        let no_err = CanInterfaceCaps {
            fd_capable: true,
            error_frames: false,
        };
        assert_eq!(
            set_err_filter(s, no_err, 1),
            Err(OptionError::NoErrorFrames)
        );
    }
}
