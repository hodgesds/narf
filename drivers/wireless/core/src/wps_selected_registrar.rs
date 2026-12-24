// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! WPS selected-registrar IE parse (Refs #2987).
//!
//! A station enrollee finds its registrar by scanning beacons
//! and probe responses for the WPS information element with
//! the Selected Registrar attribute set — that bit, plus the
//! device password ID (PBC vs PIN) and the selected registrar
//! config methods, decides whether enrolment may start and
//! how. NARF constructs no station WPS element and parses
//! none: there is no selected-registrar detection in-kernel.
//! Linux leaves this to wpa_supplicant; an in-driver enrollee
//! needs the parse in-kernel.
//!
//! This module parses the WPS IE attribute stream (TLV,
//! big-endian lengths) and renders the enrolment decision.
//! Malformed attribute streams are refused whole: a partially
//! parsed registrar selection is how enrolment starts against
//! the wrong AP.

/// WPS attribute: Version.
pub const ATTR_VERSION: u16 = 0x104a;
/// WPS attribute: Selected Registrar.
pub const ATTR_SELECTED_REGISTRAR: u16 = 0x1041;
/// WPS attribute: Device Password ID.
pub const ATTR_DEVICE_PASSWORD_ID: u16 = 0x1012;
/// WPS attribute: Selected Registrar Config Methods.
pub const ATTR_SELECTED_REGISTRAR_CONFIG_METHODS: u16 = 0x1053;
/// WPS attribute: UUID-E.
pub const ATTR_UUID_E: u16 = 0x1047;
/// WPS attribute: Primary Device Type.
pub const ATTR_PRIMARY_DEVICE_TYPE: u16 = 0x1054;

/// Device password ID: push-button configuration.
pub const PASSWORD_ID_PBC: u16 = 0x0004;
/// Device password ID: PIN (default).
pub const PASSWORD_ID_PIN: u16 = 0x0000;

/// Config method bit: push button.
pub const CONFIG_METHOD_PBC: u16 = 1 << 7;
/// Config method bit: label PIN.
pub const CONFIG_METHOD_LABEL: u16 = 1 << 2;
/// Config method bit: display PIN.
pub const CONFIG_METHOD_DISPLAY: u16 = 1 << 3;
/// Config method bit: keypad PIN.
pub const CONFIG_METHOD_KEYPAD: u16 = 1 << 8;

/// Parsed selected-registrar facts from one WPS IE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedRegistrar {
    /// WPS version (0x10 = 1.0, 0x20 = 2.0).
    pub version: Option<u8>,
    /// Selected Registrar attribute present and true.
    pub selected: bool,
    /// Device password ID, when present.
    pub password_id: Option<u16>,
    /// Selected registrar config methods, when present.
    pub config_methods: Option<u16>,
}

/// Why the IE was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WpsIeError {
    /// Attribute header truncated.
    TruncatedHeader,
    /// Attribute length overruns the IE.
    AttributeOverrun,
    /// Known attribute with the wrong length.
    BadAttributeLength {
        /// Attribute type.
        attr: u16,
    },
}

/// Parse the WPS IE attribute stream (the bytes after the
/// vendor OUI/type). Unknown attributes are skipped by
/// length; known attributes with wrong lengths refuse the
/// whole IE.
pub fn parse_wps_ie(bytes: &[u8]) -> Result<SelectedRegistrar, WpsIeError> {
    let mut parsed = SelectedRegistrar {
        version: None,
        selected: false,
        password_id: None,
        config_methods: None,
    };
    let mut pos = 0usize;
    while pos < bytes.len() {
        if pos + 4 > bytes.len() {
            return Err(WpsIeError::TruncatedHeader);
        }
        let attr = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let len = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        pos += 4;
        if pos + len > bytes.len() {
            return Err(WpsIeError::AttributeOverrun);
        }
        let value = &bytes[pos..pos + len];
        let expect = |want: usize| -> Result<(), WpsIeError> {
            if len == want {
                Ok(())
            } else {
                Err(WpsIeError::BadAttributeLength { attr })
            }
        };
        match attr {
            ATTR_VERSION => {
                expect(1)?;
                parsed.version = Some(value[0]);
            }
            ATTR_SELECTED_REGISTRAR => {
                expect(1)?;
                parsed.selected = value[0] != 0;
            }
            ATTR_DEVICE_PASSWORD_ID => {
                expect(2)?;
                parsed.password_id = Some(u16::from_be_bytes([value[0], value[1]]));
            }
            ATTR_SELECTED_REGISTRAR_CONFIG_METHODS => {
                expect(2)?;
                parsed.config_methods = Some(u16::from_be_bytes([value[0], value[1]]));
            }
            _ => {}
        }
        pos += len;
    }
    Ok(parsed)
}

/// Enrolment method the station may use against this AP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrolmentMethod {
    /// Push-button: registrar is selected for PBC.
    PushButton,
    /// PIN: registrar selected and PIN methods offered.
    Pin,
    /// No enrolment: registrar not selected, or the selected
    /// methods do not include anything the station can do.
    None,
}

/// Decide enrolment from parsed facts and station capability.
pub fn enrolment_method(
    parsed: &SelectedRegistrar,
    station_can_pbc: bool,
    station_can_pin: bool,
) -> EnrolmentMethod {
    if !parsed.selected {
        return EnrolmentMethod::None;
    }
    let methods = parsed.config_methods.unwrap_or(0);
    let pbc_offered =
        parsed.password_id == Some(PASSWORD_ID_PBC) || methods & CONFIG_METHOD_PBC != 0;
    if pbc_offered && station_can_pbc {
        return EnrolmentMethod::PushButton;
    }
    let pin_offered =
        methods & (CONFIG_METHOD_LABEL | CONFIG_METHOD_DISPLAY | CONFIG_METHOD_KEYPAD) != 0
            || parsed.password_id == Some(PASSWORD_ID_PIN);
    if pin_offered && station_can_pin {
        return EnrolmentMethod::Pin;
    }
    EnrolmentMethod::None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(out: &mut alloc::vec::Vec<u8>, attr: u16, value: &[u8]) {
        out.extend_from_slice(&attr.to_be_bytes());
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
    }

    #[test]
    fn selected_pbc_registrar_parses_and_decides() {
        let mut ie = alloc::vec![];
        attr(&mut ie, ATTR_VERSION, &[0x20]);
        attr(&mut ie, ATTR_SELECTED_REGISTRAR, &[1]);
        attr(
            &mut ie,
            ATTR_DEVICE_PASSWORD_ID,
            &PASSWORD_ID_PBC.to_be_bytes(),
        );
        attr(
            &mut ie,
            ATTR_SELECTED_REGISTRAR_CONFIG_METHODS,
            &CONFIG_METHOD_PBC.to_be_bytes(),
        );
        let parsed = parse_wps_ie(&ie).unwrap();
        assert_eq!(parsed.version, Some(0x20));
        assert!(parsed.selected);
        assert_eq!(
            enrolment_method(&parsed, true, true),
            EnrolmentMethod::PushButton
        );
        // Station without PBC falls back to nothing here:
        // PIN was not offered.
        assert_eq!(
            enrolment_method(&parsed, false, true),
            EnrolmentMethod::None
        );
    }

    #[test]
    fn unselected_registrar_never_enrols() {
        let mut ie = alloc::vec![];
        attr(&mut ie, ATTR_SELECTED_REGISTRAR, &[0]);
        attr(
            &mut ie,
            ATTR_DEVICE_PASSWORD_ID,
            &PASSWORD_ID_PBC.to_be_bytes(),
        );
        let parsed = parse_wps_ie(&ie).unwrap();
        assert_eq!(enrolment_method(&parsed, true, true), EnrolmentMethod::None);
    }

    #[test]
    fn pin_registrar_decides_pin() {
        let mut ie = alloc::vec![];
        attr(&mut ie, ATTR_SELECTED_REGISTRAR, &[1]);
        attr(
            &mut ie,
            ATTR_SELECTED_REGISTRAR_CONFIG_METHODS,
            &(CONFIG_METHOD_LABEL | CONFIG_METHOD_DISPLAY).to_be_bytes(),
        );
        let parsed = parse_wps_ie(&ie).unwrap();
        assert_eq!(enrolment_method(&parsed, true, true), EnrolmentMethod::Pin);
    }

    #[test]
    fn malformed_ie_refused_whole() {
        assert_eq!(parse_wps_ie(&[0x10]), Err(WpsIeError::TruncatedHeader));
        let mut ie = alloc::vec![];
        ie.extend_from_slice(&ATTR_VERSION.to_be_bytes());
        ie.extend_from_slice(&10u16.to_be_bytes());
        ie.push(0x20);
        assert_eq!(parse_wps_ie(&ie), Err(WpsIeError::AttributeOverrun));
        let mut ie = alloc::vec![];
        attr(&mut ie, ATTR_SELECTED_REGISTRAR, &[1, 2]);
        assert_eq!(
            parse_wps_ie(&ie),
            Err(WpsIeError::BadAttributeLength {
                attr: ATTR_SELECTED_REGISTRAR
            })
        );
    }

    #[test]
    fn unknown_attributes_skipped() {
        let mut ie = alloc::vec![];
        attr(&mut ie, ATTR_UUID_E, &[0u8; 16]);
        attr(&mut ie, ATTR_SELECTED_REGISTRAR, &[1]);
        let parsed = parse_wps_ie(&ie).unwrap();
        assert!(parsed.selected);
    }
}
