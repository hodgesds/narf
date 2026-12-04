// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtl8xxxu/. See LICENSES.md.

//! Compatibility re-export of the shared retained native WPA2 station owner.
//! RTL8188EU receive-profile checks remain in packet_codec::Mpdu.
pub use narf_wireless::station_security::*;
