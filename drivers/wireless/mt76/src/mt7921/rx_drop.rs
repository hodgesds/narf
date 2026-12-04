// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! Always-on station receive drop accounting. Linux mt76/mac80211 count
//! these frames (`rx_dropped`, `RX_DROP_U_*` reasons, per-key replay
//! counters); here each silent discard on the native station path bumps one
//! per-reason counter. The first drop of a reason and then every power of
//! two is logged with the frame's RXD1/RXD2, independent of `debug`. The
//! hot-path cost is one relaxed atomic increment.
use core::sync::atomic::{AtomicU32, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reason {
    /// Not a normal RX packet, truncated groups, or an inconsistent layout.
    Descriptor,
    /// RXD1 ICV_ERR (CCMP/GCMP MIC) or TKIP_MIC_ERR.
    IcvMic,
    /// RXD2 AMSDU_ERR / MAX_LEN_ERROR / HDR_TRANS, or RXD3 FCS_ERR.
    RxdError,
    /// Decrypted under a cipher or key index the link did not negotiate,
    /// or decrypted without a key on the station.
    Cipher,
    /// Decrypted, but RX group 1 (the packet number) is absent.
    MissingPn,
    /// The Protected bit is set but the hardware did not decrypt the frame
    /// (RXD1 CM/CLM, or no SEC_MODE).
    Undecrypted,
    /// The packet number does not advance the replay counter.
    Replay,
    /// Plaintext data under an RSNA that is not EAPOL from the AP.
    Unprotected,
    /// The controlled port is closed or the receive grant is stale.
    PortClosed,
    /// The capture epoch does not belong to this station owner.
    Epoch,
    /// Received on another channel.
    Channel,
    /// PMF management admission (`ieee80211_drop_unencrypted_mgmt`).
    Management,
    /// A PPDU mode the negotiated profile does not admit.
    Phy,
    /// A rejected A-MSDU subframe or aggregate.
    Amsdu,
    /// Address, WCID or TID mismatch.
    Address,
    /// A rejected fragment.
    Fragment,
    /// A bounded EAPOL/control queue is full.
    QueueFull,
}

const REASONS: usize = Reason::QueueFull as usize + 1;
static COUNTS: [AtomicU32; REASONS] = [const { AtomicU32::new(0) }; REASONS];

impl Reason {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Descriptor => "descriptor",
            Self::IcvMic => "icv/mic",
            Self::RxdError => "rxd-error",
            Self::Cipher => "cipher",
            Self::MissingPn => "missing-pn",
            Self::Undecrypted => "undecrypted(cm/clm)",
            Self::Replay => "replay/pn",
            Self::Unprotected => "unprotected-under-rsna",
            Self::PortClosed => "port-closed",
            Self::Epoch => "epoch/capture",
            Self::Channel => "channel",
            Self::Management => "mgmt-admission",
            Self::Phy => "phy-mode",
            Self::Amsdu => "amsdu",
            Self::Address => "address/wcid/tid",
            Self::Fragment => "fragment",
            Self::QueueFull => "queue-full",
        }
    }
}

/// Count one drop of `packet` (the raw RX descriptor and MPDU).
pub(crate) fn count(reason: Reason, packet: &[u8], modern: bool) {
    let n = COUNTS[reason as usize]
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    if n.is_power_of_two() {
        log(reason, n, packet, modern);
    }
}

#[cold]
fn log(reason: Reason, n: u32, packet: &[u8], modern: bool) {
    use core::fmt::Write;
    let word = |offset: usize| {
        packet
            .get(offset..offset + 4)
            .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let _ = writeln!(
        crate::platform::PriorityConsole::<7>,
        "{}: rx drop {} #{n} rxd1={:#010x} rxd2={:#010x}",
        if modern { "mt7925" } else { "mt7921" },
        reason.name(),
        word(4),
        word(8)
    );
}

/// Drops counted for `reason` since boot (diagnostics and tests).
pub(crate) fn total(reason: Reason) -> u32 {
    COUNTS[reason as usize].load(Ordering::Relaxed)
}
