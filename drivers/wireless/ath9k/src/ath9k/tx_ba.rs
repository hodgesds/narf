// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath9k/. See LICENSES.md.

//! AR9285-only measured sender BA. Air protocol and original
//! ownership precede native descriptor publication; no firmware offload exists.
use super::{
    ht,
    packet::{Error, Port},
};
#[cfg(feature = "module")]
use crate::ath9k::platform::compat::{narf_capabilities, narf_firmware};
#[cfg(feature = "kernel-test")]
use alloc::vec::Vec;
use alloc::{format, string::String, sync::Arc};
use narf_capabilities::{Cap, CapError, CapOp, NoopOp, Read};
use narf_firmware::FirmwareBlob;
#[path = "tx_ba/protocol.rs"]
mod protocol;
pub(super) use protocol::{Action, AggregatePermit, Owner};
#[path = "tx_ba/large.rs"]
mod large;
pub(super) use large::request as large_request;
pub(super) const MAX_MEMBERS: usize = 8;
pub(super) const MAX_AIR: usize = 4095;
pub(super) const RETRIES: u8 = 3;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub identity: [u8; 32],
    pub mac: [u8; 6],
    pub filename: String,
}
pub(super) fn request(base: &ht::Grant) -> Request {
    let (identity, digest, mac) = base.ba_identity();
    let mut h = narf_crypto::sha256::Sha256::new();
    if base.version() == 1 {
        h.update(b"NARF AR9285 N85T measured two-MPDU HT20 LGI sender BA v1");
    } else if base.version() == 2 {
        h.update(b"NARF AR9285 N85T measured two-MPDU HT20 LGI sender BA exact-channel v2");
        h.update(&base.frequency().to_le_bytes());
        h.update(b"exact current per-channel HT/calibration/CTL/rate facts and original packet/key/BA/capture generation; no v1 channel1 receipt reused");
    }
    if base.version() == 3 {
        h.update(b"NARF AR9285 N85T complete20/40 LGI/SGI40 exact qualified native program v3");
        h.update(&base.geometry().body());
        h.update(b"exact H3 complete signed payload and current fresh40 calibration/10power program; primary+secondary full40span; native TXwidth/GI and RXwidth/GI/STBC matches negotiated direction; noSGI20; narrow response requires actual cold20 reset/calibration/fresh join before keys/data; source v1/v2 protocol/ownership rules retained while literal narrow NDBPS/duration is replaced by actual20/40 and ceil3.6us");
    }
    h.update(&identity);
    h.update(&digest);
    h.update(&mac);
    h.update(b"same rev2 EEPROM/calibration/power/chain1 profile; noSGI20 noLDPC noTXSTBC; actual offered+response min AMPDU factor/max density and WMM/protection; TID0 actual nextQoS SSN, fresh dialog, native ADDBA ACK+RXidle and exact air response, window4..64, TU1024us inactivity; two original QoS26 CCMP packets then DMApad2, first linked to real tail NULL; firstIsAggrMoreAggr AggrLen and PadDelim, lastIsAggr zero rates/tries, first owns duration36+4ceil((8air+22)/NDBPS); max2 frames1550+FCS each/4095air/4ms, min256 padding plus actual density, AR9285 ent_mode0 noOTP60; tailTxDone+queueidle immutable bothDMA and descriptor proofs; actual BAflag/TID/SSN/64bitmap, wrongTID retries all, noBA TxOK terminalmute; max3 immutable original software retries normalACK samePN/SC with Retrybit only; compressed native20 BAR actual TXtail BAflag TID0 SSN TxDone ACK queueidle RXidle before hole advance; genuine senderDELBA; key receive epoch fences, rekey old-keyWaitM3 semantics preserved; stop/cancel/source failure retains published DMA; no checked-in measurements");
    h.update(b"complete static temperature/supply/antenna/BT/posture envelope including every two-frame rate/retry/protection/BAR/DELBA/automatic response and mode transient peak");
    Request {
        identity: h.finalize(),
        mac,
        filename: if base.version() == 1 {
            format!(
                "ath9k/ar9285-txba-v1-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}.bin",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
            )
        } else if base.version() == 2 {
            format!(
                "ath9k/ar9285-txba-v2-ch{}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}.bin",
                base.channel(),
                mac[0],
                mac[1],
                mac[2],
                mac[3],
                mac[4],
                mac[5]
            )
        } else {
            format!(
                "ath9k/ar9285-txba-v3-ch{}-ext{}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}.bin",
                base.channel(),
                base.geometry().secondary().expect("H3 exact extension"),
                mac[0],
                mac[1],
                mac[2],
                mac[3],
                mac[4],
                mac[5]
            )
        },
    }
}
pub(super) struct Grant {
    base: Arc<ht::Grant>,
    cap: Cap<FirmwareBlob, Read>,
    peak: i16,
    ceiling: i16,
    window: u8,
    members: usize,
    max_air: usize,
}
pub(super) enum Source {
    Registered,
    #[cfg(feature = "kernel-test")]
    Verified {
        bytes: Vec<u8>,
        signer: Option<[u8; 32]>,
        cap: Cap<FirmwareBlob, Read>,
    },
}
impl Source {
    pub(super) fn load(self, base: Arc<ht::Grant>) -> Result<Arc<Grant>, Error> {
        struct Decode(Arc<ht::Grant>);
        impl CapOp<FirmwareBlob, Read> for Decode {
            type Output = Result<Grant, Error>;
            fn execute(self, cap: &Cap<FirmwareBlob, Read>) -> Result<Self::Output, CapError> {
                Ok((|| {
                    let v = narf_firmware::view_of(cap).map_err(|_| Error::Access)?;
                    Grant::decode(v.bytes, v.signer, *cap, self.0)
                })())
            }
        }
        let grant = match self {
            Self::Registered => {
                let loader = narf_firmware::trusted_loader_authority()
                    .and_then(|c| c.derive::<Read>().ok())
                    .ok_or(Error::Access)?;
                // An absent v4 record retains the exact accepted two-member
                // contract. A present malformed v4 record is never downgraded.
                let cap = narf_firmware::open(&large::request(&base).filename, &loader)
                    .or_else(|_| narf_firmware::open(&request(&base).filename, &loader))
                    .map_err(|_| Error::Access)?;
                cap.invoke(Decode(base)).map_err(|_| Error::Access)??
            }
            #[cfg(feature = "kernel-test")]
            Self::Verified { bytes, signer, cap } => Grant::decode(&bytes, signer, cap, base)?,
        };
        grant.check()?;
        Ok(Arc::new(grant))
    }
}
impl Grant {
    pub(super) fn signed_ceiling(&self) -> i16 {
        self.ceiling
    }
    fn decode(
        b: &[u8],
        signer: Option<[u8; 32]>,
        cap: Cap<FirmwareBlob, Read>,
        base: Arc<ht::Grant>,
    ) -> Result<Self, Error> {
        cap.invoke(NoopOp).map_err(|_| Error::Access)?;
        if b.get(4) == Some(&4) {
            return large::decode(b, signer, cap, base);
        }
        let r = request(&base);
        if signer.is_none()
            || b.len() != 96
            || b[..8] != [b'N', b'8', b'5', b'T', base.version(), 0, 96, 0]
            || b[8..12] != 96u32.to_le_bytes()
            || b[12..16] != [0x8c, 0x16, 0x2b, 0]
            || b[16..48] != r.identity
            || b[48..54] != r.mac
            || b[54..58] != base.child_geometry(2)
            || !(4..=64).contains(&b[60])
            || b[61] != RETRIES
            || b[64..] != [0; 32]
        {
            return Err(Error::Packet);
        }
        let g = Self {
            base,
            cap,
            peak: i16::from_le_bytes([b[58], b[59]]),
            ceiling: i16::from_le_bytes([b[62], b[63]]),
            window: b[60],
            members: 2,
            max_air: MAX_AIR,
        };
        if !(-512..=256).contains(&g.peak) || !(-512..=256).contains(&g.ceiling) {
            return Err(Error::Packet);
        }
        Ok(g)
    }
    pub(super) fn invoke<T>(&self, op: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        struct Live<'a, F>(&'a Grant, F);
        impl<T, F: FnOnce() -> Result<T, Error>> CapOp<FirmwareBlob, Read> for Live<'_, F> {
            type Output = Result<T, Error>;
            fn execute(self, _: &Cap<FirmwareBlob, Read>) -> Result<Self::Output, CapError> {
                Ok((|| {
                    let (antenna, base) = self.0.base.ba_limit();
                    let mut limit = self.0.ceiling.min(base);
                    let d = crate::ath9k::platform::regdb::snapshot().ok_or(Error::Access)?;
                    for r in &d.rules {
                        if r.freq_start_mhz < self.0.base.span().1
                            && r.freq_end_mhz > self.0.base.span().0
                        {
                            limit = limit.min(i16::from(r.max_power_dbm) * 2);
                        }
                    }
                    if i32::from(self.0.peak) + i32::from(antenna) > i32::from(limit) {
                        return Err(Error::Access);
                    }
                    (self.1)()
                })())
            }
        }
        self.base
            .invoke(|| self.cap.invoke(Live(self, op)).map_err(|_| Error::Access)?)
    }
    pub(super) fn check(&self) -> Result<(), Error> {
        self.invoke(|| Ok(()))
    }
    pub(super) fn readback(&self, io: &impl Port) -> Result<(), Error> {
        self.check()?;
        self.base.readback(io)?;
        if io.read(0x803c)? & !0x400 != 0x17 {
            return Err(Error::Descriptor);
        }
        Ok(())
    }
    pub(super) fn members(&self) -> usize {
        self.members
    }
    pub(super) fn window(&self) -> u8 {
        self.window
    }
}
#[cfg(feature = "kernel-test")]
#[path = "tx_ba/tests.rs"]
pub(super) mod tests;
#[cfg(feature = "kernel-test")]
pub(super) use large::tests as large_tests;
