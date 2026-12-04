// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Exact firmware/PCI and qualified-power authority around a publication.
use super::{mvm_boot::PowerFence, runtime::Authority};
#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
use narf_capabilities::{Cap, CapError, CapOp, Read};
use narf_firmware::FirmwareBlob;
use narf_wireless::reg::RegulatoryDomain;

#[derive(Clone)]
pub(super) struct Source {
    pub(super) firmware: Cap<FirmwareBlob, Read>,
    pub(super) pci: Authority,
}
impl Source {
    pub(super) fn invoke<T>(
        &self,
        operation: impl FnOnce() -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        struct Live<F>(F);
        impl<T, F: FnOnce() -> Result<T, &'static str>> CapOp<FirmwareBlob, Read> for Live<F> {
            type Output = Result<T, &'static str>;
            fn execute(self, _: &Cap<FirmwareBlob, Read>) -> Result<Self::Output, CapError> {
                Ok((self.0)())
            }
        }
        self.firmware
            .invoke(Live(|| self.pci.invoke(operation)))
            .map_err(|_| "MVM executable firmware authority revoked")?
    }
}
#[derive(Clone)]
pub(super) struct Publication {
    pub(super) source: Source,
    pub(super) power: Arc<Power>,
    pub(super) generation: (Arc<AtomicU64>, u64),
}
// Publication already stores Power behind Arc. Boxing a variant adds an
// allocation without reducing the size of a Publication.
#[allow(clippy::large_enum_variant)]
pub(super) enum Power {
    Station(PowerFence),
    #[cfg(feature = "builtin")]
    Ap(Ap),
    /// An IBSS publication (mvm_ibss_device.rs): no station power owner.
    #[cfg(feature = "builtin")]
    Ibss(Ibss),
}
/// The API77 IBSS owner's data authority: the device source, the IBSS
/// receive generation and the bound emission program (its signed host
/// policy, firmware MCC and acknowledged role power).
#[cfg(feature = "builtin")]
pub(super) struct Ibss {
    source: super::runtime::source::Fence,
    receive: super::runtime::rx_epoch::Publication,
    policy: super::mld_policy::Fence,
}
#[cfg(feature = "builtin")]
impl Ibss {
    pub(super) fn new(
        source: super::runtime::source::Fence,
        receive: super::runtime::rx_epoch::Publication,
        policy: super::mld_policy::Fence,
    ) -> Self {
        Self {
            source,
            receive,
            policy,
        }
    }
    pub(super) fn same_epoch(&self, receive: &super::runtime::rx_epoch::Publication) -> bool {
        self.receive.same_epoch(receive)
    }
}
#[cfg(feature = "builtin")]
pub(super) struct Ap(alloc::vec::Vec<ApProof>);
#[cfg(feature = "builtin")]
struct ApProof {
    source: super::runtime::source::Fence,
    receive: super::runtime::rx_epoch::Publication,
    data: super::ap_owner::DataPublication,
}
#[cfg(feature = "builtin")]
impl Ap {
    pub(super) fn new(
        source: super::runtime::source::Fence,
        receive: super::runtime::rx_epoch::Publication,
        data: super::ap_owner::DataPublication,
    ) -> Result<Self, &'static str> {
        // Exactly one immutable bundle. Stable fallible Vec allocation keeps
        // OOM a denial/owned-cleanup error without introducing unsafe boxing.
        let mut proof = alloc::vec::Vec::new();
        proof
            .try_reserve_exact(1)
            .map_err(|_| "MVM AP publication proof allocation failed")?;
        proof.push(ApProof {
            source,
            receive,
            data,
        });
        Ok(Self(proof))
    }
    pub(super) fn current(&self) -> bool {
        self.0[0].receive.current() && self.0[0].data.current()
    }
    pub(super) fn same_epoch(
        &self,
        receive: &super::runtime::rx_epoch::Publication,
        data: &super::ap_owner::DataPublication,
    ) -> bool {
        self.0[0].receive.same_epoch(receive) && self.0[0].data.same_epoch(data)
    }
}
impl Power {
    pub(super) fn invoke<T>(
        &self,
        domain: &RegulatoryDomain,
        operation: impl FnOnce() -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        match self {
            Self::Station(power) => power.invoke(domain, operation),
            #[cfg(feature = "builtin")]
            Self::Ap(ap) => ap.0[0].source.invoke(|| {
                if !ap.current() {
                    return Err("MVM AP native receive/key epoch retired");
                }
                operation()
            }),
            #[cfg(feature = "builtin")]
            Self::Ibss(ibss) => ibss.source.invoke(|| {
                if !ibss.receive.current() {
                    return Err("MVM IBSS receive epoch retired");
                }
                ibss.policy.invoke(operation)
            }),
        }
    }
}
impl Publication {
    pub(super) fn current(&self) -> bool {
        self.generation.0.load(Ordering::Acquire) == self.generation.1
            && match self.power.as_ref() {
                Power::Station(_) => true,
                #[cfg(feature = "builtin")]
                Power::Ap(ap) => ap.current(),
                #[cfg(feature = "builtin")]
                Power::Ibss(ibss) => ibss.receive.current(),
            }
    }
    pub(super) fn invoke<T>(
        &self,
        domain: &RegulatoryDomain,
        operation: impl FnOnce() -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        if !self.current() {
            return Err("MVM stale controlled-port publication generation");
        }
        self.source.invoke(|| {
            self.power.invoke(domain, || {
                if !self.current() {
                    return Err("MVM stale controlled-port publication generation");
                }
                operation()
            })
        })
    }
}
