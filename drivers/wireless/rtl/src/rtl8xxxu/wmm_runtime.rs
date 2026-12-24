// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtl8xxxu/. See LICENSES.md.

//! RTL8188EU WMM admission: source conf_tx/set_aifs over all four ACs.
use super::{
    device_init::Factory,
    power_policy::{Calibration, Permission},
    receive_runtime::Error,
};
use crate::platform::capabilities::{Cap, CapError, CapOp, Read};
use crate::platform::firmware::FirmwareBlob;
use alloc::sync::Arc;
use core::{future::Future, task::Poll};
#[cfg(any(test, feature = "kernel-test"))]
use narf_wireless::reg::RegulatoryDomain;
use narf_wireless::wmm::Parameters;

pub(super) fn words(p: Parameters, short: bool) -> Result<[u32; 4], Error> {
    words_profile(p, short, false)
}
pub(super) fn words_profile(p: Parameters, short: bool, ht: bool) -> Result<[u32; 4], Error> {
    if p.ac[0].admission_control
        || p.ac.iter().any(|a| {
            a.ecw_min == 0
                || a.ecw_min > 15
                || a.ecw_max > 15
                || a.ecw_min > a.ecw_max
                || a.aifsn < 2
                || a.aifsn > 15
        })
    {
        return Err(Error::State);
    }
    let mut result = [0; 4];
    for (i, a) in p.ac.iter().enumerate() {
        let aifs = u32::from(if i == 0 { a.aifsn.max(3) } else { a.aifsn })
            * if short { 9 } else { 20 }
            + if ht { 16 } else { 10 };
        if aifs > 255 {
            return Err(Error::State);
        }
        result[i] = u32::from(if i == 0 { 0 } else { a.txop }) << 16
            | u32::from(if i == 0 { a.ecw_max.max(10) } else { a.ecw_max }) << 12
            | u32::from(if i == 0 { a.ecw_min.max(5) } else { a.ecw_min }) << 8
            | aifs;
    }
    Ok(result)
}
pub(super) struct Proof {
    calibration: Arc<Calibration>,
    permission: Permission,
    cap: Cap<FirmwareBlob, Read>,
    country: [u8; 2],
    #[cfg(any(test, feature = "kernel-test"))]
    model: Option<Arc<crate::platform::lib::sync::IrqSafeSpinLock<RegulatoryDomain>>>,
}
impl Proof {
    pub(super) fn calibration(&self) -> &Calibration {
        &self.calibration
    }
    pub(super) fn permission(&self) -> Permission {
        self.permission
    }
    pub(super) fn domain(&self) -> Result<narf_wireless::reg::RegulatoryDomain, Error> {
        #[cfg(any(test, feature = "kernel-test"))]
        if let Some(model) = &self.model {
            return Ok(model.lock().clone());
        }
        crate::platform::regdb::get_domain().ok_or(Error::Policy)
    }
    pub(super) fn registered(
        factory: Factory,
        vid: u16,
        pid: u16,
        permission: Permission,
    ) -> Result<Arc<Self>, Error> {
        let calibration = Calibration::load_registered(factory, vid, pid).map_err(Error::Power)?;
        let cap = calibration.authority().ok_or(Error::State)?;
        // Only this explicit pre-attempt boundary may bootstrap policy.
        let domain = crate::platform::regdb::ensure_domain().map_err(|_| Error::Policy)?;
        if calibration
            .permission(&domain, permission.channel())
            .map_err(Error::Power)?
            != permission
        {
            return Err(Error::Policy);
        }
        Ok(Arc::new(Self {
            calibration: Arc::new(calibration),
            permission,
            cap,
            country: domain.country_code,
            #[cfg(any(test, feature = "kernel-test"))]
            model: None,
        }))
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn model(
        calibration: Calibration,
        permission: Permission,
        cap: Cap<FirmwareBlob, Read>,
        domain: Arc<crate::platform::lib::sync::IrqSafeSpinLock<RegulatoryDomain>>,
    ) -> Arc<Self> {
        let country = domain.lock().country_code;
        Arc::new(Self {
            calibration: Arc::new(calibration),
            permission,
            cap,
            country,
            model: Some(domain),
        })
    }
    fn policy(&self) -> Result<(), Error> {
        #[cfg(any(test, feature = "kernel-test"))]
        let domain = if let Some(model) = &self.model {
            Some(model.lock().clone())
        } else {
            crate::platform::regdb::get_domain()
        };
        #[cfg(not(any(test, feature = "kernel-test")))]
        let domain = crate::platform::regdb::get_domain();
        let domain = domain.ok_or(Error::Policy)?;
        if domain.country_code != self.country
            || self
                .calibration
                .permission(&domain, self.permission.channel())
                .map_err(Error::Power)?
                != self.permission
        {
            return Err(Error::Policy);
        }
        Ok(())
    }
    pub(super) fn for_channel(&self, channel: u8) -> Result<Arc<Self>, Error> {
        self.invoke(|| {
            let domain = self.domain()?;
            let permission = self
                .calibration
                .permission(&domain, channel)
                .map_err(Error::Power)?;
            Ok(Arc::new(Self {
                calibration: self.calibration.clone(),
                permission,
                cap: self.cap,
                country: self.country,
                #[cfg(any(test, feature = "kernel-test"))]
                model: self.model.clone(),
            }))
        })?
    }
    pub(super) fn invoke<T>(&self, operation: impl FnOnce() -> T) -> Result<T, Error> {
        struct Invoke<'a, F> {
            proof: &'a Proof,
            operation: F,
        }
        impl<T, F: FnOnce() -> T> CapOp<FirmwareBlob, Read> for Invoke<'_, F> {
            type Output = Result<T, Error>;
            fn execute(self, _: &Cap<FirmwareBlob, Read>) -> Result<Self::Output, CapError> {
                Ok(self.proof.policy().map(|()| (self.operation)()))
            }
        }
        self.cap
            .invoke(Invoke {
                proof: self,
                operation,
            })
            .map_err(|_| {
                Error::Power(super::power_policy::Error::Firmware(
                    crate::platform::firmware::FirmwareError::AuthorityRevoked,
                ))
            })?
    }
    pub(super) async fn fence<T, E, F: Future<Output = Result<T, E>> + Send>(
        &self,
        operation: F,
        map: fn(Error) -> E,
    ) -> Result<T, E> {
        // Type-erased heap future (#4035), as in the other fences.
        let mut operation = crate::future_heap::build(move || operation);
        core::future::poll_fn(|cx| match self.invoke(|| operation.as_mut().poll(cx)) {
            Ok(poll) => poll,
            Err(error) => Poll::Ready(Err(map(error))),
        })
        .await
    }
}
/// `rtl8xxxu_conf_tx` REG_ACM_HW_CTRL bits: BK0, BE1, VI2, VO3 per AC ACM.
/// Parameters use canonical ACI order BE, BK, VI, VO.
pub(super) fn acm_bits(p: Parameters) -> u8 {
    [(0usize, 2u8), (1, 1), (2, 4), (3, 8)]
        .into_iter()
        .filter(|&(ac, _)| p.ac[ac].admission_control)
        .fold(0, |bits, (_, bit)| bits | bit)
}
