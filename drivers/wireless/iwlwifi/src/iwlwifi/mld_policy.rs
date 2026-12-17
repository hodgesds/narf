// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Current host policy for native MLD station publication. A cached MCC
//! map is bound to its host country and already-programmed span/ceiling;
//! it is never a replacement for SAR or measured platform qualification.
#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;
use alloc::sync::Arc;
#[cfg(feature = "builtin")]
use alloc::sync::Weak;
use core::sync::atomic::{AtomicBool, AtomicI8, Ordering};
use narf_lib::sync::IrqSafeSpinLock;
use narf_wireless::reg::RegulatoryDomain;

#[derive(Clone)]
pub(super) struct Source(Provider);
#[derive(Clone)]
enum Provider {
    Native,
    #[cfg(any(test, feature = "kernel-test"))]
    Database(Arc<narf_wireless::reg::db::Database>),
}
impl Source {
    pub fn native() -> Self {
        Self(Provider::Native)
    }
    /// Initial public request follows this selected policy source. Only
    /// Native may bootstrap the staged global deployment, as before; a
    /// missing selected Database is absence of authority, never a fallback.
    pub fn request_snapshot(&self) -> Result<Arc<RegulatoryDomain>, &'static str> {
        self.request_snapshot_with(|| {
            #[cfg(feature = "builtin")]
            let snapshot = narf_wireless::reg::db::ensure_snapshot().map_err(|_| ());
            // The module asks the kernel's database through the WIFI host.
            #[cfg(feature = "module")]
            let snapshot = super::module::regulatory::ensure_snapshot();
            snapshot.map_err(|_| "Intel initial regulatory policy unavailable")
        })
    }
    fn request_snapshot_with(
        &self,
        native: impl FnOnce() -> Result<Arc<RegulatoryDomain>, &'static str>,
    ) -> Result<Arc<RegulatoryDomain>, &'static str> {
        match &self.0 {
            Provider::Native => native(),
            #[cfg(any(test, feature = "kernel-test"))]
            Provider::Database(database) => database
                .snapshot()
                .ok_or("Intel selected regulatory policy unavailable"),
        }
    }
    pub fn snapshot(&self) -> Result<Arc<RegulatoryDomain>, &'static str> {
        let snapshot = match &self.0 {
            #[cfg(feature = "builtin")]
            Provider::Native => narf_wireless::reg::db::snapshot(),
            #[cfg(feature = "module")]
            Provider::Native => super::module::regulatory::snapshot(),
            #[cfg(any(test, feature = "kernel-test"))]
            Provider::Database(database) => database.snapshot(),
        };
        snapshot.ok_or("Intel current regulatory policy unavailable")
    }
    pub fn transaction(&self, requested: &RegulatoryDomain) -> Result<Transaction, &'static str> {
        let initial = self.snapshot()?;
        if initial.country_code != requested.country_code || initial.rules != requested.rules {
            return Err("Intel requested policy is no longer the installed authority");
        }
        Ok(Transaction {
            source: self.clone(),
            initial,
            validity: Validity::new(),
            mvm_ap: None,
        })
    }
    pub fn bind(&self, program: Program) -> Result<Fence, &'static str> {
        let fence = Fence {
            source: self.clone(),
            program,
        };
        fence.check()?;
        Ok(fence)
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub fn database(database: Arc<narf_wireless::reg::db::Database>) -> Self {
        Self(Provider::Database(database))
    }
}
#[derive(Clone)]
pub(super) struct Transaction {
    source: Source,
    initial: Arc<RegulatoryDomain>,
    validity: Validity,
    mvm_ap: Option<MvmPower>,
}
/// Concrete native initiating roles retain distinct signed emission
/// programs. This dispatch grants no role and accepts no provider callback.
#[derive(Clone)]
enum MvmPower {
    Ap(Arc<super::mvm_boot::ApPower>),
    Go(Arc<super::mvm_boot::ApPower>),
    P2p(Arc<super::mvm_boot::P2pPower>),
    Client(Arc<super::mvm_boot::PowerFence>),
    /// API77 monitor injection (mvm/tx.c `iwl_mvm_tx_skb_non_sta`).
    Monitor(Arc<super::mvm_boot::ApPower>),
    /// API77 IBSS (mvm/mld-mac80211.c `iwl_mvm_mld_start_ibss`).
    Ibss(Arc<super::mvm_boot::ApPower>),
}
impl MvmPower {
    fn check(&self, domain: &RegulatoryDomain) -> Result<(), &'static str> {
        match self {
            Self::Ap(power) => {
                power.check_role(false)?;
                power.check(domain)
            }
            Self::Go(power) => {
                power.check_role(true)?;
                power.check(domain)
            }
            Self::P2p(power) => power.check(domain),
            Self::Client(power) => power.invoke(domain, || Ok(())),
            Self::Monitor(power) => {
                power.check_monitor()?;
                power.check(domain)
            }
            Self::Ibss(power) => {
                power.check_ibss()?;
                power.check(domain)
            }
        }
    }
    fn ready(&self) -> Result<(), &'static str> {
        match self {
            Self::Ap(power) | Self::Go(power) | Self::Monitor(power) | Self::Ibss(power) => {
                power.ready()
            }
            Self::P2p(power) => power.ready(),
            // This concrete fence can only be constructed from the actual
            // acknowledged station power owner, never a planned ceiling.
            Self::Client(_) => Ok(()),
        }
    }
    fn radiated_dbm(&self) -> Result<i8, &'static str> {
        match self {
            Self::Ap(power) | Self::Go(power) | Self::Monitor(power) | Self::Ibss(power) => {
                power.radiated_dbm()
            }
            Self::P2p(power) => power.radiated_dbm(),
            Self::Client(power) => power.radiated_dbm(),
        }
    }
}
impl Transaction {
    pub fn with_mvm_ap(
        mut self,
        power: Arc<super::mvm_boot::ApPower>,
    ) -> Result<Self, &'static str> {
        power.check(&self.initial)?;
        self.mvm_ap = Some(MvmPower::Ap(power));
        Ok(self)
    }
    pub fn with_mvm_go(
        mut self,
        power: Arc<super::mvm_boot::ApPower>,
    ) -> Result<Self, &'static str> {
        power.check_role(true)?;
        power.check(&self.initial)?;
        self.mvm_ap = Some(MvmPower::Go(power));
        Ok(self)
    }
    pub fn with_mvm_monitor(
        mut self,
        power: Arc<super::mvm_boot::ApPower>,
    ) -> Result<Self, &'static str> {
        power.check_monitor()?;
        power.check(&self.initial)?;
        self.mvm_ap = Some(MvmPower::Monitor(power));
        Ok(self)
    }
    pub fn with_mvm_ibss(
        mut self,
        power: Arc<super::mvm_boot::ApPower>,
    ) -> Result<Self, &'static str> {
        power.check_ibss()?;
        power.check(&self.initial)?;
        self.mvm_ap = Some(MvmPower::Ibss(power));
        Ok(self)
    }
    pub fn with_mvm_p2p(
        mut self,
        power: Arc<super::mvm_boot::P2pPower>,
    ) -> Result<Self, &'static str> {
        power.check(&self.initial)?;
        self.mvm_ap = Some(MvmPower::P2p(power));
        Ok(self)
    }
    pub fn invalidate(&self) {
        self.validity.invalidate();
    }
    pub fn check(&self) -> Result<(), &'static str> {
        self.validity.check()?;
        if !Arc::ptr_eq(&self.initial, &self.source.snapshot()?) {
            return Err("Intel regulatory policy changed during native configuration");
        }
        if let Some(power) = &self.mvm_ap {
            power.check(&self.initial)?;
        }
        Ok(())
    }
}
/// A native MCC notification or transport stop invalidates every copied
/// authority, including a delivery that already left the device mutex.
#[derive(Clone)]
pub(super) struct Validity(Arc<AtomicBool>);
impl Validity {
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(true)))
    }
    fn check(&self) -> Result<(), &'static str> {
        self.0
            .load(Ordering::Acquire)
            .then_some(())
            .ok_or("Intel native MCC/policy epoch retired")
    }
    fn invalidate(&self) {
        self.0.store(false, Ordering::Release);
    }
}
/// Actual scanner requester and policy retained by native MLD ownership.
/// Currentness validation does not acquire native state; no user callback
/// runs while the short MCC fact cell is locked.
#[cfg(feature = "builtin")]
#[derive(Clone)]
pub(super) struct ScanAuthority(Arc<ScanProof>);
#[cfg(feature = "builtin")]
struct ScanProof {
    policy: Transaction,
    device: Weak<super::device::Device>,
    event: narf_wireless::ap_control::RadioEventAuthority,
    cancel: Arc<AtomicBool>,
}
#[cfg(feature = "builtin")]
impl ScanAuthority {
    pub fn new(
        policy: Transaction,
        device: Weak<super::device::Device>,
        event: narf_wireless::ap_control::RadioEventAuthority,
        cancel: Arc<AtomicBool>,
    ) -> Result<Self, &'static str> {
        let proof = Self(Arc::new(ScanProof {
            policy,
            device,
            event,
            cancel,
        }));
        proof.check()?;
        Ok(proof)
    }
    pub fn check(&self) -> Result<(), &'static str> {
        if self.0.cancel.load(Ordering::Acquire) {
            return Err("Intel periodic request canceled");
        }
        self.0.policy.check()?;
        let device = self
            .0
            .device
            .upgrade()
            .ok_or("Intel periodic device retired")?;
        self.0
            .event
            .check_for(device.as_ref())
            .map_err(|_| "Intel periodic caller/source retired")
    }
    pub fn invalidate(&self) {
        self.0.policy.invalidate();
    }
}

#[derive(Clone)]
pub(super) enum Authority {
    Transaction(Transaction),
    Station(Fence),
    #[cfg(feature = "builtin")]
    StationAndScan {
        home: Fence,
        scan: ScanAuthority,
    },
}
impl Authority {
    pub fn domain(&self) -> Result<Arc<RegulatoryDomain>, &'static str> {
        self.check()?;
        match self {
            Self::Transaction(t) => Ok(t.initial.clone()),
            Self::Station(f) => f.source.snapshot(),
            #[cfg(feature = "builtin")]
            Self::StationAndScan { scan, .. } => Ok(scan.0.policy.initial.clone()),
        }
    }
    pub fn check(&self) -> Result<(), &'static str> {
        match self {
            Self::Transaction(t) => t.check(),
            Self::Station(f) => f.check(),
            #[cfg(feature = "builtin")]
            Self::StationAndScan { home, scan } => {
                home.check()?;
                scan.check()
            }
        }
    }
    pub fn validity(&self) -> Validity {
        match self {
            Self::Transaction(t) => t.validity.clone(),
            Self::Station(f) => f.program.validity.clone(),
            #[cfg(feature = "builtin")]
            Self::StationAndScan { home, .. } => home.program.validity.clone(),
        }
    }
    pub fn invalidate(&self) {
        self.validity().invalidate();
        #[cfg(feature = "builtin")]
        if let Self::StationAndScan { scan, .. } = self {
            scan.invalidate();
        }
    }
}

/// Facts from the actual correlated MCC reply and completed link power
/// programming. Construction is private to the native association owner.
#[derive(Clone)]
pub(super) struct Program {
    country: [u8; 2],
    validity: Validity,
    firmware: Arc<IrqSafeSpinLock<super::mld_regulatory::Mcc>>,
    pub primary: u8,
    width: u8,
    center: u8,
    applied_dbm: Arc<AtomicI8>,
    qos: Option<super::qos::Parameters>,
    he: bool,
    eht: bool,
    band: super::native_band::Band,
    six: Option<(narf_wireless::reg::PowerType6Ghz, u32)>,
    ap: bool,
    go: Option<Arc<[u8; 32]>>,
    client: Option<Arc<[u8; 32]>>,
    mvm_ap: Option<(MvmPower, bool)>,
}
impl Program {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        domain: &RegulatoryDomain,
        firmware: super::mld_regulatory::Mcc,
        primary: u8,
        width: u8,
        center: u8,
        applied_dbm: i8,
        qos: Option<super::qos::Parameters>,
        validity: Validity,
    ) -> Result<Self, &'static str> {
        let program = Self {
            country: domain.country_code,
            validity,
            firmware: Arc::new(IrqSafeSpinLock::new(firmware)),
            primary,
            width,
            center,
            applied_dbm: Arc::new(AtomicI8::new(applied_dbm)),
            qos,
            he: false,
            eht: false,
            band: super::native_band::Channel::legacy(primary)
                .ok_or("Intel legacy policy channel absent")?
                .band,
            six: None,
            ap: false,
            go: None,
            client: None,
            mvm_ap: None,
        };
        program.check(domain)?;
        Ok(program)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn new_six(
        domain: &RegulatoryDomain,
        firmware: super::mld_regulatory::Mcc,
        profile: &super::six_ghz_station::Profile,
        applied_dbm: i8,
        qos: Option<super::qos::Parameters>,
        validity: Validity,
    ) -> Result<Self, &'static str> {
        let channel = profile.channel();
        let program = Self {
            country: domain.country_code,
            validity,
            firmware: Arc::new(IrqSafeSpinLock::new(firmware)),
            primary: channel.number,
            width: profile.span.width,
            center: profile.span.center,
            applied_dbm: Arc::new(AtomicI8::new(applied_dbm)),
            qos,
            he: true,
            eht: false,
            band: channel.band,
            six: Some((profile.power_type(), profile.nvm_flags)),
            ap: false,
            go: None,
            client: None,
            mvm_ap: None,
        };
        program.check(domain)?;
        Ok(program)
    }
    /// Autonomous AP20 additionally requires actual ACTIVE/non-radar MCC
    /// and host non-DFS permission at every copied/current publication.
    pub fn with_ap(mut self) -> Result<Self, &'static str> {
        if self.width != 0 || self.six.is_some() {
            return Err("Intel AP policy lacks native AP20 span");
        }
        self.ap = true;
        Ok(self)
    }
    pub fn with_go(mut self, binding: [u8; 32]) -> Result<Self, &'static str> {
        self = self.with_ap()?;
        self.go = Some(Arc::new(binding));
        Ok(self)
    }
    pub fn with_client(mut self, binding: [u8; 32]) -> Result<Self, &'static str> {
        if self.ap || self.band == super::native_band::Band::Six || self.width != 0 {
            return Err("P2P client requires its actual station legacy20 program");
        }
        self.client = Some(Arc::new(binding));
        Ok(self)
    }
    pub fn with_client_management(mut self) -> Result<Self, &'static str> {
        if self.client.is_none() || self.width != 0 || self.band == super::native_band::Band::Six {
            return Err("P2P management needs its actual client legacy20 program");
        }
        // This is the initiating RF predicate, also used for DEVICE, not
        // an AP role, beacon, station or key admission object.
        self.ap = true;
        Ok(self)
    }
    pub fn go_binding(&self) -> Option<[u8; 32]> {
        self.go.as_ref().map(|value| **value)
    }
    pub fn new_mvm_ap(
        domain: &RegulatoryDomain,
        firmware: super::mld_regulatory::Mcc,
        primary: u8,
        power: Arc<super::mvm_boot::ApPower>,
        ibss: bool,
        validity: Validity,
    ) -> Result<Self, &'static str> {
        Self::new_mvm_initiator(
            domain,
            firmware,
            primary,
            MvmPower::Ap(power),
            ibss,
            validity,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn new_mvm_go(
        domain: &RegulatoryDomain,
        firmware: super::mld_regulatory::Mcc,
        primary: u8,
        power: Arc<super::mvm_boot::ApPower>,
        ibss: bool,
        validity: Validity,
        binding: [u8; 32],
    ) -> Result<Self, &'static str> {
        power.check_role(true)?;
        Self::new_mvm_initiator(
            domain,
            firmware,
            primary,
            MvmPower::Go(power),
            ibss,
            validity,
        )?
        .with_go(binding)
    }
    pub fn new_mvm_p2p(
        domain: &RegulatoryDomain,
        firmware: super::mld_regulatory::Mcc,
        primary: u8,
        power: Arc<super::mvm_boot::P2pPower>,
        ibss: bool,
        validity: Validity,
    ) -> Result<Self, &'static str> {
        Self::new_mvm_initiator(
            domain,
            firmware,
            primary,
            MvmPower::P2p(power),
            ibss,
            validity,
        )
    }
    /// The API77 monitor injection program on the chandef primary.
    pub fn new_mvm_monitor(
        domain: &RegulatoryDomain,
        firmware: super::mld_regulatory::Mcc,
        primary: u8,
        power: Arc<super::mvm_boot::ApPower>,
        ibss: bool,
        validity: Validity,
    ) -> Result<Self, &'static str> {
        power.check_monitor()?;
        Self::new_mvm_initiator(
            domain,
            firmware,
            primary,
            MvmPower::Monitor(power),
            ibss,
            validity,
        )
    }
    /// The API77 IBSS beacon/data program on its legacy20 channel.
    pub fn new_mvm_ibss(
        domain: &RegulatoryDomain,
        firmware: super::mld_regulatory::Mcc,
        primary: u8,
        power: Arc<super::mvm_boot::ApPower>,
        ibss: bool,
        validity: Validity,
    ) -> Result<Self, &'static str> {
        power.check_ibss()?;
        Self::new_mvm_initiator(
            domain,
            firmware,
            primary,
            MvmPower::Ibss(power),
            ibss,
            validity,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn new_mvm_client_management(
        domain: &RegulatoryDomain,
        firmware: super::mld_regulatory::Mcc,
        primary: u8,
        power: Arc<super::mvm_boot::PowerFence>,
        ibss: bool,
        binding: [u8; 32],
    ) -> Result<Self, &'static str> {
        let mut program = Self::new_mvm_initiator(
            domain,
            firmware,
            primary,
            MvmPower::Client(power),
            ibss,
            Validity::new(),
        )?;
        program.client = Some(Arc::new(binding));
        program.check(domain)?;
        Ok(program)
    }
    fn new_mvm_initiator(
        domain: &RegulatoryDomain,
        firmware: super::mld_regulatory::Mcc,
        primary: u8,
        power: MvmPower,
        ibss: bool,
        validity: Validity,
    ) -> Result<Self, &'static str> {
        let program = Self {
            country: domain.country_code,
            validity,
            firmware: Arc::new(IrqSafeSpinLock::new(firmware)),
            primary,
            width: 0,
            center: primary,
            applied_dbm: Arc::new(AtomicI8::new(power.radiated_dbm()?)),
            qos: None,
            he: false,
            eht: false,
            band: super::native_band::Channel::legacy(primary)
                .ok_or("MVM AP band/channel absent")?
                .band,
            six: None,
            ap: true,
            go: None,
            client: None,
            mvm_ap: Some((power, ibss)),
        };
        program.check(domain)?;
        Ok(program)
    }
    pub fn emission_ready(&self) -> Result<(), &'static str> {
        self.mvm_ap
            .as_ref()
            .map_or(Ok(()), |(power, _)| power.ready())
    }
    pub fn with_he(mut self, he: bool) -> Result<Self, &'static str> {
        if he && !self.firmware.lock().he_allowed {
            return Err("Intel native MCC prohibits HE operation");
        }
        self.he = he;
        Ok(self)
    }
    pub fn with_eht(mut self, eht: bool) -> Result<Self, &'static str> {
        if eht && (!self.he || !self.firmware.lock().eht_allowed) {
            return Err("Intel native MCC prohibits EHT operation");
        }
        self.eht = eht;
        Ok(self)
    }
    pub fn power(&self) -> i8 {
        self.applied_dbm.load(Ordering::Acquire)
    }
    /// This 2.4/5 GHz station program after a channel switch to the
    /// `primary`/`width`/`center` span (mlme.c
    /// `ieee80211_sta_process_chanswitch` -> `cfg80211_chandef_usable`),
    /// applying at most `limit` dBm (the AP's constraint). Returns the new
    /// program and the power it applies; the current policy must permit it.
    pub fn switched(
        &self,
        domain: &RegulatoryDomain,
        primary: u8,
        width: u8,
        center: u8,
        limit: Option<i16>,
    ) -> Result<(Self, i8), &'static str> {
        if self.six.is_some()
            || self.ap
            || self.go.is_some()
            || self.client.is_some()
            || self.mvm_ap.is_some()
        {
            return Err("Intel channel switch outside a 2.4/5GHz station program");
        }
        let band = super::native_band::Channel::legacy(primary)
            .ok_or("Intel channel switch target absent")?
            .band;
        if band != self.band {
            return Err("Intel channel switch changes band");
        }
        let mut program = self.clone();
        program.primary = primary;
        program.width = width;
        program.center = center;
        let ceiling = {
            let firmware = self.firmware.lock();
            program
                .allowed_power(domain, &firmware)
                .ok_or("Intel current policy forbids the channel switch target")?
        };
        let power = limit.map_or(ceiling, |limit| i16::from(ceiling).min(limit) as i8);
        program.applied_dbm = Arc::new(AtomicI8::new(power));
        program.check(domain)?;
        Ok((program, power))
    }
    /// The host/firmware station power of another span under this
    /// program's current MCC facts (an MLD further link's channel switch
    /// target; `cfg80211_chandef_usable`), `None` when it is prohibited.
    pub fn span_power(
        &self,
        domain: &RegulatoryDomain,
        primary: u8,
        width: u8,
        center: u8,
    ) -> Option<i8> {
        let firmware = self.firmware.lock();
        super::connection::channel_power_width(domain, primary, width, center, &firmware.channels)
    }
    pub fn ceiling(&self, domain: &RegulatoryDomain) -> Result<i8, &'static str> {
        let firmware = self.firmware.lock();
        self.check_firmware(domain, &firmware)?;
        self.allowed_power(domain, &firmware)
            .ok_or("Intel current policy has no station power ceiling")
    }
    fn allowed_power(
        &self,
        domain: &RegulatoryDomain,
        firmware: &super::mld_regulatory::Mcc,
    ) -> Option<i8> {
        if (self.go.is_some() || self.client.is_some())
            && !super::p2p_go::host_allows(
                domain,
                super::native_band::Channel {
                    band: self.band,
                    number: self.primary,
                },
            )
        {
            return None;
        }
        if self.ap {
            if let Some((_, ibss)) = &self.mvm_ap {
                let flags = *firmware
                    .channels
                    .get(super::station_api::channel_index(self.primary)?)?;
                let required = 1 | 8 | 256 | if *ibss { 2 } else { 0 };
                if flags & required != required || flags & 16 != 0 {
                    return None;
                }
                return super::connection::host_channel_power(domain, self.primary, true);
            }
            return super::connection::channel_power(
                domain,
                self.primary,
                &firmware.channels,
                true,
            );
        }
        if let Some((power_type, nvm_flags)) = self.six {
            return super::six_ghz_span::Span::new(self.primary, self.width, self.center)?
                .rule(domain, nvm_flags, Some(firmware))
                .filter(|rule| rule.allows_6ghz_client(power_type))
                .map(|rule| rule.max_power_dbm);
        }
        super::connection::channel_power_width(
            domain,
            self.primary,
            self.width,
            self.center,
            &firmware.channels,
        )
    }
    /// A planned increase is part of every copied proof before publication.
    /// Decreases become visible only after their native receipt completes.
    pub fn reserve_power(&self, power: i8) {
        self.applied_dbm.fetch_max(power, Ordering::AcqRel);
    }
    pub fn commit_power(&self, power: i8) {
        self.applied_dbm.store(power, Ordering::Release);
    }
    /// Only the native owner calls this with its actual correlated MCC
    /// response. Program geometry/features/applied power remain fixed; all
    /// copied proofs see current facts, and forbidden home state is sticky.
    pub fn refresh_mcc(
        &self,
        domain: &RegulatoryDomain,
        current: super::mld_regulatory::Mcc,
    ) -> Result<(), &'static str> {
        let mut firmware = self.firmware.lock();
        *firmware = current;
        let result = self.check_firmware(domain, &firmware);
        if result.is_err() {
            self.validity.invalidate();
        }
        result
    }
    fn check(&self, domain: &RegulatoryDomain) -> Result<(), &'static str> {
        let firmware = self.firmware.lock();
        self.check_firmware(domain, &firmware)
    }
    fn check_firmware(
        &self,
        domain: &RegulatoryDomain,
        firmware: &super::mld_regulatory::Mcc,
    ) -> Result<(), &'static str> {
        self.validity.check()?;
        if let Some((power, _)) = &self.mvm_ap {
            power.check(domain)?;
        }
        if domain.country_code != self.country
            || !firmware.widths.permits(self.width)
            || self.he && !firmware.he_allowed
            || self.eht && !firmware.eht_allowed
            || self.country != *b"00" && !self.country.iter().all(u8::is_ascii_uppercase)
            || self
                .allowed_power(domain, firmware)
                .is_none_or(|ceiling| ceiling < self.power())
            || firmware.country != *b"00" && !firmware.country.iter().all(u8::is_ascii_uppercase)
            || firmware.limit_qos_band(
                domain,
                self.band,
                self.primary,
                self.width,
                self.center,
                self.qos,
            ) != self.qos
        {
            return Err("Intel current regulatory policy forbids the programmed station span");
        }
        Ok(())
    }
}
#[derive(Clone)]
pub(super) struct Fence {
    source: Source,
    program: Program,
}
impl Fence {
    pub fn check(&self) -> Result<(), &'static str> {
        let domain = self.source.snapshot()?;
        self.program.check(domain.as_ref())
    }
    pub fn invoke<T>(
        &self,
        operation: impl FnOnce() -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        self.check()?;
        operation()
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_wireless::reg::{db::Database, RegFlags, RegRule};
    fn domain() -> RegulatoryDomain {
        RegulatoryDomain {
            country_code: *b"US",
            rules: alloc::vec![RegRule {
                freq_start_mhz: 5170,
                freq_end_mhz: 5250,
                max_bandwidth_mhz: 80,
                max_power_dbm: 17,
                flags: RegFlags::empty()
                            dfs_cac_ms: 0,
            }],
        }
    }
    fn smoke_iwl_policy_request_snapshot_keeps_selected_source_and_no_fallback() -> TestResult {
        (|| {
            let db = Arc::new(Database::new());
            let source = Source::database(db.clone());
            let other = Arc::new(domain());
            let calls = core::cell::Cell::new(0usize);
            let global = || {
                calls.set(calls.get() + 1);
                Ok(other.clone())
            };
            if source.request_snapshot_with(global).is_ok() || calls.get() != 0 {
                return Err("missing selected policy borrowed a different native/global source");
            }
            db.install(domain());
            let selected = db.snapshot().ok_or("selected policy fixture absent")?;
            let request = source.request_snapshot_with(global)?;
            if !Arc::ptr_eq(&request, &selected) || calls.get() != 0 {
                return Err("public request did not retain exact selected policy snapshot");
            }
            let transaction = source.transaction(&request)?;
            db.clear();
            if source.request_snapshot_with(global).is_ok()
                || transaction.check().is_ok()
                || calls.get() != 0
            {
                return Err("selected policy loss fell back or kept an old transaction current");
            }
            let native = Source::native().request_snapshot_with(global)?;
            if calls.get() != 1 || !Arc::ptr_eq(&native, &other) {
                return Err("Native initial request did not invoke its bootstrap provider");
            }
            Ok(())
        })()
        .map_or_else(TestResult::Fail, |()| TestResult::Pass)
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi/policy",
        smoke_iwl_policy_request_snapshot_keeps_selected_source_and_no_fallback
    );
    fn smoke_iwl_mld_current_policy_span_country_ceiling_and_replacement_fences() -> TestResult {
        (|| {
            let db = Arc::new(Database::new());
            let original = domain();
            db.install(original.clone());
            let source = Source::database(db.clone());
            let mut permissions = alloc::vec![0;51];
            for channel in [36, 40, 44, 48] {
                permissions[super::super::station_api::channel_index(channel).unwrap()] = 0x70d;
            }
            let program = Program::new(
                &original,
                super::super::mld_regulatory::Mcc {
                    channels: permissions.into(),
                    country: *b"US",
                    etsi_5ghz: false,
                    he_allowed: false,
                    eht_allowed: false,
                    widths: super::super::gen3_wire::Widths {
                        forty: true,
                        eighty: true,
                        one_sixty: true,
                        three_twenty: false,
                    },
                },
                36,
                2,
                42,
                17,
                None,
                Validity::new(),
            )?;
            let fence = source.bind(program)?;
            let transaction = source.transaction(&original)?;
            db.install(original.clone());
            if transaction.check().is_ok() || fence.check().is_err() {
                return Err(
                    "MLD transaction accepted replaced policy or safe retained span was lost",
                );
            }
            let mut change = original.clone();
            change.rules[0].max_power_dbm = 16;
            db.install(change);
            if fence.invoke(|| Ok(())).is_ok() {
                return Err("MLD old programmed power survived policy tightening");
            }
            let mut change = original.clone();
            change.country_code = *b"CA";
            db.install(change);
            if fence.check().is_ok() {
                return Err("MLD cached MCC map crossed a host country change");
            }
            let mut change = original.clone();
            change.rules[0].max_bandwidth_mhz = 40;
            db.install(change);
            if fence.check().is_ok() {
                return Err("MLD full-span width revocation ignored");
            }
            let mut change = original.clone();
            change.rules.push(RegRule {
                freq_start_mhz: 5201,
                freq_end_mhz: 5203,
                max_bandwidth_mhz: 80,
                max_power_dbm: 17,
                flags: RegFlags::NO_IR,
                dfs_cac_ms: 0,
            });
            db.install(change);
            if fence.check().is_ok() {
                return Err("MLD overlapping NO_IR failed to close span");
            }
            db.clear();
            if source.snapshot().is_ok() || fence.check().is_ok() {
                return Err("MLD clear retained stale policy authority");
            }
            Ok(())
        })()
        .map_or_else(TestResult::Fail, |()| TestResult::Pass)
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi/policy",
        smoke_iwl_mld_current_policy_span_country_ceiling_and_replacement_fences
    );
    fn smoke_iwl_mld_current_mcc_cell_keeps_program_bounds_and_retires_stickily() -> TestResult {
        (|| {
            let db = Arc::new(Database::new());
            let original = domain();
            db.install(original.clone());
            let source = Source::database(db);
            let mut permissions = alloc::vec![0; 51];
            for channel in [36, 40, 44, 48] {
                permissions[super::super::station_api::channel_index(channel).unwrap()] = 0x70d;
            }
            let initial = super::super::mld_regulatory::Mcc {
                channels: permissions.into(),
                country: *b"US",
                etsi_5ghz: false,
                he_allowed: true,
                eht_allowed: false,
                widths: super::super::gen3_wire::Widths {
                    forty: true,
                    eighty: true,
                    one_sixty: false,
                    three_twenty: false,
                },
            };
            for he_prohibition in [false, true] {
                let program = Program::new(
                    &original,
                    initial.clone(),
                    36,
                    2,
                    42,
                    17,
                    None,
                    Validity::new(),
                )?
                .with_he(true)?;
                let held = source.bind(program.clone())?;
                let mut looser = initial.clone();
                looser.widths.one_sixty = true;
                program.refresh_mcc(&original, looser.clone())?;
                held.invoke(|| Ok(()))?;
                if program.width != 2 || program.center != 42 || program.power() != 17 {
                    return Err("MLD refreshed MCC enlarged an already issued station program");
                }
                let mut forbidden = initial.clone();
                if he_prohibition {
                    forbidden.he_allowed = false;
                } else {
                    forbidden.widths.eighty = false;
                }
                if program.refresh_mcc(&original, forbidden).is_ok()
                    || held.invoke(|| Ok(())).is_ok()
                {
                    return Err("MLD held home proof ignored actual tighter MCC facts");
                }
                if program.refresh_mcc(&original, looser).is_ok() || held.check().is_ok() {
                    return Err("MLD later looser MCC resurrected a retired home proof");
                }
            }
            Ok(())
        })()
        .map_or_else(TestResult::Fail, |()| TestResult::Pass)
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi/policy",
        smoke_iwl_mld_current_mcc_cell_keeps_program_bounds_and_retires_stickily
    );
}
