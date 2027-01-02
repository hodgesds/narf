// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/realtek/rtw89/. See LICENSES.md.
//! Actual parked-device cold discovery → owned CH12 → WCPU. No NIC publication.
use super::{
    cold::{self, Cold},
    cold_native::Owned,
    command_native::Native,
    command_queue,
    download_plan::{self, DownloadPlan},
    factory::Identity,
    firmware_boot::{self, Firmware},
    firmware_registry,
    fw::FwError,
    power,
    secure::Blacklist,
};
use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    New,
    Cold,
    Discovered,
    CommandPreparation,
    Firmware,
    Running,
    MacPreparation,
    MacPrepared,
    ReceivePreparation,
    Receiving,
    RadioTablesPreparation,
    RadioTablesLoaded,
    BasicCalibration,
    BasicCalibrated,
    FullRadioPreparing,
    RadioReady,
    Terminal,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Register(power::Error),
    Cold(cold::Error),
    Command(command_queue::Error),
    Image(FwError),
    Plan(download_plan::Error),
    Boot(firmware_boot::Error),
    Mac(power::Error),
    Receive(super::rx_dma::Error),
    Assets(super::radio_assets::Error),
    Radio(super::radio_init::Error),
    Calibration(super::command_native::CalibrationError),
    Terminal,
}
pub struct Startup {
    phase: Phase,
    cold: Option<Cold<Owned>>,
    // The command transport is only present between discovery and firmware
    // handoff. Keep it out of the by-value cold probe and reset frames.
    native: Option<alloc::boxed::Box<Native>>,
    // Retain the original transport and selected plan without moving their
    // combined state through the startup control future's polling frame.
    firmware: Option<alloc::boxed::Box<Firmware<Native>>>,
    identity: Option<Identity>,
    // Boxed like `radio_a` (#4035): these owners made `Startup` ~12 KiB
    // by value in claim/attach frames.
    mac: alloc::boxed::Box<super::mac_runtime::Mac>,
    radio: alloc::boxed::Box<super::radio_init::Init>,
    assets: Option<super::radio_assets::Assets>,
    a_secure_policy: Option<alloc::boxed::Box<super::mac_a_policy::SecurePolicy>>,
    coex: alloc::boxed::Box<super::coex_native::Coex>,
    rfk: alloc::boxed::Box<super::rfk::Rfk>,
    full_radio: alloc::boxed::Box<super::radio_full::Radio>,
    /// RTL8852C radio owner (`radio_c`), the C counterpart of `rfk` +
    /// `full_radio`; unused on B.
    radio_c: alloc::boxed::Box<super::radio_c::Radio>,
    /// RTL8851B radio owner (`radio_51`); unused on B and C.
    radio_51: alloc::boxed::Box<super::radio_51::Radio>,
    /// RTL8852A radio owner (`radio_a`); unused on B, C and RTL8851B.
    /// Boxed: the owner is 104 bytes and `Startup` is built and moved by
    /// value in `claim`/`claim_reset`/`attach_cold`, whose frames grew
    /// past their budget entries when this field landed (#2118).
    radio_a: alloc::boxed::Box<super::radio_a::Radio>,
    station_controller: Option<super::station_control::Controller>,
    station_binding: Option<[u8; 6]>,
    /// AP-role control owner (`startup_ap.rs`); exclusive with the station.
    ap_controller: Option<super::ap_control::ApController>,
    sleep: Option<runtime_sleep::Runtime>,
    monitor: Option<super::monitor::Controller>,
    /// Running WoW image state (`startup_wow.rs`).
    wow: Option<wow::Window>,
    /// Wake inputs while the WoW image owns the radio.
    wow_armed: Option<wow::Armed>,
    pub(super) lifecycle: super::radio_policy::Lifecycle,
}
impl core::fmt::Debug for Startup {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rtw89ColdStartup")
            .field("phase", &self.phase)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}
pub(super) trait Terminalize {
    fn terminalize(&mut self);
}
pub(super) struct Attempt<'a, T: Terminalize> {
    owner: &'a mut T,
    committed: bool,
}
impl<'a, T: Terminalize> Attempt<'a, T> {
    pub(super) fn new(owner: &'a mut T) -> Self {
        Self {
            owner,
            committed: false,
        }
    }
    pub(super) fn owner_mut(&mut self) -> &mut T {
        self.owner
    }
}
impl<T: Terminalize> Drop for Attempt<'_, T> {
    fn drop(&mut self) {
        if !self.committed {
            self.owner.terminalize();
        }
    }
}
impl Terminalize for Native {
    fn terminalize(&mut self) {
        self.fail();
    }
}
impl Terminalize for Startup {
    fn terminalize(&mut self) {
        self.fail();
    }
}
impl Startup {
    /// # Safety
    /// Exact function is exclusively reserved, inherited DMA independently
    /// stopped/fenced, and no diagnostic, IRQ/reset, PHY or packet owner exists.
    /// This performs actual PCI parking, BAR mapping and physical cut access;
    /// BME-off/MAC-OFF never become reclamation evidence. No constructor is
    /// called by the diagnostic probe while packet/RF startup remains absent.
    #[inline(never)]
    pub unsafe fn claim(
        device: BusDevice,
        authority: Cap<BusDeviceCap, Write>,
    ) -> Result<Self, Error> {
        // SAFETY: delegated exclusive claim and independent old-DMA fence.
        let backend = unsafe { Owned::claim(device, authority) }.map_err(Error::Register)?;
        Ok(Self {
            phase: Phase::New,
            cold: Some(Cold::new(backend)),
            native: None,
            firmware: None,
            identity: None,
            mac: alloc::boxed::Box::default(),
            radio: alloc::boxed::Box::default(),
            assets: None,
            a_secure_policy: None,
            coex: alloc::boxed::Box::default(),
            rfk: alloc::boxed::Box::default(),
            full_radio: alloc::boxed::Box::default(),
            radio_c: alloc::boxed::Box::default(),
            radio_51: alloc::boxed::Box::default(),
            radio_a: alloc::boxed::Box::default(),
            station_controller: None,
            station_binding: None,
            ap_controller: None,
            sleep: None,
            monitor: None,
            wow: None,
            wow_armed: None,
            lifecycle: super::radio_policy::Lifecycle::Initial,
        })
    }
    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn identity(&self) -> Option<Identity> {
        self.identity
    }
    /// Read-only provisioning facts from this exact retained factory/image.
    /// These values confer no calibration, RF or readiness authority.
    pub(super) fn qualification_request(
        &self,
    ) -> Result<super::command_native::QualificationRequest, power::Error> {
        let full = match self.phase {
            Phase::RadioTablesLoaded => false,
            Phase::BasicCalibrated => true,
            _ => return Err(power::Error::Terminal),
        };
        self.firmware
            .as_ref()
            .ok_or(power::Error::Terminal)?
            .transport()
            .qualification_request(self.assets.as_ref().ok_or(power::Error::Terminal)?, full)
    }
    /// Exact initial B measured calibration continuation; packet/response TX,
    /// full channel calibration and station publication remain closed.
    pub async fn prepare_basic_calibration(&mut self) -> Result<(), Error> {
        if self.phase != Phase::RadioTablesLoaded {
            return Err(Error::Terminal);
        }
        let firmware = self.firmware.as_mut().ok_or(Error::Terminal)?;
        if firmware.phase() != firmware_boot::Phase::Running {
            return Err(Error::Terminal);
        }
        // Resolve exact signed board authority before consuming the hardware
        // attempt. Staging a missing asset later reuses this same owner.
        let preflight = firmware
            .transport_mut()
            .preflight_basic_rfk(self.assets.as_ref().ok_or(Error::Terminal)?)
            .map_err(Error::Calibration)?;
        self.phase = Phase::BasicCalibration;
        let mut attempt = Attempt::new(self);
        let result = async {
            let firmware = attempt.owner.firmware.as_mut().ok_or(Error::Terminal)?;
            if firmware.phase() != firmware_boot::Phase::Running {
                return Err(Error::Terminal);
            }
            // SAFETY: same actual cold/MAC/table/RX owner and retained outer
            // guard; signed board/current policy is checked before transitions.
            unsafe {
                firmware
                    .transport_mut()
                    .prepare_basic_rfk(
                        &attempt.owner.radio,
                        attempt.owner.assets.as_ref().ok_or(Error::Terminal)?,
                        &mut attempt.owner.coex,
                        &mut attempt.owner.rfk,
                        preflight,
                    )
                    .await
            }
            .map_err(Error::Calibration)?;
            attempt.owner.phase = Phase::BasicCalibrated;
            Ok(())
        }
        .await;
        attempt.committed = result.is_ok();
        result
    }
    /// RTL8852C radio bring-up for one typed `profile` after the C tables:
    /// the pure `Native::preflight_radio_c` (C calibration `N5CB` v1, base
    /// `N5CB` v2 and `N5CC` records; a missing record is retryable and
    /// touches nothing), then `Native::prepare_radio_c` (phy.c
    /// `rtw89_phy_dm_init` controls and DM sub-inits, `rtw8852c_rfk_init`,
    /// power trim, cfg_txrx_path, `__rtw89_set_channel`,
    /// `rtw8852c_rfk_channel`, RF_GET_MCCCH V0) admitted only when the
    /// staged records admit exactly `profile`. Any failure after the
    /// preflight terminalizes this owner. Success is `RadioReady` with no
    /// ordinary grant (station admission stays B-only).
    pub(super) async fn prepare_radio_c(
        &mut self,
        profile: super::operating_channel_c::Profile,
    ) -> Result<(), Error> {
        if self.phase != Phase::RadioTablesLoaded
            || self
                .identity
                .is_none_or(|identity| identity.chip() != super::mac::ChipId::Rtl8852C)
        {
            return Err(Error::Terminal);
        }
        let firmware = self.firmware.as_mut().ok_or(Error::Terminal)?;
        if firmware.phase() != firmware_boot::Phase::Running {
            return Err(Error::Terminal);
        }
        let preflight = firmware
            .transport_mut()
            .preflight_radio_c(self.assets.as_ref().ok_or(Error::Terminal)?)
            .map_err(Error::Register)?;
        self.phase = Phase::FullRadioPreparing;
        let mut attempt = Attempt::new(self);
        let result = async {
            let owner = attempt.owner_mut();
            let firmware = owner.firmware.as_mut().ok_or(Error::Terminal)?;
            if firmware.phase() != firmware_boot::Phase::Running {
                return Err(Error::Terminal);
            }
            let assets = owner.assets.as_ref().ok_or(Error::Terminal)?;
            // SAFETY: same retained actual cold/firmware/MAC/RX/table owner;
            // the outer guard terminalizes Native and retains DMA on failure.
            unsafe {
                firmware
                    .transport_mut()
                    .prepare_radio_c(
                        &mut owner.radio_c,
                        &owner.radio,
                        assets,
                        &mut owner.coex,
                        profile,
                        preflight,
                    )
                    .await
            }
            .map_err(Error::Register)?;
            owner.phase = Phase::RadioReady;
            Ok(())
        }
        .await;
        attempt.committed = result.is_ok();
        result
    }
    /// RTL8851B radio bring-up for one typed `profile` after the RTL8851B
    /// tables: the pure `Native::preflight_radio_51` (`N51B` v1
    /// calibration, `N51B` v2 base and `N51C` records; a missing record is
    /// retryable and touches nothing), then `Native::prepare_radio_51`
    /// (WLAN-only coex init, phy.c `rtw89_phy_dm_init` with
    /// `rtw8851b_bb_sethw`, `rtw8851b_rfk_init`, power trim, cfg_txrx_path,
    /// `__rtw89_set_channel`, `rtw8851b_rfk_channel`) admitted only when the
    /// staged records admit exactly `profile`. Any failure after the
    /// preflight terminalizes this owner. Success is `RadioReady` with no
    /// ordinary grant.
    pub(super) async fn prepare_radio_51(
        &mut self,
        profile: super::operating_channel::Profile,
    ) -> Result<(), Error> {
        if self.phase != Phase::RadioTablesLoaded
            || self
                .identity
                .is_none_or(|identity| identity.chip() != super::mac::ChipId::Rtl8851B)
        {
            return Err(Error::Terminal);
        }
        let firmware = self.firmware.as_mut().ok_or(Error::Terminal)?;
        if firmware.phase() != firmware_boot::Phase::Running {
            return Err(Error::Terminal);
        }
        let preflight = firmware
            .transport_mut()
            .preflight_radio_51(self.assets.as_ref().ok_or(Error::Terminal)?)
            .map_err(Error::Register)?;
        self.phase = Phase::FullRadioPreparing;
        let mut attempt = Attempt::new(self);
        let result = async {
            let owner = attempt.owner_mut();
            let firmware = owner.firmware.as_mut().ok_or(Error::Terminal)?;
            if firmware.phase() != firmware_boot::Phase::Running {
                return Err(Error::Terminal);
            }
            let assets = owner.assets.as_ref().ok_or(Error::Terminal)?;
            // SAFETY: same retained actual cold/firmware/MAC/RX/table owner;
            // the outer guard terminalizes Native and retains DMA on failure.
            unsafe {
                firmware
                    .transport_mut()
                    .prepare_radio_51(
                        &mut owner.radio_51,
                        &owner.radio,
                        assets,
                        &mut owner.coex,
                        profile,
                        preflight,
                    )
                    .await
            }
            .map_err(Error::Register)?;
            owner.phase = Phase::RadioReady;
            Ok(())
        }
        .await;
        attempt.committed = result.is_ok();
        result
    }
    /// RTL8852A radio bring-up for one typed `profile` after the RTL8852A
    /// tables: the pure `Native::preflight_radio_a` (`N5AB` v1
    /// calibration, `N5AB` v2 base and `N5AC` records; a missing record is
    /// retryable and touches nothing), then `Native::prepare_radio_a`
    /// (WLAN-only coex init, phy.c `rtw89_phy_dm_init` with
    /// `rtw8852a_bb_sethw`, `rtw8852a_rfk_init`, power trim) admitted only
    /// when the staged records admit exactly `profile`. Any failure after
    /// the preflight terminalizes this owner. Success is `RadioReady` with
    /// the RTL8852A ordinary grant installed; no channel is programmed
    /// yet (the A `set_channel` owner follows #2098).
    pub(super) async fn prepare_radio_a(
        &mut self,
        profile: super::operating_channel::Profile,
    ) -> Result<(), Error> {
        if self.phase != Phase::RadioTablesLoaded
            || self
                .identity
                .is_none_or(|identity| identity.chip() != super::mac::ChipId::Rtl8852A)
        {
            return Err(Error::Terminal);
        }
        let firmware = self.firmware.as_mut().ok_or(Error::Terminal)?;
        if firmware.phase() != firmware_boot::Phase::Running {
            return Err(Error::Terminal);
        }
        let preflight = firmware
            .transport_mut()
            .preflight_radio_a(self.assets.as_ref().ok_or(Error::Terminal)?)
            .map_err(Error::Register)?;
        self.phase = Phase::FullRadioPreparing;
        let mut attempt = Attempt::new(self);
        let result = async {
            let owner = attempt.owner_mut();
            let firmware = owner.firmware.as_mut().ok_or(Error::Terminal)?;
            if firmware.phase() != firmware_boot::Phase::Running {
                return Err(Error::Terminal);
            }
            let assets = owner.assets.as_ref().ok_or(Error::Terminal)?;
            // SAFETY: same retained actual cold/firmware/MAC/RX/table owner;
            // the outer guard terminalizes Native and retains DMA on failure.
            unsafe {
                firmware
                    .transport_mut()
                    .prepare_radio_a(
                        &mut owner.radio_a,
                        &owner.radio,
                        assets,
                        &mut owner.coex,
                        profile,
                        preflight,
                    )
                    .await
            }
            .map_err(Error::Register)?;
            owner.phase = Phase::RadioReady;
            Ok(())
        }
        .await;
        attempt.committed = result.is_ok();
        result
    }
    /// Full channel/calibration/power preparation consumes the pure measured
    /// v2 preflight only after all exact external assets and policy are current.
    pub async fn prepare_full_radio(&mut self) -> Result<(), Error> {
        if self.phase != Phase::BasicCalibrated {
            return Err(Error::Terminal);
        }
        let firmware = self.firmware.as_mut().ok_or(Error::Terminal)?;
        if firmware.phase() != firmware_boot::Phase::Running {
            return Err(Error::Terminal);
        }
        let preflight: super::command_native::RadioPreflight = firmware
            .transport_mut()
            .preflight_full_radio(
                &self.radio,
                &self.rfk,
                self.assets.as_ref().ok_or(Error::Terminal)?,
            )
            .map_err(Error::Register)?;
        self.phase = Phase::FullRadioPreparing;
        let mut attempt = Attempt::new(self);
        let result = async {
            let firmware = attempt.owner.firmware.as_mut().ok_or(Error::Terminal)?;
            // SAFETY: exact same retained factory/firmware/table/basic owner;
            // full measured preflight above is consumed by one attempt. The
            // outer guard closes and retains Native on failure/cancellation.
            unsafe {
                firmware
                    .transport_mut()
                    .prepare_full_radio(
                        &mut attempt.owner.full_radio,
                        &attempt.owner.radio,
                        &attempt.owner.rfk,
                        attempt.owner.assets.as_ref().ok_or(Error::Terminal)?,
                        preflight,
                    )
                    .await
            }
            .map_err(Error::Register)?;
            attempt.owner.phase = Phase::RadioReady;
            Ok(())
        }
        .await;
        attempt.committed = result.is_ok();
        result
    }
    /// Retune the Ready radio to one signed-admitted 2.4GHz/20MHz primary
    /// (`Native::retune_full_radio`). A refusal that withheld nothing (the
    /// ordinary grant is still installed) is retryable; any failure after the
    /// grant was withheld terminalizes this owner like the initial program.
    /// `linked` retunes the associated station in place (channel switch);
    /// it requires the retained station controller.
    pub(super) async fn retune_channel(
        &mut self,
        primary: u8,
        linked: bool,
    ) -> Result<u32, power::Error> {
        if self.phase != Phase::RadioReady
            || self.monitor.is_some()
            || (linked && self.station_controller.is_none())
        {
            return Err(power::Error::Terminal);
        }
        if self
            .identity
            .is_some_and(|identity| identity.chip() == super::mac::ChipId::Rtl8852A)
        {
            let profile = super::operating_channel::Profile::from_primary(primary)
                .ok_or(power::Error::Unsupported)?;
            return self.retune_channel_a(profile, linked).await;
        }
        if self
            .identity
            .is_some_and(|identity| identity.chip() == super::mac::ChipId::Rtl8852C)
        {
            // RTL8852C: the 20MHz profile of `primary` (2.4GHz 1..=13 or a
            // 5GHz primary); wide C profiles go through `retune_channel_c`.
            let band = if primary <= 14 {
                super::operating_channel_c::Band::Ghz2
            } else {
                super::operating_channel_c::Band::Ghz5
            };
            let profile = super::operating_channel_c::Profile::new20(band, primary)
                .ok_or(power::Error::Unsupported)?;
            return self.retune_channel_c(profile, None, linked).await;
        }
        if self
            .identity
            .is_some_and(|identity| identity.chip() == super::mac::ChipId::Rtl8851B)
        {
            // RTL8851B: the 20MHz profile of `primary`; wide profiles go
            // through `retune_channel_51` from `retune_wide`.
            let profile = super::operating_channel::Profile::from_primary(primary)
                .ok_or(power::Error::Unsupported)?;
            return self.retune_channel_51(profile, linked).await;
        }
        let mut attempt = Attempt::new(self);
        let result = async {
            let owner = &mut *attempt.owner;
            let firmware = owner.firmware.as_mut().ok_or(power::Error::Terminal)?;
            if firmware.phase() != firmware_boot::Phase::Running {
                return Err(power::Error::Terminal);
            }
            // SAFETY: the same retained Startup prepared `full_radio` with these
            // exact tables/basic RFK/assets; the Attempt terminalizes on loss.
            unsafe {
                firmware
                    .transport_mut()
                    .retune_full_radio(
                        &mut owner.full_radio,
                        &owner.radio,
                        &owner.rfk,
                        owner.assets.as_ref().ok_or(power::Error::Terminal)?,
                        primary,
                        linked,
                    )
                    .await
            }
        }
        .await;
        attempt.committed = result.is_ok()
            || attempt
                .owner
                .firmware
                .as_ref()
                .is_some_and(|firmware| firmware.transport().operating_channel().is_some());
        result
    }
    /// RTL8852B retune of the Ready unassociated radio to one signed-admitted
    /// 40/80MHz `profile` (`Native::retune_full_radio_to`), with
    /// `retune_channel`'s retry/terminal split. RTL8852C takes the same
    /// chandef as its typed profile through `retune_channel_c`.
    pub(super) async fn retune_wide(
        &mut self,
        profile: super::operating_channel::Profile,
        linked: bool,
    ) -> Result<u32, power::Error> {
        if self
            .identity
            .is_some_and(|identity| identity.chip() == super::mac::ChipId::Rtl8852A)
        {
            return self.retune_channel_a(profile, linked).await;
        }
        if self
            .identity
            .is_some_and(|identity| identity.chip() == super::mac::ChipId::Rtl8852C)
        {
            // The same chandef as the C typed profile (unassociated retune).
            let c = super::command_native::c_profile(profile).ok_or(power::Error::Unsupported)?;
            return self.retune_channel_c(c, None, linked).await;
        }
        if self
            .identity
            .is_some_and(|identity| identity.chip() == super::mac::ChipId::Rtl8851B)
        {
            return self.retune_channel_51(profile, linked).await;
        }
        if self.phase != Phase::RadioReady
            || self.monitor.is_some()
            || self
                .identity
                .is_none_or(|identity| identity.chip() != super::mac::ChipId::Rtl8852B)
        {
            return Err(power::Error::Terminal);
        }
        let mut attempt = Attempt::new(self);
        let result = async {
            let owner = &mut *attempt.owner;
            let firmware = owner.firmware.as_mut().ok_or(power::Error::Terminal)?;
            if firmware.phase() != firmware_boot::Phase::Running {
                return Err(power::Error::Terminal);
            }
            // SAFETY: as `retune_channel`.
            unsafe {
                firmware
                    .transport_mut()
                    .retune_full_radio_to(
                        &mut owner.full_radio,
                        &owner.radio,
                        &owner.rfk,
                        owner.assets.as_ref().ok_or(power::Error::Terminal)?,
                        profile,
                        linked,
                    )
                    .await
            }
        }
        .await;
        attempt.committed = result.is_ok()
            || attempt
                .owner
                .firmware
                .as_ref()
                .is_some_and(|firmware| firmware.transport().operating_channel().is_some());
        result
    }
    /// RTL8852C retune of the Ready radio to one signed-admitted typed
    /// `profile` (`Native::retune_radio_c`), with `retune_channel`'s
    /// retry/terminal split: a refusal that withheld nothing (the C ordinary
    /// grant is still installed) leaves this owner usable.
    pub(super) async fn retune_channel_c(
        &mut self,
        profile: super::operating_channel_c::Profile,
        six: Option<(super::radio_power_c::SixGhzPower, Option<i8>)>,
        linked: bool,
    ) -> Result<u32, power::Error> {
        if self.phase != Phase::RadioReady
            || self.monitor.is_some()
            || (linked && self.station_controller.is_none())
            || self
                .identity
                .is_none_or(|identity| identity.chip() != super::mac::ChipId::Rtl8852C)
        {
            return Err(power::Error::Terminal);
        }
        let mut attempt = Attempt::new(self);
        let result = async {
            let owner = &mut *attempt.owner;
            let firmware = owner.firmware.as_mut().ok_or(power::Error::Terminal)?;
            if firmware.phase() != firmware_boot::Phase::Running {
                return Err(power::Error::Terminal);
            }
            // SAFETY: the same retained Startup prepared `radio_c` with these
            // exact C tables/assets; the Attempt terminalizes on loss.
            unsafe {
                firmware
                    .transport_mut()
                    .retune_radio_c(
                        &mut owner.radio_c,
                        &owner.radio,
                        owner.assets.as_ref().ok_or(power::Error::Terminal)?,
                        profile,
                        six,
                        linked,
                    )
                    .await
            }
        }
        .await;
        attempt.committed = result.is_ok()
            || attempt
                .owner
                .firmware
                .as_ref()
                .is_some_and(|firmware| firmware.transport().operating_channel().is_some());
        result
    }
    /// RTL8851B retune of the Ready radio to one signed-admitted typed
    /// `profile` (`Native::retune_radio_51`), with `retune_channel`'s
    /// retry/terminal split: a refusal that withheld nothing (the RTL8851B
    /// ordinary grant is still installed) leaves this owner usable.
    pub(super) async fn retune_channel_51(
        &mut self,
        profile: super::operating_channel::Profile,
        linked: bool,
    ) -> Result<u32, power::Error> {
        if self.phase != Phase::RadioReady
            || self.monitor.is_some()
            || (linked && self.station_controller.is_none())
            || self
                .identity
                .is_none_or(|identity| identity.chip() != super::mac::ChipId::Rtl8851B)
        {
            return Err(power::Error::Terminal);
        }
        let mut attempt = Attempt::new(self);
        let result = async {
            let owner = &mut *attempt.owner;
            let firmware = owner.firmware.as_mut().ok_or(power::Error::Terminal)?;
            if firmware.phase() != firmware_boot::Phase::Running {
                return Err(power::Error::Terminal);
            }
            // SAFETY: the same retained Startup prepared `radio_51` with
            // these exact RTL8851B tables/assets; the Attempt terminalizes
            // on loss.
            unsafe {
                firmware
                    .transport_mut()
                    .retune_radio_51(
                        &mut owner.radio_51,
                        &owner.radio,
                        owner.assets.as_ref().ok_or(power::Error::Terminal)?,
                        profile,
                        linked,
                    )
                    .await
            }
        }
        .await;
        attempt.committed = result.is_ok()
            || attempt
                .owner
                .firmware
                .as_ref()
                .is_some_and(|firmware| firmware.transport().operating_channel().is_some());
        result
    }
    pub async fn prepare_radio_tables(&mut self) -> Result<(), Error> {
        if self.phase != Phase::Receiving {
            return Err(Error::Terminal);
        }
        self.phase = Phase::RadioTablesPreparation;
        let mut attempt = Attempt::new(self);
        let result = async {
            let firmware = attempt.owner.firmware.as_mut().ok_or(Error::Terminal)?;
            if firmware.phase() != firmware_boot::Phase::Running {
                return Err(Error::Terminal);
            }
            // Actual firmware GET_FEATURE precedes all BB/RF table and
            // two-path calibration transitions on this retained owner.
            firmware
                .transport_mut()
                .query_firmware_phycap()
                .await
                .map_err(Error::Register)?;
            let assets = attempt.owner.assets.as_ref().ok_or(Error::Terminal)?;
            // SAFETY: same retained actual cold/firmware/MAC/RX attempt. Its
            // Drop terminalizes both the radio and all possibly published DMA.
            unsafe {
                firmware
                    .transport_mut()
                    .prepare_radio_tables(&mut attempt.owner.radio, assets)
                    .await
            }
            .map_err(Error::Radio)?;
            attempt.owner.phase = Phase::RadioTablesLoaded;
            Ok(())
        }
        .await;
        attempt.committed = result.is_ok();
        result
    }
    /// Publish only private RXQ/RPQ rings after actual B MAC preparation. The
    /// result is a polling transport, not qualified RF/channel/station service.
    pub async fn prepare_receive(&mut self) -> Result<(), Error> {
        if self.phase != Phase::MacPrepared {
            return Err(Error::Terminal);
        }
        self.phase = Phase::ReceivePreparation;
        let mut attempt = Attempt::new(self);
        let result = async {
            let firmware = attempt.owner.firmware.as_mut().ok_or(Error::Terminal)?;
            if firmware.phase() != firmware_boot::Phase::Running {
                return Err(Error::Terminal);
            }
            // SAFETY: same retained actual cold/firmware/MAC attempt. Its Drop
            // closes both RX layers and preserves published memory on failure.
            unsafe {
                firmware
                    .transport_mut()
                    .prepare_receive(&attempt.owner.mac)
                    .await
            }
            .map_err(Error::Receive)?;
            attempt.owner.phase = Phase::Receiving;
            Ok(())
        }
        .await;
        attempt.committed = result.is_ok();
        result
    }
    pub fn poll_receive(
        &mut self,
        budget: usize,
    ) -> Result<alloc::vec::Vec<super::rx_packet::Event>, Error> {
        if !matches!(
            self.phase,
            Phase::Receiving | Phase::RadioTablesLoaded | Phase::BasicCalibrated
        ) {
            return Err(Error::Terminal);
        }
        let result = self
            .firmware
            .as_mut()
            .ok_or(Error::Terminal)?
            .transport_mut()
            .poll_receive(budget)
            .map_err(Error::Receive);
        if result.is_err() {
            self.fail();
        }
        result
    }
    /// Complete B's or C's post-WCPU MAC0/SCC setup on the same actual backend.
    /// MAC preparation is not RF/channel, packet, IRQ or station readiness.
    pub async fn prepare_mac(&mut self) -> Result<(), Error> {
        if self.phase != Phase::Running {
            return Err(Error::Terminal);
        }
        if let Some(policy) = self.a_secure_policy.as_ref() {
            policy.current().map_err(Error::Register)?;
        }
        // A's newly routed MAC sequence has its own fresh measured authority.
        // Missing/invalid assets or N5AM refuse before the terminal attempt.
        let staged_a = if self
            .identity
            .is_some_and(|id| id.chip() == super::mac::ChipId::Rtl8852A)
        {
            Some(
                self.firmware
                    .as_ref()
                    .ok_or(Error::Terminal)?
                    .transport()
                    .preflight_mac_a(self.assets.as_ref().ok_or(Error::Terminal)?)
                    .map_err(Error::Mac)?,
            )
        } else {
            None
        };
        self.phase = Phase::MacPreparation;
        let mut attempt = Attempt::new(self);
        let result = async {
            let firmware = attempt.owner.firmware.as_mut().ok_or(Error::Terminal)?;
            if firmware.phase() != firmware_boot::Phase::Running {
                return Err(Error::Terminal);
            }
            // SAFETY: this is the same retained cold/firmware attempt. Its
            // Drop/failure closes command DMA, retains mappings and forbids
            // any IRQ/reset/packet/radio producer through this private owner.
            unsafe {
                if let Some(grant) = staged_a {
                    firmware
                        .transport_mut()
                        .prepare_mac_a(
                            &mut attempt.owner.mac,
                            attempt.owner.assets.as_ref().ok_or(Error::Terminal)?,
                            grant,
                        )
                        .await
                } else {
                    firmware
                        .transport_mut()
                        .prepare_mac(&mut attempt.owner.mac)
                        .await
                }
            }
            .map_err(Error::Mac)?;
            attempt.owner.phase = Phase::MacPrepared;
            Ok(())
        }
        .await;
        attempt.committed = result.is_ok();
        result
    }
    /// Cold discovery ends before firmware/packet BME. The actual factory
    /// MAC can therefore name and register the same retained station shell
    /// before any asynchronous firmware producer becomes visible.
    pub async fn discover(&mut self) -> Result<Identity, Error> {
        if self.phase != Phase::New {
            return Err(Error::Terminal);
        }
        self.phase = Phase::Cold;
        let mut attempt = Attempt::new(self);
        // Kept out of this poll's stack frame, as `bootstrap::advance` does.
        let result = crate::future_heap::build(|| attempt.owner.discover_inner()).await;
        attempt.committed = result.is_ok();
        result
    }
    async fn discover_inner(&mut self) -> Result<Identity, Error> {
        // SAFETY: claim's fence/exclusivity persists inside this single owner;
        // no DMA has yet been published and actual PCI BME remains parked.
        unsafe { self.cold.as_mut().ok_or(Error::Terminal)?.prepare().await }
            .map_err(Error::Cold)?;
        self.retain_native()
    }
    // Out of line for the same reason as `retain_firmware`: the prepared
    // owner and the transport made from it would both be in the frame that
    // polls the preparation.
    #[inline(never)]
    fn retain_native(&mut self) -> Result<Identity, Error> {
        let prepared = self
            .cold
            .take()
            .ok_or(Error::Terminal)?
            .into_prepared()
            .map_err(Error::Cold)?;
        self.install_native(prepared)
    }
    // The transport and its construction result are each over 2 KiB. The
    // cold owner and its conversion result can leave the stack first.
    #[inline(never)]
    fn install_native(&mut self, prepared: cold::Prepared<Owned>) -> Result<Identity, Error> {
        let mut native = Native::from_cold(prepared, 64).map_err(Error::Command)?;
        native.set_lifecycle(self.lifecycle);
        let identity = native.identity().ok_or(Error::Terminal)?;
        self.identity = Some(identity);
        self.native = Some(alloc::boxed::Box::new(native));
        self.phase = Phase::Discovered;
        Ok(identity)
    }
    /// One hardware attempt after exact authenticated firmware preflight.
    /// Missing/replaced assets before that attempt leave the discovered owner
    /// intact. Cancellation after command preparation terminalizes it.
    /// `ber` must be the qualified platform's exact PCI_BER quirk.
    pub async fn start(&mut self, ber: bool) -> Result<(), Error> {
        if self.phase == Phase::New {
            self.discover().await?;
        }
        if self.phase != Phase::Discovered {
            return Err(Error::Terminal);
        }
        let identity = self.identity.ok_or(Error::Terminal)?;
        // Selection follows ECV-corrected physical cut and actual secure fuses.
        // RTL8852A programmed secure boot still requires authenticated host
        // board blacklist policy. RTL8851B takes Linux's exact NULL
        // `fw_blacklist` policy (signature selection only; secure.rs).
        let image =
            firmware_registry::load(identity.chip(), identity.cut()).map_err(Error::Image)?;
        // Exact selected AX element layouts; A is retained for its own
        // tables/power/tracking owner, never reconstructed from B assets.
        let assets = if matches!(
            identity.chip(),
            super::mac::ChipId::Rtl8852A
                | super::mac::ChipId::Rtl8852B
                | super::mac::ChipId::Rtl8852C
                | super::mac::ChipId::Rtl8851B
        ) {
            Some(super::radio_assets::Assets::from_prepared(&image).map_err(Error::Assets)?)
        } else {
            None
        };
        let (plan, secure_a) =
            if identity.chip() == super::mac::ChipId::Rtl8852A && identity.fuses().enabled() {
                let policy = self
                    .native
                    .as_ref()
                    .ok_or(Error::Terminal)?
                    .secure_policy_a(assets.as_ref().ok_or(Error::Terminal)?)
                    .map_err(Error::Register)?;
                // The authenticated board snapshot constructs the immutable plan
                // inside its real invocation, before any firmware register/DMA effect.
                let plan = policy
                    .plan(image, identity.fuses())
                    .map_err(Error::Register)?
                    .map_err(Error::Plan)?;
                (plan, Some(alloc::boxed::Box::new(policy)))
            } else {
                (
                    DownloadPlan::new(
                        image,
                        identity.fuses(),
                        Blacklist::upstream(identity.chip()),
                    )
                    .map_err(Error::Plan)?,
                    None,
                )
            };
        self.phase = Phase::CommandPreparation;
        self.assets = assets;
        self.a_secure_policy = secure_a;
        let mut attempt = Attempt::new(self);
        let result = attempt.owner.start_plan(ber, plan).await;
        let result = result.and_then(|()| {
            attempt
                .owner
                .a_secure_policy
                .as_ref()
                .map_or(Ok(()), |policy| policy.current().map_err(Error::Register))
        });
        attempt.committed = result.is_ok();
        result
    }
    async fn start_plan(&mut self, ber: bool, plan: DownloadPlan) -> Result<(), Error> {
        let native = self.native.as_mut().ok_or(Error::Terminal)?;
        // SAFETY: the same cold-qualified backend and independent DMA fence
        // stay retained; no IRQ, power/reset or packet operation can coexist.
        unsafe { native.prepare_bdram(ber).await }.map_err(Error::Command)?;
        // SAFETY: this owner's actual FIFO/PCIe/BDRAM/mode receipts gate all
        // publication, with BME off and every packet/RX channel still stopped.
        unsafe { native.configure() }.map_err(Error::Command)?;
        native.enable_download().map_err(Error::Command)?;
        let native = self.native.take().ok_or(Error::Terminal)?;
        self.firmware = Some(retain_firmware(*native, plan)?);
        self.phase = Phase::Firmware;
        self.firmware
            .as_mut()
            .ok_or(Error::Terminal)?
            .start()
            .await
            .map_err(Error::Boot)?;
        self.phase = Phase::Running;
        Ok(())
    }
    fn fail(&mut self) {
        self.phase = Phase::Terminal;
        if let Some(native) = self.native.as_mut() {
            native.fail();
        }
        if let Some(firmware) = self.firmware.as_mut() {
            firmware.transport_mut().fail();
        }
    }
}
// Construct the final retained owner in a separate frame: Firmware combines
// the large Native transport and DownloadPlan, and returning it by value to
// start_plan duplicates both in its enclosing future's stack frame.
#[inline(never)]
fn retain_firmware(
    native: Native,
    plan: DownloadPlan,
) -> Result<alloc::boxed::Box<Firmware<Native>>, Error> {
    Ok(alloc::boxed::Box::new(
        Firmware::new(native, plan).map_err(Error::Boot)?,
    ))
}
impl Drop for Startup {
    fn drop(&mut self) {
        self.fail();
    }
}
#[path = "startup_a.rs"]
mod a;
#[path = "startup_ap.rs"]
mod ap;
#[path = "startup_lps.rs"]
mod runtime_sleep;
#[path = "startup_station.rs"]
mod station;
#[path = "startup_wow.rs"]
mod wow;

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn device() -> BusDevice {
        let addr = narf_bus::PcieAddr::new(0, 0, 7, 0);
        BusDevice {
            addr: narf_bus::BusAddr::Pcie(addr),
            id: narf_bus::DeviceId {
                vendor: 0x10ec,
                device: 0xb852,
                class: 0x028000,
                subsystem_vendor: 0,
                subsystem_id: 0,
            },
            kind: narf_bus::BusKind::Pcie {
                addr,
                cfg_phys: narf_memory::PhysAddr::new(0),
            },
        }
    }
    fn authority() -> Cap<BusDeviceCap, Write> {
        // Fresh live BusDevice/Write fixture authority, minted via
        // the safe `Cap::bootstrap_with` path (SEC-B5, #1293: `Cap::mint`
        // is crate-private to `capabilities/`).
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)")
    }
    fn smoke_rtw89_cold_claim_revocation_precedes_unmapped_pci_and_dma() -> TestResult {
        let cap = authority();
        cap.revoke();
        // SAFETY: revoked authority must stop before deliberately unmapped
        // PCI config/BAR access, power activity or descriptor allocation.
        let claimed = unsafe { Startup::claim(device(), cap) };
        if !matches!(claimed, Err(Error::Register(power::Error::Access))) {
            return TestResult::Fail("revoked cold startup reached PCI or allocated DMA");
        }
        let mut device = device();
        device.id.vendor = 0xffff;
        // SAFETY: unsupported identity must reject before the same unmapped PCI.
        let claimed = unsafe { Startup::claim(device, authority()) };
        if !matches!(claimed, Err(Error::Register(power::Error::Unsupported))) {
            return TestResult::Fail("unsupported cold startup reached PCI");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/rtw89",
        smoke_rtw89_cold_claim_revocation_precedes_unmapped_pci_and_dma
    );
}

#[path = "startup_monitor.rs"]
mod monitor;
