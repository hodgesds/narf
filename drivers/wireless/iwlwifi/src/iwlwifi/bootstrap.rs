// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Probe retains the exact parked PCI binding; executor-time asset resolution
//! runs after Stage::Late. Only pre-attempt denial is retryable.
use super::{device::Device, rx_rfh::CompletionFormat, ChipConfig};
use alloc::{string::String, sync::Arc};
use core::sync::atomic::{AtomicU8, Ordering};
use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Read, Write};
use narf_firmware::{FirmwareError, FirmwareRegistry};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::{mutex::Mutex, sync::IrqSafeSpinLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProvisionState {
    Parking = 0,
    Parked = 1,
    Starting = 2,
    Ready = 3,
    Failed = 4,
}
struct State {
    interface: Option<TcbArc<dyn narf_wireless::WirelessNetIface>>,
    discovery: Option<narf_bus::MmioRegion>,
    gen2: Option<super::gen2_profile::Profile>,
    gen3: Option<super::gen3_profile::Profile>,
    bz: Option<super::bz_profile::Profile>,
    mvm: Option<TcbArc<super::mvm_device::Device>>,
}
pub(super) struct Owner {
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
    chip: ChipConfig,
    phase: AtomicU8,
    state: Mutex<State>,
}
impl Owner {
    fn new(device: BusDevice, cap: Cap<BusDeviceCap, Write>, chip: ChipConfig) -> Self {
        Self {
            device,
            cap,
            chip,
            phase: AtomicU8::new(ProvisionState::Parking as u8),
            state: Mutex::new(State {
                interface: None,
                discovery: None,
                gen2: None,
                gen3: None,
                bz: None,
                mvm: None,
            }),
        }
    }
    pub(super) fn parked(&self) {
        let _ = self.phase.compare_exchange(
            ProvisionState::Parking as u8,
            ProvisionState::Parked as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
    pub(super) fn fail(&self) {
        self.phase
            .store(ProvisionState::Failed as u8, Ordering::Release);
    }
    fn phase(&self) -> ProvisionState {
        match self.phase.load(Ordering::Acquire) {
            0 => ProvisionState::Parking,
            1 => ProvisionState::Parked,
            2 => ProvisionState::Starting,
            3 => ProvisionState::Ready,
            _ => ProvisionState::Failed,
        }
    }
    async fn provision(&self) -> Result<(), &'static str> {
        if narf_net::trusted_net_authority().is_none() {
            return Err("network registration authority unavailable");
        }
        let authority = narf_firmware::trusted_loader_authority()
            .and_then(|cap| cap.derive().ok())
            .ok_or("firmware authority unavailable")?;
        self.provision_with_authority(&authority).await
    }
    async fn provision_with_authority(
        &self,
        authority: &Cap<FirmwareRegistry, Read>,
    ) -> Result<(), &'static str> {
        let mut state = self.state.lock().await;
        self.admit()?;
        let (candidates, identity) = self.candidates(&mut state)?;
        self.start(&mut state, authority, &candidates, identity)
            .await
    }
    fn admit(&self) -> Result<(), &'static str> {
        if self.phase() != ProvisionState::Parked {
            return Err("Intel startup already attempted");
        }
        Ok(())
    }
    fn candidates(
        &self,
        state: &mut State,
    ) -> Result<
        (
            alloc::vec::Vec<String>,
            Option<super::firmware_identity::Sc>,
        ),
        &'static str,
    > {
        if self.chip.generation == super::Generation::Gen2 {
            let region = match state.discovery {
                Some(region) => region,
                None => {
                    let region = super::mmio::map(&self.device, &self.cap)?;
                    state.discovery = Some(region);
                    region
                }
            };
            use super::transport::IwlMmio;
            let mut io = super::IwlMmioImpl::new(region, self.cap);
            let profile = super::gen2_profile::select(
                self.device.id.device,
                io.read(super::regs::CSR_HW_REV),
                io.read(0x9c),
            )
            .map_err(|_| "unsupported discovered MVM PCI/MAC/RF identity")?;
            state.gen2 = Some(profile);
            return Ok((
                alloc::vec![alloc::format!(
                    "iwlwifi/{}-{}.ucode",
                    profile.prefix,
                    super::gen2_profile::API
                )],
                None,
            ));
        }
        if self.chip.mac == super::MacFamily::BzA0 {
            let region = match state.discovery {
                Some(region) => region,
                None => {
                    let region = super::mmio::map(&self.device, &self.cap)?;
                    state.discovery = Some(region);
                    region
                }
            };
            let mut io = super::IwlMmioImpl::new(region, self.cap);
            let profile = super::bz_profile::Profile::read(self.device.id.device, &mut io)?;
            state.bz = Some(profile);
            return Ok((
                alloc::vec![alloc::format!("iwlwifi/{}-c103.ucode", profile.prefix)],
                None,
            ));
        }
        if matches!(
            self.chip.mac,
            super::MacFamily::TyA0
                | super::MacFamily::SoA0
                | super::MacFamily::MaA0
                | super::MacFamily::MaB0
        ) {
            let region = match state.discovery {
                Some(region) => region,
                None => {
                    let region = super::mmio::map(&self.device, &self.cap)?;
                    state.discovery = Some(region);
                    region
                }
            };
            let mut io = super::IwlMmioImpl::new(region, self.cap);
            let profile = super::gen3_profile::Profile::read(self.device.id.device, &mut io)?;
            state.gen3 = Some(profile);
            return Ok((
                alloc::vec![alloc::format!("iwlwifi/{}-89.ucode", profile.prefix)],
                None,
            ));
        }
        if self.chip.mac != super::MacFamily::ScA0 {
            return Ok((super::firmware_filename_ladder(&self.chip), None));
        }
        let region = match state.discovery {
            Some(region) => region,
            None => {
                // Identity discovery enables only checked memory decode; BME
                // stays off. Retain this same mapping across missing assets.
                let region = super::mmio::map(&self.device, &self.cap)?;
                state.discovery = Some(region);
                region
            }
        };
        let mut io = super::IwlMmioImpl::new(region, self.cap);
        let identity = super::firmware_identity::Sc::read(&mut io)?;
        Ok((identity.ladder(&self.chip)?, Some(identity)))
    }
    #[cfg(feature = "kernel-test")]
    async fn provision_using(
        &self,
        authority: &Cap<FirmwareRegistry, Read>,
        candidates: &[String],
    ) -> Result<(), &'static str> {
        let mut state = self.state.lock().await;
        self.admit()?;
        self.start(&mut state, authority, candidates, None).await
    }
    async fn start(
        &self,
        state: &mut State,
        authority: &Cap<FirmwareRegistry, Read>,
        candidates: &[String],
        identity: Option<super::firmware_identity::Sc>,
    ) -> Result<(), &'static str> {
        if self.chip.generation == super::Generation::Gen2 {
            return self.start_mvm(state, authority, candidates).await;
        }
        let format = CompletionFormat::for_mac(self.chip.mac)
            .ok_or("unsupported native completion profile")?;
        let input = resolve(authority, candidates)?;
        let mut parsed =
            super::parse_ucode(&input.firmware.bytes).map_err(|_| "invalid Intel firmware")?;
        if parsed.api.pnvm.is_none() {
            parsed.api.pnvm = input.pnvm.as_ref().map(|asset| asset.bytes.as_slice());
        }
        // Policy absence still permits the existing firmware/receive setup;
        // station TX/active scan separately retry authenticated policy and fail shut.
        let _ = narf_wireless::reg::db::ensure_domain();
        if !input.firmware.current() || input.pnvm.as_ref().is_some_and(|asset| !asset.current()) {
            return Err("Intel selected asset authority revoked before attempt");
        }
        if let Some(profile) = state.bz {
            profile.validate(&parsed)?;
            let mut io = super::IwlMmioImpl::new(
                state.discovery.ok_or("Bz discovery mapping absent")?,
                self.cap,
            );
            profile.check(self.device.id.device, &mut io)?;
        }
        if let Some(profile) = state.gen3 {
            profile.validate(&parsed)?;
            let mut io = super::IwlMmioImpl::new(
                state.discovery.ok_or("API89 discovery mapping absent")?,
                self.cap,
            );
            profile.check(self.device.id.device, &mut io)?;
        }
        if let Some(identity) = identity {
            let mut io = super::IwlMmioImpl::new(
                state.discovery.ok_or("Sc discovery mapping unavailable")?,
                self.cap,
            );
            identity.check(&mut io)?;
        }
        // CSME link sharing (mvm families): a device CSME keeps stays
        // parked, so its start is retried (mei.rs `wait_for_owner`).
        if format != CompletionFormat::Bz {
            alloc::boxed::Box::pin(super::mei::before_start(self.device.addr)).await?;
        }
        self.phase
            .store(ProvisionState::Starting as u8, Ordering::Release);
        let _attempt = Attempt(self);
        let region = match state.discovery {
            Some(region) => region,
            None => super::mmio::map(&self.device, &self.cap)?,
        };
        let mut hardware = super::runtime::Hardware::new_boxed(
            self.device,
            self.cap,
            region,
            &parsed,
            format,
            identity,
        )?;
        hardware.bind_sources(&input.firmware, input.pnvm.as_ref())?;
        let interface = Device::initialize(hardware, &parsed, &input.firmware.bytes).await?;
        // Retain this SAME live Device before registration/pump publication.
        state.interface = Some(interface.clone());
        interface.start_pumps()?;
        narf_wireless::registry::register(interface);
        self.phase
            .store(ProvisionState::Ready as u8, Ordering::Release);
        Ok(())
    }
    async fn start_mvm(
        &self,
        state: &mut State,
        authority: &Cap<FirmwareRegistry, Read>,
        candidates: &[String],
    ) -> Result<(), &'static str> {
        let region = state.discovery.ok_or("MVM discovered mapping absent")?;
        let profile = state.gen2.ok_or("MVM discovered identity absent")?;
        let expected = alloc::format!("iwlwifi/{}-77.ucode", profile.prefix);
        if candidates != [expected.clone()] {
            return Err("MVM executable source differs from discovered profile");
        }
        let firmware = crate::firmware_asset::load(authority, &expected, 16 * 1024 * 1024, false)
            .map_err(|_| "MVM exact API77 firmware unavailable")?;
        let parsed =
            super::parse_ucode(&firmware.bytes).map_err(|_| "invalid exact MVM firmware")?;
        if super::gen2_profile::firmware_api(&parsed) != 77 || !firmware.current() {
            return Err("MVM selected API/source incompatible");
        }
        use super::transport::IwlMmio;
        let mut io = super::IwlMmioImpl::new(region, self.cap);
        if super::gen2_profile::select(
            self.device.id.device,
            io.read(super::regs::CSR_HW_REV),
            io.read(0x9c),
        )
        .ok()
            != Some(profile)
        {
            return Err("MVM discovered identity changed");
        }
        // CSME link sharing: a device CSME keeps stays parked, so its start
        // is retried (mei.rs `wait_for_owner`).
        alloc::boxed::Box::pin(super::mei::before_start(self.device.addr)).await?;
        self.phase
            .store(ProvisionState::Starting as u8, Ordering::Release);
        let _attempt = Attempt(self);
        let mut hardware = super::runtime::Hardware::new_boxed(
            self.device,
            self.cap,
            region,
            &parsed,
            CompletionFormat::Qu,
            None,
        )?;
        hardware.bind_sources(&firmware, None)?;
        let interface = super::mvm_device::Device::initialize(hardware, firmware).await?;
        state.mvm = Some(interface.clone());
        state.interface = Some(interface.clone());
        interface.start_pumps()?;
        self.phase
            .store(ProvisionState::Ready as u8, Ordering::Release);
        Ok(())
    }
}
struct Attempt<'a>(&'a Owner);
impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if self.0.phase() == ProvisionState::Starting {
            self.0.fail();
        }
    }
}
struct Inputs {
    firmware: crate::firmware_asset::Asset,
    pnvm: Option<crate::firmware_asset::Asset>,
}
fn resolve(
    authority: &Cap<FirmwareRegistry, Read>,
    candidates: &[String],
) -> Result<Inputs, &'static str> {
    for name in candidates {
        let firmware = match crate::firmware_asset::load(authority, name, 16 * 1024 * 1024, false) {
            Ok(asset) => asset,
            Err(FirmwareError::NotFound) => continue,
            Err(_) => return Err("Intel firmware source authority/extent failed"),
        };
        let parsed = super::parse_ucode(&firmware.bytes).map_err(|_| "invalid Intel firmware")?;
        let pnvm = if parsed.api.pnvm.is_none() {
            if let Some((prefix, _)) = name.rsplit_once('-') {
                let name = alloc::format!("{prefix}.pnvm");
                match crate::firmware_asset::load(authority, &name, 16 * 1024 * 1024, false) {
                    Ok(asset) => Some(asset),
                    Err(FirmwareError::NotFound) => None,
                    Err(_) => return Err("Intel PNVM source authority/extent failed"),
                }
            } else {
                None
            }
        } else {
            None
        };
        return Ok(Inputs { firmware, pnvm });
    }
    Err("Intel firmware not staged; parked owner retained")
}
static NATIVE: IrqSafeSpinLock<Option<Arc<Owner>>> = IrqSafeSpinLock::new(None);
pub(super) fn retain(
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
    chip: ChipConfig,
) -> Arc<Owner> {
    let owner = Arc::new(Owner::new(device, cap, chip));
    *NATIVE.lock() = Some(owner.clone());
    owner
}
pub(super) async fn drive_scheduled<Step, StepFut, Wait, WaitFut>(
    max_attempts: usize,
    mut phase: impl FnMut() -> ProvisionState,
    mut step: Step,
    mut wait: Wait,
) -> Result<(), &'static str>
where
    Step: FnMut() -> StepFut,
    StepFut: core::future::Future<Output = Result<(), &'static str>>,
    Wait: FnMut() -> WaitFut,
    WaitFut: core::future::Future<Output = ()>,
{
    let mut last_err = "Intel firmware not staged; parked owner retained";
    for attempt in 0..max_attempts {
        if attempt > 0 {
            wait().await;
        }
        match step().await {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = err;
                if !matches!(phase(), ProvisionState::Parking | ProvisionState::Parked) {
                    return Err(err);
                }
            }
        }
    }
    Err(last_err)
}
#[inline(never)]
pub(super) fn schedule(owner: Arc<Owner>) {
    // Keep the large startup future out of the PCI probe's stack frame.
    // The scheduler then retains only this pinned heap owner by value.
    narf_scheduler::spawn(alloc::boxed::Box::pin(async move {
        let phase_owner = owner.clone();
        let retry_owner = owner.clone();
        if let Err(reason) = drive_scheduled(
            120,
            || phase_owner.phase(),
            || {
                let owner = retry_owner.clone();
                async move {
                    // `iwl_op_mode_mvm_start` with `trans->csme_own`: the
                    // device registers when SAP connects or CSME hands it
                    // over (`sap_connected_wk`); no attempt is consumed
                    // while CSME keeps it.
                    loop {
                        match owner.provision().await {
                            Err(super::mei::NOT_OWNER)
                                if owner.phase() == ProvisionState::Parked =>
                            {
                                super::mei::wait_for_owner().await
                            }
                            result => return result,
                        }
                    }
                }
            },
            || narf_time::sleep_cycles(narf_time::wall::ns_to_cycles(500_000_000)),
        )
        .await
        {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "iwlwifi: retained startup: {}",
                reason
            );
        }
    }));
}
/// Retry newly staged inputs before firmware/runtime startup; Sc identity-only
/// discovery retains the same mapping with bus mastering disabled.
pub async fn provision() -> Result<(), &'static str> {
    let owner = NATIVE
        .lock()
        .clone()
        .ok_or("no retained Intel native startup")?;
    owner.provision().await
}
pub fn provision_state() -> Option<ProvisionState> {
    Some(NATIVE.lock().as_ref()?.phase())
}
/// Read-only live Gen2 firmware geometry. These opaque FIFO sizes do not
/// supply transmit, calibration or DMA mapping authority.
pub async fn gen2_shared_memory_configuration() -> Result<super::Gen2SharedMemory, &'static str> {
    let startup = NATIVE.lock().clone().ok_or("Intel native binding absent")?;
    if startup.phase() != ProvisionState::Ready {
        return Err("MVM native firmware not configured");
    }
    let device = startup
        .state
        .lock()
        .await
        .mvm
        .clone()
        .ok_or("native Intel binding is not Gen2")?;
    device.shared_memory().await
}
/// Metadata for an externally measured signed active-scan program. The
/// exact ordered channel list is included in the firmware/platform binding.
pub async fn gen2_scan_transmit_power_request(
    channels: &[u8],
) -> Result<super::Gen2TransmitPowerRequest, &'static str> {
    let startup = NATIVE.lock().clone().ok_or("Intel native binding absent")?;
    if startup.phase() != ProvisionState::Ready {
        return Err("MVM native firmware not configured");
    }
    let device = startup
        .state
        .lock()
        .await
        .mvm
        .clone()
        .ok_or("native Intel binding is not Gen2")?;
    device.scan_power_request(channels).await
}
/// Current physical/firmware/SMBIOS binding for an externally measured signed
/// input. This metadata supplies no calibration, transmit or station grant.
pub async fn gen2_transmit_power_request() -> Result<super::Gen2TransmitPowerRequest, &'static str>
{
    let startup = NATIVE.lock().clone().ok_or("Intel native binding absent")?;
    if startup.phase() != ProvisionState::Ready {
        return Err("MVM native firmware not configured");
    }
    let device = startup
        .state
        .lock()
        .await
        .mvm
        .clone()
        .ok_or("native Intel binding is not Gen2")?;
    device.power_request().await
}
/// Actual retained physical/firmware/platform binding for the distinct
/// legacy20 AP emission program. No measurement, role or TX grant is made.
pub async fn gen2_ap_transmit_power_request(
) -> Result<super::Gen2TransmitPowerRequest, &'static str> {
    let startup = NATIVE.lock().clone().ok_or("Intel native binding absent")?;
    if startup.phase() != ProvisionState::Ready {
        return Err("MVM native firmware not configured");
    }
    let device = startup
        .state
        .lock()
        .await
        .mvm
        .clone()
        .ok_or("native Intel binding is not Gen2")?;
    device.ap_power_request().await
}
/// Exact source/physical-MAC/channel/P2P DeviceID binding for tag9 GO.
/// Metadata makes no measurement, role, native NoA or transmit grant.
pub async fn gen2_go_transmit_power_request(
    device: [u8; 6],
    frequency_mhz: u32,
) -> Result<super::Gen2TransmitPowerRequest, &'static str> {
    let startup = NATIVE.lock().clone().ok_or("Intel native binding absent")?;
    if startup.phase() != ProvisionState::Ready {
        return Err("MVM native firmware not configured");
    }
    let owner = startup
        .state
        .lock()
        .await
        .mvm
        .clone()
        .ok_or("native Intel binding is not Gen2")?;
    owner.go_power_request(device, frequency_mhz).await
}
/// Exact tag10 physical/RF/firmware/NVM/platform and observed GO/client IE
/// program proposal. Metadata creates no measurement, role or packet grant.
pub async fn gen2_client_transmit_power_request(
    bssid: [u8; 6],
    ssid: &[u8],
    frequency_mhz: u32,
    request_ies: &[u8],
) -> Result<super::Gen2TransmitPowerRequest, &'static str> {
    let startup = NATIVE.lock().clone().ok_or("Intel native binding absent")?;
    if startup.phase() != ProvisionState::Ready {
        return Err("MVM native firmware not configured");
    }
    let device = startup
        .state
        .lock()
        .await
        .mvm
        .clone()
        .ok_or("native Intel binding is not Gen2")?;
    device
        .client_power_request(bssid, ssid, frequency_mhz, request_ies)
        .await
}
/// Exact native radio/platform, proposed control MAC and channel binding
/// for tag8. This returns metadata and grants no child, RF or measurement.
pub async fn gen2_p2p_transmit_power_request(
    own: [u8; 6],
    frequency_mhz: u32,
) -> Result<super::Gen2TransmitPowerRequest, &'static str> {
    let startup = NATIVE.lock().clone().ok_or("Intel native binding absent")?;
    if startup.phase() != ProvisionState::Ready {
        return Err("MVM native firmware not configured");
    }
    let device = startup
        .state
        .lock()
        .await
        .mvm
        .clone()
        .ok_or("native Intel binding is not Gen2")?;
    device.p2p_power_request(own, frequency_mhz).await
}
/// Metadata for the distinct legacy-management + WMM/HT20/SISO emitting
/// program. The returned binding and filename do not supply measured limits.
pub async fn gen2_ht20_transmit_power_request(
) -> Result<super::Gen2TransmitPowerRequest, &'static str> {
    let startup = NATIVE.lock().clone().ok_or("Intel native binding absent")?;
    if startup.phase() != ProvisionState::Ready {
        return Err("MVM native firmware not configured");
    }
    let device = startup
        .state
        .lock()
        .await
        .mvm
        .clone()
        .ok_or("native Intel binding is not Gen2")?;
    device.ht20_power_request().await
}

/// Metadata for firmware-managed BE aggregation and recipient Block Ack.
/// Tag3 is a separate externally measured program; tag2 cannot authorize it.
pub async fn gen2_ba_transmit_power_request(
) -> Result<super::Gen2TransmitPowerRequest, &'static str> {
    let startup = NATIVE.lock().clone().ok_or("Intel native binding absent")?;
    if startup.phase() != ProvisionState::Ready {
        return Err("MVM native firmware not configured");
    }
    let device = startup
        .state
        .lock()
        .await
        .mvm
        .clone()
        .ok_or("native Intel binding is not Gen2")?;
    device.ba_power_request().await
}

/// Metadata only for tag4 nested recipient A-MSDU-in-A-MPDU/control power.
/// The optional record must be externally signed/measured for this identity.
pub async fn gen2_nested_ba_transmit_power_request(
) -> Result<super::Gen2TransmitPowerRequest, &'static str> {
    let startup = NATIVE.lock().clone().ok_or("Intel native binding absent")?;
    if startup.phase() != ProvisionState::Ready {
        return Err("MVM native firmware not configured");
    }
    let device = startup
        .state
        .lock()
        .await
        .mvm
        .clone()
        .ok_or("native Intel binding is not Gen2")?;
    device.nested_ba_power_request().await
}

#[cfg(feature = "kernel-test")]
#[path = "bootstrap_tests.rs"]
mod tests;
