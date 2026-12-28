// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtlwifi/. See LICENSES.md.

//! Private retained RTL8188EE/RTL8821AE/RTL8192EE/RTL8192CE/RTL8723BE LLT/descriptor
//! continuation, with PCI BME off.
use super::{
    firmware_native::PciIo,
    firmware_transport::{Owner, PacketIo},
    prepare::{Error, Memory, Prepared},
};
use crate::platform::io::DmaBuffer;
use alloc::sync::Arc;

#[derive(Debug)]
pub(super) struct Coherent(DmaBuffer);
fn device_barrier() {
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    #[cfg(target_arch = "aarch64")]
    // SAFETY: device ownership crosses the outer-shareable domain on ARM.
    unsafe {
        core::arch::asm!("dmb osh", options(nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "aarch64"))]
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
// SAFETY: each private coherent allocation has a distinct device extent and
// CPU mapping. The generic outer owner retains published buffers on all error
// and Drop paths; sync performs cache maintenance plus device ordering.
unsafe impl Memory for Coherent {
    fn address(&self) -> u64 {
        self.0.dma_addr().raw()
    }
    fn len(&self) -> usize {
        self.0.len()
    }
    fn write32(&mut self, offset: usize, value: u32) -> Result<(), Error> {
        if offset & 3 != 0 || offset.checked_add(4).is_none_or(|end| end > self.0.len()) {
            return Err(Error::Address);
        }
        // SAFETY: exclusively owned coherent CPU mapping; complete aligned
        // dword extent validated above. Device addresses are never CPU pointers.
        unsafe {
            self.0
                .cpu_mut_ptr_at::<u32>(offset as u64)
                .write_volatile(value.to_le());
        }
        Ok(())
    }
    fn read32(&self, offset: usize) -> Result<u32, Error> {
        if offset & 3 != 0 || offset.checked_add(4).is_none_or(|end| end > self.0.len()) {
            return Err(Error::Address);
        }
        // SAFETY: complete aligned extent in this retained coherent CPU map.
        Ok(u32::from_le(unsafe {
            self.0.cpu_ptr_at::<u32>(offset as u64).read_volatile()
        }))
    }
    fn write_bytes(&mut self, offset: usize, bytes: &[u8]) -> Result<(), Error> {
        if offset
            .checked_add(bytes.len())
            .is_none_or(|end| end > self.0.len())
        {
            return Err(Error::Address);
        }
        for (index, value) in bytes.iter().copied().enumerate() {
            // SAFETY: bounded exclusively owned CPU mapping; no DMA address cast.
            unsafe {
                self.0
                    .cpu_mut_ptr_at::<u8>((offset + index) as u64)
                    .write_volatile(value)
            };
        }
        Ok(())
    }
    fn read_bytes(&self, offset: usize, bytes: &mut [u8]) -> Result<(), Error> {
        if offset
            .checked_add(bytes.len())
            .is_none_or(|end| end > self.0.len())
        {
            return Err(Error::Address);
        }
        for (index, value) in bytes.iter_mut().enumerate() {
            // SAFETY: bounded retained CPU mapping, after native device barrier.
            *value = unsafe {
                self.0
                    .cpu_ptr_at::<u8>((offset + index) as u64)
                    .read_volatile()
            };
        }
        Ok(())
    }
    fn sync(&self) {
        self.0.sync(0, self.0.len());
        device_barrier();
    }
}
pub(super) type NativePrepared = Prepared<PacketIo<PciIo>, Coherent>;

impl super::prepare::packet::Port for PacketIo<PciIo> {
    async fn prepare_rtl8723ae_aspm(&self, enabled: bool) -> Result<(), Error> {
        self.require_ae_aspm_profile().map_err(Error::Access)?;
        super::aspm::configure_for(self, super::aspm::Profile::Rtl8723ae, enabled)
            .await
            .map_err(Error::Access)
    }
    fn bind_rtl8821ae_coex(
        &self,
        base: Arc<super::rtl8821ae::envelope::Calibration>,
        factory: &super::efuse::Factory,
        permission: super::rtl8821ae::envelope::Permission,
        bt: super::rtl8821ae::coex_program::BtIdentity,
    ) -> Result<Option<Arc<super::rtl8821ae::coex_program::Program>>, Error> {
        self.bind_8821_program(base, factory, permission, bt)
    }
    fn rtl8821ae_coex_request(&self) -> Option<super::rtl8821ae::coex_program::Request> {
        self.request_8821_program()
    }
    fn terminal_park(&self) -> Option<super::prepare::packet::TerminalPark> {
        self.terminal_8821()
    }
    fn publication(&self) -> Result<super::prepare::packet::Publication, Error> {
        let original = self
            .with_io(|io| Ok(io.publication()))
            .map_err(Error::Access)?;
        Ok(self.guard_8821_publication(original))
    }
    type Buffer = Coherent;
    fn authority<T>(
        &self,
        active: bool,
        operation: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.with_io(|io| io.packet_authority(active, operation))?
    }
    fn allocate_packet(&self, bytes: usize) -> Result<Coherent, Error> {
        Ok(Coherent(self.with_io(|io| io.allocate_dma(bytes))?))
    }
    fn master(&self, enabled: bool) -> Result<(), Error> {
        self.with_effect_io(|io| io.packet_master(enabled))?;
        Ok(())
    }
    fn kick(&self, queue_bit: u16) -> Result<(), Error> {
        self.with_effect_io(|io| io.packet_kick(queue_bit))?;
        Ok(())
    }
}

impl super::aspm::Port for PacketIo<PciIo> {}
impl super::aspm::PolicyPort for PacketIo<PciIo> {
    fn desired(&self, enabled: bool) -> Result<Option<u16>, super::firmware_transport::Error> {
        self.require_ae_aspm_profile()?;
        self.with_effect_io(|io| super::aspm::PolicyPort::desired(io, enabled))
    }
    fn control(&self, desired: u16) -> Result<(), super::firmware_transport::Error> {
        self.require_ae_aspm_profile()?;
        self.with_effect_io(|io| super::aspm::PolicyPort::control(io, desired))
    }
    fn prepared(&self) -> &core::sync::atomic::AtomicBool {
        self.original_aspm_receipt()
    }
}

/// Consume the sole successful firmware owner's native continuation claim
/// before allocation. DMA addresses are allocated under that same live PCI
/// authority; no independently reconstructed BAR or device can be substituted.
/// Dropping/failing this call never makes the claim available to another owner.
pub(super) fn allocate(owner: Arc<Owner<PciIo>>, depth: usize) -> Result<NativePrepared, Error> {
    let chip = super::prepare::Chip::from_device(owner.device_id()).ok_or(Error::State)?;
    if chip == super::prepare::Chip::Rtl8192ee {
        return allocate_rtl8192ee(owner);
    }
    let port = owner.claim_packet_io()?;
    let mut blocks = alloc::vec::Vec::new();
    // Collect the exact allocation shape before moving the unique port into
    // Prepared. The shared builder validates addresses/extents/overlap anew.
    if !(4..=256).contains(&depth) || !depth.is_power_of_two() {
        return Err(Error::Geometry);
    }
    blocks
        .try_reserve_exact(depth + 8)
        .map_err(|_| Error::Memory)?;
    for bytes in core::iter::repeat_n(depth * 64, 7)
        .chain(core::iter::once(depth * 32))
        // Each RX slot must hold Linux's 9100-byte rxbuffersize; the shared
        // builder rejects a shorter block (`prepare::RX_BUFFER`).
        .chain(core::iter::repeat_n(super::prepare::RX_BUFFER, depth))
    {
        blocks.push(Coherent(port.with_io(|io| io.allocate_dma(bytes))?));
    }
    let mut blocks = blocks.into_iter();
    Prepared::allocate_for(chip, port, depth, |_| blocks.next().ok_or(Error::Memory))
}

/// RTL8192EE two-ring shape (`prepare::packet::ee92::blocks`): Linux's
/// fixed `TX_DESC_NUM_92E`/`RTL_PCI_MAX_RX_COUNT` counts, which `init_mac`
/// programs, replace the caller's linked-ring depth.
fn allocate_rtl8192ee(owner: Arc<Owner<PciIo>>) -> Result<NativePrepared, Error> {
    use super::prepare::packet::ee92;
    let port = owner.claim_packet_io()?;
    let mut blocks = alloc::vec::Vec::new();
    blocks
        .try_reserve_exact(ee92::DEPTH + 15)
        .map_err(|_| Error::Memory)?;
    for bytes in ee92::blocks() {
        blocks.push(Coherent(port.with_io(|io| io.allocate_dma(bytes))?));
    }
    let mut blocks = blocks.into_iter();
    Prepared::allocate_rtl8192ee(port, |_| blocks.next().ok_or(Error::Memory))
}

pub(super) type Retained = crate::platform::lib::mutex::Mutex<Option<NativePrepared>>;

/// The controller and diagnostic interface share this storage before the
/// worker starts. Place all resources there before the first BAR publication;
/// cancellation releases the async guard while retaining the terminal owner.
pub(super) use super::prepare::retain_and_prepare as prepare_retained;

/// RTL8821AE retained continuation to an admitted 2.4 GHz station owner:
/// registry firmware (`rtl8821aefw_29.bin`, then `rtl8821aefw.bin`), the
/// one-shot packet claim, DMA32 rings, the exact 8821AE LLT, the parked
/// MAC/BB/RF hardware init, then the channel from the signed per-board
/// `NAPC` envelope under current host policy, the operational MAC (boards
/// with the BT function strapped on are refused) and the staged envelope
/// the station re-proves at every publication. Packet DMA, CR gates and
/// IRQs stay closed until the station service starts.
pub(super) async fn prepare_rtl8821ae(
    firmware: Arc<Owner<PciIo>>,
    retained: Arc<Retained>,
    factory: Arc<super::efuse::Factory>,
    channel: u8,
) -> Result<(), Error> {
    if !super::rtl8821ae::envelope::station_channel(channel)
        || firmware.device_id() != super::regs::RTL_DEV_8821AE
    {
        return Err(Error::State);
    }
    if firmware.status().stage == super::firmware_transport::Stage::Detected {
        crate::future_heap::build(|| firmware.initialize_registered()).await?;
        let prepared = allocate(firmware, 128)?;
        crate::future_heap::build(|| prepare_retained(&retained, prepared)).await?;
        let mut storage = retained.lock().await;
        storage
            .as_mut()
            .ok_or(Error::State)?
            .configure_rtl8821ae(&factory)
            .await?;
    } else if firmware.status().stage != super::firmware_transport::Stage::Ready {
        return Err(Error::State);
    }
    let mut storage = retained.lock().await;
    let prepared = storage.as_mut().ok_or(Error::State)?;
    if prepared.phase() == super::prepare::Phase::MacConfigured && prepared.station_transmit_ready()
    {
        return Ok(());
    }
    let domain = crate::platform::regdb::ensure_domain()
        .map_err(|_| Error::Power(super::channel_power::Error::Policy))?;
    admit_rtl8821ae(prepared, &factory, &domain, channel).await
}

/// RadioConfigured/ChannelConfigured → MacConfigured with a staged `NAPC`
/// envelope; a MacConfigured owner without one only stages it. Shared by
/// native provisioning and the interface's readiness path.
pub(super) async fn admit_rtl8821ae<I: super::firmware_transport::Io, M: Memory>(
    prepared: &mut Prepared<I, M>,
    factory: &super::efuse::Factory,
    domain: &narf_wireless::reg::RegulatoryDomain,
    channel: u8,
) -> Result<(), Error> {
    use super::prepare::Phase;
    let calibration =
        super::rtl8821ae::envelope::Calibration::load_registered(factory).map_err(Error::Power)?;
    if matches!(
        prepared.phase(),
        Phase::RadioConfigured | Phase::ChannelConfigured
    ) {
        let permission = calibration
            .permission(domain, channel)
            .map_err(Error::Power)?;
        prepared.configure_rtl8821ae_channel(permission).await?;
        prepared.configure_rtl8821ae_mac(factory)?;
    }
    if prepared.phase() != Phase::MacConfigured {
        return Err(Error::State);
    }
    if prepared.station_calibration_present() {
        return Ok(());
    }
    prepared
        .stage_rtl8821ae_calibration(calibration, domain)
        .map_err(|_| Error::Power(super::channel_power::Error::Policy))
}
/// RTL8192EE retained continuation to an admitted 2.4 GHz station owner,
/// as [`prepare_rtl8821ae`]: registry firmware (`rtl8192eefw.bin`), the
/// one-shot packet claim, the 8192EE BD/descriptor rings with
/// `_rtl92ee_init_mac` (DMA-hang check, LLT, ring bases), the parked
/// `rtl92ee_hw_init` radio (`configure_rtl8192ee`: BT-coexist boards and
/// maps without TX power refused before any table write), then the channel
/// from the signed per-board `N92E` envelope under current host policy,
/// the operational MAC and the staged envelope the station re-proves at
/// every publication. Packet DMA, CR gates and IRQs stay closed until the
/// station service starts.
pub(super) async fn prepare_rtl8192ee(
    firmware: Arc<Owner<PciIo>>,
    retained: Arc<Retained>,
    factory: Arc<super::efuse::Factory>,
    channel: u8,
) -> Result<(), Error> {
    if !(1..=11).contains(&channel) || firmware.device_id() != super::regs::RTL_DEV_8192EE {
        return Err(Error::State);
    }
    if firmware.status().stage == super::firmware_transport::Stage::Detected {
        firmware.initialize_registered().await?;
        let prepared = allocate(firmware, 128)?;
        prepare_retained(&retained, prepared).await?;
        let mut storage = retained.lock().await;
        storage
            .as_mut()
            .ok_or(Error::State)?
            .configure_rtl8192ee(&factory)
            .await?;
    } else if firmware.status().stage != super::firmware_transport::Stage::Ready {
        return Err(Error::State);
    }
    let mut storage = retained.lock().await;
    let prepared = storage.as_mut().ok_or(Error::State)?;
    if prepared.phase() == super::prepare::Phase::MacConfigured && prepared.station_transmit_ready()
    {
        return Ok(());
    }
    let domain = crate::platform::regdb::ensure_domain()
        .map_err(|_| Error::Power(super::channel_power::Error::Policy))?;
    admit_rtl8192ee(prepared, &factory, &domain, channel).await
}

/// RTL8192CE / RTL8188CE retained continuation to an admitted 2.4 GHz
/// station owner, as [`prepare_rtl8192ee`]: registry firmware (the image
/// `rtl92c_init_sw_vars` selects for the measured version), the one-shot
/// packet claim, the 92C linked rings with `_rtl92ce_llt_table_init` and
/// the remaining `_rtl92ce_init_mac` (`prepare`), the parked
/// `rtl92ce_hw_init` radio (`configure_rtl8192ce`: test chips, 1T2R
/// bondings, unprovisioned maps, BT-coexist boards and a MAC other than the
/// factory identity refused before any table write), then the channel from
/// the signed per-board `N92C` envelope (probed device + measured RF type)
/// under current host policy, the operational MAC and the staged envelope
/// the station re-proves at every publication. Packet DMA, CR gates and
/// IRQs stay closed until the station service starts.
pub(super) async fn prepare_rtl8192ce(
    firmware: Arc<Owner<PciIo>>,
    retained: Arc<Retained>,
    factory: Arc<super::efuse::Factory>,
    channel: u8,
) -> Result<(), Error> {
    let device = firmware.device_id();
    if !(1..=11).contains(&channel) || !super::rtl8192ce::is_8192ce(device) {
        return Err(Error::State);
    }
    if firmware.status().stage == super::firmware_transport::Stage::Detected {
        firmware.initialize_registered().await?;
        let prepared = allocate(firmware, 128)?;
        prepare_retained(&retained, prepared).await?;
        let mut storage = retained.lock().await;
        storage
            .as_mut()
            .ok_or(Error::State)?
            .configure_rtl8192ce(&factory, device)
            .await?;
    } else if firmware.status().stage != super::firmware_transport::Stage::Ready {
        return Err(Error::State);
    }
    let mut storage = retained.lock().await;
    let prepared = storage.as_mut().ok_or(Error::State)?;
    if prepared.phase() == super::prepare::Phase::MacConfigured && prepared.station_transmit_ready()
    {
        return Ok(());
    }
    let domain = crate::platform::regdb::ensure_domain()
        .map_err(|_| Error::Power(super::channel_power::Error::Policy))?;
    admit_rtl8192ce(prepared, &factory, &domain, channel).await
}

/// RadioConfigured/ChannelConfigured → MacConfigured with a staged `N92C`
/// envelope (20 MHz permission on `channel`) for the owner's probed device
/// and measured RF type; a MacConfigured owner without one only stages it.
/// Shared by native provisioning and the interface's readiness path.
pub(super) async fn admit_rtl8192ce<I: super::firmware_transport::Io, M: Memory>(
    prepared: &mut Prepared<I, M>,
    factory: &super::efuse::Factory,
    domain: &narf_wireless::reg::RegulatoryDomain,
    channel: u8,
) -> Result<(), Error> {
    use super::prepare::Phase;
    let (device, rf) = prepared.rtl8192ce_binding().ok_or(Error::State)?;
    let calibration = super::rtl8192ce::envelope::Calibration::load_registered(factory, device, rf)
        .map_err(Error::Power)?;
    if matches!(
        prepared.phase(),
        Phase::RadioConfigured | Phase::ChannelConfigured
    ) {
        let permission = calibration
            .permission(domain, channel)
            .map_err(Error::Power)?;
        prepared.configure_rtl8192ce_channel(permission).await?;
        prepared.configure_rtl8192ce_mac(factory)?;
    }
    if prepared.phase() != Phase::MacConfigured {
        return Err(Error::State);
    }
    if prepared.station_calibration_present() {
        return Ok(());
    }
    prepared
        .stage_rtl8192ce_calibration(calibration, domain)
        .map_err(|_| Error::Power(super::channel_power::Error::Policy))
}

/// RTL8723BE retained continuation to an admitted 2.4 GHz station owner:
/// the physical EFUSE package byte (`_rtl8723be_read_package_type`, 0 after
/// a read timeout, read before the firmware run as Linux's
/// `rtl8723be_read_eeprom_info` does), registry firmware
/// (`rtl8723befw_36.bin`, then `rtl8723befw.bin`), the one-shot packet
/// claim, the coexistence owner bound from the measured
/// `rtl8723be_read_bt_coexist_info_from_hwpg` facts (`btc_init_variables`),
/// the 8723BE linked rings with `_rtl8723be_llt_table_init` and the
/// `_rtl8723be_init_mac` remainder (`prepare`), the parked
/// `rtl8723be_hw_init` radio (`configure_rtl8723be`), then the channel from
/// the signed per-board `NAPC` envelope under current host policy, the
/// operational MAC and the staged envelope the station re-proves at every
/// publication. Packet DMA, CR gates and IRQs stay closed until the
/// station service starts.
pub(super) async fn prepare_rtl8723be(
    firmware: Arc<Owner<PciIo>>,
    retained: Arc<Retained>,
    factory: Arc<super::efuse::Factory>,
    channel: u8,
) -> Result<(), Error> {
    if !(1..=11).contains(&channel) || firmware.device_id() != super::regs::RTL_DEV_8723BE {
        return Err(Error::State);
    }
    if firmware.status().stage == super::firmware_transport::Stage::Detected {
        let package = firmware
            .native()
            .read_efuse_physical(super::rtl8723be::adapter::EFUSE_PACKAGE_ADDR)
            .map_err(Error::Access)?
            .unwrap_or(0);
        firmware.initialize_registered().await?;
        let mut prepared = allocate(firmware, 128)?;
        prepared.bind_rtl8723be_coex_measured(&factory, package)?;
        prepare_retained(&retained, prepared).await?;
        let mut storage = retained.lock().await;
        storage
            .as_mut()
            .ok_or(Error::State)?
            .configure_rtl8723be(&factory, package)
            .await?;
    } else if firmware.status().stage != super::firmware_transport::Stage::Ready {
        return Err(Error::State);
    }
    let mut storage = retained.lock().await;
    let prepared = storage.as_mut().ok_or(Error::State)?;
    if prepared.phase() == super::prepare::Phase::MacConfigured && prepared.station_transmit_ready()
    {
        return Ok(());
    }
    let domain = crate::platform::regdb::ensure_domain()
        .map_err(|_| Error::Power(super::channel_power::Error::Policy))?;
    admit_rtl8723be(prepared, &factory, &domain, channel).await
}

/// RadioConfigured/ChannelConfigured → MacConfigured with a staged `NAPC`
/// envelope (20 MHz grant on `channel`); a MacConfigured owner without one
/// only stages it. Shared by native provisioning and the interface's
/// readiness path.
pub(super) async fn admit_rtl8723be<I: super::firmware_transport::Io, M: Memory>(
    prepared: &mut Prepared<I, M>,
    factory: &super::efuse::Factory,
    domain: &narf_wireless::reg::RegulatoryDomain,
    channel: u8,
) -> Result<(), Error> {
    use super::prepare::Phase;
    let calibration =
        super::rtl8723be::envelope::Calibration::load_registered(factory).map_err(Error::Power)?;
    if matches!(
        prepared.phase(),
        Phase::RadioConfigured | Phase::ChannelConfigured
    ) {
        prepared
            .configure_rtl8723be_channel(
                &calibration,
                domain,
                super::rtl8723be::envelope::Operating::twenty(channel),
            )
            .await?;
        prepared.configure_rtl8723be_mac(factory)?;
    }
    if prepared.phase() != Phase::MacConfigured {
        return Err(Error::State);
    }
    if prepared.station_calibration_present() {
        return Ok(());
    }
    prepared
        .stage_rtl8723be_calibration(calibration, domain)
        .map_err(|_| Error::Power(super::channel_power::Error::Policy))
}

/// RadioConfigured/ChannelConfigured → MacConfigured with a staged `N92E`
/// envelope (20 MHz permission on `channel`); a MacConfigured owner
/// without one only stages it. Shared by native provisioning and the
/// interface's readiness path.
pub(super) async fn admit_rtl8192ee<I: super::firmware_transport::Io, M: Memory>(
    prepared: &mut Prepared<I, M>,
    factory: &super::efuse::Factory,
    domain: &narf_wireless::reg::RegulatoryDomain,
    channel: u8,
) -> Result<(), Error> {
    use super::prepare::Phase;
    let calibration =
        super::rtl8192ee::envelope::Calibration::load_registered(factory).map_err(Error::Power)?;
    if matches!(
        prepared.phase(),
        Phase::RadioConfigured | Phase::ChannelConfigured
    ) {
        let permission = calibration
            .permission(domain, channel)
            .map_err(Error::Power)?;
        prepared.configure_rtl8192ee_channel(permission).await?;
        prepared.configure_rtl8192ee_mac(factory)?;
    }
    if prepared.phase() != Phase::MacConfigured {
        return Err(Error::State);
    }
    if prepared.station_calibration_present() {
        return Ok(());
    }
    prepared
        .stage_rtl8192ee_calibration(calibration, domain)
        .map_err(|_| Error::Power(super::channel_power::Error::Policy))
}

/// RTL8192DE retained continuation to an admitted station owner:
/// registry firmware (`rtl8192defw.bin`), the one-shot packet claim,
/// DMA32 rings, the mode-dependent LLT (the mode is bound from the PROM
/// before the prepare runs), the `rtl92de_hw_init` tail, then the channel
/// from the signed per-board `N92D` envelope under current host policy,
/// the operational MAC and the staged envelope the station re-proves at
/// every publication. Packet DMA, CR gates and IRQs stay closed until
/// the station service starts. The admitted channel is the
/// [`super::rtl8192de::native_channel`] gate for the function's mode and
/// bandset: a dual-dual MAC0 function (5 GHz bandset) admits the 5 GHz
/// plan, a dual-dual MAC1 function admits 2.4 GHz channels 1-11, and a
/// cross-band request is refused before any hardware is touched (the
/// hardware channel switch silently no-ops on a band mismatch, so the
/// gate is what refuses it).
pub(super) async fn prepare_rtl8192de(
    firmware: Arc<Owner<PciIo>>,
    retained: Arc<Retained>,
    factory: Arc<super::efuse::Factory>,
    channel: u8,
) -> Result<(), Error> {
    if firmware.device_id() != super::regs::RTL_DEV_8192DE {
        return Err(Error::State);
    }
    let interface_index = firmware.native().function().ok_or(Error::State)?;
    // Gate before any mutation: the mode comes from the PROM on first
    // bring-up and from the bound mode on a retained owner.
    let mode = match firmware.status().stage {
        super::firmware_transport::Stage::Detected => {
            super::rtl8192de::mode_from_prom(super::rtl8192de::Interface::Pci, &factory.logical)
                .ok_or(Error::State)?
        }
        super::firmware_transport::Stage::Ready => {
            let storage = retained.lock().await;
            storage
                .as_ref()
                .ok_or(Error::State)?
                .rtl8192de_mode()
                .ok_or(Error::State)?
        }
        _ => return Err(Error::State),
    };
    if !super::rtl8192de::native_channel(channel, mode, interface_index) {
        return Err(Error::State);
    }
    if firmware.status().stage == super::firmware_transport::Stage::Detected {
        let info = crate::future_heap::build(|| firmware.initialize_registered()).await?;
        let mut prepared = allocate(firmware, 128)?;
        prepared.bind_rtl8192de_mode(mode)?;
        prepared.bind_rtl8192de_firmware(info.version);
        crate::future_heap::build(|| prepare_retained(&retained, prepared)).await?;
        let mut storage = retained.lock().await;
        let prepared = storage.as_mut().ok_or(Error::State)?;
        crate::future_heap::build(|| prepared.configure_rtl8192de(&factory, interface_index))
            .await?;
    } else if firmware.status().stage != super::firmware_transport::Stage::Ready {
        return Err(Error::State);
    }
    let mut storage = retained.lock().await;
    let prepared = storage.as_mut().ok_or(Error::State)?;
    if prepared.phase() == super::prepare::Phase::MacConfigured && prepared.station_transmit_ready()
    {
        return Ok(());
    }
    let domain = crate::platform::regdb::ensure_domain()
        .map_err(|_| Error::Power(super::channel_power::Error::Policy))?;
    crate::future_heap::build(|| admit_rtl8192de(prepared, &factory, &domain, channel)).await
}

/// RadioConfigured/ChannelConfigured → MacConfigured with a staged `N92D`
/// envelope (20 MHz permission on `channel`) for the owner's probed device
/// and measured RF type; a MacConfigured owner without one only stages it.
/// The [`super::rtl8192de::native_channel`] gate runs first: a cross-band
/// request is refused before any calibration is loaded or any register is
/// written (the hardware channel switch silently no-ops on a band
/// mismatch). Shared by native provisioning and the interface's readiness path.
pub(super) async fn admit_rtl8192de<I: super::firmware_transport::Io, M: Memory>(
    prepared: &mut Prepared<I, M>,
    factory: &super::efuse::Factory,
    domain: &narf_wireless::reg::RegulatoryDomain,
    channel: u8,
) -> Result<(), Error> {
    use super::prepare::Phase;
    let mode = prepared.rtl8192de_mode().ok_or(Error::State)?;
    let interface_index = prepared
        .rtl8192de_radio()
        .ok_or(Error::State)?
        .interface_index;
    if !super::rtl8192de::native_channel(channel, mode, interface_index) {
        return Err(Error::State);
    }
    prepared.rtl8192de_binding().ok_or(Error::State)?;
    let calibration =
        super::rtl8192de::envelope::Calibration::load_registered(factory).map_err(Error::Power)?;
    if matches!(
        prepared.phase(),
        Phase::RadioConfigured | Phase::ChannelConfigured
    ) {
        let permission = calibration
            .permission(domain, channel)
            .map_err(Error::Power)?;
        prepared.configure_rtl8192de_channel(permission).await?;
        prepared.configure_rtl8192de_mac(factory)?;
    }
    if prepared.phase() != Phase::MacConfigured {
        return Err(Error::State);
    }
    if prepared.station_calibration_present() {
        return Ok(());
    }
    prepared
        .stage_rtl8192de_calibration(calibration, domain)
        .map_err(|_| Error::Power(super::channel_power::Error::Policy))
}
pub(super) async fn initialize_registered(
    firmware: Arc<Owner<PciIo>>,
    retained: Arc<Retained>,
    factory: Arc<super::efuse::Factory>,
) -> Result<(), Error> {
    // A dual-dual MAC0 function starts on 5 GHz (its Linux default
    // channel is 36); any other profile starts on channel 1. The
    // native entry refuses a cross-band default, so the probe asks
    // for the function's own band; an unreadable PROM falls back to
    // channel 1 and the entry refuses with `State` as before.
    let channel = if firmware.device_id() == super::regs::RTL_DEV_8192DE {
        firmware
            .native()
            .function()
            .and_then(|index| {
                super::rtl8192de::mode_from_prom(super::rtl8192de::Interface::Pci, &factory.logical)
                    .map(|mode| {
                        super::rtl8192de::sw_consequences(
                            mode,
                            super::rtl8192de::mode_info(mode, index).current_band,
                        )
                        .default_channel
                    })
            })
            .unwrap_or(1)
    } else {
        1
    };
    initialize_registered_on_channel(firmware, retained, factory, channel).await
}
pub(super) async fn initialize_registered_on_channel(
    firmware: Arc<Owner<PciIo>>,
    retained: Arc<Retained>,
    factory: Arc<super::efuse::Factory>,
    channel: u8,
) -> Result<(), Error> {
    if firmware.device_id() == super::regs::RTL_DEV_8723AE {
        // A readiness query only. The registered AE capsule alone can move
        // its original cold port through NAQR/NASR/rings/MAC. Never replay
        // cold/firmware/table setup or consume a generic packet claim here.
        if firmware.status().stage != super::firmware_transport::Stage::Ready {
            return Err(Error::State);
        }
        let storage = retained.lock().await;
        let owner = storage.as_ref().ok_or(Error::State)?;
        let domain = crate::platform::regdb::ensure_domain()
            .map_err(|_| Error::Power(super::channel_power::Error::Policy))?;
        return owner.rtl8723ae_ready(&factory, channel, &domain);
    }
    // RTL8821AE and RTL8192DE are dual-band (their own gates admit the
    // 5 GHz plan, 92DE per function bandset); every other profile stays on
    // 2.4 GHz channels 1-11.
    if firmware.device_id() == super::regs::RTL_DEV_8821AE {
        return crate::future_heap::build(move || {
            prepare_rtl8821ae(firmware, retained, factory, channel)
        })
        .await;
    }
    if firmware.device_id() == super::regs::RTL_DEV_8192DE {
        return crate::future_heap::build(move || {
            prepare_rtl8192de(firmware, retained, factory, channel)
        })
        .await;
    }
    if !(1..=11).contains(&channel) {
        return Err(Error::State);
    }
    if firmware.device_id() == super::regs::RTL_DEV_8192EE {
        return crate::future_heap::build(move || {
            prepare_rtl8192ee(firmware, retained, factory, channel)
        })
        .await;
    }
    if super::rtl8192ce::is_8192ce(firmware.device_id()) {
        return crate::future_heap::build(move || {
            prepare_rtl8192ce(firmware, retained, factory, channel)
        })
        .await;
    }
    if firmware.device_id() == super::regs::RTL_DEV_8723BE {
        return crate::future_heap::build(move || {
            prepare_rtl8723be(firmware, retained, factory, channel)
        })
        .await;
    }
    if firmware.device_id() != super::regs::RTL_DEV_8188EE {
        return Err(Error::State);
    }
    let profile = super::radio::Profile::from_factory(&factory).map_err(Error::Radio)?;
    if firmware.status().stage == super::firmware_transport::Stage::Detected {
        firmware.initialize_registered().await?;
        let prepared = allocate(firmware, 128)?;
        prepare_retained(&retained, prepared).await?;
        let mut storage = retained.lock().await;
        let prepared = storage.as_mut().ok_or(Error::State)?;
        crate::future_heap::build(|| prepared.configure_radio(profile)).await?;
    } else if firmware.status().stage != super::firmware_transport::Stage::Ready {
        return Err(Error::State);
    }
    let mut storage = retained.lock().await;
    let prepared = storage.as_mut().ok_or(Error::State)?;
    if prepared.phase() == super::prepare::Phase::MacConfigured && prepared.station_transmit_ready()
    {
        return Ok(());
    }
    let calibration =
        super::channel_power::Calibration::load_registered(&factory).map_err(Error::Power)?;
    let domain = crate::platform::regdb::ensure_domain()
        .map_err(|_| Error::Power(super::channel_power::Error::Policy))?;
    let permission = calibration
        .permission(&domain, channel)
        .map_err(Error::Power)?;
    if prepared.phase() == super::prepare::Phase::RadioConfigured {
        crate::future_heap::build(|| prepared.configure_channel(permission)).await?;
    }
    if prepared.phase() == super::prepare::Phase::ChannelConfigured {
        prepared.configure_mac(&factory)?;
    }
    if prepared.phase() != super::prepare::Phase::MacConfigured {
        return Err(Error::State);
    }
    // Preserve the exact signed board envelope with this same native owner;
    // station progress recomputes permission against current host policy.
    prepared
        .stage_station_calibration(calibration, &domain)
        .map_err(|_| Error::Power(super::channel_power::Error::Policy))
}

/// Original AE port only: the registered cold capsule consumed the generic
/// claim and installed NASR before this entry. No firmware or LLT replay.
pub(super) fn allocate_ae_port(
    port: PacketIo<PciIo>,
    depth: usize,
) -> Result<NativePrepared, Error> {
    if !(4..=256).contains(&depth) || !depth.is_power_of_two() {
        return Err(Error::Geometry);
    }
    let mut blocks = alloc::vec::Vec::new();
    blocks
        .try_reserve_exact(depth + 8)
        .map_err(|_| Error::Memory)?;
    for bytes in core::iter::repeat_n(depth * 64, 7)
        .chain(core::iter::once(depth * 32))
        .chain(core::iter::repeat_n(super::prepare::RX_BUFFER, depth))
    {
        blocks.push(Coherent(port.with_io(|io| io.allocate_dma(bytes))?));
    }
    let mut blocks = blocks.into_iter();
    Prepared::allocate_for(super::prepare::Chip::Rtl8723ae, port, depth, |_| {
        blocks.next().ok_or(Error::Memory)
    })
}
