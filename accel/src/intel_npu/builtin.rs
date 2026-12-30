// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Built-in bindings extracted from NARF accel/src/intel_npu.rs (77701e78e).
// Related Linux source: drivers/accel/ivpu/ivpu_drv.c (v7.4-rc6).
// Linux kernel credits: see LICENSES.md.

use alloc::{sync::Arc, vec::Vec};
use narf_bus::{pci, BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, CapError, CapOp, Read, Write};
use narf_firmware::FirmwareBlob;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;

use super::platform::Device;
use super::{
    boot, is_supported_device, jobs, FirmwareLayout, IntelNpu, IntelNpuFirmware, Platform,
    NPU_VENDOR, SUPPORTED_DEVICE_IDS,
};

// ── Driver-match registration ───────────────────────────────────────

static CONTROLLER: IrqSafeSpinLock<Option<Arc<IntelNpu>>> = IrqSafeSpinLock::new(None);
pub(super) static STOPPED: IrqSafeSpinLock<bool> = IrqSafeSpinLock::new(false);
static RUNNING: IrqSafeSpinLock<Option<TcbArc<jobs::Accelerator>>> = IrqSafeSpinLock::new(None);

struct CopyImage(FirmwareLayout);

impl CapOp<FirmwareBlob, Read> for CopyImage {
    type Output = Option<Vec<u8>>;

    fn execute(self, cap: &Cap<FirmwareBlob, Read>) -> Result<Self::Output, CapError> {
        Ok((|| {
            let view = narf_firmware::view_of(cap).ok()?;
            if FirmwareLayout::parse(view.bytes).ok()? != self.0 {
                return None;
            }
            // The packed v1 header and version page are each 4 KiB.
            let payload = view.bytes.get(8192..8192 + self.0.image.bytes as usize)?;
            let mut copy = Vec::new();
            copy.try_reserve_exact(payload.len()).ok()?;
            copy.extend_from_slice(payload);
            Some(copy)
        })())
    }
}

fn load_image(firmware: IntelNpuFirmware) -> Option<Vec<u8>> {
    let authority = narf_firmware::trusted_loader_authority()?
        .derive::<Read>()
        .ok()?;
    narf_firmware::open(firmware.name, &authority)
        .ok()?
        .invoke(CopyImage(firmware.layout))
        .ok()?
}

async fn start_runtime(npu: Arc<IntelNpu>, device: BusDevice, cap: Cap<BusDeviceCap, Write>) {
    use core::fmt::Write as _;
    if *STOPPED.lock() || npu.platform() != Platform::Silicon {
        return;
    }
    let Ok(firmware) = npu.firmware else {
        return;
    };
    if narf_io::iommu::mode() != narf_io::iommu::IommuMode::PerDomain {
        let _ = writeln!(
            narf_console::Writer,
            "  intel-npu: compute requires per-domain DMA"
        );
        return;
    }
    let Some(payload) = load_image(firmware) else {
        let _ = writeln!(
            narf_console::Writer,
            "  intel-npu: firmware changed before boot"
        );
        return;
    };
    let result =
        boot::Session::boot(&npu, Device::new(device, cap), firmware.layout, &payload).await;
    match result {
        Ok(session) => {
            let id = u32::from(
                session
                    .device
                    .requester()
                    .expect("validated PCI requester")
                    .raw(),
            );
            let tiles = 2u32.saturating_sub(npu.disabled_tile_count().unwrap_or(0));
            let accelerator = TcbArc::new(jobs::Accelerator::new(session, id, tiles));
            let stopped = STOPPED.lock();
            if !*stopped {
                crate::registry::register(accelerator.clone());
                *RUNNING.lock() = Some(accelerator);
                drop(stopped);
                let _ = writeln!(
                    narf_console::Writer,
                    "  intel-npu: firmware ready, compute queue live"
                );
            }
        }
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "  intel-npu: cold boot failed: {error:?}"
            );
        }
    }
}

fn stop_runtime(device: BusDevice, cap: Cap<BusDeviceCap, Write>) {
    let accelerator = {
        let mut stopped = STOPPED.lock();
        *stopped = true;
        let _ = pci::clear_command(&cap, &device, pci::cmd::BUS_MASTER);
        if let Some(bdf) = Device::new(device, cap).requester() {
            let _ = narf_io::iommu::block_device_dma(bdf);
        }
        RUNNING.lock().take()
    };
    if let Some(accelerator) = accelerator {
        let registered: TcbArc<dyn crate::AccelDeviceTrait> = accelerator.clone();
        crate::registry::unregister(&registered);
        narf_scheduler::spawn(async move { accelerator.withdraw().await });
    }
}

/// Probe entry — installed via `bus::register_pci_driver`.
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    if device.id.vendor != NPU_VENDOR || !is_supported_device(device.id.device) {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    if CONTROLLER.lock().is_some() {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    pci::prepare_memory_probe(&cap, &device).map_err(|_| narf_bus::ProbeError::BadDevice)?;
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;

    // SAFETY: probe owns the device's cfg space + BARs for the
    // duration of this call.
    let dev = match unsafe { IntelNpu::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(e) => {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  intel-npu: bring-up failed on {:04x}: {:?}",
                device.id.device,
                e,
            );
            return Err(narf_bus::ProbeError::BadDevice);
        }
    };

    {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  intel-npu: {:04x} {:?}/{:?} {} {} {} MHz, tiles-off={}, RegV={:#018x} RegB={:#018x}",
            dev.device_id,
            dev.ip_gen,
            dev.btrs_gen,
            dev.platform().label(),
            if dev.is_idle() {
                "ready+idle"
            } else if dev.is_ready() {
                "ready"
            } else {
                "not-ready"
            },
            dev.pll_freq_mhz(),
            match dev.disabled_tile_count() {
                Some(n) => n as i32,
                None => -1,
            },
            dev.regv_base(),
            dev.regb_base(),
        );
        match dev.firmware {
            Ok(image) => {
                let layout = image.layout;
                let _ = writeln!(
                    narf_console::Writer,
                    "  intel-npu: firmware {} admitted (boot {}.{}, JSM {}.{}, runtime {:#x}+{:#x}, entry {:#x})",
                    image.name,
                    layout.boot_api.major,
                    layout.boot_api.minor,
                    layout.jsm_api.major,
                    layout.jsm_api.minor,
                    layout.runtime.address,
                    layout.runtime.bytes,
                    layout.entry,
                );
            }
            Err(error) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  intel-npu: firmware unavailable: {error:?}"
                );
            }
        }
    }

    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from("intel-npu"),
        kind: narf_drivers::BoundKind::Other,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Other.default_domain(),
    });

    let npu = Arc::new(dev);
    *CONTROLLER.lock() = Some(npu.clone());
    narf_scheduler::spawn(start_runtime(npu, device, cap));
    Ok(())
}

/// Register the NPU PCI driver — one match entry per device ID.
pub fn register_pci_driver() {
    narf_bus::driver_match::register_remove("intel-npu", stop_runtime);
    narf_bus::driver_match::register_shutdown("intel-npu", |device, cap, _| {
        stop_runtime(device, cap);
    });
    for did in SUPPORTED_DEVICE_IDS.iter().copied() {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: "intel-npu",
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: NPU_VENDOR,
                device: did,
            },
            probe,
        });
    }
}

/// `true` once an NPU has been probed.
pub fn is_probed() -> bool {
    CONTROLLER.lock().is_some()
}

/// Run `f` against the probed NPU, if any.
pub fn with_device<R>(f: impl FnOnce(&IntelNpu) -> R) -> Option<R> {
    // Cloned out: `f` may wait for the device, which nobody may do under the
    // lock.
    let a = CONTROLLER.lock().clone();
    a.map(|a| f(&a))
}

#[doc(hidden)]
/// Test-only: forget the probed device so a smoke can assert
/// end-state.
pub fn __reset_for_test() {
    *CONTROLLER.lock() = None;
}
