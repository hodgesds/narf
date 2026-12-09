// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GMBUS pins as I2C adapters ("i915 gmbus <pin>"), as `intel_gmbus_setup`
//! registers one adapter per valid pin of the PCH pin table, parented to
//! the GPU's PCI function, so `/dev/i2c-<N>` reaches the HDMI / DVI DDC
//! lines (ddcutil's DDC/CI at 0x37, EDID at 0x50).
//!
//! A transfer is `gmbus_xfer`: a display power reference
//! (`intel_display_power_get(POWER_DOMAIN_GMBUS)`, here the runtime-PM
//! wakeref, which resumes a runtime-suspended function), then
//! `do_gmbus_xfer` under the GMBUS lock every in-kernel user shares
//! ([`crate::intel_gpu_gmbus::GmbusBus::xfer`]). Errors are Linux's: a NAK
//! is `-ENXIO`, a controller timeout `-ETIMEDOUT`.
//!
//! LINUX-GAP: i915 answers a GMBUS timeout with `-EAGAIN` and retries the
//! transfer by GPIO bit-banging (`intel_gpio_setup`, `force_bit`); NARF has
//! no GPIO bit-bang algorithm for these pins, so the timeout is final.
//! GMBUS cannot clock a zero-length message (SMBus quick), and the
//! I2C_M_RECV_LEN block reads `gmbus_func` advertises through i2c-algo-bit
//! are not offered.
//!
//! Ref: drivers/gpu/drm/i915/display/intel_gmbus.c (`intel_gmbus_setup`,
//! `gmbus_xfer`, `do_gmbus_xfer`, `gmbus_func`).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use async_trait::async_trait;
use narf_drivers_i2c::msg_flags::{I2C_M_DMA_SAFE, I2C_M_RD, I2C_M_STOP};
use narf_drivers_i2c::smbus::I2cFunc;
use narf_drivers_i2c::xfer::errno::{ENXIO, ETIMEDOUT};
use narf_drivers_i2c::{I2cBus, I2cError, I2cMsg, I2cOp};

use crate::intel_gpu_aux::MmioWindow;
use crate::intel_gpu_gmbus::{GmbusBus, GmbusError, GmbusPinTable, I2cMsg as GmbusMsg, PinPair};

/// Every GMBUS pin number, ascending: `intel_gmbus_setup`'s loop order,
/// which fixes the adapters' bus numbers.
const PINS: [PinPair; 12] = [
    PinPair::Pin1Bxt,
    PinPair::Pin2Bxt,
    PinPair::Pin3Bxt,
    PinPair::Pin4Cnp,
    PinPair::Pin5Mtp,
    PinPair::Pin6SptDpd,
    PinPair::Pin9Tc1,
    PinPair::Pin10Tc2,
    PinPair::Pin11Tc3,
    PinPair::Pin12Tc4,
    PinPair::Pin13Tc5,
    PinPair::Pin14Tc6,
];

/// The PCI function a hardware adapter must find in D0 with a display
/// wakeref before it touches GMBUS.
#[derive(Debug)]
struct Power {
    bar: u64,
    device: narf_bus::BusDevice,
    cap: narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
}

/// One GMBUS pin as an I2C adapter.
#[derive(Debug)]
pub(crate) struct GmbusAdapter<W: MmioWindow + Send + Sync + core::fmt::Debug> {
    /// Registry key: unique per GPU and pin.
    key: String,
    /// `"i915 gmbus <pin>"`.
    adapter_name: String,
    parent: Option<String>,
    pin: PinPair,
    window: W,
    power: Option<Power>,
}

impl<W: MmioWindow + Send + Sync + core::fmt::Debug> GmbusAdapter<W> {
    /// An adapter over `window` with no power gating (tests, and windows
    /// that gate themselves).
    pub(crate) fn new(key: String, pin_name: &str, pin: PinPair, window: W) -> Self {
        Self {
            key,
            adapter_name: crate::drm_i2c::i915_gmbus_name(pin_name),
            parent: None,
            pin,
            window,
            power: None,
        }
    }

    /// `gmbus_xfer`: power reference, then the locked GMBUS transfer.
    async fn run(&self, msgs: &mut [GmbusMsg<'_>]) -> Result<(), I2cError> {
        let _wakeref = match &self.power {
            Some(p) => {
                let wakeref = crate::intel_gpu_gt_runtime::display_rpm::wakeref_resume(p.bar)
                    .await
                    .map_err(|_| I2cError::BadHardware)?;
                if narf_bus::pci::power_state(&p.cap, &p.device)
                    != Ok(Some(narf_bus::pci::PciPowerState::D0))
                {
                    return Err(I2cError::BadHardware);
                }
                wakeref
            }
            None => None,
        };
        GmbusBus::new(&self.window, self.pin)
            .xfer(msgs)
            .map_err(|e| match e {
                GmbusError::SlaveNack => I2cError::Nack,
                GmbusError::Timeout | GmbusError::HardwareTimeout => I2cError::Timeout,
                GmbusError::TooManyBytes => I2cError::Unsupported,
                GmbusError::InvalidPinPair => I2cError::BadHardware,
            })
    }
}

#[async_trait]
impl<W: MmioWindow + Send + Sync + core::fmt::Debug + 'static> I2cBus for GmbusAdapter<W> {
    async fn transfer(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        let empty = |op: &I2cOp<'_>| match op {
            I2cOp::Write(d) => d.is_empty(),
            I2cOp::Read(b) => b.is_empty(),
        };
        if addr > 0x7f || ops.iter().any(empty) {
            return Err(I2cError::InvalidArgs);
        }
        let mut msgs: Vec<GmbusMsg<'_>> = ops
            .iter_mut()
            .map(|op| match op {
                I2cOp::Write(data) => GmbusMsg::Write { addr, data },
                I2cOp::Read(buf) => GmbusMsg::Read { addr, buf },
            })
            .collect();
        self.run(&mut msgs).await
    }

    /// `do_gmbus_xfer` over `i2c_msg`s: 7-bit targets, no protocol
    /// mangling, every message 1..=65535 bytes.
    async fn master_xfer(&self, msgs: &mut [I2cMsg<'_>]) -> Result<usize, I2cError> {
        let n = msgs.len();
        for (i, m) in msgs.iter().enumerate() {
            let allowed = I2C_M_RD | I2C_M_DMA_SAFE | if i + 1 == n { I2C_M_STOP } else { 0 };
            if m.flags & !allowed != 0 || m.buf.is_empty() || m.buf.len() > 0xffff {
                return Err(I2cError::Unsupported);
            }
            if m.addr > 0x7f {
                return Err(I2cError::InvalidArgs);
            }
        }
        let mut gm: Vec<GmbusMsg<'_>> = msgs
            .iter_mut()
            .map(|m| {
                let addr = m.addr as u8;
                if m.flags & I2C_M_RD != 0 {
                    GmbusMsg::Read {
                        addr,
                        buf: &mut *m.buf,
                    }
                } else {
                    GmbusMsg::Write {
                        addr,
                        data: &*m.buf,
                    }
                }
            })
            .collect();
        self.run(&mut gm).await?;
        Ok(n)
    }

    fn name(&self) -> &str {
        &self.key
    }

    fn adapter_name(&self) -> &str {
        &self.adapter_name
    }

    fn sysfs_parent(&self) -> Option<String> {
        self.parent.clone()
    }

    /// `gmbus_func` less what NARF's GMBUS path cannot run (see the module
    /// docs): plain I2C and the SMBus sizes the core emulates on it.
    fn functionality(&self) -> I2cFunc {
        I2cFunc::I2C | I2cFunc::SMBUS_EMUL.difference(I2cFunc::SMBUS_QUICK)
    }

    /// `do_gmbus_xfer`: `-ENXIO` for a NAK, `-ETIMEDOUT` for a bus that
    /// did not go idle.
    fn linux_errno(&self, e: I2cError) -> i32 {
        match e {
            I2cError::Nack => ENXIO,
            I2cError::Timeout => ETIMEDOUT,
            e => narf_drivers_i2c::xfer::default_errno(self.functionality(), e),
        }
    }
}

/// `intel_gmbus_setup`: register an adapter for every valid pin of this
/// GPU's pin table. Returns how many registered.
pub(crate) fn install(
    gpu: &crate::intel_gpu::IntelGpu,
    device: narf_bus::BusDevice,
    cap: narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
) -> usize {
    let table = GmbusPinTable::for_generation(gpu.chip.generation);
    let bar = gpu.gtt_mmadr;
    let card = bar.phys.raw();
    let parent = crate::drm_i2c::pci_parent(&device);
    let mut registered = 0;
    for pin in PINS {
        let Some(pin_name) = table.name(pin) else {
            continue;
        };
        let mut adapter = GmbusAdapter::new(
            format!("i915-gmbus-{card:x}-{}", pin.encode()),
            pin_name,
            pin,
            crate::intel_gpu_gt_hw::AuthorizedWindow::new(bar, cap),
        );
        adapter.parent = parent.clone();
        adapter.power = Some(Power {
            bar: card,
            device,
            cap,
        });
        if crate::drm_i2c::register(card, Arc::new(adapter)).is_some() {
            registered += 1;
        }
    }
    registered
}

/// `drm_connector_init_with_ddc(..., intel_gmbus_get_adapter(display,
/// ddc_pin))` for the HDMI connectors of DRM card `card_index`: each
/// connector's `ddc` is the GMBUS adapter of its DDI's DDC pin
/// (`intel_hdmi_ddc_pin`). A DDI with no pin, or whose pin has no
/// adapter, gets none. Reads only recorded state.
pub(crate) fn link_hdmi_ddc(card_index: u32, generation: crate::intel_gpu::Generation) {
    let links: Vec<(u32, String)> = crate::intel_gpu::with_display_info(|gpu| {
        let card = gpu.gtt_mmadr.phys.raw();
        let window = gpu.mode_window();
        let ddc = crate::intel_gpu_vbt::gen12_ddc_overrides();
        crate::intel_gpu_hdmi_kms::hdmi_capable_ddis(generation)
            .iter()
            .filter_map(|ddi| {
                let pin = crate::intel_gpu_hdmi::hdmi_ddc_pin(&window, *ddi, &ddc)?;
                Some((
                    crate::intel_gpu_hdmi_kms::hdmi_connector_id(*ddi),
                    format!("i915-gmbus-{card:x}-{}", pin.encode()),
                ))
            })
            .collect()
    })
    .unwrap_or_default();
    for (connector, key) in links {
        let Some(adapter) = narf_drivers_i2c::registry::find(&key)
            .and_then(|bus| narf_drivers_i2c::registry::adapter_of(&bus))
        else {
            continue;
        };
        crate::drm_i2c::set_connector_ddc(card_index, connector, adapter);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "intel_gpu_gmbus_i2c_tests.rs"]
mod tests;
