// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel PCIe Bluetooth over the device KABI. The register sequences, DMA
//! layout and firmware protocol are shared with the built-in driver.

use crate::btintel_pcie::{
    self as bt,
    fw::{self, FwError},
    rings::{BUFFER_SIZE, HCI_ACL_PKT, HCI_CMD_PKT, HCI_EVT_PKT, HCI_ISO_PKT, HCI_SCO_PKT},
    transport::RxQueues,
    BtIntelPcie, BtPcieError,
};
use crate::platform::{log, responsive_spin_until, Deadline, Lock};
use alloc::{sync::Arc, vec::Vec};

const ENODEV: i32 = -19;
const EAGAIN: i32 = -11;
const EBUSY: i32 = -16;
const EINVAL: i32 = -22;
const EIO: i32 = -5;
const EHOSTDOWN: i32 = -112;
const ETIMEDOUT: i32 = -110;
const PCI_COMMAND: u16 = 0x0406; // Memory, bus master, INTx disable.
const MAX_FIRMWARE: usize = 4 * 1024 * 1024;
const FIRMWARE_CHUNK: usize = 65_536;

unsafe extern "C" {
    fn narf_register_pci_driver(
        name: *const u8,
        name_len: usize,
        vendor: u16,
        device: u16,
        probe: usize,
    ) -> i32;
    fn narf_pci_identity(dev: u64, out: *mut u8, len: usize) -> i32;
    fn narf_pci_prepare_probe(dev: u64) -> i32;
    fn narf_pci_enable(dev: u64, command: u16) -> i32;
    fn narf_pci_register_remove(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_dma_retain_on_teardown(dev: u64, retain: u32) -> i32;
    fn narf_spawn_poller(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_register_device_pm(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_hci_register(dev: u64, send: usize, receive: usize) -> i32;
    fn narf_hci_control(dev: u64, operation: u32) -> i32;
    fn narf_firmware_open(name: *const u8, len: usize, handle: *mut u64, size: *mut usize) -> i32;
    fn narf_firmware_read(
        handle: u64,
        offset: u64,
        out: *mut u8,
        len: usize,
        copied: *mut usize,
    ) -> i32;
    fn narf_firmware_close(handle: u64) -> i32;
    fn narf_pci_firmware_query(
        dev: u64,
        source: u32,
        key: u32,
        out: *mut u8,
        len: usize,
        needed: *mut usize,
    ) -> i32;
}

pub(crate) fn retain_dma(token: u64, retain: bool) -> Result<(), i32> {
    // SAFETY: The caller retains before publication and clears only after
    // the controller acknowledges that bus mastering has stopped.
    rc(unsafe { narf_dma_retain_on_teardown(token, u32::from(retain)) })
}

fn rc(result: i32) -> Result<(), i32> {
    if result == 0 {
        Ok(())
    } else {
        Err(result)
    }
}

#[derive(Debug)]
struct Firmware(u64);

struct Blob(u64);

impl Drop for Blob {
    fn drop(&mut self) {
        // SAFETY: this object owns the handle from narf_firmware_open.
        let _ = unsafe { narf_firmware_close(self.0) };
    }
}

impl fw::Source for Firmware {
    fn with_blob<T>(
        &self,
        name: &str,
        use_blob: impl FnOnce(&[u8]) -> Result<T, FwError>,
    ) -> Result<T, FwError> {
        let (mut handle, mut len) = (0, 0);
        // SAFETY: name and both outputs are live, with disjoint storage.
        if unsafe { narf_firmware_open(name.as_ptr(), name.len(), &mut handle, &mut len) } != 0 {
            return Err(FwError::FirmwareMissing(name.into()));
        }
        let blob = Blob(handle);
        if len > MAX_FIRMWARE {
            return Err(FwError::FirmwareTooLarge(len));
        }
        let mut image = Vec::new();
        image
            .try_reserve_exact(len)
            .map_err(|_| BtPcieError::NoMemory)?;
        image.resize(len, 0);
        for (index, chunk) in image.chunks_mut(FIRMWARE_CHUNK).enumerate() {
            let mut copied = 0;
            // SAFETY: blob is our firmware handle and chunk is writable.
            let result = unsafe {
                narf_firmware_read(
                    blob.0,
                    (index * FIRMWARE_CHUNK) as u64,
                    chunk.as_mut_ptr(),
                    chunk.len(),
                    &mut copied,
                )
            };
            if result != 0 || copied != chunk.len() {
                return Err(FwError::FirmwareMissing(name.into()));
            }
        }
        use_blob(&image)
    }

    fn dsbr(&self) -> Option<u32> {
        const UEFI: u32 = 3;
        const DSBR: u32 = 15; // Fixed UefiCnvCommonDSBR entry in the PCI firmware ABI.
        let mut bytes = [0; fw::DSBR_EFI_VAR_LEN];
        let mut needed = 0;
        // SAFETY: the token is a live PCI context and the two outputs are
        // disjoint. The fixed EFI query does not take an arbitrary name.
        let result = unsafe {
            narf_pci_firmware_query(
                self.0,
                UEFI,
                DSBR,
                bytes.as_mut_ptr(),
                bytes.len(),
                &mut needed,
            )
        };
        if result == 0 && needed == bytes.len() {
            fw::parse_dsbr_variable(&bytes)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Firmware,
    Attaching,
    Online,
    Suspended,
    Recovering,
    Reloading,
    Stopping,
    Failed,
}

#[derive(Debug)]
struct State {
    phase: Phase,
    next_attempt: Deadline,
    firmware_deadline: Deadline,
    rx: RxQueues,
}

#[derive(Debug)]
struct Device {
    token: u64,
    controller: BtIntelPcie,
    state: Lock<State>,
}

static DEVICES: Lock<Vec<Arc<Device>>> = Lock::new(Vec::new());

fn device(token: u64) -> Option<Arc<Device>> {
    DEVICES.lock().iter().find(|d| d.token == token).cloned()
}

impl Device {
    fn stop(&self, state: &mut State) {
        state.phase = Phase::Failed;
        // SAFETY: this is the module's own device. Withdrawing its HCI
        // transport prevents new callbacks before the DMA stop handshake.
        let _ = unsafe { narf_hci_control(self.token, 3) };
        self.controller.stop_module();
    }

    fn pm(&self, event: u32) -> i32 {
        let Some(mut state) = self.state.try_lock() else {
            return EBUSY;
        };
        match event {
            1 if state.phase == Phase::Online => {
                // SAFETY: system PM is in task context and owns this token.
                let park = unsafe { narf_hci_control(self.token, 1) };
                if park != 0 {
                    return park;
                }
                self.controller.set_power_state(bt::POWER_STATE_D3_HOT);
                if !responsive_spin_until(
                    || bt::is_d3_ready(self.controller.current_boot_stage()),
                    Deadline::after_ms(bt::D3_TRANSITION_TIMEOUT_MS),
                ) {
                    self.controller.set_power_state(bt::POWER_STATE_D0);
                    // SAFETY: restore the HCI transport parked above.
                    let _ = unsafe { narf_hci_control(self.token, 2) };
                    return ETIMEDOUT;
                }
                state.phase = Phase::Suspended;
                0
            }
            2 if state.phase == Phase::Suspended => {
                self.controller.set_power_state(bt::POWER_STATE_D0);
                let woke = responsive_spin_until(
                    || {
                        let stage = self.controller.current_boot_stage();
                        stage != u32::MAX && !bt::is_d3_ready(stage)
                    },
                    Deadline::after_ms(bt::D3_TRANSITION_TIMEOUT_MS),
                );
                if !woke {
                    return ETIMEDOUT;
                }
                state.rx = RxQueues::new();
                if bt::is_opfw(self.controller.current_boot_stage()) {
                    self.controller.rearm_module();
                    state.phase = Phase::Online;
                    // SAFETY: resume the HCI transport parked for this device.
                    unsafe { narf_hci_control(self.token, 2) }
                } else {
                    // Firmware recovery may wait for the registry. Run it
                    // from the device poller and keep the pump parked.
                    state.phase = Phase::Recovering;
                    state.next_attempt = Deadline::after_ms(0);
                    state.firmware_deadline = Deadline::after_ms(60_000);
                    0
                }
            }
            1 if matches!(state.phase, Phase::Failed | Phase::Suspended) => 0,
            1 => EBUSY,
            2 => 0,
            3 => {
                self.stop(&mut state);
                0
            }
            _ => EINVAL,
        }
    }
}

extern "C" fn send(token: u64, packet: u32, bytes: *const u8, len: usize) -> i32 {
    if bytes.is_null()
        || len == 0
        || len > BUFFER_SIZE - bt::rings::HCI_TYPE_LEN
        || !matches!(
            packet,
            HCI_CMD_PKT | HCI_ACL_PKT | HCI_SCO_PKT | HCI_ISO_PKT
        )
    {
        return EINVAL;
    }
    let Some(device) = device(token) else {
        return ENODEV;
    };
    let Some(mut state) = device.state.try_lock() else {
        return EAGAIN;
    };
    if !matches!(state.phase, Phase::Online | Phase::Attaching) {
        return EHOSTDOWN;
    }
    // SAFETY: the HCI host lends exactly len readable bytes for this call.
    let bytes = unsafe { core::slice::from_raw_parts(bytes, len) };
    match device.controller.send_packet(packet, bytes) {
        Ok(()) => 0,
        Err(BtPcieError::DeviceGone) => {
            state.phase = Phase::Stopping;
            ENODEV
        }
        Err(BtPcieError::TxTimeout) => {
            state.phase = Phase::Stopping;
            ETIMEDOUT
        }
        Err(_) => EIO,
    }
}

extern "C" fn receive(token: u64, packet: u32, out: *mut u8, len: usize) -> i32 {
    if out.is_null()
        || len == 0
        || len > BUFFER_SIZE
        || !matches!(
            packet,
            HCI_EVT_PKT | HCI_ACL_PKT | HCI_SCO_PKT | HCI_ISO_PKT
        )
    {
        return EINVAL;
    }
    let Some(device) = device(token) else {
        return ENODEV;
    };
    let Some(state) = device.state.try_lock() else {
        return 0;
    };
    if !matches!(state.phase, Phase::Online | Phase::Attaching) {
        return EHOSTDOWN;
    }
    // Bound the amount of ring work per HCI callback.
    for _ in 0..bt::rings::RX_DESCS {
        let Some((kind, bytes)) = device.controller.recv_packet() else {
            break;
        };
        state.rx.file(kind, bytes);
    }
    let bytes = match packet {
        HCI_EVT_PKT => state.rx.pop_event_bytes(),
        HCI_ACL_PKT => state.rx.pop_acl(),
        HCI_SCO_PKT => state.rx.pop_sco(),
        HCI_ISO_PKT => state.rx.pop_iso(),
        _ => None,
    };
    let Some(bytes) = bytes else { return 0 };
    if bytes.len() > len {
        return -28;
    }
    // SAFETY: bytes.len() was bounded by the host's writable lent buffer.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
    bytes.len() as i32
}

extern "C" fn poll(token: u64) -> i32 {
    let Some(device) = device(token) else {
        return ENODEV;
    };
    let Some(mut state) = device.state.try_lock() else {
        return 0;
    };
    if state.phase == Phase::Stopping {
        device.stop(&mut state);
        return EIO;
    }
    if state.phase == Phase::Attaching {
        // SAFETY: the token owns the pending HCI registration.
        return match unsafe { narf_hci_control(token, 0) } {
            0 => {
                state.phase = Phase::Online;
                0
            }
            EAGAIN => 0,
            error => {
                device.stop(&mut state);
                error
            }
        };
    }
    if !matches!(
        state.phase,
        Phase::Firmware | Phase::Recovering | Phase::Reloading
    ) || !state.next_attempt.expired()
    {
        return 0;
    }
    state.next_attempt = Deadline::after_ms(1_000);
    if state.phase == Phase::Recovering {
        // SAFETY: the pump is parked and this guard serializes ring access.
        if let Err(error) = unsafe { device.controller.re_enable_bt() } {
            log!("btintel-pcie: firmware recovery start failed: {error:?}");
            device.stop(&mut state);
            return EIO;
        }
        state.phase = Phase::Reloading;
    }
    match fw::setup(&device.controller, &Firmware(token)) {
        Ok(version) if version.img_type == fw::IMG_OP => {}
        Err(FwError::FirmwareMissing(_)) if !state.firmware_deadline.expired() => return 0,
        result => {
            log!("btintel-pcie: firmware setup failed: {result:?}");
            device.stop(&mut state);
            return EIO;
        }
    }
    if state.phase == Phase::Reloading {
        // SAFETY: the controller had a ready transport before suspend.
        let resume = unsafe { narf_hci_control(token, 2) };
        if resume == 0 {
            state.phase = Phase::Online;
        } else {
            device.stop(&mut state);
        }
        return resume;
    }
    state.phase = Phase::Attaching;
    drop(state);
    // SAFETY: these C callbacks live in this module and the PCI token belongs
    // to the current probe. The host pins the module for every invocation.
    let result = unsafe {
        narf_hci_register(
            token,
            send as *const () as usize,
            receive as *const () as usize,
        )
    };
    if result != 0 {
        let mut state = device.state.lock();
        device.stop(&mut state);
    }
    result
}

extern "C" fn power(token: u64, event: u32, _target: u32) -> i32 {
    device(token).map_or(0, |device| device.pm(event))
}

extern "C" fn remove(token: u64) -> i32 {
    let removed = {
        let mut devices = DEVICES.lock();
        devices
            .iter()
            .position(|d| d.token == token)
            .map(|index| devices.swap_remove(index))
    };
    if let Some(device) = removed {
        let mut state = device.state.lock();
        device.stop(&mut state);
    }
    0
}

fn probe(token: u64) -> Result<(), i32> {
    let mut identity = [0u8; 16];
    // SAFETY: token is from the PCI probe and the identity buffer is writable.
    rc(unsafe { narf_pci_identity(token, identity.as_mut_ptr(), identity.len()) })?;
    let vendor = u16::from_le_bytes([identity[0], identity[1]]);
    let id = u16::from_le_bytes([identity[2], identity[3]]);
    if vendor != bt::BT_VENDOR || !bt::is_supported_device(id) {
        return Err(ENODEV);
    }
    // SAFETY: this is the first initialization of this owned PCI context.
    rc(unsafe { narf_pci_prepare_probe(token) })?;
    // SAFETY: the same context authorizes this function's command bits.
    rc(unsafe { narf_pci_enable(token, PCI_COMMAND) })?;
    let controller = BtIntelPcie::bring_up_module(token, id).map_err(|error| {
        log!("btintel-pcie: {} probe failed: {error:?}", bt::name_for(id));
        EIO
    })?;
    DEVICES.lock().push(Arc::new(Device {
        token,
        controller,
        state: Lock::new(State {
            phase: Phase::Firmware,
            next_attempt: Deadline::after_ms(0),
            firmware_deadline: Deadline::after_ms(60_000),
            rx: RxQueues::new(),
        }),
    }));
    // SAFETY: all handlers are this module's documented C callbacks. A
    // failed probe withdraws registrations owned by the same PCI context.
    let result = unsafe {
        rc(narf_pci_register_remove(
            token,
            remove as *const () as usize,
            token,
        ))
        .and_then(|()| {
            rc(narf_register_device_pm(
                token,
                power as *const () as usize,
                token,
            ))
        })
        .and_then(|()| rc(narf_spawn_poller(token, poll as *const () as usize, token)))
    };
    if result.is_err() {
        remove(token);
    }
    result
}

extern "C" fn probe_c(token: u64, _reserved: u64) -> i32 {
    probe(token).map_or_else(|error| error, |()| 0)
}

pub(crate) fn register() -> i32 {
    // The registry deduplicates identical names and PCI IDs. Keep the
    // module match distinct so load and unload preserve a built-in match.
    let name = "btintel-pcie-module";
    for &id in bt::SUPPORTED_DEVICE_IDS {
        // SAFETY: name is a static UTF-8 string and probe_c has the PCI ABI.
        let result = unsafe {
            narf_register_pci_driver(
                name.as_ptr(),
                name.len(),
                bt::BT_VENDOR,
                id,
                probe_c as *const () as usize,
            )
        };
        if result != 0 {
            return result;
        }
    }
    0
}

pub(crate) fn exit() {
    let devices = core::mem::take(&mut *DEVICES.lock());
    for device in devices {
        let mut state = device.state.lock();
        device.stop(&mut state);
    }
}
