// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bluetooth host adapter for the module HCI device ABI: a loadable PCI
//! (`btintel_pcie`) or USB (`btusb`) driver's transport.

use crate::controller;
use crate::hci::{Command, Event};
use crate::transport::{HciTransport, TransportError};
use alloc::{sync::Arc, vec::Vec};
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};
use narf_modules::kabi_hci::{self, ModuleHciIo};

const COMMAND: u32 = 1;
const ACL: u32 = 2;
const SCO: u32 = 3;
const EVENT: u32 = 4;
const ISO: u32 = 5;
const MAX_PACKET: usize = 4096;

#[derive(Debug)]
enum Status {
    Pending,
    Ready(usize),
    Failed,
    Retired,
}

#[derive(Debug)]
struct State {
    status: Status,
    suspended: bool,
}

#[derive(Debug)]
struct ModuleTransport {
    owner: u64,
    token: u64,
    io: ModuleHciIo,
    state: IrqSafeSpinLock<State>,
}

static TRANSPORTS: SharedRegistryLock<Vec<Arc<ModuleTransport>>> =
    SharedRegistryLock::new(Vec::new());

fn error(rc: i32) -> TransportError {
    match rc {
        -19 => TransportError::Detached,
        -110 => TransportError::Timeout,
        -112 => TransportError::Suspended,
        -95 => TransportError::Unsupported,
        _ => TransportError::Transient,
    }
}

impl ModuleTransport {
    fn check_live(&self) -> Result<(), TransportError> {
        let state = self.state.lock();
        if matches!(state.status, Status::Failed | Status::Retired) {
            return Err(TransportError::Detached);
        }
        if state.suspended {
            return Err(TransportError::Suspended);
        }
        Ok(())
    }

    fn send_packet(&self, packet: u32, bytes: &[u8]) -> Result<(), TransportError> {
        if bytes.is_empty() || bytes.len() > MAX_PACKET {
            return Err(TransportError::Unsupported);
        }
        self.check_live()?;
        let mut result = self.io.send(packet, bytes);
        // EAGAIN means the driver refused the callback before posting a
        // descriptor. Retry contention without repeating a transmitted HCI
        // command.
        if result == -11 {
            narf_scheduler::responsive_spin_until(
                || {
                    result = self.io.send(packet, bytes);
                    result != -11
                },
                narf_time::Deadline::after_ms(30),
            );
        }
        if result == 0 {
            Ok(())
        } else {
            Err(error(result))
        }
    }

    fn receive_packet(&self, packet: u32) -> Result<Option<Vec<u8>>, TransportError> {
        self.check_live()?;
        let limit = if packet == EVENT { 257 } else { MAX_PACKET };
        let mut bytes = alloc::vec![0u8; limit];
        let count = self.io.receive(packet, &mut bytes);
        match count {
            0 => Ok(None),
            count if count > 0 && count as usize <= limit => {
                bytes.truncate(count as usize);
                Ok(Some(bytes))
            }
            _ => Err(error(count)),
        }
    }
}

impl HciTransport for ModuleTransport {
    fn send_command(&self, cmd: &Command) -> Result<(), TransportError> {
        if cmd.params.len() > u8::MAX as usize {
            return Err(TransportError::Unsupported);
        }
        self.send_packet(COMMAND, &cmd.encode())
    }

    fn recv_event(&self) -> Result<Option<Event>, TransportError> {
        let Some(bytes) = self.receive_packet(EVENT)? else {
            return Ok(None);
        };
        Event::decode(&bytes)
            .map(Some)
            .ok_or(TransportError::Transient)
    }

    fn send_acl(&self, data: &[u8]) -> Result<(), TransportError> {
        self.send_packet(ACL, data)
    }

    fn recv_acl(&self) -> Result<Option<Vec<u8>>, TransportError> {
        self.receive_packet(ACL)
    }

    fn send_sco(&self, data: &[u8]) -> Result<(), TransportError> {
        self.send_packet(SCO, data)
    }

    fn recv_sco(&self) -> Result<Option<Vec<u8>>, TransportError> {
        self.receive_packet(SCO)
    }

    fn send_iso(&self, data: &[u8]) -> Result<(), TransportError> {
        if !crate::hci::IsoData::exact_frame(data) {
            return Err(TransportError::Unsupported);
        }
        self.send_packet(ISO, data)
    }

    fn recv_iso(&self) -> Result<Option<Vec<u8>>, TransportError> {
        self.receive_packet(ISO)
    }

    fn name(&self) -> &'static str {
        match self.io.bus() {
            kabi_hci::HciBus::Pci => "module-pci-hci",
            kabi_hci::HciBus::Usb => "module-usb-hci",
        }
    }
}

fn register(owner: u64, token: u64, io: ModuleHciIo) -> i32 {
    let transport = narf_lib::sync::shared_arc(ModuleTransport {
        owner,
        token,
        io,
        state: IrqSafeSpinLock::new(State {
            status: Status::Pending,
            suspended: false,
        }),
    });
    {
        let mut transports = TRANSPORTS.lock();
        if transports
            .iter()
            .any(|t| t.owner == owner && t.token == token)
        {
            return -16;
        }
        transports.push(transport.clone());
    }
    // Run from kernel task context. The module that registered the
    // callbacks may still be executing on a different CPU.
    narf_scheduler::spawn(async move { start(transport) });
    0
}

fn start(transport: Arc<ModuleTransport>) {
    let owned: Arc<dyn HciTransport> = transport.clone();
    let result = controller::initialize_driver_transport(owned.clone());
    let Ok(info) = result else {
        let mut state = transport.state.lock();
        if matches!(state.status, Status::Pending) {
            state.status = Status::Failed;
        }
        return;
    };
    if transport.check_live().is_err() || !transport.io.is_live() {
        return;
    }
    let index = controller::register_ready_transport(owned, info);
    let mut state = transport.state.lock();
    if matches!(state.status, Status::Pending) {
        state.status = Status::Ready(index);
    } else {
        drop(state);
        controller::unregister_controller(index);
    }
}

fn control(owner: u64, token: u64, operation: u32) -> i32 {
    if operation == 3 {
        retire_token(owner, token);
        return 0;
    }
    if operation > 3 {
        return -22;
    }
    let transport = TRANSPORTS
        .lock()
        .iter()
        .find(|t| t.owner == owner && t.token == token)
        .cloned();
    let Some(transport) = transport else {
        return -19;
    };
    let mut state = transport.state.lock();
    let index = match state.status {
        Status::Pending => return -11,
        Status::Ready(index) => index,
        Status::Failed => return -5,
        Status::Retired => return -19,
    };
    if operation != 0 {
        let suspended = operation == 1;
        state.suspended = suspended;
        drop(state);
        if suspended {
            crate::pm::suspend_controller(index);
        } else {
            crate::pm::resume_controller(index);
        }
    }
    0
}

fn retire_token(owner: u64, token: u64) {
    retire(|t| t.owner == owner && t.token == token);
}

fn retire_owner(owner: u64) {
    retire(|t| t.owner == owner);
}

fn retire(matches: impl Fn(&ModuleTransport) -> bool) {
    let retired = {
        let mut transports = TRANSPORTS.lock();
        let mut retired = Vec::new();
        transports.retain(|transport| {
            if !matches(transport) {
                return true;
            }
            let mut state = transport.state.lock();
            if let Status::Ready(index) = state.status {
                retired.push(index);
            }
            state.status = Status::Retired;
            false
        });
        retired
    };
    for index in retired {
        controller::unregister_controller(index);
    }
}

pub(crate) fn install() {
    kabi_hci::install_host(kabi_hci::HostServices {
        register,
        control,
        retire_token,
        retire_owner,
    });
}
