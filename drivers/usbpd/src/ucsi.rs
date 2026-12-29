// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Firmware-owned Type-C connectors. Wire definitions checked against Linux
//! `drivers/usb/typec/ucsi/{ucsi.h,ucsi.c,displayport.c}`.
//!
//! One task owns a PPM and serializes command -> completion -> acknowledgement.
//! Notifications never execute AML or issue commands in interrupt context.
use alloc::{string::String, sync::Arc, vec::Vec};
use narf_lib::sync::IrqSafeSpinLock;

pub const COMPLETE: u32 = 1 << 31;
pub const ERROR: u32 = 1 << 30;
pub const ACK_COMPLETE: u32 = 1 << 29;
pub const BUSY: u32 = 1 << 28;
pub const RESET_COMPLETE: u32 = 1 << 27;
pub const NOT_SUPPORTED: u32 = 1 << 25;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Io,
    Timeout,
    Unsupported,
    Protocol,
    Ppm,
    NeedsReset,
}

/// Implementations must bound all accesses to the advertised shared region.
pub trait Transport: Send {
    fn version(&mut self) -> Result<u16, Error>;
    fn cci(&mut self) -> Result<u32, Error>;
    fn control(&mut self, command: u64) -> Result<(), Error>;
    fn message(&mut self, data: &mut [u8]) -> Result<(), Error>;
}

/// A stable identity includes the PPM path: connector numbers are only local
/// to one PPM and must never be interpreted as GPU encoder indices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connector {
    pub ppm: String,
    pub number: u8,
    /// False after transport failure; an unavailable port is not a detach report.
    pub available: bool,
    pub connected: bool,
    pub source: bool,
    pub partner_type: u8,
    pub power_mode: u8,
    /// UCSI 1.x does not report orientation.
    pub reversed: Option<bool>,
    pub usb: bool,
    pub usb4: bool,
    /// Current firmware CAM, if alternate-mode details are supported.
    pub active_mode: Option<AltMode>,
    pub modes: Vec<AltMode>,
    pub capability: u32,
    /// PPM facts the class port registers with (`ucsi->version`,
    /// `ucsi->cap.features`, `.typec_version`, `.pd_version`).
    pub ppm_version: u16,
    pub ppm_features: u16,
    pub typec_version: u16,
    pub pd_version: u16,
    /// GET_CABLE_PROPERTY's flags byte for the current connection, when the
    /// PPM reports cable details (`ucsi_register_cable`).
    pub cable_flags: Option<u8>,
    /// Alternate modes of the partner (SOP) and of the cable plug (SOP')
    /// counted for the current connection (`ucsi_check_altmodes`,
    /// `ucsi_check_cable`).
    pub partner_altmodes: Option<u8>,
    pub plug_altmodes: Option<u8>,
    /// Those modes, in the order the PPM reported them, duplicates
    /// dropped (`ucsi_register_altmodes` with recipient SOP / SOP').
    pub partner_modes: Vec<AltMode>,
    pub plug_modes: Vec<AltMode>,
    /// The connector's source and sink PDOs, read at init
    /// (`ucsi_register_device_pdos`).
    pub port_pdos: crate::ucsi_pd::UcsiPdos,
    /// The partner's, read once per connection under a PD contract
    /// (`ucsi_register_partner_pdos`); `None` until then.
    pub partner_pdos: Option<crate::ucsi_pd::UcsiPdos>,
}

/// One alternate mode a PPM reported. `index` is its position among the
/// recipient's modes once duplicates are dropped: for the connector, the
/// CAM number of GET_CURRENT_CAM and SET_NEW_CAM (`con->port_altmode[]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AltMode {
    pub index: u8,
    pub svid: u16,
    pub vdo: u32,
}

impl Connector {
    pub(crate) fn new(ppm: &str, number: u8) -> Self {
        Self {
            ppm: ppm.into(),
            number,
            available: false,
            connected: false,
            source: false,
            partner_type: 0,
            power_mode: 0,
            reversed: None,
            usb: false,
            usb4: false,
            active_mode: None,
            modes: Vec::new(),
            capability: 0,
            ppm_version: 0,
            ppm_features: 0,
            typec_version: 0,
            pd_version: 0,
            cable_flags: None,
            partner_altmodes: None,
            plug_altmodes: None,
            partner_modes: Vec::new(),
            plug_modes: Vec::new(),
            port_pdos: crate::ucsi_pd::UcsiPdos::default(),
            partner_pdos: None,
        }
    }

    fn status(&mut self, version: u16, data: &[u8]) -> Result<(), Error> {
        if data.len() < 9 || (version >= 0x0200 && data.len() < 11) {
            return Err(Error::Protocol);
        }
        let flags = u32::from_le_bytes(data[..4].try_into().unwrap());
        self.available = true;
        self.connected = flags & (1 << 19) != 0;
        self.source = self.connected && flags & (1 << 20) != 0;
        self.power_mode = if self.connected {
            ((flags >> 16) & 7) as u8
        } else {
            0
        };
        self.partner_type = if self.connected {
            (flags >> 29) as u8
        } else {
            0
        };
        self.usb = self.connected && flags & (1 << 21) != 0;
        self.usb4 = self.connected && version >= 0x0200 && flags & (3 << 23) != 0;
        self.reversed = (self.connected && version >= 0x0200).then(|| data[10] & 0x40 != 0);
        if !self.connected {
            self.active_mode = None;
        }
        Ok(())
    }
}

/// Observers run in task context, with no registry lock held. Firmware has
/// already selected the mux; observers must not transmit raw PD messages.
pub trait ConnectorObserver: Send + Sync {
    fn changed(&self, connector: &Connector);
}
static CONNECTORS: IrqSafeSpinLock<Vec<Connector>> = IrqSafeSpinLock::new(Vec::new());
static OBSERVERS: IrqSafeSpinLock<Vec<Arc<dyn ConnectorObserver>>> =
    IrqSafeSpinLock::new(Vec::new());
type TypecEntry = (String, u8, Arc<narf_drivers_extcon::typec::TypecConnector>);
static TYPEC: IrqSafeSpinLock<Vec<TypecEntry>> = IrqSafeSpinLock::new(Vec::new());
pub fn connectors() -> Vec<Connector> {
    CONNECTORS.lock().clone()
}
pub(crate) async fn invalidate(path: &str) {
    for old in connectors().into_iter().filter(|c| c.ppm == path) {
        let mut unavailable = Connector::new(path, old.number);
        unavailable.capability = old.capability;
        unavailable.modes = old.modes;
        unavailable.ppm_version = old.ppm_version;
        unavailable.ppm_features = old.ppm_features;
        unavailable.typec_version = old.typec_version;
        unavailable.pd_version = old.pd_version;
        unavailable.port_pdos = old.port_pdos;
        publish(&unavailable).await;
    }
}
/// Seams for smokes outside this module: publish a connector state, find
/// its class connector, and forget every published connector.
#[cfg(feature = "kernel-test")]
pub(crate) fn publish_for_test(connector: &Connector) {
    // The test harness runs outside any task.
    narf_scheduler::block_on_spin(publish(connector));
}
#[cfg(feature = "kernel-test")]
pub(crate) fn typec_for_test(
    ppm: &str,
    number: u8,
) -> Option<Arc<narf_drivers_extcon::typec::TypecConnector>> {
    TYPEC
        .lock()
        .iter()
        .find(|(path, n, _)| path == ppm && *n == number)
        .map(|(_, _, c)| c.clone())
}
#[cfg(feature = "kernel-test")]
pub(crate) fn __reset_for_test() {
    CONNECTORS.lock().clear();
    TYPEC.lock().clear();
}
pub fn register_observer(observer: Arc<dyn ConnectorObserver>) {
    OBSERVERS.lock().push(observer.clone());
    for connector in connectors() {
        observer.changed(&connector);
    }
}
/// Record a connector state and mirror a change into the class. Awaits
/// the USB role switch's provider, which may sleep; no registry lock is
/// held across it.
async fn publish(connector: &Connector) {
    let mut previous = None;
    let changed = {
        let mut list = CONNECTORS.lock();
        if let Some(old) = list
            .iter_mut()
            .find(|c| c.ppm == connector.ppm && c.number == connector.number)
        {
            if old == connector {
                false
            } else {
                previous = Some(core::mem::replace(old, connector.clone()));
                true
            }
        } else {
            list.push(connector.clone());
            true
        }
    };
    if changed {
        use narf_drivers_extcon::typec::{
            DataRole, FirmwareState, Orientation, PowerRole, TypecConnector,
        };
        let mut created = false;
        let typec = {
            let mut list = TYPEC.lock();
            if let Some((_, _, c)) = list
                .iter()
                .find(|(path, number, _)| path == &connector.ppm && *number == connector.number)
            {
                c.clone()
            } else {
                // Connector identities and names are boot-lifetime objects.
                let name = narf_lib::shared_alloc::shared_static_str(&alloc::format!(
                    "{}:{}",
                    connector.ppm,
                    connector.number
                ));
                let c = narf_lib::sync::with_shared_alloc(|| Arc::new(TypecConnector::new(name)));
                created = true;
                list.push((connector.ppm.clone(), connector.number, c.clone()));
                c
            }
        };
        if created {
            // Firmware node and port capability (AML evaluation), then the
            // port registers (ucsi_register_port → typec_register_port):
            // outside the registry lock, before the first state lands.
            crate::usb_role::ucsi_connector_created(&typec, connector);
            // #1212: same single publication path as TCPC bindings — both
            // registries at creation, so UCSI ports appear in
            // /sys/class/typec with live firmware state.
            //
            // Deliberately no board-mux binding here (#1213): firmware owns
            // PD policy on ACPI laptops. Only the TCPC path binds a board
            // mux, via `typec_class::bind_mux`; the firmware-node described
            // switch / mux (`typec_mux` class, e.g. the Intel PMC mux) is
            // driven as Linux UCSI drives it (`ucsi_mux`).
            narf_drivers_extcon::class::register(typec.clone());
            narf_drivers_extcon::typec_class::typec_register(typec.clone());
        }
        typec.update_firmware(FirmwareState {
            orientation: match connector.reversed {
                Some(false) => Orientation::Normal,
                Some(true) => Orientation::Reversed,
                None => Orientation::Unknown,
            },
            power_role: if !connector.connected {
                PowerRole::Dual
            } else if connector.source {
                PowerRole::Source
            } else {
                PowerRole::Sink
            },
            data_role: match connector.partner_type {
                1 => DataRole::Device,
                2 | 4 => DataRole::Host,
                _ => DataRole::Dual,
            },
            connected: connector.connected,
            usb: connector.usb,
            usb4: connector.usb4,
            audio: connector.partner_type == 6,
            displayport: connector.active_mode.is_some_and(|m| m.svid == 0xff01),
        });
        crate::ucsi_mux::ucsi_mux_before_role(&typec, previous.as_ref(), connector).await;
        crate::usb_role::ucsi_connector_changed(&typec, previous.as_ref(), connector).await;
        crate::ucsi_mux::ucsi_mux_after_role(&typec, previous.as_ref(), connector).await;
        crate::typec_devices::ucsi_sync_class(&typec, connector);
        crate::ucsi_altmodes::ucsi_altmodes_changed(&typec, previous.as_ref(), connector);
        let observers = OBSERVERS.lock().clone();
        for observer in observers {
            observer.changed(connector);
        }
    }
}

/// Pollable command handshake, kept separate from the timer for device-model
/// tests. Timeout/ACK failure poisons the PPM until an explicit reset.
#[derive(Debug)]
pub struct Ppm<T> {
    io: T,
    pub version: u16,
    pub features: u16,
    pending_connectors: [bool; 128],
    healthy: bool,
    path: String,
    connector_count: u8,
    /// `ucsi_capability.num_alt_modes`: the connector's modes to read.
    num_alt_modes: u8,
}
impl<T: Transport> Ppm<T> {
    pub fn new(mut io: T) -> Result<Self, Error> {
        let version = io.version()?;
        if !matches!(version, 0x0100 | 0x0110 | 0x0120 | 0x0200 | 0x0210 | 0x0300) {
            return Err(Error::Unsupported);
        }
        Ok(Self {
            io,
            version,
            features: 0,
            pending_connectors: [false; 128],
            healthy: false,
            path: String::new(),
            connector_count: 0,
            num_alt_modes: 0,
        })
    }
    fn read_cci(&mut self) -> Result<u32, Error> {
        let cci = self.io.cci()?;
        let connector = ((cci >> 1) & 127) as usize;
        if connector != 0 {
            self.pending_connectors[connector] = true;
        }
        Ok(cci)
    }
    async fn wait(&mut self, expected: u32) -> Result<u32, Error> {
        let deadline = narf_time::Deadline::after_ms(5000);
        loop {
            let cci = self.read_cci()?;
            if cci & BUSY == 0 && cci & expected != 0 {
                return Ok(cci);
            }
            if deadline.expired() {
                self.healthy = false;
                return Err(Error::Timeout);
            }
            narf_time::SleepUntil::new(narf_time::Deadline::after_ms(20).as_instant()).await;
        }
    }
    pub async fn reset(&mut self) -> Result<(), Error> {
        self.healthy = false;
        if self.read_cci()? & RESET_COMPLETE != 0 {
            self.io.control(5)?;
            let _ = self.wait(COMPLETE).await;
        }
        self.io.control(1)?;
        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(20).as_instant()).await;
        self.wait(RESET_COMPLETE).await?;
        self.pending_connectors.fill(false);
        self.healthy = true;
        Ok(())
    }
    fn response(&mut self, cci: u32, data: &mut [u8]) -> Result<usize, Error> {
        if cci & COMPLETE == 0 || cci & BUSY != 0 {
            return Err(Error::Protocol);
        }
        if cci & NOT_SUPPORTED != 0 {
            return Err(Error::Unsupported);
        }
        if cci & ERROR != 0 {
            return Err(Error::Ppm);
        }
        let len = ((cci >> 8) & 255) as usize;
        if len > data.len() || (self.version <= 0x0120 && len > 16) {
            return Err(Error::Protocol);
        }
        self.io.message(&mut data[..len])?;
        Ok(len)
    }
    async fn command(
        &mut self,
        command: u64,
        data: &mut [u8],
        connector_ack: bool,
    ) -> Result<usize, Error> {
        if !self.healthy {
            return Err(Error::NeedsReset);
        }
        // Remain poisoned if either transport operation fails. A stale response
        // must never be attributed to the next command.
        self.healthy = false;
        self.io.control(command)?;
        let cci = self.wait(COMPLETE).await?;
        let response = self.response(cci, data);
        let ack = 4
            | (1 << 17)
            | if connector_ack && response.is_ok() {
                1 << 16
            } else {
                0
            };
        self.io.control(ack)?;
        self.wait(ACK_COMPLETE).await?;
        self.healthy = true;
        response
    }
    /// A command of the class's alternate-mode operations (GET_CURRENT_CAM,
    /// SET_NEW_CAM), run by the PPM's owner between polls.
    pub(crate) async fn altmode_command(
        &mut self,
        command: u64,
        data: &mut [u8],
    ) -> Result<usize, Error> {
        self.command(command, data, false).await
    }
    pub async fn initialize(&mut self, path: &str) -> Result<Vec<Connector>, Error> {
        self.reset().await?;
        self.command(5 | (1 << 16) | (1 << 31), &mut [], false)
            .await?;
        let mut cap = [0; 16];
        if self.command(6, &mut cap, false).await? != 16 {
            return Err(Error::Protocol);
        }
        let count = cap[4] & 127;
        if count == 0 {
            return Err(Error::Protocol);
        }
        self.features = u16::from_le_bytes([cap[5], cap[6]]);
        self.num_alt_modes = cap[8];
        // struct ucsi_capability: bc_version, pd_version, typec_version.
        let pd_version = u16::from_le_bytes([cap[12], cap[13]]);
        let typec_version = u16::from_le_bytes([cap[14], cap[15]]);
        self.path = path.into();
        self.connector_count = count;
        let mut ports = Vec::new();
        for number in 1..=count {
            let mut port = Connector::new(path, number);
            port.ppm_version = self.version;
            port.ppm_features = self.features;
            port.typec_version = typec_version;
            port.pd_version = pd_version;
            let mut cap = [0; 4];
            if self
                .command(7 | ((number as u64) << 16), &mut cap, false)
                .await?
                < 2
            {
                return Err(Error::Protocol);
            }
            port.capability = u32::from_le_bytes(cap);
            // ucsi_register_port: ucsi_register_device_pdos's reads, then
            // ucsi_register_altmodes(con, UCSI_RECIPIENT_CON).
            port.port_pdos = crate::ucsi_pd::UcsiPdos {
                source: self.get_pdos(number, false, true).await?,
                sink: self.get_pdos(number, false, false).await?,
            };
            port.modes = self.read_altmodes(number, RECIPIENT_CON, &[]).await?;
            self.refresh(&mut port, false).await?;
            self.refresh_details(&mut port, (false, 0)).await?;
            ports.push(port);
        }
        // Command/error, connect, partner, direction, operating mode and CAM.
        self.command(5 | 0xD905_0000, &mut [], false).await?;
        for port in &ports {
            publish(port).await;
        }
        Ok(ports)
    }
    async fn refresh(&mut self, port: &mut Connector, ack: bool) -> Result<(), Error> {
        if port.ppm != self.path || port.number == 0 || port.number > self.connector_count {
            return Err(Error::Protocol);
        }
        let mut data = [0; 19];
        let limit = if self.version <= 0x0120 { 16 } else { 19 };
        let len = self
            .command(0x12 | ((port.number as u64) << 16), &mut data[..limit], ack)
            .await?;
        port.status(self.version, &data[..len])?;
        if port.connected && self.features & 4 != 0 {
            let mut cam = [0xff];
            match self
                .command(0x0e | ((port.number as u64) << 16), &mut cam, false)
                .await
            {
                Ok(1) => port.active_mode = port.modes.iter().find(|m| m.index == cam[0]).copied(),
                Err(Error::Unsupported) => port.active_mode = None,
                Ok(_) => return Err(Error::Protocol),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    /// What the class devices need beyond the status, read when a
    /// connection starts or reaches a PD contract (`before` is the
    /// previous connected flag and power mode): the cable's properties and
    /// its SOP' plug's alternate modes (`ucsi_check_cable`), the partner's
    /// alternate modes (`ucsi_check_altmodes`) and, on UCSI 2.1, the
    /// partner's PD revision (`ucsi_check_connector_capability`). A PPM
    /// error on one of these leaves that detail unknown; a transport
    /// failure propagates.
    async fn refresh_details(
        &mut self,
        port: &mut Connector,
        before: (bool, u8),
    ) -> Result<(), Error> {
        use crate::typec_devices::{
            UCSI_CAP_ALT_MODE_DETAILS, UCSI_CAP_CABLE_DETAILS, UCSI_PWR_OPMODE_PD,
        };
        let (was_connected, was_mode) = before;
        if !port.connected || !was_connected {
            port.cable_flags = None;
            port.partner_altmodes = None;
            port.plug_altmodes = None;
            port.partner_modes.clear();
            port.plug_modes.clear();
            port.partner_pdos = None;
        }
        if !port.connected {
            return Ok(());
        }
        let number = u64::from(port.number);
        let became_pd = port.power_mode == UCSI_PWR_OPMODE_PD
            && (!was_connected || was_mode != UCSI_PWR_OPMODE_PD);
        if became_pd && self.version >= 0x0210 {
            let mut cap = [0u8; 16];
            if let Some(len) = optional(self.command(7 | (number << 16), &mut cap, false).await)? {
                if len >= 4 {
                    port.capability = u32::from_le_bytes(cap[..4].try_into().unwrap());
                }
            }
        }
        if !was_connected && self.features & UCSI_CAP_CABLE_DETAILS != 0 {
            let mut prop = [0u8; 16];
            if let Some(len) =
                optional(self.command(0x11 | (number << 16), &mut prop, false).await)?
            {
                if len >= 4 {
                    port.cable_flags = Some(prop[3]);
                }
            }
            if port.cable_flags.is_some() && self.features & UCSI_CAP_ALT_MODE_DETAILS != 0 {
                port.plug_modes = self
                    .read_altmodes(port.number, RECIPIENT_SOP_P, &[])
                    .await?;
                port.plug_altmodes = Some(port.plug_modes.len() as u8);
            }
        }
        if port.power_mode == UCSI_PWR_OPMODE_PD && port.partner_altmodes.is_none() {
            port.partner_modes = if self.features & UCSI_CAP_ALT_MODE_DETAILS != 0 {
                let modes = core::mem::take(&mut port.modes);
                let read = self.read_altmodes(port.number, RECIPIENT_SOP, &modes).await;
                port.modes = modes;
                read?
            } else {
                Vec::new()
            };
            port.partner_altmodes = Some(port.partner_modes.len() as u8);
        }
        // ucsi_register_partner_pdos's reads: the source PDOs, then the
        // sink PDOs if those were read.
        if port.power_mode == UCSI_PWR_OPMODE_PD && port.partner_pdos.is_none() {
            let source = self.get_pdos(port.number, true, true).await?;
            let sink = match source {
                Some(_) => self.get_pdos(port.number, true, false).await?,
                None => None,
            };
            port.partner_pdos = Some(crate::ucsi_pd::UcsiPdos { source, sink });
        }
        Ok(())
    }
    /// `ucsi_get_pdos`: the connector's or its partner's `source` or sink
    /// PDOs, four per GET_PDOS (`UCSI_MAX_PDOS`) and the rest up to
    /// `PDO_MAX_OBJECTS` when four came back. Without
    /// `UCSI_CAP_PDO_DETAILS` none are read. A PPM error on either read is
    /// `None`; a transport failure propagates.
    pub(crate) async fn get_pdos(
        &mut self,
        number: u8,
        partner: bool,
        source: bool,
    ) -> Result<Option<Vec<u32>>, Error> {
        use crate::ucsi_pd::{ucsi_cmd_get_pdos, UCSI_CAP_PDO_DETAILS, UCSI_MAX_PDOS};
        use narf_drivers_extcon::typec::usb_power_delivery::PDO_MAX_OBJECTS;
        let mut pdos = Vec::new();
        if self.features & UCSI_CAP_PDO_DETAILS == 0 {
            return Ok(Some(pdos));
        }
        for (offset, num) in [
            (0, UCSI_MAX_PDOS),
            (UCSI_MAX_PDOS, PDO_MAX_OBJECTS - UCSI_MAX_PDOS),
        ] {
            let command = ucsi_cmd_get_pdos(number, partner, offset, num, source);
            let mut data = [0u8; 4 * UCSI_MAX_PDOS];
            let Some(len) = optional(self.command(command, &mut data[..4 * num], false).await)?
            else {
                return Ok(None);
            };
            let got = len / 4;
            pdos.extend(
                data[..4 * got]
                    .chunks_exact(4)
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
            );
            if got < UCSI_MAX_PDOS {
                break;
            }
        }
        Ok(Some(pdos))
    }
    /// `ucsi_register_altmodes`' reading: GET_ALTERNATE_MODES for
    /// `recipient` one offset at a time, up to `num_alt_modes` for the
    /// connector and `UCSI_MAX_ALTMODES` otherwise, taking both modes when
    /// a PPM answers with two, until it answers none or an SVID of 0.
    /// Duplicates are dropped as `ucsi_altmode_is_duplicate` drops them:
    /// an exact SVID + VDO repeat of the connector's or plug's, and a
    /// partner mode beyond the connector's count of that SVID (`port`).
    /// For the connector a PPM error fails the read (Linux fails the port);
    /// for the partner and plug it ends it, keeping what was read.
    async fn read_altmodes(
        &mut self,
        number: u8,
        recipient: u64,
        port: &[AltMode],
    ) -> Result<Vec<AltMode>, Error> {
        let mut modes: Vec<AltMode> = Vec::new();
        if self.features & crate::typec_devices::UCSI_CAP_ALT_MODE_DETAILS == 0 {
            return Ok(modes);
        }
        let max = if recipient == RECIPIENT_CON {
            self.num_alt_modes
        } else {
            cap_altmode_limit()
        };
        let mut offset = 0u8;
        while offset < max {
            let command =
                0x0c | (recipient << 16) | (u64::from(number) << 24) | (u64::from(offset) << 32);
            let mut data = [0u8; 16];
            let result = self.command(command, &mut data, false).await;
            let len = if recipient == RECIPIENT_CON {
                result?
            } else {
                match optional(result)? {
                    Some(len) => len,
                    None => break,
                }
            };
            // struct ucsi_altmode alt[2]: six bytes each.
            let num = len.min(12) / 6;
            if num == 0 {
                break;
            }
            offset = offset.saturating_add(num as u8);
            let batch: Vec<(u16, u32)> = (0..num)
                .map(|j| {
                    let e = &data[j * 6..j * 6 + 6];
                    (
                        u16::from_le_bytes([e[0], e[1]]),
                        u32::from_le_bytes([e[2], e[3], e[4], e[5]]),
                    )
                })
                .collect();
            for (j, &(svid, vdo)) in batch.iter().enumerate() {
                if svid == 0 {
                    return Ok(modes);
                }
                if altmode_is_duplicate(recipient, &batch[..j], &modes, port, svid, vdo) {
                    continue;
                }
                if modes.len() >= usize::from(cap_altmode_limit()) {
                    return Ok(modes);
                }
                modes.push(AltMode {
                    index: modes.len() as u8,
                    svid,
                    vdo,
                });
            }
        }
        Ok(modes)
    }
    /// Select a mode only when firmware advertises OS override. `configuration`
    /// is the mode-specific Configure VDO, never a synthetic lane count.
    pub async fn set_mode(
        &mut self,
        port: &Connector,
        index: u8,
        configuration: u32,
        enter: bool,
    ) -> Result<(), Error> {
        if self.features & 8 == 0 {
            return Err(Error::Unsupported);
        }
        if port.ppm != self.path
            || port.number == 0
            || port.number > self.connector_count
            || index >= cap_altmode_limit()
        {
            return Err(Error::Protocol);
        }
        let mut current = port.clone();
        self.refresh(&mut current, false).await?;
        if !current.connected {
            return Err(Error::Protocol);
        }
        let mut mode = [0; 6];
        let get_mode = 0x0c | ((port.number as u64) << 24) | ((index as u64) << 32);
        if self.command(get_mode, &mut mode, false).await? != 6 || mode[..2] == [0, 0] {
            return Err(Error::Protocol);
        }
        let command = 0x0f
            | ((port.number as u64) << 16)
            | ((enter as u64) << 23)
            | ((index as u64) << 24)
            | ((configuration as u64) << 32);
        self.command(command, &mut [], false).await.map(|_| ())
    }
    pub async fn poll(&mut self, ports: &mut [Connector]) -> Result<(), Error> {
        self.read_cci()?;
        for port in ports {
            if port.ppm != self.path || port.number == 0 || port.number > self.connector_count {
                return Err(Error::Protocol);
            }
            if self.pending_connectors[port.number as usize] {
                // Clear before issuing the command so a subsequently reported
                // change is retained. ACK consumes precisely this status read.
                self.pending_connectors[port.number as usize] = false;
                let before = (port.connected, port.power_mode);
                self.refresh(port, true).await?;
                self.refresh_details(port, before).await?;
                publish(port).await;
            }
        }
        Ok(())
    }
}
/// `UCSI_MAX_ALTMODES`.
const fn cap_altmode_limit() -> u8 {
    30
}
/// `UCSI_RECIPIENT_CON` / `_SOP` / `_SOP_P`.
pub(crate) const RECIPIENT_CON: u64 = 0;
pub(crate) const RECIPIENT_SOP: u64 = 1;
pub(crate) const RECIPIENT_SOP_P: u64 = 2;
/// `ucsi_altmode_is_duplicate`: a repeat within the PPM's answer; for the
/// partner, an SVID the connector has fewer modes of than the partner
/// already has; for the connector and plug, an exact SVID + VDO repeat.
fn altmode_is_duplicate(
    recipient: u64,
    batch: &[(u16, u32)],
    have: &[AltMode],
    port: &[AltMode],
    svid: u16,
    vdo: u32,
) -> bool {
    if batch.iter().any(|&(s, v)| s == svid && v == vdo) {
        return true;
    }
    match recipient {
        RECIPIENT_SOP => {
            let port_count = port.iter().filter(|m| m.svid == svid).count();
            let partner_count = have.iter().filter(|m| m.svid == svid).count();
            port_count != 0 && partner_count >= port_count
        }
        RECIPIENT_CON | RECIPIENT_SOP_P => have.iter().any(|m| m.svid == svid && m.vdo == vdo),
        _ => false,
    }
}
/// A PPM-reported failure of an optional command (an error status, an
/// unsupported command, a malformed answer) as "no answer"; transport
/// failures, which poison the PPM, stay errors.
fn optional<T>(r: Result<T, Error>) -> Result<Option<T>, Error> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(Error::Ppm | Error::Unsupported | Error::Protocol) => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(feature = "kernel-test")]
#[path = "ucsi_usb_role_tests.rs"]
mod usb_role_tests;

#[cfg(feature = "kernel-test")]
#[path = "ucsi_altmodes_tests.rs"]
mod altmodes_tests;
#[cfg(feature = "kernel-test")]
#[path = "ucsi_mux_tests.rs"]
mod mux_tests;
#[cfg(feature = "kernel-test")]
#[path = "ucsi_pd_tests.rs"]
mod pd_tests;

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    struct Handshake {
        writes: Vec<u64>,
        cci: u32,
        fail_ack: bool,
        error: bool,
    }
    impl Transport for Handshake {
        fn version(&mut self) -> Result<u16, Error> {
            Ok(0x0200)
        }
        fn cci(&mut self) -> Result<u32, Error> {
            Ok(self.cci)
        }
        fn message(&mut self, data: &mut [u8]) -> Result<(), Error> {
            if self.cci & COMPLETE == 0 {
                return Err(Error::Protocol);
            }
            data.fill(42);
            Ok(())
        }
        fn control(&mut self, command: u64) -> Result<(), Error> {
            self.writes.push(command);
            if command & 255 == 4 {
                if self.fail_ack {
                    return Err(Error::Io);
                }
                self.cci = ACK_COMPLETE;
            } else {
                if self.cci & COMPLETE != 0 {
                    return Err(Error::Protocol);
                }
                self.cci = COMPLETE | (3 << 1) | if self.error { ERROR } else { 4 << 8 };
            }
            Ok(())
        }
    }
    fn ucsi_command_ack_and_transport_poison() -> TestResult {
        let mut ppm = Ppm::new(Handshake {
            writes: Vec::new(),
            cci: 0,
            fail_ack: false,
            error: false,
        })
        .unwrap();
        ppm.healthy = true;
        let mut bytes = [0; 4];
        if narf_scheduler::block_on_spin(ppm.command(0x12, &mut bytes, true)) != Ok(4)
            || bytes != [42; 4]
            || ppm.io.writes != [0x12, 4 | (3 << 16)]
            || !ppm.pending_connectors[3]
        {
            return TestResult::Fail(
                "completion payload must precede combined command/connector ACK",
            );
        }
        ppm.io.error = true;
        if narf_scheduler::block_on_spin(ppm.command(0x12, &mut bytes, true)) != Err(Error::Ppm)
            || ppm.io.writes.last() != Some(&(4 | (1 << 17)))
            || !ppm.healthy
        {
            return TestResult::Fail(
                "error ACK must preserve connector change and permit next command",
            );
        }
        ppm.io.error = false;
        ppm.io.fail_ack = true;
        if narf_scheduler::block_on_spin(ppm.command(0x12, &mut bytes, true)) != Err(Error::Io) {
            return TestResult::Fail("ACK transport error");
        }
        let writes = ppm.io.writes.len();
        if narf_scheduler::block_on_spin(ppm.command(0x12, &mut bytes, true))
            != Err(Error::NeedsReset)
            || ppm.io.writes.len() != writes
        {
            return TestResult::Fail("poisoned PPM issued another command");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usbpd/ucsi", ucsi_command_ack_and_transport_poison);
    struct Fake {
        cci: u32,
        message: Vec<u8>,
    }
    impl Transport for Fake {
        fn version(&mut self) -> Result<u16, Error> {
            Ok(0x0120)
        }
        fn cci(&mut self) -> Result<u32, Error> {
            Ok(self.cci)
        }
        fn control(&mut self, _: u64) -> Result<(), Error> {
            Ok(())
        }
        fn message(&mut self, data: &mut [u8]) -> Result<(), Error> {
            data.copy_from_slice(&self.message[..data.len()]);
            Ok(())
        }
    }
    fn ucsi_response_bounds_and_events() -> TestResult {
        let mut ppm = Ppm::new(Fake {
            cci: COMPLETE | (127 << 1),
            message: alloc::vec![7; 32],
        })
        .unwrap();
        ppm.read_cci().unwrap();
        let mut buf = [0; 32];
        if !ppm.pending_connectors[127]
            || ppm.response(COMPLETE | (17 << 8), &mut buf) != Err(Error::Protocol)
            || ppm.response(COMPLETE | NOT_SUPPORTED, &mut buf) != Err(Error::Unsupported)
            || ppm.response(COMPLETE | ERROR, &mut buf) != Err(Error::Ppm)
            || ppm.response(BUSY | COMPLETE, &mut buf) != Err(Error::Protocol)
            || ppm.response(COMPLETE | (6 << 8), &mut buf[..4]) != Err(Error::Protocol)
            || ppm.response(COMPLETE | (6 << 8), &mut buf) != Ok(6)
        {
            return TestResult::Fail("CCI bounds/error/event decoding");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usbpd/ucsi", ucsi_response_bounds_and_events);
    fn ucsi_status_versions_and_disconnect() -> TestResult {
        let mut c = Connector::new("\\_SB.UCSI", 1);
        let mut bytes = [0u8; 19];
        bytes[..4].copy_from_slice(&((1u32 << 19) | (1 << 20) | (1 << 23)).to_le_bytes());
        bytes[10] = 0x40;
        c.status(0x0120, &bytes).unwrap();
        if c.reversed.is_some() || c.usb4 || !c.connected || !c.source {
            return TestResult::Fail("v1 reserved bits interpreted");
        }
        c.status(0x0200, &bytes).unwrap();
        if c.reversed != Some(true) || !c.usb4 {
            return TestResult::Fail("v2 fields missing");
        }
        c.active_mode = Some(AltMode {
            index: 0,
            svid: 0xff01,
            vdo: 0,
        });
        c.status(0x0200, &[0; 19]).unwrap();
        if c.connected || c.source || c.usb4 || c.active_mode.is_some() || c.reversed.is_some() {
            return TestResult::Fail("stale disconnected state");
        }
        if c.status(0x0200, &[0; 10]) != Err(Error::Protocol) {
            return TestResult::Fail("short v2 status accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usbpd/ucsi", ucsi_status_versions_and_disconnect);

    fn ucsi_publish_registers_typec_connector() -> TestResult {
        use narf_drivers_extcon::class::ExtconDevice as _;
        // Reset all publication state this path touches.
        CONNECTORS.lock().clear();
        TYPEC.lock().clear();
        narf_drivers_extcon::class::__reset_for_test();
        narf_drivers_extcon::typec_class::__reset_for_test();
        let mut c = Connector::new("\\_SB.UCSI", 1);
        c.connected = true;
        c.source = true;
        c.reversed = Some(false);
        c.partner_type = 2;
        c.usb = true;
        c.active_mode = Some(AltMode {
            index: 0,
            svid: 0xff01,
            vdo: 0,
        });
        publish_for_test(&c);
        // Publication → TYPEC_REGISTRY exactly once, with firmware state.
        let registry = narf_drivers_extcon::typec_class::TYPEC_REGISTRY.lock();
        if registry.len() != 1 {
            return TestResult::Fail("TYPEC_REGISTRY should hold exactly one UCSI connector");
        }
        let typec = registry[0].clone();
        drop(registry);
        // extcon_dev_register: the connector is /sys/class/extcon/extcon0.
        if narf_drivers_extcon::class::device_id(&*typec) != Some(0) {
            return TestResult::Fail("UCSI connector not published as extcon0");
        }
        if typec.name() != "\\_SB.UCSI:1"
            || typec.power_role() != narf_drivers_extcon::typec::PowerRole::Source
            || typec.data_role() != narf_drivers_extcon::typec::DataRole::Host
            || typec.orientation() != narf_drivers_extcon::typec::Orientation::Normal
            || !typec.cable_state(narf_drivers_extcon::cable::Cable::Dp)
        {
            return TestResult::Fail("UCSI connector firmware state not reflected in class");
        }
        // A repeat publish of identical state adds no second entry.
        publish_for_test(&c);
        if narf_drivers_extcon::typec_class::TYPEC_REGISTRY
            .lock()
            .len()
            != 1
        {
            return TestResult::Fail("repeat publish duplicated the TYPEC_REGISTRY entry");
        }
        // Disconnect clears roles but keeps the single entry.
        let mut off = c.clone();
        off.connected = false;
        off.source = false;
        off.usb = false;
        off.active_mode = None;
        publish_for_test(&off);
        if narf_drivers_extcon::typec_class::TYPEC_REGISTRY
            .lock()
            .len()
            != 1
            || typec.power_role() != narf_drivers_extcon::typec::PowerRole::Dual
        {
            return TestResult::Fail("disconnect should keep one entry and clear roles");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usbpd/ucsi-publish",
        ucsi_publish_registers_typec_connector
    );
}

/// UCSI connector-status handling: a change indication for a connector that
/// does not exist is refused, an empty change word is a no-op, and a change
/// is only acknowledged back to the PPM when one is actually pending;
/// otherwise it is recorded for the Type-C class surface without an ack
/// write.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UcsiAckInput {
    /// change bits.
    pub change_bits: u32,
    /// connector.
    pub connector: u32,
    /// connector count.
    pub connector_count: u32,
    /// ack pending.
    pub ack_pending: bool,
}

/// Outcome of the connector-change acknowledgement decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UcsiAckDecision {
    /// AckChange.
    AckChange,
    /// RecordOnly.
    RecordOnly,
    /// NoChange.
    NoChange,
    /// RefuseConnector.
    RefuseConnector,
}

/// Decide the ucsi ack outcome. Rules are ordered: the first matching guard
/// wins, so refusal and deferral states take precedence over the admitting
/// outcome.
#[allow(dead_code)]
pub fn decide_ucsi_ack(input: UcsiAckInput) -> UcsiAckDecision {
    if input.connector >= input.connector_count {
        return UcsiAckDecision::RefuseConnector;
    }
    if input.change_bits == 0 {
        return UcsiAckDecision::NoChange;
    }
    if !input.ack_pending {
        return UcsiAckDecision::RecordOnly;
    }
    UcsiAckDecision::AckChange
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn ucsi_ack_decision_code(decision: UcsiAckDecision) -> u32 {
    match decision {
        UcsiAckDecision::AckChange => 0,
        UcsiAckDecision::RecordOnly => 1,
        UcsiAckDecision::NoChange => 2,
        UcsiAckDecision::RefuseConnector => 3,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn ucsi_ack_is_refusal(decision: UcsiAckDecision) -> bool {
    matches!(decision, UcsiAckDecision::RefuseConnector)
}

#[cfg(feature = "kernel-test")]
mod ucsi_ack_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_ucsi_ack_wave3700() -> TestResult {
        if decide_ucsi_ack(UcsiAckInput {
            change_bits: 1,
            connector: 2,
            connector_count: 2,
            ack_pending: true,
        }) != UcsiAckDecision::RefuseConnector
        {
            return TestResult::Fail("ucsi-ack decision wrong");
        }
        if decide_ucsi_ack(UcsiAckInput {
            change_bits: 0,
            connector: 0,
            connector_count: 2,
            ack_pending: true,
        }) != UcsiAckDecision::NoChange
        {
            return TestResult::Fail("ucsi-ack decision wrong");
        }
        if decide_ucsi_ack(UcsiAckInput {
            change_bits: 4,
            connector: 1,
            connector_count: 2,
            ack_pending: false,
        }) != UcsiAckDecision::RecordOnly
        {
            return TestResult::Fail("ucsi-ack decision wrong");
        }
        if decide_ucsi_ack(UcsiAckInput {
            change_bits: 4,
            connector: 1,
            connector_count: 2,
            ack_pending: true,
        }) != UcsiAckDecision::AckChange
        {
            return TestResult::Fail("ucsi-ack decision wrong");
        }
        if ucsi_ack_decision_code(UcsiAckDecision::AckChange) != 0 {
            return TestResult::Fail("ucsi-ack decision code wrong");
        }
        if !ucsi_ack_is_refusal(UcsiAckDecision::RefuseConnector) {
            return TestResult::Fail("ucsi-ack refusal class wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usbpd/src", smoke_ucsi_ack_wave3700);
}
