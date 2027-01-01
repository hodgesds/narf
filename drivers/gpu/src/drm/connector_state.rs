// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Connector state the DRM core keeps for every connector, whatever driver
//! publishes it, and the probe helper over it.
//!
//! Drivers publish what they detect into [`Connector`] (`status`, `modes`)
//! and [`super::card::NativeOutput`] (EDID, exact timings). The core adds
//! what Linux keeps in `struct drm_connector` itself:
//!
//! - `force` — the `status` sysfs override (`drm_connector_force`);
//! - `dpms` — `connector->dpms`, as
//!   `drm_atomic_helper_update_legacy_modeset_state` leaves it after a
//!   commit (starts `On`: a connector is zero-allocated and
//!   `DRM_MODE_DPMS_ON` is 0);
//! - `status`, the EDID and `epoch_counter` as last probed, which
//!   `check_connector_changed` compares to decide on a hotplug uevent;
//! - what the driver's `->detect` sensed at the last `status` reprobe
//!   (`crate::drm::connector_detect`) when that contradicts what the driver
//!   publishes: Linux's core stores `->detect`'s result in
//!   `connector->status`; a NARF driver publishes its detection itself,
//!   possibly a hotplug pass later, so the sense stands until the driver
//!   publishes a different status.
//!
//! The probe helper (`drm_helper_probe_single_connector_modes`) turns the
//! published detection plus the force into the status, mode list and EDID
//! that GETCONNECTOR, the EDID property blob and
//! `/sys/class/drm/card<N>-<connector>/` all report.
//!
//! Linux references (v7.4): `drivers/gpu/drm/drm_connector.c`
//! (`drm_connector_enum_list`, `drm_get_connector_status_name`,
//! `drm_dpms_enum_list`), `drm_probe_helper.c`
//! (`drm_helper_probe_single_connector_modes`, `drm_helper_probe_detect`,
//! `check_connector_changed`), `drm_sysfs.c::status_store`,
//! `drm_atomic_helper.c::drm_atomic_helper_update_legacy_modeset_state`,
//! `drm_edid.c` (`drm_add_modes_noedid`,
//! `_drm_edid_connector_property_update`) and `drm_modes.c`
//! (`drm_mode_compare`, `drm_set_preferred_mode`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::card::{Card, Connector, ConnectorStatus, ConnectorType};
use super::ioctl::DrmModeModeInfo;

impl ConnectorType {
    /// `drm_connector_enum_list[type].name`: the stem of the connector's
    /// name (`drm_connector_init_only`: `"%s-%d"`).
    pub const fn linux_name(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Vga => "VGA",
            Self::Dvii => "DVI-I",
            Self::Dvid => "DVI-D",
            Self::Dvia => "DVI-A",
            Self::Composite => "Composite",
            Self::Svideo => "SVIDEO",
            Self::Lvds => "LVDS",
            Self::Component => "Component",
            Self::NinePinDin => "DIN",
            Self::DisplayPort => "DP",
            Self::HdmiA => "HDMI-A",
            Self::HdmiB => "HDMI-B",
            Self::Tv => "TV",
            Self::Edp => "eDP",
            Self::Virtual => "Virtual",
            Self::Dsi => "DSI",
            Self::Dpi => "DPI",
            Self::Writeback => "Writeback",
            Self::Spi => "SPI",
            Self::Usb => "USB",
        }
    }
}

impl ConnectorStatus {
    /// `drm_get_connector_status_name`.
    pub const fn linux_name(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Disconnected => "disconnected",
            Self::Unknown => "unknown",
        }
    }
}

impl Connector {
    /// `connector->name`: `"<type>-<type id>"`, e.g. `DP-1`, `HDMI-A-2`.
    pub fn linux_name(&self) -> String {
        format!(
            "{}-{}",
            self.connector_type.linux_name(),
            self.connector_type_id
        )
    }
}

/// `enum drm_connector_force`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum ConnectorForce {
    /// `DRM_FORCE_UNSPECIFIED`: the driver's detection decides.
    #[default]
    Unspecified,
    /// `DRM_FORCE_OFF`.
    Off,
    /// `DRM_FORCE_ON`.
    On,
    /// `DRM_FORCE_ON_DIGITAL`.
    OnDigital,
}

impl ConnectorForce {
    /// `status_store`'s keywords, compared as `sysfs_streq` does: the
    /// written string up to its NUL, one trailing newline ignored. `None`
    /// for anything else (`-EINVAL`).
    pub fn from_sysfs(buf: &[u8]) -> Option<Self> {
        let s = buf.split(|&b| b == 0).next().unwrap_or(&[]);
        let s = s.strip_suffix(b"\n").unwrap_or(s);
        Some(match s {
            b"detect" => Self::Unspecified,
            b"on" => Self::On,
            b"on-digital" => Self::OnDigital,
            b"off" => Self::Off,
            _ => return None,
        })
    }

    /// The status a forced connector reports, `None` when not forced.
    pub const fn status(self) -> Option<ConnectorStatus> {
        match self {
            Self::Unspecified => None,
            Self::Off => Some(ConnectorStatus::Disconnected),
            Self::On | Self::OnDigital => Some(ConnectorStatus::Connected),
        }
    }
}

/// `DRM_MODE_DPMS_*`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Dpms {
    #[default]
    On = 0,
    Standby = 1,
    Suspend = 2,
    Off = 3,
}

impl Dpms {
    /// `drm_get_dpms_name` (`drm_dpms_enum_list`).
    pub const fn linux_name(self) -> &'static str {
        match self {
            Self::On => "On",
            Self::Standby => "Standby",
            Self::Suspend => "Suspend",
            Self::Off => "Off",
        }
    }
}

/// The core's own state of one connector (see the module docs).
#[derive(Clone, Debug)]
pub struct ConnectorCore {
    /// The connector (KMS object id).
    pub connector: u32,
    /// `connector->force`.
    pub force: ConnectorForce,
    /// `connector->dpms`.
    pub dpms: Dpms,
    /// `connector->status` as of the last probe.
    pub status: ConnectorStatus,
    /// `connector->epoch_counter`.
    pub epoch_counter: u64,
    /// `connector->edid_blob_ptr` as of the last probe.
    edid: Option<narf_lib::tcb_arena::TcbVec<u8>>,
    /// The CRTC the connector was routed to when the legacy modeset state
    /// was last updated.
    crtc: Option<u32>,
    /// `->detect`'s sense at the last reprobe and the published status it
    /// contradicted; spent once the driver publishes another status.
    sensed: Option<(ConnectorStatus, ConnectorStatus)>,
}

/// `DRM_MODE_TYPE_PREFERRED`.
const TYPE_PREFERRED: u32 = 1 << 3;
/// `DRM_MODE_TYPE_DRIVER`.
const TYPE_DRIVER: u32 = 1 << 6;
/// `DRM_MODE_FLAG_*` sync polarities and interlace.
const FLAG_PHSYNC: u32 = 1 << 0;
const FLAG_NHSYNC: u32 = 1 << 1;
const FLAG_PVSYNC: u32 = 1 << 2;
const FLAG_NVSYNC: u32 = 1 << 3;
const FLAG_INTERLACE: u32 = 1 << 4;

/// A mode's name as `modes_show` prints it: the name the driver gave it,
/// else `drm_mode_set_name`'s `"<h>x<v>[i]"`.
pub fn mode_name(mode: &DrmModeModeInfo) -> String {
    let len = mode
        .name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(mode.name.len());
    match core::str::from_utf8(&mode.name[..len]) {
        Ok(name) if !name.is_empty() => String::from(name),
        _ => format!(
            "{}x{}{}",
            mode.hdisplay,
            mode.vdisplay,
            if mode.flags & FLAG_INTERLACE != 0 {
                "i"
            } else {
                ""
            }
        ),
    }
}

/// `drm_add_modes_noedid(connector, 1024, 768)`: the DMT modes no larger
/// than 1024x768 refreshing at no more than 61 Hz, then
/// `drm_set_preferred_mode(640, 480)` on DisplayPort, sorted as
/// `drm_mode_sort` (`drm_mode_compare`: preferred first, then larger area,
/// higher refresh, higher clock). The interlaced 1024x768 refreshes at 87
/// Hz, so none is interlaced and `drm_mode_validate_flag` prunes nothing.
pub fn noedid_modes(connector_type: ConnectorType) -> Vec<DrmModeModeInfo> {
    let mut modes: Vec<DrmModeModeInfo> = narf_edid::modes::DMT_MODES
        .into_iter()
        .filter(|m| m.h[0] <= 1024 && m.v[0] <= 768 && m.refresh_hz() <= 61)
        .map(|m| {
            let timing = m.detailed();
            let mut info = DrmModeModeInfo {
                clock: m.clock_khz,
                hdisplay: m.h[0],
                hsync_start: m.h[1],
                hsync_end: m.h[2],
                htotal: m.h[3],
                vdisplay: m.v[0],
                vsync_start: m.v[1],
                vsync_end: m.v[2],
                vtotal: m.v[3],
                vrefresh: m.refresh_hz(),
                flags: (if timing.h_sync_positive {
                    FLAG_PHSYNC
                } else {
                    FLAG_NHSYNC
                }) | (if timing.v_sync_positive {
                    FLAG_PVSYNC
                } else {
                    FLAG_NVSYNC
                }) | (if m.interlaced() { FLAG_INTERLACE } else { 0 }),
                r#type: TYPE_DRIVER,
                ..Default::default()
            };
            if connector_type == ConnectorType::DisplayPort && (m.h[0], m.v[0]) == (640, 480) {
                info.r#type |= TYPE_PREFERRED;
            }
            let name = mode_name(&info);
            let n = name.len().min(info.name.len() - 1);
            info.name[..n].copy_from_slice(&name.as_bytes()[..n]);
            info
        })
        .collect();
    let key = |m: &DrmModeModeInfo| {
        (
            m.r#type & TYPE_PREFERRED != 0,
            u32::from(m.hdisplay) * u32::from(m.vdisplay),
            m.vrefresh,
            m.clock,
        )
    };
    // Stable, as list_sort is: equal modes keep their table order.
    modes.sort_by_key(|m| core::cmp::Reverse(key(m)));
    modes
}

impl Card {
    /// The core state of connector `id`, if it has any yet.
    pub fn connector_core(&self, id: u32) -> Option<&ConnectorCore> {
        self.connector_core.iter().find(|c| c.connector == id)
    }

    /// The core state of connector `id`, created from what the connector
    /// reports now when it has none (no force, DPMS on, epoch 0). `None`
    /// for an unknown connector.
    fn connector_core_mut(&mut self, id: u32) -> Option<&mut ConnectorCore> {
        if self.connector_core(id).is_none() {
            let status = self.connector(id).ok()?.status;
            let edid = self.connector_probed_edid(id);
            self.connector_core.push(ConnectorCore {
                connector: id,
                force: ConnectorForce::Unspecified,
                dpms: Dpms::On,
                status,
                epoch_counter: 0,
                edid,
                crtc: None,
                sensed: None,
            });
        }
        self.connector_core.iter_mut().find(|c| c.connector == id)
    }

    /// `connector->force`.
    pub fn connector_force(&self, id: u32) -> ConnectorForce {
        self.connector_core(id)
            .map_or(ConnectorForce::Unspecified, |c| c.force)
    }

    /// The unforced detection of connector `id`: what the driver's
    /// `->detect` sensed at the last `status` reprobe while the driver
    /// still publishes the status that sense contradicted, else the
    /// driver's published status. `None` for an unknown connector.
    pub fn connector_detected_status(&self, id: u32) -> Option<ConnectorStatus> {
        let published = self.connector(id).ok()?.status;
        Some(
            self.connector_core(id)
                .and_then(|c| c.sensed)
                .filter(|&(_, at)| at == published)
                .map_or(published, |(sensed, _)| sensed),
        )
    }

    /// The status GETCONNECTOR and sysfs `status` report: the forced one,
    /// else the detected one. `None` for an unknown connector.
    pub fn connector_reported_status(&self, id: u32) -> Option<ConnectorStatus> {
        let detected = self.connector_detected_status(id)?;
        Some(self.connector_force(id).status().unwrap_or(detected))
    }

    /// Whether the connector probes as disconnected although its driver
    /// still publishes a sink: forced off, or `->detect` sensed the sink
    /// gone. Its modes and EDID are dropped then
    /// (`drm_helper_probe_single_connector_modes` on a disconnected
    /// connector).
    fn probed_gone(&self, id: u32) -> bool {
        match self.connector_force(id) {
            ConnectorForce::Off => true,
            ConnectorForce::Unspecified => {
                self.connector(id)
                    .is_ok_and(|c| c.status != ConnectorStatus::Disconnected)
                    && self.connector_detected_status(id) == Some(ConnectorStatus::Disconnected)
            }
            ConnectorForce::On | ConnectorForce::OnDigital => false,
        }
    }

    /// `connector->modes`: the driver's exact native timings, or its mode
    /// list in wire form. A connector forced off, or sensed gone by
    /// `->detect`, has none (it probes as disconnected and
    /// `drm_mode_prune_invalid` drops every stale mode).
    /// One forced on without modes gets `drm_add_modes_noedid`'s, on a card
    /// that can program an arbitrary timing.
    ///
    /// LINUX-GAP: a card with native outputs only scans out the timings
    /// its driver admitted (`Card::accepts_mode`), so the no-EDID fallback
    /// is pruned there as an invalid mode; and an unforced connected
    /// connector shows the driver's own (possibly empty) list, as NARF
    /// drivers publish complete mode lists.
    pub fn connector_probed_modes(&self, id: u32) -> Vec<DrmModeModeInfo> {
        let Ok(conn) = self.connector(id) else {
            return Vec::new();
        };
        let force = self.connector_force(id);
        if self.probed_gone(id) {
            return Vec::new();
        }
        let modes: Vec<DrmModeModeInfo> = match self.native_output(id) {
            Some(n) => n.timings.clone().into(),
            None => conn
                .modes
                .iter()
                .map(crate::drm::ioctl::mode_to_wire)
                .collect(),
        };
        if modes.is_empty() && force.status().is_some() && self.native.is_empty() {
            return noedid_modes(conn.connector_type);
        }
        modes
    }

    /// Reading the EDID property needs only the blob's presence. Avoid
    /// cloning or synthesizing its contents while checking an async flip.
    pub(crate) fn connector_has_edid(&self, id: u32) -> bool {
        self.connector(id).is_ok_and(|conn| {
            !self.probed_gone(id)
                && self
                    .native_output(id)
                    .map_or_else(|| !conn.modes.is_empty(), |native| native.edid.is_some())
        })
    }

    /// `connector->edid_blob_ptr`: the sink's EDID a native driver read,
    /// or the EDID synthesized from the first mode for a card without
    /// one; none for a connector forced off or sensed gone
    /// (`drm_connector_update_edid_property(connector, NULL)`).
    pub fn connector_probed_edid(&self, id: u32) -> Option<narf_lib::tcb_arena::TcbVec<u8>> {
        let conn = self.connector(id).ok()?;
        if self.probed_gone(id) {
            return None;
        }
        if let Some(native) = self.native_output(id) {
            return native.edid.clone();
        }
        let m = conn.modes.first()?;
        Some(
            crate::drm::edid_gen::synth_edid(m.width, m.height, u32::from(m.refresh_hz))
                .into_iter()
                .collect(),
        )
    }

    /// The CRTC connector `conn` is routed to: its encoder's.
    fn routed_crtc(&self, conn: &Connector) -> Option<u32> {
        self.encoder(conn.encoder_id?).ok()?.crtc_id
    }

    /// `enabled_show`: `connector->encoder` is set, i.e. the connector is
    /// routed to a CRTC.
    pub fn connector_enabled(&self, id: u32) -> bool {
        self.connector(id)
            .ok()
            .and_then(|c| self.routed_crtc(c))
            .is_some()
    }

    /// `connector->dpms` (see [`Card::update_legacy_modeset_state`]).
    pub fn connector_dpms(&self, id: u32) -> Dpms {
        self.connector_core(id).map_or(Dpms::On, |c| c.dpms)
    }

    /// `drm_atomic_helper_update_legacy_modeset_state`'s DPMS update, run
    /// after every commit: a connector that left its CRTC goes `Off`; one
    /// routed to a CRTC follows that CRTC's `active` (a commit that routes
    /// a connector or switches its CRTC is a modeset of that CRTC, which
    /// takes in all its connectors). A connector never routed keeps the
    /// `On` it was created with.
    pub fn update_legacy_modeset_state(&mut self) {
        // Only connector_core changes below. The routes and CRTCs remain
        // stable, so each flip can read them without a temporary routing Vec.
        for i in 0..self.connectors.len() {
            let connector = &self.connectors[i];
            let id = connector.id;
            let crtc = self.routed_crtc(connector);
            let active = crtc.is_some_and(|id| self.crtc(id).is_ok_and(|crtc| crtc.enabled));
            let Some(core) = self.connector_core_mut(id) else {
                continue;
            };
            match (crtc, core.crtc) {
                (Some(_), _) => core.dpms = if active { Dpms::On } else { Dpms::Off },
                (None, Some(_)) => core.dpms = Dpms::Off,
                (None, None) => {}
            }
            core.crtc = crtc;
        }
    }

    /// The EDID half of `_drm_edid_connector_property_update`: a
    /// connector whose EDID blob changed (or went away) moves its epoch.
    fn note_probed_edid(&mut self, id: u32) {
        let edid = self.connector_probed_edid(id);
        if let Some(core) = self.connector_core_mut(id) {
            if core.edid.is_some()
                && core.edid.as_ref().map(|e| e.as_slice()) != edid.as_ref().map(|e| e.as_slice())
            {
                core.epoch_counter += 1;
            }
            core.edid = edid;
        }
    }

    /// `status_store` from a sysfs write without a driver `->detect`: see
    /// [`Card::store_connector_force_sensed`].
    pub fn store_connector_force(
        &mut self,
        id: u32,
        force: Option<ConnectorForce>,
    ) -> Option<bool> {
        self.store_connector_force_sensed(id, force, None)
    }

    /// `status_store` from a sysfs write: `force` (`None` for a string
    /// `status_store` refuses, which leaves the force alone), then — when
    /// the force changed, or the connector is (still) not forced — the
    /// `fill_modes` reprobe (`drm_helper_probe_single_connector_modes`):
    /// a forced status, or the detection (moving the epoch when it
    /// differs), then the EDID. `sensed` is what the driver's `->detect`
    /// reported for the unforced reprobe (`drm_helper_probe_detect`; the
    /// caller runs it, without the card lock, before this); `None` keeps
    /// the published detection. Returns `Some(true)` when the status
    /// changed, which is when Linux queues a `HOTPLUG=1` uevent
    /// (`mode_config.delayed_event`); `None` for an unknown connector.
    ///
    /// LINUX-GAP: no driver has a `->force` hook.
    pub fn store_connector_force_sensed(
        &mut self,
        id: u32,
        force: Option<ConnectorForce>,
        sensed: Option<ConnectorStatus>,
    ) -> Option<bool> {
        let published = self.connector(id).ok()?.status;
        let core = self.connector_core_mut(id)?;
        let old_force = core.force;
        if let Some(force) = force {
            core.force = force;
        }
        let force = core.force;
        if old_force == force && force != ConnectorForce::Unspecified {
            return Some(false);
        }
        if force != ConnectorForce::Unspecified {
            // A forced connector is not detected.
            core.sensed = None;
        } else if let Some(sensed) = sensed {
            core.sensed = (sensed != published).then_some((sensed, published));
        }
        let detected = self.connector_detected_status(id)?;
        let core = self.connector_core_mut(id)?;
        let old_status = core.status;
        core.status = match force.status() {
            Some(forced) => forced,
            None => {
                if detected != old_status {
                    core.epoch_counter += 1;
                }
                detected
            }
        };
        let changed = core.status != old_status;
        self.note_probed_edid(id);
        Some(changed)
    }

    /// `check_connector_changed` for every connector not forced (as
    /// `output_poll_execute` skips forced ones): the detection and EDID
    /// against those of the last probe; returns the connectors
    /// whose epoch moved, each owed a `HOTPLUG=1 CONNECTOR=<id>` uevent
    /// (`drm_helper_hpd_irq_event`). A connector seen for the first time
    /// records its state without counting as changed; the state of a
    /// connector that is gone is dropped.
    pub fn check_connectors_changed(&mut self) -> Vec<u32> {
        let ids: Vec<u32> = self.connectors.iter().map(|c| c.id).collect();
        self.connector_core.retain(|c| ids.contains(&c.connector));
        let mut changed = Vec::new();
        for id in ids {
            let fresh = self.connector_core(id).is_none();
            let Ok(published) = self.connector(id).map(|c| c.status) else {
                continue;
            };
            let Some(detected) = self.connector_detected_status(id) else {
                continue;
            };
            let Some(core) = self.connector_core_mut(id) else {
                continue;
            };
            // A sense the driver has since overtaken is spent.
            if core.sensed.is_some_and(|(_, at)| at != published) {
                core.sensed = None;
            }
            if fresh || core.force != ConnectorForce::Unspecified {
                continue;
            }
            let epoch = core.epoch_counter;
            if detected != core.status {
                core.epoch_counter += 1;
            }
            core.status = detected;
            self.note_probed_edid(id);
            if self
                .connector_core(id)
                .is_some_and(|c| c.epoch_counter != epoch)
            {
                changed.push(id);
            }
        }
        changed
    }
}
