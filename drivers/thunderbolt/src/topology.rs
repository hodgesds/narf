// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Live USB4 router enumeration. Bounded capability chains and topology depth;
//! router identities are scoped by NHI domain, never by a global last device.
use super::{
    cm::{compose_downstream, route_depth, CfgSpace, TB_HOP_MASK, TB_ROUTE_SHIFT},
    control::{Config, Control, Link},
    retimer::{self, Retimer},
    ring::{Error, Ring},
};
use alloc::{boxed::Box, vec::Vec};
use core::{fmt::Write as _, future::Future, pin::Pin};
use narf_lib::sync::SharedRegistryLock;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    pub number: u8,
    pub kind: u32,
    pub adapter_cap: u16,
    pub phy_cap: u16,
    pub usb4_cap: u16,
    pub max_in_hop: u16,
    pub max_out_hop: u16,
    pub total_credits: u16,
    pub secondary: bool,
    /// Whether this lane adapter's link is bonded (dual-lane), as
    /// Linux tracks in `tb_port.bonded`: `tb_switch_link_init`
    /// (switch.c:2935-2965) sets it from the current link width, and
    /// `tb_port_lane_bonding_enable` (switch.c:1139) sets it when
    /// bonding is enabled. Set by the scan's bonding attempt
    /// (#2032); a single-width link leaves it false.
    pub bonded: bool,
    /// Retimers enumerated on this port's link (lane adapters
    /// only), in index order from this router. Empty when the link
    /// carries no retimers — or when enumeration faulted, in which
    /// case `retimer_fault` says why.
    pub retimers: Vec<Retimer>,
    /// The typed fault from the last retimer enumeration of this
    /// port's link (a bonding disagreement, a refused or garbage
    /// sideband reply, a timeout), or None when enumeration
    /// completed — including the no-retimer case.
    pub retimer_fault: Option<retimer::Error>,
    /// Link generation of this lane adapter's link (2, 3 or 4),
    /// decoded from LANE_ADP_CS_1 CURRENT_SPEED during scan as
    /// Linux `tb_port_get_link_generation` (switch.c:961) does;
    /// 0 when unknown (non-lane adapter, no phy capability, or
    /// the register could not be read). Source data for the
    /// Linux `rx_speed`/`tx_speed` device attributes.
    pub link_generation: u32,
    /// Current link width in `enum tb_link_width` values
    /// (SINGLE=1, DUAL=2, ASYM_TX=4, ASYM_RX=8) from
    /// LANE_ADP_CS_1 CURRENT_WIDTH; 0 when unknown. Source data
    /// for the Linux `rx_lanes`/`tx_lanes` attributes.
    pub link_width: u32,
}
/// `TB_TYPE_INACTIVE` (Linux `tb_regs.h:269`): the adapter type of a
/// port that is not there.
pub const TB_TYPE_INACTIVE: u32 = 0x000000;
/// `TB_CFG_ERROR_INVALID_CONFIG_SPACE` (Linux `tb_msgs.h:25`): the
/// error an unimplemented adapter answers a port config read with.
pub(crate) const CFG_ERROR_INVALID_CONFIG_SPACE: u8 = 2;
impl Port {
    /// An unimplemented adapter: Linux marks it disabled and leaves its
    /// (zero-allocated) config space untouched, so its type reads
    /// `TB_TYPE_INACTIVE` and no scan, tunnel or hotplug path uses it
    /// (`tb_init_port`, switch.c:715-722).
    pub(crate) fn inactive(number: u8) -> Self {
        Self {
            number,
            kind: TB_TYPE_INACTIVE,
            adapter_cap: 0,
            phy_cap: 0,
            usb4_cap: 0,
            max_in_hop: 0,
            max_out_hop: 0,
            total_credits: 0,
            secondary: false,
            bonded: false,
            retimers: Vec::new(),
            retimer_fault: None,
            link_generation: 0,
            link_width: 0,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Router {
    pub route: u64,
    pub upstream: u8,
    pub vendor: u16,
    pub device: u16,
    /// USB4 version from ROUTER_CS_4 (bits 31:29): 1 for USB4 v1,
    /// 2 for USB4 v2. Read during scan (a version-0 legacy router
    /// is refused there); previously discarded.
    pub version: u32,
    /// DROM identity (vendor/device names, UID), read during scan
    /// over the USB4 DROM-read router operation and parsed by
    /// `drom::parse` (#3749); UID-only when the DROM read is
    /// refused (host routers may answer -EOPNOTSUPP, as Linux
    /// notes). `None` when neither answered: sysfs then omits
    /// `vendor_name`/`device_name`/`unique_id` rather than
    /// fabricating them.
    pub identity: Option<super::drom::Identity>,
    /// NVM firmware version `(major, minor)` from NVM offset 8
    /// (`NVM_VERSION`, Linux `tb_nvm_read_version`), read during
    /// scan over the USB4 NVM-read router operation. `None` when
    /// the read is refused or reports 0.0 (safe mode / no
    /// upgradeable NVM): sysfs omits `nvm_version` then.
    pub nvm_version: Option<(u32, u32)>,
    pub ports: Vec<Port>,
}
impl Router {
    /// Thunderbolt generation for the Linux `generation` device
    /// attribute, which contains 4 for USB4
    /// (Documentation/ABI/testing/sysfs-bus-thunderbolt). `None`
    /// for a version this CM does not scan.
    pub fn generation(&self) -> Option<u32> {
        match self.version {
            1 | 2 => Some(4),
            _ => None,
        }
    }
    /// The device's unique id, when one could be read — what tells
    /// one device from another at the same route.
    pub fn uid(&self) -> Option<u64> {
        self.identity.as_ref().and_then(|identity| identity.uid)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Domain {
    pub id: u32,
    pub routers: Vec<Router>,
}
static DOMAINS: SharedRegistryLock<Vec<Domain>> = SharedRegistryLock::new(Vec::new());
pub fn domains() -> Vec<Domain> {
    DOMAINS.lock().clone()
}

/// ROUTER_CS_4 plug-events delay (bits 7:0, in ms) a USB4 router is
/// configured with. Linux `tb_switch_configure` (switch.c:2635):
/// `sw->config.plug_events_delay = 0xa`.
pub(crate) const ROUTER_CS_4_PLUG_EVENTS_DELAY: u32 = 0x0a;
/// ROUTER_CS_4 CMUV (bits 15:8) for USB4 v1 / v2 routers. Linux
/// `tb_regs.h:201-202`, chosen by `usb4_switch_version(sw) < 2` in
/// `tb_switch_configure` (switch.c:2631-2634).
pub(crate) const ROUTER_CS_4_CMUV_V1: u32 = 0x10;
pub(crate) const ROUTER_CS_4_CMUV_V2: u32 = 0x20;

/// Lane adapter capability constants. Linux `tb_regs.h:339-371`
/// (LANE_ADP_CS_0/1) and `include/linux/thunderbolt.h:186-197`
/// (`enum tb_link_width`: SINGLE = BIT(0), DUAL = BIT(1),
/// ASYM_TX = BIT(2), ASYM_RX = BIT(3)).
pub(crate) const LANE_ADP_CS_0: u16 = 0x00;
pub(crate) const LANE_ADP_CS_0_SUPPORTED_WIDTH_MASK: u32 = 0x03f0_0000; // GENMASK(25, 20)
pub(crate) const LANE_ADP_CS_0_SUPPORTED_WIDTH_SHIFT: u32 = 20;
pub(crate) const LANE_ADP_CS_0_SUPPORTED_WIDTH_DUAL: u32 = 0x2;
pub(crate) const LANE_ADP_CS_1: u16 = 0x01;
pub(crate) const LANE_ADP_CS_1_TARGET_WIDTH_MASK: u32 = 0x30; // GENMASK(5, 4)
pub(crate) const LANE_ADP_CS_1_TARGET_WIDTH_SHIFT: u32 = 4;
pub(crate) const LANE_ADP_CS_1_TARGET_WIDTH_SINGLE: u32 = 0x1;
pub(crate) const LANE_ADP_CS_1_TARGET_WIDTH_DUAL: u32 = 0x3;
pub(crate) const LANE_ADP_CS_1_LB: u32 = 1 << 15;
pub(crate) const LANE_ADP_CS_1_CURRENT_WIDTH_MASK: u32 = 0x03f0_0000; // GENMASK(25, 20)
pub(crate) const LANE_ADP_CS_1_CURRENT_WIDTH_SHIFT: u32 = 20;
pub(crate) const LANE_ADP_CS_1_CURRENT_SPEED_MASK: u32 = 0x000f_0000; // GENMASK(19, 16)
pub(crate) const LANE_ADP_CS_1_CURRENT_SPEED_SHIFT: u32 = 16;
pub(crate) const LANE_ADP_CS_1_CURRENT_SPEED_GEN3: u32 = 0x4;
pub(crate) const LANE_ADP_CS_1_CURRENT_SPEED_GEN4: u32 = 0x2;
/// USB4 adapter capability PORT_CS_18 bonding-enabled bit. Linux
/// `tb_regs.h:384-385`; `usb4_switch_lane_bonding_possible`
/// (usb4.c:402-414) requires it on the upstream port.
pub(crate) const PORT_CS_18: u16 = 0x12;
pub(crate) const PORT_CS_18_BE: u32 = 1 << 8;
/// `enum tb_link_width` values (include/linux/thunderbolt.h:192-197).
pub(crate) const LINK_WIDTH_SINGLE: u32 = 1;
pub(crate) const LINK_WIDTH_DUAL: u32 = 2;
pub(crate) const LINK_WIDTH_ASYM_TX: u32 = 4;
pub(crate) const LINK_WIDTH_ASYM_RX: u32 = 8;
/// `tb_port_wait_for_link_width` timeout in the bonding path
/// (switch.c:3010: `tb_port_wait_for_link_width(down, width, 100)`).
pub(crate) const BOND_WAIT_TIMEOUT_MS: u64 = 100;

pub(crate) async fn wait_bit(
    ctl: &mut impl Config,
    route: u64,
    offset: u16,
    bit: u32,
    set: bool,
) -> Result<u32, Error> {
    let deadline = narf_time::Deadline::after_ms(500);
    loop {
        let value = ctl.read(route, 0, CfgSpace::Switch, offset, 1).await?[0];
        if (value & bit != 0) == set {
            return Ok(value);
        }
        if deadline.expired() {
            return Err(Error::Timeout);
        }
        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(10).as_instant()).await;
    }
}
pub(crate) async fn router_operation(
    ctl: &mut impl Config,
    route: u64,
    opcode: u16,
    metadata: u32,
) -> Result<(u8, u32), Error> {
    let (status, metadata, _) = router_operation_data(ctl, route, opcode, metadata, 0).await?;
    Ok((status, metadata))
}

/// One USB4 router operation with a data read-back: metadata to
/// ROUTER_CS_25, opcode + OV to ROUTER_CS_26, wait for OV to
/// clear, then `rx_dwords` of result data from ROUTER_CS_9 —
/// Linux `usb4_native_switch_op` (usb4.c). Status is ROUTER_CS_26
/// bits 29:24; bit 30 is the operation-error flag.
pub(crate) async fn router_operation_data(
    ctl: &mut impl Config,
    route: u64,
    opcode: u16,
    metadata: u32,
    rx_dwords: u8,
) -> Result<(u8, u32, Vec<u32>), Error> {
    ctl.write(route, 0, CfgSpace::Switch, 25, &[metadata])
        .await?;
    ctl.write(route, 0, CfgSpace::Switch, 26, &[opcode as u32 | (1 << 31)])
        .await?;
    let value = wait_bit(ctl, route, 26, 1 << 31, false).await?;
    if value & (1 << 30) != 0 {
        return Err(Error::Remote(0xff));
    }
    let metadata = ctl.read(route, 0, CfgSpace::Switch, 25, 1).await?[0];
    let data = if rx_dwords == 0 {
        Vec::new()
    } else {
        ctl.read(route, 0, CfgSpace::Switch, 9, rx_dwords).await?
    };
    Ok((((value >> 24) & 63) as u8, metadata, data))
}

/// `USB4_SWITCH_OP_DROM_READ` (Linux usb4.c): metadata carries
/// the dword count in bits 19:15 and the dword address in
/// bits 14:2; up to 16 dwords (64 bytes) per operation.
pub(crate) const OP_DROM_READ: u16 = 0x24;
/// `USB4_SWITCH_OP_NVM_READ`: metadata carries the dword count
/// in bits 27:24 and the dword address in bits 23:2.
pub(crate) const OP_NVM_READ: u16 = 0x22;
/// Dwords per router-operation data transfer (`USB4_DATA_DWORDS`).
const OP_DATA_DWORDS: usize = 16;
/// Retries per DROM/NVM block (`USB4_DATA_RETRIES`).
const OP_DATA_RETRIES: usize = 3;

/// Read `dwords` dwords of router DROM at dword address
/// `dwaddress` (Linux `usb4_switch_drom_read_block`).
async fn drom_read_block(
    ctl: &mut impl Config,
    route: u64,
    dwaddress: u32,
    dwords: usize,
) -> Result<Vec<u32>, Error> {
    let metadata = (((dwords as u32) << 15) & (0x1f << 15)) | ((dwaddress << 2) & 0x7ffc);
    let (status, _, data) =
        router_operation_data(ctl, route, OP_DROM_READ, metadata, dwords as u8).await?;
    if status != 0 {
        return Err(Error::Remote(status));
    }
    Ok(data)
}

/// Best-effort router identity for sysfs: UID from ROUTER_CS_7
/// (Linux `usb4_switch_read_uid`) plus the DROM image read over
/// `OP_DROM_READ` and parsed by `drom::parse` (Linux
/// `tb_drom_read` / `usb4_switch_drom_read`). A refused DROM
/// read (host routers may not support it) leaves a UID-only
/// identity; a zero UID and no DROM leaves `None` — identity
/// attributes are omitted, never fabricated. DROM failure never
/// fails the scan (Linux made DROM reads non-compulsory).
async fn read_identity(ctl: &mut impl Config, route: u64) -> Option<super::drom::Identity> {
    let uid = ctl
        .read(route, 0, CfgSpace::Switch, 7, 2)
        .await
        .ok()
        .map(|w| u64::from(w[0]) | (u64::from(w[1]) << 32))
        .filter(|uid| *uid != 0);
    // First block carries the header: data_len at bytes 14..16
    // (12 bits), total image size data_len + 13 (drom module).
    let mut image: Vec<u8> = Vec::new();
    let mut total = 0usize;
    while total == 0 || image.len() < total {
        let dwaddress = (image.len() / 4) as u32;
        let want = if total == 0 {
            OP_DATA_DWORDS
        } else {
            (total - image.len()).div_ceil(4).min(OP_DATA_DWORDS)
        };
        let mut block = None;
        for _ in 0..OP_DATA_RETRIES {
            if let Ok(data) = drom_read_block(ctl, route, dwaddress, want).await {
                block = Some(data);
                break;
            }
        }
        let Some(data) = block else { break };
        for word in data {
            image.extend_from_slice(&word.to_le_bytes());
        }
        if total == 0 {
            if image.len() < 16 {
                break;
            }
            let data_len = (u16::from_le_bytes([image[14], image[15]]) & 0x0fff) as usize;
            total = data_len + super::drom::DROM_DATA_START;
            // A header claiming less than itself or more than
            // the 12-bit length can hold is not a DROM.
            if !(16..=0x0fff + super::drom::DROM_DATA_START).contains(&total) {
                break;
            }
        }
    }
    if total != 0 && image.len() >= total {
        image.truncate(total);
        if let Ok(mut identity) = super::drom::parse(&image) {
            // A USB4 router's UID is the one in ROUTER_CS_7; a DROM
            // header supplies it only when the register did not
            // (Linux `tb_drom_parse_v1`: `if (!sw->uid)`).
            identity.uid = uid.or(identity.uid);
            return Some(identity);
        }
    }
    uid.map(|uid| super::drom::Identity {
        revision: 0,
        uid: Some(uid),
        vendor: None,
        device: None,
        vendor_name: None,
        device_name: None,
        model_rev: None,
        eeprom_rev: None,
        product: None,
        ports: Vec::new(),
        data_crc_ok: false,
    })
}

/// Best-effort NVM version `(major, minor)` from NVM offset 8
/// (`NVM_VERSION`) over `OP_NVM_READ` — Linux
/// `tb_nvm_read_version`: major is bits 31:16, minor bits 15:8.
/// `None` on refusal or a 0.0 report (safe mode).
async fn read_nvm_version(ctl: &mut impl Config, route: u64) -> Option<(u32, u32)> {
    // Dword address 2 (byte offset 8), one dword.
    let metadata = (1u32 << 24) | (2u32 << 2);
    let (status, _, data) = router_operation_data(ctl, route, OP_NVM_READ, metadata, 1)
        .await
        .ok()?;
    if status != 0 {
        return None;
    }
    let value = *data.first()?;
    let version = (value >> 16, (value >> 8) & 0xff);
    (version != (0, 0)).then_some(version)
}
async fn port(ctl: &mut impl Config, route: u64, number: u8) -> Result<Port, Error> {
    let hdr = match ctl.read(route, number, CfgSpace::Port, 0, 8).await {
        Ok(hdr) => hdr,
        // An unimplemented adapter answers its port config space with
        // INVALID_CONFIG_SPACE: Linux turns that (port space only) into
        // -ENODEV (ctl.c:1092-1099) and `tb_init_port` marks the port
        // disabled instead of failing the router (switch.c:715-722).
        Err(Error::Remote(CFG_ERROR_INVALID_CONFIG_SPACE)) => return Ok(Port::inactive(number)),
        Err(e) => return Err(e),
    };
    let mut p = Port {
        number,
        kind: hdr[2] & 0xffffff,
        adapter_cap: 0,
        phy_cap: 0,
        usb4_cap: 0,
        max_in_hop: (hdr[5] & 2047) as u16,
        max_out_hop: ((hdr[5] >> 11) & 2047) as u16,
        total_credits: ((hdr[4] >> 20) & 1023) as u16,
        secondary: false,
        bonded: false,
        retimers: Vec::new(),
        retimer_fault: None,
        link_generation: 0,
        link_width: 0,
    };
    let mut next = (hdr[1] & 255) as u16;
    let mut seen = [false; 256];
    while next != 0 {
        if !(8..256).contains(&next) || seen[next as usize] {
            return Err(Error::Invalid);
        }
        seen[next as usize] = true;
        let cap = ctl.read(route, number, CfgSpace::Port, next, 1).await?[0];
        match (cap >> 8) & 255 {
            1 => p.phy_cap = next,
            4 => p.adapter_cap = next,
            6 => p.usb4_cap = next,
            _ => {}
        }
        next = (cap & 255) as u16;
    }
    if p.kind == 1 && p.phy_cap != 0 {
        // Publish the trained link's generation/width, as Linux
        // reads them in tb_switch_link_init. Best-effort: a lane
        // adapter whose CS_1 cannot be read keeps 0 (unknown)
        // rather than failing the router scan.
        if let Ok(values) = ctl
            .read(route, number, CfgSpace::Port, p.phy_cap + LANE_ADP_CS_1, 1)
            .await
        {
            let val = values[0];
            p.link_generation = link_generation_from_cs1(val);
            p.link_width =
                (val & LANE_ADP_CS_1_CURRENT_WIDTH_MASK) >> LANE_ADP_CS_1_CURRENT_WIDTH_SHIFT;
        }
    }
    Ok(p)
}
async fn router(
    ctl: &mut impl Config,
    route: u64,
    upstream: u8,
    controls: u32,
    configure: bool,
    parent_pcie_down: bool,
) -> Result<Router, Error> {
    let mut h = ctl.read(route, 0, CfgSpace::Switch, 0, 5).await?;
    let version = h[4] >> 29;
    if version == 0 {
        return Err(Error::Invalid);
    } // legacy ICM routers need their own CM.
    let count = ((h[1] >> 14) & 63) as u8;
    let upstream = if route == 0 {
        0
    } else if upstream != 0 {
        upstream
    } else {
        ((h[1] >> 8) & 63) as u8
    };
    if count == 0 || upstream > count {
        return Err(Error::Invalid);
    }
    let configure = configure
        || h[3] & (1 << 31) == 0
        || h[2] != route as u32
        || h[3] & 0x3f_ffff != (route >> 32) as u32;
    if configure {
        h[1] = (h[1] & !((7 << 20) | (63 << 8)))
            | (route_depth(route) << 20)
            | ((upstream as u32) << 8);
        h[2] = route as u32;
        h[3] = (route >> 32) as u32 | (1 << 31);
        // ROUTER_CS_4: plug-events delay and CM USB4 version, as Linux
        // `tb_switch_configure` (switch.c:2632-2635).
        let cmuv = if version < 2 {
            ROUTER_CS_4_CMUV_V1
        } else {
            ROUTER_CS_4_CMUV_V2
        };
        h[4] = (h[4] & !0xffff) | ROUTER_CS_4_PLUG_EVENTS_DELAY | (cmuv << 8);
        ctl.write(route, 0, CfgSpace::Switch, 1, &h[1..5]).await?;
        if route != 0 {
            let mut config = ctl.read(route, 0, CfgSpace::Switch, 5, 1).await?[0];
            config &= !((1 << 24) | (1 << 25) | (1 << 26));
            config |= 1 << 23; // This CM only implements USB4, not TBT3.
            if controls & 1 != 0 {
                config |= 1 << 25;
            }
            // ROUTER_CS_5 PTO (bit 24): PCIe tunnelling on this
            // router is enabled only when firmware granted PCIe
            // control in `_OSC` AND the parent router carries a
            // PCIe downstream adapter a tunnel could originate
            // from — the same two conditions the USB4 router-setup
            // sequence specifies. Without the grant the bit stays
            // clear and no PCIe path is ever programmed.
            if controls & super::firmware::CONTROL_PCIE != 0 && parent_pcie_down {
                config |= 1 << 24;
            }
            ctl.write(route, 0, CfgSpace::Switch, 5, &[config]).await?;
            wait_bit(ctl, route, 6, 1 << 24, true).await?;
            ctl.write(route, 0, CfgSpace::Switch, 5, &[config | (1 << 31)])
                .await?;
            wait_bit(ctl, route, 6, 1 << 25, true).await?;
        }
    }
    let mut ports: Vec<Port> = Vec::new();
    for number in 1..=count {
        let mut p = port(ctl, route, number).await?;
        // USB4 default lane pairing matches tb_switch_default_link_ports.
        if p.kind == 1
            && ports
                .last()
                .is_some_and(|last| last.kind == 1 && !last.secondary)
        {
            p.secondary = true;
        }
        if configure && matches!(p.kind, 1 | 0x0e0101 | 0x0e0102) {
            let value = ctl.read(route, number, CfgSpace::Port, 5, 1).await?[0];
            ctl.write(route, number, CfgSpace::Port, 5, &[value & !(1 << 31)])
                .await?;
        }
        if p.kind == 1 && p.number != upstream && !p.secondary {
            // Downstream router config space remains inaccessible until LCK clears.
            let value = ctl.read(route, number, CfgSpace::Port, 4, 1).await?[0];
            if value & (1 << 31) != 0 {
                ctl.write(route, number, CfgSpace::Port, 4, &[value & !(1 << 31)])
                    .await?;
            }
        }
        ports.push(p);
    }
    // Identity and NVM version are best-effort sysfs source
    // data; neither read may fail the scan.
    let identity = read_identity(ctl, route).await;
    let nvm_version = read_nvm_version(ctl, route).await;
    Ok(Router {
        route,
        upstream,
        vendor: h[0] as u16,
        device: (h[0] >> 16) as u16,
        version,
        identity,
        nvm_version,
        ports,
    })
}
/// Read a lane adapter's LANE_ADP_CS_1 word.
async fn lane_cs1(
    ctl: &mut impl Config,
    route: u64,
    number: u8,
    phy_cap: u16,
) -> Result<u32, Error> {
    Ok(ctl
        .read(route, number, CfgSpace::Port, phy_cap + LANE_ADP_CS_1, 1)
        .await?[0])
}

/// The link generation implied by a LANE_ADP_CS_1 word's
/// CURRENT_SPEED field (Gen4 40 Gb/s, Gen3 20 Gb/s, anything else
/// Gen2), as Linux `tb_port_get_link_generation` (switch.c:961)
/// derives it from `tb_port_get_link_speed`.
fn link_generation_from_cs1(val: u32) -> u32 {
    match (val & LANE_ADP_CS_1_CURRENT_SPEED_MASK) >> LANE_ADP_CS_1_CURRENT_SPEED_SHIFT {
        LANE_ADP_CS_1_CURRENT_SPEED_GEN4 => 4,
        LANE_ADP_CS_1_CURRENT_SPEED_GEN3 => 3,
        _ => 2,
    }
}

/// `tb_port_width_supported` (switch.c:1014): the lane adapter
/// advertises the width in LANE_ADP_CS_0 SUPPORTED_WIDTH. Only
/// DUAL is ever asked here, so the Gen4/asymmetric checks in the
/// Linux helper do not apply.
pub(crate) async fn port_width_supported(
    ctl: &mut impl Config,
    route: u64,
    number: u8,
    phy_cap: u16,
) -> Result<bool, Error> {
    if phy_cap == 0 {
        return Err(Error::Invalid);
    }
    let val = ctl
        .read(route, number, CfgSpace::Port, phy_cap + LANE_ADP_CS_0, 1)
        .await?[0];
    Ok(
        ((val & LANE_ADP_CS_0_SUPPORTED_WIDTH_MASK) >> LANE_ADP_CS_0_SUPPORTED_WIDTH_SHIFT)
            & LANE_ADP_CS_0_SUPPORTED_WIDTH_DUAL
            != 0,
    )
}

/// `tb_port_get_link_width` (switch.c:986): CURRENT_WIDTH from
/// LANE_ADP_CS_1, in `enum tb_link_width` values.
pub(crate) async fn port_link_width(
    ctl: &mut impl Config,
    route: u64,
    number: u8,
    phy_cap: u16,
) -> Result<u32, Error> {
    if phy_cap == 0 {
        return Err(Error::Invalid);
    }
    Ok(
        (lane_cs1(ctl, route, number, phy_cap).await? & LANE_ADP_CS_1_CURRENT_WIDTH_MASK)
            >> LANE_ADP_CS_1_CURRENT_WIDTH_SHIFT,
    )
}

/// `tb_port_get_link_generation` (switch.c:961): from CURRENT_SPEED.
pub(crate) async fn port_link_generation(
    ctl: &mut impl Config,
    route: u64,
    number: u8,
    phy_cap: u16,
) -> Result<u32, Error> {
    if phy_cap == 0 {
        return Err(Error::Invalid);
    }
    Ok(link_generation_from_cs1(
        lane_cs1(ctl, route, number, phy_cap).await?,
    ))
}

/// `tb_port_set_link_width` (switch.c:1051-1090), SINGLE/DUAL only.
/// Gen4 is refused: Linux routes a Gen4 DUAL request through
/// `usb4_port_asym_set_link_width` and a Gen4 SINGLE request is
/// -EOPNOTSUPP; the asymmetric path is not implemented in NARF, so
/// callers skip Gen4 links before calling this. (NARF has no
/// EOPNOTSUPP error variant; Invalid is the closest.)
pub(crate) async fn port_set_link_width(
    ctl: &mut impl Config,
    route: u64,
    number: u8,
    phy_cap: u16,
    width: u32,
) -> Result<(), Error> {
    if phy_cap == 0 {
        return Err(Error::Invalid);
    }
    let target = match width {
        LINK_WIDTH_SINGLE => LANE_ADP_CS_1_TARGET_WIDTH_SINGLE,
        LINK_WIDTH_DUAL => LANE_ADP_CS_1_TARGET_WIDTH_DUAL,
        _ => return Err(Error::Invalid),
    };
    let val = lane_cs1(ctl, route, number, phy_cap).await?;
    if link_generation_from_cs1(val) >= 4 {
        return Err(Error::Invalid);
    }
    let val =
        (val & !LANE_ADP_CS_1_TARGET_WIDTH_MASK) | (target << LANE_ADP_CS_1_TARGET_WIDTH_SHIFT);
    ctl.write(
        route,
        number,
        CfgSpace::Port,
        phy_cap + LANE_ADP_CS_1,
        &[val],
    )
    .await
}

/// `tb_port_set_lane_bonding` (switch.c:1105): set or clear the LB
/// bit in LANE_ADP_CS_1. Called after the target width is set.
pub(crate) async fn port_set_lane_bonding(
    ctl: &mut impl Config,
    route: u64,
    number: u8,
    phy_cap: u16,
    bonding: bool,
) -> Result<(), Error> {
    if phy_cap == 0 {
        return Err(Error::Invalid);
    }
    let mut val = lane_cs1(ctl, route, number, phy_cap).await?;
    if bonding {
        val |= LANE_ADP_CS_1_LB;
    } else {
        val &= !LANE_ADP_CS_1_LB;
    }
    ctl.write(
        route,
        number,
        CfgSpace::Port,
        phy_cap + LANE_ADP_CS_1,
        &[val],
    )
    .await
}

/// The second lane adapter of a dual-link pair: the lane port that
/// immediately follows `port` in the router's port list and is
/// marked secondary (USB4 default lane pairing, as in `router()`).
fn secondary_of<'a>(ports: &'a [Port], port: &Port) -> Option<&'a Port> {
    let pos = ports.iter().position(|p| p.number == port.number)?;
    ports.get(pos + 1).filter(|p| p.secondary && p.kind == 1)
}

/// `tb_port_lane_bonding_enable` (switch.c:1139-1200): bond one end
/// of a link. Lane 0 SINGLE -> DUAL, then the secondary SINGLE ->
/// DUAL; the LB bit is set only when the secondary was SINGLE and
/// this end is not the upstream port. On a secondary or LB failure
/// both adapters are rolled back to SINGLE. `port` must be a lane-0
/// adapter with a secondary; without one there is no dual-link pair
/// to bond. (Deviation: on a lane-0 set failure Linux rewrites
/// SINGLE onto lane 0 — a no-op, since the set already failed — so
/// this returns the error directly.)
pub(crate) async fn port_lane_bonding_enable(
    ctl: &mut impl Config,
    route: u64,
    ports: &[Port],
    port: &Port,
    is_upstream: bool,
) -> Result<(), Error> {
    let Some(secondary) = secondary_of(ports, port) else {
        return Err(Error::Invalid);
    };
    if port.phy_cap == 0 || secondary.phy_cap == 0 {
        return Err(Error::Invalid);
    }
    if port_link_width(ctl, route, port.number, port.phy_cap).await? == LINK_WIDTH_SINGLE {
        port_set_link_width(ctl, route, port.number, port.phy_cap, LINK_WIDTH_DUAL).await?;
    }
    let secondary_width = port_link_width(ctl, route, secondary.number, secondary.phy_cap).await?;
    if secondary_width == LINK_WIDTH_SINGLE {
        if let Err(e) = port_set_link_width(
            ctl,
            route,
            secondary.number,
            secondary.phy_cap,
            LINK_WIDTH_DUAL,
        )
        .await
        {
            // err_lane1: roll both adapters back to SINGLE.
            let _ = port_set_link_width(
                ctl,
                route,
                secondary.number,
                secondary.phy_cap,
                LINK_WIDTH_SINGLE,
            )
            .await;
            let _ =
                port_set_link_width(ctl, route, port.number, port.phy_cap, LINK_WIDTH_SINGLE).await;
            return Err(e);
        }
    }
    // Only set bonding if the link was not already bonded. This
    // avoids the lane adapter re-entering bonding state.
    if secondary_width == LINK_WIDTH_SINGLE && !is_upstream {
        if let Err(e) = port_set_lane_bonding(ctl, route, port.number, port.phy_cap, true).await {
            let _ = port_set_link_width(
                ctl,
                route,
                secondary.number,
                secondary.phy_cap,
                LINK_WIDTH_SINGLE,
            )
            .await;
            let _ =
                port_set_link_width(ctl, route, port.number, port.phy_cap, LINK_WIDTH_SINGLE).await;
            return Err(e);
        }
    }
    Ok(())
}

/// `tb_port_lane_bonding_disable` (switch.c:1202-1216): clear LB,
/// then SINGLE on the secondary and on lane 0. Best-effort: errors
/// are ignored, as in Linux (void return).
pub(crate) async fn port_lane_bonding_disable(
    ctl: &mut impl Config,
    route: u64,
    ports: &[Port],
    port: &Port,
) {
    let _ = port_set_lane_bonding(ctl, route, port.number, port.phy_cap, false).await;
    if let Some(secondary) = secondary_of(ports, port) {
        let _ = port_set_link_width(
            ctl,
            route,
            secondary.number,
            secondary.phy_cap,
            LINK_WIDTH_SINGLE,
        )
        .await;
    }
    let _ = port_set_link_width(ctl, route, port.number, port.phy_cap, LINK_WIDTH_SINGLE).await;
}

/// `tb_port_wait_for_link_width` (switch.c:1223-1250): poll until
/// the current width matches any bit in `mask`, or the timeout
/// elapses. A Gen4 link never reports SINGLE, so a mask containing
/// SINGLE on Gen4 is refused (Linux -EOPNOTSUPP; Invalid here).
/// (Deviation: Linux ignores -EACCES, the port-locked error, while
/// polling; NARF's control channel surfaces no port-locked code,
/// so a transport error fails the wait.)
pub(crate) async fn port_wait_for_link_width(
    ctl: &mut impl Config,
    route: u64,
    number: u8,
    phy_cap: u16,
    mask: u32,
    timeout_ms: u64,
) -> Result<(), Error> {
    if phy_cap == 0 {
        return Err(Error::Invalid);
    }
    if mask & LINK_WIDTH_SINGLE != 0
        && port_link_generation(ctl, route, number, phy_cap).await? >= 4
    {
        return Err(Error::Invalid);
    }
    let deadline = narf_time::Deadline::after_ms(timeout_ms);
    loop {
        if port_link_width(ctl, route, number, phy_cap).await? & mask != 0 {
            return Ok(());
        }
        if deadline.expired() {
            return Err(Error::Timeout);
        }
        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(2).as_instant()).await;
    }
}

/// Whether this lane's link is trained, using the same link-state
/// evidence the scan's child discovery uses (CS_1 bits 29:26 in
/// 2..=6). Linux `tb_switch_lane_bonding_enable` waits for the
/// secondary lane in CL0 (`tb_wait_for_port`); by the time a child
/// router is enumerated its lane 0 is trained, so a single read of
/// lane 1 is the equivalent check here — a not-yet-trained lane 1
/// defers the bond to the next scan pass.
pub(crate) async fn port_link_trained(
    ctl: &mut impl Config,
    route: u64,
    number: u8,
    phy_cap: u16,
) -> Result<bool, Error> {
    if phy_cap == 0 {
        return Err(Error::Invalid);
    }
    let state = lane_cs1(ctl, route, number, phy_cap).await?;
    Ok(matches!((state >> 26) & 15, 2..=6))
}

/// `tb_switch_lane_bonding_possible` (switch.c:2871) plus the USB4
/// half, `usb4_switch_lane_bonding_possible` (usb4.c:402-414): the
/// upstream port must carry the USB4 capability with the BE bit set
/// in PORT_CS_18. (The dual-link-port-with-remote half is checked by
/// the caller via the secondary's trained state.)
pub(crate) async fn bonding_possible(
    ctl: &mut impl Config,
    route: u64,
    up: &Port,
) -> Result<bool, Error> {
    if up.usb4_cap == 0 {
        return Ok(false);
    }
    let val = ctl
        .read(
            route,
            up.number,
            CfgSpace::Port,
            up.usb4_cap + PORT_CS_18,
            1,
        )
        .await?[0];
    Ok(val & PORT_CS_18_BE != 0)
}

/// The parent route of `route`: the route with its deepest hop byte
/// stripped (the host, route 0, has no parent). Inverse of
/// `compose_downstream` for one hop.
fn parent_route(route: u64) -> u64 {
    let depth = route_depth(route);
    if depth == 0 {
        0
    } else {
        route & ((1u64 << ((depth - 1) * TB_ROUTE_SHIFT)) - 1)
    }
}

/// The hop byte that leads from the parent router to `route` — the
/// parent's downstream port number for this link.
fn parent_port_number(route: u64) -> u8 {
    let depth = route_depth(route);
    if depth == 0 {
        0
    } else {
        ((route >> ((depth - 1) * TB_ROUTE_SHIFT)) & TB_HOP_MASK) as u8
    }
}

/// Mark a lane-0 port and its secondary bonded on a router.
fn mark_bonded(router: &mut Router, port: &Port, secondary: &Port) {
    for p in router.ports.iter_mut() {
        if p.number == port.number || p.number == secondary.number {
            p.bonded = true;
            p.link_width = LINK_WIDTH_DUAL;
        }
    }
}

/// Bond the link between `child` (just enumerated) and its parent
/// router. Linux `tb_configure_link` (tb.c:1235-1255) bonds a link
/// that came up as two single lanes when both ends support it, via
/// `tb_switch_set_link_width` -> `tb_switch_lane_bonding_enable`
/// (switch.c:2970-3010).
///
/// Returns Ok(true) and marks both ends bonded when the link is
/// bonded — or already was: `tb_switch_link_init` (switch.c:2935)
/// marks Gen4 and firmware-bonded links bonded from the current
/// width with no enable call. Returns Ok(false) when bonding does
/// not apply (no dual-link pair, no DUAL support, no BE bit,
/// untrained second lane, Gen4 — the asymmetric path is not
/// implemented in NARF). Returns Err when the enable or the 100 ms
/// wait fails; the link stays usable single-width, so the scan
/// treats that as best-effort and retries on the next pass.
pub(crate) async fn try_bond_link(
    ctl: &mut impl Config,
    parent: &mut Router,
    parent_port_number: u8,
    child: &mut Router,
) -> Result<bool, Error> {
    let Some(up) = child
        .ports
        .iter()
        .find(|p| p.number == child.upstream && p.kind == 1)
        .cloned()
    else {
        return Ok(false);
    };
    let Some(up_secondary) = secondary_of(&child.ports, &up).cloned() else {
        return Ok(false);
    };
    let Some(down) = parent
        .ports
        .iter()
        .find(|p| p.number == parent_port_number && p.kind == 1)
        .cloned()
    else {
        return Ok(false);
    };
    let Some(down_secondary) = secondary_of(&parent.ports, &down).cloned() else {
        return Ok(false);
    };
    if up.phy_cap == 0
        || up_secondary.phy_cap == 0
        || down.phy_cap == 0
        || down_secondary.phy_cap == 0
    {
        return Ok(false);
    }
    // Already bonded (firmware or a previous pass, incl. Gen4):
    // mark it and return, with no enable call.
    let up_width = port_link_width(ctl, child.route, up.number, up.phy_cap).await?;
    let down_width = port_link_width(ctl, parent.route, down.number, down.phy_cap).await?;
    if up_width >= LINK_WIDTH_DUAL && down_width >= LINK_WIDTH_DUAL {
        mark_bonded(child, &up, &up_secondary);
        mark_bonded(parent, &down, &down_secondary);
        return Ok(true);
    }
    // tb_switch_lane_bonding_possible + usb4_switch_lane_bonding_possible.
    if !bonding_possible(ctl, child.route, &up).await? {
        return Ok(false);
    }
    // DUAL supported on both ends.
    if !port_width_supported(ctl, child.route, up.number, up.phy_cap).await?
        || !port_width_supported(ctl, parent.route, down.number, down.phy_cap).await?
    {
        return Ok(false);
    }
    // Gen4 needs the asymmetric path (usb4_port_asym_set_link_width),
    // not implemented in NARF: leave the link single-width.
    if port_link_generation(ctl, child.route, up.number, up.phy_cap).await? >= 4
        || port_link_generation(ctl, parent.route, down.number, down.phy_cap).await? >= 4
    {
        return Ok(false);
    }
    // Both lanes in CL0: lane 0 is known trained (the child was
    // discovered through it); check lane 1 on both ends.
    if !port_link_trained(ctl, child.route, up_secondary.number, up_secondary.phy_cap).await?
        || !port_link_trained(
            ctl,
            parent.route,
            down_secondary.number,
            down_secondary.phy_cap,
        )
        .await?
    {
        return Ok(false);
    }
    // Enable the upstream end first, then the downstream end; a
    // downstream failure disables the upstream end again.
    port_lane_bonding_enable(ctl, child.route, &child.ports, &up, true).await?;
    if let Err(e) = port_lane_bonding_enable(ctl, parent.route, &parent.ports, &down, false).await {
        port_lane_bonding_disable(ctl, child.route, &child.ports, &up).await;
        return Err(e);
    }
    // Wait for the link to actually reach the bonded state.
    port_wait_for_link_width(
        ctl,
        parent.route,
        down.number,
        down.phy_cap,
        LINK_WIDTH_DUAL | LINK_WIDTH_ASYM_TX | LINK_WIDTH_ASYM_RX,
        BOND_WAIT_TIMEOUT_MS,
    )
    .await?;
    mark_bonded(child, &up, &up_secondary);
    mark_bonded(parent, &down, &down_secondary);
    Ok(true)
}

pub(crate) async fn scan(
    ctl: &mut impl Config,
    id: u32,
    controls: u32,
    previous: &Domain,
) -> Result<Domain, Error> {
    let mut result = Domain {
        id,
        routers: Vec::new(),
    };
    // Queue entries carry whether the parent router carries a PCIe
    // downstream adapter, which the child router's tunnelling
    // configuration (ROUTER_CS_5 PTO) is conditioned on.
    let mut queue = alloc::vec![(0, 0, false)];
    let mut index = 0;
    while index < queue.len() {
        let (route, upstream, parent_pcie_down) = queue[index];
        index += 1;
        let known = previous.routers.iter().any(|r| r.route == route);
        let mut router =
            match router(ctl, route, upstream, controls, !known, parent_pcie_down).await {
                Ok(r) => r,
                Err(Error::Remote(0 | 1 | 4)) if route != 0 => continue,
                Err(e) => return Err(e),
            };
        if route_depth(route) < 5 {
            for p in &router.ports {
                if p.kind != 1 || p.number == router.upstream || p.secondary || p.phy_cap == 0 {
                    continue;
                }
                let state = ctl
                    .read(route, p.number, CfgSpace::Port, p.phy_cap + 1, 1)
                    .await?[0];
                if matches!((state >> 26) & 15, 2..=6) && queue.len() < 64 {
                    let child = compose_downstream(route, route_depth(route), p.number)
                        .ok_or(Error::Invalid)?;
                    let pcie_down = router.ports.iter().any(|p| p.kind == 0x100101);
                    queue.push((child, 0, pcie_down));
                }
            }
        }
        // Retimer enumeration rides the same link-up evidence as
        // child discovery: a lane-0 port whose PHY reports a
        // trained link state. Enumeration is best-effort discovery
        // — a fault is recorded on the port as a typed value (and
        // published with the domain snapshot) rather than failing
        // the scan, but it is never silently folded into the
        // no-retimer state.
        for p in router.ports.iter_mut() {
            if p.kind != 1
                || p.number == router.upstream
                || p.secondary
                || p.phy_cap == 0
                || p.usb4_cap == 0
            {
                continue;
            }
            let state = match ctl
                .read(route, p.number, CfgSpace::Port, p.phy_cap + 1, 1)
                .await
            {
                Ok(value) => value[0],
                Err(_) => continue,
            };
            if !matches!((state >> 26) & 15, 2..=6) {
                continue;
            }
            match retimer::scan_link(ctl, route, p).await {
                Ok(chain) => {
                    p.retimers = chain;
                    p.retimer_fault = None;
                }
                Err(fault) => {
                    p.retimers = Vec::new();
                    p.retimer_fault = Some(fault);
                }
            }
        }
        // Lane bonding (#2032): a link that came up as two single
        // lanes is bonded when both ends support it, as Linux
        // `tb_configure_link` does (tb.c:1249-1250). Best-effort: a
        // failed attempt leaves a working single-width link, so the
        // error is ignored and the next scan pass retries.
        if router.route != 0 {
            let parent_route = parent_route(router.route);
            let parent_port = parent_port_number(router.route);
            if let Some(parent) = result.routers.iter_mut().find(|r| r.route == parent_route) {
                let _ = try_bond_link(ctl, parent, parent_port, &mut router).await;
            }
        }
        result.routers.push(router);
    }
    Ok(result)
}
/// Re-establish a dead NHI control channel at resume (#2033).
/// Implemented by the runtime worker that owns the PCI handles
/// (`runtime::ResumeHardware`); tests substitute a fake. The
/// implementation re-initializes the controller (`bring_up`, Linux
/// `nhi_probe` order) against the live channel; the caller clears
/// the poisoned flag afterwards, once no reply can be in flight.
/// Never called on a healthy channel: a resume scan has failed
/// (see `resume_scan`), or `quiet` has stopped the channel for a sleep
/// (see `sleep::park`).
#[allow(async_fn_in_trait)]
pub(crate) trait ResumeRecovery<R: Link> {
    async fn recover(&mut self, ctl: &mut Control<R>) -> Result<(), Error>;
    /// Stop the channel, the interrupts and bus mastering, so that the
    /// controller may lose power. `false` when it still masters the bus.
    fn quiet(&mut self, ctl: &mut Control<R>) -> bool;
}

/// Resume scan with one controller-recovery attempt, in Linux's
/// `tb_resume_noirq` shape (tb.c:3173): the resume path
/// re-establishes the control channel before replaying tunnels.
/// NARF's `service_pm_resume` already replays against a fresh scan,
/// but a controller that reset across suspend made the scan itself
/// fail, so the replay had nothing to replay against (#2033).
///
/// The recovery is failure-gated, not unconditional: Linux does not
/// re-run `nhi_probe` on resume either — `tb_resume_noirq` only
/// resets the switch (non-USB4 hosts) and re-configures it
/// (`tb_switch_resume`, switch.c:3545) — and a healthy channel must
/// never be re-initialized. No per-controller list is needed: the
/// trigger is an observed dead channel, not a device ID, which is
/// what answers the issue's hardware-evidence caveat. On recovery
/// failure the recovery error is returned — the controller is
/// unusable — and the scan is not retried; on a second scan failure
/// the scan error is returned.
async fn resume_scan<R: Link>(
    ctl: &mut Control<R>,
    id: u32,
    controls: u32,
    current: &Domain,
    recover: &mut impl ResumeRecovery<R>,
) -> Result<Domain, Error> {
    match scan(ctl, id, controls, current).await {
        Ok(next) => Ok(next),
        Err(scan_err) => {
            let _ = writeln!(
                narf_console::Writer,
                "usb4: domain {id}: resume scan failed: {scan_err:?}; re-initializing controller"
            );
            recover.recover(ctl).await?;
            ctl.clear_failed();
            scan(ctl, id, controls, current).await
        }
    }
}
/// Whether the router now at a route is the device that was there
/// before. A changed UID is another device. A UID that could not be read,
/// then or now, is no proof either way: across a sleep, where a swap
/// raises no unplug event, it counts as a change (Linux `tb_switch_resume`: "We don't
/// have any way to confirm this was the same device"); otherwise the
/// link has been up all along and the device stands.
fn same_device(was: &Router, now: &Router, resumed: bool) -> bool {
    match (was.uid(), now.uid()) {
        (Some(was), Some(now)) => was == now,
        _ => !resumed,
    }
}

/// Remove the router at `root` and everything behind it, with all that
/// was recorded for those devices: the snapshots, the sysfs directories
/// (first, so no write to them can still approve the route), the
/// authorization, and the tunnels waiting to be replayed. Whatever is at
/// the route next starts as a new device. Live tunnels are the caller's
/// to tear down.
fn forget_routers(current: &mut Domain, root: u64) {
    current.routers.retain(|r| !in_subtree(r.route, root));
    {
        let mut domains = DOMAINS.lock();
        domains.retain(|d| d.id != current.id);
        domains.push(current.clone());
    }
    super::sysfs::publish_domain(current);
    super::security::forget_subtree(current.id, root);
    super::tunnel::forget_subtree_records(current.id, root);
}

/// Check the scan result `next` against `current` before anything
/// `current`'s devices were granted applies to it, and return the
/// topology to go on with. As Linux `tb_switch_resume` marks a switch
/// whose UID changed unplugged and `tb_scan_port` then adds the new one,
/// a device that is not the one recorded at its route is removed with
/// its subtree and tunnels, and scanned again as new. A router with no
/// predecessor in `current` starts without authorization. `resumed` says
/// a device may have been exchanged since `current` was confirmed: the
/// system may have slept, or an unplug event is still to be handled.
async fn confirm_routers(
    ctl: &mut impl Config,
    controls: u32,
    current: &mut Domain,
    mut next: Domain,
    tunnels: &mut Vec<super::tunnel::Tunnel>,
    resumed: bool,
) -> Result<Domain, Error> {
    // Every round but the last removes a router from `current`, so this
    // ends.
    loop {
        let mut replaced = Vec::new();
        // The host router cannot be exchanged.
        for router in next.routers.iter_mut().filter(|r| r.route != 0) {
            let Some(was) = current.routers.iter().find(|r| r.route == router.route) else {
                continue;
            };
            if !same_device(was, router, resumed) {
                replaced.push(router.route);
            } else if router.uid().is_none() {
                // Keep what is known, so a later scan still compares
                // with this device.
                router.identity.clone_from(&was.identity);
            }
        }
        if replaced.is_empty() {
            break;
        }
        for root in replaced {
            let _ = writeln!(
                narf_console::Writer,
                "usb4: domain {}: route {root:#x}: device changed; scanning it as new",
                current.id
            );
            forget_routers(current, root);
            let mut index = 0;
            while index < tunnels.len() {
                let t = &tunnels[index].display;
                if in_subtree(t.input.route, root) || in_subtree(t.output.route, root) {
                    tunnels[index].teardown(ctl, current).await?;
                    tunnels.remove(index);
                } else {
                    index += 1;
                }
            }
        }
        next = scan(ctl, current.id, controls, current).await?;
    }
    let confirmed: Vec<u64> = next
        .routers
        .iter()
        .map(|r| r.route)
        .filter(|route| current.routers.iter().any(|r| r.route == *route))
        .collect();
    super::security::prune_absent(current.id, &confirmed);
    if resumed {
        super::security::hold_unproven(current.id);
    }
    Ok(next)
}

/// [`confirm_routers`] for `run`, which awaits it in two places: its
/// future holds a whole scan, so it is built in this frame and kept on
/// the heap.
#[inline(never)]
fn confirm_routers_boxed<'a>(
    ctl: &'a mut Control,
    controls: u32,
    current: &'a mut Domain,
    next: Domain,
    tunnels: &'a mut Vec<super::tunnel::Tunnel>,
    resumed: bool,
) -> Pin<Box<impl Future<Output = Result<Domain, Error>> + 'a>> {
    Box::pin(confirm_routers(
        ctl, controls, current, next, tunnels, resumed,
    ))
}

pub(crate) async fn run(
    id: u32,
    controls: u32,
    ctl: &mut Control,
    recover: &mut impl ResumeRecovery<Ring>,
) -> Result<(), Error> {
    let mut current = Domain {
        id,
        routers: Vec::new(),
    };
    let mut tunnels = Vec::new();
    let mut xd = super::xdomain::Engine::new(id, controls);
    let mut xd_identified = false;
    // The power-transition count `current` was last confirmed at.
    let mut confirmed_at = super::pm::transitions();
    // Whether the routers still have the wakes of the last sleep.
    let mut wakes_armed = false;
    // The sessions of `xd` ended for a sleep.
    let mut logged_out = false;
    let result = async {
        loop {
            if core::mem::take(&mut logged_out) {
                xd.resume();
            }
            // A system sleep takes the controller's power away, so this
            // task parks. With tunnels in use it does so when the devices
            // behind them sleep: see `sleep`.
            if super::sleep::requested(id) {
                xd.suspend(ctl, &current).await;
                logged_out = true;
                if !tunnels.is_empty() {
                    if !super::sleep::hold(id).await {
                        continue;
                    }
                    // Tunnel suspend/replay service (#1035): the device-PM
                    // handler latches requests in `tunnel`'s PM state; the
                    // quiesce/replay itself runs here, where config
                    // transactions may await.
                    super::tunnel::service_pm_suspend(
                        ctl,
                        &current,
                        &mut tunnels,
                        super::tunnel::Quiesce::Displays,
                    )
                    .await?;
                }
                super::sleep::park(ctl, &current, recover).await?;
                wakes_armed = true;
                continue;
            }
            if super::tunnel::pm_phase(id) == super::tunnel::PmPhase::ResumeRequested {
                // Replay against the re-scanned topology, never
                // the pre-sleep snapshot. A controller that reset
                // across suspend is recovered first (`resume_scan`,
                // #2033); this hooks into the existing resume path
                // — no second resume path is invented.
                // Each device is confirmed first: a replacement
                // gets neither the approval nor the tunnels of the
                // device it replaced.
                let transitions = super::pm::transitions();
                let next = resume_scan(ctl, id, controls, &current, recover).await?;
                // A refused suspend is replayed without a sleep.
                // Unplug events that arrived while the fabric was
                // quiesced are handled only after the replay.
                let resumed =
                    transitions != confirmed_at || ctl.events.iter().any(|event| event.unplug);
                let next =
                    confirm_routers_boxed(ctl, controls, &mut current, next, &mut tunnels, resumed)
                        .await?;
                confirmed_at = transitions;
                let changed = next != current;
                current = next;
                if changed {
                    let mut domains = DOMAINS.lock();
                    domains.retain(|d| d.id != id);
                    domains.push(current.clone());
                }
                // Withdraw the directory of a device that is gone, so
                // that a later one at its route gets a new one.
                super::sysfs::publish_domain(&current);
                if core::mem::take(&mut wakes_armed) {
                    super::sleep::disable_wakes(ctl, &current).await;
                }
                super::tunnel::service_pm_resume(ctl, &current, &mut tunnels).await?;
            }
            super::sleep::restored(id);
            if matches!(
                super::tunnel::pm_phase(id),
                super::tunnel::PmPhase::Quiesced | super::tunnel::PmPhase::SuspendRequested
            ) {
                // The fabric is quiesced (or draining): no scan or
                // reconcile — rediscovery must not reprogram the
                // paths suspend drained. Just poll for the resume
                // latch and for events on the usual cadence.
                let deadline = narf_time::Deadline::after_ms(1000);
                loop {
                    ctl.poll_events()?;
                    if !ctl.events.is_empty() || deadline.expired() || super::sleep::requested(id) {
                        break;
                    }
                    ctl.ring.wait(20).await;
                }
                continue;
            }
            // Process detach before discovery: a replacement at the same route
            // must not inherit the previous peripheral's paths or configuration.
            for event in core::mem::take(&mut ctl.events)
                .into_iter()
                .filter(|e| e.unplug)
            {
                let subtree = current
                    .routers
                    .iter()
                    .find(|r| r.route == event.route)
                    .and_then(|r| r.ports.iter().find(|p| p.number == event.port))
                    .filter(|p| p.kind == 1)
                    .and_then(|_| {
                        compose_downstream(event.route, route_depth(event.route), event.port)
                    });
                if let Some(root) = subtree {
                    // Authorization is keyed by route, so the
                    // detached subtree's entries go with it: a
                    // replacement at the same route must not
                    // inherit the previous device's PCIe
                    // authorization (#3749).
                    forget_routers(&mut current, root);
                }
                let mut index = 0;
                while index < tunnels.len() {
                    let t: &super::tunnel::Tunnel = &tunnels[index];
                    let ends = [t.display.input, t.display.output];
                    if ends.iter().any(|e| {
                        (e.route == event.route && e.port == event.port)
                            || subtree.is_some_and(|root| in_subtree(e.route, root))
                    }) {
                        tunnels[index].teardown(ctl, &current).await?;
                        tunnels.remove(index);
                    } else {
                        index += 1;
                    }
                }
            }
            // A domain that slept with no tunnels to quiesce gets no
            // replay request, so its devices are confirmed here.
            let transitions = super::pm::transitions();
            let next = scan(ctl, id, controls, &current).await?;
            let next = confirm_routers_boxed(
                ctl,
                controls,
                &mut current,
                next,
                &mut tunnels,
                transitions != confirmed_at,
            )
            .await?;
            if super::pm::transitions() != transitions {
                // The system slept during the scan, so part of it may
                // describe the devices from before.
                continue;
            }
            confirmed_at = transitions;
            let changed = next != current;
            current = next;
            if core::mem::take(&mut wakes_armed) {
                super::sleep::disable_wakes(ctl, &current).await;
            }
            super::tunnel::reconcile(ctl, &current, &mut tunnels, controls).await?;
            // Publish /sys/bus/thunderbolt from the live snapshot
            // so userspace can write `authorized` for a device
            // whose PCIe tunnel the `user` level is holding
            // (#3749); idempotent, withdraws departed routers.
            super::sysfs::publish_domain(&current);
            // XDomain rides the same pass: the engine derives this
            // host's identity from the first scan's host router,
            // then probes depth-1 routers for a peer host and drives
            // discovery, property fetch and ThunderboltIP sessions.
            // It absorbs peer-level errors itself, so a dead or
            // hostile peer cannot fail the CM loop.
            if !xd_identified {
                if let Some((uuid, root)) = super::xdomain::local_identity(&current) {
                    xd.set_identity(uuid, root);
                    xd_identified = true;
                }
            }
            xd.service(ctl, &current).await;
            if changed {
                let _ = writeln!(
                    narf_console::Writer,
                    "usb4: domain {id}: {} routers",
                    current.routers.len()
                );
                for router in &current.routers {
                    for p in &router.ports {
                        if let Some(fault) = p.retimer_fault {
                            let _ = writeln!(
                                narf_console::Writer,
                                "usb4: domain {id}: route {:#x} port {} retimer fault: {:?}",
                                router.route,
                                p.number,
                                fault
                            );
                        } else if !p.retimers.is_empty() {
                            let _ = writeln!(
                                narf_console::Writer,
                                "usb4: domain {id}: route {:#x} port {}: {} retimers",
                                router.route,
                                p.number,
                                p.retimers.len()
                            );
                        }
                    }
                }
                let mut domains = DOMAINS.lock();
                domains.retain(|d| d.id != id);
                domains.push(current.clone());
            }
            let deadline = narf_time::Deadline::after_ms(1000);
            loop {
                ctl.poll_events()?;
                // After a sleep the devices are confirmed at once.
                if !ctl.events.is_empty()
                    || deadline.expired()
                    || super::pm::transitions() != confirmed_at
                    || super::sleep::requested(id)
                {
                    break;
                }
                ctl.ring.wait(20).await;
            }
        }
    }
    .await;
    for tunnel in tunnels.iter_mut().rev() {
        let _ = tunnel.teardown(ctl, &current).await;
    }
    // Disconnect the XDomain data paths too: their Hops entries
    // are not tunnel-journaled, and leaving them enabled would
    // route frames at NHI rings that stop with the engine's
    // peers when `xd` drops at the end of this scope. The device
    //-PM teardown after run() returns revokes bus mastering
    // before any ring state is freed.
    ctl.release_all_data_links().await;
    // A teardown that could not roll its journal back (e.g. a
    // poisoned channel) leaves paths possibly programmed in the
    // routers with no owner; record that so the device-PM handler
    // keeps refusing suspend for this domain. A clean exit clears
    // any earlier mark.
    super::tunnel::note_orphaned_paths(id, tunnels.iter().any(|t| t.has_unrolled_writes()));
    DOMAINS.lock().retain(|d| d.id != id);
    super::sysfs::unpublish_domain(id);
    super::tunnel::forget_domain(id);
    super::security::forget_domain(id);
    super::xdomain::forget_domain(id);
    result
}

pub(crate) fn in_subtree(route: u64, root: u64) -> bool {
    let depth = route_depth(root);
    if depth == 0 {
        return true;
    }
    route & ((1u64 << (depth * 8)) - 1) == root
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::super::tunnel::tests::Model;
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn usb4_live_enumeration_unlocks_and_bounds_capabilities() -> TestResult {
        let mut m = Model::default();
        for (route, count, upstream) in [(0u64, 2u32, 0u32), (1, 3, 1)] {
            m.put(route, 0, CfgSpace::Switch, 0, 0x1234_1022);
            m.put(
                route,
                0,
                CfgSpace::Switch,
                1,
                (count << 14) | (upstream << 8),
            );
            m.put(route, 0, CfgSpace::Switch, 4, 1 << 29);
            m.put(route, 0, CfgSpace::Switch, 6, (1 << 24) | (1 << 25));
            for number in 1..=count as u8 {
                m.put(route, number, CfgSpace::Port, 1, 8);
                m.put(
                    route,
                    number,
                    CfgSpace::Port,
                    2,
                    if number == 3 { 0x0e0102 } else { 1 },
                );
                m.put(route, number, CfgSpace::Port, 4, (64 << 20) | (1 << 31));
                m.put(
                    route,
                    number,
                    CfgSpace::Port,
                    5,
                    15 | (15 << 11) | (1 << 31),
                );
                m.put(
                    route,
                    number,
                    CfgSpace::Port,
                    8,
                    if number == 3 { 4 << 8 } else { 1 << 8 },
                );
                m.put(route, number, CfgSpace::Port, 9, 2 << 26);
            }
        }
        let previous = Domain {
            id: 99,
            routers: Vec::new(),
        };
        let found = match narf_scheduler::block_on_spin(scan(&mut m, 99, 3, &previous)) {
            Ok(d) => d,
            Err(_) => return TestResult::Fail("native two-router enumeration"),
        };
        if found.routers.len() != 2
            || found.routers[1].upstream != 1
            || !found.routers[0].ports[1].secondary
            || m.get(0, 1, CfgSpace::Port, 4) & (1 << 31) != 0
            || m.get(1, 3, CfgSpace::Port, 5) & (1 << 31) != 0
            || m.get(1, 0, CfgSpace::Switch, 5) & (1 << 24) != 0
        {
            return TestResult::Fail("lane pairing, unlock, hotplug or PCIe ownership");
        }
        m.put(0, 1, CfgSpace::Port, 8, (1 << 8) | 8);
        if narf_scheduler::block_on_spin(port(&mut m, 0, 1)) != Err(Error::Invalid)
            || !in_subtree(0x0301, 1)
            || in_subtree(0x0302, 1)
        {
            return TestResult::Fail("capability cycle/subtree validation");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/topology",
        usb4_live_enumeration_unlocks_and_bounds_capabilities
    );

    fn usb4_router_config_pcie_bit_follows_grant() -> TestResult {
        // The host router carries a PCIe downstream adapter; the
        // child router's ROUTER_CS_5 PTO bit (24) must be set
        // exactly when the _OSC grant includes PCIe control
        // (controls bit 2), with configuration-valid (bit 31) set
        // in both cases.
        for (controls, pto) in [(7u32, true), (3, false)] {
            let mut m = Model::default();
            for (route, count, upstream) in [(0u64, 2u32, 0u32), (1, 2, 1)] {
                m.put(route, 0, CfgSpace::Switch, 0, 0x1234_1022);
                m.put(
                    route,
                    0,
                    CfgSpace::Switch,
                    1,
                    (count << 14) | (upstream << 8),
                );
                m.put(route, 0, CfgSpace::Switch, 4, 1 << 29);
                m.put(route, 0, CfgSpace::Switch, 6, (1 << 24) | (1 << 25));
                for number in 1..=count as u8 {
                    let kind = if number == 2 {
                        if route == 0 {
                            0x100101
                        } else {
                            0x100102
                        }
                    } else {
                        1
                    };
                    m.put(route, number, CfgSpace::Port, 1, 8);
                    m.put(route, number, CfgSpace::Port, 2, kind);
                    m.put(route, number, CfgSpace::Port, 4, (64 << 20) | (1 << 31));
                    m.put(
                        route,
                        number,
                        CfgSpace::Port,
                        5,
                        15 | (15 << 11) | (1 << 31),
                    );
                    m.put(route, number, CfgSpace::Port, 8, 1 << 8);
                    m.put(route, number, CfgSpace::Port, 9, 2 << 26);
                }
            }
            let previous = Domain {
                id: 99,
                routers: Vec::new(),
            };
            let scanned = narf_scheduler::block_on_spin(scan(&mut m, 99, controls, &previous));
            let found = match scanned {
                Ok(d) => d,
                Err(_) => return TestResult::Fail("PCIe-bit scan failed"),
            };
            let cs5 = m.get(1, 0, CfgSpace::Switch, 5);
            if found.routers.len() != 2 || (cs5 & (1 << 24) != 0) != pto || cs5 & (1 << 31) == 0 {
                return TestResult::Fail("ROUTER_CS_5 PTO does not follow the _OSC PCIe grant");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/topology",
        usb4_router_config_pcie_bit_follows_grant
    );

    const CONFIRM_DOMAIN: u32 = 0x7b75;
    const CONFIRM_UID: u32 = 0x5a11_0001;

    /// A host and one device with a PCIe adapter each, driven through
    /// the scan, confirm and reconcile steps of `run`.
    struct ConfirmFixture {
        model: Model,
        current: Domain,
        tunnels: Vec<super::super::tunnel::Tunnel>,
    }
    impl ConfirmFixture {
        fn new() -> Self {
            Self::forget();
            let mut m = Model::default();
            for route in [0u64, 1] {
                m.put(route, 0, CfgSpace::Switch, 0, 0x1234_1022);
                m.put(
                    route,
                    0,
                    CfgSpace::Switch,
                    1,
                    (2 << 14) | ((route as u32) << 8),
                );
                m.put(route, 0, CfgSpace::Switch, 4, 1 << 29);
                m.put(route, 0, CfgSpace::Switch, 6, (1 << 24) | (1 << 25));
                for number in 1..=2 {
                    m.put(route, number, CfgSpace::Port, 4, 64 << 20);
                    m.put(route, number, CfgSpace::Port, 5, 15 | (15 << 11));
                }
                m.put(route, 1, CfgSpace::Port, 1, 8);
                m.put(route, 1, CfgSpace::Port, 2, 1);
                m.put(route, 1, CfgSpace::Port, 8, 1 << 8);
                m.put(route, 1, CfgSpace::Port, 9, 2 << 26);
                m.put(route, 2, CfgSpace::Port, 1, 32);
                m.put(route, 2, CfgSpace::Port, 2, 0x100101 + route as u32);
                m.put(route, 2, CfgSpace::Port, 32, 4 << 8);
            }
            let mut fixture = Self {
                model: m,
                current: Domain {
                    id: CONFIRM_DOMAIN,
                    routers: Vec::new(),
                },
                tunnels: Vec::new(),
            };
            fixture.set_uid(CONFIRM_UID);
            fixture
        }
        /// Drop everything the fixture publishes.
        fn forget() {
            super::super::sysfs::unpublish_domain(CONFIRM_DOMAIN);
            super::super::security::forget_domain(CONFIRM_DOMAIN);
            // The suspend verdict covers every domain, so start from
            // empty registries as the other fixtures do.
            super::super::tunnel::forget_domain(CONFIRM_DOMAIN);
            super::super::tunnel::forget_domain(u32::MAX);
            super::super::tunnel::__reset_orphaned_for_test();
            super::super::tunnel::__reset_pm_for_test();
            DOMAINS.lock().retain(|d| d.id != CONFIRM_DOMAIN);
        }
        fn set_uid(&mut self, uid: u32) {
            self.model.put(1, 0, CfgSpace::Switch, 7, uid);
        }
        fn scan(&mut self, resumed: bool) -> Result<(), Error> {
            self.current = narf_scheduler::block_on_spin(async {
                let next = scan(&mut self.model, CONFIRM_DOMAIN, 7, &self.current).await?;
                confirm_routers(
                    &mut self.model,
                    7,
                    &mut self.current,
                    next,
                    &mut self.tunnels,
                    resumed,
                )
                .await
            })?;
            Ok(())
        }
        fn reconcile(&mut self) -> Result<(), Error> {
            narf_scheduler::block_on_spin(super::super::tunnel::reconcile(
                &mut self.model,
                &self.current,
                &mut self.tunnels,
                7,
            ))
        }
        fn authorize(&self) -> bool {
            super::super::security::authorize_device(CONFIRM_DOMAIN, 1)
        }
        fn authorized(&self) -> bool {
            super::super::security::device_auth(CONFIRM_DOMAIN, 1).authorized
        }
        /// The device is in the snapshot, with this UID.
        fn present(&self, uid: Option<u32>) -> bool {
            self.current
                .routers
                .iter()
                .any(|r| r.route == 1 && r.uid() == uid.map(u64::from))
        }
        /// Publish the snapshot in sysfs and return the device's node.
        fn publish(&self) -> Option<narf_lib::tcb_arena::TcbArc<narf_filesystem::sysfs::Kobject>> {
            super::super::sysfs::publish_domain(&self.current);
            narf_filesystem::sysfs::get_root()
                .get_child("bus")?
                .get_child("thunderbolt")?
                .get_child("devices")?
                .get_child(&super::super::sysfs::device_name(CONFIRM_DOMAIN, 1))
        }
        /// Quiesce the tunnels for suspend and latch their replay, with
        /// the UID at route 1 changed to `uid` in between.
        fn sleep(&mut self, uid: u32) -> bool {
            use super::super::tunnel::{pm_on_resume, pm_on_suspend, service_pm_suspend, Quiesce};
            let quiesced = pm_on_suspend().is_err()
                && narf_scheduler::block_on_spin(service_pm_suspend(
                    &mut self.model,
                    &self.current,
                    &mut self.tunnels,
                    Quiesce::All,
                ))
                .is_ok()
                && self.tunnels.is_empty()
                && pm_on_suspend().is_ok();
            self.set_uid(uid);
            quiesced && pm_on_resume().is_ok()
        }
        fn replay(&mut self) -> Result<(), Error> {
            narf_scheduler::block_on_spin(super::super::tunnel::service_pm_resume(
                &mut self.model,
                &self.current,
                &mut self.tunnels,
            ))
        }
    }

    /// Across a sleep an approval and its PCIe tunnel come back only for
    /// the device they were given to. One with another UID, or whose UID
    /// can no longer be read, is scanned as a new, unapproved device and
    /// can be approved like any other.
    fn usb4_resume_confirms_device_before_replay() -> TestResult {
        fn run(uid: u32, same: bool) -> Result<(), &'static str> {
            let mut f = ConfirmFixture::new();
            if f.scan(false).is_err() || !f.present(Some(CONFIRM_UID)) || !f.authorize() {
                return Err("device not enumerated and approved");
            }
            if f.reconcile().is_err() || f.tunnels.len() != 1 {
                return Err("approved device got no PCIe tunnel");
            }
            if !f.sleep(uid) {
                return Err("tunnel not quiesced for suspend");
            }
            if f.scan(true).is_err() || f.replay().is_err() {
                return Err("resume failed");
            }
            if !f.present((uid != 0).then_some(uid)) {
                return Err("device missing after resume");
            }
            if f.authorized() != same || f.tunnels.len() != usize::from(same) {
                return Err("approval or tunnel does not follow the device");
            }
            // The next pass agrees, and an approval given now counts.
            if f.scan(false).is_err() || f.reconcile().is_err() {
                return Err("pass after resume failed");
            }
            if f.tunnels.len() != usize::from(same) {
                return Err("next pass changed the verdict");
            }
            if !f.authorize() || f.reconcile().is_err() || f.tunnels.len() != 1 {
                return Err("device cannot be approved after resume");
            }
            Ok(())
        }
        for (uid, same) in [(CONFIRM_UID, true), (CONFIRM_UID + 1, false), (0, false)] {
            let result = run(uid, same);
            ConfirmFixture::forget();
            if let Err(message) = result {
                return TestResult::Fail(message);
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/topology",
        usb4_resume_confirms_device_before_replay
    );

    /// While the link stays up a UID that briefly cannot be read costs a
    /// device nothing, but a different one ends its approval and its live
    /// tunnel. An approval recorded before a device was first scanned is
    /// not for that device.
    fn usb4_scan_confirms_device_without_sleep() -> TestResult {
        fn run() -> Result<(), &'static str> {
            let mut f = ConfirmFixture::new();
            if !f.authorize() || f.scan(false).is_err() || f.authorized() {
                return Err("a new device started approved");
            }
            if !f.authorize() || f.reconcile().is_err() || f.tunnels.len() != 1 {
                return Err("approved device got no PCIe tunnel");
            }
            f.set_uid(0);
            if f.scan(false).is_err()
                || !f.present(Some(CONFIRM_UID))
                || !f.authorized()
                || f.tunnels.len() != 1
            {
                return Err("an unread UID was taken for another device");
            }
            f.set_uid(CONFIRM_UID + 1);
            if f.scan(false).is_err() || !f.present(Some(CONFIRM_UID + 1)) {
                return Err("replacement not scanned");
            }
            if f.authorized()
                || !f.tunnels.is_empty()
                || f.model.get(0, 2, CfgSpace::Port, 32) & (1 << 31) != 0
            {
                return Err("replacement kept the approval or the tunnel");
            }
            Ok(())
        }
        let result = run();
        ConfirmFixture::forget();
        match result {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    }
    kernel_test_in!(
        "drivers/thunderbolt/topology",
        usb4_scan_confirms_device_without_sleep
    );

    /// While the link stays up, a device whose UID could not be read at
    /// first and can be a pass later is still the same device: it keeps
    /// its approval and its tunnel, and is known by that UID from then on.
    fn usb4_late_uid_keeps_approval_and_tunnel() -> TestResult {
        fn run() -> Result<(), &'static str> {
            let mut f = ConfirmFixture::new();
            f.set_uid(0);
            if f.scan(false).is_err() || !f.present(None) || !f.authorize() {
                return Err("device without a UID not enumerated and approved");
            }
            if f.reconcile().is_err() || f.tunnels.len() != 1 {
                return Err("approved device got no PCIe tunnel");
            }
            f.set_uid(CONFIRM_UID);
            if f.scan(false).is_err() || !f.present(Some(CONFIRM_UID)) {
                return Err("late UID not recorded");
            }
            if !f.authorized() || f.tunnels.len() != 1 {
                return Err("a late UID cost the device its approval or tunnel");
            }
            Ok(())
        }
        let result = run();
        ConfirmFixture::forget();
        match result {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    }
    kernel_test_in!(
        "drivers/thunderbolt/topology",
        usb4_late_uid_keeps_approval_and_tunnel
    );

    /// A sysfs node speaks for the device it was published for. One held
    /// from before a sleep neither approves nor stages a key for the
    /// device that took the route; the replacement's own node does.
    fn usb4_held_sysfs_node_ends_with_its_device() -> TestResult {
        // ENODEV, as from a removed kernfs file.
        fn ended(node: &narf_filesystem::sysfs::Kobject) -> bool {
            [("authorized", &b"1\n"[..]), ("key", &b"\n"[..])]
                .into_iter()
                .all(|(name, data)| {
                    matches!(
                        node.attr_store(name, data),
                        None | Some(Err(narf_filesystem::FsError::NoDevice))
                    )
                })
        }
        fn run() -> Result<(), &'static str> {
            let mut f = ConfirmFixture::new();
            if f.scan(false).is_err() {
                return Err("device not enumerated");
            }
            let Some(held) = f.publish() else {
                return Err("device not published");
            };
            if held.attr_store("authorized", b"1\n") != Some(Ok(())) || !f.authorized() {
                return Err("device cannot be approved through its node");
            }
            f.set_uid(CONFIRM_UID + 1);
            if f.scan(true).is_err() || !f.present(Some(CONFIRM_UID + 1)) {
                return Err("replacement not scanned");
            }
            let Some(fresh) = f.publish() else {
                return Err("replacement not published");
            };
            if !ended(&held) || f.authorized() {
                return Err("the old node still acts on the route");
            }
            if fresh.attr_store("authorized", b"1\n") != Some(Ok(())) || !f.authorized() {
                return Err("replacement cannot be approved through its node");
            }
            super::super::sysfs::unpublish_domain(CONFIRM_DOMAIN);
            if !ended(&fresh) {
                return Err("a node outlived its domain");
            }
            Ok(())
        }
        let result = run();
        ConfirmFixture::forget();
        match result {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    }
    kernel_test_in!(
        "drivers/thunderbolt/topology",
        usb4_held_sysfs_node_ends_with_its_device
    );

    /// Router configuration writes ROUTER_CS_4 the way Linux
    /// `tb_switch_configure` does (switch.c:2631-2635): plug-events
    /// delay 0x0a and CMUV 0x10 for a USB4 v1 router, 0x20 for v2
    /// (tb_regs.h:201-202), keeping bits 31:16. Negative: the 255 ms
    /// delay a router may carry is not kept, and a v2 router is not
    /// given the v1 CMUV.
    fn usb4_router_cs4_plug_delay_and_cmuv_follow_linux() -> TestResult {
        if ROUTER_CS_4_PLUG_EVENTS_DELAY != 0x0a
            || ROUTER_CS_4_CMUV_V1 != 0x10
            || ROUTER_CS_4_CMUV_V2 != 0x20
        {
            return TestResult::Fail("ROUTER_CS_4 constants differ from Linux");
        }
        for (major, cmuv) in [(1u32, 0x10u32), (2, 0x20)] {
            let mut m = Model::default();
            m.put(0, 0, CfgSpace::Switch, 0, 0x1234_1022);
            m.put(0, 0, CfgSpace::Switch, 1, 1 << 14);
            // Thunderbolt version byte (USB4 major in bits 31:29), a
            // stale 255 ms delay and an unrelated byte to preserve.
            m.put(
                0,
                0,
                CfgSpace::Switch,
                4,
                (major << 29) | (0x5a << 16) | 0xff,
            );
            m.put(0, 1, CfgSpace::Port, 1, 0);
            m.put(0, 1, CfgSpace::Port, 2, 0x100101);
            let previous = Domain {
                id: 7,
                routers: Vec::new(),
            };
            if narf_scheduler::block_on_spin(scan(&mut m, 7, 0, &previous)).is_err() {
                return TestResult::Fail("host-router scan failed");
            }
            let cs4 = m.get(0, 0, CfgSpace::Switch, 4);
            if cs4 != (major << 29) | (0x5a << 16) | (cmuv << 8) | 0x0a {
                return TestResult::Fail("ROUTER_CS_4 not written as Linux tb_switch_configure");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/topology",
        usb4_router_cs4_plug_delay_and_cmuv_follow_linux
    );

    /// A `Model` whose reads at one (route, port, space, offset) fail
    /// with a router error code.
    struct Refusing {
        inner: Model,
        at: (u64, u8, CfgSpace, u16),
        code: u8,
    }
    impl Config for Refusing {
        async fn read(
            &mut self,
            route: u64,
            port: u8,
            space: CfgSpace,
            offset: u16,
            len: u8,
        ) -> Result<Vec<u32>, Error> {
            if (route, port, space, offset) == self.at {
                return Err(Error::Remote(self.code));
            }
            self.inner.read(route, port, space, offset, len).await
        }
        async fn write(
            &mut self,
            route: u64,
            port: u8,
            space: CfgSpace,
            offset: u16,
            data: &[u32],
        ) -> Result<(), Error> {
            self.inner.write(route, port, space, offset, data).await
        }
    }
    /// Host router with ports 1 (lane), 2 and 3 (PCIe down); port 2's
    /// config read fails with `code`, or the switch header read does.
    fn scan_refusing(at: (u64, u8, CfgSpace, u16), code: u8) -> Result<Domain, Error> {
        let mut m = Model::default();
        m.put(0, 0, CfgSpace::Switch, 0, 0x1234_1022);
        m.put(0, 0, CfgSpace::Switch, 1, 3 << 14);
        m.put(0, 0, CfgSpace::Switch, 4, 1 << 29);
        for (number, kind) in [(1u8, 1u32), (2, 0x100101), (3, 0x100101)] {
            m.put(0, number, CfgSpace::Port, 2, kind);
            m.put(0, number, CfgSpace::Port, 4, 64 << 20);
        }
        let mut ctl = Refusing { inner: m, at, code };
        let previous = Domain {
            id: 3,
            routers: Vec::new(),
        };
        narf_scheduler::block_on_spin(scan(&mut ctl, 3, 0, &previous))
    }

    /// An unimplemented adapter (port-space INVALID_CONFIG_SPACE, code 2)
    /// is recorded as an inactive port and the scan continues, as Linux
    /// `tb_init_port` (switch.c:715-722, ctl.c:1092-1099). Negative:
    /// other errors on a host port, and INVALID_CONFIG_SPACE on the
    /// switch header (not port space), still fail the scan.
    fn usb4_unimplemented_adapter_is_inactive_not_fatal() -> TestResult {
        if TB_TYPE_INACTIVE != 0 || CFG_ERROR_INVALID_CONFIG_SPACE != 2 {
            return TestResult::Fail("TB_TYPE_INACTIVE / INVALID_CONFIG_SPACE differ from Linux");
        }
        let domain = match scan_refusing((0, 2, CfgSpace::Port, 0), 2) {
            Ok(domain) => domain,
            Err(_) => return TestResult::Fail("unimplemented adapter aborted the host scan"),
        };
        let ports = &domain.routers[0].ports;
        if ports.len() != 3
            || ports[1] != Port::inactive(2)
            || ports[0].kind != 1
            || ports[2].kind != 0x100101
        {
            return TestResult::Fail("ports around the unimplemented adapter were lost");
        }
        for code in [0u8, 1, 3] {
            if scan_refusing((0, 2, CfgSpace::Port, 0), code).is_ok() {
                return TestResult::Fail("a non-INVALID_CONFIG_SPACE port error was ignored");
            }
        }
        if scan_refusing((0, 0, CfgSpace::Switch, 0), 2).is_ok() {
            return TestResult::Fail("INVALID_CONFIG_SPACE on switch space was ignored");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/topology",
        usb4_unimplemented_adapter_is_inactive_not_fatal
    );

    /// A `Model` that mirrors a lane adapter's TARGET_WIDTH into its
    /// CURRENT_WIDTH on LANE_ADP_CS_1 reads (offset 9: phy_cap is 8
    /// in this fixture), modelling the link retraining to the
    /// programmed target width. Without it the bonding wait would
    /// always time out, because the plain model never moves
    /// CURRENT_WIDTH.
    struct BondingModel {
        inner: Model,
    }
    impl BondingModel {
        fn get(&self, route: u64, port: u8, space: CfgSpace, offset: u16) -> u32 {
            self.inner.get(route, port, space, offset)
        }
    }
    impl Config for BondingModel {
        async fn read(
            &mut self,
            route: u64,
            port: u8,
            space: CfgSpace,
            offset: u16,
            len: u8,
        ) -> Result<Vec<u32>, Error> {
            let mut values = self.inner.read(route, port, space, offset, len).await?;
            if space == CfgSpace::Port && offset == 9 && len == 1 {
                let val = values[0];
                let current = match (val >> LANE_ADP_CS_1_TARGET_WIDTH_SHIFT) & 0x3 {
                    LANE_ADP_CS_1_TARGET_WIDTH_SINGLE => LINK_WIDTH_SINGLE,
                    LANE_ADP_CS_1_TARGET_WIDTH_DUAL => LINK_WIDTH_DUAL,
                    _ => {
                        (val & LANE_ADP_CS_1_CURRENT_WIDTH_MASK)
                            >> LANE_ADP_CS_1_CURRENT_WIDTH_SHIFT
                    }
                };
                values[0] = (val & !LANE_ADP_CS_1_CURRENT_WIDTH_MASK)
                    | (current << LANE_ADP_CS_1_CURRENT_WIDTH_SHIFT);
            }
            Ok(values)
        }
        async fn write(
            &mut self,
            route: u64,
            port: u8,
            space: CfgSpace,
            offset: u16,
            data: &[u32],
        ) -> Result<(), Error> {
            self.inner.write(route, port, space, offset, data).await
        }
    }

    /// Bonding fixture variants: which precondition to break.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum BondFixture {
        /// Everything supports bonding: the link bonds.
        Bonds,
        /// The child's upstream port does not advertise DUAL width.
        NoDualSupport,
        /// Gen4 link: the asymmetric path is not implemented.
        Gen4,
        /// The child's second lane is not trained.
        SecondaryDown,
        /// The BE bit is clear on the upstream port's USB4 cap.
        NoBondingEnabled,
        /// The link already came up bonded (firmware).
        AlreadyBonded,
    }

    /// Host (route 0, 2 lane ports) + child (route 1, 3 ports,
    /// upstream 1), with lane registers programmed for the variant:
    /// CS_0 advertises DUAL width, CS_1 is trained Gen3 SINGLE
    /// (Gen4 / already-DUAL per variant), and the child's upstream
    /// port carries a USB4 capability with the BE bit set.
    fn bonding_model(variant: BondFixture) -> BondingModel {
        let mut m = Model::default();
        for (route, count, upstream) in [(0u64, 2u32, 0u32), (1, 3, 1)] {
            m.put(route, 0, CfgSpace::Switch, 0, 0x1234_1022);
            m.put(
                route,
                0,
                CfgSpace::Switch,
                1,
                (count << 14) | (upstream << 8),
            );
            m.put(route, 0, CfgSpace::Switch, 4, 1 << 29);
            m.put(route, 0, CfgSpace::Switch, 6, (1 << 24) | (1 << 25));
            for number in 1..=count as u8 {
                let is_child_up = route == 1 && number == 1;
                let is_child_secondary = route == 1 && number == 2;
                let kind = if route == 1 && number == 3 {
                    0x0e0102
                } else {
                    1
                };
                // First capability at 8; the child's upstream port
                // chains on to a USB4 capability at 10.
                m.put(route, number, CfgSpace::Port, 1, 8);
                m.put(route, number, CfgSpace::Port, 2, kind);
                m.put(route, number, CfgSpace::Port, 4, (64 << 20) | (1 << 31));
                m.put(
                    route,
                    number,
                    CfgSpace::Port,
                    5,
                    15 | (15 << 11) | (1 << 31),
                );
                if kind == 1 {
                    let dual = variant != BondFixture::NoDualSupport || !is_child_up;
                    let cap = (1 << 8)
                        | if is_child_up { 10 } else { 0 }
                        | if dual {
                            LANE_ADP_CS_0_SUPPORTED_WIDTH_DUAL
                                << LANE_ADP_CS_0_SUPPORTED_WIDTH_SHIFT
                        } else {
                            0
                        };
                    m.put(route, number, CfgSpace::Port, 8, cap);
                    let speed = if variant == BondFixture::Gen4 {
                        LANE_ADP_CS_1_CURRENT_SPEED_GEN4
                    } else {
                        LANE_ADP_CS_1_CURRENT_SPEED_GEN3
                    };
                    let width = if variant == BondFixture::AlreadyBonded {
                        LINK_WIDTH_DUAL
                    } else {
                        LINK_WIDTH_SINGLE
                    };
                    let trained = !(variant == BondFixture::SecondaryDown && is_child_secondary);
                    let state = if trained { 2 } else { 0 };
                    m.put(
                        route,
                        number,
                        CfgSpace::Port,
                        9,
                        (state << 26)
                            | (speed << LANE_ADP_CS_1_CURRENT_SPEED_SHIFT)
                            | (width << LANE_ADP_CS_1_CURRENT_WIDTH_SHIFT),
                    );
                } else {
                    m.put(route, number, CfgSpace::Port, 8, 4 << 8);
                    m.put(route, number, CfgSpace::Port, 9, 2 << 26);
                }
            }
        }
        // USB4 capability on the child's upstream port: type 6 at
        // 10, BE bit in PORT_CS_18 at 10 + 0x12 — unless the variant
        // is the clear-BE case.
        m.put(1, 1, CfgSpace::Port, 10, 6 << 8);
        if variant != BondFixture::NoBondingEnabled {
            m.put(1, 1, CfgSpace::Port, 10 + PORT_CS_18, PORT_CS_18_BE);
        }
        BondingModel { inner: m }
    }

    /// The scan bonds a dual-capable Gen3 link (Linux
    /// `tb_configure_link`, tb.c:1249-1250): TARGET_WIDTH DUAL on
    /// both lane 0s and both secondaries, LB only on the downstream
    /// (parent) port, and `bonded` set on all four ports. Negative:
    /// no DUAL support, Gen4, an untrained second lane, or a clear
    /// BE bit leaves the link single-width with no writes; an
    /// already-bonded link is marked bonded with no writes.
    fn usb4_link_bonding_bonds_dual_capable_link() -> TestResult {
        for variant in [
            BondFixture::Bonds,
            BondFixture::NoDualSupport,
            BondFixture::Gen4,
            BondFixture::SecondaryDown,
            BondFixture::NoBondingEnabled,
            BondFixture::AlreadyBonded,
        ] {
            let mut m = bonding_model(variant);
            let previous = Domain {
                id: 99,
                routers: Vec::new(),
            };
            let found = match narf_scheduler::block_on_spin(scan(&mut m, 99, 3, &previous)) {
                Ok(d) => d,
                Err(_) => return TestResult::Fail("bonding-fixture scan failed"),
            };
            if found.routers.len() != 2 {
                return TestResult::Fail("bonding fixture did not enumerate two routers");
            }
            let host = &found.routers[0];
            let child = &found.routers[1];
            let bonded = variant == BondFixture::Bonds || variant == BondFixture::AlreadyBonded;
            if host.ports[0].bonded != bonded
                || host.ports[1].bonded != bonded
                || child.ports[0].bonded != bonded
                || child.ports[1].bonded != bonded
            {
                return TestResult::Fail("bonded flags do not match the fixture variant");
            }
            // Stored (unmirrored) CS_1 words: TARGET_WIDTH DUAL was
            // written exactly when the link was bonded by this scan.
            let wrote = variant == BondFixture::Bonds;
            for (route, port) in [(0u64, 1u8), (0, 2), (1, 1), (1, 2)] {
                let cs1 = m.get(route, port, CfgSpace::Port, 9);
                let target_dual = (cs1 & LANE_ADP_CS_1_TARGET_WIDTH_MASK)
                    >> LANE_ADP_CS_1_TARGET_WIDTH_SHIFT
                    == LANE_ADP_CS_1_TARGET_WIDTH_DUAL;
                if target_dual != wrote {
                    return TestResult::Fail(
                        "TARGET_WIDTH writes do not match the fixture variant",
                    );
                }
            }
            // LB is set only on the downstream (parent) lane 0.
            let host_cs1 = m.get(0, 1, CfgSpace::Port, 9);
            let child_cs1 = m.get(1, 1, CfgSpace::Port, 9);
            if (host_cs1 & LANE_ADP_CS_1_LB != 0) != wrote || child_cs1 & LANE_ADP_CS_1_LB != 0 {
                return TestResult::Fail("LB bit is not set exactly on the downstream port");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/topology",
        usb4_link_bonding_bonds_dual_capable_link
    );

    /// Identity publication: the scan records each router's USB4
    /// version (ROUTER_CS_4) and each lane port's trained link
    /// generation/width (LANE_ADP_CS_1), the source data for the
    /// Linux `generation` and `rx/tx_speed`/`rx/tx_lanes` device
    /// attributes. A bonded link publishes DUAL width; a Gen4
    /// link publishes generation 4 and stays single-width.
    fn usb4_scan_publishes_version_and_link_state() -> TestResult {
        for (variant, generation, width) in [
            (BondFixture::Bonds, 3, LINK_WIDTH_DUAL),
            (BondFixture::Gen4, 4, LINK_WIDTH_SINGLE),
            (BondFixture::AlreadyBonded, 3, LINK_WIDTH_DUAL),
        ] {
            let mut m = bonding_model(variant);
            let previous = Domain {
                id: 98,
                routers: Vec::new(),
            };
            let found = match narf_scheduler::block_on_spin(scan(&mut m, 98, 3, &previous)) {
                Ok(d) => d,
                Err(_) => return TestResult::Fail("identity-fixture scan failed"),
            };
            let child = &found.routers[1];
            if child.version == 0 || child.generation() != Some(4) {
                return TestResult::Fail("router version/generation not published");
            }
            let up = &child.ports[0];
            if up.link_generation != generation || up.link_width != width {
                return TestResult::Fail("lane link generation/width not published");
            }
            // Non-lane adapters publish unknown (0), never a guess.
            if child
                .ports
                .iter()
                .any(|p| p.kind != 1 && (p.link_generation != 0 || p.link_width != 0))
            {
                return TestResult::Fail("non-lane port published link state");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/topology",
        usb4_scan_publishes_version_and_link_state
    );

    /// A control-channel link for `resume_scan` tests: a scripted
    /// single-router config space (route 0, two lane adapters, no
    /// capabilities — so the scan never looks for children or
    /// retimers) that answers reads from a table and acks writes.
    /// While `dead` it answers the next read with a short reply,
    /// which the transaction machinery treats as a malformed
    /// terminal reply (`Invalid`) and poisons the channel with —
    /// the dead channel a controller reset across suspend leaves
    /// behind. Unseeded reads answer zeros.
    struct DeadLink {
        dead: bool,
        pending: Option<(u8, alloc::vec::Vec<u32>)>,
        table: alloc::vec::Vec<((u32, u8, u16), alloc::vec::Vec<u32>)>,
        reads: usize,
    }
    /// Reads of one pass over [`DeadLink::table`]'s router. Its
    /// ports take six: the router header, both adapter headers, both
    /// adapters' word 5, and word 4 of the primary lane. Its identity
    /// takes seven: the UID, one DROM block and the NVM version, each
    /// router operation reading its status, metadata and data. The
    /// zeroed DROM header claims no image, so no second block follows.
    const SCAN_READS: usize = 13;
    impl DeadLink {
        fn table() -> alloc::vec::Vec<((u32, u8, u16), alloc::vec::Vec<u32>)> {
            alloc::vec![
                (
                    (2, 0, 0),
                    alloc::vec![0x1234_1022, 2 << 14, 0, 1 << 31, 1 << 29]
                ),
                (
                    (1, 1, 0),
                    alloc::vec![0, 0, 1, 0, (64 << 20) | (1 << 31), 15 | (15 << 11), 0, 0]
                ),
                ((1, 1, 5), alloc::vec![15 | (15 << 11) | (1 << 31)]),
                ((1, 1, 4), alloc::vec![(64 << 20) | (1 << 31)]),
                (
                    (1, 2, 0),
                    alloc::vec![0, 0, 1, 0, (64 << 20) | (1 << 31), 15 | (15 << 11), 0, 0]
                ),
                ((1, 2, 5), alloc::vec![15 | (15 << 11) | (1 << 31)]),
            ]
        }
        fn dead() -> Self {
            Self {
                dead: true,
                pending: None,
                table: Self::table(),
                reads: 0,
            }
        }
        fn live() -> Self {
            Self {
                dead: false,
                pending: None,
                table: Self::table(),
                reads: 0,
            }
        }
    }
    impl Link for DeadLink {
        fn send(&mut self, kind: u8, words: &[u32]) -> Result<(), Error> {
            if words.len() < 3 {
                return Err(Error::Invalid);
            }
            let Some(addr) = super::super::cm::Address::decode(words[2]) else {
                return Err(Error::Invalid);
            };
            if kind == 1 {
                self.reads += 1;
                if self.dead {
                    self.pending = Some((1, alloc::vec::Vec::from(&words[..3])));
                    return Ok(());
                }
                let key = (addr.space as u32, addr.port, addr.offset);
                let values = self
                    .table
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                let mut reply = alloc::vec::Vec::from(&words[..3]);
                reply.extend(values.iter().take(addr.length as usize));
                while reply.len() < 3 + addr.length as usize {
                    reply.push(0);
                }
                self.pending = Some((1, reply));
            } else {
                self.pending = Some((kind, alloc::vec::Vec::from(&words[..3])));
            }
            Ok(())
        }
        fn receive(&mut self) -> Result<Option<super::super::ring::Packet>, Error> {
            Ok(self
                .pending
                .take()
                .map(|(kind, words)| super::super::ring::Packet { kind, words }))
        }
        async fn wait(&self, _millis: u64) {}
    }

    /// Counts recoveries; optionally fails them, and revives the
    /// link when it succeeds — the fixture analogue of `bring_up`.
    struct FakeRecovery {
        calls: usize,
        fail: bool,
    }
    impl ResumeRecovery<DeadLink> for FakeRecovery {
        async fn recover(&mut self, ctl: &mut Control<DeadLink>) -> Result<(), Error> {
            self.calls += 1;
            if self.fail {
                return Err(Error::Failed);
            }
            ctl.ring.dead = false;
            Ok(())
        }
        fn quiet(&mut self, ctl: &mut Control<DeadLink>) -> bool {
            ctl.ring.dead = true;
            true
        }
    }

    fn resume_scan_domain() -> (Control<DeadLink>, Domain) {
        (
            Control::new(DeadLink::dead()),
            Domain {
                id: 99,
                routers: Vec::new(),
            },
        )
    }

    /// The dead channel fails the first scan on its first read; the
    /// recovery revives it and the retry enumerates the host router
    /// — one recovery, one dead read and one live pass.
    fn usb4_resume_scan_recovers_dead_control_channel() -> TestResult {
        let (mut ctl, previous) = resume_scan_domain();
        let mut recovery = FakeRecovery {
            calls: 0,
            fail: false,
        };
        let found = match narf_scheduler::block_on_spin(resume_scan(
            &mut ctl,
            99,
            3,
            &previous,
            &mut recovery,
        )) {
            Ok(d) => d,
            Err(_) => return TestResult::Fail("resume scan did not recover the dead channel"),
        };
        if recovery.calls != 1 || ctl.ring.reads != 1 + SCAN_READS {
            return TestResult::Fail("recovery ran the wrong number of times");
        }
        if found.routers.len() != 1
            || found.routers[0].route != 0
            || found.routers[0].ports.len() != 2
            || found.routers[0].ports[0].kind != 1
            || found.routers[0].ports[0].secondary
            || found.routers[0].ports[1].kind != 1
            || !found.routers[0].ports[1].secondary
        {
            return TestResult::Fail("retried scan did not enumerate the host router");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/topology",
        usb4_resume_scan_recovers_dead_control_channel
    );

    /// A failed recovery propagates its own error and the scan is
    /// not retried — the controller is unusable.
    fn usb4_resume_scan_propagates_recovery_failure() -> TestResult {
        let (mut ctl, previous) = resume_scan_domain();
        let mut recovery = FakeRecovery {
            calls: 0,
            fail: true,
        };
        if narf_scheduler::block_on_spin(resume_scan(&mut ctl, 99, 3, &previous, &mut recovery))
            != Err(Error::Failed)
        {
            return TestResult::Fail("failed recovery did not propagate its error");
        }
        if recovery.calls != 1 || ctl.ring.reads != 1 {
            return TestResult::Fail("failed recovery retried the scan or ran twice");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/topology",
        usb4_resume_scan_propagates_recovery_failure
    );

    /// A healthy channel is never re-initialized: no recovery call,
    /// one pass, one router.
    fn usb4_resume_scan_leaves_healthy_channel_alone() -> TestResult {
        let mut ctl = Control::new(DeadLink::live());
        let mut recovery = FakeRecovery {
            calls: 0,
            fail: false,
        };
        let previous = Domain {
            id: 99,
            routers: Vec::new(),
        };
        let found = match narf_scheduler::block_on_spin(resume_scan(
            &mut ctl,
            99,
            3,
            &previous,
            &mut recovery,
        )) {
            Ok(d) => d,
            Err(_) => return TestResult::Fail("healthy resume scan failed"),
        };
        if recovery.calls != 0 || ctl.ring.reads != SCAN_READS || found.routers.len() != 1 {
            return TestResult::Fail("healthy channel was re-initialized or mis-scanned");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/topology",
        usb4_resume_scan_leaves_healthy_channel_alone
    );
}
