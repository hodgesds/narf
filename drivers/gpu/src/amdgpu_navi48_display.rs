// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Board-routed DP/eDP and HDMI sink discovery through retained DCN4 owners.
//! No encoder/clock/timing writes or implied modesetting readiness.
use crate::{
    amdgpu_dcn_inventory as inventory, amdgpu_ddc_navi48 as ddc, amdgpu_dmub_navi48 as dmub,
};
use alloc::vec::Vec;
use core::{
    future::Future,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT_SINK_GENERATION: AtomicU64 = AtomicU64::new(1);

const MAX_EDID_BLOCKS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Busy,
    Allocation,
    Inventory(inventory::Error),
    Transport(dmub::Error),
    Ddc(ddc::Error),
    InvalidDpcd,
    InvalidEdid,
    EdidTooLarge,
}
impl Error {
    fn local(self) -> bool {
        matches!(self, Self::Ddc(e) if e.local())
            || matches!(
                self,
                Self::InvalidDpcd
                    | Self::InvalidEdid
                    | Self::EdidTooLarge
                    | Self::Transport(dmub::Error::Aux(_) | dmub::Error::CommandRejected(_))
            )
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Ready,
    Scanning,
    Failed(Error),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sink {
    /// Receiver capabilities, replaced by extended caps when advertised and newer.
    /// None for HDMI, which has no DisplayPort receiver capabilities.
    pub dpcd: Option<[u8; 16]>,
    /// All advertised EDID blocks, with header/checksum validation; never truncated.
    pub edid: Vec<u8>,
    /// A DP repeater (LTTPR) chain's maximum link rate code and lane count,
    /// which bound the link like the sink's own (dp_is_lttpr_present).
    pub lttpr: Option<(u8, u8)>,
    /// DP_128B132B_SUPPORTED_LINK_RATES (0x2215: bit 0 UHBR10, 1 UHBR20,
    /// 2 UHBR13.5) of a sink whose channel coding caps (0x006 bit 1) offer
    /// 128b/132b; zero otherwise.
    pub uhbr: u8,
    /// A repeater chain of revision 1.4 or later: its 128b/132b rates
    /// (0xF0007, same bits), which bound the sink's as Linux's
    /// get_lttpr_max_link_rate does. None when no such chain bounds them.
    pub lttpr_uhbr: Option<u8>,
    /// DP_FEC_CAPABILITY's FEC_CAPABLE (0x090 bit 0), read from DPCD 1.4 on.
    pub fec: bool,
    /// DSC decoder caps (DPCD 0x060-0x06F), read from DPCD 1.4 on.
    pub dsc: Option<[u8; 16]>,
    /// DP_DPRX_FEATURE_ENUMERATION_LIST (0x2210), which retrieve_link_cap
    /// reads only with an extended receiver capability field; zero else.
    pub dprx_feature: u8,
    /// Linux's verified_link_cap where training proved less than the caps:
    /// the 8b/10b rate code and lane count the link last trained at after
    /// every setting above it was refused. Never set by a probe; the display
    /// owner applies it while the same sink stays attached.
    pub verified_link: Option<(u8, u8)>,
    pub amd_vsdb: Option<crate::amdgpu_freesync::AmdVsdb>,
    /// Fresh MCCS discovery identity, never inherited by a replacement sink.
    pub generation: u64,
    pub mccs: Option<ddc::mccs::Negotiated>,
}
impl Sink {
    pub fn hdmi_vrr_range(&self) -> Option<crate::amdgpu_freesync::VrrRange> {
        let metadata = self.amd_vsdb?;
        metadata
            .range()
            .or_else(|| self.mccs?.range(self.generation, metadata))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    pub path: inventory::Path,
    /// A NACK is a nonresponding port, not proof of an HPD disconnect.
    pub sink: Result<Sink, Error>,
}

pub(crate) trait Aux {
    fn amd_vsdb(
        &mut self,
        _edid: &[u8],
    ) -> impl Future<Output = Result<Option<crate::amdgpu_freesync::AmdVsdb>, dmub::Error>> + Send
    {
        async { Ok(None) }
    }
    fn transfer(
        &mut self,
        instance: u8,
        action: u8,
        address: u32,
        data: &mut [u8],
    ) -> impl Future<Output = Result<(), dmub::Error>> + Send;
    fn delay(&mut self) -> impl Future<Output = ()> + Send;
}
pub(crate) trait Hdmi {
    fn mccs(
        &mut self,
        _channel: u8,
        _generation: u64,
        _metadata: crate::amdgpu_freesync::AmdVsdb,
    ) -> impl Future<Output = Result<ddc::mccs::Negotiated, ddc::Error>> + Send {
        async { Err(ddc::Error::MccsUnsupported) }
    }
    fn edid(&mut self, channel: u8) -> impl Future<Output = Result<Vec<u8>, ddc::Error>> + Send;
}
impl Hdmi for ddc::Ddc {
    async fn mccs(
        &mut self,
        channel: u8,
        generation: u64,
        metadata: crate::amdgpu_freesync::AmdVsdb,
    ) -> Result<ddc::mccs::Negotiated, ddc::Error> {
        self.mccs(channel, generation, metadata).await
    }
    async fn edid(&mut self, channel: u8) -> Result<Vec<u8>, ddc::Error> {
        self.edid(channel).await
    }
}
impl Aux for dmub::Dmub {
    async fn amd_vsdb(
        &mut self,
        edid: &[u8],
    ) -> Result<Option<crate::amdgpu_freesync::AmdVsdb>, dmub::Error> {
        self.amd_freesync_vsdb(edid).await
    }
    async fn transfer(
        &mut self,
        instance: u8,
        action: u8,
        address: u32,
        data: &mut [u8],
    ) -> Result<(), dmub::Error> {
        self.aux(instance, action, address, data).await
    }
    async fn delay(&mut self) {
        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
    }
}
async fn transfer(
    io: &mut impl Aux,
    instance: u8,
    action: u8,
    address: u32,
    data: &mut [u8],
) -> Result<(), Error> {
    for attempt in 0..7 {
        match io.transfer(instance, action, address, data).await {
            Err(dmub::Error::Aux(2 | 8)) if attempt != 6 => io.delay().await,
            result => return result.map_err(Error::Transport),
        }
    }
    unreachable!()
}
fn valid_dpcd(dpcd: &[u8; 16]) -> bool {
    matches!(dpcd[0], 0x10..=0x14 | 0x20 | 0x21) && matches!(dpcd[2] & 0x1f, 1 | 2 | 4)
}
async fn read_edid(io: &mut impl Aux, instance: u8) -> Result<Vec<u8>, Error> {
    // Segment zero resets state left by a previous OS/read. Older sinks may
    // NACK the segment pointer while supporting an ordinary EDID base block.
    match transfer(io, instance, 0, 0x30, &mut [0]).await {
        Ok(()) | Err(Error::Transport(dmub::Error::Aux(1 | 4))) => {}
        Err(e) => return Err(e),
    }
    let result = async {
        let mut bytes = Vec::new();
        let mut blocks = 1;
        let mut block = 0;
        while block < blocks {
            if block >= 2 && block % 2 == 0 {
                transfer(io, instance, 0, 0x30, &mut [(block / 2) as u8]).await?;
            }
            let start = bytes.len();
            bytes
                .try_reserve_exact(128)
                .map_err(|_| Error::Allocation)?;
            bytes.resize(start + 128, 0);
            transfer(io, instance, 0x40, 0x50, &mut [((block % 2) * 128) as u8]).await?;
            for offset in (0..128).step_by(16) {
                transfer(
                    io,
                    instance,
                    if offset == 112 { 0x10 } else { 0x50 },
                    0x50,
                    &mut bytes[start + offset..start + offset + 16],
                )
                .await?;
            }
            if block == 0 {
                narf_edid::Block::parse(&bytes).map_err(|_| Error::InvalidEdid)?;
                blocks = usize::from(bytes[126]) + 1;
                if blocks > MAX_EDID_BLOCKS {
                    return Err(Error::EdidTooLarge);
                }
            } else if bytes[start..]
                .iter()
                .fold(0u8, |sum, b| sum.wrapping_add(*b))
                != 0
            {
                return Err(Error::InvalidEdid);
            }
            block += 1;
        }
        Ok(bytes)
    }
    .await;
    if let Err(error) = result {
        if !error.local() {
            return Err(error);
        }
        // Terminate an I2C MOT transaction on a recoverable sink error. Fatal
        // mailbox failures refuse this command; propagate them to stop scanning.
        if let Err(e) = transfer(io, instance, 0x10, 0x50, &mut []).await {
            if !e.local() {
                return Err(e);
            }
        }
    }
    result
}
async fn read_sink(io: &mut impl Aux, instance: u8) -> Result<Sink, Error> {
    // retrieve_link_cap reads the repeater block first; a NACK means none.
    let mut caps = [0; 10];
    let lttpr = match transfer(io, instance, 0x90, 0xf0000, &mut caps).await {
        Ok(()) => {
            let count = caps[2].count_ones() == 1;
            (count && (1..=4).contains(&caps[4])).then_some((caps[1], caps[4]))
        }
        Err(Error::Transport(dmub::Error::Aux(1))) => None,
        Err(e) => return Err(e),
    };
    let lttpr_uhbr = (lttpr.is_some() && caps[0] >= 0x14).then_some(caps[7] & 7);
    let mut dpcd = [0; 16];
    transfer(io, instance, 0x90, 0, &mut dpcd).await?;
    if !valid_dpcd(&dpcd) {
        return Err(Error::InvalidDpcd);
    }
    let mut dprx_feature = [0; 1];
    if dpcd[14] & 0x80 != 0 {
        let mut extended = [0; 16];
        transfer(io, instance, 0x90, 0x2200, &mut extended).await?;
        transfer(io, instance, 0x90, 0x2210, &mut dprx_feature).await?;
        // drm_dp_read_extended_dpcd_caps keeps base caps for an older revision.
        if extended[0] >= dpcd[0] {
            if !valid_dpcd(&extended) {
                return Err(Error::InvalidDpcd);
            }
            dpcd = extended;
        }
    }
    // retrieve_link_cap: 128b/132b rates only for a sink that codes it.
    let mut uhbr = [0; 1];
    if dpcd[6] & 2 != 0 {
        transfer(io, instance, 0x90, 0x2215, &mut uhbr).await?;
    }
    let mut fec = [0; 1];
    let mut dsc = None;
    if dpcd[0] >= 0x14 {
        transfer(io, instance, 0x90, 0x90, &mut fec).await?;
        let mut caps = [0; 16];
        transfer(io, instance, 0x90, 0x60, &mut caps).await?;
        dsc = Some(caps);
    }
    Ok(Sink {
        dpcd: Some(dpcd),
        edid: read_edid(io, instance).await?,
        lttpr,
        uhbr: uhbr[0] & 7,
        lttpr_uhbr,
        fec: fec[0] & 1 != 0,
        dsc,
        dprx_feature: dprx_feature[0],
        verified_link: None,
        amd_vsdb: None,
        generation: 0,
        mccs: None,
    })
}

/// Retained transaction owner. Cancellation leaves Scanning set, including
/// between completed AUX commands, so a partial I2C MOT sequence cannot be
/// silently reused by the next scan. Retain this with the DMUB until reset.
#[derive(Debug)]
pub struct Probe {
    paths: Vec<inventory::Path>,
    state: State,
}
impl Probe {
    /// Accept board paths from `display_paths`; reject ambiguous native wires
    /// before issuing any AUX or DDC command.
    pub fn new(paths: Vec<inventory::Path>) -> Result<Self, Error> {
        for path in &paths {
            if !matches!(
                path.connector,
                inventory::Connector::DisplayPort
                    | inventory::Connector::EmbeddedDisplayPort
                    | inventory::Connector::HdmiTypeA
            ) {
                continue;
            }
            let aux = path
                .aux
                .ok_or(Error::Inventory(inventory::Error::Unsupported))?;
            if aux >= 4
                || path.transmitter >= 4
                || path.hpd > 4
                || paths.iter().filter(|p| p.aux == Some(aux)).count() != 1
                || paths
                    .iter()
                    .filter(|p| p.transmitter == path.transmitter)
                    .count()
                    != 1
            {
                return Err(Error::Inventory(inventory::Error::Invalid));
            }
        }
        Ok(Self {
            paths,
            state: State::Ready,
        })
    }
    pub fn state(&self) -> State {
        self.state
    }
    pub fn paths(&self) -> &[inventory::Path] {
        &self.paths
    }
    /// Does not query HPD by transmitter number: AUX, HPD and connector ids
    /// need not coincide. DPCD response establishes a responsive DP sink.
    pub async fn scan(
        &mut self,
        dmub: &mut dmub::Dmub,
        ddc: Option<&mut ddc::Ddc>,
    ) -> Result<Vec<Port>, Error> {
        self.scan_with(dmub, ddc).await
    }
    /// Scan every board path in inventory order. `pub(crate)` so
    /// the #1983 end-to-end test can drive the detector with fake
    /// transports; production callers go through `Probe::scan`.
    pub(crate) async fn scan_with(
        &mut self,
        io: &mut impl Aux,
        mut ddc: Option<&mut impl Hdmi>,
    ) -> Result<Vec<Port>, Error> {
        if self.state != State::Ready {
            return Err(Error::Busy);
        }
        self.state = State::Scanning;
        let result = async {
            let mut ports = Vec::new();
            ports.try_reserve_exact(4).map_err(|_| Error::Allocation)?;
            for path in &self.paths {
                let sink = match path.connector {
                    inventory::Connector::DisplayPort
                    | inventory::Connector::EmbeddedDisplayPort => {
                        read_sink(io, path.aux.unwrap()).await
                    }
                    inventory::Connector::HdmiTypeA => {
                        let ddc = ddc.as_mut().ok_or(Error::Ddc(ddc::Error::Unsupported))?;
                        match ddc.edid(path.aux.unwrap()).await {
                            Ok(edid) => {
                                let amd_vsdb =
                                    io.amd_vsdb(&edid).await.map_err(Error::Transport)?;
                                let mut generation = 0;
                                let mut mccs = None;
                                if let Some(metadata) = amd_vsdb.filter(|v| v.vcp_code != 0) {
                                    generation = NEXT_SINK_GENERATION
                                        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                                            v.checked_add(1)
                                        })
                                        .map_err(|_| Error::Busy)?;
                                    match ddc.mccs(path.aux.unwrap(), generation, metadata).await {
                                        Ok(proof) => mccs = Some(proof),
                                        Err(e) if e.local() => {}
                                        Err(e) => return Err(Error::Ddc(e)),
                                    }
                                }
                                Ok(Sink {
                                    dpcd: None,
                                    edid,
                                    lttpr: None,
                                    uhbr: 0,
                                    lttpr_uhbr: None,
                                    fec: false,
                                    dsc: None,
                                    dprx_feature: 0,
                                    verified_link: None,
                                    amd_vsdb,
                                    generation,
                                    mccs,
                                })
                            }
                            Err(error) => Err(Error::Ddc(error)),
                        }
                    }
                    _ => continue,
                };
                if let Err(e) = sink {
                    if !e.local() {
                        return Err(e);
                    }
                }
                ports.push(Port { path: *path, sink });
            }
            Ok(ports)
        }
        .await;
        self.state = match result {
            Ok(_) => State::Ready,
            Err(e) => State::Failed(e),
        };
        result
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_navi48_display_tests.rs"]
pub(crate) mod tests;
