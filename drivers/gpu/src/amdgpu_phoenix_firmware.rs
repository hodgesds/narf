//! Phoenix/HawkPoint GC11 firmware, prepared before any PSP upload.
//!
//! Layouts and load order: Linux amdgpu_ucode.{h,c}, amdgpu_mes.c,
//! imu_v11_0.c, gfx_v11_0.c and psp_gfx_if.h. The PSP authenticates the
//! structurally validated payloads. Only the F32 CP format is supported;
//! RS64 containers require a different graphics startup and are refused.
use crate::{amdgpu::AmdGpu, amdgpu_discovery as ip, amdgpu_psp_ring::bank};
use alloc::vec::Vec;
use narf_capabilities::{Cap, CapError, CapOp, Read};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Sdma,
    Pfp,
    Me,
    Mec,
    Mes,
    Mes1,
    Imu,
    Rlc,
    Vcn,
    Dmcub,
}
impl Source {
    pub const ALL: [Self; 10] = [
        Self::Sdma,
        Self::Pfp,
        Self::Me,
        Self::Mec,
        Self::Mes,
        Self::Mes1,
        Self::Imu,
        Self::Rlc,
        Self::Vcn,
        Self::Dmcub,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::Sdma => "amdgpu/sdma_6_0_1.bin",
            Self::Pfp => "amdgpu/gc_11_0_1_pfp.bin",
            Self::Me => "amdgpu/gc_11_0_1_me.bin",
            Self::Mec => "amdgpu/gc_11_0_1_mec.bin",
            Self::Mes => "amdgpu/gc_11_0_1_mes_2.bin",
            Self::Mes1 => "amdgpu/gc_11_0_1_mes1.bin",
            Self::Imu => "amdgpu/gc_11_0_1_imu.bin",
            Self::Rlc => "amdgpu/gc_11_0_1_rlc.bin",
            Self::Vcn => "amdgpu/vcn_4_0_2.bin",
            Self::Dmcub => "amdgpu/dcn_3_1_4_dmcub.bin",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Invalid,
    Revoked,
    Allocation,
    Registry(Source, narf_firmware::FirmwareError),
}
#[derive(Clone, Copy, Debug)]
pub struct Payload<'a> {
    bytes: &'a [u8],
    kind: u32,
}
impl<'a> Payload<'a> {
    pub fn bytes(self) -> &'a [u8] {
        self.bytes
    }
    pub fn firmware_type(self) -> u32 {
        self.kind
    }
}
#[derive(Clone, Copy, Debug)]
pub struct Image<'a> {
    payloads: [Option<Payload<'a>>; 13],
    /// (instruction PC, data PC) for one MES pipe, not two pipe PCs.
    entries: Option<(u64, u64)>,
}
fn word(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn part(b: &[u8], header: usize, offset: u32, size: u32) -> Result<&[u8], Error> {
    let start = offset as usize;
    let size = size as usize;
    if start < header || start % 4 != 0 || size == 0 || size % 4 != 0 || size > 2 << 20 {
        return Err(Error::Invalid);
    }
    b.get(start..start.checked_add(size).ok_or(Error::Invalid)?)
        .ok_or(Error::Invalid)
}
impl<'a> Image<'a> {
    pub fn parse(source: Source, b: &'a [u8]) -> Result<Self, Error> {
        if b.len() < 32 || b.len() > 4 << 20 {
            return Err(Error::Invalid);
        }
        let mut image = Self {
            payloads: [None; 13],
            entries: None,
        };
        use crate::amdgpu_gfx_firmware::{Image as GfxImage, Source as GfxSource};
        let shared = match source {
            Source::Pfp => Some(GfxSource::Pfp),
            Source::Me => Some(GfxSource::Me),
            Source::Mec => Some(GfxSource::Mec),
            Source::Rlc => Some(GfxSource::Rlc),
            _ => None,
        };
        if let Some(shared) = shared {
            let parsed = GfxImage::parse_gc11(shared, b).map_err(|_| Error::Invalid)?;
            for (slot, p) in image.payloads.iter_mut().zip(parsed.payloads()) {
                *slot = Some(Payload {
                    bytes: p.bytes(),
                    kind: p.firmware_type(),
                });
            }
            return Ok(image);
        }
        let (header, version, ip) = match source {
            Source::Sdma => (64, 2, 6),
            Source::Mes | Source::Mes1 => (72, 1, 11),
            Source::Imu => (48, 1, 11),
            Source::Vcn => (32, 1, 4),
            Source::Dmcub => (40, 1, 0x10003),
            _ => unreachable!(),
        };
        if word(b, 8) != version || word(b, 12) != ip {
            return Err(Error::Unsupported);
        }
        if b.len() < header || word(b, 4) as usize != header || word(b, 0) as usize != b.len() {
            return Err(Error::Invalid);
        }
        let offset = word(b, 24);
        let size = word(b, 20);
        let main = part(b, header, offset, size)?;
        if offset as usize + main.len() != b.len() {
            return Err(Error::Invalid);
        }
        let mut add =
            |slot, bytes: &'a [u8], kind| image.payloads[slot] = Some(Payload { bytes, kind });
        match source {
            Source::Sdma => {
                // sdma_firmware_header_v2_0: context size, control absolute offset/size.
                let ctx = word(b, 36);
                let ctl = word(b, 52);
                if offset.checked_add(ctx) != Some(word(b, 48))
                    || ctx.checked_add(ctl) != Some(size)
                {
                    return Err(Error::Invalid);
                }
                // Both thread jump tables lie within the corresponding signed payload.
                for (at, length) in [(40, ctx), (56, ctl)] {
                    if word(b, at)
                        .checked_add(word(b, at + 4))
                        .and_then(|n| n.checked_mul(4))
                        .is_none_or(|end| end > length)
                    {
                        return Err(Error::Invalid);
                    }
                }
                add(0, part(b, header, offset, ctx)?, 71);
                add(1, part(b, header, word(b, 48), ctl)?, 72);
            }
            Source::Mes | Source::Mes1 => {
                let code = word(b, 36);
                let data = word(b, 48);
                if word(b, 40) != offset
                    || offset.checked_add(code) != Some(word(b, 52))
                    || code.checked_add(data) != Some(size)
                {
                    return Err(Error::Invalid);
                }
                let kind = if source == Source::Mes { 33 } else { 81 };
                add(0, part(b, header, offset, code)?, kind);
                add(1, part(b, header, word(b, 52), data)?, kind + 1);
                let address = |at| u64::from(word(b, at)) | u64::from(word(b, at + 4)) << 32;
                let entries = (address(56), address(64));
                if entries.0 == 0 || entries.1 == 0 || entries.0 % 4 != 0 || entries.1 % 4 != 0 {
                    return Err(Error::Invalid);
                }
                image.entries = Some(entries);
            }
            Source::Imu => {
                let code = word(b, 32);
                let data = word(b, 40);
                if word(b, 36) != 0 || word(b, 44) != code || code.checked_add(data) != Some(size) {
                    return Err(Error::Invalid);
                }
                add(0, part(b, header, offset, code)?, 68);
                add(
                    1,
                    part(
                        b,
                        header,
                        offset.checked_add(code).ok_or(Error::Invalid)?,
                        data,
                    )?,
                    69,
                );
            }
            Source::Vcn => add(0, main, 13),
            Source::Dmcub => {
                let inst = word(b, 32);
                if inst.checked_add(word(b, 36)) != Some(size) {
                    return Err(Error::Invalid);
                }
                add(0, part(b, header, offset, inst)?, 51);
            }
            _ => unreachable!(),
        }
        Ok(image)
    }
    pub fn payloads(&self) -> impl Iterator<Item = Payload<'a>> + '_ {
        self.payloads.iter().filter_map(|p| *p)
    }
}

/// Firmware preparation only: no MMIO, allocations reachable by a device,
/// firmware-load authority or engine readiness is granted by this check.
pub(crate) fn check_device(gpu: &AmdGpu) -> Result<(), Error> {
    if !matches!(
        gpu.chip.did,
        crate::amdgpu::PHOENIX1 | crate::amdgpu::PHOENIX2 | crate::amdgpu::PHOENIX_HAWKPOINT1
    ) || gpu.chip.vid != crate::amdgpu::AMD_VENDOR
    {
        return Err(Error::Unsupported);
    }
    for (id, versions, index) in [
        (ip::HW_ID_GC, &[(11, 0, 1)][..], 0),
        (ip::HW_ID_MP0, &[(13, 0, 4)][..], 1),
        (ip::HW_ID_SDMA0, &[(6, 0, 1)][..], 0),
        (ip::HW_ID_VCN, &[(4, 0, 2)][..], 0),
        (ip::HW_ID_DCN, &[(3, 1, 4)][..], 0),
    ] {
        bank(gpu, id, versions, index, 0).map_err(|_| Error::Unsupported)?;
    }
    if gpu
        .ip_blocks
        .iter()
        .filter(|b| b.hw_id == ip::HW_ID_VCN)
        .count()
        != 1
    {
        return Err(Error::Unsupported);
    }
    Ok(())
}

#[derive(Debug)]
pub struct Firmware {
    bytes: [Vec<u8>; Source::ALL.len()],
}
struct Open(Source);
impl CapOp<narf_firmware::FirmwareRegistry, Read> for Open {
    type Output = Result<Vec<u8>, Error>;
    fn execute(
        self,
        cap: &Cap<narf_firmware::FirmwareRegistry, Read>,
    ) -> Result<Self::Output, CapError> {
        // Linux amdgpu_mes_init_microcode tries sched _mes_2 then _mes.
        // An admitted but malformed/invalid image must not trigger fallback.
        let first = narf_firmware::open(self.0.name(), cap);
        let blob = match first {
            Err(narf_firmware::FirmwareError::NotFound) if self.0 == Source::Mes => {
                narf_firmware::open("amdgpu/gc_11_0_1_mes.bin", cap)
            }
            other => other,
        };
        match blob {
            Ok(blob) => blob.invoke(CopyImage(self.0)),
            Err(e) => Ok(Err(Error::Registry(self.0, e))),
        }
    }
}
struct CopyImage(Source);
impl CapOp<narf_firmware::FirmwareBlob, Read> for CopyImage {
    type Output = Result<Vec<u8>, Error>;
    fn execute(
        self,
        cap: &Cap<narf_firmware::FirmwareBlob, Read>,
    ) -> Result<Self::Output, CapError> {
        Ok((|| {
            let view = narf_firmware::view_of(cap).map_err(|e| Error::Registry(self.0, e))?;
            Image::parse(self.0, view.bytes)?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(view.bytes.len())
                .map_err(|_| Error::Allocation)?;
            bytes.extend_from_slice(view.bytes);
            Ok(bytes)
        })())
    }
}
impl Firmware {
    pub fn open(
        gpu: &AmdGpu,
        authority: &Cap<narf_firmware::FirmwareRegistry, Read>,
    ) -> Result<Self, Error> {
        check_device(gpu)?;
        let mut bytes = core::array::from_fn(|_| Vec::new());
        for (slot, source) in bytes.iter_mut().zip(Source::ALL) {
            *slot = authority
                .invoke(Open(source))
                .map_err(|_| Error::Revoked)??;
        }
        Ok(Self { bytes })
    }
    #[cfg(feature = "kernel-test")]
    pub(crate) fn invalidate_for_test(&mut self, source: Source) {
        self.bytes[Source::ALL.iter().position(|s| *s == source).unwrap()].clear();
    }
    pub fn image(&self, source: Source) -> Result<Image<'_>, Error> {
        let index = Source::ALL
            .iter()
            .position(|s| *s == source)
            .ok_or(Error::Invalid)?;
        Image::parse(source, &self.bytes[index])
    }
    /// Complete preflight before the PSP sees any part of the set.
    pub(crate) fn validate(&self) -> Result<(), Error> {
        for source in Source::ALL {
            self.image(source)?;
        }
        Ok(())
    }
    /// One instruction PC from each pipe's own validated MES image.
    pub(crate) fn versions(&self) -> Result<(crate::amdgpu_info_navi22::Firmware, u32), Error> {
        self.validate()?;
        use crate::amdgpu_info_navi22::{Firmware as Info, Version};
        let b = |source: Source| self.bytes[source as usize].as_slice();
        let pair = |data: &[u8], at: usize| Version {
            ver: word(data, at),
            feature: word(data, at + 4),
        };
        let header = |source: Source| Version {
            ver: word(b(source), 16),
            feature: word(b(source), 32),
        };
        let rlc = b(Source::Rlc);
        let minor = word(rlc, 8) >> 16;
        let since = |minor_needed, at| {
            if minor >= minor_needed {
                pair(rlc, at)
            } else {
                Version::default()
            }
        };
        Ok((
            Info {
                me: header(Source::Me),
                pfp: header(Source::Pfp),
                mec: header(Source::Mec),
                rlc: header(Source::Rlc),
                sdma: header(Source::Sdma),
                rlc_srlc: since(1, 108),
                rlc_srlg: since(1, 124),
                rlc_srls: since(1, 140),
                rlcp: since(3, 172),
                rlcv: since(3, 188),
                vcn: Version {
                    ver: word(b(Source::Vcn), 16),
                    feature: 0,
                },
                dmcub: Version {
                    ver: word(b(Source::Dmcub), 16),
                    feature: 0,
                },
                ..Info::default()
            },
            word(b(Source::Imu), 16),
        ))
    }
    pub fn mes_start_addrs(&self) -> Result<[u64; 2], Error> {
        Ok([
            self.image(Source::Mes)?.entries.ok_or(Error::Invalid)?.0,
            self.image(Source::Mes1)?.entries.ok_or(Error::Invalid)?.0,
        ])
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_phoenix_firmware_tests.rs"]
pub(crate) mod tests;
