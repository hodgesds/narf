// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RDNA3 discrete (Navi31/32/33) GC 11.0.x graphics firmware set,
//! prepared before any PSP upload. This is the set type whose absence
//! gates the Navi31 ColdBoot Cp/Sdma/Submitter/Vcn stages
//! (`amdgpu_navi31_boot`): the blobs were tabled as `NAVI31_FW` /
//! `NAVI32_FW` / `NAVI33_FW` in `amdgpu.rs` but never opened or
//! validated as a set. PSP `load_gfx` wiring over this type is the
//! next sequenced slice; nothing here touches hardware.
//!
//! Layouts, load order and firmware types: Linux `amdgpu_ucode.{h,c}`,
//! `gfx_v11_0.c`, `amdgpu_mes.c`, `sdma_v6_0.c`, `vcn_v4_0.c` and
//! `psp_gfx_if.h` (`GFX_FW_TYPE_CP_MES` 33 / `MES_STACK` 34,
//! `GFX_FW_TYPE_CP_MES_KIQ` 81 / `MES_KIQ_STACK` 82,
//! `GFX_FW_TYPE_SDMA_UCODE_TH0/TH1` 71/72, `GFX_FW_TYPE_VCN` 13,
//! `GFX_FW_TYPE_DMUB` 51), mirroring the Phoenix GC11 set
//! (`amdgpu_phoenix_firmware`) with the discrete differences Linux
//! has: no IMU blob exists for GC 11.0.0/2/3 (unlike Phoenix's
//! `gc_11_0_1_imu.bin`), the DMCUB container declares DCN 3.2
//! (IP identity 3 | 2<<16, vs Phoenix 3.1), and Navi31's kicker board
//! (0x744B rev 0x00, `amdgpu_is_kicker_fw`) takes
//! `gc_11_0_0_rlc_kicker.bin`. MES scheduling firmware is tried as
//! `_mes_2` then `_mes`, as Linux `amdgpu_mes_init_microcode` does;
//! `NAVI31_FW` listing both is that fallback, not two uploads. The
//! PSP authenticates the structurally validated payloads. Only the
//! F32 CP format is supported; RS64 containers are refused.
use crate::amdgpu_rdna3::Rdna3Chip;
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
    Rlc,
    Vcn,
    Dmcub,
}
impl Source {
    pub const ALL: [Self; 9] = [
        Self::Sdma,
        Self::Pfp,
        Self::Me,
        Self::Mec,
        Self::Mes,
        Self::Mes1,
        Self::Rlc,
        Self::Vcn,
        Self::Dmcub,
    ];
    /// Linux `MODULE_FIRMWARE` name for this die. `kicker` is
    /// `amdgpu_is_kicker_fw` and only changes Navi31's RLC.
    pub fn name(self, chip: Rdna3Chip, kicker: bool) -> &'static str {
        match (chip, self) {
            (Rdna3Chip::Navi31, Self::Sdma) => "amdgpu/sdma_6_0_0.bin",
            (Rdna3Chip::Navi31, Self::Pfp) => "amdgpu/gc_11_0_0_pfp.bin",
            (Rdna3Chip::Navi31, Self::Me) => "amdgpu/gc_11_0_0_me.bin",
            (Rdna3Chip::Navi31, Self::Mec) => "amdgpu/gc_11_0_0_mec.bin",
            (Rdna3Chip::Navi31, Self::Mes) => "amdgpu/gc_11_0_0_mes_2.bin",
            (Rdna3Chip::Navi31, Self::Mes1) => "amdgpu/gc_11_0_0_mes1.bin",
            (Rdna3Chip::Navi31, Self::Rlc) if kicker => "amdgpu/gc_11_0_0_rlc_kicker.bin",
            (Rdna3Chip::Navi31, Self::Rlc) => "amdgpu/gc_11_0_0_rlc.bin",
            (Rdna3Chip::Navi31, Self::Vcn) => "amdgpu/vcn_4_0_0.bin",
            (Rdna3Chip::Navi31, Self::Dmcub) => "amdgpu/dcn_3_2_0_dmcub.bin",
            (Rdna3Chip::Navi32, Self::Sdma) => "amdgpu/sdma_6_0_3.bin",
            (Rdna3Chip::Navi32, Self::Pfp) => "amdgpu/gc_11_0_3_pfp.bin",
            (Rdna3Chip::Navi32, Self::Me) => "amdgpu/gc_11_0_3_me.bin",
            (Rdna3Chip::Navi32, Self::Mec) => "amdgpu/gc_11_0_3_mec.bin",
            (Rdna3Chip::Navi32, Self::Mes) => "amdgpu/gc_11_0_3_mes_2.bin",
            (Rdna3Chip::Navi32, Self::Mes1) => "amdgpu/gc_11_0_3_mes1.bin",
            (Rdna3Chip::Navi32, Self::Rlc) => "amdgpu/gc_11_0_3_rlc.bin",
            (Rdna3Chip::Navi32, Self::Vcn) => "amdgpu/vcn_4_0_0.bin",
            (Rdna3Chip::Navi32, Self::Dmcub) => "amdgpu/dcn_3_2_0_dmcub.bin",
            (Rdna3Chip::Navi33, Self::Sdma) => "amdgpu/sdma_6_0_2.bin",
            (Rdna3Chip::Navi33, Self::Pfp) => "amdgpu/gc_11_0_2_pfp.bin",
            (Rdna3Chip::Navi33, Self::Me) => "amdgpu/gc_11_0_2_me.bin",
            (Rdna3Chip::Navi33, Self::Mec) => "amdgpu/gc_11_0_2_mec.bin",
            (Rdna3Chip::Navi33, Self::Mes) => "amdgpu/gc_11_0_2_mes_2.bin",
            (Rdna3Chip::Navi33, Self::Mes1) => "amdgpu/gc_11_0_2_mes1.bin",
            (Rdna3Chip::Navi33, Self::Rlc) => "amdgpu/gc_11_0_2_rlc.bin",
            (Rdna3Chip::Navi33, Self::Vcn) => "amdgpu/vcn_4_0_4.bin",
            (Rdna3Chip::Navi33, Self::Dmcub) => "amdgpu/dcn_3_2_1_dmcub.bin",
        }
    }
    /// The `_mes.bin` fallback Linux tries when `_mes_2.bin` is absent.
    fn mes_fallback(chip: Rdna3Chip) -> &'static str {
        match chip {
            Rdna3Chip::Navi31 => "amdgpu/gc_11_0_0_mes.bin",
            Rdna3Chip::Navi32 => "amdgpu/gc_11_0_3_mes.bin",
            Rdna3Chip::Navi33 => "amdgpu/gc_11_0_2_mes.bin",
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
        // DMCUB declares DCN 3.2 on every RDNA3 discrete die (3.2.0
        // Navi31/32, 3.2.1 Navi33; the common header carries
        // major/minor only).
        let (header, version, ip) = match source {
            Source::Sdma => (64, 2, 6),
            Source::Mes | Source::Mes1 => (72, 1, 11),
            Source::Vcn => (32, 1, 4),
            Source::Dmcub => (40, 1, 0x20003),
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
                let ctx = word(b, 36);
                let ctl = word(b, 52);
                if offset.checked_add(ctx) != Some(word(b, 48))
                    || ctx.checked_add(ctl) != Some(size)
                {
                    return Err(Error::Invalid);
                }
                for (at, length) in [(40, ctx), (56, ctl)] {
                    if word(b, at)
                        .checked_add(word(b, at + 4))
                        .and_then(|n| n.checked_mul(4))
                        .is_none_or(|end| end > length)
                    {
                        return Err(Error::Invalid);
                    }
                }
                // linux: GFX_FW_TYPE_SDMA_UCODE_TH0 / TH1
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
                // linux: GFX_FW_TYPE_CP_MES / GFX_FW_TYPE_CP_MES_KIQ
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
            // linux: GFX_FW_TYPE_VCN
            Source::Vcn => add(0, main, 13),
            Source::Dmcub => {
                let inst = word(b, 32);
                if inst.checked_add(word(b, 36)) != Some(size) {
                    return Err(Error::Invalid);
                }
                // linux: GFX_FW_TYPE_DMUB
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

/// The complete validated graphics set for one RDNA3 discrete die.
/// Preparation only: no MMIO, firmware-load authority or engine
/// readiness is granted by opening it.
#[derive(Debug)]
pub struct Firmware {
    chip: Rdna3Chip,
    kicker: bool,
    bytes: [Vec<u8>; Source::ALL.len()],
}
struct Open {
    chip: Rdna3Chip,
    kicker: bool,
    source: Source,
}
impl CapOp<narf_firmware::FirmwareRegistry, Read> for Open {
    type Output = Result<Vec<u8>, Error>;
    fn execute(
        self,
        cap: &Cap<narf_firmware::FirmwareRegistry, Read>,
    ) -> Result<Self::Output, CapError> {
        // An admitted but malformed image must not trigger fallback.
        let first = narf_firmware::open(self.source.name(self.chip, self.kicker), cap);
        let blob = match first {
            Err(narf_firmware::FirmwareError::NotFound) if self.source == Source::Mes => {
                narf_firmware::open(Source::mes_fallback(self.chip), cap)
            }
            other => other,
        };
        match blob {
            Ok(blob) => blob.invoke(CopyImage(self.source)),
            Err(e) => Ok(Err(Error::Registry(self.source, e))),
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
    /// Open and validate every blob before any hardware is touched.
    /// `kicker` is Linux's `amdgpu_is_kicker_fw` (Navi31 0x744B rev
    /// 0x00 only); it is refused for Navi32/33, which have no kicker
    /// variant, rather than silently ignored.
    pub fn open(
        chip: Rdna3Chip,
        kicker: bool,
        authority: &Cap<narf_firmware::FirmwareRegistry, Read>,
    ) -> Result<Self, Error> {
        if kicker && chip != Rdna3Chip::Navi31 {
            return Err(Error::Unsupported);
        }
        let mut bytes = core::array::from_fn(|_| Vec::new());
        for (slot, source) in bytes.iter_mut().zip(Source::ALL) {
            *slot = authority
                .invoke(Open {
                    chip,
                    kicker,
                    source,
                })
                .map_err(|_| Error::Revoked)??;
        }
        Ok(Self {
            chip,
            kicker,
            bytes,
        })
    }
    pub fn chip(&self) -> Rdna3Chip {
        self.chip
    }
    pub fn kicker(&self) -> bool {
        self.kicker
    }
    pub fn image(&self, source: Source) -> Result<Image<'_>, Error> {
        let index = Source::ALL
            .iter()
            .position(|s| *s == source)
            .ok_or(Error::Invalid)?;
        Image::parse(source, &self.bytes[index])
    }
    #[cfg(feature = "kernel-test")]
    pub(crate) fn invalidate_for_test(&mut self, source: Source) {
        self.bytes[Source::ALL.iter().position(|s| *s == source).unwrap()].clear();
    }
    /// Complete preflight before the PSP sees any part of the set.
    pub(crate) fn validate(&self) -> Result<(), Error> {
        for source in Source::ALL {
            self.image(source)?;
        }
        Ok(())
    }
    pub fn mes_start_addrs(&self) -> Result<[u64; 2], Error> {
        Ok([
            self.image(Source::Mes)?.entries.ok_or(Error::Invalid)?.0,
            self.image(Source::Mes1)?.entries.ok_or(Error::Invalid)?.0,
        ])
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_rdna3_firmware_tests.rs"]
pub(crate) mod tests;
