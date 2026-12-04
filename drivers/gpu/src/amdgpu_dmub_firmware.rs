// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DMCUB firmware preparation, before any GPU memory or registers are written.
//!
//! Wire references: Linux `amdgpu_ucode.h`, `amdgpu_dm_dmub.c`,
//! `dmub_srv.c::dmub_srv_get_fw_meta_info_from_raw_fw` and `dmub_cmd.h`.
//! The PSP receives the signed instruction payload; a direct-load path uses
//! instructions with the PSP header/footer removed. Neither is the whole file.
//! Authentication belongs to the firmware registry, not this format parser.

use core::ops::Range;

pub const DCN314_FIRMWARE: &str = "amdgpu/dcn_3_1_4_dmcub.bin";
/// `FIRMWARE_DCN_315_DMUB` (`amdgpu_dm_dmub.h`).
pub const DCN315_FIRMWARE: &str = "amdgpu/dcn_3_1_5_dmcub.bin";
/// `FIRMWARE_DCN_V3_2_0_DMCUB` (`amdgpu_dm_dmub.h:57`): Navi31 / Navi32.
pub const DCN320_FIRMWARE: &str = "amdgpu/dcn_3_2_0_dmcub.bin";
/// `FIRMWARE_DCN_V3_2_1_DMCUB` (`amdgpu_dm_dmub.h:58`): Navi33.
pub const DCN321_FIRMWARE: &str = "amdgpu/dcn_3_2_1_dmcub.bin";
/// `FIRMWARE_RENOIR_DMUB` (`amdgpu_dm_dmub.h:46`).
pub const DCN21_RENOIR_FIRMWARE: &str = "amdgpu/renoir_dmcub.bin";
/// `FIRMWARE_GREEN_SARDINE_DMUB` (`amdgpu_dm_dmub.h:49`).
pub const DCN21_GREEN_SARDINE_FIRMWARE: &str = "amdgpu/green_sardine_dmcub.bin";
/// `FIRMWARE_DCN_35_DMUB` (`amdgpu_dm_dmub.h:59`): Strix Point (DCN 3.5.0).
pub const DCN35_FIRMWARE: &str = "amdgpu/dcn_3_5_dmcub.bin";
const HEADER_SIZE: usize = 40; // linux: sizeof(struct dmcub_firmware_header_v1_0)
const PSP_HEADER_SIZE: usize = 256; // linux: PSP_HEADER_BYTES_256
const META_SIZE: usize = 64; // linux: sizeof(union dmub_fw_meta)
const META_MAGIC: u32 = 0x444d_5542; // linux: DMUB_FW_META_MAGIC
                                     // linux: n/a (NARF bound on firmware-declared window sizes)
const MAX_WINDOW_SIZE: usize = 16 * 1024 * 1024;
const MAX_IMAGE_SIZE: usize = MAX_WINDOW_SIZE + 4096; // linux: n/a (NARF bound)
const MAX_VBIOS_SIZE: usize = 1024 * 1024; // linux: n/a (NARF bound)
pub const RING_SIZE: u32 = 8192; // linux: DMUB_RB_SIZE

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Truncated,
    UnsupportedHeader,
    InvalidSize,
    MetadataMissing,
    InvalidMetadata,
    /// Selected combined-image setup has no separate BSS/shared-state mapping.
    UnsupportedLayout,
    BufferTooSmall,
    InvalidAddress,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub version: u32,
    pub state_size: u32,
    pub trace_size: u32,
    pub shared_state_size: u32,
    pub shared_state_features: u16,
    pub feature_bits: u32,
}

/// A validated, borrowed AMD DMCUB container. No allocation or hardware access.
#[derive(Clone, Debug)]
pub struct Image<'a> {
    bytes: &'a [u8],
    signed: Range<usize>,
    instructions: Range<usize>,
    data: Range<usize>,
    version: u32,
    metadata: Metadata,
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}
fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn metadata(bytes: &[u8], tail: usize) -> Option<&[u8]> {
    let start = bytes.len().checked_sub(tail.checked_add(META_SIZE)?)?;
    let meta = &bytes[start..start + META_SIZE];
    (u32_at(meta, 0) == META_MAGIC).then_some(meta)
}

impl<'a> Image<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < HEADER_SIZE {
            return Err(Error::Truncated);
        }
        // linux-lit: 4=offsetof(struct common_firmware_header, header_size_bytes)
        if u32_at(bytes, 4) as usize != HEADER_SIZE
            // linux-lit: 8=offsetof(struct common_firmware_header, header_version_major)
            // linux-lit: 10=offsetof(struct common_firmware_header, header_version_minor)
            || (u16_at(bytes, 8), u16_at(bytes, 10)) != (1, 0)
        {
            return Err(Error::UnsupportedHeader);
        }
        let size = u32_at(bytes, 0) as usize;
        // linux-lit: 20=offsetof(struct common_firmware_header, ucode_size_bytes)
        let payload_size = u32_at(bytes, 20) as usize;
        // linux-lit: 24=offsetof(struct common_firmware_header, ucode_array_offset_bytes)
        let payload_start = u32_at(bytes, 24) as usize;
        // linux-lit: 32=offsetof(struct dmcub_firmware_header_v1_0, inst_const_bytes)
        let inst_size = u32_at(bytes, 32) as usize;
        // linux-lit: 36=offsetof(struct dmcub_firmware_header_v1_0, bss_data_bytes)
        let data_size = u32_at(bytes, 36) as usize;
        if size != bytes.len()
            || size > MAX_IMAGE_SIZE
            || payload_start < HEADER_SIZE
            || payload_start.checked_add(payload_size) != Some(size)
            || inst_size.checked_add(data_size) != Some(payload_size)
            // linux-lit: 256=PSP_FOOTER_BYTES_256
            || inst_size <= PSP_HEADER_SIZE + 256 + META_SIZE
        {
            return Err(Error::InvalidSize);
        }
        // The sums above prove all three ranges fit within the input.
        let signed = payload_start..payload_start + inst_size;
        let data = signed.end..size;
        let inst_start = signed.start + PSP_HEADER_SIZE;

        // Linux tries 256- then 512-byte PSP footers. In the legacy format
        // metadata lives 0x24 bytes before the end of BSS/data; in the combined
        // format it precedes the footer, with up to 15 bytes of alignment.
        let mut found = None;
        // linux-lit: 256=PSP_FOOTER_BYTES_256; 512=2 * PSP_FOOTER_BYTES_256
        for footer in [256, 512] {
            let Some(end) = signed
                .end
                .checked_sub(footer)
                .filter(|end| *end > inst_start)
            else {
                continue;
            };
            let meta = if data.is_empty() {
                (0..16).find_map(|tail| metadata(&bytes[inst_start..end], tail))
            } else {
                metadata(&bytes[data.clone()], 0x24) // linux-lit: 0x24=DMUB_FW_META_OFFSET
            };
            if let Some(meta) = meta {
                found = Some((end, meta));
                break;
            }
        }
        let (inst_end, meta) = found.ok_or(Error::MetadataMissing)?;
        let metadata = Metadata {
            // linux-lit: 4=offsetof(struct dmub_fw_meta_info, fw_region_size)
            state_size: u32_at(meta, 4),
            // linux-lit: 8=offsetof(struct dmub_fw_meta_info, trace_buffer_size)
            trace_size: u32_at(meta, 8),
            // linux-lit: 12=offsetof(struct dmub_fw_meta_info, fw_version)
            version: u32_at(meta, 12),
            // linux-lit: 20=offsetof(struct dmub_fw_meta_info, shared_state_size)
            shared_state_size: u32_at(meta, 20),
            // linux-lit: 24=offsetof(struct dmub_fw_meta_info, shared_state_features)
            shared_state_features: u16_at(meta, 24),
            // linux-lit: 28=offsetof(struct dmub_fw_meta_info, feature_bits)
            feature_bits: u32_at(meta, 28),
        };
        if meta[16] != 1 // linux-lit: 16=offsetof(struct dmub_fw_meta_info, dal_fw)
            || metadata.state_size == 0
            || metadata.trace_size < 64
            || metadata.state_size as usize > MAX_WINDOW_SIZE
            || metadata.trace_size as usize > MAX_WINDOW_SIZE
            || metadata.shared_state_size as usize > MAX_WINDOW_SIZE
        {
            return Err(Error::InvalidMetadata);
        }
        Ok(Self {
            bytes,
            signed,
            instructions: inst_start..inst_end,
            data,
            // linux-lit: 16=offsetof(struct common_firmware_header, ucode_version)
            version: u32_at(bytes, 16),
            metadata,
        })
    }

    pub fn version(&self) -> u32 {
        self.version
    }
    pub fn metadata(&self) -> Metadata {
        self.metadata
    }
    /// PSP's DMCUB LOAD_IP_FW payload, including PSP packaging.
    pub fn signed_instructions(&self) -> &'a [u8] {
        &self.bytes[self.signed.clone()]
    }
    pub fn signed_offset(&self) -> usize {
        self.signed.start
    }
    /// Instruction bytes for the direct-load path, excluding PSP packaging.
    pub fn instructions(&self) -> &'a [u8] {
        &self.bytes[self.instructions.clone()]
    }
    pub fn bss_data(&self) -> &'a [u8] {
        &self.bytes[self.data.clone()]
    }

    /// Prepare the seven DCN314 cache-window regions. The supplied VBIOS must
    /// belong to this GPU; this method bounds its storage, but does not parse
    /// ATOM tables or authenticate it. No VRAM reservation is implied.
    pub fn prepare_dcn314(self, vbios: &'a [u8]) -> Result<Prepared<'a>, Error> {
        self.prepare_combined(vbios)
    }

    /// Prepare the seven DCN 2.1 cache-window regions — the same
    /// combined-image layout as DCN 3.1.4 — and record which mailbox
    /// path the firmware version needs. `dmub_dcn20_use_cached_inbox`
    /// is false for versions in [1.0.0, 1.10.0] and true otherwise; the
    /// shipping green_sardine blob is 0x0101002B (1.1.43), so it takes
    /// the uncached REGION4 path. Old firmware is NOT refused here — a
    /// cached-only port would refuse the shipping blob. The header ip
    /// version is not pinned: the filename (selected by MP0 version in
    /// `Firmware::open`) identifies the blob, and only green_sardine's
    /// header (ip 3.0) was verified.
    pub fn prepare_dcn21(self, vbios: &'a [u8]) -> Result<Prepared<'a>, Error> {
        // linux-lit: 0x01000000=DMUB_FW_VERSION(1, 0, 0)
        // linux-lit: 0x010a0000=DMUB_FW_VERSION(1, 10, 0)
        let cached_inbox =
            !(self.metadata.version >= 0x0100_0000 && self.metadata.version <= 0x010a_0000);
        let mut prepared = self.prepare_combined(vbios)?;
        prepared.cached_inbox = cached_inbox;
        Ok(prepared)
    }

    /// Prepare the seven DCN 3.2 cache-window regions — the same combined-image
    /// layout as DCN 3.1.4. Linux's `dmub_dcn32_setup_windows` programs CW3/4/5/6
    /// plus REGION5 and ignores both CW2 and the shared-state region6, so a
    /// DCN 3.2 image carries no separate BSS window and no shared-state window,
    /// exactly as `prepare_combined` requires.
    pub fn prepare_dcn32(self, vbios: &'a [u8]) -> Result<Prepared<'a>, Error> {
        self.prepare_combined(vbios)
    }

    /// DCN3.0's combined-image layout with cached inbox support. Legacy BSS
    /// and uncached-inbox images require a separate window layout.
    pub fn prepare_dcn30(self, vbios: &'a [u8]) -> Result<Prepared<'a>, Error> {
        // linux-lit: 12=offsetof(struct common_firmware_header, ip_version_major)
        // linux-lit: 14=offsetof(struct common_firmware_header, ip_version_minor)
        if (u16_at(self.bytes, 12), u16_at(self.bytes, 14)) != (3, 0)
            // linux-lit: 0x010a0000=DMUB_FW_VERSION(1, 10, 0)
            || self.metadata.version <= 0x010a_0000
        {
            return Err(Error::UnsupportedLayout);
        }
        self.prepare_combined(vbios)
    }

    fn prepare_combined(self, vbios: &'a [u8]) -> Result<Prepared<'a>, Error> {
        if !self.data.is_empty()
            || self.metadata.shared_state_size != 0
            || self.metadata.shared_state_features != 0
        {
            return Err(Error::UnsupportedLayout);
        }
        self.prepare_regions(vbios, 0)
    }

    /// DCN4.0.1 uses an additional uncached Region6 shared-state allocation.
    /// Feature blocks are retained and zeroed; preparing them enables no IPS,
    /// cursor offload or other optional firmware behavior.
    pub fn prepare_dcn401(self, vbios: &'a [u8]) -> Result<Prepared<'a>, Error> {
        if (u16_at(self.bytes, 12), u16_at(self.bytes, 14)) != (4, 0)
            || !self.data.is_empty()
            || (self.metadata.shared_state_features as u32 + 1) * 256
                > self.metadata.shared_state_size
        {
            return Err(Error::UnsupportedLayout);
        }
        // Linux DMUB_FW_HEADER_SHARED_STATE_SIZE: six 256-byte feature blocks.
        let shared = self.metadata.shared_state_size.max(1536) as usize;
        self.prepare_regions(vbios, shared)
    }

    /// DCN 3.5.0 uses the same combined-image layout plus the Region6
    /// shared-state window Linux's `dmub_dcn35_setup_windows` programs
    /// (CW3/4/5/6 + REGION5 + REGION6, unlike 3.2 which ignores
    /// region6). The shared-state contract is the DMUB-wide one
    /// `prepare_dcn401` encodes: the declared region must fit the
    /// declared feature blocks, floored at the six 256-byte feature
    /// blocks. An image declaring no shared state at all keeps a
    /// zero-size region6, which the Loader leaves unprogrammed.
    pub fn prepare_dcn35(self, vbios: &'a [u8]) -> Result<Prepared<'a>, Error> {
        let features = self.metadata.shared_state_features as u32;
        let declared = self.metadata.shared_state_size;
        if (u16_at(self.bytes, 12), u16_at(self.bytes, 14)) != (3, 5)
            || !self.data.is_empty()
            || (features != 0 || declared != 0) && (features + 1) * 256 > declared
        {
            return Err(Error::UnsupportedLayout);
        }
        // Linux DMUB_FW_HEADER_SHARED_STATE_SIZE: six 256-byte feature blocks.
        let shared = if declared == 0 {
            0
        } else {
            declared.max(1536) as usize
        };
        self.prepare_regions(vbios, shared)
    }

    fn prepare_regions(self, vbios: &'a [u8], shared: usize) -> Result<Prepared<'a>, Error> {
        if vbios.is_empty() || vbios.len() > MAX_VBIOS_SIZE {
            return Err(Error::InvalidSize);
        }
        let sizes = [
            self.instructions.len(),
            // linux: n/a (DMUB_STACK_SIZE + DMUB_CONTEXT_SIZE, dmub_srv.c; not in checker set)
            (128 + 512) * 1024, // Linux DMUB_STACK_SIZE + DMUB_CONTEXT_SIZE.
            0,                  // Combined image has no separate CW2 data.
            vbios.len(),
            // linux: n/a (DMUB_MAILBOX_SIZE = 2 * DMUB_RB_SIZE, dmub_srv.c; not in checker set)
            RING_SIZE as usize * 2,
            self.metadata.trace_size as usize,
            self.metadata.state_size as usize,
            shared,
        ];
        let mut regions = [Region { offset: 0, size: 0 }; 8];
        let mut end = 0;
        for (region, size) in regions.iter_mut().zip(sizes) {
            if size > MAX_WINDOW_SIZE {
                return Err(Error::InvalidSize);
            }
            // linux: n/a (literal in dmub_srv.c:dmub_srv_calc_region_info, dmub_align(top, 256))
            region.offset = align(end, 256)?;
            // linux: n/a (literal in dmub_srv.c:dmub_srv_calc_region_info, dmub_align(size, 64))
            region.size = align(size as u32, 64)?;
            end = region
                .offset
                .checked_add(region.size)
                .ok_or(Error::InvalidSize)?;
        }
        let layout = Layout {
            regions,
            // linux: n/a (literal in dmub_srv.c:dmub_srv_calc_region_info, dmub_align(top, 4096))
            size: align(end, 4096)?,
        };
        Ok(Prepared {
            image: self,
            vbios,
            layout,
            cached_inbox: true,
        })
    }
}

fn align(value: u32, alignment: u32) -> Result<u32, Error> {
    value
        .checked_add(alignment - 1)
        .map(|n| n & !(alignment - 1))
        .ok_or(Error::InvalidSize)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Window {
    Instructions,
    Stack,
    BssData,
    Vbios,
    Mailbox,
    Trace,
    State,
    SharedState,
}

/// Byte offsets into a caller-owned allocation, not physical GPU addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub offset: u32,
    pub size: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    regions: [Region; 8],
    size: u32,
}
impl Layout {
    pub fn size(&self) -> u32 {
        self.size
    }
    pub fn region(&self, window: Window) -> Region {
        self.regions[window as usize]
    }
    /// Validate an allocation's placement in a GPU-visible VRAM aperture.
    /// All addresses are GPU addresses (not PCI BAR physical addresses).
    /// The caller still must reserve and retain this range exclusively.
    /// This only computes addresses; it neither allocates nor touches memory.
    pub fn place(&self, address: u64, aperture: Range<u64>) -> Result<Placement, Error> {
        let end = address
            .checked_add(self.size as u64)
            .ok_or(Error::InvalidAddress)?;
        if address % 4096 != 0
            || aperture.start >= aperture.end
            || address < aperture.start
            || end > aperture.end
            || end > (1u64 << 48)
        {
            return Err(Error::InvalidAddress);
        }
        Ok(Placement {
            layout: *self,
            address,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    layout: Layout,
    address: u64,
}
impl Placement {
    pub fn address(&self, window: Window) -> u64 {
        self.address + self.layout.region(window).offset as u64
    }
    pub fn inbox(&self) -> u64 {
        self.address(Window::Mailbox)
    }
    pub fn outbox(&self) -> u64 {
        self.inbox() + RING_SIZE as u64
    }
}

/// A complete CPU-side image for a future DMCUB loader. Creating or staging
/// this object never implies that firmware has been loaded or booted.
#[derive(Debug)]
pub struct Prepared<'a> {
    image: Image<'a>,
    vbios: &'a [u8],
    layout: Layout,
    /// Whether the firmware's mailbox is the cached CW4 one, decided
    /// from the firmware version by `prepare_dcn21`. Every other
    /// prepare path leaves the cached default.
    cached_inbox: bool,
}
impl Prepared<'_> {
    pub fn layout(&self) -> Layout {
        self.layout
    }
    /// Whether the firmware's mailbox is the cached CW4 window
    /// (`true`) or the uncached REGION4 window (`false`).
    pub fn cached_inbox(&self) -> bool {
        self.cached_inbox
    }
    /// Populate ordinary writable RAM, including zeroed padding, stack,
    /// mailbox, trace and state. Do not pass an MMIO mapping as a Rust slice;
    /// uploading to WC VRAM additionally requires volatile writes/readback.
    /// Rejects a short destination before changing any bytes, and leaves bytes
    /// beyond `layout().size()` untouched.
    pub fn stage(&self, dst: &mut [u8]) -> Result<(), Error> {
        let dst = dst
            .get_mut(..self.layout.size as usize)
            .ok_or(Error::BufferTooSmall)?;
        dst.fill(0);
        for (window, bytes) in [
            (Window::Instructions, self.image.instructions()),
            (Window::Vbios, self.vbios),
        ] {
            let offset = self.layout.region(window).offset as usize;
            dst[offset..offset + bytes.len()].copy_from_slice(bytes);
        }
        Ok(())
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_dmub_firmware_tests.rs"]
pub(crate) mod tests;
