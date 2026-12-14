// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2020-2026 Intel Corporation
// SPDX-FileCopyrightText: NARF contributors
// Adapted from Linux v7.4-rc6 drivers/accel/ivpu/ivpu_fw.c and ivpu_hw.c.
// The wire layout comes from vpu_boot_api.h and vpu_jsm_api.h in that directory.
// NARF added checked little-endian decoding and range validation on 2026-12-13.
// This parser extends the NARF buttress probe in accel/src/intel_npu.rs at f1c2a7e2a.
// Linux kernel credits: see LICENSES.md.

//! Admission of raw Intel NPU 40xx and 50xx firmware after registry verification.

const PAGE_BYTES: u32 = 4096;
const HEADER_BYTES: usize = PAGE_BYTES as usize;
const IMAGE_OFFSET: usize = 2 * HEADER_BYTES;
const RUNTIME_BASE: u64 = 0x8000_0000;
const RUNTIME_BYTES: u32 = 64 * 1024 * 1024;
const MAX_SHAVE_BYTES: u32 = 2 * 1024 * 1024;

/// A byte range in the NPU's virtual address space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirmwareRegion {
    pub address: u64,
    pub bytes: u32,
}

impl FirmwareRegion {
    fn end(self) -> Option<u64> {
        self.address.checked_add(u64::from(self.bytes))
    }

    fn contains(self, range: Self) -> bool {
        if let (Some(end), Some(range_end)) = (self.end(), range.end()) {
            self.address <= range.address && range_end <= end
        } else {
            false
        }
    }

    fn intersects(self, other: Self) -> bool {
        if let (Some(end), Some(other_end)) = (self.end(), other.end()) {
            self.address < other_end && other.address < end
        } else {
            true
        }
    }

    fn is_page_aligned(self) -> bool {
        self.address.is_multiple_of(u64::from(PAGE_BYTES)) && self.bytes.is_multiple_of(PAGE_BYTES)
    }
}

/// Firmware interface version from the image's API version table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApiVersion {
    pub major: u16,
    pub minor: u16,
}

impl From<u32> for ApiVersion {
    fn from(raw: u32) -> Self {
        Self {
            major: (raw >> 16) as u16,
            minor: raw as u16,
        }
    }
}

/// Checked memory layout for a cold boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirmwareLayout {
    pub boot_params: FirmwareRegion,
    pub version_page: FirmwareRegion,
    pub runtime: FirmwareRegion,
    pub image: FirmwareRegion,
    pub read_only: Option<FirmwareRegion>,
    pub entry: u64,
    pub shave_bytes: u32,
    pub boot_api: ApiVersion,
    pub jsm_api: ApiVersion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirmwareLayoutError {
    Truncated,
    UnsupportedFormat,
    IncompatibleApi,
    InvalidRegion,
    OverlappingRegions,
}

impl FirmwareLayout {
    /// Decode the packed v1 header and validate every region before DMA setup.
    pub fn parse(blob: &[u8]) -> Result<Self, FirmwareLayoutError> {
        use FirmwareLayoutError::*;

        let header = blob.get(..HEADER_BYTES).ok_or(Truncated)?;
        let payload = blob.get(IMAGE_OFFSET..).ok_or(Truncated)?;
        let le32 = |offset| field::<4>(header, offset).map(u32::from_le_bytes);
        let le64 = |offset| field::<8>(header, offset).map(u64::from_le_bytes);

        // vpu_firmware_header, packed to four-byte alignment.
        if le32(0)? != 1 || le32(4)? != 1 || le32(60)? != 0 {
            return Err(UnsupportedFormat);
        }
        let boot_api = ApiVersion::from(le32(84)?);
        let jsm_api = ApiVersion::from(le32(100)?);
        if boot_api.major != 3 || jsm_api.major != 3 {
            return Err(IncompatibleApi);
        }

        let boot_params = FirmwareRegion {
            address: le64(76)?,
            bytes: PAGE_BYTES,
        };
        let version_page = FirmwareRegion {
            address: le64(64)?,
            bytes: PAGE_BYTES,
        };
        if !(1..=PAGE_BYTES).contains(&le32(72)?) {
            return Err(InvalidRegion);
        }
        let image = FirmwareRegion {
            address: le64(8)?,
            bytes: le32(16)?,
        };
        if payload.len() < image.bytes as usize {
            return Err(Truncated);
        }
        let runtime = FirmwareRegion {
            address: image.address,
            bytes: le32(148)?
                .checked_sub(2 * PAGE_BYTES)
                .ok_or(InvalidRegion)?,
        };
        let runtime_window = FirmwareRegion {
            address: RUNTIME_BASE,
            bytes: RUNTIME_BYTES,
        };
        for range in [boot_params, version_page, runtime] {
            if range.bytes == 0 || !range.is_page_aligned() || !runtime_window.contains(range) {
                return Err(InvalidRegion);
            }
        }
        if boot_params.intersects(version_page)
            || boot_params.intersects(runtime)
            || version_page.intersects(runtime)
        {
            return Err(OverlappingRegions);
        }

        let entry = le64(20)?;
        let entry_page = FirmwareRegion {
            address: entry,
            bytes: PAGE_BYTES,
        };
        if !runtime.contains(image) || !image.contains(entry_page) {
            return Err(InvalidRegion);
        }

        let read_only = match (le64(188)?, le32(196)?) {
            (0, 0) => None,
            (address, bytes) => {
                let region = FirmwareRegion { address, bytes };
                if bytes == 0 || !region.is_page_aligned() || !image.contains(region) {
                    return Err(InvalidRegion);
                }
                Some(region)
            }
        };
        let shave_bytes = le32(152)?;
        if shave_bytes > MAX_SHAVE_BYTES {
            return Err(InvalidRegion);
        }

        Ok(Self {
            boot_params,
            version_page,
            runtime,
            image,
            read_only,
            entry,
            shave_bytes: shave_bytes.div_ceil(PAGE_BYTES) * PAGE_BYTES,
            boot_api,
            jsm_api,
        })
    }
}

fn field<const N: usize>(header: &[u8], offset: usize) -> Result<[u8; N], FirmwareLayoutError> {
    header
        .get(offset..offset + N)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(FirmwareLayoutError::Truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put32(blob: &mut [u8], at: usize, value: u32) {
        blob[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put64(blob: &mut [u8], at: usize, value: u64) {
        blob[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn fixture() -> [u8; IMAGE_OFFSET + HEADER_BYTES] {
        let mut blob = [0; IMAGE_OFFSET + HEADER_BYTES];
        let load = RUNTIME_BASE + 2 * u64::from(PAGE_BYTES);
        put32(&mut blob, 0, 1);
        put32(&mut blob, 4, 1);
        put64(&mut blob, 8, load);
        put32(&mut blob, 16, PAGE_BYTES);
        put64(&mut blob, 20, load);
        put64(&mut blob, 64, RUNTIME_BASE + u64::from(PAGE_BYTES));
        put32(&mut blob, 72, 42);
        put64(&mut blob, 76, RUNTIME_BASE);
        put32(&mut blob, 84, 0x0003_001d);
        put32(&mut blob, 100, 0x0003_0029);
        put32(&mut blob, 148, 4 * PAGE_BYTES);
        put32(&mut blob, 152, 1);
        put64(&mut blob, 188, load);
        put32(&mut blob, 196, PAGE_BYTES);
        blob
    }

    #[test]
    fn decodes_the_packed_header_and_page_layout() {
        let layout = FirmwareLayout::parse(&fixture()).unwrap();
        assert_eq!(layout.runtime.bytes, 2 * PAGE_BYTES);
        assert_eq!(layout.entry, layout.image.address);
        assert_eq!(layout.read_only, Some(layout.image));
        assert_eq!(layout.shave_bytes, PAGE_BYTES);
        assert_eq!(
            layout.boot_api,
            ApiVersion {
                major: 3,
                minor: 29
            }
        );
        assert_eq!(
            layout.jsm_api,
            ApiVersion {
                major: 3,
                minor: 41
            }
        );
    }

    #[test]
    fn rejects_truncation_and_incompatible_headers() {
        let mut blob = fixture();
        for bytes in [0, HEADER_BYTES - 1, IMAGE_OFFSET - 1, blob.len() - 1] {
            assert_eq!(
                FirmwareLayout::parse(&blob[..bytes]),
                Err(FirmwareLayoutError::Truncated)
            );
        }
        put32(&mut blob, 100, 0x0004_0000);
        assert_eq!(
            FirmwareLayout::parse(&blob),
            Err(FirmwareLayoutError::IncompatibleApi)
        );
        put32(&mut blob, 60, 1);
        assert_eq!(
            FirmwareLayout::parse(&blob),
            Err(FirmwareLayoutError::UnsupportedFormat)
        );
    }

    #[test]
    fn rejects_regions_that_cannot_be_mapped_safely() {
        let mut blob = fixture();
        put64(&mut blob, 64, RUNTIME_BASE);
        assert_eq!(
            FirmwareLayout::parse(&blob),
            Err(FirmwareLayoutError::OverlappingRegions)
        );

        let runtime_limit = RUNTIME_BASE + u64::from(RUNTIME_BYTES);
        for (offset, value) in [(8, u64::MAX), (20, u64::MAX), (188, runtime_limit)] {
            let mut blob = fixture();
            put64(&mut blob, offset, value);
            assert_eq!(
                FirmwareLayout::parse(&blob),
                Err(FirmwareLayoutError::InvalidRegion)
            );
        }
        let mut blob = fixture();
        put32(&mut blob, 148, PAGE_BYTES);
        assert_eq!(
            FirmwareLayout::parse(&blob),
            Err(FirmwareLayoutError::InvalidRegion)
        );
    }
}
