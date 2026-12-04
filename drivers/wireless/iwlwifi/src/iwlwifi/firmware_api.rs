// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Firmware TLVs needed by the runtime transport. Values and layouts
//! follow `fw/file.h` in the local Linux iwlwifi source.

/// Metadata borrowed from the firmware image; command versions are
/// negotiated from the image rather than inferred from its filename.
#[derive(Clone, Debug, Default)]
pub struct FirmwareApi<'a> {
    /// TLV18 first word, as Linux iwl-drv.c consumes it. Later complete
    /// words are reserved; SHORT_BL selects the actual scan blocklist ABI.
    pub flags: u32,
    pub iml: Option<&'a [u8]>,
    pub pnvm: Option<&'a [u8]>,
    pub commands: &'a [u8],
    pub bios_commands: Option<&'a [u8]>,
    pub capabilities: [u32; 8],
    pub api_changes: [u32; 8],
    pub phy_config: u32,
    pub calibration: [u32; 2],
    /// Actual CONST_BASE TLVs; absence preserves older protocol admission.
    /// Optional role consumers must separately require their needed slots.
    pub num_stations: Option<u8>,
    pub num_links: Option<u8>,
    /// SRAM error-table addresses named by the file (fw_dump.rs).
    pub(in crate::iwlwifi) error_tables: super::fw_dump::ErrorTables,
    /// The ini debug TLVs in file order (debug_ini.rs).
    pub(in crate::iwlwifi) debug_tlvs: alloc::vec::Vec<(u32, &'a [u8])>,
}

impl<'a> FirmwareApi<'a> {
    /// Parse metadata, returning false for TLVs owned by another parser.
    /// Known malformed TLVs are errors, not silently absent features.
    pub fn consume(&mut self, tag: u32, data: &'a [u8]) -> Result<bool, &'static str> {
        match tag {
            18 if data.len() >= 4 && data.len() % 4 == 0 => {
                self.flags = u32::from_le_bytes(data[..4].try_into().unwrap());
            }
            22 if data.len() == 12 => {
                // iwl_tlv_calib_data: ucode type, flow, event. Regular=0.
                if data[..4] == [0; 4] {
                    self.calibration = [
                        u32::from_le_bytes(data[4..8].try_into().unwrap()),
                        u32::from_le_bytes(data[8..12].try_into().unwrap()),
                    ];
                }
            }
            23 if data.len() >= 4 => {
                self.phy_config = u32::from_le_bytes(data[..4].try_into().unwrap());
            }
            29 | 30 if data.len() == 8 => {
                let index = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
                let bits = u32::from_le_bytes(data[4..8].try_into().unwrap());
                let map = if tag == 29 {
                    &mut self.api_changes
                } else {
                    &mut self.capabilities
                };
                // Future words outside our known capability namespace
                // are ignored without indexing past the fixed map.
                if let Some(word) = map.get_mut(index) {
                    *word |= bits;
                }
            }
            48 if data.len() % 4 == 0 => self.commands = data,
            52 if !data.is_empty() => self.iml = Some(data),
            73 if data.len() % 4 == 0 => {
                if self.bios_commands.is_some() {
                    return Err("duplicate firmware BIOS command table");
                }
                self.bios_commands = Some(data);
            }
            74 if !data.is_empty() => self.pnvm = Some(data),
            0x100 | 0x101 if data.len() == 4 => {
                let value = u32::from_le_bytes(data.try_into().unwrap());
                // Linux fw/api/mac.h and mac-cfg.h: station count<=16,
                // firmware link IDs0..3. Zero is factual, not an absent TLV.
                let (target, maximum) = if tag == 0x100 {
                    (&mut self.num_stations, 16)
                } else {
                    (&mut self.num_links, 4)
                };
                if target.is_some() || value > maximum {
                    return Err("duplicate/out-of-range firmware resource count");
                }
                *target = Some(value as u8);
            }
            super::fw_dump::TLV_UMAC_DEBUG_ADDRS | super::fw_dump::TLV_LMAC_DEBUG_ADDRS => {
                self.error_tables.debug_addrs_tlv(tag, data)?;
            }
            super::debug_ini::TLV_DEBUG_BASE..=super::debug_ini::TLV_CONF_SET => {
                // iwl-drv.c: a REGIONS TLV names error tables first, then
                // every debug TLV goes to iwl_dbg_tlv_alloc.
                if tag == super::fw_dump::TLV_TYPE_REGIONS {
                    self.error_tables.region_tlv(data);
                }
                self.debug_tlvs.push((tag, data));
            }
            18 | 22 | 23 | 29 | 30 | 48 | 52 | 73 | 74 | 0x100 | 0x101 => {
                return Err("malformed firmware API TLV")
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    pub fn has_capability(&self, bit: usize) -> bool {
        self.capabilities
            .get(bit / 32)
            .is_some_and(|word| word & (1 << (bit % 32)) != 0)
    }

    /// `(command version, notification version)`; 99 means unknown.
    pub fn versions(&self, group: u8, command: u8) -> Option<(u8, u8)> {
        self.commands
            .chunks_exact(4)
            .find(|entry| entry[0] == command && entry[1] == group)
            .map(|entry| (entry[2], entry[3]))
    }

    /// Linux fw/img.c::iwl_fw_lookup_cmd_ver uses LONG_GROUP for narrow
    /// command IDs. Notification metadata retains its actual group and
    /// continues using `versions`; this does not rewrite data TX headers.
    pub fn command_version(&self, group: u8, command: u8) -> Option<u8> {
        self.versions(if group == 0 { 1 } else { group }, command)
            .map(|entry| entry.0)
    }

    /// TLV73's source-specific supported BIOS revision. Missing metadata,
    /// command or source uses Linux's caller-provided revision fallback.
    pub fn bios_revision(&self, source: u8, group: u8, command: u8, default: u8) -> u8 {
        if !matches!(source, 1 | 2) {
            return default;
        }
        let group = if group == 0 { 1 } else { group };
        self.bios_commands
            .unwrap_or(&[])
            .chunks_exact(4)
            .find(|entry| entry[0] == command && entry[1] == group)
            .map_or(default, |entry| entry[usize::from(source) + 1])
    }
}

/// Firmware TLV facts retained for BIOS/platform commands: the complete
/// capability and API-change maps and `fw->ucode_ver` (image header).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlatformFacts {
    capabilities: [u32; 8],
    api_changes: [u32; 8],
    pub ucode_version: u32,
}
impl PlatformFacts {
    pub fn new(api: &FirmwareApi<'_>, ucode_version: u32) -> Self {
        Self {
            capabilities: api.capabilities,
            api_changes: api.api_changes,
            ucode_version,
        }
    }
    /// Explicit facts for RAM fixtures.
    #[cfg(any(test, feature = "kernel-test"))]
    pub fn with(capabilities: &[usize], api_changes: &[usize], ucode_version: u32) -> Self {
        let mut facts = Self {
            ucode_version,
            ..Self::default()
        };
        for bit in capabilities {
            facts.capabilities[bit / 32] |= 1 << (bit % 32);
        }
        for bit in api_changes {
            facts.api_changes[bit / 32] |= 1 << (bit % 32);
        }
        facts
    }
    fn bit(words: &[u32; 8], bit: usize) -> bool {
        words
            .get(bit / 32)
            .is_some_and(|word| word & (1 << (bit % 32)) != 0)
    }
    pub fn capa(&self, bit: usize) -> bool {
        Self::bit(&self.capabilities, bit)
    }
    pub fn api(&self, bit: usize) -> bool {
        Self::bit(&self.api_changes, bit)
    }
}
