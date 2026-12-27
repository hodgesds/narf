//! GC11.0.1 identity, harvesting and firmware metadata for Mesa.
//! Publication follows real native queue/preamble proofs. Firmware metadata
//! does not grant media queues, preemption, TMZ or gang submission.
use crate::amdgpu_discovery as ip;
use crate::amdgpu_info::{as_bytes, Snapshot};
use crate::amdgpu_info_navi22::{Firmware, Version};
use crate::amdgpu_uapi as u;
use alloc::vec::Vec;
use narf_filesystem::FsError;
use narf_lib::sync::SharedRegistryLock;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Published {
    pub card: u32,
    pub did: u32,
    pub pci_rev: u32,
    pub mall_size: u64,
    pub topology: crate::amdgpu_gfx11_topology::Topology,
    pub firmware: Firmware,
    pub smc: u32,
    pub mes: [u32; 2],
    pub imu: u32,
    pub clock: crate::amdgpu_smuio14::ClockReader,
}
static CURRENT: SharedRegistryLock<Option<Published>> = SharedRegistryLock::new(None);
pub(crate) fn publish(info: Published) {
    *CURRENT.lock() = Some(info);
}
pub(crate) fn withdraw(card: u32) {
    let mut current = CURRENT.lock();
    if current.as_ref().is_some_and(|p| p.card == card) {
        *current = None;
    }
}
pub(crate) fn is_phoenix(s: &Snapshot) -> bool {
    s.family == crate::amdgpu::Family::Phoenix
        && s.is_apu
        && matches!(s.did, 0x1900 | 0x15bf | 0x15c8)
        && {
            let mut blocks = s
                .ip_blocks
                .iter()
                .filter(|b| b.hw_id == ip::HW_ID_GC && b.instance == 0);
            blocks
                .next()
                .is_some_and(|b| (b.major, b.minor, b.revision) == (11, 0, 1))
                && blocks.next().is_none()
        }
}
pub(crate) fn query(
    s: &Snapshot,
    which: u32,
    payload: [u32; 4],
) -> Option<Result<Vec<u8>, FsError>> {
    if s.family != crate::amdgpu::Family::Phoenix {
        return None;
    }
    let published = *CURRENT.lock();
    let ready = published.is_some_and(|p| crate::amdgpu_gfx11_submit::ready(p.card));
    query_against(s, published, ready, which, payload)
}
fn query_against(
    s: &Snapshot,
    p: Option<Published>,
    ready: bool,
    which: u32,
    payload: [u32; 4],
) -> Option<Result<Vec<u8>, FsError>> {
    if !matches!(
        which,
        u::AMDGPU_INFO_ACCEL_WORKING
            | u::AMDGPU_INFO_DEV_INFO
            | u::AMDGPU_INFO_FW_VERSION
            | u::AMDGPU_INFO_READ_MMR_REG
            | u::AMDGPU_INFO_TIMESTAMP
            | u::AMDGPU_INFO_VRAM_LOST_COUNTER
    ) {
        return None;
    }
    Some((|| {
        if !is_phoenix(s) {
            return Err(FsError::InvalidData);
        }
        let p = p.filter(|p| p.did == s.did);
        if which == u::AMDGPU_INFO_ACCEL_WORKING {
            return Ok(u32::from(p.is_some() && ready).to_le_bytes().to_vec());
        }
        if which == u::AMDGPU_INFO_VRAM_LOST_COUNTER {
            return Ok((crate::amdgpu_ctx::vram_losses() as u32)
                .to_le_bytes()
                .to_vec());
        }
        let p = p.ok_or(FsError::NoDevice)?;
        match which {
            u::AMDGPU_INFO_DEV_INFO => {
                let mut info = crate::amdgpu_info::device_info_topology(s, None, None, None)?;
                let t = p.topology;
                info.chip_rev = t.rev_id;
                info.external_rev = t.rev_id + 1;
                info.pci_rev = p.pci_rev;
                info.cu_active_number = t.active_cus;
                info.cu_bitmap = t.cu_bitmap;
                info.cu_ao_mask = t.ao_cu_mask;
                info.cu_ao_bitmap = t.ao_cu_bitmap;
                info.enabled_rb_pipes_mask = t.enabled_rb_mask;
                info.tcc_disabled_mask = t.tcc_disabled_mask;
                info.mall_size = p.mall_size;
                Ok(as_bytes(&info))
            }
            u::AMDGPU_INFO_FW_VERSION => firmware(&p, payload),
            u::AMDGPU_INFO_TIMESTAMP => p
                .clock
                .read()
                .map(|t| t.to_le_bytes().to_vec())
                .ok_or(FsError::NoDevice),
            u::AMDGPU_INFO_READ_MMR_REG => {
                // nv_read_registers allow-list: the UMD GB_ADDR_CONFIG alias
                // and canonical GC register, no arbitrary MMIO through INFO.
                let [reg, count, instance, flags] = payload;
                if !matches!(reg, 0x263e | 0x13de)
                    || count != 1
                    || instance != u32::MAX
                    || flags != 0
                {
                    return Err(FsError::InvalidData);
                }
                Ok(p.topology.gb_addr_config.to_le_bytes().to_vec())
            }
            _ => unreachable!(),
        }
    })())
}
fn firmware(p: &Published, [kind, instance, index, _]: [u32; 4]) -> Result<Vec<u8>, FsError> {
    if instance != 0 {
        return Err(FsError::InvalidData);
    }
    let f = p.firmware;
    let zero = Version::default();
    let mes = |v: u32| Version {
        ver: v & 0xfff,
        feature: v >> 24,
    };
    let v = match kind {
        u::AMDGPU_INFO_FW_GFX_ME => f.me,
        u::AMDGPU_INFO_FW_GFX_PFP => f.pfp,
        u::AMDGPU_INFO_FW_GFX_RLC => f.rlc,
        u::AMDGPU_INFO_FW_GFX_MEC => match index {
            0 => f.mec,
            1 => zero,
            _ => return Err(FsError::InvalidData),
        },
        u::AMDGPU_INFO_FW_SDMA if index == 0 => f.sdma,
        u::AMDGPU_INFO_FW_SDMA => return Err(FsError::InvalidData),
        u::AMDGPU_INFO_FW_GFX_RLC_RESTORE_LIST_CNTL => f.rlc_srlc,
        u::AMDGPU_INFO_FW_GFX_RLC_RESTORE_LIST_GPM_MEM => f.rlc_srlg,
        u::AMDGPU_INFO_FW_GFX_RLC_RESTORE_LIST_SRM_MEM => f.rlc_srls,
        u::AMDGPU_INFO_FW_GFX_RLCP => f.rlcp,
        u::AMDGPU_INFO_FW_GFX_RLCV => f.rlcv,
        u::AMDGPU_INFO_FW_MES => mes(p.mes[0]),
        u::AMDGPU_INFO_FW_MES_KIQ => mes(p.mes[1]),
        u::AMDGPU_INFO_FW_SMC => Version {
            ver: p.smc,
            feature: 0,
        },
        u::AMDGPU_INFO_FW_IMU => Version {
            ver: p.imu,
            feature: 0,
        },
        u::AMDGPU_INFO_FW_VCN => f.vcn,
        u::AMDGPU_INFO_FW_DMCUB => f.dmcub,
        u::AMDGPU_INFO_FW_TOC => f.toc,
        u::AMDGPU_INFO_FW_GFX_CE
        | u::AMDGPU_INFO_FW_SOS
        | u::AMDGPU_INFO_FW_VCE
        | u::AMDGPU_INFO_FW_UVD
        | u::AMDGPU_INFO_FW_GMC
        | u::AMDGPU_INFO_FW_ASD
        | u::AMDGPU_INFO_FW_DMCU
        | u::AMDGPU_INFO_FW_CAP
        | u::AMDGPU_INFO_FW_VPE => zero,
        _ => return Err(FsError::InvalidData),
    };
    Ok(as_bytes(&u::DrmAmdgpuInfoFirmware {
        ver: v.ver,
        feature: v.feature,
    }))
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_info_phoenix_tests.rs"]
mod tests;
