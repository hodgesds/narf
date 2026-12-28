// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Devicetree discovery for the Arm SMMUv3 backend (#4016).
//!
//! Linux: the `arm,smmu-v3` DT binding (`reg`, `#iommu-cells = <1>`
//! StreamID specifier) and the PCI host-bridge `iommu-map` /
//! `iommu-map-mask` properties mapping Requester IDs to StreamIDs.
//! The unit and map are registered into `narf_io::smmuv3` before
//! `narf_io::iommu::init` runs, so the per-domain opt-in can bring
//! the backend up. Platform-device `iommus = <&smmu sid>` specifiers
//! are not consumed yet: only PCI requesters attach in this slice.

/// Walk the boot Devicetree for an `arm,smmu-v3` node and PCI
/// `iommu-map` tuples, registering both with the IOMMU backend.
/// Returns `true` when a unit was registered. Idempotent in effect:
/// the backend keeps the first unit.
pub fn discover() -> bool {
    const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;
    let Some(phys) = crate::boot_dtb() else {
        return false;
    };
    // SAFETY: the boot path reserved the firmware DTB in RAM covered
    // by the kernel direct map; `discover` bounds the slice by the
    // blob's own `totalsize` (capped here).
    let Some(blob) = (unsafe { narf_firmware_fdt::discover(phys.raw() as usize, MAX_DTB_SIZE) })
    else {
        return false;
    };
    discover_blob(blob)
}

/// [`discover`] over an explicit blob (tests).
pub fn discover_blob(blob: &[u8]) -> bool {
    let mut found = false;
    narf_firmware_fdt::for_each_compatible(blob, "arm,smmu-v3", |_path, props, parent_cells| {
        // Every unit is registered (fail-closed blocking programs
        // all of them); the backend drives the first.

        let mut reg = None;
        let mut disabled = false;
        for (name, value) in props {
            match name {
                "reg" => reg = Some(value),
                "status" => {
                    disabled = value.starts_with(b"disabled");
                }
                _ => {}
            }
        }
        if disabled {
            return;
        }
        if let Some((base, size)) = reg.and_then(|v| parent_cells.read_one_reg(v, 0)) {
            if base != 0 && size >= 0x1_0000 {
                narf_io::smmuv3::register_dt_unit(narf_io::smmuv3::DtUnit {
                    reg_base: base,
                    reg_size: size,
                });
                found = true;
            }
        }
    });
    if !found {
        return false;
    }
    // PCI iommu-map: tuples of <rid-base iommu-phandle sid-base length>.
    // The phandle cell is skipped (one unit in this slice); the mask
    // is carried into the backend and applied to each RID at lookup.
    narf_firmware_fdt::walk_nodes(blob, |_path, props| {
        let mut map = None;
        let mut mask = u32::MAX;
        for (name, value) in props {
            match name {
                "iommu-map" => map = Some(value),
                "iommu-map-mask" if value.len() >= 4 => {
                    mask = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
                }
                _ => {}
            }
        }
        let Some(map) = map else { return };
        let cell = |i: usize| -> Option<u32> {
            let o = i * 4;
            map.get(o..o + 4)
                .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        };
        let mut i = 0;
        while let (Some(rid), Some(_phandle), Some(sid), Some(len)) =
            (cell(i), cell(i + 1), cell(i + 2), cell(i + 3))
        {
            narf_io::smmuv3::register_iommu_map(rid, sid, len, mask);
            i += 4;
        }
    });
    true
}
