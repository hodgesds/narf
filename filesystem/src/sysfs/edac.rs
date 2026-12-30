// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/devices/system/edac/mc/` (`drivers/edac/edac_mc_sysfs.c`) over
//! `narf_memory::edac`: one `mc<N>/` per registered controller with
//! `mc_name`, `size_mb`, `seconds_since_reset`, `ce_count`, `ue_count`,
//! `ce_noinfo_count`, `ue_noinfo_count`, `max_location` (0444) and
//! `reset_counters` (0200), and a `dimm<N>/` (or `rank<N>/`) per populated
//! DIMM. The legacy `csrow<N>/` tree (`CONFIG_EDAC_LEGACY_SYSFS`) and
//! `sdram_scrub_rate` (no NARF driver sets a scrub rate) are not
//! projected. `edac/` and `edac/mc/` exist with no controller, as on a
//! machine without ECC.

use alloc::format;
use alloc::string::String;

use narf_memory::edac::{self, Dimm, Mci};

use super::{
    get_or_create_child, get_root, kobject_add_fallible_attr, kobject_add_writable_attr, Kobject,
};
use crate::FsError;
use narf_lib::tcb_arena::TcbArc;

fn now_ns() -> u64 {
    narf_time::wall::monotonic_ns()
}

fn mc_dir() -> TcbArc<Kobject> {
    let root = get_root();
    let system = get_or_create_child(&get_or_create_child(&root, "devices"), "system");
    let edac = get_or_create_child(&system, "edac");
    let bus = get_or_create_child(&get_or_create_child(&root, "bus"), "edac");
    get_or_create_child(&bus, "devices");
    get_or_create_child(&bus, "drivers");
    get_or_create_child(&edac, "mc")
}

fn mc_attr<F>(dir: &Kobject, name: &'static str, idx: u32, f: F)
where
    F: Fn(&Mci) -> String + Send + Sync + 'static,
{
    kobject_add_fallible_attr(dir, name, move || {
        edac::with_mc(idx, |m| f(m)).ok_or(FsError::NoDevice)
    });
}

fn dimm_attr<F>(dir: &Kobject, name: &'static str, idx: u32, dimm: u32, f: F)
where
    F: Fn(&Mci, &Dimm) -> String + Send + Sync + 'static,
{
    kobject_add_fallible_attr(dir, name, move || {
        edac::with_mc(idx, |m| m.dimms.get(dimm as usize).map(|d| f(m, d)))
            .flatten()
            .ok_or(FsError::NoDevice)
    });
}

fn add_dimm(mc: &TcbArc<Kobject>, idx: u32, m: &Mci, d: &Dimm) {
    let name = format!("{}{}", if m.csbased { "rank" } else { "dimm" }, d.idx);
    let dir = get_or_create_child(mc, &name);
    let n = d.idx;
    // `dimmdev_label_show`: nothing for an empty label.
    kobject_add_writable_attr(
        &dir,
        "dimm_label",
        move || {
            edac::with_mc(idx, |m| {
                m.dimms
                    .get(n as usize)
                    .filter(|d| !d.label.is_empty())
                    .map(|d| format!("{}\n", d.label))
            })
            .flatten()
            .unwrap_or_default()
        },
        move |buf| edac::set_dimm_label(idx, n, buf).map_err(|_| FsError::InvalidData),
    );
    // `dimmdev_location_show`: the location, then `"\n"`.
    dimm_attr(&dir, "dimm_location", idx, n, |m, d| {
        format!("{}\n", m.dimm_location(d))
    });
    dimm_attr(&dir, "size", idx, n, |_, d| {
        format!("{}\n", d.nr_pages >> 8)
    });
    dimm_attr(&dir, "dimm_mem_type", idx, n, |_, d| {
        format!("{}\n", d.mtype.name())
    });
    dimm_attr(&dir, "dimm_dev_type", idx, n, |_, d| {
        format!("{}\n", d.dtype.name())
    });
    dimm_attr(&dir, "dimm_edac_mode", idx, n, |_, d| {
        format!("{}\n", d.edac_mode.name())
    });
    dimm_attr(&dir, "dimm_ce_count", idx, n, |_, d| {
        format!("{}\n", d.ce_count)
    });
    dimm_attr(&dir, "dimm_ue_count", idx, n, |_, d| {
        format!("{}\n", d.ue_count)
    });
}

/// `edac_create_sysfs_mci_device`.
fn add_mc(idx: u32) {
    let Some(m) = edac::mc(idx) else {
        return;
    };
    let mc = mc_dir();
    let name = format!("mc{idx}");
    mc.remove_child(&name);
    let dir = get_or_create_child(&mc, &name);
    kobject_add_writable_attr(&dir, "reset_counters", String::new, move |_| {
        edac::reset_counters(idx, now_ns());
        Ok(())
    });
    dir.modes.lock().insert("reset_counters", 0o200);
    mc_attr(&dir, "mc_name", idx, |m| format!("{}\n", m.ctl_name));
    mc_attr(&dir, "size_mb", idx, |m| format!("{}\n", m.size_mb()));
    mc_attr(&dir, "seconds_since_reset", idx, |m| {
        format!(
            "{}\n",
            now_ns().saturating_sub(m.start_time_ns) / 1_000_000_000
        )
    });
    mc_attr(&dir, "ue_noinfo_count", idx, |m| {
        format!("{}\n", m.ue_noinfo_count)
    });
    mc_attr(&dir, "ce_noinfo_count", idx, |m| {
        format!("{}\n", m.ce_noinfo_count)
    });
    mc_attr(&dir, "ue_count", idx, |m| format!("{}\n", m.ue_mc));
    mc_attr(&dir, "ce_count", idx, |m| format!("{}\n", m.ce_mc));
    mc_attr(&dir, "max_location", idx, Mci::max_location);
    for d in m.dimms.iter().filter(|d| d.nr_pages != 0) {
        add_dimm(&dir, idx, &m, d);
    }
    dir.add_symlink("subsystem", "../../../../../bus/edac");
    let bus_devices = get_or_create_child(
        &get_or_create_child(&get_or_create_child(&get_root(), "bus"), "edac"),
        "devices",
    );
    bus_devices.add_symlink(
        name.clone(),
        format!("../../../devices/system/edac/mc/{name}"),
    );
}

fn on_change(idx: u32, added: bool) {
    if added {
        add_mc(idx);
    } else {
        let name = format!("mc{idx}");
        mc_dir().remove_child(&name);
        if let Some(devs) = get_root()
            .get_child("bus")
            .and_then(|b| b.get_child("edac"))
            .and_then(|b| b.get_child("devices"))
        {
            devs.remove_symlink(&name);
        }
    }
}

/// `edac_init` → `edac_mc_sysfs_init`: `edac/` and `edac/mc/`, then every
/// controller registered so far; later ones follow through the core's
/// change hook.
pub(super) fn populate() {
    mc_dir();
    edac::install_change_hook(on_change);
    for idx in edac::mc_indices() {
        add_mc(idx);
    }
}

fn edac_checks() -> Result<(), &'static str> {
    use edac::{
        DevType, DimmDesc, EdacMode, ErrType, ErrorDesc, Layer, LayerType, McDesc, MemType,
    };
    const IDX: u32 = 77;
    let dimm = |ch: u32, slot: u32| DimmDesc {
        location: [ch, slot, 0],
        nr_pages: 4 << 18, // 4 GiB
        grain: 64,
        mtype: MemType::Ddr5,
        dtype: DevType::X8,
        edac_mode: EdacMode::Secded,
        label: None,
    };
    let desc = McDesc {
        mod_name: String::from("fake_edac"),
        ctl_name: String::from("FakeMC"),
        dev_name: String::from("0000:00:18.3"),
        layers: alloc::vec![
            Layer {
                ty: LayerType::Channel,
                size: 2,
                is_virt_csrow: false
            },
            Layer {
                ty: LayerType::Slot,
                size: 2,
                is_virt_csrow: true
            },
        ],
        csbased: false,
        dimms: alloc::vec![dimm(0, 0), dimm(1, 1)],
    };
    edac::add_mc(IDX, desc, now_ns()).map_err(|_| "add_mc refused")?;
    let mc = mc_dir()
        .get_child("mc77")
        .ok_or("mc77 not projected by the change hook")?;
    let show = |name: &str| mc.attr_show(name).unwrap_or_default();
    if show("mc_name") != "FakeMC\n"
        || show("size_mb") != "8192\n"
        || show("max_location") != "channel 1 slot 1 \n"
        || show("ce_count") != "0\n"
        || show("seconds_since_reset") != "0\n"
        || mc.attr_mode("reset_counters") != Some(0o200)
    {
        return Err("mc<N> attributes differ from edac_mc_sysfs.c");
    }
    // Only populated slots get objects: dimm0 (ch0 slot0) and dimm3.
    let d3 = mc.get_child("dimm3").ok_or("dimm3 missing")?;
    if mc.get_child("dimm1").is_some() || mc.get_child("dimm2").is_some() {
        return Err("empty DIMM slots projected");
    }
    let dshow = |name: &str| d3.attr_show(name).unwrap_or_default();
    if dshow("dimm_label") != "mc#77channel#1slot#1\n"
        || dshow("dimm_location") != "channel 1 slot 1 \n"
        || dshow("size") != "4096\n"
        || dshow("dimm_mem_type") != "Unbuffered-DDR5\n"
        || dshow("dimm_dev_type") != "x8\n"
        || dshow("dimm_edac_mode") != "SECDED\n"
    {
        return Err("dimm<N> attributes differ from edac_mc_sysfs.c");
    }
    let ce = |pos: [i32; 3], count: u16| ErrorDesc {
        ty: ErrType::Corrected,
        count,
        page_frame_number: 0x1234,
        offset_in_page: 0x40,
        syndrome: 0x5,
        pos,
        msg: "",
        other_detail: "",
    };
    let line = edac::handle_error(IDX, &ce([1, 1, -1], 2)).ok_or("handle_error lost the mc")?;
    if line
        != "EDAC MC77: 2 CE on mc#77channel#1slot#1 (channel:1 slot:1 page:0x1234 offset:0x40 grain:64 syndrome:0x5)"
    {
        return Err("CE log line differs from edac_ce_error");
    }
    // Unknown slot: counted as no-info. Out-of-range channel too.
    edac::handle_error(IDX, &ce([0, -1, -1], 1));
    edac::handle_error(IDX, &ce([5, 0, -1], 1));
    let ue = ErrorDesc {
        ty: ErrType::Uncorrected,
        ..ce([0, 0, -1], 1)
    };
    edac::handle_error(IDX, &ue);
    if show("ce_count") != "4\n"
        || show("ce_noinfo_count") != "2\n"
        || show("ue_count") != "1\n"
        || show("ue_noinfo_count") != "0\n"
        || dshow("dimm_ce_count") != "2\n"
        || mc
            .get_child("dimm0")
            .and_then(|d| d.attr_show("dimm_ue_count"))
            .as_deref()
            != Some("1\n")
    {
        return Err("error counts differ from edac_inc_{ce,ue}_error");
    }
    if d3.attr_store("dimm_label", b"CPU0_DIMM_B1\n") != Some(Ok(()))
        || dshow("dimm_label") != "CPU0_DIMM_B1\n"
        || d3.attr_store("dimm_label", &[b'x'; 32]) != Some(Err(FsError::InvalidData))
        || d3.attr_store("dimm_label", b"\n") != Some(Err(FsError::InvalidData))
    {
        return Err("dimm_label store differs from dimmdev_label_store");
    }
    if mc.attr_store("reset_counters", b"1") != Some(Ok(()))
        || show("ce_count") != "0\n"
        || show("ce_noinfo_count") != "0\n"
        || dshow("dimm_ce_count") != "0\n"
    {
        return Err("reset_counters left counts");
    }
    Ok(())
}

fn smoke_sysfs_edac_fake_controller() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    populate();
    let r = edac_checks();
    edac::del_mc(77);
    if mc_dir().get_child("mc77").is_some() {
        return TestResult::Fail("mc77 left behind after del_mc");
    }
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/edac", smoke_sysfs_edac_fake_controller);
