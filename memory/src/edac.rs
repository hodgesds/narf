// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! EDAC memory-controller core: Linux `drivers/edac/edac_mc.c`
//! (`edac_mc_alloc`, `edac_mc_add_mc`, `edac_mc_del_mc`,
//! `edac_mc_handle_error`) and the counter model behind
//! `edac_mc_sysfs.c`.
//!
//! A driver describes a controller (its layers and each populated DIMM or
//! rank) and adds it under an index; decoded memory errors are counted
//! against the DIMM at their layer position, or as "no info" when the
//! position is unknown. Like Linux, a controller is only added when ECC is
//! on, so on a machine without ECC there is none.
//!
//! The core holds no clock: callers pass the monotonic time for
//! `seconds_since_reset`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbString, TcbVec};

/// `EDAC_MAX_LAYERS`.
pub const EDAC_MAX_LAYERS: usize = 3;
/// `EDAC_MC_LABEL_LEN`.
pub const EDAC_MC_LABEL_LEN: usize = 31;
/// `EDAC_MAX_LABELS`.
pub const EDAC_MAX_LABELS: usize = 8;

/// `enum edac_mc_layer_type`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LayerType {
    Branch,
    Channel,
    Slot,
    ChipSelect,
    AllMem,
}

impl LayerType {
    /// `edac_layer_name[]`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Branch => "branch",
            Self::Channel => "channel",
            Self::Slot => "slot",
            Self::ChipSelect => "csrow",
            Self::AllMem => "memory",
        }
    }
}

/// `struct edac_mc_layer`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Layer {
    pub ty: LayerType,
    pub size: u32,
    pub is_virt_csrow: bool,
}

/// `enum mem_type`, with `edac_mem_types[]` as [`MemType::name`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MemType {
    Empty,
    Unknown,
    Ddr3,
    Lpddr3,
    Ddr4,
    Rddr4,
    Lpddr4,
    Lrddr4,
    Ddr5,
    Rddr5,
    Lrddr5,
    Lpddr5,
    Nvdimm,
    Wio2,
}

impl MemType {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Empty => "Empty",
            Self::Unknown => "Unknown",
            Self::Ddr3 => "Unbuffered-DDR3",
            Self::Lpddr3 => "Low-Power-DDR3-RAM",
            Self::Ddr4 => "Unbuffered-DDR4",
            Self::Rddr4 => "Registered-DDR4",
            Self::Lpddr4 => "Low-Power-DDR4-RAM",
            Self::Lrddr4 => "Load-Reduced-DDR4-RAM",
            Self::Ddr5 => "Unbuffered-DDR5",
            Self::Rddr5 => "Registered-DDR5",
            Self::Lrddr5 => "Load-Reduced-DDR5-RAM",
            // `MEM_LPDDR5` has no `edac_mem_types[]` entry: Linux's
            // `"%s"` of the NULL prints "(null)".
            Self::Lpddr5 => "(null)",
            Self::Nvdimm => "Non-volatile-RAM",
            Self::Wio2 => "Wide-IO-2",
        }
    }
}

/// `enum dev_type`, with `dev_types[]` as [`DevType::name`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DevType {
    Unknown,
    X1,
    X2,
    X4,
    X8,
    X16,
    X32,
    X64,
}

impl DevType {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::X1 => "x1",
            Self::X2 => "x2",
            Self::X4 => "x4",
            Self::X8 => "x8",
            Self::X16 => "x16",
            Self::X32 => "x32",
            Self::X64 => "x64",
        }
    }
}

/// `enum edac_type`, with `edac_caps[]` as [`EdacMode::name`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EdacMode {
    Unknown,
    None,
    Reserved,
    Parity,
    Ec,
    Secded,
    S2ecd2ed,
    S4ecd4ed,
    S8ecd8ed,
    S16ecd16ed,
}

impl EdacMode {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::None => "None",
            Self::Reserved => "Reserved",
            Self::Parity => "PARITY",
            Self::Ec => "EC",
            Self::Secded => "SECDED",
            Self::S2ecd2ed => "S2ECD2ED",
            Self::S4ecd4ed => "S4ECD4ED",
            Self::S8ecd8ed => "S8ECD8ED",
            Self::S16ecd16ed => "S16ECD16ED",
        }
    }
}

/// What a driver fills in for one populated DIMM (or rank) at layer
/// position `location`.
#[derive(Clone, Debug)]
pub struct DimmDesc {
    pub location: [u32; EDAC_MAX_LAYERS],
    /// Size in 4 KiB pages (`nr_pages`).
    pub nr_pages: u64,
    /// Error granularity, bytes.
    pub grain: u32,
    pub mtype: MemType,
    pub dtype: DevType,
    pub edac_mode: EdacMode,
    /// `None`: Linux's default `mc#<N><layer>#<pos>...`.
    pub label: Option<String>,
}

/// A controller as a driver describes it (`edac_mc_alloc` + the fields
/// the driver sets before `edac_mc_add_mc`).
#[derive(Clone, Debug)]
pub struct McDesc {
    pub mod_name: String,
    pub ctl_name: String,
    pub dev_name: String,
    pub layers: Vec<Layer>,
    /// `mci->csbased`: the objects are `rank<N>`, not `dimm<N>`.
    pub csbased: bool,
    pub dimms: Vec<DimmDesc>,
}

/// One DIMM's state (`struct dimm_info`).
#[derive(Clone, Debug)]
pub struct Dimm {
    /// Index in layer order (`dimm->idx`).
    pub idx: u32,
    pub location: [u32; EDAC_MAX_LAYERS],
    /// Registry-held (in `MCS`): TCB-arena string, never keyed to
    /// the registering driver's domain.
    pub label: TcbString,
    pub nr_pages: u64,
    pub grain: u32,
    pub mtype: MemType,
    pub dtype: DevType,
    pub edac_mode: EdacMode,
    pub ce_count: u32,
    pub ue_count: u32,
}

impl PartialEq for Dimm {
    fn eq(&self, other: &Self) -> bool {
        self.idx == other.idx
            && self.location == other.location
            && self.label.as_str() == other.label.as_str()
            && self.nr_pages == other.nr_pages
            && self.grain == other.grain
            && self.mtype == other.mtype
            && self.dtype == other.dtype
            && self.edac_mode == other.edac_mode
            && self.ce_count == other.ce_count
            && self.ue_count == other.ue_count
    }
}
impl Eq for Dimm {}

/// One controller's state (`struct mem_ctl_info`).
#[derive(Clone, Debug)]
pub struct Mci {
    pub mc_idx: u32,
    pub mod_name: TcbString,
    pub ctl_name: TcbString,
    pub dev_name: TcbString,
    pub layers: TcbVec<Layer>,
    pub csbased: bool,
    /// Every layer position, populated or not (`tot_dimms`).
    pub dimms: TcbVec<Dimm>,
    pub ce_mc: u32,
    pub ue_mc: u32,
    pub ce_noinfo_count: u32,
    pub ue_noinfo_count: u32,
    pub start_time_ns: u64,
}

impl Mci {
    /// `mci_size_mb_show`: the populated DIMMs' pages, in MiB.
    pub fn size_mb(&self) -> u64 {
        self.dimms.iter().map(|d| d.nr_pages).sum::<u64>() >> 8
    }

    /// `mci_max_location_show`: `"<layer> <size-1> "` per layer, then
    /// `"\n"`.
    pub fn max_location(&self) -> String {
        let mut s = String::new();
        for l in &self.layers {
            s.push_str(&format!("{} {} ", l.ty.name(), i64::from(l.size) - 1));
        }
        s.push('\n');
        s
    }

    /// `edac_dimm_info_location`: `"<layer> <pos> "` per layer.
    pub fn dimm_location(&self, d: &Dimm) -> String {
        let mut s = String::new();
        for (i, l) in self.layers.iter().enumerate() {
            s.push_str(&format!("{} {} ", l.ty.name(), d.location[i]));
        }
        s
    }

    /// `edac_get_dimm`.
    fn dimm_index(&self, pos: [i32; EDAC_MAX_LAYERS]) -> Option<usize> {
        let n = self.layers.len();
        if pos[0] < 0 || (n > 1 && pos[1] < 0) || (n > 2 && pos[2] < 0) {
            return None;
        }
        let mut index = pos[0] as i64;
        if n > 1 {
            index = index * i64::from(self.layers[1].size) + pos[1] as i64;
        }
        if n > 2 {
            index = index * i64::from(self.layers[2].size) + pos[2] as i64;
        }
        usize::try_from(index)
            .ok()
            .filter(|&i| i < self.dimms.len())
    }
}

/// Why a controller could not be added.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EdacError {
    /// No layers, more than three, a zero-sized one, or a DIMM outside
    /// them.
    Invalid,
    /// The index is taken (`edac_mc_add_mc`'s `-ENODEV` on a duplicate).
    Busy,
}

/// `enum hw_event_mc_err_type`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ErrType {
    Corrected,
    Uncorrected,
    Deferred,
    Fatal,
    Info,
}

/// One error report (`edac_mc_handle_error`'s arguments).
#[derive(Clone, Debug)]
pub struct ErrorDesc<'a> {
    pub ty: ErrType,
    pub count: u16,
    pub page_frame_number: u64,
    pub offset_in_page: u64,
    pub syndrome: u64,
    /// Layer positions, -1 where unknown.
    pub pos: [i32; EDAC_MAX_LAYERS],
    pub msg: &'a str,
    pub other_detail: &'a str,
}

static MCS: IrqSafeSpinLock<TcbVec<Mci>> = IrqSafeSpinLock::new(TcbVec::new());
static CHANGE_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Called (task context, no lock held) after a controller is added or
/// removed: the sysfs projection installs it.
pub fn install_change_hook(f: fn(u32, bool)) {
    CHANGE_HOOK.store(f as usize, core::sync::atomic::Ordering::Release);
}

fn changed(idx: u32, added: bool) {
    let p = CHANGE_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if p != 0 {
        // SAFETY: only `install_change_hook` stores here, from a `fn(u32, bool)`.
        let f: fn(u32, bool) = unsafe { core::mem::transmute::<usize, fn(u32, bool)>(p) };
        f(idx, added);
    }
}

/// `edac_mc_alloc` + `edac_mc_add_mc`: every layer position gets a DIMM
/// slot in layer order, labelled `mc#<N>` + `<layer>#<pos>` per layer;
/// `desc.dimms` fill the populated ones.
pub fn add_mc(mc_idx: u32, desc: McDesc, now_ns: u64) -> Result<(), EdacError> {
    let n = desc.layers.len();
    if n == 0 || n > EDAC_MAX_LAYERS || desc.layers.iter().any(|l| l.size == 0) {
        return Err(EdacError::Invalid);
    }
    let tot: u64 = desc.layers.iter().map(|l| u64::from(l.size)).product();
    if tot > 4096 {
        return Err(EdacError::Invalid);
    }
    let mut dimms = TcbVec::new();
    dimms.reserve(tot as usize);
    for idx in 0..tot as u32 {
        let mut location = [0u32; EDAC_MAX_LAYERS];
        let mut rest = idx;
        for i in (0..n).rev() {
            location[i] = rest % desc.layers[i].size;
            rest /= desc.layers[i].size;
        }
        let mut label = format!("mc#{mc_idx}");
        for (layer, pos) in desc.layers.iter().zip(location.iter()).take(n) {
            label.push_str(&format!("{}#{}", layer.ty.name(), pos));
        }
        label.truncate(EDAC_MC_LABEL_LEN);
        dimms.push(Dimm {
            idx,
            location,
            label: TcbString::copy_from_str(&label),
            nr_pages: 0,
            grain: 0,
            mtype: MemType::Empty,
            dtype: DevType::Unknown,
            edac_mode: EdacMode::None,
            ce_count: 0,
            ue_count: 0,
        });
    }
    let mut mci = Mci {
        mc_idx,
        // Descriptor strings/vecs are driver-built inputs; the
        // registry copies them into the TCB arena on registration.
        mod_name: TcbString::copy_from_str(&desc.mod_name),
        ctl_name: TcbString::copy_from_str(&desc.ctl_name),
        dev_name: TcbString::copy_from_str(&desc.dev_name),
        layers: desc.layers.into_iter().collect(),
        csbased: desc.csbased,
        dimms,
        ce_mc: 0,
        ue_mc: 0,
        ce_noinfo_count: 0,
        ue_noinfo_count: 0,
        start_time_ns: now_ns,
    };
    for d in desc.dimms {
        let mut pos = [-1i32; EDAC_MAX_LAYERS];
        for (i, p) in pos.iter_mut().enumerate().take(n) {
            if d.location[i] >= mci.layers[i].size {
                return Err(EdacError::Invalid);
            }
            *p = d.location[i] as i32;
        }
        let i = mci.dimm_index(pos).ok_or(EdacError::Invalid)?;
        let slot = &mut mci.dimms[i];
        slot.nr_pages = d.nr_pages;
        slot.grain = d.grain;
        slot.mtype = d.mtype;
        slot.dtype = d.dtype;
        slot.edac_mode = d.edac_mode;
        if let Some(mut l) = d.label {
            l.truncate(EDAC_MC_LABEL_LEN);
            slot.label = TcbString::copy_from_str(&l);
        }
    }
    {
        let mut mcs = MCS.lock();
        if mcs.iter().any(|m| m.mc_idx == mc_idx) {
            return Err(EdacError::Busy);
        }
        let at = mcs.partition_point(|m| m.mc_idx < mc_idx);
        mcs.insert(at, mci);
    }
    changed(mc_idx, true);
    Ok(())
}

/// `edac_mc_del_mc`.
pub fn del_mc(mc_idx: u32) -> Option<Mci> {
    let m = {
        let mut mcs = MCS.lock();
        let i = mcs.iter().position(|m| m.mc_idx == mc_idx)?;
        mcs.remove(i)
    };
    changed(mc_idx, false);
    Some(m)
}

/// Indices of the registered controllers, ascending.
pub fn mc_indices() -> Vec<u32> {
    MCS.lock().iter().map(|m| m.mc_idx).collect()
}

/// A copy of controller `mc_idx`.
pub fn mc(mc_idx: u32) -> Option<Mci> {
    MCS.lock().iter().find(|m| m.mc_idx == mc_idx).cloned()
}

/// Run `f` over controller `mc_idx` under the lock.
pub fn with_mc<R>(mc_idx: u32, f: impl FnOnce(&Mci) -> R) -> Option<R> {
    MCS.lock().iter().find(|m| m.mc_idx == mc_idx).map(f)
}

/// `mci_reset_counters_store`.
pub fn reset_counters(mc_idx: u32, now_ns: u64) -> bool {
    let mut mcs = MCS.lock();
    let Some(m) = mcs.iter_mut().find(|m| m.mc_idx == mc_idx) else {
        return false;
    };
    m.ce_mc = 0;
    m.ue_mc = 0;
    m.ce_noinfo_count = 0;
    m.ue_noinfo_count = 0;
    for d in &mut m.dimms {
        d.ce_count = 0;
        d.ue_count = 0;
    }
    m.start_time_ns = now_ns;
    true
}

/// Why a label store failed: `-EINVAL` in Linux either way.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LabelError;

/// `dimmdev_label_store`: one trailing `'\n'` or NUL is dropped; empty or
/// longer than `EDAC_MC_LABEL_LEN` is refused.
pub fn set_dimm_label(mc_idx: u32, dimm_idx: u32, data: &[u8]) -> Result<(), LabelError> {
    let mut n = data.len();
    if n == 0 {
        return Err(LabelError);
    }
    if matches!(data[n - 1], b'\n' | 0) {
        n -= 1;
    }
    if n == 0 || n > EDAC_MC_LABEL_LEN {
        return Err(LabelError);
    }
    let label: String = data[..n].iter().map(|&b| b as char).collect();
    let mut mcs = MCS.lock();
    let d = mcs
        .iter_mut()
        .find(|m| m.mc_idx == mc_idx)
        .and_then(|m| m.dimms.get_mut(dimm_idx as usize))
        .ok_or(LabelError)?;
    d.label = TcbString::copy_from_str(&label);
    Ok(())
}

/// `edac_mc_handle_error`: count the error against the DIMM at `pos` (out
/// of range positions become unknown, as Linux's "INTERNAL ERROR" path
/// does), or as no-info. Returns the line `edac_ce_error` / `edac_ue_error`
/// log, `EDAC MC<N>: ...`, or `None` when there is no such controller.
pub fn handle_error(mc_idx: u32, e: &ErrorDesc<'_>) -> Option<String> {
    let mut mcs = MCS.lock();
    let m = mcs.iter_mut().find(|m| m.mc_idx == mc_idx)?;
    let mut pos = e.pos;
    for (i, p) in pos.iter_mut().enumerate() {
        if i >= m.layers.len() || *p >= m.layers[i].size as i32 {
            *p = -1;
        }
    }
    // Labels and grain over every DIMM the position matches; more than
    // `EDAC_MAX_LABELS` labels leave none.
    let mut grain = 0u32;
    let mut labels = String::new();
    let mut n_labels = 0usize;
    for d in &m.dimms {
        if (0..m.layers.len()).any(|i| pos[i] >= 0 && pos[i] as u32 != d.location[i]) {
            continue;
        }
        grain = grain.max(d.grain);
        if d.nr_pages == 0 {
            continue;
        }
        n_labels += 1;
        if n_labels > EDAC_MAX_LABELS {
            labels.clear();
        } else {
            if !labels.is_empty() {
                labels.push_str(" or ");
            }
            labels.push_str(&d.label);
        }
    }
    let any_memory = pos.iter().take(m.layers.len()).all(|&p| p < 0);
    if any_memory {
        labels = String::from("any memory");
    } else if labels.is_empty() {
        labels = String::from("unknown memory");
    }
    let count = u32::from(e.count);
    let idx = m.dimm_index(pos);
    let ce = matches!(e.ty, ErrType::Corrected);
    match e.ty {
        ErrType::Corrected => {
            m.ce_mc = m.ce_mc.wrapping_add(count);
            match idx {
                Some(i) => m.dimms[i].ce_count = m.dimms[i].ce_count.wrapping_add(count),
                None => m.ce_noinfo_count = m.ce_noinfo_count.wrapping_add(count),
            }
        }
        // `edac_raw_mc_handle_error`: anything not corrected is a UE.
        ErrType::Uncorrected | ErrType::Fatal | ErrType::Deferred | ErrType::Info => {
            m.ue_mc = m.ue_mc.wrapping_add(count);
            match idx {
                Some(i) => m.dimms[i].ue_count = m.dimms[i].ue_count.wrapping_add(count),
                None => m.ue_noinfo_count = m.ue_noinfo_count.wrapping_add(count),
            }
        }
    }
    let mut location = String::new();
    for (i, l) in m.layers.iter().enumerate() {
        if pos[i] >= 0 {
            location.push_str(&format!("{}:{} ", l.ty.name(), pos[i]));
        }
    }
    let location = location.trim_end();
    let sep = if e.other_detail.is_empty() { "" } else { " - " };
    let msg_sep = if e.msg.is_empty() { "" } else { " " };
    Some(if ce {
        format!(
            "EDAC MC{mc_idx}: {} CE {}{msg_sep}on {labels} ({location} page:0x{:x} offset:0x{:x} grain:{grain} syndrome:0x{:x}{sep}{})",
            e.count, e.msg, e.page_frame_number, e.offset_in_page, e.syndrome, e.other_detail
        )
    } else {
        format!(
            "EDAC MC{mc_idx}: {} {} {}{msg_sep}on {labels} ({location} page:0x{:x} offset:0x{:x} grain:{grain}{sep}{})",
            e.count,
            "UE",
            e.msg,
            e.page_frame_number,
            e.offset_in_page,
            e.other_detail
        )
    })
}
