// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMD PMC: the SoC power-management controller's S0i3 hints around
//! suspend-to-idle, after Linux's `drivers/platform/x86/amd/pmc/pmc.c`.
//!
//! The PMC is an SMU mailbox: three registers (message, argument,
//! response) in a 4 KiB MMIO window. The window's base comes from two SMN
//! registers, read through the root complex (00:00.0) config space.
//! `amd_pmc_s2idle_prepare` sends the OS hint with argument 1 after the
//! LPS0 entry, and `amd_pmc_s2idle_restore` sends it with 0 before the LPS0
//! exit. Without that hint the SoC never reaches S0i3. The driver binds
//! when an ACPI device with one of `amd_pmc_acpi_ids` exists, and the root
//! complex is one `pmc_pci_ids` lists. It registers with
//! [`narf_power::lps0`].
//!
//! Around each park, as Linux's `amd_pmc_s2idle_*` do:
//! - **prepare:** reset and start SMU logging (the metrics table), then the
//!   OS hint;
//! - **check:** the 2.5 s delay on every check after the first of this
//!   suspend (re-entry after an intermediate wakeup), or on the first when
//!   the `need_suspend_delay` quirk or `amd_pmc.delay_suspend=1` asks for
//!   it; then the idle mask;
//! - **restore:** the OS hint, the log dump, the deepest-state check, and
//!   the restore quirks ([`crate::amd_pmc_quirks`]).
//!
//! **Locking.** `pmc.lock` is a mutex ([`narf_lib::mutex::Mutex`], Linux's
//! `dev->lock`): no transaction runs with interrupts masked for the lock's
//! sake. A debugfs read sleeps for the lock and in every mailbox wait, as
//! Linux's do. The LPS0 hooks run inside the power service's executor poll
//! on the boot CPU (`check` inside the park, where `CLOCK_MONOTONIC` is
//! frozen), which can neither sleep nor wait for a holder that sleeps on
//! its CPU. So the suspend takes the lock beforehand: an
//! [`narf_power::system_pm`] hook awaits it in the s2idle prepare (where the
//! power task can yield to the holder) and keeps it until the paired resume.
//! The hooks use that hold and never contend, as in Linux, where frozen
//! processes cannot hold `dev->lock`; readers arriving meanwhile sleep until
//! resume. The hooks' own waits run on the raw cycle counter
//! ([`amd_smu::WaitMode::Spin`]), and the 2.5 s delay runs outside any lock
//! the hook itself took.
//!
//! The debugfs statistics (`/sys/kernel/debug/amd_pmc`) are in
//! the `debugfs` child module (`amd_pmc_debugfs.rs`), and the smart trace
//! buffer is the `stb` one (`amd_pmc_stb.rs`). That of the boot before is the
//! `mp2` one (`amd_pmc_mp2.rs`).
//!
//! Linux hands the RTC's alarm to Cezanne's PMFW on every suspend-to-idle. Here
//! that is done when the SoC can reach S0i3 ([`State::reaches_s0i3`]).
use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_filesystem::rtc_class::errno::EINVAL;
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::sync::IrqSafeSpinLock;

/// `amd_pmc_acpi_ids`.
pub const ACPI_IDS: [&str; 10] = [
    "AMDI0005", "AMDI0006", "AMDI0007", "AMDI0008", "AMDI0009", "AMDI000A", "AMDI000B", "AMDI000C",
    "AMD0004", "AMD0005",
];

const REGISTER_RESPONSE: u32 = 0x980; // linux: AMD_PMC_REGISTER_RESPONSE
const REGISTER_ARGUMENT: u32 = 0x9bc; // linux: AMD_PMC_REGISTER_ARGUMENT
const REGISTER_MESSAGE: u32 = 0x538; // linux: AMD_PMC_REGISTER_MESSAGE
const REGISTER_MSG_1AH_20H: u32 = 0x938; // linux: AMD_PMC_REGISTER_MSG_1AH_20H
const REGISTER_MSG_1AH_80H: u32 = 0xa10; // linux: AMD_PMC_REGISTER_MSG_1AH_80H
const REGISTER_ARG_1AH_80H: u32 = 0xa18; // linux: AMD_PMC_REGISTER_ARG_1AH_80H
const REGISTER_RSP_1AH_80H: u32 = 0xa14; // linux: AMD_PMC_REGISTER_RSP_1AH_80H
                                         // The window (AMD_PMC_MAPPING_SIZE, AMD_PMC_BASE_ADDR_*) and the response
                                         // codes are shared with amd_pmf and live in `amd_smu`.
use crate::amd_smu::{
    self, SmuError, SmuMailbox, WaitMode, BASE_ADDR_HI, BASE_ADDR_LO, MAPPING_SIZE,
};
#[cfg(feature = "kernel-test")]
use crate::amd_smu::{window, RESULT_OK};

/// `enum amd_pmc_def`.
const MSG_OS_HINT_PCO: u32 = 0x02; // linux: MSG_OS_HINT_PCO
const MSG_OS_HINT_RN: u32 = 0x03; // linux: MSG_OS_HINT_RN
const SMU_MSG_GETSMUVERSION: u32 = 0x02; // linux: SMU_MSG_GETSMUVERSION
const SMU_MSG_LOG_GETDRAM_ADDR_HI: u32 = 0x04; // linux: SMU_MSG_LOG_GETDRAM_ADDR_HI
const SMU_MSG_LOG_GETDRAM_ADDR_LO: u32 = 0x05; // linux: SMU_MSG_LOG_GETDRAM_ADDR_LO
const SMU_MSG_LOG_START: u32 = 0x06; // linux: SMU_MSG_LOG_START
const SMU_MSG_LOG_RESET: u32 = 0x07; // linux: SMU_MSG_LOG_RESET
const SMU_MSG_LOG_DUMP_DATA: u32 = 0x08; // linux: SMU_MSG_LOG_DUMP_DATA
const SMU_MSG_GET_SUP_CONSTRAINTS: u32 = 0x09; // linux: SMU_MSG_GET_SUP_CONSTRAINTS
/// `usleep_range(DELAY_MIN_US, 10 * DELAY_MAX_US)` before a data reply is
/// read.
const DELAY_MIN_US: u64 = 2000; // linux: DELAY_MIN_US
const DELAY_MAX_US: u64 = 3000; // linux: DELAY_MAX_US
/// `msleep(2500)` in `amd_pmc_s2idle_check`.
// linux: n/a (literal 2500 ms in amd_pmc_s2idle_check)
const SUSPEND_DELAY_US: u64 = 2_500_000;
const SCRATCH_REG_CZN: u32 = 0x94; // linux: AMD_PMC_SCRATCH_REG_CZN
const SCRATCH_REG_YC: u32 = 0xd14; // linux: AMD_PMC_SCRATCH_REG_YC
const SCRATCH_REG_1AH: u32 = 0xf14; // linux: AMD_PMC_SCRATCH_REG_1AH
/// `sizeof(struct smu_metrics)`: four u32s, eight u64s, two u64[32].
// linux: n/a (sizeof(struct smu_metrics), pmc.h)
pub const METRICS_SIZE: u64 = 4 * 4 + 8 * 8 + 2 * 32 * 8;
// struct smu_metrics offsets.
const METRICS_S0I3_LAST_ENTRY_STATUS: u64 = 8; // linux: n/a (offsetof(struct smu_metrics, s0i3_last_entry_status))
const METRICS_TIMEIN_S0I3_LASTCAPTURE: u64 = 48; // linux: n/a (offsetof(struct smu_metrics, timein_s0i3_lastcapture))

/// `PCI_DEVICE_ID_AMD_CPU_ID_*` and the 1Ah root complexes.
pub mod cpu_id {
    pub const PCO: u16 = 0x15d0; // linux: PCI_DEVICE_ID_AMD_CPU_ID_PCO
    pub const CZN: u16 = 0x1630; // linux: PCI_DEVICE_ID_AMD_CPU_ID_CZN
    pub const VG: u16 = 0x1645; // linux: PCI_DEVICE_ID_AMD_CPU_ID_VG
    pub const YC: u16 = 0x14b5; // linux: PCI_DEVICE_ID_AMD_CPU_ID_YC
    pub const CB: u16 = 0x14d8; // linux: PCI_DEVICE_ID_AMD_CPU_ID_CB
    pub const PS: u16 = 0x14e8; // linux: PCI_DEVICE_ID_AMD_CPU_ID_PS
    pub const SP: u16 = 0x14a4; // linux: PCI_DEVICE_ID_AMD_CPU_ID_SP
    pub const SHP: u16 = 0x153a; // linux: PCI_DEVICE_ID_AMD_CPU_ID_SHP
    pub const M20H_ROOT: u16 = 0x1507; // linux: PCI_DEVICE_ID_AMD_1AH_M20H_ROOT
    pub const M60H_ROOT: u16 = 0x1122; // linux: PCI_DEVICE_ID_AMD_1AH_M60H_ROOT
    pub const M80H_ROOT: u16 = 0x115b; // linux: PCI_DEVICE_ID_AMD_1AH_M80H_ROOT
}

/// `struct amd_pmc_cpu_info`: the mailbox registers, the OS hint and the
/// idle-mask scratch register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuInfo {
    pub message: u32,
    pub argument: u32,
    pub response: u32,
    pub os_hint: u32,
    /// `scratch_reg`, for the idle mask; none on Picasso and Van Gogh.
    pub scratch: Option<u32>,
}

impl CpuInfo {
    /// The PMC mailbox's registers in the shared SMU window.
    pub const fn regs(&self) -> amd_smu::MailboxRegs {
        amd_smu::MailboxRegs {
            message: self.message,
            argument: self.argument,
            response: self.response,
        }
    }
}

const PCO_INFO: CpuInfo = CpuInfo {
    message: REGISTER_MESSAGE,
    argument: REGISTER_ARGUMENT,
    response: REGISTER_RESPONSE,
    os_hint: MSG_OS_HINT_PCO,
    scratch: None,
};
/// `amd_vg_cpu_info`.
const VG_INFO: CpuInfo = CpuInfo {
    os_hint: MSG_OS_HINT_RN,
    ..PCO_INFO
};
/// `amd_czn_cpu_info`.
const CZN_INFO: CpuInfo = CpuInfo {
    scratch: Some(SCRATCH_REG_CZN),
    ..VG_INFO
};
/// `amd_yc_cpu_info` (Rembrandt and Raphael) and `amd_ps_cpu_info`.
const YC_INFO: CpuInfo = CpuInfo {
    scratch: Some(SCRATCH_REG_YC),
    ..VG_INFO
};
/// `amd_1ah_cpu_info` and `amd_1ah_m70_cpu_info`.
const M20H_INFO: CpuInfo = CpuInfo {
    message: REGISTER_MSG_1AH_20H,
    scratch: Some(SCRATCH_REG_1AH),
    ..VG_INFO
};
/// `amd_1ah_m80_cpu_info`.
const M80H_INFO: CpuInfo = CpuInfo {
    message: REGISTER_MSG_1AH_80H,
    argument: REGISTER_ARG_1AH_80H,
    response: REGISTER_RSP_1AH_80H,
    os_hint: MSG_OS_HINT_RN,
    scratch: Some(SCRATCH_REG_1AH),
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PmcError {
    /// The root complex is not in `pmc_pci_ids`.
    UnknownCpu(u16),
    /// The SoC has no S0i3 ("S0i3 is not supported on this hardware").
    NoS0i3,
    /// No ACPI PMC device, or its window could not be read or mapped.
    Absent,
    /// "failed to talk to SMU" / "SMU response timed out".
    Timeout,
    /// `AMD_PMC_RESULT_CMD_REJECT_BUSY`.
    Busy,
    /// `AMD_PMC_RESULT_CMD_UNKNOWN`.
    Unknown,
    /// Any other failure response.
    Failed(u32),
    /// The RTC alarm could not be handed over (an errno).
    Rtc(i32),
    /// Not on this SoC (`-ENODEV`/`-EINVAL`: Picasso's SMU logging, an
    /// old Cezanne SMU's idle mask, a CPU without a scratch register).
    Unsupported,
}

/// `amd_pmc_set_cpu_info`. Every 1Ah M20H/M60H part takes the same
/// mailbox; the M70h variant differs from the others only in its idle-mask
/// table.
pub fn cpu_info(root_device: u16) -> Result<CpuInfo, PmcError> {
    use cpu_id::*;
    match root_device {
        PCO => Ok(PCO_INFO),
        CZN => Ok(CZN_INFO),
        VG => Ok(VG_INFO),
        YC | CB | PS => Ok(YC_INFO),
        M20H_ROOT | M60H_ROOT => Ok(M20H_INFO),
        M80H_ROOT => Ok(M80H_INFO),
        SP | SHP => Err(PmcError::NoS0i3),
        other => Err(PmcError::UnknownCpu(other)),
    }
}

impl From<SmuError> for PmcError {
    fn from(e: SmuError) -> Self {
        match e {
            SmuError::Timeout => PmcError::Timeout,
            SmuError::Busy => PmcError::Busy,
            SmuError::Unknown => PmcError::Unknown,
            SmuError::Failed(code) => PmcError::Failed(code),
        }
    }
}

/// The hardware a PMC session reaches beyond the shared mailbox
/// registers ([`SmuMailbox`]): the SMU's metrics table and the FCH PM
/// scratch byte.
pub trait Mailbox: SmuMailbox {
    /// `devm_ioremap` of the metrics table at `phys`; false if it failed.
    fn map_table(&mut self, phys: u64) -> bool;
    /// A u32 of the mapped table; 0 when nothing is mapped.
    fn table_read32(&mut self, offset: u64) -> u32;
    /// `memset_io` of the mapped table.
    fn table_zero(&mut self);
    /// `amd_pmc_skip_nvme_smi_handler`: bit 0 of the FCH PM scratch byte
    /// cleared.
    fn clear_fch_scratch_bit0(&mut self);
    /// The seconds until `rtc_read_next_alarm`'s alarm, `None` without one.
    fn rtc_alarm_in(&mut self) -> Result<Option<i64>, i32>;
    /// `rtc_alarm_irq_enable(rtc0, 0)`.
    fn rtc_alarm_off(&mut self) -> Result<(), i32>;
    /// `amd_smn_write(0, address, value)`; false if there is no way to the SMN.
    fn smn_write(&mut self, address: u32, value: u32) -> bool;
    /// `amd_smn_read(0, address)`.
    fn smn_read(&mut self, address: u32) -> Option<u32>;
    /// `devm_ioremap` of the smart trace buffer's `len` bytes at `phys`; false
    /// if it failed.
    fn map_stb(&mut self, phys: u64, len: u64) -> bool;
    /// `memcpy_fromio` from `offset` in the mapped buffer. The caller stays
    /// inside it.
    fn copy_stb(&mut self, offset: u64, out: &mut [u8]);
}

/// `amd_pmc_send_cmd` without a data reply, on this CPU's PMC mailbox
/// ([`amd_smu::send`]).
pub fn send(mb: &mut impl Mailbox, info: &CpuInfo, arg: u32, msg: u32) -> Result<(), PmcError> {
    amd_smu::send(mb, &info.regs(), arg, msg).map_err(PmcError::from)
}

/// `amd_pmc_send_cmd` with a data reply: the argument register, read after
/// `usleep_range(DELAY_MIN_US, 10 * DELAY_MAX_US)`.
pub fn send_read(
    mb: &mut impl Mailbox,
    info: &CpuInfo,
    arg: u32,
    msg: u32,
) -> Result<u32, PmcError> {
    amd_smu::send_read(mb, &info.regs(), arg, msg, DELAY_MIN_US, 10 * DELAY_MAX_US)
        .map_err(PmcError::from)
}

/// `amd_pmc.delay_suspend` and `amd_pmc.disable_workarounds`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// -1 (the default) lets the quirk decide, 0 never delays, 1 always does.
    pub delay_suspend: i8,
    pub disable_workarounds: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            delay_suspend: -1,
            disable_workarounds: false,
        }
    }
}
impl Options {
    pub fn parse(args: &narf_boot::KernelCmdline<'_>) -> Self {
        let delay_suspend = match args.value("amd_pmc.delay_suspend") {
            Some("0") => 0,
            Some("1") => 1,
            _ => -1,
        };
        let disable_workarounds = matches!(
            args.value("amd_pmc.disable_workarounds"),
            Some("1" | "y" | "Y" | "true")
        );
        Self {
            delay_suspend,
            disable_workarounds,
        }
    }
}

/// What `struct amd_pmc_dev` keeps across suspend-to-idle cycles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub info: CpuInfo,
    /// The root complex's device ID (`cpu_id`).
    pub cpu: u16,
    /// `amd_pmc_get_smu_version`: program, major, minor, revision.
    pub version: Option<[u8; 4]>,
    /// `active_ips` (`SMU_MSG_GET_SUP_CONSTRAINTS`).
    pub active_ips: Option<u32>,
    /// The metrics table's physical address, once mapped.
    pub table: Option<u64>,
    /// `is_first_check_after_suspend`.
    pub first_check: bool,
    pub quirk: crate::amd_pmc_quirks::Quirk,
    pub options: Options,
    /// Whether this sleep can get the SoC into S0i3
    /// (`narf_power::s2idle::can_reach_deepest_state`). The PMFW's timer wakes
    /// the machine from S0i3 only. In a lighter sleep the alarm stays with the
    /// RTC, whose own interrupt then wakes the machine.
    pub reaches_s0i3: bool,
    /// The smart trace buffer, when it is in DRAM and mapped.
    pub stb: Option<stb::Spill>,
}
impl State {
    pub fn new(
        cpu: u16,
        info: CpuInfo,
        quirk: crate::amd_pmc_quirks::Quirk,
        options: Options,
    ) -> Self {
        Self {
            info,
            cpu,
            version: None,
            active_ips: None,
            table: None,
            first_check: false,
            quirk,
            options,
            reaches_s0i3: false,
            stb: None,
        }
    }
    fn picasso(&self) -> bool {
        self.cpu == cpu_id::PCO
    }
}

/// `amd_pmc_get_smu_version`, once.
pub fn smu_version(mb: &mut impl Mailbox, st: &mut State) -> Result<[u8; 4], PmcError> {
    if st.picasso() {
        return Err(PmcError::Unsupported);
    }
    if let Some(version) = st.version {
        return Ok(version);
    }
    let value = send_read(mb, &st.info, 0, SMU_MSG_GETSMUVERSION)?;
    let version = value.to_be_bytes();
    st.version = Some(version);
    Ok(version)
}

/// `amd_pmc_setup_smu_logging`: the active-IP list and the metrics table's
/// address once, then the table zeroed and logging reset and started.
/// Linux ignores the messages' results, and so does this.
pub fn setup_logging(mb: &mut impl Mailbox, st: &mut State) -> Result<(), PmcError> {
    if st.picasso() {
        return Err(PmcError::Unsupported);
    }
    if st.active_ips.is_none() {
        st.active_ips = send_read(mb, &st.info, 0, SMU_MSG_GET_SUP_CONSTRAINTS).ok();
    }
    if st.table.is_none() {
        let lo = send_read(mb, &st.info, 0, SMU_MSG_LOG_GETDRAM_ADDR_LO).unwrap_or(0);
        let hi = send_read(mb, &st.info, 0, SMU_MSG_LOG_GETDRAM_ADDR_HI).unwrap_or(0);
        let phys = (u64::from(hi) << 32) | u64::from(lo);
        if !mb.map_table(phys) {
            return Err(PmcError::Absent);
        }
        st.table = Some(phys);
    }
    mb.table_zero();
    let _ = send(mb, &st.info, 0, SMU_MSG_LOG_RESET);
    let _ = send(mb, &st.info, 0, SMU_MSG_LOG_START);
    Ok(())
}

/// The two `struct smu_metrics` fields the s2idle hooks read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metrics {
    pub s0i3_last_entry_status: u32,
    pub timein_s0i3_lastcapture: u64,
}
/// `get_metrics_table`, setting logging up first if it never was.
pub fn metrics(mb: &mut impl Mailbox, st: &mut State) -> Result<Metrics, PmcError> {
    if st.table.is_none() {
        setup_logging(mb, st)?;
    }
    if st.picasso() {
        return Err(PmcError::Unsupported);
    }
    let lo = mb.table_read32(METRICS_TIMEIN_S0I3_LASTCAPTURE);
    let hi = mb.table_read32(METRICS_TIMEIN_S0I3_LASTCAPTURE + 4);
    Ok(Metrics {
        s0i3_last_entry_status: mb.table_read32(METRICS_S0I3_LAST_ENTRY_STATUS),
        timein_s0i3_lastcapture: (u64::from(hi) << 32) | u64::from(lo),
    })
}

/// `amd_pmc_verify_czn_rtc`: from SMU 64.53 Cezanne's PMFW takes the seconds to
/// the RTC's next alarm in the hint's upper 16 bits, and wakes the machine
/// itself. The RTC's own interrupt is then off. An alarm it cannot take, one
/// less than 5 seconds or more than 18 hours away, fails the hint. The PMFW's
/// timer is one that wakes from S0i3, so [`prepare`] calls this only for a sleep
/// that gets there. In any other the RTC's interrupt is what wakes the machine.
pub fn czn_rtc_hint(mb: &mut impl Mailbox, st: &mut State, arg: u32) -> Result<u32, PmcError> {
    let [_, major, minor, _] = smu_version(mb, st)?;
    if major < 64 || (major == 64 && minor < 53) {
        return Ok(arg);
    }
    let Some(seconds) = mb.rtc_alarm_in().map_err(PmcError::Rtc)? else {
        return Ok(arg);
    };
    // In the past.
    if seconds < 0 {
        return Ok(arg);
    }
    let seconds = u16::try_from(seconds)
        .ok()
        .filter(|&seconds| seconds > 4)
        .ok_or(PmcError::Rtc(EINVAL))?;
    mb.rtc_alarm_off().map_err(PmcError::Rtc)?;
    Ok(arg | u32::from(seconds) << 16)
}

/// `amd_pmc_wa_irq1`: the keyboard's interrupt line may not wake the machine.
/// "IRQ1 may cause an interrupt during resume even without a keyboard press."
fn wa_irq1() {
    use narf_bus::wakeup::{device_may_wakeup, wakeup_store, WakeupDevice};
    let keyboard = WakeupDevice::Platform("serio0");
    if device_may_wakeup(keyboard) {
        log(format_args!(
            "Disabling IRQ1 wakeup source to avoid platform firmware bug"
        ));
        let _ = wakeup_store(keyboard, b"disabled");
    }
}

/// `amd_pmc_pm`, on a machine whose IRQ1 must not wake it. Linux does this in
/// the device's suspend and takes back what i8042's has armed; here it comes
/// before any suspend, so nothing gets armed. Hibernation prepares the devices
/// too, but it is no `.suspend`, and leaves the keyboard's setting alone.
struct Irq1Pm;
impl narf_power::device_pm::DevicePmOps for Irq1Pm {
    fn prepare(&self) -> Result<bool, narf_power::device_pm::DevicePmError> {
        use narf_power::suspend::{current_phase, SuspendPhase};
        if current_phase() == SuspendPhase::QuiescingDrivers {
            wa_irq1();
        }
        Ok(false)
    }
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        Ok(())
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        Ok(())
    }
}

/// `disable_8042_wakeup`: a listed machine's quirk says it, and an unlisted
/// Renoir, Cezanne or Barcelo has the bug.
fn disable_8042_wakeup(cpu: u16, quirk: Option<crate::amd_pmc_quirks::Quirk>) -> bool {
    quirk.map_or(cpu == cpu_id::CZN, |quirk| quirk.spurious_8042)
}

/// `amd_pmc_s2idle_prepare`: the next check is the first of this suspend
/// (`is_first_check_after_suspend = true`), SMU logging reset and started,
/// then the OS hint with 1 (plus, on Cezanne on the way to S0i3, the RTC
/// programming), and a mark in the smart trace buffer.
pub fn prepare(mb: &mut impl Mailbox, st: &mut State) -> Result<(), PmcError> {
    st.first_check = true;
    let _ = setup_logging(mb, st);
    let mut arg = 1;
    if st.cpu == cpu_id::CZN && !st.options.disable_workarounds && st.reaches_s0i3 {
        arg = czn_rtc_hint(mb, st, arg)?;
    }
    send(mb, &st.info, arg, st.info.os_hint)?;
    stb::mark(mb, stb::S2IDLE_PREPARE);
    Ok(())
}

/// `amd_pmc_want_suspend_delay`: the `need_suspend_delay` quirk unless
/// disabled, or `delay_suspend=1`.
fn want_suspend_delay(st: &State) -> bool {
    let o = st.options;
    if st.quirk.need_suspend_delay {
        o.delay_suspend == 1 || (o.delay_suspend == -1 && !o.disable_workarounds)
    } else {
        o.delay_suspend == 1
    }
}
/// `amd_pmc_idlemask_read`. Cezanne needs SMU 55.37 or newer.
pub fn idle_mask(mb: &mut impl Mailbox, st: &mut State) -> Result<u32, PmcError> {
    if st.cpu == cpu_id::CZN {
        let [_, major, minor, _] = smu_version(mb, st)?;
        if !(major > 56 || (major >= 55 && minor >= 37)) {
            return Err(PmcError::Unsupported);
        }
    }
    let scratch = st.info.scratch.ok_or(PmcError::Unsupported)?;
    Ok(mb.read32(scratch))
}
/// What `check` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Check {
    pub delayed: bool,
    pub idle_mask: Option<u32>,
}
/// `amd_pmc_s2idle_check`'s first half: whether to `msleep(2500)` before
/// the next S0i3 entry. Every check but the first after `prepare` (an
/// intermediate wakeup re-entering) delays, and the first does when
/// `amd_pmc_want_suspend_delay` says so.
pub fn check_needs_delay(st: &State) -> bool {
    !st.first_check || want_suspend_delay(st)
}
/// `amd_pmc_s2idle_check`'s second half, after the delay: the idle mask, the
/// mark in the smart trace buffer, and the first check after this suspend is
/// done.
pub fn check_idle_mask(mb: &mut impl Mailbox, st: &mut State) -> Option<u32> {
    let mask = idle_mask(mb, st).ok();
    stb::mark(mb, stb::S2IDLE_CHECK);
    st.first_check = false;
    mask
}
/// `amd_pmc_s2idle_check` for a caller that owns the mailbox outright: the
/// delay if needed (`msleep(2500)`, through the mailbox's wait), then the
/// idle mask. The LPS0 hook runs the two halves itself, with the delay
/// outside the lock.
pub fn check(mb: &mut impl Mailbox, st: &mut State) -> Check {
    let delayed = check_needs_delay(st);
    if delayed {
        mb.usleep_range(SUSPEND_DELAY_US, SUSPEND_DELAY_US);
    }
    let idle_mask = check_idle_mask(mb, st);
    Check { delayed, idle_mask }
}
/// `amd_pmc_s2idle_restore`. The OS hint with 0, then (except on Picasso)
/// the log dump, and the mark in the smart trace buffer. Then
/// `amd_pmc_validate_deepest`'s metrics, then the restore
/// quirk. Returns the hint's result and the metrics read.
pub fn restore(mb: &mut impl Mailbox, st: &mut State) -> (Result<(), PmcError>, Option<Metrics>) {
    let hint = send(mb, &st.info, 0, st.info.os_hint);
    if !st.picasso() {
        let _ = send(mb, &st.info, 0, SMU_MSG_LOG_DUMP_DATA);
    }
    stb::mark(mb, stb::S2IDLE_RESTORE);
    let deepest = metrics(mb, st).ok();
    if st.quirk.s2idle_bug_mmio {
        mb.clear_fch_scratch_bit0();
    }
    (hint, deepest)
}

/// The bound PMC: its mailbox (the mapped window and the metrics table
/// mapping on hardware), and its state.
struct Bound<M> {
    mmio: M,
    state: State,
}
struct Mmio {
    regs: u64,
    table: Option<u64>,
    /// The config space of the root complex, for the SMN.
    root: narf_memory::PhysAddr,
    /// The smart trace buffer and its length.
    stb: Option<(u64, u64)>,
    wait: WaitMode,
}
impl SmuMailbox for Mmio {
    fn read32(&mut self, offset: u32) -> u32 {
        // SAFETY: the window is this driver's `ioremap` of the PMC's 4 KiB
        // (Device attributes), and every mailbox offset is inside it.
        unsafe { core::ptr::read_volatile((self.regs + u64::from(offset)) as *const u32) }
    }
    fn write32(&mut self, offset: u32, value: u32) {
        // SAFETY: as for `read32`.
        unsafe { core::ptr::write_volatile((self.regs + u64::from(offset)) as *mut u32, value) }
    }
    fn now_ns(&mut self) -> u64 {
        amd_smu::raw_ns()
    }
    fn set_wait_mode(&mut self, mode: WaitMode) {
        self.wait = mode;
    }
    fn usleep_range(&mut self, min_us: u64, max_us: u64) {
        amd_smu::usleep_range(self.wait, min_us, max_us);
    }
}
impl Mailbox for Mmio {
    fn map_table(&mut self, phys: u64) -> bool {
        // The address is the firmware's answer to a mailbox command, so the
        // claim refuses one that names memory the kernel uses.
        // SAFETY: PMFW owns the table at `phys` and hands its address out
        // for exactly this read-only use.
        match unsafe { narf_bus::claim_firmware(phys, METRICS_SIZE, "amd_pmc metrics") } {
            Ok(claim) => {
                self.table = Some(claim.keep().virt);
                true
            }
            Err(_) => false,
        }
    }
    fn table_read32(&mut self, offset: u64) -> u32 {
        match self.table {
            // SAFETY: `offset` lies within the mapped METRICS_SIZE bytes.
            Some(va) if offset + 4 <= METRICS_SIZE => unsafe {
                core::ptr::read_volatile((va + offset) as *const u32)
            },
            _ => 0,
        }
    }
    fn table_zero(&mut self) {
        if let Some(va) = self.table {
            for offset in (0..METRICS_SIZE).step_by(4) {
                // SAFETY: as for `table_read32`.
                unsafe { core::ptr::write_volatile((va + offset) as *mut u32, 0) };
            }
        }
    }
    fn clear_fch_scratch_bit0(&mut self) {
        use crate::amd_pmc_quirks::FCH_PM_SCRATCH;
        // Held for the one access, like `request_mem_region_muxed`: other
        // bytes of the PM block are the SMBus driver's.
        // SAFETY: the FCH PM scratch byte is chipset MMIO of this driver's;
        // one byte is read and written back, as Linux does.
        if let Ok(claim) = unsafe { narf_bus::claim_mmio(FCH_PM_SCRATCH, 1, "amd_pmc_pm80") } {
            let scratch = claim.region();
            // SAFETY: the byte just claimed.
            unsafe { scratch.write8(0, scratch.read8(0) & !1) };
        }
    }
    fn rtc_alarm_in(&mut self) -> Result<Option<i64>, i32> {
        let Some(at) = narf_filesystem::rtc_class::read_next_alarm() else {
            return Ok(None);
        };
        Ok(Some(at - narf_filesystem::rtc_class::read_time()?))
    }
    fn rtc_alarm_off(&mut self) -> Result<(), i32> {
        narf_filesystem::rtc_class::alarm_irq_enable(false)
    }
    fn smn_write(&mut self, address: u32, value: u32) -> bool {
        narf_bus::amd_smn::write(self.root, address, value)
    }
    fn smn_read(&mut self, address: u32) -> Option<u32> {
        narf_bus::amd_smn::read(self.root, address)
    }
    fn map_stb(&mut self, phys: u64, len: u64) -> bool {
        // Not reserved, as in Linux (`devm_ioremap`). An address that names
        // memory the kernel uses is refused.
        // SAFETY: the PMFW reserved this memory for the buffer and hands its
        // address out for exactly this read-only use.
        let region = unsafe { narf_bus::map_firmware_shared(phys, len) };
        self.stb = region.ok().map(|region| (region.virt, len));
        self.stb.is_some()
    }
    fn copy_stb(&mut self, offset: u64, out: &mut [u8]) {
        let Some((va, len)) = self.stb else {
            return;
        };
        let mut at = offset;
        while let Some(rest) = out
            .get_mut((at - offset) as usize..)
            .filter(|r| !r.is_empty())
        {
            // The aligned word around `at`, and what of it is wanted.
            let word_at = at & !3;
            if word_at + 4 > len {
                return;
            }
            // SAFETY: the word is inside the mapping, which stays for good.
            let word = unsafe { core::ptr::read_volatile((va + word_at) as *const u32) };
            let bytes = &word.to_le_bytes()[(at - word_at) as usize..];
            let n = bytes.len().min(rest.len());
            rest[..n].copy_from_slice(&bytes[..n]);
            at += n as u64;
        }
    }
}
/// `pmc.lock` (Linux `dev->lock`, a mutex) and the PMC it guards, plus the
/// hold a suspend-to-idle keeps on it (see the module docs).
struct Pmc<M: 'static> {
    lock: Mutex<Option<Bound<M>>>,
    /// The guard the s2idle prepare took ([`Pmc::hold`]), until the
    /// paired resume drops it ([`Pmc::release`]). This spinlock covers
    /// only taking the guard out and putting it back, never a transaction.
    hold: IrqSafeSpinLock<Option<MutexGuard<'static, Option<Bound<M>>>>>,
}
impl<M: Mailbox + Send + 'static> Pmc<M> {
    const fn new() -> Self {
        Self {
            lock: Mutex::new(None),
            hold: IrqSafeSpinLock::new(None),
        }
    }
    /// `amd_pmc_send_cmd`'s `guard(mutex)(&dev->lock)`, for a caller outside
    /// the s2idle bracket: wait for the lock as `mode` allows, then run `f`
    /// on the bound PMC with its waits in `mode`. `None` if nothing is
    /// bound.
    #[track_caller]
    fn with_lock<R>(&self, mode: WaitMode, f: impl FnOnce(&mut Bound<M>) -> R) -> Option<R> {
        let mut guard = amd_smu::lock(&self.lock, mode);
        let bound = guard.as_mut()?;
        bound.mmio.set_wait_mode(mode);
        Some(f(bound))
    }
    /// The lock for an async caller (a debugfs read): awaited, so the
    /// reader sleeps; its waits then use whatever the polling context
    /// allows ([`WaitMode::current`]).
    async fn with_lock_async<R>(&self, f: impl FnOnce(&mut Bound<M>) -> R) -> Option<R> {
        let mut guard = self.lock.lock().await;
        let bound = guard.as_mut()?;
        bound.mmio.set_wait_mode(WaitMode::current());
        Some(f(bound))
    }
    /// The LPS0 hooks' access: through the suspend's hold when it took one,
    /// else (the synchronous `suspend_to_idle`, which has no async prepare)
    /// the lock taken without sleeping. The waits always spin: the hooks
    /// run inside an executor poll, and `check` in the park, where
    /// `CLOCK_MONOTONIC` is frozen.
    fn with_suspend<R>(&self, f: impl FnOnce(&mut Bound<M>) -> R) -> Option<R> {
        // The hooks and the hold's release run in order on the one task
        // that runs the suspend, so the slot is never emptied under them.
        let held = self.hold.lock().take();
        let Some(mut guard) = held else {
            return self.with_lock(WaitMode::Spin, f);
        };
        let out = guard.as_mut().map(|bound| {
            bound.mmio.set_wait_mode(WaitMode::Spin);
            f(bound)
        });
        *self.hold.lock() = Some(guard);
        out
    }
    /// Take `pmc.lock` for the coming suspend-to-idle and keep it. Awaited
    /// in the power task's async prepare, so a holder on any CPU (the boot
    /// CPU included) runs to its release.
    async fn hold(&'static self) {
        if self.held() {
            return;
        }
        let guard = self.lock.lock().await;
        *self.hold.lock() = Some(guard);
    }
    /// Drop the suspend's hold (the paired resume); readers that queued
    /// meanwhile get the lock in order.
    fn release(&self) {
        let guard = self.hold.lock().take();
        drop(guard);
    }
    fn held(&self) -> bool {
        self.hold.lock().is_some()
    }
}

static PMC: Pmc<Mmio> = Pmc::new();
static BOUND: AtomicBool = AtomicBool::new(false);

/// Whether the driver bound (Linux's `CONFIG_AMD_PMC` with the driver probed).
pub fn bound() -> bool {
    BOUND.load(Ordering::Acquire)
}

/// `amd_pmc_s2idle_prepare` on `pmc`, for a sleep that can reach S0i3 or not.
fn lps0_prepare<M: Mailbox + Send + 'static>(pmc: &Pmc<M>, reaches_s0i3: bool) {
    pmc.with_suspend(|Bound { mmio, state }| {
        state.reaches_s0i3 = reaches_s0i3;
        if let Err(error) = prepare(mmio, state) {
            log(format_args!("suspend failed: {error:?}"));
        }
    });
}
/// `amd_pmc_s2idle_check` on `pmc`. The 2.5 s delay (`delay_us`) runs
/// between two lock sections, as Linux's `msleep(2500)` runs outside
/// `dev->lock`.
fn lps0_check<M: Mailbox + Send + 'static>(pmc: &Pmc<M>, delay_us: fn(u64)) {
    let Some((first, delayed)) =
        pmc.with_suspend(|Bound { state, .. }| (state.first_check, check_needs_delay(state)))
    else {
        return;
    };
    if delayed {
        if first {
            log(format_args!(
                "delaying suspend by 2.5s to avoid a platform bug"
            ));
        }
        delay_us(SUSPEND_DELAY_US);
    }
    let mask = pmc.with_suspend(|Bound { mmio, state }| check_idle_mask(mmio, state));
    if let Some(Some(mask)) = mask {
        // `amd_pmc_idlemask_read`'s `dev_dbg`: a dynamic debug site.
        narf_console::pr_debug!("amd_pmc: SMU idlemask s0i3: {:#x}", mask);
    }
}
/// `amd_pmc_s2idle_restore` on `pmc`, with `amd_pmc_validate_deepest`'s
/// report.
fn lps0_restore<M: Mailbox + Send + 'static>(pmc: &Pmc<M>) {
    let Some((hint, deepest)) = pmc.with_suspend(|Bound { mmio, state }| restore(mmio, state))
    else {
        return;
    };
    if let Err(error) = hint {
        log(format_args!("resume failed: {error:?}"));
    }
    // amd_pmc_validate_deepest: the S0i3 residency, or 0 when the
    // last suspend missed the deepest state.
    if let Some(m) = deepest {
        narf_power::suspend_stats::pm_report_hw_sleep_time(if m.s0i3_last_entry_status != 0 {
            m.timein_s0i3_lastcapture
        } else {
            0
        });
    }
    match deepest {
        Some(m) if m.s0i3_last_entry_status == 0 => {
            log(format_args!("Last suspend didn't reach deepest state"));
        }
        Some(m) => {
            // `amd_pmc_validate_deepest`'s `dev_dbg`: a dynamic debug site.
            narf_console::pr_debug!(
                "amd_pmc: last suspend in deepest state for {}us",
                m.timein_s0i3_lastcapture
            );
        }
        None => {}
    }
}

struct Lps0Hooks;
impl narf_power::lps0::Handler for Lps0Hooks {
    fn name(&self) -> &'static str {
        "amd_pmc"
    }
    fn prepare(&self) {
        lps0_prepare(&PMC, narf_power::s2idle::can_reach_deepest_state());
    }
    fn check(&self) {
        lps0_check(&PMC, amd_smu::spin_us);
    }
    fn restore(&self) {
        lps0_restore(&PMC);
    }
}
/// The suspend hold: `pmc.lock` taken in the s2idle prepare, released in
/// the paired resume. Other sleep states run no LPS0 hooks and take
/// nothing.
struct SuspendHold;
impl narf_power::system_pm::AsyncSystemPm for SuspendHold {
    fn prepare_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        Box::pin(async { Ok(()) })
    }
    fn prepare_suspend_target<'a>(
        &'a self,
        target: narf_power::system_pm::SystemSleepState,
    ) -> narf_power::system_pm::SystemPmFuture<'a> {
        Box::pin(async move {
            if target == narf_power::system_pm::SystemSleepState::S0Idle {
                PMC.hold().await;
            }
            Ok(())
        })
    }
    fn resume_from_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        Box::pin(async {
            PMC.release();
            Ok(())
        })
    }
}
static HOOKS: Lps0Hooks = Lps0Hooks;

fn log(args: core::fmt::Arguments<'_>) {
    use core::fmt::Write as _;
    let _ = writeln!(narf_console::Writer, "amd_pmc: {args}");
}

/// `amd_pmc_probe` with `amd_pmc_quirks_init`: bind once, register the
/// LPS0 hooks.
pub fn init() -> Result<(), PmcError> {
    let present = narf_aml::list_all_device_paths().into_iter().any(|path| {
        narf_aml::device_hid(&path).is_some_and(|hid| ACPI_IDS.contains(&hid.as_str()))
    });
    if !present {
        return Err(PmcError::Absent);
    }
    stb::install_params();
    let root = narf_bus::devices()
        .into_iter()
        .find(|d| {
            d.id.vendor == 0x1022
                && matches!(d.kind, narf_bus::BusKind::Pcie { addr, .. }
                    if addr.segment == 0 && addr.bus == 0 && addr.device == 0 && addr.function == 0)
        })
        .ok_or(PmcError::Absent)?;
    let info = cpu_info(root.id.device)?;
    let narf_bus::BusKind::Pcie { cfg_phys, .. } = root.kind else {
        return Err(PmcError::Absent);
    };
    let lo = narf_bus::amd_smn::read(cfg_phys, BASE_ADDR_LO).ok_or(PmcError::Absent)?;
    let hi = narf_bus::amd_smn::read(cfg_phys, BASE_ADDR_HI).ok_or(PmcError::Absent)?;
    let phys = amd_smu::window(lo, hi);
    // Not reserved, as in Linux (`devm_ioremap` in `amd_pmc_probe`): the
    // platform management framework driver uses the same page.
    // SAFETY: the window is the SMU's mailbox MMIO, and the message
    // registers of the PMC in it are this driver's alone. Device attributes
    // keep the accesses uncached and ordered.
    let mapping =
        unsafe { narf_bus::map_mmio_shared(phys, MAPPING_SIZE) }.map_err(|_| PmcError::Absent)?;
    let options = Options::parse(&narf_boot::args());
    let quirk = if options.disable_workarounds {
        crate::amd_pmc_quirks::Quirk::default()
    } else {
        let listed = crate::amd_pmc_quirks::lookup(&crate::amd_pmc_quirks::read_dmi());
        if let Some((ident, _)) = listed.filter(|(_, quirk)| quirk.s2idle_bug_mmio) {
            log(format_args!(
                "Using s2idle quirk to avoid {ident} platform firmware bug"
            ));
        }
        let quirk = listed.map(|(_, quirk)| quirk);
        if disable_8042_wakeup(root.id.device, quirk) {
            narf_power::device_pm::register_device_pm_ops(
                "amd_pmc",
                narf_lib::sync::shared_arc(Irq1Pm),
            );
        }
        quirk.unwrap_or_default()
    };
    *amd_smu::lock(&PMC.lock, WaitMode::current()) = Some(Bound {
        mmio: Mmio {
            regs: mapping.virt,
            table: None,
            root: cfg_phys,
            stb: None,
            wait: WaitMode::Spin,
        },
        state: State::new(root.id.device, info, quirk, options),
    });
    BOUND.store(true, Ordering::Release);
    narf_power::lps0::register(&HOOKS);
    narf_power::system_pm::register_async_system_pm(
        "amd_pmc",
        narf_lib::sync::shared_arc(SuspendHold),
    );
    debugfs::register(
        info.scratch.is_some(),
        stb::probe(&PMC, debugfs::boot_cpu()),
        mp2::probe(),
    );
    // amd_pmc_probe: the residency counter is 64 bits wide.
    narf_power::suspend_stats::pm_report_max_hw_sleep(u64::MAX);
    log(format_args!(
        "root {:#06x}, mailbox at {phys:#x}, OS hint {:#x}",
        root.id.device, info.os_hint
    ));
    Ok(())
}

#[path = "amd_pmc_debugfs.rs"]
mod debugfs;
#[path = "amd_pmc_mp2.rs"]
mod mp2;
#[path = "amd_pmc_stb.rs"]
mod stb;

#[cfg(feature = "kernel-test")]
#[path = "amd_pmc_tests.rs"]
mod tests;
