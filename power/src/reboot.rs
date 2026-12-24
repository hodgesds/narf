// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! How the machine restarts: Linux `kernel/reboot.c` (`reboot_mode`,
//! `reboot_type`, `reboot_force`, `reboot_cpu`, the `reboot=` parameter and
//! `/sys/kernel/reboot/`) and the arch restart methods that read them
//! (`arch/x86/kernel/reboot.c::native_machine_emergency_restart`,
//! `arch/arm64/kernel/process.c::machine_restart` with
//! `drivers/firmware/psci/psci.c::psci_sys_reset`).
//!
//! [`crate::system::reboot`] runs device shutdown, then [`restart`]:
//! [`migrate_to_reboot_cpu`], then the restart method. A panic restarts
//! through [`emergency_restart`], with the `reboot=panic_` mode and nothing
//! but the restart method.
//!
//! - x86_64 walks Linux's method chain from `reboot_type` (default `acpi`):
//!   ACPI reset register → keyboard controller → ACPI once more → EFI
//!   `ResetSystem` → BIOS → CF9 → triple fault → keyboard …, telling the
//!   BIOS a warm boot is wanted (`0x1234` at `0x472`) for `reboot=w`.
//! - aarch64 calls EFI `ResetSystem` when runtime services are up (the
//!   capsule path needs it), then PSCI: `SYSTEM_RESET2` (architectural warm
//!   reset) for a warm or soft reboot when the firmware has it, else
//!   `SYSTEM_RESET`.
//!
//! LINUX-GAP:
//! - `bios` (`machine_real_restart`, a jump to the real-mode reset vector)
//!   needs a real-mode trampoline NARF does not have, so the chain goes on
//!   to CF9 as Linux does after it.
//! - `force`: NARF's restart never stops the other CPUs and APICs first
//!   (`machine_shutdown`), so there is nothing for `reboot=f` to skip; the
//!   setting is kept and shown.
//! - No DMI reboot-quirk table, and no FADT hardware-reduced test to make
//!   `efi` the default (`reboot_init`).

use core::sync::atomic::{AtomicBool, AtomicI8, AtomicU32, AtomicU8, Ordering};

/// `enum reboot_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RebootMode {
    Undefined = -1,
    Cold = 0,
    Warm = 1,
    Hard = 2,
    Soft = 3,
    Gpio = 4,
}

impl RebootMode {
    fn from_i8(v: i8) -> Self {
        match v {
            0 => Self::Cold,
            1 => Self::Warm,
            2 => Self::Hard,
            3 => Self::Soft,
            4 => Self::Gpio,
            _ => Self::Undefined,
        }
    }

    /// `REBOOT_*_STR`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Cold => "cold",
            Self::Warm => "warm",
            Self::Hard => "hard",
            Self::Soft => "soft",
            Self::Gpio => "gpio",
            Self::Undefined => "undefined",
        }
    }
}

/// `enum reboot_type` (x86): the method the restart chain starts at.
pub const BOOT_TRIPLE: u8 = b't';
pub const BOOT_KBD: u8 = b'k';
pub const BOOT_BIOS: u8 = b'b';
pub const BOOT_ACPI: u8 = b'a';
pub const BOOT_EFI: u8 = b'e';
pub const BOOT_CF9_FORCE: u8 = b'p';
pub const BOOT_CF9_SAFE: u8 = b'q';

/// `reboot_mode = REBOOT_COLD`.
static MODE: AtomicI8 = AtomicI8::new(RebootMode::Cold as i8);
/// `panic_reboot_mode = REBOOT_UNDEFINED`.
static PANIC_MODE: AtomicI8 = AtomicI8::new(RebootMode::Undefined as i8);
/// `reboot_type = BOOT_ACPI`.
static TYPE: AtomicU8 = AtomicU8::new(BOOT_ACPI);
/// `reboot_force`.
static FORCE: AtomicBool = AtomicBool::new(false);
/// `reboot_cpu`.
static CPU: AtomicU32 = AtomicU32::new(0);
/// `reboot_default`: nothing has chosen a mode, type, force or CPU.
static DEFAULT: AtomicBool = AtomicBool::new(true);
static CMDLINE_APPLIED: AtomicBool = AtomicBool::new(false);

pub fn mode() -> RebootMode {
    RebootMode::from_i8(MODE.load(Ordering::Acquire))
}

pub fn panic_mode() -> RebootMode {
    RebootMode::from_i8(PANIC_MODE.load(Ordering::Acquire))
}

pub fn reboot_type() -> u8 {
    TYPE.load(Ordering::Acquire)
}

pub fn force() -> bool {
    FORCE.load(Ordering::Acquire)
}

pub fn cpu() -> u32 {
    CPU.load(Ordering::Acquire)
}

pub fn is_default() -> bool {
    DEFAULT.load(Ordering::Acquire)
}

fn num_possible_cpus() -> u32 {
    narf_lib::smp::cpu_count().max(1)
}

/// `simple_strtoul(str, NULL, 0)` over the leading digits.
fn simple_strtoul(s: &str) -> u64 {
    let (digits, radix) = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (h, 16)
    } else if s.starts_with('0') {
        (s, 8)
    } else {
        (s, 10)
    };
    let mut v: u64 = 0;
    for c in digits.chars() {
        let Some(d) = c.to_digit(radix) else {
            break;
        };
        v = v
            .saturating_mul(u64::from(radix))
            .saturating_add(u64::from(d));
    }
    v
}

/// `reboot_setup(str)`: one `reboot=` value, a `,`-separated list.
pub fn reboot_setup(arg: &str) {
    for item in arg.split(',') {
        // "Having anything passed on the command line via reboot= will
        // cause us to disable DMI checking below."
        DEFAULT.store(false, Ordering::Release);
        let (target, s) = match item.strip_prefix("panic_") {
            Some(rest) => (&PANIC_MODE, rest),
            None => (&MODE, item),
        };
        let b = s.as_bytes();
        match b.first() {
            Some(b'w') => target.store(RebootMode::Warm as i8, Ordering::Release),
            Some(b'c') => target.store(RebootMode::Cold as i8, Ordering::Release),
            Some(b'h') => target.store(RebootMode::Hard as i8, Ordering::Release),
            Some(b's') => {
                // `s[mp]####`: the CPU to reboot on; plain `s` is soft.
                let rest = s.strip_prefix("smp").unwrap_or(&s[1..]);
                if rest.starts_with(|c: char| c.is_ascii_digit()) {
                    let cpu = simple_strtoul(rest);
                    if cpu < u64::from(num_possible_cpus()) {
                        CPU.store(cpu as u32, Ordering::Release);
                    }
                } else {
                    target.store(RebootMode::Soft as i8, Ordering::Release);
                }
            }
            Some(b'g') => target.store(RebootMode::Gpio as i8, Ordering::Release),
            Some(&t @ (b'b' | b'a' | b'k' | b't' | b'e' | b'p')) => {
                TYPE.store(t, Ordering::Release);
            }
            Some(b'f') => FORCE.store(true, Ordering::Release),
            _ => {}
        }
    }
}

/// Apply every `reboot=` on the command line, in order (`__setup`). Once.
pub fn apply_cmdline(cmdline: &str) {
    if CMDLINE_APPLIED.swap(true, Ordering::AcqRel) {
        return;
    }
    for tok in cmdline.split_ascii_whitespace() {
        if let Some(v) = tok.strip_prefix("reboot=") {
            reboot_setup(v);
        }
    }
}

/// Why a `/sys/kernel/reboot` store was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// No `CAP_SYS_BOOT` (`-EPERM`).
    Permission,
    /// Not a value the file takes (`-EINVAL`).
    Invalid,
    /// `cpu` beyond the possible CPUs (`-ERANGE`).
    Range,
}

/// `mode_store`: the first mode name `buf` starts with.
pub fn store_mode(buf: &[u8]) -> Result<(), StoreError> {
    let mode = [
        RebootMode::Cold,
        RebootMode::Warm,
        RebootMode::Hard,
        RebootMode::Soft,
        RebootMode::Gpio,
    ]
    .into_iter()
    .find(|m| buf.starts_with(m.name().as_bytes()))
    .ok_or(StoreError::Invalid)?;
    MODE.store(mode as i8, Ordering::Release);
    DEFAULT.store(false, Ordering::Release);
    Ok(())
}

/// `BOOT_*_STR` in `type_store` order.
const TYPE_NAMES: [(&str, u8); 6] = [
    ("triple", BOOT_TRIPLE),
    ("kbd", BOOT_KBD),
    ("bios", BOOT_BIOS),
    ("acpi", BOOT_ACPI),
    ("efi", BOOT_EFI),
    ("pci", BOOT_CF9_FORCE),
];

/// `type_show`: `BOOT_CF9_SAFE` (never chosen by name) is `undefined`.
pub fn type_name(t: u8) -> &'static str {
    TYPE_NAMES
        .iter()
        .find(|(_, v)| *v == t)
        .map_or("undefined", |(n, _)| n)
}

/// `type_store`.
pub fn store_type(buf: &[u8]) -> Result<(), StoreError> {
    let (_, t) = TYPE_NAMES
        .iter()
        .find(|(n, _)| buf.starts_with(n.as_bytes()))
        .ok_or(StoreError::Invalid)?;
    TYPE.store(*t, Ordering::Release);
    DEFAULT.store(false, Ordering::Release);
    Ok(())
}

/// `force_store` after `kstrtobool`.
pub fn set_force(v: bool) {
    DEFAULT.store(false, Ordering::Release);
    FORCE.store(v, Ordering::Release);
}

/// `cpu_store` after `kstrtouint(buf, 0, ..)`.
pub fn set_cpu(cpu: u32) -> Result<(), StoreError> {
    if cpu >= num_possible_cpus() {
        return Err(StoreError::Range);
    }
    DEFAULT.store(false, Ordering::Release);
    CPU.store(cpu, Ordering::Release);
    Ok(())
}

/// Test-only: put every setting back to its boot default.
#[doc(hidden)]
pub fn __reset_for_test() {
    MODE.store(RebootMode::Cold as i8, Ordering::Release);
    PANIC_MODE.store(RebootMode::Undefined as i8, Ordering::Release);
    TYPE.store(BOOT_ACPI, Ordering::Release);
    FORCE.store(false, Ordering::Release);
    CPU.store(0, Ordering::Release);
    DEFAULT.store(true, Ordering::Release);
    CMDLINE_APPLIED.store(false, Ordering::Release);
}

// ── Restart ─────────────────────────────────────────────────────────

#[cfg(target_arch = "x86_64")]
fn udelay(us: u64) {
    let end = narf_time::monotonic_ns().saturating_add(us.saturating_mul(1000));
    while narf_time::monotonic_ns() < end {
        core::hint::spin_loop();
    }
}

/// Set by the task [`migrate_to_reboot_cpu`] started on the reboot CPU.
static ON_REBOOT_CPU: AtomicBool = AtomicBool::new(false);

/// How long the calling CPU waits for the reboot CPU to take over before
/// restarting the machine itself.
const MIGRATE_TIMEOUT_NS: u64 = 1_000_000_000;

/// `migrate_to_reboot_cpu` then `machine_restart`. Linux moves the
/// restarting task to `reboot_cpu` (the first online CPU when that one is
/// offline). NARF cannot move a running kernel continuation, so a task
/// pinned to the reboot CPU runs the restart method there while this CPU
/// waits; if it has not started within a second, this CPU restarts the
/// machine itself rather than hang.
pub fn restart() -> ! {
    apply_cmdline(narf_boot::cmdline());
    migrate_to_reboot_cpu(machine_restart)
}

/// `emergency_restart`: restart from this CPU, now, without shutting down any
/// hardware or waiting for a lock.
pub fn emergency_restart() -> ! {
    narf_console::kmsg_dump::kmsg_dump(narf_console::kmsg_dump::KmsgDumpReason::Emergency);
    apply_cmdline(narf_boot::cmdline());
    machine_restart()
}

/// `panic_reboot_mode` replaces `reboot_mode` for the restart that ends a
/// panic, unless no `reboot=panic_` named one.
fn mode_after_panic(mode: RebootMode, panic_mode: RebootMode) -> RebootMode {
    if panic_mode == RebootMode::Undefined {
        mode
    } else {
        panic_mode
    }
}

/// The end of `vpanic`: wait `delay_secs` (`panic=`), then
/// [`emergency_restart`]. Interrupts are off, so the wait is `mdelay`'s.
fn restart_after_panic(delay_secs: u32) {
    let deadline = narf_time::Deadline::after_ms(u64::from(delay_secs) * 1000);
    while !deadline.expired() {
        core::hint::spin_loop();
    }
    apply_cmdline(narf_boot::cmdline());
    let mode = mode_after_panic(mode(), panic_mode());
    MODE.store(mode as i8, Ordering::Release);
    emergency_restart()
}

/// Let a panic restart the machine. Called early in boot: the restart methods
/// need no driver.
pub fn install_panic_restart() {
    narf_console::set_panic_restart_hook(restart_after_panic);
}

/// Run `then` on the reboot CPU (`migrate_to_reboot_cpu`), or here when this
/// is it, or when it does not take over in time.
pub fn migrate_to_reboot_cpu(then: fn() -> !) -> ! {
    let mut target = cpu();
    if !narf_lib::smp::is_online(target) {
        target = narf_lib::smp::online_bitmap().first().unwrap_or(0) as u32;
    }
    let here = narf_lib::percpu::current_cpu() as u32;
    if target == here || narf_lib::context::in_irq() {
        then();
    }
    ON_REBOOT_CPU.store(false, Ordering::Release);
    let spec = narf_scheduler::TaskSpec {
        affinity: narf_scheduler::Affinity::pinned(narf_scheduler::CpuId(target)),
        ..narf_scheduler::TaskSpec::default()
    };
    narf_scheduler::spawn_with_spec(
        async move {
            ON_REBOOT_CPU.store(true, Ordering::Release);
            then();
        },
        spec,
    );
    let deadline = narf_time::monotonic_ns().saturating_add(MIGRATE_TIMEOUT_NS);
    while narf_time::monotonic_ns() < deadline {
        if ON_REBOOT_CPU.load(Ordering::Acquire) {
            narf_arch::halt_forever();
        }
        core::hint::spin_loop();
    }
    then()
}

/// `native_machine_emergency_restart`.
#[cfg(target_arch = "x86_64")]
pub fn machine_restart() -> ! {
    use narf_arch::x86_64::io_port::{inb, outb};

    // "Tell the BIOS if we want cold or warm reboot."
    let warm = mode() == RebootMode::Warm;
    let base = narf_memory::addr::direct_map_base();
    if base != 0 && narf_memory::addr::direct_map_phys_end() > 0x474 {
        // SAFETY: 0x472 is the BIOS data area's reset flag word, inside
        // the live direct map; nothing else runs on this path.
        unsafe {
            core::ptr::write_volatile((base + 0x472) as *mut u16, if warm { 0x1234 } else { 0 })
        };
    }

    let orig = reboot_type();
    let mut t = orig;
    let mut attempt = 0;
    // `port_cf9_safe`: Linux sets it when PCI type-1 configuration works
    // (`pci_direct_probe`), true on every PC-class platform NARF runs on;
    // the CF9 reset was NARF's only fallback before this chain.
    let mut cf9_safe = true;
    loop {
        match t {
            BOOT_ACPI => {
                // SAFETY: the platform resets; the FADT mapping is live.
                if unsafe { narf_acpi::reboot_via_fadt() } {
                    // `acpi_reboot`: some platforms need 15 ms to act.
                    udelay(15_000);
                }
                t = BOOT_KBD;
            }
            BOOT_KBD => {
                for _ in 0..10 {
                    kb_wait();
                    udelay(50);
                    // SAFETY: pulse the keyboard controller's reset line.
                    unsafe { outb(0x64, 0xfe) };
                    udelay(50);
                }
                if attempt == 0 && orig == BOOT_ACPI {
                    attempt = 1;
                    t = BOOT_ACPI;
                } else {
                    t = BOOT_EFI;
                }
            }
            BOOT_EFI => {
                efi_reboot();
                t = BOOT_BIOS;
            }
            BOOT_BIOS => {
                // LINUX-GAP: no real-mode trampoline (module doc).
                t = BOOT_CF9_SAFE;
            }
            BOOT_CF9_FORCE | BOOT_CF9_SAFE => {
                if t == BOOT_CF9_FORCE {
                    cf9_safe = true;
                }
                if cf9_safe {
                    let code: u8 = if warm { 0x06 } else { 0x0E };
                    // SAFETY: the reset control register; "request hard
                    // reset", then "actually do the reset".
                    unsafe {
                        let cf9 = inb(0xcf9) & !code;
                        outb(0xcf9, cf9 | 2);
                        udelay(50);
                        outb(0xcf9, cf9 | code);
                    }
                    udelay(50);
                }
                t = BOOT_TRIPLE;
            }
            _ => {
                // BOOT_TRIPLE.
                triple_fault();
                t = BOOT_KBD;
            }
        }
    }
}

/// `kb_wait`: until the keyboard controller's input buffer is empty.
#[cfg(target_arch = "x86_64")]
fn kb_wait() {
    for _ in 0..0x10000 {
        // SAFETY: the 8042 status port.
        if unsafe { narf_arch::x86_64::io_port::inb(0x64) } & 0x02 == 0 {
            break;
        }
        udelay(2);
    }
}

/// `idt_invalidate(); int3`: with an empty IDT the breakpoint cannot be
/// delivered, which escalates to a triple fault and a reset.
#[cfg(target_arch = "x86_64")]
fn triple_fault() {
    #[repr(C, packed)]
    struct Pseudo {
        limit: u16,
        base: u64,
    }
    let empty = Pseudo { limit: 0, base: 0 };
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    // SAFETY: deliberately terminal — the machine resets on the next
    // exception; interrupts are masked so nothing else is delivered first.
    unsafe {
        core::arch::asm!(
            "cli",
            "lidt [{0}]",
            "int3",
            in(reg) &empty,
            options(nostack)
        );
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// `efi_reboot(reboot_mode, NULL)`: `ResetSystem(EfiResetWarm)` for a warm
/// or soft reboot, else `EfiResetCold`. Returns when the runtime is not up
/// or the firmware call comes back.
fn efi_reboot() {
    if !narf_efi::runtime::is_available() {
        return;
    }
    let t = match mode() {
        RebootMode::Warm | RebootMode::Soft => narf_efi::reset::EfiResetType::Warm,
        _ => narf_efi::reset::EfiResetType::Cold,
    };
    // SAFETY: the system is being reset; nothing is in flight.
    unsafe { narf_efi::runtime::try_reset_system(t) };
}

/// `machine_restart` (arm64): EFI first when runtime services are up, then
/// the PSCI restart handler.
#[cfg(target_arch = "aarch64")]
pub fn machine_restart() -> ! {
    efi_reboot();
    use narf_arch::aarch64::psci;
    if matches!(mode(), RebootMode::Warm | RebootMode::Soft) && psci::system_reset2_supported() {
        // `reset_type[31] = 0` (architectural), `[30:0] = 0`
        // (SYSTEM_WARM_RESET), cookie ignored.
        let _ = psci::system_reset2(0, 0);
    }
    let _ = psci::system_reset();
    narf_arch::halt_forever();
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn machine_restart() -> ! {
    narf_arch::halt_forever();
}

fn smoke_power_reboot_setup() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let saved = (
        MODE.load(Ordering::Acquire),
        PANIC_MODE.load(Ordering::Acquire),
        reboot_type(),
        force(),
        cpu(),
        is_default(),
        CMDLINE_APPLIED.load(Ordering::Acquire),
    );
    let r = (|| {
        __reset_for_test();
        if mode() != RebootMode::Cold || reboot_type() != BOOT_ACPI || !is_default() {
            return Err("defaults are not cold / acpi / default");
        }
        reboot_setup("w,panic_s,k,f");
        if mode() != RebootMode::Warm
            || panic_mode() != RebootMode::Soft
            || reboot_type() != BOOT_KBD
            || !force()
            || is_default()
        {
            return Err("reboot=w,panic_s,k,f misparsed");
        }
        if mode_after_panic(mode(), panic_mode()) != RebootMode::Soft
            || mode_after_panic(mode(), RebootMode::Undefined) != RebootMode::Warm
        {
            return Err("a panic restarts with panic_reboot_mode only when it is set");
        }
        __reset_for_test();
        reboot_setup("s0,smp0x0,cold,pci,x");
        if cpu() != 0 || mode() != RebootMode::Cold || reboot_type() != BOOT_CF9_FORCE {
            return Err("reboot=s0,smp0x0,cold,pci misparsed");
        }
        reboot_setup("s99999");
        if cpu() != 0 {
            return Err("an impossible reboot CPU was taken");
        }
        __reset_for_test();
        apply_cmdline("quiet reboot=h reboot=e");
        apply_cmdline("reboot=w");
        if mode() != RebootMode::Hard || reboot_type() != BOOT_EFI {
            return Err("reboot= tokens were not applied once, in order");
        }
        if store_mode(b"softly\n").is_err() || mode() != RebootMode::Soft {
            return Err("mode_store is not a prefix match");
        }
        if store_mode(b"undefined") != Err(StoreError::Invalid)
            || store_type(b"bios").is_err()
            || type_name(reboot_type()) != "bios"
            || type_name(BOOT_CF9_SAFE) != "undefined"
            || store_type(b"pc") != Err(StoreError::Invalid)
        {
            return Err("type_store / type_show differ from Linux");
        }
        if set_cpu(num_possible_cpus()) != Err(StoreError::Range) || set_cpu(0).is_err() {
            return Err("cpu_store range check differs");
        }
        Ok(())
    })();
    MODE.store(saved.0, Ordering::Release);
    PANIC_MODE.store(saved.1, Ordering::Release);
    TYPE.store(saved.2, Ordering::Release);
    FORCE.store(saved.3, Ordering::Release);
    CPU.store(saved.4, Ordering::Release);
    DEFAULT.store(saved.5, Ordering::Release);
    CMDLINE_APPLIED.store(saved.6, Ordering::Release);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!("power/reboot", smoke_power_reboot_setup);
