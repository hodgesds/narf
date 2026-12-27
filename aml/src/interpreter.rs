// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference: drivers/acpi/acpica/exutils.c (acpi_ex_enter_interpreter,
// acpi_ex_exit_interpreter), evregion.c (acpi_ev_address_space_dispatch) and
// dsmethod.c (acpi_ds_begin_method_execution, acpi_ds_terminate_control_method,
// acpi_ds_auto_serialize_method, acpi_ds_detect_named_opcodes).
// Linux kernel credits: see LICENSES.md.

//! One AML method at a time, and one caller at a time in a Serialized method.
//!
//! **The interpreter lock.** ACPICA evaluates AML under `ACPI_MTX_INTERPRETER`
//! and firmware is written for that: two methods never interleave between two
//! of their steps, except where one waits. [`enter`] takes the lock for an
//! evaluation. [`unlocked`] gives it up while the method sleeps, waits for a
//! Mutex, an Event or a method mutex, or calls a region handler that is not
//! one of ACPICA's own (EC, GPIO, serial buses, IPMI, PCC), and takes it back
//! afterwards. A nested evaluation by the owner, from inside such a handler or
//! from a helper of the evaluator, does not wait for itself.
//!
//! **Waiting.** A task on its own stack sleeps until the owner is done. A
//! plain kernel task is polled on the executor's stack, and boot code has no
//! task: they spin. Because of them the owner keeps its CPU: it is not
//! preempted and polls no other task on its stack, as the holder of the EC
//! mutex ([`crate::ec_gate`]). It takes interrupts. No wait is longer than
//! [`WAIT_MS`].
//!
//! **Serialized methods.** [`begin_method`] is the mutex ACPICA gives a method
//! declared Serialized, or one that creates named objects, which two callers
//! cannot do at once. It is held across the waits of the method, unlike the
//! interpreter lock.
//!
//! Task context only: an interrupt handler evaluates no AML.
//!
//! **Domain position (#4011 S4): AML runs in its caller's domain,
//! and its platform callers run in FRAME — deliberately, for now.**
//! The 16-key budget is full (DRIVER_0..4, BPF, FRAME_TCB) and
//! ACPI/platform/thermal has no assigned key, so there is no domain
//! to declare the SCI drain, the thermal monitor, or any other AML
//! dispatch in. Declaring one of the driver domains would also be
//! wrong on the audit, not just unassigned: evaluation allocates
//! namespace `Name` values, method locals and result packages that
//! escape to callers in every other domain and in syscall context
//! (tagged with the evaluating domain, they would fault those
//! consumers and charge its quota); operation-region handlers
//! (EC, GPIO, SMBus, IPMI, PCC) and `Notify` handlers call back
//! into drivers that own other domains; and thermal/notify paths
//! reach passive cooling, fans and orderly shutdown. Stack depth
//! is not the blocker — the method/nesting budgets in `lib.rs`
//! bound recursion, the owner already runs preemption-pinned with
//! the interpreter held and releases it to sleep, and a stackful
//! declared scope can span those sleeps — the blockers are the key
//! assignment and the escaping allocations. Until both are settled
//! (a key for ACPI, and namespace/result allocation on a shared
//! seam with region/notify handlers nesting their own scopes), a
//! scoped driver task must not evaluate AML expecting isolation:
//! it would tag AML's objects with its own domain. Neutralising
//! evaluation to FRAME instead is not done either: it would widen
//! a module caller's rights through the AML kabi export, which is
//! a design call, not a declaration.

use alloc::{string::String, vec::Vec};

use narf_lib::readiness::WaitQueue;
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::sleep_pumps::{block_nested, NestedBlock};
use narf_scheduler::{preempt_disable, PreemptGuard};

use crate::sync::{self, ExecutionOwner};
use crate::AmlError;

/// Longest wait for the interpreter or a method mutex. ACPICA waits without
/// a limit, but ends a method that loops for `ACPI_MAX_LOOP_TIMEOUT`, 30 s.
pub(crate) const WAIT_MS: u64 = 30_000;

/// Keeps the owner on its CPU. Dropped in this order.
#[derive(Debug)]
struct OnCpu {
    _nested: NestedBlock,
    _preempt: PreemptGuard,
}

// SAFETY: `PreemptGuard` is not `Send` because it has to be dropped on the CPU
// that took it. It is only moved into and out of `INTERPRETER` by the owner,
// which cannot change its CPU in between: this guard is what keeps it there.
unsafe impl Send for OnCpu {}

#[derive(Debug)]
struct Interpreter {
    owner: Option<ExecutionOwner>,
    depth: u32,
    on_cpu: Option<OnCpu>,
}

/// ACPICA's `ACPI_MTX_INTERPRETER`.
static INTERPRETER: IrqSafeSpinLock<Interpreter> = IrqSafeSpinLock::new(Interpreter {
    owner: None,
    depth: 0,
    on_cpu: None,
});
/// Tasks asleep until the interpreter is free.
static WAITERS: WaitQueue = WaitQueue::new();
/// [`WAITERS`]' only event.
const FREE: u32 = 1;

/// One level of the held lock; dropping the outermost frees it. Not `Send`:
/// an evaluation is synchronous and stays with its task.
#[derive(Debug)]
pub(crate) struct Entered {
    owner: ExecutionOwner,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl Drop for Entered {
    fn drop(&mut self) {
        leave(self.owner, 1);
    }
}

fn try_enter(owner: ExecutionOwner, depth: u32) -> bool {
    // Both before the attempt, so that there is no moment in which the lock
    // is ours and the CPU is not. The preempt guard is first: the nested
    // block is counted on the CPU that takes it.
    let preempt = preempt_disable();
    let nested = block_nested();
    let mut interpreter = INTERPRETER.lock();
    match interpreter.owner {
        None => {
            interpreter.owner = Some(owner);
            interpreter.depth = depth;
            interpreter.on_cpu = Some(OnCpu {
                _nested: nested,
                _preempt: preempt,
            });
            true
        }
        Some(current) if current == owner => {
            interpreter.depth = interpreter.depth.saturating_add(depth);
            true
        }
        Some(_) => false,
    }
}

/// Give up `levels` levels of `owner`'s hold; the last one frees the lock.
/// Returns how many it had. Nothing happens to somebody else's hold.
fn leave(owner: ExecutionOwner, levels: u32) -> u32 {
    let (had, on_cpu) = {
        let mut interpreter = INTERPRETER.lock();
        if interpreter.owner != Some(owner) {
            return 0;
        }
        let had = interpreter.depth;
        interpreter.depth = had.saturating_sub(levels);
        if interpreter.depth != 0 {
            return had;
        }
        interpreter.owner = None;
        (had, interpreter.on_cpu.take())
    };
    drop(on_cpu);
    WAITERS.wake(FREE);
    had
}

/// Take the lock for `owner` at `depth` levels, waiting until it is free.
fn wait_to_enter(owner: ExecutionOwner, depth: u32) -> Result<(), AmlError> {
    wait_to_enter_until(owner, depth, narf_time::Deadline::after_ms(WAIT_MS))
}

fn wait_to_enter_until(
    owner: ExecutionOwner,
    depth: u32,
    deadline: narf_time::Deadline,
) -> Result<(), AmlError> {
    if try_enter(owner, depth) {
        return Ok(());
    }
    while sync::sleep_on(&WAITERS, FREE, deadline, || {
        INTERPRETER.lock().owner.is_none()
    }) {
        if try_enter(owner, depth) {
            return Ok(());
        }
        if deadline.expired() {
            return Err(AmlError::InterpreterTimeout);
        }
    }
    // The owner runs on another CPU: it never leaves its own with the lock.
    let mut spins = 0u32;
    let entered = narf_scheduler::responsive_spin_until(
        || {
            // A caller with interrupts masked takes no shootdown IPI.
            if spins & 0xFF == 0 {
                narf_lib::sync::service_masked_spin();
            }
            spins = spins.wrapping_add(1);
            try_enter(owner, depth)
        },
        deadline,
    );
    if entered {
        Ok(())
    } else {
        Err(AmlError::InterpreterTimeout)
    }
}

/// `acpi_ex_enter_interpreter`: wait until no other task evaluates AML.
pub(crate) fn enter() -> Result<Entered, AmlError> {
    let owner = sync::execution_owner();
    wait_to_enter(owner, 1)?;
    Ok(Entered {
        owner,
        _not_send: core::marker::PhantomData,
    })
}

/// Run `f`, which may sleep or evaluate AML itself, with the interpreter
/// released: `acpi_ex_exit_interpreter` / `acpi_ex_enter_interpreter` around
/// it. A caller that does not hold the interpreter just runs `f`.
pub(crate) fn unlocked<R>(f: impl FnOnce() -> R) -> Result<R, AmlError> {
    let owner = sync::execution_owner();
    let levels = leave(owner, u32::MAX);
    let result = f();
    if levels != 0 {
        wait_to_enter(owner, levels)?;
    }
    Ok(result)
}

/// Whether the caller holds the interpreter.
#[cfg(feature = "kernel-test")]
fn entered() -> bool {
    INTERPRETER.lock().owner == Some(sync::execution_owner())
}

// ── Serialized methods ──────────────────────────────────────────────────────

/// `MethodFlags` bit 3, SerializeFlag (ACPI 6.5 §20.2.5.2).
const SERIALIZED: u8 = 1 << 3;

/// A method mutex that is held (`method_desc->method.mutex`).
#[derive(Debug)]
struct HeldMethod {
    path: String,
    owner: ExecutionOwner,
    /// `acquisition_depth`: the owner's recursive calls.
    depth: u32,
    /// `original_sync_level`: the owner's level before the method.
    outer_level: u8,
    /// The CPU of an owner without a stack of its own.
    polled_on: Option<usize>,
}

static METHODS: IrqSafeSpinLock<Vec<HeldMethod>> = IrqSafeSpinLock::new(Vec::new());

/// How an attempt to take a method mutex ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Attempt {
    /// Taken, not held before.
    First,
    /// A recursive call of the owner.
    Again,
    /// Held by a task suspended below this one on the same stack.
    Below,
}

/// A running method. Dropping it gives its mutex back.
#[derive(Debug)]
pub(crate) struct MethodRun<'a> {
    path: &'a str,
    /// Whose mutex this call holds a level of.
    owner: Option<ExecutionOwner>,
}

impl Drop for MethodRun<'_> {
    fn drop(&mut self) {
        // acpi_ds_terminate_control_method
        let Some(owner) = self.owner else {
            return;
        };
        let outer_level = {
            let mut methods = METHODS.lock();
            let Some(index) = methods.iter().position(|m| m.path == self.path) else {
                return;
            };
            let held = &mut methods[index];
            if held.owner != owner {
                return;
            }
            held.depth -= 1;
            if held.depth != 0 {
                return;
            }
            let outer_level = held.outer_level;
            methods.swap_remove(index);
            outer_level
        };
        sync::set_sync_level(outer_level);
        sync::released();
    }
}

fn try_begin(
    path: &str,
    owner: ExecutionOwner,
    outer_level: u8,
    polled_on: Option<usize>,
) -> Option<Attempt> {
    let mut methods = METHODS.lock();
    let Some(held) = methods.iter_mut().find(|m| m.path == path) else {
        methods.push(HeldMethod {
            path: String::from(path),
            owner,
            depth: 1,
            outer_level,
            polled_on,
        });
        return Some(Attempt::First);
    };
    if held.owner == owner {
        held.depth = held.depth.saturating_add(1);
        return Some(Attempt::Again);
    }
    (polled_on.is_some() && held.polled_on == polled_on).then_some(Attempt::Below)
}

/// `acpi_ds_begin_method_execution`: take the mutex of the method at `path`
/// if it is Serialized or creates named objects. `nested` says that a method
/// calls it, not the kernel.
///
/// The caller's sync level must not be above the method's, unless the method
/// is serialized only because of the objects it creates
/// (`ACPI_METHOD_IGNORE_SYNC_LEVEL`).
///
/// A plain task or boot code whose wait polls other tasks has them on its own
/// stack. One of those that wants a method the lower one is in would wait for
/// ever; it is let in, as every caller was before there was a method mutex.
/// Tasks with a stack of their own, and Linux's threads, do not have this.
pub(crate) fn begin_method<'a>(
    path: &'a str,
    flags: u8,
    body: &[u8],
    nested: bool,
) -> Result<MethodRun<'a>, AmlError> {
    let declared = flags & SERIALIZED != 0;
    let level = if declared { flags >> 4 } else { 0 };
    if !declared && !creates_names(body) {
        return Ok(MethodRun { path, owner: None });
    }
    let current = sync::sync_level();
    if nested && declared && current > level {
        return Err(AmlError::MutexOrder);
    }
    let owner = sync::execution_owner();
    let polled_on = narf_scheduler::stackful::current_stackful_waker()
        .is_none()
        .then(narf_lib::percpu::current_cpu);
    let mut attempt = None;
    // Made with the claim, so that it is given back when the wait fails after
    // it: the caller may not get the interpreter again.
    let mut run = None;
    sync::wait_until(u16::MAX, narf_time::Deadline::after_ms(WAIT_MS), || {
        attempt = try_begin(path, owner, current, polled_on);
        run = attempt.map(|how| MethodRun {
            path,
            owner: (how != Attempt::Below).then_some(owner),
        });
        Ok(run.is_some())
    })?;
    let run = run.ok_or(AmlError::ExecutionLimit)?;
    if attempt == Some(Attempt::Below) {
        return Ok(run);
    }
    // A thread starts at the level of the method it was created for
    // (acpi_ps_parse_aml); a recursive call changes nothing.
    if declared && (attempt == Some(Attempt::First) || !nested) {
        sync::set_sync_level(level);
    }
    Ok(run)
}

/// `acpi_ds_auto_serialize_method`: whether the body holds an operator that
/// creates a named object. A body that cannot be read to the end is taken for
/// one that does not, as ACPICA leaves a method alone that it fails to parse.
fn creates_names(body: &[u8]) -> bool {
    find_named_opcode(body).unwrap_or(false)
}

/// Walk the opcodes of `body` without evaluating anything. Operands are terms
/// themselves, so one pass over the bytes visits every operator; only inline
/// data has to be stepped over.
fn find_named_opcode(body: &[u8]) -> Option<bool> {
    let mut at = 0usize;
    while let Some(&op) = body.get(at) {
        at += 1;
        match op {
            // Alias, Name, Scope, Method, External, CreateXxxField.
            0x06 | 0x08 | 0x10 | 0x14 | 0x15 | 0x8A..=0x8D | 0x8F => return Some(true),
            // Byte, Word, DWord and QWord constants, String.
            0x0A => at += 1,
            0x0B => at += 2,
            0x0C => at += 4,
            0x0E => at += 8,
            0x0D => at += body.get(at..)?.iter().position(|byte| *byte == 0)? + 1,
            // Buffer: its size and its bytes.
            0x11 => at = package(body, at)?.1,
            // Package: NumElements, then terms.
            0x12 => at = package(body, at)?.0 + 1,
            // VarPackage, If, Else, While: terms.
            0x13 | 0xA0..=0xA2 => at = package(body, at)?.0,
            // DualNamePrefix, MultiNamePrefix, a single NameSeg.
            0x2E => at += 8,
            0x2F => at += 1 + 4 * usize::from(*body.get(at)?),
            b'A'..=b'Z' | b'_' => at += 3,
            0x5B => {
                let extended = *body.get(at)?;
                at += 1;
                match extended {
                    // Mutex, Event, CreateField, OperationRegion, Field,
                    // Device, Processor, PowerResource, ThermalZone,
                    // IndexField, BankField, DataTableRegion.
                    0x01 | 0x02 | 0x13 | 0x80..=0x88 => return Some(true),
                    // Acquire: the timeout follows the object as raw data.
                    0x23 => at = super_name(body, at)? + 2,
                    // Fatal: type and code are raw data.
                    0x32 => at += 5,
                    _ => {}
                }
            }
            // Name prefixes, Locals, Args and operators: one byte.
            _ => {}
        }
    }
    Some(false)
}

/// Decode the PkgLength at `at`: where the contents start and end.
fn package(body: &[u8], at: usize) -> Option<(usize, usize)> {
    let lead = *body.get(at)?;
    let more = usize::from(lead >> 6);
    let mut length = usize::from(if more == 0 { lead & 0x3F } else { lead & 0x0F });
    for index in 0..more {
        length |= usize::from(*body.get(at + 1 + index)?) << (4 + 8 * index);
    }
    let start = at + 1 + more;
    Some((start, (at + length).max(start)))
}

/// Step over the NameString, Local or Arg at `at`.
fn super_name(body: &[u8], mut at: usize) -> Option<usize> {
    while matches!(*body.get(at)?, b'\\' | b'^') {
        at += 1;
    }
    match *body.get(at)? {
        0x2E => Some(at + 9),
        0x2F => Some(at + 2 + 4 * usize::from(*body.get(at + 1)?)),
        b'A'..=b'Z' | b'_' => Some(at + 4),
        0x60..=0x6E => Some(at + 1),
        _ => None,
    }
}

#[cfg(feature = "kernel-test")]
#[path = "interpreter_tests.rs"]
mod tests;
