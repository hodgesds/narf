// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - kernel/events/callchain.c (GPL-2.0)
// - include/uapi/asm-generic/bpf_perf_event.h (GPL-2.0)
// - arch/x86/include/asm/ptrace.h (GPL-2.0)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The order and the marks of a chain
// (get_perf_callchain) and the order of the registers in a program's context
// (struct pt_regs, struct user_pt_regs) are adapted from those files.

//! The registers and call chains that a BPF program sees, and those of the
//! samples that it makes.
//!
//! A program asks for them one at a time and while it runs, so nothing is kept:
//! each question walks the stack again. Everything here is for any context, an
//! NMI too.

use super::*;
use narf_bpf::prog::{PERF_EVENT_CTX_WORDS, PERF_REGS_WORDS};

/// Where the code is that a program was called about.
#[derive(Clone, Copy)]
pub(in crate::perf_event) enum Place<'a> {
    /// What the interrupt or trap being handled interrupted.
    Interrupted,
    /// The scheduler, with the registers that [`Self::Interrupted`] is about, while
    /// it changes tasks. Whose user mode is in place depends on how far it is, so
    /// that is not looked at.
    Switch,
    /// The code that runs, from a frame on.
    Running(Site),
    /// The task that has just left this CPU, from this address, and what was
    /// kept of it.
    Left(u64, Option<&'a TraceContext>),
}

/// The registers of the running task's user mode, below what `state` interrupted
/// (`perf_get_regs_user`).
fn user_regs(state: &InterruptedUserState) -> Option<InterruptedUserState> {
    if state.user {
        Some(*state)
    } else {
        crate::user_task::interrupted_task_user_regs(state.sp)
    }
}

/// `perf_callchain_user` of the running task, whose registers are `user`.
fn user_chain(user: &InterruptedUserState, max: u32, each: &mut dyn FnMut(u32, u64)) -> u32 {
    if max == 0 {
        return 0;
    }
    let space = narf_scheduler::try_current_address_space();
    let mut reader = space.as_deref().and_then(AddressSpace::nofault_reader);
    let mut count = 0;
    walk_user(
        user,
        &mut |at, frame| {
            reader
                .as_mut()
                .is_some_and(|reader| reader.read(at, frame) == frame.len())
        },
        &mut |address| {
            each(count, address);
            count += 1;
            count < max
        },
    );
    count
}

/// Pass `each` the first `max` of `addresses`.
fn kept_chain(addresses: &[u64], max: u32, each: &mut dyn FnMut(u32, u64)) -> u32 {
    let mut count = 0;
    for &address in addresses.iter().take(max as usize) {
        each(count, address);
        count += 1;
    }
    count
}

impl Place<'_> {
    /// `perf_instruction_pointer`.
    pub(in crate::perf_event) fn ip(self) -> u64 {
        match self {
            Self::Interrupted | Self::Switch => narf_interrupts::interrupted_ip(),
            Self::Running(site) => site.ip(),
            Self::Left(ip, _) => ip,
        }
    }

    /// `user_mode(regs)`.
    pub(in crate::perf_event) fn user_mode(self) -> bool {
        matches!(self, Self::Interrupted)
            && narf_interrupts::interrupted_state().is_some_and(|state| state.user)
    }

    /// Whether the registers of the task's user mode are known, if it has one.
    pub(in crate::perf_event) fn knows_user(self) -> bool {
        match self {
            Self::Interrupted | Self::Running(_) => true,
            Self::Switch => false,
            Self::Left(_, context) => context.is_some_and(|context| context.has_user),
        }
    }

    /// The kernel's part of `get_perf_callchain`, without a mark: `each` gets the
    /// index and the address of up to `max` entries. Returns how many.
    pub(in crate::perf_event) fn kernel_chain(
        self,
        max: u32,
        each: &mut dyn FnMut(u32, u64),
    ) -> u32 {
        if max == 0 {
            return 0;
        }
        let mut count = 0;
        let mut visit = |address| {
            each(count, address);
            count += 1;
            count < max
        };
        match self {
            Self::Interrupted | Self::Switch => {
                let state = narf_interrupts::interrupted_state();
                if state.is_some_and(|state| state.user) {
                    return 0;
                }
                let fp = state.map_or(0, |state| frame_pointer(&state));
                let ip = narf_interrupts::interrupted_ip();
                narf_scheduler::unwind::walk_kernel(ip, fp, visit);
            }
            Self::Running(site) => site.walk(visit),
            Self::Left(_, Some(context)) => {
                return kept_chain(&context.frames[..context.kernel_frames], max, each);
            }
            Self::Left(ip, None) => {
                visit(ip);
            }
        }
        count
    }

    /// The user's part, as [`Self::kernel_chain`].
    pub(in crate::perf_event) fn user_chain(self, max: u32, each: &mut dyn FnMut(u32, u64)) -> u32 {
        let user = match self {
            Self::Interrupted => {
                narf_interrupts::interrupted_state().and_then(|state| user_regs(&state))
            }
            Self::Running(site) => running_user_regs(site.frame),
            Self::Left(_, Some(context)) => {
                let addresses = &context.frames[context.kernel_frames..][..context.user_frames];
                return kept_chain(addresses, max, each);
            }
            Self::Left(_, None) | Self::Switch => None,
        };
        user.map_or(0, |user| user_chain(&user, max, each))
    }

    /// The cookie of the user's part of a sample of an event with `attr`, if the
    /// sample is to have that later (`unwind_deferred_request`), else 0.
    fn deferred_cookie(self, attr: &PerfEventAttr) -> u64 {
        let needs = Needs::of(attr);
        let has_user = || {
            matches!(self, Self::Interrupted)
                && narf_interrupts::interrupted_state()
                    .is_some_and(|state| user_regs(&state).is_some())
        };
        if needs.deferred_frames != 0 && has_user() {
            needs.request_deferred()
        } else {
            0
        }
    }

    /// `perf_callchain` for an event with `attr`: up to `max` entries, each part
    /// after its mark. That is what the event's sample has too, so with
    /// `defer_callchain` it has a cookie and no addresses of the user.
    pub(in crate::perf_event) fn sample_chain(
        self,
        attr: &PerfEventAttr,
        max: u32,
        each: &mut dyn FnMut(u32, u64),
    ) -> u32 {
        // The marks do not count for `sample_max_stack`.
        let limit = u32::from(attr.sample_max_stack);
        let mut index = 0;
        let mut put = |entry| {
            if index < max {
                each(index, entry);
            }
            index += 1;
        };
        let mut addresses = 0;
        for (exclusion, mark) in [
            (PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_KERNEL, PERF_CONTEXT_KERNEL),
            (PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_USER, PERF_CONTEXT_USER),
        ] {
            if attr.flags & exclusion != 0 {
                continue;
            }
            if mark == PERF_CONTEXT_USER {
                // get_perf_callchain: "Foretell the coming of
                // PERF_RECORD_CALLCHAIN_DEFERRED".
                let cookie = self.deferred_cookie(attr);
                if cookie != 0 {
                    put(PERF_CONTEXT_USER_DEFERRED);
                    put(cookie);
                    continue;
                }
            }
            let mut visit = |at: u32, address: u64| {
                if at == 0 {
                    put(mark);
                }
                put(address);
            };
            addresses += if mark == PERF_CONTEXT_KERNEL {
                self.kernel_chain(limit - addresses, &mut visit)
            } else {
                self.user_chain(limit - addresses, &mut visit)
            };
        }
        index.min(max)
    }

    /// `perf_prepare_sample`: fill in what `needs` asks for of this place, except
    /// for [`Self::Left`], and return what an event with `needs` samples.
    pub(in crate::perf_event) fn share<'b>(
        &'b self,
        here: Option<&'b mut TraceContext>,
        needs: Needs,
    ) -> Share<'b> {
        if !needs.any() {
            return Share::EMPTY;
        }
        match (self, here) {
            (Self::Left(_, Some(context)), _) => context.share(needs),
            (Self::Running(site), Some(here)) => {
                here.capture(needs, *site, site.ip(), false);
                here.share(needs)
            }
            (Self::Interrupted | Self::Switch, Some(here)) => {
                if here.capture_interrupted(needs, self.knows_user()) {
                    here.share(needs)
                } else {
                    Share::EMPTY
                }
            }
            _ => Share::EMPTY,
        }
    }
}

impl TraceContext {
    /// [`TraceContext::capture`] of what the interrupt or trap being handled
    /// interrupted, of the task's user mode only if `with_user`. `false` if that is
    /// not known.
    fn capture_interrupted(&mut self, needs: Needs, with_user: bool) -> bool {
        self.kernel_frames = 0;
        self.user_frames = 0;
        self.dump_bytes = 0;
        self.cookie = 0;
        self.has_user = false;
        let Some(state) = narf_interrupts::interrupted_state() else {
            return false;
        };
        self.interrupted = state;
        if let Some(user) = with_user.then(|| user_regs(&state)).flatten() {
            self.user = user;
            self.has_user = true;
        }
        let limit = u32::from(needs.kernel_frames).min(RECORD_FRAMES as u32);
        let frames = &mut self.frames;
        let count = Place::Interrupted.kernel_chain(limit, &mut |index, address| {
            frames[index as usize] = address;
        });
        self.kernel_frames = count as usize;
        self.capture_user(needs);
        true
    }
}

/// `struct bpf_perf_event_data` of an overflow in the interrupt or trap being
/// handled. `ip`: the exact address of the instruction, if the PMU told.
pub(in crate::perf_event) fn program_context(
    ip: Option<u64>,
    period: u64,
    addr: u64,
) -> [u64; PERF_EVENT_CTX_WORDS] {
    let mut words = [0; PERF_EVENT_CTX_WORDS];
    let (regs, tail) = words.split_at_mut(PERF_REGS_WORDS);
    if let Some(mut state) = narf_interrupts::interrupted_state() {
        if let Some(ip) = ip {
            state.ip = ip;
        }
        write_regs(regs, &state);
    } else {
        #[cfg(target_arch = "x86_64")]
        const IP: usize = 16;
        #[cfg(target_arch = "aarch64")]
        const IP: usize = 32;
        regs[IP] = ip.unwrap_or_else(narf_interrupts::interrupted_ip);
    }
    tail[0] = period;
    tail[1] = addr;
    words
}

/// `bpf_user_pt_regs_t` of `state`.
fn write_regs(to: &mut [u64], state: &InterruptedUserState) {
    let regs = &state.regs;
    #[cfg(target_arch = "x86_64")]
    {
        // r15 down to r12, bp, bx, r11 down to r8, ax, cx, dx, si, di, orig_ax,
        // ip, cs, flags, sp, ss.
        const ORDER: [usize; 15] = [19, 18, 17, 16, 6, 1, 15, 14, 13, 12, 0, 2, 3, 4, 5];
        for (to, from) in to.iter_mut().zip(ORDER) {
            *to = regs[from];
        }
        // No system call is what an interrupt has here.
        to[15] = u64::MAX;
        to[16] = state.ip;
        to[17] = regs[10];
        to[18] = regs[9];
        to[19] = regs[7];
        to[20] = regs[11];
    }
    #[cfg(target_arch = "aarch64")]
    {
        to.copy_from_slice(regs);
        to[32] = state.ip;
    }
}
