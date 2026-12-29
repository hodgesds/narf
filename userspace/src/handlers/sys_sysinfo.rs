// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `sysinfo(struct sysinfo*)`: the uptime (CLOCK_BOOTTIME as the caller's time
/// namespace has it), the load averages, the RAM totals (from the frame
/// allocator) and the swap totals. The high-memory fields stay zero; mem_unit is
/// 1 (bytes).
pub(crate) fn sys_sysinfo(ctx: &mut dyn TrapContext) {
    let buf = ctx.args().arg0;
    if buf == 0 {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    // `ktime_get_boottime_ts64(&tp); timens_add_boottime(&tp);
    // info->uptime = tp.tv_sec + (tp.tv_nsec ? 1 : 0);`
    let (secs, nanos) = crate::time_ns::timespec_of(crate::time_ns::shifted(
        narf_scheduler::narf_time::hrtimer::ClockId::Boottime,
        narf_scheduler::narf_time::boottime_ns(),
    ));
    let uptime_secs = secs + i64::from(nanos != 0);
    let stats = narf_memory::frame_stats();
    let total_bytes = (stats.total as u64).saturating_mul(4096);
    let free_bytes = (stats.free as u64).saturating_mul(4096);
    // struct sysinfo (LP64): uptime@0, loads@8/16/24, totalram@32,
    // freeram@40, sharedram@48, bufferram@56, totalswap@64, freeswap@72,
    // procs@80(u16), totalhigh@88, freehigh@96, mem_unit@104(u32). 112
    // bytes covers through mem_unit; the remaining __reserved stays as
    // the caller left it.
    let mut si = [0u8; 112];
    si[0..8].copy_from_slice(&uptime_secs.to_ne_bytes());
    // loads[3]: the averages /proc/loadavg renders, in the SI_LOAD_SHIFT=16
    // fixed point (Linux `get_avenrun(info->loads, 0, SI_LOAD_SHIFT -
    // FSHIFT)`) — busybox uptime reads sysinfo(2), not the proc file.
    {
        const SI_LOAD_SHIFT: u32 = 16;
        let loads = narf_scheduler::loadavg::get_avenrun(
            0,
            SI_LOAD_SHIFT - narf_scheduler::loadavg::FSHIFT,
        );
        for (i, load) in loads.iter().enumerate() {
            si[8 + 8 * i..16 + 8 * i].copy_from_slice(&load.to_ne_bytes());
        }
    }
    si[32..40].copy_from_slice(&total_bytes.to_ne_bytes());
    si[40..48].copy_from_slice(&free_bytes.to_ne_bytes());
    let shmem = narf_memory::vmstat::node_pages(None, narf_memory::vmstat::NodeItem::Shmem);
    si[48..56].copy_from_slice(&(shmem * 4096).to_ne_bytes());
    let (total_swap, free_swap) = narf_filesystem::swapfile::totals();
    si[64..72].copy_from_slice(&(total_swap * 4096).to_ne_bytes());
    si[72..80].copy_from_slice(&(free_swap * 4096).to_ne_bytes());
    let procs = narf_scheduler::all_task_ids().len().min(u16::MAX as usize) as u16;
    si[80..82].copy_from_slice(&procs.to_ne_bytes()); // procs
    si[104..108].copy_from_slice(&1u32.to_ne_bytes()); // mem_unit = 1 byte
                                                       // SAFETY: `buf` is the user `struct sysinfo*` (non-zero); copy_to_user
                                                       // range-validates the 112-byte write.
    if unsafe { copy_to_user(buf, &si) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    ctx.set_return(SyscallReturn::ok(0));
}
