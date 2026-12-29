import bisect, gdb, os, re, subprocess
syms = []
for line in subprocess.run(["nm", "-C", "--defined-only", "k/narf-frame"], capture_output=True, text=True).stdout.splitlines():
    a, k, n = line.split(" ", 2)
    if k in "tT": syms.append((int(a, 16), n))
syms.sort(); addrs = [a for a, _ in syms]
def name(a):
    i = bisect.bisect_right(addrs, a) - 1
    n = re.sub(r"::h[0-9a-f]{16}$", "", syms[i][1]) if i >= 0 else "?"
    return n[-90:] + "+%x" % (a - syms[i][0])
inf = None
def u64(a): return int.from_bytes(gdb.selected_inferior().read_memory(a, 8).tobytes(), "little")
def reg(r): return int(gdb.parse_and_eval("(unsigned long)$" + r)) & (2**64 - 1)
def chain(n):
    out = []
    try:
        out.append(name(u64(reg("rsp")))); bp = reg("rbp")
        for _ in range(n):
            out.append(name(u64(bp + 8))); bp = u64(bp)
    except Exception as e: pass
    return out
PATTERNS = {r"stackful::yield_current_stackful$": ("PARK", 9), r"narf_scheduler::enter_idle_state$": ("IDLE", 1), r"narf_power_core::executor::enter_idle$": ("HALT", 1),
            r"hrtimer::hrtimer_interrupt$": ("TICKIRQ", 0), r"narf_scheduler::block_on_inner": ("BRIDGE", 7), r"narf_scheduler::bridge_idle_wait$": ("BRIDGE-IDLE", 7),
            r"hrtimer::SleepHandle::arm$": ("ARM", 7), r"narf_time::timer::(mod_timer|add_timer|Timer::arm)": ("WHEEL", 6),
            r"handlers::sys_(fork|clone|execve|exit_group|wait4|rt_sigsuspend|read|pause|vfork)::sys_\w+$": ("SYS", 0)}
class B(gdb.Breakpoint):
    def __init__(self, a, tag, depth, n): super().__init__("*%d" % a, internal=True); self.tag, self.depth, self.n = tag, depth, n
    def stop(self):
        t = ""
        out.write("%s %s%s\n" % (self.tag, self.n[-60:], "".join("\n      < " + c for c in chain(self.depth)))); out.flush(); return False
out = open("trace.txt", "w")
gdb.execute("set architecture i386:x86-64"); gdb.execute("set pagination off"); gdb.execute("target remote :1234")
count = 0
for a, n in syms:
    n = re.sub(r"::h[0-9a-f]{16}$", "", n)
    for p, (tag, depth) in PATTERNS.items():
        if re.search(p, n): B(a, tag, depth, n); count += 1
out.write("breakpoints %d of %d symbols\n" % (count, len(syms))); out.flush()
open("gdb-ready", "w").close()
gdb.execute("continue")
