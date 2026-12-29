"""TEMPORARY: instructions per timer tick. tick.py KERNEL INITRD "APPEND" SHIFT[,SHIFT...] [SYMBOLS]
With -icount each instruction takes 2^SHIFT ns of the guest's time, so the numbers do not depend on the host."""
import bisect, collections, os, re, select, socket, subprocess, sys, time
import os as _o
kernel, initrd, append, shifts = sys.argv[1:5]
MON = _o.environ.get("MON", "/tmp/mon1"); CPU, TCG = _o.environ.get("CPU", "max"), _o.environ.get("TCG", "tcg")
syms = []
if len(sys.argv) > 5:
    for line in subprocess.run(["nm", "-C", "--defined-only", sys.argv[5]], capture_output=True, text=True).stdout.splitlines():
        a, k, n = line.split(" ", 2)
        if k in "tT": syms.append((int(a, 16), re.sub(r"::h[0-9a-f]{16}$", "", n)))
    syms.sort(); print("symbols", len(syms))
addrs = [a for a, _ in syms]
def name(a):
    i = bisect.bisect_right(addrs, a) - 1
    return syms[i][1] if i >= 0 and a >= 0xffffffff80000000 else "?"
for shift in shifts.split(","):
    if os.path.exists(MON): os.unlink(MON)
    q = subprocess.Popen(["qemu-system-x86_64", "-display", "none", "-chardev", "stdio,id=t", "-device", "isa-serial,chardev=t", "-monitor", f"unix:{MON},server,nowait",
        "-no-reboot", "-M", "pc", "-m", "1024M", "-cpu", CPU, "-accel", TCG, "-icount", f"shift={shift},sleep=off", "-nic", "none", "-kernel", kernel, "-initrd", initrd, "-append", append],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    log = b""
    def until(pattern, limit):
        global log
        start, end = len(log), time.monotonic() + limit
        while time.monotonic() < end:
            if select.select([q.stdout], [], [], 0.2)[0]:
                data = os.read(q.stdout.fileno(), 65536)
                if not data: return None
                log += data
            m = re.search(pattern, log[start:])
            if m: return m
        return None
    def send(t): q.stdin.write(t.encode()); q.stdin.flush()
    label = f"### shift {shift} ({1000 / 2 ** int(shift):.1f} MIPS):"
    t = time.monotonic()
    if not until(rb"narf \S+ # ", 240): print(label, "no prompt; last:", log[-300:]); q.kill(); continue
    print(label, f"prompt after {time.monotonic() - t:.0f} s of the host", flush=True)
    s = socket.socket(socket.AF_UNIX); s.connect(MON); s.settimeout(3)
    def mon(c):
        s.sendall(c.encode() + b"\n"); out = b""
        while out.count(b"(qemu) ") < 1 or not out.rstrip().endswith(b"(qemu)"): out += s.recv(65536)
        return out.decode(errors="replace")
    time.sleep(0.3); s.recv(65536)
    def uptime():
        send("read a b </proc/uptime; echo U=$a=\n"); return float(until(rb"U=([0-9.]+)=", 60)[1])
    until(rb"\x00", 1)
    result = []
    a = uptime(); send("i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done; echo L-$i\n")
    if not until(rb"L-20000", 60): print(label, "the loop does not end"); q.kill(); continue
    b = uptime(); spent = b - a
    print(label, f"20000 loops take {spent:.2f} s of the guest, {spent * 1e3 / 2 ** int(shift):.0f} M instructions", flush=True)
    a = time.monotonic(); send("sleep 1; echo S-$((1+1))\n"); print(label, "sleep 1", bool(until(rb"S-2", 60)), f"{time.monotonic() - a:.1f} s of the host", flush=True)
    if syms:
        send("while :; do :; done &\n"); time.sleep(1)
        leaf, inside, kernel_n, n = collections.Counter(), collections.Counter(), 0, 0
        end = time.monotonic() + 240
        while time.monotonic() < end and n < 4000:
            mon("stop"); r = mon("info registers"); n += 1
            rip = int(re.search(r"RIP=([0-9a-f]+)", r)[1], 16); rbp = int(re.search(r"RBP=([0-9a-f]+)", r)[1], 16)
            if int(re.search(r"CPL=(\d)", r)[1]) == 0:
                kernel_n += 1; seen = {name(rip)}; leaf[name(rip)] += 1
                for _ in range(24):
                    if rbp < 0xffff800000000000 or rbp & 7: break
                    m = re.search(r": (0x[0-9a-f]+) (0x[0-9a-f]+)", mon(f"x /2gx 0x{rbp:x}"))
                    if not m: break
                    nxt, ret = int(m[1], 16), int(m[2], 16); seen.add(name(ret))
                    if nxt <= rbp: break
                    rbp = nxt
                inside.update(seen)
            mon("cont"); time.sleep(0.003)
        print(label, f"busy loop: {n} samples, {100 * kernel_n / n:.0f} % in the kernel")
        for title, c in (("self", leaf), ("with callees", inside)):
            print("  --", title)
            for f, k in c.most_common(60): print(f"  {100 * k / n:5.1f} %  {f[-130:]}")
    q.kill(); q.wait()
