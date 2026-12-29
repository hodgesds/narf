"""TEMPORARY: the demo's machine in a native QEMU, optionally with the slowed clock. native.py SLOW COUNT [trace]"""
import os, re, select, statistics, subprocess, sys, time
slow, count, trace = int(sys.argv[1]), int(sys.argv[2]), len(sys.argv) > 3
flag = "/tmp/slowflag"
if os.path.exists(flag): os.unlink(flag)
env = dict(os.environ, SLOW=str(slow), SLOW_FILE=flag, LD_PRELOAD="/tmp/slow.so")
q = subprocess.Popen(["qemu-system-x86_64", "-display", "none", "-monitor", "none", "-chardev", "stdio,id=t", "-device", f"isa-serial,chardev=t,baudbase={115200 * slow}",
    "-no-reboot", "-M", "pc", "-m", "1024M", "-cpu", "max", "-accel", "tcg", "-nic", "none", "-kernel", "k/narf-frame.stripped", "-gdb", "tcp::1234",
    "-initrd", "site/initramfs.cpio", "-append", "console=ttyS0 init=/init.sh nokaslr"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
log = b""
def until(pattern, limit):
    global log
    start, end = len(log), time.monotonic() + limit
    while time.monotonic() < end:
        if select.select([q.stdout], [], [], 0.2)[0]:
            data = os.read(q.stdout.fileno(), 65536)
            if not data: break
            log += data
        if re.search(pattern, log[start:]): return True
    return False
def need(pattern, limit):
    if not until(pattern, limit): print("MISSING", pattern, log[-3000:].decode(errors="replace")); q.kill(); raise SystemExit
def send(text): q.stdin.write(text.encode()); q.stdin.flush()
t = time.monotonic()
need(rb"clockevent: selected", 100); open(flag, "w").close(); need(rb"narf / # ", 100)
print(f"### native slow={slow}: prompt after {time.monotonic() - t:.1f} s", flush=True)
time.sleep(2)
if trace:
    g = subprocess.Popen(["gdb", "-q", "-batch", "-nx", "-x", "demo-probe/trace_gdb.py"], stdin=subprocess.DEVNULL, env=dict(os.environ))
    for _ in range(120):
        if os.path.exists("gdb-ready"): break
        time.sleep(1)
    time.sleep(3)
    with open("trace.txt", "a") as f: f.write("==== command\n")
    send("/bin/busybox true; echo E-$((1+1))\n"); print("done", until(rb"E-2", 120)); time.sleep(3)
    q.kill(); time.sleep(1); g.kill(); print(open("trace.txt").read()[:60000]); raise SystemExit
times = []
for i in range(20):
    t = time.monotonic(); send("a"); need(rb"a", 60); times.append((time.monotonic() - t) * 1000); time.sleep(0.1)
print(f"### echo ms median {statistics.median(times):.1f} max {max(times):.1f}", flush=True)
send("\x15"); time.sleep(1)
for command in ("(:)", "ls /bin", "/bin/busybox true", "/bin/busybox ls /bin", "sleep 0.01"):
    times = []
    for i in range(count):
        t = time.monotonic(); send(f"{command}; echo D{i}-$((1+1))\n"); need(rf"D{i}-2".encode(), 60)
        times.append((time.monotonic() - t) * 1000); until(rb"# ", 2)
    times.sort()
    print(f"### {command}: n={count} median {statistics.median(times):.1f} p90 {times[int(len(times) * .9)]:.1f} max {times[-1]:.1f} ms", flush=True)
q.kill()
