"""TEMPORARY: the demo's machine in a native QEMU, optionally with the slowed clock. native.py SLOW COUNT [trace]"""
import os, re, select, statistics, subprocess, sys, time
slow, count, trace = int(sys.argv[1]), int(sys.argv[2]), len(sys.argv) > 3
flag = "/tmp/slowflag"
if os.path.exists(flag): os.unlink(flag)
env = dict(os.environ, SLOW=str(slow), SLOW_FILE=flag, LD_PRELOAD="/tmp/slow.so")
q = subprocess.Popen(["qemu-system-x86_64", "-display", "none", "-monitor", "none", "-chardev", "stdio,id=t", "-device", f"isa-serial,chardev=t,baudbase={115200 * slow}",
    "-no-reboot", "-M", "pc", "-m", "1024M", "-cpu", "max", "-accel", "tcg", "-nic", "none", "-kernel", "k/narf-frame.stripped", "-gdb", "tcp::1234",
    "-initrd", "site/initramfs.cpio", "-gdb", "tcp::1234", "-append", "console=ttyS0 init=/bin/busybox sh /init.sh nokaslr"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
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
if trace and sys.argv[3] == "gdb":
    g = subprocess.Popen(["gdb", "-q", "-batch", "-nx", "-x", "demo-probe/trace_gdb.py"], stdin=subprocess.DEVNULL)
    for _ in range(120):
        if os.path.exists("gdb-ready"): break
        time.sleep(1)
    time.sleep(3)
    with open("trace.txt", "a") as f: f.write("==== command\n")
    send("/bin/busybox true; echo E-$((1+1))\n"); print("done", until(rb"E-2", 150)); time.sleep(3)
    q.kill(); time.sleep(1); g.kill(); print(open("trace.txt").read()[:90000]); raise SystemExit
if trace:
    for n, command in enumerate(["/bin/uname -r | /bin/busybox head -3", "/bin/busybox uname -r | /bin/busybox head -3", "uname -r | /bin/busybox head -3", "/bin/cat /proc/self/cmdline | /bin/busybox head -c 300", "/bin/busybox cat /proc/self/cmdline | /bin/busybox head -c 300",
            "/bin/ls /bin | /bin/busybox head -5", "/bin/busybox ls /bin | /bin/busybox head -5", "cd /bin; ./uname -r | /bin/busybox head -3; cd /", "/bin/busybox ls -l /bin/uname /bin/busybox", "/bin/busybox ln -s /bin/busybox /tmp/uname; /tmp/uname -r | /bin/busybox head -3", "/bin/busybox ln -s busybox /bin/arch; /bin/arch | /bin/busybox head -3",
            "/bin/busybox cp /bin/busybox /tmp/date; /tmp/date | /bin/busybox head -3", "/bin/busybox head -c 80 /bin/uname | /bin/busybox od -c | /bin/busybox head -5", "X=1 /bin/uname -a | /bin/busybox head -3", "/bin/uname -m -r | /bin/busybox head -3", "(exec -a uname /bin/busybox -r) | /bin/busybox head -3", "/bin/busybox cat /proc/mounts"]):
        send(command + f"; echo D{n}-$((1+1))\n"); ok = until(rf"D{n}-2".encode(), 60)
        time.sleep(0.3); until(rb"# $", 1); print(f"@@ {ok}")
    print(log[log.rfind(b"narf / # /bin/uname -r | /bin/busybox head -3; echo D0"):].decode(errors="replace").replace("\0", "<0>")); q.kill(); raise SystemExit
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
