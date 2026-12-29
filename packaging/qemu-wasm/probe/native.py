"""TEMPORARY: the same machine in a native QEMU, optionally with the slowed clock."""
import os, re, select, socket, statistics, subprocess, sys, time
slow, count = int(sys.argv[1]), int(sys.argv[2])
flag = "/tmp/slowflag"
if os.path.exists(flag): os.unlink(flag)
env = dict(os.environ, SLOW=str(slow), SLOW_FILE=flag, LD_PRELOAD="/tmp/slow.so")
q = subprocess.Popen(["qemu-system-x86_64", "-nographic", "-serial", "stdio", "-monitor", "unix:/tmp/mon,server,nowait",
    "-no-reboot", "-M", "pc", "-m", "1024M", "-cpu", "max", "-accel", "tcg", "-nic", "none", "-kernel", "k/narf-frame.stripped",
    "-initrd", "site/initramfs.cpio", "-append", "nokaslr console=ttyS0 init=/bin/busybox -- sh /init.sh"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
log = b""
def until(pattern, limit):
    global log
    start, end = len(log), time.monotonic() + limit
    while time.monotonic() < end:
        if select.select([q.stdout], [], [], 0.2)[0]:
            data = os.read(q.stdout.fileno(), 65536)
            if not data: raise SystemExit("QEMU ended\n" + log[-3000:].decode(errors="replace"))
            log += data
        if re.search(pattern, log[start:]): return True
    return False
def monitor(*commands):
    s = socket.socket(socket.AF_UNIX); s.connect("/tmp/mon"); s.settimeout(1)
    for c in commands:
        s.sendall(c.encode() + b"\n"); time.sleep(0.3)
        try: print(s.recv(65536).decode(errors="replace"), flush=True)
        except TimeoutError: pass
t = time.monotonic()
assert until(rb"clockevent: selected", 300), log[-2000:]
open(flag, "w").close()
assert until(rb"narf / # ", 600), log[-3000:]
print(f"### native slow={slow}: prompt after {time.monotonic() - t:.1f} s", flush=True)
time.sleep(2)
times = []
for i in range(20):
    t = time.monotonic(); q.stdin.write(b"a"); q.stdin.flush(); assert until(rb"a", 60); times.append((time.monotonic() - t) * 1000); time.sleep(0.1)
print(f"### echo ms median {statistics.median(times):.1f} max {max(times):.1f}", flush=True)
q.stdin.write(b"\x15"); q.stdin.flush(); time.sleep(1)
for command in ("ls /bin", "/bin/busybox ls /bin", "echo x; uname -r"):
    times = []
    for i in range(count):
        q.stdin.write(f"{command}; echo D{i}-$((1+1))\n".encode()); q.stdin.flush(); t = time.monotonic()
        if not until(rf"D{i}-2".encode(), 60):
            print(f"### {command} #{i}: STUCK\n" + log[-1500:].decode(errors="replace"))
            for _ in range(6): monitor("info registers")
            monitor("info lapic", "info irq", "info pic")
            raise SystemExit
        times.append((time.monotonic() - t) * 1000)
    times.sort()
    print(f"### {command}: n={count} median {statistics.median(times):.1f} p99 {times[int(len(times) * .99)]:.1f} max {times[-1]:.1f} ms", flush=True)
q.kill()
