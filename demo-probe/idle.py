"""TEMPORARY: what runs while a key waits after an idle pause? idle.py KERNEL INITRD "APPEND" TAG KEYS SYMBOLS"""
import bisect, os, re, select, socket, statistics, subprocess, sys, time
kernel, initrd, append, slow, keys, elf = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]), sys.argv[6]
syms = []
for line in subprocess.run(["nm", "-C", "--defined-only", elf], capture_output=True, text=True).stdout.splitlines():
    a, k, n = line.split(" ", 2)
    if k in "tT": syms.append((int(a, 16), re.sub(r"::h[0-9a-f]{16}$", "", n)))
syms.sort(); addrs = [a for a, _ in syms]
name = lambda a: syms[bisect.bisect_right(addrs, a) - 1][1][-100:]
flag, mon = f"/tmp/flag{slow}", f"/tmp/mon{slow}"
for f in (flag, mon):
    if os.path.exists(f): os.unlink(f)
q = subprocess.Popen(["qemu-system-x86_64", "-display", "none", "-chardev", "stdio,id=t", "-device", f"isa-serial,chardev=t,baudbase=115200", "-monitor", f"unix:{mon},server,nowait",
    "-no-reboot", "-M", "pc,hpet=off", *os.environ["ICOUNT"].split(), "-m", "1024M", "-cpu", os.environ.get("CPU", "max"), "-accel", "tcg", "-nic", "none", "-kernel", kernel, "-initrd", initrd, "-append", append],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=dict(os.environ, SLOW=str(slow), SLOW_FILE=flag))
log = b""
def pump(t):
    global log
    if select.select([q.stdout], [], [], t)[0]: log += os.read(q.stdout.fileno(), 65536)
def until(p, limit):
    n, end = len(log), time.monotonic() + limit
    while time.monotonic() < end and not re.search(p, log[max(0, n - 40):]): pump(0.1)
    return bool(re.search(p, log[max(0, n - 40):]))
if not until(rb"narf \S+ # ", 240): print("no prompt", log[-800:]); q.kill(); raise SystemExit
s = socket.socket(socket.AF_UNIX); s.connect(mon); s.settimeout(3); time.sleep(2); s.recv(65536)
def ask(c):
    s.sendall(c.encode() + b"\n"); out = b""
    while not out.rstrip().endswith(b"(qemu)"): out += s.recv(65536)
    return out.decode(errors="replace").split("\n", 1)[1]
def state():
    r = ask("info registers"); rip = int(re.search(r"RIP=([0-9a-f]+)", r)[1], 16); rbp = int(re.search(r"RBP=([0-9a-f]+)", r)[1], 16)
    chain = [name(rip)]
    for _ in range(8):
        if rbp < 0xffff800000000000: break
        m = re.search(r": (0x[0-9a-f]+) (0x[0-9a-f]+)", ask(f"x /2gx 0x{rbp:x}"))
        if not m: break
        chain.append(name(int(m[2], 16))); rbp = int(m[1], 16)
    lapic = [l.strip() for l in ask("info lapic").splitlines() if re.search(r"LVTT|Timer|ISR|IRR", l)]
    print("   ", re.search(r"RFL=\S+ \S+", r)[0], re.search(r"HLT=\d", r)[0], "|", " < ".join(chain)); print("   ", lapic); print("   ", ask("xp /1bx 0x0")[:0], ask("info pic").replace("\r\n", " | ")[:700])
def key(ch, sample):
    n = len(log); t = time.monotonic(); q.stdin.write(ch); q.stdin.flush(); looked = 0
    while ch not in log[n:] and time.monotonic() - t < 20:
        pump(0.01)
        if sample and looked < sample and time.monotonic() - t > 0.15 * (1 + looked): print(f"  after {time.monotonic() - t:.2f} s:"); state(); looked += 1
    return round(1000 * (time.monotonic() - t))
def run(c, limit=60):
    q.stdin.write(c + b"; echo Z-$((1+1))\n"); q.stdin.flush(); n = len(log); until(rb"Z-2", limit); print(log[n:].decode(errors="replace").replace("\r", "")[-1500:])
for sample in (0, 0, 14):
    for pause in (0.1, 0.5, 1, 1.5, 2, 3, 5, 8):
        time.sleep(pause); a = key(b"k", sample if pause == 3 else 0); b = key(b"j", 0); print(f"### {slow}: after {pause} s idle: {a} ms, next key {b} ms", flush=True)
    q.stdin.write(b"\x15"); q.stdin.flush(); time.sleep(0.5); pump(0.1)
print("while idle, 12 looks"); time.sleep(4)
for _ in range(12): state(); time.sleep(0.23)
run(b"cat /proc/softirqs /proc/loadavg; head -1 /proc/stat; grep -v ' 0  ' /proc/interrupts; sleep 5; cat /proc/softirqs /proc/loadavg; head -1 /proc/stat; grep -v ' 0  ' /proc/interrupts")
run(b"ps -o pid,time,comm 2>/dev/null | tail -40")
q.kill()
