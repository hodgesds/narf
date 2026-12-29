"""TEMPORARY: what does the emulated CPU do while narf hangs? hang.py SITE SCALE SECONDS ELF"""
import bisect, collections, json, re, shutil, subprocess, sys, time
sys.path.insert(0, "packaging/qemu-wasm")
from pathlib import Path
from smoke import serve, sync_playwright
site, scale, wait, elf = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3]), sys.argv[4]
syms = []
for line in subprocess.run(["nm", "-C", "--defined-only", elf], capture_output=True, text=True).stdout.splitlines():
    a, k, n = line.split(" ", 2)
    if k in "tT": syms.append((int(a, 16), re.sub(r"::h[0-9a-f]{16}$", "", n)))
syms.sort(); addrs = [a for a, _ in syms]
name = lambda a: syms[bisect.bisect_right(addrs, a) - 1][1][-100:] if a >= addrs[0] else "?"
glue = site / "out.js"; text = glue.read_text(); assert text.count("(now - at) / 512") == 1; glue.write_text(text.replace("(now - at) / 512", f"(now - at) / {scale}"))
boot = site / "boot.js"; text = boot.read_text(); assert text.count("await init(mod);") == 1
boot.write_text(text.replace("await init(mod);", "window.G = mod; await init(mod);").replace("115200 * 512", f"115200 * {scale}").replace("console=ttyS0 ", "console=ttyS0 nokaslr "))
STATE = """() => { const M = G.HEAP32, U = new Uint8Array(M.buffer), w = a => M[a >> 2] >>> 0, q = a => (BigInt(w(a + 4)) << 32n | BigInt(w(a))).toString(16);
 const c = w(0x6a0240), e = c + 9680, ap = w(c + 25000), o = {halted: w(c + 516), req: w(c + 140).toString(16), exit: U[c + 131], stop: U[c + 126], stopped: U[c + 127], kicked: U[c + 124], decr: w(c + 560 + 9112).toString(16),
  eip: q(e + 128), eflags: q(e + 136), hflags: w(e + 176).toString(16), hflags2: w(e + 180).toString(16), bql: [...Array(7)].map((_, i) => w(0x781958 + 4 * i).toString(16)).join(' '), cond: [...Array(13)].map((_, i) => w(w(c + 120) + 4 * i).toString(16)).join(' ')};
 if (ap) { o.irr = [...Array(8)].map((_, i) => w(ap + 364 + 4 * i).toString(16)).join(' '); o.isr = [...Array(8)].map((_, i) => w(ap + 300 + 4 * i).toString(16)).join(' '); o.tpr = U[ap + 290]; o.apicnext = q(ap + 456); o.expiry = q(ap + 472); }
 const s = window.SERIAL || (window.SERIAL = (() => { for (let a = 0x100000; a < U.length - 256; a += 8) if (M[a + 232 >> 2] === window.CHARTIME && M[a + 236 >> 2] === 0 && U[a + 105] >= 0x60 && U[a + 105] < 0x64 && U[a + 103] === 3) return a; return 1; })());
 if (s > 1) { const t = w(s + 220); o.serial = {ier: U[s + 101], iir: U[s + 102], lsr: U[s + 105].toString(16), mcr: U[s + 104], timeout: w(s + 224), thr: w(s + 112), fifo: [...Array(6)].map((_, i) => w(s + 184 + 4 * i).toString(16)).join(' '), timer: q(t)}; } else o.serial = 'not found';
 o.waiting = G.pty.fromLdiscToUpperBuffer.length; o.clock = String(G.narfClock ? G.narfClock[0] : 0); o.now = performance.timeOrigin + performance.now(); return JSON.stringify(o); }"""

with serve(site) as url, sync_playwright() as pw:
    page = pw.chromium.launch().new_page(); page.goto(url); t0 = time.monotonic(); seen = ""
    while time.monotonic() - t0 < wait: page.wait_for_timeout(500)
    print(page.evaluate("document.querySelector('.xterm-rows').innerText.trim().slice(-400)"), flush=True)
    page.evaluate("window.CHARTIME = 1")
    where, irr, modes = collections.Counter(), collections.Counter(), collections.Counter()
    for i in range(1500):
        o = json.loads(page.evaluate(STATE)); page.wait_for_timeout(7)
        where[name(int(o["eip"], 16))] += 1; irr[(o.get("irr"), "isr", o.get("isr"), "req", o["req"])] += 1; modes[(o["halted"], "cpl", int(o["hflags"], 16) & 3, "IF", int(o["eflags"], 16) >> 9 & 1)] += 1
        if i < 6 or i % 300 == 0: print(json.dumps(o), flush=True)
    for title, c in (("eip", where), ("irr, isr, request", irr), ("halted, mode", modes)):
        print("--", title)
        for k, n in c.most_common(25): print(f"  {n / 15:5.1f} % {k}")
    print(page.evaluate("document.querySelector('.xterm-rows').innerText.trim().slice(-200)"))
