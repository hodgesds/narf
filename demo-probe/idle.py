"""TEMPORARY: a key after a pause, and the emulated CPU's state while it is late. idle.py SITE LIMIT [CPU] [KERNEL-ARGUMENT]"""
import json, re, shutil, sys, time
sys.path.insert(0, "/home/user/narf/packaging/qemu-wasm" if len(sys.argv) and __file__.startswith("/home/user") else "packaging/qemu-wasm")
from pathlib import Path
from smoke import serve, sync_playwright
site, limit, cpu, extra = Path(sys.argv[1]), int(sys.argv[2]), (sys.argv[3:] + [""])[0], " ".join(sys.argv[4:])
label = f"### cpu={cpu or 'as shipped'} {extra}:"
copy = Path(f"{site}-idle-{re.sub('[^a-z0-9]', '', cpu + extra)}"); shutil.rmtree(copy, ignore_errors=True); shutil.copytree(site, copy)
boot = copy / "boot.js"; text = boot.read_text()
if cpu: text = re.sub(r'"-cpu", "[^"]*"', f'"-cpu", "{cpu}"', text)
if extra: text = text.replace("console=ttyS0 ", f"console=ttyS0 {extra} ")
assert text.count("await init(mod);") == 1
boot.write_text(text.replace("await init(mod);", "window.G = mod; await init(mod);"))
STATE = """() => { const M = G.HEAP32 || GROWABLE_HEAP_I32(), U = new Uint8Array(M.buffer), w = a => M[a >> 2] >>> 0, q = a => (BigInt(w(a + 4)) << 32n | BigInt(w(a))).toString(16);
 const c = w(0x6a0240), e = c + 9680, ap = w(c + 25000), o = {halted: w(c + 516), req: w(c + 140).toString(16), exit: U[c + 131], stop: U[c + 126], stopped: U[c + 127], kicked: U[c + 124], decr: w(c + 560 + 9112).toString(16),
  eip: q(e + 128), eflags: q(e + 136), hflags: w(e + 176).toString(16), hflags2: w(e + 180).toString(16), bql: [...Array(7)].map((_, i) => w(0x781958 + 4 * i).toString(16)).join(' '), cond: [...Array(13)].map((_, i) => w(w(c + 120) + 4 * i).toString(16)).join(' ')};
 if (ap) { o.irr = [...Array(8)].map((_, i) => w(ap + 364 + 4 * i).toString(16)).join(' '); o.isr = [...Array(8)].map((_, i) => w(ap + 300 + 4 * i).toString(16)).join(' '); o.tpr = U[ap + 290]; o.apicnext = q(ap + 456); o.expiry = q(ap + 472); }
 const s = window.SERIAL || (window.SERIAL = (() => { for (let a = 0x100000; a < U.length - 256; a += 8) if (M[a + 232 >> 2] === window.CHARTIME && M[a + 236 >> 2] === 0 && U[a + 105] >= 0x60 && U[a + 105] < 0x64 && U[a + 103] === 3) return a; return 1; })());
 if (s > 1) { const t = w(s + 220); o.serial = {ier: U[s + 101], iir: U[s + 102], lsr: U[s + 105].toString(16), mcr: U[s + 104], timeout: w(s + 224), thr: w(s + 112), fifo: [...Array(6)].map((_, i) => w(s + 184 + 4 * i).toString(16)).join(' '), timer: q(t)}; } else o.serial = 'not found';
 o.waiting = G.pty.fromLdiscToUpperBuffer.length; o.clock = String(G.narfClock ? G.narfClock[0] : 0); o.now = performance.timeOrigin + performance.now(); return JSON.stringify(o); }"""
end = time.monotonic() + limit
with serve(copy) as url, sync_playwright() as pw:
    page = pw.chromium.launch(executable_path=shutil.which("chromium") or ("/tmp/chromium" if Path("/tmp/chromium").exists() else None)).new_page(); t = time.monotonic(); page.goto(url)
    text = lambda: page.evaluate("document.querySelector('.xterm-rows').innerText")
    while time.monotonic() < end and "ready" not in page.inner_text("#status"): page.wait_for_timeout(100)
    print(label, page.inner_text("#status"), f"after {time.monotonic() - t:.0f} s", flush=True)
    page.locator(".xterm-helper-textarea").focus(); page.wait_for_timeout(1500); times = []; shown = 0
    for speed in (160, 2030, 86800, 10410):
        page.evaluate(f"window.CHARTIME = {speed}; delete window.SERIAL"); s = json.loads(page.evaluate(STATE))
        if s["serial"] != "not found": break
    print("  idle, char time", speed, json.dumps(s), flush=True)
    for pause in [0.1] * 12 + [2, 5, 10, 10, 20, 10, 5, 2] + [0.1] * 6 + [10] * 30:
        if time.monotonic() + pause + 30 > end: break
        page.wait_for_timeout(1000 * pause); before = text(); t = time.monotonic(); page.keyboard.press("k"); looked = 0
        while text() == before and time.monotonic() - t < 25:
            page.wait_for_timeout(5)
            if looked < 2 and shown < 3 and time.monotonic() - t > 0.5 + 1.5 * looked: print(f"  late after a pause of {pause} s:", page.evaluate(STATE), flush=True); looked += 1
        shown += looked > 0; times.append((pause, round(1000 * (time.monotonic() - t))))
    print(label, "pause in s, echo in ms:", " ".join(f"{p}:{m}" for p, m in times), flush=True)
