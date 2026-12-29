"""TEMPORARY: what happens to the first program started after the prompt."""
import sys, time
sys.path.insert(0, "packaging/qemu-wasm")
from pathlib import Path
from smoke import serve, expect, sync_playwright
boots, divisor = int(sys.argv[1]), int(sys.argv[2])
out = Path("site/out.js"); source = out.read_text()
new = "at + Number(Atomics.load(Module.narfClock, 1)) + (now - at) / Number(Atomics.load(Module.narfClock, 2))"
if "at + (now - at) / 512" in source:
    out.write_text(source.replace("at + (now - at) / 512", new))
    boot = Path("site/boot.js"); s = boot.read_text()
    s = s.replace("new SharedArrayBuffer(8)", "new SharedArrayBuffer(24)").replace("await init(mod);", f"window.clock = mod.narfClock; mod.narfClock[2] = {divisor}n; await init(mod);")
    assert "window.clock" in s and "(24)" in s; boot.write_text(s)
SPEED = """d => { const c = window.clock, now = BigInt(Math.ceil(performance.timeOrigin + performance.now()));
  const guest = c[0] + c[1] + (now - c[0]) / c[2]; c[1] = guest - now; c[2] = BigInt(d); c[0] = now - 2n; return Number(guest - now); }"""
with serve(Path("site")) as url, sync_playwright() as pw:
    browser = pw.chromium.launch()
    for boot in range(boots):
        page = browser.new_page(); page.goto(url)
        expect(page.locator("#status")).to_have_text("BusyBox shell ready", timeout=400000)
        rows = page.locator(".xterm-rows"); page.locator(".xterm-helper-textarea").focus()
        page.wait_for_timeout(2000)
        def seen(text, limit):
            try: expect(rows).to_contain_text(text, timeout=limit * 1000); return True
            except AssertionError: return False
        def tail(what, n=2500): print(f"### {what}\n" + rows.inner_text()[-n:].strip() + "\n### end", flush=True)
        t = time.monotonic()
        page.keyboard.type("echo NARF-$((6*7)); uname -r; echo E-$((1+1))", delay=55); page.keyboard.press("Enter")
        if seen("E-2", 75):
            print(f"### boot {boot}: ok {time.monotonic() - t:.1f} s", flush=True); page.close(); continue
        tail(f"boot {boot}: STUCK")
        page.keyboard.press("Control+z"); page.wait_for_timeout(15000); tail("after ^Z", 300)
        page.keyboard.type(". /d.sh", delay=100); page.keyboard.press("Enter")
        got = seen("DUMP-DONE", 60); tail(f"dump {got}", 6000)
        print("### speed up, guest behind by", page.evaluate(SPEED, 4), "ms", flush=True)
        for i in range(8):
            page.wait_for_timeout(5000); tail(f"clock at 1/4 for {5 * (i + 1)} s", 300)
            if "E-2" in rows.inner_text(): break
        if not got:
            page.keyboard.press("Control+c"); page.wait_for_timeout(3000); page.keyboard.type(". /d.sh", delay=100); page.keyboard.press("Enter")
            seen("DUMP-DONE", 60); tail("dump at 1/4", 6000)
        page.close()
