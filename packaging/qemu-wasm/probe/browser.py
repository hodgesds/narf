"""TEMPORARY: input latency and program starts at one clock divisor."""
import statistics, sys, time
sys.path.insert(0, "packaging/qemu-wasm")
from pathlib import Path
from smoke import serve, expect, sync_playwright
LAT = """async key => { const rows = document.querySelector('.xterm-rows'); const before = rows.innerText;
 window.__t = performance.now(); return before.length; }"""
with serve(Path("site")) as url, sync_playwright() as pw:
    page = pw.chromium.launch().new_page()
    t0 = time.monotonic()
    page.goto(url)
    expect(page.locator("#status")).to_have_text("BusyBox shell ready", timeout=400000)
    print(f"### boot {time.monotonic() - t0:.1f} s", flush=True)
    page.locator(".xterm-helper-textarea").focus()
    page.wait_for_timeout(3000)
    rows = page.locator(".xterm-rows")
    times = []
    for i in range(20):
        c = "abcdefghij"[i % 10]
        before = rows.inner_text()
        t = time.monotonic()
        page.keyboard.press(c)
        page.wait_for_function("b => document.querySelector('.xterm-rows').innerText !== b", arg=before, timeout=60000, polling=5)
        times.append((time.monotonic() - t) * 1000)
        page.wait_for_timeout(150)
    print(f"### echo ms median {statistics.median(times):.0f} max {max(times):.0f}", flush=True)
    page.keyboard.press("Control+u")
    page.wait_for_timeout(1500)
    n = 0
    for command, count in (("ls /bin", 12), ("/bin/busybox ls /bin", 12), ("echo x; uname -r", 6), ("sleep 0.01", 3), ("cat /proc/uptime", 2)):
        times = []
        for i in range(count):
            n += 1
            page.keyboard.type(f"{command}; echo D{n}-$((1+1))", delay=15)
            t = time.monotonic()
            page.keyboard.press("Enter")
            try:
                expect(rows).to_contain_text(f"D{n}-2", timeout=100000)
                times.append(time.monotonic() - t)
            except AssertionError:
                print(f"### {command} #{i}: STUCK", flush=True)
                print(rows.inner_text(), flush=True)
                for wait in range(4):
                    page.keyboard.press("Enter"); page.wait_for_timeout(20000)
                    print(f"### after Enter {wait}:", rows.inner_text()[-300:].strip(), flush=True)
                raise SystemExit
        print(f"### {command}: n={count} median {statistics.median(times):.2f} max {max(times):.2f} s", flush=True)
    print(rows.inner_text())
