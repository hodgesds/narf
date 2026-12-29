"""TEMPORARY: the demo with the emulator's clock at SCALE (1 is normal speed). speed.py SITE SCALE LIMIT [KERNEL-ARGUMENT]"""
import re, shutil, statistics, sys, time
sys.path.insert(0, "packaging/qemu-wasm")
from pathlib import Path
from smoke import serve, sync_playwright
site, scale, limit, extra = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3]), " ".join(sys.argv[4:])
copy = Path(f"{site}-{scale}-{re.sub('[^a-z0-9]', '', extra)}"); shutil.rmtree(copy, ignore_errors=True); shutil.copytree(site, copy)
glue = copy / "out.js"; text = glue.read_text(); assert text.count("(now - at) / 512") == 1
glue.write_text(text.replace("(now - at) / 512", f"(now - at) / {scale}"))
boot = copy / "boot.js"; text = boot.read_text(); assert text.count("115200 * 512") == 1 and text.count("console=ttyS0 ") == 1
boot.write_text(text.replace("115200 * 512", f"115200 * {scale}").replace("console=ttyS0 ", f"console=ttyS0 {extra} "))
import os
if os.environ.get("MACHINE"):
    text = boot.read_text(); assert text.count('"-M", "pc"') == 1; boot.write_text(text.replace('"-M", "pc"', f'"-M", "{os.environ["MACHINE"]}"'))
label = f"### {os.environ.get('MACHINE') or 'pc'} clock 1/{scale} {extra or 'as shipped'}:"
end = time.monotonic() + limit
def say(*a): print(label, *a, flush=True)
with serve(copy) as url, sync_playwright() as pw:
    page = pw.chromium.launch(executable_path=shutil.which("chromium") or ("/tmp/chromium" if Path("/tmp/chromium").exists() else None)).new_page()
    begun = time.monotonic(); page.goto(url)
    text = lambda: page.evaluate("(document.querySelector('.xterm-rows')||document.body).innerText")
    def until(pattern, seconds=60):
        t = time.monotonic(); stop = min(t + seconds, end)
        while time.monotonic() < stop:
            m = re.search(pattern, text())
            if m: return time.monotonic() - t, m
            page.wait_for_timeout(20)
        return None, None
    try:
        while time.monotonic() < end and "ready" not in page.inner_text("#status"): page.wait_for_timeout(200)
        if "ready" not in page.inner_text("#status"):
            say(f"NO PROMPT in {limit} s; the screen ends with\n", text().strip()[-1500:]); raise SystemExit
        say(f"prompt after {time.monotonic() - begun:.0f} s")
        page.locator(".xterm-helper-textarea").focus(); page.wait_for_timeout(2000)
        times = []
        for key in "abcdefghij":
            before = text(); t = time.monotonic(); page.keyboard.press(key)
            while text() == before and time.monotonic() - t < 10: page.wait_for_timeout(2)
            times.append(1000 * (time.monotonic() - t)); page.wait_for_timeout(100)
        page.keyboard.press("Control+u"); say("echo ms:", " ".join(f"{x:.0f}" for x in times), "median", round(statistics.median(times)))
        def run(what, command, pattern, seconds=60):
            page.keyboard.type("clear\n"); page.wait_for_timeout(800)
            page.keyboard.type(command + "\n"); took, m = until(pattern, seconds)
            say(what, "NO ANSWER; the screen ends with\n" + text().strip()[-600:] if took is None else f"{took:.2f} s {m[0].strip()}"); return took
        run("20000 shell loops", "read a b </proc/uptime; i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done; read c b </proc/uptime; echo L=$a=$c", r"L=[0-9.]+=[0-9.]+", 120)
        run("sleep 1", "sleep 1; echo S-$((1+1))", r"S-2")
        run("timer interrupts, all and in 3 s of idling", "grep LOC /proc/interrupts; sleep 3; grep LOC /proc/interrupts; echo I-$((1+1))", r"LOC[^$]*I-2")
        run("interrupts", "grep -v ' 0  ' /proc/interrupts; echo J-$((1+1))", r"CPU0[^$]*J-2")
        for pause in (3, 8): page.keyboard.press("Control+u"); page.wait_for_timeout(1000 * pause); before = text(); t = time.monotonic(); page.keyboard.press("k"); [page.wait_for_timeout(5) for _ in range(4000) if text() == before]; say(f"a key after {pause} s: {1000 * (time.monotonic() - t):.0f} ms")
        page.keyboard.press("Control+u")
        run("a program", "uname -s; echo U-$((1+1))", r"U-2")
        if run("top", "top -d 1", r"Mem:[^$]*PID"):
            first = text(); t = time.monotonic()
            while text() == first and time.monotonic() - t < 30: page.wait_for_timeout(20)
            say(f"top refreshed: {text() != first} after {time.monotonic() - t:.1f} s")
            page.keyboard.press("q"); say("q leaves top:", until(r"narf \S+ #\s*$", 20)[0])
            page.keyboard.type("top -d 1\n"); page.wait_for_timeout(4000); page.keyboard.press("Control+c")
            page.wait_for_timeout(1000); page.keyboard.type("echo C-$((1+1))\n"); say("Ctrl+C leaves top:", until(r"C-2", 20)[0])
        n = 0
        while time.monotonic() < end - 12 and n < 400:
            n += 1; page.keyboard.type(f"echo r{'x' * (n % 17)}-{n}-$((1+1))\n")
            if until(rf"-{n}-2", 10)[0] is None: say(f"DEAF at round {n}\n" + text().strip()[-300:]); break
        else: say(f"{n} more commands answered")
    except Exception as e: say("ERROR", e, text()[-600:])
