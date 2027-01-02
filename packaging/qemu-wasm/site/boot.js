// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// QEMU Wasm interface: ktock/qemu-wasm-demo docs/alpine-x86_64.html
// (0208c86ea452), Emscripten FS and xterm-pty.

const status = document.querySelector("#status");
// iPhone/iPad WebKit kills tabs around ~1 GB total; a 1 GiB guest alone
// busts that before QEMU's heap and pthread overhead. Use a small guest.
const isIOS = /iPhone|iPad|iPod/.test(navigator.userAgent) ||
    (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
const guestMB = isIOS ? 256 : 1024;
const ramLabel = document.querySelector("#ram");
if (ramLabel) ramLabel.textContent = guestMB >= 1024 ? "1 GiB RAM" : guestMB + " MiB RAM";
const container = document.querySelector("#terminal");
document.querySelector("#restart").onclick = () => location.reload();

function fail(error) {
    console.error(error);
    status.textContent = "Boot stopped";
    container.textContent = error.message || String(error);
}

async function isolate() {
    if (crossOriginIsolated) return true;
    if (!isSecureContext || !navigator.serviceWorker) {
        throw Error("Open this page on localhost or HTTPS in a browser with service workers.");
    }
    if (navigator.serviceWorker.controller) {
        throw Error("Shared memory unavailable: this page is not cross-origin isolated. " +
            "Serve it with Cross-Origin-Opener-Policy: same-origin and " +
            "Cross-Origin-Embedder-Policy: require-corp response headers " +
            "(the service-worker fallback does not take effect in every browser, " +
            "including some iOS Safari contexts).");
    }
    await navigator.serviceWorker.register("./isolation.js");
    await navigator.serviceWorker.ready;
    location.reload();
    return false;
}

function load(src) {
    return new Promise((resolve, reject) => {
        const tag = document.createElement("script");
        tag.onload = resolve;
        tag.onerror = () => reject(Error("Failed to load " + src));
        tag.src = src;
        document.head.appendChild(tag);
    });
}

async function guestFile(name) {
    const response = await fetch("./" + name);
    if (!response.ok) throw Error(name + " failed to load (HTTP " + response.status + ")");
    let body = response.body;
    if (name === "kernel.gz" && !response.headers.has("Content-Encoding")) {
        if (typeof DecompressionStream === "undefined") {
            throw Error("This browser lacks DecompressionStream (iOS Safari < 16.4); " +
                "serve kernel.gz with Content-Encoding: gzip or use a newer browser.");
        }
        body = body.pipeThrough(new DecompressionStream("gzip"));
    }
    return new Uint8Array(await new Response(body).arrayBuffer());
}

async function boot() {
    if (typeof SharedArrayBuffer === "undefined" && !crossOriginIsolated && isIOS &&
        !navigator.serviceWorker) {
        throw Error("This iOS browser cannot provide shared memory here. " +
            "Open the page over HTTPS in Safari (not an in-app web view) " +
            "with cross-origin isolation headers served by the host.");
    }
    if (!await isolate()) return;
    if (typeof SharedArrayBuffer === "undefined" || typeof Atomics === "undefined") {
        throw Error("SharedArrayBuffer/Atomics unavailable despite isolation; " +
            "QEMU Wasm threads cannot start in this browser.");
    }
    status.textContent = "Loading kernel and emulator…";
    await Promise.all(["./xterm.js", "./pty.js", "./load-rom.js"].map(load));
    const term = new Terminal({
        cursorBlink: true, scrollback: isIOS ? 1000 : 6000, fontSize: 14, lineHeight: 1.22,
        theme: {background: "#080f13", foreground: "#cedbe0", cursor: "#7ff0bd"}
    });
    term.open(container);
    const {master, slave} = openpty();
    term.loadAddon(master);
    term.focus();
    const resize = new ResizeObserver(([entry]) => {
        const screen = container.querySelector(".xterm-screen");
        if (!screen.clientWidth || !screen.clientHeight) return;
        const cols = Math.floor((entry.contentRect.width - 16) / (screen.clientWidth / term.cols));
        const rows = Math.floor(entry.contentRect.height / (screen.clientHeight / term.rows));
        term.resize(Math.max(24, cols), Math.max(5, rows));
    });
    resize.observe(container);

    const [{default: init}, kernel, initrd, pvh] = await Promise.all([
        import("./out.js"), guestFile("kernel.gz"), guestFile("initramfs.cpio"), guestFile("pvh.bin")
    ]);
    const mod = window.Module;
    mod.pty = slave;
    mod.narfClock = new BigInt64Array(new SharedArrayBuffer(8));
    mod.mainScriptUrlOrBlob = new URL("./out.js", location.href).href;
    mod.locateFile = name => new URL(name, location.href).href;
    mod.arguments = [
        "-display", "none", "-monitor", "none", "-no-reboot", "-M", "pc",
        // The UART hands over a key after its line has been idle for four
        // characters. The guest's clock is 512 times slower, so the line is
        // 512 times faster. Ctrl+C goes to the guest and does not end QEMU.
        "-chardev", "stdio,id=tty,signal=off",
        "-device", "isa-serial,chardev=tty,baudbase=" + 115200 * 512,
        "-m", guestMB + "M", "-cpu", "max", "-accel", "tcg,tb-size=" + (isIOS ? 32 : 128),
        "-L", "/", "-L", "/pack-rom", "-nic", "none",
        "-kernel", "/kernel", "-initrd", "/initramfs.cpio",
        "-append", "console=ttyS0 init=/bin/busybox -- sh /init.sh"
    ];
    mod.preRun.push(({FS}) => {
        FS.writeFile("/kernel", kernel, {canOwn: true});
        FS.writeFile("/initramfs.cpio", initrd, {canOwn: true});
        FS.writeFile("/pvh.bin", pvh, {canOwn: true});
    });
    mod.onAbort = reason => fail(Error("QEMU aborted. " + reason));
    mod.onExit = () => { status.textContent = "VM stopped"; };
    status.textContent = "Booting NARF · allow several minutes";
    // Watch serial bytes even if the user scrolled back or a narrow
    // terminal wrapped a line. The addon handles the write callback.
    let tail = "";
    const decoder = new TextDecoder();
    const listener = master.onWrite(([bytes]) => {
        const text = tail + decoder.decode(bytes, {stream: true});
        if (!Atomics.load(mod.narfClock, 0) && text.includes("clockevent: selected")) {
            const at = Math.ceil(performance.timeOrigin + performance.now());
            Atomics.store(mod.narfClock, 0, BigInt(at));
        }
        if (text.includes("narf / #")) {
            status.textContent = "BusyBox shell ready";
            listener.dispose();
        }
        tail = text.slice(-64);
    });
    await init(mod);
    // QEMU's chardev/char-stdio.c makes stdin nonblocking. GLib can
    // retry a short serial read immediately, even after draining the PTY.
    // xterm-pty would wait for another key inside that read, stalling
    // QEMU's event loop before it can deliver input to the guest.
    const streams = mod.TTY.stream_ops;
    const {poll, read} = streams;
    const O_NONBLOCK = 0x800;
    const EAGAIN = 6; // Emscripten uses WASI errno values.
    streams.poll = function(stream) {
        return poll.call(this, stream, 0);
    };
    streams.read = function(stream, buffer, offset, length, position) {
        if (length && (stream.flags & O_NONBLOCK) && !slave.readable) {
            throw new mod.FS.ErrnoError(EAGAIN);
        }
        return read.call(this, stream, buffer, offset, length, position);
    };
}

boot().catch(fail);
