// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// QEMU Wasm interface: ktock/qemu-wasm-demo docs/alpine-x86_64.html
// (0208c86ea452), Emscripten FS and xterm-pty.

// The page and the service worker can stand one directory above the rest.
const asset = name => new URL(name, import.meta.url).href;
const status = document.querySelector("#status");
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
        throw Error("Shared memory unavailable. Open the console in its own tab with cross-origin isolation.");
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
    const response = await fetch(asset(name));
    if (!response.ok) throw Error(name + " failed to load (HTTP " + response.status + ")");
    let body = response.body;
    if (name.endsWith(".gz") && !response.headers.has("Content-Encoding")) {
        body = body.pipeThrough(new DecompressionStream("gzip"));
    }
    return new Uint8Array(await new Response(body).arrayBuffer());
}

async function boot() {
    if (!await isolate()) return;
    status.textContent = "Loading kernel and emulator…";
    await Promise.all(["xterm.js", "pty.js"].map(name => load(asset(name))));
    const term = new Terminal({
        cursorBlink: true, scrollback: 6000, fontSize: 14, lineHeight: 1.22,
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

    const roms = ["bios-256k.bin", "kvmvapic.bin", "linuxboot_dma.bin", "pvh.bin", "vgabios-stdvga.bin"];
    const [{default: init}, kernel, initrd, ...firmware] = await Promise.all([
        import("./out.js"), guestFile("kernel.gz"), guestFile("initramfs.cpio"), ...roms.map(guestFile)
    ]);
    const mod = {preRun: []};
    mod.pty = slave;
    mod.narfClock = new BigInt64Array(new SharedArrayBuffer(8));
    mod.mainScriptUrlOrBlob = asset("out.js");
    mod.locateFile = asset;
    mod.arguments = [
        "-display", "none", "-monitor", "none", "-no-reboot", "-M", "pc",
        // The UART hands over a key after its line has been idle for four
        // characters. The guest's clock is 512 times slower, so the line is
        // 512 times faster. Ctrl+C goes to the guest and does not end QEMU.
        "-chardev", "stdio,id=tty,signal=off",
        "-device", "isa-serial,chardev=tty,baudbase=" + 115200 * 512,
        "-m", "1024M", "-cpu", "max", "-accel", "tcg,tb-size=128",
        "-L", "/", "-nic", "none",
        "-kernel", "/kernel", "-initrd", "/initramfs.cpio",
        "-append", "console=ttyS0 init=/bin/busybox -- sh /init.sh"
    ];
    mod.preRun.push(({FS}) => {
        FS.writeFile("/kernel", kernel, {canOwn: true});
        FS.writeFile("/initramfs.cpio", initrd, {canOwn: true});
        roms.forEach((name, i) => FS.writeFile("/" + name, firmware[i], {canOwn: true}));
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
