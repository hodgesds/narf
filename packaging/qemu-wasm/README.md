# Boot NARF in a browser

This experimental console runs the x86_64 kernel inside
[QEMU Wasm](https://github.com/ktock/qemu-wasm) with one virtual CPU,
1 GiB guest RAM, a static BusyBox initramfs and a serial terminal.
The emulator runs in the tab. The guest has no NIC, host filesystem
share, or persistent disk. Restarting discards all guest changes.

## Build and run locally

Use a 64-bit Linux build machine with the NARF toolchain, Python 3,
GNU binutils, GNU cpio, curl, a static x86_64 BusyBox, and QEMU's
`pvh.bin` option ROM. On Debian the last two come from `busybox-static`
and `qemu-system-data`. Run these commands at the repository root.

BusyBox has to be built for baseline x86-64. The emulated CPU has no AVX-512,
which distributions that build for x86-64-v4, such as CachyOS, use everywhere.
Such a BusyBox dies of an illegal instruction as init, and the kernel panics.
The packager refuses it if `qemu-user` is installed to try it, or if the file
says so itself.

```sh
cargo narf build bzimage --arch=x86_64 --append='console=ttyS0 init=/bin/busybox -- sh /init.sh'
python3 packaging/qemu-wasm/build.py \
    --kernel target/x86_64-unknown-none/release/narf-frame \
    --busybox /bin/busybox --pvh /usr/share/qemu/pvh.bin
python3 -m http.server 8912 --bind 127.0.0.1 --directory target/qemu-wasm
```

The first command builds a production kernel with `boot-init`. Skip it
if you have that ELF already. The browser uses QEMU's direct Xen PVH
entry in the ELF. The EFI executable and the kexec-specific bzImage
have different entry protocols. The packager strips a temporary copy
of the ELF after linking and checks that its Xen note survives.
GNU objcopy may warn about the non-loadable `.note.Xen` section.

Open **http://127.0.0.1:8912/** in a recent desktop Chromium with several
GiB of free memory. The tab reloads once to enable shared memory on a
plain static server. Allow several minutes for boot. After the prompt,
try `uname -a`, `cat /proc/cpuinfo` and `echo $((6*7))`.
The PTY is connected to the guest's interactive BusyBox shell.

With Python Playwright and Chromium installed, run the following smoke
test. It starts a temporary server on loopback, boots a fresh tab and
checks shell arithmetic and the kernel release over the terminal. It then
waits for the input queue to drain and types a second command to verify
the guest can still read keystrokes and change directories. It also fails
if a key takes more than 100 ms to appear, if Ctrl+C does not drop a line,
if a program does not run through its link in `/run`, if `sleep 1` does not
take about a second, if keys come late after a pause, or if `top` does not end
on `q` and Ctrl+C. Last it types 200 commands in a row, since a lost wakeup in
the emulator shows only after a while.

```sh
python3 packaging/qemu-wasm/smoke.py target/qemu-wasm
```

## What the build produces

* The output directory must be new. Use `--output PATH` to create another
  bundle. The builder caches and checks pinned downloads in
  `target/qemu-wasm-cache`. These include the emulator and PC ROMs from
  [ktock's demo images](https://github.com/ktock/qemu-wasm-demo-images/tree/b7c549b5e6f4c376f76483a03e983214421434ad/alpine-x86_64),
  xterm.js 5.3.0 and xterm-pty 0.11.1. No Alpine Linux guest, proxy or
  remote runtime is needed.
* The emulated PC has no HPET (`-M pc,hpet=off`). NARF leaves the HPET's
  interrupt line open while it does not use the HPET, and the old PIT timer
  drives the same line: the guest would do little but take its interrupts,
  and never reach the prompt.
* The guest's clock runs at normal speed, but the emulated CPU is slow and
  the kernel's 1 kHz timer takes a large part of it. Do not measure
  performance here.
* The packager swaps two calls in Emscripten 3.1.50's `emscripten_proxy_finish()`
  and `cancel_ctx()`, as [Emscripten's own fix](https://github.com/emscripten-core/emscripten/pull/26582)
  does. Without it a thread of QEMU can miss the end of a system call that the
  page makes for it and sleep forever, and the console then takes no more keys.
* `init.sh` puts links to all of BusyBox's programs on a tmpfs at `/run`.
* Serve the entire output at a dedicated path on localhost or HTTPS with
  `.wasm` served as `application/wasm`. All URLs are relative. Hosts can set
  `Cross-Origin-Opener-Policy: same-origin` and
  `Cross-Origin-Embedder-Policy: require-corp` directly. When those headers
  are missing a service worker scoped to this directory supplies them.
* The builder does not publish anything. Before distributing a bundle,
  provide the required notices, licenses and corresponding source for
  the particular NARF, QEMU, ROMs and BusyBox binaries you ship. Keep
  generated artifacts outside git. A release job should build and test
  a matched bundle before promoting it to the demo URL.
