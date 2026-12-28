#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

"""Turn a site from build.py into a public copy, with notices and source."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import html
import json
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[2]
NOTICE = ("LICEN[CS]E*", "COPYING*", "COPYRIGHT*", "NOTICE*", "UNLICENSE*", "license-*")
# Files that stay at the root: the page, and the service worker, whose scope
# is its own directory.
ROOT = ("index.html", "isolation.js")
COMPONENTS = [
    ("Rust's core, alloc and compiler_builtins", "linked into the kernel", "MIT OR Apache-2.0", "rust", ""),
    ("QEMU 8.2.0 with ktock's WebAssembly port", "out.js, qemu-system-x86_64.wasm, "
     "qemu-system-x86_64.worker.js, kvmvapic.bin, linuxboot_dma.bin, pvh.bin",
     "GPL-2.0-only, with files under other compatible licenses", "qemu", "qemu-wasm.tar.xz"),
    ("SeaBIOS 1.16.3", "bios-256k.bin, vgabios-stdvga.bin", "LGPL-3.0-only", "seabios",
     "qemu-wasm.tar.xz, in roms/seabios"),
    ("GLib 2.75.0, with gvdb", "linked into QEMU", "LGPL-2.1-or-later", "glib", "glib-2.75.0.tar.xz"),
    ("PCRE2 10.40", "linked into QEMU", "BSD-3-Clause", "pcre2", "glib-2.75.0.tar.xz, in subprojects"),
    ("pixman 0.42.2", "linked into QEMU", "MIT", "pixman", "pixman-0.42.2.tar.gz"),
    ("zlib 1.3.1", "linked into QEMU", "Zlib", "zlib", "zlib-1.3.1.tar.xz"),
    ("libffi", "linked into QEMU", "MIT", "libffi", "libffi.tar.xz"),
    ("Emscripten 3.1.50, with musl and compiler-rt", "linked into QEMU",
     "MIT, and Apache-2.0 WITH LLVM-exception", "emscripten", ""),
    ("BusyBox 1.36.1", "initramfs.cpio", "GPL-2.0-only", "busybox",
     "busybox-1.36.1.tar.bz2 and busybox.config"),
    ("musl @MUSL@", "linked into BusyBox", "MIT", "musl", ""),
    ("xterm.js 5.3.0", "xterm.js, xterm.css", "MIT", "xterm", ""),
    ("xterm-pty 0.11.1, and 0.10.1 in QEMU", "pty.js", "MIT", "xterm-pty", ""),
]


def kernel_source(work, output, commit):
    """The kernel's tree at `commit`, with the crates that it is built from."""
    tree = work / f"narf-{commit[:12]}"
    tree.mkdir(parents=True)
    archive = subprocess.Popen(["git", "archive", commit], cwd=REPOSITORY, stdout=subprocess.PIPE)
    subprocess.run(["tar", "--extract", "--directory", tree], stdin=archive.stdout, check=True)
    if archive.wait():
        raise SystemExit("git archive failed")
    config = subprocess.run(["cargo", "vendor", "--quiet", "--locked", "vendor"], cwd=tree, check=True,
                            stdout=subprocess.PIPE, text=True).stdout
    (tree / "vendor-config.toml").write_text(config)
    subprocess.run(["tar", "--create", "--file", output / f"{tree.name}.tar.xz", "--sort=name",
                    "--owner=0", "--group=0", "--numeric-owner", "--mtime=@0",
                    "--use-compress-program=xz -T0", "--directory", work, tree.name], check=True)
    return tree


def crate_notices(tree, notices):
    """List the vendored crates, and join their notices, each text once."""
    notices.mkdir()
    rows = []
    texts = {}
    for manifest in sorted((tree / "vendor").glob("*/Cargo.toml")):
        crate = manifest.parent
        fields = {}
        for line in manifest.read_text().split("[package]", 1)[1].splitlines()[1:]:
            if line.startswith("["):
                break
            key, _, value = line.partition(" = ")
            fields[key] = value.strip('"')
        for path in sorted({path for pattern in NOTICE for path in crate.rglob(pattern)}):
            if path.is_file():
                texts.setdefault(path.read_text(errors="replace").strip(), []).append(
                    f"{crate.name}/{path.relative_to(crate)}")
        rows.append(f"{fields['name']} {fields['version']}: {fields.get('license', 'see its files')}\n")
    (notices / "index.txt").write_text("".join(rows))
    (notices / "notices.txt").write_text(
        "\n\n".join(f"{'=' * 78}\n{chr(10).join(names)}\n{'=' * 78}\n\n{text}" for text, names in texts.items()))


def notice_page(output, commit, kernel_commit, notices, musl):
    rows = []
    for name, files, license_name, directory, source in COMPONENTS:
        texts = " ".join(f'<a href="./licenses/{path.relative_to(notices)}">{html.escape(path.name)}</a>'
                         for path in sorted((notices / directory).rglob("*")) if path.is_file())
        if not texts:
            raise SystemExit(f"no license text for {name}")
        rows.append(f"<tr><td>{html.escape(name)}<td>{html.escape(files)}<td>{html.escape(license_name)}"
                    f"<td>{texts}<td>{html.escape(source) or 'not required'}")
    archives = "".join(
        f'<li><a href="./source/{path.name}">{path.name}</a> ({path.stat().st_size / 2**20:.1f} MiB)'
        for path in sorted((output / "source").iterdir()))
    page = (HERE / "notice.html").read_text()
    for key, value in {"@COMMIT@": commit, "@KERNEL@": kernel_commit, "@MUSL@": musl,
                       "@ROWS@": "\n".join(rows), "@ARCHIVES@": archives}.items():
        page = page.replace(key, value)
    (output / "notice.html").write_text(page)


def compress(path):
    data = path.read_bytes()
    with open(f"{path}.gz", "wb") as raw, gzip.GzipFile("", "wb", 9, raw, mtime=0) as out:
        out.write(data)
    subprocess.run(["brotli", "--quality=11", "--lgwin=24", "--keep", "--force", path], check=True)


def brotli_kernel(build):
    """Brotli makes the kernel two fifths smaller than gzip does. Browsers undo
    it only as an HTTP encoding, so the server has to name it for this file."""
    launcher = build / "boot.js"
    text = launcher.read_text()
    if text.count('"kernel.gz"') != 1:
        raise SystemExit("check kernel.gz in boot.js")
    launcher.write_text(text.replace('"kernel.gz"', '"kernel.br"'))
    kernel = build / "kernel"
    with gzip.open(build / "kernel.gz") as packed, kernel.open("wb") as out:
        shutil.copyfileobj(packed, out)
    subprocess.run(["brotli", "--quality=11", "--lgwin=24", "--rm", kernel], check=True)
    (build / "kernel.gz").unlink()


def stage(args):
    # The kernel may come from an earlier commit with the same kernel.
    kernel_commit = args.kernel_commit
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPOSITORY, text=True).strip()
    args.output.mkdir(parents=True)
    build = args.output / "build"
    shutil.copytree(args.site, build)
    brotli_kernel(build)
    notices = build / "licenses"
    source = build / "source"
    source.mkdir()
    for directory in args.sources.iterdir():
        shutil.copyfile(directory, source / directory.name)
    shutil.copyfile(args.busybox / "busybox.config", source / "busybox.config")
    shutil.copytree(args.qemu / "licenses", notices)
    shutil.copytree(args.busybox / "licenses", notices, dirs_exist_ok=True)
    musl = (args.busybox / "musl-version").read_text().strip()
    for name, directory in (("xterm.LICENSE", "xterm"), ("pty.LICENSE", "xterm-pty")):
        (notices / directory).mkdir()
        (build / name).rename(notices / directory / "LICENSE.txt")

    tree = kernel_source(args.work.resolve(), source.resolve(), commit)
    crate_notices(tree, notices / "crates")
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], cwd=REPOSITORY, text=True).strip()
    rust = Path(sysroot) / "share/doc/rust"
    (notices / "rust").mkdir()
    for path in (rust / "COPYRIGHT-library.html", rust / "licenses/MIT.txt", rust / "licenses/Apache-2.0.txt"):
        shutil.copyfile(path, notices / "rust" / path.name)
    shutil.copytree(REPOSITORY / "LICENSES", notices / "narf")
    for name in ("LICENSE", "LICENSES.md", "REUSE.toml"):
        shutil.copyfile(REPOSITORY / name, notices / "narf" / (name if "." in name else name + ".txt"))
    notice_page(build, commit, kernel_commit or commit, notices, musl)

    for name in ROOT:
        (build / name).rename(args.output / name)
    # The name covers what the page loads. The source has the commit in its name.
    digest = hashlib.sha256()
    for path in sorted(path for path in build.rglob("*") if path.is_file()):
        digest.update(f"{path.relative_to(build)}\\0".encode() + hashlib.sha256(path.read_bytes()).digest())
    name = digest.hexdigest()[:12]
    page = args.output / "index.html"
    text = page.read_text()
    for path in build.iterdir():
        text = text.replace(f'"./{path.name}"', f'"./{name}/{path.name}"')
    if text.count(f'"./{name}/boot.js"') != 1 or text.count("</footer>") != 1:
        raise SystemExit("check boot.js and the footer in index.html")
    text = text.replace("</footer>", f'  <a href="./{name}/notice.html">Licenses and source</a>\n</footer>')
    page.write_text(text)
    with ThreadPoolExecutor() as pool:
        list(pool.map(compress, [path for path in build.iterdir()
                                 if path.suffix in (".js", ".css", ".wasm", ".cpio", ".bin", ".html")
                                 and path.stat().st_size > 1024]))
    build.rename(args.output / name)
    (args.output / "build.json").write_text(json.dumps({"build": name, "commit": commit}) + "\n")
    print(name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", type=Path, required=True, help="output of build.py")
    parser.add_argument("--sources", type=Path, required=True, help="output of sources.py")
    parser.add_argument("--qemu", type=Path, required=True, help="output of the Dockerfile")
    parser.add_argument("--busybox", type=Path, required=True, help="output of busybox.sh")
    parser.add_argument("--kernel-commit", help="commit that the kernel was built at, if not the current one")
    parser.add_argument("--work", type=Path, required=True, help="new directory for the kernel's source")
    parser.add_argument("--output", type=Path, required=True, help="new directory for the public copy")
    stage(parser.parse_args())
