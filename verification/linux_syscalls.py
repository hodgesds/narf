#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.
# Linux v7.3 (c03c1a14507d), input files listed below.
# Compare the first-match tables and installation names from
# github.com/hodgesds/narf userspace/src/{syscall.rs,handlers/*.inc.rs}
# at a7fe24a1c. See linux-7.3.md for scope and how to reproduce.

"""Audit native syscall numbers and names against a local Linux v7.3 tree."""

import argparse
import hashlib
from pathlib import Path
import re

SOURCE = Path(__file__).resolve().parents[1] / "userspace/src"
TABLES = {
    "x86_64": ("arch/x86/entry/syscalls/syscall_64.tbl",
               "37794e7f9eb8dde12f95257c9414b0255fb008a8767be010b77717379aaa37c2"),
    "aarch64": ("scripts/syscall.tbl",
                "f09f4c97a0c72c7cc73cc17f21844dee062693ddce3d08f9213d80d6803f3b81"),
}
SEPARATE = {"bpf", "io_uring_setup", "io_uring_enter", "io_uring_register"}
# Names used by the NARF handler registry.
LINUX_NAMES = {
    "sigprocmask": "rt_sigprocmask", "sigreturn": "rt_sigreturn",
    "yield": "sched_yield", "send": "sendto", "recv": "recvfrom",
}
SHARED = {"acct", "remap_file_pages", "userfaultfd", "map_shadow_stack", "rseq_slice_yield"}
KNOWN = {
    "x86_64": SHARED | {"ustat", "sysfs", "modify_ldt", "iopl", "ioperm", "uretprobe", "uprobe"},
    "aarch64": SHARED | {"swapon", "swapoff"},
}


def reference(root, arch):
    filename, sha = TABLES[arch]
    data = (root / filename).read_bytes()
    if hashlib.sha256(data).hexdigest() != sha:
        raise ValueError(f"{filename} differs from Linux v7.3")
    abis = {"common", "64"}
    if arch == "aarch64":
        # arch/arm64/kernel/Makefile.syscalls, syscall_abis_64
        abis.update({"renameat", "rlimit", "memfd_secret"})
    result = {}
    for line in data.decode().splitlines():
        fields = line.partition("#")[0].split()
        if len(fields) < 4 or fields[1] not in abis or fields[3] == "sys_ni_syscall":
            continue
        number = int(fields[0])
        if number in result:
            raise ValueError(f"duplicate Linux {arch} number {number}")
        result[number] = fields[2]
    return result


def rust(path):
    return re.sub(r"//[^\n]*", "", path.read_text())


def mappings(source, arch):
    table = re.findall(
        rf'#\[cfg\(target_arch = "{arch}"\)\]\s*const LINUX_TABLE: [^=]+= &\[(.*?)\n\];',
        source, re.S,
    )
    if len(table) != 1:
        raise ValueError(f"expected one {arch} LINUX_TABLE")
    rows = {}
    for line in table[0].splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"\s*\(Syscall::(\w+),\s*(\d+)\),\s*", line)
        if not match:
            raise ValueError(f"unparsed {arch} row {line!r}")
        variant, number = match[1], int(match[2])
        if number in rows:
            # build_from_raw keeps the first entry for this intentional alias.
            if (arch, number, rows[number], variant) == ("aarch64", 22, "EpollPwait", "EpollWait"):
                continue
            raise ValueError(f"duplicate {arch} number {number}")
        rows[number] = variant
    return rows


def audit(arch, linux, rows, handlers):
    problems = []
    missing = set()
    total = 0
    for number, name in sorted(linux.items()):
        if name in SEPARATE:
            continue
        total += 1
        if number not in rows:
            print(f"  missing {number:3} {name}")
            missing.add(name)
            continue
        variant = rows[number]
        label = handlers.get(variant)
        if LINUX_NAMES.get(label, label) != name:
            problems.append(f"{number} {name} maps to {variant} ({label!r})")
    for number in rows.keys() - linux.keys():
        problems.append(f"unexpected number {number} ({rows[number]})")
    if missing != KNOWN[arch]:
        problems.append(f"changed gap list {sorted(missing ^ KNOWN[arch])}")
    print(f"  {total} in scope, {len(missing)} unmapped")
    for problem in problems:
        print(f"  ERROR {problem}")
    return not problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("linux", type=Path, help="Linux v7.3 source root")
    args = parser.parse_args()
    source = rust(SOURCE / "syscall.rs")
    handlers = {}
    for path in (SOURCE / "handlers").glob("*.inc.rs"):
        for variant, label in re.findall(
            r'\.install(?:_raw)?\(\s*Syscall::(\w+),\s*"([^"]+)"', rust(path)
        ):
            if handlers.setdefault(variant, label) != label:
                raise ValueError(f"conflicting labels for {variant}")
    print("Separate designs excluded on both architectures:", ", ".join(sorted(SEPARATE)))
    passed = True
    for arch in TABLES:
        print(arch)
        passed &= audit(arch, reference(args.linux, arch), mappings(source, arch), handlers)
    return int(not passed)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc
