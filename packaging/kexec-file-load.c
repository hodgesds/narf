/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SPDX-FileCopyrightText: NARF contributors */
/* Linux kernel credits: see LICENSES.md. */

/*
 * kexec-file-load KERNEL INITRD CMDLINE: kexec_file_load(2) and nothing
 * else. `kexec -s` does not get as far as the system call with a NARF
 * bzImage: its own probe wants XLF_CAN_BE_LOADED_ABOVE_4G, which the
 * image does not claim (docs/KEXEC.md).
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* x86_64, the only architecture with a NARF bzImage. */
#define NR_KEXEC_FILE_LOAD 320

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s KERNEL INITRD CMDLINE\n", argv[0]);
        return 2;
    }
    int fds[2];
    for (int i = 0; i < 2; i++) {
        fds[i] = open(argv[i + 1], O_RDONLY | O_CLOEXEC);
        if (fds[i] < 0) {
            fprintf(stderr, "open %s: %s\n", argv[i + 1], strerror(errno));
            return 1;
        }
    }
    if (syscall(NR_KEXEC_FILE_LOAD, fds[0], fds[1],
                (unsigned long)strlen(argv[3]) + 1, argv[3], 0UL) != 0) {
        fprintf(stderr, "kexec_file_load: %s\n", strerror(errno));
        return 1;
    }
    return 0;
}
