/* Real Linux cryptsetup client smoke. Uses only disposable guest disks. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void fail(const char *step) {
    printf("NARF-DM-FAIL: %s (errno=%d)\n", step, errno);
    exit(1);
}

static int command(char *const argv[]) {
    printf("NARF-DM-RUN: %s %s\n", argv[0], argv[1]);
    pid_t pid = fork();
    if (pid < 0) fail("fork");
    if (!pid) {
        execv(argv[0], argv);
        _exit(127);
    }
    int status;
    if (waitpid(pid, &status, 0) != pid) fail("waitpid");
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128;
}

static void expect_file(const char *path, const char *expected) {
    char buffer[128];
    int fd = open(path, O_RDONLY);
    if (fd < 0) fail(path);
    ssize_t n = read(fd, buffer, sizeof(buffer));
    close(fd);
    if (n != (ssize_t)strlen(expected) || memcmp(buffer, expected, n))
        fail("plaintext read mismatch");
}

/* Exercise the saved SYSCALL frame from a real parked userspace task. */
static void check_parked_syscall(void) {
    int channel[2];
    if (pipe(channel)) fail("syscall-frame pipe");
    pid_t child = fork();
    if (child < 0) fail("syscall-frame fork");
    if (!child) {
        close(channel[1]);
        char byte;
        _exit(read(channel[0], &byte, 1) == 1 && byte == 'Q' ? 0 : 1);
    }
    close(channel[0]);
    char path[64], buffer[512];
    snprintf(path, sizeof(path), "/proc/%d/syscall", child);
    int found = 0;
    for (int attempt = 0; attempt < 200; ++attempt) {
        int fd = open(path, O_RDONLY);
        if (fd >= 0) {
            ssize_t count = read(fd, buffer, sizeof(buffer) - 1);
            close(fd);
            if (count > 0) {
                buffer[count] = 0;
                unsigned long long nr, arg;
                if (sscanf(buffer, "%llu %llx", &nr, &arg) == 2 &&
                    nr == 0 && arg == (unsigned)channel[0]) {
                    found = 1;
                    break;
                }
            }
        }
        usleep(10000);
    }
    if (write(channel[1], "Q", 1) != 1) fail("wake parked syscall");
    close(channel[1]);
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
        WEXITSTATUS(status) || !found) fail("parked syscall frame");
    puts("NARF-DM-SYSCALL-FRAME-PASS");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    setenv("PATH", "/usr/bin:/bin:/sbin", 1);
    setenv("LD_LIBRARY_PATH", "/usr/lib64:/lib64", 1);
    mkdir("/run", 0755);
    mkdir("/run/cryptsetup", 0700);
    mkdir("/data", 0755);
    puts("NARF-DM-BEGIN");
    check_parked_syscall();

    char *version[] = {"/usr/bin/cryptsetup", "--version", NULL};
    char *dmversion[] = {"/usr/bin/dmsetup", "version", NULL};
    char *wrong[] = {"/usr/bin/cryptsetup", "open", "--debug", "--type", "luks",
                    "--batch-mode", "--key-file", "/wrong-password",
                    "/dev/nvme0n1", "data", NULL};
    char *unlock[] = {"/usr/bin/cryptsetup", "open", "--debug", "--type", "luks",
                     "--batch-mode", "--key-file", "/fixture-password",
                     "/dev/nvme0n1", "data", NULL};
    char *status[] = {"/usr/bin/cryptsetup", "status", "data", NULL};
    char *close_mapping[] = {"/usr/bin/cryptsetup", "close", "data", NULL};
    if (command(version) || command(dmversion)) fail("DM version negotiation");
    if (!command(wrong) || !access("/dev/mapper/data", F_OK))
        fail("wrong passphrase exposed a mapping");
    if (command(unlock)) fail("cryptsetup open");
    if (command(status)) fail("cryptsetup status");
    if (mount("/dev/mapper/data", "/data", "btrfs", 0, "subvolid=5"))
        fail("mount mapped Btrfs");
    expect_file("/data/preexisting", "NARF-DM-PREEXISTING\n");
    const char proof[] = "NARF-DM-PERSISTED\n";
    int fd = open("/data/proof", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) fail("create proof");
    if (write(fd, proof, sizeof(proof) - 1) != sizeof(proof) - 1 || fsync(fd))
        fail("write/fsync proof");
    close(fd);
    if (!command(close_mapping)) fail("removed mounted mapping");
    if (umount("/data")) fail("unmount mapped Btrfs");
    if (command(close_mapping)) fail("cryptsetup close");
    if (!access("/dev/mapper/data", F_OK)) fail("stale mapper alias");
    /* Reopening proves teardown and a second activation preserve data. */
    if (command(unlock)) fail("cryptsetup reopen");
    if (mount("/dev/mapper/data", "/data", "btrfs", MS_RDONLY, "subvolid=5"))
        fail("remount mapped Btrfs");
    expect_file("/data/proof", proof);
    if (umount("/data") || command(close_mapping)) fail("final teardown");
    puts("NARF-DM-PASS");
    return 0;
}
