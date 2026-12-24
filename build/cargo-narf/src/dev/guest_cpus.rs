// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Where the CPUs of a hung guest are.
//!
//! A guest that stops printing says nothing about itself, and the test it was
//! in names the suspect but not the loop. Before such a guest is killed, the
//! registers of every CPU are read over QEMU's machine protocol, and the top
//! of its stack, whose return addresses are the way there.
//!
//! The addresses are the running kernel's, KASLR slide included. On x86_64
//! the `IDT=` line gives the slide: it holds the address of the kernel's one
//! IDT (`nm` names it).

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

/// Words of the stack to print for a CPU that is running.
const STACK_WORDS: usize = 96;
/// The same for a halted one, which is idle or waits in a test.
const HALTED_STACK_WORDS: usize = 48;
/// The size of `sockaddr_un.sun_path`, its final NUL included.
const MAX_SOCKET_PATH: usize = 108;
/// A QEMU that takes longer than this to answer is not going to.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// The control socket of one boot, removed when this goes.
pub(super) struct Socket(PathBuf);

impl Socket {
    /// A socket path that no other boot of this host uses. `None` when the
    /// temporary directory's name is one QEMU would refuse to boot with: too
    /// long for a socket, or with a comma, which ends the option.
    pub(super) fn new() -> Option<Self> {
        use std::sync::atomic::{AtomicU32, Ordering};
        static BOOT: AtomicU32 = AtomicU32::new(0);
        let boot = BOOT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("narf-qmp-{}-{boot}", std::process::id()));
        let name = path.to_str()?;
        (name.len() < MAX_SOCKET_PATH && !name.contains(',')).then_some(Self(path))
    }

    pub(super) fn qemu_args(&self) -> [String; 2] {
        [
            "-qmp".into(),
            format!("unix:{},server=on,wait=off", self.0.display()),
        ]
    }

    /// Where every CPU of the guest is, as text.
    pub(super) fn report(&self) -> Result<String> {
        let mut qmp = Qmp::connect(&self.0)?;
        // Hold the guest still, so that a stack fits its registers.
        qmp.execute(&json!({"execute": "stop"}))?;
        let registers = qmp.monitor(0, "info registers -a")?;
        let mut out = String::new();
        for (index, cpu) in cpus(&registers).into_iter().enumerate() {
            for line in cpu.interesting() {
                out.push_str(line);
                out.push('\n');
            }
            let Some(sp) = cpu.stack_pointer() else {
                continue;
            };
            let words = if cpu.is_halted() {
                HALTED_STACK_WORDS
            } else {
                STACK_WORDS
            };
            match qmp.monitor(index, &format!("x/{words}gx 0x{sp:x}")) {
                Ok(stack) => out.push_str(&stack.replace('\r', "")),
                // The registers are worth more than the stacks.
                Err(e) => {
                    out.push_str(&format!("stack not read: {e:#}\n"));
                    break;
                }
            }
        }
        Ok(out)
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct Qmp {
    reader: BufReader<UnixStream>,
}

impl Qmp {
    fn connect(path: &Path) -> Result<Self> {
        let stream = UnixStream::connect(path)
            .with_context(|| format!("connect to QEMU at {}", path.display()))?;
        stream.set_read_timeout(Some(ANSWER_TIMEOUT))?;
        stream.set_write_timeout(Some(ANSWER_TIMEOUT))?;
        let mut qmp = Self {
            reader: BufReader::new(stream),
        };
        qmp.execute(&json!({"execute": "qmp_capabilities"}))?;
        Ok(qmp)
    }

    /// Send `command` and wait for its answer, past the greeting and events.
    fn execute(&mut self, command: &Value) -> Result<Value> {
        let mut stream = self.reader.get_ref();
        stream.write_all(format!("{command}\n").as_bytes())?;
        loop {
            let mut line = String::new();
            let read = self.reader.read_line(&mut line);
            if read.with_context(|| format!("wait for QEMU to answer {command}"))? == 0 {
                bail!("QEMU closed its control socket");
            }
            let mut answer: Value = serde_json::from_str(&line)?;
            if let Some(error) = answer.get("error") {
                bail!("QEMU refused {command}: {error}");
            }
            if let Some(value) = answer.get_mut("return") {
                return Ok(value.take());
            }
        }
    }

    /// A command of QEMU's human monitor, as seen by `cpu`.
    fn monitor(&mut self, cpu: usize, line: &str) -> Result<String> {
        let answer = self.execute(&json!({
            "execute": "human-monitor-command",
            "arguments": {"command-line": line, "cpu-index": cpu},
        }))?;
        Ok(answer.as_str().unwrap_or_default().to_owned())
    }
}

/// One CPU's part of `info registers -a`.
struct Cpu<'a>(&'a str);

/// Split `info registers -a` at its `CPU#n` lines.
fn cpus(registers: &str) -> Vec<Cpu<'_>> {
    let mut starts: Vec<usize> = registers.match_indices("CPU#").map(|(at, _)| at).collect();
    starts.push(registers.len());
    starts
        .windows(2)
        .map(|pair| Cpu(&registers[pair[0]..pair[1]]))
        .collect()
}

impl<'a> Cpu<'a> {
    /// The CPU's number, its general registers and, on x86_64, the control
    /// registers and the IDT. Not the segments, the FPU or the vectors.
    fn interesting(&self) -> impl Iterator<Item = &'a str> {
        const X86_64: [&str; 10] = [
            "RAX=", "RSI=", "R8 =", "R12=", "RIP=", "IDT=", "CR0=", "EAX=", "ESI=", "EIP=",
        ];
        const AARCH64: [&str; 5] = ["PC=", "X0", "X1", "X2", "PSTATE="];
        let text: &'a str = self.0;
        text.lines().map(str::trim_end).filter(|line| {
            let line = line.trim_start();
            line.starts_with("CPU#")
                || X86_64.iter().any(|start| line.starts_with(start))
                || AARCH64.iter().any(|start| line.starts_with(start))
        })
    }

    /// Whether the CPU waits for an interrupt (`HLT=1`, which x86 alone
    /// shows).
    fn is_halted(&self) -> bool {
        self.0.contains("HLT=1")
    }

    /// `RSP=` on x86_64, ` SP=` on aarch64. `None` for a CPU that has none
    /// yet.
    fn stack_pointer(&self) -> Option<u64> {
        let (_, rest) = self.0.split_once("SP=")?;
        let digits = rest.split_whitespace().next()?;
        u64::from_str_radix(digits, 16).ok().filter(|sp| *sp != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::cpus;

    #[test]
    fn x86_64_registers_split_by_cpu() {
        let registers = "\r\nCPU#0\r\n\
            RAX=0000000000000001 RBX=0 RCX=0 RDX=0\r\n\
            RSI=0 RDI=0 RBP=0 RSP=ffffa00000012340\r\n\
            RIP=ffffffff80001000 RFL=00000046 [---Z-P-] CPL=0 II=0 A20=1 SMM=0 HLT=0\r\n\
            ES =0010 0000000000000000 ffffffff 00c09300 DPL=0 DS   [-WA]\r\n\
            IDT=     ffffffff80400000 00000fff\r\n\
            XMM00=0000000000000000 0000000000000000\r\n\r\nCPU#1\r\n\
            RSI=0 RDI=0 RBP=0 RSP=ffffa00000022340\r\n\
            RIP=ffffffff80002000 RFL=00000246 [---Z-P-] CPL=0 II=0 A20=1 SMM=0 HLT=1\r\n";
        let cpus = cpus(registers);
        assert_eq!(cpus.len(), 2);
        assert!(!cpus[0].is_halted());
        assert!(cpus[1].is_halted());
        assert_eq!(cpus[0].stack_pointer(), Some(0xffff_a000_0001_2340));
        let kept: Vec<&str> = cpus[0]
            .interesting()
            .filter_map(|line| line.get(..4))
            .collect();
        assert_eq!(kept, ["CPU#", "RAX=", "RSI=", "RIP=", "IDT="]);
    }

    #[test]
    fn aarch64_stack_pointer_is_found() {
        let registers = "\r\nCPU#0\r\n \
            PC=ffff000040081000 X00=0000000000000000 X01=0000000000000001\r\n\
            X29=ffff000040f01f00 X30=ffff000040082000  SP=ffff000040f01ef0\r\n\
            PSTATE=800003c5 N--- EL1h\r\n";
        let cpus = cpus(registers);
        assert_eq!(cpus.len(), 1);
        assert_eq!(cpus[0].stack_pointer(), Some(0xffff_0000_40f0_1ef0));
        assert_eq!(cpus[0].interesting().count(), 4);
    }
}
