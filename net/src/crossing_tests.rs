// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a driver's domain leaves in the stack is memory that the others can
//! read. The driver here is a scope of the network drivers' domain, and the
//! readers run as a system call does.

use alloc::{string::String, sync::Arc, vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_memory::is_shared;
use narf_scheduler::domain_scope::NestedDomainScope;

use crate::{can, iface, raw_sock, softnet, tcp_stack};

const PEER: [u8; 6] = [2, 0, 0, 0, 0x63, 2];
/// An EtherType for local experiments: nothing but packet sockets takes it.
const ETHERTYPE: u16 = 0x88b5;

fn as_driver<R>(run: impl FnOnce() -> R) -> R {
    let _scope = NestedDomainScope::enter(DomainId::DRIVER_0);
    run()
}

fn as_syscall<R>(run: impl FnOnce() -> R) -> R {
    let _scope = NestedDomainScope::enter(DomainId::USERSPACE_K);
    run()
}

fn verdict(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// A frame of 200 bytes in the caller's own memory, as a receive ring that a
/// driver built in its domain holds it.
fn frame(mark: u8) -> Vec<u8> {
    let mut frame = vec![mark; 200];
    let _ = crate::pkt::write_eth_header(&mut frame, [0xff; 6], PEER, ETHERTYPE);
    frame
}

/// Without this the tests below would pass on a kernel that has one heap.
fn smoke_net_driver_scope_has_memory_of_its_own() -> TestResult {
    if as_driver(|| is_shared(frame(0).as_slice())) {
        return TestResult::Fail("a driver's frame is shared memory from the start");
    }
    if !as_driver(|| {
        let _stack = crate::crossing::into_stack();
        is_shared(frame(0).as_slice())
    }) {
        return TestResult::Fail("the step into the stack does not share");
    }
    if as_driver(|| {
        drop(crate::crossing::into_stack());
        is_shared(frame(0).as_slice())
    }) {
        return TestResult::Fail("the driver's memory is still shared after the stack returned");
    }
    TestResult::Pass
}
kernel_test_in!("net/crossing", smoke_net_driver_scope_has_memory_of_its_own);

/// Frames that a driver receives in its own memory reach a packet socket as
/// shared copies, on each way in.
fn smoke_net_received_frames_are_shared() -> TestResult {
    let name = iface::register("xdomrx%d", [2, 0, 0, 0, 0x63, 1], |_, _| Ok(()));
    let sock = raw_sock::PacketSock::create(0, raw_sock::SOCK_RAW, 0, 1 << 20);
    let result = (|| {
        iface::set_link_state(&name, true);
        iface::set_link_metadata(&name, true, None, None);
        let index = iface::ifindex_of(&name).ok_or("no device")?;
        sock.bind(None, index as i32, raw_sock::ETH_P_ALL.to_be())
            .map_err(|_| "bind")?;
        as_driver(|| {
            // The stack's own entries: a kernel-test boot installs no
            // handler for the driver's.
            tcp_stack::rx_handler(&name, &mut frame(1));
            tcp_stack::rx_handler_native(&name, &mut frame(2), None);
            if let Some(dev) = iface::lookup(&name) {
                let mut queued = Vec::new();
                {
                    // `netif_rx` takes the frame over, so its callers build
                    // it on the stack's side.
                    let _stack = crate::crossing::into_stack();
                    queued.extend_from_slice(&frame(3));
                }
                softnet::netif_rx(&dev, queued, softnet::Entry::Loopback);
            }
        });
        as_syscall(|| {
            for mark in 1..=3u8 {
                let record = sock.recv(false).map_err(|_| "a frame was not queued")?;
                if !is_shared(record.data.as_slice()) {
                    return Err("a queued frame is the driver's own memory");
                }
                if record.data.len() != 200 || record.data[14..].iter().any(|&b| b != mark) {
                    return Err("a queued frame has other bytes");
                }
            }
            Ok(())
        })
    })();
    sock.release();
    iface::unregister(&name);
    verdict(result)
}
kernel_test_in!("net/crossing", smoke_net_received_frames_are_shared);

/// What a driver tells the interface registry is read by `ip link`, sysfs and
/// ethtool.
fn smoke_net_registry_entries_are_shared() -> TestResult {
    let names: Vec<String> = as_driver(|| {
        (0..20)
            .map(|_| {
                let name = iface::register_with_driver(
                    "xdomreg%d",
                    [2, 0, 0, 0, 0x63, 3],
                    |_, _| Ok(()),
                    "xdom",
                    None,
                    String::from("0000:63:00.0"),
                );
                iface::set_driver_info(&name, "xdom", None, String::from("0000:63:00.1"));
                iface::set_driver_fw_version(&name, String::from("1.2.3"));
                name
            })
            .collect()
    });
    let result = as_syscall(|| {
        for index in 0..20 {
            // The list of names itself is the driver's: ask the registry.
            let wanted = iface::snapshot_all()
                .into_iter()
                .filter(|dev| dev.name.starts_with("xdomreg"))
                .nth(index)
                .ok_or("a device is missing")?;
            if !iface::__entry_is_shared(&wanted.name) {
                return Err("a registry entry holds the driver's own memory");
            }
        }
        Ok(())
    });
    as_driver(|| {
        for name in &names {
            iface::unregister(name);
        }
        drop(names);
    });
    verdict(result)
}
kernel_test_in!("net/crossing", smoke_net_registry_entries_are_shared);

#[derive(Debug)]
struct Quiet;

impl can::CanDevice for Quiet {
    fn transmit(&self, _frame: &can::CanFrame) -> Result<(), i32> {
        Ok(())
    }
    fn set_up(&self, _up: bool, _bitrate: u32, _data_bitrate: u32) -> Result<(), i32> {
        Ok(())
    }
    fn state(&self) -> can::CanState {
        can::CanState::ErrorActive
    }
}

/// A CAN controller's frames and state changes, reported from its interrupt.
fn smoke_net_can_frames_are_shared() -> TestResult {
    let Ok((name, ifindex)) = can::register_device("xdomcan%d", "xdom", false, Arc::new(Quiet))
    else {
        return TestResult::Fail("no CAN device");
    };
    let sock = can::CanSock::create(0, 1 << 20);
    let result = (|| {
        sock.bind(ifindex).map_err(|_| "bind")?;
        iface::set_link_state(&name, true);
        let dev = iface::uid_of(&name).ok_or("no device")?;
        let mut wire = [0u8; 16];
        wire[..4].copy_from_slice(&0x123u32.to_ne_bytes());
        wire[4] = 8;
        let sent = can::CanFrame::unpack(&wire).map_err(|_| "frame")?;
        as_driver(|| {
            for _ in 0..8 {
                can::deliver_rx(dev, &sent);
            }
        });
        if !sock.__queue_is_shared() {
            return Err("a queued frame is the driver's own memory");
        }
        as_syscall(|| {
            let mut buf = [0u8; 72];
            for _ in 0..8 {
                sock.recv(&mut buf, false)
                    .map_err(|_| "a frame is missing")?;
            }
            Ok(())
        })
    })();
    sock.release();
    can::unregister_device(&name);
    verdict(result)
}
kernel_test_in!("net/crossing", smoke_net_can_frames_are_shared);
