// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::sync::Arc;
use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
#[derive(Debug)]
struct Model(Arc<IrqSafeSpinLock<[u8; 48]>>);
impl Transport for Model {
    fn request(&self, op: u32, b: &mut [u8]) -> nic::Result<()> {
        match op {
            p::GET => b.copy_from_slice(&*self.0.lock()),
            p::SET => self.0.lock().copy_from_slice(b),
            p::CONFIGURE => {
                let mut state = self.0.lock();
                p::put(&mut *state, 16, p::get(b, 0));
                state[20..26].copy_from_slice(&b[4..10]);
            }
            p::PERMANENT => b.copy_from_slice(&[2, 1, 2, 3, 4, 5]),
            p::RESTART => {}
            _ => return Err(95),
        }
        Ok(())
    }
}
struct Interface(alloc::string::String);
impl Drop for Interface {
    fn drop(&mut self) {
        crate::iface::unregister(&self.0);
    }
}
fn nla(b: &mut Vec<u8>, kind: u16, value: &[u8]) {
    b.extend_from_slice(&((value.len() + 4) as u16).to_ne_bytes());
    b.extend_from_slice(&kind.to_ne_bytes());
    b.extend_from_slice(value);
    b.resize((b.len() + 3) & !3, 0);
}
fn rtl_controls_reach_driver_and_reject_unsupported_features() -> TestResult {
    let mut state = [0; 48];
    p::put(&mut state, 0, 0x3f);
    p::put(&mut state, 4, 0x7f);
    p::put(&mut state, 16, 1500);
    p::put(&mut state, 28, 0x38);
    p::put(&mut state, 32, 0x38);
    p::put(&mut state, 40, 2);
    p::put(&mut state, 44, 0x641);
    state[20..26].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    let state = Arc::new(IrqSafeSpinLock::new(state));
    let iface = Interface(crate::iface::register(
        "rtl-control%d",
        [2, 1, 2, 3, 4, 5],
        |_, _| Ok(()),
    ));
    crate::iface::set_device_control(&iface.0, TcbArc::new(Control(Model(state.clone()))));
    let mut ring = [0; 36];
    p::put(&mut ring, 0, 0x10);
    kt_assert_eq!(crate::ethtool::execute(&iface.0, &mut ring), Ok(()));
    kt_assert_eq!(p::get(&ring, 4), 256);
    kt_assert_eq!(p::get(&ring, 16), 256);
    for (cmd, len) in [(0x11, 36), (0x0e, 92), (0x0f, 92), (0x38, 8), (0x46, 24)] {
        let mut b = vec![0; len];
        p::put(&mut b, 0, cmd);
        kt_assert_eq!(crate::ethtool::execute(&iface.0, &mut b), Err(95));
    }
    kt_assert_eq!(crate::iface::try_set_mtu(&iface.0, 9000), Ok(()));
    kt_assert_eq!(p::get(&*state.lock(), 16), 9000);
    kt_assert_eq!(
        crate::iface::try_set_mac(&iface.0, [2, 6, 7, 8, 9, 10]),
        Ok(())
    );
    kt_assert_eq!(&state.lock()[20..26], &[2, 6, 7, 8, 9, 10]);
    let mut wol = [0; 20];
    p::put(&mut wol, 0, 6);
    p::put(&mut wol, 8, 0x20);
    kt_assert_eq!(crate::ethtool::execute(&iface.0, &mut wol), Ok(()));
    kt_assert_eq!(p::get(&*state.lock(), 12), 0x20);
    // Netlink EEE carries 2500baseT bit47, beyond the legacy ioctl bitmap.
    let mut header = Vec::new();
    let mut text = iface.0.as_bytes().to_vec();
    text.push(0);
    nla(&mut header, 2, &text);
    let mut req = Vec::new();
    nla(&mut req, 0x8001, &header);
    let context = crate::netlink_generic::RequestContext {
        net_ns_id: 0,
        admin: None,
        init_net_admin: true,
        net_admin: true,
        init_sys_admin: false,
        capable: true,
        portid: 0,
        ack_cookie: None,
    };
    let mut bitset = Vec::new();
    nla(&mut bitset, 1, &[]);
    nla(&mut bitset, 2, &64u32.to_ne_bytes());
    nla(&mut bitset, 4, &(1u64 << 47).to_ne_bytes());
    nla(&mut req, 0x8002, &bitset);
    nla(&mut req, 6, &[0]);
    kt_assert_eq!(
        crate::ethtool::handle_genl(24, &req, false, context).is_ok(),
        true
    );
    kt_assert_eq!(p::get(&*state.lock(), 28), 32);
    kt_assert_eq!(p::get(&*state.lock(), 4) & 64, 0);
    TestResult::Pass
}
kernel_test_in!(
    "net/ethtool",
    rtl_controls_reach_driver_and_reject_unsupported_features
);
