//! Exercise the maintained smoke script with deterministic external-probe
//! transcripts. These tests do not initialize EGL or access GPU ioctls.
//! Run: rustc --edition=2021 --test verification/data/musl-demo/mesa_amd_gate_tests.rs
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn fixture() -> Fixture {
    let dir = std::env::temp_dir().join(format!(
        "narf-mesa-gate-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).unwrap();
    let probe = dir.join("probe");
    fs::write(&probe,r##"#!/bin/sh
case "$1" in
libs) [ "${FAKE_CRASH:-0}" = 0 ] || exit 139 ;;
drm) echo "MESAPROBE drm result amdgpu_nodes=${FAKE_AMD:-2}" ;;
vk)
  case "$VK_DRIVER_FILES" in *lvp_*) echo 'MESAPROBE vk result=ok devices=1' ;;
  *)
    echo "MESAPROBE vk device[0] vendor=${FAKE_VENDOR:-0x1002} device=0x1900 type=1 driver=${FAKE_VK:-RADV}"
    echo "MESAPROBE vk result=ok devices=${FAKE_DEVICES:-1}" ;;
  esac ;;
egl)
  if [ "${LIBGL_ALWAYS_SOFTWARE:-0}" = 1 ]; then renderer=llvmpipe; else renderer=${FAKE_RENDERER:-amd}; fi
  if [ "${FAKE_GBM:-1}" = 1 ]; then kind=gbm; else kind=device; fi
  echo "MESAPROBE egl $kind renderer=\"$renderer\" class=$renderer gl=3.2"
  [ "${FAKE_MIXED:-0}" = 0 ] || echo 'MESAPROBE egl device renderer="llvmpipe" class=llvmpipe gl=3.2'
  if [ "${FAKE_PIXELS:-ok}" != ok ]; then echo 'MESAPROBE egl result=FAIL'; exit 1; fi
  echo 'MESAPROBE egl result=ok' ;;
va) echo 'MESAPROBE va result=ok amd_va=0' ;;
*) exit 1 ;;
esac
"##).unwrap();
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o755)).unwrap();
    Fixture(dir)
}
fn run(strict: bool, env: &[(&str, &str)]) -> (Output, String) {
    let f = fixture();
    let script = PathBuf::from(file!())
        .parent()
        .unwrap()
        .join("mesa-amd-smoke.sh");
    let script = fs::canonicalize(script).unwrap();
    let mut cmd = Command::new("sh");
    cmd.arg(script)
        .env("MESA_AMD_PROBE", f.0.join("probe"))
        .env("MESA_AMD_SMOKE_WORK", f.0.join("work"))
        .env("MESA_AMD_TRACE", "")
        .env("MESA_AMD_VIDEO_PROBES", "0")
        .env("MESA_AMD_REQUIRE_HW", if strict { "1" } else { "0" })
        .env_remove("LIBGL_ALWAYS_SOFTWARE")
        .env_remove("GBM_ALWAYS_SOFTWARE")
        .env_remove("MESA_LOADER_DRIVER_OVERRIDE")
        .env_remove("GALLIUM_DRIVER");
    for (k, v) in env {
        cmd.env(k, v);
    }
    let output = cmd.output().unwrap();
    let text = String::from_utf8(output.stdout.clone()).unwrap();
    if strict {
        assert!(!text.contains("MESA-AMD-STEP egl-swrast"));
        assert!(!text.contains("MESA-AMD-STEP vk-lavapipe"));
    }
    (output, text)
}
fn fails(env: &[(&str, &str)]) {
    let (output, text) = run(true, env);
    assert!(!output.status.success(), "{text}");
    assert!(text.lines().any(|l| l == "MESA-AMD-FAIL"), "{text}");
    assert!(!text.lines().any(|l| l == "MESA-AMD-OK"), "{text}");
}
#[test]
fn strict_requires_amd_radv_and_successful_egl_pixels() {
    let (output, text) = run(true, &[]);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("hardware-required PASS"));
    assert!(text.lines().any(|l| l == "MESA-AMD-OK"));
    for env in [
        vec![("FAKE_AMD", "0")],
        vec![("FAKE_DEVICES", "0")],
        vec![("FAKE_VK", "LAVAPIPE")],
        vec![("FAKE_VENDOR", "0x10005")],
        vec![("FAKE_PIXELS", "bad")],
        vec![("FAKE_GBM", "0")],
        vec![("FAKE_CRASH", "1")],
    ] {
        fails(&env);
    }
}
#[test]
fn strict_rejects_every_software_renderer_and_mixed_results() {
    for renderer in ["llvmpipe", "softpipe", "lavapipe", "virgl", "other"] {
        fails(&[("FAKE_RENDERER", renderer)]);
    }
    fails(&[("FAKE_MIXED", "1")]);
}
#[test]
fn compatibility_mode_retains_the_qemu_fallback_probe() {
    let (output, text) = run(
        false,
        &[
            ("FAKE_AMD", "0"),
            ("FAKE_DEVICES", "0"),
            ("FAKE_RENDERER", "llvmpipe"),
        ],
    );
    assert!(output.status.success(), "{text}");
    assert!(text.contains("MESA-AMD-STEP egl-swrast"));
    assert!(text.contains("MESA-AMD-STEP vk-lavapipe"));
    assert!(text.lines().any(|l| l == "MESA-AMD-OK"));
}
#[test]
fn any_mode_returns_failure_for_wrong_pixels() {
    let (output, text) = run(false, &[("FAKE_PIXELS", "bad")]);
    assert!(!output.status.success(), "{text}");
    assert!(text.lines().any(|l| l == "MESA-AMD-FAIL"));
}
