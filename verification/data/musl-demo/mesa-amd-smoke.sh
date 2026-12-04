#!/bin/busybox sh
# Mesa AMD smoke (milestone 9). Each step's stdout+stderr goes to the
# console; IOCTL lines are the LD_PRELOAD recorder (narf_ioctl_trace.so).
# Verdict lines: MESA-AMD-OK / MESA-AMD-FAIL, plus MESA-AMD-HW=<class> when
# an amdgpu node exists (amd = radeonsi rendered; anything else = fallback).
echo "MESA-AMD-SMOKE-START $(cat /etc/narf-mesa-amd.buildinfo 2>/dev/null | head -1)"
[ -e /proc/self ] || mount -t proc proc /proc 2>/dev/null
[ -d /sys/class ] || mount -t sysfs sysfs /sys 2>/dev/null
WORK=${MESA_AMD_SMOKE_WORK:-/tmp/mesa-amd}
mkdir -p "$WORK" && cd "$WORK" || exit 1
export HOME="$WORK" XDG_RUNTIME_DIR="$WORK" XDG_CACHE_HOME="$WORK/cache"
PROBE=${MESA_AMD_PROBE:-/usr/bin/mesa_amd_probe}
REQUIRE_HW=${MESA_AMD_REQUIRE_HW:-0}
case "$REQUIRE_HW" in 0|1) ;; *) echo "MESA-AMD-FAIL invalid MESA_AMD_REQUIRE_HW"; exit 1 ;; esac
export EGL_LOG_LEVEL=info LIBGL_DEBUG=verbose MESA_LOG_LEVEL=info
TRACE=${MESA_AMD_TRACE-/usr/lib/narf/narf_ioctl_trace.so}
ls -l /dev/dri 2>&1
FAIL=0

# step <name> <must-succeed:1|0> cmd...  — a signal (rc 129..192, the
# shell's 128 + signo) always fails; ffmpeg's negative AVERROR exits
# (251..255) are ordinary errors.
step() {
    name=$1; must=$2; shift 2
    echo "MESA-AMD-STEP $name begin"
    "$@" > "$name.log" 2>&1
    rc=$?
    cat "$name.log"
    if [ "$rc" -gt 128 ] && [ "$rc" -le 192 ]; then
        echo "MESA-AMD-STEP $name CRASH rc=$rc"; FAIL=1
    elif [ "$must" = 1 ] && [ "$rc" != 0 ]; then
        echo "MESA-AMD-STEP $name FAIL rc=$rc"; FAIL=1
    else
        echo "MESA-AMD-STEP $name done rc=$rc"
    fi
}

step libs 1 "$PROBE" libs
step drm 1 env LD_PRELOAD=$TRACE "$PROBE" drm
AMD=$(sed -n 's/.*drm result amdgpu_nodes=\([0-9]*\).*/\1/p' drm.log)
[ -n "$AMD" ] || { echo "MESA-AMD-STEP drm no-result"; FAIL=1; AMD=0; }

step vk-radv 1 env LD_PRELOAD=$TRACE RADV_DEBUG=startup \
    VK_DRIVER_FILES=${MESA_AMD_RADV_ICD:-/usr/share/vulkan/icd.d/radeon_icd.x86_64.json} "$PROBE" vk
RADV=$(sed -n 's/.*vk result=ok devices=\([0-9]*\).*/\1/p' vk-radv.log)
# RADV opens render nodes only, so it can see at most the amdgpu nodes
# libdrm_amdgpu accepted (card + render node of one GPU count twice there).
if [ -z "$RADV" ] || { [ "$AMD" = 0 ] && [ "$RADV" != 0 ]; }; then
    echo "MESA-AMD-STEP vk-radv unexpected devices=$RADV amdgpu_nodes=$AMD"; FAIL=1
fi

if [ "$REQUIRE_HW" = 0 ]; then
step vk-lavapipe 1 env VK_DRIVER_FILES=/usr/share/vulkan/icd.d/lvp_icd.x86_64.json "$PROBE" vk
grep -q 'vk result=ok devices=[1-9]' vk-lavapipe.log || { echo "MESA-AMD-STEP vk-lavapipe no-device"; FAIL=1; }
fi

# The compositor's view: GBM/EGL on every node with the loader's own choice.
step egl-default 1 env LD_PRELOAD=$TRACE "$PROBE" egl
# radeonsi forced onto every node: on a non-amdgpu node the amdgpu winsys
# must refuse and EGL must fall back (or fail init) without crashing.
step egl-radeonsi 1 env LD_PRELOAD=$TRACE MESA_LOADER_DRIVER_OVERRIDE=radeonsi "$PROBE" egl
if [ "$AMD" = 0 ] && grep -q 'class=amd' egl-radeonsi.log; then
    echo "MESA-AMD-STEP egl-radeonsi claims AMD rendering without an amdgpu node"; FAIL=1
fi
# The software fallback the desktop images use today. GBM decides its
# driver before EGL sees LIBGL_ALWAYS_SOFTWARE, so a compositor that must
# stay on the CPU renderer sets GBM_ALWAYS_SOFTWARE too.
if [ "$REQUIRE_HW" = 0 ]; then
step egl-swrast 1 env LIBGL_ALWAYS_SOFTWARE=1 GBM_ALWAYS_SOFTWARE=1 "$PROBE" egl
if ! grep -q 'class=llvmpipe' egl-swrast.log ||
   grep 'class=' egl-swrast.log | grep -qv 'class=llvmpipe'; then
    echo "MESA-AMD-STEP egl-swrast not all llvmpipe"; FAIL=1
fi
fi

# Video: the radeonsi VA-API driver on every render node. Without an amdgpu
# node vaInitialize must fail with a VA status (no VA display claims AMD),
# vainfo and ffmpeg's VA hwaccel must exit with an error, never a signal.
step va 1 env LD_PRELOAD=$TRACE LIBVA_DRIVER_NAME=radeonsi "$PROBE" va
AMD_VA=$(sed -n 's/.*va result=ok amd_va=\([0-9]*\).*/\1/p' va.log)
if [ -z "$AMD_VA" ] || { [ "$AMD" = 0 ] && [ "$AMD_VA" != 0 ]; }; then
    echo "MESA-AMD-STEP va unexpected amd_va=$AMD_VA amdgpu_nodes=$AMD"; FAIL=1
fi
NODE=$(ls /dev/dri/renderD* 2>/dev/null | head -1)
if [ -n "$NODE" ] && [ "${MESA_AMD_VIDEO_PROBES:-1}" = 1 ]; then
    step vainfo 0 env LIBVA_DRIVER_NAME=radeonsi /usr/bin/vainfo --display drm --device "$NODE"
    step ffmpeg-vaapi 0 env LIBVA_DRIVER_NAME=radeonsi /usr/bin/ffmpeg -v error -nostdin \
        -hwaccel vaapi -hwaccel_device "$NODE" -hwaccel_output_format vaapi \
        -i /video/h264.mkv -vf hwdownload,format=nv12 -f md5 -
fi

if [ "$AMD" != 0 ]; then
    if grep -q 'class=amd' egl-default.log && grep -q 'driver=RADV' vk-radv.log; then
        echo "MESA-AMD-HW=amd radeonsi+RADV active"
    else
        echo "MESA-AMD-HW=fallback amdgpu node present but Mesa did not use it"
    fi
fi
if [ "$REQUIRE_HW" = 1 ]; then
    # A rendered triangle and readback must succeed on an actual AMD node.
    # Forcing radeonsi alone is insufficient: EGL can silently use swrast.
    if [ "$AMD" = 0 ] || [ -z "$RADV" ] || [ "$RADV" = 0 ] ||
       ! grep -q 'vendor=0x1002 .*driver=RADV' vk-radv.log ||
       ! grep -q '^MESAPROBE egl gbm .*class=amd' egl-default.log ||
       ! grep -q 'egl result=ok' egl-default.log ||
       ! grep -q '^MESAPROBE egl gbm .*class=amd' egl-radeonsi.log ||
       ! grep -q 'egl result=ok' egl-radeonsi.log ||
       grep -Eiq 'class=(llvmpipe|softpipe|lavapipe|virgl|other)|renderer="[^"]*(llvmpipe|softpipe|lavapipe)' egl-default.log egl-radeonsi.log; then
        echo "MESA-AMD-STEP hardware-required FAIL missing GPU, fallback, or incomplete hardware probe"
        FAIL=1
    else
        echo "MESA-AMD-STEP hardware-required PASS AMD GBM/EGL readback and RADV enumeration"
    fi
fi
echo "MESA-AMD-SUMMARY amdgpu_nodes=$AMD radv_devices=$RADV amd_va=$AMD_VA ioctls=$(cat *.log | grep -c '^IOCTL ')"
if [ "$FAIL" = 0 ]; then echo "MESA-AMD-OK"; exit 0; else echo "MESA-AMD-FAIL"; exit 1; fi
