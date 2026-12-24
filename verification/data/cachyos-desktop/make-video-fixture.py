#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: 2026 NARF contributors
# Linux interface credits: see LICENSES.md#linux-kernel-credits.
# Generated media and decoded-pixel checks follow NARF's
# verification/data/musl-demo/REGEN_amd_gl_rootfs.sh, a236a144a,
# https://github.com/hodgesds/narf.

"""Generate a self-contained VP9 browser fixture from an owned colour pattern."""

import argparse
import base64
import pathlib
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=pathlib.Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="narf-video-") as temporary:
        clip = pathlib.Path(temporary) / "green.webm"
        subprocess.run([
            "ffmpeg", "-nostdin", "-hide_banner", "-loglevel", "error",
            "-f", "lavfi", "-i", "color=c=0x00ff00:s=16x16:r=2",
            "-frames:v", "2", "-c:v", "libvpx-vp9", "-lossless", "1",
            "-threads", "1", str(clip),
        ], check=True, timeout=30)
        encoded = base64.b64encode(clip.read_bytes()).decode("ascii")
    args.output.write_text("""<!doctype html><html><body>WAITING
<video muted preload="auto"></video><script>
const video = document.querySelector('video');
video.addEventListener('loadeddata', () => {
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = 16;
  const ctx = canvas.getContext('2d');
  ctx.drawImage(video, 0, 0);
  const p = ctx.getImageData(8, 8, 1, 1).data;
  document.body.textContent = p[0] < 10 && p[1] > 245 && p[2] < 10 && p[3] === 255
    ? 'NARF-DESKTOP-VIDEO-PASS' : 'NARF-DESKTOP-VIDEO-FAIL:' + Array.from(p);
});
video.addEventListener('error', () => {
  document.body.textContent = 'NARF-DESKTOP-VIDEO-ERROR:' + video.error.code;
});
video.src = 'data:video/webm;base64,""" + encoded + "';\nvideo.load();</script></body></html>\n",
                           encoding="utf-8")


if __name__ == "__main__":
    main()
