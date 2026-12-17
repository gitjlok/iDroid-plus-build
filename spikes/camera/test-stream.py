#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read previews and stills from each Camera2 stream of a foreground iDroid app."""
import argparse
import json
import select
import struct
import subprocess


def check_stream(run_as, name, mode, shots, preview_ack):
    with subprocess.Popen([*run_as, "toybox", "nc", "-W", "8", "-U", "files/camera.sock"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as link:
        try:
            link.stdin.write(bytes([mode + 3 if preview_ack else mode]))
            link.stdin.flush()
            pw, ph, sw, sh = struct.unpack("<4I", link.stdout.read(16))
            for w, h in ((pw, ph), (sw, sh)):
                if min(w, h) < 2 or (w | h) & 1 or w * h > 4096 * 3072:
                    raise ValueError(f"{name} announced invalid dimensions {w} × {h}")
            previews, previous, stills = 0, None, 0
            waiting_for_stills = False
            for _ in range(80):
                kind, timestamp = struct.unpack("<BQ", link.stdout.read(9))
                if kind not in (0, 1):
                    raise ValueError(f"{name} sent unknown frame kind {kind}")
                w, h = (sw, sh) if kind else (pw, ph)
                length = w * h * 3 // 2
                if len(link.stdout.read(length)) != length:
                    raise EOFError(f"{name} closed mid-frame")
                if kind:
                    stills += 1
                    if previews < 6 or stills > shots:
                        raise RuntimeError(f"{name} sent an unrequested still")
                    if waiting_for_stills and stills == shots:
                        waiting_for_stills = False
                        link.stdin.write(b"\x02")
                        link.stdin.flush()
                else:
                    if waiting_for_stills:
                        raise RuntimeError(f"{name} sent a second preview before acknowledgment")
                    if previous is not None and timestamp <= previous:
                        raise ValueError(f"{name} preview timestamp did not advance")
                    previous = timestamp
                    previews += 1
                    if previews == 6:
                        if preview_ack and select.select([link.stdout], [], [], 0.35)[0]:
                            raise RuntimeError(f"{name} sent data while the preview was unacknowledged")
                        link.stdin.write(b"\x01" * shots)
                        link.stdin.flush()
                        waiting_for_stills = preview_ack
                    elif preview_ack:
                        link.stdin.write(b"\x02")
                        link.stdin.flush()
                if stills == shots and previews >= 10:
                    print(f"{name}: {previews} previews at {pw} × {ph}, {stills} still(s) at {sw} × {sh}")
                    return
            raise RuntimeError(f"{name}: {stills}/{shots} stills and {previews} previews")
        finally:
            link.terminate()


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--package", default="dev.idroid.panel")
parser.add_argument("--burst", action="store_true", help="request two stills in one write")
parser.add_argument("--preview-ack", action="store_true",
                    help="hold a preview unacknowledged through a still capture")
args = parser.parse_args()
run_as = ["adb", "shell", "-T", "run-as", args.package]
inventory = json.loads(subprocess.check_output([*run_as, "cat", "files/camera-capabilities.json"]))
lenses = [(name, mode) for name, mode in
          (("Back Camera", 5), ("Back Ultra Wide Camera", 6), ("Front Camera", 7)) if name in inventory]
if not lenses:
    parser.exit(message="No front or rear YUV camera in the inventory.\n")
for name, mode in [*lenses, lenses[0]]:
    check_stream(run_as, name, mode, 2 if args.burst else 1, args.preview_ack)
