# iDroid 0.9 optimization build

This repository contains the current engineering snapshot built from the iDroid 0.9
baseline. It keeps the Android application package name `com.antutu.ABenchMark` and is
intended to be installed over an existing build with the same signing key.

## Changes from the upstream baseline

- Startup asset installation uses the APK manifest's SHA-256 entries and only falls back
to byte comparison when a digest is unavailable or does not match. This reduces repeated
startup I/O and allocation work while still replacing damaged files.
- Boot and reset paths retain safe VM and dyld-cache state where possible. Mach-O metadata
and frequently used file objects are reused across the relevant lifecycle paths.
- Camera transport uses a bounded, reusable bridge with less copying and explicit
back-pressure. The camera provider and stream test cover the updated path.
- Display and panel transport reuse buffers, release display resources on lifecycle changes,
and keep outbox work bounded. The default render scale remains 3x.
- Network setup exposes the Android DNS configuration to the guest and keeps guest
loopback services isolated from outbound forwarding.
- GPU host and guest changes retain pipeline refusal answers, size results, and runtime
cache generations. The Mesa source lock is updated for the Turnip/gralloc integration.
- The frame-performance tools now support matching gesture windows for baseline and
candidate captures. They exclude the idle gap between gestures from long-frame counts and
correct the presentation-rate denominator.
- Firmware preparation and setup paths include safer recovery and setup-state handling.

## Build artifact

The current host-built ARM64 APK is `iDroid-v0.9-728.apk`. It has package name
`com.antutu.ABenchMark`, version code 728, v2/v3 APK signatures, and the Android debug
certificate used by the preceding 718–727 artifacts. The APK is kept outside the source
tree in the build workspace and is not a firmware image.

## Verification

The host frame tool tests pass with 18 tests and one device-only test skipped. The APK was
checked with `apksigner verify`, `aapt2 dump badging`, ZIP extraction, and a certificate
fingerprint comparison against version 727.

Real-device startup latency, camera latency, display mode, and presented FPS still require
an ADB-connected target. The current environment reports no connected ADB device, so no
claim about 80–120 FPS or a two-second camera delay is presented as a phone measurement.
Use the capture tool with paired gesture windows for a repeatable comparison:

```sh
python3 gpu/perf/capture.py candidate.txt --compare baseline.txt \
  --baseline-window 350 1350 --window 420 1420
```
