# iDroid+ 0.10

iDroid+ is an optimized build of [iDroid](https://github.com/tiann/iDroid) based on the
upstream v0.10 (`main`) tree. It keeps the Android application package name
`com.antutu.ABenchMark`, so it can be installed over an existing build with the same
signing key, and reports version `0.10` (the `v0.10` git tag or the `build-apk.sh`
fallback).

## Synced from upstream v0.10

- Merged upstream iDroid v0.10 / `main` (964 commits since the v0.9 baseline), including
  the new GPU host, video encoder stream, macOS desktop, privilege helper, network/DNS,
  installer, and test suites.
- Upstream changes to the kernel, display, camera, firmware preparation, and host tools
  are kept as-is; the fork's features below were re-applied on top where they still add
  something upstream does not have.

## Optimizations in iDroid+ 0.10

### Startup and firmware preparation

- Guest bundle installation keeps upstream's stamp fast-skip and adds an APK manifest
  SHA-256 digest path plus streaming copies with a single reusable 64 KiB buffer. On a
  stamp miss (upgrade or first boot), unchanged files are verified in place without
  decompressing their archive copy, and files are replaced by rename so mapped files stay
  valid.
- Boot stats record guest-file and GPU-probe milestones; the timings are included in log
  archives for diagnosing startup.
- Setup Assistant state is preserved for iOS/iPadOS (fresh volumes run it, later boots
  keep completed or in-progress setup), and Settings can reopen Setup Assistant later
  while keeping user data (`fwprep setup`).

### Display, input, and refresh rate

- Reused 16-byte header buffer in the panel reader (no per-packet `ByteBuffer`
  allocation), bounded touch event pooling, and reset now recycles queued touch buffers.
- The display path reuses its frame staging buffer, coalesces superseded frames with
  deadline-aware pacing, skips redundant `ASurfaceTransaction` property writes, and drops
  no-op `setPanel` transactions.
- Refresh rate modes are kept from 0.9: Auto, Fixed (one mode up to 120 Hz, or 60 Hz for
  CPU scanout), 60 Hz, and 30 Hz. The fixed-refresh flag is carried compactly in bit 20 of
  the `POWER` packet's brightness field, and `IOMFBDisplayRefresh` is set even when the
  framebuffer has no `TimingElements`.
- On vivo/iQOO Snapdragon 8 Elite devices, prefer high-refresh modes in the 80–120 Hz
  range when the panel advertises faster modes, and enable low-latency touch handling.

### GPU

- Turnip keeps Mesa's shader disk cache enabled (`MESA_SHADER_CACHE_DISABLE=false`).
- The default iOS refresh mode is Fixed; the driver's host is started with production
  flags (verbose logging stays opt-in through `gpu-host.args`).
- The Mesa source lock pin is updated for the Turnip/gralloc integration.

### Kernel and network

- Swap-end records keep up to four layers and five events inline (`SwapList` with
  `unique_ptr`/`SwapSurfaceRelease`), removing heap allocations per decoded frame while
  preserving upstream's presentable-layer tracking.
- DNS lookups fall back to the launcher's Android resolver bridge when ikernel cannot
  connect to `dnsproxyd`; the bridge checks the app UID at both ends and respects the
  default network's Private DNS policy.
- Store/network diagnostics remain bounded per process.

### Performance tools

- `gpu/perf/capture.py` supports matching gesture windows for baseline and candidate
  captures, excludes idle gaps between gestures from long-frame counts, and fixes the
  presentation-rate denominator.

## Build and verification

Build with `scripts/build-apk.sh` (Android SDK Platform 37 / build-tools, NDK for native
code). Without a git tag the script reports version `0.10`.

The host-runnable test suites pass in this tree:

- `javac --release 8` compilation of the CI host test set, including `BundleAssetsTest`
  (fresh install, upgrade repair, stamp fast-skip, package manifest digest and fallback),
  `PanelOutboxTest`, `BootStatsTest`, `MacDesktopTest`, and the rest of the host suite.
- `python3 -m pytest tests/host/test_*.py gpu/perf/test_*.py` (60 passed, 1 device-only
  test skipped).
- `python3 tests/android/test_translations.py` (7 tests passed).

Real-device startup latency, camera latency, display mode, and presented FPS still require
an ADB-connected target. Use the capture tool with paired gesture windows for a repeatable
comparison:

```sh
python3 gpu/perf/capture.py candidate.txt --compare baseline.txt \
  --baseline-window 350 1350 --window 420 1420
```
