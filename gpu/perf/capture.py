#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Record SurfaceFlinger presentation timings while the user operates iDroid."""

import argparse
import re
import shlex
import subprocess
import sys
import time
from bisect import bisect_left, bisect_right
from decimal import Decimal, InvalidOperation
from pathlib import Path

from gaps import report as report_gaps
from present import MAX_INT64, read_capture, report, report_cadence


LAYER = re.compile(r"iDroid panel#[0-9]+")


def adb_shell(*args):
    result = subprocess.run(["adb", "shell", shlex.join(args)], capture_output=True, text=True, timeout=5)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip() or "adb shell failed")
    return result.stdout


def check_focus(package):
    focus = adb_shell("dumpsys", "window", "windows")
    component = re.compile(r"\s" + re.escape(package) + r"/[^\s}]+")
    if not any(component.search(line) for line in focus.splitlines() if "mCurrentFocus=" in line):
        raise RuntimeError(f"{package} must be in the foreground at the start and end of the capture")


def snapshot(layer):
    rows = []
    for line in adb_shell("dumpsys", "SurfaceFlinger", "--latency", layer).splitlines():
        if line.strip():
            try:
                rows.append(tuple(map(int, line.split())))
            except ValueError:
                raise RuntimeError(f"SurfaceFlinger did not return timings for {layer}: {line}") from None
    if not rows or len(rows[0]) != 1 or any(len(row) != 3 for row in rows[1:]):
        raise RuntimeError(f"SurfaceFlinger did not return a latency snapshot for {layer}")
    return rows[0][0], rows[1:]


def capture(out, package, layer, seconds):
    check_focus(package)
    available = [line.strip() for line in adb_shell("dumpsys", "SurfaceFlinger", "--list").splitlines()
                 if LAYER.fullmatch(line.strip())]
    if layer is None and len(available) == 1:
        layer = available[0]
    if layer not in available:
        raise RuntimeError(f"select one visible iDroid panel with --layer. Found: {', '.join(available) or 'none'}")
    _, previous = snapshot(layer)
    cutoff = max((shown for _, shown, _ in previous if 0 < shown < MAX_INT64), default=0)

    with out.open("x", encoding="utf-8") as stream:
        print(f"Recording {layer} for {seconds} seconds. Use the phone now.", file=sys.stderr, flush=True)
        until = time.monotonic() + seconds
        while True:
            period, rows = snapshot(layer)
            print(period, file=stream)
            for row in rows:
                if cutoff < row[1] < MAX_INT64:
                    print(*row, file=stream)
            remaining = until - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(0.25, remaining))
    check_focus(package)


def parse_offset(value):
    try:
        ms = Decimal(value)
        if not ms.is_finite() or not 0 <= ms <= MAX_INT64 // 1_000_000:
            raise InvalidOperation
        ns = ms * 1_000_000
        if ns != ns.to_integral_value():
            raise InvalidOperation
        return int(ns)
    except (InvalidOperation, ValueError):
        raise argparse.ArgumentTypeError("expected a nonnegative offset in ms, with up to nanosecond precision") from None


def select_windows(pairs, windows):
    frames = [shown for shown, _ in pairs]
    origin, end = frames[0], frames[-1]
    previous_end = 0
    for first, last in sorted(windows):
        if first >= last or first < previous_end or origin + last > end:
            raise ValueError(f"expected non-overlapping windows inside 0–{(end - origin) / 1e6:.3f} ms")
        start = origin + first
        stop = origin + last
        # Include a presentation at each left boundary, even when windows touch.
        lo, hi = bisect_left(frames, start), bisect_left(frames, stop)
        if stop == end:
            hi = bisect_right(frames, stop)
        yield start, stop, pairs[lo:hi]
        previous_end = last


def summarize(source, min_ms, windows=()):
    with source.open(encoding="utf-8") as stream:
        periods, pairs = read_capture(stream, allow_mode_changes=True)
    selected = list(select_windows(pairs, windows))
    changes = sum(left != right for left, right in zip(periods, periods[1:]))
    rates = ", ".join(f"{1e9 / period:.2f} Hz" for period in sorted(set(periods), reverse=True))
    print(f"display refresh samples: {rates}, {changes} observed changes across {len(periods)} snapshots"
          + (" (whole capture)" if selected else ""))
    if selected:
        origin = pairs[0][0]
        slices = []
        duration = frame_count = 0
        for start, stop, subset in selected:
            span = stop - start
            duration += span
            frame_count += len(subset)
            slices.append(subset)
            times = [shown for shown, _ in subset]
            points = [start, *times, stop]
            longest = max(b - a for a, b in zip(points, points[1:]))
            print(f"+{(start - origin) / 1e6:.3f} to +{(stop - origin) / 1e6:.3f} ms: "
                  f"{len(times)} frames, longest interval without a presentation {longest / 1e6:.2f} ms")
        print(f"glass in selected windows: {frame_count} frames in {duration / 1e9:.3f} s, "
              f"{frame_count * 1e9 / duration:.2f}/s")
        intervals = [b - a for subset in slices for (a, _), (b, _) in zip(subset, subset[1:])]
        report_cadence(None if changes else periods[0], intervals)
        report_gaps(pairs, min_ms, windows=slices)
        return
    report(None if changes else periods[0], [shown for shown, _ in pairs])
    report_gaps(pairs, min_ms)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new file for the SurfaceFlinger snapshots")
    parser.add_argument("--package", default="dev.idroid.panel", help="foreground Android package")
    parser.add_argument("--layer", help="exact layer name when more than one iDroid panel exists")
    parser.add_argument("--seconds", type=int, default=8, help="capture duration (default 8)")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--compare", type=Path, metavar="BASELINE",
                        help="compare two saved captures without connecting to Android")
    source.add_argument("--read", action="store_true", help="analyze a saved capture without connecting to Android")
    parser.add_argument("--window", type=parse_offset, nargs=2, action="append", default=[],
                        metavar=("START_MS", "END_MS"), help="analyze this interval from the first presentation")
    parser.add_argument("--baseline-window", type=parse_offset, nargs=2, action="append", default=[],
                        metavar=("START_MS", "END_MS"), help="analysis interval in the baseline capture")
    parser.add_argument("--min-ms", type=int, default=25, help="report gaps of at least this many milliseconds")
    args = parser.parse_args()
    if args.seconds <= 0:
        parser.error("--seconds must be positive")
    if args.min_ms <= 0:
        parser.error("--min-ms must be positive")
    if args.baseline_window and args.compare is None:
        parser.error("--baseline-window requires --compare")
    if args.compare is not None and bool(args.window) != bool(args.baseline_window):
        parser.error("supply windows for both captures when comparing selected intervals")
    try:
        if args.compare is None and not args.read:
            capture(args.output, args.package, args.layer, args.seconds)
        elif args.compare is not None:
            print(f"Baseline {args.compare}")
            summarize(args.compare, args.min_ms, args.baseline_window)
            print(f"\nComparison {args.output}")
        summarize(args.output, args.min_ms, args.window)
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        sys.exit(f"capture: {error}")


if __name__ == "__main__":
    main()
