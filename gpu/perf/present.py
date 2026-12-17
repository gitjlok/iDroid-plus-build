#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Measure a panel layer from successive dumpsys SurfaceFlinger --latency outputs."""

import argparse
import math
import statistics
import sys
from collections import Counter

MAX_INT64 = (1 << 63) - 1


def frames(lines):
    """Keep the first presentation of each ready buffer and one frame per refresh."""
    period, pairs = presentations(lines)
    return period, [shown for shown, _ in pairs]


def presentations(lines):
    """Pair each new presentation with its buffer's ready time, when unambiguous."""
    periods, pairs = read_capture(lines)
    return periods[0], pairs


def read_capture(lines, *, allow_mode_changes=False):
    """Return the period of every snapshot and the deduplicated presentation timestamps."""
    ready_at = {}
    periods = []
    windows = []
    first = {}
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            fields = list(map(int, line.split()))
        except ValueError:
            raise ValueError(f"line {number}: expected integer timings in nanoseconds") from None
        if len(fields) == 1:
            if not 0 < fields[0] <= MAX_INT64:
                raise ValueError(f"line {number}: display period must be a positive signed 64-bit integer")
            if periods and fields[0] != periods[-1] and not allow_mode_changes:
                raise ValueError(f"line {number}: display period changed from {periods[-1]} to {fields[0]}")
            periods.append(fields[0])
            windows.append(set())
            continue
        if not periods:
            raise ValueError(f"line {number}: expected a display period before the timestamps")
        if len(fields) != 3:
            raise ValueError(f"line {number}: expected three timestamps (request, present and ready)")
        if not all(0 < t < MAX_INT64 for t in fields):
            continue  # empty slot or unsignalled fence
        _, shown, ready = fields
        windows[-1].add(shown)
        first[ready] = min(shown, first.get(ready, shown))
        # 重叠采样会重复同一条记录。同一刷新若对应多个缓冲区，不能任选一个推算等待时间。
        if ready > shown or (shown in ready_at and ready_at[shown] != ready):
            ready_at[shown] = None
        else:
            ready_at[shown] = ready
    previous = None
    for current in windows:
        if previous and previous.isdisjoint(current):
            raise ValueError("non-overlapping windows, frames may have been lost")
        previous = current
    times = sorted(set(first.values()))
    if len(times) < 2:
        raise ValueError("fewer than two frames")
    return periods, [(shown, ready_at[shown]) for shown in times]


def report(period, times):
    span = (times[-1] - times[0]) / 1e9
    print(f"glass: {len(times)} frames, first to last {span:.3f} s, {(len(times) - 1) / span:.2f}/s")
    report_cadence(period, (b - a for a, b in zip(times, times[1:])))


def report_cadence(period, intervals):
    gaps = sorted(intervals)
    if not gaps:
        print("gaps (ms): no consecutive presentation samples")
        return
    p95, p99 = (gaps[math.ceil(p * len(gaps)) - 1] for p in (0.95, 0.99))
    print(f"gaps (ms): median {statistics.median(gaps) / 1e6:.2f}, p95 {p95 / 1e6:.2f}, "
          f"p99 {p99 / 1e6:.2f}, max {gaps[-1] / 1e6:.2f}")
    if period is not None:
        bins = Counter(max(1, round(gap / period)) for gap in gaps)
        print(f"gaps in refreshes of {period / 1e6:.3f} ms:",
              ", ".join(f"{k}x:{v}" for k, v in sorted(bins.items())))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", metavar="FILE", help="file containing the latency output")
    args = parser.parse_args(argv)
    try:
        with open(args.capture) as f:
            period, times = frames(f)
    except OSError as error:
        sys.exit(f"glass: {args.capture!r}: {error.strerror or error}")
    except ValueError as error:
        sys.exit(f"glass: {args.capture!r}: {error}")
    report(period, times)


if __name__ == "__main__":
    main()
