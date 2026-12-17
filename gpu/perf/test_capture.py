# SPDX-License-Identifier: GPL-3.0-or-later

import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from capture import capture, summarize
from present import frames


class CaptureTest(unittest.TestCase):
    def test_selected_windows_keep_internal_stalls_and_omit_between_window_idle(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "gestures.txt"
            times_ms = [0, 8, 16, 24, 48, 56, 1080, 1088, 1096, 1104, 1112, 1120]
            path.write_text("8333333\n" + "".join(
                f"{i} {1_000_000_000 + ms * 1_000_000} {999_000_000 + ms * 1_000_000}\n"
                for i, ms in enumerate(times_ms, 1)))
            output = io.StringIO()
            with redirect_stdout(output):
                summarize(path, 20, [(0, 60_000_000), (1_080_000_000, 1_120_000_000)])
            text = output.getvalue()
            self.assertIn("12 frames in 0.100 s, 120.00/s", text)
            self.assertIn("gaps >= 20 ms: 1/10 (within selected windows)", text)
            self.assertIn("gap 24.00 ms", text)
            self.assertNotIn("1024.00 ms", text)
            self.assertIn("whole capture", text)

            with self.assertRaisesRegex(ValueError, "non-overlapping windows"):
                summarize(path, 20, [(0, 60_000_000), (59_000_000, 1_120_000_000)])

    def test_empty_selected_interval_is_counted_as_no_presentations(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "stall.txt"
            path.write_text("8333333\n1 10000000 9000000\n2 110000000 109000000\n")
            output = io.StringIO()
            with redirect_stdout(output):
                summarize(path, 25, [(20_000_000, 80_000_000)])
            text = output.getvalue()
            self.assertIn("0 frames in 0.060 s, 0.00/s", text)
            self.assertIn("longest interval without a presentation 60.00 ms", text)
            self.assertIn("no consecutive presentation samples", text)

    def test_offline_cli_requires_independent_windows_for_comparison(self):
        with tempfile.TemporaryDirectory() as directory:
            baseline = Path(directory) / "a.txt"
            candidate = Path(directory) / "b.txt"
            for path in (baseline, candidate):
                path.write_text("8333333\n1 10000000 9000000\n"
                                "2 18000000 17000000\n3 42000000 41000000\n")
            command = [sys.executable, str(Path(__file__).with_name("capture.py")),
                       str(candidate), "--window", "8.001", "32"]
            comparison = subprocess.run([*command, "--compare", str(baseline), "--baseline-window", "0", "32"],
                                        check=True, text=True, capture_output=True, timeout=5)
            self.assertIn("+0.000 to +32.000 ms: 3 frames", comparison.stdout)
            self.assertIn("+8.001 to +32.000 ms: 1 frames", comparison.stdout)
            error = subprocess.run([*command, "--compare", str(baseline)],
                                   text=True, capture_output=True, timeout=5)
            self.assertEqual(error.returncode, 2)
            self.assertIn("supply windows for both captures", error.stderr)

            single = subprocess.run([*command, "--read"], check=True, text=True, capture_output=True, timeout=5)
            self.assertIn("1 frames", single.stdout)

    def test_summary_keeps_frames_across_display_mode_switch(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "switch.txt"
            path.write_text("16666667\n1 10000000 9000000\n2 27000000 26000000\n"
                            "8333333\n2 27000000 26000000\n3 66000000 65000000\n")
            output = io.StringIO()
            with redirect_stdout(output):
                summarize(path, 25)
            text = output.getvalue()
            self.assertIn("60.00 Hz, 120.00 Hz, 1 observed changes", text)
            self.assertIn("glass: 3 frames", text)
            self.assertIn("gaps >= 25 ms: 1/2", text)
            self.assertNotIn("gaps in refreshes", text)

    def test_repackaged_app_excludes_history_and_keeps_overlapping_windows(self):
        replies = [
            "mCurrentFocus=Window{123 u0 com.antutu.ABenchMark/dev.idroid.panel.MainActivity}",
            "iDroid panel host#9\niDroid panel#10",
            "8333333\n1 100 50\n",
            "8333333\n1 100 50\n1 200 150\n",
            "8333333\n1 200 150\n1 300 250\n",
            "mCurrentFocus=Window{123 u0 com.antutu.ABenchMark/dev.idroid.panel.MainActivity}",
        ]
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "capture.txt"
            with patch("capture.adb_shell", side_effect=replies) as adb, \
                 patch("capture.time.monotonic", side_effect=[0, 0.5, 1]), patch("capture.time.sleep"):
                capture(out, "com.antutu.ABenchMark", None, 1)
            self.assertEqual(frames(out.read_text().splitlines()), (8333333, [200, 300]))
            self.assertEqual(adb.call_args_list[2].args,
                             ("dumpsys", "SurfaceFlinger", "--latency", "iDroid panel#10"))

    def test_ambiguous_layers_require_explicit_selection(self):
        replies = ["mCurrentFocus=Window{123 u0 dev.idroid.panel/.MainActivity}",
                   "iDroid panel#17\niDroid panel#18"]
        with tempfile.TemporaryDirectory() as directory, patch("capture.adb_shell", side_effect=replies):
            out = Path(directory) / "capture.txt"
            with self.assertRaisesRegex(RuntimeError, "iDroid panel#17, iDroid panel#18"):
                capture(out, "dev.idroid.panel", None, 1)
            self.assertFalse(out.exists())
