#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host checks for the library-only FairPlay wrapper used by idroid-installd.

The synthetic keys, SINF/SUPF records and Mach-O files come from
fairplay_synth.py (MPL-2.0, adapted from nx789j-hakios-ios26). Nothing here
uses Apple-issued credentials or real App Store content.
"""

import hashlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fairplay_synth as synth  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
FPDEC_C = REPO / "guest" / "fpdec" / "redwood_fpdec.c"
FPDEC_H = REPO / "guest" / "fpdec" / "redwood_fpdec.h"

HARNESS = r"""
#include <stdio.h>
#include <stdlib.h>
#include "redwood_fpdec.h"

int main(int argc, char **argv) {
  if (argc != 3) return 2;
  rw_fpdec_cred_t creds[RW_FPDEC_MAX_CREDS_LOADED];
  size_t loaded = rw_fpdec_load_cred_dir(argv[1], creds, RW_FPDEC_MAX_CREDS_LOADED);
  rw_fpdec_stats_t st;
  rw_fpdec_err_t err = rw_fpdec_decrypt_bundle_offline(argv[2], creds, loaded, false, &st);
  printf("loaded=%zu err=%d scanned=%u bundles_decrypted=%u inspected=%u encrypted=%u "
         "decrypted=%u clear=%u unmatched=%u errors=%u pages=%llu\n",
         loaded, (int)err, st.bundles_scanned, st.bundles_decrypted, st.binaries_inspected,
         st.binaries_encrypted, st.binaries_decrypted, st.binaries_already_clear,
         st.binaries_unmatched, st.errors, (unsigned long long)st.pages_decrypted);
  return 0;
}
"""


def find_compiler():
    for name in ("clang", "gcc", "cc"):
        path = shutil.which(name)
        if path:
            return path
    raise AssertionError("no host C compiler found")


class FairPlayLibrary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)
        cls.harness = cls.root / "fpdec-harness"
        source = cls.root / "harness.c"
        source.write_text(HARNESS)
        subprocess.run(
            [
                find_compiler(), "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-DRW_FPDEC_LIBRARY_ONLY", "-DRW_FPDEC_FORCE_PORTABLE_CRYPTO",
                f"-I{FPDEC_H.parent}", str(FPDEC_C), str(source), "-o", str(cls.harness),
            ],
            check=True,
        )

    def setUp(self):
        self.case = tempfile.TemporaryDirectory()
        self.addCleanup(self.case.cleanup)
        self.dir = Path(self.case.name)

    def app(self, cred, name="Demo", **options):
        app = self.dir / f"{name}.app"
        expected = synth._create_synthetic_app_bundle(app, cred, self.work16, **options)
        return app, expected

    work16 = bytes(range(16, 32))
    cred = bytes(range(16))

    def store(self, filename, data):
        directory = self.dir / "store"
        directory.mkdir(mode=0o700, exist_ok=True)
        (directory / filename).write_bytes(data)
        return directory

    def run_harness(self, store, app):
        result = subprocess.run(
            [str(self.harness), str(store), str(app)], capture_output=True, text=True
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("AddressSanitizer", result.stderr)
        line = result.stdout.strip()
        return {key: int(value) for key, value in
                (item.split("=", 1) for item in line.split())}

    def assert_plain(self, expected):
        for rel, (path, plain, encrypted) in expected.items():
            with self.subTest(binary=rel):
                self.assertEqual(hashlib.sha256(path.read_bytes()).digest(),
                                 hashlib.sha256(plain).digest(), rel)

    def test_raw_credential_decrypts_thin_fat_and_nested_binaries(self):
        app, expected = self.app(self.cred)
        store = self.store("credential.bin", self.cred)
        result = self.run_harness(store, app)
        self.assertEqual(result, {
            "loaded": 1, "err": 0, "scanned": 1, "bundles_decrypted": 1,
            "inspected": 5, "encrypted": 4, "decrypted": 4, "clear": 1,
            "unmatched": 0, "errors": 0, "pages": 22,
        })
        self.assert_plain(expected)

    def test_hex_credential(self):
        app, expected = self.app(self.cred)
        store = self.store("credential.hex", self.cred.hex().encode() + b"\n")
        result = self.run_harness(store, app)
        self.assertEqual(result["err"], 0)
        self.assertEqual(result["loaded"], 1)
        self.assertEqual(result["decrypted"], 4)
        self.assert_plain(expected)

    def test_decrypts_without_manifest_plist(self):
        app, expected = self.app(self.cred)
        (app / "SC_Info" / "Manifest.plist").unlink()
        store = self.store("credential.bin", self.cred)
        result = self.run_harness(store, app)
        self.assertEqual(result["err"], 0)
        self.assertEqual(result["decrypted"], 4)
        self.assert_plain(expected)

    def test_fpsenr2_credential(self):
        app, expected = self.app(self.cred)
        store = self.store("credential.fpsenr2", synth.build_synthetic_fpsenr2(self.cred))
        result = self.run_harness(store, app)
        self.assertEqual(result["err"], 0)
        self.assertEqual(result["loaded"], 1)
        self.assertEqual(result["decrypted"], 4)
        self.assert_plain(expected)

    def test_wrong_credential_reports_mismatch_without_writing(self):
        app, expected = self.app(self.cred)
        wrong = bytes([0x5A]) * 16
        store = self.store("credential.bin", wrong)
        before = {rel: item[0].read_bytes() for rel, item in expected.items()}
        result = self.run_harness(store, app)
        self.assertEqual(result["loaded"], 1)
        self.assertEqual(result["err"], -6)
        self.assertEqual(result["decrypted"], 0)
        self.assertEqual(result["errors"], 0)
        self.assertGreater(result["unmatched"], 0)
        for rel, item in expected.items():
            with self.subTest(binary=rel):
                self.assertEqual(hashlib.sha256(item[0].read_bytes()).digest(),
                                 hashlib.sha256(before[rel]).digest(), rel)

    def test_no_credential_reports_mismatch_without_writing(self):
        app, expected = self.app(self.cred)
        store = self.dir / "store"
        store.mkdir()
        before = {rel: item[0].read_bytes() for rel, item in expected.items()}
        result = self.run_harness(store, app)
        self.assertEqual(result["loaded"], 0)
        self.assertEqual(result["err"], -6)
        self.assertEqual(result["decrypted"], 0)
        self.assertEqual(result["errors"], 0)
        self.assertGreater(result["unmatched"], 0)
        for rel, item in expected.items():
            with self.subTest(binary=rel):
                self.assertEqual(hashlib.sha256(item[0].read_bytes()).digest(),
                                 hashlib.sha256(before[rel]).digest(), rel)

    def test_store_ignores_other_extensions_and_symlinks(self):
        target = self.dir / "real.bin"
        target.write_bytes(self.cred)
        app, expected = self.app(self.cred)
        store = self.dir / "store"
        store.mkdir()
        (store / "credential.txt").write_bytes(self.cred)
        (store / "linked.bin").symlink_to(target)
        result = self.run_harness(store, app)
        self.assertEqual(result["loaded"], 0)
        self.assertEqual(result["decrypted"], 0)
        for rel, item in expected.items():
            with self.subTest(binary=rel):
                self.assertEqual(hashlib.sha256(item[0].read_bytes()).digest(),
                                 hashlib.sha256(item[2]).digest(), rel)

    def test_rejects_malformed_credentials(self):
        for name, data in (("short.hex", b"1234"), ("bad.hex", b"z" * 32),
                           ("short.bin", b"12345678")):
            with self.subTest(name=name):
                app, expected = self.app(self.cred)
                store = self.store(name, data)
                result = self.run_harness(store, app)
                self.assertEqual(result["loaded"], 0)
                self.assertEqual(result["decrypted"], 0)
                for rel, item in expected.items():
                    self.assertEqual(hashlib.sha256(item[0].read_bytes()).digest(),
                                     hashlib.sha256(item[2]).digest(), rel)


if __name__ == "__main__":
    unittest.main()
