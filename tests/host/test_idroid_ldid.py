#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host checks for the ldid-compatible signing helper used by idroid-fpdec.

A minimal signed arm64 Mach-O is made with the same layout as
tests/host/signtest.cpp, then guest/installer/idroid-ldid.c is asked to extract
and to re-sign it. Only synthetic test files are involved.
"""

import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
LDID_C = REPO / "guest" / "installer" / "idroid-ldid.c"
ADHOC_H = REPO / "guest" / "installer" / "adhoc_sign.h"
PAGE = 0x4000


def find_compiler():
    for name in ("clang", "gcc", "cc"):
        path = shutil.which(name)
        if path:
            return path
    raise AssertionError("no host C compiler found")


def put32(buf, off, value):
    struct.pack_into("<I", buf, off, value)


def put64(buf, off, value):
    struct.pack_into("<Q", buf, off, value)


def make_macho(text_size=0x8000, le_size=0x124):
    total = text_size + le_size
    buf = bytearray(total)
    for i in range(0x4000, total):
        buf[i] = ((i * 131) ^ 0x5A) & 0xFF
    ncmds = 4
    sizeofcmds = 72 + 152 + 72 + 24
    put32(buf, 0, 0xFEEDFACF)
    put32(buf, 4, 0x0100000C)
    put32(buf, 8, 0)
    put32(buf, 12, 2)
    put32(buf, 16, ncmds)
    put32(buf, 20, sizeofcmds)
    off = 32
    put32(buf, off, 0x19)
    put32(buf, off + 4, 72)
    buf[off + 8:off + 18] = b"__PAGEZERO"
    put64(buf, off + 24, 0)
    put64(buf, off + 32, 0x100000000)
    off += 72
    put32(buf, off, 0x19)
    put32(buf, off + 4, 152)
    buf[off + 8:off + 14] = b"__TEXT"
    put64(buf, off + 24, 0x100000000)
    put64(buf, off + 32, text_size)
    put64(buf, off + 40, 0)
    put64(buf, off + 48, text_size)
    put32(buf, off + 56, 5)
    put32(buf, off + 60, 5)
    put32(buf, off + 64, 1)
    buf[off + 72:off + 78] = b"__text"
    buf[off + 88:off + 94] = b"__TEXT"
    put64(buf, off + 104, 0x100000000 + 0x4000)
    put64(buf, off + 112, text_size - 0x4000)
    put32(buf, off + 120, 0x4000)
    off += 152
    put32(buf, off, 0x19)
    put32(buf, off + 4, 72)
    buf[off + 8:off + 18] = b"__LINKEDIT"
    put64(buf, off + 24, 0x100000000 + text_size)
    put64(buf, off + 32, (le_size + PAGE - 1) & ~(PAGE - 1))
    put64(buf, off + 40, text_size)
    put64(buf, off + 48, le_size)
    put32(buf, off + 56, 1)
    put32(buf, off + 60, 1)
    off += 72
    put32(buf, off, 0x02)
    put32(buf, off + 4, 24)
    put32(buf, off + 8, text_size)
    put32(buf, off + 12, 1)
    put32(buf, off + 16, text_size + 16)
    put32(buf, off + 20, le_size - 16)
    return bytes(buf)


SIGNER = r"""
#include <stdio.h>
#include <stdlib.h>
#include "adhoc_sign.h"
int main(int argc, char **argv) {
  if (argc != 2) return 2;
  uint8_t *xml = NULL, *der = NULL;
  size_t xml_len = 0, der_len = 0;
  if (!adhoc_app_entitlements("TEAM123456", "com.example.app", &xml, &xml_len, &der, &der_len)) return 1;
  struct AdhocSignInfo info = {"com.example.app", "TEAM123456", xml, xml_len, der, der_len, false, false};
  enum AdhocSignResult result = adhoc_sign_file_info(argv[1], &info);
  free(xml);
  free(der);
  return result == ADHOC_SIGN_SIGNED ? 0 : 1;
}
"""


class IdroidLdid(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)
        cls.cc = find_compiler()
        cls.ldid = cls.root / "idroid-ldid"
        subprocess.run(
            [cls.cc, "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror", str(LDID_C), "-o", str(cls.ldid)],
            check=True,
        )
        source = cls.root / "signer.c"
        source.write_text(SIGNER)
        cls.signer = cls.root / "signer"
        subprocess.run(
            [cls.cc, "-std=gnu11", "-O1", f"-I{ADHOC_H.parent}", str(source), "-o", str(cls.signer)],
            check=True,
        )
        cls.macho = make_macho()

    def run_ldid(self, *args):
        return subprocess.run([str(self.ldid), *args], capture_output=True, check=False)

    def write(self, name, data=None):
        path = self.root / name
        path.write_bytes(self.macho if data is None else data)
        return path

    def test_extracts_entitlements_and_resigns(self):
        path = self.write("signed")
        subprocess.run([str(self.signer), str(path)], check=True)
        extract = self.run_ldid("-e", str(path))
        self.assertEqual(extract.returncode, 0, extract.stderr)
        text = extract.stdout.decode()
        self.assertIn("<plist", text)
        self.assertIn("com.example.app", text)
        # Change the code bytes, then re-sign as the FairPlay CLI does after decrypting.
        changed = bytearray(path.read_bytes())
        changed[0x5000] ^= 0x5A
        path.write_bytes(changed)
        ents = self.root / "ents.xml"
        ents.write_bytes(extract.stdout)
        signed = self.run_ldid("-Icom.example.app", f"-S{ents}", str(path))
        self.assertEqual(signed.returncode, 0, signed.stderr)
        again = self.run_ldid("-e", str(path))
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("com.example.app", again.stdout.decode())

    def test_signs_unsigned_file_with_supplied_entitlements(self):
        path = self.write("unsigned")
        ents = self.root / "unsigned-ents.xml"
        # The entitlements the test signer produces, written by extracting a signed copy.
        signed = self.write("signed-for-xml")
        subprocess.run([str(self.signer), str(signed)], check=True)
        extracted = self.run_ldid("-e", str(signed))
        self.assertEqual(extracted.returncode, 0, extracted.stderr)
        ents.write_bytes(extracted.stdout)
        result = self.run_ldid("-Icom.example.unsigned", f"-S{ents}", str(path))
        self.assertEqual(result.returncode, 0, result.stderr)
        again = self.run_ldid("-e", str(path))
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("com.example.app", again.stdout.decode())


if __name__ == "__main__":
    unittest.main()
