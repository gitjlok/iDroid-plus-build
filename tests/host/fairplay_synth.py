#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Synthetic FairPlay inputs for the host decryptor tests.

Adapted from GIT-LINCC/nx789j-hakios-ios26 at commit 2399474,
scripts/kernel/test_fairplay_fpdec_host.py (MPL-2.0). Only the test-vector
builders are kept. All keys, identifiers and payloads here are synthetic.
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ARM64_CPU = 0x0100000C
PAGE_SIZE = 4096

# ============================================================================
# Self-contained pure-Python FIPS-197 AES-128 + upstream fpdec core.py oracle
# (100% synthetic test-vector generator & bit-exact reference verifier)
# ============================================================================

_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)
_RSBOX = tuple(_SBOX.index(i) for i in range(256))
_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _gmul(a: int, b: int) -> int:
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _aes128_expand(key: bytes) -> list[int]:
    rk = list(key)
    for i in range(4, 44):
        t = rk[(i - 1) * 4 : i * 4]
        if i % 4 == 0:
            t = [_SBOX[t[1]] ^ _RCON[i // 4], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
        prev = rk[(i - 4) * 4 : (i - 3) * 4]
        rk.extend(p ^ q for p, q in zip(prev, t))
    return rk


def _aes128_enc_block(rk: list[int], blk: bytes) -> bytes:
    s = [b ^ k for b, k in zip(blk, rk[:16])]
    for r in range(1, 11):
        t = [
            _SBOX[s[0]], _SBOX[s[5]], _SBOX[s[10]], _SBOX[s[15]],
            _SBOX[s[4]], _SBOX[s[9]], _SBOX[s[14]], _SBOX[s[3]],
            _SBOX[s[8]], _SBOX[s[13]], _SBOX[s[2]], _SBOX[s[7]],
            _SBOX[s[12]], _SBOX[s[1]], _SBOX[s[6]], _SBOX[s[11]],
        ]
        if r < 10:
            for c in range(4):
                i = c * 4
                a0, a1, a2, a3 = t[i], t[i + 1], t[i + 2], t[i + 3]
                xr = a0 ^ a1 ^ a2 ^ a3
                t[i] = a0 ^ xr ^ _xtime(a0 ^ a1)
                t[i + 1] = a1 ^ xr ^ _xtime(a1 ^ a2)
                t[i + 2] = a2 ^ xr ^ _xtime(a2 ^ a3)
                t[i + 3] = a3 ^ xr ^ _xtime(a3 ^ a0)
        s = [b ^ k for b, k in zip(t, rk[r * 16 : (r + 1) * 16])]
    return bytes(s)


def _aes128_dec_block(rk: list[int], blk: bytes) -> bytes:
    s = [b ^ k for b, k in zip(blk, rk[160:176])]
    for r in range(9, -1, -1):
        t = [
            _RSBOX[s[0]], _RSBOX[s[13]], _RSBOX[s[10]], _RSBOX[s[7]],
            _RSBOX[s[4]], _RSBOX[s[1]], _RSBOX[s[14]], _RSBOX[s[11]],
            _RSBOX[s[8]], _RSBOX[s[5]], _RSBOX[s[2]], _RSBOX[s[15]],
            _RSBOX[s[12]], _RSBOX[s[9]], _RSBOX[s[6]], _RSBOX[s[3]],
        ]
        t = [b ^ k for b, k in zip(t, rk[r * 16 : (r + 1) * 16])]
        if r == 0:
            return bytes(t)
        s = [0] * 16
        for c in range(4):
            i = c * 4
            a0, a1, a2, a3 = t[i], t[i + 1], t[i + 2], t[i + 3]
            s[i] = _gmul(a0, 0x0E) ^ _gmul(a1, 0x0B) ^ _gmul(a2, 0x0D) ^ _gmul(a3, 0x09)
            s[i + 1] = _gmul(a0, 0x09) ^ _gmul(a1, 0x0E) ^ _gmul(a2, 0x0B) ^ _gmul(a3, 0x0D)
            s[i + 2] = _gmul(a0, 0x0D) ^ _gmul(a1, 0x09) ^ _gmul(a2, 0x0E) ^ _gmul(a3, 0x0B)
            s[i + 3] = _gmul(a0, 0x0B) ^ _gmul(a1, 0x0D) ^ _gmul(a2, 0x09) ^ _gmul(a3, 0x0E)
    raise AssertionError("unreachable")


def py_aes_ecb_enc(key: bytes, blk: bytes) -> bytes:
    return _aes128_enc_block(_aes128_expand(key), blk)


def py_aes_cbc_enc(key: bytes, iv: bytes, data: bytes) -> bytes:
    assert len(data) % 16 == 0
    rk = _aes128_expand(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        xored = bytes(a ^ b for a, b in zip(data[off : off + 16], prev))
        ct = _aes128_enc_block(rk, xored)
        out.extend(ct)
        prev = ct
    return bytes(out)


def py_aes_cbc_dec(key: bytes, iv: bytes, data: bytes) -> bytes:
    assert len(data) % 16 == 0
    rk = _aes128_expand(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        ct = data[off : off + 16]
        pt = _aes128_dec_block(rk, ct)
        out.extend(a ^ b for a, b in zip(pt, prev))
        prev = ct
    return bytes(out)


# Exact upstream EthanArbuckle/fairplay-decrypt core.py constants & functions
_ROUND_SELECTORS = (
    ((0, 1), (2, 3), (4, 5), (6, 7)),
    ((2, 1), (0, 3), (4, 7), (6, 5)),
    ((2, 0), (4, 1), (6, 3), (7, 5)),
    ((1, 2), (4, 0), (7, 3), (5, 6)),
)
_ROUND_CONSTANTS = (0x68547C2E, 0x7E05E1DE, 0xD495038B, 0x0AB24ADD)
_FINAL_SELECTORS = ((0, 1, 2, 3), (0, 2, 4, 6), (0, 3, 5, 7), (4, 5, 6, 7))
_FINAL_CONSTANTS = (0x5B7198C7, 0xEB5DE22C, 0x0F8AA8FA, 0xF6E1BB3F)


def py_finish(state: tuple[int, ...]) -> list[int]:
    src = list(state)
    for selectors in _ROUND_SELECTORS:
        dst: list[int] = []
        for pair, constant in zip(selectors, _ROUND_CONSTANTS):
            mixed = src[pair[0]] + src[pair[1]]
            square = mixed * mixed
            x = (square & 0xFFFFFFFF) ^ (mixed >> 16) ^ constant
            dst.extend((x & 0xFFFF, x >> 16))
        src = dst
    dst = []
    for quartet, constant in zip(_FINAL_SELECTORS, _FINAL_CONSTANTS):
        a = (src[quartet[1]] << 16) | src[quartet[0]]
        b = (src[quartet[3]] << 16) | src[quartet[2]]
        mixed = (a + b) & 0xFFFFFFFF
        square = mixed * mixed
        x = (square & 0xFFFFFFFF) ^ (square >> 32) ^ constant
        dst.extend((x & 0xFFFF, x >> 16))
    return [x ^ y for x, y in zip(state, dst)]


def py_derive_page_key(wrapped16: bytes, page_byte_offset: int, work16: bytes) -> bytes:
    off_be = page_byte_offset.to_bytes(8, "big")
    blocks = (wrapped16[8:16] + off_be, wrapped16, off_be + wrapped16[:8])
    a, b, c = (struct.unpack(">8H", py_aes_ecb_enc(work16, s)) for s in blocks)
    s1 = [x ^ y for x, y in zip(py_finish(a), b)]
    s2 = [x ^ y for x, y in zip(py_finish(tuple(s1)), c)]
    return struct.pack(">8H", *py_finish(tuple(s2)))


def py_atom(fourcc: bytes, payload: bytes) -> bytes:
    assert len(fourcc) == 4
    return struct.pack(">I", 8 + len(payload)) + fourcc + payload


def build_synthetic_rights(righ_len: int = 88) -> bytes:
    assert righ_len in (80, 88)
    entries = [
        (b"veID", 1), (b"plat", 0), (b"aver", 0x01010100), (b"tran", 0x10203040),
        (b"sing", 0), (b"song", 123456789), (b"tool", 0), (b"medi", 0x00000010),
        (b"mode", 0x00000001),
    ]
    out = bytearray()
    for tag, val in entries:
        out.extend(tag + struct.pack(">I", val))
    if righ_len == 88:
        out.extend(b"hi32" + struct.pack(">I", 0))
    out.extend(b"\x00" * 8)  # 8-byte opaque native suffix
    assert len(out) == righ_len
    return bytes(out)


def build_synthetic_sinf(
    credential: bytes,
    work16: bytes,
    user_id: int = 0x12345678,
    key_id: int = 0x00000002,
    righ_len: int = 88,
    whitening: bytes = b"\x00" * 16,
    input_decode: bytes | None = None,
) -> bytes:
    """Build 100% synthetic zero-PII SINF (priv=448 B for righ=88 or priv=440 B for righ=80)."""
    assert len(credential) == 16 and len(work16) == 16 and len(whitening) == 16
    name_raw = b"synthetic-ci-test@example.invalid"
    name256 = name_raw + b"\x00" * (256 - len(name_raw))
    iviv = bytes(range(0x10, 0x20))
    tmpr = bytes(range(0x20, 0x30))
    righ = build_synthetic_rights(righ_len)

    clear = (
        b"itun" + struct.pack(">I", 12) + b"vers" + struct.pack(">I", 1)
        + py_atom(b"key ", work16)
        + py_atom(b"iviv", iviv)
        + py_atom(b"tmpr", tmpr)
        + py_atom(b"righ", righ)
        + py_atom(b"name", name256)
    )
    assert len(clear) == 360 + righ_len
    trailer = len(clear) % 16
    assert trailer in (0, 8)
    assert clear[len(clear) - trailer :] == b"\x00" * trailer
    enc_len = len(clear) - trailer

    model_key = bytes(b ^ 0x30 for b in credential)
    iv = hashlib.md5(name_raw + iviv).digest()
    logical_ct = py_aes_cbc_enc(model_key, iv, clear[:enc_len])

    # Apply inverse of (whitening + inputDecode) if testing a custom whitened model
    if input_decode is not None or any(whitening):
        dec_tbl = input_decode if input_decode is not None else bytes(list(range(256)) * 16)
        enc_tbl = bytearray(16 * 256)
        for p in range(16):
            for ext_v in range(256):
                log_v = dec_tbl[p * 256 + ext_v]
                enc_tbl[p * 256 + log_v] = ext_v
        encoded = bytearray(enc_len)
        for idx, lv in enumerate(logical_ct):
            p = idx % 16
            encoded[idx] = enc_tbl[p * 256 + lv] ^ whitening[p]
        priv = bytes(encoded) + b"\x00" * trailer
    else:
        priv = logical_ct + b"\x00" * trailer

    schi = (
        py_atom(b"user", struct.pack(">I", user_id))
        + py_atom(b"key ", struct.pack(">I", key_id))
        + py_atom(b"iviv", iviv)
        + py_atom(b"righ", righ)
        + py_atom(b"name", name256)
        + py_atom(b"priv", priv)
    )
    return py_atom(
        b"sinf",
        py_atom(b"frma", b"game")
        + py_atom(b"schm", struct.pack(">I", 0) + b"itun" + struct.pack(">I", 0))
        + py_atom(b"schi", schi),
    )


def build_synthetic_fpsenr2(
    credential: bytes,
    user_id: int = 0x12345678,
    key_id: int = 0x00000002,
    whitening: bytes = b"\x00" * 16,
    input_decode: bytes | None = None,
) -> bytes:
    model_key = bytes(b ^ 0x30 for b in credential)
    tbl = input_decode if input_decode is not None else bytes(list(range(256)) * 16)
    ident = hashlib.sha256(b"unfairplay/typed-current-enrollment/v1").digest()
    blob = (
        b"FPSENR2\x00"
        + struct.pack("<II", 2, 4184)
        + ident
        + struct.pack("<II", user_id, key_id)
        + model_key
        + whitening
        + tbl
    )
    assert len(blob) == 4184
    return blob


def build_synthetic_fpsenr1(
    credential: bytes,
    magic: bytes = b"FPSENR1\x00",
    whitening: bytes = b"\x00" * 16,
    input_decode: bytes | None = None,
) -> bytes:
    model_key = bytes(b ^ 0x30 for b in credential)
    tbl = input_decode if input_decode is not None else bytes(list(range(256)) * 16)
    ident = hashlib.sha256(b"synthetic/fpsenr1/v1").digest()
    blob = magic + struct.pack("<II", 1, 4176) + ident + model_key + whitening + tbl
    assert len(blob) == 4176
    return blob


def build_synthetic_codesig(ident: str | bytes, slot_type: int = 0) -> bytes:
    """Build a minimal valid CS_SuperBlob (0xFADE0CC0) + CS_CodeDirectory (0xFADE0C02)."""
    ident_b = ident.encode("utf-8") if isinstance(ident, str) else bytes(ident)
    ident_nul = ident_b + b"\x00"
    cd_hdr_len = 44
    cd_len = cd_hdr_len + len(ident_nul) + 32
    hash_off = cd_hdr_len + len(ident_nul)
    cd = (
        struct.pack(
            ">IIIIIIIII4BI",
            0xFADE0C02,  # magic
            cd_len,      # length
            0x00020400,  # version
            0,           # flags
            hash_off,    # hashOffset
            cd_hdr_len,  # identOffset
            0,           # nSpecialSlots
            1,           # nCodeSlots
            4096,        # codeLimit
            32, 2, 0, 12,  # hashSize, hashType(SHA256), platform, pageSize(4096)
            0,           # spare2
        )
        + ident_nul
        + b"\xAA" * 32
    )
    assert len(cd) == cd_len
    sb_hdr_len = 12 + 8
    sb_len = sb_hdr_len + cd_len
    return struct.pack(">IIIII", 0xFADE0CC0, sb_len, 1, slot_type, sb_hdr_len) + cd


def build_synthetic_thin_macho(
    subtype: int,
    cryptoff: int,
    num_pages: int,
    cryptid: int = 1,
    include_codesig: bool = True,
    seed_tag: bytes = b"MACH",
    cd_ident: str | None = None,
) -> tuple[bytes, bytes]:
    """Build a synthetic 64-bit arm64 Mach-O slice with LC_ENCRYPTION_INFO_64 + optional LC_CODE_SIGNATURE."""
    cryptsize = num_pages * PAGE_SIZE
    if include_codesig:
        if cd_ident is not None:
            sig_payload = build_synthetic_codesig(cd_ident)
        else:
            sig_payload = hashlib.sha256(seed_tag + b":codesig").digest() * 4
    else:
        sig_payload = b""
    sig_offset = cryptoff + cryptsize
    total_size = sig_offset + len(sig_payload)

    lc_enc = struct.pack("<IIIIII", 0x2C, 24, cryptoff, cryptsize, cryptid, 0)
    cmds = lc_enc
    ncmds = 1
    if include_codesig:
        lc_sig = struct.pack("<IIII", 0x1D, 16, sig_offset, len(sig_payload))
        cmds += lc_sig
        ncmds += 1

    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, ARM64_CPU, subtype, 2, ncmds, len(cmds), 0, 0)
    buf = bytearray(total_size)
    buf[0 : len(hdr)] = hdr
    buf[len(hdr) : len(hdr) + len(cmds)] = cmds
    # Fill deterministic plaintext pages
    for p in range(num_pages):
        pg = bytearray()
        for blk in range(PAGE_SIZE // 32):
            pg.extend(hashlib.sha256(seed_tag + struct.pack("<II", p, blk)).digest())
        start = cryptoff + p * PAGE_SIZE
        buf[start : start + PAGE_SIZE] = pg
    if include_codesig:
        buf[sig_offset : sig_offset + len(sig_payload)] = sig_payload
    return bytes(buf), sig_payload


def build_synthetic_supf(
    variant: int,
    arch_entries: list[tuple[int, int, list[bytes], bytes]],
    tag3: bytes = b"510",
) -> bytes:
    """Build SUPF v3 or v5 matching unfairplay parseSUPF exact geometry."""
    assert variant in (3, 5)
    body = bytearray()
    body.extend(struct.pack(">I", len(arch_entries)))
    for cpu, sub, records, sig_sha1 in arch_entries:
        chunk = bytearray()
        chunk.extend(struct.pack(">II", cpu, sub))
        if variant == 3:
            assert len(sig_sha1) == 20
            chunk.extend(sig_sha1)
        chunk.extend(struct.pack(">I", len(records)))
        for rec in records:
            assert len(rec) == 32
            chunk.extend(rec)
        body.extend(struct.pack(">I", len(chunk)))
        body.extend(chunk)
    return bytes([variant]) + tag3 + struct.pack(">I", len(body)) + bytes(body)


def encrypt_macho_slices(
    plain_macho: bytes,
    slices: list[tuple[int, int, int, int, bytes]],
    work16: bytes,
    seed: bytes,
) -> tuple[bytes, bytes, bytes]:
    """Encrypt specified slices (slice_off, subtype, cryptoff, num_pages, sig_payload) -> (enc_macho, supf_v3, supf_v5)."""
    enc = bytearray(plain_macho)
    arch_entries: list[tuple[int, int, list[bytes], bytes]] = []
    for s_idx, (slice_off, subtype, cryptoff, num_pages, sig_payload) in enumerate(slices):
        records: list[bytes] = []
        for p in range(num_pages):
            wrapped = hashlib.sha256(seed + struct.pack("<II", s_idx, p)).digest()[:16]
            page_iv = hashlib.sha256(seed + b":iv:" + struct.pack("<II", s_idx, p)).digest()[:16]
            records.append(wrapped + page_iv)
            page_off = slice_off + cryptoff + p * PAGE_SIZE
            pkey = py_derive_page_key(wrapped, page_off, work16)
            enc[page_off : page_off + PAGE_SIZE] = py_aes_cbc_enc(
                pkey, page_iv, bytes(enc[page_off : page_off + PAGE_SIZE])
            )
        sig_sha1 = hashlib.sha1(sig_payload).digest() if sig_payload else b"\x00" * 20
        arch_entries.append((ARM64_CPU, subtype, records, sig_sha1))
    return bytes(enc), build_synthetic_supf(3, arch_entries), build_synthetic_supf(5, arch_entries)


def wrap_fat32(entries: list[tuple[int, int, bytes]]) -> tuple[bytes, list[int]]:
    """Wrap slices (cpu, sub, data) into a 16KB-aligned FAT32 Mach-O."""
    align = 16384
    offsets: list[int] = []
    cur = align
    for _cpu, _sub, data in entries:
        offsets.append(cur)
        cur = ((cur + len(data) + align - 1) // align) * align
    out = bytearray(cur)
    struct.pack_into(">II", out, 0, 0xCAFEBABE, len(entries))
    for i, ((cpu, sub, data), off) in enumerate(zip(entries, offsets)):
        struct.pack_into(">IIIII", out, 8 + i * 20, cpu, sub, off, len(data), 14)
        out[off : off + len(data)] = data
    return bytes(out), offsets


def wrap_fat64(entries: list[tuple[int, int, bytes]]) -> tuple[bytes, list[int]]:
    """Wrap slices (cpu, sub, data) into a 16KB-aligned FAT64 Mach-O."""
    align = 16384
    offsets: list[int] = []
    cur = align
    for _cpu, _sub, data in entries:
        offsets.append(cur)
        cur = ((cur + len(data) + align - 1) // align) * align
    out = bytearray(cur)
    struct.pack_into(">II", out, 0, 0xCAFEBABF, len(entries))
    for i, ((cpu, sub, data), off) in enumerate(zip(entries, offsets)):
        struct.pack_into(">IIQQII", out, 8 + i * 32, cpu, sub, off, len(data), 14, 0)
        out[off : off + len(data)] = data
    return bytes(out), offsets

def _create_synthetic_app_bundle(
    app_dir: Path,
    cred: bytes,
    work16: bytes,
    user_id: int = 0x12345678,
    key_id: int = 0x00000002,
    whitening: bytes = b"\x00" * 16,
    input_decode: bytes | None = None,
) -> dict[str, tuple[Path, bytes, bytes]]:
    """Create a complete synthetic .app bundle with Thin(16K/32K), FAT32, FAT64, Clear & Manifest.plist.

    Returns map of rel_name -> (path, expected_plain_bytes_cryptid0, encrypted_bytes).
    """
    app_name = app_dir.stem
    sc_root = app_dir / "SC_Info"
    sc_root.mkdir(parents=True, exist_ok=True)

    # Outer SINF (448 B priv, righ=88 B)
    outer_sinf = build_synthetic_sinf(cred, work16, user_id, key_id, 88, whitening=whitening, input_decode=input_decode)
    (sc_root / f"{app_name}.sinf").write_bytes(outer_sinf)

    expected: dict[str, tuple[Path, bytes, bytes]] = {}

    # 1. Main Thin ARM64 (cryptoff=16384, 8 pages, both v3 & v5 SUPF + real LC_CODE_SIGNATURE SHA-1)
    p1_c1, sig1 = build_synthetic_thin_macho(0, 16384, 8, cryptid=1, include_codesig=True, seed_tag=b"MAIN")
    p1_c0, _ = build_synthetic_thin_macho(0, 16384, 8, cryptid=0, include_codesig=True, seed_tag=b"MAIN")
    e1, v3_1, v5_1 = encrypt_macho_slices(p1_c1, [(0, 0, 16384, 8, sig1)], work16, b"seed1")
    bin1 = app_dir / app_name
    bin1.write_bytes(e1)
    (sc_root / f"{app_name}.supf").write_bytes(v3_1)
    (sc_root / f"{app_name}.v5.supf").write_bytes(v5_1)
    expected[app_name] = (bin1, p1_c0, e1)

    # 2. Nested Framework Thin ARM64e with cryptoff=32768 (SpotifyiOS geometry!) + own 440B-priv SINF + v5-only SUPF
    fw1_dir = app_dir / "Frameworks" / "SpotLike.framework"
    (fw1_dir / "SC_Info").mkdir(parents=True, exist_ok=True)
    p2_c1, sig2 = build_synthetic_thin_macho(2, 32768, 4, cryptid=1, include_codesig=True, seed_tag=b"SPOT32K")
    p2_c0, _ = build_synthetic_thin_macho(2, 32768, 4, cryptid=0, include_codesig=True, seed_tag=b"SPOT32K")
    e2, _v3_2, v5_2 = encrypt_macho_slices(p2_c1, [(0, 2, 32768, 4, sig2)], work16, b"seed2")
    bin2 = fw1_dir / "SpotLike"
    bin2.write_bytes(e2)
    (fw1_dir / "SC_Info" / "SpotLike.v5.supf").write_bytes(v5_2)
    (fw1_dir / "SC_Info" / "SpotLike.sinf").write_bytes(
        build_synthetic_sinf(cred, work16, user_id, key_id, 80, whitening=whitening, input_decode=input_decode)
    )
    expected["Frameworks/SpotLike.framework/SpotLike"] = (bin2, p2_c0, e2)

    # 3. Nested Framework FAT32 (x86_64 dummy + ARM64 slice at non-zero offset), relies on outer .app SINF via Manifest.plist
    fw2_dir = app_dir / "Frameworks" / "Fat32Lib.framework"
    (fw2_dir / "SC_Info").mkdir(parents=True, exist_ok=True)
    dummy_x86 = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 0, 0, 0, 0) + b"\x90" * 64
    f32_a_c1, sig3 = build_synthetic_thin_macho(0, 16384, 4, cryptid=1, include_codesig=True, seed_tag=b"FAT32")
    f32_a_c0, _ = build_synthetic_thin_macho(0, 16384, 4, cryptid=0, include_codesig=True, seed_tag=b"FAT32")
    fat32_c1, offs32 = wrap_fat32([(0x01000007, 3, dummy_x86), (ARM64_CPU, 0, f32_a_c1)])
    fat32_c0, _ = wrap_fat32([(0x01000007, 3, dummy_x86), (ARM64_CPU, 0, f32_a_c0)])
    e3, v3_3, v5_3 = encrypt_macho_slices(fat32_c1, [(offs32[1], 0, 16384, 4, sig3)], work16, b"seed3")
    bin3 = fw2_dir / "Fat32Lib"
    bin3.write_bytes(e3)
    (fw2_dir / "SC_Info" / "Fat32Lib.supf").write_bytes(v3_3)
    (fw2_dir / "SC_Info" / "Fat32Lib.v5.supf").write_bytes(v5_3)
    expected["Frameworks/Fat32Lib.framework/Fat32Lib"] = (bin3, fat32_c0, e3)

    # 4. Nested PlugIn FAT64 (dual ARM64 + ARM64e encrypted slices!), v3-only SUPF, enclosing .app SINF fallback
    ex1_dir = app_dir / "PlugIns" / "Fat64Ext.appex"
    (ex1_dir / "SC_Info").mkdir(parents=True, exist_ok=True)
    f64_0_c1, sig4a = build_synthetic_thin_macho(0, 16384, 3, cryptid=1, include_codesig=True, seed_tag=b"F64A")
    f64_0_c0, _ = build_synthetic_thin_macho(0, 16384, 3, cryptid=0, include_codesig=True, seed_tag=b"F64A")
    f64_2_c1, sig4b = build_synthetic_thin_macho(2, 16384, 3, cryptid=1, include_codesig=True, seed_tag=b"F64B")
    f64_2_c0, _ = build_synthetic_thin_macho(2, 16384, 3, cryptid=0, include_codesig=True, seed_tag=b"F64B")
    fat64_c1, offs64 = wrap_fat64([(ARM64_CPU, 0, f64_0_c1), (ARM64_CPU, 2, f64_2_c1)])
    fat64_c0, _ = wrap_fat64([(ARM64_CPU, 0, f64_0_c0), (ARM64_CPU, 2, f64_2_c0)])
    e4, v3_4, _v5_4 = encrypt_macho_slices(
        fat64_c1,
        [(offs64[0], 0, 16384, 3, sig4a), (offs64[1], 2, 16384, 3, sig4b)],
        work16,
        b"seed4",
    )
    bin4 = ex1_dir / "Fat64Ext"
    bin4.write_bytes(e4)
    (ex1_dir / "SC_Info" / "Fat64Ext.supf").write_bytes(v3_4)
    expected["PlugIns/Fat64Ext.appex/Fat64Ext"] = (bin4, fat64_c0, e4)

    # 5. Already-decrypted (cryptid=0) binary
    ex2_dir = app_dir / "PlugIns" / "ClearExt.appex"
    (ex2_dir / "SC_Info").mkdir(parents=True, exist_ok=True)
    p5_c0, _ = build_synthetic_thin_macho(0, 16384, 2, cryptid=0, include_codesig=True, seed_tag=b"CLEAR")
    bin5 = ex2_dir / "ClearExt"
    bin5.write_bytes(p5_c0)
    (ex2_dir / "SC_Info" / "ClearExt.v5.supf").write_bytes(v5_2)
    expected["PlugIns/ClearExt.appex/ClearExt"] = (bin5, p5_c0, p5_c0)

    # SC_Info/Manifest.plist
    manifest = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0"><dict>\n'
        "<key>SinfPaths</key><array>"
        f"<string>SC_Info/{app_name}.sinf</string>"
        "</array>\n"
        "<key>SinfReplicationPaths</key><array>"
        "<string>Frameworks/Fat32Lib.framework/SC_Info/Fat32Lib.sinf</string>"
        "<string>PlugIns/Fat64Ext.appex/SC_Info/Fat64Ext.sinf</string>"
        "</array>\n"
        "</dict></plist>\n"
    )
    (sc_root / "Manifest.plist").write_bytes(manifest.encode("utf-8"))
    return expected
