# SPDX-License-Identifier: GPL-3.0-or-later
from collections import deque
import json
import os
import plistlib
import posixpath
import shutil
import stat
import struct
import sys
import xml.parsers.expat
import zipfile
import zlib

# Mach-O interface values and layouts from the SDK headers mach/machine.h
# (CPU types), mach-o/fat.h (fat_header, fat_arch) and mach-o/loader.h
# (mach_header_64, load_command and encryption_info_command[_64]).
ARM64 = 0x0100000C
ARM64E = 0x80000002  # cpu subtype, with capability bit set
X86_64 = 0x01000007
MH_MAGIC_64 = 0xFEEDFACF
MH_EXECUTE = 2
FAT_MAGIC = 0xCAFEBABE
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_ID_DYLIB = 0x0D
LC_BUILD_VERSION = 0x32
LC_VERSION_MIN_IPHONEOS = 0x25
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_WATCHOS = 0x30
LC_VERSION_MIN_TVOS = 0x2F
LC_CODE_SIGNATURE = 0x1D
LC_RPATH = 0x8000001C
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_DYLD_INFO_ONLY = 0x80000022
LC_MAIN = 0x80000028

# LC_BUILD_VERSION / LC_VERSION_MIN_* platform identifiers (mach-o/loader.h).
PLATFORMS = {
    1: "macos", 2: "ios", 3: "tvos", 4: "watchos", 5: "bridgeos",
    6: "maccatalyst", 7: "ios-simulator", 8: "tvos-simulator",
    9: "watchos-simulator", 10: "driverkit", 11: "xros", 12: "xros-simulator",
}
DYLIB_COMMANDS = {
    LC_LOAD_DYLIB: "load", LC_LOAD_WEAK_DYLIB: "weak",
    LC_REEXPORT_DYLIB: "reexport", LC_LOAD_UPWARD_DYLIB: "upward", LC_ID_DYLIB: "id",
}
MINOS_COMMANDS = {
    LC_VERSION_MIN_MACOSX: "macos", LC_VERSION_MIN_IPHONEOS: "ios",
    LC_VERSION_MIN_TVOS: "tvos", LC_VERSION_MIN_WATCHOS: "watchos",
}


def fail(message, code=1):
    print("error: " + message, file=sys.stderr)
    sys.exit(code)


def is_directory(info):
    return info.is_dir() and not stat.S_ISLNK(info.external_attr >> 16)


def resolve(archive, members, root, name):
    # Expand links before "..", as the staged filesystem does.
    parts = root.rstrip("/").split("/")
    base = len(parts)
    pending = deque(name.split("/"))
    links = 0
    while pending:
        part = pending.popleft()
        if part in ("", "."):
            continue
        if part == "..":
            if len(parts) == base:
                return None
            parts.pop()
            continue
        path = "/".join([*parts, part])
        info = members.get(path)
        if info is not None and stat.S_ISLNK(info.external_attr >> 16):
            links += 1
            if links > 40 or info.file_size > 4096:
                return None
            target = archive.read(info).decode("utf-8", errors="surrogateescape")
            if not target or posixpath.isabs(target):
                return None
            pending.extendleft(reversed(target.split("/")))
        else:
            if pending and not (
                info is not None and is_directory(info)
                or info is None and any(key.startswith(path + "/") for key in members)
            ):
                return None
            parts.append(part)
    return "/".join(parts)


def member(archive, members, root, name, code):
    path = resolve(archive, members, root, name)
    if path is None:
        fail(f"invalid link for {name}", code)
    info = members.get(path)
    if info is None or is_directory(info):
        fail(f"missing {path}", code)
    return info


def read_at(stream, offset, size, end):
    if offset + size > end:
        fail("truncated Mach-O executable")
    stream.seek(offset)
    data = stream.read(size)
    if len(data) != size:
        fail("truncated Mach-O executable")
    return data


def check_slice(stream, offset, size):
    end = offset + size
    encrypted = False
    header = read_at(stream, offset, 8, end)
    if struct.unpack("<II", header) != (MH_MAGIC_64, ARM64):
        fail("the executable has no 64-bit ARM code", 4)
    header = read_at(stream, offset + 8, 24, end)
    _, filetype, count, command_bytes = struct.unpack_from("<4I", header)
    if filetype != MH_EXECUTE:
        fail("invalid Mach-O file type for the app executable (expected MH_EXECUTE)")
    offset += 32
    if command_bytes > end - offset or count > command_bytes // 8:
        fail("invalid Mach-O load command table")
    end = offset + command_bytes
    for _ in range(count):
        cmd, length = struct.unpack("<II", read_at(stream, offset, 8, end))
        if length < 8 or length > end - offset:
            fail("invalid Mach-O load command size")
        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            if length < (24 if cmd == LC_ENCRYPTION_INFO_64 else 20):
                fail("truncated encryption command")
            if struct.unpack("<I", read_at(stream, offset + 16, 4, end))[0]:
                encrypted = True
        offset += length
    return encrypted


def lc_string(data, start, offset, limit):
    """Read an lc_str (offset from the start of the load command) as UTF-8."""
    if offset < 8 or offset >= limit:
        return None
    raw = data[start + offset:start + limit]
    raw = raw.split(b"\0", 1)[0]
    return raw.decode("utf-8", errors="replace") or None


def describe_slice(stream, offset, size, detail=True):
    """Parse one thin Mach-O slice into a metadata dict (no decryption, header only)."""
    end = offset + size
    header = read_at(stream, offset, 32, end)
    magic, cputype, subtype, filetype, count, command_bytes, flags, _ = struct.unpack("<8I", header)
    info = {
        "cputype": cputype, "cpusubtype": subtype, "filetype": filetype,
        "ncmds": count, "flags": flags,
    }
    cpu = "arm64" if cputype == ARM64 else ("x86_64" if cputype == X86_64 else hex(cputype))
    if cputype == ARM64 and (subtype & 0x00ffffff) == (ARM64E & 0x00ffffff):
        cpu = "arm64e"
    info["arch"] = cpu
    if not detail:
        return info

    pos = offset + 32
    if command_bytes > end - pos or count > command_bytes // 8:
        fail("invalid Mach-O load command table")
    limit = pos + command_bytes
    libs = []
    platforms = []
    crypt = []
    info["uuid"] = None
    info["code_signature"] = False
    info["encrypted_sections"] = 0
    for _ in range(count):
        cmd, length = struct.unpack("<II", read_at(stream, pos, 8, limit))
        if length < 8 or length > limit - pos:
            fail("invalid Mach-O load command size")
        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and length >= 20:
            body = read_at(stream, pos, min(length, 24), limit)
            cryptoff, cryptsize, cryptid = struct.unpack_from("<III", body, 8)
            crypt.append({"version": 64 if cmd == LC_ENCRYPTION_INFO_64 else 32,
                          "cryptid": cryptid, "cryptoff": cryptoff, "cryptsize": cryptsize})
            if cryptid:
                info["encrypted_sections"] += 1
        elif cmd == LC_BUILD_VERSION and length >= 24:
            platform, minos, sdk = struct.unpack("<III", read_at(stream, pos + 8, 12, limit))
            platforms.append({"source": "build", "platform": PLATFORMS.get(platform, str(platform)),
                              "minos": version_tuple(minos), "sdk": version_tuple(sdk)})
        elif cmd in MINOS_COMMANDS and length >= 16:
            minos, sdk = struct.unpack("<II", read_at(stream, pos + 8, 8, limit))
            platforms.append({"source": "minos", "platform": MINOS_COMMANDS[cmd],
                              "minos": version_tuple(minos), "sdk": version_tuple(sdk)})
        elif cmd in DYLIB_COMMANDS:
            body = read_at(stream, pos, length, limit)
            name_off = struct.unpack_from("<I", body, 8)[0]
            name = lc_string(body, 0, name_off, len(body))
            if name:
                libs.append({"kind": DYLIB_COMMANDS[cmd], "path": name})
        elif cmd == LC_RPATH and length >= 12:
            body = read_at(stream, pos, length, limit)
            path = lc_string(body, 0, struct.unpack_from("<I", body, 8)[0], len(body))
            if path:
                info.setdefault("rpaths", []).append(path)
        elif cmd == LC_UUID and length >= 24:
            info["uuid"] = read_at(stream, pos + 8, 16, limit).hex()
        elif cmd == LC_CODE_SIGNATURE:
            info["code_signature"] = True
        pos += length
    info["encryption"] = crypt
    info["platforms"] = platforms
    info["dylibs"] = libs
    return info


def version_tuple(value):
    return "{}.{}.{}".format((value >> 16) & 0xffff, (value >> 8) & 0xff, value & 0xff)


def describe_executable(stream, size):
    """Describe thin or universal binaries; returns a list of slice dicts."""
    magic = struct.unpack(">I", read_at(stream, 0, 4, size))[0]
    if magic != FAT_MAGIC:
        return [describe_slice(stream, 0, size)]
    count = struct.unpack(">I", read_at(stream, 4, 4, size))[0]
    if count > (size - 8) // 20 or count > 4096:
        fail("invalid universal binary architecture table")
    result = []
    seen = set()
    for i in range(count):
        cpu, subtype, start, length, _ = struct.unpack(">5I", read_at(stream, 8 + i * 20, 20, size))
        if start < 8 + count * 20 or start + length > size:
            fail("invalid architecture slice range")
        if (start, length) in seen:
            continue
        seen.add((start, length))
        result.append(describe_slice(stream, start, length))
    return result


def describe(archive):
    """Read-only structural parse of an IPA, emitted as JSON on stdout.

    This reports metadata only (bundle info, architectures, encryption status,
    platforms, dylib dependencies, signature). It never decrypts FairPlay content:
    the guest installer may decrypt an encrypted executable after this report.
    """
    app, members = payload(archive)
    root = "Payload/" + app + "/"
    plist = member(archive, members, root, "Info.plist", 1)
    if plist.file_size > 16 * 1024 * 1024:
        fail("Info.plist is too large")
    raw = plistlib.loads(archive.read(plist))
    if not isinstance(raw, dict):
        fail("Info.plist is not a dictionary")

    def field(name, default=None):
        value = raw.get(name, default)
        if isinstance(value, (str, int, bool)):
            return value
        if isinstance(value, list) and all(isinstance(x, (str, int, bool)) for x in value):
            return value
        return default

    report = {
        "app": app,
        "bundle_id": field("CFBundleIdentifier"),
        "name": field("CFBundleDisplayName", field("CFBundleName")),
        "version": field("CFBundleShortVersionString", field("CFBundleVersion")),
        "build": field("CFBundleVersion"),
        "minimum_os": field("MinimumOSVersion"),
        "executable": field("CFBundleExecutable"),
        "platforms": field("CFBundleSupportedPlatforms", []),
        "device_family": field("UIDeviceFamily", []),
        "required_capabilities": field("UIRequiredDeviceCapabilities", []),
        "background_modes": field("UIBackgroundModes", []),
    }
    exe = report["executable"]
    if isinstance(exe, str) and exe and "/" not in exe:
        executable = member(archive, members, root, exe, 3)
        if executable.file_size:
            with archive.open(executable) as stream:
                slices = describe_executable(stream, executable.file_size)
            report["slices"] = slices
            arch64 = any(s.get("arch", "").startswith("arm64") for s in slices)
            encrypted = any(s.get("encrypted_sections", 0) for s in slices)
            report["has_arm64"] = arch64
            report["store_encrypted"] = encrypted
            report["verdict"] = (
                "app-store-encrypted" if encrypted else
                "no-arm64" if not arch64 else
                "parseable"
            )
        else:
            report["verdict"] = "empty-executable"
    else:
        report["verdict"] = "missing-executable"
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))


def check_executable(stream, size):
    # Match the thin and universal formats handled by idroid-installd.
    magic, count = struct.unpack(">II", read_at(stream, 0, 8, size))
    if magic != FAT_MAGIC:
        return check_slice(stream, 0, size)
    if count > (size - 8) // 20 or count > 4096:
        fail("invalid universal binary architecture table")
    slices = []
    for i in range(count):
        cpu, _, start, length, _ = struct.unpack(">5I", read_at(stream, 8 + i * 20, 20, size))
        if cpu == ARM64:
            if start < 8 + count * 20 or start + length > size:
                fail("invalid arm64 slice range")
            slices.append((start, length))
    if not slices:
        fail("the executable has no 64-bit ARM code", 4)
    previous_end = 0
    encrypted = False
    for start, length in sorted(slices):
        if start < previous_end:
            fail("overlapping arm64 slices")
        encrypted = check_slice(stream, start, length) or encrypted
        previous_end = start + length
    return encrypted


def payload(archive):
    # Index exactly what will be staged. AppleDouble metadata is not a second app.
    apps = set()
    members = {}
    for entry in archive.infolist():
        parts = [s for s in entry.filename.split("/") if s not in ("", ".")]
        if not parts or parts[0] != "Payload" or entry.filename.startswith("/"):
            continue
        if ".." in parts or "\\" in entry.filename:
            fail("invalid app member path")
        if len(parts) < 2 or any(s.startswith("._") for s in parts):
            continue
        if not parts[1].endswith(".app"):
            continue
        apps.add(parts[1])
        path = "/".join(parts)
        if path in members:
            if is_directory(entry) and is_directory(members[path]):
                continue
            fail(f"ambiguous app member: {path}")
        members[path] = entry
    if len(apps) != 1:
        fail("expected one .app directory in Payload/")
    # Never write through a link. Check both archive orders before staging.
    for path in members:
        parent = posixpath.dirname(path)
        while parent != "Payload":
            if parent in members and not is_directory(members[parent]):
                fail(f"app member below a non-directory: {path}")
            parent = posixpath.dirname(parent)
    return apps.pop(), members


def extract(archive, members, root, out):
    # Start in a fresh directory. Install leaf links last, so even a
    # case-insensitive host never follows one while creating regular files.
    if not os.path.isdir(out):
        try:
            os.stat(out)
        except FileNotFoundError:
            fail("output directory does not exist: " + out)
        except OSError as error:
            fail("cannot read the output directory: " + (error.strerror or str(error)))
        fail("output path is not a directory: " + out)
    os.mkdir(os.path.join(out, "Payload"))
    links = []
    for name, info in members.items():
        dest = os.path.join(out, name)
        if is_directory(info):
            os.makedirs(dest, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        if stat.S_ISLNK(info.external_attr >> 16):
            if info.file_size <= 4096:
                links.append((name, dest, archive.read(info).decode("utf-8", errors="surrogateescape")))
            continue
        with archive.open(info) as src, open(dest, "xb") as dst:
            shutil.copyfileobj(src, dst)
        perm = (info.external_attr >> 16) & 0o777
        if perm:
            os.chmod(dest, perm)
    for name, dest, target in links:
        if os.path.isabs(target) or resolve(archive, members, root, name[len(root):]) is None:
            continue
        # Resolve against the complete index, including links not created yet.
        os.symlink(target, dest)


def preflight(archive, out=None):
    app, members = payload(archive)
    root = "Payload/" + app + "/"
    plist = member(archive, members, root, "Info.plist", 1)
    if plist.file_size > 16 * 1024 * 1024:
        fail("Info.plist is too large")
    info = plistlib.loads(archive.read(plist))
    if not isinstance(info, dict):
        fail("Info.plist is not a dictionary")
    exe = info.get("CFBundleExecutable")
    if not isinstance(exe, str) or exe in ("", ".", "..") or "/" in exe or "\x00" in exe:
        fail("missing or invalid CFBundleExecutable in Info.plist", 3)
    executable = member(archive, members, root, exe, 3)
    if not executable.file_size:
        fail("empty executable: " + exe, 3)
    with archive.open(executable) as stream:
        encrypted = check_executable(stream, executable.file_size)
    bundle = info.get("CFBundleIdentifier")
    if not isinstance(bundle, str) or not bundle:
        fail("missing CFBundleIdentifier in Info.plist")
    version = info.get("CFBundleShortVersionString", info.get("CFBundleVersion", "?"))
    minimum = info.get("MinimumOSVersion", "?")
    if out is not None:
        extract(archive, members, root, out)
        print(app)
    print(f"preflight: {bundle} {version} [arm64] minos={minimum} cryptid={int(encrypted)}",
          file=sys.stderr)


USAGE = "usage: ipa-preflight.py IPA [--extract DIR | --describe]"

if __name__ == "__main__":
    args = sys.argv[1:]
    out = None
    describe_only = False
    if len(args) == 3 and args[1] == "--extract":
        out = args[2]
    elif len(args) == 2 and args[1] == "--describe":
        describe_only = True
    elif len(args) != 1:
        print(USAGE, file=sys.stderr)
        sys.exit(1)
    try:
        with zipfile.ZipFile(args[0]) as archive:
            if describe_only:
                describe(archive)
            else:
                preflight(archive, out)
    except (OSError, ValueError, EOFError, RuntimeError, zipfile.BadZipFile,
            plistlib.InvalidFileException, xml.parsers.expat.ExpatError, struct.error, zlib.error, OverflowError) as error:
        fail(f"cannot read IPA: {error}")
