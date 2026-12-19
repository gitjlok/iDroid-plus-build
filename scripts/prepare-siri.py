#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage the signed APK's offline keyword spotter from pinned release archives."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

CACHE = Path(os.environ.get("IDROID_SIRI_CACHE", "build/siri"))
RELEASE = "https://github.com/k2-fsa/sherpa-onnx/releases/download/"
MODEL = "sherpa-onnx-kws-zipformer-zh-en-3M-2025-12-20"
ENGINE = "sherpa-onnx-v2.0.4-android-static-link-onnxruntime.tar.bz2"
JAR = "sherpa-onnx-jvm-2.0.4.jar"


def fetch(name, url, digest):
    target = CACHE / name

    def verified(path):
        return path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == digest

    if verified(target):
        return target
    CACHE.mkdir(parents=True, exist_ok=True)
    print("Fetching", name, flush=True)
    with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
        part = Path(tmp) / name
        subprocess.run(["curl", "-fsSL", "--retry", "3", "--connect-timeout", "20",
                        "-H", "Accept: application/vnd.github.raw+json", "-o", str(part), url],
                       check=True)
        if not verified(part):
            sys.exit(f"prepare-siri: SHA-256 mismatch for {name}")
        part.replace(target)
    return target


def unpack(archive, entries):
    # Read only regular files at the expected paths. Never extract archive paths.
    with tarfile.open(archive, "r|bz2") as contents:
        for item in contents:
            out = entries.pop(str(Path(item.name).as_posix()), None)
            if out is None:
                continue
            if not item.isfile():
                sys.exit(f"prepare-siri: invalid entry {item.name}")
            out.parent.mkdir(parents=True, exist_ok=True)
            with contents.extractfile(item) as source, out.open("wb") as dest:
                shutil.copyfileobj(source, dest)
            if not entries:
                return
    sys.exit(f"prepare-siri: missing entries in {archive}: {sorted(entries)}")


def prepare(out):
    jar = fetch(JAR, RELEASE + "v2.0.4/" + JAR,
                "fcafcfc2f038d3b6837f6169fb1a1ff58fa67d75dc1461b0045a9f40669df899")
    android = fetch(ENGINE, RELEASE + "v2.0.4/" + ENGINE,
                    "f2959b88ede92654116c19da10b0acc25022bbe399c289c257e080be3b15d77b")
    model = fetch(MODEL + ".tar.bz2", RELEASE + "kws-models/" + MODEL + ".tar.bz2",
                  "68447f4fbc67e70eee3a93961f36e81e98f47aef73ce7e7ca00885c6cd3616a6")
    lib = "arm64-v8a/libsherpa-onnx-jni.so"
    unpack(android, {"jniLibs/" + lib: out / "lib" / lib})
    shutil.copyfile(jar, out / "sherpa-onnx.jar")
    assets = out / "assets/siri"
    # Low-latency model. Only the encoder and joiner are quantized upstream.
    stem = "-epoch-13-avg-2-chunk-8-left-64"
    unpack(model, {
        f"{MODEL}/encoder{stem}.int8.onnx": assets / "encoder.onnx",
        f"{MODEL}/decoder{stem}.onnx": assets / "decoder.onnx",
        f"{MODEL}/joiner{stem}.int8.onnx": assets / "joiner.onnx",
        f"{MODEL}/tokens.txt": assets / "tokens.txt",
    })
    shutil.copyfile("app/siri/keywords.txt", assets / "keywords.txt")
    github = "https://raw.githubusercontent.com/"
    license_sherpa = fetch("LICENSE.sherpa", github + "k2-fsa/sherpa-onnx/v2.0.4/LICENSE",
                           "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30")
    ort = github + "microsoft/onnxruntime/v1.28.2/"
    license_ort = fetch("LICENSE.onnxruntime", ort + "LICENSE",
                        "2f07c72751aed99790b8a4869cf2311df85a860b22ded05fa22803587a48922c")
    notices = fetch("THIRD_PARTY_NOTICES.onnxruntime", ort + "ThirdPartyNotices.txt",
                    "0e07b95f3a8d6230037707c5c4a2b554d12c4cb67369669ac255635528ffcee2")
    with (out / "siri-notices.txt").open("wb") as dest:
        dest.write(f"\n== sherpa-onnx v2.0.4 and {MODEL}\n".encode())
        dest.write(b"https://github.com/k2-fsa/sherpa-onnx\n")
        dest.write(b"Copyright Xiaomi Corporation and sherpa-onnx contributors\n")
        dest.write(license_sherpa.read_bytes())
        dest.write(b"\n== ONNX Runtime 1.28.2\n")
        dest.write(license_ort.read_bytes())
        dest.write(b"\n")
        dest.write(notices.read_bytes())


if __name__ == "__main__":
    prepare(Path(sys.argv[1]))
