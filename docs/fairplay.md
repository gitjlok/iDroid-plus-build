<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Offline FairPlay decryption

iDroid can install an App Store–encrypted IPA when the user supplies a FairPlay
credential for that app. Decryption happens on the device during installation,
offline. This is a port of the offline decryptor from
[`GIT-LINCC/nx789j-hakios-ios26`](https://github.com/GIT-LINCC/nx789j-hakios-ios26)
at commit `2399474` (MPL-2.0); see [`guest/fpdec/`](../guest/fpdec/README.md).

The feature is experimental. It has synthetic host tests, but has **not** been
validated on a live iDroid device with a real App Store IPA and a real Apple ID
credential.

## What is implemented

- `idroid-installd` checks a staged app for `SC_Info/`. If present, it looks for
  a credential in `SC_Info/credential.bin`, `credential.cred`, `credential.hex`,
  `credential.fpsenr1`, `credential.fpsenr2`, or `credential.model`, and in
  `SC_Info/FairPlay/` (files with one of those extensions).
- A credential that parses is copied to
  `/private/var/mobile/Library/iDroidFairPlay` (`0700`, files `0600`) under a
  content-hash name. A credential that does not parse is ignored and left in
  place. Credentials that were imported are deleted from the staged copy, so
  they are not installed into the app's data container.
- The offline decryptor handles ARM64/ARM64e thin and universal Mach-O files
  with `LC_ENCRYPTION_INFO[_64]` `cryptid=1`, using the app's `SINF` and `SUPF`
  records. It uses `SC_Info/Manifest.plist` when present and also finds nested
  `SINF`/`SUPF` files by walking the bundle, so the manifest is not required.
  It clears the encryption flag and replaces each binary atomically.
  If any binary fails (for example, the credential is for another Apple ID), the
  install is refused and the staged app is discarded.
- After a decryption pass, the installer re-signs every Mach-O in that app with
  fresh ad-hoc signatures because the bytes no longer match their old
  signatures. The bundled Assistant (`dev.idroid.install`) keeps its signatures
  byte-for-byte.
- Later installs can reuse credentials in the store without embedding them
  again. Credentials are matched by account/app selector when the credential
  carries one, otherwise by trying them.

The installer daemon itself never contacts Apple, never logs in, and never
sends a credential anywhere. It does not extract credentials from the iOS
keychain, `fairplayd`, the App Store, or a macOS/Anisette service. The optional
App Store login/download path does run a local Anisette service and is described
in [fairplay_appstore.md](fairplay_appstore.md); credential extraction is still
not provided.

## Supplying a credential

You need a credential for the Apple ID that purchased the app. This project
does not provide a tool to obtain one. Put it inside **your own copy** of the
IPA:

```text
Payload/Some App.app/SC_Info/credential.bin
```

Accepted forms:

- raw 16-byte `credential.bin` (or `.cred`);
- 32 hex digits, optionally with surrounding ASCII whitespace, in a
  `credential.hex` file;
- an `FPSENR1`/`FPS26A4` or `FPSENR2` model file (`.fpsenr1` / `.fpsenr2`).

The raw and hex forms follow the nx789j convention: the model key is the 16
credential bytes XOR `0x30`. FPSENR1/FPSENR2 files carry the model key and
account selector directly.

Then install the IPA with the panel or with `scripts/install-ipa.sh` on a
computer. The Android side does not decrypt or inspect the credential; it only
unpacks and delivers the IPA to the guest. On the guest, `idroid-installd`
imports and uses it.

Do not put credentials in public repositories, bug reports, screenshots, or
shared IPAs. A credential lets its holder decrypt content tied to that account;
it is account data and may be revoked by Apple.

## Limits and failure messages

- Encrypted apps that have no `SC_Info/` directory keep the old refusal:
  "It is encrypted by the App Store. Only decrypted IPA files can be installed."
- An encrypted app with `SC_Info/` present but no usable credential makes the
  installer say the app is encrypted and ask for `credential.bin` in `SC_Info`.
- A credential that does not match the app's `SINF` produces the "credential
  does not match" error; failed binaries are not left partly decrypted.
- The decryptor decrypts FairPlay content only. It does not bypass activation,
  App Store receipts, DeviceCheck, or other protections, and it does not change
  entitlements except for the installer's existing ad-hoc signing step.
- The guest daemon build (`scripts/build-installer.sh`) currently requires the
  iOS 27 SDK (`-miphoneos-version-min=27.0`). A machine with only an older SDK
  cannot build the daemon, although the C library can be compiled and tested on
  a host.

## Tests

From the repository root:

```sh
python3 -m unittest tests/host/test_fairplay_fpdec.py \
  tests/host/test_ipa_preflight.py
```

The first test compiles the library with the portable crypto backend and uses
only synthetic keys, SINF/SUPF records, and Mach-O files. It covers thin and
universal binaries, nested frameworks and extensions, raw/hex/FPSENR2
credentials, and wrong/missing/malformed credentials. The preflight test covers
the host installer's IPA validation and extraction, including encrypted
executables.

## License and project policy

The decryptor source and the synthetic test-vector helpers come from the
nx789j project and stay under **MPL-2.0**; their files retain the copyright and
license notices. `guest/fpdec/LICENSE` is the full license. Other new files in
this change, including this document, use the repository's GPL-3.0-or-later.

**Maintainer decision needed:** `CONTRIBUTING.md` currently says not to commit
"anything that gets around a protection (an App Store app's encryption,
activation)". Offline FairPlay decryption does exactly what that rule forbids.
This change was made at the requester's direction and is left in the working
tree for the project maintainers to accept, modify, or reject. It does not ship
Apple keys, certificates, credentials, decrypted apps, or firmware. If the
project keeps it, the policy text and the license-exception table should be
updated together.
