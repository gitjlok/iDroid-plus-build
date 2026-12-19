<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# FairPlay offline decryptor

This directory contains the offline FairPlay decryptor used by
`guest/installer/idroid-installd.m`:

- `redwood_fpdec.c` / `redwood_fpdec.h` — the decryptor, credential/SINF/SUPF
  parsers, and atomic Mach-O replacement logic. They are compiled with
  `RW_FPDEC_LIBRARY_ONLY`, which removes the standalone CLI and exposes:
  - `rw_fpdec_load_cred_dir()`
  - `rw_fpdec_decrypt_bundle_offline()`
  - the credential and Mach-O parsers used by the daemon.
- `LICENSE` — Mozilla Public License 2.0.

The code is a port of the offline decryptor from
[`GIT-LINCC/nx789j-hakios-ios26`](https://github.com/GIT-LINCC/nx789j-hakios-ios26)
at commit `2399474`. The installer integration uses only this offline path.
The optional App Store login/download path lives in `guest/anisette/` and
`guest/storehooks/` and is described in
[`docs/fairplay_appstore.md`](../../docs/fairplay_appstore.md). Credential
extraction and the reference project's kernel FairPlay device are still not
provided.

On iOS the library links against CommonCrypto; host builds can use the portable
C backend with `-DRW_FPDEC_FORCE_PORTABLE_CRYPTO`. The daemon build script adds
this source file and defines `RW_FPDEC_LIBRARY_ONLY` for the whole compilation
unit.

The daemon accepts a user-provided credential in `SC_Info/` and keeps a
root-only copy under `/private/var/mobile/Library/iDroidFairPlay`. See
[`docs/fairplay.md`](../../docs/fairplay.md) for the user-facing workflow,
security notes, limitations, and the project-policy conflict.

`scripts/build-fpdec.sh` builds the same source without
`RW_FPDEC_LIBRARY_ONLY` as `idroid-fpdec`, the standalone command run by the
local Anisette daemon. The command's `--resign` argument normally points at
`/usr/libexec/idroid-ldid`, the signing helper in
`guest/installer/idroid-ldid.c` (GPL-3.0-or-later, using `adhoc_sign.h`); it
implements the `ldid -e` and `-I... -S...` subset that the decryptor calls.

The files are MPL-2.0, not the repository's default GPL-3.0-or-later. The
exception is recorded in `CONTRIBUTING.md`.
