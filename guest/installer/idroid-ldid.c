// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * idroid-ldid -- the small subset of ldid that the offline FairPlay CLI calls.
 *
 * The FairPlay decryptor's original flow extracts a binary's entitlements with
 * `ldid -e`, then re-signs the decrypted temporary file with `ldid -I... -S...`.
 * iDroid has its own ad-hoc signer (guest/installer/adhoc_sign.h) and no ldid in
 * its default root, so this tool implements those two operations with it:
 *   -e FILE             print the JSON/XML entitlements blob of FILE
 *   -I<ident> -S[ENTS]  force re-sign FILE, preserving its existing entitlements
 *                        (or installing ENTS when the binary has none)
 * All other ldid options are not supported. It is a helper for iPad/iPhone arm64
 * binaries only; universal binaries are handled by adhoc_sign.h.
 */
#define _DEFAULT_SOURCE 1
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "adhoc_sign.h"

#define LDID_FAT_MAGIC_64 0xCAFEBABFu
#define LDID_MAX_SIG_BYTES (64u * 1024u * 1024u)
#define LDID_MAX_ENT_BYTES (1024u * 1024u)

#define LDID_LC_ENCRYPTION_INFO_64 0x2Cu

struct LdidSlice {
  uint64_t offset;
  uint64_t size;
  uint32_t cputype;
  uint32_t cpusubtype;
};

struct LdidSig {
  uint8_t* buf;
  size_t len;
  uint8_t* xml;
  size_t xml_len;
  uint8_t* der;
  size_t der_len;
  char team[65];
  char ident[129];
};

static bool ldid_read_at(int fd, uint64_t len, uint8_t* buf, uint64_t offset) {
  size_t done = 0;
  while (done < len) {
    ssize_t n = pread(fd, buf + done, (size_t)(len - done), (off_t)(offset + done));
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;
    done += (size_t)n;
  }
  return true;
}

static bool ldid_write_stdout(const uint8_t* data, size_t len) {
  size_t done = 0;
  while (done < len) {
    ssize_t n = write(STDOUT_FILENO, data + done, len - done);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;
    done += (size_t)n;
  }
  return true;
}

static bool ldid_pick_slice(int fd, uint64_t file_size, struct LdidSlice* out) {
  uint8_t head[8];
  if (file_size < 8 || !ldid_read_at(fd, sizeof head, head, 0)) return false;
  uint32_t magic = adhoc_be32(head);
  if (adhoc_le32(head) == ADHOC_MH_MAGIC_64) {
    uint8_t cpu[4];
    if (!ldid_read_at(fd, sizeof cpu, cpu, 4)) return false;
    out->offset = 0;
    out->size = file_size;
    out->cputype = adhoc_le32(cpu);
    return true;
  }
  if (magic != ADHOC_FAT_MAGIC_BE && magic != LDID_FAT_MAGIC_64) return false;
  uint32_t count = adhoc_be32(head + 4);
  if (count == 0 || count > 4096) return false;
  size_t esize = (magic == LDID_FAT_MAGIC_64) ? 32u : 20u;
  if ((uint64_t)8 + (uint64_t)count * esize > file_size) return false;
  uint8_t* table = malloc((size_t)count * esize);
  if (!table) return false;
  if (!ldid_read_at(fd, (size_t)count * esize, table, 8)) {
    free(table);
    return false;
  }
  bool found = false;
  for (uint32_t i = 0; i < count; i++) {
    const uint8_t* e = table + (size_t)i * esize;
    uint32_t cputype = adhoc_be32(e);
    uint32_t cpusubtype = adhoc_be32(e + 4);
    uint64_t off, size;
    if (esize == 32) {
      off = ((uint64_t)adhoc_be32(e + 8) << 32) | adhoc_be32(e + 12);
      size = ((uint64_t)adhoc_be32(e + 16) << 32) | adhoc_be32(e + 20);
    } else {
      off = adhoc_be32(e + 8);
      size = adhoc_be32(e + 12);
    }
    if (off > file_size || size > file_size - off) continue;
    if (!found || cputype == ADHOC_CPU_TYPE_ARM64) {
      out->offset = off;
      out->size = size;
      out->cputype = cputype;
      out->cpusubtype = cpusubtype;
      found = true;
      if (cputype == ADHOC_CPU_TYPE_ARM64) break;
    }
  }
  free(table);
  return found;
}

static bool ldid_parse_sig(uint8_t* sb, size_t sb_len, struct LdidSig* sig) {
  if (sb_len < 12 || adhoc_be32(sb) != ADHOC_CSMAGIC_EMBEDDED_SIGNATURE) return false;
  uint32_t total = adhoc_be32(sb + 4);
  uint32_t count = adhoc_be32(sb + 8);
  if (total < 12 || total > sb_len || count > 64 || 12u + (uint64_t)count * 8u > total) return false;
  for (uint32_t i = 0; i < count; i++) {
    uint32_t type = adhoc_be32(sb + 12u + (size_t)i * 8u);
    uint32_t off = adhoc_be32(sb + 16u + (size_t)i * 8u);
    if (off > total || total - off < ADHOC_BLOB_HEADER_SIZE) continue;
    uint32_t magic = adhoc_be32(sb + off);
    uint32_t blen = adhoc_be32(sb + off + 4);
    if (blen < ADHOC_BLOB_HEADER_SIZE || blen > total - off) continue;
    const uint8_t* payload = sb + off + ADHOC_BLOB_HEADER_SIZE;
    size_t plen = (size_t)(blen - ADHOC_BLOB_HEADER_SIZE);
    if (type == ADHOC_CSSLOT_ENTITLEMENTS && magic == ADHOC_CSMAGIC_EMBEDDED_ENTITLEMENTS) {
      sig->xml = (uint8_t*)payload;
      sig->xml_len = plen;
    } else if (type == ADHOC_CSSLOT_DER_ENTITLEMENTS &&
               magic == ADHOC_CSMAGIC_EMBEDDED_DER_ENTITLEMENTS) {
      sig->der = (uint8_t*)payload;
      sig->der_len = plen;
    } else if (type == ADHOC_CSSLOT_CODEDIRECTORY && magic == ADHOC_CSMAGIC_CODEDIRECTORY) {
      const uint8_t* cd = sb + off;
      if (blen >= 52 && adhoc_be32(cd + 8) >= 0x20200u) {
        uint32_t team_off = adhoc_be32(cd + 48);
        if (team_off > 0 && team_off < blen) {
          size_t n = 0;
          while (team_off + n < blen && cd[team_off + n] != '\0' && n + 1 < sizeof sig->team)
            n++;
          if (n > 0 && n < sizeof sig->team) {
            memcpy(sig->team, cd + team_off, n);
            sig->team[n] = '\0';
          }
        }
      }
      if (blen >= 24) {
        uint32_t ident_off = adhoc_be32(cd + 20);
        if (ident_off > 0 && ident_off < blen) {
          size_t n = 0;
          while (ident_off + n < blen && cd[ident_off + n] != '\0' && n + 1 < sizeof sig->ident)
            n++;
          if (n > 0 && n < sizeof sig->ident) {
            memcpy(sig->ident, cd + ident_off, n);
            sig->ident[n] = '\0';
          }
        }
      }
    }
  }
  return true;
}

static bool ldid_load_sig(int fd, struct LdidSlice* slice, struct LdidSig* sig) {
  memset(sig, 0, sizeof *sig);
  uint8_t mh[32];
  if (slice->size < 32 || !ldid_read_at(fd, sizeof mh, mh, slice->offset)) return false;
  if (adhoc_le32(mh) != ADHOC_MH_MAGIC_64) return false;
  uint32_t ncmds = adhoc_le32(mh + 16);
  uint32_t sizeofcmds = adhoc_le32(mh + 20);
  if (ncmds == 0 || ncmds > 4096 || sizeofcmds > (4u * 1024u * 1024u) ||
      32ULL + sizeofcmds > slice->size)
    return false;
  uint8_t* cmds = malloc(sizeofcmds);
  if (!cmds) return false;
  if (!ldid_read_at(fd, sizeofcmds, cmds, slice->offset + 32)) {
    free(cmds);
    return false;
  }
  uint32_t sig_off = 0, sig_size = 0;
  uint32_t pos = 0;
  for (uint32_t i = 0; i < ncmds; i++) {
    if (pos + 8u > sizeofcmds) break;
    uint32_t cmd = adhoc_le32(cmds + pos);
    uint32_t cmdsize = adhoc_le32(cmds + pos + 4);
    if (cmdsize < 8u || cmdsize > sizeofcmds - pos) break;
    if (cmd == ADHOC_LC_CODE_SIGNATURE && cmdsize >= 16u) {
      sig_off = adhoc_le32(cmds + pos + 8);
      sig_size = adhoc_le32(cmds + pos + 12);
    }
    pos += cmdsize;
  }
  free(cmds);
  if (sig_size < 12u || sig_size > LDID_MAX_SIG_BYTES || sig_off > slice->size ||
      sig_size > slice->size - sig_off)
    return false;
  uint8_t* sb = malloc(sig_size);
  if (!sb) return false;
  if (!ldid_read_at(fd, sig_size, sb, slice->offset + sig_off)) {
    free(sb);
    return false;
  }
  if (!ldid_parse_sig(sb, sig_size, sig)) {
    free(sb);
    return false;
  }
  sig->buf = sb;
  sig->len = sig_size;
  return true;
}

static bool ldid_free_sig(struct LdidSig* sig, bool success) {
  free(sig->buf);
  sig->buf = NULL;
  return success;
}

static bool ldid_xml_to_der(const uint8_t* xml, size_t xml_len, uint8_t** der, size_t* der_len) {
  struct AdhocPlistVal* root = NULL;
  if (!adhoc_plist_parse_xml(xml, xml_len, &root)) return false;
  struct AdhocBytes body = {NULL, 0, 0, false}, dict_tlv = {NULL, 0, 0, false};
  struct AdhocBytes d = {NULL, 0, 0, false};
  adhoc_plist_emit_der_val(&dict_tlv, root);
  static const uint8_t version[] = {0x02u, 0x01u, 0x01u};
  adhoc_bytes_put(&body, version, sizeof version);
  adhoc_bytes_put(&body, dict_tlv.data, dict_tlv.len);
  if (dict_tlv.failed) body.failed = true;
  adhoc_bytes_der(&d, 0x70u, body.data, body.len);
  if (body.failed) d.failed = true;
  free(dict_tlv.data);
  free(body.data);
  adhoc_plist_free(root);
  if (d.failed) {
    free(d.data);
    return false;
  }
  *der = d.data;
  *der_len = d.len;
  return true;
}

static bool ldid_read_file(const char* path, size_t max, uint8_t** out, size_t* out_len) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      (uint64_t)st.st_size > max) {
    close(fd);
    return false;
  }
  size_t n = (size_t)st.st_size;
  uint8_t* buf = malloc(n);
  if (!buf) {
    close(fd);
    return false;
  }
  bool ok = ldid_read_at(fd, n, buf, 0);
  close(fd);
  if (!ok) {
    free(buf);
    return false;
  }
  *out = buf;
  *out_len = n;
  return true;
}

static int ldid_extract(const char* path) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return 1;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 32) {
    close(fd);
    return 1;
  }
  struct LdidSlice slice;
  if (!ldid_pick_slice(fd, (uint64_t)st.st_size, &slice)) {
    close(fd);
    return 1;
  }
  struct LdidSig sig;
  bool ok = ldid_load_sig(fd, &slice, &sig);
  close(fd);
  if (!ok) return 1;
  int rc = 0;
  if (sig.xml_len > 0 && !ldid_write_stdout(sig.xml, sig.xml_len)) rc = 1;
  ldid_free_sig(&sig, true);
  return rc;
}

static int ldid_sign(const char* path, const char* ident_opt, const char* ents_path) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return 1;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 32) {
    close(fd);
    return 1;
  }
  struct LdidSlice slice;
  struct LdidSig sig;
  bool have_sig = false;
  if (ldid_pick_slice(fd, (uint64_t)st.st_size, &slice) &&
      ldid_load_sig(fd, &slice, &sig))
    have_sig = true;
  close(fd);

  uint8_t* ents_xml = NULL;
  size_t ents_xml_len = 0;
  uint8_t* ents_der = NULL;
  size_t ents_der_len = 0;
  bool existing_entitlements = have_sig && (sig.xml_len > 0 || sig.der_len > 0);
  if (!existing_entitlements && ents_path != NULL) {
    if (!ldid_read_file(ents_path, LDID_MAX_ENT_BYTES, &ents_xml, &ents_xml_len)) {
      if (have_sig) ldid_free_sig(&sig, true);
      return 1;
    }
    if (!ldid_xml_to_der(ents_xml, ents_xml_len, &ents_der, &ents_der_len)) {
      free(ents_xml);
      if (have_sig) ldid_free_sig(&sig, true);
      return 1;
    }
  }

  struct AdhocSignInfo info = {
      ident_opt && ident_opt[0] ? ident_opt : (have_sig && sig.ident[0] ? sig.ident : NULL),
      have_sig && sig.team[0] ? sig.team : NULL,
      ents_xml, ents_xml_len, ents_der, ents_der_len, false, true};
  enum AdhocSignResult result = adhoc_sign_file_info(path, &info);
  free(ents_xml);
  free(ents_der);
  if (have_sig) ldid_free_sig(&sig, true);
  return result == ADHOC_SIGN_SIGNED ? 0 : 1;
}

int main(int argc, char** argv) {
  bool extract = false;
  const char* file = NULL;
  const char* ents = NULL;
  const char* ident = NULL;
  bool sign = false;
  for (int i = 1; i < argc; i++) {
    const char* a = argv[i];
    if (strcmp(a, "-e") == 0) {
      extract = true;
    } else if (strcmp(a, "-S") == 0) {
      sign = true;
    } else if (strncmp(a, "-S", 2) == 0 && a[2] != '\0') {
      sign = true;
      ents = a + 2;
    } else if (strcmp(a, "-I") == 0 && i + 1 < argc) {
      ident = argv[++i];
    } else if (strncmp(a, "-I", 2) == 0 && a[2] != '\0') {
      ident = a + 2;
    } else if (a[0] == '-') {
      /* Other ldid options (-K, -M, -C, ...) are not needed by the FairPlay CLI. */
    } else {
      file = a;
    }
  }
  if (file == NULL) return 2;
  if (extract) return ldid_extract(file);
  if (sign) return ldid_sign(file, ident, ents);
  return 2;
}
