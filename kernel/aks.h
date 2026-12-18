// SPDX-License-Identifier: GPL-3.0-or-later

// AppleKeyStore reference-key (selector 43 / 0x2b) stand-in backed by the software SEP
// device root: ciphertexts are authenticated envelopes bound to the protection class and the
// ref-key's key id (legacy plaintext-tagged envelopes remain readable). Handles DER-encoded
// ref-key operations (create, encrypt, decrypt, wrap, unwrap, create-and-encrypt,
// create-and-wrap, delete) while refusing passcode/biometry/user-presence ACL constraints and
// passcode-only protection classes when no passcode is set.
//
// Interface provenance: selector 43 ("o"/"bc"/"kt"/"kv"/"id"/"rk"/"ed"/"d" DER layout and
// 32 KiB OOL replies) follows observed iOS 27.2.1 (24B156) libaks / securityd IOKit calls;
// AKS error codes, key classes, ACL operation keys, and 0x01 boolean encoding follow Apple's
// open-source Security (SecKeybagSupport.c, SecDbKeychainItemV7.m, SecAccessControl.m,
// der_boolean.c).
//
// Separated from kernel/iokit.cpp so the DER codec and policy rules can be unit-tested
// standalone (tests/host/akstest.cpp).
#pragma once
#include <sys/random.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "sep.h"

namespace idroid::aks {

// AppleKeyStore / IOKit return codes (verified against securityd's error mapping).
constexpr int32_t kReturnSuccess = 0;
constexpr int32_t kReturnError = static_cast<int32_t>(0xe00002bc);
constexpr int32_t kReturnBadArgument = static_cast<int32_t>(0xe00002c2);
constexpr int32_t kReturnUnsupported = static_cast<int32_t>(0xe00002c7);
constexpr int32_t kReturnNotFound = static_cast<int32_t>(0xe00002f0);
constexpr int32_t kReturnPolicyError = static_cast<int32_t>(0xe007c008);
constexpr int32_t kReturnPolicyInvalid = static_cast<int32_t>(0xe007c009);
constexpr int32_t kReturnDecodeError = static_cast<int32_t>(0xe007c013);
constexpr int32_t kReturnCredentialNotFound = static_cast<int32_t>(0xe007c01a);

// libaks kAKSVerifyPassword (selector 42) packed input:
//   [u32 count][u32 slot0Len][slot0 bytes padded to 4B]
//   [optional u32 slot1Len][slot1 bytes (16B ACM reference)]
struct VerifySecretRequest {
  std::vector<uint8_t> secret;
  bool has_acm_handle = false;
  uint8_t acm_handle[16] = {};
};

inline int32_t parse_verify_request(const uint8_t* in, size_t len, VerifySecretRequest& out) {
  out = VerifySecretRequest{};
  if (!in || len < 8) return kReturnBadArgument;
  auto word = [&](size_t at) {
    uint32_t v = 0;
    memcpy(&v, in + at, 4);
    return v;
  };
  const uint32_t count = word(0);
  if (count < 1 || count > 2) return kReturnBadArgument;
  const uint32_t slot0_len = word(4);
  constexpr uint32_t kMaxSecret = 128;
  if (slot0_len > kMaxSecret) return kReturnBadArgument;
  const size_t padded0 = (static_cast<size_t>(slot0_len) + 3u) & ~size_t{3};
  if (8 + padded0 > len) return kReturnBadArgument;
  out.secret.assign(in + 8, in + 8 + slot0_len);
  size_t at = 8 + padded0;
  if (count == 2) {
    if (at + 4 > len) return kReturnBadArgument;
    const uint32_t slot1_len = word(at);
    at += 4;
    if (slot1_len != 16 || at + 16 > len) return kReturnBadArgument;
    out.has_acm_handle = true;
    memcpy(out.acm_handle, in + at, 16);
  }
  return kReturnSuccess;
}

// Protection class WhenPasscodeSetThisDeviceOnly (key_class_akpu): unavailable without a passcode.
constexpr uint32_t kKeyClassAkpu = 12;

// Only symmetric ref-keys (key_type_sym = 0) are modeled; asymmetric/EC/attestation key types
// require SEP hardware and public-key generation, so they return kReturnUnsupported.
constexpr int64_t kKeyTypeSym = 0;

// Internal envelope markers for software ref-keys; ciphertexts use the SEP authenticated
// envelope (sep::seal, bound to the ref-key's key id) while the legacy plaintext-tagged
// format below is still accepted on decrypt for data written before the upgrade.
constexpr uint32_t kRefKeyMagic = 0x4b524449u;     // 'IDRK'
constexpr uint32_t kLegacyCipherMagic = 0x43524449u;  // 'IDRC'：旧纯标记密文（只读兼容）
constexpr size_t kRefKeyIdSize = 16;
constexpr size_t kRefKeyIdFieldSize = 4 + kRefKeyIdSize;
constexpr size_t kLegacyCipherHeaderSize = 4 + 4 + kRefKeyIdSize;

// ---- minimal canonical ASN.1 DER reader & writer -------------------------------------------

struct DerView {
  const uint8_t* data = nullptr;
  size_t len = 0;
};

constexpr uint8_t kTagBool = 0x01;
constexpr uint8_t kTagInt = 0x02;
constexpr uint8_t kTagOctet = 0x04;
constexpr uint8_t kTagUtf8 = 0x0c;
constexpr uint8_t kTagSeq = 0x30;
constexpr uint8_t kTagSet = 0x31;

inline bool read_tlv(DerView in, uint8_t& tag, DerView& val, size_t& elem_len) {
  if (!in.data || in.len < 2) return false;
  tag = in.data[0];
  size_t off = 2;
  size_t body = in.data[1];
  if (body & 0x80) {
    const size_t n = body & 0x7f;
    if (n == 0 || n > 4 || in.len < 2 + n) return false;
    if (in.data[2] == 0) return false;  // reject non-minimal length
    body = 0;
    for (size_t i = 0; i < n; ++i) body = (body << 8) | in.data[2 + i];
    if (body < 0x80) return false;  // must use short form
    off = 2 + n;
  }
  if (body > in.len - off) return false;
  val = {in.data + off, body};
  elem_len = off + body;
  return true;
}

inline bool read_exact_tlv(DerView in, uint8_t expected_tag, DerView& val) {
  uint8_t tag = 0;
  size_t elem_len = 0;
  return read_tlv(in, tag, val, elem_len) && tag == expected_tag && elem_len == in.len;
}

inline bool read_bool(DerView in, bool& out) {
  DerView val;
  if (!read_exact_tlv(in, kTagBool, val) || val.len != 1) return false;
  if (val.data[0] == 0x00) { out = false; return true; }
  // Security's der_encode_boolean writes 0x01 for true; canonical DER writes 0xff.
  if (val.data[0] == 0xff || val.data[0] == 0x01) { out = true; return true; }
  return false;
}

inline bool read_int(DerView in, int64_t& out) {
  DerView val;
  if (!read_exact_tlv(in, kTagInt, val) || val.len == 0 || val.len > 8) return false;
  if (val.len > 1) {
    const bool redundant_zero = val.data[0] == 0x00 && (val.data[1] & 0x80) == 0;
    const bool redundant_ones = val.data[0] == 0xff && (val.data[1] & 0x80) != 0;
    if (redundant_zero || redundant_ones) return false;
  }
  uint64_t acc = (val.data[0] & 0x80) ? ~uint64_t{0} : 0;
  for (size_t i = 0; i < val.len; ++i) acc = (acc << 8) | val.data[i];
  out = static_cast<int64_t>(acc);
  return true;
}

inline bool str_eq(DerView s, const char* lit) {
  const size_t n = strlen(lit);
  return s.len == n && (n == 0 || memcmp(s.data, lit, n) == 0);
}

inline bool view_eq(DerView a, DerView b) {
  return a.len == b.len && (a.len == 0 || memcmp(a.data, b.data, a.len) == 0);
}

constexpr size_t kMaxDictEntries = 64;

// Walks a DER dictionary (SET of (UTF8String, value) SEQUENCE pairs). Validates framing of
// every entry and rejects duplicate keys or oversized dictionaries; returns false if malformed
// or if `fn` returns false.
template <typename Fn>
inline bool dict_walk(DerView dict, Fn&& fn) {
  DerView body;
  if (!read_exact_tlv(dict, kTagSet, body)) return false;
  DerView seen_keys[kMaxDictEntries];
  size_t seen_count = 0;
  size_t at = 0;
  while (at < body.len) {
    uint8_t entry_tag = 0;
    DerView entry_body;
    size_t entry_len = 0;
    if (!read_tlv({body.data + at, body.len - at}, entry_tag, entry_body, entry_len) ||
        entry_tag != kTagSeq)
      return false;
    uint8_t key_tag = 0, val_tag = 0;
    DerView key_str, val_body;
    size_t key_len = 0, val_len = 0;
    if (!read_tlv(entry_body, key_tag, key_str, key_len) || key_tag != kTagUtf8) return false;
    if (seen_count >= kMaxDictEntries) return false;
    for (size_t i = 0; i < seen_count; ++i)
      if (view_eq(seen_keys[i], key_str)) return false;
    seen_keys[seen_count++] = key_str;
    DerView val_slice{entry_body.data + key_len, entry_body.len - key_len};
    if (!read_tlv(val_slice, val_tag, val_body, val_len) || key_len + val_len != entry_body.len)
      return false;
    if (!fn(key_str, DerView{val_slice.data, val_len})) return false;
    at += entry_len;
  }
  return true;
}

inline bool dict_validate(DerView dict) {
  return dict_walk(dict, [](DerView, DerView) { return true; });
}

inline bool dict_find(DerView dict, const char* key, DerView& out_val) {
  bool found = false;
  out_val = {};
  const bool valid = dict_walk(dict, [&](DerView k, DerView v) {
    if (!found && str_eq(k, key)) {
      found = true;
      out_val = v;
    }
    return true;
  });
  return valid && found;
}

inline void write_tlv(std::vector<uint8_t>& out, uint8_t tag, const uint8_t* data, size_t len) {
  out.push_back(tag);
  if (len < 0x80) {
    out.push_back(static_cast<uint8_t>(len));
  } else {
    uint8_t buf[sizeof(size_t)];
    size_t n = 0;
    for (size_t tmp = len; tmp; tmp >>= 8) buf[n++] = static_cast<uint8_t>(tmp & 0xff);
    out.push_back(static_cast<uint8_t>(0x80 | n));
    while (n--) out.push_back(buf[n]);
  }
  if (len) out.insert(out.end(), data, data + len);
}

inline void write_int(std::vector<uint8_t>& out, int64_t v) {
  uint8_t buf[8];
  for (int i = 7; i >= 0; --i) {
    buf[i] = static_cast<uint8_t>(v & 0xff);
    v >>= 8;
  }
  size_t start = 0;
  while (start < 7) {
    const bool drop_zero = buf[start] == 0x00 && (buf[start + 1] & 0x80) == 0;
    const bool drop_ones = buf[start] == 0xff && (buf[start + 1] & 0x80) != 0;
    if (!drop_zero && !drop_ones) break;
    ++start;
  }
  write_tlv(out, kTagInt, buf + start, 8 - start);
}

inline void write_utf8(std::vector<uint8_t>& out, const char* s) {
  write_tlv(out, kTagUtf8, reinterpret_cast<const uint8_t*>(s), strlen(s));
}

inline void write_octet(std::vector<uint8_t>& out, const uint8_t* data, size_t len) {
  write_tlv(out, kTagOctet, data, len);
}

inline std::vector<uint8_t> make_dict_entry(const char* key, const uint8_t* val_der, size_t val_len) {
  std::vector<uint8_t> pair;
  write_utf8(pair, key);
  pair.insert(pair.end(), val_der, val_der + val_len);
  std::vector<uint8_t> seq;
  write_tlv(seq, kTagSeq, pair.data(), pair.size());
  return seq;
}

inline void write_dict(std::vector<uint8_t>& out, std::vector<std::vector<uint8_t>> entries) {
  // Canonical DER SET ordering: sort encoded SEQUENCE elements lexicographically.
  std::sort(entries.begin(), entries.end());
  std::vector<uint8_t> body;
  for (const auto& e : entries) body.insert(body.end(), e.begin(), e.end());
  write_tlv(out, kTagSet, body.data(), body.size());
}

// ---- ACL policy enforcement (passcode-backed constraints only; no biometry) ----------------

inline bool is_supported_acl_op(DerView k) {
  return str_eq(k, "dacl") || str_eq(k, "oe") || str_eq(k, "od") || str_eq(k, "odel");
}

// Evaluates one ACL operation entry: either a BOOLEAN grant, or a SET dictionary of
// constraints that must all hold:
//   "cup": BOOLEAN — device passcode required (true) or not (false);
//   "cpo": UTF8 policy name — DeviceOwnerAuthentication (biometrics fall back to the
//          passcode on this device) and DevicePasscode (SecAccessControl's devicePasscode
//          flag, a passcode-only requirement); WithBiometrics/WithWatch are unavailable here.
// Both passcode-backed constraints need a passcode set and the keybag unlocked; otherwise the
// entry is unsatisfied (kReturnPolicyError). "cbio" (biometry), "cob" (paired Watch) and
// "prp" (application password) are not modeled and stay unsatisfied, as do unknown keys.
// `valid` reports whether the entry is structurally a BOOLEAN or a constraint dictionary.
inline bool acl_entry_allows(DerView v, bool passcode_set, bool passcode_unlocked, bool& valid) {
  valid = true;
  bool b = false;
  if (read_bool(v, b)) return b;
  DerView body;
  if (!read_exact_tlv(v, kTagSet, body) || !dict_validate(v)) {
    valid = false;
    return false;
  }
  const bool pass_ok = passcode_set && passcode_unlocked;
  bool ok = true;
  dict_walk(v, [&](DerView k, DerView cv) {
    if (str_eq(k, "cup")) {
      bool need = false;
      if (!read_bool(cv, need)) {
        valid = false;
        return true;
      }
      if (need && !pass_ok) ok = false;
      return true;
    }
    if (str_eq(k, "cpo")) {
      bool need = false;
      if (read_bool(cv, need)) {
        if (need && !pass_ok) ok = false;
        return true;
      }
      DerView policy;
      if (read_exact_tlv(cv, kTagUtf8, policy) &&
          (str_eq(policy, "DeviceOwnerAuthentication") || str_eq(policy, "DevicePasscode"))) {
        if (!pass_ok) ok = false;
        return true;
      }
      ok = false;  // WithBiometrics / WithWatch 等：本设备不可用
      return true;
    }
    ok = false;  // cbio / cob / prp / 未知约束
    return true;
  });
  return ok;
}

// Validates a keybag protection class before use. Rejects values outside 32-bit unsigned range.
// kKeyClassAkpu (WhenPasscodeSetThisDeviceOnly) exists only once a passcode is set; on a
// passcode-less device it is reported NotFound, as before. Per Apple's documented
// accessibility of this class it is additionally available only while the device is unlocked:
// with a passcode set but the keybag locked (before the first unlock after boot, or after
// locking), access is refused with kReturnPolicyError until the keybag is unlocked again.
inline int32_t check_key_class(int64_t key_class, int32_t range_err, bool passcode_set = false,
                               bool passcode_unlocked = true) {
  if (key_class < 0 || key_class > 0xffffffffll) return range_err;
  if ((static_cast<uint32_t>(key_class) & 0x1fu) == kKeyClassAkpu) {
    if (!passcode_set) return kReturnNotFound;
    if (!passcode_unlocked) return kReturnPolicyError;
  }
  return kReturnSuccess;
}

// Extracts external data from a DER dict, rejecting conflicting "ed" and "ad" aliases.
inline bool find_external_data(DerView dict, DerView& out_ed) {
  DerView ed{}, ad{};
  const bool has_ed = dict_find(dict, "ed", ed);
  const bool has_ad = dict_find(dict, "ad", ad);
  if (has_ed && has_ad) return false;
  out_ed = has_ed ? ed : ad;
  return true;
}

// Checks whether `ed` (the external_data DER dictionary attached to a ref-key) permits `op`.
// Absent or empty `acl` is unconstrained (matching SecAccessControl's empty-ACL default).
// A non-empty `acl` must name at least one supported operation ("dacl", "oe", "od", "odel")
// whose entry is allowed (BOOLEAN true or all constraints in a dictionary satisfied); metadata
// alone (e.g. only "prp": false), unsupported operation keys, malformed entries, or unsatisfied
// constraints are refused with kReturnPolicyError. With `op == nullptr` (key creation) every
// operation entry must be allowed in the current keybag state; with an operation only the
// selected entry (or "dacl" when the operation is not named) must be allowed, while other
// entries are still validated structurally.
inline int32_t check_acl(DerView ed, const char* op, bool passcode_set = false,
                         bool passcode_unlocked = true) {
  if (!ed.data) return kReturnSuccess;
  // aks_params_set_data wraps external_data as an OCTET STRING containing the DER plist dict.
  DerView dict = ed;
  if (ed.len >= 2 && ed.data[0] == kTagOctet) {
    if (!read_exact_tlv(ed, kTagOctet, dict)) return kReturnPolicyInvalid;
    if (dict.len == 0) return kReturnSuccess;
  }
  if (!dict_validate(dict)) return kReturnPolicyInvalid;

  DerView acl;
  if (!dict_find(dict, "acl", acl)) return kReturnSuccess;
  if (!dict_validate(acl)) return kReturnPolicyInvalid;

  bool has_prp = false;
  bool has_prp_true = false;
  bool bad_prp = false;
  bool structure_bad = false;
  bool denied = false;
  bool unknown_key = false;
  size_t op_entries = 0;
  DerView op_constraint{};
  DerView dacl_constraint{};

  dict_walk(acl, [&](DerView k, DerView v) {
    if (str_eq(k, "prp")) {
      has_prp = true;
      bool req = false;
      if (!read_bool(v, req)) bad_prp = true;
      else if (req) has_prp_true = true;
      return true;
    }
    if (!is_supported_acl_op(k)) {
      unknown_key = true;
      return true;
    }
    ++op_entries;
    bool valid = true;
    const bool allowed = acl_entry_allows(v, passcode_set, passcode_unlocked, valid);
    if (!valid) structure_bad = true;
    if (op) {
      if (str_eq(k, op)) op_constraint = v;
      if (str_eq(k, "dacl")) dacl_constraint = v;
      return true;
    }
    if (!allowed) denied = true;  // 创建阶段：每个操作条目都须在当前状态下可用
    return true;
  });

  if (bad_prp) return kReturnPolicyInvalid;
  if (has_prp_true || unknown_key) return kReturnPolicyError;
  if (op_entries == 0) return has_prp ? kReturnPolicyError : kReturnSuccess;
  if (!op) {
    if (structure_bad || denied) return kReturnPolicyError;
    return kReturnSuccess;
  }
  if (structure_bad) return kReturnPolicyError;

  DerView chosen = op_constraint.data ? op_constraint : dacl_constraint;
  if (!chosen.data) return kReturnPolicyError;
  bool valid = true;
  const bool allowed = acl_entry_allows(chosen, passcode_set, passcode_unlocked, valid);
  return (valid && allowed) ? kReturnSuccess : kReturnPolicyError;
}

// ---- ref-key blob and cipher envelope helpers ----------------------------------------------

struct ParsedRefKey {
  int64_t key_class = 0;
  int64_t key_type = 0;
  uint8_t key_id[kRefKeyIdSize]{};
  DerView ed{};
};

inline int32_t parse_ref_key_blob(DerView blob, ParsedRefKey& parsed, bool passcode_set = false,
                                  bool passcode_unlocked = true, uint32_t akpu_epoch = 0) {
  if (!dict_validate(blob)) return kReturnDecodeError;
  DerView inner_rk;
  if (!dict_find(blob, "rk", inner_rk) || !dict_validate(inner_rk)) return kReturnDecodeError;

  DerView bc_der, kt_der, kv_der, id_der, id_bytes;
  int64_t kv = 0;
  if (!dict_find(inner_rk, "bc", bc_der) || !read_int(bc_der, parsed.key_class))
    return kReturnDecodeError;
  if (!dict_find(inner_rk, "kt", kt_der) || !read_int(kt_der, parsed.key_type))
    return kReturnDecodeError;
  if (!dict_find(inner_rk, "kv", kv_der) || !read_int(kv_der, kv) || kv != 1)
    return kReturnDecodeError;
  if (!dict_find(inner_rk, "id", id_der) || !read_exact_tlv(id_der, kTagOctet, id_bytes) ||
      id_bytes.len != kRefKeyIdFieldSize)
    return kReturnDecodeError;

  uint32_t magic = 0;
  memcpy(&magic, id_bytes.data, 4);
  if (magic != kRefKeyMagic) return kReturnDecodeError;
  memcpy(parsed.key_id, id_bytes.data + 4, kRefKeyIdSize);

  DerView ed;
  if (!find_external_data(blob, ed)) return kReturnDecodeError;
  parsed.ed = ed;
  if (parsed.key_type != kKeyTypeSym) return kReturnUnsupported;
  if (const int32_t r =
          check_key_class(parsed.key_class, kReturnDecodeError, passcode_set, passcode_unlocked))
    return r;
  // akpu ref-key 与创建时的保护类密钥代次绑定：删除密码触发密钥销毁后，旧 blob 对
  // 加密与解密都失效（新 blob 携带新代次）。缺省字段按代次 0 处理以兼容旧 blob。
  if ((static_cast<uint32_t>(parsed.key_class) & 0x1fu) == kKeyClassAkpu) {
    DerView ae_der;
    int64_t ae = 0;
    if (dict_find(blob, "ae", ae_der)) {
      if (!read_int(ae_der, ae) || ae < 0 || ae > 0xffffffffll) return kReturnDecodeError;
    }
    if (static_cast<uint32_t>(ae) != akpu_epoch) return kReturnDecodeError;
  }
  return kReturnSuccess;
}

using RandomFn = bool (*)(uint8_t* dst, size_t len);

inline bool default_random(uint8_t* dst, size_t len) {
  size_t done = 0;
  while (done < len) {
    const ssize_t n = getrandom(dst + done, len - done, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    done += static_cast<size_t>(n);
  }
  return true;
}

inline int32_t build_ref_key_blob(int64_t key_class, int64_t key_type, DerView ed,
                                  uint8_t key_id_out[kRefKeyIdSize], std::vector<uint8_t>& blob_out,
                                  RandomFn rng, bool passcode_set = false,
                                  bool passcode_unlocked = true, uint32_t akpu_epoch = 0) {
  if (key_type != kKeyTypeSym) return kReturnUnsupported;
  if (int32_t r = check_key_class(key_class, kReturnBadArgument, passcode_set, passcode_unlocked))
    return r;
  if (int32_t r = check_acl(ed, nullptr, passcode_set, passcode_unlocked)) return r;
  if (!rng(key_id_out, kRefKeyIdSize)) return kReturnError;

  uint8_t id_buf[kRefKeyIdFieldSize];
  memcpy(id_buf, &kRefKeyMagic, 4);
  memcpy(id_buf + 4, key_id_out, kRefKeyIdSize);

  std::vector<uint8_t> bc_der, kt_der, kv_der, id_der;
  write_int(bc_der, key_class);
  write_int(kt_der, key_type);
  write_int(kv_der, 1);  // version 1: aks_ref_key_decrypt sends ciphertext directly under "d"
  write_octet(id_der, id_buf, sizeof id_buf);

  std::vector<uint8_t> inner_rk;
  write_dict(inner_rk, {
                           make_dict_entry("bc", bc_der.data(), bc_der.size()),
                           make_dict_entry("kt", kt_der.data(), kt_der.size()),
                           make_dict_entry("kv", kv_der.data(), kv_der.size()),
                           make_dict_entry("id", id_der.data(), id_der.size()),
                       });

  std::vector<std::vector<uint8_t>> outer_entries;
  outer_entries.push_back(make_dict_entry("rk", inner_rk.data(), inner_rk.size()));
  if (ed.data) outer_entries.push_back(make_dict_entry("ed", ed.data, ed.len));
  if ((static_cast<uint32_t>(key_class) & 0x1fu) == kKeyClassAkpu) {
    std::vector<uint8_t> ae_der;
    write_int(ae_der, static_cast<int64_t>(akpu_epoch));
    outer_entries.push_back(make_dict_entry("ae", ae_der.data(), ae_der.size()));
  }

  blob_out.clear();
  write_dict(blob_out, std::move(outer_entries));
  return kReturnSuccess;
}

// Encrypts `plain` into the SEP authenticated envelope (same primitive as AppleKeyStore
// selector 10/11 wrap/unwrap) with the ref-key's 16-byte key id bound into the sealed
// plaintext: the ciphertext only opens with the same device root, the same protection class,
// and the same ref-key instance. A legacy 'IDRC' plaintext envelope is still readable on
// decrypt, but every new ciphertext is produced in the SEAL format.
// 把保护类映射到 akpu 密钥代次下的实际密钥域，与 Enclave::effective_class 保持一致：
// 删除密码后 akpu 代次递增，旧密文因密钥域不同而无法解封。
inline uint32_t epoch_key_class(int64_t key_class, uint32_t akpu_epoch) {
  if ((static_cast<uint32_t>(key_class) & 0x1fu) == kKeyClassAkpu && akpu_epoch)
    return static_cast<uint32_t>(key_class) ^ (akpu_epoch * 0x9e3779b9u);
  return static_cast<uint32_t>(key_class);
}

inline void seal_payload(const sep::RootKeys& root, int64_t key_class,
                         const uint8_t key_id[kRefKeyIdSize], DerView plain,
                         std::vector<uint8_t>& cipher_der, uint32_t akpu_epoch = 0) {
  std::vector<uint8_t> bound(kRefKeyIdSize + plain.len);
  memcpy(bound.data(), key_id, kRefKeyIdSize);
  if (plain.len) memcpy(bound.data() + kRefKeyIdSize, plain.data, plain.len);
  sep::Drbg unused;
  std::vector<uint8_t> sealed;
  sep::seal(root, epoch_key_class(key_class, akpu_epoch), bound.data(), bound.size(), unused,
            sealed);
  cipher_der.clear();
  write_octet(cipher_der, sealed.data(), sealed.size());
}

inline int32_t unseal_payload(const sep::RootKeys& root, const ParsedRefKey& rk,
                              DerView cipher_der, std::vector<uint8_t>& plain_der,
                              uint32_t akpu_epoch = 0) {
  DerView env;
  if (!read_exact_tlv(cipher_der, kTagOctet, env) || env.len < 4)
    return kReturnDecodeError;

  uint32_t magic = 0;
  memcpy(&magic, env.data, 4);
  if (magic == sep::kSealedMagic) {
    std::vector<uint8_t> bound;
    const int32_t r = sep::unseal(root, epoch_key_class(rk.key_class, akpu_epoch), env.data,
                                  env.len, bound);
    if (r != sep::kOk || bound.size() < kRefKeyIdSize ||
        memcmp(bound.data(), rk.key_id, kRefKeyIdSize) != 0)
      return kReturnDecodeError;
    plain_der.clear();
    write_octet(plain_der, bound.data() + kRefKeyIdSize, bound.size() - kRefKeyIdSize);
    return kReturnSuccess;
  }

  // 旧 IDRC 纯标记密文（兼容读取）：magic, class, key id, plaintext。
  if (magic != kLegacyCipherMagic || env.len < kLegacyCipherHeaderSize) return kReturnDecodeError;
  uint32_t cls32 = 0;
  memcpy(&cls32, env.data + 4, 4);
  if (cls32 != static_cast<uint32_t>(rk.key_class) ||
      memcmp(env.data + 8, rk.key_id, kRefKeyIdSize) != 0)
    return kReturnDecodeError;
  plain_der.clear();
  write_octet(plain_der, env.data + kLegacyCipherHeaderSize, env.len - kLegacyCipherHeaderSize);
  return kReturnSuccess;
}

// SEP 侧 ref-key 吊销接口（由 iokit 层经 sks 端点桥接到 Enclave 的持久化墓碑环）。
// 返回 kReturnSuccess 表示允许，kReturnNotFound 表示该 key id 已被吊销。
struct RefKeyRegistry {
  virtual ~RefKeyRegistry() = default;
  virtual int32_t register_key(const uint8_t id[kRefKeyIdSize]) = 0;
  virtual int32_t check_key(const uint8_t id[kRefKeyIdSize]) = 0;
  virtual int32_t revoke_key(const uint8_t id[kRefKeyIdSize]) = 0;
};

// Handles AppleKeyStore selector 43 (0x2b): input is a DER dictionary carrying operation "o"
// and operation parameters; output is written to `out`. `root` is the SEP device root that
// authenticates ref-key ciphertexts. When `registry` is non-null, created keys are admitted,
// encrypted/decrypted keys must not be revoked, and "odel" revokes the key id durably.
inline int32_t ref_key_method(const sep::RootKeys& root, int32_t /*keybag_handle*/,
                              const uint8_t* req_in, size_t in_len,
                              std::vector<uint8_t>& out, RandomFn rng = default_random,
                              bool passcode_set = false, bool passcode_unlocked = true,
                              RefKeyRegistry* registry = nullptr, uint32_t akpu_epoch = 0) {
  out.clear();
  const DerView req{req_in, in_len};
  if (!dict_validate(req)) return kReturnBadArgument;

  DerView op_der, op_str;
  if (!dict_find(req, "o", op_der) || !read_exact_tlv(op_der, kTagUtf8, op_str))
    return kReturnBadArgument;

  if (str_eq(op_str, "oc")) {
    DerView bc_der, kt_der, ed_der;
    int64_t key_class = 0, key_type = 0;
    if (!dict_find(req, "bc", bc_der) || !read_int(bc_der, key_class)) return kReturnBadArgument;
    if (!dict_find(req, "kt", kt_der) || !read_int(kt_der, key_type)) return kReturnBadArgument;
    if (!find_external_data(req, ed_der)) return kReturnBadArgument;
    uint8_t key_id[kRefKeyIdSize];
    const int32_t r = build_ref_key_blob(key_class, key_type, ed_der, key_id, out, rng,
                                         passcode_set, passcode_unlocked, akpu_epoch);
    if (r) return r;
    if (registry) {
      const int32_t rr = registry->register_key(key_id);
      if (rr) { out.clear(); return rr; }
    }
    return kReturnSuccess;
  }

  // SecAccessControl names encrypt/wrap with kAKSKeyOpEncrypt ("oe") and decrypt/unwrap with
  // kAKSKeyOpDecrypt ("od"), so wrap/unwrap check the corresponding "oe"/"od" ACL entry.
  if (str_eq(op_str, "oe") || str_eq(op_str, "ow")) {
    DerView rk_der, data_der, plain;
    if (!dict_find(req, "rk", rk_der) || !dict_find(req, "d", data_der) ||
        !read_exact_tlv(data_der, kTagOctet, plain))
      return kReturnBadArgument;
    ParsedRefKey rk;
    if (int32_t r = parse_ref_key_blob(rk_der, rk, passcode_set, passcode_unlocked, akpu_epoch))
      return r;
    if (registry) {
      if (const int32_t rr = registry->check_key(rk.key_id)) return rr;
    }
    if (int32_t r = check_acl(rk.ed, "oe", passcode_set, passcode_unlocked)) return r;
    seal_payload(root, rk.key_class, rk.key_id, plain, out, akpu_epoch);
    return kReturnSuccess;
  }

  if (str_eq(op_str, "od") || str_eq(op_str, "ouw")) {
    DerView rk_der, data_der;
    if (!dict_find(req, "rk", rk_der) || !dict_find(req, "d", data_der)) return kReturnBadArgument;
    ParsedRefKey rk;
    if (int32_t r = parse_ref_key_blob(rk_der, rk, passcode_set, passcode_unlocked, akpu_epoch))
      return r;
    if (registry) {
      if (const int32_t rr = registry->check_key(rk.key_id)) return rr;
    }
    if (int32_t r = check_acl(rk.ed, "od", passcode_set, passcode_unlocked)) return r;
    return unseal_payload(root, rk, data_der, out, akpu_epoch);
  }

  if (str_eq(op_str, "ocwe") || str_eq(op_str, "ocww")) {
    DerView bc_der, kt_der, data_der, plain, ed_der;
    int64_t key_class = 0, key_type = 0;
    if (!dict_find(req, "bc", bc_der) || !read_int(bc_der, key_class)) return kReturnBadArgument;
    if (!dict_find(req, "kt", kt_der) || !read_int(kt_der, key_type)) return kReturnBadArgument;
    if (!dict_find(req, "d", data_der) || !read_exact_tlv(data_der, kTagOctet, plain))
      return kReturnBadArgument;
    if (!find_external_data(req, ed_der)) return kReturnBadArgument;
    // Reject unsupported key types before ACL/RNG checks so kReturnUnsupported wins consistently.
    if (key_type != kKeyTypeSym) return kReturnUnsupported;
    if (int32_t r = check_acl(ed_der, "oe", passcode_set, passcode_unlocked)) return r;

    uint8_t key_id[kRefKeyIdSize];
    std::vector<uint8_t> blob_der, cipher_der;
    if (int32_t r = build_ref_key_blob(key_class, key_type, ed_der, key_id, blob_der, rng,
                                       passcode_set, passcode_unlocked, akpu_epoch))
      return r;
    if (registry) {
      if (const int32_t rr = registry->register_key(key_id)) return rr;
    }
    seal_payload(root, key_class, key_id, plain, cipher_der, akpu_epoch);

    // aks_ref_key_create_and_{encrypt,wrap} expects a SEQUENCE of two OCTET STRINGs:
    // [0] ciphertext DER, [1] ref-key blob DER.
    std::vector<uint8_t> body;
    write_octet(body, cipher_der.data(), cipher_der.size());
    write_octet(body, blob_der.data(), blob_der.size());
    write_tlv(out, kTagSeq, body.data(), body.size());
    return kReturnSuccess;
  }

  // Delete: validates the blob, protection class, and delete ACL, then revokes the key id in
  // the SEP registry (when present) so the old blob and ciphertexts stop working everywhere.
  if (str_eq(op_str, "odel")) {
    DerView rk_der;
    if (!dict_find(req, "rk", rk_der)) return kReturnBadArgument;
    ParsedRefKey rk;
    if (int32_t r = parse_ref_key_blob(rk_der, rk, passcode_set, passcode_unlocked, akpu_epoch))
      return r;
    if (int32_t r = check_acl(rk.ed, "odel", passcode_set, passcode_unlocked)) return r;
    if (registry) return registry->revoke_key(rk.key_id);
    return kReturnSuccess;
  }

  return kReturnUnsupported;
}

}  // namespace idroid::aks
