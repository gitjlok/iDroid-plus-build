// SPDX-License-Identifier: GPL-3.0-or-later

// 软件 Secure Enclave 协处理器核心（SEP 用户态模型）。
//
// 边界说明：本模块在“功能语义层”模拟 SEP——让 guest 中依赖安全隔区服务的系统
// 进程拿到稳定、自洽、结构正确的响应（设备根密钥派生、安全随机源、nonce 生命周期、
// 带认证的密钥封装）。它不是硬件信任根的复制：没有熔丝 UID、没有物理隔离、也没有
// Apple 个人化签名与证明链，因此不提供针对攻击者的安全隔离保证，更不能替代
// FairPlay / App Store DRM。它解决的是“系统功能因拿不到 SEP 响应而卡住或崩溃”的问题。
//
// 复用 codesign_parse.h 的 SHA-256，保持本头文件可被主机测试独立包含，不引入
// iokit / trap 依赖。所有对外接口以字节数值传递，便于后续按真机日志接入 IOKit selector。

#pragma once
#include <sys/random.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "codesign_parse.h"

namespace idroid::sep {

constexpr int32_t kOk = 0;
constexpr int32_t kBadArgument = static_cast<int32_t>(0xe00002c2);
constexpr int32_t kNoResources = static_cast<int32_t>(0xe00002a9);

constexpr size_t kKeySize = 32;
constexpr size_t kNonceSize = 20;  // seputil --new-nonce 输出的 nonce 长度（20 字节）
constexpr size_t kTagSize = 32;

inline void Sha(const uint8_t* data, size_t len, uint8_t out[kKeySize]) {
  idroid::trap::codesign_parse::sha256(data, len, out);
}

// ---- HMAC-SHA256（RFC 2104，块长 64）-------------------------------------------------------

inline void hmac_sha256(const uint8_t* key, size_t klen, const uint8_t* data, size_t dlen,
                        uint8_t out[kKeySize]) {
  uint8_t k[64] = {};
  if (klen > sizeof k) {
    Sha(key, klen, k);
  } else if (klen) {
    memcpy(k, key, klen);
  }
  uint8_t ipad[64], opad[64];
  for (size_t i = 0; i < 64; ++i) {
    ipad[i] = static_cast<uint8_t>(k[i] ^ 0x36);
    opad[i] = static_cast<uint8_t>(k[i] ^ 0x5c);
  }
  std::vector<uint8_t> buf;
  buf.reserve(64 + dlen + kKeySize);
  buf.insert(buf.end(), ipad, ipad + 64);
  if (dlen) buf.insert(buf.end(), data, data + dlen);
  uint8_t inner[kKeySize];
  Sha(buf.data(), buf.size(), inner);
  buf.resize(64);
  memcpy(buf.data(), opad, 64);
  buf.insert(buf.end(), inner, inner + kKeySize);
  Sha(buf.data(), buf.size(), out);
}

// ---- 设备根密钥：UID（每机唯一）与 GID（同 SoC 共享）的软件等价物 ---------------------------

struct RootKeys {
  std::array<uint8_t, kKeySize> uid{};
  std::array<uint8_t, kKeySize> gid{};
};

// 从稳定的设备身份派生根种子：同一台设备重启后一致，不同设备不同；原文不对外返回。
inline void seed_from_identity(const char* machine, const char* board, const char* serial,
                               uint8_t seed[kKeySize]) {
  std::vector<uint8_t> in;
  auto put = [&](const char* s) {
    if (s) in.insert(in.end(), s, s + strlen(s));
    in.push_back(0);  // 域分隔，避免不同字段拼接产生歧义
  };
  put(machine);
  put(board);
  put(serial);
  Sha(in.data(), in.size(), seed);
}

// 域分隔派生：UID 与 GID 使用不同标签，任一方不会因种子相同而重合。
inline void derive_root(const uint8_t seed[kKeySize], RootKeys& out) {
  static constexpr char kUidLabel[] = "idroid-sep-uid-v1";
  static constexpr char kGidLabel[] = "idroid-sep-gid-v1";
  hmac_sha256(reinterpret_cast<const uint8_t*>(kUidLabel), sizeof kUidLabel - 1, seed, kKeySize,
              out.uid.data());
  hmac_sha256(reinterpret_cast<const uint8_t*>(kGidLabel), sizeof kGidLabel - 1, seed, kKeySize,
              out.gid.data());
}

// ---- CTR-DRBG：SEP 真随机源的软件模型（HMAC 构造，确定性可注入种子便于单测）----------------

class Drbg {
 public:
  void reseed(const uint8_t* seed, size_t len) {
    static constexpr char kLabel[] = "idroid-sep-drbg-v1";
    hmac_sha256(seed, len, reinterpret_cast<const uint8_t*>(kLabel), sizeof kLabel - 1, key_);
    counter_ = 0;
    buffered_ = 0;
  }

  void generate(uint8_t* dst, size_t len) {
    size_t done = 0;
    // 先消耗上一次未用完的块，保证任意分段边界都与一次性输出一致。
    if (buffered_) {
      const size_t n = std::min(len, static_cast<size_t>(kKeySize - buffered_));
      memcpy(dst, block_ + buffered_, n);
      buffered_ += n;
      done += n;
      if (buffered_ == kKeySize) buffered_ = 0;
    }
    while (done < len) {
      uint8_t ctr[8];
      for (int i = 0; i < 8; ++i)
        ctr[i] = static_cast<uint8_t>(counter_ >> (56 - 8 * i));
      ++counter_;
      hmac_sha256(key_, sizeof key_, ctr, sizeof ctr, block_);
      const size_t need = len - done;
      if (need >= kKeySize) {
        memcpy(dst + done, block_, kKeySize);
        done += kKeySize;
      } else {
        memcpy(dst + done, block_, need);
        buffered_ = need;
        done = len;
      }
    }
  }

 private:
  uint8_t key_[kKeySize] = {};
  uint8_t block_[kKeySize] = {};
  uint64_t counter_ = 0;
  size_t buffered_ = 0;
};

inline bool system_random(uint8_t* dst, size_t len) {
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

// ---- nonce 状态机：对应 seputil 的 --new-nonce / --kill-nonce / CommitHash ------------------

class Nonces {
 public:
  // getOrGenerateNonce：尚未生成则生成，已生成则返回同一个 nonce。
  void get_or_generate(Drbg& rng, uint8_t out[kNonceSize]) {
    if (!valid_) generate_locked(rng);
    committed_ = false;
    memcpy(out, value_, kNonceSize);
  }

  void generate(Drbg& rng, uint8_t out[kNonceSize]) {
    generate_locked(rng);
    committed_ = false;
    memcpy(out, value_, kNonceSize);
  }

  bool get(uint8_t out[kNonceSize]) const {
    if (!valid_) return false;
    memcpy(out, value_, kNonceSize);
    return true;
  }

  void invalidate() {
    valid_ = false;
    committed_ = false;
    memset(value_, 0, kNonceSize);
  }

  // CommitHash：对当前 nonce 取摘要，供恢复/证明路径核对。
  bool commit(uint8_t digest[kKeySize]) {
    if (!valid_) return false;
    Sha(value_, kNonceSize, digest);
    committed_ = true;
    return true;
  }

  bool valid() const { return valid_; }
  bool committed() const { return committed_; }

 private:
  void generate_locked(Drbg& rng) {
    rng.generate(value_, kNonceSize);
    valid_ = true;
  }

  uint8_t value_[kNonceSize] = {};
  bool valid_ = false;
  bool committed_ = false;
};

// ---- 带认证的密钥封装（encrypt-then-MAC），供 AppleKeyStore wrap/unwrap 升级 ----------------

constexpr uint32_t kSealedMagic = 0x534b4449u;              // 'IDKS'：新格式
constexpr uint32_t kLegacyWrappedMagic = 0x574b4449u;       // 'IDKW'：旧纯标记格式
constexpr size_t kSealedHeader = 4 + 4 + 4 + kKeySize;      // magic, version, class, kid
constexpr size_t kSealedOverhead = kSealedHeader + kTagSize;

inline void seal(const RootKeys& root, uint32_t key_class, const uint8_t* plain, size_t len,
                 Drbg& rng, std::vector<uint8_t>& out) {
  out.assign(kSealedOverhead + len, 0);
  const uint32_t ver = 1;
  memcpy(out.data(), &kSealedMagic, 4);
  memcpy(out.data() + 4, &ver, 4);
  memcpy(out.data() + 8, &key_class, 4);

  uint8_t kid_input[8] = {};
  memcpy(kid_input, "kid", 3);
  memcpy(kid_input + 4, &key_class, 4);
  uint8_t kid[kKeySize];
  hmac_sha256(root.uid.data(), kKeySize, kid_input, sizeof kid_input, kid);
  memcpy(out.data() + 12, kid, kKeySize);

  uint8_t stream_seed[kKeySize];
  hmac_sha256(root.uid.data(), kKeySize, kid, kKeySize, stream_seed);
  Drbg stream;
  stream.reseed(stream_seed, sizeof stream_seed);
  stream.generate(out.data() + kSealedHeader, len);
  for (size_t i = 0; i < len; ++i) out[kSealedHeader + i] ^= plain[i];

  uint8_t tag[kTagSize];
  hmac_sha256(root.gid.data(), kKeySize, out.data(), kSealedHeader + len, tag);
  memcpy(out.data() + kSealedHeader + len, tag, kTagSize);
}

// 解封：校验 magic / 版本 / 保护类 / MAC，失败返回 kBadArgument。调用方需另行兼容旧格式。
inline int32_t unseal(const RootKeys& root, uint32_t key_class, const uint8_t* blob, size_t len,
                      std::vector<uint8_t>& out) {
  if (len < kSealedOverhead) return kBadArgument;
  uint32_t magic = 0, ver = 0, cls = 0;
  memcpy(&magic, blob, 4);
  memcpy(&ver, blob + 4, 4);
  memcpy(&cls, blob + 8, 4);
  if (magic != kSealedMagic || ver != 1 || cls != key_class) return kBadArgument;
  const size_t n = len - kSealedOverhead;

  uint8_t tag[kTagSize];
  hmac_sha256(root.gid.data(), kKeySize, blob, kSealedHeader + n, tag);
  if (memcmp(tag, blob + kSealedHeader + n, kTagSize) != 0) return kBadArgument;

  // kid 必须与「设备根 + 保护类」派生值一致：MAC 已覆盖它，这里再做语义校验，
  // 拒绝保护类被拼接、kid 与类不符的封包（纵深防御，避免混淆不同保护类密钥）。
  const uint8_t* kid = blob + 12;
  uint8_t kid_input[8] = {};
  memcpy(kid_input, "kid", 3);
  memcpy(kid_input + 4, &key_class, 4);
  uint8_t expect_kid[kKeySize];
  hmac_sha256(root.uid.data(), kKeySize, kid_input, sizeof kid_input, expect_kid);
  if (memcmp(kid, expect_kid, kKeySize) != 0) return kBadArgument;

  uint8_t stream_seed[kKeySize];
  hmac_sha256(root.uid.data(), kKeySize, kid, kKeySize, stream_seed);
  Drbg stream;
  stream.reseed(stream_seed, sizeof stream_seed);
  out.assign(n, 0);
  stream.generate(out.data(), n);
  for (size_t i = 0; i < n; ++i) out[i] ^= blob[kSealedHeader + i];
  return kOk;
}

// ---- SEP 端点与 opcode 表（来自公开的 SEP 逆向资料，仅作语义常量）--------------------------------
// 这些是 SEP 通过 mailbox 暴露的 4CC 端点编号；软件模型用它构造结构正确的发现/查询响应。
// 来源：apple-knowledge/sep.yaml、Black Hat USA 2016《Demystifying the SEP》。

inline constexpr uint8_t kEndpointSepd = 0;      // 'sepd' 控制端点（AppleSEPControl）
inline constexpr uint8_t kEndpointDisc = 253;   // 发现端点
inline constexpr uint8_t kEndpointKrnl = 254;   // L4 信息端点
inline constexpr uint8_t kEndpointSeprom = 255; // SEP ROM 端点

// AppleSEPControl（sepd）控制端点 opcode。
enum ControlOp : uint8_t {
  kOpNop = 0,
  kOpSetOolInAddr = 2,
  kOpSetOolOutAddr = 3,
  kOpSetOolInSize = 4,
  kOpSetOolOutSize = 5,
  kOpTtyIn = 10,
  kOpSleep = 12,
  kOpNap = 19,
  kOpSecmodeRequest = 20,  // 取 SEP 当前有效安全模式
  kOpSelftest = 24,        // 诊断与自检
  kOpEraseInstall = 37,
  kOpL4Panic = 38,
  kOpSeposPanic = 39,
};

// SEP ROM（seprom, 端点 255）opcode。
enum RomOp : uint8_t {
  kRomPing = 1,    // 请求 pong
  kRomRandom = 10, // 取 SEP 随机字节
  kRomPanic = 15,
};

// 发现端点（disc, 253）opcode 与服务描述。app_info 的 name 为 12 字节、hash 为 16 字节。
enum DiscOp : uint8_t { kDiscAdvertise = 0, kDiscExpose = 1 };
constexpr size_t kAppInfoSize = 8 + 4 + 4 + 4 + 12 + 16;  // 48 字节，端点名 ihdr 后负载

struct AppDescriptor {
  uint32_t name;       // Apple 4CC，如 'sks\0' / 'scrd'
  uint8_t hash[16];    // 由设备根派生的稳定服务指纹
};

// 软件 SEP 暴露的端点服务表（4CC 以小端整数书写，读回为 4 字符）。
inline constexpr uint32_t kSvcSks = 0x00736b73;   // "sks\0" Secure Key Storage
inline constexpr uint32_t kSvcScrd = 0x64726373;  // "scrd" Secure Credential Manager
inline constexpr uint32_t kSvcSbio = 0x6f696273;  // "sbio" Secure Biometric Services
inline constexpr uint32_t kSvcArts = 0x73747261;  // "arts" Anti-replay Token Storage
inline constexpr uint32_t kSvcSars = 0x73726173;  // "sars" Secure Anti-Replay Service
inline constexpr uint32_t kSvcXart = 0x74726178;  // "xart" xART
inline constexpr uint32_t kSvcSepd = 0x64657073;  // "sepd" control

// 为某个服务生成稳定的 16 字节指纹：种子绑定设备根 + 4CC，重启后不变。
inline void service_hash(const RootKeys& root, uint32_t name_4cc, uint8_t out[16]) {
  uint8_t in[4];
  memcpy(in, &name_4cc, 4);
  uint8_t full[kKeySize];
  hmac_sha256(root.uid.data(), kKeySize, in, sizeof in, full);
  memcpy(out, full, 16);
}

// ---- ART（Anti-Replay Ticket）_codec----------------------------------------------------------
// seputil --art get 打印的 DER 结构（Apple Wiki / seputil 实测）：
//   SEQUENCE {
//     INTEGER 0,
//     SEQUENCE { INTEGER counter, OCTET manifest[20], OCTET sleep[20] 可空,
//                OCTET restore_nonce[20] 可空, SET { [0] 00 } },
//     OCTET hmac[32]  // 对前一个 SEQUENCE 的 HMAC-SHA256
//   }
// 软件模型用设备 GID 派生密钥计算 HMAC：票据无法被未持有设备根的调用方伪造。

constexpr size_t kDigestSize = 20;  // manifest / sleep / restore nonce 均为 20 字节
constexpr uint8_t kTagSeq = 0x30, kTagSet = 0x31, kTagInt = 0x02, kTagOctet = 0x04;

inline void der_len(std::vector<uint8_t>& out, size_t n) {
  if (n < 0x80) {
    out.push_back(static_cast<uint8_t>(n));
  } else {
    uint8_t b[4];
    int k = 0;
    for (size_t t = n; t; t >>= 8) b[k++] = static_cast<uint8_t>(t & 0xff);
    out.push_back(static_cast<uint8_t>(0x80 | k));
    while (k--) out.push_back(b[k]);
  }
}

inline void der_tlv(std::vector<uint8_t>& out, uint8_t tag, const uint8_t* data, size_t n) {
  out.push_back(tag);
  der_len(out, n);
  if (n) out.insert(out.end(), data, data + n);
}

inline void der_int_u32(std::vector<uint8_t>& out, uint32_t v) {
  uint8_t b[4] = {static_cast<uint8_t>(v >> 24), static_cast<uint8_t>(v >> 16),
                  static_cast<uint8_t>(v >> 8), static_cast<uint8_t>(v)};
  size_t start = 0;
  while (start < 3 && b[start] == 0) ++start;
  if (start == 3 && b[3] == 0) { der_tlv(out, kTagInt, b + 3, 1); return; }
  der_tlv(out, kTagInt, b + start, 4 - start);
}

struct Art {
  uint32_t counter = 0;
  uint8_t manifest[kDigestSize]{};    // 固件 manifest 摘要
  bool has_sleep = false;
  uint8_t sleep[kDigestSize]{};
  bool has_restore = false;
  uint8_t restore_nonce[kDigestSize]{};
};

// 计算 ART 内部 SEQUENCE（counter + 三个摘要 + 子计数器 SET）的字节，用于签名与解析共用。
inline void art_body(const Art& a, std::vector<uint8_t>& out) {
  out.clear();
  der_int_u32(out, a.counter);
  der_tlv(out, kTagOctet, a.manifest, kDigestSize);
  der_tlv(out, kTagOctet, a.sleep, a.has_sleep ? kDigestSize : 0);
  der_tlv(out, kTagOctet, a.restore_nonce, a.has_restore ? kDigestSize : 0);
  // SET { [0] 00 }：子计数器 priv element，实测恒为 c0 01 00。
  const uint8_t sub[] = {0xc0, 0x01, 0x00};
  der_tlv(out, kTagSet, sub, sizeof sub);
}

inline void art_hmac_key(const RootKeys& root, uint8_t key[kKeySize]) {
  static constexpr char kLabel[] = "idroid-sep-art-v1";
  hmac_sha256(root.gid.data(), kKeySize, reinterpret_cast<const uint8_t*>(kLabel),
              sizeof kLabel - 1, key);
}

// 序列化 ART：内部 SEQUENCE + HMAC，再包一层带整数 0 的顶层 SEQUENCE。
inline void art_encode(const RootKeys& root, const Art& a, std::vector<uint8_t>& out) {
  std::vector<uint8_t> body;
  art_body(a, body);
  std::vector<uint8_t> inner;
  der_tlv(inner, kTagSeq, body.data(), body.size());  // 被 HMAC 覆盖的部分
  uint8_t key[kKeySize], mac[kTagSize];
  art_hmac_key(root, key);
  hmac_sha256(key, kKeySize, inner.data(), inner.size(), mac);

  std::vector<uint8_t> top;
  const uint8_t zero = 0;
  der_tlv(top, kTagInt, &zero, 1);
  top.insert(top.end(), inner.begin(), inner.end());
  der_tlv(top, kTagOctet, mac, kTagSize);
  out.clear();
  der_tlv(out, kTagSeq, top.data(), top.size());
}

// 只读 DER 游标：next 返回元素的 tag、body 指针与长度，并让 entire() 取得含头的完整 TLV 字节范围。
// 按 DER（而非宽松 BER）规则解析：定长、最短长度编码，拒绝不定长与前导零长度。
struct DerCursor {
  const uint8_t* p;
  size_t remain;
  const uint8_t* elem_start = nullptr;

  bool next(uint8_t& tag, const uint8_t*& val, size_t& n) {
    if (remain < 2) return false;
    elem_start = p;
    tag = p[0];
    size_t off = 2, body = p[1];
    if (body & 0x80) {
      const size_t k = body & 0x7f;
      // 不定长（k==0）、超长长度域、长度域超出缓冲：一律拒绝。
      if (k == 0 || k > sizeof(size_t) || remain < 2 + k) return false;
      // DER 最短编码：长形式长度字节不得以 0 开头，且仅用于 >= 0x80 的长度。
      if (p[2] == 0) return false;
      body = 0;
      for (size_t i = 0; i < k; ++i) body = (body << 8) | p[2 + i];
      if (body < 0x80) return false;
      off = 2 + k;
    }
    if (body > remain - off) return false;
    val = p + off; n = body;
    p += off + body; remain -= off + body;
    return true;
  }
  size_t entire_len() const { return static_cast<size_t>(p - elem_start); }
  // 解析完期待结构后调用：剩余字节必须为零，否则存在未解析的附加数据。
  bool done() const { return remain == 0; }
};

// 解析并校验 ART。返回 kBadArgument 表示结构错误或 HMAC 不匹配（防重放票据被篡改）。
inline int32_t art_decode(const RootKeys& root, const uint8_t* data, size_t len, Art& out) {
  uint8_t tag = 0;
  const uint8_t* val = nullptr;
  size_t n = 0;
  DerCursor top{data, len};
  if (!top.next(tag, val, n) || tag != kTagSeq || !top.done()) return kBadArgument;

  DerCursor c{val, n};
  const uint8_t* zero; size_t zero_n;
  if (!c.next(tag, zero, zero_n) || tag != kTagInt || zero_n != 1 || zero[0] != 0)
    return kBadArgument;
  const uint8_t* inner; size_t inner_n;
  if (!c.next(tag, inner, inner_n) || tag != kTagSeq) return kBadArgument;
  // HMAC 覆盖内层 SEQUENCE 的完整 TLV（tag+长度+body），与 art_encode 一致。
  const uint8_t* inner_tlv = c.elem_start;
  const size_t inner_tlv_len = c.entire_len();
  const uint8_t* mac; size_t mac_n;
  if (!c.next(tag, mac, mac_n) || tag != kTagOctet || mac_n != kTagSize || !c.done())
    return kBadArgument;

  uint8_t key[kKeySize], expect[kTagSize];
  art_hmac_key(root, key);
  hmac_sha256(key, kKeySize, inner_tlv, inner_tlv_len, expect);
  if (memcmp(mac, expect, kTagSize) != 0) return kBadArgument;

  DerCursor ic{inner, inner_n};
  const uint8_t* cb; size_t cn;
  if (!ic.next(tag, cb, cn) || tag != kTagInt || cn == 0 || cn > 4) return kBadArgument;
  out.counter = 0;
  for (size_t i = 0; i < cn; ++i) out.counter = (out.counter << 8) | cb[i];
  const uint8_t* d; size_t dn;
  if (!ic.next(tag, d, dn) || tag != kTagOctet || dn != kDigestSize) return kBadArgument;
  memcpy(out.manifest, d, kDigestSize);
  if (!ic.next(tag, d, dn) || tag != kTagOctet || (dn != 0 && dn != kDigestSize)) return kBadArgument;
  out.has_sleep = dn == kDigestSize;
  if (out.has_sleep) memcpy(out.sleep, d, kDigestSize);
  if (!ic.next(tag, d, dn) || tag != kTagOctet || (dn != 0 && dn != kDigestSize)) return kBadArgument;
  out.has_restore = dn == kDigestSize;
  if (out.has_restore) memcpy(out.restore_nonce, d, kDigestSize);
  // 子计数器 SET { [0] 00 }：实测恒为 c0 01 00（作为 SET 的 body）。
  const uint8_t* sub; size_t sub_n;
  if (!ic.next(tag, sub, sub_n) || tag != kTagSet || sub_n != 3 || sub[0] != 0xc0 ||
      sub[1] != 0x01 || sub[2] != 0x00 || !ic.done())
    return kBadArgument;
  return kOk;
}

// 防重放：票据计数器必须单调递增，且 manifest 摘要与期望值绑定。
inline bool art_replay_ok(const Art& seen, const Art& presented, const uint8_t expect_manifest[kDigestSize]) {
  return presented.counter > seen.counter &&
         memcmp(presented.manifest, expect_manifest, kDigestSize) == 0;
}

// ---- 软件 Enclave：mailbox 事务模型与端点分发（本项目原创设计）--------------------------------
// 真实 SEP 是与 AP 通过 mailbox 通信的独立协处理器：AP 写「端点 + opcode + 参数」到邮箱，
// SEP 的固件循环按端点号分发给不同服务（sepd/disc/seprom/sks...），大块数据经 OOL 共享缓冲
// 传递。这里在纯软件里复刻这套**交互结构**（不是固件本身）：一个 Enclave 持有设备根、随机源、
// nonce 与 ART 状态，transact() 模拟一次 mailbox 往返，让 guest 侧看到与硬件一致的分发语义。
// 目的：让按真实 SEP 协议写代码的 guest 组件拿到结构正确、跨调用一致的响应。

// AP 有效安全模式：0 = 生产且安全（与 fwprep 的 certificate-production/security mode 一致）。
inline constexpr uint32_t kSecModeProductionSecure = 1;

class Enclave {
 public:
  explicit Enclave(const RootKeys& root) : root_(root), art_seen_{} {
    uint8_t seed[kKeySize];
    hmac_sha256(root_.uid.data(), kKeySize, reinterpret_cast<const uint8_t*>("idroid-sep-rng-v1"), 15,
                seed);
    // 混入宿主真机熵：真实 SEP TRNG 源自物理噪声，而非仅由设备根决定的确定性序列。
    uint8_t entropy[kKeySize];
    if (system_random(entropy, kKeySize))
      for (size_t i = 0; i < kKeySize; ++i) seed[i] = static_cast<uint8_t>(seed[i] ^ entropy[i]);
    rng_.reseed(seed, kKeySize);
  }

  // 一次 mailbox 事务：endpoint 选服务，op 选方法，in 为请求体，out 收响应体。
  // 返回 kOk 表示被某个端点处理；kBadArgument 表示端点/操作不支持或参数不合法。
  int32_t transact(uint8_t endpoint, uint8_t op, const uint8_t* in, size_t in_len,
                   std::vector<uint8_t>& out) {
    out.clear();
    switch (endpoint) {
      case kEndpointSepd:    return control(op, in, in_len, out);
      case kEndpointSeprom:  return seprom(op, in, in_len, out);
      case kEndpointDisc:    return discover(op, in, in_len, out);
      default:               return kBadArgument;  // 未建模的业务端点（sks/scrd 走各自驱动）
    }
  }

  Nonces& nonces() { return nonces_; }
  Drbg& rng() { return rng_; }
  const RootKeys& root() const { return root_; }

  // ART 状态：提交新票据（递增计数器）与取当前票据。
  void art_install(const Art& a) { art_current_ = a; }
  const Art& art_current() const { return art_current_; }
  void art_encode_current(std::vector<uint8_t>& out) const { art_encode(root_, art_current_, out); }
  // 校验并推进防重放状态：成功时把 presented 记为已见。
  bool art_accept(const Art& presented, const uint8_t expect_manifest[kDigestSize]) {
    if (!art_replay_ok(art_seen_, presented, expect_manifest)) return false;
    art_seen_ = presented;
    return true;
  }

 private:
  // sepd 控制端点：无副作用的查询直接答，破坏性 opcode（擦除/panic）显式拒绝，
  // 避免误伤 guest；SET_OOL_* 只登记尺寸，数据留在请求里，兼容真实 OOL 语义。
  int32_t control(uint8_t op, const uint8_t* in, size_t in_len, std::vector<uint8_t>& out) {
    switch (op) {
      case kOpNop:
        return kOk;
      case kOpSecmodeRequest:
        out.resize(4);
        memcpy(out.data(), &kSecModeProductionSecure, 4);
        return kOk;
      case kOpSelftest: {
        // 自检：回一个由设备根派生的稳定摘要，证明 SEP 在线且状态一致。
        uint8_t digest[kKeySize];
        hmac_sha256(root_.gid.data(), kKeySize, reinterpret_cast<const uint8_t*>("idroid-sep-selftest"), 18,
                    digest);
        out.assign(digest, digest + kKeySize);
        return kOk;
      }
      case kOpSetOolInAddr: case kOpSetOolOutAddr:
      case kOpSetOolInSize: case kOpSetOolOutSize:
        // 软件模型：OOL 缓冲已在请求尾部给出，登记类 opcode 无需额外状态。
        return in ? kOk : kBadArgument;
      case kOpSleep: case kOpNap: case kOpTtyIn:
        return kOk;  // 低功耗/控制台：软件模型立即返回。
      case kOpEraseInstall: case kOpL4Panic: case kOpSeposPanic:
      default:
        return kBadArgument;  // 破坏性/未建模操作不执行。
    }
  }

  // SEP ROM 固定端点 255：ping 回 pong，random 用 DRBG 出数，panic 拒绝。
  int32_t seprom(uint8_t op, const uint8_t* in, size_t in_len, std::vector<uint8_t>& out) {
    (void)in;
    switch (op) {
      case kRomPing: {
        const uint8_t pong[] = {'p', 'o', 'n', 'g'};
        out.assign(pong, pong + sizeof pong);
        return kOk;
      }
      case kRomRandom: {
        size_t want = kKeySize;
        if (in_len >= 4) {
          uint32_t n = 0;
          memcpy(&n, in, 4);
          if (n && n <= 4096) want = n;
        }
        out.resize(want);
        rng_.generate(out.data(), want);
        return kOk;
      }
      case kRomPanic:
      default:
        return kBadArgument;
    }
  }

  // 发现端点 253：advertise 返回 4CC→端点映射，expose 返回 app_info（含稳定服务指纹）。
  int32_t discover(uint8_t op, const uint8_t* in, size_t in_len, std::vector<uint8_t>& out) {
    (void)in_len;
    if (op == kDiscAdvertise) {
      // 每条：id(1) + 4CC(4)。列出本模型实现的固定端点。
      const uint32_t names[] = {kSvcSepd, kSvcArts, kSvcSars, kSvcSbio, kSvcSks, kSvcScrd, kSvcXart};
      uint8_t index = 1;
      for (uint32_t name : names) {
        out.push_back(index++);
        const uint8_t nb[4] = {static_cast<uint8_t>(name), static_cast<uint8_t>(name >> 8),
                               static_cast<uint8_t>(name >> 16), static_cast<uint8_t>(name >> 24)};
        out.insert(out.end(), nb, nb + 4);
      }
      return kOk;
    }
    if (op == kDiscExpose) {
      // 请求首字节为端点号；返回 app_info：physical_addr(8), virtual_base(4), size(4),
      // entry(4), name[12], hash[16]。软件模型用全零地址 + 稳定的 name/hash。
      uint8_t endpoint = in && in_len ? in[0] : 0;
      uint8_t info[kAppInfoSize] = {};
      info[11] = endpoint;  // name 末字节放端点号，便于调用方核对
      uint8_t hash[16] = {};
      service_hash(root_, static_cast<uint32_t>(endpoint), hash);
      memcpy(info + 32, hash, 16);
      out.assign(info, info + sizeof info);
      return kOk;
    }
    return kBadArgument;
  }

  RootKeys root_;
  Drbg rng_;
  Nonces nonces_;
  Art art_current_{};  // 当前装载的 ART（由固件加载路径安装）
  Art art_seen_{};     // 已接受的最高票据（防重放水位）
};

// ---- AppleKeyStore keybag 状态机（可单测）----------------------------------------------------
// 语义来自 UniXNU/AppleKeyStoreState 与公开 iOS 资料。本环境是「无密码、已从启动解锁」的设备：
//   selector 0 握手成功无输出；selector 14 返回系统 keybag handle 0；
//   selector 7 返回锁定状态位（bit2=unlocked since boot，bit1=no passcode）；
//   selector 17/35 返回 DER SET{ SEQ{ UTF8 key, INTEGER value }... }，ss=4、sls=3(no passcode)；
//   selector 8/32 lock、9 unlock：无密码设备不设真实口令，锁屏 latch 只做参数校验并成功返回。
// 句柄语义：0..-3 设备键袋；< -3 为 per-user 会话键袋（本环境无此键袋，返回 NotFound）。

constexpr int32_t kAksNotPermitted = static_cast<int32_t>(0xe00002e2);
constexpr int32_t kAksNotFound = static_cast<int32_t>(0xe00002f0);
constexpr uint32_t kDeviceHandle = 0;
constexpr int32_t kPerUserBagBoundary = -3;  // handle < -3 即 per-user

inline bool is_per_user_bag(uint64_t raw_handle) {
  uint32_t low = static_cast<uint32_t>(raw_handle);
  int32_t bag = 0;
  memcpy(&bag, &low, sizeof bag);
  return bag < kPerUserBagBoundary;
}

// 编码 aks_get_(extended_)device_state 的完整 DER 字典。sls 为锁状态；返回字节数。
inline size_t encode_device_state(uint8_t* out, size_t cap, uint32_t sls) {
  struct Entry { const char* key; uint32_t value; };
  const Entry entries[] = {
      {"ss", 4}, {"sls", sls}, {"sb", 0}, {"sfa", 0}, {"sgs", 0},
      {"sas", 0}, {"sgpe", 0}, {"srcd", 0}, {"sms", 0}, {"bh", 0},
  };
  size_t n = 0;
  auto put = [&](uint8_t b) { if (n < cap) out[n++] = b; };
  // 先算内容总长（每个 SEQUENCE = 2 + keylen + 2 + 1）。
  size_t total = 0;
  for (const auto& e : entries) total += 4 + strlen(e.key) + 3;  // seq hdr(2)+utf8 hdr(2)+key+int hdr(2)+val(1)
  put(0x31);  // SET
  if (total < 0x80) put(static_cast<uint8_t>(total));
  else { put(0x81); put(static_cast<uint8_t>(total)); }
  for (const auto& e : entries) {
    const size_t kl = strlen(e.key);
    put(0x30); put(static_cast<uint8_t>(4 + kl + 1));  // SEQUENCE: utf8(2+kl) + int(2+1)
    put(0x0c); put(static_cast<uint8_t>(kl));
    for (size_t i = 0; i < kl; ++i) put(static_cast<uint8_t>(e.key[i]));
    put(0x02); put(1);
    put(static_cast<uint8_t>(e.value > 0x7f ? 0 : e.value));  // 本环境值均为 0..4
  }
  return n;
}

// 设备状态字典的解码结果：与 encode_device_state 的十个字段一一对应。
struct DeviceState {
  uint32_t ss = 0, sls = 0, sb = 0, sfa = 0, sgs = 0;
  uint32_t sas = 0, sgpe = 0, srcd = 0, sms = 0, bh = 0;
};

// 解析 aks_get_(extended_)device_state 的 DER SET{ SEQ{ UTF8 key, INT value }... }。
// 严格按 DER 解析并拒绝未知键、重复键与未解析尾字节，便于 guest 侧可靠读取状态。
inline int32_t decode_device_state(const uint8_t* data, size_t len, DeviceState& out) {
  static const char* kNames[] = {"ss", "sls", "sb", "sfa", "sgs", "sas", "sgpe", "srcd", "sms", "bh"};
  uint32_t* fields[] = {&out.ss, &out.sls, &out.sb, &out.sfa, &out.sgs,
                        &out.sas, &out.sgpe, &out.srcd, &out.sms, &out.bh};
  constexpr size_t kFields = sizeof kNames / sizeof kNames[0];
  uint8_t seen[kFields] = {};

  uint8_t tag = 0;
  const uint8_t* val = nullptr;
  size_t n = 0;
  DerCursor top{data, len};
  if (!top.next(tag, val, n) || tag != kTagSet || !top.done()) return kBadArgument;

  DerCursor set{val, n};
  while (!set.done()) {
    const uint8_t* seq; size_t seq_n;
    if (!set.next(tag, seq, seq_n) || tag != kTagSeq) return kBadArgument;
    DerCursor e{seq, seq_n};
    const uint8_t* key; size_t key_n;
    if (!e.next(tag, key, key_n) || tag != 0x0c) return kBadArgument;  // UTF8String
    const uint8_t* num; size_t num_n;
    if (!e.next(tag, num, num_n) || tag != kTagInt || num_n == 0 || num_n > 4 || !e.done())
      return kBadArgument;
    uint32_t v = 0;
    for (size_t i = 0; i < num_n; ++i) v = (v << 8) | num[i];
    bool matched = false;
    for (size_t i = 0; i < kFields; ++i) {
      if (key_n == strlen(kNames[i]) && memcmp(key, kNames[i], key_n) == 0) {
        if (seen[i]) return kBadArgument;  // 重复键
        seen[i] = 1;
        *fields[i] = v;
        matched = true;
        break;
      }
    }
    if (!matched) return kBadArgument;  // 未知键
  }
  return kOk;
}

class Keybag {
 public:
  // 无密码设备：无密码位(2) + 自启动解锁位(4)。
  uint64_t lock_state() const { return 2 | 4; }
  uint32_t device_state_sls() const { return 3; }  // 3 = no passcode

  // selector 9：无密码设备即使空密码解锁也成功；有密码输入则清除 latch。
  int32_t unlock(bool has_passcode) {
    if (has_passcode) locked_ = false;
    return kOk;  // 无密码设备：MKBUnlockDevice(NULL,NULL) 也成功
  }
  // selector 8/32：无密码设备锁屏只做记录，不影响 key wrapping；per-user 句柄不支持。
  int32_t lock(uint64_t handle) {
    if (is_per_user_bag(handle)) return kAksNotFound;
    locked_ = true;
    return kOk;
  }
  bool locked() const { return locked_; }

 private:
  bool locked_ = false;
};

}  // namespace idroid::sep
