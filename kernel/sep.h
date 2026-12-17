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

  const uint8_t* kid = blob + 12;
  uint8_t stream_seed[kKeySize];
  hmac_sha256(root.uid.data(), kKeySize, kid, kKeySize, stream_seed);
  Drbg stream;
  stream.reseed(stream_seed, sizeof stream_seed);
  out.assign(n, 0);
  stream.generate(out.data(), n);
  for (size_t i = 0; i < n; ++i) out[i] ^= blob[kSealedHeader + i];
  return kOk;
}

}  // namespace idroid::sep
