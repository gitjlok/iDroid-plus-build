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
constexpr int32_t kNotFound = static_cast<int32_t>(0xe00002f0);  // 与 IOKit/aks 的 NotFound 同值

constexpr size_t kKeySize = 32;
constexpr size_t kNonceSize = 20;  // seputil --new-nonce 输出的 nonce 长度（20 字节）
constexpr size_t kTagSize = 32;

// 密码模型的语义常量（非硬件实现）：密码最长 64 字节；连续失败按真机 keybag 的阶梯退避
// （5 次 1 分钟、7 次 5 分钟、9 次 15 分钟、10 次 1 小时），退避期内不计入新失败。
// kAuthFailed 对应公开 AKS 错误表里的认证失败返回值，供 AppleKeyStore selector 9/15/42 复用。
constexpr int32_t kAuthFailed = static_cast<int32_t>(0xe007c006);
constexpr size_t kMaxPasscode = 64;
constexpr size_t kPasscodeSaltSize = 16;
constexpr uint32_t kLegacyPasscodeRounds = 1024;  // 旧版（IDKBAG01）记录的迭代轮数
constexpr uint32_t kPasscodeRounds = 4096;        // 软件校验器的迭代轮数（明确不是硬件强度）
constexpr uint32_t kMaxPasscodeRounds = 1u << 20; // 持久化记录允许的最大轮数（防恶意记录拖死派生）
constexpr uint32_t kMaxPasscodeAttempts = 10;     // 失败计数上限（退避阶梯到 10 次封顶）
constexpr uint64_t kLockoutSeconds = 60;          // 首次退避（5 次失败）
constexpr uint64_t kMaxStoredBackoff = 86400;     // 持久化记录允许的最大剩余退避秒数

// 连续失败后的退避秒数：5 次 1 分钟、7 次 5 分钟、9 次 15 分钟、10 次 1 小时。
inline uint64_t passcode_backoff_seconds(uint32_t failed) {
  if (failed >= kMaxPasscodeAttempts) return 3600;
  if (failed >= 9) return 900;
  if (failed >= 7) return 300;
  if (failed >= 5) return kLockoutSeconds;
  return 0;
}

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
  uint8_t inner[kKeySize];
  // 输入在实践中最长是密码+盐（<= 80 字节）：小输入走栈缓冲，避免每轮迭代都分配。
  uint8_t stackbuf[64 + 256];
  if (dlen <= 256) {
    memcpy(stackbuf, ipad, 64);
    if (dlen) memcpy(stackbuf + 64, data, dlen);
    Sha(stackbuf, 64 + dlen, inner);
  } else {
    std::vector<uint8_t> buf;
    buf.reserve(64 + dlen);
    buf.insert(buf.end(), ipad, ipad + 64);
    buf.insert(buf.end(), data, data + dlen);
    Sha(buf.data(), buf.size(), inner);
  }
  uint8_t outer[64 + kKeySize];
  memcpy(outer, opad, 64);
  memcpy(outer + 64, inner, kKeySize);
  Sha(outer, sizeof outer, out);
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

// 定长比较，避免按字节提前返回泄露校验位置。
inline bool ct_equal(const uint8_t* a, const uint8_t* b, size_t n) {
  uint8_t diff = 0;
  for (size_t i = 0; i < n; ++i) diff = static_cast<uint8_t>(diff | (a[i] ^ b[i]));
  return diff == 0;
}

// ---- 密码校验器：由设备根 + 盐 + 密码派生的软件 verifier --------------------------------------
// 公开的 keybag 格式说明密码校验器基于 PBKDF2；软件模型先用标准 PBKDF2-HMAC-SHA256
// 从密码与盐派生，再用设备根派生的密钥做一次 HMAC 绑定设备（「与 UID 缠绕」的软件近似），
// 作为语义层的「不保存明文、改密码后旧校验器失效、跨设备不可用」模型，明确不提供硬件级
// 抗暴力能力。旧记录仍用迭代 HMAC-SHA256 校验器（passcode_derive），由记录里的 KDF 字段区分。
inline void passcode_derive(const RootKeys& root, const uint8_t salt[kPasscodeSaltSize],
                            const uint8_t* pwd, size_t len, uint8_t out[kKeySize],
                            uint32_t rounds = kPasscodeRounds) {
  static constexpr char kKeyLabel[] = "idroid-sep-passcode-key-v1";
  uint8_t key[kKeySize];
  hmac_sha256(root.uid.data(), kKeySize, reinterpret_cast<const uint8_t*>(kKeyLabel),
              sizeof kKeyLabel - 1, key);
  uint8_t msg[kPasscodeSaltSize + kMaxPasscode];
  memcpy(msg, salt, kPasscodeSaltSize);
  if (len > kMaxPasscode) len = kMaxPasscode;
  if (len) memcpy(msg + kPasscodeSaltSize, pwd, len);
  uint8_t h[kKeySize];
  hmac_sha256(key, kKeySize, msg, kPasscodeSaltSize + len, h);
  if (rounds == 0) rounds = 1;
  for (uint32_t i = 1; i < rounds; ++i) {
    uint8_t next[kKeySize];
    hmac_sha256(key, kKeySize, h, kKeySize, next);
    memcpy(h, next, kKeySize);
  }
  memcpy(out, h, kKeySize);
}

// 标准 PBKDF2-HMAC-SHA256（RFC 8018 第 5.2 节），输出一个 32 字节块（dkLen = 32）。
// 参数为密码、盐、迭代轮数；用于软件密码校验器，可与公开测试向量对照。
inline void pbkdf2_hmac_sha256(const uint8_t* pwd, size_t plen, const uint8_t* salt,
                               size_t slen, uint32_t rounds, uint8_t out[kKeySize]) {
  if (rounds == 0) rounds = 1;
  std::vector<uint8_t> msg(slen + 4);
  if (slen) memcpy(msg.data(), salt, slen);
  msg[slen] = 0;
  msg[slen + 1] = 0;
  msg[slen + 2] = 0;
  msg[slen + 3] = 1;  // INT(1) big-endian
  uint8_t u[kKeySize], t[kKeySize];
  hmac_sha256(pwd ? pwd : reinterpret_cast<const uint8_t*>(""), plen, msg.data(), msg.size(), u);
  memcpy(t, u, kKeySize);
  for (uint32_t i = 1; i < rounds; ++i) {
    uint8_t next[kKeySize];
    hmac_sha256(pwd ? pwd : reinterpret_cast<const uint8_t*>(""), plen, u, kKeySize, next);
    memcpy(u, next, kKeySize);
    for (size_t j = 0; j < kKeySize; ++j) t[j] = static_cast<uint8_t>(t[j] ^ u[j]);
  }
  memcpy(out, t, kKeySize);
}

inline void passcode_derive_v2(const RootKeys& root, const uint8_t salt[kPasscodeSaltSize],
                               const uint8_t* pwd, size_t len, uint8_t out[kKeySize],
                               uint32_t rounds = kPasscodeRounds) {
  if (len > kMaxPasscode) len = kMaxPasscode;
  uint8_t derived[kKeySize];
  pbkdf2_hmac_sha256(pwd, len, salt, kPasscodeSaltSize, rounds, derived);
  static constexpr char kKeyLabel[] = "idroid-sep-passcode-key-v2";
  uint8_t key[kKeySize];
  hmac_sha256(root.uid.data(), kKeySize, reinterpret_cast<const uint8_t*>(kKeyLabel),
              sizeof kKeyLabel - 1, key);
  hmac_sha256(key, kKeySize, derived, kKeySize, out);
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

// 发现端点 advertise 列出的业务服务端点号（与 advert 输出顺序一致：sepd=1, arts=2, ...）。
inline constexpr uint8_t kEndpointArts = 2;
inline constexpr uint8_t kEndpointSars = 3;
inline constexpr uint8_t kEndpointSbio = 4;
inline constexpr uint8_t kEndpointSks = 5;
inline constexpr uint8_t kEndpointScrd = 6;
inline constexpr uint8_t kEndpointXart = 7;

// 业务端点 opcode（软件 Enclave 的建模接口；真实端点内部 opcode 未公开，不冒充真机编号）。
enum SksOp : uint8_t {
  kSksWrap = 1,         // class(u32) + plain -> sealed
  kSksUnwrap = 2,       // class(u32) + sealed -> plain
  kSksKeyRegister = 3,  // key_id(16B)：登记 ref-key（已吊销则 kNotFound，否则成功且不占表项）
  kSksKeyRevoke = 4,    // key_id(16B)：吊销（写入墓碑环，旧 blob / 旧密文失效）
  kSksKeyCheck = 5,     // key_id(16B) -> kOk / kNotFound（已吊销）
  kSksRetireClassKey = 6,  // class(u32)：销毁该类保护密钥（仅 akpu，密码被删除时调用）
};

// WhenPasscodeSetThisDeviceOnly 保护类（与 aks::kKeyClassAkpu 一致）。删除设备密码时
// SEP 销毁该保护类密钥：此前的 akpu 密文永久不可解封，即使之后重新设置密码也不恢复。
constexpr uint32_t kClassWhenPasscodeSet = 12;
enum ScrdOp : uint8_t {
  kScrdCreate = 1,         // -> 16B 新上下文标识
  kScrdSet = 2,            // id + type(u32) + data
  kScrdGet = 3,            // id + type(u32) -> data
  kScrdDelete = 4,         // id
  kScrdExists = 5,         // id -> kOk / kNotFound
  kScrdClearData = 6,      // id + type(u32)
  kScrdCount = 7,          // -> u32 活跃上下文数
  kScrdEnvSet = 8,         // varId(u32) + value
  kScrdEnvGet = 9,         // varId(u32) -> value
  kScrdPasscodeGet = 10,   // id -> 密码类凭据字节
  kScrdIsVerified = 11,    // id + now(u64) -> 1 字节 0/1
  kScrdMarkVerified = 12,  // id + now(u64) + ttl(u64)
  kScrdClearVerified = 13, // 清空全部已验证标记
};
enum ArtsOp : uint8_t { kArtsGet = 1, kArtsAccept = 2 };
// sbio（生物识别）软件模型：Android 宿主没有安全隔区配套的生物传感器，
// 因此状态查询恒报“未录入”，校验返回认证失败（让调用方回退到密码），录入被拒绝。
enum SbioOp : uint8_t { kSbioGetState = 1, kSbioVerify = 2, kSbioEnroll = 3 };
// sars（安全防重放服务）：单调递增的代次计数器，并记住上一次消费的 20 字节摘要，重复提交被拒。
enum SarsOp : uint8_t { kSarsGet = 1, kSarsAdvance = 2 };
// xart（xART 存储）：按名字保存受设备根封装的短数据，数据只以封包形式留在 Enclave 内。
enum XartOp : uint8_t { kXartGet = 1, kXartSet = 2, kXartDelete = 3, kXartList = 4 };

inline constexpr size_t kXartMaxName = 32;
inline constexpr size_t kXartMaxData = 256;
inline constexpr size_t kXartMaxEntries = 4;

// Enclave 重启持久化记录的封装保护类（'IDST'）：与业务密钥保护类隔离。
inline constexpr uint32_t kStateKeyClass = 0x49445354u;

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

// ---- 软件凭证库：AppleCredentialManager / scrd 端点的语义层模型 --------------------------------
// 保存 ACM 上下文（16 字节句柄）及其凭据数据（类型 5 / 13 = 密码类凭据），供 AppleKeyStore
// change-secret（selector 15 options bit2）按句柄取用，并支持验证后的有限时间策略复用。
// 真实 SEP 的 scrd 服务不公开内部格式；这里只复刻「创建上下文 → 存凭据 → 按句柄查询 →
// 验证后短期复用」的外部语义，不保存明文到日志、不跨设备共享、上限固定防止无界增长。

constexpr size_t kCredentialIdSize = 16;
constexpr size_t kCredentialMaxBytes = 128;
constexpr size_t kMaxCredentialContexts = 32;
constexpr uint64_t kVerifiedPassphraseTtl = 300;  // 与公开 ACM 实现一致的策略复用窗口
constexpr uint32_t kCredTypePasscode = 5;
constexpr uint32_t kCredTypePasscodeAlt = 13;  // 0xd：libaks credential handle 的取数类型

struct CredentialContext {
  bool used = false;
  uint8_t id[kCredentialIdSize]{};
  uint8_t data[kCredentialMaxBytes]{};
  size_t len = 0;
  uint32_t type = 0;
  bool verified = false;
  uint64_t verified_until = 0;
};

class CredentialVault {
 public:
  // 生成新的 16 字节上下文标识；随机源来自 Enclave 的 DRBG，保证句柄不可预测且不重复。
  int32_t create(Drbg& rng, uint8_t out_id[kCredentialIdSize]) {
    for (int attempt = 0; attempt < 8; ++attempt) {
      uint8_t id[kCredentialIdSize];
      rng.generate(id, sizeof id);
      bool nonzero = false;
      for (uint8_t b : id) nonzero = nonzero || b != 0;
      if (!nonzero || find(id) >= 0) continue;
      for (auto& c : ctxs_) {
        if (c.used) continue;
        c = CredentialContext{};
        c.used = true;
        memcpy(c.id, id, sizeof id);
        memcpy(out_id, id, sizeof id);
        return kOk;
      }
      return kNoResources;
    }
    return kBadArgument;
  }

  bool exists(const uint8_t id[kCredentialIdSize]) const { return find(id) >= 0; }

  bool remove(const uint8_t id[kCredentialIdSize]) {
    const int idx = find(id);
    if (idx < 0) return false;
    // 清零后再释放，避免下一上下文复用残留凭据。
    ctxs_[idx] = CredentialContext{};
    return true;
  }

  // len == 0 清空该上下文保存的凭据；超过上限或类型无效时拒绝。
  bool set(const uint8_t id[kCredentialIdSize], uint32_t type, const uint8_t* data, size_t len) {
    if (len > kCredentialMaxBytes) return false;
    if (len && !data) return false;
    const int idx = find(id);
    if (idx < 0) return false;
    CredentialContext& c = ctxs_[idx];
    memset(c.data, 0, sizeof c.data);
    c.len = 0;
    c.type = type;
    c.verified = false;
    c.verified_until = 0;
    if (len) {
      memcpy(c.data, data, len);
      c.len = len;
    }
    return true;
  }

  bool get(const uint8_t id[kCredentialIdSize], uint32_t type, uint8_t* out,
           size_t out_cap, size_t& out_len) const {
    const int idx = find(id);
    if (idx < 0) return false;
    const CredentialContext& c = ctxs_[idx];
    if (c.len == 0 || c.type != type || c.len > out_cap || !out) return false;
    memcpy(out, c.data, c.len);
    out_len = c.len;
    return true;
  }

  // 密码类凭据查询：先按类型 5（passcode），再按类型 13（libaks 的备选取数类型）。
  bool get_passcode(const uint8_t id[kCredentialIdSize], uint8_t* out, size_t out_cap,
                    size_t& out_len) const {
    return get(id, kCredTypePasscode, out, out_cap, out_len) ||
           get(id, kCredTypePasscodeAlt, out, out_cap, out_len);
  }

  // 验证成功后标记该上下文在 ttl 秒内可复用（对应 ACM 的策略复用窗口）。
  void mark_verified(const uint8_t id[kCredentialIdSize], uint64_t now, uint64_t ttl) {
    const int idx = find(id);
    if (idx < 0) return;
    ctxs_[idx].verified = ttl != 0;
    ctxs_[idx].verified_until = ttl ? now + ttl : 0;
  }

  bool is_verified(const uint8_t id[kCredentialIdSize], uint64_t now) const {
    const int idx = find(id);
    if (idx < 0) return false;
    return ctxs_[idx].verified && now < ctxs_[idx].verified_until;
  }

  // 密码变更/移除后让所有已验证上下文失效，避免旧凭据继续满足策略。
  void clear_verified() {
    for (auto& c : ctxs_) {
      c.verified = false;
      c.verified_until = 0;
    }
  }

  // 按类型清除凭据（保留上下文本身），类型 1/2 一并清除验证标记。
  bool clear_data(const uint8_t id[kCredentialIdSize], uint32_t type) {
    const int idx = find(id);
    if (idx < 0) return false;
    CredentialContext& c = ctxs_[idx];
    if (type == 0 || type == c.type || type == 1 || type == 2 || type == kCredTypePasscode) {
      memset(c.data, 0, sizeof c.data);
      c.len = 0;
      c.type = 0;
      c.verified = false;
      c.verified_until = 0;
    }
    return true;
  }

  // ACM 环境变量表（命令 0x19 / 0x2c）：小容量、按 varId 覆盖写入，跨进程共享。
  bool env_set(uint32_t var_id, const uint8_t* data, size_t len) {
    if (len > kEnvVarMaxBytes || (len && !data)) return false;
    EnvVar* slot = nullptr;
    for (auto& e : envs_) {
      if (e.used && e.id == var_id) { slot = &e; break; }
      if (!e.used && !slot) slot = &e;
    }
    if (!slot) return false;
    slot->used = true;
    slot->id = var_id;
    slot->len = len;
    memset(slot->data, 0, sizeof slot->data);
    if (len) memcpy(slot->data, data, len);
    return true;
  }

  bool env_get(uint32_t var_id, uint8_t* out, size_t out_cap, size_t& out_len) const {
    for (const auto& e : envs_) {
      if (!e.used || e.id != var_id) continue;
      if (!out || e.len > out_cap) return false;
      if (e.len) memcpy(out, e.data, e.len);
      out_len = e.len;
      return true;
    }
    return false;
  }

  size_t count() const {
    size_t n = 0;
    for (const auto& c : ctxs_) n += c.used ? 1 : 0;
    return n;
  }

 private:
  static constexpr size_t kMaxEnvVars = 8;
  static constexpr size_t kEnvVarMaxBytes = 64;
  struct EnvVar {
    bool used = false;
    uint32_t id = 0;
    size_t len = 0;
    uint8_t data[kEnvVarMaxBytes]{};
  };
  int find(const uint8_t id[kCredentialIdSize]) const {
    for (size_t i = 0; i < kMaxCredentialContexts; ++i)
      if (ctxs_[i].used && memcmp(ctxs_[i].id, id, kCredentialIdSize) == 0)
        return static_cast<int>(i);
    return -1;
  }

  CredentialContext ctxs_[kMaxCredentialContexts]{};
  EnvVar envs_[kMaxEnvVars]{};
};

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
      case kEndpointArts:    return arts(op, in, in_len, out);
      case kEndpointSks:     return sks(op, in, in_len, out);
      case kEndpointScrd:    return scrd(op, in, in_len, out);
      case kEndpointSbio:    return sbio(op, in, in_len, out);
      case kEndpointSars:    return sars(op, in, in_len, out);
      case kEndpointXart:    return xart(op, in, in_len, out);
      default:               return kBadArgument;
    }
  }

  Nonces& nonces() { return nonces_; }
  Drbg& rng() { return rng_; }
  const RootKeys& root() const { return root_; }
  CredentialVault& vault() { return vault_; }
  const CredentialVault& vault() const { return vault_; }

  // ART 状态：提交新票据（递增计数器）与取当前票据。
  void art_install(const Art& a) { art_current_ = a; }
  const Art& art_current() const { return art_current_; }
  void art_encode_current(std::vector<uint8_t>& out) const { art_encode(root_, art_current_, out); }
  // 校验并推进防重放状态：成功时把 presented 记为已见。
  bool art_accept(const Art& presented, const uint8_t expect_manifest[kDigestSize]) {
    if (!art_replay_ok(art_seen_, presented, expect_manifest)) return false;
    art_seen_ = presented;
    ++state_generation_;
    return true;
  }

  // ---- 重启持久化：sars 防重放代次、ART 已见水位、xART 条目 -------------------------------
  // 真实 SEP 的防重放计数与 xART 都保存在安全非易失存储里，重启不应回退或丢失。
  // 这里把可变状态序列化后用设备根 + 'IDST' 保护类封装：换设备根、篡改或截断都无法恢复，
  // 恢复失败时保持当前状态不变。sars 摘要水位也会恢复，因此重放上一次摘要跨重启同样被拒。
  static constexpr size_t kXartSlotSize =
      1 + kXartMaxName + 4 + 4 + (kXartMaxData + kSealedOverhead);
  // ref-key 吊销墓碑环：只记录最近被删除（吊销）的 key id，随 SEP 状态一起持久化。
  // 早期 v2 记录用 32 条「有效/已吊销」登记表；v3 起改为仅墓碑环，避免正常使用中
  // 表项被耗尽，同时兼容读取 v2 并把其中的已吊销项迁移为墓碑。
  static constexpr size_t kKeyIdSize = 16;
  static constexpr size_t kMaxKeyRecords = 32;  // v2 记录的固定表项数（仅兼容读取）
  struct KeyRecord {
    uint8_t id[kKeyIdSize];  // ref-key 的 16 字节 key id
    uint8_t state;           // 0 空、1 有效、2 已吊销
  };
  static constexpr size_t kKeyRecordSize = kKeyIdSize + 1;
  static constexpr size_t kMaxTombstones = 64;
  static constexpr size_t kStatePayloadSizeV1 =
      8 + 4 + 8 + 1 + kDigestSize +              // magic, version, sars counter, has_last, last
      4 + kDigestSize + 1 + kDigestSize + 1 + kDigestSize +  // art_seen
      4 +                                        // xart used mask
      kXartMaxEntries * kXartSlotSize;
  static constexpr size_t kStatePayloadSizeV2 =
      kStatePayloadSizeV1 + kMaxKeyRecords * kKeyRecordSize;
  static constexpr size_t kStatePayloadSizeV3 =
      kStatePayloadSizeV1 + 4 + kMaxTombstones * kKeyIdSize;
  // v4 在 v3 末尾增加 akpu 保护类密钥代次（删除密码一次递增一次，密文随之作废）。
  static constexpr size_t kStatePayloadSizeV4 = kStatePayloadSizeV3 + 4;
  static constexpr size_t kStatePayloadSize = kStatePayloadSizeV4;
  static constexpr size_t kLegacyStateRecordSize = kStatePayloadSizeV1 + kSealedOverhead;
  static constexpr size_t kV2StateRecordSize = kStatePayloadSizeV2 + kSealedOverhead;
  static constexpr size_t kV3StateRecordSize = kStatePayloadSizeV3 + kSealedOverhead;
  static constexpr size_t kStateRecordSize = kStatePayloadSize + kSealedOverhead;

  void persist_state(std::vector<uint8_t>& out) const {
    std::vector<uint8_t> p(kStatePayloadSize, 0);
    size_t o = 0;
    auto put = [&](const void* src, size_t n) {
      memcpy(p.data() + o, src, n);
      o += n;
    };
    static constexpr char kMagic[8] = {'I', 'D', 'E', 'N', 'S', 'T', '0', '4'};
    put(kMagic, 8);
    const uint32_t ver = 4;
    put(&ver, 4);
    put(&sars_counter_, 8);
    const uint8_t has_last = sars_has_last_ ? 1 : 0;
    put(&has_last, 1);
    put(sars_last_, kDigestSize);
    put(&art_seen_.counter, 4);
    put(art_seen_.manifest, kDigestSize);
    const uint8_t has_sleep = art_seen_.has_sleep ? 1 : 0;
    put(&has_sleep, 1);
    put(art_seen_.sleep, kDigestSize);
    const uint8_t has_restore = art_seen_.has_restore ? 1 : 0;
    put(&has_restore, 1);
    put(art_seen_.restore_nonce, kDigestSize);
    uint32_t mask = 0;
    for (size_t i = 0; i < kXartMaxEntries; ++i) {
      if (xart_[i].used) mask |= 1u << i;
    }
    put(&mask, 4);
    for (size_t i = 0; i < kXartMaxEntries; ++i) {
      const XartEntry& e = xart_[i];
      const uint8_t name_len = e.used ? static_cast<uint8_t>(e.name_len) : 0;
      put(&name_len, 1);
      put(e.name, kXartMaxName);
      const uint32_t plain_len = e.used ? static_cast<uint32_t>(e.plain_len) : 0;
      const uint32_t sealed_len = e.used ? static_cast<uint32_t>(e.sealed_len) : 0;
      put(&plain_len, 4);
      put(&sealed_len, 4);
      put(e.sealed, kXartMaxData + kSealedOverhead);
    }
    const uint32_t tcount = tombstone_count_;
    put(&tcount, 4);
    for (size_t i = 0; i < kMaxTombstones; ++i) put(tombstones_[i], kKeyIdSize);
    const uint32_t epoch = akpu_epoch_;
    put(&epoch, 4);
    Drbg unused;
    seal(root_, kStateKeyClass, p.data(), p.size(), unused, out);
  }

  bool restore_state(const uint8_t* in, size_t len) {
    int version = 0;
    if (len == kStateRecordSize) version = 4;
    else if (len == kV3StateRecordSize) version = 3;
    else if (len == kV2StateRecordSize) version = 2;
    else if (len == kLegacyStateRecordSize) version = 1;
    if (!in || version == 0) return false;
    const size_t want_payload = version == 4   ? kStatePayloadSizeV4
                                : version == 3 ? kStatePayloadSizeV3
                                : version == 2 ? kStatePayloadSizeV2
                                               : kStatePayloadSizeV1;
    std::vector<uint8_t> p;
    if (unseal(root_, kStateKeyClass, in, len, p) != kOk) return false;
    if (p.size() != want_payload) return false;
    size_t o = 0;
    auto take = [&](void* dst, size_t n) {
      memcpy(dst, p.data() + o, n);
      o += n;
    };
    char magic[8];
    take(magic, 8);
    static constexpr char kMagics[4][8] = {{'I', 'D', 'E', 'N', 'S', 'T', '0', '1'},
                                           {'I', 'D', 'E', 'N', 'S', 'T', '0', '2'},
                                           {'I', 'D', 'E', 'N', 'S', 'T', '0', '3'},
                                           {'I', 'D', 'E', 'N', 'S', 'T', '0', '4'}};
    if (memcmp(magic, kMagics[version - 1], 8) != 0) return false;
    uint32_t ver = 0;
    take(&ver, 4);
    if (ver != static_cast<uint32_t>(version)) return false;

    uint64_t sars_counter = 0;
    take(&sars_counter, 8);
    uint8_t has_last = 0;
    take(&has_last, 1);
    if (has_last > 1) return false;
    uint8_t sars_last[kDigestSize];
    take(sars_last, kDigestSize);

    Art art;
    take(&art.counter, 4);
    take(art.manifest, kDigestSize);
    uint8_t has_sleep = 0, has_restore = 0;
    take(&has_sleep, 1);
    if (has_sleep > 1) return false;
    art.has_sleep = has_sleep != 0;
    take(art.sleep, kDigestSize);
    take(&has_restore, 1);
    if (has_restore > 1) return false;
    art.has_restore = has_restore != 0;
    take(art.restore_nonce, kDigestSize);

    uint32_t mask = 0;
    take(&mask, 4);
    if (mask & ~((1u << kXartMaxEntries) - 1u)) return false;
    XartEntry tmp[kXartMaxEntries]{};
    for (size_t i = 0; i < kXartMaxEntries; ++i) {
      XartEntry& e = tmp[i];
      uint8_t name_len = 0;
      take(&name_len, 1);
      take(e.name, kXartMaxName);
      uint32_t plain_len = 0, sealed_len = 0;
      take(&plain_len, 4);
      take(&sealed_len, 4);
      take(e.sealed, kXartMaxData + kSealedOverhead);
      const bool used = ((mask >> i) & 1u) != 0;
      if (!used) {
        if (name_len != 0 || plain_len != 0 || sealed_len != 0) return false;
        continue;
      }
      if (name_len == 0 || name_len > kXartMaxName) return false;
      if (plain_len > kXartMaxData || sealed_len < kSealedOverhead ||
          sealed_len > kXartMaxData + kSealedOverhead)
        return false;
      e.used = true;
      e.name_len = name_len;
      e.plain_len = plain_len;
      e.sealed_len = sealed_len;
    }
    uint8_t tombstones[kMaxTombstones][kKeyIdSize]{};
    uint32_t tcount = 0;
    uint32_t akpu_epoch = 0;
    if (version >= 3) {
      take(&tcount, 4);
      if (tcount > kMaxTombstones) return false;
      for (size_t i = 0; i < kMaxTombstones; ++i) take(tombstones[i], kKeyIdSize);
      for (size_t i = 0; i < kMaxTombstones; ++i) {
        bool nonzero = false;
        for (size_t j = 0; j < kKeyIdSize; ++j) nonzero = nonzero || tombstones[i][j] != 0;
        // 已占用槽必须是合法（非零）key id，未占用槽必须全零，拒绝夹带数据。
        if (i < tcount ? !nonzero : nonzero) return false;
      }
      if (version >= 4) take(&akpu_epoch, 4);
    } else if (version == 2) {
      KeyRecord keys[kMaxKeyRecords]{};
      for (size_t i = 0; i < kMaxKeyRecords; ++i) {
        take(keys[i].id, kKeyIdSize);
        take(&keys[i].state, 1);
        if (keys[i].state > 2) return false;
        if (keys[i].state == 0) {
          for (size_t j = 0; j < kKeyIdSize; ++j)
            if (keys[i].id[j] != 0) return false;  // 空槽必须全零，拒绝夹带数据
        }
        if (keys[i].state == 2) {  // 迁移 v2 的吊销记录为墓碑
          if (tcount >= kMaxTombstones) return false;
          memcpy(tombstones[tcount++], keys[i].id, kKeyIdSize);
        }
      }
    }
    if (o != p.size()) return false;

    // 全部校验通过后才整体替换，失败不污染当前状态；恢复本身不算一次新的状态变更。
    sars_counter_ = sars_counter;
    sars_has_last_ = has_last != 0;
    memcpy(sars_last_, sars_last, kDigestSize);
    art_seen_ = art;
    for (size_t i = 0; i < kXartMaxEntries; ++i) xart_[i] = tmp[i];
    memcpy(tombstones_, tombstones, sizeof tombstones);
    tombstone_count_ = tcount;
    akpu_epoch_ = akpu_epoch;
    state_generation_ = 0;
    return true;
  }

  // 每次可变状态推进都会递增，供内核侧判断是否需要落盘。
  uint64_t state_generation() const { return state_generation_; }

  // akpu 保护类密钥代次：删除设备密码时递增，旧密文随之永久不可解封。
  uint32_t akpu_epoch() const { return akpu_epoch_; }

 private:
  // 把保护类映射为当前代次下的实际密钥域：akpu 类在代次变化后派生密钥/流种子不同，
  // 旧密文在 unseal 的 magic/class/MAC 校验处失败；代次为 0 时与原格式完全一致。
  uint32_t effective_class(uint32_t key_class) const {
    if ((key_class & 0x1fu) == kClassWhenPasscodeSet && akpu_epoch_)
      return key_class ^ (akpu_epoch_ * 0x9e3779b9u);
    return key_class;
  }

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

  // arts 端点：读取当前防重放票据 / 提交递增票据（解码、manifest 绑定与防重放由 ART 层校验）。
  int32_t arts(uint8_t op, const uint8_t* in, size_t in_len, std::vector<uint8_t>& out) {
    switch (op) {
      case kArtsGet:
        art_encode(root_, art_current_, out);
        return kOk;
      case kArtsAccept: {
        if (!in || !in_len) return kBadArgument;
        Art presented;
        const int32_t r = art_decode(root_, in, in_len, presented);
        if (r != kOk) return r;
        if (!art_accept(presented, art_current_.manifest)) return kBadArgument;
        art_install(presented);  // 已接受的票据成为新的当前票据
        ++state_generation_;
        return kOk;
      }
      default:
        return kBadArgument;
    }
  }

  // sbio 端点：没有生物传感器。状态查询回 8 字节状态（enrolled=0, lockout=0），
  // 校验恒失败（调用方回退密码），录入被拒绝。
  int32_t sbio(uint8_t op, const uint8_t* in, size_t in_len, std::vector<uint8_t>& out) {
    (void)in; (void)in_len;
    switch (op) {
      case kSbioGetState: {
        uint32_t state[2] = {0, 0};  // enrolled, lockout
        out.resize(8);
        memcpy(out.data(), state, 8);
        return kOk;
      }
      case kSbioVerify:
        return kAuthFailed;
      case kSbioEnroll:
        return kBadArgument;
      default:
        return kBadArgument;
    }
  }

  // sars 端点：单调防重放计数器与摘要去重。
  //   GET     -> 8 字节计数器（小端）
  //   ADVANCE -> 输入 20 字节摘要；与上一次相同则拒绝（重放），否则计数 +1 并返回新计数
  int32_t sars(uint8_t op, const uint8_t* in, size_t in_len, std::vector<uint8_t>& out) {
    if (op == kSarsGet) {
      out.resize(8);
      memcpy(out.data(), &sars_counter_, 8);
      return kOk;
    }
    if (op == kSarsAdvance) {
      if (!in || in_len != kDigestSize) return kBadArgument;
      if (sars_has_last_ && memcmp(sars_last_, in, kDigestSize) == 0) return kBadArgument;
      memcpy(sars_last_, in, kDigestSize);
      sars_has_last_ = true;
      ++sars_counter_;
      ++state_generation_;
      out.resize(8);
      memcpy(out.data(), &sars_counter_, 8);
      return kOk;
    }
    return kBadArgument;
  }

  // xart 端点：按名字存取受设备根封装的小块数据。
  // 线格式：[u8 name_len][name][data...]；名字 1..32 字节，数据上限 256 字节。
  int32_t xart(uint8_t op, const uint8_t* in, size_t in_len, std::vector<uint8_t>& out) {
    if (op == kXartList) {
      out.clear();
      uint8_t n = 0;
      for (const auto& e : xart_) if (e.used) ++n;
      out.push_back(n);
      for (const auto& e : xart_) {
        if (!e.used) continue;
        out.push_back(static_cast<uint8_t>(e.name_len));
        out.insert(out.end(), e.name, e.name + e.name_len);
        const uint8_t l = static_cast<uint8_t>(e.plain_len);
        out.push_back(l);
      }
      return kOk;
    }
    if (!in || in_len < 2) return kBadArgument;
    const size_t name_len = in[0];
    if (name_len == 0 || name_len > kXartMaxName || in_len < 1 + name_len) return kBadArgument;
    const uint8_t* name = in + 1;
    const uint8_t* data = in + 1 + name_len;
    const size_t data_len = in_len - 1 - name_len;
    int idx = -1;
    for (size_t i = 0; i < kXartMaxEntries; ++i) {
      if (xart_[i].used && xart_[i].name_len == name_len &&
          memcmp(xart_[i].name, name, name_len) == 0) { idx = static_cast<int>(i); break; }
    }
    if (op == kXartGet) {
      if (idx < 0) return kBadArgument;
      const XartEntry& e = xart_[idx];
      const uint32_t cls = xart_name_class(e.name, e.name_len);
      return unseal(root_, cls, e.sealed, e.sealed_len, out);
    }
    if (op == kXartSet) {
      if (data_len > kXartMaxData) return kBadArgument;
      if (idx < 0) {
        for (size_t i = 0; i < kXartMaxEntries; ++i) {
          if (!xart_[i].used) { idx = static_cast<int>(i); break; }
        }
        if (idx < 0) return kNoResources;
      }
      XartEntry& e = xart_[idx];
      const uint32_t cls = xart_name_class(name, name_len);
      std::vector<uint8_t> sealed;
      seal(root_, cls, data, data_len, rng_, sealed);
      if (sealed.size() > sizeof e.sealed) return kNoResources;
      e.used = true;
      e.name_len = name_len;
      memset(e.name, 0, sizeof e.name);
      memcpy(e.name, name, name_len);
      e.plain_len = data_len;
      e.sealed_len = sealed.size();
      memcpy(e.sealed, sealed.data(), sealed.size());
      ++state_generation_;
      out.clear();
      return kOk;
    }
    if (op == kXartDelete) {
      if (idx < 0) return kBadArgument;
      xart_[idx] = XartEntry{};
      ++state_generation_;
      out.clear();
      return kOk;
    }
    return kBadArgument;
  }

  static uint32_t xart_name_class(const uint8_t* name, size_t len) {
    uint32_t h = 2166136261u;  // FNV-1a：名字绑定到封包的 key class，防止换名解封
    for (size_t i = 0; i < len; ++i) { h ^= name[i]; h *= 16777619u; }
    return h;
  }

  // ref-key 吊销墓碑环操作：未吊销的 key id 一律放行（旧版兼容密钥同样如此），
  // 已吊销的 key id 不可重新登记、不可再用于加解密。只持久化最近的墓碑而不是所有
  // 有效 key：有效的 ref-key 本身就靠随机 key id + 设备根认证，SEP 不必为每个钥匙串
  // 项占一个表项，因此长期创建/删除不会把表占满导致后续 key 创建失败；墓碑环满时
  // 淘汰最旧的墓碑（key id 是 128 位随机值，旧墓碑被淘汰后也无法被重新构造出来）。
  int32_t key_op(uint8_t op, const uint8_t* id) {
    int found = -1;
    for (uint32_t i = 0; i < tombstone_count_; ++i) {
      if (memcmp(tombstones_[i], id, kKeyIdSize) == 0) {
        found = static_cast<int>(i);
        break;
      }
    }
    if (op == kSksKeyCheck) return found >= 0 ? kNotFound : kOk;
    if (op == kSksKeyRegister) return found >= 0 ? kNotFound : kOk;
    // kSksKeyRevoke
    if (found >= 0) return kNotFound;
    bool nonzero = false;
    for (size_t i = 0; i < kKeyIdSize; ++i) nonzero = nonzero || id[i] != 0;
    if (!nonzero) return kBadArgument;  // 全零不是合法 key id，也不能写入墓碑槽
    if (tombstone_count_ >= kMaxTombstones) {
      memmove(tombstones_[0], tombstones_[1], (kMaxTombstones - 1) * kKeyIdSize);
      tombstone_count_ = static_cast<uint32_t>(kMaxTombstones - 1);
    }
    memcpy(tombstones_[tombstone_count_], id, kKeyIdSize);
    ++tombstone_count_;
    ++state_generation_;
    return kOk;
  }

  // sks 端点：按保护类做带认证的密钥封装/解封，复用设备根与 Enclave TRNG；
  // 同时维护 ref-key 有效/吊销登记表，删除后旧 blob 与旧密文在重启后依然不可用。
  int32_t sks(uint8_t op, const uint8_t* in, size_t in_len, std::vector<uint8_t>& out) {
    if (op == kSksKeyRegister || op == kSksKeyRevoke || op == kSksKeyCheck) {
      if (!in || in_len != kKeyIdSize) return kBadArgument;
      return key_op(op, in);
    }
    if (op == kSksRetireClassKey) {
      // 销毁 akpu 保护类密钥：递增代次使旧密文永久不可解封（密码删除时由内核触发）。
      if (!in || in_len != 4) return kBadArgument;
      uint32_t cls = 0;
      memcpy(&cls, in, 4);
      if ((cls & 0x1fu) != kClassWhenPasscodeSet) return kBadArgument;
      if (akpu_epoch_ == 0xffffffffu) return kNoResources;
      ++akpu_epoch_;
      ++state_generation_;
      out.clear();
      return kOk;
    }
    if (!in || in_len < 4) return kBadArgument;
    uint32_t key_class = 0;
    memcpy(&key_class, in, 4);
    const uint8_t* body = in + 4;
    const size_t body_len = in_len - 4;
    const uint32_t eff_class = effective_class(key_class);
    if (op == kSksWrap) {
      seal(root_, eff_class, body, body_len, rng_, out);
      return kOk;
    }
    if (op == kSksUnwrap) {
      return unseal(root_, eff_class, body, body_len, out);
    }
    return kBadArgument;
  }

  // scrd 端点：ACM 凭证上下文的创建、写入、读取与删除（类型/长度校验由 CredentialVault 负责）。
  int32_t scrd(uint8_t op, const uint8_t* in, size_t in_len, std::vector<uint8_t>& out) {
    switch (op) {
      case kScrdCreate: {
        uint8_t id[kCredentialIdSize];
        const int32_t r = vault_.create(rng_, id);
        if (r != kOk) return r;
        out.assign(id, id + sizeof id);
        return kOk;
      }
      case kScrdSet: {
        if (!in || in_len < kCredentialIdSize + 4) return kBadArgument;
        uint32_t type = 0;
        memcpy(&type, in + kCredentialIdSize, 4);
        const uint8_t* data = in + kCredentialIdSize + 4;
        const size_t len = in_len - kCredentialIdSize - 4;
        return vault_.set(in, type, data, len) ? kOk : kBadArgument;
      }
      case kScrdGet: {
        if (!in || in_len < kCredentialIdSize + 4) return kBadArgument;
        uint32_t type = 0;
        memcpy(&type, in + kCredentialIdSize, 4);
        size_t len = 0;
        uint8_t buf[kCredentialMaxBytes];
        if (!vault_.get(in, type, buf, sizeof buf, len)) return kBadArgument;
        out.assign(buf, buf + len);
        return kOk;
      }
      case kScrdDelete: {
        if (!in || in_len < kCredentialIdSize) return kBadArgument;
        return vault_.remove(in) ? kOk : kBadArgument;
      }
      case kScrdExists: {
        if (!in || in_len < kCredentialIdSize) return kBadArgument;
        return vault_.exists(in) ? kOk : kNotFound;
      }
      case kScrdClearData: {
        if (!in || in_len < kCredentialIdSize + 4) return kBadArgument;
        uint32_t type = 0;
        memcpy(&type, in + kCredentialIdSize, 4);
        if (!vault_.exists(in)) return kNotFound;
        vault_.clear_data(in, type);
        return kOk;
      }
      case kScrdCount: {
        const uint32_t n = static_cast<uint32_t>(vault_.count());
        out.resize(4);
        memcpy(out.data(), &n, 4);
        return kOk;
      }
      case kScrdEnvSet: {
        if (!in || in_len < 4) return kBadArgument;
        uint32_t var_id = 0;
        memcpy(&var_id, in, 4);
        return vault_.env_set(var_id, in + 4, in_len - 4) ? kOk : kBadArgument;
      }
      case kScrdEnvGet: {
        if (!in || in_len < 4) return kBadArgument;
        uint32_t var_id = 0;
        memcpy(&var_id, in, 4);
        uint8_t buf[64];
        size_t n = 0;
        if (!vault_.env_get(var_id, buf, sizeof buf, n)) return kBadArgument;
        out.assign(buf, buf + n);
        return kOk;
      }
      case kScrdPasscodeGet: {
        if (!in || in_len < kCredentialIdSize) return kBadArgument;
        uint8_t buf[kCredentialMaxBytes];
        size_t n = 0;
        if (!vault_.get_passcode(in, buf, sizeof buf, n)) return kNotFound;
        out.assign(buf, buf + n);
        return kOk;
      }
      case kScrdIsVerified: {
        if (!in || in_len < kCredentialIdSize + 8) return kBadArgument;
        uint64_t now = 0;
        memcpy(&now, in + kCredentialIdSize, 8);
        out.assign(1, vault_.is_verified(in, now) ? 1 : 0);
        return kOk;
      }
      case kScrdMarkVerified: {
        if (!in || in_len < kCredentialIdSize + 16) return kBadArgument;
        uint64_t now = 0, ttl = 0;
        memcpy(&now, in + kCredentialIdSize, 8);
        memcpy(&ttl, in + kCredentialIdSize + 8, 8);
        vault_.mark_verified(in, now, ttl);
        return kOk;
      }
      case kScrdClearVerified: {
        vault_.clear_verified();
        out.clear();
        return kOk;
      }
      default:
        return kBadArgument;
    }
  }

  RootKeys root_;
  Drbg rng_;
  Nonces nonces_;
  CredentialVault vault_;
  Art art_current_{};  // 当前装载的 ART（由固件加载路径安装）
  Art art_seen_{};     // 已接受的最高票据（防重放水位）
  uint64_t sars_counter_ = 0;  // sars 防重放代次
  uint8_t sars_last_[kDigestSize]{};  // 上一次消费的摘要
  bool sars_has_last_ = false;
  struct XartEntry {
    bool used = false;
    uint8_t name[kXartMaxName]{};
    size_t name_len = 0;
    size_t plain_len = 0;
    size_t sealed_len = 0;
    uint8_t sealed[kXartMaxData + kSealedOverhead]{};
  };
  XartEntry xart_[kXartMaxEntries]{};
  uint8_t tombstones_[kMaxTombstones][kKeyIdSize]{};  // 最近吊销的 key id，按时间从旧到新
  uint32_t tombstone_count_ = 0;
  uint32_t akpu_epoch_ = 0;  // akpu 保护类密钥代次（删除密码时递增）
  uint64_t state_generation_ = 0;  // sars/arts/xart/ref-key 墓碑环/akpu 代次状态版本号，用于触发落盘
};

// ---- AppleKeyStore keybag 状态机（可单测）----------------------------------------------------
// 语义来自 UniXNU/AppleKeyStoreState 与公开 iOS 资料。本环境是「无密码、已从启动解锁」的设备：
//   selector 0 握手成功无输出；selector 14 返回系统 keybag handle 0；
//   selector 7 返回锁定状态位（bit2=unlocked since boot，bit1=no passcode）；
//   selector 17/35 返回 DER SET{ SEQ{ UTF8 key, INTEGER value }... }，ss=4、sls=3(no passcode)；
//   selector 8/32 lock、9 unlock：无密码设备不设真实口令，锁屏 latch 只做参数校验并成功返回。
// 句柄语义：0..-3 设备键袋；< -3 为 per-user 用户键袋。公开的 Apple 平台安全指南说明：
// 单用户配置（iPhone / iPad 默认）下设备键袋与用户键袋是同一份，均受用户密码保护。
// 因此这里的 per-user 句柄别名同一份 Keybag 状态，而不是另建独立副本或返回 NotFound。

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

// 设备状态字典的解码结果：与 encode_device_state 的十个字段一一对应。
struct DeviceState {
  uint32_t ss = 0, sls = 0, sb = 0, sfa = 0, sgs = 0;
  uint32_t sas = 0, sgpe = 0, srcd = 0, sms = 0, bh = 0;
};

// 编码完整 10 字段 DER 字典，使用调用方给定的字段值（有密码设备的 ss/sls/sfa/sb 随状态变化）。
inline size_t encode_device_state_full(uint8_t* out, size_t cap, const DeviceState& state) {
  struct Entry { const char* key; uint32_t value; };
  const Entry entries[] = {
      {"ss", state.ss}, {"sls", state.sls}, {"sb", state.sb}, {"sfa", state.sfa},
      {"sgs", state.sgs}, {"sas", state.sas}, {"sgpe", state.sgpe}, {"srcd", state.srcd},
      {"sms", state.sms}, {"bh", state.bh},
  };
  size_t n = 0;
  auto put = [&](uint8_t b) { if (n < cap) out[n++] = b; };
  size_t total = 0;
  for (const auto& e : entries) total += 4 + strlen(e.key) + 3;
  put(0x31);  // SET
  if (total < 0x80) put(static_cast<uint8_t>(total));
  else { put(0x81); put(static_cast<uint8_t>(total)); }
  for (const auto& e : entries) {
    const size_t kl = strlen(e.key);
    put(0x30); put(static_cast<uint8_t>(4 + kl + 1));  // SEQUENCE: utf8(2+kl) + int(2+1)
    put(0x0c); put(static_cast<uint8_t>(kl));
    for (size_t i = 0; i < kl; ++i) put(static_cast<uint8_t>(e.key[i]));
    put(0x02); put(1);
    put(static_cast<uint8_t>(e.value > 0x7f ? 0 : e.value));  // 本模型值均在 0..0x7f
  }
  return n;
}

// 兼容旧调用：ss 固定 4，仅指定 sls（无密码设备 sls=3 的既有输出字节保持不变）。
inline size_t encode_device_state(uint8_t* out, size_t cap, uint32_t sls) {
  DeviceState state;
  state.ss = 4;
  state.sls = sls;
  return encode_device_state_full(out, cap, state);
}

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
  bool passcode_set() const { return passcode_set_; }
  bool locked() const { return locked_; }
  bool unlocked_since_boot() const { return unlocked_since_boot_; }
  uint32_t failed_attempts() const { return failed_attempts_; }
  uint32_t backoff_seconds(uint64_t now) const {
    return lockout_until_ > now ? static_cast<uint32_t>(lockout_until_ - now) : 0;
  }

  // 设备状态字典字段：ss（安全状态标志）与 sls（锁定状态）。
  // 无密码：ss=4, sls=3（沿用已验证的无密码判定）；有密码：未认证 ss=1/sls=1、
  // 解锁后 ss=4/sls=0、再次锁定 ss=5/sls=1（与公开 keybag 状态 ABI 一致）。
  uint32_t state_ss() const {
    if (!passcode_set_) return 4;
    if (!unlocked_since_boot_) return 1;
    return locked_ ? 5 : 4;
  }
  uint32_t device_state_sls() const {
    if (!passcode_set_) return 3;
    return locked_ ? 1 : 0;
  }
  // selector 7 的锁状态位：bit0 已锁定，bit1 未设密码，bit2 本次启动后解锁过。
  uint64_t lock_state() const {
    if (!passcode_set_) return 2 | 4;
    uint64_t s = 0;
    if (locked_) s |= 1;
    if (unlocked_since_boot_) s |= 4;
    return s;
  }

  // selector 15 change-secret：首次设置、修改（验证旧密码）或删除（new_len == 0）。
  // salt_override 仅用于主机测试注入固定盐；正常路径从系统随机源取盐。
  int32_t set_passcode(const RootKeys& root, const uint8_t* old_pwd, size_t old_len,
                       const uint8_t* new_pwd, size_t new_len, uint64_t now,
                       const uint8_t* salt_override = nullptr) {
    if (passcode_set_) {
      if (const int32_t r = verify_secret(root, old_pwd, old_len, now, false)) return r;
    } else if (old_len) {
      return kAuthFailed;  // 无密码设备不应携带旧密码
    }
    if (new_len > kMaxPasscode) return kBadArgument;
    if (new_len == 0) {
      // 删除密码：清空校验器与盐，回到无密码（始终解锁）状态。
      passcode_set_ = false;
      locked_ = false;
      unlocked_since_boot_ = true;
      memset(salt_, 0, sizeof salt_);
      memset(verifier_, 0, sizeof verifier_);
      rounds_ = kPasscodeRounds;
      kdf_ = kKdfPbkdf2;
      failed_attempts_ = 0;
      lockout_until_ = 0;
      return kOk;
    }
    uint8_t salt[kPasscodeSaltSize];
    if (salt_override) {
      memcpy(salt, salt_override, sizeof salt);
    } else if (!system_random(salt, sizeof salt)) {
      return kNoResources;
    }
    uint8_t verifier[kKeySize];
    passcode_derive_v2(root, salt, new_pwd, new_len, verifier, kPasscodeRounds);
    const bool was_set = passcode_set_;
    memcpy(salt_, salt, sizeof salt_);
    memcpy(verifier_, verifier, sizeof verifier_);
    rounds_ = kPasscodeRounds;
    kdf_ = kKdfPbkdf2;
    passcode_set_ = true;
    if (!was_set) {
      // 从无密码设备首次设置：设备仍处于使用中，保持解锁并记为本次启动已解锁。
      locked_ = false;
      unlocked_since_boot_ = true;
    }
    failed_attempts_ = 0;
    lockout_until_ = 0;
    return kOk;
  }

  // selector 9：解锁并进入本次启动已解锁状态；无密码设备始终成功。
  int32_t unlock(const RootKeys& root, const uint8_t* pwd, size_t len, uint64_t now) {
    return verify_secret(root, pwd, len, now, true);
  }

  // selector 42 kAKSVerifyPassword：只校验密码，不改变解锁状态（成功同样清除失败计数）。
  int32_t verify(const RootKeys& root, const uint8_t* pwd, size_t len, uint64_t now) {
    return verify_secret(root, pwd, len, now, false);
  }

  // selector 8/32：无密码设备只记录 latch；有密码设备进入已锁定状态。
  // 单用户设备上 per-user 句柄与设备键袋是同一份，因此不按句柄拒绝。
  int32_t lock(uint64_t /*handle*/) {
    locked_ = true;
    return kOk;
  }

  // ---- 持久化（写入 guest 数据卷，重启后密码与退避仍然生效） --------------------------------
  // 104 字节记录（IDKBAG02）：magic(8) + failed_attempts(4) + flags(1) + reserved(1)
  // + kdf(1) + reserved(1) + salt(16) + verifier(32) + lockout_remaining(4) + rounds(4)
  // + tag(32)。kdf=0 为旧迭代 HMAC-SHA256 校验器，kdf=1 为标准 PBKDF2-HMAC-SHA256。
  // 只用设备根派生的 HMAC 密钥认证，不保存明文密码；换设备/改身份后 tag 校验失败，
  // 记录被拒（与真机换机后密码不可复用的语义一致）。为兼容已有设备上的旧数据卷，
  // restore 仍接受 96 字节旧记录（IDKBAG01，1024 轮、无退避字段）。
  static constexpr size_t kPersistSize = 104;
  static constexpr size_t kLegacyPersistSize = 96;
  static constexpr size_t kLegacyTagOffset = 64;

  void persist(const RootKeys& root, uint64_t now, uint8_t out[kPersistSize]) const {
    memset(out, 0, kPersistSize);
    memcpy(out, "IDKBAG02", 8);
    for (int i = 0; i < 4; ++i)
      out[8 + i] = static_cast<uint8_t>((failed_attempts_ >> (8 * i)) & 0xff);
    out[12] = passcode_set_ ? 1 : 0;
    out[13] = passcode_set_ ? static_cast<uint8_t>(kdf_) : 0;
    if (passcode_set_) {
      memcpy(out + 16, salt_, kPasscodeSaltSize);
      memcpy(out + 32, verifier_, kKeySize);
    }
    // 剩余退避秒数随记录落盘：重启后仍须走完退避，不能靠重启绕过密码超时。
    uint64_t remaining = lockout_until_ > now ? lockout_until_ - now : 0;
    if (remaining > 0xffffffffu) remaining = 0xffffffffu;
    if (remaining > kMaxStoredBackoff) remaining = kMaxStoredBackoff;
    const uint32_t rem32 = static_cast<uint32_t>(remaining);
    const uint32_t rounds = passcode_set_ ? rounds_ : kPasscodeRounds;
    for (int i = 0; i < 4; ++i) {
      out[64 + i] = static_cast<uint8_t>((rem32 >> (8 * i)) & 0xff);
      out[68 + i] = static_cast<uint8_t>((rounds >> (8 * i)) & 0xff);
    }
    uint8_t key[kKeySize];
    static constexpr char kLabel[] = "idroid-sep-keybag-store-v1";
    hmac_sha256(root.uid.data(), kKeySize, reinterpret_cast<const uint8_t*>(kLabel),
                sizeof kLabel - 1, key);
    hmac_sha256(key, kKeySize, out, 72, out + 72);
  }

  // 返回 true 表示记录合法并已整体替换当前状态；失败时保持原状态不变。
  // now 为恢复时刻的单调秒数：记录中的剩余退避据此换算为新的退避截止时间。
  bool restore(const RootKeys& root, const uint8_t* in, size_t len, uint64_t now = 0) {
    if (!in) return false;
    bool v2 = false;
    if (len == kPersistSize && memcmp(in, "IDKBAG02", 8) == 0) {
      v2 = true;
    } else if (len == kLegacyPersistSize && memcmp(in, "IDKBAG01", 8) == 0) {
      v2 = false;
    } else {
      return false;
    }
    const size_t tag_off = v2 ? 72 : kLegacyTagOffset;
    uint8_t key[kKeySize], tag[kKeySize];
    static constexpr char kLabel[] = "idroid-sep-keybag-store-v1";
    hmac_sha256(root.uid.data(), kKeySize, reinterpret_cast<const uint8_t*>(kLabel),
                sizeof kLabel - 1, key);
    hmac_sha256(key, kKeySize, in, tag_off, tag);
    if (!ct_equal(tag, in + tag_off, kKeySize)) return false;
    if (in[12] & ~static_cast<uint8_t>(1)) return false;
    if (in[14] || in[15]) return false;
    if (v2 ? in[13] > kKdfPbkdf2 : in[13] != 0) return false;  // v1 记录没有 KDF 字段
    uint32_t failed = 0, remaining = 0, rounds = 0;
    for (int i = 0; i < 4; ++i) {
      failed |= static_cast<uint32_t>(in[8 + i]) << (8 * i);
      if (v2) {
        remaining |= static_cast<uint32_t>(in[64 + i]) << (8 * i);
        rounds |= static_cast<uint32_t>(in[68 + i]) << (8 * i);
      }
    }
    if (failed > kMaxPasscodeAttempts) failed = kMaxPasscodeAttempts;
    if (v2) {
      if (rounds == 0 || rounds > kMaxPasscodeRounds) return false;
      if (remaining > kMaxStoredBackoff) return false;
    } else {
      rounds = kLegacyPasscodeRounds;
    }
    const bool has = (in[12] & 1) != 0;
    passcode_set_ = has;
    kdf_ = has ? (v2 ? in[13] : 0) : 0;
    // 重启后的语义：有密码设备处于锁定、本次启动尚未解锁；无密码设备始终开放。
    locked_ = has;
    unlocked_since_boot_ = !has;
    memset(salt_, 0, sizeof salt_);
    memset(verifier_, 0, sizeof verifier_);
    if (has) {
      memcpy(salt_, in + 16, kPasscodeSaltSize);
      memcpy(verifier_, in + 32, kKeySize);
    }
    rounds_ = has ? rounds : kPasscodeRounds;
    failed_attempts_ = failed;
    lockout_until_ = (has && remaining) ? now + remaining : 0;
    return true;
  }

 private:
  int32_t verify_secret(const RootKeys& root, const uint8_t* pwd, size_t len, uint64_t now,
                        bool unlock_on_success) {
    if (!passcode_set_) {
      if (unlock_on_success) {
        locked_ = false;
        unlocked_since_boot_ = true;
      }
      return kOk;  // 无密码设备接受任意输入，保持既有语义
    }
    if (len > kMaxPasscode) return kBadArgument;
    if (lockout_until_ > now) return kAuthFailed;
    if (lockout_until_ && now >= lockout_until_) {
      // 退避到期：只解除时间锁，失败计数保留，下一次失败继续沿阶梯升档。
      lockout_until_ = 0;
    }
    uint8_t candidate[kKeySize];
    if (kdf_ == kKdfPbkdf2)
      passcode_derive_v2(root, salt_, pwd, len, candidate, rounds_);
    else
      passcode_derive(root, salt_, pwd, len, candidate, rounds_);
    if (!ct_equal(candidate, verifier_, kKeySize)) {
      record_failure(now);
      return kAuthFailed;
    }
    failed_attempts_ = 0;
    lockout_until_ = 0;
    if (unlock_on_success) {
      locked_ = false;
      unlocked_since_boot_ = true;
    }
    return kOk;
  }

  void record_failure(uint64_t now) {
    locked_ = true;  // 校验失败立即视为未解锁
    if (failed_attempts_ < kMaxPasscodeAttempts) ++failed_attempts_;
    const uint64_t backoff = passcode_backoff_seconds(failed_attempts_);
    if (backoff) lockout_until_ = now + backoff;
  }

  static constexpr uint8_t kKdfLegacyHmac = 0;
  static constexpr uint8_t kKdfPbkdf2 = 1;

  bool passcode_set_ = false;
  bool locked_ = false;
  bool unlocked_since_boot_ = false;
  uint8_t kdf_ = kKdfPbkdf2;
  uint8_t salt_[kPasscodeSaltSize] = {};
  uint8_t verifier_[kKeySize] = {};
  uint32_t rounds_ = kPasscodeRounds;
  uint32_t failed_attempts_ = 0;
  uint64_t lockout_until_ = 0;
};

}  // namespace idroid::sep
