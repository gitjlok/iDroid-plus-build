// SPDX-License-Identifier: GPL-3.0-or-later

// 软件 SEP 核心（kernel/sep.h）的主机测试：设备根密钥派生的稳定性与域分隔、
// HMAC-SHA256、CTR-DRBG 的确定性与流式一致性、nonce 生命周期、带认证密钥封装的
// 往返 / 篡改检测 / 跨保护类隔离。
//   scripts/test-host.sh
#include <cstdio>
#include <cstring>
#include <vector>

#include "../../kernel/sep.h"

static int failures;

static void check(bool ok, const char* what) {
  printf("%s %s\n", ok ? "ok" : "FAIL", what);
  if (!ok) ++failures;
}

namespace {

using namespace idroid::sep;

void fixed_seed(uint8_t seed[kKeySize]) {
  for (size_t i = 0; i < kKeySize; ++i) seed[i] = static_cast<uint8_t>(0x31 + i);
}

}  // namespace

int main() {
  // HMAC 与已知 SHA-256 空串摘要的一致性（RFC 4231 风格自检：空密钥空数据的 HMAC）。
  {
    uint8_t mac[kKeySize];
    hmac_sha256(nullptr, 0, nullptr, 0, mac);
    // 空密钥空数据的 HMAC-SHA256 = SHA256(opad64 || SHA256(ipad64))。
    uint8_t expect[kKeySize];
    uint8_t inner[kKeySize], buf[96];
    memset(buf, 0x36, 64);
    Sha(buf, 64, inner);
    memset(buf, 0x5c, 64);
    memcpy(buf + 64, inner, 32);
    Sha(buf, 96, expect);
    check(memcmp(mac, expect, kKeySize) == 0, "HMAC-SHA256 空输入符合定义");
  }

  // 设备根密钥：同种子稳定、不同种子不同、UID/GID 域分隔。
  {
    uint8_t a[kKeySize], b[kKeySize];
    fixed_seed(a);
    memcpy(b, a, kKeySize);
    b[0] ^= 1;
    RootKeys ra, ra2, rb;
    derive_root(a, ra);
    derive_root(a, ra2);
    derive_root(b, rb);
    check(ra.uid == ra2.uid && ra.gid == ra2.gid, "相同设备种子派生稳定");
    check(ra.uid != rb.uid && ra.gid != rb.gid, "不同设备种子派生不同");
    check(ra.uid != ra.gid, "UID 与 GID 域分隔不重合");
    check(ra.uid.size() == kKeySize && ra.gid.size() == kKeySize, "根密钥长度正确");
  }

  // 身份派生：不同字段组合产生不同种子，字段含 NUL 边界不产生歧义。
  {
    uint8_t s1[kKeySize], s2[kKeySize], s3[kKeySize];
    seed_from_identity("iPhone15,2", "t8110", "0001", s1);
    seed_from_identity("iPhone15,2", "t8110", "0002", s2);
    seed_from_identity("iPhone15,2t8110", "0001", nullptr, s3);
    check(memcmp(s1, s2, kKeySize) != 0, "不同序列号产生不同种子");
    check(memcmp(s1, s3, kKeySize) != 0, "字段分隔避免拼接歧义");
  }

  // CTR-DRBG：同种子确定性、流式输出与一次性输出一致、不同种子不同。
  {
    uint8_t seed[kKeySize];
    fixed_seed(seed);
    Drbg d1, d2, d3;
    uint8_t other[kKeySize];
    memcpy(other, seed, kKeySize);
    other[0] ^= 0xff;
    d1.reseed(seed, kKeySize);
    d2.reseed(seed, kKeySize);
    d3.reseed(other, kKeySize);  // 不同种子
    uint8_t a[100], b[100], c[100];
    d1.generate(a, sizeof a);
    d2.generate(b, sizeof b);
    d3.generate(c, sizeof c);
    check(memcmp(a, b, sizeof a) == 0, "相同种子 DRBG 输出确定");
    check(memcmp(a, c, sizeof c) != 0, "不同种子 DRBG 输出不同");
    // 流式（分段）输出与一次性输出一致：用新的同种子实例分段取同样长度。
    Drbg d4;
    d4.reseed(seed, kKeySize);
    uint8_t head[40], tail[60], split[100];
    d4.generate(head, sizeof head);
    d4.generate(tail, sizeof tail);
    memcpy(split, head, sizeof head);
    memcpy(split + 40, tail, sizeof tail);
    check(memcmp(a, split, sizeof a) == 0, "DRBG 流式输出与一次性输出一致");
  }

  // nonce 状态机：getOrGenerate 复用、generate 更新、invalidate 后不可读、commit 摘要正确。
  {
    uint8_t seed[kKeySize];
    fixed_seed(seed);
    Drbg rng;
    rng.reseed(seed, kKeySize);
    Nonces n;
    uint8_t first[kNonceSize], again[kNonceSize], fresh[kNonceSize], got[kNonceSize];
    check(!n.get(got), "未生成时读取 nonce 失败");
    n.get_or_generate(rng, first);
    n.get_or_generate(rng, again);
    check(memcmp(first, again, kNonceSize) == 0, "getOrGenerateNonce 复用同一 nonce");
    check(n.get(got) && memcmp(got, first, kNonceSize) == 0, "get 返回当前 nonce");
    uint8_t digest[kKeySize], expect[kKeySize];
    check(n.commit(digest), "commit 成功");
    Sha(first, kNonceSize, expect);
    check(memcmp(digest, expect, kKeySize) == 0, "commit 摘要等于 nonce 的 SHA-256");
    check(n.committed(), "commit 后状态置位");
    n.generate(rng, fresh);
    check(memcmp(fresh, first, kNonceSize) != 0 && !n.committed(), "generate 更新 nonce 并清除 commit");
    n.invalidate();
    check(!n.get(got) && !n.valid(), "invalidate 后 nonce 不可读");
  }

  // 认证封装：往返一致、跨保护类隔离、篡改检测、截断拒绝。
  {
    uint8_t seed[kKeySize];
    fixed_seed(seed);
    RootKeys root;
    derive_root(seed, root);
    Drbg rng;
    rng.reseed(seed, kKeySize);

    const uint8_t plain[] = "keychain secret material 0123456789";
    std::vector<uint8_t> blob;
    seal(root, 7, plain, sizeof plain, rng, blob);
    std::vector<uint8_t> out;
    check(unseal(root, 7, blob.data(), blob.size(), out) == kOk &&
              out.size() == sizeof plain && memcmp(out.data(), plain, sizeof plain) == 0,
          "认证封装往返恢复明文");
    check(unseal(root, 8, blob.data(), blob.size(), out) != kOk, "跨保护类解封被拒绝");

    std::vector<uint8_t> bad = blob;
    bad[kSealedHeader + 2] ^= 0x01;  // 篡改密文
    check(unseal(root, 7, bad.data(), bad.size(), out) != kOk, "密文篡改被 MAC 检出");
    bad = blob;
    bad[kSealedOverhead - 1] ^= 0x80;  // 篡改 tag
    check(unseal(root, 7, bad.data(), bad.size(), out) != kOk, "tag 篡改被检出");
    check(unseal(root, 7, blob.data(), blob.size() - 1, out) != kOk, "截断封包被拒绝");

    // 另一台设备的根密钥无法解封。
    uint8_t other[kKeySize];
    memcpy(other, seed, kKeySize);
    other[0] ^= 0xff;
    RootKeys root2;
    derive_root(other, root2);
    check(unseal(root2, 7, blob.data(), blob.size(), out) != kOk, "不同设备根密钥无法解封");
  }

  printf("SEP_TESTS_DONE failures=%d\n", failures);
  return failures ? 1 : 0;
}
