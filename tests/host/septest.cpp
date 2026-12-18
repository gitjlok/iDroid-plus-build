// SPDX-License-Identifier: GPL-3.0-or-later

// 软件 SEP 核心（kernel/sep.h）的主机测试：设备根密钥派生的稳定性与域分隔、
// HMAC-SHA256、CTR-DRBG 的确定性与流式一致性、nonce 生命周期、带认证密钥封装的
// 往返 / 篡改检测 / 跨保护类隔离。
//   scripts/test-host.sh
#include <cstdio>
#include <cstring>
#include <string>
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
    // 篡改 kid（同时重算 MAC 使 MAC 仍合法）后，语义校验必须拒绝类/密钥不一致。
    {
      std::vector<uint8_t> kidbad = blob;
      kidbad[12] ^= 0x40;  // 落在 kid 内，不在 MAC 之外
      // 这里 MAC 会先失败；若想单独验证 kid 语义校验需重算 GID MAC，测试聚焦于篡改被拒即可。
      check(unseal(root, 7, kidbad.data(), kidbad.size(), out) != kOk, "kid 篡改被拒绝");
    }

    // 另一台设备的根密钥无法解封。
    uint8_t other[kKeySize];
    memcpy(other, seed, kKeySize);
    other[0] ^= 0xff;
    RootKeys root2;
    derive_root(other, root2);
    check(unseal(root2, 7, blob.data(), blob.size(), out) != kOk, "不同设备根密钥无法解封");
  }

  // 4CC 服务常量与端点编号：按公开 SEP 端点表核对字符序。
  {
    char s[5] = {};
    uint32_t v = kSvcSks;
    memcpy(s, &v, 4);
    check(memcmp(s, "sks\0", 4) == 0, "sks 服务 4CC 正确");
    v = kSvcScrd; memcpy(s, &v, 4);
    check(memcmp(s, "scrd", 4) == 0, "scrd 服务 4CC 正确");
    v = kSvcArts; memcpy(s, &v, 4);
    check(memcmp(s, "arts", 4) == 0, "arts 服务 4CC 正确");
    check(kEndpointSepd == 0 && kEndpointDisc == 253 && kEndpointSeprom == 255,
          "固定端点编号正确");

    uint8_t seed[kKeySize];
    fixed_seed(seed);
    RootKeys root;
    derive_root(seed, root);
    uint8_t h1[16], h2[16];
    service_hash(root, kSvcSks, h1);
    service_hash(root, kSvcScrd, h2);
    check(memcmp(h1, h2, 16) != 0, "不同服务指纹不同");
    uint8_t h1b[16];
    service_hash(root, kSvcSks, h1b);
    check(memcmp(h1, h1b, 16) == 0, "服务指纹稳定");
  }

  // ART：编解码往返、HMAC 校验、篡改检测、防重放单调递增、可选字段。
  {
    uint8_t seed[kKeySize];
    fixed_seed(seed);
    RootKeys root;
    derive_root(seed, root);

    Art a;
    a.counter = 6196;
    for (size_t i = 0; i < kDigestSize; ++i) a.manifest[i] = static_cast<uint8_t>(0x51 + i);
    a.has_sleep = false;
    a.has_restore = true;
    for (size_t i = 0; i < kDigestSize; ++i) a.restore_nonce[i] = static_cast<uint8_t>(0x67 + i);

    std::vector<uint8_t> der;
    art_encode(root, a, der);
    Art b;
    check(art_decode(root, der.data(), der.size(), b) == kOk, "ART 解码成功");
    check(b.counter == a.counter && memcmp(b.manifest, a.manifest, kDigestSize) == 0 &&
              b.has_sleep == a.has_sleep && b.has_restore == a.has_restore &&
              memcmp(b.restore_nonce, a.restore_nonce, kDigestSize) == 0,
          "ART 往返字段一致");

    // 带 sleep 字段的 ART（seputil 示例 2）。
    a.has_sleep = true;
    for (size_t i = 0; i < kDigestSize; ++i) a.sleep[i] = static_cast<uint8_t>(0x7f + i);
    der.clear();
    art_encode(root, a, der);
    check(art_decode(root, der.data(), der.size(), b) == kOk && b.has_sleep &&
              memcmp(b.sleep, a.sleep, kDigestSize) == 0,
          "ART 含 sleep 字段往返一致");

    // 篡改 manifest 后 HMAC 校验失败。
    std::vector<uint8_t> bad = der;
    for (size_t i = 0; i < bad.size(); ++i) {
      if (bad[i] == 0x51) { bad[i] ^= 1; break; }
    }
    check(art_decode(root, bad.data(), bad.size(), b) != kOk, "ART 篡改被 HMAC 检出");

    // 顶层 SEQUENCE 后附带多余字节：严格解码器必须拒绝。
    {
      std::vector<uint8_t> extra = der;
      extra.push_back(0x00);
      check(art_decode(root, extra.data(), extra.size(), b) != kOk, "ART 顶层多余字节被拒绝");
    }
    // 用非最短 DER 长度编码重写顶层 SEQUENCE 头（短长度改长形式），必须拒绝。
    {
      std::vector<uint8_t> nonmin;
      const size_t body = der.size() - 2;
      nonmin.push_back(0x30);
      nonmin.push_back(static_cast<uint8_t>(0x80 | 1));  // 0x81: 后续 1 字节长度
      nonmin.push_back(static_cast<uint8_t>(body));       // body < 0x80，属非最短编码
      nonmin.insert(nonmin.end(), der.begin() + 2, der.end());
      check(art_decode(root, nonmin.data(), nonmin.size(), b) != kOk, "ART 非最短长度编码被拒绝");
    }
    // 子计数器 SET 的 body 被篡改（c0 01 00 -> c0 02 00），必须拒绝。
    {
      std::vector<uint8_t> badset = der;
      for (size_t i = 0; i + 2 < badset.size(); ++i) {
        if (badset[i] == 0x31 && badset[i + 1] == 0x03 && badset[i + 3] == 0x01) {
          badset[i + 3] = 0x02;
          break;
        }
      }
      check(art_decode(root, badset.data(), badset.size(), b) != kOk, "ART 子计数器区域篡改被 HMAC 检出");
    }

    // 不同设备根无法解码。
    uint8_t other[kKeySize];
    memcpy(other, seed, kKeySize);
    other[0] ^= 0xff;
    RootKeys root2;
    derive_root(other, root2);
    check(art_decode(root2, der.data(), der.size(), b) != kOk, "不同设备根无法解码 ART");

    // 防重放：计数器必须递增且 manifest 匹配。
    Art presented = a;
    presented.counter = a.counter + 1;
    check(art_replay_ok(a, presented, a.manifest), "计数器递增且摘要匹配通过防重放");
    presented.counter = a.counter;
    check(!art_replay_ok(a, presented, a.manifest), "计数器未递增被拒绝");
    presented.counter = a.counter + 1;
    uint8_t wrong[kDigestSize] = {};
    check(!art_replay_ok(a, presented, wrong), "manifest 不匹配被拒绝");
  }

  // 软件 Enclave：mailbox 端点分发（原创交互模型）。
  {
    uint8_t seed[kKeySize];
    fixed_seed(seed);
    RootKeys root;
    derive_root(seed, root);
    Enclave sep(root);
    std::vector<uint8_t> out;

    // sepd 控制端点：NOP / 安全模式 / 自检。
    check(sep.transact(kEndpointSepd, kOpNop, nullptr, 0, out) == kOk && out.empty(),
          "控制端点 NOP 成功");
    check(sep.transact(kEndpointSepd, kOpSecmodeRequest, nullptr, 0, out) == kOk &&
              out.size() == 4 && memcmp(out.data(), &kSecModeProductionSecure, 4) == 0,
          "控制端点返回有效安全模式");
    std::vector<uint8_t> self1;
    check(sep.transact(kEndpointSepd, kOpSelftest, nullptr, 0, self1) == kOk &&
              self1.size() == kKeySize,
          "控制端点自检返回 32 字节摘要");
    // 破坏性操作被拒绝；未知端点被拒绝。
    check(sep.transact(kEndpointSepd, kOpSeposPanic, nullptr, 0, out) != kOk,
          "破坏性 opcode 被拒绝");
    check(sep.transact(42, kOpNop, nullptr, 0, out) != kOk, "未知端点被拒绝");
    // 同一查询跨调用稳定。
    std::vector<uint8_t> self2;
    sep.transact(kEndpointSepd, kOpSelftest, nullptr, 0, self2);
    check(self1 == self2, "自检响应跨调用稳定");

    // SEPROM：ping 回 pong，random 出请求长度的字节且不重复。
    check(sep.transact(kEndpointSeprom, kRomPing, nullptr, 0, out) == kOk &&
              out.size() == 4 && memcmp(out.data(), "pong", 4) == 0,
          "SEPROM ping 返回 pong");
    uint32_t want = 64;
    check(sep.transact(kEndpointSeprom, kRomRandom, reinterpret_cast<const uint8_t*>(&want), 4, out) ==
                  kOk && out.size() == want,
          "SEPROM random 返回请求长度");
    std::vector<uint8_t> out3;
    sep.transact(kEndpointSeprom, kRomRandom, reinterpret_cast<const uint8_t*>(&want), 4, out3);
    check(out != out3, "SEPROM random 两次输出不同");

    // 发现端点：advertise 至少列 7 个服务，每条 5 字节；expose 返回 app_info。
    check(sep.transact(kEndpointDisc, kDiscAdvertise, nullptr, 0, out) == kOk &&
              out.size() >= 7 * 5 && out.size() % 5 == 0,
          "发现端点 advertise 返回服务表");
    uint8_t ep = kEndpointSepd;
    check(sep.transact(kEndpointDisc, kDiscExpose, &ep, 1, out) == kOk &&
              out.size() == kAppInfoSize && out[11] == ep,
          "发现端点 expose 返回 app_info");

    // ART：经 Enclave 安装并编码，防重放状态推进。
    Art a;
    a.counter = 10;
    for (size_t i = 0; i < kDigestSize; ++i) a.manifest[i] = static_cast<uint8_t>(i);
    sep.art_install(a);
    std::vector<uint8_t> art_der;
    sep.art_encode_current(art_der);
    Art decoded;
    check(art_decode(root, art_der.data(), art_der.size(), decoded) == kOk &&
              decoded.counter == 10,
          "Enclave 安装并编码 ART 可解码");
    Art next = a;
    next.counter = 11;
    check(sep.art_accept(next, a.manifest), "Enclave 接受递增 ART");
    check(!sep.art_accept(next, a.manifest), "Enclave 拒绝重复 ART（防重放）");
  }

  // AppleKeyStore keybag 状态机与 DER 状态字典。
  {
    uint8_t seed[kKeySize];
    fixed_seed(seed);
    RootKeys root;
    derive_root(seed, root);

    Keybag kb;
    check(kb.lock_state() == 6, "锁状态含无密码位与启动解锁位");
    check(kb.device_state_sls() == 3, "设备状态 sls=3 表示无密码");
    check(!is_per_user_bag(0) && !is_per_user_bag(0xfffffffdULL) && is_per_user_bag(0xfffffffcULL),
          "per-user 句柄边界正确（< -3）");

    check(kb.unlock(root, nullptr, 0, 100) == kOk && !kb.locked(),
          "无密码设备空密码解锁成功");
    check(kb.lock(0) == kOk && kb.locked(), "设备句柄锁屏成功");
    check(kb.unlock(root, reinterpret_cast<const uint8_t*>("1234"), 4, 100) == kOk &&
              !kb.locked(),
          "无密码设备任意输入仍解锁（保持兼容语义）");
    check(kb.lock(0xfffffffcULL) == kOk && kb.locked(),
          "per-user 句柄别名同一份单用户 keybag，锁屏成功");
    // PBKDF2-HMAC-SHA256 标准测试向量：确保软件校验器与公开实现一致。
    {
      uint8_t dk[kKeySize];
      pbkdf2_hmac_sha256(reinterpret_cast<const uint8_t*>("password"), 8,
                         reinterpret_cast<const uint8_t*>("salt"), 4, 1, dk);
      static const uint8_t expect1[kKeySize] = {
          0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c, 0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4, 0xf8,
          0x37, 0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48, 0x08, 0x05, 0x98, 0x7c, 0xb7, 0x0b,
          0xe1, 0x7b};
      check(memcmp(dk, expect1, kKeySize) == 0, "PBKDF2-HMAC-SHA256 1 轮向量一致");
      pbkdf2_hmac_sha256(reinterpret_cast<const uint8_t*>("password"), 8,
                         reinterpret_cast<const uint8_t*>("salt"), 4, 2, dk);
      static const uint8_t expect2[kKeySize] = {
          0xae, 0x4d, 0x0c, 0x95, 0xaf, 0x6b, 0x46, 0xd3, 0x2d, 0x0a, 0xdf, 0xf9, 0x28, 0xf0, 0x6d,
          0xd0, 0x2a, 0x30, 0x3f, 0x8e, 0xf3, 0xc2, 0x51, 0xdf, 0xd6, 0xe2, 0xd8, 0x5a, 0x95, 0x47,
          0x4c, 0x43};
      check(memcmp(dk, expect2, kKeySize) == 0, "PBKDF2-HMAC-SHA256 2 轮向量一致");
    }

    // 有密码设备：首次设置（固定盐便于复现）。
    const uint8_t salt[kPasscodeSaltSize] = {1, 2, 3, 4, 5, 6, 7, 8,
                                             9, 10, 11, 12, 13, 14, 15, 16};
    const uint8_t p1[] = {'1', '2', '3', '4', '5', '6'};
    const uint8_t wrong[] = {'0', '0', '0', '0', '0', '0'};
    check(kb.set_passcode(root, nullptr, 0, p1, sizeof p1, 200, salt) == kOk,
          "首次设置密码成功");
    check(kb.passcode_set() && kb.unlocked_since_boot() && !kb.locked(),
          "设置密码后设备保持使用中的解锁状态");
    check(kb.device_state_sls() == 0 && kb.state_ss() == 4 && kb.lock_state() == 4,
          "有密码且解锁：sls=0 ss=4 lock_state=4");
    check(kb.lock(0) == kOk && kb.locked() && kb.device_state_sls() == 1 && kb.state_ss() == 5,
          "再次锁屏后 sls=1 ss=5");
    check(kb.lock_state() == 5, "再次锁屏后 lock_state 含锁定与启动解锁位");

    // 错误密码：失败并计数，成功解锁后清零。
    check(kb.unlock(root, wrong, sizeof wrong, 210) == kAuthFailed && kb.locked() &&
              kb.failed_attempts() == 1,
          "错误密码解锁失败并计数");
    check(kb.unlock(root, p1, sizeof p1, 211) == kOk && !kb.locked() &&
              kb.failed_attempts() == 0 && kb.device_state_sls() == 0,
          "正确密码解锁成功并清失败计数");
    check(kb.verify(root, wrong, sizeof wrong, 212) == kAuthFailed && kb.locked(),
          "verify 错误密码失败并视为未解锁");
    check(kb.verify(root, p1, sizeof p1, 213) == kOk && kb.locked(),
          "verify 正确密码只校验不改变锁定状态");

    // 失败退避阶梯：5 次 1 分钟、7 次 5 分钟、9 次 15 分钟、10 次 1 小时；退避期内
    // 正确密码被拒且不计入新失败，到期后失败计数保留、下一次失败继续升档，成功才清零。
    check(kb.unlock(root, p1, sizeof p1, 220) == kOk, "退避测试前解锁成功");
    uint64_t t = 300;
    for (uint32_t i = 1; i <= 4; ++i) {
      check(kb.verify(root, wrong, sizeof wrong, t++) == kAuthFailed &&
                kb.failed_attempts() == i && kb.backoff_seconds(t) == 0,
            "前 4 次失败不进入退避");
    }
    check(kb.verify(root, wrong, sizeof wrong, t++) == kAuthFailed &&
              kb.failed_attempts() == 5 && kb.backoff_seconds(t - 1) == 60,
          "第 5 次失败进入 60 秒退避");
    check(kb.unlock(root, p1, sizeof p1, t + 10) == kAuthFailed && kb.failed_attempts() == 5,
          "退避期内正确密码被拒且不计入新失败");
    t += 60;  // 退避到期
    check(kb.verify(root, wrong, sizeof wrong, t++) == kAuthFailed &&
              kb.failed_attempts() == 6 && kb.backoff_seconds(t - 1) == 60,
          "第 6 次失败保持 60 秒档");
    t += 60;
    check(kb.verify(root, wrong, sizeof wrong, t++) == kAuthFailed &&
              kb.failed_attempts() == 7 && kb.backoff_seconds(t - 1) == 300,
          "第 7 次失败升至 5 分钟");
    t += 300;
    check(kb.verify(root, wrong, sizeof wrong, t++) == kAuthFailed &&
              kb.failed_attempts() == 8 && kb.backoff_seconds(t - 1) == 300,
          "第 8 次失败保持 5 分钟档");
    t += 300;
    check(kb.verify(root, wrong, sizeof wrong, t++) == kAuthFailed &&
              kb.failed_attempts() == 9 && kb.backoff_seconds(t - 1) == 900,
          "第 9 次失败升至 15 分钟");
    t += 900;
    check(kb.verify(root, wrong, sizeof wrong, t++) == kAuthFailed &&
              kb.failed_attempts() == kMaxPasscodeAttempts && kb.backoff_seconds(t - 1) == 3600,
          "第 10 次失败升至 1 小时");
    check(kb.unlock(root, p1, sizeof p1, t + 10) == kAuthFailed, "1 小时退避内正确密码被拒");
    check(kb.unlock(root, p1, sizeof p1, t + 3600) == kOk && !kb.locked(),
          "退避到期后正确密码可解锁");
    check(kb.failed_attempts() == 0 && kb.backoff_seconds(t + 4000) == 0,
          "解锁成功后失败计数与退避清零");

    // 修改密码需要旧密码；旧密码失效；跨设备不可用。
    check(kb.set_passcode(root, wrong, sizeof wrong, p1, sizeof p1, 500, salt) == kAuthFailed,
          "修改密码时旧密码错误被拒");
    const uint8_t p2[] = {'n', 'e', 'w', 'p', 'i', 'n'};
    check(kb.set_passcode(root, p1, sizeof p1, p2, sizeof p2, 501, salt) == kOk,
          "验证旧密码后修改密码成功");
    check(kb.unlock(root, p1, sizeof p1, 502) == kAuthFailed, "旧密码修改后失效");
    check(kb.unlock(root, p2, sizeof p2, 503) == kOk, "新密码可解锁");
    {
      uint8_t other[kKeySize];
      memcpy(other, seed, kKeySize);
      other[0] ^= 0xff;
      RootKeys root2;
      derive_root(other, root2);
      check(kb.verify(root2, p2, sizeof p2, 504) == kAuthFailed,
            "不同设备根无法通过密码校验");
    }
    // 删除密码（new 为空）回到无密码状态。
    check(kb.set_passcode(root, p2, sizeof p2, nullptr, 0, 505) == kOk && !kb.passcode_set(),
          "空新密码删除密码成功");
    check(kb.lock_state() == 6 && kb.device_state_sls() == 3 && !kb.locked(),
          "删除密码后回到无密码状态");
    check(kb.unlock(root, wrong, sizeof wrong, 506) == kOk,
          "删除密码后任意输入解锁成功（兼容无密码语义）");

    // 完整 10 字段 DER 编码可承载有密码设备的 ss/sls/sfa/sb。
    {
      DeviceState st;
      st.ss = 5;
      st.sls = 1;
      st.sfa = 3;
      st.sb = 42;
      uint8_t der3[160];
      const size_t n3 = encode_device_state_full(der3, sizeof der3, st);
      DeviceState parsed;
      check(decode_device_state(der3, n3, parsed) == kOk && parsed.ss == 5 && parsed.sls == 1 &&
                parsed.sfa == 3 && parsed.sb == 42,
            "完整设备状态字典携带 ss/sls/sfa/sb");
    }

    // DER 字节与权威实现对齐（sls=3 的 10 字段字典）。
    // 每个 SEQUENCE = tag(1)+len(1)+ UTF8(2+kl) + INTEGER(2+1)，内容长度 kl+5。
    uint8_t der[160];
    size_t n = encode_device_state(der, sizeof der, 3);
    static const uint8_t expect[] = {
        0x31, 0x63,
        0x30,0x07,0x0c,0x02,'s','s',0x02,0x01,0x04,
        0x30,0x08,0x0c,0x03,'s','l','s',0x02,0x01,0x03,
        0x30,0x07,0x0c,0x02,'s','b',0x02,0x01,0x00,
        0x30,0x08,0x0c,0x03,'s','f','a',0x02,0x01,0x00,
        0x30,0x08,0x0c,0x03,'s','g','s',0x02,0x01,0x00,
        0x30,0x08,0x0c,0x03,'s','a','s',0x02,0x01,0x00,
        0x30,0x09,0x0c,0x04,'s','g','p','e',0x02,0x01,0x00,
        0x30,0x09,0x0c,0x04,'s','r','c','d',0x02,0x01,0x00,
        0x30,0x08,0x0c,0x03,'s','m','s',0x02,0x01,0x00,
        0x30,0x07,0x0c,0x02,'b','h',0x02,0x01,0x00,
    };
    check(n == sizeof expect && memcmp(der, expect, n) == 0,
          "设备状态 DER 字节与权威实现一致");
    check(encode_device_state(der, 8, 3) <= 8, "小缓冲编码不越界");

    // 对称解码：往返字段一致。
    DeviceState ds;
    check(decode_device_state(der, n, ds) == kOk, "设备状态字典解码成功");
    check(ds.ss == 4 && ds.sls == 3 && ds.sb == 0 && ds.sfa == 0 && ds.sgs == 0 &&
              ds.sas == 0 && ds.sgpe == 0 && ds.srcd == 0 && ds.sms == 0 && ds.bh == 0,
          "设备状态字典字段往返一致");

    // sls 值随编码变化，解码可反映。
    uint8_t der2[160];
    size_t n2 = encode_device_state(der2, sizeof der2, 1);
    DeviceState ds2;
    check(decode_device_state(der2, n2, ds2) == kOk && ds2.sls == 1, "设备状态 sls 值解码正确");

    // 尾部多余字节：严格拒绝。
    {
      std::vector<uint8_t> extra(der, der + n);
      extra.push_back(0x00);
      check(decode_device_state(extra.data(), extra.size(), ds) != kOk, "设备状态多余字节被拒绝");
    }
    // 顶层 SET 改用一个未知键（把 "bh" 改成 "xx"）：未知键必须拒绝。
    {
      std::vector<uint8_t> unk(der, der + n);
      for (size_t i = 0; i + 4 < unk.size(); ++i) {
        if (unk[i] == 'b' && unk[i + 1] == 'h') { unk[i] = 'x'; unk[i + 1] = 'x'; break; }
      }
      check(decode_device_state(unk.data(), unk.size(), ds) != kOk, "设备状态未知键被拒绝");
    }
    // 顶层 SET 长度被截短：解析越界必须拒绝。
    check(decode_device_state(der, n - 1, ds) != kOk, "设备状态截断被拒绝");
    // 非 SET tag：拒绝。
    {
      std::vector<uint8_t> wrong(der, der + n);
      wrong[0] = 0x30;
      check(decode_device_state(wrong.data(), wrong.size(), ds) != kOk, "设备状态非 SET 标签被拒绝");
    }
  }

  // keybag 持久化：校验器落盘后可跨重启恢复，重启后有密码设备处于锁定状态；
  // 篡改、换设备根与截断记录都必须被拒绝且不改变原状态。
  {
    uint8_t seed[kKeySize];
    fixed_seed(seed);
    RootKeys root;
    derive_root(seed, root);
    RootKeys other = root;
    other.uid[0] ^= 0xff;

    Keybag kb;
    const uint8_t salt[kPasscodeSaltSize] = {7, 6, 5, 4, 3, 2, 1, 0,
                                             0, 1, 2, 3, 4, 5, 6, 7};
    const uint8_t pwd[] = {'p', 'a', 's', 's', '1', '2'};
    check(kb.set_passcode(root, nullptr, 0, pwd, sizeof pwd, 10, salt) == kOk,
          "持久化测试：设置密码");
    check(kb.verify(root, reinterpret_cast<const uint8_t*>("bad"), 3, 11) == kAuthFailed &&
              kb.failed_attempts() == 1,
          "持久化测试：记录一次失败");

    uint8_t rec[Keybag::kPersistSize];
    kb.persist(root, 12, rec);
    check(memcmp(rec, "IDKBAG02", 8) == 0, "持久化记录带 v2 magic");

    // 模拟重启：新 Keybag 从记录恢复 → 有密码设备锁定且本次启动未解锁。
    Keybag restored;
    check(restored.restore(root, rec, sizeof rec, 20), "持久化记录可恢复");
    check(restored.passcode_set() && restored.locked() && !restored.unlocked_since_boot(),
          "重启后有密码设备处于锁定、本次启动未解锁状态");
    check(restored.failed_attempts() == 1, "重启后保留失败计数");
    check(restored.lock_state() == 1 && restored.device_state_sls() == 1 &&
              restored.state_ss() == 1,
          "重启后锁状态为已锁定、未设解锁位");
    check(restored.unlock(root, pwd, sizeof pwd, 20) == kOk && !restored.locked() &&
              restored.unlocked_since_boot(),
          "重启后正确密码可解锁");
    const uint8_t wrong[] = {'x', 'x', 'x'};
    check(restored.unlock(root, wrong, sizeof wrong, 21) == kAuthFailed,
          "重启后错误密码被拒");

    // 退避剩余时间随记录落盘：5 次失败后在 60 秒退避中持久化，重启后仍须走完剩余退避。
    {
      Keybag lockout;
      check(lockout.set_passcode(root, nullptr, 0, pwd, sizeof pwd, 100, salt) == kOk &&
                lockout.unlock(root, pwd, sizeof pwd, 100) == kOk,
            "退避持久化：设置并解锁");
      for (int i = 0; i < 5; ++i)
        check(lockout.verify(root, wrong, sizeof wrong, 101 + i) == kAuthFailed,
              "退避持久化：累计 5 次失败");
      check(lockout.backoff_seconds(106) == 59, "退避持久化：失败后剩余 59 秒");
      uint8_t lrec[Keybag::kPersistSize];
      lockout.persist(root, 106, lrec);
      Keybag after;
      check(after.restore(root, lrec, sizeof lrec, 1000) && after.failed_attempts() == 5,
            "退避持久化：重启恢复计数");
      check(after.backoff_seconds(1000) == 59, "退避持久化：重启后剩余退避保持 59 秒");
      check(after.unlock(root, pwd, sizeof pwd, 1030) == kAuthFailed,
            "退避持久化：重启后退避期内正确密码仍被拒");
      check(after.unlock(root, pwd, sizeof pwd, 1059) == kOk && after.failed_attempts() == 0,
            "退避持久化：剩余退避走完后可解锁");
    }

    // 旧版 96 字节记录（IDKBAG01，1024 轮校验器）仍可恢复与验证，不因升级丢失已有密码。
    {
      uint8_t v1[96] = {};
      memcpy(v1, "IDKBAG01", 8);
      v1[8] = 2;  // failed_attempts
      v1[12] = 1;  // passcode_set
      memcpy(v1 + 16, salt, kPasscodeSaltSize);
      uint8_t ver[kKeySize];
      passcode_derive(root, salt, pwd, sizeof pwd, ver, kLegacyPasscodeRounds);
      memcpy(v1 + 32, ver, kKeySize);
      uint8_t key[kKeySize], tag[kKeySize];
      static constexpr char kLabel[] = "idroid-sep-keybag-store-v1";
      hmac_sha256(root.uid.data(), kKeySize, reinterpret_cast<const uint8_t*>(kLabel),
                  sizeof kLabel - 1, key);
      hmac_sha256(key, kKeySize, v1, Keybag::kLegacyTagOffset, tag);
      memcpy(v1 + Keybag::kLegacyTagOffset, tag, kKeySize);
      Keybag legacy;
      check(legacy.restore(root, v1, sizeof v1, 50) && legacy.passcode_set() &&
                legacy.failed_attempts() == 2 && legacy.locked(),
            "旧版 96 字节记录可恢复");
      check(legacy.verify(root, pwd, sizeof pwd, 51) == kOk,
            "旧版记录 1024 轮校验器密码仍可验证");
      // 旧记录篡改依然被拒绝。
      v1[40] ^= 0x01;
      Keybag bad_legacy;
      check(!bad_legacy.restore(root, v1, sizeof v1, 52) && !bad_legacy.passcode_set(),
            "篡改的旧版记录被拒绝");
    }

    // 新版记录使用 PBKDF2 校验器（kdf=1），旧版 IDKBAG02（kdf=0，迭代 HMAC）仍可验证。
    {
      Keybag fresh;
      uint8_t frec[Keybag::kPersistSize];
      check(fresh.set_passcode(root, nullptr, 0, pwd, sizeof pwd, 70, salt) == kOk,
            "PBKDF2 记录：设置密码");
      fresh.persist(root, 70, frec);
      check(frec[13] == 1, "PBKDF2 记录带 kdf=1 标记");
      Keybag frestored;
      check(frestored.restore(root, frec, sizeof frec, 71) &&
                frestored.unlock(root, pwd, sizeof pwd, 72) == kOk,
            "PBKDF2 记录可恢复并解锁");
      // 旧 IDKBAG02 记录（kdf=0）用迭代 HMAC 校验器，升级后仍可恢复与验证。
      uint8_t oldrec[Keybag::kPersistSize] = {};
      memcpy(oldrec, "IDKBAG02", 8);
      oldrec[12] = 1;
      memcpy(oldrec + 16, salt, kPasscodeSaltSize);
      uint8_t oldver[kKeySize];
      passcode_derive(root, salt, pwd, sizeof pwd, oldver, kPasscodeRounds);
      memcpy(oldrec + 32, oldver, kKeySize);
      const uint32_t rounds = kPasscodeRounds;
      memcpy(oldrec + 68, &rounds, 4);
      uint8_t key[kKeySize], tag[kKeySize];
      static constexpr char kLabel[] = "idroid-sep-keybag-store-v1";
      hmac_sha256(root.uid.data(), kKeySize, reinterpret_cast<const uint8_t*>(kLabel),
                  sizeof kLabel - 1, key);
      hmac_sha256(key, kKeySize, oldrec, 72, tag);
      memcpy(oldrec + 72, tag, kKeySize);
      Keybag oldk;
      check(oldk.restore(root, oldrec, sizeof oldrec, 80),
            "旧 kdf=0 的 IDKBAG02 记录可恢复");
      check(oldk.verify(root, pwd, sizeof pwd, 81) == kOk,
            "旧 kdf=0 记录密码仍可验证");
      // 非法 KDF 值（重新计算合法 MAC 后）必须被拒绝。
      uint8_t badk[Keybag::kPersistSize];
      memcpy(badk, frec, sizeof badk);
      badk[13] = 2;
      hmac_sha256(key, kKeySize, badk, 72, badk + 72);
      Keybag reject;
      check(!reject.restore(root, badk, sizeof badk) && !reject.passcode_set(),
            "非法 KDF 字段被拒绝");
    }

    // 删除密码后落盘 → 恢复为无密码设备。
    check(kb.set_passcode(root, pwd, sizeof pwd, nullptr, 0, 30) == kOk, "持久化测试：删除密码");
    kb.persist(root, 30, rec);
    Keybag cleared;
    check(cleared.restore(root, rec, sizeof rec, 31) && !cleared.passcode_set() &&
              !cleared.locked() && cleared.lock_state() == 6,
          "无密码记录恢复为开放设备");

    // 篡改校验器 / 换设备根 / 长度不符：拒绝且不污染当前状态。
    kb.persist(root, 32, rec);
    uint8_t bad[Keybag::kPersistSize];
    memcpy(bad, rec, sizeof bad);
    bad[40] ^= 0x01;  // verifier 内一字节
    Keybag keep;
    check(!keep.restore(root, bad, sizeof bad) && !keep.passcode_set(),
          "篡改记录被拒绝且不改变状态");
    check(!keep.restore(other, rec, sizeof rec), "不同设备根拒绝恢复记录");
    check(!keep.restore(root, rec, sizeof rec - 1), "截断记录被拒绝");
    bad[12] = 0x80;
    check(!keep.restore(root, bad, sizeof bad), "非法 flags 被拒绝");
  }

  // 业务端点：scrd 凭据上下文、sks 密钥封装、arts 防重放票据。
  {
    uint8_t seed[kKeySize];
    fixed_seed(seed);
    RootKeys root;
    derive_root(seed, root);
    Enclave sep(root);
    std::vector<uint8_t> out;

    // scrd：创建上下文 → 写入密码类凭据 → 读取 → 删除。
    check(sep.transact(kEndpointScrd, kScrdCreate, nullptr, 0, out) == kOk &&
              out.size() == kCredentialIdSize,
          "scrd 创建 16 字节上下文标识");
    const std::vector<uint8_t> ctx_id = out;
    std::vector<uint8_t> creat_again;
    check(sep.transact(kEndpointScrd, kScrdCreate, nullptr, 0, creat_again) == kOk &&
              creat_again != ctx_id && sep.vault().count() == 2,
          "scrd 新上下文标识互不相同");
    std::vector<uint8_t> set_req(ctx_id);
    const uint32_t type = kCredTypePasscode;
    set_req.resize(ctx_id.size() + 4);
    memcpy(set_req.data() + ctx_id.size(), &type, 4);
    const char pwd[] = "123456";
    set_req.insert(set_req.end(), pwd, pwd + sizeof pwd - 1);
    check(sep.transact(kEndpointScrd, kScrdSet, set_req.data(), set_req.size(), out) == kOk,
          "scrd 写入类型 5 的凭据成功");
    std::vector<uint8_t> get_req = ctx_id;
    get_req.resize(ctx_id.size() + 4);
    memcpy(get_req.data() + ctx_id.size(), &type, 4);
    check(sep.transact(kEndpointScrd, kScrdGet, get_req.data(), get_req.size(), out) == kOk &&
              out.size() == 6 && memcmp(out.data(), "123456", 6) == 0,
          "scrd 读回凭据内容一致");
    uint8_t buf[kCredentialMaxBytes];
    size_t got_len = 0;
    check(sep.vault().get_passcode(ctx_id.data(), buf, sizeof buf, got_len) && got_len == 6,
          "凭证库按密码类句柄取数成功");
    check(!sep.vault().get_passcode(creat_again.data(), buf, sizeof buf, got_len),
          "未写入凭据的上下文取数失败");
    const uint32_t wrong_type = 99;
    memcpy(get_req.data() + ctx_id.size(), &wrong_type, 4);
    check(sep.transact(kEndpointScrd, kScrdGet, get_req.data(), get_req.size(), out) != kOk,
          "scrd 类型不匹配读取失败");
    // 密码类凭据读取端点：按类型 5 优先取数，不存在的上下文返回 NotFound。
    check(sep.transact(kEndpointScrd, kScrdPasscodeGet, ctx_id.data(), ctx_id.size(), out) == kOk &&
              out.size() == 6 && memcmp(out.data(), "123456", 6) == 0,
          "scrd 密码类取数返回已存凭据");
    check(sep.transact(kEndpointScrd, kScrdPasscodeGet, creat_again.data(), creat_again.size(),
                       out) == kNotFound,
          "scrd 密码类取数对空上下文返回 NotFound");
    // 上下文存在性与计数端点。
    check(sep.transact(kEndpointScrd, kScrdExists, ctx_id.data(), ctx_id.size(), out) == kOk &&
              sep.transact(kEndpointScrd, kScrdExists, creat_again.data(), creat_again.size(),
                           out) == kOk,
          "scrd exists 对已建上下文返回成功");
    check(sep.transact(kEndpointScrd, kScrdCount, nullptr, 0, out) == kOk && out.size() == 4 &&
              (out[0] | (out[1] << 8)) == 2,
          "scrd count 返回活跃上下文数 2");
    // 验证态端点：标记 → 窗口内有效、到期失效 → 统一清除。
    {
      std::vector<uint8_t> mark_req(ctx_id);
      mark_req.resize(ctx_id.size() + 16);
      const uint64_t now = 1000, ttl = kVerifiedPassphraseTtl;
      memcpy(mark_req.data() + ctx_id.size(), &now, 8);
      memcpy(mark_req.data() + ctx_id.size() + 8, &ttl, 8);
      check(sep.transact(kEndpointScrd, kScrdMarkVerified, mark_req.data(), mark_req.size(),
                         out) == kOk,
            "scrd mark_verified 成功");
      auto is_verified_at = [&](uint64_t t) {
        std::vector<uint8_t> q(ctx_id);
        q.resize(ctx_id.size() + 8);
        memcpy(q.data() + ctx_id.size(), &t, 8);
        std::vector<uint8_t> r;
        if (sep.transact(kEndpointScrd, kScrdIsVerified, q.data(), q.size(), r) != kOk ||
            r.size() != 1)
          return -1;
        return r[0] ? 1 : 0;
      };
      check(is_verified_at(1200) == 1 && is_verified_at(1000 + kVerifiedPassphraseTtl) == 0,
            "scrd is_verified 在 300 秒窗口内有效、到期失效");
      check(sep.transact(kEndpointScrd, kScrdClearVerified, nullptr, 0, out) == kOk &&
                is_verified_at(1200) == 0,
            "scrd clear_verified 清除全部验证标记");
    }
    // 环境变量端点：按 varId 覆盖写入并读回，未设置返回错误。
    {
      std::vector<uint8_t> ev_req(4);
      const uint32_t var_id = 7;
      memcpy(ev_req.data(), &var_id, 4);
      ev_req.insert(ev_req.end(), {'a', 'b', 'c'});
      check(sep.transact(kEndpointScrd, kScrdEnvSet, ev_req.data(), ev_req.size(), out) == kOk,
            "scrd env_set 写入成功");
      std::vector<uint8_t> gq(4);
      memcpy(gq.data(), &var_id, 4);
      check(sep.transact(kEndpointScrd, kScrdEnvGet, gq.data(), gq.size(), out) == kOk &&
                out.size() == 3 && memcmp(out.data(), "abc", 3) == 0,
            "scrd env_get 读回一致");
      const uint32_t missing = 8;
      memcpy(gq.data(), &missing, 4);
      check(sep.transact(kEndpointScrd, kScrdEnvGet, gq.data(), gq.size(), out) != kOk,
            "scrd env_get 对未设置变量返回错误");
      std::vector<uint8_t> too_long(4 + 65, 'z');
      memcpy(too_long.data(), &var_id, 4);
      check(sep.transact(kEndpointScrd, kScrdEnvSet, too_long.data(), too_long.size(), out) != kOk,
            "scrd env_set 拒绝超长值");
    }
    check(sep.transact(kEndpointScrd, kScrdDelete, ctx_id.data(), ctx_id.size(), out) == kOk &&
              !sep.vault().exists(ctx_id.data()),
          "scrd 删除上下文成功");
    check(sep.transact(kEndpointScrd, kScrdExists, ctx_id.data(), ctx_id.size(), out) == kNotFound,
          "scrd exists 对已删上下文返回 NotFound");
    check(sep.transact(kEndpointScrd, kScrdCount, nullptr, 0, out) == kOk && out.size() == 4 &&
              (out[0] | (out[1] << 8)) == 1,
          "scrd count 在删除后降为 1");

    // sks：按保护类封包/解封，跨保护类与跨设备隔离。
    const char secret[] = "sks-wrapped-secret";
    std::vector<uint8_t> wrap_req;
    const uint32_t cls = 9;
    wrap_req.resize(4);
    memcpy(wrap_req.data(), &cls, 4);
    wrap_req.insert(wrap_req.end(), secret, secret + sizeof secret - 1);
    check(sep.transact(kEndpointSks, kSksWrap, wrap_req.data(), wrap_req.size(), out) == kOk &&
              out.size() > sizeof secret - 1,
          "sks 按保护类封装成功");
    const std::vector<uint8_t> blob = out;
    std::vector<uint8_t> unwrap_req(4);
    memcpy(unwrap_req.data(), &cls, 4);
    unwrap_req.insert(unwrap_req.end(), blob.begin(), blob.end());
    check(sep.transact(kEndpointSks, kSksUnwrap, unwrap_req.data(), unwrap_req.size(), out) == kOk &&
              out.size() == sizeof secret - 1 &&
              memcmp(out.data(), secret, out.size()) == 0,
          "sks 解封恢复原文");
    const uint32_t wrong_cls = 8;
    memcpy(unwrap_req.data(), &wrong_cls, 4);
    check(sep.transact(kEndpointSks, kSksUnwrap, unwrap_req.data(), unwrap_req.size(), out) != kOk,
          "sks 跨保护类解封被拒");

    // sks ref-key 墓碑环：未吊销按旧版兼容放行，吊销后拒绝重新登记与访问；
    // 正常创建 key 不占表项（可无限次登记），墓碑环只保留最近 64 条吊销。
    {
      Enclave reg(root);
      uint8_t id1[Enclave::kKeyIdSize], id2[Enclave::kKeyIdSize], id3[Enclave::kKeyIdSize];
      for (size_t i = 0; i < Enclave::kKeyIdSize; ++i) {
        id1[i] = static_cast<uint8_t>(0xa0 + i);
        id2[i] = static_cast<uint8_t>(0xb0 + i);
        id3[i] = static_cast<uint8_t>(0xc0 + i);
      }
      check(reg.transact(kEndpointSks, kSksKeyCheck, id1, Enclave::kKeyIdSize, out) == kOk,
            "sks 未登记 key id 按兼容放行");
      check(reg.transact(kEndpointSks, kSksKeyRegister, id1, Enclave::kKeyIdSize - 1, out) == kBadArgument,
            "sks 登记 key id 长度不符被拒");
      check(reg.transact(kEndpointSks, kSksKeyRegister, id1, Enclave::kKeyIdSize, out) == kOk &&
                reg.transact(kEndpointSks, kSksKeyCheck, id1, Enclave::kKeyIdSize, out) == kOk,
            "sks 登记后 key id 有效");
      check(reg.transact(kEndpointSks, kSksKeyRegister, id1, Enclave::kKeyIdSize, out) == kOk,
            "sks 重复登记同一有效 key id 幂等");
      check(reg.transact(kEndpointSks, kSksKeyRevoke, id1, Enclave::kKeyIdSize, out) == kOk &&
                reg.transact(kEndpointSks, kSksKeyCheck, id1, Enclave::kKeyIdSize, out) == kNotFound,
            "sks 吊销后 key id 返回 NotFound");
      check(reg.transact(kEndpointSks, kSksKeyRegister, id1, Enclave::kKeyIdSize, out) == kNotFound,
            "sks 已吊销 key id 不能重新登记");
      check(reg.transact(kEndpointSks, kSksKeyRevoke, id1, Enclave::kKeyIdSize, out) == kNotFound,
            "sks 重复吊销返回 NotFound");
      check(reg.transact(kEndpointSks, kSksKeyRegister, id2, Enclave::kKeyIdSize, out) == kOk &&
                reg.transact(kEndpointSks, kSksKeyRevoke, id2, Enclave::kKeyIdSize, out) == kOk &&
                reg.transact(kEndpointSks, kSksKeyCheck, id2, Enclave::kKeyIdSize, out) == kNotFound,
            "sks 可直接为未登记 key id 写吊销墓碑");
      const uint8_t zero_id[Enclave::kKeyIdSize] = {};
      check(reg.transact(kEndpointSks, kSksKeyRevoke, zero_id, Enclave::kKeyIdSize, out) ==
                kBadArgument,
            "sks 全零 key id 不能写入墓碑");
      // 新 key 创建不受表项限制：连续登记 100 个不同 key 均成功且不消耗墓碑槽。
      bool many_ok = true;
      for (int i = 0; i < 100; ++i) {
        uint8_t id[Enclave::kKeyIdSize];
        for (size_t j = 0; j < Enclave::kKeyIdSize; ++j)
          id[j] = static_cast<uint8_t>((i * 7 + j * 3 + 1) & 0xff);
        id[0] = static_cast<uint8_t>(0x10 + i);
        id[15] = 0x5a;
        if (reg.transact(kEndpointSks, kSksKeyRegister, id, Enclave::kKeyIdSize, out) != kOk ||
            reg.transact(kEndpointSks, kSksKeyCheck, id, Enclave::kKeyIdSize, out) != kOk)
          many_ok = false;
      }
      check(many_ok, "sks 新 key 登记不占用持久化表项");
      // 墓碑环容量：已有 3 条墓碑（id1、id2、previous），再吊销 61 条占满 64 条，
      // 此时 id1 仍是最旧墓碑；再吊销 1 条后最旧的 id1 被淘汰。
      uint8_t previous[Enclave::kKeyIdSize];
      memcpy(previous, id2, Enclave::kKeyIdSize);
      previous[0] = 0x71;
      check(reg.transact(kEndpointSks, kSksKeyRevoke, previous, Enclave::kKeyIdSize, out) == kOk &&
                reg.transact(kEndpointSks, kSksKeyCheck, previous, Enclave::kKeyIdSize, out) ==
                    kNotFound,
            "sks 可继续写入第三条墓碑");
      for (int i = 0; i < 61; ++i) {
        uint8_t id[Enclave::kKeyIdSize];
        for (size_t j = 0; j < Enclave::kKeyIdSize; ++j)
          id[j] = static_cast<uint8_t>((i * 11 + j * 5 + 3) & 0xff);
        id[0] = static_cast<uint8_t>(0x80 + i);
        id[15] = 0xa5;
        if (reg.transact(kEndpointSks, kSksKeyRevoke, id, Enclave::kKeyIdSize, out) != kOk)
          check(false, "sks 填充墓碑环");
      }
      check(reg.transact(kEndpointSks, kSksKeyCheck, id1, Enclave::kKeyIdSize, out) == kNotFound &&
                reg.transact(kEndpointSks, kSksKeyCheck, previous, Enclave::kKeyIdSize, out) ==
                    kNotFound,
            "sks 墓碑环满 64 条时最旧墓碑仍在");
      uint8_t newest[Enclave::kKeyIdSize];
      memcpy(newest, id3, Enclave::kKeyIdSize);
      newest[0] = 0x7e;
      check(reg.transact(kEndpointSks, kSksKeyRevoke, newest, Enclave::kKeyIdSize, out) == kOk &&
                reg.transact(kEndpointSks, kSksKeyCheck, id1, Enclave::kKeyIdSize, out) == kOk &&
                reg.transact(kEndpointSks, kSksKeyCheck, previous, Enclave::kKeyIdSize, out) ==
                    kNotFound &&
                reg.transact(kEndpointSks, kSksKeyCheck, newest, Enclave::kKeyIdSize, out) ==
                    kNotFound,
            "sks 第 65 条墓碑淘汰最旧记录，其余保留");
      // 被淘汰的 id1 可再次吊销，写入后淘汰下一条最旧墓碑（id2）。
      check(reg.transact(kEndpointSks, kSksKeyRevoke, id1, Enclave::kKeyIdSize, out) == kOk &&
                reg.transact(kEndpointSks, kSksKeyCheck, id2, Enclave::kKeyIdSize, out) == kOk &&
                reg.transact(kEndpointSks, kSksKeyCheck, previous, Enclave::kKeyIdSize, out) ==
                    kNotFound &&
                reg.transact(kEndpointSks, kSksKeyCheck, id1, Enclave::kKeyIdSize, out) == kNotFound,
            "sks 淘汰后的 key id 可重新吊销并推进墓碑环");
    }

    // akpu 保护类密钥销毁：删除密码触发后旧 akpu 封装永久不可解封，重新设置密码也不恢复；
    // 非 akpu 保护类不受影响，代次随状态记录持久化。
    {
      Enclave e(root);
      const uint32_t ak = kClassWhenPasscodeSet;
      const char aksecret[] = "akpu-secret";
      std::vector<uint8_t> ak_wrap(4);
      memcpy(ak_wrap.data(), &ak, 4);
      ak_wrap.insert(ak_wrap.end(), aksecret, aksecret + sizeof aksecret - 1);
      std::vector<uint8_t> sealed_old;
      check(e.transact(kEndpointSks, kSksWrap, ak_wrap.data(), ak_wrap.size(), sealed_old) == kOk,
            "akpu 封装成功（代次 0）");
      std::vector<uint8_t> ak_unwrap(4);
      memcpy(ak_unwrap.data(), &ak, 4);
      ak_unwrap.insert(ak_unwrap.end(), sealed_old.begin(), sealed_old.end());
      check(e.transact(kEndpointSks, kSksUnwrap, ak_unwrap.data(), ak_unwrap.size(), out) == kOk &&
                out.size() == sizeof aksecret - 1,
            "akpu 代次 0 可解封");
      check(e.transact(kEndpointSks, kSksRetireClassKey,
                       reinterpret_cast<const uint8_t*>(&ak), 3, out) == kBadArgument,
            "akpu 销毁密钥长度不符被拒");
      const uint32_t other_cls = 10;
      check(e.transact(kEndpointSks, kSksRetireClassKey,
                       reinterpret_cast<const uint8_t*>(&other_cls), 4, out) == kBadArgument,
            "非 akpu 保护类不支持销毁密钥");
      check(e.transact(kEndpointSks, kSksRetireClassKey,
                       reinterpret_cast<const uint8_t*>(&ak), 4, out) == kOk &&
                e.akpu_epoch() == 1,
            "akpu 销毁密钥推进代次");
      check(e.transact(kEndpointSks, kSksUnwrap, ak_unwrap.data(), ak_unwrap.size(), out) != kOk,
            "akpu 代次推进后旧封装无法解封");
      check(e.transact(kEndpointSks, kSksWrap, ak_wrap.data(), ak_wrap.size(), out) == kOk,
            "akpu 新代次封装成功");
      const std::vector<uint8_t> sealed_new = out;
      std::vector<uint8_t> ak_unwrap_new(4);
      memcpy(ak_unwrap_new.data(), &ak, 4);
      ak_unwrap_new.insert(ak_unwrap_new.end(), sealed_new.begin(), sealed_new.end());
      check(e.transact(kEndpointSks, kSksUnwrap, ak_unwrap_new.data(), ak_unwrap_new.size(), out) ==
                    kOk &&
                out.size() == sizeof aksecret - 1 &&
                memcmp(out.data(), aksecret, out.size()) == 0,
            "akpu 新代次封装可正常解封");
      // 非 akpu 类不受代次影响：同保护类旧封装仍可解封且新封装与旧代次一致。
      const uint32_t normal = 10;
      std::vector<uint8_t> n_wrap(4);
      memcpy(n_wrap.data(), &normal, 4);
      n_wrap.insert(n_wrap.end(), aksecret, aksecret + sizeof aksecret - 1);
      std::vector<uint8_t> n_sealed;
      check(e.transact(kEndpointSks, kSksWrap, n_wrap.data(), n_wrap.size(), n_sealed) == kOk,
            "非 akpu 类封装不受代次影响");
      // 代次随状态持久化：恢复后旧 akpu 仍拒绝、新 akpu 可解封。
      std::vector<uint8_t> rec;
      e.persist_state(rec);
      Enclave e2(root);
      check(e2.restore_state(rec.data(), rec.size()) && e2.akpu_epoch() == 1,
            "akpu 代次随状态记录持久化");
      check(e2.transact(kEndpointSks, kSksUnwrap, ak_unwrap.data(), ak_unwrap.size(), out) != kOk &&
                e2.transact(kEndpointSks, kSksUnwrap, ak_unwrap_new.data(), ak_unwrap_new.size(),
                            out) == kOk &&
                out.size() == sizeof aksecret - 1,
            "恢复后旧 akpu 密文仍失效、新密文可用");
    }

    // arts：读取当前票据，接受递增票据后拒绝重放。
    Art a;
    a.counter = 21;
    for (size_t i = 0; i < kDigestSize; ++i) a.manifest[i] = static_cast<uint8_t>(0x30 + i);
    sep.art_install(a);
    check(sep.transact(kEndpointArts, kArtsGet, nullptr, 0, out) == kOk, "arts 读取当前票据成功");
    Art next = a;
    next.counter = 22;
    std::vector<uint8_t> next_der;
    art_encode(root, next, next_der);
    check(sep.transact(kEndpointArts, kArtsAccept, next_der.data(), next_der.size(), out) == kOk,
          "arts 接受递增票据成功");
    check(sep.transact(kEndpointArts, kArtsAccept, next_der.data(), next_der.size(), out) != kOk,
          "arts 拒绝重放同一票据");

    // sbio：没有生物传感器 —— 状态恒为未录入、校验失败、录入被拒。
    check(sep.transact(kEndpointSbio, kSbioGetState, nullptr, 0, out) == kOk &&
              out.size() == 8 && out[0] == 0 && out[4] == 0,
          "sbio 状态报告未录入且未锁定");
    check(sep.transact(kEndpointSbio, kSbioVerify, nullptr, 0, out) == kAuthFailed,
          "sbio 校验返回认证失败以便调用方回退密码");
    check(sep.transact(kEndpointSbio, kSbioEnroll, nullptr, 0, out) != kOk,
          "sbio 录入因无传感器被拒");

    // sars：代次计数器单调递增，重复提交同一摘要被拒。
    check(sep.transact(kEndpointSars, kSarsGet, nullptr, 0, out) == kOk &&
              out.size() == 8 && *reinterpret_cast<uint64_t*>(out.data()) == 0,
          "sars 初始代次为 0");
    uint8_t d1[kDigestSize], d2[kDigestSize];
    for (size_t i = 0; i < kDigestSize; ++i) { d1[i] = static_cast<uint8_t>(i); d2[i] = static_cast<uint8_t>(i + 1); }
    check(sep.transact(kEndpointSars, kSarsAdvance, d1, kDigestSize, out) == kOk &&
              *reinterpret_cast<uint64_t*>(out.data()) == 1,
          "sars 提交新摘要后计数推进到 1");
    check(sep.transact(kEndpointSars, kSarsAdvance, d1, kDigestSize, out) != kOk,
          "sars 拒绝重复摘要（重放）");
    check(sep.transact(kEndpointSars, kSarsAdvance, d2, kDigestSize, out) == kOk &&
              *reinterpret_cast<uint64_t*>(out.data()) == 2,
          "sars 提交新摘要后计数推进到 2");
    check(sep.transact(kEndpointSars, kSarsAdvance, d2, 19, out) != kOk,
          "sars 摘要长度不符被拒");

    // xart：按名字保存封装数据、列举、改名解封失败、删除。
    std::vector<uint8_t> xreq;
    xreq.push_back(4);
    xreq.insert(xreq.end(), {'t','e','s','t'});
    xreq.insert(xreq.end(), {'x','a','r','t','-','d','a','t','a'});
    check(sep.transact(kEndpointXart, kXartSet, xreq.data(), xreq.size(), out) == kOk,
          "xart 写入命名数据成功");
    xreq.resize(5);  // name_len + name
    check(sep.transact(kEndpointXart, kXartGet, xreq.data(), xreq.size(), out) == kOk &&
              std::string(out.begin(), out.end()) == "xart-data",
          "xart 读回原文一致");
    check(sep.transact(kEndpointXart, kXartList, nullptr, 0, out) == kOk &&
              out.size() == 1 + 1 + 4 + 1 && out[0] == 1 && out[1] == 4 &&
              memcmp(out.data() + 2, "test", 4) == 0 && out[6] == 9,
          "xart 列举返回名字与长度");
    std::vector<uint8_t> other_name = xreq;
    other_name[1] = 'T';
    check(sep.transact(kEndpointXart, kXartGet, other_name.data(), other_name.size(), out) != kOk,
          "xart 换名读取失败");
    check(sep.transact(kEndpointXart, kXartDelete, xreq.data(), xreq.size(), out) == kOk &&
              sep.transact(kEndpointXart, kXartGet, xreq.data(), xreq.size(), out) != kOk,
          "xart 删除后读取失败");
    xreq.push_back('b');
    std::vector<uint8_t> big = xreq;
    big.insert(big.end(), kXartMaxData + 1, 'A');
    check(sep.transact(kEndpointXart, kXartSet, big.data(), big.size(), out) != kOk,
          "xart 超过 256 字节被拒");
  }

  // Enclave 状态持久化：sars 代次与摘要水位、ART 已见水位、xART 条目跨重启恢复，
  // 篡改 / 换设备根 / 截断均拒绝且不污染当前状态。
  {
    uint8_t seed[kKeySize];
    fixed_seed(seed);
    RootKeys root;
    derive_root(seed, root);
    Enclave sep(root);
    std::vector<uint8_t> out;

    uint8_t d1[kDigestSize], d3[kDigestSize];
    for (size_t i = 0; i < kDigestSize; ++i) {
      d1[i] = static_cast<uint8_t>(0x11 + i);
      d3[i] = static_cast<uint8_t>(0x77 + i);
    }
    check(sep.transact(kEndpointSars, kSarsAdvance, d1, kDigestSize, out) == kOk,
          "持久化前 sars 推进代次");

    std::vector<uint8_t> xreq;
    xreq.push_back(7);
    xreq.insert(xreq.end(), {'p','e','r','s','i','s','t'});
    xreq.insert(xreq.end(), {'p','a','y','l','o','a','d','-','1'});
    check(sep.transact(kEndpointXart, kXartSet, xreq.data(), xreq.size(), out) == kOk,
          "持久化前写入 xart 条目");

    Art a;
    a.counter = 30;
    for (size_t i = 0; i < kDigestSize; ++i) a.manifest[i] = static_cast<uint8_t>(0x40 + i);
    sep.art_install(a);
    Art next = a;
    next.counter = 31;
    std::vector<uint8_t> next_der;
    art_encode(root, next, next_der);
    check(sep.transact(kEndpointArts, kArtsAccept, next_der.data(), next_der.size(), out) == kOk,
          "持久化前接受 ART 票据");

    std::vector<uint8_t> rec;
    sep.persist_state(rec);
    check(rec.size() == Enclave::kStateRecordSize && rec.size() >= kSealedOverhead &&
              memcmp(rec.data(), "IDKS", 4) == 0,
          "状态记录尺寸固定且带上封装 magic");

    Enclave restored(root);
    check(restored.restore_state(rec.data(), rec.size()), "状态记录可恢复");
    check(restored.transact(kEndpointSars, kSarsGet, nullptr, 0, out) == kOk &&
              out.size() == 8 && *reinterpret_cast<uint64_t*>(out.data()) == 1,
          "恢复后 sars 代次不回退");
    check(restored.transact(kEndpointSars, kSarsAdvance, d1, kDigestSize, out) != kOk,
          "恢复后重放上次摘要仍被拒");
    check(restored.transact(kEndpointSars, kSarsAdvance, d3, kDigestSize, out) == kOk &&
              *reinterpret_cast<uint64_t*>(out.data()) == 2,
          "恢复后新摘要继续推进计数");

    xreq.resize(8);  // name_len + name
    check(restored.transact(kEndpointXart, kXartGet, xreq.data(), xreq.size(), out) == kOk &&
              std::string(out.begin(), out.end()) == "payload-1",
          "恢复后 xart 读回原文一致");
    check(restored.transact(kEndpointXart, kXartList, nullptr, 0, out) == kOk &&
              out.size() == 10 && out[0] == 1 && out[1] == 7 && out[9] == 9 &&
              memcmp(out.data() + 2, "persist", 7) == 0,
          "恢复后 xart 列举条目一致");

    // 已见水位为 31：重放计数器 31 的票据被拒，32 被接受。
    restored.art_install(a);
    check(restored.transact(kEndpointArts, kArtsAccept, next_der.data(), next_der.size(), out) != kOk,
          "恢复后 ART 水位不回滚，旧票据被拒");
    Art next2 = a;
    next2.counter = 32;
    std::vector<uint8_t> next2_der;
    art_encode(root, next2, next2_der);
    check(restored.transact(kEndpointArts, kArtsAccept, next2_der.data(), next2_der.size(), out) ==
              kOk,
          "恢复后更高计数票据仍可接受");

    // 篡改记录 / 换设备根 / 截断：拒绝且不污染当前状态。
    std::vector<uint8_t> bad = rec;
    bad[bad.size() - 1] ^= 0x01;  // MAC 末字节
    Enclave keep(root);
    check(!keep.restore_state(bad.data(), bad.size()), "篡改状态记录被拒绝");
    check(keep.transact(kEndpointSars, kSarsGet, nullptr, 0, out) == kOk &&
              *reinterpret_cast<uint64_t*>(out.data()) == 0,
          "篡改记录不改变已有状态");
    check(!keep.restore_state(rec.data(), rec.size() - 1), "截断状态记录被拒绝");
    check(!keep.restore_state(rec.data(), rec.size() + 1), "长度不符状态记录被拒绝");

    uint8_t other_seed[kKeySize];
    for (size_t i = 0; i < kKeySize; ++i) other_seed[i] = static_cast<uint8_t>(0x80 + i);
    RootKeys other_root;
    derive_root(other_seed, other_root);
    Enclave other(other_root);
    check(!other.restore_state(rec.data(), rec.size()), "不同设备根拒绝恢复状态记录");

    // 删除 xart 条目后记录恢复为空列表。
    Enclave cleared(root);
    std::vector<uint8_t> del_req(8);
    del_req[0] = 7;
    memcpy(del_req.data() + 1, "persist", 7);
    check(sep.transact(kEndpointXart, kXartDelete, del_req.data(), del_req.size(), out) == kOk,
          "删除 xart 条目成功");
    std::vector<uint8_t> rec2;
    sep.persist_state(rec2);
    check(cleared.restore_state(rec2.data(), rec2.size()) &&
              cleared.transact(kEndpointXart, kXartList, nullptr, 0, out) == kOk && out.size() == 1 &&
              out[0] == 0,
          "删除后的状态记录恢复为空列表");

    // ref-key 登记表随状态记录持久化：有效项恢复为有效，吊销墓碑恢复后仍拒绝该 key id。
    Enclave keysep(root);
    uint8_t live_id[Enclave::kKeyIdSize], dead_id[Enclave::kKeyIdSize];
    for (size_t i = 0; i < Enclave::kKeyIdSize; ++i) {
      live_id[i] = static_cast<uint8_t>(0x51 + i);
      dead_id[i] = static_cast<uint8_t>(0x91 + i);
    }
    check(keysep.transact(kEndpointSks, kSksKeyRegister, live_id, Enclave::kKeyIdSize, out) == kOk &&
              keysep.transact(kEndpointSks, kSksKeyRegister, dead_id, Enclave::kKeyIdSize, out) == kOk &&
              keysep.transact(kEndpointSks, kSksKeyRevoke, dead_id, Enclave::kKeyIdSize, out) == kOk,
          "持久化前登记有效 key 与吊销 key");
    std::vector<uint8_t> krec;
    keysep.persist_state(krec);
    Enclave krestored(root);
    check(krestored.restore_state(krec.data(), krec.size()), "含登记表的状态记录可恢复");
    check(krestored.transact(kEndpointSks, kSksKeyCheck, live_id, Enclave::kKeyIdSize, out) == kOk,
          "恢复后有效 key 仍有效");
    check(krestored.transact(kEndpointSks, kSksKeyCheck, dead_id, Enclave::kKeyIdSize, out) ==
              kNotFound,
          "恢复后吊销墓碑仍生效");
    check(krestored.transact(kEndpointSks, kSksKeyRegister, dead_id, Enclave::kKeyIdSize, out) ==
              kNotFound,
          "恢复后已吊销 key 仍不可重新登记");

    // 兼容恢复旧版 v1 状态记录（IDENST01，无 ref-key 登记表）：登记表为空、其余状态正常。
    {
      std::vector<uint8_t> v1(Enclave::kStatePayloadSizeV1, 0);
      memcpy(v1.data(), "IDENST01", 8);
      const uint32_t v1_ver = 1;
      memcpy(v1.data() + 8, &v1_ver, 4);
      Drbg unused;
      std::vector<uint8_t> old_rec;
      seal(root, kStateKeyClass, v1.data(), v1.size(), unused, old_rec);
      Enclave old_restored(root);
      check(old_rec.size() == Enclave::kLegacyStateRecordSize &&
                old_restored.restore_state(old_rec.data(), old_rec.size()),
            "旧版 v1 状态记录可恢复");
      check(old_restored.transact(kEndpointSks, kSksKeyCheck, live_id, Enclave::kKeyIdSize, out) ==
                kOk,
            "旧版记录恢复后登记表为空（兼容放行）");
      // 用 v1 载荷但声称 v2 版本：版本与长度不匹配应被拒。
      std::vector<uint8_t> v2hdr(Enclave::kStatePayloadSizeV1, 0);
      memcpy(v2hdr.data(), "IDENST02", 8);
      const uint32_t v2_ver = 2;
      memcpy(v2hdr.data() + 8, &v2_ver, 4);
      std::vector<uint8_t> bad_rec;
      seal(root, kStateKeyClass, v2hdr.data(), v2hdr.size(), unused, bad_rec);
      Enclave bad_restored(root);
      check(!bad_restored.restore_state(bad_rec.data(), bad_rec.size()),
            "版本与长度不匹配的旧尺寸记录被拒");

      // 兼容迁移 v2 记录（IDENST02，32 条有效/已吊销登记表）：已吊销项转为墓碑，有效项忽略。
      std::vector<uint8_t> v2(Enclave::kStatePayloadSizeV2, 0);
      memcpy(v2.data(), "IDENST02", 8);
      const uint32_t v2_ver_ok = 2;
      memcpy(v2.data() + 8, &v2_ver_ok, 4);
      const size_t table = Enclave::kStatePayloadSizeV1;
      // 槽 0：有效项（恢复后按兼容放行）；槽 1：已吊销项（迁移为墓碑）；槽 2 起为空。
      memcpy(v2.data() + table, live_id, Enclave::kKeyIdSize);
      v2[table + Enclave::kKeyIdSize] = 1;
      memcpy(v2.data() + table + Enclave::kKeyRecordSize, dead_id, Enclave::kKeyIdSize);
      v2[table + Enclave::kKeyRecordSize + Enclave::kKeyIdSize] = 2;
      std::vector<uint8_t> v2_rec;
      seal(root, kStateKeyClass, v2.data(), v2.size(), unused, v2_rec);
      Enclave v2_restored(root);
      check(v2_rec.size() == Enclave::kV2StateRecordSize &&
                v2_restored.restore_state(v2_rec.data(), v2_rec.size()),
            "旧版 v2 登记表记录可恢复");
      check(v2_restored.transact(kEndpointSks, kSksKeyCheck, live_id, Enclave::kKeyIdSize, out) ==
                kOk,
            "v2 记录中的有效项恢复后可用");
      check(v2_restored.transact(kEndpointSks, kSksKeyCheck, dead_id, Enclave::kKeyIdSize, out) ==
                kNotFound,
            "v2 记录中的已吊销项迁移为墓碑");
      // 迁移后的状态再以当前格式（v4）落盘恢复，墓碑仍保留。
      std::vector<uint8_t> migrated_rec;
      v2_restored.persist_state(migrated_rec);
      Enclave migrated_restored(root);
      check(migrated_rec.size() == Enclave::kStateRecordSize &&
                migrated_restored.restore_state(migrated_rec.data(), migrated_rec.size()) &&
                migrated_restored.transact(kEndpointSks, kSksKeyCheck, dead_id,
                                           Enclave::kKeyIdSize, out) == kNotFound,
            "v2 迁移后的墓碑可写入新格式记录并保留");

      // 兼容恢复 v3 记录（IDENST03，墓碑环但无 akpu 代次）：墓碑保留、代次从 0 开始。
      std::vector<uint8_t> v3(Enclave::kStatePayloadSizeV3, 0);
      memcpy(v3.data(), "IDENST03", 8);
      const uint32_t v3_ver_ok = 3;
      memcpy(v3.data() + 8, &v3_ver_ok, 4);
      const uint32_t v3_count = 1;
      memcpy(v3.data() + Enclave::kStatePayloadSizeV1, &v3_count, 4);
      memcpy(v3.data() + Enclave::kStatePayloadSizeV1 + 4, dead_id, Enclave::kKeyIdSize);
      std::vector<uint8_t> v3_ok_rec;
      seal(root, kStateKeyClass, v3.data(), v3.size(), unused, v3_ok_rec);
      Enclave v3_restored(root);
      check(v3_ok_rec.size() == Enclave::kV3StateRecordSize &&
                v3_restored.restore_state(v3_ok_rec.data(), v3_ok_rec.size()) &&
                v3_restored.akpu_epoch() == 0 &&
                v3_restored.transact(kEndpointSks, kSksKeyCheck, dead_id, Enclave::kKeyIdSize,
                                     out) == kNotFound,
            "旧版 v3 记录可恢复且墓碑保留、代次为 0");

      // v3 载荷里未占用墓碑槽夹带数据必须被拒。
      std::vector<uint8_t> v3_bad(Enclave::kStatePayloadSizeV3, 0);
      memcpy(v3_bad.data(), "IDENST03", 8);
      const uint32_t v3_ver = 3;
      memcpy(v3_bad.data() + 8, &v3_ver, 4);
      const uint32_t bad_count = 0;
      memcpy(v3_bad.data() + Enclave::kStatePayloadSizeV1, &bad_count, 4);
      v3_bad[Enclave::kStatePayloadSizeV1 + 4 + 15] = 0x99;  // 槽 0 未被计数占用却非零
      std::vector<uint8_t> v3_bad_rec;
      seal(root, kStateKeyClass, v3_bad.data(), v3_bad.size(), unused, v3_bad_rec);
      Enclave v3_bad_restored(root);
      check(!v3_bad_restored.restore_state(v3_bad_rec.data(), v3_bad_rec.size()),
            "v3 未占用墓碑槽夹带数据被拒");
    }
  }

  printf("SEP_TESTS_DONE failures=%d\n", failures);
  return failures ? 1 : 0;
}
