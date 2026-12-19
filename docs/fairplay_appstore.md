# App Store 登录、下载与安装（实验性移植）

本页说明 iDroid 新增的可选 App Store 路径：在本机运行 Anisette 服务，让
App Store 的账号登录、免费应用下载和安装钩子工作，并在安装时复用
[离线 FairPlay 解密](fairplay.md) 的凭据。

它是从
[`GIT-LINCC/nx789j-hakios-ios26`](https://github.com/GIT-LINCC/nx789j-hakios-ios26)
commit `2399474` 移植的源码（MPL-2.0，部分文件沿用 MIT/Apache-2.0 依赖），
目标固件为 iDroid 的 **iOS/iPadOS 27.2.1 (24B156)**；参考项目针对
**iOS 26.6.2 (23G90)**。这个路径**尚未在 iDroid 真机上用真实 Apple ID
验证**，私有类/选择器/错误码在 27.2.1 上可能变化。

## 包含什么

| 部分 | 来源 / 文件 | 作用 |
| --- | --- | --- |
| 本地 Anisette | `guest/anisette/redwood_anisetted.mm`、`scripts/build-anisette*.sh` | 仅在 `127.0.0.1:6969` 监听；首次登录时才向 Apple 获取 ADI 身份并保存到 `/private/var/idroid/sapd/adi`（0600） |
| Store 注入库 | `guest/storehooks/inject_store26.m` | 把 `akd` / `appstored` 的 Anisette 请求转到本机；捕获 Storefront `apiToken` 并为 `fetchMediaToken` 提供兼容结果；App Store 下载时改用 Variant B IPA，并把对应 SINF 传给安装任务 |
| 安装注入库 | `guest/storehooks/inject_fp26.c` | 在 `installd` 完成安装时同步请求解密、保留 SINF 校验结果 |
| FairPlay CLI | `guest/fpdec/redwood_fpdec.c` | 独立的离线解密命令（不启用 `RW_FPDEC_LIBRARY_ONLY`） |
| FairPlay 凭据辅助工具 | `scripts/fairplay/` | 复刻参考项目的跨机 arm64e 中继、SC Info.sidb 捕获与离线凭据探测工具；只处理用户自己的凭据，不包含 Apple 秘密 |
| 签名辅助 | `guest/installer/idroid-ldid.c` | CLI 需要的 `ldid -e` / `ldid -I... -S...` 子集，使用项目自己的 `adhoc_sign.h`，不依赖 `/var/jb/usr/bin/ldid` |
| 内核注入 | `kernel/proc.cpp` | 仅当标记文件存在时，把两个动态库追加到指定进程的 `DYLD_INSERT_LIBRARIES` |
| 启动注册 | `tools/fwprep/launchd.go` | 在守护进程和标记都存在时注册 `dev.idroid.anisetted` |
| 应用部署 | `app/src/dev/idroid/panel/GuestFiles.java` | 只有五个部件全部存在时才写入标记；否则删除标记，不启用 |

## 权限与开关

功能包不附带任何 Apple ID、密码、FairPlay 凭据或密钥。它靠一个标记文件
启用：

```text
/private/var/idroid/sapd/anisette_url.txt
```

应用每次启动时仅当 `/usr/libexec/` 下同时存在
`idroid-anisetted`、`idroid-storehooks.dylib`、`idroid-fphooks.dylib`、
`idroid-fpdec`、`idroid-ldid` 五个文件时写入
`http://127.0.0.1:6969\n`；否则删除旧标记。内核只在这个标记存在时注入
动态库，Anisette 的 launchd 作业也只在守护进程和标记都存在时注册。因此删掉
其中任意一个文件，或使用未带这五个文件的构建（应用会检查 APK 清单并删除旧标记），
即可关闭该路径；旧版本留下的文件本身可以保留。

默认注入名单是 `kernel/proc.cpp` 里的 `store_procs` / `fp_procs`，覆盖 App Store、
账户与 FairPlay 进程，以及参考项目使用的 iCloud、照片、PCS 和 APNs 进程，包含
`AppStore`、`appstored`、`amsaccountsd`、`amsengagementd`、`storekitd`、
`itunesstored`、`jetpackassetd`、`accountsd`、`appleaccountd`、`akd`、
`Preferences`、`cdpd`、`passd`、`itunescloudd`、`cloudd`、`bird`、`cloudphotod`、
`dataaccessd`、`calaccessd`、`com.apple.sbd`、`ProtectedCloudKeySyncing`、
`apsd`、`ind`、`familycircled`、`installd` 和安装协调进程。注入仍受
`anisette_url.txt` 标记保护，目标进程内部按进程名启用对应功能。

## 凭据仍然需要自己取得

登录和下载成功，不代表本机能自动得到 FairPlay 登录凭据。安装时要把加密
IPA 变成可运行的明文，需要与该 Apple ID 匹配的 16 字节 FairPlay 凭据。这个
仓库**不提供凭据提取**，也没有把它自动化：

- 参考项目的手工流程（Intel macOS 虚拟机、Music.app、kbsync 中继、
  `SC Info.sidb` → `credential.bin`）不包含在本移植内；
- 仍可用现有安装路径导入：把 `credential.bin` 放进你自己 IPA 的
  `SC_Info/`，通过 Install.app 安装该 IPA。`idroid-installd` 会把它校验后
  保存到 `/private/var/mobile/Library/iDroidFairPlay`（0700，文件 0600），
  并从暂存目录删除；
- 没有可用凭据时，App Store 登录/下载可以尝试，但安装后的加密应用无法解密
  运行，安装钩子会在缺少匹配凭据时跳过或使安装失败。

App Store 区域默认使用参考项目的中国区 `143465-19,29`。如果账号不在中国区，
可以在设备上以 root 写入 `/private/var/idroid/sapd/storefront.txt`（例如美区
`143441-1,29`，以账号实际商店为准），或按需修改 Store 注入代码。该文件没有
图形界面设置。

## 构建

需要 macOS + Xcode 命令行工具、iOS SDK、`cmake`、`ninja`；还需 Android SDK /
NDK / Go 才能打包 APK（这些是原有要求）。

```sh
sh scripts/build-anisette-deps.sh   # 克隆并编译 apple-auth v0.1.3 + MbedTLS v3.6.2
sh scripts/build-anisette.sh
sh scripts/build-storehooks.sh
sh scripts/build-fpdec.sh
sh scripts/build-installer.sh       # 原有的安装守护进程
sh scripts/build-apk.sh             # 把五个新文件加入 assets/daemons
```

- 依赖源与静态库放在 `build/anisette-deps/`。Apple-auth 会打上
  `patches/apple-auth-store-v1-md.patch`（Store AMD/DSID 支持）。
- 可用 `IOS_SDK`、`IOS_DEPLOYMENT_TARGET`、`ANISETTE_DEPS` 覆盖默认值；
  默认目标版本为 27.0。
- 编译 `idroid-ldid` 时使用 `guest/installer/adhoc_sign.h`（GPL-3.0-or-later），
  它与 MPL-2.0 的 FairPlay 库作为独立进程/文件分发；详见文件头。
- apple-auth 的 MIT、其第三方说明和 MbedTLS 的 Apache-2.0 文本保存在
  `guest/anisette/`，并由 `build-apk.sh` 追加到 APK 的 `NOTICES.txt`。

## 运行时文件与排错

| 路径 | 内容 |
| --- | --- |
| `/private/var/idroid/sapd/anisette_url.txt` | 总开关 / Anisette URL |
| `/private/var/idroid/sapd/adi/` | Anisette 本机状态（0600，不要外传） |
| `/private/var/tmp/idroid-anisetted.log` | Anisette 守护进程日志 |
| `/private/var/log/idroid-fpdec.log` | 自动解密/重签日志 |
| `/private/var/mobile/Library/iDroidFairPlay/` | 导入后的 FairPlay 凭据 |
| App 的 `appstored` 缓存日志 | Store 注入库的详细日志 |

如果登录失败：先确认标记、五个文件和 `dev.idroid.anisetted` 作业都存在，
再看守护进程日志与 `appstored` 日志。如果下载成功但安装后的应用打开即退：
确认 `idroid-installd` 日志里出现解密/重签记录，并确认凭据与 Apple ID 匹配；
若 `validateSinf` 仍拒绝，可能是 iOS 27 的错误码或安装钩子选择器变化。

## 风险与项目政策

- 这是一个未在真机验证的源码移植，不是“保证可以登录/安装”的完成品。
  私有 API、错误码、进程名和系统服务在 iOS 27.2.1 上可能与参考项目不同。
- Anisette 的 provisioning 身份字符串仍沿用参考项目的 Mac OS X 26.6 /
  `MacBookPro13,3` 组合（`guest/anisette/redwood_anisetted.mm` 顶部）；若 Apple
  的登录服务拒绝该身份，需要另外调整这些版本/机型字符串。
- 本地 Anisette 首次 provisioning 会向 Apple 发送设备/操作系统身份信息；状态
  留在本机，不含账号密码。不要公开 `adi/`、日志或凭据文件。
- 每个 Apple ID 的登录/双重认证仍需用户自己在受信任设备和网络上完成。
- 本移植与 [CONTRIBUTING.md](../CONTRIBUTING.md) 中“不得绕过 App Store 加密
  等保护”的贡献政策存在冲突。该功能是用户明确要求的实验性本地修改；是否
  合入上游、以及如何处理政策冲突，应由项目维护者决定。
