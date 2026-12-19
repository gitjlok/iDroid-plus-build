# iDroid+ 0.11.0（国产手机优化版）

> **说明：本项目是基于上游 [tiann/iDroid](https://github.com/tiann/iDroid) 的优化与轻量修改版本，并非上游官方版本。**
> 本项目更适用于中国境内的国产手机使用环境，针对国产手机修改了应用包名，以激发设备的最大性能。
> 作者时间有限，上游更新同步不及时属于正常情况，敬请理解。

## 项目简介

iDroid+ 在 Android 手机上以普通应用的方式原生运行未修改的 iOS 系统（可进入主屏幕并使用应用），无需刷机、无需 Root、无 CPU 模拟。它基于上游 iDroid v0.10 的代码进行同步与精简优化，面向国产手机做了额外适配。

- **无刷机、无 Root**：以普通应用运行，不修改 Android 系统与用户数据。
- **原生速度**：iOS 代码直接运行在手机 arm64 CPU 上，没有指令翻译。
- **硬件加速图形**：支持的 GPU 通过 Vulkan 运行 Metal，最高支持高刷新率；不支持的设备可回退到 CPU 渲染。0.11.0 合入了 Mali-G610/PanVK 的显存同步修复，以及 Photos 全尺寸 4:2:0 照片变绿的修复。
- **完整触控与按键**：支持全面屏触控、手势、音量键、外接键盘/触控板，以及 iOS 音频输出。
- **网络共享**：iOS 应用可共享 Android 设备的网络连接，同时隔离仅监听本机的服务。
- **IPA 安装**：支持分享或打开未加密的 `.ipa` 文件安装到主屏幕（也支持 `.tipa`）。
- **国产手机优化**：针对国内常见手机环境修改包名以激发最大性能，并加入启动、显示、输入、GPU、内核与网络方面的多项优化。
- **纯中文文档**：本文档与 [OPTIMIZATIONS.md](OPTIMIZATIONS.md) 均使用中文编写，便于国内用户阅读与二次修改。

## Apple ID 与苹果配套服务（实验性）

本项目正在尝试恢复 Apple ID 登录与 iCloud 配套服务：

- iOS / iPadOS 的 Apple 账户、iCloud、查找网络、App Store 的账户与商店服务已按需启动，并补充恢复了 iCloud 备份、iCloud 媒体云、iCloud 邮件、DeviceCheck，以及 iMessage/FaceTime 的账户与通信服务，无需开机自启，不影响启动速度。
- “设置 → 设备 → 序列号”已加入登录前提示：登录 Apple ID 或 iCloud 前建议生成随机序列号并重启，避免多台设备共用默认序列号。
- 受硬件条件限制，目前没有基带与短信能力，Apple ID 双重认证请使用已信任的 Apple 设备确认；安全隔区为软件语义模拟，可模拟设备密码的设置/修改/删除、锁定/解锁校验、失败退避与 keybag 状态，但没有硬件密钥与 FairPlay，App Store 下载的加密应用仍不能安装或运行；iMessage/FaceTime 虽已按需启用相关服务，但仍需真机验证。
- 在上述硬件限制下，另有一条实验性的离线 FairPlay 解密/重签路径：安装 App Store 加密 IPA 时，可以在 IPA 的 `SC_Info/` 中放入自己 Apple ID 的 FairPlay 凭据，尝试由设备上的安装守护进程离线解密并重新签名；项目不提供获取凭据的工具，凭据也不会离开本机。该路径目前只有合成数据测试，尚未在真机和真实凭据上验证。详见 [docs/fairplay.md](docs/fairplay.md)。
- 还移植了本地 Anisette、App Store 下载改写/安装钩子和内核注入，用于尝试让 App Store 账号登录和免费 App 下载流程工作。仍需自行取得匹配账号的 FairPlay 凭据；该路径针对参考项目的 iOS 26.6.2 编写，**尚未在 iDroid 的 iOS 27.2.1 真机上验证**。详见 [docs/fairplay_appstore.md](docs/fairplay_appstore.md)。
- 0.11.0 保留并继续推进 Apple 账户/iCloud 登录链路研究：0.10.4 加入的软 ADI/Anisette、macOS Absinthe 手动签名工具（NAC/NQ）、Absinthe 数据刷新与登录签名校验等实验性代码仍在。当前仍处于研究验证阶段，实际登录结果受账号风控、设备身份与 Apple 服务端策略影响，不保证所有账号可用。
- 上游 0.11 更换了 AKS 主密钥架构；本项目继续保留本地软件 SEP 与 SEP 封包 AKS 实现，避免与现有 keybag 数据不兼容。
- 该功能属于实验性尝试，实际可用性取决于账号风控、双重认证方式与机型环境，请在遵守 Apple 服务条款的前提下使用自己的账号。

## 系统维护与版本

- “设置 → 设备”提供“重新解析系统”和“重启系统”，手机、iPad、Watch 与 Mac 四种系统均可使用。重新解析会保留应用和数据，重新生成启动项、缓存补丁与 IOKit 注册表，以便旧固件根应用最新补丁。
- iPhone 的灵动岛由客系统原生渲染：启动前 `fwprep island` 会设置 MobileGestalt 的灵动岛能力位与 iPhone 14 Pro 布局值，点击展开、实时活动、计时器、音乐与充电等由 iOS 自己处理；Android 面板不再额外叠加深色胶囊或刘海遮挡。首次安装、修改显示设置或序列号会清空 MobileGestalt 缓存，若第一次启动未立即出现，再重启一次系统即可。
- 当前仓库与上游最新主线中的固件版本均为 iOS/iPadOS 27.2.1（24B156）、watchOS 27.2、macOS 27.2.1。虽然 Apple 已发布 iOS/iPadOS 27.3（24C69），但上游尚未适配 27.3 的固件元数据、共享缓存代码补丁与 `fwprep` 注册表；iDroid 的固件需要逐版本补丁并重新准备根目录，不能通过系统内“软件更新”直接 OTA 到 27.3，本项目也不会伪造版本号或提供无效的更新补丁。待上游支持后再同步合入。

## 蓝牙与外部设备（实验性）

- 当前版本尚未模拟 iOS 原生蓝牙控制器，`bluetoothd`、`bluetoothuserd` 保持禁用，因此 iOS 内的蓝牙配对、AirDrop、AirPods 高级功能与 BLE 应用暂不可用。
- 0.11 已合入上游的外接设备桥接：支持把 Android 已连接的物理/蓝牙键盘、鼠标与游戏控制器转发给 iOS（多键盘、鼠标与最多四个控制器，具体能力取决于 Android 驱动与硬件）。游戏控制器反馈插件在本地构建时需要先运行 `scripts/build-gamepad.sh`。
- 键盘按键按 HID 键盘用法转发给 iOS；iOS 负责输入法、按键重复与文本输入。蓝牙耳机和音箱仍通过 Android 媒体音频路由播放 iDroid 的声音。

## 国产手机与包名说明

为了在国产手机上获得更稳定的性能表现，本项目将安装包名调整为 `com.antutu.ABenchMark`，并保留与原版一致的签名覆盖安装能力：

- 修改包名是为了适配国产手机系统对应用调度、性能释放与兼容性的策略，从而尽量激发设备的最大性能。
- 如需覆盖安装旧版本，请确保使用相同签名密钥；否则请先卸载旧版本。
- 该项目更适用于中国境内手机环境，其他地区的设备也可以运行，但部分优化可能需要按机型调整。

## 与上游的关系

- 代码基线来自上游 [tiann/iDroid](https://github.com/tiann/iDroid)，并已同步上游 v0.11.0 及之后的 `main` 分支更新。
- 本项目是在上游基础上的**优化与轻量修改版本**，保留了上游的核心能力与安全修复，同时叠加了面向国产手机的优化与个性化调整。
- 具体改动清单、优化项目与验证记录见 [OPTIMIZATIONS.md](OPTIMIZATIONS.md)。
- 当前项目仓库：[https://github.com/hmascs/iDroid-plus](https://github.com/hmascs/iDroid-plus)
- 当前项目网站：[https://hmascs.github.io/iDroid-plus/](https://hmascs.github.io/iDroid-plus/)
- 上游项目源代码仓库：[https://github.com/tiann/iDroid](https://github.com/tiann/iDroid)
- 上游项目网站主页：[https://idroid.run/](https://idroid.run/)

## 版本与更新说明

- 当前版本：**iDroid+ 0.11.0**（同步上游 0.11，合入 Mali-G610/PanVK GPU 修复）。
- 最新 APK 下载：[iDroid-plus-0.11.0.apk](https://github.com/hmascs/iDroid-plus/releases/download/v0.11.0/iDroid-plus-0.11.0.apk)（SHA-256 校验文件见同一 Release）。
- 0.11.0 更新亮点：同步上游 v0.11.0 的原生灵动岛、Night Shift/True Tone、外接键盘/鼠标/游戏控制器、App cryptex、显示与内核性能改进；合入 Mali-G610/PanVK 修复（kbase 上不再使用 DRM syncobj payload 拷贝、Photos 全尺寸 4:2:0 照片不再变绿）；继续保留本地软件 SEP/AKS、Apple 账户/iCloud 研究、Siri 唤醒、固定刷新率以及 iDroid+ 品牌与国产手机优化。
- 0.10.4 更新亮点：修复 iOS 27 相机取景器黑屏——为 `cameracaptured` 使用的 `RgfxRenderCommandEncoder` 补齐 `setAlphaTestReferenceValue:` 与单参数 `setPrimitiveRestartEnabled:`，避免 `NSInvalidArgumentException` 崩溃循环；同时更新 Apple 账户/iCloud 登录链路研究代码，加入 macOS Absinthe 手动签名工具、Absinthe 数据刷新与登录签名校验，并提供相关研究文档。
- 0.10.3 更新亮点：持续优化流畅度、降低突然卡顿——内核 IPC 活跃端口位图消除通知溢出全端口表扫描；面板链路改用单调时钟等待；GPU 宿主控制环回复与帧提示缓冲复用；更多后台同步与分析服务降为低优先级按需运行；视频时间戳、电量广播、环回 socket 等高频路径消除临时分配。
- 0.10.2 更新亮点：新增由 iOS 原生渲染与交互的灵动岛，不再叠加 Android 面板仿灵动岛外观；移除“顶部遮挡”设置；优化 Sileo 托管运行时启动刷新；修复重新连接后系统重启事件接收。
- 由于作者投入时间有限，本仓库**同步上游更新不及时属于正常现象**，请不要将其视为上游最新版本的实时镜像。
- 欢迎在时间允许的情况下持续跟进上游更新，并根据需要自行合并上游改动。

## 构建方式

需要 Android SDK Platform 37、对应 build-tools，以及 NDK（用于原生代码）：

```sh
scripts/build-apk.sh
```

在没有 git 标签的环境下，构建脚本默认版本号为 `0.11`。应用显示名称为 `iDroid+`，安装包名为 `com.antutu.ABenchMark`。

## 声明

- 本项目不包含任何 Apple 软件，固件由应用直接从 Apple 服务器下载到设备。
- 本项目基于上游 iDroid 的 GPL-3.0 开源许可进行修改与分发，请遵守相应开源许可与上游项目规范。
- 本项目与 Apple 公司无任何关联；iOS 及相关商标归 Apple 所有。
- 本项目为社区优化与轻量修改版本，作者会尽量修复问题，但不保证与上游保持同步更新频率。
