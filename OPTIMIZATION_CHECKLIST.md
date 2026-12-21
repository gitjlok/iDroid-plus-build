# iDroid+ 优化工作清单

> 用法：每轮工作开始先阅读本清单，选择一项未完成目标推进；本轮结束后立即更新状态、验证结果与提交号，再继续读取下一项，不暂停对话。  
> 约束：仅做低风险且有实际收益的优化；文档保持纯中文；**构建、打包、发布 APK 必须等待用户明确同意**。

## 状态图例

- `[x]` 已完成
- `[~]` 进行中
- `[ ]` 待办
- `[!]` 阻塞或需用户确认

## 已完成

- [x] 同步上游 `tiann/iDroid` 最新主线（v0.10 之后更新），保留 fork 的国产手机刷新率、包名与启动优化
- [x] 再次同步上游 `tiann/iDroid` 主线至 `60710777`（合并提交 `e1dd63a3`）：视频 NV12 原生检测与全范围/P010 直通打包、`locationd` 停止 1 Hz 模拟定位重放、reims-vgpu 测试补丁与 `kqrearm` ABI 测试，保留本仓 `AvcProtocol` 定长时间戳与 `VideoFrames` Aerial 缩放路径
- [x] 项目更名为 `iDroid+ 0.10`，文档与说明改为纯中文
- [x] 已使用原版一致签名的密钥完成并发布 `v0.10` APK（对应提交 `741c097`）
- [x] 已构建并发布 `v0.10.2` APK（versionCode 989，新增系统原生灵动岛与 Sileo 运行时优化，SHA-256 `bc1f18647d7b09e08180ee2709c5b87cbe01ca6772bad69e0fa147d0e95bcf37`），已在 GitHub Release 标明新增灵动岛
- [x] 已构建并发布 `v0.10.3` APK（versionCode 990，iOS/iPadOS 流畅度与降低突然卡顿优化，SHA-256 `265c34bdb93025a7cadd6e2034408c3c69c68a528cfaf14c41a76f197b53c1f1`）
- [x] 新增软件安全隔区（SEP）核心 `kernel/sep.h`：设备根 UID/GID 域分隔派生、HMAC-SHA256、CTR-DRBG、nonce 生命周期与带认证密钥封装；AppleKeyStore wrap/unwrap（selector 10/11）升级为认证封装并兼容旧格式，`AppleSEPManager` 加诊断埋点，新增 `septest` 主机测试
- [x] 借鉴公开 SEP 端点资料补全语义：固定端点号、sepd/seprom/disc opcode 表、4CC 服务表、ART（防重放票据）DER 编解码与 HMAC 绑定及单调计数器防重放；原创 `Enclave` mailbox 交互模型（信箱事务→端点分发→结构化响应）；统一 SEP 随机源为单一 Enclave TRNG，`septest` 扩至约 45 项
- [x] 补全 AppleKeyStore keybag/锁屏 selector：新增 0（握手）、14（系统 handle）、8/32（锁屏 latch）、9（无密码解锁）、23（bag UUID）分支，加入可单测 `Keybag` 状态机与完整 10 字段设备状态 DER 字典编码，句柄区分设备/per-user；已验证的 17/35 输出保持不变
- [x] 加固 SEP 软件解码逻辑：`DerCursor` 按严格 DER 拒绝不定长/前导零/非最短长度编码并新增 `done()` 无剩余字节校验，`art_decode` 校验顶层与内层无附加数据并解析校验子计数器 SET，`unseal` 显式校验 kid 与设备根+保护类派生值一致，新增对称的 `decode_device_state`（拒绝未知键/重复键/截断/非 SET），`septest` 扩至约 111 项
- [x] 实现密码与 keybag 状态机并在真实 AppleKeyStore 路径接入：selector 15 设置/修改/删除密码（支持 raw 密码与 ACM 句柄 options bit2）、selector 42 `kAKSVerifyPassword` 校验并计数、selector 9 解锁支持密码指针/inband、selector 7/17/35 输出实时 `ss`/`sls`/`sfa`/`sb`、selector 43 `akpu` 随密码开关；5 次失败 60 秒退避，密码相关请求体不写入日志
- [x] 新增软件凭证库 `CredentialVault` 与 `scrd`/`sks`/`arts` 业务端点，AppleCredentialManager 上下文创建/删除、`0x28` SetData、`0x29` GetData 接入凭证库，`0x03` VerifyPolicy 支持 300 秒验证复用；`akstest` 85 项、`acmtest` 17 项、`iokittest` 增加 selector 7/42 用例
- [x] 显示、输入、相机、DNS、音频、IOKit、GPU 热点路径多轮对象池与缓冲复用优化（详见 `OPTIMIZATIONS.md`）
- [x] 建立每 2 小时自动继续优化的定时任务，持续按本清单推进源码优化
- [x] 减少启动动画与界面绘制路径的每帧分配：复用启动动画详情文本 `TextPaint` 与 `StaticLayout` 缓存；复用鼠标/触控板事件归一化坐标数组
- [x] `PanelLink` 的键盘、响铃、按键组合与连接初始化控制包改用共享 48 字节暂存缓冲区，消除事件路径临时 `ByteBuffer` 分配
- [x] 评估显示合成的回调池锁与节奏控制锁：保留现有互斥锁（条件变量等待需要互斥锁，池锁临界区极短且无竞争），不做无锁化以避免 ABA 与竞态风险
- [x] 优化 `hostlink.cpp` 光标图像发送缓冲复用，消除光标更新时的临时分配与拷贝
- [x] 优化 IOKit 属性查询与序列化：线程本地复用属性名、XML、序列化与 OOL 缓冲，`ool_reply` 交换缓冲区实现零复制，`get_properties` 避免整字典复制
- [x] 优化 `VolumeLink` 收发缓冲区复用，并合并 `MainActivity` 音量状态的高频磁盘写入（`onStop` 时刷新）
- [x] 将软件更新源、源代码仓库与项目网站定向到当前项目 `hmascs/iDroid-plus` 与 `hmascs.github.io/iDroid-plus`，关于页保留上游项目网站 `idroid.run` 与上游仓库 `tiann/iDroid` 并标注为上游项目
- [x] 关于页与更新提示中的软件名称统一改为 `iDroid+`，同步中英文及多语言资源、更新资产命名与发版工作流
- [x] 检查设置与状态持久化的无关键值写入：合并窗口亮度滑杆的 `windowBrightness` 高频磁盘写入（松手或停止 300 毫秒后写入）
- [x] 检查 GPU 宿主与驱动每帧分配：内核 Surface Block 参数改用栈数组 span；GPU 宿主 present 等待表与未答复 present 表由 `std::map` 改为保留容量的 `std::vector`，消除每帧分配
- [x] 探索 Apple ID 与苹果配套服务：在 iOS/iPadOS 将 iCloud 备份（`backupd`）、媒体云（`itunescloudd`）与 iCloud 邮件（`icloudmailagent`）改为按需启动，提升裁剪版本到 `p1-2-v30`，watchOS 保持禁用；文档补充实验性说明与限制
- [x] 继续优化 Apple ID 支持：将 iMessage/FaceTime 账户与通信服务（`imagent`、`communicationtrustd`、`transparencyd`、`StatusKitAgent`、`sociallayerd`、`cmfsyncagent`）与 `devicecheckd` 移入 `accountServiceLabels` 按需启动，基带/电话/紧急服务保持禁用，裁剪版本提升到 `p1-2-v31`
- [x] 在“设置 → 设备 → 序列号”说明中加入登录 Apple ID/iCloud 前生成随机序列号的提示
- [x] 检查启动阶段 `BundleAssets`、固件准备与解压路径的 I/O 与校验开销：`BundleAssets` 印章快速跳过改为按字节校验摘要与解析条目，消除整份字符串复制与转码；`GuestFiles` 帧缓冲偏好检查改为流式查找键，不再整文件读入内存
- [x] 蓝牙支持第一阶段：iOS 模式新增物理/蓝牙 HID 键盘事件转发到内核 HID 键盘服务，过滤虚拟键盘、对话框与游戏手柄事件；文档补充蓝牙能力与限制说明
- [x] 设置新增“重新解析系统”：支持手机、iPad、Watch、Mac 清空补丁/裁剪/注册表印章并重新运行 `fwprep job`/`registry` 与语言同步，旧固件根可直接应用最新补丁
- [x] 四种系统统一“重启系统”入口并修复系统重启时界面同步等待启动导致看似卡死的问题；为删除系统、重新解析、重启、切换设备与安全启动补充互斥保护；iPhone 顶部遮挡默认改为灵动岛外观
- [x] 修复 reattach 场景下收不到系统重启事件：手机、iPad、Watch、Mac 全部监视 `ikernel.reboot` 标记并处理 `restart`/`halt`，缩短轮询到 250 毫秒；`switchTo` 推进启动代次并提前清空进程指针，防止旧监视线程干扰新系统
- [x] 系统级原生灵动岛：新增 `fwprep island` 在启动前修改客系统 MobileGestalt 缓存（能力位与 iPhone 14 Pro 布局 `2556`），由 SpringBoard 原生渲染并处理交互；移除 Android 面板的仿灵动岛/刘海外观层与“顶部遮挡”设置，不再叠加额外遮挡
- [x] 优化 `SileoBootstrap` 每次启动刷新托管运行时的重复开销：权限已一致时跳过 `chmod`，包装脚本改用精确长度读取比对，`dpkg/status` 已规范时走快速路径避免整份拆分/重建与正则编译，并复用静态目录、虚拟包、正则与脚本常量
- [x] 减少卡顿与突然卡顿：`MainActivity` 每秒显示/热状态/帧统计/音量查询移到后台维护线程并复用手势坐标数组；GPU 宿主控制完成环普通回复改用内联存储、显示输出未释放帧由固定槽位保存；后台 `backupd`、`itunescloudd`、`icloudmailagent`、`photoanalysisd` 降低调度与 I/O 优先级，裁剪版本升至 `p1-2-v32`
- [x] 继续降低卡顿：GPU 宿主服务线程跨中断复用控制回复与延迟日志数组，触觉链路复用 `Os.poll` 描述符数组；iOS/iPadOS 将 `searchd`、`biomed`、`dasd`、`duetexpertd` 标记为 `Background`/`LowPriorityIO`，裁剪版本升至 `p1-2-v33`
- [x] 进一步减少触摸滚动卡顿：`DisplayLink` 复用主线程/维护线程同步的显示刷新率缓存，滚动与惯性触发不再每次触摸移动都查询 `Display.getRefreshRate()`；`MainActivity` 维护轮询复用刷新率同步返回值，去除重复显示查询
- [x] 批量减少高频临时分配：Wi-Fi 扫描/通道/ICMP/辅助控制消息/`net_ctl`/`poll`/`select`/nstat 网络快照/接口枚举/路由写入等内核路径复用线程本地缓冲；GPU 宿主表面写入列表复用线程本地数组；Android 电量广播与上报流去掉 `ByteBuffer` 分配并复用输出流，面板姿态事件复用变换矩阵
- [x] 继续降低运行期抖动：GPU 宿主 CPU 放置/帧提示扫描改用无 stdio 缓冲的 `open/read` 栈缓冲、线性查找与复用亲和性检查数组，`DisplayOut` 已发送缓冲改用预分配向量；Wi-Fi 扫描打包复用缓冲并用无分配 UTF-8/MAC 解析；`IOSurface` KV、`memobj` 切片与 `net_ctl` 写入复用线程本地缓冲与槽位
- [x] 进一步减少绘制与链路高频分配：`WatchCase` 缓存表壳/背板/表冠/侧键着色器并复用投影角点数组；`DisplayLink` 缓存面板几何与透明度以跳过重复 JNI 调用；`HostSocket` 缓存输出流；内核缩放器复用 YUV 采样权重缓冲，`PROC_PIDLISTFDS` 复用描述符列表
- [x] 继续减少视频、电量与网络创建路径分配：`AvcProtocol` 待配对时间戳改用定长 `long` 数组消除每帧装箱；`BatteryLink` 复用草稿数组并跳过未变化广播；内核环回 socket 别名列表改用栈数组优先
- [x] 降低高负载下的突发卡顿：内核 IPC 端口表新增活跃端口位图，通知环溢出与定时器重建不再在全局锁下扫描完整端口表；`hostlink` 条件变量改用单调时钟等待；GPU 宿主服务线程用复用字节区统一存放控制环非内联回复，`FrameHint` 预留帧耗时数组容量
- [x] 新增 IPA 只读结构解析：`ipa-preflight.py --describe` 把包结构与元数据（bundle 信息、最低系统版本、平台/设备族、后台模式/所需能力）及每个 Mach-O 切片的架构、加密命令 cryptid、平台 minos/sdk、依赖库、签名解析为 JSON，`install-ipa.sh --describe` 无需 adb 即可出报告；对 App Store 加密包明确标注 `store_encrypted`/`verdict`，只解析不解密、不使其可安装

## 进行中

- [ ] Apple ID 与配套服务的真机验证（需连接真机确认登录、iMessage/FaceTime 流程；FairPlay/加密 IPA 仍受限）
- [ ] 蓝牙支持后续：iOS 原生蓝牙控制器/HCI 模拟、蓝牙鼠标与游戏手柄转发（当前仅完成蓝牙键盘 HID 转发，蓝牙音频经 Android 路由）

## 待办

- [ ] iOS/iPadOS 27.3（24C69）适配：上游最新主线仍为 27.2.1（24B156），需等待上游加入 27.3 的 IPSW 元数据、共享缓存代码补丁与 `fwprep` 适配，或提供 27.3 IPSW 后单独验证；不能在系统内 OTA 直接升级
- [ ] 真机验证原生灵动岛在 iOS 27.2.1 上的显示、点击展开、实时活动与通知横幅布局，以及首次生成/重建 MobileGestalt 缓存后的生效情况
- [ ] 真机验证四种系统的重启、抹掉系统、重新解析系统流程
- [ ] 在真机验证通过后，继续评估基带/短信验证码替代方案与更多 Apple 配套服务的按需启用
- [ ] 评估蓝牙鼠标/触控板与游戏手柄的 HID 转发协议及 iOS 指针输入兼容性
- [ ] 评估虚拟蓝牙 HCI 控制器与 Apple 蓝牙传输服务模拟的可行性（工作量与稳定性风险较高，需真机验证）

## 每轮固定验证项

- 使用 Android SDK、隐藏 API 桩与运行时库完整编译 `app/src` 全部 Java 源码
- 使用 NDK 编译 `app/jni/display.c` 与 `app/jni/video.c`
- 构建 `ikernel`（`build/kernel-check` 与 `build/android`）
- 运行 Java 主机测试集与 Python 主机测试、翻译测试
- 更新 `OPTIMIZATIONS.md` 与本清单，提交并推送到 `origin main`

## 最近更新记录

- 2026-12-18：建立清单；本轮完成启动动画文本布局缓存、鼠标坐标数组复用与 `PanelLink` 控制包暂存缓冲复用；Java 全量编译通过，Native 构建无变更，Python 主机测试 43 项通过，翻译测试 7 项通过，`PanelOutboxTest` 通过。
- 2026-12-18：完成显示锁评估（保留互斥锁）、`hostlink` 光标图像缓冲复用、IOKit 属性查询/序列化线程本地缓冲与零复制 OOL 回复、`VolumeLink` 缓冲区复用及音量状态写入合并；Java 全量编译通过，`display.c` NDK 编译通过，`kernel-check` 与 `android` 两套 ikernel 构建通过，Python 主机测试 43 项通过，翻译测试 7 项通过，`PanelOutboxTest` 通过。
- 2026-12-18：将更新检查与下载链接改为当前项目 `hmascs/iDroid-plus`（资产名 `iDroid-plus-<版本>.apk`），关于页拆分为当前项目与“上游项目”分组（保留 `idroid.run` 与 `tiann/iDroid`），统一关于/更新文案为 `iDroid+`，建立并发布 `site/` 到 GitHub Pages 项目网站 `https://hmascs.github.io/iDroid-plus/`；同时合并窗口亮度滑杆的配置写入。验证：Java 全量编译通过，更新源与更新源解析测试通过，翻译资源检查通过，翻译测试 7 项通过，Python 主机测试 43 项通过，`PanelOutboxTest` 通过，站点 Pages 部署成功，最新版本与 APK 下载地址可访问。
- 2026-12-18：完成 GPU 每帧分配优化（Surface Block 栈数组、GPU 宿主 present 表改复用向量）与 Apple ID/配套服务实验性恢复（iCloud 备份、媒体云、iCloud 邮件按需启动，裁剪版本 `p1-2-v30`）。验证：Java 全量编译通过，`display.c` NDK 编译通过，`kernel-check` 与 `android` 两套 ikernel 构建通过，`gpu-host.cpp` 使用 NDK 与补丁头文件语法检查通过，Python 主机测试 43 项通过，`PanelOutboxTest` 通过，翻译测试 7 项通过；本地 `scripts/test-host.sh build` 通过，CI 的 `fwprep` 与 `build-host` 通过。
- 2026-12-18：继续优化 Apple ID 支持（iMessage/FaceTime 通信账户服务与 `devicecheckd` 按需启动，裁剪版本 `p1-2-v31`；序列号设置增加登录前随机化提示），已构建并发布 `v0.10.1` APK（包名 `com.antutu.ABenchMark`，签名与原版一致，versionName 0.10.1，versionCode 981，大小约 29.2 MiB，SHA-256 `0adaf7b0967cdfc2b558dc6cfa695c543fdad6774c4cb65390a023c6ab40f477`）。验证：Java 全量编译通过，`tools/fwprep` 完整 Go 测试通过，翻译检查与翻译测试 7 项通过，APK 签名校验通过（v2/v3），Release 资产下载地址可访问。
- 2026-12-18：优化 `BundleAssets` 启动印章快速跳过校验（字节级摘要验证与条目解析）与 `GuestFiles` 帧缓冲偏好流式查找。验证：`BundleAssetsTest` 通过，Java 全量编译通过，Python 主机测试 43 项通过，翻译测试 7 项通过，两套 ikernel 无需重建，`display.c` NDK 编译通过。
- 2026-12-18：新增 iOS 模式物理/蓝牙 HID 键盘事件转发（`MainActivity.forwardIosKeyboard`），并记录蓝牙现状与限制（`bluetoothd`/`bluetoothuserd` 保持禁用，尚无 HCI 控制器模拟；蓝牙音频经 Android 路由）。验证：Java 全量编译通过，主机测试与 Python 测试通过。
- 2026-12-18：设置新增“重新解析系统”和“重启系统”，统一四种系统并修复重启界面阻塞；默认灵动岛外观；记录 iOS 26.3 与当前 27.2.1 的版本关系。验证：Java 全量编译通过，Python 主机测试 43 项通过，翻译测试 7 项通过，`PanelOutboxTest` 通过，翻译资源检查通过；本轮无 Native 代码改动。
- 2026-12-18：修复 reattach 下四种系统重启事件接收，完善 `switchTo` 代次与进程指针清理；确认上游最新主线仍为 27.2.1，iOS 27.3 尚无适配与 OTA 补丁。验证：Java 全量编译通过，Python 主机测试 43 项通过，翻译测试 7 项通过，`PanelOutboxTest` 通过。
- 2026-12-18：研究 DynamicCow、Nugget、GestaltX、VisibleIsland 等强开灵动岛方案后，新增 `fwprep island` 写入 MobileGestalt 能力位与 14 Pro 布局值实现系统级原生灵动岛；删除面板 `CutoutView` 外观覆盖及“顶部遮挡”设置与多语言字符串，仅保留 iOS 原生渲染的灵动岛。验证：`fwprep` Go 测试通过，翻译检查通过，Java 全量编译通过。
- 2026-12-18：优化 `SileoBootstrap.refreshManagedRuntime` 每次启动的托管运行时刷新：`setPosixMode` 权限相同时跳过 `chmod`，包装脚本减少缓冲分配，`dpkg/status` 规范时走快速路径并复用静态常量；补充稳定启动不重写状态数据库与托管脚本的测试。验证：`SileoBootstrapTest` 通过（`-Xlint:all` 无警告），Java 全量编译通过，Python 主机测试 43 项通过，翻译检查通过。
- 2026-12-18：按用户要求重新打包 `0.10.2`（versionCode 989，包含原生灵动岛、移除面板外观遮挡与 Sileo 优化）并发送到飞书；随后上传 GitHub Release `v0.10.2`，标题与说明标明新增系统原生灵动岛，附 APK 与 SHA-256 校验文件。验证：APK 包名与签名校验通过，`libfwprep.so` 含 `island` 子命令，APK 大小约 29.2 MiB。
- 2026-12-18：针对卡顿与突然卡顿继续优化：`MainActivity` 维护轮询迁至后台线程并复用手势坐标；GPU 宿主完成环内联回复与显示输出固定槽位；后台同步/照片分析服务设置 `Background`/`LowPriorityIO`（裁剪版本 `p1-2-v32`）。验证：`gpu-host.cpp` 使用 NDK 与补丁头文件语法检查通过，`fwprep` 临时副本测试中 `launchd` 相关与新增测试通过（仅临时环境依赖补丁导致既有 setuid 测试失败），Java 全量编译通过，Python 主机测试 43 项通过，翻译测试 7 项通过与翻译资源检查通过。
- 2026-12-18：继续降低卡顿：GPU 宿主服务线程将 `pending_replies` 与 `deferred_logs` 移出中断循环复用容量，避免每次中断固定分配；`HapticLink` 复用 `StructPollfd` 数组；iOS/iPadOS 将 `searchd`、`biomed`、`dasd`、`duetexpertd` 加入后台低优先级列表并提升裁剪版本到 `p1-2-v33`。验证：`gpu-host.cpp` NDK 语法检查通过，`fwprep` 临时副本 Go 测试通过 `launchd` 相关与新增测试（仅临时环境依赖补丁导致既有 setuid 测试失败），Java 全量编译通过，Python 主机测试 43 项通过，翻译测试 7 项通过。
- 2026-12-18：减少触摸滚动时的主线程开销：`DisplayLink` 增加显示刷新率缓存供 `drag`/`fling` 复用，不再每次触摸移动查询 `Display.getRefreshRate()`；`MainActivity.syncDisplayRefreshRate` 返回实时刷新率，维护轮询去除重复查询。验证：Java 全量编译通过（261 个类），`ScrollPacingTest` 通过，Python 主机测试 43 项通过，翻译测试 7 项通过；本轮无 Native 代码改动。
- 2026-12-18：批量处理高频分配点：内核 Wi-Fi 扫描/通道/`poll`/`select`/ICMP/辅助控制消息/`net_ctl`/nstat 网络快照/接口枚举/路由写入/扫描清洗/通知溢出数组改为线程本地或循环外复用；GPU 宿主 `wait_for_surface_writers` 与 `surface_lock` 的写入列表复用线程本地数组；Android 电量广播改用直接小端写入并复用上报流，面板姿态事件复用变换矩阵。验证：Java 全量编译通过（261 个类），全部 Java 主机测试通过，Python 主机测试 43 项通过，翻译测试 7 项通过，`build/kernel-check` 与 `build/android` 均构建通过，`gpu-host.cpp` NDK `-Werror` 语法检查通过。
- 2026-12-18：继续降低运行期抖动：GPU 宿主 CPU 放置/帧提示扫描改用 `open/read` 栈缓冲、线性查找与复用亲和性检查数组，`DisplayOut` 已发送缓冲改用预分配向量，完成环回复复用字节向量；Wi-Fi 扫描/报告打包复用缓冲并改用无分配 UTF-8/MAC 解析与直接小端读取命令；`IOSurface` KV 读写与槽位、`memobj` VMA 切片、`net_ctl` `writev` 扁平缓冲改用线程本地复用。验证：Java 全量编译通过（261 个类），全部 Java 主机测试通过，UTF-8/MAC 辅助函数对照校验通过，Python 主机测试 43 项通过，翻译测试 7 项通过，`build/kernel-check` 与 `build/android` 均构建通过，`gpu-host.cpp` NDK `-Werror` 语法检查通过，`gpuperftest` 与 `framehinttest` 主机测试通过。
- 2026-12-18：优化表壳每帧着色器与角点分配（`WatchCase` 布局时缓存着色器并复用角点数组）、`DisplayLink` 面板几何与透明度缓存跳过重复 JNI、`HostSocket` 输出流复用、内核缩放器 YUV 权重缓冲与 `PROC_PIDLISTFDS` 描述符列表线程本地复用。验证：Java 全量编译通过（263 个类），全部 Java 主机测试通过，Python 主机测试 43 项通过，翻译测试 7 项通过，`display.c` NDK 编译通过，`build/kernel-check` 与 `build/android` 两套 ikernel 构建通过，`scripts/test-host.sh build` 全部主机测试二进制构建通过。
- 2026-12-18：`AvcProtocol` 待配对时间戳改为定长 `long` 数组消除每个视频帧的 `Long` 装箱与哈希节点分配；`BatteryLink` 电量广播复用草稿数组并跳过未变化记录；内核 `lo_convert` 环回 socket 别名优先使用栈数组。验证：Java 全量编译通过，全部 Java 主机测试（含 `AvcProtocolTest`）与 `HostPrivilegeTest` 通过，Python 主机测试 43 项通过，翻译测试 7 项通过，`display.c` NDK 编译通过，`build/kernel-check` 与 `build/android` 两套 ikernel 构建通过，`scripts/test-host.sh build` 全部主机测试二进制构建通过。
- 2026-12-18：针对 iOS/iPadOS 突然卡顿继续深度优化：内核 IPC 端口表新增活跃端口位图，`watch_main` 通知环溢出与 `timer_main` 定时器重建改为只遍历已分配端口，不再在全局 IPC 锁下扫描完整 65536 项端口表；`hostlink` 条件变量改用 `CLOCK_MONOTONIC` 等待避免校时导致节流异常；GPU 宿主服务线程将非内联回复改为复用字节区偏移存储，`FrameHint` 帧耗时数组预留容量。验证：Java 全量编译通过，全部 Java 主机测试与 `HostPrivilegeTest` 通过，Python 主机测试 43 项通过，GPU 帧率测试 18 项通过（1 项设备测试跳过），翻译测试 7 项通过，翻译资源检查通过，`display.c` NDK 编译通过，`build/kernel-check` 与 `build/android` 两套 ikernel 构建通过，`scripts/test-host.sh build` 通过，`gpu-host.cpp` 经 NDK `-Werror` 语法检查通过。
- 2026-12-18：按用户要求将 `v0.10.3`（versionCode 990，SHA-256 `265c34bdb93025a7cadd6e2034408c3c69c68a528cfaf14c41a76f197b53c1f1`）公开发布到 GitHub Release，附 `iDroid-plus-0.10.3.apk` 与 `.sha256` 校验文件。发布前核对最新构建：`build/apk/idroid.apk` 与 `/workspace/iDroid-plus-0.10.3.apk` 的 SHA-256 一致，条目时间均为最新一次打包（包含 macOS 新构建资产），版本 `0.10.3`/`990`，v2/v3 签名校验通过且证书 SHA-256 与原版一致。
- 2026-12-18：新增软件安全隔区（SEP）核心 `kernel/sep.h`，语义层模拟设备根派生、安全随机源、nonce 生命周期与带认证密钥封装；AppleKeyStore wrap/unwrap（selector 10/11）改用认证封装（兼容旧 `IDKW` 与只够旧大小的缓冲），`AppleSEPManager` 拆出通配零填充并加 missing 诊断埋点，iOS 27 精确 selector 不臆造、留待真机日志收敛。验证：新增 `septest` 24 项主机测试全部通过，`akstest`/`acmtest` 通过，Python 主机测试 43 项、GPU 帧率测试 18 项（1 项设备测试跳过）、翻译测试 7 项与翻译资源检查通过，`build/kernel-check` 与 `build/android` 两套 ikernel 构建通过，`scripts/test-host.sh build` 全部主机测试二进制交叉构建通过。
- 2026-12-18：继续贴近原生 SEP 硬件结构：借鉴公开端点逆向资料常量化 `sepd`/`disc`/`krnl`/`seprom` 固定端点与控制/SEPROM/发现 opcode、4CC 服务表；完整实现 ART 防重放票据 DER 编解码与 GID-HMAC 绑定、单调计数器防重放；原创 `Enclave` mailbox 交互模型复刻「信箱事务→端点分发→结构化响应」；全系统随机源统一为单一 Enclave TRNG（种子混入真机熵），AKS 封装熵与 ACM 上下文标识均从它取值。`septest` 扩至约 45 项。验证：`septest` 约 45 项、`akstest`、`acmtest` 全部通过，Python 主机测试 43 项、GPU 帧率测试 18 项（1 项设备测试跳过）、翻译测试 7 项与翻译资源检查通过，两套 ikernel 与 `scripts/test-host.sh build` 交叉构建通过。
- 2026-12-18：补全 AppleKeyStore keybag 与锁屏 selector：selector 0 握手、14 系统 handle、8/32 锁屏 latch、9 无密码解锁、23 bag UUID 从通配零填充改为真实语义；新增可单测 `Keybag` 状态机、10 字段设备状态 DER 字典编码与 per-user 句柄边界，扩展 `iokittest` 与 `septest`（约 55 项），已验证的 17/35 单字段 `sls=3` 输出保持不变。验证：`septest` 约 55 项、`akstest`、`acmtest` 通过，Python 43 项、GPU 18 项（1 项设备测试跳过）、翻译 7 项与资源检查通过，两套 ikernel 与 `scripts/test-host.sh build` 交叉构建通过。
- 2026-12-18：加固 SEP 软件解码逻辑：`DerCursor` 改按严格 DER 解析（拒绝不定长、前导零长度域、非最短长度编码）并新增 `done()` 无剩余字节校验；`art_decode` 校验顶层与内层无附加数据并解析校验子计数器 SET；`unseal` 在 GID-MAC 之外显式校验 kid 与设备根+保护类派生值一致；新增对称的 `decode_device_state` 可解析设备状态字典并拒绝未知键/重复键/截断/非 SET 标签。验证：`septest` 增至约 65 项（含 ART 顶层多余字节/非最短长度/子计数器篡改、封包 kid 篡改、设备状态往返解码与畸形输入用例）全通过，`akstest`、`acmtest` 通过，Python 43 项、GPU 18 项（1 项设备测试跳过）、翻译 7 项与资源检查通过，两套 ikernel 与 `scripts/test-host.sh build` 交叉构建通过。
- 2026-12-18：新增 IPA 只读结构解析模式：`scripts/ipa-preflight.py --describe` 解析包结构与元数据（bundle 标识/名称/版本、最低系统版本、平台、设备族、后台模式、所需能力）及每个 Mach-O 切片的架构（含 arm64e）、文件类型、加密命令 `cryptid`/偏移/大小、平台与 minos/sdk、依赖动态库、rpath、UUID、代码签名标记，输出 JSON；对 App Store 加密包明确标注 `store_encrypted` 与 `verdict`，只解析不解密、不使其可安装；`scripts/install-ipa.sh --describe` 无需 adb/设备即可出报告，原安装流程不变。新增 `test_ipa_preflight.py` 的 `Describe` 类 6 项测试。验证：`test_ipa_preflight` 28 项全通过，Python 主机测试 49 项、GPU 18 项（1 项设备测试跳过）、翻译 7 项与资源检查通过，`bash -n install-ipa.sh` 与 `py_compile ipa-preflight.py` 通过。
- 2026-12-18：完善 SEP 密码与真实软件接入：`Keybag` 增加密码 verifier/盐、5 次失败 60 秒退避与 `ss`/`sls` 状态机（未认证 1/1、解锁 4/0、再锁 5/1、无密码 4/3），新增 `encode_device_state_full`；AppleKeyStore selector 15（change-secret，raw 密码与 ACM 句柄 options bit2）、selector 42（`kAKSVerifyPassword` packed 布局）、selector 9（密码指针/inband 解锁）、selector 7/17/35（实时状态）与 selector 43 `akpu` 密码开关接入；新增 `CredentialVault` 与 `scrd`/`sks`/`arts` 端点，AppleCredentialManager 上下文/SetData/GetData/VerifyPolicy 接入 300 秒验证复用；密码相关请求体不写诊断日志。验证：`septest` 111 项、`akstest` 85 项、`acmtest` 17 项全部通过，`iokittest` 经 aarch64 交叉构建后由 qemu 运行新增 selector 7/42 用例通过（其余 7 项 OOL 用例在 qemu 环境同样失败，与基线一致），`kernel/iokit.cpp` 通过 aarch64 交叉语法检查。
- 2026-12-18：将软件 SEP 状态接入正式系统进程边界：`Enclave`（TRNG/nonce/凭证库/ART）与 `Keybag` 迁入 `shm::make` 跨进程共享内存，用 `shm::Lock` 替代进程内 `std::mutex`，在 `iokit::init()`（fork 前）分配并在首次使用时原地构造，使 SpringBoard/keybagd/libaks/应用看到同一份密码与凭据状态；`iokittest` 新增跨进程 keybag 与 ACM 凭据句柄集成测试（子进程设置密码/写入 ACM 凭据，父进程验证、解锁、删除），并为 qemu-user 的 `process_vm_readv` 缺失加入按 `/proc/self/maps` 权限检查的测试桩回退。验证：`iokittest` 经 aarch64 交叉构建后 qemu 运行全部通过（含新增用例，原有 7 项 qemu OOL 失败因桩回退一并通过），`septest` 111 项、`akstest` 85 项、`acmtest` 17 项全部通过，`kernel/iokit.cpp` 通过 aarch64 交叉编译。
- 2026-12-18：keybag 持久化与 ACM 命令面补全：`Keybag` 新增 96 字节 HMAC 认证记录（`persist`/`restore`，重启后有密码设备处于锁定/未解锁状态，篡改/换设备根/截断被拒），`iokit.cpp` 在 selector 8/9/15/32/42 状态变更后原子写 `/private/var/db/idroid/sep-keybag.bin` 并在 SEP 初始化时恢复；AppleCredentialManager 补齐 `0x01`/`0x16`/`0x04`/`0x09`/`0x12`/`0x13`/`0x25`/`0x2c`/`0x19`（含 69 号 ACMPoolInfo）与 `0x29` getSizeOnly、属性号 fail-closed，环境变量表放入共享 `CredentialVault`。验证：`septest` 126 项、`akstest` 85 项、`acmtest` 17 项全部通过；`iokittest` 经 aarch64 交叉构建后 qemu 运行 234 项全通过（含落盘记录 magic/flags 与删除后清零集成断言）；`kernel/iokit.cpp` 通过 aarch64 交叉编译。
- 2026-12-18：补齐 SEP 业务端点与锁屏语义：`sbio`/`sars`/`xart` 接入 `Enclave::transact`（无生物传感器语义、防重放代次与摘要去重、按名封装的小块存储），`AppleKeyStore` 锁屏清除 ACM 验证态。验证：`septest` 140 项、`akstest` 85 项、`acmtest` 17 项全部通过；`iokittest` 经 aarch64 交叉构建后 qemu 运行 239 项全通过（含 selector 42 ACM 句柄校验→策略满足→锁屏后策略失效的集成断言）；`kernel/iokit.cpp` 通过 aarch64 交叉编译。
- 2026-12-18：keybag 退避阶梯、重启保留与校验器升级：失败退避改为 5 次 1 分钟、7 次 5 分钟、9 次 15 分钟、10 次 1 小时阶梯，退避期不计入新失败、到期保留计数、成功才清零；持久化升级为 104 字节 `IDKBAG02`（失败计数、剩余退避、4096 轮校验器、设备根 HMAC），重启后按剩余退避重新计时并兼容旧版 96 字节 `IDKBAG01` 记录（1024 轮）；`hmac_sha256` 小输入走栈缓冲。验证：`septest` 163 项、`akstest` 85 项、`acmtest` 17 项全部通过，`iokittest` 经 aarch64 交叉构建后 qemu 运行 239 项全通过（数据卷记录尺寸/magic 断言更新为 104 字节 `IDKBAG02`）；`kernel/iokit.cpp` 通过 aarch64 语法检查。
- 2026-12-18：ref-key 密文升级为 SEP 设备根认证封包：`aks::ref_key_method` 改为接收 `sep::RootKeys`，`seal_payload`/`unseal_payload` 使用 `sep::seal`/`sep::unseal` 并绑定 ref-key `key_id`，保留旧 `IDRC` 密文读取兼容；`iokit.cpp` selector 43 传入 `sep_device_root()` 与 SEP TRNG 桥接。验证：`akstest` 88 项、`septest` 163 项、`acmtest` 17 项全部通过，`iokittest` 交叉构建后 qemu 运行 239 项全通过；`kernel/iokit.cpp` 通过 aarch64 语法检查。
- 2026-12-18：SEP 防重放与 xART 状态持久化：`Enclave::persist_state/restore_state` 用设备根 `'IDST'` 保护类封装 sars 代次与摘要水位、ART 已见水位、xART 条目（固定 1679 字节 `IDKS` 封包），`iokit::sep_transact` 在状态版本号变化时原子落盘 `/private/var/db/idroid/sep-state.bin` 并在初始化时恢复；篡改、截断、长度不符、跨设备根均拒绝且不污染当前状态，只读查询不写盘。验证：`septest` 182 项、`iokittest` 248 项、`akstest` 88 项、`acmtest` 17 项全部通过（均经 aarch64 交叉构建后 qemu 运行）。
- 2026-12-18：SEP 端点接入系统服务：`AppleKeyStore` selector 10/11（wrap/unwrap）改经 `iokit::sep_transact` 调用 `sks` 端点，`AppleCredentialManager` 上下文创建/删除/SetData/GetData 与 AKS selector 15/42 的 ACM 句柄取密码路径改走 `scrd` 端点，保留旧 `IDKW` 兼容与既有缓冲语义。验证：`iokittest` 265 项（新增系统侧↔mailbox 交叉桥接 17 项）、`septest` 182 项、`akstest` 88 项、`acmtest` 17 项全部通过（aarch64 交叉构建后 qemu 运行）。
- 2026-12-18：保护类可用性接入 keybag 锁定语义：`aks::check_key_class` 增加 `passcode_unlocked`：`WhenPasscodeSetThisDeviceOnly`（class 12）在密码已设但 keybag 锁定时返回 `kReturnPolicyError`，解锁后恢复，无密码仍 `kReturnNotFound`；selector 43 全部 ref-key 操作与 selector 10/11 wrap/unwrap 共用该判定，`iokit.cpp` 新增 `sep_keybag_access` 统一读取 keybag 状态。验证：`akstest` 92 项、`iokittest` 289 项、`septest` 182 项、`acmtest` 17 项全部通过（aarch64 交叉构建后 qemu 运行）。
- 2026-12-18：凭证库操作全部收归 scrd 端点：`ScrdOp` 扩至 13 个（exists/clear_data/count/env_set/env_get/passcode_get/is_verified/mark_verified/clear_verified），新增 `kNotFound`；ACM 0x03/0x04/0x09/0x12/0x13/0x19/0x25/0x29/0x2c 与 AKS selector 8/32/15/42 的验证态/环境变量/凭据查询均改经 `sep_transact`，内核不再直接访问 `vault()`。验证：`septest` 194 项、`iokittest` 301 项、`akstest` 92 项、`acmtest` 17 项全部通过（aarch64 交叉构建后 qemu 运行）。
- 2026-12-18：ref-key ACL 支持设备密码类约束：`check_acl`/`acl_entry_allows` 支持 `cup` 与 `cpo: DeviceOwnerAuthentication`，在已设密码且解锁时允许创建/加解密/删除，锁屏或无密码时 `kReturnPolicyError`；`cbio`/`cob`/`prp`/WithBiometrics/WithWatch 保持拒绝；访问阶段只校验所选 ACL 条目。验证：`akstest` 115 项、`iokittest` 324 项、`septest` 194 项、`acmtest` 17 项全部通过（aarch64 交叉构建后 qemu 运行）。
- 2026-12-18：ref-key 吊销持久化：sks 端点新增登记/吊销/检查操作码（32 条持久化登记表，创建登记、删除吊销、旧 blob 与旧密文失效），状态记录升级为 `IDENST02` v2（2223 字节）并兼容旧 `IDENST01` v1；selector 43 经 `SepKeyRegistry` 统一走 sks 端点。验证：`septest` 212 项、`akstest` 124 项、`iokittest` 337 项、`acmtest` 17 项全部通过（均经 aarch64 交叉构建后 qemu 运行）。
- 2026-12-18：密码校验器升级为 PBKDF2-HMAC-SHA256（kdf 标记兼容旧迭代 HMAC 记录），并按单用户设备语义让 per-user keybag 句柄别名同一份设备 keybag。验证：`septest` 220 项、`iokittest` 338 项、`akstest` 124 项、`acmtest` 17 项全部通过（均经 aarch64 交叉构建后 qemu 运行）。
- 2026-12-18：ref-key 吊销改为持久化墓碑环（只记录最近 64 条已吊销 key id），有效 key 不再占用表项，修复长期使用后登记表耗尽导致新 ref-key 创建失败的问题；SEP 状态记录升级为 `IDENST03` v3（2707 字节）并兼容迁移 `IDENST01` v1 / `IDENST02` v2。验证：`septest` 229 项、`iokittest` 340 项、`akstest` 124 项、`acmtest` 17 项全部通过（均经 aarch64 交叉构建后 qemu 运行）。
- 2026-12-18：删除设备密码触发 SEP 销毁 akpu（WhenPasscodeSetThisDeviceOnly）保护类密钥：sks 端点新增 `kSksRetireClassKey`，Enclave 持久化 `akpu_epoch` 代次并绑定密文密钥域与 ref-key blob（`ae` 字段），旧密文与旧 blob 永久失效；状态记录升级 `IDENST04` v4（2711 字节）并兼容 v1/v2/v3。验证：`septest` 241 项、`akstest` 134 项、`iokittest` 352 项、`acmtest` 17 项全部通过（均经 aarch64 交叉构建后 qemu 运行）。
- 2026-12-18：继续修复 Siri 语音唤醒并补 SEP 持久化：`fwprep` 裁剪版本升至 `p1-2-v35`，`com.apple.corespeechd` 保留完整固件 launchd 定义（`RunAtLoad`/`KeepAlive`/`LaunchEvents`），`com.apple.sirittsd` 保持按需；新增从系统卷模板播种预装 VoiceTrigger/SpeakerRecognition/SpeechEndpoint 资产到数据卷 `System/Library/AssetsV2`（幂等、不覆盖已有目录），`fwprep data` 与每次 `fwprep job` 均会执行；AppleKeyStore selector 15 旧密码验证失败时也落盘 `IDKBAG02` 失败计数/退避。验证：`tools/fwprep` 全量 Go 测试通过；`septest` 241 项、`akstest` 134 项、`acmtest` 17 项、`iokittest` 357 项（aarch64 交叉构建 + qemu）全部通过。
- 2026-12-18：修复 Siri 语音唤醒：`fwprep` 启动项裁剪重新按需启用 `com.apple.corespeechd`（保留 `RunAtLoad` 使“Hey Siri”监听随开机就绪）与 `com.apple.sirittsd`，裁剪版本升至 `p1-2-v34`，旧根自动从 `disabled.plist` 清理；新增 `TestSiriVoiceWakeDaemons`。验证：`tools/fwprep` 全量 Go 测试通过（`idroid/tools/fwprep` 与 `aea`）。
- 2026-12-18：Siri 语音唤醒继续完善（`fwprep` 裁剪版本 `p1-2-v36`，`com.apple.siriappintentsd` 改为按需恢复并清理旧根禁用覆盖，更新 CoreSpeech 注释）；ref-key ACL 增加 `cpo:"DevicePasscode"` 策略并补 `akstest`（143 项）；SEP 状态原子写入补父目录 `fsync`；修复 `test_host_wrapper` 期望顺序缺少 `septest` 的问题使 PR hygiene 自测 34 项通过，为合并入 APK 做准备。验证：`tools/fwprep` 全量 Go 测试通过；`septest` 241 项、`akstest` 143 项、`acmtest` 17 项、`iokittest` 357 项（aarch64 交叉构建 + qemu）全部通过；`scripts` 自测 34 项通过。
- 2026-12-21：同步上游 `tiann/iDroid` 主线至 `60710777`（合并提交 `e1dd63a3`，共 4 个提交）：视频 NV12 检测改单次原生 `sameBytes` 比较并新增 `packNative` 直通全范围与 P010 输出（#3889）、`locationd` 停止 1 Hz 模拟定位重放（#3899）、reims-vgpu 系列补壳与队列测试的单采样 2D 渲染附件建模（#3903）、新增 `kqrearm` ABI 测试（#3897）；自动合并保留本仓 `AvcProtocol` 定长 `long` 时间戳配对与 `VideoFrames` Aerial `scale` 路径。验证：Java 全量编译与主机测试通过（`JAVA_TESTS_OK`），`display.c` 与 `video.c` NDK 编译无警告，`build/kernel-check` 与 `build/android` 两套 ikernel 构建通过，Python 主机测试与合并前完全一致（13 项既有环境性失败，无新增），GPU 帧率 18 项通过（1 项设备测试跳过），翻译测试 15 项与翻译资源检查通过，`reims-vgpu` 补丁系列校验匹配，`scripts/test-host.sh build` 通过；`metal2vulkan` 工作副本损坏与 ABI/真机项为既有环境限制，本轮未动。
