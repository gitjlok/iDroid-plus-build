# iDroid+ 0.11 优化说明

> **本项目是基于上游 [tiann/iDroid](https://github.com/tiann/iDroid) 的优化与轻量修改版本，并非上游官方版本。**
> 本项目更适用于中国境内的国产手机，针对国产手机修改了包名以激发设备最大性能。
> 作者时间有限，上游更新同步不及时实属正常，敬请理解。

## 版本与适配说明

- 当前分支已同步上游 iDroid v0.11.0 标签 `4dd8a9a` 并合入其后 `main` 的全部更新（至 `225b97c`，含 #3645 GPU 宿主 socket 隔离、#3644 Vulkan 管线缓存、spaceattributiond 存储指标、PACGA 线程密钥、PanVK AFBC 禁用、触控笔路径与 9 轴指南针等），2026-12-21 又合并其后的 4 个提交至 `60710777`，同时保留本项目原有的 SEP/SEP 封包 AKS、Siri 语音唤醒、固定刷新率与国产手机优化。
- 已使用与原版一致的签名和包名构建 `v0.11.0` APK：`iDroid-plus-0.11.0-main-225b97c.apk`（versionCode 1265，SHA-256：`15736d80b477f87b8ec1d781fe3f19af9682c047ea107130ee947fe71fac6163`）；此前 `iDroid-plus-0.11.0-main-e74136f.apk`（1263）、`v0.11.0`（1262，SHA-256：`62e2a39cf008311dfa03fa4deae3e1a60567ad21410f4b50bcb08406020c63f9`）、`v0.10.4`（修复相机取景器黑屏）与 `v0.10.3`（versionCode 990）。1265 修复了 1264 中 `libgpuhost.so` RUNPATH 被写成字面 `\$ORIGIN`（本地 NDK wrapper 对 clang `-###` 输出的 `shlex` 解析未还原 `\$` 转义）导致 GPU 检测启动即失败且不记录详情的问题；检测详情现同时保留 linker 与崩溃行。
- 找回 0.11 合并时被上游实现覆盖而丢失的 iDroid+ 性能优化并重新构建：`display.c` 的 FrameRelease/Shown 回调对象池与 `g_frames`/`g_layer_shown` 原子访问；gpu-host 控制环的 `reply_arena` 回复 arena、小完成消息内联、`pending_replies`/`deferred_logs`/记录缓冲跨中断复用；`gpu_perf.hpp` 的 `/proc`、`/sys` 栈缓冲直读（免 stdio/临时字符串）；`display_out.hpp` 的 held 固定槽数组与 sent 向量（免 map/set 每帧节点分配）；`PanelView` 触控姿态矩阵复用、光标绘制 RectF/Paint 复用与状态详情 `StaticLayout` 缓存。上游 0.11 中同类或更强的实现（Look 逐字段差异下发、PanelOutput 批量直写、poll 栈数组、`PROC_PIDLISTFDS` 线程本地表、AvcProtocol 定长时间戳对、Wi-Fi 扫描复用缓冲等）保留不回退。
- 0.11.0 修复构建（versionCode 1262）改用上游 v0.11.0 配套的 GPU host、Metal bundle 与 Mesa/PanVK 驱动；此前 1261 使用旧 GPU 预编译资产。Mali-G610 源码补丁仍需完整 GPU 重建后才会进入 APK。Mali-G610 相关处理已逐项核实：MediaTek gralloc fd 选择（`largest_handle_fd`）已包含在锁定的 JimVulkan/mali-panvk 源码中；kbase 上不启用 DRM syncobj payload 拷贝、两平面隐式采样改用设备平面采样值、相机 alpha-test/primitive-rest 均已作为补丁/源码修复存在；libdrm stub 仅 macOS 交叉编译需要，本项目 Linux 构建使用 Meson libdrm wrap 的真实 `drmIoctl`，无需该 stub。另据 Eason206/Mali-G610 实测：v0.10 起上游新增的 12 个 metal2vulkan 补丁会在 Mali-G610 + PanVK 上触发 GPU 死锁（surface 重建/触控后画面冻结），其构建通过保留 pre-v0.10 补丁系列回避；本项目默认采用上游完整系列（现 114 个补丁）以保留主线更新，若该机型出现死锁需按 `docs/gpu/mali-panvk.md` 与 Eason 的 BUILD-NOTES 逐项排查回退。
- 本项目保留了 Android 应用包名 `com.antutu.ABenchMark`，以便在相同签名密钥下覆盖安装旧版本。
- 针对国产手机环境调整包名，是为了匹配国产系统在性能调度、兼容性判断与资源分配方面的策略，从而尽量激发手机的最大性能。
- 本项目是上游的优化和轻量修改版本，更适用于中国境内手机；其他机型也可运行，但可能仍需按实际环境微调。
- 当前项目仓库：[https://github.com/hmascs/iDroid-plus](https://github.com/hmascs/iDroid-plus)；当前项目网站：[https://hmascs.github.io/iDroid-plus/](https://hmascs.github.io/iDroid-plus/)。软件更新检查与下载链接均指向当前项目的 Releases；关于页仍保留上游项目网站 `https://idroid.run/` 与上游源代码仓库 `https://github.com/tiann/iDroid`，并明确标注为“上游项目”。关于页与更新提示中的软件名称统一为 `iDroid+`。

## 已同步的上游更新

- 2026-12-21 合并上游 `main` 其后的 4 个提交（至 `60710777`，合并提交 `e1dd63a3`）：视频 NV12 检测改单次原生 `sameBytes` 比较并新增 `packNative` 直通全范围与 P010 输出（#3889）、`locationd` 停止 1 Hz 模拟定位重放（#3899）、reims-vgpu 系列补壳与队列测试的单采样 2D 渲染附件建模（#3903）、`kqrearm` ABI 测试（#3897）；自动合并保留本仓 `AvcProtocol` 定长 `long` 时间戳配对与 `VideoFrames` Aerial `scale` 路径。
- 合并上游 iDroid v0.11.0：原生灵动岛、Night Shift/True Tone、外接键盘/鼠标/游戏控制器、App cryptex、显示与内核性能改进，以及 0.11 的 GPU 宿主与 reims-vgpu/metal2vulkan 补丁。
- 保留 iDroid+ 的软件 SEP/SEP 封包 AKS（不采用上游 0.11 的主密钥 AKS）、Apple 账户/iCloud 研究链路、Siri 唤醒、固定刷新率与国产手机优化。
- 合入 Mali-G610/PanVK 修复：kbase 上不使用 DRM syncobj payload 拷贝；Photos 全尺寸 4:2:0 照片改用设备平面采样值，修复变绿。
- 合并上游 iDroid v0.10 / `main` 分支自 v0.9 以来的 964 个提交，包含新的 GPU 宿主、视频编码流、macOS 桌面、权限助手、网络与 DNS、IPA 安装器及测试套件等。
- 保留上游在内核、显示、相机、固件准备与主机工具方面的最新改动；仅在仍有额外收益的地方叠加本项目的优化。
- 相机预览确认协议与上游新增的视频编码链路存在冲突，已采用上游更完整的相机与编码器实现。
- 内核加载器、进程、虚拟内存与内存对象等模块采用上游新版实现（其中已包含同类或更强的优化）。

## iDroid+ 0.10 的优化内容

### 启动与固件准备
- `BundleAssets` 的启动快速跳过校验改为按字节直接校验印章摘要与解析条目：不再把所有行读成字符串、复制整份内容重新拼接后再转码计算 SHA-256，并直接按字节解析权限、大小、修改时间与相对路径，减少每次启动读取印章时的临时对象分配；仍保留逐文件真实路径校验与权限修复。
- `GuestFiles` 的 8 位帧缓冲偏好检查改为流式查找 `CAEnableDeepFramebuffer` 键，不必把整个 `GlobalPreferences.plist` 读入内存并解码成字符串。
- 在保留上游 stamp 快速跳过机制的基础上，访客资源安装增加 APK 清单 SHA-256 摘要校验，并使用单个可复用的 64 KiB 缓冲区进行流式复制。升级或首次启动时，未变化文件可直接在原地校验，无需解压压缩包内的副本；替换文件采用重命名方式，保持已映射文件有效。
- 启动统计记录访客文件准备完成与 GPU 探测完成时间点，并在日志压缩包中附带启动计时信息，便于分析启动耗时。
- 保留 iOS/iPadOS 的“设置助手”状态：首次启动的数据卷会进入设置助手，后续准备过程会保留已完成或进行中的设置进度；设置中新增“重新进入设置助手”功能，可在保留用户数据的情况下重新打开设置向导（`fwprep setup`）。
- 优化 Sileo 托管运行时每次启动的刷新开销：`setPosixMode` 先读取当前权限，权限已一致时不再重复 `chmod`（目录与包装脚本每次启动可省去约二十次权限写入）；`writeWrapper` 用与目标等长的 `Files.readAllBytes` 比对，不再为每个脚本分配 64 KiB 缓冲区；`ensureVirtualPackages` 增加快速检查路径，状态数据库已规范且虚拟包/`launchctl` 版本/hold 状态齐全时直接返回，避免每次启动拆分、重建整份文本和编译正则；目录列表、虚拟包定义、正则与 `uicache` 脚本改为预定义常量复用。

### 显示、输入与刷新率

- 面板读取线程复用 16 字节报文头缓冲区，避免每个数据包都创建新的 `ByteBuffer`；读取线程使用 `URGENT_DISPLAY` 优先级，降低显示状态与画面回调的唤醒延迟。
- 系统运动传感器快照复用 152 字节打包缓冲区，避免每次轮询都分配新的 `ByteBuffer`。
- 触控事件采用有界对象池；连接重置时回收队列中的触控缓冲区，减少重复分配。
- 运动传感器（加速度计、陀螺仪、磁力计、设备姿态）采样复用 48 字节暂存缓冲区，写入有界传感器事件池后再复制入队；连接重置时同步回收传感器事件缓冲，避免高频采样产生大量短命对象。
- 指针移动、滚轮滚动与 Apple Pencil 手写笔事件同样复用 48 字节暂存缓冲区，普通输入事件采用有界对象池复用，避免高频触控板/手写笔事件反复分配 `ByteBuffer` 与事件对象。
- 显示路径复用帧暂存缓冲区，采用带截止时间的帧合并节流策略，跳过不必要的 `ASurfaceTransaction` 属性写入，并在布局未变化时跳过空的 `setPanel` 事务。
- 缓存主画面层与硬件光标层已提交的可见性、透明度和光标几何属性，每帧事务只携带实际变化的字段；光标静止或隐藏时不再重复写入 SurfaceFlinger 属性。
- 首帧显示标志与显示帧计数改为原子无锁读写，`onScreen` 与帧计数查询不再获取全局互斥锁，降低每帧 JNI 回调的锁竞争。
- 显示合成的 `FrameRelease` 与 `Shown` 回调上下文改为有界对象池复用，避免 60–120 Hz 刷新下每帧反复 `malloc/free`，同时保留原有的延迟释放与栅栏回调逻辑。
- CPU 渲染路径复用光标目标矩形与透明度画笔，避免鼠标/触控板移动时每次重绘都创建临时 `RectF` 和 `Paint`；启动动画与启动失败提示复用详情文本画笔与 `StaticLayout` 缓存，鼠标/触控板归一化坐标复用数组，减少启动动画每帧的临时分配与文本排版开销。
- `PanelLink` 的键盘、电源/响铃、按键组合与连接初始化控制包统一写入复用的 48 字节暂存缓冲区，避免事件路径创建临时 `ByteBuffer`。
- `HostSocket` 在连接建立时缓存一次 `LocalSocket.getOutputStream()`，避免面板链路写线程每个发送批次都新建输出流包装对象。
- `DisplayLink` 缓存最近一次下发给原生层的面板矩形、旋转与开关状态以及图层透明度；面板每次重绘时若几何与透明度未变化就跳过同步 JNI 调用，并在切换显示表面时重置缓存以确保新图层重新收到状态。
- `WatchCase` 在布局阶段缓存表壳、背板、表冠与侧键的 `LinearGradient` 着色器并复用表壳投影角点数组，旋转、点击与直边动画期间不再每帧创建着色器与坐标数组。
- 相机预览发送链路为每个图像读取器复用写入与完成回调 `Runnable`，消除预览帧率下每帧创建多个 lambda/消息任务对象的开销。
- 显示路径评估了合成的回调对象池锁与节奏控制锁：节奏控制需要在监听线程与 SurfaceFlinger 提交回调之间等待提交截止时间，对象池锁临界区仅有指针入出栈且竞争极少，因此保留现有互斥锁，避免无锁栈的 ABA 风险与条件变量竞态。
- 面板链路发送硬件光标图像时复用线程内的图像暂存缓冲区，避免光标图像更新时重新分配与拷贝整块 RGBA 数据。
- `VolumeLink` 复用读取与写入的 8 字节 `ByteBuffer`，消除音量变化时每次收发都创建临时缓冲区。
- 拖动 iOS 音量条时把 `volume.sent` 的持久化写入合并为最后一次值，并在 `onStop` 退出时立即刷新到磁盘，避免高频重复写入。
- 拖动窗口亮度滑杆时把 `windowBrightness` 的持久化写入合并为最后一次值，松手后立即写入，键盘调节则在停止 300 毫秒后写入，避免每级亮度变化都写一次配置。

- Android DNS 桥接线程复用域名查询与应答缓冲区，并直接复用输入流循环读取请求，避免每次查询创建 `DataInputStream`；同时注册默认网络回调缓存当前活动网络，减少每次解析调用 `getActiveNetwork()` 的跨进程开销。
- 保留刷新率模式：自动、固定（最高 120 Hz，CPU 扫描输出时最高 60 Hz）、60 Hz 与 30 Hz。固定刷新标志通过 `POWER` 报文亮度字段的第 20 位紧凑传递；即使帧缓冲没有 `TimingElements`，也会正确设置 `IOMFBDisplayRefresh`。
- 在 vivo/iQOO 骁龙 8 Elite 机型上，若屏幕存在更高刷新率模式，会优先选择 80–120 Hz 范围内的高刷模式；同时启用低延迟触控处理。
- 保留固定刷新模式下关闭触控帧率加速与帧率节能平衡的窗口设置，减少帧率波动。

### 蓝牙与外部输入（实验性）

- 上游默认禁用 `bluetoothd` 与 `bluetoothuserd`，且没有模拟 Apple 蓝牙控制器、HCI 传输与固件下载协议；在缺少蓝牙芯片的虚拟环境中直接启用 `bluetoothd` 会反复启动失败并拖慢系统（`kernel/bsd_sysctl.cpp` 的 `kern.hv_vmm_present` 特判即用于让它保持空闲），因此本轮不启用 iOS 原生蓝牙守护进程。
- 新增 iOS 模式下的物理键盘与蓝牙 HID 键盘事件转发：Android 收到来自实体/蓝牙键盘的按键后，经 `MacKeyMap` 转换为 USB HID 键盘用法页（0x07），通过 `PanelLink` 发送到内核的 HID 键盘服务，使连接到 Android 的蓝牙键盘可以在 iOS 文本输入中使用；虚拟键盘、对话框获得焦点、游戏手柄与非键盘来源事件会被过滤，修饰键重复按下不会重复发送。
- 蓝牙耳机/音箱可通过 Android 的媒体音频路由播放 iDroid 的声音（`AudioLink` 使用 `AudioTrack` 的 `USAGE_MEDIA`），但 iOS 内没有蓝牙配对/AirPods 高级功能。0.11 已合入上游的外接键盘、鼠标与游戏控制器桥接；iOS 原生 BLE 应用（CoreBluetooth）仍未模拟。

### 系统维护、重启与外观

- 设置 → 设备新增“重新解析系统”：停止当前已安装系统（手机、iPad、Watch、Mac 均支持），清除 `launchd` 裁剪、缓存补丁、soft PACGA 与注册表的版本印章，再重新执行 `GuestFiles` 安装、`fwprep job`/`registry` 与语言同步，使旧固件根无需重装即可应用最新守护进程列表、代码补丁和 IOKit 注册表。
- 设置 → 设备新增“重启系统”：对四种系统统一执行安全关机、等待面板断开并由新的主界面重新启动；同时修复系统自行重启时 `MainActivity` 在监听线程同步启动新系统导致界面停留在旧画面、看似卡死的问题，启动改由独立线程执行并立即重建界面。
- 删除/抹掉系统、重新解析、重启、切换设备与安全启动增加了互斥保护，避免后台操作进行中被重复点击或交叉触发。
- 修复跨应用进程重连（reattach）时收不到系统重启事件的问题：此前 `watchReattached` 只监视 iOS 且进程消失后直接退出，现在手机、iPad、Watch、Mac 四种系统在 reattach 后都会监视 `ikernel.reboot` 标记（轮询缩短到 250 毫秒），收到 `restart` 标记后清理残留进程并重新启动，收到 `halt` 标记后通知界面关闭；同时 `switchTo` 会推进启动代次并在结束旧进程前清空运行指针，避免旧监视线程误处理新系统或停留在冻结画面。
- iOS/iPadOS 27.3（24C69）于 2026-12-14 发布，但当前项目与上游最新主线仍为 27.2.1（24B156），没有 27.3 固件元数据与 `fwprep` 补丁地址，暂不支持直接升级或通过系统内“软件更新”OTA 升级；需等待上游适配或提供 27.3 IPSW 后单独验证。
- 系统级原生灵动岛：`GuestFiles` 每次启动前调用新增的 `fwprep island`，在客系统 `com.apple.MobileGestalt.plist` 的 `CacheExtra` 中写入灵动岛能力位 `YlEtTtHlNesRBMal1CqRaA`，并把 `oPeik/9e8lQWMszEjbPzng` 内的 `ArtworkDeviceSubType` 设为 iPhone 14 Pro 的 `2556`；产品型号、主板、CPU 与序列号保持不变，不影响设备身份与 Apple 服务。SpringBoard 会以原生 SystemAperture 渲染灵动岛，点击展开、实时活动、计时器、音乐与充电动画均由 iOS 自己处理。
- 移除 Android 面板上的仿灵动岛/刘海外观层（`PanelView.CutoutView`）与“设置 → 显示 → 顶部遮挡”选项，不再叠加额外胶囊或刘海；原生灵动岛直接显示在客系统画面内。首次安装、修改显示分辨率/缩放或序列号会清空 MobileGestalt 缓存，由客系统重新生成，下一次启动前会自动重新写入上述键；若当次启动未立即出现，重启一次系统即可生效。
- 当前固件版本为 iOS/iPadOS 27.2.1（24B156）、watchOS 27.2、macOS 27.2.1，已高于 iOS 26.3，因此不做降级；如需特定 26.3 固件需单独提供对应 IPSW 并验证补丁兼容性。

### 流畅度与卡顿

- `MainActivity` 每秒一次的显示刷新率/热状态查询、帧统计采样与音量读取已移入后台 `panel-maintenance` 线程，主线程仅保留轻量的启动帮助文案更新；返回手势坐标改用复用的成员数组，避免手势回调分配对象。
- GPU 宿主的控制完成环回复改用内联固定存储，普通 `RGFX_EVT_COMPLETE` 完成消息不再每条构造和分配 `std::vector`；显示输出（`gpu/host/display_out.hpp`）用固定槽位保存未释放的 `AImage`，替代每帧 `std::map` 节点分配与释放。
- GPU 宿主的服务线程将控制回复数组 `pending_replies` 与延迟日志数组 `deferred_logs` 移到中断循环外复用容量，避免每次控制环中断都重新分配 64 个回复槽；触觉链路复用 `Os.poll` 的 `StructPollfd` 数组，避免每次轮询分配。
- iOS/iPadOS 后台同步与分析服务（`backupd`、`itunescloudd`、`icloudmailagent`、`photoanalysisd`）在按需启动的基础上标记 `ProcessType=Background` 与 `LowPriorityIO=true`，减少后台备份、媒体云同步、邮件同步与照片分析抢占前台渲染的情况；账户认证、推送与 iMessage/FaceTime 通信服务保持原优先级。裁剪版本提升到 `p1-2-v32`，旧固件根在下次启动执行 `fwprep job` 时自动应用。
- 继续将 Spotlight 索引、健康数据、后台任务调度与建议服务（`searchd`、`biomed`、`dasd`、`duetexpertd`）标记为 `ProcessType=Background` 与 `LowPriorityIO=true`，降低索引和后台调度突发抢占造成卡顿的概率；账户、推送、通信与 `cloudd` 保持原优先级。裁剪版本提升到 `p1-2-v33`。
- `DisplayLink` 缓存最近一次从主线程/后台维护线程读到的显示刷新率，滚动手势与惯性触发直接复用缓存值，不再在每次触摸移动时同步查询 `Display.getRefreshRate()`；`MainActivity` 维护轮询复用 `syncDisplayRefreshRate` 的返回值，去掉重复的显示查询。
- 内核缩放路径的 YUV 放大权重表改用线程本地向量复用，软件合成每帧缩放时不再为横向、纵向采样权重各分配一份临时向量；`PROC_PIDLISTFDS` 的进程描述符列表同样改为线程本地复用，减少频繁枚举描述符时的堆分配。
- 内核与网络高频路径批量复用临时缓冲：Wi-Fi 扫描结果与通道查询复用线程本地数组且 `give_guest` 只清零尾部；`poll`/`select` 复用轮询数组；ICMP 收发、辅助控制消息与 `net_ctl` 扁平缓冲复用线程本地存储；nstat 查询复用 512 项进程网络快照数组，避免每次请求分配并初始化约 48 KiB；`getifaddrs`/路由转储/接口 MIB/路由写入复用输出缓冲；Wi-Fi 扫描结果清洗与通知溢出数组移出循环复用。
- GPU 宿主在只读表面检查与 CPU 锁表面时复用线程本地写入列表，避免合成器每帧复制分配；Android 侧电量广播直接按小端写入 40 字节记录、去掉每次广播的 `ByteBuffer` 包装与读取分配，并复用上报用的 `ByteArrayOutputStream`；面板姿态旋转事件复用变换矩阵。
- GPU 宿主的 CPU 放置与帧提示扫描减少周期性分配和文件 IO：`/proc/self/status`、CPU 在线列表与每线程 `comm` 改用 `open/read` 直接读入栈缓冲，替代 `fopen/fread` 的 stdio 缓冲与临时字符串；`gpu_online`、`gpu_plan`、`apply_placement` 用线性查找替代每轮创建的 `unordered_set`；已放置线程的亲和性检查复用成员 `affinity_scratch_`。`DisplayOut` 的已发送缓冲集合由 `std::set` 改为预分配容量的 `std::vector` 线性查找，减少每帧检查的树节点访问；完成环回复不再清零内联数组并复用临时字节向量。
- Android Wi-Fi 链路打包优化：扫描结果发布使用复用的 IE/SSID/BSSID 缓冲与静态零填充数组，去掉每条结果新增的零填充数组和 `split`/字符串临时对象；MAC 地址解析改为直接写入字节数组，SSID 长度检查与编码改为无分配的 UTF-8 计算，命令包直接按小端读取，减少扫描和通知时的 GC 抖动。
- 内核继续复用临时缓冲：`IOSurface` 值存储的 `kv_load`/`kv_save` 复用线程本地原始缓冲与输出缓冲，并复用已有 `KvEntry` 槽位的字符串/向量容量；`set_value`/`get_value`/`remove_value` 的工作数组与键字符串改为线程本地复用；`memobj::make_entry` 的 VMA 切片列表与 `net_ctl` 的 `writev` 扁平缓冲改为线程本地复用。
- 视频解码/编码链路的 `AvcProtocol` 不再使用 `HashSet<Long>` 记录待配对时间戳，改为定长 `long` 数组线性查找，消除每个相机视频帧两次 `Long` 装箱与哈希节点分配。
- `BatteryLink` 电量广播先写入复用的 40 字节草稿数组，在锁内与已保存记录比较，仅在电量、状态、电流等字段变化时才复制保存并通知发送线程，减少重复广播产生的短命数组。
- 环回 socket 转换（`lo_convert`）优先使用栈上 16 项数组记录同进程别名描述符，仅别名超过 16 个时才退回 `std::vector`，避免每次创建环回 socket 都分配别名列表。
- 内核 IPC 端口表新增活跃端口位图（`Ipc::port_used_bits`，分配/释放时同步更新）：`watch_main` 在通知环溢出后以及 `timer_main` 重建定时器列表时，不再于全局 IPC 锁内逐项扫描最多 65536 项的完整 `Port` 数组（数兆字节），只遍历当前已分配的端口，显著缩短 iOS 高消息量下的突发停顿。
- 面板链路（`kernel/hostlink.cpp`）条件变量改以 `CLOCK_MONOTONIC` 初始化并使用单调时钟计算超时，避免系统时间被校准时刷新节流等待异常提前或长时间不醒。
- GPU 宿主服务线程进一步减少控制环消息分配：非内联回复统一写入循环外复用的 `reply_arena` 字节缓冲，仅记录偏移与长度，不再为每条非普通完成消息构造并移动独立的 `std::vector`；`FrameHint` 的帧耗时数组预先保留 256 项容量，避免运行期间扩容。

### GPU

- Turnip 驱动默认开启 Mesa 着色器磁盘缓存（`MESA_SHADER_CACHE_DISABLE=false`），减少重复编译带来的卡顿与耗电。
- iOS 设备默认使用固定刷新模式；驱动宿主默认以生产参数启动，详细日志仅通过 `gpu-host.args` 按需开启。
- 更新 Mesa 源码锁定版本，用于适配 Turnip 与 gralloc 集成优化。
- 内核向 GPU 宿主提交 Surface Block（`kernel/gpu.cpp`）时，改为在栈上复用标量数组并通过 `std::span` 传递，避免每帧每个 Surface 准备阶段的小型 `std::vector` 分配。
- GPU 宿主的 present 路径（`gpu/host/gpu-host.cpp`）将等待窗口拷贝与尚未答复 presented 的 `std::map` 改为保留容量的 `std::vector`，消除每帧插入/删除节点带来的堆分配与释放，并保持并发 present 下的锁与等待语义不变。

### 内核与网络

- SwapEnd 记录最多 4 个图层与 5 个事件，采用内联 `SwapList` 与 `unique_ptr<SwapSurfaceRelease>`，消除每帧解码时的堆内存分配，同时保留上游对可呈现图层的跟踪逻辑；补齐 `size()`/`front()` 访问器，确保内核完整编译通过。
- 交换队列合并、熄屏丢弃与光标像素格式转换复用线程本地缓冲区，减少合成线程高频路径上的临时向量分配。
- 音频链路发送缓冲改为偏移读取并按需压缩，避免蓝牙/慢速输出设备部分写入时反复移动整个队列内存；同时预分配发送缓冲减少扩容。
- IOKit 热路径按宿主线程复用标量参数、输入结构、输出标量、输出结构与 IOSurface/包服务输出缓冲区，GPU 方法调用直接把结果写入复用缓冲区，避免每个 `io_connect_method`（含每帧多次的 IOSurface 方法）频繁分配/释放多组 `std::vector` 与 `std::string`。
- IOKit 属性查询与序列化路径复用线程本地的属性名、平面名、XML 文本、属性字节与序列化缓冲区，属性 OOL 回复通过交换缓冲区直接移交结果，消除序列化后再复制的开销；`get_properties` 不再复制整份属性字典。

- GPU 共享事件方法改用栈上参数数组并复用空输出缓冲区，消除每次共享事件导入/导出时的临时向量分配。
- 当 ikernel 无法连接 `dnsproxyd` 时，DNS 查询会回退到启动器的 Android 解析器桥接服务；该桥接在两端校验应用 UID，并遵循默认网络的私人 DNS 策略。
- 网络诊断信息按进程做数量限制，避免日志与请求数据无限增长。
- 保留 Android DNS 配置注入与访客本机回环服务隔离机制。

### 安全隔区（SEP）软件模拟

- 新增内核软件安全隔区核心 `kernel/sep.h`，在**功能语义层**模拟 SEP 为 guest 提供的服务，解决依赖安全隔区的系统功能因拿不到响应而卡住或崩溃的问题。它明确不是硬件信任根的复制：没有熔丝 UID、物理隔离和 Apple 个人化签名与证明链，不提供针对攻击者的安全隔离保证，也不用于 FairPlay / App Store DRM。
- 设备根密钥：从稳定的设备身份（机型、主板、目标类型，不含可被用户改写的序列号）经域分隔派生 UID 与 GID 软件根，重启后稳定、换序列号不变，与真实 UID 熔丝语义一致。
- 安全随机源：以 HMAC-SHA256 构造 CTR-DRBG，输出与一次性生成一致的流式随机字节，供密钥封装与 nonce 使用；自带块内缓冲，任意分段边界都保持连续。
- nonce 生命周期：实现 `getOrGenerateNonce`、`generate`、`invalidate` 与提交摘要（`CommitHash`），对应 `seputil --new-nonce` / `--kill-nonce` 的 20 字节语义。
- 带认证的密钥封装：`encrypt-then-MAC` 替换 AppleKeyStore `aks_wrap_key` / `aks_unwrap_key`（selector 10/11）原有的纯标记格式；封包含保护类、密钥标识与 MAC，只有同设备、同保护类且未被篡改时可解封，同时保留对旧 `IDKW` 纯标记封包的读取兼容；当调用方缓冲只够旧格式时自动回退，避免破坏按旧大小分配的 guest。
- `AppleSEPManager` 由通配零填充改为专属分支：每个调用的 selector 与输入输出形状记入 missing 日志便于按真机日志收敛，返回语义与零填充保持一致，不改变既有 guest 行为。iOS 27 精确 selector 表属未公开逆向数据，不臆造编号。
- 借鉴公开的 SEP 端点逆向资料（apple-knowledge 的 `sep.yaml`、seputil 行为、Black Hat《Demystifying the SEP》）补全端点语义：常量化固定端点（`sepd`=0、`disc`=253、`krnl`=254、`seprom`=255）、控制端点 opcode（NOP、安全模式请求、自检、OOL 地址/尺寸登记、低功耗等）、SEPROM opcode（ping、random、panic）与发现端点服务表（`sks`/`scrd`/`sbio`/`arts`/`sars`/`xart` 等 4CC）。破坏性 opcode（擦除、panic）显式拒绝，避免误伤 guest。
- 实现 ART（Anti-Replay Ticket）的 DER 编解码：`seputil --art get` 的结构（计数器、manifest 摘要、可选 sleep 摘要、可选恢复 nonce、子计数器 SET）与 HMAC-SHA256 绑定；票据由设备 GID 派生密钥签名，未持有设备根者无法伪造，并提供计数器单调递增 + manifest 匹配的防重放校验。这部分是对公开结构的完整软件实现，不涉及 Apple 固件或证明链。
- **原创的 mailbox 交互模型**（公开资料只有 opcode 常量、没有可搬的实现）：`Enclave` 类模拟真实 SEP 作为独立协处理器的「信箱事务 → 按端点分发 → 结构化响应」流程，持有单一设备根、TRNG、nonce 与 ART 状态；`transact(endpoint, op, in, out)` 复刻 sepd/seprom/disc 三个端点的分发语义，服务指纹由设备根稳定派生。
- 统一随机源与跨进程共享状态：全系统一个软件 Enclave 实例，其 TRNG（DRBG 种子混入真机熵）作为唯一 SEP 随机出口；AppleKeyStore 密钥封装熵与 AppleCredentialManager 上下文标识统一从它取值，与真实 SEP「单一 TRNG」的硬件结构一致。该实例与 `Keybag` 放在 `shm::make` 分配的进程间共享内存中并用 `shm::Lock` 串行化（在 `iokit::init()` fork 前分配，首次使用时原地构造）：ikernel 会为每个 guest 进程 fork 一次，共享后 SpringBoard 设置的密码、keybagd 的锁状态、libaks 的 ACM 凭据上下文与应用侧的校验/解锁才能看到同一份状态，与真机只有一个 SEP 的语义一致。
- 补全 AppleKeyStore 的 keybag 状态与锁屏 selector（编号与语义来自 UniXNU/AppleKeyStoreState 等公开资料）：selector 0 握手无输出、selector 14 返回系统 keybag handle 0、selector 8/32 锁屏 latch、selector 9 空密码设备解锁、selector 23 返回稳定派生的 16 字节 bag UUID；加入可单测的 `Keybag` 状态机与完整 10 字段设备状态 DER 字典编码（`ss=4`、`sls=3` 等），句柄语义区分设备键袋与 per-user 键袋（`< -3` 返回 NotFound）。已验证的 selector 17/35 单字段 `sls=3` 输出保持不变，避免破坏 SpringBoard 无密码判定。
- 加固 SEP 的软件解码逻辑：DER 游标 `DerCursor` 改按严格 DER 解析，拒绝不定长长度、带前导零的长度域与非最短长度编码，并新增 `done()` 要求结构解析后无剩余字节；`art_decode` 据此校验顶层与内层无附加数据，并解析校验子计数器 SET（`c0 01 00`），防止畸形票据被当作合法票据接受；认证封包 `unseal` 除 GID-MAC 外再显式校验封包内 kid 与「设备根 + 保护类」派生值一致，拒绝保护类被拼接的封包（纵深防御）；新增与 `encode_device_state` 对称的 `decode_device_state`，可解析设备状态字典并拒绝未知键、重复键、截断与非 SET 标签。
- 密码与 keybag 状态机（语义层）：`Keybag` 新增密码设置/修改/删除（迭代 HMAC-SHA256 verifier + 16 字节盐，不保存明文）、解锁与校验（const-time 比较）、5 次失败 60 秒单调退避；`ss`/`sls` 随认证状态变化（未认证 `ss=1/sls=1`、解锁 `ss=4/sls=0`、再次锁定 `ss=5/sls=1`、无密码保持 `ss=4/sls=3`），selector 7 锁状态位同步；`encode_device_state_full` 可编码完整 10 字段（含 `sfa`/`sb`）。
- AppleKeyStore 真实软件接入：selector 15（`aks_change_secret`，11/12 标量 + 4 组 ptr/len + options）支持设置/修改/删除密码，options bit2 时按 16 字节 ACM 句柄从软件凭证库取密码；selector 42（`kAKSVerifyPassword`）解析 libaks packed 布局 `[count][slot0Len][slot0][slot1Len][ACM handle]` 并校验密码、失败计数；selector 9 解锁支持标量指针或 inband 传入密码；selector 7/17/35 输出实时 keybag 状态（无密码设备保持原单字段 `sls=3` 字节不变）；selector 43 `akpu`（WhenPasscodeSetThisDeviceOnly）在设密码后放行、无密码或删密码后拒绝。密码相关 selector 9/15/42 的请求体不进入诊断日志。
- 软件凭证库与 SEP 业务端点：新增 `CredentialVault`（16 字节随机上下文、类型 5/13 密码类凭据、固定上限清零回收、300 秒验证复用窗口）；`Enclave::transact` 增加 `scrd`（上下文创建/写入/读取/删除）、`sks`（按保护类认证封包/解封）、`arts`（读取/接受防重放票据）端点；AppleCredentialManager 上下文创建/删除、`0x28` SetData、`0x29` GetData 接入凭证库，`0x03` VerifyPolicy 在上下文密码经 SEP 验证后的复用窗口内返回 satisfied（20 字节 `{1,...}`）。
- 跨进程 SEP 集成测试（`tests/host/iokittest.cpp`）：子进程设置密码后父进程看到 passcode 锁状态，错误密码使 keybag 进入锁定、正确密码经 selector 9 解锁，删除密码后状态复原；子进程创建的 ACM 上下文经 `0x28` SetData 写入密码凭据后，父进程用该 16 字节句柄走 AppleKeyStore selector 15 的 options bit2 路径设置并删除密码，验证 `CredentialVault` 与 keybag 均跨进程共享；测试桩在 qemu-user 缺少 `process_vm_readv` 时按 `/proc/self/maps` 权限回退为直接拷贝，使既有 OOL 用例在 qemu 下也全部通过。
- keybag 持久化与 ACM 命令面补全：`Keybag::persist/restore` 把密码校验器与失败计数写成 96 字节记录（`IDKBAG01` + flags/salt/verifier + 设备根 HMAC tag），由 `iokit.cpp` 在状态变更后原子写入 guest 数据卷 `/private/var/db/idroid/sep-keybag.bin`，启动时校验并恢复为「有密码→已锁定、本次启动未解锁」的真机重启语义，篡改/换设备根/截断记录被拒；AppleCredentialManager 补齐 `0x01` 旧版创建（17 字节）、`0x16` FeatureProbe、`0x04` ContainsCredentialType、`0x09` RemoveCredentialsByType、`0x12`/`0x25` 外部形式创建（5/9 字节）、`0x13` Activate、`0x2c`/`0x19` 环境变量（含 69 号 26 字节 ACMPoolInfo）、`0x29` getSizeOnly 与属性号 fail-closed，环境变量表与凭据同放在跨进程共享的 `CredentialVault`。
- SEP 业务端点补全与锁屏语义：`Enclave` 新增 `sbio`（无生物传感器：状态恒报未录入、校验返回 `kAuthFailed` 让调用方回退密码、录入被拒）、`sars`（单调防重放代次计数器 + 20 字节摘要去重，重复提交被拒）、`xart`（按名字保存受设备根 FNV-1a 绑定 key class 封装的小块数据，支持 set/get/delete/list，上限 4 项 × 256 字节），三者接入 `transact` 端点分发并已有 `septest` 覆盖；`AppleKeyStore` 锁屏（selector 8/32）后清除 ACM 已验证上下文，避免旧验证态在锁屏后继续满足 `DeviceOwnerAuthentication` 策略。
- keybag 退避阶梯、重启保留与校验器升级：`Keybag` 的失败退避改为真机 keybag 阶梯（连续失败 5 次 1 分钟、7 次 5 分钟、9 次 15 分钟、10 次 1 小时），退避期内正确密码被拒且不计入新失败，退避到期只解除时间锁、失败计数保留以便下一次失败继续升档，只有成功校验才清零；持久化记录升级为 104 字节 `IDKBAG02`，把失败计数、剩余退避秒数、校验器迭代轮数（4096 轮，旧记录按 1024 轮兼容）与盐/verifier 一并落盘并由设备根 HMAC 认证，重启后按剩余退避重新计时（不能靠重启绕过密码超时）且仍接受旧版 96 字节 `IDKBAG01` 记录；`hmac_sha256` 小输入改走栈缓冲消除每轮迭代的堆分配。`septest` 增至 163 项（含阶梯升档、退避期内拒绝、重启保留剩余退避、旧版记录兼容与篡改拒绝），`akstest`、`acmtest` 与 `iokittest` 239 项全部通过。
- ref-key 密文升级为 SEP 认证封装：AppleKeyStore selector 43（`aks_ref_key_*`）在 `oe/ow`、`od/ouw`、`ocwe/ocww` 路径上的密文不再使用「明文 + `IDRC` 标记」，改为与 selector 10/11 相同的设备根 `sep::seal` 认证封包，并把 ref-key 的 16 字节 `key_id` 绑入封包明文；解封要求同一设备根、同一保护类且同一 ref-key 实例，密文体篡改、class 篡改、跨设备根与跨 ref-key 换包均被拒，同时保留对旧 `IDRC` 纯标记密文的读取兼容；selector 43 的随机源改为 SEP TRNG。`akstest` 增至 88 项（新增密文体篡改、跨设备根、旧格式兼容用例），`iokittest` 239 项、`septest` 163 项、`acmtest` 17 项全部通过。
- SEP 防重放与 xART 状态持久化：`Enclave` 的 `sars` 代次/上次摘要、ART 已见水位与 4 个 `xart` 条目序列化后用设备根 `'IDST'` 保护类封包（`kStateRecordSize` 固定 1679 字节，带 `IDKS` 头），由内核侧 `iokit::sep_transact` 事务入口在状态版本号变化后原子写入 guest 数据卷 `/private/var/db/idroid/sep-state.bin`，启动时校验并恢复：重启后 `sars` 计数不回退、上次摘要跨重启重放仍被拒、ART 旧票据不能回滚、`xart` 数据不丢；篡改、截断、长度不符与跨设备根记录均被拒绝且不污染当前状态，只读查询不触发写盘。`septest` 增至 182 项（新增持久化往返、重放拒绝、水位恢复、删除后空列表与篡改/跨根/截断拒绝用例），`iokittest` 增至 248 项（新增邮箱事务落盘、只读查询不改写用例），`akstest` 88 项与 `acmtest` 17 项保持通过。
- SEP 端点接入系统服务：guest 侧 `AppleKeyStore` 的 `aks_wrap_key`/`aks_unwrap_key`（selector 10/11）不再直接调用 `sep::seal`/`sep::unseal`，改为经 `iokit::sep_transact` 走 mailbox 的 `sks` 端点封装/解封（保留旧 `IDKW` 兼容与缓冲不足时的旧格式回退）；`AppleCredentialManager` 的上下文创建/删除/SetData/GetData（0x24/0x34/0x01/0x02/0x28/0x29）与 `AppleKeyStore` 的 ACM 句柄取密码路径（selector 15 options bit2、selector 42）改走 `scrd` 端点，使系统真实调用与 `Enclave::transact` 共享同一份凭证库；`iokittest` 增加系统侧与 mailbox 的交叉桥接用例（ACM 写入的凭据经 scrd 读到、scrd 写入的凭据由 ACM 读回、selector 10 封包由 sks 解封、sks 封包由 selector 11 解封），总数增至 265 项，`septest` 182 项、`akstest` 88 项、`acmtest` 17 项保持通过。
- 保护类可用性接入 keybag 锁定语义：按 Apple 文档对 `WhenPasscodeSetThisDeviceOnly`（`kKeyClassAkpu`，class 12）的定义，该保护类不仅要求已设密码，还要求 keybag 处于解锁态。`aks::check_key_class` 增加 `passcode_unlocked` 判定：密码已设但设备锁定（重启后首次解锁前，或 selector 8/32 锁屏后）时返回 `kReturnPolicyError`，解锁（selector 9）后恢复，删除密码后回到 `kReturnNotFound`；该判定同时覆盖 selector 43 的 ref-key 创建/加解密/删除路径与 selector 10/11 的 `aks_wrap_key`/`aks_unwrap_key`，`iokit.cpp` 通过 `sep_keybag_access` 统一读取 keybag 状态。`akstest` 增至 92 项（新增锁定态拒绝与解锁恢复用例），`iokittest` 增至 289 项（新增端到端锁屏拦截/解锁恢复/删除密码用例），`septest` 与 `acmtest` 保持通过。
- 凭证库操作全部收归 scrd 端点：`ScrdOp` 由 4 个扩展到 13 个（新增 `exists`/`clear_data`/`count`/`env_set`/`env_get`/`passcode_get`/`is_verified`/`mark_verified`/`clear_verified`），SEP 侧新增 `kNotFound` 返回码区分「上下文不存在」与「参数错误」；`iokit.cpp` 中 `AppleCredentialManager` 的 0x04/0x09/0x12/0x13/0x19/0x25/0x2c/0x29/0x03 及 `AppleKeyStore` 锁屏清验证态（selector 8/32）、改密码清验证态（selector 15）、校验后标记复用（selector 42）都不再直接访问 `sep_enclave().vault()`，统一经 `iokit::sep_transact` 走 mailbox 的 `scrd` 端点，系统侧与 Enclave 内部只保留一条状态修改路径；`septest` 增至 194 项（新增 exists/count/env/验证态/密码取数操作码与越界拒绝用例），`iokittest` 增至 301 项（新增 ACM 环境变量与 scrd 双向一致、验证态标记/清除经 scrd 到达 ACM 0x04 的桥接用例），`akstest` 92 项、`acmtest` 17 项保持通过。
- ref-key ACL 支持设备密码类约束：`check_acl` 增加 `passcode_set`/`passcode_unlocked` 参数与 `acl_entry_allows` 评估，ACL 操作条目值除 BOOLEAN 外支持约束字典——`cup`（设备密码）与 `cpo: DeviceOwnerAuthentication` 在已设密码且 keybag 解锁时满足，可用于创建、`oe`/`od` 加解密与 `odel` 删除；锁屏态或未设密码时以 `kReturnPolicyError` 拒绝；`WithBiometrics`/`WithWatch`（`cpo` 其他策略）、`cbio`、`cob`、`prp` 与未知约束仍保持拒绝。创建阶段要求所有操作条目在当前 keybag 状态下可用，访问阶段只校验所选条目（或 `dacl`），从而修复了此前一个带密码约束的 `od` 条目阻塞无约束 `oe` 加密的问题。`akstest` 增至 115 项（新增 cup/cpo 解锁成功、锁屏拒绝、无密码拒绝、加密不受 od 约束阻塞、odel 密码约束与生物识别策略保持拒绝等用例），`iokittest` 增至 324 项（新增 selector 43 端到端密码约束创建/加解密/锁屏/解锁/删密码用例）。
- ref-key 吊销持久化：`Enclave` 的 sks 端点新增 `key_register`/`key_revoke`/`key_check` 三个操作码，维护 32 条 ref-key 登记记录（16 字节 key id + 有效/已吊销状态）；创建 ref-key（`oc`/`ocwe`/`ocww`）时登记为有效，`odel` 删除时写入吊销墓碑，之后同一 key id 的加密/解密/删除都返回 NotFound，旧 ref-key blob 与旧密文即使保留也不能再用；未登记的旧版 key id 保持兼容放行。登记表随 SEP 状态记录一起持久化（载荷升级为 `IDENST02` v2，固定记录 2223 字节，兼容读取旧版 `IDENST01` v1 记录并把登记表视为空），吊销跨进程、跨重启保留；`iokit.cpp` 的 `SepKeyRegistry` 把 selector 43 的登记/检查/吊销统一经 `sep_transact` 走 `sks` 端点。`septest` 增至 212 项（新增登记/幂等/吊销/重复吊销/墓碑容量与退出、持久化恢复、旧版 v1 兼容与版本长度不匹配拒绝用例），`akstest` 增至 124 项（新增登记钩子创建登记、删除吊销、吊销后加解密与重建拒绝用例），`iokittest` 增至 337 项（新增 selector 43 端到端创建注册、删除后旧 blob 加解密拒绝、重复删除 NotFound 与状态落盘用例），`acmtest` 17 项保持通过。
- 密码校验器升级为 PBKDF2-HMAC-SHA256 与单用户 per-user keybag 语义：公开 keybag 资料说明密码校验器基于 PBKDF2，软件模型新增标准 PBKDF2-HMAC-SHA256（RFC 8018，已用公开测试向量校验）派生密码钥匙，再用设备根派生密钥做 HMAC 绑定设备；记录第 13 字节作为 KDF 标记（0=旧迭代 HMAC，1=PBKDF2），新设密码写入 kdf=1，旧 `IDKBAG02`（kdf=0）与 `IDKBAG01` 记录仍可恢复并验证，非法 KDF 值被拒。另按 Apple 平台安全指南「单用户 iPhone / iPad 的设备 keybag 与用户 keybag 是同一份」，`Keybag::lock` 与 AppleKeyStore selector 15 不再对 per-user 句柄（`< -3`）返回 NotFound，而是别名到同一份设备 keybag 状态（锁屏/改密/解锁共用）。`septest` 增至 220 项（新增 PBKDF2 标准向量、kdf=1 记录恢复、旧 kdf=0 记录兼容、非法 KDF 拒绝与 per-user 锁屏别名用例），`iokittest` 增至 338 项（新增 selector 8 per-user 句柄别名锁屏并由 selector 9 解锁用例），`akstest` 124 项与 `acmtest` 17 项保持通过。
- ref-key 吊销改为墓碑环并修复登记表耗尽：v2 状态记录里 32 条「有效/已吊销」登记表会把正常创建/删除过的 ref-key 永久占位，长期使用时（每个带访问控制的钥匙串项都会创建一个 ref-key）第 33 个新 key 就会因表满报资源不足。新实现只持久化「最近吊销墓碑环」（64 条 16 字节 key id，按时间从旧到新），有效 ref-key 不再占用 SEP 表项——其本身已由随机 key id 与设备根认证保护；`kSksKeyRegister` 仅在 key id 已吊销时返回 NotFound，否则成功且不写状态；`kSksKeyRevoke` 重复吊销返回 NotFound，环满时淘汰最旧墓碑，全零 key id 拒绝写入。SEP 状态记录升级为 `IDENST03` v3（固定 2707 字节），恢复时兼容 v1 `IDENST01` 与 v2 `IDENST02`（把 v2 中的已吊销项迁移为墓碑、忽略有效项），并校验未占用墓碑槽必须全零、已占用槽必须非零；`iokit.cpp` 启动恢复同时接受 v1/v2/v3 尺寸。`septest` 增至 229 项（新增不限量登记、墓碑环 64 条容量与淘汰次序、全零 id 拒绝、v2 记录迁移与再落盘、v3 空槽夹带数据拒绝等用例），`iokittest` 增至 340 项（新增 selector 43 连续 36 轮创建/删除全部成功且最早吊销仍有效的端到端用例），`akstest` 124 项与 `acmtest` 17 项保持通过。
- 删除设备密码时销毁 akpu 保护类密钥：公开的 iOS 语义中 `WhenPasscodeSetThisDeviceOnly`（class 12）的数据密钥受密码保护，移除密码即销毁该保护类密钥，旧数据永久不可恢复（之后再设置新密码也不会复活）。本轮在 `sks` 端点新增 `kSksRetireClassKey` 操作码（仅接受 akpu 保护类），`Enclave` 维护持久化的 `akpu_epoch` 密钥代次，并用它与保护类异或派生出实际密钥域（`effective_class`，代次 0 时与原格式完全一致）；代次变化后旧 `IDKS` 封包的 class/MAC 校验必然失败，新封包使用新代次。ref-key blob 对 akpu 类附加 `ae` 代次字段并在解析时校验（缺省按 0 兼容旧 blob），删除密码后旧 blob 的加密、解密与删除操作均以 `kReturnDecodeError` 拒绝，必须重新创建 ref-key。`AppleKeyStore` selector 15 检测到已有密码被清空时触发一次密钥销毁；SEP 状态记录升级为 `IDENST04` v4（固定 2711 字节，在 v3 末尾增加 4 字节代次），恢复兼容 v1/v2/v3（代次视为 0），`iokit.cpp` 启动恢复同时接受四种记录尺寸。`septest` 增至 241 项（新增 akpu 代次推进、旧封装拒绝/新封装往返、非 akpu 类不受影响、代次持久化与 v3 记录兼容用例），`akstest` 增至 134 项（新增 akpu 代次 0/1 下加解密与旧密文拒绝、非 akpu 类不受代次影响用例），`iokittest` 增至 352 项（新增删除密码后重设新密码并解锁仍无法用旧 ref-key 加解密、新 key 正常工作的端到端用例），`acmtest` 17 项保持通过。
- Siri 语音唤醒（“Hey Siri”）修复：`tools/fwprep` 的启动项裁剪把 Siri 语音栈整体当后台服务禁用了，`com.apple.corespeechd`（CoreSpeech，负责常驻唤醒词监听并衔接音频输入与 `assistantd`）和 `com.apple.sirittsd`（Siri 语音合成）都不在 `launchd.plist` 中，导致 Siri 只能手动唤起、无法被语音唤醒。裁剪版本提升到 `p1-2-v34`：两个服务从禁用列表移入按需恢复列表，旧固件根在下次 `fwprep job` / `fwprep data` 时自动清除 `disabled.plist` 里的覆盖；`sirittsd` 严格按需启动，`corespeechd` 保留原始 `RunAtLoad`（加入 `launchdStartupLabels`）使唤醒词监听在开机后即就绪，两者都不保留 `KeepAlive`/`LaunchEvents`，在缺少 AOP 硬件时只退出一次而不会崩溃循环。`tools/fwprep/launchd_test.go` 新增 `TestSiriVoiceWakeDaemons` 覆盖禁用列表/恢复列表、旧根 `disabled.plist` 清理、缓存保留 MachServices 与 `RunAtLoad` 策略。注意：语音唤醒还需要在 iDroid 设置 → 硬件中开启麦克风并在下次启动 iOS 后使用，且保持 iDroid 前台焦点（输入设备仅此时可用）。
- Siri 语音唤醒（“Hey Siri”）继续修复：`tools/fwprep` 裁剪版本升至 `p1-2-v35`，`com.apple.corespeechd` 改为保留固件原始 launchd 定义（`RunAtLoad`、`KeepAlive`、`LaunchEvents` 全部不动），使其作为常驻监听守护进程可被 launchd 重启并由语音触发事件重新拉起，而 `com.apple.sirittsd` 仍按需启动；同时新增预装语音唤醒资产播种：首次准备数据卷或每次 `fwprep job` 时，若系统卷 `System/Library/Templates/Data/System/Library/AssetsV2/PreinstalledAssetsV2/RequiredByOs/` 带有 `com_apple_MobileAsset_VoiceTriggerAssets`、`VoiceTriggerHSAssets`、`SpeakerRecognitionAssets`、`SpeechEndpointAssets`，且数据卷对应 `System/Library/AssetsV2/...` 尚未存在，则按原权限与符号链接复制过去（已有目录不覆盖，避免动到 mobileassetd 已迁移/更新的资产）。`TestSiriVoiceWakeDaemons` 扩展断言 `corespeechd` 保留三项固件键、`sirittsd` 保持按需，新增 `TestSeedVoiceTriggerAssets` 覆盖播种、链接、无关资产不复制与幂等不覆盖。
- SEP keybag 失败状态落盘修复：AppleKeyStore selector 15（改密码）在旧密码错误时虽然会递增失败计数并锁定 keybag，但此前只在成功时调用 `sep_keybag_save_locked()`，导致这次失败与退避可从内存丢失、重启后可绕过；现无论成功失败都在 `set_passcode` 后原子持久化 `IDKBAG02` 记录，与 selector 9/42 一致。`iokittest` 新增 5 项断言（错误旧密码改密被拒、锁定状态位 5、记录第 8 字节失败计数为 1、随后 selector 9 解锁恢复状态位 4），总数增至 357 项。
- Siri 语音唤醒（“Hey Siri”）继续完善：`tools/fwprep` 裁剪版本升至 `p1-2-v36`，把 `com.apple.siriappintentsd` 从禁用列表移入按需恢复列表，使 Siri 被唤醒后解析 App Intents 时能找到服务；旧固件根下次准备时自动清除其 `disabled.plist` 覆盖并按需保留 MachServices，同时更新 `launchd.go` 中关于 `corespeechd` 保留完整固件 launchd 定义（`RunAtLoad`/`KeepAlive`/`LaunchEvents`）的说明。`TestSiriVoiceWakeDaemons` 扩展覆盖 `siriappintentsd` 的恢复与按需裁剪。
- ref-key ACL 支持 `DevicePasscode` 策略：`cpo` 约束除 `DeviceOwnerAuthentication`（生物识别回退到密码）外，也接受 `DevicePasscode`（对应 `SecAccessControlCreateFlags.devicePasscode`），两者都要求已设置设备密码且 keybag 处于解锁状态，锁屏或无密码时返回 `kReturnPolicyError`；`akstest` 增加 9 项断言覆盖创建、加解密与删除的正反路径，总数增至 143 项。
- SEP 持久化写入增强掉电一致性：`sep_store_write_atomic` 在临时文件 `fsync` 并 `rename` 成功后，再打开父目录执行 `fsync`，避免断电时重命名本身未落入存储导致 keybag/SEP 状态回退到旧记录。
- 为合并入 APK 做准备：修复主机测试包装脚本 `scripts/test_host_wrapper.py` 的期望顺序缺少 `septest` 导致 CI「PR hygiene」自测长期失败的回归（`test-host.sh` 在本地模式会编译并运行 `septest`），`scripts` 下 34 项 Python 自测全部通过；本次改动仅涉及 `kernel/aks.h`、`kernel/iokit.cpp` 与 `tools/fwprep`，不新增源文件、不改变 CMake 与 APK 打包脚本，`ikernel` 与 `libfwprep.so` 按现有流程即可打包进 APK。
- 新增主机测试 `tests/host/septest.cpp`（111 项）：HMAC、根密钥稳定性与域分隔、DRBG 确定性与流式一致性、nonce 生命周期、认证封装往返/篡改检测/跨类与跨设备隔离、4CC 与端点编号、服务指纹稳定性、ART 编解码往返/篡改检测/跨设备隔离/防重放、mailbox 端点分发（NOP、安全模式、自检稳定性、SEPROM ping/random、发现 advertise/expose、ART 安装与防重放推进、scrd/sks/arts 业务端点）、keybag 无密码与有密码状态机（设置/修改/删除、错误密码、5 次失败 60 秒退避、跨设备拒绝、ss/sls/lock_state）、凭证库与 300 秒复用窗口、设备状态 DER 字节与权威实现一致、完整 10 字段编解码；解码健壮性用例：ART 顶层多余字节/非最短长度编码/子计数器篡改被拒、封包 kid 篡改被拒、设备状态字典未知键/重复键/截断/非 SET 标签被拒。`akstest` 增至 85 项（akpu 密码开关、selector 42 packed 解析与畸形输入），`acmtest` 增至 17 项（satisfied 策略应答），`iokittest` 增加 selector 7/42 无密码兼容用例。

### IPA 只读结构解析（含 App Store 应用）

- 安装前的 `scripts/ipa-preflight.py` 原本只做「能否安装」判定：遇到 App Store 加密包只回一句笼统错误。新增 `--describe` 只读解析模式，把 IPA 的结构与元数据完整解析为 JSON 报告：bundle 标识、显示名与版本、最低系统版本、支持的平台、设备族、后台模式、所需能力，以及可执行文件的每个 Mach-O 切片信息（架构含 arm64e、文件类型、加密命令的 `cryptid`/偏移/大小、平台与 minos/sdk、依赖动态库、rpath、UUID、是否有代码签名）。
- 对 App Store 应用，报告明确标注 `store_encrypted` 与 `verdict`（`app-store-encrypted` / `no-arm64` / `parseable`），让用户清楚看到它是什么、为何不能安装——**这是只读解析，不解密 FairPlay 内容、不提取密钥、也不让加密应用变得可安装**；加密判定沿用系统头文件里的 `LC_ENCRYPTION_INFO[_64]` 结构，与安装器 `idroid-installd` 的判定一致。
- 解析复用安装前已有的严格 ZIP/符号链接校验与只读流式读取，验证过薄/通用二进制、胖架构表、加载命令边界与畸形输入；`--describe` 不解压、不落盘、不需要连接设备。
- `scripts/install-ipa.sh` 增加 `--describe` 直通入口，无 adb、无设备也能对任意 IPA 出报告；原有安装流程与参数保持不变。
- 新增主机测试 `tests/host/test_ipa_preflight.py` 的 `Describe` 类（6 项）：加密/未加密判定、bundle 元数据、arm64e 架构与平台解析、通用二进制切片、以及 `--describe` 入口无需设备即可解析；Python 主机测试增至 49 项。

### Apple ID 与苹果配套服务（实验性）

- 上游已让 iOS / iPadOS 的 Apple 账户与 iCloud 核心服务按需启动（`cloudd`、`apsd`、`appleaccountd`、`appleidsetupd`、`akd`、`cdpd`、`identityservicesd`、`syncdefaultsd`、查找网络等）；继续把 `backupd`（iCloud 备份）、`itunescloudd`（iCloud 媒体库/媒体云）与 `icloudmailagent`（iCloud 邮件）移入 `accountServiceLabels`，在 iOS / iPadOS 上仅按需启动，watchOS 仍保持原有禁用策略。
- 进一步把 iMessage / FaceTime 账户与通信服务（`imagent`、`communicationtrustd`、`transparencyd`、`StatusKitAgent`、`sociallayerd`、`cmfsyncagent`）与 `devicecheckd` 移入 `accountServiceLabels` 按需启动；基带、电话与紧急服务（`CommCenter`、`callservicesd`、`sosd` 等）继续保持禁用。
- 启动项裁剪版本提升到 `p1-2-v31`：已经准备过固件的旧设备在再次执行 `fwprep data` 或 `fwprep job` 后会自动恢复这些服务，无需重新下载固件；`launchd` 相关测试已同步覆盖。
- 启动项裁剪版本进一步提升到 `p1-2-v32`：`backupd`、`itunescloudd`、`icloudmailagent` 与 `photoanalysisd` 保留按需启动并设置 `ProcessType=Background`、`LowPriorityIO=true`，降低后台同步与照片分析造成的突发卡顿；身份认证、推送、iMessage/FaceTime 通信服务不受影响，`launchd` 测试同步覆盖。
- 启动项裁剪版本提升到 `p1-2-v33`：`searchd`、`biomed`、`dasd`、`duetexpertd` 同样保留按需启动并降低调度与 I/O 优先级，减少 Spotlight 索引、健康数据处理与后台调度突发卡顿；账户与云同步服务不降低优先级，`launchd` 测试覆盖新增标记。
- “设置 → 设备 → 序列号”的说明新增登录前提示：登录 Apple ID 或 iCloud 前建议生成随机序列号并重启，避免多台设备共用默认序列号造成设备标识冲突。
- 已知限制：项目没有蜂窝基带与短信收发能力，Apple ID 双重认证请使用已信任的 Apple 设备确认；没有安全隔区与 FairPlay，`fairplayd`、`lskdd` 仍保持禁用，App Store 下载的加密 IPA 仍不能安装或运行；iMessage、FaceTime 虽已按需启用相关账户与通信服务，但没有基带、短信与真机验证，实际可用性待确认。以上属于实验性尝试，实际登录结果取决于账号风控、双重认证方式与设备环境，请在遵守 Apple 服务条款的前提下使用自己的账号。

### 项目链接与更新

- 更新检查的 GitHub 仓库、Releases 订阅、APK 下载地址与反馈问题入口均指向当前项目 `hmascs/iDroid-plus`；APK 资产名改为与当前项目发布一致的 `iDroid-plus-<版本>.apk` 与测试版 `iDroid-plus-beta.apk`，发版工作流同步调整。
- 设置“关于”页分为当前项目与“上游项目”两组：当前项目提供网站、源代码与所有版本，上游项目保留 `idroid.run` 与 `tiann/iDroid` 并明确标注，避免与上游混淆。
- “关于”与“更新”中的软件名称、发行说明标题、User-Agent 及中英文/多语言文案统一为 `iDroid+`。
- `site/` 站点改为 iDroid+ 项目网站，发布到 GitHub Pages `https://hmascs.github.io/iDroid-plus/`；保留上游项目网站与上游仓库链接并添加说明。

### 性能分析工具

- `gpu/perf/capture.py` 支持为基线与候选采集设置匹配的手势时间窗口，排除手势之间的空闲间隔对长帧统计的影响，并修正呈现帧率的分母计算。

## 构建与验证

使用 `scripts/build-apk.sh` 构建（需要 Android SDK Platform 37 / build-tools，以及用于原生代码的 NDK）。在没有 git 标签时，脚本默认版本为 `0.10`。

当前代码树中可在主机端运行的测试均已通过：

- 使用 `javac --release 8` 编译 CI 主机测试集并运行全部 Java 测试，包括 `BundleAssetsTest`（全新安装、升级修复、stamp 快速跳过、APK 清单摘要与回退路径）、`PanelOutboxTest`（含暂存缓冲复用后队列数据不变性验证）、`BootStatsTest`、`MacDesktopTest` 等。
- 使用 Android SDK、隐藏 API 桩与运行时库完整编译 `app/src` 全部 Java 源码通过。
- `app/jni/display.c` 已使用 NDK Clang 编译生成目标文件通过。
- 使用 NDK 工具链完整配置并构建 `ikernel`（全部 47 个目标）通过，`hostlink.cpp` 与 `iokit.cpp` 增量重构编译通过。
- `python3 -m pytest tests/host/test_*.py gpu/perf/test_*.py`：60 项通过，1 项仅限设备的测试跳过，87 个子测试通过。
- `python3 tests/android/test_translations.py`：7 项测试通过。

真实设备上的启动延迟、相机延迟、显示模式与呈现帧率仍需连接 ADB 的实机验证。可使用采集工具配合成对手势窗口进行可重复对比：

```sh
python3 gpu/perf/capture.py candidate.txt --compare baseline.txt \
  --baseline-window 350 1350 --window 420 1420
```

## 更新频率说明

作者精力与时间有限，本仓库同步上游更新不及时属于正常情况；本项目会优先保证国内手机环境的可用性与性能体验，再按时间安排合入上游改动。感谢理解与支持。
