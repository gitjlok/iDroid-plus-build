# iDroid 离线 NAC 签名工具

这是用于 iDroid 的“人工中继”NAC 签名流程：

1. iOS 在发送 `setup.icloud.com/setup/signin/v2/login` 前，把
   `AAAbsintheSigner` 需要的原始数据写入 guest 的
   `/private/var/tmp/idroid-nac-request.json`；
2. Android iDroid 弹出提示，显示首尾各两个字符、其余为 `*` 的数据；
3. 用户点“复制完整数据”，把完整 Base64 发给 Mac；
4. Mac 工具从剪贴板读取数据，调用 `AAAbsintheSigner` 计算签名；
5. 用户复制签名，回到 Android 粘贴到弹窗；
6. Android 把签名写入 guest，原登录请求继续，账号保存到 iOS。

## 在 Mac 上构建

需要 macOS 自带命令行工具（`clang`）和
`/System/Library/PrivateFrameworks/AppleAccount.framework`。

```sh
cd /path/to/iDroid-plus
sh tools/nac/build_macos_nac_tool.sh
```

然后运行：

```sh
build/macos_nac_tool
```

## 使用说明

- 工具本身不登录 Apple ID，也不读取账号密码；签名由 macOS 的
  `AAAbsintheSigner` 完成，其内部可能按系统方式访问 Apple 服务；
- 点击“从剪贴板读取数据”后，界面只显示首尾各两个字符的掩码；
- 点击“计算 NAC 签名”，再点击“复制签名”；
- 如果误复制了屏幕上带 `*` 的掩码，工具会直接拒绝，不会把它当成完整数据；
- 数据包含 Apple 登录令牌，只通过你信任的渠道传输，用完后点击“清空”；
- 签名只对当时那份数据有效；如果登录流程重新生成请求，需要重新执行。

该工具的签名调用方式来自
`GIT-LINCC/nx789j-hakios-ios26` 的 `scripts/apns/macos_nac_relay.m`（MPL-2.0），
这里是离线、手动复制数据的版本。
