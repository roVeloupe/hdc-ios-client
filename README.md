# HDC iOS Client

SwiftUI 原生 iOS ARM64 客户端的第一阶段骨架：通过 `Network.framework` 直连手机上的 `hdcd`，执行正常 HDC 公钥认证，并持久化认证密钥。工程不启动外部 HDC Server，也不包含 USB、JIT、越狱或虚拟机依赖。

当前阶段仅验证：

- TCP 连接到指定 `IP:端口`；
- `HW` 数据帧、protobuf-like 头部和握手；
- RSA 3072 / SHA-512 / RSA-PSS 挑战签名；
- 设备首次授权仍由手机系统/设备侧确认；
- Keychain 持久化本机认证密钥；
- HAP 文件导入和状态展示（安装按钮暂时禁用）。

文件传输和合法签名 HAP 安装属于第二阶段，尚未声称完成，也没有虚构 HarmonyOS 7 真机兼容性测试结果。

## 构建

在 macOS + Xcode 上：

```sh
xcodebuild -project HDCIOSClient.xcodeproj \
  -scheme HDCIOSClient -sdk iphoneos -configuration Release \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build
```

GitHub Actions 会在 macOS runner 上构建无签名 `.app`，并打包成无签名 `.ipa`。安装前需由使用者在自己的 Mac/Xcode 或其他合规工具链中自行签名；本项目不绕过系统签名校验。

## 使用限制

手机必须已开启无线调试，且 iPhone 与手机在可互通的局域网中。iOS 首次连接可能弹出“本地网络”权限；若拒绝，需要在系统设置中重新开启。设备端授权弹窗必须由本人确认。

## 审计

协议审计见 [`audit/REPORT.md`](audit/REPORT.md)。参考源码 checkout 保留在本地 `audit/` 下但被 `.gitignore` 排除，不会被复制进应用包。

