# HDC 直连协议审计（第一阶段）

审计对象：

- `yuanbaobaoo/hdc-direct`：直连 `hdcd` 的 TypeScript 实现，作为优先参考；
- `Attect/muka_rust_hdc`：Rust 协议/传输实现；
- `openharmony/developtools_hdc`：官方 HDC/hdcd 源码。

本次本地 checkout 版本：`hdc-direct` `0.3.2`、`muka_rust_hdc` `0e5ae74`、官方仓库 `8efffcf`。

本报告只记录源码交叉核对结果，不代表 HarmonyOS 7 真机兼容性已验证。

## 结论

`hdc-direct` 的核心方向是正确的：跳过本机 HDC Server，TCP 直接连接设备 `hdcd`，发送设备端 `PayloadHead`/`PayloadProtect`/`SessionHandShake` 帧。第一阶段只实现这条链路的连接和认证。

`muka_rust_hdc` 中 `hdc/src/transfer/tcp.rs` 和 `hdc/src/client.rs` 的一部分代码实现的是“CLI/客户端 ↔ HDC Server”的长度前缀协议；不能把它误当作 host ↔ hdcd 直连握手。其 `hdcd/src/transfer/tcp.rs`、`crates/hdc-protocol` 和官方 Rust/C++ 实现可以用于核对设备帧和命令常量。

## 设备直连协议

官方 `src/common/session.h` 的 packed `PayloadHead` 为 11 字节：

```text
"HW" | reserve(2) | protocolVer(1) | headSize(BE u16) | dataSize(BE u32)
```

`headSize` 是 protobuf-like `PayloadProtect` 的序列化长度，`dataSize` 只计算业务 payload。`PayloadProtect` 字段是：

1. `channelId`；
2. `commandFlag`；
3. `checkSum`；
4. `vCode`。

官方常量与两个参考实现一致：协议版本 `1`、vCode `0x09`、IO checksum 默认关闭、packet flag `HW`。TCP 是字节流，因此客户端必须支持半帧、粘包和多帧连续读取。

第一阶段实现了严格长度检查和流式分帧；未实现旧版/可选 TCP-PSK 加密协商。握手 hello 不声明 heartbeat，避免在未实现心跳时触发设备端心跳要求。

## 认证与授权

官方 daemon 的流程（`src/daemon/daemon.cpp`、`src/common/auth.cpp`）：

1. 客户端发送 `AUTH_NONE` 的 `SessionHandShake`，在 TLV 中声明 `authtype=1`（RSA 3072 / SHA-512）；
2. daemon 返回 `AUTH_PUBLICKEY`，并给出 capability/TLV；
3. 客户端发送 `hostname + 0x0c + public-key PEM`；
4. 若设备尚未信任该公钥，设备侧要求本人确认并可写入 `/data/service/el1/public/hdc/hdc_keys` 白名单；
5. daemon 返回 RSA 挑战，客户端使用对应私钥做 RSA-PSS/SHA-512 签名并 Base64 回传；
6. daemon 返回 `AUTH_OK`，随后可能发 `CMD_KERNEL_CHANNEL_CLOSE` 收尾帧。

注意：官方 daemon 在“未授权”时也可能通过 `AUTH_OK` 携带 `daemonauthstatus=DAEMON_UNAUTH` 和提示文本，而不是简单返回一个独立的失败类型。因此客户端必须解析 AUTH_OK 的 TLV 状态，不能把收到 AUTH_OK 本身当作已授权。本项目对此做了拒绝处理。

`hdc-direct/src/auth.ts` 与官方源码一致地使用 3072 位 RSA、无口令 PEM、RSA-PSS/SHA-512、PSS salt length 为 digest。官方较新的 host 源码使用 `PEM_write_PUBKEY`，因此 iOS 端把 RSA 公钥包装为 SPKI PEM，而不是使用任意自定义公钥文本。

本项目把私钥材料保存在 iOS Keychain（`ThisDeviceOnly`、设备解锁后可访问），不会写入应用 Documents，也不在日志中打印私钥或挑战。首次生成的新公钥不会绕过设备授权。

## 文件传输与安装（第二阶段边界）

`hdc-direct/src/session.ts` 的文件上传时序为：

```text
WAKEUP_SLAVETASK → FILE_CHECK(TransferConfig) → FILE_BEGIN
→ FILE_DATA(TransferPayload 64 字节前缀 + 数据块)
→ FILE_FINISH → ECHO/CHANNEL_CLOSE
```

官方命令常量为 `FILE_INIT=3000` 到 `FILE_FINISH=3004`；应用安装另有 `APP_INIT=3500` 到 `APP_FINISH=3504`。官方 `daemon_app.cpp` 会将接收文件落到设备临时目录，再调用设备侧 `bm install`，由设备系统继续执行签名校验。合法签名 HAP 才能安装；客户端不应、也不会修改 HAP 签名或绕过 `bm`/系统校验。

第二阶段需要单独实现并在真机上验证：文件块确认/重传策略、空文件和大文件边界、应用安装响应解析、取消和清理、进度计算，以及 HAP 组合包/目录安装语义。当前 UI 只允许导入 HAP 并明确显示“第二阶段未启用”。

## 未宣称的兼容性

本工程没有 HarmonyOS 7 手机、设备型号、hdcd 版本或真实局域网连接的测试证据，因此不宣称 HarmonyOS 7 兼容性。构建通过只说明 Swift 源码和 Xcode 工程可构建，不等于设备协议兼容性已证明。

参考仓库 `hdc-direct` 的自带协议回归测试已运行：10/10 通过，包括帧头、分帧、握手、TLV、文件 payload 前缀和已信任公钥直接 `AUTH_OK` 的模拟场景。当前 Linux 环境没有 Xcode/Swift 工具链，未声称 iOS 原生构建已在本机完成；GitHub Actions workflow 是实际 macOS 构建入口。
