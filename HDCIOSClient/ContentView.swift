import SwiftUI
import UniformTypeIdentifiers

@MainActor
final class HDCAppModel: ObservableObject {
    @Published var host = ""
    @Published var port = "8710"
    @Published var state = "未连接"
    @Published var keyFingerprint = "未生成"
    @Published var selectedHAP: URL?
    @Published var installProgress = 0.0
    @Published var logs: [String] = []
    @Published var isConnecting = false
    @Published var showImporter = false
    private var session: HDCSession?
    private var hapSecurityScoped = false

    func connect() {
        guard !isConnecting else { return }
        guard let parsedPort = UInt16(port), parsedPort > 0 else {
            log("端口无效：\(port)")
            state = "输入错误"
            return
        }
        let target = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty else {
            log("请输入设备 IP 或主机名")
            state = "输入错误"
            return
        }
        isConnecting = true
        state = "连接中…"
        log("TCP 直连 \(target):\(parsedPort)")
        Task {
            do {
                let result = try await HDCSession.connect(host: target, port: parsedPort)
                session?.close()
                session = result.0
                keyFingerprint = result.fingerprint
                state = "已认证（首阶段）"
                log("认证成功；设备授权由手机端正常流程决定")
            } catch {
                session?.close()
                session = nil
                state = "连接/认证失败"
                log(error.localizedDescription)
            }
            isConnecting = false
        }
    }

    func disconnect() {
        session?.close()
        session = nil
        state = "已断开"
        log("连接已关闭")
    }

    func chooseHAP(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            guard let url = urls.first else { return }
            if let oldURL = selectedHAP, hapSecurityScoped {
                oldURL.stopAccessingSecurityScopedResource()
            }
            selectedHAP = url
            hapSecurityScoped = url.startAccessingSecurityScopedResource()
            installProgress = 0
            log("已导入 HAP：\(url.lastPathComponent)")
            log("第二阶段未启用：当前不会传输或安装文件")
        case .failure(let error):
            log("导入失败：\(error.localizedDescription)")
        }
    }

    func install() {
        log("安装功能属于第二阶段，当前仅保留 UI 占位，不会绕过系统签名校验")
    }

    private func log(_ message: String) {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        logs.append("[\(formatter.string(from: Date()))] \(message)")
        if logs.count > 100 { logs.removeFirst(logs.count - 100) }
    }
}

struct ContentView: View {
    @StateObject private var model = HDCAppModel()

    var body: some View {
        NavigationStack {
            Form {
                Section("设备连接") {
                    TextField("IP 或主机名", text: $model.host)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("hdcd 端口", text: $model.port)
                        .keyboardType(.numberPad)
                    HStack {
                        Label(model.state, systemImage: model.state.contains("已") ? "checkmark.circle.fill" : "dot.radiowaves.left.and.right")
                            .foregroundStyle(model.state.contains("失败") ? .red : .primary)
                        Spacer()
                        Button(model.isConnecting ? "连接中…" : "连接并认证") { model.connect() }
                            .disabled(model.isConnecting)
                    }
                    Button("断开连接", role: .destructive) { model.disconnect() }
                        .disabled(model.state == "未连接" || model.state == "已断开")
                }

                Section("认证密钥") {
                    LabeledContent("Keychain 指纹", value: model.keyFingerprint)
                    Text("私钥只保存在本机 Keychain；首次使用新公钥时，必须在手机端确认调试授权。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                Section("HAP（第二阶段）") {
                    Button { model.showImporter = true } label: {
                        Label("导入已签名 HAP", systemImage: "doc.badge.plus")
                    }
                    if let selectedHAP = model.selectedHAP {
                        Text(selectedHAP.lastPathComponent).lineLimit(1)
                        ProgressView(value: model.installProgress) { Text("安装进度") }
                        Button("安装（第二阶段未启用）") { model.install() }
                            .disabled(true)
                    } else {
                        Text("第一阶段只验证连接和认证，不会传输或安装 HAP。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }

                Section("日志") {
                    if model.logs.isEmpty { Text("暂无日志").foregroundStyle(.secondary) }
                    ForEach(Array(model.logs.enumerated()), id: \.offset) { _, line in
                        Text(line).font(.system(.footnote, design: .monospaced))
                    }
                }
            }
            .navigationTitle("HDC Client")
            .fileImporter(isPresented: $model.showImporter, allowedContentTypes: [UTType(filenameExtension: "hap") ?? .data], allowsMultipleSelection: false, onCompletion: model.chooseHAP)
        }
    }
}
