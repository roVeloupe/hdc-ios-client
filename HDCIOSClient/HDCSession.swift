import Foundation

final class HDCSession {
    private let transport: HDCTransport
    private let keyStore: HDCAuthKeyStore
    private let sessionID = UInt32.random(in: 1...UInt32.max)

    private init(transport: HDCTransport, keyStore: HDCAuthKeyStore) {
        self.transport = transport
        self.keyStore = keyStore
    }

    static func connect(host: String, port: UInt16, keyStore: HDCAuthKeyStore = HDCAuthKeyStore()) async throws -> (HDCSession, fingerprint: String) {
        let transport = try await HDCTransport.connect(host: host, port: port)
        let session = HDCSession(transport: transport, keyStore: keyStore)
        do {
            let fingerprint = try await session.handshake(host: host, port: port)
            return (session, fingerprint)
        } catch {
            transport.close()
            throw error
        }
    }

    func close() { transport.close() }

    private func handshake(host: String, port: UInt16) async throws -> String {
        let key = try keyStore.loadOrCreate()
        let connectKey = "\(host):\(port)"
        var hello = Data()
        hello.append(HDCCodec.tlv(tag: "authtype", value: "1"))
        hello.append(HDCCodec.tlv(tag: "supportfeatures", value: "Ver: 3.2.0e,TCP,mac"))

        try await transport.send(HDCCodec.frame(channelID: 0, command: HDCCommand.kernelHandshake,
                                                data: HDCCodec.handshake(authType: .none, sessionID: sessionID,
                                                                         connectKey: connectKey, data: hello)))
        var response = try HDCCodec.parseHandshake(try await waitHandshake())
        guard response.authType == .publicKey else {
            throw HDCProtocolError.authenticationRejected("期望设备索取公钥，收到 authType=\(response.authType.rawValue)")
        }

        let hostname = ProcessInfo.processInfo.hostName.isEmpty ? "hdc-ios-client" : ProcessInfo.processInfo.hostName
        var publicPayload = Data(hostname.utf8)
        publicPayload.append(0x0c)
        publicPayload.append(contentsOf: key.publicPEM.utf8)
        try await transport.send(HDCCodec.frame(channelID: 0, command: HDCCommand.kernelHandshake,
                                                data: HDCCodec.handshake(authType: .publicKey, data: publicPayload)))
        response = try HDCCodec.parseHandshake(try await waitHandshake())
        if response.authType == .signature {
            let signature = try keyStore.sign(response.buffer, with: key)
            try await transport.send(HDCCodec.frame(channelID: 0, command: HDCCommand.kernelHandshake,
                                                    data: HDCCodec.handshake(authType: .signature,
                                                                             data: Data(signature.utf8))))
            response = try HDCCodec.parseHandshake(try await waitHandshake())
        }
        guard response.authType == .ok else {
            let message = String(decoding: response.buffer.prefix(256), as: UTF8.self)
            throw HDCProtocolError.authenticationRejected(message.isEmpty ? "设备拒绝授权" : message)
        }
        if !response.buffer.isEmpty {
            let status = try HDCCodec.parseTLV(response.buffer)
            if status["daemonauthstatus"] == "DAEMON_UNAUTH" {
                let message = status["emgmsg"] ?? "设备尚未授权此公钥，请在手机端确认调试授权"
                throw HDCProtocolError.authenticationRejected(message)
            }
        }
        return key.fingerprint
    }

    private func waitHandshake() async throws -> Data {
        while true {
            let frame = try await transport.nextFrame()
            if frame.channelID == 0 && frame.command == HDCCommand.kernelHandshake { return frame.data }
        }
    }
}
