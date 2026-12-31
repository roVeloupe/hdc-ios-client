import CryptoKit
import Foundation
import Security

struct HDCAuthKey {
    let privateKey: SecKey
    let publicPEM: String
    let fingerprint: String
}

enum HDCAuthError: LocalizedError {
    case keyGeneration(String)
    case keyImport(String)
    case signature(String)
    case keychain(String)

    var errorDescription: String? {
        switch self {
        case .keyGeneration(let message): return "认证密钥生成失败：\(message)"
        case .keyImport(let message): return "认证密钥读取失败：\(message)"
        case .signature(let message): return "挑战签名失败：\(message)"
        case .keychain(let message): return "Keychain 操作失败：\(message)"
        }
    }
}

final class HDCAuthKeyStore {
    private let service = "com.example.hdc-ios-client.auth"
    private let privateAccount = "hdckey.private.der"
    private let publicAccount = "hdckey.public.pem"

    func loadOrCreate() throws -> HDCAuthKey {
        if let privateDER = try read(account: privateAccount), let publicData = try read(account: publicAccount),
           let privateKey = makePrivateKey(privateDER) {
            let pem = String(decoding: publicData, as: UTF8.self)
            return HDCAuthKey(privateKey: privateKey, publicPEM: pem, fingerprint: fingerprint(publicData))
        }

        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits: 3072,
            kSecPrivateKeyAttrs: [kSecAttrIsPermanent: false]
        ]
        var error: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw HDCAuthError.keyGeneration(errorMessage(error))
        }
        guard let privateDER = SecKeyCopyExternalRepresentation(privateKey, &error) as Data?,
              let publicKey = SecKeyCopyPublicKey(privateKey),
              let publicDER = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            throw HDCAuthError.keyGeneration(errorMessage(error))
        }
        let pemData = pem(label: "PUBLIC KEY", der: subjectPublicKeyInfo(rsaPublicKey: publicDER))
        try write(privateDER, account: privateAccount)
        try write(pemData, account: publicAccount)
        return HDCAuthKey(privateKey: privateKey, publicPEM: String(decoding: pemData, as: UTF8.self), fingerprint: fingerprint(pemData))
    }

    func sign(_ challenge: Data, with key: HDCAuthKey) throws -> String {
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(key.privateKey, .rsaSignatureMessagePSSSHA512, challenge as CFData, &error) as Data? else {
            throw HDCAuthError.signature(errorMessage(error))
        }
        return signature.base64EncodedString()
    }

    private func makePrivateKey(_ data: Data) -> SecKey? {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits: 3072
        ]
        return SecKeyCreateWithData(data as CFData, attributes as CFDictionary, nil)
    }

    private func read(account: String) throws -> Data? {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw HDCAuthError.keychain("读取状态码 \(status)") }
        return result as? Data
    }

    private func write(_ data: Data, account: String) throws {
        let base: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecValueData: data,
            kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        let status = SecItemAdd(base as CFDictionary, nil)
        if status == errSecDuplicateItem {
            let query: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: account]
            let update: [CFString: Any] = [kSecValueData: data]
            guard SecItemUpdate(query as CFDictionary, update as CFDictionary) == errSecSuccess else {
                throw HDCAuthError.keychain("更新密钥失败")
            }
        } else if status != errSecSuccess {
            throw HDCAuthError.keychain("写入状态码 \(status)")
        }
    }

    private func fingerprint(_ data: Data) -> String {
        let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        return String(digest.prefix(16)) + "…"
    }

    private func errorMessage(_ error: Unmanaged<CFError>?) -> String {
        guard let error else { return "未知错误" }
        return String(describing: error.takeRetainedValue())
    }

    private func pem(label: String, der: Data) -> Data {
        let encoded = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return Data("-----BEGIN \(label)-----\n\(encoded)-----END \(label)-----\n".utf8)
    }

    private func subjectPublicKeyInfo(rsaPublicKey: Data) -> Data {
        let algorithm = derSequence(Data([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]) + Data([0x05, 0x00]))
        let bitString = der(tag: 0x03, value: Data([0]) + rsaPublicKey)
        return derSequence(algorithm + bitString)
    }

    private func derSequence(_ value: Data) -> Data { der(tag: 0x30, value: value) }

    private func der(tag: UInt8, value: Data) -> Data {
        var result = Data([tag])
        if value.count < 128 {
            result.append(UInt8(value.count))
        } else {
            var length = UInt32(value.count).bigEndian
            let bytes = withUnsafeBytes(of: &length) { Array($0) }.drop(while: { $0 == 0 })
            result.append(0x80 | UInt8(bytes.count))
            result.append(contentsOf: bytes)
        }
        result.append(value)
        return result
    }
}
