import Foundation

enum HDCCommand {
    static let kernelHandshake: UInt32 = 1
    static let kernelChannelClose: UInt32 = 2
}

enum HDCAuthType: UInt8 {
    case none = 0
    case token = 1
    case signature = 2
    case publicKey = 3
    case ok = 4
    case fail = 5
}

enum HDCProtocolError: LocalizedError {
    case malformedFrame(String)
    case malformedHandshake
    case authenticationRejected(String)
    case unsupported(String)

    var errorDescription: String? {
        switch self {
        case .malformedFrame(let message): return "协议帧错误：\(message)"
        case .malformedHandshake: return "握手响应格式错误"
        case .authenticationRejected(let message): return "设备认证失败：\(message)"
        case .unsupported(let message): return "当前阶段不支持：\(message)"
        }
    }
}

struct HDCFrame {
    let channelID: UInt32
    let command: UInt32
    let data: Data
}

enum HDCCodec {
    static let protocolVersion: UInt8 = 1
    static let vCode: UInt8 = 0x09
    static let banner = "OHOS HDC"
    static let version = "Ver: 3.2.0e7fdbc1aa8c5fefaa"

    static func varint(_ value: UInt64) -> Data {
        var value = value
        var bytes = [UInt8]()
        repeat {
            var byte = UInt8(value & 0x7f)
            value >>= 7
            if value != 0 { byte |= 0x80 }
            bytes.append(byte)
        } while value != 0
        return Data(bytes)
    }

    static func fieldVarint(_ field: UInt64, _ value: UInt64) -> Data {
        var result = varint((field << 3) | 0)
        result.append(varint(value))
        return result
    }

    static func fieldBytes(_ field: UInt64, _ value: Data) -> Data {
        var result = varint((field << 3) | 2)
        result.append(varint(UInt64(value.count)))
        result.append(value)
        return result
    }

    static func fieldString(_ field: UInt64, _ value: String) -> Data {
        fieldBytes(field, Data(value.utf8))
    }

    static func tlv(tag: String, value: String) -> Data {
        let tagBytes = Array(tag.utf8.prefix(16)) + Array(repeating: 0x20, count: max(0, 16 - tag.utf8.count))
        let valueBytes = Array(value.utf8)
        let length = Array(String(valueBytes.count).utf8) + Array(repeating: 0x20, count: max(0, 16 - String(valueBytes.count).utf8.count))
        var result = Data()
        result.append(contentsOf: tagBytes.prefix(16))
        result.append(contentsOf: length.prefix(16))
        result.append(contentsOf: valueBytes)
        return result
    }

    static func protect(channelID: UInt32, command: UInt32) -> Data {
        var result = Data()
        result.append(fieldVarint(1, UInt64(channelID)))
        result.append(fieldVarint(2, UInt64(command)))
        result.append(fieldVarint(3, 0))
        result.append(fieldVarint(4, UInt64(vCode)))
        return result
    }

    static func frame(channelID: UInt32, command: UInt32, data: Data = Data()) -> Data {
        let protect = protect(channelID: channelID, command: command)
        var header = Data([0x48, 0x57, 0x00, 0x00, protocolVersion])
        header.append(contentsOf: UInt16(protect.count).bigEndianBytes)
        header.append(contentsOf: UInt32(data.count).bigEndianBytes)
        return header + protect + data
    }

    static func handshake(authType: HDCAuthType, sessionID: UInt32 = 0, connectKey: String = "", data: Data = Data()) -> Data {
        var result = Data()
        result.append(fieldString(1, banner))
        result.append(fieldVarint(2, UInt64(authType.rawValue)))
        result.append(fieldVarint(3, UInt64(sessionID)))
        result.append(fieldString(4, connectKey))
        result.append(fieldBytes(5, data))
        result.append(fieldString(6, version))
        return result
    }

    static func fields(_ data: Data) throws -> [(Int, UInt64?, Data?)] {
        var index = 0
        let bytes = Array(data)
        var output = [(Int, UInt64?, Data?)]()
        while index < bytes.count {
            let tag = try readVarint(bytes, index: &index)
            let field = Int(tag >> 3)
            switch tag & 0x07 {
            case 0:
                output.append((field, try readVarint(bytes, index: &index), nil))
            case 2:
                let length = Int(try readVarint(bytes, index: &index))
                guard length >= 0, index + length <= bytes.count else { throw HDCProtocolError.malformedHandshake }
                output.append((field, nil, Data(bytes[index..<(index + length)])))
                index += length
            default:
                throw HDCProtocolError.malformedHandshake
            }
        }
        return output
    }

    static func parseHandshake(_ data: Data) throws -> (authType: HDCAuthType, buffer: Data) {
        var auth = HDCAuthType.none
        var buffer = Data()
        for (field, number, bytes) in try fields(data) {
            if field == 2, let number, let parsed = HDCAuthType(rawValue: UInt8(number)) { auth = parsed }
            if field == 5, let bytes { buffer = bytes }
        }
        return (auth, buffer)
    }

    static func parseTLV(_ data: Data) throws -> [String: String] {
        let bytes = Array(data)
        var index = 0
        var values = [String: String]()
        while index < bytes.count {
            guard index + 32 <= bytes.count else { throw HDCProtocolError.malformedHandshake }
            let tag = String(decoding: bytes[index..<(index + 16)], as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let lengthText = String(decoding: bytes[(index + 16)..<(index + 32)], as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            guard let length = Int(lengthText), length >= 0, index + 32 + length <= bytes.count else {
                throw HDCProtocolError.malformedHandshake
            }
            values[tag] = String(decoding: bytes[(index + 32)..<(index + 32 + length)], as: UTF8.self)
            index += 32 + length
        }
        return values
    }

    private static func readVarint(_ bytes: [UInt8], index: inout Int) throws -> UInt64 {
        var result: UInt64 = 0
        var shift: UInt64 = 0
        while index < bytes.count && shift < 64 {
            let byte = bytes[index]
            index += 1
            result |= UInt64(byte & 0x7f) << shift
            if byte & 0x80 == 0 { return result }
            shift += 7
        }
        throw HDCProtocolError.malformedHandshake
    }
}

final class HDCFrameReader {
    private var buffer = Data()

    func append(_ data: Data) throws -> [HDCFrame] {
        buffer.append(data)
        var frames = [HDCFrame]()
        while true {
            guard buffer.count >= 11 else { return frames }
            let bytes = Array(buffer)
            guard bytes[0] == 0x48, bytes[1] == 0x57 else { throw HDCProtocolError.malformedFrame("magic 不匹配") }
            let headSize = Int(UInt16(bytes[5]) << 8 | UInt16(bytes[6]))
            let dataSize = Int(bytes[7]) << 24 | Int(bytes[8]) << 16 | Int(bytes[9]) << 8 | Int(bytes[10])
            let total = 11 + headSize + dataSize
            guard total >= 11, total <= 1024 * 1024, buffer.count >= total else { return frames }
            let protect = Data(buffer[11..<(11 + headSize)])
            let payload = Data(buffer[(11 + headSize)..<total])
            var channelID: UInt32 = 0
            var command: UInt32 = 0
            for (field, number, _) in try HDCCodec.fields(protect) {
                if field == 1, let number { channelID = UInt32(number) }
                if field == 2, let number { command = UInt32(number) }
            }
            frames.append(HDCFrame(channelID: channelID, command: command, data: payload))
            buffer.removeFirst(total)
        }
    }
}

private extension FixedWidthInteger {
    var bigEndianBytes: [UInt8] {
        var value = bigEndian
        return withUnsafeBytes(of: &value) { Array($0) }
    }
}
