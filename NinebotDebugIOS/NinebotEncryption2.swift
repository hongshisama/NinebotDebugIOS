import Foundation
import CommonCrypto

final class NinebotEncryption2 {
    private static let apkConstant: [UInt8] = [
        0x97,0xCF,0xB8,0x02,0x84,0x41,0x43,0xDE,0x56,0x00,0x2B,0x3B,0x34,0x78,0x0A,0x5D
    ]

    private var first16 = [UInt8](repeating: 0, count: 16)
    private var fallbackPassword: [UInt8]
    private var initialMask: [UInt8]
    private var sessionKey: [UInt8]?   // 16 bytes raw AES key
    private var authParameter: [UInt8]?

    init(bluetoothName: String) throws {
        let ascii = Array(bluetoothName.utf8).map { $0 <= 0x7F ? $0 : 0x3F }
        for i in 0..<min(16, ascii.count) { first16[i] = ascii[i] }
        fallbackPassword = ascii.count > 16 ? Array(ascii.suffix(16)) : first16
        let key = sha1(first16 + Self.apkConstant)
        initialMask = try aesEcb(key: Array(key.prefix(16)), block: Self.apkConstant)
    }

    func establish(password16: [UInt8], auth16: [UInt8]) throws {
        guard password16.count == 16, auth16.count == 16 else {
            throw NSError(domain: "Encryption2", code: 1, userInfo: [NSLocalizedDescriptionKey: "密钥必须为16字节"])
        }
        sessionKey = Array(sha1(password16 + auth16).prefix(16))
        authParameter = auth16
    }

    func establishPairing(auth16: [UInt8]) throws {
        try establish(password16: fallbackPassword, auth16: auth16)
    }

    var defaultPassword: [UInt8] { fallbackPassword }

    func encryptInitial(_ plain: [UInt8]) throws -> [UInt8] {
        guard plain.count >= 3, plain[0] == 0x5A, plain[1] == 0xA5 else {
            throw NSError(domain: "Encryption2", code: 2, userInfo: nil)
        }
        var body = [UInt8]()
        var sum = 0
        for i in 3..<plain.count {
            let v = plain[i]
            body.append(v ^ initialMask[(i - 3) & 15])
            sum = (sum + Int(v)) & 0xFFFF
        }
        let c = (~sum) & 0xFFFF
        return Array(plain.prefix(3)) + body + [0, 0, UInt8(c & 0xFF), UInt8((c >> 8) & 0xFF), 0, 0]
    }

    func decryptInitial(_ wire: [UInt8]) -> [UInt8] {
        var plain = Array(wire.prefix(wire.count - 6))
        for i in 3..<plain.count { plain[i] ^= initialMask[(i - 3) & 15] }
        return plain
    }

    func encryptFrame(counter: Int, plain: [UInt8]) throws -> [UInt8] {
        try requireSession()
        let body = try counterXor(counter: counter, body: Array(plain.dropFirst(3)))
        let mac = try self.mac(counter: counter, plain: plain)
        return Array(plain.prefix(3)) + body + mac + [UInt8((counter >> 8) & 0xFF), UInt8(counter & 0xFF)]
    }

    struct Decrypted { let counter: Int; let valid: Bool; let plain: [UInt8] }

    func decryptFrame(_ wire: [UInt8]) throws -> Decrypted {
        try requireSession()
        let counter = (Int(wire[wire.count - 2]) << 8) | Int(wire[wire.count - 1])
        let body = try counterXor(counter: counter, body: Array(wire[3..<(wire.count - 6)]))
        let plain = Array(wire.prefix(3)) + body
        let expected = try mac(counter: counter, plain: plain)
        var valid = true
        for i in 0..<4 { valid = valid && expected[i] == wire[wire.count - 6 + i] }
        return Decrypted(counter: counter, valid: valid, plain: plain)
    }

    private func requireSession() throws {
        if sessionKey == nil || authParameter == nil {
            throw NSError(domain: "Encryption2", code: 3, userInfo: [NSLocalizedDescriptionKey: "会话尚未建立"])
        }
    }

    private func nonce(counter: Int) -> [UInt8] {
        var n = [UInt8](repeating: 0, count: 13)
        n[2] = UInt8((counter >> 8) & 0xFF)
        n[3] = UInt8(counter & 0xFF)
        for i in 0..<8 { n[4 + i] = authParameter![i] }
        return n
    }

    private func counterXor(counter: Int, body: [UInt8]) throws -> [UInt8] {
        let n = nonce(counter: counter)
        var out = [UInt8](repeating: 0, count: body.count)
        var blockIndex = 1
        var offset = 0
        while offset < body.count {
            var block = [UInt8](repeating: 0, count: 16)
            block[0] = 1
            for i in 0..<13 { block[1 + i] = n[i] }
            block[15] = UInt8(blockIndex & 0xFF)
            let mask = try aesEcb(key: sessionKey!, block: block)
            let count = min(16, body.count - offset)
            for i in 0..<count { out[offset + i] = body[offset + i] ^ mask[i] }
            offset += 16
            blockIndex += 1
        }
        return out
    }

    private func mac(counter: Int, plain: [UInt8]) throws -> [UInt8] {
        let n = nonce(counter: counter)
        var block = [UInt8](repeating: 0, count: 16)
        block[0] = 0x59
        for i in 0..<13 { block[1 + i] = n[i] }
        block[15] = UInt8((plain.count - 3) & 0xFF)
        var state = try aesEcb(key: sessionKey!, block: block)
        var header = [UInt8](repeating: 0, count: 16)
        for i in 0..<3 { header[i] = plain[i] }
        state = try aesEcb(key: sessionKey!, block: xor(state, header))
        var off = 3
        while off < plain.count {
            var bodyBlock = [UInt8](repeating: 0, count: 16)
            let len = min(16, plain.count - off)
            for i in 0..<len { bodyBlock[i] = plain[off + i] }
            state = try aesEcb(key: sessionKey!, block: xor(state, bodyBlock))
            off += 16
        }
        block = [UInt8](repeating: 0, count: 16)
        block[0] = 1
        for i in 0..<13 { block[1 + i] = n[i] }
        block[15] = 0
        let mask = try aesEcb(key: sessionKey!, block: block)
        return [state[0] ^ mask[0], state[1] ^ mask[1], state[2] ^ mask[2], state[3] ^ mask[3]]
    }

    private func xor(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        zip(a, b).map { $0 ^ $1 }
    }

    private func sha1(_ data: [UInt8]) -> [UInt8] {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        var input = data
        input.withUnsafeMutableBytes { p in
            _ = CC_SHA1(p.baseAddress, CC_LONG(data.count), &digest)
        }
        return digest
    }

    private func aesEcb(key: [UInt8], block: [UInt8]) throws -> [UInt8] {
        var keyBytes = key
        var out = [UInt8](repeating: 0, count: 16)
        let status = keyBytes.withUnsafeMutableBytes { keyPtr in
            var blockCopy = block
            return blockCopy.withUnsafeMutableBytes { blockPtr in
                CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionECBMode),
                        keyPtr.baseAddress, kCCKeySizeAES128, nil,
                        blockPtr.baseAddress, 16,
                        &out, 16, nil)
            }
        }
        guard status == kCCSuccess else {
            throw NSError(domain: "Encryption2", code: 4, userInfo: [NSLocalizedDescriptionKey: "AES 加密失败"])
        }
        return out
    }

    static func randomBytes(_ count: Int) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: count)
        _ = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        return bytes
    }
}
