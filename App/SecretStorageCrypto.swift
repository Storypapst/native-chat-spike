import CommonCrypto
import CryptoKit
import Foundation

/// Matrix secret storage primitives (spec: m.secret_storage.v1.aes-hmac-sha2).
/// Pure functions, no network, unit tested.
enum SecretStorageCrypto {
    enum Failure: Error, Equatable {
        case pbkdf2(Int32)
        case aes(Int32)
        case badBase64
        case macMismatch
    }

    /// One encrypted item: { iv, ciphertext, mac }, all base64.
    struct EncryptedItem: Equatable {
        var iv: String
        var ciphertext: String
        var mac: String
    }

    // MARK: Key derivation

    /// PBKDF2-HMAC-SHA512 over UTF-8 password and UTF-8 salt.
    static func pbkdf2SHA512(password: String, salt: String, iterations: Int, length: Int = 32) throws -> Data {
        let pw = Array(password.utf8)
        let saltBytes = Array(salt.utf8)
        var out = [UInt8](repeating: 0, count: length)
        let status = pw.withUnsafeBufferPointer { pwBuf in
            CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2),
                                 pwBuf.baseAddress.map { UnsafeRawPointer($0).assumingMemoryBound(to: CChar.self) },
                                 pw.count, saltBytes, saltBytes.count,
                                 CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512),
                                 UInt32(iterations), &out, length)
        }
        guard status == kCCSuccess else { throw Failure.pbkdf2(status) }
        return Data(out)
    }

    /// HKDF-SHA256(key, salt = 32 zero bytes, info = secret name) -> (AES key, HMAC key).
    static func deriveKeys(key: Data, name: String) -> (aes: Data, mac: Data) {
        let okm = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: key),
                                         salt: Data(count: 32), info: Data(name.utf8),
                                         outputByteCount: 64)
        let bytes = okm.withUnsafeBytes { Data($0) }
        return (bytes.prefix(32), bytes.suffix(32))
    }

    // MARK: Encrypt / decrypt

    static func aesCTR(key: Data, iv: Data, input: Data) throws -> Data {
        var cryptor: CCCryptorRef?
        var status = key.withUnsafeBytes { k in
            iv.withUnsafeBytes { i in
                CCCryptorCreateWithMode(CCOperation(kCCEncrypt), CCMode(kCCModeCTR),
                                        CCAlgorithm(kCCAlgorithmAES), CCPadding(ccNoPadding),
                                        i.baseAddress, k.baseAddress, k.count, nil, 0, 0,
                                        CCModeOptions(kCCModeOptionCTR_BE), &cryptor)
            }
        }
        guard status == kCCSuccess, let cryptor else { throw Failure.aes(status) }
        defer { CCCryptorRelease(cryptor) }
        var out = [UInt8](repeating: 0, count: input.count)
        var moved = 0
        status = input.withUnsafeBytes { inp in
            CCCryptorUpdate(cryptor, inp.baseAddress, input.count, &out, out.count, &moved)
        }
        guard status == kCCSuccess else { throw Failure.aes(status) }
        return Data(out.prefix(moved))
    }

    /// Encrypts per spec. A given `iv` is used as is (key check); a generated
    /// one has bit 63 cleared as the spec requires.
    static func encrypt(_ plaintext: Data, key: Data, name: String, iv: Data? = nil) throws -> EncryptedItem {
        var ivBytes: Data
        if let iv { ivBytes = iv } else {
            ivBytes = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
            ivBytes[8] &= 0x7f
        }
        let keys = deriveKeys(key: key, name: name)
        let ciphertext = try aesCTR(key: keys.aes, iv: ivBytes, input: plaintext)
        let mac = Data(HMAC<SHA256>.authenticationCode(for: ciphertext, using: SymmetricKey(data: keys.mac)))
        return EncryptedItem(iv: ivBytes.base64EncodedString(),
                             ciphertext: ciphertext.base64EncodedString(),
                             mac: mac.base64EncodedString())
    }

    /// Verifies the MAC first, then decrypts.
    static func decrypt(_ item: EncryptedItem, key: Data, name: String) throws -> Data {
        guard let iv = decodeBase64(item.iv), let ciphertext = decodeBase64(item.ciphertext),
              let mac = decodeBase64(item.mac) else { throw Failure.badBase64 }
        let keys = deriveKeys(key: key, name: name)
        guard HMAC<SHA256>.isValidAuthenticationCode(mac, authenticating: ciphertext,
                                                     using: SymmetricKey(data: keys.mac)) else {
            throw Failure.macMismatch
        }
        return try aesCTR(key: keys.aes, iv: iv, input: ciphertext)
    }

    /// Key check from the key description: encrypt 32 zero bytes with name ""
    /// and the description's iv; the MAC must equal the description's mac.
    static func checkKey(_ key: Data, iv: String, mac: String) -> Bool {
        guard let ivData = decodeBase64(iv), ivData.count == 16, let expected = decodeBase64(mac),
              let item = try? encrypt(Data(count: 32), key: key, name: "", iv: ivData),
              let actual = decodeBase64(item.mac), actual.count == expected.count else { return false }
        // Constant-time comparison.
        return zip(actual, expected).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
    }

    /// Unpadded or padded standard base64.
    static func decodeBase64(_ s: String) -> Data? {
        var t = s.trimmingCharacters(in: CharacterSet(charactersIn: "="))
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t)
    }
}
