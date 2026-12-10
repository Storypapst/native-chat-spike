import XCTest
@testable import NativeChatSpike

/// Fixtures were generated independently with Python's hashlib and the
/// `cryptography` package (HKDF-SHA256, AES-256-CTR, HMAC-SHA256) per the
/// Matrix spec for m.secret_storage.v1.aes-hmac-sha2. All values are synthetic.
final class SecretStorageCryptoTests: XCTestCase {
    private func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

    // MARK: PBKDF2-HMAC-SHA512 (published test vectors, 64-byte output)

    func testPBKDF2SHA512Vectors() throws {
        let vectors: [(String, String, Int, String)] = [
            ("password", "salt", 1, "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce"),
            ("password", "salt", 2, "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53cf76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e"),
            ("password", "salt", 4096, "d197b1b33db0143e018b12f3d1d1479e6cdebdcc97c5c0f87f6902e072f457b5143f30602641b3d55cd335988cb36b84376060ecd532e039b742a239434af2d5"),
            ("passwordPASSWORDpassword", "saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, "8c0511f4c6e597c6ac6315d8f0362e225f3c501495ba23b868c005174dc4ee71115b59f9e60cd9532fa33e0f75aefe30225c583a186cd82bd4daea9724a3d3b8"),
        ]
        for (password, salt, iterations, expected) in vectors {
            let out = try SecretStorageCrypto.pbkdf2SHA512(password: password, salt: salt, iterations: iterations, length: 64)
            XCTAssertEqual(hex(out), expected, "c=\(iterations)")
        }
    }

    func testPBKDF2Default32Bytes() throws {
        let key = try SecretStorageCrypto.pbkdf2SHA512(password: "correct horse battery staple", salt: "fixture-salt", iterations: 10)
        XCTAssertEqual(hex(key), "55fd1528ed9e8c9c16f7d2c54a10a5ad5a4879caa2239e744fb970e6ee5b7e21")
    }

    // MARK: Key check

    private let fixtureKey = Data(hexString: "55fd1528ed9e8c9c16f7d2c54a10a5ad5a4879caa2239e744fb970e6ee5b7e21")
    private let checkIV = "AAECAwQFBgcICQoLDA0ODw=="
    private let checkMAC = "tmCdDKR2eiwSKCDTOkhj9DkErZVEA/9W2lYQjdnwgu4="

    func testKeyCheckAcceptsRightKey() {
        XCTAssertTrue(SecretStorageCrypto.checkKey(fixtureKey, iv: checkIV, mac: checkMAC))
        // Unpadded base64 as written by some clients.
        XCTAssertTrue(SecretStorageCrypto.checkKey(fixtureKey, iv: "AAECAwQFBgcICQoLDA0ODw",
                                                   mac: "tmCdDKR2eiwSKCDTOkhj9DkErZVEA/9W2lYQjdnwgu4"))
    }

    func testKeyCheckRejectsWrongKey() throws {
        let wrong = try SecretStorageCrypto.pbkdf2SHA512(password: "wrong", salt: "fixture-salt", iterations: 10)
        XCTAssertFalse(SecretStorageCrypto.checkKey(wrong, iv: checkIV, mac: checkMAC))
        XCTAssertFalse(SecretStorageCrypto.checkKey(fixtureKey, iv: checkIV, mac: "AAAA"))
    }

    // MARK: Decrypt an independently produced secret

    func testDecryptsFixtureSecret() throws {
        let item = SecretStorageCrypto.EncryptedItem(
            iv: "oKGio6SlpqcoqaqrrK2urw==",
            ciphertext: "f4qHcqJoV3EbtqaN+mf0lV4cg4Bggfvm+dGWKZybGw405a7GUXKEPb7lJFanD35Shg0T08f7lGrG6AqW1fAvWPZupxAGFFtcL9+zXsohwONm3KnP1RE=",
            mac: "lkiM0UG9dqhqnCiMYnEygDmqsYv/f+hP27YQUqtz6II=")
        let plain = try SecretStorageCrypto.decrypt(item, key: fixtureKey,
                                                    name: "org.oriso.password_recovery_candidate.v1.FIXTUREKEY")
        XCTAssertEqual(String(data: plain, encoding: .utf8),
                       #"{"schemaVersion":1,"matrixUserId":"@fixture:example.org","recoveryKey":"EsTc fixture"}"#)
    }

    func testWrongNameFailsMAC() {
        let item = SecretStorageCrypto.EncryptedItem(
            iv: "oKGio6SlpqcoqaqrrK2urw==",
            ciphertext: "f4qHcqJoV3EbtqaN+mf0lV4cg4Bggfvm+dGWKZybGw405a7GUXKEPb7lJFanD35Shg0T08f7lGrG6AqW1fAvWPZupxAGFFtcL9+zXsohwONm3KnP1RE=",
            mac: "lkiM0UG9dqhqnCiMYnEygDmqsYv/f+hP27YQUqtz6II=")
        XCTAssertThrowsError(try SecretStorageCrypto.decrypt(item, key: fixtureKey, name: "org.oriso.password_recovery.v1")) {
            XCTAssertEqual($0 as? SecretStorageCrypto.Failure, .macMismatch)
        }
    }

    // MARK: Round trip and tamper detection

    func testEncryptDecryptRoundTrip() throws {
        let key = Data((0..<32).map { UInt8($0) })
        let secret = Data("a recovery key payload".utf8)
        let item = try SecretStorageCrypto.encrypt(secret, key: key, name: "org.example.secret")
        XCTAssertEqual(SecretStorageCrypto.decodeBase64(item.iv)![8] & 0x80, 0, "bit 63 of a generated iv must be clear")
        XCTAssertEqual(try SecretStorageCrypto.decrypt(item, key: key, name: "org.example.secret"), secret)

        var tampered = item
        var ct = SecretStorageCrypto.decodeBase64(item.ciphertext)!
        ct[0] ^= 1
        tampered.ciphertext = ct.base64EncodedString()
        XCTAssertThrowsError(try SecretStorageCrypto.decrypt(tampered, key: key, name: "org.example.secret"))
    }

    func testFormEncoding() {
        XCTAssertEqual(AuthService.formEncode([("username", "a b+c&d=é"), ("client_id", "app")]),
                       "username=a+b%2Bc%26d%3D%C3%A9&client_id=app")
    }
}

private extension Data {
    init(hexString: String) {
        var bytes = [UInt8]()
        var index = hexString.startIndex
        while index < hexString.endIndex {
            let next = hexString.index(index, offsetBy: 2)
            bytes.append(UInt8(hexString[index..<next], radix: 16)!)
            index = next
        }
        self.init(bytes)
    }
}
