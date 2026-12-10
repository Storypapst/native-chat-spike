import Foundation

/// READ-ONLY port of ORISO-Frontend src/services/matrixPasswordRecoveryService.ts
/// (branch dev: recoverWithPasswordBudget, candidateIds, unlockCandidate, unlock, readPayload).
///
/// It only reads account data over HTTP GET and returns the recovery key.
/// It never writes, retires or repairs anything (see CryptoGuard.swift).
struct PasswordRecovery {
    static let secretName = "org.oriso.password_recovery.v1"
    static let candidatePrefix = "org.oriso.password_recovery_candidate.v1."
    static let metadataType = "org.oriso.password_recovery_metadata.v1"
    static let aesAlgorithm = "m.secret_storage.v1.aes-hmac-sha2"

    struct Failure: LocalizedError {
        let step: String
        let detail: String
        var errorDescription: String? { "Recovery failed at step “\(step)”: \(detail)" }
    }

    let homeserver: String
    let accessToken: String
    let userId: String

    /// Separate session: nothing here touches the SDK's sync state.
    private let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 15
        config.httpCookieStorage = nil
        return URLSession(configuration: config)
    }()

    // MARK: Entry point

    /// Returns the recovery key sealed under `password`, or throws the failing step.
    func recoveryKey(password: String) async throws -> String {
        var budget = Config.maxPBKDF2IterationsPerAttempt

        let metadata = try await readMetadata()
        let ids = try await candidateIds()
        for id in ids {
            if let key = try await unlockCandidate(id: id, password: password, budget: &budget) {
                return key
            }
        }

        // Legacy envelope.
        guard let metadata else {
            throw Failure(step: "5e legacy metadata",
                          detail: ids.isEmpty ? "not enrolled: no candidates and no \(Self.metadataType)"
                                              : "no candidate (\(ids.count)) opens with this password; no legacy metadata")
        }
        let legacy = try await accountData(Self.secretName)
        guard let legacyEncrypted = legacy?["encrypted"] as? [String: Any], !legacyEncrypted.isEmpty else {
            throw Failure(step: "5e legacy envelope", detail: "no candidate opened and \(Self.secretName) is empty")
        }
        for id in [metadata.pending, metadata.passwordKeyId].compactMap({ $0 }) {
            guard let key = try await deriveCheckedKey(id: id, password: password, budget: &budget) else { continue }
            return try readPayload(encrypted: legacyEncrypted, id: id, key: key, name: Self.secretName,
                                   step: "5e legacy payload")
        }
        throw Failure(step: "5e legacy envelope", detail: "password opens neither a candidate nor the legacy envelope")
    }

    // MARK: Steps

    private struct Metadata { let passwordKeyId: String; let pending: String? }

    private func readMetadata() async throws -> Metadata? {
        guard let raw = try await accountData(Self.metadataType) else { return nil }
        guard raw["schemaVersion"] as? Int == 1,
              let passwordKeyId = raw["passwordKeyId"] as? String, !passwordKeyId.isEmpty else {
            throw Failure(step: "5e legacy metadata", detail: "malformed \(Self.metadataType)")
        }
        let pending = raw["pendingPasswordKeyId"]
        if pending != nil, (pending as? String)?.isEmpty ?? true {
            throw Failure(step: "5e legacy metadata", detail: "malformed pendingPasswordKeyId")
        }
        return Metadata(passwordKeyId: passwordKeyId, pending: pending as? String)
    }

    /// 5a: independent account-data inventory. Its next_batch is discarded.
    func candidateIds() async throws -> [String] {
        let filter = #"{"room":{"rooms":[]},"presence":{"types":[]},"account_data":{"types":["org.oriso.password_recovery_candidate.v1.*"]}}"#
        var components = URLComponents(string: homeserver + "/_matrix/client/v3/sync")!
        components.queryItems = [URLQueryItem(name: "timeout", value: "0"),
                                 URLQueryItem(name: "filter", value: filter)]
        // URLComponents leaves some JSON characters unescaped; encode strictly.
        components.percentEncodedQuery = components.percentEncodedQuery?
            .replacingOccurrences(of: "+", with: "%2B")
        let json = try await get(components.url!, step: "5a candidates (/sync)")
        guard let body = json, body["next_batch"] is String else {
            throw Failure(step: "5a candidates (/sync)", detail: "response without next_batch")
        }
        let events = (body["account_data"] as? [String: Any])?["events"] as? [[String: Any]] ?? []
        let ids = events.compactMap { event -> String? in
            guard let type = event["type"] as? String, type.hasPrefix(Self.candidatePrefix),
                  (event["content"] as? [String: Any])?["encrypted"] != nil else { return nil }
            return String(type.dropFirst(Self.candidatePrefix.count))
        }
        guard !ids.contains(where: \.isEmpty), ids.count <= 64 else {
            throw Failure(step: "5a candidates (/sync)", detail: "invalid candidate list (\(ids.count))")
        }
        var seen = Set<String>()
        return ids.filter { seen.insert($0).inserted }
    }

    /// 5b–5d for one candidate. nil = this password does not open it.
    private func unlockCandidate(id: String, password: String, budget: inout Int) async throws -> String? {
        let name = Self.candidatePrefix + id
        guard let evidence = try await accountData(name),
              let encrypted = evidence["encrypted"] as? [String: Any], encrypted[id] != nil else { return nil }
        guard let key = try await deriveCheckedKey(id: id, password: password, budget: &budget) else { return nil }
        return try readPayload(encrypted: encrypted, id: id, key: key, name: name, step: "5c/5d candidate \(id)")
    }

    /// 5b: read and validate the key description, derive, key check.
    private func deriveCheckedKey(id: String, password: String, budget: inout Int) async throws -> Data? {
        let step = "5b key \(id)"
        guard let info = try await accountData("m.secret_storage.key.\(id)") else {
            throw Failure(step: step, detail: "m.secret_storage.key.\(id) missing")
        }
        guard info["algorithm"] as? String == Self.aesAlgorithm,
              let pass = info["passphrase"] as? [String: Any],
              pass["algorithm"] as? String == "m.pbkdf2",
              let salt = pass["salt"] as? String,
              let iterations = pass["iterations"] as? Int, iterations >= 1,
              pass["bits"] == nil || pass["bits"] as? Int == 256,
              let iv = info["iv"] as? String, let mac = info["mac"] as? String else {
            throw Failure(step: step, detail: "unsupported key description")
        }
        guard iterations <= budget else {
            throw Failure(step: step, detail: "PBKDF2 budget exhausted (\(iterations) > \(budget) left of \(Config.maxPBKDF2IterationsPerAttempt))")
        }
        budget -= iterations
        let key = try SecretStorageCrypto.pbkdf2SHA512(password: password, salt: salt, iterations: iterations)
        return SecretStorageCrypto.checkKey(key, iv: iv, mac: mac) ? key : nil
    }

    /// 5c/5d: MAC check, decrypt, validate payload.
    private func readPayload(encrypted: [String: Any], id: String, key: Data, name: String, step: String) throws -> String {
        guard let item = encrypted[id] as? [String: Any],
              let iv = item["iv"] as? String, let ct = item["ciphertext"] as? String,
              let mac = item["mac"] as? String else {
            throw Failure(step: step, detail: "encrypted[\(id)] malformed")
        }
        let plaintext: Data
        do {
            plaintext = try SecretStorageCrypto.decrypt(.init(iv: iv, ciphertext: ct, mac: mac), key: key, name: name)
        } catch {
            throw Failure(step: step, detail: "decrypt: \(error)")
        }
        // Secret storage stores the JSON payload as a string.
        guard let payload = try? JSONSerialization.jsonObject(with: plaintext) as? [String: Any],
              payload["schemaVersion"] as? Int == 1,
              let recoveryKey = payload["recoveryKey"] as? String else {
            throw Failure(step: step, detail: "payload is not schemaVersion 1 with recoveryKey")
        }
        guard payload["matrixUserId"] as? String == userId else {
            throw Failure(step: step, detail: "payload belongs to another Matrix user")
        }
        return recoveryKey
    }

    // MARK: HTTP (GET only)

    private func accountData(_ type: String) async throws -> [String: Any]? {
        let url = URL(string: homeserver + "/_matrix/client/v3/user/\(Self.pathEncode(userId))/account_data/\(Self.pathEncode(type))")!
        return try await get(url, step: "read \(type)")
    }

    /// nil on 404 M_NOT_FOUND.
    private func get(_ url: URL, step: String) async throws -> [String: Any]? {
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        CryptoGuard.assertReadOnly(request)
        let (data, response) = try await session.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        if status == 404, json?["errcode"] as? String == "M_NOT_FOUND" { return nil }
        guard status == 200, let json else {
            throw Failure(step: step, detail: "HTTP \(status) \(json?["errcode"] as? String ?? "")")
        }
        return json
    }

    static func pathEncode(_ s: String) -> String {
        s.addingPercentEncoding(withAllowedCharacters: CharacterSet(charactersIn:
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")) ?? s
    }
}
