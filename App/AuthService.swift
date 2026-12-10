import Foundation

/// Matrix credentials returned by ORISO's /service/matrix/me/token.
struct MatrixCredentials: Codable, Equatable {
    var accessToken: String
    var userId: String
    var deviceId: String
    var homeserverUrl: String
    /// Absolute expiry derived from expiresInMs, if the server sent one.
    var expiresAt: Date?
}

enum AuthError: LocalizedError {
    case http(step: String, status: Int, body: String)
    case invalidResponse(step: String)
    case deviceMismatch(requested: String, received: String)
    case notLoggedIn

    var errorDescription: String? {
        switch self {
        case let .http(step, status, body): return "\(step): HTTP \(status) \(body.prefix(300))"
        case let .invalidResponse(step): return "\(step): unexpected response"
        case let .deviceMismatch(requested, received):
            return "Matrix token: server returned device \(received), requested \(requested). Aborted."
        case .notLoggedIn: return "Not logged in"
        }
    }
}

/// Keycloak password grant + ORISO Matrix token bootstrap.
/// Tokens live in the Keychain only and are never logged.
enum AuthService {
    private static let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        return URLSession(configuration: config)
    }()

    /// Device ID generated once per install and reused forever (until logout).
    static var deviceId: String {
        if let id = Keychain.get(.matrixDeviceId) { return id }
        let letters = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        let id = Config.deviceIdPrefix + String((0..<6).map { _ in letters.randomElement()! })
        Keychain.set(id, for: .matrixDeviceId)
        return id
    }

    // MARK: Keycloak

    static func login(username: String, password: String) async throws {
        try await tokenRequest(step: "Keycloak login", fields: [
            ("username", username), ("password", password),
            ("client_id", Config.keycloakClientId), ("grant_type", "password"),
        ])
    }

    static func refreshKeycloak() async throws {
        guard let refresh = Keychain.get(.keycloakRefreshToken) else { throw AuthError.notLoggedIn }
        try await tokenRequest(step: "Keycloak refresh", fields: [
            ("refresh_token", refresh), ("client_id", Config.keycloakClientId),
            ("grant_type", "refresh_token"),
        ])
    }

    private static func tokenRequest(step: String, fields: [(String, String)]) async throws {
        var request = URLRequest(url: Config.tokenURL)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(formEncode(fields).utf8)
        let (data, response) = try await session.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 200 else {
            throw AuthError.http(step: step, status: status, body: errorSummary(data))
        }
        struct Token: Decodable { let access_token: String; let refresh_token: String? }
        guard let token = try? JSONDecoder().decode(Token.self, from: data) else {
            throw AuthError.invalidResponse(step: step)
        }
        Keychain.set(token.access_token, for: .keycloakAccessToken)
        if let refresh = token.refresh_token { Keychain.set(refresh, for: .keycloakRefreshToken) }
    }

    /// application/x-www-form-urlencoded per the WHATWG URL spec.
    static func formEncode(_ fields: [(String, String)]) -> String {
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789*-._ ")
        func enc(_ s: String) -> String {
            (s.addingPercentEncoding(withAllowedCharacters: allowed) ?? "").replacingOccurrences(of: " ", with: "+")
        }
        return fields.map { "\(enc($0.0))=\(enc($0.1))" }.joined(separator: "&")
    }

    // MARK: Matrix token

    /// Requests a Matrix token for this install's device. Refreshes Keycloak once on 401.
    static func matrixToken() async throws -> MatrixCredentials {
        do {
            return try await matrixTokenOnce()
        } catch AuthError.http(_, let status, _) where status == 401 {
            try await refreshKeycloak()
            return try await matrixTokenOnce()
        }
    }

    /// Refreshes Keycloak first, then asks for a new Matrix token for the SAME device.
    static func renewMatrixToken() async throws -> MatrixCredentials {
        try await refreshKeycloak()
        return try await matrixTokenOnce()
    }

    private static func matrixTokenOnce() async throws -> MatrixCredentials {
        guard let bearer = Keychain.get(.keycloakAccessToken) else { throw AuthError.notLoggedIn }
        let requested = deviceId
        var components = URLComponents(url: Config.matrixTokenURL, resolvingAgainstBaseURL: false)!
        components.queryItems = [URLQueryItem(name: "deviceId", value: requested)]
        var request = URLRequest(url: components.url!)
        request.httpMethod = "GET"
        let csrf = randomAlphanumeric(18)
        request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        request.setValue(csrf, forHTTPHeaderField: "X-CSRF-TOKEN")
        request.setValue("CSRF-TOKEN=\(csrf)", forHTTPHeaderField: "Cookie")
        request.httpShouldHandleCookies = false
        let (data, response) = try await session.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 200 else {
            throw AuthError.http(step: "Matrix token", status: status, body: errorSummary(data))
        }
        struct Response: Decodable {
            let accessToken: String; let userId: String; let deviceId: String
            let homeserverUrl: String?; let expiresInMs: Double?
        }
        guard let r = try? JSONDecoder().decode(Response.self, from: data) else {
            throw AuthError.invalidResponse(step: "Matrix token")
        }
        guard r.deviceId == requested else {
            throw AuthError.deviceMismatch(requested: requested, received: r.deviceId)
        }
        let creds = MatrixCredentials(
            accessToken: r.accessToken, userId: r.userId, deviceId: r.deviceId,
            homeserverUrl: Config.homeserverURL,
            expiresAt: r.expiresInMs.map { Date().addingTimeInterval($0 / 1000) })
        Keychain.set(String(data: try JSONEncoder().encode(creds), encoding: .utf8), for: .matrixSession)
        return creds
    }

    static func storedMatrixCredentials() -> MatrixCredentials? {
        guard let json = Keychain.get(.matrixSession) else { return nil }
        return try? JSONDecoder().decode(MatrixCredentials.self, from: Data(json.utf8))
    }

    static func randomAlphanumeric(_ count: Int) -> String {
        let chars = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        var rng = SystemRandomNumberGenerator()
        return String((0..<count).map { _ in chars.randomElement(using: &rng)! })
    }

    /// Error bodies may echo request data; keep only an error code/description.
    private static func errorSummary(_ data: Data) -> String {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return "" }
        let parts = ["error", "error_description", "errcode", "message"].compactMap { obj[$0] as? String }
        return parts.joined(separator: " ")
    }
}
