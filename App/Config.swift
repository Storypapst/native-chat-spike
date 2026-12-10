import Foundation

/// All environment configuration of the spike. No secrets, no test credentials.
enum Config {
    /// ORISO environment (Dev).
    static let origin = URL(string: "https://dev.oriso.org")!
    /// Keycloak realm used by ORISO.
    static let realm = "online-beratung"
    /// Keycloak public client used by the web app.
    static let keycloakClientId = "app"
    /// Matrix homeserver. The web app takes this from its runtime config
    /// (REACT_APP_MATRIX_HOMESERVER_URL), not from the /me/token response.
    static let homeserverURL = "https://dev.oriso.org"
    /// Shown in the user's device list.
    static let deviceDisplayName = "Spike iOS"
    /// Prefix of the Matrix device ID generated once per install.
    static let deviceIdPrefix = "SPIKEIOS"
    /// Total PBKDF2 iterations one password-recovery attempt may spend.
    static let maxPBKDF2IterationsPerAttempt = 1_000_000

    static var tokenURL: URL {
        origin.appendingPathComponent("auth/realms/\(realm)/protocol/openid-connect/token")
    }
    static var matrixTokenURL: URL {
        origin.appendingPathComponent("service/matrix/me/token")
    }
}
