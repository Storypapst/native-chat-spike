import Foundation

/// All environment configuration of the spike. No secrets, no test credentials.
enum Config {
    /// ORISO environments the spike can talk to. Chosen on the login screen.
    enum Environment: String, CaseIterable, Identifiable {
        case predev = "https://predev.oriso.org"
        case dev = "https://dev.oriso.org"
        var id: String { rawValue }
        var label: String { self == .dev ? "Dev" : "PreDev" }
    }

    /// Selected environment, persisted so token renewal uses the same one.
    static var environment: Environment {
        get { Environment(rawValue: UserDefaults.standard.string(forKey: "environment") ?? "") ?? .predev }
        set { UserDefaults.standard.set(newValue.rawValue, forKey: "environment") }
    }

    /// ORISO origin of the selected environment.
    static var origin: URL { URL(string: environment.rawValue)! }
    /// Keycloak realm used by ORISO.
    static let realm = "online-beratung"
    /// Keycloak public client used by the web app.
    static let keycloakClientId = "app"
    /// Matrix homeserver. The web app takes this from its runtime config
    /// (REACT_APP_MATRIX_HOMESERVER_URL), not from the /me/token response.
    static var homeserverURL: String { environment.rawValue }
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
