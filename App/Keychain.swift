import Foundation
import Security

/// Minimal generic-password Keychain store, this device only.
enum Keychain {
    private static let service = "de.storypapst.nativechatspike"

    enum Key: String, CaseIterable {
        case keycloakAccessToken, keycloakRefreshToken
        case matrixDeviceId, matrixSession, matrixStorePassphrase
    }

    @discardableResult
    static func set(_ value: String?, for key: Key) -> Bool {
        let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                   kSecAttrService as String: service,
                                   kSecAttrAccount as String: key.rawValue]
        SecItemDelete(base as CFDictionary)
        guard let value else { return true }
        var add = base
        add[kSecValueData as String] = Data(value.utf8)
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }

    static func get(_ key: Key) -> String? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: service,
                                    kSecAttrAccount as String: key.rawValue,
                                    kSecReturnData as String: true,
                                    kSecMatchLimit as String: kSecMatchLimitOne]
        var out: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess,
              let data = out as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func wipe() {
        Key.allCases.forEach { set(nil, for: $0) }
    }
}
