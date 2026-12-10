import Foundation

/*
 READ-ONLY CRYPTO GUARD — hard rule for this spike.

 FORBIDDEN (never call, never add calls to):
   - Encryption.enableRecovery, enableBackups, resetRecoveryKey, resetIdentity,
     recoverAndReset, recoverAndFixBackup, disableRecovery,
     createDehydratedDevice, startDehydratedDevices, deleteDehydratedDevice,
     importSecretsBundle, and anything else that creates, enables, resets,
     bootstraps or replaces key backup, secret storage, recovery or
     cross-signing.
   - ClientBuilder.autoEnableBackups(true) / autoEnableCrossSigning(true).
   - Client.setAccountData for ANY type, in particular org.oriso.* and
     m.secret_storage.*: never write, retire or delete recovery candidates,
     the legacy envelope or its metadata.

 ALLOWED writes:
   - device keys upload (done by the SDK),
   - the SDK's own-device signature after Encryption.recover(recoveryKey:),
   - room key sharing, sending messages,
   - logout (removes this device).

 If recovery fails, the app shows the failing step and stops. It never repairs.
*/
enum CryptoGuard {
    /// The only HTTP methods the recovery port may use against the homeserver.
    static let allowedRecoveryMethods: Set<String> = ["GET"]

    /// Checks a request built by the recovery port before it is sent.
    static func assertReadOnly(_ request: URLRequest) {
        let method = request.httpMethod ?? "GET"
        precondition(allowedRecoveryMethods.contains(method),
                     "CryptoGuard: recovery port attempted \(method) \(request.url?.path ?? "")")
    }

    /// Builder flags the client must always use.
    static let autoEnableBackups = false
    static let autoEnableCrossSigning = false
}
