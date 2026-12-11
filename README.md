# native-chat-spike

Private experiment, not distributed.

Question: can a native SwiftUI app using matrix-rust-sdk read and write the same
end-to-end-encrypted chat history as the ORISO web app (Dev or PreDev)?

## Run

1. `brew install xcodegen` (only needed after changing `project.yml`; run `xcodegen generate`).
2. Open `NativeChatSpike.xcodeproj`, pick the scheme `NativeChatSpike` and an iOS 17+ simulator, then press Run.
3. Pick Dev or PreDev on the login screen and log in.

Tests: `xcodebuild test -project NativeChatSpike.xcodeproj -scheme NativeChatSpike -destination 'platform=iOS Simulator,name=iPhone 17'`

## Pieces

- `App/Config.swift`: origin, realm and limits. No secrets.
- `App/AuthService.swift`: Keycloak password grant and refresh, ORISO `/service/matrix/me/token` with a per-install device ID.
- `App/PasswordRecovery.swift`: read-only port of ORISO-Frontend `matrixPasswordRecoveryService.ts`.
- `App/SecretStorageCrypto.swift`: PBKDF2-SHA512 plus Matrix secret storage (HKDF, AES-CTR, HMAC).
- `App/CryptoGuard.swift`: what this app must never do to key backup, secret storage and cross-signing.
- SDK: `element-hq/matrix-rust-components-swift`, exact version 26.12.08.

## License

AGPL-3.0, see LICENSE.
