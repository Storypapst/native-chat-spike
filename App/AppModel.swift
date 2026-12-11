import Foundation
import MatrixRustSDK
import Security

/// App state: login, Matrix client, sync, recovery, logout.
@MainActor
final class AppModel: ObservableObject {
    enum Phase: Equatable { case loggedOut, working(String), ready }

    @Published var phase: Phase = .loggedOut
    @Published var error: String?
    @Published var recoveryStatus: String = "not run"
    @Published var verificationState: String = "unknown"
    @Published var syncState: String = "idle"
    @Published var rooms: [RoomRow] = []

    private(set) var client: Client?
    private var syncService: SyncService?
    private var roomListService: RoomListService?
    private var roomListResult: RoomListEntriesWithDynamicAdaptersResult?
    private var handles: [TaskHandle] = []
    private var roomObjects: [Room] = []
    private var renewing = false

    struct RoomRow: Identifiable, Hashable { let id: String; let name: String }

    // MARK: Startup

    /// Restores an existing session on launch, if any.
    func restoreOnLaunch() async {
        guard var creds = AuthService.storedMatrixCredentials() else { return }
        await run("Restoring session") {
            if let expiresAt = creds.expiresAt, expiresAt < Date().addingTimeInterval(120) {
                creds = try await AuthService.renewMatrixToken()
            }
            try await self.start(with: creds)
        }
    }

    func login(username: String, password: String) async {
        error = nil
        await run("Keycloak login") {
            try await AuthService.login(username: username, password: password)
            self.phase = .working("Matrix token")
            let creds = try await AuthService.matrixToken()
            try await self.start(with: creds)
            self.phase = .working("Password recovery")
            await self.recover(password: password, creds: creds)
        }
    }

    private func run(_ label: String, _ body: @escaping () async throws -> Void) async {
        phase = .working(label)
        do {
            try await body()
            phase = .ready
        } catch {
            self.error = error.localizedDescription
            phase = client == nil ? .loggedOut : .ready
        }
    }

    // MARK: Client

    private static var storeURL: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("matrix-session", isDirectory: true)
    }

    /// Random passphrase for the encrypted SQLite stores (crypto store included), Keychain only.
    /// Fails closed: no store without a random, persisted passphrase.
    private static func storePassphrase() throws -> String {
        struct StoreKeyError: LocalizedError { var errorDescription: String? { "Store passphrase unavailable (random or Keychain failure)" } }
        if let existing = Keychain.get(.matrixStorePassphrase) { return existing }
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { throw StoreKeyError() }
        let passphrase = Data(bytes).base64EncodedString()
        guard Keychain.set(passphrase, for: .matrixStorePassphrase),
              Keychain.get(.matrixStorePassphrase) == passphrase else { throw StoreKeyError() }
        return passphrase
    }

    /// Keeps the session store out of backups and encrypted at rest by iOS.
    private static func protectStore() throws {
        var url = storeURL
        try FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication], ofItemAtPath: url.path)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try url.setResourceValues(values)
    }

    #if DEBUG
    /// Debug-only test hook: start from Keycloak tokens handed in by a test runner
    /// (launch environment). No password, so password recovery cannot run.
    func loginWithKeycloakTokens(access: String, refresh: String) async {
        Keychain.set(access, for: .keycloakAccessToken)
        Keychain.set(refresh, for: .keycloakRefreshToken)
        await run("Matrix token") {
            let creds = try await AuthService.matrixToken()
            try await self.start(with: creds)
            self.recoveryStatus = "not run: started from tokens, no password available"
        }
    }
    #endif

    private func start(with creds: MatrixCredentials) async throws {
        await stopClient()
        try FileManager.default.createDirectory(at: Self.storeURL, withIntermediateDirectories: true)
        try Self.protectStore()
        // One store per Matrix user: a crypto store must never be shared between accounts.
        let userStore = Self.storeURL.appendingPathComponent(PasswordRecovery.pathEncode(creds.userId), isDirectory: true)
        try FileManager.default.createDirectory(at: userStore, withIntermediateDirectories: true)
        let path = userStore.path
        let client = try await ClientBuilder()
            .homeserverUrl(url: creds.homeserverUrl)
            .sqliteStore(config: SqliteStoreBuilder(dataPath: path, cachePath: path)
                .passphrase(passphrase: try Self.storePassphrase()))
            .slidingSyncVersionBuilder(versionBuilder: .unstable)
            .autoEnableBackups(autoEnableBackups: CryptoGuard.autoEnableBackups)
            .autoEnableCrossSigning(autoEnableCrossSigning: CryptoGuard.autoEnableCrossSigning)
            .build()
        try await client.restoreSession(session: Session(
            accessToken: creds.accessToken, refreshToken: nil, userId: creds.userId,
            deviceId: creds.deviceId, homeserverUrl: creds.homeserverUrl, oauthData: nil,
            slidingSyncVersion: .unstable))
        guard try client.deviceId() == creds.deviceId else {
            throw AuthError.deviceMismatch(requested: creds.deviceId, received: (try? client.deviceId()) ?? "?")
        }
        self.client = client
        await setDeviceDisplayName(creds)
        if let handle = try client.setDelegate(delegate: AuthErrorDelegate { [weak self] in
            Task { @MainActor in await self?.renewToken() }
        }) { handles.append(handle) }

        let encryption = client.encryption()
        verificationState = "\(encryption.verificationState())"
        handles.append(encryption.verificationStateListener(listener: VerificationListener { state in
            Task { @MainActor [weak self] in self?.verificationState = "\(state)" }
        }))

        let sync = try await client.syncService().finish()
        handles.append(sync.state(listener: SyncStateListener { state in
            Task { @MainActor [weak self] in self?.syncState = "\(state)" }
        }))
        syncService = sync
        await sync.start()
        try await observeRooms(sync.roomListService())
        scheduleExpiryRenewal(creds)
    }

    /// Names this device "Spike iOS" in the device list (PUT /devices/{id}, not crypto, not account data).
    private func setDeviceDisplayName(_ creds: MatrixCredentials) async {
        let url = URL(string: creds.homeserverUrl + "/_matrix/client/v3/devices/" + PasswordRecovery.pathEncode(creds.deviceId))!
        var get = URLRequest(url: url)
        get.setValue("Bearer \(creds.accessToken)", forHTTPHeaderField: "Authorization")
        if let (data, _) = try? await URLSession.shared.data(for: get),
           let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           json["display_name"] as? String == Config.deviceDisplayName { return }
        var put = get
        put.httpMethod = "PUT"
        put.setValue("application/json", forHTTPHeaderField: "Content-Type")
        put.httpBody = try? JSONSerialization.data(withJSONObject: ["display_name": Config.deviceDisplayName])
        _ = try? await URLSession.shared.data(for: put)
    }

    private func stopClient() async {
        handles.forEach { $0.cancel() }
        handles = []
        roomListResult = nil
        roomObjects = []
        await syncService?.stop()
        syncService = nil
        roomListService = nil
        client = nil
    }

    /// M_UNKNOWN_TOKEN or expiry: new Keycloak token, new Matrix token for the SAME device, rebuild.
    func renewToken() async {
        guard !renewing, client != nil else { return }
        renewing = true
        defer { renewing = false }
        await run("Renewing token") {
            let creds = try await AuthService.renewMatrixToken()
            try await self.start(with: creds)
        }
    }

    private func scheduleExpiryRenewal(_ creds: MatrixCredentials) {
        guard let expiresAt = creds.expiresAt else { return }
        let delay = max(5, expiresAt.timeIntervalSinceNow - 120)
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
            guard let self, AuthService.storedMatrixCredentials() == creds else { return }
            await self.renewToken()
        }
    }

    // MARK: Recovery (read-only)

    private func recover(password: String, creds: MatrixCredentials) async {
        guard let client else { return }
        let encryption = client.encryption()
        await encryption.waitForE2eeInitializationTasks()
        if encryption.verificationState() == .verified {
            recoveryStatus = "skipped: device already verified"
            return
        }
        let port = PasswordRecovery(homeserver: creds.homeserverUrl, accessToken: creds.accessToken,
                                    userId: creds.userId)
        do {
            recoveryStatus = "reading password-sealed recovery key"
            let recoveryKey = try await port.recoveryKey(password: password)
            recoveryStatus = "5f SDK recover"
            do {
                try await encryption.recover(recoveryKey: recoveryKey)
            } catch {
                throw PasswordRecovery.Failure(step: "5f SDK recover", detail: "\(error)")
            }
            verificationState = "\(encryption.verificationState())"
            recoveryStatus = "recovered; verification state: \(verificationState)"
        } catch {
            recoveryStatus = error.localizedDescription
            self.error = error.localizedDescription
        }
    }

    // MARK: Rooms

    private func observeRooms(_ service: RoomListService) async throws {
        roomListService = service
        let list = try await service.allRooms()
        let result = list.entriesWithDynamicAdapters(pageSize: 200, listener: RoomEntriesListener { updates in
            Task { @MainActor [weak self] in self?.apply(updates) }
        })
        _ = result.controller().setFilter(kind: .all(filters: []))
        handles.append(result.entriesStream())
        roomListResult = result
    }

    private func apply(_ updates: [RoomListEntriesUpdate]) {
        for update in updates {
            switch update {
            case let .append(values): roomObjects.append(contentsOf: values)
            case .clear: roomObjects.removeAll()
            case let .pushFront(value): roomObjects.insert(value, at: 0)
            case let .pushBack(value): roomObjects.append(value)
            case .popFront: if !roomObjects.isEmpty { roomObjects.removeFirst() }
            case .popBack: if !roomObjects.isEmpty { roomObjects.removeLast() }
            case let .insert(index, value): roomObjects.insert(value, at: Int(index))
            case let .set(index, value): roomObjects[Int(index)] = value
            case let .remove(index): roomObjects.remove(at: Int(index))
            case let .truncate(length): roomObjects.removeSubrange(Int(length)...)
            case let .reset(values): roomObjects = values
            }
        }
        rooms = roomObjects.map { RoomRow(id: $0.id(), name: $0.displayName() ?? $0.id()) }
    }

    func room(id: String) -> Room? { roomObjects.first { $0.id() == id } }

    // MARK: Logout

    /// Matrix logout (removes the device), then wipes the Keychain and the session store.
    func logout() async {
        phase = .working("Logging out")
        var logoutError: String?
        do { try await client?.logout() } catch { logoutError = "Matrix logout: \(error)" }
        await stopClient()
        Keychain.wipe()
        try? FileManager.default.removeItem(at: Self.storeURL)
        rooms = []; roomObjects = []
        recoveryStatus = "not run"; verificationState = "unknown"; syncState = "idle"
        error = logoutError
        phase = .loggedOut
    }
}

// MARK: SDK listener adapters

final class AuthErrorDelegate: ClientDelegate, @unchecked Sendable {
    let onError: () -> Void
    init(_ onError: @escaping () -> Void) { self.onError = onError }
    func didReceiveAuthError(isSoftLogout: Bool) { onError() }
    func onBackgroundTaskErrorReport(taskName: String, error: BackgroundTaskFailureReason) {}
}

final class VerificationListener: VerificationStateListener, @unchecked Sendable {
    let handler: (VerificationState) -> Void
    init(_ handler: @escaping (VerificationState) -> Void) { self.handler = handler }
    func onUpdate(status: VerificationState) { handler(status) }
}

final class SyncStateListener: SyncServiceStateObserver, @unchecked Sendable {
    let handler: (SyncServiceState) -> Void
    init(_ handler: @escaping (SyncServiceState) -> Void) { self.handler = handler }
    func onUpdate(state: SyncServiceState) { handler(state) }
}

final class RoomEntriesListener: RoomListEntriesListener, @unchecked Sendable {
    let handler: ([RoomListEntriesUpdate]) -> Void
    init(_ handler: @escaping ([RoomListEntriesUpdate]) -> Void) { self.handler = handler }
    func onUpdate(roomEntriesUpdate: [RoomListEntriesUpdate]) { handler(roomEntriesUpdate) }
}
