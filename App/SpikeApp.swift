import MatrixRustSDK
import SwiftUI

@main
struct SpikeApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .task {
                    await model.restoreOnLaunch()
                    #if DEBUG
                    // Test hook for automated runs; values come only from the launch environment.
                    let env = ProcessInfo.processInfo.environment
                    if env["SPIKE_LOGOUT"] == "1", model.phase != .loggedOut {
                        await model.logout()
                    }
                    if model.phase == .loggedOut {
                        if let user = env["SPIKE_USERNAME"], let password = env["SPIKE_PASSWORD"] {
                            await model.login(username: user, password: password)
                        } else if let access = env["SPIKE_KC_ACCESS"], let refresh = env["SPIKE_KC_REFRESH"] {
                            await model.loginWithKeycloakTokens(access: access, refresh: refresh)
                        }
                    }
                    #endif
                }
        }
    }
}

struct RootView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        switch model.phase {
        case .loggedOut: LoginView()
        case let .working(step): ProgressView(step).padding()
        case .ready: RoomListView()
        }
    }
}

struct LoginView: View {
    @EnvironmentObject var model: AppModel
    @State private var username = ""
    @State private var password = ""
    @State private var environment = Config.environment

    var body: some View {
        NavigationStack {
            Form {
                Picker("Environment", selection: $environment) {
                    ForEach(Config.Environment.allCases) { Text($0.label).tag($0) }
                }
                .pickerStyle(.segmented)
                .onChange(of: environment) { Config.environment = environment }
                Section("ORISO \(environment.label)") {
                    TextField("Username", text: $username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .textContentType(.username)
                    SecureField("Password", text: $password)
                        .textContentType(.password)
                }
                Button("Log in") {
                    let (u, p) = (username, password)
                    password = ""
                    Task { await model.login(username: u, password: p) }
                }
                .disabled(username.isEmpty || password.isEmpty)
                if let error = model.error {
                    Text(error).foregroundStyle(.red).font(.footnote)
                }
            }
            .navigationTitle("Spike iOS")
        }
    }
}

struct RoomListView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        NavigationStack {
            List {
                Section {
                    LabeledContent("Verification", value: model.verificationState)
                    Text("Recovery: \(model.recoveryStatus)").font(.footnote)
                    if let error = model.error {
                        Text(error).foregroundStyle(.red).font(.footnote)
                    }
                }
                Section("Rooms (\(model.rooms.count))") {
                    ForEach(model.rooms) { room in
                        NavigationLink(room.name, value: room)
                    }
                }
            }
            .navigationTitle("Chats")
            .navigationDestination(for: AppModel.RoomRow.self) { row in
                if let room = model.room(id: row.id) {
                    TimelineView(room: room, title: row.name)
                } else {
                    Text("Room not loaded")
                }
            }
            .toolbar {
                NavigationLink("Settings") { SettingsView() }
            }
        }
    }
}

struct TimelineView: View {
    let room: Room
    let title: String
    @StateObject private var timeline = TimelineModel()
    @State private var draft = ""

    var body: some View {
        VStack(spacing: 0) {
            ScrollViewReader { proxy in
                List(timeline.rows) { row in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(row.sender).font(.caption).foregroundStyle(.secondary)
                        Text(row.text)
                            .foregroundStyle(row.isUTD ? .red : .primary)
                            .italic(row.isUTD)
                    }
                    .id(row.id)
                }
                .listStyle(.plain)
                .onChange(of: timeline.rows.count) {
                    if let last = timeline.rows.last { proxy.scrollTo(last.id, anchor: .bottom) }
                }
            }
            if let error = timeline.error {
                Text(error).foregroundStyle(.red).font(.footnote).padding(.horizontal)
            }
            HStack {
                TextField("Message", text: $draft).textFieldStyle(.roundedBorder)
                Button("Send") {
                    let text = draft
                    draft = ""
                    Task { await timeline.send(text) }
                }
                .disabled(draft.isEmpty)
            }
            .padding()
        }
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
        .task { await timeline.load(room: room) }
        .onDisappear { timeline.stop() }
    }
}

struct SettingsView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Form {
            Section("Session") {
                LabeledContent("User", value: (try? model.client?.userId()) ?? "-")
                LabeledContent("Device", value: (try? model.client?.deviceId()) ?? "-")
                LabeledContent("Verification", value: model.verificationState)
                LabeledContent("Sync", value: model.syncState)
                Text("Recovery: \(model.recoveryStatus)").font(.footnote)
            }
            Section {
                Button("Log out", role: .destructive) { Task { await model.logout() } }
            } footer: {
                Text("Matrix logout removes this device. Keychain and session store are wiped.")
            }
        }
        .navigationTitle("Settings")
    }
}
