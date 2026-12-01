import AppKit
import NexusTSCore
import SwiftUI
import UniformTypeIdentifiers

// MARK: - 1. Vault Overview Dashboard (Apple HIG Hero Cards, Favorites Grid & Interactive Shortcut Cheat Sheet)

public struct VaultOverviewDashboardView: View {
    @EnvironmentObject private var store: WorkspaceStore

    public init() {}

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                HStack(alignment: .center, spacing: 14) {
                    Image(nsImage: NSApp.applicationIconImage)
                        .resizable()
                        .interpolation(.high)
                        .frame(width: 48, height: 48)
                        .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))

                    VStack(alignment: .leading, spacing: 4) {
                        Text(store.document.name)
                            .font(.largeTitle.weight(.bold))
                        Text("Zero-Knowledge Argon2id + AES-256-GCM Vault • Revision \(store.document.revision)")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()

                    Button {
                        store.openLocalTerminal()
                    } label: {
                        Label(store.strings.localTerminal, systemImage: "apple.terminal")
                    }
                    .controlSize(.large)

                    Button {
                        store.presentNewConnectionSheet()
                    } label: {
                        Label(store.strings.newConnection, systemImage: "plus")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                }

                // Summary Metric Cards
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 185), spacing: 14)], spacing: 14) {
                    OverviewStatCard(
                        title: store.strings.connections,
                        value: "\(store.activeConnections.count)",
                        subtitle: store.strings.ovFoldersCount(store.activeFolders.count),
                        symbol: "server.rack",
                        tint: Color(nsColor: .systemBlue)
                    ) {
                        store.isQuickConnectPresented = true
                    }

                    OverviewStatCard(
                        title: store.strings.ovLiveSessions,
                        value: "\(store.paneTree.allTabs.count + store.detachedWindowTabs.count)",
                        subtitle: store.strings.ovDetachedWindows(store.detachedWindowTabs.count),
                        symbol: "macwindow.split.2x1",
                        tint: Color(nsColor: .systemGreen)
                    ) {
                        if !store.paneTree.allTabs.isEmpty {
                            store.selectSection(.sessions)
                        } else if !store.detachedWindowTabs.isEmpty {
                            NSApp.windows
                                .filter { $0.identifier?.rawValue.contains("detached") == true }
                                .forEach { $0.makeKeyAndOrderFront(nil) }
                        } else {
                            store.openLocalTerminal()
                        }
                    }

                    OverviewStatCard(
                        title: store.strings.ovCredentialsTotp,
                        value: "\(store.activeCredentials.count)",
                        subtitle: store.strings.ovSshAndPasswords,
                        symbol: "key.horizontal.fill",
                        tint: Color(nsColor: .systemOrange)
                    ) {
                        store.selectSection(.credentials)
                    }

                    OverviewStatCard(
                        title: store.strings.cloudSync,
                        value: store.hasConfiguredCloudSync ? store.strings.ovLinked : store.strings.ovLocal,
                        subtitle: store.syncStatusSummary,
                        symbol: "icloud.fill",
                        tint: Color(nsColor: .systemTeal)
                    ) {
                        store.selectSection(.cloudSync)
                    }
                }

                // Favorites Quick Launch Grid
                let favorites = store.activeConnections.filter(\.favorite)
                if !favorites.isEmpty {
                    VStack(alignment: .leading, spacing: 10) {
                        Label(store.strings.favorites, systemImage: "star.fill")
                            .font(.headline)

                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 250), spacing: 12)], spacing: 12) {
                            ForEach(favorites) { conn in
                                let isSelected = store.selectedConnectionId == conn.id
                                let cardTint = HIGColorUtilities.color(fromHex: conn.inheritable.displayColorAccentHex) ?? conn.protocolType.appleSystemTint
                                HStack(spacing: 12) {
                                    ProtocolSquircleIcon(
                                        protocolType: conn.protocolType,
                                        customHex: conn.inheritable.displayColorAccentHex,
                                        size: 34
                                    )
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(conn.name)
                                            .font(.body.weight(.semibold))
                                            .foregroundStyle(.primary)
                                            .lineLimit(1)
                                        Text(conn.protocolType.displayName)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                    Spacer()
                                    Image(systemName: "arrow.up.right.circle.fill")
                                        .foregroundStyle(Color.accentColor)
                                }
                                .padding(12)
                                .liquidGlassSurface(
                                    cornerRadius: LiquidGlassMetrics.cardCornerRadius,
                                    tint: cardTint,
                                    prominence: isSelected ? .regular : .subtle
                                )
                                .contentShape(RoundedRectangle(cornerRadius: LiquidGlassMetrics.cardCornerRadius, style: .continuous))
                                .onTapGesture(count: 2) {
                                    store.openConnection(conn)
                                }
                                .simultaneousGesture(
                                    TapGesture(count: 1).onEnded {
                                        store.selectedConnectionId = conn.id
                                    }
                                )
                                .contextMenu {
                                    Button(store.strings.connectAction) {
                                        store.openConnection(conn)
                                    }
                                    Button(store.strings.connectWithOptionsAction) {
                                        store.connectWithOptionsTarget = conn
                                    }
                                    Button(store.strings.editConnection) {
                                        store.editingConnection = conn
                                    }
                                }
                                .discreetTooltip("Double-click to connect to \(conn.name)")
                            }
                        }
                    }
                }

                // Keyboard Shortcut Cheat Sheet (localized + interactive buttons matching menu bar 1:1)
                VStack(alignment: .leading, spacing: 8) {
                    Text(store.strings.workspaceShortcutsTitle)
                        .font(.headline)

                    LazyVGrid(
                        columns: [GridItem(.adaptive(minimum: 185), spacing: 10)],
                        alignment: .leading,
                        spacing: 10
                    ) {
                        ForEach(MacWorkspaceShortcut.overviewCheatSheetItems) { item in
                            ShortcutLegendItem(
                                item.title(in: store.strings),
                                keys: item.keycap,
                                isActive: isShortcutActive(item)
                            ) {
                                store.executeShortcut(item)
                            }
                        }
                    }
                    .padding(12)
                    .liquidGlassSurface(cornerRadius: 12, prominence: .subtle)
                }
            }
            .padding(28)
        }
        .scrollContentBackground(.hidden)
    }

    private func isShortcutActive(_ item: MacWorkspaceShortcut) -> Bool {
        switch item {
        case .broadcastInput:
            return store.broadcastInputEnabled
        case .toggleInspector:
            return store.isInspectorPresented
        case .toggleSidebar:
            return store.columnVisibility != .detailOnly
        case .quickConnect:
            return store.isQuickConnectPresented
        default:
            return false
        }
    }
}

private struct OverviewStatCard: View {
    let title: String
    let value: String
    let subtitle: String
    let symbol: String
    let tint: Color
    let action: () -> Void
    @State private var isHovered: Bool = false

    var body: some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Image(systemName: symbol)
                        .font(.title3.weight(.semibold))
                        .symbolRenderingMode(.hierarchical)
                        .foregroundStyle(tint)
                    Spacer()
                    Text(value)
                        .font(.title2.weight(.bold).monospacedDigit())
                        .foregroundStyle(.primary)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.callout.weight(.semibold))
                        .foregroundStyle(.primary)
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            .padding(14)
            .liquidGlassSurface(
                cornerRadius: LiquidGlassMetrics.cardCornerRadius,
                tint: tint,
                prominence: .regular,
                isHovered: isHovered
            )
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            withAnimation(LiquidGlassMetrics.hoverAnimation) {
                isHovered = hovering
            }
        }
    }
}

private struct ShortcutLegendItem: View {
    let label: String
    let keys: String
    let isActive: Bool
    let action: () -> Void
    @State private var isHovered: Bool = false

    init(_ label: String, keys: String, isActive: Bool = false, action: @escaping () -> Void) {
        self.label = label
        self.keys = keys
        self.isActive = isActive
        self.action = action
    }

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Text(label)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(isActive ? Color.accentColor : .primary)
                    .lineLimit(1)
                Spacer(minLength: 4)
                KeycapBadge(keys)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(
                        isActive
                            ? Color.accentColor.opacity(0.14)
                            : Color.primary.opacity(isHovered ? 0.08 : 0.03)
                    )
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(
                        isActive ? Color.accentColor.opacity(0.35) : Color.primary.opacity(0.08),
                        lineWidth: 0.75
                    )
            )
            .contentShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            isHovered = hovering
        }
        .discreetTooltip(label, shortcut: keys)
    }
}

// MARK: - 2. Templates Studio

public struct TemplatesStudioView: View {
    @EnvironmentObject private var store: WorkspaceStore
    @State private var newTemplateName: String = ""
    @State private var newTemplateProto: VaultProtocolType = .SSH
    @State private var newTemplateDesc: String = ""

    public init() {}

    public var body: some View {
        VStack(spacing: 0) {
            HStack {
                Label("Connection Templates", systemImage: "doc.on.doc.fill")
                    .font(.headline)
                Spacer()
                TextField("Template Name", text: $newTemplateName)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 180)
                Picker("Protocol", selection: $newTemplateProto) {
                    ForEach(VaultProtocolType.allCases) { p in
                        Text(p.displayName).tag(p)
                    }
                }
                .frame(width: 200)
                Button("Add Template") {
                    guard !newTemplateName.trimmingCharacters(in: .whitespaces).isEmpty else { return }
                    let tpl = ConnectionTemplate(
                        name: newTemplateName,
                        description: newTemplateDesc.isEmpty ? "Reusable \(newTemplateProto.displayName) preset" : newTemplateDesc,
                        protocolType: newTemplateProto
                    )
                    store.commitMutation("Created template \(tpl.name)") { doc in
                        doc.templates.append(tpl)
                    }
                    newTemplateName = ""
                }
                .buttonStyle(.borderedProminent)
            }
            .padding(14)
            .background(.bar)

            Divider()

            List {
                ForEach(store.document.templates) { tpl in
                    HStack(spacing: 12) {
                        ProtocolSquircleIcon(protocolType: tpl.protocolType, customHex: tpl.colorAccentHex, size: 30)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(tpl.name).font(.body.weight(.semibold))
                            Text("\(tpl.protocolType.displayName) • \(tpl.description)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Spawn Connection") {
                            let targetFolder = store.selectedFolderId == VaultHierarchySanitizer.systemCredentialsFolderId
                                ? nil
                                : store.selectedFolderId
                            let conn = VaultConnection(
                                parentFolderId: targetFolder,
                                name: "\(tpl.name) Host",
                                host: "",
                                protocolType: tpl.protocolType,
                                inheritable: tpl.inheritable,
                                settings: tpl.settings
                            )
                            store.commitMutation("Spawned connection from template \(tpl.name)") { doc in
                                doc.connections.append(conn)
                            }
                            store.editingConnection = conn
                        }
                        .controlSize(.small)

                        Button(role: .destructive) {
                            store.commitMutation("Removed template \(tpl.name)") { doc in
                                doc.tombstonedObjectIds.insert(tpl.id)
                                doc.templates.removeAll { $0.id == tpl.id }
                            }
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.borderless)
                    }
                    .padding(.vertical, 4)
                }
            }
        }
    }
}

// MARK: - 3. Credentials, Ed25519 SSH Keygen & TOTP Studio

public struct CredentialsStudioView: View {
    @EnvironmentObject private var store: WorkspaceStore
    @State private var credName: String = ""
    @State private var credUsername: String = "root"
    @State private var credDomain: String = ""
    @State private var credPassword: String = ""
    @State private var credTotpSecret: String = ""
    @State private var revealedCredentialIds: Set<String> = []
    @State private var tickDate: Date = Date()

    private let totpTimer = Timer.publish(every: 1.0, on: .main, in: .common).autoconnect()

    public init() {}

    public var body: some View {
        HSplitView {
            List {
                Section("Vault Credentials (\(store.activeCredentials.count))") {
                    ForEach(store.activeCredentials) { cred in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Image(systemName: cred.privateKeyPem.isEmpty ? "key.fill" : "key.radiowaves.forward.fill")
                                    .foregroundStyle(Color.accentColor)
                                Text(cred.name)
                                    .font(.body.weight(.semibold))
                                Spacer()
                                if !cred.totpSecretBase32.isEmpty,
                                   let otp = TotpCodeGenerator.generateTotp(base32Secret: cred.totpSecretBase32, timestamp: tickDate) {
                                    Button {
                                        NSPasteboard.general.clearContents()
                                        NSPasteboard.general.setString(otp, forType: .string)
                                    } label: {
                                        HStack(spacing: 4) {
                                            Text(otp)
                                                .font(.system(.caption, design: .monospaced).weight(.bold))
                                            Text("(\(TotpCodeGenerator.secondsRemaining(at: tickDate))s)")
                                                .font(.caption2.monospacedDigit())
                                                .foregroundStyle(.secondary)
                                        }
                                    }
                                    .controlSize(.small)
                                    .discreetTooltip("Copy 6-Digit RFC 6238 TOTP Code")
                                }
                            }

                            HStack(spacing: 10) {
                                Text(cred.domain.isEmpty ? cred.username : "\(cred.domain)\\\(cred.username)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)

                                if !cred.keyFingerprintSha256.isEmpty {
                                    Text(cred.keyFingerprintSha256)
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundStyle(.tertiary)
                                        .lineLimit(1)
                                }

                                Spacer()

                                Button("Edit…") {
                                    store.editingCredential = cred
                                }
                                .controlSize(.mini)

                                if !cred.publicKeyOpenSsh.isEmpty {
                                    Button("Copy Public Key") {
                                        NSPasteboard.general.clearContents()
                                        NSPasteboard.general.setString(cred.publicKeyOpenSsh, forType: .string)
                                    }
                                    .controlSize(.mini)
                                }

                                if !cred.secretPassword.isEmpty {
                                    Button(revealedCredentialIds.contains(cred.id) ? cred.secretPassword : "Copy Password") {
                                        NSPasteboard.general.clearContents()
                                        NSPasteboard.general.setString(cred.secretPassword, forType: .string)
                                    }
                                    .controlSize(.mini)

                                    Button {
                                        if revealedCredentialIds.contains(cred.id) {
                                            revealedCredentialIds.remove(cred.id)
                                        } else {
                                            revealedCredentialIds.insert(cred.id)
                                        }
                                    } label: {
                                        Image(systemName: revealedCredentialIds.contains(cred.id) ? "eye.slash" : "eye")
                                    }
                                    .buttonStyle(.borderless)
                                }

                                Button(role: .destructive) {
                                    store.deleteCredential(cred.id)
                                } label: {
                                    Image(systemName: "trash")
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
            .frame(minWidth: 380)

            Form {
                Section("Create Password / TOTP Credential") {
                    TextField("Profile Name", text: $credName)
                    TextField("Username", text: $credUsername)
                    TextField("AD / NetBIOS Domain (Optional)", text: $credDomain)
                    SecureField("Password / API Token", text: $credPassword)
                    TextField("TOTP Secret (Base32 RFC 6238)", text: $credTotpSecret)

                    Button("Save Vault Credential") {
                        guard !credName.trimmingCharacters(in: .whitespaces).isEmpty else { return }
                        let created = VaultCredential(
                            name: credName,
                            sourceKind: .VAULT_INTERNAL,
                            username: credUsername,
                            domain: credDomain,
                            secretPassword: credPassword,
                            totpSecretBase32: credTotpSecret
                        )
                        store.saveCredential(created)
                        credName = ""
                        credPassword = ""
                        credTotpSecret = ""
                    }
                    .buttonStyle(.borderedProminent)
                }

                Section("Native Rust Ed25519 SSH Keypair Generator") {
                    Text("Generates an OpenSSH Ed25519 keypair in memory via `nexusts-crypto` and stores it encrypted inside the `.nxts` vault.")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    Button {
                        do {
                            let pair = try NativeSshCryptoBridge.generateEd25519Keypair(
                                comment: "\(NSUserName())@\(Host.current().localizedName ?? "macOS")"
                            )
                            let sshCred = VaultCredential(
                                name: credName.isEmpty ? "Ed25519 SSH Key (\(pair.keyId.prefix(6)))" : credName,
                                sourceKind: .SSH_KEY_PAIR,
                                username: credUsername.isEmpty ? "root" : credUsername,
                                privateKeyPem: pair.privateKeyOpenSshPem,
                                publicKeyOpenSsh: pair.publicKeyOpenSsh,
                                keyFingerprintSha256: pair.sha256Fingerprint
                            )
                            store.saveCredential(sshCred)
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(pair.publicKeyOpenSsh, forType: .string)
                        } catch {
                            store.reportError(error, operationTitle: "SSH Key Generation Failed")
                        }
                    } label: {
                        Label("Generate Ed25519 Keypair & Copy Public Key", systemImage: "wand.and.stars")
                    }
                }
            }
            .formStyle(.grouped)
            .frame(minWidth: 340)
        }
        .onReceive(totpTimer) { now in
            if store.activeCredentials.contains(where: { !$0.totpSecretBase32.isEmpty }) {
                tickDate = now
            }
        }
    }
}

// MARK: - 4. Secure Gateways & Bastion Health Studio

public struct GatewaysStudioView: View {
    @EnvironmentObject private var store: WorkspaceStore
    @State private var gwName: String = ""
    @State private var gwHost: String = ""
    @State private var gwPort: Int = 22
    @State private var gwKind: GatewayTransportKind = .SSH_TUNNEL_BASTION
    @State private var gwCredentialId: String = ""
    @State private var gatewayHealthById: [String: String] = [:]

    public init() {}

    public var body: some View {
        let activeGateways = store.document.gateways.filter { !store.document.tombstonedObjectIds.contains($0.id) }
        HSplitView {
            List {
                Section("Configured Bastions & Gateways") {
                    ForEach(activeGateways) { gw in
                        HStack(spacing: 12) {
                            Image(systemName: "network.badge.shield.half.filled")
                                .font(.title3)
                                .foregroundStyle(Color(nsColor: .systemIndigo))
                            VStack(alignment: .leading, spacing: 2) {
                                Text(gw.name).font(.body.weight(.semibold))
                                Text("\(gw.kind.rawValue) • \(gw.host):\(gw.port)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if let health = gatewayHealthById[gw.id] {
                                EnvironmentCapsuleBadge(health)
                            }
                            Button("Probe RTT") {
                                let host = gw.host
                                let port = UInt16(clamping: gw.port)
                                let id = gw.id
                                Task.detached {
                                    let hit = NativeNetworkDiagnostics.probeTcpPort(host: host, port: port, timeoutMs: 800)
                                    await MainActor.run {
                                        gatewayHealthById[id] = (hit?.open == true) ? "\(hit!.connectLatencyMs) ms" : "UNREACHABLE"
                                    }
                                }
                            }
                            .controlSize(.small)

                            Button(role: .destructive) {
                                store.commitMutation("Removed gateway \(gw.name)") { doc in
                                    doc.tombstonedObjectIds.insert(gw.id)
                                    doc.gateways.removeAll { $0.id == gw.id }
                                }
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
            .frame(minWidth: 360)

            Form {
                Section("Add Bastion / Proxy Gateway") {
                    TextField("Gateway Name", text: $gwName)
                    Picker("Transport", selection: $gwKind) {
                        ForEach(GatewayTransportKind.allCases, id: \.self) { k in
                            Text(k.rawValue).tag(k)
                        }
                    }
                    TextField("Hostname / IP", text: $gwHost)
                    TextField("Port", value: $gwPort, format: .number)
                    Picker("Bastion Credential", selection: $gwCredentialId) {
                        Text("None").tag("")
                        ForEach(store.activeCredentials) { cred in
                            Text("\(cred.name) (\(cred.username))").tag(cred.id)
                        }
                    }

                    Button("Add Gateway") {
                        guard !gwName.isEmpty, !gwHost.isEmpty else { return }
                        let gw = SecureGatewayConfig(
                            name: gwName,
                            kind: gwKind,
                            host: gwHost,
                            port: gwPort,
                            credentialId: gwCredentialId.isEmpty ? nil : gwCredentialId
                        )
                        store.commitMutation("Added gateway \(gw.name)") { doc in
                            doc.gateways.append(gw)
                        }
                        gwName = ""
                        gwHost = ""
                        gwCredentialId = ""
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
            .formStyle(.grouped)
            .frame(minWidth: 320)
        }
    }
}

// MARK: - 5. Automation Command Tasks & Key Sequence Macros Studio

public struct AutomationTasksStudioView: View {
    @EnvironmentObject private var store: WorkspaceStore
    @State private var cmdName: String = ""
    @State private var cmdTemplate: String = "ssh-Audit --host $URI$ --user $EffectiveUsername$"
    @State private var cmdBroadcast: Bool = false

    @State private var macroName: String = ""
    @State private var macroSeq: String = "$EffectiveUsername${TAB}$EffectivePassword${ENTER}"
    @State private var newTodoTitle: String = ""

    public init() {}

    public var body: some View {
        HSplitView {
            List {
                Section("Command Tasks ($URI$, $EffectiveUsername$, $CustomProperty.*$)") {
                    ForEach(store.document.commandTasks) { task in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(task.name).font(.body.weight(.semibold))
                                Text(task.commandTemplate)
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Run") {
                                store.runCommandTask(task)
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)

                            Button(role: .destructive) {
                                store.commitMutation("Deleted command task") { doc in
                                    doc.tombstonedObjectIds.insert(task.id)
                                    doc.commandTasks.removeAll { $0.id == task.id }
                                }
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                }

                Section("Key Sequence Macros ({ENTER}, {TAB}, {WAIT:500})") {
                    ForEach(store.document.keySequenceTasks) { macro in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(macro.name).font(.body.weight(.semibold))
                                Text(macro.macroSequence)
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Send Keys") {
                                store.runKeySequenceTask(macro)
                            }
                            .controlSize(.small)

                            Button(role: .destructive) {
                                store.commitMutation("Deleted macro") { doc in
                                    doc.tombstonedObjectIds.insert(macro.id)
                                    doc.keySequenceTasks.removeAll { $0.id == macro.id }
                                }
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                }

                Section("Runbook To-Do Checklist") {
                    ForEach(store.document.todoItems) { item in
                        HStack {
                            Button {
                                store.commitMutation("Toggled runbook item") { doc in
                                    if let idx = doc.todoItems.firstIndex(where: { $0.id == item.id }) {
                                        doc.todoItems[idx].completed.toggle()
                                        doc.todoItems[idx].updatedAtEpochMs = VaultClock.nowMs()
                                    }
                                }
                            } label: {
                                Image(systemName: item.completed ? "checkmark.circle.fill" : "circle")
                                    .foregroundStyle(item.completed ? Color(nsColor: .systemGreen) : .secondary)
                            }
                            .buttonStyle(.plain)

                            Text(item.title)
                                .strikethrough(item.completed)
                            Spacer()
                            EnvironmentCapsuleBadge(item.priority)
                        }
                    }
                }
            }
            .frame(minWidth: 400)

            Form {
                Section("New Command Task") {
                    TextField("Task Name", text: $cmdName)
                    TextField("Command Template", text: $cmdTemplate)
                        .font(.system(.body, design: .monospaced))
                    Toggle("Broadcast to All Open Terminals", isOn: $cmdBroadcast)
                    Button("Save Command Task") {
                        guard !cmdName.isEmpty else { return }
                        let t = CommandTask(name: cmdName, commandTemplate: cmdTemplate, broadcastToAllSelectedSessions: cmdBroadcast)
                        store.commitMutation("Added command task \(t.name)") { doc in
                            doc.commandTasks.append(t)
                        }
                        cmdName = ""
                    }
                    .buttonStyle(.borderedProminent)
                }

                Section("New Key Sequence Macro") {
                    TextField("Macro Name", text: $macroName)
                    TextField("Sequence", text: $macroSeq)
                        .font(.system(.body, design: .monospaced))
                    Button("Save Key Sequence") {
                        guard !macroName.isEmpty else { return }
                        let m = KeySequenceTask(name: macroName, macroSequence: macroSeq)
                        store.commitMutation("Added key sequence \(m.name)") { doc in
                            doc.keySequenceTasks.append(m)
                        }
                        macroName = ""
                    }
                }

                Section("Add Runbook Action Item") {
                    TextField("Action Item", text: $newTodoTitle)
                    Button("Add To-Do") {
                        guard !newTodoTitle.isEmpty else { return }
                        store.commitMutation("Added runbook todo") { doc in
                            doc.todoItems.append(VaultTodoItem(title: newTodoTitle))
                        }
                        newTodoTitle = ""
                    }
                }
            }
            .formStyle(.grouped)
            .frame(minWidth: 340)
        }
    }
}

// MARK: - 6. Simplified Automatic Google Drive & Cloud Sync View

public struct CloudSyncStudioView: View {
    @EnvironmentObject private var store: WorkspaceStore
    @State private var isPickingExistingCloudFile: Bool = false
    @State private var discoveredCloudFolders: [(provider: String, url: URL)] = []
    @State private var showPassphraseUnlockEditor: Bool = false
    @State private var cloudPassphraseInput: String = ""
    @State private var saveCloudPassphraseForTouchId: Bool = true

    private var needsPassphraseUnlock: Bool {
        let lower = store.syncStatusSummary.lowercased()
        return lower.contains("passphrase") ||
            lower.contains("unlock") ||
            lower.contains("decrypt") ||
            lower.contains("authentication") ||
            lower.contains("auth tag") ||
            lower.contains("cipher")
    }

    private static let timeFormatter: DateFormatter = {
        let df = DateFormatter()
        df.dateStyle = .none
        df.timeStyle = .medium
        return df
    }()

    public init() {}

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                // Single clean, approachable Google Drive / Cloud Sync card
                VStack(alignment: .leading, spacing: 16) {
                    HStack(spacing: 12) {
                        ZStack {
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .fill(
                                    (store.linkedCloudFileURL != nil ? Color(nsColor: .systemGreen) : Color.accentColor)
                                        .opacity(0.14)
                                )
                                .frame(width: 44, height: 44)
                            Image(systemName: store.linkedCloudFileURL != nil ? "checkmark.icloud.fill" : "icloud.and.arrow.up")
                                .font(.system(size: 20, weight: .semibold))
                                .foregroundStyle(store.linkedCloudFileURL != nil ? Color(nsColor: .systemGreen) : Color.accentColor)
                        }

                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 8) {
                                Text(store.strings.cloudSync)
                                    .font(.title3.weight(.semibold))
                                if store.isSyncingCloud {
                                    ProgressView()
                                        .controlSize(.small)
                                } else if store.linkedCloudFileURL != nil {
                                    Text(store.strings.statusActiveBadge)
                                        .font(.caption2.weight(.bold))
                                        .foregroundStyle(Color(nsColor: .systemGreen))
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 2)
                                        .background(
                                            Capsule(style: .continuous)
                                                .fill(Color(nsColor: .systemGreen).opacity(0.15))
                                        )
                                }
                            }
                            Text(store.strings.cloudSyncAutoSubtitle)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }

                        Spacer()

                        if store.hasConfiguredCloudSync {
                            Button {
                                Task { await store.syncCloudNow(reportErrors: true) }
                            } label: {
                                Label(store.isSyncingCloud ? store.strings.statusSyncing : store.strings.syncNow, systemImage: "arrow.triangle.2.circlepath")
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(store.isSyncingCloud)
                        }
                    }

                    Divider()

                    if let linked = store.linkedCloudFileURL {
                        VStack(alignment: .leading, spacing: 10) {
                            HStack(spacing: 8) {
                                Image(systemName: "doc.badge.gearshape.fill")
                                    .foregroundStyle(Color.accentColor)
                                Text(linked.lastPathComponent)
                                    .font(.callout.weight(.semibold))
                                if let syncedAt = store.lastCloudSyncDate {
                                    Text(store.strings.lastSyncedFormat(Self.timeFormatter.string(from: syncedAt)))
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }

                            Text(linked.path)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)

                            Text(store.syncStatusSummary)
                                .font(.caption)
                                .foregroundStyle(needsPassphraseUnlock ? Color(nsColor: .systemRed) : .secondary)

                            if needsPassphraseUnlock || showPassphraseUnlockEditor {
                                VStack(alignment: .leading, spacing: 10) {
                                    Label(store.strings.vaultEncryptionSection, systemImage: "key.fill")
                                        .font(.callout.weight(.semibold))

                                    SecureField("Master Passphrase", text: $cloudPassphraseInput)
                                        .textFieldStyle(.roundedBorder)
                                        .onSubmit {
                                            let pass = cloudPassphraseInput
                                            guard !pass.isEmpty, !store.isSyncingCloud else { return }
                                            cloudPassphraseInput = ""
                                            showPassphraseUnlockEditor = false
                                            Task {
                                                await store.unlockLinkedCloudVault(
                                                    withPassphrase: pass,
                                                    saveForTouchId: saveCloudPassphraseForTouchId
                                                )
                                            }
                                        }

                                    Toggle(store.strings.touchIdUnlockToggle, isOn: $saveCloudPassphraseForTouchId)
                                        .font(.caption)

                                    HStack(spacing: 10) {
                                        Button {
                                            let pass = cloudPassphraseInput
                                            guard !pass.isEmpty, !store.isSyncingCloud else { return }
                                            cloudPassphraseInput = ""
                                            showPassphraseUnlockEditor = false
                                            Task {
                                                await store.unlockLinkedCloudVault(
                                                    withPassphrase: pass,
                                                    saveForTouchId: saveCloudPassphraseForTouchId
                                                )
                                            }
                                        } label: {
                                            Label(store.strings.unlockVault, systemImage: "lock.open.fill")
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .disabled(cloudPassphraseInput.isEmpty || store.isSyncingCloud)

                                        if !needsPassphraseUnlock {
                                            Button(store.strings.cancelAction) {
                                                cloudPassphraseInput = ""
                                                showPassphraseUnlockEditor = false
                                            }
                                        }
                                    }
                                }
                                .padding(12)
                                .background(
                                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        .fill(Color.primary.opacity(0.05))
                                )
                            }

                            HStack(spacing: 10) {
                                Button {
                                    NSWorkspace.shared.activateFileViewerSelecting([linked])
                                } label: {
                                    Label(store.strings.showInFinderAction, systemImage: "folder")
                                }

                                Button {
                                    isPickingExistingCloudFile = true
                                } label: {
                                    Label(store.strings.switchVaultFileAction, systemImage: "arrow.left.arrow.right")
                                }

                                if !needsPassphraseUnlock && !showPassphraseUnlockEditor {
                                    Button {
                                        showPassphraseUnlockEditor = true
                                    } label: {
                                        Label("Master Passphrase…", systemImage: "key")
                                    }
                                }

                                Spacer()

                                Button(role: .destructive) {
                                    store.unlinkCloudVault()
                                } label: {
                                    Label(store.strings.disconnectSyncAction, systemImage: "xmark.circle")
                                }
                            }
                            .padding(.top, 4)
                        }
                    } else {
                        VStack(alignment: .leading, spacing: 12) {
                            Text(store.strings.cloudSyncOnboardingBody)
                                .font(.callout)
                                .foregroundStyle(.secondary)

                            if !discoveredCloudFolders.isEmpty {
                                VStack(alignment: .leading, spacing: 8) {
                                    ForEach(Array(discoveredCloudFolders.enumerated()), id: \.offset) { _, entry in
                                        HStack {
                                            Image(systemName: entry.provider.contains("Google") ? "externaldrive.fill.badge.icloud" : "icloud.fill")
                                                .foregroundStyle(Color.accentColor)
                                            VStack(alignment: .leading, spacing: 1) {
                                                Text(entry.provider)
                                                    .font(.callout.weight(.medium))
                                                Text(entry.url.path)
                                                    .font(.caption2)
                                                    .foregroundStyle(.secondary)
                                                    .lineLimit(1)
                                            }
                                            Spacer()
                                            Button(store.strings.syncHereAction) {
                                                do {
                                                    try FileManager.default.createDirectory(at: entry.url, withIntermediateDirectories: true)
                                                    if let existingNxts = Self.findExistingNxtsVaultInDirectory(entry.url) {
                                                        try store.linkCloudVaultURL(existingNxts, expectExistingRemote: true)
                                                    } else {
                                                        let fileUrl = entry.url.appendingPathComponent("NexusTS-Vault.nxts")
                                                        let alreadyExists = FileManager.default.fileExists(atPath: fileUrl.path)
                                                        try store.linkCloudVaultURL(fileUrl, expectExistingRemote: alreadyExists)
                                                    }
                                                } catch {
                                                    store.reportError(error, operationTitle: "Cloud Vault Link Failed")
                                                }
                                            }
                                            .buttonStyle(.borderedProminent)
                                            .controlSize(.small)
                                        }
                                        .padding(10)
                                        .background(
                                            RoundedRectangle(cornerRadius: 10, style: .continuous)
                                                .fill(Color.primary.opacity(0.04))
                                        )
                                    }
                                }
                            }

                            HStack(spacing: 10) {
                                Button {
                                    presentCreateSyncedVaultSavePanel()
                                } label: {
                                    Label(store.strings.createSyncedVaultAction, systemImage: "plus.circle.fill")
                                }
                                .buttonStyle(.borderedProminent)

                                Button {
                                    isPickingExistingCloudFile = true
                                } label: {
                                    Label(store.strings.openExistingVaultAction, systemImage: "folder.badge.person.crop")
                                }
                            }
                            .padding(.top, 2)
                        }
                    }
                }
                .padding(20)
                .liquidGlassSurface(cornerRadius: 14, prominence: .regular)
            }
            .frame(maxWidth: 760)
            .padding(24)
            .frame(maxWidth: .infinity)
        }
        .fileImporter(
            isPresented: $isPickingExistingCloudFile,
            allowedContentTypes: [.data],
            allowsMultipleSelection: false
        ) { res in
            switch res {
            case .success(let urls):
                guard let url = urls.first else { return }
                do {
                    try store.linkCloudVaultURL(url, expectExistingRemote: true)
                } catch {
                    store.reportError(error, operationTitle: "Cloud Vault Link Failed")
                }
            case .failure(let error):
                store.reportError(error, operationTitle: "File Picker Error")
            }
        }
        .onAppear {
            discoveredCloudFolders = MacCloudBookmarkSyncBridge.discoverCloudVaultDirectories()
        }
    }

    private static func findExistingNxtsVaultInDirectory(_ dirURL: URL) -> URL? {
        let fm = FileManager.default
        let preferredNames = ["NexusTS Vault.nxts", "NexusTS-Vault.nxts"]
        for name in preferredNames {
            let candidate = dirURL.appendingPathComponent(name)
            if fm.fileExists(atPath: candidate.path) {
                return candidate
            }
        }
        if let items = try? fm.contentsOfDirectory(at: dirURL, includingPropertiesForKeys: nil) {
            return items
                .filter { !$0.lastPathComponent.hasPrefix(".") && $0.pathExtension.lowercased() == "nxts" }
                .sorted { $0.lastPathComponent < $1.lastPathComponent }
                .first
        }
        return nil
    }

    private func presentCreateSyncedVaultSavePanel() {
        let panel = NSSavePanel()
        panel.title = "Create Synced Vault in Google Drive"
        panel.prompt = "Create & Sync"
        panel.nameFieldStringValue = "NexusTS-Vault.nxts"
        panel.canCreateDirectories = true
        if let preferredDir = discoveredCloudFolders.first?.url {
            try? FileManager.default.createDirectory(at: preferredDir, withIntermediateDirectories: true)
            panel.directoryURL = preferredDir
        }
        if panel.runModal() == .OK, let targetURL = panel.url {
            let finalURL = targetURL.pathExtension.lowercased() == "nxts"
                ? targetURL
                : targetURL.appendingPathExtension("nxts")
            let alreadyExists = FileManager.default.fileExists(atPath: finalURL.path)
            do {
                try store.linkCloudVaultURL(finalURL, expectExistingRemote: alreadyExists)
            } catch {
                store.reportError(error, operationTitle: "Cloud Vault Link Failed")
            }
        }
    }
}
