import AppKit
import Combine
import Security
import SwiftUI
import UniformTypeIdentifiers

enum Vault {
    private static let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "local.vaira.app",
        kSecAttrAccount as String: "accounts"
    ]

    private static func failure(_ status: OSStatus) -> ImportError {
        ImportError("Schlüsselbund: " + ((SecCopyErrorMessageString(status, nil) as String?) ?? "Fehler \(status)"))
    }

    static func load() throws -> [Account] {
        var q = query
        q[kSecReturnData as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &item)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let data = item as? Data else { throw failure(status) }
        return try JSONDecoder().decode([Account].self, from: data)
    }

    static func save(_ accounts: [Account]) throws {
        let value: [String: Any] = [kSecValueData as String: try JSONEncoder().encode(accounts)]
        var status = SecItemUpdate(query as CFDictionary, value as CFDictionary)
        if status == errSecItemNotFound {
            var q = query.merging(value) { $1 }
            q[kSecAttrLabel as String] = "Vaira 2FA"
            status = SecItemAdd(q as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw failure(status) }
    }
}

enum Screen { case list, edit, preview }

@MainActor
final class Model: ObservableObject {
    @Published var accounts: [Account] = []
    @Published var loadError: String?
    @Published var screen = Screen.list
    @Published var search = ""
    @Published var toast: String?
    @Published var hovered: UUID?
    @Published var draft = Account()
    @Published var draftPeriod = "30"
    @Published var draftIsNew = true
    @Published var draftError: String?
    @Published var confirmDelete = false
    @Published var pending: [Account] = []
    @Published var duplicates = 0
    @Published var skipped: [String] = []

    var showPopover: () -> Void = {}
    var closePopover: () -> Void = {}
    private var toastID = 0

    init() { load() }

    func load() {
        do {
            accounts = try Vault.load()
            loadError = nil
        } catch {
            loadError = error.localizedDescription
        }
    }

    var filtered: [Account] {
        let s = search.trimmingCharacters(in: .whitespaces)
        if s.isEmpty { return accounts }
        return accounts.filter { $0.issuer.localizedCaseInsensitiveContains(s) || $0.name.localizedCaseInsensitiveContains(s) }
    }

    func say(_ text: String) {
        toastID += 1
        let id = toastID
        toast = text
        Task {
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            if id == toastID { toast = nil }
        }
    }

    private func store(_ list: [Account]) throws {
        if let e = loadError { throw ImportError(e) }
        try Vault.save(list)
        accounts = list
    }

    private func split(_ list: [Account]) -> (new: [Account], duplicates: Int) {
        var known = Set(accounts.map(\.secret))
        let new = list.filter { known.insert($0.secret).inserted }
        return (new, list.count - new.count)
    }

    func copy(_ a: Account) {
        let item = NSPasteboardItem()
        item.setString(a.code(at: Date()), forType: .string)
        item.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        NSPasteboard.general.clearContents()
        NSPasteboard.general.writeObjects([item])
        say("\(a.title) kopiert")
    }

    func paste() -> Bool {
        let text = NSPasteboard.general.string(forType: .string) ?? ""
        let links = text.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { $0.lowercased().hasPrefix("otpauth://") }
        if !links.isEmpty {
            do {
                let (new, dup) = split(try links.map(Importer.link))
                if new.isEmpty {
                    say("Bereits vorhanden")
                } else {
                    try store(accounts + new)
                    say("\(new.count) hinzugefügt" + (dup > 0 ? ", \(dup) bereits vorhanden" : ""))
                }
            } catch {
                say(error.localizedDescription)
            }
            return true
        }
        let secret = Base32.normalize(text)
        if secret.count >= 16, Base32.decode(secret) != nil {
            edit(Account(secret: secret), isNew: true)
            return true
        }
        return false
    }

    func edit(_ a: Account, isNew: Bool) {
        draft = a
        draftPeriod = String(a.period)
        draftIsNew = isNew
        draftError = nil
        confirmDelete = false
        screen = .edit
    }

    func saveDraft() {
        var a = draft
        a.issuer = a.issuer.trimmingCharacters(in: .whitespaces)
        a.name = a.name.trimmingCharacters(in: .whitespaces)
        a.secret = Base32.normalize(a.secret)
        a.period = Int(draftPeriod.trimmingCharacters(in: .whitespaces)) ?? 0
        if a.issuer.isEmpty && a.name.isEmpty { draftError = "Bitte Anbieter oder Konto angeben."; return }
        if Base32.decode(a.secret) == nil { draftError = "Der Schlüssel ist ungültig (erlaubt: A–Z und 2–7)."; return }
        if !a.isValid { draftError = "Das Intervall muss zwischen 5 und 3600 Sekunden liegen."; return }
        if accounts.contains(where: { $0.id != a.id && $0.secret == a.secret }) { draftError = "Dieser Schlüssel ist bereits vorhanden."; return }
        var list = accounts
        if let i = list.firstIndex(where: { $0.id == a.id }) { list[i] = a } else { list.append(a) }
        finish(list)
    }

    func deleteDraft() { finish(accounts.filter { $0.id != draft.id }) }

    private func finish(_ list: [Account]) {
        do {
            try store(list)
            back()
        } catch {
            draftError = error.localizedDescription
        }
    }

    func back() {
        draft = Account()
        pending = []
        skipped = []
        screen = .list
    }

    func chooseImport() {
        closePopover()
        NSApp.activate(ignoringOtherApps: true)
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.json]
        panel.message = "JSON-Datei mit 2FA-Schlüsseln wählen"
        if panel.runModal() == .OK, let url = panel.url {
            do {
                let result = try Importer.json(try Data(contentsOf: url))
                (pending, duplicates) = split(result.accounts)
                skipped = result.skipped
                screen = .preview
            } catch {
                say(error.localizedDescription)
            }
        }
        showPopover()
    }

    func confirmImport() {
        do {
            let count = pending.count
            try store(accounts + pending)
            back()
            say("\(count) importiert")
        } catch {
            say(error.localizedDescription)
        }
    }

    func export() {
        closePopover()
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "Schlüssel unverschlüsselt exportieren?"
        alert.informativeText = "Wer die Datei hat, kann alle deine 2FA-Codes erzeugen. Bewahre sie sicher auf."
        alert.addButton(withTitle: "Exportieren …")
        alert.addButton(withTitle: "Abbrechen")
        if alert.runModal() == .alertFirstButtonReturn {
            let panel = NSSavePanel()
            panel.allowedContentTypes = [.json]
            panel.nameFieldStringValue = "Vaira.json"
            if panel.runModal() == .OK, let url = panel.url {
                do {
                    try Importer.export(accounts).write(to: url, options: .atomic)
                    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
                    say("\(accounts.count) exportiert")
                } catch {
                    say(error.localizedDescription)
                }
            }
        }
        showPopover()
    }
}

struct RootView: View {
    @ObservedObject var model: Model

    var body: some View {
        Group {
            switch model.screen {
            case .list: ListView(model: model)
            case .edit: EditView(model: model)
            case .preview: PreviewView(model: model)
            }
        }
        .frame(width: 340, height: 460)
        .overlay(alignment: .bottom) {
            if let toast = model.toast {
                Text(toast)
                    .font(.callout)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(.thickMaterial, in: RoundedRectangle(cornerRadius: 14))
                    .shadow(radius: 4, y: 1)
                    .padding(14)
                    .allowsHitTesting(false)
            }
        }
        .animation(.easeOut(duration: 0.15), value: model.toast)
    }
}

struct ListView: View {
    @ObservedObject var model: Model

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                    TextField("Suchen", text: $model.search).textFieldStyle(.plain)
                }
                .padding(7)
                .background(Color.primary.opacity(0.07), in: RoundedRectangle(cornerRadius: 8))
                Menu {
                    Button("Von Hand hinzufügen") { model.edit(Account(), isNew: true) }
                    Button("Aus Zwischenablage einfügen") {
                        if !model.paste() { model.say("Kein 2FA-Schlüssel in der Zwischenablage") }
                    }
                    Divider()
                    Button("JSON importieren …") { later(model.chooseImport) }
                    Button("JSON exportieren …") { later(model.export) }.disabled(model.accounts.isEmpty)
                    Divider()
                    Button("Vaira beenden") { NSApp.terminate(nil) }
                } label: {
                    Image(systemName: "plus.circle").font(.title2)
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .accessibilityLabel("Hinzufügen und verwalten")
            }
            .padding(12)

            if let error = model.loadError {
                message("lock.slash", "Schlüssel nicht lesbar", error) {
                    Button("Erneut versuchen") { model.load() }
                }
            } else if model.accounts.isEmpty {
                message("key", "Noch keine Schlüssel", "Importiere eine JSON-Datei oder füge mit ⌘V einen otpauth-Link ein.") {
                    Button("JSON importieren …") { later(model.chooseImport) }.buttonStyle(.borderedProminent)
                    Button("Von Hand hinzufügen") { model.edit(Account(), isNew: true) }
                }
            } else if model.filtered.isEmpty {
                message("magnifyingglass", "Keine Treffer", "") { EmptyView() }
            } else {
                ScrollView {
                    LazyVStack(spacing: 4) {
                        ForEach(model.filtered) { Row(model: model, account: $0) }
                    }
                    .padding(.horizontal, 8)
                    .padding(.bottom, 8)
                }
            }
        }
    }

    private func later(_ action: @escaping @MainActor () -> Void) {
        DispatchQueue.main.async { action() }
    }

    private func message<B: View>(_ icon: String, _ title: String, _ text: String, @ViewBuilder buttons: () -> B) -> some View {
        VStack(spacing: 10) {
            Image(systemName: icon).font(.largeTitle).foregroundStyle(.secondary)
            Text(title).font(.headline)
            Text(text).font(.callout).foregroundStyle(.secondary).multilineTextAlignment(.center)
            buttons()
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct Row: View {
    @ObservedObject var model: Model
    let account: Account

    var body: some View {
        let hover = model.hovered == account.id
        HStack(spacing: 8) {
            Button { model.copy(account) } label: {
                TimelineView(.periodic(from: Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970)), by: 1)) { context in
                    content(at: context.date)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("Klicken zum Kopieren")
            Button { model.edit(account, isNew: false) } label: { Image(systemName: "pencil") }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
                .opacity(hover ? 1 : 0)
                .accessibilityLabel("\(account.title) bearbeiten")
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(Color.primary.opacity(hover ? 0.08 : 0), in: RoundedRectangle(cornerRadius: 10))
        .onHover { inside in
            if inside { model.hovered = account.id } else if hover { model.hovered = nil }
        }
        .contextMenu {
            Button("Code kopieren") { model.copy(account) }
            Button("Bearbeiten") { model.edit(account, isNew: false) }
        }
    }

    private func content(at date: Date) -> some View {
        let code = account.code(at: date)
        let half = code.index(code.startIndex, offsetBy: code.count / 2)
        let left = account.remaining(at: date)
        let tint: Color = left <= 5 ? .red : .teal
        return HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(account.title).font(.headline).lineLimit(1)
                if !account.subtitle.isEmpty {
                    Text(account.subtitle).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
            }
            Spacer(minLength: 4)
            Text(verbatim: "\(code[..<half]) \(code[half...])")
                .font(.system(.title2, design: .rounded).weight(.medium))
                .monospacedDigit()
                .fixedSize()
            ZStack {
                Circle().stroke(tint.opacity(0.2), lineWidth: 3)
                Circle()
                    .trim(from: 0, to: CGFloat(left) / CGFloat(account.period))
                    .stroke(tint, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                Text("\(left)").font(.system(size: 9)).monospacedDigit().foregroundStyle(.secondary)
            }
            .frame(width: 24, height: 24)
        }
    }
}

struct EditView: View {
    @ObservedObject var model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(model.draftIsNew ? "Schlüssel hinzufügen" : "Schlüssel bearbeiten").font(.headline)
            Form {
                TextField("Anbieter", text: $model.draft.issuer)
                TextField("Konto", text: $model.draft.name)
                if model.draftIsNew {
                    TextField("Schlüssel", text: $model.draft.secret)
                } else {
                    SecureField("Schlüssel", text: $model.draft.secret)
                }
                Picker("Stellen", selection: $model.draft.digits) {
                    ForEach(model.draft.digits == 7 ? [6, 7, 8] : [6, 8], id: \.self) { Text("\($0)").tag($0) }
                }
                TextField("Intervall (s)", text: $model.draftPeriod)
                Picker("Algorithmus", selection: $model.draft.algo) {
                    ForEach(Algo.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
            }
            .textFieldStyle(.roundedBorder)
            if let error = model.draftError {
                Text(error).font(.callout).foregroundStyle(.red)
            }
            Spacer()
            HStack {
                if !model.draftIsNew {
                    Button(model.confirmDelete ? "Wirklich löschen?" : "Löschen", role: .destructive) {
                        if model.confirmDelete { model.deleteDraft() } else { model.confirmDelete = true }
                    }
                    .foregroundStyle(.red)
                }
                Spacer()
                Button("Abbrechen") { model.back() }.keyboardShortcut(.cancelAction)
                Button("Sichern") { model.saveDraft() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
    }
}

struct PreviewView: View {
    @ObservedObject var model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Import prüfen").font(.headline)
            Text("\(model.pending.count) neu, \(model.duplicates) bereits vorhanden, \(model.skipped.count) nicht lesbar")
                .font(.callout)
                .foregroundStyle(.secondary)
            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(model.pending) { a in
                        VStack(alignment: .leading, spacing: 1) {
                            Text(a.title)
                            if !a.subtitle.isEmpty { Text(a.subtitle).font(.caption).foregroundStyle(.secondary) }
                        }
                    }
                    ForEach(Array(model.skipped.enumerated()), id: \.offset) { item in
                        Label(item.element, systemImage: "exclamationmark.triangle").font(.caption).foregroundStyle(.orange)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            HStack {
                Spacer()
                Button("Abbrechen") { model.back() }.keyboardShortcut(.cancelAction)
                Button("Importieren") { model.confirmImport() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(model.pending.isEmpty)
            }
        }
        .padding(16)
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private let model = Model()
    private let popover = NSPopover()
    private var statusItem: NSStatusItem?
    private var monitor: Any?

    func applicationDidFinishLaunching(_ notification: Notification) {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        item.button?.image = Mark.menuBarImage()
        item.button?.setAccessibilityLabel("Vaira")
        item.button?.target = self
        item.button?.action = #selector(toggle)
        statusItem = item

        popover.behavior = .transient
        popover.animates = false
        popover.contentSize = NSSize(width: 340, height: 460)
        popover.contentViewController = NSHostingController(rootView: RootView(model: model))
        model.showPopover = { [weak self] in self?.show() }
        model.closePopover = { [weak self] in self?.popover.close() }

        NSApp.mainMenu = editMenu()
        monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            guard let self = self, self.popover.isShown, self.model.screen == .list,
                  event.modifierFlags.intersection([.command, .shift, .option, .control]) == .command,
                  event.charactersIgnoringModifiers == "v" else { return event }
            return self.model.paste() ? nil : event
        }
        show()
    }

    @objc private func toggle() {
        if popover.isShown { popover.close() } else { show() }
    }

    private func show() {
        guard let button = statusItem?.button else { return }
        NSApp.activate(ignoringOtherApps: true)
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        popover.contentViewController?.view.window?.makeKey()
    }

    private func editMenu() -> NSMenu {
        let edit = NSMenu(title: "Bearbeiten")
        edit.addItem(withTitle: "Widerrufen", action: Selector(("undo:")), keyEquivalent: "z")
        edit.addItem(withTitle: "Ausschneiden", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Kopieren", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Einsetzen", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Alles auswählen", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        let main = NSMenu()
        main.addItem(NSMenuItem())
        let holder = NSMenuItem()
        holder.submenu = edit
        main.addItem(holder)
        return main
    }
}

@main
enum Main {
    @MainActor static func main() {
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        withExtendedLifetime(delegate) { app.run() }
    }
}
