import SwiftUI
import UniformTypeIdentifiers

struct ProviderApp: Codable {
    let vendor, name, bundle, location: String
}

struct Provider: Codable, Identifiable {
    let id: String
    var vendor: String
    var enabled = true
    var removed = false
    var cleared: Double = 0
    var app: ProviderApp?
    var names: [String] {
        if let app { return [app.name] }
        switch id {
        case "anthropic": return ["Claude","Claude Duet"]
        case "openai": return ["ChatGPT","Codex"]
        case "google": return ["Antigravity"]
        case "cursor": return ["Cursor"]
        case "t3": return ["T3 Code (Beta)"]
        case "windsurf": return ["Windsurf"]
        default: return []
        }
    }
    var detected: Bool {
        let root = app?.location == "user" ? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications") : URL(fileURLWithPath:"/Applications")
        return names.contains { FileManager.default.fileExists(atPath:root.appendingPathComponent($0 + ".app").path) }
    }
    var description: String {
        var labels = names
        switch id {
        case "anthropic": labels.append("Claude Code")
        case "openai": labels.append("Codex CLI")
        case "google": labels.append("Gemini CLI")
        default: break
        }
        return labels.joined(separator:", ")
    }
}

let suggestions = [
    Provider(id:"anthropic",vendor:"Anthropic"), Provider(id:"openai",vendor:"OpenAI"),
    Provider(id:"google",vendor:"Google"), Provider(id:"cursor",vendor:"Anysphere"),
    Provider(id:"t3",vendor:"T3 Tools"), Provider(id:"windsurf",vendor:"Windsurf")
]
struct ProviderList {
    let file: URL
    var entries: [Provider] = []
    var error = ""
    var locked = false
    var firstRun = false
    init(file:URL = folder.appendingPathComponent("monitoring.json")) {
        self.file = file
        if FileManager.default.fileExists(atPath:file.path) {
            do { entries = try JSONDecoder().decode([Provider].self,from:Data(contentsOf:file)) }
            catch { self.error = "Cannot read monitoring.json. Check the data folder."; locked = true }
        } else { firstRun = true }
    }
    var monitored: [Provider] { entries.filter { !$0.removed } }
    var available: [Provider] {
        suggestions.compactMap { option in
            guard let existing = entries.first(where:{$0.id == option.id}) else { return option }
            return existing.removed ? existing : nil
        } + entries.filter { $0.app != nil && $0.removed }
    }
    func vendor(_ name:String) -> String {
        entries.first(where:{$0.names.contains(name)})?.vendor ?? "Other"
    }
    mutating func save(_ entry:Provider?) -> Bool {
        guard !locked else { return false }
        var next = entries
        if let entry {
            if let i = next.firstIndex(where:{$0.id == entry.id}) { next[i] = entry }
            else { next.append(entry) }
        }
        do {
            try FileManager.default.createDirectory(at:file.deletingLastPathComponent(),withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
            try JSONEncoder().encode(next).write(to:file,options:.atomic)
            entries = next
            firstRun = false
            error = ""
            return true
        } catch { self.error = "Could not save provider list."; return false }
    }
}

extension Monitor {
    func apply(_ entry:Provider?) {
        guard providerList.save(entry) else { return }
        if providerList.file == folder.appendingPathComponent("monitoring.json") { scan() }
    }
    func editProvider(_ item:Provider, adding:Bool = false) {
        let alert = NSAlert()
        alert.messageText = adding ? "Add " + item.names[0] : "Edit provider"
        alert.informativeText = "Provider name for " + item.description + ". Changing the name keeps the same monitoring rules."
        let field = NSTextField(frame:NSRect(x:0,y:0,width:300,height:26))
        field.stringValue = item.vendor
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(withTitle:adding ? "Add provider" : "Save")
        alert.addButton(withTitle:"Cancel")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        var entry = item
        entry.vendor = field.stringValue.trimmingCharacters(in:.whitespacesAndNewlines)
        guard !entry.vendor.isEmpty, entry.vendor.count <= 60,
              !entry.vendor.unicodeScalars.contains(where:{CharacterSet.controlCharacters.contains($0)}) else {
            providerList.error = "Use a name of 1 to 60 characters."
            return
        }
        apply(entry)
    }
    func erase(_ item:Provider) {
        let alert = NSAlert()
        alert.messageText = "Erase history for " + item.vendor + "?"
        alert.informativeText = "This permanently clears this provider’s local Watch events and destination history. It leaves app caches and privacy settings alone. Monitoring stays off."
        alert.addButton(withTitle:"Cancel")
        alert.addButton(withTitle:"Erase history").hasDestructiveAction = true
        guard alert.runModal() == .alertSecondButtonReturn else { return }
        var entry = item
        entry.cleared = Date().timeIntervalSince1970
        apply(entry)
    }
    func chooseApp() {
        let picker = NSOpenPanel()
        picker.allowedContentTypes = [.applicationBundle]
        picker.directoryURL = URL(fileURLWithPath:"/Applications")
        picker.prompt = "Choose app"
        guard picker.runModal() == .OK, let url = picker.url else { return }
        let name = url.deletingPathExtension().lastPathComponent
        let parent = url.deletingLastPathComponent().path
        let home = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications").path
        guard parent == "/Applications" || parent == home,
              url.resolvingSymlinksInPath().path == url.path,
              let id = Bundle(url:url)?.bundleIdentifier else {
            providerList.error = "Choose an app directly in Applications or your user Applications folder."
            return
        }
        if let existing = (providerList.entries + suggestions).first(where:{$0.names.contains(name) || $0.app?.bundle == id}) {
            providerList.error = "Use the existing entry for " + existing.vendor + "."
            return
        }
        guard providerList.entries.filter({$0.app != nil}).count < 100 else {
            providerList.error = "Limit of 100 custom apps reached."
            return
        }
        let app = ProviderApp(vendor:name,name:name,bundle:id,location:parent == home ? "user":"system")
        editProvider(Provider(id:UUID().uuidString,vendor:name,app:app),adding:true)
    }
}

extension Dashboard {
    func providerRow(_ entry:Provider, suggested:Bool) -> some View {
        HStack(spacing:12) {
            VStack(alignment:.leading,spacing:4) {
                Text(entry.vendor).bold()
                Text(entry.description).font(.callout).foregroundStyle(.secondary)
                if entry.cleared > 0 && !entry.enabled {
                    Text("History cutoff  ·  " + Date(timeIntervalSince1970:entry.cleared).formatted()).font(.caption)
                }
            }
            Spacer()
            if suggested {
                if entry.detected { Text("Installed").font(.caption).foregroundStyle(accent) }
                Button("Add") {
                    var updated = entry
                    updated.removed = false
                    updated.enabled = true
                    model.apply(updated)
                }
            } else {
                Toggle(entry.enabled ? "On" : "Paused",isOn:Binding(get:{entry.enabled},set:{ value in
                    var updated = entry
                    updated.enabled = value
                    model.apply(updated)
                })).toggleStyle(.switch).controlSize(.small)
                Button("Edit") { model.editProvider(entry) }
                Button("Remove") {
                    var updated = entry
                    updated.removed = true
                    updated.enabled = false
                    model.apply(updated)
                }
            }
            if !entry.enabled {
                Button { model.erase(entry) } label: { Image(systemName:"trash") }
                    .help("Erase this provider’s Watch history…").accessibilityLabel("Erase history for " + entry.vendor)
            }
        }.padding(.vertical,5)
    }
    func providers(_ d:Snapshot) -> some View {
        VStack(alignment:.leading,spacing:16) {
            HStack {
                Text(model.providerList.firstRun ? "Choose which providers to monitor. Nothing runs until you add a provider." : "Pausing or removing a provider keeps its history. Use the trash button separately to erase it.")
                    .foregroundStyle(.secondary)
                Spacer()
                Button("Add provider…",systemImage:"plus") { model.chooseApp() }.buttonStyle(.borderedProminent)
            }
            if !model.providerList.error.isEmpty { Text(model.providerList.error).foregroundStyle(.orange) }
            if model.providerList.firstRun {
                Button("Continue without monitoring") { model.apply(nil); page = .overview }
            }
            if !model.providerList.monitored.isEmpty {
                Panel("Monitored providers") {
                    ForEach(model.providerList.monitored) { providerRow($0,suggested:false) }
                }
            }
            if !model.providerList.available.isEmpty {
                Panel("Suggested providers") {
                    ForEach(model.providerList.available) { providerRow($0,suggested:true) }
                    Text("Installed checks the app name in Applications. Command-line tools may be available separately.").font(.caption).foregroundStyle(.secondary)
                }
            }
            Text(model.busy ? "Applying saved selections. You can keep editing." : "Monitoring controls only affect AI Privacy Watch. They leave vendor settings and hosts blocks unchanged.").font(.caption)
        }.disabled(model.providerList.locked)
    }
}
