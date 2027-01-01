import SwiftUI
import UniformTypeIdentifiers
import Combine
import CryptoKit

let folder = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/AI Privacy Watch")
let statusFile = folder.appendingPathComponent("status.json")
let accent = Color(nsColor:NSColor(name:nil) { appearance in
    appearance.bestMatch(from:[.darkAqua,.aqua]) == .darkAqua
        ? NSColor(srgbRed:0.35, green:0.84, blue:0.75, alpha:1)
        : NSColor(srgbRed:0.03, green:0.42, blue:0.38, alpha:1)
})

struct BundleInfo: Decodable {
    struct File: Decodable { let sha256: String }
    let version, bundle: String
    let declared: [String]
    let files: [String:File]
}
struct Event: Decodable, Identifiable {
    let time: Date
    let label: String
    var id: String {
        SHA256.hash(data: Data("\(time.timeIntervalSince1970)|\(label)".utf8)).map { String(format:"%02x",$0) }.joined()
    }
    init(from decoder: Decoder) throws {
        var pair = try decoder.unkeyedContainer()
        time = Date(timeIntervalSince1970: try pair.decode(Double.self))
        label = try pair.decode(String.self)
    }
    var category: String {
        if label.contains(" custom rule [") { return "Review" }
        if label.contains(" TCP ") { return "TCP" }
        if label.contains(" cache host ") { return "Cache" }
        if label.contains(" observed child ") { return "Process" }
        if label.contains(" component ") { return "Component" }
        if label.contains(" file changed ") || label.contains(" update ") { return "Update" }
        if label.contains("local artifact") { return "Artifact" }
        if label.contains("declaration") || label.hasPrefix("Permission") { return "Access" }
        return "Review"
    }
    var important: Bool { !["TCP","Cache","Artifact"].contains(category) }
}
struct CacheReport: Decodable {
    let time: Double
    let caches, failures: [String]
    let findings: [String:Int]
}
struct Snapshot: Decodable {
    let report: CacheReport?
    let enabled: [String]?
    let checks: [String:String]?
    let scan: Double
    let errors, caches, artifacts, unavailable: [String]
    let seen: [String:Double]
    let events: [Event]
    let apps: [String:BundleInfo]
    let access: [String:[String]]
}
@MainActor final class Monitor: ObservableObject {
    @Published var page: Page = .overview
    @Published var rules = RuleBook()
    @Published var providerList = ProviderList()
    @Published var query = ""
    @Published var source = "All sources"
    @Published var reviewedOnly = false
    @Published var data: Snapshot?
    @Published var failure = ""
    @Published var busy = false
    @Published var checking = false
    @Published var acting = false
    @Published var cacheWarning = ""
    @Published var feedback = ""
    @Published var schedule = Schedule.load()
    @Published var scanError = ""
    @Published var reviewed: Set<String>
    let defaults: UserDefaults
    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        reviewed = Set(defaults.stringArray(forKey:"reviewed") ?? [])
        if providerList.firstRun { page = .providers }
    }
    var stale: Bool { Date().timeIntervalSince1970 - (data?.scan ?? 0) > Double(schedule.minutes * 60 + 120) }
    var pending: [Event] { (data?.events ?? []).reversed().filter { $0.important && !reviewed.contains($0.id) } }
    func reload() {
        do {
            let next = try JSONDecoder().decode(Snapshot.self, from: Data(contentsOf: statusFile))
            data = next
            failure = ""
            reviewed.formIntersection(next.events.map(\.id))
            save()
        } catch { failure = "Unable to load the monitor snapshot. Check the login job and data folder." }
    }
    func save() {
        if Set(defaults.stringArray(forKey:"reviewed") ?? []) != reviewed {
            defaults.set(Array(reviewed), forKey:"reviewed")
        }
    }
    func toggle(_ event: Event) {
        if reviewed.contains(event.id) { reviewed.remove(event.id) } else { reviewed.insert(event.id) }
        save()
    }
    func fullScan() {
        do {
            try Data(UUID().uuidString.utf8).write(to:folder.appendingPathComponent("full-scan"), options:.atomic)
            page = .report
            scan()
        } catch { scanError = "Could not request a full scan." }
    }
    private var queued = false
    func scan() {
        guard !busy else { queued = true; return }
        do { try Data().write(to:folder.appendingPathComponent("scan-now"),options:.atomic) }
        catch { scanError = "Could not request a scan."; return }
        busy = true
        scanError = ""
        let task = Process()
        task.executableURL = URL(fileURLWithPath:"/bin/launchctl")
        task.arguments = ["kickstart","gui/\(getuid())/local.ai-privacy-watch"]
        let prior = data?.scan
        Task {
            defer {
                busy = false
                if queued { queued = false; scan() }
            }
            do { try task.run() } catch { scanError = "Could not contact launchd."; return }
            for _ in 0..<120 {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                reload()
                if data?.scan != prior { return }
                if !task.isRunning && task.terminationStatus != 0 { break }
            }
            scanError = "Scan did not finish. Check that the login job is installed."
        }
    }
}

enum Page: String, CaseIterable, Identifiable {
    case overview = "Overview", review = "Review", history = "Activity", network = "Destinations", apps = "Applications", permissions = "Permissions", providers = "Providers", report = "Beacon scan", rules = "Detection rules", remediation = "Remediation", schedule = "Scan schedule"
    var id: String { rawValue }
    var symbol: String {
        switch self {
        case .rules: return "slider.horizontal.3"
        case .remediation: return "shield.lefthalf.filled"
        case .schedule: return "clock"
        case .report: return "antenna.radiowaves.left.and.right"
        case .providers: return "plus.app"
        case .overview: return "square.grid.2x2"
        case .review: return "tray"
        case .history: return "clock.arrow.circlepath"
        case .network: return "network"
        case .apps: return "app.dashed"
        case .permissions: return "hand.raised"
        }
    }
}
struct Panel<Content: View>: View {
    let title: String
    @ViewBuilder let content: () -> Content
    init(_ title: String, @ViewBuilder content: @escaping () -> Content) {
        self.title = title; self.content = content
    }
    var body: some View {
        VStack(alignment:.leading, spacing:12) {
            Text(title).font(.headline)
            content()
        }.padding(18).frame(maxWidth:.infinity,alignment:.leading)
        .background(Color(nsColor:.controlBackgroundColor), in: RoundedRectangle(cornerRadius:14))
        .overlay(RoundedRectangle(cornerRadius:14).stroke(.primary.opacity(0.08)))
    }
}
struct Dashboard: View {
    @ObservedObject var model: Monitor
    var page: Page {
        get { model.page }
        nonmutating set { model.page = newValue }
    }
    var source: String { model.source }
    let timer = Timer.publish(every: 10, on:.main, in:.common).autoconnect()
    var body: some View {
        HStack(spacing:0) {
            VStack(alignment:.leading,spacing:4) {
                Label("AI Privacy Watch",systemImage:"shield.lefthalf.filled")
                    .font(.headline).foregroundStyle(accent).padding(.leading,10).frame(height:52)
                ForEach(Page.allCases) { item in
                    Button { page = item } label: {
                        HStack(spacing:10) {
                            Image(systemName:item.symbol).frame(width:19)
                            Text(item.rawValue).fontWeight(page == item ? .semibold : .regular)
                            Spacer()
                            if item == .review && !model.pending.isEmpty {
                                Text(String(model.pending.count)).font(.caption.bold()).padding(.horizontal,7)
                                    .background(accent.opacity(0.16),in:Capsule())
                            }
                        }.padding(.horizontal,10).frame(height:36)
                        .background(page == item ? accent.opacity(0.16) : Color.clear,in:RoundedRectangle(cornerRadius:8))
                        .contentShape(Rectangle())
                    }.buttonStyle(.plain).accessibilityLabel(item.rawValue)
                }
                Spacer()
                Label(model.stale ? "Scan overdue" : (model.providerList.monitored.contains(where:{$0.enabled}) ? "Checks every \(model.schedule.minutes) min" : "Monitoring off"), systemImage:"circle.fill")
                    .foregroundStyle(model.stale ? Color.orange : accent).font(.caption.bold()).padding(.bottom,6)
                Button("Open data folder",systemImage:"folder") { NSWorkspace.shared.open(folder) }.buttonStyle(.plain)
            }.padding(14).frame(width:206).background(.thinMaterial)
            Divider()
            VStack(spacing:0) {
                HStack {
                    Text(page.rawValue).font(.title.bold())
                    Spacer()
                    Button(model.busy ? "Scanning…" : "Full scan",systemImage:"arrow.clockwise") { model.fullScan() }
                        .disabled(model.busy || model.acting)
                }.padding(.horizontal,24).frame(height:64)
                Divider()
            ScrollView {
                VStack(alignment:.leading,spacing:18) {
                    if !model.failure.isEmpty { Text(model.failure).foregroundStyle(.red) }
                    if !model.scanError.isEmpty { Text(model.scanError).foregroundStyle(.orange) }
                    if let d = model.data {
                        header(d)
                        if !model.feedback.isEmpty {
                            HStack {
                                Text(model.feedback).fixedSize(horizontal:false,vertical:true)
                                Spacer()
                                Button("Dismiss") { model.feedback = "" }
                            }
                        }
                        if model.stale { Text("The scheduled check is overdue. The Mac may have been asleep.").foregroundStyle(.orange) }
                        if !d.errors.isEmpty { Panel("Monitor warnings") { lines(d.errors) } }
                        if [Page.history,.review,.network,.apps].contains(page) {
                            TextField("Filter by app, host or keyword",text:$model.query).textFieldStyle(.roundedBorder)
                        }
                        switch page {
                        case .rules: rulePanel()
                        case .report: report(d)
                        case .remediation: remediation(d)
                        case .schedule: schedulePanel()
                        case .providers: providers(d)
                        case .overview: overview(d)
                        case .review:
                            Toggle("Show reviewed findings",isOn:$model.reviewedOnly)
                            events(d.events.reversed().filter { $0.important && (model.reviewedOnly || !model.reviewed.contains($0.id)) && matches($0.label) })
                        case .history: events(d.events.reversed().filter { matches($0.label) })
                        case .network: destinations(d)
                        case .apps: applications(d)
                        case .permissions: permissions(d)
                        }
                    }
                }.padding(24).frame(maxWidth:1060,alignment:.leading)
            }.id(page)
            }
        }.tint(accent).frame(minWidth:860,minHeight:620)
        .onAppear { model.reload() }.onReceive(timer) { _ in model.reload() }
        .onChange(of:page) { _,_ in model.query = "" }
    }
    func matches(_ text:String) -> Bool { model.query.isEmpty || text.localizedCaseInsensitiveContains(model.query) }
    func lines(_ items:[String]) -> some View {
        ForEach(items,id:\.self) { value in Text(value).textSelection(.enabled) }
    }
    func header(_ d:Snapshot) -> some View {
        HStack {
            VStack(alignment:.leading,spacing:4) {
                Text("Last scan  \(Date(timeIntervalSince1970:d.scan).formatted(date:.abbreviated,time:.standard))")
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Label("Local only",systemImage:"internaldrive").foregroundStyle(.secondary)
        }
    }
    func metric(_ title:String, _ number:Int, _ target:Page) -> some View {
        Button { page = target } label: {
            VStack(alignment:.leading,spacing:7) {
                HStack { Image(systemName:target.symbol); Spacer(); Image(systemName:"arrow.up.right") }.foregroundStyle(accent)
                Text("\(number)").font(.system(size:30,weight:.semibold,design:.rounded))
                Text(title).foregroundStyle(.secondary)
            }.padding(16).frame(maxWidth:.infinity).background(accent.opacity(0.09),in:RoundedRectangle(cornerRadius:14))
        }.buttonStyle(.plain)
    }
    @ViewBuilder func report(_ d:Snapshot) -> some View {
        if d.enabled?.isEmpty != false {
            Panel("Choose what to scan") {
                Text("Add or resume a provider to scan its supported caches on this Mac.")
                Button("Choose providers") { page = .providers }
            }
        } else if let report = d.report {
            Panel("Cached tracking indicators") {
                Button("Review cleanup and privacy options",systemImage:"shield") { page = .remediation }
                Text("Full scan  ·  " + Date(timeIntervalSince1970:report.time).formatted(date:.abbreviated,time:.standard)).foregroundStyle(.secondary)
                if !report.failures.isEmpty { Text("Partial results").foregroundStyle(.orange); lines(report.failures) }
                if report.caches.isEmpty {
                    Text("No supported cache was found. This scan cannot assess the selected apps.")
                } else if report.findings.isEmpty {
                    Text("No matching entries in the caches read.")
                }
                if report.findings.keys.contains(where: {
                    $0 == "Claude Sift image s-cdn.anthropic.com" || $0 == "Claude Sift host s-cdn.anthropic.com"
                }) {
                    cacheNotice
                    option("Quarantine Claude Sift entries","quarantine")
                }
                ForEach(report.findings.keys.sorted(),id:\.self) { label in
                    Divider()
                    HStack {
                        VStack(alignment:.leading,spacing:5) {
                            Text(label.replacingOccurrences(of:" Sift image ",with:" · Sift beacon image · ")).bold().textSelection(.enabled)
                            Text(advice(label)).font(.callout).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text(String(report.findings[label] ?? 0)).font(.title2.monospacedDigit().bold())
                    }
                }
                Text("Counts are cached entries. A hit can be old or reflect a failed request. It cannot prove delivery or show what a server retained.").foregroundStyle(.secondary)
            }
            Panel("Coverage") {
                Text(report.caches.joined(separator:"  ·  "))
                Text("Only the listed caches were found. Unsupported formats, uncached requests and private sessions can be missed. Scanning leaves app data unchanged.").foregroundStyle(.secondary)
                Button("Manage providers") { page = .providers }
            }
        } else { Text("Choose Full scan to check existing cache entries.") }
    }
    func advice(_ label:String) -> String {
        if label.contains(" custom rule [") { return "This matched a local rule. Review the domain and compare it with the app’s documented services." }
        if label.contains(" Sift ") { return "Check the Sift block on Overview. Old entries can remain after blocking. Verify new connections with your firewall." }
        if label.contains(" device check ") { return "Review device data settings and check for app updates. This URL alone cannot confirm that a check ran." }
        if label.contains("experimentation") { return "This can be a feature flag lookup. Review the provider’s data collection preferences." }
        return "Review analytics and crash reporting preferences. Usage dashboards and embedded sites can also generate these entries."
    }
    func overview(_ d:Snapshot) -> some View {
        Group {
            HStack(spacing:12) {
                metric("To review",model.pending.count,.review)
                metric("App bundles",d.apps.count,.apps)
                metric("TCP observations",d.seen.keys.filter{$0.contains(" TCP ")}.count,.network)
            }
            if !model.providerList.monitored.contains(where:{$0.enabled}) {
                Button("Choose providers",systemImage:"plus.app") { page = .providers }
            }
            Button("View cached tracking indicators",systemImage:"antenna.radiowaves.left.and.right") { page = .report }
            Panel("Protection checks") {
                ForEach(["Sift hosts block","Claude Code opt-outs","Codex analytics opt-out"].filter { d.checks?[$0] != nil },id:\.self) { title in
                    let state = d.checks?[title] ?? "Unverified"
                    HStack {
                        Label(title,systemImage:state == "Active" ? "checkmark.circle.fill" : "circle")
                        Spacer()
                        Text(state).foregroundStyle(state == "Active" ? accent : Color.secondary)
                    }
                }
                if d.checks?.isEmpty == true { Text("No active provider has local protection checks.") }
                Text("These optional checks read local settings only. Account preferences and server behavior are outside this view.")
                    .foregroundStyle(.secondary)
                if !d.unavailable.isEmpty {
                    Button("Review macOS permissions manually",systemImage:"hand.raised") { page = .permissions }
                }
            }
            Panel("Recent activity") {
                if d.events.isEmpty { Text("No changes recorded yet.") }
                ForEach(d.events.suffix(5).reversed()) { event in row(event) }
                Button("See all activity") { page = .history }
            }
            Panel("Coverage") {
                Text(d.caches.joined(separator:"  ·  "))
                Text("Samples public TCP peers and process ancestry at the selected interval. Short connections, UDP and internal app actions can be missed.").foregroundStyle(.secondary)
            }
        }
    }
    func row(_ event:Event) -> some View {
        HStack(spacing:12) {
            Text(event.category).font(.caption.bold()).foregroundStyle(event.important ? Color.orange : accent).frame(width:84,alignment:.leading)
            Text(event.label).textSelection(.enabled)
            Spacer()
            Text(event.time.formatted(date:.abbreviated,time:.shortened)).font(.caption).foregroundStyle(.secondary)
            if event.important {
                Button(model.reviewed.contains(event.id) ? "Reopen" : "Reviewed") { model.toggle(event) }.controlSize(.small)
            }
        }.padding(.vertical,4)
    }
    func events(_ items:[Event]) -> some View {
        LazyVStack(alignment:.leading,spacing:8) {
            Text("First observations include existing components. Cache entries cannot confirm transmission. Child commands can come from your own work.").foregroundStyle(.secondary)
            if items.isEmpty { Text("No matching events.").padding(.vertical) }
            ForEach(items) { event in row(event); Divider() }
        }
    }
    func destinations(_ d:Snapshot) -> some View {
        let keys = d.seen.keys.filter { !$0.contains(" observed child ") && matches($0) &&
            (source == "All sources" || $0.contains(" TCP ") == (source == "TCP")) }
        return LazyVStack(alignment:.leading,spacing:10) {
            Picker("Source",selection:$model.source) {
                ForEach(["All sources","TCP","Cache"],id:\.self) { Text($0) }
            }.pickerStyle(.segmented)
            Text("Last observed by the scanner, including historical cache entries. IPs are never reverse resolved.").foregroundStyle(.secondary)
            ForEach(keys.sorted { d.seen[$0]! > d.seen[$1]! },id:\.self) { key in
                HStack {
                    Text(key).textSelection(.enabled); Spacer()
                    Text(Date(timeIntervalSince1970:d.seen[key]!).formatted()).font(.caption).foregroundStyle(.secondary)
                }
                Divider()
            }
        }
    }
    func applications(_ d:Snapshot) -> some View {
        VStack(spacing:14) {
            ForEach(d.apps.keys.sorted { left,right in
                let ranks = ["Anthropic":0,"OpenAI":1]
                return (ranks[model.providerList.vendor(left)] ?? 2,left) < (ranks[model.providerList.vendor(right)] ?? 2,right)
            }.filter { matches($0) || matches(d.apps[$0]!.bundle) || matches(model.providerList.vendor($0)) },id:\.self) { name in
                if let app = d.apps[name] {
                    Panel(name + "   " + app.version) {
                        Text(model.providerList.vendor(name)).foregroundStyle(accent)
                        Text(app.bundle).font(.body.monospaced()).textSelection(.enabled)
                        Text("Declared access  ·  " + (app.declared.isEmpty ? "None detected" : app.declared.joined(separator:", ")))
                        DisclosureGroup("File fingerprints (SHA-256)") {
                            ForEach(app.files.keys.sorted(),id:\.self) { key in
                                VStack(alignment:.leading) {
                                    Text(key).font(.caption.bold())
                                    Text(app.files[key]?.sha256 ?? "").font(.caption.monospaced()).textSelection(.enabled)
                                }.frame(maxWidth:.infinity,alignment:.leading)
                            }
                        }
                    }
                }
            }
            Panel("Local artifacts") {
                Text("Presence alone does not demonstrate use.").foregroundStyle(.secondary)
                lines(d.artifacts.filter(matches))
            }
        }
    }
    func permissions(_ d:Snapshot) -> some View {
        VStack(spacing:14) {
            Panel("Recorded macOS permissions") {
                if !d.unavailable.isEmpty {
                    Text("Unavailable databases  ·  " + d.unavailable.joined(separator:", ")).foregroundStyle(.orange)
                }
                ForEach(d.access.keys.sorted(),id:\.self) { scope in
                    Text(scope).bold()
                    lines(d.access[scope] ?? [])
                }
                Text("App declarations describe possible access. Missing records do not mean access was denied. Review grants directly in System Settings.").foregroundStyle(.secondary)
            }
            Panel("Privacy & Security") {
                ForEach(["Camera","Microphone","Accessibility","ScreenCapture","SystemPolicyAllFiles","ListenEvent","Automation"],id:\.self) { key in
                    let title = ["ScreenCapture":"Screen & System Audio Recording","SystemPolicyAllFiles":"Full Disk Access","ListenEvent":"Input Monitoring"][key] ?? key
                    Button(title,systemImage:"arrow.up.right.square") {
                        if let url = URL(string:"x-apple.systempreferences:com.apple.preference.security?Privacy_" + key) { NSWorkspace.shared.open(url) }
                    }.buttonStyle(.link)
                }
            }
        }
    }
}
#if DASHBOARD_TEST
@main struct DashboardTest {
    @MainActor static func main() async throws {
        let suite = "local.ai-privacy-watch.test." + UUID().uuidString
        let defaults = UserDefaults(suiteName:suite)!
        defer { defaults.removePersistentDomain(forName:suite) }
        let monitor = Monitor(defaults:defaults)
        monitor.reload()
        guard let snapshot = monitor.data else { fatalError(monitor.failure) }
        if let item = monitor.pending.first {
            monitor.toggle(item)
            let reopened = Monitor(defaults:defaults)
            reopened.reload()
            precondition(reopened.reviewed.contains(item.id) && !reopened.pending.contains(where:{$0.id == item.id}))
            reopened.toggle(item)
            precondition(reopened.pending.contains(where:{$0.id == item.id}))
        }
        _ = NSApplication.shared
        let output = URL(fileURLWithPath:CommandLine.arguments[1])
        let temp = output.deletingLastPathComponent().appendingPathComponent(UUID().uuidString)
        var book = RuleBook(url:temp)
        var rule = DetectionRule(name:"Example",host:"metrics.example.org",prefix:"/log")
        precondition(book.save([rule]) && RuleBook(url:temp).items.count == 1)
        rule.host = "https://bad.example.org"
        precondition(!book.save([rule]))
        try FileManager.default.removeItem(at:temp)
        var list = ProviderList(file:temp)
        precondition(list.firstRun && list.monitored.isEmpty)
        var entry = suggestions[0]
        precondition(list.save(entry) && ProviderList(file:temp).vendor("Claude") == "Anthropic")
        entry.enabled = false
        entry.vendor = "Edited"
        precondition(list.save(entry) && !ProviderList(file:temp).monitored[0].enabled)
        entry.removed = true
        precondition(list.save(entry) && ProviderList(file:temp).available[0].vendor == "Edited")
        precondition(!ProviderList(file:temp).firstRun && ProviderList(file:temp).monitored.isEmpty)
        try FileManager.default.removeItem(at:temp)
        let window = NSWindow(contentRect:NSRect(x:0,y:0,width:1040,height:740),styleMask:[.titled,.closable],backing:.buffered,defer:false)
        let host = NSHostingView(rootView:Dashboard(model:monitor))
        window.contentView = host
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps:true)
        try await Task.sleep(nanoseconds:500_000_000)
        for index in Array(1..<Page.allCases.count) + [0] {
            let page = Page.allCases[index]
            let point = NSPoint(x:94, y:host.bounds.height-CGFloat(88+40*index))
            for kind in [NSEvent.EventType.leftMouseDown,.leftMouseUp] {
                let event = NSEvent.mouseEvent(with:kind, location:point, modifierFlags:[], timestamp:ProcessInfo.processInfo.systemUptime, windowNumber:window.windowNumber, context:nil, eventNumber:1, clickCount:1, pressure:1)!
                window.sendEvent(event)
            }
            try await Task.sleep(nanoseconds:200_000_000)
            host.layoutSubtreeIfNeeded()
            let rep = host.bitmapImageRepForCachingDisplay(in:host.bounds)!
            host.cacheDisplay(in:host.bounds,to:rep)
            let image = page == .overview ? output : output.deletingLastPathComponent().appendingPathComponent(page.rawValue+".png")
            try rep.representation(using:.png,properties:[:])!.write(to:image)
            print("Click",page.rawValue,"selected",monitor.page.rawValue)
            if monitor.page != page { exit(2) }
        }
        // Test the actual buttons with an isolated preference file, never the user's selections.
        let savedList = monitor.providerList
        monitor.providerList = ProviderList(file:temp)
        monitor.page = .providers
        func click(_ x:CGFloat, _ y:CGFloat) async throws {
            try await Task.sleep(nanoseconds:250_000_000)
            let point = NSPoint(x:x, y:host.bounds.height-y)
            for kind in [NSEvent.EventType.leftMouseDown,.leftMouseUp] {
                let event = NSEvent.mouseEvent(with:kind, location:point, modifierFlags:[], timestamp:ProcessInfo.processInfo.systemUptime, windowNumber:window.windowNumber, context:nil, eventNumber:1, clickCount:1, pressure:1)!
                window.sendEvent(event)
            }
            try await Task.sleep(nanoseconds:300_000_000)
            while monitor.busy { try await Task.sleep(nanoseconds:150_000_000) }
        }
        try await click(974,272)
        guard monitor.providerList.monitored.first?.id == "anthropic" else { print("Add click failed"); exit(3) }
        try await click(826,232)
        guard monitor.providerList.monitored.first?.enabled == false else { print("Pause click failed"); exit(4) }
        try await click(915,232)
        guard monitor.providerList.monitored.isEmpty else { print("Remove click failed"); exit(5) }
        monitor.providerList = savedList
        try FileManager.default.removeItem(at:temp)
        print("Add, pause and remove clicks verified in isolated preferences")
        window.orderOut(nil)
        monitor.scan()
        while monitor.busy { try await Task.sleep(nanoseconds:200_000_000) }
        precondition(monitor.scanError.isEmpty && monitor.data!.scan > snapshot.scan)
        print("Live scan and review persistence verified")
    }
}
#else
@main struct PrivacyApp: App {
    @StateObject var monitor = Monitor()
    var body: some Scene {
        Window("AI Privacy Watch", id:"main") {
            #if BUNDLED
            FirstLaunch(model:monitor)
            #else
            Dashboard(model:monitor)
            #endif
        }.defaultSize(width:1040,height:740).commands {
            CommandGroup(after:.appInfo) {
                Button(monitor.checking ? "Checking GitHub…" : "Check for Updates…") { monitor.checkUpdates() }.disabled(monitor.checking)
            }
        }
    }
}
#endif
